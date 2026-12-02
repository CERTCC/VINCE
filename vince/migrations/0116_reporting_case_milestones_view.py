from django.db import migrations


# Reporting contract for METRON, the external coordination-metrics sidecar
# (name provisional). Creates two read-only DB views; METRON reads them from
# the read replica and depends only on their column names/meanings -- not on
# VINCE's internal tables. See docs/coordination-metrics/metrics-definitions.md.
#
#   reporting_caserequest_triage  -- one row per incoming CaseRequest (VRF/GOV),
#                                    covering accepted, declined, and
#                                    still-in-triage reports. The general
#                                    "how long does triage take" view.
#   reporting_case_milestones     -- one row per VulnerabilityCase: the
#                                    post-acceptance lifecycle milestones.
#
# The "derived" milestones (triage_completed, vulnote_approved, case_closed)
# have no dedicated field in VINCE and are reconstructed here from the audit
# log, so METRON never has to reimplement that logic.


CREATE_TRIAGE_VIEW = """
CREATE VIEW reporting_caserequest_triage AS
SELECT
    cr.ticket_ptr_id                  AS caserequest_ticket_id,
    cr.vrf_id                         AS vrf_id,
    cr.request_type                   AS request_type,         -- 1=VRF, 3=GOV
    cr.submission_type                AS submission_type,
    cr.date_submitted                 AS date_submitted,
    t.status                          AS ticket_status,        -- 1=Open,2=Reopened,3=Resolved,4=Closed,5=Duplicate,6=In progress
    t.close_reason                    AS close_reason,         -- only meaningful once ticket_status is Resolved/Closed
    CASE t.close_reason
        WHEN 1 THEN 'opened_case'
        WHEN 2 THEN 'task_complete'
        WHEN 3 THEN 'spam'
        WHEN 4 THEN 'declined'
        WHEN 5 THEN 'declined_already_fixed'
        WHEN 6 THEN 'declined_vendor_not_contacted'
        WHEN 7 THEN 'declined_vendor_cooperating'
        WHEN 8 THEN 'declined_live_website_vul'
        WHEN 9 THEN 'forward'
    END                               AS close_reason_label,

    -- triage completed (DERIVED): earliest Resolved/Closed follow-up on this
    -- CR ticket. NULL while the report is still in triage.
    (SELECT MIN(a.date)
       FROM vince_followup f
       JOIN vince_action a ON a.id = f.action_ptr_id
      WHERE f.ticket_id = cr.ticket_ptr_id
        AND (a.new_status IN (3, 4)                            -- Resolved / Closed (manual path)
             OR EXISTS (                                       -- accept-and-open-case path sets no
                 SELECT 1 FROM vince_ticketchange tc           -- new_status; only a TicketChange row
                  WHERE tc.followup_id = f.action_ptr_id
                    AND tc.field = 'Status'
                    AND tc.new_value IN ('Resolved', 'Closed')))
    )                                 AS triage_completed,

    EXISTS (
        SELECT 1 FROM vince_vulnerabilitycase vc
         WHERE vc.case_request_id = cr.ticket_ptr_id
    )                                 AS became_case,
    (SELECT MIN(vc.id)
       FROM vince_vulnerabilitycase vc
      WHERE vc.case_request_id = cr.ticket_ptr_id
    )                                 AS case_id
FROM vince_caserequest cr
JOIN vince_ticket t ON t.id = cr.ticket_ptr_id;
"""

DROP_TRIAGE_VIEW = "DROP VIEW IF EXISTS reporting_caserequest_triage;"


CREATE_CASE_VIEW = """
CREATE VIEW reporting_case_milestones AS
SELECT
    c.id                              AS case_id,
    c.vuid                            AS vuid,
    c.status                          AS case_status,          -- 1=Active, 2=Inactive
    c.case_request_id                 AS case_request_ticket_id,

    -- t=0: report landed in Track (CaseRequest.date_submitted)
    cr.date_submitted                 AS date_submitted,

    -- case opened
    c.created                         AS case_created,

    -- triage completed (DERIVED): earliest Resolved/Closed follow-up on the
    -- originating case-request ticket
    (SELECT MIN(a.date)
       FROM vince_followup f
       JOIN vince_action a ON a.id = f.action_ptr_id
      WHERE f.ticket_id = c.case_request_id
        AND (a.new_status IN (3, 4)                            -- Resolved / Closed (manual path)
             OR EXISTS (                                       -- accept-and-open-case path sets no
                 SELECT 1 FROM vince_ticketchange tc           -- new_status; only a TicketChange row
                  WHERE tc.followup_id = f.action_ptr_id
                    AND tc.field = 'Status'
                    AND tc.new_value IN ('Resolved', 'Closed')))
    )                                 AS triage_completed,

    -- first vendor notified / added
    (SELECT MIN(vv.contact_date)
       FROM vince_vulnerablevendor vv
      WHERE vv.case_id = c.id
    )                                 AS first_vendor_notified,
    (SELECT MIN(vv.added_to_case)
       FROM vince_vulnerablevendor vv
      WHERE vv.case_id = c.id
    )                                 AS first_vendor_added,

    -- vul note lifecycle (OneToOne vulnote per case)
    vn.created                        AS vulnote_drafted,
    vn.date_shared                    AS vulnote_shared,
    vn.date_published                 AS vulnote_published,
    vn.approved                       AS vulnote_approved_flag,

    -- vul note approved (DERIVED): earliest completed approving review
    -- (review -> revision -> note)
    (SELECT MIN(rvw.date_complete)
       FROM vince_vulnotereview rvw
       JOIN vince_vulnoterevision rev ON rev.id = rvw.vulnote_id
      WHERE rev.vulnote_id = vn.id
        AND rvw.complete = TRUE
        AND rvw.approve  = TRUE
    )                                 AS vulnote_approved,

    -- case closed / set inactive (DERIVED): latest Active->Inactive change,
    -- only while the case is still Inactive (a reopened case is not closed).
    -- UpdateCaseView logs this as action_type=1 ("VinceTrack"). Since the
    -- coordination-metrics change it also sets new_status on real status
    -- changes; older rows have no new_status, and the only trace is the title:
    --   "<user> changed status of case from Active to Inactive"
    CASE WHEN c.status = 2 THEN
    (SELECT MAX(a.date)
       FROM vince_caseaction ca
       JOIN vince_action a ON a.id = ca.action_ptr_id
      WHERE ca.case_id = c.id
        AND ca.action_type = 1                                 -- VinceTrack
        AND (a.new_status = 2                                  -- Inactive (new rows)
             OR a.title LIKE '% changed status of case from % to Inactive')  -- legacy rows
    ) END                             AS case_closed,

    -- disclosure target vs actual
    c.due_date                        AS public_target,
    c.publicdate                      AS public_date
FROM vince_vulnerabilitycase c
LEFT JOIN vince_caserequest cr ON cr.ticket_ptr_id = c.case_request_id
LEFT JOIN vince_vulnote      vn ON vn.case_id       = c.id;
"""

DROP_CASE_VIEW = "DROP VIEW IF EXISTS reporting_case_milestones;"


# Default-DB-only guard. BigVinceRouter.allow_migrate returns True for every
# app on every DB, and the EB postdeploy hook runs `migrate` against default,
# vincecomm and vincepub, so a plain RunSQL would try to create these views in
# all three. They belong only on the Track/default DB (what METRON's read
# replica mirrors); elsewhere this migration is recorded as applied but does
# nothing.
def _default_db_only(sql):
    def run(apps, schema_editor):
        if schema_editor.connection.alias == "default":
            # params=None: execute verbatim, so the literal '%' in the LIKE
            # pattern is not treated as a parameter placeholder.
            schema_editor.execute(sql, params=None)
    return run


class Migration(migrations.Migration):

    dependencies = [
        ("vince", "0115_vulnerabilitycase_coordinator_note"),
    ]

    operations = [
        migrations.RunPython(
            _default_db_only(CREATE_TRIAGE_VIEW), _default_db_only(DROP_TRIAGE_VIEW)
        ),
        migrations.RunPython(
            _default_db_only(CREATE_CASE_VIEW), _default_db_only(DROP_CASE_VIEW)
        ),
    ]

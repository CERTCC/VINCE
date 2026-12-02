import importlib

from django.db import migrations

# Reporting contract for METRON, second revision (see 0116 and
# docs/coordination-metrics/metrics-definitions.md):
#
#   reporting_caserequest_triage      + team_id, team_name: the team owning the
#                                       queue the case request was filed in
#   reporting_case_milestones         + team_id, team_name: the case's
#                                       team_owner
#   reporting_case_vendor_milestones  NEW: one row per (case, vendor), with
#                                       when the vendor was added, contacted,
#                                       first viewed the case in VINCE Comm,
#                                       and first had a status recorded (by
#                                       anyone, and via VINCE Comm only)
#
# The two existing views gain columns only at the END (CREATE OR REPLACE VIEW
# allows nothing else), so METRON's existing reads are unaffected and the
# views' grants are kept.
#
# Access for METRON's read-only role is NOT granted here: like the role itself
# and its grants on the 0116 views, it is managed by hand on the prod Track DB
# (see the doc). After deploying, run there:
#     GRANT SELECT ON reporting_case_vendor_milestones TO metron_ro;

_0116 = importlib.import_module("vince.migrations.0116_reporting_case_milestones_view")


REPLACE_TRIAGE_VIEW = """
CREATE OR REPLACE VIEW reporting_caserequest_triage AS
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
    )                                 AS case_id,

    -- team (0117): the team that owns the queue the report sits in. NULL if
    -- the queue has no team.
    q.team_id                         AS team_id,
    g.name                            AS team_name
FROM vince_caserequest cr
JOIN vince_ticket t ON t.id = cr.ticket_ptr_id
LEFT JOIN vince_ticketqueue q ON q.id = t.queue_id
LEFT JOIN auth_group        g ON g.id = q.team_id;
"""


REPLACE_CASE_VIEW = """
CREATE OR REPLACE VIEW reporting_case_milestones AS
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
    c.publicdate                      AS public_date,

    -- team (0117): the case's owning team (VulnerabilityCase.team_owner).
    c.team_owner_id                   AS team_id,
    g.name                            AS team_name
FROM vince_vulnerabilitycase c
LEFT JOIN vince_caserequest cr ON cr.ticket_ptr_id = c.case_request_id
LEFT JOIN vince_vulnote      vn ON vn.case_id       = c.id
LEFT JOIN auth_group         g  ON g.id             = c.team_owner_id;
"""


CREATE_VENDOR_VIEW = """
CREATE VIEW reporting_case_vendor_milestones AS
SELECT
    vv.id                             AS case_vendor_id,       -- VulnerableVendor: this vendor in this case
    c.id                              AS case_id,
    c.vuid                            AS vuid,
    c.team_owner_id                   AS team_id,
    g.name                            AS team_name,
    vv.contact_id                     AS vendor_contact_id,    -- the same vendor across cases
    COALESCE(ct.vendor_name, vv.vendor) AS vendor_name,
    -- TRUE if the vendor was removed from the case after being notified or
    -- after publication (otherwise removal deletes the row outright). Such a
    -- vendor still took part in the case, so the row is kept.
    vv.deleted                        AS vendor_deleted,

    vv.added_to_case                  AS vendor_added,
    vv.contact_date                   AS vendor_notified,

    -- first viewed (DERIVED): the vendor's first view of the case in VINCE
    -- Comm. Logged as action_type=7 ("Vendor Viewed") with the vendor set;
    -- type 7 without a vendor is a participant view or an artifact upload.
    (SELECT MIN(a.date)
       FROM vince_caseaction ca
       JOIN vince_action a ON a.id = ca.action_ptr_id
      WHERE ca.vendor_id = vv.id
        AND ca.action_type = 7
    )                                 AS vendor_first_viewed,

    -- first status, ANY channel ("Vendor Responded"): when a status for this
    -- vendor on any of the case's vulnerabilities was first recorded, of any
    -- value (Affected, Not Affected, Unknown), whether the vendor entered it
    -- in VINCE Comm or a coordinator entered it in Track (e.g. after an
    -- email). VendorStatus.date_added is set when the row is created and not
    -- changed by later updates.
    (SELECT MIN(vs.date_added)
       FROM vince_vendorstatus vs
      WHERE vs.vendor_id = vv.id
    )                                 AS vendor_first_status,

    -- first status via VINCE COMM only (DERIVED): logged as action_type=4
    -- ("Status Change") with the vendor set, only when the status arrives
    -- from VINCE Comm; coordinator-entered statuses log no action.
    (SELECT MIN(a.date)
       FROM vince_caseaction ca
       JOIN vince_action a ON a.id = ca.action_ptr_id
      WHERE ca.vendor_id = vv.id
        AND ca.action_type = 4
    )                                 AS vendor_first_status_comm
FROM vince_vulnerablevendor vv
JOIN vince_vulnerabilitycase c  ON c.id  = vv.case_id
LEFT JOIN vince_contact      ct ON ct.id = vv.contact_id
LEFT JOIN auth_group         g  ON g.id  = c.team_owner_id;
"""

DROP_VENDOR_VIEW = "DROP VIEW IF EXISTS reporting_case_vendor_milestones;"

# Reverse: CREATE OR REPLACE VIEW cannot remove columns, so going back to
# 0116 means dropping and recreating the two views. That also drops their
# grants: after a rollback on prod, re-run
#     GRANT SELECT ON reporting_caserequest_triage, reporting_case_milestones TO metron_ro;
RESTORE_0116_VIEWS = (
    _0116.DROP_TRIAGE_VIEW
    + _0116.DROP_CASE_VIEW
    + _0116.CREATE_TRIAGE_VIEW
    + _0116.CREATE_CASE_VIEW
)

# Same guard as 0116: these views belong only on the Track/default DB.
_default_db_only = _0116._default_db_only


class Migration(migrations.Migration):

    dependencies = [
        ("vince", "0116_reporting_case_milestones_view"),
    ]

    operations = [
        migrations.RunPython(
            _default_db_only(REPLACE_TRIAGE_VIEW + REPLACE_CASE_VIEW),
            _default_db_only(RESTORE_0116_VIEWS),
        ),
        migrations.RunPython(
            _default_db_only(CREATE_VENDOR_VIEW),
            _default_db_only(DROP_VENDOR_VIEW),
        ),
    ]

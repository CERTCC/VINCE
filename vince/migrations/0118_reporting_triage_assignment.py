import importlib

from django.db import migrations

# Reporting contract for METRON, third revision (see 0116, 0117 and
# docs/coordination-metrics/metrics-definitions.md):
#
#   reporting_caserequest_triage  + assigned_to_active_user: whether the case
#                                   request's ticket is assigned to an active
#                                   user, so METRON can count "waiting for
#                                   triage" the way VINCE's triage page does
#
# The column is appended at the END (CREATE OR REPLACE VIEW allows nothing
# else), so existing readers are unaffected and the view's grant to metron_ro
# is kept: no manual GRANT is needed for this migration.

_0116 = importlib.import_module("vince.migrations.0116_reporting_case_milestones_view")
_0117 = importlib.import_module("vince.migrations.0117_reporting_vendor_milestones_and_teams")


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
    g.name                            AS team_name,

    -- assigned (0118): the ticket is assigned to an ACTIVE user. VINCE's
    -- triage page lists Open/Reopened tickets that are NOT (unassigned, or
    -- assigned to a deactivated account); a ticket leaves triage when someone
    -- takes it, even if it stays open. No user identity is exposed.
    COALESCE(au.is_active, FALSE)     AS assigned_to_active_user
FROM vince_caserequest cr
JOIN vince_ticket t ON t.id = cr.ticket_ptr_id
LEFT JOIN vince_ticketqueue q ON q.id = t.queue_id
LEFT JOIN auth_group        g ON g.id = q.team_id
LEFT JOIN auth_user         au ON au.id = t.assigned_to_id;
"""

# Reverse: CREATE OR REPLACE VIEW cannot remove a column, so going back to
# 0117 means dropping and recreating the view. That also drops its grant:
# after a rollback on prod, re-run
#     GRANT SELECT ON reporting_caserequest_triage TO metron_ro;
RESTORE_0117_TRIAGE_VIEW = _0116.DROP_TRIAGE_VIEW + _0117.REPLACE_TRIAGE_VIEW

# Same guard as 0116: these views belong only on the Track/default DB.
_default_db_only = _0116._default_db_only


class Migration(migrations.Migration):

    dependencies = [
        ("vince", "0117_reporting_vendor_milestones_and_teams"),
    ]

    operations = [
        migrations.RunPython(
            _default_db_only(REPLACE_TRIAGE_VIEW),
            _default_db_only(RESTORE_0117_TRIAGE_VIEW),
        ),
    ]

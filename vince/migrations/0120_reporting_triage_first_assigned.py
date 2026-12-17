import importlib

from django.db import migrations

# Reporting contract for METRON, fifth revision (see 0116-0119 and
# docs/coordination-metrics/metrics-definitions.md):
#
#   reporting_caserequest_triage  + assignment and team-transfer columns, so
#                                   METRON can measure "assigned -> case
#                                   opened" for reports that stayed with their
#                                   team, "reached the owning team -> case
#                                   opened" for reports moved to another team,
#                                   and how many reports were moved:
#
#     first_assigned                  first assigned to a coordinator
#     team_transfers                  how many times moved to another team
#     first_team_transfer             first such move
#     last_team_transfer              last such move
#     last_team_transfer_before_case  last move at or before its case was
#                                     opened ("reached the owning team")
#     first_assigned_after_transfer   first assignment after that move (for a
#                                     report with no case: after its last move)
#
# None of these has a dedicated field in VINCE; like triage_completed they are
# reconstructed from the ticket's follow-ups.
#
# ASSIGNMENT. How VINCE records one on a case request:
#   * Assigning on the ticket page (or auto-assigning) writes a follow-up
#     titled "Assigned to <user>" / "Auto Assigned to <user>", with
#     " and <status>" appended if the status changed in the same step
#     (vince/ticket_update.py).
#   * A coordinator entering a case request by hand is assigned it at
#     creation; the only trace is its "Ticket Opened" follow-up, which carries
#     that coordinator as its user (CreateCaseRequestForm). Case requests from
#     the web form have no user on that follow-up and start unassigned.
#   * NOT counted: closing an UNASSIGNED ticket makes the closer its owner
#     (an "Owner" TicketChange on a follow-up titled just "Closed" /
#     "Resolved"). That is a side effect of closing, not someone taking the
#     report, so matching on the follow-up title leaves it out.
#   Unassigning doesn't clear first_assigned. Opening a case from a case
#   request closes it without assigning it, so a request nobody took before
#   its case has no assignment before the case (on prod in 2026-12, 40% of
#   cases opened from requests).
#
# TEAM TRANSFER. "Move to another team" (AssignTicketNewTeam, vince/views.py)
# writes a follow-up titled "Ticket re-assigned to team <team>". For a case
# request it moves the ticket to the new team's queue, sets it Open again and
# CLEARS its owner, so the receiving team starts from an unassigned report.
# NOT seen: changing the queue on the Edit Ticket page, which logs nothing.
#
# "Its case" is the case_id column's case (the lowest-numbered case opened
# from the request).
#
# The columns are appended at the END (CREATE OR REPLACE VIEW allows nothing
# else), so existing readers are unaffected and the view's grant to metron_ro
# is kept: no manual GRANT is needed for this migration.

_0116 = importlib.import_module("vince.migrations.0116_reporting_case_milestones_view")
_0118 = importlib.import_module("vince.migrations.0118_reporting_triage_assignment")

# A follow-up (vince_action a) that assigned the ticket to someone (see above).
_IS_ASSIGNMENT = """(a.title LIKE 'Assigned to %'
                  OR a.title LIKE 'Auto Assigned to %'
                  OR (a.title = 'Ticket Opened' AND a.user_id IS NOT NULL))"""

REPLACE_TRIAGE_VIEW = f"""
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
    COALESCE(au.is_active, FALSE)     AS assigned_to_active_user,

    -- 0120 (all DERIVED from follow-ups; see the migration's notes).
    -- first assigned: earliest follow-up that assigned the ticket to someone.
    -- NULL if never assigned.
    (SELECT MIN(a.date)
       FROM vince_followup f
       JOIN vince_action a ON a.id = f.action_ptr_id
      WHERE f.ticket_id = cr.ticket_ptr_id
        AND {_IS_ASSIGNMENT}
    )                                 AS first_assigned,
    -- moves to another team: how many, first, last, and the last one at or
    -- before the case was opened (NULL if no case, or no move before it).
    tr.transfers                      AS team_transfers,
    tr.first_transfer                 AS first_team_transfer,
    tr.last_transfer                  AS last_team_transfer,
    tr.last_transfer_before_case      AS last_team_transfer_before_case,
    -- first assignment after the move that brought the report to the team
    -- that opened its case (no case: after its last move). NULL if it was
    -- never moved, or nobody was assigned after the move.
    (SELECT MIN(a.date)
       FROM vince_followup f
       JOIN vince_action a ON a.id = f.action_ptr_id
      WHERE f.ticket_id = cr.ticket_ptr_id
        AND {_IS_ASSIGNMENT}
        AND a.date > CASE WHEN kc.created IS NULL THEN tr.last_transfer
                          ELSE tr.last_transfer_before_case END
    )                                 AS first_assigned_after_transfer
FROM vince_caserequest cr
JOIN vince_ticket t ON t.id = cr.ticket_ptr_id
LEFT JOIN vince_ticketqueue q ON q.id = t.queue_id
LEFT JOIN auth_group        g ON g.id = q.team_id
LEFT JOIN auth_user         au ON au.id = t.assigned_to_id
-- the case opened from this request (as case_id: the lowest-numbered one)
LEFT JOIN LATERAL (
    SELECT vc.created
      FROM vince_vulnerabilitycase vc
     WHERE vc.case_request_id = cr.ticket_ptr_id
     ORDER BY vc.id
     LIMIT 1
) kc ON TRUE
-- the request's moves to another team (AssignTicketNewTeam)
LEFT JOIN LATERAL (
    SELECT COUNT(*)::integer                               AS transfers,
           MIN(a.date)                                     AS first_transfer,
           MAX(a.date)                                     AS last_transfer,
           MAX(a.date) FILTER (WHERE a.date <= kc.created) AS last_transfer_before_case
      FROM vince_followup f
      JOIN vince_action a ON a.id = f.action_ptr_id
     WHERE f.ticket_id = cr.ticket_ptr_id
       AND a.title LIKE 'Ticket re-assigned to team %'
) tr ON TRUE;
"""

# Reverse: CREATE OR REPLACE VIEW cannot remove a column, so going back to
# 0118's view means dropping and recreating it. That also drops its grant:
# after a rollback on prod, re-run
#     GRANT SELECT ON reporting_caserequest_triage TO metron_ro;
RESTORE_0118_TRIAGE_VIEW = _0116.DROP_TRIAGE_VIEW + _0118.REPLACE_TRIAGE_VIEW

# Same guard as 0116: these views belong only on the Track/default DB.
_default_db_only = _0116._default_db_only


class Migration(migrations.Migration):

    dependencies = [
        ("vince", "0119_reporting_open_items"),
    ]

    operations = [
        migrations.RunPython(
            _default_db_only(REPLACE_TRIAGE_VIEW),
            _default_db_only(RESTORE_0118_TRIAGE_VIEW),
        ),
    ]

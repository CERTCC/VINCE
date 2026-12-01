import importlib

from django.db import migrations

# Reporting contract for METRON, fourth revision (see 0116-0118 and
# docs/coordination-metrics/metrics-definitions.md):
#
#   reporting_open_items  NEW: one row per OPEN ticket (any kind, in any queue:
#                         Open, Reopened, In progress) and per ACTIVE case,
#                         with when a coordinator last acted on it, so METRON
#                         can count work that no coordinator has touched for
#                         a week.
#
# "Coordinator action" = a logged action (vince_action) whose user is a VINCE
# Track account. Coordinators' actions in Track record them as the user, and
# their emails / VINCE Comm replies are matched to their Track account by
# email; actions by vendors (views, statuses, emails), the system (reminders)
# and anything else have no Track user. For a case, its own case actions AND
# follow-ups on tickets linked to it (vince_ticket.case_id) count.
#
# A NEW view: after deploying, grant METRON's read-only role access on the
# prod Track DB (as for 0117):
#     GRANT SELECT ON reporting_open_items TO metron_ro;

_0116 = importlib.import_module("vince.migrations.0116_reporting_case_milestones_view")


CREATE_OPEN_ITEMS_VIEW = """
CREATE VIEW reporting_open_items AS
SELECT
    'ticket'                          AS item_type,
    t.id                              AS item_id,
    q.team_id                         AS team_id,             -- the queue's team
    g.name                            AS team_name,
    t.status                          AS status,              -- 1=Open, 2=Reopened, 6=In progress
    t.created                         AS created,
    (cr.ticket_ptr_id IS NOT NULL)    AS is_case_request,
    COALESCE(au.is_active, FALSE)     AS assigned_to_active_user,
    (SELECT MAX(a.date)
       FROM vince_followup f
       JOIN vince_action a ON a.id = f.action_ptr_id
      WHERE f.ticket_id = t.id
        AND a.user_id IS NOT NULL
    )                                 AS last_coordinator_action
FROM vince_ticket t
LEFT JOIN vince_ticketqueue q  ON q.id = t.queue_id
LEFT JOIN auth_group        g  ON g.id = q.team_id
LEFT JOIN vince_caserequest cr ON cr.ticket_ptr_id = t.id
LEFT JOIN auth_user         au ON au.id = t.assigned_to_id
WHERE t.status IN (1, 2, 6)

UNION ALL

SELECT
    'case'                            AS item_type,
    c.id                              AS item_id,
    c.team_owner_id                   AS team_id,             -- the case's owning team
    g.name                            AS team_name,
    c.status                          AS status,              -- 1=Active
    c.created                         AS created,
    FALSE                             AS is_case_request,
    FALSE                             AS assigned_to_active_user,  -- not used for cases
    GREATEST(                                                 -- GREATEST ignores NULLs
        (SELECT MAX(a.date)
           FROM vince_caseaction ca
           JOIN vince_action a ON a.id = ca.action_ptr_id
          WHERE ca.case_id = c.id
            AND a.user_id IS NOT NULL),
        (SELECT MAX(a.date)
           FROM vince_ticket ct
           JOIN vince_followup f ON f.ticket_id = ct.id
           JOIN vince_action a ON a.id = f.action_ptr_id
          WHERE ct.case_id = c.id
            AND a.user_id IS NOT NULL)
    )                                 AS last_coordinator_action
FROM vince_vulnerabilitycase c
LEFT JOIN auth_group g ON g.id = c.team_owner_id
WHERE c.status = 1;
"""

DROP_OPEN_ITEMS_VIEW = "DROP VIEW IF EXISTS reporting_open_items;"

# Same guard as 0116: these views belong only on the Track/default DB.
_default_db_only = _0116._default_db_only


class Migration(migrations.Migration):

    dependencies = [
        ("vince", "0118_reporting_triage_assignment"),
    ]

    operations = [
        migrations.RunPython(
            _default_db_only(CREATE_OPEN_ITEMS_VIEW),
            _default_db_only(DROP_OPEN_ITEMS_VIEW),
        ),
    ]

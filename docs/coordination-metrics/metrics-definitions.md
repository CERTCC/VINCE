# Coordination-lifecycle metrics — definitions & source mapping

Status: **draft**. On prod: 0116 (2026-11-05), 0117 (teams, vendor view; 2026-11-12), 0118 (triage assignment; VINCE 4.0.4), 0119 (open items; VINCE 4.0.5). 0120 (first assignment, team transfers) on `devtest`.

**METRON** is the external metrics sidecar application that consumes this
contract. Name provisional — expands as *Metrics and Evaluation for Triage,
Response, and cOordinatioN* (and is Greek, μέτρον, for "measure").

This document is the **reporting contract** between VINCE and METRON. METRON
reads three database views (created by migration
`vince/migrations/0116_reporting_case_milestones_view.py`; team columns and
the vendor view added by `0117_reporting_vendor_milestones_and_teams.py`;
ticket assignment added by `0118_reporting_triage_assignment.py`; the open-items
view added by `0119_reporting_open_items.py`; first assignment and team
transfers added by `0120_reporting_triage_first_assigned.py`) and computes
durations from their columns. METRON depends **only** on these views' column
names and meanings — not on VINCE's internal tables. When VINCE's schema
changes, update the views (and this doc); METRON's contract stays stable.

The views are created on the Track / `default` database (where the whole
lifecycle spine lives) and replicate to the read replica METRON reads.

## The views

- **`reporting_caserequest_triage`** — one row **per incoming `CaseRequest`**
  (both VRF and GOV reports), covering *every* report: accepted, declined, and
  still-in-triage. This is the view for "how long does it take us to triage
  incoming reports in general," with the disposition (accept/decline/forward)
  available so triage time can be sliced by outcome.
- **`reporting_case_milestones`** — one row **per `VulnerabilityCase`**: the
  post-acceptance milestones (vendor notification, vul note, publication,
  close). Not every case is meant to reach every milestone: many cases
  rightly close without a vul note, so a missing `vulnote_*` date is not by
  itself a failure.
  Only accepted reports become cases, so this view is inherently accepted-only;
  the triage view above is where declined reports are measured.
- **`reporting_case_vendor_milestones`** — one row **per vendor per case**
  (`VulnerableVendor`): when each vendor was added, notified, first viewed the
  case, and first had a status recorded (by anyone, and via VINCE Comm only). Supports both per-vendor
  measures ("a typical vendor views a case X days after notification") and
  per-case ones (each case's earliest vendor). Carries vendor names.
  Vulnerabilities are deliberately not a dimension yet: the view-and-status
  actions are logged per vendor, not per vulnerability.

All three carry the owning **team** (`team_id`, `team_name` =
`auth_group.name`, e.g. "CERT/CC") so every metric can be split by team.

## Milestone → source mapping

Legend: **dedicated** = a real timestamp column, subtract directly.
**derived** = no column; reconstructed from the audit log in the view's SQL.

### `reporting_caserequest_triage` (all incoming reports)

| View column | Meaning | Kind | Source (VINCE) |
|---|---|---|---|
| `date_submitted` | Report landed in Track (t=0) | dedicated | `vince_caserequest.date_submitted` |
| `triage_completed` | Triage disposition reached (any outcome); NULL while still in triage | **derived** | earliest `vince_action.date` of a `vince_followup` on the CR ticket that either has `new_status IN (3,4)` (Resolved/Closed) **or** carries a `vince_ticketchange` with `field='Status'` and `new_value IN ('Resolved','Closed')` — see caveats |
| `ticket_status` | Current CR ticket status | dedicated | `vince_ticket.status` (1=Open…4=Closed) |
| `close_reason` / `close_reason_label` | Disposition (accept/decline/forward); meaningful only once Resolved/Closed | dedicated | `vince_ticket.close_reason` |
| `became_case` / `case_id` | Whether/which case the report became | dedicated | existence of a `vince_vulnerabilitycase` with `case_request_id` = this CR |
| `request_type` | VRF vs GOV | dedicated | `vince_caserequest.request_type` (1=VRF, 3=GOV) |
| `submission_type` | email/web/api/manual | dedicated | `vince_caserequest.submission_type` |
| `team_id` / `team_name` | Team the report belongs to (0117) | dedicated | the CR ticket's queue's team: `vince_ticket.queue_id` → `vince_ticketqueue.team_id` → `auth_group.name`; NULL if the queue has no team |
| `assigned_to_active_user` | The CR ticket is assigned to an active user (0118) | dedicated | `vince_ticket.assigned_to_id` → `auth_user.is_active`; FALSE if unassigned or assigned to a deactivated account. No user identity is exposed |
| `first_assigned` | The CR was first assigned to a coordinator (0120) | **derived** | earliest follow-up on the CR ticket titled `Assigned to …` / `Auto Assigned to …` (`vince/ticket_update.py`), or its `Ticket Opened` follow-up if that has a user (a coordinator entered the request and was assigned it at creation). NULL if never assigned. Excludes the closer becoming owner when an unassigned ticket is closed. See caveats |
| `team_transfers` | How many times the CR was moved to another team (0120) | **derived** | count of follow-ups titled `Ticket re-assigned to team …` (`AssignTicketNewTeam`); 0 if never moved. See caveats |
| `first_team_transfer` | First move to another team (0120) | **derived** | earliest of those follow-ups |
| `last_team_transfer` | Last move to another team (0120) | **derived** | latest of those follow-ups |
| `last_team_transfer_before_case` | The CR reached the team that opened its case (0120) | **derived** | latest of those follow-ups at or before the case (`case_id`'s) was created; NULL if no case, or no move before it |
| `first_assigned_after_transfer` | Someone on the receiving team took the CR (0120) | **derived** | earliest assignment (as for `first_assigned`) after `last_team_transfer_before_case`, or after `last_team_transfer` if there is no case; NULL if never moved or nobody was assigned after the move |

### `reporting_case_milestones` (accepted → case)

| View column | Milestone | Kind | Source (VINCE) |
|---|---|---|---|
| `date_submitted` | Report landed in Track (t=0) | dedicated | `vince_caserequest.date_submitted` |
| `case_created` | Case opened | dedicated | `vince_vulnerabilitycase.created` |
| `triage_completed` | Triage disposition of the originating CR | **derived** | earliest `vince_action.date` of a `vince_followup` on the CR ticket that either has `new_status IN (3,4)` (Resolved/Closed) **or** carries a `vince_ticketchange` with `field='Status'` and `new_value IN ('Resolved','Closed')` — see caveats |
| `first_vendor_notified` | First vendor contacted | dedicated | `MIN(vince_vulnerablevendor.contact_date)` for the case |
| `first_vendor_added` | First vendor added to case | dedicated | `MIN(vince_vulnerablevendor.added_to_case)` for the case |
| `vulnote_drafted` | Vul note draft started | dedicated | `vince_vulnote.created` (auto_now_add; OneToOne per case) |
| `vulnote_approved` | Vul note approved | **derived** | earliest `vince_vulnotereview.date_complete` where `complete AND approve`, joined review→revision→note |
| `vulnote_approved_flag` | Is the note approved now? | dedicated (bool) | `vince_vulnote.approved` |
| `vulnote_shared` | Vul note shared with vendors | dedicated | `vince_vulnote.date_shared` |
| `vulnote_published` | Vul note published | dedicated | `vince_vulnote.date_published` |
| `case_closed` | Case set Inactive | **derived** | latest `vince_action.date` of a `vince_caseaction` with `action_type=1` and either `new_status=2` (rows written after the coordination-metrics change) or, for older rows, a `title` matching `% changed status of case from % to Inactive`; NULL unless `case_status=2` (a reopened case is not closed) — see caveats |
| `public_target` | Planned public/disclosure date | dedicated | `vince_vulnerabilitycase.due_date` ("Estimated Public Date"). The **current** value only: VINCE keeps no history of it (editing the case logs just "Edited Case Details"), so embargo extensions can't be seen and an extended case published by its new date reads as on time |
| `public_date` | Recorded public date | dedicated | `vince_vulnerabilitycase.publicdate` |
| `team_id` / `team_name` | Team that owns the case (0117) | dedicated | `vince_vulnerabilitycase.team_owner_id` → `auth_group.name`; NULL if unset |

Reference columns also exposed: `case_id`, `vuid`, `case_status`
(1=Active, 2=Inactive), `case_request_ticket_id`.

### `reporting_case_vendor_milestones` (each vendor in each case; 0117)

| View column | Milestone | Kind | Source (VINCE) |
|---|---|---|---|
| `vendor_added` | Vendor added to the case | dedicated | `vince_vulnerablevendor.added_to_case` |
| `vendor_notified` | Vendor contacted ("Vendor Notified") | dedicated | `vince_vulnerablevendor.contact_date` |
| `vendor_first_viewed` | Vendor first viewed the case in VINCE Comm ("Vendor Aware") | **derived** | earliest `vince_action.date` of a `vince_caseaction` with `action_type=7` ("Vendor Viewed") and `vendor_id` = this row — see caveats |
| `vendor_first_status` | Vendor's first status recorded, any value, **any channel** ("Vendor Responded") | dedicated | `MIN(vince_vendorstatus.date_added)` over this vendor's statuses (any vulnerability of the case) — see caveats |
| `vendor_first_status_comm` | Vendor's first status entered **in VINCE Comm** ("Vendor Responded via VINCE Comm") | **derived** | earliest `vince_action.date` of a `vince_caseaction` with `action_type=4` ("Status Change") and `vendor_id` = this row — see caveats |

Reference columns: `case_vendor_id` (the `vince_vulnerablevendor.id`: this
vendor in this case), `case_id`, `vuid`, `team_id`, `team_name` (as in the case
view), `vendor_contact_id` (`vince_contact.id`: the same vendor across cases),
`vendor_name` (`vince_contact.vendor_name`, falling back to
`vince_vulnerablevendor.vendor`), `vendor_deleted`
(`vince_vulnerablevendor.deleted`; see caveats).

### `reporting_open_items` (each open ticket and active case; 0119)

One row per **open ticket** of any kind, in any queue (status Open 1,
Reopened 2, In progress 6), and per **active case** (status 1). Used for
"no coordinator action for a week" counts.

| View column | Meaning | Source (VINCE) |
|---|---|---|
| `item_type` / `item_id` | `'ticket'` (`vince_ticket.id`) or `'case'` (`vince_vulnerabilitycase.id`) | |
| `team_id` / `team_name` | Ticket: its queue's team. Case: `team_owner` | as in the other views |
| `status` | Current status | `vince_ticket.status` / `vince_vulnerabilitycase.status` |
| `created` | Created | `vince_ticket.created` / `vince_vulnerabilitycase.created` |
| `is_case_request` | The ticket is a case request (always FALSE for cases) | a `vince_caserequest` row exists |
| `assigned_to_active_user` | Ticket assigned to an active user (always FALSE for cases) | as in the triage view |
| `last_coordinator_action` | Latest action by a VINCE Track account; NULL if none ever | **derived**: tickets: `MAX(vince_action.date)` of its follow-ups with `user_id` set; cases: the later of its case actions with `user_id` set and the follow-ups with `user_id` set on tickets linked to it (`vince_ticket.case_id`) |

## Intervals METRON computes (first cut)

All are `end - start` over the columns above; null when either endpoint is null.

From `reporting_caserequest_triage` (all incoming reports):

- **Received → assigned** (0120; "time to assignment", the coordinators'
  sense of triage): `date_submitted → first_assigned`
- **Triage duration** (submitted → disposition), for every report regardless of
  outcome: `date_submitted → triage_completed`. Slice by `close_reason_label` /
  `became_case` to compare accepted vs declined vs forwarded, and by
  `request_type` for VRF vs GOV. Rows with null `triage_completed` are still in
  triage (useful for "age of open triage queue").

From `reporting_case_milestones` (accepted reports):

- **Received → case opened** (triage-to-accept): `date_submitted → case_created`
- **Assigned → case opened**, reports NOT moved to another team (0120):
  `first_assigned → case_created`, for requests first assigned before their
  case was opened (shown alongside received → case opened while
  coordinators decide which to keep)
- **Reached the owning team → case opened**, reports moved to another team
  (0120): `last_team_transfer_before_case → case_created`; and within it,
  reached the team → assigned (`first_assigned_after_transfer`)
- **Moved vs not moved** (0120): how many reports, and cases opened from
  reports, came to their team by a transfer (`team_transfers > 0`, or
  `last_team_transfer_before_case` set for cases)
- **Case opened → first vendor notified**: `case_created → first_vendor_notified`
- **Case opened → vul note drafted**: `case_created → vulnote_drafted`
- **Drafted → published**: `vulnote_drafted → vulnote_published`
- **End-to-end**: `date_submitted → vulnote_published` (only cases that have a vul note)
- **Disclosure adherence** (target-vs-actual, not elapsed): `public_date − public_target` (negative = early, positive = slipped)

From `reporting_case_vendor_milestones` (per vendor; each also available per
case by taking the case's earliest vendor):

- **Case opened → vendor notified**: `case_created → vendor_notified` (join on `case_id`)
- **Vendor notified → vendor aware**: `vendor_notified → vendor_first_viewed`
- **Vendor aware → vendor responded**: `vendor_first_viewed → vendor_first_status`
- **Vendor notified → vendor responded**: `vendor_notified → vendor_first_status`
- The same two with `vendor_first_status_comm` for responses via VINCE Comm only.

"Public aware" is `vulnote_published` in the case view: `VulNote.date_published`
is set on the *first* publish only (republishing updates
`date_last_published`), so it is the same moment as the case's first
`action_type=9` ("Publish Vul Note") action.

## Reopen semantics (decided)

The views always report **current** VINCE state; a later reopen can change
what an earlier read saw. The two derived "end" milestones deliberately
differ:

- **`case_closed` is cleared by a reopen.** If a case is set Inactive and later
  reactivated, the earlier close is treated as a mistake: while the case is
  Active, `case_closed` is NULL. If it is closed again, the *latest* close is
  used.
- **`triage_completed` is NOT cleared by a reopen.** Once a case-request
  ticket has first reached Resolved/Closed, triage is complete and stays
  complete, even if the ticket is later reopened. The *earliest* close is
  used, and the ticket's current status is ignored.

## METRON storage model (decided)

METRON keeps **append-only, read-time-stamped snapshots** ("what METRON saw,
and when"): each run stores its results as a new snapshot tagged with the
read time, and past snapshots are never modified. Current-state reports come
from the latest snapshot; historical ("as of") reports come from older ones.
So a case read as closed on one run and reopened before the next stays
recorded as closed *in the earlier snapshot*, while current reports show it
open with no close date. Every report must state whether it is current-state
or as-of-a-date.

## Schema facts that shaped the view (verified against `vince/models.py`)

These are the non-obvious bits; re-verify if VINCE models change.

- No `db_table` overrides in `vince/models.py`; app label `vince` → tables are
  `vince_<model>`.
- **`CaseRequest` is multi-table inheritance of `Ticket`.** The CR's fields
  (`date_submitted`, …) live in `vince_caserequest`, keyed by
  `ticket_ptr_id` = the `vince_ticket.id`. `VulnerabilityCase.case_request_id`
  references `vince_ticket.id`, so the join is
  `vince_caserequest.ticket_ptr_id = vince_vulnerabilitycase.case_request_id`.
- **`Action` is a concrete model; `FollowUp` and `CaseAction` are MTI children.**
  The event timestamp `date` and `new_status` live in **`vince_action`**, not in
  the child tables. Join children to the parent via `action_ptr_id`.
- **`VulNoteReview.vulnote` FKs a `VulNoteRevision`, not a `VulNote`** (field is
  confusingly named). Path to the note is review → revision (`vulnote_id` →
  `vince_vulnoterevision`) → note (`vulnote_id` → `vince_vulnote`).
- `VulNote.case` is OneToOne → at most one note per case.

## Rules for future VINCE schema changes

- **The views lock the columns they read.** Postgres refuses to change the
  type of (`ALTER COLUMN ... TYPE`) or drop a column that a view depends on
  (*"cannot alter type of a column used by a view or rule"*). A future VINCE
  migration that does this to any column these views use (e.g.
  `vince_ticket.status`, `vince_action.title`, `vince_caserequest.date_submitted`)
  will fail, both on devtest and on prod, until it **drops the views first and
  recreates them afterwards** (a new migration with the updated view SQL).
  Adding columns, adding indexes, and renaming columns are fine: a view follows
  a renamed column automatically, but its SQL in the migration then goes stale.
- **Default DB only.** `BigVinceRouter.allow_migrate` allows every app on every
  DB, and the EB postdeploy hook migrates `default`, `vincecomm` and
  `vincepub`. Migration 0116 therefore guards on the connection alias and only
  creates the views on `default`; on the other DBs it is recorded as applied
  but does nothing. Any later migration that redefines these views must keep
  the same guard (0117 reuses 0116's).
- **Changing a view: add columns at the end only.** `CREATE OR REPLACE VIEW`
  keeps existing grants and readers, but Postgres only allows it if the
  existing columns keep their names, order and types; new columns go last
  (as 0117 does). Anything else means drop + recreate, which drops the grants
  to `metron_ro`; re-grant by hand afterwards (as after a 0117 rollback).
- **`metron_ro` access is managed by hand, not by migrations.** The role and
  its grants exist only on the prod Track DB (primary; the replica copies
  them), created with `psql` when 0116 shipped. VINCE's code never refers to
  it. Each new view needs one manual `GRANT SELECT ON <view> TO metron_ro;`
  after the deploy; until then METRON gets "permission denied" on that view
  (VINCE itself is unaffected). For 0117:
  `GRANT SELECT ON reporting_case_vendor_milestones TO metron_ro;`

## Known caveats

- `last_coordinator_action` — "coordinator" means a VINCE **Track** account
  (`vince_action.user_id` set). Coordinators' actions in Track record them as
  the user; their emails and VINCE Comm replies are matched to their Track
  account by email (`vince/lib.py`, `vince/mailer.py`). Vendor views,
  vendor statuses and emails, and system actions (reminders) have no user, so
  they don't count. Edits to a ticket's fields that log no follow-up aren't
  seen; actions by a since-deleted user lose their user (`SET_NULL`) and stop
  counting. This is deliberately NOT `modified`, which changes on any activity,
  including a vendor merely viewing a case.

- `triage_completed` — VINCE closes a CR ticket by two code paths that log it
  differently, so the view accepts either signal:
  - manual resolve/close (`vince/ticket_update.py`, mostly declines) sets
    `vince_action.new_status`;
  - accept-and-open-case (`vince/forms.py`, the CR close in case creation)
    does **not** set `new_status`; it only writes a `vince_ticketchange` row
    (`field='Status'`, `new_value='Closed'`).
  The `ticketchange` match compares against **display labels** ("Status",
  "Resolved", "Closed"), so it would break if those labels were renamed or
  translated. If a status was changed by a script/migration with no follow-up
  at all, this is null (undercount). Null also simply means "still in triage"
  for open reports — distinguish the two via `ticket_status`.
- `case_closed` — the only place a case is set Inactive (`UpdateCaseView`,
  `vince/views.py`) logs a `CaseAction` with `action_type=1` ("VinceTrack").
  Since the coordination-metrics change it sets `new_status` on genuine status
  changes (not on comment-only posts); rows written before that have **no**
  `new_status`; `action_type=4` ("Status Change") is used for
  *vendor* status changes, not case status. For those legacy rows the view falls back to the
  generated **title text** (`"<user> changed status of case from Active to
  Inactive"`). Fragile for legacy rows only: rewording that f-string
  would not affect new rows, but past history depends on the existing wording.
  It is reported only while `case_status=2`, using the latest such change, so
  a case that was reopened shows NULL. Cases imported as Inactive
  (`importvuldata`) have no such action and show NULL.
- `close_reason` defaults to `2` ("Task Complete") on open tickets, so it is
  **not** a reliable disposition until `ticket_status` is Resolved(3)/Closed(4).
  METRON must gate on `ticket_status` before trusting
  `close_reason`/`close_reason_label`.
- `became_case`/`case_id` use EXISTS/MIN so the triage view stays one-row-per-CR
  even in the unusual case of more than one `VulnerabilityCase` pointing at the
  same CR ticket.
- `first_vendor_notified` does **not** exclude `vince_vulnerablevendor.deleted`
  rows (a vendor removed post-publish was still notified at the time). Revisit
  if that interpretation is wrong.
- `vendor_first_viewed` — logged by VINCE Comm's view tracking
  (`vince/lib.py`, the "viewed case" action) when a vendor user opens the
  case. Type 7 actions *without* a vendor (participant views, "Artifact added
  from VinceComm") are excluded. NULL = never viewed (or viewed before that
  logging existed). Being added to/notified about a case is not "aware".
- "Vendor Responded" (decided 2026-11-12): **any status, of any
  value, entered by anyone** counts: "Not Affected" is a response, and so is
  a status a coordinator records after the vendor replied by email. Hence
  "Vendor Responded", not "Vendor Confirmed".
- `vendor_first_status` — `vince_vendorstatus.date_added` (default now) is
  set when a vendor's status on a vulnerability is first created, from either
  side: VINCE Comm (`update_vendor_status`, `vince/lib.py`) or Track
  (`EditVendorStatusView` → `update_status`, and `VendorVulStatement`, which
  creates an "Unknown" status when a coordinator records only a statement;
  `vince/views.py`). Later updates don't change it (`update_or_create` leaves
  it out of `defaults`). It can't tell *who* entered the first status
  (`vince_vendorstatus.user` is the last editor). Imported legacy cases
  (`importvuldata`) carry a backdated `date_added`; they predate METRON's
  scope.
- `vendor_first_status_comm` — `action_type=4` with the vendor set is logged
  (`action_vendor_update_status`, `vince/lib.py`) **only** when a status
  arrives from VINCE Comm; Track-side status entry logs no `CaseAction` (so
  the case activity log doesn't show it either; that should be fixed
  eventually, ideally aligned with CSAF's "involvements" model). If Track
  starts logging type 4 too, this column's meaning changes: log coordinator
  entries distinguishably.
- `vendor_deleted` — removing a vendor from a case (`vince/views.py`) either
  sets `vince_vulnerablevendor.deleted` or deletes the row outright:
  - "Remove vendor" with confirmation (one or all): **deleted flag** if the
    vendor had been notified (`contact_date` set), otherwise row deleted;
  - the trash icon on the notify-vendors list (`RemoveVendorFromCase`):
    **deleted flag** if the case is published or has a public date,
    otherwise row deleted, *even if the vendor was notified*.
  (The field's help text, "only true if removed after the vulnote was
  published", is out of date.) Flagged vendors took part, so their rows are
  kept (as `first_vendor_notified` also counts them); METRON decides per
  metric whether to exclude them. A deleted row takes its view/status actions
  with it (`CaseAction.vendor` is `on_delete=CASCADE`), so a notified vendor
  removed via the trash icon before publication vanishes without trace: a
  small undercount nothing downstream can recover.
- History coverage: vendor views have been logged as `action_type=7` with
  the vendor since before go-live (they were type 6 until early 2020), and
  vendor statuses as `action_type=4` since 2019, so both cover all of
  METRON's scope (cases from 2020-06-01).
- **"Triage" means two different things; don't conflate them.** VINCE's
  *triage page* (`TriageView`, `vince/views.py`) lists tickets in the team's
  queues that are **Open or Reopened and not assigned to an active user**: a
  ticket leaves triage when someone takes it, even if it stays open for
  months. `triage_completed` is something else: the case request's first
  Resolved/Closed, i.e. its **disposition** (accepted, declined, forwarded,
  ...). So METRON reports "waiting for triage" with the triage page's rule
  (`ticket_status` 1/2 and not `assigned_to_active_user`), and labels
  `date_submitted → triage_completed` "received → disposition". Two smaller
  differences from the page: METRON counts only case requests (the page shows
  every ticket type in the team's queues), and "In progress" (6) tickets are
  never on the page even when nobody owns them (on prod in 2026-11 several had
  sat that way for months; METRON shows them separately).
- `first_assigned` (0120) is reconstructed from follow-up **titles**, as no
  field records assignment times. `ticket_update.update_ticket` titles an
  assignment `Assigned to <user>` / `Auto Assigned to <user>` (plus
  ` and <status>` if the status changed in the same step); a coordinator who
  enters a CR by hand (`CreateCaseRequestForm`) is assigned it at creation
  and the `Ticket Opened` follow-up carries them as user (web-form CRs have
  none). Deliberately NOT counted: closing an UNASSIGNED ticket makes the
  closer its owner (an `Owner` TicketChange on a follow-up titled just
  `Closed` / `Resolved`), a side effect of closing rather than someone taking
  the report. Opening a case from a CR closes it without assigning it, so a
  CR nobody took before its case has no assignment to measure from. On prod
  (checked 2026-12-01): of 3576 cases opened from CRs since 2020-06-01, 2132
  had an assignment first, falling from 89% of 2021's cases to 50% of 2026's.
  Of the 1444 without, 464 had been moved to another team ("Ticket
  re-assigned to team ..."), which CLEARS the owner and reopens the CR in the
  new team's queue; the rest were opened as cases straight from the
  unassigned CR. Only 68 had an `Owner` change at all (closing while
  unassigned), so no assignment path is being missed. Assignments made
  without a follow-up are not seen. Unassigning later doesn't clear the value. If those titles' wording
  ever changes, this column must change with it.
- The team-transfer columns (0120) count only **"Move to another team"**
  (`AssignTicketNewTeam`, `vince/views.py`), which logs `Ticket re-assigned
  to team <team>` (and, if a reason is given, a `Transfer reason`
  follow-up). For a CR it moves the ticket to the new team's queue, sets it
  Open and **clears its owner**, so the receiving team starts from an
  unassigned report, and `first_assigned` may be the PREVIOUS team's
  assignment (hence `first_assigned_after_transfer`). Changing the queue on
  the **Edit Ticket** page (`EditTicketView`) logs nothing at all, so a
  report moved that way looks never transferred; across teams that needs
  write access to the other team's queue, so it is probably rare, but it
  can't be measured.
- `team_id` on the triage view comes from the CR ticket's **queue**, i.e.
  the queue the report is in now; moving a ticket to another team's queue
  moves the report to that team.
- Several source timestamps are `default=timezone.now` (overridable), not
  `auto_now_add`; imported/migrated rows may carry non-event times.
- `modified` columns are never used as milestones (they move on any edit).

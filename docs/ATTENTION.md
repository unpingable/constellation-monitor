# Operator attention evaluator

`constellation-attention` decides when a person should be told that a
Constellation component needs attention, and asks NQ to tell them. It answers
Cartography issue #20 (who evaluates the beta alert registry) for the rules
whose inputs exist today.

**Minimum NQ: 0.2.2.** Every intent carries `response_class`, which NQ
0.2.2 introduced. NQ 0.2.1 parses intents with unknown fields refused, so it
refuses every intent from this build before custody: nothing would be
delivered. Do not install the evaluator against an NQ older than 0.2.2.

**`remediation-journal-critical` needs NQ to carry its anchor.** NQ refuses
a v2 (PagerDuty) submission whose rule is not in its closed anchor set (the
17 Cartography anchors through at least NQ 0.2.6), before custody. Until NQ
adds `remediation-journal-critical` to that set, this rule's notice copy
reaches the notice route but its page is refused at every attempt
(`command_error`, retried each pass, exit 3).

## Boundary

The evaluator consumes qualified, current product state and produces
notification intents. Nothing else.

- It is **not evidence authority.** It reads status objects, NQ's status
  export, the Nightshift observation store and NQ saved-check results as their
  owners publish them. It never admits, signs, repairs or re-derives evidence.
- It is **not observation authority.** It does not probe hosts, units, files or
  endpoints. When an input cannot be read it says so
  (`evaluator-input-unavailable`) and holds every condition whose evidence
  that input no longer carries.
- It is **not execution authority.** A notification grants no permission and
  triggers no action. Nothing here restarts, silences or reconciles anything.
- It is **not a policy language or rules engine.** The registry below is
  compiled in and versioned (`constellation.attention_registry.v8`).
  Configuration may enable or disable a rule, change its one threshold, and
  move a page rule down to `notice` (never another rule up to `page`). There are no
  user-defined rules, expressions or plugins.
- **Delivery is NQ's job.** The evaluator writes a canonical intent file and
  runs `nq notification submit` (or `resubmit`, or `deliver-local` for a
  `local_file` route), then records NQ's answer. It never talks to Slack,
  Discord or PagerDuty, never reads route secrets, and stores none.
- It never reads Classic NQ (`/opt/notquery`).

## Registry

Bounds are defaults; `threshold_seconds` overrides the one threshold. For
*persistence* rules the threshold is how long the underlying state must
persist; for *age* rules it is the age a source timestamp must exceed, after
which the condition must persist a further fixed time. Runbook anchors marked
(C) are in Cartography `architecture/beta-observability/docs/RUNBOOKS.md`;
anchors marked (M) are below in this document.

| Rule | Class (default) | Response class | Bound | Component | Target class | Input | Runbook | Operator response |
|---|---|---|---|---|---|---|---|---|
| `host-posture-unknown` | page | page | persists 600 s | `host_posture` | publication-root label | host-posture `CURRENT` of projection `operator-filesystem-capacity`: `aggregate_state` unknown, or `fresh_until` passed | (C) `host-posture-unknown` | Follow the runner's refusal code; re-enroll on digest mismatch. |
| `host-disk` (v4) | notice | attention | persists 900 s | `host_posture` | publication-root label, or the NQ filesystem watcher's instance id (e.g. `fs-zonestorage`) | host-posture `CURRENT`: current and `aggregate_state` degraded or worse; or NQ: newest `nq.host_filesystem_capacity` version 1 evaluation of a non-stale watcher reports `filesystem_capacity_pressure` present | (C) `host-disk` | Ordinary host operations; check NQ store, host-posture state root, Nightshift stores, Classic backups. |
| `nq-no-fresh-acquisition` | page | page | age 600 s, then persists 300 s | `nq` | publication-root label | host-posture `CURRENT`: `generated_at_unix_ms` | (C) `nq-no-fresh-acquisition` | Read the runner journal for `acquisition_refused`; start a stopped runner and watch two occurrences. |
| `service-down` (v2) | page | page | persists 180 s | `service` | unit name, e.g. `nqd.service` | NQ status input: newest `nq.systemd_unit` version 2 evaluation of a non-stale watcher reports `systemd_unit_not_active` present | (C) `service-down` | `systemctl status <unit>`; restart if failed; read preflight errors. |
| `memory-pressure` (v2) | notice | attention | persists 600 s | `host_posture` | none | NQ status input: newest `nq.host_memory` version 1 evaluation of a non-stale watcher reports `memory_pressure_stall` present | (M) [`memory-pressure`](#memory-pressure) | Check PSI and the largest resident processes. |
| `io-pressure` (v2) | notice | attention | persists 600 s | `host_posture` | none | NQ status input: newest `nq.host_io` version 1 evaluation of a non-stale watcher reports `io_pressure_stall` present | (M) [`io-pressure`](#io-pressure) | Check PSI, SQLite write-ahead logs and processes in D state. |
| `nightshift-recurrence-missing` | page | page | age 1800 s, then persists 300 s | `nightshift` | Nightshift input label | Nightshift store: newest `canonical_observation_cycles.updated_at` with `status = 'closed'` | (C) `nightshift-recurrence-missing` | Check `nightshift-*` timers; slow ticks see `nightshift-cycle-slow`. |
| `sqlite-health` | notice | attention | persists 600 s | `nq` | saved-check reference | one `nq saved-check evaluate` document per reference: current `outcome` failed | (M) [`sqlite-health`](#sqlite-health) | Inspect the retained result and the named SQLite file. |
| `metric-alert-firing` | notice | attention | persists 60 s | `host_posture` | alert name as a token, e.g. `host-swap-exhausted` | metric alerts input: a vmalert alerting rule labelled `attention: "true"` whose state is `firing` | (M) [`metric-alert-firing`](#metric-alert-firing) | Open the alert in vmalert; the notice carries the alert's own summary per instance. An observation, not qualified evidence: inspect the host before acting. |
| `service-endpoint-unavailable` | notice | attention | persists 60 s | `service` | declared service | metric alerts input: a verified endpoint mode reports a measured failure | (M) [`service-endpoint-unavailable`](#service-endpoint-unavailable) | Compare the alert's probe modes and timestamps to the selected site policy. |
| `remediation-journal-critical` | page | page | persists 600 s | `service` | `remediation-consumer` | estate input: the `remediation-consumer` row's concern `remediation.journal.generations-critical` is `ABSENT` (15 or more sealed journal segments; the consumer refuses at 16); missing row, any other state or a stale document is unknown | (M) [`remediation-journal-critical`](#remediation-journal-critical) | Take sealed segments into custody, oldest first. |
| `evaluator-input-unavailable` (v3) | notice | attention | persists 300 s | the input's (`host_posture`, `nq`, `nightshift`) | `{input label}.{fault class}` | the evaluator's own read of each configured input, and its admission of each metric-alert definition | (M) [`evaluator-input-unavailable`](#evaluator-input-unavailable) | Read `report.json`; fix the path, permission or producing timer. |
| `docket-unsettled` | page | page | age 3600 s, then 300 s | `docket` | — | disabled: input not deployed | (C) `docket-unsettled` | — |
| `ag-executor-unavailable` | page | page | persists 300 s | `ag` | — | disabled: input not deployed | (C) `ag-executor-unavailable` | — |

The response class is the registry's page eligibility, explicit per rule
and closed (`informational`, `attention`, `page`; no rule is informational
today). Only the seven `page` rules can reach a PagerDuty route; configuration
may move a page rule down to `notice` but never moves another rule up, so
`[rules.host-disk] class = "page"` is refused. NQ 0.2.1's v2 contract
accepts 17 Cartography anchors (`host-disk` among them); `memory-pressure`,
`io-pressure`, `sqlite-health` and `evaluator-input-unavailable` are not
anchors at all. `remediation-journal-critical` is the evaluator's 18th
page-capable anchor and needs an NQ that carries it (see the top of this
document).
`host-disk` version 2 added NQ filesystem watchers; version 3 made it
attention-only. Registry v8 adds status-export collection-outcome precedence:
`host-disk` is version 4, `service-down`, `memory-pressure` and `io-pressure`
are version 2, and `evaluator-input-unavailable` is version 3. The latter
already gained the `rejected` class in version 2 (registry v6).
This changes the effective policy digest and intent details, but preserves
condition IDs, incident references, active state and confirmation intervals.
Retain `state.json` across the binary update; do not reset active incidents.

The collection-outcome check does not refresh or reinterpret an evaluation's
support interval. The existing default 180 s watcher liveness budget is not
proof of a profile's current support (IO and memory have a 120 s reliance
bound). Current-validity handling beyond failed-attempt precedence remains
unestablished; a fresh export timestamp alone establishes no new evaluation.

### Classification

Generated from the registry (`constellation-attention rules` prints the
same `response_class`, `operator_action` and `escalation_reason`).

| Rule | Informational | Attention | Page | Escalation/persistence condition | Operator action |
|---|---|---|---|---|---|
| `host-posture-unknown` | condition row in `report.json` from first observation | notice copy of the page (`response_class: page`); a configuration-removal resolve (`attention`) | trigger and resolve on `page_route` (v2) once it persists 600 s | Unknown or stale for more than 600 s: the projection has stopped saying anything about disk pressure, so a full disk would go unseen. | Read the runner's refusal code in its journal and fix the cause it names (re-enroll on digest mismatch); the projection cannot recover by itself. |
| `host-disk` | condition row in `report.json` from first observation | trigger and resolve on `notice_route` (v1, `attention`) once it persists 900 s | never (not page-eligible) | persists 900 s; persistence never escalates it to a page | Ordinary host operations: check the NQ store, host-posture state root, Nightshift stores and Classic backups first. |
| `nq-no-fresh-acquisition` | condition row in `report.json` from first observation | notice copy of the page (`response_class: page`); a configuration-removal resolve (`attention`) | trigger and resolve on `page_route` (v2) once it is older than 600 s, then persists 300 s | No status object generated for more than 600 s, then 300 s more: the host-posture runner has stopped and nothing is being observed. | Read the runner journal for acquisition_refused; if the runner is down start it and watch two occurrences. |
| `service-down` (v2) | condition row in `report.json` from first observation | notice copy of the page (`response_class: page`); a configuration-removal resolve (`attention`) | trigger and resolve on `page_route` (v2) once it persists 180 s | The unit is not active for more than 180 s: past a restart or reload window, the service is down until someone acts. | systemctl status <unit>; restart it if failed; if it refuses to start read its preflight and identity errors. |
| `memory-pressure` (v2) | condition row in `report.json` from first observation | trigger and resolve on `notice_route` (v1, `attention`) once it persists 600 s | never (not page-eligible) | persists 600 s; persistence never escalates it to a page | Check PSI (/proc/pressure/memory) and the largest resident processes; this is stall pressure, not memory used. |
| `io-pressure` (v2) | condition row in `report.json` from first observation | trigger and resolve on `notice_route` (v1, `attention`) once it persists 600 s | never (not page-eligible) | persists 600 s; persistence never escalates it to a page | Check PSI (/proc/pressure/io), the SQLite write-ahead logs under /var/lib and the processes in D state; this is full-stall share, not throughput. |
| `nightshift-recurrence-missing` | condition row in `report.json` from first observation | notice copy of the page (`response_class: page`); a configuration-removal resolve (`attention`) | trigger and resolve on `page_route` (v2) once it is older than 1800 s, then persists 300 s | No closed observation cycle for more than 1800 s, then 300 s more: the recurring observation has stopped and evidence is going stale. | systemctl list-timers 'nightshift-*'; start an inactive timer; slow ticks see nightshift-cycle-slow. |
| `sqlite-health` | condition row in `report.json` from first observation | trigger and resolve on `notice_route` (v1, `attention`) once it persists 600 s | never (not page-eligible) | persists 600 s; persistence never escalates it to a page | Inspect the saved check's retained result (nq saved-check result) and the named SQLite file; do not edit the store. |
| `remediation-journal-critical` | condition row in `report.json` from first observation | notice copy of the page (`response_class: page`); a configuration-removal resolve (`attention`) | trigger and resolve on `page_route` (v2) once it persists 600 s | 15 or more sealed journal segments for more than 600 s: the consumer refuses at 16, and then bounded remediation stops until someone acts. | Take sealed journal segments of the remediation consumer into custody, oldest first, as its segment custody procedure says; one more seal and it refuses every pass. |
| `evaluator-input-unavailable` | condition row in `report.json` from first observation | trigger and resolve on `notice_route` (v1, `attention`) once it persists 300 s | never (not page-eligible) | persists 300 s; persistence never escalates it to a page | Read report.json for the input's error; fix permissions, paths or the producing timer. Rules fed by the input hold their state meanwhile. |
| `docket-unsettled` (disabled: input not deployed) | condition row in `report.json` from first observation | notice copy of the page (`response_class: page`); a configuration-removal resolve (`attention`) | trigger and resolve on `page_route` (v2) once it is older than 3600 s, then persists 300 s | The oldest accepted governed-loop attempt is older than 3600 s, then 300 s more: work is stuck unsettled. | Determine whether the executor is available or the observer never reported, then follow the Docket reconciliation procedure. |
| `ag-executor-unavailable` (disabled: input not deployed) | condition row in `report.json` from first observation | notice copy of the page (`response_class: page`); a configuration-removal resolve (`attention`) | trigger and resolve on `page_route` (v2) once it persists 300 s | AG effectd not ready for more than 300 s: governed actions cannot execute. | Check the ag-effectd unit; restart it only on a crash; an intentional stop is acknowledged for its declared window. |

`constellation-attention rules` prints the registry with versions.

## Inputs the evaluator can interpret

An input is `ok` only when everything it carries for these rules is
recognised. Otherwise it is `not_current` or `unavailable`, and a condition
whose evidence is missing or unrecognised is unknown (it holds) rather than
reading the gap as recovery. Lineages of the same input that are recognised
and current are still evaluated.

- Host posture: `CURRENT` must name projection `operator-filesystem-capacity`
  at a known generation (`filesystem-capacity-v1`). Memory, load, unit and
  inode producers write the same `status_artifact.v1` schema; any other
  projection or generation is `unavailable` with the reason.
- NQ status input: every evaluation of profile `nq.systemd_unit`,
  `nq.host_memory` or `nq.host_filesystem_capacity`, or of condition
  `systemd_unit_not_active`, `memory_pressure_stall` or
  `filesystem_capacity_pressure`, must be exactly `nq.systemd_unit` version
  2, `nq.host_memory` version 1 or `nq.host_filesystem_capacity` version 1
  with its condition, with an evaluation envelope and a valid
  `evaluated_at`. An unrecognised profile id or version, or an evaluation
  that cannot be parsed, makes the input `not_current`. Evaluations of other
  profiles feed no rule and are ignored. A filesystem watcher's instance id
  is the `host-disk` target class; its threshold is NQ's compiled detector
  (available space at or below 10 % of non-reserved capacity, i.e. about
  90 % used), not the evaluator's.
- Metric alerts input: the `constellation.metric_alerts/v1` document that
  `metric-alerts-collect.py` writes from vmalert's `/api/v1/rules`. Only
  rules labelled `attention: "true"` are evaluated; the document's
  `generated_at` must be within `max_age_seconds` and each rule's
  `last_evaluation` within `max_evaluation_age_seconds` of it, the rule's
  health must be `ok`, and the effective policy identity must be the declared
  one. Each opted-in definition is admitted on its own: one whose condition
  target cannot be derived is rejected alone (`rejected`) and the input stays
  `ok` for the rest. See [Metric alerts](#metric-alerts-vmalert-as-an-input).

### NQ status sources

`[inputs.nq_status] source` chooses how the evaluations are read. Both give
the same lineages and fault classes; their available liveness and collection
outcome evidence differ as described below.

- `status_export` (default): `command` is the full argv of `nq --json status
  export` (or `path` names a file a timer writes). Liveness is each watcher
  instance's last collection attempt (`observed_at`). A fresh attempt is not
  proof of an admitted report: the instance must carry one of NQ's admitted
  state/code pairs: `healthy`/`report_complete`, `degraded`/`report_partial`,
  or `failed`/`report_failed`. Missing or other outcomes make that watcher's
  condition `Unknown` and the input `not_current` (`indeterminate`), even
  when an older evaluation says absent. Repeated failed attempts cannot
  confirm recovery or resolve an active condition. Admitted partial/failed
  reports retain NQ's detector judgment; coarse health is not the detector.
  `status export` walks the
  whole evaluation history (nq#20): on the reference host ops store it takes 26 s
  alone and 60–90 s under contention, so use it only for small stores.
- `evaluation_history`: `command` is the nq argv up to and including
  `--json` (for example `["/usr/bin/nq", "--config",
  "/etc/nq/nqd-ops.toml", "--json"]`); the evaluator appends `evaluations
  export`. It first asks for `--limit 1` to learn the store-wide
  `through_sequence`, then reads the newest `window_records` evaluations
  (default 300, 50..=5000) with `--after max(0, through - window) --through
  through`, paged at NQ's 1000-row limit (about 0.2 s a page). Liveness is
  each instance's newest `evaluated_at` in the window. A page that is not
  `complete`, or whose `through_sequence` moved, makes the input
  `not_current` (`stale`). The identity is the page `schema`,
  `generated_at` and `through_sequence`. Size the window so it holds more
  than `stale_after_seconds` of every watcher's evaluations (the nqd spike
  recorded two to four evaluations per watcher a minute: with 4 watchers,
  300 records cover roughly 20 to 35 minutes); a watcher with no evaluation in the window has no
  lineage, and if its condition is open the input reports `unreported`.
  This API has no instance collection outcome; it retains evaluation-based
  liveness and does not apply the status-export outcome check.
  Use this mode for operated stores.

  **Watcher roster.** The window alone cannot show a watcher that stopped
  evaluating: once its records scroll out it would simply vanish. So every
  watcher instance ever seen in the window is remembered in `state.json`
  (`nq_watchers`, with its newest `evaluated_at`; it survives a relabel of
  the input). A remembered watcher missing from the window is `stale`
  measured from that remembered time, and stays stale until the operator
  lists it in `[inputs.nq_status] retired_instances = ["unit-old"]`, which
  also drops it from the roster. In both history and status-export modes,
  evaluations whose bounded `context.instance_id` exactly matches an entry
  are excluded before profile and lineage selection, including retained old
  evaluations. Retire a watcher only after removing it from NQ. To supervise
  it again, remove its retirement entry. Missing or malformed identities and
  undeclared watchers keep their ordinary validation and freshness checks.
  Input retirement does not establish recovery of an old open condition:
  explicitly retire its target with `retired_targets` as described below.
  Roster ids are at most 128 printable bytes (longer ids are reported
  `unrecognised` and not remembered), times are capped at the page's
  `generated_at`, an evaluation stamped more than 60 s after the page (a
  past forward clock step) counts as no liveness, and `reset-clock` clamps
  the roster like every other timestamp. **Rollback:** builds before
  bac0e1a refuse a `state.json` that contains `nq_watchers` (the state is
  read with unknown fields refused). Before rolling back, stop the timer and
  remove that field from the state file. `status_export` mode needs no roster: NQ's instance components
  keep `observed_at` for every configured watcher.

  **Ordering.** Per lineage the evaluation with the newest `evaluated_at`
  (full sub-second precision) wins. On an exact tie the later history
  record (higher sequence) wins. A later sequence with an earlier
  `evaluated_at` loses: the evaluator trusts NQ's evaluation time, not the
  append order.

  **Window sizing.** `window_records` must hold more than
  `stale_after_seconds` of every watcher's evaluations, or a live but quiet
  watcher reads as stale. Re-check it whenever watchers are added.

In both modes the snapshot's age and future skew are measured when the
source answered, not when the pass started, so a slow command (bounded by
`command_timeout_seconds`) is not read as a snapshot from the future. The
snapshot is current when it was generated at most `max_age_seconds` before,
and at most 60 s after, that moment.
- Saved checks: see [`sqlite-health`](#sqlite-health).

## Conditions and lifecycle

A condition's identity is NQ's derived dedup key:
`constellation:{site}:{component}:{rule}[:{target_class}]`. `site` and
`target_class` are bounded tokens (`[a-z0-9._-]`, 64 and 48 bytes) that must
not look like a digest, UUID, date, timestamp or bare number; the evaluator
applies NQ's own heuristic and refuses such labels in configuration. A unit
whose name maps to no bounded target class (a templated `@` unit, uppercase,
`\x2d` escapes, more than 48 bytes, or a date or long digit run in the name)
makes the NQ status input `not_current` with the unit named in its error, so
`evaluator-input-unavailable` tells the operator (fault class
`untargetable`); it is never skipped silently.

Each pass turns every input into one of three observations per condition:
**present**, **clear**, or **unknown** (input unreadable, not current,
indeterminate, refused, unrecognised, or a detector that cannot evaluate).
The state file keeps, per condition, `first_seen`, `last_seen`,
`clear_since`, `unknown_since`, `active`, `transition_at`, and the newest
intent per route role.

- Present: `first_seen` is set once. The condition becomes actionable only
  when it has persisted for longer than its bound, covered by present
  observations; then exactly one trigger is decided and `active` is set.
- Clear while not active: `first_seen` is reset. Presence below the bound is
  never notified, however often it recurs.
- Clear while active: the condition resolves exactly once after a clear
  confirmation interval of at least 120 s. Presence returning before a resolve
  is decided cancels that interval and sends no new transition. This is
  **within-episode clear confirmation**, not post-resolution flap control.
- Unknown: nothing changes. Legitimate unknown or refusal never notifies on its
  own; it reaches the operator through `host-posture-unknown` (for the
  projection) or `evaluator-input-unavailable` (for an input).
- Unknown runs: an unknown observation cannot itself trigger or resolve a
  condition. The implementation absorbs a short unknown run as sampling
  tolerance; it does not prove that every second was observed. At the next
definite observation
  after a run of unknown observations longer than 90 s (one 60 s pass
  interval plus timer jitter), the interval's start (`first_seen`, or
  `clear_since` while active) moves forward by the run's length. A bound is
  therefore decided only on present (or clear) observations, and a condition
  that is present whenever it can be observed still reaches it: cron.service
  down for two hours with NQ answering `cannot_evaluate` on 2 of every 6
  passes pages after about 240 s of observed presence. One unknown pass is
  absorbed without a shift. `constellation-attention rules` prints the
  threshold as `unknown_gap_seconds`; report rows show `unknown_since`.
- A condition the state remembers but no input reports is unknown, whether
  or not the input was current: absence is not recovery. If the condition is
  active and its input is otherwise current, the input is reported
  `not_current` ("open condition ... is no longer reported; recovery not
  observed") so `evaluator-input-unavailable` fires.
- A condition follows the label of the input that reports it, so an input
  can be relabelled without effect.
- Only an explicit configuration change ends a condition without observed
  recovery: the rule disabled, its input kind no longer configured, or, for
  rules keyed on the input label (host posture, Nightshift, saved checks,
  input notices), that label removed. NQ status conditions are keyed on the
  unit, so a missing NQ status label while the input kind is configured is
  an unobserved relabel, held as unknown. An active condition removed by
  configuration resolves at once, and the resolve says so.

Every resolve summary names its reason: `RESOLVE <id> [<class>]: underlying
state clear for at least 120 s.` after observed recovery, or `RESOLVE <id>
[<class>]: no longer evaluated; recovery not observed.` after a
configuration removal.

Per pass there is at most one intent per condition and route, all triggers
are submitted before any resolve, and a trigger and a resolve for the same
condition are never both decided. That is how the evaluator enforces NQ's
newest-only rule for `submit`, which NQ itself enforces only for `resubmit`.

`stable_event_id` is `{site}-{rule}[-{target_class}]-{action}-{unix_seconds}`
of the decision. `transition_id` is the event id of the transition and stays
fixed across retries.

### Recurrence and the meaning of flapping

Here **flapping** means repeated qualifying present/clear episodes for the same
condition, each capable of completing a trigger/resolve cycle. A short clear
interval inside an active episode is a separate confirmation-boundary case.
The current evaluator suppresses transitions for that short interval; it does
**not** detect, count, summarize or suppress flapping across resolved episodes.

| Observation sequence | Current decision |
|---|---|
| Inactive: present for at most its bound, then clear | No trigger; clear resets presence timing |
| Active: clear for less than 120 s, then present | No resolve or new trigger; clear confirmation restarts |
| Active: clear at a pass with at least 120 s confirmation | Resolve; `active` becomes false and `first_seen` is cleared |
| Inactive after resolve: present again | A new presence interval starts immediately, with no cooldown |
| New presence reaches exactly the persistence bound | No trigger: the comparison is strictly `>` |
| New presence exceeds the bound | New trigger and event identity, same condition/dedup identity |
| Repeated completed episodes | The same rules repeat indefinitely; no cross-episode churn counter |

For a 300 s input-notice bound, resolve at 10:53 followed by stale returning at
10:53:59 produces another trigger at 10:59:00 (`Persisted 301 s`). This is an
illustrative deterministic reproduction of the reported timing, not a readback
of a production occurrence. An observed-clear resolve establishes recovery
of the monitored input for the evaluated scope; it does not establish repair
of the underlying application. Configuration removal is not observed recovery.

Settled inactive conditions and their unreferenced intent files are pruned.
Even if a resolve is retained for delivery work, its presence timer is reset
and it supplies no cooldown. Each invocation loads persisted state, so a
process restart neither adds nor removes this policy. Reports retain the raw
observation on each pass, including present below bound and unknown while
active. The latest report/state is not a retained archive of every episode.

Delivery retry spacing (900 s for notice retries, 120 s for page resubmission)
is not retrigger hysteresis. Retained failed resolves can be replaced by a
later trigger; the evaluator retains the newest route slot, not an unbounded
delivery queue. Trigger-before-resolve describes local submission ordering,
with dropped triggers reported; it does not promise successful destination
delivery of every transition.

The [bounded recurrence design recommendation](ATTENTION-RECURRENCE-DESIGN.md)
records the missing policy and acceptance decisions. No suppression, threshold,
state-schema or notification-protocol change is implemented by that note.

## Routing

Notification sinks are not semantically interchangeable. PagerDuty is an
interruption channel: a page means a human should interrupt what they are
doing. Page eligibility is the evaluator's decision, explicit per rule,
expressed in every intent, and refused by NQ's PagerDuty transport when
absent.

```text
condition observed -> attention -> persists beyond the rule's bound -> page
                                                                     |
                                    fresh verified recovery -> resolve
```

A condition is visible in `report.json` from its first observation. A notice
rule that persists beyond its bound sends one `attention` notice; a page
rule that persists beyond its bound pages. Only fresh verified recovery (or
an explicit configuration removal) resolves.

Every intent carries `response_class`: v2 (PagerDuty) intents are always
`page`. A v2 intent that is not a page, presented to NQ's PagerDuty route,
is retained as a `refused` record (reason `response_class_not_page`) and
nothing is sent; it is not dropped before custody. v1 notices are `page`
for a paging decision's notice copy and `attention` otherwise, including a
configuration-removal resolve.

Across the upgrade from builds before 784df43, a retained page intent has
no `response_class`, and every resubmit of its NQ record would be refused
the same way. When such a page is due for a retry (an unanswered or
not-accepted record), the evaluator re-renders it with `response_class:
page` under a new event id (same transition id) and submits it, so a page
open across the upgrade is delivered.

| Class | Trigger and resolve go to |
|---|---|
| page | `page_route` as `nq.notification_delivery_intent.v2` (PagerDuty), **and** `notice_route` as `nq.notification_delivery_intent.v1` |
| notice | `notice_route` as v1 only |

`notice_transport` names the NQ transport of `notice_route`: `slack`,
`discord` or `local_file`. The destination identity is `slack:<route>`,
`discord:<route>` or, for `local_file`, `local-inbox:<route>` exactly as NQ
requires. A `local_file` route is for qualification runs, so test notices
never reach a production channel: the evaluator delivers through `nq
notification deliver-local --intent FILE --route R` (NQ refuses `submit` on
such a route), which takes no `--enable-network` and is not affected by
`network_enabled`. NQ refuses a rendered local message larger than 4 KiB;
the configuration bounds a `local_file` route to 128 bytes, which with the
summary, inspection and event id bounds keeps every message under it. A
`local_file` route has no resubmit path: like Slack and Discord, a definite
`failed` gets a new event after 900 s and an `unknown` is never resent.

NQ accepts v2 only on PagerDuty routes and v1 only elsewhere. A v1 intent has
no condition fields, so its summary carries the action and condition id, for
example `TRIGGER constellation:reference:service:service-down:nqd.service
[page]: ...`. Without a `page_route`, page rules reach the operator only
through the notice route. A resolve goes to the routes that received the
trigger. Severity on v2 is the registry's (`critical` for page rules,
`warning` for `host-disk`). Details carry the condition id, rule version,
first-seen time, persistence and the input identities (status artifact id,
evaluation id, cycle id, saved-check reference), never payloads or secrets.
`runbook_url` and `inspection_reference` come from the configured published
runbook copies.

## Response policy (remediation window)

Every rule has `response_policy = observe_only` in the registry: notices
and pages go out on the rule's normal schedule. The one alternative,
`auto_remediate_then_page` (cartography #55), is configured per condition
target and only for rules in the registry's remediation list (v1:
`service-down`, a page rule):

```toml
[[remediation.targets]]
rule = "service-down"
target_class = "attention-canary.service"   # the unit, a bounded token
policy = "auto_remediate_then_page"
window_seconds = 240                         # 60..=600, default 240
```

`check-config` refuses any other rule, a target that is not a bounded unit
token, any other policy (`observe_only` is the default and is not listed),
a window outside 60..=600 and a duplicate rule/target pair.

For such a target (v1 semantics; the rule lives in one function,
`remediation::page_decision`, so a later design can change it in one
place):

- The trigger is decided at the rule's bound as usual, and its notice goes
  out then.
- The page is held until the remediation window ends, at `first_seen +
  window_seconds`, and is sent at the first pass at or after that moment
  that does not observe it clear: present, or unknown (an input that is not
  current is not recovery and never holds a page past the window). It is a v2 page under its own event id, bound to the trigger's
  transition id.
- If the condition clears inside the window and resolves while the page is
  held, no page is ever sent. The resolve goes only to the notice route and says
  `RESOLVE <id> [page]: recovered within the remediation window; no page
  was sent.` (`response_class: attention`). The resolve still needs the
  usual 120 s of clear.
- Once the page is sent, recovery resolves both routes as usual.

The evaluator does not remediate anything itself; the window is time for
whatever remediation exists (for example a unit's own `Restart=`) to work
before a human is interrupted. Report rows show `response_policy`,
`remediation_window_until` (unix seconds, for targets) and `page_deferred`.
The remediation targets are part of the policy digest.

## Sink failures and restarts

Before submitting anything a pass writes the intent files and saves state
with each new intent recorded as `unknown` without a notification id. Then:

- A crash between that save and NQ's answer is recovered by submitting the
  **same file** again. NQ returns the existing record if it retained that
  exact event, so a condition is never double-triggered.
- An NQ command error before custody (`command_error`: nq missing, store
  busy or read-only, intent refused) and an unanswered submission (`unknown`
  without a notification id) are retried with the same bytes. Ordinary
  notice triggers wait until 300 s after the last recorded attempt. Page
  rules and resolves retry on the next pass. The trigger-before-resolve
  obligation takes precedence over the wait.
- A submission NQ retained and answered with `failed`, `unknown`, `pending`
  or a refusal is recorded; `first_seen` and `active` never depend on it.
  If the record is still the newest for its condition and route, the pass
  retries: PagerDuty after 120 s with `nq notification resubmit
  --notification-id OLD --stable-event-id NEW` (NQ's runbook: retryable,
  resubmit after a pause; the dedup key makes it idempotent at PagerDuty;
  this needs only the record id, so it proceeds even if the local intent
  file is gone); Slack, Discord and local inboxes after 900 s with a new
  event id, only after a definite `failed` or refusal, never over an
  uncertain (`unknown`/`pending`) attempt, as NQ's notification guide
  requires. Accepted records are never resent.
- A resolve never replaces a trigger NQ never retained. When a resolve is
  decided while a route's trigger has no notification id, that trigger is
  kept as `pending_trigger` and submitted again (same bytes) before the
  resolve in the same pass. If NQ still does not retain it, the trigger is
  reported in `dropped_triggers` and on stderr (`dropped_trigger ...`), the
  pass exits 3, and the trigger is never sent after its resolve.
- A resolve that replaces a trigger NQ retained but never accepted (for
  example a PagerDuty trigger still `failed` after its resubmits) is also
  reported in `dropped_triggers` with exit 3: the destination may never
  have opened the incident that resolve closes.
- A retained intent file that is missing or unreadable fails only its own
  follow-up (`intent_unreadable` in the report and on stderr, exit 3); the
  rest of the pass, including new conditions, goes on.
- With `network_enabled = false`, NQ retains each network intent as the
  refusal `network_dispatch_not_explicitly_enabled` and sends nothing; those
  are not retried and are not counted as failures.

A pass exits 3 when it evaluates zero inputs, any configured input was not
readable or current or carries a rejected definition, any retained delivery is
unaccepted (other than deliberate refusals), or a trigger was dropped. The
packaged unit without overrides runs `evaluate --service-exit`. In this mode
a published `input_error` for a configured input returns process success.
The report and journal summary still record exit code 3. A pass with zero
evaluated inputs, a delivery failure, a combined failure or a fatal evaluator
error fails the unit.

### Resume after an interrupted pass

An active `constellation-attention.timer` can have a failed oneshot service.
If Estate reports a failed last run, keep the report, state and intents in
`/var/lib/constellation-attention/`. Record the previous `evaluated_at` and
inspect the last invocation before another pass replaces its result.

```sh
systemctl show constellation-attention.timer \
  -p ActiveState -p LastTriggerUSec -p NextElapseUSecRealtime
systemctl show constellation-attention.service \
  -p ActiveState -p Result -p ExecMainCode -p ExecMainStatus \
  -p ExecMainStartTimestamp -p ExecMainExitTimestamp
sudo journalctl -u constellation-attention.service -n 50 --no-pager
```

For status 15, confirm `code=killed, status=15/TERM` in the journal.
This means SIGTERM interrupted the process. Attention has no exit code 15.
Check who stopped the pass and why. Finish any maintenance or interrupted
site operation under its own recovery procedure and restore its dependencies.
If the timer should be running and is inactive, run
`sudo systemctl start constellation-attention.timer`. If active, leave it
armed. The packaged timer schedules a pass every minute with a randomized
delay of up to five seconds. No `reset-failed` or manual evaluation is needed.

Repeat the checks after the next trigger. Match a later `LastTriggerUSec`
to a new service start, successful completion and journal summary. Check
that `report.json` has a new, current `evaluated_at` for that pass matching
`state.json`'s `updated_at` (Unix seconds). A clean pass requires
`exit_code` 0, `exit_class` `clean` and current configured inputs. Service
success with `--service-exit` can still mean `3/input_error`. A site's
`site-handlers.conf` can override `ExecStart` and omit that flag. Then
an input fault fails the service with status 3 even if Estate accepts
3 in the timer's `ok_status`. Inspect the effective command with
`systemctl cat constellation-attention.service` and investigate the
named input or any further failure in the report and journal.

On a managed site, compare `constellation-site status` and the status page
with the new report. Estate may still show the earlier failure until its
next collection. Check the new estate row and the next evaluation that
reads it. A clean pass can still find active conditions. Investigate those
and any unresolved deliveries separately.

## Clock

Event identities carry the decision time. A pass whose clock is earlier than
the last completed pass (`state.updated_at`) is refused with exit 1 ("the
clock moved backwards"), so a regressed clock can never replay an identity NQ
already holds for an earlier incident. Only backwards time is refused: a
forward step lets its own pass proceed. The unit runs after
`time-sync.target`, so a boot with a bad RTC does not set `updated_at` from
it.

Recovery from a forward step that has since been corrected (passes exit 1
with the hint below until wall time would otherwise catch up):

1. Confirm the system clock is right (`timedatectl`).
2. `sudo -u nq constellation-attention reset-clock --config /etc/constellation-attention/attention.toml`.
   It takes the state lock, clamps every timestamp in the state later than
   now (`updated_at`, condition times, intent attempt times) to now, prints
   how many it clamped, and deletes nothing. Open conditions stay open and
   retained intents stay retained; with no future timestamp it changes
   nothing.
3. The next timer pass proceeds.

Events decided during the false time keep their identities; a later
decision for the same condition and action could reuse one only at that
exact second. A forward step also counts the jump toward any open
persistence interval, so a condition below its bound can trigger at the
stepped pass.

`--now` chooses the evaluation time for what-if dry runs only: release
builds refuse `--now` without `--dry-run`, and the packaged unit never
passes it. (Debug builds accept it, also on `reset-clock`, so the test suite
can drive the clock.)

## Report

`--build-info` advertises `report_exit_fields`. By default `evaluate` returns
0 for clean completion, 3 for input or delivery failure, and 1 for a fatal
evaluator error. Service mode separates units that keep publishing an
input fault from a failed evaluator or delivery.

Completed passes record `exit_code`, `exit_class` (`clean`, `no_inputs`,
`input_error`, `delivery_error`, or `input_and_delivery_error`), and
`first_error` (one line, or null on success). An empty `inputs` array means
input coverage is unavailable. The report and CLI summary use `3/no_inputs`
and the process exits 3 in both normal and service mode. A configured but
unreadable estate remains an input fault. Any delivery failures on an empty
pass are still recorded in the delivery fields.

The first failure follows report order, starting with input coverage and then
inputs, intents, dropped triggers, unresolved deliveries, digest and
`intent_log_error` (null unless the append failed). A successful retry clears
the error. Intent-log append finishes before the completed report is
published, so a failed append cannot leave a fresh report claiming clean completion.

A pass that fails before preparing its full report for publication leaves any
prior report and `evaluated_at` unchanged, or writes no report if none existed.
Once the full same-pass evaluation is assembled, attention keeps that prepared
snapshot before attempting publication. The atomic writer can rename the new
report and then fail opening or syncing its parent directory. On a publication
error or later error, attention attempts to mark that same prepared evaluation
with `exit_code: 1`, `exit_class: "evaluator_error"` and `first_error`, preserving
its evaluation payload and timestamp. It does not invent observations for an
early or unperformed pass, or refresh an earlier pass's timestamp.

This correction is best-effort. If correction I/O also fails, a prior or
uncorrected report can remain visible, or corrected bytes may be visible without
confirmed directory durability. Every such write failure stays fatal and is
reported on stderr; final-exit consistency is not guaranteed under arbitrary
I/O failure. The writer's fsync requirements are unchanged. Configuration and
lock refusals leave another pass's report untouched. Consumers must check
`evaluated_at`, current inputs and dry-run scope; service state is a separate
observation.
Older producers without these fields cannot establish affirmative clean
completion from saved reports. Current inputs alone do not substitute for it.

`persistent_incidents` lists active episodes open at least 24 hours since
their trigger, oldest first. Each entry has its incident reference, age
and current observation. An unknown or suspended episode is still open.
`suppressed_notifications` counts and identifies held retry and recovery
decisions for the pass, including first notifications held behind a direct
dependency. A waiting retry includes its route, transition,
event, and next eligible time. The unresolved delivery stays visible
during that wait. A pending metric rule holds an existing episode and
breaks its clear interval. Its report entry counts the hold decision.

Every completed pass writes `report.json` beside the state file (atomically): rules
with their effective class and thresholds, each input with its status
(`ok`, `not_current`, `unavailable`), fault classes (`causes`), identity
and error, each condition with
its observation (`present`, `clear`, `unknown`, or `removed` for a
configuration removal) and persistence, each intent with operation and NQ
outcome, unresolved deliveries and dropped triggers. `--dry-run` writes
`dry-run/report.json` and the intents it would submit under
`dry-run/intents/`, changes no state, and runs no `nq notification` command
(an `nq_status.command` input still runs `nq evaluations export`, or
`nq status export` in `status_export` mode). A dry run
continues from the saved state; on a fresh install there is none, so it
shows no intents until a condition has persisted past its bound across real
passes.

## Estate: services doing their jobs

`[inputs.estate] path = "/var/lib/constellation-estate/estate.json"` (and an
optional `max_age_seconds`, default 600) reads the estate collector's
`constellation.estate/v1` document. See `estate/README.md`. A nonempty site
name in the report must match Attention's configured site. A mismatch
holds existing estate conditions and reports an `unrecognised` input
fault naming both sites. Reports with an omitted or empty site name
continue to use the configured site. Each service is one condition,
`service:service-not-doing-its-job:<name>`:

- `DOWN` or `DEGRADED` is present. After 600 s a notice is sent, and its text
  ends with the service's own reason (for example `Now: stream_coverage
  STALE; cursor_continuity STALE`).
- `OK`, and a declared `PAUSED`, are clear. A pause never alerts. The daily
  digest lists it under "Declared paused" with its start date.
- `UNKNOWN` holds the service's existing condition. A document older than
  `max_age_seconds` or dated more than 60 seconds ahead when the evaluator
  reads it holds all its conditions. The input is reported `not_current`
  with cause `stale`.

The rule is notice-only. Slack is the operator's channel, and the rule is not
in NQ's page anchor set.

### Direct dependency notifications

Declare a service's direct dependencies in its existing authored
`services.d/*.toml`. Render and approve the estate registry using the normal
[service declaration workflow](../estate/README.md#authored-service-declarations).
Attention uses the resulting site's estate report. The dependency verdict and
the upstream's own row must both report `DOWN` in the same fresh collection.
The upstream must have a first notice due in this pass or an accepted notice
for its active episode on the current notice route. Stale or missing evidence
and other verdicts leave the dependent's notice eligible. The ordinary
persistence bounds still apply.

Only first notices for `service-not-doing-its-job` and
`service-endpoint-unavailable` on exact service names can be held. An upstream
with its own confirmed failed dependency cannot hold another notice. This
limits the hold to one declared edge from a visible upstream. Cycles leave
their notices eligible. Endpoint probes carry the exact local estate service
name in the admitted `constellation_service` label. Ordinary metric alerts
may aggregate instances. Unit-attributed OOM and restart alerts identify a
site, systemd unit, and signal. That identity alone cannot join a logical
estate service, so those alerts remain eligible for independent notices.
Unit-keyed NQ conditions, pages, remediation, and retries or resolutions of
submitted notifications follow their existing paths.

The dependent stays active in the report and in incident history with its
original observation and opening time. Open the incident's timeline in
Workbench and look under **Detection evidence**. An incident sync during the
hold records the child's observation and the upstream named in the note.
**Notification attempts** shows attempts only after actual submission.
Inspect `suppressed_notifications.entries` for `dependency_down`, the upstream
name, the estate collection time, and the registry digest.
`dependency_trigger_held` marks an active episode awaiting its first notice.
A held notice stays pending across a restart, and Attention reads fresh
dependency evidence on every pass. When that evidence expires, the upstream
recovers, or its notice cannot be delivered, a currently present dependent
can send against the original transition. An unknown dependent waits for a
current observation. A dependent that clears through the normal confirmation
window closes with `dependency_trigger_never_sent` and no delivery outcome.

For rollback to an Attention version predating this feature, first retire the
relevant dependency edges through the approved registry while this version
is still running. Wait for the held episodes to notify or recover through fresh
observations. The older state reader refuses an active pending-hold field.
Preserve state and incident history through the package change.

The local `dependency_suppression` evaluator fixtures exercise restart,
expiry, recovery, non-delivery to an upstream, cycles, and site scope.
They also exercise ordinary delivery for a unit-attributed metric and a
host aggregate during an endpoint hold.

```sh
cargo test --locked -p constellation-attention --test evaluator dependency_suppression
```

One estate condition pages: `remediation-journal-critical`,
`service:remediation-journal-critical:remediation-consumer`, over the same
input. The remediation consumer's `--status` reports
`remediation.journal.generations-headroom` `ABSENT` at 12 sealed journal
segments and `remediation.journal.generations-critical` `ABSENT` at 15; it
refuses at 16. At 12 the service is `DEGRADED` and only the
`service-not-doing-its-job` notice goes out. At 15 the page rule reads the
row's `generations-critical` concern itself:

- `ABSENT` is present. After 600 s it pages (v2 on `page_route`, notice copy
  on `notice_route`), and its text ends with the concern's reason, which names
  the count (`Now: remediation-consumer: 15 sealed segments present
  (threshold 15, refusal at 16); operator custody due.`).
- `PRESENT` is clear; the page resolves after 120 s of it.
- Unknown, holding an open page and never resolving it: no
  `remediation-consumer` row, a row without that concern (the consumer is
  down, so its status was not read), any other state (`STALE`, `UNKNOWN`,
  `MISSING_REQUIRED_OBSERVATION`), or a stale document. A declared pause is
  not a clear here: suspend the rule if the page is unwanted.

### service-not-doing-its-job

Open the estate dashboard row or `estate.json` for the named service:

- **DOWN** names the unit or container that is not running.
- **DEGRADED** names the required concerns of the project's own status
  contract that are not `PRESENT`.

Fix the service. If the outage is deliberate, declare it paused in the
registry, with a reason, rather than letting it alert.

## Metric alerts: vmalert as an input

`[inputs.metric_alerts] path = "/var/lib/constellation-metric-alerts/metric-alerts.json"`
(optional `label`, default `metric_alerts`; `max_age_seconds` and
`max_evaluation_age_seconds`, default 300) reads the document
`estate/metric-alerts-collect.py` writes from vmalert's `/api/v1/rules`: every
loaded alerting rule with its definition identity, state (`firing`, `pending`,
`inactive`), health, last evaluation time and alert instances. Conventional
metric alerting (node_exporter, VictoriaMetrics, vmalert on observer) thereby
reaches the same conditions, notices, incidents and digest as every other
input, without a compiled NQ profile per observation. NQ is not bypassed:
delivery is still `nq notification submit`, and NQ remains the path when a
condition needs qualified evidence. Ordinary monitoring does not require NQ
qualification by default.

A rule opts in with the label `attention: "true"` in its rule file; nothing
else in vmalert changes, and Alertmanager routing (`notify`) is independent.
Each opted-in rule is one condition,
`host_posture:metric-alert-firing:<alert name as a token>`
(`HostSwapExhausted` is `host-swap-exhausted`):

- `firing` is present. After 60 s a notice is sent (vmalert's own `for`
  hold has already elapsed), and its text carries the alert's own summary per
  firing instance, with the instance's `site` and `instance` labels.
- `pending` and `inactive` are clear, when the rule is evaluable.
- A document older than `max_age_seconds` holds all its incidents
  (`stale`). A rule whose health is other than `ok` or whose
  `last_evaluation` is older than `max_evaluation_age_seconds` before the
  document or more than 60 seconds after it is `indeterminate`. An unknown
  rule state is `unrecognised`. Attention holds affected rule incidents and
  continues evaluating the other rules in the document.
- When the document's effective policy identity is not the declared one
  (`declared_policy_sha256`, computed from the deployment repository's
  `declared-vmalert-policy.json` exactly as the estate registry pins it), a
  firing alert is still present, but no rule is clear: a changed
  definition's silence is not recovery (`unrecognised`).
- An inactive rule whose query fetched no series (vmalert's `lastSeriesFetched`
  is 0: the metric is missing, or an `offset` window has no history yet on a
  fresh store) is unknown, never clear, and faults nothing: it is warming up or
  its source is absent, and the condition's note says so.
- Per-site presence comes from the producer's `firing_sites` summary, computed
  over every instance before instance detail is truncated, so a site whose
  firing instance fell past the kept detail is still present.
- No opted-in rule at all is `empty`; an unreadable file is `unreadable`.

Resolved, missing, stale and unreachable are therefore four different things
here, as for every input: only a current, healthy, declared rule that vmalert
reports `inactive` or `pending` resolves a condition. A unit-scoped rule
additionally needs its quiet-window companion (see "Unit-scoped OOM and
restart evidence" below).

When one vmalert evaluates rules for several sites (observer's does, for
`reference`, `observer` and `testbed`; every alert instance carries a `site`
label), a rule firing on one site must not be the rule firing on another.
`sites = ["reference", "observer"]` (optional; at most 8 distinct site tokens of
at most 48 bytes) keys each opted-in rule per listed site:
`host_posture:metric-alert-firing:<alert name>.<site>`, so
`host-swap-exhausted.observer` and `host-swap-exhausted.reference` trigger,
hold and resolve on their own.

- A (rule, site) condition is present when a firing instance of the rule is
  labelled with that site, and clear when the rule is evaluable (as above)
  and no firing instance carries that site. Unknown is as above, for every
  site of the rule at once.
- Its notice, note and reference carry that site's instances only
  (`reference.site`).
- A firing instance whose `site` is not listed, or that has no `site` label,
  is counted (`reference.instances_other_sites`) and named in the note of the
  rule's first listed site, but it is never a condition: the evaluator keys
  what it was told to key.
- A keyed target must still fit the 48-byte target bound; an alert name too
  long to carry `.<site>` is rejected by admission (below).

Absent `sites` (the default), each rule is one condition whatever its
instances' sites, as above.

### service-endpoint-unavailable

A build with `service_endpoint_conditions_v1` can evaluate the per-service
loopback endpoint rules rendered by the site installer. The static
`constellation_service`, `probe` and `site` labels name each obligation. The
service must be a stable token of at most 48 bytes, the mode `tcp`, `http` or
`tls`, and the site the evaluator's own site. Rules require
`constellation_value_codes: "v1"`. A duplicate service/mode definition or
additional subject labels cause an admission fault. `ProbeExporterDown`
remains an infrastructure condition on the generic metric-alert path.

The input must carry matching effective and declared policy SHA-256 digests.
Each service has one `service:service-endpoint-unavailable:<service>`
condition. A healthy current mode with a firing code 1 makes the condition
present. With no measured failure, any mode that is refused, pending,
unavailable or indeterminate keeps it unknown. Clear requires current acquired
evidence from every mode. A fresh code 1 that persists for 60 seconds produces
a notice. The notice identifies the failing modes and may include a numeric
loopback HTTP(S) URL from the bounded instance detail. Inspect the declared
rules and their evidence before acting. This condition cannot page or authorize
remediation.

Migration may list exact predecessor aggregate metric targets in
`[inputs.metric_alerts] retired_targets` and retired services in
`[inputs.estate] retired_services`. Current observations take precedence.
Retirement records that an obligation is no longer evaluated, without asserting
the endpoint recovered. Restore the prior aggregate rules and remove these
new configuration fields when rolling back to an evaluator that predates this
capability.

### Unit-scoped OOM and restart evidence

Use one reviewed vmalert definition per site, systemd unit and signal.
Its labels include `attention: "true"`, `attention_site`,
`attention_unit` (the full service unit), and `attention_signal`
(`oom_kill` or `restart_loop`). The query must be scoped to that site and
unit and retain source labels `site` and `systemd_unit` on its result.
For an OOM rule the source must identify the victim unit. A restart rule
uses its unit's restart counter. The host's `node_vmstat_oom_kill` counter
continues to report host-wide activity.

Attention checks the matching declared and loaded policy digests. A firing
unit-scoped rule needs one complete instance with the declared site and
unit. Unavailable, truncated or conflicting evidence holds the episode.
An inactive rule starts the ordinary clear interval only when, in addition
to confirmed series coverage, the report carries exactly one matching,
healthy, fresh quiet-window companion for the same site and unit (value 1:
a valid paired window with zero delta) evaluated at least as recently as the
incident rule. An absent, filtered-empty, stale, older, unhealthy,
conflicting or nonquiet companion is unknown and holds the episode; series
counts alone never prove recovery. A pending metric result never confirms
recovery of an open episode.

Unit-scoped conditions are under component `service`. Their bounded
target adds the unit and signal suffix (`.oom` or `.rst`) to the normal
metric-alert target. Use a short distinct alert name so the combined
target fits 48 bytes. The existing condition and definition report lists
refusals. A unit-scoped trigger names the unit and signal on the ordinary
notice route.

Use the existing definition release procedure to declare intended policy
bytes. The metric input's report lists loaded opted-in definitions with
file, group, owner, purpose and runbook. Set the `owner`,
`attention_reason` and `runbook` rule labels to populate those fields.
The input lists both the loaded and declared policy digests. An absent
label appears as null.

### Admission of metric-alert definitions

One invalid definition must not disable unrelated monitoring coverage. Each
pass admits every opted-in definition on its own before evaluating it. A
condition target is valid when it is 1..=48 bytes of `[a-z0-9._-]` starting
with a letter or digit and does not look like a per-event identity (date,
digest, long digit run).

- An alert-name token (cut at 48 bytes) that is not valid rejects the
  definition everywhere.
- A site-keyed target `<token>.<site>` (never cut) that is not valid rejects
  that (definition, site) only; the definition is still evaluated on every
  listed site whose target fits.
- Definitions whose tokens are equal are **all** rejected. Neither takes
  over the target (document order decides nothing), so a condition one of
  them had open is no longer reported: it is held unknown and the input is
  `unreported` until the rule files are fixed.

- A rejected definition is never a condition: it neither triggers nor clears
  anything, and it is never silent. The input's report lists it in
  `rejected_rules` (`{"fault": "metric_alerts.rule_rejected:<AlertName>",
  "rule", "site", "target", "reason"}`, `site` null for a whole-definition
  refusal, the reason with the byte count) and carries the class `rejected`
  in `causes`.
- The class `rejected` is the condition
  `evaluator-input-unavailable:{label}.rejected`: a notice after 300 s whose
  text names every rejected definition first (`Now: rejected rules: A
  (site), B; see report.json metric_alerts.rejected_rules.`), so the names
  and the incident reference fit the notice bound; the byte detail is in the
  condition's note and `rejected_rules`. The daily digest restates it under
  "Rejected definitions" even when the input is otherwise current. It is
  one condition per input, not per definition: the very name that was
  rejected cannot be a bounded target. A second rejection while the first is
  open joins the same condition (and its report row and note) without a new
  notice, and fixing one while another remains resolves nothing.
- Every other definition is evaluated as usual. The input's `status` stays
  `ok` (`not_current` only for its own other faults), so its other fault
  classes clear and resolve normally.
- The pass exits 3 while any definition is rejected: it is an input problem.
  The report tells it from an unavailable input: `status: "ok"`, `causes:
  ["rejected"]` and `rejected_rules`, against `not_current`/`unavailable` with
  their own classes.
- There is no cache of a last known-good definition set. When the effective
  policy is not the declared one, the drift semantics above stand (a firing
  alert still triggers, nothing clears) and rejections are reported beside
  the drift.

The ServiceMetricsObservationNeedsAttention case (2026-10-22 testbed drill):
its token `service-metrics-observation-needs-attention` is 43 bytes, and
keyed by site it becomes `service-metrics-observation-needs-attention.testbed`,
51 bytes (`.reference`: 54). Before this admission it faulted the whole input
`untargetable`; now only that definition is rejected.

**Refuse it before deployment.** `estate/metric-alerts-collect.py
--check-targets --declared declared-vmalert-policy.json --key-site <site>
[--key-site ...]` applies the same derivation to the declared policy the
producer carries and exits 1, naming each rule, if any would be rejected
(see `estate/README.md`). Run it with the evaluator's `sites` wherever a rule
set is rendered or tested. `estate/fixtures/metric-alert-targets-v1.json`
holds both implementations to the same derivation.

The rule is notice-only and not in NQ's page anchor set. The condition's
component is `host_posture` (the NQ v2 contract's closed set has no
"metrics"; the alerts this input exists for describe the host) and the
reference carries the alert's own labels, including `area` and `runbook`.

### metric-alert-firing

The notice names the vmalert alert and its summary per instance. Open the
alert in vmalert (`/vmalert/alerts` on the evaluating host) and follow the
rule's `runbook` label to its Cartography `RUNBOOKS.md` anchor (for the
`host-pressure` group: PSI, swap, the largest cgroups and SQLite `-wal`
files). A firing metric alert is an observation from node_exporter, not
qualified evidence about the host: confirm on the host before acting, and
do not tune the rule to silence it.

## Suspensions

```toml
[[suspensions]]
rule = "sqlite-health"
target = "sqlite.freelist-labeler"   # optional; absent = every target of the rule
owner = "constellation-operator"
reason = "Driftwatch is declared paused; its store is frozen"
resume_when = "Driftwatch resumes ingest"
since = "2026-10-14"
```

A suspension is a declared, owned decision not to evaluate one definition for
now. **Suspended is not healthy.** The condition is held exactly as it is: an
open condition stays open, and no recovery is claimed, so nothing resolves.
Nothing triggers while suspended. Each pass reports the condition with
`"suspended": {owner, reason, resume_when, since}`. The daily digest lists it
under "Suspended", apart from the active conditions. Removing the stanza
resumes normal evaluation, and a condition that has recovered by then
resolves as recovered. `check-config` refuses a suspension of an unknown rule,
or one without an owner, reason, resume condition or start date.

## Intent log

Every delivery outcome of a pass (trigger or resolve, notice or page, accepted
or not) is also appended to `intents.jsonl` beside the state, stamped with the
pass time. The newest 1 MiB is kept, with one rotated `.1` file. A condition
that settles is forgotten in the same pass that sends its resolve. The log is
how a consumer, such as constellation-incidents, still sees that resolve. A
failed append is a delivery problem: the pass exits 3 with
`intent_log_unwritable`.

## Daily digest

Each trigger is notified once and an accepted notice is never resent, so
a condition that stays active is silent after its first message. With

```toml
[digest]
at_utc = "00:40"
```

the first pass after that UTC time each day sends one notice on
`notice_route`. When inputs are stale or otherwise unavailable, the
digest leads with their labels and fault classes. The input fault list
has its own limit within the 512-byte summary budget, leaving room for
open episodes. Episodes at least 24 hours old appear before shorter
ones, with age and whether the latest observation is present, held, or
confirming clear. Shorter episodes list pages first. An ellipsis marks
truncated text. See `inputs`, `persistent_incidents`, and `conditions`
in `report.json` for the full details. A failed or refused digest is
retried after 900 s. An accepted one is sent once that day. The attempt
is recorded in `digest.json` beside the state file, not in `state.json`, and
appears as `digest` in that pass's report. A missing digest means the
evaluator or its delivery is not working. Without `[digest]` nothing is
sent.

## Runbook anchors owned here

### memory-pressure

NQ's `nq.host_memory` detector reports `/proc/pressure/memory` `some avg60`
at or above 10 % (stall pressure, not memory used). Look at PSI, the largest
resident processes and recent deploys. Do not tune the detector to silence it.

### io-pressure

NQ's `nq.host_io` detector reports `/proc/pressure/io` `full avg60` at or
above 25 %: for a quarter of the last minute every non-idle task was stalled
on I/O (NQ #28; reference-host ran at 45–67 % for a day during Monitor #22
while a 1.6 GB SQLite write-ahead log was being re-read). Look at PSI, the
`-wal` files under `/var/lib`, processes in D state (`ps -eo stat,pid,comm |
grep '^D'`) and recent deploys. Do not tune the detector to silence it. The
`some` figure is not used: one stalled task at a time is a busy disk, not a
stalled machine.

### remediation-journal-critical

The remediation consumer holds 15 or more sealed journal segments, one below
its refusal at 16; after the next seal it refuses every pass and bounded
remediation stops. Follow the consumer's segment custody procedure
(`packaging/remediation/README.md`, "Segment custody and retention") now,
oldest segment first: check each segment's link count and its sidecar's
length and digest, copy it off the host, and move it out of the state
directory. The page resolves after the estate row shows
`generations-critical` `PRESENT` (fewer than 15) for 120 s; the
`generations-headroom` notice stays until fewer than 12 remain.

### sqlite-health

The newest NQ saved-check result for the reference failed (its bounded
query returned the failing shape). Read it with `nq --json saved-check
result --evaluation-id ID` and inspect the named file (freelist, WAL size)
as the owning account. Never edit the store to clear it.

**Input requirement: one file per reference.** Each `[[inputs.saved_checks]]`
entry reads exactly one raw `nq --json saved-check evaluate REF
--evaluation-id ...` document, written atomically by the check's own timer.
On the reference host that is `/var/lib/nq-ops-results/<reference>.json`. The
reader uses the top-level `reference` (if present it must equal the
configured reference, otherwise the input is unavailable), `outcome`,
`evaluation_id` and `detail.read_attempted_at` (age against
`max_age_seconds`); `detail.binding.definition_digest` and the rest are
carried by NQ, not interpreted. The `nq-ops.saved-check-run.v1` run summary
(`latest.json`, `results[]` per check) is not that document: pointed at it,
the input reads `outcome = missing` and holds as not current. NQ 0.2.1's
`saved-check result` takes only `--evaluation-id`, and no command lists
results by reference, so the file (or a `command` printing the newest
document) is the supported input. Results expose only `passed`, `failed` or
`refused`, never the measured value.

### evaluator-input-unavailable

A configured input is not `ok`. Each fault class is its own condition,
`{label}.{class}`, so a lasting fault of one class (a watched templated
unit) never masks a later fault of another (nqd stops collecting). Input
labels are therefore at most 34 bytes. The report lists an input's current
classes in `causes` and the detail in `error`:

| Class | Meaning |
|---|---|
| `unreadable` | missing path, permission, command failure, malformed JSON, wrong schema, a host-posture `CURRENT` of another projection, a saved-check result naming another reference |
| `stale` | NQ snapshot older than `max_age_seconds`, or an evaluation-history page that is not complete or whose upper bound moved; a watcher whose last collection (status export) or newest evaluation (evaluation history) is older than `stale_after_seconds` at the snapshot's `generated_at` (default 180 s; a stopped nqd still answers from its store, so this is the only daemon-down signal); a saved-check result older than `max_age_seconds` |
| `unrecognised` | an NQ evaluation with an unrecognised profile id or version, or that cannot be parsed; a saved-check result without a valid `read_attempted_at` |
| `untargetable` | a systemd unit with no bounded target class |
| `rejected` | metric alerts only: a definition admission refused, listed in `rejected_rules`; the input stays `ok` for its other definitions (see [Admission](#admission-of-metric-alert-definitions)) |
| `indeterminate` | a status-export watcher without an admitted collection outcome; a detector on a current export that cannot evaluate (for example `cannot_evaluate`); a saved-check result that is `refused`, `missing` or `claimed` |
| `unreported` | an open condition the input no longer reports |
| `empty` | no closed Nightshift cycle yet; an estate document listing no services; a metric alerts document with no rule labelled `attention: "true"` |

Each class notifies after it has persisted 300 s. While the input has any
fault, a class it is not showing now is unknown, not clear, so a fault that
changes class from pass to pass still reaches the bound (the unknown passes
are shifted out as for any condition). All classes are clear only when the
input is `ok`, and a class resolves after 120 s of that. `unreported` is
raised whenever the input was read at all, so a lasting fault of another
class does not hide an open condition the input stopped reporting. Rules fed by the input hold their state while their own
evidence is missing. A stale host-posture `CURRENT` is reported as
`host-posture-unknown`, not here. An input notice open under the earlier
key format (`{label}` alone) is resolved once as "no longer evaluated".

## Known limits

These are operator acceptance items.

- **Watch report age independently.** Estate can observe a failed last run
  [through the timer](#resume-after-an-interrupted-pass) where configured.
  A malformed `state.json`, a held lock or a clock that moved backwards
  can cause repeated exit 1 with no new report or notification. Attention
  never replaces malformed state. An NQ
  `nq.systemd_unit` watcher cannot see it, because the unit is inactive
  between passes. The liveness signal is the age of `report.json`
  (`evaluated_at`, rewritten by every completed pass): the status site or
  renderer that reads it is responsible for flagging a report older than a
  few minutes, and the operator must name who watches that. The unit
  carries a commented `OnFailure=` for an optional local handler.
- Configuration removal (rule disabled, input kind removed, a label-keyed
  input removed) resolves open conditions at once without observed
  recovery. Restoring the configuration re-pages as a new incident after the
  bound.
- A removed or renamed NQ watcher holds its page open (unknown), keeps the
  NQ input `not_current` (`unreported`) and every pass exits 3, until either
  the watcher returns or the operator lists its target in
  `[inputs.nq_status] retired_targets = ["unit.service"]` (with the watcher id
  in `retired_instances`). A retired target's open condition then resolves as
  "no longer evaluated; recovery not observed". Below-bound conditions of a removed watcher stay in the
  state (unknown, harmless) until the watcher returns.
- Watching a unit with no bounded target class (templated, escaped or long
  names) keeps the NQ input `not_current` (`untargetable`) permanently. It
  no longer masks other faults of that input.
- Clock: a backwards step stops passes until wall time passes `updated_at`;
  recover with `reset-clock` (see [Clock](#clock)).
- Passes that do not run at all (timer stopped, host suspended) are not
  unknown observations: a persistence interval spanning such a gap still
  counts.
- Notice routes (Slack, Discord, local inbox) are never resent over
  `unknown`, and a failed notice is retried only after 900 s.
- PagerDuty records that are not accepted are resubmitted every 120 s while
  the condition stays active, including an `unknown` answer that carries a
  record id (`success_not_confirmed`). PagerDuty folds them into the one
  incident by dedup key, but NQ retains a new record each time: about 30
  records an hour per route while it lasts. There is no back-off.
- Input notices are per fault class, so a class change gives one resolve
  and one trigger, at most one per 300 s.
- After `reset-clock`, records decided during a forward clock step keep
  their future event ids (for example `...-trigger-1791029460`). If a later
  transition of the same condition and action falls on that exact second,
  NQ answers with the old record instead of creating a new one. The odds
  are negligible; it is listed for completeness.
- Saved checks need the per-reference `<reference>.json` writer deployed on
  the reference host; without it `sqlite-health` never fires and the input notice is
  permanent.
- A pass submits in order, triggers first. If a route hangs, each attempt
  costs up to `command_timeout_seconds`; with more submissions than
  `TimeoutStartSec` allows (see the unit's budget formula), the pass is
  stopped and the next one starts again from the first, so later items can
  be starved while the route hangs.
- `service-down` keys on the unit name only. The machine id in
  `systemd-unit:<machine>/<unit>` is dropped and the newest `evaluated_at`
  wins, so with two machines in one export a healthy unit on one hides the
  same unit down on the other. One nqd watches one host today; one host per
  export is required, as for `nq.host_memory`.
- A stopped host-posture runner raises two pages under two dedup keys:
  `host-posture-unknown` (about `fresh_until` + 600 s) and
  `nq-no-fresh-acquisition` (600 s + 300 s). That follows the registry as
  written, two Cartography anchors with separate runbooks (refusal code
  versus stopped runner); Cartography's owner should confirm both pages are
  wanted.
- Presence below the bound is never notified, however often it recurs: a
  unit that dies every two minutes and is restarted between scrapes stays
  silent. Cartography's owner should confirm that is wanted for
  `service-down`.
- `run_bounded` kills only the direct child on timeout; reader threads then
  wait for any grandchild that still holds the pipes.
- Nightshift selects across the whole store, so one healthy recurrence
  family can hide a missing one. Selection assumes comparable writer and
  evaluator clocks. A fast writer can delay visibility of a real close.
  A slow writer can make a later close appear eligible too early. The
  timestamps alone cannot detect that skew or establish commit order.
- `nq-no-fresh-acquisition` uses the newest host-posture status object's
  `generated_at`, as specified. The runner republishes about every 4 s even
  when acquisitions refuse, so this detects a stopped runner, not refused
  acquisitions; those surface as `host-posture-unknown`.
- `host-disk` inherits NQ's compiled 90 % capacity threshold, through the
  projection or directly from an NQ filesystem watcher; Cartography's rule
  says 85 %. The same filesystem can raise two `host-disk` conditions (the
  publication-root label and the watcher id) if both sources watch it.
- A host-posture label equal to an NQ filesystem watcher id would feed one
  `host-disk` condition from two inputs. `check-config` cannot see NQ's
  instance ids, so this is caught at runtime: the condition is unknown (no
  source wins) and both inputs report `unrecognised` naming it, until one
  is renamed. An NQ filesystem watcher whose instance id equals the NQ input
  label would be read as label-keyed and resolved as removed on a relabel;
  avoid that naming.
- `service-down` reads NQ's evaluation result, not a component's coarse
  `state`: NQ reports `healthy` for both instance and evaluation components
  while a unit is down. It cannot tell failed from inactive or not-found.
- Docket and AG inputs are not deployed; their rules stay disabled.

### Value-coded metric alerts

A metric rule with the static label `constellation_value_codes: "v1"` uses
value 1 for a measured condition. A firing instance with this value can
trigger the condition. Other active values represent insufficient evidence
such as collector failure, missing observations, stale observations, or a
warming measurement. They hold a previous condition when no measured
failure remains. The collector counts every instance by site, state and
value before limiting the displayed instance details. Attention treats an
absent or inconsistent summary as unknown. Install the matching collector
and use the evaluator's `metric_value_codes_v1` build capability when
selecting these rules.

### Opted-in Nightshift cycle support

`[inputs.nightshift]` accepts `require_cycle_support = true` when the selected
Attention build advertises `nightshift_cycle_support`. The default is false,
which preserves the recurrence-only contract and predecessor configuration.
The enrolled filesystem composition opts in through its owning site renderer.

In both modes Attention selects the latest closed `updated_at` at or before
the pass clock (Unix milliseconds). It compares RFC3339 instants including
offsets and fractional seconds through nanoseconds. Later closes wait for a
subsequent pass. Without an eligible close the input is unavailable and
recurrence is unknown. An older eligible close keeps its actual age.
For equal instants the greatest `cycle_id` wins. This unique key resolves
ties independently of support or judgment, with identical recurrence age.
Malformed timestamps and fractions longer than nine digits make the input
unavailable because the reader cannot reliably order those rows.

Opt-in reads exactly the newest selected closed cycle, checks the retained
row/snapshot identities, intrinsic qualified-support shape, and the
cycle/observation/support/posture/attention joins. Unsupported, Unknown,
Expired, Contradictory or Blind support, or native `support_not_current` /
`support_not_decidable`, makes the existing input `not_current` with the
`indeterminate` fault class. It retains that cycle's identity and never looks
back for an older Current record. A fresh closed cycle still clears the separate
recurrence condition. A `condition_present` attention finding is not input
unavailability. A missing store or closed cycle in opted-in mode is unavailable.
Missing or inconsistent selected records are `unavailable` / `unreadable`.
The existing input-unavailable condition keeps its lineage and persistence and recovery rules.

This is a historical support-loss observation. Stored Current is historical;
this reader does not query a present authority, renew receiver custody, translate
receiver ticks to wall time, or create a `fresh_until`. It checks the native
currentness equation over retained support and completeness/coverage/recurrence
axes, without reevaluating NQ diagnostics, posture policy or action authority.
The selected JSON read is capped at 16 MiB. Selection scans the IDs and
timestamps of all closed rows and retains one candidate. Text order can
misorder instants even in UTC when fractional widths differ.

An enrolled local Pulse filesystem installation can additionally set
`require_local_filesystem_boot = true`. This option requires
`require_cycle_support = true` and the evaluator capability
`nightshift_local_filesystem_boot`. The option defaults to false. Set it only
when the producer and evaluator share a Linux boot and use Pulse's boot clock.

The evaluator reads up to 4096 bytes of `/proc/sys/kernel/random/boot_id`
and compares its Pulse clock identifier with the support record's
`evaluated_at.clock_id`. A different boot yields `not_current` with an
`indeterminate` fault, while missing or unreadable boot evidence yields
`unavailable` with an `unreadable` fault. In both cases the selected cycle
identity remains available for diagnosis. A recently closed cycle from the
previous boot can still satisfy recurrence. A matching boot preserves the
historical support finding and its recorded expiry.

The input identity records `support_clock_id` and, when the boot ID is
readable, `local_filesystem_boot_matches`. The
[boot-clock conformance vectors](../artifacts/linux-boot-clock-v1/conformance.json)
describe the shared encoding.

The synthetic cycle fixtures and their provenance are in
[`artifacts/nightshift-cycle-support-v1/`](../artifacts/nightshift-cycle-support-v1/).

# constellation-attention

Bounded operator-attention evaluator. One invocation is one pass:

```text
constellation-attention evaluate --config FILE [--dry-run] [--now RFC3339]
constellation-attention state --config FILE
constellation-attention reset-clock --config FILE
constellation-attention rules
constellation-attention escalation-registry
constellation-attention check-config --config FILE
```

`escalation-registry` prints the compiled anchors, their components and their
response classes in `nq.escalation_registry.v1`. Cartography uses this output
when rendering an escalation policy, and NQ uses it for
`notification policy --check-registry`. The command reads no configuration
or delivery state. The export includes disabled anchors for policy
compatibility. The selected site's policy owns routing and authorization.

`evaluate` reads the configured inputs, turns them into present / clear /
unknown observations per condition, applies the closed rule registry's
persistence bounds, writes NQ notification intents (v2 for PagerDuty, v1 for
Slack/Discord/local inbox), submits them with `nq notification submit` (or
`resubmit` for a PagerDuty retry, or `deliver-local` for a `local_file`
route), records the outcomes in the state file and writes `report.json`.
`--now` is for dry runs; release builds refuse it without `--dry-run`.
`reset-clock` recovers from a corrected forward clock step (it clamps future
timestamps in the state to now and deletes nothing).
Exit codes: 0 clean; 1 runtime error (including another pass holding the
state lock, an unreadable state file, which is never replaced, or a clock
earlier than the last pass); 2 usage or configuration error; 3 the pass
completed but an input was not current, a delivery is not accepted or a
trigger was dropped.

It consumes qualified current product state and produces notification
intents. It is not evidence, observation or execution authority, not a policy
language and not a rules engine; it never reads Classic NQ, never stores
secrets and never contacts a destination itself. See
[`docs/ATTENTION.md`](../../docs/ATTENTION.md) for the registry, lifecycle,
routing and limits, and [`packaging/attention`](../../packaging/attention) for
the systemd units, example configuration and qualification steps.

Tests run passes of the real binary against fixture inputs (host-posture
status objects, an `nq.status_snapshot.v3` export, a scratch Nightshift
store, saved-check results) and a fake `nq` (`tests/fixtures/fake-nq.sh`)
that records submissions. Golden intents are in `tests/fixtures/golden/`;
regenerate with `UPDATE_GOLDEN=1 cargo test -p constellation-attention`.

## Delivery and short outages in registry v9

For each condition transition and route, Attention backs off after a definite
failure or network-enabled refusal with an NQ record ID. It keeps the retry
count and original attempt time across passes. The minimum pauses are 120,
240, 480, 960 and 1,920 seconds, plus up to 25% deterministic jitter from
the event and route.
Later pauses range from 3,240 to 3,600 seconds. The next evaluation after
the deadline can send. The first five gaps total at least 3,720 seconds, so
**at most five records in any rolling hour** can result from one continuing
transition on one route, including the original. Once capped, at most two
fit in a rolling hour. New triggers and resolves have separate identities
and start their own schedules. The daily digest uses the same backoff within
one UTC day. On upgrade, a v8 route or digest with no retry history starts
at the capped delay measured from its last attempt. The bound covers records
created by v9. A window spanning the upgrade can still contain older records
created at v8's faster cadence.

Before a route retry, Attention saves the planned event and its source
record in `retry_of`. Only the answer for the planned event can supply its
`notification_id`. After interruption, Attention submits the same bytes
to recover that event through NQ. If the local page file is missing, it
uses NQ's guarded resubmit with the saved source and planned event ID.
NQ refuses a superseded source. If this happens after custody and the
file is unavailable, reconcile the planned event in NQ.

If NQ reports a failure or network-enabled refusal without a record ID,
Attention keeps it unresolved without creating a new event. A command
error before custody can retry the same file. The report calls this
`submit_again` and reserves `resubmit` for a page with a source record ID.

An explicit pending or unknown outcome,
including a timeout with no record ID, never starts another dispatch.
Network-disabled qualification refusals remain quiet. Provider acceptance
does not prove human receipt.

Real passes keep the latest unsettled attempt per route in
`report.json.unresolved_deliveries`, including inactive resolves. The
`delivery_failures` array identifies the `delivery-failure` subset by site,
condition, route and event. Unknown outcomes appear immediately. Other
unresolved attempts appear at `delivery_failure_seconds` (top-level TOML,
default 120) from the original attempt, even between retries. These entries
require an independent receiver via Crow's `AttentionUnresolvedDeliveries`
rule. They never recursively submit to NQ. NQ owns reconciliation, settlement
and the outbox status for records including superseded attempts. Attention
reports its last observed command result and cannot infer a particular
record's settlement from aggregate outbox health.

`service-flapping` is a notice after three short `service-down` episodes
clear within ten minutes for the same site and unit. The window keeps only
the latest three recovery times. Unknown and suspended observations do not
count as recoveries. Continuous outages still use the ordinary page rule.
The notice follows normal 120-second clear confirmation. Disabling
`service-down` also disables this derived rule.

## Required steps before rollback to registry v8

Stop scheduled passes and preserve the entire v9 state directory. Disable
the digest by removing the `[digest]` table from the rollback configuration
**before the first v8 pass**. Keep it disabled until outstanding attempts
have been reconciled in NQ and a new UTC digest day begins. Deleting
`digest.json` makes a fresh digest due. The v8 reader accepts v9 digest
fields, but v8 sends another event after 900 seconds even for a pending
or unknown result. A malformed digest can cause an immediate resend.

The v8 binary rejects route state containing v9 fields such as `retry`.
Restore a compatible pre-upgrade state and configuration only after
reconciling intervening transitions and delivery records with NQ. If
continuity cannot be established, keep v8 stopped. Clearing the state or
stripping fields can replay notifications.

## Page conformance

[The NQ vector](conformance/nq-page-anchors.json) contains every registry
anchor with the `page` response class, including disabled anchors, and its
components. The legacy v2 identity list also contains notice-only names.
Regenerate the vector after an intentional page policy change with
`UPDATE_PAGE_ANCHORS=1 cargo test --offline -p constellation-attention --test escalation_registry page_anchor_vector_matches_compiled_registry`.
With the variable unset, the test compares the committed bytes to the
filtered CLI export. Use the same file to check NQ's declared policy.

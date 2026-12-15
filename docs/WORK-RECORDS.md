# Monitor delegated work

`constellation-work-records`, installed with `constellation-monitored`, compares selected records of a work unit. A source adapter interprets its own format and emits a timestamped observation. The same predicate compares execution, completion, publication, consumption and dependency observations for any worker. Declare only the stages for which evidence exists. An omitted stage is **Unknown / Unsupported**. An inaccessible selected source is **Unknown / Unavailable**. A terminal record alone establishes neither publication nor acceptance by a consumer.

## Declare a project

Use the existing `.ops/concerns.toml` format. Create a concern for each stable unit or lane being supervised. Use an operator-selected run boundary or revision to bind transient records to the work unit. Keep concern IDs stable across runs so alerts and history retain their identity.

```toml
schema = "project.concerns/v1"
project = "batch-demo"

[[concerns]]
id = "inventory-import"
question = "work.records.concordance/v1"
profile = "work.records/v1"
required = true
description = "Did the inventory import complete and did its consumer accept it?"
```

Use a separate JSON configuration. Paths resolve relative to this file. Prefer exact files exported by the owning project account, with read access to the selected records only. The `.ops/observation.toml` binding can invoke `/usr/bin/constellation-work-records --manifest .ops/concerns.toml --config .ops/work-records.json` under Monitor's normal admitted acquisition path. The command also works directly for inspection.

```json
{
  "schema": "constellation.work-records/v1",
  "producer": "batch-demo.local",
  "valid_for_seconds": 180,
  "metrics": {
    "site": "example",
    "job": "node",
    "instance": "batch.example:9100",
    "stale_seconds": 180,
    "runbook": "https://monitoring.example/runbooks/inventory-import"
  },
  "concerns": {
    "inventory-import": {
      "board_grace_seconds": 900,
      "sources": {
        "consumption": {
          "id": "catalog-import-receipt",
          "format": "mapped-json",
          "path": "../exports/import-receipt.json",
          "options": {
            "axis": "consumption",
            "match": {"/contract": "inventory.import/v1", "/run": "daily-inventory-20261214"},
            "timestamp": "/processed_at",
            "outcome": "/disposition",
            "outcomes": {"committed": "ACCEPTED", "rejected": "REFUSED"}
          }
        }
      }
    }
  }
}
```

`mapped-json` uses JSON pointers in `match`, `timestamp` and `outcome`. A binding mismatch or unmapped outcome yields unknown. A producer declaring a committed import should map it to acceptance only for that exact import. An independently missing consumer or publication stage remains unknown.

| Adapter | Required options or input |
| --- | --- |
| `record-json` | Set `axis`, `subject`, and where applicable `revision`. Input includes `at`, `subject`, `state` and the bound revision. Publication also requires `required`, a list of witness names. Input `checks` has `PRESENT`, `MISSING` or `UNKNOWN` for each witness. A dependency can declare `owner`, `recipient`, `wait_on`, `action`, and `due_at`. A board may carry `entered_at`. |
| `launch` | Input includes `at`, `pid`, `start_ticks` and `boot_id`. Replay only uses an explicit time-bounded `observed` sample with `state` of `PRESENT` or `ABSENT`. |
| `exit-log` | Set `since` to the start of the selected invocation. Input uses `exit N at Mon Dec 14 10:19:49 AM UTC 2026` records and anchored provider errors. Quoted provider errors are ordinary text. |
| `session-jsonl` | Set `since`, and set `turn_id` and `session_id` for a shared session. `purpose: "completion"` requires a matching `task_complete`; the default reads time-stamped progress markers. |
| `ready-tsv` | Set `row` to the exact queue ID. Reads seven-column tab-separated records and supported state counts. File mtime is the declared producer assertion clock for the snapshot, and a reviewer timestamp does not establish time in state. |
| `gate-json` | Set `head`, `base` and `gate_id` for the exact receipt and gate row. The exit status and named outcome establish acceptance or refusal. |
| `file-mtime` | Set `state` to the expected witness, for example `PRESENT` for an auxiliary result. Optional `since` bounds the file to the current run. Prose is used only for its file timestamp and size. |
| `capacity-json` | Input `samples` contains `at`, `total_bytes`, `free_bytes`. Set `min_free_gib` and `max_used_percent`. A rate needs two comparable samples. |
| `lease-jsonl` | Set `lease` to the selected lease. A recent `observation` row needs the verified identity, timestamps, holder and purpose. Acquisition receipts alone leave occupancy unknown. Waiters remain unknown. |
| `cold-moves-tsv` / `retention-tsv` | Read explicit rows from the owning ledger. Cold moves use verified byte counts and UTC timestamps. Retention separates dated expiry from entries with no dated expiry. |

All timestamps require an explicit offset. `source_max_age_seconds` defaults to 300. It bounds the age of each adapter's observation. Receipts use their own event clock (`at` for `record-json`, the configured timestamp pointer for `mapped-json`, and `time` for `gate-json`). An older declared `captured_at` can shorten reliance. Reading, copying or scraping an old receipt cannot renew it. A stale receipt retains only the last state and its time as history. A future receipt clock is contradictory. A failed binding suppresses the payload. An unknown answer, even with a timestamp, raises `OBSERVATION_STALE`.

For READY, a touch is the producer re-asserting the board even when its content is unchanged. Only the trusted board producer may write or touch that file. When comparing a board with completion or handback evidence, both source lifetimes must exceed `board_grace_seconds` (900 by default). An incompatible concern is `UNKNOWN` with zero validity and explicit nonzero samples for its rules. Other concerns continue to be collected and rendered. To migrate, reduce grace below the shorter intended source lifetime or increase the relevant lifetimes above grace. For example, two lifetimes of 1800 and grace of 900 leave a 900-second window for collection when both timestamps coincide.

Declare `progress_seconds` only for work with a documented progress cadence. Allow enough source lifetime to observe a missed cadence while progress evidence is still usable. The rule measures time since the last observed progress while execution is known live and no declared dependency accounts for the wait. A declared wait or terminal result can suppress an alert only while the supporting observation remains current. An owed action with no due time has unknown timeliness. `require_result` checks the auxiliary witness after a completed result. A direct `RESULT_UNPROVEN` receipt needs no auxiliary witness. A suspected problem remains a finding for operator review. Collection reads no credentials and provides no action, notification recipient, or scheduling authority.

## Inspect, schedule and route

1. Install the candidate package on the approved monitoring host. Inspect the JSON with `constellation-work-records --manifest .ops/concerns.toml --config .ops/work-records.json`. Confirm that source IDs and states match the records. Use `--at 2026-12-14T10:45:00Z` for replay. Replay never reads present process state or writes live exports.
2. Under the site's existing managed timer mechanism schedule the same command with `--report-out /var/lib/constellation/work-reports/batch-demo.json --metrics-out /var/lib/prometheus/node-exporter/work-records-batch-demo.prom`. Set a cadence shorter than both declared freshness limits. The report records acquisition in `observed_at`. Its validity ends by the earliest selected source deadline or known change in judgment (due time, grace or progress threshold). The whole-report deadline is exported as `constellation_work_records_fresh_until_seconds`. Pre-create dedicated output directories and grant the timer account write access and each consumer read access by its dedicated group. Exports use atomic replacements and mode 0640. A group-inheriting directory keeps the reader's group on each replacement. Keep the report on the private Workbench path. Do not include raw worker logs or report content in public exports.
3. Render the vmalert group with `constellation-work-records --manifest .ops/concerns.toml --config .ops/work-records.json --rules > work-records-rule-group.json`. Use the exact scrape `job` and `instance`, place the group through the existing site renderer, and validate the site's declared policy and Attention target admission before activation. `metrics.interval_seconds` defaults to 30. Existing site routing and test-route approval apply. Samples encode clear `0`, measured failure `1`, and insufficient evidence `3`. Each finding also exports `constellation_work_record_fresh_until_seconds` with its `finding` label, capped by publication validity and the deadlines of the observations supporting that particular failure or recovery. For example, when a board disagreement is the sole reason an owner is required, losing the selected row leaves ownership unknown until a current owner or a current correction resolves it. Rules require both a recent acquisition timestamp and a time before the finding's own reliance deadline, so an unchanged export cannot outlive the evidence for that finding and a stale unrelated source cannot suppress a fresh measured failure. Collector disappearance, future samples and stale sources can open a separate alert while other findings retain their state. A zero finding is filtered out of the alert expression.
4. Add `--work-records /var/lib/constellation/work-reports/batch-demo.json` to the deployed Workbench service's existing arguments. Open **Work records** from Fleet or the Incident board. Configure the existing metric-history catalog with metric `constellation_work_record_state`, the same scrape target and the `project`, `concern` and `finding` labels. Workbench then links the work unit to the configured graph. The Incident board continues to use the existing Attention incident source. Use its exact condition key for incident-to-graph links.
5. Verify a normal observation, a known discrepancy, the supporting record and owner in Workbench, and an observed recovery. Confirm that stopping the timer leads to stale evidence. When rolling back, restore the previous package, timer, rules and Workbench invocation from the site's pins. Remove only the retired producer's exports. Retain incident/history evidence according to the site's existing policy.

The operator must confirm the identity and age of the supporting record before relying on the report. A suspected abandonment or overdue action does not authorize reassignment, a retry, a lease release, or publication.

# Estate supervision

Constellation's operational promise for a host, in four parts:

1. Know which services it is responsible for: `estate.<host>.json`, the estate
   registry. A service missing from it is unsupervised.
2. Know whether each one is doing its job: `constellation-estate-collect.py`
   combines runtime state (systemd or Docker) with the project's own status
   contract. That contract is the `.ops/observation.toml` producer emitting
   `project.ops.status/v1`, a Labelwatch-recent watcher report, or an HTTP
   probe. A required concern that is not `PRESENT` makes the service
   `DEGRADED`, including a missing observation. A container that Docker calls
   healthy is not thereby doing its job.
3. Fix what it is authorized to fix: the remediation consumer.
4. Say when it cannot: the attention evaluator reads `[inputs.estate]`. Its
   `service-not-doing-its-job` rule sends a Slack notice after 600 s, giving the
   service's own reason. The daily digest restates every open condition and
   every declared pause.

A deliberate pause is declared in the registry (`"declared": {"state":
"paused", "since", "reason"}`). The service then shows as `PAUSED`: never an
alert, always visible on the dashboard and in the digest.

Keep host registries and their contract and definition snapshots with the
deployment configuration. See the [repository and deployment mapping](../README.md#source-and-deployment).

The registry's `definitions` pin every alert and policy definition to the
identity its own subsystem computes: a file sha256, the attention
`attention_policy_digest` from `check-config`, or NQ's saved-check
`definition_digest`. Each pass compares the deployed side, and any mismatch
makes `estate-definitions` DEGRADED, naming the definition. The deployment
owner verifies registry pins against the committed declared copies.

Each `constellation.estate/v1` document also carries `registry_sha256`, the
lowercase SHA-256 of the exact registry bytes read for that pass. This additive
field lets the existing release verifier distinguish a fresh observation of
the intended declaration from an old or differently configured `OK` result.
It is provenance, not authorization or an assertion of current service health.
Older readers may ignore it; a verifier requiring it must report older reports
as unsupported. A test vector is shipped in `fixtures/definition-release/`.

`nq-watcher-admission` definitions use the NQ-owned bounded read operation
`nq --config FILE --json watcher inspect INSTANCE`. The collector requires
`nq.watcher_inspection.v1`, the exact instance and a valid binding digest,
then compares that digest with the declared pin. NQ performs its own config,
profile, protocol/corpus, capability and execution-identity checks; Monitor
does not implement them. An older CLI, failed verification or unsupported
response is UNKNOWN. `program` may name an exact side-by-side NQ read artifact
so enrollment and the resident NQ binary remain unchanged. Its file identity
must also be pinned by the site registry. Admission verification does not
collect observations or assert service health. The shared
`fixtures/watcher-inspection-v1.json` vector is also in NQ's CLI tests.
Admission inspection runs in the collector's account and needs access to the
loader metadata required by NQ's startup-image identity checks. A failed read
produces UNKNOWN. Source and contract tests qualify the read behavior in fixtures.

Install on the host:

    install -D -m 0755 constellation-estate-collect.py /usr/local/lib/constellation-estate/constellation-estate-collect.py
    install -D -m 0644 <registry from the deployment repo> /etc/constellation-estate/estate.json
    install -m 0644 constellation-estate-collect.{service,timer} /etc/systemd/system/
    systemctl daemon-reload && systemctl enable --now constellation-estate-collect.timer
    # attention.toml:  [inputs.estate]  path = "/var/lib/constellation-estate/estate.json"

## Metric alerts: vmalert as an attention input

`metric-alerts-collect.py` reads vmalert's `/api/v1/rules` once (1 MiB bound)
and writes `constellation.metric_alerts/v1`: every loaded alerting rule with
the same definition identity the estate collector pins
(`constellation.vmalert_policy/v1`), its state, health, last evaluation and
alert instances. The attention evaluator's `[inputs.metric_alerts]` turns each
rule labelled `attention: "true"` into a condition (`metric-alert-firing`,
notice after 60 s, carrying the alert's own summary); see
`docs/ATTENTION.md`. It observes only: no evaluation, no notifier, and an
unreadable source leaves the last good document in place and exits 1.

    useradd --system --no-create-home --shell /usr/sbin/nologin constellation-metrics
    install -D -m 0755 metric-alerts-collect.py constellation-estate-collect.py /usr/local/lib/constellation-estate/
    install -m 0644 constellation-metric-alerts-collect.{service,timer} /etc/systemd/system/
    systemctl daemon-reload && systemctl enable --now constellation-metric-alerts-collect.timer
    # attention.toml:  [inputs.metric_alerts]  path = "/var/lib/constellation-metric-alerts/metric-alerts.json"

`--declared <declared-vmalert-policy.json>` carries the deployment
repository's declared policy identity so the evaluator can tell a firing
alert under a drifted definition set from one under the declared set. The
shared vector `fixtures/vmalert-rules-runtime-v1.json` is consumed by
`test_metric_alerts.py` and by the evaluator's tests.

For per-service TCP, HTTP and TLS endpoint rules, use the build capability
`service_endpoint_conditions_v1` and the same `--declared` policy as the site
render. The collector keeps each mode's complete value-code counts even when
it truncates instance details. To check the declared site and static service
identities before installation, run `metric-alerts-collect.py --check-targets
--declared POLICY --site SITE`. See [endpoint conditions](../docs/ATTENTION.md#service-endpoint-unavailable).

## Authored service declarations

On Python 3.10, install the distribution's `python3-tomli` package for registry
rendering. Python 3.11 and newer supply the TOML parser in their standard library.

Author one TOML file per service and render it into the estate registry before
installation. Keep the approved registry in the versioned deployment inventory
off-host. A missing declaration, runtime, collector or host leaves the intended
service in that inventory. The approved registry also carries the service graph.
Review a new render to retire a service and remove references to it.

```toml
name = "example"
role = "scheduled report generator"
runtime = { systemd = "example.service" }
health_url = "http://127.0.0.1:8080/health"
metrics_url = "http://127.0.0.1:8080/metrics"
dependencies = ["database"]
timers = [{ unit = "example-report.timer", target_unit = "example-report.service", first_result_due_at = "2026-12-14T12:00:00Z", max_success_age_seconds = 3600 }]
probes = { outputs = [{ name = "report", path = "/var/lib/example/report.json" }], backups = [{ name = "daily", path = "/var/backups/example.sqlite" }] }
thresholds = { output_age_seconds = 3600, backup_age_seconds = 172800 }
```

The `services.d/` directory in this example also contains `database.toml`.
Each dependency must name another service in the same approved registry. The
report includes the observations made in that same pass for direct dependencies
(`dependencies[].service` and `dependencies[].verdict`). The dependent's verdict
comes from its own observations. This keeps one target failure from creating
additional service faults for every dependent.
For the effect of a direct, evidenced upstream outage on notification
delivery, see [Attention's dependency notifications](../docs/ATTENTION.md#direct-dependency-notifications).

Use Python 3.11 or later to render. Host collection from rendered JSON runs on
Python 3.10 or later. Rendering replaces the service list in `base.json` and
leaves the site's other registry fields in place.

```sh
python3 constellation-estate-collect.py --registry base.json \
  --services-dir ./services.d --declaration-root /etc/constellation/services.d \
  --render-registry estate.json
```

Render reads only the authored input. Deploy the approved JSON and the matching
declaration files together through the existing deployment procedure. Each pin
records the target path and exact byte SHA-256. At collection time, `--registry`
supplies all expected services even when the pinned files are missing or differ.
The collector compares the files through bounded child processes. It reports
`declaration.drift` for mismatched pins or unavailable declared runtime, status,
metrics endpoints or probes. For authored runtimes the report distinguishes an
absent runtime from unavailable runtime acquisition.

`runtime` selects one systemd or Docker target. `health_url`, `status_command`
and the existing `status` table are alternative ways to select the status
source. An authored project's command status requires an explicit account via
`status_user` or `status.user`, including in the full status table form. The
collector resolves the UID and groups on the target. It rejects UID or group
zero and runs the producer with the selected account's permissions. Operator
deployment remains the authority for the declaration, command and pin. The
optional `metrics_url` checks HTTP availability. Configure the metrics scraper
separately to acquire application data from that endpoint.

### Scheduled results

Declare a `first_result_due_at` to observe successful completion separately from
timer arming. Quote a timezone-aware ISO timestamp or supply Unix seconds. Set
`max_success_age_seconds` to require ongoing completion within that age. An
optional `target_unit` pins the observed timer-to-service binding. The collector
uses systemd's `Result`, `ExecMainStatus` and `ExecMainExitTimestamp`. A timer
that is armed with no observed completion is unknown before the first deadline
and overdue at the deadline. A completed failure is degraded. A success older
than the declared age is stale. An unavailable read, future timestamp or an
active oneshot whose completion history systemd has cleared is unknown.
The collector observes systemd's current activation snapshot. For durable
progress across service or host restarts, export a separately recorded last
success timestamp. Output existence and file mtime have their own probes.
Existing timers without deadlines use the armed and result checks.

### Limits and application progress

The optional `thresholds` table accepts positive finite limits for
`last_success_age_seconds`, `cursor_lag_seconds`, `output_age_seconds`,
`store_bytes`, `wal_growth_bytes`, `backup_age_seconds` and
`metrics_observation_age_seconds`. They are emitted as
`service_<key>_limit{service="…"}` with the estate textfile. The collector emits
`service_declaration_observed_timestamp_seconds{service="…"}` for the pass
over the approved subject. This clock records the collector pass while the
application may be absent or unproductive. The app's own observation time,
last successful work time and cursor lag come from application metrics
(`service_observation_timestamp_seconds`, `service_last_success_timestamp_seconds`
and `service_cursor_lag_seconds`). Configure the site's reviewed alert rules to
use the expected registry and distinguish absent, failed and stale acquisition.
This keeps the expectation available even if the textfile or entire scrape is
lost. Declaring a limit by itself adds no notification route.

## External file probes

TOML and legacy JSON service entries can declare read-only file probes. The
equivalent JSON shape is:

```json
"probes": {
  "stores": [{"name": "main", "path": "/var/lib/example/main.sqlite"}],
  "outputs": [{"name": "report", "path": "/var/lib/example/report.json"}],
  "backups": [{"name": "daily", "path": "/var/backups/example.sqlite"}]
}
```

Names are unique lowercase tokens within each list. Paths are absolute host
paths visible to the collector account. A container-only path must be exposed
as a read-only host path before declaration. A missing path is a failed probe,
never a zero-size file or a healthy result. A store means a SQLite database.
The collector does not open it through SQLite or create any sibling file. It
reads the 100-byte main database header, checks the SQLite magic and page size,
and reads the main-header freelist count. For a declared symlink, it reads the
resolved target and measures the WAL beside that target. The freelist count
may lag uncheckpointed WAL changes; none of these file measurements asserts
transactional SQLite health.
WAL absence yields zero WAL bytes only after the database itself was read and
validated.

The existing two-minute timer is the fast schedule: filesystem capacity and
file mtimes are checked on every pass. SQLite header and WAL geometry run every
ten minutes by default (`--probe-slow-seconds`). Each file operation runs in a
child process with its own three-second deadline (`--probe-timeout`), with at
most four probe workers. Service checks run with at most four workers
(`--service-workers`). A delayed service status producer cannot prevent probes
from publishing, because the probe textfile is replaced before service checks
begin. If a child remains blocked after its deadline and SIGKILL, the collector
reports its exact PID as pending exit; it does not wait without a bound. Command
stdout retains at most 1 MiB (4 KiB for a probe), while stderr
retains its final 2 KiB; both pipes are drained throughout execution.

`--textfile-dir` must name the existing node_exporter textfile directory when
probes or limits are declared. The service unit uses `/var/lib/prometheus/node-exporter`.
The collector atomically replaces `constellation-estate.prom` there and stores
the schedule cache as `probe-state.json` beside its estate JSON output. The
collector discards malformed or future-dated cache entries and probes again. The
textfile exposes `service_filesystem_avail_bytes`,
`service_filesystem_avail_inodes`, `service_store_bytes`,
`service_store_wal_bytes`, `service_store_freelist_pages`,
`service_store_page_size_bytes`, `service_store_age_seconds`,
`service_output_age_seconds`, `service_backup_age_seconds`, and
`service_backup_created_timestamp_seconds`. The backup sample describes the
mtime of the declared regular file. Verified backup creation, integrity and
restore rehearsal need separate producer evidence. An output or backup mtime
ahead of the probe clock makes that sample unavailable. Measurement labels include
`service` and the appropriate `store`, `output`, or `backup` name.

Every operation also emits `service_probe_success{service,<kind>,probe}`. A
failure emits zero and omits its measurement families; it cannot turn missing
data into a clear reading. `service_probe_last_success_timestamp_seconds` and
`service_probe_observed_timestamp_seconds` retain the observation time when a
slow probe is skipped, and last success survives a failed attempt. Rules must
check success, observation age, and textfile freshness (node_exporter's
`node_textfile_mtime_seconds`) before treating measurements as current. The
collector removes old metric series when a registry removes its probes.

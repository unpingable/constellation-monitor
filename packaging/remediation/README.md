# constellation-remediation packaging

Bounded Autonomous Remediation v1 (cartography
`architecture/bounded-autonomous-remediation.md`): one condition
(`service-down` of one enrolled unit), one fix (one governed systemd Start of
exactly that unit), decided deterministically. The package carries:

| File | Installed as |
|---|---|
| `constellation-remediation-consumer` | `/usr/bin/` |
| `constellation-nq-unit-resolver` (AG typed-v3 observation resolver over NQ ops-store `nq.systemd_unit` v2 evaluations; `--claim not-active` precondition, `--claim active` postcondition) | `/usr/bin/` |
| `nq-ops-as-nq` (runs `nq` as `nq` in nqd's sandbox over `/var/lib/nq-ops`; used for writable `nq init`, maintenance and `nq collect`) | `/usr/libexec/constellation-remediation/` |
| `constellation-remediation-consumer.{service,timer}` | `/lib/systemd/system/` |
| `consumer.toml.example` | `/etc/constellation-remediation/` (conffile) |
| `model-decider.conf` (systemd drop-in example for `--decider model`) | `/usr/share/doc/constellation-remediation/` |

Installation is inert: no configuration, AG profile, catalog, plans, keys,
Docket trust or grant, and the timer is neither enabled nor started.

## Consumer cadence and status

The shipped timer starts 60 seconds after boot and waits 10 seconds after
the service becomes inactive before scheduling the next pass, with 1-second
accuracy. The consumer still enforces its configured window margin.

`constellation-remediation-consumer --config PATH --status` emits
`project.ops.status/v1` for the estate collector. It reads the state
directory without creating it, taking the pass lock, or running a pass.
The six required concerns report pass freshness and success, journal
headroom and critical usage, input health, and whether an active dispatched
attempt still lacks an exact settlement. Pass observations expire after
120 seconds. Input health describes the report selection in the last pass
and is not applicable when that pass did not read the report. `attempt-settled` is
ABSENT while the consumer awaits Docket's settlement, including after an
indeterminate pass. An explicit operator archive can end the wait with the
outcome still unknown (see below). The concern is UNKNOWN when
`state.json` is unreadable or lost. Only an existing, empty directory
can show no pending attempt without a state file. The first pass initializes
state under the lock even for idle work. Earlier stores with pass history
but no state file remain unknown. Preserve their journal and reconcile
custody before interpreting the absence of an active episode.

With the packaged state directory, each pass holding the lock atomically
publishes the settlement observation to
`/var/lib/constellation-remediation/consumer.status.json` (0644). The site
CLI and page can read this file while the consumer directory stays 0700.
Only the site, concern ID, clock, lifetime, judgment and attempt facts are
public. Keep the parent root-owned and readable by the renderer.

Before saving `dispatch_started`, the consumer replaces any clear with
`ABSENT` in phase `dispatch_pending`, naming the episode. It syncs the file
and parent directory before committing the fence. A crash here can leave a
pending episode even if AG never received the dispatch. If publication
fails, the pass reports a fault and stops before dispatch. It tries to
remove the previous status and reports `UNKNOWN` if publication resumes
at pass end. After the fence the consumer publishes the attempt ID when
known. Later publication errors go to stderr and do not interrupt recovery.

The site reads a snapshot. If private state becomes unreadable after a
`PRESENT` publication, the site can still show that clear until the next
successful update or expiry, at most 120 seconds from `observed_at`.
The same limit applies if storage prevents both replacement and removal.
Use `--status` to inspect the private state directly.

Custom state directories require `publish_attempt_status = true` under
`[consumer]` to publish a sibling named `<directory>.status.json`. The
installed site expects the packaged path. Disabling publication while a
sibling remains blocks new dispatches. The site still reads that file and
an opted-out consumer leaves it untouched. The read-only status command
does not refresh the publication.

`--check-config` reports the journal byte and generation bounds and the
sealed segment count without creating or locking state.

The consumer also supports `--build-info`, which reports the compile-time
source and build declarations when supplied by the builder. The package
version continues to use the first version field from `--version`.

## Journal capacity and custody

Each journal generation has a 64 MiB ceiling. The consumer seals a journal
at open when less than 1 MiB remains, or before an append crossing the
ceiling when the journal is at least half full. When the journal is under
half full, an oversized record is refused. The consumer hard-links the
predecessor, writes an integrity sidecar, and atomically replaces the live
journal. The new journal starts with a `journal_sealed` record naming and
digesting the predecessor. If the live file still shares an inode with a
sealed segment, the next writer finishes the same seal before appending.
Sealing preserves episode state and dispatch fences.

There are at most 16 sealed segments. Status indicates custody is due at
12 and critical at 15. When a seal is due at open and all 16 slots are
occupied, the consumer refuses before running external commands. The
consumer never removes sealed segments. For operator custody, verify the
length and SHA-256 in the sidecar against the segment and copy both as a
pair. A segment with a link count above one still shares the live inode
and must remain for recovery. Verify the copy before removing the original
pair, and serialize removal with the consumer lock. Keep the journal chain
and the existing state and episode records intact.

An opening journal record can bind an episode to the rule revision and
policy digest in its opening report. The incident reader has one 16 MiB
budget covering the live journal tail and then the newest sealed tails.
It only attaches an opening revision whose episode, condition and
first-seen identities match. Missing, invalid and conflicting records
leave the revision unknown.

## Idle passes and repeated abstentions

A fresh report that explicitly clears the enrolled condition allows an
idle pass when there is no open episode or settlement to recover. It
runs no external command and appends no per-pass journal records. For
pre-command abstentions with the same normalized reason and detail, the
first pass is journaled and consecutive repeats are coalesced. Summary
records cover pending idle or repeat counts at most hourly and when the
streak ends. Episode work and abstentions reached after a command are
journaled in full.

After acquiring the lock a pass atomically replaces `last-pass.json`
with its result or fault, freshness, streak and resource observations.
It trusts a previous streak only when that record is at most 60 seconds
old, is not future-dated, and matches the live journal length. A length
mismatch discards the old streak. A clock gap closes pending summary
windows and starts fresh. The journal remains the durable history.

## Executable identity

Both packaged binaries accept `--build-info`, `--version` and `-V` as a sole
argument before configuration, stdin, state, external commands or any provider
access. `--version` includes the declared source commit. `--build-info` emits
`constellation.remediation.build_info.v1` JSON with version, source commit, build
identity, compiler version, target triple and debug-assertion flag. Missing
development declarations stay JSON null.

Export `MONITOR_SOURCE_COMMIT` as the full lowercase 40-digit commit and
`MONITOR_BUILD_IDENTITY` as a unique build label (1..256 printable ASCII bytes
without spaces) during compilation and package assembly. Malformed nonempty
declarations fail compilation. The builder must verify the source export,
lockfile and toolchain correspond to those declarations.

Assembly probes the staged copies of both executables and refuses missing or
mixed source/build identity, inconsistent compiler/target/profile, an unexpected
component/schema or a package version that does not extend the crate version.
The receipt contains the metadata and exact staged SHA-256 hashes, embedded at
`/usr/share/doc/constellation-remediation/build-identity.json` and copied beside
the `.deb` as `.build-identity.json`. Compare both binaries' probes and hashes
with that receipt and the package checksum when inspecting installed bytes.
The receipt binds the executables' declarations to their staged bytes.
Assembly performs no independent rebuild and cannot establish that those
bytes came from the declared source.
This AG-independent reporting format grants no authority and changes no
remediation or observation semantics.

Run the package correspondence/refusal fixtures with
`python3 -B -m unittest discover -s packaging/remediation -p test_build_identity.py`.

## Model decider (v2, opt-in)

`--decider model` (cartography `architecture/agentic-remediation-v2/DESIGN.md`
sections 2 and 3) adds one reasoning phase to the same consumer, before
`ag init`; the default stays deterministic. Every v1 gate runs first (report,
NQ input, observation, held page, current bound precondition), and model mode
needs at least 210 s of remediation window. Then, in order: the episode is
saved; Linear Accountant `reserve`; per call a saved call record, LA
`begin-call`, the saved send permission, one HTTPS call, LA `settle`, the
saved settlement and decision; on `start_canary`/`current_down` only: LA
`close`, a fresh report, window (175 s) and precondition check, then the v1
AG/Docket path from the pinned plan. `abstain` and `escalate` close the
episode without any AG work; the held page goes out if the condition persists.
One fresh retry follows a malformed answer, a provider error or a proven
unsent request; a timeout, an uncertain send, a budget refusal or an LA fault
ends the episode. There is no deterministic fallback in model mode.

The model sees an explicit projection only: the resolver's status, id, basis
type, currentness and freshness bound, the checked prestate, the canary
label, seven report fields, the remaining seconds, the three candidates, and
the condition's `summary` (at most 512 bytes) labelled
`untrusted_narration`. The evaluator does not emit `summary` today, so it is
empty unless a qualification fixture supplies it. The answer must be exactly
`{"decision","reason"}` with closed enums; anything else is malformed.

- **LA.** `la_inference` (linear-accountant) runs as a child like every other
  command; `[model].la_arguments` selects its store. Each model-mode pass
  first settles, through LA `recover`, any call this consumer's state shows
  begun but unsettled (never sent: `cancelled_unsent`; possibly sent:
  `crash_unknown` at its ceiling, never re-sent), and fails closed for new
  reasoning while LA is unavailable. Reconcile with `la_inference reconcile
  --milestone ID`.
- **Provider.** One POST to `https://openrouter.ai/api/v1/chat/completions`
  (`google/gemini-2.5-flash-lite`, `provider.only = ["google-vertex"]`, no
  fallbacks, `require_parameters`, `data_collection = "deny"`, `max_price`,
  temperature 0, 256 tokens, reasoning disabled, strict JSON schema). 3 s
  connect and 15 s total deadline, no redirects, no proxy from the
  environment. The input is bounded before the send by the UTF-8 bytes of
  its message contents and response schema plus 256 for the chat template
  (a byte-level or byte-fallback tokenizer emits at most one token per byte);
  over 4096 the call is not sent. The reported usage is checked against the
  ceilings afterwards.
- **Key.** `/etc/constellation-remediation/openrouter.env`, root 0600, one
  `OPENROUTER_API_KEY=` line. The adapter reads it inside its own thread for
  each call; it is never in the environment, configuration, state, journal or
  any child. A key file readable by group or others is refused before
  anything is spent.
- **Sandbox.** Install `model-decider.conf` as a drop-in: it adds
  `--decider model`, `AF_INET`/`AF_INET6` (unit-wide; children stay
  env-cleared with fixed argv) and `/var/lib/linear-accountant` to the
  writable paths. Without the drop-in nothing has network access.
- **Records.** Each episode directory keeps `evidence-N.json` (the exact
  projection) and `response-N.json` (the provider's answer) in the private
  state directory; LA holds only typed accounting metadata.

### Qualification fixture credentials and closeout

Ordinary builds accept only the exact enrolled OpenRouter HTTPS endpoint.
Loopback HTTP requires the explicit `qualification-loopback` Cargo feature;
record that feature in the qualification artifact identity and remove that
artifact from the host at closeout. Run model fixture tests with
`cargo test -p constellation-remediation-consumer --features qualification-loopback`.
For a fixture destination the adapter never opens the configured provider key
file: it sends only `CONSTELLATION_QUALIFICATION_ONLY_NOT_A_PROVIDER_KEY`.
The real HTTPS path retains the private-file check and reads the owner key.

Synthetic provider scripts must accept only this public marker, suppress header
and body logging, and record counts or modes only. Configure a separate
synthetic credential path for fixture cases; switch both `endpoint` and
`key_file` together when selecting a real case. Prove isolation with the real
key file absent, and prove a default production build rejects loopback.
Never use a real credential as the fake-provider prerequisite.

On the live host, retain the original production configuration and grant before
qualification. Every induced escalation uses the dedicated TEST PagerDuty
service, with a verified distinct route and accepted TEST receipt. At closeout,
restore the original production routes, configuration and grant pin; remove the
qualification model drop-in and fixture endpoint; stop the exact fake-provider
unit and remove its restart or activation paths. Verify the fake has no process
or listener, model mode is disabled, the canary is healthy, and the original
grant's use/revocation state is reconciled. The historical v1 closeout script
issues a new grant and omits model/fake cleanup: it must not be reused for this
v2 restoration. Retain failed occurrences and independently reviewed records.

Record bounded credential-retention inspection without displaying matching
bytes, and the separate credential rotation/disposition decision. A stopped
fixture proves neither absent disk retention nor provider-side revocation.

## Build (hermetic, Ubuntu 22.04)

The provider adapter links `ureq` with `rustls` and `ring`; vendoring covers
them and `ring` builds its C and assembly parts with the image's `cc`.

As for `packaging/attention` (see its README): vendor a `git archive`
export on the host, then build inside `jammy-packager:1` with
`--network none`:

```sh
commit=$(git rev-parse HEAD); src=$(mktemp -d)
git archive "$commit" | tar -x -C "$src"
( cd "$src" && mkdir -p .cargo && \
  CARGO_NET_OFFLINE=true cargo +1.94.0 vendor --locked vendor > .cargo/config.toml )
docker run --rm --network none -v "$src":/work -w /work \
  -e MONITOR_SOURCE_COMMIT="$commit" \
  -e MONITOR_BUILD_IDENTITY="remediation-$commit" \
  -e SOURCE_DATE_EPOCH="$(git log -1 --format=%ct "$commit")" \
  jammy-packager:1 bash -c '
    cargo build --release --locked --offline \
      -p constellation-remediation-consumer -p constellation-remediation-resolver &&
    packaging/remediation/build-deb.sh 0.1.0 amd64 target/release dist;
    rc=$?; chown -R '"$(id -u):$(id -g)"' /work; exit $rc'
```

## What a completion asserts

AG `completed` (and the consumer's `completed`) means: Docket settled the
one start as success, and an NQ ops-store evaluation taken at least
`postcondition_dwell_seconds` (default 15) after that settlement, and within
the resolver's 60 s freshness bound when AG asked, showed the unit loaded and
active. A unit that dies inside the dwell is never claimed (the episode
closes `postcondition_not_proven` at window end and the held page goes out).
It does not assert durable recovery: the evaluator resolves the condition only
after 120 s of continuous clear, and a relapse before that sends the held
page at window expiry.

## Archive an indeterminate systemd Start

Use this only when the enrolled unit's previous Start cannot be settled.
Let normal recovery run first. A retained success or failure can still
settle through Docket. AG and Docket must agree on the first indeterminate
record and Docket must still show no settlement. The executor must hold a
terminal **indeterminate** receipt for the same attempt and marker. The
digests can differ when Docket recorded a transport failure before the
executor recovered its reservation. Observing the unit today cannot
establish whether that Start took effect.

1. As root, read `constellation-remediation-consumer --config
   /etc/constellation-remediation/consumer.toml --status`. Find the
   `remediation.consumer.attempt-settled` concern. Require ABSENT with
   `phase=reconciliation_required` and copy the complete `campaign` and
   `attempt` digests from its facts.
2. Pause the consumer timer if running. Let any current pass finish. Keep
   other AG and Docket operators off this campaign during the move. Check
   the enrolled unit with `systemctl status UNIT` and `systemctl list-jobs`.
   Wait for pending work to finish. Record the observed state, time and
   source. Decide whether to allow a later outage to receive a fresh Start.
3. As root, substitute the two digests and your own observations below.
   Reason and observed state are required, each up to 4096 bytes. Keep
   secrets out of command arguments.

```sh
constellation-remediation-consumer --config /etc/constellation-remediation/consumer.toml \
  --archive-indeterminate --campaign "$campaign" --attempt "$attempt" \
  --reason 'Executor lost during StartUnit. Recovery still reports unknown.' \
  --observed-unit-state 'At 14:10 UTC systemctl showed active (running), no pending job.'
```

The consumer holds its pass lock while AG's `archive-indeterminate` checks
the exact enrolled campaign, plan, signed issuance, executor binding and
terminal receipt. AG fences recovery, Docket settlement and executor access
through the WAL checkpoint and move. Use the matching local AG and Docket
versions with the original genesis-pinned files. Missing evidence, a busy
writer, a changed binding, an unfinished reservation or a receipt that can
settle the attempt causes refusal. Let ordinary recovery handle settleable
receipts. Never move an indeterminate campaign by hand.

On success the command prints `archived_indeterminate` and the archive
path. Keep the following private files together under
`<database dir>/archive/<campaign>/` and retain the original Docket and
executor stores in place.

- AG's `ag-disposition.json` preserves the request, operator UID and time,
  reason, attestation, inspection and, under `files`, the SHA-256 of the
  database and each intervention sidecar. AG makes this file durable before
  retiring the checkpointed database and its sidecars.
- The archived database retains `reconciliation_required`. There is no new
  settlement, non-occurrence, retry or completion.
- The consumer's `disposition.json` preserves the episode, testimony and
  inspection. The consumer writes it and closes the episode only after AG
  confirms the exact archive and request, and the database and every
  sidecar AG recorded (`.intervention-receipts`,
  `.intervention-submissions.lock`) are in the archive at their recorded
  digests with none left in the live directory.

Both dispositions keep the first unknown under
`inspection.current.state.reconciliation_required.indeterminate` with its
`evidence` and `reconciliation` digests. They also keep the full terminal
receipt under `inspection.executor_receipt` and its SHA-256 digest under
`inspection.executor.receipt`. Preserve both even when the digests differ.

If interrupted before closure, repeat the identical consumer command.
AG checks each file in both locations and finishes incomplete moves. The
consumer can then finish journaling and closing the episode. If the evidence
or testimony differs or an older partial move lacks AG's disposition, keep
the timer paused and investigate the refusal. Preserve both locations.

Check `--status` again. The concern now reads PRESENT with
`facts.archived_indeterminate` naming the attempt. This means no active
attempt awaits settlement. Its historical outcome remains unknown. The
public snapshot carries the same detail at
`observation.archived_indeterminate` separately from pending facts. Resume
the timer if previously running. The original episode and its window stay
fenced. A distinct outage after the window needs a new campaign and all
normal checks, including available grant uses.

## Runtime premises (declared)

- **Same root.** The unit runs `User=root`: the consumer, AG's issuer key,
  Docket's state, the grant journal and `ag-effectd` are all root on one
  host. The consumer holds no authority of its own; AG admits only the
  owner-pinned plan digests (`admitted_plans`), Docket derives standing only
  from the owner's bounded grant. Root can replace all of it.
- **Sandbox.** `ProtectSystem=strict`; writable: `/var/lib/constellation-remediation`
  (consumer state, AG campaign and archive, Docket state, executor attempt
  store, grant use journal) and `/var/lib/nq-ops` (SQLite `-shm` for the
  resolvers' reads). `/etc/constellation-remediation` and `/etc/nq` are
  read-only. Only `AF_UNIX` (the systemd bus); the model decider's drop-in adds
  `AF_INET`/`AF_INET6`.
- **Campaign lifecycle.** One AG campaign per condition episode at the path
  `ag-effectd.deployment.json` pins (`ag.database`). Before opening the next
  episode the consumer archives a finished campaign (completed, halted,
  settled, or observation pending) to `<database dir>/archive/<ms>-<pass>/`.
  `ag-effectd` refuses any issuance whose campaign is not the one at the
  pinned path, so an archived campaign's issuance can never execute. A
  completed occurrence cannot be continued, so continuation occurrences in
  one campaign are not used across episodes.
- **Refused dispatch wedges.** When Docket refuses custody (grant exhausted,
  revoked, expired) AG stays at `authorization_consumed`: AG has no halt from
  that state and the consumer never automatically archives spent, unresolved authority.
  Later episodes abstain (`prior_campaign_unresolved`) and the evaluator
  pages at window expiry until the operator archives the campaign by hand
  (stop the timer; move `campaign.sqlite*` to `archive/`). Declared limit.
- **The sandbox can write what bounds it (review F3).** The writable paths
  cover the grant use journal, Docket custody state, the AG campaign
  database, the executor attempt store and the NQ ops store that holds the
  pre- and postcondition evidence, and the process tree reads the AG issuer
  key. `docket` takes its standing resolver from argv (only `ag-loopctl`
  checks it against the profile). So `max_uses`, revocation and the
  independence of the postcondition hold only while the consumer binary is
  the reviewed one. The profile pins the resolver wrappers' bytes, not
  `constellation-nq-unit-resolver` or `nq`. Not yet mitigated: running the
  resolvers as `nq` via `systemd-run` (so `/var/lib/nq-ops` leaves
  `ReadWritePaths`) and Docket pinning its own standing resolver.
- **Torn grant journal entry (review F5).** A crash between the `O_EXCL`
  create and the write of `use-NNNNNN.json` leaves an empty entry; every
  later derivation then refuses (`journal-entry-document`) and remediation
  stops (fail closed, the evaluator pages). Repair is an owner step: enroll a
  new grant with a new, empty journal and a new pin (Docket
  `execution-standing-enrollment.md`, "Torn journal entry").
- **D-Bus address from the environment (review F6).** `ag-effectd` connects
  with `Connection::system()`, which honours `DBUS_SYSTEM_BUS_ADDRESS`. The
  consumer clears the environment of every command, which is the only thing
  pinning the executor to `unix:path=/run/dbus/system_bus_socket` today.
- **Grant has no rate limit.** Per-episode attempts are bounded by the
  consumer and by `max_uses`; choose a small `max_uses` and a short validity.
- **Start only.** v1 starts a not-active unit (prestates enrolled per plan);
  it never restarts an active-but-wedged unit.

### Canary collection cadence

Before host qualification, inspect the `svc-attention-canary` watcher's
`[watchers.schedule]` in `/etc/nq/nqd-ops.toml`. Use `interval_seconds = 30`
for the profile's 60-second testimony reliance. A 60-second sleep after
collection allows the freshness sweep to publish `cannot_evaluate` before
the next collection completes (#71). Keep the testimony reliance and the
enrolled resolver's evaluation recency unchanged. Collection failures or
long delays must still refuse authorization; this cadence is not a guarantee
of continuously qualified evidence. Preserve other watcher schedules.

The retained #71 evaluation was at 05:36:39.403Z, with a 90-second resolver
recency bound. The subsequent 05:37:09.693Z evaluation expired testimony
observed at 05:36:09.654Z (age 60.039 seconds). The earlier inferred
future-sample diagnosis used the wrong recency bound and is withdrawn.

## NQ maintenance resource context

`nq-ops-as-nq` reads the loaded `nqd-ops.service` before starting its
transient unit. The wrapper copies finite positive `MemoryMax` and
`LimitFSIZE` byte limits and requires equal soft and hard file-size limits.
The service must already use the 200% CPU and no-swap profile. A failed
query, invalid property set or unsupported limit refuses before NQ starts.

Use the wrapper for writable initialization so that NQ persists a capacity
envelope compatible with the daemon and subsequent maintenance. NQ derives
this envelope from the filesystem and the effective per-file limit at
initialization. Reopening with incompatible limits refuses. The per-file
limit and process memory ceiling do not describe aggregate store capacity.
The wrapper takes its limits at admission, so finish outstanding maintenance
before changing the service's resource policy. Installed qualification must
verify the actual service and child limits.

The source and fixture checks cover the sandbox, argument forwarding,
resource limits and refusal cases with substituted manager and launcher paths.

```sh
python3 -B -m unittest discover -s packaging/remediation -p 'test_nq_ops_*.py'
```

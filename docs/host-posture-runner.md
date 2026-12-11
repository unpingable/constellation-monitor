# Installed filesystem-capacity host-posture runner

`constellation-host-posture` is the narrow installed composition for
`nq.host_filesystem_capacity.pressure/v1`. It coordinates existing NQ,
correspondence, Pulse, consequence-adapter, projection and publication APIs;
it defines no new diagnostic threshold, consequence rule or general scheduler.

The selected NQ watcher belongs exclusively to this service. Run it in a
newly initialized store with `nqd` inactive for that watcher. The service owns
the local-successor acquisition cadence; a second scheduler must not run the
same obligation. NQ remains responsible for invoking the packaged
`nq-host-resource-helper` under its admitted cross-UID boundary. The installed
service unit therefore needs the same narrowly reviewed helper-launch
capability envelope as the released NQ unit; the runner does not bypass NQ or
invoke the helper directly.

Start authoring with:

```sh
constellation-host-posture example-config > host-posture.toml
```

Release builds embed the clean source commit/tree, exact toolchain/target,
profile/features and `Cargo.lock` digest supplied by the clean-build producer.
`--build-info` emits that record without loading configuration. If a build
omits a field, the probe and rendered example say `unavailable`, and offline
qualification refuses it rather than inventing an identity. Preparation also
requires the configured source/build record to equal the embedded record.

Installation renders that example to a root-owned configuration, creates a
dedicated non-root service identity and private state/publication directories,
and installs the exact runner, NQ executable/configuration, sealed profile and
qualification package outside that identity's write authority. `run` and
`preflight` verify the effective uid, file ownership/modes and ancestors. The
offline `enroll` and `prepare-qualification` commands may instead be run by the
governance/install principal.

Preflight and run take the same stable-file writer lock and require private,
service-owned `intent` and `audit` directories. The configured projection
cadence plus the reactor command-response timeout must meet an explicit
withdrawal-publication tolerance no greater than five seconds for this
installed profile. The reactor admits no deliberate deadline delay and uses
file-synced journal durability. Publication is exactly `state_root/status`, so
the same stable writer lock covers journal, occurrence and publication state.

The finite setup sequence is:

1. Initialize and admit the native NQ filesystem-capacity watcher and retain
   its first ordinary `nq.diagnostic_execution.v2` artifact.
2. `enroll CONFIG INITIAL_ARTIFACT` copies NQ-owned semantic identities and
   hashes the exact installed NQ executable/configuration into the existing
   correspondence profile schema.
3. Supply canonical retained corpus/results plus clean source/build identities
   in the qualification section. `prepare-qualification CONFIG NEW_DIRECTORY`
   executes no command and preserves the recorded outcomes while creating the
   existing manifest/report/certificate/acceptance objects.
4. Install that directory read-only, run `preflight CONFIG` as the service
   identity, then start `run CONFIG`.

`run` never creates or accepts a certificate. It remeasures the installed
executable and active semantic values against the separately retained accepted
package and requires `QualifiedAndMatched`. Every restart uses a fresh process
occurrence and activation, recovers only journal history, and starts with no
support or deadlines. The first publication is unknown. Acquisition runs on a
separate bounded worker so periodic projection continues while NQ is blocked;
silence therefore becomes unknown when Pulse support expires. Clean stop also
withdraws support and publishes unknown. The SIGTERM/SIGINT/SIGHUP handler is
installed before the journal is opened, so a stop during startup, or during a
journal append, still ends through the clean shutdown with every begun append
committed. Journal damage, exhausted bounds,
package mismatch, pathname custody failure and a concurrent writer fail closed.
The exact loaded configuration digest and fresh process identities are emitted
at preflight/startup. Journal bytes/records are bounded by the owner journal;
the persistent intent/audit and immutable publication stores have aggregate
entry ceilings that survive restart and fail closed when exhausted. Retention
or rotation is an explicit governed installation operation, not an automatic
runner cleanup policy.

Before each occurrence the acquisition worker runs `nq admin expire-due`
through the same pinned NQ executable and configuration, under a 120 s bound
that is separate from the unchanged 60 s acquisition deadline. NQ performs its
scheduled ordinary-history expiry there, before the Pulse frame is sealed, so
a due expiry batch no longer runs inside the sealed acquisition. When NQ's
schedule is not due the step reports `deferred` from the persisted schedule
alone. A completion lets the occurrence proceed. When it committed (the
retention generation advanced), the following acquisition finds its schedule
satisfied; a completion that committed nothing leaves the schedule due, and
the acquisition repeats NQ's attempt as before. A refusal, an invalid report,
an NQ failure or the 120 s bound ends the turn with
`maintenance_refused code=… detail=…` on stderr: no intent is written, no
sequence is used and nothing is delivered. Existing support then expires on
its own schedule, and the projection becomes unknown if maintenance keeps
failing. A non-deferred step writes
`due_expiry_maintenance attempt=… pending=… elapsed_ms=…`. The bound permits
about twice the observed cost of one due batch on a large store; it is not a
latency guarantee. A store whose due batch persistently exceeds it stops
producing support until its retained history is reduced. Because the step
requires an NQ executable that provides `admin expire-due`, adopting it means
re-enrolling the pinned executable. The report format is pinned by the shared
vector `crates/pulse-nq-load-correspondence/tests/fixtures/expire_due_report_v1.json`,
which NQ carries with identical bytes.

The publication count is reconstructed from all retained objects and temporary
files after taking the writer lock. During that process occurrence, successful
new immutable objects increase the count; publishing identical bytes again
uses the existing object. Each cycle checks directory identities and drains a
bounded Linux inotify stream, rather than statting every retained object.
Ordinary changes outside the publisher invalidate the count and require a new
complete census; symlinks and non-regular entries still refuse. An unexpected
change during a publication, directory replacement, lost watch, queue overflow
or more than sixteen 4096-byte event batches refuses the operation. Lost event
continuity stays latched until a new process constructs new watches and a new
census. A failed stage or commit invalidates the count because it may have
retained an immutable object; a subsequent terminal withdrawal must recount it.
No artifacts are deleted and no capacity limit is increased.

This accounting depends on the same exclusive writer custody as publication.
It does not authorize another principal to mutate the namespace while ignoring
the lock, nor make publication atomic against such a concurrent writer. The
publisher's existing exact-object and pointer checks remain in force. The
namespace watcher reconciles the existing projector's candidate/create/link/
rename sequence; changes to that sequence must update its behavioral tests.
Startup census and journal recovery still scale with retained history, so this
change does not supply a retention policy or bound startup latency. Ordinary
steady-state projection no longer repeats that history scan. Linux inotify
availability is required; allocation or watch failures refuse startup.

The census uses directory-entry file types instead of reading each child's
inode metadata when the filesystem provides the type. The standard library
falls back to no-follow metadata where necessary. Symlinks and non-regular
entries still refuse, and the exact counts and capacity limits are unchanged.
On Linux with native entry types, run the explicit syscall regression with
`cargo test -p constellation-host-posture --lib store_census_avoids_per_entry_metadata_syscalls -- --ignored --nocapture`
and `strace` installed. This measures child metadata calls, not startup latency.

## Reactor custody failure

The Pulse reactor latches every custody failure for the life of its process.
After a command response timeout, mailbox overload, wakeup or journal
failure, actor termination or explicit blindness it never reports
`Operational` again, and every live admission is refused. The runner does not
retry, reset or rebuild the reactor in-process. It reads the reactor condition
at least every 200 ms; the first time it sees any condition other than
`Starting` or `Operational` it:

1. publishes the projection in that cycle, which is unknown because live
   admission is refused;
2. writes one stderr line naming the condition, its detail, the unknown
   artifact and that it is terminating for supervision;
3. stops the acquisition worker, declares blindness, publishes the final
   unknown and shuts the reactor down, as on any other terminal error;
4. exits with status 75 (`EX_TEMPFAIL`). Status 2 is a usage fault and status
   1 is every other runner refusal.

The packaged unit restarts only this case: `Restart=no` with
`RestartForceExitStatus=75` and `RestartSec=30s`. The owner asked for one
narrow recovery contract, and only the latched-custody exit has evidence that
a fresh process is the right recovery. Preflight failures, runner refusals
(exit 1), usage faults (exit 2), panics and OOM kills are not restarted and
stay visible to the owner. A restart is a fresh
process occurrence and activation, as described above, so recovery comes from
a new reactor and journal recovery, never from clearing the latch. The
projection stays unknown from the latch until the new process verifies an
occurrence. `StartLimitIntervalSec=1h` with `StartLimitBurst=5` bounds this:
a sixth start within an hour leaves the unit failed, the runner stops
publishing, and the stopped runner is reported through
`nq-no-fresh-acquisition`, `host-posture-unknown` and any `service-down`
watcher of the unit. Nothing restarts it automatically after that. An
operator can start it manually once the one-hour interval has passed; inside
the interval it needs `systemctl reset-failed` first. Each restart consumes occurrence and publication
capacity: the intent/audit and publication stores persist across processes
and count toward `maximum_occurrences` and `maximum_publications`, and each
process adds at least an initial and a final unknown publication. A unit
that exhausts either bound exits 1 and is not restarted.

A latch that recovers by restart still leaves a record. The unknown artifacts
stay in the publication store and in the `CURRENT` history. The
`reactor_custody_lost` stderr line stays in the unit journal, and the unit's
`NRestarts` counter rises. Attention raises `host-posture-unknown` only if
unknown persists past 600 s, so a latch followed by a quick recovery pages
nobody. Per-latch operator visibility beyond this record is the open telemetry
item Monitor #14 (host-posture runner metrics textfile); this change does not
add it.

Exit 75 is not guaranteed when the reactor actor itself is wedged, for
example blocked in fsync. The final `reactor.shutdown()` joins the actor
thread without a time bound, so such a process stays active but publishes
nothing more. Nothing turns into success: `host-posture-unknown` fires once
`fresh_until` passes and `nq-no-fresh-acquisition` fires on the missing
publications, and `TimeoutStopSec=90` bounds a stop request.

The example's 2,048 occurrences at a 60-second cadence are a bounded
qualification profile (about 34 hours), not a sustained-production retention
claim. A production retention envelope requires an explicit owner-approved
capacity and rotation/disposition procedure before deployment.

The live reactor borrows retained sparse events when capturing the journal and
releases the journal object's duplicate decoded payload cache after rebuilding
its duplicate/refusal indexes. Durable journal bytes, record-count/file bounds,
activation and policy identity checks, contradiction custody and restart-UNKNOWN
behavior are unchanged. Runtime historical state and identity indexes still grow
within their declared bounds; this is not compaction or a fixed-memory retention
promise. Do not delete or trim the journal to reduce the runner's memory use.

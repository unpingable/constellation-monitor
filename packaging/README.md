# Host-posture executable identity

The package contains four native executables,
`constellation-host-posture`, `constellation-status`, `pulse-nq-load-support`
and `pulse-nq-filesystem-support`, plus three role symlinks to load support.
`constellation-status`, `pulse-nq-load-support` (including its role names),
and `pulse-nq-filesystem-support`
accept sole `--build-info`, `--version` and `-V` before configuration, stdin,
state or Linux source acquisition. Metadata schema
`constellation.host_posture_helper.build_info.v1` reports component, version,
source commit, builder ID, compiler, target and debug-assertions flag. Source
and build declarations use `MONITOR_SOURCE_COMMIT` (40 lowercase hex digits)
and `MONITOR_BUILD_IDENTITY` (1–256 printable ASCII bytes without spaces).
Absent development declarations are null; malformed explicit declarations
fail compilation. Runtime environment variables cannot replace compiled values.

The main host-posture executable keeps its existing
`constellation.host_posture.build_info.v1` structure and stamp inputs, including
source archive and Cargo.lock digests, compiler, target, profile and feature set.
Its enrollment and qualification records remain byte-specific. Rebuilding does
not carry an old qualification verdict forward or authorize re-enrollment.

Before compiling a release cohort, set both `MONITOR_*` declarations and the
existing `CONSTELLATION_HOST_POSTURE_*` stamp variables from the same exact
source archive, Cargo.lock and compiler. Assembly requires an identical source,
compiler, target, release/debug profile, crate version and production feature
set `[]` across the main stamp and helpers. It probes only staged copies and
records before/after SHA-256 values. All three relative role symlinks are checked
and probed under their invoked names. The receipt is embedded under
`/usr/share/doc/constellation-host-posture/build-identity.json` and emitted as
an identical `.build-identity.json` sidecar beside the Debian package.

The receipt schema is `constellation.host_posture_helper.package_build_identity.v1`.
This records builder declarations and exact packaged bytes under exclusive
staging custody. It grants no action authority and does not establish operational
qualification. `QUAL_INPUT_DIR` remains optional and must contain results from
the actual check commands; this change does not fabricate or relabel them.

`packaging/build-jammy-deb.sh COMMIT VERSION BUILD_ID WORK_DIR` is the
checked-in Jammy recipe for the whole package. It fetches the locked
dependencies once into the build’s Cargo home, then builds
with the stamps above, runs `host-posture-qualify.sh` for the qualification
inputs and assembles the `.deb` offline, and writes a build record. Build
release packages from a commit on this repository's `dev/operator-beta`. The
binaries embed the Cargo home path, so packages built outside this recipe
reproduce its stamps but not its bytes. Keep the pinned NQ Git checkout
intact for its workspace-level protocol fixtures and profile source digest.

### Pairing with nq-ng

Build nq-ng first. For qualification and both package builders, export
`NQ_DEB` pointing to the selected nq-ng file,
`NQ_BUILD_RECORD` pointing to its trusted `BUILD-RECORD.json`, and
`NQ_REPO` pointing to a local NQ repository containing the recorded source
commit and the qualified revision in `check-nq-pair.py`. The package depends
on exactly the recorded Debian version. If supplied, `NQ_DEB_VERSION` must
agree with it.

The builder compares the profile and protocol trees, native load and filesystem
helpers, fixtures, manifests, lockfile and toolchain at those commits. It
also checks for the qualified host descriptor and semantic ID in the staged
load helper and the evaluator digest in the filesystem helper. Qualification
and assembly hash the selected file against the NQ record's `package_sha256`.
The frozen identity, packaged receipt and Jammy build record carry the same
`nq_package` object with that digest, filename, version and source commit.
Assembly with qualification inputs refuses a different pair.

Debian dependencies constrain only the version. Before installing from a file,
verify the exact NQ file against the trusted host-posture receipt and keep it
unchanged through installation. Stop if the check fails.

```sh
python3 packaging/check-nq-pair.py --verify-deb "$HOST_POSTURE_RECEIPT" "$NQ_DEB"
```

These checks assume trusted build inputs and do not verify installed files.
Re-enroll the diagnostic basis and acquire fresh evidence for the selected pair.

The qualification recipe runs a positive build identity check with all eight
release declarations supplied. It builds the negative control with those eight
inputs unset in a fresh `unstamped-target` directory. That control requires
each field to equal the probe's documented `unavailable` value. The recipe
records only executed controls and emits a corpus for package enrollment only
after both exact tests pass. The unstamped target only supplies test evidence.
The packaged executables and build-identity sidecar still come from the stamped
release build. Before packaging, the recipe requires the same enrollment
decoders as `prepare-qualification` to accept the frozen corpus and results.
The decoder check is retained beside the measured command records.

## Final production selection and packaging

The qualifier interface remains:

```text
CARGO_NET_OFFLINE=true packaging/host-posture-qualify.sh WORK BIN OUT SOURCE_COMMIT
```

`BIN` identifies the HP executable emitted by the qualifier's owning final
production build, normally the selected production target's
`release/constellation-host-posture`. The qualifier records that build first
with actual Cargo compiler-artifact JSON. All four selected executable origins
must occur in that one successful build and match the expected HP input; an
arbitrary prebuilt directory or common source stamp is not build provenance.
The selected artifact/profile/features and original paths are retained in
`OUT/frozen-cohort.json`, alongside the existing per-executable build-identity
record and hashes of production argv/stdout. Individually built mixed inputs
are not supported by this path without their own separately accepted origins.

The qualifier copies ordinary executable files (never hard links) into new
`OUT/frozen-bin`, outside the production Cargo target, creates the existing
relative aliases, and freezes the directory/files as `0555`. Existing run, frozen-cohort or result output
refuses before another production writer; reconcile the original producer
rather than replacing its records. Source/feature checks run
with `CARGO_TARGET_DIR=OUT/test-target`. Filesystem CLI tests explicitly select
`PULSE_FS_TEST_BINARY=OUT/frozen-bin/pulse-nq-filesystem-support`. The qualifier verifies the whole cohort after each step, treating the two
host-posture identity controls as one pair. No production build follows
selection or qualification. Frozen custody stays exclusive; read-only mode is
not a claim that an owner can never chmod a file, and any selected member's
substitution refuses even if HP is unchanged.

After successful qualification, the owning packaging call is:

```text
QUAL_INPUT_DIR=OUT packaging/build-deb.sh VERSION ARCH OUT/frozen-bin PACKAGE_OUT
```

With `QUAL_INPUT_DIR`, the builder requires the same frozen `BIN_DIR`, checks
all selected hashes before/after staging, and verifies the actual Debian
payload against those same frozen identities. It preserves the canonical
corpus/results schemas and embeds the frozen provenance receipt with the real
check records. `QUAL_INPUT_DIR` remains optional for ordinary unqualified
assembly; omitting it does not supply qualification. The qualifier's canonical
results retain actual reordered argv, sequence, stream digests, exits and
observed counts; exact source case passes are read rather than invented.

`test_host_posture_qualification.py` uses bounded Cargo/compiler/build-info
stand-ins to reproduce the old late-writer defect and exercise the real shell,
identity helper and packager. It is apparatus evidence, never a Rust/native
qualification result. The distinct-real-UID filesystem handoff case and its
native/currentness limits are documented in
`docs/nightshift-filesystem-support-v1.md`.


The final selected FS entry retains `production_dependency_inventory` in
`frozen-cohort.json`. It preserves the complete ordered successful public
Cargo JSON stream of the owning four-helper release build, including every
compiler-artifact and build-script record, actual per-record features,
package/version identifiers, targets and profiles. It also binds the actual
argv/raw stream digests, compiler/source/lock inputs, and one unique selected
record plus exact ELF hash for every frozen helper. This is a cohort superset
inventory. It does not claim minimal FS dependency reachability, feature
unification analysis or NQ realization equivalence.

The existing tool exposes:

```text
python3 packaging/frozen-helper-cohort.py inventory CARGO_JSON ARGV_JSON PRODUCTION_TARGET OUTPUT
```

`inventory_preimage` and `verify_inventory` own the shared digest seam.
Exclude only top-level `sha256`; encode sorted compact ASCII JSON with
`ensure_ascii=True`, `allow_nan=False`, exact integers and no trailing newline.
This is not NQ canonicalization. Shared exact vectors are under
`artifacts/host-posture-production-inventory-v1`; the runtime realization value
remains `sha256:` followed by the inventory's 64-hex `sha256`. Internal digest
consistency supplies no qualification authority.

Before the production compiler, `record-build-identity.py check-declarations
ARCH TARGET release` checks the existing HP declaration contract. The companion
`derive-declarations` command emits the canonical values from explicit Monitor
source/build, tree/lock, toolchain and native target inputs. The five HP
repository/commit/target/profile/features declarations are required.

An explicitly admitted continuation can use an already successful production
receipt instead of rebuilding its selected bytes:

```text
QUAL_REUSE_FROZEN_COHORT=/absolute/prior/frozen-cohort.json packaging/host-posture-qualify.sh WORK BIN OUT SOURCE_COMMIT
```

This verifies the original four frozen files, raw production argv/stdout/stderr/
exit hashes and source inputs before any Cargo check. It runs no production
build/freeze, writes `selection_inherited_from`, and packages the same receipt's
`frozen_bin_dir`. Existing output still refuses. The continuation's `run` and
`results.json` contain only commands it actually executes; original compiler
evidence is data under `production-input/production.{argv.json,stdout,stderr,exit}`.
Each `production_inputs` entry retains its original absolute path/hash/size and
its relative `packaged_path`. The packager verifies that bundle before embedding
it beside the existing qualification records. No historical command is copied
into a new run or claimed to have executed again.

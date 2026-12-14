#!/usr/bin/env bash
# Produce host-posture's local qualification inputs (QUAL_INPUT_DIR for build-deb.sh) for the exact source in WORK and
# the binary already built there: run the check commands, record argv/stdout/stderr/exit per command (run/), then
# assemble hostile-corpus.json and results.json in the canonical form `prepare-qualification` decodes (compact JSON,
# field order as below, no trailing newline). Honest capture only: a failing command is recorded as failing.
# Until cartography #94 this procedure existed only as a copy inside the shipped package (run/run-checks.sh) and the
# assembly step existed nowhere.
#   host-posture-qualify.sh WORK BIN OUT SOURCE_COMMIT       (run inside the build image, toolchain on PATH)
set -euo pipefail
WORK=$1 BIN=$2 OUT=$3 COMMIT=$4
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd -P)
cd "$WORK"
export CONSTELLATION_HOST_POSTURE_TOOLCHAIN_IDENTITY="${CONSTELLATION_HOST_POSTURE_TOOLCHAIN_IDENTITY:-$(rustc --version)}"
[[ ${CONSTELLATION_HOST_POSTURE_SOURCE_COMMIT:-} == "$COMMIT" ]] || {
    echo 'qualification source commit must agree with the release stamp' >&2
    exit 2
}
R=$OUT/run
mkdir "$R"
sha256sum "$BIN" > "$R/binary-before.sha256"
i=0
run() {
    local name=$1 code=0
    shift
    i=$((i+1))
    local record=$R/$i-$name
    python3 -c 'import json, sys; print(json.dumps(sys.argv[1:]))' "$@" > "$record.argv.json"
    "$@" > "$record.stdout" 2> "$record.stderr" || code=$?
    printf '%s\n' "$code" > "$record.exit"
    printf '[%s %s] exit %s\n' "$i" "$name" "$code"
}
run fmt cargo fmt --all -- --check
run clippy cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
run focused cargo test --locked -p constellation-host-posture --release --all-targets -- --nocapture --test-threads=1
# constellation-attention is a separate package whose evaluator tests drive the
# debug-build-only `--now` hook; the ordinary debug workspace checks cover it.
run workspace cargo test --locked --release --workspace --exclude constellation-attention --all-targets --all-features --no-fail-fast -- --test-threads=1
run stamped cargo test --locked -p constellation-host-posture --release --lib \
    tests::build_probe_preserves_supplied_identity -- --exact --ignored
unstamped=$OUT/unstamped-target
mkdir "$unstamped"
trap 'rm -rf -- "$unstamped"' EXIT
run unstamped env \
    --unset=CONSTELLATION_HOST_POSTURE_SOURCE_REPOSITORY --unset=CONSTELLATION_HOST_POSTURE_SOURCE_COMMIT \
    --unset=CONSTELLATION_HOST_POSTURE_SOURCE_TREE_DIGEST --unset=CONSTELLATION_HOST_POSTURE_TOOLCHAIN_IDENTITY \
    --unset=CONSTELLATION_HOST_POSTURE_TARGET_TRIPLE --unset=CONSTELLATION_HOST_POSTURE_BUILD_PROFILE \
    --unset=CONSTELLATION_HOST_POSTURE_ENABLED_FEATURES_JSON --unset=CONSTELLATION_HOST_POSTURE_CARGO_LOCK_DIGEST \
    --unset=RUSTC_WRAPPER --unset=RUSTC_WORKSPACE_WRAPPER --unset=CARGO_BUILD_RUSTC_WRAPPER \
    --unset=CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER --unset=CARGO_BUILD_BUILD_DIR CARGO_TARGET_DIR="$unstamped" \
    cargo test --locked -p constellation-host-posture --release --lib \
    tests::build_probe_never_invents_an_unset_identity -- --exact --ignored
run release cargo build --locked --release -p constellation-host-posture -p constellation-status-projection --bins
sha256sum "$BIN" > "$R/binary-after.sha256"
diff "$R/binary-before.sha256" "$R/binary-after.sha256" >/dev/null && echo "binary unchanged" || { echo "BINARY CHANGED"; exit 1; }
cp "$0" "$R/run-checks.sh"
python3 - "$R" "$OUT" "$COMMIT" <<'PY'
import glob, hashlib, json, os, re, sys
run, out, commit = sys.argv[1:]
d = lambda p: "sha256:" + hashlib.sha256(open(p, "rb").read()).hexdigest()
required_witnesses = {
    "focused": ["tests::packaged_example_decodes_with_the_owner_schema",
                "tests::service_local_custody_and_withdrawal_bounds_fail_closed"],
    "stamped": ["tests::build_probe_preserves_supplied_identity"],
    "unstamped": ["tests::build_probe_never_invents_an_unset_identity"],
}
results, total, ok = [], 0, True
confirmed = set()
for argv in sorted(glob.glob(os.path.join(run, "*.argv.json")), key=lambda p: int(os.path.basename(p).split("-")[0])):
    stem = argv[:-len(".argv.json")]
    name = os.path.basename(stem).split("-", 1)[1]
    code = int(open(stem + ".exit").read())
    tests = None
    if name in ("workspace", *required_witnesses):
        stdout = open(stem + ".stdout").read()
        tests = sum(int(n) for n in re.findall(r"^test result: \w+\. (\d+) passed", stdout, re.M))
        total += tests
        if name in required_witnesses and code == 0 and (name == "focused" or tests == 1):
            if all(f"test {test} ... ok" in stdout.splitlines() for test in required_witnesses[name]):
                confirmed.add(name)
    ok = ok and code == 0
    results.append({"sequence": int(os.path.basename(stem).split("-")[0]), "argv": json.load(open(argv)), "exit_code": code,
                    "stdout_digest": d(stem + ".stdout"), "stderr_digest": d(stem + ".stderr"), "observed_test_count": tests})
ok = ok and confirmed == set(required_witnesses)
res = {"schema_version": 1, "command_results": results, "total_tests_passed": total, "all_required_commands_passed": ok}
with open(os.path.join(out, "results.json"), "x") as stream:
    stream.write(json.dumps(res, separators=(",", ":")))
if ok:
    corpus = {"schema_version": 1, "corpus_id": "constellation-host-posture-jammy-%s-v1" % commit[:7],
              "hostile_scenarios": ["executed::tests::build_probe_never_invents_an_unset_identity",
                                    "executed::tests::packaged_example_decodes_with_the_owner_schema",
                                    "executed::tests::service_local_custody_and_withdrawal_bounds_fail_closed"],
              "property_families": ["build-identity-nonfabrication-negative-control", "packaged-example-owner-schema-and-bounds",
                                    "service-custody-and-withdrawal-negative-controls"]}
    with open(os.path.join(out, "hostile-corpus.json"), "x") as stream:
        stream.write(json.dumps(corpus, separators=(",", ":")))
print("qualification inputs: %d tests passed, all commands passed: %s" % (total, ok))
sys.exit(0 if ok else 1)
PY
# Validate the frozen receipt with the same decoder used by prepare-qualification.
# Retain this post-check beside the receipt so it does not hash its own output.
run enrollment-decoder env HOST_POSTURE_QUALIFICATION_INPUT_DIR="$OUT" \
    cargo test --locked -p constellation-host-posture --release --lib \
    tests::packaged_qualification_evidence_decodes_for_enrollment -- --exact --ignored
[[ $(cat "$R/$i-enrollment-decoder.exit") == 0 ]]
grep -Fxq 'test tests::packaged_qualification_evidence_decodes_for_enrollment ... ok' "$R/$i-enrollment-decoder.stdout"

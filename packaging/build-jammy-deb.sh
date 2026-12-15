#!/usr/bin/env bash
# Repeatable Ubuntu 22.04 (jammy) build of the constellation-host-posture
# Debian package from a named source commit, with the stamp inputs that
# `--build-info` reports and the recorded qualification run that
# `prepare-qualification` consumes.
#
# Usage: packaging/build-jammy-deb.sh COMMIT PACKAGE_VERSION BUILD_ID WORK_DIR
#
#   COMMIT           any revision of this repository; resolved to a full id
#   PACKAGE_VERSION  Debian version, for example 0.1.0+performance.20261211.a43.1
#   BUILD_ID         MONITOR_BUILD_IDENTITY for the helpers (1-256 printable
#                    ASCII bytes, no spaces)
#   WORK_DIR         build-owned directory; WORK_DIR/out/PACKAGE_VERSION gets
#                    the .deb, its build-identity sidecar, the qualification
#                    inputs, the build log and BUILD-RECORD.json
#
# Stamps follow the production recipe (cartography
# architecture/beta-observability/testbed/build.sh): source tree digest =
# sha256 of `git archive COMMIT`, lock digest = sha256 of Cargo.lock.
# Dependencies are fetched once with network access. Compilation, the
# qualification checks (packaging/host-posture-qualify.sh) and assembly then
# run with --network=none. The builder image is
# constellation-packager:1.94.0-v1 (Ubuntu 22.04, Rust 1.94.0).
#
# Required: NQ_REPO, NQ_BUILD_RECORD and NQ_DEB from the paired nq-ng build.
# Environment: CONTAINER_ENGINE (podman), BUILD_IMAGE, BUILD_MEMORY (8g),
# BUILD_JOBS (8).
set -euo pipefail
umask 0022
export LC_ALL=C TZ=UTC
[[ $# -eq 4 ]] || { sed -n '7,15p' "$0" >&2; exit 2; }
commit_arg=$1 version=$2 build_id=$3 work=$4
case "$version" in *[!0-9A-Za-z.+:~-]*|'') echo "invalid version" >&2; exit 2 ;; esac
[[ $build_id =~ ^[!-~]{1,256}$ ]] || { echo "invalid BUILD_ID" >&2; exit 2; }
engine=${CONTAINER_ENGINE:-podman}
image=${BUILD_IMAGE:-constellation-packager:1.94.0-v1}
memory=${BUILD_MEMORY:-8g}
jobs=${BUILD_JOBS:-8}
repo=$(git -C "$(dirname -- "${BASH_SOURCE[0]}")/.." rev-parse --show-toplevel)
commit=$(git -C "$repo" rev-parse --verify "${commit_arg}^{commit}")
nq_version=$(git -C "$repo" show "$commit:packaging/check-nq-pair.py" | python3 - amd64)
nq_git=$(git -C "$NQ_REPO" rev-parse --path-format=absolute --git-common-dir)
nq_record=$(realpath "$NQ_BUILD_RECORD")
nq_deb=$(realpath "$NQ_DEB")
mkdir -p -- "$work"; work=$(cd -- "$work" && pwd -P)
src=$work/src-$commit out=$work/out/$version
rm -rf -- "$src" "$out"; mkdir -p -- "$src" "$out" "$src/.cargo-home"
git -C "$repo" archive --format=tar "$commit" | tar -x -C "$src"
tree=$(git -C "$repo" archive --format=tar "$commit" | sha256sum | cut -d' ' -f1)
lock=$(git -C "$repo" show "$commit:Cargo.lock" | sha256sum | cut -d' ' -f1)
epoch=$(git -C "$repo" log -1 --format=%ct "$commit")
image_id=$("$engine" image inspect --format '{{.Id}}' "$image")
run() {
    local network=$1; shift
    "$engine" run --rm --network="$network" --memory="$memory" --memory-swap="$memory" \
        --userns=keep-id -u "$(id -u):$(id -g)" -v "$src":/work -w /work \
        -e HOME=/tmp -e CARGO_HOME=/work/.cargo-home -e CARGO_BUILD_JOBS="$jobs" "$@"
}
# Keep the pinned NQ workspace intact. Its protocol crate includes sibling
# fixtures and its profile build hashes the workspace manifests and sources.
# Per-crate vendoring loses those inputs.
run host "$image" cargo fetch --locked
run none -e MONITOR_SOURCE_COMMIT="$commit" -e MONITOR_BUILD_IDENTITY="$build_id" -e SOURCE_DATE_EPOCH="$epoch" \
    -v "$nq_git:/nq.git:ro" -v "$nq_record:/nq-build.json:ro" -v "$nq_deb:/nq.deb:ro" -e NQ_DEB=/nq.deb \
    -e NQ_REPO=/nq.git -e NQ_BUILD_RECORD=/nq-build.json -e NQ_DEB_VERSION="$nq_version" \
    -e CONSTELLATION_HOST_POSTURE_SOURCE_REPOSITORY=constellation-monitor \
    -e CONSTELLATION_HOST_POSTURE_SOURCE_COMMIT="$commit" \
    -e CONSTELLATION_HOST_POSTURE_SOURCE_TREE_DIGEST="sha256:$tree" \
    -e CONSTELLATION_HOST_POSTURE_CARGO_LOCK_DIGEST="sha256:$lock" \
    -e CONSTELLATION_HOST_POSTURE_TARGET_TRIPLE=x86_64-unknown-linux-gnu \
    -e CONSTELLATION_HOST_POSTURE_BUILD_PROFILE=release \
    -e CONSTELLATION_HOST_POSTURE_ENABLED_FEATURES_JSON='[]' \
    -e VERSION="$version" -e COMMIT="$commit" "$image" bash -c '
set -e
export CONSTELLATION_HOST_POSTURE_TOOLCHAIN_IDENTITY="$(rustc --version)"
rustc --version; cargo --version
# The qualifier builds all four helpers together and freezes the selected bytes.
CARGO_NET_OFFLINE=true packaging/host-posture-qualify.sh /work /work/target/release/constellation-host-posture /work/qual "$COMMIT" \
  > /work/qual.log 2>&1 || { tail -40 /work/qual.log; exit 1; }
tail -n 3 /work/qual.log
QUAL_INPUT_DIR=/work/qual packaging/build-deb.sh "$VERSION" amd64 /work/qual/frozen-bin dist
' > "$out/build.log" 2>&1 || { tail -n 30 "$out/build.log" >&2; exit 1; }
cp -- "$src"/dist/*.deb "$src"/dist/*.build-identity.json "$out/"
mkdir "$out/qual"
cp -r -- "$src"/qual/{run,production-input,frozen-bin,frozen-cohort.json,results.json,hostile-corpus.json} "$out/qual/"
cp -- "$src/qual.log" "$out/"
deb=$out/constellation-host-posture_${version}_amd64.deb
python3 - "$deb" "$commit" "$version" "$build_id" "$image" "$image_id" "$tree" "$lock" "$epoch" \
    > "$out/BUILD-RECORD.json" <<'PY'
import hashlib, json, pathlib, sys
deb, commit, version, build_id, image, image_id, tree, lock, epoch = sys.argv[1:]
# The toolchain is the one the packaged cohort reports; build-deb.sh already
# verified that every executable in the cohort agrees on it.
cohort = json.loads(pathlib.Path(deb[:-len(".deb")] + ".build-identity.json").read_text())
identity = cohort["executables"]["constellation-host-posture"]["build_info"]["toolchain_identity"]
if not identity.startswith("rustc "):
    sys.exit("unexpected toolchain identity: " + identity)
toolchain = identity.split()[1]
print(json.dumps({
    "schema": "constellation.host_posture_package_build_record.v1",
    "source_commit": commit, "package_version": version, "build_id": build_id,
    "package": pathlib.Path(deb).name,
    "nq_package": cohort["nq_package"],
    "package_sha256": "sha256:" + hashlib.sha256(pathlib.Path(deb).read_bytes()).hexdigest(),
    "builder_image": image, "builder_image_id": image_id, "toolchain": toolchain,
    "source_tree_digest": "sha256:" + tree, "cargo_lock_digest": "sha256:" + lock,
    "source_date_epoch": int(epoch),
}, indent=2, sort_keys=True))
PY
chmod -R u+w -- "$src"; rm -rf -- "$src"
( cd "$out" && sha256sum -- *.deb *.build-identity.json BUILD-RECORD.json build.log > SHA256SUMS )
cat "$out/BUILD-RECORD.json"

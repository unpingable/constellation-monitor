"""Check an NQ package build against both staged Pulse helpers."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

# Qualified nq.host/v1 descriptor and evaluator at the filesystem support pin.
# Requalify these together when changing the source anchor.
REFERENCE = "e7219396ab6c491d45bdd0f1ec17f48edb6aa20e"
DESCRIPTOR = "sha256:c8c10fed1cc5598d953b4defbc98e8c106fc59e035c249d43681698a5c7b4ff9"
EVALUATOR = "sha256:0e2c05b729d2436d98280dd22342181d3821060be6470e173df7fb851e21783c"
# At REFERENCE, nq-profiles/src/identity.rs combines the profile descriptor,
# schema and nq-protocol version with the digest from nq-profiles/build.rs.
# That script walks *.rs under both src trees and hashes itself, the root
# manifest, every Cargo.toml under crates, the lock and the toolchain file.
# Compare whole crate trees (including new files). Also cover inputs outside
# that digest: nq-protocol/src/conformance.rs and tests include_bytes! from
# protocol/fixtures, nq-profiles/tests/systemd_unit_v3.rs uses include_str!
# for the export vectors. Both the native load and filesystem helpers
# depend on nq-build-info (its build.rs generates source declarations).
# Recheck includes and local dependencies when moving REFERENCE.
CLOSURE = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "crates/Cargo.toml", "crates/**/Cargo.toml",
           "crates/nq-profiles", "crates/nq-protocol", "protocol/fixtures",
           "operational-contract/fixtures/systemd-unit-v3/observation-export-vectors.v1.json",
           "crates/nq-host-helper", "crates/nq-host-resource-helper", "crates/nq-build-info")


def host_semantic_id():
    # nq-profiles/src/identity.rs uses canonical JSON for these ASCII strings.
    preimage = json.dumps({
        "schema": "nq.profile_semantic_id.v1",
        "protocol_semantics_version": "nq.helper.v1",
        "descriptor_digest": DESCRIPTOR,
        "evaluator_source_digest": EVALUATOR,
    }, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(preimage.encode()).hexdigest()


def verify_deb(deb, expected):
    digest = hashlib.sha256()
    with Path(deb).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    if "sha256:" + digest.hexdigest() != expected:
        raise ValueError("NQ package SHA-256 mismatch")


def check(arch, staged=None):
    if not os.environ.get("NQ_BUILD_RECORD"):
        raise ValueError("missing NQ_BUILD_RECORD")
    record = json.loads(Path(os.environ["NQ_BUILD_RECORD"]).read_bytes())
    if not isinstance(record, dict) or record.get("schema") != "nq.package_build_record.v1":
        raise ValueError("expected nq.package_build_record.v1")
    version, source = record["package_version"], record["source_commit"]
    if (not re.fullmatch(r"[0-9][0-9A-Za-z.+:~-]*", version)
            or subprocess.run(["dpkg", "--validate-version", version]).returncode):
        raise ValueError("invalid NQ package version")
    if record["package"] != f"nq-ng_{version}_{arch}.deb":
        raise ValueError("NQ package name, version or architecture mismatch")
    if os.environ.get("NQ_DEB_VERSION", version) != version:
        raise ValueError("NQ_DEB_VERSION differs from the NQ build record")
    if not os.environ.get("NQ_DEB"):
        raise ValueError("missing NQ_DEB")
    verify_deb(os.environ["NQ_DEB"], record["package_sha256"])
    if not re.fullmatch(r"[0-9a-f]{40}", source):
        raise ValueError("expected full NQ source commit")
    # Compare committed trees, independent of the checkout's current branch.
    repo = os.environ.get("NQ_REPO")
    if not repo:
        raise ValueError("missing NQ_REPO")
    result = subprocess.run(["git", "--no-replace-objects", "-C", repo, "diff", "--quiet",
                             REFERENCE, source + "^{commit}", "--",
                             *(":(top)" + path for path in CLOSURE)])
    if result.returncode:
        raise ValueError(f"NQ {source} profile/evaluator closure differs or is unavailable")
    if staged is not None:
        load = (Path(staged) / "pulse-nq-load-support").read_bytes()
        if DESCRIPTOR.encode() not in load or host_semantic_id().encode() not in load:
            raise ValueError("staged Pulse load profile differs from qualified NQ host v1")
        if EVALUATOR.encode() not in (Path(staged) / "pulse-nq-filesystem-support").read_bytes():
            raise ValueError("staged Pulse filesystem evaluator differs from qualified NQ")
    return {key: record[key] for key in ("package", "package_version", "source_commit", "package_sha256")}


if __name__ == "__main__":
    try:
        if sys.argv[1:2] == ["--verify-deb"]:
            _, _, receipt, deb = sys.argv
            verify_deb(deb, json.loads(Path(receipt).read_bytes())["nq_package"]["package_sha256"])
        else:
            print(check(*sys.argv[1:])["package_version"])
    except (KeyError, TypeError, ValueError, OSError) as error:
        sys.exit(f"NQ pairing refused: {error}")

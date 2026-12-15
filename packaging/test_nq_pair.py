"""Exercise the committed source comparison with real, isolated Git trees."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("pair", Path(__file__).with_name("check-nq-pair.py"))
pair = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pair)

# Independent witnesses, including inputs outside the evaluator digest. Keep
# these even if a pathspec is accidentally removed from the checker.
INPUTS = (
    "Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "crates/Cargo.toml",
    "crates/other/Cargo.toml", "crates/other/nested/Cargo.toml",
    "crates/nq-profiles/build.rs", "crates/nq-profiles/src/identity.rs",
    "crates/nq-protocol/src/lib.rs", "protocol/fixtures/valid/request.ndjson",
    "crates/nq-host-helper/src/lib.rs", "crates/nq-host-resource-helper/src/lib.rs",
    "crates/nq-build-info/build.rs",
    "operational-contract/fixtures/systemd-unit-v3/observation-export-vectors.v1.json",
)


class ClosureTests(unittest.TestCase):
    def test_each_input_compared_to_reference_even_with_clean_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def git(*args):
                return subprocess.check_output([
                    "git", "-C", tmp, "-c", "user.name=Fixture",
                    "-c", "user.email=fixture@example.invalid", *args], text=True).strip()

            git("init", "-q")
            for name in INPUTS:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("original")
            git("add", ".")
            git("commit", "-qm", "Reference inputs")
            reference = git("rev-parse", "HEAD")
            deb = root / "nq-ng_1_amd64.deb"
            deb.write_bytes(b"fixture")
            record = root / "record.json"
            with patch.object(pair, "REFERENCE", reference), patch.dict(os.environ, {
                "NQ_BUILD_RECORD": str(record), "NQ_DEB": str(deb),
                "NQ_REPO": tmp, "NQ_DEB_VERSION": "1",
            }):
                for name in (*INPUTS, "crates/new/nested/Cargo.toml", "README.md"):
                    with self.subTest(path=name):
                        path = root / name
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_text("mutation")
                        git("add", "--", name)
                        git("commit", "-qm", "Change one input")
                        source = git("rev-parse", "HEAD")
                        git("checkout", "-q", "--detach", reference)
                        record.write_text(json.dumps({
                            "schema": "nq.package_build_record.v1", "source_commit": source,
                            "package_version": "1", "package": deb.name,
                            "package_sha256": "sha256:" + hashlib.sha256(deb.read_bytes()).hexdigest(),
                        }))
                        if name == "README.md":
                            pair.check("amd64")
                        else:
                            with self.assertRaisesRegex(ValueError, "closure differs"):
                                pair.check("amd64")

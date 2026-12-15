"""Exercise the package identity contract with local executable fixtures."""

import hashlib
import io
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import subprocess
import tarfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "identity", Path(__file__).with_name("record-build-identity.py"))
identity = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(identity)
COMMIT = "0123456789abcdef0123456789abcdef01234567"
NQ_VERSION = "1.2.3+paired.1"
LOAD_PROFILE = ("sha256:c8c10fed1cc5598d953b4defbc98e8c106fc59e035c249d43681698a5c7b4ff9 "
                "sha256:7ea3a5dd5194f12258e407fdbf922436d8fa316bb04be9ce86a8c51881855973")
FS_EVALUATOR = "sha256:0e2c05b729d2436d98280dd22342181d3821060be6470e173df7fb851e21783c"


class PackageIdentityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        # Stand in for an NQ repository with one matching source commit.
        tools = self.root / "tools"
        tools.mkdir()
        git = tools / "git"
        git.write_text(f'#!/bin/sh\ntest "$4" = diff && test "$7" = "{COMMIT}^{{commit}}"\n')
        git.chmod(0o755)
        self.deb = self.root / f"nq-ng_{NQ_VERSION}_amd64.deb"
        self.deb.write_bytes(b"paired package")
        self.digest = "sha256:" + hashlib.sha256(self.deb.read_bytes()).hexdigest()
        record = self.root / "BUILD-RECORD.json"
        record.write_text(json.dumps({
            "schema": "nq.package_build_record.v1", "source_commit": COMMIT,
            "package_version": NQ_VERSION, "package": self.deb.name,
            "package_sha256": self.digest,
        }))
        env = patch.dict(os.environ, {"MONITOR_SOURCE_COMMIT": COMMIT,
                                     "PATH": str(tools) + os.pathsep + os.environ["PATH"],
                                     "NQ_REPO": str(self.root), "NQ_BUILD_RECORD": str(record),
                                     "NQ_DEB_VERSION": NQ_VERSION, "NQ_DEB": str(self.deb),
                                     "MONITOR_BUILD_IDENTITY": "jammy-001",
                                     "CONSTELLATION_HOST_POSTURE_SOURCE_TREE_DIGEST": "sha256:"+"a"*64,
                                     "CONSTELLATION_HOST_POSTURE_CARGO_LOCK_DIGEST": "sha256:"+"b"*64,
                                     "CONSTELLATION_HOST_POSTURE_SOURCE_REPOSITORY":"constellation-monitor",
                                     "CONSTELLATION_HOST_POSTURE_SOURCE_COMMIT":COMMIT,
                                     "CONSTELLATION_HOST_POSTURE_TARGET_TRIPLE":"x86_64-unknown-linux-gnu",
                                     "CONSTELLATION_HOST_POSTURE_BUILD_PROFILE":"release",
                                     "CONSTELLATION_HOST_POSTURE_ENABLED_FEATURES_JSON":"[]",
                                     "CONSTELLATION_HOST_POSTURE_TOOLCHAIN_IDENTITY":"rustc 1.95.0 (fixture)"})
        env.start()
        self.addCleanup(env.stop)
        self.info = {}
        for name in identity.BINARIES:
            self.info[name] = {
                "schema": "constellation.host_posture_helper.build_info.v1", "component": name, "version": "0.1.0",
                "source_commit": COMMIT, "build_id": "jammy-001",
                "rustc": "rustc 1.95.0 (fixture)", "target": "x86_64-unknown-linux-gnu",
                "debug_assertions": False,
            }
            self.write_fixture(name)
        self.info["constellation-host-posture"] = {
            "schema": "constellation.host_posture.build_info.v1", "component": "constellation-host-posture",
            "version": "0.1.0", "source_repository": "constellation-monitor", "source_commit": COMMIT,
            "source_tree_digest": "sha256:"+"a"*64, "cargo_lock_digest": "sha256:"+"b"*64,
            "toolchain_identity": "rustc 1.95.0 (fixture)", "target_triple": "x86_64-unknown-linux-gnu",
            "build_profile": "release", "enabled_features_json": "[]",
        }
        self.write_fixture("constellation-host-posture")
        for name in identity.ALIASES:
            (self.root/name).symlink_to("pulse-nq-load-support")

    def write_fixture(self, name, mutate=False):
        # Each executable is a local fixture; it reads no state or enrollment.
        program = "#!/usr/bin/env python3\nimport sys\n"
        if name == "pulse-nq-load-support":
            program += "# " + LOAD_PROFILE + "\n"
        if name == "pulse-nq-filesystem-support":
            program += "# " + FS_EVALUATOR + "\n"
        program += "assert sys.argv[1:] == ['--build-info']\n"
        program += "from pathlib import Path\nimport json\ninfo=json.loads(" + repr(json.dumps(self.info[name])) + ")\n"
        program += "name=Path(sys.argv[0]).name\nif name in " + repr(identity.ALIASES) + ": info['component']=name\nprint(json.dumps(info))\n"
        if mutate:
            program += "from pathlib import Path\np=Path(__file__)\np.write_text(p.read_text()+'#changed\\n')\n"
        path = self.root / name
        path.write_text(program)
        path.chmod(0o755)

    def receipt(self, arch="amd64"):
        return identity.record(self.root, "0.1.0+test.1", arch)

    def test_records_exact_staged_bytes_and_complete_cohort(self):
        receipt = self.receipt()
        self.assertEqual(receipt["source_commit"], COMMIT)
        self.assertEqual(receipt["build_id"], "jammy-001")
        self.assertEqual(set(receipt["executables"]), set(identity.BINARIES) | {"constellation-host-posture"})
        for name, item in receipt["executables"].items():
            self.assertEqual(item["sha256"], hashlib.sha256((self.root/name).read_bytes()).hexdigest())

    def test_missing_or_mismatched_executable_identity_is_refused(self):
        name = identity.BINARIES[-1]
        for field, value in [("source_commit", None), ("source_commit", "f"*40),
                             ("build_id", None), ("build_id", "different-build"),
                             ("component", "another-binary"), ("schema", "other.v1"),
                             ("version", "0.9.0"), ("rustc", None),
                             ("target", "aarch64-unknown-linux-gnu"),
                             ("debug_assertions", "false")]:
            with self.subTest(field=field, value=value):
                original = self.info[name][field]
                self.info[name][field] = value
                self.write_fixture(name)
                with self.assertRaises(ValueError):
                    self.receipt()
                self.info[name][field] = original

    def test_mixed_build_profile_and_toolchain_are_refused(self):
        name = identity.BINARIES[-1]
        for field, value in [("rustc", "rustc other"), ("debug_assertions", True)]:
            with self.subTest(field=field):
                original = self.info[name][field]
                self.info[name][field] = value
                self.write_fixture(name)
                with self.assertRaisesRegex(ValueError, "inconsistent"):
                    self.receipt()
                self.info[name][field] = original

    def test_owner_stamp_and_role_aliases_must_match_the_staged_helpers(self):
        for field in ["source_commit", "toolchain_identity", "source_tree_digest", "build_profile"]:
            with self.subTest(field=field):
                old = self.info["constellation-host-posture"][field]
                self.info["constellation-host-posture"][field] = "unavailable"
                self.write_fixture("constellation-host-posture")
                with self.assertRaises(ValueError): self.receipt()
                self.info["constellation-host-posture"][field] = old
        self.write_fixture("constellation-host-posture")
        alias = self.root / identity.ALIASES[0]
        alias.unlink(); alias.symlink_to("constellation-status")
        with self.assertRaisesRegex(ValueError, "alias target"): self.receipt()

    def test_assembly_requires_explicit_expected_identity(self):
        for variable, value in [("MONITOR_SOURCE_COMMIT", ""), ("MONITOR_SOURCE_COMMIT", "HEAD"),
                                ("MONITOR_BUILD_IDENTITY", ""), ("MONITOR_BUILD_IDENTITY", "line\nbreak")]:
            with self.subTest(variable=variable, value=value), patch.dict(os.environ, {variable: value}):
                with self.assertRaises(ValueError):
                    self.receipt()

    def test_staged_content_mutation_during_probe_is_refused(self):
        self.write_fixture(identity.BINARIES[-1], mutate=True)
        with self.assertRaisesRegex(ValueError, "changed"):
            self.receipt()

    def test_package_architecture_mismatch_is_refused(self):
        with self.assertRaisesRegex(ValueError, "architecture"):
            self.receipt("arm64")

    def test_package_receipt_matches_the_actual_staged_payload(self):
        output_dir = self.root / "output"
        builder = Path(__file__).with_name("build-deb.sh")
        result = subprocess.run(["bash", str(builder), "0.1.0+test.1", "amd64",
                                 str(self.root), str(output_dir)],
                                cwd="/", capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        stem = output_dir / "constellation-host-posture_0.1.0+test.1_amd64"
        receipt = json.loads(Path(str(stem) + ".build-identity.json").read_text())
        self.assertEqual(receipt["nq_package"], {
            "package_version": NQ_VERSION, "source_commit": COMMIT,
            "package": self.deb.name, "package_sha256": self.digest,
        })
        package = Path(str(stem) + ".deb")
        depends = subprocess.check_output(["dpkg-deb", "-f", package, "Depends"], text=True)
        self.assertIn(f"nq-ng (= {NQ_VERSION})", depends.strip().split(", "))
        tar = subprocess.run(["dpkg-deb", "--fsys-tarfile", str(package)],
                             capture_output=True, check=True).stdout
        with tarfile.open(fileobj=io.BytesIO(tar)) as payload:
            embedded = json.load(payload.extractfile(
                "./usr/share/doc/constellation-host-posture/build-identity.json"))
            self.assertEqual(embedded, receipt)
            for name, item in receipt["executables"].items():
                executable = payload.extractfile("./usr/bin/" + name).read()
                self.assertEqual(hashlib.sha256(executable).hexdigest(), item["sha256"])
        expected = hashlib.sha256(package.read_bytes()).hexdigest()
        self.assertEqual(Path(str(package) + ".sha256").read_text().split()[0], expected)

        checker = builder.with_name("check-nq-pair.py")
        verify = ["python3", checker, "--verify-deb", str(stem) + ".build-identity.json", self.deb]
        subprocess.run(verify, check=True)
        self.deb.write_bytes(b"different bytes, same version")
        result = subprocess.run(verify, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SHA-256 mismatch", result.stderr)

    def test_package_refuses_unpaired_nq_or_staged_pulse(self):
        builder = Path(__file__).with_name("build-deb.sh")
        record = Path(os.environ["NQ_BUILD_RECORD"])
        mutations = [(record, COMMIT), (record, NQ_VERSION),
                     (self.deb, "paired package"), (record, self.digest),
                     (self.root / "pulse-nq-load-support", LOAD_PROFILE),
                     (self.root / "pulse-nq-filesystem-support", FS_EVALUATOR)]
        for index, (path, original) in enumerate(mutations):
            with self.subTest(path=path, original=original):
                output = self.root / f"refused-{index}"
                content = path.read_text()
                path.write_text(content.replace(original, "f" * 40))
                result = subprocess.run(["bash", builder, "0.1.0", "amd64", self.root, output],
                                        capture_output=True, text=True)
                path.write_text(content)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("NQ pairing refused", result.stderr)
                self.assertFalse(list(output.glob("*.deb")))

    def test_package_assembly_refuses_an_unknown_build_without_emitting_a_package(self):
        output_dir = self.root / "refused-output"
        builder = Path(__file__).with_name("build-deb.sh")
        with patch.dict(os.environ, {"MONITOR_SOURCE_COMMIT": ""}):
            result = subprocess.run(["bash", str(builder), "0.1.0+test.1", "amd64",
                                     str(self.root), str(output_dir)], capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(list(output_dir.glob("*.deb")))
        self.assertFalse(list(output_dir.glob(".stage.*")))


if __name__ == "__main__":
    unittest.main()

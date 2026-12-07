"""Behavioral limits regression; only external manager/launcher paths substitute."""
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest

SOURCE = Path(__file__).with_name("nq-ops-as-nq")
BASE = """LoadState=loaded
MemoryMax=2147483648
MemorySwapMax=0
CPUQuotaPerSecUSec=2s
LimitFSIZE=1073741824
LimitFSIZESoft=1073741824
"""


class MaintenanceLimits(unittest.TestCase):
    def invoke(self, properties=BASE, manager_exit=0, arguments=()):
        with tempfile.TemporaryDirectory(prefix="nq limits ") as directory:
            root = Path(directory)
            capture = root / "dispatch.json"
            manager = root / "manager"
            manager.write_text("#!/bin/sh\ncat " + shlex.quote(str(root / "properties")) + "\nexit " + str(manager_exit) + "\n")
            (root / "properties").write_text(properties)
            launcher = root / "launcher"
            launcher.write_text("#!" + sys.executable + "\nimport json,sys,pathlib\npathlib.Path(" + repr(str(capture)) + ").write_text(json.dumps(sys.argv[1:]))\n")
            for tool in [manager, launcher]:
                tool.chmod(0o755)
            script = root / "wrapper"
            script.write_text(SOURCE.read_text().replace("/usr/bin/systemctl", shlex.quote(str(manager)))
                              .replace("/usr/bin/systemd-run", shlex.quote(str(launcher))))
            script.chmod(0o755)
            result = subprocess.run([str(script), *arguments], capture_output=True, text=True, timeout=5)
            return result, json.loads(capture.read_text()) if capture.exists() else None

    def test_dispatch_matches_selected_service_limits_and_preserves_argv(self):
        # Removing any explicit limit or replacing the copied values with a
        # fixed default must fail; inputs/expected bytes are hand-derived.
        for memory, file_size in [("2147483648", "1073741824"), ("4294967296", "8589934592")]:
            with self.subTest(memory=memory, file_size=file_size):
                properties = BASE.replace("2147483648", memory).replace("1073741824", file_size)
                arguments = ("--config", "/etc/nq/nqd-ops.toml", "collect", "literal space; $(touch forbidden)")
                result, argv = self.invoke(properties, arguments=arguments)
                self.assertEqual(result.returncode, 0, result.stderr)
                for setting in ["MemoryMax=" + memory, "LimitFSIZE=" + file_size,
                                "MemorySwapMax=0", "CPUQuota=200%"]:
                    self.assertIn("--property=" + setting, argv)
                separator = argv.index("--")
                self.assertEqual(argv[separator + 1:], ["/usr/bin/nq", *arguments])

    def test_missing_unbounded_malformed_or_unsupported_context_never_dispatches(self):
        # Invalid manager context must refuse before any NQ child launches.
        cases = ["", BASE.replace("LoadState=loaded", "LoadState=not-found"),
                 BASE.replace("MemoryMax=2147483648\n", ""),
                 BASE.replace("2147483648", "infinity"), BASE.replace("2147483648", "0"),
                 BASE.replace("2147483648", "00"), BASE.replace("2147483648", "12G"),
                 BASE.replace("2147483648", "18446744073709551615"),
                 BASE.replace("1073741824", "infinity"), BASE.replace("1073741824", "0"),
                 BASE.replace("LimitFSIZESoft=1073741824\n", ""),
                 BASE.replace("LimitFSIZESoft=1073741824", "LimitFSIZESoft=1048576"),
                 BASE.replace("CPUQuotaPerSecUSec=2s", "CPUQuotaPerSecUSec=infinity"),
                 BASE.replace("CPUQuotaPerSecUSec=2s", "CPUQuotaPerSecUSec=3s"),
                 BASE.replace("MemorySwapMax=0", "MemorySwapMax=1024"),
                 BASE + "MemoryMax=2147483648\n", BASE + "Unknown=property\n"]
        for properties in cases:
            with self.subTest(properties=properties):
                result, argv = self.invoke(properties)
                self.assertNotEqual(result.returncode, 0)
                self.assertIsNone(argv, "unqualified context must not dispatch even a collection")

    def test_manager_failure_never_dispatches_even_with_complete_output(self):
        result, argv = self.invoke(BASE, manager_exit=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertIsNone(argv)


if __name__ == "__main__":
    unittest.main()

"""One real, offline linked-ELF inspection. The build output pin is not a launch grant."""
import os
import re
import stat
import tempfile
import unittest
from pathlib import Path

from scripts.build_pi_core_linux import ROOT, canonical, regular_bytes, sha256
from scripts.check_pi_core_managed_node_elf import inspect
from scripts.prepare_pi_core_os_root import document


class LinkedNodeArtifactTest(unittest.TestCase):
    def test_nominated_executable_and_retained_worker_libraries(self):
        pin = document(regular_bytes(ROOT / "packaging/pi-core/node-no-ring-v1/linked-build-output.json", 2048))
        self.assertEqual(set(pin), {"schema", "node_sha256", "node_bytes"})
        self.assertEqual(pin["schema"], "aragorn/managed-node-linked-build-output/v1")
        self.assertTrue(isinstance(pin["node_sha256"], str) and re.fullmatch("[a-f0-9]{64}", pin["node_sha256"]))
        self.assertTrue(type(pin["node_bytes"]) is int and 64 <= pin["node_bytes"] <= 128 << 20)
        cache = ROOT / ".aragorn/linked-node-v1"
        self.assertEqual(cache, cache.resolve(strict=True))
        s = cache.stat()
        self.assertEqual((s.st_uid, stat.S_IMODE(s.st_mode)), (os.getuid(), 0o700))
        node = cache / "node"
        s = node.lstat()
        self.assertTrue(stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode) in (0o400, 0o500))
        self.assertEqual((s.st_uid, s.st_nlink, s.st_size), (os.getuid(), 1, pin["node_bytes"]))
        os_root = (cache / "os-root").resolve(strict=True)
        self.assertTrue(os_root.is_dir())

        report = inspect(node, pin["node_sha256"], os_root)
        self.assertEqual((report["node_sha256"], report["bytes"]), (pin["node_sha256"], pin["node_bytes"]))
        self.assertIs(report["target_executed"], False)
        self.assertIs(report["phase3_exit_eligible"], False)
        raw = canonical(report)
        self.assertLessEqual(len(raw), 1 << 20)
        dest = cache / "inspection.json"
        # Finish and sync the file before the atomic no-replace link. A failed
        # inspection or interrupted write never publishes a partial report.
        with tempfile.TemporaryDirectory(dir=cache) as td:
            pending = Path(td) / "inspection.json"
            with pending.open("xb") as f:
                f.write(raw)
                f.flush()
                os.fchmod(f.fileno(), 0o400)
                os.fsync(f.fileno())
            try:
                os.link(pending, dest, follow_symlinks=False)
            except FileExistsError:
                old = dest.lstat()
                self.assertTrue(stat.S_ISREG(old.st_mode) and stat.S_IMODE(old.st_mode) == 0o400)
                self.assertEqual((old.st_uid, old.st_nlink), (os.getuid(), 1))
                self.assertEqual(sha256(regular_bytes(dest, 1 << 20)), sha256(raw),
                                 "existing inspection differs; preserved")
        fd = os.open(cache, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        print(f"linked ARM64 ELF {pin['node_sha256']} ({pin['node_bytes']} bytes); "
              f"inspection SHA-256 {sha256(raw)}; target not executed")

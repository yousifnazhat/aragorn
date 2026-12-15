"""Check the actual frozen linked projection without running the worker."""
import ast
from hashlib import sha256
from pathlib import Path
import unittest

from aragorn import pi_core_task_linked_node_profile as linked
from aragorn.pi_core_task_refusal_profile import project_refusal


ROOT = Path(__file__).resolve().parents[1]
RELEASE = "ae6b39fdf763f6b99d660f2cb578ac5425558729"
DIAGNOSTIC = "e" * 40  # Test-only projection. Not a live grant.
PREFIX = "src/aragorn/pi_core_task_"


def read(path):
    return (ROOT / path).read_bytes()


class RefusalProfile(unittest.TestCase):
    def setUp(self):
        owner = linked._nomination(read(linked.OWNER), "owner-release")
        verifier = linked._nomination(read(linked.VERIFIER), "independent-review")
        self.base = linked._project(read, owner, verifier, RELEASE)

    def test_signed_successor_pins_new_reader_without_renominating_node(self):
        before = self.base.copy()
        result = project_refusal(self.base, read, DIAGNOSTIC)
        self.assertEqual(before, self.base)
        capture = PREFIX + "static_capture.py"
        reader = PREFIX + "refused_read.py"
        self.assertEqual(set(result), set(before) | {capture, reader})
        self.assertEqual(result[reader], read(reader))
        self.assertIn(b"class _CaptureSession(RefusedRead, _StaticSession,", result[capture])
        profile = PREFIX + "capget_profile.py"
        self.assertIn(DIAGNOSTIC.encode(), result[profile])
        for name in before.keys() - {profile}:
            self.assertEqual(result[name], before[name])
        for name, raw in result.items():
            compile(raw, name, "exec")
        assignment = next(n for n in ast.parse(result[profile]).body
                          if isinstance(n, ast.Assign) and n.targets[0].id == "FILES")
        files = ast.literal_eval(assignment.value)
        for name in result.keys() - {profile}:
            self.assertEqual(files[name], "sha256:" + sha256(result[name]).hexdigest())

    def test_changed_templates_unsigned_selector_or_substituted_baseline_refuse(self):
        for name in ("static_capture", "refused_read"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                project_refusal(self.base, lambda p: read(p) + (b" " if p == PREFIX + name + ".py" else b""),
                                DIAGNOSTIC)
        with self.assertRaises(ValueError):
            project_refusal(self.base, read, "main")
        with self.assertRaises(ValueError):
            project_refusal({**self.base, PREFIX + "entry_replay.py": b"substitute"}, read, DIAGNOSTIC)

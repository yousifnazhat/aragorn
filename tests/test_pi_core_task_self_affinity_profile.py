"""Offline pin checks on the exact linked manager, not guest-supplied code."""
from hashlib import sha256
import unittest

from aragorn.pi_core_task_self_affinity_profile import project_capture, project_self_affinity
from aragorn.pi_core_task_self_maps_profile import project_self_maps
from test_pi_core_task_refusal_profile import DIAGNOSTIC, PREFIX, RELEASE, linked, read
from test_pi_core_task_self_maps_profile import load_profile, NODE, PROFILE


class AffinityProjection(unittest.TestCase):
    def setUp(self):
        owner = linked._nomination(read(linked.OWNER), "owner-release")
        reviewer = linked._nomination(read(linked.VERIFIER), "independent-review")
        self.base = linked._project(read, owner, reviewer, RELEASE)

    def test_only_query_capture_replay_and_pins_change(self):
        original = self.base.copy()
        old = project_self_maps(self.base, read, DIAGNOSTIC)
        new = project_self_affinity(self.base, read, DIAGNOSTIC)
        self.assertEqual(self.base, original)
        self.assertEqual(set(new), set(old) | {PREFIX+"self_affinity.py", PREFIX+"self_affinity_verify.py"})
        changed = {PROFILE, NODE, PREFIX+"entry_replay.py", PREFIX+"static_capture.py"}
        self.assertEqual({k for k in old if new[k] != old[k]}, changed)
        expected = load_profile(old)["FILES"].copy()
        for path, data in new.items():
            compile(data, path, "exec")
            if path != PROFILE:
                expected[path] = "sha256:" + sha256(data).hexdigest()
        selected = load_profile(new)
        self.assertEqual(selected["FILES"], expected)
        self.assertEqual(selected["SELF_MAPS_SCHEMA"], load_profile(old)["SELF_MAPS_SCHEMA"])
        self.assertEqual(selected["SELF_AFFINITY_SCHEMA"], "aragorn/static-task-node-source-observation/v5")
        self.assertIn(b"aragorn/static-task-entry-replay/self-affinity-v1", new[PREFIX+"entry_replay.py"])
        self.assertIn(b"verified_self_affinity_successes", new[PREFIX+"entry_replay.py"])
        other = project_self_affinity(self.base, read, "a"*40)
        for p in (old, other):
            self.assertNotEqual(selected["PROFILE_DIGEST"], load_profile(p)["PROFILE_DIGEST"])

    def test_producer_verifier_and_historical_capture_substitution_refused(self):
        for path in (PREFIX+"self_affinity.py", PREFIX+"self_affinity_verify.py", PREFIX+"static_capture.py", NODE):
            with self.subTest(path=path), self.assertRaises(ValueError):
                project_self_affinity(self.base, lambda p: read(p) + (b" " if p==path else b""), DIAGNOSTIC)
        with self.assertRaises(ValueError):
            project_capture(read(PREFIX+"static_capture.py"))
        with self.assertRaises(ValueError):
            project_self_affinity(self.base, read, "main")

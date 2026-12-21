"""Exercise the exact manager projection without touching a guest."""
from hashlib import sha256
import unittest

from aragorn.pi_core_task_self_maps_profile import project_self_maps
from test_pi_core_task_refusal_profile import DIAGNOSTIC, PREFIX, RELEASE, linked, read


PROFILE = PREFIX + "capget_profile.py"
NODE = "src/aragorn/pi_core_node_source_observation_verify.py"


def load_profile(projection):
    ns = dict(__package__="aragorn", __name__="aragorn.projected")
    exec(compile(projection[PROFILE], PROFILE, "exec"), ns)
    return ns


class PolicyProjection(unittest.TestCase):
    def setUp(self):
        owner = linked._nomination(read(linked.OWNER), "owner-release")
        reviewer = linked._nomination(read(linked.VERIFIER), "independent-review")
        self.base = linked._project(read, owner, reviewer, RELEASE)

    def test_exact_projected_files_and_version_are_pinned_under_the_selected_commit(self):
        before = self.base.copy()
        result = project_self_maps(self.base, read, DIAGNOSTIC)
        self.assertEqual(self.base, before)
        self.assertEqual(set(result), set(before) | {NODE, PREFIX+"static_capture.py", PREFIX+"refused_read.py",
                                                    PREFIX+"self_maps.py", PREFIX+"self_maps_verify.py"})
        for path in before.keys() - {PROFILE, PREFIX+"entry_replay.py"}:
            self.assertEqual(result[path], before[path])
        selected = load_profile(result)
        self.assertEqual(selected["SELF_MAPS_SCHEMA"], "aragorn/static-task-node-source-observation/v4")
        pins = load_profile(before)["FILES"].copy()
        for path, raw in result.items():
            compile(raw, path, "exec")
            if path != PROFILE:
                pins[path] = "sha256:" + sha256(raw).hexdigest()
        self.assertEqual(selected["FILES"], pins)
        other = project_self_maps(self.base, read, "f"*40)
        self.assertNotEqual(selected["PROFILE_DIGEST"], load_profile(other)["PROFILE_DIGEST"])
        self.assertIn(b"aragorn/static-task-entry-replay/self-maps-v1", result[PREFIX+"entry_replay.py"])
        self.assertIn(b"verified_self_maps_bytes", result[PREFIX+"entry_replay.py"])

    def test_refuse_substituted_producer_replay_or_input_manager(self):
        for path in (PREFIX+"self_maps.py", PREFIX+"self_maps_verify.py", NODE):
            with self.subTest(path=path), self.assertRaises(ValueError):
                project_self_maps(self.base, lambda p: read(p) + (b" " if p == path else b""), DIAGNOSTIC)
        with self.assertRaises(ValueError):
            project_self_maps({**self.base, PROFILE: b"substitute"}, read, DIAGNOSTIC)
        with self.assertRaises(ValueError):
            project_self_maps(self.base, read, "HEAD")

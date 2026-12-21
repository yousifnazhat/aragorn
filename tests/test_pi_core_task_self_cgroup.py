"""Exercise the projected worker policy with inert held handles; never boot or attach."""
import json
import os
import unittest
from unittest.mock import patch

from aragorn import pi_core_task_capget_profile as profile, pi_core_task_owner_roles as roles
from aragorn import pi_core_node_source_observer as node, pi_core_source_observer as source
from aragorn.pi_core_task_self_cgroup_profile import project_capture
from test_pi_core_task_refusal_profile import DIAGNOSTIC, PREFIX, RELEASE, linked, project_refusal, read
import test_pi_core_task_self_affinity as affinity


UNIT = "aragorn-pi-task-worker.service"
GROUP = "/system.slice/" + UNIT
PAYLOAD = ("0::" + GROUP + "\n").encode()


class StartupCgroup(unittest.TestCase):
    event, wait, barrier = affinity.maps.Startup.event, affinity.maps.Startup.wait, affinity.maps.Startup.barrier
    exit = affinity.maps.Startup.exit

    @classmethod
    def setUpClass(cls):
        owner = linked._nomination(read(linked.OWNER), "owner-release")
        review = linked._nomination(read(linked.VERIFIER), "independent-review")
        sources = project_refusal(linked._project(read, owner, review, RELEASE), read, DIAGNOSTIC)
        path = PREFIX + "static_capture.py"
        ns = dict(__package__="aragorn", __name__="aragorn.projected")
        prior = affinity.project_capture(affinity.maps_capture(sources[path]))
        exec(compile(project_capture(prior), path, "exec"), ns)
        cls.session = ns["_CaptureSession"]

    def setUp(self):
        affinity.maps.Startup.setUp(self)
        s = self.s
        self.enterContext(patch.object(profile, "SELF_CGROUP_SCHEMA",
                                       "aragorn/static-task-node-source-observation/v6", create=True))
        s.owned.worker.update(unit=UNIT, cgroup=GROUP)
        s.owned._proc, s.owned._mount = 71, 72
        self.event("SELF_MAPS_EXIT", pid=42, fd=17, open_seq=2, call_id=8, held=self.first.copy(), result=777)
        self.event("SELF_AFFINITY_EXIT", pid=42, result=8, call_id=8)
        self.first["ino"] += 1
        self.candidate = self.first.copy()
        self.wait("ENTRY", 56, [2**64-100, 8192, 524288, 0, 0, 0])
        self.wait("EXIT", result=17)
        self.result = len(PAYLOAD)
        fs = roles.kernel
        self.enterContext(patch.object(os, "O_PATH", 0x200000, create=True))
        for name, value in (("_magic", 77), ("_pin", 78), ("_filesystem", 0x9fa0), ("_stat", {"mnt_id": 500}),
                            ("_proc", (72, 72)), ("_role", (os.getpid(), 73))):
            self.enterContext(patch.object(fs, name, return_value=value))
        def child(stack, parent, name, flags, mount):
            self.assertEqual(mount, 500)
            return {(78, "42"): 79, (79, "cgroup"): 80}[parent, name]
        self.enterContext(patch.object(fs, "_proc_child", side_effect=child))
        affinity.maps.diag._sample.side_effect = lambda fd: (self.candidate if fd == 80 else self.first).copy()
        self.ns = self.enterContext(patch.object(roles.sensor, "_namespace", return_value=112))
        self.data = dict(cgroup=PAYLOAD, maps=b"1000-4000 rw-p 00000000 00:00 0     [stack]\n")
        self.enterContext(patch.object(fs, "_read", side_effect=lambda proc, name, *args: self.data[name]))
        self.peek = self.enterContext(patch.object(node._NodeSession, "_peek", return_value=PAYLOAD))

    def request(self, fd=17, address=8192, size=1023):
        self.s._handle(self.wait("ENTRY", 63, [fd, address, size, 0, 0, 7]), 100)

    def test_only_exact_held_candidate_delivers_role_membership(self):
        self.request()
        self.peek.assert_called_once_with(self.s, 42, 8192, len(PAYLOAD))
        self.assertEqual(self.rows[-1]["kind"], "SELF_CGROUP_EXIT")
        self.assertEqual(self.rows[-1]["delivered_hex"], PAYLOAD.hex())
        self.assertEqual(self.rows[-1]["offset"], len(PAYLOAD))
        self.assertFalse(self.s.observer._read_paths)
        self.assertFalse(any(r["kind"] == "CHALLENGE" for r in self.rows))


    def deny(self, **kwargs):
        with self.assertRaises((ValueError, source.PiSourceObserverError)):
            self.request(**kwargs)
        self.s._exclusive_exit.assert_not_called()
        self.peek.assert_not_called()

    def test_other_file_on_same_fd(self):
        self.candidate["ino"] += 1
        self.deny()

    def test_other_proc_mount(self):
        self.candidate["mnt_id"] += 1
        self.deny()

    def test_cross_namespace(self):
        self.ns.side_effect = [112, 114]
        self.deny()

    def test_other_membership(self):
        self.data["cgroup"] = b"0::/other\n"
        self.deny()

    def test_swapped_generation(self):
        self.s.tasks[42]["start_ticks"] += 1
        self.deny()

    def test_stale_affinity(self):
        self.rows[-3]["result"] = -22
        self.deny()

    def test_wrong_open(self):
        self.rows[-2]["args"][2] = 0
        self.deny()

    def test_no_challenge_read(self):
        self.s._in_challenge = True
        self.deny()

    def test_source_closes_startup(self):
        self.event("READ_ENTER")
        self.deny()

    def test_source_requires_membership(self):
        del self.s._event
        with self.assertRaisesRegex(ValueError, "confirmed cgroup"):
            self.s._event("READ_ENTER")

    def test_stack_overrun(self):
        self.deny(address=0x4000-1000)

    def test_not_a_stream(self):
        self.deny(size=1024)

    def test_previous_profile(self):
        profile.SELF_CGROUP_SCHEMA = None
        self.deny()

    def test_substituted_body_after_read(self):
        self.peek.return_value = b"x" * len(PAYLOAD)
        with self.assertRaisesRegex(ValueError, "unexpected cgroup delivery"):
            self.request()
        self.assertFalse(any(r["kind"] == "SELF_CGROUP_EXIT" for r in self.rows))

    def test_description_change_at_exit(self):
        self.s._same_description.side_effect = [True, False]
        with self.assertRaisesRegex(ValueError, "description or offset"):
            self.request()
        self.peek.assert_not_called()

    def test_short_return(self):
        self.result -= 1
        with self.assertRaisesRegex(ValueError, "incomplete cgroup read"):
            self.request()
        self.peek.assert_not_called()

    def test_denied_controller_retained_without_resume(self):
        self.first.update(fs_type=0x63677270, readonly=True, uid=0, gid=0)
        roles.kernel._filesystem.return_value = self.first["fs_type"]
        self.s.observer._sources = self.s.loaders = []
        with patch.object(node, "_readonly", return_value=self.first):
            with self.assertRaisesRegex(source.PiSourceObserverError, "NODE_UNCLASSIFIED_REGULAR_READ") as e:
                self.request()
        self.s._exclusive_exit.assert_not_called()
        self.peek.assert_not_called()
        doc = json.loads(self.s._refusal_raw(self.binding, e.exception))
        self.assertEqual(doc["denied_controller"], dict(unit=UNIT, name="memory.max", identity=self.first))
        self.assertEqual(doc["denied_identity"]["confirmed"], self.first)

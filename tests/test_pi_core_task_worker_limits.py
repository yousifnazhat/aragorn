"""Focused startup limit checks on the actual projected capture with inert handles."""
import json
import os
import unittest
from unittest.mock import patch

from aragorn import pi_core_task_capget_profile as profile, pi_core_task_owner_roles as roles
from aragorn import pi_core_node_source_observer as node, pi_core_source_observer as source
from aragorn import pi_core_task_refused_read as diag
from aragorn.pi_core_task_worker_limits_profile import project_capture
import test_pi_core_task_self_cgroup as cg


class StartupLimits(unittest.TestCase):
    event, wait = cg.StartupCgroup.event, cg.StartupCgroup.wait
    barrier, exit = cg.StartupCgroup.barrier, cg.StartupCgroup.exit

    @classmethod
    def setUpClass(cls):
        prior = cg.project_capture
        with patch.object(cg, "project_capture", side_effect=lambda raw: project_capture(prior(raw))):
            cg.StartupCgroup.setUpClass.__func__(cls)

    def setUp(self):
        cg.StartupCgroup.setUp(self)
        self.enterContext(patch.object(profile, "WORKER_LIMITS_SCHEMA",
                                       "aragorn/static-task-node-source-observation/v7", create=True))
        self.s.observer._sources = self.s.loaders = []
        self.enterContext(patch.object(node, "_readonly", return_value={}))
        self.member = self.event("SELF_CGROUP_EXIT", pid=42, fd=17, address=8192, held=self.first.copy(),
                                 result=48, buffer_map=self.data["maps"].decode().strip())
        self.obj = dict(self.first, dev="0:31", mnt_id=667, ino=6836, fs_type=0x63677270,
                        uid=0, gid=0, mode=0o100644, readonly=True)
        self.witness = self.obj.copy()
        diag._sample.side_effect = lambda fd: (self.witness if fd in (82, 83) else self.obj).copy()
        self.expected = "memory.max"
        fs = roles.kernel
        fs._stat.return_value = {"mnt_id": 667}
        fs._filesystem.return_value = 0x63677270
        fs._proc_child.side_effect = self.child
        self.data_read = self.enterContext(patch.object(os, "read"))
        self.data_read.side_effect = self.read
        self.values = iter([b"max\n"] * 4)
        self.closed = 17
        self.open_at = 9216
        self.s._exclusive_exit.side_effect = self.exit
        self.result = 4
        self.peek.return_value = b"max\n"

    def child(self, stack, parent, name, flags, mount):
        self.assertEqual(mount, 667)
        if parent == 81:
            self.assertEqual(name, self.expected)
            return 82 if flags == os.O_PATH else 83
        return {(78, "system.slice"): 80, (80, cg.UNIT): 81}[parent, name]

    def read(self, fd, size):
        self.assertEqual(fd, 83)
        return next(self.values) if size == 32 else b""

    def request(self, address=8160, count=31):
        self.wait("ENTRY", 57, [self.closed, 0, 0, 0, 0, 0])
        self.wait("EXIT", result=0)
        self.wait("ENTRY", 56, [2**64-100, self.open_at, 524288, 0, 0, 0])
        self.wait("EXIT", result=17)
        cg.StartupCgroup.request(self, address=address, size=count)

    def test_own_limit_delivery_is_neither_source_nor_health(self):
        self.request()
        self.assertEqual(self.rows[-1]["kind"], "WORKER_LIMIT_EXIT")
        self.assertEqual(self.rows[-1]["name"], "memory.max")
        self.assertEqual(self.rows[-1]["delivered_hex"], b"max\n".hex())
        self.assertFalse(self.s.observer._read_paths)
        self.assertFalse(any(r["kind"] == "CHALLENGE" for r in self.rows))

    def deny(self, **changes):
        n = self.s._exclusive_exit.call_count
        start = len(self.rows)
        with self.assertRaises((ValueError, source.PiSourceObserverError)):
            self.request(**changes)
        self.assertEqual(self.s._exclusive_exit.call_count, n)
        self.assertFalse(any(r["kind"] in {"READ_ENTER", "WORKER_LIMIT_ENTER", "WORKER_LIMIT_EXIT"}
                             for r in self.rows[start:]))

    def next_limit(self):
        self.request()
        self.expected = "memory.high"
        self.position = 0
        self.obj["ino"] += 1
        self.witness = self.obj.copy()

    def test_two_fresh_descriptions_for_same_fd(self):
        value = b"1073741824\n"
        self.values = iter([value, value, b"max\n", b"max\n"])
        self.peek.return_value = value
        self.result = len(value)
        self.next_limit()
        self.result = 4
        self.peek.return_value = b"max\n"
        self.request()
        rows = [r for r in self.rows if r["kind"] == "WORKER_LIMIT_EXIT"]
        self.assertEqual([(r["name"], r["limit_hex"]) for r in rows],
                         [("memory.max", value.hex()), ("memory.high", b"max\n".hex())])
        self.assertTrue(all(r["membership_seq"] == self.member["seq"] for r in rows))
        self.position = 0
        self.deny()

    def test_reject_other_cgroup_before_observing_contents(self):
        self.witness["ino"] += 1
        self.deny()
        self.data_read.assert_not_called()

    def test_reject_different_controller_mount(self):
        roles.kernel._stat.return_value = {"mnt_id": 900}
        self.deny()
        self.data_read.assert_not_called()

    def test_wrong_namespace(self):
        self.ns.side_effect = [112, 114]
        self.deny()

    def test_wrong_worker_membership(self):
        self.data["cgroup"] = b"0::/system.slice/other.service\n"
        self.deny()

    def test_generation_change(self):
        self.s.tasks[42]["start_ticks"] += 1
        self.deny()

    def test_missing_policy(self):
        profile.WORKER_LIMITS_SCHEMA = None
        self.deny()

    def test_mismatched_descriptor(self):
        self.s._same_description.return_value = False
        self.deny()

    def test_wrong_close(self):
        self.closed = 19
        self.deny()

    def test_wrong_filename_pointer(self):
        self.open_at += 8
        self.deny()

    def test_different_stack_buffer(self):
        self.deny(address=8168)

    def test_wrong_count(self):
        self.deny(count=32)

    def test_wrong_offset(self):
        self.position = 1
        self.deny()

    def test_previous_file_alias(self):
        self.next_limit()
        self.obj["ino"] -= 1
        self.witness = self.obj.copy()
        self.deny()

    def test_incomplete_pair_does_not_permit_source_or_health(self):
        self.request()
        del self.s._event
        for kind in ("READ_ENTER", "CHALLENGE", "SELF_CGROUP_ENTER"):
            with self.assertRaisesRegex(ValueError, "incomplete worker limits"):
                self.s._event(kind)

    def test_closed_startup(self):
        self.event("READ_ENTER")
        self.deny()

    def test_challenge_in_progress(self):
        self.s._in_challenge = True
        self.deny()

    def test_substituted_bytes(self):
        self.peek.return_value = b"123\n"
        with self.assertRaisesRegex(ValueError, "bytes differ"):
            self.request()
        self.assertFalse(any(r["kind"] == "WORKER_LIMIT_EXIT" for r in self.rows))

    def test_mismatched_result(self):
        self.result = 3
        with self.assertRaisesRegex(ValueError, "incomplete worker limit"):
            self.request()
        self.peek.assert_not_called()

    def test_limit_changed_while_in_flight(self):
        self.values = iter([b"max\n", b"100\n"])
        with self.assertRaisesRegex(ValueError, "value changed"):
            self.request()
        self.peek.assert_not_called()

    def test_invalid_limit_not_released(self):
        self.values = iter([b"18446744073709551616\n"])
        self.deny()

    def test_held_descriptor_changed_after_entry(self):
        self.s._same_description.side_effect = [True, True, False]
        with self.assertRaisesRegex(ValueError, "description or offset"):
            self.request()
        self.peek.assert_not_called()

    def test_refusal_not_a_positive_trace(self):
        self.next_limit()
        self.witness["ino"] += 1
        with self.assertRaisesRegex(ValueError, "expected worker limit") as error:
            self.request()
        doc = json.loads(self.s._refusal_raw(self.binding, error.exception))
        self.assertEqual(doc["schema"], "aragorn/static-task-capture-refusal/worker-limits-v1")
        self.assertEqual([r["name"] for r in doc["events"] if r["kind"] == "WORKER_LIMIT_EXIT"],
                         ["memory.max"])
        self.assertEqual(doc["status"], "REFUSED_INCOMPLETE")

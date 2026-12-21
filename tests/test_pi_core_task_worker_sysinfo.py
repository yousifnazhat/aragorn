"""One pinned startup query with inert handles under the projected reader."""
import json
import os
import unittest
from unittest.mock import call, patch

from aragorn import pi_core_task_capget_profile as profile, pi_core_source_observer as source
from aragorn.pi_core_task_worker_sysinfo_profile import project_capture
import test_pi_core_task_worker_limits as limits


HIGH = 8168
DEST = HIGH + 5048
TOTAL = 2 << 30


class StartupSysinfo(unittest.TestCase):
    event, wait = limits.StartupLimits.event, limits.StartupLimits.wait
    barrier, exit = limits.StartupLimits.barrier, limits.cg.affinity.StartupAffinity.exit

    @classmethod
    def setUpClass(cls):
        prior = limits.project_capture
        with patch.object(limits, "project_capture", side_effect=lambda raw: project_capture(prior(raw))):
            limits.StartupLimits.setUpClass.__func__(cls)

    def setUp(self):
        limits.cg.StartupCgroup.setUp(self)
        self.enterContext(patch.object(profile, "WORKER_SYSINFO_SCHEMA",
                                       "aragorn/static-task-node-source-observation/v8", create=True))
        self.member = self.event("SELF_CGROUP_EXIT", pid=42, address=HIGH+32, open_seq=self.rows[-2]["seq"],
                                 buffer_map=self.data["maps"].decode().strip())
        for name in ("memory.max", "memory.high"):
            for nr, args, result in ((57, [17], 0), (56, [2**64-100, HIGH+1056, 524288], 17)):
                self.wait("ENTRY", nr, args + [0]*(6-len(args)))
                self.wait("EXIT", result=result)
            read = self.wait("ENTRY", 63, [17, HIGH, 31, 0, 0, 0])
            self.event("WORKER_LIMIT_ENTER", name=name, membership_seq=self.member["seq"],
                       pid=42, call_id=read["seq"])
            self.wait("EXIT", result=4)
            self.high = self.event("WORKER_LIMIT_EXIT", pid=42, fd=17, name=name, address=HIGH,
                                   membership_seq=self.member["seq"], buffer_map=self.member["buffer_map"])
        for nr, args, result in ((57, [17], 0), (261, [0, 9, 0, HIGH-88], 0), (261, [0, 2, 0, HIGH-88], 0),
                                 (56, [2**64-100, 8192-768, 524288], -2)):
            self.wait("ENTRY", nr, args + [0]*(6-len(args)))
            self.wait("EXIT", result=result)["is_error"] = result < 0
        self.result = 0
        self.peek.side_effect = [TOTAL.to_bytes(8, "little"), (1).to_bytes(4, "little")]
        self.pages = self.enterContext(patch.object(os, "sysconf", side_effect=lambda k: {
            "SC_PHYS_PAGES": TOTAL//4096, "SC_PAGE_SIZE": 4096}[k]))

    def query(self, address=DEST, nr=179):
        self.s._handle(self.wait("ENTRY", nr, [address, 9, 0, 0, 0, 6]), 100)

    def test_one_query_only_retains_memory_total(self):
        self.query()
        self.assertEqual(self.rows[-1]["kind"], "WORKER_SYSINFO_EXIT")
        self.assertEqual(self.rows[-1]["total_bytes"], TOTAL)
        self.assertEqual(self.peek.call_args_list, [call(self.s, 42, DEST+32, 8), call(self.s, 42, DEST+104, 4)])
        self.assertFalse(self.s.observer._read_paths)
        self.assertFalse(any(r["kind"] == "CHALLENGE" for r in self.rows))

    def deny(self, **kwargs):
        with self.assertRaises((ValueError, source.PiSourceObserverError)):
            self.query(**kwargs)
        self.s._exclusive_exit.assert_not_called()
        self.peek.assert_not_called()

    def test_no_repeat_even_at_same_destination(self):
        self.query()
        with self.assertRaisesRegex(ValueError, "repeated"):
            self.query()
        self.s._exclusive_exit.assert_called_once()

    def test_wrong_generation(self):
        self.s.tasks[42]["start_ticks"] += 1
        self.deny()

    def test_other_thread(self):
        event = self.wait("ENTRY", 179, [DEST]+[0]*5)
        event["pid"] += 1
        with self.assertRaisesRegex(ValueError, "original leader"):
            self.s._handle(event, 100)
        self.s._exclusive_exit.assert_not_called()

    def test_unpinned(self):
        profile.WORKER_SYSINFO_SCHEMA = None
        self.deny()

    def test_other_syscall_still_refused(self):
        self.deny(nr=425)

    def test_startup_only(self):
        self.event("READ_ENTER")
        self.deny()

    def test_never_as_challenge(self):
        self.s._in_challenge = True
        self.deny()

    def test_cannot_skip_query(self):
        del self.s._event
        for kind in ("READ_ENTER", "CHALLENGE"):
            with self.assertRaisesRegex(ValueError, "sysinfo startup order"):
                self.s._event(kind)

    def test_different_close(self):
        self.rows[-8]["args"][0] += 1
        self.deny()

    def test_changed_resource(self):
        self.rows[-6]["args"][1] = 2
        self.deny()

    def test_changed_open_address(self):
        self.rows[-2]["args"][1] += 1
        self.deny()

    def test_wrong_open_result(self):
        self.rows[-1].update(result=17, is_error=False)
        self.deny()

    def test_wrong_buffer(self):
        self.deny(address=DEST+16)

    def test_stack_too_short(self):
        self.data["maps"] = b"1000-3000 rw-p 00000000 00:00 0     [stack]\n"
        self.high["buffer_map"] = self.data["maps"].decode().strip()
        self.deny()

    def test_missing_host_memory(self):
        self.pages.side_effect = None
        self.pages.return_value = -1
        self.deny()

    def test_failed_syscall_never_inspects_buffer(self):
        self.result = -1
        with self.assertRaisesRegex(ValueError, "failed startup sysinfo"):
            self.query()
        self.peek.assert_not_called()

    def test_moved_stack_at_exit(self):
        def move(*args):
            self.data["maps"] = self.data["maps"].replace(b"4000", b"5000")
            return self.exit(*args)
        self.s._exclusive_exit.side_effect = move
        with self.assertRaisesRegex(ValueError, "different sysinfo stack"):
            self.query()
        self.peek.assert_not_called()

    def test_unconfirmed_total(self):
        self.peek.side_effect = [(TOTAL+4096).to_bytes(8, "little"), (1).to_bytes(4, "little")]
        with self.assertRaisesRegex(ValueError, "memory mismatch"):
            self.query()
        self.assertFalse(any(r["kind"] == "WORKER_SYSINFO_EXIT" for r in self.rows))

    def test_changed_factors_preserving_total(self):
        self.peek.side_effect = [(TOTAL//2).to_bytes(8, "little"), (2).to_bytes(4, "little")]
        with self.assertRaisesRegex(ValueError, "memory mismatch"):
            self.query()

    def test_later_denial_keeps_real_query_interval(self):
        self.query()
        with self.assertRaises(source.PiSourceObserverError) as error:
            self.query(nr=425)
        doc = json.loads(self.s._refusal_raw(self.binding, error.exception))
        self.assertEqual(doc["schema"], "aragorn/static-task-capture-refusal/worker-sysinfo-v1")
        self.assertEqual(doc["status"], "REFUSED_INCOMPLETE")
        self.assertEqual([r["total_bytes"] for r in doc["events"] if r["kind"] == "WORKER_SYSINFO_EXIT"],
                         [TOTAL])

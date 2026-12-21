"""Drive the actual projected capture class with inert held roles and kernel witnesses."""
import json
import unittest
from unittest.mock import Mock, patch

from aragorn import pi_core_task_capget_profile as profile, pi_core_task_owner_roles as roles
from aragorn import pi_core_node_source_observer as node, pi_core_source_observer as source
from aragorn.pi_core_task_self_affinity_profile import project_capture
from aragorn.pi_core_task_self_maps_profile import project_capture as maps_capture
from test_pi_core_task_refusal_profile import DIAGNOSTIC, PREFIX, RELEASE, linked, project_refusal, read
import test_pi_core_task_self_maps as maps


class StartupAffinity(unittest.TestCase):
    event, wait, barrier = maps.Startup.event, maps.Startup.wait, maps.Startup.barrier

    @classmethod
    def setUpClass(cls):
        owner = linked._nomination(read(linked.OWNER), "owner-release")
        review = linked._nomination(read(linked.VERIFIER), "independent-review")
        sources = project_refusal(linked._project(read, owner, review, RELEASE), read, DIAGNOSTIC)
        path = PREFIX + "static_capture.py"
        ns = dict(__package__="aragorn", __name__="aragorn.projected")
        exec(compile(project_capture(maps_capture(sources[path])), path, "exec"), ns)
        cls.session = ns["_CaptureSession"]

    def setUp(self):
        maps.Startup.setUp(self)
        s = self.s
        self.enterContext(patch.object(profile, "SELF_AFFINITY_SCHEMA",
                                       "aragorn/static-task-node-source-observation/v5", create=True))
        s.owned._proc, s.owned._mount = 71, 72
        self.event("SELF_MAPS_EXIT", pid=42, fd=17, open_seq=2, call_id=8, result=777)
        self.wait("ENTRY", 57, [17, 1, 2, 3, 4, 5])
        self.wait("EXIT", result=0)
        self.status = b"Cpus_allowed:\t00000000,00000003\n"
        self.mapping = b"1000-5000 rw-p 00000000 00:00 0       [heap]\n"
        def proc(handle, name, maximum, mount, deadline):
            self.assertEqual((handle, mount), (71, 72))
            return {"status": self.status, "maps": self.mapping}[name]
        self.enterContext(patch.object(roles.kernel, "_read", side_effect=proc))
        self.peek = self.enterContext(patch.object(node._NodeSession, "_peek", return_value=(3).to_bytes(8,"little")))
        self.result = 8
        s._exclusive_exit = Mock(side_effect=self.exit)

    def exit(self, tid, call, deadline):
        self.event("RESUME", pid=tid, start_ticks=11, request="SYSCALL")
        row = self.wait("EXIT", result=self.result)
        row["is_error"] = self.result < 0
        self.s.tasks[tid]["call"] = None
        self.barrier(deadline)
        return row

    def query(self, target=42, size=32, address=8192, nr=123):
        self.s._handle(self.wait("ENTRY", nr, [target, size, address, size, 56, 7]), 100)

    def test_leader_query_corroborates_only_returned_prefix(self):
        self.query()
        self.peek.assert_called_once_with(self.s, 42, 8192, 8)
        self.assertEqual(self.rows[-1]["kind"], "SELF_AFFINITY_EXIT")
        self.assertEqual(self.rows[-1]["mask_hex"], "0300000000000000")
        self.assertFalse(self.s.observer._read_paths)
        self.assertFalse(any(r["kind"] == "CHALLENGE" for r in self.rows))

    def deny(self, **kwargs):
        with self.assertRaises((ValueError, source.PiSourceObserverError)):
            self.query(**kwargs)
        self.s._exclusive_exit.assert_not_called()
        self.peek.assert_not_called()
        self.assertIs(self.s._refused_stop, next(r for r in self.rows if r["kind"] == "STOP"
                                                and r["syscall"] in {122, 123}))

    def test_foreign_pid_never_resumes(self):
        self.deny(target=43)

    def test_setter_is_still_forbidden(self):
        self.deny(nr=122)

    def test_reused_leader_generation(self):
        self.s.tasks[42]["start_ticks"] += 1
        self.deny()

    def test_unversioned_predecessor(self):
        profile.SELF_AFFINITY_SCHEMA = None
        self.deny()

    def test_source_read_closes_window(self):
        self.event("READ_ENTER")
        self.deny()

    def test_source_event_guard_precedes_worker_resume(self):
        del self.s._event  # Exercise the installed mixin, not the mock event writer.
        with self.assertRaisesRegex(ValueError, "source before complete affinity"):
            self.s._event("READ_ENTER")
        self.s._exclusive_exit.assert_not_called()

    def test_challenge_never_uses_affinity(self):
        self.s._in_challenge = True
        self.deny()

    def test_substituted_close_fd(self):
        self.rows[-2]["args"][0] += 1
        self.deny()

    def test_different_initial_length(self):
        self.deny(size=64)

    def test_partial_mapping(self):
        self.deny(address=0x4ff8)

    def test_shared_destination(self):
        self.mapping = self.mapping.replace(b"rw-p", b"rw-s")
        self.deny()

    def test_unknown_or_ambiguous_allowance(self):
        self.status *= 2
        self.deny()

    def test_changed_status_prevents_any_memory_inspection(self):
        def changed(*args):
            stop = self.exit(*args)
            self.status = b"Cpus_allowed:\t01\n"
            return stop
        self.s._exclusive_exit.side_effect = changed
        with self.assertRaisesRegex(ValueError, "affinity frame changed"):
            self.query()
        self.peek.assert_not_called()

    def test_wrong_mask_is_not_a_completion(self):
        self.peek.return_value = (1).to_bytes(8,"little")
        with self.assertRaisesRegex(ValueError, "CPU mask mismatch"):
            self.query()
        self.assertFalse(self.s._affinity_complete())

    def test_result_cannot_report_more_than_requested(self):
        self.result = 40
        with self.assertRaisesRegex(ValueError, "invalid affinity result"):
            self.query()
        self.peek.assert_not_called()

    def test_no_automatic_call_while_observing_libc_sizing(self):
        self.result = -22
        self.query()
        self.peek.assert_not_called()
        self.assertFalse(self.s._affinity_complete())
        self.s._exclusive_exit.assert_called_once()
        self.result = 8
        self.query(size=64)
        self.assertTrue(self.s._affinity_complete())
        self.assertEqual(self.s._exclusive_exit.call_count, 2)

    def test_second_explicit_query_requires_new_maps_stream(self):
        self.query()
        with self.assertRaisesRegex(ValueError, "fresh self"):
            self.query()
        self.s._exclusive_exit.assert_called_once()

    def test_kernel_self_alias_only_after_initial_success(self):
        self.query()
        self.query(target=0, size=128)
        self.assertEqual(self.s._exclusive_exit.call_count, 2)
        self.assertEqual(self.rows[-1]["target"], 0)

    def test_later_refusal_is_not_health(self):
        self.query()
        doc = json.loads(self.s._refusal_raw(self.binding, ValueError("later failure")))
        self.assertEqual(doc["status"], "REFUSED_INCOMPLETE")
        self.assertEqual(doc["schema"], "aragorn/static-task-capture-refusal/self-affinity-v1")
        self.assertEqual([r["result"] for r in doc["events"] if r["kind"]=="SELF_AFFINITY_EXIT"], [8])

"""Run the projected capture class against inert stopped-role handles, not a test-only subclass."""
import fcntl
import json
import os
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch

from aragorn import pi_core_task_capget_profile as profile, pi_core_task_refused_read as diag
from aragorn.pi_core_task_self_maps_profile import project_capture
from test_pi_core_task_refusal_profile import DIAGNOSTIC, PREFIX, RELEASE, linked, project_refusal, read
import test_pi_core_task_refused_read as prior


class Startup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        owner = linked._nomination(read(linked.OWNER), "owner-release")
        review = linked._nomination(read(linked.VERIFIER), "independent-review")
        sources = project_refusal(linked._project(read, owner, review, RELEASE), read, DIAGNOSTIC)
        path = PREFIX + "static_capture.py"
        ns = dict(__package__="aragorn", __name__="aragorn.projected")
        exec(compile(project_capture(sources[path]), path, "exec"), ns)
        cls.session = ns["_CaptureSession"]

    def setUp(self):
        prior.RefusedRead.setUp(self)
        s = self.s
        s.owned.worker.update(uid=63522, gid=63522)
        s._held.capget_profile_digest = profile.PROFILE_DIGEST
        self.enterContext(patch.object(profile, "SELF_MAPS_SCHEMA",
                                       "aragorn/static-task-node-source-observation/v4", create=True))
        s.observer._read_paths = set()
        s.observer._ranges = {}
        s.observer._kernel.duplicate.side_effect = iter(range(90, 110))
        self.position = 0
        self.rows = s.observer._events = []
        self.event("CAPGET_EXIT", pid=42, call_id=1)
        for nr, args, result in ((56, [2**64-100, 8192, 524288], 17),
                                 (261, [0, 3, 0], 0), (79, [17, 4096, 8192, 4096], 0)):
            self.wait("ENTRY", nr, args + [0]*(6-len(args)))
            self.wait("EXIT", result=result)
        s.epoch = 0
        s._event = self.event
        s._barrier = self.barrier
        s._exclusive_exit = Mock(side_effect=self.exit)
        s._close_duplicate = s.observer._fds.remove
        self.result = 1024
        self.witness = dict(pid=42, proc_mnt_id=500, identity=self.first.copy())
        self.enterContext(patch.object(os, "fstat", return_value=NS(st_mode=0o100444, st_uid=63522, st_gid=63522)))
        self.enterContext(patch.object(os, "pread", side_effect=AssertionError("no observer content read")))
        self.enterContext(patch.object(os, "lseek", side_effect=lambda fd, off, whence: self.position))
        self.flags = self.enterContext(patch.object(fcntl, "fcntl", return_value=os.O_RDONLY))
        self.enterContext(patch.object(diag, "_sample", side_effect=lambda fd: self.first.copy()))
        self.enterContext(patch.object(diag, "_worker_maps", side_effect=lambda w: self.witness))

    def event(self, kind, **fields):
        self.rows.append(dict(kind=kind, seq=len(self.rows)+1, boottime_ns=len(self.rows)+1, **fields))
        return self.rows[-1]

    def wait(self, op, nr=None, args=None, result=None):
        row = self.event("STOP", pid=42, start_ticks=11, syscall=nr, args=args, result=result, event=0,
                         event_message=None, status=0x857f, op=op, is_error=None if op=="ENTRY" else False)
        self.s.tasks[42]["stop_seq"] = row["seq"]
        return row

    def barrier(self, deadline):
        self.s.epoch += 1
        self.event("ALL_STOP", epoch=self.s.epoch, tasks=[dict(pid=42, start_ticks=11)],
                   stop_seqs=[self.s.tasks[42]["stop_seq"]])

    def exit(self, tid, call, deadline):
        self.position += self.result
        row = self.wait("EXIT", result=self.result)
        self.s.tasks[42]["call"] = None
        self.barrier(deadline)
        return row

    def request(self, fd=17, count=1024):
        self.s._handle(self.wait("ENTRY", 63, [fd, 8192, count, 0, 0, 0]), 100)

    def test_only_stopped_leader_stream_advances_not_source_or_health(self):
        self.request()
        self.result = 73
        self.request()
        self.assertEqual(self.s._exclusive_exit.call_count, 2)
        pairs = [r for r in self.rows if r["kind"].startswith("SELF_MAPS_")]
        self.assertEqual([r["offset"] for r in pairs], [0, 1024, 1024, 1097])
        self.assertEqual({r["open_seq"] for r in pairs}, {2})
        self.assertEqual(self.s.observer._ranges, {})
        self.assertFalse(self.s.observer._read_paths)
        self.assertFalse(any(r["kind"] == "CHALLENGE" for r in self.rows))

    def deny(self, **changes):
        with self.assertRaises((diag.source.PiSourceObserverError, ValueError)):
            self.request(**changes)
        self.s._exclusive_exit.assert_not_called()

    def test_substituted_proc_object_and_mount_never_resume(self):
        self.witness["identity"]["ino"] += 1
        self.deny()

    def test_foreign_generation_never_resumes(self):
        self.s.tasks[42]["start_ticks"] += 1
        self.deny()

    def test_wrong_description_never_resumes(self):
        self.s._same_description.return_value = False
        self.deny()

    def test_different_open_or_changed_descriptor_never_resumes(self):
        self.rows[1]["args"][2] = 0
        self.deny()

    def test_only_readonly_description(self):
        self.flags.return_value = os.O_RDWR
        self.deny()

    def test_source_read_closes_startup(self):
        self.event("READ_ENTER")
        self.deny()

    def test_not_a_challenge_primitive(self):
        self.s._in_challenge = True
        self.deny()

    def test_no_authority_under_previous_version(self):
        profile.SELF_MAPS_SCHEMA = None
        self.deny()

    def test_exact_size_not_just_a_byte_limit(self):
        self.deny(count=1025)

    def test_replaced_after_resume_is_incomplete_no_second_read(self):
        self.s._same_description.side_effect = [True, False]
        with self.assertRaisesRegex(ValueError, "progress changed"):
            self.request()
        self.s._exclusive_exit.assert_called_once()
        self.assertFalse(any(r["kind"] == "SELF_MAPS_EXIT" for r in self.rows))

    def test_stream_anchor_excludes_reopening_same_inode(self):
        self.request()
        self.s._same_description.side_effect = [True, False]
        with self.assertRaisesRegex(ValueError, "reopened"):
            self.request()
        self.s._exclusive_exit.assert_called_once()

    def test_second_open_cannot_swap_procfs_identity(self):
        self.request()
        self.position = 0
        self.first = dict(self.first, ino=self.first["ino"] + 1)
        self.witness = dict(self.witness, identity=self.first.copy())
        for nr, args, result in ((56, [2**64-100, 8192, 524288], 18),
                                 (261, [0, 3, 0], 0), (79, [18, 4096, 8192, 4096], 0)):
            self.wait("ENTRY", nr, args + [0]*(6-len(args)))
            self.wait("EXIT", result=result)
        with self.assertRaisesRegex(ValueError, "new maps identity"):
            self.request(fd=18)
        self.s._exclusive_exit.assert_called_once()

    def test_later_failure_retains_only_bounded_maps_excerpts_and_is_not_delivery(self):
        for _ in range(3):
            self.request()
        doc = json.loads(self.s._refusal_raw(self.binding, ValueError("later failure")))
        self.assertEqual(doc["status"], "REFUSED_INCOMPLETE")
        self.assertEqual([e["offset"] for e in doc["events"] if e["kind"] == "SELF_MAPS_EXIT"], [1024, 3072])
        self.assertNotIn("observation_digest", doc)

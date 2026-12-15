"""No Linux operations. Exercise the original refusal, custody and sidecar paths."""
import json
from types import SimpleNamespace as NS
import threading
import unittest
from unittest.mock import Mock, patch

from aragorn import pi_core_task_static_capture as cap, pi_core_task_refused_read as diag
from aragorn.oci_worker_protocol import canonical_digest
from test_pi_core_task_refusal_profile import DIAGNOSTIC, PREFIX, RELEASE, linked, project_refusal, read


def projected_session():
    owner = linked._nomination(read(linked.OWNER), "owner-release")
    reviewer = linked._nomination(read(linked.VERIFIER), "independent-review")
    sources = project_refusal(linked._project(read, owner, reviewer, RELEASE), read, DIAGNOSTIC)
    path = PREFIX + "static_capture.py"
    namespace = dict(__package__="aragorn", __name__="aragorn.test_projected_capture")
    exec(compile(sources[path], path, "exec"), namespace)
    return namespace["_CaptureSession"]


def metadata():
    return dict(dev="0:24", ino=1234, rdev="0:0", mnt_id=500, mode=0o100444,
                uid=63522, gid=63522, nlink=1, size=0, fs_type=0x9fa0, readonly=False)


class RefusedRead(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.session = projected_session()

    def setUp(self):
        s = self.s = object.__new__(self.session)
        w = dict(pid=42, start_ticks=11)
        self.binding = dict(worker=w)
        self.stop = dict(kind="STOP", seq=1, op="ENTRY", event=0, status=0x857f,
                         syscall=63, args=[17, 4096, 1024, 0, 0, 0], **w)
        barrier = dict(kind="ALL_STOP", seq=2, tasks=[w], stop_seqs=[1], epoch=1)
        s._refused_stop = None
        s._in_challenge = False
        s.thread = threading.current_thread()
        s.epoch = 1
        s.stopping = False
        s.owned = NS(pid=42, worker=w, pidfd=88)
        s.tasks = {42: dict(joined=True, stopped=True, stop_seq=1, start_ticks=11, call=None)}
        s._life = Mock(binding_digest=canonical_digest(self.binding))
        s.observer = NS(_events=[self.stop, barrier], _fds=[9], _executed=True, _pidfd=88,
                        _owned=s.owned, _node_session=s, _thread=s.thread.native_id, _worker=w,
                        _kernel=Mock(), _attached=True, _close_attempted=False)
        s.observer._kernel.duplicate.side_effect = [90, 91]
        s._held = NS(_custody=Mock(), _lifetime=s._life, capget_profile_digest="sha256:"+"3"*64,
                     _exec_handler=NS(proof=None))
        s._life._session = s
        s._life._observer = s.observer
        s._life._subject = s.owned
        s._barrier = Mock()
        s._inventory = Mock(return_value=[42])
        s._same_description = Mock(return_value=True)
        s._budget = Mock()
        s._resume = Mock(side_effect=AssertionError("a denied call cannot resume"))
        s.retire_original = Mock()
        self.first = metadata()

    def refused(self):
        saved = []
        s = self.s
        with patch.object(cap.node.os,"fstat",return_value=NS(st_mode=0o100444, st_uid=63522, st_gid=63522)), \
             patch.object(cap.node.os,"pread",side_effect=AssertionError("no content read")), \
             patch.object(diag,"_sample",return_value=self.first) as sample, \
             patch.object(diag,"_worker_maps",return_value=dict(pid=42,proc_mnt_id=500,identity=self.first)):
            with self.assertRaisesRegex(cap.source.PiSourceObserverError,"NODE_FILE_NOT_PROTECTED_READONLY_VIEW"):
                with s.retaining_refusals(None,self.binding,saved.append):
                    s._handle(self.stop,100)
            s._resume.assert_not_called()
            s.retire_original.assert_called_once()
            self.assertEqual(len(saved),1)
            return json.loads(saved[0]),sample

    def test_original_file_denial_retains_exact_duplicate_and_terminal_barrier(self):
        doc, sample = self.refused()
        record = doc["refused_read"]
        self.assertEqual((record["fd"],record["count"],record["failed"]),(17,1024,["owner","mount"]))
        self.assertEqual(record["held"],record["confirmed"])
        self.assertEqual([c.args[0] for c in sample.call_args_list],[90,91])
        self.assertEqual(doc["events"],self.s.observer._events)
        self.assertEqual(record["barrier_digest"],canonical_digest(doc["events"][-1]))
        self.assertEqual(record["stop_digest"],canonical_digest(self.stop))
        self.assertEqual(record["binding_digest"],canonical_digest(self.binding))
        self.s._same_description.assert_called_once_with(90,91)
        self.assertEqual(self.s.observer._fds,[9,90,91])  # still owned until retirement

    def test_substituted_open_description_retains_only_original_refusal(self):
        self.s._same_description.return_value = False
        doc,_ = self.refused()
        self.assertNotIn("refused_read",doc)
        self.assertEqual(doc["status"],"REFUSED_INCOMPLETE")

    def test_changed_generation_never_becomes_a_diagnostic(self):
        self.s.tasks[42]["start_ticks"] += 1
        doc,sample = self.refused()
        sample.assert_not_called()
        self.assertNotIn("refused_read",doc)

    def test_lost_custody_after_sampling_does_not_publish_partial_metadata(self):
        self.s._life.require_active.side_effect = [None,ValueError("lost")]
        doc, sample = self.refused()
        self.assertEqual(sample.call_count,2)
        self.assertNotIn("refused_read",doc)

    def test_stat_and_statx_must_describe_the_same_regular_file(self):
        info = NS(st_mode=0o100444, st_dev=24, st_ino=1234, st_uid=63522, st_gid=63522,
                  st_nlink=1, st_size=0)
        identity = {k: self.first[k] for k in ("mode", "dev", "ino", "rdev", "mnt_id", "uid", "gid")}
        with patch.object(diag.kernel, "_stat", return_value=identity), \
             patch.object(diag.kernel, "_filesystem", return_value=0x9fa0), \
             patch.object(diag.os, "fstat", return_value=info), \
             patch.object(diag.os, "fstatvfs", return_value=NS(f_flag=0)):
            self.assertEqual(diag._sample(90), self.first)
            info.st_ino += 1
            with self.assertRaises(ValueError):
                diag._sample(90)

"""Fixed worker acquisition only: refuse ambient or effect-bearing authority."""
from unittest import TestCase
from types import SimpleNamespace
from unittest.mock import Mock, patch


class StaticCaptureTests(TestCase):
    def test_refused_syscall_keeps_original_stops_before_retiring_even_if_sink_fails(self):
        import json
        from aragorn import pi_core_task_static_capture as cap
        session = object.__new__(cap._CaptureSession)
        generation = dict(pid=42, start_ticks=100, invocation_id="ab"*16)
        binding = dict(worker=generation, clock={"boot_id":"boot"}, claim_digest="claim")
        raw_exec = dict(kind="STOP", seq=1, pid=42, start_ticks=100, event=4, op="NONE")
        interpreted = dict(kind="EXEC", seq=2, pid=42, digest="node")
        entry = dict(kind="STOP", seq=3, pid=42, start_ticks=100, event=0, op="ENTRY", syscall=999,
                     status=0x857f, args=[1,2,3,4,5,6])
        session.observer = SimpleNamespace(_events=[raw_exec,interpreted,entry], _executed=True)
        session._refused_stop = None
        session.tasks = {42:dict(joined=True, call=None)}
        session._held = SimpleNamespace(_exec_handler=SimpleNamespace(proof=dict(stop_seq=1,
            stop_digest=cap.canonical_digest(raw_exec))))
        session.retire_original = Mock()
        saved = []
        def failing_sink(raw):
            session.retire_original.assert_not_called()
            saved.append(json.loads(raw))
            raise OSError("full")
        with self.assertRaisesRegex(cap.source.PiSourceObserverError,"NODE_UNSUPPORTED_SYSCALL") as failure:
            with session.retaining_refusals(object(),binding,failing_sink):
                session._handle(entry,1234)
        self.assertEqual(len(saved),1)
        record = saved[0]
        self.assertEqual((record["status"],record["binding"],record["failed_stop_seq"]),
                         ("REFUSED_INCOMPLETE",binding,3))
        self.assertEqual(record["events"],[raw_exec,interpreted,entry])
        self.assertEqual(record["consumed_exec"]["stop_digest"],cap.canonical_digest(raw_exec))
        self.assertIn("refusal retention failed", str(getattr(failure.exception,"__notes__",[])))
        session.retire_original.assert_called_once()

    def test_no_pid_or_duck_typed_owner_can_start_a_capture(self):
        from aragorn.pi_core_task_static_capture import capture_static_entry
        for candidate in (1, SimpleNamespace(_phase="CLAIMED", _deadline=1234)):
            with self.subTest(candidate=candidate), self.assertRaisesRegex(ValueError, "observation-only"):
                capture_static_entry(candidate, payload_raw=b"")

    def test_external_socket_is_not_a_source_of_observation_data(self):
        from aragorn import pi_core_task_static_capture as cap
        import socket
        session = object.__new__(cap._CaptureSession)
        session.internal_fds = {}
        left,right = socket.socketpair()
        with left,right,self.assertRaisesRegex(ValueError,"external socket read"):
            session._channel(3,left.fileno())

    def test_lost_claim_prevents_resume_of_even_a_known_thread(self):
        from aragorn import pi_core_task_static_capture as cap
        session = object.__new__(cap._CaptureSession)
        session.tasks = {17:{"joined":True}}
        session._budget = Mock()
        session._held = SimpleNamespace(_custody=Mock(side_effect=ValueError("lost original claim")))
        with patch.object(cap.node._NodeSession, "_resume") as resume:
            with self.assertRaisesRegex(ValueError,"unknown fixed worker thread"):
                session._resume(18)
            with self.assertRaisesRegex(ValueError,"lost original claim"):
                session._resume(17)
            resume.assert_not_called()

    def test_structural_read_at_unrelated_address_refuses_before_kernel_call(self):
        from aragorn import pi_core_task_static_capture as cap
        session = object.__new__(cap._CaptureSession)
        session._created_pair = None
        session.tasks = {17:{"call":{"nr":65,"args":[5,0x1000,2,0,0,0]}}}
        with patch.object(cap.node._NodeSession, "_peek") as peek:
            for tid, ptr, size in [(18,0x1000,32),(17,0x2000,32),(17,0x1000,64)]:
                with self.assertRaisesRegex(ValueError,"unbound"):
                    session._peek(tid,ptr,size)
            peek.assert_not_called()
            session._peek(17,0x1000,32)
            peek.assert_called_once_with(17,0x1000,32)

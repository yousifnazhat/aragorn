"""Fixed worker acquisition only: refuse ambient or effect-bearing authority."""
from unittest import TestCase
from types import SimpleNamespace
from unittest.mock import Mock, patch


class StaticCaptureTests(TestCase):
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

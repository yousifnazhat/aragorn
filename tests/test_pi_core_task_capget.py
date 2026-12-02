"""Fixed-worker capget: no other target, no loose buffer and no health shortcut."""
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


class FixedCapgetTests(unittest.TestCase):
    def test_self_v3_only_even_when_output_looks_empty(self):
        from aragorn import pi_core_task_capget as cap
        for pid in (0,42):
            cap.self_header(struct.pack("<Ii",0x20080522,pid),42)
        for ver,pid in ((0x19980330,42),(0x20071026,42),(0x20080522,43),(0x20080522,-1)):
            with self.subTest(pid=pid,ver=ver),self.assertRaises(ValueError):
                cap.self_header(struct.pack("<Ii",ver,pid),42)

    def test_narrow_separate_buffers_in_single_private_anonymous_stack(self):
        from aragorn import pi_core_task_capget as cap
        line = b"1000-4000 rw-p 00000000 00:00 0      [stack]"
        self.assertEqual(cap.stack_mapping(line+b"\n",0x3000,0x3008),line.decode())
        for maps,h,d in ((line,0x3000,0x3000),(line,0x3001,0x3009),(line,0x3ff0,0x3ff8),
                         (line.replace(b"rw-p",b"rw-s"),0x3000,0x3008),
                         (line.replace(b"[stack]",b"/tmp/fake"),0x3000,0x3008)):
            with self.subTest(maps=maps,h=h,d=d), self.assertRaises(ValueError):
                cap.stack_mapping(maps+b"\n",h,d)

    def test_capget_never_counted_as_challenge_or_accepted_by_old_session(self):
        from aragorn import pi_core_task_static_capture as sc
        s=object.__new__(sc._CaptureSession)
        s._held=SimpleNamespace(capget_profile_digest=None)
        s.tasks={42:dict(joined=True,call=None)}; s._refused_stop=None
        s.observer=SimpleNamespace(_executed=True)
        event=dict(pid=42,event=0,status=0x857f,op="ENTRY",syscall=90,seq=5,args=[0x3000,0x3008,0,0,0,0])
        with self.assertRaisesRegex(sc.source.PiSourceObserverError,"UNSUPPORTED"):
            s._handle(event,10)
        s._held.capget_profile_digest="sha256:"+"a"*64
        s._in_challenge=True
        with patch.object(s,"_resume") as resume,self.assertRaisesRegex(ValueError,"challenge"):
            s._handle(event,10)
        resume.assert_not_called()

    def test_only_successful_exactly_empty_kernel_result_can_finish_query(self):
        from aragorn import pi_core_task_capget as cap, pi_core_task_static_capture as sc
        from aragorn.pi_core_task_readonly_owner import _ReadOnlyOwner
        for val,err,data,expected in ((0,False,bytes(24),None),(0,False,b"\1"+bytes(23),"nonempty"),
                                       (-1,True,None,"failed"),(0,False,bytes(12),"nonempty")):
            with self.subTest(val=val,err=err,n=len(data or b"")):
                s=object.__new__(sc._CaptureSession)
                h=s._held=object.__new__(_ReadOnlyOwner)
                s._in_challenge=False; s.epoch=2
                w=s.owned=SimpleNamespace(pid=42,worker={"start_ticks":100})
                entry=dict(kind="STOP",pid=42,start_ticks=100,seq=1,event=0,op="ENTRY",syscall=90,
                           status=0x857f,args=[0x3000,0x3008,0,0,0,0])
                o=s.observer=SimpleNamespace(_executed=True,_events=[entry])
                h.capget_profile_digest="sha256:"+"a"*64; h._custody=Mock()
                h._lifetime=SimpleNamespace(_session=s,_observer=o,_subject=w)
                t=dict(joined=True,stopped=True,call=None,start_ticks=100,stop_seq=1)
                s.tasks={42:t}; s._event=Mock(); s._barrier=Mock()
                def exit_call(*args):
                    t["stop_seq"]=4
                    return dict(result=val,is_error=err,seq=4)
                s._exclusive_exit=exit_call
                with patch.object(cap,"_frame",return_value={}),patch.object(cap.node._NodeSession,"_peek",return_value=data):
                    if expected:
                        with self.assertRaisesRegex(ValueError,expected): cap.capture(s,entry,1234)
                        self.assertFalse(any(c.args[0]=="CAPGET_EXIT" for c in s._event.call_args_list))
                    else:
                        cap.capture(s,entry,1234)
                        self.assertEqual([c.args[0] for c in s._event.call_args_list],["CAPGET_ENTER","CAPGET_EXIT"])

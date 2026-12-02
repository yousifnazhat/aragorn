"""Recorded ABI and custody mutations only. These are not live capget or health evidence."""
from copy import deepcopy
from unittest import TestCase

from aragorn.oci_worker_protocol import canonical_digest, canonical_json
from aragorn import pi_core_task_entry_replay as replay
from tests import test_pi_core_task_entry_replay as legacy


class SelfCapgetReplayTests(TestCase):
    def setUp(self):
        p = self.previous = legacy.StaticEntryReplayTests()
        self.addCleanup(p.doCleanups)
        p.setUp()
        f = self.f = p.f
        p.binding.update(schema="aragorn/static-task-source-binding/v2",launch_profile_digest=replay._GROUP_LAUNCH)
        p.binding["files"][replay._UNIT_PATH]["digest"] = replay._GROUP_WORKER_UNIT
        p.auth["binding_digest"] = canonical_digest(p.binding)
        p.exec["authorization_digest"] = canonical_digest(p.auth)
        p.exec["node"]["tracer_tid"] = f.arguments["expected_root_peer"][0]
        p.link["exec_digest"] = canonical_digest(p.exec)
        self.pin = canonical_digest("independently nominated capget adapter profile")
        f.record.update(schema="aragorn/static-task-node-source-observation/v3",capget_profile_digest=self.pin)
        worker = f.arguments["expected_worker"]
        self.pid = worker["pid"]
        header = bytes.fromhex("2205082000000000")
        rows = dict(Tgid=self.pid,Pid=self.pid,TracerPid=f.arguments["expected_root_peer"][0],
                    Uid="\t".join([str(worker["uid"])]*4), Gid="\t".join([str(worker["gid"])]*4),Groups="",
                    **{key:"0"*16 for key in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb")},NoNewPrivs=1)
        self.sample=dict(pid=self.pid,call_id=21,header_hex=header.hex(),stack_map="1000-3000 rw-p 00000000 00:00 0     [stack]",
                         status_hex="".join(f"{k}:\t{v}\n" for k,v in rows.items()).encode().hex())
        e = f.record["events"]
        e[19:19] = [f.resume(),f.stop(op="ENTRY",syscall=90,args=[0x1800,0x1808,0,0,0,0]),f.barrier(4,21),
                    dict(kind="CAPGET_ENTER",epoch=4,**self.sample),f.resume(),f.stop(op="EXIT",result=0,is_error=False),
                    f.barrier(5,25),dict(kind="CAPGET_EXIT",epoch=5,exit_seq=25,data_hex="00"*24,**self.sample)]
        e[-2].update(epoch=6,stop_seqs=[29])
        e[-1].update(epoch=6,stops_before=8,stops_after=9,issued_ns=280,deadline_ns=100000280)
        f.arguments["expected_challenge"].update(issued_ns=280,deadline_ns=100000280)
        f.arguments["boundary_boottime_ns"] = 320
        f.recount()

    def verify(self, legacy_entry=False):
        f,p = self.f,self.previous
        raw = canonical_json(f.record)
        pins = {k:f.put(canonical_json(v)) for k,v in zip(
            ("binding_digest","authorization_digest","exec_digest","transition_digest"),
            (p.binding,p.auth,p.exec,p.link))}
        return (replay.verify_task_entry_read(raw,**pins,expected_observation_digest=f.put(raw),**f.arguments)
                if legacy_entry else replay.verify_task_self_capget_entry_read(raw,**pins,
                    expected_observation_digest=f.put(raw),expected_capget_profile_digest=self.pin,**f.arguments))

    def test_authorized_self_empty_then_separate_fresh_progress(self):
        for target in (0,self.pid):
            header = "22050820"+target.to_bytes(4,"little").hex()
            for i in (22,26): self.f.record["events"][i]["header_hex"]=header
            result=self.verify()
            self.assertEqual((result["verified_self_capget_calls"],result["entrypoint_bytes"]),(1,398741))
            self.assertTrue(result["recorded_fresh_source_challenge"])
            self.assertFalse(result["sensor_health_verified"])
        with self.assertRaises(ValueError): self.verify(legacy_entry=True)

    def test_forgery_foreign_or_ambiguous_abi_nonempty_or_mismatched_evidence_refuses(self):
        saved=deepcopy(self.f.record["events"])
        cap_status=bytes.fromhex(self.sample["status_hex"]).replace(b"CapBnd:\t0",b"CapBnd:\t1")
        for field,idx,val in (("header_hex",22,"2205082066000000"),("header_hex",22,"0000000000000000"),
                              ("header_hex",26,"2205082065000000"),("data_hex",26,"0100"+"00"*22),
                              ("status_hex",22,cap_status.hex()),("stack_map",26,self.sample["stack_map"].replace("3000","4000")),
                              ("args",20,[0x1800,0x1800,0,0,0,0]),("result",24,-1),("exit_seq",26,21),
                              ("call_id",26,13),("epoch",26,4),("kind",22,"IGNORED")):
            with self.subTest(field=field,idx=idx):
                self.f.record["events"]=deepcopy(saved)
                self.f.record["events"][idx][field]=val
                with self.assertRaises(ValueError): self.verify()
        self.f.record["events"]=saved
        self.f.record["capget_profile_digest"]=canonical_digest("foreign policy")
        with self.assertRaises(ValueError): self.verify()

    def test_capget_cannot_supply_challenge_progress(self):
        event=self.f.record["events"][-1]
        event.update(issued_ns=240,deadline_ns=100000240)
        self.f.arguments["expected_challenge"].update(issued_ns=240,deadline_ns=100000240)
        with self.assertRaisesRegex(ValueError,"CAPGET.*CHALLENGE"):
            self.verify()

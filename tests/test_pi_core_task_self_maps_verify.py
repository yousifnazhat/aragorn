"""Inert captured transitions only: no guest, event sampler or health lease."""
from copy import deepcopy
from pathlib import Path
from unittest import TestCase

from aragorn.oci_worker_protocol import canonical_digest, canonical_json
from tests import test_pi_core_node_source_replay as node


BASE = Path(__file__).resolve().parents[1] / "src/aragorn/pi_core_node_source_observation_verify.py"


class SelfMapsReplayTests(TestCase):
    @classmethod
    def setUpClass(cls):
        from aragorn.pi_core_task_self_maps_verify import project_replay
        ns = dict(__package__="aragorn", __name__="aragorn.test_projected_node_replay")
        exec(compile(project_replay(BASE.read_bytes()), str(BASE), "exec"), ns)
        cls.verify_node = staticmethod(ns["_verify_node"])

    def setUp(self):
        f = self.f = node.NodeReplayTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.pin = canonical_digest("nominated fixed task startup policy")
        f.record.update(schema="aragorn/static-task-node-source-observation/v4",
                        capget_profile_digest=self.pin)
        rows = dict(Tgid=101, Pid=101, TracerPid=9000, Uid="1000\t1000\t1000\t1000",
                    Gid="1000\t1000\t1000\t1000", Groups="", NoNewPrivs=1,
                    **{k: "0" * 16 for k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")})
        sample = dict(pid=101, call_id=13, header_hex="2205082000000000",
                      stack_map="1000-3000 rw-p 00000000 00:00 0     [stack]",
                      status_hex="".join(f"{k}:\t{v}\n" for k, v in rows.items()).encode().hex())
        self.start = f.record["events"][:11] + [
            f.resume(), f.stop(op="ENTRY", syscall=90, args=[0x1800, 0x1808, 0, 0, 0, 0]),
            f.barrier(2, 13), dict(kind="CAPGET_ENTER", epoch=2, **sample), f.resume(),
            f.stop(op="EXIT", result=0, is_error=False), f.barrier(3, 17),
            dict(kind="CAPGET_EXIT", epoch=3, exit_seq=17, data_hex="00" * 24, **sample),
        ]
        self.build()

    def build(self, streams=((1024, 400),), *, omit_source=False):
        f = self.f
        ev = deepcopy(self.start)
        epoch = 3

        def syscall(nr, args, result):
            ev.extend([f.resume(), f.stop(op="ENTRY", syscall=nr, args=args + [0] * (6 - len(args))),
                       f.resume(), f.stop(op="EXIT", result=result, is_error=False)])
            return len(ev) - 2

        identity = dict(mode=0o100444, dev="0:17", ino=8888, rdev="0:0", mnt_id=702,
                        uid=1000, gid=1000, nlink=1, size=0, fs_type=0x9fa0, readonly=False)
        for fd, results in enumerate(streams, 17):
            origin = syscall(56, [(1 << 64) - 100, 8192, 524288], fd)
            syscall(261, [0, 3, 0, 123], 0)
            syscall(79, [fd, 8192, 2048, 4096], 0)
            offset = 0
            for result in results:
                ev.extend([f.resume(), f.stop(op="ENTRY", syscall=63, args=[fd, 2048, 1024, 0, 0, 0])])
                seq = len(ev)
                sample = dict(pid=101, call_id=seq, open_seq=origin, count=1024, fd=fd, held=identity,
                              confirmed=identity.copy(), worker_maps=dict(pid=101, proc_mnt_id=702, identity=identity.copy()))
                ev.extend([f.barrier(epoch+1, seq), dict(kind="SELF_MAPS_ENTER", epoch=epoch+1, offset=offset, **deepcopy(sample)),
                           f.resume(), f.stop(op="EXIT", result=result, is_error=False)])
                exit_seq = len(ev)
                epoch += 2
                offset += result
                ev.extend([f.barrier(epoch, exit_seq), dict(kind="SELF_MAPS_EXIT", epoch=epoch, result=result,
                                                           offset=offset, exit_seq=exit_seq, **deepcopy(sample))])
        if not omit_source:
            i = len(ev) + 2
            ev.extend([f.resume(), f.stop(op="ENTRY", syscall=67, args=[8, 4096, 4, 0, 0, 0]),
                       f.barrier(epoch+1, i), dict(kind="READ_ENTER", pid=101, call_id=i, syscall="pread64",
                       fd=8, offset=0, count=4, path=f.source["path"], digest=f.source["digest"],
                       identity=f.source["identity"], epoch=epoch+1, iovecs=None), f.resume(),
                       f.stop(op="EXIT", result=4, is_error=False), f.barrier(epoch+2, i+4),
                       dict(kind="READ_EXIT", pid=101, call_id=i, result=4, is_error=False,
                            identity=f.source["identity"], epoch=epoch+2)])
        f.finish(ev)
        count = sum(len(stream) for stream in streams)
        f.record["accounting"].update(self_maps_entered=count, self_maps_exited=count,
                                      self_maps_bytes=sum(map(sum, streams)))

    def replay(self, *, pin=None):
        raw = canonical_json(self.f.record)
        return self.verify_node(raw, pin or self.pin, expected_observation_digest=self.f.put(raw), **self.f.arguments)

    def test_only_the_frozen_template_can_be_projected(self):
        from aragorn.pi_core_task_self_maps_verify import project_replay
        with self.assertRaises(ValueError):
            project_replay(BASE.read_bytes() + b"\n")

    def test_versioned_startup_reads_are_neither_source_bytes_nor_health(self):
        self.build(((1024, 400), (1024, 0)))
        result = self.replay()
        self.assertEqual((result["verified_self_maps_calls"], result["verified_self_maps_bytes"]), (4, 2448))
        self.assertEqual(result["bytes_read"], 4)
        self.assertEqual(result["loader_mapping_attempts"], 0)
        self.assertTrue(result["recorded_fresh_source_challenge"])
        self.assertFalse(result["sensor_health_verified"] or result["phase3_qualified"])
        with self.assertRaises(ValueError):
            self.replay(pin=canonical_digest("other nomination"))
        with self.assertRaises(ValueError):
            self.f.verify()  # The frozen reader may not opt into v4.
        self.f.record["schema"] = "aragorn/static-task-node-source-observation/v3"
        with self.assertRaises(ValueError):
            self.replay()

    def test_repinning_changed_worker_file_descriptor_or_read_still_refuses(self):
        before = self.f.record
        for kind, path, bad in (
            ("SELF_MAPS_ENTER", ("worker_maps", "identity", "ino"), 8889),
            ("SELF_MAPS_ENTER", ("worker_maps", "pid"), 102),
            ("SELF_MAPS_ENTER", ("worker_maps", "proc_mnt_id"), 701),
            ("SELF_MAPS_ENTER", ("confirmed", "ino"), 8889),
            ("SELF_MAPS_ENTER", ("fd",), 18), ("SELF_MAPS_ENTER", ("count",), 512),
            ("SELF_MAPS_ENTER", ("pid",), 102), ("SELF_MAPS_ENTER", ("call_id",), 10),
            ("SELF_MAPS_ENTER", ("open_seq",), 17), ("SELF_MAPS_ENTER", ("offset",), False),
            ("SELF_MAPS_ENTER", ("epoch",), 3), ("SELF_MAPS_ENTER", ("other",), "path"),
            ("SELF_MAPS_EXIT", ("epoch",), 4), ("SELF_MAPS_EXIT", ("result",), 999),
            ("SELF_MAPS_EXIT", ("exit_seq",), 1), ("SELF_MAPS_EXIT", ("offset",), 0),
            ("SELF_MAPS_EXIT", ("held", "mode"), 0o100644), ("SELF_MAPS_EXIT", ("fd",), 16),
        ):
            self.f.record = deepcopy(before)
            row = self.f.event(kind)
            for k in path[:-1]:
                row = row[k]
            row[path[-1]] = bad
            with self.subTest(kind=kind, path=path), self.assertRaises(ValueError):
                self.replay()

    def test_consistently_substituted_metadata_cannot_authorize_another_input(self):
        for key, bad in (("mode",0o100640), ("size",1), ("uid",0), ("gid",1001), ("fs_type",0xef53),
                         ("nlink",2), ("rdev","1:3"), ("dev","0:01"), ("readonly",0), ("ino",0)):
            self.build()
            for row in self.f.record["events"]:
                if row["kind"].startswith("SELF_MAPS_"):
                    for sample in (row["held"], row["confirmed"], row["worker_maps"]["identity"]):
                        sample[key] = bad
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.replay()

    def test_reopened_stream_cannot_replace_all_three_witnesses_together(self):
        self.build(((1024, 0), (1024,)))
        for row in self.f.record["events"]:
            if row["kind"].startswith("SELF_MAPS_") and row["fd"] == 18:
                for sample in (row["held"], row["confirmed"], row["worker_maps"]["identity"]):
                    sample["ino"] += 1
        with self.assertRaisesRegex(ValueError, "STATIC_SELF_MAPS_REPLACED"):
            self.replay()

    def test_open_origin_generation_and_exclusive_stop_are_mandatory(self):
        for n, index, bad in ((56,0,0), (56,2,0), (261,1,4), (79,0,18), (79,3,0), (63,0,18), (63,2,1023)):
            self.build()
            next(r for r in self.f.record["events"] if r.get("syscall")==n)["args"][index] = bad
            with self.subTest(n=n, index=index), self.assertRaises(ValueError):
                self.replay()
        for delta, key, value in ((-2,"start_ticks",21), (-1,"stop_seqs",[13]), (1,"pid",102),
                                  (2,"is_error",True), (3,"epoch",10)):
            self.build()
            seq = self.f.event("SELF_MAPS_ENTER")["seq"]
            self.f.record["events"][seq-1+delta][key] = value
            with self.subTest(delta=delta), self.assertRaises(ValueError):
                self.replay()

    def test_closed_noncontiguous_or_over_budget_streams_refuse(self):
        for streams in ((), ((0, 10),), ((1025,),), ((1,),)*5, ((1,)*129,)):
            self.build(streams)
            with self.subTest(streams=len(streams)), self.assertRaises(ValueError):
                self.replay()
        self.build()
        pair = [row for row in self.f.record["events"] if row["kind"].startswith("SELF_MAPS_")][-2:]
        for row in pair:
            row["offset"] += 4
        with self.assertRaises(ValueError):
            self.replay()

    def test_maps_cannot_replace_entrypoint_or_contribute_to_challenge_or_source_counters(self):
        self.build(omit_source=True)
        with self.assertRaises(ValueError):
            self.replay()
        for kind in ("SELF_MAPS_EXIT", "READ_EXIT"):
            self.build()
            issued = self.f.event(kind)["boottime_ns"]
            for target in (self.f.event("CHALLENGE"), self.f.arguments["expected_challenge"]):
                target.update(issued_ns=issued, deadline_ns=issued+100_000_000)
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                self.replay()
        for key in ("bytes_read", "self_maps_bytes", "self_maps_entered", "self_maps_exited"):
            self.build()
            self.f.record["accounting"][key] += 1
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.replay()

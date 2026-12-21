"""Inert v5 replay fixtures, including the v4 maps and source checks."""
from copy import deepcopy
from unittest import TestCase

from aragorn.oci_worker_protocol import canonical_digest, canonical_json
from aragorn.pi_core_task_self_maps_verify import project_replay as project_maps
from tests import test_pi_core_task_self_maps_verify as maps


class SelfAffinityReplayTests(TestCase):
    @classmethod
    def setUpClass(cls):
        from aragorn.pi_core_task_self_affinity_verify import project_replay
        cls.predecessor = project_maps(maps.BASE.read_bytes())
        ns = dict(__package__="aragorn", __name__="aragorn.test_projected_affinity_replay")
        exec(compile(project_replay(cls.predecessor), str(maps.BASE), "exec"), ns)
        cls.verify_node = staticmethod(ns["_verify_node"])

    def setUp(self):
        fixture = maps.SelfMapsReplayTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.f = fixture.f
        self.pin = canonical_digest("nominated fixed task affinity policy")
        self.f.record.update(schema="aragorn/static-task-node-source-observation/v5",
                             capget_profile_digest=self.pin)
        self.base = deepcopy(self.f.record["events"])
        self.build()

    def build(self, calls=((101, 32, 8),), *, close=17, source=True, reopen=False):
        f = self.f
        end = max(row["seq"] for row in self.base if row["kind"] == "SELF_MAPS_EXIT")
        ev = deepcopy(self.base[:end])
        epoch = ev[-1]["epoch"]

        def append_block(block):
            nonlocal epoch
            block = deepcopy(block)
            offset = len(ev) + 1 - block[0]["seq"]
            delta = epoch + 1 - next(r["epoch"] for r in block if r["kind"] == "ALL_STOP")
            for row in block:
                for key in ("call_id", "exit_seq", "open_seq"):
                    if key in row:
                        row[key] += offset
                if "epoch" in row:
                    row["epoch"] += delta
                if "stop_seqs" in row:
                    row["stop_seqs"] = [v + offset for v in row["stop_seqs"]]
            ev.extend(block)
            epoch = ev[-1]["epoch"]

        for i, (target, size, result) in enumerate(calls):
            if i and reopen:
                start = next(row["open_seq"] for row in self.base if row["kind"] == "SELF_MAPS_ENTER")
                append_block(self.base[start-2:end])
            if close is not None and (not i or reopen or (target, size) == (101, 32)):
                ev.extend([f.resume(), f.stop(op="ENTRY", syscall=57, args=[close, 0, 0, 0, 0, 0]),
                           f.resume(), f.stop(op="EXIT", result=0, is_error=False)])
            seq = len(ev) + 2
            sample = dict(pid=101, call_id=seq, target=target, size=size, address=0x1800,
                          buffer_map="1000-3000 rw-p 00000000 00:00 0     [stack]", allowed_hex="102")
            mask = (258).to_bytes(result, "little").hex() if result > 0 else ""
            ev.extend([f.resume(), f.stop(op="ENTRY", syscall=123, args=[target, size, 0x1800, 9, 8, 7]),
                       f.barrier(epoch+1, seq), dict(kind="SELF_AFFINITY_ENTER", epoch=epoch+1, **sample),
                       f.resume(), f.stop(op="EXIT", result=result, is_error=result < 0),
                       f.barrier(epoch+2, seq+4), dict(kind="SELF_AFFINITY_EXIT", epoch=epoch+2,
                            exit_seq=seq+4, result=result, mask_hex=mask, **sample)])
            epoch += 2
        if source:
            append_block(self.base[end:-4])
        f.finish(ev)
        reads = [e["result"] for e in ev if e["kind"] == "SELF_MAPS_EXIT"]
        f.record["accounting"].update(self_maps_entered=len(reads), self_maps_exited=len(reads),
            self_maps_bytes=sum(reads), self_affinity_entered=len(calls), self_affinity_exited=len(calls),
            self_affinity_successes=sum(result > 0 for _, _, result in calls))

    def replay(self):
        raw = canonical_json(self.f.record)
        return self.verify_node(raw, self.pin, expected_observation_digest=self.f.put(raw), **self.f.arguments)

    def test_only_signed_v4_projection_accepts_this_extension(self):
        from aragorn.pi_core_task_self_affinity_verify import project_replay
        for raw in (maps.BASE.read_bytes(), self.predecessor + b"\n"):
            with self.assertRaises(ValueError):
                project_replay(raw)
        self.f.record["schema"] = "aragorn/static-task-node-source-observation/v4"
        with self.assertRaises(ValueError):
            self.replay()

    def test_successful_query_and_bounded_einval_are_not_source_or_health(self):
        self.build(((101, 32, -22), (101, 64, 64), (0, 128, 64)))
        result = self.replay()
        self.assertEqual((result["verified_self_affinity_calls"], result["verified_self_affinity_successes"]), (3, 2))
        self.assertEqual((result["verified_self_maps_calls"], result["bytes_read"]), (2, 4))
        self.assertTrue(result["recorded_fresh_source_challenge"])
        self.assertFalse(result["sensor_health_verified"] or result["phase3_qualified"])
        self.build(((101, 32, 8), (101, 32, 8)), reopen=True)
        self.assertEqual(self.replay()["verified_self_affinity_calls"], 2)

    def test_fresh_maps_close_bounded_sizes_and_complete_queries_required(self):
        first = (101, 32, 8)
        for calls in ((), ((0, 128, 8),), ((102, 32, 8),), ((101, 64, 8),), (first, first),
                      (first, (0, 32, 8)), (first, (0, 128, -22)), ((101, 32, -22), (0, 64, 8)),
                      ((101, 32, -22), (101, 128, 8)), ((101, 32, -1),), ((101, 32, 0),),
                      ((101, 32, 9),), ((101, 32, 40),), (first,) + ((0, 128, 8),) * 8,
                      tuple((101, 32 << n, -22) for n in range(6)) + ((101, 2048, 8),)):
            self.build(calls)
            with self.subTest(calls=calls), self.assertRaises(ValueError):
                self.replay()
        for close in (None, 16):
            self.build(close=close)
            with self.subTest(close=close), self.assertRaises(ValueError):
                self.replay()

    def test_substitutions_still_refuse_with_new_cas_pin(self):
        for kind, key, value in (
            ("ENTER", "target", 102), ("ENTER", "size", 64), ("ENTER", "address", 0x1808),
            ("ENTER", "pid", 102), ("ENTER", "call_id", 13), ("ENTER", "epoch", 3),
            ("EXIT", "exit_seq", 1), ("EXIT", "result", 16), ("EXIT", "target", 0),
            ("EXIT", "buffer_map", "1000-3000 rw-p 00000000 00:00 0 [heap]"),
            ("EXIT", "allowed_hex", "103"), ("EXIT", "other", 1),
            ("EXIT", "mask_hex", "00"*8), ("EXIT", "mask_hex", "0102"+"00"*6),
            ("EXIT", "mask_hex", "0201"), ("EXIT", "mask_hex", "0201"+"00"*7),
        ):
            self.build()
            self.f.event("SELF_AFFINITY_" + kind)[key] = value
            with self.subTest(kind=kind, key=key, value=value), self.assertRaises(ValueError):
                self.replay()

    def test_consistent_swaps_outside_the_cpu_or_buffer_contract_refuse(self):
        for key, value in (("address", 0x1801), ("address", 0x2ff8), ("allowed_hex", "0102"),
                           ("allowed_hex", "0"), ("allowed_hex", "102\n"), ("allowed_hex", "1" * 2049),
                           ("buffer_map", "1000-3000 rw-s 00000000 00:00 0 [stack]"),
                           ("buffer_map", "1000-3000 rw-p 00000000 00:00 0 /other"),
                           ("buffer_map", "1001-3000 rw-p 00000000 00:00 0")):
            self.build()
            for row in self.f.record["events"]:
                if row["kind"].startswith("SELF_AFFINITY_"):
                    row[key] = value
                elif key == "address" and row.get("syscall") == 123:
                    row["args"][2] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.replay()
        self.build(((101, 32, 8), (0, 128, 8)))
        for row in self.f.record["events"]:
            if row.get("target") == 0:
                row["allowed_hex"] = "103"
                if "mask_hex" in row:
                    row["mask_hex"] = "0301" + "00"*6
        with self.assertRaises(ValueError):
            self.replay()

    def test_never_ordinary_or_after_source_delivery(self):
        f = self.f
        f.record["events"].remove(f.event("SELF_AFFINITY_ENTER"))
        f.recount()
        with self.assertRaisesRegex(ValueError, "NODE_REPLAY_UNANNOTATED_EFFECT"):
            self.replay()
        self.build()
        events = f.record["events"][:-4]
        events.extend([f.resume(), f.stop(op="ENTRY", syscall=123, args=[0, 128, 0x1800, 0, 0, 0])])
        f.finish(events)
        with self.assertRaisesRegex(ValueError, "NODE_REPLAY_UNSUPPORTED_SYSCALL"):
            self.replay()

    def test_raw_syscall_generation_barriers_and_accounting_are_mandatory(self):
        for delta, key, bad in ((-2, "syscall", 122), (-2, "start_ticks", 21), (-1, "stop_seqs", [1]),
                                (1, "pid", 102), (2, "is_error", True), (3, "epoch", 1)):
            self.build()
            seq = self.f.event("SELF_AFFINITY_ENTER")["seq"]
            self.f.record["events"][seq-1+delta][key] = bad
            with self.subTest(delta=delta, key=key), self.assertRaises(ValueError):
                self.replay()
        for key in ("self_affinity_entered", "self_affinity_exited", "self_affinity_successes"):
            self.build()
            self.f.record["accounting"][key] += 1
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.replay()
        self.build(source=False)
        with self.assertRaises(ValueError):
            self.replay()
        self.build()
        issued = self.f.event("SELF_AFFINITY_EXIT")["boottime_ns"]
        for target in (self.f.event("CHALLENGE"), self.f.arguments["expected_challenge"]):
            target.update(issued_ns=issued, deadline_ns=issued+100_000_000)
        with self.assertRaises(ValueError):
            self.replay()

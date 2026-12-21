"""Whole-record v8 startup replay; no worker, kernel sampling or live health."""
from copy import deepcopy
from unittest import TestCase

from aragorn.oci_worker_protocol import canonical_digest, canonical_json
from aragorn.pi_core_task_worker_limits_verify import project_replay as project_limits
from tests import test_pi_core_task_worker_limits_verify as limits


class WorkerSysinfoReplayTests(TestCase):
    @classmethod
    def setUpClass(cls):
        from aragorn.pi_core_task_worker_sysinfo_verify import project_replay
        cg = limits.cgroup
        cls.predecessor = project_limits(limits.project_cgroup(cg.project_affinity(cg.project_maps(cg.BASE.read_bytes()))))
        ns = dict(__package__="aragorn", __name__="aragorn.test_projected_sysinfo_replay")
        exec(compile(project_replay(cls.predecessor), str(cg.BASE), "exec"), ns)
        cls.verify_node = staticmethod(ns["_verify_node"])

    def setUp(self):
        fixture = limits.WorkerLimitReplayTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.f = f = fixture.f
        self.pin = canonical_digest("nominated fixed worker sysinfo policy")
        f.record.update(schema="aragorn/static-task-node-source-observation/v8", capget_profile_digest=self.pin)
        self.stats = {k: v for k, v in f.record["accounting"].items() if k.startswith(("self_", "worker_"))}
        self.base = deepcopy(f.record["events"])
        # Keep the v7 relative addresses while aligning the new struct to 16.
        for row in self.base:
            if row["kind"].startswith(("SELF_CGROUP_", "WORKER_LIMIT_")):
                row["address"] += 8
                self.base[row["call_id"]-1]["args"][1] = row["address"]
                if row["kind"].startswith("WORKER_LIMIT_"):
                    self.base[row["open_seq"]-1]["args"][1] = 0x1c08
        self.build()

    def build(self, *, calls=1, expected=1 << 32, ram=1 << 32, unit=1, source=True, late_member=False):
        f = self.f
        ev = deepcopy(self.base[:-12])
        high = ev[-1]
        epoch = high["epoch"]

        def syscall(nr, args, result):
            ev.extend([f.resume(), f.stop(op="ENTRY", syscall=nr, args=args + [0] * (6 - len(args))),
                       f.resume(), f.stop(op="EXIT", result=result, is_error=result < 0)])

        for _ in range(calls):
            syscall(57, [high["fd"]], 0)
            for resource in (9, 2):
                syscall(261, [0, resource, 0, high["address"] - 88], 0)
            syscall(56, [(1 << 64)-100, 9000 - 768, 524288], -2)
            seq, address = len(ev) + 2, high["address"] + 5048
            sample = dict(pid=101, call_id=seq, limit_seq=high["seq"], address=address,
                          buffer_map=high["buffer_map"], expected_bytes=expected)
            ev.extend([f.resume(), f.stop(op="ENTRY", syscall=179, args=[address, 5, 4, 3, 2, 1]),
                       f.barrier(epoch+1, seq), dict(kind="WORKER_SYSINFO_ENTER", epoch=epoch+1, **sample),
                       f.resume(), f.stop(op="EXIT", result=0, is_error=False), f.barrier(epoch+2, seq+4),
                       dict(kind="WORKER_SYSINFO_EXIT", epoch=epoch+2, exit_seq=seq+4, result=0,
                            totalram=ram, mem_unit=unit, total_bytes=expected, **sample)])
            epoch += 2

        def append(rows):
            nonlocal epoch
            rows = deepcopy(rows)
            delta = len(ev) + 1 - rows[0]["seq"]
            shift = epoch + 1 - next(r["epoch"] for r in rows if r["kind"] == "ALL_STOP")
            for row in rows:
                for key in ("open_seq", "call_id", "exit_seq"):
                    if key in row:
                        row[key] += delta
                if "epoch" in row:
                    row["epoch"] += shift
                if "stop_seqs" in row:
                    row["stop_seqs"] = [seq + delta for seq in row["stop_seqs"]]
            ev.extend(rows)
            epoch = ev[-1]["epoch"]

        if late_member:
            end = high["membership_seq"]
            append(self.base[end-12:end])
        if source:
            append(self.base[-12:-4])
        f.finish(ev)
        f.record["accounting"].update(self.stats)
        f.record["accounting"].update(worker_sysinfo_entered=calls, worker_sysinfo_exited=calls)

    def replay(self):
        raw = canonical_json(self.f.record)
        return self.verify_node(raw, self.pin, expected_observation_digest=self.f.put(raw), **self.f.arguments)

    def test_only_pinned_v7_can_project_and_capture_must_be_v8(self):
        from aragorn.pi_core_task_worker_sysinfo_verify import project_replay
        for raw in (limits.cgroup.BASE.read_bytes(), self.predecessor + b"\n"):
            with self.assertRaises(ValueError):
                project_replay(raw)
        self.f.record["schema"] = "aragorn/static-task-node-source-observation/v7"
        with self.assertRaises(ValueError):
            self.replay()

    def test_verified_single_call_not_source_or_health(self):
        result = self.replay()
        self.assertEqual((result["verified_worker_sysinfo_calls"], result["verified_worker_limit_calls"]), (1, 2))
        self.assertEqual(result["bytes_read"], 4)
        self.assertTrue(result["recorded_fresh_source_challenge"])
        self.assertFalse(result["sensor_health_verified"] or result["phase3_qualified"])

    def test_factor_substitution_with_same_total_is_not_the_pinned_abi(self):
        self.build(ram=1 << 20, unit=4096)
        with self.assertRaisesRegex(ValueError, "STATIC_WORKER_SYSINFO_TOTAL"):
            self.replay()

    def test_query_required_once_after_limit_pair_and_before_source(self):
        for kwargs in (dict(calls=0), dict(calls=2), dict(source=False)):
            self.build(**kwargs)
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.replay()
        self.build(late_member=True)
        with self.assertRaisesRegex(ValueError, "STATIC_WORKER_SYSINFO_ORDER"):
            self.replay()
        self.base = self.base[:-28] + self.base[-12:]  # drop the final memory.high interval
        self.build()
        with self.assertRaisesRegex(ValueError, "NODE_REPLAY_UNSUPPORTED_SYSCALL"):
            self.replay()

    def test_no_unannotated_query_or_late_second_call(self):
        f = self.f
        f.record["events"].remove(f.event("WORKER_SYSINFO_ENTER"))
        f.recount()
        with self.assertRaisesRegex(ValueError, "NODE_REPLAY_UNANNOTATED_EFFECT"):
            self.replay()
        self.build()
        ev = f.record["events"][:-4]
        ev.extend([f.resume(), f.stop(op="ENTRY", syscall=179, args=[0x2ba0, 0, 0, 0, 0, 0])])
        f.finish(ev)
        with self.assertRaisesRegex(ValueError, "NODE_REPLAY_UNSUPPORTED_SYSCALL"):
            self.replay()

    def test_kernel_total_must_match_the_independent_page_count(self):
        for expected, ram, unit in ((0, 0, 1), (4097, 4097, 1), (4096, 8192, 1), (4096, 1, 0),
                                    (4096, 4096, True), (12288, 4096, 3), (1 << 32, 1, 1 << 32),
                                    (1 << 64, 1 << 63, 2), (1 << 64, 1 << 64, 1)):
            self.build(expected=expected, ram=ram, unit=unit)
            with self.subTest(expected=expected, ram=ram, unit=unit), self.assertRaises(ValueError):
                self.replay()

    def test_pinned_cas_cannot_excuse_swapped_raw_fields(self):
        for kind, key, value in (
            ("ENTER", "pid", 102), ("ENTER", "address", 0), ("ENTER", "limit_seq", 1),
            ("ENTER", "call_id", 1), ("ENTER", "epoch", 3), ("ENTER", "expected_bytes", 4096),
            ("EXIT", "exit_seq", 1), ("EXIT", "result", 1), ("EXIT", "total_bytes", (1 << 32)+1),
            ("EXIT", "expected_bytes", 4096), ("EXIT", "buffer_map", "1000-4000 rw-p 00000000 00:00 0 [stack]"),
            ("EXIT", "totalram", -1), ("EXIT", "mem_unit", 2), ("EXIT", "extra", 1),
        ):
            self.build()
            self.f.event("WORKER_SYSINFO_" + kind)[key] = value
            with self.subTest(kind=kind, key=key), self.assertRaises(ValueError):
                self.replay()

    def test_exact_leader_preamble_and_barrier_custody(self):
        for delta, key, value in ((-18, 0, 18), (-16, "result", 1), (-14, 1, 2), (-14, 2, 1),
                                  (-12, "result", 1), (-10, 0, 101), (-10, 3, 0x1798), (-8, "result", 1),
                                  (-6, 0, 0), (-6, 1, 8233), (-6, 2, 0), (-4, "result", -1),
                                  (-2, 0, 0x2bb0), (-2, "start_ticks", 21), (-1, "stop_seqs", [1]),
                                  (1, "pid", 102), (2, "is_error", True), (3, "epoch", 1)):
            self.build()
            seq = self.f.event("WORKER_SYSINFO_ENTER")["seq"]
            row = self.f.record["events"][seq-1+delta]
            if type(key) is int:
                row = row["args"]
            row[key] = value
            with self.subTest(delta=delta, key=key), self.assertRaises(ValueError):
                self.replay()

    def test_consistent_address_and_stack_substitution_refused(self):
        for key, value in (("address", 0x2ba8), ("address", 0x2bb0), ("address", 0x2ff0),
                           ("buffer_map", "1000-4000 rw-p 00000000 00:00 0 [stack]")):
            self.build()
            for kind in ("WORKER_SYSINFO_ENTER", "WORKER_SYSINFO_EXIT"):
                row = self.f.event(kind)
                row[key] = value
                if key == "address":
                    self.f.record["events"][row["call_id"]-1]["args"][0] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.replay()

    def test_separate_challenge_and_accounting(self):
        for key in ("worker_sysinfo_entered", "worker_sysinfo_exited", "bytes_read"):
            self.build()
            self.f.record["accounting"][key] += 1
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.replay()
        self.build()
        issued = self.f.event("WORKER_SYSINFO_EXIT")["boottime_ns"]
        for target in (self.f.event("CHALLENGE"), self.f.arguments["expected_challenge"]):
            target.update(issued_ns=issued, deadline_ns=issued+100_000_000)
        with self.assertRaisesRegex(ValueError, "STATIC_WORKER_SYSINFO_SEPARATE_CHALLENGE"):
            self.replay()

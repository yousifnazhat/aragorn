"""Inert whole-trace replay of startup limits; never evidence for a live run."""
from copy import deepcopy
from unittest import TestCase

from aragorn.oci_worker_protocol import canonical_digest, canonical_json
from aragorn.pi_core_task_self_cgroup_verify import project_replay as project_cgroup
from tests import test_pi_core_task_self_cgroup_verify as cgroup


PAIR = ("memory.max", "memory.high")


class WorkerLimitReplayTests(TestCase):
    @classmethod
    def setUpClass(cls):
        from aragorn.pi_core_task_worker_limits_verify import project_replay
        cls.predecessor = project_cgroup(cgroup.project_affinity(cgroup.project_maps(cgroup.BASE.read_bytes())))
        ns = dict(__package__="aragorn", __name__="aragorn.test_projected_limit_replay")
        exec(compile(project_replay(cls.predecessor), str(cgroup.BASE), "exec"), ns)
        cls.verify_node = staticmethod(ns["_verify_node"])

    def setUp(self):
        fixture = cgroup.SelfCgroupReplayTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.f = f = fixture.f
        self.pin = canonical_digest("nominated fixed task memory limit policy")
        f.record.update(schema="aragorn/static-task-node-source-observation/v7", capget_profile_digest=self.pin)
        self.base = deepcopy(f.record["events"])
        self.stats = {k: v for k, v in f.record["accounting"].items() if k.startswith("self_")}
        self.build()

    def build(self, groups=(PAIR,), *, maximum=b"max\n", high=b"4096\n", source=True):
        f = self.f
        ev = deepcopy(self.base[:-24])
        epoch = ev[-1]["epoch"]

        def append_block(rows):
            nonlocal epoch
            rows = deepcopy(rows)
            delta = len(ev) + 1 - rows[0]["seq"]
            shift = epoch + 1 - next(row["epoch"] for row in rows if row["kind"] == "ALL_STOP")
            for row in rows:
                for key in ("open_seq", "call_id", "exit_seq"):
                    if key in row:
                        row[key] += delta
                if "epoch" in row:
                    row["epoch"] += shift
                if "stop_seqs" in row:
                    row["stop_seqs"] = [seq + delta for seq in row["stop_seqs"]]
                if row.get("syscall") == 63:
                    row["args"][1] = 0x1800
                if row["kind"].startswith("SELF_CGROUP_"):
                    row["address"] = 0x1800
            ev.extend(rows)
            epoch = ev[-1]["epoch"]

        def syscall(nr, args, result):
            ev.extend([f.resume(), f.stop(op="ENTRY", syscall=nr, args=args + [0] * (6-len(args))),
                       f.resume(), f.stop(op="EXIT", result=result, is_error=False)])
            return len(ev) - 2

        for i, group in enumerate(groups):
            if i:
                syscall(57, [17], 0)
            append_block(self.base[-24:-12])
            membership = len(ev)
            for name in group:
                data = maximum if name == "memory.max" else high
                held = dict(mode=0o100644, dev="0:33", ino=6000 + PAIR.index(name), rdev="0:0", mnt_id=710,
                            uid=0, gid=0, nlink=1, size=0, fs_type=0x63677270, readonly=True)
                syscall(57, [17], 0)
                origin = syscall(56, [(1 << 64)-100, 0x1c00, 524288], 17)
                seq = len(ev) + 2
                sample = dict(pid=101, fd=17, address=0x17e0, count=31, call_id=seq,
                              buffer_map=ev[membership-1]["buffer_map"], name=name, membership_seq=membership,
                              open_seq=origin, held=held, confirmed=held.copy(), limit_hex=data.hex(),
                              worker_limit=dict(unit=f.record["worker"]["unit"], name=name, identity=held.copy()))
                ev.extend([f.resume(), f.stop(op="ENTRY", syscall=63, args=[17, 0x17e0, 31, 0, 0, 0]),
                           f.barrier(epoch+1, seq), dict(kind="WORKER_LIMIT_ENTER", epoch=epoch+1, offset=0,
                                                        **deepcopy(sample)), f.resume(),
                           f.stop(op="EXIT", result=len(data), is_error=False), f.barrier(epoch+2, seq+4),
                           dict(kind="WORKER_LIMIT_EXIT", epoch=epoch+2, offset=len(data), exit_seq=seq+4,
                                result=len(data), delivered_hex=data.hex(), **deepcopy(sample))])
                epoch += 2
        if source:
            append_block(self.base[-12:-4])
        f.finish(ev)
        sizes = [row["result"] for row in ev if row["kind"] == "WORKER_LIMIT_EXIT"]
        f.record["accounting"].update(self.stats)
        f.record["accounting"].update(self_cgroup_entered=len(groups), self_cgroup_exited=len(groups),
                                      self_cgroup_bytes=48 * len(groups), worker_limit_entered=len(sizes),
                                      worker_limit_exited=len(sizes), worker_limit_bytes=sum(sizes))

    def replay(self):
        raw = canonical_json(self.f.record)
        return self.verify_node(raw, self.pin, expected_observation_digest=self.f.put(raw), **self.f.arguments)

    def test_only_pinned_v6_projects_and_requires_v7_capture(self):
        from aragorn.pi_core_task_worker_limits_verify import project_replay
        for raw in (cgroup.BASE.read_bytes(), self.predecessor + b"\n"):
            with self.assertRaises(ValueError):
                project_replay(raw)
        self.f.record["schema"] = "aragorn/static-task-node-source-observation/v6"
        with self.assertRaises(ValueError):
            self.replay()

    def test_one_to_four_pairs_not_source_or_health(self):
        for n in (1, 4):
            self.build((PAIR,) * n)
            result = self.replay()
            self.assertEqual((result["verified_worker_limit_calls"], result["verified_worker_limit_bytes"]), (2*n, 9*n))
            self.assertEqual((result["verified_self_cgroup_calls"], result["bytes_read"]), (n, 4))
            self.assertTrue(result["recorded_fresh_source_challenge"])
            self.assertFalse(result["sensor_health_verified"] or result["phase3_qualified"])

    def test_only_single_canonical_limit_line_with_unsigned_64_bit_bounds(self):
        self.build(maximum=b"18446744073709551615\n", high=b"0\n")
        self.assertEqual(self.replay()["verified_worker_limit_bytes"], 23)
        for value in (b"", b"Max\n", b"max", b"max\n\n", b"-1\n", b"+1\n", b"1 \n", b"01\n",
                      b"18446744073709551616\n", b"\x00\n", b"4\n5\n"):
            self.build(maximum=value)
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.replay()

    def test_each_membership_needs_one_complete_ordered_pair(self):
        for groups in (((),), (PAIR[:1],), (PAIR[::-1],), (PAIR + PAIR,), (PAIR[:1], PAIR),
                       (PAIR, PAIR[1:]), ((), PAIR), (PAIR, ()), (PAIR,) * 5):
            self.build(groups)
            with self.subTest(groups=groups), self.assertRaises(ValueError):
                self.replay()
        self.build(source=False)
        with self.assertRaises(ValueError):
            self.replay()

    def test_pinned_record_does_not_excuse_substituted_limit_or_witness(self):
        for kind, path, bad in (
            ("ENTER", "fd", 18), ("ENTER", "address", 4096), ("ENTER", "count", 32),
            ("ENTER", "offset", False), ("ENTER", "open_seq", 21), ("ENTER", "membership_seq", 1),
            ("ENTER", "name", "memory.high"), ("ENTER", "pid", 102), ("ENTER", "epoch", 1),
            ("ENTER", "worker_limit.identity.ino", 7000), ("ENTER", "worker_limit.unit", "other.service"),
            ("ENTER", "worker_limit.name", "memory.high"), ("ENTER", "confirmed.mnt_id", 720),
            ("EXIT", "result", 1), ("EXIT", "offset", 0), ("EXIT", "exit_seq", 1),
            ("EXIT", "delivered_hex", b"111\n".hex()), ("EXIT", "limit_hex", b"111\n".hex()),
            ("EXIT", "held.ino", 1234), ("EXIT", "name", "memory.high"), ("EXIT", "extra", 1),
        ):
            self.build()
            row = self.f.event("WORKER_LIMIT_" + kind)
            keys = path.split(".")
            for key in keys[:-1]:
                row = row[key]
            row[keys[-1]] = bad
            with self.subTest(kind=kind, path=path), self.assertRaises(ValueError):
                self.replay()

    def test_consistent_wrong_mount_file_owner_or_alias_rejected(self):
        for key, bad in (("mnt_id", 702), ("mnt_id", 711), ("dev", "0:17"), ("dev", "0:34"), ("dev", "0:033"),
                         ("ino", 6000), ("ino", 0), ("mode", 0o100444), ("uid", 1000), ("gid", 1000),
                         ("size", 1), ("fs_type", 0x9fa0), ("nlink", 2), ("readonly", False), ("rdev", "0:1")):
            self.build()
            for row in self.f.record["events"]:
                if row.get("name") == "memory.high":
                    for witness in (row["held"], row["confirmed"], row["worker_limit"]["identity"]):
                        witness[key] = bad
            with self.subTest(key=key, bad=bad), self.assertRaises(ValueError):
                self.replay()

    def test_stable_file_and_value_across_new_memberships(self):
        for swap in ("object", "content"):
            self.build((PAIR, PAIR))
            for row in self.f.record["events"][-44:]:
                if row.get("name") == "memory.max":
                    if swap == "object":
                        for witness in (row["held"], row["confirmed"], row["worker_limit"]["identity"]):
                            witness["ino"] += 10
                    else:
                        row["limit_hex"] = b"100\n".hex()
                        if "delivered_hex" in row:
                            row["delivered_hex"] = row["limit_hex"]
            with self.subTest(swap=swap), self.assertRaises(ValueError):
                self.replay()

    def test_exclusive_close_open_read_and_private_stack(self):
        for delta, key, bad in ((-10, 0, 18), (-10, "syscall", 56), (-8, "result", 1),
                                (-6, 0, 0), (-6, 1, 0x1c08), (-6, 2, 0), (-4, "result", 18),
                                (-2, 0, 18), (-2, 1, 0x17e8), (-2, 2, 32), (-2, "start_ticks", 21),
                                (-1, "stop_seqs", [1]), (1, "pid", 102), (2, "is_error", True), (3, "epoch", 2)):
            self.build()
            seq = self.f.event("WORKER_LIMIT_ENTER")["seq"]
            row = self.f.record["events"][seq-1+delta]
            if type(key) is int:
                row = row["args"]
            row[key] = bad
            with self.subTest(delta=delta, key=key, bad=bad), self.assertRaises(ValueError):
                self.replay()
        for key, bad in (("address", 0x17e8), ("buffer_map", "1000-4000 rw-p 00000000 00:00 0 [stack]")):
            self.build()
            for row in self.f.record["events"]:
                if row.get("name") == "memory.max":
                    row[key] = bad
                    if key == "address":
                        self.f.record["events"][row["call_id"]-1]["args"][1] = bad
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.replay()

    def test_separate_challenge_and_loss_accounting(self):
        for key in ("worker_limit_entered", "worker_limit_exited", "worker_limit_bytes", "bytes_read"):
            self.build()
            self.f.record["accounting"][key] += 1
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.replay()
        self.build()
        issued = self.f.event("WORKER_LIMIT_EXIT")["boottime_ns"]
        for target in (self.f.event("CHALLENGE"), self.f.arguments["expected_challenge"]):
            target.update(issued_ns=issued, deadline_ns=issued+100_000_000)
        with self.assertRaisesRegex(ValueError, "STATIC_WORKER_LIMIT_SEPARATE_CHALLENGE"):
            self.replay()

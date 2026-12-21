"""Inert v6 source replay with independently pinned worker and cgroup bytes."""
from copy import deepcopy
from unittest import TestCase

from aragorn.oci_worker_protocol import canonical_digest, canonical_json
from aragorn.pi_core_task_self_affinity_verify import project_replay as project_affinity
from aragorn.pi_core_task_self_maps_verify import project_replay as project_maps
from tests import test_pi_core_task_self_affinity_verify as affinity
from tests.test_pi_core_task_self_maps_verify import BASE


class SelfCgroupReplayTests(TestCase):
    @classmethod
    def setUpClass(cls):
        from aragorn.pi_core_task_self_cgroup_verify import project_replay
        cls.predecessor = project_affinity(project_maps(BASE.read_bytes()))
        ns = dict(__package__="aragorn", __name__="aragorn.test_projected_cgroup_replay")
        exec(compile(project_replay(cls.predecessor), str(BASE), "exec"), ns)
        cls.verify_node = staticmethod(ns["_verify_node"])

    def setUp(self):
        fixture = self.fixture = affinity.SelfAffinityReplayTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.f = f = fixture.f
        self.pin = canonical_digest("nominated fixed task cgroup policy")
        f.record.update(schema="aragorn/static-task-node-source-observation/v6", capget_profile_digest=self.pin)
        for worker in (f.record["worker"], f.arguments["expected_worker"]):
            worker.update(unit="aragorn-pi-task-worker.service", cgroup="/system.slice/aragorn-pi-task-worker.service")
        self.payload = b"0::/system.slice/aragorn-pi-task-worker.service\n"
        self.build()

    def build(self, count=1, *, calls=((101, 32, 8),), source=True, payload=None):
        f = self.f
        self.fixture.build(calls)
        body = self.payload if payload is None else payload
        prior = f.record["events"]
        ev, delivery = prior[:-12], prior[-12:-4]
        counters = {k: v for k, v in f.record["accounting"].items() if k.startswith("self_")}
        epoch = ev[-1]["epoch"]
        identity = dict(f.event("SELF_MAPS_ENTER")["held"], ino=9999)
        for i in range(count):
            fd, origin = 17 + i, len(ev) + 2
            ev.extend([f.resume(), f.stop(op="ENTRY", syscall=56, args=[(1<<64)-100, 9000, 524288, 0, 0, 0]),
                       f.resume(), f.stop(op="EXIT", result=fd, is_error=False)])
            seq = len(ev) + 2
            sample = dict(pid=101, fd=fd, address=4096, count=1023, call_id=seq, open_seq=origin, held=identity,
                          buffer_map="1000-3000 rw-p 00000000 00:00 0   [stack]",
                          confirmed=identity.copy(), worker_cgroup=dict(pid=101, proc_mnt_id=702, identity=identity.copy()))
            ev.extend([f.resume(), f.stop(op="ENTRY", syscall=63, args=[fd, 4096, 1023, 0, 0, 0]),
                       f.barrier(epoch+1, seq), dict(kind="SELF_CGROUP_ENTER", epoch=epoch+1, offset=0, **deepcopy(sample)),
                       f.resume(), f.stop(op="EXIT", result=len(body), is_error=False), f.barrier(epoch+2, seq+4),
                       dict(kind="SELF_CGROUP_EXIT", epoch=epoch+2, exit_seq=seq+4, offset=len(body),
                            result=len(body), delivered_hex=body.hex(), **deepcopy(sample))])
            epoch += 2
        if source:
            for row in delivery:
                if "epoch" in row:
                    row["epoch"] += 2 * count
                if "stop_seqs" in row:
                    row["stop_seqs"] = [v + 12 * count for v in row["stop_seqs"]]
                if "call_id" in row:
                    row["call_id"] += 12 * count
            ev.extend(delivery)
        f.finish(ev)
        f.record["accounting"].update(**counters, self_cgroup_entered=count, self_cgroup_exited=count,
                                      self_cgroup_bytes=len(body) * count)

    def replay(self):
        raw = canonical_json(self.f.record)
        return self.verify_node(raw, self.pin, expected_observation_digest=self.f.put(raw), **self.f.arguments)

    def test_only_pinned_v5_projects_and_no_schema_downgrade(self):
        from aragorn.pi_core_task_self_cgroup_verify import project_replay
        for raw in (BASE.read_bytes(), self.predecessor + b"\n"):
            with self.assertRaises(ValueError):
                project_replay(raw)
        self.f.record["schema"] = "aragorn/static-task-node-source-observation/v5"
        with self.assertRaises(ValueError):
            self.replay()

    def test_separate_cgroup_accounting_not_source_or_health(self):
        for count in (1, 4):
            self.build(count)
            result = self.replay()
            self.assertEqual((result["verified_self_cgroup_calls"], result["verified_self_cgroup_bytes"]),
                             (count, count * len(self.payload)))
            self.assertEqual((result["verified_self_maps_calls"], result["verified_self_affinity_successes"]), (2, 1))
            self.assertEqual((result["bytes_read"], result["loader_mapping_attempts"]), (4, 0))
            self.assertTrue(result["recorded_fresh_source_challenge"])
            self.assertFalse(result["sensor_health_verified"] or result["phase3_qualified"])

    def test_exact_delivered_line_from_nominated_unit_required(self):
        for payload in (b"", self.payload[:-1], self.payload + b"\n", self.payload.replace(b"worker", b"forged"),
                        self.payload.replace(b"0::", b"1::")):
            self.build(payload=payload)
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                self.replay()
        self.build()
        self.f.event("SELF_CGROUP_EXIT")["delivered_hex"] = self.payload.hex().upper()
        with self.assertRaisesRegex(ValueError, "STATIC_SELF_CGROUP_PAYLOAD"):
            self.replay()
        self.build()
        for worker in (self.f.record["worker"], self.f.arguments["expected_worker"]):
            worker["unit"] = "other.service"
        with self.assertRaises(ValueError):
            self.replay()

    def test_fd_pid_or_proc_witness_substitution_with_new_pin_refuses(self):
        for kind, key, value in (
            ("ENTER", "pid", 102), ("ENTER", "fd", 18), ("ENTER", "open_seq", 21),
            ("ENTER", "count", 1024), ("ENTER", "offset", False), ("ENTER", "call_id", 1),
            ("ENTER", "epoch", 1), ("ENTER", "confirmed.ino", 10000), ("ENTER", "worker_cgroup.pid", 102),
            ("ENTER", "worker_cgroup.identity.ino", 10000), ("EXIT", "worker_cgroup.proc_mnt_id", 700),
            ("EXIT", "exit_seq", 1), ("EXIT", "offset", 0), ("EXIT", "result", 0), ("EXIT", "fd", 18),
            ("EXIT", "address", 4104), ("EXIT", "extra", 1), ("EXIT", "held.ino", 10000),
            ("EXIT", "buffer_map", "1000-4000 rw-p 00000000 00:00 0   [stack]"),
        ):
            self.build()
            row = self.f.event("SELF_CGROUP_" + kind)
            path = key.split(".")
            for component in path[:-1]:
                row = row[component]
            row[path[-1]] = value
            with self.subTest(kind=kind, key=key), self.assertRaises(ValueError):
                self.replay()

    def test_consistent_alias_replaced_inode_or_cross_mount_refuses(self):
        for key, value in (("ino", 8888), ("ino", 10000), ("dev", "0:50"), ("mnt_id", 703), ("uid", 0),
                           ("mode", 0o100640), ("size", 1), ("fs_type", 0xef53), ("readonly", True)):
            self.build(2)
            for row in self.f.record["events"]:
                if row["kind"].startswith("SELF_CGROUP_") and (value != 10000 or row["fd"] == 18):
                    witness = row["worker_cgroup"]
                    for sample in (row["held"], row["confirmed"], witness["identity"]):
                        sample[key] = value
                    if key == "mnt_id":
                        witness["proc_mnt_id"] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.replay()

    def test_fresh_open_raw_registers_and_stop_custody_required(self):
        for delta, key, value in ((-6, 0, 0), (-6, 2, 0), (-4, "result", 18), (-2, 0, 2),
                                  (-2, 1, 0), (-2, 1, 4104), (-2, 1, 4097), (-2, 1, 0x2ff8), (-2, 1, (1<<63)-1022), (-2, 2, 1024),
                                  (-2, "start_ticks", 21), (-1, "stop_seqs", [1]), (1, "pid", 102),
                                  (2, "is_error", True), (3, "epoch", 2)):
            self.build()
            seq = self.f.event("SELF_CGROUP_ENTER")["seq"]
            row = self.f.record["events"][seq-1+delta]
            if type(key) is int:
                row = row["args"]
            row[key] = value
            with self.subTest(delta=delta, key=key, value=value), self.assertRaises(ValueError):
                self.replay()

    def test_consistent_nonstack_or_misaligned_mappings_refuse(self):
        for mapping in ("1000-3000 rw-p 00000000 00:00 0 [heap]", "1000-3000 rw-p 00000000 00:00 0",
                        "1000-3000 rw-s 00000000 00:00 0 [stack]", "1000-3001 rw-p 00000000 00:00 0 [stack]",
                        "1000-3000 rw-p 00000000 00:00 0[stack]", "1000-3000 rw-p 00000000 00:00 0 [stack]\n"):
            self.build()
            for kind in ("SELF_CGROUP_ENTER", "SELF_CGROUP_EXIT"):
                self.f.event(kind)["buffer_map"] = mapping
            with self.subTest(mapping=mapping), self.assertRaises(ValueError):
                self.replay()

    def test_required_startup_order_accounting_and_fresh_challenge(self):
        for kwargs in (dict(count=0), dict(count=5), dict(source=False), dict(calls=()),
                       dict(calls=((101, 32, 8), (0, 128, -22)))):
            self.build(**kwargs)
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.replay()
        for key in ("self_cgroup_entered", "self_cgroup_exited", "self_cgroup_bytes", "bytes_read"):
            self.build()
            self.f.record["accounting"][key] += 1
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.replay()
        self.build()
        issued = self.f.event("SELF_CGROUP_EXIT")["boottime_ns"]
        for target in (self.f.event("CHALLENGE"), self.f.arguments["expected_challenge"]):
            target.update(issued_ns=issued, deadline_ns=issued+100_000_000)
        with self.assertRaisesRegex(ValueError, "STATIC_SELF_CGROUP_SEPARATE_CHALLENGE"):
            self.replay()

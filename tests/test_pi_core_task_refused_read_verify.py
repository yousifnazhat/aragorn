"""Tamper checks for a recorded refusal. No worker, kernel read or health sample."""
from copy import deepcopy
from unittest import TestCase

from aragorn.oci_worker_protocol import canonical_digest, canonical_json
from aragorn.pi_core_restricted_profile import GATE_PATH, NODE_ARGV
from aragorn.pi_core_task_entry_replay import _GROUP_LAUNCH, _GROUP_WORKER_UNIT, _PINS, _UNIT, _UNIT_PATH


def _example():
    worker = dict(pid=42, start_ticks=901, uid=61000, gid=61000, unit=_UNIT,
                  cgroup="/system.slice/" + _UNIT, invocation_id="ac" * 16)
    clock = dict(boot_id="01020304-0000-0000-0000-111111111111", clock_id="CLOCK_BOOTTIME",
                 time_namespace_inode=80)
    node = canonical_digest("nominated executable")
    argv = ("\0".join(NODE_ARGV) + "\0").encode()
    pins = {**_PINS, NODE_ARGV[0]: node, _UNIT_PATH: _GROUP_WORKER_UNIT}
    files = {path: dict(digest=pin, identity=dict(device=1, inode=i, uid=0, gid=0, mode=0o100555,
                  nlink=1, size=10, mtime_ns=3, ctime_ns=4)) for i, (path, pin) in enumerate(pins.items(), 1)}
    binding = dict(schema="aragorn/static-task-source-binding/v2", observation="STOPPED_BINDING_ONLY",
                   claim_digest=canonical_digest("claim"), ticket_digest=canonical_digest("ticket"),
                   worker=worker, clock=clock, files=files, launch_profile_digest=_GROUP_LAUNCH,
                   gate_argv_hex=(GATE_PATH.encode()+b"\0"+argv).hex(), node_argv_hex=argv.hex())
    execute = dict(kind="STOP", seq=9, pid=42, start_ticks=901, boottime_ns=100, status=0x4057f,
                   event=4, event_message=42, op="NONE", args=None, syscall=None, result=None, is_error=None)
    interpreted = dict(kind="EXEC", seq=10, boottime_ns=101, pid=42, digest=node)
    read = dict(execute, seq=20, boottime_ns=200, status=0x857f, op="ENTRY", syscall=63,
                args=[19, 8192, 1024, 0, 0, 0], event=0, event_message=None)
    other = dict(execute, seq=21, boottime_ns=210, status=0x80057f, pid=43, start_ticks=907,
                 event=128, event_message=None)
    barrier = dict(kind="ALL_STOP", seq=22, boottime_ns=212, epoch=4, stop_seqs=[20, 21],
                   tasks=[dict(pid=42, start_ticks=901), dict(pid=43, start_ticks=907)])
    held = dict(dev="0:123", ino=789, rdev="0:0", mnt_id=52, mode=0o100444, uid=61000, gid=61000,
                nlink=1, size=0, fs_type=0x9fa0, readonly=False)
    detail = dict(fd=19, count=1024, stop_digest=canonical_digest(read), barrier_digest=canonical_digest(barrier),
                  binding_digest=canonical_digest(binding), held=held, confirmed=held.copy(),
                  worker_maps=dict(pid=42, proc_mnt_id=52, identity=held.copy()), failed=["owner", "mount"])
    link = dict(schema="aragorn/static-task-consumed-exec/v1", exec_digest=canonical_digest("exec"),
                stop_seq=9, stop_digest=canonical_digest(execute))
    return dict(schema="aragorn/static-task-capture-refusal/v2", status="REFUSED_INCOMPLETE",
                reason="NODE_FILE_NOT_PROTECTED_READONLY_VIEW", error_type="PiSourceObserverError",
                selection="exec-capget-and-failed-stop-plus-last-16-stops-and-read-barrier",
                binding=binding, capget_profile_digest=canonical_digest("profile"), consumed_exec=link,
                events=[execute, interpreted, read, other, barrier], total_events=22, total_stops=3,
                failed_stop_seq=20, refused_read=detail)


class RefusedReadTests(TestCase):
    def setUp(self):
        self.record = _example()
        binding = self.record["binding"]
        self.expected = dict(expected_worker=deepcopy(binding["worker"]), expected_clock=deepcopy(binding["clock"]),
                             expected_ticket=binding["ticket_digest"], expected_claim=binding["claim_digest"],
                             expected_profile=self.record["capget_profile_digest"],
                             expected_node=binding["files"][NODE_ARGV[0]]["digest"])

    def replay(self, record, digest=None):
        from aragorn.pi_core_task_refused_read_verify import verify_refused_read
        return verify_refused_read(canonical_json(record), expected_digest=digest or canonical_digest(record),
                                   **self.expected)

    def test_held_maps_in_worker_view_is_a_refusal_only(self):
        self.assertEqual(self.replay(self.record),
                         dict(pid=42, start_ticks=901, stop_seq=20, fd=19, count=1024, object="/proc/self/maps",
                              failed=["owner", "mount"], entrypoint_read_verified=False,
                              fresh_health_verified=False, phase3_qualified=False))
        one = deepcopy(self.record)
        barrier = one["events"][-1]
        del one["events"][-2]
        barrier.update(seq=21, tasks=barrier["tasks"][:1], stop_seqs=[20])
        one.update(total_events=21, total_stops=2)
        one["refused_read"]["barrier_digest"] = canonical_digest(barrier)
        self.assertEqual(self.replay(one)["fd"], 19)

    def test_external_pin_and_strict_refusal_contract(self):
        with self.assertRaises(ValueError):
            self.replay(self.record, canonical_digest("different private sidecar"))
        for key, value in (("schema", "aragorn/static-task-capture-refusal/v1"), ("status", "PASS"),
                           ("reason", "OTHER"), ("error_type", "OSError"), ("selection", "all"),
                           ("total_stops", 2), ("total_events", 23), ("failed_stop_seq", True),
                           ("capget_profile_digest", canonical_digest("foreign")), ("health", True)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.replay(dict(self.record, **{key: value}))

    def test_repinning_a_substituted_binding_does_not_change_the_nominated_generation(self):
        for path, value in ((("worker", "start_ticks"), 902), (("clock", "time_namespace_inode"), 81),
                            (("worker", "invocation_id"), "cd"*16), (("claim_digest",), canonical_digest("other")),
                            (("ticket_digest",), canonical_digest("other")), (("node_argv_hex",), "00"),
                            (("files", NODE_ARGV[0], "digest"), canonical_digest("other"))):
            record = deepcopy(self.record)
            item = record["binding"]
            for part in path[:-1]:
                item = item[part]
            item[path[-1]] = value
            record["refused_read"]["binding_digest"] = canonical_digest(record["binding"])
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.replay(record)

    def test_repinning_stops_cannot_replace_exec_or_read(self):
        for index, key, value in ((0, "event_message", 43), (0, "status", 0x857f),
                                  (1, "digest", canonical_digest("other")), (1, "seq", 11),
                                  (2, "op", "EXIT"), (2, "syscall", 67), (2, "start_ticks", 903),
                                  (2, "pid", 43), (2, "status", 0x057f), (2, "result", 0),
                                  (2, "boottime_ns", 99), (3, "kind", "RESUME"), (3, "pid", 42),
                                  (3, "seq", 20), (3, "start_ticks", 909)):
            record = deepcopy(self.record)
            row = record["events"][index]
            row[key] = value
            if index in (0, 2):
                record["consumed_exec" if index == 0 else "refused_read"]["stop_digest"] = canonical_digest(row)
            with self.subTest(index=index, key=key), self.assertRaises(ValueError):
                self.replay(record)

    def test_failed_stop_and_all_stopped_generation_must_be_joined_without_a_gap(self):
        for key, value in (("stop_seqs", [9, 21]), ("stop_seqs", [20, 20]), ("stop_seqs", [20]),
                           ("tasks", [dict(pid=42, start_ticks=901)]), ("epoch", False),
                           ("kind", "RESUME"), ("boottime_ns", 209)):
            record = deepcopy(self.record)
            barrier = record["events"][-1]
            barrier[key] = value
            if key == "tasks":
                barrier["stop_seqs"] = [20]
            record["refused_read"]["barrier_digest"] = canonical_digest(barrier)
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.replay(record)
        del self.record["events"][-2]
        with self.assertRaises(ValueError):
            self.replay(self.record)

    def test_descriptor_and_object_substitutions_refuse_even_with_a_new_document_digest(self):
        for key, value in (("fd", 17), ("count", 1023), ("stop_digest", canonical_digest("other")),
                           ("barrier_digest", canonical_digest("other")), ("binding_digest", canonical_digest("other")),
                           ("worker_maps", None), ("failed", ["mount", "owner"]), ("failed", [])):
            record = deepcopy(self.record)
            record["refused_read"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.replay(record)
        for key, value in (("mnt_id", 53), ("dev", "1:123"), ("ino", 790), ("readonly", 0), ("mode", 0o120777)):
            for which in ("confirmed", "held", "worker_maps"):
                record = deepcopy(self.record)
                item = record["refused_read"][which]
                (item["identity"] if which == "worker_maps" else item)[key] = value
                with self.subTest(which=which, key=key), self.assertRaises(ValueError):
                    self.replay(record)
        for key, value in (("pid", 43), ("proc_mnt_id", 53)):
            record = deepcopy(self.record)
            record["refused_read"]["worker_maps"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.replay(record)

    def test_only_recomputed_failed_checks_on_a_regular_file_are_accepted(self):
        detail = self.record["refused_read"]
        held = detail["held"]
        held.update(fs_type=0xef53, uid=0, gid=0, mode=0o100422, nlink=2, size=(256 << 20)+1, readonly=True)
        detail.update(confirmed=held.copy(), failed=["links", "mode", "size"])
        with self.assertRaises(ValueError):
            self.replay(self.record)  # non-procfs cannot present a maps witness
        detail["worker_maps"] = None
        self.assertEqual(self.replay(self.record)["object"], "unclassified regular file")
        held.update(mode=0o100444, nlink=1, size=256 << 20)
        detail.update(confirmed=held.copy(), failed=[])
        with self.assertRaises(ValueError):
            self.replay(self.record)
        held.update(mode=0o040555)
        detail.update(confirmed=held.copy(), failed=["type"])
        with self.assertRaises(ValueError):
            self.replay(self.record)

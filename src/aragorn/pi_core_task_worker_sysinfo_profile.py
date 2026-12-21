"""Opt-in worker-sysinfo policy over the exact signed v7 worker-limits projection."""
from .pi_core_state_admission import _need
from .pi_core_task_linked_node_profile import _PREFIX, _one, _sha
from .pi_core_task_worker_limits_profile import project_worker_limits


_CAPTURE = "ed4b1d1db9b76a6497352c71a5e47187da8ce12f80d60988d9b8d4399c63ce1a"

_POLICY = {
    _PREFIX + "worker_sysinfo.py": "6020764d229c280aa40ecd1eba19a5a1241195477de90cb0de4bc06ea64cd68a",
    _PREFIX + "worker_sysinfo_verify.py": "2d897827daffb0f380806d761136a409a186b94ed36948ebf08c819c8bce5503",
}


def project_capture(raw):
    _need(_sha(raw) == _CAPTURE, "different worker-limits capture")
    anchor = "from .pi_core_task_worker_limits import WorkerLimits"
    raw = _one(raw, anchor, anchor + "\nfrom .pi_core_task_worker_sysinfo import WorkerSysinfo")
    raw = _one(raw, "_CaptureSession(WorkerLimits, SelfCgroup, SelfAffinity, SelfMaps, RefusedRead,",
                "_CaptureSession(WorkerSysinfo, WorkerLimits, SelfCgroup, SelfAffinity, SelfMaps, RefusedRead,")
    dispatch = '    def _handle(self, event, deadline):\n        try:'
    return _one(raw, dispatch, dispatch + '\n            if event.get("syscall") == 179 and event["op"] == "ENTRY":'
                                        '\n                return self._sysinfo(event, deadline)')


def project_worker_sysinfo(projected, read, ref):
    """Caller selects a verified signed commit; the observation never selects a reader."""
    from .pi_core_task_worker_sysinfo_verify import project_replay

    result = project_worker_limits(projected, read, ref)
    profile = _PREFIX + "capget_profile.py"
    capture = _PREFIX + "static_capture.py"
    node = "src/aragorn/pi_core_node_source_observation_verify.py"
    entry = _PREFIX + "entry_replay.py"
    pins = result[profile]
    for path, pin in _POLICY.items():
        raw = read(path)
        _need(_sha(raw) == pin, "unreviewed worker-sysinfo input")
        result[path] = raw
        pins = _one(pins, "FILES = {", f'FILES = {{\n    "{path}": "sha256:{pin}",')
    replay = _one(result[entry], "aragorn/static-task-entry-replay/worker-limits-v1",
                  "aragorn/static-task-entry-replay/worker-sysinfo-v1")
    last = '"verified_worker_limit_bytes"'
    replay = _one(replay, last, last + ',"verified_worker_sysinfo_calls"')
    for path, replacement in ((entry, replay), (capture, project_capture(result[capture])),
                              (node, project_replay(result[node]))):
        pins = _one(pins, _sha(result[path]), _sha(replacement))
        result[path] = replacement
    pins = _one(pins, "FILES = {", 'WORKER_SYSINFO_SCHEMA = "aragorn/static-task-node-source-observation/v8"\nFILES = {')
    result[profile] = _one(pins, 'schema="aragorn/fixed-worker-limits-profile/v1",observation=WORKER_LIMITS_SCHEMA',
                           'schema="aragorn/fixed-worker-sysinfo-profile/v1",observation=WORKER_SYSINFO_SCHEMA')
    return result

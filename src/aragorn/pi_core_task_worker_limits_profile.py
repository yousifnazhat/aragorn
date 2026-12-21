"""Opt-in worker-limits policy over the exact signed v6 self-cgroup projection."""
from .pi_core_state_admission import _need
from .pi_core_task_linked_node_profile import _PREFIX, _one, _sha
from .pi_core_task_self_cgroup_profile import project_self_cgroup


_CAPTURE = "c9280606de838a93b2e74c4f8be1701b1385c8a56f27f21a689d1dbba922d98a"

_POLICY = {
    _PREFIX + "worker_limits.py": "4742e971f2bc2d4113035f2d93b2a300d7c276cb5fca609a49c487461f529e02",
    _PREFIX + "worker_limits_verify.py": "ee784900c639367b218d92ff60e0a13c71c4419ce058a9a70dc9fd854d778cc5",
}


def project_capture(raw):
    _need(_sha(raw) == _CAPTURE, "different self-cgroup capture")
    anchor = "from .pi_core_task_self_cgroup import SelfCgroup"
    raw = _one(raw, anchor, anchor + "\nfrom .pi_core_task_worker_limits import WorkerLimits")
    return _one(raw, "_CaptureSession(SelfCgroup, SelfAffinity, SelfMaps, RefusedRead,",
                "_CaptureSession(WorkerLimits, SelfCgroup, SelfAffinity, SelfMaps, RefusedRead,")


def project_worker_limits(projected, read, ref):
    """Caller selects a verified signed commit; the observation never selects a reader."""
    from .pi_core_task_worker_limits_verify import project_replay

    result = project_self_cgroup(projected, read, ref)
    profile = _PREFIX + "capget_profile.py"
    capture = _PREFIX + "static_capture.py"
    node = "src/aragorn/pi_core_node_source_observation_verify.py"
    entry = _PREFIX + "entry_replay.py"
    pins = result[profile]
    for path, pin in _POLICY.items():
        raw = read(path)
        _need(_sha(raw) == pin, "unreviewed worker-limits input")
        result[path] = raw
        pins = _one(pins, "FILES = {", f'FILES = {{\n    "{path}": "sha256:{pin}",')
    replay = _one(result[entry], "aragorn/static-task-entry-replay/self-cgroup-v1",
                  "aragorn/static-task-entry-replay/worker-limits-v1")
    last = '"verified_self_cgroup_bytes"'
    replay = _one(replay, last, last + ',"verified_worker_limit_calls","verified_worker_limit_bytes"')
    for path, replacement in ((entry, replay), (capture, project_capture(result[capture])),
                              (node, project_replay(result[node]))):
        pins = _one(pins, _sha(result[path]), _sha(replacement))
        result[path] = replacement
    pins = _one(pins, "FILES = {", 'WORKER_LIMITS_SCHEMA = "aragorn/static-task-node-source-observation/v7"\nFILES = {')
    result[profile] = _one(pins, 'schema="aragorn/fixed-worker-self-cgroup-profile/v1",observation=SELF_CGROUP_SCHEMA',
                           'schema="aragorn/fixed-worker-limits-profile/v1",observation=WORKER_LIMITS_SCHEMA')
    return result

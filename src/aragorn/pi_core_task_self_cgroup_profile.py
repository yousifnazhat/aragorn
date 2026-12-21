"""Opt-in self-cgroup policy over the exact signed v5 self-affinity projection."""
from .pi_core_state_admission import _need
from .pi_core_task_linked_node_profile import _PREFIX, _one, _sha
from .pi_core_task_self_affinity_profile import project_self_affinity


_CAPTURE = "a02b9529aed617016da6d9d6fff3066de4263b3c7dc7b76abc9e317dcc58b3a7"

_POLICY = {
    _PREFIX + "self_cgroup.py": "904f625b09f3f3b10ee75f04820f8820295fc7007897692b6fe58201ae831804",
    _PREFIX + "self_cgroup_verify.py": "b8b436095fb52fdc6d91c8d654ae8224d50d7ed8b007c72ee1f394473d836a18",
}


def project_capture(raw):
    _need(_sha(raw) == _CAPTURE, "different self-affinity capture")
    anchor = "from .pi_core_task_self_affinity import SelfAffinity"
    raw = _one(raw, anchor, anchor + "\nfrom .pi_core_task_self_cgroup import SelfCgroup")
    return _one(raw, "_CaptureSession(SelfAffinity, SelfMaps, RefusedRead,",
                "_CaptureSession(SelfCgroup, SelfAffinity, SelfMaps, RefusedRead,")


def project_self_cgroup(projected, read, ref):
    """Caller selects a verified signed commit; the observation never selects a reader."""
    from .pi_core_task_self_cgroup_verify import project_replay

    result = project_self_affinity(projected, read, ref)
    profile = _PREFIX + "capget_profile.py"
    capture = _PREFIX + "static_capture.py"
    node = "src/aragorn/pi_core_node_source_observation_verify.py"
    entry = _PREFIX + "entry_replay.py"
    pins = result[profile]
    for path, pin in _POLICY.items():
        raw = read(path)
        _need(_sha(raw) == pin, "unreviewed self-cgroup input")
        result[path] = raw
        pins = _one(pins, "FILES = {", f'FILES = {{\n    "{path}": "sha256:{pin}",')
    replay = _one(result[entry], "aragorn/static-task-entry-replay/self-affinity-v1",
                  "aragorn/static-task-entry-replay/self-cgroup-v1")
    last = '"verified_self_affinity_successes"'
    replay = _one(replay, last, last + ',"verified_self_cgroup_calls","verified_self_cgroup_bytes"')
    for path, replacement in ((entry, replay), (capture, project_capture(result[capture])),
                              (node, project_replay(result[node]))):
        pins = _one(pins, _sha(result[path]), _sha(replacement))
        result[path] = replacement
    pins = _one(pins, "FILES = {", 'SELF_CGROUP_SCHEMA = "aragorn/static-task-node-source-observation/v6"\nFILES = {')
    result[profile] = _one(pins, 'schema="aragorn/fixed-worker-self-affinity-profile/v1",observation=SELF_AFFINITY_SCHEMA',
                           'schema="aragorn/fixed-worker-self-cgroup-profile/v1",observation=SELF_CGROUP_SCHEMA')
    return result

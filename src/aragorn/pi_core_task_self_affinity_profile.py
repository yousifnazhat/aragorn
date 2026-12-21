"""Opt-in self-affinity policy over the exact signed v4 self-maps projection."""
from .pi_core_state_admission import _need
from .pi_core_task_linked_node_profile import _PREFIX, _one, _sha
from .pi_core_task_self_maps_profile import project_self_maps


_CAPTURE = "569b6b71c5a2fa455ab05c28cd2367e047a94de35a27145aaae005a0a66d7796"

_POLICY = {
    _PREFIX + "self_affinity.py": "79826ecf718d240a80f129d925e5a114eb5338217ff2ab5403c9b63e6a12f205",
    _PREFIX + "self_affinity_verify.py": "85d46dc0c00c0a5f21fb59c052cc8f9900617e279efd648934535e9cb50d1f4f",
}


def project_capture(raw):
    _need(_sha(raw) == _CAPTURE, "different self-maps capture")
    anchor = "from .pi_core_task_self_maps import SelfMaps"
    raw = _one(raw, anchor, anchor + "\nfrom .pi_core_task_self_affinity import SelfAffinity")
    raw = _one(raw, "_CaptureSession(SelfMaps, RefusedRead,", "_CaptureSession(SelfAffinity, SelfMaps, RefusedRead,")
    # Use the original failed-stop recorder even on affinity refusal.
    dispatch = '    def _handle(self, event, deadline):\n        try:'
    return _one(raw, dispatch, dispatch + '\n            if event.get("syscall") == 123 and event["op"] == "ENTRY":'
                                          '\n                return self._affinity(event, deadline)')


def project_self_affinity(projected, read, ref):
    """Caller selects a verified signed commit; the observation never selects a reader."""
    from .pi_core_task_self_affinity_verify import project_replay

    result = project_self_maps(projected, read, ref)
    profile = _PREFIX + "capget_profile.py"
    capture = _PREFIX + "static_capture.py"
    node = "src/aragorn/pi_core_node_source_observation_verify.py"
    entry = _PREFIX + "entry_replay.py"
    pins = result[profile]
    for path, pin in _POLICY.items():
        raw = read(path)
        _need(_sha(raw) == pin, "unreviewed self-affinity input")
        result[path] = raw
        pins = _one(pins, "FILES = {", f'FILES = {{\n    "{path}": "sha256:{pin}",')
    replay = _one(result[entry], "aragorn/static-task-entry-replay/self-maps-v1",
                  "aragorn/static-task-entry-replay/self-affinity-v1")
    last = '"verified_self_maps_bytes"'
    replay = _one(replay, last, last + ',"verified_self_affinity_calls","verified_self_affinity_successes"')
    for path, replacement in ((entry, replay), (capture, project_capture(result[capture])),
                              (node, project_replay(result[node]))):
        pins = _one(pins, _sha(result[path]), _sha(replacement))
        result[path] = replacement
    pins = _one(pins, "FILES = {", 'SELF_AFFINITY_SCHEMA = "aragorn/static-task-node-source-observation/v5"\nFILES = {')
    result[profile] = _one(pins, 'schema="aragorn/fixed-worker-self-maps-profile/v1",observation=SELF_MAPS_SCHEMA',
                           'schema="aragorn/fixed-worker-self-affinity-profile/v1",observation=SELF_AFFINITY_SCHEMA')
    return result

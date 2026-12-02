"""Reviewed fixed-worker self-capget successor. Never discover or approve installed bytes."""
from .oci_worker_protocol import canonical_digest

FILES = {
    "scripts/observe_pi_core_fixed_task_lima.py": "sha256:dd4d1fbeb4aa9258e91218b78f1371aa5f5c96ec199a9a0d9a57e01950e1d29a",
    "src/aragorn/pi_core_node_source_observation_verify.py": "sha256:eaae0aac47b9f73f15b4822dbab809a500a3dd8972cd086161c5b46536b29552",
    "src/aragorn/pi_core_node_source_observer.py": "sha256:82851dcea5299a9455574694ee00f62a2e2d1647744a80fdafb7524ac6736dcd",
    "src/aragorn/pi_core_source_observer.py": "sha256:ee9c6fad39901275fa17d2908c265e7ac4715bfa4a3608499e12cde60dc093cb",
    "src/aragorn/pi_core_task_capget.py": "sha256:8c136994fbce940622d0097b3a0f9747aa9efdead56d3959fa318c4ce88ee159",
    "src/aragorn/pi_core_task_capget_verify.py": "sha256:23bc6968ca11cc1e6a69c86a25bc077ba9cc7f50d0a6dfcbb850e1d28cf83c22",
    "src/aragorn/pi_core_task_entry_replay.py": "sha256:54784649faf85de1f2340feeaf58faac662200f9b4e9d727a185f337e3b6fae6",
    "src/aragorn/pi_core_task_readonly_owner.py": "sha256:a4a2925158bf10c54c519b1a818ac4c0e2819fb34bf5af7dad393e4d058a10a5",
    "src/aragorn/pi_core_task_static_capture.py": "sha256:5d30356e3305f0ac2dcfc2a7c09cc151438156063dc030b11e260dc1c72dfe50",
    "src/aragorn/pi_core_task_trace_store.py": "sha256:e185bf2115cf4dbd3c3528d44977fc91b342e22de1556bab0e411e113bcc6b97"
}
PROFILE_DIGEST = canonical_digest(dict(schema="aragorn/fixed-worker-self-capget-profile/v1",files=FILES))

"""Parser boundaries only. A synthetic listing is not a linked-Node inspection."""
from unittest import TestCase

from scripts import check_pi_core_managed_node_elf as check


class LinkedNodeListingTests(TestCase):
    code = """00001000 <uv__platform_loop_init>:
1000: bl 0x5000 <epoll_create1@plt>
1004: cbnz w0, 0x1010 <uv__platform_loop_init+0x10>
1008: bl 0x5010 <__errno_location@plt>
100c: ldr w0, [x0]
1010: ret
"""

    def inspect(self, listing):
        rows = check.instructions(listing, check.INIT, (0x1000, 20))
        return check.check_initializer(rows)

    def test_expected_calls_and_local_branch(self):
        self.assertEqual(self.inspect(self.code), ["epoll_create1", "__errno_location"])

    def test_hidden_gap_extra_call_or_unresolved_transfer_refuses(self):
        for old, new in (("100c: ldr", "1008: ldr"), ("ret", "blr x3"),
                         ("ret", "svc #0"), ("0x1010 <", "0x1014 <"),
                         ("epoll_create1@plt", "syscall@plt"), ("ret", ".word 0x0")):
            with self.subTest(new=new), self.assertRaises(ValueError):
                self.inspect(self.code.replace(old, new))

    def test_caller_must_target_exact_initializer(self):
        rows = [(0x800, "bl", "0x1000 <uv__platform_loop_init>")]
        self.assertEqual(check.call_site(rows, 0x1000), 0x800)
        for wrong in (rows * 2, [(0x800, "bl", "0x1010 <uv__platform_loop_init>")], []):
            with self.assertRaises(ValueError):
                check.call_site(wrong, 0x1000)

"""One offline build check for the proposed downstream Node v24.22.2 source."""
import hashlib
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / ".aragorn/node-no-ring-v1"
TOOLS = Path("/Library/Developer/CommandLineTools/usr/bin")
SOURCE = Path("deps/uv/src/unix/linux.c")


def digest(path):
    with path.open("rb") as f:
        h = hashlib.sha256()
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class RuntimeSource(unittest.TestCase):
    def test_compiled_arm64_platform_loop_initializes_epoll_without_a_ring(self):
        clang, dump = TOOLS / "clang", TOOLS / "llvm-objdump"
        self.assertEqual(digest(clang), "1220c0afafa12a6ae599d097ee7cf8b87c6b4d8e3fbb9783cee6b319a80683ba")
        self.assertEqual(digest(dump), "a76c396cd0c76e0a61bbe63410c2f5867d0cb5c89d4c003abc610703da505b32")
        sysroot = (CACHE / "sysroot").resolve(strict=True)
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            shutil.copytree(CACHE / "uv", work / "deps/uv")
            def run(*args):
                return subprocess.check_output(args, cwd=work, text=True, timeout=30)
            self.assertEqual(digest(work / SOURCE), "215185d94697e05cd75ba9466bb9ea93076769a7767218d4183eaf0723ccf2d2")
            run("/usr/bin/git", "apply", ROOT / "packaging/pi-core/node-no-ring-v1/linux-arm64.patch")
            self.assertEqual(digest(work / SOURCE), "c07b25805294981f3e0bb51498c5d9b4548193848f57a8177b7cba9514fd3940")
            target = (clang, "--no-default-config", "--target=aarch64-linux-gnu")
            run(*target, f"--sysroot={sysroot}", f"-fmacro-prefix-map={sysroot}=/sysroot",
                "-D_GNU_SOURCE", "-std=gnu11", "-O2", "-Ideps/uv/include",
                "-Ideps/uv/src", "-Ideps/uv/src/unix", "-E", "-P", SOURCE, "-o", "worker.i")
            # Binds all transitive source and header bytes as seen by the compiler.
            self.assertEqual(digest(work / "worker.i"), "e5121234ba7b85fb3fff218ab7151c4a450fb06072e0329a19dc88256ed9363c")
            run(*target, "-std=gnu11", "-O2", "-ffunction-sections",
                "-fstack-protector-strong", "-c", "worker.i", "-o", "worker.o")
            obj = work / "worker.o"
            asm = run(dump, "-dr", "--no-show-raw-insn",
                      "--section=.text.uv__platform_loop_init", obj)
            self.assertIn("file format elf64-littleaarch64", asm)
            self.assertIn("<uv__platform_loop_init>:", asm)
            relocs = re.findall(r"R_AARCH64_(\w+)\s+(\S+)", asm)
            self.assertCountEqual(relocs, [("CALL26", "epoll_create1"), ("CALL26", "__errno_location")])
            self.assertNotRegex(asm, r"\b(?:svc|hvc|smc|br|blr)\b")
            self.assertIn("ret", asm)
            # Keep the actual object for inspection, never replace a retained one.
            sha = digest(obj)
            dest = CACHE / (sha + ".o")
            try:
                with dest.open("xb") as f:
                    f.write(obj.read_bytes())
            except FileExistsError:
                self.assertEqual(digest(dest), sha)
            print("review object SHA-256:", sha, "\n", asm)

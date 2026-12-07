"""Inspect one nominated linked Node against the retained worker OS; never execute it.

This is static evidence for the named startup path and versioned imports only.
An expected digest supplied by the caller is not an admission grant.
"""
import argparse
import json
from pathlib import Path
import re
import resource
import subprocess
import tempfile

from scripts import check_pi_core_host_abi as abi
from scripts.build_pi_core_linux import ROOT, regular_bytes, sha256
from scripts.prepare_pi_core_os_root import ImageTree, closed_elf_inventory, require

INIT = "uv__platform_loop_init"
CALLER = "uv_loop_init"
OBJDUMP = Path("/Library/Developer/CommandLineTools/usr/bin/llvm-objdump")
OBJDUMP_PIN = "a76c396cd0c76e0a61bbe63410c2f5867d0cb5c89d4c003abc610703da505b32"
OS_CHECKPOINT = ROOT / "packaging/pi-core/os-artifact-v1.json"
OS_CHECKPOINT_SHA256 = "42e8f202436c0606c479b7718791bbfb6c6a11b35e820d1bff6a9c03c981b53b"
_DATA = set("stp ldp str strb strh stur ldr ldrb ldrh ldrsw ldur mov movk movi movn movz "
            "add sub neg orr and eor lsl lsr cmp cmn tst csel cset cneg adr adrp nop bti".split())


def listing(path, args, limit):
    def bound():
        resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        result = subprocess.run([str(OBJDUMP), *args, str(path)], stdin=subprocess.DEVNULL,
                                stdout=out, stderr=err, timeout=30, cwd=path.parent,
                                env={"LC_ALL": "C"}, preexec_fn=bound, check=False)
        require(result.returncode == 0 and not err.tell() and 0 < out.tell() < limit,
                "objdump failed or exceeded bounds")
        out.seek(0)
        return out.read().decode("utf-8")


def instructions(text, name, extent):
    start, size = extent
    labels = list(re.finditer(r"^\s*([a-fA-F0-9]+) <([^>]+)>:\s*$", text, re.M))
    require(len(labels) == 1 and labels[0][2] == name and int(labels[0][1], 16) == start,
            "unexpected disassembly symbol")
    rows = []
    for line in text[labels[0].end():].splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r"\s*([0-9a-f]+):\s+([\w.]+)(?:\s+([^\n]*?))?\s*", line)
        require(match and int(match[1], 16) == start + 4 * len(rows), "disassembly gap")
        rows.append((int(match[1], 16), match[2], (match[3] or "").partition("//")[0].strip()))
    require(rows and len(rows) * 4 == size, "truncated or extended disassembly")
    return rows


def check_initializer(rows):
    start, last = rows[0][0], rows[-1][0]
    calls = []
    for _, op, args in rows:
        if op in _DATA or (op == "ret" and args in ("", "x30")):
            continue
        if op == "bl":
            m = re.fullmatch(r"0x[0-9a-f]+ <(epoll_create1|__errno_location)@plt>", args)
            require(m, "unreviewed call in libuv startup")
            calls.append(m[1])
            continue
        require(op in {"b", "cbz", "cbnz", "tbnz", "tbz"} or op in {
            "b.eq", "b.ne", "b.lt", "b.le", "b.gt", "b.ge", "b.hi", "b.hs", "b.lo", "b.ls"},
            "unreviewed startup instruction: " + op)
        target = re.search(r"(?:^|,\s*)0x([0-9a-f]+) <[^>]+>$", args)
        require(target and start <= int(target[1], 16) <= last and not int(target[1], 16) % 4,
                "branch leaves the reviewed initializer")
    require(sorted(calls) == ["__errno_location", "epoll_create1"] and
            any(row[1] == "ret" for row in rows), "incomplete epoll/errno initializer")
    return calls


def call_site(rows, address):
    found = [pc for pc, op, args in rows if op in ("bl", "b") and
             re.fullmatch(rf"0x0*{address:x} <{INIT}>", args)]
    require(len(found) == 1, "missing or ambiguous loop-to-platform startup call")
    return found[0]


def startup(path):
    def check_tool():
        require(sha256(regular_bytes(OBJDUMP, 64 << 20)) == OBJDUMP_PIN, "objdump differs")
    check_tool()
    # Apple's objdump doesn't apply -j to --syms. Match .text in the records.
    syms = listing(path, ("--syms",), 64 << 20)
    extents, decoded = {}, {}
    for name, bound in ((INIT, 2048), (CALLER, 8192)):
        matches = re.findall(rf"^([0-9a-f]+)\s+[lg]\s+F\s+\.text\s+([0-9a-f]+)\s+{name}$",
                             syms, re.M)
        require(len(matches) == 1, "missing or ambiguous .text function: " + name)
        start, size = (int(value, 16) for value in matches[0])
        require(start > 0 and not start % 4 and 4 <= size <= bound and not size % 4,
                "invalid function size or alignment")
        extents[name] = (start, size)
        text = listing(path, ("-d", "--no-show-raw-insn", f"--start-address={start}",
                              f"--stop-address={start + size}"), 256 << 10)
        decoded[name] = instructions(text, name, (start, size))
    pc = call_site(decoded[CALLER], extents[INIT][0])
    calls = check_initializer(decoded[INIT])
    check_tool()
    return {"function_extents": extents, "call_site": pc, "platform_calls": calls,
            "platform_listing": decoded[INIT], "disassembler_sha256": OBJDUMP_PIN}


def providers(root, checkpoint):
    tree = ImageTree()
    for row in checkpoint["protected_tree"]["files"]:
        name = row["path"]
        path = root / name
        require(path == path.resolve(strict=True), "linked provider path")
        data = regular_bytes(path, row["size"])
        require(len(data) == row["size"] and "sha256:" + sha256(data) == row["digest"],
                "retained OS provider differs: " + name)
        tree.entries[name] = {"kind": "file", "mode": 0o555 if row["executable"] else 0o444, "raw": data}
    return tree


def inspect(node, expected_sha256, os_root):
    os_record = regular_bytes(OS_CHECKPOINT, 64 << 10)
    require(sha256(os_record) == OS_CHECKPOINT_SHA256, "worker OS checkpoint differs")
    checkpoint = json.loads(os_record)
    raw = regular_bytes(node, 128 << 20)
    require(re.fullmatch(r"[0-9a-f]{64}", expected_sha256) and sha256(raw) == expected_sha256
            and "sha256:" + expected_sha256 != checkpoint["node_digest"], "unmatched or predecessor Node")
    selected, edges = closed_elf_inventory(providers(os_root, checkpoint), raw)
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "candidate.elf"
        path.write_bytes(raw)
        traced = startup(path)
    abi._tools()
    try:
        files = {"@compiled-node": raw, **{p: row["raw"] for p, row in selected.items()}}
        reports = {}
        for body in files.values():
            key = sha256(body)
            if key not in reports:
                # GNU readelf prints large st_size values in hex. Canonicalize only
                # that numeric column; the frozen parser still checks all rows and indexes.
                header, table, rest = abi._readelf(body).partition("Symbol table for image contains ")
                rows, versions, suffix = rest.partition("Version symbols section ")
                require(table and versions, "missing dynamic symbol/version table")
                rows = re.sub(
                    r"^([ \t]*[0-9]+:[ \t]+[0-9a-f]{16}[ \t]+)0x([0-9a-f]{1,16})(?=[ \t]+OBJECT[ \t])",
                    lambda m: m[1] + str(int(m[2], 16)), rows, flags=re.M)
                reports[key] = header + table + rows + versions + suffix
        verified = []
        for requester, body in files.items():
            report = reports[sha256(body)]
            _, imports, _, refs, _ = abi._parse(report)
            for lib in sorted({name for name, _ in imports.values()}):
                pins = {edge["digest"][7:] for edge in edges if edge["requester"] == requester
                        and edge["kind"] == "needed" and edge["requested"] == lib}
                require(len(pins) == 1 and lib in refs, "unresolved symbol provider: " + lib)
                pin = pins.pop()
                verified.append({"requester": requester, **abi._edge(report, reports[pin], lib),
                                 "provider_sha256": pin})
    finally:
        abi._tools()
    return {"schema": "aragorn/managed-node-linked-inspection/v1", "node_sha256": expected_sha256,
            "bytes": len(raw), "startup": traced, "static_dependency_edges": edges,
            "versioned_import_edges": verified, "target_executed": False,
            "entrypoint_read_verified": False, "fresh_health_verified": False,
            "phase3_exit_eligible": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("node", type=Path)
    parser.add_argument("expected_sha256")
    parser.add_argument("pi_os_root", type=Path)
    args = parser.parse_args()
    print(json.dumps(inspect(args.node, args.expected_sha256, args.pi_os_root), sort_keys=True))

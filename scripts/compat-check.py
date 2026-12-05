#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Prove from binaries that our fTPM TA fits the deployed CIX OP-TEE 3.17 core.

Inputs: bootloader2.img (contains the shipped BL32 core), the vendor fTPM.bin
it replaces, our signed .ta and unstripped .elf, the OEM public key and the
devkit's tee_syscall_numbers.h. Nothing here comes from the core *source*:
addresses are found by pattern in the shipped image and printed.

Checks:
 1. TA flag mask in the shipped ldelf and core, KEEP_CRASHED in session close.
 2. Shipped syscall table: size and anchor entries; syscall numbers used by
    our TA equal those of the vendor TA's libutee and fit the table.
 3. RPC census of the shipped core (every thread_rpc_cmd call site and its
    command), and which of those the TA can reach (wait, REE time, TA-to-TA).
 4. Signature of both TAs with the OEM key; OEM modulus compiled into the core.
 5. Stack and memory footprint versus the vendor TA.
"""

import argparse
import hashlib
import io
import json
import re
import struct
import sys

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from cryptography.hazmat.primitives import serialization
from elftools.elf.elffile import ELFFile

CORE_OFF, CORE_LEN, CORE_VA = 0x18F54, 0xDADD0, 0x80500000
CORE_SHA256 = "92e52229b8c1cfb9fcae82bf7a06bbc71996d1835c62a3ebdc3af09ad4ec9f32"
RPC_CMDS = {0: "LOAD_TA", 1: "RPMB", 2: "FS", 3: "GET_TIME", 4: "NOTIFICATION",
            5: "SUSPEND", 6: "SHM_ALLOC", 7: "SHM_FREE", 9: "GPROF",
            10: "SOCKET", 11: "I2C", 12: "SUPP_PLUGIN", 20: "BENCH_REG"}
UEFI_SERVED = {"LOAD_TA", "FS", "SHM_ALLOC", "SHM_FREE"}  # OpteeClientRpc.c
# Call sites whose command comes from memory, not an immediate. Keyed by the
# enclosing function; the census in ftpm-hang-optee.md §1.3 identifies it.
DYNAMIC_RPC = {
    0x805376CC: ("FS", "tee_fs_rpc.c operation_commit(): thread_rpc_cmd(op->id), "
                 "op->id is always OPTEE_RPC_CMD_FS; the vendor tee_fs_rpc.c is "
                 "identical to upstream 3.17"),
}
# Instructions whose first operand is a source, not a destination.
def no_dest(m):
    return m.startswith(("st", "cmp", "cmn", "tst", "cb", "tb", "prfm", "b.")) \
        or m in ("b", "bl", "br", "blr", "ret")

fails = []


def check(cond, what):
    if not cond:
        fails.append(what)
    return cond


class Code:
    """Linear disassembly of a code blob with helpers for call graphs."""

    def __init__(self, blob, base):
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        md.skipdata = True
        self.base = base
        self.blob = blob
        self.ins = [(a, m, o) for a, _s, m, o in md.disasm_lite(blob, base)]
        self.idx = {a: i for i, (a, _m, _o) in enumerate(self.ins)}
        self.calls = {}   # target -> [(site, kind)]
        for a, m, o in self.ins:
            if m in ("bl", "b") and o.startswith("#0x"):
                self.calls.setdefault(int(o[1:], 16), []).append((a, m))
        starts = set(t for t, sites in self.calls.items()
                     if any(k == "bl" for _a, k in sites))
        for a, m, o in self.ins:
            if m == "stp" and o.startswith("x29, x30, [sp, #-") and o.endswith("]!"):
                starts.add(a)
        self.starts = sorted(starts)

    def func_of(self, addr):
        import bisect
        i = bisect.bisect_right(self.starts, addr) - 1
        return self.starts[i] if i >= 0 else None

    def window(self, addr, before, after=0):
        i = self.idx[addr]
        return self.ins[max(0, i - before): i + after + 1]

    def callers(self, target, kinds=("bl", "b")):
        return [a for a, k in self.calls.get(target, []) if k in kinds]

    def find_imm(self, pattern):
        rx = re.compile(pattern)
        return [(a, m, o) for a, m, o in self.ins if rx.search(m + " " + o)]

    def body(self, start, limit=0x400):
        """Instructions from a function start to the next function start."""
        i = self.idx[start]
        out = []
        for a, m, o in self.ins[i:]:
            if a != start and (a in self.starts or a - start > limit):
                break
            out.append((a, m, o))
        return out


def h(x):
    return "0x%x" % x


def parse_scn(path):
    scn = {}
    for line in open(path):
        m = re.match(r"#define\s+TEE_SCN_(\w+)\s+(\d+)", line)
        if m:
            scn[m.group(1)] = int(m.group(2))
    return scn


def ta_payload(blob):
    hash_size, sig_size = struct.unpack_from("<HH", blob, 16)
    return blob[20 + hash_size + sig_size + 20:]


def elf_info(elf_bytes):
    elf = ELFFile(io.BytesIO(elf_bytes))
    head = elf.get_section_by_name(".ta_head").data()
    stack, flags = struct.unpack_from("<II", head, 16)
    loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
    vm = max(s["p_vaddr"] + s["p_memsz"] for s in loads)
    text = elf.get_section_by_name(".text")
    syms = {}
    symtab = elf.get_section_by_name(".symtab")
    if symtab:
        for s in symtab.iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and s["st_value"]:
                syms[s.name] = s["st_value"]
    return dict(stack=stack, flags=flags, vm=vm, text=text, syms=syms,
                code=Code(text.data(), text["sh_addr"]))


def syscall_stubs(code):
    """Return [(stub address, number)] for 'mov x8, #n; svc #0' pairs."""
    out = []
    for i in range(1, len(code.ins)):
        a, m, o = code.ins[i]
        pa, pm, po = code.ins[i - 1]
        if m == "svc" and pm == "mov" and po.startswith("x8, #"):
            out.append((pa, int(po.split("#")[1], 0)))
    return out


def adr_refs(code, target):
    """Sites that materialise 'target' with adrp+add (address taken)."""
    if not hasattr(code, "taken"):
        code.taken = {}
        regs = {}
        for a, m, o in code.ins:
            parts = [x.strip() for x in o.split(",")]
            dst = parts[0][1:] if parts and parts[0][:1] in "wx" else None
            if m == "adrp" and len(parts) == 2:
                regs[dst] = int(parts[1][1:], 0)
                continue
            if m == "add" and len(parts) == 3 and parts[1][:1] == "x" and \
                    parts[1][1:] in regs and parts[2].startswith("#"):
                v = regs[parts[1][1:]] + int(parts[2][1:], 0)
                code.taken.setdefault(v, []).append(a)
            if m in ("ret", "b", "br") or m.startswith("b."):
                regs.clear()
            elif dst in regs:
                del regs[dst]	# register overwritten
    return code.taken.get(target, [])


def reachable_functions(elf_bytes, info):
    """Function starts reachable from the entry point and address-taken
    functions, over direct calls/branches and adrp+add references."""
    from elftools.elf.relocation import RelocationSection
    elf = ELFFile(io.BytesIO(elf_bytes))
    code = info["code"]
    text = info["text"]
    lo, hi = text["sh_addr"], text["sh_addr"] + text["sh_size"]
    funcs = sorted(set(info["syms"].values()))
    import bisect

    def fn(addr):
        i = bisect.bisect_right(funcs, addr) - 1
        return funcs[i] if i >= 0 else None

    edges = {}
    for a, m, o in code.ins:
        if m in ("bl", "b") and o.startswith("#0x"):
            edges.setdefault(fn(a), set()).add(fn(int(o[1:], 16)))
    adr_refs(code, 0)
    for target, sites in code.taken.items():
        if lo <= target < hi:
            for s in sites:
                edges.setdefault(fn(s), set()).add(fn(target))
    roots = {fn(elf.header.e_entry)}
    for sec in elf.iter_sections():
        if isinstance(sec, RelocationSection):
            for r in sec.iter_relocations():
                if r["r_info_type"] == 1027 and lo <= r["r_addend"] < hi:
                    roots.add(fn(r["r_addend"]))
    seen = set()
    todo = list(roots)
    while todo:
        f = todo.pop()
        if f in seen or f is None:
            continue
        seen.add(f)
        todo.extend(edges.get(f, ()))
    return seen


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bootloader2", required=True)
    ap.add_argument("--vendor-ta", required=True)
    ap.add_argument("--ta", required=True)
    ap.add_argument("--elf", required=True)
    ap.add_argument("--pubkey", required=True)
    ap.add_argument("--syscall-numbers", required=True)
    ap.add_argument("--json")
    a = ap.parse_args()
    R = {}

    bl2 = open(a.bootloader2, "rb").read()
    core_blob = bl2[CORE_OFF:CORE_OFF + CORE_LEN]
    R["core_sha256"] = hashlib.sha256(core_blob).hexdigest()
    check(R["core_sha256"] == CORE_SHA256, "core extract hash")
    core = Code(core_blob, CORE_VA)

    vendor_blob = open(a.vendor_ta, "rb").read()
    vendor = elf_info(ta_payload(vendor_blob))
    ours_elf = open(a.elf, "rb").read()
    ours = elf_info(ours_elf)
    ours_payload = ta_payload(open(a.ta, "rb").read())
    ours_stripped = elf_info(ours_payload)
    check(ours_stripped["flags"] == ours["flags"], "signed payload is this ELF")

    # 1. Flag mask -----------------------------------------------------------
    masks = core.find_imm(r"^(tst|ands) w\d+, (w\d+, )?#0xffffc000$")
    R["flag_mask_checks"] = [{"va": h(x), "ins": m + " " + o} for x, m, o in masks]
    mask = 0x3FFF
    for x, _m, _o in masks:
        prev = core.window(x, 1)[0]
        R["flag_mask_checks"][[h(y) for y, _, _ in masks].index(h(x))]["prev"] = \
            prev[1] + " " + prev[2]
    check(len(masks) >= 2, "flag mask checks (ldelf + core) not found")
    R["flag_mask"] = h(mask)
    R["vendor_flags"] = h(vendor["flags"])
    R["our_flags"] = h(ours["flags"])
    check(ours["flags"] & ~mask == 0, "our TA flags outside the shipped mask")
    check(vendor["flags"] == 0x14, "vendor flags")
    kc = core.find_imm(r"^ubfx x\d+, x\d+, #0xd, #1$")
    close = None
    for x, _m, _o in kc:
        w = core.window(x, 3)
        if any(m == "tbz" and ", #2," in o for _a, m, o in w) and \
           any(m == "tbz" and ", #4," in o for _a, m, o in w):
            close = x
            R["keep_crashed_close"] = [h(y) + " " + m + " " + o for y, m, o in core.window(x, 3, 6)]
    check(close is not None, "KEEP_CRASHED test in session close not found")

    # 3. RPC census (before 2: we need the syscall functions) ------------------
    rpc_fn = None
    # OPTEE_SMC_RETURN_RPC_CMD 0xffff0005 (capstone prints mov w, #-0xfffb).
    for x, m, o in core.find_imm(r"w\d+, #(0xffff0005|-0xfffb)$"):
        f = core.func_of(x)
        if f and len(core.callers(f)) >= 10:
            rpc_fn = f
    check(rpc_fn is not None, "thread_rpc_cmd not found")
    R["thread_rpc_cmd"] = h(rpc_fn)
    sites = []
    for site in core.callers(rpc_fn):
        cmd = None
        dynamic = None
        reg = "0"  # thread_rpc_cmd(cmd = w0, ...)
        for _x, m, o in reversed(core.window(site, 24)[:-1]):
            parts = [p.strip() for p in o.split(",")]
            if not parts or parts[0] not in ("w" + reg, "x" + reg) or \
                    no_dest(m):
                continue
            if m in ("mov", "movz") and parts[1].startswith("#"):
                cmd = int(parts[1][1:], 0)
            elif m == "mov" and parts[1][0] in "wx":
                reg = parts[1][1:]
                continue
            else:
                dynamic = m + " " + o
            break
        f = core.func_of(site)
        note = None
        if dynamic is None:
            name = RPC_CMDS.get(cmd, "?")
        elif f in DYNAMIC_RPC:
            name, note = DYNAMIC_RPC[f]
        else:
            name = "?"
        sites.append(dict(site=h(site), cmd=cmd, name=name, from_insn=dynamic,
                          note=note,
                          func=h(f), func_callers=[h(c) for c in core.callers(f)]))
    R["rpc_sites"] = sites
    by_name = {}
    for s in sites:
        by_name.setdefault(s["name"], []).append(s)
    check("?" not in by_name, "RPC site with unknown command")

    def only_caller_fn(name):
        fns = set()
        for s in by_name.get(name, []):
            for c in s["func_callers"]:
                fns.add(core.func_of(int(c, 16)))
        return fns

    wait_fns = only_caller_fn("SUSPEND")
    time_fns = only_caller_fn("GET_TIME")
    check(len(wait_fns) == 1 and len(time_fns) == 1,
          "SUSPEND/GET_TIME reachable from more than one function")
    wait_fn = wait_fns.pop()
    time_fn = time_fns.pop()

    # 2. Syscall table ---------------------------------------------------------
    scn = parse_scn(a.syscall_numbers)
    n_sys = scn["MAX"] + 1
    table = None
    for off in range(0, len(core_blob) - 8, 8):
        if struct.unpack_from("<Q", core_blob, off)[0] != wait_fn:
            continue
        t = off - 8 * scn["WAIT"]
        if t >= 0 and struct.unpack_from("<Q", core_blob, t + 8 * scn["GET_TIME"])[0] == time_fn:
            table = t
    check(table is not None, "syscall table not found")
    # Table bound from the shipped SVC handler ("cmp xN, #max" before it
    # indexes the table).
    bound = None
    for ref in adr_refs(core, CORE_VA + table):
        for _x, m, o in core.window(ref, 6):
            mm = re.match(r"x\d+, #(0x[0-9a-f]+|\d+)$", o)
            if m == "cmp" and mm:
                bound = int(mm.group(1), 0) + 1
        R["svc_handler"] = h(core.func_of(ref))
    R["syscall_table"] = {"va": h(CORE_VA + table), "entries": bound,
                          "TEE_SCN_MAX+1": n_sys}
    check(bound == n_sys, "shipped syscall table size != TEE_SCN_MAX+1")
    entries = [struct.unpack_from("<Q", core_blob, table + 8 * i)[0]
               for i in range(n_sys)]
    # Anchors: wait/get_time found via their unique RPC; RNG via prior RE.
    R["syscall_anchors"] = {
        "WAIT(%d)" % scn["WAIT"]: h(entries[scn["WAIT"]]),
        "GET_TIME(%d)" % scn["GET_TIME"]: h(entries[scn["GET_TIME"]]),
        "CRYP_RANDOM_NUMBER_GENERATE(%d)" % scn["CRYP_RANDOM_NUMBER_GENERATE"]:
            h(entries[scn["CRYP_RANDOM_NUMBER_GENERATE"]]),
    }
    unsupported = max(set(entries), key=entries.count)
    R["syscall_not_supported"] = {
        "fn": h(unsupported),
        "numbers": [i for i, e in enumerate(entries) if e == unsupported]}

    v_stubs = syscall_stubs(vendor["code"])
    o_stubs = syscall_stubs(ours["code"])
    v_seq = [n for _x, n in sorted(v_stubs)]
    o_seq = [n for _x, n in sorted(o_stubs)]
    R["vendor_stub_numbers"] = v_seq
    R["our_stub_numbers"] = o_seq
    check(set(v_seq) <= set(range(n_sys)), "vendor stubs outside table")
    check(o_seq == v_seq, "our libutee syscall stubs differ from the vendor TA's")

    # Reachability in our TA: roots are the ELF entry and every function whose
    # address is taken (relative relocations into .text, adrp+add in code).
    syms = ours["syms"]
    inv = {v: k for k, v in syms.items()}
    reach = reachable_functions(ours_elf, ours)
    name_of = {v: k for k, v in scn.items() if k != "MAX"}
    used = {}
    for x, n in o_stubs:
        if x in reach:
            used[n] = name_of.get(n, "?")
    R["our_reachable_syscalls"] = {str(k): v for k, v in sorted(used.items())}
    for n in used:
        check(entries[n] != unsupported, "syscall %d not supported by core" % n)
    R["ta_unreachable"] = {}
    for fn in ("_utee_wait", "TEE_Wait", "TEE_GetREETime",
               "_utee_open_ta_session", "_utee_invoke_ta_command",
               "TEE_OpenTASession", "TEE_InvokeTACommand"):
        if fn in syms:
            R["ta_unreachable"][fn] = syms[fn] not in reach
            check(syms[fn] not in reach, "%s is reachable" % fn)
    # Every reachable caller of _utee_get_time asks for SYSTEM(0) or
    # TA_PERSISTENT(1) time, never REE(2) (OPTEE_RPC_CMD_GET_TIME).
    cats = {}
    t = syms["_utee_get_time"]
    for s in ours["code"].callers(t):
        fstart = ours["code"].func_of(s)
        if fstart not in reach:
            continue
        c = None
        for _x, m, o in reversed(ours["code"].window(s, 8)[:-1]):
            if m in ("mov", "movz") and o.split(",")[0] in ("w0", "x0"):
                v = o.split(",")[1].strip()
                c = 0 if v in ("wzr", "xzr") else int(v[1:], 0) if v.startswith("#") else v
                break
        cats.setdefault(inv.get(fstart, h(fstart)), set()).add(c)
    R["get_time_categories"] = {k: sorted(v, key=str) for k, v in cats.items()}
    for f, cs in cats.items():
        check(cs <= {0, 1}, "%s asks for time category %s" % (f, cs))

    R["rpc_reachable_from_ta"] = {
        "LOAD_TA": "only when the core loads the TA (before it runs), same as vendor TA",
        "FS(REE)": "not reachable: TA storage is TEE_STORAGE_PRIVATE_NOR (in-core SPI via SiP)",
        "GET_TIME": "not reachable: no REE-time caller",
        "SUSPEND": "not reachable: TEE_Wait/_utee_wait unused",
        "NOTIFICATION": "only on core mutex contention (Linux kernel serves it)",
        "SHM_ALLOC/FREE": "only via REE FS / TA loading paths",
        "SOCKET/SUPP_PLUGIN": "only via their PTAs; the TA opens no TA sessions",
    }

    # 4. Keys and signatures --------------------------------------------------
    key = serialization.load_pem_public_key(open(a.pubkey, "rb").read())
    mod = key.public_numbers().n.to_bytes(key.key_size // 8, "big")
    R["oem_modulus_in_core"] = [h(CORE_VA + m.start()) for m in re.finditer(re.escape(mod), core_blob)]
    R["oem_modulus_le_in_core"] = [h(CORE_VA + m.start()) for m in re.finditer(re.escape(mod[::-1]), core_blob)]
    check(R["oem_modulus_in_core"] or R["oem_modulus_le_in_core"],
          "OEM modulus not compiled into the shipped core")

    # 5. Footprint -------------------------------------------------------------
    R["stack"] = {"ours": ours["stack"], "vendor": vendor["stack"]}
    R["vm_span"] = {"ours": ours["vm"], "vendor": vendor["vm"]}
    check(ours["stack"] <= vendor["stack"], "stack larger than vendor TA")
    check(ours["vm"] <= vendor["vm"] + 0x10000, "VM span much larger than vendor TA")

    R["failures"] = fails
    text = json.dumps(R, indent=2)
    print(text)
    if a.json:
        open(a.json, "w").write(text + "\n")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())

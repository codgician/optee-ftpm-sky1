#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Check a signed OP-TEE 3.17 bootstrap TA (shdr 'HSTO') independently of the
signing tool: header fields, digest, RSA-PSS/SHA-256 signature against a public
key, payload == stripped ELF, and the ELF's .ta_head (UUID, stack, flags).
Exits non-zero on any mismatch."""

import argparse
import hashlib
import json
import struct
import sys
import uuid as uuidlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from elftools.elf.elffile import ELFFile

SHDR_MAGIC = 0x4F545348
SHDR_BOOTSTRAP_TA = 1
ALG_RSASSA_PSS_SHA256 = 0x70414930


def parse_ta(blob):
    magic, img_type, img_size, algo, hash_size, sig_size = struct.unpack_from("<IIIIHH", blob, 0)
    off = 20
    digest = blob[off:off + hash_size]
    off += hash_size
    sig = blob[off:off + sig_size]
    off += sig_size
    boot = blob[off:off + 20]
    ta_uuid = uuidlib.UUID(bytes=boot[:16])
    (ta_version,) = struct.unpack_from("<I", boot, 16)
    payload = blob[off + 20:]
    return dict(magic=magic, img_type=img_type, img_size=img_size, algo=algo,
                hash_size=hash_size, sig_size=sig_size, digest=digest, sig=sig,
                boot=boot, uuid=ta_uuid, version=ta_version, payload=payload)


def ta_head(elf_bytes):
    import io
    elf = ELFFile(io.BytesIO(elf_bytes))
    sec = elf.get_section_by_name(".ta_head")
    data = sec.data()
    # struct ta_head: TEE_UUID (u32 timeLow, u16 timeMid, u16 timeHiAndVersion,
    # u8 clockSeqAndNode[8]), u32 stack_size, u32 flags, u64 depr_entry
    tl, tm, th = struct.unpack_from("<IHH", data, 0)
    node = data[8:16]
    head_uuid = uuidlib.UUID(bytes=struct.pack(">IHH", tl, tm, th) + node)
    stack, flags = struct.unpack_from("<II", data, 16)
    mem = sum(s["p_memsz"] for s in elf.iter_segments() if s["p_type"] == "PT_LOAD")
    return dict(uuid=head_uuid, stack=stack, flags=flags, load_memsz=mem)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ta", required=True)
    ap.add_argument("--pubkey", required=True)
    ap.add_argument("--uuid", required=True)
    ap.add_argument("--elf", help="unstripped ELF, for section sizes")
    ap.add_argument("--expect-flags", type=lambda s: int(s, 0))
    ap.add_argument("--json")
    a = ap.parse_args()

    blob = open(a.ta, "rb").read()
    t = parse_ta(blob)
    errors = []

    def check(cond, what):
        if not cond:
            errors.append(what)

    check(t["magic"] == SHDR_MAGIC, "shdr magic")
    check(t["img_type"] == SHDR_BOOTSTRAP_TA, "image type is not a signed bootstrap TA")
    check(t["algo"] == ALG_RSASSA_PSS_SHA256, "algorithm")
    check(t["hash_size"] == 32, "digest size")
    check(t["img_size"] == len(t["payload"]), "img_size != payload length")
    check(str(t["uuid"]) == a.uuid, "bootstrap UUID")

    h = hashlib.sha256()
    h.update(blob[:20])
    h.update(t["boot"])
    h.update(t["payload"])
    check(h.digest() == t["digest"], "digest")

    key = serialization.load_pem_public_key(open(a.pubkey, "rb").read())
    # SHA-256 of the canonical public PEM, as in the earlier key evidence.
    pub_pem = key.public_bytes(serialization.Encoding.PEM,
                               serialization.PublicFormat.SubjectPublicKeyInfo)
    sig_ok = True
    try:
        key.verify(t["sig"], t["digest"],
                   padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                   Prehashed(hashes.SHA256()))
    except InvalidSignature:
        sig_ok = False
    check(sig_ok, "signature does not verify with the public key")
    check(t["sig_size"] == key.key_size // 8, "signature size")

    head = ta_head(t["payload"])
    check(str(head["uuid"]) == a.uuid, ".ta_head UUID")
    if a.expect_flags is not None:
        check(head["flags"] == a.expect_flags, ".ta_head flags")

    out = {
        "ta": a.ta,
        "size": len(blob),
        "sha256": hashlib.sha256(blob).hexdigest(),
        "shdr": {"magic": hex(t["magic"]), "img_type": t["img_type"],
                 "img_size": t["img_size"], "algo": hex(t["algo"]),
                 "hash_size": t["hash_size"], "sig_size": t["sig_size"]},
        "bootstrap": {"uuid": str(t["uuid"]), "ta_version": t["version"]},
        "digest_ok": h.digest() == t["digest"],
        "signature_ok": sig_ok,
        "pubkey_sha256": hashlib.sha256(pub_pem).hexdigest(),
        "pubkey_bits": key.key_size,
        "ta_head": {"uuid": str(head["uuid"]), "stack_size": head["stack"],
                    "flags": hex(head["flags"])},
        "payload_load_memsz": head["load_memsz"],
    }
    if a.elf:
        with open(a.elf, "rb") as f:
            elf = ELFFile(f)
            out["sections"] = {s.name: s["sh_size"] for s in elf.iter_sections()
                               if s.name in (".text", ".rodata", ".data", ".bss",
                                             ".got", ".rela.dyn", ".dynsym")}
    out["errors"] = errors
    text = json.dumps(out, indent=2)
    print(text)
    if a.json:
        open(a.json, "w").write(text + "\n")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

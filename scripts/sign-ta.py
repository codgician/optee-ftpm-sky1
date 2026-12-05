#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Sign a stripped TA ELF as an OP-TEE 3.17 signed bootstrap TA (shdr type 1,
RSASSA-PSS/SHA-256, salt length 32), byte-compatible with the devkit's
scripts/sign_encrypt.py but deterministic: the PSS salt is derived from the
image digest instead of being random, so a rebuild reproduces the .ta.

Usable as the devkit's SIGN_ENC: same --key/--uuid/--ta-version/--in/--out.
"""

import argparse
import hashlib
import struct
import sys
import uuid as uuidlib

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

SHDR_MAGIC = 0x4F545348
SHDR_BOOTSTRAP_TA = 1
TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA256 = 0x70414930
HLEN = 32


def mgf1(seed, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(seed + struct.pack(">I", counter)).digest()
        counter += 1
    return out[:length]


def pss_sign(key, digest, salt):
    """RFC 8017 RSASSA-PSS-SIGN with an explicit salt."""
    nums = key.private_numbers()
    n, d = nums.public_numbers.n, nums.d
    mod_bits = n.bit_length()
    em_bits = mod_bits - 1
    em_len = (em_bits + 7) // 8
    h = hashlib.sha256(b"\0" * 8 + digest + salt).digest()
    db = b"\0" * (em_len - len(salt) - HLEN - 2) + b"\x01" + salt
    masked = bytearray(a ^ b for a, b in zip(db, mgf1(h, em_len - HLEN - 1)))
    masked[0] &= 0xFF >> (8 * em_len - em_bits)
    em = bytes(masked) + h + b"\xbc"
    k = (mod_bits + 7) // 8
    return pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--key", required=True, help="RSA private key (PEM)")
    ap.add_argument("--uuid", required=True)
    ap.add_argument("--ta-version", type=int, default=0)
    ap.add_argument("--in", dest="inf", required=True, help="stripped ELF")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    key = serialization.load_pem_private_key(open(a.key, "rb").read(), None)
    img = open(a.inf, "rb").read()
    sig_len = (key.key_size + 7) // 8

    shdr = struct.pack("<IIIIHH", SHDR_MAGIC, SHDR_BOOTSTRAP_TA, len(img),
                       TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA256, HLEN, sig_len)
    boot = uuidlib.UUID(a.uuid).bytes + struct.pack("<I", a.ta_version)
    digest = hashlib.sha256(shdr + boot + img).digest()
    salt = hashlib.sha256(b"optee-ftpm-sky1 PSS salt" + digest).digest()
    sig = pss_sign(key, digest, salt)

    # Must verify as standard PSS (salt length 32), as the core checks it.
    key.public_key().verify(sig, digest,
                            padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                                        salt_length=HLEN),
                            Prehashed(hashes.SHA256()))
    with open(a.out, "wb") as f:
        f.write(shdr + digest + sig + boot + img)
    return 0


if __name__ == "__main__":
    sys.exit(main())

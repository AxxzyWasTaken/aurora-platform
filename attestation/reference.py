# SPDX-License-Identifier: GPL-2.0-only
"""Offline CoRIM preparation and verification for a single pinned lab release."""
import argparse
import hashlib
import json
import re
import time
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

PROFILE = "https://aurorasilicon.org/attestation/lab/p1b/1"
COMBINED_PROFILE = "https://aurorasilicon.org/attestation/lab/combined-ima/1"
UKI_PROFILE = "https://aurorasilicon.org/attestation/lab/combined-ima/2"
COMBINED_PROFILES = (COMBINED_PROFILE, UKI_PROFILE)
FIELDS = {"stage2", "uboot", "uki-authenticode", "db-der"}
TAG = cbor2.CBORTag


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).digest()


def encode(value):
    return cbor2.dumps(value, canonical=True)


def public(pem):
    key = serialization.load_pem_public_key(pem)
    require(isinstance(key, ec.EllipticCurvePublicKey)
            and isinstance(key.curve, ec.SECP256R1), "expected P-256")
    return key


def digest(value):
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value),
            "expected lowercase SHA-256")
    return bytes.fromhex(value)


def profile(values):
    if set(values) == FIELDS:
        return PROFILE
    if set(values) == FIELDS | {"ima-inventory", "event-log"}:
        return COMBINED_PROFILE
    if set(values) == FIELDS | {"ima-inventory", "event-log", "uki-pcr11"}:
        return UKI_PROFILE
    require(set(values) == FIELDS | {"ima-inventory"}, "incomplete component list")
    return PROFILE.replace("/p1b/", "/p1b-ima/")


def parts(manifest, signer):
    require(set(manifest) == {"release", "expires", "values"}, "manifest keys")
    name, end, values = (manifest[k] for k in ("release", "expires", "values"))
    require(re.fullmatch(r"[a-zA-Z0-9._-]{1,120}", name), "release")
    require(type(end) is int and time.time() < end < 2**40, "expiry")
    uri = profile(values)
    key = public(signer)
    kid = sha(key.public_bytes(serialization.Encoding.DER,
                               serialization.PublicFormat.SubjectPublicKeyInfo))
    # draft-ietf-rats-corim-12, inline COSE_Sign1, SHA-256 digest ID 1.
    meta = {0: {0: "Aurora lab"}}
    protected = encode({1: -7, 3: "application/rim+cbor", 4: kid, 8: encode(meta)})
    claims = [{0: k, 1: {2: [[1, digest(values[k])]]}} for k in sorted(values)]
    model = "TPM_GUEST combined log" if uri in COMBINED_PROFILES else "TPM_GUEST P1b"
    env = {0: {1: "Aurora Silicon", 2: model}}
    comid = {1: {0: name}, 4: {0: [[env, claims]]}}
    payload = encode(TAG(501, {0: name, 1: [TAG(506, encode(comid))],
                               3: TAG(32, uri), 4: {1: TAG(1, end)}}))
    return protected, payload


def signing_input(manifest, signer):
    protected, body = parts(manifest, signer)
    return encode(["Signature1", protected, b"", body])


def assemble(manifest, signer, signature):
    require(len(signature) == 64, "expected raw ES256 r || s")
    r, s = (int.from_bytes(signature[i:i+32], "big") for i in (0, 32))
    public(signer).verify(utils.encode_dss_signature(r, s),
                          signing_input(manifest, signer), ec.ECDSA(hashes.SHA256()))
    protected, body = parts(manifest, signer)
    return encode(TAG(18, [protected, {}, body, signature]))


def check(manifest, signer, signed):
    # Compare the entire canonical object to the trusted release descriptor.
    # No general CBOR or certificate parsing of network input.
    require(len(signed) >= 64 and assemble(manifest, signer, signed[-64:]) == signed,
            "wrong CoRIM")
    return {k: digest(v) for k, v in manifest["values"].items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("public_key", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--signature", type=Path, help="64-byte HSM output")
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_bytes())
    signer = args.public_key.read_bytes()
    if args.signature:
        result = assemble(manifest, signer, args.signature.read_bytes())
    else:
        result = signing_input(manifest, signer)
    with args.output.open("xb") as out:
        out.write(result)


if __name__ == "__main__":
    main()

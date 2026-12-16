# SPDX-License-Identifier: GPL-2.0-only
"""Tests for the native-EL2 SEP CSR SHA-384 CoRIM profile in reference.py."""
import copy
import hashlib
import json
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

sys.path.insert(0, str(Path(__file__).resolve().parent))
import keylime_aurora_policy as kap
import reference as ref
import verifier


def _sha384_hex(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _sign_es256(key, data: bytes) -> bytes:
    der = key.sign(data, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _sample_sep_csr_manifest(enforcing: bool = True) -> dict:
    policy_str = (
        b"stage=stage2;policy=enforce;state=enforcing;flavour=secure"
        if enforcing
        else b"stage=stage2;policy=audit;state=measured;flavour=standard"
    )
    verdict_verified = 0 if enforcing else 6
    return {
        "release": "aurora-2026.12.16-sep-csr",
        "expires": int(time.time()) + 3600,
        "values": {
            "stage1-info": _sha384_hex(b"tbpm-48-bytes-stage1"),
            "secboot-policy": _sha384_hex(policy_str),
            "dtb": _sha384_hex(b"apple-silicon-dtb"),
            "kernel": _sha384_hex(b"vmlinuz-7.3.0-aurora"),
            "cmdline": _sha384_hex(b"lockdown=integrity module.sig_enforce=1"),
        },
        "verdicts": {
            "stage1-info": verdict_verified,
            "secboot-policy": verdict_verified,
            "dtb": verdict_verified,
            "kernel": verdict_verified,
            "cmdline": 6,
        },
    }


class SepCsrCorimTests(unittest.TestCase):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.pub_pem = self.key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def _sign_manifest(self, manifest: dict) -> bytes:
        sig = _sign_es256(self.key, ref.signing_input(manifest, self.pub_pem))
        return ref.assemble(manifest, self.pub_pem, sig)

    def test_enforcing_and_measured_boot_roundtrip(self):
        for enforcing in (True, False):
            manifest = _sample_sep_csr_manifest(enforcing=enforcing)
            corim = self._sign_manifest(manifest)

            components, verdicts = ref.check_sep_csr(manifest, self.pub_pem, corim)
            self.assertEqual(ref.profile(components), ref.SEP_CSR_PROFILE)
            self.assertEqual(set(components), ref.SEP_CSR_FIELDS)
            for k, v in components.items():
                self.assertEqual(len(v), 48)
                self.assertEqual(v.hex(), manifest["values"][k])
            self.assertEqual(verdicts, manifest["verdicts"])

            # Verify decoded CBOR CoRIM/CoMID wire structure (IANA sha-384 alg ID 7 + UUID tag 37).
            cose = cbor2.loads(corim)
            self.assertEqual(cose.tag, 18)
            corim_map = cbor2.loads(cose.value[2])
            self.assertEqual(corim_map.tag, 501)
            self.assertEqual(corim_map.value[3], cbor2.CBORTag(32, ref.SEP_CSR_PROFILE))
            comid = cbor2.loads(corim_map.value[1][0].value)
            env, claims = comid[4][0][0]
            self.assertEqual(env[0][2], "Apple SEP CSR AURMBL01")
            self.assertEqual(env[1], uuid.UUID(ref.SEP_CSR_SLOT_UUID))
            self.assertEqual(len(claims), 5)
            for claim in claims:
                name = claim[0]
                alg_id, raw_digest = claim[1][2][0]
                self.assertEqual(alg_id, ref.SHA384_ALG_ID)
                self.assertEqual(raw_digest, bytes.fromhex(manifest["values"][name]))
                verdict_tag = claim[1][4]
                self.assertEqual(
                    verdict_tag,
                    cbor2.CBORTag(560, manifest["verdicts"][name].to_bytes(4, "little")),
                )

    def test_negative_tampered_digest_and_verdict_rejected(self):
        manifest = _sample_sep_csr_manifest(enforcing=True)
        corim = self._sign_manifest(manifest)

        # Tampered component SHA-384
        bad_dig = copy.deepcopy(manifest)
        bad_dig["values"]["kernel"] = _sha384_hex(b"tampered-kernel")
        with self.assertRaises(InvalidSignature):
            ref.check_sep_csr(bad_dig, self.pub_pem, corim)

        # Downgraded verdict (SECBOOT_VERIFIED=0 -> SECBOOT_MEASURED=6)
        bad_verdict = copy.deepcopy(manifest)
        bad_verdict["verdicts"]["kernel"] = 6
        with self.assertRaises(InvalidSignature):
            ref.check_sep_csr(bad_verdict, self.pub_pem, corim)

        # Corrupted signature byte
        corrupt = bytearray(corim)
        corrupt[-1] ^= 0x01
        with self.assertRaises(InvalidSignature):
            ref.check_sep_csr(manifest, self.pub_pem, bytes(corrupt))

    def test_negative_malformed_inputs(self):
        manifest = _sample_sep_csr_manifest(enforcing=True)

        # 32-byte SHA-256 rejected on SEP CSR profile
        sha256_bad = copy.deepcopy(manifest)
        sha256_bad["values"]["kernel"] = hashlib.sha256(b"x").hexdigest()
        with self.assertRaises(ValueError):
            ref.signing_input(sha256_bad, self.pub_pem)

        # Missing verdicts key rejected
        no_verdicts = copy.deepcopy(manifest)
        del no_verdicts["verdicts"]
        with self.assertRaises(ValueError):
            ref.signing_input(no_verdicts, self.pub_pem)

        # Bool verdict rejected (bool is a subclass of int in Python)
        bool_verdict = copy.deepcopy(manifest)
        bool_verdict["verdicts"]["kernel"] = True
        with self.assertRaises(ValueError):
            ref.signing_input(bool_verdict, self.pub_pem)

        # Out-of-range verdict rejected
        range_verdict = copy.deepcopy(manifest)
        range_verdict["verdicts"]["kernel"] = 8
        with self.assertRaises(ValueError):
            ref.signing_input(range_verdict, self.pub_pem)

        # Missing component rejected
        missing_comp = copy.deepcopy(manifest)
        del missing_comp["values"]["cmdline"]
        with self.assertRaises(ValueError):
            ref.signing_input(missing_comp, self.pub_pem)

        # Expired manifest rejected
        expired = copy.deepcopy(manifest)
        expired["expires"] = int(time.time()) - 10
        with self.assertRaises(ValueError):
            ref.signing_input(expired, self.pub_pem)

    def test_cross_profile_isolation_fail_closed(self):
        # TPM_GUEST CoRIM rejected by check_sep_csr
        tpm_manifest = {
            "release": "aurora-tpm-guest",
            "expires": int(time.time()) + 3600,
            "values": {k: hashlib.sha256(k.encode()).hexdigest() for k in ref.FIELDS},
        }
        tpm_corim = self._sign_manifest(tpm_manifest)
        with self.assertRaises(ValueError):
            ref.check_sep_csr(tpm_manifest, self.pub_pem, tpm_corim)

        # SEP CSR CoRIM rejected by TPM_GUEST ReleaseReference and Keylime refstate_from_release
        sep_manifest = _sample_sep_csr_manifest(enforcing=True)
        sep_corim = self._sign_manifest(sep_manifest)
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "manifest.json").write_text(json.dumps(sep_manifest))
            (d / "publisher.pem").write_bytes(self.pub_pem)
            (d / "release.cbor").write_bytes(sep_corim)
            with self.assertRaises(ValueError):
                verifier.ReleaseReference(d)
            with self.assertRaises(ValueError):
                kap.refstate_from_release(d)


if __name__ == "__main__":
    unittest.main()

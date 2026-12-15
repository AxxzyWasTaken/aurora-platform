# SPDX-License-Identifier: GPL-2.0-only
"""Loopback exercises using only synthetic certificates and disposable signers."""
import base64
import datetime
import hashlib
import json
import unittest
from unittest.mock import patch

from sep_stage1 import manifest, test_verifier as factory
from stage1_service import Stage1Service
from test_verifier import ServiceFixture


def b64(data):
    return base64.b64encode(data).decode("ascii")


@unittest.skipUnless(manifest.openssl_supports_ml_dsa_87(), "OpenSSL ML-DSA-87 required")
class JoinedTest(ServiceFixture):
    combined = use_ima = pcr11 = True

    def setUp(self):
        device = self.device = factory.TestGate5DiscriminationMatrix2x2()
        issue = factory._make_x509_cert
        self.now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)

        def current_certificate(**kw):
            # The upstream standalone test intentionally expires the OIC leaf.
            # Issue a current synthetic chain and leave all verifier checks untouched.
            kw.update(not_before=self.now - datetime.timedelta(hours=1),
                      not_after=self.now + datetime.timedelta(hours=1))
            return issue(**kw)

        with patch.object(factory, "_make_x509_cert", current_certificate):
            device.setUp()
        self.boot = device.official_bundle
        self.coih = self.boot["coih"]
        super().setUp()

    def service(self, root):
        stage = self.stage = root / "stage1"
        stage.mkdir()
        device = self.device
        for path, data in {"stage1.macho": device.official_stage1,
                           "issuer.der": device.factory_sub_der, "leaf.der": device.dcrt_leaf,
                           "fuos.im4m": self.boot["fuos"], "localpolicy.im4m": self.boot["lpol"],
                           "prefix.bin": self.boot["prefix"], "payp.bin": self.boot["payp"]}.items():
            (stage / path).write_bytes(data)
        (stage / "device.json").write_text(json.dumps(dict(
            expected_ecid=device.ecid, expected_chip=device.chip, expected_bord=device.bord,
            osks_oracle_confirmed_safe=True)))
        (stage / "roots.json").write_text(json.dumps(
            {"roots": {"baa_user_root_ca": {"spki_der_b64": b64(device.baa_root_spki)}}}))
        payload = dict(schema_version=manifest.MANIFEST_SCHEMA_VERSION, channel="edge",
                       release_id=self.manifest["release"],
                       stage1_sha384=hashlib.sha384(device.official_stage1).hexdigest(),
                       approved_coih_sha384=self.coih.hex(),
                       approved_im4p_sha384=hashlib.sha384(
                           self.boot["prefix"] + device.official_stage1 + self.boot["payp"]).hexdigest(),
                       issued_at=(self.now - datetime.timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                       expires_at=(self.now + datetime.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ"))
        keys, signatures = [], []
        message = manifest.canonical_manifest_bytes(payload)
        for alg in ("ed25519", "ml-dsa-87"):
            private, public = factory._gen_pkey(alg.upper(), pub_der=True)
            signature = factory._sign_rawin(private, message)
            keys.append(dict(alg=alg, key_id=alg, pubkey_sha384=manifest.pubkey_sha384(public)))
            signatures.append(dict(alg=alg, key_id=alg, public_key_b64=b64(public),
                                   sig_b64=b64(signature)))
        (stage / "keys.json").write_text(json.dumps(dict(keys=keys)))
        (stage / "manifest.json").write_text(json.dumps(dict(payload, signatures=signatures)))
        return Stage1Service(root, channel="edge")

    def evidence(self, change=None, stale=False):
        body = json.loads(self.bundle(change))
        nonce = self.device.nonce if stale else bytes.fromhex(body["nonce"])
        # Reuse the signed installation files across fresh responses for one boot.
        with patch.object(factory, "_build_im4m", side_effect=[self.boot["fuos"], self.boot["lpol"]]):
            response = self.device._make_oska_dak_bundle(self.device.official_stage1, nonce)
        body["attestation_der"] = b64(response["att"])
        return json.dumps(body).encode()

    def test_component_results_are_never_admission(self):
        body = self.evidence()
        self.assertEqual(self.post("/quote", body), dict(
            verdict="REJECT", stage1="verified", quote="verified",
            reason="quote-key-binding-unproven"))
        self.assertEqual(self.post("/quote", body), {"verdict": "REJECT"})
        self.assertEqual(self.post("/quote", self.evidence(stale=True)), {"verdict": "REJECT"})
        self.assertFalse(self.app.pending)

    def test_measurement_changes(self):
        for change in (self.coih, b"stage2", b"uboot", b"uki", b"cmdline", b"module"):
            with self.subTest(change=change):
                self.assertEqual(self.post("/quote", self.evidence(change)), {"verdict": "REJECT"})

    def test_signed_release_and_enrolment(self):
        with self.assertRaises(ValueError):
            Stage1Service(self.root, channel="stable")
        path = self.stage / "manifest.json"
        doc = json.loads(path.read_bytes())
        for entry in doc["signatures"]:
            path.write_text(json.dumps(dict(doc, signatures=[entry])))
            with self.assertRaises(ValueError):
                Stage1Service(self.root, channel="edge")
        path.write_text(json.dumps(doc))
        for path in (self.stage / "stage1.macho", self.stage / "fuos.im4m", self.stage / "payp.bin"):
            original = path.read_bytes()
            path.write_bytes(original + b"!")
            with self.assertRaises(ValueError):
                Stage1Service(self.root, channel="edge")
            path.write_bytes(original)

    def test_no_fallback_and_no_client_authority(self):
        for extra in ({}, {"attestation_der": b64(b"not a certificate response")},
                      {"attestation_der": b64(self.boot["att"]), "allow_expired_leaf": True},
                      {"attestation_der": b64(self.boot["att"]), "trust_anchors": {}}):
            request = json.loads(self.bundle())
            self.assertEqual(self.post("/quote", json.dumps(request | extra)), {"verdict": "REJECT"})

    def test_device_and_nonce_are_server_owned(self):
        request = self.evidence()
        self.app.inputs["expected_ecid"] += 1
        self.assertEqual(self.post("/quote", request), {"verdict": "REJECT"})
        self.app.inputs["expected_ecid"] -= 1
        self.assertEqual(self.post("/quote", request), {"verdict": "REJECT"})
        self.assertFalse(self.app.pending)

    def test_operator_assurance_required(self):
        path = self.stage / "device.json"
        enrolled = json.loads(path.read_bytes())
        for value in (False, 1, "yes"):
            path.write_text(json.dumps(dict(enrolled, osks_oracle_confirmed_safe=value)))
            with self.assertRaises(ValueError):
                Stage1Service(self.root, channel="edge")

    def test_issuer_and_key_pins(self):
        path = self.stage / "keys.json"
        original = json.loads(path.read_bytes())
        for i in range(2):
            keys = json.loads(json.dumps(original))
            keys["keys"][i]["pubkey_sha384"] = "00" * 48
            path.write_text(json.dumps(keys))
            with self.assertRaises(ValueError):
                Stage1Service(self.root, channel="edge")
        self.app.inputs["trust_anchors"] = {}
        self.assertEqual(self.post("/quote", self.evidence()), {"verdict": "REJECT"})

    def test_expiry_between_challenge_and_quote(self):
        request = self.evidence()
        self.app.expires = 0
        self.assertEqual(self.post("/quote", request), {"verdict": "REJECT"})
        self.assertEqual(self.post("/challenge"), {"verdict": "REJECT"})

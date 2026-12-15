# SPDX-License-Identifier: GPL-2.0-only
"""Compare two independently verified components. No hardware admission verdict."""
import argparse
import base64
import hashlib
import json
import time
from pathlib import Path
from wsgiref.simple_server import make_server

import reference as ref
from reference import require, sha
from sep_stage1 import manifest, verifier as stage1
from verifier import Verifier

GATES = {"authenticity", "freshness", "provenance", "non_forgeability", "discrimination"}


class Stage1Service(Verifier):
    """One operator-enrolled device and release. The client supplies only live evidence."""

    def __init__(self, directory, *, channel):
        super().__init__(directory)
        require(self.profile == ref.UKI_PROFILE, "combined UKI profile required")
        require(channel in ("stable", "beta", "nightly", "edge"), "channel")
        root = directory / "stage1"
        checked = manifest.verify_hybrid_manifest(
            (root / "manifest.json").read_bytes(), trusted_keys=root / "keys.json",
            require_channel=channel)
        require(checked.valid and checked.verified_classical and checked.verified_pq,
                "hybrid Stage 1 release")
        release = checked.manifest
        require(release.release_id == self.release, "release mismatch")
        self.start = release.issued_at.timestamp()
        self.expires = min(self.expires, release.expires_at.timestamp())
        image = (root / "stage1.macho").read_bytes()
        require(hashlib.sha384(image).hexdigest() == release.stage1_sha384, "Stage 1 image")

        # These are private, per-enrolment inputs. Never load pins or a device identity
        # from the quote request. Neither certificate expiry exception is enabled.
        enrolled = json.loads((root / "device.json").read_bytes())
        require(enrolled["osks_oracle_confirmed_safe"] is True, "unconfirmed device assurance")
        identity = {k: enrolled[k] for k in ("expected_ecid", "expected_chip", "expected_bord")}
        require(all(type(n) is int and n >= 0 for n in identity.values())
                and identity["expected_ecid"] > 0, "device identity")
        fuos = (root / "fuos.im4m").read_bytes()
        self.coih = hashlib.sha384(fuos).digest()
        require(sha(self.coih) == ref.digest(self.policy["stage1-coih-sha256"]), "PCR 0 policy")
        if release.approved_coih_sha384 is not None:
            require(self.coih.hex() == release.approved_coih_sha384, "approved coih")
        prefix = (root / "prefix.bin").read_bytes()
        payp = (root / "payp.bin").read_bytes()
        if release.approved_im4p_sha384 is not None:
            require(hashlib.sha384(prefix + image + payp).hexdigest()
                    == release.approved_im4p_sha384, "approved IM4P")
        self.inputs = dict(
            device_cert_kind="dcrt",
            device_cert_chain_ders=[(root / name).read_bytes() for name in ("leaf.der", "issuer.der")],
            trust_anchors=stage1.load_trust_anchors(root / "roots.json"),
            local_policy_im4m=(root / "localpolicy.im4m").read_bytes(),
            approved_stage1_macho=image, fuos_im4m=fuos, im4p_prefix=prefix, im4p_payp=payp,
            expected_coih=self.coih, allow_expired_leaf=False, allow_expired_oic_leaf=False,
            osks_oracle_confirmed_safe=True, **identity)

    def challenge(self):
        require(self.start <= time.time() < self.expires, "release window")
        return super().challenge()

    def appraise(self, obj):
        fields = ("msg", "sig", "log", "ima")
        require(isinstance(obj, dict) and set(obj) == {"nonce", "attestation_der", *fields},
                "evidence fields")
        nonce = ref.digest(obj["nonce"])
        # Consume the challenge before doing the second verification. Replay checks
        # the first PCR 0 extension against the operator's coih pin.
        self.verify(nonce, *(base64.b64decode(obj[k], validate=True) for k in fields))
        evidence = base64.b64decode(obj["attestation_der"], validate=True)
        require(evidence and len(evidence) <= 65536, "device response size")
        try:
            result = stage1.verify_stage1_attestation(
                attestation_der=evidence, expected_nonce=nonce, **self.inputs)
        except Exception:
            # The provider's diagnostic messages can include private device data.
            raise ValueError("Stage 1 verification failed") from None
        require(result.accepted and result.verdict == stage1.Verdict.ACCEPT and not result.errors
                and set(result.gates) == GATES and all(v is True for v in result.gates.values()),
                "Stage 1 gates")
        policy = result.details.get("local_policy", {})
        require(policy.get("coih") == self.coih.hex() and
                policy.get("coih_sha256") == self.policy["stage1-coih-sha256"], "Stage 1 event")
        require(self.start <= time.time() < self.expires, "release window")
        # A common nonce does not prove who owns the quote key. No hardware
        # authorization until the monitor supplies authenticated key binding.
        return {"verdict": "REJECT", "stage1": "verified", "quote": "verified",
                "reason": "quote-key-binding-unproven"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pins", type=Path)
    parser.add_argument("--channel", required=True)
    args = parser.parse_args()
    with make_server("127.0.0.1", 8099, Stage1Service(args.pins, channel=args.channel)) as server:
        server.serve_forever()

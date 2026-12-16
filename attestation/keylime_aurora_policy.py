# SPDX-License-Identifier: GPL-2.0-only
"""Keylime measured-boot policy plugin for Aurora Silicon (EL2/GL2 + U-Boot + UKI).

Works both when registered with upstream Keylime (keylime.mba.elchecking.policies)
and standalone for offline evaluation or refstate generation from a signed Aurora
CoRIM release directory.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

import reference as ref

try:
    from keylime.mba.elchecking import policies as _kl_policies
    from keylime.mba.elchecking import tests as _kl_tests
except ImportError:  # pragma: no cover - exercised in Keylime container tests
    _kl_policies = None
    _kl_tests = None

RELEVANT_PCRS = frozenset((0, 1, 2, 3, 4, 5, 6, 7, 9, 11))
SHA256_RE = re.compile(r"^(?:0x)?[0-9a-f]{64}$")
ZERO_SEPARATOR_SHA256 = hashlib.sha256(bytes(4)).hexdigest()
ZERO_PCR_SHA256 = "00" * 32

REQUIRED_REFSTATE_KEYS = (
    "stage1_coih",
    "stage2_aura",
    "uboot",
    "device_tree",
    "uki_authenticode",
)
OPTIONAL_REFSTATE_KEYS = (
    "db_der",
    "db_authority",
    "pcr11",
)
ALLOWED_REFSTATE_KEYS = frozenset(REQUIRED_REFSTATE_KEYS + OPTIONAL_REFSTATE_KEYS)


def _norm_sha256(value: Any, field: str) -> str:
    if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
        raise ValueError(f"{field}: expected lowercase 64-hex SHA-256 digest")
    return value[2:] if value.startswith("0x") else value


def validate_refstate(refstate: Any) -> dict[str, str]:
    """Validate and normalize an Aurora Keylime measured-boot refstate dict."""
    if not isinstance(refstate, dict):
        raise ValueError("refstate must be a dict")
    unknown = set(refstate) - ALLOWED_REFSTATE_KEYS
    if unknown:
        raise ValueError(f"unknown refstate fields: {sorted(unknown)}")
    out: dict[str, str] = {}
    for key in REQUIRED_REFSTATE_KEYS:
        if key not in refstate:
            raise ValueError(f"missing refstate field: {key}")
        out[key] = _norm_sha256(refstate[key], key)
    if "db_der" not in refstate and "db_authority" not in refstate:
        raise ValueError("refstate must provide db_der or db_authority")
    for key in OPTIONAL_REFSTATE_KEYS:
        if key in refstate:
            out[key] = _norm_sha256(refstate[key], key)
    return out


def _event_sha256(event: dict[str, Any]) -> str | None:
    digests = event.get("Digests")
    if not isinstance(digests, list):
        return None
    sha256_vals = [
        d.get("Digest")
        for d in digests
        if isinstance(d, dict) and d.get("AlgorithmId") == "sha256" and isinstance(d.get("Digest"), str)
    ]
    if len(sha256_vals) != 1:
        return None
    val = sha256_vals[0].lower()
    if val.startswith("0x"):
        val = val[2:]
    return val if re.fullmatch(r"[0-9a-f]{64}", val) else None


def _pcr_hex(pcrs: dict[str, Any], index: int) -> str | None:
    raw = pcrs.get(str(index), pcrs.get(index))
    if isinstance(raw, int):
        if raw < 0 or raw >= (1 << 256):
            return None
        return f"{raw:064x}"
    if isinstance(raw, str):
        val = raw.lower()
        if val.startswith("0x"):
            val = val[2:]
        return val if re.fullmatch(r"[0-9a-f]{64}", val) else None
    return None


def _extract_db_der_sha256(vdata: Any) -> str | None:
    """Extract SHA-256 of the DER certificate from Keylime-enriched EV_EFI_VARIABLE_AUTHORITY."""
    if isinstance(vdata, list):
        if len(vdata) != 1 or not isinstance(vdata[0], dict):
            return None
        vdata = vdata[0]
    if isinstance(vdata, dict):
        sig_data = vdata.get("SignatureData")
        if not isinstance(sig_data, str):
            return None
        sig_hex = sig_data[2:] if sig_data.startswith(("0x", "0X")) else sig_data
        try:
            der = bytes.fromhex(sig_hex)
        except ValueError:
            return None
        return hashlib.sha256(der).hexdigest() if der else None
    if isinstance(vdata, str):
        raw_hex = vdata[2:] if vdata.startswith(("0x", "0X")) else vdata
        try:
            raw = bytes.fromhex(raw_hex)
        except ValueError:
            return None
        # Raw EFI_SIGNATURE_DATA starts with 16-byte SignatureOwner GUID followed by DER cert.
        return hashlib.sha256(raw[16:]).hexdigest() if len(raw) > 16 else None
    return None


def evaluate_parsed_bootlog(refstate: Any, parsed_log: Any) -> str:
    """Evaluate a Keylime-parsed TCG 2.0 boot log against an Aurora refstate.

    Returns an empty string on ACCEPT, or a non-empty rejection reason on REJECT.
    """
    try:
        expected = validate_refstate(refstate)
    except ValueError as exc:
        return f"invalid refstate: {exc}"

    if not isinstance(parsed_log, dict):
        return "parsed boot log is not a dict"
    events = parsed_log.get("events")
    pcrs_root = parsed_log.get("pcrs")
    pcrs = pcrs_root.get("sha256") if isinstance(pcrs_root, dict) else None
    if not isinstance(events, list) or len(events) < 6:
        return "event log too short"
    if not isinstance(pcrs, dict):
        return "missing sha256 PCR map in parsed boot log"

    # 1. SpecID header (event 0) and StartupLocality == 3 (event 1).
    ev0, ev1 = events[0], events[1]
    if not isinstance(ev0, dict) or ev0.get("PCRIndex") != 0 or ev0.get("EventType") != "EV_NO_ACTION":
        return "event 0 is not PCR0 EV_NO_ACTION SpecID header"
    if not isinstance(ev1, dict) or ev1.get("PCRIndex") != 0 or ev1.get("EventType") != "EV_NO_ACTION":
        return "event 1 is not PCR0 EV_NO_ACTION StartupLocality"
    ev1_data = ev1.get("Event")
    locality = ev1_data.get("StartupLocality") if isinstance(ev1_data, dict) else None
    if locality != 3:
        return f"unexpected StartupLocality: {locality!r} (expected 3)"

    # 2. Walk events after StartupLocality; enforce strict ordering and reject PCR 10 / extra NO_ACTION.
    crtm_digests: list[str] = []
    uboot_digests: list[str] = []
    dt_digests: list[str] = []
    uki_digests: list[str] = []
    sb_values: list[Any] = []
    db_auth_event_digests: list[str] = []
    db_der_digests: list[str] = []
    pcr7_separator_count = 0

    for idx, ev in enumerate(events[2:], start=2):
        if not isinstance(ev, dict):
            return f"event {idx} is not a dict"
        pcr = ev.get("PCRIndex")
        etype = ev.get("EventType")
        if pcr == 10:
            return "firmware event log used IMA PCR 10"
        if etype == "EV_NO_ACTION":
            return f"unexpected EV_NO_ACTION at event {idx}"

        dig = _event_sha256(ev)
        if dig is None:
            return f"event {idx} missing valid single sha256 digest"

        if pcr == 0 and etype == "EV_S_CRTM_CONTENTS":
            crtm_digests.append(dig)
        elif pcr == 0 and etype == "EV_EFI_PLATFORM_FIRMWARE_BLOB2":
            evdata = ev.get("Event")
            if isinstance(evdata, dict) and "BlobDescription" in evdata:
                desc = str(evdata["BlobDescription"]).lower()
                if desc not in ("752d626f6f74", "u-boot"):
                    return f"unexpected PCR0 BLOB2 description: {desc!r}"
            uboot_digests.append(dig)
        elif pcr == 1 and etype == "EV_PLATFORM_CONFIG_FLAGS":
            dt_digests.append(dig)
        elif pcr == 4 and etype == "EV_EFI_BOOT_SERVICES_APPLICATION":
            uki_digests.append(dig)
        elif pcr == 7:
            if etype == "EV_SEPARATOR":
                if dig != ZERO_SEPARATOR_SHA256:
                    return f"unexpected PCR7 EV_SEPARATOR digest: {dig}"
                pcr7_separator_count += 1
            elif etype == "EV_EFI_VARIABLE_DRIVER_CONFIG":
                if pcr7_separator_count > 0:
                    return "late Secure Boot variable after PCR7 separator"
                evdata = ev.get("Event")
                if isinstance(evdata, dict) and evdata.get("UnicodeName") == "SecureBoot":
                    vdata = evdata.get("VariableData")
                    sb_values.append(vdata.get("Enabled") if isinstance(vdata, dict) else vdata)
            elif etype == "EV_EFI_VARIABLE_AUTHORITY":
                if pcr7_separator_count != 1:
                    return "signing authority recorded outside post-separator PCR7 region"
                evdata = ev.get("Event")
                if not isinstance(evdata, dict) or evdata.get("UnicodeName") != "db":
                    return f"unexpected PCR7 authority variable: {evdata.get('UnicodeName') if isinstance(evdata, dict) else None!r}"
                db_auth_event_digests.append(dig)
                der_sha = _extract_db_der_sha256(evdata.get("VariableData"))
                if der_sha is None:
                    return "unable to parse PCR7 db authority certificate"
                db_der_digests.append(der_sha)

    # 3. Verify PCR 0 early chain: Stage 1 coih, Stage 2 aura, U-Boot.
    if len(crtm_digests) != 2:
        return f"expected 2 PCR0 EV_S_CRTM_CONTENTS events, got {len(crtm_digests)}"
    if crtm_digests[0] != expected["stage1_coih"]:
        return f"Stage 1 coih digest mismatch: got {crtm_digests[0]}, expected {expected['stage1_coih']}"
    if crtm_digests[1] != expected["stage2_aura"]:
        return f"Stage 2 aura digest mismatch: got {crtm_digests[1]}, expected {expected['stage2_aura']}"
    if uboot_digests != [expected["uboot"]]:
        return f"U-Boot digest mismatch: got {uboot_digests}, expected {[expected['uboot']]}"

    # 4. Verify PCR 1 Device Tree.
    if dt_digests != [expected["device_tree"]]:
        return f"Device Tree digest mismatch: got {dt_digests}, expected {[expected['device_tree']]}"

    # 5. Verify PCR 7 SecureBoot enforcing, single separator, and db signing authority.
    if pcr7_separator_count != 1:
        return f"expected 1 PCR7 EV_SEPARATOR, got {pcr7_separator_count}"
    if sb_values != ["Yes"]:
        return f"SecureBoot not enforcing: {sb_values!r}"
    if "db_der" in expected and db_der_digests != [expected["db_der"]]:
        return f"PCR7 db certificate mismatch: got {db_der_digests}, expected {[expected['db_der']]}"
    if "db_authority" in expected and db_auth_event_digests != [expected["db_authority"]]:
        return f"PCR7 db authority digest mismatch: got {db_auth_event_digests}, expected {[expected['db_authority']]}"

    # 6. Verify PCR 4 exact single authorized UKI.
    if uki_digests != [expected["uki_authenticode"]]:
        return f"PCR4 UKI mismatch: got {uki_digests}, expected {[expected['uki_authenticode']]}"

    # 7. Verify PCR 11 UKI section measurement when pinned.
    if "pcr11" in expected:
        got_pcr11 = _pcr_hex(pcrs, 11)
        if got_pcr11 is None:
            return "PCR11 absent from parsed boot log"
        if got_pcr11 == ZERO_PCR_SHA256 or got_pcr11 != expected["pcr11"]:
            return f"PCR11 UKI sections mismatch: got {got_pcr11}, expected {expected['pcr11']}"

    return ""


def refstate_from_release(release_dir: Path, *, db_authority: str | None = None) -> dict[str, str]:
    """Build a Keylime AuroraPolicy refstate from a verified Aurora signed CoRIM directory."""
    manifest = json.loads((release_dir / "manifest.json").read_bytes())
    publisher = (release_dir / "publisher.pem").read_bytes()
    corim = (release_dir / "release.cbor").read_bytes()
    values = ref.check(manifest, publisher, corim)
    profile_uri = ref.profile(values)
    ref.require(profile_uri in ref.COMBINED_PROFILES, "Keylime AuroraPolicy requires a combined-log profile")

    policy = json.loads((release_dir / "policy.json").read_bytes())
    ref.require(
        isinstance(policy, dict) and set(policy) == {"stage1-coih-sha256", "device-tree"},
        "combined log policy",
    )
    out: dict[str, str] = {
        "stage1_coih": "0x" + ref.digest(policy["stage1-coih-sha256"]).hex(),
        "stage2_aura": "0x" + values["stage2"].hex(),
        "uboot": "0x" + values["uboot"].hex(),
        "device_tree": "0x" + ref.digest(policy["device-tree"]).hex(),
        "uki_authenticode": "0x" + values["uki-authenticode"].hex(),
        "db_der": "0x" + values["db-der"].hex(),
    }
    if "uki-pcr11" in values:
        out["pcr11"] = "0x" + values["uki-pcr11"].hex()
    if db_authority is not None:
        out["db_authority"] = "0x" + _norm_sha256(db_authority, "db_authority")
    return out


if _kl_policies is not None and _kl_tests is not None:  # pragma: no cover

    class AuroraPolicy(_kl_policies.Policy):
        """Keylime elchecking Policy plugin for Aurora Silicon measured boot."""

        relevant_pcr_indices = RELEVANT_PCRS

        def get_relevant_pcrs(self) -> frozenset[int]:
            return self.relevant_pcr_indices

        def refstate_to_test(self, refstate: _kl_policies.RefState) -> _kl_tests.Test:
            normalized = validate_refstate(refstate)

            class _AuroraTest(_kl_tests.Test):
                def why_not(self, req: dict[str, Any], subject: Any) -> str:
                    return evaluate_parsed_bootlog(normalized, subject)

            return _AuroraTest()

else:

    class AuroraPolicy:  # type: ignore[no-redef]
        """Standalone fallback matching Keylime's Policy interface when keylime is not installed."""

        relevant_pcr_indices = RELEVANT_PCRS

        def get_relevant_pcrs(self) -> frozenset[int]:
            return self.relevant_pcr_indices

        def evaluate(self, refstate: Any, parsed_log: Any) -> str:
            return evaluate_parsed_bootlog(refstate, parsed_log)


def register_policy(name: str = "aurora") -> AuroraPolicy:
    """Register AuroraPolicy into Keylime's measured-boot policy registry."""
    if _kl_policies is None:
        raise RuntimeError("keylime is not installed in this Python environment")
    policy = AuroraPolicy()
    _kl_policies.register(name, policy)
    return policy


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ref = sub.add_parser("from-release", help="Export Keylime refstate JSON from a verified Aurora CoRIM directory")
    p_ref.add_argument("release_dir", type=Path)
    p_ref.add_argument("--db-authority", help="Optional SHA-256 of PCR7 EV_EFI_VARIABLE_AUTHORITY event data")

    p_eval = sub.add_parser("evaluate", help="Evaluate a Keylime-parsed boot log JSON against a refstate JSON")
    p_eval.add_argument("refstate", type=Path)
    p_eval.add_argument("parsed_log", type=Path)

    args = parser.parse_args(argv)
    if args.cmd == "from-release":
        print(json.dumps(refstate_from_release(args.release_dir, db_authority=args.db_authority), indent=2))
        return 0
    reason = evaluate_parsed_bootlog(
        json.loads(args.refstate.read_bytes()),
        json.loads(args.parsed_log.read_bytes()),
    )
    if reason:
        print(json.dumps({"verdict": "REJECT", "reason": reason}))
        return 1
    print(json.dumps({"verdict": "ACCEPT"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())

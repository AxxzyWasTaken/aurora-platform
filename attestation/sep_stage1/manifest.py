# SPDX-License-Identifier: MIT
"""Hybrid post-quantum release-manifest schema and strict-AND verifier for Stage 1.

Implements ``aurora-stage1-manifest-v1`` for algorithm-agile release metadata verification:
- Canonical JSON signing payload with explicit domain separation.
- Strict ``AND`` policy: BOTH a pinned classical signature (``ed25519`` or ``ecdsa-p384``)
  AND a pinned FIPS 204 post-quantum signature (``ml-dsa-87``) MUST verify.
- Boot-time vital-region key pinning: trusted keys may be pinned strictly by 48-byte
  ``SHA-384`` hash (``pubkey_sha384``) rather than storing raw ~2.6 KiB ``ML-DSA-87``
  public keys in constrained boot storage. Each signature record carries ``public_key_b64``
  (plus optional ``record_size`` <= 8 KiB for binary boot-time records), and the verifier
  asserts ``SHA-384(public_key_bytes)`` matches a pinned key hash for ``alg`` BEFORE
  verifying the signature.
- Zero external Python dependencies: verifies ``ed25519``, ``ecdsa-p384``, and native
  OpenSSL 3.5+ ``ml-dsa-87`` via the system ``openssl`` CLI, with a pluggable
  ``verifiers`` callback map for HSM / external PQ libraries / older OpenSSL runtimes.
- Fails closed whenever either signature class is missing, unpinned, unsupported, or invalid.
"""

from __future__ import annotations

import base64
import datetime
import functools
import hashlib
import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union


MANIFEST_SCHEMA_VERSION = "aurora-stage1-manifest-v1"
MANIFEST_SIGNING_DOMAIN_PREFIX = b"aurora-stage1-manifest-v1\n"

CLASSICAL_ALGS = frozenset({"ed25519", "ecdsa-p384"})
PQ_ALGS = frozenset({"ml-dsa-87"})
SUPPORTED_ALGS = CLASSICAL_ALGS | PQ_ALGS

# Boot-time binary signature record ceiling (8 KiB)
MAX_BOOT_SIGNATURE_RECORD_BYTES = 8192

_HEX96_RE = re.compile(r"^[0-9a-f]{96}$")

# Callback signature: (alg, pubkey_pem_bytes, canonical_message_bytes, signature_bytes) -> bool
SignatureVerifierFn = Callable[[str, bytes, bytes, bytes], bool]


def pubkey_sha384(pubkey_bytes: bytes) -> str:
    """Compute canonical 96-hex SHA-384 pin over raw public key bytes (SPKI DER or PEM)."""
    return hashlib.sha384(pubkey_bytes).hexdigest()


def pubkey_bytes_to_pem(pubkey_bytes: bytes) -> bytes:
    """Return PEM-encoded public key bytes from either PEM or DER SubjectPublicKeyInfo bytes."""
    if b"-----BEGIN " in pubkey_bytes:
        return pubkey_bytes
    b64 = base64.encodebytes(pubkey_bytes)
    return b"-----BEGIN PUBLIC KEY-----\n" + b64 + b"-----END PUBLIC KEY-----\n"


@dataclass(frozen=True)
class SignatureEntry:
    """Single signature record inside a hybrid manifest."""

    alg: str
    key_id: str
    sig_b64: str
    public_key_b64: Optional[str] = None
    record_size: Optional[int] = None

    def raw_signature(self) -> bytes:
        try:
            sig = base64.b64decode(self.sig_b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 in signature ({self.alg}/{self.key_id}): {exc}") from exc
        if not sig:
            raise ValueError(f"Empty signature bytes ({self.alg}/{self.key_id})")
        return sig

    def raw_public_key(self) -> Optional[bytes]:
        if self.public_key_b64 is None:
            return None
        try:
            pub = base64.b64decode(self.public_key_b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 in public_key_b64 ({self.alg}/{self.key_id}): {exc}") from exc
        if not pub:
            raise ValueError(f"Empty public_key_b64 bytes ({self.alg}/{self.key_id})")
        return pub

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "alg": self.alg,
            "key_id": self.key_id,
            "sig_b64": self.sig_b64,
        }
        if self.public_key_b64 is not None:
            out["public_key_b64"] = self.public_key_b64
        if self.record_size is not None:
            out["record_size"] = self.record_size
        return out


@dataclass(frozen=True)
class SignatureBundle:
    """Ordered bundle of classical and post-quantum signatures."""

    signatures: Tuple[SignatureEntry, ...]

    def to_list(self) -> List[Dict[str, Any]]:
        return [s.to_dict() for s in self.signatures]


@dataclass(frozen=True)
class TrustedSigningKey:
    """Operator-pinned release signing key (by full PEM, 48-byte SHA-384 hash, or both)."""

    key_id: str
    alg: str
    pubkey_pem: Optional[bytes] = None
    pubkey_sha384: Optional[str] = None


@dataclass(frozen=True)
class HybridManifest:
    """Validated ``aurora-stage1-manifest-v1`` release manifest."""

    schema_version: str
    channel: str
    release_id: str
    stage1_sha384: str
    issued_at: datetime.datetime
    expires_at: datetime.datetime
    signatures: SignatureBundle
    approved_coih_sha384: Optional[str] = None
    approved_im4p_sha384: Optional[str] = None
    extra_fields: Dict[str, Any] = field(default_factory=dict)

    def to_payload_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "schema_version": self.schema_version,
            "channel": self.channel,
            "release_id": self.release_id,
            "stage1_sha384": self.stage1_sha384,
            "issued_at": _format_utc(self.issued_at),
            "expires_at": _format_utc(self.expires_at),
        }
        if self.approved_coih_sha384 is not None:
            payload["approved_coih_sha384"] = self.approved_coih_sha384
        if self.approved_im4p_sha384 is not None:
            payload["approved_im4p_sha384"] = self.approved_im4p_sha384
        for k, v in self.extra_fields.items():
            if k not in payload and k != "signatures":
                payload[k] = v
        return payload

    def to_dict(self) -> Dict[str, Any]:
        doc = self.to_payload_dict()
        doc["signatures"] = self.signatures.to_list()
        return doc


@dataclass
class ManifestVerifyResult:
    valid: bool
    manifest: Optional[HybridManifest]
    verified_classical: List[str] = field(default_factory=list)
    verified_pq: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "release_id": self.manifest.release_id if self.manifest else None,
            "channel": self.manifest.channel if self.manifest else None,
            "stage1_sha384": self.manifest.stage1_sha384 if self.manifest else None,
            "approved_coih_sha384": self.manifest.approved_coih_sha384 if self.manifest else None,
            "approved_im4p_sha384": self.manifest.approved_im4p_sha384 if self.manifest else None,
            "verified_classical": self.verified_classical,
            "verified_pq": self.verified_pq,
            "errors": self.errors,
        }


def _format_utc(dt: datetime.datetime) -> str:
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc_timestamp(value: Any, field_name: str) -> datetime.datetime:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field_name} must be an ISO-8601 UTC timestamp string")
    raw = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        dt = datetime.datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ValueError(f"Invalid ISO-8601 timestamp for {field_name}: {value!r}") from exc
    if dt.tzinfo is None:
        raise ValueError(f"{field_name} must include UTC timezone offset or 'Z': {value!r}")
    return dt.astimezone(datetime.timezone.utc)


def _validate_sha384_hex(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not _HEX96_RE.match(value):
        raise ValueError(f"{field_name} must be 96 lowercase hex characters (SHA-384)")
    return value


def canonical_manifest_bytes(doc: Mapping[str, Any]) -> bytes:
    """Return the domain-separated canonical JSON bytes covered by manifest signatures."""
    payload = {k: v for k, v in doc.items() if k != "signatures"}
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return MANIFEST_SIGNING_DOMAIN_PREFIX + encoded


@functools.lru_cache(maxsize=1)
def openssl_supports_ml_dsa_87() -> bool:
    """Return True if the system OpenSSL CLI advertises FIPS 204 ML-DSA-87 support."""
    proc = subprocess.run(
        ["openssl", "list", "-signature-algorithms"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        return False
    text = proc.stdout.decode("utf-8", errors="ignore").upper()
    return "ML-DSA-87" in text or "MLDSA87" in text


def openssl_verify_signature(alg: str, pubkey_pem: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a classical (ed25519, ecdsa-p384) or FIPS 204 (ml-dsa-87) signature via OpenSSL."""
    if alg not in SUPPORTED_ALGS:
        return False
    if alg == "ml-dsa-87" and not openssl_supports_ml_dsa_87():
        return False

    with tempfile.TemporaryDirectory(prefix="sep-manifest-verify-") as td:
        pub_path = os.path.join(td, "pub.pem")
        sig_path = os.path.join(td, "sig.bin")
        msg_path = os.path.join(td, "msg.bin")
        Path(pub_path).write_bytes(pubkey_bytes_to_pem(pubkey_pem))
        Path(sig_path).write_bytes(signature)

        if alg == "ecdsa-p384":
            proc = subprocess.run(
                ["openssl", "dgst", "-sha384", "-verify", pub_path, "-signature", sig_path],
                input=message,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            return proc.returncode == 0

        # ed25519 and ml-dsa-87 use single-shot rawin verification via pkeyutl
        Path(msg_path).write_bytes(message)
        proc = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                pub_path,
                "-rawin",
                "-in",
                msg_path,
                "-sigfile",
                sig_path,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        return proc.returncode == 0


def load_trusted_signing_keys(
    source: Union[Path, str, Sequence[TrustedSigningKey], Mapping[str, Any]],
) -> Dict[Tuple[str, str], TrustedSigningKey]:
    """Load operator-pinned release signing keys keyed by ``(alg, key_id)``.

    Supports full PEM keys AND vital-region-friendly 48-byte SHA-384 key-hash pins
    (``pubkey_sha384`` / ``trusted_key_sha384`` / ``key_id_sha384``).

    Accepts:
    - Sequence of ``TrustedSigningKey``
    - Mapping ``{"keys": [{"key_id": ..., "alg": ..., "pubkey_pem": ... | "pubkey_sha384": ... | "path": ...}]}``
    - JSON file with the same schema (relative ``"path"`` resolved against file parent).
    """
    out: Dict[Tuple[str, str], TrustedSigningKey] = {}

    def _add(k: TrustedSigningKey) -> None:
        if k.alg not in SUPPORTED_ALGS:
            raise ValueError(f"Unsupported signing key algorithm {k.alg!r} for key_id={k.key_id!r}")
        if not k.key_id:
            raise ValueError("Signing key_id must be non-empty")
        if k.pubkey_pem is None and k.pubkey_sha384 is None:
            raise ValueError(f"Trusted key {k.key_id!r} must specify pubkey_pem and/or pubkey_sha384")
        pin_hash: Optional[str] = None
        if k.pubkey_sha384 is not None:
            pin_hash = _validate_sha384_hex(k.pubkey_sha384, f"pubkey_sha384({k.key_id})")
        if k.pubkey_pem is not None:
            computed = pubkey_sha384(k.pubkey_pem)
            if pin_hash is not None and pin_hash != computed:
                raise ValueError(
                    f"Trusted key {k.key_id!r} pubkey_sha384 mismatch: declared {pin_hash} != computed {computed}"
                )
            pin_hash = computed
        norm_key = TrustedSigningKey(
            key_id=k.key_id,
            alg=k.alg,
            pubkey_pem=k.pubkey_pem,
            pubkey_sha384=pin_hash,
        )
        pair = (norm_key.alg, norm_key.key_id)
        if pair in out:
            raise ValueError(f"Duplicate trusted signing key for {pair}")
        out[pair] = norm_key

    if isinstance(source, (Path, str)):
        p = Path(source)
        data = json.loads(p.read_text(encoding="utf-8"))
        base_dir: Optional[Path] = p.parent
        entries = data["keys"] if isinstance(data, dict) and "keys" in data else data
    elif isinstance(source, Mapping):
        base_dir = None
        entries = source["keys"] if "keys" in source else list(source.values())
    else:
        base_dir = None
        entries = source

    if not isinstance(entries, Iterable):
        raise ValueError("Trusted signing keys definition must be a list or object with 'keys'")

    for item in entries:
        if isinstance(item, TrustedSigningKey):
            _add(item)
            continue
        if not isinstance(item, Mapping):
            raise TypeError(f"Invalid signing key entry: {type(item).__name__}")
        key_id = str(item.get("key_id", ""))
        alg = str(item.get("alg", "")).lower()
        pem: Optional[bytes] = None
        if "pubkey_pem" in item and item["pubkey_pem"] is not None:
            val = item["pubkey_pem"]
            pem = bytes(val) if isinstance(val, (bytes, bytearray)) else str(val).encode("ascii")
        elif "path" in item and item["path"] is not None:
            kp = Path(str(item["path"]))
            if base_dir is not None and not kp.is_absolute():
                kp = base_dir / kp
            pem = kp.read_bytes()
        pin = (
            item.get("pubkey_sha384")
            or item.get("trusted_key_sha384")
            or item.get("key_id_sha384")
        )
        pin_str = str(pin).lower() if pin is not None else None
        _add(TrustedSigningKey(key_id=key_id, alg=alg, pubkey_pem=pem, pubkey_sha384=pin_str))

    return out


def parse_hybrid_manifest(raw: Union[Mapping[str, Any], bytes, str, Path]) -> Tuple[HybridManifest, bytes]:
    """Parse and structurally validate an ``aurora-stage1-manifest-v1`` document.

    Returns ``(HybridManifest, canonical_bytes_to_verify)``.
    """
    if isinstance(raw, Path):
        doc = json.loads(raw.read_text(encoding="utf-8"))
    elif isinstance(raw, (bytes, bytearray)):
        doc = json.loads(bytes(raw).decode("utf-8"))
    elif isinstance(raw, str):
        doc = json.loads(raw)
    elif isinstance(raw, Mapping):
        doc = dict(raw)
    else:
        raise TypeError(f"Unsupported manifest input type: {type(raw).__name__}")

    if not isinstance(doc, dict):
        raise ValueError("Manifest root must be a JSON object")

    schema_version = doc.get("schema_version")
    if schema_version != MANIFEST_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported manifest schema_version {schema_version!r} (expected {MANIFEST_SCHEMA_VERSION!r})"
        )

    channel = doc.get("channel")
    if not isinstance(channel, str) or not channel.strip():
        raise ValueError("Manifest 'channel' must be a non-empty string")
    release_id = doc.get("release_id")
    if not isinstance(release_id, str) or not release_id.strip():
        raise ValueError("Manifest 'release_id' must be a non-empty string")

    stage1_sha384 = _validate_sha384_hex(doc.get("stage1_sha384"), "stage1_sha384")
    approved_coih_sha384: Optional[str] = None
    if doc.get("approved_coih_sha384") is not None:
        approved_coih_sha384 = _validate_sha384_hex(doc["approved_coih_sha384"], "approved_coih_sha384")
    approved_im4p_sha384: Optional[str] = None
    if doc.get("approved_im4p_sha384") is not None:
        approved_im4p_sha384 = _validate_sha384_hex(doc["approved_im4p_sha384"], "approved_im4p_sha384")

    issued_at = _parse_utc_timestamp(doc.get("issued_at"), "issued_at")
    expires_at = _parse_utc_timestamp(doc.get("expires_at"), "expires_at")
    if expires_at <= issued_at:
        raise ValueError("Manifest expires_at must be strictly after issued_at")

    raw_sigs = doc.get("signatures")
    if not isinstance(raw_sigs, list) or not raw_sigs:
        raise ValueError("Manifest 'signatures' must be a non-empty list")

    entries: List[SignatureEntry] = []
    seen_pairs: set[Tuple[str, str]] = set()
    for idx, entry in enumerate(raw_sigs):
        if not isinstance(entry, dict):
            raise ValueError(f"Signature entry [{idx}] must be an object")
        alg = entry.get("alg")
        key_id = entry.get("key_id")
        sig_b64 = entry.get("sig_b64")
        pub_b64 = entry.get("public_key_b64")
        rec_size = entry.get("record_size")
        if not isinstance(alg, str) or not alg:
            raise ValueError(f"Signature entry [{idx}] missing 'alg'")
        alg_norm = alg.lower()
        if not isinstance(key_id, str) or not key_id:
            raise ValueError(f"Signature entry [{idx}] missing 'key_id'")
        if not isinstance(sig_b64, str) or not sig_b64:
            raise ValueError(f"Signature entry [{idx}] missing 'sig_b64'")
        if pub_b64 is not None and (not isinstance(pub_b64, str) or not pub_b64):
            raise ValueError(f"Signature entry [{idx}] invalid 'public_key_b64'")
        if rec_size is not None:
            if isinstance(rec_size, bool) or not isinstance(rec_size, int):
                raise ValueError(f"Signature entry [{idx}] 'record_size' must be an integer")
            if rec_size <= 0 or rec_size > MAX_BOOT_SIGNATURE_RECORD_BYTES:
                raise ValueError(
                    f"Signature entry [{idx}] 'record_size' ({rec_size}) outside 1..{MAX_BOOT_SIGNATURE_RECORD_BYTES}B"
                )
        pair = (alg_norm, key_id)
        if pair in seen_pairs:
            raise ValueError(f"Duplicate signature entry for {pair}")
        seen_pairs.add(pair)
        sig_obj = SignatureEntry(
            alg=alg_norm,
            key_id=key_id,
            sig_b64=sig_b64,
            public_key_b64=pub_b64,
            record_size=rec_size,
        )
        raw_sig = sig_obj.raw_signature()  # validate base64 eagerly
        raw_pub = sig_obj.raw_public_key()
        if rec_size is not None:
            min_size = len(raw_sig) + (len(raw_pub) if raw_pub is not None else 0)
            if rec_size < min_size:
                raise ValueError(
                    f"Signature entry [{idx}] 'record_size' ({rec_size}) smaller than payload ({min_size}B)"
                )
        entries.append(sig_obj)

    known_keys = {
        "schema_version",
        "channel",
        "release_id",
        "stage1_sha384",
        "approved_coih_sha384",
        "approved_im4p_sha384",
        "issued_at",
        "expires_at",
        "signatures",
    }
    extra = {k: v for k, v in doc.items() if k not in known_keys}
    manifest = HybridManifest(
        schema_version=schema_version,
        channel=channel,
        release_id=release_id,
        stage1_sha384=stage1_sha384,
        issued_at=issued_at,
        expires_at=expires_at,
        signatures=SignatureBundle(tuple(entries)),
        approved_coih_sha384=approved_coih_sha384,
        approved_im4p_sha384=approved_im4p_sha384,
        extra_fields=extra,
    )
    return manifest, canonical_manifest_bytes(doc)


def verify_hybrid_manifest(
    raw_manifest: Union[Mapping[str, Any], bytes, str, Path],
    *,
    trusted_keys: Union[Path, str, Sequence[TrustedSigningKey], Mapping[str, Any]],
    now: Optional[datetime.datetime] = None,
    require_channel: Optional[str] = None,
    verifiers: Optional[Mapping[str, SignatureVerifierFn]] = None,
) -> ManifestVerifyResult:
    """Verify an ``aurora-stage1-manifest-v1`` manifest under strict hybrid ``AND`` policy.

    Verification fails closed unless ALL of the following hold:
    1. Manifest parses cleanly with valid schema version, digests, and UTC validity window
       (``issued_at <= now < expires_at``).
    2. If ``require_channel`` is set, ``manifest.channel == require_channel``.
    3. Every signature entry resolves to a pinned key in ``trusted_keys``; when
       ``public_key_b64`` is carried in the signature record (or when the trust store pins
       only a 48-byte ``pubkey_sha384`` hash), ``SHA-384(public_key_bytes)`` MUST match the
       pinned hash for ``alg`` BEFORE signature verification is attempted.
    4. Every signature entry verifies cleanly over the domain-separated canonical manifest
       bytes (no invalid signature is ignored).
    5. At least one pinned classical signature (``ed25519`` or ``ecdsa-p384``) AND at least
       one pinned FIPS 204 post-quantum signature (``ml-dsa-87``) verify.
    """
    errors: List[str] = []
    verified_classical: List[str] = []
    verified_pq: List[str] = []

    try:
        key_map = load_trusted_signing_keys(trusted_keys)
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        return ManifestVerifyResult(False, None, [], [], [f"Failed to load trusted signing keys: {exc}"])

    if not key_map:
        return ManifestVerifyResult(False, None, [], [], ["Trusted signing key set is empty"])

    # Index pinned hashes per algorithm for O(1) vital-region hash-pinning lookup
    pinned_hashes_by_alg: Dict[str, Dict[str, TrustedSigningKey]] = {}
    for tk in key_map.values():
        if tk.pubkey_sha384 is not None:
            pinned_hashes_by_alg.setdefault(tk.alg, {})[tk.pubkey_sha384] = tk

    try:
        manifest, canonical_msg = parse_hybrid_manifest(raw_manifest)
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        return ManifestVerifyResult(False, None, [], [], [f"Manifest parse error: {exc}"])

    check_now = (now or datetime.datetime.now(datetime.timezone.utc)).astimezone(datetime.timezone.utc)
    if check_now < manifest.issued_at:
        errors.append(
            f"Manifest not valid yet (issued_at={_format_utc(manifest.issued_at)}, now={_format_utc(check_now)})"
        )
    if check_now >= manifest.expires_at:
        errors.append(
            f"Manifest expired (expires_at={_format_utc(manifest.expires_at)}, now={_format_utc(check_now)})"
        )
    if require_channel is not None and manifest.channel != require_channel:
        errors.append(f"Manifest channel mismatch: got {manifest.channel!r}, expected {require_channel!r}")

    custom_verifiers = {k.lower(): v for k, v in (verifiers or {}).items()}

    for sig in manifest.signatures.signatures:
        if sig.alg not in SUPPORTED_ALGS:
            errors.append(f"Unsupported signature algorithm {sig.alg!r} (key_id={sig.key_id!r})")
            continue

        raw_pub = sig.raw_public_key()
        tkey = key_map.get((sig.alg, sig.key_id))

        if raw_pub is not None:
            actual_pub_hash = pubkey_sha384(raw_pub)
            alg_pins = pinned_hashes_by_alg.get(sig.alg, {})
            pinned_by_hash = alg_pins.get(actual_pub_hash)
            if pinned_by_hash is None:
                errors.append(
                    f"Unpinned public key SHA-384 ({actual_pub_hash}) for {sig.alg}/{sig.key_id}"
                )
                continue
            if tkey is not None and tkey.pubkey_sha384 != actual_pub_hash:
                errors.append(
                    f"Public key SHA-384 mismatch for {sig.alg}/{sig.key_id}: "
                    f"got {actual_pub_hash}, pinned {tkey.pubkey_sha384}"
                )
                continue
            verify_pub_pem = pubkey_bytes_to_pem(raw_pub)
        else:
            if tkey is None:
                errors.append(f"Untrusted signing key ({sig.alg}/{sig.key_id})")
                continue
            if tkey.pubkey_pem is None:
                errors.append(
                    f"Hash-pinned signing key ({sig.alg}/{sig.key_id}) requires public_key_b64 in signature record"
                )
                continue
            verify_pub_pem = tkey.pubkey_pem

        raw_sig = sig.raw_signature()
        fn = custom_verifiers.get(sig.alg)
        if fn is not None:
            ok = bool(fn(sig.alg, verify_pub_pem, canonical_msg, raw_sig))
        else:
            if sig.alg == "ml-dsa-87" and not openssl_supports_ml_dsa_87():
                errors.append(
                    "System OpenSSL lacks ML-DSA-87 support and no custom 'ml-dsa-87' verifier callback was supplied"
                )
                continue
            ok = openssl_verify_signature(sig.alg, verify_pub_pem, canonical_msg, raw_sig)

        if not ok:
            errors.append(f"Signature verification failed for {sig.alg}/{sig.key_id}")
            continue

        tag = f"{sig.alg}:{sig.key_id}"
        if sig.alg in CLASSICAL_ALGS:
            verified_classical.append(tag)
        elif sig.alg in PQ_ALGS:
            verified_pq.append(tag)

    # Strict hybrid AND policy: BOTH classical and FIPS 204 ML-DSA-87 MUST verify.
    if not verified_classical:
        errors.append("Hybrid AND policy failed: no verified classical signature (ed25519 or ecdsa-p384)")
    if not verified_pq:
        errors.append("Hybrid AND policy failed: no verified post-quantum signature (ml-dsa-87)")

    return ManifestVerifyResult(
        valid=(len(errors) == 0),
        manifest=manifest,
        verified_classical=verified_classical,
        verified_pq=verified_pq,
        errors=errors,
    )

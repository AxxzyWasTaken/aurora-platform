# SPDX-License-Identifier: MIT
"""Hybrid post-quantum release-manifest schema and strict-AND verifier for Stage 1.

Implements ``aurora-stage1-manifest-v1`` for algorithm-agile release metadata verification:
- Canonical JSON signing payload with explicit domain separation (duplicate JSON keys rejected).
- Strict ``AND`` policy: BOTH a pinned classical signature (``ed25519`` or ``ecdsa-p384``)
  AND a pinned FIPS 204 post-quantum signature (``ml-dsa-87``) MUST verify.
- Strict SPKI ``AlgorithmIdentifier`` OID pinning: every public key is parsed as canonical
  DER SubjectPublicKeyInfo and checked against the exact OID (and curve OID / key length)
  for its declared algorithm BEFORE invoking OpenSSL or any custom verifier callback.
- Boot-time vital-region key pinning: trusted keys may be pinned strictly by 48-byte
  ``SHA-384`` hash over canonical SPKI DER bytes (``pubkey_sha384``), so PEM and DER
  inputs hash identically and match C/Rust boot-time binary pins byte-for-byte. Each
  signature record may carry ``public_key_b64`` (plus optional ``record_size`` <= 8 KiB);
  the verifier asserts ``SHA-384(canonical_spki_der(pub))`` matches a pinned key hash for
  ``alg`` AND matches its pinned ``key_id`` (rejecting spoofed ``key_id`` labels and
  duplicate keys) BEFORE verifying the signature.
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
import hmac
import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from .verifier import DerError, OID_EC_PUBLIC_KEY, OID_SECP384R1, parse_der


MANIFEST_SCHEMA_VERSION = "aurora-stage1-manifest-v1"
MANIFEST_SIGNING_DOMAIN_PREFIX = b"aurora-stage1-manifest-v1\n"

CLASSICAL_ALGS = frozenset({"ed25519", "ecdsa-p384"})
PQ_ALGS = frozenset({"ml-dsa-87"})
SUPPORTED_ALGS = CLASSICAL_ALGS | PQ_ALGS

# Strict SPKI AlgorithmIdentifier OIDs
OID_ED25519 = "1.3.101.112"
OID_ML_DSA_87 = "2.16.840.1.101.3.4.3.19"

# Boot-time binary signature record ceiling (8 KiB)
MAX_BOOT_SIGNATURE_RECORD_BYTES = 8192

_HEX96_RE = re.compile(r"^[0-9a-f]{96}$")
_PEM_PUBKEY_RE = re.compile(
    rb"-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----",
    re.DOTALL,
)

# Callback signature: (alg, pubkey_pem_bytes, canonical_message_bytes, signature_bytes) -> bool
SignatureVerifierFn = Callable[[str, bytes, bytes, bytes], bool]


def _reject_duplicate_json_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _json_loads_strict(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)


def canonical_spki_der(pubkey_bytes: bytes) -> bytes:
    """Canonicalize a PEM or DER SubjectPublicKeyInfo into raw canonical DER bytes.

    Rejects non-PUBLIC-KEY PEM blocks, multiple PEM blocks, trailing garbage,
    and non-canonical DER encodings so PEM and DER inputs always hash identically.
    """
    if not pubkey_bytes:
        raise ValueError("Empty public key bytes")
    if b"-----BEGIN " in pubkey_bytes:
        matches = list(_PEM_PUBKEY_RE.finditer(pubkey_bytes))
        if len(matches) != 1:
            raise ValueError("Expected exactly one PEM PUBLIC KEY block")
        before = pubkey_bytes[: matches[0].start()].strip()
        after = pubkey_bytes[matches[0].end() :].strip()
        if before or after:
            raise ValueError("Unexpected extra data outside PEM PUBLIC KEY block")
        body = b"".join(matches[0].group(1).split())
        if not body:
            raise ValueError("Empty PEM PUBLIC KEY body")
        try:
            der = base64.b64decode(body, validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 in PEM PUBLIC KEY: {exc}") from exc
    else:
        der = bytes(pubkey_bytes)

    try:
        seq = parse_der(der)
    except DerError as exc:
        raise ValueError(f"Invalid canonical SPKI DER: {exc}") from exc
    if seq.tag_class != 0 or not seq.constructed or seq.tag != 0x10:
        raise ValueError("SPKI must be a DER SEQUENCE")
    return seq.raw


def validate_spki_for_algorithm(alg: str, pubkey_bytes: bytes) -> bytes:
    """Validate that ``pubkey_bytes`` is a canonical SPKI matching ``alg``'s exact OID.

    Returns the canonical raw SPKI DER bytes on success; raises ``ValueError`` otherwise.
    """
    alg_norm = alg.lower()
    if alg_norm not in SUPPORTED_ALGS:
        raise ValueError(f"Unsupported algorithm: {alg!r}")

    der = canonical_spki_der(pubkey_bytes)
    try:
        seq = parse_der(der)
        ch = seq.children()
        if len(ch) != 2:
            raise ValueError(f"SPKI must have 2 elements, got {len(ch)}")
        alg_seq, key_bits_node = ch
        if alg_seq.tag_class != 0 or not alg_seq.constructed or alg_seq.tag != 0x10:
            raise ValueError("SPKI AlgorithmIdentifier is not a SEQUENCE")
        if key_bits_node.tag_class != 0 or key_bits_node.constructed or key_bits_node.tag != 0x03:
            raise ValueError("SPKI subjectPublicKey is not a primitive BIT STRING")
        key_bits = key_bits_node.as_bit_string()

        alg_ch = alg_seq.children()
        if not (1 <= len(alg_ch) <= 2):
            raise ValueError(f"SPKI AlgorithmIdentifier has invalid element count ({len(alg_ch)})")
        if alg_ch[0].tag_class != 0 or alg_ch[0].constructed or alg_ch[0].tag != 0x06:
            raise ValueError("SPKI AlgorithmIdentifier[0] is not a primitive OID")
        alg_oid = alg_ch[0].as_oid()

        if alg_norm == "ed25519":
            if alg_oid != OID_ED25519 or len(alg_ch) != 1:
                raise ValueError(
                    f"SPKI AlgorithmIdentifier mismatch for ed25519: got OID {alg_oid} "
                    f"(params={len(alg_ch) - 1}), expected {OID_ED25519} with absent parameters"
                )
            if len(key_bits) != 32:
                raise ValueError(f"Ed25519 public key must be 32 bytes, got {len(key_bits)}")
        elif alg_norm == "ml-dsa-87":
            if alg_oid != OID_ML_DSA_87 or len(alg_ch) != 1:
                raise ValueError(
                    f"SPKI AlgorithmIdentifier mismatch for ml-dsa-87: got OID {alg_oid} "
                    f"(params={len(alg_ch) - 1}), expected {OID_ML_DSA_87} with absent parameters"
                )
            if len(key_bits) != 2592:
                raise ValueError(f"ML-DSA-87 public key must be 2592 bytes, got {len(key_bits)}")
        elif alg_norm == "ecdsa-p384":
            if alg_oid != OID_EC_PUBLIC_KEY or len(alg_ch) != 2:
                raise ValueError(
                    f"SPKI AlgorithmIdentifier mismatch for ecdsa-p384: got OID {alg_oid} "
                    f"(params={len(alg_ch) - 1}), expected {OID_EC_PUBLIC_KEY} + {OID_SECP384R1}"
                )
            if alg_ch[1].tag_class != 0 or alg_ch[1].constructed or alg_ch[1].tag != 0x06:
                raise ValueError("SPKI EC curve parameter is not a primitive OID")
            curve_oid = alg_ch[1].as_oid()
            if curve_oid != OID_SECP384R1:
                raise ValueError(
                    f"SPKI EC curve mismatch for ecdsa-p384: got {curve_oid}, expected {OID_SECP384R1}"
                )
            if len(key_bits) != 97 or key_bits[0] != 0x04:
                raise ValueError(
                    f"ECDSA P-384 public key must be 97-byte uncompressed point (0x04 || X || Y), "
                    f"got len={len(key_bits)}"
                )
    except DerError as exc:
        raise ValueError(f"Malformed SPKI DER for {alg_norm}: {exc}") from exc

    return der


def pubkey_sha384(pubkey_bytes: bytes) -> str:
    """Compute canonical 96-hex SHA-384 pin over canonical SPKI DER bytes.

    Both PEM and raw DER inputs are canonicalized to exact SPKI DER bytes before
    hashing so trust-store pins match boot-time binary SHA-384 pins byte-for-byte.
    """
    return hashlib.sha384(canonical_spki_der(pubkey_bytes)).hexdigest()


def pubkey_bytes_to_pem(pubkey_bytes: bytes) -> bytes:
    """Return canonical PEM-encoded SubjectPublicKeyInfo from PEM or DER bytes."""
    der = canonical_spki_der(pubkey_bytes)
    b64 = base64.encodebytes(der)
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
    """Operator-pinned release signing key (by full PEM/DER, 48-byte SHA-384 SPKI hash, or both)."""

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
    """Verify a classical (ed25519, ecdsa-p384) or FIPS 204 (ml-dsa-87) signature via OpenSSL.

    Strictly validates the public key's SPKI AlgorithmIdentifier OID (and curve OID / key
    length) against ``alg`` BEFORE invoking OpenSSL.
    """
    alg_norm = alg.lower()
    if alg_norm not in SUPPORTED_ALGS:
        return False
    if alg_norm == "ml-dsa-87" and not openssl_supports_ml_dsa_87():
        return False

    try:
        validated_der = validate_spki_for_algorithm(alg_norm, pubkey_pem)
    except ValueError:
        return False
    canonical_pem = pubkey_bytes_to_pem(validated_der)

    with tempfile.TemporaryDirectory(prefix="sep-manifest-verify-") as td:
        pub_path = os.path.join(td, "pub.pem")
        sig_path = os.path.join(td, "sig.bin")
        msg_path = os.path.join(td, "msg.bin")
        Path(pub_path).write_bytes(canonical_pem)
        Path(sig_path).write_bytes(signature)

        if alg_norm == "ecdsa-p384":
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

    Supports full PEM/DER keys AND vital-region-friendly 48-byte SHA-384 SPKI-DER pins
    (``pubkey_sha384`` / ``trusted_key_sha384`` / ``key_id_sha384``). Strictly validates
    SPKI AlgorithmIdentifier OIDs for any full key material and enforces 1-to-1 binding
    between ``(alg, pubkey_sha384)`` and ``key_id``.
    """
    out: Dict[Tuple[str, str], TrustedSigningKey] = {}
    seen_alg_hashes: set[Tuple[str, str]] = set()

    def _add(k: TrustedSigningKey) -> None:
        alg_norm = k.alg.lower()
        if alg_norm not in SUPPORTED_ALGS:
            raise ValueError(f"Unsupported signing key algorithm {k.alg!r} for key_id={k.key_id!r}")
        if not k.key_id:
            raise ValueError("Signing key_id must be non-empty")
        if k.pubkey_pem is None and k.pubkey_sha384 is None:
            raise ValueError(f"Trusted key {k.key_id!r} must specify pubkey_pem and/or pubkey_sha384")
        pin_hash: Optional[str] = None
        if k.pubkey_sha384 is not None:
            pin_hash = _validate_sha384_hex(k.pubkey_sha384, f"pubkey_sha384({k.key_id})")
        norm_pem: Optional[bytes] = None
        if k.pubkey_pem is not None:
            validated_der = validate_spki_for_algorithm(alg_norm, k.pubkey_pem)
            computed = hashlib.sha384(validated_der).hexdigest()
            if pin_hash is not None and not hmac.compare_digest(pin_hash, computed):
                raise ValueError(
                    f"Trusted key {k.key_id!r} pubkey_sha384 mismatch: declared {pin_hash} != computed {computed}"
                )
            pin_hash = computed
            norm_pem = pubkey_bytes_to_pem(validated_der)

        assert pin_hash is not None
        pair = (alg_norm, k.key_id)
        if pair in out:
            raise ValueError(f"Duplicate trusted signing key for {pair}")
        alg_hash = (alg_norm, pin_hash)
        if alg_hash in seen_alg_hashes:
            raise ValueError(f"Duplicate trusted signing key SHA-384 pin for {alg_norm}: {pin_hash}")
        seen_alg_hashes.add(alg_hash)
        out[pair] = TrustedSigningKey(
            key_id=k.key_id,
            alg=alg_norm,
            pubkey_pem=norm_pem,
            pubkey_sha384=pin_hash,
        )

    if isinstance(source, (Path, str)):
        p = Path(source)
        data = _json_loads_strict(p.read_text(encoding="utf-8"))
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

    Rejects duplicate JSON keys via strict ``object_pairs_hook`` when parsing JSON input.
    Returns ``(HybridManifest, canonical_bytes_to_verify)``.
    """
    if isinstance(raw, Path):
        doc = _json_loads_strict(raw.read_text(encoding="utf-8"))
    elif isinstance(raw, (bytes, bytearray)):
        doc = _json_loads_strict(bytes(raw).decode("utf-8"))
    elif isinstance(raw, str):
        doc = _json_loads_strict(raw)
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
        raw_sig = sig_obj.raw_signature()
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
    1. Manifest parses cleanly with no duplicate JSON keys, valid schema version, digests,
       and UTC validity window (``issued_at <= now < expires_at``).
    2. If ``require_channel`` is set, ``manifest.channel == require_channel``.
    3. Every signature entry resolves strictly to a pinned ``(alg, key_id)`` key in
       ``trusted_keys``; no spoofed ``key_id`` labels or duplicate keys across signature
       entries are permitted.
    4. Every signature's public key is validated against the exact SPKI ``AlgorithmIdentifier``
       OID for ``alg`` and its canonical SPKI-DER ``SHA-384`` matches the pinned hash BEFORE
       signature verification is attempted.
    5. Every signature entry verifies cleanly over the domain-separated canonical manifest
       bytes (no invalid signature is ignored).
    6. At least one pinned classical signature (``ed25519`` or ``ecdsa-p384``) AND at least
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

    pinned_by_alg: Dict[str, List[TrustedSigningKey]] = {}
    for tk in key_map.values():
        pinned_by_alg.setdefault(tk.alg, []).append(tk)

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
    seen_pub_hashes: set[str] = set()

    for sig in manifest.signatures.signatures:
        if sig.alg not in SUPPORTED_ALGS:
            errors.append(f"Unsupported signature algorithm {sig.alg!r} (key_id={sig.key_id!r})")
            continue

        raw_pub = sig.raw_public_key()
        tkey = key_map.get((sig.alg, sig.key_id))

        if raw_pub is not None:
            try:
                validated_der = validate_spki_for_algorithm(sig.alg, raw_pub)
            except ValueError as exc:
                errors.append(f"Invalid SPKI for {sig.alg}/{sig.key_id}: {exc}")
                continue
            actual_pub_hash = hashlib.sha384(validated_der).hexdigest()

            pinned_match: Optional[TrustedSigningKey] = None
            for cand in pinned_by_alg.get(sig.alg, []):
                if cand.pubkey_sha384 is not None and hmac.compare_digest(cand.pubkey_sha384, actual_pub_hash):
                    pinned_match = cand
                    break
            if pinned_match is None:
                errors.append(
                    f"Unpinned public key SHA-384 ({actual_pub_hash}) for {sig.alg}/{sig.key_id}"
                )
                continue
            if pinned_match.key_id != sig.key_id:
                errors.append(
                    f"Signature key_id mismatch for {sig.alg}: got {sig.key_id!r}, "
                    f"pinned key_id for SHA-384 {actual_pub_hash} is {pinned_match.key_id!r}"
                )
                continue
            if tkey is None or tkey.pubkey_sha384 is None or not hmac.compare_digest(tkey.pubkey_sha384, actual_pub_hash):
                errors.append(
                    f"Public key SHA-384 mismatch for {sig.alg}/{sig.key_id}: got {actual_pub_hash}"
                )
                continue
            if actual_pub_hash in seen_pub_hashes:
                errors.append(f"Duplicate signing public key SHA-384 ({actual_pub_hash}) across signature entries")
                continue
            seen_pub_hashes.add(actual_pub_hash)
            verify_pub_pem = pubkey_bytes_to_pem(validated_der)
        else:
            if tkey is None:
                errors.append(f"Untrusted signing key ({sig.alg}/{sig.key_id})")
                continue
            if tkey.pubkey_pem is None:
                errors.append(
                    f"Hash-pinned signing key ({sig.alg}/{sig.key_id}) requires public_key_b64 in signature record"
                )
                continue
            try:
                validated_der = validate_spki_for_algorithm(sig.alg, tkey.pubkey_pem)
            except ValueError as exc:
                errors.append(f"Invalid pinned SPKI for {sig.alg}/{sig.key_id}: {exc}")
                continue
            actual_pub_hash = hashlib.sha384(validated_der).hexdigest()
            if actual_pub_hash in seen_pub_hashes:
                errors.append(f"Duplicate signing public key SHA-384 ({actual_pub_hash}) across signature entries")
                continue
            seen_pub_hashes.add(actual_pub_hash)
            verify_pub_pem = pubkey_bytes_to_pem(validated_der)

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

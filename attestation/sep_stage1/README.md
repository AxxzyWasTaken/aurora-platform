# SEP Stage 1 Hardware Attestation Verifier & Interface

This package provides the standalone, zero-dependency Python verifier, hybrid post-quantum release-manifest schema, and machine-checked Tamarin Prover formal security model for **Stage 1 SEP DAK (`oska`) hardware remote attestation**.

It establishes the hardware root of trust underneath the downstream `TPM_GUEST` verifier (`../verifier.py`), binding a fresh server challenge and a specific hardware silicon identity (`ECID`) directly to the exact `LocalPolicy` (`TBPM`), `fuos.im4m` (`coih`), and approved Stage 1 Mach-O binary booted by the platform boot loader.

## 1. Architecture & Downstream Integration

```text
Operator-Pinned Root Trust Anchor (loaded at runtime via --trust-anchors)
  └─ Sub CA (Factory Sub CA3 or User Sub CA2; validity ALWAYS enforced)
       └─ Device Attestation Key cert (dcrt, P-384 DAK)
            ├── SIGNS oskBlob (ECDSA-SHA384 over PKA_DIGEST_SLOT_ORDER preimage):
            │     • [0] "ssca" || 0x000078d8_le (strict LE PKA flags)
            │     • [2] "sepi" || 48 B SEP measurement
            │     • [3] CHIP (u32 BE) || 8 B zero || ECID (u64 BE)
            │     • [4] ChipRev (1 B)
            │     • [8]/[9] AONSecurity (u32 LE) & mask (0xffffffff)
            │     • [6] "illb" || 48 B boot manifest hash
            │     • [7] "tbpm" || 48 B hardware-latched TBPM (reversed byte order)
            │     • [10] 16..48 B server nonce (0x00-padded to exact 48 B)
            ├── SIGNS aaBlob  (ECDSA-SHA256 over refkey_xy || "sks \0\0\0\0")
            └── Certified oskBlob.spki SIGNS outer Header v0 tbsRequest (ECDSA-SHA384)
                  │
                  ▼  TBPM == compute_tbpm(LocalPolicy IM4M)
            LocalPolicy IM4M (OIC-signed, bound to ECID)
              └─ MANP.coih == SHA-384(fuos.im4m)
                   └─ fuos.im4m (OIC-signed, bound to ECID)
                        └─ fuos.DGST == SHA-384(im4p_prefix || approved_stage1_macho || im4p_payp)
```

To link Stage 1 hardware attestation with the downstream `TPM_GUEST` verifier (`../verifier.py`), compare `result.details["local_policy"]["coih_sha256"]` (`SHA-256` over the raw `MANP.coih` bytes) against `policy.json`'s `stage1-coih-sha256` pin.

## 2. Wire Format & Formal Hardening Invariants

The verifier enforces all 7 formal hardening invariants against adversarial or malformed blobs:

1. **Domain separation (`"ssca"` vs `"sks "`):** `[0]` must be exactly 8 bytes; `oskBlob` requires prefix `b"ssca"` (`PKA_DOMAIN_PREFIX_OSK`) while `aaBlob`/`selfBlob` require `b"sks "` (`PKA_DOMAIN_PREFIX_SKS`). This blocks substituting a DAK-signed P-384 `aaBlob` as an `oskBlob`.
2. **Authoritative hardware blob only:** In Header v0, hardware measurements (`TBPM`, `ECID`, `CHIP`, `sepi`, `illb`, `AONSecurity`, slot `[10]` nonce) are extracted exclusively from `oskBlob` (never falling back to `aaBlob` or `selfBlob`). Header v3 is rejected for `dcrt`.
3. **Curve-selected digest & algorithm pinning:** Preimage digest algorithm is selected strictly by the attested blob's own SPKI curve (`SHA-384` for P-384, `SHA-256` for P-256). For `dcrt` (`oska_dak`), `blobVersion == 2`, `oskBlob` curve P-384, and `ecdsa-with-SHA384` on `oskBlob` and outer `tbsRequest` are pinned.
4. **Preimage injectivity (`PKA_DIGEST_SLOT_ORDER`):** Context tags `[0]..[14]` are concatenated in exact wire order `(0, 1, 2, 5, 3, 4, 8, 9, 6, 7, 10, 11, 12, 13, 14)` (not DER tag order). Duplicate or unknown context tags, bitmask-to-slot bijection mismatches (`PKA_FLAG_TO_SLOTS`), and any deviation from `PKA_FIXED_SLOT_LENGTHS` (closing 1-byte boundary-shifting attacks) are rejected.
5. **Strict little-endian PKA flags:** `[0][4:8]` is parsed strictly as little-endian `u32` (no big-endian heuristic); unknown flag bits are rejected and `OSK_REQUIRED_PKA_FLAGS` (`0x000078d8`) is mandatory for `dcrt`.
6. **Header v0 cross-checks:** `meta[8] == oskBlob[6]` (`illb`), `meta[9] == oskBlob[7]` (`tbpm`), `meta[13] == SHA-256(cert_leaf_pub_raw)` (`aaPubDigest`), `aaBlob.spki_der == selfBlob.spki_der`, and `oskBlob[9] == 0xffffffff` (AONSecurity mask).
7. **Nonce entropy floor & zero-padding:** Caller nonces must be `16..48` bytes, match `meta[1]`, and match hardware slot `[10]` exact 48-byte zero-padded representation.
8. **Canonical `TBPM` calculation:** `compute_tbpm_from_manp_entries` hashes each `MANP` entry's inner SEQUENCE TLV bytes with SHA-384, substituting the 4-byte little-endian tag value for the 8 volatile `manx` tags (`BNCH`, `ECID`, `lpnh`, `ronh`, `rpnh`, `snon`, `snuf`, `srvn`).

## 3. Trust-Anchor Configuration (Zero Embedded Root Keys)

No proprietary root certificate bytes or SPKIs are committed in this repository. Operators supply pinned root trust anchors at runtime via `--trust-anchors <dir-or-json>` (CLI) or `trust_anchors=...` (Python API). Client-supplied self-signed roots are **never** trusted, and verification **fails closed** (`REJECT_UNTRUSTED_CERT_CHAIN`) if no trust anchors are configured.

### Directory Layout

Place pinned root SPKI or X.509 certificate files (`.pem` or `.der`) named after their anchor IDs:

```text
/etc/aurora-attestation/trust-anchors/
  baa_user_root_ca.pem       # SPKI PEM or X.509 cert PEM/DER for dcrt & OIC chains
  baa_system_root_ca.pem     # Optional secondary root for system dcrt chains
  sep_root_ca.pem            # Optional root for ucrt chains
```

### JSON Bundle Format (`trust-anchors.json`)

```json
{
  "roots": {
    "baa_user_root_ca": {
      "name": "Device Attestation User Root CA",
      "spki_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
      "skid": "<optional 40-hex SHA-1 SKID verified on load>"
    },
    "sep_root_ca": {
      "name": "SEP Root CA",
      "path": "sep_root_ca.pem"
    }
  }
}
```

Supported entry fields: `spki_pem`, `spki_der_hex`, `spki_der_b64`, `cert_pem`, `cert_der_b64`, `cert_der_hex`, or `path` (relative to the JSON file). If `skid` is present, it is checked against `SHA-1(uncompressed_point)` on load.

### Device Binding Modes & Certificate Expiry Policy

- **Factory `dcrt` (`factory_cert_and_oskblob_ecid`):** ECID appears in the device certificate and MUST match both DAK-signed `oskBlob[3]` and `LocalPolicy.ECID`. Verifies with strict `allow_expired_leaf=False`.
- **Online-BAA `dcrt` (`online_baa_dak_oskblob_ecid`):** Certificate CN equals `SHA-256(97 B uncompressed DAK public key)` with no ECID in CN; hardware ECID is cryptographically bound via DAK-signed `oskBlob[3]` and cross-checked against `LocalPolicy.ECID` and `expected_ecid`.
- **Leaf vs Sub CA expiry:** Intermediate Sub CA validity is **always** strictly enforced. Leaf expiry on persisted install-time OIC certificates can be controlled independently via `allow_expired_oic_leaf` while keeping `dcrt` strict (`allow_expired_leaf=False`).

## 4. Python API & JSON Output Schema

```python
from pathlib import Path
from sep_stage1 import Verdict, load_trust_anchors, verify_stage1_attestation

anchors = load_trust_anchors(Path("/etc/aurora-attestation/trust-anchors"))
result = verify_stage1_attestation(
    device_cert_chain_ders=dcrt_chain_ders,
    device_cert_kind="dcrt",
    attestation_der=oska_dak_bytes,
    expected_nonce=server_nonce_32b,
    local_policy_im4m=local_policy_bytes,
    trust_anchors=anchors,
    fuos_im4m=fuos_im4m_bytes,
    im4p_prefix=im4p_prefix_bytes,
    approved_stage1_macho=approved_stage1_bytes,
    im4p_payp=im4p_payp_bytes,
    expected_ecid=enrolled_ecid,
    allow_expired_leaf=False,
    allow_expired_oic_leaf=True,
)
assert result.accepted and result.verdict == Verdict.ACCEPT
```

`result.to_dict()` emits a stable JSON structure:

```json
{
  "accepted": true,
  "verdict": "ACCEPT",
  "gates": {
    "authenticity": true,
    "freshness": true,
    "provenance": true,
    "non_forgeability": true,
    "discrimination": true
  },
  "errors": [],
  "warnings": [],
  "details": {
    "device_cert": {
      "kind": "dcrt",
      "pinned_root": "baa_user_root_ca",
      "cert_binding_mode": "factory_cert_and_oskblob_ecid",
      "bound_ecid": "0x1020304050607",
      "spki_sha256": "..."
    },
    "local_policy": {
      "tbpm_computed": "<96 hex SHA-384>",
      "coih": "<96 hex SHA-384>",
      "coih_sha256": "<64 hex SHA-256 matching policy.json stage1-coih-sha256>",
      "ecid": "0x1020304050607",
      "chip": "0x9001",
      "bord": "0x10"
    },
    "attestation": {
      "header_version": 0,
      "ecdsa_signatures": {
        "osk_blob_by_cert_leaf": true,
        "aa_blob_by_cert_leaf": true,
        "self_blob_by_self_spki": true,
        "outer_tbs_by_osk_spki": true,
        "all_present_verified": true
      },
      "hardware_measurements": {
        "tbpm_hex": "...",
        "chip": "0x9001",
        "ecid": "0x1020304050607",
        "aon_security_hex": "0x0800002f",
        "aon_security_mask_hex": "0xffffffff",
        "custom_os_code": true
      }
    }
  }
}
```

## 5. Five Verification Gates & 2x2 Gate 5 Discrimination Matrix

| Gate | Requirement | Reject Verdicts |
| --- | --- | --- |
| **1. `authenticity`** | Device cert chain anchors at configured pinned root; DAK signs `oskBlob` (`"ssca"`) + `aaBlob` (`"sks "`); `selfBlob` self-signs; certified `oskBlob.spki` signs outer `tbsRequest`. Never accepts an uncertified OSK. | `REJECT_UNTRUSTED_CERT_CHAIN`, `REJECT_UNCERTIFIED_OSK_CHAIN_BREAK`, `REJECT_SIGNATURE_INVALID` |
| **2. `freshness`** | Server single-use nonce (`16..48 B`) matches both `meta[1]` and DAK-signed hardware PKA slot `[10]` (exact 48 B zero-padded). | `REJECT_NONCE_MISMATCH` |
| **3. `provenance`** | OIC-signed `LocalPolicy` verifies under pinned root, device `ECID`/`CHIP`/`BORD` match across all artifacts, and recomputed `TBPM(LocalPolicy)` equals hardware-signed `oskBlob[7]` (`TBPM`). | `REJECT_LOCAL_POLICY_INVALID`, `REJECT_TBPM_MISMATCH`, `REJECT_DEVICE_BINDING_MISMATCH` |
| **4. `non_forgeability`** | Signing key class passed non-oracle gate (`osks` refusal & tampered-`d` invariance). *Scope note: live `osks` refusal and tampered-`d` invariance provide strong experimental evidence against the tested vectors, not an exhaustive proof over every possible opaque firmware operation.* | `REJECT_ORACLE_FORGEABLE` |
| **5. `discrimination`** | `LocalPolicy.coih == SHA-384(fuos.im4m)` and `fuos.DGST == SHA-384(im4p_prefix || approved_stage1_macho || im4p_payp)` (or `LocalPolicy.coih == expected_coih`). Fails closed if neither is supplied. | `REJECT_UNAPPROVED_STAGE1`, `REJECT_LOCAL_POLICY_INVALID` |

### 2x2 Gate 5 Discrimination Matrix

| Booted Stage 1 (Hardware-Latched `TBPM`) | Submitted `LocalPolicy` / `fuos.im4m` | Required Verdict |
| --- | --- | --- |
| Official approved Stage 1 | Official `LocalPolicy` | **`ACCEPT`** (all 5 gates pass) |
| Modified locally authorized Stage 1 | Modified `LocalPolicy` | **`REJECT_UNAPPROVED_STAGE1`** (Gate 5 fails) |
| Modified locally authorized Stage 1 | Official `LocalPolicy` (substitution) | **`REJECT_TBPM_MISMATCH`** (Gate 3 fails) |
| Official approved Stage 1 | Modified `LocalPolicy` | **`REJECT_TBPM_MISMATCH`** (Gate 3 fails) |

## 6. Hybrid Post-Quantum Release Manifest & Transport Spec

Stage 1 release metadata (`manifest.py`) and attestation transport adopt **hybrid post-quantum security from day one** (strict classical `AND` FIPS 204/203 PQ):

### 6.1 Release Manifest Schema (`aurora-stage1-manifest-v1`) & Vital-Region SHA-384 Key Pinning

Because constrained boot-time vital regions have tight space budgets (where embedding raw ~2.6 KiB `ML-DSA-87` public keys is impractical), the boot-time / verifier trust store pins trusted keys by their **48-byte `SHA-384` hash** (`pubkey_sha384` / `trusted_key_sha384`), while each signature record carries the full public key (`public_key_b64`) alongside explicit `alg`, `sig_b64`, and optional `record_size` (`<= 8192` bytes for 8 KiB binary boot-time signature records):

```json
{
  "schema_version": "aurora-stage1-manifest-v1",
  "channel": "stable",
  "release_id": "stage1-2026.12.15-rc1",
  "stage1_sha384": "<96 lowercase hex SHA-384 of official Stage 1 Mach-O>",
  "approved_coih_sha384": "<optional 96 lowercase hex SHA-384 LocalPolicy.coih>",
  "approved_im4p_sha384": "<optional 96 lowercase hex SHA-384 fuos.DGST>",
  "issued_at": "2026-12-15T00:00:00Z",
  "expires_at": "2027-01-15T00:00:00Z",
  "signatures": [
    {
      "alg": "ed25519",
      "key_id": "release-ed25519-01",
      "public_key_b64": "<base64 SPKI DER or PEM public key>",
      "sig_b64": "<base64 classical signature>",
      "record_size": 256
    },
    {
      "alg": "ml-dsa-87",
      "key_id": "release-mldsa87-01",
      "public_key_b64": "<base64 ML-DSA-87 public key (~2.6 KiB)>",
      "sig_b64": "<base64 FIPS 204 ML-DSA-87 signature (4627 B)>",
      "record_size": 7680
    }
  ]
}
```

- **Key-pinning & SPKI OID verification (fail closed BEFORE signature check):** Both PEM and DER public keys are canonicalized to raw SPKI DER bytes before computing `SHA-384` pins (`pubkey_sha384`), ensuring Python trust stores match boot-time binary pins byte-for-byte. Every public key's SPKI `AlgorithmIdentifier` OID (and curve OID / key length) is strictly verified against `alg` (`ed25519` = `1.3.101.112`, `ml-dsa-87` = `2.16.840.1.101.3.4.3.19`, `ecdsa-p384` = `1.2.840.10045.2.1` + `1.3.132.0.34`) before calling OpenSSL or any custom verifier callback. Spoofed `key_id` labels, duplicate keys across signature entries, duplicate JSON keys, and unpinned self-consistent keypairs all fail closed immediately.
- **Boot-time record size bound:** Optional `record_size` must satisfy `len(raw_sig) + len(raw_pub) <= record_size <= 8192` (`MAX_BOOT_SIGNATURE_RECORD_BYTES`). Use raw DER SPKI bytes inside `public_key_b64` (avoiding double-base64 PEM inflation) so `ML-DSA-87` (`2,614 B` SPKI DER + `4,627 B` signature = `7,241 B`) fits within the `8 KiB` boot-time record ceiling with headroom for record framing.
- **Canonical signing preimage:** `b"aurora-stage1-manifest-v1\n"` concatenated with compact sorted-key ASCII JSON (`separators=(",", ":")`, `sort_keys=True`, `ensure_ascii=True`) of all fields except `"signatures"`.
- **Strict `AND` policy (`verify_hybrid_manifest`):** Verification fails closed unless **both** at least one pinned classical signature (`ed25519` or `ecdsa-p384`) **and** at least one pinned FIPS 204 post-quantum signature (`ml-dsa-87`) verify cleanly within `[issued_at, expires_at)`. Any invalid or untrusted signature entry fails verification immediately.
- **Algorithm-agile backend:** Uses system OpenSSL natively for `ed25519`, `ecdsa-p384`, and (on OpenSSL 3.5+) FIPS 204 `ml-dsa-87`, and accepts a `verifiers={"ml-dsa-87": fn}` callback for HSMs, external PQ libraries, or OpenSSL 3.0 runtimes. Fails closed if OpenSSL lacks `ML-DSA-87` and no PQ callback is supplied.

### 6.2 Hybrid PQ Attestation Transport (`ML-KEM-1024 + X25519`)

To protect `dcrt` certificates, `ECID`s, and boot measurements against harvest-now-decrypt-later (HNDL) interception on the wire:

- **Transport channel:** Terminate challenge/response RPCs over hybrid PQ TLS 1.3 (`X25519MLKEM1024` / `X25519MLKEM768` per NIST FIPS 203) or an application-layer hybrid HPKE envelope (`ML-KEM-1024 + X25519` KEM + `HKDF-SHA384` + `AES-256-GCM`).
- **Phase 1 downstream Attestation Key roadmap:** While SEP hardware DAK (`dcrt`) is fixed to ECDSA P-384 in ROM/hardware, Phase 1 binds the downstream Stage 2 -> U-Boot -> UKI -> IMA quote chain to hardware-attested Stage 1 via an EL2/monitor-isolated **hybrid PQ Attestation Key (`ML-DSA-87` FIPS 204 + `ECDSA P-384`)** whose public key digest is bound into the Stage 1 hardware attestation session.

## 7. Formal Security Proof & Local Tests

- **Machine-checked formal proof:** See [`formal/FORMAL_PROOF.md`](formal/FORMAL_PROOF.md) for the Tamarin Prover Dolev-Yao model (`7/7` lemmas verified, `0` warnings, `3/3` negative mutation sanity checks falsified with explicit attack traces, and explicit 7-axiom TCB boundary).
- **Run tests (zero external Python deps):**
  ```bash
  cd attestation
  python3 -m unittest sep_stage1.test_verifier -v
  ```
- **CLI offline verification:**
  ```bash
  python3 attestation/sep_stage1/verifier.py verify \
    --trust-anchors /path/to/trust-anchors \
    --cert /path/to/dcrt.der --cert-kind dcrt \
    --attest /path/to/oska_dak.bin \
    --nonce-hex <hex> \
    --lpol /path/to/local_policy.im4m \
    --fuos /path/to/fuos.im4m \
    --im4p-prefix /path/to/im4p_prefix.bin \
    --stage1 /path/to/stage1.macho \
    --allow-expired-oic-leaf
  ```

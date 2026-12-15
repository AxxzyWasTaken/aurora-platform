# Machine-Checked Formal Security Proof — SEP `DAK` (`oska`) Stage 1 Remote Attestation Protocol

**Model:** [`aurora_sep_stage1_attest.spthy`](aurora_sep_stage1_attest.spthy)  
**Negative Mutation Sanity Checks:** [`negative_check_no_tbpm.spthy`](negative_check_no_tbpm.spthy), [`negative_check_uncertified_osk.spthy`](negative_check_uncertified_osk.spthy), [`negative_check_no_domain_sep.spthy`](negative_check_no_domain_sep.spthy)  
**Prover:** Tamarin Prover `1.12.0` (Maude `3.5.1`, symbolic Dolev-Yao multiset-rewriting model)  
**Status:** **ALL 7 LEMMAS VERIFIED** (`All wellformedness checks were successful.`, 0 warnings) + **ALL 3 NEGATIVE MUTATION CHECKS AUTOMATICALLY FALSIFIED WITH EXPLICIT ATTACK TRACES**

---

## 1. Verbatim Tamarin Prover Verification Output

### 1.1 Main Protocol Proof (`aurora_sep_stage1_attest.spthy`)

Command:
```bash
LANG=C.UTF-8 LC_ALL=C.UTF-8 MAUDE_LIB=/usr/share/maude \
  tamarin-prover --derivcheck-timeout=60 --prove aurora_sep_stage1_attest.spthy
```

Verbatim summary:
```text
/* All wellformedness checks were successful. */

==============================================================================
summary of summaries:

analyzed: aurora_sep_stage1_attest.spthy

  executability (exists-trace): verified (31 steps)
  executability_gate5_case3_threat_reachable (exists-trace): verified (14 steps)
  executability_cross_device_and_oracle_reachable (exists-trace): verified (11 steps)
  injective_stage1_authenticity (all-traces): verified (48 steps)
  anti_substitution_gate5_case3 (all-traces): verified (38 steps)
  cross_device_isolation (all-traces): verified (45 steps)
  aa_blob_oracle_non_forgeability (all-traces): verified (38 steps)

==============================================================================
```

### 1.2 Negative Sanity Checks (Mutation Testing — Automatic Attack Discovery)

To verify that the symbolic model is **sensitive** and does not pass vacuously, three single-point mutations derived from `aurora_sep_stage1_attest.spthy` were checked with `tamarin-prover --prove` with zero changes to the lemmas:

| Mutation File | Single-Point Defect Injected | `injective_stage1_authenticity` | `anti_substitution_gate5_case3` | `cross_device_isolation` | `aa_blob_oracle_non_forgeability` |
| --- | --- | --- | --- | --- | --- |
| [`negative_check_no_tbpm.spthy`](negative_check_no_tbpm.spthy) | Omit `Eq(tbpm_hw, h_tbpm(coih, policy_meta))` in `Verifier_Step2a_Verify_LocalPolicy` | **`falsified - found trace (28 steps)`** | **`falsified - found trace (27 steps)`** | **`falsified - found trace (34 steps)`** | `verified (38 steps)`* |
| [`negative_check_uncertified_osk.spthy`](negative_check_uncertified_osk.spthy) | Omit `Eq(verify(osk_sig, osk_tbs, pk_dak), true)` in `Verifier_Step1b_Verify_OSKBlob` (accepts uncertified OSK) | **`falsified - found trace (27 steps)`** | **`falsified - found trace (26 steps)`** | **`falsified - found trace (33 steps)`** | **`falsified - found trace (26 steps)`** |
| [`negative_check_no_domain_sep.spthy`](negative_check_no_domain_sep.spthy) | Collide `SEP_AABlob_Oracle` tag `'sks '` -> `'ssca'` (removes domain separation between `aaBlob` and `oskBlob`) | **`falsified - found trace (29 steps)`** | **`falsified - found trace (29 steps)`** | **`falsified - found trace (36 steps)`** | **`falsified - found trace (28 steps)`** |

*\*In `negative_check_no_tbpm.spthy`, `oskBlob` is still verified under DAK, so `aa_blob_oracle_non_forgeability` still holds while Gate 5 Case 3 substitution succeeds (`anti_substitution_gate5_case3` falsified in 27 steps).*

Verbatim mutation summaries (`All wellformedness checks were successful.` on all three):
```text
analyzed: negative_check_no_tbpm.spthy
  executability (exists-trace): verified (32 steps)
  executability_gate5_case3_threat_reachable (exists-trace): verified (14 steps)
  executability_cross_device_and_oracle_reachable (exists-trace): verified (11 steps)
  injective_stage1_authenticity (all-traces): falsified - found trace (28 steps)
  anti_substitution_gate5_case3 (all-traces): falsified - found trace (27 steps)
  cross_device_isolation (all-traces): falsified - found trace (34 steps)
  aa_blob_oracle_non_forgeability (all-traces): verified (38 steps)

analyzed: negative_check_uncertified_osk.spthy
  executability (exists-trace): verified (31 steps)
  executability_gate5_case3_threat_reachable (exists-trace): verified (14 steps)
  executability_cross_device_and_oracle_reachable (exists-trace): verified (11 steps)
  injective_stage1_authenticity (all-traces): falsified - found trace (27 steps)
  anti_substitution_gate5_case3 (all-traces): falsified - found trace (26 steps)
  cross_device_isolation (all-traces): falsified - found trace (33 steps)
  aa_blob_oracle_non_forgeability (all-traces): falsified - found trace (26 steps)

analyzed: negative_check_no_domain_sep.spthy
  executability (exists-trace): verified (32 steps)
  executability_gate5_case3_threat_reachable (exists-trace): verified (14 steps)
  executability_cross_device_and_oracle_reachable (exists-trace): verified (11 steps)
  injective_stage1_authenticity (all-traces): falsified - found trace (29 steps)
  anti_substitution_gate5_case3 (all-traces): falsified - found trace (29 steps)
  cross_device_isolation (all-traces): falsified - found trace (36 steps)
  aa_blob_oracle_non_forgeability (all-traces): falsified - found trace (28 steps)
```

---

## 2. Formal Threat Model & Adversary Capabilities

The Tamarin model analyzes the protocol under a **Compromised Application Processor (AP) + Full Dolev-Yao Network Adversary** with all of the following capabilities:

1. **Full Dolev-Yao Network Control:** The adversary intercepts, replays, reorders, splices, drops, and fabricates arbitrary messages between any number of devices and the Remote Verifier, and can generate arbitrary self-signed Root CAs, Sub CAs, leaf certificates, OSK keypairs, and refkeys.
2. **Arbitrary Local Stage 1 Policy Authorization (`Authorize_Local_Stage1`):** On *any* enrolled device `$ecid`, the adversary can locally authorize OIK-signed `LocalPolicy` + `fuos.im4m` manifests for **both** Official Stage 1 (`official_s1`) **and** arbitrarily many modified Stage 1 binaries (`mod_s1 != official_s1`). All resulting manifests and signatures are emitted to `Out(...)`, reflecting unencrypted preboot storage with multiple volume groups.
3. **Gate 5 Case 3 Substitution Capability:** Proven reachable by `executability_gate5_case3_threat_reachable (14 steps)` — the adversary simultaneously holds genuine OIC-signed Official `LocalPolicy` + `fuos.im4m` + Official Stage 1 bytes while booting a distinct modified locally authorized Stage 1 on the same device `$ecid`.
4. **Multi-Device / Cross-Device Collusion:** Proven reachable by `executability_cross_device_and_oracle_reachable (11 steps)` — the adversary can enroll/compromise a second physical device `$ecid2 != $ecid1` running genuine Official Stage 1 and forward `$ecid1`'s server challenge `~nonce` to `$ecid2`'s SEP.
5. **Unrestricted `oska_dak` & `aaBlob` (`'sks '`) Oracle Access:** The compromised AP can invoke `SEP_OSKA_DAK_Sign` arbitrarily many times with attacker-chosen `nonce`, `refkey_pub`, and bogus `tampered_d` blobs, AND can invoke `SEP_AABlob_Oracle` arbitrarily many times to obtain `DAK` signatures over `<'sks ', refkey_pub>` for arbitrary attacker-chosen terms `refkey_pub`.
6. **Full Visibility of Boot Telemetry:** `tbpm`, `sepi`, `aon`, `illb`, `pk(~sk_osk)`, `dcrt`, and `OIC` are all published to `Out(...)`.

---

## 3. Explicit TCB Axioms (Zero Hidden Assumptions)

Because SEP firmware is opaque and hardware-encrypted, this symbolic proof does **not** claim to formally verify proprietary SEP firmware binaries. Instead, it proves that **the Stage 1 remote attestation protocol is cryptographically sound if and only if the following explicit TCB axioms hold**:

| # | TCB Axiom | Modeled As | Scope / Grounding |
| --- | --- | --- | --- |
| **A1** | **Pinned PKI Root & Sub CA Key Secrecy** | `~sk_root`, `~sk_subca_dcrt`, and `~sk_subca_oic` are uncompromised CA keys; `dcrt` binds the DAK key to genuine silicon `ECID` (either directly in the factory cert or via DAK-signed hardware slot `[3]` for online-BAA certs). | Operator-configured trust anchors loaded via `--trust-anchors`; client-supplied roots are never trusted. |
| **A2** | **SEP Private Key Hardware Isolation** | Per-device `~sk_dak` (DAK), `~sk_oik` (OIK), and per-boot `~sk_osk` (OSK) never leave SEP hardware (`Out(...)` never emits private keys). | Hardware SEP security boundary. |
| **A3** | **Platform Verified Boot & Write-Once Hardware Latches** | `BootLoader_Verify_Fuos` + `BootLoader_Hardware_Boot` verify `fuos.im4m` + `LocalPolicy` + `IM4P(stage1)` under OIK, compute `TBPM = h_tbpm(coih, policy_meta)`, and hardware-lock `TBPM`, boot manifest hash, and security flags before jumping to Stage 1 (`PowerOn($ecid)` linear per boot). | Stage 0 verified boot hardware-latch invariant. |
| **A4** | **SEP `oska_dak` Hardware Provenance (No AP Measurement Spoofing)** | `SEP_OSKA_DAK_Sign` populates `oskBlob` slots (`sepi`, `ecid`, `aon`, `illb`, `tbpm`) **strictly** from `!HwBootLatch` and ignores caller-supplied `tampered_d`. | Experimental `tampered_d` invariance confirms the tested attack leaves `TBPM` bit-for-bit unchanged; invariance across all possible opaque SEP operations remains an explicit TCB axiom. |
| **A5** | **DAK Non-Oracle & Domain Separation** | `~sk_dak` signs **only** `oskBlob` (`<'ssca', osk_body(...)>`) and `aaBlob` (`<'sks ', refkey_pub>`), with distinct domain prefixes and no arbitrary raw signing oracle (`osks` refused). | Live `osks` refusal and wire-format domain prefixes (`"ssca"` vs `"sks "`, P-384/SHA-384 vs P-256/SHA-256) support this axiom; absence of undocumented signing opcodes in opaque firmware remains an explicit TCB axiom. |
| **A6** | **Cryptographic Idealization (Dolev-Yao)** | ECDSA (P-384/SHA-384 & P-256/SHA-256) is EUF-CMA unforgeable (`builtins: signing`), and SHA-384 (`h`, `h_tbpm`, `h_im4p`) is collision-resistant (`builtins: hashing` + free constructors). | Standard symbolic cryptography idealization. |
| **A7** | **Stage 1 -> Downstream Chain (Scope Boundary)** | This proof terminates at **`BootedStage1(ecid, stage1)`** (hardware-verified Stage 1 Mach-O). Security of Stage 2, U-Boot, UKI, and Linux kernel depends on the approved Official Stage 1 binary enforcing its pinned downstream policy. | Scope boundary by design: Stage 1 hardware verification anchors the downstream `TPM_GUEST` verifier (`../../verifier.py`). |

---

## 4. Lemma-to-Code Traceability Matrix

| Verified Tamarin Lemma | Security Property Proven | Enforcing Code in [`../verifier.py`](../verifier.py) | Corresponding Tests in [`../test_verifier.py`](../test_verifier.py) |
| --- | --- | --- | --- |
| **`executability`** *(verified, 31 steps)* | Honest Official Stage 1 boot + fresh challenge + `oska_dak` response is accepted (non-vacuous). | Full `verify_stage1_attestation` pipeline (Steps A–H). | `test_verdict_1_accept_official_stage1`, `test_matrix_cell_1_booted_official_submitted_official_accept`, `test_online_baa_dcrt_binding_accepts_and_checks_cn`. |
| **`injective_stage1_authenticity`** *(verified, 48 steps)* | Every `VerifierAccept(ecid, stage1, nonce)` guarantees `BootedStage1(ecid, stage1)` at `#b`, `ChallengeIssued(ecid, nonce)` at `#c`, `SEPSignOSKA(ecid, tbpm, nonce, osk_pub)` at `#s` with `#b < #s`, `#c < #s`, `#s < #v`, and strict single-use `nonce`. | **Step A** `verify_x509_chain` against runtime `trust_anchors`; **Step B** full DAK->`oskBlob`->`outer` & DAK->`aaBlob` ECDSA verification + fail-closed `REJECT_UNCERTIFIED_OSK_CHAIN_BREAK`; **Step C** `16..48 B` nonce & 48 B zero-padded slot `[10]`; **Step E/G/H** OIC + `TBPM` + `fuos.im4m` + `IM4P`. | `test_verdict_4_reject_wrong_nonce_replay`, `test_verdict_5_reject_self_signed_attacker_root`, `test_hard_gate_rejects_uncertified_osk_signing_tbpm`, `test_hard_gate_rejects_certified_leaf_signing_outer_over_uncertified_osk`, `test_tampered_byte_in_oskblob_or_meta_rejected`, `test_invariant_7_nonce_entropy_floor_and_48b_slot10_zero_padding`. |
| **`anti_substitution_gate5_case3`** *(verified, 38 steps)* | If `ecid` booted only modified locally authorized Stage 1 (`s != official_stage1`), Verifier **never** accepts `(ecid, official_stage1, nonce)` — even when the adversary holds genuine OIC-signed Official `LocalPolicy` + `fuos.im4m` + Official Stage 1 bytes. | **Step E** `compute_tbpm_from_manp_entries` + `att.tbpm_bytes != lpol.tbpm`; **Step G/H** `SHA-384(fuos.im4m) == LocalPolicy.coih` + `verify_im4p_stage1_digest`. | `test_verdict_2_reject_modified_locally_authorized_stage1`, `test_verdict_3_reject_replayed_local_policy`, `test_matrix_cell_2_*`, `test_matrix_cell_3_booted_modified_submitted_official_reject_tbpm_mismatch`, `test_matrix_cell_4_*`. |
| **`cross_device_isolation`** *(verified, 45 steps)* | Genuine attestations from another physical device `ecid2 != ecid1` running Official Stage 1 (even over `ecid1`'s exact `nonce`) can **never** yield `VerifierAccept(ecid1, official_stage1, nonce)`. | **Step F** cross-artifact `ECID`/`CHIP`/`BORD` consistency across device cert (factory or online-BAA CN check), DAK-signed `oskBlob` slot `[3]`, `LocalPolicy`, `OIC`, `fuos.im4m`, and `expected_ecid`. | `test_verdict_6_reject_genuine_attestation_from_another_device`, `test_cross_device_isolation_both_ways_factory_vs_online_baa`. |
| **`aa_blob_oracle_non_forgeability`** *(verified, 38 steps)* | Arbitrary adversary calls to `aaBlob` (`'sks '`) signing under DAK can **never** forge an accepted `oskBlob` (`'ssca'`); every accepted attestation originates from a genuine `SEP_OSKA_DAK_Sign` reading `!HwBootLatch`. | **Step B** `_validate_attest_blob_structure` (`"ssca"` vs `"sks "` prefix, `PKA_FLAG_TO_SLOTS` bijection, `PKA_FIXED_SLOT_LENGTHS`, strict LE `pka_flags`), `build_attest_blob_preimage` (`PKA_DIGEST_SLOT_ORDER` + curve-selected SHA-384/SHA-256), `oskBlob`-only hardware extraction, and **Step D** `osks_oracle_confirmed_safe` gate. | `test_invariant_1_domain_prefix_blocks_p384_aablob_as_oskblob_substitution`, `test_invariant_2_hw_measurements_exclusively_from_osk_blob`, `test_invariant_3_curve_alg_and_version_pinning_for_oska_dak`, `test_invariant_4_preimage_injectivity_and_boundary_shifting_rejected`, `test_invariant_5_strictly_little_endian_pka_flags`, `test_invariant_6_header_v0_cross_checks_and_aon_audit`, `test_gate_4_rejects_when_osks_oracle_not_safe`. |

---

## 5. Reproducibility

With Tamarin Prover (`1.12.0`+) and Maude (`3.5.1`+) installed:

```bash
export LANG=C.UTF-8 LC_ALL=C.UTF-8 MAUDE_LIB=/usr/share/maude
tamarin-prover --derivcheck-timeout=60 --prove aurora_sep_stage1_attest.spthy
tamarin-prover --derivcheck-timeout=60 --prove negative_check_no_tbpm.spthy
tamarin-prover --derivcheck-timeout=60 --prove negative_check_uncertified_osk.spthy
tamarin-prover --derivcheck-timeout=60 --prove negative_check_no_domain_sep.spthy
```

# KAT Provenance — `tpt-crypto-hash`

Generated: 2026-08-29

The known-answer vectors for this crate are embedded as hex literals in
[`../kat.rs`](../kat.rs) (small, fixed set) rather than as a JSON corpus. Each
group is transcribed verbatim from the published source below and cross-checked
against an independent reference implementation while wiring up the tests.

| Test fn | Primitive(s) | Source | Notes |
|---------|--------------|--------|-------|
| `sha2_empty`, `sha2_abc` | SHA-224/256/384/512, SHA-512/256, SHA-512/224 | FIPS 180-4 / NIST CAVP | `""` and `"abc"` digests |
| `sha3_empty`, `sha3_abc` | SHA3-224/256/384/512 | FIPS 202 / NIST CAVP | `""` and `"abc"` digests |
| `shake_empty`, `shake_abc_64` | SHAKE128/256 | FIPS 202 / NIST CAVP | 32- and 64-byte squeezes |
| `blake2b_kat` | BLAKE2b (unkeyed + keyed) | RFC 7693 §B and the BLAKE2 reference test suite | keyed vectors verified against a from-spec Python reference |
| `blake3_kat` | BLAKE3 (unkeyed + keyed) | official BLAKE3 `test_vectors.json` (input lengths 0 and 3) | verified against a from-spec Python reference |
| `hmac_kat` | HMAC-SHA-256 | RFC 4231 test case 1 | plus one self-consistency vector |
| `hkdf_kat` | HKDF-SHA-256 | RFC 5869 test case 1 | 42-byte OKM |
| `cshake_kat` | cSHAKE128 | NIST SP 800-185 Sample #1 (`S = "Email Signature"`) | |
| `kmac_kat` | KMAC128 | NIST SP 800-185 Sample #1 (`K = 0x40..0x5F`, `L = 256`) | standard (non-XOF) KMAC |
| `k12_kat` | KangarooTwelve | RFC 9861 | `(M="", C="")` and `(M=0xFF, C=ptn(41))` |

## Pending

- NIST CAVP long-message / Monte-Carlo vectors for SHA-2 / SHA-3.
- RFC 7693 keyed BLAKE2b full vector file; additional BLAKE3 / K12 lengths.


# HMAC-DRBG KAT vectors — PROVENANCE

## `hmac_drbg_acvp.txt` — NIST ACVP (SP 800-90A), 16-record extract (SUPERSEDED)

- Source: <https://github.com/usnistgov/ACVP-Server>
  `gen-val/json-files/hmacDRBG-SP800-90Ar1` (prompt + expectedResults),
  downloaded 2026-10-03. NIST material, public domain.
- Distillation: the four SHA2-256 groups (tgIds 5/6 prediction-resistance,
  27/28 non-PR), first 4 tests of each — 16 records (`entropy`/`nonce`/
  `pers` + the ordered `opN_(reseed|generate)` list + `returned`).
- ACVP flow semantics (pinned empirically against the expected results —
  see `tests/drbg_kat.rs`): PR groups reseed with `(op.entropy, op.ai)`
  before every Generate and the Generate call itself takes NO additional
  input; non-PR groups reseed once from the explicit `reSeed` op and every
  Generate carries its OWN `op.ai`; `returned` is the LAST Generate's full
  `ret_len` output.

**Result (2026-10-03):** all 16 records pass with no implementation
changes — the first CAVP-grade cross-check of `HmacDrbg` (the crate's
previous `tests/drbg.rs` only pinned behavioural properties).

Checksums (sha256, relative to `crates/tpt-crypto-hash/tests/kat/`): the 16-record
extract below is superseded by the full corpus; its checksum row was removed (2026-12-22).
See the next section for the current `hmac_drbg_acvp.txt`.

| File | Sha256 |
| --- | --- |

## Argon2id — RFC 9106 §5.3 (inline in `src/argon2.rs`)

- Source: RFC 9106 (Biryukov, Dinu, Khovratovich, Josefsson, 2021),
  <https://www.rfc-editor.org/rfc/rfc9106.txt>, §5.3 "Argon2id Test Vectors".
  Retrieved 2026-11-10 as the raw RFC text. Public IETF document.
- Vectors checked: the full 32-byte tag (version 0x13, m = 32 KiB, t = 3,
  p = 4, password 32×0x01, salt 16×0x02, secret 8×0x03, AD 12×0x04) and the
  pre-hashing digest H_0 for the same inputs.
- Intermediate block values from §5.3 are not asserted; the tag depends on
  every block, so a wrong block fails the tag test.
- The tests in `src/argon2.rs` pass against these values. Changing the
  vector values requires updating this entry.

## `hmac_drbg_acvp.txt` — NIST ACVP hmacDRBG 1.0, full SHA-2 and SHA-3 set

Replaces the earlier 16-record SHA2-256 extract. Consumed by `tests/drbg_kat.rs`.

- Source: <https://github.com/usnistgov/ACVP-Server> `gen-val/json-files/hmacDRBG-1.0/`
  (`prompt.json`, `expectedResults.json`), fetched 2026-12-20. Public domain.
  Source sha256: `prompt.json` `37fbfa0128660c0698d1b64f51643f8ab2e37277e310bc13f2fd7491467188a2`,
  `expectedResults.json` `478270d305cc6f30a930d3586cfb764e29658bc3d46da229f3b62cc7b06447c9`.
- Scope: 300 records covering SHA2-224/256/384/512, SHA2-512/224, SHA2-512/256,
  SHA3-224/256/384/512, with and without prediction resistance, all returned-bit
  lengths. The SHA-1 groups (20 + 10 records) are omitted: the crate has no SHA-1.
- Flow: instantiate(entropy ‖ nonce, pers); a reseed op reseeds with its entropy
  and additional input; a generate op generates with its additional input, or, with
  prediction resistance, reseeds with its entropy and additional input and then
  generates with none.

Checksums (sha256, relative to `crates/tpt-crypto-hash/tests/kat/`):

| File | Sha256 |
| --- | --- |
| `hmac_drbg_acvp.txt` | `71eff848f49fbaf57f5b5dde478c4f2ced17b344927dd4d58915c00724649dd1` |

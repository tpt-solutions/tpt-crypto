# AES-GCM-SIV KAT vectors — PROVENANCE

## `rfc8452.txt` — RFC 8452 Appendix C, VERIFIED

Full encrypt-direction known-answer corpus for AES-GCM-SIV.

- Source: <https://www.rfc-editor.org/rfc/rfc8452.txt> Appendix C
  (C.1 `AEAD_AES_128_GCM_SIV`, C.2 `AEAD_AES_256_GCM_SIV`, C.3 counter-wrap
  tests) — distilled 2026-10-03 from the plain-text RFC.
- License: IETF/RFC text — freely reproducible (RFC 8452 is distributed under
  the IETF Trust License; the test vectors are data).
- Distillation: all 50 vectors as flat `key = value` records (`key`/`nonce`/
  `aad`/`pt`/`ct`/`tag`); `ct` is the RFC's `Result` minus the trailing
  16-byte tag. Page-break artefacts in the RFC text were merged so every
  record is one vector.

**Implementation bug these vectors exposed and fixed (2026-10-03):**

The POLYVAL hash key was computed as `H = E(K_mac, 0^16)` (the GCM GHASH
convention). RFC 8452 §4 instead uses the raw derived message-authentication
key as the POLYVAL key — `POLYVAL(key = message_authentication_key, ...)` —
with no AES call. The old inline "C.1 KAT" only covered the empty-plaintext
vector, where `S = dot(0, H) = 0` never touches `H`, so the wrong key was
invisible: every non-empty message encrypted to a different (self-consistent)
ciphertext and tag than the standard. After the fix all 50 Appendix C vectors
pass in both directions (encrypt byte-equality + decrypt round trip).

Checksums (sha256, relative to `crates/tpt-crypto-aead/tests/kat/`):

| File | Sha256 |
| --- | --- |
| `rfc8452.txt` | `4297e1ea82fd764e3d05bb9fd54f0addfca9121e14790cac2cb553068609ccad` |

## Wycheproof (fetched by `cargo xtask wycheproof-fetch`)

Source: <https://github.com/C2SP/wycheproof> `testvectors_v1/` (master), fetched by `cargo xtask wycheproof-fetch`. Apache-2.0.

| File | sha256 |
| --- | --- |
| `wycheproof/aes_gcm_test.json` | 985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7 |
| `wycheproof/chacha20_poly1305_test.json` | fe61d25f90e1bde4461d00eafe61049e5f29bd999f36b766df9cda90906ad53d |

## `ctr_drbg_acvp.txt` — NIST ACVP ctrDRBG 1.0, AFT, AES groups

Consumed by `tests/acvp_ctr_drbg.rs`. All 180 AES records: AES-128, AES-192 and
AES-256, with and without the derivation function, with and without prediction
resistance. The 3DES groups are omitted because this crate has no TDES.

- Source: <https://github.com/usnistgov/ACVP-Server> `gen-val/json-files/ctrDRBG-1.0/`
  (`prompt.json`, `expectedResults.json`), fetched 2026-12-20. US government work,
  public domain.
- Source sha256: `prompt.json` `f50bf77eb1e3b7092dac65c514af3b18548e80e4a3e97f89fac721f2ea627f63`,
  `expectedResults.json` `a38cf9d3325dfb1e241c8c23699ad91e63e4a12165ee235a0be30adec2c91228`.
- Conversion: `ctr_convert` script (kept out of the tree), one record per test
  case. Each record keeps its op list in order and the expected `returnedBits`.
- PR flow, confirmed by the vectors: `reseed(entropy, additional)` then generate
  with **no** additional input (SP 800-90A §9.3.1).

Checksums (sha256, relative to `crates/tpt-crypto-aead/tests/kat/`):

| File | Sha256 |
| --- | --- |
| `ctr_drbg_acvp.txt` | `dbf4ce13288741f421f8af0a3102ec0afcae0a0d39528b054ed43040e3db40d8` |

**Implementation bugs the vectors exposed and fixed (2026-12-20):** `V` was
incremented on the low 32 bits only (SP 800-90A increments the full block), and
the no-df and df paths were missing. The earlier implementation supported
AES-256 without the derivation function only. The rewrite covers all three AES
key sizes, both derivation modes, and the prediction-resistance flow.

## `cavp_gcm.txt` — NIST CAVP AES-GCM (CAVS 14.0), sampled

Consumed by `tests/cavp_gcm.rs`. 1885 records sampled from the six CAVP files:
AES-128/192/256, encrypt (`gcmEncryptExtIV*.rsp`) and decrypt (`gcmDecrypt*.rsp`),
with IV lengths 8, 96 and 1024 bits and tag lengths 32 to 128 bits. Per section
the first record is kept, plus the first `FAIL` record for decrypt sections.
Sections with a payload or AAD longer than 256 bits are skipped to keep the file
small. The full corpus is about 17 MB and was run locally, not committed.

- Source: <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip>,
  fetched 2026-12-20. Zip sha256 `f9fc479e134cde2980b3bb7cddbcb567b2cd96fd753835243ed067699f26a023`.
- Format: `op keylen ivlen ptlen aadlen taglen | key iv aad pt ct tag | ok|fail`.

Checksums (sha256):

| File | Sha256 |
| --- | --- |
| `cavp_gcm.txt` | `8afa82b53877e762e7ec4b6ae66d6570631adecf338090915024b4156042f07a` |

Added with this corpus: `Aes192Gcm`, and the variable-IV / truncated-tag methods
`seal_detached_var` and `open_detached_var` (SP 800-38D §7.1 J0 derivation for
IV lengths other than 96 bits).

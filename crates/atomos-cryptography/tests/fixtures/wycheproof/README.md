# Project Wycheproof's ECDSA vectors

The oracle of `atomos-cryptography`'s verification of a token's signature
(`key::PublicKey::verifies` under the policy's `SignedTokens`, and
`jose::Jwk` over it): the schemes of the policy's `SignatureScheme`, ECDSA
on P-384 with SHA-384 and on P-256 with SHA-256 (decision 0280, roadmap
M6.7). Vectors others
published, never outputs of the code under test: each case's verdict,
`valid` or `invalid`, is Wycheproof's.

Each file is Project Wycheproof's `testvectors_v1/<name>`, byte for byte,
from the C2SP repository (https://github.com/C2SP/wycheproof) at commit
`cb2308fa39a7451e03405ef4796d62dc9924d82d` (2026-12-14), under Apache-2.0:

- `ecdsa_secp384r1_sha384_test.json` and `ecdsa_secp256r1_sha256_test.json`:
  signatures in DER (`ECDSA-Sig-Value`), as X.509 and WebAuthn write them,
  read to their two integers by DER's one encoding alone; 504 and 484
  cases.
- `ecdsa_secp384r1_sha384_p1363_test.json` and
  `ecdsa_secp256r1_sha256_p1363_test.json`: signatures as their two
  integers (IEEE 1363), as a JSON Web Signature and COSE write them, each
  group's key as a JSON Web Key besides; 280 and 262 cases.

`SHA256SUMS` pins the four files; `tests/verification.rs` checks it first,
and asserts how many valid and invalid cases it ran, so that a file that
loads empty fails.

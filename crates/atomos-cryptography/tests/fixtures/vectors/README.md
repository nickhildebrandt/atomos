# Published test vectors of the seal

The oracle of `atomos-cryptography`'s seal (`src/seal.rs`), AES-256-GCM-SIV
as the policy's row `LongLivedAead` names it (RFC 8452, Q-236): vectors
others published, never outputs of the code under test (archreview-r35
R35-9 (1), Q-643). A round trip cannot tell AES-256-GCM-SIV from another
AEAD of the same lengths; these can.

- `rfc8452-appendix-c2-c3.txt`: RFC 8452's appendices C.2
  (`AEAD_AES_256_GCM_SIV`, 24 vectors) and C.3 (counter wrap, 2 vectors),
  the RFC's text unchanged but for its page headers and footers, which
  were taken out. The test reads each vector's `Plaintext`, `AAD`, `Key`,
  `Nonce` and `Result` (the sealed bytes, then the tag) as the RFC writes
  them. RFC text is the IETF Trust's, its test vectors code components
  under the Revised BSD License.
- `wycheproof-aes_gcm_siv_test.json`: Project Wycheproof's
  `testvectors_v1/aes_gcm_siv_test.json`, byte for byte, from the C2SP
  repository at commit `e0df04e0c033f2d25c5051dd06230336c7822358`
  (2025-10-07), under Apache-2.0. Its 103 cases of a 256-bit key are the
  seal's (69 valid, 34 invalid: a tag changed in a way an incomplete check
  passes); the 99 of a 128-bit key are no key the policy names, and are
  read only to be counted.

`SHA256SUMS` pins both files; the test that reads them checks it first, and
asserts how many cases it ran, so that a file that loads empty fails.

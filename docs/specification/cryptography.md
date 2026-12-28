# Specification: cryptography

The requirements of the cryptography atomos's own code chooses in
`atomos-cryptography` (decision 0074; the owner's cryptography standard of
2026-12-13, held as data in its `policy` module), each once, with a stable
identifier that is never reused (decision 0259: the test strategy's
specification, a page per area). A test names the requirement it verifies
in the first line of its doc comment, as `Verifies: REQ-CRYPTO-<n>`. What
these requirements guard is what a store of sealed objects may not learn or
change, so their integrity level is critical (decision 0259, section 6).

## Requirements

Each section below says what its requirements stand on.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-CRYPTO-1 | The object seal shall open a sealed object as exactly the bytes that were sealed, whole or any range of them, for every length of object from none up, each multiple of a segment's length included, however the bytes are written to it and read from it. | Archreview-r28 R28-10; roadmap M10.15 and M23.8 | in force | functional.correctness | critical | test: boundary, partition, property, state-transition, fault-injection, differential |
| REQ-CRYPTO-2 | If a sealed object's bytes are changed, a segment of it is dropped, moved, repeated or taken from another object, or it is cut at or inside a segment or extended past its last, then the object seal shall refuse it, and shall hand out no byte of a segment whose tag it has not checked. | Archreview-r28 R28-10; the STREAM construction (Hoang, Reyhanitabar, Rogaway and Vizar, CRYPTO 2015); decision [0058](../decisions/0058-the-backup-role.md) (archives sealed before the hub) | in force | security.integrity | critical | test: partition, property, state-transition |
| REQ-CRYPTO-3 | If an object's wrapped key is presented under another caller's key or another object's name, or changed, then the object seal shall refuse to unwrap it; a key wrapped again under a new caller's key or name shall open the object under those alone, with no byte of the object written again. | Decision [0074](../decisions/0074-the-cryptography-crate.md) (`seal`: bound to what it belongs to); roadmap M23.8 (rotation re-wraps and rewrites no blob); Q-236 | in force | security.integrity | critical | test: partition, state-transition |
| REQ-CRYPTO-4 | The object seal shall seal each object under a key drawn for it alone from the private generator, which no caller can name or seal a second object under, and each segment under the policy's AEAD with a nonce of the segment's number and its final-segment flag, so that no nonce is used twice under a key. | The cryptography standard of 2026-12-13 (a one-time key inside a standard construction: AES-256-GCM); decision [0074](../decisions/0074-the-cryptography-crate.md); measurement [0335](../measurements/0335-the-object-seal-s-cipher-and-segment.md) | in force | security.confidentiality | critical | test: boundary, partition, scenario, differential |
| REQ-CRYPTO-5 | The object seal shall say, for every length of object a `u64` counts, how long it is sealed and which sealed bytes hold any range of it, and shall refuse a sealed length no object has. | Roadmap M23.8 (range reads); archreview-r28 R28-10 | in force | functional.correctness | critical | test: boundary, property |
| REQ-CRYPTO-261 | `jose` shall read a JWS in the compact and the flattened JSON serialisation, refusing a flattened one with any member besides `protected`, `payload` and `signature`, a part that is not base64url's one text of its bytes, a registered member of another type, `null` among them, a protected header that names `crit` or an algorithm outside ES384, ES256 and HS256, and a `jwk` that is no key of a curve the policy names, is published for another use than signatures or another algorithm than its curve's, is of a scheme the policy grants only under an exception the reader is not asked under (P-256, EX-3), or holds its private half, judged in that order; a JWK Set shall leave aside a key of a type, a curve, a use, an algorithm or a scheme it does not verify by; it shall build the signing input in one function, verify a signature only by the key whose algorithm the header names, and a MAC only by HS256 under a key at least as long as SHA-256's output; it shall write a JWS signed through a signer it never holds the key of, a JWK and a JWK Set back as they read, and a key's RFC 7638 thumbprint; no code shall be able to name an algorithm the policy has no row for. | RFC 7515, 7517, 7518, 7520, 7638, 8555 section 6.2; decision [0280](../decisions/0280-atomos-identity-written-new-from-the-standards.md); coretech-r3 rulings 5 and 6 | in force | security.authenticity | critical | test: partition, boundary, property, syntax; analysis: fuzz targets `read_jose_jws`, `read_jose_jwk_set`, and a `compile_fail` example that no code names an algorithm the policy has no row for |
| REQ-CRYPTO-262 | A signature by a key another party holds shall verify only by a scheme of the policy's `SignatureScheme`, the one the key is made with -- ECDSA P-384 with SHA-384, or ECDSA P-256 with SHA-256 only where EX-3 grants it: a key inside a TPM, and an ACME account key, as decision 0385 accepts any client's ES256 -- in its fixed form or its one DER encoding, and shall verify exactly when Project Wycheproof's verdict is valid; a key of another length, off its curve or on another shall be refused. | FIPS 186-5; RFC 7518 section 3.4; decision [0280](../decisions/0280-atomos-identity-written-new-from-the-standards.md) section 5; decision [0074](../decisions/0074-the-cryptography-crate.md) (EX-3); decision [0385](../decisions/0385-atomos-acme-the-acme-protocol-for-both-ends.md) | in force | security.authenticity | critical | test: differential, partition, boundary |
| REQ-CRYPTO-263 | `one_time` shall compute HOTP and TOTP codes over HMAC-SHA-256 or HMAC-SHA-512 as RFC 4226 and RFC 6238 do, of six to eight digits, on a 30-second step; shall take a code only within the window its caller names, at most one step either side of the present, and only for a step after the last one taken; and shall hand a seed out of the program only sealed, bound to its record. | RFC 4226; RFC 6238; DDS-902 (decision [0230](../decisions/0230-the-database-standards.md)); decision [0280](../decisions/0280-atomos-identity-written-new-from-the-standards.md) | in force | security.authenticity | critical | test: partition, boundary, property |
| REQ-CRYPTO-264 | `certificate` shall read through OpenSSL the extensions WebAuthn reads of an attestation certificate -- the FIDO AAGUID, not critical, sixteen bytes, and a TPM's manufacturer, model and version in its subject alternative name -- refusing each in another form, write a certificate's RFC 8705 thumbprint, and verify a chain to the anchors its caller names as x509-limbo's verdicts say for the cases its checks decide, but for seven where OpenSSL's verdict is not limbo's, each held by the test to stay a disagreement: four accept what limbo refuses -- name constraints in an end entity, critical or not (`rfc5280::nc::not-allowed-in-ee-critical`, `-noncritical`), a subject alternative name with a dNSName of invalid syntax within a permitted subtree (`rfc5280::nc::nc-permits-invalid-dns-san`), and a DNS constraint with a leading period read as the names below it (`rfc5280::nc::invalid-dnsname-leading-period`); three refuse what limbo accepts -- a certificate at its notAfter second (`rfc5280::validity::notafter-exact`) and a chain whose other path to the anchor meets the constraints (`rfc5280::nc::nc-forbids-alternate-chain-ica`, `nc-forbids-same-chain-ica`). | WebAuthn Level 3 sections 8.2.1 and 8.3.1; TCG EK Credential Profile section 3.2.9; RFC 8705 section 3.1; C2SP x509-limbo; decision [0280](../decisions/0280-atomos-identity-written-new-from-the-standards.md) section 5 | in force | security.authenticity | critical | test: partition, differential |

## The object seal

An object too large to hold at once -- a database's archive on its way to
the hub (roadmap M10.15), a blob of atomos's own S3 gateway (M23.8) -- is
sealed by the one codec, `atomos_cryptography::object` (archreview-r28
R28-10): the STREAM construction over AES-256-GCM in segments of 64 KiB,
under a key of the object's own, wrapped by the long-lived seal
(`policy::OBJECT_SEAL`, measurement 0335).

What REQ-CRYPTO-2's opener has handed out before a refusal is only the
object's beginning: a reader takes it as the object only once a read
answers the object's end (`Ok(0)`), and discards all of it on any error.
An opener that cannot be made is this machine's error, said as such, never
a refusal of the object.

## JOSE, dictated keys, one-time passwords and certificates for Identity

What atomos Identity signs, verifies and derives stands on these
(roadmap M6.7, [decision 0280](../decisions/0280-atomos-identity-written-new-from-the-standards.md)
section 5): `atomos_cryptography::jose`, the one JWS and JWK of atomos
(coretech-r3's rulings 5 and 6), which atomos-acme's requests are read and
signed through; a key another party dictates, verified by a scheme the
policy grants (`public_key::VerificationKey`, `policy::SignatureScheme`);
HOTP and TOTP (`one_time`); and what WebAuthn and RFC 8705 read of a
certificate (`certificate`).


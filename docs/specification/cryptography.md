# Specification: cryptography

The requirements of the cryptography atomos's own code chooses in
`atomos-cryptography` (decision 0074; the owner's cryptography standard of
2026-12-13, held as data in its `policy` module), each once, with a stable
identifier that is never reused (decision 0259: the test strategy's
specification, a page per area). A test names the requirement it verifies
in the first line of its doc comment, as `Verifies: REQ-CRYPTO-<n>`. What
these requirements guard is what a store of sealed objects may not learn or
change, and the key a passphrase gives, so their integrity level is
critical (decision 0259, section 6).

## The object seal

An object too large to hold at once -- a database's archive on its way to
the hub (roadmap M10.15), a blob of atomos's own S3 gateway (M23.8) -- is
sealed by the one codec, `atomos_cryptography::object` (archreview-r28
R28-10): the STREAM construction over AES-256-GCM in segments of 64 KiB,
under a key of the object's own, wrapped by the long-lived seal
(`policy::OBJECT_SEAL`, measurement 0335): REQ-CRYPTO-1 to REQ-CRYPTO-5.

What REQ-CRYPTO-2's opener has handed out before a refusal is only the
object's beginning: a reader takes it as the object only once a read
answers the object's end (`Ok(0)`), and discards all of it on any error.
An opener that cannot be made is this machine's error, said as such, never
a refusal of the object.

## The key from a passphrase

A passphrase becomes a key by Argon2id (RFC 9106), the one password
derivation atomos has, `atomos_cryptography::password` (decision 0001;
the vault's own requirements on its cost are REQ-VAULT-22 to
REQ-VAULT-28). Its lanes are independent of each other within a slice
(RFC 9106 section 3.2), so threads change when the key is ready, never
which key it is (REQ-CRYPTO-265).

## The requirements

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-CRYPTO-1 | The object seal shall open a sealed object as exactly the bytes that were sealed, whole or any range of them, for every length of object from none up, each multiple of a segment's length included, however the bytes are written to it and read from it. | Archreview-r28 R28-10; roadmap M10.15 and M23.8 | in force | functional.correctness | critical | test: boundary, partition, property, state-transition, fault-injection, differential |
| REQ-CRYPTO-2 | If a sealed object's bytes are changed, a segment of it is dropped, moved, repeated or taken from another object, or it is cut at or inside a segment or extended past its last, then the object seal shall refuse it, and shall hand out no byte of a segment whose tag it has not checked. | Archreview-r28 R28-10; the STREAM construction (Hoang, Reyhanitabar, Rogaway and Vizar, CRYPTO 2015); decision [0058](../decisions/0058-the-backup-role.md) (archives sealed before the hub) | in force | security.integrity | critical | test: partition, property, state-transition |
| REQ-CRYPTO-3 | If an object's wrapped key is presented under another caller's key or another object's name, or changed, then the object seal shall refuse to unwrap it; a key wrapped again under a new caller's key or name shall open the object under those alone, with no byte of the object written again. | Decision [0074](../decisions/0074-the-cryptography-crate.md) (`seal`: bound to what it belongs to); roadmap M23.8 (rotation re-wraps and rewrites no blob); Q-236 | in force | security.integrity | critical | test: partition, state-transition |
| REQ-CRYPTO-4 | The object seal shall seal each object under a key drawn for it alone from the private generator, which no caller can name or seal a second object under, and each segment under the policy's AEAD with a nonce of the segment's number and its final-segment flag, so that no nonce is used twice under a key. | The cryptography standard of 2026-12-13 (a one-time key inside a standard construction: AES-256-GCM); decision [0074](../decisions/0074-the-cryptography-crate.md); measurement [0335](../measurements/0335-the-object-seal-s-cipher-and-segment.md) | in force | security.confidentiality | critical | test: boundary, partition, scenario, differential |
| REQ-CRYPTO-5 | The object seal shall say, for every length of object a `u64` counts, how long it is sealed and which sealed bytes hold any range of it, and shall refuse a sealed length no object has. | Roadmap M23.8 (range reads); archreview-r28 R28-10 | in force | functional.correctness | critical | test: boundary, property |
| REQ-CRYPTO-265 | The password derivation shall compute the lanes of an Argon2id derivation at once, a thread of OpenSSL's pool each, every one joined before it returns, and shall give the key RFC 9106 gives for the passphrase, the salt and the cost, the key its lanes give computed one after another; if the OpenSSL linked has no thread pool, then it shall refuse before any work and say so. | Roadmap M4.245; [measurement 0462](../measurements/0462-argon2id-s-lanes-on-threads.md) | in force | performance.time-behaviour | critical | test: partition, boundary, property, metamorphic, scenario |

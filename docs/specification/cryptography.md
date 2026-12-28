# Specification: cryptography

The requirements of the cryptography atomos's own code chooses in
`atomos-cryptography` (decision 0074; the owner's cryptography standard of
2026-12-13, held as data in its `policy` module), each once, with a stable
identifier that is never reused (decision 0259: the test strategy's
specification, a page per area). A test names the requirement it verifies
in the first line of its doc comment, as `Verifies: REQ-CRYPTO-<n>`. What
these requirements guard is what a store of sealed objects may not learn or
change, so their integrity level is critical (decision 0259, section 6).

## The object seal

An object too large to hold at once -- a database's archive on its way to
the hub (roadmap M10.15), a blob of atomos's own S3 gateway (M23.8) -- is
sealed by the one codec, `atomos_cryptography::object` (archreview-r28
R28-10): the STREAM construction over AES-256-GCM in segments of 64 KiB,
under a key of the object's own, wrapped by the long-lived seal
(`policy::OBJECT_SEAL`, measurement 0335).

## The OpenSSL binding

`atomos-openssl` is the one crate whose `unsafe` code calls OpenSSL, and
`atomos-cryptography` its only dependent (decision
[0261](../decisions/0261-atomos-openssl-the-one-openssl-boundary.md)).
What it may not do is hand its dependent less than OpenSSL's answer: a
value read short, a length or a parameter quietly taken in another sense,
a key left in memory after its owner has gone. Its unsafe calls rest on
the preconditions OS-1 to OS-11 of its `raw` module, which its tests name
as they name their requirements.

## The requirements

The object seal's are REQ-CRYPTO-1 to REQ-CRYPTO-5, the binding's
REQ-CRYPTO-268 to REQ-CRYPTO-278.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-CRYPTO-1 | The object seal shall open a sealed object as exactly the bytes that were sealed, whole or any range of them, for every length of object from none up, each multiple of a segment's length included, however the bytes are written to it and read from it. | Archreview-r28 R28-10; roadmap M10.15 and M23.8 | in force | functional.correctness | critical | test: boundary, partition, property, state-transition, fault-injection, differential |
| REQ-CRYPTO-2 | If a sealed object's bytes are changed, a segment of it is dropped, moved, repeated or taken from another object, or it is cut at or inside a segment or extended past its last, then the object seal shall refuse it, and shall hand out no byte of a segment whose tag it has not checked. | Archreview-r28 R28-10; the STREAM construction (Hoang, Reyhanitabar, Rogaway and Vizar, CRYPTO 2015); decision [0058](../decisions/0058-the-backup-role.md) (archives sealed before the hub) | in force | security.integrity | critical | test: partition, property, state-transition |
| REQ-CRYPTO-3 | If an object's wrapped key is presented under another caller's key or another object's name, or changed, then the object seal shall refuse to unwrap it; a key wrapped again under a new caller's key or name shall open the object under those alone, with no byte of the object written again. | Decision [0074](../decisions/0074-the-cryptography-crate.md) (`seal`: bound to what it belongs to); roadmap M23.8 (rotation re-wraps and rewrites no blob); Q-236 | in force | security.integrity | critical | test: partition, state-transition |
| REQ-CRYPTO-4 | The object seal shall seal each object under a key drawn for it alone from the private generator, which no caller can name or seal a second object under, and each segment under the policy's AEAD with a nonce of the segment's number and its final-segment flag, so that no nonce is used twice under a key. | The cryptography standard of 2026-12-13 (a one-time key inside a standard construction: AES-256-GCM); decision [0074](../decisions/0074-the-cryptography-crate.md); measurement [0335](../measurements/0335-the-object-seal-s-cipher-and-segment.md) | in force | security.confidentiality | critical | test: boundary, partition, scenario, differential |
| REQ-CRYPTO-5 | The object seal shall say, for every length of object a `u64` counts, how long it is sealed and which sealed bytes hold any range of it, and shall refuse a sealed length no object has. | Roadmap M23.8 (range reads); archreview-r28 R28-10 | in force | functional.correctness | critical | test: boundary, property |
| REQ-CRYPTO-268 | The binding shall answer each digest, cipher, message authentication, key derivation, signature, key agreement, key encapsulation and big-number operation it offers as the standard that defines the algorithm does, for each of that standard's test vectors and for any input. | Decision [0261](../decisions/0261-atomos-openssl-the-one-openssl-boundary.md) (rust-openssl adopted with its tests) | in force | functional.correctness | critical | test: partition, boundary, property, differential |
| REQ-CRYPTO-269 | The binding shall fetch each digest, cipher and key derivation it uses from OpenSSL's default library context once in a process and keep it, and shall compute a digest of a whole input and one given in parts over the same fetched digest, so that both answer alike however the input is split. | Decision [0261](../decisions/0261-atomos-openssl-the-one-openssl-boundary.md); archreview-r50 R50-7 (OpenSSL's guide: an algorithm fetched explicitly and reused is the fast way) | in force | performance.time-behaviour | major | test: partition, property |
| REQ-CRYPTO-270 | If a DER encoding has bytes after its value, a PEM text has a certificate block begun and not read whole, a certificate's validity time names no calendar time, or an object lacks a field its ASN.1 template requires, then the binding shall refuse it and hand out no part of it, as it refuses, without a crash, any other bytes a reader of certificates, keys or names is given that encode no such value. | Decision [0261](../decisions/0261-atomos-openssl-the-one-openssl-boundary.md) (OS-10); archreview-r91 (a chain read short) | in force | security.integrity | critical | test: partition, syntax, property |
| REQ-CRYPTO-271 | If a key, an initialisation vector or an authentication tag of another length than its algorithm's is given, then the binding shall refuse it, never cut it or pad it. | Decision [0261](../decisions/0261-atomos-openssl-the-one-openssl-boundary.md); archreview-r91 (a tag of any length taken) | in force | security.integrity | critical | test: boundary, partition |
| REQ-CRYPTO-272 | If an elliptic-curve public point is given in another form than SEC 1's uncompressed one or is the point at infinity, or a private scalar lies outside one to the group's order less one, then the binding shall refuse it; a private key made of its scalar shall carry the public point its scalar computes, and a key's point shall be written uncompressed whatever form it was read in. | Decision [0261](../decisions/0261-atomos-openssl-the-one-openssl-boundary.md); SEC 1 version 2, sections 2.3.3 and 3.2.1; archreview-r50 R50-7 | in force | security.integrity | critical | test: boundary, partition |
| REQ-CRYPTO-273 | If a parameter is set on a key's operation that the key's scheme does not take, or an operation is asked of a key whose scheme has none such, then the binding shall refuse it, never ignore it. | Decision [0261](../decisions/0261-atomos-openssl-the-one-openssl-boundary.md); archreview-r50 R50-7 | in force | security.integrity | critical | test: decision-table |
| REQ-CRYPTO-274 | The binding shall answer private key material -- a raw private key, its PKCS #8 encoding, its PEM text and a secret agreed or derived -- in storage that is wiped when it is dropped, shall print none of it, nor any secret it holds, where it prints an object, and shall write a private key's PEM text into a buffer of OpenSSL's that is cleansed when it is freed. | Decision [0261](../decisions/0261-atomos-openssl-the-one-openssl-boundary.md); decision [0074](../decisions/0074-the-cryptography-crate.md) (key material wiped) | in force | security.confidentiality | critical | test: partition |
| REQ-CRYPTO-275 | The binding shall say an input it refuses itself as a refusal of a named kind, apart from an error OpenSSL reports, and an error OpenSSL reports with the library, reason and place OpenSSL gives it, and shall print each value of an enumeration of its interface by its name. | Decision [0261](../decisions/0261-atomos-openssl-the-one-openssl-boundary.md); decision [0286](../decisions/0286-source-form-named-errors-and-tested-preconditions.md) (named errors) | in force | functional.correctness | major | test: partition |
| REQ-CRYPTO-276 | The binding shall leave no error on OpenSSL's queue after a call it answers as done, shall empty the queue before each TLS or QUIC call whose answer it reads from it, and shall resume a panic of any callback it handed OpenSSL in its caller once OpenSSL has returned, never unwinding it through OpenSSL. | Decision [0261](../decisions/0261-atomos-openssl-the-one-openssl-boundary.md) (OS-8); archreview-r75 | in force | reliability.fault-tolerance | critical | test: fault-injection, state-transition |
| REQ-CRYPTO-277 | The binding shall read any bytes a TLS or QUIC peer sends, at either end of a session, without a crash, a hang or memory that grows without bound, answering bytes no handshake takes as its refusal. | Decision [0261](../decisions/0261-atomos-openssl-the-one-openssl-boundary.md); archreview-r62 | in force | security.resistance | critical | test: syntax, property |
| REQ-CRYPTO-278 | The binding shall establish a TLS or QUIC session only with a peer whose certificate chain verifies against the roots it is given and whose name is the one asked (RFC 5280, RFC 9525), agree the application protocol by ALPN (RFC 7301), and refuse a chain, a name or a protocol that does not. | Decision [0261](../decisions/0261-atomos-openssl-the-one-openssl-boundary.md); decision [0074](../decisions/0074-the-cryptography-crate.md) | in force | security.authenticity | critical | test: partition, state-transition, scenario |

What REQ-CRYPTO-2's opener has handed out before a refusal is only the
object's beginning: a reader takes it as the object only once a read
answers the object's end (`Ok(0)`), and discards all of it on any error.
An opener that cannot be made is this machine's error, said as such, never
a refusal of the object.

# 0040 — OpenSSL is the one cryptography library

**Date:** 2026-10-19 · **Status:** amended; accepted, being built — SHA-256, the
internal CA, Secure Boot's signature, SSH and WireGuard keys, the OpenPGP
verifier, TSIG and the vault's derivation, base64 and randomness are
OpenSSL's; HTTPS waits for [Q-237](../QUESTIONS.md#settled) — `ureq`'s
`native-tls` comes only with a bundled root list — and the vault's cipher
for [Q-236](../QUESTIONS.md#settled); the rest moves with
[W2](../planning/round-14.md#w2--dependencies-and-linking) · **Paragraphs:**
§3, §4 · Q-163, Q-203, Q-204, Q-205 · **Supersedes:**
[0035](0035-x25519-dalek.md) and [0036](0036-rcgen.md) · **Supersedes in
part:** the cryptography of [0012](0012-the-vault-format.md),
[0013](0013-generated-key-material.md),
[0024](0024-a-verifier-of-our-own.md), [0033](0033-the-runtime-vault.md),
[0037](0037-authenticode.md) and [0038](0038-the-dyndns-program.md) ·
**Amended by:** [0300](0300-the-exit-from-debian.md) (2026-12-23: OpenSSL
atomos's own build of its 3.5 LTS release, not Debian's, and no GnuTLS, in
M24.18); [0261](0261-atomos-openssl-the-one-openssl-boundary.md)
(the `openssl` crate: atomos-openssl the one boundary to OpenSSL)

## Context

atomos had four implementations of cryptography in it: `ring` (signatures,
HMAC, randomness), RustCrypto (`sha2`, `hkdf`, `argon2`, `chacha20poly1305`,
`base64ct`), `rustls` for TLS, and the key and certificate writers on top of
them (`rcgen`, `yasna`, `pem`, `time`, `ssh-key`, `x25519-dalek`). Each is
good; together they are four places a flaw can be and four release
schedules to follow, none of which Debian's security updates reach.

The owner decided (Q-204, CONTRIBUTING §4): **OpenSSL, Debian's, is the one
cryptography library** — in `atomos` and in every program it puts into an
image; what OpenSSL can do, OpenSSL does (Q-205); and cryptography is never
written here.

## Decision

**The `openssl` crate (rust-openssl), linked against Debian's libcrypto and
libssl** ([0039](0039-linked-against-debian.md)), does every cryptographic
operation:

| What | Where | Was | Now |
| --- | --- | --- | --- |
| The vault's key derivation, Argon2id | `atomos-vault` | `argon2` | `openssl::kdf::argon2id` (OpenSSL 3.2 and later), the same parameters, the lanes in sequence as before: 1.40 s rather than 1.09 s ([measurement 0048](../measurements/0048-openssls-argon2id.md)) |
| The vault's seal | `atomos-vault` | `chacha20poly1305`, XChaCha20-Poly1305 | OpenSSL's AES-256-GCM-SIV, a 96-bit random nonce ([Q-236](../QUESTIONS.md#settled)); the old cipher read by `atomos vault check` alone, to seal an old vault again, until 1.0 -- *removed 2026-12-20 by [0082](0082-no-compatibility-before-1-0.md)* |
| The runtime vault's key, HKDF-SHA256 | `atomos-vault` | `hkdf` | OpenSSL's HKDF |
| base64 | `atomos-vault`, `atomos-dyndns` | `base64ct`, a decoder of our own | `openssl::base64` |
| SHA-256 | config, settings, oci, engine, vault | `sha2` | `openssl::sha` |
| The internal CA, X.509 | `atomos-engine` | `rcgen`, `time` | `openssl::x509`, P-384 (Q-202) |
| Authenticode's signature | `atomos-engine` | `ring`, `yasna`, `pem` | `openssl::sign`, PEM by `openssl`; the `SignedData` structure stays ours |
| Secure Boot's keys | `atomos keys secure-boot` | made elsewhere | `openssl::rsa`, RSA-2048 (Q-163, Q-202) |
| The PCR policy key and its signature | `atomos-engine` | -- | `openssl::rsa`, RSA-2048 with the exponent 65537, PKCS #1 v1.5 over SHA-256 by `openssl::sign` ([decision 0065](0065-the-signed-pcr-policy.md)): Q-202's exception, as systemd 257 hands the TPM nothing but RSASSA over SHA-256 in `PolicyAuthorize`, and the PC Client TPM profile makes RSA-2048 the one size every TPM loads |
| The release files' signatures | `atomos-engine`'s OpenPGP verifier | `ring` | `openssl::sign::Verifier`; the packet reader stays ours |
| SSH keys | `atomos-engine` | `ssh-key` | Ed25519 by `openssl::pkey`; OpenSSH's file written here |
| WireGuard keys | `atomos-engine` | `x25519-dalek` | X25519 by `openssl::pkey` |
| TSIG's HMAC-SHA256 and a message id | `atomos-dyndns` | `ring` | `openssl::sign`, `openssl::rand` |
| HTTPS | `atomos-oci`, `atomos-dyndns` | `ureq` on `rustls` and `ring` | `ureq` with a TLS step of `atomos-https`'s own on OpenSSL's `SslConnector`, Debian's trust store, TLS 1.2 at the least ([Q-237](../QUESTIONS.md#settled)), the key agreed in the hybrid X25519MLKEM768 first ([0066](0066-post-quantum-key-exchange.md)): `ureq`'s `native-tls` feature compiles Mozilla's root list in |

**What stays ours is structure, never cryptography**: the OpenPGP packet
reader, Authenticode's `SignedData`, OpenSSH's private key file, the vault's
file format. Each is held to the standard tool that reads it — `gpgv` and
`sqv`, `sbverify`, `ssh-keygen`, the vault's own vectors — in the tests.

**The vault's key derivation does not change.** Argon2id with the same
parameters and HKDF with the same labels give the same keys, which the tests
hold with vaults written by the old code. Its cipher is the one thing OpenSSL
does not have, XChaCha20-Poly1305's 192-bit nonce: the owner's answer to
[Q-236](../QUESTIONS.md#settled) made it AES-256-GCM-SIV, and
`chacha20poly1305` stayed only to read a vault sealed before, until 1.0
-- *removed 2026-12-20, with that read, by [0082](0082-no-compatibility-before-1-0.md)*.

*Amended 2026-12-20:* that read is gone, and `chacha20poly1305` with it,
under the owner's rule of 2026-12-14 -- no compatibility before 1.0. A vault
sealed before Q-236 is refused as any vault that does not open; OpenSSL is
the one cipher implementation in atomos's own code.

*Amended 2026-12-22 by [0261](0261-atomos-openssl-the-one-openssl-boundary.md):*
the `openssl` crate is adopted as atomos's own `atomos-openssl`, trimmed
to what atomos calls and to OpenSSL 3.5, and `atomos-cryptography` is the
only crate that links it; every row of the table above reaches OpenSSL
through `atomos-cryptography` now.

*Amended 2026-12-28 by [decision 0066's amendment of 2026-12-28](0066-post-quantum-key-exchange.md#amendment-2026-12-28-block-highestexchange-the-highest-level-everywhere) (block
highestexchange):* the HTTPS row's TLS 1.2 and its hybrid first are gone:
every client asking a server that is not atomos's speaks TLS 1.3 alone,
`SecP384r1MLKEM1024:*X25519MLKEM768`, no classical group, and anything
older only by a declared exception named for that server.

## The alternatives

- **Keep `ring` and RustCrypto, link OpenSSL beside them**: two libraries.
  The owner ruled it out.
- **`aws-lc-rs`**: a BoringSSL fork compiled into the binary — a third
  library, and not Debian's.

## What it costs

- The crates `ring`, `rustls` (and its verifier), `argon2`, `blake2`,
  `chacha20poly1305`, `hkdf`, `sha2`, `base64ct`, `rcgen`, `yasna`, `pem`,
  `time`, `ssh-key`, `x25519-dalek` and what they bring leave the lock file;
  `openssl`, `openssl-sys` and `foreign-types` come in.
- The vault's derivation takes 1.40 s rather than 1.09 s
  ([measurement 0048](../measurements/0048-openssls-argon2id.md)): the
  parameters stay, so the attacker's cost does.
- A few `unsafe`-free wrappers of our own around OpenSSL's API, where the
  crate's names are not the ones this project speaks.

## What checks it

The existing tests of every operation, unchanged in what they expect: the
vault's vectors and old vaults; the OpenPGP verifier against `gpgv` and
`sqv`; Authenticode against `sbverify` and OVMF; the CA against `openssl
verify`; SSH keys against `ssh-keygen -y`; WireGuard keys against RFC 7748's
vectors and `wg pubkey`; TSIG against `nsupdate`.

## Amendment (2026-12-24, block standardscrypto): TLS 1.3 alone

The HTTPS row's "TLS 1.2 at the least" is withdrawn: `atomos-https`'s one
client speaks TLS 1.3 alone; TLS 1.2 is only an acknowledged exception for
a named service, of which none is granted (D-20261222-2056-2;
[decision 0066](0066-post-quantum-key-exchange.md)'s amendment of this day).
A second implementation of cryptography stays out as before: every
cryptographic package of either lock is a row of `ci/cryptography-crates.tsv`
with its kind, held by the contract stage's audit, and no list of forbidden
crates stands beside it (the coordinator's ruling of 2026-12-24).

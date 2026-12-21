---
type: overview
---

# Cryptography

What cryptography gives and what it does not, from the ground up: the keys
everything rests on, the hashes and hash trees that prove data unchanged,
the ciphers that keep it secret, the public keys that let strangers agree on
a secret and sign, the passphrases people open keys with, the certificates
that bind a key to a name, the algorithms that resist a quantum computer
and the secrets that several holders share. Each page explains a tool, what
it proves and where it stops, and where atomos uses it.

| Page | What it explains |
| --- | --- |
| [What cryptography gives](what-cryptography-gives.md) | confidentiality, integrity and authenticity, keys, security levels and randomness |
| [Hashes and hash trees](hashes-and-hash-trees.md) | SHA-256, what a hash proves, and how a hash tree checks one block alone |
| [Authenticated encryption](authenticated-encryption.md) | ciphers, nonces and tags, and why a nonce used twice breaks a cipher |
| [Public keys and key agreement](key-agreement.md) | how two parties agree a secret in the open, key derivation and envelope encryption |
| [Digital signatures](signatures.md) | what a signature proves, and what it does not |
| [Passphrases and key stretching](passphrases.md) | why a passphrase is weak, and how salt and Argon2id make each guess expensive |
| [Certificates and TLS](certificates-and-tls.md) | how a certificate binds a key to a name, and how TLS 1.3 opens a protected connection |
| [Post-quantum cryptography](post-quantum.md) | what a quantum computer breaks, ML-KEM and ML-DSA, and hybrid schemes |
| [Secret sharing and thresholds](secret-sharing.md) | how a secret is split so that any k of n holders recover it and fewer learn nothing |

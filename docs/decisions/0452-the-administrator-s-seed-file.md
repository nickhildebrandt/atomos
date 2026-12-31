# 0452 -- The administrator's seed file: one seed under one passphrase, every key by its label

**Date:** 2026-12-30 · **Status:** accepted 2026-12-30; the cryptography
standard's construction (crypto-policy research §3.3 and §6 item 4, accepted
by the owner 2026-12-13 as binding, Q-409), as roadmap M4.19 and its
amendments carry it, built by the block adminseed ·
**Paragraphs:** CONTRIBUTING §4, §13a · roadmap M4.19, M4.92, M18.28,
M18.45 · [Q-349](../QUESTIONS.md#settled), [Q-384](../QUESTIONS.md#settled),
[Q-389](../QUESTIONS.md#settled) · [0001](0001-argon2-parameters.md),
[0012](0012-the-vault-format.md), [0074](0074-the-cryptography-crate.md),
[0082](0082-no-compatibility-before-1-0.md),
[0353](0353-the-composite-signature-s-forms.md) ·
**Amends:** [0060](0060-the-administrators-keys.md) (the key file: a seed
beside the key)

## Context

An administrator holds one key today, Ed25519 under their passphrase in an
encrypted PKCS#8 file (decision 0060): it signs admissions and renewals,
the vault is wrapped to it, and SSH logs in with it. The cryptography
standard (research §3.3) gives a person one secret instead -- a seed --
and every key they need made from it by its own label: the composite
signing pair of every signature atomos makes (RFC 10073's ML-DSA-87 with
ECDSA P-384, decision 0353), the HPKE recipient pair the vault's key will
be wrapped to (M4.18, M4.92), and an SSH key for logging in, which OpenSSH
can use. One file, one passphrase, one key derivation and one cipher.

## Decision

1. **The seed** is 32 bytes from the generator for what stays secret. Its
   file is three lines of text, its name first and no version (§13a):

   ```text
   atomos administrator seed
   $argon2id$v=19$m=131072,t=3,p=4$<salt>
   <nonce, sealed seed and tag, in base64 without padding>
   ```

   The second line is the vault's header (decision 0012): Argon2id's cost
   and salt, written so that a later cost can be raised. The third is the
   vault's seal, AES-256-GCM-SIV under the key the passphrase derives,
   bound to the two lines above it and to the file's purpose. A wrong
   passphrase and a changed file are one refusal.
2. **Read in two steps**, as a file from outside: held to its form within
   512 bytes and its cost to the floor and the ceiling of decision 0001 --
   a dearer cost refused before any derivation runs -- and only then
   opened under the passphrase. The first step is the fuzzed reader
   (`read_administrator_seed`).
3. **Every key by its label** (`atomos_cryptography::identity`): the
   composite signing key is `signature::SigningKey::from_seed` of the seed
   (ML-DSA-87's seed xi under `atomos composite ml-dsa-87 v1`, the P-384 scalar
   under `atomos composite ecdsa-p384 v1`, M4.31's one reduction); the HPKE
   recipient key is HPKE's own `DeriveKeyPair` of 32 bytes of HKDF-SHA-256
   under `atomos hpke mlkem1024-p384 v1` (vaultrows' amendment of M4.19:
   the suite's derivation, not bytes handed to the KEM); the SSH login key
   is Ed25519 (RFC 8032) of 32 bytes under `atomos ssh ed25519 v1`. The
   labels name the key, not the role: the project's recovery key makes its
   identity by the same construction from the seed `atomos-recovery`
   derives under its kind and scope (`KeyName::Identity`), and so will
   every seed-held identity after them.
4. **Where:** beside the administrator's key, `<key file>.seed`
   (`~/.ssh/id_atomos.seed`, or beside `ATOMOS_ADMIN_KEY`), under the same
   passphrase, for its owner alone. `atomos admin init` makes it with the
   key, or for a key made before it under the passphrase that opens that
   key.
5. **The passphrase rules** (the standard's `Passphrases` row, held by
   `policy::PASSPHRASES`): atomos proposes eleven words of the recovery
   engine's list of 2,048, 121 bits -- BSI TR-02102-1 (2026-01) Remark 6.4
   (iii) asks 120 bits of a method whose password a key is derived from
   directly, and grants nothing for the derivation's cost -- shown on the
   terminal only and taken with an empty answer; or the person's own of 15
   characters at least, not on the blocklist (NIST SP 800-63B-4, decision
   0270).
6. **The SSH login key goes to an agent, never to a file:** `atomos ssh
   add` hands it over the agent protocol to the agent `SSH_AUTH_SOCK`
   names, with three constraints and never without them: confirm (the
   agent asks before each signature), destination (OpenSSH's
   `restrict-destination-v00@openssh.com`, to the host keys the project
   recorded for its machines and to a certificate of the project's SSH host
   authority, which a machine shows in their place, decision 0268), and a
   lifetime of eight hours; the key is the one the person's entry names.
   An agent that refuses them gets nothing, and is told which it lacks.
   OpenSSH's agent takes confirm whether or not it has a program to ask
   its person with (`SSH_ASKPASS`): it finds that out at the first
   signature, and refuses that signature -- so a missing program is not
   said when the key is handed over, and the person learns of it at their
   first login.
7. **The composite in the one signature list:** `Schemed::Composite` is
   the line `signature composite` and the signature's raw bytes in base64
   on one line (decision 0353 item 4), read by the one `Schemed::read`;
   which scheme a reader requires stays each reader's.
8. **The entry's key vouches for the seed's keys:** `atomos admin init`
   writes the three public halves -- `signing`, `recipient`, `login` --
   with `proof`, the Ed25519 key's SSHSIG over the entry and the three,
   for the namespace `atomos-administrator-seeded`. Every reader of the
   file refuses the three without a proof that holds, so that whoever
   writes the file between the person's `atomos admin init` and the
   `atomos admin add` that admits them puts no login key of their own in
   its place. A renewal signs the proof again with the new key. Both
   commands say the three fingerprints (`SHA256:` and the digest in
   base64, the login key's as `ssh-keygen -l` says it), which the person
   reads out to the one who admits them, as they read their key's.

## Alternatives

- **A version in the file's first line**, as the brief's "versioned" read:
  refused by §13a (Q-122, Q-535): a format of ours names itself and no
  more; before 1.0 a changed form is a new file (decision 0082).
- **OpenSSH's private key format or PKCS#8 for the seed:** the first needs
  `bcrypt_pbkdf`, which OpenSSL lacks; the second is the scrypt and CBC
  container the standard removes. The vault's own header and seal are one
  derivation and one cipher atomos has already.
- **A seed for each key:** four secrets to keep and back up where one does;
  labels give the separation at no cost.
- **The SSH key written to `~/.ssh` for OpenSSH to read:** a second copy of
  a key that makes root on every machine, readable to every program of the
  person; an agent with confirm and destination keeps it in one place and
  asks.

## Consequences

Registers written before no longer read: a grant or renewal act carries
the three keys now, and an act without them is refused (decision 0082),
so a project that keeps a register is founded anew. An administrator
listed before names no keys of a seed, and no command writes them into
an entry that is there: they are removed with `atomos admin remove` --
the removal act, where the project keeps a register -- ask anew with
`atomos admin init`, which makes the seed beside their key, and are
admitted with `atomos admin add`, whose grant act stands for the entry
from then on; a project whose only owner they are is founded anew.

The Ed25519 key of decision 0060 stays beside the seed until its last use
has moved -- the vault's recipients to the HPKE key (M4.18, vaulthpke2),
every signature to the composite (M4.20, m420), which removes the PKCS#8
container, scrypt and CBC -- and the three land on develop in one step, so
that no release holds both. The register's grant and renewal acts and the
administrator's entry carry the public halves of the seed's keys, so that
those blocks find them. A FIDO2 or TPM-held seed is not built before 1.0
(D-20261227-2310-2); M4.66 seals the seed to a TPM beside the passphrase.

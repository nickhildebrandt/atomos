# 0012 — The vault: one text file, two keys, names in the clear

**Date:** 2026-09-25 · **Status:** superseded in part; accepted — the file's
version and its last line superseded by
[0019](0019-the-vault-sealed-whole.md), which seals it whole; since
2026-10-19 the derivation, base64 and randomness are OpenSSL's
([0040](0040-openssl-everywhere.md)), the file unchanged, a derivation 1.40
s ([measurement 0048](../measurements/0048-openssls-argon2id.md)) ·
**Paragraphs:** §4, §5, §12; master prompt section 20; [decision
0001](0001-argon2-parameters.md) · **Superseded in part by:**
[0019](0019-the-vault-sealed-whole.md); [0040](0040-openssl-everywhere.md);
[0057](0057-the-administrators-trust-model.md);
[0125](0125-atomos-syscall.md) · **Amended by:**
[0156](0156-simplification-audit-first-measured-cuts.md)

> **Superseded in part 2026-12-20** by [decision 0125](0125-atomos-syscall.md)
> (the owner's A-2 of 2026-12-18; marked by reconciliation R-51): the
> kernel's interface is reached through `atomos-syscall` -- rustix 1.1.6
> adopted and trimmed, every `unsafe` of it in its `raw` module -- and no
> longer through the `rustix` crate this record names; what it says of the
> calls themselves stands.

## Context

Every secret this project handles lives in the vault: a WLAN passphrase, a
PPPoE password, a WireGuard private key, an SSH host key, whatever a service
needs. The YAML never holds one — it holds `vault:<entry>` — so the vault is
what makes that rule possible rather than an aspiration.

The master prompt fixes most of the shape: one vault as far as anyone can tell,
two halves underneath, writes land in the runtime half, the entry names are
stored unencrypted so the check step can resolve a reference without anybody
typing a password, each on-target service reaches its own secret and no other.
What it does not fix is the file.

## Decision

### One text file, and you can read half of it

```
atomos vault 1
$argon2id$v=19$m=1048576,t=3,p=4$c29tZSBzYWx0
IhVn…                       <- the master key, wrapped
wlan_office	3sT…            <- one line per entry: name, tab, sealed value
wireguard_server	9aQ…
```

(The first line is `atomos vault` today, with no number, and the file ends with
the line [decision 0019](0019-the-vault-sealed-whole.md) added, its tag since
2027-01-01: a file atomos reads back carries no version, §13a.)

Four things follow from it being text with one entry per line, and all four are
the reason:

- **The names are readable without the passphrase**, which is exactly what the
  master prompt asks for: `atomos validate` resolves every `vault:` reference
  against a vault it cannot open.
- **A diff is a diff.** A vault that changed by one entry shows as that line,
  and the master key's line, which is sealed afresh with a new nonce on every
  write.
- **Nothing is hidden in an offset.** There is no binary layout to get wrong,
  and no reader that has to be fed a length before it can start.
- **It is deterministic.** Entries are written in name order, so the same
  content is the same bytes (§13).

### Two keys, not one

The passphrase derives an **opening key**, and the opening key encrypts a
random **master key**. The master key encrypts the entries.

That indirection is not decoration:

- Changing the passphrase rewrites one line, not every entry.
- The runtime vault has *its own* master key, wrapped by the build-time one —
  which is the master prompt's "an upgrade rewrites only that wrapper". Without
  two keys there is no wrapper to rewrite.

### What seals what

**AES-256-GCM-SIV** (RFC 8452, OpenSSL's since 3.2), with a fresh 96-bit
random nonce for each sealing and the 16-byte tag after the sealed bytes. Random
nonces need no counter and no state, which is precisely what a file that is
rewritten by several tools over years should not have to keep; the mode is
misuse-resistant, so a nonce that came up twice tells only that one secret was
sealed twice under it, never the key.

*Until 2026-10-28* it was **XChaCha20-Poly1305**, whose 192-bit nonce gave the
same freedom by its size; OpenSSL has no XChaCha20, and the owner's answer to
[Q-236](../QUESTIONS.md#settled) moved the vault to AES-256-GCM-SIV. A vault in
the old form was refused, saying so, and `atomos vault check` sealed it
again -- the one place the old cipher was read.

*Amended 2026-12-20:* that read is gone, and `chacha20poly1305` with it,
under the owner's rule of 2026-12-14 -- no compatibility before 1.0
([decision 0082](0082-no-compatibility-before-1-0.md)). A vault in the old
form is refused by the size of its wrapped master key as the file is read,
before any key is derived, saying it is a vault of an atomos before; nothing
converts it.

*Amended 2026-12-23* (earlykeyhkdf; the coordinator's ruling of
2026-12-22, [decision 0258](0258-the-vault-sealed-to-the-tpm-at-installation.md)
as amended): the passphrase gives the vault's **unlock key**, Argon2id at the
header's cost and salt as before, and the master key is wrapped under a key
HKDF-SHA256 derives from the unlock key under the label `atomos vault
wrapping` -- never under the unlock key itself, which also derives the
machine's early key under a label of its own. Where the TPM opens the vault
it seals the unlock key, and a start opens the vault with it as it is
(`atomos_vault::Vault::open_with`): no derivation from a passphrase, no cost
read from the header. The file's lines are unchanged; a vault wrapped before
opens with no passphrase and is made again (no compatibility before 1.0,
decision 0082). The known answers were written again by an independent
writer (`crates/atomos-vault/tests/fixtures/known/README.md`).

*Amended 2027-01-01* (vaultmac; D-20270101-1108-6, codequality-r12-9): the
file's last line is its **tag**, `tag` and a space and HMAC-SHA-256 of every
line above it, under the key HKDF-SHA-256 derives from the master key under
`atomos vault tag` ([0019](0019-the-vault-sealed-whole.md) as amended). A
vault that ends with the seal of before is refused by that line as the file
is read, before any key is derived, saying it is a vault of an atomos
before; nothing converts it (decision 0082). The known answers were written
again by an independent writer, the old and the new tag of each in the
test's text.

Each entry is sealed with **its own name as associated data**, and the master
key is sealed with **the whole header line as associated data**. So:

- An entry cannot be renamed, and cannot be moved into another vault, without
  the seal failing.
- A header edited to ask for a cheaper derivation cannot unwrap the master key
  even before the floor refuses it — [decision 0001](0001-argon2-parameters.md)
  demands rejection, and this makes it two independent refusals rather than one.

### Argon2id, from the header

As decision 0001 fixes it: the parameters are read from the file, never
assumed, and anything below `m` = 64 MiB, `t` = 3, `p` = 4 is rejected rather
than warned about — including values read from a header, because a header is an
input like any other.

### Five dependencies, and one that is not there

| Crate | For | Why this one |
| --- | --- | --- |
| `argon2` | The key derivation decision 0001 fixed | RustCrypto's, pure Rust, and the only maintained implementation with PHC parsing |
| `chacha20poly1305` | Reading a vault sealed before Q-236, to seal it again | RustCrypto's XChaCha20-Poly1305, which sealed every vault until 2026-10-28. Sealing is OpenSSL's AES-256-GCM-SIV (decision 0040). *Removed 2026-12-20 with the read, by [0082](0082-no-compatibility-before-1-0.md)* |
| `secrecy` | Keys in memory | Named by the master prompt. A key that cannot be printed by accident. *Folded 2026-12-20 into `atomos_cryptography::secret::SecretBox`, atomos's own box over `zeroize`, by [0156](0156-simplification-audit-first-measured-cuts.md); moved 2026-12-22 to `atomos_secret::SecretBox`, the leaf crate `atomos-secret` (0156 amended)* |
| `zeroize` | The same | Named by the master prompt. Memory that does not keep a copy |
| `rustix` | `getrandom(2)` for salts and nonces | **Already in this workspace** (decision 0011), so no second version of anything comes with it |
| `base64ct` | The encoding in the file | Already under `argon2`, so it is one crate rather than a second; and its encoding is constant-time, which is the property one wants around key material |
| `thiserror` | The errors | Already the workspace's way of writing them (decision 0007) |

The one that is not there is `getrandom` itself, which would be the obvious
choice and is how this was first written. Its current major version pulls a
random-number crate in a version this workspace already has twice over, and
`bans.multiple-versions = "deny"` is not a rule to bend for a convenience: the
syscall is one line through a crate that is already here.

Default features are off for the two cryptographic crates, for the same reason.

## What is not in this decision

The **runtime half** — where it lives, how its master key is wrapped, how it is
created on a first boot — waits for the storage block. The **unlocking** —
a passphrase at boot, or the TPM sealed to the boot PCRs — is its own piece with
its own decision. The **socket** an on-target service asks through, and the rule
that it reaches its own secret and no other (§5), is a third.

This decision is the file and the cryptography under all three, and it is
written first because all three need it and none of them can be designed around
a format that does not exist.

## What it costs

One derivation, [measured](../measurements/0008-the-vault-derivation-cost.md):
**1.10 s** at the shipped `m` = 1 GiB in a release build, which is decision
0001's budget almost exactly -- and since Q-245, at 128 MiB, 0.17 to 0.20 s
([measurement 0071](../measurements/0071-the-vault-at-128-mib.md)). The lanes are computed in sequence rather than in
parallel — `argon2`'s `parallel` feature pulls a thread pool into a crate that
has to stay small and into an unlock that happens during early boot, and `p` is
a parameter about the attacker rather than about us.

## Consequences

- A vault file can be committed, inspected and diffed. Its names are public by
  construction, which is a property to state loudly rather than to discover.
- Changing the passphrase is cheap; changing the master key is not, and that is
  the right way round.
- The floor means a vault made with test parameters cannot be opened by a
  release build. That is the intended outcome and the `contract` stage checks
  the parameters are unreachable from one.

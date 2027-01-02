# 0019 — The vault, sealed whole

**Date:** 2026-10-06 · **Status:** superseded in part; accepted (Q-100) —
supersedes the file version of [0012](0012-the-vault-format.md), and nothing
else of it · **Paragraphs:** §12, §13; master prompt section 20 · **Supersedes
in part:** [0012](0012-the-vault-format.md) (its file version) ·
**Superseded in part by:** [0057](0057-the-administrators-trust-model.md)

## Context

0012 seals each entry with its own name as associated data and the master key
with the header, so an entry cannot be renamed or moved into another vault.
Nothing bound an entry to **this version** of its own vault: the master key does
not change between writes, so anybody who can write the file could put back an
older line for the same name — from git history, since 0012 expects vaults to
be committed — and it opened. A password that was rotated because it leaked came
back, and nothing noticed.

## Decision

**Version 2: the file ends with a seal over every line above it.**

```
atomos vault 2
$argon2id$v=19$m=1048576,t=3,p=4$c29tZSBzYWx0
IhVn…                       <- the master key, wrapped
wlan_office	3sT…            <- one line per entry: name, tab, sealed value
sealed 8kQw…                <- every line above, sealed with the master key
```

- **What the seal is.** The vault's cipher -- XChaCha20-Poly1305 then,
  AES-256-GCM-SIV since Q-236 -- with the master key, sealing nothing,
  with every line above it — preceded by `atomos vault seal` and a line break,
  so that it can never be taken for an entry's own seal — as associated data.
  The cipher 0012 already uses: no new dependency, and a fresh 192-bit nonce
  each time as everywhere else in the file.
- **What it refuses.** A vault whose lines are not the ones its seal was made
  over does not open: a line changed, added, taken away, or put back from
  another version. Which one cannot be told, so nothing in it is used.
- **What it costs.** Writing the vault needs the master key, which writing
  already did; changing any line needs the passphrase, which changing a line
  already did. One line more.
- **The line cannot be an entry.** It starts with `sealed` and a space, and an
  entry line has a tab before anything else; a name may not contain a space.
- **Version 1 is still read**, with no seal, and every write writes version 2:
  a vault becomes sealed the first time anything in it changes. *Amended by
  Q-122:* a vault carries no version — its first line is `atomos vault` — and an
  unsealed one is no longer read: before 1.0 a format may break, and from then
  on the reader keeps itself compatible without a number
  ([§13a](../../CONTRIBUTING.md#13a-our-files-carry-no-version)).
- **The names stay readable without the passphrase** (0012): `atomos validate`
  reads them, and cannot check the seal — it trusts nothing of a vault but the
  names it holds.

*Amended 2027-01-01* (vaultmac; D-20270101-1108-6, codequality-r12-9): the
last line is the vault's **tag**, no longer a seal. It reads `tag` and a
space and, in base64 without padding, HMAC-SHA-256 of every line above it
as they are written, under the key HKDF-SHA-256 (RFC 5869) derives from the
master key under the label `atomos vault tag` -- never under the master key
itself, which also wraps every entry. An AEAD over nothing was an AEAD used
as a MAC; atomos's own keyed integrity is `mac::Key`, in that one
construction, and the word seal is the TPM's. The line still cannot be an
entry: it starts with `tag` and a space. The device vault's and the
project's vault's last lines are tags the same way, each under a key kind
of its own in the register (`machine-vault-tag`, `runtime-vault-tag`,
`project-vault-tag`). A vault that ends with `sealed` is one of an atomos
before: refused as it is read, naming
[decision 0082](0082-no-compatibility-before-1-0.md), and nothing converts
it ([0012](0012-the-vault-format.md) as amended).

## Alternatives

**A write counter in each entry's associated data**, kept in the header. Catches
one line put back; not a line taken away, and not the whole file.

**Leaving it**, and saying the file's history is part of what has to be
protected. A rule the file cannot keep is one that will be broken.

## Consequences

The whole file put back to an older version still opens: every line of it is
the one its seal was made over. Stopping that needs a counter kept somewhere
the file cannot reach — the TPM the runtime half already uses is the candidate,
and that half is not built yet.

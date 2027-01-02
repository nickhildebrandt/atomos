# 0019 — The vault, sealed whole

**Date:** 2026-10-06 · **Status:** superseded in part; amended; accepted
(Q-100) — supersedes the file version of [0012](0012-the-vault-format.md), and
nothing else of it · **Paragraphs:** §12, §13; master prompt section 20 ·
**Supersedes in part:** [0012](0012-the-vault-format.md) (its file version) ·
**Superseded in part by:** [0057](0057-the-administrators-trust-model.md) ·
**Amended by:** the block 03-ledgergeneration, 2026-12-31 (attack-r21-3: the
device vault held to an anchor in the TPM; its Consequences amended in place)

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

## Alternatives

**A write counter in each entry's associated data**, kept in the header. Catches
one line put back; not a line taken away, and not the whole file.

**Leaving it**, and saying the file's history is part of what has to be
protected. A rule the file cannot keep is one that will be broken.

## Consequences

Every line of the file is the one its seal was made over, and a file put back
to an older version would still open under its seal alone. *Amended in place
2026-12-31 (03-ledgergeneration, attack-r21-3):* the machine's device vault is
held to an anchor in the TPM the file cannot reach — a monotonic counter at
`0x01A70012` and the record of the count it was begun at at `0x01A70013`
([0094](0094-one-state-model.md)'s table), laid by the one call that lays
atomos's indices as the machine is made, and begun by the act that makes the
vault, before its first file is written, so that no file carries the begin
itself, whose record anyone who reaches the TPM can write. The file carries the count it asked the counter to reach as it was
last written, as its third line (`anchored <count>`, the count in decimal
digits with no zero before its first, one text for each count) under the
seal; the
keyring writes the file with the next count, syncs it, then raises the
counter to it, and opens a file only at the counter's count or one above it
(a raise cut off, done then) — under a counter never raised past its begin,
only one above the begin. A file behind its counter — an older copy put
back, the TPM cleared, the counter raised from another system —, and a file
that carries a count while the counter was never begun or carries the
begin, are refused, said
(`KEYRING_DEVICE_VAULT_BEHIND`, `KEYRING_DEVICE_VAULT_UNANCHORED`) and never
repaired; the way back is the act that recovers the machine under the
administrator's key, which names its cause and keeps the device vault anew
(`KEYRING_DEVICE_VAULT_KEPT_ANEW`), as the messages say. A new installation
on the same TPM is refused the same way while the earlier installation's
anchors stand, until installing renews them under the TPM's owner
authorization (REQ-VAULT-374; 06-tpmownerauth, roadmap M4.64): no text
promises it as a way back before then (the coordinator's ruling 2 on
review2, 2027-01-01). The count is the TPM's, and counts
nothing of the vault's own: no generation (`atomos_tpm::anchor`). This anchor
holds the machine's device vault alone; a project's vault is not held to it.

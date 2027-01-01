# 0307 — `atomos-ledger`, the one log engine: C2SP tiles, one composite signature per checkpoint, RFC 9162's proofs, one anchor protocol

**Date:** 2026-12-23 ·
**Status:** amended; accepted -- the coordinator's decision R8-5 of 2026-12-22 (one
engine, built first as `atomos-ledger`), the owner's of 2026-12-22 21:53
("one verifier for everything: administrators' acts, approvals, hardware
changes, incidents, journals") and 21:54 (journald's sealing off, its
checkpoints the engine's), the addenda archreview-r15 R15-13, r21 R21-9
and r22 R22-8, R22-9 to the block that built it (ledgercore) ·
**Paragraphs:** §4, §5, §5d, §7; roadmap M9.33 · **Amends:**
[decision 0097](0097-the-velocity-brake.md) (the brake's ledger and its
anchor), [decision 0200](0200-the-ci-in-rust.md) (a word) · **Amended by:**
[decision 0097](0097-the-velocity-brake.md), 2026-12-25, as the
coordinator's rulings of 2026-12-23 shaped it (the brake's decisions the
engine's first log; one partial form a tile, measured on the ESP);
roadmap M22.270, 2026-12-31 (several writers of one log)

> **Amended 2026-12-25** (roadmap M4.178, block brakeledger): the brake's
> decisions are the engine's first log (decision 0097 as amended that
> day). Four things of the engine changed with it: `Directory` names a
> file by a rename that replaces nothing (`RENAME_NOREPLACE`) where it
> linked one, as the ESP's FAT, where the brake keeps its log, has no
> links; `Log::begin_anew` takes the entries of the pass it begins anew,
> its cause first, as one checkpoint; `Reader::entries` hands out every
> entry from a place on, the log held whole as `Reader::verify` holds it,
> each bundle read once; and **a tile keeps one partial form**: an append
> takes away, after its swap, every partial form narrower than the one it
> wrote of a tile it leaves partial, as it takes away every form of a tile
> it fills, and a reader of an older head reads the form it names from a
> wider one, as its prefix. Measured on the brake's log (4 KiB clusters,
> as the ESP's FAT has them), a form a checkpoint -- each holding every
> entry of its tile before it -- had piled up to 6.1 MiB within one tile
> where a machine whose clock NTS never set passes once an hour, and the
> level above to a form a closed tile. tlog-tiles' own clients fall back
> to the full tile alone; a log of this engine served to them keeps what
> they ask for at the hub that serves it, not on the machine.
>
> **Amended 2026-12-31** (roadmap M22.270, block credentialsync): a log
> may have several writers, each with a key of its own. `Log::among`
> opens a log whose head any of the writers it names signed, and the
> writer that appends signs the next checkpoint; a reader trusts the
> keys of every writer. The writers take the store one at a time, as one
> writer holds a directory: an append writes its tiles before it swaps
> the head, so a store they share -- a person's collections on
> Identity's server, written by each of their devices -- holds a lock or
> a lease for each append, as the backup target must; an append that
> finds the head moved since it opened the log is refused as moved, and
> its write is its own to make again. A person's collection is the
> engine's leaf kind of `atomos-collection`: each device's signed batch
> one entry, the order, a rollback and a fork the engine's checkpoints
> and proofs, and a collection's pruning statement carried out by
> `Log::prune`.

> **Amended 2027-01-01** (roadmap M18.6, block ledger; decision 0379 as
> D-20261230-2035 rewrote its writer, and finding simpler-r53-1): **the CA
> keeps no log of its own.** The authority's decisions of the table below
> are the admission register's (decision 0379), and the register has no
> writer of the CA's: each site's member agent logs the valid acts in a
> log of this engine and signs its checkpoints with its composite key,
> whose ECDSA half is born in the TPM (47-memberagent1), and a checkpoint
> counts once a majority of the voter set has cosigned it
> (47-certifiedlog). M18.6's "checkpoints signed in the TPM and
> countersigned by the other CA hosts" are theirs, and no second log is
> kept beside the register. A TPM's usage key already stands behind
> `Signer` (`atomos_tpm::note::NoteSigner`, M18.4, and the device signer's
> typed checkpoint operation, M4.69), so the "TPM signer's type" and "the
> CA's log" of the list under Consequences are done. **A log's export is
> its tile form** (the coordinator's ruling of 2027-01-01 on the ledger
> review's decision 3): the tiles, bundles and signed checkpoint are the
> files a copy carries, read by any reader with the verifier key alone;
> the copy written at every commit and its head adopted are M9.33's
> remainder (40-ledgerlogs). **What M18.6 added:** the verifiers'
> proofs -- the length law over every 64-bit size by Kani's harnesses
> (`#[cfg(kani)]`, for the router's VM, in no stage; written, their run
> owed after the landing on M0.140, the coordinator's note of 2027-01-01),
> by a property and by boundaries (REQ-OBSERVE-395), and a forger who
> holds every hash of the tree judged whole by a decision table per
> verifier (REQ-OBSERVE-396) -- and the import fuzzed: a log's store
> changed file by file and read whole (`verify_ledger_log`, a property
> over a directory; REQ-OBSERVE-397). That fuzzing's reading found a
> reader walking every tile below a signed minimum one by one, which a
> head held to no key can set to any size: `Reader::verify` and
> `Reader::entries` now count the tiles gone below it and read only those
> a listing of the store finds there. A power cut between an append and
> its checkpoint stays REQ-FLEET-300's tests.

## Context

The roadmap planned one job twice. M9.33 was "one engine for the
transparency log and the Management Server's ledger": C2SP tiles as
files, the head by compare and swap, write-once keys, TPM anchors per
instance (research `ms-refinement.md` §1.3, §1.5, §4.1). M18.6 planned
`atomos-ledger` apart, as a hash chain with checkpoints the TPM signs, and
M6.16, M10.33 and M16.2 hung on it. Meanwhile each executor began a chain
of its own: the velocity brake's ledger is a SHA-256 chain on the ESP
(decision 0097); backups sign their provenance with `ssh-keygen -Y` in
generated shell (`atomos-modules`' backup programs); journald sealed its
journals with FSPRG. Decisions 0230 and 0058, and the draft of 0276's
locked core, cite `atomos-ledger` -- and no record founded it.

A chain gives a head that commits to every entry and a length that shows
a rollback. A Merkle tree gives the same, and two things a chain cannot:
a proof that one entry is in a head, of a size logarithmic in the log's,
and a proof that a later head extends an earlier one. With those, a
witness co-signs heads it has checked to be consistent (C2SP's
tlog-witness), a device checks one manifest without the whole log, and
one verifier reads every log the same way.

## Decision

**One engine for every evidence path: `atomos-ledger`.** Every log atomos
keeps as evidence is a log of this crate, its entries opaque bytes whose
schema is the consumer's, and every log is checked by one verifier
(`Reader::verify`, and the readout the journal's checkpointer builds on
it). A reader needs the log's verifier key alone, never its signer, and
opens the store to read beside its writer (`Directory::read_only`: no
lock, nothing written); the writer's `Log` reads through the same
`Reader`.
The kinds of leaf, each the consumer's to define:

| Leaf | Consumer | State |
| --- | --- | --- |
| the brake's decisions | the updater, and every executor of decision 0097 | its own SHA-256 chain becomes leaves of a log of this engine (0097, amended here); built 2026-12-25 (M4.178): the machine's log on the ESP, kept for the security evidence's period by authenticated time |
| the journal's checkpoints | atomos's own journal checkpointer (03-sealer, roadmap M4.123) | planned on this crate; journald's FSS is off (the owner, 21:54) |
| the project's acts and approvals | the project ledger (M9.16, M9.39, M9.43) | planned |
| the authority's and the keyring's decisions | the admission register's logs, the sites' member agents' (decision 0379, 47-memberagent1; written 2027-01-01, it read "the CA's log (21-ledger, M18.6 re-pointed)"), trusteddialog | planned |
| signed manifests, release inclusion | the transparency log (M9.6, M9.45) | planned |
| backups' provenance | the backup service (32-backupd's addendum), the hub as a C2SP tlog-witness | planned; until then `ssh-keygen -Y` per snapshot |
| S3's and PostgreSQL's manifests | the S3 subset, the database's ledger table as its outbox (0230) | planned |
| evidence bundles | 46-auditevidence's manifest, exported as a checkpoint | planned |
| a person's collection's batches | `atomos-collection`: the person's credentials, the settings' synchronisation | built 2026-12-31 (M22.270): each device's signed batch an entry, each checkpoint signed by the device that appends (`Log::among`) |

**The format is C2SP's, the tree RFC 9162's.** The entries lie in bundles
and the tree in tiles of 256 hashes (<https://c2sp.org/tlog-tiles>); a
leaf is `SHA-256(0x00 || entry)`, a node `SHA-256(0x01 || left ||
right)` (RFC 9162 section 2.1.1; SHA-256 is the format's, not a choice);
inclusion and consistency proofs are made by RFC 9162's `PATH` and
`SUBPROOF` and verified by its algorithms of sections 2.1.3.2 and 2.1.4.2.
The head is a checkpoint (<https://c2sp.org/tlog-checkpoint>): the
origin, the size and the root, a C2SP signed note
(<https://c2sp.org/signed-note>). The vectors that hold it are the
specifications' own: transparency-dev/merkle's 196 probes of honest and
forged proofs, RFC 6962's reference tree, and the signed-note and
checkpoint examples.

**One composite signature a checkpoint.** CONTRIBUTING §4 makes every
signature atomos makes RFC 10073's `COMPSIG-MLDSA87-ECDSA-P384-SHA512`,
so a checkpoint is signed once by the composite
(`atomos_cryptography::signature`, the namespace `ledger`, context
`atomos/ledger/v1`), written as one signed-note line. signed-note assigns
the composite no type byte, so its type is `0xff` -- signed-note's byte
for a type it does not assign, which it recommends a longer identifier
follow -- followed by the DER of the composite's object identifier
`1.3.6.1.5.5.7.6.49` (`atomos_cryptography::signature::OID`), which no
other type begins with;
its key ID is signed-note's, the first four bytes of
`SHA-256(name || 0x0A || type || public key)`. A TPM's signer (atomos-tpm,
M18.4) is §4's exception for a key inside a TPM -- what the TPM offers --
and signs behind the same `Signer` trait, under a type of its own. Today
a `Verifier` reads the composite's type alone, and `Log::open` checks its
head with its signer's verifier: M18.4 adds the TPM's type to `Verifier`,
without which a TPM signer opens no log.

**Write-once keys and one head.** A store (`Store`) holds two kinds of
key. A tile's or a bundle's path names one content once a head covers it,
and is created, never changed: the store writes what is not there, finds
the same bytes as written, and hands back other bytes rather than writing
over them. The head is the one key that changes, and only by compare and
swap from the head its writer read. Before an append writes, its writer
holds what it extends to its head -- the head still the store's, the
stored tree's root the head's, the last partial bundle's entries their
leaves' -- so that a tile changed under the head is refused and never
signed into a fork. An append writes every bundle and tile the grown
tree adds, each synced, and only then swaps the head; taking away the
partial tiles it made needless -- every form of a tile it filled, and every
form narrower than the one it wrote of a tile it left partial (amended
2026-12-25) -- comes after the swap, and a failure there
says that the entries were appended (`Untidied`), so a caller never
appends them twice. **Nothing a cut leaves outlives the next step**: the
writer ends an unfinished tidy before it appends or prunes again, and
its opening finds what a writer cut off between swap and tidy left --
the partial forms of a tile the head holds full, and the narrower forms of
each tile it leaves partial, one listing a level -- at a bounded cost:
one append takes at most 256,000 entries (`MOST`, a thousand tiles, one
group of tlog-tiles' paths), so they lie in the group directory of each
level's last full tile or the one a thousand tiles before, two listings
a level of at most three thousand names each, whatever the log's size.
One function takes everything of a tile away -- its partial forms,
their directory and, for a prune, the tile -- for the tidy and the prune
alike. A writer cut off before the swap leaves the head it found and tiles
beyond it, which are no part of the log and which the next append
replaces where it writes ("files beyond the head are garbage, never
truth", ms-refinement §1.3). Many entries are one append and one
signature: a journal's second of entries is one checkpoint. The store in
a local directory (`Directory`) writes each file to a staging file,
syncs it and links it into place, renames the head into place, syncs the
directory -- and each directory above a file once while the store is
open, as a writer cut off may have made one unsynced -- and holds the
directory under the writer's lock. A store has one writer at a time: a
writer replaces what lies beyond its head trusting that no other writer
covers it meanwhile, which the lock holds here and a store without one
-- the backup target -- must hold otherwise.

**One anchor protocol.** The protocol brakeanchor model-checked for the
brake's ledger (0097, amended 2026-12-22) is the engine's
(`atomos_ledger::anchor`), its model check and mutants with it: a log
records, ahead of the TPM, the count it asks its counter for; the
counter's holder begins or raises it; a log behind its counter was put
back or lost. A log records that count in its checkpoint, on an
extension line, `anchored <count>`, covered by the log's signature; an
append that reads no counter keeps the last, so that a journal anchored
once a boot appends many times between. **An append never anchors over a
log behind its counter** (`anchor::kept`, the one decision the engine's
append and the brake's keep both take): it is refused, and only
`Log::begin_anew` -- its cause the entry it appends, the consumer's
record of why, as the brake's epoch is -- records the count over it. So
a copy put back is caught by the first append that reads the counter,
whoever writes: the model check explores the engine's append beside the
brake's passes, a writer that judges no epoch of its own -- the
journal's checkpointer -- and shows the refusal needed by a mutant
without it. The counter is
read through the trait `Anchor`; the brake's is the machine's reading of
its clock unit's files, the NV indices `0x01A70003` and `0x01A70004` of
decision 0094. No other NV index is defined here: a log anchored by
another instance takes a row of 0094's table first.

**Pruning removes entries, never leaves.** A range below a minimum index
loses its bundles and leaf tiles, as tlog-tiles allows; the tiles above
hold its leaves, so every root, every proof of a leaf at or above the
minimum and every consistency proof between sizes at or above it stay.
**The minimum is signed** before anything is removed, on a second
extension line, `pruned <minimum>`, after `anchored`: verification counts
a bundle or leaf tile gone below it as pruned -- a leaf tile left still
held to the tile above, so that a power cut inside a prune reads as
pruned, never as lost -- and refuses any gone above it as lost, so that
nothing an administrator's act recorded vanishes without an error. A
lower minimum asked later changes nothing, and every prune takes away
everything of every tile below its minimum again -- the partial forms a
cut left included -- so that a prune cut off is ended by the next, and
no byte of a pruned entry stays in the store. A file staged and never
linked -- a power cut inside the store -- is taken away by the store's
next opening, which every writer goes through before it writes.

**Every entry handed out is proven.** `Reader::entry` holds the entry to
the head's root by its inclusion proof, made from the stored tiles; a
bundle changed under the head is refused, never returned. A reader that
holds a head its writer has since moved on from reads a partial tile
taken away once its full tile was written as the full tile's prefix, as
tlog-tiles' clients do -- and one taken away once a wider form was written
as that form's prefix (amended 2026-12-25), looking again where the form it
listed was taken away before it read it, a wider one each time -- and goes
on verifying beside the writer.

**The words.** A checkpoint is what a log signs over its tree; "seal"
names the TPM's confidentiality primitive alone -- the vault's, the early
key's, the host key's (decision 0065) -- and is never a checkpoint's
word. "Ledger" names this crate's logs alone. So the CI driver's record
of what the running jobs hold of the machine is its **allotment**
(`atomos_ci::allotment`, decision 0200 amended), and the Archive
Manager's record of the partial files its operations write is its
**register** (`atomos_archive_manager_model::register`). The pools'
record of 04-poolledger and the test strategy's escape ledger (decision
0259, `docs/escapes.md`) take other words when their blocks start.

## Alternatives

- **A hash chain of its own for the CA (M18.6 as planned).** It proves a
  head and a rollback and nothing else: no proof of one entry, no
  consistency, no witness. Two formats, two verifiers, two test suites
  for one job. Not taken (R8-5).
- **The brake's ledger kept apart** (R15-13's option (b)). One verifier
  for everything, the owner's 21:53, rules it out.
- **Two signature lines, Ed25519 beside the composite** (archreview-r22
  strand F-9), so that C2SP's tools verify the log's own line. An Ed25519
  signature atomos makes is no signature §4 allows; a verifier that
  needs both lines checks two keys for one claim. Not taken; a C2SP
  witness co-signs with its own key and type.
- **Kani harnesses on the proof verifier in this block.** Q-642 admits
  Kani as an analysis tool on the router's VM, in no stage, its harnesses
  under `#[cfg(kani)]` (roadmap M0.140). Not written here: every hash of
  the verifier goes through OpenSSL's SHA-256 (`atomos_cryptography`),
  foreign code Kani cannot run, so a harness needs a hash stub of its own
  first -- M0.140's work, which names the verifier among its decisions.
  Until then the verifier is held by an exhaustive check of every
  inclusion and consistency proof of every tree up to 40 leaves against
  the RFC's recursive definition, by the probes of every way of forging
  a proof, and by property tests over appends.
- **The anchor's count as a leaf.** It would make the engine read its
  consumers' leaves. The extension line keeps leaves opaque, at the cost
  tlog-checkpoint names: a monitor cannot audit an extension line, and an
  ML-DSA-44 cosignature does not cover one. The line is the writer's own
  record, covered by the writer's own signature.
- **Keys named by index and hash on the local disk** (ms-refinement §1.3's
  form for the backup target). Locally, one writer holds the directory's
  lock and replaces what lies beyond its head; on a target that refuses
  to overwrite, the backup target's keys carry the hash -- M9.33's
  remaining part.

## Consequences

- One engine, one format and one verifier for every evidence path, and
  proofs a device, a witness or an auditor checks without the whole log.
- A checkpoint costs one composite signature, 4,635 to 4,731 bytes, once
  an append, not once an entry.
- The anchor binds a log's count of anchored passes, not its content: a
  writer of the store who keeps the count can rewrite what the count
  covers. The head's hash beside the count, in an index written only
  under a policy of the signed image's measurements, is roadmap M4.78 --
  a second reading of the same `Anchor`.
- The journal checkpointer's forward-secure signer (research
  `ownsealer-report.md`: an Ed25519 key an epoch, erased after use) is a
  software key, which §4 allows only as the composite: a composite key an
  epoch, or an exception of the owner's, is that block's question.
- Left for later rows: the commit with the backup target and the adoption
  of its head (M9.33's remaining part); the CA's log (21-ledger); the
  Management Server's ledger and its head in etcd; the brake's ledger
  moved onto the engine; the journal's checkpointer and its one readout;
  backups as leaves with the hub as a witness; the TPM signer's type in
  `Verifier` (M18.4); Kani harnesses on `verify_inclusion` and
  `verify_consistency`, a hash stub first (M0.140).

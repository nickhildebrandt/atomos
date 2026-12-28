# 0304 -- The boot side heals itself: one writer, a one-block commit, nothing only on the ESP

**Date:** 2026-12-30 · **Status:** proposed; drafted 2026-12-23 by the
study bootheal (`decision-0304-draft.md`), written into the records by the
block espcommit at the coordinator's ruling of 2026-12-30 20:55, with
each part still to be built named with its roadmap row; the healing
itself the owner's (D-20261223-0428, by voice, 2026-12-23 about 04:33: a
proper method of self-healing, really and properly checked and tested),
the named exception to D-20261223-0423-2; the method the builders'
within it; three points open for the owner (the study's section 13:
tampering, the rig, the payload's room) · **Paragraphs:** §6, §12, §13 ·
**Cites:** [0003](0003-esp-on-every-pool-disk.md),
[0061](0061-the-system-on-partitions-of-its-own.md),
[0065](0065-the-signed-pcr-policy.md),
[0067](0067-atomos-writes-its-own-updates.md),
[0078](0078-the-tpm-anchored-minimum-version.md),
[0082](0082-no-compatibility-before-1-0.md),
[0094](0094-one-state-model.md),
[0133](0133-the-installer-lays-out-the-disk-s-own-sectors.md),
[0258](0258-the-vault-sealed-to-the-tpm-at-installation.md) ·
**Amends:** [0094](0094-one-state-model.md) (the machine record's
anchor), [0133](0133-the-installer-lays-out-the-disk-s-own-sectors.md)
(the ESP's room for the record),
[0258](0258-the-vault-sealed-to-the-tpm-at-installation.md) (the vault's
files kept in the record), each by its amendment of 2026-12-31 below ·
**Roadmap:** M7.60 to M7.64, M7.66, M7.67

## Context

The ESP is FAT32 because firmware reads nothing else. FAT has no journal
and no checksum; a change is several writes in several places, and
Linux's vfat orders none of them without `dirsync` and flushes none
without `fsync`. Until this decision several programs wrote the ESP
through `/efi`, mounted read-write for the machine's whole run, which
left it dirty at every start (47-espdirty, the test laptop, 2026-12-22);
the machine ID, the sealed vault, the SSH host key, the brake's ledger,
the boot counts and other machine files lay only on it, and on a
one-disk machine the UKIs, the loader and the manifests too; nothing
checked it beyond one repair of names.

## Decision

**Every damage to the boot side of a boot-set disk is impossible, healed
by the running system, or reported with its remedy.** The device
assumption, stated wherever "before or after" is claimed: the device
honours flushes and writes a physical block whole or not at all; devices
that break it, and the firmware's own writes, are the residual, measured.

Where each part stands, by its roadmap row: item 2 is built in
`atomos_fat::transaction` (M7.60, part 1, 2026-12-30), the alignment of
the geometry to the physical block and the breakers waiting in its part
2 (60-espcommit2); item 1 waits in M7.63 (espwriter); item 3 in M7.61
(the machine record) and M7.62 (the boot payload); items 4 to 6 in M7.64
(bootheal); item 7 in M7.67 (bootreport); item 8 in M7.66
(setupbootrepair).

1. **One writer per piece** (M7.63). The partition table: the installer
   core's layout code alone (the healer never writes one). The ESP's
   file system: atomos-fat. The boot region's contents and the machine
   record: the boot set's writer, `atomos-bootset`, run as oneshot units
   with the boot set's ESP devices and both slots' partitions of each
   boot disk, no network, no socket. The update writer (no socket, 0067)
   writes the free slot and its payload; `atomos-bootset@put` follows it
   and puts the version in place on every ESP; `atomos-bootset@bless`
   replaces `systemd-bless-boot`; machine-record entries are handed over
   in a root-only directory under `/run`; readers take a shared lock on
   the device. No ESP is mounted read-write; `/efi` goes; PID 1 writes no
   ESP.
2. **One way of writing an ESP**, atomos-fat's transaction (M7.60): the
   new tree beside the old, allocated only in table blocks
   (`max(logical sector, physical block, 4096 bytes)`) that hold no
   cluster of the old tree -- every cluster its chains reach, each to its
   end mark, and every cluster in use in either copy of the table; every
   directory whose parent is copied copied too, `.` and `..` rewritten;
   table copy 2 then copy 1, each flushed; read back and held to every
   file's bytes; then **one block** -- the block holding the commit
   directory's entry, for an owned ESP the root directory's cluster 2 --
   written and flushed; the old tree's clusters released afterwards,
   never in a table block the new tree holds; FSInfo last. Table block 0
   and sector 0 only on a fresh volume. `EFI/Linux` keeps zeroed slack so
   the firmware's renames never grow it. A volume where a chain runs
   into another or into itself is refused, the damage named: what is
   reached there cannot be told from what is not. On an ESP atomos owns,
   release gives back every cluster in use that the new tree does not
   reach, whoever left it (D-20261223-0428); on another system's ESP
   atomos shares, it gives back only what atomos allocated, and until
   the machine record (M7.61) names those clusters it gives back none
   and says so (D-20261223-0423-2).
3. **Nothing lives only on the ESP** (M7.61, M7.62). Each slot's system
   partition carries its **boot payload** in its last 256 MiB (the room:
   the owner's question 3): the UKI, the loader and the signed manifest,
   which names both. The machine files live in the **machine record**,
   two copies on every ESP outside the FAT tree (the reserved sectors;
   the partition's last 4 MiB), each with a generation anchored in a TPM
   NV counter, a checksum and the vault tag of M7.33, and with **the
   intent**: every file the ESP's tree must hold, its size, hash and boot
   count, and atomos's `Boot####` entry. Before the vault opens, every
   distinct `vault.tpm` among the checksummed copies is handed on, newest
   first, until the TPM unseals one.
4. **Check and heal** (M7.64). Before `boot-complete.target` only the
   started version's count is mirrored to every ESP. After it, daily and
   after every write, every ESP and both slots of every boot disk are
   checked against the intent; whatever differs is healed, one disk at a
   time, from sources that verify: bytes a manifest of the project's
   administrators names, of a version the intent names, at or above the
   minimum; slot blocks the hash tree proves; record entries whose tag
   verifies, of the newest anchored generation; atomos's own `Boot####`,
   written only when missing or different. A heal never removes a
   version the intent names; tries-left after a heal is the minimum over
   the intent and every readable name, a count no source knows is none
   left. A heal never writes a foreign file and never removes one, except
   a file on a path systemd-boot or the stub reads and measures, moved
   aside as evidence *(question 1)*. Heals are limited per disk per day.
5. **Damage and departure** (M7.64). Damage: anything atomos wrote that
   no longer reads back as written, on a disk whose serial is in the boot
   set's list and whose partition GUIDs match the record -- including a
   copy one generation behind after an interrupted write, a damaged
   slot, a lost `Boot####`. A departure -- a disk new, foreign or
   replaced by hand, a layout no longer the record's, a GPT copy whose
   CRC fails, a pin a person set, another system's `BootOrder`, a
   foreign file off the measured paths -- is detected and warned of
   (D-20261223-0423-2) and completed by `atomos disk repair`, which
   writes by the same transaction from the same sources.
6. **Accident and tampering** (M7.64) are healed alike, as a heal writes
   only verified bytes; tampering's traces (an owned file well-formed
   with other bytes, an unknown file on a read path, a tag failing while
   its checksum holds, distinct `vault.tpm` candidates, a generation
   below the anchor) raise the highest alarm and keep the foreign bytes
   as evidence -- the old tree's clusters unreleased on the ESP, a copy
   on the state dataset where there is a pool, 256 MiB at most -- shown
   until acknowledged *(question 1)*. The TPM event log is not read on
   the machine (0078); attestation reads it.
7. **Reported** (M7.67), every healing: the journal (one `MESSAGE_ID` per
   kind), `atomos status`'s boot side, the fleet's metric. A second
   medium-caused heal of a disk within 30 days, a failed write or the
   device's own warning (through the one hardware library): "replace
   this disk", diskreplace's path.
8. **A one-disk machine that no longer starts** (M7.66) is healed by the
   project's installation medium, after the key it asks for first
   (D-20261222-2049), with the same library and sources.

## Alternatives

fsck-style repair at start (guesses intent, loses data by design, keeps
the mount); rewriting the whole ESP (erases foreign files; a cut leaves
no volume on one disk); md RAID1 (0003; firmware writes one member); the
mounted ESP healed afterwards; temp file and rename (per file at best);
the active-FAT flip (edk2 refuses mirroring off); a static FAT of
preallocated files (the strongest alternative, the fallback if the
transaction's table handling proves weak; not chosen because shared
ESPs, Setup and `disk repair` need the general writer anyway); a
resident Varlink service (0067's no-socket rule); UKIs in the ESP's tail
or the verity partition (room); machine files in a second FAT file or on
the pool; a second ESP per disk; the event log on the machine (0078).
Reasons in the study, section 9.

## Consequences

- The records this one changes take the change as each part is built,
  in the block that builds it (63-espwriter2's item 7 for 0067 and 0003;
  the machine record's for 0258, 0094 and the vault's question; the
  geometry's, 60-espcommit2, for 0133): 0003, a disagreement an
  interrupted write left is healed, not only reported; 0067, the ESP no
  longer written through its mounted file system, putting in place and
  ranking by transaction, run by the boot set's writer after the update
  writer, PID 1's repair of names on one chain removed, the boot set's
  writer writing proven blocks of both slots; 0133, the ESP's reserved
  sectors covering 4 MiB and the FAT volume ending 4 MiB before the
  partition; 0258, the sealed vault and the machine ID moved from FAT
  files into the machine record; 0094, a new NV counter, the record's
  generation.
- The slot's payload room per the owner's answer to question 3;
  `atomos_image::disk` and `disk::holds` follow it (M7.62).
- The build writer's geometry: 4 MiB reserved, the volume 4 MiB short,
  clusters aligned to the physical block, the information sector in a
  physical block of its own; goldens re-blessed (60-espcommit2, M7.60).
- PID 1's ESP code shrinks to reading: the record, the `vault.tpm`
  candidates, the try-left state. The pair repair, aliases, `.doubled`,
  `sealed_key::spread` and the fuzz target `repair_esp` go (M7.63).
- 47-espdirty's dirty bit cannot arise once `/efi` goes.
- Claims: `boot:esp_whole` per ESP (breaker: a byte of a UKI flipped,
  healed and reported), `boot:record_two_copies` (breaker: copy B
  zeroed, healed), `boot:payload_verified` per slot (breaker: a payload
  byte flipped), `boot:entry_present` per boot disk (breaker: its
  `Boot####` deleted, written again), `boot:esp_tampering_suspected`
  raised by its breakers (M7.64).
- A shared ESP fills by every update until the machine record names
  atomos's clusters: its old copies stay in use, and a transaction that
  does not fit says so with what holds the room.
- No compatibility: machines installed before take the new layout by
  reinstallation (decision 0082).

## Amended 2026-12-31: the machine record as built (roadmap M7.61, the block machinerecord)

§3's record is the crate `atomos-machine-record`, the one reader and writer
of the format (C-TECHNOLOGIES-1, `ci/technologies.tsv`; fuzzed as
`machine_record`).
It links no cryptography and no TPM, so that PID 1 reads it before the
vault opens: a reader hands it the SHA-256 of a copy, the verdict of the
copy's tag and the anchor protocol's verdict; none is computed in it.

- **Where.** Copy A lies from the partition's byte 256 KiB -- sector 64 of
  a disk of 4096-byte sectors, past the boot sector, FSInfo and their
  backups of every sector size -- to the end of the 4 MiB the volume
  reserves; copy B in the partition's last 4 MiB, beyond the volume. Both
  are found from the partition's length alone, never from a boot sector,
  so that a volume whose boot sector is lost still yields its record
  (REQ-BOOT-247). The room is atomos-fat's one geometry of an ESP
  (`atomos_fat::write::Room`, which `Format::ESP` keeps), and the record's
  regions take its numbers from there. Amended thereby: 0133's 32 reserved
  sectors are 8192 of 512 bytes and 1024 of 4096 on an ESP, and
  `BPB_TotSec32` counts the volume alone. The data region's alignment to
  the physical block stays 60-espcommit2's (M7.60, part 2): with the room
  kept, an ESP of a gibibyte in 512-byte sectors lays its data region half
  a block of 4096 bytes off, so that §2's torn block holds on a 512e disk
  only at the sizes whose region lies on a block (1038 MiB the first from
  a gibibyte up) until that part aligns every size. A writer writes a copy
  only on an ESP whose volume leaves the room -- its reserved sectors at
  least 4 MiB, its volume ending at least 4 MiB before its partition, as
  atomos-fat reads them --; an ESP laid before is a departure, and a
  machine installed before takes the layout by reinstallation (0082).
- **A copy.** The magic `atomos record\n` and two zero bytes, and no
  format number (D-20261223-0809); the ESP's unique partition GUID; the
  generation; the anchor's count, or none; the body's length; the body of
  entries; the checksum, SHA-256; the tag, HMAC-SHA-256 -- both over the
  head and the body, so that the generation and the ESP are covered before
  the vault opens and a copy moved to another ESP is no copy of it
  (REQ-BOOT-248).
- **Entries**, each its kind, length and value, typed and bounded
  (REQ-BOOT-253): the machine files that exist today, each labelled with
  the path its owner gives it in the ESP's tree -- the machine's ID,
  `MEMBERS.ID`, `pools.id`, `SETTINGS.YML`, the vault's seal, master wrap,
  escrow and passphrase wrap of that ESP, the sealed SSH host key,
  `update-refused`, `update-prefix` (the beginning of a system a push cut
  short, roadmap M9.82), all under `EFI/ATOMOS/` --, each intended file
  (path, size, SHA-256, boot count), atomos's `Boot####` entry with its
  place in `BootOrder`, and each setting's selection (keyboard, time zone:
  value, actor, time, client). An intended path is one atomos's FAT
  writers write: every name of it by the one rule of a name on FAT
  (`atomos_fat::names`), one path in any case as FAT matches it, and no
  file at a directory of another's -- an intent the writers could not lay
  out would fail its heal at every start. The files of blocks not yet
  landed (the LAK blob, boot approvals and key blobs, signed acts, the
  floor manifest, the early key) are kinds their blocks add -- no PIN
  object: there is no start PIN (D-20261230-0009); a kind a reader does
  not know passes a write unchanged, in its place among its kind's
  (REQ-BOOT-252). **A kind's layout and bound are fixed for as long as the
  kind is written**: an older image after a fallback reads a newer copy,
  and a field added or a bound raised would have it refuse the copy, the
  vault's files with it; what a kind needs beyond its layout is a new
  kind. The brake's ledger is no entry: it is a log of tiles under its own
  anchor (0097, 0307), larger than a copy.
- **Which copy counts** (`atomos_machine_record::chosen`). Before the
  vault opens, every distinct set of the vault's files among the copies
  whose checksum holds -- those of the ESP the machine started from first,
  never pushed out by another disk's, then the others', each newest first
  -- and a selection from the newest such copy; six ESPs read at most, the
  one the machine started from among them, each copy no further than its
  room (REQ-BOOT-249; the coordinator, 2026-12-31: a disk brought to the
  machine cannot crowd out its own sets, nor have PID 1 read without end); after it, the newest copy whose tag holds and whose
  anchor `atomos_ledger::anchor::behind` does not read as behind
  (REQ-BOOT-250). A write gives the generation one above every copy whose
  tag holds, behind or not -- so that a record begun anew over copies left
  from before still writes the newest -- and the anchor `anchor::kept`
  gives, writes on each ESP the copy that does not count, else the older,
  reads it back, and only then begins or raises the counter as
  `anchor::asked` says (REQ-BOOT-251), in the order
  `atomos_machine_record::write` gives the writer and the model check
  alike. The record's holder keeps the brake's holder's two rules (0097,
  amended 2026-12-22): a record of the begin found unwritten under a
  counted counter is written with the count read, at the read, and a raise
  comes only over a written record -- else a begin cut before its record
  leaves the first copies counting for ever. After the vault opens, the
  seal that opened it is held to the vault's files of the copy that
  counts; a seal from an older copy that opened it is a trace of
  tampering, said, and sealed again by the boot set's writer (M7.33).
- **The anchor** is the second instance of the one protocol, beside the
  brake's ledger: the counter `0x01A7000A` and the record of its begin
  `0x01A7000B` (0094, amended the same day), defined by Setup with the
  others. The handles other blocks claim before they land --
  `0x01A70005` retired, sealermoment's, sealroot's two and its gate,
  tpmservicecore's -- are `atomos_cryptography::tpm_policy::nv::Reserved`,
  the one list of them, which no index takes. What binds is the count of the writes that
  reached the counter: copies of writes that share a count -- the TPM not
  answering, or a write cut before its raise and the one after it -- can
  stand for one another, the window one write wide.
- **The key** is HKDF-SHA256 of the vault's unlock key under the label
  `atomos machine record` (`atomos_vault::Vault::machine_record_key`),
  derived, never kept. It is a MAC: 0074's `mac` row names HMAC "for the
  protocols that fix it", and M7.33 fixes it for the record -- a
  nonce-based AEAD's tag would need a nonce kept unique across every ESP's
  every write, and a signature's public half buys nothing where the one
  who verifies is the one who tags.
- **Before the vault opens**, PID 1 reads both copies of every ESP the
  kernel shows, the one the machine started from first, each held to its
  checksum by the kernel's SHA-256 (`atomos_init::esp::record`), after it
  has read the machine's ID from the ESP's FAT tree: nothing of a copy,
  nor a copy whose SHA-256 the kernel did not take, makes or changes the
  machine's ID. It hands every distinct set of the vault's files, newest
  first and six at most -- two copies on each of the boot set's three
  ESPs at most --, to `/run/atomos-init/vault/<n>/` under the names the
  ESP gives them, and what it found of each copy to
  `/run/atomos-init/esp-findings` (`atomos_machine_record::handed`). The
  keyring tries each set as it tries a seal on the ESP, before the seal
  the ESP's tree keeps, which stays until the writers move the vault's
  files into the record. A machine without a vault keeps no record -- a
  record without the vault's tag would be a way round the tag -- and
  where no room of any ESP holds a record's bytes, PID 1 hands on
  nothing, writes nothing and says nothing (the coordinator, 2026-12-30).

Built beside it: the counter's one holder, `atomos_tpm::anchor`, which the
brake's ledger and the record share; the device's installation writing
the record anew on every ESP behind the place it is given
(`atomos_tpm::device`, run today by the test's stand-in for Setup); and
the QEMU claim -- the tree's seal and master wrap spoiled, the vault opens
from the set the record handed on; both copies zeroed as well, it stays
shut, said. The units that open the vault are shown the handed sets of
their own `/run`.

Not yet built, and the row's: Setup's writing of the record, whole and
after its seal, which is 06-setupseals' (the coordinator, 2026-12-30),
`atomos install` and `install --beside` with its two files under
`EFI/ATOMOS/`, moving the machine files from the FAT tree into the
record, the tag's check of the machine files before the binding takes
effect (06-esptag's, folded in here), the brake's log under the record's
counter (its own pair going in that commit), the host key's record
(hostidentitykept's `host.rec`, with its writer and reader), and the
claim `boot:no_secret_on_esp` -- 61-machinerecord2's, after this block
and espwriter2 (the coordinator, 2026-12-30 22:04).

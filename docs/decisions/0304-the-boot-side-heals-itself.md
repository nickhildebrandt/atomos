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

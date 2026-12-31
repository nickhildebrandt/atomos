// SPDX-License-Identifier: Apache-2.0

//! A boot disk's layout as every disk atomos writes it ([decision 0027],
//! [decision 0061], Q-403): the sizes of the ESP and the two slots, the
//! slots' names in the table and the two slots found in a table, where the
//! firmware and systemd-boot find their programs, and how a version is
//! named -- what the build, the installer and the updater on the machine
//! read alike. The disk is written by `atomos_image::disk`, the build's
//! side.
//!
//! | Partition | Type | Size |
//! | --- | --- | --- |
//! | ESP | EFI System, FAT32 | [`ESP`]: systemd-boot, the UKIs of both slots and the ESP's atomos files |
//! | System A | Root (x86-64) | [`SYSTEM`]: the system image, read-only, compressed, `atomos-a` |
//! | Verity A | Root verity (x86-64) | [`VERITY`]: its hash tree and parity, `atomos-a-verity` |
//! | System B | Root (x86-64) | [`SYSTEM`], `atomos-b`, empty until an update writes it |
//! | Verity B | Root verity (x86-64) | [`VERITY`], `atomos-b-verity` likewise |
//!
//! **A version is its build's moment** (Q-325), UTC to the minute, written
//! `20261209t0130z`: the name of its UKI carries it ([`boot_image`]), never
//! the bytes of the system or the UKI, which stay the same for the same
//! inputs (§13).
//!
//! **The sizes are fixed** -- a requirement of the system, never a
//! parameter -- so that every disk of every machine has room for the
//! largest system atomos can build, and an update never finds a slot too
//! small. [`BOOT_DISK`] follows from them: the least a disk of atomos's is.
//! Every partition starts on a mebibyte ([`ALIGNMENT`]).
//!
//! [decision 0027]: ../../../docs/decisions/0027-every-disk-from-one-layout.md
//! [decision 0061]: ../../../docs/decisions/0061-the-system-on-partitions-of-its-own.md

use crate::esp::BOOT_IMAGES;
use crate::gpt::{self, Kind};
use crate::sector;

/// Where everything is aligned: one mebibyte.
pub const ALIGNMENT: u64 = 1 << 20;

/// A mebibyte in sectors of `sector`'s size: where everything is aligned.
#[must_use]
pub fn aligned(sector: sector::Size) -> u64 {
    ALIGNMENT / sector.bytes()
}

/// The EFI System Partition: one gibibyte, on every disk of the boot set
/// (Q-403; decision 0003 as amended 2026-12-20). Two UKIs
/// of a kernel, a small initramfs and a command line -- about a hundred
/// megabytes each -- and the ESP's atomos files, the machine's ID and its
/// settings, many times over; FAT32's tables take four megabytes of it.
pub const ESP: u64 = 1 << 30;

/// A slot for the system image: eight gibibytes (decision 0061). The largest
/// system atomos can plausibly build -- a GNOME desktop, an office suite,
/// every firmware, developer tools -- packs to
/// about five at 128 KiB blocks ([measurement 0092]: 5.0 GiB, 6.5 on the
/// most pessimistic ratio, 6.8 with every recommend), and the 64 KiB blocks
/// of the image's squashfs (`atomos_image::squashfs::BLOCK_SIZE`) make an
/// image 1.9 to 3.6 % larger ([measurement 0196]): 5.2, 6.7 and 7.0 GiB at
/// most; the rest is the margin for the images of Debian releases to come,
/// which are not smaller.
///
/// [measurement 0092]: ../../../docs/measurements/0092-erofs-or-squashfs.md
/// [measurement 0196]: ../../../docs/measurements/0196-the-system-read-from-its-slot.md
pub const SYSTEM: u64 = 8 << 30;

/// A slot's verity partition: room for the hash tree of a full [`SYSTEM`]
/// slot -- 64.5 MiB -- and its parity at two roots -- 65.3 MiB -- twice
/// over, so that more roots stay possible without a new layout.
pub const VERITY: u64 = 256 << 20;

/// The least a disk of the boot set is, without a pool: the table and its
/// backup, the ESP and both slots, each on a mebibyte -- the same in sectors
/// of either size.
pub const BOOT_DISK: u64 = ALIGNMENT + ESP + 2 * (SYSTEM + VERITY) + ALIGNMENT;

/// The names of the slots' partitions in the table, in the order they lie
/// on the disk: slot A's system and verity partition, then slot B's. Set
/// once, when the disk is laid out or atomos installed beside another
/// system, and never changed: a slot is known by where it lies, and the
/// system it holds by its verity partition's top block, which the root
/// hash is the digest of (decision 0067).
pub const SLOT_NAMES: [&str; 4] = ["atomos-a", "atomos-a-verity", "atomos-b", "atomos-b-verity"];

/// What every name of a version's UKI begins with.
pub(crate) const NAMED: &str = "atomos_";

/// What `version` is called where it is named: `atomos_20261209t0130z`,
/// the stem of its UKI's name on the ESP.
#[must_use]
pub fn version_name(version: &str) -> String {
    format!("{NAMED}{version}")
}

/// Where on the ESP the UKI of `version` lies:
/// `EFI/ATOMOS/atomos_20261209t0130z.efi`, which the version's two entries
/// start (`atomos_image::entries`) -- never under `EFI/Linux/`, where
/// systemd-boot would list an entry of its own for it. Its name never
/// changes: a version's tries are counted in its system entry's name.
#[must_use]
pub fn boot_image(version: &str) -> String {
    format!("{BOOT_IMAGES}/{NAMED}{version}.efi")
}

/// The version `name` names: what follows [`version_name`]'s beginning,
/// a version as a build writes one ([`crate::esp::is_version`]).
/// Nothing for a name of anybody else's.
#[must_use]
pub fn version_of(name: &str) -> Option<&str> {
    name.strip_prefix(NAMED)
        .filter(|version| crate::esp::is_version(version))
}

/// Where the firmware looks for the program it starts: systemd-boot, on a
/// disk whose system is in a slot; the UKI itself, on one a test lays out
/// around a UKI with no system of its own to read -- the prober's.
pub const BOOT_FILE: &str = "EFI/BOOT/BOOTX64.EFI";

/// Where systemd-boot is on an ESP atomos shares with another system
/// (decision 0061): under a directory of atomos's own, which a boot entry
/// names, in the eight-and-three name the firmware finds in whichever case.
pub const BESIDE_LOADER: &str = "EFI/ATOMOS/ATOMOS.EFI";

/// Where on the ESP the machine finds the partitions it may create its
/// pools on (Q-370): `EFI/ATOMOS/members.id`, in the eight-and-three name
/// atomos's FAT writer writes, beside the machine's ID.
pub const MEMBERS_FILE: &str = "EFI/ATOMOS/MEMBERS.ID";

/// The installation's mark that the machine's SSH host key is to be made:
/// on the ESP of every disk atomos lays out with a system in its slot -- an
/// installation, never a medium, whose atomos Setup makes no key -- in the
/// eight-and-three name atomos's FAT writer writes, where the running
/// machine reads `atomos_init_interface::sealed_key::HOST_KEY`'s mark in whichever
/// case. The first start that finds it and no sealed key makes and seals a
/// key, and takes it away once the key is put; a start that finds neither
/// makes none, as a key made then would be another identity than the one
/// the machine had (roadmap M4.276). A disk laid out anew -- installing
/// anew -- is a new installation, and carries it again.
pub const HOST_KEY_TO_MAKE: &str = "EFI/ATOMOS/SSH/HOST.NEW";

/// What [`HOST_KEY_TO_MAKE`] holds: words for whoever looks, as only that it
/// is there is read.
pub const HOST_KEY_TO_MAKE_SAYS: &[u8] =
    b"atomos: the first start of this installation makes and seals its SSH host key\n";

/// One of a disk's two slots, as the table found on it holds them: the
/// system's partition, and the verity partition right after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    /// The partition of the root's type.
    pub system: gpt::Held,
    /// Its verity partition.
    pub verity: gpt::Held,
}

/// The two slots of the table `found`, in the order they lie on the disk --
/// A, then B -- each a partition of the root's type and one of its verity's
/// that begins where it ends, named as [`SLOT_NAMES`] names them, as every
/// disk atomos writes lays them out and `install --beside` places them.
/// Nothing for a table that does not hold exactly two so named: an
/// installation medium's systems are no slots, though two of them lie as two
/// would (`atomos_image::installer`), and an update never writes one.
#[must_use]
pub fn slots(found: &gpt::Found) -> Option<[Slot; 2]> {
    let held = found.held();
    let mut slots: Vec<Slot> = held
        .iter()
        .filter(|system| system.kind == Kind::Root.guid())
        .filter_map(|system| {
            let verity = held.iter().find(|verity| {
                verity.kind == Kind::RootVerity.guid()
                    && verity.extent.first() == system.extent.end()
            })?;
            Some(Slot {
                system: system.clone(),
                verity: verity.clone(),
            })
        })
        .collect();
    slots.sort_by_key(|slot| slot.system.extent.first());
    let named = slots
        .iter()
        .flat_map(|slot| [slot.system.name.as_str(), slot.verity.name.as_str()]);
    if !named.eq(SLOT_NAMES) {
        return None;
    }
    slots.try_into().ok()
}

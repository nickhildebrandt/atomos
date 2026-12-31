// SPDX-License-Identifier: Apache-2.0

//! The disks the installer lays out for a machine, each in the logical
//! sectors of where it goes (decisions 0133 and 0141): an installed
//! machine's, one for each disk its settings name, by its role
//! ([`installed_disk`]), and a virtual machine's, its one disk with a
//! partition for each of its pools ([`virtual_data`], [`around_the_uki`]).
//! Both are the one layout ([`atomos_image::disk`]): on a disk of the boot
//! set the UKI on an ESP, the system and its verity partition in slot A,
//! slot B empty (decisions 0003 and 0061 as amended 2026-12-20), and the
//! pools' members marked and empty, which the machine creates its pools on
//! (Q-370).
//!
//! The disk's and the ESP's identifiers are **derived**, never random: from
//! the machine's name -- and an installed disk's serial -- so that two
//! machines' are two. The pools' members' GUIDs are **drawn** as the disk is
//! written ([`drawn`]), for an installed machine and a virtual machine
//! alike (Q-543): nobody may foresee the GUID a machine takes a partition
//! as its member by (Q-370), and a written disk is a delivery, not a build
//! product -- the build's outputs are what is reproducible (§13).

use atomos_image::disk;

/// Why a disk was not laid out.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An installed machine's disk does not hold what it is to (Q-070).
    #[error("the disk")]
    TooSmall(#[from] disk::TooSmall),

    /// No randomness to draw a member's GUID from.
    #[error("drawing the GUID of a member of a pool")]
    Drawn(#[source] atomos_cryptography::random::Unavailable),
}

/// What a disk of the boot set carries in its boot region: the UKI and
/// `beside` it what the installer writes to every ESP of the boot set --
/// the machine's ID, the copy of its settings and the list of its pools'
/// members (Q-130, Q-370) -- and the system in slot A.
pub type Region<'a> = (
    &'a [u8],
    &'a [atomos_fat::write::File<'a>],
    Option<disk::System<'a>>,
);

/// One disk of an installed machine (V4), by its role (decisions 0003 and
/// 0061 as amended 2026-12-20): its partition table; on a disk of the boot
/// set, `boot`, the boot region -- an ESP with the UKI and what is beside
/// it, the system in slot A, as every boot disk carries it, B empty
/// (decision 0061); and the pool's `member` it carries, where it carries
/// one: empty and marked, which the machine creates the pool on (Q-370), of
/// the size the pool's every member is ([`atomos_hardware::roles::member`]).
/// A disk that carries a member and nothing else has no boot region and
/// shows it in its table: no copy of the boot region is ever written onto
/// it. The disk is laid out in its own logical sectors, `sector` -- the
/// kernel's word for the disk it is written onto (decision 0133) -- and a
/// disk of `bytes` that does not hold what its role lays on it is refused
/// (Q-070). A disk of its own, laid out whole; beside other systems is the
/// installer's (roadmap M8.15).
///
/// The disk's and its ESP's identifiers are derived from the machine -- its
/// name, `machine` -- and the disk's `serial`: never random, and another for
/// every disk of every machine. The member's is the installer's to draw, at
/// random: the machine takes it by the GUID its ESP lists, which nobody may
/// foresee.
///
/// # Errors
///
/// [`Error::TooSmall`].
pub fn installed_disk<'a>(
    boot: Option<Region<'a>>,
    member: Option<disk::Data>,
    (bytes, sector): (u64, atomos_boot_disk::sector::Size),
    (machine, serial): (&str, &str),
) -> Result<disk::Layout<'a>, Error> {
    disk::fits(
        bytes,
        boot.is_some(),
        member.as_ref().map_or(0, |member| member.bytes),
        sector,
    )?;
    let named = Named(vec![machine.to_owned(), serial.to_owned()]);
    Ok(disk::Layout {
        sector,
        guid: disk_guid(machine, serial),
        boot: boot.map(|(uki, beside, system)| disk::Boot {
            esp: named.guid("esp"),
            uki,
            beside,
            system,
        }),
        data: member.into_iter().collect(),
        // The backup table at the disk's own last sector, as firmware looks
        // for it there: a real disk is seldom whole mebibytes.
        whole: Some(bytes / sector.bytes()),
    })
}

/// The GUID of the partition table atomos writes on the disk the settings
/// name by `serial` for the machine called `machine` ([`installed_disk`]):
/// derived from the two, never drawn, so that a disk tells whose
/// installation it holds -- the machine's own disk is the one whose table
/// bears it, any other atomos table another machine's (roadmap M8.50).
#[must_use]
pub fn disk_guid(machine: &str, serial: &str) -> atomos_boot_disk::gpt::Guid {
    Named(vec![machine.to_owned(), serial.to_owned()]).guid("disk")
}

/// A virtual machine's pools as the partitions of its disk, `partitions` --
/// each pool's name and its bytes, as its configuration gives them -- in
/// their order: each pool's one member,
/// `<pool>:1`, of its bytes, empty and marked by a GUID drawn here
/// ([`drawn`]) -- as the installer writes the machine's disk, and as a test
/// lays a disk around its UKI: the one way either lays them out (decision
/// 0141, Q-543).
///
/// # Errors
///
/// [`Error::Drawn`].
pub fn virtual_data(partitions: &[(&str, u64)]) -> Result<Vec<disk::Data>, Error> {
    partitions
        .iter()
        .map(|(pool, bytes)| Ok(member_partition(pool, 1, *bytes, drawn()?)))
        .collect()
}

/// The GUID of a pool's member, drawn from the policy's randomness (decision
/// 0074) as its disk is written: the machine takes a partition as a member
/// by the GUID its ESP lists, which nobody may foresee (Q-370) -- one way
/// for every disk, an installed machine's and a virtual machine's (Q-543).
///
/// # Errors
///
/// [`Error::Drawn`], where the machine produced no randomness.
pub fn drawn() -> Result<atomos_boot_disk::gpt::Guid, Error> {
    atomos_cryptography::random::public_array::<16>()
        .map(atomos_boot_disk::gpt::Guid::from_bytes)
        .map_err(Error::Drawn)
}

/// The disk the machine called `machine` starts from where nobody's disk
/// decides it -- a virtual machine's, or a test's around the UKI it tests:
/// its table, an ESP with the UKI and `beside` it what the ESP carries, the
/// system in slot A, B empty, and `data` after them, in `sector`, as large
/// as [`held_whole`] holds it to `least`. Its identifiers derived from the
/// machine's name, so that one disk written twice is one disk.
#[must_use]
pub fn around_the_uki<'a>(
    machine: impl std::fmt::Display,
    (uki, beside): (&'a [u8], &'a [atomos_fat::write::File<'a>]),
    system: disk::System<'a>,
    data: Vec<disk::Data>,
    (sector, least): (atomos_boot_disk::sector::Size, u64),
) -> disk::Layout<'a> {
    let named = Named(vec![machine.to_string()]);
    disk::Layout {
        sector,
        guid: named.guid("disk"),
        boot: Some(disk::Boot {
            esp: named.guid("esp"),
            uki,
            beside,
            system: Some(system),
        }),
        whole: Some(held_whole(&data, sector, least)),
        data,
    }
}

/// How many sectors of `sector`'s size a disk laid out with `data` is made,
/// where nobody's disk decides it -- a virtual machine's, a test's: what is
/// laid out on it, and never less than `least`, what a disk of atomos's is
/// held to be (decision 0099; `atomos_config::requirements::BOOT_DISK`), so
/// that the machine started from it carries its image; in whole mebibytes,
/// the unit every partition on it is aligned to. The rest is a hole in the
/// file.
#[must_use]
pub fn held_whole(data: &[disk::Data], sector: atomos_boot_disk::sector::Size, least: u64) -> u64 {
    disk::place(true, data, sector)
        .sectors
        .max(least.div_ceil(sector.bytes()))
        .next_multiple_of((1 << 20) / sector.bytes())
}

/// The list of the members `data` marks, as the machine reads it from its
/// ESP (Q-370): each by its name and its GUID, on a disk `transport`
/// carries -- a virtual machine's, a hypervisor's virtio disk, fixed in the
/// machine.
#[must_use]
pub fn listed(data: &[disk::Data], transport: disk::Transport) -> String {
    let members: Vec<(&str, atomos_boot_disk::gpt::Guid, disk::Transport)> = data
        .iter()
        .map(|data| (data.name.as_str(), data.guid, transport))
        .collect();
    disk::members_list(&members)
}

/// The content identifier the descriptor VMware reads the virtual machine
/// `machine`'s raw disk through gives the disk ([`atomos_image::vmdk`]):
/// derived from the machine, never drawn, so that one disk written twice has
/// one descriptor (§13).
#[must_use]
pub fn vmdk_content_id(machine: &str) -> u32 {
    let [one, two, three, four, ..] = Named(vec![machine.to_owned()]).derived("vmdk");
    u32::from_le_bytes([one, two, three, four])
}

/// What a disk's identifiers are derived from: a virtual machine's name, or
/// an installed machine's and its disk's serial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named(pub Vec<String>);

impl Named {
    /// The identifier of `role`: the framed digest of what the disk is
    /// named by and the role (§13), so that no two names and roles that
    /// differ meet in one.
    #[must_use]
    pub fn digest(&self, role: &str) -> [u8; 32] {
        let mut fields: Vec<&[u8]> = self.0.iter().map(String::as_bytes).collect();
        fields.push(role.as_bytes());
        atomos_cryptography::digest::framed("atomos disk identifier", &fields)
    }

    fn derived(&self, role: &str) -> [u8; 16] {
        let digest = self.digest(role);
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&digest[..16]);
        bytes
    }

    fn guid(&self, role: &str) -> atomos_boot_disk::gpt::Guid {
        atomos_boot_disk::gpt::Guid::from_bytes(self.derived(role))
    }
}

/// The partition of `bytes` that is the `number`th member of the pool
/// `pool`: empty, marked by its type and its name (Q-370), its GUID `guid`.
#[must_use]
pub fn member_partition(
    pool: &str,
    number: u32,
    bytes: u64,
    guid: atomos_boot_disk::gpt::Guid,
) -> disk::Data {
    disk::Data {
        name: disk::member(pool, number),
        bytes,
        guid,
    }
}

#[cfg(test)]
mod tests {
    //! How the installer lays a machine's disks out: an installed machine's
    //! and a virtual machine's, in either sector size.

    use atomos_boot_disk::sector::Size;

    use super::{
        Error, Named, around_the_uki, installed_disk, member_partition, virtual_data,
        vmdk_content_id,
    };

    #[test]
    fn a_disk_s_identifiers_are_framed_so_no_two_names_and_roles_meet() {
        // Technique: boundary case (a name that ends in what another's role
        // begins with); oracle: §13's framing -- each part a field, so that
        // a boundary moved is another input.
        let joined = Named(vec!["gw:disk".to_owned()]).derived("efi");
        assert_ne!(joined, Named(vec!["gw".to_owned()]).derived("disk:efi"));
        assert_ne!(
            Named(vec!["gw".to_owned(), "serial".to_owned()]).derived("efi"),
            Named(vec!["gw:serial".to_owned()]).derived("efi")
        );
        assert_eq!(joined, Named(vec!["gw:disk".to_owned()]).derived("efi"));
    }

    /// What a disk of atomos's is held to be at least (decision 0099), as
    /// `atomos_config::requirements::BOOT_DISK` says it.
    const BOOT_DISK: u64 = 20_000_000_000;

    /// The least partition a pool may be given (`atomos_config::schema::vm::
    /// MINIMUM_POOL`): 512 MiB.
    const MINIMUM_POOL: u64 = 512 << 20;

    /// A virtual machine of two pools, declared not in their names' order,
    /// as its configuration gives them: each its name and capacity.
    const TWO_POOLS: [(&str, u64); 2] = [("data", 8 << 30), ("cache", 1 << 30)];

    /// A system of one block, and its verity partition, for a layout to put
    /// in slot A.
    fn system() -> atomos_image::disk::System<'static> {
        static WRITTEN: std::sync::OnceLock<(Vec<u8>, atomos_image::verity::Written)> =
            std::sync::OnceLock::new();
        let (image, written) = WRITTEN.get_or_init(|| {
            let image = vec![7; atomos_image::verity::BLOCK];
            let written = atomos_image::verity::write(&image, [0; 32]).expect("one block");
            (image, written)
        });
        atomos_image::disk::System {
            image,
            verity: &written.partition,
            held: written.verity,
            version: "20261209t0130z",
            loader: b"MZ",
        }
    }

    /// A GUID of the bytes `byte`, for a member the installer drew.
    fn drawn(byte: u8) -> atomos_boot_disk::gpt::Guid {
        atomos_boot_disk::gpt::Guid::from_bytes([byte; 16])
    }

    /// The virtual machine `machine`'s disk of `partitions`, in `sector`,
    /// its members' GUIDs drawn, as the installer lays it out.
    fn laid<'a>(
        (machine, partitions): (&str, &[(&str, u64)]),
        system: atomos_image::disk::System<'a>,
        sector: Size,
    ) -> atomos_image::disk::Layout<'a> {
        let data = virtual_data(partitions).expect("drawn");
        around_the_uki(machine, (b"a uki", &[]), system, data, (sector, BOOT_DISK))
    }

    #[test]
    fn an_installed_disk_is_laid_out_by_its_role() {
        // V4 and decision 0061 as amended 2026-12-20: a disk of the boot set
        // is the ESP with the UKI and what is beside it, the slots, then its
        // member; a disk beside the boot set its member alone -- each held
        // to the disk it is for, and its identifiers its own. Technique:
        // example of either role and of no member, and boundary of the
        // disk's size. Oracle: decision 0061's layout, the boot region of
        // `atomos_boot_disk::disk::BOOT_DISK` before the pool's member, and
        // roadmap M19.31's member rule by hand.
        let beside = [atomos_fat::write::File {
            path: "EFI/ATOMOS/MACHINE.ID",
            contents: b"0123456789abcdef0123456789abcdef\n",
        }];
        let bytes = 64 << 30;
        let sector = Size::Bytes512;
        let room = atomos_image::disk::room(bytes, true, sector);
        let member = (room / (1 << 30) - 1) << 30;
        let disk = installed_disk(
            Some((b"a uki", &beside, Some(system()))),
            Some(member_partition("data", 1, member, drawn(1))),
            (bytes, sector),
            ("gw", "S1"),
        )
        .expect("laid out");
        let boot = disk.boot.as_ref().expect("a disk of the boot set");
        assert_eq!(
            boot.system.map(|slot| slot.held),
            Some(system().held),
            "the system in slot A"
        );
        assert_eq!(boot.beside.len(), 1);
        assert_eq!(disk.data.len(), 1);
        assert_eq!(disk.data[0].name, "data:1");
        assert_eq!(disk.data[0].guid, drawn(1), "the member's GUID, as drawn");
        assert_eq!(disk.data[0].bytes, member);
        assert!(
            member <= bytes - atomos_boot_disk::disk::BOOT_DISK,
            "{member}"
        );
        assert!(
            member > bytes - atomos_boot_disk::disk::BOOT_DISK - (2 << 30),
            "{member}"
        );
        // A disk beside the boot set, of another serial: its member alone,
        // other identifiers.
        let other = installed_disk(
            None,
            Some(member_partition("data", 2, member, drawn(2))),
            (bytes, sector),
            ("gw", "S2"),
        )
        .expect("laid out");
        assert!(other.boot.is_none(), "no boot region");
        assert_eq!(other.data[0].name, "data:2", "the second member");
        assert_ne!(disk.guid, other.guid);
        // The table's GUID tells whose disk it is (roadmap M8.50): the one
        // drawn from the machine and the serial, and another machine's on
        // the same disk another.
        assert_eq!(disk.guid, super::disk_guid("gw", "S1"));
        assert_eq!(other.guid, super::disk_guid("gw", "S2"));
        assert_ne!(super::disk_guid("box", "S1"), disk.guid);
        assert_ne!(disk.data[0].guid, other.data[0].guid);
        // A disk of the boot set that carries no member: the region alone.
        let alone = installed_disk(
            Some((b"a uki", &[], None)),
            None,
            (bytes, sector),
            ("gw", "S3"),
        )
        .expect("laid out");
        assert!(alone.boot.is_some() && alone.data.is_empty());
        // Too small: refused.
        assert!(matches!(
            installed_disk(
                Some((b"a uki", &beside, None)),
                Some(member_partition("data", 1, member, drawn(1))),
                (16 << 30, sector),
                ("gw", "S1")
            ),
            Err(Error::TooSmall(_))
        ));
    }

    #[test]
    fn an_installed_disk_keeps_the_member_it_is_given_and_is_refused_a_mebibyte_short() {
        // Q-070, Q-287: a disk that does not hold its role's partitions and
        // the member it is given -- at least the least its pool declares,
        // the state pool's room for what it reserves -- is refused before
        // it is written, naming the member. Technique: boundary -- exactly
        // the least, and a mebibyte under it, for either role, in either
        // sector size. Oracle: what `atomos_image::disk::fits` says a disk
        // of the role needs for the member.
        for least in [MINIMUM_POOL, 3 << 30] {
            for sector in [Size::Bytes512, Size::Bytes4096] {
                for boot in [true, false] {
                    let lay = |bytes: u64| {
                        installed_disk(
                            boot.then_some((&b"a uki"[..], &[][..], None)),
                            Some(member_partition("data", 1, least, drawn(1))),
                            (bytes, sector),
                            ("gw", "S1"),
                        )
                    };
                    let enough = atomos_image::disk::fits(0, boot, least, sector)
                        .expect_err("nothing fits on nothing")
                        .needs;
                    let Err(Error::TooSmall(small)) = lay(enough - (1 << 20)) else {
                        panic!("a disk a mebibyte short is laid out");
                    };
                    assert_eq!(small.pool, least);
                    let disk = lay(enough).expect("the least that keeps it");
                    assert_eq!(disk.data[0].bytes, least);
                }
            }
        }
    }

    #[test]
    fn a_virtual_machine_s_partitions_follow_its_pools_in_the_order_they_are_declared() {
        // Each pool's one member, of the capacity the pool gives it, marked
        // by a GUID drawn as it is laid out (Q-543) -- in either sector
        // size, a disk at least as large as atomos's are held to be
        // (decision 0099).
        for sector in [Size::Bytes512, Size::Bytes4096] {
            let layout = laid(("runner", &TWO_POOLS), system(), sector);
            let names: Vec<&str> = layout.data.iter().map(|d| d.name.as_str()).collect();
            assert_eq!(
                names,
                ["data:1", "cache:1"],
                "declaration order, not name order: each its pool's one member"
            );
            assert_eq!(layout.data[0].bytes, 8 << 30);
            assert_eq!(layout.data[1].bytes, 1 << 30);
            let listed: Vec<atomos_boot_disk::gpt::Guid> =
                layout.data.iter().map(|data| data.guid).collect();
            assert_ne!(listed[0], listed[1], "each its own");
            // Drawn anew at every write: nobody foresees them (Q-370).
            assert_ne!(
                laid(("runner", &TWO_POOLS), system(), sector).data[0].guid,
                listed[0]
            );
            assert_eq!(layout.sector, sector);
            // More than 20 GB laid out: the disk is as large as its layout.
            assert_eq!(
                layout.whole,
                Some(atomos_image::disk::place(true, &layout.data, sector).sectors)
            );
            assert!(layout.whole > Some(20_000_000_000 / sector.bytes()));
            // Listed by name and GUID, on a disk fixed in the machine
            // (Q-370).
            assert_eq!(
                super::listed(&layout.data, atomos_image::disk::Transport::Internal),
                format!(
                    "data:1 {} internal\ncache:1 {} internal\n",
                    listed[0].written(),
                    listed[1].written()
                )
            );
        }
    }

    #[test]
    fn a_stateless_virtual_machine_is_its_esp_and_its_slots_on_a_disk_of_twenty_gigabytes() {
        for sector in [Size::Bytes512, Size::Bytes4096] {
            let layout = laid(("runner", &[]), system(), sector);
            assert!(layout.data.is_empty());
            // As large as a disk of atomos's is held to be (decision 0099):
            // 20 GB, its slots and its ESP a part of it, the rest a hole --
            // in whole mebibytes, 19,074 of them.
            assert_eq!(layout.whole, Some(19_074 * (1 << 20) / sector.bytes()));
            let laid = atomos_image::disk::lay_out(&layout).expect("laid out");
            assert_eq!(laid.bytes(), 20_000_538_624);
            assert!(laid.bytes() >= 20_000_000_000);
            let system = layout
                .boot
                .and_then(|boot| boot.system)
                .expect("the system in slot A");
            assert_eq!(system.held, self::system().held);
        }
    }

    #[test]
    fn a_virtual_machine_s_disk_carries_its_members_list_beside_its_uki() {
        // Q-370: what the ESP holds beside the UKI and its boot loader is
        // what the installer handed it -- the list of the members it drew --
        // read back as a hypervisor shows the disk, in either sector size.
        // A UKI systemd-boot makes an entry of, by its `.osrel`.
        let uki = atomos_testkit::uki::of_version("20261209t0130z", "the build's");
        let list = b"data:1 ... internal\n";
        let beside = [atomos_fat::write::File {
            path: atomos_boot_disk::disk::MEMBERS_FILE,
            contents: list,
        }];
        for sector in [Size::Bytes512, Size::Bytes4096] {
            let layout = around_the_uki(
                "runner",
                (&uki, &beside),
                system(),
                virtual_data(&TWO_POOLS).expect("drawn"),
                (sector, BOOT_DISK),
            );
            let mut written = std::io::Cursor::new(Vec::new());
            atomos_image::disk::write(&layout, &mut written).expect("written");
            let length = written.get_ref().len() as u64;
            written.set_position(0);
            let read = atomos_image::read::from_reader(
                &mut written,
                length,
                std::path::Path::new("runner.qcow2"),
            )
            .expect("read back");
            assert_eq!(read.uki, uki);
            assert_eq!(read.members.as_deref(), Some(list.as_slice()));
            written.set_position(0);
            let esp = atomos_image::read::esp_from_reader(
                &mut written,
                length,
                std::path::Path::new("runner.qcow2"),
            )
            .expect("read back");
            let mut laid: Vec<String> = esp.files.into_iter().map(|(path, _)| path).collect();
            laid.sort();
            // The version's two entries beside its UKI (roadmap M8.32), and
            // the installation's mark, as on every disk installed (roadmap
            // M4.276).
            let version = atomos_image::entries::Version::new("20261209t0130z").expect("a moment");
            let mut wanted = vec![
                atomos_boot_disk::disk::BOOT_FILE.to_owned(),
                atomos_boot_disk::disk::boot_image("20261209t0130z"),
                atomos_image::entries::path(version, atomos_image::entries::Kind::System),
                atomos_image::entries::path(version, atomos_image::entries::Kind::Setup),
                atomos_image::entries::LOADER_CONF.to_owned(),
                atomos_boot_disk::disk::MEMBERS_FILE.to_owned(),
                atomos_boot_disk::disk::HOST_KEY_TO_MAKE.to_owned(),
            ];
            wanted.sort();
            assert_eq!(laid, wanted);
        }
    }

    #[test]
    fn a_pool_s_partition_is_empty_and_the_disk_holds_nothing_on_it() {
        // Q-370: the machine creates the pool at its first start, so the
        // installer writes nothing to its partition -- not a byte, which the
        // machine finds it empty by.
        for sector in [Size::Bytes512, Size::Bytes4096] {
            let layout = laid(("runner", &TWO_POOLS), system(), sector);
            let laid = atomos_image::disk::lay_out(&layout).expect("laid out");
            let placed = atomos_image::disk::place(true, &layout.data, sector);
            for (first, sectors) in placed.data {
                let one = sector.bytes();
                let (start, end) = (first * one, (first + sectors) * one);
                assert!(
                    !laid
                        .extents()
                        .iter()
                        .any(|extent| extent.at < end
                            && extent.at + extent.bytes.len() as u64 > start),
                    "something written on a pool's partition"
                );
            }
        }
    }

    #[test]
    fn a_virtual_machine_s_identifiers_are_its_name_s_and_not_the_moment_s() {
        // The disk's and the ESP's GUIDs are the machine's, derived from its
        // name -- two machines are two disks -- and only its members' are
        // drawn (Q-543).
        let esp = |layout: &atomos_image::disk::Layout<'_>| {
            layout.boot.as_ref().expect("a disk of the boot set").esp
        };
        let once = laid(("runner", &TWO_POOLS), system(), Size::Bytes512);
        let again = laid(("runner", &TWO_POOLS), system(), Size::Bytes512);
        assert_eq!((once.guid, esp(&once)), (again.guid, esp(&again)));
        let other = laid(("other", &TWO_POOLS), system(), Size::Bytes512);
        assert_ne!(once.guid, other.guid);
        assert_ne!(esp(&once), esp(&other));
        assert_ne!(once.guid, esp(&once));
        // And the descriptor's: the content identifier VMware reads the raw
        // disk by, the first four bytes derived from the machine's name for
        // it, little-endian.
        let derived = Named(vec!["runner".to_owned()]).derived("vmdk");
        assert_eq!(
            vmdk_content_id("runner"),
            u32::from_le_bytes([derived[0], derived[1], derived[2], derived[3]])
        );
        assert_eq!(vmdk_content_id("runner"), vmdk_content_id("runner"));
        assert_ne!(vmdk_content_id("other"), vmdk_content_id("runner"));
    }

    #[test]
    fn a_member_s_guid_is_drawn_as_its_disk_is_laid_out_never_twice_the_same() {
        // Q-543: drawn from the policy's randomness, a random GUID's
        // version and variant -- never the zero GUID, nor the same twice.
        let drawn: Vec<[u8; 16]> = (0..64)
            .flat_map(|_| virtual_data(&TWO_POOLS).expect("drawn"))
            .map(|data| data.guid.bytes())
            .collect();
        let distinct: std::collections::BTreeSet<[u8; 16]> = drawn.iter().copied().collect();
        assert_eq!(distinct.len(), drawn.len());
        assert!(
            drawn
                .iter()
                .all(|guid| guid[7] >> 4 == 4 && guid[8] >> 6 == 2)
        );
        assert!(virtual_data(&[]).expect("none").is_empty());
    }

    #[test]
    fn a_member_is_named_as_the_claim_of_its_partition_finds_it() {
        // The installer names a member through the image crate, and
        // `atomos-pools` finds it by its own as the machine starts: two
        // crates that do not know each other, held to one name here (the
        // configuration's own is held to it where the configuration is).
        for (pool, number) in [("data", 1), ("safe", 2), ("a-b_c", 17)] {
            let written = atomos_image::disk::member(pool, number);
            assert_eq!(written, atomos_pool_members::member(pool, number));
            assert_eq!(
                atomos_pool_members::member_of(&written),
                Some((pool, number))
            );
        }
    }
}

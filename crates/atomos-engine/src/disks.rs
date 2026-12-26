// SPDX-License-Identifier: Apache-2.0

//! The disks the installer lays out for a machine, each in the logical
//! sectors of where it goes (decisions 0133 and 0141): an installed
//! machine's, one for each disk its settings name ([`installed_disk`]), and
//! a virtual machine's, its one disk with a partition for each of its pools
//! ([`virtual_data`], [`around_the_uki`]). Both are the one layout ([`atomos_image::disk`]):
//! the UKI on an ESP, the system and its verity partition in slot A, slot B
//! empty (decision 0061), and the pools' members marked and empty, which the
//! machine creates its pools on at its first start (Q-370).
//!
//! The disk's and the ESP's identifiers are **derived**, never random: from
//! the machine's name -- and an installed disk's serial -- so that two
//! machines' are two. The pools' members' GUIDs are **drawn** as the disk is
//! written ([`drawn`]), for an installed machine and a virtual machine
//! alike (Q-543): nobody may foresee the GUID a machine takes a partition
//! as its member by (Q-370), and a written disk is a delivery, not a build
//! product -- the build's outputs are what is reproducible (§13).

use atomos_config::schema::Config;
use atomos_image::disk;

/// Why a disk was not laid out.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An installed machine's disk does not hold what it is to (Q-070).
    #[error("the disk")]
    TooSmall(#[from] disk::TooSmall),

    /// A disk is to be of a pool the configuration does not declare.
    #[error("the configuration declares no pool called {0}")]
    NoPool(String),

    /// No randomness to draw a member's GUID from.
    #[error("drawing the GUID of a member of a pool")]
    Drawn(#[source] atomos_cryptography::random::Unavailable),
}

/// One disk of an installed machine (V4): its partition table, an ESP with
/// the UKI and `beside` it what the installer writes to every disk's -- the
/// machine's ID and the copy of its settings (Q-130) -- both slots, and the
/// partition of the pool called `pool` the disk is the `member`th member of,
/// counted from one: the rest of the disk, empty and marked, which the
/// machine creates the pool on at its first start (Q-370), its GUID
/// `partition`. The disk is laid out in its own logical sectors, `sector`
/// -- the kernel's word for the disk it is written onto (decision 0133). A
/// disk of `bytes` that does not hold that, with the least a member of the
/// pool is -- of the first pool, its share of the room it reserves for the
/// journal, the runtime vault and what the services keep (Q-287, decision
/// 0094) -- is refused (Q-070). `system` in slot A, as every boot disk
/// carries it, B empty (decision 0061): a disk of its own, laid out whole;
/// beside other systems is the installer's (roadmap M8.15).
///
/// The disk's and its ESP's identifiers are derived from the machine -- its
/// name, `machine` -- and the disk's `serial`: never random, and another for
/// every disk of every machine. The member's is the installer's to draw, at
/// random: the machine takes it by the GUID its ESP lists, which nobody may
/// foresee.
///
/// # Errors
///
/// [`Error::TooSmall`] or [`Error::NoPool`].
pub fn installed_disk<'a>(
    config: &Config,
    (uki, beside): (&'a [u8], &'a [atomos_image::fat::File<'a>]),
    system: Option<disk::System<'a>>,
    (pool, member, partition): (&str, u32, atomos_image::gpt::Guid),
    (bytes, sector): (u64, atomos_image::sector::Size),
    (machine, serial): (&str, &str),
) -> Result<disk::Layout<'a>, Error> {
    let declared = config
        .pools
        .iter()
        .find(|declared| declared.name.value == pool)
        .ok_or_else(|| Error::NoPool(pool.to_owned()))?;
    // The least the pool's partition is: on the first pool, room for what
    // it reserves for the journal, the runtime vault and what the services
    // keep (Q-287).
    disk::fits(bytes, config.least_member(&declared.name.value), sector)?;
    // What is left once the tables, the ESP and the slots are placed, to a
    // whole mebibyte: the pool's.
    let one = sector.bytes();
    let around = disk::fits(0, 0, sector).err().map_or(0, |none| none.needs);
    let rest = (bytes / one * one - around) / (1 << 20) * (1 << 20);
    let named = Named(vec![machine.to_owned(), serial.to_owned()]);
    let data = vec![member_partition(
        &declared.name.value,
        member,
        rest,
        partition,
    )];
    Ok(disk::Layout {
        sector,
        guid: named.guid("disk"),
        esp: named.guid("esp"),
        uki,
        beside,
        system,
        data,
        // The backup table at the disk's own last sector, as firmware looks
        // for it there: a real disk is seldom whole mebibytes.
        whole: Some(bytes / one),
    })
}

/// A virtual machine's pools as the partitions of its disk, `partitions`
/// ([`Config::virtual_partitions`]) in their order: each pool's one member,
/// `<pool>:1`, of its bytes, empty and marked by a GUID drawn here
/// ([`drawn`]) -- as the installer writes the machine's disk, and as a test
/// lays a disk around its UKI: the one way either lays them out (decision
/// 0141, Q-543).
///
/// # Errors
///
/// [`Error::Drawn`].
pub fn virtual_data(
    partitions: &[atomos_config::expectations::wire::Partition],
) -> Result<Vec<disk::Data>, Error> {
    partitions
        .iter()
        .map(|partition| {
            Ok(member_partition(
                &partition.pool,
                1,
                partition.bytes,
                drawn()?,
            ))
        })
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
pub fn drawn() -> Result<atomos_image::gpt::Guid, Error> {
    atomos_cryptography::random::public_array::<16>()
        .map(atomos_image::gpt::Guid::from_bytes)
        .map_err(Error::Drawn)
}

/// The disk the machine called `machine` starts from where nobody's disk
/// decides it -- a virtual machine's, or a test's around the UKI it tests:
/// its table, an ESP with the UKI and `beside` it what the ESP carries, the
/// system in slot A, B empty, and `data` after them, in `sector`, as large
/// as [`held_whole`] holds it. Its identifiers derived from the machine's
/// name, so that one disk written twice is one disk.
#[must_use]
pub fn around_the_uki<'a>(
    machine: impl std::fmt::Display,
    (uki, beside): (&'a [u8], &'a [atomos_image::fat::File<'a>]),
    system: disk::System<'a>,
    data: Vec<disk::Data>,
    sector: atomos_image::sector::Size,
) -> disk::Layout<'a> {
    let named = Named(vec![machine.to_string()]);
    disk::Layout {
        sector,
        guid: named.guid("disk"),
        esp: named.guid("esp"),
        uki,
        beside,
        system: Some(system),
        whole: Some(held_whole(&data, sector)),
        data,
    }
}

/// How many sectors of `sector`'s size a disk laid out with `data` is made,
/// where nobody's disk decides it -- a virtual machine's, a test's: what is
/// laid out on it, and never less than a disk of atomos's is held to be
/// (decision 0099), so that the machine started from it carries its image;
/// in whole mebibytes, the unit every partition on it is aligned to. The
/// rest is a hole in the file.
#[must_use]
pub fn held_whole(data: &[disk::Data], sector: atomos_image::sector::Size) -> u64 {
    disk::place(data, sector)
        .sectors
        .max(atomos_config::requirements::BOOT_DISK.div_ceil(sector.bytes()))
        .next_multiple_of((1 << 20) / sector.bytes())
}

/// The list of the members `data` marks, as the machine reads it from its
/// ESP (Q-370): each by its name and its GUID, on a disk `transport`
/// carries -- a virtual machine's, a hypervisor's virtio disk, fixed in the
/// machine.
#[must_use]
pub fn listed(data: &[disk::Data], transport: disk::Transport) -> String {
    let members: Vec<(&str, atomos_image::gpt::Guid, disk::Transport)> = data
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
pub(crate) struct Named(pub(crate) Vec<String>);

impl Named {
    /// The identifier of `role`: the framed digest of what the disk is
    /// named by and the role (§13), so that no two names and roles that
    /// differ meet in one.
    pub(crate) fn digest(&self, role: &str) -> [u8; 32] {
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

    fn guid(&self, role: &str) -> atomos_image::gpt::Guid {
        atomos_image::gpt::Guid::from_bytes(self.derived(role))
    }
}

/// The partition of `bytes` that is the `number`th member of the pool
/// `pool`: empty, marked by its type and its name (Q-370), its GUID `guid`.
fn member_partition(
    pool: &str,
    number: u32,
    bytes: u64,
    guid: atomos_image::gpt::Guid,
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

    use atomos_image::sector::Size;

    use super::{Error, Named, around_the_uki, installed_disk, virtual_data, vmdk_content_id};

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

    /// The machine `name`, from its file's text: the one machine of its
    /// project.
    fn named(name: &str, source: &str) -> atomos_config::schema::Config {
        atomos_config::recommended::alone(&format!("{name}.atomos.yaml"), name, source)
            .expect("the fixture reads")
    }

    /// A virtual machine of two pools, declared not in their names' order.
    const TWO_POOLS: &str = "\
target: vm
pools:
  - name: data
    capacity: 8GiB
    disks: 1
    datasets: [{ name: work, path: /srv/work }]
  - name: cache
    capacity: 1GiB
    disks: 1
    datasets: [{ name: cache, path: /var/cache/runner }]
";

    /// A system of one block, and its verity partition, for a layout to put
    /// in slot A.
    fn system() -> atomos_image::disk::System<'static> {
        static WRITTEN: std::sync::OnceLock<(Vec<u8>, atomos_image::verity::Written)> =
            std::sync::OnceLock::new();
        let (image, written) = WRITTEN.get_or_init(|| {
            let image = vec![7; atomos_image::verity::BLOCK];
            let written = atomos_image::verity::write(&image, [0; 32], [0; 16]).expect("one block");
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
    fn drawn(byte: u8) -> atomos_image::gpt::Guid {
        atomos_image::gpt::Guid::from_bytes([byte; 16])
    }

    /// The virtual machine `config`'s disk, in `sector`, its members'
    /// GUIDs drawn, as the installer lays it out.
    fn laid<'a>(
        config: &atomos_config::schema::Config,
        system: atomos_image::disk::System<'a>,
        sector: Size,
    ) -> atomos_image::disk::Layout<'a> {
        let data = virtual_data(&config.virtual_partitions()).expect("drawn");
        around_the_uki(&config.name.value, (b"a uki", &[]), system, data, sector)
    }

    /// The machine `gw`'s file.
    const INSTALLED: &str = "\
target: installation
pools:
  - name: data
    disks: 1
    datasets: [{ name: work, path: /srv/work }]
";

    #[test]
    fn an_installed_disk_is_its_esp_and_its_slots_and_the_rest_its_pool_s() {
        // V4: the ESP with the UKI and what is beside it, and the pool's
        // partition the rest of the disk, to a whole mebibyte -- held to the
        // disk it is for, and its identifiers its own.
        let config = named("gw", INSTALLED);
        let beside = [atomos_image::fat::File {
            path: "EFI/ATOMOS/MACHINE.ID",
            contents: b"0123456789abcdef0123456789abcdef\n",
        }];
        let bytes = 64 << 30;
        let disk = installed_disk(
            &config,
            (b"a uki", &beside),
            Some(system()),
            ("data", 1, drawn(1)),
            (bytes, atomos_image::sector::Size::Bytes512),
            ("gw", "S1"),
        )
        .expect("laid out");
        assert_eq!(
            disk.system.map(|slot| slot.held),
            Some(system().held),
            "the system in slot A"
        );
        assert_eq!(disk.data.len(), 1);
        assert_eq!(disk.data[0].name, "data:1");
        assert_eq!(disk.data[0].guid, drawn(1), "the member's GUID, as drawn");
        let pool = disk.data[0].bytes;
        assert_eq!(pool % (1 << 20), 0, "{pool}");
        assert!(pool <= bytes - atomos_image::disk::BOOT_DISK, "{pool}");
        assert!(
            pool > bytes - atomos_image::disk::BOOT_DISK - (4 << 20),
            "{pool}"
        );
        assert_eq!(
            atomos_image::disk::fits(bytes, pool, atomos_image::sector::Size::Bytes512),
            Ok(())
        );
        assert_eq!(disk.beside.len(), 1);
        // Another disk of another machine: other identifiers.
        let other = installed_disk(
            &config,
            (b"a uki", &beside),
            None,
            ("data", 2, drawn(2)),
            (bytes, atomos_image::sector::Size::Bytes512),
            ("gw", "S2"),
        )
        .expect("laid out");
        assert_eq!(other.data[0].name, "data:2", "the second member");
        assert_ne!(disk.guid, other.guid);
        assert_ne!(disk.data[0].guid, other.data[0].guid);
        // Too small, and a pool nobody declared: refused.
        assert!(matches!(
            installed_disk(
                &config,
                (b"a uki", &beside),
                None,
                ("data", 1, drawn(1)),
                (16 << 30, atomos_image::sector::Size::Bytes512),
                ("gw", "S1")
            ),
            Err(Error::TooSmall(_))
        ));
        assert!(matches!(
            installed_disk(
                &config,
                (b"a uki", &beside),
                None,
                ("cache", 1, drawn(1)),
            (bytes, atomos_image::sector::Size::Bytes512),
                ("gw", "S1")
            ),
            Err(Error::NoPool(name)) if name == "cache"
        ));
    }

    #[test]
    fn an_installed_disk_of_the_state_pool_keeps_room_for_what_it_reserves() {
        // Q-287: the journal's tenth and the runtime vault's room fit the
        // least partition a pool is; a disk whose pool would be less is
        // refused before it is written, naming the least.
        let minimum = atomos_config::schema::vm::MINIMUM_POOL;
        for installed in [
            INSTALLED.to_owned(),
            INSTALLED.replace("disks: 1", "disks: 2"),
        ] {
            let kept = named("gw", &installed);
            let lay = |bytes: u64| {
                installed_disk(
                    &kept,
                    (b"a uki", &[]),
                    None,
                    ("data", 1, drawn(1)),
                    (bytes, atomos_image::sector::Size::Bytes512),
                    ("gw", "S1"),
                )
            };
            let least = atomos_image::disk::BOOT_DISK + minimum;
            let Err(Error::TooSmall(small)) = lay(least - (1 << 20)) else {
                panic!("a disk a mebibyte short is laid out");
            };
            assert_eq!(small.pool, minimum);
            let disk = lay(least).expect("the least that keeps it");
            assert_eq!(disk.data[0].bytes, minimum);
        }
    }

    #[test]
    fn a_virtual_machine_s_partitions_follow_its_pools_in_the_order_they_are_declared() {
        // Each pool's one member, of the capacity the pool gives it, marked
        // by a GUID drawn as it is laid out (Q-543) -- in either sector
        // size, a disk at least as large as atomos's are held to be
        // (decision 0099).
        let config = named("runner", TWO_POOLS);
        for sector in [Size::Bytes512, Size::Bytes4096] {
            let layout = laid(&config, system(), sector);
            let names: Vec<&str> = layout.data.iter().map(|d| d.name.as_str()).collect();
            assert_eq!(
                names,
                ["data:1", "cache:1"],
                "declaration order, not name order: each its pool's one member"
            );
            assert_eq!(layout.data[0].bytes, 8 << 30);
            assert_eq!(layout.data[1].bytes, 1 << 30);
            let listed: Vec<atomos_image::gpt::Guid> =
                layout.data.iter().map(|data| data.guid).collect();
            assert_ne!(listed[0], listed[1], "each its own");
            // Drawn anew at every write: nobody foresees them (Q-370).
            assert_ne!(laid(&config, system(), sector).data[0].guid, listed[0]);
            assert_eq!(layout.sector, sector);
            // More than 20 GB laid out: the disk is as large as its layout.
            assert_eq!(
                layout.whole,
                Some(atomos_image::disk::place(&layout.data, sector).sectors)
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
        let config = named("runner", "target: vm\n");
        for sector in [Size::Bytes512, Size::Bytes4096] {
            let layout = laid(&config, system(), sector);
            assert!(layout.data.is_empty());
            // As large as a disk of atomos's is held to be (decision 0099):
            // 20 GB, its slots and its ESP a part of it, the rest a hole --
            // in whole mebibytes, 19,074 of them.
            assert_eq!(layout.whole, Some(19_074 * (1 << 20) / sector.bytes()));
            let laid = atomos_image::disk::lay_out(&layout).expect("laid out");
            assert_eq!(laid.bytes(), 20_000_538_624);
            assert!(laid.bytes() >= 20_000_000_000);
            let system = layout.system.expect("the system in slot A");
            assert_eq!(system.held, self::system().held);
        }
    }

    #[test]
    fn a_virtual_machine_s_disk_carries_its_members_list_beside_its_uki() {
        // Q-370: what the ESP holds beside the UKI and its boot loader is
        // what the installer handed it -- the list of the members it drew --
        // read back as a hypervisor shows the disk, in either sector size.
        let config = named("runner", TWO_POOLS);
        let list = b"data:1 ... internal\n";
        let beside = [atomos_image::fat::File {
            path: atomos_image::disk::MEMBERS_FILE,
            contents: list,
        }];
        for sector in [Size::Bytes512, Size::Bytes4096] {
            let layout = around_the_uki(
                &config.name.value,
                (b"MZ uki", &beside),
                system(),
                virtual_data(&config.virtual_partitions()).expect("drawn"),
                sector,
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
            assert_eq!(read.uki, b"MZ uki");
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
            let mut wanted = vec![
                atomos_image::disk::BOOT_FILE.to_owned(),
                atomos_image::disk::boot_image("20261209t0130z"),
                atomos_image::disk::MEMBERS_FILE.to_owned(),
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
        let config = named("runner", TWO_POOLS);
        for sector in [Size::Bytes512, Size::Bytes4096] {
            let layout = laid(&config, system(), sector);
            let laid = atomos_image::disk::lay_out(&layout).expect("laid out");
            let placed = atomos_image::disk::place(&layout.data, sector);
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
        let config = named("runner", TWO_POOLS);
        let once = laid(&config, system(), Size::Bytes512);
        let again = laid(&config, system(), Size::Bytes512);
        assert_eq!((once.guid, once.esp), (again.guid, again.esp));
        let other = named("other", TWO_POOLS);
        let other = laid(&other, system(), Size::Bytes512);
        assert_ne!(once.guid, other.guid);
        assert_ne!(once.esp, other.esp);
        assert_ne!(once.guid, once.esp);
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
        let partitions = named("runner", TWO_POOLS).virtual_partitions();
        let drawn: Vec<[u8; 16]> = (0..64)
            .flat_map(|_| virtual_data(&partitions).expect("drawn"))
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
        // The build names a member through the image crate, `atomos-pools`
        // finds it by its own as the machine starts, and the claim of its
        // partition finds it on the machine by the configuration's: three
        // crates that do not know each other, held to one name here.
        for (pool, number) in [("data", 1), ("safe", 2), ("a-b_c", 17)] {
            let written = atomos_image::disk::member(pool, number);
            assert_eq!(written, atomos_pools_model::member(pool, number));
            assert_eq!(
                written,
                atomos_config::schema::storage::member(pool, number)
            );
            assert_eq!(
                atomos_pools_model::member_of(&written),
                Some((pool, number))
            );
        }
    }

    #[test]
    fn the_journal_s_room_the_reserve_act_keeps_is_the_configuration_s() {
        // The storage module hands `atomos-pools reserve` the bounds of the
        // journal's room the configuration works it out by, and the act
        // works it out of the pool's size at every boot: two crates that do
        // not know each other, held to one rule here at its bounds -- the
        // least pool, the room's least and most, journald's most, a
        // rotation above the room's most, and beyond.
        use atomos_config::schema::journal::{
            ROOM_LEAST, ROOM_MOST, ROOM_SHARE, TESTED_JOURNALS, rotated,
        };
        use atomos_config::schema::storage::{JOURNAL_RESERVATION_MOST, journal_reservation};
        const GIB: u64 = 1 << 30;
        for journals in [TESTED_JOURNALS, TESTED_JOURNALS + 1, TESTED_JOURNALS * 8] {
            let journal = atomos_pools_model::acts::upkeep::Journal {
                most: JOURNAL_RESERVATION_MOST,
                share: ROOM_SHARE,
                least: ROOM_LEAST,
                room_most: ROOM_MOST,
                rotation: rotated(journals),
            };
            for size in [
                0,
                576 << 20,
                128 * GIB / 10,
                128 * GIB / 10 + 100,
                40 * GIB,
                512 * GIB / 10,
                512 * GIB / 10 + 100,
                1 << 40,
            ] {
                assert_eq!(
                    journal.reservation(size),
                    journal_reservation(size, journals),
                    "{size} bytes, {journals} journals"
                );
            }
        }
    }
}

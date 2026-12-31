// SPDX-License-Identifier: Apache-2.0

//! A virtual machine's whole disk: table, ESP, data partitions, qcow2.
//!
//! Each layer is tested on its own next door. What is asserted here is the
//! arithmetic that puts them together — where each partition starts, how large
//! the disk is — and, in the test marked `#[ignore]` that the `mechanism` stage
//! runs, that three tools written by other people read the result the way a
//! firmware and a kernel would: `qemu-img` turns it back into a raw disk,
//! `partx` finds the partitions on it, and `mtype` reads the UKI off the ESP.
//! `partx`, `mtype` and `sfdisk` are Debian's, pinned (decision 0077);
//! `qemu-img` stays the machine's, a hypervisor's tool.

mod common;

use atomos_boot_disk::disk::{BOOT_DISK, ESP, SYSTEM, VERITY};
use atomos_boot_disk::gpt::Kind;
use atomos_boot_disk::sector::Size;
use atomos_image::disk::{self, Data, Layout};
use atomos_image::entries::{self, Version};
use atomos_image::verity;

use common::{guid, ran, resealed};

fn two_pools() -> Vec<Data> {
    vec![
        Data {
            name: "data".to_owned(),
            bytes: 512 * 1024 * 1024,
            guid: guid(2),
        },
        Data {
            name: "logs".to_owned(),
            // Not a whole mebibyte, so the next thing has to be aligned.
            bytes: 200 * 1024 * 1024 + 4096,
            guid: guid(3),
        },
    ]
}

#[test]
fn everything_starts_on_a_mebibyte_and_the_disk_is_the_sum() {
    let placed = disk::place(true, &two_pools(), Size::Bytes512);

    assert_eq!(
        placed.region.expect("a disk of the boot set").esp,
        (2048, ESP / 512),
        "the ESP first, at one MiB"
    );
    let (data, logs) = (placed.data[0], placed.data[1]);
    let slots = placed.region.expect("a disk of the boot set").slots[3].0
        + placed.region.expect("a disk of the boot set").slots[3].1;
    assert_eq!(data.0, slots, "straight after the slots");
    assert_eq!(data.1, 512 * 2048);
    assert_eq!(logs.0 % 2048, 0, "aligned, although the one before was not");
    assert!(logs.0 >= data.0 + data.1);

    // The disk is the partitions plus the backup table, rounded to a MiB --
    // and not a sector more, because a size nobody asked for is a surprise.
    let end = logs.0 + logs.1;
    assert_eq!(placed.sectors % 2048, 0);
    assert!(placed.sectors >= end + 33);
    assert!(placed.sectors < end + 33 + 2048);
}

#[test]
fn a_machine_with_no_pools_is_a_disk_with_only_the_esp_and_the_slots() {
    // The stateless VM (Q-063): nothing but the ESP and the system's slots.
    let placed = disk::place(true, &[], Size::Bytes512);
    assert_eq!(placed.data, Vec::<(u64, u64)>::new());
    assert_eq!(placed.sectors * 512, BOOT_DISK);
}

#[test]
fn the_disk_stores_what_is_on_it_and_not_the_room_around_it() {
    // Five gibibytes of ESP and seven hundred mebibytes of empty partitions, and a
    // file of about the size of what was actually written.
    let uki = vec![0xAB; 3 * 1024 * 1024];
    let mut out = Vec::new();
    let packed = disk::write(
        &Layout {
            sector: Size::Bytes512,
            guid: guid(0),
            boot: Some(disk::Boot {
                esp: guid(1),
                uki: &uki,
                beside: &[],
                system: None,
            }),
            data: two_pools(),
            whole: None,
        },
        &mut out,
    )
    .expect("a disk");
    assert!(
        packed.bytes < 16 * 1024 * 1024,
        "{} bytes for three megabytes of content",
        packed.bytes
    );
    assert_eq!(&out[0..4], b"QFI\xfb");
}

#[test]
fn the_esp_s_boot_sector_says_where_the_table_places_it_in_either_sector_size() {
    // The ESP's FAT says the sectors of the disk before it (BPB_HiddSec):
    // the first sector the table gives the ESP, counted in the disk's own.
    for sector in [Size::Bytes512, Size::Bytes4096] {
        let layout = Layout {
            sector,
            guid: guid(0),
            boot: Some(disk::Boot {
                esp: guid(1),
                uki: b"MZ",
                beside: &[],
                system: None,
            }),
            data: Vec::new(),
            whole: None,
        };
        let laid = disk::lay_out(&layout).expect("a disk");
        let first = disk::place(true, &[], sector)
            .region
            .expect("a disk of the boot set")
            .esp
            .0;
        let extents = laid.extents();
        let boot = extents
            .iter()
            .find(|extent| extent.at == first * sector.bytes())
            .expect("the ESP's reserved sectors");
        assert_eq!(
            u64::from(u32::from_le_bytes(
                boot.bytes[28..32].try_into().expect("four")
            )),
            first,
            "in {sector} sectors"
        );
    }
}

#[test]
fn a_pool_s_partition_is_marked_as_its_member_and_holds_nothing() {
    // Q-370: the machine creates the pool at its first start, on a partition
    // of atomos's own type named for the pool and the member -- and only one
    // that is empty, so nothing is written on it, not a byte.
    let uki = vec![0xAB; 4096];
    let mut data = two_pools();
    data[0].name = disk::member("data", 1);
    let layout = Layout {
        sector: Size::Bytes512,
        guid: guid(0),
        boot: Some(disk::Boot {
            esp: guid(1),
            uki: &uki,
            beside: &[],
            system: None,
        }),
        data,
        whole: None,
    };
    let laid = disk::lay_out(&layout).expect("laid out");
    let extents = laid.extents();
    let table = &extents[0].bytes;
    // The entries at the third sector: the ESP's, the four of the slots',
    // then the pools'.
    let second = &table[1024 + 5 * 128..1024 + 6 * 128];
    assert_eq!(&second[..16], &Kind::PoolMember.guid().bytes());
    let name: Vec<u16> = second[56..56 + 12]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    assert_eq!(String::from_utf16_lossy(&name), "data:1");
    for (first, sectors) in disk::place(true, &layout.data, Size::Bytes512).data {
        let (start, end) = (first * 512, (first + sectors) * 512);
        assert!(
            !extents
                .iter()
                .any(|extent| extent.at < end && extent.at + extent.bytes.len() as u64 > start),
            "something written on a pool's partition"
        );
    }
}

#[test]
fn a_member_is_named_as_the_machine_reads_it_and_typed_as_it_looks_for() {
    // The build and the installer write it, atomos-init reads it: one name
    // and one type on both sides.
    for (pool, number) in [("data", 1), ("backup-2", 64)] {
        assert_eq!(
            disk::member(pool, number),
            atomos_pool_members::member(pool, number)
        );
    }
    assert_eq!(
        Kind::PoolMember.guid().bytes(),
        atomos_pool_members::MEMBER_TYPE_STORED
    );
}

#[test]
fn the_members_a_disk_marks_are_listed_on_its_esp_as_the_machine_reads_them() {
    // Q-370: what the `vm` target writes -- every data partition marked and
    // listed beside the UKI -- read back off the disk as a hypervisor shows
    // it, the list read as atomos-pools reads it: the same partitions, by
    // their GUIDs as the table stores them, and their names.
    let uki = vec![0xAB; 4096];
    let mut data = two_pools();
    data[0].name = disk::member("data", 1);
    data[1].name = disk::member("logs", 1);
    let members: Vec<(&str, atomos_boot_disk::gpt::Guid, disk::Transport)> = data
        .iter()
        .zip([disk::Transport::Internal, disk::Transport::External])
        .map(|(one, transport)| (one.name.as_str(), one.guid, transport))
        .collect();
    let listed = disk::members_list(&members);
    let beside = [atomos_fat::write::File {
        path: atomos_boot_disk::disk::MEMBERS_FILE,
        contents: listed.as_bytes(),
    }];
    let layout = Layout {
        sector: Size::Bytes512,
        guid: guid(0),
        boot: Some(disk::Boot {
            esp: guid(1),
            uki: &uki,
            beside: &beside,
            system: None,
        }),
        data,
        whole: None,
    };
    let mut written = Vec::new();
    disk::write(&layout, &mut written).expect("written");
    let read = atomos_image::read::from_reader(
        std::io::Cursor::new(&written),
        written.len() as u64,
        std::path::Path::new("disk.qcow2"),
    )
    .expect("read back");
    assert_eq!(read.uki, uki);
    // Every partition its table holds, by its GUID as stored: the ESP, the
    // two slots' four and the members, which tells a listed member on this
    // disk from one on another.
    assert_eq!(read.partitions.len(), 7, "{:?}", read.partitions);
    assert_eq!(read.partitions[0], guid(1).bytes());
    assert_eq!(
        read.partitions[5..],
        [guid(2).bytes(), layout.data[1].guid.bytes()]
    );
    let text = String::from_utf8(read.members.expect("a list")).expect("text");
    let listed = atomos_pool_members::members::read(&text).expect("as the machine reads it");
    let read: Vec<(String, u32, [u8; 16], &str)> = listed
        .into_iter()
        .map(|one| (one.pool, one.number, one.partition, one.transport.word()))
        .collect();
    assert_eq!(
        read,
        [
            ("data".to_owned(), 1, guid(2).bytes(), "internal"),
            (
                "logs".to_owned(),
                1,
                layout.data[1].guid.bytes(),
                "external"
            ),
        ]
    );
    // A GUID as the kernel writes it, and none on a disk without members.
    assert_eq!(
        atomos_boot_disk::gpt::Guid::from_bytes([
            0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff
        ])
        .written(),
        "00112233-4455-4677-8899-aabbccddeeff"
    );
    let bare = Layout {
        sector: Size::Bytes512,
        boot: layout.boot.map(|boot| disk::Boot {
            beside: &[],
            ..boot
        }),
        data: Vec::new(),
        ..layout
    };
    let mut written = Vec::new();
    disk::write(&bare, &mut written).expect("written");
    let read = atomos_image::read::from_reader(
        std::io::Cursor::new(&written),
        written.len() as u64,
        std::path::Path::new("disk.qcow2"),
    )
    .expect("read back");
    assert_eq!(read.members, None);
    assert_eq!(read.partitions.len(), 5);
    assert!(!read.partitions.contains(&guid(2).bytes()));
}

/// A disk of `sectors` of `sector`'s size that carries the `number`th
/// member of `pool` alone, over the room it gives one (decision 0061 as
/// amended 2026-12-20).
fn member_only(sectors: u64, sector: Size, (pool, number): (&str, u32)) -> Layout<'static> {
    Layout {
        sector,
        guid: guid(0),
        boot: None,
        data: vec![Data {
            name: disk::member(pool, number),
            bytes: disk::room(sectors * sector.bytes(), false, sector),
            guid: guid(1),
        }],
        whole: Some(sectors),
    }
}

/// The table at the front of what `layout` lays out.
fn front(layout: &Layout<'_>) -> Vec<u8> {
    let laid = disk::lay_out(layout).expect("laid out");
    laid.extents()[0].bytes.to_vec()
}

#[test]
fn a_disk_of_a_pool_beside_the_one_that_boots_is_one_marked_member_and_nothing_else() {
    // Q-370, decision 0061 as amended 2026-12-20: from the first mebibyte to
    // the backup table, its type and name as the machine looks for them, no
    // ESP and no slot; a disk without room for it is refused. Technique:
    // partition by role; oracle: the GPT's entry layout (UEFI 2.10 §5.3).
    let sectors = 64 * 2048;
    let layout = member_only(sectors, Size::Bytes512, ("data", 2));
    let laid = disk::lay_out(&layout).expect("a table");
    let extents = laid.extents();
    assert_eq!(extents.len(), 2, "the table and its backup, nothing else");
    let entry = &extents[0].bytes[1024..1024 + 128];
    assert_eq!(&entry[..16], &Kind::PoolMember.guid().bytes());
    assert_eq!(&entry[16..32], &guid(1).bytes());
    let first = u64::from_le_bytes(entry[32..40].try_into().expect("eight"));
    let last = u64::from_le_bytes(entry[40..48].try_into().expect("eight"));
    assert_eq!((first, last), (2048, sectors - 34));
    let name: Vec<u16> = entry[56..56 + 12]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    assert_eq!(String::from_utf16_lossy(&name), "data:2");
    assert_eq!(extents[1].bytes.len(), 33 * 512);
    let second = &extents[0].bytes[1024 + 128..1024 + 256];
    assert!(second.iter().all(|byte| *byte == 0), "no second partition");
    let small = member_only(2048, Size::Bytes512, ("data", 1));
    assert!(disk::lay_out(&small).is_err());
}

#[test]
fn the_disk_ends_in_the_backup_table_and_its_header() {
    // The last 33 sectors: the backup array, then the backup header in the
    // very last one -- where a tool looks when the front is damaged.
    let uki = vec![0xAB; 4096];
    let layout = Layout {
        sector: Size::Bytes512,
        guid: guid(0),
        boot: Some(disk::Boot {
            esp: guid(1),
            uki: &uki,
            beside: &[],
            system: None,
        }),
        data: two_pools(),
        whole: None,
    };
    let laid = disk::lay_out(&layout).expect("laid out");
    let extents = laid.extents();
    let back = extents.last().expect("something");
    let size = laid.bytes();
    assert_eq!(
        back.at + back.bytes.len() as u64,
        size,
        "it ends where the disk does"
    );
    assert_eq!(back.bytes.len(), 33 * 512);
    let header = &back.bytes[32 * 512..];
    assert_eq!(&header[..8], b"EFI PART");
    assert_eq!(
        u64::from_le_bytes(header[24..32].try_into().expect("eight")),
        laid.bytes() / 512 - 1,
        "the header says it is in the last sector"
    );
}

#[test]
fn every_disk_has_the_same_esp_and_slots_and_the_least_disk_follows_from_them() {
    // Q-403: fixed sizes, the same on every disk, whatever is on them.
    const MIB: u64 = 1 << 20;
    assert_eq!(ESP, 1024 * MIB);
    assert_eq!(SYSTEM, 8192 * MIB);
    assert_eq!(VERITY, 256 * MIB);
    let placed = disk::place(true, &[], Size::Bytes512);
    assert_eq!(
        placed.sectors * 512,
        BOOT_DISK,
        "the least boot disk is the bare layout"
    );
    assert_eq!(BOOT_DISK, (2 + 1024 + 2 * (8192 + 256)) * MIB);
    let mut next = placed.region.expect("a disk of the boot set").esp.0
        + placed.region.expect("a disk of the boot set").esp.1;
    for ((first, sectors), bytes) in placed
        .region
        .expect("a disk of the boot set")
        .slots
        .iter()
        .zip([SYSTEM, VERITY, SYSTEM, VERITY])
    {
        assert_eq!(*first, next, "the slots follow each other, after the ESP");
        assert_eq!(*first % 2048, 0, "on a mebibyte");
        assert_eq!(*sectors * 512, bytes);
        next = first + sectors;
    }
}

#[test]
fn a_full_slot_s_hash_tree_and_parity_fit_its_verity_partition() {
    // The tree over a full slot at 128 digests to a block, and the parity
    // of the image and the tree at 253 of 255 bytes a code, two roots.
    let blocks = SYSTEM / 4096;
    let mut tree = 0;
    let mut level = blocks;
    while level > 1 {
        level = level.div_ceil(128);
        tree += level;
    }
    let parity = (blocks + tree).div_ceil(253) * 2;
    let needs = (1 + tree + parity) * 4096;
    assert!(needs <= VERITY, "{needs} bytes in {VERITY}");
    assert!(
        needs > VERITY / 2,
        "and the room is no more than twice the need: {needs}"
    );
}

#[test]
fn slot_a_holds_the_system_where_the_table_says_and_each_slot_is_named_for_where_it_lies() {
    let image: Vec<u8> = (0..3 * 4096u32)
        .map(|n| u8::try_from(n % 251).expect("a byte"))
        .collect();
    let written = verity::write(&image, [7; 32]).expect("held");
    let uki = vec![0xAB; 4096];
    let layout = Layout {
        sector: Size::Bytes512,
        guid: guid(0),
        boot: Some(disk::Boot {
            esp: guid(1),
            uki: &uki,
            beside: &[],
            system: Some(disk::System {
                image: &image,
                verity: &written.partition,
                held: written.verity,
                version: "20261209t0130z",
                loader: b"MZ, systemd-boot",
            }),
        }),
        data: two_pools(),
        whole: None,
    };
    let laid = disk::lay_out(&layout).expect("laid out");
    let placed = disk::place(true, &layout.data, Size::Bytes512);
    let extents = laid.extents();
    let at = |sector: u64| {
        extents
            .iter()
            .find(|extent| extent.at == sector * 512)
            .map(|extent| extent.bytes)
    };
    assert_eq!(
        at(placed.region.expect("a disk of the boot set").slots[0].0),
        Some(image.as_slice())
    );
    assert_eq!(
        at(placed.region.expect("a disk of the boot set").slots[1].0),
        Some(written.partition.as_slice())
    );
    assert_eq!(
        at(placed.region.expect("a disk of the boot set").slots[2].0),
        None,
        "slot B is empty"
    );

    // The backup table's entries, in the disk's last 33 sectors: each
    // slot's partitions named for where they lie, whatever they hold.
    let back = extents.last().expect("the backup table");
    let entry = |n: usize| &back.bytes[n * 128..(n + 1) * 128];
    let name = |n: usize| {
        let units: Vec<u16> = entry(n)[56..]
            .chunks(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .take_while(|unit| *unit != 0)
            .collect();
        String::from_utf16(&units).expect("a name")
    };
    assert_eq!([1, 2, 3, 4].map(name), atomos_boot_disk::disk::SLOT_NAMES);
}

#[test]
fn an_update_reads_the_two_slots_back_as_the_disk_laid_them() {
    let image: Vec<u8> = (0..3 * 4096u32)
        .map(|n| u8::try_from(n % 251).expect("a byte"))
        .collect();
    let written = verity::write(&image, [7; 32]).expect("held");
    let uki = vec![0xAB; 4096];
    let layout = Layout {
        sector: Size::Bytes512,
        guid: guid(0),
        boot: Some(disk::Boot {
            esp: guid(1),
            uki: &uki,
            beside: &[],
            system: Some(disk::System {
                image: &image,
                verity: &written.partition,
                held: written.verity,
                version: "20261209t0130z",
                loader: b"MZ, systemd-boot",
            }),
        }),
        data: two_pools(),
        whole: None,
    };
    let laid = disk::lay_out(&layout).expect("laid out");
    let placed = disk::place(true, &layout.data, Size::Bytes512);
    let extents = laid.extents();
    // What an update reads the two slots back as: each named for where it
    // lies, its identifiers the disk's -- the same whatever it holds, so
    // that a version is found by its verity partition's top block alone.
    let front = extents.first().expect("the table at the front");
    let found =
        atomos_boot_disk::gpt::read(&front.bytes[..34 * 512], Size::Bytes512).expect("a table");
    let [a, b] = atomos_boot_disk::disk::slots(&found).expect("two slots");
    assert_eq!((a.system.number, a.verity.number), (2, 3));
    assert_eq!((b.system.number, b.verity.number), (4, 5));
    let names = [&a.system, &a.verity, &b.system, &b.verity].map(|held| held.name.clone());
    assert_eq!(names, atomos_boot_disk::disk::SLOT_NAMES);
    let placed_slots = disk::place(true, &layout.data, Size::Bytes512)
        .region
        .expect("a disk of the boot set")
        .slots;
    let partitions = disk::slot_partitions(guid(0), placed_slots);
    assert_eq!(
        [&a.system, &a.verity, &b.system, &b.verity].map(|held| held.guid),
        [0, 1, 2, 3].map(|index| partitions[index].guid)
    );
    let others = disk::slot_partitions(guid(5), placed_slots);
    assert_ne!(partitions[0].guid, others[0].guid, "another disk's");
    assert_ne!(partitions[0].guid, partitions[2].guid, "each its own");
    // Slot A's verity partition's top block is the system's.
    let at = usize::try_from(written.verity.hash_offset()).expect("small");
    assert!(
        written
            .verity
            .tops(&written.partition[at..at + verity::BLOCK])
    );
    // A table without slot B is no disk of two slots.
    let held = found.held();
    let one = atomos_boot_disk::gpt::write(&atomos_boot_disk::gpt::Table {
        sector: Size::Bytes512,
        guid: guid(0),
        sectors: placed.sectors,
        partitions: held[..3]
            .iter()
            .zip([Kind::EfiSystem, Kind::Root, Kind::RootVerity])
            .map(|(held, kind)| atomos_boot_disk::gpt::Partition {
                kind,
                guid: held.guid,
                first: held.extent.first(),
                sectors: held.extent.sectors(),
                name: held.name.clone(),
            })
            .collect(),
    })
    .expect("a table of one slot");
    let one = atomos_boot_disk::gpt::read(&one.front, Size::Bytes512).expect("read");
    assert_eq!(atomos_boot_disk::disk::slots(&one), None);
}

#[test]
fn a_version_names_its_boot_image_and_is_read_back_from_the_name() {
    // Q-325: the version names the boot image, as its UKI's `.osrel` says it.
    assert_eq!(
        atomos_boot_disk::disk::version_name("20261209t0130z"),
        "atomos_20261209t0130z"
    );
    assert_eq!(
        atomos_boot_disk::disk::boot_image("20261209t0130z"),
        "EFI/ATOMOS/atomos_20261209t0130z.efi"
    );
    assert_eq!(
        atomos_boot_disk::disk::version_of("atomos_20261209t0130z"),
        Some("20261209t0130z")
    );
    for none in [
        "atomos-a",
        "atomos_",
        "atomos_20261209t0130z_verity",
        "Microsoft basic data",
    ] {
        assert_eq!(atomos_boot_disk::disk::version_of(none), None, "{none}");
    }
}

#[test]
fn a_disk_s_esp_holds_the_boot_loader_the_version_s_uki_its_entries_its_default_and_its_mark_alone()
{
    // Decision 0078, amended 2026-12-23: the version is inside the signed
    // UKI, so the ESP a build lays holds systemd-boot, the UKI under its
    // version's name, and nothing beside them but the version's two
    // entries that start it (roadmap M8.32): the system's, which counts
    // nothing as a build lays it, and atomos Setup's, each as
    // `atomos_image::entries` writes it -- systemd-boot's settings, whose
    // default names the system entries alone (REQ-BOOT-239) -- and the
    // installation's mark, as every disk with a system in its slot
    // (roadmap M4.276).
    let image = vec![5; 4096];
    let written = verity::write(&image, [7; 32]).expect("held");
    let uki = atomos_testkit::uki::of_version("20261209t0130z", "the build's");
    let loader = b"MZ, systemd-boot";
    let layout = Layout {
        sector: Size::Bytes512,
        guid: guid(0),
        boot: Some(disk::Boot {
            esp: guid(1),
            uki: &uki,
            beside: &[],
            system: Some(disk::System {
                image: &image,
                verity: &written.partition,
                held: written.verity,
                version: "20261209t0130z",
                loader,
            }),
        }),
        data: Vec::new(),
        whole: None,
    };
    let mut laid = Vec::new();
    disk::write(&layout, &mut laid).expect("written");
    let esp = atomos_image::read::esp_from_reader(
        std::io::Cursor::new(&laid),
        laid.len() as u64,
        std::path::Path::new("disk.qcow2"),
    )
    .expect("its ESP read back");
    assert_eq!(
        esp.started().expect("one starts"),
        atomos_boot_disk::disk::boot_image("20261209t0130z")
    );
    let mut files: Vec<(String, Vec<u8>)> = esp.files.clone();
    files.sort();
    let version = Version::new("20261209t0130z").expect("a moment");
    let mut wanted = vec![
        (
            atomos_boot_disk::disk::BOOT_FILE.to_owned(),
            loader.to_vec(),
        ),
        (
            atomos_boot_disk::disk::boot_image("20261209t0130z"),
            uki.clone(),
        ),
        (
            atomos_boot_disk::disk::HOST_KEY_TO_MAKE.to_owned(),
            atomos_boot_disk::disk::HOST_KEY_TO_MAKE_SAYS.to_vec(),
        ),
        (
            entries::path(version, entries::Kind::System),
            entries::installed(version, entries::Kind::System).into_bytes(),
        ),
        (
            entries::path(version, entries::Kind::Setup),
            entries::installed(version, entries::Kind::Setup).into_bytes(),
        ),
        (
            entries::LOADER_CONF.to_owned(),
            entries::loader_conf().into_bytes(),
        ),
    ];
    wanted.sort();
    assert_eq!(files, wanted);
}

/// Verifies: atomos-image lays the UKIs and the entries where atomos-init
/// and the updater read them. Technique: equivalence of the two crates'
/// names. Oracle: FAT matches a name in any case, so the UKIs' directory
/// is one however it is spelled; the entries' is spelled as systemd-boot
/// reads it.
#[test]
fn the_image_lays_the_ukis_and_entries_where_atomos_init_reads_them() {
    assert!(
        atomos_boot_disk::esp::BOOT_IMAGES.eq_ignore_ascii_case(atomos_boot_disk::esp::BOOT_IMAGES)
    );
    assert_eq!(entries::ENTRIES, atomos_boot_disk::esp::ENTRIES);
    assert_eq!(entries::ENDING, atomos_boot_disk::esp::boot_count::ENDING);
}

#[test]
fn a_disk_with_no_system_in_its_slot_starts_its_uki_at_the_fallback_path() {
    // One a test lays out around a UKI that reads no system -- the
    // prober's: no boot loader, and both slots named and empty.
    let uki = vec![0xAB; 4096];
    let layout = Layout {
        sector: Size::Bytes512,
        guid: guid(0),
        boot: Some(disk::Boot {
            esp: guid(1),
            uki: &uki,
            beside: &[],
            system: None,
        }),
        data: Vec::new(),
        whole: None,
    };
    let laid = disk::lay_out(&layout).expect("laid out");
    let extents = laid.extents();
    assert!(extents.iter().any(|extent| extent.bytes == uki.as_slice()));
    let back = extents.last().expect("the backup table");
    for (n, name) in (1..=4).zip(atomos_boot_disk::disk::SLOT_NAMES) {
        let units: Vec<u16> = back.bytes[n * 128 + 56..(n + 1) * 128]
            .chunks(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .take_while(|unit| *unit != 0)
            .collect();
        assert_eq!(String::from_utf16(&units).expect("a name"), name);
    }
}

#[test]
fn a_system_larger_than_its_slot_is_refused_naming_both_sizes() {
    assert!(disk::holds(SYSTEM, VERITY).is_ok());
    let said = disk::holds(SYSTEM + 4096, 0)
        .expect_err("a block too many")
        .to_string();
    assert!(
        said.contains("system image is 8193 MiB (8589938688 bytes)"),
        "{said}"
    );
    assert!(
        said.contains("its slot holds 8192 MiB (8589934592 bytes)"),
        "{said}"
    );
    let said = disk::holds(4096, VERITY + 1)
        .expect_err("a byte too many")
        .to_string();
    assert!(said.contains("verity partition"), "{said}");
}

/// The primary GPT header of the raw disk `whole` and its backup in the
/// disk's last sector name each other (UEFI 2.10 §5.3.2), read where they
/// are and not whole: the disk is eighteen gibibytes.
fn headers_point_at_each_other(whole: &std::fs::File) {
    let read_at = |at: u64, length: usize| {
        let mut bytes = vec![0; length];
        std::os::unix::fs::FileExt::read_exact_at(whole, &mut bytes, at).expect("read");
        bytes
    };
    let last = whole.metadata().expect("its size").len() / 512 - 1;
    let header = |sector: u64| {
        let bytes = read_at(sector * 512, 40);
        let field = |offset: usize| {
            u64::from_le_bytes(bytes[offset..offset + 8].try_into().expect("eight"))
        };
        (bytes[..8].to_vec(), field(24), field(32))
    };
    assert_eq!(header(1), (b"EFI PART".to_vec(), 1, last), "the primary");
    assert_eq!(header(last), (b"EFI PART".to_vec(), last, 1), "the backup");
}

#[test]
#[ignore = "an oracle: needs the pinned partx and mtools, and qemu-img, and the mechanism stage runs it"]
fn the_whole_disk_reads_back_as_firmware_and_a_kernel_would() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-disk-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let (qcow2, raw) = (at.join("vm.qcow2"), at.join("vm.raw"));

    let uki: Vec<u8> = (0..700_000u32).map(|n| (n % 251) as u8).collect();
    let image = common::noise(300 * 4096);
    let verity = atomos_image::verity::write(&image, [3; 32]).expect("a verity partition");
    let mut file = std::fs::File::create(&qcow2).expect("a file");
    disk::write(
        &Layout {
            sector: Size::Bytes512,
            guid: guid(0),
            boot: Some(disk::Boot {
                esp: guid(1),
                uki: &uki,
                beside: &[],
                system: Some(disk::System {
                    image: &image,
                    verity: &verity.partition,
                    held: verity.verity,
                    version: "20261209t0130z",
                    loader: b"MZ, systemd-boot",
                }),
            }),
            data: two_pools(),
            whole: None,
        },
        &mut file,
    )
    .expect("a disk");
    drop(file);

    let path = |p: &std::path::Path| p.display().to_string();

    ran(
        atomos_testkit::run::command("qemu-img"),
        &["check", &path(&qcow2)],
    );
    ran(
        atomos_testkit::run::command("qemu-img"),
        &[
            "convert",
            "-f",
            "qcow2",
            "-O",
            "raw",
            &path(&qcow2),
            &path(&raw),
        ],
    );

    let placed = disk::place(true, &two_pools(), Size::Bytes512);
    let listed = String::from_utf8(ran(
        atomos_testkit::run::pinned("partx"),
        &[
            "--show",
            "--noheadings",
            "--output",
            "START,SECTORS,TYPE,UUID,NAME",
            &path(&raw),
        ],
    ))
    .expect("text");
    partx_reads_the_slots_where_they_are(&listed, &placed);

    // The backup header in the disk's last sector, the two pointing at each
    // other: where a tool looks when the front of the disk is damaged.
    let whole = std::fs::File::open(&raw).expect("the raw disk");
    headers_point_at_each_other(&whole);
    let read_at = |at: u64, length: usize| {
        let mut bytes = vec![0; length];
        std::os::unix::fs::FileExt::read_exact_at(&whole, &mut bytes, at).expect("read");
        bytes
    };

    // Slot A holds the image and its verity partition, byte for byte.
    let region = placed.region.expect("a disk of the boot set");
    assert!(
        read_at(region.slots[0].0 * 512, image.len()) == image,
        "the image"
    );
    assert!(
        read_at(region.slots[1].0 * 512, verity.partition.len()) == verity.partition,
        "the verity partition"
    );

    // The ESP: mtools, pointed at its offset, reads systemd-boot back at the
    // fallback path, the version's UKI under `EFI/atomos/` and its system
    // entry, byte for byte.
    mtools_reads_the_esp_s_files(&format!("{}@@{}", path(&raw), region.esp.0 * 512), &uki);
}

/// What mtools, pointed at the ESP at `esp` (`<disk>@@<offset>`), reads
/// back: systemd-boot at the fallback path, `uki` under `EFI/atomos/` and
/// the version's system entry, byte for byte.
fn mtools_reads_the_esp_s_files(esp: &str, uki: &[u8]) {
    let read = ran(
        atomos_testkit::run::pinned("mtype"),
        &["-i", esp, "::EFI/BOOT/BOOTX64.EFI"],
    );
    assert_eq!(
        read, b"MZ, systemd-boot",
        "the firmware would start something else"
    );
    let read = ran(
        atomos_testkit::run::pinned("mtype"),
        &["-i", esp, "::EFI/ATOMOS/atomos_20261209t0130z.efi"],
    );
    assert_eq!(read, uki, "systemd-boot would start something else");
    let read = ran(
        atomos_testkit::run::pinned("mtype"),
        &["-i", esp, "::loader/entries/atomos_20261209t0130z.conf"],
    );
    let version = Version::new("20261209t0130z").expect("a moment");
    assert_eq!(
        read,
        entries::installed(version, entries::Kind::System).into_bytes(),
        "systemd-boot would list something else"
    );
}

/// What `partx` says of a disk with a system in slot A: the ESP, the two
/// slots and the pools, where the arithmetic said, of the Discoverable
/// Partitions Specification's types, each slot's partitions named for where
/// they lie and identified by the disk's own GUID and their names.
fn partx_reads_the_slots_where_they_are(listed: &str, placed: &disk::Placed) {
    let (system_type, verity_type) = (
        "4f68bce3-e8cd-4db1-96e7-fbcaf984b709",
        "2c7357ed-ebd2-46d9-aec1-23d437ec2bf5",
    );
    let lines: Vec<Vec<&str>> = listed
        .lines()
        .map(|line| line.split_whitespace().collect())
        .collect();
    let expected = [
        placed.region.expect("a disk of the boot set").esp,
        placed.region.expect("a disk of the boot set").slots[0],
        placed.region.expect("a disk of the boot set").slots[1],
        placed.region.expect("a disk of the boot set").slots[2],
        placed.region.expect("a disk of the boot set").slots[3],
        placed.data[0],
        placed.data[1],
    ];
    assert_eq!(lines.len(), expected.len(), "partx read:\n{listed}");
    for (line, (first, sectors)) in lines.iter().zip(expected) {
        assert_eq!(line[0], first.to_string(), "partx read:\n{listed}");
        assert_eq!(line[1], sectors.to_string(), "partx read:\n{listed}");
    }
    let identified = disk::slot_partitions(
        guid(0),
        placed.region.expect("a disk of the boot set").slots,
    );
    for (n, (kind, name)) in [
        (system_type, "atomos-a"),
        (verity_type, "atomos-a-verity"),
        (system_type, "atomos-b"),
        (verity_type, "atomos-b-verity"),
    ]
    .into_iter()
    .enumerate()
    {
        let line = &lines[n + 1];
        assert_eq!((line[2], line[4]), (kind, name), "partx read:\n{listed}");
        assert_eq!(
            line[3],
            identified[n].guid.written(),
            "partx read:\n{listed}"
        );
    }
}

#[test]
fn a_destination_that_cannot_be_written_says_it_was_the_disk_image() {
    // A full disk, a closed pipe: the image is refused by name rather than left
    // half-written without a word.
    struct Full;
    impl std::io::Write for Full {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("no space left"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let error = disk::write(
        &Layout {
            sector: Size::Bytes512,
            guid: guid(0),
            boot: Some(disk::Boot {
                esp: guid(1),
                uki: b"an image",
                beside: &[],
                system: None,
            }),
            data: Vec::new(),
            whole: None,
        },
        &mut Full,
    )
    .expect_err("nowhere to write");
    // Which part failed is the error's own; why is its cause (§6).
    let said = error.to_string();
    assert!(said.contains("disk image"), "{said}");
    let why = std::iter::successors(std::error::Error::source(&error), |cause| cause.source())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(": ");
    assert!(why.contains("no space left"), "{said}: {why}");
}

#[test]
fn a_disk_that_cannot_hold_its_esp_its_slots_and_a_pool_is_refused_naming_what_it_would_need() {
    // Q-070: a disk of the boot set carries an ESP (decision 0003 as amended
    // 2026-12-20), both slots (Q-403) and a partition of the pool, laid out
    // as a disk is. Technique: boundary value; oracle: `place`'s sum.
    const MIB: u64 = 1 << 20;
    let pool = 128 * MIB;
    let needs = disk::fits(0, true, pool, Size::Bytes512)
        .expect_err("nothing fits on nothing")
        .needs;
    assert!(needs > BOOT_DISK + pool - 2 * MIB, "{needs}");
    assert!(
        needs <= BOOT_DISK + pool + MIB,
        "only the tables and alignment: {needs}"
    );
    // Exactly enough is enough, and a sector less is not.
    assert_eq!(disk::fits(needs, true, pool, Size::Bytes512), Ok(()));
    let refused = disk::fits(needs - 512, true, pool, Size::Bytes512).expect_err("a sector short");
    assert_eq!(refused.pool, pool);
    let said = refused.to_string();
    assert!(
        said.contains(
            "an ESP of 1024 MiB, two slots of 8192 MiB for the system with 256 MiB of \
                       verity each, and at least 128 MiB for a pool's member"
        ),
        "{said}"
    );
    // A disk of the boot set that carries no member is said without one.
    let alone = disk::fits(0, true, 0, Size::Bytes512)
        .expect_err("nothing fits on nothing")
        .to_string();
    assert!(
        alone.contains("with 256 MiB of verity each: ") && !alone.contains("member"),
        "{alone}"
    );
}

#[test]
fn a_disk_that_carries_a_member_alone_needs_its_table_and_the_member_and_no_region() {
    // Decision 0061 as amended 2026-12-20: a data-only disk is one member
    // partition, no boot region. Technique: boundary value at the least such
    // a disk holds; oracle: the GPT's own sizes (34 sectors of 512 at the
    // front, 33 at the back) and the mebibyte alignment.
    const MIB: u64 = 1 << 20;
    let pool = 128 * MIB;
    let needs = disk::fits(0, false, pool, Size::Bytes512)
        .expect_err("nothing fits on nothing")
        .needs;
    assert_eq!(
        needs,
        MIB + pool + MIB,
        "the first mebibyte, the member, the last"
    );
    assert_eq!(disk::fits(needs, false, pool, Size::Bytes512), Ok(()));
    let refused = disk::fits(needs - 512, false, pool, Size::Bytes512).expect_err("short");
    assert!(!refused.boot);
    let said = refused.to_string();
    assert!(
        said.contains("a disk that carries a pool's member alone holds its partition table and at least 128 MiB"),
        "{said}"
    );
    assert!(!said.contains("ESP"), "{said}");
    // Its room is what lies between the first mebibyte and the backup
    // table; a disk of the boot set's is that less the region.
    let bytes = 64 * 1024 * MIB;
    let data_only = disk::room(bytes, false, Size::Bytes512);
    let boot = disk::room(bytes, true, Size::Bytes512);
    assert_eq!(data_only, bytes - MIB - 33 * 512);
    assert_eq!(data_only - boot, BOOT_DISK - 2 * MIB);
    assert_eq!(disk::room(MIB, false, Size::Bytes512), 0, "nothing left");
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_disk_s_room_is_the_largest_member_it_fits(
        bytes in (1u64 << 20)..(64u64 << 30),
        boot: bool,
        large: bool,
    ) {
        // Roadmap M19.31's member rule starts from the room: a member of it
        // is laid out on the disk, one a sector larger never. Technique:
        // property over the disk's size, its role and its sectors. Oracle:
        // `disk::fits`, the layout's own definition of what a disk holds.
        let sector = if large { Size::Bytes4096 } else { Size::Bytes512 };
        let room = disk::room(bytes, boot, sector);
        proptest::prop_assert!(room.is_multiple_of(sector.bytes()), "{room}");
        if room > 0 {
            proptest::prop_assert!(disk::fits(bytes, boot, room, sector).is_ok());
        }
        proptest::prop_assert!(disk::fits(bytes, boot, room + sector.bytes(), sector).is_err());
    }
}

#[test]
fn what_an_installed_disk_carries_beside_its_uki_is_on_its_esp() {
    // Q-130: without mtools, which the test below asks: each file beside the
    // UKI is among the ESP's pieces, its bytes as they were given.
    let uki = vec![0xAB; 4096];
    let (id, settings) = (b"0123456789abcdef0123456789abcdef\n", b"hostname: gw01\n");
    let beside = [
        atomos_fat::write::File {
            path: "EFI/ATOMOS/MACHINE.ID",
            contents: id,
        },
        atomos_fat::write::File {
            path: "EFI/ATOMOS/SETTINGS.YML",
            contents: settings,
        },
    ];
    let laid = disk::lay_out(&Layout {
        sector: Size::Bytes512,
        guid: guid(0),
        boot: Some(disk::Boot {
            esp: guid(1),
            uki: &uki,
            beside: &beside,
            system: None,
        }),
        data: Vec::new(),
        whole: None,
    })
    .expect("laid out");
    let esp = disk::place(true, &[], Size::Bytes512)
        .region
        .expect("a disk of the boot set")
        .esp;
    let (first, last) = (esp.0 * 512, (esp.0 + esp.1) * 512);
    for contents in [&id[..], &settings[..]] {
        assert!(
            laid.extents().iter().any(|extent| {
                (first..last).contains(&extent.at) && extent.bytes.starts_with(contents)
            }),
            "{:?} is on the ESP",
            String::from_utf8_lossy(contents)
        );
    }
}

#[test]
#[ignore = "an oracle: needs the pinned mtools, and the mechanism stage runs it"]
fn what_an_installed_disk_carries_beside_its_uki_reads_back_by_its_names() {
    // Q-130: an installed machine's disk carries its machine ID and the copy
    // of its settings on its ESP, beside the UKI -- read by mtools, the ID by
    // the name atomos-init reads it by, in whichever case, as FAT names are.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-beside-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let uki: Vec<u8> = (0..70_000u32).map(|n| (n % 251) as u8).collect();
    let (id, settings) = (b"0123456789abcdef0123456789abcdef\n", b"hostname: gw01\n");
    let beside = [
        atomos_fat::write::File {
            path: "EFI/ATOMOS/MACHINE.ID",
            contents: id,
        },
        atomos_fat::write::File {
            path: "EFI/ATOMOS/SETTINGS.YML",
            contents: settings,
        },
    ];
    let data = Vec::new();
    let laid = disk::lay_out(&Layout {
        sector: Size::Bytes512,
        guid: guid(0),
        boot: Some(disk::Boot {
            esp: guid(1),
            uki: &uki,
            beside: &beside,
            system: None,
        }),
        data: Vec::new(),
        whole: None,
    })
    .expect("laid out");
    // The ESP alone, as a file of its own: its extents where they are on it.
    let esp = disk::place(true, &data, Size::Bytes512)
        .region
        .expect("a disk of the boot set")
        .esp;
    let (first, last) = (esp.0 * 512, (esp.0 + esp.1) * 512);
    let path = at.join("esp.img");
    let file = std::fs::File::create(&path).expect("a file");
    file.set_len(last - first).expect("sized");
    for extent in laid.extents() {
        if extent.at >= first && extent.at < last {
            std::os::unix::fs::FileExt::write_all_at(&file, extent.bytes, extent.at - first)
                .expect("written");
        }
    }
    drop(file);
    let read = |name: &str| {
        let out = atomos_testkit::run::pinned("mtype")
            .args(["-i", &path.display().to_string(), name])
            .env("MTOOLS_SKIP_CHECK", "1")
            .output()
            .expect("unshare runs");
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    };
    assert_eq!(read("::EFI/BOOT/BOOTX64.EFI"), uki);
    assert_eq!(read("::EFI/atomos/machine.id"), id);
    assert_eq!(read("::EFI/ATOMOS/SETTINGS.YML"), settings);
}

#[test]
fn a_disk_without_a_system_in_its_slot_carries_no_installation_s_mark() {
    // Verifies: the installation's mark is an installation's -- a disk with
    // a system in its slot, which the test above holds -- and never a
    // medium's or a prober's, which start no system that makes a key
    // (roadmap M4.276). Technique: partition over what is beside the UKI
    // (nothing, a machine ID). Oracle: the ESP read back. And its name is
    // the one atomos-init reads, in whichever case, as FAT names are.
    assert!(
        atomos_boot_disk::disk::HOST_KEY_TO_MAKE
            .eq_ignore_ascii_case(atomos_init_interface::sealed_key::HOST_KEY.mark),
        "{}",
        atomos_boot_disk::disk::HOST_KEY_TO_MAKE
    );
    let uki = vec![0xAB; 4096];
    let id = b"0123456789abcdef0123456789abcdef\n";
    for beside in [
        &[][..],
        &[atomos_fat::write::File {
            path: "EFI/ATOMOS/MACHINE.ID",
            contents: id,
        }][..],
    ] {
        let layout = Layout {
            sector: Size::Bytes512,
            guid: guid(0),
            boot: Some(atomos_image::disk::Boot {
                esp: guid(1),
                uki: &uki,
                beside,
                system: None,
            }),
            data: Vec::new(),
            whole: None,
        };
        let mut laid = Vec::new();
        disk::write(&layout, &mut laid).expect("written");
        let esp = atomos_image::read::esp_from_reader(
            std::io::Cursor::new(&laid),
            laid.len() as u64,
            std::path::Path::new("disk.qcow2"),
        )
        .expect("its ESP read back");
        assert!(
            esp.files
                .iter()
                .all(|(path, _)| path != atomos_boot_disk::disk::HOST_KEY_TO_MAKE),
            "{:?}",
            esp.files.iter().map(|(path, _)| path).collect::<Vec<_>>()
        );
        assert_eq!(esp.files.len(), 1 + beside.len());
    }
}

#[test]
fn a_real_disk_larger_than_its_layout_has_its_backup_table_at_its_end() {
    // A real disk is seldom whole mebibytes: the table says the disk ends
    // where it does, and the backup is at its last sector, where firmware
    // looks; a disk smaller than what is laid out on it is refused.
    let uki = vec![0xAB; 4096];
    let layout = |whole| Layout {
        sector: Size::Bytes512,
        guid: guid(0),
        boot: Some(disk::Boot {
            esp: guid(1),
            uki: &uki,
            beside: &[],
            system: None,
        }),
        data: Vec::new(),
        whole,
    };
    let laid = disk::lay_out(&layout(None)).expect("laid out").bytes() / 512;
    let whole = laid + 48;
    let larger = disk::lay_out(&layout(Some(whole))).expect("laid out");
    assert_eq!(larger.bytes() / 512, whole);
    let last = larger
        .extents()
        .into_iter()
        .map(|extent| extent.at + extent.bytes.len() as u64)
        .max()
        .expect("something on it");
    assert_eq!(last, whole * 512, "the backup table ends the disk");
    assert!(matches!(
        disk::lay_out(&layout(Some(laid - 1))),
        Err(disk::Error::Smaller { .. })
    ));
}

/// The sectors a table written whole for a disk of `sectors` of `size`
/// lets a partition use, as its header says them.
fn usable(sectors: u64, size: Size) -> std::ops::RangeInclusive<u64> {
    atomos_boot_disk::gpt::first_usable(size)
        ..=sectors - 1 - atomos_boot_disk::gpt::Written::reserved_at_the_end(size)
}

/// Another system's disk of 64 GiB: an ESP of a gibibyte from sector
/// `esp`, and nothing else -- its table as `gpt::write` lays it, with the
/// header's first and last usable sector then set to `first` and `last`.
fn another_with_usable(esp: u64, first: u64, last: u64) -> atomos_boot_disk::gpt::Found {
    let sectors = 64 * (1 << 30) / 512;
    let table = atomos_boot_disk::gpt::write(&atomos_boot_disk::gpt::Table {
        guid: guid(0),
        sector: Size::Bytes512,
        sectors,
        partitions: vec![atomos_boot_disk::gpt::Partition {
            kind: Kind::EfiSystem,
            guid: guid(1),
            first: esp,
            sectors: ESP / 512,
            name: "EFI system partition".to_owned(),
        }],
    })
    .expect("a table");
    let front = resealed(&table.front, Size::Bytes512, |front| {
        front[512 + 40..512 + 48].copy_from_slice(&first.to_le_bytes());
        front[512 + 48..512 + 56].copy_from_slice(&last.to_le_bytes());
    });
    atomos_boot_disk::gpt::read(&front, Size::Bytes512).expect("a table")
}

/// The slots `disk::beside` plans on `found`, added to it as `install
/// --beside` adds them -- or why the plan or the addition refused, said
/// whole.
fn planned_and_added(found: &atomos_boot_disk::gpt::Found) -> Result<[(u64, u64); 4], String> {
    let present: Vec<disk::Present> = found
        .held()
        .iter()
        .map(|held| disk::Present {
            first: held.extent.first(),
            sectors: held.extent.sectors(),
            owner: disk::Owner::Esp,
        })
        .collect();
    let beside = disk::beside(&present, found.usable(), Size::Bytes512)
        .map_err(|refused| atomos_error::said(&refused))?;
    found
        .with(&disk::slot_partitions(found.guid(), beside.slots))
        .map_err(|refused| atomos_error::said(&refused))?;
    Ok(beside.slots)
}

#[test]
fn the_slots_are_planned_inside_the_sectors_the_table_lets_a_partition_use() {
    // Boundary values of the header's FirstUsableLBA and LastUsableLBA
    // (the UEFI Specification 2.11, 5.3.2): the plan of `install --beside`
    // and the one check `Found::with` holds it to agree, so a plan is never
    // refused after it was written (gptbound's review, finding 1).
    let sectors = 64 * (1 << 30) / 512;
    let last = sectors - 34;
    // FirstUsableLBA 2048, a mebibyte: the free stretch before the ESP
    // holds no slots; they go after it, from the first mebibyte there.
    let after_esp = 8192 + ESP / 512;
    assert_eq!(
        planned_and_added(&another_with_usable(8192, 2048, last)).map(|slots| slots[0].0),
        Ok(after_esp)
    );
    // FirstUsableLBA 4096 and 4097 on a disk whose ESP lies further on, with
    // room before it: the first mebibyte the table lets a partition use.
    let early = |first| {
        planned_and_added(&another_with_usable(last - ESP / 512 + 1, first, last))
            .map(|slots| slots[0].0)
    };
    assert_eq!(early(4096), Ok(4096));
    assert_eq!(early(4097), Ok(6144), "the next mebibyte");
    // A LastUsableLBA that leaves exactly the slots after the ESP's
    // mebibyte, and one sector less: the slots, then no room -- never a
    // plan the table refuses.
    let needs = 2 * (SYSTEM + VERITY) / 512;
    let exactly = after_esp + needs - 1;
    let slots = planned_and_added(&another_with_usable(8192, 34, exactly)).expect("they fit");
    assert_eq!(slots[3].0 + slots[3].1 - 1, exactly);
    let why = planned_and_added(&another_with_usable(8192, 34, exactly - 1)).expect_err("no room");
    assert!(why.starts_with("the slots need"), "{why}");
}

/// The laptop QA installs atomos on, as QA read it: a USB disk of 931.5 GiB,
/// a 2 GiB ESP, and atomos's own btrfs of 929.5 GiB to the disk's end, 121
/// GiB of it used.
fn a_disk_atomos_already_works_on() -> (Vec<disk::Present>, u64) {
    const GIB: u64 = 1 << 30;
    let sectors = 1_953_525_168;
    let esp = disk::Present {
        first: 2048,
        sectors: 2 * GIB / 512,
        owner: disk::Owner::Esp,
    };
    let work = disk::Present {
        first: 2048 + 2 * GIB / 512,
        sectors: sectors - 34 - (2048 + 2 * GIB / 512),
        owner: disk::Owner::Atomos { used: 121 * GIB },
    };
    (vec![esp, work], sectors)
}

#[test]
fn on_a_disk_atomos_works_on_the_slots_take_the_end_of_its_own_partition() {
    let (present, sectors) = a_disk_atomos_already_works_on();
    let placed = disk::beside(&present, usable(sectors, Size::Bytes512), Size::Bytes512)
        .expect("room at the end of the work partition");
    assert_eq!(placed.esp, 0, "the ESP found is kept");
    let (index, keeps) = placed.shrunk.expect("the work partition gives the room up");
    assert_eq!(index, 1);
    let end = present[1].first + present[1].sectors;
    let first = placed.slots[0].0;
    assert_eq!(first % 2048, 0, "on a mebibyte");
    assert_eq!(
        keeps,
        first - present[1].first,
        "it keeps what is before the slots"
    );
    let last = placed.slots[3].0 + placed.slots[3].1;
    assert!(
        last <= end && end - last < 2048,
        "the slots end where it ended"
    );
    assert_eq!(
        (last - first) * 512,
        2 * (SYSTEM + VERITY),
        "two slots, nothing more taken"
    );
}

#[test]
fn free_space_is_taken_before_anything_is_shrunk() {
    const GIB: u64 = 1 << 30;
    let (mut present, sectors) = a_disk_atomos_already_works_on();
    // The work partition ends 20 GiB before the disk does.
    present[1].sectors -= 20 * GIB / 512;
    let placed = disk::beside(&present, usable(sectors, Size::Bytes512), Size::Bytes512)
        .expect("the free stretch holds the slots");
    assert_eq!(placed.shrunk, None);
    assert_eq!(
        placed.slots[0].0,
        (present[1].first + present[1].sectors).next_multiple_of(2048)
    );
}

#[test]
fn a_foreign_partition_is_never_shrunk_and_one_of_atomos_s_keeps_its_margin() {
    const GIB: u64 = 1 << 30;
    let (mut present, sectors) = a_disk_atomos_already_works_on();
    present[1].owner = disk::Owner::Foreign;
    assert_eq!(
        disk::beside(&present, usable(sectors, Size::Bytes512), Size::Bytes512),
        Err(disk::NoRoom::Slots {
            needs: 2 * (SYSTEM + VERITY),
            free: 0
        })
    );
    // With a stretch free that is too short, it says how short.
    let short = disk::Present {
        sectors: present[1].sectors - 10 * GIB / 512,
        ..present[1].clone()
    };
    let refused = disk::beside(
        &[present[0].clone(), short],
        usable(sectors, Size::Bytes512),
        Size::Bytes512,
    )
    .expect_err("too short");
    assert!(
        refused.to_string().starts_with(
            "the slots need 16896 MiB in one piece, and the disk's largest free stretch is 10239 \
             MiB"
        ),
        "{}",
        atomos_error::said(&refused)
    );
    // atomos's own, but so full that the slots would leave it less than it
    // holds and its margin.
    let size = present[1].sectors * 512;
    let used = (size - 2 * (SYSTEM + VERITY)) * 10 / 11 + GIB;
    present[1].owner = disk::Owner::Atomos { used };
    assert!(
        disk::beside(&present, usable(sectors, Size::Bytes512), Size::Bytes512).is_err(),
        "{used} used"
    );
    let used = (size - 2 * (SYSTEM + VERITY)) * 10 / 11 - GIB;
    present[1].owner = disk::Owner::Atomos { used };
    assert!(
        disk::beside(&present, usable(sectors, Size::Bytes512), Size::Bytes512).is_ok(),
        "{used} used"
    );
    // A partition of atomos's own smaller than the slots gives nothing up,
    // and the foreign one after it stays whole.
    let small = disk::Present {
        first: present[1].first,
        sectors: GIB / 512,
        owner: disk::Owner::Atomos { used: 0 },
    };
    let foreign = disk::Present {
        first: present[1].first + GIB / 512,
        sectors: present[1].sectors - GIB / 512,
        owner: disk::Owner::Foreign,
    };
    assert!(
        disk::beside(
            &[present[0].clone(), small, foreign],
            usable(sectors, Size::Bytes512),
            Size::Bytes512
        )
        .is_err()
    );
    assert_eq!(
        disk::margin(10 * GIB),
        4 * GIB,
        "never less than four gibibytes"
    );
    assert_eq!(
        disk::margin(100 * GIB),
        10 * GIB,
        "a tenth of what it holds"
    );
}

#[test]
fn a_disk_without_an_esp_of_a_gibibyte_is_refused_and_none_is_made() {
    let (mut present, sectors) = a_disk_atomos_already_works_on();
    present[0].sectors = (ESP - 512) / 512;
    let refused = disk::beside(&present, usable(sectors, Size::Bytes512), Size::Bytes512)
        .expect_err("an ESP too small");
    assert_eq!(refused, disk::NoRoom::Esp);
    assert!(
        refused.to_string().contains("1024 MiB or more"),
        "{}",
        atomos_error::said(&refused)
    );
    present.remove(0);
    assert_eq!(
        disk::beside(&present, usable(sectors, Size::Bytes512), Size::Bytes512),
        Err(disk::NoRoom::Esp)
    );
}

// --- a disk of 4096-byte sectors (decision 0133) -------------------------

/// The boot disk of [`slot_a_holds_the_system_where_the_table_says_and_each_slot_is_named_for_where_it_lies`]'s
/// shape -- a system in slot A, the two pools -- laid out in `sector`.
fn laid_in(sector: Size, image: &[u8], verity: &verity::Written) -> Vec<(u64, Vec<u8>)> {
    let layout = Layout {
        sector,
        guid: guid(0),
        boot: Some(disk::Boot {
            esp: guid(1),
            uki: b"MZ, the UKI",
            beside: &[],
            system: Some(disk::System {
                image,
                verity: &verity.partition,
                held: verity.verity,
                version: "20261209t0130z",
                loader: b"MZ, systemd-boot",
            }),
        }),
        data: two_pools(),
        whole: None,
    };
    let laid = disk::lay_out(&layout).expect("laid out");
    laid.extents()
        .into_iter()
        .map(|extent| (extent.at, extent.bytes.to_vec()))
        .collect()
}

#[test]
fn a_disk_of_4096_byte_sectors_holds_every_partition_at_the_bytes_one_of_512_does() {
    // The sizes are bytes and the same on either: a mebibyte is 2048
    // sectors of 512 and 256 of 4096, so every partition starts and ends
    // at the same byte, and what a build writes into a slot holds on both.
    let small = disk::place(true, &two_pools(), Size::Bytes512);
    let large = disk::place(true, &two_pools(), Size::Bytes4096);
    assert_eq!(large.sector, Size::Bytes4096);
    let (large_region, small_region) = (
        large.region.expect("a disk of the boot set"),
        small.region.expect("a disk of the boot set"),
    );
    assert_eq!(
        large_region.esp,
        (256, ESP / 4096),
        "the ESP first, at one MiB"
    );
    assert_eq!(large.bytes(), small.bytes(), "the same disk");
    let bytes = |placed: &disk::Placed, (first, sectors): (u64, u64)| {
        let one = placed.sector.bytes();
        (first * one, sectors * one)
    };
    assert_eq!(
        bytes(&large, large_region.esp),
        bytes(&small, small_region.esp)
    );
    for (one, other) in large_region.slots.iter().zip(&small_region.slots) {
        assert_eq!(bytes(&large, *one), bytes(&small, *other));
    }
    for (one, other) in large.data.iter().zip(&small.data) {
        assert_eq!(bytes(&large, *one), bytes(&small, *other));
    }
    // The least boot disk, the same in either.
    let least = disk::place(true, &[], Size::Bytes4096);
    assert_eq!(least.bytes(), BOOT_DISK);
    // And a disk is held to it in either: a sector of the disk's own short
    // is refused.
    let pool = 128 << 20;
    let needs = disk::fits(0, true, pool, Size::Bytes4096)
        .expect_err("nothing fits on no disk")
        .needs;
    assert_eq!(
        needs,
        disk::fits(0, true, pool, Size::Bytes512)
            .expect_err("nothing")
            .needs
    );
    assert_eq!(disk::fits(needs, true, pool, Size::Bytes4096), Ok(()));
    assert!(disk::fits(needs - 4096, true, pool, Size::Bytes4096).is_err());
}

#[test]
fn a_boot_disk_laid_out_in_4096_byte_sectors_puts_its_slots_where_one_of_512_does() {
    let image: Vec<u8> = (0..3 * 4096u32)
        .map(|n| u8::try_from(n % 251).expect("a byte"))
        .collect();
    let written = verity::write(&image, [7; 32]).expect("held");
    let small = laid_in(Size::Bytes512, &image, &written);
    let large = laid_in(Size::Bytes4096, &image, &written);
    // The table at the front in six sectors of 4096, the backup in the last
    // five, the disk's end the same byte.
    let (front, back) = (&large[0], large.last().expect("the backup"));
    assert_eq!((front.0, front.1.len()), (0, 6 * 4096));
    assert_eq!(back.1.len(), 5 * 4096);
    let end = |extents: &[(u64, Vec<u8>)]| {
        let last = extents.last().expect("something");
        last.0 + last.1.len() as u64
    };
    assert_eq!(end(&large), end(&small));
    // The slots' contents at the same bytes in both.
    let at = |extents: &[(u64, Vec<u8>)], bytes: &[u8]| {
        extents
            .iter()
            .find(|(_, held)| held == bytes)
            .map(|(at, _)| *at)
    };
    assert_eq!(at(&large, &image), at(&small, &image));
    assert_eq!(
        at(&large, &written.partition),
        at(&small, &written.partition)
    );
    assert!(at(&large, &image).is_some());
    // The table read in 4096 holds the two slots, numbered and named as in
    // 512, in sectors of 4096; the ESP from sector 256.
    let found = atomos_boot_disk::gpt::read(&front.1, Size::Bytes4096).expect("a table");
    let held = found.held();
    assert_eq!(
        (held[0].extent.first(), held[0].extent.sectors()),
        (256, ESP / 4096)
    );
    let [a, b] = atomos_boot_disk::disk::slots(&found).expect("two slots");
    assert_eq!((a.system.number, a.verity.number), (2, 3));
    assert_eq!((b.system.number, b.verity.number), (4, 5));
    assert_eq!(
        a.system.extent.first() * 4096,
        at(&large, &image).expect("there")
    );
    assert_eq!(a.system.extent.sectors() * 4096, SYSTEM);
    assert_eq!(a.verity.extent.sectors() * 4096, VERITY);
    assert!(found.backed_by(&back.1));
    // The ESP's FAT in 4096-byte sectors, from the first mebibyte.
    let boot = large
        .iter()
        .find(|(at, _)| *at == 1 << 20)
        .expect("the ESP's boot sector");
    assert_eq!(u16::from_le_bytes([boot.1[11], boot.1[12]]), 4096);
    assert_eq!(boot.1[13], 1, "a cluster is one sector");
}

#[test]
fn a_member_disk_and_room_beside_another_system_count_in_4096_byte_sectors() {
    // A pool's disk of 4096-byte sectors: its one partition from sector 256
    // to the last before the five of the backup table.
    let sectors = 64 * 256;
    let layout = member_only(sectors, Size::Bytes4096, ("data", 2));
    let table = front(&layout);
    let found = atomos_boot_disk::gpt::read(&table, Size::Bytes4096).expect("read");
    let held = found.held();
    assert_eq!(
        (held[0].extent.first(), held[0].extent.last()),
        (256, sectors - 6)
    );
    let laid = disk::lay_out(&layout).expect("laid out");
    assert_eq!(laid.extents()[1].bytes.len(), 5 * 4096);
    assert!(disk::lay_out(&member_only(256, Size::Bytes4096, ("data", 1))).is_err());

    // The laptop's disk in sectors of 4096: the slots where they go in 512,
    // at the same bytes.
    let (present, sectors) = a_disk_atomos_already_works_on();
    let in_large = |found: &disk::Present| disk::Present {
        first: found.first / 8,
        sectors: found.sectors / 8,
        ..found.clone()
    };
    let large: Vec<disk::Present> = present.iter().map(in_large).collect();
    let small =
        disk::beside(&present, usable(sectors, Size::Bytes512), Size::Bytes512).expect("room");
    let placed = disk::beside(
        &large,
        usable(sectors / 8, Size::Bytes4096),
        Size::Bytes4096,
    )
    .expect("room");
    assert_eq!(
        placed.shrunk.map(|(index, _)| index),
        small.shrunk.map(|(index, _)| index)
    );
    for (one, other) in placed.slots.iter().zip(&small.slots) {
        assert_eq!((one.0 * 4096, one.1 * 4096), (other.0 * 512, other.1 * 512));
    }
    // An ESP a sector short of a gibibyte is none to share, in either.
    let mut short = large.clone();
    short[0].sectors = ESP / 4096 - 1;
    assert_eq!(
        disk::beside(
            &short,
            usable(sectors / 8, Size::Bytes4096),
            Size::Bytes4096
        ),
        Err(disk::NoRoom::Esp)
    );
}

#[test]
#[ignore = "an oracle: needs the pinned sfdisk and mtools, and the mechanism stage runs it"]
fn sfdisk_and_mtools_read_a_boot_disk_of_4096_byte_sectors_as_a_kernel_would() {
    // The whole disk as a raw file, laid out in 4096-byte sectors: sfdisk,
    // told the disk's sectors as the kernel tells it of a 4Kn disk, finds
    // the ESP and the slots where they are and nothing to mend; mtype reads
    // the UKI and the loader off the ESP at its first mebibyte.
    let image: Vec<u8> = (0..3 * 4096u32)
        .map(|n| u8::try_from(n % 251).expect("a byte"))
        .collect();
    let written = verity::write(&image, [7; 32]).expect("held");
    let extents = laid_in(Size::Bytes4096, &image, &written);
    let directory = tempfile::Builder::new()
        .prefix("atomos-disk-4096-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    let raw = directory.path().join("disk.raw");
    let file = std::fs::File::create(&raw).expect("a file");
    let end = extents
        .last()
        .map(|(at, bytes)| at + bytes.len() as u64)
        .expect("an end");
    file.set_len(end).expect("sized");
    for (at, bytes) in &extents {
        std::os::unix::fs::FileExt::write_all_at(&file, bytes, *at).expect("written");
    }
    drop(file);
    let path = raw.display().to_string();
    // Debian's sfdisk and mtools, pinned (decision 0077).
    let run =
        |program: &str, arguments: &[&str]| ran(atomos_testkit::run::pinned(program), arguments);
    run(
        "/usr/sbin/sfdisk",
        &["--sector-size", "4096", "--verify", &path],
    );
    let dumped = String::from_utf8(run(
        "/usr/sbin/sfdisk",
        &["--sector-size", "4096", "--dump", &path],
    ))
    .expect("text");
    let placed = disk::place(true, &two_pools(), Size::Bytes4096);
    for (first, sectors) in [placed.region.expect("a disk of the boot set").esp]
        .iter()
        .chain(&placed.region.expect("a disk of the boot set").slots)
        .chain(&placed.data)
    {
        let line = format!("start={first:>12}, size={sectors:>12}");
        assert!(dumped.contains(&line), "{line:?} in:\n{dumped}");
    }
    let esp = format!("{path}@@{}", 1 << 20);
    let information = String::from_utf8(run("minfo", &["-i", &esp])).expect("text");
    assert!(information.contains("sector size: 4096"), "{information}");
    assert_eq!(
        run("mtype", &["-i", &esp, "::EFI/BOOT/BOOTX64.EFI"]),
        b"MZ, systemd-boot"
    );
    assert_eq!(
        run(
            "mtype",
            &["-i", &esp, "::EFI/ATOMOS/atomos_20261209t0130z.efi"]
        ),
        b"MZ, the UKI"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned sfdisk, and the mechanism stage runs it"]
fn sfdisk_reads_each_disk_by_its_role_the_boot_region_on_the_boot_set_s_alone() {
    // Roadmap M19.31's `sfdisk` oracle: a pool of two disks of 64 GiB, one
    // of the boot set laid out with its member after its region and one
    // beside it with its member alone, each written whole as a raw file,
    // sparse -- sfdisk finds nothing to mend in either, and dumps the
    // region's five partitions and the member on the first, the one member
    // on the second, each named as the machine looks for it and where the
    // rules put it: decision 0061's region from the first mebibyte -- an
    // ESP of 1 GiB, then each slot of 8 GiB and its verity of 256 MiB --
    // and every member on the next mebibyte, both of one size, the smaller
    // room rounded down to a gibibyte, less one (M19.31), as the installer
    // makes them.
    const BYTES: u64 = 64 << 30;
    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;
    let sector = Size::Bytes512;
    let mib = MIB / sector.bytes();
    let directory = tempfile::Builder::new()
        .prefix("atomos-disk-roles-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    let written = |name: &str, layout: &Layout<'_>| {
        let laid = disk::lay_out(layout).expect("laid out");
        let raw = directory.path().join(name);
        let file = std::fs::File::create(&raw).expect("a file");
        file.set_len(laid.bytes()).expect("sized");
        for extent in laid.extents() {
            std::os::unix::fs::FileExt::write_all_at(&file, extent.bytes, extent.at)
                .expect("written");
        }
        raw.display().to_string()
    };
    let smallest = disk::room(BYTES, true, sector).min(disk::room(BYTES, false, sector));
    let size = (smallest / GIB - 1) * GIB;
    let member = |number: u32| Data {
        name: disk::member("data", number),
        bytes: size,
        guid: guid(8 + u8::try_from(number).expect("small")),
    };
    let boot = Layout {
        sector,
        guid: guid(0),
        boot: Some(disk::Boot {
            esp: guid(1),
            uki: b"MZ, the UKI",
            beside: &[],
            system: None,
        }),
        data: vec![member(1)],
        whole: Some(BYTES / sector.bytes()),
    };
    let alone = Layout {
        boot: None,
        data: vec![member(2)],
        ..boot.clone()
    };
    // Debian's sfdisk, pinned (decision 0077).
    let run = |arguments: &[&str]| {
        String::from_utf8(ran(
            atomos_testkit::run::pinned("/usr/sbin/sfdisk"),
            arguments,
        ))
        .expect("text")
    };
    let line = |(first, sectors): (u64, u64)| format!("start={first:>12}, size={sectors:>12}");
    let at = written("boot.raw", &boot);
    run(&["--verify", &at]);
    let dumped = run(&["--dump", &at]);
    let mut next = mib;
    let mut extents = Vec::new();
    for (mebibytes, name) in [
        (1024, "EFI System"),
        (8192, "atomos-a"),
        (256, "atomos-a-verity"),
        (8192, "atomos-b"),
        (256, "atomos-b-verity"),
    ] {
        extents.push(((next, mebibytes * mib), name));
        next += mebibytes * mib;
    }
    extents.push(((next, size / sector.bytes()), "data:1"));
    for (extent, name) in extents {
        let entry = dumped
            .lines()
            .find(|entry| entry.contains(&line(extent)))
            .unwrap_or_else(|| panic!("{:?} in:\n{dumped}", line(extent)));
        assert!(entry.contains(&format!("name=\"{name}\"")), "{entry}");
    }
    assert_eq!(dumped.matches(" : start=").count(), 6, "{dumped}");
    let at = written("member.raw", &alone);
    run(&["--verify", &at]);
    let dumped = run(&["--dump", &at]);
    let entries: Vec<&str> = dumped
        .lines()
        .filter(|entry| entry.contains(" : start="))
        .collect();
    assert_eq!(entries.len(), 1, "{dumped}");
    assert!(
        entries[0].contains(&line((mib, size / sector.bytes()))),
        "{dumped}"
    );
    assert!(entries[0].contains("name=\"data:2\""), "{dumped}");
    assert!(
        entries[0].contains(&format!(
            "type={}",
            Kind::PoolMember.guid().written().to_uppercase()
        )),
        "{dumped}"
    );
}

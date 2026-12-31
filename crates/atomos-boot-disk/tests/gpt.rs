// SPDX-License-Identifier: Apache-2.0

//! The table a disk begins and ends with.
//!
//! A partition table is the one structure in this crate where being *almost*
//! right is worse than being absent: a disk with no table is obviously empty, and
//! a disk whose table says a partition is where it is not is one every tool reads
//! differently. So the structural claims are here, and the tests marked
//! `#[ignore]` — which the `mechanism` stage runs — hand the bytes to `partx`,
//! which is somebody else's implementation of reading one (§7), and to
//! `sfdisk`, which writes one too: Debian's, pinned (decision 0077).

use std::io::Write as _;

use atomos_boot_disk::gpt::{self, Error, Guid, Kind, Partition, Table};
use atomos_boot_disk::sector::Size;

/// An identifier a caller would have derived, ending in `last`. Written out
/// so that the bytes of a table are a function of the test and nothing else.
fn guid(last: u8) -> Guid {
    let mut bytes = [0x11; 16];
    bytes[15] = last;
    Guid::from_bytes(bytes)
}

/// `front`, the front of a disk of `sector`-byte sectors, changed by
/// `change` and sealed again: the entry array's CRC32 and then the header's
/// taken anew, as a tool that writes such a table would. What reaches the
/// checks behind the checksums.
fn resealed(front: &[u8], sector: Size, change: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let one = usize::try_from(sector.bytes()).expect("a sector");
    let mut changed = front.to_vec();
    change(&mut changed);
    let entries = atomos_checksum::IEEE.checksum(&changed[2 * one..gpt::front_bytes(sector)]);
    changed[one + 88..one + 92].copy_from_slice(&entries.to_le_bytes());
    changed[one + 16..one + 20].fill(0);
    let header = atomos_checksum::IEEE.checksum(&changed[one..one + 92]);
    changed[one + 16..one + 20].copy_from_slice(&header.to_le_bytes());
    changed
}

/// The little-endian `u32` at `at`.
fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

/// The little-endian `u64` at `at`.
fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
}

/// A disk of sixty-four mebibytes, which is more than a table needs and less
/// than a test should write.
const SECTORS: u64 = 64 * 1024 * 2;

/// An ESP and a data partition, the way the VM target lays a disk out.
fn two() -> Table {
    Table {
        guid: guid(0x00),
        sector: Size::Bytes512,
        sectors: SECTORS,
        partitions: vec![
            Partition {
                kind: Kind::EfiSystem,
                guid: guid(0x01),
                first: 2048,
                sectors: 32 * 1024 * 2,
                name: "ESP".to_owned(),
            },
            Partition {
                kind: Kind::PoolMember,
                guid: guid(0x02),
                first: 2048 + 32 * 1024 * 2,
                sectors: 16 * 1024 * 2,
                name: "atomos-data".to_owned(),
            },
        ],
    }
}

/// The CRC-32 the format uses, to check a header the way a reader would.
fn crc32(bytes: &[u8]) -> u32 {
    atomos_checksum::IEEE.checksum(bytes)
}

#[test]
fn a_disk_that_could_not_hold_a_table_is_refused() {
    let mut table = two();
    table.sectors = 40;
    assert!(matches!(
        gpt::write(&table),
        Err(Error::TooSmall { needed: 68, .. })
    ));
}

#[test]
fn what_the_table_reserves_is_what_a_caller_lays_a_disk_out_against() {
    // The two numbers a caller needs before it can decide where a partition
    // goes, answered by the encoder rather than repeated by whoever builds a
    // disk: a second copy of "34" somewhere else is a disk whose first partition
    // overlaps its own table.
    assert_eq!(gpt::Written::reserved_at_the_end(Size::Bytes512), 33);

    // LBA 0 to 33: the protective MBR, the header, and 32 sectors of entries.
    let written = gpt::write(&two()).expect("a table");
    assert_eq!(written.front.len() / 512, 34);
    assert_eq!(
        written.back.len() / 512,
        usize::try_from(gpt::Written::reserved_at_the_end(Size::Bytes512)).expect("it fits")
    );
}

#[test]
fn the_front_is_the_mbr_the_header_and_the_array() {
    let written = gpt::write(&two()).expect("a table");
    assert_eq!(written.front.len(), 34 * 512);
    assert_eq!(written.back.len(), 33 * 512);

    // The protective MBR: one partition of type 0xEE covering the disk, so that
    // a tool which understands only MBR sees no free space to offer anybody.
    assert_eq!(written.front[450], 0xEE);
    assert_eq!(u32_at(&written.front, 454), 1, "starting at LBA 1");
    assert_eq!(
        u32_at(&written.front, 458),
        u32::try_from(SECTORS - 1).expect("it fits"),
        "and covering everything after it"
    );
    assert_eq!(&written.front[510..512], &[0x55, 0xAA]);
}

#[test]
fn both_headers_say_the_same_thing_about_the_disk_and_point_at_each_other() {
    let written = gpt::write(&two()).expect("a table");
    let primary = &written.front[512..1024];
    let backup = &written.back[32 * 512..33 * 512];

    for header in [primary, backup] {
        assert_eq!(&header[0..8], b"EFI PART");
        assert_eq!(u32_at(header, 8), 0x0001_0000, "revision 1.0");
        assert_eq!(u32_at(header, 12), 92, "the header's own length");
        assert_eq!(u64_at(header, 40), 34, "the first usable sector");
        assert_eq!(
            u64_at(header, 48),
            SECTORS - 34,
            "and the last, which leaves room for the backup"
        );
        assert_eq!(u32_at(header, 80), 128, "the entry count every tool writes");
        assert_eq!(u32_at(header, 84), 128, "and the size of one");

        // The CRC covers exactly ninety-two bytes with its own field zeroed. A
        // CRC over the whole sector is the classic way to write a table every
        // tool calls corrupt, and it is invisible until something reads it.
        let mut zeroed = header[0..92].to_vec();
        zeroed[16..20].fill(0);
        assert_eq!(u32_at(header, 16), crc32(&zeroed), "the header's own CRC");
    }

    // The two differ in exactly two fields, and each points at the other.
    assert_eq!(u64_at(primary, 24), 1);
    assert_eq!(u64_at(primary, 32), SECTORS - 1);
    assert_eq!(u64_at(backup, 24), SECTORS - 1);
    assert_eq!(u64_at(backup, 32), 1);
    assert_eq!(u64_at(primary, 72), 2, "the primary array is at LBA 2");
    assert_eq!(
        u64_at(backup, 72),
        SECTORS - 33,
        "and the backup's is the 32 sectors before the backup header"
    );
}

#[test]
fn the_entry_array_is_the_same_bytes_in_both_places_and_the_crc_covers_it() {
    let written = gpt::write(&two()).expect("a table");
    let primary = &written.front[1024..34 * 512];
    let backup = &written.back[0..32 * 512];
    assert_eq!(primary, backup, "one array, written twice");

    let header = &written.front[512..1024];
    assert_eq!(u32_at(header, 88), crc32(primary));
}

#[test]
fn an_entry_says_what_the_partition_is_where_it_is_and_what_it_is_called() {
    let written = gpt::write(&two()).expect("a table");
    let array = &written.front[1024..34 * 512];

    let esp = &array[0..128];
    assert_eq!(&esp[0..16], &Kind::EfiSystem.guid().bytes());
    assert_eq!(&esp[16..32], &guid(0x01).bytes());
    assert_eq!(u64_at(esp, 32), 2048);
    assert_eq!(
        u64_at(esp, 40),
        2048 + 32 * 1024 * 2 - 1,
        "the last sector, not one past it: an entry says where a partition ends"
    );
    assert_eq!(u64_at(esp, 48), 0, "no attribute is set");
    // UTF-16, little-endian, and nothing after the name.
    assert_eq!(&esp[56..62], &[b'E', 0, b'S', 0, b'P', 0]);
    assert_eq!(&esp[62..128], &[0u8; 66]);

    let data = &array[128..256];
    assert_eq!(&data[0..16], &Kind::PoolMember.guid().bytes());
    assert_eq!(u64_at(data, 32), 2048 + 32 * 1024 * 2);

    // And nothing beyond the two: an array with a stray entry in it is a disk
    // with a partition nobody declared.
    assert_eq!(&array[256..384], &[0u8; 128]);
}

#[test]
fn each_kind_is_the_type_the_discoverable_partitions_specification_names() {
    for (kind, written) in [
        (Kind::EfiSystem, "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"),
        (Kind::Root, "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709"),
        (Kind::RootVerity, "2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5"),
        (Kind::LinuxData, "0FC63DAF-8483-4772-8E79-3D69D8477DE4"),
    ] {
        let mut uuid = [0u8; 16];
        let digits = written.replace('-', "");
        for (byte, pair) in uuid.iter_mut().zip(digits.as_bytes().chunks(2)) {
            *byte = u8::from_str_radix(std::str::from_utf8(pair).expect("ASCII"), 16)
                .expect("hexadecimal");
        }
        assert_eq!(kind.guid(), Guid::from_uuid(uuid), "{kind:?}");
    }
}

#[test]
fn the_same_table_twice_is_the_same_bytes() {
    // §13: two builds of one configuration produce one image, and a table with a
    // fresh identifier or a timestamp in it would break that on its own. There is
    // nothing in a GPT that has to vary, so nothing here does.
    assert_eq!(gpt::write(&two()), gpt::write(&two()));
}

#[test]
fn a_table_that_would_be_well_formed_and_wrong_is_refused() {
    let overlapping = Table {
        partitions: vec![
            Partition {
                kind: Kind::EfiSystem,
                guid: guid(1),
                first: 2048,
                sectors: 1024,
                name: "ESP".to_owned(),
            },
            Partition {
                kind: Kind::PoolMember,
                guid: guid(2),
                first: 2048 + 1023,
                sectors: 1024,
                name: "data".to_owned(),
            },
        ],
        ..two()
    };
    assert!(matches!(
        gpt::write(&overlapping),
        Err(Error::Overlap { .. })
    ));

    let past_the_end = Table {
        partitions: vec![Partition {
            kind: Kind::PoolMember,
            guid: guid(1),
            first: SECTORS - 40,
            sectors: 40,
            name: "data".to_owned(),
        }],
        ..two()
    };
    let Err(Error::OutOfRange { usable, .. }) = gpt::write(&past_the_end) else {
        panic!("a partition that runs into the backup table");
    };
    assert_eq!(usable, SECTORS - 34);

    let inside_the_table = Table {
        partitions: vec![Partition {
            kind: Kind::PoolMember,
            guid: guid(1),
            first: 4,
            sectors: 1024,
            name: "data".to_owned(),
        }],
        ..two()
    };
    let Err(Error::Impossible { why, .. }) = gpt::write(&inside_the_table) else {
        panic!("a partition that starts inside the table");
    };
    assert!(why.contains("before the first sector"), "{why}");

    let empty = Table {
        partitions: vec![Partition {
            kind: Kind::PoolMember,
            guid: guid(1),
            first: 2048,
            sectors: 0,
            name: "data".to_owned(),
        }],
        ..two()
    };
    let Err(Error::Impossible { why, .. }) = gpt::write(&empty) else {
        panic!("a partition of no size");
    };
    assert!(why.contains("no sectors"), "{why}");
}

#[test]
fn a_name_the_entry_cannot_hold_is_refused_rather_than_cut() {
    let long = Table {
        partitions: vec![Partition {
            kind: Kind::PoolMember,
            guid: guid(1),
            first: 2048,
            sectors: 1024,
            name: "a".repeat(37),
        }],
        ..two()
    };
    assert!(matches!(
        gpt::write(&long),
        Err(Error::Name { length: 37, .. })
    ));

    // Thirty-six units, not thirty-six characters: a name of eighteen emoji is
    // as long as an entry can hold, and the difference is what a test that
    // counted characters would miss.
    let wide = Table {
        partitions: vec![Partition {
            kind: Kind::PoolMember,
            guid: guid(1),
            first: 2048,
            sectors: 1024,
            name: "🐟".repeat(19),
        }],
        ..two()
    };
    assert!(matches!(
        gpt::write(&wide),
        Err(Error::Name { length: 38, .. })
    ));
}

#[test]
fn more_partitions_than_the_array_holds_is_refused() {
    let many = Table {
        partitions: (0..129)
            .map(|index| Partition {
                kind: Kind::PoolMember,
                guid: guid(1),
                first: 2048 + index * 8,
                sectors: 8,
                name: format!("p{index}"),
            })
            .collect(),
        ..two()
    };
    assert!(matches!(
        gpt::write(&many),
        Err(Error::TooMany { asked: 129 })
    ));
}

#[test]
fn every_limit_is_held_to_and_reached() {
    // What may be is accepted at its very edge: the smallest disk a table
    // fits on, a full array, a partition from the first usable sector to the
    // last, a name as long as an entry holds.
    let partition = |first: u64, sectors: u64, name: String| Partition {
        kind: Kind::PoolMember,
        guid: guid(1),
        first,
        sectors,
        name,
    };
    let accepted = |table: Table, what: &str| {
        gpt::write(&table).unwrap_or_else(|error| panic!("{what}: {}", atomos_error::said(&error)));
    };
    accepted(
        Table {
            sectors: 68,
            partitions: Vec::new(),
            ..two()
        },
        "68 sectors",
    );
    accepted(
        Table {
            partitions: (0..128u8)
                .map(|index| Partition {
                    guid: guid(index),
                    ..partition(2048 + u64::from(index) * 8, 8, format!("p{index}"))
                })
                .collect(),
            ..two()
        },
        "128 partitions",
    );
    accepted(
        Table {
            partitions: vec![partition(34, SECTORS - 34 - 33, "whole".to_owned())],
            ..two()
        },
        "from sector 34 to the last usable",
    );
    for name in ["a".repeat(36), "\u{1F41F}".repeat(18)] {
        accepted(
            Table {
                partitions: vec![partition(2048, 1024, name)],
                ..two()
            },
            "36 units",
        );
    }
}

// --- the oracle --------------------------------------------------------

/// A whole disk on disk, for the tools that read one.
fn table_on_disk(name: &str, table: &Table) -> tempfile::NamedTempFile {
    let written = gpt::write(table).expect("a table");
    let mut file = tempfile::Builder::new()
        .prefix(&format!("atomos-gpt-{name}-"))
        .tempfile_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a writable file");
    file.write_all(&written.front).expect("the front");
    // The middle is the partitions themselves, which this test does not fill:
    // what is being asked is whether the table is readable, and a sparse hole is
    // exactly what a disk with an unwritten partition has in it.
    let one = usize::try_from(table.sector.bytes()).expect("it fits");
    let middle = usize::try_from(table.sectors).expect("it fits") * one
        - written.front.len()
        - written.back.len();
    file.write_all(&vec![0u8; middle]).expect("the middle");
    file.write_all(&written.back).expect("the back");
    file
}

#[test]
#[ignore = "an oracle: needs the pinned partx, and the mechanism stage runs it"]
fn partx_reads_back_the_partitions_that_were_written() {
    let disk = table_on_disk("partx", &two());
    let at = disk.path();
    let found = atomos_testkit::run::pinned("partx")
        .args(["--show", "--bytes", "--noheadings"])
        .arg(at)
        .output()
        .expect("unshare runs");
    let listed = String::from_utf8_lossy(&found.stdout).into_owned();
    assert!(
        found.status.success(),
        "partx refused the table: {}",
        String::from_utf8_lossy(&found.stderr)
    );

    // Two partitions, at the sectors the table said, with the sizes it said.
    let rows: Vec<Vec<String>> = listed
        .lines()
        .map(|line| {
            line.split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(rows.len(), 2, "two partitions were written:\n{listed}");
    assert_eq!(rows[0][1], "2048", "the first starts where it was put");
    assert_eq!(
        rows[1][1],
        (2048 + 32 * 1024 * 2).to_string(),
        "and so does the second"
    );
    // partx prints NR START END SECTORS SIZE, so the fourth column is the
    // sector count and the fifth is what that is in bytes.
    assert_eq!(
        rows[0][3],
        (32 * 1024 * 2).to_string(),
        "with the size it was given"
    );
    assert_eq!(
        rows[0][2],
        (2048 + 32 * 1024 * 2 - 1).to_string(),
        "ending on the last sector it holds rather than one past it"
    );
}

/// A third partition, after the two of [`two`].
fn third(name: &str) -> Partition {
    Partition {
        kind: Kind::Root,
        guid: guid(0x03),
        first: 2048 + 48 * 1024 * 2,
        sectors: 8 * 1024 * 2,
        name: name.to_owned(),
    }
}

#[test]
fn a_table_read_takes_partitions_beside_those_it_held_which_stay_byte_for_byte() {
    // Decision 0061: the slots go beside another system's partitions, whose
    // entries are kept as they were.
    let written = gpt::write(&two()).expect("a table");
    let found = gpt::read(&written.front, Size::Bytes512).expect("read");
    assert_eq!(found.guid(), guid(0x00));
    assert_eq!(found.backup(), SECTORS - 1);
    assert_eq!(found.last_usable(), SECTORS - 34);
    let held = found.held();
    assert_eq!(held.len(), 2);
    assert_eq!(held[0].kind, Kind::EfiSystem.guid());
    assert_eq!(held[0].guid, guid(0x01));
    assert_eq!(
        (held[1].extent.first(), held[1].extent.sectors()),
        (2048 + 65_536, 32_768)
    );
    assert_eq!(held[1].name, "atomos-data");
    assert!(found.backed_by(&written.back));
    assert!(!found.backed_by(&written.back[512..]), "too short");
    assert!(!found.backed_by(&written.front[512..]), "not its backup");

    let added = found.with(&[third("atomos")]).expect("added");
    assert_eq!(
        added.front[..512],
        written.front[..512],
        "the MBR as it was"
    );
    assert_eq!(
        added.front[1024..1024 + 256],
        written.front[1024..1024 + 256],
        "the two entries it held as they were"
    );
    // What any reader of a table reads: the three, both copies agreeing --
    // the same as a table written whole with them.
    let again = gpt::read(&added.front, Size::Bytes512).expect("read again");
    assert_eq!(again.held().len(), 3);
    assert_eq!(again.held()[2].name, "atomos");
    assert!(again.backed_by(&added.back));
    assert!(
        !again.backed_by(&written.back),
        "the old backup is not its own"
    );
    let mut whole = two();
    whole.partitions.push(third("atomos"));
    assert_eq!(gpt::write(&whole).expect("a table"), added);
}

#[test]
fn each_partition_held_is_numbered_as_the_kernel_numbers_it() {
    let mut three = two();
    three.partitions.push(third("third"));
    let written = gpt::write(&three).expect("a table");
    let found = gpt::read(&written.front, Size::Bytes512).expect("read");
    let numbers: Vec<u32> = found.held().iter().map(|held| held.number).collect();
    assert_eq!(numbers, [1, 2, 3]);
    assert_eq!(found.written(), written, "written back as it was read");
}

#[test]
fn a_partition_added_over_another_outside_the_table_or_past_its_entries_is_refused() {
    let found =
        gpt::read(&gpt::write(&two()).expect("a table").front, Size::Bytes512).expect("read");
    let over = Partition {
        first: 4096,
        ..third("over")
    };
    assert!(matches!(found.with(&[over]), Err(Error::Overlap { .. })));
    let past = Partition {
        first: SECTORS - 40,
        ..third("past")
    };
    assert!(matches!(found.with(&[past]), Err(Error::OutOfRange { .. })));
    let long = "a name far longer than the thirty-six an entry holds";
    assert!(matches!(
        found.with(&[third(long)]),
        Err(Error::Name { .. })
    ));
    let many: Vec<Partition> = (0..127)
        .map(|index| Partition {
            first: 200_000 + index * 8,
            sectors: 8,
            ..third("many")
        })
        .collect();
    assert_eq!(found.with(&many), Err(Error::TooMany { asked: 129 }));
}

#[test]
fn a_table_that_is_none_fails_its_checksums_or_is_laid_out_unusually_is_not_edited() {
    let front = gpt::write(&two()).expect("a table").front;
    // The header's own checksum taken anew over what was changed in it.
    let resealed = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut changed = front.clone();
        change(&mut changed);
        changed[512 + 16..512 + 20].fill(0);
        let crc = crc32(&changed[512..512 + 92]);
        changed[512 + 16..512 + 20].copy_from_slice(&crc.to_le_bytes());
        gpt::read(&changed, Size::Bytes512)
    };
    assert_eq!(
        gpt::read(&front[..1024], Size::Bytes512),
        Err(gpt::Malformed::Unpartitioned)
    );
    assert_eq!(
        resealed(&|front| front[512] = b'X'),
        Err(gpt::Malformed::Unpartitioned)
    );
    let mut broken = front.clone();
    broken[512 + 40] ^= 1;
    assert_eq!(
        gpt::read(&broken, Size::Bytes512),
        Err(gpt::Malformed::Checksum { what: "header" })
    );
    let mut entries = front.clone();
    entries[1024 + 60] ^= 1;
    assert_eq!(
        gpt::read(&entries, Size::Bytes512)
            .expect_err("the entries changed")
            .to_string(),
        "the partition table's entry array fails its checksum"
    );
    let elsewhere = resealed(&|front| front[512 + 72] = 3).expect_err("entries elsewhere");
    assert!(
        elsewhere.to_string().contains("not where they begin"),
        "{}",
        atomos_error::said(&elsewhere)
    );
    assert!(matches!(
        resealed(&|front| front[512 + 80] = 64),
        Err(gpt::Malformed::Unusual { .. })
    ));
}

#[test]
#[ignore = "an oracle: needs the pinned sfdisk, and the mechanism stage runs it"]
fn a_table_sfdisk_wrote_takes_the_slots_and_sfdisk_reads_every_partition_as_it_was() {
    // A disk partitioned by another system's tool: an ESP and a Microsoft
    // basic data partition, with its attributes, and free space after.
    let disk = table_on_disk("sfdisk", &two());
    let at = disk.path().to_string_lossy().into_owned();
    let script = "label: gpt\n\
                  start=2048, size=65536, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name=\"EFI\"\n\
                  start=67584, size=32768, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, \
                  name=\"Basic data partition\", attrs=\"RequiredPartition GUID:63\"\n";
    let mut sfdisk = atomos_testkit::run::pinned("/usr/sbin/sfdisk")
        .arg(&at)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("unshare runs");
    sfdisk
        .stdin
        .take()
        .expect("its input")
        .write_all(script.as_bytes())
        .expect("written");
    assert!(sfdisk.wait().expect("ran").success());
    let listed = |at: &str| {
        let produced = atomos_testkit::run::pinned("/usr/sbin/sfdisk")
            .args(["--dump", at])
            .output()
            .expect("unshare runs");
        assert!(produced.status.success());
        String::from_utf8_lossy(&produced.stdout).into_owned()
    };
    let before = listed(&at);
    let bytes = std::fs::read(&at).expect("read");
    let found = gpt::read(&bytes[..34 * 512], Size::Bytes512).expect("sfdisk's table");
    assert!(found.backed_by(&bytes[bytes.len() - 33 * 512..]));
    let added = found.with(&[third("atomos")]).expect("added");
    let mut edited = bytes.clone();
    edited[..added.front.len()].copy_from_slice(&added.front);
    let end = edited.len() - added.back.len();
    edited[end..].copy_from_slice(&added.back);
    std::fs::write(&at, &edited).expect("written");
    let verified = atomos_testkit::run::pinned("/usr/sbin/sfdisk")
        .args(["--verify", &at])
        .output()
        .expect("unshare runs");
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
    let after = listed(&at);
    // Every line sfdisk said of the disk before it says again, the new
    // partition's beside them.
    for line in before.lines().filter(|line| line.contains(" : start=")) {
        assert!(after.contains(line), "{line}\n{after}");
    }
    assert!(after.contains("name=\"atomos\""), "{after}");
}

// --- in sectors of 4096 bytes (decision 0133) ---------------------------

/// [`SECTORS`] in sectors of 4096 bytes: the same sixty-four mebibytes.
const LARGE_SECTORS: u64 = SECTORS / 8;

/// The table of [`two`] in sectors of 4096 bytes: the same partitions at the
/// same bytes, counted in the sectors of a disk of native 4096-byte sectors.
fn two_large() -> Table {
    Table {
        guid: guid(0x00),
        sector: Size::Bytes4096,
        sectors: LARGE_SECTORS,
        partitions: vec![
            Partition {
                kind: Kind::EfiSystem,
                guid: guid(0x01),
                first: 256,
                sectors: 32 * 256,
                name: "ESP".to_owned(),
            },
            Partition {
                kind: Kind::PoolMember,
                guid: guid(0x02),
                first: 256 + 32 * 256,
                sectors: 16 * 256,
                name: "atomos-data".to_owned(),
            },
        ],
    }
}

/// A third partition, after the two of [`two_large`]: [`third`]'s bytes.
fn third_large(name: &str) -> Partition {
    Partition {
        first: 256 + 48 * 256,
        sectors: 8 * 256,
        ..third(name)
    }
}

#[test]
fn what_a_table_reserves_follows_from_the_sector_it_counts_in() {
    // 16 KiB of entries is 32 sectors of 512 bytes and 4 of 4096: the
    // first usable sector is past the MBR, the header and those.
    assert_eq!(gpt::first_usable(Size::Bytes512), 34);
    assert_eq!(gpt::first_usable(Size::Bytes4096), 6);
    assert_eq!(gpt::front_bytes(Size::Bytes512), 34 * 512);
    assert_eq!(gpt::front_bytes(Size::Bytes4096), 6 * 4096);
    assert_eq!(gpt::Written::reserved_at_the_end(Size::Bytes512), 33);
    assert_eq!(gpt::Written::reserved_at_the_end(Size::Bytes4096), 5);
    let written = gpt::write(&two_large()).expect("a table");
    assert_eq!(written.front.len(), 6 * 4096);
    assert_eq!(written.back.len(), 5 * 4096);
}

#[test]
fn a_table_of_4096_byte_sectors_has_its_header_at_byte_4096_and_its_entries_in_four_sectors() {
    let written = gpt::write(&two_large()).expect("a table");
    let front = &written.front;

    // The protective MBR in the first 512 bytes of the first sector, its
    // count in sectors of 4096, and noughts in the rest of that sector.
    assert_eq!(front[450], 0xEE);
    assert_eq!(u32_at(front, 454), 1);
    assert_eq!(
        u32_at(front, 458),
        u32::try_from(LARGE_SECTORS - 1).expect("it fits")
    );
    assert_eq!(&front[510..512], &[0x55, 0xAA]);
    assert!(front[512..4096].iter().all(|byte| *byte == 0), "noughts");

    // The header in the second sector, byte 4096, and nothing at 512.
    let primary = &front[4096..8192];
    let backup = &written.back[4 * 4096..5 * 4096];
    for header in [primary, backup] {
        assert_eq!(&header[0..8], b"EFI PART");
        assert_eq!(u64_at(header, 40), 6, "the first usable sector");
        assert_eq!(u64_at(header, 48), LARGE_SECTORS - 6, "the last usable");
        assert_eq!((u32_at(header, 80), u32_at(header, 84)), (128, 128));
        let mut zeroed = header[0..92].to_vec();
        zeroed[16..20].fill(0);
        assert_eq!(u32_at(header, 16), crc32(&zeroed), "the header's own CRC");
        assert!(
            header[92..].iter().all(|byte| *byte == 0),
            "a sector of noughts"
        );
    }
    assert_eq!(
        (
            u64_at(primary, 24),
            u64_at(primary, 32),
            u64_at(primary, 72)
        ),
        (1, LARGE_SECTORS - 1, 2),
        "the primary: here, the backup at the last sector, the entries at the third"
    );
    assert_eq!(
        (u64_at(backup, 24), u64_at(backup, 32), u64_at(backup, 72)),
        (LARGE_SECTORS - 1, 1, LARGE_SECTORS - 5),
        "the backup: at the last sector, its entries in the four before it"
    );

    // The entries in sectors 2 to 5, the same bytes in the backup, the
    // partitions where they were put, in sectors of 4096.
    let entries = &front[2 * 4096..6 * 4096];
    assert_eq!(entries, &written.back[..4 * 4096]);
    assert_eq!(u32_at(primary, 88), crc32(entries));
    assert_eq!(
        (u64_at(entries, 32), u64_at(entries, 40)),
        (256, 256 + 8192 - 1)
    );
    assert_eq!(
        (u64_at(entries, 128 + 32), u64_at(entries, 128 + 40)),
        (8448, 8448 + 4096 - 1)
    );
}

#[test]
fn a_table_read_in_the_other_sector_size_is_no_table() {
    // A table is a table only in the sectors it was laid out in: firmware
    // and the kernel look for the header in the second sector of the disk's
    // own, and find noughts where a table of the other size is.
    let large = gpt::write(&two_large()).expect("a table");
    assert_eq!(
        gpt::read(&large.front, Size::Bytes512),
        Err(gpt::Malformed::Unpartitioned)
    );
    // The front of a disk laid out in 512, as far as a reader in 4096 reads
    // it: its table, and the noughts of the first partition's room after.
    let mut small = gpt::write(&two()).expect("a table").front;
    assert_eq!(
        gpt::read(&small, Size::Bytes4096),
        Err(gpt::Malformed::Unpartitioned),
        "shorter than the front of a disk of 4096-byte sectors"
    );
    small.resize(6 * 4096, 0);
    assert_eq!(
        gpt::read(&small, Size::Bytes4096),
        Err(gpt::Malformed::Unpartitioned)
    );
    // Too short for the front of a disk of 4096-byte sectors.
    assert_eq!(
        gpt::read(&large.front[..5 * 4096], Size::Bytes4096),
        Err(gpt::Malformed::Unpartitioned)
    );
    let found = gpt::read(&large.front, Size::Bytes4096).expect("read");
    assert_eq!(found.sector(), Size::Bytes4096);
}

#[test]
fn a_table_of_4096_byte_sectors_is_read_edited_and_backed_as_one_of_512_is() {
    let written = gpt::write(&two_large()).expect("a table");
    let found = gpt::read(&written.front, Size::Bytes4096).expect("read");
    assert_eq!(found.guid(), guid(0x00));
    assert_eq!(found.backup(), LARGE_SECTORS - 1);
    assert_eq!(found.last_usable(), LARGE_SECTORS - 6);
    let held = found.held();
    assert_eq!(
        held.iter()
            .map(|held| (held.number, held.extent.first(), held.extent.sectors()))
            .collect::<Vec<_>>(),
        [(1, 256, 8192), (2, 8448, 4096)]
    );
    assert!(found.backed_by(&written.back));
    assert!(!found.backed_by(&written.back[4096..]), "too short");
    let mut disagreeing = written.back.clone();
    disagreeing[4 * 4096 + 48] ^= 1;
    assert!(
        !found.backed_by(&disagreeing),
        "a backup that says otherwise"
    );
    assert_eq!(found.written(), written, "written back as it was read");

    let added = found.with(&[third_large("atomos")]).expect("added");
    assert_eq!(
        added.front[..4096],
        written.front[..4096],
        "the MBR as it was"
    );
    assert_eq!(
        added.front[2 * 4096..2 * 4096 + 256],
        written.front[2 * 4096..2 * 4096 + 256],
        "the two entries it held as they were"
    );
    let again = gpt::read(&added.front, Size::Bytes4096).expect("read again");
    assert_eq!(again.held().len(), 3);
    assert!(again.backed_by(&added.back));
    assert!(
        !again.backed_by(&written.back),
        "the old backup is not its own"
    );
    let mut whole = two_large();
    whole.partitions.push(third_large("atomos"));
    assert_eq!(gpt::write(&whole).expect("a table"), added);
    // Over a partition it holds, or before the sixth sector.
    assert!(matches!(
        found.with(&[Partition {
            first: 300,
            ..third_large("over")
        }]),
        Err(Error::Overlap { .. })
    ));
    assert!(matches!(
        found.with(&[Partition {
            first: 5,
            sectors: 1,
            ..third_large("inside")
        }]),
        Err(Error::Impossible { .. })
    ));
}

#[test]
fn a_table_of_4096_byte_sectors_is_held_to_its_own_limits() {
    let partition = |first: u64, sectors: u64| Partition {
        kind: Kind::PoolMember,
        guid: guid(1),
        first,
        sectors,
        name: "p".to_owned(),
    };
    let with = |partitions: Vec<Partition>| {
        gpt::write(&Table {
            partitions,
            ..two_large()
        })
    };
    // From the sixth sector to the last usable, and no further either way.
    assert!(with(vec![partition(6, LARGE_SECTORS - 6 - 5)]).is_ok());
    assert!(matches!(
        with(vec![partition(5, 8)]),
        Err(Error::Impossible {
            why: "starts before the first sector its table lets a partition use",
            ..
        })
    ));
    assert!(matches!(
        with(vec![partition(6, LARGE_SECTORS - 6 - 4)]),
        Err(Error::OutOfRange { usable, .. }) if usable == LARGE_SECTORS - 6
    ));
    // The smallest disk a table of 4096-byte sectors fits on: twelve.
    assert!(
        gpt::write(&Table {
            sectors: 12,
            partitions: Vec::new(),
            ..two_large()
        })
        .is_ok()
    );
    assert!(matches!(
        gpt::write(&Table {
            sectors: 11,
            partitions: Vec::new(),
            ..two_large()
        }),
        Err(Error::TooSmall { needed: 12, .. })
    ));
}

#[test]
fn a_table_of_4096_byte_sectors_that_fails_its_checksums_is_not_edited() {
    let front = gpt::write(&two_large()).expect("a table").front;
    let mut header = front.clone();
    header[4096 + 40] ^= 1;
    assert_eq!(
        gpt::read(&header, Size::Bytes4096),
        Err(gpt::Malformed::Checksum { what: "header" })
    );
    let mut entries = front.clone();
    entries[2 * 4096 + 60] ^= 1;
    assert_eq!(
        gpt::read(&entries, Size::Bytes4096),
        Err(gpt::Malformed::Checksum {
            what: "entry array"
        })
    );
}

#[test]
fn a_disk_without_one_usable_sector_is_refused_and_one_more_sector_is_enough() {
    for sector in [Size::Bytes512, Size::Bytes4096] {
        let bare = gpt::first_usable(sector) + gpt::Written::reserved_at_the_end(sector);
        let table = |sectors| Table {
            guid: guid(0xff),
            sector,
            sectors,
            partitions: Vec::new(),
        };
        assert_eq!(
            gpt::write(&table(bare)),
            Err(gpt::Error::TooSmall {
                sectors: bare,
                needed: bare + 1,
            })
        );
        assert!(gpt::write(&table(bare + 1)).is_ok());
    }
}

/// The front of [`two`] with its second entry's first and last sector set
/// to `first` and `last`, sealed again.
fn second_at(first: u64, last: u64) -> Vec<u8> {
    let front = gpt::write(&two()).expect("a table").front;
    resealed(&front, Size::Bytes512, |front| {
        front[1024 + 128 + 32..1024 + 128 + 40].copy_from_slice(&first.to_le_bytes());
        front[1024 + 128 + 40..1024 + 128 + 48].copy_from_slice(&last.to_le_bytes());
    })
}

/// What `read` refuses of entry 2 of `front`, or `None` where it reads it.
fn refused_second(front: &[u8]) -> Option<Error> {
    match gpt::read(front, Size::Bytes512) {
        Ok(_) => None,
        Err(gpt::Malformed::Partition { number: 2, error }) => Some(error),
        Err(other) => panic!("refused for another reason: {}", atomos_error::said(&other)),
    }
}

#[test]
fn an_entry_read_is_held_to_the_usable_sectors_at_each_boundary() {
    // Boundary values of one entry's range against the UEFI Specification
    // 2.11, 5.3.2 and 5.3.3 (oracle): a partition lies from its first
    // sector to its last, both inside FirstUsableLBA (34 here) to
    // LastUsableLBA (SECTORS - 34), and on no other's sectors -- the first
    // entry holds 2048 to 67583. Each refusal names the entry by its number.
    let last_usable = SECTORS - 34;
    let first_free = 2048 + 65_536;
    // first = last: one sector, a partition.
    let one = gpt::read(&second_at(first_free, first_free), Size::Bytes512).expect("one sector");
    let extent = one.held()[1].extent;
    assert_eq!(
        (extent.first(), extent.last(), extent.sectors()),
        (first_free, first_free, 1)
    );
    assert_eq!(extent.end(), first_free + 1);
    // first > last: none.
    assert_eq!(
        refused_second(&second_at(first_free, first_free - 1)),
        Some(Error::Impossible {
            name: "atomos-data".to_owned(),
            why: "ends before it begins",
        })
    );
    // The first usable sector, and the one before it.
    assert_eq!(refused_second(&second_at(34, 100)), None);
    assert_eq!(
        refused_second(&second_at(33, 100)),
        Some(Error::Impossible {
            name: "atomos-data".to_owned(),
            why: "starts before the first sector its table lets a partition use",
        })
    );
    // The last usable sector, and the one after it.
    assert_eq!(refused_second(&second_at(first_free, last_usable)), None);
    assert_eq!(
        refused_second(&second_at(first_free, last_usable + 1)),
        Some(Error::OutOfRange {
            name: "atomos-data".to_owned(),
            first: first_free,
            last: last_usable + 1,
            usable: last_usable,
        })
    );
    // The largest number an entry holds, as its last sector and as both:
    // refused, never counted with (R28-8: `last + 1` aborted every caller).
    for (first, last) in [(first_free, u64::MAX), (u64::MAX, u64::MAX)] {
        assert_eq!(
            refused_second(&second_at(first, last)),
            Some(Error::OutOfRange {
                name: "atomos-data".to_owned(),
                first,
                last: u64::MAX,
                usable: last_usable,
            })
        );
    }
    // On the first entry's last sector, and right after it.
    assert_eq!(
        refused_second(&second_at(first_free - 1, first_free + 10)),
        Some(Error::Overlap {
            first: "ESP".to_owned(),
            second: "atomos-data".to_owned(),
        })
    );
    assert_eq!(
        refused_second(&second_at(first_free, first_free + 10)),
        None
    );
    // Said whole: the entry, then what is wrong with it.
    let said = atomos_error::said(
        &gpt::read(&second_at(first_free, u64::MAX), Size::Bytes512).expect_err("refused"),
    );
    assert!(
        said.starts_with("the partition table's entry 2 is no partition a disk can hold"),
        "{said}"
    );
    assert!(
        said.contains("runs from sector 67584 to 18446744073709551615"),
        "{said}"
    );
}

#[test]
fn a_header_s_usable_sectors_lie_between_its_entries_and_its_backup_s() {
    // Boundary values of the header's FirstUsableLBA, LastUsableLBA and
    // AlternateLBA (the UEFI Specification 2.11, 5.3.2; oracle): the usable
    // sectors begin after the 32 of the primary's entries, end no earlier
    // than they begin, and end before the 32 of the backup's, which lie
    // right before the backup header.
    let front = gpt::write(&gpt::Table {
        partitions: Vec::new(),
        ..two()
    })
    .expect("a table")
    .front;
    let header = |first: u64, last: u64, backup: u64| {
        resealed(&front, Size::Bytes512, |front| {
            front[512 + 32..512 + 40].copy_from_slice(&backup.to_le_bytes());
            front[512 + 40..512 + 48].copy_from_slice(&first.to_le_bytes());
            front[512 + 48..512 + 56].copy_from_slice(&last.to_le_bytes());
        })
    };
    let read = |first, last, backup| gpt::read(&header(first, last, backup), Size::Bytes512);
    let unusual = |first, last, backup| match read(first, last, backup) {
        Err(gpt::Malformed::Unusual { why }) => why,
        other => panic!("not refused as unusual: {other:?}"),
    };
    let backup = SECTORS - 1;
    // As written: 34 to SECTORS - 34, the backup's entries from SECTORS - 33.
    let found = read(34, backup - 33, backup).expect("as written");
    assert_eq!(
        (found.first_usable(), found.last_usable()),
        (34, backup - 33)
    );
    assert_eq!(
        unusual(33, backup - 33, backup),
        "its partitions' sectors begin inside its own entries"
    );
    assert!(read(1000, 1000, backup).is_ok(), "one usable sector");
    assert_eq!(
        unusual(1000, 999, backup),
        "its partitions' sectors end before they begin"
    );
    assert_eq!(
        unusual(34, backup - 32, backup),
        "its partitions' sectors reach into its backup"
    );
    assert_eq!(
        unusual(34, u64::MAX, backup),
        "its partitions' sectors reach into its backup"
    );
    // A backup header said to be at the last sector a number counts: read,
    // and no disk's -- compared with the disk, never counted from.
    let far = read(34, backup - 33, u64::MAX).expect("read");
    assert!(!far.written_for(SECTORS));
    assert!(!far.written_for(0));
    assert!(found.written_for(SECTORS));
    assert!(!found.written_for(SECTORS + 1));
}

#[test]
fn a_partition_added_to_a_table_read_is_held_to_its_own_header_s_first_usable_sector() {
    // A table whose usable sectors begin later than its entries end -- the
    // header's FirstUsableLBA 2048 -- takes no partition before it
    // (partition: before, at).
    let front = gpt::write(&gpt::Table {
        partitions: Vec::new(),
        ..two()
    })
    .expect("a table")
    .front;
    let later = resealed(&front, Size::Bytes512, |front| {
        front[512 + 40..512 + 48].copy_from_slice(&2048u64.to_le_bytes());
    });
    let found = gpt::read(&later, Size::Bytes512).expect("read");
    let at = |first| Partition {
        first,
        sectors: 8,
        ..third("atomos")
    };
    assert!(matches!(
        found.with(&[at(2047)]),
        Err(Error::Impossible {
            why: "starts before the first sector its table lets a partition use",
            ..
        })
    ));
    assert!(found.with(&[at(2048)]).is_ok());
    // And one whose sectors no number counts, refused rather than counted.
    assert_eq!(
        found.with(&[Partition {
            first: u64::MAX,
            sectors: 2,
            ..third("atomos")
        }]),
        Err(Error::Impossible {
            name: "atomos".to_owned(),
            why: "ends past the last sector a number of 64 bits counts",
        })
    );
}

/// One entry's sector, chosen for the boundaries a reader meets: the
/// small disk's own sectors around its usable ones, and the largest
/// numbers an entry holds.
fn a_sector() -> impl proptest::strategy::Strategy<Value = u64> {
    proptest::prop_oneof![
        8 => 30u64..300,
        1 => proptest::strategy::Just(u64::MAX),
        1 => proptest::strategy::Just(u64::MAX - 1),
    ]
}

/// A header's usable sectors and backup, `(first, last, backup)`, and its
/// entries, `(first, last, place)`.
type Said = ((u64, u64, u64), Vec<(u64, u64, usize)>);

/// A table laid out as a tool lays one out -- partitions one after another
/// with gaps, inside usable sectors that end right before the backup's
/// entries or a little earlier -- with, at times, one sector of one entry
/// replaced by [`a_sector`]: the tables `read` accepts, and the ones a
/// single number makes it refuse.
fn a_laid_table() -> impl proptest::strategy::Strategy<Value = Said> {
    use proptest::strategy::Strategy as _;
    (
        34u64..64,
        proptest::collection::vec((0u64..8, 1u64..40), 0..6),
        0u64..4,
        proptest::option::of((0usize..6, a_sector(), proptest::bool::ANY)),
    )
        .prop_map(|(first_usable, runs, spare, replaced)| {
            let mut next = first_usable;
            let mut entries: Vec<(u64, u64, usize)> = runs
                .iter()
                .enumerate()
                .map(|(place, (gap, length))| {
                    let first = next + gap;
                    next = first + length;
                    (first, next - 1, place)
                })
                .collect();
            let last_usable = (next - 1).max(first_usable) + spare;
            if let Some((which, sector, last)) = replaced
                && let Some(entry) = entries.get_mut(which)
            {
                if last {
                    entry.1 = sector;
                } else {
                    entry.0 = sector;
                }
            }
            (
                (first_usable, last_usable, last_usable + 33 + spare),
                entries,
            )
        })
}

/// Any header and entries: every number [`a_sector`].
fn a_said_table() -> impl proptest::strategy::Strategy<Value = Said> {
    (
        (a_sector(), a_sector(), a_sector()),
        proptest::collection::vec((a_sector(), a_sector(), 0usize..128), 0..6),
    )
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn every_table_read_holds_disjoint_partitions_inside_its_usable_sectors(
        (usable, entries) in proptest::prop_oneof![a_laid_table(), a_said_table()],
    ) {
        // Property (invariant of the UEFI Specification 2.11, 5.3.2 and
        // 5.3.3): whatever a header and its entries say, sealed so that
        // the checksums hold, a table `read` accepts holds partitions inside
        // its usable sectors, none on another's sectors, whose sectors sum
        // to no more than the usable ones -- and so no more than the disk
        // its backup header ends; and it accepts exactly the tables a
        // reference reading of those rules accepts (decision table).
        let (first_usable, last_usable, backup) = usable;
        let front = gpt::write(&gpt::Table {
            partitions: Vec::new(),
            ..two()
        })
        .expect("a table")
        .front;
        let sealed = resealed(&front, Size::Bytes512, |front| {
            front[512 + 32..512 + 40].copy_from_slice(&backup.to_le_bytes());
            front[512 + 40..512 + 48].copy_from_slice(&first_usable.to_le_bytes());
            front[512 + 48..512 + 56].copy_from_slice(&last_usable.to_le_bytes());
            for (first, last, place) in &entries {
                let entry = &mut front[1024 + place * 128..1024 + (place + 1) * 128];
                entry[..16].copy_from_slice(&Kind::LinuxData.guid().bytes());
                entry[32..40].copy_from_slice(&first.to_le_bytes());
                entry[40..48].copy_from_slice(&last.to_le_bytes());
            }
        });
        // The reference: each entry's place once, the last written of it.
        let mut placed: std::collections::BTreeMap<usize, (u64, u64)> =
            std::collections::BTreeMap::new();
        for (first, last, place) in &entries {
            placed.insert(*place, (*first, *last));
        }
        let ranges: Vec<(u64, u64)> = placed.values().copied().collect();
        let header_holds = first_usable >= 34
            && last_usable >= first_usable
            && u128::from(last_usable) + 32 < u128::from(backup);
        let entries_hold = ranges.iter().enumerate().all(|(index, (first, last))| {
            first <= last
                && *first >= first_usable
                && *last <= last_usable
                && ranges[..index]
                    .iter()
                    .all(|(other_first, other_last)| last < other_first || first > other_last)
        });
        let read = gpt::read(&sealed, Size::Bytes512);
        proptest::prop_assert_eq!(read.is_ok(), header_holds && entries_hold, "{:?}", read);
        if let Ok(found) = read {
            let held = found.held();
            proptest::prop_assert_eq!(held.len(), ranges.len());
            let mut sum = 0u64;
            for (index, one) in held.iter().enumerate() {
                let extent = one.extent;
                proptest::prop_assert!(extent.first() >= found.first_usable());
                proptest::prop_assert!(extent.last() <= found.last_usable());
                proptest::prop_assert_eq!(extent.sectors(), extent.end() - extent.first());
                for other in &held[..index] {
                    proptest::prop_assert!(
                        extent.last() < other.extent.first() || extent.first() > other.extent.last()
                    );
                }
                sum += extent.sectors();
            }
            proptest::prop_assert!(sum <= found.last_usable() - found.first_usable() + 1);
            proptest::prop_assert!(sum <= found.backup());
            // What it holds is what it may keep: nothing added is no change.
            proptest::prop_assert_eq!(found.with(&[]).expect("as it was"), found.written());
        }
    }
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_table_of_either_sector_size_is_read_back_as_it_was_written(
        large in proptest::bool::ANY,
        sizes in proptest::collection::vec(1u64..4096, 0..12),
        spare in 0u64..4096,
    ) {
        // Partitions one after another from the first usable sector, on a
        // disk just large enough and `spare` sectors more: read back, each
        // as it was written, numbered as the kernel numbers them, and the
        // backup the table's own.
        let sector = if large { Size::Bytes4096 } else { Size::Bytes512 };
        let mut next = gpt::first_usable(sector);
        let partitions: Vec<Partition> = sizes
            .iter()
            .zip(0u8..)
            .map(|(sectors, index)| {
                let partition = Partition {
                    kind: Kind::LinuxData,
                    guid: guid(index),
                    first: next,
                    sectors: *sectors,
                    name: format!("p{index}"),
                };
                next += sectors;
                partition
            })
            .collect();
        // A table needs one usable sector even with no partition on it.
        let used = next.max(gpt::first_usable(sector) + 1);
        let sectors = used + gpt::Written::reserved_at_the_end(sector) + spare;
        let table = Table {
            guid: guid(0xff),
            sector,
            sectors,
            partitions: partitions.clone(),
        };
        let written = gpt::write(&table).expect("a table");
        proptest::prop_assert_eq!(written.front.len(), gpt::front_bytes(sector));
        let found = gpt::read(&written.front, sector).expect("read");
        proptest::prop_assert!(found.backed_by(&written.back));
        proptest::prop_assert_eq!(found.backup(), sectors - 1);
        let held: Vec<(u32, u64, u64, String)> = found
            .held()
            .into_iter()
            .map(|held| (held.number, held.extent.first(), held.extent.sectors(), held.name))
            .collect();
        let expected: Vec<(u32, u64, u64, String)> = (1..)
            .zip(&partitions)
            .map(|(number, partition)| {
                (number, partition.first, partition.sectors, partition.name.clone())
            })
            .collect();
        proptest::prop_assert_eq!(held, expected);
        proptest::prop_assert_eq!(found.written(), written);
    }
}

#[test]
#[ignore = "an oracle: needs the pinned sfdisk, and the mechanism stage runs it"]
fn sfdisk_reads_a_table_of_4096_byte_sectors_as_it_was_written() {
    // Another's reader of a table, told the disk's sectors are 4096 bytes,
    // as the kernel tells it of a 4Kn disk: the partitions at the sectors
    // written, and nothing it would mend.
    let mut table = two_large();
    table.partitions.push(third_large("atomos"));
    let disk = table_on_disk("sfdisk-4096", &table);
    let at = disk.path().to_string_lossy().into_owned();
    let verified = atomos_testkit::run::pinned("/usr/sbin/sfdisk")
        .args(["--sector-size", "4096", "--verify", &at])
        .output()
        .expect("unshare runs");
    let said = |output: &std::process::Output| {
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    };
    assert!(verified.status.success(), "{}", said(&verified));
    let dumped = atomos_testkit::run::pinned("/usr/sbin/sfdisk")
        .args(["--sector-size", "4096", "--dump", &at])
        .output()
        .expect("unshare runs");
    assert!(dumped.status.success(), "{}", said(&dumped));
    let listed = String::from_utf8_lossy(&dumped.stdout).into_owned();
    for line in [
        "first-lba: 6",
        &format!("last-lba: {}", LARGE_SECTORS - 6),
        "sector-size: 4096",
        "start=         256, size=        8192, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B",
        "start=        8448, size=        4096, type=A9BFC33B-A71F-4296-B2BF-445DBABB14DC",
        "start=       12544, size=        2048, type=4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709",
    ] {
        assert!(listed.contains(line), "{line:?} in:\n{listed}");
    }
    // Told the sectors are 512 bytes, it finds a disk with no table where
    // the header would be -- only the protective MBR.
    let misread = atomos_testkit::run::pinned("/usr/sbin/sfdisk")
        .args(["--sector-size", "512", "--dump", &at])
        .output()
        .expect("unshare runs");
    assert!(
        !String::from_utf8_lossy(&misread.stdout).contains("first-lba: 6"),
        "{}",
        said(&misread)
    );
}

/// Verifies: REQ-BOOT-164. The one checked reader of a table, as the image
/// reader takes it: its header by [`gpt::header`], the entries it says by
/// [`gpt::Header::partitions`], of whatever count and size the header
/// says -- the partitions [`gpt::read`] finds in the usual table, each by
/// its entry's place in an array of entries the size the header says; an
/// array of another length than the header's, or whose checksum fails,
/// refused as one; entries shorter than an entry's 128 bytes refused as
/// unusual. Technique: example-based, the header's count and size changed
/// and sealed again over the same bytes. Oracle: the UEFI Specification
/// 2.10, 5.3.2 and 5.3.3 -- the array is the header's count times its
/// size, an entry at least 128 bytes, its name the 72 bytes from byte 56.
#[test]
fn the_header_says_the_entries_and_the_one_reader_reads_them_at_any_size() {
    let front = gpt::write(&two()).expect("a table").front;
    let array = &front[1024..gpt::front_bytes(Size::Bytes512)];
    let header = gpt::header(&front[512..]).expect("the header");
    assert_eq!(
        (header.at, header.entries_at, header.count, header.size),
        (1, 2, 128, 128)
    );
    assert_eq!(header.array_length(), 128 * 128);
    let found = gpt::read(&front, Size::Bytes512).expect("the table");
    assert_eq!(
        header.partitions(array).expect("its partitions"),
        found.held()
    );

    // Another length than the header's, and one byte changed: neither is
    // the array the header was sealed over.
    let entry_array = Err(gpt::Malformed::Checksum {
        what: "entry array",
    });
    assert_eq!(header.partitions(&array[..array.len() - 128]), entry_array);
    let mut changed = array.to_vec();
    changed[56] ^= 0x01;
    assert_eq!(header.partitions(&changed), entry_array);

    // The same bytes as 64 entries of 256: the first partition is entry 1
    // still, the second -- the array's second 128 bytes -- inside it, so
    // that only the first is read, by its entry's place.
    let counted = |count: u32, size: u32| {
        let front = resealed(&front, Size::Bytes512, |front| {
            front[512 + 80..512 + 84].copy_from_slice(&count.to_le_bytes());
            front[512 + 84..512 + 88].copy_from_slice(&size.to_le_bytes());
        });
        gpt::header(&front[512..]).expect("the header sealed again")
    };
    let wider = counted(64, 256)
        .partitions(array)
        .expect("entries of 256 bytes");
    assert_eq!(wider, found.held()[..1]);
    assert_eq!(
        counted(256, 64).partitions(array),
        Err(gpt::Malformed::Unusual {
            why: "entries shorter than the 128 bytes an entry is",
        })
    );
    assert_eq!(
        gpt::header(&front[512..600]),
        Err(gpt::Malformed::Unpartitioned)
    );
}

/// Verifies: REQ-BOOT-164. A header that says it is longer than 92 bytes
/// is refused, sealed over all it says or over the 92 read: the one
/// checked reader -- the image reader's, since this change -- reads the 92
/// bytes every tool atomos reads a table of writes, and no other.
/// Technique: example-based, the written header's size changed to 96 and
/// 512 and its checksum taken anew over that many bytes, as UEFI says it is
/// taken, and to 96 with its checksum over 92, which the size alone
/// refuses. Oracle: the UEFI
/// Specification 2.10, 5.3.2 -- `HeaderSize` is at least 92 and at most
/// the block's size, the header's CRC32 over `HeaderSize` bytes; the kernel's
/// `block/partitions/efi.c` reads such a header, atomos refuses it.
#[test]
fn a_header_longer_than_92_bytes_is_refused_though_sealed_over_its_length() {
    let front = gpt::write(&two()).expect("a table").front;
    assert!(gpt::header(&front[512..]).is_ok(), "the header as written");
    for size in [96u32, 512] {
        let mut longer = front.clone();
        longer[512 + 12..512 + 16].copy_from_slice(&size.to_le_bytes());
        longer[512 + 16..512 + 20].fill(0);
        let length = usize::try_from(size).expect("a length");
        let crc = atomos_checksum::IEEE.checksum(&longer[512..512 + length]);
        longer[512 + 16..512 + 20].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(
            gpt::header(&longer[512..]),
            Err(gpt::Malformed::Checksum { what: "header" }),
            "{size}"
        );
    }
    // The size alone refuses it: 96 said, the checksum over the 92 read.
    let mut longer = front.clone();
    longer[512 + 12..512 + 16].copy_from_slice(&96u32.to_le_bytes());
    longer[512 + 16..512 + 20].fill(0);
    let crc = atomos_checksum::IEEE.checksum(&longer[512..512 + 92]);
    longer[512 + 16..512 + 20].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(
        gpt::header(&longer[512..]),
        Err(gpt::Malformed::Checksum { what: "header" }),
        "96 sealed over 92"
    );
}

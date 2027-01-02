// SPDX-License-Identifier: Apache-2.0

//! The tests of [`super`]: a machine of the test's own -- its disks, their
//! tables and the files on its ESP, under a directory -- and which of its
//! disks are found held whole, whatever their names and in each doubt.

use std::fmt::Write as _;
use std::path::PathBuf;

use super::{Because, Held, found};
use crate::{MEMBER_TYPE_STORED, Places};

/// An EFI System Partition's type, `c12a7328-f81f-11d2-ba4b-00a0c93ec93b`,
/// as a table stores it: what the firmware loads atomos from, and another
/// system too.
const ESP_TYPE: [u8; 16] = [
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];

/// x86-64's root partition type, `4f68bce3-e8cd-4db1-96e7-fbcaf984b709`,
/// as a table stores it: a slot's system partition (the Discoverable
/// Partitions Specification).
const ROOT_TYPE: [u8; 16] = [
    0xe3, 0xbc, 0x68, 0x4f, 0xcd, 0xe8, 0xb1, 0x4d, 0x96, 0xe7, 0xfb, 0xca, 0xf9, 0x84, 0xb7, 0x09,
];

/// Its verity partition's type, `2c7357ed-ebd2-46d9-aec1-23d437ec2bf5`, as
/// a table stores it.
const ROOT_VERITY_TYPE: [u8; 16] = [
    0xed, 0x57, 0x73, 0x2c, 0xd2, 0xeb, 0xd9, 0x46, 0xae, 0xc1, 0x23, 0xd4, 0x37, 0xec, 0x2b, 0xf5,
];

/// A Microsoft basic data partition's type, as a table stores it: what
/// another system keeps its files on.
const OTHER_SYSTEM: [u8; 16] = [
    0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7,
];

/// A machine of the test's own, under a directory: its block devices, their
/// nodes, the list and the record on its ESP and the variable that names
/// the partition it started from.
struct Faked {
    directory: tempfile::TempDir,
}

impl Faked {
    /// A machine of no disks, its directories made.
    fn new() -> Self {
        let directory = tempfile::tempdir().expect("a directory");
        for place in ["sys", "dev", "efi", "efivars"] {
            std::fs::create_dir_all(directory.path().join(place)).expect("made");
        }
        Self { directory }
    }

    /// Where `path` is on the machine.
    fn at(&self, path: &str) -> PathBuf {
        self.directory.path().join(path)
    }

    /// The machine's disks, as the pools' members are read on them.
    fn places(&self) -> Places {
        Places {
            block: self.at("sys"),
            dev: self.at("dev"),
            members: self.at("efi/members.id"),
            esp: self.at("efi"),
            laid: self.at("efi/laid.id"),
            efivars: self.at("efivars"),
        }
    }

    /// The disk `disk`, a GPT of 512-byte blocks holding a partition of each
    /// of `partitions`' types and GUIDs, each shown by the kernel as
    /// `<disk><n>`; on USB where `usb`.
    fn disk(&self, disk: &str, partitions: &[([u8; 16], [u8; 16])], usb: bool) {
        let listed = self.at("sys").join(disk);
        let sys = if usb {
            let port = self.at("devices/usb1/1-1");
            std::fs::create_dir_all(&port).expect("made");
            let bus = self.at("devices/bus/usb");
            std::fs::create_dir_all(&bus).expect("made");
            let _ = std::os::unix::fs::symlink(&bus, port.join("subsystem"));
            let real = port.join("host6/block").join(disk);
            std::fs::create_dir_all(&real).expect("made");
            std::os::unix::fs::symlink(&real, &listed).expect("linked");
            real
        } else {
            listed
        };
        std::fs::create_dir_all(sys.join("queue")).expect("made");
        std::fs::write(sys.join("queue/logical_block_size"), "512\n").expect("written");
        let mut bytes = vec![0u8; 512];
        let mut header = vec![0u8; 512];
        header[..8].copy_from_slice(b"EFI PART");
        header[72..80].copy_from_slice(&2u64.to_le_bytes());
        header[80..84].copy_from_slice(&8u32.to_le_bytes());
        header[84..88].copy_from_slice(&128u32.to_le_bytes());
        bytes.extend(header);
        for index in 0..8 {
            let mut entry = vec![0u8; 128];
            if let Some((kind, guid)) = partitions.get(index) {
                entry[..16].copy_from_slice(kind);
                entry[16..32].copy_from_slice(guid);
                let name = format!("{disk}{}", index + 1);
                let real = sys.join(&name);
                std::fs::create_dir_all(&real).expect("made");
                std::fs::write(real.join("partition"), format!("{}\n", index + 1))
                    .expect("written");
                std::os::unix::fs::symlink(&real, self.at("sys").join(&name)).expect("linked");
            }
            bytes.extend(entry);
        }
        std::fs::write(self.at("dev").join(disk), bytes).expect("written");
    }

    /// The machine started from the partition [`guid`] `n`, as efivarfs shows
    /// systemd-stub's variable: four bytes of attributes, then the GUID in
    /// UTF-16 ended by a nought.
    fn started_from(&self, n: u8) {
        let mut variable = vec![6, 0, 0, 0];
        for unit in text(n).to_uppercase().encode_utf16().chain([0]) {
            variable.extend(unit.to_le_bytes());
        }
        std::fs::write(self.started_from_file(), variable).expect("written");
    }

    /// Where efivarfs shows systemd-stub's variable on the machine.
    fn started_from_file(&self) -> PathBuf {
        atomos_uefi_variables::Variables::at(self.at("efivars"))
            .file(&atomos_uefi_variables::Variable::LOADER_DEVICE_PART_UUID)
    }

    /// The list on the ESP: each member, its partition's [`guid`] and its
    /// transport.
    fn listed(&self, members: &[(&str, u8, &str)]) {
        let list = members
            .iter()
            .fold(String::new(), |mut list, (member, n, transport)| {
                let _ = writeln!(list, "{member} {} {transport}", text(*n));
                list
            });
        std::fs::write(self.at("efi/members.id"), list).expect("written");
    }

    /// The record on the ESP of the partitions atomos laid out: each by its
    /// [`guid`].
    fn recorded(&self, partitions: &[u8]) {
        let record = partitions.iter().fold(String::new(), |mut record, n| {
            let _ = writeln!(record, "{}", text(*n));
            record
        });
        std::fs::write(self.at("efi/laid.id"), record).expect("written");
    }
}

/// A GUID of the test's own as text, `n` its last two digits: under a
/// hundred, so each is a hexadecimal digit too.
fn text(n: u8) -> String {
    format!("3b3b3b3b-3b3b-3b3b-3b3b-3b3b3b3b3b{n:02}")
}

/// The GUID [`text`] writes, in the order a table stores it.
fn guid(n: u8) -> [u8; 16] {
    atomos_init::esp::guid(&text(n)).expect("a GUID")
}

/// The disk an installation took whole: its ESP, both slots, a member of
/// the pool `data`.
fn laid_out(esp: u8, member: u8) -> [([u8; 16], [u8; 16]); 4] {
    [
        (ESP_TYPE, guid(esp)),
        (ROOT_TYPE, guid(esp + 1)),
        (ROOT_VERITY_TYPE, guid(esp + 2)),
        (MEMBER_TYPE_STORED, guid(member)),
    ]
}

/// The names of `found`'s held disks, each with why.
fn held(found: &super::Found) -> Vec<(&str, &Because)> {
    found
        .held
        .iter()
        .map(|Held { name, because, .. }| (name.as_str(), because))
        .collect()
}

/// The names of `found`'s held disks.
fn names(found: &super::Found) -> Vec<&str> {
    found.held.iter().map(|held| held.name.as_str()).collect()
}

// Requirement: the disk the machine started from and its pools' members'
// disks are held, found by their partitions' GUIDs and never by the
// kernel's names or order (the brief smartownonly, item 2). Technique:
// metamorphic -- the same disks under swapped names give the same disks,
// each named as it is now. Oracle: the ESP's GUID systemd-stub names, the
// list and the record on the ESP.
#[test]
fn the_held_disks_are_found_by_their_partitions_whatever_their_names() {
    for (first, second) in [("sda", "sdb"), ("sdb", "sda")] {
        let faked = Faked::new();
        faked.disk(first, &laid_out(1, 10), false);
        faked.disk(second, &[(MEMBER_TYPE_STORED, guid(20))], false);
        faked.disk("sdc", &[(ESP_TYPE, guid(30))], false);
        faked.started_from(1);
        faked.listed(&[("data:1", 10, "internal"), ("data:2", 20, "internal")]);
        faked.recorded(&[1, 2, 3, 10, 20]);
        let found = found(&faked.places());
        assert_eq!(found.doubts, Vec::<String>::new());
        assert_eq!(found.shared, Vec::<String>::new());
        let mut expected = [
            (
                first,
                Because {
                    started_from: true,
                    members: vec!["data:1".to_owned()],
                },
            ),
            (
                second,
                Because {
                    started_from: false,
                    members: vec!["data:2".to_owned()],
                },
            ),
        ];
        expected.sort_by_key(|(name, _)| *name);
        assert_eq!(
            held(&found),
            expected
                .iter()
                .map(|(name, because)| (*name, because))
                .collect::<Vec<_>>()
        );
        let at = |name: &str| {
            found
                .held
                .iter()
                .find(|held| held.name == name)
                .expect("held")
        };
        assert_eq!(at(first).here, faked.at("sys").join(first));
        assert_eq!(at(first).partitions, [guid(1), guid(2), guid(3), guid(10)]);
        assert_eq!(at(second).partitions, [guid(20)]);
    }
}

// Requirement: a disk that holds another system beside atomos is not held
// whole (item 2), judged by the partitions the installer recorded and
// never by their types: another system laid out to the Discoverable
// Partitions Specification has atomos's types too (the review's finding
// 6). Technique: partition -- another system's data partition beside
// atomos's, another system's root and verity of atomos's very types, one
// the kernel does not show, a member's disk with another partition.
// Oracle: the record the installer writes of what it laid out.
#[test]
fn a_disk_shared_with_another_system_is_not_held_whole() {
    let root = ROOT_TYPE;
    let verity = ROOT_VERITY_TYPE;
    for (case, partitions, hide) in [
        (
            "another system's data",
            vec![(OTHER_SYSTEM, guid(4))],
            false,
        ),
        (
            "another system's root and verity, of atomos's types",
            vec![(root, guid(4)), (verity, guid(5))],
            false,
        ),
        (
            "one the kernel does not show",
            vec![(OTHER_SYSTEM, guid(4))],
            true,
        ),
    ] {
        let faked = Faked::new();
        let mut table = vec![(ESP_TYPE, guid(1)), (root, guid(2)), (verity, guid(3))];
        table.extend(partitions);
        faked.disk("nvme0n1", &table, false);
        if hide {
            std::fs::remove_file(faked.at("sys/nvme0n14")).expect("removed");
        }
        faked.started_from(1);
        faked.recorded(&[1, 2, 3]);
        let found = found(&faked.places());
        assert_eq!(found.held, [], "{case}");
        assert_eq!(found.doubts, Vec::<String>::new(), "{case}");
        assert_eq!(
            found.shared,
            [
                "nvme0n1 holds a partition atomos did not lay out beside its own: it is not held \
              whole, and is only watched"
            ],
            "{case}"
        );
    }

    // The disk it started from, with a listed partition of another type
    // beside atomos's: the member is refused, and the partition is not
    // atomos's by being listed (the review of fix round 1).
    let faked = Faked::new();
    faked.disk(
        "sda",
        &[
            (ESP_TYPE, guid(1)),
            (root, guid(2)),
            (verity, guid(3)),
            (OTHER_SYSTEM, guid(10)),
        ],
        false,
    );
    faked.started_from(1);
    faked.listed(&[("data:1", 10, "internal")]);
    faked.recorded(&[1, 2, 3]);
    let found = found(&faked.places());
    assert_eq!(found.held, []);
    assert!(
        found.doubts.len() == 1 && found.doubts[0].contains("of another type"),
        "{:?}",
        found.doubts
    );
    assert_eq!(found.shared.len(), 1, "{:?}", found.shared);

    // A member's disk with another system's partition beside the member.
    let faked = Faked::new();
    faked.disk(
        "sdb",
        &[(MEMBER_TYPE_STORED, guid(10)), (OTHER_SYSTEM, guid(11))],
        false,
    );
    faked.started_from(99);
    faked.listed(&[("data:1", 10, "internal")]);
    faked.recorded(&[1]);
    let found = super::found(&faked.places());
    assert_eq!(found.held, []);
    assert_eq!(found.shared.len(), 1);
}

// Requirement: the external disk the machine runs from is held, as the
// laptop's (the brief's finding): carried on USB as its member was listed.
// Technique: partition -- listed external and found on USB, listed
// internal and found on USB. Oracle: the list's transport, as the pools
// take a member.
#[test]
fn a_member_is_held_only_where_it_is_carried_as_listed() {
    for (listed, held_disks, doubts) in [("external", 1, 0), ("internal", 0, 1)] {
        let faked = Faked::new();
        faked.disk("sdb", &[(MEMBER_TYPE_STORED, guid(10))], true);
        faked.disk("nvme0n1", &[(OTHER_SYSTEM, guid(40))], false);
        faked.started_from(99);
        faked.listed(&[("data:1", 10, listed)]);
        faked.recorded(&[]);
        let found = found(&faked.places());
        assert_eq!(found.held.len(), held_disks, "listed {listed}");
        assert_eq!(found.doubts.len(), doubts, "listed {listed}");
        if doubts > 0 {
            assert!(
                found.doubts[0]
                    .contains("listed on a disk internal and found on sdb, one external"),
                "{}",
                found.doubts[0]
            );
        }
    }
}

// Requirement: a machine without the record of what atomos laid out holds
// no disk whole, and says so once (the coordinator, 2026-12-27, on the
// review's finding 6). Technique: partition -- no record, a record that
// does not read, an empty record. Oracle: the installer writes the record
// on every disk's ESP; nothing else does.
#[test]
fn without_the_record_no_disk_is_held_whole() {
    let faked = Faked::new();
    faked.disk("sda", &laid_out(1, 10), false);
    faked.started_from(1);
    faked.listed(&[("data:1", 10, "internal")]);
    let found = super::found(&faked.places());
    assert_eq!(found.held, []);
    assert_eq!(found.doubts.len(), 1, "{:?}", found.doubts);
    assert!(
        found.doubts[0].starts_with(&format!(
            "the record of the partitions atomos laid out, {}, cannot be read (",
            faked.at("efi/laid.id").display()
        )) && found.doubts[0].ends_with("no disk is held whole -- the installer writes the record"),
        "{:?}",
        found.doubts
    );
    std::fs::write(faked.at("efi/laid.id"), "no GUID\n").expect("written");
    let found = super::found(&faked.places());
    assert_eq!(found.held, []);
    assert!(
        found.doubts[0].contains("does not read (its line 1"),
        "{:?}",
        found.doubts
    );
    // An empty record: the member is listed, and the slots are not.
    faked.recorded(&[]);
    let found = super::found(&faked.places());
    assert_eq!(found.held, []);
    assert_eq!(found.shared.len(), 1);
}

// Requirement: in doubt, a disk is not held whole, and the doubt is said
// (item 2). Technique: partition over each doubt -- no variable, a
// variable that names nothing, a list that does not read or cannot be
// read, a copy of a GUID, a listed partition of another type, a table that
// cannot be read. Oracle: the brief's rule, "in doubt no test".
#[test]
fn in_doubt_no_disk_is_held_whole() {
    // No variable, no list: nothing known, and no list is no doubt.
    let faked = Faked::new();
    faked.disk("sda", &laid_out(1, 10), false);
    faked.recorded(&[1, 2, 3, 10]);
    let found = found(&faked.places());
    assert_eq!(found.held, []);
    assert_eq!(found.doubts.len(), 1);
    assert!(
        found.doubts[0].contains("is not there"),
        "{:?}",
        found.doubts
    );

    // A variable that names no partition.
    std::fs::write(faked.started_from_file(), [6, 0, 0, 0, b'x', 0, 0, 0]).expect("written");
    assert!(super::found(&faked.places()).doubts[0].contains("names no partition"));

    // A variable that is there and cannot be read -- a directory in its
    // place: said with what the reader said, the disk not known.
    std::fs::remove_file(faked.started_from_file()).expect("removed");
    std::fs::create_dir(faked.started_from_file()).expect("made");
    let unread = super::found(&faked.places()).doubts;
    assert!(
        unread[0].starts_with(&format!("reading {}", faked.started_from_file().display()))
            && unread[0].ends_with(": the disk the machine started from is not known"),
        "{unread:?}"
    );
    std::fs::remove_dir(faked.started_from_file()).expect("removed");

    // A list that does not read: no member is known, the started-from disk
    // still is.
    faked.started_from(1);
    std::fs::write(faked.at("efi/members.id"), "data:1\n").expect("written");
    let found = super::found(&faked.places());
    assert_eq!(names(&found), ["sda"]);
    assert!(
        found.doubts[0].contains("does not read"),
        "{:?}",
        found.doubts
    );

    // A list that cannot be read at all -- a directory in its place: no
    // member is known, and that is said.
    std::fs::remove_file(faked.at("efi/members.id")).expect("removed");
    std::fs::create_dir(faked.at("efi/members.id")).expect("made");
    let found = super::found(&faked.places());
    assert_eq!(names(&found), ["sda"]);
    assert!(
        found.doubts[0].contains("cannot be read"),
        "{:?}",
        found.doubts
    );

    // A copy of the started-from partition's GUID on another disk: neither.
    let copied = Faked::new();
    copied.disk("sda", &laid_out(1, 10), false);
    copied.disk("sdb", &[(ESP_TYPE, guid(1))], true);
    copied.started_from(1);
    copied.recorded(&[1, 2, 3, 10]);
    let found = super::found(&copied.places());
    assert_eq!(found.held, []);
    assert_eq!(found.doubts.len(), 2, "{:?}", found.doubts);

    // A listed member of another type.
    let typed = Faked::new();
    typed.disk("sda", &[(OTHER_SYSTEM, guid(10))], false);
    typed.listed(&[("data:1", 10, "internal")]);
    typed.started_from(99);
    typed.recorded(&[]);
    let found = super::found(&typed.places());
    assert_eq!(found.held, []);
    assert!(
        found.doubts[0].contains("of another type"),
        "{:?}",
        found.doubts
    );

    // A table that cannot be read, its node gone: that disk is not held
    // whole, said once for all its partitions, and the disks that read are
    // found as they are.
    let gone = Faked::new();
    gone.disk("sda", &laid_out(1, 10), false);
    gone.disk("sdb", &laid_out(20, 30), false);
    gone.started_from(1);
    gone.listed(&[("data:1", 10, "internal"), ("data:2", 30, "internal")]);
    gone.recorded(&[1, 2, 3, 20, 21, 22]);
    std::fs::remove_file(gone.at("dev/sdb")).expect("removed");
    let found = super::found(&gone.places());
    assert_eq!(names(&found), ["sda"]);
    assert_eq!(found.doubts.len(), 1, "{:?}", found.doubts);
    assert!(
        found.doubts[0].starts_with("the table of sdb cannot be read (")
            && found.doubts[0].contains("No such file or directory"),
        "{:?}",
        found.doubts
    );
}

// Requirement: a disk opened later by the kernel's name is the disk held
// whole by it, or no command is handed to it: a disk taken out and another
// put in under the same name and numbers is told apart by its table (the
// review's finding 2). Technique: state transition -- the disk as found,
// another disk put in its place, one without a table, one whose block
// size sysfs does not say. Oracle: the GUIDs the disk was found with.
#[test]
fn a_disk_opened_by_its_name_is_still_the_disk_held_by_it() {
    let faked = Faked::new();
    faked.disk("sda", &laid_out(1, 10), false);
    faked.started_from(1);
    faked.listed(&[("data:1", 10, "internal")]);
    faked.recorded(&[1, 2, 3]);
    let found = found(&faked.places());
    let held = &found.held[0];
    let opened = || std::fs::File::open(faked.at("dev/sda")).expect("opened");
    assert!(super::still(held, &mut opened()).is_ok());
    // Another disk under its name: other partitions.
    let other = Faked::new();
    other.disk("sda", &laid_out(40, 50), false);
    std::fs::copy(other.at("dev/sda"), faked.at("dev/sda")).expect("copied");
    assert!(matches!(
        super::still(held, &mut opened()),
        Err(super::Changed::Other)
    ));
    // A disk without a table.
    std::fs::write(faked.at("dev/sda"), vec![0u8; 4096]).expect("written");
    assert!(matches!(
        super::still(held, &mut opened()),
        Err(super::Changed::Other)
    ));
    // A node that does not read -- a directory in the disk's place -- is
    // unread, never taken for a disk without a table.
    let unread = super::still(
        held,
        &mut std::fs::File::open(faked.at("dev")).expect("opened"),
    )
    .expect_err("unread");
    assert!(matches!(unread, super::Changed::Unread(_)), "{unread:?}");
    // A block size sysfs does not say: unread, said.
    std::fs::remove_file(faked.at("sys/sda/queue/logical_block_size")).expect("removed");
    let error = super::still(held, &mut opened()).expect_err("unread");
    assert_eq!(
        atomos_error::said(&error),
        format!(
            "its table cannot be read through the node: {}: No such file or directory (os \
             error 2)",
            faked.at("sys/sda/queue/logical_block_size").display()
        )
    );
}

/// Verifies: M7.92. Technique: example. Oracle: specification.
#[test]
fn the_tests_esp_is_of_the_type_uefi_names() {
    // UEFI 2.10, 5.3.3's GUID of an EFI System Partition, read as the
    // kernel writes it (`atomos_init::esp::guid`).
    assert_eq!(
        atomos_init::esp::guid("c12a7328-f81f-11d2-ba4b-00a0c93ec93b"),
        Some(ESP_TYPE)
    );
}

// SPDX-License-Identifier: Apache-2.0

//! The tests of a member's names and type, of where the machine shows its
//! disks, and of each partition's entry read off its disk's table.

use std::path::Path;

use super::tables::{Entry, Shown, entry, partitioned, sectors_of, shown};
use super::{MEMBER_TYPE, MEMBER_TYPE_STORED, Places, member, member_of};

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    #[test]
    fn whatever_a_disk_holds_is_read_without_a_panic(
        bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..4096),
        number in 0u32..40,
        size in 0u32..300,
    ) {
        let _ = entry(&bytes, size, number);
        let _ = member_of(&String::from_utf8_lossy(&bytes));
    }

    #[test]
    fn every_member_s_name_reads_back_as_its_pool_and_number(
        pool in "[a-z][a-z0-9-]{0,31}",
        number in 1u32..=64,
    ) {
        let name = member(&pool, number);
        proptest::prop_assert!(name.encode_utf16().count() <= 36);
        proptest::prop_assert_eq!(member_of(&name), Some((pool.as_str(), number)));
    }
}

#[test]
fn the_member_type_is_stored_as_a_gpt_stores_its_guid() {
    assert_eq!(
        atomos_init::esp::guid(MEMBER_TYPE),
        Some(MEMBER_TYPE_STORED)
    );
}

/// Verifies: Q-370, M7.92. Technique: example. Oracle: specification.
#[test]
fn this_machine_shows_its_disks_where_the_kernel_does() {
    // Each path as the kernel, efivarfs, systemd-stub and `atomos-init`
    // give it, written out.
    let places = Places::this();
    assert_eq!(places.block, Path::new("/sys/class/block"));
    assert_eq!(places.dev, Path::new("/dev"));
    assert_eq!(places.members, Path::new(super::members::FILE));
    assert_eq!(places.esp, Path::new(atomos_init::esp::RUNNING_AT));
    assert_eq!(places.laid, Path::new("/efi/EFI/ATOMOS/laid.id"));
    // Where efivarfs shows the variable systemd-stub sets: the ESP the UKI
    // was loaded from.
    assert_eq!(places.efivars, Path::new("/sys/firmware/efi/efivars"));
}

#[test]
fn a_name_that_is_no_member_s_is_read_as_none() {
    for name in [
        "data", "data:", ":1", "data:0", "data:01", "data:x", "data:+1",
    ] {
        assert_eq!(member_of(name), None, "{name}");
    }
    assert_eq!(member_of("a:b:2"), Some(("a:b", 2)));
}

/// A GPT entry of `kind`, named `name`.
fn written_entry(kind: [u8; 16], name: &str) -> Vec<u8> {
    let mut entry = vec![0u8; 128];
    entry[..16].copy_from_slice(&kind);
    for (index, unit) in name.encode_utf16().enumerate() {
        entry[56 + index * 2..58 + index * 2].copy_from_slice(&unit.to_le_bytes());
    }
    entry
}

#[test]
fn an_entry_is_read_by_its_number_counted_from_one() {
    let mut entries = written_entry([1; 16], "first");
    entries.extend(vec![0u8; 128]);
    let mut third = written_entry(MEMBER_TYPE_STORED, "data:1");
    third[16..32].copy_from_slice(&[9; 16]);
    entries.extend(third);
    assert_eq!(
        entry(&entries, 128, 3),
        Some(Entry {
            kind: MEMBER_TYPE_STORED,
            partition: [9; 16],
            name: "data:1".to_owned()
        })
    );
    assert_eq!(
        entry(&entries, 128, 1).map(|entry| entry.name),
        Some("first".to_owned())
    );
    // Unused, past the end, nought, too small an entry, a name that is
    // no UTF-16.
    assert_eq!(entry(&entries, 128, 2), None);
    assert_eq!(entry(&entries, 128, 4), None);
    assert_eq!(entry(&entries, 128, 0), None);
    assert_eq!(entry(&entries, 64, 1), None);
    let mut broken = written_entry([1; 16], "");
    broken[56..58].copy_from_slice(&0xD800u16.to_le_bytes());
    assert_eq!(entry(&broken, 128, 1), None);
}

/// Disks of the test's own, under a directory: sysfs's block devices and
/// their nodes.
struct Faked {
    directory: tempfile::TempDir,
}

impl Faked {
    /// No disks yet, their directories made.
    fn new() -> Self {
        let directory = tempfile::tempdir().expect("a directory");
        for place in ["sys", "dev"] {
            std::fs::create_dir_all(directory.path().join(place)).expect("made");
        }
        Self { directory }
    }

    /// Where the disks are shown.
    fn places(&self) -> Places {
        Places {
            block: self.directory.path().join("sys"),
            dev: self.directory.path().join("dev"),
            members: self.directory.path().join("members.id"),
            esp: self.directory.path().join("efi"),
            laid: self.directory.path().join("laid.id"),
            efivars: self.directory.path().join("efivars"),
        }
    }

    /// The disk `disk`, of `block`-byte sectors as sysfs says them, its
    /// node `node`; a partition of it shown for each of `numbers`.
    fn disk(&self, disk: &str, block: &str, node: &[u8], numbers: &[u32]) {
        let sys = self.directory.path().join("sys").join(disk);
        std::fs::create_dir_all(sys.join("queue")).expect("made");
        std::fs::write(sys.join("queue/logical_block_size"), block).expect("written");
        std::fs::write(self.directory.path().join("dev").join(disk), node).expect("written");
        for number in numbers {
            let name = format!("{disk}{number}");
            let real = sys.join(&name);
            std::fs::create_dir_all(&real).expect("made");
            std::fs::write(real.join("partition"), format!("{number}\n")).expect("written");
            std::os::unix::fs::symlink(&real, self.directory.path().join("sys").join(&name))
                .expect("linked");
        }
    }
}

/// A disk of 512-byte sectors whose GPT holds `entries`, 128 bytes each.
fn table(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = vec![0u8; 512];
    let mut header = vec![0u8; 512];
    header[..8].copy_from_slice(b"EFI PART");
    header[72..80].copy_from_slice(&2u64.to_le_bytes());
    header[80..84].copy_from_slice(&u32::try_from(entries.len()).expect("few").to_le_bytes());
    header[84..88].copy_from_slice(&128u32.to_le_bytes());
    bytes.extend(header);
    for entry in entries {
        bytes.extend(entry);
    }
    bytes
}

/// Verifies: Q-370. Technique: partition. Oracle: specification.
#[test]
fn each_partition_shown_is_read_with_its_entry_and_none_without_one() {
    let faked = Faked::new();
    let mut member = written_entry(MEMBER_TYPE_STORED, "data:1");
    member[16..32].copy_from_slice(&[7; 16]);
    // vda: a table of one used entry and one unused, both shown; vdb: no
    // table, a partition shown; vdc: a disk too short for a header.
    faked.disk("vda", "512\n", &table(&[member, vec![0u8; 128]]), &[1, 2]);
    faked.disk("vdb", "512\n", &vec![0u8; 2048], &[1]);
    faked.disk("vdc", "512\n", &[0u8; 600], &[1]);
    let sys = faked.directory.path().join("sys");
    let shown = shown(&faked.places()).expect("shown");
    assert_eq!(
        shown,
        [Shown {
            name: "vda1".to_owned(),
            here: sys.join("vda1"),
            disk: "vda".to_owned(),
            entry: Entry {
                kind: MEMBER_TYPE_STORED,
                partition: [7; 16],
                name: "data:1".to_owned(),
            },
        }]
    );
    assert!(partitioned(&sys.join("vda")));
    assert!(!partitioned(&sys.join("vda1")));
    assert!(!partitioned(&faked.directory.path().join("nowhere")));
}

/// Verifies: Q-370. Technique: boundary. Oracle: specification.
#[test]
fn a_disk_whose_entries_end_before_their_place_holds_no_table() {
    let faked = Faked::new();
    let mut bytes = table(&[written_entry(MEMBER_TYPE_STORED, "data:1")]);
    bytes.truncate(1024 + 64);
    faked.disk("vda", "512\n", &bytes, &[1]);
    assert_eq!(shown(&faked.places()).expect("shown"), []);
}

/// Verifies: Q-370. Technique: partition. Oracle: specification.
#[test]
fn machines_without_block_devices_show_no_partition() {
    let faked = Faked::new();
    let mut places = faked.places();
    places.block = faked.directory.path().join("nowhere");
    assert_eq!(shown(&places).expect("shown"), []);
}

/// Verifies: Q-370. Technique: error. Oracle: specification.
#[test]
fn a_disk_whose_sector_size_or_node_does_not_read_is_said() {
    let faked = Faked::new();
    faked.disk("vda", "4097\n", &table(&[]), &[1]);
    let why = shown(&faked.places()).expect_err("no sector size");
    assert!(
        why.path.ends_with("sys/vda/queue/logical_block_size"),
        "{why}"
    );
    assert!(
        why.source
            .to_string()
            .contains("\"4097\" is no sector size the kernel writes"),
        "{why:?}"
    );
    let gone = faked
        .directory
        .path()
        .join("sys/vdb/queue/logical_block_size");
    assert!(sectors_of(&gone).is_err());

    let faked = Faked::new();
    faked.disk("vda", "512\n", &table(&[]), &[1]);
    std::fs::remove_file(faked.directory.path().join("dev/vda")).expect("removed");
    let why = shown(&faked.places()).expect_err("no node");
    assert_eq!(why.path, faked.directory.path().join("dev/vda"));
    assert_eq!(why.to_string(), why.path.display().to_string());
}

/// Verifies: Q-370. Technique: partition. Oracle: specification.
#[test]
fn a_small_file_of_sysfs_is_read_as_its_number() {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("size");
    std::fs::write(&path, "2048\n").expect("written");
    assert_eq!(super::number_in(&path), Some(2048));
    std::fs::write(&path, "many\n").expect("written");
    assert_eq!(super::number_in(&path), None);
    assert_eq!(super::number_in(&directory.path().join("gone")), None);
}

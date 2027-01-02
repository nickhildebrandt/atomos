// SPDX-License-Identifier: Apache-2.0

//! A member as a caller finds it through the crate's public interface: a
//! partition marked with atomos's type and a member's name on a disk the
//! machine shows, its GUID listed on the ESP for that member -- the two
//! halves the build and the installer write, and the check of a pool reads.

use atomos_pool_members::{MEMBER_TYPE_STORED, Places, member, member_of, members, tables};

/// The partition GUID the test gives its member, as a table stores it.
const PARTITION: [u8; 16] = [
    0x1e, 0x8c, 0x2f, 0x3b, 0x00, 0x00, 0x00, 0x40, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];

/// [`PARTITION`] as the kernel writes it, and the list.
const WRITTEN: &str = "3b2f8c1e-0000-4000-8000-000000000001";

/// A disk of 512-byte sectors whose GPT holds one entry: `kind`, `name` and
/// [`PARTITION`].
fn disk(kind: [u8; 16], name: &str) -> Vec<u8> {
    let mut bytes = vec![0u8; 512];
    let mut header = vec![0u8; 512];
    header[..8].copy_from_slice(b"EFI PART");
    header[72..80].copy_from_slice(&2u64.to_le_bytes());
    header[80..84].copy_from_slice(&1u32.to_le_bytes());
    header[84..88].copy_from_slice(&128u32.to_le_bytes());
    bytes.extend(header);
    let mut entry = vec![0u8; 128];
    entry[..16].copy_from_slice(&kind);
    entry[16..32].copy_from_slice(&PARTITION);
    for (index, unit) in name.encode_utf16().enumerate() {
        entry[56 + index * 2..58 + index * 2].copy_from_slice(&unit.to_le_bytes());
    }
    bytes.extend(entry);
    bytes
}

/// Verifies: Q-370. Technique: example. Oracle: specification.
#[test]
fn a_marked_partition_listed_for_its_member_is_found_as_the_list_says() {
    // A member is a partition of atomos's type and a member's name whose
    // GUID the list on the ESP names for that member: one marked disk read
    // end to end, held to the bytes the test wrote and the list's line.
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    let places = Places {
        block: directory.path().join("sys"),
        dev: directory.path().join("dev"),
        members: directory.path().join("members.id"),
        esp: directory.path().join("efi"),
        laid: directory.path().join("laid.id"),
        efivars: directory.path().join("efivars"),
    };
    let real = places.block.join("vdb");
    std::fs::create_dir_all(real.join("queue")).expect("made");
    std::fs::create_dir_all(real.join("vdb1")).expect("made");
    std::fs::create_dir_all(&places.dev).expect("made");
    std::fs::write(real.join("queue/logical_block_size"), "512\n").expect("written");
    std::fs::write(real.join("vdb1/partition"), "1\n").expect("written");
    std::os::unix::fs::symlink(real.join("vdb1"), places.block.join("vdb1")).expect("linked");
    std::fs::write(
        places.dev.join("vdb"),
        disk(MEMBER_TYPE_STORED, &member("data", 1)),
    )
    .expect("written");
    std::fs::write(&places.members, format!("data:1 {WRITTEN} internal\n")).expect("written");

    let shown = tables::shown(&places).expect("shown");
    let listed =
        members::read(&std::fs::read_to_string(&places.members).expect("read")).expect("a list");
    assert_eq!(shown.len(), 1);
    let one = &shown[0];
    assert_eq!((one.name.as_str(), one.disk.as_str()), ("vdb1", "vdb"));
    assert_eq!(one.entry.kind, MEMBER_TYPE_STORED);
    assert_eq!(member_of(&one.entry.name), Some(("data", 1)));
    assert_eq!(
        listed,
        [members::Listed {
            pool: "data".to_owned(),
            number: 1,
            partition: one.entry.partition,
            transport: members::Transport::Internal,
        }]
    );
}

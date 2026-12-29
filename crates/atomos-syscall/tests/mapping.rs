// SPDX-License-Identifier: MIT OR Apache-2.0

//! The read-only mapping of atomos-syscall-process (`mapping`, SC-19 to
//! SC-21) asked of real memory files: made by this crate's
//! `memfd_create(2)` and sealed by its `fcntl(2)`, which that crate,
//! beneath this one, does not call. Each refusal is asked of a file that
//! lacks what it names, and each mapping is read back from the kernel's own
//! list of the process's mappings, `/proc/self/maps`.

use std::io::Write as _;

use atomos_syscall::fs::{self, MemfdFlags, SealFlags};
use atomos_syscall_process::Errno;
use atomos_syscall_process::mapping::{Error, ReadOnly, SEALS};
use proptest::prelude::{Just, Strategy, any, prop_assert_eq, prop_oneof};
use proptest::proptest;

/// The seals a mapping needs, as this crate's flags.
fn both() -> SealFlags {
    SealFlags::from_bits_retain(SEALS)
}

/// A memory file of the name `name`, holding `bytes`, sealed with `seals`.
fn sealed(name: &str, bytes: &[u8], seals: SealFlags) -> std::fs::File {
    let file = fs::memfd_create(name, MemfdFlags::ALLOW_SEALING).expect("a memory file");
    let mut file = std::fs::File::from(file);
    file.write_all(bytes).expect("its bytes");
    fs::fcntl_add_seals(&file, seals).expect("its seals");
    file
}

/// The lines of this process's `/proc/self/maps` that map the memory file
/// `name`: its range, its permissions, its offset, its device, its inode,
/// and `/memfd:<name> (deleted)`.
fn mapped(name: &str) -> Vec<String> {
    let shown = format!("/memfd:{name} (deleted)");
    std::fs::read_to_string("/proc/self/maps")
        .expect("this process's mappings")
        .lines()
        .filter(|line| line.ends_with(&shown))
        .map(str::to_owned)
        .collect()
}

/// A name for a memory file no other test of this process uses.
fn memory_file(what: &str) -> String {
    format!("atomos-syscall-mapping-{what}")
}

/// Verifies: SC-20. Technique: decision-table. Oracle: specification.
///
/// A memory file is mapped only with both seals, `WRITE` and `SHRINK`,
/// whatever else it carries; each rule of the two conditions, on a real
/// memory file: neither, one, the other, both -- and `F_SEAL_FUTURE_WRITE`
/// in `WRITE`'s place, which leaves a writable mapping made before it
/// writable, is refused as lacking `WRITE`. A refusal names the seals
/// missing; a file without the write seal and one without the shrink seal
/// are each refused, and nothing of either is mapped.
#[test]
fn a_memory_file_is_mapped_only_sealed_against_writing_and_shrinking() {
    let future_write = SealFlags::from_bits_retain(libc::F_SEAL_FUTURE_WRITE.cast_unsigned());
    let rules = [
        (SealFlags::empty(), Err(Error::Unsealed { missing: SEALS })),
        (
            SealFlags::SHRINK | SealFlags::GROW,
            Err(Error::Unsealed {
                missing: SealFlags::WRITE.bits(),
            }),
        ),
        (
            SealFlags::WRITE,
            Err(Error::Unsealed {
                missing: SealFlags::SHRINK.bits(),
            }),
        ),
        (
            future_write | SealFlags::SHRINK,
            Err(Error::Unsealed {
                missing: SealFlags::WRITE.bits(),
            }),
        ),
        (both(), Ok(b"bytes".as_slice())),
        (
            both() | SealFlags::GROW | SealFlags::SEAL,
            Ok(b"bytes".as_slice()),
        ),
    ];
    let name = memory_file("seals");
    for (seals, wanted) in rules {
        let file = sealed(&name, b"bytes", seals);
        let mapping = ReadOnly::of_memory_file(&file);
        assert_eq!(
            mapping.as_deref(),
            wanted.as_ref().map(|bytes| *bytes),
            "{seals:?}"
        );
        let lines = mapped(&name);
        assert_eq!(lines.len(), usize::from(wanted.is_ok()), "{lines:?}");
    }
}

/// Verifies: SC-20. Technique: partition. Oracle: specification.
///
/// A memory file made without the right to be sealed carries the seal
/// against sealing alone, as the kernel makes it, and is refused as
/// lacking both.
#[test]
fn a_memory_file_that_cannot_be_sealed_is_refused_as_lacking_both_seals() {
    let file =
        fs::memfd_create(memory_file("unsealable"), MemfdFlags::empty()).expect("a memory file");
    assert_eq!(
        fs::fcntl_add_seals(&file, both()),
        Err(Errno::PERM),
        "the kernel's refusal to seal it"
    );
    assert_eq!(
        ReadOnly::of_memory_file(&file).map(drop),
        Err(Error::Unsealed { missing: SEALS })
    );
}

/// Verifies: SC-19, SC-20. Technique: partition. Oracle: observation.
///
/// A mapping is readable and private, and no more: the kernel lists it
/// `r--p`, neither writable nor executable, as no argument of the mapping
/// can ask otherwise.
#[test]
fn a_mapping_is_readable_and_private_and_nothing_more() {
    let name = memory_file("protection");
    let file = sealed(&name, &[7; 10_000], both());
    let mapping = ReadOnly::of_memory_file(&file).expect("mapped");
    let lines = mapped(&name);
    assert_eq!(lines.len(), 1, "{lines:?}");
    let permissions = lines[0].split(' ').nth(1).expect("its permissions");
    assert_eq!(permissions, "r--p");
    drop(mapping);
}

/// Verifies: SC-21. Technique: state-transition. Oracle: observation.
///
/// A mapping lives as long as its value: mapped once it is made, its
/// descriptor closed or not, and gone from the process's mappings once the
/// value is dropped. An empty file maps nothing at all.
#[test]
fn a_mapping_is_gone_once_its_value_is_dropped() {
    let name = memory_file("dropped");
    let file = sealed(&name, b"catalogue", both());
    let mapping = ReadOnly::of_memory_file(&file).expect("mapped");
    drop(file);
    assert_eq!(mapped(&name).len(), 1);
    assert_eq!(&*mapping, b"catalogue");
    drop(mapping);
    assert_eq!(mapped(&name), Vec::<String>::new());
    let empty_name = memory_file("empty");
    let empty = sealed(&empty_name, b"", both());
    let nothing = ReadOnly::of_memory_file(&empty).expect("mapped");
    assert_eq!(nothing.as_ref(), b"");
    assert_eq!(mapped(&empty_name), Vec::<String>::new());
}

/// Verifies: SC-20, SC-21. Technique: scenario. Oracle: specification.
///
/// A mapping is read on another thread than the one that made it and
/// dropped there, and a file grown after it was mapped -- its maker left it
/// free to grow -- leaves the bytes mapped as they were.
#[test]
fn a_mapping_is_read_and_dropped_on_another_thread_as_it_was_made() {
    let name = memory_file("threads");
    let mut file = sealed(&name, b"frame", both());
    let mapping = ReadOnly::of_memory_file(&file).expect("mapped");
    file.write_all(b"more").expect_err("sealed against writing");
    file.set_len(4096).expect("grown, as its seals allow");
    let read = std::thread::spawn(move || mapping.to_vec())
        .join()
        .expect("the thread's end");
    assert_eq!(read, b"frame");
    assert_eq!(mapped(&name), Vec::<String>::new());
}

/// The sizes a mapping is held over: nought, one byte, the bytes on either
/// side of the first and second page's end and on them, and any up to five
/// pages.
fn sizes() -> impl Strategy<Value = usize> {
    let page = atomos_syscall_process::memory::page_size().expect("the page's size");
    prop_oneof![
        Just(0),
        Just(1),
        Just(page - 1),
        Just(page),
        Just(page + 1),
        Just(2 * page - 1),
        Just(2 * page),
        Just(2 * page + 1),
        0..5 * page,
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: SC-20, SC-21. Technique: property, boundary. Oracle: specification.
    ///
    /// For any size -- nought, the bytes on either side of a page's end and
    /// of two pages', and any between -- the mapping is the file's bytes,
    /// no more and no fewer.
    #[test]
    fn a_mapping_is_the_file_s_bytes_for_any_size(length in sizes(), seed in any::<u8>()) {
        let bytes: Vec<u8> = (0..length)
            .map(|index| u8::try_from(index % 251).expect("below 251") ^ seed)
            .collect();
        let file = sealed(&memory_file("sizes"), &bytes, both());
        let mapping = ReadOnly::of_memory_file(&file).expect("mapped");
        prop_assert_eq!(&*mapping, bytes.as_slice());
    }
}

/// Verifies: SC-20. Technique: boundary, fault-injection. Oracle: specification.
///
/// A sealed memory file larger than any process's address space -- an
/// exbibyte, its pages never made -- is refused with the kernel's answer,
/// `ENOMEM`.
#[test]
fn a_file_larger_than_the_address_space_is_refused_with_the_kernel_s_answer() {
    let file = sealed(&memory_file("vast"), b"", SealFlags::empty());
    file.set_len(1 << 60).expect("grown, its pages never made");
    fs::fcntl_add_seals(&file, both()).expect("its seals");
    assert_eq!(
        ReadOnly::of_memory_file(&file).map(drop),
        Err(Error::Unmapped(Errno::NOMEM))
    );
}

/// An access control list as the kernel keeps it (`system.posix_acl_access`,
/// version 2): its owner may read and write, the user `named` may read and
/// write, its group and others may read, and its mask allows reading and
/// writing.
fn granting(named: u32) -> Vec<u8> {
    let undefined = u32::MAX;
    let entries: [(u16, u16, u32); 5] = [
        (0x01, 0o6, undefined),
        (0x02, 0o6, named),
        (0x04, 0o4, undefined),
        (0x10, 0o6, undefined),
        (0x20, 0o4, undefined),
    ];
    let mut list = 2_u32.to_le_bytes().to_vec();
    for (tag, permissions, id) in entries {
        list.extend(tag.to_le_bytes());
        list.extend(permissions.to_le_bytes());
        list.extend(id.to_le_bytes());
    }
    list
}

/// Verifies: SC-20. Technique: partition. Oracle: observation.
///
/// An access control list that grants a named user writing shows in the
/// file's mode as the group's writing, its mask -- the bits the judgement
/// of a file of the verified layer refuses (the mapping's own test of
/// `0o664`) -- so a grant made beside the mode is refused with no question
/// of the list. The named user is the file's own owner: the kernel refuses
/// (`EINVAL`) a list naming an ID the test's user namespace does not map,
/// and a namespace of the test's own maps that one ID alone; a named user's
/// entry needs the mask whoever it names.
#[test]
fn an_access_control_list_s_grant_shows_as_the_group_s_writing() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let directory = tempfile::tempdir().expect("a test's directory");
    let path = directory.path().join("font");
    std::fs::write(&path, b"glyphs").expect("a file");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
        .expect("its mode, whatever the test's mask");
    let before = std::fs::metadata(&path).expect("its status");
    assert_eq!(before.mode() & 0o777, 0o644, "the file as moded");
    let granted = before.uid();
    fs::setxattr(&path, c"system.posix_acl_access", &granting(granted))
        .expect("an access control list granting a named user writing");
    assert_eq!(
        fs::getxattr(&path, c"system.posix_acl_access").expect("the list read back"),
        granting(granted)
    );
    let after = std::fs::metadata(&path).expect("its status");
    assert_eq!(
        after.mode() & 0o070,
        0o060,
        "the list's mask is the group's bits"
    );
}

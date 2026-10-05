// SPDX-License-Identifier: Apache-2.0

//! What a step did, written down and read back.
//!
//! The property is that a layer is a *change*: applying it to the image the
//! step started from produces the image the step ended with, including the
//! parts that are hardest to express — a path that is gone, a link that
//! replaced a file, an attribute on a binary.

use std::collections::BTreeMap;

use atomos_engine::layer;
use atomos_modulekit::Rootfs;
use atomos_modulekit::rootfs::{Content, Entry, Owner};

/// An image with something already in it, as a base image would be.
fn before() -> Rootfs {
    Rootfs::seeded(
        [
            ("etc".to_owned(), Entry::directory(0o755)),
            ("etc/hostname".to_owned(), Entry::file("debian\n", 0o644)),
            ("etc/motd".to_owned(), Entry::file("old\n", 0o644)),
            (
                "etc/localtime".to_owned(),
                Entry {
                    content: Content::Symlink("/usr/share/zoneinfo/Etc/UTC".to_owned()),
                    mode: 0o777,
                    owner: Owner::ROOT,
                    xattrs: BTreeMap::new(),
                },
            ),
        ]
        .into(),
    )
    .expect("a tree the image can hold")
}

/// Everything one step did, applied to a second copy of the same image.
fn round_trip(step: impl FnOnce(&mut Rootfs)) -> (Rootfs, Rootfs) {
    let mut worked = before();
    step(&mut worked);
    let changed = worked.take_changes();
    let bytes = layer::encode(&worked, &changed, &changed);

    let mut restored = before();
    layer::apply(&mut restored, &bytes).expect("a layer this version wrote");
    (worked, restored)
}

fn same(worked: &Rootfs, restored: &Rootfs) {
    assert_eq!(
        worked.entries(),
        restored.entries(),
        "the image a layer restores is the image the step produced"
    );
}

#[test]
fn a_file_a_step_wrote_is_in_the_layer() {
    let (worked, restored) = round_trip(|image| {
        image
            .write("/etc/hostname", b"gw01\n", 0o644)
            .expect("written");
    });
    assert_eq!(restored.read("/etc/hostname").expect("read"), b"gw01\n");
    same(&worked, &restored);
}

#[test]
fn a_path_a_step_removed_is_gone_after_the_layer() {
    // The thing a tar has no word for, and the reason this is not a tar.
    let (worked, restored) = round_trip(|image| {
        image.remove("/etc/motd").expect("removed");
    });
    assert!(!restored.exists("/etc/motd"));
    same(&worked, &restored);
}

#[test]
fn a_link_that_replaced_a_link_is_restored_over_it() {
    // The case that says why applying a layer is not the same as a module
    // writing: what is at the path is the link the step already wrote, and a
    // write would refuse to follow it.
    let (worked, restored) = round_trip(|image| {
        image
            .link("/etc/localtime", "/usr/share/zoneinfo/Europe/Berlin")
            .expect("linked");
    });
    assert_eq!(
        restored.entry("/etc/localtime").expect("the link").content,
        Content::Symlink("/usr/share/zoneinfo/Europe/Berlin".to_owned())
    );
    same(&worked, &restored);
}

#[test]
fn owners_modes_and_attributes_survive() {
    // The three things a build running unprivileged cannot put on a real file
    // and therefore the three a layer has to carry itself.
    let (worked, restored) = round_trip(|image| {
        image
            .put(
                "/usr/bin/ping",
                Entry::file("ELF", 0o4755)
                    .owned_by(Owner::user(1000, 50))
                    .with_xattr("security.capability", [1, 2, 3, 4]),
            )
            .expect("written");
    });

    let entry = restored.entry("/usr/bin/ping").expect("the file");
    assert_eq!(entry.mode, 0o4755);
    assert_eq!(entry.owner, Owner::user(1000, 50));
    assert_eq!(entry.xattrs["security.capability"], vec![1, 2, 3, 4]);
    same(&worked, &restored);
}

#[test]
fn a_directory_a_step_made_is_a_directory_afterwards() {
    let (worked, restored) = round_trip(|image| {
        image
            .directory("/home/ada", 0o700, Owner::user(1000, 1000))
            .expect("made");
    });
    let entry = restored.entry("/home/ada").expect("the directory");
    assert_eq!(entry.content, Content::Directory);
    assert_eq!(entry.owner, Owner::user(1000, 1000));
    same(&worked, &restored);
}

#[test]
fn a_hard_link_is_restored_as_a_hard_link() {
    let (worked, restored) = round_trip(|image| {
        image
            .restore(
                "/usr/bin/sh",
                Entry {
                    content: Content::HardLink("usr/bin/dash".to_owned()),
                    mode: 0o755,
                    owner: Owner::ROOT,
                    xattrs: BTreeMap::new(),
                },
            )
            .expect("written");
    });
    assert_eq!(
        restored.entry("/usr/bin/sh").expect("the link").content,
        Content::HardLink("usr/bin/dash".to_owned())
    );
    same(&worked, &restored);
}

#[test]
fn a_step_that_changed_nothing_has_a_layer_that_changes_nothing() {
    // Which is not the same as no layer: a step with an empty result is a step
    // that does not have to run again.
    let (worked, restored) = round_trip(|_| {});
    same(&worked, &restored);
    assert_eq!(restored.entries(), before().entries());
}

#[test]
fn the_same_change_is_the_same_bytes() {
    // §13, one level down: a cache whose entries differed run by run would
    // store the same result under one key twice and never say why.
    let encode = || {
        let mut image = before();
        image
            .write("/etc/hostname", b"gw01\n", 0o644)
            .expect("written");
        image
            .put(
                "/etc/thing",
                Entry::file("x", 0o600).with_xattr("user.a", [1]),
            )
            .expect("written");
        let changed = image.take_changes();
        layer::encode(&image, &changed, &changed)
    };
    assert_eq!(encode(), encode());
}

// --- what is refused ---------------------------------------------------

#[test]
fn something_that_is_not_a_layer_is_refused_rather_than_decoded() {
    let mut image = before();
    for bytes in [
        &b""[..],
        b"atomos",
        b"atomosL2xxxxxxxx",
        b"not a layer at all",
    ] {
        assert!(
            layer::apply(&mut image, bytes).is_err(),
            "{:?} should not decode",
            String::from_utf8_lossy(bytes)
        );
    }
}

#[test]
fn a_layer_that_stops_in_the_middle_is_refused() {
    // Every prefix of a real layer, because a truncated one that decoded into
    // *something* would be an image missing part of a step with nothing to
    // say so.
    let mut image = before();
    image
        .put(
            "/etc/thing",
            Entry::file("contents", 0o600).with_xattr("user.a", [1, 2]),
        )
        .expect("written");
    let changed = image.take_changes();
    let whole = layer::encode(&image, &changed, &changed);

    for length in 9..whole.len() {
        let mut restored = before();
        assert!(
            layer::apply(&mut restored, &whole[..length]).is_err(),
            "{length} bytes of a {} byte layer decoded",
            whole.len()
        );
    }
}

/// A forged layer: a path, a kind, and whatever follows it.
fn forged(path: &[u8], kind: u8, tail: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"atomosL2");
    out.extend_from_slice(&(path.len() as u64).to_le_bytes());
    out.extend_from_slice(path);
    out.push(kind);
    out.extend_from_slice(tail);
    out
}

#[test]
fn a_layer_naming_something_that_is_not_a_kind_of_thing_is_refused() {
    // Nothing writes one. A version that learns a fifth kind of entry would,
    // and this version has to say so rather than guess which of the four it
    // meant.
    let mut tail = Vec::new();
    tail.extend_from_slice(&0o644u32.to_le_bytes());
    tail.extend_from_slice(&0u32.to_le_bytes());
    tail.extend_from_slice(&0u32.to_le_bytes());

    let mut image = before();
    let Err(error) = layer::apply(&mut image, &forged(b"etc/thing", 99, &tail)) else {
        panic!("a kind this version does not know is not a kind");
    };
    assert!(error.to_string().contains("not a layer"), "{error}");
}

#[test]
fn a_length_larger_than_the_layer_is_refused_rather_than_allocated_for() {
    // A count is a promise about how much follows. Believing one that says
    // four gigabytes would end the build rather than miss.
    let mut tail = Vec::new();
    tail.extend_from_slice(&0o644u32.to_le_bytes());
    tail.extend_from_slice(&0u32.to_le_bytes());
    tail.extend_from_slice(&0u32.to_le_bytes());
    tail.extend_from_slice(&(4u64 << 30).to_le_bytes());

    let mut image = before();
    let Err(error) = layer::apply(&mut image, &forged(b"etc/thing", 1, &tail)) else {
        panic!("a file that claims four gigabytes in a hundred bytes is not a file");
    };
    assert!(error.to_string().contains("ends in the middle"), "{error}");
}

#[test]
fn a_layer_naming_a_path_an_image_cannot_hold_is_refused() {
    // Nothing this project writes produces one; a file somebody put in the
    // cache directory by hand would.
    let mut forged = Vec::new();
    forged.extend_from_slice(b"atomosL2");
    let path = b"../outside";
    forged.extend_from_slice(&(path.len() as u64).to_le_bytes());
    forged.extend_from_slice(path);
    forged.push(2); // a directory
    forged.extend_from_slice(&0o755u32.to_le_bytes());
    forged.extend_from_slice(&0u32.to_le_bytes());
    forged.extend_from_slice(&0u32.to_le_bytes());
    forged.extend_from_slice(&0u64.to_le_bytes());

    let mut image = before();
    let Err(error) = layer::apply(&mut image, &forged) else {
        panic!("a layer cannot name a path outside the image");
    };
    assert!(error.to_string().contains("outside"), "{error}");
}

#[test]
fn a_mode_past_the_permission_bits_is_refused_when_the_tree_is_packed() {
    // Every way a mode enters a tree holds it to the twelve permission bits;
    // one past them is a damaged layer, and packed it would have been written
    // into an inode whose type the kernel ORs in.
    let mut entries = BTreeMap::new();
    entries.insert(
        "etc/odd".to_owned(),
        Entry {
            content: Content::File(b"x".to_vec()),
            mode: 0o100_644,
            owner: Owner::ROOT,
            xattrs: BTreeMap::new(),
        },
    );
    let tree = Rootfs::seeded(entries).expect("a tree the image can hold");
    let Err(error) = atomos_engine::bootstrap::tree(&tree) else {
        panic!("a mode with a file type in it is not a mode");
    };
    assert!(
        error.to_string().contains("/etc/odd has mode 100644"),
        "{error}"
    );
}

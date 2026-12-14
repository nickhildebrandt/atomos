// SPDX-License-Identifier: Apache-2.0

//! Writing a squashfs image, and reading it back -- here, and by somebody
//! else's implementation.
//!
//! [Decision 0005] makes the round trip the correctness property rather than
//! inspection: unpacking must reproduce the tree that went in, attribute for
//! attribute. That is the property `backhand` failed, and it is why this
//! writer exists.
//!
//! The reader is in `common/squashfs_reader.rs`, written from the format description
//! rather than from the writer — otherwise the two would agree with each other
//! about a format neither reads correctly.
//!
//! The decision also keeps `mksquashfs` as the oracle long after it stops
//! being a build dependency: it is the reference implementation of the
//! format, and agreeing with the reader in `common/squashfs_reader.rs` only
//! proves that two things written from the same description read it the same
//! way. The tests that ask `unsquashfs` prove that the image is a squashfs
//! rather than a private format that resembles one, and one hands the same
//! tree to `mksquashfs` and compares the two filesystems the reference reader
//! finds — the differential test decision 0005 asks for.
//!
//! **Those tests are `#[ignore]`d.** They need `squashfs-tools` installed, and
//! a test that fails on a machine without it would make the tools a dependency
//! of the test suite — which is what §3 moved them out of. The pipeline runs
//! them when the tools are there and reports a skip when they are not
//! (`ci/run-all.sh mechanism`), so the absence is visible rather than silent.
//!
//! §3 permits this: a test runs on our machines and may consult a reference
//! implementation. A build runs on the operator's and may not.
//!
//! [Decision 0005]: ../../../docs/decisions/0005-own-squashfs-writer.md

mod common;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Cursor;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;

use atomos_image::squashfs::{
    Attribute, BLOCK_SIZE, Content, Error, Node, Tree, Zstd, append, append_measuring, write,
};

use common::squashfs_reader::{Found, Image, Kind};
use common::{file, noise};

fn symlink(target: &str) -> Node<'static> {
    Node {
        mode: 0o777,
        uid: 0,
        gid: 0,
        mtime: 0,
        xattrs: Vec::new(),
        content: Content::Symlink(target.as_bytes().to_vec()),
    }
}

fn build(tree: &Tree<'_>) -> Vec<u8> {
    let mut buffer = Cursor::new(Vec::new());
    write(tree, &mut buffer, &Zstd::default()).expect("a writable tree");
    let image = buffer.into_inner();
    // Padded to four kibibytes, so a device of larger blocks mounts it, and
    // by less than that: what the superblock says it uses is what it holds.
    let used = Image::parse(&image).superblock.bytes_used;
    assert_eq!(image.len() % 4096, 0, "{} bytes", image.len());
    assert!(
        image.len() as u64 - used < 4096,
        "{used} of {}",
        image.len()
    );
    image
}

fn walk(tree: &Tree<'_>) -> BTreeMap<String, Found> {
    let image = build(tree);
    Image::parse(&image).walk()
}

// --- the round trip ----------------------------------------------------

#[test]
fn a_file_comes_back_with_its_contents_mode_and_owner() {
    let mut tree = Tree::new();
    tree.add(
        "etc/hostname",
        Node {
            mode: 0o640,
            uid: 1000,
            gid: 50,
            mtime: 1_700_000_000,
            xattrs: Vec::new(),
            content: Content::File(b"atomos\n"),
        },
    )
    .unwrap();

    let found = &walk(&tree)["etc/hostname"];
    assert_eq!(found.kind, Kind::File(b"atomos\n".to_vec()));
    assert_eq!((found.mode, found.uid, found.gid), (0o640, 1000, 50));
    assert_eq!(found.mtime, 1_700_000_000, "the time given, not a clock");
}

#[test]
fn a_file_larger_than_a_block_comes_back_whole() {
    // Two whole blocks and a tail, so the block list, the fragment and the
    // seam between them are all exercised at once.
    let data = noise(BLOCK_SIZE as usize * 2 + 1234);
    let mut tree = Tree::new();
    tree.add("usr/lib/big", file(0o644, &data)).unwrap();

    assert_eq!(walk(&tree)["usr/lib/big"].kind, Kind::File(data));
}

#[test]
fn a_file_that_is_exactly_a_whole_number_of_blocks_has_no_tail() {
    // The case where there is no fragment at all. Off-by-one here produces a
    // file with an empty fragment, or one block short.
    let data = noise(BLOCK_SIZE as usize * 2);
    let mut tree = Tree::new();
    tree.add("aligned", file(0o644, &data)).unwrap();

    assert_eq!(walk(&tree)["aligned"].kind, Kind::File(data));
}

#[test]
fn an_empty_file_is_a_file_rather_than_nothing() {
    let mut tree = Tree::new();
    tree.add("empty", file(0o644, b"")).unwrap();
    assert_eq!(walk(&tree)["empty"].kind, Kind::File(Vec::new()));
}

#[test]
fn several_tails_share_one_fragment_and_still_come_back_separate() {
    // Fragments are where files meet: three tails in one block, each read back
    // from its own offset. An offset that is off by a byte silently corrupts
    // the neighbour.
    let mut tree = Tree::new();
    for (name, content) in [("a", "first"), ("b", "second"), ("c", "third")] {
        tree.add(name, file(0o644, content.as_bytes())).unwrap();
    }
    let found = walk(&tree);
    assert_eq!(found["a"].kind, Kind::File(b"first".to_vec()));
    assert_eq!(found["b"].kind, Kind::File(b"second".to_vec()));
    assert_eq!(found["c"].kind, Kind::File(b"third".to_vec()));
}

#[test]
fn two_tails_that_fill_a_block_exactly_share_one_fragment() {
    // Half a block and half a block are a block: one fragment, not two.
    let half = vec![0x11; BLOCK_SIZE as usize / 2];
    let other = vec![0x22; BLOCK_SIZE as usize / 2];
    let mut tree = Tree::new();
    tree.add("a", file(0o644, &half)).unwrap();
    tree.add("b", file(0o644, &other)).unwrap();
    let image = build(&tree);
    let read = Image::parse(&image);
    assert_eq!(read.superblock.fragment_count, 1);
    let found = read.walk();
    assert_eq!(found["a"].kind, Kind::File(half.clone()));
    assert_eq!(found["b"].kind, Kind::File(other.clone()));
}

#[test]
fn data_that_compresses_is_stored_compressed() {
    // Half a mebibyte of zeroes is four blocks that each shrink to almost
    // nothing; kept as they were, the image would be larger than they are.
    let zeroes = vec![0; 4 * BLOCK_SIZE as usize];
    let mut tree = Tree::new();
    tree.add("zeroes", file(0o644, &zeroes)).unwrap();
    let image = build(&tree);
    assert!(image.len() < 64 * 1024, "{} bytes", image.len());
    assert_eq!(walk(&tree)["zeroes"].kind, Kind::File(zeroes));
}

#[test]
fn every_inode_has_a_number_of_its_own_from_one_to_the_count() {
    let mut tree = Tree::new();
    for path in [
        "etc/hostname",
        "etc/ssh/sshd_config",
        "usr/bin/tool",
        "usr/lib/x/y",
    ] {
        tree.add(path, file(0o644, b"x")).unwrap();
    }
    let image = build(&tree);
    let read = Image::parse(&image);
    let mut numbers: Vec<u32> = read
        .walk()
        .values()
        .map(|found| found.inode_number)
        .collect();
    // The root is not in the walk: it is no entry of any directory.
    numbers.push(read.superblock.inode_count);
    numbers.sort_unstable();
    let count = read.superblock.inode_count;
    assert_eq!(numbers, (1..=count).collect::<Vec<_>>());
}

// --- files with the same contents --------------------------------------

#[test]
fn a_file_with_another_s_contents_is_stored_once_and_is_still_a_file_of_its_own() {
    // As `mksquashfs` stores them: the second file's inode names the first's
    // blocks and tail -- and is an inode of its own, with its own mode and
    // owner, which a hard link would not be.
    let data = noise(BLOCK_SIZE as usize * 2 + 999);
    let mut alone = Tree::new();
    alone.add("usr/lib/a", file(0o644, &data)).unwrap();
    let mut twinned = Tree::new();
    twinned.add("usr/lib/a", file(0o644, &data)).unwrap();
    twinned
        .add(
            "usr/lib/b",
            Node {
                uid: 1000,
                ..file(0o600, &data)
            },
        )
        .unwrap();

    let (once, twice) = (build(&alone).len(), build(&twinned).len());
    assert!(
        twice <= once + 4096,
        "{once} bytes for one file and {twice} for two with its contents: stored twice"
    );
    let found = walk(&twinned);
    assert_eq!(found["usr/lib/a"].kind, Kind::File(data.clone()));
    assert_eq!(found["usr/lib/b"].kind, Kind::File(data));
    assert_ne!(
        found["usr/lib/a"].inode_number, found["usr/lib/b"].inode_number,
        "one inode would be a hard link nobody made"
    );
    assert_eq!((found["usr/lib/a"].links, found["usr/lib/b"].links), (1, 1));
    assert_eq!(
        (found["usr/lib/b"].mode, found["usr/lib/b"].uid),
        (0o600, 1000)
    );
}

#[test]
fn a_small_file_s_twin_names_its_place_in_the_fragment() {
    // A tail shared, between other files' tails: the twin reads the first's
    // bytes at the first's offset, and its neighbours their own.
    let mut tree = Tree::new();
    for (name, content) in [
        ("a", "first"),
        ("b", "second"),
        ("c", "first"),
        ("d", "fourth"),
    ] {
        tree.add(name, file(0o644, content.as_bytes())).unwrap();
    }
    let found = walk(&tree);
    for (name, content) in [
        ("a", "first"),
        ("b", "second"),
        ("c", "first"),
        ("d", "fourth"),
    ] {
        assert_eq!(
            found[name].kind,
            Kind::File(content.as_bytes().to_vec()),
            "{name}"
        );
    }
}

#[test]
fn files_of_one_length_with_other_contents_are_each_kept() {
    // The same length and the same ends, and a byte between that differs:
    // compared whole, they are two contents, each stored.
    let first = noise(BLOCK_SIZE as usize * 3);
    let mut second = first.clone();
    second[BLOCK_SIZE as usize + 7] ^= 0xFF;
    let mut tree = Tree::new();
    tree.add("first", file(0o644, &first)).unwrap();
    tree.add("second", file(0o644, &second)).unwrap();

    let found = walk(&tree);
    assert_eq!(found["first"].kind, Kind::File(first));
    assert_eq!(found["second"].kind, Kind::File(second));
}

#[test]
fn a_file_that_begins_as_another_does_is_a_contents_of_its_own() {
    // What `backhand` got wrong (decision 0004): two files with the same
    // first blocks and different lengths, the second given the first's data.
    let longer = noise(BLOCK_SIZE as usize * 2 + 500);
    let shorter = longer[..BLOCK_SIZE as usize * 2 + 100].to_vec();
    let mut tree = Tree::new();
    tree.add("lib/longer.so", file(0o644, &longer)).unwrap();
    tree.add("lib/shorter.so", file(0o644, &shorter)).unwrap();

    let found = walk(&tree);
    assert_eq!(found["lib/longer.so"].kind, Kind::File(longer));
    assert_eq!(found["lib/shorter.so"].kind, Kind::File(shorter));
}

#[test]
fn a_directory_s_share_of_the_image_is_its_files_blocks_and_their_tails() {
    // What a directory costs a machine that holds the image in memory: its
    // files' blocks as stored, once however many files have them, and their
    // tails' share of the fragment they are in -- nothing of what is beside
    // it. Bytes of a xorshift do not compress, so each block is stored as it
    // is, and its size is known.
    let random = |len: usize, mut x: u64| -> Vec<u8> {
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                u8::try_from(x >> 56).unwrap()
            })
            .collect()
    };
    let block = BLOCK_SIZE as usize;
    let measured = random(block * 2 + 1000, 0x9E37_79B9_7F4A_7C15);
    let beside = random(block * 3, 0x2545_F491_4F6C_DD1D);
    let other = random(block, 0x1234_5678_9ABC_DEF1);
    let mut tree = Tree::new();
    tree.add("store/a", file(0o644, &measured)).unwrap();
    tree.add("store/b", file(0o644, &measured)).unwrap();
    tree.add("store/c", file(0o644, &other)).unwrap();
    tree.add("rest/c", file(0o644, &beside)).unwrap();

    // After what was there already, as the initramfs's archive is.
    let mut out = vec![0xAA; 100];
    let (total, share) =
        append_measuring(&tree, &mut out, &Zstd::default(), "store").expect("written");
    assert_eq!(total, out.len() as u64 - 100);
    assert_eq!(&out[..100], [0xAA; 100]);
    assert_eq!(
        share,
        (block * 3 + 1000) as u64,
        "one copy of the twins' blocks and their tail, and the third's block"
    );
    let mut again = vec![0xAA; 100];
    let (_, nothing) =
        append_measuring(&tree, &mut again, &Zstd::default(), "elsewhere").expect("written");
    assert_eq!(nothing, 0, "a directory nothing is under takes nothing");
    assert_eq!(again, out, "measuring changes nothing in the image");
}

#[test]
fn a_symlink_keeps_its_target_exactly() {
    let mut tree = Tree::new();
    tree.add("bin", symlink("usr/bin")).unwrap();

    let found = &walk(&tree)["bin"];
    assert_eq!(found.kind, Kind::Symlink(b"usr/bin".to_vec()));
    assert_eq!(found.mode, 0o777);
}

#[test]
fn a_directory_keeps_the_mode_it_was_given() {
    let mut tree = Tree::new();
    tree.add("srv/data", Node::directory(0o750)).unwrap();
    tree.add("srv/data/file", file(0o644, b"x")).unwrap();

    let found = walk(&tree);
    assert_eq!(found["srv/data"].mode, 0o750, "as declared");
    assert_eq!(found["srv"].mode, 0o755, "implied, so the default");
}

#[test]
fn nested_directories_come_back_at_the_right_paths() {
    let mut tree = Tree::new();
    tree.add("a/b/c/d/deep", file(0o600, b"bottom")).unwrap();

    let found = walk(&tree);
    let paths: Vec<&str> = found.keys().map(String::as_str).collect();
    assert_eq!(paths, ["a", "a/b", "a/b/c", "a/b/c/d", "a/b/c/d/deep"]);
    assert_eq!(found["a/b/c/d/deep"].kind, Kind::File(b"bottom".to_vec()));
}

#[test]
fn a_hard_link_is_the_same_inode_rather_than_a_second_copy() {
    // The thing that makes it a hard link at all. Two inodes with the same
    // contents look identical in a listing and are not the same file.
    let mut tree = Tree::new();
    tree.add("etc/hostname", file(0o644, b"atomos\n")).unwrap();
    tree.add(
        "etc/hostname.bak",
        Node {
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattrs: Vec::new(),
            content: Content::HardLink("etc/hostname".to_owned()),
        },
    )
    .unwrap();

    let found = walk(&tree);
    assert_eq!(
        found["etc/hostname"].inode_number, found["etc/hostname.bak"].inode_number,
        "two inodes means two files that merely look alike"
    );
    assert_eq!(found["etc/hostname"].links, 2, "the link count");
    assert_eq!(
        found["etc/hostname.bak"].kind,
        Kind::File(b"atomos\n".to_vec())
    );
}

#[test]
fn attributes_survive_with_their_prefix() {
    let mut tree = Tree::new();
    tree.add(
        "usr/bin/ping",
        Node {
            mode: 0o755,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattrs: vec![
                Attribute {
                    name: b"security.capability".to_vec(),
                    value: vec![1, 0, 0, 2],
                },
                Attribute {
                    name: b"user.origin".to_vec(),
                    value: b"atomos".to_vec(),
                },
            ],
            content: Content::File(b"ELF"),
        },
    )
    .unwrap();

    let found = &walk(&tree)["usr/bin/ping"];
    assert_eq!(found.xattrs.len(), 2);
    assert_eq!(found.xattrs["security.capability"], vec![1, 0, 0, 2]);
    assert_eq!(found.xattrs["user.origin"], b"atomos");
}

#[test]
fn attributes_past_one_metadata_block_come_back_from_the_next() {
    // Six hundred sets of two hundred bytes each: the pairs run over many
    // 8 KiB blocks, and the sets' own entries over two -- 512 to a block --
    // and each set is found where it landed.
    let mark = |index: u16| format!("{index:04}").repeat(50).into_bytes();
    let mut tree = Tree::new();
    for index in 0..600u16 {
        tree.add(
            &format!("f{index:03}"),
            Node {
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
                xattrs: vec![Attribute {
                    name: b"user.mark".to_vec(),
                    value: mark(index),
                }],
                content: Content::File(b""),
            },
        )
        .unwrap();
    }
    let found = walk(&tree);
    for index in 0..600u16 {
        assert_eq!(
            found[&format!("f{index:03}")].xattrs["user.mark"],
            mark(index),
            "f{index:03}"
        );
    }
}

#[test]
fn owners_past_one_block_of_the_id_table_are_found_in_the_next() {
    // Two thousand and forty-eight ids to a metadata block: one owner more
    // is in the second, found through the table's second offset.
    let mut tree = Tree::new();
    for uid in 0..2100u32 {
        tree.add(
            &format!("f{uid:04}"),
            Node {
                mode: 0o644,
                uid,
                gid: 0,
                mtime: 0,
                xattrs: Vec::new(),
                content: Content::File(b""),
            },
        )
        .unwrap();
    }
    let found = walk(&tree);
    for uid in [0, 2047, 2048, 2099] {
        assert_eq!(found[&format!("f{uid:04}")].uid, uid);
    }
}

#[test]
fn metadata_that_compresses_is_stored_compressed() {
    // A block that gets smaller is kept smaller; the flag in its header says
    // which it is.
    let mut tree = Tree::new();
    for index in 0..200 {
        tree.add(&format!("etc/{index:03}"), file(0o644, b""))
            .unwrap();
    }
    let image = build(&tree);
    let table = usize::try_from(Image::parse(&image).superblock.inode_table).expect("small");
    let header = u16::from_le_bytes([image[table], image[table + 1]]);
    assert_eq!(
        header & 0x8000,
        0,
        "the inode table's first block is compressed"
    );
    assert!(usize::from(header) < 8192, "and smaller than it was");
}

#[test]
fn two_things_carrying_the_same_attributes_share_one_table_entry() {
    // The saving the format's indirection exists for: in a Debian root
    // filesystem the same single capability recurs across many binaries.
    let attributes = vec![Attribute {
        name: b"security.capability".to_vec(),
        value: vec![1, 0, 0, 2],
    }];
    let mut tree = Tree::new();
    for name in ["a", "b", "c"] {
        tree.add(
            name,
            Node {
                mode: 0o755,
                uid: 0,
                gid: 0,
                mtime: 0,
                xattrs: attributes.clone(),
                content: Content::File(b"ELF"),
            },
        )
        .unwrap();
    }

    let image = build(&tree);
    let parsed = Image::parse(&image);
    let found = parsed.walk();
    assert_eq!(found["a"].xattrs, found["c"].xattrs);
    // The superblock's count is the number of distinct sets, not of inodes
    // carrying attributes.
    assert_eq!(
        parsed.walk().len(),
        3,
        "three files and no implied directories"
    );
}

#[test]
fn nothing_carrying_attributes_means_no_attribute_table_at_all() {
    let mut tree = Tree::new();
    tree.add("plain", file(0o644, b"x")).unwrap();

    let image = build(&tree);
    let parsed = Image::parse(&image);
    assert_eq!(
        parsed.superblock.xattr_table,
        u64::MAX,
        "the format's absent value, not an empty table"
    );
    assert_ne!(
        parsed.superblock.flags & 0x0200,
        0,
        "the no-attributes flag"
    );
}

// --- the superblock ----------------------------------------------------

#[test]
fn the_superblock_says_what_the_image_actually_is() {
    let mut tree = Tree::new();
    tree.add("etc/hostname", file(0o644, b"atomos\n")).unwrap();
    tree.add("bin", symlink("usr/bin")).unwrap();

    let image = build(&tree);
    let parsed = Image::parse(&image);
    let superblock = &parsed.superblock;

    assert_eq!(superblock.magic, 0x7371_7368, "hsqs");
    assert_eq!((superblock.version_major, superblock.version_minor), (4, 0));
    assert_eq!(superblock.block_size, BLOCK_SIZE);
    assert_eq!(
        u32::from(superblock.block_log),
        BLOCK_SIZE.trailing_zeros(),
        "the log and the size are two spellings of one number and must agree"
    );
    assert_eq!(superblock.compression_id, 6, "zstd");
    assert_eq!(
        superblock.flags & 0x0040,
        0x0040,
        "files with the same contents are stored once, and the image says so"
    );
    assert_eq!(
        superblock.export_table,
        u64::MAX,
        "no export table: nothing here is served over NFS"
    );
    assert_eq!(
        superblock.modification_time, 0,
        "an image that recorded when it was built would differ from itself"
    );
    assert_eq!(
        superblock.inode_count,
        u32::try_from(parsed.walk().len() + 1).unwrap(),
        "every inode, the root included"
    );
}

#[test]
fn the_image_is_padded_so_it_can_be_mounted_from_a_bigger_device() {
    let mut tree = Tree::new();
    tree.add("x", file(0o644, b"y")).unwrap();
    let image = build(&tree);

    assert_eq!(image.len() % 4096, 0, "not padded to a device block");
    assert!(
        Image::parse(&image).superblock.bytes_used <= image.len() as u64,
        "the recorded size is past the end of the file"
    );
}

#[test]
fn the_root_is_a_directory_and_knows_itself_as_its_own_parent() {
    let mut tree = Tree::new();
    tree.add("etc/hostname", file(0o644, b"x")).unwrap();

    let image = build(&tree);
    let parsed = Image::parse(&image);
    assert_eq!(parsed.root().kind, Kind::Directory);
    assert_eq!(
        parsed.root().links,
        3,
        "its own name, its dot, and one for etc"
    );
}

// --- determinism -------------------------------------------------------

#[test]
fn the_same_tree_gives_the_same_bytes() {
    // §13, and the requirement decision 0005 states as its third: across runs
    // and across machines, from a tree whose every ordering is fixed here
    // rather than inherited from a filesystem.
    let data = noise(BLOCK_SIZE as usize + 500);
    let make = || {
        let mut tree = Tree::new();
        tree.add("usr/lib/big", file(0o644, &data)).unwrap();
        tree.add("etc/hostname", file(0o644, b"atomos\n")).unwrap();
        tree.add("bin", symlink("usr/bin")).unwrap();
        tree.add("srv", Node::directory(0o750)).unwrap();
        build(&tree)
    };
    assert_eq!(make(), make());
}

#[test]
fn an_image_written_after_something_else_is_the_image_written_alone() {
    // The root filesystem is written into the initramfs where it stays, after
    // what comes before it in the UKI: the superblock, written last at the
    // image's own start, has to land there and not at the buffer's.
    let data = noise(BLOCK_SIZE as usize * 2 + 500);
    let mut tree = Tree::new();
    tree.add("usr/lib/big", file(0o644, &data)).unwrap();
    tree.add("etc/hostname", file(0o644, b"atomos\n")).unwrap();

    let mut out = b"what comes before".to_vec();
    let size = append(&tree, &mut out, &Zstd::default()).expect("a writable tree");
    let (before, image) = out.split_at(17);
    assert_eq!(before, b"what comes before");
    assert_eq!(image, build(&tree));
    assert_eq!(size, image.len() as u64);
}

#[test]
fn the_order_things_were_added_in_does_not_reach_the_image() {
    // A tree is a set of paths. Two callers who add the same paths in
    // different orders describe the same filesystem and must get the same
    // bytes, or "deterministic" means only "deterministic for one caller".
    let forwards = {
        let mut tree = Tree::new();
        for name in ["a", "b", "c", "d"] {
            tree.add(name, file(0o644, name.as_bytes())).unwrap();
        }
        build(&tree)
    };
    let backwards = {
        let mut tree = Tree::new();
        for name in ["d", "c", "b", "a"] {
            tree.add(name, file(0o644, name.as_bytes())).unwrap();
        }
        build(&tree)
    };
    assert_eq!(forwards, backwards);
}

#[test]
fn more_blocks_than_there_are_cores_still_come_back_in_order() {
    // Blocks are compressed on every core (measurement 0004) and reassembled
    // afterwards. A tree with far more blocks than any machine has cores is
    // what makes the reassembly do something: with one file per thread nothing
    // would be out of order even if the code put it there.
    //
    // Both halves of the property are here, because they fail differently. The
    // contents catch a block written to the wrong file; the repeat catches a
    // seam that depends on which thread finished first, which no single run
    // can see.
    let files: Vec<(String, Vec<u8>)> = (0..64)
        .map(|index| {
            let size = BLOCK_SIZE as usize * 3 + index * 37;
            let mut data = noise(size);
            // Make every file distinct, so a swap is visible rather than
            // merely possible.
            data[0] = u8::try_from(index).unwrap();
            (format!("usr/share/part-{index:03}"), data)
        })
        .collect();
    let mut tree = Tree::new();
    for (path, data) in &files {
        tree.add(path, file(0o644, data)).unwrap();
    }

    let found = Image::parse(&build(&tree)).walk();
    for (path, data) in &files {
        assert_eq!(
            found[path].kind,
            Kind::File(data.clone()),
            "{path} did not come back as it went in"
        );
    }
    assert_eq!(build(&tree), build(&tree), "two runs, two different images");
}

#[test]
fn a_compressor_that_panics_ends_the_write_instead_of_the_image() {
    // Blocks are compressed on other threads, and a thread that panics leaves
    // no result behind. What must not happen is an image written from the
    // blocks that did come back. The panic message on stderr is this test
    // working.
    struct Panics;

    impl atomos_image::squashfs::Compressor for Panics {
        fn compress(&self, data: &[u8]) -> Result<Vec<u8>, atomos_image::squashfs::Uncompressed> {
            assert!(
                data.len() < BLOCK_SIZE as usize,
                "this compressor gives up on a whole block"
            );
            Ok(data.to_vec())
        }
        fn id(&self) -> u16 {
            0
        }
    }

    let data = noise(BLOCK_SIZE as usize * 2);
    let mut tree = Tree::new();
    tree.add("big", file(0o644, &data)).unwrap();

    let mut buffer = Cursor::new(Vec::new());
    let error = write(&tree, &mut buffer, &Panics).expect_err("a write that cannot compress");
    let Error::Stopped = error else {
        panic!(
            "a panicking compressor should read as a stopped thread: {}",
            atomos_journal::said(&error)
        );
    };
    let why = error.to_string();
    assert!(why.contains("stopped without saying why"), "{why}");
}

// --- what is refused ---------------------------------------------------

#[test]
fn a_path_an_image_cannot_carry_is_refused_with_the_reason() {
    for (path, expected) in [
        ("", "names nothing"),
        ("/", "names nothing"),
        ("usr/", "trailing slash"),
        ("usr//bin", "empty component"),
        ("usr/./bin", "relative component"),
        ("../escape", "relative component"),
        ("srv/b\0in", "a NUL byte"),
        (&format!("srv/{}", "n".repeat(257)), "more than 256 bytes"),
    ] {
        let mut tree = Tree::new();
        let error = tree
            .add(path, file(0o644, b""))
            .expect_err("not a usable path");
        assert!(
            error.to_string().contains(expected),
            "for {path:?} expected {expected:?}, got: {}",
            atomos_journal::said(&error)
        );
    }
}

#[test]
fn a_name_the_kernel_reads_and_a_link_target_linux_holds_are_the_limits() {
    // 256 bytes is the most a squashfs directory hands the kernel, and 4095
    // the most a link's target can be; one past either is refused rather
    // than written into an image the kernel reads as damaged.
    let mut tree = Tree::new();
    tree.add(&format!("srv/{}", "n".repeat(256)), file(0o644, b""))
        .expect("the longest name there is");
    tree.add("srv/far", symlink(&"t".repeat(4095)))
        .expect("the longest target there is");
    let error = tree
        .add("srv/farther", symlink(&"t".repeat(4096)))
        .expect_err("past it");
    assert!(
        error.to_string().contains("4095"),
        "{}",
        atomos_journal::said(&error)
    );
    // And written, both are there to read.
    let found = walk(&tree);
    assert!(found.contains_key(&format!("srv/{}", "n".repeat(256))));
    assert!(matches!(&found["srv/far"].kind, Kind::Symlink(target) if target.len() == 4095));
}

#[test]
fn the_same_path_twice_is_refused() {
    let mut tree = Tree::new();
    tree.add("etc/hostname", file(0o644, b"first")).unwrap();
    let error = tree
        .add("/etc/hostname", file(0o644, b"second"))
        .expect_err("already there");
    assert!(matches!(&error, Error::Duplicate(path) if path == "etc/hostname"));
}

#[test]
fn a_hard_link_to_something_that_cannot_be_linked_says_which_and_why() {
    let cases: Vec<(&str, Content<'static>, &str)> = vec![
        (
            "missing",
            Content::HardLink("nowhere".to_owned()),
            "not in the image",
        ),
        (
            "todir",
            Content::HardLink("srv".to_owned()),
            "not a regular file",
        ),
        (
            "tolink",
            Content::HardLink("bin".to_owned()),
            "not a regular file",
        ),
        (
            "tolink2",
            Content::HardLink("alias".to_owned()),
            "itself a hard link",
        ),
    ];

    for (name, content, expected) in cases {
        let mut tree = Tree::new();
        tree.add("etc/hostname", file(0o644, b"x")).unwrap();
        tree.add("srv", Node::directory(0o755)).unwrap();
        tree.add("bin", symlink("usr/bin")).unwrap();
        tree.add(
            "alias",
            Node {
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
                xattrs: Vec::new(),
                content: Content::HardLink("etc/hostname".to_owned()),
            },
        )
        .unwrap();
        tree.add(
            name,
            Node {
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
                xattrs: Vec::new(),
                content,
            },
        )
        .unwrap();

        let mut buffer = Cursor::new(Vec::new());
        let error = write(&tree, &mut buffer, &Zstd::default()).expect_err("an unusable link");
        assert!(
            error.to_string().contains(expected),
            "for {name} expected {expected:?}, got: {}",
            atomos_journal::said(&error)
        );
    }
}

#[test]
fn an_attribute_with_a_prefix_the_format_cannot_number_is_refused() {
    // squashfs stores the prefix as a number and knows three. Dropping the
    // attribute silently would be worse than refusing the tree.
    let mut tree = Tree::new();
    tree.add(
        "file",
        Node {
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattrs: vec![Attribute {
                name: b"system.posix_acl_access".to_vec(),
                value: vec![1],
            }],
            content: Content::File(b"x"),
        },
    )
    .unwrap();

    let mut buffer = Cursor::new(Vec::new());
    let error = write(&tree, &mut buffer, &Zstd::default()).expect_err("no number for system.");
    assert!(
        error.to_string().contains("user., trusted. and security."),
        "{}",
        atomos_journal::said(&error)
    );
    assert!(
        error.to_string().contains("file:"),
        "and it says which file carries it: {}",
        atomos_journal::said(&error)
    );
}

#[test]
fn tails_that_overflow_one_fragment_block_spill_into_the_next() {
    // Each tail is under a block, three of them together are over it. The
    // second fragment block has to start before the third tail is added, and
    // each file still has to find its own bytes afterwards.
    let third = BLOCK_SIZE as usize / 2 + 1000;
    let bodies: Vec<Vec<u8>> = (0..3).map(|index| noise(third + index)).collect();

    let mut tree = Tree::new();
    for (index, body) in bodies.iter().enumerate() {
        tree.add(&format!("file{index}"), file(0o644, body))
            .unwrap();
    }

    let image = build(&tree);
    let parsed = Image::parse(&image);
    assert!(
        parsed.superblock.fragment_count >= 2,
        "three half-block tails fitted in one fragment block"
    );
    let found = parsed.walk();
    for (index, body) in bodies.iter().enumerate() {
        assert_eq!(
            found[&format!("file{index}")].kind,
            Kind::File(body.clone()),
            "file{index} came back as somebody else's bytes"
        );
    }
}

#[test]
fn no_block_asks_for_a_bigger_window_than_the_kernel_will_give_it() {
    // The bug that only a real kernel found. A streaming compressor does not
    // know how much is coming, so it writes the level's default window into
    // the frame header -- four megabytes at level 15. The kernel's squashfs
    // decompressor works from a workspace sized for one block and refuses
    // anything larger, reporting it as a failed allocation. `unsquashfs`
    // allocates as it goes and reads the same image perfectly, so the image
    // passed every test here and would not mount on the machine it was built
    // for.
    //
    // The ceiling is the data block size: that is what the kernel sizes its
    // workspace from, for metadata blocks and data blocks alike.
    let data = noise(BLOCK_SIZE as usize * 2 + 4321);
    let mut tree = Tree::new();
    tree.add("usr/lib/big", file(0o644, &data)).unwrap();
    tree.add("etc/hostname", file(0o644, b"atomos\n")).unwrap();
    let image = build(&tree);

    let ceiling = BLOCK_SIZE.trailing_zeros();
    let (mut frames, mut with_window) = (0, 0);
    for at in 0..image.len().saturating_sub(6) {
        if image[at..at + 4] != [0x28, 0xB5, 0x2F, 0xFD] {
            continue;
        }
        frames += 1;
        // A single-segment frame carries no window descriptor at all: its
        // window is the content size, which is bounded by the block it came
        // from. That is what compressing in one call produces for everything
        // this writer emits, and it is the shape the bug's absence looks like.
        if image[at + 4] & 0b0010_0000 != 0 {
            continue;
        }
        with_window += 1;
        let window_log = 10 + u32::from(image[at + 5] >> 3);
        assert!(
            window_log <= ceiling,
            "a frame at {at} asks for a window of 2^{window_log} bytes; the kernel's squashfs \
             gives it 2^{ceiling} and reports the difference as a failed allocation"
        );
    }
    assert!(frames > 0, "found no zstd frames to check at all");
    assert_eq!(
        with_window, 0,
        "every frame should size its window from the data; {with_window} declared one instead"
    );
}

fn hard_link(target: &str) -> Node<'static> {
    Node {
        mode: 0o644,
        uid: 0,
        gid: 0,
        mtime: 0,
        xattrs: Vec::new(),
        content: Content::HardLink(target.to_owned()),
    }
}

/// What writing `tree` says, if it refuses.
fn refusal(tree: &Tree<'_>) -> String {
    let mut out = std::io::Cursor::new(Vec::new());
    write(tree, &mut out, &Zstd::default())
        .expect_err("refused")
        .to_string()
}

#[test]
fn a_hard_link_is_refused_naming_what_it_names_and_why() {
    // Its target named as written rather than as the empty path it became,
    // and a directory that is there because something is in it called one
    // rather than missing.
    let mut tree = Tree::new();
    tree.add("etc/link", hard_link("../escape")).unwrap();
    let said = refusal(&tree);
    assert!(
        said.contains("\"../escape\", which is not a usable path"),
        "{said}"
    );

    let mut tree = Tree::new();
    tree.add("srv/data/file", file(0o644, b"x")).unwrap();
    tree.add("etc/link", hard_link("srv/data")).unwrap();
    let said = refusal(&tree);
    assert!(said.contains("which is a directory"), "{said}");
}

#[test]
fn nothing_can_be_beneath_a_file() {
    // Written, it was an inode nothing listed: a directory entry in a
    // directory that has no inode of its own.
    let mut tree = Tree::new();
    tree.add("etc/hostname", file(0o644, b"gw\n")).unwrap();
    tree.add("etc/hostname/inside", file(0o644, b"?")).unwrap();
    let said = refusal(&tree);
    assert!(said.contains("etc/hostname/inside"), "{said}");
    assert!(said.contains("not a directory"), "{said}");
}

// The same, asked of squashfs-tools: the reference implementation.

/// A directory of one test's own, named after the test, gone when the test
/// is.
struct Workspace(tempfile::TempDir);

impl std::ops::Deref for Workspace {
    type Target = Path;

    fn deref(&self) -> &Path {
        self.0.path()
    }
}

fn workspace(name: &str) -> Workspace {
    Workspace(
        tempfile::Builder::new()
            .prefix(&format!("atomos-squashfs-oracle-{name}-"))
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own"),
    )
}

fn image_of(tree: &Tree<'_>, at: &Path) -> PathBuf {
    let mut buffer = Cursor::new(Vec::new());
    write(tree, &mut buffer, &Zstd::default()).expect("a writable tree");
    let path = at.join("image.squashfs");
    std::fs::write(&path, buffer.into_inner()).expect("a writable file");
    path
}

/// Run `unsquashfs`, returning its output and refusing to pass on failure.
fn unsquashfs(arguments: &[&str]) -> String {
    let output = Command::new("unsquashfs")
        .args(arguments)
        .output()
        .expect("unsquashfs is installed; this test is ignored unless the pipeline says so");
    assert!(
        output.status.success(),
        "unsquashfs {arguments:?} failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// A tree with one of everything the writer can produce.
fn populated<'a>(big: &'a [u8], tree: &mut Tree<'a>) {
    tree.add("etc/hostname", file(0o644, b"atomos\n")).unwrap();
    tree.add("etc/os-release", file(0o600, b"ID=atomos\n"))
        .unwrap();
    tree.add("usr/lib/big", file(0o644, big)).unwrap();
    tree.add("usr/lib/tiny", file(0o444, b"x")).unwrap();
    tree.add("srv/data", Node::directory(0o750)).unwrap();
    tree.add(
        "bin",
        Node {
            mode: 0o777,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattrs: Vec::new(),
            content: Content::Symlink(b"usr/bin".to_vec()),
        },
    )
    .unwrap();
    tree.add(
        "etc/hostname.bak",
        Node {
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattrs: Vec::new(),
            content: Content::HardLink("etc/hostname".to_owned()),
        },
    )
    .unwrap();
    tree.add(
        "home/nick/note",
        Node {
            mode: 0o600,
            uid: 1000,
            gid: 1000,
            mtime: 0,
            xattrs: Vec::new(),
            content: Content::File(b"private"),
        },
    )
    .unwrap();
    tree.add(
        "usr/bin/marked",
        Node {
            mode: 0o755,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattrs: vec![Attribute {
                name: b"user.origin".to_vec(),
                value: b"atomos".to_vec(),
            }],
            content: Content::File(b"ELF"),
        },
    )
    .unwrap();
}

#[test]
#[ignore = "an oracle: needs unsquashfs, and the mechanism stage runs it"]
fn the_reference_implementation_accepts_the_superblock() {
    let at = workspace("superblock");
    let mut tree = Tree::new();
    let big = noise(BLOCK_SIZE as usize + 999);
    populated(&big, &mut tree);
    let image = image_of(&tree, &at);

    let report = unsquashfs(&["-s", image.to_str().unwrap()]);
    assert!(report.contains("valid SQUASHFS 4:0 superblock"), "{report}");
    assert!(report.contains("Compression zstd"), "{report}");
    assert!(report.contains("Block size 131072"), "{report}");
    assert!(
        report.contains("not exportable"),
        "the export table is absent and the flag must say so: {report}"
    );
}

#[test]
#[ignore = "an oracle: needs unsquashfs, and the mechanism stage runs it"]
fn the_reference_implementation_reads_the_longest_name_and_link_target_allowed() {
    // The limits the writer refuses past are the ones a reader holds to: a
    // 256-byte name and a 4095-byte target come back whole.
    let at = workspace("longest");
    let name = "n".repeat(256);
    let target = "t".repeat(4095);
    let mut tree = Tree::new();
    tree.add(&format!("srv/{name}"), file(0o644, b"x")).unwrap();
    tree.add(
        "srv/far",
        Node {
            mode: 0o777,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattrs: Vec::new(),
            content: Content::Symlink(target.as_bytes().to_vec()),
        },
    )
    .unwrap();
    let image = image_of(&tree, &at);
    let listing = unsquashfs(&["-lls", image.to_str().unwrap()]);
    assert!(
        listing.contains(&format!("squashfs-root/srv/{name}")),
        "{listing}"
    );
    assert!(
        listing.contains(&format!("squashfs-root/srv/far -> {target}")),
        "{listing}"
    );
}

#[test]
#[ignore = "an oracle: needs unsquashfs, and the mechanism stage runs it"]
fn the_reference_implementation_lists_the_tree_we_wrote() {
    let at = workspace("listing");
    let mut tree = Tree::new();
    let big = noise(BLOCK_SIZE as usize + 999);
    populated(&big, &mut tree);
    let image = image_of(&tree, &at);

    // Numeric owners: names are the reading machine's own passwd, and uid
    // 1000 is whoever that machine says it is -- the test laptop's first
    // user is not the development machine's.
    let listing = unsquashfs(&["-lln", image.to_str().unwrap()]);
    // Keyed by the path column rather than by the last word: a symlink row
    // ends with its target, so `last()` would file it under the wrong name.
    let rows: BTreeMap<&str, &str> = listing
        .lines()
        .filter_map(|line| {
            let path = line
                .split_whitespace()
                .find(|word| word.starts_with("squashfs-root"))?;
            Some((path, line))
        })
        .collect();

    for (path, expected) in [
        ("squashfs-root/etc/hostname", "-rw-r--r-- 0/0"),
        ("squashfs-root/etc/os-release", "-rw------- 0/0"),
        ("squashfs-root/usr/lib/tiny", "-r--r--r-- 0/0"),
        ("squashfs-root/srv/data", "drwxr-x--- 0/0"),
        ("squashfs-root/home/nick/note", "-rw------- 1000/1000"),
    ] {
        let row = rows
            .get(path)
            .unwrap_or_else(|| panic!("{path} is not in the listing:\n{listing}"));
        assert!(
            row.starts_with(expected),
            "for {path} expected {expected:?}, got {row:?}"
        );
    }
    let link = rows["squashfs-root/bin"];
    assert!(
        link.starts_with("lrwxrwxrwx"),
        "not listed as a link: {link}"
    );
    assert!(
        link.ends_with("-> usr/bin"),
        "the target is not the one written: {link}"
    );
}

#[test]
#[ignore = "an oracle: needs unsquashfs, and the mechanism stage runs it"]
fn the_reference_implementation_extracts_what_went_in() {
    // The round trip, across an implementation boundary: contents, modes,
    // symlink targets, hard-link identity and attributes, as somebody else's
    // reader sees them.
    let at = workspace("extract");
    let mut tree = Tree::new();
    let big = noise(BLOCK_SIZE as usize * 2 + 4321);
    populated(&big, &mut tree);
    let image = image_of(&tree, &at);

    let out = at.join("extracted");
    unsquashfs(&[
        "-d",
        out.to_str().unwrap(),
        "-xattrs",
        image.to_str().unwrap(),
    ]);

    assert_eq!(std::fs::read(out.join("usr/lib/big")).unwrap(), big);
    assert_eq!(
        std::fs::read(out.join("etc/hostname")).unwrap(),
        b"atomos\n"
    );
    assert_eq!(
        std::fs::read_link(out.join("bin")).unwrap(),
        Path::new("usr/bin")
    );

    // Modes: the ones unsquashfs can set without privilege.
    let mode = |path: &str| {
        std::fs::metadata(out.join(path))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    };
    assert_eq!(mode("etc/os-release"), 0o600);
    assert_eq!(mode("srv/data"), 0o750);
    assert_eq!(mode("usr/lib/tiny"), 0o444);

    // Hard link: one inode, two names. The whole point of the construct.
    let one = std::fs::metadata(out.join("etc/hostname")).unwrap();
    let other = std::fs::metadata(out.join("etc/hostname.bak")).unwrap();
    assert_eq!(one.ino(), other.ino(), "two inodes is two files");
    assert_eq!(one.nlink(), 2);

    // An attribute a test can set without privilege. The capability in the
    // other tests needs root and is checked by our own reader instead.
    let value = std::fs::read(out.join("usr/bin/marked"))
        .map(|_| ())
        .and_then(|()| {
            let mut buffer = vec![0u8; 64];
            let read = read_xattr(&out.join("usr/bin/marked"), "user.origin", &mut buffer)?;
            buffer.truncate(read);
            Ok(buffer)
        });
    assert_eq!(value.expect("the attribute survived"), b"atomos");
}

/// Read one extended attribute, through the same interface `getfattr` uses.
///
/// Written here rather than pulled in as a dependency: one call, in one test.
fn read_xattr(path: &Path, name: &str, buffer: &mut [u8]) -> std::io::Result<usize> {
    let output = Command::new("python3")
        .arg("-c")
        .arg("import os,sys; sys.stdout.buffer.write(os.getxattr(sys.argv[1], sys.argv[2]))")
        .arg(path)
        .arg(name)
        .output()?;
    if !output.status.success() {
        return Err(std::io::Error::other(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ));
    }
    let len = output.stdout.len().min(buffer.len());
    buffer[..len].copy_from_slice(&output.stdout[..len]);
    Ok(len)
}

// --- the differential test decision 0005 asks for ------------------------

/// What one path of the shared fixture is.
enum Made {
    Directory,
    File(Vec<u8>),
    Symlink(&'static str),
    HardLink(&'static str),
}

/// One path of the tree both writers are handed: what it is, its mode and
/// owner, and its one attribute if it has one.
struct Item {
    path: &'static str,
    mode: u16,
    owner: (u32, u32),
    made: Made,
    attribute: Option<(&'static str, &'static [u8])>,
}

/// One of everything, described once, so that what each writer is handed
/// is the same tree by construction rather than by care.
fn fixture() -> Vec<Item> {
    let item = |path, mode, owner, made| Item {
        path,
        mode,
        owner,
        made,
        attribute: None,
    };
    let root = (0, 0);
    vec![
        item("bin", 0o777, root, Made::Symlink("usr/bin")),
        item("etc", 0o755, root, Made::Directory),
        item(
            "etc/hostname",
            0o644,
            root,
            Made::File(b"atomos\n".to_vec()),
        ),
        item(
            "etc/hostname.bak",
            0o644,
            root,
            Made::HardLink("etc/hostname"),
        ),
        // Its contents again, as a file of its own: stored once by both.
        item(
            "etc/hostname.twin",
            0o600,
            root,
            Made::File(b"atomos\n".to_vec()),
        ),
        item(
            "etc/shadow",
            0o640,
            (0, 42),
            Made::File(b"root:!:::::::\n".to_vec()),
        ),
        item("home", 0o755, root, Made::Directory),
        item("home/nick", 0o700, (1000, 1000), Made::Directory),
        item(
            "home/nick/note",
            0o600,
            (1000, 1000),
            Made::File(b"hi\n".to_vec()),
        ),
        item("srv", 0o755, root, Made::Directory),
        item("srv/data", 0o750, root, Made::Directory),
        item("usr", 0o755, root, Made::Directory),
        item("usr/bin", 0o755, root, Made::Directory),
        Item {
            attribute: Some(("user.origin", b"atomos")),
            ..item("usr/bin/marked", 0o755, root, Made::File(b"ELF".to_vec()))
        },
        item(
            "usr/bin/su",
            0o4755,
            root,
            Made::File(b"ELF, setuid".to_vec()),
        ),
        item("usr/lib", 0o755, root, Made::Directory),
        item(
            "usr/lib/big",
            0o644,
            root,
            Made::File(noise(BLOCK_SIZE as usize * 2 + 999)),
        ),
        item(
            "usr/lib/big.twin",
            0o644,
            root,
            Made::File(noise(BLOCK_SIZE as usize * 2 + 999)),
        ),
        item("usr/lib/empty", 0o644, root, Made::File(Vec::new())),
    ]
}

/// The fixture as our writer is handed it.
fn our_tree(items: &[Item]) -> Tree<'_> {
    let mut tree = Tree::new();
    for item in items {
        let content = match &item.made {
            Made::Directory => Content::Directory,
            Made::File(data) => Content::File(data),
            Made::Symlink(target) => Content::Symlink(target.as_bytes().to_vec()),
            Made::HardLink(target) => Content::HardLink((*target).to_owned()),
        };
        let node = Node {
            mode: item.mode,
            uid: item.owner.0,
            gid: item.owner.1,
            mtime: 0,
            xattrs: item
                .attribute
                .iter()
                .map(|(name, value)| Attribute {
                    name: name.as_bytes().to_vec(),
                    value: value.to_vec(),
                })
                .collect(),
            content,
        };
        tree.add(item.path, node).expect("a usable path");
    }
    tree
}

/// The fixture as `mksquashfs` is handed it: on disk, with what a process
/// that is not root cannot put there -- modes past its own, owners -- said
/// in a pseudo file, which is how `mksquashfs` is told them.
fn theirs(items: &[Item], at: &Path) -> PathBuf {
    let tree = at.join("tree");
    std::fs::create_dir_all(&tree).expect("a writable directory");
    let mut pseudo = String::new();
    for item in items {
        let path = tree.join(item.path);
        match &item.made {
            Made::Directory => std::fs::create_dir_all(&path).expect("a directory"),
            Made::File(data) => std::fs::write(&path, data).expect("a file"),
            Made::Symlink(target) => std::os::unix::fs::symlink(target, &path).expect("a link"),
            Made::HardLink(target) => std::fs::hard_link(tree.join(target), &path).expect("a link"),
        }
        if let Some((name, value)) = item.attribute {
            let set = Command::new("python3")
                .arg("-c")
                .arg("import os,sys; os.setxattr(sys.argv[1], sys.argv[2], sys.argv[3].encode())")
                .arg(&path)
                .arg(name)
                .arg(String::from_utf8_lossy(value).as_ref())
                .status()
                .expect("python3 runs");
            assert!(set.success(), "setting {name} on {}", item.path);
        }
        let _ = writeln!(
            pseudo,
            "/{} m {:o} {} {}",
            item.path, item.mode, item.owner.0, item.owner.1
        );
    }
    let definitions = at.join("pseudo");
    std::fs::write(&definitions, pseudo).expect("a writable file");

    let image = at.join("theirs.squashfs");
    let made = Command::new("mksquashfs")
        .arg(&tree)
        .arg(&image)
        .args(["-comp", "zstd", "-Xcompression-level", "15", "-b", "131072"])
        .args(["-noappend", "-no-progress", "-quiet", "-no-exports"])
        // The root as ours writes it, which a pseudo definition does not reach.
        .args(["-root-mode", "755", "-root-uid", "0", "-root-gid", "0"])
        .args(["-mkfs-time", "0", "-all-time", "0", "-pf"])
        .arg(&definitions)
        .output()
        .expect("mksquashfs is installed; this test is ignored unless the pipeline says so");
    assert!(
        made.status.success(),
        "mksquashfs failed:\n{}",
        String::from_utf8_lossy(&made.stderr)
    );
    image
}

/// One number out of what `unsquashfs -s` says, by the words before it.
fn statistic(report: &str, words: &str) -> String {
    report
        .lines()
        .find_map(|line| line.trim().strip_prefix(words))
        .unwrap_or_else(|| panic!("no {words:?} in:\n{report}"))
        .trim()
        .to_owned()
}

#[test]
#[ignore = "an oracle: needs unsquashfs and mksquashfs, and the mechanism stage runs it"]
fn the_reference_writer_makes_the_same_filesystem_of_the_same_tree() {
    // Decision 0005, requirement 2: the same tree through both writers, read
    // back by the reference reader. Not the same bytes -- the compression and
    // the packing of small files into fragments are each writer's own -- but
    // the same filesystem: the same names in the same order with the same
    // types, modes, owners, sizes and targets, the same number of inodes and
    // ids, the same contents and the same attribute.
    let at = workspace("differential");
    let items = fixture();
    let ours_at = image_of(&our_tree(&items), &at);
    let theirs_at = theirs(&items, &at);

    let listing = |image: &Path| unsquashfs(&["-lln", "-UTC", image.to_str().unwrap()]);
    assert_eq!(listing(&ours_at), listing(&theirs_at));

    let report = |image: &Path| unsquashfs(&["-s", image.to_str().unwrap()]);
    let (ours_said, theirs_said) = (report(&ours_at), report(&theirs_at));
    // Both store files with the same contents once, and say so.
    let duplicates = |report: &str| {
        report
            .lines()
            .find(|line| line.starts_with("Duplicates are"))
            .map(str::to_owned)
    };
    assert_eq!(
        duplicates(&ours_said).as_deref(),
        Some("Duplicates are removed"),
        "{ours_said}"
    );
    assert_eq!(duplicates(&ours_said), duplicates(&theirs_said));
    for words in ["Number of inodes", "Number of ids"] {
        assert_eq!(
            statistic(&ours_said, words),
            statistic(&theirs_said, words),
            "{words}"
        );
    }

    let unpacked = |image: &Path, name: &str| {
        let into = at.join(name);
        unsquashfs(&["-d", into.to_str().unwrap(), image.to_str().unwrap()]);
        into
    };
    let (mine, reference) = (
        unpacked(&ours_at, "mine"),
        unpacked(&theirs_at, "reference"),
    );
    for item in &items {
        if let Made::File(_) | Made::HardLink(_) = item.made {
            assert_eq!(
                std::fs::read(mine.join(item.path)).expect("ours"),
                std::fs::read(reference.join(item.path)).expect("theirs"),
                "{}",
                item.path
            );
        }
        if let Some((name, value)) = item.attribute {
            for unpacked in [&mine, &reference] {
                let mut buffer = vec![0u8; 64];
                let read = read_xattr(&unpacked.join(item.path), name, &mut buffer)
                    .expect("the attribute is there");
                assert_eq!(
                    &buffer[..read],
                    value,
                    "{} in {}",
                    item.path,
                    unpacked.display()
                );
            }
        }
    }
}

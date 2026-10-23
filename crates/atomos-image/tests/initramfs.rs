// SPDX-License-Identifier: Apache-2.0

//! Building an initramfs.
//!
//! The archive is read back by a newc parser written here from the format
//! description rather than from the writer. A round trip against the writer's
//! own inverse would prove that it agrees with itself, which is not the claim.

use std::collections::BTreeMap;

use atomos_image::initramfs::{Content, Error, Initramfs};

/// One entry as an independent reader sees it.
#[derive(Debug, PartialEq, Eq)]
struct Read {
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    mtime: u32,
    data: Vec<u8>,
}

/// Parse a newc archive: `070701`, thirteen eight-digit hexadecimal fields,
/// the NUL-terminated name padded to four, the data padded to four.
fn parse(archive: &[u8]) -> BTreeMap<String, Read> {
    let mut out = BTreeMap::new();
    let mut cursor = 0;

    while cursor + 110 <= archive.len() {
        assert_eq!(
            &archive[cursor..cursor + 6],
            b"070701",
            "at offset {cursor}"
        );
        let field = |n: usize| -> u32 {
            let start = cursor + 6 + n * 8;
            let text = std::str::from_utf8(&archive[start..start + 8]).expect("hexadecimal");
            u32::from_str_radix(text, 16).expect("hexadecimal")
        };
        let (mode, uid, gid, nlink, mtime) = (field(1), field(2), field(3), field(4), field(5));
        let size = field(6) as usize;
        let name_len = field(11) as usize;

        let name_start = cursor + 110;
        let name = String::from_utf8(archive[name_start..name_start + name_len - 1].to_vec())
            .expect("a name");

        let data_start = (name_start + name_len).div_ceil(4) * 4;
        if name == "TRAILER!!!" {
            break;
        }
        out.insert(
            name,
            Read {
                mode,
                uid,
                gid,
                nlink,
                mtime,
                data: archive[data_start..data_start + size].to_vec(),
            },
        );
        cursor = (data_start + size).div_ceil(4) * 4;
    }
    out
}

/// The file a build writes last, in place: here empty.
const LAST: &str = "rootfs.squashfs";

/// The archive a build writes of these: the entries, and then the one file
/// written in place -- the only way an archive is written.
fn built(build: impl FnOnce(&mut Initramfs)) -> Vec<u8> {
    let mut fs = Initramfs::new();
    build(&mut fs);
    let mut out = Vec::new();
    let open = fs.open(&mut out, LAST, 0o444).expect("a writable archive");
    open.close(&mut out).expect("an archive that ends");
    out
}

#[test]
fn a_file_comes_back_with_its_contents_and_its_mode() {
    let archive = built(|fs| {
        fs.add("init", 0o755, Content::File(b"#!/bin/sh\n".to_vec()))
            .unwrap();
    });
    let entries = parse(&archive);
    let init = &entries["init"];
    assert_eq!(init.data, b"#!/bin/sh\n");
    assert_eq!(init.mode, 0o100_755, "a regular file with mode 755");
}

#[test]
fn a_symlink_stores_its_target_as_the_body() {
    // The one place where the format puts something other than file contents
    // in the data field, and where getting it wrong produces an empty link
    // rather than an error.
    let archive = built(|fs| {
        fs.add("bin/sh", 0o777, Content::Symlink("../sbin/init".to_owned()))
            .unwrap();
    });
    let link = &parse(&archive)["bin/sh"];
    assert_eq!(link.mode, 0o120_777);
    assert_eq!(link.data, b"../sbin/init");
}

#[test]
fn a_directory_carries_no_data() {
    let archive = built(|fs| {
        fs.add("dev", 0o755, Content::Directory).unwrap();
    });
    let directory = &parse(&archive)["dev"];
    assert_eq!(directory.mode, 0o040_755);
    assert_eq!(directory.data, b"");
}

#[test]
fn parents_are_created_before_the_entry_that_needs_them() {
    // An archive whose files arrive before their directories unpacks into the
    // wrong shape, quietly. The order is the claim here, not the presence.
    let archive = built(|fs| {
        fs.add(
            "usr/lib/modules/loop.ko",
            0o644,
            Content::File(vec![1, 2, 3]),
        )
        .unwrap();
    });
    let names: Vec<String> = order(&archive);
    assert_eq!(
        names,
        [
            "usr",
            "usr/lib",
            "usr/lib/modules",
            "usr/lib/modules/loop.ko",
            LAST
        ],
        "outermost first, then the file"
    );
    let entries = parse(&archive);
    assert_eq!(entries["usr"].mode, 0o040_755);
}

#[test]
fn a_directory_that_was_asked_for_keeps_the_mode_it_was_given() {
    // Not the 0755 an implied parent gets: an explicit entry is a decision.
    let archive = built(|fs| {
        fs.add("run", 0o1777, Content::Directory).unwrap();
        fs.add("run/lock/keep", 0o644, Content::File(vec![]))
            .unwrap();
    });
    let entries = parse(&archive);
    assert_eq!(entries["run"].mode, 0o041_777, "sticky, as declared");
    assert_eq!(
        entries["run/lock"].mode, 0o040_755,
        "implied, so the default"
    );
}

#[test]
fn one_directory_is_written_once_however_many_entries_need_it() {
    let archive = built(|fs| {
        fs.add("usr/bin/a", 0o755, Content::File(vec![])).unwrap();
        fs.add("usr/bin/b", 0o755, Content::File(vec![])).unwrap();
        fs.add("usr/bin/c", 0o755, Content::File(vec![])).unwrap();
    });
    let names = order(&archive);
    assert_eq!(
        names.iter().filter(|name| *name == "usr/bin").count(),
        1,
        "a repeated directory entry is two inodes for one directory: {names:?}"
    );
}

#[test]
fn nothing_records_the_machine_it_was_built_on() {
    // §13. Time, owner and link count are the three fields that would
    // otherwise make two builds of the same tree differ for no reason anybody
    // could act on.
    let archive = built(|fs| {
        fs.add("init", 0o755, Content::File(b"x".to_vec())).unwrap();
        fs.add("etc/passwd", 0o644, Content::File(b"root:x:0:0\n".to_vec()))
            .unwrap();
    });
    for (name, entry) in parse(&archive) {
        assert_eq!(entry.mtime, 0, "{name} records a time");
        assert_eq!((entry.uid, entry.gid), (0, 0), "{name} records an owner");
        assert_eq!(entry.nlink, 1, "{name} claims more than one link");
    }
}

#[test]
fn the_same_tree_gives_the_same_bytes() {
    let build = |fs: &mut Initramfs| {
        fs.add("init", 0o755, Content::File(b"x".to_vec())).unwrap();
        fs.add(
            "usr/lib/modules/loop.ko",
            0o644,
            Content::File(vec![9; 100]),
        )
        .unwrap();
        fs.add("bin/sh", 0o777, Content::Symlink("../init".to_owned()))
            .unwrap();
    };
    assert_eq!(built(build), built(build));
}

#[test]
fn the_archive_ends_where_the_kernel_stops_reading() {
    // Without the trailer the kernel keeps reading into whatever follows the
    // archive, which in a UKI is another section.
    let archive = built(|fs| {
        fs.add("init", 0o755, Content::File(b"x".to_vec())).unwrap();
    });
    let text = String::from_utf8_lossy(&archive);
    assert!(text.contains("TRAILER!!!"), "no end-of-archive entry");
    assert_eq!(
        archive.len() % 512,
        0,
        "the archive is not padded to a block boundary"
    );
}

#[test]
fn every_header_is_aligned_the_way_the_format_requires() {
    // parse() asserts the magic at each header, so a misplaced pad would fail
    // there; this states the property the parser is relying on.
    let archive = built(|fs| {
        fs.add("a", 0o644, Content::File(vec![1])).unwrap();
        fs.add("bb", 0o644, Content::File(vec![1, 2])).unwrap();
        fs.add("ccc", 0o644, Content::File(vec![1, 2, 3])).unwrap();
        fs.add("dddd", 0o644, Content::File(vec![1, 2, 3, 4]))
            .unwrap();
    });
    let mut cursor = 0;
    let mut found = 0;
    while let Some(position) = find(&archive[cursor..], b"070701") {
        assert_eq!(
            (cursor + position) % 4,
            0,
            "a header off the four-byte grid"
        );
        cursor += position + 6;
        found += 1;
    }
    assert_eq!(
        found, 6,
        "four entries, the file written in place, and a trailer"
    );
}

/// The names in the order they appear.
fn order(archive: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    let mut cursor = 0;
    while cursor + 110 <= archive.len() && &archive[cursor..cursor + 6] == b"070701" {
        let field = |n: usize| -> usize {
            let start = cursor + 6 + n * 8;
            usize::from_str_radix(std::str::from_utf8(&archive[start..start + 8]).unwrap(), 16)
                .unwrap()
        };
        let (size, name_len) = (field(6), field(11));
        let name_start = cursor + 110;
        let name =
            String::from_utf8_lossy(&archive[name_start..name_start + name_len - 1]).into_owned();
        if name == "TRAILER!!!" {
            break;
        }
        names.push(name);
        cursor = ((name_start + name_len).div_ceil(4) * 4 + size).div_ceil(4) * 4;
    }
    names
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

// --- what is refused ---------------------------------------------------

#[test]
fn every_entry_has_an_inode_of_its_own() {
    // A reader that sees two entries with one inode may take the second for
    // a second name of the first.
    let archive = built(|fs| {
        fs.add("usr/bin/tool", 0o755, Content::File(b"x".to_vec()))
            .expect("added");
        fs.add("etc/hostname", 0o644, Content::File(b"gw\n".to_vec()))
            .expect("added");
        fs.add("bin", 0o777, Content::Symlink("usr/bin".to_owned()))
            .expect("added");
    });
    let mut inodes = Vec::new();
    let mut cursor = 0;
    while cursor + 110 <= archive.len() {
        let field = |n: usize| {
            let start = cursor + 6 + n * 8;
            usize::from_str_radix(
                std::str::from_utf8(&archive[start..start + 8]).expect("hexadecimal"),
                16,
            )
            .expect("hexadecimal")
        };
        let (inode, size, name_length) = (field(0), field(6), field(11));
        let name_start = cursor + 110;
        if &archive[name_start..name_start + name_length - 1] == b"TRAILER!!!" {
            break;
        }
        inodes.push(inode);
        let data = (name_start + name_length).div_ceil(4) * 4;
        cursor = (data + size).div_ceil(4) * 4;
    }
    // usr, usr/bin, its tool, etc, the hostname, the link and the file
    // written in place.
    assert_eq!(inodes.len(), 7, "{inodes:?}");
    let distinct: std::collections::BTreeSet<usize> = inodes.iter().copied().collect();
    assert_eq!(distinct.len(), inodes.len(), "{inodes:?}");
}

#[test]
fn a_path_an_archive_cannot_carry_is_refused_with_the_reason() {
    for (path, expected) in [
        ("", "names nothing"),
        ("/", "names nothing"),
        ("usr/", "trailing slash"),
        ("usr//bin", "empty component"),
        ("usr/./bin", "relative component"),
        ("../escape", "relative component"),
        ("usr/b\0in", "a NUL byte"),
    ] {
        let mut fs = Initramfs::new();
        let error = fs
            .add(path, 0o644, Content::File(vec![]))
            .expect_err("not a usable path");
        assert!(
            error.to_string().contains(expected),
            "for {path:?} expected a message about {expected:?}, got: {error}"
        );
    }
}

#[test]
fn a_leading_slash_is_dropped_rather_than_refused() {
    // Absolute is how people write these paths and how they read them back;
    // the archive simply does not store the slash.
    let archive = built(|fs| {
        fs.add("/init", 0o755, Content::File(b"x".to_vec()))
            .unwrap();
    });
    assert!(parse(&archive).contains_key("init"));
}

#[test]
fn the_same_path_twice_is_refused_rather_than_letting_the_second_win() {
    let mut fs = Initramfs::new();
    fs.add("init", 0o755, Content::File(b"first".to_vec()))
        .unwrap();
    let error = fs
        .add("/init", 0o755, Content::File(b"second".to_vec()))
        .expect_err("already there");
    assert!(
        matches!(&error, Error::Duplicate(path) if path == "init"),
        "{error:?}"
    );
}

// --- a file whose contents are written in place ------------------------

/// An archive holding an init and nothing else.
fn with_init() -> Initramfs {
    let mut fs = Initramfs::new();
    fs.add("init", 0o755, Content::File(b"#!/init".to_vec()))
        .unwrap();
    fs
}

#[test]
fn a_file_written_in_place_comes_back_whole_after_what_came_before() {
    // The root filesystem goes into the archive where it stays, after
    // whatever comes before the archive in the buffer: what a reader finds
    // is the file, with its mode, and its alignment counts from the archive,
    // not from the buffer.
    let contents = b"a root filesystem of an odd length".repeat(7);
    let mut out = b"three".to_vec();
    let open = with_init()
        .open(&mut out, "/images/root", 0o444)
        .expect("opened");
    out.extend_from_slice(&contents);
    open.close(&mut out).expect("closed");

    let (before, archive) = out.split_at(5);
    assert_eq!(before, b"three");
    let read = parse(archive);
    assert_eq!(read["images/root"].data, contents);
    assert_eq!(read["images/root"].mode, 0o100_444);
    assert_eq!(read["init"].data, b"#!/init");
}

#[test]
fn a_file_written_in_place_cannot_be_one_already_there() {
    let mut out = Vec::new();
    let error = with_init()
        .open(&mut out, "init", 0o755)
        .expect_err("already there");
    assert!(
        matches!(&error, Error::Duplicate(path) if path == "init"),
        "{error:?}"
    );
    let error = with_init()
        .open(&mut out, "images/../root", 0o444)
        .expect_err("not a path");
    assert!(matches!(error, Error::Path { .. }), "{error:?}");
}

#[test]
fn a_directory_named_after_what_is_in_it_still_comes_first() {
    // The kernel creates a file in a directory that is already there and
    // drops it otherwise; a directory added after its contents has to be
    // written before them all the same, with the mode it was given.
    let archive = built(|fs| {
        fs.add("modules/loop.ko", 0o644, Content::File(b"module".to_vec()))
            .unwrap();
        fs.add("modules", 0o700, Content::Directory).unwrap();
    });
    assert_eq!(order(&archive), ["modules", "modules/loop.ko", LAST]);
    assert_eq!(parse(&archive)["modules"].mode, 0o040_700);
}

#[test]
fn nothing_can_be_beneath_a_file_or_a_link() {
    // Written as the directory the path needs, the file lost its contents
    // without a word.
    for above in [
        Content::File(b"contents".to_vec()),
        Content::Symlink("elsewhere".to_owned()),
    ] {
        let mut fs = Initramfs::new();
        fs.add("etc/thing", 0o644, above).unwrap();
        fs.add("etc/thing/inside", 0o644, Content::File(b"?".to_vec()))
            .unwrap();
        let said = fs
            .open(&mut Vec::new(), LAST, 0o444)
            .expect_err("refused")
            .to_string();
        assert!(said.contains("etc/thing/inside"), "{said}");
        assert!(said.contains("not a directory"), "{said}");
    }
}

/// Every archive of an initramfs, read as the kernel reads them: one after
/// another, zeros between them skipped, each over what came before.
fn parse_every(mut bytes: &[u8]) -> (BTreeMap<String, Read>, Vec<usize>) {
    let mut out = BTreeMap::new();
    let (mut starts, mut offset) = (Vec::new(), 0);
    loop {
        let skipped = bytes.iter().take_while(|byte| **byte == 0).count();
        bytes = &bytes[skipped..];
        offset += skipped;
        if bytes.is_empty() {
            return (out, starts);
        }
        assert_eq!(offset % 4, 0, "a header where the kernel looks for one");
        starts.push(offset);
        out.extend(parse(bytes));
        let trailer = find(bytes, b"TRAILER!!!").expect("an end");
        let end = (trailer + b"TRAILER!!!\0".len()).div_ceil(4) * 4;
        bytes = &bytes[end..];
        offset += end;
    }
}

#[test]
fn an_archive_written_after_another_is_read_over_it() {
    // A test's parts after the image's own archive: the second starts on a
    // boundary of its own, and what it holds is there besides the first's.
    let mut out = Vec::new();
    let open = with_init()
        .open(&mut out, "rootfs.squashfs", 0o444)
        .expect("opened");
    out.extend_from_slice(b"a root filesystem");
    open.close(&mut out).expect("closed");
    let first = out.len();
    let mut layer = Initramfs::new();
    layer
        .add(
            "atomos/test/usr/lib/atomos/atomos-testd",
            0o755,
            Content::File(b"testd".to_vec()),
        )
        .expect("added");
    layer
        .add(
            "atomos/test/etc/systemd/system/multi-user.target.wants/atomos-testd.service",
            0o777,
            Content::Symlink("/etc/systemd/system/atomos-testd.service".to_owned()),
        )
        .expect("added");
    layer.write(&mut out).expect("written");

    assert_eq!(first % 512, 0, "the first ends on a boundary");
    let (read, starts) = parse_every(&out);
    assert_eq!(starts, [0, first]);
    assert_eq!(read["init"].data, b"#!/init");
    assert_eq!(read["rootfs.squashfs"].data, b"a root filesystem");
    assert_eq!(
        read["atomos/test/usr/lib/atomos/atomos-testd"].data,
        b"testd"
    );
    assert_eq!(
        read["atomos/test/usr/lib/atomos/atomos-testd"].mode,
        0o100_755
    );
    assert_eq!(
        read["atomos/test/etc/systemd/system/multi-user.target.wants/atomos-testd.service"].data,
        b"/etc/systemd/system/atomos-testd.service"
    );
    assert_eq!(
        read["atomos/test/etc"].mode & 0o170_000,
        0o040_000,
        "its parents made"
    );
    assert_eq!((out.len() - first) % 512, 0, "and it ends on one too");
}

// SPDX-License-Identifier: Apache-2.0

//! Building an initramfs.
//!
//! The archive is read back by a newc parser written here from the format
//! description rather than from the writer. A round trip against the writer's
//! own inverse would prove that it agrees with itself, which is not the claim.

use std::collections::BTreeMap;

use atomos_image::initramfs::{Compressor, Content, Error, Initramfs};

/// The archive as it was written, which is how the image atomos builds
/// carries it.
struct Stored;

impl Compressor for Stored {
    fn compress(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        Ok(data.to_vec())
    }

    fn name(&self) -> &'static str {
        "none"
    }
}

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

fn built(build: impl FnOnce(&mut Initramfs)) -> Vec<u8> {
    let mut fs = Initramfs::new();
    build(&mut fs);
    fs.write(&Stored).expect("a writable archive")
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
            "usr/lib/modules/loop.ko"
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
    assert_eq!(found, 5, "four entries and a trailer");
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
fn a_path_an_archive_cannot_carry_is_refused_with_the_reason() {
    for (path, expected) in [
        ("", "names nothing"),
        ("/", "names nothing"),
        ("usr/", "trailing slash"),
        ("usr//bin", "empty component"),
        ("usr/./bin", "relative component"),
        ("../escape", "relative component"),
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
fn a_file_written_in_place_is_the_file_added_whole() {
    // The root filesystem goes into the archive where it stays, after
    // whatever comes before the archive in the buffer: the bytes have to be
    // the ones an archive holding the file from the start would have, and its
    // alignment has to count from the archive, not from the buffer.
    let contents = b"a root filesystem of an odd length".repeat(7);
    let mut whole = with_init();
    whole
        .add("images/root", 0o444, Content::File(contents.clone()))
        .unwrap();
    let expected = whole.write(&Stored).expect("a writable archive");

    let mut out = b"three".to_vec();
    let open = with_init()
        .open(&mut out, "/images/root", 0o444)
        .expect("opened");
    out.extend_from_slice(&contents);
    open.close(&mut out).expect("closed");

    let (before, archive) = out.split_at(5);
    assert_eq!(before, b"three");
    assert_eq!(archive, expected);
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
fn a_compressor_that_refuses_is_reported_by_name() {
    struct Refuses;
    impl Compressor for Refuses {
        fn compress(&self, _: &[u8]) -> Result<Vec<u8>, String> {
            Err("out of memory".to_owned())
        }
        fn name(&self) -> &'static str {
            "zstd"
        }
    }

    let mut fs = Initramfs::new();
    fs.add("init", 0o755, Content::File(b"x".to_vec())).unwrap();
    let error = fs.write(&Refuses).expect_err("the compressor refused");
    let rendered = error.to_string();
    assert!(rendered.contains("zstd"), "{rendered}");
    assert!(rendered.contains("out of memory"), "{rendered}");
}

#[test]
fn the_compressor_sees_the_whole_archive_and_its_output_is_what_is_returned() {
    struct Counting;
    impl Compressor for Counting {
        fn compress(&self, data: &[u8]) -> Result<Vec<u8>, String> {
            Ok(format!("{} bytes", data.len()).into_bytes())
        }
        fn name(&self) -> &'static str {
            "counting"
        }
    }

    let mut fs = Initramfs::new();
    fs.add("init", 0o755, Content::File(vec![0; 1000])).unwrap();
    let out = fs.write(&Counting).expect("a writable archive");
    let plain = fs.write(&Stored).expect("a writable archive");
    assert_eq!(out, format!("{} bytes", plain.len()).into_bytes());
}

// --- the compressor that ships -----------------------------------------

#[test]
fn the_shipped_compressor_produces_something_zstd_can_read_back() {
    use atomos_image::initramfs::Zstd;

    let mut fs = Initramfs::new();
    fs.add("init", 0o755, Content::File(vec![0x41; 100_000]))
        .unwrap();
    let compressed = fs.write(&Zstd::default()).expect("a writable archive");
    let plain = fs.write(&Stored).expect("a writable archive");

    // The name only ever surfaces inside a compression error, which this one
    // does not raise in any test; asserting it here is the only thing keeping
    // it from being whatever was pasted in last.
    assert_eq!(Zstd::default().name(), "zstd");

    assert_eq!(
        &compressed[..4],
        &[0x28, 0xB5, 0x2F, 0xFD],
        "not a zstd frame"
    );
    assert!(
        compressed.len() * 10 < plain.len(),
        "a hundred kilobytes of one byte compressed to {} from {}",
        compressed.len(),
        plain.len()
    );
    assert_eq!(
        zstd::decode_all(&compressed[..]).expect("a readable frame"),
        plain,
        "what comes back out is not the archive that went in"
    );
}

#[test]
fn the_shipped_compressor_gives_the_same_bytes_twice() {
    // §13 reaches through the compressor: a build that differed only in its
    // compressed output would still be a build that differed.
    use atomos_image::initramfs::Zstd;

    let build = |fs: &mut Initramfs| {
        fs.add("init", 0o755, Content::File(b"#!/bin/sh\n".to_vec()))
            .unwrap();
        fs.add(
            "usr/lib/modules/loop.ko",
            0o644,
            Content::File(vec![7; 5000]),
        )
        .unwrap();
    };
    let mut first = Initramfs::new();
    build(&mut first);
    let mut second = Initramfs::new();
    build(&mut second);
    assert_eq!(
        first.write(&Zstd::default()).unwrap(),
        second.write(&Zstd::default()).unwrap()
    );
}

#[test]
fn the_window_stays_inside_what_a_kernel_will_allocate() {
    // The frame header records the window size. Above zstd's ordinary range it
    // grows past what a decompressor is obliged to provide, and the
    // decompressor here is the kernel's, before anything else has run.
    use atomos_image::initramfs::Zstd;

    let mut fs = Initramfs::new();
    fs.add("big", 0o644, Content::File(vec![0x5A; 2_000_000]))
        .unwrap();
    let compressed = fs.write(&Zstd::default()).expect("a writable archive");

    // Frame_Header_Descriptor is the byte after the four-byte magic; bits 3..5
    // are Window_Descriptor's exponent when no single-segment flag is set.
    // Frame_Header_Descriptor is the byte after the magic. With its
    // Single_Segment_flag clear, the next byte is the Window_Descriptor: five
    // bits of exponent, and the window is 2^(10 + exponent) rounded up by its
    // mantissa. With the flag set there is no window at all -- the frame is
    // one segment and the decompressor sizes its buffer from the content.
    let descriptor = compressed[4];
    let window_log = if descriptor & 0b0010_0000 == 0 {
        10 + u32::from(compressed[5] >> 3)
    } else {
        0
    };
    assert!(
        window_log <= 23,
        "a window of 2^{window_log} bytes is past the eight megabytes level 19 promises"
    );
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
    assert_eq!(order(&archive), ["modules", "modules/loop.ko"]);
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
        let said = fs.write(&Stored).expect_err("refused").to_string();
        assert!(said.contains("etc/thing/inside"), "{said}");
        assert!(said.contains("not a directory"), "{said}");
    }
}

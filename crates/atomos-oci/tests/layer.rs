// SPDX-License-Identifier: Apache-2.0

//! Reading a layer.
//!
//! The layers are built here rather than committed, so that what is being
//! tested is visible in the test: a fixture whose contents nobody can see is a
//! fixture nobody can reason about when it fails.

use std::collections::BTreeMap;
use std::io::Write as _;

use atomos_archive::name::Refusal;
use atomos_archive::tar;
use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Gzip;
use atomos_oci::layer::{self, Allowance, Entry, Error, Kind};

/// One PAX record, prefixed by its own total length -- including the digits of
/// the length itself, so the number has to be found rather than computed.
fn pax_record(record: &str) -> String {
    let mut length = record.len() + 2;
    loop {
        let candidate = format!("{length} {record}");
        if candidate.len() == length {
            return candidate;
        }
        length = candidate.len();
    }
}

/// A header block written as it is, `..`, bytes that are not text and
/// flags no writer writes included: ustar's fields, `name`, `flag`, `size`,
/// `link` and `uid`, its checksum computed. A layer from somewhere else does
/// not ask atomos's writer.
fn raw_block(name: &[u8], flag: u8, size: u64, link: &[u8], uid: u64) -> [u8; 512] {
    let mut block = [0u8; 512];
    block[..name.len()].copy_from_slice(name);
    block[100..108].copy_from_slice(b"0000644\0");
    let uid = if uid < 1 << 21 {
        format!("{uid:07o}\0").into_bytes()
    } else {
        // GNU's base-256: a first byte of 0x80, then the number.
        let mut field = vec![0x80u8];
        field.extend_from_slice(&uid.to_be_bytes()[1..]);
        field
    };
    block[108..116].copy_from_slice(&uid);
    block[116..124].copy_from_slice(b"0000000\0");
    block[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    block[136..148].copy_from_slice(b"00000000000\0");
    block[156] = flag;
    block[157..157 + link.len()].copy_from_slice(link);
    block[257..265].copy_from_slice(b"ustar\x0000");
    block[148..156].fill(b' ');
    let sum: u32 = block.iter().map(|byte| u32::from(*byte)).sum();
    block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    block
}

/// A layer under construction: a tar, gzip-compressed at the end.
struct Layer(Vec<u8>);

impl Layer {
    fn new() -> Self {
        Self(Vec::new())
    }

    /// The member `header` says, with `contents`, written by atomos's
    /// writer.
    fn put(mut self, header: &tar::Header<'_>, contents: &[u8]) -> Self {
        let mut writer = tar::Writer::new(&mut self.0, tar::Format::Pax);
        writer
            .put(header, &mut &contents[..])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        self
    }

    /// A member written as it is, with `contents` padded to its block.
    fn raw(mut self, block: &[u8; 512], contents: &[u8]) -> Self {
        self.0.extend_from_slice(block);
        self.0.extend_from_slice(contents);
        self.0.resize(self.0.len().next_multiple_of(512), 0);
        self
    }

    fn file(self, path: &str, mode: u32, contents: &[u8]) -> Self {
        let header = tar::Header {
            mode,
            ..tar::Header::file(path.as_bytes(), contents.len() as u64)
        };
        self.put(&header, contents)
    }

    fn owned(self, path: &str, uid: u64, gid: u64) -> Self {
        let header = tar::Header {
            mode: 0o600,
            uid,
            gid,
            ..tar::Header::file(path.as_bytes(), 0)
        };
        self.put(&header, b"")
    }

    fn directory(self, path: &str, mode: u32) -> Self {
        let header = tar::Header {
            mode,
            ..tar::Header::directory(path.as_bytes())
        };
        self.put(&header, b"")
    }

    fn symlink(self, path: &str, target: &str) -> Self {
        self.put(
            &tar::Header::symlink(path.as_bytes(), target.as_bytes()),
            b"",
        )
    }

    fn hard_link(self, path: &str, target: &str) -> Self {
        self.put(
            &tar::Header::hard_link(path.as_bytes(), target.as_bytes()),
            b"",
        )
    }

    /// A PAX header of these records, which applies to the entry after it.
    fn pax(self, records: &[&str]) -> Self {
        let pax: String = records.iter().map(|record| pax_record(record)).collect();
        let block = raw_block(b"PaxHeaders/0", b'x', pax.len() as u64, b"", 0);
        self.raw(&block, pax.as_bytes())
    }

    /// A file with an extended attribute, which tar carries in a PAX header
    /// written in front of the entry it belongs to.
    fn with_xattr(self, path: &str, name: &str, value: &str) -> Self {
        // Two records: the attribute, and one of the many a real PAX header
        // also carries. The second is there because a reader that took every
        // record as an attribute would invent `mtime` and `path` ones.
        let record = format!("SCHILY.xattr.{name}={value}\n");
        self.pax(&[&record, "mtime=1700000000\n"])
            .file(path, 0o755, b"ELF")
    }

    fn device(self, path: &str, kind: tar::Kind) -> Self {
        let header = tar::Header {
            kind,
            mode: 0o666,
            ..tar::Header::file(path.as_bytes(), 0)
        };
        self.put(&header, b"")
    }

    /// The tar, ended by its two blocks of zeros.
    fn tar(mut self) -> Vec<u8> {
        self.0.extend_from_slice(&[0; 1024]);
        self.0
    }

    fn build(self) -> Vec<u8> {
        gzip(&self.tar())
    }
}

fn read(layer: &[u8]) -> Vec<Entry> {
    layer::read(layer, &mut Allowance::whole())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn present(entries: &[Entry], path: &str) -> atomos_oci::layer::Present {
    entries
        .iter()
        .find_map(|entry| match entry {
            Entry::Present(present) if present.path == path => Some(present.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("{path} is not in the layer: {entries:?}"))
}

#[test]
fn a_file_comes_back_with_its_contents_and_its_mode() {
    let entries = read(
        &Layer::new()
            .file("./etc/hostname", 0o644, b"base\n")
            .build(),
    );
    let file = present(&entries, "etc/hostname");
    assert_eq!(file.kind, Kind::File(b"base\n".to_vec()));
    assert_eq!(file.mode, 0o644);
}

#[test]
fn a_path_loses_the_leading_dot_slash_that_every_image_writes() {
    // Every builder writes `./etc/hostname`, and nothing downstream wants to
    // know that.
    let entries = read(&Layer::new().file("./etc/hostname", 0o644, b"x").build());
    assert_eq!(present(&entries, "etc/hostname").path, "etc/hostname");
}

#[test]
fn ownership_is_carried_rather_than_applied() {
    // The point of reading a layer as data: running unprivileged, nothing here
    // could give a file to root -- and the packer takes ownership as an
    // argument, so the image gets it anyway.
    let entries = read(&Layer::new().owned("./var/log/journal", 0, 106).build());
    let file = present(&entries, "var/log/journal");
    assert_eq!((file.uid, file.gid), (0, 106));
}

#[test]
fn directories_symlinks_and_hard_links_are_told_apart() {
    let entries = read(
        &Layer::new()
            .directory("./usr/bin", 0o755)
            .symlink("./bin", "usr/bin")
            .file("./usr/bin/perl", 0o755, b"#!")
            .hard_link("./usr/bin/perl5", "./usr/bin/perl")
            .build(),
    );
    assert_eq!(present(&entries, "usr/bin").kind, Kind::Directory);
    assert_eq!(
        present(&entries, "bin").kind,
        Kind::Symlink("usr/bin".to_owned())
    );
    assert_eq!(
        present(&entries, "usr/bin/perl5").kind,
        Kind::HardLink("usr/bin/perl".to_owned()),
        "a hard link names the file it is another name for, without the ./"
    );
}

#[test]
fn a_deletion_arrives_as_a_deletion_and_not_as_a_file() {
    // The marker is a convention of the image format. A file called
    // `.wh.hostname` in the result would be a file nobody asked for.
    let entries = read(&Layer::new().file("./etc/.wh.hostname", 0o644, b"").build());
    assert_eq!(
        entries,
        [Entry::Removed {
            path: "etc/hostname".to_owned()
        }]
    );
}

#[test]
fn an_emptied_directory_says_which_directory() {
    let entries = read(
        &Layer::new()
            .file("./var/cache/.wh..wh..opq", 0o644, b"")
            .build(),
    );
    assert_eq!(
        entries,
        [Entry::Emptied {
            path: "var/cache".to_owned()
        }]
    );
}

#[test]
fn a_deletion_at_the_top_of_the_image_has_no_directory_in_front_of_it() {
    let entries = read(&Layer::new().file("./.wh.oldfile", 0o644, b"").build());
    assert_eq!(
        entries,
        [Entry::Removed {
            path: "oldfile".to_owned()
        }]
    );
}

#[test]
fn the_order_of_a_layer_is_the_order_it_comes_back_in() {
    // Applying them in order is what makes a root filesystem; a set would be
    // a different image.
    let entries = read(
        &Layer::new()
            .file("./a", 0o644, b"1")
            .file("./b", 0o644, b"2")
            .file("./c", 0o644, b"3")
            .build(),
    );
    let paths: Vec<&str> = entries
        .iter()
        .map(|entry| match entry {
            Entry::Present(present) => present.path.as_str(),
            _ => panic!("all present"),
        })
        .collect();
    assert_eq!(paths, ["a", "b", "c"]);
}

#[test]
fn something_the_image_cannot_carry_is_refused_and_named() {
    // The build sandbox cannot create a device node and the packer cannot
    // describe one, so an image that shipped one would be taken quietly
    // missing it.
    // A GNU sparse file: no data, a size of a kilobyte, all of it a hole.
    let mut sparse = raw_block(b"./dev/thing", b'S', 0, b"", 0);
    sparse[257..265].copy_from_slice(b"ustar  \0");
    sparse[483..495].copy_from_slice(b"00000002000\0");
    sparse[148..156].fill(b' ');
    let sum: u32 = sparse.iter().map(|byte| u32::from(*byte)).sum();
    sparse[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    for (layer, expected) in [
        (
            Layer::new().device("./dev/thing", tar::Kind::CharacterDevice),
            "character device",
        ),
        (
            Layer::new().device("./dev/thing", tar::Kind::BlockDevice),
            "block device",
        ),
        (
            Layer::new().device("./dev/thing", tar::Kind::Fifo),
            "named pipe",
        ),
        (
            Layer::new().device("./dev/thing", tar::Kind::Contiguous),
            "kind of file atomos does not carry",
        ),
        (
            Layer::new().raw(&sparse, b""),
            "kind of file atomos does not carry",
        ),
    ] {
        let Err(error) = layer::read(&layer.build(), &mut Allowance::whole()) else {
            panic!("{expected} should be refused");
        };
        let Error::Unsupported { path, kind } = &error else {
            panic!("expected Unsupported, got {}", atomos_error::said(&error));
        };
        assert_eq!((path.as_str(), *kind), ("dev/thing", expected));
        assert!(
            error.to_string().contains("cannot describe it"),
            "{}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn bytes_that_are_not_a_layer_are_a_message_rather_than_a_panic() {
    // Not gzip at all -- a plain tar, a zstd layer -- is said as that, with
    // the bytes it starts with; gzip that breaks off is a malformed layer.
    for bytes in [&b""[..], b"not gzip at all", b"\x28\xb5\x2f\xfd"] {
        let Err(error) = layer::read(bytes, &mut Allowance::whole()) else {
            panic!("{bytes:?} is not a layer");
        };
        assert!(
            matches!(error, Error::NotGzip { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            error.to_string().contains("not gzip"),
            "{}",
            atomos_error::said(&error)
        );
    }
    let Err(error) = layer::read(&[0x1f, 0x8b, 0x08, 0x00], &mut Allowance::whole()) else {
        panic!("a gzip header and nothing else is not a layer");
    };
    assert!(
        matches!(error, Error::Malformed(_)),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn an_empty_layer_is_empty_rather_than_an_error() {
    // Images contain them: a layer whose whole content was metadata.
    assert_eq!(read(&Layer::new().build()), Vec::<Entry>::new());
}

fn gzip(tar: &[u8]) -> Vec<u8> {
    let mut encoder = Encoder::new(Encoding::Gzip(Gzip(6)), Vec::new()).expect("an encoder");
    encoder.write_all(tar).expect("compress");
    encoder.finish().expect("finish")
}

#[test]
fn a_name_that_is_not_text_is_refused_rather_than_changed() {
    // Read as text, `caf\xe9` would become `caf\u{FFFD}` -- and so would any
    // other name that differs only there, two files becoming one.
    for (name, flag, link) in [
        (&b"etc/caf\xe9"[..], b'0', &b""[..]),
        (b"etc/link", b'2', b"caf\xe9"),
    ] {
        let tar = Layer::new()
            .raw(&raw_block(name, flag, 0, link, 0), b"")
            .build();
        let Err(error) = layer::read(&tar, &mut Allowance::whole()) else {
            panic!("{} is not text", name.escape_ascii());
        };
        assert!(
            matches!(error, Error::NotText { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            error.to_string().contains("caf\\xe9"),
            "{}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_name_that_climbs_out_of_the_image_is_refused() {
    // The first package step writes the tree out onto the build machine, and
    // `..` there is the build machine.
    for (name, flag, link) in [
        ("../escaped", b'0', ""),
        ("etc/../../escaped", b'0', ""),
        ("usr/bin/sh", b'1', "../../etc/passwd"),
    ] {
        let block = raw_block(name.as_bytes(), flag, 0, link.as_bytes(), 0);
        let tar = Layer::new().raw(&block, b"").build();
        let Err(error) = layer::read(&tar, &mut Allowance::whole()) else {
            panic!("{name} -> {link:?} should be refused");
        };
        assert!(
            matches!(
                error,
                Error::Unsafe {
                    refusal: Refusal::Parent,
                    ..
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            atomos_error::said(&error).contains("a component is `..`"),
            "{}",
            atomos_error::said(&error)
        );
    }
    // Said as the layer wrote it, each byte past ASCII escaped once.
    let block = raw_block(b"../caf\xc3\xa9", b'0', 0, b"", 0);
    let tar = Layer::new().raw(&block, b"").build();
    let Err(error) = layer::read(&tar, &mut Allowance::whole()) else {
        panic!("../caf\\xc3\\xa9 should be refused");
    };
    assert!(
        atomos_error::said(&error)
            .starts_with(r#"the layer contains "../caf\xc3\xa9", which is no member's name"#),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn an_owner_past_what_an_owner_can_be_is_refused_rather_than_wrapped() {
    // Wrapped, 4294967296 is 0: a setuid file would be setuid root.
    let block = raw_block(b"usr/bin/thing", b'0', 0, b"", 1 << 32);
    let tar = Layer::new().raw(&block, b"").build();
    let Err(error) = layer::read(&tar, &mut Allowance::whole()) else {
        panic!("an owner of 2^32 should be refused");
    };
    assert!(
        matches!(&error, Error::Owner { path, id } if path == "usr/bin/thing" && *id == 1 << 32),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_layer_compressed_in_several_members_is_read_to_its_end() {
    // gzip allows several streams one after the other, and a reader that
    // stopped after the first would hand back part of the layer as all of it.
    let tar = Layer::new()
        .file("etc/one", 0o644, b"1")
        .file("etc/two", 0o644, b"2")
        .tar();
    let (first, rest) = tar.split_at(1024);
    let mut compressed = gzip(first);
    compressed.extend(gzip(rest));

    let entries = read(&compressed);
    present(&entries, "etc/one");
    present(&entries, "etc/two");
}

#[test]
fn a_global_header_is_refused_by_its_own_name() {
    let block = raw_block(b"pax_global_header", b'g', 0, b"", 0);
    let Err(error) = layer::read(
        &Layer::new().raw(&block, b"").build(),
        &mut Allowance::whole(),
    ) else {
        panic!("a global header is not applied, so it is refused");
    };
    assert!(
        error.to_string().contains("global PAX header"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn an_extended_attribute_survives_the_pax_header_it_travels_in() {
    // The capability on a binary is the case that matters: an image ships
    // them, and an image that dropped them would fail at runtime in a way
    // nothing in the build could explain.
    let entries = read(
        &Layer::new()
            .with_xattr("./usr/bin/ping", "security.capability", "cap-data")
            .build(),
    );
    let file = present(&entries, "usr/bin/ping");
    assert_eq!(
        file.xattrs.get("security.capability").map(Vec::as_slice),
        Some(&b"cap-data"[..])
    );
}

#[test]
fn a_file_without_attributes_carries_none_rather_than_an_empty_guess() {
    let entries = read(&Layer::new().file("./etc/hostname", 0o644, b"x").build());
    assert!(present(&entries, "etc/hostname").xattrs.is_empty());
}

// --- what an image is ---------------------------------------------------

/// The entries of a layer, built from a description rather than from a tar,
/// because flattening is about the entries and not about the format.
fn entries(items: &[(&str, &str)]) -> Vec<Entry> {
    items
        .iter()
        .map(|(path, what)| match *what {
            "removed" => Entry::Removed {
                path: (*path).to_owned(),
            },
            "emptied" => Entry::Emptied {
                path: (*path).to_owned(),
            },
            "dir" => Entry::Present(atomos_oci::layer::Present {
                path: (*path).to_owned(),
                kind: Kind::Directory,
                mode: 0o755,
                uid: 0,
                gid: 0,
                xattrs: BTreeMap::new(),
            }),
            contents => Entry::Present(atomos_oci::layer::Present {
                path: (*path).to_owned(),
                kind: Kind::File(contents.as_bytes().to_vec()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                xattrs: BTreeMap::new(),
            }),
        })
        .collect()
}

fn flatten(layers: &[&[(&str, &str)]]) -> Vec<String> {
    let layers: Vec<Vec<Entry>> = layers.iter().map(|items| entries(items)).collect();
    layer::flatten(layers).into_keys().collect()
}

#[test]
fn a_later_layer_replaces_what_an_earlier_one_put_there() {
    let layers: Vec<Vec<Entry>> = vec![
        entries(&[("etc/hostname", "base")]),
        entries(&[("etc/hostname", "ours")]),
    ];
    let tree = layer::flatten(layers);
    assert_eq!(
        tree["etc/hostname"].kind,
        Kind::File(b"ours".to_vec()),
        "the last layer wins, which is what makes an image an image"
    );
    assert_eq!(tree.len(), 1);
}

#[test]
fn a_deletion_takes_the_path_and_everything_under_it() {
    // A directory left half-removed is a tree nothing can reach. And only
    // what is *inside* it: the names that sort just before and just after
    // everything below `var/cache/` are other paths.
    let paths = flatten(&[
        &[
            ("var/cache", "dir"),
            ("var/cache/apt", "dir"),
            ("var/cache/apt/pkgcache.bin", "cached"),
            ("var/cache.d", "kept"),
            ("var/cache2", "kept"),
            ("etc/hostname", "base"),
        ],
        &[("var/cache", "removed")],
    ]);
    assert_eq!(paths, ["etc/hostname", "var/cache.d", "var/cache2"]);
}

#[test]
fn emptying_a_directory_keeps_the_directory() {
    // The marker says what was inside is gone, not that the directory is.
    let paths = flatten(&[
        &[
            ("var/log", "dir"),
            ("var/log/old.log", "old"),
            ("var/logrotate", "kept"),
        ],
        &[("var/log", "emptied")],
    ]);
    assert_eq!(
        paths,
        ["var/log", "var/logrotate"],
        "a prefix match on the name would have taken var/logrotate too"
    );
}

#[test]
fn a_path_put_back_after_a_deletion_is_there_again() {
    let paths = flatten(&[
        &[("etc/hostname", "base")],
        &[("etc/hostname", "removed")],
        &[("etc/hostname", "again")],
    ]);
    assert_eq!(paths, ["etc/hostname"]);
}

#[test]
fn deleting_something_that_was_never_there_is_not_an_error() {
    // Images contain these: a layer built from a Dockerfile that removed a
    // file an earlier build had, and no longer does.
    assert_eq!(
        flatten(&[&[("etc/nothing", "removed")]]),
        Vec::<String>::new()
    );
}

#[test]
fn no_layers_at_all_is_an_empty_filesystem() {
    assert!(layer::flatten(Vec::new()).is_empty());
}

#[test]
fn what_a_layer_recorded_about_a_path_survives_flattening() {
    // Ownership and attributes are the whole reason a layer is read as data.
    let mut present = atomos_oci::layer::Present {
        path: "usr/bin/ping".to_owned(),
        kind: Kind::File(b"ELF".to_vec()),
        mode: 0o755,
        uid: 0,
        gid: 106,
        xattrs: BTreeMap::new(),
    };
    present
        .xattrs
        .insert("security.capability".to_owned(), b"cap".to_vec());

    let tree = layer::flatten(vec![vec![Entry::Present(present.clone())]]);
    assert_eq!(tree["usr/bin/ping"], present);
}

#[test]
fn a_layer_can_empty_the_image_root_itself() {
    // `.wh..wh..opq` at the top, which is how an image starts over: everything
    // the base put there is gone, and what this layer adds is what is left.
    let paths = flatten(&[
        &[("etc/hostname", "base"), ("usr/bin/thing", "base")],
        &[("", "emptied"), ("etc/hostname", "ours")],
    ]);
    assert_eq!(paths, ["etc/hostname"]);
}

#[test]
fn a_layer_s_markers_reach_only_the_layers_below_it() {
    // What the image format says: a whiteout in a layer removes what lower
    // layers put there, never what the same layer adds -- whichever comes
    // first in the tar.
    let paths = flatten(&[
        &[("etc/old", "base"), ("etc", "dir")],
        &[
            ("etc/new", "ours"),
            ("etc", "emptied"),
            ("etc/gone", "removed"),
        ],
    ]);
    assert_eq!(paths, ["etc", "etc/new"]);
}

#[test]
fn a_file_where_a_directory_was_takes_its_contents_with_it() {
    let paths = flatten(&[
        &[
            ("opt/thing", "dir"),
            ("opt/thing/inside", "base"),
            ("opt/thing.d", "kept"),
            ("opt/thing2", "kept"),
        ],
        &[("opt/thing", "now a file")],
    ]);
    assert_eq!(paths, ["opt/thing", "opt/thing.d", "opt/thing2"]);
}

fn hard_link(path: &str, target: &str) -> Entry {
    Entry::Present(atomos_oci::layer::Present {
        path: path.to_owned(),
        kind: Kind::HardLink(target.to_owned()),
        mode: 0o644,
        uid: 0,
        gid: 0,
        xattrs: BTreeMap::new(),
    })
}

#[test]
fn a_hard_link_keeps_the_file_it_named_when_a_later_layer_changes_the_name() {
    // A hard link is another name for one file, not for whatever is at a
    // name: replacing or removing `bin/a` leaves `bin/b` and `bin/c` as they
    // were, still one file between them.
    let mut lower = entries(&[("bin/a", "old")]);
    lower.push(hard_link("bin/b", "bin/a"));
    lower.push(hard_link("bin/c", "bin/a"));

    let replaced = layer::flatten(vec![lower.clone(), entries(&[("bin/a", "new")])]);
    assert_eq!(replaced["bin/a"].kind, Kind::File(b"new".to_vec()));
    assert_eq!(replaced["bin/b"].kind, Kind::File(b"old".to_vec()));
    assert_eq!(replaced["bin/c"].kind, Kind::HardLink("bin/b".to_owned()));

    let removed = layer::flatten(vec![lower.clone(), entries(&[("bin/a", "removed")])]);
    assert!(!removed.contains_key("bin/a"));
    assert_eq!(removed["bin/b"].kind, Kind::File(b"old".to_vec()));
    // The file is the link's now, under the link's own name.
    assert_eq!(removed["bin/b"].path, "bin/b");

    // A directory a later layer only describes again -- its mode, say --
    // takes nothing below it, and a link into it from outside stays a link.
    let described = layer::flatten(vec![
        vec![
            entries(&[("bin/a", "old")]).remove(0),
            hard_link("lib/b", "bin/a"),
        ],
        entries(&[("bin", "dir")]),
    ]);
    assert_eq!(described["bin/a"].kind, Kind::File(b"old".to_vec()));
    assert_eq!(described["lib/b"].kind, Kind::HardLink("bin/a".to_owned()));

    // And a directory emptied above the file, with the link outside it.
    let emptied = layer::flatten(vec![
        vec![
            entries(&[("bin/a", "old")]).remove(0),
            hard_link("lib/b", "bin/a"),
        ],
        entries(&[("bin", "emptied")]),
    ]);
    assert!(!emptied.contains_key("bin/a"));
    assert_eq!(emptied["lib/b"].kind, Kind::File(b"old".to_vec()));

    // A link to nothing stays one, for the tree to refuse by name.
    let dangling = layer::flatten(vec![
        vec![hard_link("bin/b", "bin/missing")],
        entries(&[("bin/missing", "removed")]),
    ]);
    assert_eq!(
        dangling["bin/b"].kind,
        Kind::HardLink("bin/missing".to_owned())
    );
}

#[test]
fn the_entry_for_the_image_root_is_not_something_to_create() {
    // Every builder writes `./` as the first entry of a layer. A filesystem
    // has a root before anything is put in it, and a consumer handed a path of
    // "" has nothing useful to do with it.
    let entries = read(
        &Layer::new()
            .directory("./", 0o755)
            .file("./etc/hostname", 0o644, b"x")
            .build(),
    );
    assert_eq!(entries.len(), 1, "only the file: {entries:?}");
    assert_eq!(present(&entries, "etc/hostname").mode, 0o644);
}

#[test]
fn what_a_pax_record_says_of_a_link_or_an_owner_is_what_the_entry_is() {
    use atomos_oci::layer::Kind;
    // Go's archive/tar, which Docker writes layers with, puts a link target
    // longer than a hundred bytes in a PAX `linkpath` and the first hundred
    // in the header; an owner past the header's reach in `uid` and `gid`,
    // and zero in the header.
    let long = format!("/usr/lib/{}", "x".repeat(121));
    let layer = Layer::new()
        .file("usr/lib/target", 0o644, b"x")
        .pax(&[&format!("linkpath={long}\n")])
        .symlink("lib/link", &long[..100])
        .pax(&["linkpath=usr/lib/target\n"])
        .hard_link("lib/second", "usr/lib/targ")
        .pax(&["uid=3000000\n", "gid=3000001\n"])
        .file("srv/owned", 0o644, b"x")
        .build();
    let entries = read(&layer);
    assert_eq!(present(&entries, "lib/link").kind, Kind::Symlink(long));
    assert_eq!(
        present(&entries, "lib/second").kind,
        Kind::HardLink("usr/lib/target".to_owned())
    );
    let owned = present(&entries, "srv/owned");
    assert_eq!((owned.uid, owned.gid), (3_000_000, 3_000_001));

    // And an owner that is no number is refused, not taken as the header's
    // zero -- root.
    let unreadable = Layer::new()
        .pax(&["uid=lots\n"])
        .file("srv/owned", 0o644, b"x")
        .build();
    assert!(
        layer::read(&unreadable, &mut Allowance::whole()).is_err(),
        "an owner that is no number"
    );
}

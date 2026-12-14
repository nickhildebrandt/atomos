// SPDX-License-Identifier: Apache-2.0

//! Reading a layer.
//!
//! The layers are built here rather than committed, so that what is being
//! tested is visible in the test: a fixture whose contents nobody can see is a
//! fixture nobody can reason about when it fails.

use std::collections::BTreeMap;
use std::io::Write as _;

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

/// A layer under construction: a tar, gzip-compressed at the end.
struct Layer(tar::Builder<Vec<u8>>);

impl Layer {
    fn new() -> Self {
        Self(tar::Builder::new(Vec::new()))
    }

    fn file(mut self, path: &str, mode: u32, contents: &[u8]) -> Self {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(mode);
        header.set_size(contents.len() as u64);
        header.set_uid(0);
        header.set_gid(0);
        header.set_cksum();
        self.0
            .append_data(&mut header, path, contents)
            .expect("append");
        self
    }

    fn owned(mut self, path: &str, uid: u64, gid: u64) -> Self {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(0o600);
        header.set_size(0);
        header.set_uid(uid);
        header.set_gid(gid);
        header.set_cksum();
        self.0
            .append_data(&mut header, path, &[][..])
            .expect("append");
        self
    }

    fn directory(mut self, path: &str, mode: u32) -> Self {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_mode(mode);
        header.set_size(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_cksum();
        self.0
            .append_data(&mut header, path, &[][..])
            .expect("append");
        self
    }

    fn symlink(mut self, path: &str, target: &str) -> Self {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_mode(0o777);
        header.set_size(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_link_name(target).expect("link name");
        header.set_cksum();
        self.0
            .append_data(&mut header, path, &[][..])
            .expect("append");
        self
    }

    fn hard_link(mut self, path: &str, target: &str) -> Self {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Link);
        header.set_mode(0o644);
        header.set_size(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_link_name(target).expect("link name");
        header.set_cksum();
        self.0
            .append_data(&mut header, path, &[][..])
            .expect("append");
        self
    }

    /// A PAX header of these records, which applies to the entry after it.
    fn pax(mut self, records: &[&str]) -> Self {
        let pax: String = records.iter().map(|record| pax_record(record)).collect();
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::XHeader);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_size(pax.len() as u64);
        header.set_cksum();
        self.0
            .append_data(&mut header, "PaxHeaders/0", pax.as_bytes())
            .expect("append");
        self
    }

    /// A file with an extended attribute, which tar carries in a PAX header
    /// written in front of the entry it belongs to.
    fn with_xattr(mut self, path: &str, name: &str, value: &str) -> Self {
        // Two records: the attribute, and one of the many a real PAX header
        // also carries. The second is there because a reader that took every
        // record as an attribute would invent `mtime` and `path` ones.
        let record = format!("SCHILY.xattr.{name}={value}\n");
        // A PAX record is prefixed by its own total length, including the
        // digits of the length itself -- so the number has to be found rather
        // than computed in one step.
        let pax = format!(
            "{}{}",
            pax_record(&record),
            pax_record("mtime=1700000000\n")
        );

        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::XHeader);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_size(pax.len() as u64);
        header.set_cksum();
        self.0
            .append_data(&mut header, "PaxHeaders/0", pax.as_bytes())
            .expect("append");

        self.file(path, 0o755, b"ELF")
    }

    fn device(mut self, path: &str, entry_type: tar::EntryType) -> Self {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(entry_type);
        header.set_mode(0o666);
        header.set_size(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_cksum();
        self.0
            .append_data(&mut header, path, &[][..])
            .expect("append");
        self
    }

    fn build(self) -> Vec<u8> {
        let tar = self.0.into_inner().expect("finish the tar");
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&tar).expect("compress");
        encoder.finish().expect("finish")
    }
}

fn read(layer: &[u8]) -> Vec<Entry> {
    layer::read(layer, &mut Allowance::whole())
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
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
    // describe one, so a base image that shipped one would produce an image
    // quietly missing it.
    for (entry_type, expected) in [
        (tar::EntryType::Char, "character device"),
        (tar::EntryType::Block, "block device"),
        (tar::EntryType::Fifo, "named pipe"),
        (
            tar::EntryType::Continuous,
            "kind of file atomos does not carry",
        ),
    ] {
        let Err(error) = layer::read(
            &Layer::new().device("./dev/thing", entry_type).build(),
            &mut Allowance::whole(),
        ) else {
            panic!("{expected} should be refused");
        };
        let Error::Unsupported { path, kind } = &error else {
            panic!("expected Unsupported, got {}", atomos_journal::said(&error));
        };
        assert_eq!((path.as_str(), *kind), ("dev/thing", expected));
        assert!(
            error.to_string().contains("cannot describe it"),
            "{}",
            atomos_journal::said(&error)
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
            atomos_journal::said(&error)
        );
        assert!(
            error.to_string().contains("not gzip"),
            "{}",
            atomos_journal::said(&error)
        );
    }
    let Err(error) = layer::read(&[0x1f, 0x8b, 0x08, 0x00], &mut Allowance::whole()) else {
        panic!("a gzip header and nothing else is not a layer");
    };
    assert!(
        matches!(error, Error::Malformed(_)),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn an_empty_layer_is_empty_rather_than_an_error() {
    // Images contain them: a layer whose whole content was metadata.
    assert_eq!(read(&Layer::new().build()), Vec::<Entry>::new());
}

/// A tar entry whose name is written into the header as it is, `..` and
/// all: the tar library refuses to write one, and a layer from somewhere
/// else does not ask it.
fn raw_entry(name: &str, kind: tar::EntryType, link: &str, uid: u64) -> Vec<u8> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(kind);
    header.set_mode(0o644);
    header.set_size(0);
    header.set_uid(uid);
    header.set_gid(0);
    let bytes = header.as_mut_bytes();
    bytes[..name.len()].copy_from_slice(name.as_bytes());
    bytes[157..157 + link.len()].copy_from_slice(link.as_bytes());
    header.set_cksum();
    header.as_bytes().to_vec()
}

fn gzip(tar: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(tar).expect("compress");
    encoder.finish().expect("finish")
}

#[test]
fn a_name_that_is_not_text_is_refused_rather_than_changed() {
    // Read as text, `caf\xe9` would become `caf\u{FFFD}` -- and so would any
    // other name that differs only there, two files becoming one.
    for (name, kind, link) in [
        (&b"etc/caf\xe9"[..], tar::EntryType::Regular, &b""[..]),
        (b"etc/link", tar::EntryType::Symlink, b"caf\xe9"),
    ] {
        let mut tar = raw_entry("", kind, "", 0);
        tar[..name.len()].copy_from_slice(name);
        tar[157..157 + link.len()].copy_from_slice(link);
        let mut header = tar::Header::new_gnu();
        header.as_mut_bytes().copy_from_slice(&tar[..512]);
        header.set_cksum();
        let mut tar = header.as_bytes().to_vec();
        tar.extend_from_slice(&[0; 1024]);
        let Err(error) = layer::read(&gzip(&tar), &mut Allowance::whole()) else {
            panic!("{} is not text", name.escape_ascii());
        };
        assert!(
            matches!(error, Error::NotText { .. }),
            "{}",
            atomos_journal::said(&error)
        );
        assert!(
            error.to_string().contains("caf\\xe9"),
            "{}",
            atomos_journal::said(&error)
        );
    }
}

#[test]
fn a_name_that_climbs_out_of_the_image_is_refused() {
    // The first package step writes the tree out onto the build machine, and
    // `..` there is the build machine.
    for (name, kind, link) in [
        ("../escaped", tar::EntryType::Regular, ""),
        ("etc/../../escaped", tar::EntryType::Regular, ""),
        ("usr/bin/sh", tar::EntryType::Link, "../../etc/passwd"),
    ] {
        let mut tar = raw_entry(name, kind, link, 0);
        tar.extend_from_slice(&[0; 1024]);
        let Err(error) = layer::read(&gzip(&tar), &mut Allowance::whole()) else {
            panic!("{name} -> {link:?} should be refused");
        };
        assert!(
            matches!(error, Error::Unsafe { .. }),
            "{}",
            atomos_journal::said(&error)
        );
        assert!(
            error.to_string().contains("`..`"),
            "{}",
            atomos_journal::said(&error)
        );
    }
}

#[test]
fn an_owner_past_what_an_owner_can_be_is_refused_rather_than_wrapped() {
    // Wrapped, 4294967296 is 0: a setuid file would be setuid root.
    let mut tar = raw_entry("usr/bin/thing", tar::EntryType::Regular, "", 1 << 32);
    tar.extend_from_slice(&[0; 1024]);
    let Err(error) = layer::read(&gzip(&tar), &mut Allowance::whole()) else {
        panic!("an owner of 2^32 should be refused");
    };
    assert!(
        matches!(&error, Error::Owner { path, id } if path == "usr/bin/thing" && *id == 1 << 32),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn a_layer_compressed_in_several_members_is_read_to_its_end() {
    // gzip allows several streams one after the other, and a reader that
    // stopped after the first would hand back part of the layer as all of it.
    let tar = Layer::new()
        .file("etc/one", 0o644, b"1")
        .file("etc/two", 0o644, b"2")
        .0
        .into_inner()
        .expect("finish the tar");
    let (first, rest) = tar.split_at(1024);
    let mut compressed = gzip(first);
    compressed.extend(gzip(rest));

    let entries = read(&compressed);
    present(&entries, "etc/one");
    present(&entries, "etc/two");
}

#[test]
fn a_global_header_is_refused_by_its_own_name() {
    let mut header = tar::Header::new_ustar();
    header.set_entry_type(tar::EntryType::XGlobalHeader);
    header.set_mode(0o644);
    header.set_size(0);
    header.set_cksum();
    let mut builder = tar::Builder::new(Vec::new());
    builder
        .append_data(&mut header, "pax_global_header", &[][..])
        .expect("append");
    let Err(error) = layer::read(
        &gzip(&builder.into_inner().expect("finish")),
        &mut Allowance::whole(),
    ) else {
        panic!("a global header is not applied, so it is refused");
    };
    assert!(
        error.to_string().contains("global PAX header"),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn an_extended_attribute_survives_the_pax_header_it_travels_in() {
    // The capability on a binary is the case that matters: a base image ships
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

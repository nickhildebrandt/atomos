// SPDX-License-Identifier: Apache-2.0

//! A pack of one object, through the crate's public surface: GitHub's
//! recorded answer of noto-emoji's `2D/fonts` tree read and walked; packs
//! of a blob, a tree and a commit written by the tests' own writer of the
//! format and read back; each way a pack is not one object refused, naming
//! why; and, for any bytes and any split of the stream into reads, what
//! the writer writes read back as it was written.

use std::io::{self, Read, Write};

use atomos_archive_encoder::compressed;
use atomos_archive_methods::Zlib;
use atomos_cryptography::digest::{GitHashing, git_object_name};
use atomos_git_object::object::{self, Mode};
use atomos_git_object::pack::{self, Unpacked, answer_most};
use atomos_git_object::{Error, Kind, ObjectName, answer, line};
use proptest::collection;
use proptest::prelude::{any, prop_assert_eq, proptest};

/// GitHub's answer to a fetch of noto-emoji's `2D/fonts` tree at the tag
/// `v2026-09-24-unicode18_0`, with `filter tree:0`, recorded on
/// 2026-12-31 by curl on a build machine: a pack of the one tree, as
/// `git verify-pack` read it.
const RECORDED: &[u8] = include_bytes!("fixtures/github/noto-emoji-2D-fonts.answer");

/// The tree's name, as Git named it.
const FONTS_TREE: &str = "85c5b58c4f0e3f2109a6eb159d75411fe09343e1";

/// `Noto-COLRv1.ttf`'s blob in it, as Git named it.
const COLR_BLOB: &str = "d1c82373d26e6949d81bbaefa4323f1e19f77262";

/// The number a pack's object header gives `kind`.
fn code(kind: Kind) -> u8 {
    match kind {
        Kind::Commit => 1,
        Kind::Tree => 2,
        Kind::Blob => 3,
        Kind::Tag => 4,
    }
}

/// An object header of the kind numbered `code` and `size` bytes.
fn header(code: u8, size: u64) -> Vec<u8> {
    let mut written = vec![(code << 4) | u8::try_from(size & 0x0f).expect("four bits")];
    let mut rest = size >> 4;
    while rest > 0 {
        *written.last_mut().expect("a byte") |= 0x80;
        written.push(u8::try_from(rest & 0x7f).expect("seven bits"));
        rest >>= 7;
    }
    written
}

/// A pack of `count` objects as written, whose body is `body`, closed by
/// its trailer.
fn closed(version: u32, count: u32, body: &[u8]) -> Vec<u8> {
    let mut written = b"PACK".to_vec();
    written.extend_from_slice(&version.to_be_bytes());
    written.extend_from_slice(&count.to_be_bytes());
    written.extend_from_slice(body);
    let mut trailer = GitHashing::pack();
    trailer.update(&written);
    written.extend_from_slice(&trailer.finish());
    written
}

/// The pack of one object of `kind` holding `content`, and its name.
fn one(kind: Kind, content: &[u8]) -> (Vec<u8>, ObjectName) {
    let mut body = header(code(kind), content.len() as u64);
    body.extend(compressed(Zlib(6), content).expect("zlib"));
    let mut named = format!("{} {}\0", kind.word(), content.len()).into_bytes();
    named.extend_from_slice(content);
    (
        closed(2, 1, &body),
        ObjectName::new(git_object_name(&named)),
    )
}

/// A tree of `entries`, each its mode, its name and its object, as Git
/// writes one.
fn tree(entries: &[(&str, &str, ObjectName)]) -> Vec<u8> {
    let mut written = Vec::new();
    for (mode, name, object) in entries {
        written.extend_from_slice(format!("{mode} {name}\0").as_bytes());
        written.extend_from_slice(object.bytes());
    }
    written
}

/// `pack` read as `wanted`, of at most `most` bytes: what it is read as
/// and what was written, or why it was refused.
fn unpacked(pack: &[u8], wanted: &ObjectName, most: u64) -> Result<(Unpacked, Vec<u8>), Error> {
    let mut written = Vec::new();
    pack::read(pack, wanted, most, &mut written).map(|read| (read, written))
}

/// What reading `pack` as `wanted` is refused for.
fn refusal(pack: &[u8], wanted: &ObjectName, most: u64) -> String {
    match unpacked(pack, wanted, most) {
        Ok((read, _)) => panic!("read as {read:?}"),
        Err(error) => error.to_string(),
    }
}

/// A reader that hands `bytes` out in pieces of the sizes `splits` names
/// in turn -- one byte at least, the last size again once they are spent.
struct Pieces<'a> {
    bytes: &'a [u8],
    splits: &'a [usize],
    turn: usize,
}

impl Read for Pieces<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, io::Error> {
        let split = self
            .splits
            .get(self.turn)
            .or(self.splits.last())
            .copied()
            .unwrap_or(1)
            .max(1);
        self.turn += 1;
        let taken = split.min(buffer.len()).min(self.bytes.len());
        buffer[..taken].copy_from_slice(&self.bytes[..taken]);
        self.bytes = &self.bytes[taken..];
        Ok(taken)
    }
}

/// A writer that refuses every byte.
struct Full;

impl Write for Full {
    fn write(&mut self, _: &[u8]) -> Result<usize, io::Error> {
        Err(io::Error::new(
            io::ErrorKind::StorageFull,
            "the disk is full",
        ))
    }

    fn flush(&mut self) -> Result<(), io::Error> {
        Ok(())
    }
}

/// A reader that fails at once, as a connection that broke.
struct Broken;

impl Read for Broken {
    fn read(&mut self, _: &mut [u8]) -> Result<usize, io::Error> {
        Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "reset by the peer",
        ))
    }
}

/// Verifies: REQ-BUILD-797, REQ-BUILD-796. Technique: partition. Oracle: reference.
///
/// GitHub's recorded answer of one tree: its pack read out of its side
/// band, the one tree written, its name recomputed as Git's, and the
/// path's next object found in it -- `Noto-COLRv1.ttf`'s blob, a file.
#[test]
fn github_s_recorded_tree_is_read_and_walked() {
    let wanted = ObjectName::read(FONTS_TREE).expect("a name");
    let mut section = answer::packfile(RECORDED).expect("its sections");
    let mut tree = Vec::new();
    let read = pack::read(&mut section, &wanted, 1 << 20, &mut tree).expect("the one tree");
    section.ended().expect("nothing after the pack");
    assert_eq!(
        read,
        Unpacked {
            kind: Kind::Tree,
            size: 462
        }
    );
    assert_eq!(
        object::entry(&tree, b"Noto-COLRv1.ttf").expect("a tree"),
        Some((Mode::File, ObjectName::read(COLR_BLOB).expect("a name")))
    );
    assert_eq!(object::entry(&tree, b"Noto-COLRv1").expect("a tree"), None);
    assert_eq!(
        object::entry(&tree, b"LICENSE")
            .expect("a tree")
            .map(|(mode, _)| mode),
        Some(Mode::File)
    );
    // Held to another name, the same answer is refused naming both.
    let other = ObjectName::read(COLR_BLOB).expect("a name");
    let section = answer::packfile(RECORDED).expect("its sections");
    assert_eq!(
        pack::read(section, &other, 1 << 20, &mut Vec::new())
            .expect_err("another object")
            .to_string(),
        format!("the pack holds the tree {FONTS_TREE}, where {COLR_BLOB} was wanted")
    );
}

/// `2D/fonts` of noto-emoji at the tag `v2026-09-24-unicode18_0`, as
/// `git ls-tree` listed it on 2026-12-31: each file's name and its blob.
const FONTS_LISTED: [(&str, &str); 9] = [
    ("LICENSE", "d952d62c065f3f35fb83a173496e90b21525aef3"),
    (
        "Noto-COLRv1-emojicompat.ttf",
        "4c5783c57363bb02f84f33953c6118279e7334e3",
    ),
    (
        "Noto-COLRv1-noflags.ttf",
        "a88cf77a3b73f883f5c9e860ddc9de5f5de32cf0",
    ),
    (
        "Noto-COLRv1.ttf",
        "d1c82373d26e6949d81bbaefa4323f1e19f77262",
    ),
    (
        "NotoColorEmoji-emojicompat.ttf",
        "03c889f78450a1bef9e6fc92e99969a57669fc47",
    ),
    (
        "NotoColorEmoji-flagsonly.ttf",
        "dab0c5a031d93b85450f298e437edcca463508e8",
    ),
    (
        "NotoColorEmoji-noflags.ttf",
        "bdbebfd2dfd1c0218b7684c92d99b5d9ff78f96a",
    ),
    (
        "NotoColorEmoji.ttf",
        "e605743d05f261634f0b3f68a439d9b557d8f335",
    ),
    (
        "NotoColorEmoji_WindowsCompatible.ttf",
        "a8a20c176af79a98e73a9c7b62aaa71eb88a5b14",
    ),
];

/// Verifies: REQ-BUILD-797. Technique: partition. Oracle: reference.
///
/// Git's trees as Git names them: `2D/fonts` of noto-emoji written from
/// its files is the tree Git named; a tree of nested directories, a file
/// and a directory whose names order apart only by the directory's `/`,
/// is the one its entries written by hand name; and every mode a tree
/// writes reads back as itself.
#[test]
fn a_tree_is_written_and_named_as_git_names_it() {
    let listed: Vec<(&[u8], Mode, ObjectName)> = FONTS_LISTED
        .iter()
        .map(|(name, blob)| {
            (
                name.as_bytes(),
                Mode::File,
                ObjectName::read(blob).expect("a name"),
            )
        })
        .collect();
    assert_eq!(
        object::tree(listed).to_string(),
        FONTS_TREE,
        "the tree Git named"
    );
    let blob = object::named(Kind::Blob, b"a face\n");
    let link = object::named(Kind::Blob, b"a-b");
    let entries = |written: &[(&str, &str, ObjectName)]| object::named(Kind::Tree, &tree(written));
    let fonts = entries(&[("100755", "run", blob)]);
    let two = entries(&[("40000", "fonts", fonts)]);
    let a = entries(&[("120000", "link", link)]);
    let root = entries(&[
        ("40000", "2D", two),
        ("100644", "a-b", blob),
        ("40000", "a", a),
    ]);
    assert_eq!(
        object::tree([
            (b"a/link".as_slice(), Mode::Link, link),
            (b"a-b".as_slice(), Mode::File, blob),
            (b"2D/fonts/run".as_slice(), Mode::Executable, blob),
        ]),
        root
    );
    for mode in [
        Mode::Tree,
        Mode::File,
        Mode::Executable,
        Mode::Link,
        Mode::Submodule,
    ] {
        let mut written = mode.octal().to_vec();
        written.extend_from_slice(b" entry\0");
        written.extend_from_slice(blob.bytes());
        assert_eq!(
            object::entry(&written, b"entry").expect("a tree"),
            Some((mode, blob))
        );
    }
}

/// Verifies: REQ-BUILD-797. Technique: partition. Oracle: specification.
///
/// A pack of one blob, one tree and one commit -- each kind, at sizes
/// across the header's first byte and its continuations -- read and written
/// whole; the commit's tree and the tree's entries read as Git writes them.
#[test]
fn a_pack_of_one_blob_tree_or_commit_is_read_whole() {
    for size in [0_usize, 1, 15, 16, 2047, 2048, 300_000] {
        let content: Vec<u8> = (0..size)
            .map(|at| u8::try_from(at % 251).expect("below 251"))
            .collect();
        let (pack, name) = one(Kind::Blob, &content);
        let (read, written) = unpacked(&pack, &name, size as u64).expect("one blob");
        assert_eq!(
            read,
            Unpacked {
                kind: Kind::Blob,
                size: size as u64
            }
        );
        assert_eq!(written, content);
    }
    let (_, blob) = one(Kind::Blob, b"a face\n");
    let (_, inner) = one(Kind::Tree, b"");
    let listed = tree(&[
        ("100644", "LICENSE", blob),
        ("100664", "OLD", blob),
        ("100755", "run", blob),
        ("120000", "link", blob),
        ("160000", "module", blob),
        ("40000", "fonts", inner),
    ]);
    let (pack, name) = one(Kind::Tree, &listed);
    let (read, written) = unpacked(&pack, &name, 1 << 10).expect("one tree");
    assert_eq!(read.kind, Kind::Tree);
    for (entry, mode) in [
        ("LICENSE", Mode::File),
        ("OLD", Mode::File),
        ("run", Mode::Executable),
        ("link", Mode::Link),
        ("module", Mode::Submodule),
        ("fonts", Mode::Tree),
    ] {
        assert_eq!(
            object::entry(&written, entry.as_bytes())
                .expect("a tree")
                .map(|(found, _)| found),
            Some(mode),
            "{entry}"
        );
    }
    let commit = format!("tree {name}\nparent {blob}\n\nwhy\n");
    let (pack, commit_name) = one(Kind::Commit, commit.as_bytes());
    let (read, written) = unpacked(&pack, &commit_name, 1 << 10).expect("one commit");
    assert_eq!(read.kind, Kind::Commit);
    assert_eq!(object::tree_of(&written).expect("its tree"), name);
    let (pack, tag) = one(Kind::Tag, format!("object {commit_name}\n").as_bytes());
    assert_eq!(
        unpacked(&pack, &tag, 1 << 10).expect("one tag").0.kind,
        Kind::Tag
    );
    assert_eq!(
        [Kind::Commit, Kind::Tree, Kind::Blob, Kind::Tag].map(Kind::word),
        ["commit", "tree", "blob", "tag"]
    );
}

/// Verifies: REQ-BUILD-797. Technique: boundary, partition. Oracle: specification.
///
/// Every way a pack is not the one object wanted is refused, naming why:
/// no `PACK`, another version, a second object, a delta, a kind no object
/// has, an object past `most` -- before a byte of it is inflated -- and one
/// that inflates past its size at the byte past it or ends short of it,
/// and bytes between it and the trailer.
#[test]
fn every_pack_that_is_not_the_one_object_is_refused_naming_why() {
    let content = b"one object".to_vec();
    let (pack, name) = one(Kind::Blob, &content);
    let compressed_content = compressed(Zlib(6), &content).expect("zlib");
    let body = |code: u8, size: u64, stream: &[u8]| {
        let mut body = header(code, size);
        body.extend_from_slice(stream);
        body
    };
    let mut not_a_pack = pack.clone();
    not_a_pack[0] = b'K';
    assert_eq!(
        refusal(&not_a_pack, &name, 64),
        "the pack does not begin with PACK"
    );
    assert_eq!(
        refusal(&closed(3, 1, &body(3, 10, &compressed_content)), &name, 64),
        "a pack of version 3, where version 2 is read"
    );
    let two = [
        body(3, 10, &compressed_content),
        body(3, 10, &compressed_content),
    ]
    .concat();
    assert_eq!(
        refusal(&closed(2, 2, &two), &name, 64),
        "a pack of 2 objects, where one object was wanted"
    );
    assert_eq!(
        refusal(&closed(2, 1, &two), &name, 64),
        "bytes follow the object before the pack's trailer"
    );
    for delta in [6, 7] {
        assert_eq!(
            refusal(
                &closed(2, 1, &body(delta, 10, &compressed_content)),
                &name,
                64
            ),
            "the pack's object is a delta, and a pack of one object holds nothing it can be one of"
        );
    }
    for code in [0, 5] {
        assert_eq!(
            refusal(
                &closed(2, 1, &body(code, 10, &compressed_content)),
                &name,
                64
            ),
            format!("the pack's object is of the kind {code}, which no object has")
        );
    }
    // The largest size there is, in ten bytes: read, then held to `most`.
    let mut largest = vec![0xbf];
    largest.extend([0xff; 8]);
    largest.push(0x0f);
    assert_eq!(
        refusal(&closed(2, 1, &largest), &name, 64),
        format!(
            "the pack's object is {} bytes, more than the 64 taken",
            u64::MAX
        )
    );
    assert_eq!(
        refusal(&pack, &name, 9),
        "the pack's object is 10 bytes, more than the 9 taken"
    );
    unpacked(&pack, &name, 10).expect("an object of exactly the most");
    assert_eq!(
        refusal(&closed(2, 1, &body(3, 9, &compressed_content)), &name, 64),
        "the object's zlib stream does not inflate to the 9 bytes its header says"
    );
    let mut past = Vec::new();
    let error = pack::read(
        closed(2, 1, &body(3, 9, &compressed_content)).as_slice(),
        &name,
        64,
        &mut past,
    )
    .expect_err("past its size");
    assert_eq!(past, b"one objec", "no byte past the size is written");
    assert!(matches!(
        error,
        Error::Inflated {
            why: atomos_archive_decoder::Error::Expanded { limit: 9, .. },
            ..
        }
    ));
    assert_eq!(
        refusal(&closed(2, 1, &body(3, 11, &compressed_content)), &name, 64),
        "the object's zlib stream ends after 10 of the 11 bytes its header says"
    );
    let broken = &compressed_content[..compressed_content.len() - 3];
    assert_eq!(
        refusal(&closed(2, 1, &body(3, 10, broken)), &name, 64),
        "the object's zlib stream does not inflate to the 10 bytes its header says"
    );
}

/// Verifies: REQ-BUILD-797. Technique: boundary, fault-injection. Oracle: specification.
///
/// A pack damaged or cut is refused, naming why: a size past 64 bits, a
/// trailer that differs, a pack cut short anywhere -- the trailer held
/// back from the inflater --, a writer that refuses, a reading that fails,
/// and the host's refusal on side band 3 in the middle of the pack.
#[test]
fn a_pack_damaged_cut_or_unwritable_is_refused_naming_why() {
    let (pack, name) = one(Kind::Blob, b"one object");
    let mut endless = vec![0xbf];
    endless.extend([0xff; 9]);
    endless.push(0x01);
    assert_eq!(
        refusal(&closed(2, 1, &endless), &name, u64::MAX),
        "the pack's object names a size past 64 bits"
    );
    let mut differs = pack.clone();
    let last = differs.len() - 1;
    differs[last] ^= 1;
    let why = refusal(&differs, &name, 64);
    assert!(
        why.starts_with("the pack's trailer is ") && why.contains(", and its bytes' SHA-1 is "),
        "{why}"
    );
    let mut cut = pack.clone();
    cut.truncate(pack.len() - 1);
    assert_eq!(
        refusal(&cut, &name, 64),
        "the object's zlib stream does not inflate to the 10 bytes its header says"
    );
    // The trailer is held back from the inflater: a pack cut anywhere
    // leaves what comes before the trailer short.
    assert_eq!(
        refusal(&pack[..31], &name, 64),
        "the answer ends inside the pack's header"
    );
    assert_eq!(
        refusal(&pack[..32], &name, 64),
        "the answer ends inside the object's header"
    );
    assert_eq!(
        refusal(&pack[..37], &name, 64),
        "the object's zlib stream does not inflate to the 10 bytes its header says"
    );
    let mut short_trailer = pack[..pack.len() - 20].to_vec();
    short_trailer.extend_from_slice(&[0; 19]);
    assert_eq!(
        refusal(&short_trailer, &name, 64),
        "the object's zlib stream does not inflate to the 10 bytes its header says"
    );
    // A byte between the object's stream and the trailer, handed one byte
    // a read: the inflater stops at its stream's end, and the byte is
    // found after it.
    let mut between = pack[..pack.len() - 20].to_vec();
    between.push(0);
    between.extend_from_slice(&pack[pack.len() - 20..]);
    for splits in [&[1][..], &[4096][..]] {
        let reading = Pieces {
            bytes: &between,
            splits,
            turn: 0,
        };
        let error = pack::read(reading, &name, 64, &mut Vec::new()).expect_err("refused");
        assert_eq!(
            error.to_string(),
            "bytes follow the object before the pack's trailer",
            "{splits:?}"
        );
    }
    let error = pack::read(pack.as_slice(), &name, 64, &mut Full).expect_err("refused");
    assert_eq!(error.to_string(), "the object could not be written");
    let error = pack::read(Broken, &name, 64, &mut Vec::new()).expect_err("refused");
    assert_eq!(error.to_string(), "the answer could not be read");
    let mut after_header = pack[..12 + header(3, 10).len()].to_vec();
    after_header.extend_from_slice(&[0; 40]);
    let reading = after_header.as_slice().chain(Broken);
    let error = pack::read(reading, &name, 64, &mut Vec::new()).expect_err("refused");
    assert_eq!(
        error.to_string(),
        "the object's zlib stream does not inflate to the 10 bytes its header says"
    );
    let mut stream_then_broken = pack[..pack.len() - 20].to_vec();
    stream_then_broken.truncate(stream_then_broken.len() - 2);
    let reading = stream_then_broken.as_slice().chain(Broken);
    let error = pack::read(reading, &name, 64, &mut Vec::new()).expect_err("refused");
    assert_eq!(error.to_string(), "the answer could not be read");
    // The host's refusal on side band 3, in the middle of the pack.
    let mut answer = Vec::new();
    line::write(&mut answer, b"packfile\n").expect("a line");
    let mut piece = vec![1];
    piece.extend_from_slice(&pack[..20]);
    line::write(&mut answer, &piece).expect("a piece");
    line::write(&mut answer, b"\x03pack-objects died\n").expect("a refusal");
    answer.extend_from_slice(line::FLUSH);
    let section = answer::packfile(answer.as_slice()).expect("its sections");
    let error = pack::read(section, &name, 64, &mut Vec::new()).expect_err("refused");
    assert_eq!(error.to_string(), "the host refused: pack-objects died");
    assert_eq!(answer_most(0), 64 << 10);
    assert_eq!(answer_most(5_038_236), 5_038_236 + 4_920 + (64 << 10));
    assert_eq!(answer_most(u64::MAX), u64::MAX);
}

/// Verifies: REQ-BUILD-797. Technique: fault-injection. Oracle: specification.
///
/// A connection that breaks while the pack is read -- inside a stream past
/// the first piece read, and after the whole pack, as its end is looked
/// for -- and while the section is ended: each refused as an answer that
/// could not be read.
#[test]
fn a_pack_or_its_section_whose_reading_breaks_is_refused_as_unread() {
    // Bytes zlib cannot shorten -- the SHA-256 of each count, one after
    // another -- so that the pack is past the first piece read.
    let noise: Vec<u8> = (0..6250_u32)
        .flat_map(|count| atomos_cryptography::digest::content(&count.to_be_bytes()))
        .collect();
    let (pack, name) = one(Kind::Blob, &noise);
    assert!(pack.len() > 150_000, "{} bytes", pack.len());
    for (cut, inside) in [
        (150_000, "inside the stream"),
        (pack.len(), "after the pack"),
    ] {
        let reading = pack[..cut].chain(Broken);
        let error = pack::read(reading, &name, 1 << 20, &mut Vec::new()).expect_err(inside);
        assert_eq!(
            error.to_string(),
            "the answer could not be read",
            "{inside}"
        );
    }
    let mut answer = Vec::new();
    line::write(&mut answer, b"packfile\n").expect("a line");
    let section = answer::packfile(answer.as_slice().chain(Broken)).expect("its sections");
    assert_eq!(
        section.ended().expect_err("broken").to_string(),
        "the answer could not be read"
    );
}

/// Verifies: REQ-BUILD-797. Technique: partition. Oracle: specification.
///
/// A commit whose first line names no tree, and a tree whose entry is none
/// of a mode, a name and an object, each refused at the entry.
#[test]
fn a_commit_or_a_tree_that_is_none_is_refused() {
    for commit in [&b"parent x\n"[..], b"", b"tree 0123\n"] {
        assert!(object::tree_of(commit).is_err(), "{commit:?}");
    }
    assert_eq!(
        object::tree_of(b"author someone\ntree x")
            .expect_err("refused")
            .to_string(),
        "a commit whose first line names no tree"
    );
    let name = ObjectName::new([7; 20]);
    let good = tree(&[("100644", "a", name)]);
    assert_eq!(
        object::entry(&good, b"a").expect("a tree"),
        Some((Mode::File, name))
    );
    for (bad, at) in [
        (tree(&[("100644", "a", name), ("100600", "b", name)]), 29),
        (b"100644a".to_vec(), 0),
        ([good.clone(), b"100644 b".to_vec()].concat(), 29),
        ([good.clone(), b"100644 b\0short".to_vec()].concat(), 29),
        (tree(&[("100644", "", name)]), 0),
        (tree(&[("100644", "a/b", name)]), 0),
    ] {
        assert_eq!(
            object::entry(&bad, b"a").expect_err("refused").to_string(),
            format!("a tree whose entry at byte {at} is none"),
            "{bad:?}"
        );
    }
    assert_eq!(object::entry(b"", b"a").expect("an empty tree"), None);
    assert_eq!(
        ObjectName::read("E20CBC2BBEC1926686BE9F9BEE7D1D2CFA1FEA0E")
            .expect_err("upper case")
            .to_string(),
        "an object's name that is not forty lower-case hexadecimal digits: \
         E20CBC2BBEC1926686BE9F9BEE7D1D2CFA1FEA0E"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-BUILD-797. Technique: property. Oracle: relation.
    ///
    /// A round trip through the tests' writer of pkt-lines: any data
    /// packets, written and read back through any split of the stream into
    /// reads, are the packets written, and then the flush.
    #[test]
    fn packets_are_read_back_as_written_through_any_split(
        packets in collection::vec(collection::vec(any::<u8>(), 0..300), 0..12),
        splits in collection::vec(1_usize..40, 1..8),
    ) {
        let mut stream = Vec::new();
        for data in &packets {
            line::write(&mut stream, data).expect("a packet");
        }
        stream.extend_from_slice(line::FLUSH);
        let mut lines = line::Lines::new(Pieces { bytes: &stream, splits: &splits, turn: 0 });
        for data in &packets {
            prop_assert_eq!(lines.packet().expect("read"), Some(line::Packet::Data(data)));
        }
        prop_assert_eq!(lines.packet().expect("read"), Some(line::Packet::Flush));
        prop_assert_eq!(lines.packet().expect("read"), None);
    }

    /// Verifies: REQ-BUILD-797. Technique: property. Oracle: relation.
    ///
    /// A round trip through the tests' writer of packs: a pack of one
    /// object of any kind and any bytes, carried in an answer's side band
    /// in packets of any length and read through any split of the stream
    /// into reads, is that object, written whole.
    #[test]
    fn a_pack_of_any_object_is_read_back_through_any_split(
        content in collection::vec(any::<u8>(), 0..5_000),
        kind in 0_usize..4,
        band in 1_usize..3_000,
        splits in collection::vec(1_usize..5_000, 1..8),
    ) {
        let kind = [Kind::Commit, Kind::Tree, Kind::Blob, Kind::Tag][kind];
        let (pack, name) = one(kind, &content);
        let mut answer = Vec::new();
        line::write(&mut answer, b"packfile\n").expect("a line");
        for piece in pack.chunks(band) {
            let mut carried = vec![1];
            carried.extend_from_slice(piece);
            line::write(&mut answer, &carried).expect("a piece");
            line::write(&mut answer, b"\x02progress\n").expect("progress");
        }
        answer.extend_from_slice(line::FLUSH);
        let mut section = answer::packfile(Pieces { bytes: &answer, splits: &splits, turn: 0 })
            .expect("its sections");
        let mut written = Vec::new();
        let read = pack::read(&mut section, &name, content.len() as u64, &mut written)
            .expect("the object");
        section.ended().expect("nothing after");
        prop_assert_eq!(read, Unpacked { kind, size: content.len() as u64 });
        prop_assert_eq!(written, content);
    }
}

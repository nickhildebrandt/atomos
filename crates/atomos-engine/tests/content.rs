// SPDX-License-Identifier: Apache-2.0

//! What a release's content pin verifies is what the build lays (block
//! membernames; roadmap M24.83: "a release's archive holds nothing its
//! verified content does not say"; REQ-SIGN-201): for any tar that both
//! `atomos_engine::content` and `atomos_recipe_runner::unpack` take, the
//! files, executables and links the content names are the ones the
//! unpacking lays, each with the same bytes or the same target, and the
//! directories laid are the ones those imply. Both read every member's name
//! through the one checked name of an archive's member
//! (`atomos_archive::name`); were either to read a name its own way, a
//! release would be verified as one tree and built from another.
//!
//! The oracle is this file's own: a walk of the laid directory and the
//! canonical SHA-256 computed from it as the content's specification says
//! (`atomos_engine::content`'s module documentation), sharing nothing with
//! the content's code; no function of the product computes a content from a
//! laid directory.
//!
//! Where one side takes an archive and the other refuses it, the side and
//! why are this table's, and any other is a failure:
//!
//! | The content | The unpacking | What the archive holds, and why |
//! |---|---|---|
//! | refuses (`Kind`) | lays | a hard link, which no git tree holds; the unpacking lays one to a member it laid |
//! | refuses (`Mode`) | lays | a set-ID, sticky or others-only execute bit, which git never writes; the unpacking lays the permission bits alone |
//! | refuses (`Global`, `Record`) | lays | a global header's record but git's comment, or a member's pax record but a name, a link or a size -- the tar writer's `hdrcharset` for a long name that is no UTF-8 among them; the unpacking skips a global header and lays no record |
//! | takes | refuses (`Io`, a name too long) | a name whose component passes 255 bytes or whose path passes 4096, which the file system cannot lay; the content pins it, as git keeps it |
//! | takes | refuses (`Io`, no such file) | a link whose target is empty, which `symlink(2)` refuses; git keeps one |
//!
//! A name that is no UTF-8, or names nothing below the one top directory,
//! is refused by both. A directory member nothing lies in -- a submodule's
//! path, as `git archive` writes it -- is taken by both: the unpacking lays
//! it, and it adds nothing to the content, as git's tree keeps no empty
//! directory; so the directories laid are those the members lie in and
//! those the archive names.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use atomos_archive::name::NAME_BYTES;
use atomos_archive::tar::{Format, Header, Writer};
use atomos_cryptography::digest::{self, Framed};
use atomos_engine::content::{Error, content};
use atomos_recipe_runner::unpack::{Refused, unpack};
use proptest::prelude::*;

use common::tar::{TIME, gzipped, padded, ustar_block};

/// The domain of the canonical SHA-256, as the content's specification
/// names it.
const DOMAIN: &str = "atomos release content";

/// The most bytes a component of a path may have on Linux: `NAME_MAX`.
const COMPONENT_BYTES: usize = 255;

/// What one member is, to be written.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Planned {
    /// A directory.
    Directory,
    /// A file of these bytes, with this mode.
    File(Vec<u8>, u32),
    /// A symbolic link to this target.
    Symlink(Vec<u8>),
    /// A hard link to this member's name.
    HardLink(Vec<u8>),
}

/// One member: its name, what it is, and whether a name or a target past
/// ustar's hundred bytes is said by GNU's long name rather than a pax
/// record.
#[derive(Debug, Clone)]
struct Member {
    name: Vec<u8>,
    planned: Planned,
    gnu: bool,
}

/// A component a release writes.
fn plain() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        Just(b"a".to_vec()),
        Just(b"b".to_vec()),
        Just(b"c".to_vec())
    ]
}

/// A component an attacker writes, or one at a bound: of these only the
/// long one is a part both sides take, said by a pax record or GNU's long
/// name past ustar's hundred bytes.
fn odd() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        Just(b".".to_vec()),
        Just(b"..".to_vec()),
        Just(Vec::new()),
        Just(b"caf\xe9".to_vec()),
        Just(b"a\0b".to_vec()),
        Just(vec![b'n'; 120]),
        Just(vec![b'm'; COMPONENT_BYTES + 1]),
    ]
}

/// A member's name below the one top directory `top`, perhaps a
/// directory's with its trailing `/`.
fn name() -> impl Strategy<Value = Vec<u8>> {
    (proptest::collection::vec(plain(), 1..4), any::<bool>()).prop_map(|(below, trailing)| {
        let mut name = b"top".to_vec();
        for part in below {
            name.push(b'/');
            name.extend(part);
        }
        if trailing {
            name.push(b'/');
        }
        name
    })
}

/// A link's target.
fn target() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        Just(b"a".to_vec()),
        Just(b"../x".to_vec()),
        Just(b"/etc/passwd".to_vec()),
        Just(b"caf\xe9".to_vec()),
        Just(vec![b't'; 120]),
        Just(Vec::new()),
    ]
}

/// What a member of a release is.
fn member_kind() -> impl Strategy<Value = Planned> {
    prop_oneof![
        1 => Just(Planned::Directory),
        6 => (
            proptest::collection::vec(any::<u8>(), 0..8),
            prop_oneof![Just(0o644_u32), Just(0o755)],
        )
            .prop_map(|(data, mode)| Planned::File(data, mode)),
        2 => target().prop_map(Planned::Symlink),
    ]
}

/// One member of a release.
fn member() -> impl Strategy<Value = Member> {
    (name(), member_kind(), any::<bool>()).prop_map(|(name, planned, gnu)| Member {
        name,
        planned,
        gnu,
    })
}

/// One way an attacker, or an odd writer, twists one member of a release.
#[derive(Debug, Clone)]
enum Twist {
    /// This component put among the member's, below its top directory.
    Part(prop::sample::Index, Vec<u8>),
    /// The member's top directory this instead: another, none -- its name
    /// absolute -- or the top below `.`.
    Top(&'static [u8]),
    /// The member a file of this mode.
    Mode(u32),
    /// The member a hard link to this name.
    Link(Vec<u8>),
    /// The member given twice.
    Twice,
}

/// One twist.
fn twist() -> impl Strategy<Value = Twist> {
    prop_oneof![
        3 => (any::<prop::sample::Index>(), odd()).prop_map(|(place, part)| Twist::Part(place, part)),
        1 => prop_oneof![Just(&b"other"[..]), Just(&b""[..]), Just(&b"./top"[..])]
            .prop_map(Twist::Top),
        1 => prop_oneof![Just(0o4755_u32), Just(0o611)].prop_map(Twist::Mode),
        1 => prop_oneof![
            name(),
            Just(b"top/../etc/passwd".to_vec()),
            Just(b"/etc/passwd".to_vec()),
        ]
        .prop_map(Twist::Link),
        1 => Just(Twist::Twice),
    ]
}

/// `members` with `twist` made at the one `at` picks.
fn twisted(members: &mut Vec<Member>, at: prop::sample::Index, twist: Twist) {
    if members.is_empty() {
        return;
    }
    let at = at.index(members.len());
    let member = &mut members[at];
    match twist {
        Twist::Part(place, part) => {
            // Among the parts after the top directory, before the last --
            // so that a directory's trailing `/` stays its last.
            let mut parts: Vec<Vec<u8>> = member
                .name
                .split(|byte| *byte == b'/')
                .map(<[u8]>::to_vec)
                .collect();
            parts.insert(1 + place.index(parts.len() - 1), part);
            member.name = parts.join(&b'/');
        }
        Twist::Top(top) => {
            let rest = member
                .name
                .iter()
                .position(|byte| *byte == b'/')
                .map_or(&[][..], |at| &member.name[at..]);
            member.name = [top, rest].concat();
        }
        Twist::Mode(mode) => {
            member.planned = Planned::File(b"x".to_vec(), mode);
        }
        Twist::Link(original) => member.planned = Planned::HardLink(original),
        Twist::Twice => {
            let again = member.clone();
            members.insert(at, again);
        }
    }
}

/// A release's archive: its top directory first as a forge writes it, or
/// not, then its members, of which up to two are twisted; perhaps a global
/// header first, of git's comment or of a path; written by the workspace's
/// tar writer where it writes every member, or raw. Most archives are a
/// release's, and most twisted ones twisted once: so that a name one side
/// alone takes is not hidden by another the other refuses as well.
fn release_archive() -> impl Strategy<Value = (Option<&'static str>, Vec<Member>, bool)> {
    (
        prop_oneof![
            4 => Just(None),
            1 => Just(Some("comment=21db70be62061aceded28ef1aa62606fde934463")),
            1 => Just(Some("path=top/a")),
        ],
        (
            any::<bool>(),
            proptest::collection::vec(member(), 0..6),
            proptest::collection::vec((any::<prop::sample::Index>(), twist()), 0..3),
        )
            .prop_map(|(first, rest, twists)| {
                let mut members = Vec::new();
                if first {
                    members.push(Member {
                        name: b"top/".to_vec(),
                        planned: Planned::Directory,
                        gnu: false,
                    });
                }
                members.extend(rest);
                for (at, twist) in twists {
                    twisted(&mut members, at, twist);
                }
                members
            }),
        any::<bool>(),
    )
}

/// One pax record, as POSIX's `pax` writes it: its length -- counting its
/// own digits -- a space, the keyword, `=`, the value and a newline.
fn pax_record(keyword: &str, value: &[u8]) -> Vec<u8> {
    let rest = keyword.len() + value.len() + 3;
    let mut length = rest + 1;
    while length != rest + length.to_string().len() {
        length = rest + length.to_string().len();
    }
    let mut out = format!("{length} {keyword}=").into_bytes();
    out.extend_from_slice(value);
    out.push(b'\n');
    out
}

/// A header of the type `flag` whose data is `data`: a pax header or a GNU
/// long name.
fn extension(flag: u8, data: &[u8]) -> Vec<u8> {
    let mut out = ustar_block(b"././@LongLink", flag, data.len() as u64, 0o644, b"", TIME);
    out.extend(padded(data));
    out
}

/// `members` as a tar, every header written here, a global header of
/// `global` first where there is one.
fn raw(global: Option<&str>, members: &[Member]) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(global) = global {
        let (keyword, value) = global.split_once('=').unwrap_or((global, ""));
        out.extend(extension(b'g', &pax_record(keyword, value.as_bytes())));
    }
    for member in members {
        let (flag, mode, link, data): (u8, u32, &[u8], &[u8]) = match &member.planned {
            Planned::Directory => (b'5', 0o755, b"", b""),
            Planned::File(data, mode) => (b'0', *mode, b"", data),
            Planned::Symlink(target) => (b'2', 0o777, target, b""),
            Planned::HardLink(original) => (b'1', 0o644, original, b""),
        };
        // A name a ustar field cannot hold -- past its hundred bytes, or
        // with a zero byte, where the field would end it -- is said before.
        let long = |said: &[u8]| said.len() > 100 || said.contains(&0);
        if member.gnu {
            if long(&member.name) {
                out.extend(extension(b'L', &[member.name.as_slice(), b"\0"].concat()));
            }
            if long(link) {
                out.extend(extension(b'K', &[link, b"\0"].concat()));
            }
        } else {
            let mut records = Vec::new();
            if long(&member.name) {
                records.extend(pax_record("path", &member.name));
            }
            if long(link) {
                records.extend(pax_record("linkpath", link));
            }
            if !records.is_empty() {
                out.extend(extension(b'x', &records));
            }
        }
        out.extend(ustar_block(
            &member.name,
            flag,
            data.len() as u64,
            mode,
            link,
            TIME,
        ));
        out.extend(padded(data));
    }
    out.extend([0; 1024]);
    out
}

/// `members` as the workspace's tar writer writes them, where it writes
/// every one: none with a zero byte in its name or target.
fn tar_written(members: &[Member]) -> Option<Vec<u8>> {
    let mut writer = Writer::new(Vec::new(), Format::Pax);
    for member in members {
        let (header, data): (Header<'_>, &[u8]) = match &member.planned {
            Planned::Directory => (Header::directory(&member.name), b""),
            Planned::File(data, mode) => (
                Header {
                    mode: *mode,
                    ..Header::file(&member.name, data.len() as u64)
                },
                data,
            ),
            Planned::Symlink(target) => (Header::symlink(&member.name, target), b""),
            Planned::HardLink(original) => (Header::hard_link(&member.name, original), b""),
        };
        writer.put(&header, &mut &data[..]).ok()?;
    }
    writer.finish().ok()
}

/// What a walk of a laid tree finds: each file, executable and link by its
/// path below the tree, with its kind's word and its bytes or its target,
/// and each directory.
#[derive(Debug, Default)]
struct Walked {
    members: BTreeMap<Vec<u8>, (&'static [u8], Vec<u8>)>,
    directories: BTreeSet<Vec<u8>>,
}

/// The walk of `root`, `below` it.
fn walk_laid(root: &Path, below: &[u8], into: &mut Walked) {
    for entry in std::fs::read_dir(root.join(std::ffi::OsStr::from_bytes(below))).expect("listed") {
        let entry = entry.expect("an entry");
        let mut path = below.to_vec();
        if !path.is_empty() {
            path.push(b'/');
        }
        path.extend_from_slice(entry.file_name().as_bytes());
        let metadata = std::fs::symlink_metadata(entry.path()).expect("its metadata");
        if metadata.is_dir() {
            into.directories.insert(path.clone());
            walk_laid(root, &path, into);
        } else if metadata.is_symlink() {
            let target = std::fs::read_link(entry.path()).expect("a link");
            into.members
                .insert(path, (b"link", target.as_os_str().as_bytes().to_vec()));
        } else {
            let word: &'static [u8] = if metadata.permissions().mode() & 0o100 == 0 {
                b"file"
            } else {
                b"executable"
            };
            into.members
                .insert(path, (word, std::fs::read(entry.path()).expect("read")));
        }
    }
}

/// The canonical SHA-256 of what `walked` found, as the content's
/// specification names a release's content: a framed digest of its domain,
/// then for each member, ordered by its path's bytes, its kind's word, its
/// path and the SHA-256 of its bytes or its target.
fn canonical(walked: &Walked) -> [u8; 32] {
    let mut framed = Framed::new(DOMAIN);
    for (path, (word, bytes)) in &walked.members {
        framed
            .field(word)
            .field(path)
            .field(&digest::content(bytes));
    }
    framed.finish()
}

/// The directories the members of `walked` lie in.
fn implied(walked: &Walked) -> BTreeSet<Vec<u8>> {
    let mut out = BTreeSet::new();
    for path in walked.members.keys() {
        for (at, byte) in path.iter().enumerate() {
            if *byte == b'/' {
                out.insert(path[..at].to_vec());
            }
        }
    }
    out
}

/// The directories `members` name below the top directory `top`, with the
/// directories they lie in: what the unpacking lays of them beside what the
/// members it pins imply. Only of an archive both sides take, so each name
/// is `top`, its parts and perhaps a trailing `/` -- up to a zero byte, as
/// a GNU long name is read, a C string; a pax record's zero byte both
/// refuse.
fn named_directories(members: &[Member]) -> BTreeSet<Vec<u8>> {
    let mut out = BTreeSet::new();
    for member in members {
        if member.planned != Planned::Directory {
            continue;
        }
        let read = member
            .name
            .split(|byte| *byte == 0)
            .next()
            .unwrap_or_default();
        let parts: Vec<&[u8]> = read
            .split(|byte| *byte == b'/')
            .skip(1)
            .filter(|part| !part.is_empty())
            .collect();
        for end in 1..=parts.len() {
            out.insert(parts[..end].join(&b'/'));
        }
    }
    out
}

/// Whether one of `members`' names has a component longer than a file
/// system takes.
fn too_long_to_lay(members: &[Member]) -> bool {
    members.iter().any(|member| {
        member
            .name
            .split(|byte| *byte == b'/')
            .any(|part| part.len() > COMPONENT_BYTES)
    })
}

/// Whether one of `members` is a link whose target is empty.
fn to_nothing(members: &[Member]) -> bool {
    members
        .iter()
        .any(|member| member.planned == Planned::Symlink(Vec::new()))
}

/// Whether the unpacking's refusal is one the table above lets it make of
/// an archive whose content is pinned.
fn refused_by_the_unpacking_alone(refused: &Refused, members: &[Member]) -> bool {
    let Refused::Io { cause, .. } = refused else {
        return false;
    };
    (cause.kind() == std::io::ErrorKind::InvalidFilename && too_long_to_lay(members))
        || (cause.kind() == std::io::ErrorKind::NotFound && to_nothing(members))
}

/// The outcome of `tar`, gzip-compressed, on both sides: what the content
/// says, and what the unpacking laid or why not.
fn both(
    tar: &[u8],
) -> (
    Result<atomos_engine::content::Content, Error>,
    Result<Walked, Refused>,
) {
    let file = gzipped(tar);
    let place = atomos_testkit::directory!();
    let into = place.path().join("into");
    let laid = unpack("release.tar.gz", file.as_slice(), &into).map(|()| {
        let mut walked = Walked::default();
        walk_laid(&into, b"", &mut walked);
        walked
    });
    (content(&file), laid)
}

/// Whether `mode` is one `git archive` never writes on a file: set-ID or
/// sticky, or executable by the group or others but not its owner.
fn unwritten_mode(mode: u32) -> bool {
    mode & 0o7000 != 0 || (mode & 0o100 == 0 && mode & 0o011 != 0)
}

/// Whether the content's refusal is one the table above lets it make of
/// an archive the unpacking lays, and the archive -- its global header's
/// record `global`, its `members`, and whether the workspace's writer
/// wrote it -- holds its cause: a hard link for a kind, a file drawn with a
/// mode git never writes for a mode, a global record other than git's
/// comment, a record of the writer's own for a name that is no UTF-8.
fn refused_by_the_content_alone(
    refused: &Error,
    global: Option<&str>,
    members: &[Member],
    by_the_writer: bool,
) -> bool {
    match refused {
        Error::Kind(_) => members
            .iter()
            .any(|member| matches!(member.planned, Planned::HardLink(_))),
        Error::Mode(_, mode) => {
            unwritten_mode(*mode)
                && members.iter().any(
                    |member| matches!(member.planned, Planned::File(_, drawn) if drawn == *mode),
                )
        }
        Error::Global(_, keyword) => global
            .and_then(|record| record.split_once('='))
            .is_some_and(|(said, _)| said == keyword && said != "comment"),
        Error::Record(..) => by_the_writer && members.iter().any(|member| {
            std::str::from_utf8(&member.name).is_err()
                || matches!(&member.planned, Planned::Symlink(target) | Planned::HardLink(target)
                            if std::str::from_utf8(target).is_err())
        }),
        _ => false,
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SIGN-201, M24.83, M12.117. Technique: property, differential. Oracle: invariant.
    ///
    /// The content pin against the unpacking, over archives of hostile
    /// names and forms, written by the workspace's writer and raw: what is
    /// verified is what is laid, the laid tree walked and named by this
    /// file's own canonical SHA-256, and either side refusing alone only as
    /// the table of one-sided refusals above says.
    #[test]
    fn what_the_content_pin_verifies_is_what_the_unpacking_lays(
        (global, members, by_the_writer) in release_archive(),
    ) {
        let written = if by_the_writer && global.is_none() {
            tar_written(&members)
        } else {
            None
        };
        let by_the_writer = written.is_some();
        let tar = written.unwrap_or_else(|| raw(global, &members));
        match both(&tar) {
            (Ok(pinned), Ok(laid)) => {
                prop_assert_eq!(pinned.sha256, canonical(&laid), "{:?}", laid);
                let mut directories = implied(&laid);
                directories.extend(named_directories(&members));
                prop_assert_eq!(&laid.directories, &directories, "{:?}", laid);
            }
            (Err(refused), Ok(laid)) => prop_assert!(
                refused_by_the_content_alone(&refused, global, &members, by_the_writer),
                "the content refuses ({}) what the unpacking lays: {:?}",
                atomos_error::said(&refused),
                laid
            ),
            (Ok(_), Err(refused)) => prop_assert!(
                refused_by_the_unpacking_alone(&refused, &members),
                "the content takes what the unpacking refuses: {}",
                atomos_error::said(&refused)
            ),
            (Err(_), Err(_)) => {}
        }
    }
}

/// Verifies: REQ-SIGN-201, M24.83, M12.117. Technique: boundary. Oracle: specification.
///
/// The bounds of the one checked name and Linux's `PATH_MAX`.
/// A name one byte short of [`NAME_BYTES`] and one of it are pinned, and
/// one byte past it refused by both,
/// as the tar reader holds a name to the same bound; the name at the bound
/// the unpacking cannot lay below its directory, which the file system
/// refuses -- the one side the table above lets take what the other cannot.
/// Its 2047 components are named within a test thread's stack, which a
/// call for each directory overflowed.
#[test]
fn a_name_at_its_bound_is_pinned_and_one_past_it_refused_by_both() {
    let at_bound = [&b"top/"[..], &b"d/".repeat(2045), b"ff"].concat();
    assert_eq!(at_bound.len(), NAME_BYTES);
    let member = |name: &[u8]| Member {
        name: name.to_vec(),
        planned: Planned::File(b"x".to_vec(), 0o644),
        gnu: false,
    };
    let top = member(b"top/");
    let top = Member {
        planned: Planned::Directory,
        ..top
    };
    let before = [&b"top/"[..], &b"d/".repeat(2045), b"f"].concat();
    for name in [&before, &at_bound] {
        let (pinned, laid) = both(&raw(None, &[top.clone(), member(name)]));
        assert!(pinned.is_ok(), "{pinned:?}");
        assert!(
            matches!(&laid, Err(Refused::Io { cause, .. })
                if cause.kind() == std::io::ErrorKind::InvalidFilename),
            "{laid:?}"
        );
    }
    let past = [at_bound.as_slice(), b"f"].concat();
    let (pinned, laid) = both(&raw(None, &[top, member(&past)]));
    assert!(matches!(pinned, Err(Error::Tar(_))), "{pinned:?}");
    assert!(matches!(laid, Err(Refused::Tar { .. })), "{laid:?}");
}

/// Verifies: REQ-SIGN-201, M24.83, M12.117. Technique: partition. Oracle: specification.
///
/// One archive a class of the table above. Each one-sided class the property's table names is met, and each
/// refused by its side for its reason: so that the table is no list of
/// what never happens.
#[test]
fn each_one_sided_class_is_met_as_the_table_says() {
    let top = Member {
        name: b"top/".to_vec(),
        planned: Planned::Directory,
        gnu: false,
    };
    let file = |name: &[u8], mode: u32| Member {
        name: name.to_vec(),
        planned: Planned::File(b"x".to_vec(), mode),
        gnu: false,
    };
    let hard = Member {
        name: b"top/h".to_vec(),
        planned: Planned::HardLink(b"top/a".to_vec()),
        gnu: false,
    };
    // A member's pax record git never writes, a time, before `top/a`.
    let mut record_tar = raw(None, std::slice::from_ref(&top));
    record_tar.truncate(record_tar.len() - 1024);
    record_tar.extend(extension(b'x', &pax_record("mtime", b"1")));
    record_tar.extend(raw(None, &[file(b"top/a", 0o644)]));
    let (pinned, laid) = both(&record_tar);
    let said = pinned.map_or_else(|error| atomos_error::said(&error), |_| String::new());
    assert!(said.contains("a pax record mtime"), "{said}");
    assert!(laid.is_ok(), "{laid:?}");
    for (global, members, refused) in [
        (
            None,
            vec![top.clone(), file(b"top/a", 0o644), hard],
            "a member that is no file",
        ),
        (
            None,
            vec![top.clone(), file(b"top/a", 0o4755)],
            "the mode 4755",
        ),
        (
            None,
            vec![top.clone(), file(b"top/a", 0o611)],
            "the mode 0611",
        ),
        (
            Some("path=top/a"),
            vec![top.clone(), file(b"top/a", 0o644)],
            "a global header's record path",
        ),
    ] {
        let (pinned, laid) = both(&raw(global, &members));
        let said = pinned.map_or_else(|error| atomos_error::said(&error), |_| String::new());
        assert!(said.contains(refused), "{said}");
        assert!(laid.is_ok(), "{laid:?}");
    }
    let link = Member {
        name: b"top/link".to_vec(),
        planned: Planned::Symlink(Vec::new()),
        gnu: false,
    };
    let long = [&b"top/"[..], &[b'm'; COMPONENT_BYTES + 1]].concat();
    for (members, kind) in [
        (
            vec![top.clone(), file(&long, 0o644)],
            std::io::ErrorKind::InvalidFilename,
        ),
        (vec![top.clone(), link], std::io::ErrorKind::NotFound),
    ] {
        let (pinned, laid) = both(&raw(None, &members));
        assert!(pinned.is_ok(), "{pinned:?}");
        assert!(
            matches!(&laid, Err(Refused::Io { cause, .. }) if cause.kind() == kind),
            "{laid:?}"
        );
    }
    // A directory nothing lies in, as a submodule's path: taken by both.
    let module = Member {
        name: b"top/module/".to_vec(),
        planned: Planned::Directory,
        gnu: false,
    };
    let (pinned, laid) = both(&raw(None, &[top.clone(), module]));
    assert!(pinned.is_ok(), "{pinned:?}");
    assert!(laid.is_ok(), "{laid:?}");
}

/// Verifies: REQ-SIGN-201, M12.117. Technique: decision-table. Oracle: specification.
///
/// The content refuses alone, of an archive the unpacking lays, only what
/// the archive holds the cause of: a kind, a mode, a global record or a
/// member's record the archive does not hold is no refusal the table lets
/// it make, so that a content wrongly refusing a plain file still fails
/// the property.
#[test]
fn the_content_refuses_alone_only_what_the_archive_holds() {
    let file = |mode: u32| Member {
        name: b"top/a".to_vec(),
        planned: Planned::File(b"x".to_vec(), mode),
        gnu: false,
    };
    let hard = Member {
        name: b"top/h".to_vec(),
        planned: Planned::HardLink(b"top/a".to_vec()),
        gnu: false,
    };
    let foreign = Member {
        name: b"top/caf\xe9".to_vec(),
        planned: Planned::File(b"x".to_vec(), 0o644),
        gnu: false,
    };
    let shown = || "top/a".to_owned();
    let (path, comment) = (Some("path=top/a"), Some("comment=21db70be"));
    let holds = |refused: Error, global, members: &[Member], writer| {
        refused_by_the_content_alone(&refused, global, members, writer)
    };
    let (kind, mode) = (|| Error::Kind(shown()), |mode| Error::Mode(shown(), mode));
    let global = |keyword: &str| Error::Global(shown(), keyword.to_owned());
    let record = || Error::Record(shown(), "hdrcharset".to_owned());
    assert!(holds(kind(), None, &[file(0o644), hard.clone()], false));
    assert!(!holds(kind(), None, &[file(0o644)], false));
    assert!(holds(mode(0o4755), None, &[file(0o4755)], false));
    assert!(holds(mode(0o611), None, &[file(0o611)], false));
    assert!(!holds(mode(0o644), None, &[file(0o644)], false));
    assert!(!holds(mode(0o4755), None, &[file(0o755)], false));
    assert!(holds(global("path"), path, &[file(0o644)], false));
    assert!(!holds(global("path"), None, &[file(0o644)], false));
    assert!(!holds(global("comment"), comment, &[file(0o644)], false));
    assert!(holds(record(), None, std::slice::from_ref(&foreign), true));
    assert!(!holds(
        record(),
        None,
        std::slice::from_ref(&foreign),
        false
    ));
    assert!(!holds(record(), None, &[file(0o644)], true));
    assert!(!holds(
        Error::Twice(shown()),
        None,
        &[file(0o644), hard],
        false
    ));
}

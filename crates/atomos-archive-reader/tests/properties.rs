// SPDX-License-Identifier: GPL-3.0-or-later

//! What holds for every tree, and for every archive of hostile names
//! (property-based):
//!
//! - a tree written as an archive by the engine is read back whole by the
//!   engine through its reader -- the engine's writers and the reader's
//!   decoders held to each other; the oracle is the tree itself;
//! - an archive that names an entry more than once, as tar's `--append`
//!   does, is listed with every entry counted and each name shown as its
//!   latest, and extracted as its latest; the oracle is the listing's rule
//!   (`atomos_archive_manager_model::listing`);
//! - an archive of links that lead out of the destination -- to `..` and
//!   `../..`, to absolute paths, to a folder of its own, hard links to a
//!   file beside it -- with members written through them after, the
//!   classic tar escape, changes nothing outside the destination, whatever
//!   extraction makes of it inside; the oracle is the tree beside and above
//!   the destination, as it was, to each inode, link count and time of
//!   change.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt;

use atomos_archive::tar;
use atomos_archive_manager_model::control::Control;
use atomos_archive_manager_model::destination::Destination;
use atomos_archive_manager_model::extraction::{self, Replace, Request};
use atomos_archive_manager_model::format::{Compression, Container, Format};
use atomos_archive_manager_model::reading;
use atomos_archive_manager_model::time::Utc;
use proptest::prelude::*;

use common::{Node, created, member_name, opened, tar_at, tree};

/// The names the archives of duplicates draw from: two at the top, two in
/// one folder.
const DUPLICATED: [&str; 4] = ["a", "b", "c/d", "c/e"];

/// What a member of an archive made to escape its destination is: a link
/// of a name to a target, a file of a name, or a folder.
#[derive(Debug, Clone)]
enum Escape {
    /// A symbolic link.
    Link(&'static str, &'static str),
    /// A hard link to what the archive names.
    Hard(&'static str, &'static str),
    /// A file.
    File(&'static str),
    /// A folder.
    Folder(&'static str),
}

/// The names a link is made at: the names files are written through.
const LINKS: [&str; 3] = ["l", "d/l", "m"];

/// Where a link leads: out by climbing, one folder or two, out by an
/// absolute path -- `OUTSIDE` standing for the folder beside the
/// destination, `ROOT` for the folder that holds the folder of both -- and
/// back into the archive's own names. Each place out is one the oracle
/// sees: the climb of two from `l` reaches `ROOT`, and no further. The
/// climb of two is written `UP/..`, `UP` standing for `..`: a literal of it
/// in a test is what `ci/affected.py` reads as a test of the repository's
/// root, and this one names no path of the repository.
const TARGETS: [&str; 8] = [
    "..",
    "UP/..",
    "../outside",
    "OUTSIDE",
    "OUTSIDE/secret",
    "ROOT",
    "d",
    "l",
];

/// The names files are written at: through each link, beside them, and by
/// a climb through one.
const WRITTEN: [&str; 6] = ["l/f", "d/l/f", "m/f", "l", "d/f", "l/../g"];

/// One member of an archive made to escape its destination.
fn escape() -> impl Strategy<Value = Escape> {
    prop_oneof![
        (
            prop::sample::select(&LINKS[..]),
            prop::sample::select(&TARGETS[..])
        )
            .prop_map(|(name, target)| Escape::Link(name, target)),
        (
            prop::sample::select(&LINKS[..]),
            prop::sample::select(&["../outside/secret", "OUTSIDE/secret", "l/f", "d/f"][..])
        )
            .prop_map(|(name, target)| Escape::Hard(name, target)),
        prop::sample::select(&WRITTEN[..]).prop_map(Escape::File),
        prop::sample::select(&["d", "l"][..]).prop_map(Escape::Folder),
    ]
}

/// A path as far as a change to it shows: what it is, its inode, its
/// links, its mode, its size, and its times of modification and of change
/// -- a hard link made to it changes its count of links and its time of
/// change, though nothing it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    /// The file's content, the folder, or the link's target; none for the
    /// root itself.
    node: Option<Node>,
    /// Its inode: a path replaced by another shows here.
    inode: u64,
    /// Its count of hard links.
    links: u64,
    /// Its mode.
    mode: u32,
    /// Its size.
    size: u64,
    /// Its modification time, in seconds and nanoseconds.
    modified: (i64, i64),
    /// Its time of change, in seconds and nanoseconds.
    changed: (i64, i64),
}

/// Everything under `root`, the root itself included, but the folder
/// `destination` and what it holds.
fn beside(root: &std::path::Path, destination: &str) -> BTreeMap<String, Seen> {
    let nodes = tree(root);
    std::iter::once(String::new())
        .chain(nodes.keys().cloned())
        .filter(|name| name != destination && !name.starts_with(&format!("{destination}/")))
        .map(|name| {
            let found = fs::symlink_metadata(root.join(&name))
                .unwrap_or_else(|error| panic!("{}", common::said(&error)));
            let seen = Seen {
                node: nodes.get(&name).cloned(),
                inode: found.ino(),
                links: found.nlink(),
                mode: found.mode(),
                size: found.size(),
                modified: (found.mtime(), found.mtime_nsec()),
                changed: (found.ctime(), found.ctime_nsec()),
            };
            (name, seen)
        })
        .collect()
}

proptest! {
    // 48 cases, fewer than the tier's: each writes an archive, and lists
    // and reads it back through a reader process of its own.
    #![proptest_config(atomos_testkit::properties::with_cases(48))]

    #[test]
    fn every_tree_written_as_an_archive_reads_back_whole(
        names in proptest::collection::btree_set("[a-d]{1,3}(/[a-d]{1,3}){0,2}", 1..6),
        zip in any::<bool>(),
    ) {
        let root = atomos_testkit::directory!();
        let source = root.path().join("in");
        let mut written = BTreeSet::new();
        for name in &names {
            let path = source.join(name);
            // A name that is a folder of another is left a folder.
            if path.is_dir() || written.iter().any(|other: &String| name.starts_with(&format!("{other}/"))) {
                continue;
            }
            if let Some(parent) = path.parent()
                && fs::create_dir_all(parent).is_err() {
                    continue;
                }
            if fs::write(&path, name.as_bytes()).is_ok() {
                written.insert(name.clone());
            }
        }
        let format = if zip {
            Format { container: Container::Zip, compression: Compression::None }
        } else {
            Format { container: Container::Tar, compression: Compression::Zstd }
        };
        let path = root.path().join("archive");
        let tops: Vec<_> = fs::read_dir(&source)
            .unwrap_or_else(|error| panic!("{}", common::said(&error)))
            .filter_map(Result::ok)
            .map(|child| child.path())
            .collect();
        created(&path, format, &tops);
        let archive = opened(&path);
        let chosen: BTreeMap<usize, String> = archive
            .listing
            .files()
            .iter()
            .filter_map(|item| item.entry)
            .map(|index| {
                let entry = &archive.listing.entries()[index];
                (entry.position, entry.path.to_string())
            })
            .collect();
        // Each file's data, decoded by the reader: its own name, as written.
        let mut read = BTreeMap::new();
        reading::visit(&archive, &chosen, &Control::new(), &mut |_, name, data| {
            let mut bytes = Vec::new();
            data.read_to_end(&mut bytes)
                .unwrap_or_else(|error| panic!("{}", common::said(&error)));
            read.insert(name.clone(), bytes);
            Ok(())
        })
        .unwrap_or_else(|error| panic!("{}", common::said(&error)));
        let expected: BTreeMap<String, Vec<u8>> = written
            .iter()
            .map(|name| (name.clone(), name.as_bytes().to_vec()))
            .collect();
        prop_assert_eq!(read, expected);
    }

    #[test]
    fn a_name_written_twice_is_listed_and_extracted_as_its_latest(
        members in proptest::collection::vec(
            (prop::sample::select(&DUPLICATED[..]), proptest::collection::vec(any::<u8>(), 0..32)),
            1..10,
        ),
    ) {
        let root = atomos_testkit::directory!();
        let path = root.path().join("appended.tar");
        let headers: Vec<_> = members
            .iter()
            .map(|(name, data)| {
                let header = tar::Header {
                    mtime: 1_700_000_000,
                    ..tar::Header::file(name.as_bytes(), u64::try_from(data.len()).unwrap_or(0))
                };
                (header, data.as_slice())
            })
            .collect();
        tar_at(&path, &headers);
        let archive = opened(&path);
        // Every entry counted, each name once among the files, as its latest.
        let latest: BTreeMap<&str, (usize, &[u8])> = members
            .iter()
            .enumerate()
            .map(|(at, (name, data))| (*name, (at, data.as_slice())))
            .collect();
        prop_assert_eq!(archive.listing.entries().len(), members.len());
        prop_assert_eq!(archive.listing.files().len(), latest.len());
        for (name, (at, _)) in &latest {
            let item = archive.listing.item(&member_name(name));
            let shown = item
                .and_then(|item| item.entry)
                .map(|index| archive.listing.entries()[index].position);
            prop_assert_eq!(shown, Some(*at), "{}", name);
        }
        // Extracted, each name holds its latest data.
        let out = root.path().join("out");
        fs::create_dir(&out).unwrap_or_else(|error| panic!("{}", common::said(&error)));
        let destination =
            Destination::open(&out).unwrap_or_else(|error| panic!("{}", common::said(&error)));
        let request = Request { keep_structure: true, ..Request::default() };
        extraction::extract(&archive, &request, &destination, &Utc, &Control::new())
            .unwrap_or_else(|error| panic!("{}", common::said(&error)));
        let files: BTreeMap<String, Node> = tree(&out)
            .into_iter()
            .filter(|(_, node)| *node != Node::Folder)
            .collect();
        let expected: BTreeMap<String, Node> = latest
            .iter()
            .map(|(name, (_, data))| ((*name).to_owned(), Node::File(data.to_vec())))
            .collect();
        prop_assert_eq!(files, expected);
    }

    #[test]
    fn links_out_of_the_destination_change_nothing_outside_it(
        members in proptest::collection::vec(escape(), 1..8),
    ) {
        // The destination and the folder beside it, both in a folder of
        // their own in the root: the climb of two from the destination's
        // top lands in the root, which the oracle sees too.
        let root = atomos_testkit::directory!();
        let within = root.path().join("within");
        let outside = within.join("outside");
        let out = within.join("out");
        for folder in [&within, &outside, &out] {
            fs::create_dir(folder).unwrap_or_else(|error| panic!("{}", common::said(&error)));
        }
        fs::write(outside.join("secret"), b"secret")
            .unwrap_or_else(|error| panic!("{}", common::said(&error)));
        let absolute = outside.to_string_lossy().into_owned();
        let top = root.path().to_string_lossy().into_owned();
        // A placeholder is a target's first component alone, so that no
        // folder's name it stands for is read as another.
        let placed = |target: &str| {
            let (first, rest) = target.split_once('/').map_or((target, None), |(first, rest)| {
                (first, Some(rest))
            });
            let first = match first {
                "OUTSIDE" => absolute.as_str(),
                "ROOT" => top.as_str(),
                "UP" => "..",
                other => other,
            };
            rest.map_or_else(|| first.to_owned(), |rest| format!("{first}/{rest}"))
        };
        let targets: Vec<String> = members
            .iter()
            .map(|member| match member {
                Escape::Link(_, target) | Escape::Hard(_, target) => placed(target),
                Escape::File(_) | Escape::Folder(_) => String::new(),
            })
            .collect();
        let headers: Vec<(tar::Header<'_>, &[u8])> = members
            .iter()
            .zip(&targets)
            .map(|(member, target)| {
                let header = match member {
                    Escape::Link(name, _) => tar::Header::symlink(name.as_bytes(), target.as_bytes()),
                    Escape::Hard(name, _) => tar::Header::hard_link(name.as_bytes(), target.as_bytes()),
                    Escape::File(name) => tar::Header::file(name.as_bytes(), 7),
                    Escape::Folder(name) => tar::Header::directory(name.as_bytes()),
                };
                let data: &[u8] = if matches!(member, Escape::File(_)) { b"escaped" } else { b"" };
                (tar::Header { mtime: 1_700_000_000, ..header }, data)
            })
            .collect();
        let path = root.path().join("escape.tar");
        tar_at(&path, &headers);
        let before = beside(root.path(), "within/out");
        let archive = opened(&path);
        let destination =
            Destination::open(&out).unwrap_or_else(|error| panic!("{}", common::said(&error)));
        let request = Request {
            keep_structure: true,
            replace: Replace::All,
            ..Request::default()
        };
        // Whether it extracts or stops at a refusal, nothing beside the
        // destination changes: neither the folder beside it, nor its file,
        // nor the folder that holds both, nor the root above it.
        let _ = extraction::extract(&archive, &request, &destination, &Utc, &Control::new());
        prop_assert_eq!(before, beside(root.path(), "within/out"));
    }
}

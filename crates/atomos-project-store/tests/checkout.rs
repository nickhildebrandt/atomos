// SPDX-License-Identifier: Apache-2.0

//! Checkout (decision 0375; research `project-store.md` §6.2, §9 P1): a
//! version written into a working directory, where nothing a person changed
//! is overwritten and a refusal writes nothing.

mod common;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use atomos_project_store::checkout::{Error, MOST_DEPTH, Written, checkout};
use atomos_project_store::object::{Kind, Objects};
use atomos_project_store::tree::{Entry, Mode, Tree};
use atomos_testkit::git_index;
use proptest::collection::btree_map;
use proptest::prelude::{Just, Strategy, any, prop_assert_eq, prop_oneof, proptest};

use common::{Thing, directory, everything, lay, version, withheld};

/// Every file, link and directory below `root`, by its path, as the test
/// lays them: what a person would see.
fn seen(root: &Path) -> BTreeMap<String, Thing> {
    let mut found = BTreeMap::new();
    let mut pending = vec![String::new()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(root.join(&directory)).expect("listed") {
            let entry = entry.expect("an entry");
            let name = entry.file_name().into_string().expect("UTF-8");
            let path = if directory.is_empty() {
                name
            } else {
                format!("{directory}/{name}")
            };
            let metadata = std::fs::symlink_metadata(entry.path()).expect("looked at");
            let thing = if metadata.is_symlink() {
                Thing::Link(
                    std::fs::read_link(entry.path())
                        .expect("its target")
                        .into_os_string()
                        .into_string()
                        .expect("UTF-8"),
                )
            } else if metadata.is_dir() {
                pending.push(path.clone());
                Thing::Directory
            } else {
                Thing::File(
                    std::fs::read(entry.path()).expect("its bytes"),
                    metadata.permissions().mode() & 0o100 != 0,
                )
            };
            found.insert(path, thing);
        }
    }
    found
}

/// `version` checked out into `working`, taken from `base`.
fn checked_out(
    replica: &Path,
    version: &atomos_statement::Digest,
    base: Option<&atomos_statement::Digest>,
    working: &Path,
) -> Result<Written, Error> {
    let objects = Objects::read_only(replica).expect("the objects");
    checkout(&objects, version, base, working, &withheld())
}

#[test]
fn a_version_is_written_into_an_empty_directory_as_it_was_taken() {
    // Technique: known answer over every mode; oracle: decision 0375 --
    // a file at Git's `0644` or `0755`, a link as its target, an empty
    // directory kept.
    let (project, replica, working) = (directory(), directory(), directory());
    let things = [
        ("motd", Thing::File(b"hello".to_vec(), false)),
        ("bin/install", Thing::File(b"#!".to_vec(), true)),
        ("bin/latest", Thing::Link("install".to_owned())),
        ("empty", Thing::Directory),
    ];
    lay(project.path(), &things);
    let root = version(project.path(), replica.path(), &everything());
    let written = checked_out(replica.path(), &root, None, working.path()).expect("checked out");
    assert_eq!(written.removed, Vec::<String>::new());
    assert_eq!(
        written.written,
        ["bin", "bin/install", "bin/latest", "empty", "motd"]
    );
    assert_eq!(seen(working.path()), seen(project.path()));
    let mode = |path: &str| {
        std::fs::metadata(working.path().join(path))
            .expect("there")
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode("motd"), 0o644);
    assert_eq!(mode("bin/install"), 0o755);
    assert_eq!(
        checked_out(replica.path(), &root, None, working.path()).expect("again"),
        Written::default(),
        "a directory as the version has it is left as it is"
    );
}

#[test]
fn a_version_written_against_an_index_of_another_bit_reads_back_as_git_records_it() {
    // Technique: partition over what the index of the checkout written into
    // records of a file; oracle: roadmap M2.42 and M9.111 (decided) -- the
    // store reads a working directory as the build does, a file's
    // executable bit as Git records it where Git records the file. The
    // version's executable file is written at `0755`; where the index
    // records it `100644` it reads back as not executable, a change of the
    // person's the next checkout names and a snapshot takes, until it is
    // added to Git as the version has it.
    let within = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let (project, replica) = (
        git_index::Checkout::new(within, "store-project"),
        directory(),
    );
    let working = git_index::Checkout::new(within, "store-indexed");
    lay(
        project.path(),
        &[("hook", Thing::File(b"#!/bin/sh\n".to_vec(), true))],
    );
    let root = version(project.path(), replica.path(), &everything());
    git_index::recorded(working.top(), &[("checkout/hook", git_index::FILE)]);
    checked_out(replica.path(), &root, None, working.path()).expect("written");
    assert_eq!(
        std::fs::metadata(working.path().join("hook"))
            .expect("there")
            .permissions()
            .mode()
            & 0o777,
        0o755,
        "the version's mode on disk"
    );
    let again = checked_out(replica.path(), &root, None, working.path());
    assert!(
        matches!(&again, Err(Error::Differs { paths }) if paths == &["hook".to_owned()]),
        "{again:?}"
    );
    assert_ne!(
        version(working.path(), replica.path(), &everything()),
        root,
        "a snapshot takes Git's bit"
    );
    git_index::recorded(working.top(), &[("checkout/hook", git_index::EXECUTABLE)]);
    assert_eq!(
        checked_out(replica.path(), &root, None, working.path()).expect("again"),
        Written::default()
    );
    assert_eq!(version(working.path(), replica.path(), &everything()), root);
}

#[test]
fn a_checkout_replaces_what_nobody_changed_and_leaves_what_neither_names() {
    // Technique: state transition -- from one version to the next over a
    // directory nobody changed but for a file neither version names;
    // oracle: P1 -- what the version it was taken from has is the
    // version's to replace or take away, the rest is the person's.
    let (first, second, replica, working) = (directory(), directory(), directory(), directory());
    lay(
        first.path(),
        &[
            ("kept", Thing::File(b"same".to_vec(), false)),
            ("changed", Thing::File(b"old".to_vec(), false)),
            ("gone/deep/file", Thing::File(b"x".to_vec(), false)),
            ("becomes", Thing::File(b"a file".to_vec(), false)),
            ("relinked", Thing::Link("kept".to_owned())),
        ],
    );
    lay(
        second.path(),
        &[
            ("kept", Thing::File(b"same".to_vec(), false)),
            ("changed", Thing::File(b"new".to_vec(), true)),
            ("becomes/a", Thing::Link("../kept".to_owned())),
            ("added", Thing::File(b"+".to_vec(), false)),
            ("relinked", Thing::Link("changed".to_owned())),
        ],
    );
    let old = version(first.path(), replica.path(), &everything());
    let new = version(second.path(), replica.path(), &everything());
    checked_out(replica.path(), &old, None, working.path()).expect("the first");
    lay(
        working.path(),
        &[("mine.txt", Thing::File(b"note".to_vec(), false))],
    );
    let written =
        checked_out(replica.path(), &new, Some(&old), working.path()).expect("the second");
    assert_eq!(
        written.removed,
        ["becomes", "gone/deep/file", "gone/deep", "gone"],
        "a file replaced by a file is replaced in one rename, never taken away first"
    );
    assert_eq!(
        written.written,
        ["added", "becomes", "becomes/a", "changed", "relinked"],
        "a link replaced by a link is replaced in one rename too"
    );
    let mut expected = seen(second.path());
    expected.insert("mine.txt".to_owned(), Thing::File(b"note".to_vec(), false));
    assert_eq!(seen(working.path()), expected);
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_person_s_change_is_named_and_nothing_is_written() {
    // Technique: partition over what a person did since the version a
    // directory was taken from -- a file edited, made executable, removed,
    // replaced by a directory, a file put in a directory that goes, a file
    // edited in a directory that becomes a file; oracle:
    // P1 -- "a bug can lose work": every one is reported, and none is
    // overwritten, nor anything else written.
    let (first, second, replica, working) = (directory(), directory(), directory(), directory());
    lay(
        first.path(),
        &[
            ("edited", Thing::File(b"1".to_vec(), false)),
            ("flagged", Thing::File(b"1".to_vec(), false)),
            ("deleted", Thing::File(b"1".to_vec(), false)),
            ("swapped", Thing::File(b"1".to_vec(), false)),
            ("gone/kept", Thing::File(b"1".to_vec(), false)),
            ("kind/edited", Thing::File(b"1".to_vec(), false)),
            ("untouched", Thing::File(b"1".to_vec(), false)),
        ],
    );
    lay(
        second.path(),
        &[
            ("edited", Thing::File(b"2".to_vec(), false)),
            ("flagged", Thing::File(b"2".to_vec(), false)),
            ("deleted", Thing::File(b"2".to_vec(), false)),
            ("swapped", Thing::File(b"2".to_vec(), false)),
            ("kind", Thing::File(b"2".to_vec(), false)),
            ("untouched", Thing::File(b"2".to_vec(), false)),
        ],
    );
    let old = version(first.path(), replica.path(), &everything());
    let new = version(second.path(), replica.path(), &everything());
    checked_out(replica.path(), &old, None, working.path()).expect("the first");
    std::fs::write(working.path().join("edited"), b"mine").expect("edited");
    std::fs::write(working.path().join("kind/edited"), b"mine").expect("edited");
    std::fs::set_permissions(
        working.path().join("flagged"),
        std::fs::Permissions::from_mode(0o755),
    )
    .expect("flagged");
    std::fs::remove_file(working.path().join("deleted")).expect("deleted");
    std::fs::remove_file(working.path().join("swapped")).expect("swapped");
    lay(
        working.path(),
        &[
            ("swapped/inner", Thing::File(b"mine".to_vec(), false)),
            ("gone/mine", Thing::File(b"mine".to_vec(), false)),
        ],
    );
    let before = seen(working.path());
    let error = checked_out(replica.path(), &new, Some(&old), working.path()).expect_err("refused");
    assert!(
        matches!(&error, Error::Differs { paths } if paths == &["deleted", "edited", "flagged", "gone", "kind", "swapped"]),
        "{}",
        atomos_error::said(&error)
    );
    assert!(atomos_error::said(&error).contains("nothing was written"));
    assert_eq!(seen(working.path()), before, "nothing was written");
}

#[test]
fn a_version_naming_a_withheld_place_is_refused_before_anything_is_written() {
    // Technique: partition -- a version, and a version taken from, that
    // names the replica; oracle: research project-store.md §6.1 -- the
    // replica, the vault and the keys are no version's, so a version from
    // elsewhere can never write over them.
    let (replica, working) = (directory(), directory());
    let objects = Objects::open(replica.path()).expect("the objects");
    let blob = objects.write(Kind::Blob, b"forged").expect("a blob");
    let mut forged = Tree::new();
    forged.insert(
        "atomos.project.vault".parse().expect("a name"),
        Entry {
            mode: Mode::File,
            digest: blob,
        },
    );
    let forged = objects.write(Kind::Tree, &forged.bytes()).expect("a tree");
    let empty = objects
        .write(Kind::Tree, &Tree::new().bytes())
        .expect("the empty tree");
    drop(objects);
    for (version, base) in [(&forged, None), (&empty, Some(&forged))] {
        let error =
            checked_out(replica.path(), version, base, working.path()).expect_err("withheld");
        assert!(
            matches!(&error, Error::Withheld { path } if path == "atomos.project.vault"),
            "{}",
            atomos_error::said(&error)
        );
    }
    assert!(seen(working.path()).is_empty());
}

#[test]
fn a_version_whose_objects_are_missing_or_damaged_is_refused() {
    // Technique: fault injection -- a tree not in the store, a blob gone
    // beside one present, a tree's object not in the one encoding; oracle:
    // every object read is checked against its name and its form, all of
    // them before anything is written (P1).
    let (replica, working) = (directory(), directory());
    let objects = Objects::open(replica.path()).expect("the objects");
    let missing = Kind::Tree.name(b"");
    let malformed = objects.write(Kind::Tree, b"not a tree").expect("bytes");
    let present = objects.write(Kind::Blob, b"here").expect("a blob");
    let mut gone = Tree::new();
    gone.insert(
        "a-present".parse().expect("a name"),
        Entry {
            mode: Mode::File,
            digest: present,
        },
    );
    gone.insert(
        "motd".parse().expect("a name"),
        Entry {
            mode: Mode::File,
            digest: Kind::Blob.name(b"never written"),
        },
    );
    let gone = objects.write(Kind::Tree, &gone.bytes()).expect("a tree");
    drop(objects);
    assert!(matches!(
        checked_out(replica.path(), &missing, None, working.path()),
        Err(Error::Object(_))
    ));
    assert!(matches!(
        checked_out(replica.path(), &malformed, None, working.path()),
        Err(Error::Tree { name, .. }) if name == malformed
    ));
    let error = checked_out(replica.path(), &gone, None, working.path()).expect_err("gone");
    assert!(
        matches!(&error, Error::Object(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert!(atomos_error::said(&error).contains("holds no blob"));
    assert!(
        seen(working.path()).is_empty(),
        "the blob present was not written before the one gone was found"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn what_the_working_directory_cannot_show_or_take_is_said_by_its_path() {
    // Technique: fault injection over the working directory -- a socket
    // where the version has a file, a directory that cannot be listed, a
    // working directory below a file, one that cannot be written; oracle: §6 -- each refusal names its
    // place and its cause, and P1 -- nothing is written.
    let (project, replica) = (directory(), directory());
    lay(
        project.path(),
        &[
            ("motd", Thing::File(b"hi".to_vec(), false)),
            ("locked/inner", Thing::File(b"x".to_vec(), false)),
        ],
    );
    let old = version(project.path(), replica.path(), &everything());
    std::fs::remove_dir_all(project.path().join("locked")).expect("taken away");
    let new = version(project.path(), replica.path(), &everything());

    let socket = directory();
    // Bound through the directory's descriptor, whose path no checkout's
    // depth makes too long for an address (§5d rule 31).
    let held = std::fs::File::open(socket.path()).expect("the directory");
    let _bound = std::os::unix::net::UnixListener::bind(format!(
        "/proc/self/fd/{}/motd",
        std::os::fd::AsRawFd::as_raw_fd(&held)
    ))
    .expect("a socket where the version has a file");
    assert!(matches!(
        checked_out(replica.path(), &new, None, socket.path()),
        Err(Error::Working(_))
    ));

    let working = directory();
    checked_out(replica.path(), &old, None, working.path()).expect("the first");
    let locked = working.path().join("locked");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).expect("closed");
    let refused = checked_out(replica.path(), &new, Some(&old), working.path());
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755))
        .expect("opened again");
    let error = refused.expect_err("a directory that cannot be listed");
    assert!(
        matches!(&error, Error::Listing { path, .. } if path == "locked"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(locked.join("inner").is_file(), "nothing was taken away");

    let below = working.path().join("motd").join("below");
    let error = checked_out(replica.path(), &new, None, &below).expect_err("below a file");
    assert!(
        matches!(&error, Error::Working(_)),
        "{}",
        atomos_error::said(&error)
    );
    let objects = Objects::open(replica.path()).expect("the objects");
    let empty = objects
        .write(Kind::Tree, &Tree::new().bytes())
        .expect("the empty tree");
    drop(objects);
    let error = checked_out(replica.path(), &empty, None, &below).expect_err("not made");
    assert!(
        matches!(&error, Error::Write { path, .. } if *path == below.display().to_string()),
        "{}",
        atomos_error::said(&error)
    );

    let closed = directory();
    std::fs::set_permissions(closed.path(), std::fs::Permissions::from_mode(0o555))
        .expect("closed to writes");
    let refused = checked_out(replica.path(), &new, None, closed.path());
    std::fs::set_permissions(closed.path(), std::fs::Permissions::from_mode(0o755))
        .expect("opened again");
    let error = refused.expect_err("a directory that cannot be written");
    assert!(
        matches!(&error, Error::Write { path, .. } if path == "motd"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_link_whose_target_is_not_text_is_refused_where_it_would_be_written() {
    // Technique: fault injection -- a version from elsewhere whose link's
    // target is bytes no link a version takes has; oracle: decision 0375,
    // every link a version holds is UTF-8, as the build's reader reads one.
    let (replica, working) = (directory(), directory());
    let objects = Objects::open(replica.path()).expect("the objects");
    let target = objects.write(Kind::Blob, b"\xff").expect("a blob");
    let mut tree = Tree::new();
    tree.insert(
        "link".parse().expect("a name"),
        Entry {
            mode: Mode::Link,
            digest: target,
        },
    );
    let version = objects.write(Kind::Tree, &tree.bytes()).expect("a tree");
    drop(objects);
    let error = checked_out(replica.path(), &version, None, working.path()).expect_err("refused");
    assert!(
        matches!(&error, Error::Target { path } if path == "link"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(atomos_error::said(&error).contains("not UTF-8"));
    assert!(seen(working.path()).is_empty(), "nothing was written");
}

/// A version of one entry, `name` as `mode` of `bytes`, written into the
/// objects at `replica`: one a project could not have taken, as a version
/// from elsewhere could be.
fn forged(replica: &Path, name: &str, mode: Mode, bytes: &[u8]) -> atomos_statement::Digest {
    let objects = Objects::open(replica).expect("the objects");
    let digest = objects.write(mode.kind(), bytes).expect("an object");
    let mut tree = Tree::new();
    tree.insert(name.parse().expect("a name"), Entry { mode, digest });
    objects.write(Kind::Tree, &tree.bytes()).expect("a tree")
}

#[test]
fn a_version_naming_a_link_out_or_a_git_repository_is_refused() {
    // Technique: partition over what no version a project takes holds --
    // a link leading out, by an absolute target and by climbing, and a
    // Git repository; oracle: decision 0375 -- a version holds links
    // inside the project and no Git repository, and a checkout writes no
    // other, so a version from elsewhere cannot make one.
    let (replica, working) = (directory(), directory());
    for target in ["/etc/passwd", "../outside"] {
        let version = forged(replica.path(), "away", Mode::Link, target.as_bytes());
        let error =
            checked_out(replica.path(), &version, None, working.path()).expect_err("leads out");
        assert!(
            matches!(&error, Error::LeadsOut { path, target: led } if path == "away" && led == target),
            "{}",
            atomos_error::said(&error)
        );
    }
    let objects = Objects::open(replica.path()).expect("the objects");
    let empty = objects
        .write(Kind::Tree, &Tree::new().bytes())
        .expect("the empty tree");
    drop(objects);
    let git = forged(
        replica.path(),
        ".git",
        Mode::Directory,
        &Tree::new().bytes(),
    );
    for (version, base) in [(&git, None), (&empty, Some(&git))] {
        let error = checked_out(replica.path(), version, base, working.path()).expect_err("Git");
        assert!(
            matches!(&error, Error::Git { path } if path == ".git"),
            "{}",
            atomos_error::said(&error)
        );
    }
    assert!(seen(working.path()).is_empty(), "nothing was written");
}

#[test]
fn a_version_deeper_than_a_checkout_descends_is_refused() {
    // Technique: boundary -- a path below `MOST_DEPTH` directories, and one
    // below one more; oracle: decision 0375 -- a version from elsewhere
    // cannot make a checkout descend without end, and any project's depth
    // is written.
    let replica = directory();
    let objects = Objects::open(replica.path()).expect("the objects");
    let mut chain = vec![
        objects
            .write(Kind::Tree, &Tree::new().bytes())
            .expect("the empty tree"),
    ];
    for _ in 0..MOST_DEPTH + 2 {
        let mut tree = Tree::new();
        tree.insert(
            "d".parse().expect("a name"),
            Entry {
                mode: Mode::Directory,
                digest: *chain.last().expect("a tree"),
            },
        );
        chain.push(objects.write(Kind::Tree, &tree.bytes()).expect("a tree"));
    }
    drop(objects);
    let deepest = |levels: usize| vec!["d"; levels].join("/");

    let working = directory();
    let written = checked_out(replica.path(), &chain[MOST_DEPTH + 1], None, working.path())
        .expect("as deep as a checkout descends");
    assert_eq!(written.written.last(), Some(&deepest(MOST_DEPTH + 1)));

    let working = directory();
    let error = checked_out(replica.path(), &chain[MOST_DEPTH + 2], None, working.path())
        .expect_err("deeper");
    assert!(
        matches!(&error, Error::Deep { path } if *path == deepest(MOST_DEPTH + 2)),
        "{}",
        atomos_error::said(&error)
    );
    assert!(seen(working.path()).is_empty(), "nothing was written");
}

#[test]
fn inside_a_directory_both_versions_have_only_what_the_version_changes_is_written() {
    // Technique: state transition -- a directory in both versions, a file
    // in it changed between them, one the person edited that both versions
    // have alike, one the person added that neither names; oracle: P1 --
    // a checkout descends into the directory and replaces only what the
    // versions differ in and nobody changed; the person's edit and file
    // stay.
    let (first, second, replica, working) = (directory(), directory(), directory(), directory());
    lay(
        first.path(),
        &[
            ("etc/changed", Thing::File(b"1".to_vec(), false)),
            ("etc/alike", Thing::File(b"1".to_vec(), false)),
        ],
    );
    lay(
        second.path(),
        &[
            ("etc/changed", Thing::File(b"2".to_vec(), false)),
            ("etc/alike", Thing::File(b"1".to_vec(), false)),
        ],
    );
    let old = version(first.path(), replica.path(), &everything());
    let new = version(second.path(), replica.path(), &everything());
    checked_out(replica.path(), &old, None, working.path()).expect("the first");
    std::fs::write(working.path().join("etc/alike"), b"mine").expect("edited");
    lay(
        working.path(),
        &[("etc/added", Thing::File(b"mine".to_vec(), false))],
    );
    let written =
        checked_out(replica.path(), &new, Some(&old), working.path()).expect("the second");
    assert_eq!(written.removed, Vec::<String>::new());
    assert_eq!(written.written, ["etc/changed"]);
    let mut expected = seen(second.path());
    expected.insert("etc/alike".to_owned(), Thing::File(b"mine".to_vec(), false));
    expected.insert("etc/added".to_owned(), Thing::File(b"mine".to_vec(), false));
    assert_eq!(seen(working.path()), expected);
}

/// A version of `things`, each by its path -- a file's bytes, a link's
/// target, a directory -- written into the objects at `replica` as it is,
/// without a snapshot: one a project could not have taken, as a version
/// from elsewhere could be.
fn forged_tree(replica: &Path, things: &[(&str, Thing)]) -> atomos_statement::Digest {
    fn level(objects: &Objects, things: &[(String, Thing)]) -> atomos_statement::Digest {
        let mut tree = Tree::new();
        let mut below: BTreeMap<String, Vec<(String, Thing)>> = BTreeMap::new();
        for (path, thing) in things {
            if let Some((first, rest)) = path.split_once('/') {
                below
                    .entry(first.to_owned())
                    .or_default()
                    .push((rest.to_owned(), thing.clone()));
                continue;
            }
            let (mode, digest) = match thing {
                Thing::File(bytes, executable) => (
                    if *executable {
                        Mode::Executable
                    } else {
                        Mode::File
                    },
                    objects.write(Kind::Blob, bytes).expect("a blob"),
                ),
                Thing::Link(target) => (
                    Mode::Link,
                    objects
                        .write(Kind::Blob, target.as_bytes())
                        .expect("a blob"),
                ),
                Thing::Directory => {
                    below.entry(path.clone()).or_default();
                    continue;
                }
            };
            tree.insert(path.parse().expect("a name"), Entry { mode, digest });
        }
        for (name, inner) in below {
            tree.insert(
                name.parse().expect("a name"),
                Entry {
                    mode: Mode::Directory,
                    digest: level(objects, &inner),
                },
            );
        }
        objects.write(Kind::Tree, &tree.bytes()).expect("a tree")
    }
    let objects = Objects::open(replica).expect("the objects");
    let owned: Vec<(String, Thing)> = things
        .iter()
        .map(|(path, thing)| ((*path).to_owned(), thing.clone()))
        .collect();
    level(&objects, &owned)
}

#[test]
fn a_link_is_followed_through_the_version_as_the_kernel_would_follow_it() {
    // Technique: partition over a link's way through the version -- through
    // another link, to a file, through a file, to nothing, and the review's
    // chain: `p/q/b -> ../../z` and `p/q/a -> b/../../..`, each inside by
    // its words, out through the link on the way. Oracle: decision 0375 and
    // path_resolution(7) -- a version written out elsewhere means what it
    // meant, so a link it writes leads inside it however it is followed.
    let replica = directory();
    let mut things = vec![
        ("z/f", Thing::File(b"f".to_vec(), false)),
        ("p/q/b", Thing::Link("../../z".to_owned())),
        ("p/q/c", Thing::Link("b/f".to_owned())),
        ("p/q/d", Thing::Link("../../z/f/x/..".to_owned())),
        ("p/q/e", Thing::Link("gone".to_owned())),
    ];
    let inside = forged_tree(replica.path(), &things);
    let working = directory();
    checked_out(replica.path(), &inside, None, working.path()).expect("every link inside");
    assert_eq!(
        std::fs::read(working.path().join("p/q/c")).expect("through the links"),
        b"f"
    );
    things.push(("p/q/a", Thing::Link("b/../../..".to_owned())));
    let chained = forged_tree(replica.path(), &things);
    let working = directory();
    let error = checked_out(replica.path(), &chained, None, working.path()).expect_err("leads out");
    assert!(
        matches!(&error, Error::LeadsOut { path, target } if path == "p/q/a" && target == "b/../../.."),
        "{}",
        atomos_error::said(&error)
    );
    assert!(seen(working.path()).is_empty(), "nothing was written");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_checkout_cut_short_is_finished_by_running_it_again() {
    // Technique: fault injection -- a checkout cut short after its first
    // step by a directory nobody may write in, then run again from the same
    // version, beside a person's file under the name a link replacing `l`
    // was once staged under; oracle: the review's finding 3 -- a file or a
    // link replaced by a file or a link is replaced in one rename, never
    // taken away first, so a cut leaves each path as one version or the
    // other has it and a second run finishes what the first began -- and
    // decision 0375's "what neither version names is left alone" (the
    // self-review of 2026-12-30, finding 2: a link is staged under a name
    // of its own, never one a person's path may hold).
    let replica = directory();
    let old = forged_tree(
        replica.path(),
        &[
            ("a", Thing::File(b"1".to_vec(), false)),
            ("d/b", Thing::File(b"1".to_vec(), false)),
            ("l", Thing::Link("a".to_owned())),
        ],
    );
    let new = forged_tree(
        replica.path(),
        &[
            ("a", Thing::File(b"2".to_vec(), true)),
            ("d/b", Thing::File(b"2".to_vec(), false)),
            ("l", Thing::Link("d".to_owned())),
        ],
    );
    let working = directory();
    checked_out(replica.path(), &old, None, working.path()).expect("the first");
    let closed = working.path().join("d");
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o555)).expect("closed");
    let cut = checked_out(replica.path(), &new, Some(&old), working.path());
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755)).expect("opened");
    let error = cut.expect_err("cut short");
    assert!(
        matches!(&error, Error::Write { path, .. } if path == "d/b"),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        seen(working.path()).get("a"),
        Some(&Thing::File(b"2".to_vec(), true)),
        "replaced, not taken away"
    );
    assert_eq!(
        seen(working.path()).get("d/b"),
        Some(&Thing::File(b"1".to_vec(), false)),
        "as the version it was taken from has it"
    );
    std::fs::write(working.path().join(".replacing-l"), b"mine").expect("a person's");
    let finished = checked_out(replica.path(), &new, Some(&old), working.path()).expect("finished");
    assert_eq!(finished.removed, Vec::<String>::new());
    assert_eq!(finished.written, ["d/b", "l"]);
    let laid = directory();
    let expected = {
        checked_out(replica.path(), &new, None, laid.path()).expect("laid");
        seen(laid.path())
    };
    let mut found = seen(working.path());
    assert_eq!(
        found.remove(".replacing-l"),
        Some(Thing::File(b"mine".to_vec(), false)),
        "a person's, left alone"
    );
    assert_eq!(found, expected, "nothing left of the run cut short");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_checkout_cut_short_while_it_takes_away_is_finished_by_running_it_again() {
    // Technique: fault injection -- a checkout cut short by a directory
    // nobody may write in after it took away a file a directory replaces
    // (`k`) and a part of a directory a file replaces (`m/a`, not `m/z`),
    // then run again from the same version; oracle: decision 0375 as
    // amended 2026-12-30 -- what changes kind is taken away before anything
    // is written, and what a cut there left of it, nothing or a part of a
    // directory, is the checkout's own to finish (the self-review of
    // 2026-12-30, finding 3). Beside it, the boundary: a directory holding a
    // name the version it was taken from never had is a person's, and
    // refused.
    let replica = directory();
    let old = forged_tree(
        replica.path(),
        &[
            ("c/a", Thing::File(b"1".to_vec(), false)),
            ("k", Thing::File(b"1".to_vec(), false)),
            ("m/a/one", Thing::File(b"1".to_vec(), false)),
            ("m/z/two", Thing::File(b"1".to_vec(), false)),
        ],
    );
    let new = forged_tree(
        replica.path(),
        &[
            ("c/a", Thing::File(b"2".to_vec(), false)),
            ("k/x", Thing::File(b"2".to_vec(), false)),
            ("m", Thing::File(b"2".to_vec(), false)),
        ],
    );
    let working = directory();
    checked_out(replica.path(), &old, None, working.path()).expect("the first");
    let closed = working.path().join("m/z");
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o555)).expect("closed");
    let cut = checked_out(replica.path(), &new, Some(&old), working.path());
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755)).expect("opened");
    let error = cut.expect_err("cut short");
    assert!(
        matches!(&error, Error::Write { path, .. } if path == "m/z/two"),
        "{}",
        atomos_error::said(&error)
    );
    let left = seen(working.path());
    assert_eq!(
        left.get("k"),
        None,
        "taken away, its directory not yet made"
    );
    assert_eq!(left.get("m/a"), None, "a part of `m` taken away");
    assert_eq!(
        left.get("m/z/two"),
        Some(&Thing::File(b"1".to_vec(), false)),
        "the rest of `m` as it was"
    );
    let person_s = working.path().join("m/z/mine");
    std::fs::write(&person_s, b"mine").expect("a person's");
    let refused = checked_out(replica.path(), &new, Some(&old), working.path())
        .expect_err("a name `m` never had");
    assert!(
        matches!(&refused, Error::Differs { paths } if paths == &["m".to_owned()]),
        "{}",
        atomos_error::said(&refused)
    );
    std::fs::remove_file(&person_s).expect("taken back");
    let finished = checked_out(replica.path(), &new, Some(&old), working.path()).expect("finished");
    assert_eq!(finished.removed, ["m/z/two", "m/z", "m"]);
    let laid = directory();
    let expected = {
        checked_out(replica.path(), &new, None, laid.path()).expect("laid");
        seen(laid.path())
    };
    assert_eq!(
        seen(working.path()),
        expected,
        "nothing left of the run cut short"
    );
}

/// A thing a generated project holds: kept small, so that a case is quick.
fn things() -> impl Strategy<Value = Thing> {
    prop_oneof![
        (any::<[u8; 3]>(), any::<bool>())
            .prop_map(|(bytes, executable)| Thing::File(bytes.to_vec(), executable)),
        Just(Thing::Directory),
        "[a-c]{1,2}".prop_map(Thing::Link),
    ]
}

/// A generated project: paths of one or two names under `[a-c]`, so that
/// directories nest and links inside it often lead to something.
fn projects() -> impl Strategy<Value = BTreeMap<String, Thing>> {
    btree_map("[a-c]{1,2}(/[a-c]{1,2})?", things(), 0..10).prop_map(|laid| {
        // A path below one laid as a file or a link would be no path; the
        // directory a nested path wants wins.
        let mut kept = BTreeMap::new();
        for (path, thing) in laid {
            let below_a_thing = path.rsplit_once('/').is_some_and(|(above, _)| {
                matches!(kept.get(above), Some(Thing::File(..) | Thing::Link(_)))
            });
            if !below_a_thing {
                kept.insert(path, thing);
            }
        }
        kept
    })
}

proptest! {
    // Each case lays a project on the file system, takes a version, writes
    // it out and takes it again: a sixteenth of the default count keeps the
    // target under a second a case.
    #![proptest_config(atomos_testkit::properties::with_cases(16))]

    #[test]
    fn a_version_checked_out_into_an_empty_directory_is_taken_again_as_itself(project in projects()) {
        // Technique: property-based (round trip); oracle: research
        // project-store.md §6.2's canonical encoding -- snapshot, then
        // checkout into an empty directory, then snapshot, gives the same
        // tree name, and the same things on disk.
        let (laid, replica, working) = (directory(), directory(), directory());
        let things: Vec<(&str, Thing)> = project.iter().map(|(path, thing)| (path.as_str(), thing.clone())).collect();
        lay(laid.path(), &things);
        let root = version(laid.path(), replica.path(), &everything());
        checked_out(replica.path(), &root, None, working.path()).expect("checked out");
        prop_assert_eq!(version(working.path(), replica.path(), &everything()), root);
        prop_assert_eq!(seen(working.path()), seen(laid.path()));
    }
}

#[test]
fn a_link_a_run_cut_short_staged_is_swept_and_nothing_else_is() {
    // Technique: equivalence partitions over what lies beside a version's
    // paths -- a link of exactly the staging's form, at the top and in a
    // directory both versions have; a file of that form, a person's; a
    // link of the prefix and another name; a link of the form that the
    // version itself names -- and a working directory not there yet.
    // Oracle: the review of 2026-12-30, finding 1, as the coordinator
    // decided it (b): a checkout sweeps only links of exactly its own
    // staging's form, `temporary::is_random_name`, which neither version
    // names; a person's names stay.
    let replica = directory();
    let staged = ".replacing-0123456789abcdef";
    let old = forged_tree(
        replica.path(),
        &[
            ("d/a", Thing::File(b"1".to_vec(), false)),
            ("l", Thing::Link("d".to_owned())),
        ],
    );
    let new = forged_tree(
        replica.path(),
        &[
            ("d/a", Thing::File(b"2".to_vec(), false)),
            ("l", Thing::Link("d/a".to_owned())),
            (".replacing-fedcba9876543210", Thing::Link("d".to_owned())),
        ],
    );
    let absent = directory();
    let made = absent.path().join("new");
    checked_out(replica.path(), &old, None, &made).expect("made where it is not there");
    assert_eq!(seen(&made).get("l"), Some(&Thing::Link("d".to_owned())));
    let working = directory();
    checked_out(replica.path(), &old, None, working.path()).expect("the first");
    let at = |path: &str| working.path().join(path);
    std::os::unix::fs::symlink("d", at(staged)).expect("left at the top");
    std::os::unix::fs::symlink("a", at(&format!("d/{staged}"))).expect("left below");
    std::fs::write(at(".replacing-89abcdef01234567"), b"mine").expect("a person's");
    std::os::unix::fs::symlink("d", at(".replacing-mine")).expect("a person's link");
    std::os::unix::fs::symlink("d", at(".replacing-fedcba9876543210")).expect("the version's");
    let finished =
        checked_out(replica.path(), &new, Some(&old), working.path()).expect("checked out");
    assert_eq!(finished.removed, [staged.to_owned(), format!("d/{staged}")]);
    let mut found = seen(working.path());
    assert_eq!(
        found.remove(".replacing-89abcdef01234567"),
        Some(Thing::File(b"mine".to_vec(), false)),
        "a person's file, left alone"
    );
    assert_eq!(
        found.remove(".replacing-mine"),
        Some(Thing::Link("d".to_owned())),
        "a link of another name, left alone"
    );
    let laid = directory();
    checked_out(replica.path(), &new, None, laid.path()).expect("laid");
    assert_eq!(
        found,
        seen(laid.path()),
        "the staged links gone, the version's kept"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn what_is_neither_version_s_nor_a_cut_s_leftover_is_refused_by_its_path() {
    // Technique: fault injection and equivalence partitions -- a directory
    // both versions have that cannot be listed, where the sweep looks for
    // its own staged links; a file the version replaces by a directory,
    // edited by a person, which is neither version's nor what a cut leaves.
    // Oracle: §6 -- a refusal names its place and its cause -- and decision
    // 0375 as amended 2026-12-30: only nothing, or a part of a directory
    // taken away, is a cut's leftover; a person's edit is refused, and
    // nothing is written.
    let replica = directory();
    let old = forged_tree(
        replica.path(),
        &[
            ("d/a", Thing::File(b"1".to_vec(), false)),
            ("k", Thing::File(b"1".to_vec(), false)),
        ],
    );
    let new = forged_tree(
        replica.path(),
        &[
            ("d/a", Thing::File(b"2".to_vec(), false)),
            ("k/x", Thing::File(b"2".to_vec(), false)),
        ],
    );
    let working = directory();
    checked_out(replica.path(), &old, None, working.path()).expect("the first");
    let closed = working.path().join("d");
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).expect("closed");
    let refused = checked_out(replica.path(), &new, Some(&old), working.path());
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755)).expect("opened");
    let error = refused.expect_err("a directory that cannot be listed");
    assert!(
        matches!(&error, Error::Listing { path, .. } if path == "d"),
        "{}",
        atomos_error::said(&error)
    );
    std::fs::write(working.path().join("k"), b"mine").expect("a person's edit");
    let error =
        checked_out(replica.path(), &new, Some(&old), working.path()).expect_err("a person's edit");
    assert!(
        matches!(&error, Error::Differs { paths } if paths == &["k".to_owned()]),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        seen(working.path()).get("d/a"),
        Some(&Thing::File(b"1".to_vec(), false)),
        "nothing was written"
    );
}

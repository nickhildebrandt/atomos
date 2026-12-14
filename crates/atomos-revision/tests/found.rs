// SPDX-License-Identifier: Apache-2.0

//! What a build is made from, as `found` tells it from a repository written
//! as Git writes one: the commit and its day, clean or dirty -- and why it
//! is dirty or unknown where it cannot be shown -- and what a build script
//! is to watch to tell it again.

mod common;

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use atomos_revision::{BuiltFrom, Error, Found, Revision, directive, found};

use common::{ASSUME_VALID, Kind, MANIFEST, Name, Repository, Staged, mode};

/// A change to a checkout, and what it is.
type Change = (&'static str, fn(&Repository));

/// A change to a checkout Git made, at its top, and what it is.
type Changed = (&'static str, fn(&Path));

/// What the repository holding `manifest` was found to be made from.
fn read(manifest: &Path) -> Found {
    found((None, None), manifest).expect("nothing stated")
}

/// The revision found, which must be one.
fn revision(found: &Found) -> &Revision {
    match &found.built_from {
        BuiltFrom::Revision(revision) => revision,
        BuiltFrom::Unknown => panic!("unknown: {:?}", found.reason),
    }
}

/// Whether what was found is `commit`, dirty or not -- and the reason a
/// dirty one gives, which a clean one does not.
fn is<'f>(found: &'f Found, commit: &Name, dirty: bool) -> &'f str {
    let revision = revision(found);
    let marker = if dirty { "-dirty" } else { "" };
    assert_eq!(
        revision.to_string(),
        format!("{}{marker} 2025-12-12", hex::encode(commit)),
        "{:?}",
        found.reason
    );
    assert_eq!(found.reason.is_some(), dirty, "{:?}", found.reason);
    found.reason.as_deref().unwrap_or_default()
}

/// Why it is not known, which it must not be.
fn unknown(found: &Found) -> &str {
    assert_eq!(found.built_from, BuiltFrom::Unknown);
    assert_eq!(found.built_from.to_string(), "unknown");
    assert_eq!(found.built_from.commit(), None);
    assert_eq!(found.built_from.day(), None);
    found.reason.as_deref().expect("why")
}

#[test]
fn a_clean_checkout_names_its_commit_and_the_day_it_was_committed() {
    let (repository, commit) = Repository::clean(&[
        Staged::file("README", b"read me\n"),
        Staged {
            mode: mode::EXECUTABLE,
            ..Staged::file("bin/run", b"#!/bin/sh\n")
        },
        Staged {
            mode: mode::LINK,
            ..Staged::file("link", b"README")
        },
    ]);
    let found = read(&repository.manifest());
    is(&found, &commit, false);
    assert_eq!(found.built_from.commit(), Some(hex::encode(commit)));
    assert_eq!(found.built_from.day().as_deref(), Some("2025-12-12"));
    let git = repository.git();
    // The references and every regular file tracked, each by its own path
    // -- exactly these; not the index, which `git status` writes again
    // meaning the same, nor the configuration, which every worktree shares
    // and much rewrites that changes no byte built.
    repository.write(".git/config", b"[core]\n\trepositoryformatversion = 0\n");
    let found = read(&repository.manifest());
    assert_eq!(
        found.watched,
        [
            git.join("HEAD"),
            git.join("refs/heads/main"),
            repository.root().join("README"),
            repository.root().join("bin/run"),
            repository.root().join(MANIFEST),
        ]
    );
    // `info/`, where the exclude and attributes files are made, which
    // change how the same bytes are judged; a socket, which is no file Git
    // tracks or counts; and an empty directory, which Git does not count
    // either: none is watched.
    std::fs::create_dir(git.join("info")).expect("info");
    let _socket =
        std::os::unix::net::UnixListener::bind(repository.root().join("socket")).expect("a socket");
    std::fs::create_dir(repository.root().join("empty")).expect("an empty directory");
    let found = read(&repository.manifest());
    is(&found, &commit, false);
    assert!(
        !found
            .watched
            .iter()
            .any(|path| path.starts_with(git.join("info")))
    );
    no_directory_of_the_working_tree(&found, repository.root());
}

/// That `found` watches no directory of the working tree at `root`, nor a
/// link: Cargo would watch everything beneath the one, and what the other
/// leads to.
fn no_directory_of_the_working_tree(found: &Found, root: &Path) {
    for path in &found.watched {
        if path.starts_with(root) && !path.starts_with(root.join(".git")) {
            let kind = std::fs::symlink_metadata(path).expect("there").file_type();
            assert!(kind.is_file(), "{} is watched, and no file", path.display());
        }
    }
}

#[test]
fn a_tree_that_is_not_its_commit_is_dirty_saying_how_it_differs() {
    let files = [
        Staged::file("README", b"read me\n"),
        Staged {
            mode: mode::EXECUTABLE,
            ..Staged::file("bin/run", b"#!/bin/sh\n")
        },
        Staged {
            mode: mode::LINK,
            ..Staged::file("link", b"README")
        },
    ];
    let changes: [Change; 12] = [
        ("README has changed", |at| {
            at.write("README", b"read me again\n");
        }),
        ("README is not there", |at| {
            std::fs::remove_file(at.root().join("README")).expect("removed");
        }),
        ("bin/run has another mode", |at| {
            std::fs::set_permissions(
                at.root().join("bin/run"),
                std::fs::Permissions::from_mode(0o644),
            )
            .expect("its mode");
        }),
        ("README has another mode", |at| {
            std::fs::set_permissions(
                at.root().join("README"),
                std::fs::Permissions::from_mode(0o755),
            )
            .expect("its mode");
        }),
        // A file a directory is a file gone, as `git status` says it.
        ("README is not there", |at| {
            std::fs::remove_file(at.root().join("README")).expect("removed");
            std::fs::create_dir(at.root().join("README")).expect("a directory");
        }),
        ("link has changed", |at| {
            std::fs::remove_file(at.root().join("link")).expect("removed");
            std::os::unix::fs::symlink("bin/run", at.root().join("link")).expect("a link");
        }),
        ("link is of another kind", |at| {
            std::fs::remove_file(at.root().join("link")).expect("removed");
            at.write("link", b"README");
        }),
        ("README is of another kind", |at| {
            std::fs::remove_file(at.root().join("README")).expect("removed");
            std::os::unix::fs::symlink("bin/run", at.root().join("README")).expect("a link");
        }),
        // A socket is no file, and is not read.
        ("README is of another kind", |at| {
            std::fs::remove_file(at.root().join("README")).expect("removed");
            std::os::unix::net::UnixListener::bind(at.root().join("README")).expect("a socket");
        }),
        // A file reached through a link to a directory is not there to Git,
        // whatever the directory holds.
        ("bin/run is not there", |at| {
            std::fs::rename(at.root().join("bin"), at.root().join("elsewhere")).expect("moved");
            std::os::unix::fs::symlink("elsewhere", at.root().join("bin")).expect("a link");
        }),
        (
            "README is staged otherwise than the commit holds it",
            |at| {
                let mut staged = vec![Staged::file(MANIFEST, b"[package]\n")];
                staged.push(Staged::file("README", b"read me again\n"));
                staged.sort_by(|a, b| a.path.cmp(&b.path));
                at.write("README", b"read me again\n");
                at.check_out(&staged);
            },
        ),
        (
            "bin/run is staged otherwise than the commit holds it",
            |at| {
                // Staged, and the file changed back: the index is not the commit.
                let mut staged = vec![
                    Staged::file(MANIFEST, b"[package]\n"),
                    Staged::file("README", b"read me\n"),
                    Staged::file("bin/run", b"#!/bin/sh\n"),
                    Staged {
                        mode: mode::LINK,
                        ..Staged::file("link", b"README")
                    },
                ];
                staged.sort_by(|a, b| a.path.cmp(&b.path));
                at.stage(&staged);
            },
        ),
    ];
    for (said, change) in changes {
        let (repository, commit) = Repository::clean(&files);
        change(&repository);
        let found = read(&repository.manifest());
        assert_eq!(
            is(&found, &commit, true),
            format!("the tree is not its commit: {said}")
        );
        assert_eq!(
            found.built_from.commit(),
            Some(format!("{}-dirty", hex::encode(commit))),
            "{said}"
        );
    }
}

#[test]
fn a_file_that_cannot_be_read_leaves_the_tree_doubted() {
    let (repository, commit) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    let readme = repository.root().join("README");
    std::fs::set_permissions(&readme, std::fs::Permissions::from_mode(0o000)).expect("shut");
    let found = read(&repository.manifest());
    std::fs::set_permissions(&readme, std::fs::Permissions::from_mode(0o644)).expect("open");
    assert_eq!(
        is(&found, &commit, true),
        "the tree cannot be shown to be its commit: README cannot be read: Permission denied (os \
         error 13)"
    );
    // A directory that may be listed and not searched: what it holds is
    // there, and cannot be looked at.
    let (repository, commit) = Repository::clean(&[Staged::file("docs/README", b"read me\n")]);
    let docs = repository.root().join("docs");
    std::fs::set_permissions(&docs, std::fs::Permissions::from_mode(0o600)).expect("shut");
    let found = read(&repository.manifest());
    std::fs::set_permissions(&docs, std::fs::Permissions::from_mode(0o755)).expect("open");
    assert_eq!(
        is(&found, &commit, true),
        "the tree cannot be shown to be its commit: docs/README cannot be read: Permission denied \
         (os error 13)"
    );
}

#[test]
fn a_file_nobody_added_makes_a_tree_dirty_unless_the_repository_ignores_it() {
    // A file a build script would hash, a build script, Cargo's own
    // configuration, a repository inside: each changes what is built.
    for (path, said) in [
        (
            "notes.txt",
            "notes.txt is in no commit, and nothing ignores it",
        ),
        (
            "crate/src/scratch.rs",
            "crate/src/scratch.rs is in no commit, and nothing ignores it",
        ),
        (
            "crate/build.rs",
            "crate/build.rs is in no commit, and nothing ignores it",
        ),
        (
            ".cargo/config",
            ".cargo/config is in no commit, and nothing ignores it",
        ),
        (
            "inner/.git/HEAD",
            "inner/ is another repository, in no commit",
        ),
    ] {
        let (repository, commit) = Repository::clean(&[Staged::file("README", b"read me\n")]);
        if let Some(inner) = path.strip_suffix("/.git/HEAD") {
            // A repository Git would take for one: its HEAD, objects and
            // references.
            repository.write(path, b"ref: refs/heads/main\n");
            for directory in ["objects", "refs/heads"] {
                std::fs::create_dir_all(repository.root().join(inner).join(".git").join(directory))
                    .expect("its directory");
            }
        } else {
            repository.write(path, b"not added\n");
        }
        let found = read(&repository.manifest());
        assert_eq!(
            is(&found, &commit, true),
            format!("the tree is not its commit: {said}"),
            "{path}"
        );
    }
    // A `.git` no Git would take for a repository is nothing but a name
    // Git never tracks, as `git status` passes it over.
    let (repository, commit) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    repository.write("junk/.git/HEAD", b"not added\n");
    is(&read(&repository.manifest()), &commit, false);
    // What a `.gitignore` the commit holds, or the repository's own
    // exclude file, ignores is no part of it.
    let ignoring = [
        Staged::file(".gitignore", b"/target/\n*.bak\n!keep.bak\n"),
        Staged::file("README", b"read me\n"),
    ];
    let (repository, commit) = Repository::clean(&ignoring);
    repository.write("target/debug/atomos", b"built\n");
    repository.write("crate/old.bak", b"a backup\n");
    repository.write(".git/info/exclude", b"# mine\n/scratch/\n");
    repository.write("scratch/notes", b"mine\n");
    let found = read(&repository.manifest());
    is(&found, &commit, false);
    assert!(
        !found
            .watched
            .iter()
            .any(|path| path.starts_with(repository.root().join("target")))
    );
    no_directory_of_the_working_tree(&found, repository.root());
    // A negated pattern says a path is not ignored after all: it counts,
    // and is watched, so that its removal is seen.
    repository.write("keep.bak", b"kept\n");
    let found = read(&repository.manifest());
    let reason = is(&found, &commit, true).to_owned();
    assert!(reason.contains("keep.bak is in no commit"), "{reason}");
    assert!(found.watched.contains(&repository.root().join("keep.bak")));
    // And what an ignored directory holds that the index tracks is watched,
    // each path where it is.
    let (repository, commit) = Repository::clean(&[
        Staged::file(".gitignore", b"/vendor/\n"),
        Staged::file("vendor/kept", b"forced\n"),
    ]);
    repository.write("vendor/new", b"ignored\n");
    let found = read(&repository.manifest());
    is(&found, &commit, false);
    assert!(
        found
            .watched
            .contains(&repository.root().join("vendor/kept"))
    );
    assert!(!found.watched.contains(&repository.root().join("vendor")));
}

#[test]
fn what_cannot_be_read_of_the_working_tree_makes_it_dirty_saying_what() {
    let shut = |path: &Path| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).expect("shut");
    };
    let open = |path: &Path| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("open");
    };
    let (repository, commit) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    repository.write("locked/inside", b"x\n");
    shut(&repository.root().join("locked"));
    let found = read(&repository.manifest());
    open(&repository.root().join("locked"));
    assert_eq!(
        is(&found, &commit, true),
        "the tree cannot be shown to be its commit: the walk could not list 1 of the working \
         tree's directories, and what they hold is not known"
    );
    let (repository, commit) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    repository.write("sub/.gitignore", b"*\n");
    shut(&repository.root().join("sub/.gitignore"));
    let found = read(&repository.manifest());
    open(&repository.root().join("sub/.gitignore"));
    let reason = is(&found, &commit, true);
    assert!(
        reason.starts_with("the tree cannot be shown to be its commit: ")
            && reason.contains("Permission denied"),
        "{reason}"
    );
}

#[test]
fn a_submodule_s_checkout_is_neither_walked_nor_watched() {
    let (repository, commit) = Repository::clean(&[Staged {
        mode: mode::COMMIT,
        ..Staged::file("module", b"")
    }]);
    repository.write("module/file", b"another repository's\n");
    let found = read(&repository.manifest());
    assert!(is(&found, &commit, true).contains("module is a submodule"));
    assert!(
        !found
            .watched
            .iter()
            .any(|path| path.starts_with(repository.root().join("module")))
    );
}

#[test]
fn what_the_index_holds_and_no_tree_does_makes_a_tree_dirty() {
    // A path in conflict, one to be added, one a sparse checkout leaves out,
    // a submodule, and a directory a sparse index would hold.
    for (stage, extended, file_mode, how) in [
        (2, 0, mode::FILE, "is in conflict"),
        (0, 0x2000, mode::FILE, "is to be added, and not yet staged"),
        (
            0,
            0x4000,
            mode::FILE,
            "is left out of the working tree by a sparse checkout",
        ),
        (
            0,
            0,
            mode::COMMIT,
            "is a submodule, whose checkout is not read",
        ),
        (
            0,
            0,
            mode::DIRECTORY,
            "is a directory in the index, which only a sparse one holds",
        ),
    ] {
        let (repository, commit) = Repository::clean(&[Staged::file("README", b"read me\n")]);
        let staged = [
            Staged {
                stage,
                extended,
                mode: file_mode,
                ..Staged::file("README", b"read me\n")
            },
            Staged::file(MANIFEST, b"[package]\n"),
        ];
        std::fs::write(repository.git().join("index"), common::index(3, &staged))
            .expect("the index");
        let found = read(&repository.manifest());
        assert_eq!(
            is(&found, &commit, true),
            format!("the tree is not its commit: README {how}")
        );
    }
}

#[test]
fn a_branch_only_packed_refs_holds_is_watched_there_and_where_its_file_would_be() {
    let (repository, commit) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    std::fs::remove_file(repository.git().join("refs/heads/main")).expect("removed");
    repository.write(
        ".git/packed-refs",
        format!(
            "# pack-refs with: peeled fully-peeled sorted \n{} refs/heads/main\n",
            hex::encode(commit)
        )
        .as_bytes(),
    );
    let found = read(&repository.manifest());
    is(&found, &commit, false);
    assert!(
        found
            .watched
            .contains(&repository.git().join("packed-refs"))
    );
    assert!(
        found.watched.contains(&repository.git().join("refs/heads")),
        "where a commit would write the branch's file"
    );
}

#[test]
fn a_linked_worktree_finds_its_commit_through_the_common_directory() {
    let (repository, commit) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    // The worktree's own directory under the common one: its HEAD, its
    // index, `commondir`; the working tree's `.git` a file naming it.
    let own = repository.git().join("worktrees/other");
    std::fs::create_dir_all(&own).expect("its directory");
    let worktree = tempfile::Builder::new()
        .prefix("worktree-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    for (path, bytes) in [
        ("crate/Cargo.toml", &b"[package]\n"[..]),
        ("README", b"read me\n"),
    ] {
        let at = worktree.path().join(path);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("its directory");
        std::fs::write(at, bytes).expect("written");
    }
    std::fs::write(
        worktree.path().join(".git"),
        format!("gitdir: {}\n", own.display()),
    )
    .expect("the .git file");
    std::fs::write(own.join("commondir"), "../..\n").expect("commondir");
    std::fs::write(own.join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");
    std::fs::copy(repository.git().join("index"), own.join("index")).expect("the index");
    let found = read(&worktree.path().join(MANIFEST));
    is(&found, &commit, false);
    // Its own HEAD, and what ties it to the common directory; never its
    // index.
    for watched in [
        own.join("HEAD"),
        own.join("commondir"),
        worktree.path().join(".git"),
    ] {
        assert!(found.watched.contains(&watched), "{}", watched.display());
    }
    assert!(!found.watched.contains(&own.join("index")));
}

#[test]
fn objects_another_directory_holds_are_found_through_its_alternates() {
    let (repository, _) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    let elsewhere = tempfile::Builder::new()
        .prefix("alternate-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    let tree = repository.tree(&[
        Staged::file(MANIFEST, b"[package]\n"),
        Staged::file("README", b"read me\n"),
    ]);
    let commit = Repository::loose_in(
        elsewhere.path(),
        Kind::Commit,
        &common::commit(&tree, "kept elsewhere"),
    );
    repository.write(
        ".git/objects/info/alternates",
        format!("# shared\n\n{}\n", elsewhere.path().display()).as_bytes(),
    );
    repository.branch(&commit);
    is(&read(&repository.manifest()), &commit, false);
}

#[test]
fn an_object_whose_bytes_its_name_is_not_the_hash_of_decides_nothing() {
    // A loose object gitoxide reads without hashing it again, and an
    // alternate store may be another user's: whatever is stored under the
    // commit's name, the commit read is the one named, or none.
    let forge = |repository: &Repository, name: &Name, bytes: &[u8], kind: Kind| {
        let hexadecimal = hex::encode(name);
        std::fs::write(
            repository
                .git()
                .join("objects")
                .join(&hexadecimal[..2])
                .join(&hexadecimal[2..]),
            common::deflated(&common::envelope(kind, bytes)),
        )
        .expect("forged");
    };
    let (repository, commit) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    let tree = repository.tree(&[
        Staged::file(MANIFEST, b"[package]\n"),
        Staged::file("README", b"read me\n"),
    ]);
    forge(
        &repository,
        &commit,
        &common::commit(&tree, "committed another day"),
        Kind::Commit,
    );
    let said = format!(
        "the object stored as {} is not the one that name is the hash of, and is not read: an \
         object store holds what it was not given",
        hex::encode(commit)
    );
    assert_eq!(
        unknown(&read(&repository.manifest())),
        format!("the commit is not known: {said}")
    );
    let head = hex::encode(commit);
    let stated = found((Some(&head), Some("2025-12-12")), &repository.manifest()).expect("stated");
    assert_eq!(stated.built_from.commit(), Some(format!("{head}-dirty")));
    // The commit's tree stored as the index's, which holds a change staged:
    // the index is held to the commit by name, and the trees as stored only
    // word the reason -- here, that they show nothing.
    let (repository, commit) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    let committed = repository.tree(&[
        Staged::file(MANIFEST, b"[package]\n"),
        Staged::file("README", b"read me\n"),
    ]);
    let changed = [
        Staged::file("README", b"read me again\n"),
        Staged::file(MANIFEST, b"[package]\n"),
    ];
    repository.check_out(&changed);
    let index_tree = repository.tree(&changed);
    let hexadecimal = hex::encode(index_tree);
    let stored = std::fs::read(
        repository
            .git()
            .join("objects")
            .join(&hexadecimal[..2])
            .join(&hexadecimal[2..]),
    )
    .expect("the index's tree");
    let place = hex::encode(committed);
    std::fs::write(
        repository
            .git()
            .join("objects")
            .join(&place[..2])
            .join(&place[2..]),
        stored,
    )
    .expect("forged");
    assert_eq!(
        is(&read(&repository.manifest()), &commit, true),
        format!(
            "the tree is not its commit: the index holds another tree than the commit's, {place}, \
             and the commit's trees, as stored, show no path that differs"
        )
    );
}

#[test]
fn a_manifest_neither_staged_nor_committed_is_looked_for_in_trees_held_to_their_names() {
    // The index holds nothing: whether the commit has the manifest is read
    // from its trees, each hashed again.
    let (repository, _) = Repository::clean(&[]);
    let tree = repository.tree(&[Staged::file(MANIFEST, b"[package]\n")]);
    let hexadecimal = hex::encode(tree);
    std::fs::write(
        repository
            .git()
            .join("objects")
            .join(&hexadecimal[..2])
            .join(&hexadecimal[2..]),
        common::deflated(&common::envelope(Kind::Tree, b"")),
    )
    .expect("forged");
    repository.stage(&[]);
    let why = unknown(&read(&repository.manifest())).to_owned();
    assert!(
        why.contains("in its working tree, and its commit's trees cannot be read: the object ")
            && why.contains("is not the one that name is the hash of"),
        "{why}"
    );
    // A tree named rightly and written as no tree is.
    let (repository, _) = Repository::clean(&[]);
    let garbage = repository.loose(Kind::Tree, b"no tree");
    let commit = repository.loose(Kind::Commit, &common::commit(&garbage, "a broken tree"));
    repository.branch(&commit);
    repository.stage(&[]);
    let why = unknown(&read(&repository.manifest())).to_owned();
    assert!(
        why.ends_with(&format!(
            "its commit's trees cannot be read: the object {} is not written as one of its kind is",
            hex::encode(garbage)
        )),
        "{why}"
    );
}

#[test]
fn a_file_is_hashed_whatever_the_index_records_of_it_and_whatever_it_is_flagged() {
    // An index that records each file as Git does -- its times, inode and
    // size -- and a configuration that compares fewer of them: a file
    // changed, its size kept and its time put back, matches every one.
    let (repository, commit) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    let staged = [
        Staged::file("README", b"read me\n"),
        Staged::file(MANIFEST, b"[package]\n"),
    ];
    put_back(&repository.root().join("README"));
    put_back(&repository.manifest());
    std::fs::write(
        repository.git().join("index"),
        common::recorded(repository.root(), &staged),
    )
    .expect("the index");
    repository.write(
        ".git/config",
        b"[core]\n\trepositoryformatversion = 0\n\ttrustctime = false\n\tcheckStat = minimal\n",
    );
    is(&read(&repository.manifest()), &commit, false);
    repository.write("README", b"read mE\n");
    put_back(&repository.root().join("README"));
    assert_eq!(
        std::fs::metadata(repository.root().join("README"))
            .expect("there")
            .mtime(),
        i64::try_from(LONG_PAST).expect("small")
    );
    assert_eq!(
        is(&read(&repository.manifest()), &commit, true),
        "the tree is not its commit: README has changed"
    );
    // `git update-index --assume-unchanged`: an entry Git skips.
    let (repository, commit) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    repository.stage(&[
        Staged {
            flags: ASSUME_VALID,
            ..Staged::file("README", b"read me\n")
        },
        Staged::file(MANIFEST, b"[package]\n"),
    ]);
    is(&read(&repository.manifest()), &commit, false);
    repository.write("README", b"read me again\n");
    assert_eq!(
        is(&read(&repository.manifest()), &commit, true),
        "the tree is not its commit: README has changed"
    );
}

/// A time long before any index a test writes: 2020-09-13T12:26:40Z, in
/// seconds since the epoch -- a point in time, not a wait.
const LONG_PAST: u64 = 1_600_000_000;

/// The file at `path` given back the time [`LONG_PAST`].
fn put_back(path: &Path) {
    std::fs::File::options()
        .write(true)
        .open(path)
        .expect("open")
        .set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(LONG_PAST))
        .expect("its time");
}

/// A way a clone's own configuration or attributes could have a tree that
/// differs from its commit read as clean, Git's own comparison and walk
/// following it.
struct Weakened {
    /// What the configuration says beside the format's version.
    configuration: &'static str,
    /// What the commit holds beside `README`, `link` -- a link to it --
    /// and the manifest.
    committed: &'static [(&'static str, &'static [u8])],
    /// The checkout made to differ in that one respect.
    change: fn(&Repository),
    /// How the tree is said to differ.
    said: &'static str,
}

#[test]
fn nothing_a_clone_s_configuration_says_hides_a_difference() {
    each_dirty(&[
        // The executable bit, not compared.
        Weakened {
            configuration: "[core]\n\tfileMode = false\n",
            committed: &[],
            change: |at| {
                std::fs::set_permissions(
                    at.root().join("README"),
                    std::fs::Permissions::from_mode(0o755),
                )
                .expect("its mode");
            },
            said: "README has another mode",
        },
        // A link compared as a file holding its target.
        Weakened {
            configuration: "[core]\n\tsymlinks = false\n",
            committed: &[],
            change: |at| {
                std::fs::remove_file(at.root().join("link")).expect("removed");
                at.write("link", b"README");
            },
            said: "link is of another kind",
        },
        // A file beside a tracked one of another case taken for it...
        Weakened {
            configuration: "[core]\n\tignoreCase = true\n",
            committed: &[],
            change: |at| at.write("readme", b"another\n"),
            said: "readme is in no commit, and nothing ignores it",
        },
        // ... and a pattern ignoring a path of any case.
        Weakened {
            configuration: "[core]\n\tignoreCase = true\n",
            committed: &[(".gitignore", b"/target/\n")],
            change: |at| at.write("TARGET/built", b"built\n"),
            said: "TARGET/built is in no commit, and nothing ignores it",
        },
        // A name in decomposed Unicode taken for the tracked one composed.
        Weakened {
            configuration: "[core]\n\tprecomposeUnicode = true\n",
            committed: &[("caf\u{e9}", b"composed\n")],
            change: |at| at.write("cafe\u{301}", b"decomposed\n"),
            said: "cafe\u{301} is in no commit, and nothing ignores it",
        },
        // A pattern's `$`, a literal one to Git, read as a precious file's.
        Weakened {
            configuration: "[gitoxide]\n\tparsePrecious = true\n",
            committed: &[(".gitignore", b"$notes\n")],
            change: |at| at.write("notes", b"not added\n"),
            said: "notes is in no commit, and nothing ignores it",
        },
    ]);
}

#[test]
fn no_conversion_the_configuration_or_an_attribute_asks_for_hides_a_difference() {
    each_dirty(&[
        // Line ends converted before a file is hashed: by the configuration,
        // with or without its check...
        Weakened {
            configuration: "[core]\n\tautocrlf = true\n",
            committed: &[],
            change: |at| at.write("README", b"read me\r\n"),
            said: "README has changed",
        },
        Weakened {
            configuration: "[core]\n\tautocrlf = input\n\tsafecrlf = false\n",
            committed: &[],
            change: |at| at.write("README", b"read me\r\n"),
            said: "README has changed",
        },
        // ... by the repository's own attributes, whatever `core.eol`
        // says...
        Weakened {
            configuration: "[core]\n\teol = crlf\n",
            committed: &[],
            change: |at| {
                at.write(".git/info/attributes", b"* text\n");
                at.write("README", b"read me\r\n");
            },
            said: "README has changed",
        },
        // ... and by the commit's own, as this repository's say it.
        Weakened {
            configuration: "",
            committed: &[(".gitattributes", b"* text=auto eol=lf\n")],
            change: |at| at.write("README", b"read me\r\n"),
            said: "README has changed",
        },
        // `$Id$` expanded, and collapsed again as a file is hashed.
        Weakened {
            configuration: "",
            committed: &[("version", b"$Id$\n")],
            change: |at| {
                at.write(".git/info/attributes", b"version ident\n");
                at.write(
                    "version",
                    b"$Id: 0123456789abcdef0123456789abcdef01234567 $\n",
                );
            },
            said: "version has changed",
        },
        // A file in another encoding, decoded as it is hashed.
        Weakened {
            configuration: "[core]\n\tcheckRoundtripEncoding = UTF-16LE\n",
            committed: &[],
            change: |at| {
                at.write(
                    ".git/info/attributes",
                    b"README working-tree-encoding=UTF-16LE\n",
                );
                let utf16: Vec<u8> = "read me\n"
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect();
                at.write("README", &utf16);
            },
            said: "README has changed",
        },
    ]);
}

/// That no case of `weakened` hides its difference: the configuration
/// alone changes nothing, and the change makes the tree dirty, said so.
fn each_dirty(weakened: &[Weakened]) {
    for case in weakened {
        let mut files = vec![
            Staged::file("README", b"read me\n"),
            Staged {
                mode: mode::LINK,
                ..Staged::file("link", b"README")
            },
        ];
        files.extend(
            case.committed
                .iter()
                .map(|(path, bytes)| Staged::file(path, bytes)),
        );
        let (repository, commit) = Repository::clean(&files);
        repository.write(
            ".git/config",
            format!(
                "[core]\n\trepositoryformatversion = 0\n{}",
                case.configuration
            )
            .as_bytes(),
        );
        // The configuration alone changes nothing...
        is(&read(&repository.manifest()), &commit, false);
        // ... and hides nothing.
        (case.change)(&repository);
        assert_eq!(
            is(&read(&repository.manifest()), &commit, true),
            format!("the tree is not its commit: {}", case.said),
            "{}",
            case.configuration
        );
    }
}

#[test]
fn a_detached_head_names_its_commit_itself() {
    let (repository, commit) = Repository::clean(&[]);
    repository.write(".git/HEAD", format!("{}\n", hex::encode(commit)).as_bytes());
    let found = read(&repository.manifest());
    is(&found, &commit, false);
    assert!(
        !found
            .watched
            .contains(&repository.git().join("refs/heads/main"))
    );
}

#[test]
fn a_symbolic_reference_is_followed_to_its_branch_and_no_further_than_git_does() {
    let (repository, commit) = Repository::clean(&[]);
    repository.write(".git/HEAD", b"ref: refs/heads/alias\n");
    repository.write(".git/refs/heads/alias", b"ref: refs/heads/main\n");
    is(&read(&repository.manifest()), &commit, false);
    for (from, to) in [("a", "b"), ("b", "c"), ("c", "d"), ("d", "e"), ("e", "a")] {
        repository.write(
            &format!(".git/refs/heads/{from}"),
            format!("ref: refs/heads/{to}\n").as_bytes(),
        );
    }
    repository.write(".git/HEAD", b"ref: refs/heads/a\n");
    assert!(unknown(&read(&repository.manifest())).contains("more than 5 symbolic"));
    // A worktree's own reference is in its own directory.
    repository.write(".git/HEAD", b"ref: refs/bisect/bad\n");
    repository.write(
        ".git/refs/bisect/bad",
        format!("{}\n", hex::encode(commit)).as_bytes(),
    );
    is(&read(&repository.manifest()), &commit, false);
}

#[test]
fn a_build_with_no_repository_or_another_s_is_of_an_unknown_commit() {
    // A place no directory above has a `.git`: none is there at all.
    let nowhere = Path::new("/nonexistent-atomos-revision/crate/Cargo.toml");
    let found = read(nowhere);
    assert_eq!(
        unknown(&found),
        "the commit is not known: no Git repository holds /nonexistent-atomos-revision/crate"
    );
    assert_eq!(found.watched, Vec::<std::path::PathBuf>::new());
    // A crate in a repository's working tree that it neither tracks nor
    // ignores: its own, by all a reader can tell, and not shown to be the
    // commit.
    let (repository, _) = Repository::clean(&[]);
    let untracked = repository.root().join("other/Cargo.toml");
    assert_eq!(
        unknown(&read(&untracked)),
        format!(
            "the commit is not known: the repository at {} holds {} in its working tree, and \
             neither tracks it, nor has it in its commit, nor ignores it",
            repository.root().display(),
            untracked.display()
        )
    );
    // One it ignores, or a directory above it ignored: no part of it.
    for ignoring in ["/other/\n", "Cargo.toml\n", "/oth*\n"] {
        repository.write(".git/info/exclude", ignoring.as_bytes());
        assert_eq!(
            unknown(&read(&untracked)),
            format!(
                "the commit is not known: the repository at {} neither tracks {} nor has it in \
                 its commit, and ignores it: it is not the one the crate is built from",
                repository.root().display(),
                untracked.display()
            ),
            "{ignoring}"
        );
    }
}

#[test]
fn a_branch_with_no_commit_yet_is_an_unknown_one() {
    let repository = Repository::new();
    repository.check_out(&[Staged::file(MANIFEST, b"[package]\n")]);
    let found = read(&repository.manifest());
    assert!(
        unknown(&found).contains("refs/heads/main, which HEAD names, has no commit yet"),
        "{found:?}"
    );
    assert!(found.watched.contains(&repository.git().join("refs/heads")));
}

/// Whether the repository made by `make` was passed over, as Git passes
/// over a directory it does not take for a repository: the commit is not
/// known, and the reason names either no repository at all or the one
/// above -- the checkout the tests are built in, where there is one -- which
/// does not hold the crate.
fn passed_over(make: &dyn Fn(&Repository)) {
    let (repository, _) = Repository::clean(&[]);
    make(&repository);
    let why = unknown(&read(&repository.manifest())).to_owned();
    assert!(
        why.starts_with("the commit is not known: no Git repository holds ")
            || why.contains(&format!(
                "neither tracks {} nor has it in its commit, and ignores it",
                repository.manifest().display()
            )),
        "{why}"
    );
}

#[test]
fn a_repository_whose_commit_cannot_be_read_is_of_an_unknown_one() {
    let unread = |change: &dyn Fn(&Repository, &Name)| {
        let (repository, commit) = Repository::clean(&[]);
        change(&repository, &commit);
        unknown(&read(&repository.manifest())).to_owned()
    };
    let why = unread(&|at, commit| {
        let hexadecimal = hex::encode(commit);
        std::fs::remove_file(
            at.git()
                .join("objects")
                .join(&hexadecimal[..2])
                .join(&hexadecimal[2..]),
        )
        .expect("removed");
    });
    assert!(
        why.starts_with("the commit is not known: the object ")
            && why.contains("could not be found"),
        "{why}"
    );
    let why = unread(&|at, _| at.write(".git/refs/heads/main", b"nothing\n"));
    assert!(
        why.starts_with("the commit is not known: refs/heads/main cannot be read: "),
        "{why}"
    );
    let why = unread(&|at, _| {
        std::fs::remove_file(at.git().join("refs/heads/main")).expect("removed");
        at.write(".git/packed-refs", b"no reference\n");
    });
    assert!(
        why.starts_with("the commit is not known: HEAD cannot be read: ")
            && why.contains("Malformed packed reference"),
        "{why}"
    );
    let why = unread(&|at, _| {
        let blob = at.loose(Kind::Blob, b"no commit");
        at.branch(&blob);
    });
    assert!(why.ends_with("is a blob, where a commit is read"), "{why}");
    let why = unread(&|at, _| {
        let headless = at.loose(Kind::Commit, b"committer C <c> 1 +0000\n\nno tree\n");
        at.branch(&headless);
    });
    assert!(why.ends_with("names no tree"), "{why}");
    let why = unread(&|at, _| {
        let broken = at.loose(Kind::Commit, b"tree x\n");
        at.branch(&broken);
    });
    assert!(
        why.contains("the commit") && why.contains("blank line"),
        "{why}"
    );
    let why = unread(&|at, commit| {
        // The commit only a pack would hold, and the pack's index broken.
        let hexadecimal = hex::encode(commit);
        std::fs::remove_file(
            at.git()
                .join("objects")
                .join(&hexadecimal[..2])
                .join(&hexadecimal[2..]),
        )
        .expect("removed");
        at.write(".git/objects/pack/pack-c.idx", b"no index");
        at.write(".git/objects/pack/pack-c.pack", b"no pack");
    });
    assert!(
        why.starts_with("the commit is not known: the object "),
        "{why}"
    );
    // A HEAD that names nothing: a repository whose commit cannot be read,
    // where Git would pass the directory over -- the stricter of the two
    // for a commit stated, which is held dirty rather than taken alone.
    let why = unread(&|at, _| at.write(".git/HEAD", b"nothing\n"));
    assert!(
        why.starts_with("the commit is not known: HEAD cannot be read: "),
        "{why}"
    );
    // What Git and gitoxide take for no repository at all: a `.git` file
    // that names no directory.
    passed_over(&|at| {
        std::fs::remove_dir_all(at.git()).expect("removed");
        at.write(".git", b"no directory named\n");
    });
}

#[test]
fn an_index_that_cannot_be_read_leaves_the_commit_known_and_the_tree_doubted() {
    let mut unknown_version = b"DIRC\0\0\0\x09\0\0\0\0".to_vec();
    let checksum = openssl::sha::sha1(&unknown_version);
    unknown_version.extend_from_slice(&checksum);
    for (bytes, said) in [
        (None, "No such file or directory"),
        (Some(&b"DIRC\0\0\0\x02"[..]), "too small"),
        (Some(&unknown_version[..]), "version"),
    ] {
        let (repository, commit) = Repository::clean(&[Staged::file("README", b"read me\n")]);
        let index = repository.git().join("index");
        match bytes {
            None => std::fs::remove_file(&index).expect("removed"),
            Some(bytes) => std::fs::write(&index, bytes).expect("written"),
        }
        let found = read(&repository.manifest());
        assert_eq!(
            revision(&found).commit(),
            format!("{}-dirty", hex::encode(commit))
        );
        // What the commit holds is watched in the index's place, each file
        // by its path, so that the next change to any runs the script.
        assert_eq!(
            found.watched,
            [
                repository.git().join("HEAD"),
                repository.git().join("refs/heads/main"),
                repository.root().join("README"),
                repository.root().join(MANIFEST),
            ]
        );
        let doubt = found.reason.expect("why");
        assert!(
            doubt.starts_with("the tree cannot be shown to be its commit") && doubt.contains(said),
            "{doubt}"
        );
    }
}

#[test]
fn what_the_commit_or_the_index_tracks_is_watched_by_its_path_and_never_the_index() {
    // A file staged and not yet committed, and one the commit holds and the
    // index no longer does (`git rm --cached`): each watched by its path.
    let (repository, commit) = Repository::clean(&[
        Staged::file("README", b"read me\n"),
        Staged::file("unstaged", b"in the commit\n"),
    ]);
    repository.write("staged", b"in the index\n");
    repository.stage(&[
        Staged::file("README", b"read me\n"),
        Staged::file(MANIFEST, b"[package]\n"),
        Staged::file("staged", b"in the index\n"),
    ]);
    let found = read(&repository.manifest());
    assert!(is(&found, &commit, true).contains("staged otherwise than the commit holds it"));
    for path in [MANIFEST, "README", "staged", "unstaged"] {
        assert!(
            found.watched.contains(&repository.root().join(path)),
            "{path}"
        );
    }
    assert!(!found.watched.contains(&repository.git().join("index")));
    no_directory_of_the_working_tree(&found, repository.root());
}

#[test]
fn a_commit_whose_tree_is_not_stored_is_shown_and_watched_through_its_index() {
    // A store that lacks the commit's tree -- a partial clone -- shows it all
    // the same: the index is held to it by name, and every file to the index
    // by its bytes, no object read; and what the index tracks is watched.
    let staged = [
        Staged::file("README", b"read me\n"),
        Staged::file(MANIFEST, b"[package]\n"),
    ];
    let (repository, commit) = Repository::clean(&staged[..1]);
    let tree = hex::encode(repository.tree(&staged));
    std::fs::remove_file(
        repository
            .git()
            .join("objects")
            .join(&tree[..2])
            .join(&tree[2..]),
    )
    .expect("the tree removed");
    let found = read(&repository.manifest());
    is(&found, &commit, false);
    for path in [MANIFEST, "README"] {
        assert!(
            found.watched.contains(&repository.root().join(path)),
            "{path}"
        );
    }
}

#[test]
fn a_path_a_build_script_cannot_watch_leaves_the_tree_doubted_and_says_no_line_of_it() {
    // Committed, and watched by its path: a line's end, which would end
    // Cargo's directive early, and a carriage return -- inside a directory
    // too, which is never watched in its place.
    for (name, written) in [
        ("two\nlines", "two\\nlines"),
        ("carriage\r", "carriage\\r"),
        ("crate/two\nlines", "crate/two\\nlines"),
    ] {
        let (repository, commit) = Repository::clean(&[Staged::file(name, b"x")]);
        let found = read(&repository.manifest());
        let reason = format!(
            "the tree cannot be shown to be its commit: {}/{written} holds a control character, \
             and a build script cannot name it to Cargo",
            repository.root().display()
        );
        assert_eq!(is(&found, &commit, true), reason);
        assert!(!found.watched.contains(&repository.root().join(name)));
        // What the build script prints of it: no path that holds one, and
        // the reason with each escaped, one line.
        let lines: Vec<String> = found
            .watched
            .iter()
            .map(|path| directive::rerun_if_changed(path).expect("sayable"))
            .collect();
        assert!(lines.iter().all(|line| !line.contains(['\n', '\r'])));
        assert_eq!(
            directive::warning(&reason),
            format!(
                "cargo:warning=the tree cannot be shown to be its commit: {}/{written} holds a \
                 control character, and a build script cannot name it to Cargo",
                repository.root().display()
            )
        );
    }
    // A reason that names a changed path with a line's end in it: said on
    // one line.
    let (repository, commit) = Repository::clean(&[Staged::file("crate/two\nlines", b"x")]);
    repository.write("crate/two\nlines", b"y");
    let reason = is(&read(&repository.manifest()), &commit, true).to_owned();
    assert_eq!(
        reason,
        "the tree is not its commit: crate/two\nlines has changed"
    );
    assert_eq!(
        directive::warning(&reason),
        "cargo:warning=the tree is not its commit: crate/two\\nlines has changed"
    );
    // White space at a path's end, which Cargo would trim from the line,
    // and watch another path -- or none, and run the script on every build.
    let (repository, commit) = Repository::clean(&[Staged::file("notes ", b"x")]);
    let found = read(&repository.manifest());
    assert_eq!(
        is(&found, &commit, true),
        format!(
            "the tree cannot be shown to be its commit: {:?} begins or ends with white space, \
             which Cargo trims from a directive, and a build script cannot name it to Cargo",
            repository.root().join("notes ").display().to_string()
        )
    );
    assert!(!found.watched.contains(&repository.root().join("notes ")));
}

#[test]
fn a_checkout_configured_bare_or_with_its_tree_elsewhere_holds_the_crate_and_shows_nothing() {
    let elsewhere = tempfile::Builder::new()
        .prefix("elsewhere-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    for (configured, said) in [
        (
            "\tbare = true\n".to_owned(),
            "is bare, and holds no working tree to build from".to_owned(),
        ),
        // Which gitoxide, as Git, takes only of a checkout said not bare.
        (
            format!(
                "\tbare = false\n\tworktree = {}\n",
                elsewhere.path().display()
            ),
            format!(
                "and its working tree is elsewhere, at {}",
                elsewhere.path().display()
            ),
        ),
    ] {
        let (repository, commit) = Repository::clean(&[Staged::file("README", b"read me\n")]);
        repository.write(
            ".git/config",
            format!("[core]\n\trepositoryformatversion = 0\n{configured}").as_bytes(),
        );
        let why = unknown(&read(&repository.manifest())).to_owned();
        assert!(why.contains(&said), "{configured}: {why}");
        // A commit stated is not taken alone: the repository holds the crate.
        let head = hex::encode(commit);
        let stated =
            found((Some(&head), Some("2025-12-12")), &repository.manifest()).expect("stated");
        assert_eq!(stated.built_from.commit(), Some(format!("{head}-dirty")));
        assert!(
            stated
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains(&said)),
            "{stated:?}"
        );
        assert!(stated.watched.is_empty(), "{:?}", stated.watched);
    }
}

#[test]
fn a_manifest_the_index_lost_is_still_the_repository_s_and_the_tree_dirty() {
    // `git rm --cached crate/Cargo.toml`: the commit has it, the index not.
    let (repository, commit) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    repository.stage(&[Staged::file("README", b"read me\n")]);
    repository.write("README", b"read me again\n");
    let head = hex::encode(commit);
    let stated = found((Some(&head), Some("2025-12-12")), &repository.manifest()).expect("stated");
    assert_eq!(
        is(&stated, &commit, true),
        "the tree is not its commit: crate/Cargo.toml is staged otherwise than the commit holds it"
    );
    // And the whole crate gone from the index: the same.
    let (repository, commit) = Repository::clean(&[Staged::file("crate/src/lib.rs", b"//!\n")]);
    repository.stage(&[]);
    assert!(is(&read(&repository.manifest()), &commit, true).contains("crate/"));
}

#[test]
fn a_crate_inside_a_bare_repository_is_held_by_none() {
    // A bare repository's directory, and a crate unpacked inside it.
    let bare = tempfile::Builder::new()
        .prefix("bare-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    for directory in ["objects", "refs/heads", "crate"] {
        std::fs::create_dir_all(bare.path().join(directory)).expect("its directory");
    }
    std::fs::write(bare.path().join("HEAD"), b"ref: refs/heads/main\n").expect("HEAD");
    std::fs::write(bare.path().join("crate/Cargo.toml"), b"[package]\n").expect("written");
    assert_eq!(
        unknown(&read(&bare.path().join(MANIFEST))),
        format!(
            "the commit is not known: the repository at {} is bare, and holds no working tree to \
             build from",
            bare.path().display()
        )
    );
}

#[test]
fn nothing_the_repository_s_configuration_names_is_run_or_read() {
    // A filter driver for every file, a file system monitor and an excludes
    // file of the clone's own: Git would run the first two and read the
    // third. A build path runs nothing (§3), and the tree is judged by what
    // the repository says, the same on every machine (decision 0068).
    let (repository, commit) = Repository::clean(&[
        Staged::file(".gitattributes", b"* filter=probe\n"),
        Staged::file("README", b"read me\n"),
    ]);
    let ran = repository.git().join("ran");
    let excludes = repository.git().join("excludes");
    std::fs::write(&excludes, b"notes.txt\n").expect("the excludes file");
    let touch = format!("touch {}", ran.display());
    repository.write(
        ".git/config",
        format!(
            "[core]\n\trepositoryformatversion = 0\n\texcludesFile = {}\n\tfsmonitor = {touch}\n\
             [filter \"probe\"]\n\tclean = {touch}\n\tsmudge = {touch}\n\tprocess = {touch}\n\
             \trequired = true\n",
            excludes.display()
        )
        .as_bytes(),
    );
    is(&read(&repository.manifest()), &commit, false);
    repository.write("notes.txt", b"mine\n");
    assert_eq!(
        is(&read(&repository.manifest()), &commit, true),
        "the tree is not its commit: notes.txt is in no commit, and nothing ignores it"
    );
    assert!(!ran.exists(), "a program the configuration names ran");
}

/// The variable that tells this test binary, started again by a test of its
/// own, that it runs as that test's inside.
const INSIDE: &str = "ATOMOS_REVISION_TEST_INSIDE";

/// This test binary started again, running `test` alone and with
/// `inside` in [`INSIDE`], under `wrapper` -- a program and its arguments
/// that start the rest -- or directly, and with `environment` besides.
fn again(
    wrapper: &[&str],
    test: &str,
    inside: &Path,
    environment: &[(&str, &Path)],
) -> std::process::Output {
    let binary = std::env::current_exe().expect("this test binary");
    let mut command = match wrapper.split_first() {
        Some((program, arguments)) => {
            let mut command = std::process::Command::new(program);
            command.args(arguments).arg(&binary);
            command
        }
        None => std::process::Command::new(&binary),
    };
    command
        .args([
            "--exact",
            test,
            "--include-ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(INSIDE, inside)
        .stdin(std::process::Stdio::null());
    for (name, value) in environment {
        command.env(name, value);
    }
    command.output().expect("the test binary runs again")
}

#[test]
fn a_user_s_own_excludes_file_is_never_read() {
    if let Some(at) = std::env::var_os(INSIDE) {
        // Inside: the user's excludes file ignores notes.txt, and it counts.
        let manifest = Path::new(&at).join(MANIFEST);
        let found = read(&manifest);
        assert_eq!(
            found.reason.as_deref(),
            Some("the tree is not its commit: notes.txt is in no commit, and nothing ignores it")
        );
        return;
    }
    let (repository, commit) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    repository.write("notes.txt", b"mine\n");
    let home = tempfile::Builder::new()
        .prefix("home-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a home");
    for place in [".config/git/ignore", "xdg/git/ignore"] {
        let file = home.path().join(place);
        std::fs::create_dir_all(file.parent().expect("a parent")).expect("its directory");
        std::fs::write(file, b"notes.txt\n").expect("the user's excludes file");
    }
    for environment in [
        vec![("HOME", home.path())],
        vec![
            ("HOME", home.path()),
            ("XDG_CONFIG_HOME", &home.path().join("xdg")),
        ],
    ] {
        let ran = again(
            &[],
            "a_user_s_own_excludes_file_is_never_read",
            repository.root(),
            &environment,
        );
        assert!(
            ran.status.success(),
            "{}{}",
            String::from_utf8_lossy(&ran.stdout),
            String::from_utf8_lossy(&ran.stderr)
        );
        assert!(String::from_utf8_lossy(&ran.stdout).contains("1 passed"));
    }
    is(&read(&repository.manifest()), &commit, true);
}

#[test]
#[ignore = "an oracle: needs unshare and mount, and the mechanism stage runs it"]
fn in_a_namespace_a_file_system_boundary_stops_the_search() {
    if let Some(mounted) = std::env::var_os(INSIDE) {
        // Inside a mount namespace of the test's own, a file system of its
        // own mounted beneath the repository: a crate on it is held by none.
        let mounted = Path::new(&mounted);
        let manifest = mounted.join(MANIFEST);
        std::fs::create_dir_all(manifest.parent().expect("a parent")).expect("its directory");
        std::fs::write(&manifest, b"[package]\n").expect("written");
        assert_eq!(
            unknown(&read(&manifest)),
            format!(
                "the commit is not known: no Git repository holds {} on its file system: the \
                 search stops at {}, which is on another, as Git's does",
                manifest.parent().expect("a parent").display(),
                mounted.parent().expect("a parent").display()
            )
        );
        // And the repository's own crate, on its own file system, is held.
        let own = read(&mounted.parent().expect("a parent").join(MANIFEST));
        assert_eq!(
            own.reason.as_deref(),
            Some(
                "the tree is not its commit: mounted/crate/Cargo.toml is in no commit, and nothing ignores it"
            )
        );
        return;
    }
    let (repository, _) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    let mounted = repository.root().join("mounted");
    std::fs::create_dir(&mounted).expect("the mount point");
    let ran = again(
        &[
            "unshare",
            "--user",
            "--map-root-user",
            "--mount",
            "sh",
            "-c",
            "mount -t tmpfs none \"$ATOMOS_REVISION_TEST_INSIDE\" && exec \"$@\"",
            "sh",
        ],
        "in_a_namespace_a_file_system_boundary_stops_the_search",
        &mounted,
        &[],
    );
    assert!(
        ran.status.success(),
        "{}{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(String::from_utf8_lossy(&ran.stdout).contains("1 passed"));
}

#[test]
#[ignore = "an oracle: needs unshare and newuidmap, and the mechanism stage runs it"]
fn in_a_namespace_another_user_s_repository_is_not_read() {
    if let Some(at) = std::env::var_os(INSIDE) {
        // Inside: `SUDO_UID` names the repository's owner, which Git takes
        // of root alone -- and this user is not root.
        let manifest = Path::new(&at).join(MANIFEST);
        assert!(
            unknown(&read(&manifest)).contains("is another user's"),
            "SUDO_UID let another user's repository be read"
        );
        return;
    }
    let (repository, commit) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    let head = hex::encode(commit);
    // Root of a user namespace whose other ids are the subordinate ones
    // `newuidmap` maps: the repository given to its first, another user
    // outside -- and given back before anything is asserted, so that the
    // directory can be removed whatever the test finds.
    let owner = |owner: &str| {
        let ran = std::process::Command::new("unshare")
            .args([
                "--user",
                "--map-root-user",
                "--map-auto",
                "chown",
                "-R",
                owner,
            ])
            .arg(repository.git())
            .stdin(std::process::Stdio::null())
            .output()
            .expect("unshare runs");
        assert!(
            ran.status.success(),
            "{}",
            String::from_utf8_lossy(&ran.stderr)
        );
    };
    owner("1:1");
    let found = read(&repository.manifest());
    let stated = atomos_revision::found((Some(&head), Some("2025-12-12")), &repository.manifest());
    let outside = std::fs::metadata(repository.git()).expect("there").uid();
    let sudo = again(
        &[],
        "in_a_namespace_another_user_s_repository_is_not_read",
        repository.root(),
        &[("SUDO_UID", Path::new(&outside.to_string()))],
    );
    owner("0:0");
    assert!(
        sudo.status.success() && String::from_utf8_lossy(&sudo.stdout).contains("1 passed"),
        "{}{}",
        String::from_utf8_lossy(&sudo.stdout),
        String::from_utf8_lossy(&sudo.stderr)
    );
    let said = format!(
        "the repository at {} is another user's, and a repository this user does not own is not \
         read (Git's safe.directory)",
        repository.git().display()
    );
    assert_eq!(unknown(&found), format!("the commit is not known: {said}"));
    assert_eq!(found.watched, Vec::<std::path::PathBuf>::new());
    // A commit stated is not taken on its own word where a repository it
    // cannot read holds the crate: dirty, saying why.
    let stated = stated.expect("stated");
    assert_eq!(stated.built_from.commit(), Some(format!("{head}-dirty")));
    assert_eq!(
        stated.reason,
        Some(format!(
            "the tree cannot be shown to be the commit stated: the repository holding the crate \
             cannot be read: {said}"
        ))
    );
    // Its own again, it is read.
    is(&read(&repository.manifest()), &commit, false);
}

#[test]
fn a_path_that_is_gone_is_not_watched_nor_any_directory_above_it() {
    let (repository, commit) = Repository::clean(&[
        Staged::file("deep/down/file", b"x\n"),
        Staged::file("deep/other", b"y\n"),
        Staged::file("top", b"z\n"),
    ]);
    // A path Cargo cannot find runs the script on every build, and a
    // directory is watched with everything a build writes beneath it:
    // neither is, and the file put back is seen when the script next runs.
    std::fs::remove_dir_all(repository.root().join("deep/down")).expect("removed");
    std::fs::remove_file(repository.root().join("top")).expect("removed");
    let found = read(&repository.manifest());
    assert!(is(&found, &commit, true).contains("deep/down/file is not there"));
    for gone in ["deep/down/file", "deep/down", "deep", "top", ""] {
        assert!(
            !found.watched.contains(&repository.root().join(gone)),
            "{gone}"
        );
    }
    assert!(
        found
            .watched
            .contains(&repository.root().join("deep/other"))
    );
    assert!(!found.watched.contains(&repository.git().join("index")));
}

#[test]
fn a_file_the_repository_ignores_is_never_watched_and_a_tracked_one_always() {
    // What QA found: a directory watched whole ran the script again for a
    // file the repository ignores, and built every program anew.
    let (repository, commit) = Repository::clean(&[
        Staged::file(".gitignore", b"/target/\n*.profraw\n/fuzz/out/\n"),
        Staged::file("fuzz/Cargo.toml", b"[package]\n"),
        Staged::file("fuzz/targets/read.rs", b"fn main() {}\n"),
        Staged::file("docs/README.md", b"# docs\n"),
    ]);
    let before = read(&repository.manifest());
    is(&before, &commit, false);
    no_directory_of_the_working_tree(&before, repository.root());
    for ignored in [
        "fuzz/default.profraw",
        "fuzz/out/queue/id-0",
        "target/debug/atomos",
        "docs/x.profraw",
    ] {
        repository.write(ignored, b"written by a build\n");
        let after = read(&repository.manifest());
        is(&after, &commit, false);
        assert_eq!(after.watched, before.watched, "{ignored}");
        let place = repository.root().join(ignored);
        assert!(
            !after.watched.iter().any(|path| place.starts_with(path)),
            "{ignored} is beneath a path watched"
        );
    }
    // A tracked file edited: dirty, and the file is watched by its path.
    repository.write("fuzz/targets/read.rs", b"fn main() { edited() }\n");
    let edited = read(&repository.manifest());
    assert_eq!(
        is(&edited, &commit, true),
        "the tree is not its commit: fuzz/targets/read.rs has changed"
    );
    assert!(
        edited
            .watched
            .contains(&repository.root().join("fuzz/targets/read.rs"))
    );
}

#[test]
fn a_stated_commit_is_held_to_the_repository_that_holds_the_crate() {
    let (repository, commit) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    let head = hex::encode(commit);
    let stated =
        |commit: &str, date: &str| found((Some(commit), Some(date)), &repository.manifest());
    // The commit checked out, on its day: read all the same, and watched.
    let clean = stated(&head, "2025-12-12").expect("its own commit");
    is(&clean, &commit, false);
    assert!(clean.watched.contains(&repository.root().join("README")));
    // A tree changed after: dirty, whatever was stated.
    repository.write("README", b"read me again\n");
    let changed = stated(&head, "2025-12-12").expect("its own commit");
    assert!(is(&changed, &commit, true).contains("README has changed"));
    repository.write("README", b"read me\n");
    // Stated dirty, of a clean tree: dirty, as stated.
    let marked = stated(&format!("{head}-dirty"), "2025-12-12").expect("its own commit");
    assert!(is(&marked, &commit, true).contains("stated with -dirty"));
    // Another commit, or another day: the build stops, naming both.
    let other = "0123456789abcdef0123456789abcdef01234567";
    let refused = stated(other, "2025-12-12").expect_err("another commit");
    assert_eq!(
        refused,
        Error::Contradicted {
            stated: other.to_owned(),
            head: head.clone(),
        }
    );
    assert!(refused.to_string().contains(&head) && refused.to_string().contains(other));
    let refused = stated(&head, "2025-12-13").expect_err("another day");
    assert_eq!(
        refused.to_string(),
        format!(
            "the day stated, 2025-12-13, is not the day {head} was committed, 2025-12-12, at UTC"
        )
    );
    // A repository whose commit cannot be read vouches for nothing.
    repository.write(".git/HEAD", b"nothing\n");
    let unread = stated(&head, "2025-12-12").expect("no repository to hold it to");
    assert_eq!(unread.built_from.commit(), Some(format!("{head}-dirty")));
    assert!(
        unread
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("cannot be read")),
        "{unread:?}"
    );
}

#[test]
fn a_stated_commit_is_all_there_is_where_no_repository_holds_the_crate() {
    let stated = "0123456789abcdef0123456789abcdef01234567";
    let (repository, _) = Repository::clean(&[]);
    repository.write(".git/info/exclude", b"/unpacked/\n");
    for manifest in [
        Path::new("/nonexistent-atomos-revision/crate/Cargo.toml").to_path_buf(),
        // A tree unpacked from an archive inside another checkout.
        repository.root().join("unpacked/Cargo.toml"),
    ] {
        for (commit, said) in [
            (stated.to_owned(), format!("{stated} 2026-12-13")),
            (
                format!("{stated}-dirty"),
                format!("{stated}-dirty 2026-12-13"),
            ),
        ] {
            let found = found((Some(&commit), Some("2026-12-13")), &manifest).expect("stated");
            assert_eq!(found.built_from.to_string(), said);
            assert_eq!(found.reason, None);
        }
    }
    // Unpacked where the checkout does not ignore it: in its working tree,
    // and the statement vouches for nothing.
    repository.write(".git/info/exclude", b"");
    let manifest = repository.root().join("unpacked/Cargo.toml");
    let found = found((Some(stated), Some("2026-12-13")), &manifest).expect("stated");
    assert_eq!(
        found.built_from.to_string(),
        format!("{stated}-dirty 2026-12-13")
    );
    assert!(
        found
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("nor ignores it")),
        "{found:?}"
    );
}

#[test]
fn a_revision_stated_by_half_or_otherwise_than_written_is_refused() {
    let manifest = Path::new("/nowhere/Cargo.toml");
    let name = "0123456789abcdef0123456789abcdef01234567";
    assert_eq!(found((Some(name), None), manifest), Err(Error::Half));
    assert_eq!(
        found((None, Some("2026-12-13")), manifest),
        Err(Error::Half)
    );
    for commit in [
        "",
        &name[1..],
        &format!("{name}0"),
        &name.to_uppercase(),
        &format!("{name}-clean"),
        &format!("{}g", &name[1..]),
    ] {
        assert_eq!(
            Revision::stated(commit, "2026-12-13"),
            Err(Error::Commit(commit.to_owned())),
            "{commit}"
        );
    }
    for date in [
        "",
        "2026-13-01",
        "2026-02-30",
        "13.12.2026",
        "2026-12-13T00:00Z",
    ] {
        assert_eq!(
            Revision::stated(name, date),
            Err(Error::Date(date.to_owned())),
            "{date}"
        );
    }
    assert!(
        Error::Commit("x".to_owned())
            .to_string()
            .contains("forty hexadecimal digits in lower case")
    );
}

#[test]
fn a_repository_file_that_cannot_be_read_leaves_the_commit_unknown_saying_which() {
    let unread = |change: &dyn Fn(&Repository)| {
        let (repository, _) = Repository::clean(&[]);
        change(&repository);
        unknown(&read(&repository.manifest())).to_owned()
    };
    let directory = |at: &Repository, path: &str| {
        let place = at.root().join(path);
        if place.is_file() {
            std::fs::remove_file(&place).expect("removed");
        }
        std::fs::create_dir_all(place).expect("a directory");
    };
    // A directory where the branch's file would be is no branch, as Git
    // takes it: the branch has no commit.
    let why = unread(&|at| directory(at, ".git/refs/heads/main"));
    assert_eq!(
        why,
        "the commit is not known: refs/heads/main, which HEAD names, has no commit yet"
    );
    let why = unread(&|at| {
        std::fs::remove_file(at.git().join("refs/heads/main")).expect("removed");
        directory(at, ".git/packed-refs");
    });
    assert!(
        why.starts_with("the commit is not known: HEAD cannot be read: ")
            && why.contains("packed-refs"),
        "{why}"
    );
    // A `commondir` that cannot be read: a repository that cannot be
    // opened.
    let why = unread(&|at| directory(at, ".git/commondir"));
    assert!(
        why.contains("cannot be opened: ") && why.contains("common repository directory"),
        "{why}"
    );
    // A `.git` file naming what cannot be entered: no repository.
    passed_over(&|at| {
        std::fs::remove_dir_all(at.git()).expect("removed");
        at.write(".git", b"gitdir: elsewhere\n");
        std::fs::set_permissions(at.git(), std::fs::Permissions::from_mode(0o000)).expect("shut");
    });
    // A crate whose place runs through a file: held by what holds the
    // nearest directory, whose commit has a file where it has a directory.
    let (repository, _) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    let manifest = repository.root().join("README/crate/Cargo.toml");
    assert_eq!(
        unknown(&read(&manifest)),
        format!(
            "the commit is not known: the repository at {} holds {} in its working tree, and \
             neither tracks it, nor has it in its commit, nor ignores it",
            repository.root().display(),
            manifest.display()
        )
    );
    // A `.gitignore` on the way that cannot be read: whether the crate is
    // disowned cannot be told.
    let (repository, _) = Repository::clean(&[]);
    repository.write("other/.gitignore", b"*\n");
    let shut = repository.root().join("other/.gitignore");
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).expect("shut");
    let why = unknown(&read(&repository.root().join("other/Cargo.toml"))).to_owned();
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o644)).expect("open");
    assert!(
        why.contains("in its working tree, and whether it ignores it cannot be read: ")
            && why.contains("Permission denied"),
        "{why}"
    );
}

/// Git itself, the oracle for what this reads (§3: a test may ask the
/// reference implementation): run in `at`, with nothing of the machine's
/// or a user's own configuration, its commits made on 2025-12-12 at UTC.
fn git(at: &Path, arguments: &[&str]) -> String {
    let nowhere = "/nonexistent-atomos-revision";
    let output = std::process::Command::new("git")
        .args(["-c", "init.defaultBranch=main", "-c", "core.autocrlf=false"])
        .args(arguments)
        .current_dir(at)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("HOME", nowhere)
        .env("XDG_CONFIG_HOME", nowhere)
        .env("GIT_AUTHOR_NAME", "A U Thor")
        .env("GIT_AUTHOR_EMAIL", "author@example.com")
        .env("GIT_COMMITTER_NAME", "C O Mitter")
        .env("GIT_COMMITTER_EMAIL", "committer@example.com")
        .env("GIT_AUTHOR_DATE", "2025-12-12T12:00:00Z")
        .env("GIT_COMMITTER_DATE", "2025-12-12T12:00:00Z")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("git is installed");
    assert!(
        output.status.success(),
        "git {arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("text")
}

/// A repository Git made, its working tree a directory of its own: a file,
/// one that may be executed, a link, and the crate.
fn made_by_git() -> tempfile::TempDir {
    let at = tempfile::Builder::new()
        .prefix("git-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    git(at.path(), &["init", "-q"]);
    for (path, bytes) in [
        ("README", &b"read me\n"[..]),
        ("bin/run", b"#!/bin/sh\n"),
        (MANIFEST, b"[package]\n"),
        ("crate/src/lib.rs", b"//! a crate\n"),
    ] {
        let place = at.path().join(path);
        std::fs::create_dir_all(place.parent().expect("a parent")).expect("its directory");
        std::fs::write(place, bytes).expect("written");
    }
    std::fs::set_permissions(
        at.path().join("bin/run"),
        std::fs::Permissions::from_mode(0o755),
    )
    .expect("its mode");
    std::os::unix::fs::symlink("README", at.path().join("link")).expect("a link");
    git(at.path(), &["add", "-A"]);
    git(at.path(), &["commit", "-q", "-m", "the first"]);
    at
}

/// Whether what is read of the checkout at `at` is what Git says of it:
/// the commit `HEAD` names, its day at UTC, and `-dirty` exactly where
/// `git status` sees anything -- a change, or a file it does not ignore.
fn agrees_with_git(at: &Path, case: &str) {
    let commit = git(at, &["rev-parse", "HEAD"]).trim().to_owned();
    let status = git(at, &["--no-optional-locks", "status", "--porcelain"]);
    let marker = if status.is_empty() { "" } else { "-dirty" };
    let found = read(&at.join(MANIFEST));
    assert_eq!(
        found.built_from.to_string(),
        format!("{commit}{marker} 2025-12-12"),
        "{case}: git status says {status:?}; read: {:?}",
        found.reason
    );
}

#[test]
#[ignore = "an oracle: needs git, and the mechanism stage runs it"]
fn git_status_writing_the_index_again_changes_nothing_watched() {
    // What QA measured: the first `git status` after a checkout writes the
    // index again, its entries racily clean, and a watch on it built every
    // program anew. The index made older than every file it records, each
    // entry is racy, and Git writes it again, meaning the same.
    let at = made_by_git();
    let at = at.path();
    let before = read(&at.join(MANIFEST));
    let times = |watched: &[std::path::PathBuf]| -> Vec<std::time::SystemTime> {
        watched
            .iter()
            .map(|path| {
                std::fs::metadata(path)
                    .and_then(|meta| meta.modified())
                    .expect("a time")
            })
            .collect()
    };
    let watched_times = times(&before.watched);
    let index = at.join(".git/index");
    put_back(&index);
    git(at, &["status", "--porcelain"]);
    let written = std::fs::metadata(&index)
        .and_then(|meta| meta.modified())
        .expect("a time");
    assert!(
        written > std::time::UNIX_EPOCH + std::time::Duration::from_secs(LONG_PAST),
        "git status did not write the index again: the breaker did not fire"
    );
    let after = read(&at.join(MANIFEST));
    assert_eq!(after.built_from, before.built_from);
    assert_eq!(after.watched, before.watched);
    assert!(!after.watched.contains(&index));
    assert_eq!(times(&after.watched), watched_times);
}

#[test]
#[ignore = "an oracle: needs git, and the mechanism stage runs it"]
fn git_s_own_index_of_every_version_reads_as_git_reads_it() {
    let at = made_by_git();
    let at = at.path();
    agrees_with_git(at, "as git commit wrote it");
    let version = |at: &Path| std::fs::read(at.join(".git/index")).expect("the index")[7];
    for written in [4, 2] {
        git(
            at,
            &["update-index", "--index-version", &written.to_string()],
        );
        assert_eq!(version(at), written);
        agrees_with_git(at, &format!("index version {written}"));
    }
    // A path to be added: version 3, which Git writes only for an entry
    // with extended flags.
    std::fs::write(at.join("new"), b"new\n").expect("written");
    git(at, &["add", "--intent-to-add", "new"]);
    git(at, &["update-index", "--index-version", "3"]);
    assert_eq!(version(at), 3);
    agrees_with_git(at, "a path to be added, version 3");
    git(at, &["rm", "-q", "--cached", "new"]);
    std::fs::remove_file(at.join("new")).expect("removed");
    git(
        at,
        &[
            "-c",
            "core.untrackedCache=true",
            "update-index",
            "--untracked-cache",
        ],
    );
    git(
        at,
        &["-c", "core.untrackedCache=true", "status", "--porcelain"],
    );
    assert!(
        std::fs::read(at.join(".git/index"))
            .expect("the index")
            .windows(4)
            .any(|window| window == b"UNTR"),
        "the cache written"
    );
    agrees_with_git(at, "an untracked cache");
    git(
        at,
        &[
            "-c",
            "index.skipHash=true",
            "update-index",
            "--index-version",
            "4",
        ],
    );
    let index = std::fs::read(at.join(".git/index")).expect("the index");
    assert!(index[index.len() - 20..].iter().all(|byte| *byte == 0));
    agrees_with_git(at, "index.skipHash");
    // A split index: read whole, its shared half and the split one, as Git
    // reads it.
    git(at, &["update-index", "--index-version", "2"]);
    git(at, &["update-index", "--split-index"]);
    assert!(
        std::fs::read(at.join(".git/index"))
            .expect("the index")
            .windows(4)
            .any(|window| window == b"link"),
        "the index split"
    );
    agrees_with_git(at, "a split index");
    std::fs::write(at.join("README"), b"changed\n").expect("written");
    agrees_with_git(at, "a split index, a file changed");
}

#[test]
#[ignore = "an oracle: needs git, and the mechanism stage runs it"]
fn a_tree_is_dirty_exactly_where_git_status_sees_anything() {
    let changes: [Changed; 9] = [
        ("a file changed", |at| {
            std::fs::write(at.join("README"), b"changed\n").expect("written");
        }),
        ("a change staged", |at| {
            std::fs::write(at.join("README"), b"changed\n").expect("written");
            git(at, &["add", "README"]);
        }),
        ("a file removed", |at| {
            std::fs::remove_file(at.join("README")).expect("removed");
        }),
        ("a mode changed", |at| {
            std::fs::set_permissions(at.join("bin/run"), std::fs::Permissions::from_mode(0o644))
                .expect("its mode");
        }),
        ("a link turned", |at| {
            std::fs::remove_file(at.join("link")).expect("removed");
            std::os::unix::fs::symlink("bin/run", at.join("link")).expect("a link");
        }),
        ("a file added", |at| {
            std::fs::write(at.join("crate/src/scratch.rs"), b"\n").expect("written");
        }),
        ("Cargo's configuration added", |at| {
            std::fs::create_dir_all(at.join(".cargo")).expect("a directory");
            std::fs::write(at.join(".cargo/config"), b"[build]\n").expect("written");
        }),
        ("a repository inside", |at| {
            git(at, &["init", "-q", "inner"]);
        }),
        ("a file and its change undone", |at| {
            std::fs::write(at.join("README"), b"changed\n").expect("written");
            std::fs::write(at.join("README"), b"read me\n").expect("written");
        }),
    ];
    for (case, change) in changes {
        let at = made_by_git();
        change(at.path());
        agrees_with_git(at.path(), case);
    }
}

/// A key of a clone's configuration, its weak value, and a change to the
/// checkout Git passes over under it.
type Weakening = (&'static str, &'static str, fn(&Path));

#[test]
#[ignore = "an oracle: needs git, and the mechanism stage runs it"]
fn where_a_clone_s_configuration_has_git_status_see_nothing_the_tree_is_dirty() {
    // Each key, in the clone's own configuration, makes `git status` pass
    // over a difference of the modes, the kinds or the files built from;
    // this is where the two part, and the tree is dirty, never clean. (A
    // conversion of line ends Git sees, by the file's size it trusts.)
    let weakened: [Weakening; 3] = [
        ("core.fileMode", "false", |at| {
            std::fs::set_permissions(at.join("bin/run"), std::fs::Permissions::from_mode(0o644))
                .expect("its mode");
        }),
        ("core.symlinks", "false", |at| {
            std::fs::remove_file(at.join("link")).expect("removed");
            std::fs::write(at.join("link"), b"README").expect("written");
        }),
        ("core.ignoreCase", "true", |at| {
            std::fs::write(at.join("readme"), b"another\n").expect("written");
        }),
    ];
    for (key, value, change) in weakened {
        let at = made_by_git();
        let at = at.path();
        git(at, &["config", key, value]);
        change(at);
        let setting = format!("{key}={value}");
        assert_eq!(
            git(
                at,
                &[
                    "-c",
                    &setting,
                    "--no-optional-locks",
                    "status",
                    "--porcelain"
                ]
            ),
            "",
            "{setting}: git status sees it after all"
        );
        let commit = git(at, &["rev-parse", "HEAD"]).trim().to_owned();
        let found = read(&at.join(MANIFEST));
        assert_eq!(
            found.built_from.to_string(),
            format!("{commit}-dirty 2025-12-12"),
            "{setting}: {:?}",
            found.reason
        );
    }
}

#[test]
#[ignore = "an oracle: needs git, and the mechanism stage runs it"]
fn what_git_takes_on_its_index_s_word_this_hashes() {
    // Git's own index, whose record of a file Git believes where the file
    // has changed: its time put back with its size kept, under a
    // configuration that compares no change time; `assume-unchanged`; and
    // `skip-worktree`. Git says clean; this, which hashes every file and
    // shows no path a sparse checkout leaves out, never does.
    let cases: [Changed; 3] = [
        ("the time put back", |at| {
            git(at, &["config", "core.trustctime", "false"]);
            // Recorded with a time long past, so that Git takes no entry
            // for racy and hashes nothing.
            put_back(&at.join("README"));
            git(at, &["update-index", "--refresh"]);
            std::fs::write(at.join("README"), b"read mE\n").expect("written");
            put_back(&at.join("README"));
        }),
        ("assume-unchanged", |at| {
            git(at, &["update-index", "--assume-unchanged", "README"]);
            std::fs::write(at.join("README"), b"changed\n").expect("written");
        }),
        ("skip-worktree", |at| {
            git(at, &["update-index", "--skip-worktree", "README"]);
            std::fs::write(at.join("README"), b"changed\n").expect("written");
        }),
    ];
    for (case, change) in cases {
        let at = made_by_git();
        change(at.path());
        assert_eq!(
            git(at.path(), &["--no-optional-locks", "status", "--porcelain"]),
            "",
            "{case}: Git now sees the change"
        );
        let found = read(&at.path().join(MANIFEST));
        assert!(
            found
                .built_from
                .commit()
                .is_some_and(|commit| commit.ends_with("-dirty")),
            "{case}: {found:?}"
        );
    }
}

#[test]
#[ignore = "an oracle: needs git, and the mechanism stage runs it"]
fn what_git_ignores_this_ignores() {
    let at = made_by_git();
    let at = at.path();
    std::fs::write(
        at.join(".gitignore"),
        "# patterns of every kind\n*.o\n!keep.o\n/build/\ndoc/**/*.tmp\n**/cache\na?c\n\
         [0-9]*.log\n[!x]y.z\n\\#hash\ntrailing\\ \nspaced   \nfoo/*\n!foo/bar\ndeep/**\n\
         !deep/keep\n[[:digit:]]x\n[[:alpha:]-]q\ndir/\n*.d/\nmid/**/end\n\\!bang\n/x**/y\n",
    )
    .expect("written");
    std::fs::create_dir_all(at.join("sub")).expect("a directory");
    std::fs::write(at.join("sub/.gitignore"), "!*.o\n/local\nx/**/y\n").expect("written");
    std::fs::write(at.join(".git/info/exclude"), "/mine/\n").expect("written");
    git(at, &["add", "-A"]);
    git(at, &["commit", "-q", "-m", "patterns"]);
    agrees_with_git(at, "patterns committed");
    for path in [
        "x.o",
        "sub/x.o",
        "keep.o",
        "build/out",
        "sub/build/out",
        "doc/a/b/c.tmp",
        "doc/c.tmp",
        "other/doc/c.tmp",
        "cache/x",
        "sub/cache/x",
        "abc",
        "abbc",
        "a/c",
        "1.log",
        "x1.log",
        "ay.z",
        "xy.z",
        "#hash",
        "trailing ",
        "trailing",
        "spaced",
        "spaced   ",
        "foo/baz",
        "foo/bar",
        "foo/x/y",
        "deep/a/b",
        "deep/keep",
        "3x",
        "xx",
        "a-q",
        "-q",
        "1q",
        "dir/x",
        "notdir/dir",
        "x.d/y",
        "x.d",
        "mid/end",
        "mid/a/b/end",
        "mid/a/endx",
        "!bang",
        "bang",
        "sub/local",
        "local",
        "sub/a/local",
        "sub/x/a/b/y",
        "x/a/y",
        "mine/x",
        "sub/mine/x",
        "inner/.gitignore",
        "xa/b/y",
        "x/y",
        "z/a/y",
    ] {
        let place = at.join(path);
        std::fs::create_dir_all(place.parent().expect("a parent")).expect("its directory");
        std::fs::write(&place, b"x\n").expect("written");
        if ["x/a/y", "xa/b/y"].contains(&path) {
            // `/x**/y`: gitignore(5) says a `**` that is not a whole
            // component is two ordinary asterisks, which match no `/`, and
            // gitoxide reads it so; Git's own wildmatch lets it match one,
            // and ignores the path. Where the two part, the tree is dirty --
            // never clean where Git would see something.
            assert!(
                git(at, &["--no-optional-locks", "status", "--porcelain"]).is_empty(),
                "{path}: Git now sees it, and the two agree: drop the exception"
            );
            assert_eq!(
                read(&at.join(MANIFEST)).reason,
                Some(format!(
                    "the tree is not its commit: {path} is in no commit, and nothing ignores it"
                )),
                "{path}: gitoxide now ignores it, and the two agree: drop the exception"
            );
        } else {
            agrees_with_git(at, path);
        }
        std::fs::remove_file(&place).expect("removed");
        for directory in place
            .ancestors()
            .skip(1)
            .take_while(|directory| *directory != at)
        {
            if std::fs::remove_dir(directory).is_err() {
                break;
            }
        }
        // A directory left empty is nothing either reads.
        agrees_with_git(at, &format!("{path}, removed"));
    }
}

#[test]
#[ignore = "an oracle: needs git, and the mechanism stage runs it"]
fn git_s_packs_refs_and_worktrees_read_as_git_reads_them() {
    let at = made_by_git();
    let at = at.path();
    // Commits whose messages differ a little, the last the shortest: Git
    // makes the longer ones bases and `HEAD` a delta of one.
    let long = "a message long enough to be worth a delta. ".repeat(40);
    for (number, message) in [(1, format!("{long}one more")), (2, long.clone())] {
        std::fs::write(at.join("README"), format!("read me {number}\n")).expect("written");
        git(at, &["commit", "-q", "-a", "-m", &message]);
    }
    let head = git(at, &["rev-parse", "HEAD"]).trim().to_owned();
    for (case, offsets) in [("deltas by offset", "true"), ("deltas by name", "false")] {
        git(
            at,
            &[
                "-c",
                &format!("repack.useDeltaBaseOffset={offsets}"),
                "repack",
                "-q",
                "-a",
                "-d",
                "-f",
                "--window=250",
                "--depth=250",
            ],
        );
        git(at, &["prune-packed"]);
        let packs: Vec<_> = std::fs::read_dir(at.join(".git/objects/pack"))
            .expect("the packs")
            .map(|entry| entry.expect("an entry").path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "idx"))
            .collect();
        assert_eq!(packs.len(), 1, "{case}");
        let verified = git(at, &["verify-pack", "-v", &packs[0].display().to_string()]);
        let line = verified
            .lines()
            .find(|line| line.starts_with(&head))
            .expect("HEAD in the pack");
        // `<name> commit <size> <packed> <offset> <depth> <base>`.
        let words: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(words.len(), 7, "{case}: HEAD is a delta: {line}");
        let offset: u64 = words[4].parse().expect("an offset");
        let pack = std::fs::read(packs[0].with_extension("pack")).expect("the pack");
        let at_offset = usize::try_from(offset).expect("small");
        let kind = (pack[at_offset] >> 4) & 0x07;
        assert_eq!(kind, if offsets == "true" { 6 } else { 7 }, "{case}");
        assert!(
            !at.join(".git/objects")
                .join(&head[..2])
                .join(&head[2..])
                .exists()
        );
        agrees_with_git(at, case);
    }
    git(at, &["pack-refs", "--all"]);
    assert!(!at.join(".git/refs/heads/main").exists());
    agrees_with_git(at, "the branch in packed-refs");
    git(at, &["checkout", "-q", "--detach"]);
    agrees_with_git(at, "HEAD detached");
    git(at, &["checkout", "-q", "main"]);
    let worktree = tempfile::Builder::new()
        .prefix("worktree-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    let other = worktree.path().join("other");
    git(
        at,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "other",
            &other.display().to_string(),
        ],
    );
    agrees_with_git(&other, "a linked worktree");
    std::fs::write(other.join("crate/src/lib.rs"), b"//! changed\n").expect("written");
    agrees_with_git(&other, "a linked worktree, changed");
    git(&other, &["commit", "-q", "-a", "-m", "on the other branch"]);
    agrees_with_git(&other, "a linked worktree, committed on its branch");
    agrees_with_git(at, "the main worktree, unmoved");
}

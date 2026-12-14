// SPDX-License-Identifier: Apache-2.0

//! What a build is made from, as `found` tells it from a repository written
//! as Git writes one: the commit and its day, clean or dirty -- and why it
//! is dirty or unknown where it cannot be shown -- and what a build script
//! is to watch to tell it again.

mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use atomos_revision::checkout::difference;
use atomos_revision::index::{Index, mode};
use atomos_revision::object::{Kind, Name};
use atomos_revision::{BuiltFrom, Error, Found, Revision, found};

use common::{MANIFEST, Repository, Staged, Stored};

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
        format!("{}{marker} 2025-12-12", hex::encode(commit))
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
    // A directory with nothing ignored beneath it is watched whole; the
    // top, which holds `.git`, by its entries.
    for watched in [
        git.join("HEAD"),
        git.join("refs/heads/main"),
        git.join("index"),
        repository.root().join("README"),
        repository.root().join("bin"),
        repository.root().join("link"),
        repository.root().join("crate"),
    ] {
        assert!(found.watched.contains(&watched), "{}", watched.display());
    }
    assert!(!found.watched.contains(&repository.root().to_path_buf()));
    assert!(
        !found
            .watched
            .iter()
            .any(|path| path.starts_with(git.join("objects")))
    );
    // Where the repository's own exclude file would be made, without one;
    // and a socket, which is no file Git tracks or counts.
    std::fs::create_dir(git.join("info")).expect("info");
    let _socket =
        std::os::unix::net::UnixListener::bind(repository.root().join("socket")).expect("a socket");
    let found = read(&repository.manifest());
    is(&found, &commit, false);
    assert!(found.watched.contains(&git.join("info")));
}

#[test]
fn a_tree_that_is_not_its_commit_is_dirty_however_it_differs() {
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
    let changes: [Change; 9] = [
        ("a file changed", |at| {
            at.write("README", b"read me again\n");
        }),
        ("a file removed", |at| {
            std::fs::remove_file(at.root().join("README")).expect("removed");
        }),
        ("a file no longer executable", |at| {
            std::fs::set_permissions(
                at.root().join("bin/run"),
                std::fs::Permissions::from_mode(0o644),
            )
            .expect("its mode");
        }),
        ("a file made executable", |at| {
            std::fs::set_permissions(
                at.root().join("README"),
                std::fs::Permissions::from_mode(0o755),
            )
            .expect("its mode");
        }),
        ("a file a directory", |at| {
            std::fs::remove_file(at.root().join("README")).expect("removed");
            std::fs::create_dir(at.root().join("README")).expect("a directory");
        }),
        ("a link pointing elsewhere", |at| {
            std::fs::remove_file(at.root().join("link")).expect("removed");
            std::os::unix::fs::symlink("bin/run", at.root().join("link")).expect("a link");
        }),
        ("a link a file", |at| {
            std::fs::remove_file(at.root().join("link")).expect("removed");
            at.write("link", b"README");
        }),
        ("a file unreadable", |at| {
            std::fs::set_permissions(
                at.root().join("README"),
                std::fs::Permissions::from_mode(0o000),
            )
            .expect("its mode");
        }),
        ("something staged", |at| {
            let mut staged = vec![Staged::file(MANIFEST, b"[package]\n")];
            staged.push(Staged::file("README", b"read me again\n"));
            staged.sort_by(|a, b| a.path.cmp(&b.path));
            at.write("README", b"read me again\n");
            at.check_out(&staged);
        }),
    ];
    for (what, change) in changes {
        let (repository, commit) = Repository::clean(&files);
        change(&repository);
        let found = read(&repository.manifest());
        let reason = is(&found, &commit, true);
        assert!(
            reason.starts_with("the tree is not its commit: "),
            "{what}: {reason}"
        );
        assert_eq!(
            found.built_from.commit(),
            Some(format!("{}-dirty", hex::encode(commit))),
            "{what}"
        );
    }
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
        ("crate/src/scratch.rs", "crate/src/ is in no commit"),
        ("crate/build.rs", "crate/build.rs is in no commit"),
        (".cargo/config", ".cargo/ is in no commit"),
        (
            "inner/.git/HEAD",
            "inner/ is another repository, in no commit",
        ),
    ] {
        let (repository, commit) = Repository::clean(&[Staged::file("README", b"read me\n")]);
        repository.write(path, b"not added\n");
        let found = read(&repository.manifest());
        let reason = is(&found, &commit, true);
        let said = said.replace("crate/src/ is", "crate/src/scratch.rs is");
        let said = said.replace(".cargo/ is", ".cargo/config is");
        assert!(reason.contains(&said), "{path}: {reason}");
    }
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
    assert!(!found.watched.contains(&repository.root().join("target")));
    assert!(
        found
            .watched
            .contains(&repository.git().join("info/exclude"))
    );
    // A negated pattern says a path is not ignored after all.
    repository.write("keep.bak", b"kept\n");
    let reason = is(&read(&repository.manifest()), &commit, true).to_owned();
    assert!(reason.contains("keep.bak is in no commit"), "{reason}");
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
    assert!(is(&found, &commit, true).contains("locked/ cannot be read"));
    let (repository, commit) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    repository.write("sub/.gitignore", b"*\n");
    shut(&repository.root().join("sub/.gitignore"));
    let found = read(&repository.manifest());
    open(&repository.root().join("sub/.gitignore"));
    assert!(is(&found, &commit, true).contains("sub/.gitignore cannot be read"));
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
    for (stage, extended, file_mode) in [
        (2, 0, mode::FILE),
        (0, 0x2000, mode::FILE),
        (0, 0x4000, mode::FILE),
        (0, 0, mode::COMMIT),
        (0, 0, mode::DIRECTORY),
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
        assert!(is(&found, &commit, true).starts_with("the tree is not its commit"));
    }
}

#[test]
fn the_first_difference_says_how_the_path_differs() {
    let (repository, _) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    let index = |staged: &Staged| {
        Index::read(&common::index(3, std::slice::from_ref(staged))).expect("an index")
    };
    for (staged, how) in [
        (
            Staged {
                stage: 1,
                ..Staged::file("README", b"read me\n")
            },
            "is in conflict",
        ),
        (
            Staged {
                extended: 0x2000,
                ..Staged::file("README", b"read me\n")
            },
            "is to be added, and not yet staged",
        ),
        (
            Staged {
                extended: 0x4000,
                ..Staged::file("README", b"read me\n")
            },
            "is left out of the working tree by a sparse checkout",
        ),
        (Staged::file("gone", b""), "is not there"),
        (Staged::file("crate", b""), "is not a file"),
        (
            Staged {
                mode: mode::EXECUTABLE,
                ..Staged::file("README", b"read me\n")
            },
            "has another mode",
        ),
        (
            Staged {
                mode: mode::LINK,
                ..Staged::file("README", b"x")
            },
            "is not a symbolic link",
        ),
        (
            Staged {
                mode: mode::COMMIT,
                ..Staged::file("README", b"")
            },
            "is a submodule, whose checkout is not read",
        ),
        (
            Staged {
                mode: mode::DIRECTORY,
                ..Staged::file("crate", b"")
            },
            "is a directory in the index, which only a sparse one holds",
        ),
        (Staged::file("README", b"read me again\n"), "has changed"),
    ] {
        let difference = difference(repository.root(), &index(&staged)).expect("a difference");
        assert_eq!(difference.how, how, "{}", staged.path);
        assert_eq!(difference.path, staged.path);
        assert_eq!(difference.to_string(), format!("{} {how}", staged.path));
    }
    assert_eq!(
        difference(
            repository.root(),
            &index(&Staged::file("README", b"read me\n"))
        ),
        None
    );
}

#[test]
fn a_commit_in_a_pack_is_made_from_its_bases_by_offset_and_by_name() {
    let (repository, _) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    let tree = repository.staged_tree();
    let first = common::commit(&tree, "the first, a message long enough to be a base");
    let second = common::commit(&tree, "the second, a message long enough to be a base");
    let third = common::commit(&tree, "the third");
    let objects = repository.git().join("objects");
    // A base of its own; a delta of it, by offset; and a delta of that, by
    // name, whose base is found in the same pack again.
    let first_name = atomos_revision::object::id(Kind::Commit, &first);
    let second_name = atomos_revision::object::id(Kind::Commit, &second);
    let names = common::pack(
        &objects,
        "pack-a",
        &[
            Stored::Whole(Kind::Commit, first.clone()),
            Stored::Offset {
                base: 1,
                delta: common::delta(&first, &second),
                made: (Kind::Commit, second.clone()),
            },
            Stored::Reference {
                base: second_name,
                delta: common::delta(&second, &third),
                made: (Kind::Commit, third.clone()),
            },
        ],
    );
    assert_eq!(names[0], first_name);
    // HEAD's branch only in packed-refs, its own file gone.
    std::fs::remove_file(repository.git().join("refs/heads/main")).expect("removed");
    repository.write(
        ".git/packed-refs",
        format!(
            "# pack-refs with: peeled fully-peeled sorted \n{} refs/heads/main\n",
            hex::encode(names[2])
        )
        .as_bytes(),
    );
    let found = read(&repository.manifest());
    is(&found, &names[2], false);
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
fn a_delta_whose_base_is_loose_is_made_from_it() {
    let (repository, _) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    let tree = repository.staged_tree();
    let base = common::commit(&tree, "a loose base, with enough said to share");
    let made = common::commit(&tree, "a packed delta, with enough said to share");
    let base_name = repository.loose(Kind::Commit, &base);
    let names = common::pack(
        &repository.git().join("objects"),
        "pack-b",
        &[Stored::Reference {
            base: base_name,
            delta: common::delta(&base, &made),
            made: (Kind::Commit, made.clone()),
        }],
    );
    repository.branch(&names[0]);
    is(&read(&repository.manifest()), &names[0], false);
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
    assert!(found.watched.contains(&own.join("HEAD")));
    assert!(found.watched.contains(&own.join("index")));
}

#[test]
fn objects_another_directory_holds_are_found_through_its_alternates() {
    let (repository, _) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    let elsewhere = tempfile::Builder::new()
        .prefix("alternate-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    let tree = repository.staged_tree();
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
    let (repository, _) = Repository::clean(&[]);
    let untracked = repository.root().join("other/Cargo.toml");
    let why = unknown(&read(&untracked)).to_owned();
    assert!(
        why.contains("does not hold") && why.contains("is not the one it is built from"),
        "{why}"
    );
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
        why.contains("is in no directory of the repository's objects"),
        "{why}"
    );
    let why = unread(&|at, _| at.write(".git/HEAD", b"nothing\n"));
    assert!(
        why.contains("names neither an object nor another reference"),
        "{why}"
    );
    let why = unread(&|at, _| at.write(".git/refs/heads/main", b"nothing\n"));
    assert!(why.contains("refs/heads/main is malformed"), "{why}");
    let why = unread(&|at, _| {
        std::fs::remove_file(at.git().join("refs/heads/main")).expect("removed");
        at.write(".git/packed-refs", b"no reference\n");
    });
    assert!(why.contains("packed-refs is malformed"), "{why}");
    let why = unread(&|at, _| {
        let blob = at.loose(Kind::Blob, b"no commit");
        at.branch(&blob);
    });
    assert!(why.contains("which is no commit"), "{why}");
    let why = unread(&|at, _| {
        let headless = at.loose(Kind::Commit, b"committer C <c> 1 +0000\n\nno tree\n");
        at.branch(&headless);
    });
    assert!(why.contains("names no tree"), "{why}");
    let why = unread(&|at, _| {
        let broken = at.loose(Kind::Commit, b"tree x\n");
        at.branch(&broken);
    });
    assert!(
        why.contains("the commit") && why.contains("blank line"),
        "{why}"
    );
    let why = unread(&|at, _| at.write(".git/objects/pack/pack-c.idx", b"no index"));
    assert!(why.contains("pack-c.idx is malformed"), "{why}");
    let why = unread(&|at, _| {
        std::fs::remove_dir_all(at.git()).expect("removed");
        at.write(".git", b"no directory named\n");
    });
    assert!(
        why.contains(".git names no repository's directory"),
        "{why}"
    );
}

#[test]
fn an_index_that_cannot_be_read_leaves_the_commit_known_and_the_tree_doubted() {
    for (bytes, said) in [
        (None, "cannot be read"),
        (Some(&b"DIRC\0\0\0\x09"[..]), "not one of version 2, 3 or 4"),
    ] {
        let (repository, commit) = Repository::clean(&[]);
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
        let doubt = found.reason.expect("why");
        assert!(
            doubt.starts_with("the tree cannot be shown to be its commit") && doubt.contains(said),
            "{doubt}"
        );
    }
}

#[test]
fn a_path_a_build_script_cannot_watch_leaves_the_tree_doubted() {
    // Committed, at the top, which is watched path by path.
    let (repository, commit) = Repository::clean(&[Staged::file("two\nlines", b"x")]);
    let found = read(&repository.manifest());
    assert_eq!(
        revision(&found).commit(),
        format!("{}-dirty", hex::encode(commit))
    );
    assert!(
        found
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("a path a build script cannot watch")),
        "{found:?}"
    );
    // Inside a directory watched whole, the same path needs no watch of
    // its own, and the tree is its commit.
    let (repository, commit) = Repository::clean(&[Staged::file("crate/two\nlines", b"x")]);
    is(&read(&repository.manifest()), &commit, false);
}

#[test]
fn a_path_that_is_gone_is_watched_where_it_would_be_made_and_never_from_the_top() {
    let (repository, commit) = Repository::clean(&[
        Staged::file("deep/down/file", b"x\n"),
        Staged::file("deep/other", b"y\n"),
        Staged::file("top", b"z\n"),
    ]);
    // Inside a directory that is still there, which is watched whole.
    std::fs::remove_dir_all(repository.root().join("deep/down")).expect("removed");
    let found = read(&repository.manifest());
    assert!(is(&found, &commit, true).contains("deep/down/file is not there"));
    assert!(found.watched.contains(&repository.root().join("deep")));
    // At the top, which holds what every build writes: not watched, so that
    // no build runs the script again for it.
    std::fs::remove_file(repository.root().join("top")).expect("removed");
    let found = read(&repository.manifest());
    assert!(!found.watched.contains(&repository.root().to_path_buf()));
    assert!(!found.watched.contains(&repository.root().join("top")));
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
    assert!(clean.watched.contains(&repository.git().join("index")));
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
    let why = unread(&|at| directory(at, ".git/refs/heads/main"));
    assert!(why.contains("refs/heads/main cannot be read"), "{why}");
    let why = unread(&|at| {
        std::fs::remove_file(at.git().join("refs/heads/main")).expect("removed");
        directory(at, ".git/packed-refs");
    });
    assert!(why.contains("packed-refs cannot be read"), "{why}");
    let why = unread(&|at| directory(at, ".git/commondir"));
    assert!(why.contains("commondir cannot be read"), "{why}");
    let why = unread(&|at| {
        std::fs::remove_dir_all(at.git()).expect("removed");
        at.write(".git", b"gitdir: elsewhere\n");
        std::fs::set_permissions(at.git(), std::fs::Permissions::from_mode(0o000)).expect("shut");
    });
    assert!(why.contains(".git cannot be read"), "{why}");
    // A crate whose place runs through a file: no directory to look in.
    let (repository, _) = Repository::clean(&[Staged::file("README", b"read me\n")]);
    let why = unknown(&read(&repository.root().join("README/crate/Cargo.toml"))).to_owned();
    assert!(why.contains("README/crate/.git cannot be read"), "{why}");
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
    // A split index: Git reads it whole, this refuses it -- dirty, saying
    // why, never clean.
    git(at, &["update-index", "--index-version", "2"]);
    git(at, &["update-index", "--split-index"]);
    assert!(
        std::fs::read(at.join(".git/index"))
            .expect("the index")
            .windows(4)
            .any(|window| window == b"link"),
        "the index split"
    );
    let found = read(&at.join(MANIFEST));
    assert!(
        found
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("split")),
        "{found:?}"
    );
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
        agrees_with_git(at, path);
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

// SPDX-License-Identifier: Apache-2.0

//! The tests of the repository's reading of Git: its answers read at
//! their partitions and boundaries, each against Git's documented form as
//! the oracle.

use atomos_directories::{Base, Directories, Variable};
use proptest::prelude::*;

use super::{
    Error, Git, Malformed, asked, asked_of, batch, changes, entries, export, export_hollow, files,
    linked, listed, renamed_read, renames, scratch, staged, staged_form, stamped, stamps, tree_of,
};

/// Verifies: REQ-CI-425. Technique: equivalence partitioning of
/// `git diff --name-status -z`'s entries -- a rename at full and partial
/// score, an entry of another status, none -- and boundary of an answer
/// cut short after a rename's status and after its old path, read
/// alone and as Git's answer. Oracle: git-diff(1)'s `-z` form: a
/// status, then one path, or two for a rename or copy, each ended by
/// NUL.
#[test]
fn a_rename_reads_as_its_new_path_with_its_old() {
    let said = b"R100\0crates/a/src/deep/k.rs\0crates/b/src/k.rs\0M\0crates/a/src/x.rs\0\
                 R067\0crates/a/src/old name.rs\0crates/a/src/new.rs\0";
    assert_eq!(
        renames(said),
        Ok([
            (
                "crates/a/src/new.rs".to_owned(),
                "crates/a/src/old name.rs".to_owned()
            ),
            (
                "crates/b/src/k.rs".to_owned(),
                "crates/a/src/deep/k.rs".to_owned()
            ),
        ]
        .into())
    );
    assert_eq!(renames(b""), Ok(std::collections::BTreeMap::new()));
    for cut in [&b"R100\0crates/a.rs\0"[..], b"R100\0", b"M\0"] {
        assert!(
            matches!(renames(cut), Err(Malformed::Difference(_))),
            "{cut:?}"
        );
    }
    // Read as Git's answer: one cut short is Git's, named by what was
    // asked.
    assert!(matches!(
        renamed_read(b"R100\0crates/a.rs\0"),
        Err(Error::Malformed { asked, .. }) if asked == "git diff --name-status -z"
    ));
    assert_eq!(
        renamed_read(b"R100\0crates/a.rs\0crates/b.rs\0").expect("read"),
        [("crates/b.rs".to_owned(), "crates/a.rs".to_owned())].into()
    );
}

/// Git asked in `directory`, which must agree.
fn git(directory: &std::path::Path, arguments: &[&str]) {
    let said = crate::process::Program::new("git")
        .args(arguments)
        .current_dir(directory)
        .output(super::WITHIN)
        .expect("git ran");
    assert!(said.exit.success(), "git {arguments:?}: {said:?}");
}

/// Verifies: REQ-CI-624. Technique: equivalence partitioning over a
/// path's bytes -- printable ASCII, a letter beyond it, a space -- and
/// over the Git asked: the caller's, and the repository alone with an
/// index of its own. Oracle: specification -- each path as it is
/// written, never quoted, from a commit and from an index alike.
#[test]
fn a_commit_s_paths_are_read_as_written_and_an_index_of_one_s_own_is_read() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    atomos_testkit::repository::made(root, &[]);
    for path in ["plain.md", "docs/caf\u{e9}.md", "docs/a b.md"] {
        std::fs::create_dir_all(root.join(path).parent().expect("in a directory")).expect("made");
        std::fs::write(root.join(path), path).expect("written");
    }
    git(root, &["add", "."]);
    git(
        root,
        &[
            "-c",
            "user.name=the test",
            "-c",
            "user.email=",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "--no-verify",
            "-m",
            "chore: three paths",
        ],
    );
    let paths = |listed: Vec<(String, String)>| -> Vec<String> {
        listed.into_iter().map(|(_, path)| path).collect()
    };
    let expected = ["docs/a b.md", "docs/caf\u{e9}.md", "plain.md"];
    assert_eq!(paths(files(root, Some("HEAD")).expect("read")), expected);
    assert_eq!(paths(files(root, None).expect("read")), expected);
    let tree = super::committed(root, "HEAD", &[""]).expect("read");
    assert_eq!(
        tree.file("docs/caf\u{e9}.md"),
        Some("docs/caf\u{e9}.md".as_bytes())
    );
    // An index of the repository's alone, made from nothing: what it
    // holds is its own, and the repository's index stays as it was.
    let index = root.join("own-index");
    let alone = Git::Alone(Some(&index));
    asked_of(root, &["read-tree", "--empty"], None, alone).expect("emptied");
    assert_eq!(listed(root, None, &[""], alone).expect("listed"), b"");
    assert_eq!(
        listed(root, None, &[""], Git::Alone(None)).expect("listed"),
        listed(root, None, &[""], Git::Inherited).expect("listed")
    );
    assert!(index.is_file());
    assert_eq!(
        super::root_of(root, Git::Alone(None)).expect("a root"),
        super::root(root).expect("a root")
    );
    // Alone, the caller's variables are not handed on -- as a hook's
    // GIT_DIR or GIT_INDEX_FILE would be -- and the index given is set,
    // in the caller's index's place rather than removed beside it.
    let without = format!("{:?}", super::git_of(root, &["status"], Git::Alone(None)));
    assert!(
        without.contains(r#"removed: ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"]"#),
        "{without}"
    );
    let alone = format!("{:?}", super::git_of(root, &["status"], alone));
    assert!(
        alone.contains(r#"removed: ["GIT_DIR", "GIT_WORK_TREE"]"#),
        "{alone}"
    );
    assert!(
        alone.contains(&format!(
            r#"set: [("GIT_INDEX_FILE", {:?})]"#,
            index.as_os_str()
        )),
        "{alone}"
    );
    let inherited = format!("{:?}", super::git_of(root, &["status"], Git::Inherited));
    assert!(inherited.contains("removed: [], "), "{inherited}");
    assert!(inherited.contains("set: [], "), "{inherited}");
    assert_eq!(
        staged_form(b"100644 blob aaa\tdocs/\xff x.md\x00120000 blob bbb\tlink\0"),
        b"100644 aaa 0\tdocs/\xff x.md\x00120000 bbb 0\tlink\0"
    );
    assert_eq!(staged_form(b""), b"");
}

/// Verifies: REQ-CI-800. Technique: equivalence partitioning of a
/// change's files -- changed and committed, changed in the tree, moved,
/// not tracked, ignored -- and of a base Git does not know. Oracle:
/// Git's own record of the two trees: every path a change touches,
/// both of a file it moved.
#[test]
fn a_change_is_every_path_it_touches_both_of_a_file_moved() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    for (path, text) in [
        ("crates/a/src/lib.rs", "pub fn a() {}\n"),
        ("crates/b/src/lib.rs", "pub fn b() {}\n"),
        ("docs/old.md", "# A page long enough to be seen as moved\n"),
        (".gitignore", "/target\n"),
    ] {
        std::fs::create_dir_all(root.join(path).parent().expect("a parent")).expect("made");
        std::fs::write(root.join(path), text).expect("written");
    }
    atomos_testkit::repository::made(root, &[]);
    git(root, &["add", "-A"]);
    git(
        root,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=",
            "commit",
            "-q",
            "-m",
            "base",
        ],
    );
    let base = super::named_commit(root, "HEAD").expect("a commit");
    git(root, &["mv", "docs/old.md", "crates/a/moved.md"]);
    std::fs::write(root.join("crates/b/src/lib.rs"), "pub fn c() {}\n").expect("written");
    std::fs::write(root.join("new.txt"), "").expect("written");
    std::fs::create_dir_all(root.join("target")).expect("made");
    std::fs::write(root.join("target/ignored"), "").expect("written");
    let mut changed = super::changed(root, &base).expect("said");
    changed.sort();
    assert_eq!(
        changed,
        [
            "crates/a/moved.md",
            "crates/b/src/lib.rs",
            "docs/old.md",
            "new.txt"
        ]
    );
    assert_eq!(super::named_commit(root, "no-such-branch"), None);
    assert!(super::changed(root, "no-such-branch").is_err());
}

/// Verifies: REQ-CI-799. Technique: state transition of a laid-out
/// tree -- laid out first, laid out again unchanged, laid out over a
/// file changed in it and one left beside it -- and error guessing: a
/// directory that cannot be made, a commit Git does not know. Oracle:
/// `git read-tree --reset -u`'s contract: the commit's files as it holds
/// them, those that agree with the record left as they are, the
/// repository's own index untouched.
#[test]
fn a_commit_s_tree_is_laid_out_and_laid_again_only_where_it_differs() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path().join("repository");
    std::fs::create_dir_all(root.join("crates")).expect("made");
    std::fs::write(root.join("crates/kept.rs"), "kept").expect("written");
    std::fs::write(root.join("crates/edited.rs"), "committed").expect("written");
    atomos_testkit::repository::made(&root, &[]);
    git(&root, &["add", "-A"]);
    git(
        &root,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=",
            "commit",
            "-q",
            "-m",
            "base",
        ],
    );
    let commit = super::named_commit(&root, "HEAD").expect("a commit");
    std::fs::write(root.join("crates/staged.rs"), "staged").expect("written");
    git(&root, &["add", "crates/staged.rs"]);
    let tree = directory.path().join("place/tree");
    let index = directory.path().join("place/index");
    let within = super::WITHIN;
    super::laid(&root, &commit, (&tree, &index), within).expect("laid out");
    assert_eq!(
        std::fs::read_to_string(tree.join("crates/edited.rs")).expect("read"),
        "committed"
    );
    assert!(
        !tree.join("crates/staged.rs").exists(),
        "the commit's, not the index's"
    );
    let written = |file: &str| {
        std::fs::metadata(tree.join(file))
            .and_then(|metadata| metadata.modified())
            .expect("its time")
    };
    let before = written("crates/kept.rs");
    std::fs::write(tree.join("crates/edited.rs"), "edited in the tree").expect("written");
    std::fs::write(tree.join("crates/beside.rs"), "beside").expect("written");
    super::laid(&root, &commit, (&tree, &index), within).expect("laid again");
    assert_eq!(
        written("crates/kept.rs"),
        before,
        "an agreeing file left as it is"
    );
    assert_eq!(
        std::fs::read_to_string(tree.join("crates/edited.rs")).expect("read"),
        "committed"
    );
    assert!(
        tree.join("crates/beside.rs").exists(),
        "no file of its own taken away"
    );
    // The repository's own index still holds what was staged.
    let staged = super::index(&root, &["crates/"]).expect("read");
    assert!(
        staged
            .under(&["crates/"])
            .any(|(path, _)| path == "crates/staged.rs"),
        "the repository's index untouched"
    );
    // A directory that cannot be made, and a commit Git does not know.
    std::fs::write(directory.path().join("file"), "").expect("written");
    let unmade = super::laid(
        &root,
        &commit,
        (&directory.path().join("file/tree"), &index),
        within,
    )
    .expect_err("no directory below a file");
    assert!(matches!(unmade, Error::Unmade { .. }), "{unmade:?}");
    let unknown =
        super::laid(&root, &"0".repeat(40), (&tree, &index), within).expect_err("no such commit");
    assert!(matches!(unknown, Error::Refused { .. }), "{unknown:?}");
}

/// Verifies: REQ-DEP-1. Technique: equivalence partitioning over a
/// file's states -- staged and changed after, untracked, a link, out
/// of the places asked. Oracle: specification -- the index's bytes,
/// and nothing the index does not hold; a link refused, nothing written.
#[test]
fn the_index_is_exported_as_it_holds_each_file_and_nothing_beside() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path().join("repository");
    std::fs::create_dir_all(root.join("crates")).expect("made");
    std::fs::write(root.join("crates/Cargo.toml"), "staged").expect("written");
    std::fs::write(root.join("README"), "not asked").expect("written");
    std::os::unix::fs::symlink("Cargo.toml", root.join("crates/linked")).expect("linked");
    atomos_testkit::repository::made(&root, &[]);
    git(&root, &["add", "."]);
    std::fs::write(root.join("crates/Cargo.toml"), "changed after").expect("written");
    std::fs::write(root.join("crates/untracked.rs"), "").expect("written");
    let scratch = directory.path().join("scratch");
    std::fs::create_dir(&scratch).expect("made");
    // A link, which Cargo would follow and the rules read the text of:
    // refused, nothing written.
    let refused = export(&root, &["crates/"], &scratch).expect_err("a link");
    assert_eq!(
        refused.to_string(),
        "the tree read holds symbolic links that Cargo and the tools would follow and the rules do not read: crates/linked"
    );
    assert_eq!(std::fs::read_dir(&scratch).expect("read").count(), 0);
    git(&root, &["rm", "-q", "--cached", "crates/linked"]);
    let exported = export(&root, &["crates/"], &scratch).expect("exported");
    let into = exported.path();
    assert!(into.starts_with(&scratch));
    assert_eq!(
        std::fs::read_to_string(into.join("crates/Cargo.toml")).expect("read"),
        "staged"
    );
    assert!(into.join("crates/linked").symlink_metadata().is_err());
    assert!(!into.join("crates/untracked.rs").exists());
    assert!(!into.join("README").exists());
    let kept = into.to_owned();
    drop(exported);
    assert!(!kept.exists(), "removed with its answer");
    // A directory made where it is missing, its owner's alone.
    let made = directory.path().join("cache/atomos-ci");
    drop(export(&root, &["crates/"], &made).expect("exported"));
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&made).expect("made").permissions()
        ) & 0o777,
        0o700
    );
    // No place to make the directory in: below a file.
    let nowhere = root.join("README/below");
    let why = export(&root, &["crates/"], &nowhere).expect_err("nowhere");
    assert!(
        atomos_error::said(&why).starts_with(&format!(
            "no directory could be made in {} to write the index's files into: ",
            nowhere.display()
        )),
        "{}",
        atomos_error::said(&why)
    );
    assert!(matches!(
        export(&nowhere, &["crates/"], &scratch),
        Err(Error::Asked(_) | Error::Refused { .. })
    ));
}

/// Verifies: REQ-DEP-4 (the shipped programs' graphs over an export
/// whose Rust is there but empty; manifestreads). Technique: equivalence
/// partitioning over a file's states -- under the places asked whole,
/// under the places asked hollow at any depth, an executable one, a
/// link, untracked. Oracle: specification -- the whole files' bytes,
/// every hollow file there and empty, nothing the index does not hold,
/// a link refused.
#[test]
fn a_hollow_export_holds_every_file_asked_hollow_empty() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path().join("repository");
    let write = |path: &str, text: &str| {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, text).expect("written");
    };
    write("Cargo.toml", "[workspace]\n");
    write("crates/a/src/main.rs", "fn main() {}\n");
    write("crates/a/src/deep/er.rs", "pub fn f() {}\n");
    write("crates/a/build.rs", "fn main() {}\n");
    atomos_testkit::repository::made(&root, &[]);
    git(&root, &["add", "."]);
    git(&root, &["update-index", "--chmod=+x", "crates/a/build.rs"]);
    write("crates/a/src/untracked.rs", "fn g() {}\n");
    let scratch = directory.path().join("scratch");
    let rust = [":(glob)**/*.rs"];
    let hollow = export_hollow(&root, &["Cargo.toml"], &rust, &scratch).expect("exported");
    let into = hollow.path();
    assert_eq!(
        std::fs::read_to_string(into.join("Cargo.toml")).expect("read"),
        "[workspace]\n"
    );
    for path in [
        "crates/a/src/main.rs",
        "crates/a/src/deep/er.rs",
        "crates/a/build.rs",
    ] {
        assert_eq!(
            std::fs::read(into.join(path)).expect("there"),
            b"",
            "{path}"
        );
    }
    assert!(!into.join("crates/a/src/untracked.rs").exists());
    drop(hollow);
    // A hollow file that cannot be written -- a name longer than a file
    // system takes, which the index holds all the same.
    let blob =
        asked(&root, &["hash-object", "-w", "--stdin"], Some(Vec::new())).expect("the empty blob");
    let long = format!("crates/{}/x.rs", "n".repeat(300));
    let entry = format!("100644,{},{long}", String::from_utf8_lossy(&blob).trim());
    git(&root, &["update-index", "--add", "--cacheinfo", &entry]);
    assert!(matches!(
        export_hollow(&root, &["Cargo.toml"], &rust, &scratch),
        Err(Error::Scratch { .. })
    ));
    git(&root, &["rm", "-q", "--cached", &long]);
    // A link among the hollow files is refused as the export refuses it.
    std::os::unix::fs::symlink("main.rs", root.join("crates/a/src/linked.rs")).expect("linked");
    git(&root, &["add", "."]);
    assert!(matches!(
        export_hollow(&root, &["Cargo.toml"], &rust, &scratch),
        Err(Error::Linked(_))
    ));
}

/// Verifies: REQ-DEP-1 (the index written out once, read-only).
/// Technique: partition of what a directory holds. Oracle:
/// specification -- a file and a directory given their modes, a
/// symbolic link left alone, its target not reached through it.
#[test]
fn modes_reach_files_and_directories_and_no_link() {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = |path: &std::path::Path| {
        std::fs::metadata(path).expect("there").permissions().mode() & 0o777
    };
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let inside = directory.path().join("inside");
    std::fs::create_dir_all(inside.join("below")).expect("made");
    std::fs::write(inside.join("below/file"), "").expect("written");
    let outside = directory.path().join("outside");
    std::fs::write(&outside, "").expect("written");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test gives the file it just wrote its mode"
    )]
    std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o644)).expect("its mode");
    std::os::unix::fs::symlink(&outside, inside.join("link")).expect("linked");
    super::moded(&inside, |_| Some(0o400), |_| Some(0o700)).expect("moded");
    assert_eq!(mode(&inside.join("below/file")), 0o400);
    assert_eq!(mode(&inside.join("below")), 0o700);
    assert_eq!(mode(&outside), 0o644, "no link followed");
}

/// Verifies: REQ-DEP-1 (the rulescost2 block: the index written out
/// once for a run's jobs). Technique: state-based, over a file, an
/// executable file and a nested directory. Oracle: specification -- the
/// index's bytes as [`export`] writes them; every file and directory
/// read-only, so that a write there fails rather than changes what
/// another job reads, each file's own bits else kept; all of it removed
/// when the answer is dropped.
#[test]
fn the_index_written_out_once_is_read_only_and_removed_with_its_answer() {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = |path: &std::path::Path| {
        std::fs::symlink_metadata(path)
            .expect("there")
            .permissions()
            .mode()
            & 0o777
    };
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path().join("repository");
    std::fs::create_dir_all(root.join("crates/a/src")).expect("made");
    std::fs::write(root.join("crates/a/Cargo.toml"), "[package]").expect("written");
    atomos_testkit::executable::write(root.join("crates/a/src/run.sh"), "true", 0o755);
    git(&root, &["init", "-q"]);
    git(&root, &["add", "."]);
    let scratch = directory.path().join("scratch");
    let shared = super::shared(&root, &["crates/"], &scratch).expect("written out");
    let into = shared.path().to_owned();
    assert_eq!(
        std::fs::read_to_string(into.join("crates/a/Cargo.toml")).expect("read"),
        "[package]"
    );
    assert_eq!(mode(&into.join("crates/a/Cargo.toml")), 0o444);
    assert_eq!(mode(&into.join("crates/a/src/run.sh")), 0o555);
    for folder in [&into, &into.join("crates"), &into.join("crates/a/src")] {
        assert_eq!(mode(folder), 0o500, "{}", folder.display());
    }
    assert!(std::fs::write(into.join("crates/a/Cargo.toml"), "changed").is_err());
    assert!(std::fs::write(into.join("crates/a/new"), "").is_err());
    drop(shared);
    assert!(!into.exists(), "removed with its answer");
    // What export refuses, refused alike: no place to write in.
    let nowhere = root.join("crates/a/Cargo.toml/below");
    assert!(super::shared(&root, &["crates/"], &nowhere).is_err());
}

/// Verifies: REQ-DEP-1. Technique: equivalence partitioning over the
/// two variables -- an absolute cache home, a relative one, none with a
/// home, neither, a relative home. Oracle: specification -- the XDG
/// Base Directory Specification's cache home, never the shared
/// directory for temporary files.
#[test]
fn the_index_is_written_out_in_the_person_s_own_cache() {
    let of = |cache: Option<&str>, home: Option<&str>| {
        let directories = Directories::of(|variable| match variable {
            Variable::CacheHome => cache.map(std::ffi::OsString::from),
            Variable::Home => home.map(std::ffi::OsString::from),
            _ => None,
        });
        scratch(directories.base(Base::Cache)).map_err(|error| atomos_error::said(&error))
    };
    let at = |path: &str| Ok(std::path::PathBuf::from(path));
    assert_eq!(of(Some("/c"), Some("/h")), at("/c/atomos-ci"));
    assert_eq!(of(Some("c"), Some("/h")), at("/h/.cache/atomos-ci"));
    assert_eq!(of(None, Some("/h")), at("/h/.cache/atomos-ci"));
    let placeless = Err(
        "no directory of the person's own to write the index's files into: neither \
         XDG_CACHE_HOME nor HOME names an absolute path"
            .to_owned(),
    );
    assert_eq!(of(None, None), placeless);
    assert_eq!(of(Some("c"), Some("h")), placeless);
}

#[test]
fn the_index_s_regular_files_are_read_and_the_rest_passed_over() {
    let listed = b"100644 aaaa 0\tcrates/a/src/lib.rs\0\
                   100755 bbbb 0\tci/run.sh\0\
                   120000 cccc 0\tlink\0\
                   160000 dddd 0\tsubmodule\0\
                   100644 eeee 2\tconflicted.rs\0";
    assert_eq!(
        staged(listed),
        Ok(vec![
            ("aaaa".to_owned(), "crates/a/src/lib.rs".to_owned()),
            ("bbbb".to_owned(), "ci/run.sh".to_owned())
        ])
    );
    assert_eq!(linked(listed), Ok(vec!["link".to_owned()]));
    assert!(matches!(
        linked(b"120000 cccc\tlink"),
        Err(Malformed::Entry(_))
    ));
    // A tree of a link alone asks Git for no object, and holds it.
    let tree = tree_of(b"120000 cccc 0\tcrates/a/src/lib.rs\0", &|_| {
        unreachable!("nothing asked")
    })
    .expect("made");
    assert_eq!(
        tree.links_under(&["crates/"]).collect::<Vec<_>>(),
        ["crates/a/src/lib.rs"]
    );
    for wrong in [
        &b"100644 aaaa 0 crates"[..],
        b"100644 aaaa\tpath",
        b"100644  0\tpath",
        b"100644 a 0\t",
    ] {
        assert!(
            matches!(staged(wrong), Err(Malformed::Entry(_))),
            "{wrong:?}"
        );
    }
}

#[test]
fn a_tree_is_made_of_the_entries_and_the_objects_answered_for_them() {
    let listed = b"100644 aaa 0\ta.rs\x00100644 bbb 0\tb.rs\x00";
    let answer = |answered: &'static [u8]| {
        move |objects: String| {
            assert_eq!(objects, "aaa\nbbb\n");
            Ok(answered.to_vec())
        }
    };
    let tree = tree_of(listed, &answer(b"aaa blob 1\nx\nbbb blob 2\nyz\n")).expect("made");
    assert_eq!(tree.len(), 2);
    let said = |result: Result<atomos_conformance::Tree, Error>| {
        result
            .map(|tree| tree.len())
            .map_err(|error| atomos_error::said(&error))
    };
    assert_eq!(
        said(tree_of(b"", &|_| unreachable!("nothing asked"))),
        Ok(0)
    );
    assert!(
        said(tree_of(b"garbage\0", &answer(b"")))
            .is_err_and(|error| error.contains("git ls-files --stage"))
    );
    assert!(
        said(tree_of(listed, &answer(b"aaa missing\n")))
            .is_err_and(|error| error.contains("a header"))
    );
    assert!(
        said(tree_of(listed, &answer(b"aaa blob 1\nx\n")))
            .is_err_and(|error| error.contains("2 objects asked for, 1 answered"))
    );
    let refused = |_| {
        Err(Error::Refused {
            asked: "git cat-file --batch".to_owned(),
            said: "fatal".to_owned(),
        })
    };
    assert!(said(tree_of(listed, &refused)).is_err());
}

#[test]
fn a_size_no_answer_can_hold_is_an_object_cut_short() {
    assert_eq!(
        batch(b"x blob 18446744073709551615\nabc\n"),
        Err(Malformed::Short(usize::MAX))
    );
}

// Requirement: stage 1's figure counts the runs since its bound last
// stepped (the brief rulescost's addendum): every commit that changed
// its file, the last first, with its time. Technique: partition (the
// commits and their times, none, a line out of the form). Oracle: Git's
// own answer for commits made at times given.
#[test]
fn the_commits_that_changed_a_file_are_read_with_their_times() {
    assert_eq!(
        stamped(b"abc 1798254773\ndef 17\n"),
        Ok(vec![
            ("abc".to_owned(), 1_798_254_773),
            ("def".to_owned(), 17)
        ])
    );
    assert_eq!(stamped(b""), Ok(Vec::new()));
    for wrong in [&b"abc\n"[..], b" 17\n", b"abc soon\n"] {
        assert!(
            matches!(stamped(wrong), Err(Malformed::Stamp(_))),
            "{wrong:?}"
        );
    }
    assert_eq!(
        Malformed::Stamp("abc".to_owned()).to_string(),
        "a line that is not a commit and its time in seconds since the epoch: \"abc\""
    );
    assert!(matches!(
        stamps(b"abc\n", &["log"]),
        Err(Error::Malformed { asked, .. }) if asked == "git log"
    ));
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    atomos_testkit::repository::made(root, &[]);
    std::fs::write(root.join("bound"), "1\n").expect("written");
    std::fs::write(root.join("other"), "1\n").expect("written");
    git(root, &["add", "other"]);
    let commit = |message: &str, at: &str| {
        let said = crate::process::Program::new("git")
            .args([
                "-c",
                "user.name=atomos",
                "-c",
                "user.email=",
                "commit",
                "-q",
                "-m",
                message,
            ])
            .env("GIT_COMMITTER_DATE", at)
            .current_dir(root)
            .output(super::WITHIN)
            .expect("git ran");
        assert!(said.exit.success(), "{said:?}");
    };
    commit("other", "@1000000000 +0000");
    assert_eq!(changes(root, "bound").expect("asked"), Vec::new());
    git(root, &["add", "bound"]);
    commit("the bound", "@1700000000 +0000");
    std::fs::write(root.join("other"), "2\n").expect("written");
    std::fs::write(root.join("bound"), "2\n").expect("written");
    git(root, &["add", "other", "bound"]);
    commit("both again", "@1800000000 +0000");
    let changed = changes(root, "bound").expect("asked");
    assert_eq!(
        changed.iter().map(|(_, when)| *when).collect::<Vec<_>>(),
        [1_800_000_000, 1_700_000_000]
    );
    assert!(changed.iter().all(|(commit, _)| commit.len() == 40));
    assert!(changes(&root.join("nowhere"), "bound").is_err());
}

// Requirement: a tree's links are read from every entry of it, as the
// rules over a change read every commit's (the brief rulescost).
// Technique: partition (a link, a file, a conflict's stage, a field
// that is no UTF-8, entries out of the form). Oracle: the form of `git
// ls-files --stage -z`, as entries were read before.
#[test]
fn an_entry_is_read_where_it_lies_and_written_out_where_it_is_no_text() {
    let listed = b"120000 aaaa 0\tlink\x00100644 bbbb 0\tfile\x00120000 cccc 1\tconflict\0";
    assert_eq!(linked(listed), Ok(vec!["link".to_owned()]));
    let owned = |mode: &str, object: &str, path: &str| {
        (mode.to_owned(), object.to_owned(), path.to_owned())
    };
    assert_eq!(
        entries(listed),
        Ok(vec![
            owned("120000", "aaaa", "link"),
            owned("100644", "bbbb", "file")
        ])
    );
    assert_eq!(
        entries(b"10064\xff bbbb 0\tfil\xffe\0"),
        Ok(vec![owned("10064\u{fffd}", "bbbb", "fil\u{fffd}e")])
    );
    for wrong in [
        &b"100644 bbbb 0 x\tfile\0"[..],
        b"100644  0\tfile\0",
        b"100644 bbbb \tfile\0",
        b"100644 bbbb 0\t\0",
        b"100644 bbbb 0 file\0",
    ] {
        assert!(
            matches!(linked(wrong), Err(Malformed::Entry(_))),
            "{wrong:?}"
        );
    }
}

#[test]
fn a_batch_answer_is_read_object_by_object() {
    let answer = b"aaaa blob 5\nhello\nbbbb blob 0\n\n";
    assert_eq!(batch(answer), Ok(vec![b"hello".to_vec(), Vec::new()]));
    assert_eq!(batch(b"aaaa blob 5\nhel"), Err(Malformed::Short(5)));
    assert_eq!(batch(b"aaaa blob 3\nabcd"), Err(Malformed::Short(3)));
    assert!(matches!(
        batch(b"aaaa missing\n"),
        Err(Malformed::Header(_))
    ));
    assert!(matches!(batch(b"aaaa blob"), Err(Malformed::Header(_))));
    assert_eq!(
        Malformed::Count {
            asked: 2,
            answered: 1
        }
        .to_string(),
        "2 objects asked for, 1 answered"
    );
}

/// Verifies: REQ-CI-26. Technique: equivalence partitioning over Git's
/// raw difference -- a path changed in place, one added, a rename with
/// its score, no change at all -- and over its faults: no header's
/// colon, a field too few, a letter Git does not write, a score that is
/// no number, an empty mode or object on either side, a rename without
/// its second path, an empty path, an answer not ended by a NUL.
/// Oracle: specification (git-diff(1), "Raw output format").
#[test]
fn a_raw_difference_is_read_path_by_path_a_rename_with_where_it_came_from() {
    let changed =
        |mode: &str, object: &str, status: char, from: Option<&str>, path: &str| super::RawChange {
            mode: mode.to_owned(),
            object: object.to_owned(),
            status,
            from: from.map(str::to_owned),
            path: path.to_owned(),
        };
    let said = b":100644 100644 aaaa bbbb M\0a.rs\0:000000 100644 0000 cccc A\0b c.rs\0\
                 :100644 100644 dddd eeee R087\0old/x.pem\0new/x.pem\0";
    assert_eq!(
        super::raw(said),
        Ok(vec![
            changed("100644", "bbbb", 'M', None, "a.rs"),
            changed("100644", "cccc", 'A', None, "b c.rs"),
            changed("100644", "eeee", 'R', Some("old/x.pem"), "new/x.pem"),
        ])
    );
    assert_eq!(super::raw(b""), Ok(Vec::new()));
    for wrong in [
        &b"100644 100644 aaaa bbbb M\0a.rs\0"[..],
        b":100644 aaaa bbbb M\0a.rs\0",
        b":100644 100644 aaaa bbbb Q\0a.rs\0",
        b":100644 100644 aaaa bbbb R9x\0a\0b\0",
        b":100644 100644 aaaa  M\0a.rs\0",
        b":100644 100644  bbbb M\0a.rs\0",
        b": 100644 aaaa bbbb M\0a.rs\0",
        b":100644 100644 aaaa bbbb R100\0old.rs\0",
        b":100644 100644 aaaa bbbb M\0\0",
        b":100644 100644 aaaa bbbb M\0a.rs",
    ] {
        assert!(
            matches!(super::raw(wrong), Err(Malformed::Raw(_))),
            "{:?}",
            String::from_utf8_lossy(wrong)
        );
    }
    let refused = super::raw_read(b"garbage\0", &["diff-tree", "-z", "HEAD"]).expect_err("refused");
    assert_eq!(
        refused.to_string(),
        "Git's answer to git diff-tree -z HEAD is not in its form"
    );
    assert_eq!(
        Malformed::Raw("x".to_owned()).to_string(),
        "a raw difference's entry that is not a header and its paths: \"x\""
    );
}

#[test]
fn a_listing_or_a_batch_out_of_its_form_is_refused_with_what_was_asked() {
    let listed = super::listing(
        b"100644 aaaa 0\tx\x00120000 bbbb 0\ty\0",
        &["ls-files"],
        &[super::REGULAR],
    )
    .expect("read");
    assert_eq!(listed, [("aaaa".to_owned(), "x".to_owned())]);
    let refused =
        super::listing(b"garbage\0", &["ls-tree", "-r", "HEAD"], &[]).expect_err("refused");
    assert_eq!(
        refused.to_string(),
        "Git's answer to git ls-tree -r HEAD is not in its form"
    );
    assert_eq!(
        super::links(b"120000 bbbb 0\ty\x00100644 aaaa 0\tx\0", &["ls-files"]).expect("read"),
        ["y"]
    );
    let refused = super::links(b"garbage\0", &["ls-files", "--stage"]).expect_err("refused");
    assert_eq!(
        refused.to_string(),
        "Git's answer to git ls-files --stage is not in its form"
    );
    let answer = b"aaaa blob 1\nx\n";
    assert_eq!(super::blobs(answer, 1).expect("read"), [b"x".to_vec()]);
    assert!(matches!(
        super::blobs(answer, 2),
        Err(Error::Malformed {
            source: Malformed::Count {
                asked: 2,
                answered: 1
            },
            ..
        })
    ));
    assert!(matches!(
        super::blobs(b"aaaa blob", 1),
        Err(Error::Malformed {
            source: Malformed::Header(_),
            ..
        })
    ));
}

#[test]
fn the_index_is_what_is_staged_not_what_is_written() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    let git = |arguments: &[&str]| {
        super::asked(root, arguments, None)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    atomos_testkit::repository::made(root, &[]);
    std::fs::create_dir_all(root.join("crates/x/src")).expect("made");
    std::fs::write(root.join("crates/x/src/lib.rs"), "staged").expect("written");
    std::fs::write(root.join("other.rs"), "elsewhere").expect("written");
    git(&["add", "."]);
    std::fs::write(root.join("crates/x/src/lib.rs"), "written after").expect("written");
    let tree = super::index(root, &["crates/"]).expect("read");
    assert_eq!(tree.len(), 1);
    let (path, bytes) = tree.under(&["crates/"]).next().expect("one");
    assert_eq!((path, bytes), ("crates/x/src/lib.rs", &b"staged"[..]));
    assert!(super::index(root, &["nothing/"]).expect("read").is_empty());
    // Files and objects, as a fold reads them; nothing asked, nothing
    // answered.
    let files = super::files(root, None).expect("listed");
    assert_eq!(files.len(), 2);
    let asked: Vec<String> = files.into_iter().map(|(object, _)| object).collect();
    assert_eq!(
        super::objects(root, &asked).expect("read"),
        [b"staged".to_vec(), b"elsewhere".to_vec()]
    );
    // A link is listed with them, its object the path it points at: a
    // fold that changes only that is a change of its text.
    std::os::unix::fs::symlink("crates/x/src/lib.rs", root.join("pointer")).expect("linked");
    git(&["add", "pointer"]);
    let files = super::files(root, None).expect("listed");
    let (object, _) = files
        .iter()
        .find(|(_, path)| path == "pointer")
        .expect("the link listed");
    assert_eq!(
        super::objects(root, std::slice::from_ref(object)).expect("read"),
        [b"crates/x/src/lib.rs".to_vec()]
    );
    assert!(matches!(
        super::files(&root.join("nowhere"), None),
        Err(Error::Asked(_) | Error::Refused { .. })
    ));
    assert_eq!(
        super::objects(root, &[]).expect("none"),
        Vec::<Vec<u8>>::new()
    );
    let found = super::root(&root.join("crates/x")).expect("a root");
    assert_eq!(
        found.canonicalize().expect("there"),
        root.canonicalize().expect("there")
    );
    let refused = super::root(std::path::Path::new("/")).expect_err("no repository");
    let said = atomos_error::said(&refused);
    assert!(
        said.starts_with("git rev-parse --show-toplevel failed: "),
        "{said}"
    );
}

/// Verifies: REQ-CI-24, REQ-CI-384. Technique: partition -- a glob at any
/// depth, one that begins with its pattern, one that names a file, a path. Oracle:
/// specification -- `ls-tree` takes no pathspec magic (gitglossary(7),
/// "pathspec"): a glob's folders before its first pattern are asked.
#[test]
fn a_glob_is_asked_of_a_commit_by_its_folders_before_its_pattern() {
    for (place, asked) in [
        (":(glob)crates/**/Cargo.toml", "crates/"),
        (":(glob)crates/*/atomos-*", "crates/"),
        (":(glob)**/*.rs", ""),
        (":(glob)a/b", "a/"),
        ("ci/", "ci/"),
    ] {
        assert_eq!(super::glob_folder(place), asked, "{place}");
    }
}

/// Verifies: REQ-CI-29. Technique: partition. Oracle: specification.
/// A commit's tree is read as that commit holds it -- never as the index
/// or the work tree holds it since -- every file for the empty place,
/// and only those under a place named otherwise.
#[test]
fn a_commit_s_tree_is_what_it_holds_under_the_places_named() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    let git = |arguments: &[&str]| {
        let said = atomos_testkit::run::Run::new("git")
            .args([
                "-c",
                "user.name=the test",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .output()
            .expect("asked");
        assert!(said.status.success(), "git {arguments:?}: {said:?}");
    };
    atomos_testkit::repository::made(root, &[]);
    std::fs::create_dir_all(root.join("crates/x/src")).expect("made");
    std::fs::write(root.join("crates/x/src/lib.rs"), "committed").expect("written");
    std::fs::write(root.join("other.rs"), "elsewhere").expect("written");
    std::fs::write(root.join("crates/x/Cargo.toml"), "x").expect("written");
    std::fs::create_dir_all(root.join("crates/a/b")).expect("made");
    std::fs::write(root.join("crates/a/b/Cargo.toml"), "b").expect("written");
    std::fs::write(root.join("crates/a/Cargo.toml.orig"), "not").expect("written");
    git(&["add", "."]);
    git(&["commit", "-q", "--no-verify", "-m", "chore: the stack"]);
    std::fs::write(root.join("crates/x/src/lib.rs"), "staged after").expect("written");
    git(&["add", "."]);
    let named = super::committed(root, "HEAD", &["crates/"]).expect("read");
    assert_eq!(
        named.under(&["crates/", "other.rs"]).collect::<Vec<_>>(),
        [
            ("crates/a/Cargo.toml.orig", &b"not"[..]),
            ("crates/a/b/Cargo.toml", &b"b"[..]),
            ("crates/x/Cargo.toml", &b"x"[..]),
            ("crates/x/src/lib.rs", &b"committed"[..])
        ]
    );
    // A glob, which `ls-tree` takes no pathspec magic for: the files
    // its pattern takes whole, at any depth, and those of the other
    // places beside it.
    let globbed =
        super::committed(root, "HEAD", &[":(glob)crates/**/Cargo.toml", "other.rs"]).expect("read");
    assert_eq!(
        globbed
            .under(&[""])
            .map(|(path, _)| path)
            .collect::<Vec<_>>(),
        ["crates/a/b/Cargo.toml", "crates/x/Cargo.toml", "other.rs"]
    );
    assert_eq!(
        super::committed(root, "HEAD", &[""]).expect("read").len(),
        5
    );
    assert!(super::committed(root, "no-such-revision", &[""]).is_err());
}

/// Verifies: REQ-DEP-1, REQ-CI-29. Technique: equivalence partitioning
/// over where a symbolic link stands to the places read -- above a
/// literal place's file (`ci` for `ci/deny-shipped.toml`), above what a
/// glob names at any depth (`.cargo` for `**/.cargo/config.toml`), the
/// place itself named as a directory (`fuzz/corpus` for `fuzz/corpus/`),
/// beneath a place (`docs/page` for `docs/`), and beside every place --
/// for each reader: the index, a commit's tree, the export. Git's
/// pathspecs list no link above what they name. Oracle: specification --
/// a link above a place's paths is refused by every reader, naming each;
/// one a place names is the tree's, for its rule, and the export's
/// refusal.
#[test]
fn a_link_above_what_a_place_names_is_refused_by_every_reader() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path().join("repository");
    std::fs::create_dir_all(root.join("real")).expect("made");
    std::fs::create_dir_all(root.join("fuzz")).expect("made");
    std::fs::create_dir_all(root.join("docs")).expect("made");
    std::fs::write(root.join("real/config.toml"), "").expect("written");
    std::fs::write(root.join("deny.toml"), "").expect("written");
    for (link, target) in [
        ("ci", "real"),
        (".cargo", "real"),
        ("fuzz/corpus", "../real"),
        ("docs/page", "../real"),
    ] {
        std::os::unix::fs::symlink(target, root.join(link)).expect("linked");
    }
    atomos_testkit::repository::made(&root, &[]);
    git(&root, &["add", "."]);
    git(
        &root,
        &[
            "-c",
            "user.name=the test",
            "-c",
            "user.email=",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "--no-verify",
            "-m",
            "chore: the links",
        ],
    );
    let linked = |result: Result<atomos_conformance::Tree, Error>| match result {
        Err(Error::Linked(links)) => links,
        other => panic!("{:?}", other.map(|tree| tree.len())),
    };
    assert_eq!(
        linked(super::index(&root, &["deny.toml", "ci/deny-shipped.toml"])),
        ["ci"]
    );
    assert_eq!(
        linked(super::index(&root, &[":(glob)**/.cargo/config.toml"])),
        [".cargo", "ci", "docs/page", "fuzz/corpus"]
    );
    assert_eq!(
        linked(super::committed(&root, "HEAD", &["fuzz/corpus/"])),
        ["fuzz/corpus"]
    );
    // A link a place names is the tree's, for the rule that reads it;
    // the whole tree names every link.
    let tree = super::index(&root, &["deny.toml", "docs/"]).expect("read");
    assert_eq!(
        tree.links_under(&["docs/"]).collect::<Vec<_>>(),
        ["docs/page"]
    );
    assert_eq!(
        super::committed(&root, "HEAD", &[""])
            .expect("read")
            .links_under(&[""])
            .count(),
        4
    );
    // The export refuses both: Cargo and the tools would follow either.
    let scratch = directory.path().join("scratch");
    for (places, links) in [
        (&["deny.toml", "docs/"][..], &["docs/page"][..]),
        (&["ci/deny-shipped.toml"][..], &["ci"][..]),
    ] {
        match export(&root, places, &scratch) {
            Err(Error::Linked(found)) => assert_eq!(found, links),
            other => panic!("{places:?}: {:?}", other.map(|_| ())),
        }
    }
}

/// Partition over what a revision names: no commit yet, the first
/// commit's parent, a commit, and places beside the ones asked; the
/// oracle is the history Git keeps. The base itself is the resolver's
/// ([`crate::base`]).
/// Verifies: C-LISTS-2
#[test]
fn a_commit_s_files_are_read_from_git_s_objects_and_no_commit_is_refused() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    let git = |arguments: &[&str]| {
        let said = super::asked(root, arguments, None)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        String::from_utf8_lossy(&said).trim().to_owned()
    };
    let staged = |text: &str| {
        std::fs::write(root.join("ci/a.tsv"), text).expect("written");
        git(&["add", "."]);
    };
    let committed = |message: &str| {
        git(&[
            "-c",
            "user.name=test",
            "-c",
            "user.email=",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            message,
        ])
    };
    let file = |revision: &str| {
        super::committed(root, revision, &["ci/"]).map(|tree| {
            tree.under(&["ci/"])
                .map(|(path, bytes)| format!("{path}: {}", String::from_utf8_lossy(bytes)))
                .collect::<Vec<_>>()
        })
    };
    atomos_testkit::repository::made(root, &["-b", "develop"]);
    std::fs::create_dir_all(root.join("ci")).expect("made");
    staged("first");
    // No commit yet: HEAD names none, which Git refuses to list, and
    // which names no commit to read.
    assert!(file("HEAD").is_err());
    assert!(
        super::commit(root, "HEAD", &["ci/"])
            .expect("asked")
            .is_none()
    );
    committed("first");
    // The first commit has no parent.
    assert!(file("HEAD~1").is_err());
    assert!(
        super::commit(root, "HEAD~1", &["ci/"])
            .expect("asked")
            .is_none()
    );
    assert!(
        super::commit(root, "HEAD", &["ci/"])
            .expect("asked")
            .is_some()
    );
    staged("second");
    committed("second");
    assert_eq!(file("HEAD~1").expect("read"), ["ci/a.tsv: first"]);
    assert_eq!(file("HEAD").expect("read"), ["ci/a.tsv: second"]);
    // The places read are the places asked.
    let elsewhere = super::committed(root, "HEAD", &["docs/"]).expect("read");
    assert!(elsewhere.is_empty());
    // Git refusing to list is an error, not an empty tree.
    assert!(super::committed(root, "HEAD", &[":(bad)"]).is_err());
}

/// Verifies: REQ-CI-778. Technique: equivalence partitioning over a
/// hunk's new side -- lines added, a count left out (one line), a count
/// of nought (lines removed alone), a file the new side does not hold,
/// an added line that reads as a file's header, a hunk before any
/// file. Oracle: specification -- Git's unified format with no
/// context.
#[test]
fn a_difference_s_new_sides_are_the_lines_a_change_adds_or_alters() {
    let difference = b"diff --git a/crates/a/src/x.rs b/crates/a/src/x.rs\n\
        index 1..2 100644\n\
        --- a/crates/a/src/x.rs\n\
        +++ b/crates/a/src/x.rs\n\
        @@ -3,0 +4,2 @@ fn a() {\n\
        +++ a line that begins as a header\n\
        +b\n\
        @@ -9 +11 @@\n\
        -c\n\
        +d\n\
        @@ -20,2 +21,0 @@\n\
        -e\n\
        -f\n\
        diff --git a/crates/a/src/gone.rs b/crates/a/src/gone.rs\n\
        --- a/crates/a/src/gone.rs\n\
        +++ /dev/null\n\
        @@ -1 +0,0 @@\n\
        -g\n\
        diff --git a/crates/a/src/a b.rs b/crates/a/src/a b.rs\n\
        --- a/crates/a/src/a b.rs\t\n\
        +++ b/crates/a/src/a b.rs\t\n\
        @@ -1 +1 @@\n\
        -h\n\
        +i\n";
    let lines = super::hunks(difference).expect("read");
    assert_eq!(
        lines,
        [
            ("crates/a/src/a b.rs".to_owned(), [1].into_iter().collect()),
            (
                "crates/a/src/x.rs".to_owned(),
                [4, 5, 11].into_iter().collect()
            )
        ]
        .into()
    );
    assert!(super::hunks(b"@@ -1 +1 @@\n+a\n").is_err());
    assert!(super::hunks(b"diff --git a/x b/x\n+++ x\n").is_err());
    assert!(super::hunks(b"diff --git a/x b/x\n+++ b/x\n@@ -1 +one @@\n").is_err());
    assert!(super::hunks(b"diff --git a/x b/x\n+++ b/x\n@@ nothing\n").is_err());
    assert!(matches!(
        super::difference_read(b"@@ -1 +1 @@\n+a\n"),
        Err(super::Error::Malformed { .. })
    ));
}

/// Verifies: REQ-CI-778, REQ-CI-780. Technique: state transition over a
/// working tree -- committed, changed, a file added and not tracked, a
/// file moved whole, a file moved and changed, a change undone -- each
/// read against its base, and named. Oracle: specification -- Git's own
/// tree name, `git add --all` then `git write-tree`, which the reading
/// is held to without touching the repository's index.
#[test]
fn a_change_s_own_lines_and_its_tree_s_name_are_read_against_git_s_own() {
    use std::fmt::Write as _;
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = &directory.path().join("repository");
    // Made by the naming, beside the repository and never in it.
    let within = &directory.path().join("scratch");
    let git = |arguments: &[&str]| -> String {
        let said = crate::process::Program::new("git")
            .args(arguments)
            .current_dir(root)
            .env("GIT_AUTHOR_NAME", "atomos")
            .env("GIT_AUTHOR_EMAIL", "atomos@invalid")
            .env("GIT_COMMITTER_NAME", "atomos")
            .env("GIT_COMMITTER_EMAIL", "atomos@invalid")
            .output(super::WITHIN)
            .expect("git ran");
        assert!(said.exit.success(), "git {arguments:?}: {said:?}");
        String::from_utf8_lossy(&said.output).trim().to_owned()
    };
    std::fs::create_dir_all(root.join("crates/a/src")).expect("made");
    let moved = (1..=20).fold(String::new(), |mut text, line| {
        let _ = writeln!(text, "line {line}");
        text
    });
    std::fs::write(root.join("crates/a/src/x.rs"), "a\nb\nc\n").expect("written");
    std::fs::write(root.join("crates/a/src/moved.rs"), &moved).expect("written");
    std::fs::write(root.join("README"), "outside the crates\n").expect("written");
    atomos_testkit::repository::made(root, &[]);
    git(&["add", "--all"]);
    git(&["commit", "-q", "-m", "base"]);
    let base = git(&["rev-parse", "HEAD"]);
    let committed = git(&["rev-parse", "HEAD^{tree}"]);
    // Nothing changed: no line, and the tree is the commit's.
    assert!(super::changed_lines(root, &base).expect("read").is_empty());
    assert_eq!(super::tree_name(root, within).expect("named"), committed);
    // No directory can be made below a file: no name, and said why.
    assert!(matches!(
        super::tree_name(root, &root.join("README/scratch")),
        Err(super::Error::Scratch { .. })
    ));
    // Changed, added untracked, moved whole, a file outside the crates.
    std::fs::write(root.join("crates/a/src/x.rs"), "a\nB\nc\nd\n").expect("written");
    std::fs::write(root.join("crates/a/src/new.rs"), "one\ntwo").expect("written");
    git(&["mv", "crates/a/src/moved.rs", "crates/a/src/there.rs"]);
    std::fs::write(root.join("README"), "changed\n").expect("written");
    let index = std::fs::read(root.join(".git/index")).expect("the index");
    let lines = super::changed_lines(root, &base).expect("read");
    assert_eq!(
        lines,
        [
            (
                "crates/a/src/new.rs".to_owned(),
                [1, 2].into_iter().collect()
            ),
            ("crates/a/src/x.rs".to_owned(), [2, 4].into_iter().collect()),
        ]
        .into()
    );
    // The tree's name is Git's own for what the directory holds, and
    // the repository's index is as it was.
    let named = super::tree_name(root, within).expect("named");
    assert_ne!(named, committed);
    assert_eq!(
        std::fs::read(root.join(".git/index")).expect("the index"),
        index
    );
    git(&["add", "--all"]);
    assert_eq!(git(&["write-tree"]), named);
    // Moved and changed: the changed line alone.
    let changed = moved.replace("line 7\n", "line seven\n");
    std::fs::write(root.join("crates/a/src/there.rs"), changed).expect("written");
    assert_eq!(
        super::changed_lines(root, &base)
            .expect("read")
            .get("crates/a/src/there.rs"),
        Some(&[7].into_iter().collect())
    );
    // A base that is none: refused.
    assert!(super::changed_lines(root, "no-such-commit").is_err());
}

/// Verifies: REQ-CI-778. Technique: equivalence partitioning of a name
/// Git quotes -- a quote, a backslash, a tab, every other escape, bytes
/// in octal -- and error guessing: no closing quote, an escape of no
/// meaning, an octal digit out of range, text after the quote. Oracle:
/// specification -- Git's quoting of a path, C's string escapes.
#[test]
fn a_name_git_quotes_is_read_as_it_is() {
    let difference = "diff --git \"a/crates/a/src/q\\\"b.rs\" \"b/crates/a/src/q\\\"b.rs\"\n\
        +++ \"b/crates/a/src/q\\\"b.rs\"\n\
        @@ -1 +1 @@\n\
        diff --git \"a/crates/a/src/\\303\\244.rs\" \"b/crates/a/src/\\303\\244.rs\"\n\
        +++ \"b/crates/a/src/\\303\\244.rs\"\n\
        @@ -0,0 +1,2 @@\n";
    let lines = super::hunks(difference.as_bytes()).expect("read");
    assert_eq!(
        lines.keys().collect::<Vec<_>>(),
        ["crates/a/src/q\"b.rs", "crates/a/src/\u{e4}.rs"]
    );
    assert_eq!(
        super::unquoted("\\\\\\t\\a\\b\\n\\v\\f\\r\\\"\"").as_deref(),
        Some("\\\t\u{7}\u{8}\n\u{b}\u{c}\r\"")
    );
    for wrong in ["open", "\\q\"", "\\38x\"", "\\4\"", "a\"b", "\\"] {
        assert_eq!(super::unquoted(wrong), None, "{wrong:?}");
    }
    assert!(super::hunks(b"diff --git a b\n+++ \"b/open\n").is_err());
}

/// Verifies: REQ-CI-778. Technique: partition of a working tree's
/// files -- tracked and edited, tracked and gone, not tracked, ignored,
/// a symbolic link, outside the places. Oracle: specification -- the
/// files as they lie, which a build compiles.
#[test]
fn the_working_tree_is_read_as_its_files_lie() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = &directory.path().join("repository");
    std::fs::create_dir_all(root.join("crates/a/src")).expect("made");
    let git = |arguments: &[&str]| {
        let said = crate::process::Program::new("git")
            .args(arguments)
            .current_dir(root)
            .output(super::WITHIN)
            .expect("git ran");
        assert!(said.exit.success(), "git {arguments:?}: {said:?}");
    };
    for (path, text) in [
        ("crates/a/src/edited.rs", "before\n"),
        ("crates/a/src/gone.rs", "gone\n"),
        (".gitignore", "*.ignored\n"),
        ("README", "outside\n"),
    ] {
        std::fs::write(root.join(path), text).expect("written");
    }
    atomos_testkit::repository::made(root, &[]);
    git(&["add", "--all"]);
    std::fs::write(root.join("crates/a/src/edited.rs"), "after\n").expect("written");
    std::fs::remove_file(root.join("crates/a/src/gone.rs")).expect("removed");
    std::fs::write(root.join("crates/a/src/new.rs"), "new\n").expect("written");
    std::fs::write(root.join("crates/a/src/a.ignored"), "ignored\n").expect("written");
    std::os::unix::fs::symlink("edited.rs", root.join("crates/a/src/link.rs")).expect("linked");
    let tree = super::working(root, &["crates/"]).expect("read");
    assert_eq!(
        tree.under(&["crates/"])
            .map(|(path, bytes)| (path.to_owned(), bytes.to_vec()))
            .collect::<Vec<_>>(),
        [
            ("crates/a/src/edited.rs".to_owned(), b"after\n".to_vec()),
            ("crates/a/src/new.rs".to_owned(), b"new\n".to_vec()),
        ]
    );
    assert_eq!(tree.file("README"), None);
}

/// Verifies: REQ-CI-778, REQ-CI-780. Technique: error guessing -- a
/// file not tracked that cannot be read, a repository within that Git
/// cannot add, an index that is no file. Oracle: specification -- what
/// cannot be read is refused and said, never read as nothing.
#[test]
fn what_git_cannot_read_is_refused() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = &directory.path().join("repository");
    let within = &directory.path().join("scratch");
    std::fs::create_dir_all(root.join("crates/a/src")).expect("made");
    atomos_testkit::repository::made(root, &[]);
    let base = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
    // A file not tracked that cannot be read: refused, by its name.
    let unreadable = root.join("crates/a/src/unreadable.rs");
    std::fs::write(&unreadable, "a\n").expect("written");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes the file it just wrote to provoke a refusal"
    )]
    std::fs::set_permissions(
        &unreadable,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o000),
    )
    .expect("closed");
    assert!(matches!(
        super::changed_lines(root, base),
        Err(super::Error::Refused { asked, .. }) if asked == "reading crates/a/src/unreadable.rs"
    ));
    assert!(matches!(
        super::working(root, &["crates/"]),
        Err(super::Error::Refused { asked, .. }) if asked == "reading crates/a/src/unreadable.rs"
    ));
    std::fs::remove_file(&unreadable).expect("removed");
    // A repository within that Git cannot add: no name, and Git's word.
    std::fs::create_dir(root.join("within")).expect("made");
    atomos_testkit::repository::made(&root.join("within"), &[]);
    assert!(matches!(
        super::tree_name(root, within),
        Err(super::Error::Refused { .. })
    ));
    // An index that is no file cannot be copied: no name.
    let other = directory.path().join("other");
    std::fs::create_dir(&other).expect("made");
    atomos_testkit::repository::made(&other, &[]);
    std::fs::create_dir(other.join(".git/index")).expect("made");
    assert!(matches!(
        super::tree_name(&other, within),
        Err(super::Error::Scratch { .. })
    ));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn git_s_answers_are_parsed_or_refused_never_panicking(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let _ = batch(&bytes);
        let _ = staged(&bytes);
        let _ = super::hunks(&bytes);
        let _ = super::raw(&bytes);
    }

    /// Verifies: REQ-CI-26. Technique: property -- a raw difference
    /// written as Git writes it is read back as written, entry by
    /// entry. Oracle: round trip.
    #[test]
    fn a_raw_difference_written_as_git_writes_it_is_read_back(
        entries in proptest::collection::vec(
            (
                "[0-7]{6}",
                "[0-9a-f]{4,40}",
                proptest::sample::select(super::STATUSES.chars().collect::<Vec<char>>()),
                "[^\0]{1,12}",
                "[^\0]{1,12}",
            ),
            0..6,
        )
    ) {
        let mut said = Vec::new();
        let mut expected = Vec::new();
        for (mode, object, status, from, path) in entries {
            let from = matches!(status, 'R' | 'C').then_some(from);
            let score = if from.is_some() { "075" } else { "" };
            said.extend_from_slice(
                format!(":100644 {mode} 0000 {object} {status}{score}\0").as_bytes(),
            );
            for name in from.iter().chain([&path]) {
                said.extend_from_slice(name.as_bytes());
                said.push(0);
            }
            expected.push(super::RawChange { mode, object, status, from, path });
        }
        prop_assert_eq!(super::raw(&said), Ok(expected));
    }
}

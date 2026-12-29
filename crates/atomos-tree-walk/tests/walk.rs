// SPDX-License-Identifier: Apache-2.0

//! The walk over generated trees: every entry seen once, whatever the
//! number of threads, and no symbolic link followed -- out of the root
//! least of all -- even where a directory is swapped for a link, or renamed
//! out of the tree, while the tree is walked, kept by a descent or not.

use std::collections::BTreeSet;
use std::fs;
use std::ops::ControlFlow;
use std::os::fd::OwnedFd;
use std::path::Path;

use atomos_syscall::malformed::Unreadable;
use atomos_syscall_process::Errno;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_tree_walk::{Root, entries, walk};
use proptest::collection::vec;
use proptest::prelude::*;

/// What a generated tree's entry is.
#[derive(Debug, Clone)]
enum Made {
    /// A folder.
    Folder,
    /// A file.
    File,
    /// A link to the folder outside the root, by its absolute path.
    OutsideAbsolute,
    /// A link to the folder outside the root, by `..` past the root.
    OutsideRelative,
    /// A link to the root's own first folder, by its absolute path.
    Inside,
    /// A link that leads nowhere.
    Dangling,
}

/// A generated tree: each entry's path of names, and what it is.
fn a_tree() -> impl Strategy<Value = Vec<(Vec<String>, Made)>> {
    let made = prop_oneof![
        4 => Just(Made::Folder),
        4 => Just(Made::File),
        1 => Just(Made::OutsideAbsolute),
        1 => Just(Made::OutsideRelative),
        1 => Just(Made::Inside),
        1 => Just(Made::Dangling),
    ];
    let name = prop::sample::select(vec!["a", "b", "c", ".d", "e e", "\u{e9}"]);
    vec((vec(name.prop_map(str::to_owned), 1..5), made), 0..40)
}

/// `tree` laid beneath `root`, the folder outside the root at `outside`:
/// what a walk is to see, each path relative to the root. An entry whose
/// path passes through one laid as no folder is passed over.
fn laid(root: &Path, outside: &Path, tree: &[(Vec<String>, Made)]) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut folders = BTreeSet::from([String::new()]);
    for (names, made) in tree {
        let parent = names[..names.len() - 1].join("/");
        let path = names.join("/");
        if !folders.contains(&parent) || seen.contains(&path) {
            continue;
        }
        let at = root.join(&path);
        let depth = names.len();
        match made {
            Made::Folder => {
                fs::create_dir(&at).expect("a folder");
                folders.insert(path.clone());
            }
            Made::File => fs::write(&at, b"").expect("a file"),
            Made::OutsideAbsolute => std::os::unix::fs::symlink(outside, &at).expect("a link"),
            Made::OutsideRelative => {
                let up = "../".repeat(depth);
                std::os::unix::fs::symlink(format!("{up}outside"), &at).expect("a link");
            }
            Made::Inside => std::os::unix::fs::symlink(root, &at).expect("a link"),
            Made::Dangling => std::os::unix::fs::symlink("nowhere", &at).expect("a link"),
        }
        seen.insert(path);
    }
    seen
}

/// Every path a walk of `root` by `threads` threads sees, relative to the
/// root, each as often as it is seen.
fn walked(root: &Root, threads: usize) -> Vec<String> {
    let mut seen = Vec::new();
    let ended = walk(
        threads,
        Vec::new(),
        || root.descent(),
        |descent, path: &Vec<u8>| {
            descent
                .opened(path)
                .map_err(Unreadable::from)
                .and_then(|directory| entries(&directory))
        },
        |path, read| {
            let mut next = Vec::new();
            for entry in read.unwrap_or_default() {
                let mut inner = path.clone();
                if !inner.is_empty() {
                    inner.push(b'/');
                }
                inner.extend_from_slice(&entry.name);
                if entry.is_directory() {
                    next.push(inner.clone());
                }
                seen.push(String::from_utf8_lossy(&inner).into_owned());
            }
            ControlFlow::Continue(next)
        },
    );
    assert!(ended.is_continue());
    seen
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: R18.2. Technique: property. Oracle: invariant.
    ///
    /// The one descriptor walk sees every entry of a tree once and follows no
    /// symbolic link, out of the root least of all (filesonsearch;
    /// archreview-r24 R24-5; decision 0205, point 3). Inputs: property, over
    /// generated trees of folders, files and links that lead out of the root by
    /// an absolute path and by `..`, into it, and nowhere, walked by 1 and by 4
    /// threads. Judged by: the tree as it was laid -- each entry once, and
    /// nothing of the folder outside the root, whose sentinel no walk may see.
    #[test]
    fn every_entry_is_seen_once_and_no_link_is_followed(tree in a_tree()) {
        let scratch = tempfile::tempdir().expect("a scratch folder");
        let outside = scratch.path().join("outside");
        fs::create_dir(&outside).expect("outside");
        fs::write(outside.join("sentinel"), b"").expect("a sentinel");
        let root_path = scratch.path().join("root");
        fs::create_dir(&root_path).expect("the root");
        let expected = laid(&root_path, &outside, &tree);
        for threads in [1, 4] {
            let opened = OwnedFd::from(fs::File::open(&root_path).expect("opened"));
            let root = Root::new(opened).expect("a root");
            let mut seen = walked(&root, threads);
            seen.sort();
            let once: BTreeSet<String> = seen.iter().cloned().collect();
            prop_assert_eq!(seen.len(), once.len(), "seen twice");
            prop_assert_eq!(&once, &expected);
            prop_assert!(!seen.iter().any(|path| path.ends_with("sentinel")));
        }
    }
}

/// Verifies: R18.2. Technique: state-transition. Oracle: invariant.
///
/// A directory swapped for a link while the tree is walked is never walked
/// through (decision 0205, point 3: a path that leads elsewhere fails). Inputs:
/// state transition -- the folder `a` is renamed away and a link to the folder
/// outside put in its place after the root's reading named it and before `a` is
/// read. Judged by: the walk sees nothing of the folder outside: `a`'s reading
/// fails.
#[test]
fn a_directory_swapped_for_a_link_while_walked_is_never_walked_through() {
    let scratch = tempfile::tempdir().expect("a scratch folder");
    let outside = scratch.path().join("outside");
    fs::create_dir(&outside).expect("outside");
    fs::write(outside.join("sentinel"), b"").expect("a sentinel");
    let root_path = scratch.path().join("root");
    fs::create_dir_all(root_path.join("a")).expect("a folder");
    fs::write(root_path.join("a/inside"), b"").expect("a file");
    let opened = OwnedFd::from(fs::File::open(&root_path).expect("opened"));
    let root = Root::new(opened).expect("a root");
    let mut seen = Vec::new();
    let mut refused = Vec::new();
    let ended = walk(
        1,
        Vec::new(),
        || root.descent(),
        |descent, path: &Vec<u8>| {
            if path == b"a" {
                moved(
                    Name::path(&root_path.join("a")),
                    Name::path(&scratch.path().join("moved")),
                    Existing::Refused,
                )
                .expect("moved");
                std::os::unix::fs::symlink(&outside, root_path.join("a")).expect("a link");
            }
            descent
                .opened(path)
                .map_err(Unreadable::from)
                .and_then(|directory| entries(&directory))
        },
        |path, read| match read {
            Ok(read) => {
                let mut next = Vec::new();
                for entry in read {
                    seen.push(entry.name.clone());
                    if entry.is_directory() {
                        next.push(entry.name);
                    }
                }
                ControlFlow::Continue(next)
            }
            Err(errno) => {
                refused.push((path, errno));
                ControlFlow::Continue(Vec::new())
            }
        },
    );
    assert!(ended.is_continue());
    assert_eq!(seen, [b"a".to_vec()]);
    assert_eq!(
        refused,
        [(b"a".to_vec(), Unreadable::Kernel(Errno::NOTDIR))],
        "a's reading fails"
    );
}

/// Verifies: R18.2. Technique: state-transition. Oracle: invariant.
///
/// A directory renamed out of the tree while the tree is walked, and kept by
/// no descent, is not walked further: a directory a descent does not keep is
/// reached from the root again, name by name, so one read before its move
/// leaves its own directories unread after it. (A kept one is held as it
/// was opened: the next test.) Inputs: state transition, on the caller's
/// thread, which reads the root's directories before theirs -- `a` read with
/// its directory `b` named, then `a` renamed beside the root before `b` is
/// read, `a` being the last name of its own reading and so kept by none;
/// and `c` renamed beside the root after the root's reading named it and
/// before `c` is read. Judged by: the walk sees nothing beneath `a/b` or `c`
/// -- their readings fail with `ENOENT` -- and every name read before the
/// moves.
#[test]
fn a_directory_renamed_out_of_the_tree_while_walked_is_not_walked_further() {
    let scratch = tempfile::tempdir().expect("a scratch folder");
    let root_path = scratch.path().join("root");
    fs::create_dir_all(root_path.join("a/b")).expect("a folder");
    fs::write(root_path.join("a/b/sentinel"), b"").expect("a sentinel");
    fs::create_dir_all(root_path.join("c")).expect("a folder");
    fs::write(root_path.join("c/sentinel"), b"").expect("a sentinel");
    let opened = OwnedFd::from(fs::File::open(&root_path).expect("opened"));
    let root = Root::new(opened).expect("a root");
    let away = |name: &str| {
        moved(
            Name::path(&root_path.join(name)),
            Name::path(&scratch.path().join(name)),
            Existing::Refused,
        )
        .expect("moved");
    };
    let mut seen = Vec::new();
    let mut refused = Vec::new();
    let ended = walk(
        0,
        Vec::new(),
        || root.descent(),
        |descent, path: &Vec<u8>| {
            match path.as_slice() {
                b"a/b" => away("a"),
                b"c" => away("c"),
                _ => {}
            }
            descent
                .opened(path)
                .map_err(Unreadable::from)
                .and_then(|directory| entries(&directory))
        },
        |path, read| match read {
            Ok(read) => {
                let mut next = Vec::new();
                for entry in read {
                    let mut inner = path.clone();
                    if !inner.is_empty() {
                        inner.push(b'/');
                    }
                    inner.extend_from_slice(&entry.name);
                    if entry.is_directory() {
                        next.push(inner.clone());
                    }
                    seen.push(inner);
                }
                ControlFlow::Continue(next)
            }
            Err(errno) => {
                refused.push((path, errno));
                ControlFlow::Continue(Vec::new())
            }
        },
    );
    assert!(ended.is_continue());
    seen.sort();
    assert_eq!(seen, [b"a".to_vec(), b"a/b".to_vec(), b"c".to_vec()]);
    refused.sort_by(|one, other| one.0.cmp(&other.0));
    assert_eq!(
        refused,
        [
            (b"a/b".to_vec(), Unreadable::Kernel(Errno::NOENT)),
            (b"c".to_vec(), Unreadable::Kernel(Errno::NOENT))
        ]
    );
    assert!(
        scratch.path().join("a/b/sentinel").exists(),
        "a went away whole"
    );
}

/// Verifies: R18.2. Technique: state-transition. Oracle: invariant.
///
/// A directory a descent keeps open is the one its name named when it was
/// opened: swapped for a link to a folder outside the root while it is kept,
/// the descent goes on in the directory it holds and never through the
/// link, where the path from the root is refused at the link. Inputs: state
/// transition -- `a/b/x` opened by a descent, which keeps `a` and `a/b`; then
/// `a` renamed beside the root and a link to the outside folder, which holds
/// an `a/b/y` of its own, put in its place; then `a/b/y` opened by the
/// descent and from the root. Judged by: the descent's `a/b/y` holds the
/// tree's own file and not the outside's sentinel; the root's answers
/// `ENOTDIR`.
#[test]
fn a_kept_directory_swapped_for_a_link_is_never_walked_through() {
    let scratch = tempfile::tempdir().expect("a scratch folder");
    let outside = scratch.path().join("outside");
    fs::create_dir_all(outside.join("b/y")).expect("outside");
    fs::write(outside.join("b/y/sentinel"), b"").expect("a sentinel");
    let root_path = scratch.path().join("root");
    fs::create_dir_all(root_path.join("a/b/x")).expect("a folder");
    fs::create_dir_all(root_path.join("a/b/y")).expect("a folder");
    fs::write(root_path.join("a/b/y/own"), b"").expect("a file");
    let opened = OwnedFd::from(fs::File::open(&root_path).expect("opened"));
    let root = Root::new(opened).expect("a root");
    let mut descent = root.descent();
    descent.opened(b"a/b/x").expect("opened, a and a/b kept");
    moved(
        Name::path(&root_path.join("a")),
        Name::path(&scratch.path().join("moved")),
        Existing::Refused,
    )
    .expect("moved");
    std::os::unix::fs::symlink(&outside, root_path.join("a")).expect("a link");
    let names: Vec<Vec<u8>> = entries(descent.opened(b"a/b/y").expect("from the kept a/b"))
        .expect("read")
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    assert_eq!(
        names,
        [b"own".to_vec()],
        "the tree's own a/b/y, never the link's"
    );
    assert_eq!(root.opened(b"a/b/y").map(drop), Err(Errno::NOTDIR));
}

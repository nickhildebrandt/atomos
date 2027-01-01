// SPDX-License-Identifier: Apache-2.0

//! The names index over a real home: walked, its exclusions held, and a
//! feed that cannot be read or passes on no events said. The index
//! following the feed the service relays is the feed's own integration
//! test (atomos-search-feed's tests/followed.rs and tests/namespaced.rs):
//! a test of the person's search links nothing of the privileged program
//! (§5d rule 4).

use std::fs;
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::os::unix::fs::symlink;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use atomos_search::exclusion::CACHE_SIGNATURE;
use atomos_search::home::Home;
use atomos_search::index::{Changes as _, Error, Index, OwnGroup};
use atomos_search::names::{Identity, Kind, Names, ROOT};
use atomos_search::store;
use atomos_search::walk::{Walked, walk};
use atomos_search_feed_interface::client::Feed;

/// The file or directory at `path`, opened for reading.
fn opened(path: &Path) -> OwnedFd {
    OwnedFd::from(fs::File::open(path).expect("the file"))
}

/// Every path the index holds, with its kind.
fn held(names: &Names) -> Vec<(String, Kind)> {
    names
        .in_order()
        .map(|node| {
            let path = String::from_utf8_lossy(&names.path(node)).into_owned();
            (path, names.kind(node).expect("held"))
        })
        .collect()
}

fn paths(names: &Names) -> Vec<String> {
    held(names).into_iter().map(|(path, _)| path).collect()
}

/// A home with each thing the index holds, leaves out or holds closed: in
/// the kit's directory (§5d rule 31), whose path is short wherever it lies,
/// as a socket is bound in it.
fn sample_home(home: &Path) {
    for directory in [
        "Documents/Projects",
        ".git/objects",
        "Code/app/node_modules/left-pad",
        "Code/app/.jj",
        ".cache/fonts",
        "Documents/.cache",
        ".local/share/Trash/files",
        ".local/share/fonts",
        "build/target",
        "fake-cache",
        "socket-tag",
        "directory-tag/CACHEDIR.TAG",
    ] {
        fs::create_dir_all(home.join(directory)).expect("made");
    }
    for file in [
        "Documents/Report.odt",
        "Documents/Projects/plan.md",
        "Code/app/main.rs",
        ".local/share/Trash/files/old.txt",
        "build/target/out.o",
    ] {
        fs::write(home.join(file), b"").expect("written");
    }
    let mut signature = CACHE_SIGNATURE.to_vec();
    signature.extend_from_slice(b"\n# made by a build\n");
    fs::write(home.join("build/CACHEDIR.TAG"), &signature).expect("tagged");
    fs::write(home.join("fake-cache/CACHEDIR.TAG"), b"Signature: none").expect("written");
    UnixListener::bind(home.join("socket-tag/CACHEDIR.TAG")).expect("a socket");
    symlink("Documents", home.join("link")).expect("a link");
    fs::write(home.join("Stra\u{df}enkarte.pdf"), b"").expect("written");
}

/// Verifies: R21.6. Technique: partition. Oracle: specification.
///
/// A walk holds every name of the home, a name left out and a directory
/// tagged as a cache closed, without what lies beneath them (decision 0205,
/// point 4, as amended on 2026-12-29). Inputs: equivalence partitioning --
/// each name the decision leaves out, at its place and elsewhere, a cache
/// tag signed, unsigned, a directory and a socket, a link. Judged by: the
/// decision's exclusions and the Cache Directory Tagging Specification.
#[test]
fn a_walk_holds_a_name_left_out_closed_and_closes_a_tagged_cache() {
    let home =
        atomos_testkit::shallow::directory("search-index").expect("a directory of the test's own");
    sample_home(home.path());
    let mut names = Names::new();
    let walked = walk(&Home::new(opened(home.path())), &mut names, ROOT, None, 4);
    assert_eq!(
        walked,
        Walked {
            listed: 13,
            closed: 1,
            unlisted: 0,
            first_unlisted: None,
            unsigned: vec![names.child(ROOT, b"fake-cache").expect("held")],
        }
    );
    assert_eq!(
        held(&names),
        [
            (".cache".to_owned(), Kind::Closed),
            (".git".to_owned(), Kind::Closed),
            (".local".to_owned(), Kind::Directory),
            (".local/share".to_owned(), Kind::Directory),
            (".local/share/Trash".to_owned(), Kind::Closed),
            (".local/share/fonts".to_owned(), Kind::Directory),
            ("Code".to_owned(), Kind::Directory),
            ("Code/app".to_owned(), Kind::Directory),
            ("Code/app/.jj".to_owned(), Kind::Closed),
            ("Code/app/main.rs".to_owned(), Kind::File),
            ("Code/app/node_modules".to_owned(), Kind::Closed),
            ("Documents".to_owned(), Kind::Directory),
            ("Documents/.cache".to_owned(), Kind::Directory),
            ("Documents/Projects".to_owned(), Kind::Directory),
            ("Documents/Projects/plan.md".to_owned(), Kind::File),
            ("Documents/Report.odt".to_owned(), Kind::File),
            ("Stra\u{df}enkarte.pdf".to_owned(), Kind::File),
            ("build".to_owned(), Kind::Closed),
            ("directory-tag".to_owned(), Kind::Directory),
            ("directory-tag/CACHEDIR.TAG".to_owned(), Kind::Directory),
            ("fake-cache".to_owned(), Kind::Directory),
            ("fake-cache/CACHEDIR.TAG".to_owned(), Kind::File),
            ("link".to_owned(), Kind::File),
            ("socket-tag".to_owned(), Kind::Directory),
            ("socket-tag/CACHEDIR.TAG".to_owned(), Kind::File),
        ]
    );
}

#[test]
fn a_walk_makes_the_same_index_whatever_number_of_threads_lists_it() {
    let home =
        atomos_testkit::shallow::directory("search-index").expect("a directory of the test's own");
    sample_home(home.path());
    for number in 0..200 {
        let directory = home.path().join(format!("many/{}", number % 17));
        fs::create_dir_all(&directory).expect("made");
        fs::write(directory.join(format!("note {number}")), b"").expect("written");
    }
    let mut one = Names::new();
    walk(&Home::new(opened(home.path())), &mut one, ROOT, None, 1);
    for threads in [0, 2, 16] {
        let mut many = Names::new();
        walk(
            &Home::new(opened(home.path())),
            &mut many,
            ROOT,
            None,
            threads,
        );
        assert_eq!(
            store::written(&many),
            store::written(&one),
            "{threads} threads"
        );
    }
}

#[test]
fn a_directory_gone_or_no_directory_is_walked_to_nothing() {
    let home = tempfile::tempdir().expect("a home");
    let mut names = Names::new();
    let gone = names.insert(ROOT, b"gone", Kind::Directory).expect("held");
    let file = names.insert(ROOT, b"file", Kind::File).expect("held");
    let home = Home::new(opened(home.path()));
    assert_eq!(walk(&home, &mut names, gone, None, 2).unlisted, 1);
    assert_eq!(walk(&home, &mut names, file, None, 2), Walked::default());
    assert_eq!(walk(&home, &mut names, 99, None, 2), Walked::default());
}

#[test]
fn a_directory_whose_path_leads_to_another_keeps_what_it_held() {
    let home = tempfile::tempdir().expect("a home");
    fs::create_dir(home.path().join("kept")).expect("a directory");
    fs::write(home.path().join("kept/note"), b"").expect("a file");
    let mut names = Names::new();
    let home = Home::new(opened(home.path()));
    walk(&home, &mut names, ROOT, None, 2);
    let kept = names.child(ROOT, b"kept").expect("walked");
    let held = names.children(kept).to_vec();
    assert_eq!(held.len(), 1);
    // The identity the index knows the directory by is not the one its path
    // leads to now: the path names another directory, not listed for it.
    let other = Identity {
        filesystem: [1, 1],
        handle: atomos_syscall::fs::FileHandle::new(1, &[7; 8]).expect("a handle"),
    };
    let walked = walk(&home, &mut names, kept, Some(&other), 2);
    assert_eq!(walked.unlisted, 1);
    assert_eq!(walked.listed, 0);
    assert_eq!(names.children(kept), held);
}

#[test]
fn a_directory_another_file_system_is_mounted_on_is_held_closed() {
    // /dev holds the mounts of /dev/pts, /dev/shm and /dev/mqueue on
    // every Debian system: walked as a home, each is held closed.
    let mounts = atomos_mounts::table().expect("the mount table");
    let beneath: Vec<String> = mounts
        .iter()
        .filter_map(|mount| {
            let name = mount.point.strip_prefix("/dev").ok()?;
            let name = name.to_str()?;
            (!name.is_empty() && !name.contains('/')).then(|| name.to_owned())
        })
        .collect();
    assert!(!beneath.is_empty(), "no mount directly beneath /dev");
    let mut names = Names::new();
    let walked = walk(
        &Home::new(opened(Path::new("/dev"))),
        &mut names,
        ROOT,
        None,
        2,
    );
    assert!(walked.closed >= beneath.len(), "{walked:?}");
    for name in beneath {
        let node = names.child(ROOT, name.as_bytes()).expect(&name);
        assert_eq!(names.kind(node), Some(Kind::Closed), "{name}");
    }
}

#[test]
fn a_feed_that_cannot_be_read_or_passes_on_no_events_is_said() {
    let home = tempfile::tempdir().expect("a home");
    let mut index = Index::new(Home::new(opened(home.path())), Names::new(), 1);
    // A feed whose service is gone.
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    drop(theirs);
    let unread = index.follow(&mut Feed::new(ours)).expect_err("no service");
    assert!(matches!(unread, Error::Feed(_)), "{unread:?}");
    // A service that passes on bytes that are no events.
    let (ours, mut theirs) = UnixStream::pair().expect("a pair");
    let mut frames = 40_u32.to_le_bytes().to_vec();
    frames.extend([0xFF; 40]);
    frames.extend(0_u32.to_le_bytes());
    theirs.write_all(&frames).expect("written");
    let malformed = index.follow(&mut Feed::new(ours)).expect_err("no events");
    assert!(matches!(malformed, Error::Malformed(_)), "{malformed:?}");
    for error in [unread, malformed] {
        assert_ne!(atomos_error::said(&error), "");
    }
}

/// Requirement: a home that is no home dataset is followed by a group of
/// the person's own, each directory marked as it is opened to be listed,
/// so that nothing made in a directory after its listing goes untold
/// (decision 0205, point 6: "followed by the person's own service";
/// roadmap M22.48). Technique: state transition -- walked, a file made, a
/// directory made with a file in it before it is followed, a file made in
/// that directory after it was walked, a rename out of it and a removal.
/// Oracle: after each following the index holds what the file system
/// holds; no mark was refused; nothing waits once followed.
#[test]
fn a_home_that_is_no_dataset_is_followed_by_the_person_s_own_marks() {
    let home = tempfile::tempdir().expect("a home");
    let root = home.path();
    fs::create_dir(root.join("docs")).expect("made");
    let mut group = OwnGroup::new().expect("a group made without privilege");
    let mut index = Index::new(
        Home::with_own_marks(opened(root), group.group()),
        Names::new(),
        2,
    );
    index.rescan();
    fs::write(root.join("top.txt"), b"").expect("made");
    fs::write(root.join("docs/a.txt"), b"").expect("made");
    fs::create_dir(root.join("new")).expect("made");
    fs::write(root.join("new/early.txt"), b"").expect("made before it was walked");
    let followed = index.follow(&mut group).expect("followed");
    assert!(!followed.lost);
    assert_eq!(
        paths(index.names()),
        ["docs", "docs/a.txt", "new", "new/early.txt", "top.txt"]
    );
    fs::write(root.join("new/late.txt"), b"").expect("made after it was walked");
    atomos_syscall_process::replacement::moved(
        atomos_syscall_process::replacement::Name::path(&root.join("docs/a.txt")),
        atomos_syscall_process::replacement::Name::path(&root.join("a.txt")),
        atomos_syscall_process::replacement::Existing::Replaced,
    )
    .expect("renamed");
    fs::remove_file(root.join("top.txt")).expect("removed");
    index.follow(&mut group).expect("followed");
    assert_eq!(
        paths(index.names()),
        ["a.txt", "docs", "new", "new/early.txt", "new/late.txt"]
    );
    assert_eq!(index.home().unmarked(), 0);
    assert_eq!(group.waiting().expect("read"), [] as [Vec<u8>; 0]);
}

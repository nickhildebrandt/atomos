// SPDX-License-Identifier: Apache-2.0

//! The feed granted and followed as a session has it, in a user and mount
//! namespace of the test's own, where the test is root and may mount: a
//! home that is a file system of its own; two datasets mounted beneath it
//! -- child datasets of the home's, as ZFS mounts them, one of them deeper
//! down; a file system of another kind beneath it, as a stick would be;
//! a dataset beneath it that is no child of the home's, as a shared one
//! would be; and a bind mount of a part of another file system.
//!
//! The feed's service serves the grant as it serves a session's -- the
//! home judged against the mount table, the datasets found and marked --
//! with two differences. Its group marks each directory
//! ([`Scope::Directory`]), as any user may, where the service marks each
//! whole file system, which only `CAP_SYS_ADMIN` over the file system's
//! own user namespace may (the VM tier claims that mark). And the table it
//! reads says the test's tmpfs mounts named as datasets are ZFS: the test
//! has no pool to make a dataset in, and the service grants a home
//! dataset alone,
//! a ZFS file system named `<pool>/atomos-homes/<name>`. The test claims
//! that the datasets are granted, and the other kind, the other dataset
//! and the part are not;
//! that the service holds no capability from its reply on, nor marks a
//! file system after; and that the index walks into the datasets and
//! follows the changes in them, a dataset whose directory above was
//! renamed too.
//!
//! The namespaces are unshared by `main` before any thread is made, which
//! the kernel requires; a libtest harness starts its threads first.

use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::ExitCode;

use atomos_mounts::Mount;
use atomos_search::home::Home;
use atomos_search::index::Index;
use atomos_search::names::{Kind, Names, Node, ROOT};
use atomos_search_feed::Error;
use atomos_search_feed::client::requested;
use atomos_search_feed::grant::Refusal;
use atomos_search_feed::service::{Scope, serve};
use atomos_syscall::mount::{MountFlags, MountPropagationFlags, UnmountFlags};
use atomos_syscall_process::Errno;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_syscall_process::thread::UnshareFlags;
use libtest_mimic::{Arguments, Failed, Trial};

/// The tmpfs the test mounts over `/tmp` in its own mount namespace: what
/// it makes there goes with the namespace.
const PLACE: &str = "/tmp";

/// The home, a file system of its own.
const HOME: &str = "/tmp/home";

/// The feed's socket.
const SOCKET: &str = "/tmp/feed";

/// The pool the test's tmpfs mounts are named as datasets of.
const POOL: &str = "tank";

/// The home's dataset, as the home module names it.
const DATASET: &str = "tank/atomos-homes/person";

fn main() -> ExitCode {
    let mut arguments = Arguments::from_args();
    // The one test runs on this thread: the namespaces are the process's.
    arguments.test_threads = Some(1);
    let entered = if arguments.list { Ok(()) } else { namespaces() };
    let tests = vec![Trial::test(
        "a_home_s_dataset_is_granted_marked_walked_and_followed_and_the_service_sheds_its_capabilities",
        move || {
            entered
                .map_err(|why| Failed::from(format!("no namespaces of the test's own: {why}")))?;
            a_home_s_dataset_is_granted_marked_walked_and_followed();
            Ok(())
        },
    )];
    libtest_mimic::run(&arguments, tests).exit_code()
}

/// This process, which has no other thread yet, given a user namespace in
/// which it is root, mapped to its user and group, and a mount namespace of
/// its own, every mount in it private.
fn namespaces() -> Result<(), String> {
    let (user, group) = (
        atomos_syscall::process::geteuid().as_raw(),
        atomos_syscall::process::getegid().as_raw(),
    );
    atomos_syscall_process::thread::unshare(UnshareFlags::NEWUSER | UnshareFlags::NEWNS)
        .map_err(|errno| format!("unshare: {}", atomos_error::said(&errno)))?;
    for (file, written) in [
        ("/proc/self/setgroups", "deny".to_owned()),
        ("/proc/self/uid_map", format!("0 {user} 1")),
        ("/proc/self/gid_map", format!("0 {group} 1")),
    ] {
        fs::write(file, written)
            .map_err(|error| format!("{file}: {}", atomos_error::said(&error)))?;
    }
    atomos_syscall::mount::mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .map_err(|errno| format!("/ made private: {}", atomos_error::said(&errno)))?;
    tmpfs(PLACE, "tmpfs")
        .map_err(|errno| format!("{PLACE} mounted: {}", atomos_error::said(&errno)))
}

/// A tmpfs mounted at `target` from the source `source`.
fn tmpfs(target: &str, source: &str) -> Result<(), Errno> {
    atomos_syscall::mount::mount(source, target, "tmpfs", MountFlags::empty(), "mode=0700")
}

/// The mount table as the service reads it here: each tmpfs mount named
/// as a dataset of [`POOL`] said to be ZFS, as it would be on a machine.
fn table() -> Result<Vec<Mount>, atomos_mounts::Error> {
    let pool = format!("{POOL}/");
    Ok(atomos_mounts::table()?
        .into_iter()
        .map(|mount| {
            if mount.kind == "tmpfs" && mount.source.as_bytes().starts_with(pool.as_bytes()) {
                Mount {
                    kind: "zfs".to_owned(),
                    ..mount
                }
            } else {
                mount
            }
        })
        .collect())
}

/// What the capability sets and `no_new_privs` of the thread `thread` say:
/// its `CapInh`, `CapPrm`, `CapEff` and `NoNewPrivs` lines.
fn privileges(thread: i32) -> Vec<String> {
    fs::read_to_string(format!("/proc/self/task/{thread}/status"))
        .expect("the thread's status")
        .lines()
        .filter(|line| {
            ["CapInh:", "CapPrm:", "CapEff:", "NoNewPrivs:"]
                .iter()
                .any(|key| line.starts_with(key))
        })
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

/// The directory at `path` opened for reading.
fn opened(path: &str) -> OwnedFd {
    OwnedFd::from(fs::File::open(path).expect("the directory"))
}

fn a_home_s_dataset_is_granted_marked_walked_and_followed() {
    // The home, a dataset beneath it and one deeper down, a file system of
    // another kind, a dataset that is no child of the home's, and a part of
    // the place's own file system bound beneath it: the part holds more
    // than the person's, and neither it, the other kind nor the other
    // dataset is a dataset of theirs.
    fs::create_dir(HOME).expect("the home's place");
    tmpfs(HOME, DATASET).expect("the home mounted");
    fs::create_dir(format!("{HOME}/child")).expect("the dataset's place");
    tmpfs(&format!("{HOME}/child"), &format!("{DATASET}/child")).expect("the dataset mounted");
    fs::create_dir_all(format!("{HOME}/nest/inner")).expect("the deeper dataset's place");
    tmpfs(
        &format!("{HOME}/nest/inner"),
        &format!("{DATASET}/nest/inner"),
    )
    .expect("the deeper dataset mounted");
    fs::create_dir(format!("{HOME}/shared")).expect("the other dataset's place");
    tmpfs(&format!("{HOME}/shared"), &format!("{POOL}/shared")).expect("the other dataset mounted");
    fs::write(format!("{HOME}/shared/theirs"), b"").expect("a file on it");
    fs::write(format!("{HOME}/nest/inner/kept"), b"").expect("a file in it");
    fs::create_dir(format!("{HOME}/stick")).expect("the other kind's place");
    atomos_syscall::mount::mount(
        "ramfs",
        format!("{HOME}/stick"),
        "ramfs",
        MountFlags::empty(),
        "",
    )
    .expect("another kind mounted");
    fs::write(format!("{HOME}/stick/carried"), b"").expect("a file on it");
    fs::create_dir(format!("{PLACE}/elsewhere")).expect("a part");
    fs::write(format!("{PLACE}/elsewhere/other"), b"").expect("another's file");
    fs::create_dir(format!("{HOME}/part")).expect("the part's place");
    atomos_syscall::mount::mount_bind(format!("{PLACE}/elsewhere"), format!("{HOME}/part"))
        .expect("the part bound");
    fs::write(format!("{HOME}/child/before"), b"").expect("a file in the dataset");
    // A directory deep in the dataset, and one beside it whose name
    // begins as the dataset's: each reached from its own root.
    fs::create_dir(format!("{HOME}/child/deep")).expect("a directory in the dataset");
    fs::write(format!("{HOME}/child/deep/inside"), b"").expect("a file deep in it");
    fs::create_dir(format!("{HOME}/childish")).expect("a directory of the home");
    fs::write(format!("{HOME}/childish/beside"), b"").expect("a file beside it");

    let server = atomos_syscall::thread::gettid()
        .expect("this thread")
        .as_raw_nonzero()
        .get();
    let before = privileges(server);
    assert!(
        before
            .iter()
            .any(|line| line.starts_with("CapEff:") && line != "CapEff: 0000000000000000"),
        "root of its namespace holds capabilities before the grant: {before:?}"
    );
    let listener = UnixListener::bind(SOCKET).expect("listening");
    let session = std::thread::spawn(move || session(server));
    let (connection, _) = listener.accept().expect("the session's connection");
    serve(connection, table, Scope::Directory)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    session.join().expect("the session ran");
    // The thread that served may no longer do what root of the namespace
    // may: unmount -- the mounts stay, and go with the namespace -- or mark
    // a whole file system, which is refused and said to the session by its
    // name.
    assert_eq!(
        atomos_syscall::mount::unmount(HOME, UnmountFlags::DETACH),
        Err(Errno::PERM)
    );
    let refused = std::thread::spawn(|| requested(Path::new(SOCKET), &opened(HOME)));
    let (connection, _) = listener.accept().expect("the session's connection");
    let kernel = serve(connection, table, Scope::FileSystem).expect_err("refused");
    assert!(
        matches!(kernel, Error::Refused(Refusal::Kernel(Errno::PERM))),
        "{kernel:?}"
    );
    let refused = refused.join().expect("asked").expect_err("refused");
    assert!(
        matches!(refused, Error::Refused(Refusal::Kernel(Errno::PERM))),
        "{refused:?}"
    );
}

/// The person's session: the feed asked for, the index walked and followed;
/// the service's thread `server` seen to hold nothing once the feed runs.
fn session(server: i32) {
    let home = opened(HOME);
    let granted = requested(Path::new(SOCKET), &home)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        granted.datasets,
        ["child", "nest/inner"],
        "the datasets, and not the other kind, the other dataset or the part"
    );
    let mut feed = granted.feed;
    // The feed answers its first ask once the relay runs: the service gave
    // up every capability before it.
    assert_eq!(
        feed.waiting().expect("nothing waits"),
        Vec::<Vec<u8>>::new()
    );
    assert_eq!(
        privileges(server),
        [
            "CapInh: 0000000000000000",
            "CapPrm: 0000000000000000",
            "CapEff: 0000000000000000",
            "NoNewPrivs: 1",
        ]
    );

    let mut index = Index::new(
        Home::with_datasets(home, &granted.datasets),
        Names::new(),
        2,
    );
    let walked = index.rescan();
    assert_eq!(
        walked.closed, 3,
        "the other kind, the other dataset and the part alone are held closed: {walked:?}"
    );
    let names = index.names();
    let child = names.child(ROOT, b"child").expect("the dataset walked");
    assert_eq!(names.kind(child), Some(Kind::Directory));
    assert!(
        names.child(child, b"before").is_some(),
        "the dataset's file"
    );
    let deep = names
        .child(child, b"deep")
        .expect("the dataset's directory");
    assert!(
        names.child(deep, b"inside").is_some(),
        "the file deep in it"
    );
    let childish = names
        .child(ROOT, b"childish")
        .expect("the home's directory");
    assert!(
        names.child(childish, b"beside").is_some(),
        "the file beside it"
    );
    let nest = names.child(ROOT, b"nest").expect("the home's directory");
    let inner = names.child(nest, b"inner").expect("the deeper dataset");
    assert!(names.child(inner, b"kept").is_some(), "its file");
    let nothing: &[Node] = &[];
    for closed in [&b"part"[..], b"shared", b"stick"] {
        let node = names.child(ROOT, closed).expect("held");
        assert_eq!(names.kind(node), Some(Kind::Closed));
        assert_eq!(names.children(node), nothing);
    }

    // A change in the home and one in the dataset, each told by its own
    // file system's mark and found by its directory's identity there.
    fs::write(format!("{HOME}/top"), b"").expect("a file in the home");
    fs::write(format!("{HOME}/child/made"), b"").expect("a file in the dataset");
    fs::remove_file(format!("{HOME}/child/before")).expect("one removed");
    let followed = index.follow(&mut feed).expect("followed");
    assert_eq!(followed.events, 3, "{followed:?}");
    assert!(!followed.rescanned);
    let names = index.names();
    assert!(names.child(ROOT, b"top").is_some(), "the home's change");
    assert!(
        names.child(child, b"made").is_some(),
        "the dataset's change"
    );
    assert!(
        names.child(child, b"before").is_none(),
        "the dataset's removal"
    );

    // The directory above the deeper dataset renamed: the mount moves with
    // it, and the dataset is walked where it went, and followed there.
    moved(
        Name::path(&format!("{HOME}/nest")),
        Name::path(&format!("{HOME}/moved")),
        Existing::Refused,
    )
    .expect("renamed");
    index.follow(&mut feed).expect("followed");
    fs::write(format!("{HOME}/moved/inner/after"), b"").expect("a file in it");
    index.follow(&mut feed).expect("followed");
    let names = index.names();
    let moved = names.child(ROOT, b"moved").expect("the directory moved");
    let inner = names
        .child(moved, b"inner")
        .expect("the dataset where it went");
    assert_eq!(names.kind(inner), Some(Kind::Directory));
    assert!(names.child(inner, b"kept").is_some(), "its file");
    assert!(names.child(inner, b"after").is_some(), "its change since");
}

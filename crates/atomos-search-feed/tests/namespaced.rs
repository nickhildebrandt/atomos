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
//! A second test serves the person's search as `atomos-search serve`
//! does -- the feed asked for and granted, the follower and the provider
//! on a session bus of the test's own -- for a scratch home with a dataset
//! beneath it, and claims that a file made, renamed and removed in the
//! dataset is found, found by its new name alone, and found no more,
//! through the provider as the shell asks it, each within the bound.
//!
//! The namespaces are unshared by `main` before any thread is made, which
//! the kernel requires; a libtest harness starts its threads first. Each
//! test runs on a thread of its own, which takes the service's mount
//! namespace and gives up its capabilities for itself alone, so that the
//! next test finds the process's as `main` left them. The service takes a
//! mount namespace of its own, as its unit gives it one, once the
//! session's thread runs in the first: the session's home is found in the
//! service's table by its file system, whose copies of the session's
//! mounts bear other identifiers.

mod common;

use std::fs;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixListener;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError, RwLock, mpsc};
use std::time::Duration;

use atomos_dbus::message::Message;
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_mounts::Mount;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_search::follower::{self, CatchingUp, Source};
use atomos_search::home::Home;
use atomos_search::index::{Index, OwnGroup};
use atomos_search::interface::{CATCH_UP, INDEX, NAME, PATH};
use atomos_search::names::{Kind, Names, Node, ROOT};
use atomos_search::serving;
use atomos_search_feed::Error;
use atomos_search_feed::service::{Scope, serve};
use atomos_search_feed_interface::client::requested;
use atomos_search_feed_interface::refusal::Refusal;
use atomos_syscall::mount::{MountFlags, MountPropagationFlags, UnmountFlags};
use atomos_syscall_process::Errno;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_syscall_process::thread::UnshareFlags;
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::bus::{Bus, Configuration};
use atomos_testkit::timeout::Timeout;

use common::opened;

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

/// The scratch home the second test serves the search of.
const SCRATCH: &str = "/tmp/scratch";

/// Its dataset.
const SCRATCH_DATASET: &str = "tank/atomos-homes/scratch";

/// The feed's socket for the scratch home.
const SCRATCH_SOCKET: &str = "/tmp/feed-scratch";

/// How long a change may take to be found through the provider: a test's
/// wait for an answer, which tells a change never followed from one
/// followed -- how soon is a measurement, never a gate (CONTRIBUTING
/// §7a; decision 0205: current within a keystroke).
const BOUND: Duration = Timeout::Answer.duration();

fn main() -> ExitCode {
    // One test at a time, on this thread: the namespaces are the process's.
    atomos_test_harness::main(Threads::Main, |arguments| {
        let entered = if arguments.lists() {
            Ok(())
        } else {
            namespaces()
        };
        trials(&entered)
    })
}

/// The tests, each failing with why where the namespaces were not
/// `entered`.
fn trials(entered: &Result<(), String>) -> Vec<Trial> {
    [
        (
            "a_home_s_dataset_is_granted_marked_walked_and_followed_and_the_service_sheds_its_capabilities",
            a_home_s_dataset_is_granted_marked_walked_and_followed as fn(),
        ),
        (
            "a_scratch_dataset_s_changes_are_found_through_the_provider_within_the_bound",
            a_scratch_dataset_s_changes_are_found_through_the_provider_within_the_bound,
        ),
    ]
    .into_iter()
    .map(|(name, test)| {
        let entered = entered.clone();
        Trial::test(name, move || {
            entered
                .map_err(|why| Failed::from(format!("no namespaces of the test's own: {why}")))?;
            on_a_thread(test);
            Ok(())
        })
    })
    .collect()
}

/// `test` run on a thread of its own, its panic the caller's: what it
/// takes for itself -- a mount namespace, its capabilities given up --
/// stays its own.
fn on_a_thread(test: fn()) {
    std::thread::spawn(test)
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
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

/// The mount table as the service reads it here: its own thread's -- a
/// thread of a process that took a mount namespace of its own, where the
/// service's unit gives its one-threaded process one -- with each tmpfs
/// mount named as a dataset of [`POOL`] said to be ZFS, as it would be on
/// a machine.
fn table() -> Result<Vec<Mount>, atomos_mounts::Error> {
    let pool = format!("{POOL}/");
    Ok(atomos_mounts::thread_table()?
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

/// The identifier of the mount `file` lies on, in this thread's namespace.
fn mount_id(file: &OwnedFd) -> u64 {
    atomos_syscall::fs::statx(
        file,
        "",
        atomos_syscall::fs::AtFlags::EMPTY_PATH,
        atomos_syscall::fs::StatxFlags::MNT_ID,
    )
    .expect("its mount")
    .stx_mnt_id
}

/// The directory at `path` opened for reading.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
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
    let home_mount = mount_id(&opened(Path::new(HOME)));
    let session = std::thread::spawn(move || session(server));
    // The service in a mount namespace of its own, as its unit runs it:
    // its table's copies of the session's mounts are numbered anew, so the
    // home's mount is found by its file system, not its identifier.
    atomos_syscall_process::thread::unshare(UnshareFlags::NEWNS)
        .expect("a mount namespace of its own");
    let copies = table().expect("the service's table");
    assert!(
        copies.iter().all(|mount| mount.id != home_mount),
        "the home's mount is numbered anew in the service's namespace"
    );
    assert!(
        copies.iter().any(|mount| mount.point == Path::new(HOME)),
        "and is there"
    );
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
    let refused = std::thread::spawn(|| requested(Path::new(SOCKET), &opened(Path::new(HOME))));
    let (connection, _) = listener.accept().expect("the session's connection");
    let kernel = serve(connection, table, Scope::FileSystem).expect_err("refused");
    assert!(
        matches!(kernel, Error::Refused(Refusal::Kernel(Errno::PERM))),
        "{kernel:?}"
    );
    let refused = refused.join().expect("asked").expect_err("refused");
    assert!(
        matches!(
            refused,
            atomos_search_feed_interface::Error::Refused(Refusal::Kernel(Errno::PERM))
        ),
        "{refused:?}"
    );
}

/// The person's session: the feed asked for, the index walked and followed;
/// the service's thread `server` seen to hold nothing once the feed runs.
fn session(server: i32) {
    let home = opened(Path::new(HOME));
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
    assert!(!followed.lost);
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

/// Requirement: the person's search, served as `atomos-search serve`
/// serves it with the feed granted for a home dataset, finds a file made
/// in a dataset beneath the home, finds it by its new name alone once
/// renamed, and finds it no more once removed, each through the provider
/// as the shell asks it, within the bound (decision 0205 points 6 and 8,
/// roadmap M22.48; the brief's integration test). Technique: state
/// transition through the program's own pieces -- the grant asked for,
/// [`follower::followed`], [`follower::follow`] and [`serving::serve`] --
/// each change awaited by one call to catch up, which the follower meets
/// through the feed's service, never a sleep and never a search asked
/// again. Oracle: the provider's results, a file's URI each (decision 0205
/// point 8), asked once after each change.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_scratch_dataset_s_changes_are_found_through_the_provider_within_the_bound() {
    fs::create_dir(SCRATCH).expect("the home's place");
    tmpfs(SCRATCH, SCRATCH_DATASET).expect("the home mounted");
    fs::create_dir(format!("{SCRATCH}/data")).expect("the dataset's place");
    tmpfs(
        &format!("{SCRATCH}/data"),
        &format!("{SCRATCH_DATASET}/data"),
    )
    .expect("the dataset mounted");
    fs::write(format!("{SCRATCH}/data/first.txt"), b"").expect("a file in it");
    let listener = UnixListener::bind(SCRATCH_SOCKET).expect("listening");
    let service = std::thread::spawn(move || {
        atomos_syscall_process::thread::unshare(UnshareFlags::NEWNS).expect("a mount namespace");
        let (connection, _) = listener.accept().expect("the session's connection");
        serve(connection, table, Scope::Directory)
    });

    let (said, heard) = mpsc::channel::<String>();
    let said = Mutex::new(said);
    let say = move |_: atomos_journal::Priority,
                    message: &'static atomos_journal::message::Message,
                    text: &str,
                    _: &[atomos_journal::field::Field]| {
        let _ = said
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .send(format!("[{}] {text}", message.name));
    };
    let home = opened(Path::new(SCRATCH));
    let asked = requested(Path::new(SCRATCH_SOCKET), &home);
    let (home, source) = follower::followed(home, asked, OwnGroup::new, &say);
    assert!(matches!(source, Some(Source::Relayed(_))), "{source:?}");
    assert_eq!(
        next_said(&heard),
        "[search-feed-granted] the feed was granted, for the home and 1 datasets beneath it"
    );
    let index = Arc::new(RwLock::new(Index::new(home, Names::new(), 2)));
    let kept = PathBuf::from(format!("{PLACE}/scratch-kept/names"));
    // The bus in the namespace's own /tmp, which hides the system's
    // temporary directory where that lies beneath it: listening as `bus`
    // in a directory of the test's own, as the test kit's bus listens.
    let place = tempfile::Builder::new()
        .prefix("bus-")
        .tempdir_in(PLACE)
        .expect("the bus's directory");
    let listening = UnixListener::bind(place.path().join("bus")).expect("the bus's socket");
    let bus = Bus::serving(place, listening.into(), Configuration::session());
    let mut connection = bus.connect();
    serving::named(&mut connection).expect("the name taken");
    let stop = serving::stop().expect("a stop");
    let ended = serving::stop().expect("a stop");
    let catching_up = CatchingUp::new().expect("the descriptors of catching up");
    std::thread::scope(|scope| {
        let following = scope.spawn(|| {
            follower::follow(
                &index,
                source,
                stop.as_fd(),
                &catching_up,
                &kept,
                Duration::ZERO,
                &say,
            )
        });
        let serving = scope.spawn(|| {
            serving::serve(
                &mut connection,
                &index,
                Path::new(SCRATCH),
                &catching_up,
                &[ended.as_fd()],
            )
        });
        // Whatever the claims come to, both are ended, so that the scope's
        // join ends.
        let claimed = std::panic::catch_unwind(AssertUnwindSafe(|| changes_found(&heard, &bus)));
        serving::stopped(&ended).expect("told");
        let served = serving.join();
        serving::stopped(&stop).expect("told");
        let followed = following.join();
        if let Err(panic) = claimed {
            std::panic::resume_unwind(panic);
        }
        served
            .expect("served")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        followed
            .expect("followed")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    });
    // The follower's end closed the feed's connection, which ends the
    // service's relay as asked.
    service
        .join()
        .expect("the service ran")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// The claims of the scratch home's test, its follower and provider
/// running: the walk kept, then a file made, renamed and removed in the
/// dataset, each found through the provider as it is now, once the index
/// caught up with it.
fn changes_found(heard: &mpsc::Receiver<String>, bus: &Bus) {
    assert!(next_said(heard).starts_with("[search-home-walked] walked: "));
    assert!(next_said(heard).starts_with("[search-index-kept] kept the index"));
    let mut shell = bus.connect();
    let uri = |path: &str| format!("file://{SCRATCH}/{path}");
    assert_eq!(provided(&mut shell, "first"), [uri("data/first.txt")]);

    fs::write(format!("{SCRATCH}/data/made.txt"), b"").expect("made");
    caught_up(&mut shell);
    assert_eq!(provided(&mut shell, "made"), [uri("data/made.txt")]);
    atomos_syscall_process::replacement::moved(
        atomos_syscall_process::replacement::Name::path(&format!("{SCRATCH}/data/made.txt")),
        atomos_syscall_process::replacement::Name::path(&format!("{SCRATCH}/data/renamed.txt")),
        atomos_syscall_process::replacement::Existing::Replaced,
    )
    .expect("renamed");
    caught_up(&mut shell);
    assert_eq!(provided(&mut shell, "renamed"), [uri("data/renamed.txt")]);
    assert_eq!(provided(&mut shell, "made"), Vec::<String>::new());
    fs::remove_file(format!("{SCRATCH}/data/renamed.txt")).expect("removed");
    caught_up(&mut shell);
    assert_eq!(provided(&mut shell, "renamed"), Vec::<String>::new());
}

/// The next line the follower said, within the bound.
fn next_said(heard: &mpsc::Receiver<String>) -> String {
    heard.recv_timeout(BOUND).expect("a line said")
}

/// The provider's results for `term`, asked as the shell asks.
fn provided(shell: &mut atomos_dbus::connection::Connection, term: &str) -> Vec<String> {
    let terms = Value::Array(Array::new(Type::String, vec![term.into()]).expect("an as"));
    let call = Message::method_call(PATH, "GetInitialResultSet")
        .and_then(|call| {
            call.with_interface(ReverseDomainName::standard(
                Standard::Gnome,
                "org.gnome.Shell.SearchProvider2",
            ))
        })
        .and_then(|call| call.with_destination(NAME.word()))
        .and_then(|call| call.with_body(vec![terms]))
        .expect("a call");
    let answer = shell.call(&call, BOUND).expect("answered");
    answer.body().expect("a body")[0]
        .array()
        .expect("an array")
        .items()
        .iter()
        .map(|item| item.string().expect("a text").to_owned())
        .collect()
}

/// The index caught up with every change made before: the service's
/// `CatchUp`, answered once the follower has taken them in.
fn caught_up(shell: &mut atomos_dbus::connection::Connection) {
    let call = Message::method_call(PATH, CATCH_UP)
        .and_then(|call| call.with_interface(ReverseDomainName::atomos(INDEX)))
        .and_then(|call| call.with_destination(NAME.word()))
        .expect("a call");
    shell.call(&call, BOUND).expect("caught up");
}

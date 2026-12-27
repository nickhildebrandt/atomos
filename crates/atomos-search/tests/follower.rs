// SPDX-License-Identifier: Apache-2.0

//! The index kept current on a thread of its own (decision 0205, points 5
//! to 7; roadmap M22.48): where a home's changes come from -- the feed
//! granted, the person's own marks, or neither -- and the follower's every
//! turn: walked, followed, events lost and walked again, kept when due and
//! at the end, a directory the kernel refused to mark, and a feed that
//! cannot be read. Each said as the program says it, which the tests hear.

mod common;

use std::fs;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use atomos_journal::Priority;
use atomos_journal::field::Field;
use atomos_search::follower::{self, CatchingUp, Source};
use atomos_search::home::Home;
use atomos_search::index::{Changes as _, Index, OwnGroup};
use atomos_search::names::Names;
use atomos_search::{serving, store};
use atomos_search_feed_interface::Error as FeedError;
use atomos_search_feed_interface::client::{Feed, Granted};
use atomos_search_feed_interface::refusal::Refusal;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_testkit::timeout::Timeout;

use common::opened;

/// What was said, as the follower says it, heard by the test.
type Said = Box<dyn Fn(Priority, &'static atomos_catalogue::Entry, &str, &[Field]) + Sync>;

/// A way to say that the test hears: each line as the program's stream
/// holds it, its message's name before its text, and after it each field
/// of its own as `NAME=value`.
fn heard() -> (Said, Receiver<(Priority, String)>) {
    let (said, heard) = mpsc::channel::<(Priority, String)>();
    let said = Mutex::new(said);
    let say = move |priority: Priority,
                    message: &'static atomos_catalogue::Entry,
                    text: &str,
                    fields: &[Field]| {
        let fields: Vec<String> = fields
            .iter()
            .map(|field| format!(" {}={}", field.name().word(), field.value()))
            .collect();
        let fields = fields.concat();
        let _ = said
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .send((priority, format!("[{}] {text}{fields}", message.id)));
    };
    (Box::new(say), heard)
}

/// The next line said that begins with `start`, the lines before it passed
/// over.
fn next_starting(heard: &Receiver<(Priority, String)>, start: &str) -> (Priority, String) {
    loop {
        let (priority, text) = heard
            .recv_timeout(Timeout::Answer.duration())
            .unwrap_or_else(|_| panic!("{start:?} said"));
        if text.starts_with(start) {
            return (priority, text);
        }
    }
}

/// The names the file at `kept` holds, by their paths, in order.
fn kept_paths(kept: &Path) -> Vec<String> {
    let names = store::read(&fs::read(kept).expect("kept")).expect("an index");
    let mut paths: Vec<String> = names
        .in_order()
        .map(|node| String::from_utf8_lossy(&names.path(node)).into_owned())
        .collect();
    paths.sort();
    paths
}

/// Requirement: the feed granted follows the home, with the datasets it
/// tells of; refused, the person's own marks do; where neither can be had
/// the home is walked at the start alone; each said (decision 0205, point
/// 6). Technique: equivalence partitioning over the three answers. Oracle:
/// the source and the lines said.
#[test]
fn a_home_is_followed_by_the_feed_granted_by_its_own_marks_or_by_neither() {
    let home = tempfile::tempdir().expect("a home");
    let (say, heard) = heard();

    let (ours, _theirs) = UnixStream::pair().expect("a pair");
    let granted = Granted {
        feed: Feed::new(ours),
        datasets: vec!["Projects".to_owned()],
    };
    let (_, source) = follower::followed(
        opened(home.path()),
        Ok(granted),
        || unreachable!("no own group asked for where the feed was granted"),
        &say,
    );
    assert!(matches!(source, Some(Source::Relayed(_))), "{source:?}");
    assert_eq!(
        heard.try_recv().expect("said"),
        (
            Priority::Info,
            "[search-feed-granted] the feed was granted, for the home and 1 datasets beneath it"
                .to_owned()
        )
    );

    let (followed_home, source) = follower::followed(
        opened(home.path()),
        Err(FeedError::Refused(Refusal::NoDirectory)),
        OwnGroup::new,
        &say,
    );
    assert!(matches!(source, Some(Source::Own(_))), "{source:?}");
    assert_eq!(followed_home.unmarked(), 0);
    let (priority, text) = heard.try_recv().expect("said");
    assert_eq!(priority, Priority::Notice);
    assert!(
        text.starts_with(
            "[search-feed-not-granted] the home is followed by the service's own marks, the feed \
             not granted: "
        ),
        "{text}"
    );

    let (_, source) = follower::followed(
        opened(home.path()),
        Err(FeedError::Refused(Refusal::NoDirectory)),
        || Err(Errno::MFILE),
        &say,
    );
    assert!(source.is_none(), "{source:?}");
    assert_eq!(heard.try_recv().expect("said").0, Priority::Notice);
    let (priority, text) = heard.try_recv().expect("said");
    assert_eq!(priority, Priority::Warning);
    assert!(
        text.starts_with(
            "[search-home-unfollowed] the home is walked at the start alone, no group of the \
             service's own made: "
        ),
        "{text}"
    );
}

/// Requirement: a home followed by nothing is walked and kept at the start,
/// and not written again at the end, where nothing changed. Technique:
/// state transition, the shortest path. Oracle: the lines said and the
/// file kept.
#[test]
fn a_home_followed_by_nothing_is_walked_and_kept_once() {
    let home = tempfile::tempdir().expect("a home");
    fs::write(home.path().join("notes.txt"), b"").expect("made");
    let index = RwLock::new(Index::new(Home::new(opened(home.path())), Names::new(), 1));
    let cache = tempfile::tempdir().expect("a cache");
    let kept = cache.path().join("atomos/search/names");
    let stop = serving::stop().expect("a stop");
    let (say, heard) = heard();
    serving::stopped(&stop).expect("stopped");
    follower::follow(
        &index,
        None,
        stop.as_fd(),
        &CatchingUp::new().expect("the descriptors of catching up"),
        &kept,
        follower::KEPT_AFTER,
        &say,
    )
    .expect("ended as asked");
    let lines: Vec<(Priority, String)> = heard.try_iter().collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[0]
            .1
            .starts_with("[search-home-walked] walked: 1 names"),
        "{lines:?}"
    );
    // Said without its place, a path below the person's home (REQ-SEC-250).
    assert_eq!(
        lines[1],
        (
            Priority::Info,
            format!(
                "[search-index-kept] kept the index ATOMOS_PATH={}",
                kept.display()
            )
        )
    );
    assert_eq!(kept_paths(&kept), ["notes.txt"]);
    let mode = fs::metadata(kept.parent().expect("a directory"))
        .expect("made")
        .permissions();
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
        0o700,
        "the person's alone"
    );
}

/// Requirement: the index is written again once it is due after a change,
/// without the follower's end (decision 0205, point 7). Technique: state
/// transition with the delay at its boundary, zero. Oracle: a second
/// "kept" line said, and the file holding the change, before the end.
#[test]
fn a_change_is_kept_once_it_is_due() {
    let home = tempfile::tempdir().expect("a home");
    let group = OwnGroup::new().expect("a group of the test's own");
    let index = RwLock::new(Index::new(
        Home::with_own_marks(opened(home.path()), group.group()),
        Names::new(),
        1,
    ));
    let cache = tempfile::tempdir().expect("a cache");
    let kept = cache.path().join("names");
    let stop = serving::stop().expect("a stop");
    let (say, heard) = heard();
    std::thread::scope(|scope| {
        let following = scope.spawn(|| {
            follower::follow(
                &index,
                Some(Source::Own(group)),
                stop.as_fd(),
                &CatchingUp::new().expect("the descriptors of catching up"),
                &kept,
                Duration::ZERO,
                &say,
            )
        });
        next_starting(&heard, "[search-index-kept] kept the index");
        fs::write(home.path().join("made.txt"), b"").expect("made");
        next_starting(&heard, "[search-index-kept] kept the index");
        assert_eq!(kept_paths(&kept), ["made.txt"]);
        serving::stopped(&stop).expect("stopped");
        following.join().expect("followed").expect("ended as asked");
    });
}

/// Requirement: changes lost to the kernel's queue are said and the home
/// walked again whole (decision 0205, point 6). Technique: boundary -- more
/// changes than the kernel's queue holds (16384), made while the follower
/// waits for the index. Oracle: the lines said and the file kept at the
/// end.
#[test]
fn changes_lost_are_said_and_the_home_walked_again() {
    let home = tempfile::tempdir().expect("a home");
    let group = OwnGroup::new().expect("a group of the test's own");
    let index = RwLock::new(Index::new(
        Home::with_own_marks(opened(home.path()), group.group()),
        Names::new(),
        2,
    ));
    let cache = tempfile::tempdir().expect("a cache");
    let kept = cache.path().join("names");
    let stop = serving::stop().expect("a stop");
    let (say, heard) = heard();
    std::thread::scope(|scope| {
        let following = scope.spawn(|| {
            follower::follow(
                &index,
                Some(Source::Own(group)),
                stop.as_fd(),
                &CatchingUp::new().expect("the descriptors of catching up"),
                &kept,
                follower::KEPT_AFTER,
                &say,
            )
        });
        next_starting(&heard, "[search-index-kept] kept the index");
        {
            // The follower cannot take the index while it is read here:
            // the changes wait in the kernel's queue meanwhile.
            let _held = index.read().expect("read");
            for number in 0..17_000 {
                fs::write(home.path().join(number.to_string()), b"").expect("written");
            }
        }
        let (priority, _) = next_starting(
            &heard,
            "[search-changes-lost] the kernel's queue of changes overflowed",
        );
        assert_eq!(priority, Priority::Notice);
        let (_, walked) = next_starting(&heard, "[search-home-walked] walked again: 17000 names");
        assert!(walked.contains(" directories listed"), "{walked}");
        serving::stopped(&stop).expect("stopped");
        following.join().expect("followed").expect("ended as asked");
    });
    assert_eq!(kept_paths(&kept).len(), 17_000);
}

/// Requirement: a directory the kernel refuses to mark is said, with what
/// it costs (decision 0205, point 6). Technique: error guessing -- a
/// "group" that is no group. Oracle: the warning said.
#[test]
fn a_directory_the_kernel_refuses_to_mark_is_said() {
    let home = tempfile::tempdir().expect("a home");
    fs::create_dir(home.path().join("inner")).expect("made");
    let nothing = Arc::new(OwnedFd::from(
        fs::File::open("/dev/null").expect("/dev/null"),
    ));
    let index = RwLock::new(Index::new(
        Home::with_own_marks(opened(home.path()), nothing),
        Names::new(),
        1,
    ));
    let cache = tempfile::tempdir().expect("a cache");
    let kept = cache.path().join("names");
    let stop = serving::stop().expect("a stop");
    let (say, heard) = heard();
    serving::stopped(&stop).expect("stopped");
    follower::follow(
        &index,
        None,
        stop.as_fd(),
        &CatchingUp::new().expect("the descriptors of catching up"),
        &kept,
        follower::KEPT_AFTER,
        &say,
    )
    .expect("ended as asked");
    let (priority, text) = next_starting(
        &heard,
        "[search-directories-unmarked] 2 directories could not be marked",
    );
    assert_eq!(priority, Priority::Warning);
    assert!(text.contains("the next session's walk"), "{text}");
    // A walk of the whole home again counts them afresh, not twice.
    let index = index.into_inner().expect("an index");
    drop(index.walked_afresh());
    assert_eq!(index.home().unmarked(), 2);
}

/// Requirement: a feed granted is asked at once after the walk -- its
/// service passes nothing on before the first `?` -- so that what changed
/// during the walk is applied, and what changes after is passed on as it
/// comes; an answer of nothing keeps nothing again (decision 0205 points 5
/// to 7; found by the namespaced test of review finding 5). Technique:
/// state transition against a stand-in of the feed's service on the other
/// end of a socket pair, which answers only once asked. Oracle: the feed's
/// protocol -- `?`, then frames ended by an empty one -- and the lines
/// said.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn a_relayed_feed_is_asked_at_once_after_the_walk() {
    let home = tempfile::tempdir().expect("a home");
    let index = RwLock::new(Index::new(Home::new(opened(home.path())), Names::new(), 1));
    let cache = tempfile::tempdir().expect("a cache");
    let kept = cache.path().join("names");
    let stop = serving::stop().expect("a stop");
    let (say, heard) = heard();
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    std::thread::scope(|scope| {
        let following = scope.spawn(|| {
            follower::follow(
                &index,
                Some(Source::Relayed(Feed::new(ours))),
                stop.as_fd(),
                &CatchingUp::new().expect("the descriptors of catching up"),
                &kept,
                Duration::ZERO,
                &say,
            )
        });
        let theirs = theirs;
        next_starting(&heard, "[search-index-kept] kept the index");
        // Asked within the bound, without a byte passed on first.
        let mut ready = [PollFd::new(&theirs, PollFlags::IN)];
        let bound = Timespec {
            tv_sec: i64::try_from(Timeout::Answer.duration().as_secs()).unwrap_or(i64::MAX),
            tv_nsec: 0,
        };
        let asked = atomos_syscall::event::poll(&mut ready, Some(&bound)).expect("waited");
        let mut ask = [0_u8; 1];
        if asked == 1 {
            (&theirs).read_exact(&mut ask).expect("the ask");
            // Nothing waits: the empty frame alone.
            (&theirs).write_all(&0_u32.to_le_bytes()).expect("answered");
        }
        // The end asks once more, which the service gone answers by its
        // end: the follower ends as asked all the same.
        serving::stopped(&stop).expect("stopped");
        drop(theirs);
        let ended = following.join().expect("followed");
        assert_eq!((asked, ask), (1, *b"?"), "the feed asked at once");
        ended.expect("ended as asked");
    });
    let lines: Vec<String> = heard.try_iter().map(|(_, text)| text).collect();
    assert!(
        lines
            .iter()
            .all(|line| !line.starts_with("[search-index-kept] kept the index")),
        "nothing kept again for an answer of nothing: {lines:?}"
    );
}

/// Requirement: a feed that cannot be read ends the follower with what
/// failed, and a file that cannot be kept is said and not fatal (decision
/// 0205, point 7). Technique: error guessing -- the feed's service gone,
/// the cache a file. Oracle: the error and the warning said.
#[test]
fn a_feed_that_cannot_be_read_ends_the_follower_and_a_cache_refused_is_said() {
    let home = tempfile::tempdir().expect("a home");
    let index = RwLock::new(Index::new(Home::new(opened(home.path())), Names::new(), 1));
    let cache = tempfile::tempdir().expect("a cache");
    fs::write(cache.path().join("file"), b"").expect("made");
    let kept = cache.path().join("file/names");
    let stop = serving::stop().expect("a stop");
    let (say, heard) = heard();
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    drop(theirs);
    let ended = follower::follow(
        &index,
        Some(Source::Relayed(Feed::new(ours))),
        stop.as_fd(),
        &CatchingUp::new().expect("the descriptors of catching up"),
        &kept,
        follower::KEPT_AFTER,
        &say,
    )
    .expect_err("the feed's service gone");
    assert!(matches!(ended, follower::Error::Followed(_)), "{ended:?}");
    assert_ne!(atomos_error::said(&ended), "");
    let (priority, text) = next_starting(
        &heard,
        "[search-index-not-kept] the index could not be kept: ",
    );
    // The place a field of its own, never the text (CONTRIBUTING §12d).
    let (said, place) = text.split_once(" ATOMOS_PATH=").expect("the place a field");
    assert_eq!(place, kept.display().to_string());
    assert!(
        !said.contains(&cache.path().display().to_string()),
        "{text}"
    );
    assert_eq!(priority, Priority::Warning);
}

/// Verifies: REQ-SEC-250. A walk that could not list a directory says
/// whether the first was the home or a directory below it, and why -- so
/// that a home walked to nothing says its cause (decision 0205, point 3)
/// -- and never the directory's name, a person's content. Technique: error
/// guessing -- two directories their owner took every permission from.
/// Oracle: the line said.
#[test]
fn a_directory_that_cannot_be_listed_is_said_with_why() {
    let home = tempfile::tempdir().expect("a home");
    let locked = [home.path().join("a-locked"), home.path().join("b-locked")];
    for directory in &locked {
        fs::create_dir(directory).expect("made");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the directory this test just made, locked to provoke"
        )]
        fs::set_permissions(directory, fs::Permissions::from_mode(0o000)).expect("locked");
    }
    let index = RwLock::new(Index::new(Home::new(opened(home.path())), Names::new(), 1));
    let cache = tempfile::tempdir().expect("a cache");
    let stop = serving::stop().expect("a stop");
    let (say, heard) = heard();
    serving::stopped(&stop).expect("stopped");
    follower::follow(
        &index,
        None,
        stop.as_fd(),
        &CatchingUp::new().expect("the descriptors of catching up"),
        &cache.path().join("names"),
        follower::KEPT_AFTER,
        &say,
    )
    .expect("ended as asked");
    for directory in &locked {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the directory this test made, unlocked again"
        )]
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).expect("unlocked");
    }
    // The first of the two, as one thread lists them in order.
    let (_, walked) = next_starting(&heard, "[search-home-walked] walked: 2 names");
    assert!(
        walked.contains("2 not listed (a directory below the home first: ")
            && walked.contains("ermission denied")
            && walked.contains(" ATOMOS_PATH=a-locked"),
        "{walked}"
    );
}

/// Verifies: REQ-SEC-250. A home that cannot be listed is said as the
/// home, by the kernel's answer, so that a home walked to nothing says its
/// cause (decision 0205, point 3). Technique: error guessing -- a home its
/// owner took every permission from once it was opened. Oracle: the line
/// said.
#[test]
fn a_home_that_cannot_be_listed_is_said_as_the_home() {
    let home = tempfile::tempdir().expect("a home");
    let index = RwLock::new(Index::new(Home::new(opened(home.path())), Names::new(), 1));
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the home this test made, locked to provoke"
    )]
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o000)).expect("locked");
    let cache = tempfile::tempdir().expect("a cache");
    let stop = serving::stop().expect("a stop");
    let (say, heard) = heard();
    serving::stopped(&stop).expect("stopped");
    follower::follow(
        &index,
        None,
        stop.as_fd(),
        &CatchingUp::new().expect("the descriptors of catching up"),
        &cache.path().join("names"),
        follower::KEPT_AFTER,
        &say,
    )
    .expect("ended as asked");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the home this test made, unlocked again"
    )]
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700)).expect("unlocked");
    let (_, walked) = next_starting(&heard, "[search-home-walked] walked: ");
    assert!(
        walked.contains("not listed (the home first: ") && walked.contains("ermission denied"),
        "{walked}"
    );
}

/// Waits until the follower met asks of `catching_up`, within the bound:
/// the asks met.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn met(catching_up: &CatchingUp) -> u64 {
    let mut ready = [PollFd::new(catching_up, PollFlags::IN)];
    let bound = Timespec {
        tv_sec: i64::try_from(Timeout::Answer.duration().as_secs()).unwrap_or(i64::MAX),
        tv_nsec: 0,
    };
    let woken = atomos_syscall::event::poll(&mut ready, Some(&bound)).expect("waited");
    assert_eq!(
        woken,
        1,
        "no ask met within {:?}",
        Timeout::Answer.duration()
    );
    catching_up.met()
}

/// Verifies: R21.6. Technique: state-transition. Oracle: specification.
///
/// An ask to catch up is met once the follower has read the home's
/// changes after it and taken in every one that waited (decision 0205,
/// point 6): asked while the follower is held -- saying it kept the index
/// -- with a file made meanwhile, the ask is met with the file in the
/// index, which the follower read after the ask, before its word; asked
/// again with nothing changed, it is met all the same.
#[test]
fn an_ask_to_catch_up_is_met_once_every_change_made_before_it_is_in_the_index() {
    let home = tempfile::tempdir().expect("a home");
    let group = OwnGroup::new().expect("a group of the test's own");
    let index = RwLock::new(Index::new(
        Home::with_own_marks(opened(home.path()), group.group()),
        Names::new(),
        1,
    ));
    let cache = tempfile::tempdir().expect("a cache");
    let kept = cache.path().join("names");
    let stop = serving::stop().expect("a stop");
    let catching_up = CatchingUp::new().expect("the descriptors of catching up");
    let (said, heard) = heard();
    // Each time it says it kept the index, the follower waits for the
    // test's word to go on; none once the test's sender is gone.
    let (going_on, held) = mpsc::channel::<()>();
    let held = Mutex::new(held);
    let say = move |priority: Priority,
                    message: &'static atomos_catalogue::Entry,
                    text: &str,
                    fields: &[Field]| {
        said(priority, message, text, fields);
        if text.starts_with("kept the index") {
            let _ = held.lock().unwrap_or_else(PoisonError::into_inner).recv();
        }
    };
    std::thread::scope(|scope| {
        let following = scope.spawn(|| {
            follower::follow(
                &index,
                Some(Source::Own(group)),
                stop.as_fd(),
                &catching_up,
                &kept,
                Duration::ZERO,
                &say,
            )
        });
        // Kept after the walk; then, kept at once after a change, it is
        // held while a file is made and the ask made.
        next_starting(&heard, "[search-index-kept] kept the index");
        going_on.send(()).expect("told");
        fs::write(home.path().join("before.txt"), b"").expect("made");
        next_starting(&heard, "[search-index-kept] kept the index");
        fs::write(home.path().join("caught.txt"), b"").expect("made");
        assert_eq!(catching_up.ask(), 1);
        going_on.send(()).expect("told");
        assert_eq!(met(&catching_up), 1);
        let found = |typed: &str| index.read().expect("read").search(typed, 8).len();
        assert_eq!(found("caught"), 1, "the change made before the ask");
        // Asked again with nothing changed since: met at once.
        drop(going_on);
        assert_eq!(catching_up.ask(), 2);
        assert_eq!(met(&catching_up), 2);
        serving::stopped(&stop).expect("stopped");
        following.join().expect("followed").expect("ended as asked");
    });
}

/// Verifies: R21.6. Technique: state-transition, against a stand-in of the
/// feed's service on the other end of a socket pair whose home never rests:
/// every `?` but the walk's is answered with a change, three times, then
/// with nothing. Oracle: the feed's protocol -- one `?` for the ask.
///
/// A home written to without a pause is caught up with all the same: one
/// reading after the ask takes in every change that waited at it, and the
/// ask is met then, not once the home rests. The change is a real one, read
/// from a group of the test's own that marks the same home.
#[test]
fn a_home_that_never_rests_is_caught_up_with_by_one_reading() {
    let home = tempfile::tempdir().expect("a home");
    let mut group = OwnGroup::new().expect("a group of the test's own");
    let mut marking = Index::new(
        Home::with_own_marks(opened(home.path()), group.group()),
        Names::new(),
        1,
    );
    marking.rescan();
    fs::write(home.path().join("made.txt"), b"").expect("made");
    let change = group.waiting().expect("the change read");
    assert!(!change.is_empty(), "the change is read");
    let index = RwLock::new(Index::new(Home::new(opened(home.path())), Names::new(), 1));
    let cache = tempfile::tempdir().expect("a cache");
    let kept = cache.path().join("names");
    let stop = serving::stop().expect("a stop");
    let catching_up = CatchingUp::new().expect("the descriptors of catching up");
    let (say, heard) = heard();
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    let asked = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let following = scope.spawn(|| {
            follower::follow(
                &index,
                Some(Source::Relayed(Feed::new(ours))),
                stop.as_fd(),
                &catching_up,
                &kept,
                follower::KEPT_AFTER,
                &say,
            )
        });
        // The service: each `?` answered until the follower is gone.
        scope.spawn(|| {
            let mut ask = [0_u8; 1];
            while (&theirs).read(&mut ask).expect("the ask") == 1 {
                assert_eq!(&ask, b"?");
                let number = asked.fetch_add(1, Ordering::SeqCst);
                if (1..=3).contains(&number) {
                    for batch in &change {
                        let length = u32::try_from(batch.len()).expect("a batch's length");
                        (&theirs)
                            .write_all(&length.to_le_bytes())
                            .expect("answered");
                        (&theirs).write_all(batch).expect("answered");
                    }
                }
                (&theirs).write_all(&0_u32.to_le_bytes()).expect("answered");
            }
        });
        next_starting(&heard, "[search-index-kept] kept the index");
        assert_eq!(catching_up.ask(), 1);
        let met = met(&catching_up);
        let asked_then = asked.load(Ordering::SeqCst);
        // Ended before anything is held to the answers, so that a wrong
        // one fails the test rather than leave the follower waiting.
        serving::stopped(&stop).expect("stopped");
        following.join().expect("followed").expect("ended as asked");
        assert_eq!(met, 1);
        assert_eq!(asked_then, 2, "the walk's `?` and one for the ask");
    });
    assert_eq!(index.read().expect("read").search("made", 8).len(), 1);
}
/// Verifies: R21.6. Technique: state-transition. Oracle: specification.
///
/// A home followed by nothing is caught up with by its walk: an ask made
/// before the follower starts is met once the home is walked, and holds
/// what the walk found.
#[test]
fn a_home_followed_by_nothing_is_caught_up_with_by_its_walk() {
    let home = tempfile::tempdir().expect("a home");
    fs::write(home.path().join("walked.txt"), b"").expect("made");
    let index = RwLock::new(Index::new(Home::new(opened(home.path())), Names::new(), 1));
    let cache = tempfile::tempdir().expect("a cache");
    let kept = cache.path().join("names");
    let stop = serving::stop().expect("a stop");
    let catching_up = CatchingUp::new().expect("the descriptors of catching up");
    let (say, _heard) = heard();
    assert_eq!(catching_up.met(), 0, "nothing met before anything is asked");
    assert_eq!(catching_up.ask(), 1);
    std::thread::scope(|scope| {
        let following = scope.spawn(|| {
            follower::follow(
                &index,
                None,
                stop.as_fd(),
                &catching_up,
                &kept,
                follower::KEPT_AFTER,
                &say,
            )
        });
        assert_eq!(met(&catching_up), 1);
        assert_eq!(index.read().expect("read").search("walked", 8).len(), 1);
        serving::stopped(&stop).expect("stopped");
        following.join().expect("followed").expect("ended as asked");
    });
}

/// Verifies: R21.6. Technique: error-guessing. Oracle: specification.
///
/// A feed that fails while the follower catches up ends the follower with
/// what failed, and the ask is never met: the feed's service, a stand-in
/// on the other end of a socket pair, answers the first `?` and is gone
/// at the one the ask makes.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn a_feed_that_fails_while_catching_up_ends_the_follower_and_meets_no_ask() {
    let home = tempfile::tempdir().expect("a home");
    let index = RwLock::new(Index::new(Home::new(opened(home.path())), Names::new(), 1));
    let cache = tempfile::tempdir().expect("a cache");
    let kept = cache.path().join("names");
    let stop = serving::stop().expect("a stop");
    let catching_up = CatchingUp::new().expect("the descriptors of catching up");
    let (say, heard) = heard();
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    let bound = Timespec {
        tv_sec: i64::try_from(Timeout::Answer.duration().as_secs()).unwrap_or(i64::MAX),
        tv_nsec: 0,
    };
    // The next `?` of the follower, within the bound.
    let asked = |theirs: &UnixStream| {
        let mut ready = [PollFd::new(theirs, PollFlags::IN)];
        let woken = atomos_syscall::event::poll(&mut ready, Some(&bound)).expect("waited");
        assert_eq!(woken, 1, "the feed asked");
        let mut ask = [0_u8; 1];
        (&*theirs).read_exact(&mut ask).expect("the ask");
        assert_eq!(&ask, b"?");
    };
    std::thread::scope(|scope| {
        let following = scope.spawn(|| {
            follower::follow(
                &index,
                Some(Source::Relayed(Feed::new(ours))),
                stop.as_fd(),
                &catching_up,
                &kept,
                follower::KEPT_AFTER,
                &say,
            )
        });
        next_starting(&heard, "[search-index-kept] kept the index");
        // Asked at once after the walk: nothing waits.
        asked(&theirs);
        (&theirs).write_all(&0_u32.to_le_bytes()).expect("answered");
        assert_eq!(catching_up.ask(), 1);
        asked(&theirs);
        drop(theirs);
        let ended = following.join().expect("followed");
        assert!(
            matches!(ended, Err(follower::Error::Followed(_))),
            "{ended:?}"
        );
    });
    assert_eq!(catching_up.met(), 0, "no ask met");
}

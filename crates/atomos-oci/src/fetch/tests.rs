// SPDX-License-Identifier: Apache-2.0

//! The tests of the fetch scheduler.

#![cfg(test)]

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_testkit::heard::listen;
use atomos_testkit::hosted::{Fault, Hosted};
use atomos_testkit::own_time::own_time;
use atomos_testkit::timeout::Timeout;

use super::controller::Ending;
use super::files::{self, Hashed, Identity};
use super::transfer::TRANSFER_DONE;
use super::{
    BUSY_PAUSE, Error, FILE_NOT_HAD, Fetcher, HOST_CONNECTIONS_CHANGED, Inner, Job,
    LAST_SOURCE_FAILED, Outcome, PartState, RETRY_AFTER_MOST, SOURCE_FAILED, Scheduler, Settings,
    State, Status, TRANSFER_ASKED_AGAIN, TRANSFER_TOO_SLOW, Totals, Waited, Waits, Wanted, Working,
    controller, host_of,
};
use crate::client::body_budget_at;

/// The host the files of these tests are at: never asked, no worker
/// being staffed for it but where a test runs one itself.
const HOST: &str = "http://archive.test";

/// Nothing judged by revocation: the hosts of these tests are of their
/// own world, under a root no list names.
pub(super) fn unchecked() -> Checked {
    Checked::Not(Unchecked::TestAuthority)
}

/// The scheduler's own state with `settings`, nothing judged.
pub(super) fn scheduler(settings: Settings) -> Arc<Inner> {
    Arc::new(Inner {
        settings,
        checked: unchecked(),
        state: Mutex::default(),
        changed: Condvar::new(),
    })
}

fn scratch() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("atomos-fetch-scheduler-")
        .tempdir()
        .expect("a directory of the test's own")
}

fn wanted_in(directory: &Path, content: &[u8]) -> Wanted {
    let sha256 = atomos_hexadecimal::encode(atomos_cryptography::digest::content(content));
    Wanted {
        sources: vec![format!("{HOST}/a.deb")],
        into: directory.join(format!("{sha256}.deb")),
        sha256,
        size: content.len() as u64,
        need: 1,
    }
}

/// `HOST`'s lane, counted as having every worker it could want: what
/// is queued on it stays queued.
fn unstaffed(inner: &Inner, state: &mut State) {
    inner.lane(&mut state.lanes, HOST).workers = usize::MAX;
}

/// `wanted` asked for by fetcher `asker`, ahead where it says, on an
/// unstaffed lane: its first range's job, taken off the queue.
fn asked(
    inner: &Arc<Inner>,
    state: &mut State,
    wanted: &Wanted,
    (asker, ahead): (u64, bool),
) -> Job {
    unstaffed(inner, state);
    state.askers.entry(asker).or_default();
    inner.enqueue(state, wanted.clone(), (asker, ahead));
    state
        .lanes
        .get_mut(HOST)
        .and_then(|lane| lane.queue.pop())
        .expect("its first range queued")
}

/// The identity of `content`, kept in `wanted`'s place.
fn kept(directory: &Path, wanted: &Wanted, content: &[u8]) -> Identity {
    let path = directory.join("arrived");
    std::fs::write(&path, content).expect("arrived");
    // Over whatever is there, as a fetch keeps a file.
    moved(
        Name::path(&path),
        Name::path(&wanted.into),
        Existing::Replaced,
    )
    .expect("kept");
    let file = std::fs::File::open(&wanted.into).expect("opened");
    Identity::of(&file, &wanted.into).expect("looked at")
}

#[test]
fn a_refusal_of_404_or_410_alone_says_the_place_has_not_got_it() {
    let refused = |status| Error::Refused {
        url: format!("{HOST}/a.deb"),
        status,
    };
    assert!(refused(404).absent() && refused(410).absent());
    assert!(!refused(403).absent() && !refused(500).absent());
    let stopped = Error::Stopped {
        why: "a file it needs cannot be had".to_owned(),
    };
    assert!(!stopped.absent());
}

#[test]
fn a_redirect_refused_says_which_line_it_crossed() {
    let redirected = |downgrade| {
        Error::Redirected {
            from: "https://a.test/f".to_owned(),
            to: "http://b.test/f".to_owned(),
            downgrade,
        }
        .to_string()
    };
    assert_eq!(
        redirected(true),
        "https://a.test/f was redirected to http://b.test/f: \
         down from HTTPS to plain HTTP, which atomos never follows"
    );
    assert!(
        redirected(false)
            .ends_with(": another scheme for a file no hash holds, which atomos does not follow")
    );
}

#[test]
fn a_scheduler_says_what_it_was_made_with_and_what_it_did() {
    let settings = Settings {
        most: 2,
        ..Settings::default()
    };
    let scheduler = Scheduler::new(settings.clone(), unchecked());
    assert_eq!(scheduler.settings(), &settings);
    assert_eq!(scheduler.totals(), Totals::default());
    assert!(scheduler.connections().is_empty());
    assert_eq!(Fetcher::alone(unchecked()).totals(), Totals::default());
}

#[test]
fn a_restrained_host_gets_its_own_number_and_each_scheme_a_lane_of_its_own() {
    let scheduler = Scheduler::new(Settings::default(), unchecked());
    let mut state = scheduler.inner.lock();
    for host in [
        "http://snapshot.debian.org",
        "https://snapshot.debian.org:443",
        "https://archive.test",
    ] {
        scheduler.inner.lane(&mut state.lanes, host);
    }
    drop(state);
    assert_eq!(
        scheduler.connections(),
        BTreeMap::from([
            ("http://snapshot.debian.org".to_owned(), 2),
            ("https://archive.test".to_owned(), controller::MOST),
            ("https://snapshot.debian.org:443".to_owned(), 2),
        ])
    );
}

#[test]
fn a_queue_is_kept_for_a_canonical_scheme_and_authority_an_ipv6_literal_among_them() {
    assert_eq!(
        host_of("HTTP://user:secret@Archive.TEST:8080/a.deb?b#c"),
        "http://archive.test:8080"
    );
    assert_eq!(
        host_of("https://[2001:DB8::1]:8443/a.deb"),
        "https://[2001:db8::1]:8443"
    );
    // No URI with an authority: its own key, refused where it is asked.
    for unread in [
        "https://[2001:db8::1/a.deb",
        "mailto:a@b.test",
        "//b.test/a.deb",
    ] {
        assert_eq!(host_of(unread), unread);
    }
    // An IPv6 literal is restrained by its host in brackets, not cut at
    // its first colon.
    let scheduler = Scheduler::new(
        Settings {
            restrained: BTreeMap::from([("[2001:db8::1]".to_owned(), 3)]),
            ..Settings::default()
        },
        unchecked(),
    );
    let mut state = scheduler.inner.lock();
    scheduler
        .inner
        .lane(&mut state.lanes, "https://[2001:db8::1]:8443");
    scheduler
        .inner
        .lane(&mut state.lanes, "https://[2001:db8::1/a.deb");
    drop(state);
    assert_eq!(
        scheduler.connections(),
        BTreeMap::from([
            ("https://[2001:db8::1/a.deb".to_owned(), controller::MOST),
            ("https://[2001:db8::1]:8443".to_owned(), 3),
        ])
    );
}

#[test]
fn a_fetcher_stopped_asks_for_nothing_more_ahead() {
    let directory = scratch();
    let scheduler = Scheduler::new(Settings::default(), unchecked());
    let fetcher = scheduler.fetcher();
    let stop = Error::Stopped {
        why: "a file it needs cannot be had".to_owned(),
    };
    scheduler
        .inner
        .lock()
        .askers
        .insert(fetcher.asker, Some(stop));
    fetcher.ahead([wanted_in(directory.path(), b"never asked")]);
    let state = scheduler.inner.lock();
    assert!(state.files.is_empty() && state.lanes.is_empty());
}

#[test]
fn a_fetcher_dropped_lets_go_of_what_nobody_else_asked_for() {
    let directory = scratch();
    let scheduler = Scheduler::new(Settings::default(), unchecked());
    let (leaving, staying) = (scheduler.fetcher(), scheduler.fetcher());
    let alone = wanted_in(directory.path(), b"asked for by the build that ends");
    let shared = wanted_in(directory.path(), b"asked for by both builds");
    let inner = &scheduler.inner;
    let mut state = inner.lock();
    asked(inner, &mut state, &alone, (leaving.asker, true));
    let first = asked(inner, &mut state, &shared, (leaving.asker, false));
    inner.enqueue(&mut state, shared.clone(), (staying.asker, false));
    // Both queued again, as a worker would leave them waiting.
    let again = Job {
        sha256: alone.sha256.clone(),
        ..first.clone()
    };
    state
        .lanes
        .get_mut(HOST)
        .expect("its lane")
        .queue
        .extend([again, first]);
    let superseded = Arc::clone(&state.files[&alone.sha256].superseded);
    drop(state);
    drop(leaving);
    let state = inner.lock();
    // Ordering: Relaxed -- the store was made on this thread, under the state mutex
    // taken again here; only the flag's own value is read.
    assert!(
        superseded.load(Ordering::Relaxed),
        "stopped at its next read"
    );
    assert_eq!(state.files.keys().collect::<Vec<_>>(), [&shared.sha256]);
    let queue = &state.lanes[HOST].queue;
    assert!(queue.len() == 1 && queue[0].sha256 == shared.sha256);
    assert_eq!(
        state.files[&shared.sha256]
            .askers
            .keys()
            .collect::<Vec<_>>(),
        [&staying.asker]
    );
}

#[test]
fn the_totals_count_a_transfer_still_in_flight_as_busy() {
    let inner = scheduler(Settings::default());
    inner.lock().busy_since = Instant::now().checked_sub(BUSY_PAUSE);
    assert!(inner.totals().busy >= BUSY_PAUSE);
}

#[test]
fn a_range_whose_partial_file_an_earlier_transfer_still_writes_waits_its_turn() {
    let directory = scratch();
    let inner = scheduler(Settings::default());
    let wanted = wanted_in(directory.path(), b"written by another transfer");
    let mut state = inner.lock();
    let job = asked(&inner, &mut state, &wanted, (1, false));
    let path = files::partial(&wanted, 0);
    state.writing.insert(path.clone());
    assert!(inner.task(&mut state, &job, HOST).is_none());
    let again = state.lanes[HOST].queue.clone();
    assert_eq!(again.len(), 1, "queued again");
    assert!(again[0].not_before.is_some() && again[0].cut == job.cut);
    assert_eq!(
        state.files[&wanted.sha256].parts[0].state,
        PartState::Queued
    );
    // Once that transfer ends, the range is this one's.
    state.writing.clear();
    let task = inner.task(&mut state, &again[0], HOST).expect("its task");
    assert_eq!(task.path, path);
    assert!(state.writing.contains(&path));
    assert_eq!(
        state.files[&wanted.sha256].parts[0].state,
        PartState::Active
    );
}

#[test]
fn a_partial_file_of_a_cut_superseded_is_taken_away_only_where_nothing_needs_it() {
    let directory = scratch();
    let inner = scheduler(Settings::default());
    let content = b"cut anew while a range was in flight";
    let wanted = wanted_in(directory.path(), content);
    let mut state = inner.lock();
    asked(&inner, &mut state, &wanted, (1, false));
    assert!(
        !Inner::outgrown(None, 0),
        "a file nobody asks for keeps its own"
    );
    let entry = state.files.get_mut(&wanted.sha256).expect("asked");
    // No lock held: another build may be writing it.
    assert!(!Inner::outgrown(Some(&*entry), 7));
    let lock = files::locked(&wanted).expect("looked").expect("free");
    entry.lock = Some(Arc::new(lock));
    assert!(
        Inner::outgrown(Some(&*entry), 7),
        "no range of the cut begins there"
    );
    assert!(
        !Inner::outgrown(Some(&*entry), 0),
        "the cut's own first range"
    );
    entry.status = Status::Failed(Error::Stopped {
        why: "given up".to_owned(),
    });
    assert!(
        !Inner::outgrown(Some(&*entry), 7),
        "kept for whoever asks next"
    );
    entry.lock = None;
    entry.status = Status::Kept(kept(directory.path(), &wanted, content));
    assert!(Inner::outgrown(Some(&*entry), 0));
}

#[test]
fn what_a_transfer_comes_to_is_applied_to_its_own_cut_alone() {
    let directory = scratch();
    let inner = scheduler(Settings::default());
    let wanted = wanted_in(directory.path(), b"settled");
    let mut state = inner.lock();
    let job = asked(&inner, &mut state, &wanted, (1, false));
    // A transfer of another cut: nothing of this one's changes.
    let earlier = Job {
        cut: job.cut + 100,
        ..job.clone()
    };
    assert!(
        inner
            .settle(&mut state, (HOST, &earlier), Outcome::Done, None)
            .is_none()
    );
    assert_eq!(
        state.files[&wanted.sha256].parts[0].state,
        PartState::Queued
    );
    // Stopped: only when the file last moved.
    let before = state.files[&wanted.sha256].moved;
    assert!(
        inner
            .settle(&mut state, (HOST, &job), Outcome::Stopped, None)
            .is_none()
    );
    let entry = &state.files[&wanted.sha256];
    assert!(entry.moved >= before && matches!(entry.status, Status::Pending));
    // Present: another build kept it, and nothing of this one's is left
    // until it is had.
    let superseded = Arc::clone(&entry.superseded);
    assert!(
        inner
            .settle(&mut state, (HOST, &job), Outcome::Present, None)
            .is_none()
    );
    assert!(!state.files.contains_key(&wanted.sha256));
    // Ordering: Relaxed -- the store was made on this thread, so program order
    // suffices; only the flag's own value is read.
    assert!(superseded.load(Ordering::Relaxed));
}

#[test]
fn another_build_holding_the_file_is_waited_for_then_given_up_as_held() {
    let directory = scratch();
    let inner = scheduler(Settings::default());
    let wanted = wanted_in(directory.path(), b"held by another build");
    let mut state = inner.lock();
    let job = asked(&inner, &mut state, &wanted, (1, true));
    let busy = |state: &mut State, written| {
        inner.settle(state, (HOST, &job), Outcome::Busy(written), None);
    };
    busy(&mut state, 5);
    let entry = &state.files[&wanted.sha256];
    assert!(matches!(entry.foreign, Some((5, _))));
    assert_eq!(entry.parts[0].state, PartState::Queued);
    let queue = &state.lanes[HOST].queue;
    assert!(
        queue.len() == 1 && queue[0].not_before.is_some(),
        "looked at again"
    );
    // It wrote more: waited for anew, and heard by a wait for it.
    inner.wait_began(&mut state, 1, &wanted.sha256);
    busy(&mut state, 9);
    assert!(matches!(state.files[&wanted.sha256].foreign, Some((9, _))));
    assert_eq!(
        state.waits[&1].current.as_ref().map(|wait| wait.came),
        Some(4),
        "what the other build wrote since it was looked at"
    );
    assert!(matches!(
        state.files[&wanted.sha256].status,
        Status::Pending
    ));
    // Nothing more for as long as a fetch of it goes without a byte
    // (`Settings::silence`): still waited for. A moment past it: given
    // up, and the build that asked for it ahead stopped.
    let silence = inner.settings.silence(wanted.sources.len());
    let (_, since) = state.files[&wanted.sha256]
        .foreign
        .expect("its holder's last write");
    let busy_at = |state: &mut State, at| {
        inner.settle_at(state, (HOST, &job), (Outcome::Busy(9), None), at);
    };
    busy_at(&mut state, since + silence);
    assert!(matches!(
        state.files[&wanted.sha256].status,
        Status::Pending
    ));
    busy_at(&mut state, since + silence + Duration::from_millis(1));
    assert!(matches!(
        &state.files[&wanted.sha256].status,
        Status::Failed(Error::Held { into, quiet }) if *into == wanted.into && !quiet.is_zero()
    ));
    assert!(matches!(state.askers[&1], Some(Error::Stopped { .. })));
}

#[test]
fn what_comes_of_a_file_nobody_asks_for_any_more_changes_nothing() {
    let directory = scratch();
    let inner = scheduler(Settings::default());
    let gone = "0".repeat(64);
    let job = Job {
        sha256: gone.clone(),
        part: 0,
        cut: 1,
        sequence: 1,
        not_before: None,
    };
    let url = format!("{HOST}/gone.deb");
    let mut state = inner.lock();
    unstaffed(&inner, &mut state);
    inner.joined(&mut state, &job, Ok(Hashed::Other(String::new())), &url);
    inner.again(
        &mut state,
        (HOST, &job),
        "cut short".to_owned(),
        (None, false),
    );
    inner.recut(&mut state, &gone);
    inner.verified(&mut state, &gone, Hashed::Other(String::new()), &url);
    let missing = Error::Refused { url, status: 404 };
    inner.next_source(&mut state, &gone, missing.clone());
    inner.failed(&mut state, &gone, missing);
    let mut state = inner.waited(state, &gone);
    assert!(state.files.is_empty() && state.lanes[HOST].queue.is_empty());
    // A range no cut of a file has: nothing of the file's changes.
    let wanted = wanted_in(directory.path(), b"one range");
    let first = asked(&inner, &mut state, &wanted, (1, false));
    let beyond = Job { part: 9, ..first };
    inner.again(
        &mut state,
        (HOST, &beyond),
        "cut short".to_owned(),
        (None, false),
    );
    inner.settle(&mut state, (HOST, &beyond), Outcome::Busy(0), None);
    let entry = &state.files[&wanted.sha256];
    assert!(entry.parts.len() == 1 && entry.parts[0].attempts == 0);
    drop(state);
    inner.mark_resumed(&gone);
    assert!(!inner.lock().files.contains_key(&gone));
}

/// Every place of a file that failed is said with `-v`, each by its own
/// debug line: one passed over for the next place, and the last, after
/// which the file cannot be had.
#[test]
fn each_place_that_failed_is_said_the_last_under_its_own_message() {
    let directory = scratch();
    let inner = scheduler(Settings::default());
    let mut wanted = wanted_in(directory.path(), b"at two places");
    wanted.sources.push(format!("{HOST}/b.deb"));
    let log = listen();
    let mut state = inner.lock();
    asked(&inner, &mut state, &wanted, (1, false));
    let refused = |place: &str| Error::Refused {
        url: place.to_owned(),
        status: 404,
    };
    let (first, last) = (refused(&wanted.sources[0]), refused(&wanted.sources[1]));
    let said = (atomos_error::said(&first), atomos_error::said(&last));
    inner.next_source(&mut state, &wanted.sha256, first);
    inner.next_source(&mut state, &wanted.sha256, last);
    assert!(matches!(
        &state.files[&wanted.sha256].status,
        Status::Failed(Error::Nowhere { tried }) if tried.len() == 2
    ));
    drop(state);
    // Each as the place's error says it, which names the place.
    assert!(said.0.contains(&wanted.sources[0]) && said.1.contains(&wanted.sources[1]));
    let reason = |why: String| vec![vec![("ATOMOS_REASON".to_owned(), why)]];
    assert_eq!(log.debug(SOURCE_FAILED), reason(said.0));
    assert_eq!(log.debug(LAST_SOURCE_FAILED), reason(said.1));
    assert_eq!(log.debug(FILE_NOT_HAD).len(), 1, "{log}");
}

/// A range cut short after bytes that came at its share of the floor is
/// queued again at once, its attempts as they were; one that did not
/// gain spends one and waits its pause.
#[test]
fn a_range_cut_short_spends_an_attempt_only_where_its_bytes_did_not_gain() {
    let directory = scratch();
    let inner = scheduler(Settings::default());
    let log = listen();
    let mut state = inner.lock();
    let wanted = wanted_in(directory.path(), b"one range");
    let lost = |gained| Outcome::Lost {
        why: "cut short after 9 bytes".to_owned(),
        gained,
    };
    let queued = |state: &mut State| {
        state
            .lanes
            .get_mut(HOST)
            .and_then(|lane| lane.queue.pop())
            .expect("its range queued again")
    };
    let job = asked(&inner, &mut state, &wanted, (1, false));
    inner.settle(&mut state, (HOST, &job), lost(true), None);
    let part = &state.files[&wanted.sha256].parts[0];
    assert_eq!((part.attempts, part.state), (0, PartState::Queued));
    let again = queued(&mut state);
    assert_eq!(again.not_before, None, "asked again at once");
    inner.settle(&mut state, (HOST, &again), lost(false), None);
    let part = &state.files[&wanted.sha256].parts[0];
    assert_eq!((part.attempts, part.state), (1, PartState::Queued));
    assert!(queued(&mut state).not_before.is_some(), "after its pause");
    drop(state);
    let said = vec![vec![
        ("ATOMOS_URL".to_owned(), wanted.sources[0].clone()),
        (
            "ATOMOS_REASON".to_owned(),
            "cut short after 9 bytes".to_owned(),
        ),
    ]];
    assert_eq!(log.debug(TRANSFER_TOO_SLOW), said);
    assert_eq!(log.debug(TRANSFER_ASKED_AGAIN), said);
}

#[test]
fn ranges_given_for_a_file_gone_recut_or_no_longer_pending_ask_for_nothing() {
    let directory = scratch();
    let inner = scheduler(Settings {
        ranged: 1,
        ..Settings::default()
    });
    let content: Vec<u8> = (0..=255u8).cycle().take(400).collect();
    let wanted = wanted_in(directory.path(), &content);
    let lock = Arc::new(files::locked(&wanted).expect("looked").expect("free"));
    let first = {
        let mut state = inner.lock();
        asked(&inner, &mut state, &wanted, (1, false))
    };
    // What is queued, and each range's state.
    let seen = |inner: &Inner| {
        let state = inner.lock();
        let parts: Vec<PartState> = state
            .files
            .get(&wanted.sha256)
            .map_or_else(Vec::new, |entry| {
                entry.parts.iter().map(|part| part.state).collect()
            });
        (state.lanes[HOST].queue.len(), parts)
    };
    let before = seen(&inner);
    assert_eq!(
        before,
        (
            0,
            vec![
                PartState::Queued,
                PartState::Unasked,
                PartState::Unasked,
                PartState::Unasked
            ]
        ),
        "the first range taken, the others unasked"
    );
    // A file no entry is held for any more.
    let gone = "0".repeat(64);
    inner.ranges_given(HOST, (&gone, first.cut), &lock);
    assert!(
        !inner.lock().files.contains_key(&gone),
        "nothing made for it"
    );
    assert_eq!(seen(&inner), before);
    // An answer to a cut the file no longer has.
    inner.ranges_given(HOST, (&wanted.sha256, first.cut + 1), &lock);
    assert_eq!(seen(&inner), before);
    assert!(
        inner.lock().files[&wanted.sha256].lock.is_none(),
        "no lock taken on"
    );
    // The file, of this cut, failed meanwhile.
    inner
        .lock()
        .files
        .get_mut(&wanted.sha256)
        .expect("asked")
        .status = Status::Failed(Error::Refused {
        url: wanted.sources[0].clone(),
        status: 404,
    });
    inner.ranges_given(HOST, (&wanted.sha256, first.cut), &lock);
    assert_eq!(seen(&inner), before);
    // Pending again, of this cut: its three other ranges asked for.
    inner
        .lock()
        .files
        .get_mut(&wanted.sha256)
        .expect("asked")
        .status = Status::Pending;
    inner.ranges_given(HOST, (&wanted.sha256, first.cut), &lock);
    assert_eq!(seen(&inner), (3, vec![PartState::Queued; 4]));
}

#[test]
fn a_wait_for_a_file_ends_as_stalled_where_nothing_moved_for_longer_than_a_transfer_may_take() {
    let directory = scratch();
    let inner = scheduler(Settings::default());
    let wanted = wanted_in(directory.path(), b"never moved");
    let mut state = inner.lock();
    asked(&inner, &mut state, &wanted, (1, false));
    let bound = inner.attempt_budget(wanted.size, 1) + inner.longest_pause();
    let long_ago = Instant::now()
        .checked_sub(bound + BUSY_PAUSE)
        .expect("a machine up longer than a transfer may take");
    if let Some(entry) = state.files.get_mut(&wanted.sha256) {
        entry.moved = long_ago;
    }
    inner.lane(&mut state.lanes, HOST).moved = long_ago;
    let state = inner.waited(state, &wanted.sha256);
    assert!(matches!(
        &state.files[&wanted.sha256].status,
        Status::Failed(Error::Stalled { url, quiet }) if *url == wanted.sources[0] && *quiet > bound
    ));
}

#[test]
fn a_small_file_waits_for_a_connection_of_its_hosts_and_a_host_that_frees_none_is_stalled() {
    let inner = scheduler(Settings {
        most: 1,
        ..Settings::default()
    });
    let url = format!("{HOST}/InRelease");
    {
        let mut state = inner.lock();
        state.askers.insert(1, None);
        inner.lane(&mut state.lanes, HOST).active = 1;
        state.in_flight = 1;
    }
    std::thread::scope(|scope| {
        let freeing = scope.spawn(|| {
            inner.unslot(HOST, (Instant::now(), Some(Ending::Answered)), false);
        });
        let slot = inner.slot(1, HOST, &url, 64);
        freeing.join().expect("the freeing thread");
        assert!(slot.is_ok(), "the connection freed is its");
    });
    // The one connection taken, and nothing moving for longer than any
    // transfer of the host's may take: at once where it moved that
    // long ago, and after waiting where it is a moment short of it.
    let bound = inner.attempt_budget(64, 1) + inner.longest_pause();
    for (ago, waits) in [
        (bound + BUSY_PAUSE, false),
        (bound.saturating_sub(BUSY_PAUSE), true),
    ] {
        let mut state = inner.lock();
        let lane = inner.lane(&mut state.lanes, HOST);
        let moved = Instant::now()
            .checked_sub(ago)
            .expect("a machine up longer than a transfer may take");
        lane.moved = moved;
        drop(state);
        // "At once" is counted in the asking thread's own time, which
        // holds a wait on the host's queue and not a loaded machine's
        // run queue: on the clock it was a budget of 50 ms (§5d rule
        // 45). The wait is held by the clock from when the host last
        // moved, a lower bound that load only lengthens.
        let (slotted, took) = own_time(|| inner.slot(1, HOST, &url, 64));
        let returned = Instant::now();
        assert!(matches!(
            slotted,
            Err(Error::Stalled { url: stalled, .. }) if stalled == url
        ));
        if waits {
            assert!(returned >= moved + bound, "stalled before its bound");
        } else {
            assert!(took < BUSY_PAUSE / 2, "{took:?}");
        }
    }
}

#[test]
fn a_hosts_number_halves_when_it_refuses_comes_back_after_a_quiet_and_each_change_is_said() {
    let inner = scheduler(Settings::default());
    let refused = Ending::Refused {
        status: 429,
        retry_after: false,
    };
    // What is said meanwhile: the scheduler's own lines, which no build
    // shows but `-v`.
    let log = listen();
    {
        let mut state = inner.lock();
        // Begun once the host's lane was: one begun before its epoch is
        // no evidence.
        let before = Instant::now()
            .checked_sub(BUSY_PAUSE)
            .expect("a machine up longer than a pause");
        inner.lane(&mut state.lanes, HOST);
        inner.ended(&mut state, HOST, before, refused);
        assert_eq!(state.lanes[HOST].controller.bound(), 16);
        let started = Instant::now();
        inner.ended(&mut state, HOST, started, refused);
        assert_eq!(state.lanes[HOST].controller.bound(), 8);
        // An answer changes nothing, and says nothing.
        inner.ended(&mut state, HOST, started, Ending::Answered);
        // Refused a quiet ago, and eight answered at eight since: sixteen
        // again once its host is staffed.
        let long_ago = Instant::now()
            .checked_sub(controller::QUIET_MOST * 2)
            .expect("a machine up longer than two quiets");
        let lane = inner.lane(&mut state.lanes, HOST);
        lane.controller = controller::Controller::new(16, long_ago);
        lane.controller.ended(long_ago, refused, long_ago);
        for _ in 0..controller::LOSS_SAMPLE {
            lane.controller.ended(long_ago, Ending::Answered, long_ago);
        }
        assert_eq!(lane.controller.bound(), 8);
        inner.staff(&mut state, HOST);
        assert_eq!(state.lanes[HOST].controller.bound(), 16);
        assert_eq!(state.lanes[HOST].workers, 0, "nothing queued, no worker");
    }
    let changed = |after: &str, before: &str, why: String| {
        vec![
            ("ATOMOS_HOST".to_owned(), HOST.to_owned()),
            ("ATOMOS_CONNECTIONS".to_owned(), after.to_owned()),
            ("ATOMOS_CONNECTIONS_BEFORE".to_owned(), before.to_owned()),
            ("ATOMOS_REASON".to_owned(), why),
        ]
    };
    assert_eq!(
        log.debug(HOST_CONNECTIONS_CHANGED),
        [
            changed("8", "16", format!("({refused:?})")),
            changed("16", "8", "after a quiet".to_owned()),
        ]
    );
    assert_eq!(log.said().len(), 2, "nothing else said: {log}");
}

#[test]
fn a_worker_however_it_ends_gives_back_its_count_its_connection_and_its_partial_file() {
    let inner = scheduler(Settings::default());
    let path = PathBuf::from(".0000.0.partial");
    {
        let mut state = inner.lock();
        let lane = inner.lane(&mut state.lanes, HOST);
        lane.workers = 2;
        lane.active = 1;
        state.in_flight = 1;
        state.writing.insert(path.clone());
    }
    // Left for want of work: counted out already, nothing in flight.
    drop(Working {
        inner: &inner,
        host: HOST,
        counted: false,
        flying: None,
    });
    assert_eq!(inner.lock().lanes[HOST].workers, 2);
    // Unwound between two transfers: its count alone.
    drop(Working {
        inner: &inner,
        host: HOST,
        counted: true,
        flying: None,
    });
    let state = inner.lock();
    let lane = &state.lanes[HOST];
    assert_eq!((lane.workers, lane.active), (1, 1));
    drop(state);
    // Unwound by a panic in the middle of a transfer.
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _working = Working {
            inner: &inner,
            host: HOST,
            counted: true,
            flying: Some(path.clone()),
        };
        panic!("a transfer that panics");
    }));
    assert!(unwound.is_err());
    let state = inner.lock();
    let lane = &state.lanes[HOST];
    assert_eq!((lane.workers, lane.active, state.in_flight), (0, 0, 0));
    assert!(state.writing.is_empty());
}

#[test]
fn a_worker_waits_out_a_pause_and_passes_over_spent_jobs() {
    let inner = scheduler(Settings {
        most: 1,
        ..Settings::default()
    });
    let spent = |sequence, not_before| Job {
        sha256: "0".repeat(64),
        part: 0,
        cut: 1,
        sequence,
        not_before,
    };
    {
        let mut state = inner.lock();
        let lane = inner.lane(&mut state.lanes, HOST);
        lane.workers = 1;
        lane.queue.push(spent(1, None));
        lane.queue.push(spent(2, Some(Instant::now() + BUSY_PAUSE)));
    }
    let started = Instant::now();
    inner.work(HOST);
    assert!(started.elapsed() >= BUSY_PAUSE, "the pause waited out");
    let state = inner.lock();
    let lane = &state.lanes[HOST];
    assert!(lane.queue.is_empty(), "both passed over");
    assert_eq!((lane.workers, lane.active, state.in_flight), (0, 0, 0));
}

#[test]
fn a_file_kept_and_replaced_since_is_held_to_its_hash_where_it_is() {
    let directory = scratch();
    let content = b"kept, then replaced by the same bytes";
    let wanted = wanted_in(directory.path(), content);
    let scheduler = Scheduler::new(Settings::default(), unchecked());
    let fetcher = scheduler.fetcher();
    let identity = kept(directory.path(), &wanted, content);
    {
        let mut state = scheduler.inner.lock();
        asked(
            &scheduler.inner,
            &mut state,
            &wanted,
            (fetcher.asker, false),
        );
        if let Some(entry) = state.files.get_mut(&wanted.sha256) {
            entry.status = Status::Kept(identity);
        }
    }
    std::fs::remove_file(&wanted.into).expect("taken away");
    std::fs::write(&wanted.into, content).expect("another file of the same bytes");
    let mut read = Vec::new();
    fetcher
        .have(&wanted)
        .expect("held to its hash")
        .read_to_end(&mut read)
        .expect("read");
    assert_eq!(read, content);
    assert!(!scheduler.inner.lock().files.contains_key(&wanted.sha256));
}

#[test]
fn a_transfer_of_a_cut_superseded_in_flight_stops_and_takes_its_partial_file_away() {
    let hosted = Hosted::start();
    let directory = scratch();
    let content: Vec<u8> = (0..=255u8).cycle().take(400).collect();
    // A byte every twentieth of a second: in flight until stopped.
    let fault = Fault {
        slow: Some(20),
        ..Fault::default()
    };
    hosted.host("/large.deb", content.clone(), fault);
    let url = hosted.url("/large.deb");
    let host = host_of(&url);
    let wanted = Wanted {
        sources: vec![url],
        ..wanted_in(directory.path(), &content)
    };
    // One connection: the ranges its first answer has asked for are
    // left to the test's worker, which finds them spent.
    let inner = scheduler(Settings {
        ranged: 1,
        most: 1,
        ..Settings::default()
    });
    let lock = Arc::new(files::locked(&wanted).expect("looked").expect("free"));
    {
        let mut state = inner.lock();
        // The one worker is the test's own.
        inner.lane(&mut state.lanes, &host).workers = 1;
        inner.enqueue(&mut state, wanted.clone(), (1, false));
        let entry = state.files.get_mut(&wanted.sha256).expect("asked");
        assert_eq!(entry.parts.len(), 4);
        entry.lock = Some(Arc::clone(&lock));
    }
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| inner.work(&host));
        let deadline = Instant::now() + Timeout::Answer.duration();
        while hosted.accepted() == 0 {
            assert!(Instant::now() < deadline, "its first range never asked");
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the host's first connection is looked for each \
                          millisecond; the event it should wait on instead: the host's accept, told \
                          by atomos_testkit::hosted to a waiter"
            )]
            std::thread::sleep(Duration::from_millis(1));
        }
        // Kept meanwhile, as far as this transfer knows by another.
        let identity = kept(directory.path(), &wanted, &content);
        let mut state = inner.lock();
        let entry = state.files.get_mut(&wanted.sha256).expect("asked");
        // Ordering: Relaxed -- a stop flag the transfer only polls; the worker reads the status
        // written next only under the state mutex, held here.
        entry.superseded.store(true, Ordering::Relaxed);
        entry.status = Status::Kept(identity);
        drop(state);
        worker.join().expect("the worker");
    });
    assert!(
        !files::partial(&wanted, 0).exists(),
        "nothing left of the cut"
    );
    assert_eq!(std::fs::read(&wanted.into).expect("kept"), content);
    let state = inner.lock();
    assert!(state.writing.is_empty() && state.in_flight == 0);
}

#[test]
fn a_request_nobody_answers_is_given_up_after_one_hop_and_asked_again_after_the_pause() {
    // Each wait a lost request runs into before it is asked again: the
    // name not looked up (20 s), no connection (10), the request not
    // taken (10), no answer begun (30) -- then the pause before the
    // second attempt.
    let hop = 20 + 10 + 10 + 30;
    let settings = Settings {
        pause: Duration::from_secs(3),
        ..Settings::default()
    };
    assert_eq!(settings.unanswered().as_secs(), hop + 3);
    assert_eq!(Settings::default().unanswered(), Duration::from_secs(71));
    // One attempt's budget is that hop at the first request and at each
    // of five redirects, and its body.
    let inner = scheduler(Settings::default());
    assert_eq!(
        inner.attempt_budget(64, 1).as_secs(),
        hop * 6 + crate::client::BODY_AT_LEAST.as_secs()
    );
}

/// Requirement: a small file's bytes are had within the time they are
/// given, every wait for a connection among it; a connection that
/// comes with none of it left makes no request and is given back.
/// Technique: boundary value, no time left. Oracle: the host hears no
/// request, and the one connection it is given serves the next fetch.
#[test]
fn a_fetch_with_no_time_left_once_it_has_its_connection_asks_nothing_and_gives_it_back() {
    let hosted = Hosted::start();
    hosted.host("/InRelease", b"release".to_vec(), Fault::default());
    let url = hosted.url("/InRelease");
    let fetcher = Scheduler::new(
        Settings {
            most: 1,
            ..Settings::default()
        },
        unchecked(),
    )
    .fetcher();
    let refused = fetcher.bytes_within(&url, 64, Duration::ZERO);
    assert!(
        matches!(&refused, Err(Error::Unfetched { why, .. })
            if why == "not had in the 0ns a file of at most 64 bytes is given"),
        "{refused:?}"
    );
    assert!(hosted.heard().is_empty(), "asked: {:?}", hosted.heard());
    let log = listen();
    assert_eq!(
        fetcher.bytes(&url, 64).expect("had with its time"),
        b"release"
    );
    assert_eq!(hosted.heard().len(), 1);
    let done = log.debug(TRANSFER_DONE);
    assert!(
        done.iter().any(|fields| {
            fields
                .iter()
                .any(|(name, value)| name == "ATOMOS_URL" && *value == url)
                && fields
                    .iter()
                    .any(|(name, value)| name == "ATOMOS_BYTES" && value == "7")
        }),
        "{done:?}"
    );
}

#[test]
fn a_body_is_given_its_share_of_the_slowest_line_and_a_fetch_its_longest_silence() {
    let settings = Settings::default();
    assert_eq!(settings.shared(1), 128 << 10);
    assert_eq!(settings.shared(16), 8 << 10);
    assert_eq!(settings.shared(0), 128 << 10, "never shared by none");
    let crawling = Settings {
        slowest: 3,
        ..Settings::default()
    };
    assert_eq!(crawling.shared(16), 1, "never nothing a second");
    // The least share: of the most any host carries at once.
    assert_eq!(settings.most_at_once(), controller::MOST);
    let restrained = Settings {
        restrained: BTreeMap::from([("http://a.test".to_owned(), 40)]),
        ..Settings::default()
    };
    assert_eq!(restrained.most_at_once(), 40);
    assert_eq!(settings.paused(1, None), Duration::from_secs(1));
    assert_eq!(settings.paused(3, None), Duration::from_secs(4));
    assert_eq!(
        settings.paused(1, Some(Duration::from_secs(600))),
        RETRY_AFTER_MOST
    );
    // Four attempts at one place and one that waits for a connection,
    // each six hops of 70 s, 30 s standing still and a minute's pause.
    assert_eq!(settings.silence(1), Duration::from_secs(5 * 510));
    assert_eq!(settings.silence(2), Duration::from_secs(9 * 510));
    assert_eq!(
        settings.silence(0),
        settings.silence(1),
        "a file is at a place"
    );
}

#[test]
fn a_wait_hears_its_files_and_their_host_and_is_credited_once_its_last_thread_ends() {
    let directory = scratch();
    let inner = scheduler(Settings::default());
    let wanted = wanted_in(directory.path(), b"waited for");
    let later = Wanted {
        sources: vec![format!("{HOST}/later.deb")],
        ..wanted_in(directory.path(), b"waited for later")
    };
    let waits = Waits {
        inner: Arc::clone(&inner),
        asker: 1,
    };
    assert_eq!(waits.read(), Waited::default(), "nothing waited for yet");
    let mut state = inner.lock();
    asked(&inner, &mut state, &wanted, (1, true));
    asked(&inner, &mut state, &later, (1, true));
    // Two threads of the fetcher's wait for one file, a third for
    // another: one wait.
    inner.wait_began(&mut state, 1, &wanted.sha256);
    inner.wait_began(&mut state, 1, &wanted.sha256);
    inner.wait_began(&mut state, 1, &later.sha256);
    // A file nobody asked for is waited for by nobody.
    inner.wait_began(&mut state, 1, "not asked");
    drop(state);
    inner.arrived(HOST, Some(&wanted.sha256), 5);
    inner.arrived(HOST, Some(&later.sha256), 7);
    // A small file's bytes from the host of a file waited for: its
    // queue moves. Another host's: no wait's.
    inner.arrived(HOST, None, 100);
    inner.arrived("http://elsewhere.test", None, 1_000);
    let read = waits.read();
    let current = read.current.clone().expect("under way");
    // Named by the file waited for the longest.
    assert_eq!(current.url, wanted.sources[0]);
    assert_eq!((current.size, current.came), (wanted.size, 112));
    assert_eq!(current.silence, Settings::default().silence(1));
    assert!(current.quiet <= current.lasted, "{current:?}");
    assert!(read.credited <= current.lasted, "{read:?}");
    // Another fetcher's: nothing.
    let other = Waits {
        inner: Arc::clone(&inner),
        asker: 2,
    };
    assert_eq!(other.read(), Waited::default());
    // The first given up: named by the one still fetched; both, by the
    // longest waited for; neither known any more, by none.
    let named = |state: MutexGuard<'_, State>| {
        drop(state);
        waits.read().current.map(|wait| wait.url)
    };
    let failed = |wanted: &Wanted| {
        Status::Failed(Error::Stalled {
            url: wanted.sources[0].clone(),
            quiet: Duration::ZERO,
        })
    };
    let mut state = inner.lock();
    state.files.get_mut(&wanted.sha256).expect("asked").status = failed(&wanted);
    assert_eq!(named(state), Some(later.sources[0].clone()));
    let mut state = inner.lock();
    state.files.get_mut(&later.sha256).expect("asked").status = failed(&later);
    assert_eq!(named(state), Some(wanted.sources[0].clone()));
    let mut state = inner.lock();
    state.files.clear();
    assert_eq!(named(state), None);
    let mut state = inner.lock();
    Inner::wait_ended(&mut state, 1, &wanted.sha256);
    Inner::wait_ended(&mut state, 1, &later.sha256);
    assert!(state.waits[&1].current.is_some(), "a thread waits still");
    Inner::wait_ended(&mut state, 1, &wanted.sha256);
    let ended = &state.waits[&1];
    assert!(ended.current.is_none() && ended.files.is_empty());
    let credited = ended.credited;
    // A thread that waits no more where none did: nothing.
    Inner::wait_ended(&mut state, 1, &wanted.sha256);
    Inner::wait_ended(&mut state, 2, &wanted.sha256);
    assert_eq!(state.waits[&1].credited, credited);
    drop(state);
    assert!(
        credited >= current.lasted,
        "the wait's whole time, its bytes still came"
    );
    assert_eq!(
        waits.read(),
        Waited {
            credited,
            current: None
        }
    );
}

/// Verifies: REQ-BUILD-796. Technique: partition. Oracle: observation.
///
/// An exchange sends its headers, and its body as a POST, and hands its
/// answer's body to its reader as it arrives -- held to its limit, and
/// ended where the reader refuses what came; the host's own record of what
/// it was asked decides.
#[test]
fn an_exchange_sends_its_body_and_hands_its_answer_to_its_reader_as_it_arrives() {
    use atomos_testkit::http::{Answer, Server, Settings as Serving};

    use super::Exchange;

    let echoing = Server::start(
        |asked: &atomos_testkit::http::Asked<'_>| {
            let request = asked.request();
            let mut body = format!(
                "{} {} {}\n",
                request.method(),
                request.fields().text("Git-Protocol").unwrap_or("-"),
                request.fields().text("Content-Type").unwrap_or("-"),
            )
            .into_bytes();
            body.extend_from_slice(asked.body());
            Answer::new(200).with_body(body)
        },
        Serving::closing("the exchanges"),
    );
    let url = format!("http://{}/repository/git-upload-pack", echoing.address());
    let fetcher = Fetcher::alone(unchecked());
    let read_whole = |exchange: &Exchange<'_>| {
        let mut answered = Vec::new();
        fetcher
            .exchange(exchange, &mut |body| {
                answered.clear();
                body.read_to_end(&mut answered).map(|_| ())
            })
            .map(|()| answered)
    };
    let headers = [("Git-Protocol", "version=2")];
    let get = Exchange {
        url: &url,
        headers: &headers,
        body: None,
        limit: 64,
    };
    assert_eq!(read_whole(&get).expect("answered"), b"GET version=2 -\n");
    let post = Exchange {
        body: Some(("application/x-git-upload-pack-request", b"0000")),
        ..get
    };
    assert_eq!(
        read_whole(&post).expect("answered"),
        b"POST version=2 application/x-git-upload-pack-request\n0000"
    );
    let small = Exchange { limit: 8, ..post };
    let refused = read_whole(&small);
    assert!(
        matches!(&refused, Err(Error::Unfetched { why, .. }) if why == "longer than the 8 bytes it may be"),
        "{refused:?}"
    );
    let unread = fetcher.exchange(&get, &mut |_| {
        Err(std::io::Error::other("a pack of two objects"))
    });
    assert!(
        matches!(&unread, Err(Error::NotNamed { why, .. }) if why == "a pack of two objects"),
        "{unread:?}"
    );
}

/// Verifies: REQ-BUILD-796. Technique: fault-injection. Oracle: observation.
///
/// An exchange's answer cut once is asked again and handed to its reader
/// anew, from its start; one the host refuses is that status, said.
#[test]
fn an_exchange_cut_is_asked_again_from_its_start_and_one_refused_said() {
    use super::Exchange;

    let fetcher = Fetcher::alone(unchecked());
    let hosted = Hosted::start();
    hosted.host(
        "/repository/info/refs",
        b"0000".repeat(4096),
        Fault {
            cut_after: Some(1000),
            times: 1,
            ..Fault::default()
        },
    );
    hosted.host(
        "/gone",
        Vec::new(),
        Fault {
            status: Some(404),
            ..Fault::default()
        },
    );
    let cut = hosted.url("/repository/info/refs");
    let mut calls = 0;
    let mut answered = Vec::new();
    fetcher
        .exchange(
            &Exchange {
                url: &cut,
                headers: &[],
                body: None,
                limit: 1 << 20,
            },
            &mut |body| {
                calls += 1;
                answered.clear();
                body.read_to_end(&mut answered).map(|_| ())
            },
        )
        .expect("answered the second time");
    assert_eq!((calls, answered.len()), (2, 16384));
    let gone = hosted.url("/gone");
    let refused = fetcher.exchange(
        &Exchange {
            url: &gone,
            headers: &[],
            body: None,
            limit: 64,
        },
        &mut |_| Ok(()),
    );
    assert!(
        matches!(&refused, Err(Error::Refused { status: 404, .. })),
        "{refused:?}"
    );
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// On a line at the slowest rate waited out, shared alike by as
    /// many transfers as its host is given, no body is given up:
    /// each body's budget holds its length at its share -- for every
    /// size the catalogue may give a package (packagefloor).
    #[test]
    fn no_body_is_given_up_on_a_line_at_the_floor_however_many_share_it(
        size in 0u64..(1 << 40),
        shared in 1usize..=(2 * controller::MOST),
    ) {
        let settings = Settings::default();
        let budget = body_budget_at(size, settings.shared(shared), settings.body_at_least);
        // Its time at an equal share, in microseconds, rounded up.
        let takes = (u128::from(size) * shared as u128 * 1_000_000)
            .div_ceil(u128::from(settings.slowest));
        proptest::prop_assert!(budget.as_micros() + 1 >= takes, "{budget:?} for {size} bytes among {shared}");
    }
}

/// State transition of the transfers in flight, oracle the contract of
/// `Condvar::wait_timeout_while`: the end of every transfer is told to whoever waits for it, and one in
/// flight is not: none ever begun has ended at once; one in flight that
/// does not end lets the bound pass and says so; its end, as a small
/// file's transfer gives its connection back, wakes the wait long before
/// its own bound.
#[test]
fn the_end_of_every_transfer_is_told_to_whoever_waits_for_it_and_one_in_flight_is_not() {
    let scheduler = Scheduler::new(Settings::default(), unchecked());
    let inner = &scheduler.inner;
    assert!(
        scheduler.transfers_ended_within(Duration::ZERO),
        "none ever began"
    );
    {
        let mut state = inner.lock();
        inner.lane(&mut state.lanes, HOST).active = 1;
        state.in_flight = 1;
    }
    // One in flight that does not end: the bound, the case's subject,
    // passes and says so.
    let waited = Instant::now();
    assert!(!scheduler.transfers_ended_within(BUSY_PAUSE));
    assert!(waited.elapsed() >= BUSY_PAUSE, "{:?}", waited.elapsed());
    // Its end, as a small file's transfer gives its connection back,
    // wakes the wait: made only while the wait waits, since the state
    // is held from before the transfer's thread starts until the wait
    // lets it go -- and long before the wait's own bound.
    std::thread::scope(|scope| {
        let state = inner.lock();
        scope.spawn(|| inner.unslot(HOST, (Instant::now(), Some(Ending::Answered)), false));
        let (ended, took) = own_time(|| inner.transfers_ended(state, Timeout::Start.duration()));
        assert!(ended, "told of the end");
        assert!(
            took < Timeout::Answer.duration(),
            "woken by its end: {took:?}"
        );
    });
    assert_eq!(inner.lock().in_flight, 0);
}

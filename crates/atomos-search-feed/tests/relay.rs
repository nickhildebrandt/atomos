// SPDX-License-Identifier: Apache-2.0

//! The feed once granted: the relay of a group's events, framed, with every
//! process cleared, nothing sent before the first ask and each read sent as
//! it comes after it; how a relay ends; and the session's side reading the
//! frames, refusing a frame no group gives and saying a service gone. The
//! group here marks the test's directory, which any user may make, where
//! the service's marks the home's whole file system.

mod common;

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use atomos_search_feed::client::{Feed, frame};
use atomos_search_feed::service::relay;
use atomos_search_feed::{BATCH, EVENTS, Error, REPORTS};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::OFlags;
use atomos_syscall::fs::fanotify::{self, InitFlags, MarkFlags};
use atomos_syscall::time::Timespec;
use atomos_testkit::timeout::Timeout;

use common::opened;

/// A group as the service's, marking the directory `directory`.
fn group(directory: &std::path::Path) -> OwnedFd {
    let group = fanotify::init(
        InitFlags::CLOEXEC | InitFlags::NONBLOCK | REPORTS,
        OFlags::RDONLY | OFlags::CLOEXEC,
    )
    .expect("a group");
    fanotify::mark(&group, MarkFlags::ADD, EVENTS, opened(directory)).expect("marked");
    group
}

/// Whether `socket` becomes readable within [`Timeout::Answer`].
fn readable(socket: &impl std::os::fd::AsFd) -> bool {
    let patience = Timeout::Answer.duration();
    let patience = Timespec {
        tv_sec: i64::try_from(patience.as_secs()).expect("seconds"),
        tv_nsec: 0,
    };
    let mut ready = [PollFd::new(socket, PollFlags::IN)];
    atomos_syscall::event::poll(&mut ready, Some(&patience)).expect("polled") == 1
}

/// Whether `socket` comes to hold anything to read while a relay would
/// have passed on what waits: the wait is the test's subject, nothing
/// coming, and it ends no sooner.
fn comes(socket: &impl std::os::fd::AsFd) -> bool {
    let wait = Duration::from_millis(50);
    let wait = Timespec {
        tv_sec: 0,
        tv_nsec: i64::from(wait.subsec_nanos()),
    };
    let mut ready = [PollFd::new(socket, PollFlags::IN)];
    atomos_syscall::event::poll(&mut ready, Some(&wait)).expect("polled") == 1
}

#[test]
fn events_are_sent_only_once_asked_for_then_as_they_come_and_say_no_process() {
    let place = tempfile::tempdir().expect("a place");
    let group = group(place.path());
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    let relaying = std::thread::spawn(move || relay(&group, &theirs, &[]));
    let mut feed = Feed::new(ours);
    fs::write(place.path().join("before"), b"").expect("written");
    // Nothing comes before the first ask, though an event waits.
    assert!(!comes(&feed));
    let batches = feed.waiting().expect("frames");
    let events: Vec<_> = batches
        .iter()
        .flat_map(|batch| fanotify::read(batch).expect("events"))
        .collect();
    assert_eq!(events.len(), 1);
    // After it, a frame is passed on unasked.
    fs::write(place.path().join("after"), b"").expect("written");
    assert!(readable(&feed), "nothing passed on");
    let batches = feed.waiting().expect("frames");
    assert_eq!(
        batches
            .iter()
            .map(|batch| fanotify::read(batch).expect("events").len())
            .sum::<usize>(),
        1
    );
    // A group made by a person tells it of its own acts' process; the
    // relay tells nobody.
    for batch in &batches {
        assert_eq!(batch[20..24], [0; 4]);
    }
    drop(feed);
    relaying.join().expect("relayed").expect("ended");
}

#[test]
fn the_asks_read_with_the_call_are_answered_first() {
    let place = tempfile::tempdir().expect("a place");
    fs::write(place.path().join("unmarked"), b"").expect("written");
    let group = group(place.path());
    fs::write(place.path().join("made"), b"").expect("written");
    // Two asks read past the call, then the session's end: each answered
    // with what waits and an empty frame.
    let (ours, mut theirs) = UnixStream::pair().expect("a pair");
    ours.shutdown(Shutdown::Read).expect("nothing more asked");
    relay(&group, &ours, b"??").expect("ended");
    drop(ours);
    let mut said = Vec::new();
    theirs.read_to_end(&mut said).expect("read");
    let mut frames = Vec::new();
    while let Some(read) = frame(&mut said).expect("a frame") {
        frames.push(read);
    }
    assert_eq!(said, Vec::<u8>::new());
    assert_eq!(frames.len(), 3, "{frames:?}");
    assert_eq!(fanotify::read(&frames[0]).expect("events").len(), 1);
    assert!(frames[1].is_empty() && frames[2].is_empty());
    // Anything but an ask ends it at once, the asks before it answered.
    let (ours, mut theirs) = UnixStream::pair().expect("a pair");
    let (pipe, writer) = std::io::pipe().expect("a pipe");
    drop(writer);
    relay(&pipe, &ours, b"?x?").expect("ended");
    drop(ours);
    let mut said = Vec::new();
    theirs.read_to_end(&mut said).expect("read");
    assert_eq!(said, 0_u32.to_le_bytes());
}

#[test]
fn a_relay_ends_where_its_peer_says_anything_but_an_ask_or_its_group_ends() {
    // Another word from the peer.
    let (ours, mut theirs) = UnixStream::pair().expect("a pair");
    theirs.write_all(b"x").expect("sent");
    let (group, _writer) = std::io::pipe().expect("a pipe");
    relay(&group, &ours, &[]).expect("ended");
    // The peer gone.
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    drop(theirs);
    let (group, _writer) = std::io::pipe().expect("a pipe");
    relay(&group, &ours, &[]).expect("ended");
    // A group that says it is readable and gives nothing, once asked.
    let (group, writer) = std::io::pipe().expect("a pipe");
    drop(writer);
    let (ours, _theirs) = UnixStream::pair().expect("a pair");
    relay(&group, &ours, b"?").expect("ended");
}

#[test]
fn a_relay_that_cannot_read_its_group_or_pass_it_on_says_so() {
    let place = tempfile::tempdir().expect("a place");
    // A group that is no group: a directory reads as none.
    let (ours, _theirs) = UnixStream::pair().expect("a pair");
    let unread = relay(&opened(place.path()), &ours, b"?").expect_err("a directory");
    assert!(matches!(unread, Error::Exchange(_)), "{unread:?}");
    // Bytes that are no events.
    let (group, mut writer) = std::io::pipe().expect("a pipe");
    writer.write_all(&[0xFF; 8]).expect("written");
    let malformed = relay(&group, &ours, b"?").expect_err("no events");
    assert!(matches!(malformed, Error::Malformed(_)), "{malformed:?}");
    // An ask from a peer gone before the answer.
    let (group, mut writer) = std::io::pipe().expect("a pipe");
    let mut event = 24_u32.to_ne_bytes().to_vec();
    event.extend([3, 0]);
    event.extend(24_u16.to_ne_bytes());
    event.extend([0; 16]);
    writer.write_all(&event).expect("written");
    let (ours, mut theirs) = UnixStream::pair().expect("a pair");
    theirs.write_all(b"?").expect("asked");
    drop(theirs);
    let unsent = relay(&group, &ours, &[]).expect_err("gone");
    assert!(matches!(unsent, Error::Framing(_)), "{unsent:?}");
    for error in [unread, malformed, unsent] {
        assert_ne!(atomos_error::said(&error), "");
    }
}

#[test]
fn a_frame_longer_than_a_batch_or_a_feed_ended_is_said() {
    let (ours, mut theirs) = UnixStream::pair().expect("a pair");
    let too_long = u32::try_from(BATCH + 1).expect("short");
    theirs.write_all(&too_long.to_le_bytes()).expect("sent");
    let refused = Feed::new(ours).waiting().expect_err("too long");
    assert!(
        matches!(refused, Error::Frame { length } if length == BATCH + 1),
        "{refused:?}"
    );
    // One the far side no longer reads, and one that ends.
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    drop(theirs);
    let unsent = Feed::new(ours).waiting().expect_err("gone");
    assert!(matches!(unsent, Error::Framing(_)), "{unsent:?}");
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    theirs.shutdown(Shutdown::Write).expect("shut");
    let ended = Feed::new(ours).waiting().expect_err("ended");
    assert!(matches!(ended, Error::Ended), "{ended:?}");
    // One whose service ends with the ask unread: the kernel says the
    // connection reset, and the read fails.
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    let dying = std::thread::spawn(move || assert!(readable(&theirs)));
    let reset = Feed::new(ours).waiting().expect_err("reset");
    assert!(matches!(reset, Error::Framing(_)), "{reset:?}");
    dying.join().expect("ended");
    for error in [refused, unsent, ended, reset] {
        assert_ne!(atomos_error::said(&error), "");
    }
    // Part of a frame is no frame yet.
    let mut pending = vec![3, 0, 0];
    assert_eq!(frame(&mut pending).expect("no frame yet"), None);
    pending.extend([0, b'a']);
    assert_eq!(frame(&mut pending).expect("no frame yet"), None);
    pending.extend(*b"bc");
    assert_eq!(frame(&mut pending).expect("a frame"), Some(b"abc".to_vec()));
    assert_eq!(pending, Vec::<u8>::new());
}

#[test]
fn an_answer_ends_though_the_group_never_runs_dry() {
    // A group that always holds an event: a pipe a thread keeps writing
    // one to, until the relay is gone.
    let (group, mut writer) = std::io::pipe().expect("a pipe");
    let mut event = 24_u32.to_ne_bytes().to_vec();
    event.extend([3, 0]);
    event.extend(24_u16.to_ne_bytes());
    event.extend([0; 16]);
    let writing = Arc::new(AtomicBool::new(true));
    let still = Arc::clone(&writing);
    let writer = std::thread::spawn(move || {
        // Ordering: Relaxed -- a stop flag that is only polled; on seeing it the writer
        // ends and reads nothing the test wrote before clearing it.
        while still.load(Ordering::Relaxed) && writer.write_all(&event).is_ok() {}
    });
    let (ours, mut theirs) = UnixStream::pair().expect("a pair");
    let relaying = std::thread::spawn(move || relay(&group, &ours, b"?"));
    // The answer's frames, up to its empty one: a few, then its end.
    let mut frames = 0;
    let mut pending = Vec::new();
    let mut chunk = vec![0_u8; BATCH];
    'answer: while frames <= 1024 {
        assert!(readable(&theirs), "the answer stopped");
        let read = theirs.read(&mut chunk).expect("read");
        pending.extend_from_slice(&chunk[..read]);
        while let Some(one) = frame(&mut pending).expect("a frame") {
            if one.is_empty() {
                break 'answer;
            }
            frames += 1;
        }
    }
    assert!(frames <= 256, "{frames} frames before the answer's end");
    // Ordering: Relaxed -- the stop flag publishes no data; the join below synchronises.
    writing.store(false, Ordering::Relaxed);
    // The session gone: the relay sees it ended, or fails to pass on what
    // it was passing on then.
    drop(theirs);
    let ended = relaying.join().expect("relayed");
    assert!(
        matches!(ended, Ok(()) | Err(Error::Framing(_))),
        "{ended:?}"
    );
    writer.join().expect("written");
}

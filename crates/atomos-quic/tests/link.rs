// SPDX-License-Identifier: Apache-2.0

//! The link attestation's transport as its two ends use it: through the
//! pre-filter, a keyholder's attempt is retried once and then accepted,
//! a stream crosses a path that loses, reorders and duplicates whole and in
//! order, a stranger gets nothing, a replayed Initial gets a Retry smaller
//! than itself and nothing more, and the budgets refuse a keyholder's
//! attempts beyond them before any handshake work.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use atomos_quic::prefilter::{Budgets, Dropped};
use atomos_quic::{Dir, Event, StreamEvent};
use atomos_testkit::timeout::Timeout;

use common::{Faults, World, rate, wide};

/// Verifies: REQ-QUIC-11, REQ-QUIC-9. Technique: scenario. Oracle: specification.
#[test]
fn a_keyholders_attempt_is_retried_once_then_accepted_and_connects() {
    let mut world = World::new(7, 7, wide(), Faults::default(), 1);
    world.connect();
    let connected = world.run(Duration::from_secs(5), |world| {
        world.connected(0) && world.connected(1)
    });
    assert!(connected, "both ends connect");
    // The link's ClientHello, with its hybrid key share (SecP384r1MLKEM1024),
    // fills two Initials, each a datagram of its own: each is retried, and
    // the starter takes the first Retry and discards the second (RFC 9000
    // section 17.2.5.2).
    assert_eq!(world.ends[0].retried, 2, "one Retry for each Initial");
    assert_eq!(world.ends[0].accepted, 1, "one accepted attempt");
    assert_eq!(world.ends[0].dropped, Vec::new(), "nothing dropped");
}

/// Verifies: REQ-QUIC-2, REQ-QUIC-4. Technique: scenario, fault-injection. Oracle: specification.
#[test]
fn a_mebibyte_crosses_loss_reordering_and_duplication_whole_and_in_order() {
    // 5 % lost, 25 % reordered, 1 % duplicated: 05-linkacceptance's path.
    let faults = Faults {
        lost: 50,
        reordered: 250,
        duplicated: 10,
    };
    let mut world = World::new(7, 7, wide(), faults, 2);
    let starting = world.connect();
    let sent: Vec<u8> = (0..1_048_576_u32)
        .map(|index| u8::try_from(index % 251).expect("below 251"))
        .collect();
    let mut written = 0;
    let mut stream = None;
    let mut received = Vec::new();
    let mut finished = false;
    let whole = world.run(Duration::from_secs(120), |world| {
        if !(world.connected(0) && world.connected(1)) {
            return false;
        }
        let Some(connection) = world.ends[1].connections.get_mut(&starting) else {
            panic!("the starting connection ended: {:?}", world.ends[1].events);
        };
        let id = *stream
            .get_or_insert_with(|| connection.streams().open(Dir::Bi).expect("a stream opens"));
        if written < sent.len() {
            written += connection
                .send_stream(id)
                .write(&sent[written..])
                .unwrap_or(0);
            if written == sent.len() {
                connection.send_stream(id).finish().expect("it finishes");
            }
        }
        for connection in world.ends[0].connections.values_mut() {
            while let Some(id) = connection.streams().accept(Dir::Bi) {
                stream.replace(id);
            }
            let Some(id) = stream else { continue };
            let mut recv = connection.recv_stream(id);
            let Ok(mut chunks) = recv.read(true) else {
                continue;
            };
            loop {
                match chunks.next(usize::MAX) {
                    Ok(Some(chunk)) => received.extend_from_slice(&chunk.bytes),
                    Ok(None) => {
                        finished = true;
                        break;
                    }
                    Err(_) => break,
                }
            }
            let _ = chunks.release();
        }
        finished
    });
    assert!(whole, "the stream ended within the world's two minutes");
    assert_eq!(received.len(), sent.len(), "every byte");
    assert!(received == sent, "in order");
    let lost = world.ends[0]
        .events
        .iter()
        .chain(&world.ends[1].events)
        .any(|(_, event)| matches!(event, Event::ConnectionLost { .. }));
    assert!(!lost, "no connection was lost");
    let _ = StreamEvent::Opened { dir: Dir::Bi };
}

/// Verifies: REQ-QUIC-11. Technique: scenario. Oracle: specification.
#[test]
fn a_stranger_of_another_contact_key_gets_not_one_byte() {
    let mut world = World::new(7, 8, wide(), Faults::default(), 3);
    world.connect();
    let connected = world.run(Duration::from_secs(10), |world| world.connected(1));
    assert!(!connected, "the stranger never connects");
    assert_eq!(world.ends[0].sent, 0, "the answering end sent nothing");
    assert!(
        world.ends[0]
            .dropped
            .iter()
            .all(|dropped| *dropped == Dropped::Foreign),
        "every datagram dropped as foreign: {:?}",
        world.ends[0].dropped
    );
    assert!(!world.ends[0].dropped.is_empty(), "the stranger sent");
}

/// Verifies: REQ-QUIC-9, REQ-QUIC-11, REQ-QUIC-13. Technique: scenario. Oracle: specification.
///
/// A keyholder's Initial replayed from 50 addresses is answered once, with
/// a Retry smaller than itself, from the address it came from first; from
/// every other it is dropped as a replay, unanswered.
#[test]
fn a_replayed_initial_is_retried_once_and_dropped_from_every_other_address() {
    let mut world = World::new(7, 7, wide(), Faults::default(), 4);
    let handle = world.connect();
    let now = world.now;
    let mut captured = Vec::new();
    let transmit = world.ends[1]
        .connections
        .get_mut(&handle)
        .expect("the connection")
        .poll_transmit(now, 1, &mut captured)
        .expect("its first Initial");
    captured.truncate(transmit.size);
    for last in 1..=50_u8 {
        let from = SocketAddr::from(([198, 51, 100, last], 40_000));
        let before = world.ends[0].sent;
        world.deliver(from, 0, &captured);
        let answered = world.ends[0].sent - before;
        if last == 1 {
            assert!(
                answered > 0 && answered < captured.len() as u64,
                "a Retry of {answered} bytes against {} received",
                captured.len()
            );
        } else {
            assert_eq!(answered, 0, "a replay from {from} answered");
        }
    }
    assert_eq!(world.ends[0].retried, 1);
    assert_eq!(world.ends[0].dropped, vec![Dropped::Replayed; 49]);
    assert_eq!(world.ends[0].accepted, 0, "no handshake work");
}

/// Verifies: REQ-QUIC-9. Technique: decision-table. Oracle: specification.
#[test]
fn a_retry_token_shown_from_another_address_is_retried_again_and_never_accepted() {
    let mut world = World::new(7, 7, wide(), Faults::default(), 5);
    world.connect();
    // The path's delay is 10 ms one way: the first Initial arrives at 10,
    // its Retry at 20, and the second Initial, with the token, leaves then.
    world.run(Duration::from_millis(12), |_| false);
    // The link's ClientHello fills two Initials, each retried.
    assert_eq!(world.ends[0].retried, 2, "the first flight was retried");
    world.run(Duration::from_millis(12), |_| false);
    let second = world.take(0);
    assert_eq!(second.len(), 2, "the second flight is on its way");
    let elsewhere = SocketAddr::from(([203, 0, 113, 9], 40_000));
    for datagram in &second {
        world.deliver(elsewhere, 0, datagram);
    }
    assert_eq!(world.ends[0].accepted, 0, "nothing accepted from elsewhere");
    assert_eq!(world.ends[0].retried, 4, "retried again, no close");
    // From its own address the same Initial is accepted.
    // The address that showed the flight first holds its ID: the holder's
    // own copy, racing behind, is dropped as a replay, and the holder's next
    // attempt, under a new ID, is the one that connects.
    let own = world.ends[1].address;
    world.deliver(own, 0, &second[0]);
    assert_eq!(
        world.ends[0].accepted, 0,
        "the raced flight is not accepted"
    );
    assert_eq!(world.ends[0].dropped, vec![Dropped::Replayed]);
}

/// Verifies: REQ-QUIC-9, REQ-QUIC-11. Technique: decision-table. Oracle: specification.
///
/// The second flight, with its token, is accepted from the holder's own
/// address; a copy shown afterwards from another names the live
/// connection, goes to it (step 0) and is answered by nothing: no Retry,
/// no second connection, not one byte.
#[test]
fn a_second_flight_is_accepted_from_its_own_address_and_a_later_copy_answered_by_nothing() {
    let mut world = World::new(7, 7, wide(), Faults::default(), 7);
    world.connect();
    world.run(Duration::from_millis(12), |_| false);
    world.run(Duration::from_millis(12), |_| false);
    let second = world.take(0);
    let own = world.ends[1].address;
    world.deliver(own, 0, &second[0]);
    assert_eq!(world.ends[0].accepted, 1, "accepted from its own address");
    let (retried, sent) = (world.ends[0].retried, world.ends[0].sent);
    let elsewhere = SocketAddr::from(([203, 0, 113, 9], 40_000));
    world.deliver(elsewhere, 0, &second[0]);
    assert_eq!(world.ends[0].accepted, 1, "no second connection");
    assert_eq!(world.ends[0].retried, retried, "no Retry for the copy");
    assert_eq!(
        world.ends[0].sent, sent,
        "not one byte to the copy's source"
    );
    assert!(
        world.ends[0].dropped.is_empty(),
        "the live connection read it"
    );
}

/// Verifies: REQ-QUIC-12. Technique: boundary, scenario. Oracle: specification.
#[test]
fn a_keyholders_attempts_beyond_its_sources_burst_are_dropped_before_any_retry() {
    let budgets = Budgets {
        per_source: rate(1, 3),
        ..wide()
    };
    let mut world = World::new(7, 7, budgets, Faults::default(), 6);
    let from = world.ends[1].address;
    for _ in 0..10 {
        let handle = world.connect();
        let now = world.now;
        let mut initial = Vec::new();
        let transmit = world.ends[1]
            .connections
            .get_mut(&handle)
            .expect("the connection")
            .poll_transmit(now, 1, &mut initial)
            .expect("its first Initial");
        initial.truncate(transmit.size);
        world.deliver(from, 0, &initial);
    }
    assert_eq!(world.ends[0].retried, 3, "the burst");
    assert_eq!(
        world.ends[0].dropped,
        vec![Dropped::Source; 7],
        "the rest over the source's budget"
    );
}

/// The kernel's high-water mark of this process's resident memory
/// (`VmHWM`, proc(5)), in kB.
fn peak() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("its status");
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|value| value.split_whitespace().next())
        .and_then(|kilobytes| kilobytes.parse().ok())
        .expect("its peak")
}

/// Verifies: REQ-QUIC-19. Technique: scenario. Oracle: observation.
///
/// Measurement 0594: one keyholder's connection that opens every stream
/// the answering end grants, of either kind, writes into each until flow
/// control blocks it, and never lets one be read -- the form the figure
/// before was taken in, both ends in this process, each the link's own
/// transport -- and the process's peak resident memory before and after,
/// said with how far the keyholder got. Run it alone (`--exact`), in a
/// process of its own, so that no other test raises the peak.
#[test]
#[ignore = "a measurement: run it with --ignored when the link's transport profile or the assembler's bound changes"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_keyholder_that_opens_every_stream_it_may_and_never_lets_one_be_read() {
    let before = peak();
    let mut world = World::new(7, 7, wide(), Faults::default(), 3);
    let starting = world.connect();
    let chunk = vec![0x5a_u8; 64 * 1024];
    let mut streams = Vec::new();
    let mut opened = false;
    let mut written = 0_u64;
    let mut last = world.now;
    let began = world.now;
    world.run(Timeout::Scenario.duration(), |world| {
        if !(world.connected(0) && world.connected(1)) {
            return false;
        }
        let Some(connection) = world.ends[1].connections.get_mut(&starting) else {
            return true;
        };
        if !opened {
            for dir in [Dir::Uni, Dir::Bi] {
                while let Some(stream) = connection.streams().open(dir) {
                    streams.push(stream);
                }
            }
            opened = true;
        }
        for stream in &streams {
            while let Ok(taken) = connection.send_stream(*stream).write(&chunk) {
                if taken == 0 {
                    break;
                }
                written += u64::try_from(taken).expect("a count of bytes");
                last = world.now;
            }
        }
        world.now.duration_since(last) > Duration::from_secs(10)
    });
    let after = peak();
    eprintln!(
        "measurement 0594: {} streams opened, {written} bytes written, {:.1} s of the world's time; \
         VmHWM {before} kB before, {after} kB after, {} kB more",
        streams.len(),
        world.now.duration_since(began).as_secs_f64(),
        after.saturating_sub(before)
    );
}

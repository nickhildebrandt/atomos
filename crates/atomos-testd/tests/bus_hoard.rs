// SPDX-License-Identifier: Apache-2.0

//! `atomos-testd bus-hoard`, the hoarder of `memory:bus_bounded` (decision
//! 0354): on Debian's `dbus-daemon` configured as an image's system bus, it
//! says how much of what it was sent the bus kept for a connection that read
//! nothing, and how many of its account's connections the bus admitted --
//! the bus's limits holding both, or nothing holding them -- and that the
//! bus served another connection meanwhile; and it is refused what it is
//! not told whole and a bus it cannot reach.

use std::process::Output;

use atomos_testkit::dbus_daemon::DbusDaemon;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The daemon.
const TESTD: &str = env!("CARGO_BIN_EXE_atomos-testd");

/// What the sender sends: 8 MiB.
const SENT: usize = 8 << 20;

/// The limits the bus is given where it has any: a connection's queue of
/// 1 MiB, and eight connections of one account.
const LIMITS: &str = r#"<busconfig>
  <limit name="max_outgoing_bytes">1048576</limit>
  <limit name="max_connections_per_user">8</limit>
</busconfig>
"#;

/// The same, and what the bus reads of one connection 1 MiB too, as an
/// image's: the sender held back once what it sent is kept.
const HOLDING_BACK: &str = r#"<busconfig>
  <limit name="max_outgoing_bytes">1048576</limit>
  <limit name="max_incoming_bytes">1048576</limit>
  <limit name="max_connections_per_user">8</limit>
</busconfig>
"#;

/// The verb, told `arguments`, its end waited for within
/// [`Timeout::Answer`].
fn hoard(arguments: &[&str]) -> Output {
    Run::new(TESTD)
        .args(std::iter::once("bus-hoard").chain(arguments.iter().copied()))
        .timeout(Timeout::Answer)
        .output()
        .unwrap_or_else(|error| panic!("bus-hoard: {}", atomos_error::said(&error)))
}

/// What the verb said, received and admitted, where it ended well.
fn hoarded(bus: &DbusDaemon) -> (usize, usize) {
    let out = hoard(&[bus.address(), &SENT.to_string(), "8"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let number = |prefix: &str, of: &str| -> usize {
        let line = text
            .lines()
            .find_map(|line| line.strip_prefix(prefix))
            .unwrap_or_else(|| panic!("a line {prefix:?}: {text}"));
        let (number, rest) = line.split_once(' ').expect("a number and its whole");
        assert_eq!(rest, of, "{text}");
        number.parse().expect("a number")
    };
    (
        number("received ", &format!("of {SENT}")),
        number("admitted ", "of 8"),
    )
}

/// Requirement: on a bus with limits, the hoarder is kept no more than its
/// queue's limit, the socket's buffer and one message, another connection
/// is served meanwhile, and the account's connections end at its limit.
/// Technique: the limits of `LIMITS`, against what the sender sends, eight
/// times the queue. Oracle: dbus-daemon(1)'s `max_outgoing_bytes` and
/// `max_connections_per_user`.
#[test]
fn a_bus_with_limits_keeps_a_hoarder_its_queue_and_admits_the_account_s_connections() {
    let bus = DbusDaemon::system("bus-hoard-bounded", Some(LIMITS));
    let (received, admitted) = hoarded(&bus);
    assert!(
        (1..=2 << 20).contains(&received),
        "the bus kept {received} bytes"
    );
    assert_eq!(admitted, 8);
}

/// Requirement: on a bus that reads no more of a connection than it
/// keeps for another, the sender is held back rather than refused, and the
/// hoarder is still kept no more than its queue's limit, the socket's
/// buffer and one message. Technique: the image's pairing of the two
/// limits, 1 MiB each. Oracle: dbus-daemon(1)'s `max_incoming_bytes`,
/// which counts what a connection sent while the bus keeps it.
#[test]
fn a_bus_that_holds_the_sender_back_keeps_the_hoarder_its_queue() {
    let bus = DbusDaemon::system("bus-hoard-held-back", Some(HOLDING_BACK));
    let (received, admitted) = hoarded(&bus);
    assert!(
        (1..=2 << 20).contains(&received),
        "the bus kept {received} bytes"
    );
    assert_eq!(admitted, 8);
}

/// Requirement: on a bus without limits of its own the hoarder is kept
/// everything, and one connection more than told is admitted: what the
/// claim's breaker shows. Technique: the same verb on dbus-daemon's own
/// defaults (127 MiB, 256 connections). Oracle: dbus-daemon(1).
#[test]
fn a_bus_without_limits_keeps_a_hoarder_everything_and_admits_more() {
    let bus = DbusDaemon::system("bus-hoard-unbounded", None);
    assert_eq!(hoarded(&bus), (SENT, 9));
}

/// Requirement: the verb is refused what it is not told whole, and fails
/// at a bus it cannot reach, saying why. Technique: error guessing -- no
/// arguments, and an address where nothing listens. Oracle: the usage
/// line and exit status 1.
#[test]
fn the_verb_fails_untold_and_at_a_bus_it_cannot_reach() {
    let untold = hoard(&[]);
    assert_eq!(untold.status.code(), Some(1), "{untold:?}");
    assert!(
        String::from_utf8_lossy(&untold.stderr).contains("usage: bus-hoard"),
        "{untold:?}"
    );
    let unreached = hoard(&["unix:path=/nonexistent/bus", "1048576", "8"]);
    assert_eq!(unreached.status.code(), Some(1), "{unreached:?}");
    assert!(
        String::from_utf8_lossy(&unreached.stderr).contains("bus-hoard: connecting: "),
        "{unreached:?}"
    );
}

// SPDX-License-Identifier: Apache-2.0

//! The clock asked as the updater asks it (`atomos_update::clock::asked`):
//! the time service's interface served by its own server
//! (`atomos_time_interface::serving`) where the machine keeps it, under a
//! test's root, and each answer it can end a wait with taken as the
//! judgements take it -- a clock synchronised as set, with today; nothing
//! able to set it, or not yet, as not set; no service as why not known
//! (technique: state transitions of the service's standing over the wait,
//! a change told on one watch after an unset answer; oracle: decisions 0078,
//! 0098 and 0207 and the owner's D-20261224-1329-4).

use std::os::unix::net::UnixListener;
use std::path::Path;
use std::time::{Duration, SystemTime};

use atomos_testkit::timeout::Timeout;
use atomos_time_interface::server::Product;
use atomos_time_interface::serving::Serving;
use atomos_time_interface::{Standing, Synchronisation};
use atomos_update::clock::{asked, interface};
use atomos_update::floor::Clock;
use atomos_vault::administrator::Day;

/// The time service's interface served under `root` where the machine
/// keeps it, saying `said` until the test publishes another.
fn served_under(root: &Path, said: Synchronisation) -> Serving {
    let at = interface(root);
    std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
    Serving::started(
        UnixListener::bind(&at).expect("bound"),
        Product {
            name: "a test",
            version: "0",
        },
        said,
        Box::new(drop),
    )
    .expect("served")
}

/// A synchronisation in `standing`.
fn standing(standing: Standing) -> Synchronisation {
    Synchronisation {
        standing,
        ..Synchronisation::default()
    }
}

/// Whether `clock` is set with today -- the day before it was asked, or
/// the day after where midnight passed while it was.
fn set_today(clock: &Clock, before: Day) -> bool {
    let after = Day::of(SystemTime::now());
    matches!(clock, Clock::Synchronised(day) if *day == before || *day == after)
}

/// Requirement: D-20261224-1329-4 and decision 0207 -- the updater learns
/// whether the clock is set from the time service's interface at its place
/// under the root, and from nothing else: where no service answers there,
/// it is not known, and said so with the place.
#[test]
fn no_service_at_its_place_is_no_answer_and_said_where() {
    let root = tempfile::tempdir().expect("a directory");
    let why = atomos_error::said(&asked(root.path(), Duration::ZERO).expect_err("no service"));
    assert!(
        why.contains(&format!(
            "the time service at {} would not say how the clock stands: ",
            interface(root.path()).display()
        )),
        "{why}"
    );
}

/// Verifies: REQ-UPDATE-230. Technique: scenario. Oracle: specification
/// (decision 0207: the time service's interface at its one socket).
///
/// On a machine, the root `/`, the place asked is the interface's one
/// socket ([`atomos_time_interface::SOCKET`]); whatever this host runs, a
/// question given no time ends at once or within the first answer's bound,
/// and where it cannot say how the clock stands it names that socket --
/// never another place, never a clock taken for set.
#[test]
fn the_machine_s_clock_is_asked_of_the_time_service_at_its_socket() {
    assert_eq!(
        interface(Path::new("/")),
        Path::new(atomos_time_interface::SOCKET)
    );
    if let Err(error) = asked(Path::new("/"), Duration::ZERO) {
        let why = atomos_error::said(&error);
        assert!(
            why.starts_with(&format!(
                "the time service at {} ",
                atomos_time_interface::SOCKET
            )),
            "{why}"
        );
    }
}

/// Requirement: decisions 0078 and 0098 -- a clock the service says is
/// synchronised is set, and judged by today; one it says nothing can set
/// ends the wait at once as not set, however long it might have lasted;
/// one unset or in holdover is not set when the wait ends.
#[test]
fn each_standing_the_service_ends_a_wait_in_is_judged_as_decided() {
    let root = tempfile::tempdir().expect("a directory");
    let serving = served_under(root.path(), standing(Standing::Synchronised));
    let before = Day::of(SystemTime::now());
    let clock = asked(root.path(), Duration::ZERO).expect("answered");
    assert!(set_today(&clock, before), "{clock:?}");
    for not_set in [Standing::Unset, Standing::Holdover] {
        serving.publish(standing(not_set.clone()));
        assert_eq!(
            asked(root.path(), Duration::ZERO).expect("answered"),
            Clock::Unsynchronised,
            "{not_set:?}"
        );
    }
    serving.publish(standing(Standing::Unsettable {
        reason: "no server to ask, and no hypervisor's clock".to_owned(),
    }));
    // A wait of a quarter of an hour, ended by the service's first answer:
    // the test's own bound, far shorter, holds it to that.
    let (sent, answer) = std::sync::mpsc::channel();
    let at = root.path().to_owned();
    std::thread::spawn(move || {
        let _ = sent.send(asked(&at, Timeout::Scenario.duration()));
    });
    assert_eq!(
        atomos_testkit::waited::received(&answer, Timeout::Answer)
            .expect("answered at once")
            .expect("the service answered"),
        Clock::Unsynchronised
    );
    drop(serving);
}

/// Requirement: decision 0207 and the brief's "waits on `Watch` itself" --
/// a wait begun while the service says the clock is not set goes on past
/// that first answer, and ends set when the service then says it is
/// synchronised, told to the watching updater, with no loop of its own.
/// Technique: state transition, unset then synchronised, in that order on
/// one watch -- a service of the test's that sends the second only after
/// the first, so that a wait given no time, which ends at the first, fails
/// here. Oracle: the varlink specification's `more` replies, each its
/// message ended by a NUL.
#[test]
fn a_wait_goes_on_past_an_unset_answer_and_ends_set_at_the_change() {
    use std::io::{Read as _, Write as _};
    let root = tempfile::tempdir().expect("a directory");
    let at = interface(root.path());
    std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
    let listener = UnixListener::bind(&at).expect("bound");
    let service = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("asked");
        let mut byte = [0_u8; 1];
        loop {
            stream.read_exact(&mut byte).expect("a call");
            if byte[0] == 0 {
                break;
            }
        }
        for said in [Standing::Unset, Standing::Synchronised] {
            let mut sent = standing(said).reply(true).json();
            sent.push(0);
            stream.write_all(&sent).expect("answered");
        }
        // Kept open until the updater has read both.
        let _ = stream.read(&mut byte);
    });
    let before = Day::of(SystemTime::now());
    let clock = asked(root.path(), Timeout::Start.duration()).expect("the service answered");
    assert!(set_today(&clock, before), "{clock:?}");
    service.join().expect("served");
}

/// Requirement: decision 0207 -- a time service that takes the question
/// and never answers it is no answer: whether the clock is set is not
/// known, said with the place and the span, once its first answer was
/// waited for as long as every caller waits for one
/// (`atomos_time_interface::client::ANSWERED_WITHIN`) -- never an endless
/// wait, never a clock taken as set. Technique: fault injection, a service
/// of the test's that reads the call and says nothing. Oracle: the client's
/// bound on a first answer.
#[test]
fn a_service_that_never_answers_is_not_known_within_the_first_answer_s_bound() {
    use std::io::Read as _;
    let root = tempfile::tempdir().expect("a directory");
    let at = interface(root.path());
    std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
    let listener = UnixListener::bind(&at).expect("bound");
    let (ended, end) = std::sync::mpsc::channel::<()>();
    let service = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("asked");
        let mut byte = [0_u8; 1];
        loop {
            stream.read_exact(&mut byte).expect("a call");
            if byte[0] == 0 {
                break;
            }
        }
        // Silent, the connection held open, until the test is done.
        let _ = end.recv();
    });
    let (sent, answer) = std::sync::mpsc::channel();
    let asking = root.path().to_owned();
    std::thread::spawn(move || {
        let _ = sent.send(asked(&asking, Duration::ZERO));
    });
    let why = atomos_testkit::waited::received(&answer, Timeout::Answer)
        .expect("an answer within the first answer's bound")
        .expect_err("not known");
    let said = atomos_error::said(&why);
    assert!(
        said.contains(&format!(
            "the time service at {} did not answer within {} s whether the clock is set",
            at.display(),
            atomos_time_interface::client::ANSWERED_WITHIN.as_secs()
        )),
        "{said}"
    );
    drop(ended);
    service.join().expect("served");
}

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
/// keeps it, saying `said`.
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
    let root = atomos_testkit::shallow::directory("update-clock").expect("a directory");
    let why = atomos_error::said(&asked(root.path(), Duration::ZERO).expect_err("no service"));
    assert!(
        why.contains(&format!(
            "the time service at {} would not say how the clock stands: ",
            interface(root.path()).display()
        )),
        "{why}"
    );
}

/// Requirement: decisions 0078 and 0098 -- a clock the service says is
/// synchronised is set, and judged by today; one it says nothing can set
/// ends the wait at once as not set, however long it might have lasted;
/// one unset or in holdover is not set when the wait ends.
#[test]
fn each_standing_the_service_ends_a_wait_in_is_judged_as_decided() {
    let root = atomos_testkit::shallow::directory("update-clock").expect("a directory");
    let serving = served_under(root.path(), standing(Standing::Synchronised));
    let before = Day::of(SystemTime::now());
    let clock = asked(root.path(), Duration::ZERO).expect("answered");
    assert!(set_today(&clock, before), "{clock:?}");
    // Each served from its start, not published to a service that runs: a
    // publication reaches the service's thread as it gets to it, and a
    // question asked at once may be answered before.
    for not_set in [Standing::Unset, Standing::Holdover] {
        let own = atomos_testkit::shallow::directory("update-clock").expect("a directory");
        let _served = served_under(own.path(), standing(not_set.clone()));
        assert_eq!(
            asked(own.path(), Duration::ZERO).expect("answered"),
            Clock::Unsynchronised,
            "{not_set:?}"
        );
    }
    drop(serving);
    let unsettable = atomos_testkit::shallow::directory("update-clock").expect("a directory");
    let serving = served_under(
        unsettable.path(),
        standing(Standing::Unsettable {
            reason: "no server to ask, and no hypervisor's clock".to_owned(),
        }),
    );
    // A wait of a quarter of an hour, ended by the service's first answer:
    // the test's own bound, far shorter, holds it to that.
    let (sent, answer) = std::sync::mpsc::channel();
    let at = unsettable.path().to_owned();
    std::thread::spawn(move || {
        let _ = sent.send(asked(&at, Timeout::Scenario.duration()));
    });
    assert_eq!(
        answer
            .recv_timeout(Timeout::Answer.duration())
            .expect("answered at once")
            .expect("the service answered"),
        Clock::Unsynchronised
    );
    drop(serving);
}

/// Requirement: decision 0207 and the brief's "waits on `Watch` itself" --
/// a wait begun while the service says the clock is not set goes on past
/// that answer, and ends set when the service then says it is
/// synchronised, told to the watching updater, with no loop of its own.
/// Technique: state transition, unset then synchronised, published by the
/// interface's own server while the updater waits, as the time service's
/// own waiter is asked (`atomos-time`'s tests). Oracle: decision 0207 --
/// `Watch` tells each change, and only `synchronised` ends the wait well.
#[test]
fn a_wait_goes_on_past_an_unset_answer_and_ends_set_at_the_change() {
    let root = atomos_testkit::shallow::directory("update-clock").expect("a directory");
    let serving = served_under(root.path(), standing(Standing::Unset));
    let before = Day::of(SystemTime::now());
    let clock = std::thread::scope(|scope| {
        let asking = scope.spawn(|| asked(root.path(), Timeout::Start.duration()));
        serving.publish(standing(Standing::Synchronised));
        asking.join().expect("asked")
    })
    .expect("the service answered");
    drop(serving);
    assert!(set_today(&clock, before), "{clock:?}");
}

/// Verifies: REQ-UPDATE-230. Technique: fault-injection. Oracle:
/// specification (decision 0078 as amended 2026-12-26, decision 0207) --
/// where the time service's socket is not there, the updater's asking
/// waits for it as for the clock, within its time: with none left, no
/// answer, the socket named with its cause -- never a clock taken for set
/// -- and with time left, the service asked once it comes.
#[test]
fn a_service_not_there_yet_is_waited_for_within_the_time() {
    let root = atomos_testkit::shallow::directory("update-clock").expect("a directory");
    let at = interface(root.path());
    std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
    let why = atomos_error::said(&asked(root.path(), Duration::ZERO).expect_err("not there"));
    assert!(
        why.starts_with(&format!(
            "the time service at {} would not say how the clock stands: ",
            at.display()
        )),
        "{why}"
    );
    let before = Day::of(SystemTime::now());
    let clock = std::thread::scope(|scope| {
        let asking = scope.spawn(|| asked(root.path(), Timeout::Answer.duration()));
        let serving = served_under(root.path(), standing(Standing::Synchronised));
        let clock = asking.join().expect("asked");
        drop(serving);
        clock
    })
    .expect("answered once it came");
    assert!(set_today(&clock, before), "{clock:?}");
}

/// Verifies: REQ-UPDATE-230. Technique: scenario. Oracle: specification
/// (decision 0207: the time service's interface at its one socket) -- the
/// asking a machine's updater makes, under the root `/` and given no time,
/// is of the machine's own socket: whatever this host runs, it ends at once
/// or within the first answer's bound, and where it gets no answer it names
/// that socket, never another place, never a clock taken for set.
#[test]
fn on_a_machine_the_service_is_asked_at_its_own_socket() {
    let root = Path::new("/");
    assert_eq!(
        interface(root),
        Path::new(atomos_time_interface::SOCKET),
        "the machine's socket"
    );
    if let Err(error) = asked(root, Duration::ZERO) {
        let why = atomos_error::said(&error);
        assert!(
            why.starts_with(&format!(
                "the time service at {} would not say how the clock stands: ",
                atomos_time_interface::SOCKET
            )),
            "{why}"
        );
    }
}

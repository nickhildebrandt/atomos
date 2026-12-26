// SPDX-License-Identifier: Apache-2.0

//! Presence from logind to the service through the relay (roadmap M4.176;
//! decision 0310, "The unit"): logind played on a test's own system bus,
//! the relay hearing it, the service hearing the relay on its socket --
//! each on a thread of the test's, the service deciding a machine's USB
//! bus laid in the test's directory. The oracles are decision 0310's table
//! read from the kernel's switches, and the service's own account of who
//! counts as present.

mod common;

use std::io::Write as _;
use std::num::NonZeroU64;
use std::os::unix::net::UnixStream;
use std::sync::atomic::Ordering;
use std::sync::mpsc;

use atomos_hardware_admission_interface::relay::ACCOUNT;
use atomos_hotplug::presence::interface::{self, Told};
use atomos_hotplug::presence::logind::LOGIND;
use atomos_hotplug::presence::{Heard, Session};
use atomos_hotplug::program;
use atomos_hotplug::relay;
use atomos_syscall_process::replacement;
use atomos_testkit::bus::{Bus, Configuration};
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::Client;

use common::logind::{Logind, SESSION, Seat, hint, lock, sleep};
use common::run::{
    Asked, heard_now, heard_until, own, relaying, seated, serving, sessions, socket, switched,
};
use common::{Machine, STICK};

/// What the service says once a person counts as present.
const UNLOCKED: &str = "<6>atomos-hotplug: the machine is unlocked\n";

/// What the service says once nobody counts as present: at its first
/// round, and whenever the person stops counting as present.
const LOCKED: &str = "<6>atomos-hotplug: the machine is locked\n";

/// What the service says once the relay connected.
const CONNECTED: &str = "the relay is connected";

/// A test's system bus, `topic`'s, on which logind may be played.
fn bus(topic: &str) -> Bus {
    Bus::configured(topic, Configuration::system().owning(LOGIND))
}

/// The session's lock shown and taken away, as logind says it.
fn shown_and_taken_away(logind: &Logind, seat: &Seat) {
    seat.locked.store(true, Ordering::SeqCst);
    logind.send(hint(true));
    seat.locked.store(false, Ordering::SeqCst);
    logind.send(hint(false));
}

/// Verifies: REQ-PERIPHERAL-132, REQ-PERIPHERAL-2, REQ-PERIPHERAL-5, REQ-PERIPHERAL-16. Technique:
/// state transition -- unlocked, logind's `Lock`, its hint shown and taken away, logind's name let
/// go, its bus gone. Oracle: decision 0310's table: unlocked a new device works at once; a `Lock`
/// makes the machine locked at once, its hint shown then taken away unlocks it; once logind cannot
/// be heard the relay ends, and without a relay nobody is present.
#[test]
fn logind_s_presence_reaches_the_service_through_the_relay_and_its_end_locks() {
    let mut bus = bus("hotplug-relayed");
    let seat = Seat::unlocked();
    let logind = Logind::start(&bus, seat.clone());
    let machine = Machine::new();
    let (said, heard) = mpsc::channel();
    let mut run = serving(seated(&machine, Some(own(&machine))), said.clone());
    let relay = relaying(&machine, bus.address(), said);
    let mut journal = String::new();
    assert!(heard_until(&heard, &mut journal, UNLOCKED), "{journal}");
    machine.plug("1-2", STICK, false);
    run.announce();
    assert!(switched(&machine, "1-2", "1-2", "1"));
    run.announce();
    assert!(
        switched(&machine, "1-2", "1-2:1.0", "1"),
        "admitted at once"
    );
    logind.send(lock());
    let mut journal = String::new();
    assert!(heard_until(&heard, &mut journal, LOCKED), "{journal}");
    shown_and_taken_away(&logind, &seat);
    assert!(heard_until(&heard, &mut journal, UNLOCKED), "{journal}");
    // Nobody holds logind's name: the seat has no session.
    logind.stop();
    let mut journal = String::new();
    assert!(heard_until(&heard, &mut journal, LOCKED), "{journal}");
    bus.stop();
    assert!(
        heard_until(
            &heard,
            &mut journal,
            "<3>atomos-hotplug: logind cannot be heard, so the USB admission service counts \
             nobody present until the relay starts again"
        ),
        "{journal}"
    );
    assert_eq!(relay.thread.join().expect("ended"), relay::Ended::Failed);
    assert!(
        heard_until(
            &heard,
            &mut journal,
            "<4>atomos-hotplug: the relay is gone, so nobody counts as present until it tells \
             what logind says again"
        ),
        "{journal}"
    );
    machine.plug("1-3", STICK, false);
    run.announce();
    assert!(switched(&machine, "1-3", "1-3", "1"));
    run.announce();
    assert!(
        heard_until(
            &heard,
            &mut journal,
            "the USB 1-3:1.0 is held while the machine is locked"
        ),
        "{journal}"
    );
    assert_eq!(
        machine.switch("1-2", "1-2:1.0"),
        "1",
        "what runs keeps running"
    );
    run.end();
}

/// Verifies: REQ-PERIPHERAL-5, REQ-PERIPHERAL-11, REQ-PERIPHERAL-132. Technique: state transition --
/// the service ended and started again while the relay runs on, unlocked, then after a lock.
/// Oracle: the coordinator's ruling on decision 0310's question 3 (a): a restart changes nothing --
/// the relay tells the service again once its socket is made, and the latch is the service's,
/// kept in its runtime directory, so a lock heard before the restart holds after it.
#[test]
fn a_service_started_again_is_told_again_and_keeps_its_latch() {
    let bus = bus("hotplug-again");
    let seat = Seat::unlocked();
    let logind = Logind::start(&bus, seat.clone());
    let machine = Machine::new();
    let places = seated(&machine, Some(own(&machine)));
    let (said, heard) = mpsc::channel();
    let run = serving(places.clone(), said.clone());
    let relay = relaying(&machine, bus.address(), said.clone());
    let mut journal = String::new();
    assert!(heard_until(&heard, &mut journal, UNLOCKED), "{journal}");
    run.end();
    let run = serving(places.clone(), said.clone());
    let mut journal = String::new();
    assert!(
        heard_until(&heard, &mut journal, UNLOCKED),
        "told again: {journal}"
    );
    // Each run says the machine locked until it is told: the lock's own
    // line is the one after this.
    let mut journal = String::new();
    logind.send(lock());
    assert!(heard_until(&heard, &mut journal, LOCKED), "{journal}");
    run.end();
    machine.plug("1-3", STICK, false);
    let mut run = serving(places, said);
    run.announce();
    let mut journal = String::new();
    assert!(
        heard_until(
            &heard,
            &mut journal,
            "the USB 1-3:1.0 is held while the machine is locked"
        ),
        "{journal}"
    );
    shown_and_taken_away(&logind, &seat);
    assert!(heard_until(&heard, &mut journal, UNLOCKED), "{journal}");
    assert_eq!(
        journal.matches(UNLOCKED).count(),
        1,
        "unlocked by its hint alone: {journal}"
    );
    machine.plug("1-4", STICK, false);
    run.announce();
    assert!(switched(&machine, "1-4", "1-4", "1"));
    run.announce();
    assert!(switched(&machine, "1-4", "1-4:1.0", "1"), "{journal}");
    journal.push_str(&heard_now(&heard));
    assert_eq!(
        machine.switch("1-3", "1-3:1.0"),
        "0",
        "it came while locked: {journal}"
    );
    run.end();
    assert_eq!(relay.stop(), relay::Ended::Stopped);
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-5, REQ-PERIPHERAL-132. Technique: state transition -- logind's `Lock`
/// while the service is not running. Oracle: decision 0310's latch: a `Lock` makes the session
/// absent until its hint is shown and taken away; the relay holds what logind said until the
/// service is told it, so a lock in that gap -- which decision 0310's threat model names -- holds
/// once the service is back, unlocked by the hint alone.
#[test]
fn a_lock_said_while_the_service_is_down_is_told_once_it_is_back() {
    let bus = bus("hotplug-gap");
    let seat = Seat::unlocked();
    let logind = Logind::start(&bus, seat.clone());
    let machine = Machine::new();
    let places = seated(&machine, Some(own(&machine)));
    let (said, heard) = mpsc::channel();
    let run = serving(places.clone(), said.clone());
    let relay = relaying(&machine, bus.address(), said.clone());
    let mut journal = String::new();
    assert!(heard_until(&heard, &mut journal, UNLOCKED), "{journal}");
    run.end();
    assert!(
        heard_until(
            &heard,
            &mut journal,
            "<4>atomos-hotplug: the USB admission service cannot be told logind's state, so it \
             counts nobody present until it can"
        ),
        "{journal}"
    );
    logind.send(lock());
    let mut run = serving(places, said);
    let mut journal = String::new();
    assert!(
        heard_until(
            &heard,
            &mut journal,
            "<6>atomos-hotplug: the USB admission service is told logind's state again"
        ),
        "{journal}"
    );
    machine.plug("1-2", STICK, false);
    run.announce();
    assert!(switched(&machine, "1-2", "1-2", "1"));
    run.announce();
    assert!(
        heard_until(
            &heard,
            &mut journal,
            "the USB 1-2:1.0 is held while the machine is locked"
        ),
        "{journal}"
    );
    shown_and_taken_away(&logind, &seat);
    assert!(heard_until(&heard, &mut journal, UNLOCKED), "{journal}");
    assert_eq!(
        (
            journal.matches(UNLOCKED).count(),
            journal.matches(LOCKED).count()
        ),
        (1, 1),
        "locked from its start, unlocked by the hint alone: {journal}"
    );
    run.end();
    assert_eq!(relay.stop(), relay::Ended::Stopped);
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-132, REQ-PERIPHERAL-5. Technique: state transition -- the relay stopped
/// and started again, unlocked, then after a lock. Oracle: decision 0310 and the M4.176 brief:
/// without a relay nobody is present, said; a relay started again tells the state in full, so the
/// state is right without a new event of logind's -- and the latch stays the service's, so a lock
/// heard before holds.
#[test]
fn a_relay_started_again_leaves_the_state_right_without_a_new_event() {
    let bus = bus("hotplug-relay-again");
    let seat = Seat::unlocked();
    let logind = Logind::start(&bus, seat.clone());
    let machine = Machine::new();
    let (said, heard) = mpsc::channel();
    let mut run = serving(seated(&machine, Some(own(&machine))), said.clone());
    let relay = relaying(&machine, bus.address(), said.clone());
    let mut journal = String::new();
    assert!(heard_until(&heard, &mut journal, UNLOCKED), "{journal}");
    let mut journal = String::new();
    assert_eq!(relay.stop(), relay::Ended::Stopped);
    assert!(
        heard_until(
            &heard,
            &mut journal,
            "<4>atomos-hotplug: the relay is gone, so nobody counts as present until it tells \
             what logind says again"
        ),
        "{journal}"
    );
    assert!(heard_until(&heard, &mut journal, LOCKED), "{journal}");
    let relay = relaying(&machine, bus.address(), said.clone());
    let mut journal = String::new();
    assert!(
        heard_until(&heard, &mut journal, UNLOCKED),
        "no new event: {journal}"
    );
    logind.send(lock());
    assert!(heard_until(&heard, &mut journal, LOCKED), "{journal}");
    assert_eq!(relay.stop(), relay::Ended::Stopped);
    let relay = relaying(&machine, bus.address(), said);
    let mut journal = String::new();
    assert!(heard_until(&heard, &mut journal, CONNECTED), "{journal}");
    machine.plug("1-2", STICK, false);
    run.announce();
    assert!(switched(&machine, "1-2", "1-2", "1"));
    run.announce();
    assert!(
        heard_until(
            &heard,
            &mut journal,
            "the USB 1-2:1.0 is held while the machine is locked"
        ),
        "{journal}"
    );
    shown_and_taken_away(&logind, &seat);
    assert!(heard_until(&heard, &mut journal, UNLOCKED), "{journal}");
    assert_eq!(
        journal.matches(UNLOCKED).count(),
        1,
        "unlocked by the hint alone: {journal}"
    );
    run.end();
    assert_eq!(relay.stop(), relay::Ended::Stopped);
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-17, REQ-PERIPHERAL-18, REQ-PERIPHERAL-132. Technique: state
/// transition -- unlocked, the sleep's unit's call, a stick plugged into the sleeping machine,
/// woken. Oracle: decision 0310, "Sleep waits for the round of the sleep", and the coordinator's
/// ruling of 2026-12-26 on the review's finding 1: the sleep's unit is answered only after the
/// round that counts the machine locked; a stick plugged in while it sleeps is held as the machine
/// wakes, whatever the service hears first, and after the unlock waits as come while locked.
#[test]
fn a_stick_plugged_into_the_sleeping_machine_is_held_after_it_wakes() {
    let bus = bus("hotplug-sleep");
    let seat = Seat::unlocked();
    let logind = Logind::start(&bus, seat.clone());
    let machine = Machine::new();
    let (said, heard) = mpsc::channel();
    let mut run = serving(seated(&machine, Some(own(&machine))), said.clone());
    let relay = relaying(&machine, bus.address(), said);
    let mut journal = String::new();
    assert!(heard_until(&heard, &mut journal, UNLOCKED), "{journal}");
    machine.plug("1-2", STICK, false);
    run.announce();
    assert!(switched(&machine, "1-2", "1-2", "1"));
    run.announce();
    assert!(switched(&machine, "1-2", "1-2:1.0", "1"));
    seat.sleeping.store(true, Ordering::SeqCst);
    logind.send(sleep(true));
    let mut asked = Vec::new();
    assert_eq!(
        atomos_hotplug::sleep::asked(&socket(&machine), Timeout::Answer.duration(), &mut asked),
        0,
        "{}",
        String::from_utf8_lossy(&asked)
    );
    assert_eq!(
        String::from_utf8_lossy(&asked),
        "<6>atomos-hotplug: the USB admission service decided every device for the sleep\n"
    );
    // Said before the answer: here already.
    journal.push_str(&heard_now(&heard));
    assert!(
        journal.rfind(LOCKED) > journal.rfind(UNLOCKED),
        "answered before the round of the sleep: {journal}"
    );
    // Plugged in while it sleeps, heard by the service as it wakes, before
    // anything of logind's.
    machine.plug("1-3", STICK, false);
    run.announce();
    assert!(switched(&machine, "1-3", "1-3", "1"));
    run.announce();
    assert!(
        heard_until(
            &heard,
            &mut journal,
            "the USB 1-3:1.0 is held while the machine is locked"
        ),
        "{journal}"
    );
    seat.sleeping.store(false, Ordering::SeqCst);
    logind.send(sleep(false));
    shown_and_taken_away(&logind, &seat);
    assert!(heard_until(&heard, &mut journal, UNLOCKED), "{journal}");
    run.announce();
    assert!(
        heard_until(
            &heard,
            &mut journal,
            "the USB 1-3:1.0 is held while the machine is unlocked: it came while the machine was \
             locked"
        ),
        "{journal}"
    );
    assert_eq!(machine.switch("1-3", "1-3:1.0"), "0", "{journal}");
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "1", "what was there");
    run.end();
    assert_eq!(relay.stop(), relay::Ended::Stopped);
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-17. Technique: fault injection -- a service that never answers, and
/// none at all. Oracle: the coordinator's ruling of 2026-12-26 on the review's finding 1: the
/// sleep's unit ends within its bound all the same, and says so; the service never keeps the
/// machine from sleeping.
#[test]
fn the_sleep_s_unit_ends_within_its_bound_and_says_so() {
    let machine = Machine::new();
    let path = socket(&machine);
    let mut asked = Vec::new();
    assert_eq!(
        atomos_hotplug::sleep::asked(&path, Timeout::Answer.duration(), &mut asked),
        1
    );
    let said = String::from_utf8_lossy(&asked);
    assert!(
        said.starts_with(
            "<4>atomos-hotplug: the machine sleeps without the USB admission service's round, so \
             a device plugged in while it sleeps may be decided by what was said before: its \
             socket cannot be reached: "
        ),
        "{said}"
    );
    std::fs::create_dir_all(path.parent().expect("its directory")).expect("the directory");
    let service = std::os::unix::net::UnixListener::bind(&path).expect("a played service");
    // Mute: nothing within no time at all.
    let mut asked = Vec::new();
    assert_eq!(
        atomos_hotplug::sleep::asked(&path, std::time::Duration::ZERO, &mut asked),
        1
    );
    let unasked = |why: &str| {
        format!(
            "<4>atomos-hotplug: the machine sleeps without the USB admission service's round, so \
             a device plugged in while it sleeps may be decided by what was said before: {why}\n"
        )
    };
    assert_eq!(
        String::from_utf8_lossy(&asked),
        unasked("it answered nothing within 0ns")
    );
    drop(service.accept().expect("the mute one's connection"));
    // Gone without an answer, and refusing the call.
    for (answer, why) in [
        (None, "it ended the connection without an answer"),
        (
            Some(&b"{\"error\":\"org.varlink.service.MethodNotFound\",\"parameters\":{}}\0"[..]),
            "it refused the call: org.varlink.service.MethodNotFound",
        ),
    ] {
        let played = std::thread::scope(|scope| {
            let played = scope.spawn(|| {
                let (mut stream, _) = service.accept().expect("the sleep's unit");
                // The call read whole first: what the unit wrote is in.
                let mut byte = [0_u8; 1];
                loop {
                    std::io::Read::read_exact(&mut stream, &mut byte).expect("its call");
                    if byte == [0] {
                        break;
                    }
                }
                if let Some(answer) = answer {
                    stream.write_all(answer).expect("answered");
                }
            });
            let mut asked = Vec::new();
            let status =
                atomos_hotplug::sleep::asked(&path, Timeout::Answer.duration(), &mut asked);
            played.join().expect("the played service");
            (status, asked)
        });
        assert_eq!(played.0, 1, "{why}");
        assert_eq!(String::from_utf8_lossy(&played.1), unasked(why));
    }
}

/// Verifies: REQ-PERIPHERAL-2, REQ-PERIPHERAL-132. Technique: state transition, both ways -- a
/// stick plugged while no relay tells the service anything, the relay then telling the session
/// unlocked, or locked by its hint. Oracle: the coordinator's ruling of 2026-12-26 on the review's
/// finding 2: what comes unheard is held, and the first state the relay tells judges it -- locked,
/// it counts as come while locked and waits for the person's answer; unlocked, it goes its
/// ordinary way.
#[test]
fn what_comes_while_no_relay_tells_is_judged_by_the_first_state_told() {
    for locked in [false, true] {
        let bus = bus("hotplug-unheard");
        let seat = Seat::unlocked();
        let logind = Logind::start(&bus, seat.clone());
        let machine = Machine::new();
        let (said, heard) = mpsc::channel();
        let mut run = serving(seated(&machine, Some(own(&machine))), said.clone());
        let relay = relaying(&machine, bus.address(), said.clone());
        let mut journal = String::new();
        assert!(heard_until(&heard, &mut journal, UNLOCKED), "{journal}");
        let mut journal = String::new();
        assert_eq!(relay.stop(), relay::Ended::Stopped);
        assert!(heard_until(&heard, &mut journal, LOCKED), "{journal}");
        // Locked while nobody hears logind: its hint says so, no signal.
        seat.locked.store(locked, Ordering::SeqCst);
        machine.plug("1-2", STICK, false);
        run.announce();
        assert!(switched(&machine, "1-2", "1-2", "1"));
        run.announce();
        assert!(
            heard_until(
                &heard,
                &mut journal,
                "the USB 1-2:1.0 is held while the machine is locked"
            ),
            "{locked}: {journal}"
        );
        // The relay before said it connected too: only what follows counts.
        let mut journal = String::new();
        let relay = relaying(&machine, bus.address(), said);
        assert!(heard_until(&heard, &mut journal, CONNECTED), "{journal}");
        if locked {
            seat.locked.store(false, Ordering::SeqCst);
            logind.send(hint(false));
        }
        assert!(heard_until(&heard, &mut journal, UNLOCKED), "{journal}");
        run.announce();
        if locked {
            assert!(
                heard_until(
                    &heard,
                    &mut journal,
                    "the USB 1-2:1.0 is held while the machine is unlocked: it came while the \
                     machine was locked"
                ),
                "{journal}"
            );
            assert_eq!(machine.switch("1-2", "1-2:1.0"), "0", "{journal}");
        } else {
            assert!(
                switched(&machine, "1-2", "1-2:1.0", "1"),
                "its ordinary way: {journal}"
            );
        }
        run.end();
        assert_eq!(relay.stop(), relay::Ended::Stopped);
        logind.stop();
    }
}

/// Verifies: REQ-PERIPHERAL-132, REQ-PERIPHERAL-16. Technique: state transition -- the relay started
/// before the service listens. Oracle: the M4.176 brief, item 2: the relay sends the full state
/// once it is connected, woken by the socket made in the directory it watches, never by a time.
#[test]
fn a_relay_started_before_the_service_tells_it_once_it_listens() {
    let bus = bus("hotplug-early");
    let logind = Logind::start(&bus, Seat::unlocked());
    let machine = Machine::new();
    let (said, heard) = mpsc::channel();
    let relay = relaying(&machine, bus.address(), said.clone());
    let mut journal = String::new();
    assert!(
        heard_until(
            &heard,
            &mut journal,
            "<4>atomos-hotplug: the USB admission service cannot be told logind's state"
        ),
        "{journal}"
    );
    let run = serving(seated(&machine, Some(own(&machine))), said);
    assert!(heard_until(&heard, &mut journal, UNLOCKED), "{journal}");
    run.end();
    assert_eq!(relay.stop(), relay::Ended::Stopped);
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-16, REQ-PERIPHERAL-132. Technique: state transition -- the seat's
/// active session opening, then active, its `State` changed by no signal. Oracle: systemd 257.13
/// and 263, whose logind names `State` in no `session_send_changed` and writes it in the
/// session's file by `session_save` (a file of its own beside it, renamed over it): a person who
/// logged in counts as present once logind writes the file, heard by the relay's watch of
/// logind's sessions' directory -- an event, never a time.
#[test]
fn a_session_that_stops_opening_is_heard_by_the_file_logind_writes() {
    let bus = bus("hotplug-opening");
    let seat = Seat::unlocked();
    seat.opening.store(true, Ordering::SeqCst);
    let logind = Logind::start(&bus, seat.clone());
    let machine = Machine::new();
    let (said, heard) = mpsc::channel();
    let run = serving(seated(&machine, Some(own(&machine))), said.clone());
    let relay = relaying(&machine, bus.address(), said);
    let mut journal = String::new();
    // Connected only once its watches are made.
    assert!(heard_until(&heard, &mut journal, CONNECTED), "{journal}");
    seat.opening.store(false, Ordering::SeqCst);
    let directory = sessions(&machine);
    std::fs::write(directory.join(".#c1Xyz"), "STATE=active\n").expect("written");
    let (written, named) = (directory.join(".#c1Xyz"), directory.join("c1"));
    replacement::moved(
        replacement::Name::path(&written),
        replacement::Name::path(&named),
        replacement::Existing::Replaced,
    )
    .expect("moved");
    assert!(heard_until(&heard, &mut journal, UNLOCKED), "{journal}");
    run.end();
    assert_eq!(relay.stop(), relay::Ended::Stopped);
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-132. Technique: breaker -- a connection to the service's socket from an
/// account that is not the relay's. Oracle: the M4.176 brief, item 2: every connection is judged
/// by its peer's credentials, any other peer refused and said; nobody is present.
#[test]
fn a_connection_of_another_account_is_refused_and_said() {
    let bus = bus("hotplug-stranger");
    let logind = Logind::start(&bus, Seat::unlocked());
    let machine = Machine::new();
    let account = own(&machine);
    let (said, heard) = mpsc::channel();
    let mut run = serving(
        seated(&machine, Some(account.wrapping_add(1))),
        said.clone(),
    );
    let relay = relaying(&machine, bus.address(), said);
    let mut journal = String::new();
    assert!(
        heard_until(
            &heard,
            &mut journal,
            &format!(
                "<4>atomos-hotplug: a connection to the relay's socket is refused, 1 so far: the \
                 account {account} is not the relay's, {}",
                ACCOUNT
            )
        ),
        "{journal}"
    );
    machine.plug("1-2", STICK, false);
    run.announce();
    assert!(switched(&machine, "1-2", "1-2", "1"));
    run.announce();
    assert!(
        heard_until(
            &heard,
            &mut journal,
            "the USB 1-2:1.0 is held while the machine is locked"
        ),
        "{journal}"
    );
    assert!(!journal.contains(CONNECTED), "{journal}");
    assert!(!journal.contains(UNLOCKED), "{journal}");
    run.end();
    assert_eq!(relay.stop(), relay::Ended::Stopped);
    logind.stop();
}

/// What a relay played by the test tells of `seat`: its person's session
/// active and unlocked, and `heard`.
fn told(seat: &str, heard: Vec<Heard>) -> Told {
    Told {
        seat: seat.to_owned(),
        session: Some(Session {
            path: SESSION.to_owned(),
            class: "user".to_owned(),
            kind: "wayland".to_owned(),
            remote: false,
            state: "active".to_owned(),
            locked: false,
        }),
        sleeping: false,
        heard,
    }
}

/// Verifies: REQ-PERIPHERAL-2, REQ-PERIPHERAL-132. Technique: state transition against a played
/// relay -- a stick plugged while nothing is told, then the relay's first call read in one batch
/// with the next: its session locked, then unlocked; and unlocked in both. Oracle: the
/// coordinator's ruling of 2026-12-26 on the review's finding 2: the first call the relay makes
/// judges what came unheard, though a call read with it unlocks at once -- locked, the stick waits
/// as come while locked; unlocked, it goes its ordinary way.
#[test]
fn the_relay_s_first_call_judges_what_came_unheard_though_the_next_unlocks() {
    for first_locked in [true, false] {
        let machine = Machine::new();
        let (said, heard) = mpsc::channel();
        let mut run = serving(seated(&machine, Some(own(&machine))), said);
        machine.plug("1-2", STICK, false);
        run.announce();
        assert!(switched(&machine, "1-2", "1-2", "1"));
        run.announce();
        let mut journal = String::new();
        assert!(
            heard_until(
                &heard,
                &mut journal,
                "the USB 1-2:1.0 is held while the machine is locked"
            ),
            "{journal}"
        );
        let mut first = told("seat0", Vec::new());
        if let Some(session) = first.session.as_mut() {
            session.locked = first_locked;
        }
        let mut both = first.call().json();
        both.push(0);
        both.extend(told("seat0", Vec::new()).call().json());
        both.push(0);
        let mut relay = UnixStream::connect(socket(&machine)).expect("connected");
        relay.write_all(&both).expect("sent");
        assert!(
            heard_until(&heard, &mut journal, UNLOCKED),
            "{first_locked}: {journal}"
        );
        run.announce();
        if first_locked {
            assert!(
                heard_until(
                    &heard,
                    &mut journal,
                    "the USB 1-2:1.0 is held while the machine is unlocked: it came while the \
                     machine was locked"
                ),
                "{journal}"
            );
            assert_eq!(machine.switch("1-2", "1-2:1.0"), "0", "{journal}");
        } else {
            assert!(
                switched(&machine, "1-2", "1-2:1.0", "1"),
                "its ordinary way: {journal}"
            );
        }
        drop(relay);
        run.end();
    }
}

/// Verifies: REQ-PERIPHERAL-132, REQ-PERIPHERAL-5. Technique: partition of what a relay may tell --
/// another seat's state, its own, a loss of logind's signals, a reply where calls are answered.
/// Oracle: the interface's description and decision 0310: another seat is refused and said; a
/// call is answered once its round is done; a loss is said with how many, and latches; what is no
/// call ends the connection, said, and nobody is present.
#[test]
fn what_a_relay_tells_is_judged_and_said() {
    let machine = Machine::new();
    let (said, heard) = mpsc::channel();
    let run = serving(seated(&machine, Some(own(&machine))), said);
    let mut relay = Client::connect(&socket(&machine), interface::LONGEST).expect("connected");
    let within = Timeout::Answer.duration();
    let refused = relay
        .call(&told("seat1", Vec::new()).call(), Vec::new(), within)
        .expect("answered");
    assert_eq!(
        refused.reply.error.as_deref(),
        Some("org.varlink.service.InvalidParameter")
    );
    let answered = relay
        .call(&told("seat0", Vec::new()).call(), Vec::new(), within)
        .expect("answered");
    assert_eq!(answered.reply.error, None);
    // Answered once the round is done: said already.
    let mut journal = heard_now(&heard);
    assert!(journal.contains(UNLOCKED), "{journal}");
    assert!(
        journal.contains(
            "<3>atomos-hotplug: a call on the relay's socket is refused: \
             org.varlink.service.InvalidParameter"
        ),
        "{journal}"
    );
    let lost = told(
        "seat0",
        vec![Heard::Lost(NonZeroU64::new(3).expect("three"))],
    );
    let answered = relay
        .call(&lost.call(), Vec::new(), within)
        .expect("answered");
    assert_eq!(answered.reply.error, None);
    journal.push_str(&heard_now(&heard));
    assert!(
        journal.contains(&format!("<4>atomos-hotplug: {}", program::lost(3))),
        "{journal}"
    );
    assert!(
        journal.rfind(LOCKED) > journal.rfind(UNLOCKED),
        "latched: {journal}"
    );
    // A reply where the service answers calls: the connection let go.
    let mut stream = UnixStream::connect(socket(&machine)).expect("connected");
    stream.write_all(b"{\"parameters\":{}}\0").expect("sent");
    assert!(
        heard_until(
            &heard,
            &mut journal,
            "<4>atomos-hotplug: a connection of the relay's account is let go: it answered where it \
             only calls"
        ),
        "{journal}"
    );
    run.end();
}

/// Verifies: REQ-PERIPHERAL-132. Technique: fault injection -- the relay started where its stop
/// cannot be made, where the system bus cannot be reached, and where logind's sessions cannot be
/// watched. Oracle: the relay's description: it ends with 1, or as failed, and says why.
#[test]
fn a_relay_that_cannot_start_says_why_and_fails() {
    let machine = Machine::new();
    let mut journal = Vec::new();
    let status = relay::started(
        "seat0",
        machine.directory.path(),
        || {
            Err::<Asked, _>(program::Unstarted::Stop(
                atomos_syscall_process::Errno::NOSYS,
            ))
        },
        &mut journal,
    );
    assert_eq!(status, 1);
    let journal = String::from_utf8(journal).expect("text");
    assert!(
        journal.starts_with("<3>atomos-hotplug: systemd's stop could not be made readable"),
        "{journal}"
    );
    let (_ask, stop) = UnixStream::pair().expect("a pair");
    let mut journal = Vec::new();
    let status = relay::started(
        "seat0",
        machine.directory.path(),
        || Ok(Asked(stop)),
        &mut journal,
    );
    assert_eq!(status, 1);
    let journal = String::from_utf8(journal).expect("text");
    assert!(
        journal.starts_with(
            "<3>atomos-hotplug: the system bus cannot be reached, so the USB admission service \
             counts nobody present until the relay starts again: "
        ),
        "{journal}"
    );
    let bus = bus("hotplug-unwatched");
    let unwatched = machine.directory.path().join("no sessions");
    let places = relay::Places {
        bus: bus.address().to_owned(),
        sessions: unwatched.clone(),
        socket: socket(&machine),
    };
    let (_ask, stop) = UnixStream::pair().expect("a pair");
    let mut journal = Vec::new();
    assert_eq!(
        relay::relay(&places, "seat0", &Asked(stop), &mut journal),
        relay::Ended::Failed
    );
    let journal = String::from_utf8(journal).expect("text");
    assert!(
        journal.starts_with(&format!(
            "<3>atomos-hotplug: the USB admission service counts nobody present until the \
             relay starts again: {} cannot be watched: ",
            unwatched.display()
        )),
        "{journal}"
    );
}

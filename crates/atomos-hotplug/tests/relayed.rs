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
    Asked, heard_now, heard_until, own_group, relaying, seated, serving, sessions, socket, switched,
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
    let mut run = serving(seated(&machine, Some(own_group())), said.clone());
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
    let places = seated(&machine, Some(own_group()));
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
    let places = seated(&machine, Some(own_group()));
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
    let mut run = serving(seated(&machine, Some(own_group())), said.clone());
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
    let mut run = serving(seated(&machine, Some(own_group())), said.clone());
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
        // A call where an answer is awaited.
        (
            Some(&b"{\"method\":\"org.example.Call\"}\0"[..]),
            "its connection failed: a call came where none is answered",
        ),
        // Part of an answer, read before its end, and then the end.
        (
            Some(&b"{\"parameters\":"[..]),
            "its connection failed: the peer ended the connection in the middle of a message",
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

/// The relay's connection to the played `service`, within the test's
/// patience.
fn relay_at(service: &std::os::unix::net::UnixListener) -> UnixStream {
    assert!(
        atomos_testkit::peers::readable(service, Timeout::Answer),
        "the relay connects"
    );
    service.accept().expect("the relay").0
}

/// One byte of `stream`, or none at its end, within the test's patience.
fn byte_of(stream: &mut UnixStream) -> Option<u8> {
    assert!(
        atomos_testkit::peers::readable(stream, Timeout::Answer),
        "the relay writes or ends"
    );
    let mut byte = [0_u8; 1];
    let read = std::io::Read::read(stream, &mut byte).expect("read");
    (read == 1).then_some(byte[0])
}

/// What `stream` sends until its end, within the test's patience: the
/// relay let the connection go.
fn ended(stream: &mut UnixStream) {
    while byte_of(stream).is_some() {}
}

/// One message read whole from `stream`, its NUL not kept, within the
/// test's patience.
fn message_of(stream: &mut UnixStream) -> Vec<u8> {
    let mut message = Vec::new();
    loop {
        match byte_of(stream).expect("a message") {
            0 => return message,
            byte => message.push(byte),
        }
    }
}

/// Verifies: REQ-PERIPHERAL-132, REQ-PERIPHERAL-5. Technique: fault injection against a played
/// service -- it refuses what the relay told, answers a call the relay did not make, and, reached
/// again, calls where it answers. Oracle: the relay's description: a refusal is said; a service
/// that answers what was not asked or calls is no longer told, said; reached again it is told
/// again, said; the relay goes on, and stops when asked.
#[test]
fn a_service_that_answers_wrongly_is_no_longer_told_and_said() {
    let bus = bus("hotplug-wrong");
    let logind = Logind::start(&bus, Seat::unlocked());
    let machine = Machine::new();
    let path = socket(&machine);
    std::fs::create_dir_all(path.parent().expect("its directory")).expect("the directory");
    let service = std::os::unix::net::UnixListener::bind(&path).expect("a played service");
    let (said, heard) = mpsc::channel();
    let relay = relaying(&machine, bus.address(), said);
    let mut stream = relay_at(&service);
    let call = String::from_utf8(message_of(&mut stream)).expect("text");
    assert!(call.contains(interface::TELL), "{call}");
    stream
        .write_all(
            b"{\"error\":\"org.varlink.service.InvalidParameter\",\"parameters\":{\"parameter\":\
              \"seat\"}}\0",
        )
        .expect("refused");
    let mut journal = String::new();
    assert!(
        heard_until(
            &heard,
            &mut journal,
            "<3>atomos-hotplug: the USB admission service refused what logind said: \
             org.varlink.service.InvalidParameter\n"
        ),
        "{journal}"
    );
    stream
        .write_all(b"{\"parameters\":{}}\0")
        .expect("answered what was not asked");
    let untold = "<4>atomos-hotplug: the USB admission service cannot be told logind's state, so \
                  it counts nobody present until it can: ";
    assert!(
        heard_until(
            &heard,
            &mut journal,
            &format!("{untold}it answered a call the relay did not make\n")
        ),
        "{journal}"
    );
    // Let go: its end read.
    ended(&mut stream);
    // Made again, as a service started again makes it -- bound beside its
    // name and moved over it, listening once it is there: the relay
    // reaches it, and is called where it calls.
    drop(service);
    let binding = path.with_extension("binding");
    let service = std::os::unix::net::UnixListener::bind(&binding).expect("made again");
    replacement::moved(
        replacement::Name::path(&binding),
        replacement::Name::path(&path),
        replacement::Existing::Replaced,
    )
    .expect("moved over the one before");
    let mut stream = relay_at(&service);
    let call = String::from_utf8(message_of(&mut stream)).expect("text");
    assert!(call.contains(interface::TELL), "{call}");
    stream
        .write_all(b"{\"method\":\"org.example.Call\"}\0")
        .expect("called");
    ended(&mut stream);
    for line in [
        "<6>atomos-hotplug: the USB admission service is told logind's state again\n".to_owned(),
        format!("{untold}a call came where none is answered\n"),
    ] {
        assert!(heard_until(&heard, &mut journal, &line), "{journal}");
    }
    assert_eq!(relay.stop(), relay::Ended::Stopped);
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-132, REQ-PERIPHERAL-17, decision 0310 ("The unit": the relay and the
/// sleep's unit are subcommands of the service's one program). Technique: the program started by
/// its words on a machine's root -- `relay --seat seat0` asked to stop, `sleep` with no service
/// there. Oracle: their exit statuses as the relay's and the sleep's descriptions give them: 0
/// where the relay was asked to stop, 1 where the sleep found no service, said.
#[test]
fn the_program_started_as_relay_or_sleep_runs_each_below_the_root() {
    let bus = bus("hotplug-started");
    let logind = Logind::start(&bus, Seat::unlocked());
    let machine = Machine::new();
    let root = machine.directory.path();
    let run = root.join("run");
    std::fs::create_dir_all(run.join("dbus")).expect("the bus's directory");
    std::os::unix::fs::symlink(bus.path(), run.join("dbus/system_bus_socket"))
        .expect("the system bus's socket");
    std::fs::create_dir_all(run.join("systemd/sessions")).expect("logind's sessions");
    std::fs::create_dir_all(run.join(interface::DIRECTORY)).expect("the socket's directory");
    let started = |words: &[&str]| {
        let (mut ask, stop) = UnixStream::pair().expect("a pair");
        ask.write_all(b"s").expect("asked");
        let mut journal = Vec::new();
        let status = program::started(
            words,
            root,
            || Ok(Asked(stop)),
            || {
                Err::<common::run::Told, _>(program::Unstarted::Stop(
                    atomos_syscall_process::Errno::NOSYS,
                ))
            },
            None,
            &mut journal,
        );
        (status, String::from_utf8(journal).expect("text"))
    };
    let (status, said) = started(&["relay", "--seat", "seat0"]);
    assert_eq!(status, 0, "{said}");
    assert!(
        said.starts_with(
            "<4>atomos-hotplug: the USB admission service cannot be told logind's state, so it \
             counts nobody present until it can: "
        ),
        "{said}"
    );
    let (status, said) = started(&["sleep"]);
    assert_eq!(status, 1, "{said}");
    assert!(
        said.starts_with(
            "<4>atomos-hotplug: the machine sleeps without the USB admission service's round, so \
             a device plugged in while it sleeps may be decided by what was said before: its \
             socket cannot be reached: "
        ),
        "{said}"
    );
    logind.stop();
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
        let mut run = serving(seated(&machine, Some(own_group())), said.clone());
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
    let run = serving(seated(&machine, Some(own_group())), said);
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
    let run = serving(seated(&machine, Some(own_group())), said.clone());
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

/// Verifies: REQ-PERIPHERAL-132. Technique: breaker -- a connection to the service's socket from a
/// process of another group than the relay's, the relay itself in this test. Oracle: decision 0310
/// ("The unit"; the coordinator's ruling of 2026-12-26 on train P): every connection is judged by
/// its peer's group, any other peer refused and said; nobody is present.
#[test]
fn a_connection_of_another_group_is_refused_and_said() {
    let bus = bus("hotplug-stranger");
    let logind = Logind::start(&bus, Seat::unlocked());
    let machine = Machine::new();
    let group = own_group();
    let (said, heard) = mpsc::channel();
    let mut run = serving(seated(&machine, Some(group.wrapping_add(1))), said.clone());
    let relay = relaying(&machine, bus.address(), said);
    let mut journal = String::new();
    assert!(
        heard_until(
            &heard,
            &mut journal,
            &format!(
                "<4>atomos-hotplug: a connection to the relay's socket is refused, 1 so far: the \
                 account {}, in the group {group}, is not in the relay's group, {}",
                atomos_syscall::process::geteuid().as_raw(),
                relay::ACCOUNT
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

/// Verifies: REQ-PERIPHERAL-132. Technique: boundary values of the refusals counted -- the first,
/// the second, the third and the fourth. Oracle: the service's description: a refusal is said at
/// each doubling of their count, so that a flood of strangers does not flood the journal.
#[test]
fn refusals_are_said_at_each_doubling_of_their_count() {
    let machine = Machine::new();
    let (said, heard) = mpsc::channel();
    let run = serving(seated(&machine, Some(own_group().wrapping_add(1))), said);
    let strangers: Vec<UnixStream> = (0..4)
        .map(|_| UnixStream::connect(socket(&machine)).expect("connected"))
        .collect();
    let mut journal = String::new();
    assert!(
        heard_until(&heard, &mut journal, "is refused, 4 so far: "),
        "{journal}"
    );
    let counted: Vec<&str> = journal
        .lines()
        .filter_map(|line| {
            line.strip_prefix("<4>atomos-hotplug: a connection to the relay's socket is refused, ")
        })
        .filter_map(|rest| rest.split_once(" so far: ").map(|(count, _)| count))
        .collect();
    assert_eq!(counted, ["1", "2", "4"], "{journal}");
    drop(strangers);
    run.end();
}

/// Verifies: REQ-PERIPHERAL-132. Technique: boundary values -- [`program::CALLERS`] connections of
/// the relay's group that tell nothing, and one more. Oracle: the service's description: at most
/// that many wait beside the relay's to be told; one more is let go and said, and the relay's
/// group still tells once one of them does.
#[test]
fn connections_of_the_relay_s_group_beyond_their_bound_are_let_go() {
    let machine = Machine::new();
    let (said, heard) = mpsc::channel();
    let run = serving(seated(&machine, Some(own_group())), said);
    let waiting: Vec<UnixStream> = (0..=program::CALLERS)
        .map(|_| UnixStream::connect(socket(&machine)).expect("connected"))
        .collect();
    let mut journal = String::new();
    assert!(
        heard_until(
            &heard,
            &mut journal,
            &format!(
                "<4>atomos-hotplug: a connection of the relay's group is let go: {} wait \
                 already to be told\n",
                program::CALLERS
            )
        ),
        "{journal}"
    );
    // One of those that wait tells, and is the relay.
    let mut call = told("seat0", Vec::new()).call().json();
    call.push(0);
    let mut first = waiting.first().expect("one waits");
    first.write_all(&call).expect("told");
    assert!(heard_until(&heard, &mut journal, UNLOCKED), "{journal}");
    drop(waiting);
    run.end();
}

/// Verifies: REQ-PERIPHERAL-132, REQ-PERIPHERAL-5. Technique: state transition against played
/// relays -- one that tells and then ends its connection; one whose call, which asks no answer,
/// and end come in one read. Oracle: decision 0310: the relay gone, nobody counts as present,
/// said; what it told before it went was heard.
#[test]
fn a_relay_that_tells_and_ends_is_heard_and_gone() {
    let machine = Machine::new();
    let (said, heard) = mpsc::channel();
    let socket = socket(&machine);
    let listener = program::Listener::bound(&socket).expect("bound");
    // Told and ended before the service reads anything: one read takes
    // both.
    let mut gone = UnixStream::connect(&socket).expect("connected");
    let mut once = told("seat0", Vec::new()).call();
    once.oneway = true;
    let mut bytes = once.json();
    bytes.push(0);
    gone.write_all(&bytes).expect("told");
    gone.shutdown(std::net::Shutdown::Write).expect("ended");
    let run = common::run::serving_on(seated(&machine, Some(own_group())), listener, said);
    let mut journal = String::new();
    let lost = "<4>atomos-hotplug: the relay is gone, so nobody counts as present until it tells \
                what logind says again: it ended its connection";
    assert!(heard_until(&heard, &mut journal, lost), "{journal}");
    assert!(journal.contains(CONNECTED), "{journal}");
    // Told, answered, and then ended.
    journal.clear();
    let mut relay = Client::connect(&socket, interface::LONGEST).expect("connected");
    let answered = relay
        .call(
            &told("seat0", Vec::new()).call(),
            Vec::new(),
            Timeout::Answer.duration(),
        )
        .expect("answered");
    assert_eq!(answered.reply.error, None);
    assert!(heard_until(&heard, &mut journal, UNLOCKED), "{journal}");
    journal.clear();
    drop(relay);
    assert!(heard_until(&heard, &mut journal, lost), "{journal}");
    assert!(heard_until(&heard, &mut journal, LOCKED), "{journal}");
    drop(gone);
    run.end();
}

/// Verifies: REQ-PERIPHERAL-132. Technique: fault injection -- a connection of the relay's group
/// that calls without end and reads none of its answers. Oracle: the service's description: what
/// waits to be sent is bounded by [`interface::LONGEST`]; a peer that reads nothing is let go and
/// said, and the service goes on.
#[test]
fn a_caller_that_reads_none_of_its_answers_is_let_go() {
    let machine = Machine::new();
    let (said, heard) = mpsc::channel();
    let run = serving(seated(&machine, Some(own_group())), said);
    let mut caller = UnixStream::connect(socket(&machine)).expect("connected");
    // Of another seat: refused, and each refusal answered.
    let mut call = told("seat1", Vec::new()).call().json();
    call.push(0);
    let let_go = "<4>atomos-hotplug: a connection of the relay's group is let go: it reads none of \
                  its answers";
    let refused = "<3>atomos-hotplug: a call on the relay's socket is refused: ";
    // Sent a batch at a time, each well within what the service reads
    // ahead, and the next once each of the batch was refused: until the
    // answers waiting pass their bound.
    let batch = call.repeat(BATCH);
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    let mut journal = String::new();
    let (mut sent, mut seen) = (0_usize, 0_usize);
    while !journal.contains(let_go) && caller.write_all(&batch).is_ok() {
        sent += BATCH;
        while seen < sent && !journal.contains(let_go) {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let line = heard
                .recv_timeout(left)
                .expect("a line within the test's patience");
            let line = String::from_utf8_lossy(&line);
            seen += usize::from(line.starts_with(refused));
            journal.push_str(&line);
        }
    }
    assert!(
        heard_until(&heard, &mut journal, let_go),
        "{sent} sent, {seen} refused, last: {:?}",
        journal.lines().last()
    );
    run.end();
}

/// How many calls a caller that reads none of its answers sends at once:
/// far fewer bytes than the service reads ahead of its answers.
const BATCH: usize = 256;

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
        let mut run = serving(seated(&machine, Some(own_group())), said);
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
/// another seat's state, its own, a loss of logind's signals, a reply where calls are answered, of
/// a caller and of the relay. Oracle: the interface's description and decision 0310: another seat
/// is refused and said; a call is answered once its round is done; a loss is said with how many,
/// and latches; what is no call ends the connection, said, and where it is the relay's, the relay
/// is gone and nobody is present.
#[test]
fn what_a_relay_tells_is_judged_and_said() {
    let machine = Machine::new();
    let (said, heard) = mpsc::channel();
    let run = serving(seated(&machine, Some(own_group())), said);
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
            "<4>atomos-hotplug: a connection of the relay's group is let go: it answered where it \
             only calls"
        ),
        "{journal}"
    );
    // Another connection tells and takes the relay's place; a reply of
    // that relay's then lets it go, and nobody is present.
    let mut taking = UnixStream::connect(socket(&machine)).expect("connected");
    let mut once = told("seat0", Vec::new()).call();
    once.oneway = true;
    let mut bytes = once.json();
    bytes.push(0);
    taking.write_all(&bytes).expect("told");
    journal.clear();
    assert!(heard_until(&heard, &mut journal, CONNECTED), "{journal}");
    taking.write_all(b"{\"parameters\":{}}\0").expect("sent");
    assert!(
        heard_until(
            &heard,
            &mut journal,
            "<4>atomos-hotplug: the relay is gone, so nobody counts as present until it tells \
             what logind says again: it answered where it only calls"
        ),
        "{journal}"
    );
    drop(relay);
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

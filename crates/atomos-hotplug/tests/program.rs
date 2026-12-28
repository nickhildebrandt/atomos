// SPDX-License-Identifier: Apache-2.0

//! What `atomos-hotplug` does run as a program, and its run driven by a
//! test (decision 0310): it says its version; it refuses words it does not
//! take; it decides what a machine started with before it says it is up;
//! a round follows every announcement; and with a seat whose bus cannot
//! be reached, nobody is present and it says so.

mod common;

use std::io::Write as _;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::sync::mpsc;

use atomos_hotplug::kernel;
use atomos_hotplug::program::{self, Announcements, Ended, Places, Stop};
use atomos_testkit::timeout::Timeout;

use common::{KEYBOARD, Machine, STICK};

/// Verifies: REQ-PERIPHERAL-19. Technique: partition. Oracle: specification.
/// The program's one argument every atomos program takes; decision 0068.
#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-hotplug"))
        .args(["--version"])
        .output()
        .expect("the program runs");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-hotplug"))
    );
}

/// Verifies: REQ-PERIPHERAL-19. Technique: partition. Oracle: specification.
/// Equivalence partitioning of the words it is given; its usage, said, and exit status 2.
#[test]
fn words_it_does_not_take_are_refused_with_its_usage() {
    for words in [&[][..], &["serve", "--seat"][..], &["close"][..]] {
        let out = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-hotplug"))
            .args(words)
            .output()
            .expect("the program runs");
        assert_eq!(out.status.code(), Some(2), "{words:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "<3>atomos-hotplug: it is run as `atomos-hotplug serve [--seat <seat>]` or `atomos-hotplug open`\n"
        );
    }
}

/// A test's announcements: a socket the test writes a byte to.
struct Told(UnixStream);

impl AsFd for Told {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Announcements for Told {
    /// A byte read is a round due; the test's end of the socket closed ends
    /// the run, as a socket the kernel no longer serves would.
    fn drained(&self) -> Result<bool, kernel::Error> {
        let mut byte = [0_u8; 1];
        // Woken by logind alone, nothing waits here: read without waiting.
        self.0.set_nonblocking(true).map_err(|_| closed())?;
        match std::io::Read::read(&mut &self.0, &mut byte) {
            Ok(0) => Err(closed()),
            // `n`: an announcement of a device of another bus.
            Ok(_) => Ok(byte != *b"n"),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
            Err(_) => Err(closed()),
        }
    }
}

/// A test's stop: a socket the test writes a byte to, asking the run to
/// end.
struct Asked(UnixStream);

impl AsFd for Asked {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Stop for Asked {
    fn asked(&self) -> bool {
        let mut byte = [0_u8; 1];
        std::io::Read::read(&mut &self.0, &mut byte).is_ok_and(|read| read == 1)
    }
}

/// The test's end of the socket closed, as the run is told it.
fn closed() -> kernel::Error {
    kernel::Error::Read(atomos_syscall_process::Errno::PIPE)
}

/// Reads `heard` into `journal` until it contains `wanted`, or a read
/// waits past an answer's bound: whether it does.
fn heard_until(heard: &mpsc::Receiver<Vec<u8>>, journal: &mut String, wanted: &str) -> bool {
    while !journal.contains(wanted) {
        match atomos_testkit::waited::received(heard, Timeout::Answer) {
            Ok(bytes) => journal.push_str(&String::from_utf8_lossy(&bytes)),
            Err(_) => return false,
        }
    }
    true
}

/// The places of `machine`, with a bus nobody listens on.
fn places(machine: &Machine) -> Places {
    Places {
        sys: machine.sys(),
        runtime: machine.runtime(),
        modules: machine.modules(),
        bus: atomos_testkit::bus::CLOSED.to_owned(),
    }
}

/// Waits until the interface `name` on `port` is switched to `wanted`.
fn switched(machine: &Machine, port: &str, name: &str, wanted: &str) -> bool {
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while std::time::Instant::now() < deadline {
        if machine.switch(port, name) == wanted {
            return true;
        }
        std::thread::yield_now();
    }
    false
}

/// Verifies: REQ-PERIPHERAL-1, REQ-PERIPHERAL-16. Technique: state-transition. Oracle: specification.
/// State transition of a run -- started, ready, a device announced; decision 0310: a machine with
/// no local session is locked at every moment, and a seat whose logind cannot be reached is too.
#[test]
fn a_run_decides_what_it_started_with_and_each_device_announced() {
    for seat in [None, Some("seat0")] {
        let machine = Machine::new();
        machine.plug("1-1", KEYBOARD, false);
        let (wake, told) = UnixStream::pair().expect("a pair");
        let (ready, readied) = mpsc::channel();
        let (said, heard) = mpsc::channel::<Vec<u8>>();
        let places = places(&machine);
        std::thread::spawn(move || {
            let mut journal = Journal(said);
            let (_ask, stop) = UnixStream::pair().expect("a pair");
            program::serve(
                &places,
                seat,
                &Told(told),
                &Asked(stop),
                None,
                &mut || ready.send(()).expect("told"),
                &mut journal,
            );
        });
        atomos_testkit::waited::received(&readied, Timeout::Answer).expect("ready");
        let mut wake = wake;
        // The keyboard configured at the start: its interface comes with the
        // next round.
        wake.write_all(b"x").expect("announced");
        assert!(switched(&machine, "1-1", "1-1:1.0", "1"), "{seat:?}");
        machine.plug("1-2", STICK, false);
        wake.write_all(b"x").expect("announced");
        assert!(switched(&machine, "1-2", "1-2", "1"));
        wake.write_all(b"x").expect("announced");
        let mut journal = String::new();
        assert!(
            heard_until(
                &heard,
                &mut journal,
                "the USB 1-2:1.0 is held while the machine is locked"
            ),
            "{journal}"
        );
        assert!(journal.contains("the machine is locked"), "{journal}");
        if seat.is_some() {
            assert!(journal.contains("<4>atomos-hotplug: logind cannot be reached, so nobody counts as present until it is"), "{journal}");
        }
        assert_eq!(machine.switch("1-2", "1-2:1.0"), "0");
        drop(wake);
    }
}

/// Verifies: REQ-PERIPHERAL-2, REQ-PERIPHERAL-16. Technique: state-transition. Oracle: specification.
/// State transition of a run on a seat -- logind heard and unlocked, then gone; decision 0310: an
/// unlocked machine admits at once; where logind cannot be heard, nobody is present.
#[test]
fn a_run_on_a_seat_admits_at_once_while_unlocked_and_nothing_once_logind_is_gone() {
    use atomos_testkit::bus::{Bus, Configuration};
    let bus = Bus::configured(
        "hotplug-run",
        Configuration::system().owning(atomos_hotplug::presence::logind::LOGIND),
    );
    let logind = common::logind::Logind::start(&bus, common::logind::Seat::unlocked());
    let machine = Machine::new();
    machine.plug("1-2", STICK, false);
    let (wake, told) = UnixStream::pair().expect("a pair");
    let (ready, readied) = mpsc::channel();
    let (said, heard) = mpsc::channel::<Vec<u8>>();
    let places = Places {
        bus: bus.address().to_owned(),
        ..places(&machine)
    };
    std::thread::spawn(move || {
        let mut journal = Journal(said);
        let (_ask, stop) = UnixStream::pair().expect("a pair");
        program::serve(
            &places,
            Some("seat0"),
            &Told(told),
            &Asked(stop),
            None,
            &mut || ready.send(()).expect("told"),
            &mut journal,
        );
    });
    atomos_testkit::waited::received(&readied, Timeout::Answer).expect("ready");
    let mut wake = wake;
    wake.write_all(b"x").expect("announced");
    assert!(
        switched(&machine, "1-2", "1-2:1.0", "1"),
        "admitted at once"
    );
    // A keyboard configured while unlocked; logind gone before its
    // interface is decided: the round that finds logind gone admits it as
    // a locked machine does, asking logind no more.
    machine.plug("1-4", KEYBOARD, false);
    wake.write_all(b"x").expect("announced");
    assert!(switched(&machine, "1-4", "1-4", "1"));
    logind.stop();
    machine.plug("1-3", STICK, false);
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    let mut journal = String::new();
    while std::time::Instant::now() < deadline && !journal.contains("logind cannot be heard") {
        wake.write_all(b"x").expect("announced");
        journal.extend(
            heard
                .try_iter()
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned()),
        );
        std::thread::yield_now();
    }
    assert!(journal.contains("<4>atomos-hotplug: logind cannot be heard, so nobody counts as present until it is again"), "{journal}");
    wake.write_all(b"x").expect("announced");
    assert!(switched(&machine, "1-3", "1-3", "1"));
    wake.write_all(b"x").expect("announced");
    assert!(
        heard_until(
            &heard,
            &mut journal,
            "the USB 1-3:1.0 is held while the machine is locked"
        ),
        "{journal}"
    );
    assert_eq!(machine.switch("1-3", "1-3:1.0"), "0");
    assert_eq!(machine.switch("1-4", "1-4:1.0"), "1");
    drop(wake);
}

/// A run of the service at `places` for `seat` on a thread, once it said
/// it is ready: the test's end of its announcements, its journal, and the
/// thread, which ends once that end is closed.
fn serving(
    places: Places,
    seat: Option<&'static str>,
) -> (
    UnixStream,
    mpsc::Receiver<Vec<u8>>,
    std::thread::JoinHandle<()>,
) {
    let (wake, told) = UnixStream::pair().expect("a pair");
    let (ready, readied) = mpsc::channel();
    let (said, heard) = mpsc::channel::<Vec<u8>>();
    let thread = std::thread::spawn(move || {
        let mut journal = Journal(said);
        let (_ask, stop) = UnixStream::pair().expect("a pair");
        program::serve(
            &places,
            seat,
            &Told(told),
            &Asked(stop),
            None,
            &mut || ready.send(()).expect("told"),
            &mut journal,
        );
    });
    atomos_testkit::waited::received(&readied, Timeout::Answer).expect("ready");
    (wake, heard, thread)
}

/// Verifies: REQ-PERIPHERAL-5, REQ-PERIPHERAL-11. Technique: state-transition. Oracle: specification.
/// The service started again: at an unlocked desk nothing changes, a new
/// device works at once; after a lock it heard, the lock still holds until
/// it is shown and taken away -- the latch is kept in the runtime directory
/// (the coordinator, 2026-12-23, decision 0310's question 3).
#[test]
fn a_restart_keeps_the_latch_as_it_was() {
    use std::sync::atomic::Ordering;

    use atomos_testkit::bus::{Bus, Configuration};
    let bus = Bus::configured(
        "hotplug-again",
        Configuration::system().owning(atomos_hotplug::presence::logind::LOGIND),
    );
    let seat = common::logind::Seat::unlocked();
    let logind = common::logind::Logind::start(&bus, seat.clone());
    let machine = Machine::new();
    let places = Places {
        bus: bus.address().to_owned(),
        ..places(&machine)
    };
    // Unlocked, ended, started again: still unlocked.
    let (wake, _, thread) = serving(places.clone(), Some("seat0"));
    drop(wake);
    thread.join().expect("ended");
    let (mut wake, heard, thread) = serving(places.clone(), Some("seat0"));
    let mut journal = String::new();
    assert!(
        heard_until(&heard, &mut journal, "the machine is unlocked"),
        "{journal}"
    );
    machine.plug("1-2", STICK, false);
    wake.write_all(b"x").expect("announced");
    assert!(switched(&machine, "1-2", "1-2", "1"));
    wake.write_all(b"x").expect("announced");
    assert!(switched(&machine, "1-2", "1-2:1.0", "1"), "at once");
    // Locked, heard, ended, started again: still locked.
    logind.send(common::logind::lock());
    assert!(
        heard_until(&heard, &mut journal, "the machine is locked"),
        "{journal}"
    );
    drop(wake);
    thread.join().expect("ended");
    machine.plug("1-3", STICK, false);
    let (mut wake, heard, thread) = serving(places, Some("seat0"));
    let mut journal = String::new();
    wake.write_all(b"x").expect("announced");
    assert!(
        heard_until(
            &heard,
            &mut journal,
            "the USB 1-3:1.0 is held while the machine is locked"
        ),
        "{journal}"
    );
    seat.locked.store(true, Ordering::SeqCst);
    logind.send(common::logind::hint(true));
    seat.locked.store(false, Ordering::SeqCst);
    logind.send(common::logind::hint(false));
    assert!(
        heard_until(&heard, &mut journal, "the machine is unlocked"),
        "{journal}"
    );
    machine.plug("1-4", STICK, false);
    wake.write_all(b"x").expect("announced");
    assert!(switched(&machine, "1-4", "1-4", "1"));
    wake.write_all(b"x").expect("announced");
    assert!(switched(&machine, "1-4", "1-4:1.0", "1"), "{journal}");
    assert_eq!(
        machine.switch("1-3", "1-3:1.0"),
        "0",
        "it came while locked"
    );
    drop(wake);
    thread.join().expect("ended");
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-18, REQ-PERIPHERAL-17. Technique: state-transition. Oracle: specification.
/// Sleep: the run holds a `delay` inhibitor, lets it go only after the
/// round that remembers what is admitted as the machine goes to sleep, and
/// takes it again once it woke; a stick that comes back as the machine
/// wakes is what was there -- the owner's rule, items 2 and 4.
#[test]
fn a_run_lets_the_sleep_wait_until_it_remembered_what_was_there() {
    use std::sync::atomic::Ordering;

    use atomos_testkit::bus::{Bus, Configuration};
    let bus = Bus::configured(
        "hotplug-sleep",
        Configuration::system().owning(atomos_hotplug::presence::logind::LOGIND),
    );
    let seat = common::logind::Seat::unlocked();
    let logind = common::logind::Logind::start(&bus, seat.clone());
    let machine = Machine::new();
    machine.plug("1-2", STICK, false);
    let places = Places {
        bus: bus.address().to_owned(),
        ..places(&machine)
    };
    let (mut wake, heard, thread) = serving(places, Some("seat0"));
    // Taken once the run is ready.
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while seat.inhibited() < 1 && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert_eq!(seat.inhibited(), 1, "held from the start");
    wake.write_all(b"x").expect("announced");
    assert!(switched(&machine, "1-2", "1-2:1.0", "1"));
    seat.sleeping.store(true, Ordering::SeqCst);
    logind.send(common::logind::sleep(true));
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while !seat.let_go() && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert!(seat.let_go(), "let go");
    // Let go only once the round of the sleep said so: said already, not
    // waited for.
    let journal: String = heard
        .try_iter()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .collect();
    assert!(
        journal.contains("the machine is locked"),
        "let go before the round of the sleep: {journal}"
    );
    // Woken: the stick comes back on its port, the same.
    machine.unplug("1-2");
    machine.plug("1-2", STICK, false);
    seat.sleeping.store(false, Ordering::SeqCst);
    logind.send(common::logind::sleep(false));
    wake.write_all(b"x").expect("announced");
    assert!(switched(&machine, "1-2", "1-2", "1"));
    wake.write_all(b"x").expect("announced");
    assert!(switched(&machine, "1-2", "1-2:1.0", "1"), "what was there");
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while seat.inhibited() < 2 && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert_eq!(seat.inhibited(), 2, "taken again after the wake");
    drop(wake);
    thread.join().expect("ended");
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-17. Technique: fault-injection. Oracle: specification.
/// logind refusing the inhibitor, or answering in a shape it never gives:
/// said once, and the run goes on.
#[test]
fn a_refused_inhibitor_is_said_once() {
    use atomos_testkit::bus::{Bus, Configuration};
    for garbled in ["Inhibit", "Inhibit's answer"] {
        let bus = Bus::configured(
            "hotplug-refused",
            Configuration::system().owning(atomos_hotplug::presence::logind::LOGIND),
        );
        let seat = common::logind::Seat::unlocked();
        *seat.garbled.lock().expect("the seat") = Some(garbled);
        let logind = common::logind::Logind::start(&bus, seat.clone());
        let machine = Machine::new();
        let places = Places {
            bus: bus.address().to_owned(),
            ..places(&machine)
        };
        let (mut wake, heard, thread) = serving(places, Some("seat0"));
        machine.plug("1-2", STICK, false);
        for _ in 0..2 {
            wake.write_all(b"x").expect("announced");
        }
        assert!(switched(&machine, "1-2", "1-2:1.0", "1"), "{garbled}");
        drop(wake);
        thread.join().expect("ended");
        let journal: String = heard
            .try_iter()
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .collect();
        assert_eq!(
            journal
                .matches("logind lets nothing delay the sleep")
                .count(),
            1,
            "{garbled}: {journal}"
        );
        logind.stop();
    }
}

/// Verifies: REQ-PERIPHERAL-1. Technique: partition. Oracle: specification.
/// An announcement of a device of no USB or Thunderbolt bus -- a battery's,
/// say -- makes no round: a stick plugged meanwhile stays as the kernel
/// made it until a round is due.
#[test]
fn an_announcement_of_another_bus_makes_no_round() {
    let machine = Machine::new();
    let (mut wake, _, thread) = serving(places(&machine), None);
    machine.plug("1-2", STICK, false);
    wake.write_all(b"n").expect("announced");
    drop(wake);
    thread.join().expect("ended");
    assert_eq!(machine.switch("1-2", "1-2"), "0", "no round");
}

/// Verifies: REQ-PERIPHERAL-5. Technique: fault-injection. Oracle: specification.
/// A latch that cannot be kept: said once, and the run goes on.
#[test]
fn a_latch_that_cannot_be_kept_is_said_once() {
    let machine = Machine::new();
    std::fs::create_dir_all(machine.runtime()).expect("its runtime directory");
    std::fs::write(machine.runtime().join(program::PRESENCE), "").expect("a file in its place");
    let (mut wake, heard, thread) = serving(places(&machine), None);
    machine.plug("1-2", STICK, false);
    for _ in 0..2 {
        wake.write_all(b"x").expect("announced");
    }
    assert!(switched(&machine, "1-2", "1-2", "1"));
    drop(wake);
    thread.join().expect("ended");
    let journal: String = heard
        .try_iter()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .collect();
    assert_eq!(
        journal.matches("the latch cannot be kept").count(),
        1,
        "{journal}"
    );
}

/// Verifies: REQ-PERIPHERAL-16. Technique: fault-injection. Oracle: specification.
/// The system bus gone while the run waits: logind can no longer be heard,
/// which is said, and nobody counts as present; the run goes on.
#[test]
fn a_bus_gone_while_the_run_waits_is_said_and_nobody_is_present() {
    use atomos_testkit::bus::{Bus, Configuration};
    let mut bus = Bus::configured(
        "hotplug-gone",
        Configuration::system().owning(atomos_hotplug::presence::logind::LOGIND),
    );
    let seat = common::logind::Seat::unlocked();
    let logind = common::logind::Logind::start(&bus, seat.clone());
    let machine = Machine::new();
    let (wake, told) = UnixStream::pair().expect("a pair");
    let (ready, readied) = mpsc::channel();
    let (said, heard) = mpsc::channel::<Vec<u8>>();
    let places = Places {
        bus: bus.address().to_owned(),
        ..places(&machine)
    };
    std::thread::spawn(move || {
        let mut journal = Journal(said);
        let (_ask, stop) = UnixStream::pair().expect("a pair");
        program::serve(
            &places,
            Some("seat0"),
            &Told(told),
            &Asked(stop),
            None,
            &mut || ready.send(()).expect("told"),
            &mut journal,
        );
    });
    atomos_testkit::waited::received(&readied, Timeout::Answer).expect("ready");
    let mut journal = String::new();
    assert!(
        heard_until(&heard, &mut journal, "the machine is unlocked"),
        "{journal}"
    );
    // Its inhibitor handed out: nothing of logind's is in flight.
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while seat.inhibited() < 1 && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert_eq!(seat.inhibited(), 1);
    bus.stop();
    assert!(
        heard_until(
            &heard,
            &mut journal,
            "<4>atomos-hotplug: logind cannot be heard, so nobody counts as present until it is again"
        ),
        "{journal}"
    );
    machine.plug("1-2", STICK, false);
    let mut wake = wake;
    wake.write_all(b"x").expect("announced");
    assert!(switched(&machine, "1-2", "1-2", "1"));
    wake.write_all(b"x").expect("announced");
    assert!(
        heard_until(
            &heard,
            &mut journal,
            "the USB 1-2:1.0 is held while the machine is locked"
        ),
        "{journal}"
    );
    drop(wake);
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-11. Technique: fault-injection. Oracle: specification.
/// Fault injection -- a runtime directory that cannot be used; the run ends, saying why.
#[test]
fn a_run_without_its_runtime_directory_ends_and_says_why() {
    let machine = Machine::new();
    std::fs::write(machine.runtime(), "").expect("a file in its place");
    let (_wake, told) = UnixStream::pair().expect("a pair");
    let mut journal = Vec::new();
    let (_ask, stop) = UnixStream::pair().expect("a pair");
    program::serve(
        &places(&machine),
        None,
        &Told(told),
        &Asked(stop),
        None,
        &mut || {},
        &mut journal,
    );
    let journal = String::from_utf8(journal).expect("text");
    assert!(
        journal.starts_with("<3>atomos-hotplug: its runtime directory "),
        "{journal}"
    );
}

/// Verifies: REQ-PERIPHERAL-3, REQ-PERIPHERAL-11. Technique: fault-injection. Oracle: specification.
/// Fault injection -- a kernel table of another form; the run says so as a warning and goes on
/// with tables that match nothing, so that no driver counts as one of a family (decision 0310).
#[test]
fn kernel_tables_of_another_form_are_said_and_match_nothing() {
    let machine = Machine::new();
    std::fs::create_dir_all(machine.modules()).expect("the modules' directory");
    std::fs::write(machine.modules().join("modules.alias"), "usbhid\n").expect("a table");
    std::fs::write(machine.runtime(), "").expect("a file in its place");
    let (_wake, told) = UnixStream::pair().expect("a pair");
    let mut journal = Vec::new();
    let (_ask, stop) = UnixStream::pair().expect("a pair");
    program::serve(
        &places(&machine),
        None,
        &Told(told),
        &Asked(stop),
        None,
        &mut || {},
        &mut journal,
    );
    let journal = String::from_utf8(journal).expect("text");
    let mut lines = journal.lines();
    let first = lines.next().unwrap_or_default();
    assert!(
        first.starts_with("<4>atomos-hotplug: the kernel's tables of its modules in ")
            && first.contains("are not of their form")
            && first.contains("modules.alias"),
        "{journal}"
    );
    assert!(
        lines
            .next()
            .is_some_and(|line| line.starts_with("<3>atomos-hotplug: its runtime directory ")),
        "{journal}"
    );
}

/// A journal a test reads from another thread.
struct Journal(mpsc::Sender<Vec<u8>>);

impl std::io::Write for Journal {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let _ = self.0.send(bytes.to_vec());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Verifies: REQ-PERIPHERAL-17, REQ-PERIPHERAL-5. Technique: state-transition. Oracle: specification.
/// logind says the machine goes to sleep while the run's call for the
/// inhibitor waits: what came is read already, and no wait would wake for
/// it -- the round of the sleep runs at once, and the inhibitor is let go.
#[test]
fn a_sleep_said_while_the_inhibitor_is_asked_for_is_heard_at_once() {
    use std::sync::atomic::Ordering;

    use atomos_testkit::bus::{Bus, Configuration};
    let bus = Bus::configured(
        "hotplug-midcall",
        Configuration::system().owning(atomos_hotplug::presence::logind::LOGIND),
    );
    let seat = common::logind::Seat::unlocked();
    seat.sleep_at_inhibit.store(true, Ordering::SeqCst);
    let logind = common::logind::Logind::start(&bus, seat.clone());
    let machine = Machine::new();
    let places = Places {
        bus: bus.address().to_owned(),
        ..places(&machine)
    };
    let (wake, heard, thread) = serving(places, Some("seat0"));
    let mut journal = String::new();
    assert!(
        heard_until(&heard, &mut journal, "the machine is locked"),
        "{journal}"
    );
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while !seat.let_go() && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert!(seat.let_go(), "let go");
    drop(wake);
    thread.join().expect("ended");
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-16. Technique: state-transition. Oracle: specification.
/// logind reached again after it could not be, woken by an announcement of
/// another bus before the wait for logind ran out: what logind says is
/// asked at once, and the unlocked machine admits again.
#[test]
fn logind_reached_again_is_asked_at_once() {
    use atomos_testkit::bus::{Bus, Configuration};
    let bus = Bus::configured(
        "hotplug-again-reached",
        Configuration::system().owning(atomos_hotplug::presence::logind::LOGIND),
    );
    let machine = Machine::new();
    let places = Places {
        bus: bus.address().to_owned(),
        ..places(&machine)
    };
    let (mut wake, heard, thread) = serving(places, Some("seat0"));
    let mut journal = String::new();
    assert!(
        heard_until(&heard, &mut journal, "logind cannot be reached"),
        "{journal}"
    );
    let logind = common::logind::Logind::start(&bus, common::logind::Seat::unlocked());
    wake.write_all(b"n").expect("announced");
    assert!(
        heard_until(&heard, &mut journal, "the machine is unlocked"),
        "{journal}"
    );
    drop(wake);
    thread.join().expect("ended");
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-16. Technique: state-transition -- the seat's
/// active session opening, then active, unannounced. Oracle: systemd's
/// `session_get_state`, whose change logind tells of by no signal (the
/// QEMU world, 2026-12-24): a person who logged in counts as present once
/// the session's scope is started, asked again until then.
#[test]
fn a_session_still_opening_is_asked_again_until_it_counts() {
    use atomos_testkit::bus::{Bus, Configuration};
    let bus = Bus::configured(
        "hotplug-opening",
        Configuration::system().owning(atomos_hotplug::presence::logind::LOGIND),
    );
    let seat = common::logind::Seat::unlocked();
    seat.opening
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let logind = common::logind::Logind::start(&bus, seat.clone());
    let machine = Machine::new();
    let places = Places {
        bus: bus.address().to_owned(),
        ..places(&machine)
    };
    let (wake, heard, thread) = serving(places, Some("seat0"));
    let mut journal = String::new();
    assert!(
        heard_until(&heard, &mut journal, "the machine is locked"),
        "{journal}"
    );
    seat.opening
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(
        heard_until(&heard, &mut journal, "the machine is unlocked"),
        "{journal}"
    );
    drop(wake);
    thread.join().expect("ended");
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-5. Technique: boundary. Oracle: specification.
/// Signals lost to a full connection are said, with how many; none lost,
/// nothing -- only a signal truly lost latches, and then the journal says so
/// (the coordinator, 2026-12-23).
#[test]
fn signals_lost_are_said_and_none_lost_is_not() {
    let mut journal = Vec::new();
    program::said_lost(0, &mut journal);
    assert_eq!(journal, b"");
    program::said_lost(3, &mut journal);
    let said = String::from_utf8_lossy(&journal);
    assert!(
        said.contains("3 of logind's signals were lost to a full connection"),
        "{said}"
    );
}

/// `machine` laid out as a machine's root: its sysfs at `sys`, the runtime
/// directory its unit makes, and the modules of the running kernel's
/// release -- `uname(2)`'s, as the program reads it -- where it reads them.
fn rooted(machine: &Machine) -> std::path::PathBuf {
    let root = machine.directory.path().to_path_buf();
    std::fs::create_dir_all(root.join("run/atomos-hotplug")).expect("the runtime directory");
    let release = atomos_syscall::system::release().expect("the kernel's release");
    let modules = root
        .join("usr/lib/modules")
        .join(String::from_utf8_lossy(&release).as_ref());
    std::fs::create_dir_all(&modules).expect("the modules");
    for entry in std::fs::read_dir(machine.modules()).expect("the tables") {
        let entry = entry.expect("a table");
        atomos_testkit::mode::copied(entry.path(), modules.join(entry.file_name()))
            .expect("copied");
    }
    root
}

/// What waits on nothing: the program asked to open, or to do what it does
/// not, never asks for it.
fn never() -> Result<(Asked, Told), program::Unstarted> {
    panic!("nothing is waited on")
}

/// The kernel's announcements refused, as a unit without netlink has them.
fn refused() -> Result<(Asked, Told), program::Unstarted> {
    Err(program::Unstarted::Announcements(kernel::Error::Listen(
        atomos_syscall_process::Errno::ACCESS,
    )))
}

/// [`program::started`] with `words` on `root`, on a thread of its own --
/// the run confines the thread it runs on -- waiting on what `waited_on`
/// makes, systemd's socket `notify`: its exit status, and what it said.
fn started_apart(
    words: &'static [&'static str],
    root: &std::path::Path,
    waited_on: impl FnOnce() -> Result<(Asked, Told), program::Unstarted> + Send + 'static,
    notify: Option<String>,
) -> (u8, String) {
    let root = root.to_path_buf();
    std::thread::spawn(move || {
        let mut journal = Vec::new();
        let status = program::started(words, &root, waited_on, notify.as_deref(), &mut journal);
        (status, String::from_utf8(journal).expect("text"))
    })
    .join()
    .expect("the program ended")
}

/// Verifies: REQ-PERIPHERAL-14, REQ-PERIPHERAL-20. Technique: partition. Oracle: specification.
/// The program started as `open` on a machine's root: every gate opened,
/// said as critical, and 0; a switch refused, 1.
#[test]
fn started_to_open_opens_every_gate_below_the_root() {
    let machine = Machine::new();
    machine.plug("1-2", STICK, false);
    let root = rooted(&machine);
    let (status, said) = started_apart(&["open"], &root, never, None);
    assert_eq!(status, 0, "{said}");
    assert_eq!(machine.switch("1-2", "1-2"), "1");
    assert!(
        said.starts_with("<2>atomos-hotplug: the service that decides"),
        "{said}"
    );
    let usbcore = machine
        .sys()
        .join("module/usbcore/parameters/authorized_default");
    std::fs::remove_file(&usbcore).expect("removed");
    std::fs::create_dir(&usbcore).expect("a directory");
    assert_eq!(started_apart(&["open"], &root, never, None).0, 1);
}

/// Verifies: REQ-PERIPHERAL-19, REQ-PERIPHERAL-20. Technique: partition. Oracle: specification.
/// The program started as `serve` on a machine's root: announcements that
/// cannot be listened to end it with 1, said; listened to, it decides what
/// the machine started with from the running kernel's tables, tells systemd
/// it is up on the socket systemd named, and ends with 1 once they are no
/// longer heard, and with 0 once asked to stop; words it does not take, 2.
#[test]
fn started_to_serve_listens_tells_systemd_and_ends_where_it_cannot_go_on() {
    let machine = Machine::new();
    machine.plug("1-1", KEYBOARD, false);
    let root = rooted(&machine);
    let (status, said) = started_apart(&["serve"], &root, refused, None);
    assert_eq!(status, 1);
    assert!(
        said.starts_with(
            "<3>atomos-hotplug: the kernel's announcements of its devices cannot be listened to: "
        ),
        "{said}"
    );
    // On a seat, logind waits for its delay lock on the way to sleep: its
    // own program and libraries are held first (decision 0400).
    let (status, said) = started_apart(&["serve", "--seat", "seat0"], &root, refused, None);
    assert_eq!(status, 1, "{said}");
    assert!(
        said.contains("<6>atomos-hotplug: holds its own ")
            && said.contains(" KiB, in memory while logind waits for it\n"),
        "{said}"
    );
    let systemd = machine.directory.path().join("notify");
    let socket = std::os::unix::net::UnixDatagram::bind(&systemd).expect("systemd's socket");
    let (wake, told) = UnixStream::pair().expect("a pair");
    drop(wake);
    let (_ask, stop) = UnixStream::pair().expect("a pair");
    let notify = systemd.to_str().expect("a path").to_owned();
    let (status, said) = started_apart(
        &["serve"],
        &root,
        move || Ok((Asked(stop), Told(told))),
        Some(notify),
    );
    assert_eq!(status, 1, "{said}");
    let mut told = [0_u8; 64];
    // Told before the run ended: the datagram waits there already.
    socket.set_nonblocking(true).expect("not waited for");
    let length = socket.recv(&mut told).expect("told");
    assert_eq!(&told[..length], b"READY=1");
    assert!(!said.contains("not of their form"), "{said}");
    // What it started with decided: the keyboard configured, its interface
    // coming with the next round, which no announcement makes here.
    assert_eq!(machine.switch("1-1", "1-1"), "1", "{said}");
    // Asked to stop: 0.
    let (_wake, told) = UnixStream::pair().expect("a pair");
    let (mut ask, stop) = UnixStream::pair().expect("a pair");
    ask.write_all(b"s").expect("asked");
    let (status, said) = started_apart(
        &["serve"],
        &root,
        move || Ok((Asked(stop), Told(told))),
        None,
    );
    assert_eq!(status, 0, "{said}");
    assert_eq!(started_apart(&["close"], &root, refused, None).0, 2);
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit": it handles systemd's stop itself),
/// CONTRIBUTING §12b. Technique: state-transition -- a run waiting, then asked to stop. Oracle: the
/// run ends as asked, and says nothing of a failure.
#[test]
fn a_run_asked_to_stop_ends_as_stopped() {
    let machine = Machine::new();
    let (_wake, told) = UnixStream::pair().expect("a pair");
    let (mut ask, stop) = UnixStream::pair().expect("a pair");
    let (ready, readied) = mpsc::channel();
    let places = places(&machine);
    let run = std::thread::spawn(move || {
        let mut journal = Vec::new();
        let ended = program::serve(
            &places,
            None,
            &Told(told),
            &Asked(stop),
            None,
            &mut || ready.send(()).expect("told"),
            &mut journal,
        );
        (ended, String::from_utf8(journal).expect("text"))
    });
    atomos_testkit::waited::received(&readied, Timeout::Answer).expect("ready");
    ask.write_all(b"s").expect("asked");
    let (ended, journal) = run.join().expect("the run ended");
    assert_eq!(ended, Ended::Stopped);
    assert!(!journal.contains("<3>"), "{journal}");
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit": it handles systemd's stop itself, the
/// reason its unit gives, `Root::answers_its_stop`). Technique: state-transition -- a run told of
/// a device that came, and asked to stop in the same moment. Oracle: the run ends as stopped,
/// within the bound of an answer, and says nothing of a failure: a stop asked while a device is
/// being admitted waits for that round alone.
#[test]
fn a_run_asked_to_stop_while_a_device_comes_ends_in_time() {
    let machine = Machine::new();
    let (mut wake, told) = UnixStream::pair().expect("a pair");
    let (mut ask, stop) = UnixStream::pair().expect("a pair");
    let (ready, readied) = mpsc::channel();
    let (done, ended) = mpsc::channel();
    let places = places(&machine);
    std::thread::spawn(move || {
        let mut journal = Vec::new();
        let ended = program::serve(
            &places,
            None,
            &Told(told),
            &Asked(stop),
            None,
            &mut || ready.send(()).expect("told"),
            &mut journal,
        );
        done.send((ended, String::from_utf8(journal).expect("text")))
            .expect("the test waits");
    });
    atomos_testkit::waited::received(&readied, Timeout::Answer).expect("ready");
    machine.plug("1-2", STICK, false);
    wake.write_all(b"x").expect("announced");
    ask.write_all(b"s").expect("asked");
    let (ended, journal) =
        atomos_testkit::waited::received(&ended, Timeout::Answer).expect("ended in time");
    assert_eq!(ended, Ended::Stopped);
    assert!(!journal.contains("<3>"), "{journal}");
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit"). Technique: fault-injection -- what a
/// run waits on not made. Oracle: the run ends as failed, and says why as an error.
#[test]
fn a_run_whose_stop_or_announcements_could_not_be_made_fails_and_says_why() {
    let machine = Machine::new();
    let mut journal = Vec::new();
    let ended = program::serving(
        &places(&machine),
        None,
        Err::<(Asked, Told), _>(program::Unstarted::Stop(
            atomos_syscall_process::Errno::NOSYS,
        )),
        &mut || {},
        &mut journal,
    );
    assert_eq!(ended, Ended::Failed);
    assert_eq!(
        String::from_utf8(journal).expect("text"),
        format!(
            "<3>atomos-hotplug: systemd's stop could not be made readable: {}\n",
            atomos_syscall_process::Errno::NOSYS
        )
    );
}

/// A confined run on a machine with a stick below its controller, told
/// of a controller that came after its start, `refused` -- the place of
/// the marks of what ended it -- a file instead of a directory where it
/// is not to be written: what it configured, how it ended, the marks it
/// left and what it said.
fn outgrown(writable: bool) -> (bool, Ended, Vec<String>, String) {
    let machine = Machine::new();
    std::fs::create_dir(machine.runtime()).expect("the runtime directory");
    machine.plug("1-2", STICK, false);
    let (mut wake, told) = UnixStream::pair().expect("a pair");
    let (_ask, stop) = UnixStream::pair().expect("a pair");
    let (ready, readied) = mpsc::channel();
    let places = places(&machine);
    let run = std::thread::spawn(move || {
        let mut journal = Vec::new();
        let ended = program::serving(
            &places,
            None,
            Ok((Asked(stop), Told(told))),
            &mut || ready.send(()).expect("told"),
            &mut journal,
        );
        (ended, String::from_utf8(journal).expect("text"))
    });
    atomos_testkit::waited::received(&readied, Timeout::Answer).expect("ready");
    // The stick configured by the confined run, below its controller.
    let configured = switched(&machine, "1-2", "1-2", "1");
    let refused = machine.runtime().join(atomos_hotplug::service::REFUSED);
    if !writable {
        std::fs::remove_dir(&refused).expect("no mark yet");
        std::fs::write(&refused, "").expect("a file in its place");
    }
    machine.controller("pci0000:00/0000:00:15.0/usb2");
    wake.write_all(b"x").expect("announced");
    let (ended, journal) = run.join().expect("the run ended");
    let marks = std::fs::read_dir(&refused)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    (configured, ended, marks, journal)
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit": a controller that comes later; "The
/// service dies": a mark keeps the gates shut), archreview-r46 R46-6. Technique: state-transition
/// -- a confined run configuring a device below its controller, then a controller that came after
/// its start. Oracle: the run writes below what it was confined to, and ends, saying so and marking
/// the controller as a device that ended it, once a controller lies beyond it.
#[test]
fn a_confined_run_decides_below_its_controllers_and_ends_for_one_beyond_them_marked() {
    let (configured, ended, marks, journal) = outgrown(true);
    assert!(configured);
    assert_eq!(ended, Ended::Outgrown("usb2".to_owned()));
    assert_eq!(marks, [format!("{}usb2", program::OUTGROWN)]);
    assert!(!journal.contains("unconfined"), "{journal}");
    assert!(
        journal.contains(
            "<5>atomos-hotplug: the USB controller usb2 came after the service started, beyond \
             where it may write: it starts again to reach it"
        ),
        "{journal}"
    );
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The service dies": what cannot be kept is said).
/// Technique: fault-injection -- the place of the marks not a directory. Oracle: the run says, as
/// an error, that the controller's mark cannot be kept, and ends all the same.
#[test]
fn a_controller_s_mark_that_cannot_be_kept_is_said_and_the_run_ends_all_the_same() {
    let (_, ended, marks, journal) = outgrown(false);
    assert_eq!(ended, Ended::Outgrown("usb2".to_owned()));
    assert_eq!(marks, Vec::<String>::new());
    assert!(
        journal.contains(
            "<3>atomos-hotplug: that the USB controller usb2 ended the service cannot be kept"
        ),
        "{journal}"
    );
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit": the gates matter more than the
/// narrowing). Technique: fault-injection -- a place to confine to that is not there. Oracle: the
/// run says it is unconfined, as an error, and serves on.
#[test]
fn a_run_that_cannot_be_confined_says_so_and_serves_on() {
    let machine = Machine::new();
    std::fs::create_dir(machine.runtime()).expect("the runtime directory");
    std::fs::remove_file(machine.sys().join("bus/usb/drivers_probe")).expect("no probe");
    let (_wake, told) = UnixStream::pair().expect("a pair");
    let (mut ask, stop) = UnixStream::pair().expect("a pair");
    let (ready, readied) = mpsc::channel();
    let places = places(&machine);
    let run = std::thread::spawn(move || {
        let mut journal = Vec::new();
        let ended = program::serving(
            &places,
            None,
            Ok((Asked(stop), Told(told))),
            &mut || ready.send(()).expect("told"),
            &mut journal,
        );
        (ended, String::from_utf8(journal).expect("text"))
    });
    atomos_testkit::waited::received(&readied, Timeout::Answer).expect("ready");
    ask.write_all(b"s").expect("asked");
    let (ended, journal) = run.join().expect("the run ended");
    assert_eq!(ended, Ended::Stopped);
    assert!(
        journal.starts_with(
            "<3>atomos-hotplug: it runs unconfined, its writes bounded by its unit alone: where \
             it writes, "
        ),
        "{journal}"
    );
}

/// A run started, `confinable` or not, where a run before it left the marks
/// of a controller on the machine and of one no longer there -- the first
/// mark a directory with a file in it where it is `unremovable` -- asked to
/// stop once ready: the marks it leaves, and what it said.
fn started_after_marks(confinable: bool, unremovable: bool) -> (Vec<String>, String) {
    let machine = Machine::new();
    std::fs::create_dir(machine.runtime()).expect("the runtime directory");
    if !confinable {
        std::fs::remove_file(machine.sys().join("bus/usb/drivers_probe")).expect("no probe");
    }
    let refused = machine.runtime().join(atomos_hotplug::service::REFUSED);
    std::fs::create_dir(&refused).expect("the marks' place");
    for name in ["usb1", "usb9"] {
        let mark = refused.join(format!("{}{name}", program::OUTGROWN));
        if unremovable && name == "usb1" {
            std::fs::create_dir(&mark).expect("a mark that is a directory");
            std::fs::write(mark.join("held"), name).expect("a file in it");
        } else {
            std::fs::write(mark, name).expect("a controller's mark");
        }
    }
    let (_wake, told) = UnixStream::pair().expect("a pair");
    let (mut ask, stop) = UnixStream::pair().expect("a pair");
    let (ready, readied) = mpsc::channel();
    let places = places(&machine);
    let run = std::thread::spawn(move || {
        let mut journal = Vec::new();
        program::serving(
            &places,
            None,
            Ok((Asked(stop), Told(told))),
            &mut || ready.send(()).expect("told"),
            &mut journal,
        );
        String::from_utf8(journal).expect("text")
    });
    atomos_testkit::waited::received(&readied, Timeout::Answer).expect("ready");
    ask.write_all(b"s").expect("asked");
    let journal = run.join().expect("the run ended");
    let mut marks: Vec<String> = std::fs::read_dir(&refused)
        .expect("the marks")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    marks.sort();
    (marks, journal)
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The service dies": a mark keeps the gates shut
/// only for what ended the service). Technique: state-transition -- a run started after one that
/// a controller ended, confined and not. Oracle: the mark of the controller the run reaches is
/// removed and said, so a later failure of another cause opens the gates; the mark of one it
/// does not reach stays.
#[test]
fn a_run_that_reaches_a_controller_which_ended_one_before_it_removes_its_mark() {
    for confinable in [true, false] {
        let (marks, journal) = started_after_marks(confinable, false);
        assert_eq!(marks, [format!("{}usb9", program::OUTGROWN)], "{journal}");
        assert!(
            journal.contains(
                "<6>atomos-hotplug: the USB controller usb1, which ended the service, is reached \
                 now\n"
            ),
            "{journal}"
        );
        assert!(!journal.contains("usb9"), "{journal}");
    }
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The service dies"). Technique: error guessing --
/// the mark of a controller the run reaches is a directory, which `unlink(2)` does not remove.
/// Oracle: the mark stays, so the gates stay shut should the service fail for good, and the run
/// says so as an error, naming the controller.
#[test]
fn a_mark_the_run_cannot_remove_stays_and_is_said() {
    for confinable in [true, false] {
        let (marks, journal) = started_after_marks(confinable, true);
        assert_eq!(
            marks,
            [
                format!("{}usb1", program::OUTGROWN),
                format!("{}usb9", program::OUTGROWN)
            ],
            "{journal}"
        );
        assert!(
            journal.contains(
                "<3>atomos-hotplug: the mark of the USB controller usb1, which this run reaches, \
                 cannot be removed, so the gates stay shut should the service fail for good: "
            ),
            "{journal}"
        );
        assert!(!journal.contains("is reached now"), "{journal}");
    }
}

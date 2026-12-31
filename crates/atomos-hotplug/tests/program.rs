// SPDX-License-Identifier: Apache-2.0

//! What `atomos-hotplug` does run as a program, and its run driven by a
//! test (decision 0310): it answers its command line as its tree says; it
//! decides what a machine started with before it says it is up;
//! a round follows every announcement; and with a seat whose bus cannot
//! be reached, nobody is present and it says so.

mod common;

use std::io::Write as _;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::sync::mpsc;

use atomos_arguments::Invocation;
use atomos_hotplug::command_line::COMMAND_LINE;
use atomos_hotplug::kernel;
use atomos_hotplug::program::{self, Announcements, Places, SIGNALS_LOST};
use atomos_hotplug::service::{USB_NAME, USB_STATE};
use atomos_journal::message::hotplug::{
    KERNEL_RELEASE_UNKNOWN, LOGIND_LOST, LOGIND_SIGNALS_LOST, LOGIND_UNREACHABLE,
    MODULE_TABLES_UNFORMED, PRESENCE_LATCH_NOT_KEPT, PRESENCE_LATCH_UNREADABLE,
    SLEEP_DELAY_REFUSED, USB_ANNOUNCEMENTS_UNHEARD, USB_GATES_OPENED, USB_HELD, USB_OWN_FILES_HELD,
    USB_RUNTIME_DIRECTORY_UNUSABLE, USB_STATE_SEEN,
};
use atomos_journal::message::journal::COMMAND_LINE_REFUSED;
use atomos_journal::{Priority, Recorded, Recording, Sending};
use atomos_syscall_process::Errno;
use atomos_testkit::timeout::Timeout;

use common::{KEYBOARD, Machine, STICK, is, said};

/// Verifies: REQ-ARG-15, REQ-PERIPHERAL-19. Technique: partition --
/// `--version`, `--help` and a word it does not know. Oracle:
/// specification (its tree, `atomos_hotplug::command_line::COMMAND_LINE`:
/// the help, the version line of decision 0068, GNU's refusal said in the
/// journal at error with the usage status).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit::command_line::unanswered_at(
            std::path::Path::new(env!("CARGO_BIN_EXE_atomos-hotplug")),
            &atomos_hotplug::command_line::COMMAND_LINE,
            Some(atomos_journal::Priority::Error)
        ),
        Vec::<String>::new()
    );
}

/// Verifies: REQ-ARG-15, REQ-PERIPHERAL-19. Technique: partition -- no
/// command, `--seat` without its seat, a command it does not know. Oracle:
/// specification (its tree's refusal, in GNU's two lines, each an entry of
/// the words refused at the error level, and the usage status, 2).
#[test]
fn words_it_does_not_take_are_refused_with_its_usage() {
    for words in [&[][..], &["serve", "--seat"][..], &["close"][..]] {
        let out = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-hotplug"))
            .args(words)
            .env_remove("JOURNAL_STREAM")
            .output()
            .expect("the program runs");
        assert_eq!(out.status.code(), Some(2), "{words:?}");
        // Its standard error no journal's stream: each entry as text, its
        // priority and its message's name before it, a line each.
        let said = String::from_utf8_lossy(&out.stderr);
        let entry = format!("<3>[{}] ", COMMAND_LINE_REFUSED.name);
        assert!(said.lines().all(|line| line.starts_with(&entry)), "{said}");
        assert_eq!(said.lines().count(), 2, "{said}");
    }
}

/// The invocation `words` start the program with, as its tree reads them.
fn invoked(words: &[&str]) -> Invocation {
    atomos_testkit::command_line::started(&COMMAND_LINE, words)
        .unwrap_or_else(|why| panic!("{why}"))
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

/// The test's end of the socket closed, as the run is told it.
fn closed() -> kernel::Error {
    kernel::Error::Read(atomos_syscall_process::Errno::PIPE)
}

/// Reads `heard` into `journal` until an entry of it is `wanted`, or the
/// test's patience is spent: whether one is.
fn heard_until(
    heard: &mpsc::Receiver<Recorded>,
    journal: &mut Vec<Recorded>,
    wanted: impl Fn(&Recorded) -> bool,
) -> bool {
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while !journal.iter().any(&wanted) {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match heard.recv_timeout(left) {
            Ok(entry) => journal.push(entry),
            Err(_) => return false,
        }
    }
    true
}

/// An entry that says the USB interface `name` is held while the machine
/// is `state`.
fn held(name: &'static str, state: &'static str) -> impl Fn(&Recorded) -> bool {
    move |entry| {
        is(
            entry,
            &USB_HELD,
            Priority::Notice,
            &[(USB_NAME, name), (USB_STATE, state)],
        )
    }
}

/// An entry that says the service sees the machine `state`.
fn seen(state: &'static str) -> impl Fn(&Recorded) -> bool {
    move |entry| {
        is(
            entry,
            &USB_STATE_SEEN,
            Priority::Info,
            &[(USB_STATE, state)],
        )
    }
}

/// An entry of `message` at the warning level.
fn warned(message: &'static atomos_journal::message::Message) -> impl Fn(&Recorded) -> bool {
    move |entry| is(entry, message, Priority::Warning, &[])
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
        let (entries, heard) = mpsc::channel::<Recorded>();
        let places = places(&machine);
        std::thread::spawn(move || {
            let mut journal = Sending(entries);
            program::serve(
                &places,
                seat,
                &Told(told),
                &mut || ready.send(()).expect("told"),
                &mut journal,
            );
        });
        readied
            .recv_timeout(Timeout::Answer.duration())
            .expect("ready");
        let mut wake = wake;
        // The keyboard configured at the start: its interface comes with the
        // next round.
        wake.write_all(b"x").expect("announced");
        assert!(switched(&machine, "1-1", "1-1:1.0", "1"), "{seat:?}");
        machine.plug("1-2", STICK, false);
        wake.write_all(b"x").expect("announced");
        assert!(switched(&machine, "1-2", "1-2", "1"));
        wake.write_all(b"x").expect("announced");
        let mut journal = Vec::new();
        assert!(
            heard_until(&heard, &mut journal, held("1-2:1.0", "locked")),
            "{journal:?}"
        );
        assert!(journal.iter().any(seen("locked")), "{journal:?}");
        assert_eq!(
            journal.iter().any(warned(&LOGIND_UNREACHABLE)),
            seat.is_some(),
            "{journal:?}"
        );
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
    let (entries, heard) = mpsc::channel::<Recorded>();
    let places = Places {
        bus: bus.address().to_owned(),
        ..places(&machine)
    };
    std::thread::spawn(move || {
        let mut journal = Sending(entries);
        program::serve(
            &places,
            Some("seat0"),
            &Told(told),
            &mut || ready.send(()).expect("told"),
            &mut journal,
        );
    });
    readied
        .recv_timeout(Timeout::Answer.duration())
        .expect("ready");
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
    let mut journal = Vec::new();
    while std::time::Instant::now() < deadline && !journal.iter().any(warned(&LOGIND_LOST)) {
        wake.write_all(b"x").expect("announced");
        journal.extend(heard.try_iter());
        std::thread::yield_now();
    }
    assert!(journal.iter().any(warned(&LOGIND_LOST)), "{journal:?}");
    wake.write_all(b"x").expect("announced");
    assert!(switched(&machine, "1-3", "1-3", "1"));
    wake.write_all(b"x").expect("announced");
    assert!(
        heard_until(&heard, &mut journal, held("1-3:1.0", "locked")),
        "{journal:?}"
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
    mpsc::Receiver<Recorded>,
    std::thread::JoinHandle<()>,
) {
    let (wake, told) = UnixStream::pair().expect("a pair");
    let (ready, readied) = mpsc::channel();
    let (entries, heard) = mpsc::channel::<Recorded>();
    let thread = std::thread::spawn(move || {
        let mut journal = Sending(entries);
        program::serve(
            &places,
            seat,
            &Told(told),
            &mut || ready.send(()).expect("told"),
            &mut journal,
        );
    });
    readied
        .recv_timeout(Timeout::Answer.duration())
        .expect("ready");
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
    let mut journal = Vec::new();
    assert!(
        heard_until(&heard, &mut journal, seen("unlocked")),
        "{journal:?}"
    );
    machine.plug("1-2", STICK, false);
    wake.write_all(b"x").expect("announced");
    assert!(switched(&machine, "1-2", "1-2", "1"));
    wake.write_all(b"x").expect("announced");
    assert!(switched(&machine, "1-2", "1-2:1.0", "1"), "at once");
    // Locked, heard, ended, started again: still locked.
    logind.send(common::logind::lock());
    assert!(
        heard_until(&heard, &mut journal, seen("locked")),
        "{journal:?}"
    );
    drop(wake);
    thread.join().expect("ended");
    machine.plug("1-3", STICK, false);
    let (mut wake, heard, thread) = serving(places, Some("seat0"));
    let mut journal = Vec::new();
    wake.write_all(b"x").expect("announced");
    assert!(
        heard_until(&heard, &mut journal, held("1-3:1.0", "locked")),
        "{journal:?}"
    );
    seat.locked.store(true, Ordering::SeqCst);
    logind.send(common::logind::hint(true));
    seat.locked.store(false, Ordering::SeqCst);
    logind.send(common::logind::hint(false));
    assert!(
        heard_until(&heard, &mut journal, seen("unlocked")),
        "{journal:?}"
    );
    machine.plug("1-4", STICK, false);
    wake.write_all(b"x").expect("announced");
    assert!(switched(&machine, "1-4", "1-4", "1"));
    wake.write_all(b"x").expect("announced");
    assert!(switched(&machine, "1-4", "1-4:1.0", "1"), "{journal:?}");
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
    let journal: Vec<Recorded> = heard.try_iter().collect();
    assert!(
        journal.iter().any(seen("locked")),
        "let go before the round of the sleep: {journal:?}"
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
        let journal: Vec<Recorded> = heard.try_iter().collect();
        assert_eq!(
            journal
                .iter()
                .filter(|entry| warned(&SLEEP_DELAY_REFUSED)(entry))
                .count(),
            1,
            "{garbled}: {journal:?}"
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
    let journal: Vec<Recorded> = heard.try_iter().collect();
    // Unreadable as it starts, and not kept: each said once.
    for message in [&PRESENCE_LATCH_UNREADABLE, &PRESENCE_LATCH_NOT_KEPT] {
        assert_eq!(
            journal
                .iter()
                .filter(|entry| warned(message)(entry))
                .count(),
            1,
            "{}: {journal:?}",
            message.name
        );
    }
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
    let (entries, heard) = mpsc::channel::<Recorded>();
    let places = Places {
        bus: bus.address().to_owned(),
        ..places(&machine)
    };
    std::thread::spawn(move || {
        let mut journal = Sending(entries);
        program::serve(
            &places,
            Some("seat0"),
            &Told(told),
            &mut || ready.send(()).expect("told"),
            &mut journal,
        );
    });
    readied
        .recv_timeout(Timeout::Answer.duration())
        .expect("ready");
    let mut journal = Vec::new();
    assert!(
        heard_until(&heard, &mut journal, seen("unlocked")),
        "{journal:?}"
    );
    // Its inhibitor handed out: nothing of logind's is in flight.
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while seat.inhibited() < 1 && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert_eq!(seat.inhibited(), 1);
    bus.stop();
    assert!(
        heard_until(&heard, &mut journal, warned(&LOGIND_LOST)),
        "{journal:?}"
    );
    machine.plug("1-2", STICK, false);
    let mut wake = wake;
    wake.write_all(b"x").expect("announced");
    assert!(switched(&machine, "1-2", "1-2", "1"));
    wake.write_all(b"x").expect("announced");
    assert!(
        heard_until(&heard, &mut journal, held("1-2:1.0", "locked")),
        "{journal:?}"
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
    let mut journal = Recording::default();
    program::serve(
        &places(&machine),
        None,
        &Told(told),
        &mut || {},
        &mut journal,
    );
    assert_eq!(
        journal.said(),
        [USB_RUNTIME_DIRECTORY_UNUSABLE.name],
        "{journal:?}"
    );
    assert_eq!(journal.entries[0].priority, Priority::Error);
}

/// Verifies: REQ-PERIPHERAL-3, REQ-PERIPHERAL-11. Technique: fault-injection (a table of
/// another form, a table that cannot be read). Oracle: specification.
/// The run says either as a warning, with the table's own cause, and goes on with tables that
/// match nothing, so that no driver counts as one of a family (decision 0310).
#[test]
fn kernel_tables_of_another_form_or_unread_are_said_and_match_nothing() {
    for table in ["modules.alias", "modules.dep"] {
        let machine = Machine::new();
        std::fs::create_dir_all(machine.modules()).expect("the modules' directory");
        let path = machine.modules().join(table);
        if table == "modules.alias" {
            std::fs::write(&path, "usbhid\n").expect("a table");
        } else {
            // The machine's own table taken away, a directory in its place.
            if path.exists() {
                std::fs::remove_file(&path).expect("the table taken away");
            }
            std::fs::create_dir(&path).expect("a directory where the table is");
        }
        std::fs::write(machine.runtime(), "").expect("a file in its place");
        let (_wake, told) = UnixStream::pair().expect("a pair");
        let mut journal = Recording::default();
        program::serve(
            &places(&machine),
            None,
            &Told(told),
            &mut || {},
            &mut journal,
        );
        assert_eq!(
            journal.said(),
            [
                MODULE_TABLES_UNFORMED.name,
                USB_RUNTIME_DIRECTORY_UNUSABLE.name
            ],
            "{table}: {journal:?}"
        );
        assert_eq!(journal.entries[0].priority, Priority::Warning);
        assert_eq!(journal.entries[1].priority, Priority::Error);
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
    let mut journal = Vec::new();
    assert!(
        heard_until(&heard, &mut journal, seen("locked")),
        "{journal:?}"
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
    let mut journal = Vec::new();
    assert!(
        heard_until(&heard, &mut journal, warned(&LOGIND_UNREACHABLE)),
        "{journal:?}"
    );
    let logind = common::logind::Logind::start(&bus, common::logind::Seat::unlocked());
    wake.write_all(b"n").expect("announced");
    assert!(
        heard_until(&heard, &mut journal, seen("unlocked")),
        "{journal:?}"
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
    let mut journal = Recording::default();
    program::said_lost(0, &mut journal);
    assert!(journal.entries.is_empty(), "{journal:?}");
    program::said_lost(3, &mut journal);
    assert_eq!(journal.said(), [LOGIND_SIGNALS_LOST.name]);
    assert!(said(
        &journal.entries,
        &LOGIND_SIGNALS_LOST,
        Priority::Warning,
        &[(SIGNALS_LOST, "3")]
    ));
}

/// The running kernel's release the tests' machines answer.
const RELEASE: &str = "6.12.0-test";

/// What answers the running kernel's release as [`RELEASE`] says it, as
/// `uname(2)` answers on a machine.
fn released() -> impl FnOnce() -> Result<Vec<u8>, Errno> {
    || Ok(RELEASE.as_bytes().to_vec())
}

/// `machine` laid out as a machine's root: its sysfs at `sys`, the runtime
/// directory its unit makes, and the modules of the running kernel's
/// release, [`RELEASE`], where the program reads them.
fn rooted(machine: &Machine) -> std::path::PathBuf {
    let root = machine.directory.path().to_path_buf();
    std::fs::create_dir_all(root.join("run/atomos-hotplug")).expect("the runtime directory");
    let modules = root.join("usr/lib/modules").join(RELEASE);
    std::fs::create_dir_all(&modules).expect("the modules");
    for entry in std::fs::read_dir(machine.modules()).expect("the tables") {
        let entry = entry.expect("a table");
        std::fs::copy(entry.path(), modules.join(entry.file_name())).expect("copied");
    }
    root
}

/// Verifies: REQ-PERIPHERAL-14. Technique: partition. Oracle: specification.
/// The program started as `open` on a machine's root: every gate opened,
/// said as critical, and 0; a switch refused, 1.
#[test]
fn started_to_open_opens_every_gate_below_the_root() {
    let machine = Machine::new();
    machine.plug("1-2", STICK, false);
    let root = rooted(&machine);
    let never = || -> Result<Told, kernel::Error> { panic!("nothing is listened to") };
    let mut journal = Recording::default();
    assert_eq!(
        program::started(
            &invoked(&["open"]),
            &root,
            never,
            released(),
            None,
            &mut journal
        ),
        0
    );
    assert_eq!(machine.switch("1-2", "1-2"), "1");
    assert_eq!(journal.said(), [USB_GATES_OPENED.name], "{journal:?}");
    assert_eq!(journal.entries[0].priority, Priority::Critical);
    let usbcore = machine
        .sys()
        .join("module/usbcore/parameters/authorized_default");
    std::fs::remove_file(&usbcore).expect("removed");
    std::fs::create_dir(&usbcore).expect("a directory");
    let mut journal = Recording::default();
    assert_eq!(
        program::started(
            &invoked(&["open"]),
            &root,
            never,
            released(),
            None,
            &mut journal
        ),
        1
    );
    assert_eq!(journal.said(), [USB_GATES_OPENED.name], "{journal:?}");
}

/// Verifies: REQ-PERIPHERAL-19. Technique: partition (`uname(2)` failing; its answer empty, `.`,
/// `..`, or a word with a `/`). Oracle: specification -- the running kernel's release names its
/// modules' directory, and a release not known is said with its cause, the program ending with 1
/// and listening to nothing, never looking for the tables in the directory of all releases or
/// outside it.
#[test]
fn started_to_serve_without_the_kernel_s_release_says_why_and_ends() {
    let machine = Machine::new();
    let root = rooted(&machine);
    let unnamed = |release: &str| {
        format!(
            "uname(2) answered {release:?} as the running kernel's release, which names no \
             directory"
        )
    };
    for (answer, cause) in [
        (
            Err(Errno::FAULT),
            format!(
                "uname(2) did not answer the running kernel's release: {}",
                Errno::FAULT
            ),
        ),
        (Ok(""), unnamed("")),
        (Ok("."), unnamed(".")),
        (Ok(".."), unnamed("..")),
        (Ok("../6.12.0-test"), unnamed("../6.12.0-test")),
    ] {
        let (_wake, told) = UnixStream::pair().expect("a pair");
        let mut journal = Vec::new();
        assert_eq!(
            program::started(
                &invoked(&["serve"]),
                &root,
                || Ok(Told(told)),
                || answer.map(|release| release.as_bytes().to_vec()),
                None,
                &mut journal
            ),
            1
        );
        let said = String::from_utf8_lossy(&journal);
        assert_eq!(
            said,
            format!(
                "<3>[{}] the kernel's modules and their tables cannot be found, so no driver is \
                 loaded for a device plugged in -- the release is the running kernel's own word, \
                 which nothing here can mend, a defect of the machine's to report: {cause}\n",
                KERNEL_RELEASE_UNKNOWN.name
            ),
        );
    }
}

/// Verifies: REQ-PERIPHERAL-19. Technique: partition (the release a machine hands the program).
/// Oracle: the kernel's other word -- what `uname(2)` answers is the release
/// `/proc/sys/kernel/osrelease` shows a test no walls confine, the one the program, confined by
/// `ProcSubset=pid`, is not shown.
#[test]
fn the_running_kernel_s_release_is_the_one_its_proc_file_shows() {
    let shown = std::fs::read("/proc/sys/kernel/osrelease").expect("the kernel's release file");
    assert_eq!(
        program::running_release(),
        Ok(shown.trim_ascii_end().to_vec())
    );
}

/// Verifies: REQ-PERIPHERAL-19. Technique: partition. Oracle: specification.
/// The program started as `serve` on a machine's root: announcements that
/// cannot be listened to end it with 1, said; listened to, it decides what
/// the machine started with from the running kernel's tables, tells systemd
/// it is up on the socket systemd named, and ends with 1 once they are no
/// longer heard; an invocation of no command, which the tree never gives,
/// the usage status.
#[test]
fn started_to_serve_listens_tells_systemd_and_ends_where_it_cannot_go_on() {
    let machine = Machine::new();
    machine.plug("1-1", KEYBOARD, false);
    let root = rooted(&machine);
    let mut journal = Recording::default();
    let refused = || -> Result<Told, kernel::Error> {
        Err(kernel::Error::Listen(atomos_syscall_process::Errno::ACCESS))
    };
    assert_eq!(
        program::started(
            &invoked(&["serve"]),
            &root,
            refused,
            released(),
            None,
            &mut journal
        ),
        1
    );
    assert_eq!(
        journal.said(),
        [USB_ANNOUNCEMENTS_UNHEARD.name],
        "{journal:?}"
    );
    assert_eq!(journal.entries[0].priority, Priority::Error);
    // On a seat, logind waits for its delay lock on the way to sleep: its
    // own program and libraries are held first (decision 0400).
    let mut journal = Recording::default();
    let seated = invoked(&["serve", "--seat", "seat0"]);
    assert_eq!(
        program::started(&seated, &root, refused, released(), None, &mut journal),
        1
    );
    let said = journal.said();
    assert_eq!(
        said.last(),
        Some(&USB_ANNOUNCEMENTS_UNHEARD.name),
        "{journal:?}"
    );
    let held = journal
        .entries
        .iter()
        .find(|entry| entry.message.map(|message| message.name) == Some(USB_OWN_FILES_HELD.name))
        .unwrap_or_else(|| panic!("its own files held: {journal:?}"));
    assert_eq!(held.priority, Priority::Info);
    assert!(
        held.text.starts_with("holds its own ")
            && held
                .text
                .ends_with("B, in memory while logind waits for it"),
        "{}",
        held.text
    );
    let systemd = machine.directory.path().join("notify");
    let socket = std::os::unix::net::UnixDatagram::bind(&systemd).expect("systemd's socket");
    let (wake, told) = UnixStream::pair().expect("a pair");
    drop(wake);
    let mut journal = Recording::default();
    let notify = systemd.to_str().expect("a path");
    let status = program::started(
        &invoked(&["serve"]),
        &root,
        || Ok(Told(told)),
        released(),
        Some(notify),
        &mut journal,
    );
    assert_eq!(status, 1);
    let mut told = [0_u8; 64];
    // Told before the run ended: the datagram waits there already.
    socket.set_nonblocking(true).expect("not waited for");
    let length = socket.recv(&mut told).expect("told");
    assert_eq!(&told[..length], b"READY=1");
    assert!(
        journal.of(&MODULE_TABLES_UNFORMED).is_empty(),
        "{journal:?}"
    );
    // The announcements ended: said, and the run with them.
    assert_eq!(
        journal.said().last(),
        Some(&USB_ANNOUNCEMENTS_UNHEARD.name),
        "{journal:?}"
    );
    // What it started with decided: the keyboard configured, its interface
    // coming with the next round, which no announcement makes here.
    assert_eq!(machine.switch("1-1", "1-1"), "1", "{journal:?}");
    // An invocation of no command, which only a hand-made one is: the
    // usage status, and nothing said -- the tree's reading says a refusal.
    let no_command = Invocation {
        path: vec![COMMAND_LINE.root],
        given: Vec::new(),
        operands: Vec::new(),
        assigned: Vec::new(),
    };
    let mut journal = Recording::default();
    assert_eq!(
        program::started(&no_command, &root, refused, released(), None, &mut journal),
        2
    );
    assert!(journal.entries.is_empty(), "{journal:?}");
}

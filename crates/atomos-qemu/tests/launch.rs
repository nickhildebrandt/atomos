// SPDX-License-Identifier: Apache-2.0

//! A described machine started with its TPM ([`atomos_qemu::launch`]), the
//! one place that starts `swtpm` and `swtpm_setup` and asks the machine to
//! start QEMU (CONTRIBUTING §15.9): its TPM as fresh as its disk, what QEMU
//! says in the machine's own log, its lines connected and kept, and the one
//! watch of what it says, which ends at what its caller looks for, at
//! QEMU's end, at a halt or at its patience. QEMU and its TPM are Debian's,
//! which the stages that run the crates' tests install (ci/tools.tsv); a
//! process of the test's own stands for QEMU where what is asked is the
//! launch's own part.

use std::io::{BufRead as _, Read as _, Write as _};
use std::num::NonZeroU32;
use std::os::fd::AsFd as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::time::Duration;

use atomos_error::said;
use atomos_qemu::directory::Directory;
use atomos_qemu::launch::{Error, Launched, Life, Look, Unsaid, Wall, launch, manufactured};
use atomos_qemu::machine::{
    Accelerator, BLOCK, Bus, Card, Disk, Display, Format, HardwareAddress, Hypervisor, Identity,
    Machine, Network, Port, Processor, Reboot, Serial, Sound, Start, TESTD_PORT, Written,
    mebibytes,
};
use atomos_qemu::serial::{Ending, Log, Unwatched};
use atomos_qemu::tpm::Tpm;
use atomos_syscall::process::ChildStatus;
use atomos_testkit::run::cleared_environment;
use atomos_testkit::timeout::Timeout;

/// A machine of `directory` on the emulator -- no KVM asked of the host --
/// held before its first instruction, with a TPM, a serial line typed at, a
/// line to its daemon and no disk: every device made, nothing run.
fn held(directory: &Path) -> Machine {
    Machine {
        accelerator: Accelerator::Emulated,
        processor: Processor::Newest,
        withheld: Vec::new(),
        processors: NonZeroU32::MIN,
        memory: mebibytes(64),
        identity: Identity::Virtual,
        reboot: Reboot::Ends,
        start: Start::Held,
        clock: None,
        directory: directory.to_owned(),
        variables: directory.join("vars.fd"),
        tpm: Some(Tpm::named(directory, "tpm").expect("a name")),
        serial: Serial::Socket {
            socket: directory.join("serial.sock"),
            log: directory.join("serial.log"),
            listens: true,
        },
        monitor: directory.join("qmp.sock"),
        disks: Vec::new(),
        cards: Vec::new(),
        handed: Vec::new(),
        credentials: Vec::new(),
        ports: vec![Port {
            name: TESTD_PORT.to_owned(),
            socket: directory.join("asked.sock"),
            log: None,
        }],
        display: Display::None,
        sound: Sound::None,
        measurement: None,
    }
}

/// The firmware's variables of `machine` written, Debian's store as it
/// ships, which the stages that run this install.
fn with_variables(machine: Machine) -> Machine {
    std::fs::copy(atomos_qemu::VARIABLES, &machine.variables).expect("Debian's store");
    machine
}

/// A directory of the test's own whose path alone is longer than a
/// socket's address holds: every socket of a machine there is reached by
/// its name in the directory.
fn deep(temporary: &tempfile::TempDir) -> PathBuf {
    let deep = temporary
        .path()
        .join("a-directory-that-lies-deeper-than-a-socket-s-address-holds".repeat(2));
    std::fs::create_dir_all(&deep).expect("made");
    deep
}

/// A process of the test's own standing for a QEMU that runs.
fn running() -> Child {
    atomos_testkit::run::command("sleep")
        .arg("60")
        .spawn()
        .expect("sleep runs")
}

/// A process of the test's own standing for a QEMU that ended at once and
/// is not reaped yet.
fn ended_at_once() -> Child {
    let child = atomos_testkit::run::command("true")
        .spawn()
        .expect("true runs");
    assert_eq!(
        atomos_testkit::processes::ended_within(child.id(), Timeout::Answer.duration()),
        Ok(true),
        "it never ended"
    );
    child
}

/// `machine`, its QEMU `qemu`, a process of the test's own held as QEMU is
/// ([`Launched::adopted`]), that said `first` first.
fn stood_in(machine: &Machine, qemu: Child, first: &str) -> Launched {
    std::fs::write(machine.directory.join("serial.log"), first).expect("what it said");
    let qemu = Hypervisor::adopted(qemu).expect("held by its pidfd");
    Launched::adopted(qemu, machine, &machine.directory.join("qemu.log"))
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// `said` appended to the log at `serial`, as QEMU appends what the
/// machine says.
fn appended(serial: &Path, said: &str) {
    std::fs::OpenOptions::new()
        .append(true)
        .open(serial)
        .and_then(|mut log| log.write_all(said.as_bytes()))
        .expect("said");
}

/// What the TPM's state holds of its seeds, which tell one TPM from another.
fn seeds(tpm: &Tpm) -> Vec<u8> {
    std::fs::read(tpm.state().join("tpm2-00.permall")).expect("manufactured")
}

/// A look that never finds what it looks for: as [`Launched::watch`]
/// takes it.
type Never = fn(&Log, Option<Ending>) -> Result<Look<()>, Error>;

/// [`Never`]'s one look.
const NEVER: Never = |_, _| Ok(Look::Continue(None));

#[test]
fn a_byte_that_is_not_text_does_not_take_the_rest_with_it() {
    // Requirement: what a machine and its QEMU said is read lossily, so
    // that one byte that is no UTF-8 -- a driver's, a firmware's -- leaves
    // the rest to be watched for. Technique: partition -- a byte no UTF-8
    // sequence holds, amid text, in the serial log and in QEMU's.
    // Oracle: the text around it, there.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let launched = stood_in(&held(at), running(), "");
    std::fs::write(launched.serial(), b"before \xff after\nPROBE done\n").expect("written");
    std::fs::write(launched.log(), b"qemu \xfe said\n").expect("written");
    let said = launched.said();
    assert!(said.starts_with("before "), "{said:?}");
    assert!(said.contains("PROBE done\n"), "{said:?}");
    let qemu_said = launched.qemu_said();
    assert!(
        qemu_said.starts_with("qemu ") && qemu_said.ends_with(" said\n"),
        "{qemu_said:?}"
    );
}

#[test]
fn a_fresh_tpm_is_manufactured_anew_at_every_start_and_a_kept_one_once() {
    // Requirement: §15.9 (a machine's TPM as fresh as its disk at every
    // start) and the harness keeping a disk with its TPM. Technique: state
    // transition of a TPM's state -- none, manufactured, manufactured again
    // fresh, manufactured again kept. Oracle: the seeds swtpm_setup makes,
    // which only a new manufacture changes, and the run's one authority,
    // which certifies them all.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let tpm = Tpm::named(temporary.path(), "gw.tpm").expect("a name");
    manufactured(&tpm, Life::Fresh, &Timeout::Answer)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let first = seeds(&tpm);
    let log = std::fs::read_to_string(tpm.log()).expect("its log");
    for manufactured in [
        "Successfully created EK certificate locally.",
        "Successfully created platform certificate locally.",
        "Successfully activated PCR banks sha256,sha384 among ",
        "Successfully authored TPM state.",
    ] {
        assert!(log.contains(manufactured), "{manufactured:?} in:\n{log}");
    }
    let authority = tpm.manufacturer().directory().join("issuercert.pem");
    let certified_by = std::fs::read(&authority).expect("the run's authority");
    // Fresh again: its own seeds, nothing an earlier start left, in a log of
    // its own.
    manufactured(&tpm, Life::Fresh, &Timeout::Answer).expect("manufactured again");
    let second = seeds(&tpm);
    assert_ne!(second, first, "nothing an earlier start left");
    let log = std::fs::read_to_string(tpm.log()).expect("its log");
    assert_eq!(
        log.matches("Successfully authored TPM state.").count(),
        1,
        "{log}"
    );
    // Kept: the TPM it had, its log added to.
    manufactured(&tpm, Life::Kept, &Timeout::Answer).expect("kept");
    assert_eq!(seeds(&tpm), second, "the TPM it had");
    assert!(
        std::fs::read_to_string(tpm.log())
            .expect("its log")
            .starts_with(&log),
        "added to"
    );
    // A second machine of the run: a TPM of its own, by the same authority.
    let neighbour = Tpm::named(temporary.path(), "files.tpm").expect("a name");
    manufactured(&neighbour, Life::Kept, &Timeout::Answer).expect("manufactured");
    assert_ne!(seeds(&neighbour), second, "one TPM's seeds are another's");
    assert_eq!(
        std::fs::read(&authority).expect("kept"),
        certified_by,
        "one authority a run"
    );
}

#[test]
fn a_tpm_whose_state_or_log_cannot_be_made_or_that_is_not_manufactured_is_said() {
    // Requirement: a TPM that cannot be manufactured is said with what its
    // manufacturer said, and a state the failed manufacture made is taken
    // away, so that no TPM half made is kept. Technique: partition of the
    // ways a manufacture fails -- its state a file, for a fresh and a kept
    // TPM; its log a directory; its patience spent; its authority no
    // authority. Oracle: [`Error`]'s variants and what swtpm_setup said,
    // quoted.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let tpm = Tpm::named(at, "gw.tpm").expect("a name");
    std::fs::write(tpm.state(), b"").expect("written");
    for life in [Life::Fresh, Life::Kept] {
        let refused = manufactured(&tpm, life, &Timeout::Answer).expect_err("no state");
        assert!(
            matches!(&refused, Error::Unmade { file, .. } if *file == tpm.state()),
            "{life:?}: {}",
            said(&refused)
        );
    }
    std::fs::remove_file(tpm.state()).expect("removed");
    std::fs::create_dir(tpm.log()).expect("made");
    let refused = manufactured(&tpm, Life::Fresh, &Timeout::Answer).expect_err("no log");
    assert!(
        matches!(&refused, Error::Unmade { file, .. } if *file == tpm.log()),
        "{}",
        said(&refused)
    );
    assert!(!tpm.state().exists(), "the state it made taken away");
    std::fs::remove_dir(tpm.log()).expect("removed");
    // No time at all: stopped, and said.
    let refused = manufactured(&tpm, Life::Fresh, &Wall(Duration::ZERO)).expect_err("no time");
    assert_eq!(
        said(&refused),
        format!(
            "/usr/bin/swtpm_setup did not manufacture {} within its patience, and was stopped \
             (its log: {}): 0.0 s passed by the clock",
            tpm.state().display(),
            tpm.log().display()
        )
    );
    assert!(!tpm.state().exists(), "the state it made taken away");
    // An authority that is none: its certificate and key not what
    // certtool reads, so no endorsement key is certified.
    let authority = tpm.manufacturer();
    authority.readied().expect("readied");
    for file in ["signkey.pem", "issuercert.pem"] {
        std::fs::write(authority.directory().join(file), b"no key").expect("written");
    }
    let refused = said(&manufactured(&tpm, Life::Fresh, &Timeout::Answer).expect_err("refused"));
    assert!(
        refused.starts_with(&format!(
            "/usr/bin/swtpm_setup did not manufacture {}: it ended (exit status: ",
            tpm.state().display()
        )) && refused.contains("\nit said:\n  "),
        "{refused}"
    );
    assert!(!tpm.state().exists(), "the state it made taken away");
    // A kept TPM not manufactured before: none half made kept for the
    // next start.
    manufactured(&tpm, Life::Kept, &Timeout::Answer).expect_err("refused");
    assert!(!tpm.state().exists(), "the state it made taken away");
}

#[test]
fn a_machine_is_watched_until_it_said_enough_its_qemu_ended_it_halted_or_its_patience_is_spent() {
    // Requirement: one watch for both callers -- whole lines judged, one
    // halt, QEMU's end asked before what it said is read. Technique:
    // partition of how a watch ends. Oracle: what it returns, and the log
    // it read, with everything the machine said.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let machine = held(at);
    let launched = stood_in(&machine, running(), "booting\nTESTD ok a:one\nhalf");
    let mut log = launched.followed().expect("followed");
    let enough = launched
        .watch(&mut log, &Timeout::Answer, &[], |log, _| {
            Ok::<_, Error>(if log.words().contains("TESTD ok a:one") {
                Look::Break(log.text().into_owned())
            } else {
                Look::Continue(None)
            })
        })
        .expect("watched");
    assert_eq!(
        enough.expect("enough"),
        "booting\nTESTD ok a:one\nhalf",
        "all it said, the line still being written too"
    );
    assert_eq!(
        log.words(),
        "booting\nTESTD ok a:one\n",
        "whole lines alone"
    );
    // No patience at all: spent, and said in its measure.
    let waited = launched
        .watch(&mut log, &Wall(Duration::ZERO), &[], NEVER)
        .expect("watched");
    let Err(Unsaid::Spent(spent)) = waited else {
        panic!("spent: {waited:?}");
    };
    assert_eq!(said(&spent), "0.0 s passed by the clock");
    // What the watch is asked to do meanwhile and fails at ends it.
    let failed = launched.watch(&mut log, &Timeout::Answer, &[], |_, _| {
        Err::<Look<()>, _>(Error::Undaemoned)
    });
    assert!(matches!(failed, Err(Error::Undaemoned)), "{failed:?}");
    // A halt ends it at once.
    appended(
        launched.serial(),
        " done\n[    8.7] reboot: System halted\n",
    );
    let halted = launched
        .watch(&mut log, &Timeout::Boot, &[], NEVER)
        .expect("watched");
    assert!(matches!(halted, Err(Unsaid::Halted)), "{halted:?}");
    assert!(
        log.words()
            .ends_with("half done\n[    8.7] reboot: System halted\n")
    );
    drop(launched);
    // QEMU's end: all it wrote before it read, and its status.
    let ended = stood_in(&machine, ended_at_once(), "could not set up\nhalf");
    let mut log = ended.followed().expect("followed");
    let watched = ended
        .watch(&mut log, &Timeout::Boot, &[], NEVER)
        .expect("watched");
    let Err(Unsaid::Ended(status)) = watched else {
        panic!("its QEMU ended: {watched:?}");
    };
    assert_eq!(status, ChildStatus::Exited(0));
    assert_eq!(log.text(), "could not set up\nhalf");
    assert_eq!(ended.ended().expect("asked"), Some(status));
}

#[test]
fn a_watch_is_woken_by_what_the_machine_says_and_by_a_word_of_what_it_was_told_to_hear() {
    // Requirement: a watch looks again at each line the machine ends and
    // at each word of another it listens to -- an event, never a poll
    // (§5d rule 44) -- and at the moment its look asks for. Technique: a
    // thread of the test's own writes a line, then says a word on a
    // socket the watch was told; the look asks for a moment just past.
    // Oracle: what woke each look, and its ends long before its patience.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let launched = stood_in(&held(at), running(), "booting\n");
    let mut log = launched.followed().expect("followed");
    let (heard, word) = UnixStream::pair().expect("a pair");
    heard.set_nonblocking(true).expect("not blocking");
    let serial = launched.serial().to_owned();
    let speaker = std::thread::spawn(move || {
        appended(&serial, "Welcome\n");
        (&word).write_all(b"!").expect("a word");
        word
    });
    let mut woken = Vec::new();
    let patience = Timeout::Answer;
    let watched = launched
        .watch(&mut log, &patience, &[heard.as_fd()], |log, by| {
            woken.push(by);
            Ok::<_, Error>(
                if log.words().contains("Welcome") && woken.contains(&Some(Ending::Told)) {
                    Look::Break(())
                } else {
                    Look::Continue(None)
                },
            )
        })
        .expect("watched");
    assert!(watched.is_ok(), "{watched:?}");
    assert_eq!(woken.first(), Some(&None), "a first look, woken by nothing");
    drop(speaker.join().expect("the speaker"));
    // A moment of its own, asked for by its look: woken at it, though
    // nothing is said.
    let began = std::time::Instant::now();
    let due = began;
    let mut wakes = Vec::new();
    let watched = launched
        .watch(&mut log, &patience, &[], |_, by| {
            wakes.push(by);
            Ok::<_, Error>(if by == Some(Ending::Deadline) {
                Look::Break(())
            } else {
                Look::Continue(Some(due))
            })
        })
        .expect("watched");
    assert!(watched.is_ok(), "{watched:?}");
    assert_eq!(wakes, [None, Some(Ending::Deadline)]);
    assert!(
        began.elapsed() < patience.duration(),
        "woken at its moment, not at its patience"
    );
    // One it was told to hear that cannot be read -- a directory, ready to
    // poll and refused to read: said as that one, never as the serial log.
    let unreadable = std::fs::File::open(at).expect("the directory");
    let refused = launched
        .watch(&mut log, &patience, &[unreadable.as_fd()], |_, by| {
            Ok::<_, Error>(if by.is_none() {
                Look::Continue(None)
            } else {
                Look::Break(())
            })
        })
        .expect_err("refused");
    assert!(
        matches!(
            &refused,
            Error::Untold(Unwatched::Told { which: 0, source })
                if source.kind() == std::io::ErrorKind::IsADirectory
        ),
        "{}",
        said(&refused)
    );
    assert_eq!(
        said(&refused),
        "the watch of what the machine says cannot go on: descriptor 0 of those the wait \
         listens to cannot be read: Is a directory (os error 21)"
    );
}

/// The variable that makes this binary's test of a descriptor not held
/// twice its child, which holds a machine with one descriptor left.
const STARVED: &str = "ATOMOS_QEMU_LAUNCH_STARVED";

#[test]
fn a_qemu_whose_descriptor_cannot_be_held_twice_is_said_so() {
    // Fault injection: the process's descriptors all taken but the one the
    // launch opens its directory by, so that holding QEMU's pidfd a second
    // time finds none (`EMFILE`). In a child of this binary's own -- the
    // limit is the whole process's. Oracle: `dup(2)`'s refusal, said as
    // the pidfd not held, not as a program's end not waited for.
    if let Some(at) = std::env::var_os(STARVED) {
        let machine = held(Path::new(&at));
        let qemu = Hypervisor::adopted(running()).expect("held by its pidfd");
        atomos_syscall::process::setrlimit(
            atomos_syscall::process::Resource::Nofile,
            atomos_syscall::process::Rlimit {
                current: Some(256),
                maximum: Some(256),
            },
        )
        .expect("a lower limit");
        let mut taken = Vec::new();
        while let Ok(file) = std::fs::File::open("/dev/null") {
            taken.push(file);
        }
        drop(taken.pop());
        let refused = Launched::adopted(qemu, &machine, &machine.directory.join("qemu.log"))
            .expect_err("no descriptor left");
        drop(taken);
        assert!(
            matches!(&refused, Error::Unheld(source) if source.raw_os_error() == Some(24)),
            "{}",
            said(&refused)
        );
        assert_eq!(
            said(&refused),
            "QEMU's process descriptor cannot be held twice: Too many open files (os error 24)"
        );
        return;
    }
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let mut child = atomos_testkit::run::test_started(
        "a_qemu_whose_descriptor_cannot_be_held_twice_is_said_so",
        STARVED,
        temporary.path(),
    )
    .expect("started");
    assert!(
        atomos_testkit::run::ended(&child, Timeout::Answer).expect("waited for"),
        "ended within its bound"
    );
    assert!(
        child.wait().expect("its status").success(),
        "the child's test held"
    );
}

#[test]
fn a_machine_s_end_is_heard_by_its_watch_however_often_it_was_asked() {
    // Requirement: a machine's end is said by the one watch at once, its
    // status kept once it was reaped -- every look asks for it. Technique:
    // state transition -- running, ended and reaped, watched again.
    // Oracle: its status, and none while it runs.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let running = stood_in(&held(at), running(), "");
    assert_eq!(running.ended().expect("asked"), None);
    let ended = stood_in(&held(at), ended_at_once(), "");
    let status = ended.ended().expect("asked").expect("ended");
    let mut log = ended.followed().expect("followed");
    for _ in 0..2 {
        let watched = ended
            .watch(&mut log, &Timeout::Answer, &[], NEVER)
            .expect("watched");
        assert!(
            matches!(watched, Err(Unsaid::Ended(again)) if again == status),
            "{watched:?}"
        );
    }
}

#[test]
fn a_line_is_connected_once_and_kept_for_the_machine_s_life_and_refused_once_qemu_is_gone() {
    // Requirement: the serial line typed at and the line to the daemon are
    // QEMU's sockets below its directory, listened on from before it
    // starts, connected once and kept (a client that comes and goes leaves
    // QEMU's line refusing), drained of what the machine says on them, and
    // said as ended once nothing listens. Technique: state transition of a
    // line -- not listened on, connected, written, its other end gone.
    // Oracle: what QEMU's end of each line reads, and [`Error`]'s variants.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = deep(&temporary);
    let machine = held(&at);
    let launched = stood_in(&machine, running(), "");
    // No socket at all: said, by the line's name, as no line.
    let unopened = launched.typed().expect_err("no socket");
    assert!(
        matches!(&unopened, Error::Unopened { socket, .. } if *socket == at.join("serial.sock")),
        "{}",
        said(&unopened)
    );
    let directory = Directory::open(&at).expect("the run's directory");
    let listening = |name: &str| {
        UnixListener::bind(directory.address(&at.join(name)).expect("an address"))
            .expect("QEMU's end")
    };
    let (serial, asked) = (listening("serial.sock"), listening("asked.sock"));
    launched.type_at("root\r").expect("typed");
    // The same line, kept: one connection.
    launched.type_at("again\r").expect("typed");
    let (mut qemu_s, _) = serial.accept().expect("connected once");
    serial.set_nonblocking(true).expect("not blocking");
    assert!(serial.accept().is_err(), "no second connection");
    // What the machine says on it is read, and never fills it.
    qemu_s
        .write_all(&vec![b'x'; 16 << 20])
        .expect("drained by the reader");
    let mut heard = [0_u8; 11];
    qemu_s.read_exact(&mut heard).expect("typed");
    assert_eq!(&heard, b"root\ragain\r");
    launched.tell("ask").expect("said");
    let (daemon, _) = asked.accept().expect("connected");
    let mut line = String::new();
    std::io::BufReader::new(&daemon)
        .read_line(&mut line)
        .expect("heard");
    assert_eq!(line, "ask\n");
    // Asked for again: the line it has, and no second connection.
    launched.asked().expect("the same line");
    asked.set_nonblocking(true).expect("not blocking");
    assert!(asked.accept().is_err(), "no second connection");
    // Its other end gone: what is said is said to be unwritten.
    drop(daemon);
    drop(asked);
    let mut refused = launched.tell("ask");
    // The first write after the peer closed may still be taken by the
    // kernel; the next is refused.
    if refused.is_ok() {
        refused = launched.tell("ask");
    }
    assert!(
        matches!(&refused, Err(Error::Unwritten { socket, .. }) if *socket == at.join("asked.sock")),
        "{refused:?}"
    );
    // Its machine dropped: the line's end heard at once, though its reader
    // held a copy of it.
    drop(launched);
    let mut rest = Vec::new();
    qemu_s.read_to_end(&mut rest).expect("its end");
    assert!(rest.is_empty(), "nothing more typed");
    // A machine described without either line has none.
    let bare = Machine {
        serial: Serial::Logged {
            log: at.join("serial.log"),
        },
        ports: Vec::new(),
        ..held(&at)
    };
    let without = stood_in(&bare, running(), "");
    assert!(matches!(without.type_at("root\r"), Err(Error::Untyped)));
    assert!(matches!(without.tell("ask"), Err(Error::Undaemoned)));
}

#[test]
fn a_machine_that_cannot_be_launched_is_refused_before_anything_starts_saying_why() {
    // Requirement: a machine that cannot be started leaves nothing running
    // and says why, in typed errors. Technique: partition of what a launch
    // finds before it starts anything. Oracle: [`Error`]'s variants, each
    // naming what it is about.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let refused = |machine: &Machine| {
        launch(
            machine,
            cleared_environment(),
            &at.join("qemu.log"),
            &Timeout::Answer,
        )
        .expect_err("refused")
    };
    let card = |slot| Card {
        address: HardwareAddress([0x52, 0x54, 0, 0, 0, slot]),
        slot: Some(0x10),
        network: Network::User {
            forwards: Vec::new(),
        },
        capture: None,
    };
    let clashing = Machine {
        cards: vec![card(1), card(2)],
        ..held(at)
    };
    assert!(
        matches!(refused(&clashing), Error::Described(_)),
        "told to QEMU first"
    );
    let nowhere = held(&at.join("missing"));
    assert!(matches!(
        refused(&nowhere),
        Error::Directory { directory, .. } if directory == at.join("missing")
    ));
    // A socket of its monitor's, or of its daemon's line, whose name is
    // longer than a socket's address holds after the directory's own.
    let unaddressed = [
        Machine {
            monitor: at.join("n".repeat(100)),
            ..held(at)
        },
        Machine {
            ports: vec![Port {
                name: TESTD_PORT.to_owned(),
                socket: at.join("n".repeat(100)),
                log: None,
            }],
            ..held(at)
        },
    ];
    for machine in &unaddressed {
        let refused = refused(machine);
        assert!(
            matches!(refused, Error::Unaddressed(_)),
            "{}",
            said(&refused)
        );
    }
    let bench = Machine {
        identity: Identity::Bench {
            table: at.join("missing/bios.smbios"),
        },
        ..held(at)
    };
    assert!(matches!(
        refused(&bench),
        Error::Unmade { file, .. } if file == at.join("missing/bios.smbios")
    ));
    let unlogged = launch(
        &held(at),
        cleared_environment(),
        &at.join("missing/qemu.log"),
        &Timeout::Answer,
    )
    .expect_err("no log");
    assert!(matches!(
        unlogged,
        Error::Unmade { file, .. } if file == at.join("missing/qemu.log")
    ));
    // Its TPM's state a file: its TPM said, nothing started.
    std::fs::write(at.join("tpm"), b"").expect("written");
    assert!(matches!(
        refused(&held(at)),
        Error::Unmade { file, .. } if file == at.join("tpm")
    ));
}

#[test]
fn a_fresh_tpm_whose_emulator_cannot_be_started_is_taken_away() {
    // Requirement: a fresh TPM lives no longer than its machine's start,
    // a failed one included: nothing a start that failed made is left.
    // Technique: fault injection -- a TPM whose socket's name is longer
    // than a socket's address holds. Oracle: the error, naming the socket,
    // and no state left.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let machine = with_variables(held(at));
    // A name whose socket's address is longer than a socket's holds: its
    // state and log made, its socket never bound.
    let tpm = Tpm::named(at, &"t".repeat(100)).expect("a name");
    let machine = Machine {
        tpm: Some(tpm.clone()),
        ..machine
    };
    let refused = launch(
        &machine,
        cleared_environment(),
        &at.join("qemu.log"),
        &Timeout::Answer,
    )
    .expect_err("no socket");
    assert!(
        matches!(&refused, Error::Unmade { file, .. } if *file == tpm.socket()),
        "{}",
        said(&refused)
    );
    assert!(!tpm.state().exists(), "the fresh state taken away");
    // A kept TPM whose emulator cannot be started: manufactured, and kept
    // for the start after.
    let disk = at.join("disk.raw");
    std::fs::File::create(&disk)
        .and_then(|file| file.set_len(1 << 20))
        .expect("a disk");
    let kept = Machine {
        disks: vec![Disk {
            file: disk,
            format: Format::Raw,
            bus: Bus::Virtio,
            slot: None,
            serial: None,
            written: Written::Kept,
            boot_order: Some(0),
            block: BLOCK,
        }],
        ..machine
    };
    assert_eq!(Life::of(&kept), Life::Kept);
    launch(
        &kept,
        cleared_environment(),
        &at.join("qemu.log"),
        &Timeout::Answer,
    )
    .expect_err("no socket");
    assert!(tpm.state().is_dir(), "the kept state kept");
}

#[test]
fn a_serial_line_whose_log_is_gone_cannot_be_followed_and_says_which() {
    // Requirement: a watch's log that cannot be followed is said by its
    // path. Technique: fault injection -- the serial log taken away under
    // a machine. Oracle: [`Error::Unread`] naming it.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let launched = stood_in(&held(at), running(), "");
    std::fs::remove_file(launched.serial()).expect("taken away");
    let unread = launched.followed().expect_err("no log");
    assert!(
        matches!(&unread, Error::Unread { log, .. } if log == launched.serial()),
        "{}",
        said(&unread)
    );
}

#[test]
fn a_machine_qemu_refuses_says_so_in_its_own_log_and_not_in_another_s() {
    // Requirement: a refusal of QEMU's in a parallel run is said of the
    // machine it refused, in that machine's own log. Technique: two
    // machines launched at once, each refused for a disk of its own that is
    // not there. Oracle: QEMU's own words, each naming its file, in each
    // machine's log alone; and each fresh TPM taken away once its QEMU
    // ended.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let machines: Vec<(PathBuf, Machine)> = ["router", "client"]
        .iter()
        .map(|name| {
            let at = temporary.path().join(name);
            std::fs::create_dir(&at).expect("made");
            let disk = at.join(format!("{name}-is-not-there.qcow2"));
            let machine = with_variables(Machine {
                disks: vec![Disk {
                    file: disk.clone(),
                    format: Format::Qcow2,
                    bus: Bus::Virtio,
                    slot: None,
                    serial: None,
                    written: Written::Discarded,
                    boot_order: Some(0),
                    block: BLOCK,
                }],
                start: Start::Running,
                ..held(&at)
            });
            (disk, machine)
        })
        .collect();
    let launched: Vec<Launched> = machines
        .iter()
        .map(|(_, machine)| {
            launch(
                machine,
                cleared_environment(),
                &machine.directory.join("qemu.log"),
                &Timeout::Answer,
            )
            .unwrap_or_else(|error| panic!("{}", said(&error)))
        })
        .collect();
    for (index, ((disk, machine), launched)) in machines.iter().zip(&launched).enumerate() {
        let mut log = launched.followed().expect("followed");
        let watched = launched
            .watch(&mut log, &Timeout::Boot, &[], NEVER)
            .expect("watched");
        let Err(Unsaid::Ended(status)) = watched else {
            panic!("QEMU refused it: {watched:?}");
        };
        assert_ne!(status, ChildStatus::Exited(0), "refused");
        let qemu_said = launched.qemu_said();
        assert!(
            qemu_said.contains(&disk.display().to_string()),
            "{qemu_said}"
        );
        let (other, _) = &machines[1 - index];
        assert!(
            !qemu_said.contains(&other.display().to_string()),
            "{qemu_said}"
        );
        assert_eq!(launched.log(), machine.directory.join("qemu.log"));
        // Its TPM stopped with it, and, fresh, taken away.
        let tpm = machine.tpm.as_ref().expect("its TPM");
        assert!(!tpm.state().exists(), "its TPM's state gone with it");
    }
}

#[test]
fn a_machine_launched_runs_on_its_tpm_and_opens_its_lines_until_it_is_dropped() {
    // Requirement: §15.9's start -- the TPM first, then QEMU in its
    // directory, every socket reached by its name there however deep it
    // lies -- and the machine stopped, its fresh TPM taken away, when it is
    // dropped. Technique: one held machine's whole life. Oracle: QEMU
    // running and answering on its lines and QMP, and its process and its
    // TPM's state gone after.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = deep(&temporary);
    let machine = with_variables(held(&at));
    assert_eq!(Life::of(&machine), Life::Fresh, "it has no disk to keep");
    let launched = launch(
        &machine,
        cleared_environment(),
        &at.join("qemu.log"),
        &Timeout::Answer,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(launched.serial(), at.join("serial.log"));
    // Every line listened on from before QEMU started: connected at once.
    let mut monitor = atomos_qemu::monitor::Qmp::connect(launched.monitor())
        .unwrap_or_else(|error| panic!("{}: {}", said(&error), launched.qemu_said()));
    launched
        .typed()
        .unwrap_or_else(|error| panic!("{}: {}", said(&error), launched.qemu_said()));
    launched
        .tell("ask")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let status = monitor
        .asked(r#"{"execute":"query-status"}"#)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(status.contains("\"prelaunch\""), "held: {status}");
    assert_eq!(
        launched.ended().expect("asked"),
        None,
        "{}",
        launched.qemu_said()
    );
    let tpm = machine.tpm.as_ref().expect("its TPM");
    assert!(
        tpm.state().join("tpm2-00.permall").is_file(),
        "manufactured"
    );
    let pid = launched.pid();
    drop(launched);
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "QEMU stopped and waited for"
    );
    assert!(!tpm.state().exists(), "its fresh TPM taken away");
}

#[test]
fn a_machine_whose_disk_is_kept_starts_again_on_the_tpm_it_had() {
    // Requirement: one rule for both callers -- a kept disk keeps its TPM,
    // as a thrown-away one does not (the test above). Technique: state
    // transition across two launches of one machine. Oracle: the TPM's
    // seeds, the same after its second start, and its state there after
    // the machine ended.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let disk = at.join("disk.raw");
    std::fs::File::create(&disk)
        .and_then(|file| file.set_len(1 << 20))
        .expect("a disk");
    let machine = with_variables(Machine {
        disks: vec![Disk {
            file: disk,
            format: Format::Raw,
            bus: Bus::Virtio,
            slot: None,
            serial: None,
            written: Written::Kept,
            boot_order: Some(0),
            block: BLOCK,
        }],
        ..held(at)
    });
    assert_eq!(Life::of(&machine), Life::Kept);
    let tpm = machine.tpm.clone().expect("its TPM");
    let start = || {
        let launched = launch(
            &machine,
            cleared_environment(),
            &at.join("qemu.log"),
            &Timeout::Answer,
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        atomos_qemu::monitor::Qmp::connect(launched.monitor())
            .unwrap_or_else(|error| panic!("{}: {}", said(&error), launched.qemu_said()));
        assert_eq!(
            launched.ended().expect("asked"),
            None,
            "{}",
            launched.qemu_said()
        );
        drop(launched);
        seeds(&tpm)
    };
    let first = start();
    assert_eq!(start(), first, "the TPM it had");
    assert!(tpm.state().is_dir(), "kept after the machine ended");
}

#[test]
#[ignore = "an oracle: needs swtpm, swtpm_setup and tpm2-tools, and the mechanism stage runs it"]
fn every_machine_s_tpm_is_manufactured_as_a_pc_s_by_what_tpm2_tools_ask() {
    // The TCG PC Client profile's TPM, as tpm2-tools read it of the state
    // a machine starts on: SHA-256 and SHA-384 active and SHA-1 not, the
    // RSA and the ECC endorsement keys at their TCG handles, each
    // certified at its NV index, the platform as well, written by the
    // platform and locked -- by the run's authority, not the host's.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let tpm = Tpm::named(at, "gw.tpm").expect("a name");
    manufactured(&tpm, Life::Fresh, &Timeout::Answer)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let served = atomos_testkit::qemu::Served::of(&tpm);
    let asked = |tool: &str, arguments: &[&str]| {
        let out = served
            .tool(tool)
            .args(arguments)
            .output()
            .expect("the tool runs");
        assert!(out.status.success(), "{tool} {arguments:?}: {out:?}");
        out.stdout
    };
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).expect("text");
    let all = "[ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, \
               21, 22, 23 ]";
    assert_eq!(
        text(asked("tpm2_getcap", &["pcrs"])),
        format!(
            "selected-pcrs:\n  - sha1: [ ]\n  - sha256: {all}\n  - sha384: {all}\n  \
             - sha512: [ ]\n"
        )
    );
    assert_eq!(
        text(asked("tpm2_getcap", &["handles-persistent"])),
        "- 0x81010001\n- 0x81010016\n"
    );
    assert_eq!(
        text(asked("tpm2_getcap", &["handles-nv-index"])),
        "- 0x1C00002\n- 0x1C00016\n- 0x1C08000\n"
    );
    for index in ["0x1c00002", "0x1c00016", "0x1c08000"] {
        let public = text(asked("tpm2_nvreadpublic", &[index]));
        for attribute in ["writelocked", "platformcreate", "ppwrite"] {
            assert!(
                public.contains(attribute),
                "{index}: {attribute}:\n{public}"
            );
        }
        // A certificate, issued by the run's authority.
        let certificate = asked("tpm2_nvread", &[index]);
        assert_eq!(certificate.first(), Some(&0x30), "{index}: DER");
        assert!(
            certificate
                .windows(b"swtpm-localca".len())
                .any(|name| name == b"swtpm-localca"),
            "{index}: issued by the run's authority"
        );
    }
    assert!(at.join("tpm-manufacturer/signkey.pem").is_file());
}

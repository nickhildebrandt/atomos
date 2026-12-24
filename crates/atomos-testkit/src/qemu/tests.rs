// SPDX-License-Identifier: Apache-2.0

//! The tests of a machine of the harness: its waits on what it says and
//! how they end, its sockets, its TPM, its firmware, its workspace, and
//! the words of what it said.

use std::io::{BufRead as _, Write as _};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use atomos_qemu::machine::{
    BLOCK, Bus, Disk, Display, Format, Forward, Identity, Network, Serial, Written,
};
use atomos_qemu::tpm::Tpm;
use atomos_syscall::fs::inotify::WatchFlags;

use super::{
    Firmware, Machine, Served, asked, bench, beside, booted_from, card, connected, credential,
    deeper_than_an_address, described, emulated, enclosing, esp, failing, heard, manufactured,
    named_for, plain, prepared, socket_opened, stopped, user_network, waited, whole_lines,
};

/// A caller in a source file of its own, beside this one: the name of a
/// workspace is made of its caller's file (`#[track_caller]`), which a
/// call from this file could not tell from the line inside it. Included
/// rather than a module file, which, declared inside this inline module,
/// would lie in a directory named for it -- a name only the test
/// module's own file may carry.
mod called {
    include!("called.rs");
}

#[test]
fn a_machine_is_prepared_with_each_socket_it_reaches_at_its_address_and_none_left_over() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = deeper_than_an_address(temporary.path());
    let machine = atomos_qemu::machine::Machine {
        ports: vec![asked(&at)],
        ..described(&at)
    };
    // What a machine before left at each socket.
    for left in ["serial.sock", "asked.sock", "qmp.sock"] {
        std::fs::write(at.join(left), b"left behind").expect("written");
    }
    let prepared = prepared(&machine);
    assert_eq!(prepared.arguments, machine.arguments().expect("told"));
    assert_eq!(prepared.serial, at.join("serial.log"));
    assert_eq!(prepared.directory.path(), at);
    let fd = |address: &std::path::Path| {
        address
            .strip_prefix("/proc/self/fd")
            .expect("by the directory's descriptor")
            .to_owned()
    };
    for (socket, name) in [
        (prepared.typed.as_ref().expect("typed at"), "serial.sock"),
        (prepared.testd.as_ref().expect("asked"), "asked.sock"),
    ] {
        assert_eq!(socket.0, at.join(name));
        assert!(fd(&socket.1).ends_with(name), "{}", socket.1.display());
        assert!(!socket.0.exists(), "{name}: none left over");
    }
    assert!(fd(&prepared.qmp).ends_with("qmp.sock"));
    assert!(!at.join("qmp.sock").exists());
    // A line QEMU connects to is none this process types at.
    let connecting = atomos_qemu::machine::Machine {
        serial: atomos_qemu::machine::Serial::Socket {
            socket: at.join("serial.sock"),
            log: at.join("serial.log"),
            listens: false,
        },
        ..described(&at)
    };
    let prepared = super::prepared(&connecting);
    assert!(prepared.typed.is_none() && prepared.testd.is_none());
}

#[test]
#[should_panic(expected = "the machine cannot be told to QEMU: card 0 and card 1")]
fn a_machine_qemu_cannot_be_told_is_not_prepared() {
    let at = Path::new("/run/test");
    let _ = prepared(&atomos_qemu::machine::Machine {
        cards: vec![
            card("52:54:00:00:00:01", Some(0x10), user_network()),
            card("52:54:00:00:00:02", Some(0x10), user_network()),
        ],
        ..described(at)
    });
}

#[test]
#[should_panic(expected = "the machine's directory: ")]
fn a_machine_whose_directory_is_not_there_is_not_prepared() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let _ = prepared(&described(&temporary.path().join("missing")));
}

#[test]
#[should_panic(expected = "and a socket's address holds 107")]
fn a_machine_whose_socket_has_no_address_is_not_prepared() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    // A name QEMU could be told, but which the directory's descriptor
    // leaves no address.
    let _ = prepared(&atomos_qemu::machine::Machine {
        monitor: temporary.path().join("n".repeat(100)),
        ..described(temporary.path())
    });
}

#[test]
fn a_directory_deeper_than_an_address_is_made_below_wherever_it_is_asked_for() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let deep = deeper_than_an_address(temporary.path());
    assert!(deep.is_dir());
    assert!(deep.starts_with(temporary.path()));
    // Longer than an address holds even below the root.
    assert!(
        deeper_than_an_address(temporary.path())
            .strip_prefix(temporary.path())
            .expect("below it")
            .as_os_str()
            .len()
            > atomos_qemu::directory::ADDRESS_LENGTH
    );
}

#[test]
fn machines_on_one_wire_are_started_in_the_deepest_directory_around_their_own() {
    // Each machine in a directory of the test's workspace: the wire in
    // the workspace, the test's own.
    let workspace = Path::new("/var/tmp/atomos-qemu-0a1b2c-0123456789ab");
    let (router, client) = (workspace.join("router"), workspace.join("client"));
    let (router, client) = (router.as_path(), client.as_path());
    assert_eq!(enclosing(&[router, client]), workspace);
    assert_eq!(enclosing(&[router]), router);
    assert_eq!(
        enclosing(&[router, &router.join("beside")]),
        router,
        "one inside the other"
    );
    // Below no common directory but the root: the root.
    assert_eq!(enclosing(&[router, Path::new("/srv/x")]), Path::new("/"));
    // A relative path is no workspace's.
    assert!(std::panic::catch_unwind(|| enclosing(&[router, Path::new("relative")])).is_err());
    // And never a prefix of a name for a directory.
    assert_eq!(
        enclosing(&[Path::new("/var/tmp/ab"), Path::new("/var/tmp/abc")]),
        Path::new("/var/tmp")
    );
    let description = described(client);
    assert_eq!(description.directory, client, "its own, alone on its wires");
}

#[test]
fn a_program_waited_for_ends_or_is_stopped_once_its_patience_is_spent() {
    let started = |program: &str, arguments: &[&str]| {
        crate::run::command(program)
            .args(arguments)
            .spawn()
            .expect("it runs")
    };
    let ended = waited(
        started("true", &[]),
        crate::timeout::Timeout::Answer.duration(),
    );
    assert!(ended.is_some_and(|status| status.success()), "{ended:?}");
    let sleeping = started("sleep", &["60"]);
    let pid = sleeping.id();
    assert_eq!(waited(sleeping, Duration::ZERO), None);
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "stopped and waited for"
    );
}

/// A process of the test's own that ends at once -- this test binary,
/// asked for its list of tests -- standing for a QEMU that ended before
/// it opened anything: ended, and not yet reaped.
fn ended_at_once() -> std::process::Child {
    let child = crate::run::command(std::env::current_exe().expect("this binary"))
        .arg("--list")
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("this binary runs");
    assert_eq!(
        crate::processes::ended_within(child.id(), crate::timeout::Timeout::Answer.duration()),
        Ok(true),
        "it never ended"
    );
    child
}

/// A machine whose QEMU ended before it opened its serial line, as
/// [`Machine::start`] returns one, that said `said` first.
fn ended_before_its_line(workspace: &std::path::Path, said: &str) -> Machine {
    having_said(workspace, said, ended_at_once())
}

/// A machine whose QEMU is `guest`, that said `said`.
fn having_said(workspace: &std::path::Path, said: &str, guest: std::process::Child) -> Machine {
    let serial = workspace.join("serial.log");
    std::fs::write(&serial, said).expect("what it said");
    Machine {
        _directory: atomos_qemu::directory::Directory::open(workspace).expect("its directory"),
        guest,
        serial,
        line: None,
        qmp: workspace.join("qmp.sock"),
        asked: None,
        picture: workspace.join("screen.ppm"),
        tpm: Some(ended_at_once()),
    }
}

#[test]
fn a_serial_line_is_connected_once_it_listens_and_is_none_once_qemu_has_ended() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    // Under a directory deeper than an address: reached at its address.
    let deep = deeper_than_an_address(temporary.path());
    let socket = deep.join("serial.sock");
    let directory = atomos_qemu::directory::Directory::open(&deep).expect("its directory");
    let line = (
        socket.clone(),
        directory.address(&socket).expect("an address"),
    );
    let mut running = ended_at_once();
    assert!(
        connected(&line, &mut running).is_none(),
        "nobody opens it now"
    );
    let _listening = std::os::unix::net::UnixListener::bind(&line.1).expect("a socket");
    assert!(socket.exists(), "bound where its directory is");
    assert!(connected(&line, &mut running).is_some());
    stopped(&mut running);
}

/// A machine whose QEMU still runs -- a process of the test's own that
/// sleeps, stopped as the machine is dropped -- that said `said`.
fn running_having_said(workspace: &std::path::Path, said: &str) -> Machine {
    let sleeping = crate::run::command("sleep")
        .arg("60")
        .spawn()
        .expect("it runs");
    having_said(workspace, said, sleeping)
}

/// What a test failed saying, a panic's message.
fn failed_saying(test: impl FnOnce() -> String) -> String {
    let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(test))
        .expect_err("the wait failed the test");
    payload
        .downcast_ref::<String>()
        .cloned()
        .expect("a message of words")
}

/// State transitions, oracle the serial log written beforehand: a wait
/// whose QEMU has ended is not waited out, and ends `Ended` with all
/// that was said, the half line included; one whose machine halted
/// ends `Halted`; one whose machine goes on saying nothing ends at its
/// patience; one whose line was said returns the whole lines, a line
/// found by its words where escape sequences lie inside them.
/// Verifies: STD-TEST-12, M5.191
#[test]
fn a_wait_ends_with_its_line_or_says_how_it_ended_without_it() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let said = "could not set up host forwarding rule\nhalf a line";
    let machine = ended_before_its_line(temporary.path(), said);
    assert_eq!(
        crate::processes::ended_within(machine.pid(), Duration::ZERO),
        Ok(true)
    );
    let started = std::time::Instant::now();
    let summary = |said: &str| said.contains("TESTD summary");
    assert_eq!(
        machine.try_waiting_for(crate::timeout::Timeout::Boot.duration(), summary),
        Err(super::Unheard {
            cut: super::Cut::Ended,
            said: said.to_owned()
        })
    );
    assert!(started.elapsed() < crate::timeout::Timeout::Answer.duration());
    assert_eq!(
        machine.until(
            &["host forwarding"],
            crate::timeout::Timeout::Boot.duration()
        ),
        "could not set up host forwarding rule\n"
    );
    drop(machine);
    let halted = tempfile::tempdir().expect("a directory of the test's own");
    let machine = running_having_said(halted.path(), "booting\nreboot: System halted\n");
    assert_eq!(
        machine
            .try_waiting_for(crate::timeout::Timeout::Boot.duration(), summary)
            .map_err(|unheard| unheard.cut),
        Err(super::Cut::Halted)
    );
    drop(machine);
    let silent = tempfile::tempdir().expect("a directory of the test's own");
    let machine = running_having_said(silent.path(), "booting\nhalf a li");
    assert_eq!(
        machine.try_waiting_for(Duration::ZERO, summary),
        Err(super::Unheard {
            cut: super::Cut::Patience(Duration::ZERO),
            said: "booting\nhalf a li".to_owned()
        })
    );
    assert_eq!(
        machine.until_any(&["TESTD summary", "booting"], Duration::ZERO),
        "booting\n",
        "the whole lines alone"
    );
    drop(machine);
    // A line systemd colours, escape sequences inside its words, is
    // found by its words and returned as it was said.
    let coloured = tempfile::tempdir().expect("a directory of the test's own");
    let reached = "[  OK  ] Reached target \u{1b}[0;1;39mmulti-user.target\u{1b}[0m.\n";
    let machine = running_having_said(coloured.path(), reached);
    assert_eq!(
        machine.until(&["Reached target multi-user.target"], Duration::ZERO),
        reached
    );
    assert_eq!(
        machine.until_asked("login: ", &["Reached target multi-user"], Duration::ZERO),
        reached
    );
    drop(machine);
    // And one the serial line carries in two writes, the escape
    // sequence and the word cut between them: the first look sees half
    // a line and adds the rest, the next finds the words.
    let split = tempfile::tempdir().expect("a directory of the test's own");
    let (first, rest) = reached.split_at(reached.find("multi-us").expect("the word") + 8);
    let machine = running_having_said(split.path(), first);
    let looks = std::cell::Cell::new(0);
    let found = machine.try_waiting_for(crate::timeout::Timeout::Answer.duration(), |words| {
        looks.set(looks.get() + 1);
        if looks.get() == 1 {
            std::fs::OpenOptions::new()
                .append(true)
                .open(split.path().join("serial.log"))
                .and_then(|mut serial| serial.write_all(rest.as_bytes()))
                .expect("the rest written");
        }
        plain(words).contains("Reached target multi-user.target")
    });
    assert_eq!(found, Ok(reached.to_owned()));
    assert!(looks.get() >= 2, "found on a later look: {}", looks.get());
}

/// Error guessing, oracle the serial log written beforehand: the run
/// that once passed cut off -- a summary waited for and never said --
/// fails each wait, naming what was not said, how the wait ended and
/// the machine's last lines, escape sequences gone; a wait for several
/// names only those not said.
/// Verifies: STD-TEST-12, M5.191
#[test]
fn a_wait_that_ends_without_its_line_fails_saying_what_it_awaited_and_the_last_lines() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let lines: String = (1..=50)
        .map(|line| ["\u{1b}[1mline ", &line.to_string(), "\u{1b}[0m\n"].concat())
        .collect();
    let machine = running_having_said(temporary.path(), &format!("{lines}TESTD clai"));
    let told = failed_saying(|| machine.until(&["line 7", "TESTD summary"], Duration::ZERO));
    assert!(
        told.starts_with(
            "the machine did not say [\"TESTD summary\"] (of [\"line 7\", \"TESTD summary\"]) \
             within 0ns; the last 40 of its 51 lines:\nline 12\n"
        ),
        "{told}"
    );
    assert!(told.ends_with("\nline 50\nTESTD clai"), "{told}");
    assert!(!told.contains("line 11\n"), "{told}");
    let told = failed_saying(|| machine.until_any(&["TESTD summary"], Duration::ZERO));
    assert!(
        told.starts_with("the machine did not say any of [\"TESTD summary\"] within 0ns;"),
        "{told}"
    );
    let told = failed_saying(|| {
        machine.waiting_for("a second boot", Duration::ZERO, |said| {
            said.matches("line 1\n").count() > 1
        })
    });
    assert!(
        told.starts_with("the machine did not say a second boot within 0ns;"),
        "{told}"
    );
    let told = failed_saying(|| machine.until_asked("login: ", &["TESTD summary"], Duration::ZERO));
    assert!(
        told.starts_with(
            "the machine did not say the prompt \"login: \", or any of [\"TESTD summary\"] within 0ns;"
        ),
        "{told}"
    );
    assert_eq!(
        plain(&machine.until_asked("TESTD clai", &[], Duration::ZERO)),
        format!("{}TESTD clai", plain(&lines)),
        "a prompt the line ends with is the answer"
    );
    drop(machine);
    let ended = tempfile::tempdir().expect("a directory of the test's own");
    let machine = ended_before_its_line(ended.path(), "booting\n");
    let told = failed_saying(|| machine.until(&["TESTD summary"], Duration::ZERO));
    assert!(
        told.contains("before QEMU ended; the last 1 of its 1 lines:\nbooting"),
        "{told}"
    );
    // Nor does a wait for a prompt wait out its patience once QEMU
    // ended.
    let started = std::time::Instant::now();
    let told = failed_saying(|| {
        machine.until_asked("login: ", &[], crate::timeout::Timeout::Boot.duration())
    });
    assert!(told.contains("before QEMU ended;"), "{told}");
    assert!(started.elapsed() < crate::timeout::Timeout::Answer.duration());
    drop(machine);
    let halted = tempfile::tempdir().expect("a directory of the test's own");
    let machine = running_having_said(halted.path(), "reboot: System halted\n");
    let told = failed_saying(|| machine.until(&["TESTD summary"], Duration::ZERO));
    assert!(told.contains("before it halted;"), "{told}");
}

/// A machine whose QEMU runs on -- `cat`, waiting on its input, stands
/// for it -- that said `said` so far, and whose daemon's line is the
/// test's end of a socket pair, answered: the machine and that end.
fn running(workspace: &std::path::Path, said: &str) -> (Machine, std::os::unix::net::UnixStream) {
    let serial = workspace.join("serial.log");
    std::fs::write(&serial, said).expect("what it said");
    let (asked, daemon) = std::os::unix::net::UnixStream::pair().expect("a socket pair");
    let guest = crate::run::command("cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("cat runs");
    let machine = Machine {
        _directory: atomos_qemu::directory::Directory::open(workspace).expect("its directory"),
        guest,
        serial,
        line: None,
        qmp: workspace.join("qmp.sock"),
        asked: Some(asked),
        picture: workspace.join("screen.ppm"),
        tpm: None,
    };
    (machine, daemon)
}

/// `pieces` appended to the log at `serial`, each by a write of its own,
/// by a thread of its own, once `begun` says so.
fn said_when(
    serial: &Path,
    pieces: &'static [&'static str],
    begun: std::sync::mpsc::Receiver<()>,
) -> std::thread::JoinHandle<()> {
    let serial = serial.to_owned();
    std::thread::spawn(move || {
        begun.recv().expect("told to say it");
        let mut log = std::fs::OpenOptions::new()
            .append(true)
            .open(serial)
            .expect("the log");
        for piece in pieces {
            log.write_all(piece.as_bytes()).expect("said");
        }
    })
}

/// [`said_when`], once a wait has opened the log to read it (`IN_OPEN`,
/// inotify(7)): after the wait's watch is made, as each wait of a
/// machine makes its watch before it opens the log.
fn said_while_waited(
    serial: &Path,
    pieces: &'static [&'static str],
) -> std::thread::JoinHandle<()> {
    let opened = crate::watched::Watch::on(serial, WatchFlags::OPEN).expect("the log is there");
    let (begun, waiting) = std::sync::mpsc::channel();
    let saying = said_when(serial, pieces, waiting);
    std::thread::spawn(move || {
        let patience = crate::timeout::Timeout::Answer.duration();
        assert!(
            opened.awaited(Instant::now() + patience),
            "no wait opened the log within {patience:?}"
        );
        begun.send(()).expect("the writer waits");
        saying.join().expect("said");
    })
}

/// State transitions of the waits on what a machine says, oracle
/// `inotify(7)`: a line QEMU writes while the wait waits wakes it, and
/// the wait answers with it, long before its bound -- written in two
/// pieces, the first of which ends no line; a wait for what is never
/// said fails at its bound with what was said by then; a prompt left
/// open wakes a wait for it.
/// Verifies: STD-TEST-12
#[test]
fn a_line_said_while_a_test_waits_wakes_its_wait() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let (machine, _daemon) = running(temporary.path(), "booting\n");
    // Said once the wait has looked a first time, so that the line's
    // end, not a first look, is what it finds.
    let (begun, waiting) = std::sync::mpsc::channel();
    let writer = said_when(&machine.serial, &["TESTD summ", "ary 3\n"], waiting);
    let bound = crate::timeout::Timeout::Boot.duration();
    let started = Instant::now();
    let looks = std::cell::Cell::new(0);
    let said = machine.waiting_for("TESTD summary", bound, |said| {
        looks.set(looks.get() + 1);
        if looks.get() == 1 {
            begun.send(()).expect("the writer waits");
        }
        said.contains("TESTD summary")
    });
    assert_eq!(said, "booting\nTESTD summary 3\n");
    assert_eq!(looks.get(), 2, "looked at first and once the line ended");
    assert!(
        started.elapsed() < bound,
        "woken by the line, not the bound"
    );
    writer.join().expect("the writer ended");
    let told = failed_saying(|| machine.until(&["never said"], Duration::ZERO));
    assert!(
        told.ends_with("within 0ns; the last 2 of its 2 lines:\nbooting\nTESTD summary 3"),
        "{told}"
    );
    // A prompt the machine leaves open, as its password agent does.
    let writer = said_while_waited(&machine.serial, &["Passphrase: "]);
    assert!(
        machine
            .until_asked("Passphrase: ", &[], bound)
            .ends_with("Passphrase: "),
        "woken by the prompt"
    );
    writer.join().expect("the writer ended");
    assert!(
        started.elapsed() < bound,
        "woken by the prompt, not the bound"
    );
    // Or a line among those it may say instead.
    let writer = said_while_waited(&machine.serial, &["\nlogin incorrect\n"]);
    assert!(
        machine
            .until_asked("Password: ", &["login incorrect"], bound)
            .ends_with("login incorrect\n"),
        "woken by the line"
    );
    writer.join().expect("the writer ended");
    assert!(
        started.elapsed() < bound,
        "woken by the line, not the bound"
    );
}

/// State transitions of a text counted on the open line: a prompt left
/// open and said a second time while the wait waits, in two writes of
/// which only the second brings its last byte, is counted, escape
/// sequences taken out, long before the bound; a count never reached
/// fails at QEMU's end, saying so with the last lines.
/// Verifies: STD-TEST-12
#[test]
fn a_prompt_said_again_on_the_open_line_is_counted_as_it_is_said() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let (mut machine, _daemon) = running(temporary.path(), "\u{1b}[1mPassphrase:\u{1b}[0m \n");
    let writer = said_while_waited(&machine.serial, &["wrong\nPass", "phrase: "]);
    let bound = crate::timeout::Timeout::Boot.duration();
    let started = Instant::now();
    assert_eq!(
        machine.until_said("Passphrase: ", 2, bound),
        "Passphrase: \nwrong\nPassphrase: "
    );
    assert!(
        started.elapsed() < bound,
        "woken by the prompt, not the bound"
    );
    writer.join().expect("the writer ended");
    machine.guest.kill().expect("the stand-in ended");
    let told = failed_saying(|| machine.until_said("Passphrase: ", 3, bound));
    assert!(
        told.starts_with("the machine did not say \"Passphrase: \" 3 times before QEMU ended;"),
        "{told}"
    );
    assert!(told.ends_with("\nwrong\nPassphrase: "), "{told}");
    assert!(
        started.elapsed() < bound,
        "ended by QEMU's end, not the bound"
    );
}

/// State transitions of a point of a boot: its stamped line, said while
/// the wait waits, wakes it, and the point is the line's stamp; a point
/// never said is unreached at QEMU's end, with what was said.
/// Verifies: STD-TEST-12
#[test]
fn a_point_of_a_boot_is_reached_as_its_line_is_said() {
    const SERVED: &str = "[    7.500000] env[1]: serving wayland-1\n";
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let (mut machine, _daemon) = running(temporary.path(), "[    1.000000] booting\n");
    let writer = said_while_waited(&machine.serial, &[SERVED]);
    // The point is the stamp of the line said, as the kit reads a stamp.
    let stamp = crate::timed::kernel_time(SERVED).expect("a stamped line");
    assert_eq!(
        crate::timed::reached(&machine, "serving wayland-1", crate::timeout::Timeout::Boot),
        Ok(stamp)
    );
    writer.join().expect("the writer ended");
    // QEMU's stand-in ended: the wait ends at its last look, long before
    // the category's bound, unreached, with all that was said.
    machine.guest.kill().expect("the stand-in ended");
    let started = Instant::now();
    let unreached = crate::timed::reached(&machine, "never said", crate::timeout::Timeout::Boot)
        .expect_err("never said");
    assert!(started.elapsed() < crate::timeout::Timeout::Boot.duration());
    assert_eq!(unreached.marker, "never said");
    assert_eq!(unreached.said, format!("[    1.000000] booting\n{SERVED}"));
}

/// State transitions of a line told the daemon: the round it says after
/// the line wakes the wait, which answers with that round; a line
/// nothing answers fails at its bound, saying what was told and what
/// the machine said since.
/// Verifies: STD-TEST-12
#[test]
fn a_round_said_after_its_line_is_the_line_s_answer_and_none_fails_at_the_bound() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let (mut machine, daemon) = running(temporary.path(), "TESTD summary 1\n");
    let serial = machine.serial.clone();
    let answering = std::thread::spawn(move || {
        let mut heard = String::new();
        std::io::BufReader::new(&daemon)
            .read_line(&mut heard)
            .expect("the line told");
        let mut log = std::fs::OpenOptions::new()
            .append(true)
            .open(serial)
            .expect("the log");
        log.write_all(b"TESTD round 2\nTESTD summary 2\n")
            .expect("said");
        (heard, daemon)
    });
    let answer = machine.ask_again(crate::timeout::Timeout::Boot.duration());
    assert_eq!(answer, "TESTD round 2\nTESTD summary 2\n");
    let (heard, _daemon) = answering.join().expect("the daemon's side");
    assert_eq!(heard, "ask\n");
    let unanswered = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        machine.ask_again(Duration::ZERO)
    }))
    .expect_err("nothing answers");
    let message = unanswered
        .downcast_ref::<String>()
        .expect("a message")
        .clone();
    assert!(
        message.starts_with("no answer to \"ask\" within 0ns of asking"),
        "{message}"
    );
}

#[test]
fn a_test_s_own_monitor_negotiates_on_its_machine_s_qmp_and_hears_its_events() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    // Under a directory deeper than an address: reached at its address.
    let deep = deeper_than_an_address(temporary.path());
    let mut machine = ended_before_its_line(&deep, "");
    let directory = atomos_qemu::directory::Directory::open(&deep).expect("its directory");
    machine.qmp = directory
        .address(&deep.join("qmp.sock"))
        .expect("an address");
    let listener = std::os::unix::net::UnixListener::bind(&machine.qmp).expect("a socket");
    // QEMU's side: its greeting, the negotiation answered, and an event
    // after it, as one is sent while nobody asks.
    let qemu = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("connected");
        let mut writer = stream.try_clone().expect("cloned");
        let mut reader = std::io::BufReader::new(stream);
        writeln!(
            writer,
            r#"{{"QMP": {{"version": {{"qemu": {{"major": 10}}}}, "capabilities": []}}}}"#
        )
        .expect("greeted");
        let mut negotiated = String::new();
        reader.read_line(&mut negotiated).expect("negotiated");
        writeln!(writer, r#"{{"return": {{}}}}"#).expect("answered");
        writeln!(
            writer,
            r#"{{"event": "SUSPEND", "timestamp": {{"seconds": 1, "microseconds": 0}}}}"#
        )
        .expect("told");
        negotiated
    });
    let mut monitor = machine
        .monitor()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let heard = monitor
        .awaited("SUSPEND", crate::timeout::Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(heard.starts_with(r#"{"event": "SUSPEND""#), "{heard}");
    assert_eq!(
        qemu.join().expect("QEMU's side").trim(),
        r#"{"execute":"qmp_capabilities"}"#
    );
}

#[test]
#[should_panic(expected = "QEMU opened the serial line before it ended")]
fn a_line_typed_on_a_machine_whose_qemu_ended_first_fails_the_test() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    ended_before_its_line(temporary.path(), "").type_line("root");
}

#[test]
fn a_socket_already_listened_on_is_waited_for_no_longer() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let socket = temporary.path().join("tpm.sock");
    let _listening = std::os::unix::net::UnixListener::bind(&socket).expect("a stand-in for swtpm");
    socket_opened("swtpm", &socket, Duration::ZERO);
}

#[test]
#[should_panic(expected = "swtpm did not open")]
fn a_socket_only_bound_is_not_taken_for_one_listened_on() {
    // Its file there, as from swtpm's bind(2) until its listen(2).
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let socket = temporary.path().join("tpm.sock");
    let _bound = std::os::unix::net::UnixDatagram::bind(&socket).expect("bound");
    socket_opened("swtpm", &socket, Duration::ZERO);
}

#[test]
#[should_panic(expected = "swtpm did not open")]
fn a_socket_that_never_opens_fails_the_test_once_its_patience_is_spent() {
    // No patience at all: asked once more after a moment, and refused.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    socket_opened("swtpm", &temporary.path().join("tpm.sock"), Duration::ZERO);
}

#[test]
fn a_machine_s_tpm_is_swtpm_on_a_socket_of_its_own_and_qemu_is_told_of_it() {
    // Decision 0063: every PC atomos runs on has a TPM, a virtual one's
    // swtpm -- which ci/host-setup.sh installs, and the mechanism and
    // coverage stages, which run this, and the effect stage require.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-tpm-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    // A socket left by a machine before is taken away first.
    std::fs::write(at.join("tpm.sock"), b"left behind").expect("written");
    let tpm = Tpm::named(at, "tpm").expect("a name");
    let mut emulator = emulated(&tpm);
    let socket = at.join("tpm.sock");
    assert!(
        std::os::unix::net::UnixStream::connect(&socket).is_ok(),
        "swtpm listens on {}",
        socket.display()
    );
    assert!(at.join("tpm").is_dir(), "its state in the workspace");
    // Manufactured as a PC's TPM is, what it said in its log.
    let said = std::fs::read_to_string(at.join("tpm.log")).expect("its log");
    assert!(said.contains("Successfully authored TPM state."), "{said}");
    let seeds = std::fs::read(at.join("tpm/tpm2-00.permall")).expect("manufactured");
    // The machine's own, as a machine of the workspace is described.
    assert_eq!(described(at).tpm.as_ref(), Some(&tpm));
    stopped(&mut emulator);
    assert!(
        emulator.try_wait().expect("asked").is_some(),
        "gone once stopped"
    );
    // Started again, as the machine is: the TPM it had, not made again.
    let mut again = emulated(&tpm);
    assert_eq!(
        std::fs::read(at.join("tpm/tpm2-00.permall")).expect("kept"),
        seeds
    );
    stopped(&mut again);
    // Served to a tool instead: both its sockets there, and the tool
    // started in its directory, told where to ask it.
    let served = Served::of(&manufactured(at));
    let [commands, control] = Tpm::named(at, "tpm").expect("a name").served_sockets();
    assert!(commands.exists() && control.exists());
    let asked = served
        .tool("sh")
        .args(["-c", "printf '%s %s' \"$TPM2TOOLS_TCTI\" \"$(pwd)\""])
        .output()
        .expect("sh runs");
    assert_eq!(
        String::from_utf8_lossy(&asked.stdout),
        format!("swtpm:path=tpm.served {}", at.display())
    );
    let pid = served.process.id();
    drop(served);
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "stopped with it"
    );
}

/// What `machine` tells QEMU, one argument a line, held to the golden
/// copy `case` in `tests/golden/machine/`; with `ATOMOS_BLESS=1` written
/// as it is instead, for its diff to be read. What each copy changed of
/// the command lines before the description is in that directory's
/// README.
fn golden(case: &str, machine: &atomos_qemu::machine::Machine) {
    let mut written = machine
        .arguments()
        .expect("a machine QEMU can be told of")
        .join("\n");
    written.push('\n');
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/machine")
        .join(case);
    if std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1") {
        std::fs::write(&path, written).expect("the golden copy");
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_else(|_| {
        panic!(
            "{} is not there: write it with ATOMOS_BLESS=1 and read it",
            path.display()
        )
    });
    assert!(
        expected == written,
        "what QEMU is told of {case} is other than {} holds; if that is meant, \
         ATOMOS_BLESS=1 writes it again, for its diff to be read\n{written}",
        path.display()
    );
}

#[test]
fn the_harness_s_machines_are_told_to_qemu_as_their_golden_copies_say() {
    // Each as the acceptance tests compose one of the harness's parts,
    // in a directory of a workspace named as the harness names one.
    let at = |name: &str| Path::new("/var/tmp/atomos-qemu-0a1b2c-0123456789ab").join(name);
    // A router on its wires: a way out through this host with ssh
    // forwarded, a wire bound to a slot, credentials by their values --
    // one with a comma -- and a line to its daemon.
    let router = at("router");
    golden(
        "harness-wired",
        &atomos_qemu::machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            disks: vec![booted_from(&router.join("disk.qcow2"))],
            cards: vec![
                card(
                    "52:54:00:00:01:01",
                    None,
                    Network::User {
                        forwards: vec![Forward {
                            host: 40022,
                            guest: 22,
                        }],
                    },
                ),
                card(
                    "52:54:00:00:02:01",
                    Some(0x10),
                    Network::Stream {
                        socket: router.join("wire0.sock"),
                        listens: true,
                    },
                ),
            ],
            credentials: [
                Some(credential("atomos.vault", "a passphrase, with a comma")),
                failing(&["dns:validates", "networks:aggregated/"]),
            ]
            .into_iter()
            .flatten()
            .collect(),
            ports: vec![asked(&router)],
            ..described(&router)
        },
    );
    // A bench, with a disk beside its own on every bus.
    let bench_at = at("bench");
    golden(
        "harness-bench",
        &atomos_qemu::machine::Machine {
            identity: bench(&bench_at),
            disks: vec![
                booted_from(&bench_at.join("disk.qcow2")),
                beside(&bench_at.join("cache.img"), Bus::Virtio, 0),
                beside(&bench_at.join("scratch.img"), Bus::Virtio, 1),
                beside(&bench_at.join("sata.img"), Bus::Sata, 2),
                beside(&bench_at.join("nvme.img"), Bus::Nvme, 3),
            ],
            ..described(&bench_at)
        },
    );
    // Started from a directory, its ESP, in a gibibyte.
    let rescue = at("rescue");
    golden(
        "harness-directory",
        &atomos_qemu::machine::Machine {
            memory: atomos_qemu::machine::mebibytes(1024),
            disks: vec![esp(&rescue.join("esp"))],
            ..described(&rescue)
        },
    );
    // A kiosk: its one card on QEMU's own network, and a screen.
    let kiosk = at("kiosk");
    golden(
        "harness-screen",
        &atomos_qemu::machine::Machine {
            disks: vec![booted_from(&kiosk.join("disk.qcow2"))],
            cards: vec![card(super::NETWORK_CARD, None, user_network())],
            display: Display::Vga,
            ..described(&kiosk)
        },
    );
}

#[test]
fn a_machine_of_the_harness_is_a_pc_of_its_workspace_and_its_disks_are_said_once() {
    let at = std::path::Path::new("/run/test");
    let machine = described(at);
    assert_eq!(machine.memory, super::MEMORY);
    assert_eq!(
        machine.serial,
        Serial::Socket {
            socket: at.join("serial.sock"),
            log: at.join("serial.log"),
            listens: true,
        }
    );
    assert_eq!(
        (machine.variables, machine.monitor),
        (at.join("vars.fd"), at.join("qmp.sock"))
    );
    assert_eq!((machine.disks, machine.cards), (Vec::new(), Vec::new()));
    // Started from its disk, written to, and from a directory on the
    // chipset's first port.
    assert_eq!(
        booted_from(&at.join("disk.qcow2")),
        Disk {
            file: at.join("disk.qcow2"),
            format: Format::Qcow2,
            bus: Bus::Virtio,
            slot: None,
            serial: None,
            written: Written::Kept,
            boot_order: None,
            block: BLOCK,
        }
    );
    let directory = esp(&at.join("esp"));
    assert_eq!(
        (directory.format, directory.bus),
        (Format::Directory, Bus::Sata)
    );
    // Beside it, a serial where its bus shows one.
    let serials: Vec<Option<String>> = [Bus::Virtio, Bus::Sata, Bus::Nvme]
        .into_iter()
        .enumerate()
        .map(|(n, bus)| {
            beside(&at.join("beside.raw"), bus, n)
                .serial
                .map(|serial| serial.as_str().to_owned())
        })
        .collect();
    assert_eq!(
        serials,
        [
            None,
            Some("ATOMOS-SATA-1".to_owned()),
            Some("ATOMOS-NVME-2".to_owned())
        ]
    );
    assert_eq!(asked(at).socket, at.join("asked.sock"));
    assert_eq!(asked(at).name, "org.atomos.testd");
    assert_eq!(
        bench(at),
        Identity::Bench {
            table: at.join("bios.smbios")
        }
    );
}

#[test]
fn enrolled_firmware_starts_from_a_store_holding_the_certificate_given() {
    use atomos_qemu::variables::{IMAGE_SECURITY_DATABASE, read};
    let temporary = tempfile::Builder::new()
        .prefix("atomos-enrolled-")
        .tempdir()
        .expect("a directory of the test's own");
    let firmware = Firmware::enrolled(b"a certificate, in DER", temporary.path());
    assert_eq!(
        firmware.variables,
        temporary.path().join("enrolled.vars.fd")
    );
    let store = read(&std::fs::read(&firmware.variables).expect("written")).expect("a store");
    let db = store.find("db", IMAGE_SECURITY_DATABASE).expect("a db");
    assert!(db.data.ends_with(b"a certificate, in DER"));
}

#[test]
fn a_changed_firmware_starts_from_a_store_of_its_own_and_the_enrolled_one_stays() {
    use atomos_qemu::variables::{
        BOOT, GLOBAL_VARIABLE, SECURE_BOOT_ENABLE_DISABLE, SETTING, read,
    };
    let temporary = tempfile::Builder::new()
        .prefix("atomos-changed-")
        .tempdir()
        .expect("a directory of the test's own");
    let enrolled = Firmware::enrolled(b"a certificate, in DER", temporary.path());
    let changed = enrolled.changed(temporary.path(), "off.vars.fd", |store| {
        store
            .set(
                "SecureBootEnable",
                SECURE_BOOT_ENABLE_DISABLE,
                SETTING,
                &[0],
            )
            .expect("room");
        store
            .set("BootOrder", GLOBAL_VARIABLE, BOOT, &[0, 0])
            .expect("room");
    });
    assert_eq!(changed.variables, temporary.path().join("off.vars.fd"));
    let store = |firmware: &Firmware| {
        read(&std::fs::read(&firmware.variables).expect("written")).expect("a store")
    };
    let (before, after) = (store(&enrolled), store(&changed));
    let enabled = |store: &atomos_qemu::variables::Store| {
        store
            .find("SecureBootEnable", SECURE_BOOT_ENABLE_DISABLE)
            .map(|variable| variable.data.clone())
    };
    assert_eq!(enabled(&before), Some(vec![1]));
    assert_eq!(enabled(&after), Some(vec![0]));
    assert!(before.find("BootOrder", GLOBAL_VARIABLE).is_none());
    assert_eq!(
        after
            .find("BootOrder", GLOBAL_VARIABLE)
            .map(|order| order.data.clone()),
        Some(vec![0, 0])
    );
}

#[test]
#[should_panic(expected = "not an OVMF variable store")]
fn a_firmware_whose_variables_are_no_store_is_not_changed_but_said() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-no-store-")
        .tempdir()
        .expect("a directory of the test's own");
    let variables = temporary.path().join("broken.vars.fd");
    std::fs::write(&variables, b"no firmware volume").expect("a writable directory");
    let broken = Firmware { variables };
    let _ = broken.changed(temporary.path(), "off.vars.fd", |_| {});
}

#[test]
fn a_workspace_an_earlier_run_left_is_emptied_of_its_files_links_and_directories() {
    use std::os::unix::fs::PermissionsExt as _;
    let temporary = tempfile::Builder::new()
        .prefix("atomos-emptied-")
        .tempdir()
        .expect("a directory of the test's own");
    let base = temporary.path();
    // What a failed run keeps: its machine's SSH key, a plain file at
    // the workspace's top ...
    std::fs::write(base.join("key"), b"an earlier run's key").unwrap();
    // ... a directory of the build's ...
    std::fs::create_dir_all(base.join("cache/sandbox/1/root/overlay")).unwrap();
    // ... and a link to a directory outside, which is removed as the
    // link it is and never followed. A tree only the sandbox's ids may
    // take away is the sandbox's to take, held by
    // `a_workspace_the_tester_cannot_take_away_is_taken_away_by_the_sandbox_or_said`.
    let temporary_outside = tempfile::Builder::new()
        .prefix("atomos-outside-")
        .tempdir()
        .expect("a directory outside");
    let outside = temporary_outside.path();
    std::fs::write(outside.join("theirs"), b"outside the workspace").unwrap();
    std::fs::set_permissions(outside, std::fs::Permissions::from_mode(0o500)).unwrap();
    std::os::unix::fs::symlink(outside, base.join("out")).unwrap();

    super::emptied_within(base);

    assert!(base.is_dir(), "the workspace itself is kept");
    let left: Vec<_> = std::fs::read_dir(base)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(
        left,
        Vec::<std::ffi::OsString>::new(),
        "nothing is left in it"
    );
    let kept = std::fs::metadata(outside).unwrap().permissions().mode() & 0o777;
    assert_eq!(kept, 0o500, "what the link led to keeps its mode");
    assert_eq!(
        std::fs::read(outside.join("theirs")).unwrap(),
        b"outside the workspace",
        "and its file"
    );
    std::fs::set_permissions(outside, std::fs::Permissions::from_mode(0o700)).unwrap();
    // An entry already gone is nothing to remove.
    super::emptied(&base.join("key"));
    assert!(base.is_dir());
}

/// A workspace the person testing cannot take away -- one under a
/// directory nobody may write stands in for a tree of the sandbox's
/// ids -- handed to the sandbox's program with the words it takes, and
/// said, naming it and why, where that program could not.
#[test]
fn a_workspace_the_tester_cannot_take_away_is_taken_away_by_the_sandbox_or_said() {
    use std::os::unix::fs::PermissionsExt as _;
    let temporary = tempfile::Builder::new()
        .prefix("atomos-unwritable-")
        .tempdir()
        .expect("a directory of the test's own");
    let parent = temporary.path().join("parent");
    let path = parent.join("workspace");
    let shut = |mode| {
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    // Stand-ins for the sandbox's program, asked as `atomos` is: one
    // that takes the workspace away, and one that says why it could not.
    let stand_in = |name: &str, does: &str| {
        let program = temporary.path().join(name);
        crate::executable::write(
            &program,
            format!(
                "#!/bin/sh\n[ \"$1\" = __sandbox ] && [ \"$3\" = take-away ] || exit 3\n{does}\n"
            ),
            0o755,
        );
        program
    };
    let sandbox = stand_in("sandbox", "chmod 700 \"${2%/*}\" && rm -r \"$2\"");
    let refusing = stand_in("refusing", "echo 'a warden that could not' >&2; exit 1");
    let unwritable = || {
        std::fs::create_dir_all(&path).unwrap();
        shut(0o500);
    };

    unwritable();
    super::emptied_by(&path, &sandbox);
    assert!(!path.exists(), "taken away by the sandbox's program");

    shut(0o700);
    unwritable();
    let refused = std::panic::catch_unwind(|| super::emptied_by(&path, &refusing));
    shut(0o700);
    let refused = refused.expect_err("refused");
    let refused = refused
        .downcast_ref::<String>()
        .map_or_default(String::clone);
    assert!(
        refused.contains("could not be emptied for the test"),
        "{refused}"
    );
    assert!(refused.contains("workspace"), "{refused}");
    assert!(refused.contains("a warden that could not"), "{refused}");

    shut(0o500);
    let missing = temporary.path().join("no-atomos-here");
    let unstarted = std::panic::catch_unwind(|| super::emptied_by(&path, &missing));
    shut(0o700);
    let unstarted = unstarted.expect_err("refused");
    let unstarted = unstarted
        .downcast_ref::<String>()
        .map_or_default(String::clone);
    assert!(unstarted.contains("no-atomos-here"), "{unstarted}");
    assert!(unstarted.contains("could not be started"), "{unstarted}");

    // And a workspace that is not there is emptied already, by the
    // release's `atomos` too, which is not asked.
    std::fs::remove_dir_all(&path).unwrap();
    super::emptied_by(&path, &missing);
    super::emptied(&path);
}

/// Whether `name` is six hexadecimal digits, a `-` and twelve.
fn shaped(name: &str) -> bool {
    name.split_once('-').is_some_and(|(checkout, test)| {
        [(checkout, 6), (test, 12)].iter().all(|(digits, length)| {
            digits.len() == *length
                && digits
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
    })
}

#[test]
fn a_test_s_directory_is_named_for_its_checkout_its_file_its_program_and_its_test() {
    const GATE: &str = "/home/someone/atomos-gate/crates/atomos-testkit";
    const BLOCK: &str = "/home/someone/atomos/crates/atomos-testkit";
    const FILE: &str = "crates/atomos-cli/tests/qemu.rs";
    const JOURNAL: &str =
        "a_machine_with_a_pool_keeps_its_journal_there_across_a_restart_of_journald";
    let gate = named_for(GATE, FILE, "qemu", JOURNAL);
    assert!(shaped(&gate), "{gate}");
    assert!(!shaped("0a1b2c"), "no identity");
    assert!(!shaped("0a1b2C-0123456789ab"), "upper case");
    assert_eq!(
        gate,
        named_for(GATE, FILE, "qemu", JOURNAL),
        "one checkout, one name, run after run"
    );
    let block = named_for(BLOCK, FILE, "qemu", JOURNAL);
    assert_ne!(gate[..6], block[..6], "two checkouts, two prefixes");
    assert_eq!(gate[6..], block[6..], "and one test, one identity");
    // The case of 2026-12-22: the journal's pool test and the host key's,
    // in a module of the same program, once both "built-sealed".
    let key = named_for(
        GATE,
        "crates/atomos-cli/tests/qemu/sealed.rs",
        "qemu",
        "sealed::a_machine_whose_vault_keeps_no_key_keeps_it_sealed_to_its_tpm_across_reboots",
    );
    assert_eq!(gate[..6], key[..6], "one checkout's");
    assert_ne!(gate, key);
    // Two packages' test programs of one name -- atomos-cli's and the
    // test kit's `tests/qemu.rs` -- each with a test of one name: told
    // apart by the file that asks.
    assert_ne!(
        gate,
        named_for(GATE, "crates/atomos-testkit/tests/qemu.rs", "qemu", JOURNAL)
    );
    // One file in two programs, as a module of each.
    assert_ne!(gate, named_for(GATE, FILE, "acceptance", JOURNAL));
    // Told apart by its parts, never by where one ends.
    assert_ne!(
        named_for(GATE, FILE, "qemu", "x_test"),
        named_for(GATE, FILE, "qemux", "_test")
    );
}

proptest::proptest! {
    // Property: a name's first six digits are the checkout's alone, and
    // its last twelve differ wherever the file, the program or the test
    // does -- two tests of a checkout share no directory. Programs as
    // Cargo names a test program's crate, tests as the harness names
    // them (paths of identifiers).
    #[test]
    fn a_test_s_directory_s_name_is_its_checkout_s_and_its_test_s_alone(
        checkout in "/[a-z/-]{1,40}",
        callers in proptest::collection::btree_set("[a-z/-]{1,20}\\.rs", 2),
        programs in proptest::collection::btree_set("[a-z_][a-z0-9_]{0,12}", 2),
        tests in proptest::collection::btree_set(
            "[a-z_][a-z0-9_]{0,20}(::[a-z_][a-z0-9_]{0,20}){0,3}",
            2,
        ),
    ) {
        let mut names = std::collections::BTreeSet::new();
        for caller in &callers {
            for program in &programs {
                for test in &tests {
                    let name = named_for(&checkout, caller, program, test);
                    proptest::prop_assert!(shaped(&name), "{}", name);
                    proptest::prop_assert_eq!(
                        &name[..6],
                        &named_for(&checkout, "", "", "")[..6],
                        "{}",
                        name
                    );
                    names.insert(name);
                }
            }
        }
        proptest::prop_assert_eq!(names.len(), 8, "{:?}", names);
    }
}

#[test]
fn a_test_s_workspace_lies_under_var_tmp_named_for_the_file_that_asks() {
    // Every machine the tests run on has one (FHS 3.0, 5.15). Asked from
    // another file than this one: its name is that file's, as the line
    // that asked is a test's own.
    let at = called::under_var_tmp();
    assert_eq!(
        *at,
        *Path::new("/var/tmp").join(format!(
            "atomos-qemu-{}",
            named_for(
                super::CHECKOUT,
                called::FILE,
                "atomos_testkit",
                "qemu::tests::a_test_s_workspace_lies_under_var_tmp_named_for_the_file_that_asks"
            )
        ))
    );
    let path = at.to_path_buf();
    drop(at);
    assert!(!path.exists(), "taken away once the test passed");
}

#[test]
fn a_workspace_is_named_for_the_file_that_asks_for_it() {
    let under = tempfile::tempdir().expect("a directory of the test's own");
    let at = called::in_directory(under.path());
    assert_ne!(called::FILE, file!());
    assert_eq!(
        std::fs::read_to_string(at.with_extension("test")).ok(),
        Some(format!(
            "{}: qemu::tests::a_workspace_is_named_for_the_file_that_asks_for_it\n",
            called::FILE
        ))
    );
    assert_eq!(
        at.strip_prefix(under.path()).ok(),
        Some(Path::new(&format!(
            "atomos-qemu-{}",
            named_for(
                super::CHECKOUT,
                called::FILE,
                "atomos_testkit",
                "qemu::tests::a_workspace_is_named_for_the_file_that_asks_for_it"
            )
        )))
    );
}

#[test]
fn the_file_beside_a_workspace_is_made_anew_never_written_through_a_link() {
    let test = "qemu::tests::the_file_beside_a_workspace_is_made_anew_never_written_through_a_link";
    let under = tempfile::tempdir().expect("a directory of the test's own");
    let name = format!(
        "atomos-qemu-{}",
        named_for(super::CHECKOUT, file!(), "atomos_testkit", test)
    );
    let beside = under.path().join(format!("{name}.test"));
    // A link another left at the predictable name, to a file of the
    // tester's: never written through.
    let theirs = under.path().join("theirs");
    std::fs::write(&theirs, "theirs").expect("written");
    std::os::unix::fs::symlink(&theirs, &beside).expect("a link");
    let at = super::workspace_in(under.path());
    assert_eq!(
        std::fs::read_to_string(&theirs).ok().as_deref(),
        Some("theirs")
    );
    assert!(
        std::fs::symlink_metadata(&beside).is_ok_and(|beside| beside.is_file()),
        "a file of its own"
    );
    assert_eq!(
        std::fs::read_to_string(&beside).ok(),
        Some(format!("{}: {test}\n", file!()))
    );
    drop(at);
    // What cannot be taken away is said, naming it.
    std::fs::create_dir(&beside).expect("a directory in its place");
    let refused =
        std::panic::catch_unwind(|| super::workspace_in(under.path())).expect_err("refused");
    let said = refused
        .downcast_ref::<String>()
        .map_or_default(String::clone);
    assert!(said.contains("could not be written for the test"), "{said}");
    assert!(said.contains(&format!("{name}.test")), "{said}");
}

#[test]
fn a_test_s_workspace_is_named_for_it_and_held_by_it_alone() {
    // The harness's contract the name rests on: a test runs on a thread
    // named for it, its modules' path within its program.
    let test = "qemu::tests::a_test_s_workspace_is_named_for_it_and_held_by_it_alone";
    assert_eq!(std::thread::current().name(), Some(test));
    let under = tempfile::tempdir().expect("a directory of the test's own");

    let at = super::workspace_in(under.path());
    assert_eq!(
        at.strip_prefix(under.path()).ok(),
        Some(Path::new(&format!(
            "atomos-qemu-{}",
            named_for(super::CHECKOUT, file!(), "atomos_testkit", test)
        ))),
        "named for the checkout, this file, the test program's crate and this test"
    );
    // Beside it, whose it is, which its digits do not say.
    let named = at.with_extension("test");
    assert_eq!(
        std::fs::read_to_string(&named).ok(),
        Some(format!("{}: {test}\n", file!()))
    );
    assert!(
        std::fs::read_dir(&*at)
            .expect("a directory")
            .next()
            .is_none(),
        "made empty"
    );
    std::fs::write(at.join("kept"), "the first claim's").expect("a writable workspace");

    // Taken again while it is held: refused by its lock, and the first
    // left whole.
    let again =
        std::panic::catch_unwind(|| super::workspace_in(under.path())).expect_err("refused");
    let said = again.downcast_ref::<String>().map_or_default(String::clone);
    assert!(said.contains("could not be locked for the test"), "{said}");
    assert!(at.join("kept").is_file(), "never emptied under its holder");

    // A directory for each machine; one name twice is refused.
    let router = at.directory("router");
    assert!(router.is_dir() && router.starts_with(&*at));
    let twice = std::panic::catch_unwind(|| at.directory("router")).expect_err("refused");
    let said = twice.downcast_ref::<String>().map_or_default(String::clone);
    assert!(said.contains("could not be made for the test"), "{said}");

    // Passed: taken away, and free for the test's next run.
    let path = at.to_path_buf();
    drop(at);
    assert!(!path.exists(), "taken away once the test passed");
    assert!(!named.exists(), "and the file that says whose it was");
    let next = super::workspace_in(under.path());
    assert_eq!(*next, *path);
}

#[test]
fn a_failed_test_s_workspace_is_kept_and_emptied_by_its_next_run() {
    let under = tempfile::tempdir().expect("a directory of the test's own");
    let failed = std::panic::catch_unwind(|| {
        let at = super::workspace_in(under.path());
        // What the failed run leaves behind. A tree only the sandbox's
        // ids may take away is the sandbox's to take, held by
        // `a_workspace_the_tester_cannot_take_away_is_taken_away_by_the_sandbox_or_said`.
        std::fs::create_dir_all(at.join("work/inside")).expect("made");
        panic!("the test failed at {}", at.display());
    })
    .expect_err("failed");
    let said = failed
        .downcast_ref::<String>()
        .map_or_default(String::clone);
    let path = std::path::PathBuf::from(
        said.strip_prefix("the test failed at ")
            .expect("the panic's"),
    );
    assert!(path.join("work").is_dir(), "kept where it failed");
    let named = std::fs::read_to_string(path.with_extension("test")).expect("whose it is");
    assert!(
        named.ends_with(
            ": qemu::tests::a_failed_test_s_workspace_is_kept_and_emptied_by_its_next_run\n"
        ),
        "{named}"
    );
    // Its lock went with the failed run: the next one takes it and
    // empties it.
    let next = super::workspace_in(under.path());
    assert_eq!(*next, *path);
    assert!(
        std::fs::read_dir(&*next)
            .expect("a directory")
            .next()
            .is_none(),
        "emptied for the next run"
    );
}

#[test]
fn a_workspace_is_taken_on_its_test_s_own_thread_in_a_directory_alone() {
    let under = tempfile::tempdir().expect("a directory of the test's own");
    // A thread the test started has no name; one named as a program's
    // first is no test's either.
    for thread in [
        std::thread::Builder::new(),
        std::thread::Builder::new().name("main".to_owned()),
    ] {
        let under = under.path().to_owned();
        let refused = thread
            .spawn(move || super::workspace_in(&under))
            .expect("a thread")
            .join()
            .expect_err("refused");
        let said = refused
            .downcast_ref::<String>()
            .map_or_default(String::clone);
        assert!(said.contains("on its test's own thread"), "{said}");
    }
    // Where no directory can be made: said, naming it.
    let file = under.path().join("a-file");
    std::fs::write(&file, "").expect("a file");
    let refused = std::panic::catch_unwind(|| super::workspace_in(&file)).expect_err("refused");
    let said = refused
        .downcast_ref::<String>()
        .map_or_default(String::clone);
    assert!(said.contains("could not be made for the test"), "{said}");
    assert!(said.contains("a-file/atomos-qemu-"), "{said}");
}

#[test]
fn a_line_still_being_written_is_not_read() {
    assert_eq!(
        whole_lines("TESTD ok a\nTESTD summary 72"),
        "TESTD ok a\n",
        "the summary is read once its line has ended"
    );
    assert_eq!(
        whole_lines("TESTD summary 72 answered, 1 failed\n"),
        "TESTD summary 72 answered, 1 failed\n"
    );
    assert_eq!(whole_lines("nothing ended yet"), "");
    assert_eq!(whole_lines(""), "");
}

#[test]
fn a_command_ends_at_the_string_terminator_as_well_as_at_a_bell() {
    // systemd 257 writes hyperlinks and its context markers as
    // `ESC ] ... ESC \`; read as ending only at a bell, everything after
    // the first one was taken for part of it.
    assert_eq!(
        plain("start\n\u{1b}]3008;start=x\u{1b}\\login: \u{1b}]8;;file:///\u{1b}\\PROBE done"),
        "start\nlogin: PROBE done"
    );
    // An escape that is not the terminator ends the command and is a
    // sequence of its own.
    assert_eq!(plain("a\u{1b}]0;title\u{1b}[1mb"), "ab");
    assert_eq!(plain("a\u{1b}]0;never ended\u{1b}"), "a");
}

#[test]
fn a_byte_that_is_not_text_does_not_take_the_rest_with_it() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-heard-")
        .tempdir()
        .expect("a directory of the test's own");
    let path = temporary.path().join("heard");
    std::fs::write(&path, b"before \xff after\nPROBE done\n").expect("a writable directory");
    let said = heard(&path);
    assert!(said.contains("PROBE done"), "{said:?}");
    assert!(said.starts_with("before "), "{said:?}");
}

#[test]
fn what_is_left_is_the_words() {
    assert_eq!(
        plain("\u{1b}[0;1;39mWelcome to \u{1b}[0m\u{1b}[1mgw\u{1b}[0m!\r\n"),
        "Welcome to gw!\n"
    );
}

#[test]
fn a_sequence_that_is_not_a_colour_goes_too() {
    // What a console writes when it asks the terminal where the cursor is,
    // and what it writes to name a window.
    assert_eq!(plain("a\u{1b}[6nb"), "ab");
    assert_eq!(plain("a\u{1b}]0;title\u{7}b"), "ab");
    assert_eq!(plain("a\u{1b}=b"), "ab", "a two-character sequence");
}

#[test]
fn an_escape_at_the_very_end_is_not_a_panic() {
    // The log is read while the machine is still writing it, so the last
    // line is whatever arrived.
    assert_eq!(plain("done\u{1b}"), "done");
    assert_eq!(plain("done\u{1b}["), "done");
}

#[test]
fn text_with_nothing_in_it_to_remove_is_unchanged() {
    assert_eq!(
        plain("[    0.000000] Linux version 6.12\n"),
        "[    0.000000] Linux version 6.12\n"
    );
}

mod credentials {
    use atomos_qemu::machine::Credential;

    use crate::qemu::{credential, failing};

    #[test]
    fn a_credential_is_its_name_and_its_value_as_the_test_says_them() {
        assert_eq!(
            credential("atomos.vault", "one, two"),
            Credential::Value {
                name: "atomos.vault".to_owned(),
                value: "one, two".to_owned()
            }
        );
    }

    #[test]
    fn the_claims_a_machine_is_told_fail_are_one_credential_and_none_is_none() {
        assert_eq!(
            failing(&["dns:validates", "networks:aggregated/"]),
            Some(credential(
                "atomos.failing",
                "dns:validates networks:aggregated/"
            ))
        );
        assert_eq!(failing(&[]), None);
    }
}

mod told {
    use std::io::{BufRead as _, Write as _};
    use std::time::Duration;

    use crate::qemu::filled_in;

    #[test]
    fn what_the_daemon_said_of_the_places_it_filled_is_read_to_its_done_s_line_end() {
        let said = "[ 9.0] boot\nTESTD full upper 1048576\n[ 9.4] atomos-testd[1]: TESTD full \
                    pool data at /srv\tnot full\nTESTD full done";
        assert_eq!(filled_in(said), None, "its done line has not ended");
        let ended = format!("{said}\n[ 9.5] after\n");
        assert_eq!(
            filled_in(&ended),
            Some(
                "TESTD full upper 1048576\n[ 9.4] atomos-testd[1]: TESTD full pool data at \
                 /srv\tnot full\nTESTD full done\n"
            )
        );
        assert_eq!(filled_in("TESTD full done\n"), Some("TESTD full done\n"));
        assert_eq!(filled_in("TESTD round 1\n"), None, "nothing filled");
    }

    #[test]
    fn a_line_told_the_daemon_is_on_its_line_and_its_answer_read_from_after_it() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let (mut machine, daemon) = super::running(temporary.path(), "TESTD full old\n");
        let serial = machine.serial.clone();
        // The daemon: reads what it is told, then says its answer on the
        // console after what was said before.
        let answering = std::thread::spawn(move || {
            let mut heard = String::new();
            std::io::BufReader::new(daemon)
                .read_line(&mut heard)
                .expect("a line told");
            let mut console = std::fs::OpenOptions::new()
                .append(true)
                .open(&serial)
                .expect("the console");
            console
                .write_all(b"TESTD full upper 7\nTESTD full done\n")
                .expect("said");
            heard
        });
        let answer = machine.filled(crate::timeout::Timeout::Answer.duration());
        assert_eq!(answering.join().expect("it answered"), "full\n");
        // What was said before the line is no answer to it.
        assert_eq!(answer, "TESTD full upper 7\nTESTD full done\n");
    }

    #[test]
    #[should_panic(expected = "no answer to \"ask\" within")]
    fn a_line_the_daemon_never_answers_ends_in_a_panic_that_says_which() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = super::ended_before_its_line(temporary.path(), "");
        let (ours, _daemon) = std::os::unix::net::UnixStream::pair().expect("a line");
        machine.asked = Some(ours);
        let _ = machine.ask_again(Duration::ZERO);
    }
}

mod rounds {
    use crate::qemu::round_in;

    #[test]
    fn a_round_is_read_from_its_line_to_its_summary_s_once_that_has_ended() {
        let said = "[ 40.1] boot\n[ 41.0] TESTD round 2\nTESTD ok a:b [c:1]\n\
                [ 41.2] atomos-testd[612]: TESTD round 2\nTESTD summary 1 answered";
        assert_eq!(round_in(said), None, "its summary has not ended");
        let ended = format!("{said}, 0 failed\nTESTD summary 1 answered, 0 failed\n");
        assert_eq!(
            round_in(&ended),
            Some(
                "TESTD round 2\nTESTD ok a:b [c:1]\n[ 41.2] atomos-testd[612]: TESTD round \
             2\nTESTD summary 1 answered, 0 failed\n"
            )
        );
        assert_eq!(round_in("TESTD summary 1 answered\n"), None, "no round");
    }
}

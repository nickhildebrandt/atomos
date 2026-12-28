// SPDX-License-Identifier: Apache-2.0

//! The tests of the harness's machines: what a machine is started with,
//! how its serial line is read and waited on, how it is stopped, and the
//! Secure Boot verdict every boot is held to.

#![cfg(test)]

use std::io::{BufRead as _, Write as _};
use std::path::Path;
use std::sync::PoisonError;
use std::time::{Duration, Instant};

use atomos_qemu::machine::{
    self, BLOCK, Bus, Disk, Display, End, Format, Forward, Identity, JOURNAL_PORT, Network, Port,
    Serial, Written,
};
use atomos_qemu::monitor;
use atomos_qemu::tpm::Tpm;
use atomos_qemu::verdict::Verdict;
use atomos_syscall::fs::inotify::WatchFlags;
use atomos_test_workspaces::{CHECKOUT, named_for, path_for, users};

use super::{
    Firmware, Machine, PoweredOn, Served, asked, bench, beside, booted_from, card, connected,
    credential, deeper_than_an_address, described, drained, emulated, enclosing, esp, failing,
    heard, journalled, manufactured, manufacturing_took, plain, prepared, prepared_in,
    serial_number, socket_opened, stopped, user_network, waited, whole_lines,
};
use crate::run::{Answer, Run};
use crate::timeout::Timeout;

/// A caller in a source file of its own, beside this one: the name of a
/// workspace is made of its caller's file (`#[track_caller]`), which a
/// call from this file could not tell from the line inside it. Included
/// rather than a module file, which, declared inside this module, would
/// lie in a directory named for it, `qemu/tests/`.
mod called {
    include!("called.rs");
}

/// The names of the phases on `test`'s own track of the timeline in
/// `record`, in order: what no phase names and the test whole left
/// out.
fn phases_in(record: &Path, test: &str) -> Vec<String> {
    let written = std::fs::read_to_string(record.join("timeline.json")).expect("the timeline");
    let read: atomos_json::Value =
        atomos_json::from_str(&format!("{written}\n]")).expect("a JSON array once closed");
    let events = read.as_array().expect("an array");
    let track = events
        .iter()
        .find(|event| event["ph"] == "M" && event["args"]["name"] == test)
        .map(|event| event["tid"].clone())
        .expect("the test's track");
    events
        .iter()
        .filter(|event| event["ph"] == "X" && event["tid"] == track)
        .filter(|event| event["cat"] != "other" && event["cat"] != "route")
        .map(|event| {
            format!(
                "{}: {}",
                event["cat"].as_str().expect("a phase"),
                event["name"].as_str().expect("a name")
            )
        })
        .collect()
}

/// A QMP of the test's own at `socket`, answering `connections`
/// connections one after another as QEMU does -- greeted, the
/// negotiation and one command each answered -- and what it was asked.
fn answering(socket: &Path, connections: usize) -> std::thread::JoinHandle<Vec<String>> {
    let listener = std::os::unix::net::UnixListener::bind(socket).expect("a socket");
    std::thread::spawn(move || {
        let mut asked = Vec::new();
        for _ in 0..connections {
            let (stream, _) = listener.accept().expect("connected");
            let mut writer = stream.try_clone().expect("cloned");
            let mut reader = std::io::BufReader::new(stream);
            writeln!(
                writer,
                r#"{{"QMP": {{"version": {{}}, "capabilities": []}}}}"#
            )
            .expect("greeted");
            for _ in 0..2 {
                let mut line = String::new();
                reader.read_line(&mut line).expect("asked");
                asked.push(line.trim().to_owned());
                writeln!(writer, r#"{{"return": {{}}}}"#).expect("answered");
            }
        }
        asked
    })
}

#[test]
fn a_machine_s_start_waits_buttons_and_questions_are_its_test_s_phases() {
    // Technique: state transition, through every way the harness
    // drives a machine: prepared to start, waited for at a prompt and
    // to its end, reset, powered off and asked again. Oracle: the
    // record's phases (crate::evidence) in the order the machine went
    // through them, and QMP's commands for its buttons.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let workspace = temporary.path().join("workspace");
    std::fs::create_dir(&workspace).expect("made");
    let record = temporary.path().join("record");
    let test = "qemu::machine";
    crate::evidence::begin_in(test, &workspace, &record, crate::evidence::Bounds::KEPT)
        .expect("begun");
    drop(prepared(&described(&workspace)));
    let started = kernel_started("enabled");
    let mut machine = ended_before_its_line(
        &workspace,
        &format!("{started}TESTD round 1 starts\nTESTD ok a [a:1]\nTESTD summary 1 ok\nlogin: "),
    );
    let patience = crate::timeout::Timeout::Answer;
    assert!(
        machine
            .until_asked("login: ", &[], patience)
            .ends_with("login: ")
    );
    assert!(
        machine
            .finished(patience)
            .starts_with(&format!("{started}TESTD round 1 starts"))
    );
    let qemu = answering(&machine.qmp, 2);
    machine.reset().expect("reset");
    machine.power_off(patience).expect("powered off");
    let qmp_capabilities = r#"{"execute":"qmp_capabilities"}"#;
    assert_eq!(
        qemu.join().expect("answered"),
        [
            qmp_capabilities,
            r#"{"execute":"system_reset"}"#,
            qmp_capabilities,
            r#"{"execute":"system_powerdown"}"#
        ]
    );
    // The daemon's side of its line: asked, it answers a round on its
    // line, which QEMU logs -- a QEMU of the test's own that runs, so that
    // the answer is waited for -- its claim's answer among it, which the
    // record's claims keep.
    machine.guest = atomos_qemu::machine::Hypervisor::adopted(
        crate::run::command("sleep")
            .arg("600")
            .spawn()
            .expect("sleep runs"),
    )
    .expect("held");
    let (ours, theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
    machine.asked = Some(ours);
    let log = workspace.join(super::TESTD_LOG);
    std::fs::write(&log, b"").expect("its log");
    let daemon = std::thread::spawn(move || {
        let mut asked = String::new();
        std::io::BufReader::new(theirs)
            .read_line(&mut asked)
            .expect("asked");
        appended(
            &log,
            &records(&[
                "TESTD round 2 starts",
                "TESTD ok a [a:1]",
                "TESTD summary 2 ok",
            ]),
        );
        asked
    });
    assert_eq!(
        machine.ask_again(patience),
        "TESTD round 2 starts\nTESTD ok a [a:1]\nTESTD summary 2 ok\n"
    );
    assert_eq!(daemon.join().expect("asked"), "ask\n");
    crate::evidence::end(true).expect("kept");
    assert_eq!(
        phases_in(&record, test),
        [
            "start: start 1 of the machine",
            "start: start 1 of the machine",
            "asked-inside: claims of start 1 of the machine",
            "asked-inside: asked of the machine",
            "shutdown: shutdown of the machine",
            "asked-inside: ask told the daemon of the machine",
        ]
    );
}

#[test]
fn a_test_s_workspace_is_recorded_and_its_record_kept_when_it_passes() {
    // Technique: example, the workspace a test takes. Oracle: the
    // record's place (crate::evidence's, held to examples of each
    // layout of Cargo's there), and the workspace's rule -- a passed
    // test's directory taken away, its record kept.
    let test = "qemu::tests::a_test_s_workspace_is_recorded_and_its_record_kept_when_it_passes";
    let at = super::workspace();
    let path = at.to_path_buf();
    drop(at);
    assert!(!path.exists(), "a passed test's workspace taken away");
    let program = std::env::current_exe().expect("this program");
    let (record, _) =
        crate::evidence::placed(std::env::var_os(crate::evidence::RECORDS), &program, test)
            .expect("placed");
    assert!(
        record.join("timeline.json").is_file(),
        "{}",
        record.display()
    );
    std::fs::remove_dir_all(&record).expect("taken away");
}

#[test]
fn a_record_that_cannot_be_kept_fails_a_passed_test_and_is_said_beside_a_failed_one() {
    // Technique: fault injection, a record whose consoles' directory a
    // file stands in the place of. Oracle: §6a, nothing silent -- a
    // passed test fails for it, its workspace kept as a failed test's
    // is; a failed test fails for its own reason.
    let under = tempfile::tempdir().expect("a directory of the test's own");
    let record = under.path().join("record");
    let begun = |at: &Path| {
        crate::evidence::begin_in("qemu::unkept", at, &record, crate::evidence::Bounds::KEPT)
            .expect("begun");
        std::fs::write(record.join("consoles"), "a file in its place").expect("written");
    };
    let kept = std::cell::RefCell::new(None);
    // The cell is read only after the unwinding, which leaves nothing
    // in it half written.
    let passed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let at = super::workspaces::workspace_in(under.path());
        kept.replace(Some(at.to_path_buf()));
        begun(&at);
    }))
    .expect_err("failed for its record");
    let said = passed
        .downcast_ref::<String>()
        .map_or_default(String::clone);
    assert!(
        said.contains("the test's record could not be kept"),
        "{said}"
    );
    let kept = kept.take().expect("its path");
    assert!(kept.is_dir(), "kept as a failed test's");
    let failed = std::panic::catch_unwind(|| {
        let at = super::workspaces::workspace_in(under.path());
        begun(&at);
        panic!("a claim did not hold");
    })
    .expect_err("failed");
    assert_eq!(failed.downcast_ref::<&str>(), Some(&"a claim did not hold"));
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
    assert_eq!(prepared.serial, at.join("serial.log"));
    assert_eq!(prepared.directory.path(), at);
    let fd = |address: &std::path::Path| {
        address
            .strip_prefix("/proc/self/fd")
            .expect("by the directory's descriptor")
            .to_owned()
    };
    assert_eq!(prepared.answers, Some(at.join("testd.log")));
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
    assert!(prepared.typed.is_none() && prepared.testd.is_none() && prepared.bus.is_none());
    assert_eq!(prepared.answers, None);
    // Monitors' bus, reached as every socket is, what a machine before
    // left there taken away.
    std::fs::write(at.join("display.bus"), b"left behind").expect("written");
    let monitored = atomos_qemu::machine::Machine {
        display: atomos_qemu::machine::Display::VirtioVga,
        monitors: Some(atomos_qemu::machine::Monitors {
            bus: at.join("display.bus"),
            plugged: vec![super::monitors::tests::DENSE],
        }),
        ..described(&at)
    };
    let prepared = super::prepared(&monitored);
    let bus = prepared.bus.as_ref().expect("its bus");
    assert!(fd(bus).ends_with("display.bus"), "{}", bus.display());
    assert!(!at.join("display.bus").exists());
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
#[should_panic(expected = "could not be asked")]
fn a_machine_whose_run_s_broker_cannot_be_asked_is_not_prepared() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let broker = temporary.path().join("no-broker");
    let _ = prepared_in(&described(temporary.path()), |variable| {
        Some(match variable {
            atomos_qemu::reservation::BROKER => broker.clone().into_os_string(),
            _ => "1".into(),
        })
    });
}

/// A broker at `socket` that answers its one request `answer`: the line
/// it was asked.
fn one_answer_broker(
    socket: &std::path::Path,
    answer: &'static str,
) -> std::thread::JoinHandle<String> {
    use std::io::{BufRead as _, Write as _};
    let listener = std::os::unix::net::UnixListener::bind(socket).expect("a socket of its own");
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("a machine asks");
        let mut asked = String::new();
        std::io::BufReader::new(&stream)
            .read_line(&mut asked)
            .expect("its request");
        (&stream).write_all(answer.as_bytes()).expect("answered");
        asked
    })
}

/// Verifies: REQ-CI-641. Technique: scenario. Oracle: specification: a
/// machine reserves the whole memory it is given and QEMU's own beside it.
#[test]
fn a_machine_reserves_all_it_is_given_and_its_qemu_s_own() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let socket = temporary.path().join("broker");
    let broker = one_answer_broker(&socket, "granted\n");
    let described = described(temporary.path());
    let prepared = prepared_in(&described, |variable| {
        Some(match variable {
            atomos_qemu::reservation::BROKER => socket.clone().into_os_string(),
            _ => "3".into(),
        })
    });
    assert!(prepared.reservation.held());
    assert_eq!(
        broker.join().expect("the broker ran"),
        format!(
            "reserve 3 {}\n",
            atomos_qemu::reservation::needed(described.memory, described.display)
        )
    );
}

/// Verifies: REQ-CI-641. Technique: error guessing (a machine larger than
/// the run's room). Oracle: specification: a machine refused is named, with
/// what it is given and what it asked for.
#[test]
#[should_panic(
    expected = "MiB reserved with its QEMU's own): the broker of the host's memory \
                           refused"
)]
fn a_machine_its_run_refuses_is_named_and_not_started() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let socket = temporary.path().join("broker");
    let _broker = one_answer_broker(&socket, "refused it never fits\n");
    let _ = prepared_in(&described(temporary.path()), |variable| {
        Some(match variable {
            atomos_qemu::reservation::BROKER => socket.clone().into_os_string(),
            _ => "3".into(),
        })
    });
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
    let workspace = Path::new("/var/tmp/atomos-qemu-1000/0a1b2c-0123456789ab");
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
pub(in crate::qemu) fn ended_at_once() -> std::process::Child {
    let child = crate::run::command(std::env::current_exe().expect("this binary"))
        .arg("--list")
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("this binary runs");
    assert_eq!(
        crate::processes::ended_within(child.id(), crate::timeout::Timeout::Answer),
        Ok(true),
        "it never ended"
    );
    child
}

/// A kernel's start as a machine's console shows it: its banner, its
/// verdict of Secure Boot, `found` -- `enabled` or `disabled` -- and the
/// audit subsystem's first record. What every boot says before its own
/// lines, which a machine is held to as it is read (decisions 0063 and
/// 0102) and as it is dropped (roadmap M4.97).
pub(super) fn kernel_started(found: &str) -> String {
    format!(
        "[    0.000000] Linux version 6.12.48+deb13-amd64\n\
         [    0.000000] Secure boot {found}\n\
         [    0.512345] audit: type=2000 audit(1798123975.738:1): state=initialized \
         audit_enabled=0 res=1\n"
    )
}

/// Verifies: M4.97 (every QEMU test fails on a refusal). Technique: fault
/// injection -- a machine whose serial line holds what `AppArmor` refused,
/// ended and dropped. Oracle: the refusal named where the test ends.
#[test]
#[should_panic(expected = "AppArmor refused, on the serial line:")]
fn a_machine_whose_line_holds_a_refusal_fails_its_test_at_its_end() {
    let workspace = tempfile::tempdir().expect("a directory of the test's own");
    let said = format!(
        "{}[   12.000001] audit: type=1400 audit(1798123974.596:2): apparmor=\"DENIED\" \
         operation=\"open\" profile=\"/usr/sbin/unbound\" name=\"/etc/shadow\" pid=812 \
         comm=\"unbound\" requested_mask=\"r\" denied_mask=\"r\"\n",
        kernel_started("enabled")
    );
    drop(ended_before_its_line(workspace.path(), &said));
}

/// A machine whose QEMU ended before it opened its serial line, as
/// [`Machine::start`] returns one, that said `said` first -- started with
/// its daemon's line ([`asked`]), whose log QEMU never began.
pub(in crate::qemu) fn ended_before_its_line(workspace: &std::path::Path, said: &str) -> Machine {
    having_said(workspace, said, ended_at_once())
}

/// A machine whose QEMU is `guest`, that said `said`.
fn having_said(workspace: &std::path::Path, said: &str, guest: std::process::Child) -> Machine {
    let serial = workspace.join("serial.log");
    std::fs::write(&serial, said).expect("what it said");
    Machine {
        _held: (
            atomos_qemu::directory::Directory::open(workspace).expect("its directory"),
            atomos_qemu::reservation::Reservation::taken(0, None, None).expect("nothing asked"),
        ),
        guest: atomos_qemu::machine::Hypervisor::adopted(guest).expect("held"),
        serial,
        errors: workspace.join("qemu.log"),
        secure_boot: (Verdict::Enabled, workspace.join("enrolled.vars.fd")),
        line: None,
        qmp: workspace.join("qmp.sock"),
        asked: None,
        answers: asked(workspace).log,
        resets: std::sync::Mutex::default(),
        picture: workspace.join("screen.ppm"),
        tpm: Some(ended_at_once()),
        monitors: None,
    }
}

/// A machine whose QEMU still runs -- a process of the test's own that
/// waits, standing for it -- that said `said` on its serial line, and whose
/// daemon said `answered` on its own line, as QEMU logs it.
pub(super) fn running(workspace: &std::path::Path, said: &str, answered: &[u8]) -> Machine {
    let waiting = crate::run::command("sleep")
        .arg("600")
        .spawn()
        .expect("sleep runs");
    let machine = having_said(workspace, said, waiting);
    std::fs::write(workspace.join(super::TESTD_LOG), answered).expect("its log");
    machine
}

/// `lines` as the daemon says them on its line: a record each.
pub(super) fn records(lines: &[&str]) -> Vec<u8> {
    lines
        .iter()
        .flat_map(|line| atomos_test_world::record::encoded(line).expect("a short line"))
        .collect()
}

/// `bytes` added to the end of the file at `path`, in one write.
pub(super) fn appended(path: &std::path::Path, bytes: &[u8]) {
    std::fs::OpenOptions::new()
        .append(true)
        .open(path)
        .expect("the log")
        .write_all(bytes)
        .expect("added");
}

#[test]
fn a_monitor_plugged_into_a_machine_s_head_is_told_its_gpu_over_its_bus() {
    // Requirement: a monitor plugged in while the machine runs reaches
    // QEMU as one told before it ran: the head's console told its
    // size. Technique: state transition (plugged). Oracle: QEMU
    // 10.0.13's `SetUIInfo(qqiiuu)` of the head's console, as a
    // stand-in of QEMU's interface hears it.
    use super::monitors::tests::{DENSE, console, qemu, said};

    // Shallow (§5d rule 31): the bus and the stand-in of QEMU each
    // reach the socket by its path.
    let workspace = crate::shallow::directory("monitors").expect("a directory of the test's own");
    let socket = workspace.path().join("display.bus");
    let mut bus = super::MonitorBus::serving(&socket);
    let address = atomos_dbus::address::Address::of_socket(&socket).to_string();
    let (told, standing_in) = qemu(&address);
    bus.joined(std::process::id(), crate::timeout::Timeout::Answer);
    let mut machine = ended_before_its_line(workspace.path(), "");
    machine.monitors = Some(bus);
    machine.plug(1, &DENSE);
    assert_eq!(
        crate::waited::received(&told, crate::timeout::Timeout::Answer).ok(),
        Some((console(1), said(DENSE)))
    );
    drop(machine);
    standing_in.join().expect("the stand-in of QEMU's display");
}

#[test]
fn a_monitors_bus_that_cannot_be_served_starts_no_tpm() {
    // Requirement: a machine that fails before it is made leaves
    // nothing running: its monitors' bus is served before its TPM
    // starts, which only the machine made stops. Technique: error
    // guessing (a directory where the bus's socket goes). Oracle: the
    // TPM's state is never manufactured, and its socket never bound.
    use super::monitors::tests::DENSE;

    let workspace = crate::shallow::directory("unserved").expect("a directory of the test's own");
    let firmware = Firmware {
        variables: workspace.path().join("firmware.fd"),
        verdict: Verdict::Enabled,
    };
    std::fs::write(&firmware.variables, b"").expect("its variables");
    let bus = workspace.path().join("display.bus");
    std::fs::create_dir(&bus).expect("a directory where the socket goes");
    let described = atomos_qemu::machine::Machine {
        display: Display::VirtioVga,
        monitors: Some(atomos_qemu::machine::Monitors {
            bus,
            plugged: vec![DENSE],
        }),
        ..described(workspace.path())
    };
    let started = std::panic::catch_unwind(|| {
        drop(Machine::start(&firmware, workspace.path(), &described));
    });
    assert!(started.is_err(), "a bus at a directory is served");
    let tpm = described.tpm.as_ref().expect("a TPM");
    assert!(!tpm.state().exists(), "{}", tpm.state().display());
    assert!(!tpm.socket().exists(), "{}", tpm.socket().display());
}

#[test]
fn a_machine_s_buttons_and_cables_are_told_to_its_qmp_as_qemu_takes_them() {
    // Requirement: the reset button, a card's cable and a connection of
    // the test's own each reach the machine's QMP. Technique: one case
    // per method. Oracle: QEMU 10.0's QMP commands `system_reset` and
    // `set_link` of the card's netdev, as a stand-in of QMP hears them.
    use super::monitors::tests::qmp;

    let workspace = crate::shallow::directory("buttons").expect("a directory of the test's own");
    let (_, commands, answering) = qmp(workspace.path(), 4);
    let machine = ended_before_its_line(workspace.path(), "");
    machine.reset().expect("reset");
    machine.cable(2, false).expect("unplugged");
    machine.cable(2, true).expect("plugged");
    drop(machine.monitor().expect("a connection of the test's own"));
    answering.join().expect("the stand-in of QMP");
    let told: Vec<String> = commands.try_iter().collect();
    assert_eq!(
        told,
        [
            r#"{"execute":"qmp_capabilities"}"#,
            r#"{"execute":"system_reset"}"#,
            r#"{"execute":"qmp_capabilities"}"#,
            r#"{"execute":"set_link","arguments":{"name":"card2","up":false}}"#,
            r#"{"execute":"qmp_capabilities"}"#,
            r#"{"execute":"set_link","arguments":{"name":"card2","up":true}}"#,
            r#"{"execute":"qmp_capabilities"}"#,
        ]
    );
}

#[test]
fn the_recent_pictures_are_kept_among_the_machine_s_files_with_what_moved() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let machine = ended_before_its_line(temporary.path(), "");
    // Six pictures, each seen twice: the pixel `step` modulo four lit.
    let lit = |step: usize| crate::screen::Picture {
        width: 2,
        height: 2,
        pixels: (0..4)
            .map(|at| {
                if at == step % 4 {
                    [u8::try_from(step + 1).expect("small"), 0, 0]
                } else {
                    [0, 0, 0]
                }
            })
            .collect(),
    };
    let mut recent = crate::screen::Recent::begun();
    let still = recent.kept(&machine, "still");
    assert!(still.starts_with("no change in "), "{still}");
    for seen in 0..12 {
        recent.saw(&lit(seen / 2));
    }
    let said = recent.kept(&machine, "unsettled");
    for index in 0..crate::screen::Recent::KEPT {
        let file = temporary.path().join(format!("unsettled-{index:02}.ppm"));
        assert!(said.contains(&file.display().to_string()), "{said}");
        let picture = crate::screen::Picture::from_ppm(&std::fs::read(&file).expect("kept"))
            .expect("a picture");
        assert_eq!(picture, lit(index / 2 + 1), "{}", file.display());
    }
    assert!(!temporary.path().join("unsettled-10.ppm").exists());
    // Five changes, each of the pixel lit before and the one lit now:
    // the first along the top row, all of them within the whole.
    assert!(
        said.contains("5 change(s) in ") && said.contains("all within x 0..=1, y 0..=1;"),
        "{said}"
    );
    let changes: Vec<&str> = said
        .lines()
        .filter(|line| line.contains(" pixel(s), "))
        .collect();
    assert_eq!(changes.len(), 5, "{said}");
    assert!(
        changes[0].ends_with(": 2 pixel(s), x 0..=1, y 0..=0"),
        "{said}"
    );
}

#[test]
fn a_recent_picture_that_cannot_be_written_is_said_in_its_place() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let mut machine = ended_before_its_line(temporary.path(), "");
    // The machine's files in a directory that is not there: no picture
    // can be written beside its screen's.
    let gone = temporary.path().join("gone");
    machine.picture = gone.join("screen.ppm");
    let mut recent = crate::screen::Recent::begun();
    let black = crate::screen::Picture {
        width: 1,
        height: 1,
        pixels: vec![[0, 0, 0]],
    };
    recent.saw(&black);
    recent.saw(&black);
    let said = recent.kept(&machine, "unwritten");
    let unkept: Vec<&str> = said
        .lines()
        .filter(|line| line.contains(" s: not kept: "))
        .collect();
    assert_eq!(unkept.len(), 2, "{said}");
    assert!(
        unkept
            .iter()
            .all(|line| line.contains("No such file or directory")),
        "{said}"
    );
    assert!(said.contains("no change in "), "{said}");
    assert!(!gone.exists());
}

#[test]
fn a_serial_line_is_connected_while_it_listens_and_is_none_once_let_go() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    // Under a directory deeper than an address: reached at its address.
    let deep = deeper_than_an_address(temporary.path());
    let socket = deep.join("serial.sock");
    let directory = atomos_qemu::directory::Directory::open(&deep).expect("its directory");
    let line = (
        socket.clone(),
        directory.address(&socket).expect("an address"),
    );
    assert!(connected(&line).is_none(), "nobody serves it now");
    let _listening = std::os::unix::net::UnixListener::bind(&line.1).expect("a socket");
    assert!(socket.exists(), "bound where its directory is");
    assert!(connected(&line).is_some());
}

/// Verifies: REQ-TEST-3. Technique: boundary. Oracle: observation (sixteen mebibytes written within a bound).
/// Boundary value, oracle `unix(7)`: far more than a socket's buffer holds
/// is written on a line drained ([`drained`]) without its writer waiting
/// for room -- as the machine's end of its daemon's line, which nobody
/// reads but the drain, never waits.
#[test]
fn a_drained_line_takes_more_than_its_buffer_holds_without_its_writer_waiting() {
    let (mut machine_s_end, ours) =
        std::os::unix::net::UnixStream::pair().expect("a pair of sockets");
    drained(&ours);
    // Written on a thread of its own, its end waited for within a bound: a
    // line nobody drained would hold the writer for good.
    let (written, end) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = written.send(machine_s_end.write_all(&vec![b'x'; 16 << 20]).is_ok());
    });
    assert_eq!(
        crate::waited::received(&end, crate::timeout::Timeout::Answer),
        Ok(true),
        "sixteen mebibytes written, read and let go as they came"
    );
}

/// Requirement: a test's own constant that is no hardware address fails
/// the test saying so.
/// Technique: error guessing. Oracle: the panic's words.
#[test]
#[should_panic(expected = "a test's card: ")]
fn a_card_whose_address_is_none_fails_the_test() {
    let _ = card("no address", None, user_network());
}

/// Requirement: as above, for a disk's serial number. Technique: boundary
/// value, the empty one. Oracle: the panic's words.
#[test]
#[should_panic(expected = "a test's disk: ")]
fn a_serial_number_no_disk_answers_with_fails_the_test() {
    let _ = serial_number("");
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
        crate::processes::ended_by(machine.pid(), Duration::ZERO),
        Ok(true)
    );
    let started = std::time::Instant::now();
    let summary = |said: &str| said.contains("TESTD summary");
    assert_eq!(
        machine.try_waiting_for(crate::timeout::Timeout::Boot, summary),
        Err(super::Unheard {
            cut: super::Cut::Ended,
            said: said.to_owned()
        })
    );
    assert!(started.elapsed() < crate::timeout::Timeout::Answer.duration());
    assert_eq!(
        machine.until(&["host forwarding"], crate::timeout::Timeout::Boot),
        "could not set up host forwarding rule\n"
    );
    drop(machine);
    let halted = tempfile::tempdir().expect("a directory of the test's own");
    let machine = running_having_said(halted.path(), "booting\nreboot: System halted\n");
    assert_eq!(
        machine
            .try_waiting_for(crate::timeout::Timeout::Boot, summary)
            .map_err(|unheard| unheard.cut),
        Err(super::Cut::Halted)
    );
    drop(machine);
    let silent = tempfile::tempdir().expect("a directory of the test's own");
    let machine = running_having_said(silent.path(), "booting\nhalf a li");
    assert_eq!(
        machine.try_waiting_for_by(Duration::ZERO, summary),
        Err(super::Unheard {
            cut: super::Cut::Patience(Duration::ZERO),
            said: "booting\nhalf a li".to_owned()
        })
    );
    assert_eq!(
        machine.until_any(
            &["TESTD summary", "booting"],
            crate::timeout::Timeout::Answer
        ),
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
        machine.until_by(&["Reached target multi-user.target"], Duration::ZERO),
        reached
    );
    assert_eq!(
        machine.until_asked_by("login: ", &["Reached target multi-user"], Duration::ZERO),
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
    let found = machine.try_waiting_for(crate::timeout::Timeout::Answer, |words| {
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
    let told = failed_saying(|| machine.until_by(&["line 7", "TESTD summary"], Duration::ZERO));
    assert!(
        told.starts_with(
            "the machine did not say [\"TESTD summary\"] (of [\"line 7\", \"TESTD summary\"]) \
             within 0ns; the last 40 of its 51 lines:\nline 12\n"
        ),
        "{told}"
    );
    assert!(told.ends_with("\nline 50\nTESTD clai"), "{told}");
    assert!(!told.contains("line 11\n"), "{told}");
    let told = failed_saying(|| machine.until_any_by(&["TESTD summary"], Duration::ZERO));
    assert!(
        told.starts_with("the machine did not say any of [\"TESTD summary\"] within 0ns;"),
        "{told}"
    );
    let told = failed_saying(|| {
        machine.waiting_for_by("a second boot", Duration::ZERO, |said| {
            said.matches("line 1\n").count() > 1
        })
    });
    assert!(
        told.starts_with("the machine did not say a second boot within 0ns;"),
        "{told}"
    );
    let told =
        failed_saying(|| machine.until_asked_by("login: ", &["TESTD summary"], Duration::ZERO));
    assert!(
        told.starts_with(
            "the machine did not say the prompt \"login: \", or any of [\"TESTD summary\"] within 0ns;"
        ),
        "{told}"
    );
    assert_eq!(
        plain(&machine.until_asked_by("TESTD clai", &[], Duration::ZERO)),
        format!("{}TESTD clai", plain(&lines)),
        "a prompt the line ends with is the answer"
    );
    drop(machine);
    // A menu drawn and waiting, its line padded to the screen's width:
    // asked by what it ends with, the padding left out.
    let menu = tempfile::tempdir().expect("a directory of the test's own");
    let drawn = "BdsDxe: starting Boot0001\n   \u{1b}[1matomos Setup: box\u{1b}[0m     Reboot Into \
                 Firmware Interface                ";
    let machine = running_having_said(menu.path(), drawn);
    assert_eq!(
        machine.until_asked_by("Reboot Into Firmware Interface", &[], Duration::ZERO),
        drawn,
        "a menu is asked by its last entry"
    );
    drop(machine);
    let ended = tempfile::tempdir().expect("a directory of the test's own");
    let machine = ended_before_its_line(ended.path(), "booting\n");
    let told = failed_saying(|| machine.until_by(&["TESTD summary"], Duration::ZERO));
    assert!(
        told.contains("before QEMU ended; the last 1 of its 1 lines:\nbooting"),
        "{told}"
    );
    // Nor does a wait for a prompt wait out its patience once QEMU
    // ended.
    let started = std::time::Instant::now();
    let told = failed_saying(|| machine.until_asked("login: ", &[], crate::timeout::Timeout::Boot));
    assert!(told.contains("before QEMU ended;"), "{told}");
    assert!(started.elapsed() < crate::timeout::Timeout::Answer.duration());
    drop(machine);
    let halted = tempfile::tempdir().expect("a directory of the test's own");
    let machine = running_having_said(halted.path(), "reboot: System halted\n");
    let told = failed_saying(|| machine.until_by(&["TESTD summary"], Duration::ZERO));
    assert!(told.contains("before it halted;"), "{told}");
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
    // Its kernel's start and word of Secure Boot first, as every machine
    // says them before its daemon's lines (`atomos_qemu::verdict::breach`).
    let started = kernel_started("enabled");
    let machine = running(temporary.path(), &started, b"");
    // Said once the wait has looked a first time, so that the line's
    // end, not a first look, is what it finds.
    let (begun, waiting) = std::sync::mpsc::channel();
    let writer = said_when(&machine.serial, &["TESTD summ", "ary 3\n"], waiting);
    let bound = crate::timeout::Timeout::Boot.duration();
    let waited = Instant::now();
    let looks = std::cell::Cell::new(0);
    let said = machine.waiting_for("TESTD summary", crate::timeout::Timeout::Boot, |said| {
        looks.set(looks.get() + 1);
        if looks.get() == 1 {
            begun.send(()).expect("the writer waits");
        }
        said.contains("TESTD summary")
    });
    assert_eq!(said, format!("{started}TESTD summary 3\n"));
    assert_eq!(looks.get(), 2, "looked at first and once the line ended");
    assert!(waited.elapsed() < bound, "woken by the line, not the bound");
    writer.join().expect("the writer ended");
    let told = failed_saying(|| machine.until_by(&["never said"], Duration::ZERO));
    assert!(
        told.ends_with(&format!(
            "within 0ns; the last 4 of its 4 lines:\n{started}TESTD summary 3"
        )),
        "{told}"
    );
    // A prompt the machine leaves open, as its password agent does.
    let writer = said_while_waited(&machine.serial, &["Passphrase: "]);
    assert!(
        machine
            .until_asked_by("Passphrase: ", &[], bound)
            .ends_with("Passphrase: "),
        "woken by the prompt"
    );
    writer.join().expect("the writer ended");
    assert!(
        waited.elapsed() < bound,
        "woken by the prompt, not the bound"
    );
    // Or a line among those it may say instead.
    let writer = said_while_waited(&machine.serial, &["\nlogin incorrect\n"]);
    assert!(
        machine
            .until_asked_by("Password: ", &["login incorrect"], bound)
            .ends_with("login incorrect\n"),
        "woken by the line"
    );
    writer.join().expect("the writer ended");
    assert!(waited.elapsed() < bound, "woken by the line, not the bound");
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
    let mut machine = running(temporary.path(), "\u{1b}[1mPassphrase:\u{1b}[0m \n", b"");
    let writer = said_while_waited(&machine.serial, &["wrong\nPass", "phrase: "]);
    let bound = crate::timeout::Timeout::Boot.duration();
    let started = Instant::now();
    assert_eq!(
        machine.until_said("Passphrase: ", 2, crate::timeout::Timeout::Boot),
        "Passphrase: \nwrong\nPassphrase: "
    );
    assert!(
        started.elapsed() < bound,
        "woken by the prompt, not the bound"
    );
    writer.join().expect("the writer ended");
    machine.guest.stopped();
    let told = failed_saying(|| machine.until_said_by("Passphrase: ", 3, bound));
    assert!(
        told.starts_with("the machine did not say \"Passphrase: \" 3 times before QEMU ended;"),
        "{told}"
    );
    assert!(told.ends_with("\nwrong\nPassphrase: "), "{told}");
    // Asked so that a count never reached is the caller's to say: QEMU's
    // end, and what was said.
    let unheard = machine
        .try_until_said("Passphrase: ", 3, crate::timeout::Timeout::Boot)
        .expect_err("QEMU ended before a third");
    assert!(
        unheard.said.ends_with("\nwrong\nPassphrase: "),
        "{unheard:?}"
    );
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
    let booting = format!("{}[    1.000000] booting\n", kernel_started("enabled"));
    let mut machine = running(temporary.path(), &booting, b"");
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
    machine.guest.stopped();
    let started = Instant::now();
    let unreached = crate::timed::reached(&machine, "never said", crate::timeout::Timeout::Boot)
        .expect_err("never said");
    assert!(started.elapsed() < crate::timeout::Timeout::Boot.duration());
    assert_eq!(unreached.marker, "never said");
    assert_eq!(unreached.said, format!("{booting}{SERVED}"));
}

/// Equivalence classes -- the claims told, the wait ended before them --
/// with the session watched from power-on in each. Oracle: the daemon's
/// line written beforehand, the layers claim's id in the failure, and
/// whether the session was made.
/// Verifies: M0.455
#[test]
fn a_session_is_handed_out_once_the_claims_are_told_or_fails_naming_the_layers_claim() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    // Every machine's kernel says what it found of Secure Boot first; its
    // daemon's answers come on its own line.
    let answers = [
        "TESTD round 1",
        "TESTD ok layers:lower_layers_serve [layers:1]",
        "TESTD summary 1 answered",
    ];
    let said = answers.map(|line| format!("{line}\n")).concat();
    let machine = running(
        temporary.path(),
        &kernel_started("enabled"),
        &records(&answers),
    );
    assert_eq!(machine.claims_told().said(), said.as_str());
    let before = std::time::Instant::now();
    let watched = PoweredOn::new(machine, |machine, told| (machine.pid(), told));
    assert!(watched.powered_on() >= before);
    let pid = watched.watched().pid();
    let shown = format!("{watched:?}");
    assert!(
        shown.starts_with("PoweredOn { machine: Machine {"),
        "{shown}"
    );
    assert!(shown.ends_with(", .. }"), "{shown}");
    let (session_s, told) = watched.session();
    assert_eq!((session_s, &**told.said()), (pid, said.as_str()));

    let ended = tempfile::tempdir().expect("a directory of the test's own");
    let machine = ended_before_its_line(ended.path(), &kernel_started("enabled"));
    std::fs::write(ended.path().join(super::TESTD_LOG), records(&answers[..2])).expect("its log");
    let made = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let making = std::sync::Arc::clone(&made);
    let watched = PoweredOn::new(machine, move |_, _| {
        making.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    let told = failed_saying(|| {
        let () = watched.session();
        String::new()
    });
    assert!(
        told.starts_with(
            "the machine's daemon did not say \"TESTD summary\", the end of the claims it runs \
             at boot -- among them layers:lower_layers_serve, which stops the person's session \
             and starts it anew, so that a test acting on the session now would race it; its \
             line said:\nTESTD round 1\nTESTD ok layers:lower_layers_serve [layers:1]\n"
        ),
        "{told}"
    );
    // A start measured to a moment of its boot: powered off by its button,
    // its session never made.
    let measured = tempfile::tempdir().expect("a directory of the test's own");
    let serving: &str = &format!("{}serving wayland-1\n", kernel_started("enabled"));
    let machine = ended_before_its_line(measured.path(), serving);
    let qemu = answering(&machine.qmp, 1);
    let making = std::sync::Arc::clone(&made);
    let watched = PoweredOn::new(machine, move |_, _| {
        making.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    assert_eq!(
        watched
            .power_off(crate::timeout::Timeout::Answer)
            .expect("powered off"),
        serving
    );
    assert_eq!(
        qemu.join().expect("answered"),
        [
            r#"{"execute":"qmp_capabilities"}"#,
            r#"{"execute":"system_powerdown"}"#
        ]
    );
    assert!(
        !made.load(std::sync::atomic::Ordering::SeqCst),
        "the session is made only once the claims are told"
    );
}

/// Example, oracle the serial log written beforehand and a QMP of the
/// test's own that writes the picture it is asked for: a machine watched
/// reads what it said, and waits for it, the picture its screen shows and
/// QEMU's process, the same as the machine itself.
/// Verifies: M0.455
#[test]
fn a_machine_watched_reads_what_it_said_its_screen_and_its_process() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let said: &str = &format!("{}serving wayland-1\n", kernel_started("enabled"));
    let machine = running_having_said(temporary.path(), said);
    let listener = std::os::unix::net::UnixListener::bind(&machine.qmp).expect("a socket");
    let qemu = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("connected");
        let mut writer = stream.try_clone().expect("cloned");
        let mut reader = std::io::BufReader::new(stream);
        writeln!(
            writer,
            r#"{{"QMP": {{"version": {{}}, "capabilities": []}}}}"#
        )
        .expect("greeted");
        let mut asked = Vec::new();
        for _ in 0..2 {
            let mut line = String::new();
            reader.read_line(&mut line).expect("asked");
            let value: atomos_json::Value = atomos_json::from_str(&line).expect("JSON");
            if let Some(file) = value["arguments"]["filename"].as_str() {
                // Two pixels, red and blue, as QEMU's screendump writes them.
                std::fs::write(file, b"P6\n2 1\n255\n\xff\x00\x00\x00\x00\xff")
                    .expect("the picture");
            }
            asked.push(value["execute"].as_str().expect("a command").to_owned());
            writeln!(writer, r#"{{"return": {{}}}}"#).expect("answered");
        }
        asked
    });
    let watched = machine.as_watched();
    assert_eq!(watched.said(), said);
    assert_eq!(
        watched.until(&["serving wayland-1"], crate::timeout::Timeout::Answer),
        said
    );
    // Its daemon's line, nothing said on it yet, and the stamp of a line
    // it said: what the view reads of both, as the machine's own reads.
    std::fs::write(temporary.path().join(super::TESTD_LOG), b"").expect("its daemon's log");
    assert_eq!(
        watched.until_answered(&[], crate::timeout::Timeout::Answer),
        ""
    );
    assert_eq!(
        watched
            .reached("Secure boot enabled", crate::timeout::Timeout::Answer)
            .ok(),
        Some(Duration::ZERO)
    );
    assert_eq!(watched.pid(), machine.pid());
    let picture = watched.screen().expect("the screen");
    assert_eq!((picture.width, picture.height), (2, 1));
    assert!((picture.share_of([255, 0, 0], 0) - 0.5).abs() < f64::EPSILON);
    assert_eq!(
        qemu.join().expect("answered"),
        ["qmp_capabilities", "screendump"]
    );
}

#[test]
fn a_running_machine_that_has_not_said_it_yet_is_read_again_until_its_patience_runs_out() {
    // Requirement: a machine still running is read again until what is
    // waited for is said, and no longer than the patience; then all it
    // said is answered (the harness's waiting, §5d rule 35). Technique:
    // boundary of the patience, on a machine whose QEMU stands in as a
    // program that runs on. Oracle: what it said, and the time waited.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let machine = running_having_said(temporary.path(), "BdsDxe: starting Boot0001\n");
    let patience = Duration::from_millis(500);
    let began = std::time::Instant::now();
    let said = machine
        .try_waiting_for_by(patience, |whole| whole.contains("TESTD summary"))
        .map_err(|unheard| unheard.said);
    assert!(began.elapsed() >= patience, "{:?}", began.elapsed());
    assert_eq!(said, Err("BdsDxe: starting Boot0001\n".to_owned()));
}

#[test]
fn a_machine_s_kernel_that_found_secure_boot_as_its_firmware_enforces_it_is_read_on() {
    // Requirement: every machine starts under Secure Boot (decision
    // 0063). Technique: state transition over the readings of one boot,
    // before the kernel's verdict, after it, and after more lines.
    // Oracle: the kernel's verdict and the store's, which agree.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let machine = ended_before_its_line(temporary.path(), "BdsDxe: starting Boot0001\n");
    assert_eq!(machine.said(), "BdsDxe: starting Boot0001\n");
    let enabled = format!(
        "BdsDxe: starting Boot0001\n{}[    1.000000] systemd[1]: Reached target \
         sysinit.target.\n",
        kernel_started("enabled")
    );
    std::fs::write(&machine.serial, &enabled).expect("what it said");
    assert_eq!(
        machine.until(&["sysinit.target"], crate::timeout::Timeout::Boot),
        enabled
    );
}

#[test]
#[should_panic(
    expected = "the machine's kernel said \"[    0.000000] Secure boot disabled\", where its \
                firmware's store"
)]
fn a_machine_s_kernel_that_found_secure_boot_off_on_a_firmware_that_enforces_it_is_refused() {
    // The breaker (decision 0063): a machine on a firmware whose store
    // enforces Secure Boot, whose kernel found it off -- as on Debian's
    // plain OVMF or its store as it ships -- is refused at the first
    // reading of its serial line that shows it, whatever the test
    // waits for.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let machine = ended_before_its_line(
        temporary.path(),
        "[    0.000000] Secure boot disabled\nTESTD summary 1 held 0 failed\n",
    );
    let _ = machine.until(&["TESTD summary"], crate::timeout::Timeout::Boot);
}

#[test]
#[should_panic(
    expected = "the machine went as far as \"TESTD summary 1 held 0 failed\" \
                           without its kernel saying what it found of Secure Boot"
)]
fn a_machine_whose_boot_went_on_without_its_kernel_s_verdict_is_refused() {
    // The breaker of the positive claim (decision 0063, roadmap M20.5):
    // a machine whose kernel said nothing of Secure Boot -- told to be
    // quiet, its console elsewhere -- and whose boot went on is refused
    // at the reading that shows it, never passed unseen.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let machine = ended_before_its_line(
        temporary.path(),
        "BdsDxe: starting Boot0001\nTESTD summary 1 held 0 failed\n",
    );
    let _ = machine.until(&["TESTD summary"], crate::timeout::Timeout::Boot);
}

#[test]
fn a_machine_on_a_store_its_test_switched_off_is_held_to_a_kernel_that_found_it_off() {
    // Decision 0102: the metamorphic pair -- the same line on a store
    // switched off holds, and the other verdict is refused there.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let disabled = kernel_started("disabled");
    let mut machine = ended_before_its_line(temporary.path(), &disabled);
    machine.secure_boot.0 = Verdict::Disabled;
    assert_eq!(machine.said(), disabled);
    std::fs::write(&machine.serial, kernel_started("enabled")).expect("what it said");
    let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| machine.said()))
        .expect_err("a kernel that found it on is refused");
    assert!(
        refused
            .downcast_ref::<String>()
            .is_some_and(|said| said.contains("decision 0102")),
        "{refused:?}"
    );
}

#[test]
fn a_usb_device_plugged_into_a_machine_whose_qemu_ended_is_said_to_fail() {
    // Verifies: decision 0310's QEMU world. Technique: error guessing
    // -- the machine's monitor gone. Oracle: QMP's socket refuses.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let machine = ended_before_its_line(temporary.path(), "");
    let medium = temporary.path().join("stick.img");
    assert!(
        machine
            .plug_usb("kbd", monitor::UsbDevice::Keyboard)
            .is_err()
    );
    assert!(
        machine
            .plug_usb("stick", monitor::UsbDevice::Storage { medium: &medium })
            .is_err()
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

/// A line typed on a machine whose QEMU ended first fails the test,
/// quoting what QEMU said.
#[test]
#[should_panic(expected = "QEMU ended before it opened the serial line\nQEMU said last, in")]
fn a_line_typed_on_a_machine_whose_qemu_ended_first_fails_the_test() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    std::fs::write(
        temporary.path().join("qemu.log"),
        "QEMU: could not set up host forwarding rule\n",
    )
    .expect("what QEMU said");
    ended_before_its_line(temporary.path(), "").type_line("root");
}

/// A line typed on a machine whose serial line is open is written on
/// it, ended as a person at its console ends it.
#[test]
fn a_line_typed_is_written_on_the_serial_line_with_its_return() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let mut machine = ended_before_its_line(temporary.path(), "");
    let (ours, mut theirs) = std::os::unix::net::UnixStream::pair().expect("a line");
    machine.line = Some(ours);
    machine.type_line("root");
    drop(machine);
    let mut typed = String::new();
    std::io::Read::read_to_string(&mut theirs, &mut typed).expect("read");
    assert_eq!(typed, "root\r");
}

/// State transition, oracle QEMU's QMP: the power button pressed on a
/// machine whose QEMU has ended is its stop, what it said returned; on
/// one still running when its patience is spent, a failure that quotes
/// what QEMU said last.
#[test]
fn a_machine_still_running_after_its_power_button_fails_quoting_qemu() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let deep = deeper_than_an_address(temporary.path());
    let directory = atomos_qemu::directory::Directory::open(&deep).expect("its directory");
    let qmp = directory
        .address(&deep.join("qmp.sock"))
        .expect("an address");
    let listener = std::os::unix::net::UnixListener::bind(&qmp).expect("a socket");
    // QEMU's side, twice: its greeting, and each command answered.
    let side = std::thread::spawn(move || {
        let mut asked = Vec::new();
        for _ in 0..2 {
            let (stream, _) = listener.accept().expect("connected");
            let mut writer = stream.try_clone().expect("cloned");
            let mut reader = std::io::BufReader::new(stream);
            writeln!(
                writer,
                r#"{{"QMP": {{"version": {{}}, "capabilities": []}}}}"#
            )
            .expect("greeted");
            for _ in 0..2 {
                let mut command = String::new();
                reader.read_line(&mut command).expect("asked");
                writeln!(writer, r#"{{"return": {{}}}}"#).expect("answered");
                asked.push(command.trim().to_owned());
            }
        }
        asked
    });
    let mut ended = ended_before_its_line(&deep, "Power down.\n");
    ended.qmp.clone_from(&qmp);
    assert_eq!(
        ended
            .power_off_by(Duration::ZERO)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        "Power down.\n"
    );
    let mut running = crate::run::command("/usr/bin/cat")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("a process that runs");
    let _held = running.stdin.take();
    std::fs::write(deep.join("qemu.log"), "QEMU: terminating on signal\n").expect("said");
    let mut machine = ended_before_its_line(&deep, "");
    machine.guest = atomos_qemu::machine::Hypervisor::adopted(running).expect("held");
    machine.qmp = qmp;
    let Err(super::Unstopped::Running { qemu, .. }) = machine.power_off_by(Duration::ZERO) else {
        panic!("still running");
    };
    assert!(qemu.ends_with(":\nQEMU: terminating on signal"), "{qemu}");
    assert_eq!(
        side.join().expect("QEMU's side"),
        [
            r#"{"execute":"qmp_capabilities"}"#,
            r#"{"execute":"system_powerdown"}"#
        ]
        .repeat(2)
    );
}

/// Boundary values of what a failure quotes of QEMU: nothing said, a
/// line, and more lines than it quotes -- the last of them alone.
#[test]
fn a_failure_quotes_qemu_s_last_lines_or_that_it_said_nothing() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let errors = temporary.path().join("qemu.log");
    assert_eq!(
        super::said_last(&errors),
        format!("\nQEMU said nothing in {}", errors.display())
    );
    std::fs::write(&errors, "refused\n").expect("written");
    assert_eq!(
        super::said_last(&errors),
        format!("\nQEMU said last, in {}:\nrefused", errors.display())
    );
    let many: String = (0..super::QUOTED + 5).fold(String::new(), |mut many, line| {
        many.push_str(&line.to_string());
        many.push('\n');
        many
    });
    std::fs::write(&errors, many).expect("written");
    let quoted = super::said_last(&errors);
    assert!(
        quoted.ends_with(
            "\n5\n6\n7\n8\n9\n10\n11\n12\n13\n14\n15\n16\n17\n18\n19\n20\n21\n22\n23\n24"
        ),
        "{quoted}"
    );
    assert!(!quoted.contains("\n4\n"), "{quoted}");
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

/// Technique: syntax. Oracle: specification.
#[test]
fn a_tpm_s_manufacturing_times_are_read_from_its_log_in_order() {
    // Each run's time, in the order written (measurement 0349); a line
    // of another program, or one whose seconds are no number, is none:
    // `swtpm_setup`'s own lines between the times, and lines that only
    // look like one.
    let log = "Starting vTPM manufacturing as nick:nick\n\
               Successfully authored TPM state.\n\
               atomos-testkit: swtpm_setup took 0.271500 s\n\
               swtpm: some line of the emulator\n\
               atomos-testkit: swtpm_setup took many s\n\
               atomos-testkit: swtpm_setup took 0.009000 s\n\
               said: atomos-testkit: swtpm_setup took 1.000000 s\n";
    assert_eq!(
        manufacturing_took(log),
        [Duration::from_micros(271_500), Duration::from_micros(9_000)]
    );
    assert_eq!(manufacturing_took(""), Vec::<Duration>::new());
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
    // And the one time its manufacture took, after what it said.
    let took = manufacturing_took(&said);
    assert_eq!(took.len(), 1, "{said}");
    assert!(took[0] > Duration::ZERO, "{said}");
    let seeds = std::fs::read(at.join("tpm/tpm2-00.permall")).expect("manufactured");
    // The machine's own, as a machine of the workspace is described.
    assert_eq!(described(at).tpm.as_ref(), Some(&tpm));
    stopped(&mut emulator);
    // Reaped by the stop: its status, at once.
    crate::run::reaped(&mut emulator, crate::timeout::Timeout::Answer).expect("gone once stopped");
    // Started again, as the machine is: the TPM it had, not made again,
    // and the run that found it there timed after the first.
    let mut again = emulated(&tpm);
    assert_eq!(
        std::fs::read(at.join("tpm/tpm2-00.permall")).expect("kept"),
        seeds
    );
    let said = std::fs::read_to_string(at.join("tpm.log")).expect("its log");
    assert_eq!(manufacturing_took(&said).len(), 2, "{said}");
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
/// copy `case` in `tests/golden/machine/`; `ATOMOS_BLESS=1` writes it
/// again, for its diff to be read. What each copy changed of the command
/// lines before the description is in that directory's README.
#[track_caller]
fn golden(case: &str, machine: &atomos_qemu::machine::Machine) {
    let mut written = machine
        .arguments()
        .expect("a machine QEMU can be told of")
        .join("\n");
    written.push('\n');
    crate::golden::held(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/machine")
            .join(case),
        written,
    );
}

#[test]
fn the_harness_s_machines_are_told_to_qemu_as_their_golden_copies_say() {
    // Each as the acceptance tests compose one of the harness's parts,
    // in a directory of a workspace named as the harness names one.
    let at = |name: &str| Path::new("/var/tmp/atomos-qemu-1000/0a1b2c-0123456789ab").join(name);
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
                        address: None,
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
    let initless = at("initless");
    golden(
        "harness-directory",
        &atomos_qemu::machine::Machine {
            memory: atomos_qemu::machine::mebibytes(1024),
            disks: vec![esp(&initless.join("esp"))],
            ..described(&initless)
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
    // A desktop on a virtio GPU whose two monitors are told it over its
    // D-Bus display's bus, a socket in its workspace.
    let desktop = at("desktop");
    golden(
        "harness-monitors",
        &atomos_qemu::machine::Machine {
            disks: vec![booted_from(&desktop.join("disk.qcow2"))],
            display: Display::VirtioVga,
            monitors: Some(atomos_qemu::machine::Monitors {
                bus: desktop.join("display.bus"),
                plugged: vec![
                    atomos_qemu::machine::Monitor {
                        pixels: (1920, 1200),
                        millimetres: (300, 190),
                    },
                    atomos_qemu::machine::Monitor {
                        pixels: (2560, 1440),
                        millimetres: (600, 340),
                    },
                ],
            }),
            ..described(&desktop)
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
            physical: BLOCK,
        }
    );
    let directory = esp(&at.join("esp"));
    assert_eq!(
        (directory.format, directory.bus),
        (Format::Directory, Bus::Sata)
    );
    // Beside it, a serial where its bus shows one.
    let serials: Vec<Option<String>> = [Bus::Virtio, Bus::Sata, Bus::Nvme, Bus::Usb]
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
            Some("ATOMOS-NVME-2".to_owned()),
            Some("ATOMOS-USB-3".to_owned())
        ]
    );
    assert_eq!(asked(at).socket(), Some(at.join("asked.sock").as_path()));
    assert_eq!(asked(at).name, "de.ts13.atomos.testd");
    // Every machine the harness starts hands its journal out, into its
    // own workspace -- beside the ports a test names, and once.
    let named = machine::Machine {
        ports: vec![asked(at)],
        ..described(at)
    };
    let journal = Port {
        name: "de.ts13.atomos.journal".to_owned(),
        end: End::File(at.join("journal.export")),
        log: None,
    };
    assert_eq!(journalled(&named, at).ports, [asked(at), journal.clone()]);
    assert_eq!(
        journalled(&journalled(&named, at), at).ports,
        [asked(at), journal]
    );
    // Two machines that share the directory QEMU starts in, as a router
    // and the client on its wires do: each its own journal, in its own
    // workspace.
    let (router, client) = (at.join("router"), at.join("client"));
    let shared = |workspace: &Path| {
        let started = machine::Machine {
            directory: at.to_owned(),
            ..described(workspace)
        };
        journalled(&started, workspace)
            .port(JOURNAL_PORT)
            .map(|port| port.end.clone())
    };
    assert_eq!(
        [shared(&router), shared(&client)],
        [
            Some(End::File(router.join("journal.export"))),
            Some(End::File(client.join("journal.export")))
        ]
    );
    assert_eq!(
        bench(at),
        Identity::Bench {
            table: at.join("bios.smbios")
        }
    );
}

#[test]
fn the_variable_store_s_vendors_are_the_signature_databases_vendors() {
    // Two crates spell the two vendor GUIDs, each in its own type: the
    // store's writer, and the reader of what a firmware measured. A
    // store written with one and a log read with the other must name
    // the same variables.
    use atomos_image::signature_list;
    use atomos_qemu::variables;
    assert_eq!(
        variables::GLOBAL_VARIABLE.bytes(),
        signature_list::GLOBAL_VARIABLE.bytes()
    );
    assert_eq!(
        variables::IMAGE_SECURITY_DATABASE.bytes(),
        signature_list::IMAGE_SECURITY_DATABASE.bytes()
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
    // Its kernel is to find Secure Boot enforced (decision 0063).
    assert_eq!(firmware.verdict, Verdict::Enabled);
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
    // Its kernel is to find Secure Boot off, as its store has it
    // (decision 0102) -- read from the store, not told; and a store
    // changed otherwise still enforces it.
    assert_eq!(changed.verdict, Verdict::Disabled);
    let ordered = enrolled.changed(temporary.path(), "ordered.vars.fd", |store| {
        store
            .set("BootOrder", GLOBAL_VARIABLE, BOOT, &[0, 0])
            .expect("room");
    });
    assert_eq!(ordered.verdict, Verdict::Enabled);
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
    let broken = Firmware {
        variables,
        verdict: Verdict::Enabled,
    };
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
    crate::mode::set(outside, 0o500).unwrap();
    std::os::unix::fs::symlink(outside, base.join("out")).unwrap();

    super::workspaces::emptied_within(base);

    assert!(base.is_dir(), "the workspace itself is kept");
    // Each entry as read, an error too, so that no line of the test is
    // one only a failure runs.
    let left: Vec<_> = std::fs::read_dir(base).unwrap().collect();
    assert!(left.is_empty(), "nothing is left in it: {left:?}");
    let kept = std::fs::metadata(outside).unwrap().permissions().mode() & 0o777;
    assert_eq!(kept, 0o500, "what the link led to keeps its mode");
    assert_eq!(
        std::fs::read(outside.join("theirs")).unwrap(),
        b"outside the workspace",
        "and its file"
    );
    crate::mode::set(outside, 0o700).unwrap();
    // An entry already gone is nothing to remove.
    super::workspaces::emptied(&base.join("key"));
    assert!(base.is_dir());
}

/// A workspace the person testing cannot take away -- one under a
/// directory nobody may write stands in for a tree of the sandbox's
/// ids -- handed to the sandbox's program with the words it takes, and
/// said, naming it and why, where that program could not.
#[test]
fn a_workspace_the_tester_cannot_take_away_is_taken_away_by_the_sandbox_or_said() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-unwritable-")
        .tempdir()
        .expect("a directory of the test's own");
    let parent = temporary.path().join("parent");
    let path = parent.join("workspace");
    let shut = |mode| {
        crate::mode::set(&parent, mode).unwrap();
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
    super::workspaces::emptied_by(&path, &sandbox);
    assert!(!path.exists(), "taken away by the sandbox's program");

    shut(0o700);
    unwritable();
    let refused = std::panic::catch_unwind(|| super::workspaces::emptied_by(&path, &refusing));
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
    let unstarted = std::panic::catch_unwind(|| super::workspaces::emptied_by(&path, &missing));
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
    super::workspaces::emptied_by(&path, &missing);
    super::workspaces::emptied(&path);
}

/// The directory of this process's user's workspaces in `under`, as
/// [`users`] names it.
fn own(under: &Path) -> std::path::PathBuf {
    users(under, atomos_syscall::process::geteuid().as_raw())
}

/// Verifies: REQ-CI-6120. Technique: partition, fault-injection. Oracle: specification.
#[test]
fn a_user_s_directory_of_workspaces_is_made_theirs_alone_and_anything_else_refused() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    // Made where it is missing: the user's, closed to everyone else.
    let under = tempfile::tempdir().expect("a directory of the test's own");
    let at = called::in_directory(under.path());
    let made = std::fs::symlink_metadata(own(under.path())).expect("made");
    assert!(made.is_dir());
    assert_eq!(made.mode() & 0o777, 0o700);
    assert_eq!(made.uid(), atomos_syscall::process::geteuid().as_raw());
    assert_eq!(at.parent(), Some(own(under.path()).as_path()));
    drop(at);
    // Kept when the workspace goes: the user's other workspaces are in it.
    assert!(own(under.path()).is_dir());

    // Open to other users: refused, never closed by the test -- whoever
    // opened it is to look at why.
    std::fs::set_permissions(own(under.path()), std::fs::Permissions::from_mode(0o750))
        .expect("opened");
    let said = refused_in(under.path());
    assert!(said.contains("is open to other users (mode 750)"), "{said}");
    assert!(
        said.contains(&own(under.path()).display().to_string()),
        "{said}"
    );
    assert_eq!(
        std::fs::symlink_metadata(own(under.path()))
            .expect("there")
            .mode()
            & 0o777,
        0o750,
        "left as it was found"
    );

    // A link in its place, even to a directory of the user's own: never
    // followed.
    let linked = tempfile::tempdir().expect("a directory of the test's own");
    let elsewhere = linked.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).expect("made");
    std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o700)).expect("closed");
    std::os::unix::fs::symlink(&elsewhere, own(linked.path())).expect("a link");
    let said = refused_in(linked.path());
    assert!(
        said.contains("is no directory of the user's workspaces"),
        "{said}"
    );
    assert!(
        std::fs::read_dir(&elsewhere)
            .expect("a directory")
            .next()
            .is_none(),
        "nothing made through the link"
    );

    // A file in its place.
    let filed = tempfile::tempdir().expect("a directory of the test's own");
    std::fs::write(own(filed.path()), "").expect("a file");
    let said = refused_in(filed.path());
    assert!(
        said.contains("is no directory of the user's workspaces"),
        "{said}"
    );
}

/// Verifies: REQ-CI-6120. Technique: fault-injection. Oracle: specification.
#[test]
fn a_workspace_whose_name_holds_no_directory_is_refused_naming_it() {
    // A file, or a link to a directory, where the workspace is to be: no
    // workspace is made through either, and what refused it names it.
    let under = tempfile::tempdir().expect("a directory of the test's own");
    let name = named_for(
        CHECKOUT,
        called::FILE,
        "atomos_testkit",
        "qemu::tests::a_workspace_whose_name_holds_no_directory_is_refused_naming_it",
    );
    std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
        .create(own(under.path()))
        .expect("the user's directory");
    let at = own(under.path()).join(&name);
    std::fs::write(&at, "a file of the user's").expect("a file");
    let said = refused_in(under.path());
    assert!(said.contains("could not be made for the test"), "{said}");
    assert!(said.contains(&at.display().to_string()), "{said}");
    std::fs::remove_file(&at).expect("taken away");
    let elsewhere = under.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).expect("made");
    std::os::unix::fs::symlink(&elsewhere, &at).expect("a link");
    let said = refused_in(under.path());
    assert!(said.contains("could not be made for the test"), "{said}");
    assert!(
        std::fs::read_dir(&elsewhere)
            .expect("a directory")
            .next()
            .is_none(),
        "nothing made through the link"
    );
}

/// Verifies: REQ-CI-6120. Technique: fault-injection. Oracle: specification.
#[test]
fn a_workspace_is_made_and_locked_in_the_directory_judged_whatever_its_path_names() {
    // The user's directory replaced after it was judged: its path naming
    // another directory than the one opened. The workspace is made, opened
    // and locked in the one judged, through its descriptor, never by its
    // path in whatever the path names meanwhile.
    let under = tempfile::tempdir().expect("a directory of the test's own");
    let judged = under.path().join("judged");
    let named = under.path().join("named");
    std::fs::create_dir(&judged).expect("made");
    std::fs::create_dir(&named).expect("made");
    let opened = std::os::fd::OwnedFd::from(std::fs::File::open(&judged).expect("opened"));
    let held = super::workspaces::held(&opened, "workspace", &named.join("workspace"));
    assert!(judged.join("workspace").is_dir(), "made in the one judged");
    assert!(
        std::fs::read_dir(&named)
            .expect("a directory")
            .next()
            .is_none(),
        "nothing made by its path"
    );
    // Held: locked, and a second holder through the same directory refused.
    let again = std::panic::catch_unwind(|| {
        super::workspaces::held(&opened, "workspace", &named.join("workspace"))
    })
    .expect_err("held already");
    let said = again.downcast_ref::<String>().map_or_default(String::clone);
    assert!(said.contains("could not be locked for the test"), "{said}");
    drop(held);
}

/// Verifies: REQ-CI-6120. Technique: fault-injection. Oracle: specification.
#[test]
fn a_workspace_taken_away_as_it_was_locked_is_made_anew_and_held() {
    use std::os::unix::fs::MetadataExt as _;

    // Another run of the test passed, and took its workspace away as it
    // let it go -- after this run opened it, before it locked it: the
    // lock taken then is of a directory no name leads to. Made anew and
    // held, the one its path names.
    let under = tempfile::tempdir().expect("a directory of the test's own");
    let path = under.path().join("workspace");
    let opened = std::os::fd::OwnedFd::from(std::fs::File::open(under.path()).expect("opened"));
    let mut taken = 0;
    let held = super::workspaces::held_after(&opened, "workspace", &path, || {
        if taken == 0 {
            std::fs::remove_dir(&path).expect("taken away by the other run");
        }
        taken += 1;
    });
    assert_eq!(taken, 2, "opened twice: again after it was taken away");
    let locked = held.file().metadata().expect("the locked directory");
    let named = std::fs::symlink_metadata(&path).expect("made anew");
    assert_eq!((locked.dev(), locked.ino()), (named.dev(), named.ino()));
    drop(held);

    // Taken away each time: given up after a few, naming it.
    let mut taken = 0;
    let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        super::workspaces::held_after(&opened, "workspace", &path, || {
            std::fs::remove_dir(&path).expect("taken away by the other run");
            taken += 1;
        })
    }))
    .expect_err("given up");
    let said = refused
        .downcast_ref::<String>()
        .map_or_default(String::clone);
    assert!(
        said.contains("was taken away as it was locked, each of 3 times it was made"),
        "{said}"
    );
    assert!(said.contains(&path.display().to_string()), "{said}");
    assert_eq!(taken, 3);
}

/// A directory of `/var/tmp`'s for the test, named `name` and a few
/// characters: where a process of another user reaches it by its path
/// (FHS 3.0, 5.15), as the workspaces are, while the test's own temporary
/// directory may lie in one only its user may enter (CONTRIBUTING.md
/// section 5d, rule 31). The person's alone until [`opened_to_all`].
fn in_var_tmp(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(name)
        .tempdir_in("/var/tmp")
        .expect("a directory of the test's own")
}

/// The directory `path` opened to every user and keeping each user's own,
/// as `/var/tmp` itself is (its sticky bit).
fn opened_to_all(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o1777)).expect("opened to all");
}

/// A run as another user than the person: ID 1 of a user namespace that
/// maps the person to its root and the person's subordinate IDs from 1 on
/// (`unshare --map-root-user --map-auto`, through newuidmap and newgidmap,
/// which a namespace of the test's own, mapping one ID, cannot map again:
/// `ci/machine-bound.tsv`), started by `setpriv` with no group of the
/// person's; the program and its arguments given after.
fn as_the_other_user() -> Run {
    Run::new("unshare")
        .args(["--map-root-user", "--map-auto", "setpriv"])
        .args(["--reuid=1", "--regid=1", "--clear-groups"])
        .timeout(Timeout::Start)
        .stderr_to_stdout()
}

/// The other user's directory of workspaces ([`as_the_other_user`]),
/// taken away by the other when the test ends, passed or failed: the
/// person may not take away what is in it, so the test's directory would
/// be left in `/var/tmp`, with whatever the other's runs left there.
struct TheOthers(std::path::PathBuf);

impl Drop for TheOthers {
    fn drop(&mut self) {
        let removed = as_the_other_user()
            .args(["rm", "-rf", "--one-file-system"])
            .args([&self.0])
            .output();
        // A failed test's own panic is what it says; this one's only where
        // the test passed.
        if !std::thread::panicking() {
            let removed = removed.expect("run");
            assert!(
                removed.status.success(),
                "{}",
                String::from_utf8_lossy(&removed.stdout)
            );
        }
    }
}

/// What refused a workspace taken in `under`.
fn refused_in(under: &Path) -> String {
    let refused = std::panic::catch_unwind(|| called::in_directory(under)).expect_err("refused");
    refused
        .downcast_ref::<String>()
        .map_or_default(String::clone)
}

/// Verifies: REQ-CI-6120. Technique: fault-injection. Oracle: observation.
#[test]
fn a_name_of_the_user_s_that_another_user_took_first_is_refused_and_left() {
    // The attack a directory every user may write to allows: another user
    // makes the directory of the person's workspaces first, as one of the
    // person's subordinate IDs ([`as_the_other_user`]). Refused, naming
    // it, and left as it was for whoever looks at it.
    let squatted = in_var_tmp("atomos-squatted-");
    opened_to_all(squatted.path());
    let theirs = own(squatted.path());
    let _taken_away = TheOthers(theirs.clone());
    let made = as_the_other_user()
        .args(["mkdir", "-m", "700"])
        .args([&theirs])
        .output()
        .expect("run");
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stdout)
    );
    let said = refused_in(squatted.path());
    assert!(
        said.contains("is another user's, who took the name first"),
        "{said}"
    );
    assert!(said.contains(&theirs.display().to_string()), "{said}");
    // Left as it was: the other's, empty, which the person, owning the
    // directory it is in, takes away with the test's directory.
    assert_eq!(
        std::fs::remove_dir(&theirs).map_err(|error| error.kind()),
        Ok(())
    );
}

/// Set, to the directory of workspaces to take one in, where [`TWO_USERS`]
/// runs as one of its two users.
const ONE_USER_S: &str = "ATOMOS_TESTKIT_ONE_USER_S_WORKSPACES";

/// The test of two users, by its name in this binary: the name both its
/// users' runs take their workspaces under.
const TWO_USERS: &str =
    "qemu::tests::two_users_testing_one_checkout_side_by_side_meet_in_no_workspace";

/// Verifies: REQ-CI-6120. Technique: scenario. Oracle: observation.
#[test]
fn two_users_testing_one_checkout_side_by_side_meet_in_no_workspace() {
    // The fault of 2026-12-25 played: one test of one checkout run by two
    // users of one machine -- the person, and one of the person's
    // subordinate IDs ([`as_the_other_user`]), another user to the kernel
    // as to the file system -- each run this test again, taking its
    // workspace as one of them ([`held_until_its_input_has_ended`]).
    // Side by side: the other's run takes one while the person's holds
    // its own, which before met the person's lock. And one after the
    // other, as on 2026-12-25: the person's run fails, its workspace kept
    // as a failed test's, then the other's takes one, which before met
    // the person's kept one, "is another user's". Each takes a workspace
    // of its own, in its own directory, with the same name there.
    if let Some(under) = std::env::var_os(ONE_USER_S) {
        held_until_its_input_has_ended(Path::new(&under));
        return;
    }
    let under = in_var_tmp("atomos-two-users-");
    // The test's own program where the other user may start it, named as
    // this one is, so that its runs name their workspaces as this one's;
    // copied before the directory is opened to all.
    let program = std::env::current_exe().expect("the test's own program");
    let copied = crate::executable::alone(&program, &under.path().join("programs"));
    opened_to_all(under.path());
    let _taken_away = TheOthers(users(under.path(), 1));
    let me = atomos_syscall::process::geteuid().as_raw();
    let name = (CHECKOUT, called::FILE, "atomos_testkit", TWO_USERS);
    let theirs = path_for(under.path(), 1, name);
    let mine = path_for(under.path(), me, name);
    let person = || Run::new(&program);
    let other = {
        let (program, under) = (copied.program().to_owned(), under.path().to_owned());
        move || {
            as_the_other_user()
                .args([&program])
                // A coverage run's profile, which the other user may not
                // write where the person's go: in the test's directory,
                // taken away with it. The lines it ran are the person's
                // run's too.
                .env("LLVM_PROFILE_FILE", under.join("%p.profraw"))
        }
    };

    // Side by side.
    let beside = std::sync::Arc::new(std::sync::Mutex::new(None));
    let first = one_user_s_run(person(), under.path(), "", {
        let beside = std::sync::Arc::clone(&beside);
        let (other, under) = (other.clone(), under.path().to_owned());
        move || {
            *beside.lock().unwrap_or_else(PoisonError::into_inner) =
                Some(one_user_s_run(other(), &under, "", || {}));
        }
    });
    let second = beside
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .unwrap_or_else(|| panic!("the other's run was never started: {first:?}"));
    passed_in(&second, &theirs);
    passed_in(&first, &mine);

    // One after the other.
    let failed = one_user_s_run(person(), under.path(), "fail", || {});
    assert!(!failed.0, "{}", failed.1);
    assert!(failed.1.contains("told to fail"), "{}", failed.1);
    assert!(mine.join("own").is_file(), "kept as a failed test's");
    passed_in(&one_user_s_run(other(), under.path(), "", || {}), &theirs);
    passed_in(&one_user_s_run(person(), under.path(), "", || {}), &mine);

    // The other's closed to the person as the person's to the other; and
    // taken away, empty, by the person, who owns the test's directory.
    let others = users(under.path(), 1);
    assert_eq!(
        std::fs::read_dir(&others)
            .map(|_| ())
            .map_err(|error| error.kind()),
        Err(std::io::ErrorKind::PermissionDenied),
        "closed to the person"
    );
    assert_eq!(
        std::fs::remove_dir(&others).map_err(|error| error.kind()),
        Ok(())
    );
}

/// One user's run of [`TWO_USERS`]: its workspace taken in `under`, a file
/// of the run's own written in it, said, and held until its input has
/// ended; told to fail, it fails, its workspace kept as a failed test's.
fn held_until_its_input_has_ended(under: &Path) {
    let held = called::in_directory(under);
    std::fs::write(held.join("own"), "this run's").expect("a file of the run's own");
    println!("held {}", held.display());
    let mut input = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut input).expect("its input");
    assert_eq!(
        std::fs::read_to_string(held.join("own")).ok().as_deref(),
        Some("this run's"),
        "nothing of it touched by the other's run"
    );
    assert_eq!(
        input, "",
        "told to fail: its workspace kept as a failed test's"
    );
}

/// `run`, a program of this test's, run as one user of [`TWO_USERS`] in
/// `under`: once it says it holds its workspace, `meanwhile` is done and
/// `input` typed, standard input closed after it. Whether it passed, and
/// what it said.
fn one_user_s_run(
    run: Run,
    under: &Path,
    input: &'static str,
    meanwhile: impl FnOnce() + Send + 'static,
) -> (bool, String) {
    let mut meanwhile = Some(meanwhile);
    let ran = run
        .args(["--exact", TWO_USERS, "--nocapture"])
        .env(ONE_USER_S, under)
        .timeout(Timeout::Start)
        .stderr_to_stdout()
        .answering(move |said: &str| match (held_in(said), meanwhile.take()) {
            (Some(_), Some(meanwhile)) => {
                meanwhile();
                Answer::Last(input.to_owned())
            }
            (_, unheld) => {
                meanwhile = unheld;
                Answer::Waiting
            }
        })
        .output()
        .expect("a user's run");
    (
        ran.status.success(),
        String::from_utf8_lossy(&ran.stdout).into_owned(),
    )
}

/// The path a user's run of [`TWO_USERS`] said it held, from all it said.
fn held_in(said: &str) -> Option<std::path::PathBuf> {
    said.lines()
        .find_map(|line| line.strip_prefix("held "))
        .map(std::path::PathBuf::from)
}

/// That a user's run, as [`one_user_s_run`] says it, passed and held the
/// workspace `at`.
fn passed_in((passed, said): &(bool, String), at: &Path) {
    assert!(*passed, "{said}");
    assert!(said.contains("test result: ok. 1 passed"), "{said}");
    assert_eq!(held_in(said).as_deref(), Some(at), "{said}");
}

#[test]
fn a_test_s_workspace_lies_under_var_tmp_named_for_the_file_that_asks() {
    // Every machine the tests run on has one (FHS 3.0, 5.15). Asked from
    // another file than this one: its name is that file's, as the line
    // that asked is a test's own.
    let at = called::under_var_tmp();
    assert_eq!(
        *at,
        *own(Path::new("/var/tmp")).join(named_for(
            CHECKOUT,
            called::FILE,
            "atomos_testkit",
            "qemu::tests::a_test_s_workspace_lies_under_var_tmp_named_for_the_file_that_asks"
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
        *at,
        *own(under.path()).join(named_for(
            CHECKOUT,
            called::FILE,
            "atomos_testkit",
            "qemu::tests::a_workspace_is_named_for_the_file_that_asks_for_it"
        ))
    );
}

#[test]
fn the_file_beside_a_workspace_is_made_anew_never_written_through_a_link() {
    let test = "qemu::tests::the_file_beside_a_workspace_is_made_anew_never_written_through_a_link";
    let under = tempfile::tempdir().expect("a directory of the test's own");
    let name = named_for(CHECKOUT, file!(), "atomos_testkit", test);
    let own = own(under.path());
    std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
        .create(&own)
        .expect("the user's directory");
    let beside = own.join(format!("{name}.test"));
    // A link left at the predictable name, to a file of the tester's:
    // never written through.
    let theirs = under.path().join("theirs");
    std::fs::write(&theirs, "theirs").expect("written");
    std::os::unix::fs::symlink(&theirs, &beside).expect("a link");
    let at = super::workspaces::workspace_in(under.path());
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
    let refused = std::panic::catch_unwind(|| super::workspaces::workspace_in(under.path()))
        .expect_err("refused");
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

    let at = super::workspaces::workspace_in(under.path());
    assert_eq!(
        *at,
        *own(under.path()).join(named_for(CHECKOUT, file!(), "atomos_testkit", test)),
        "named for the user, the checkout, this file, the test program's crate and this test"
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
    let again = std::panic::catch_unwind(|| super::workspaces::workspace_in(under.path()))
        .expect_err("refused");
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
    let next = super::workspaces::workspace_in(under.path());
    assert_eq!(*next, *path);
}

#[test]
fn a_failed_test_s_workspace_is_kept_and_emptied_by_its_next_run() {
    let under = tempfile::tempdir().expect("a directory of the test's own");
    let failed = std::panic::catch_unwind(|| {
        let at = super::workspaces::workspace_in(under.path());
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
    let next = super::workspaces::workspace_in(under.path());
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
            .spawn(move || super::workspaces::workspace_in(&under))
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
    let refused =
        std::panic::catch_unwind(|| super::workspaces::workspace_in(&file)).expect_err("refused");
    let said = refused
        .downcast_ref::<String>()
        .map_or_default(String::clone);
    assert!(said.contains("could not be made for the test"), "{said}");
    assert!(
        said.contains(&format!("{}", own(&file).display())),
        "{said}"
    );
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

    use crate::qemu::{attacked, credential, failing};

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

    #[test]
    fn the_attack_round_is_asked_by_the_credential_the_daemon_reads() {
        // Oracle: testd's own name for it, /run/credentials/@system/atomos.attacks
        // (docs/boot/testd.md), whose presence alone asks the round.
        assert_eq!(attacked(), credential("atomos.attacks", "asked"));
    }
}

/// Verifies: REQ-TEST-652. Technique: partition. Oracle: specification
/// (what is typed on the line, and what is returned).
///
/// The partition: a machine that said its marker on a whole line is told
/// to stop -- a line typed on its serial line -- and what it said is
/// returned whole; one whose marker is still a line cut short, or that
/// never said it, is told nothing and not waited for again; one that
/// powered off by itself, its line closed, takes the word without a
/// failure.
#[test]
fn a_machine_is_told_to_stop_only_once_its_marker_has_come_whole() {
    use std::io::Read as _;
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let patience = crate::timeout::Timeout::Boot;
    // Never said, or said on a line cut short: told nothing -- a word
    // typed on a machine without a line would fail the test -- and
    // returned at once, as its QEMU has ended.
    for said in ["PROBE handover 1\n", "PROBE handover 1\nPROBE do"] {
        let mut machine = ended_before_its_line(temporary.path(), said);
        let started = std::time::Instant::now();
        assert_eq!(machine.finished_after("PROBE done", patience), said);
        assert!(started.elapsed() < crate::timeout::Timeout::Answer.duration());
    }
    // Said whole: the empty line typed, and everything said returned.
    let said = "PROBE cmdline console=ttyS0 a long line\nPROBE done\nreboot: Power down\n";
    let mut machine = ended_before_its_line(temporary.path(), said);
    let (ours, mut theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
    machine.line = Some(ours);
    assert_eq!(machine.finished_after("PROBE done", patience), said);
    drop(machine);
    let mut typed = String::new();
    theirs.read_to_string(&mut typed).expect("what was typed");
    assert_eq!(typed, "\r");
    // Said whole by a machine that powered off by itself, its QEMU gone
    // and the line's other end with it: nothing typed, nothing failed.
    let mut machine = ended_before_its_line(temporary.path(), said);
    let (ours, theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
    drop(theirs);
    machine.line = Some(ours);
    assert_eq!(machine.finished_after("PROBE done", patience), said);
}

mod quitting {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::net::Shutdown;
    use std::os::unix::net::UnixListener;
    use std::process::{ChildStdin, Stdio};
    use std::time::Duration;

    use atomos_qemu::directory::Directory;
    use atomos_qemu::verdict::Verdict;
    use atomos_syscall::process::ChildStatus;
    use atomos_syscall_process::process::{Pid, Signal, kill_process};

    use crate::qemu::{Machine, Unstopped};
    use crate::timeout::Timeout;

    /// How QEMU, played, takes its `quit`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Taken {
        /// It answers, and ends with its status 0.
        Answered,
        /// It is killed as it reads the command, its monitor reset with
        /// the line half read -- an abort, an out-of-memory kill.
        Killed,
        /// It answers, and runs on.
        Ignored,
    }

    /// A machine whose QEMU is played: its process `cat`, which ends with
    /// its status 0 when its input is closed, its serial line a file that
    /// says one line, and its monitor a thread that takes the quit as
    /// `taken` says, and joins with the input where it was not closed.
    fn played(
        taken: Taken,
    ) -> (
        tempfile::TempDir,
        Machine,
        std::thread::JoinHandle<Option<ChildStdin>>,
    ) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let socket = directory.path().join("qmp.sock");
        let serial = directory.path().join("serial.log");
        std::fs::write(&serial, "said\n").expect("its serial line");
        let listener = UnixListener::bind(&socket).expect("bound");
        let mut qemu = crate::run::command("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("cat runs");
        let input = qemu.stdin.take();
        let pid = Pid::from_child(qemu.id()).expect("a process's ID");
        let monitor = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("connected");
            let mut writer = stream.try_clone().expect("cloned");
            let mut reader = BufReader::new(stream);
            writer
                .write_all(b"{\"QMP\": {\"version\": {}}}\n")
                .expect("greeted");
            let mut line = String::new();
            reader.read_line(&mut line).expect("negotiated");
            writer.write_all(b"{\"return\": {}}\n").expect("answered");
            if taken == Taken::Killed {
                // Read past the buffer, which holds nothing: one byte.
                let read = reader.get_mut().read(&mut [0; 1]).expect("its first byte");
                assert_eq!(read, 1);
                kill_process(pid, Signal::KILL).expect("killed");
                return input;
            }
            line.clear();
            reader.read_line(&mut line).expect("heard");
            assert_eq!(line, "{\"execute\":\"quit\"}\n");
            writer.write_all(b"{\"return\": {}}\n").expect("answered");
            writer.shutdown(Shutdown::Both).expect("ended");
            (taken == Taken::Ignored).then_some(input).flatten()
        });
        let machine = Machine {
            guest: atomos_qemu::machine::Hypervisor::adopted(qemu).expect("held"),
            serial,
            // A machine started on firmware without Secure Boot.
            secure_boot: (Verdict::Disabled, directory.path().join("variables.fd")),
            errors: directory.path().join("qemu.log"),
            line: None,
            qmp: socket,
            asked: None,
            answers: None,
            resets: std::sync::Mutex::default(),
            picture: directory.path().join("screen.ppm"),
            tpm: None,
            monitors: None,
            _held: (
                Directory::open(directory.path()).expect("its directory"),
                atomos_qemu::reservation::Reservation::taken(0, None, None).expect("nothing asked"),
            ),
        };
        (directory, machine, monitor)
    }

    /// Verifies: a machine told to quit has quit only once QEMU has ended
    /// with its status 0 (the TEST area's rows are owed, roadmap M0.129;
    /// measurement 0417: an end of QEMU's monitor answers `quit` as much
    /// as its answer does). Technique: partition, fault-injection.
    /// Oracle: specification.
    #[test]
    fn a_qemu_told_to_quit_has_quit_only_once_it_ended_with_its_status_0() {
        // Answered, and ended with 0: quit, and what it said.
        let (_directory, mut machine, monitor) = played(Taken::Answered);
        assert_eq!(machine.quit(Timeout::Answer).expect("quit"), "said\n");
        assert!(monitor.join().expect("its monitor").is_none());
        // Killed as it read the command: its monitor's end is its leave
        // taken, and its status says it failed.
        let (_directory, mut machine, monitor) = played(Taken::Killed);
        let failed = machine.quit(Timeout::Answer).expect_err("killed");
        assert!(
            matches!(
                &failed,
                Unstopped::Failed {
                    status: ChildStatus::Killed(Signal::KILL)
                }
            ),
            "{failed:?}"
        );
        assert_eq!(
            failed.to_string(),
            "QEMU, told to quit, ended with signal: SIGKILL"
        );
        drop(monitor.join().expect("its monitor"));
        // Answered, and running on when the time is up.
        let (_directory, mut machine, monitor) = played(Taken::Ignored);
        let unended = machine.quit_by(Duration::ZERO).expect_err("running");
        assert_eq!(
            unended.to_string(),
            "QEMU did not end within 0ns of its quit"
        );
        drop(monitor.join().expect("its monitor"));
    }
}

mod answers {
    use std::io::BufRead as _;

    /// Requirement: docs/boot/testd.md, "Asked on its line" -- the claim
    /// asked by its id on the line,
    /// and its answer read from what the daemon said on its line after
    /// it, never before it. Technique: state transition (an answer of an
    /// earlier ask, then the line, then the answer); oracle: the line
    /// the daemon heard and the answer it gave.
    #[test]
    fn a_claim_asked_alone_is_told_by_its_id_and_answered_after_the_line() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = super::running(
            temporary.path(),
            "",
            &super::records(&["TESTD failed backup:pulled/files [-]\tan earlier ask"]),
        );
        let (ours, daemon) = std::os::unix::net::UnixStream::pair().expect("a line");
        machine.asked = Some(ours);
        let log = temporary.path().join(crate::qemu::TESTD_LOG);
        let answering = std::thread::spawn(move || {
            let mut heard = String::new();
            std::io::BufReader::new(daemon)
                .read_line(&mut heard)
                .expect("a line told");
            super::appended(
                &log,
                &super::records(&["TESTD ok backup:pulled/files [machines.site:3]"]),
            );
            heard
        });
        let answer = machine.asked_once("backup:pulled/files", crate::timeout::Timeout::Answer);
        assert_eq!(
            answering.join().expect("it answered"),
            "ask backup:pulled/files\n"
        );
        assert_eq!(answer, "TESTD ok backup:pulled/files [machines.site:3]\n");
    }

    /// Requirement: as above -- `break <id>` and `mend <id>` told on the
    /// line, each read from what the daemon said on its line after its
    /// own line. Technique: state transition (broken, then mended);
    /// oracle: the lines the daemon heard and what it said of each.
    #[test]
    fn a_claim_broken_and_mended_is_told_by_its_id_and_each_said_after_its_line() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine =
            super::running(temporary.path(), "", &super::records(&["TESTD mended a:b"]));
        let (ours, daemon) = std::os::unix::net::UnixStream::pair().expect("a line");
        machine.asked = Some(ours);
        let log = temporary.path().join(crate::qemu::TESTD_LOG);
        let answering = std::thread::spawn(move || {
            let mut reading = std::io::BufReader::new(daemon);
            let mut heard = Vec::new();
            for said in ["TESTD broke a:b", "TESTD mended a:b"] {
                let mut line = String::new();
                reading.read_line(&mut line).expect("a line told");
                heard.push(line);
                super::appended(&log, &super::records(&[said]));
            }
            heard
        });
        let patience = crate::timeout::Timeout::Answer;
        let broke = machine.broke("a:b", patience);
        let mended = machine.mended("a:b", patience);
        assert_eq!(
            answering.join().expect("it answered"),
            ["break a:b\n", "mend a:b\n"]
        );
        assert_eq!(
            (&*broke, &*mended),
            ("TESTD broke a:b\n", "TESTD mended a:b\n")
        );
    }
}

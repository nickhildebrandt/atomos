// SPDX-License-Identifier: Apache-2.0

//! The tests of the harness's machines: what a machine is started with,
//! how its serial line is read and waited on, how it is stopped, and the
//! Secure Boot verdict every boot is held to.

#![cfg(test)]

use std::io::{BufRead as _, Write as _};
use std::path::Path;
use std::time::Duration;

use atomos_qemu::machine::{
    self, BLOCK, Bus, Disk, Display, End, Format, Forward, Identity, JOURNAL_PORT, Network, Port,
    Serial, Written,
};
use atomos_qemu::tpm::Tpm;
use atomos_qemu::verdict::Verdict;

use super::workspaces::named_for;
use super::{
    Firmware, Machine, PoweredOn, Said, Served, Transcript, asked, bench, beside, booted_from,
    card, credential, deeper_than_an_address, described, enclosing, esp, failing, journalled,
    manufactured, manufacturing_took, plain, prepared, prepared_in, serial_number, user_network,
};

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
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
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
    // The kit's: the machine's QMP socket is bound below it (rule 31).
    let temporary = crate::shallow::directory("qemu-phases").expect("a directory");
    let workspace = temporary.path().join("workspace");
    std::fs::create_dir(&workspace).expect("made");
    let record = temporary.path().join("record");
    let test = "qemu::machine";
    crate::evidence::begin_in(test, &workspace, &record, crate::evidence::Bounds::KEPT)
        .expect("begun");
    drop(prepared(&described(&workspace)));
    let started = kernel_started("enabled");
    let mut machine = running_having_said(
        &workspace,
        &format!("{started}TESTD round 1 starts\nTESTD ok a [a:1]\nTESTD summary 1 ok\nlogin: "),
    );
    let patience = crate::timeout::Timeout::Answer.duration();
    assert!(
        machine
            .until_asked("login: ", &[], patience)
            .ends_with("login: ")
    );
    // The daemon's side of its line: asked, it answers a round -- while
    // QEMU runs, as a machine is asked.
    let theirs = daemon_line(&machine);
    let transcript = transcript_file(&machine);
    let daemon = std::thread::spawn(move || {
        let mut asked = String::new();
        std::io::BufReader::new(theirs)
            .read_line(&mut asked)
            .expect("asked");
        transcribed(&transcript, "TESTD round 2 starts\nTESTD summary 2 ok\n");
        asked
    });
    assert_eq!(
        machine.ask_again(patience),
        "TESTD round 2 starts\nTESTD summary 2 ok\n"
    );
    assert_eq!(daemon.join().expect("asked"), "ask\n");
    // QEMU's end, which the wait to its end is woken by.
    machine.launched.stopped();
    assert!(
        machine
            .finished(patience)
            .starts_with(&format!("{started}TESTD round 1 starts"))
    );
    let qemu = answering(machine.launched.monitor(), 2);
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
    crate::evidence::end(true).expect("kept");
    assert_eq!(
        phases_in(&record, test),
        [
            "start: start 1 of the machine",
            "start: start 1 of the machine",
            "asked-inside: claims of start 1 of the machine",
            "asked-inside: ask told the daemon of the machine",
            "asked-inside: asked of the machine",
            "shutdown: shutdown of the machine",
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

/// Requirement: a machine's monitors' bus is reached at its address through
/// the machine's directory, however deep that lies (CONTRIBUTING §5d rule
/// 40), what a machine before left there taken away; every other socket is
/// the launch's (`atomos_qemu::launch`). Technique: partition -- with
/// monitors and without. Oracle: the address, by the directory's
/// descriptor, and no file left.
#[test]
fn a_machine_is_prepared_with_its_monitors_bus_at_its_address_and_none_left_over() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = deeper_than_an_address(temporary.path());
    let prepared = prepared(&described(&at));
    assert_eq!(prepared.directory.path(), at);
    assert!(prepared.bus.is_none(), "no monitors, no bus");
    let fd = |address: &std::path::Path| {
        address
            .strip_prefix("/proc/self/fd")
            .expect("by the directory's descriptor")
            .to_owned()
    };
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
    let temporary = crate::shallow::directory("no-broker").expect("a directory of the test's own");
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
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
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
    let temporary = crate::shallow::directory("broker").expect("a directory of the test's own");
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
    let temporary = crate::shallow::directory("broker").expect("a directory of the test's own");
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
        display: Display::VirtioVga,
        monitors: Some(atomos_qemu::machine::Monitors {
            bus: temporary.path().join("n".repeat(100)),
            plugged: vec![super::monitors::tests::DENSE],
        }),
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
        crate::processes::ended_within(child.id(), crate::timeout::Timeout::Answer.duration()),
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
pub(in crate::qemu) fn kernel_started(found: &str) -> String {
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
#[should_panic(expected = "refused, on the serial line:")]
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

/// Verifies: M4.97 (a machine judged by its journal fails on a refusal and
/// on a gap there). Technique: fault injection -- a machine whose serial
/// line is quiet, named to be judged by its journal, which holds what
/// `AppArmor` refused, or a gap; ended and dropped. Oracle: the refusal
/// and the gap named where the test ends.
#[test]
fn a_machine_judged_by_its_journal_fails_its_test_at_its_end_on_a_refusal_or_a_gap_there() {
    let entry =
        |message: &str| format!("_TRANSPORT=kernel\nSYSLOG_FACILITY=0\nMESSAGE={message}\n\n");
    let booted = entry("Linux version 6.12.48+deb13-amd64")
        + &entry(
            "audit: type=2000 audit(1798123975.738:1): state=initialized audit_enabled=0 res=1",
        );
    let refused = entry(
        "audit: type=1400 audit(1798123974.596:2): apparmor=\"DENIED\" operation=\"open\" \
         profile=\"/usr/sbin/unbound\" name=\"/etc/shadow\" pid=812 comm=\"unbound\" \
         requested_mask=\"r\" denied_mask=\"r\"",
    );
    let gap = entry("audit: type=1400 audit(1.000:4): apparmor=\"STATUS\"");
    for (planted, expected) in [
        (refused, "refused, on the serial line"),
        (
            gap,
            "the kernel's audit records 2 to 3 are not on the console: lost",
        ),
    ] {
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::write(
            workspace.path().join(crate::qemu::JOURNAL),
            format!("{booted}{planted}"),
        )
        .expect("its journal");
        let mut machine = ended_before_its_line(workspace.path(), &kernel_started("enabled"));
        machine.judged_by_its_journal("a boot that prints records in complain mode");
        let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(machine)));
        let said = ended.expect_err("it failed at its end");
        let said = said
            .downcast_ref::<String>()
            .expect("a message of the judge's");
        assert!(
            said.starts_with(
                "read from the machine's journal (a boot that prints records in complain mode):"
            ) && said.contains(expected),
            "{said}"
        );
    }
}

/// A machine whose QEMU ended before it opened its serial line, as
/// [`Machine::start`] returns one, that said `said` first.
pub(in crate::qemu) fn ended_before_its_line(workspace: &std::path::Path, said: &str) -> Machine {
    having_said(workspace, said, ended_at_once())
}

/// A machine's reservation where no broker is named: nothing asked.
fn nothing_reserved() -> atomos_qemu::reservation::Reservation {
    use atomos_qemu::reservation::{Beside, Reservation};
    Reservation::taken((0, Beside::Held), None, None).expect("nothing asked")
}

/// The file `machine`'s transcript port ends in, which every machine of
/// these tests has.
fn transcript_file(machine: &Machine) -> std::path::PathBuf {
    machine
        .transcript
        .file
        .clone()
        .expect("its transcript's file")
}

/// A machine whose QEMU is `guest`, that said `said` on its console -- and
/// in its daemon's transcript each daemon's line of it, from its `TESTD `
/// on: the last one, where it has not ended, a record begun.
fn having_said(workspace: &std::path::Path, said: &str, guest: std::process::Child) -> Machine {
    let serial = workspace.join("serial.log");
    std::fs::write(&serial, said).expect("what it said");
    let transcript = workspace.join(super::TRANSCRIPT);
    std::fs::write(&transcript, "").expect("its transcript");
    for line in said.split_inclusive('\n') {
        let Some(at) = line.find(super::DAEMON) else {
            continue;
        };
        if let Some(whole) = line[at..].strip_suffix('\n') {
            transcribed(&transcript, &format!("{whole}\n"));
        } else {
            // Begun: a head that says more than has come.
            let number = records_in(&transcript) + 1;
            let begun = &line[at..];
            atomos_append::Log::open(&transcript)
                .and_then(|mut log| {
                    log.append(format!("{number} {} {begun}", begun.len() + 1).as_bytes())
                })
                .expect("begun");
        }
    }
    // Read on the harness's line, its own line beside it, asked on the
    // line to its daemon, as a machine of a test image is.
    let described = atomos_qemu::machine::Machine {
        ports: vec![asked(workspace)],
        ..super::described_with_a_harness_line(workspace)
    };
    let launched =
        atomos_qemu::launch::Launched::adopted(guest, &described, &workspace.join(super::QEMU_LOG))
            .expect("adopted");
    Machine {
        monitors: None,
        launched,
        transcript: super::appended::Appended {
            file: Some(transcript),
            from: 0,
        },
        secure_boot: (Verdict::Enabled, workspace.join("enrolled.vars.fd")),
        picture: workspace.join("screen.ppm"),
        _held: (
            atomos_qemu::directory::Directory::open(workspace).expect("its directory"),
            nothing_reserved(),
        ),
        journal: super::appended::Appended {
            file: Some(workspace.join("journal.export")),
            from: 0,
        },
        records: crate::qemu::Records::Console,
        provoked: None,
        excused: Vec::new(),
    }
}

/// The daemon's end of the line `machine` asks it on: a listener of the
/// test's own at its socket, standing for QEMU's, and the connection the
/// machine makes there the first time it tells the daemon something.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn daemon_line(machine: &Machine) -> std::os::unix::net::UnixStream {
    let socket = machine.launched.serial().with_file_name(super::ASKED);
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("a socket");
    machine.launched.asked().expect("connected");
    listener.accept().expect("the machine's connection").0
}

#[test]
fn a_monitor_plugged_into_a_machine_s_head_is_told_its_gpu_over_its_bus() {
    // Requirement: a monitor plugged in while the machine runs reaches
    // QEMU as one told before it ran: the head's console told its
    // size. Technique: state transition (plugged). Oracle: QEMU
    // 10.0.13's `SetUIInfo(qqiiuu)` of the head's console, as a
    // stand-in of QEMU's interface hears it.
    use super::monitors::tests::{DENSE, console, qemu, said};

    // The kit's directory (§5d rule 31), whose path is short wherever it
    // lies: the bus and the stand-in of QEMU each reach the socket by its
    // path.
    let workspace = crate::shallow::directory("monitors").expect("a directory of the test's own");
    let socket = workspace.path().join("display.bus");
    let mut bus = super::MonitorBus::serving(&socket);
    let address = atomos_dbus::address::Address::of_socket(&socket).to_string();
    let (told, standing_in) = qemu(&address);
    bus.joined(
        std::process::id(),
        crate::timeout::Timeout::Answer.duration(),
    );
    let mut machine = ended_before_its_line(workspace.path(), "");
    machine.monitors = Some(bus);
    machine.plug(1, &DENSE);
    assert_eq!(
        told.recv_timeout(crate::timeout::Timeout::Answer.duration())
            .ok(),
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

/// How many whole records the transcript at `file` holds.
fn records_in(file: &Path) -> usize {
    atomos_test_world::transcript::read(&std::fs::read(file).unwrap_or_default())
        .map_or(0, |read| read.said().lines().count())
}

/// `text` written on the transcript at `file` as its daemon writes it: a
/// record each line, numbered on from those there.
pub(in crate::qemu) fn transcribed(file: &Path, text: &str) {
    let records: String = atomos_test_world::transcript::lines(text)
        .zip(records_in(file) + 1..)
        .map(|(line, number)| atomos_test_world::transcript::record(number as u64, line))
        .collect();
    // Made where it is not there yet, and appended to by the one leaf.
    std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(file)
        .and_then(|_| atomos_append::Log::open(file))
        .and_then(|mut log| log.append(records.as_bytes()))
        .expect("transcribed");
}

/// Verifies: REQ-TEST-3. Technique: state transitions -- a running
/// machine whose daemon is within its first round, dropped, and one whose
/// power the test cut. Oracle: `atomos_test_world::lost`'s strict rule: only
/// what a test does on purpose writes the word -- a drop none, so that the
/// round left open is red; a cut of the power the word that accounts for
/// it.
#[test]
fn a_dropped_machine_leaves_its_open_round_red_and_one_whose_power_was_cut_does_not() {
    use atomos_test_world::{lost, transcript};
    let judged = |at: &std::path::Path| {
        let file = at.join(super::TRANSCRIPT);
        let read = transcript::read(&std::fs::read(&file).expect("its transcript")).expect("whole");
        let words = lost::words_beside(&file).expect("its words");
        lost::stopped(
            transcript::lines(read.said()).count(),
            transcript::lines(read.last_start()),
            words.iter(),
        )
    };
    let answer = "TESTD ok a:b [x:1]\n";
    let dropped = tempfile::tempdir().expect("a directory of the test's own");
    drop(running_having_said(dropped.path(), answer));
    assert!(
        !lost::ended_beside(&dropped.path().join(super::TRANSCRIPT)).exists(),
        "a drop writes no word"
    );
    assert_eq!(judged(dropped.path()), Err(lost::Unended::Unsummed));
    let cut = tempfile::tempdir().expect("a directory of the test's own");
    running_having_said(cut.path(), answer).cut_power();
    assert_eq!(judged(cut.path()), Ok(()));
}

/// A machine whose QEMU still runs -- a process of the test's own that
/// sleeps, stopped as the machine is dropped -- that said `said`.
pub(in crate::qemu) fn running_having_said(workspace: &std::path::Path, said: &str) -> Machine {
    let sleeping = crate::run::command("sleep")
        .arg("60")
        .spawn()
        .expect("it runs");
    having_said(workspace, said, sleeping)
}

/// What a test failed saying, a panic's message.
pub(in crate::qemu) fn failed_saying<T: std::fmt::Debug>(test: impl FnOnce() -> T) -> String {
    let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(test))
        .expect_err("the wait failed the test");
    payload
        .downcast_ref::<String>()
        .cloned()
        .expect("a message of words")
}

/// The breaker of the transcript (2026-12-29): a summary the kernel printed
/// into on the console is read whole from the transcript, and one whose
/// record QEMU ended in the middle of is red, in the transcript's own
/// words, never a summary read short.
/// Verifies: REQ-TEST-893. Technique: fault-injection. Oracle: specification.
#[test]
fn a_summary_torn_on_the_console_is_read_whole_and_one_really_cut_is_red() {
    let summary = "TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged";
    let workspace = tempfile::tempdir().expect("a directory of the test's own");
    let machine = ended_before_its_line(workspace.path(), "booting\n");
    std::fs::write(
        workspace.path().join("serial.log"),
        format!(
            "{}{}[   32.244018] clocksource: Long readout interval\n{}\n",
            kernel_started("enabled"),
            &summary[..40],
            &summary[40..]
        ),
    )
    .expect("written");
    std::fs::write(
        workspace.path().join(super::TRANSCRIPT),
        atomos_test_world::transcript::record(1, summary),
    )
    .expect("written");
    assert_eq!(machine.said().transcript().as_str(), format!("{summary}\n"));
    assert!(
        !machine.said().contains(summary),
        "the console, as it was torn"
    );

    let cut = tempfile::tempdir().expect("a directory of the test's own");
    let machine = ended_before_its_line(cut.path(), &summary[..40]);
    let red = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| machine.said()))
        .expect_err("a record cut");
    let said = red.downcast_ref::<String>().expect("a message");
    assert!(
        said.contains("the transcript ends inside the record that begins at byte 0")
            && said.contains("the record is cut"),
        "{said}"
    );
}

/// State transitions, oracle the serial log written beforehand: a wait
/// whose QEMU has ended is not waited out, and ends `Ended` with all
/// that was said, the half line included; one whose machine halted
/// ends `Halted`; one whose machine goes on saying nothing ends at its
/// patience; one whose line was said returns the whole lines, a line
/// found by its words where escape sequences lie inside them.
/// Verifies: STD-TEST-12, M5.191
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's log or fixture appended: no state of a machine (§5d rule 52)"
)]
fn a_wait_ends_with_its_line_or_says_how_it_ended_without_it() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let said = "could not set up host forwarding rule\nhalf a line";
    let machine = ended_before_its_line(temporary.path(), said);
    assert!(crate::listening::ended(machine.pid()));
    let started = std::time::Instant::now();
    let summary = |said: &Said| said.transcript().contains("TESTD summary");
    assert_eq!(
        machine.try_waiting_for(crate::timeout::Timeout::Boot.duration(), summary),
        Err(super::Unheard {
            cut: super::Cut::Ended,
            said: Said::new(said.to_owned(), Transcript::default())
        })
    );
    assert!(started.elapsed() < crate::timeout::Timeout::Answer.duration());
    assert_eq!(
        machine
            .until(
                &["host forwarding"],
                crate::timeout::Timeout::Boot.duration()
            )
            .console(),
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
            said: Said::new("booting\nhalf a li".to_owned(), Transcript::default())
        })
    );
    assert_eq!(
        machine
            .until_any(&["TESTD summary", "booting"], Duration::ZERO)
            .console(),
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
        machine
            .until(&["Reached target multi-user.target"], Duration::ZERO)
            .console(),
        reached
    );
    assert_eq!(
        machine
            .until_asked("login: ", &["Reached target multi-user"], Duration::ZERO)
            .console(),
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
        words.holds_all(&["Reached target multi-user.target"])
    });
    assert_eq!(
        found.map(|said| said.console().to_owned()),
        Ok(reached.to_owned())
    );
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
    // A menu drawn and waiting on the machine's own line, where its
    // firmware's console is, its line padded to the screen's width: asked
    // by what it ends with, the padding left out -- and never read from
    // the harness's line, which said nothing of it.
    let menu = tempfile::tempdir().expect("a directory of the test's own");
    let drawn = "BdsDxe: starting Boot0001\n   \u{1b}[1matomos Setup: box\u{1b}[0m     Reboot Into \
                 Firmware Interface                ";
    let machine = running_having_said(menu.path(), "Booting `atomos`\n");
    std::fs::write(menu.path().join("own-line.serial.log"), drawn).expect("what it said there");
    assert_eq!(machine.said_on_its_own_line(), drawn);
    assert_eq!(
        machine.until_asked_on_its_own_line("Reboot Into Firmware Interface", &[], Duration::ZERO),
        drawn,
        "a menu is asked by its last entry"
    );
    assert_eq!(
        machine.until_on_its_own_line(&["BdsDxe: starting Boot0001"], Duration::ZERO),
        "BdsDxe: starting Boot0001\n",
        "whole lines alone, the drawn one left open"
    );
    let told = failed_saying(|| machine.until_on_its_own_line(&["Linux version"], Duration::ZERO));
    assert!(
        told.starts_with("the machine did not say all of [\"Linux version\"] within 0ns;"),
        "{told}"
    );
    let told = failed_saying(|| {
        machine.until_asked("Reboot Into Firmware Interface", &[], Duration::ZERO)
    });
    assert!(told.contains("the prompt \"Reboot Into"), "{told}");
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

/// Equivalence classes -- the claims told, the wait ended before them --
/// with the session watched from power-on in each. Oracle: the serial log
/// written beforehand, the layers claim's id in the failure, and whether
/// the session was made.
/// Verifies: M0.455
#[test]
fn a_session_is_handed_out_once_the_claims_are_told_or_fails_naming_the_layers_claim() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    // Every machine's kernel says what it found of Secure Boot first.
    let said: &str = &format!(
        "{}TESTD ok layers:lower_layers_serve 12 ms\nTESTD summary 1 answered\n",
        kernel_started("enabled")
    );
    let machine = running_having_said(temporary.path(), said);
    let told = machine.claims_told();
    assert_eq!(told.said().console(), said);
    assert_eq!(
        told.said().transcript().as_str(),
        "TESTD ok layers:lower_layers_serve 12 ms\nTESTD summary 1 answered\n",
        "the claims' answers, as the daemon's transcript holds them"
    );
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
    assert_eq!((session_s, told.said().console()), (pid, said));

    let ended = tempfile::tempdir().expect("a directory of the test's own");
    let machine = ended_before_its_line(
        ended.path(),
        &format!(
            "{}TESTD ok layers:lower_layers_serve\n",
            kernel_started("enabled")
        ),
    );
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
            "the machine did not say \"TESTD summary\", the end of the claims it runs at boot \
             -- among them layers:lower_layers_serve, which stops the person's session and \
             starts it anew, so that a test acting on the session now would race it before \
             QEMU ended;"
        ),
        "{told}"
    );
    // A start measured to a moment of its boot: powered off by its button,
    // its session never made.
    let measured = crate::shallow::directory("qemu-measured").expect("a directory");
    let serving: &str = &format!("{}serving wayland-1\n", kernel_started("enabled"));
    let machine = ended_before_its_line(measured.path(), serving);
    let qemu = answering(machine.launched.monitor(), 1);
    let making = std::sync::Arc::clone(&made);
    let watched = PoweredOn::new(machine, move |_, _| {
        making.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    assert_eq!(
        watched
            .power_off(crate::timeout::Timeout::Answer.duration())
            .expect("powered off")
            .console(),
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
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_machine_watched_reads_what_it_said_its_screen_and_its_process() {
    let temporary = crate::shallow::directory("watched").expect("a directory of the test's own");
    let said: &str = &format!("{}serving wayland-1\n", kernel_started("enabled"));
    let machine = running_having_said(temporary.path(), said);
    let listener =
        std::os::unix::net::UnixListener::bind(machine.launched.monitor()).expect("a socket");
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
    let watched = machine.watched();
    assert_eq!(watched.said().console(), said);
    assert_eq!(
        watched
            .until(
                &["serving wayland-1"],
                crate::timeout::Timeout::Answer.duration()
            )
            .console(),
        said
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
        .try_waiting_for(patience, |whole| {
            whole.transcript().contains("TESTD summary")
        })
        .map_err(|unheard| unheard.said.console().to_owned());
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
    assert_eq!(machine.said().console(), "BdsDxe: starting Boot0001\n");
    let enabled = format!(
        "BdsDxe: starting Boot0001\n{}[    1.000000] systemd[1]: Reached target \
         sysinit.target.\n",
        kernel_started("enabled")
    );
    std::fs::write(machine.launched.serial(), &enabled).expect("what it said");
    assert_eq!(
        machine
            .until(
                &["sysinit.target"],
                crate::timeout::Timeout::Boot.duration()
            )
            .console(),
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
    let _ = machine.until(&["TESTD summary"], crate::timeout::Timeout::Boot.duration());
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
    let _ = machine.until(&["TESTD summary"], crate::timeout::Timeout::Boot.duration());
}

#[test]
fn a_machine_on_a_store_its_test_switched_off_is_held_to_a_kernel_that_found_it_off() {
    // Decision 0102: the metamorphic pair -- the same line on a store
    // switched off holds, and the other verdict is refused there.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let disabled = kernel_started("disabled");
    let mut machine = ended_before_its_line(temporary.path(), &disabled);
    machine.secure_boot.0 = Verdict::Disabled;
    assert_eq!(machine.said().console(), disabled);
    std::fs::write(machine.launched.serial(), kernel_started("enabled")).expect("what it said");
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
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_test_s_own_monitor_negotiates_on_its_machine_s_qmp_and_hears_its_events() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    // Under a directory deeper than an address: reached at its address.
    let deep = deeper_than_an_address(temporary.path());
    let machine = ended_before_its_line(&deep, "");
    let listener =
        std::os::unix::net::UnixListener::bind(machine.launched.monitor()).expect("a socket");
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
#[should_panic(expected = "the line is typed on the serial line QEMU opened: ")]
fn a_line_typed_on_a_machine_whose_qemu_ended_first_fails_the_test() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    ended_before_its_line(temporary.path(), "").type_line("root");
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
               atomos-qemu: swtpm_setup took 0.271500 s\n\
               swtpm: some line of the emulator\n\
               atomos-qemu: swtpm_setup took many s\n\
               atomos-qemu: swtpm_setup took 0.009000 s\n\
               said: atomos-qemu: swtpm_setup took 1.000000 s\n";
    assert_eq!(
        manufacturing_took(log),
        [Duration::from_micros(271_500), Duration::from_micros(9_000)]
    );
    assert_eq!(manufacturing_took(""), Vec::<Duration>::new());
}

#[test]
fn a_workspace_s_tpm_is_manufactured_as_a_pc_s_and_kept_for_its_next_start() {
    // Decision 0063: every PC atomos runs on has a TPM, a virtual one's
    // swtpm -- which ci/host-setup.sh installs, and the mechanism and
    // coverage stages, which run this, and the effect stage require. Its
    // emulator's start is the launch's (atomos_qemu::launch).
    let temporary = crate::shallow::directory("tpm").expect("a directory of the test's own");
    let at = temporary.path();
    let tpm = manufactured(at);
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
    // Manufactured again, as the machine's next start is: the TPM it had,
    // not made again, and the run that found it there timed after the
    // first.
    let again = manufactured(at);
    assert_eq!(again, tpm);
    assert_eq!(
        std::fs::read(at.join("tpm/tpm2-00.permall")).expect("kept"),
        seeds
    );
    let said = std::fs::read_to_string(at.join("tpm.log")).expect("its log");
    assert_eq!(manufacturing_took(&said).len(), 2, "{said}");
    // Served to a tool instead: both its sockets there, and the tool
    // started in its directory, told where to ask it; there, the shell's
    // working directory is where the directory lies.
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
        format!("swtpm:path=tpm.served {}", temporary.place().display())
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

/// Verifies: REQ-TESTIMAGE-13, REQ-TESTIMAGE-14. Technique: partition.
/// Oracle: specification -- a machine read on its own line, and one whose
/// console is its screen.
#[test]
fn a_machine_of_the_harness_has_a_screen_and_is_read_on_the_harness_s_line() {
    let at = std::path::Path::new("/run/test");
    let machine = described(at);
    // Its serial line typed at and read, its console's, and no second
    // (REQ-TESTIMAGE-14); a machine's screen (REQ-TESTIMAGE-13).
    assert_eq!(
        (&machine.serial, &machine.harness_line),
        (
            &Serial::Socket {
                socket: at.join("own-line.sock"),
                log: at.join("serial.log"),
                listens: true,
            },
            &None
        )
    );
    assert_eq!(machine.display, atomos_qemu::machine::Display::OF_A_MACHINE);
    // One whose console is its screen: its own line typed at and kept
    // apart, the harness's after it read.
    let screen = super::described_with_a_harness_line(at);
    assert_eq!(
        (screen.serial, screen.harness_line),
        (
            Serial::Socket {
                socket: at.join("own-line.sock"),
                log: at.join("own-line.serial.log"),
                listens: true,
            },
            Some(Serial::Logged {
                log: at.join("serial.log"),
            })
        )
    );
    assert_eq!(screen.memory, machine.memory);
}

#[test]
fn a_machine_of_the_harness_is_a_pc_of_its_workspace_and_its_disks_are_said_once() {
    let at = std::path::Path::new("/run/test");
    let machine = described(at);
    assert_eq!(machine.memory, super::MEMORY);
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
    };
    let transcript = Port {
        name: "de.ts13.atomos.transcript".to_owned(),
        end: End::File(at.join("transcript")),
    };
    assert_eq!(
        journalled(&named, at).ports,
        [asked(at), journal.clone(), transcript.clone()]
    );
    assert_eq!(
        journalled(&journalled(&named, at), at).ports,
        [asked(at), journal, transcript]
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
#[expect(clippy::disallowed_methods, reason = "made here: its own directories")]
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
    std::fs::set_permissions(outside, std::fs::Permissions::from_mode(0o700)).unwrap();
    // An entry already gone is nothing to remove.
    super::workspaces::emptied(&base.join("key"));
    assert!(base.is_dir());
}

/// A workspace the person testing cannot take away -- one under a
/// directory nobody may write stands in for a tree of the sandbox's
/// ids -- handed to the sandbox's program with the words it takes, and
/// said, naming it and why, where that program could not.
#[test]
#[expect(clippy::disallowed_methods, reason = "made here: its own directories")]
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

/// A test's directory is named by FNV-1a 64 of its parts, a NUL after
/// each: the low 24 bits of the checkout's, the low 48 of the test's.
///
/// Verifies: REQ-CI-6091
/// Technique: known answer.
/// Oracle: FNV-1a 64 as the IETF draft draft-eastlake-fnv specifies it,
/// computed apart from the workspace over the bytes
/// `<checkout>\0` and `<file>\0qemu\0<test>\0`.
#[test]
fn a_test_s_directory_is_named_by_fnv_1a_of_its_parts() {
    assert_eq!(
        named_for(
            "/home/someone/atomos-gate/crates/atomos-testkit",
            "crates/atomos-cli/tests/qemu.rs",
            "qemu",
            "a_machine_with_a_pool_keeps_its_journal_there_across_a_restart_of_journald",
        ),
        "5cdfb4-bc16226e0d82"
    );
}

proptest::proptest! {
    #![proptest_config(crate::properties::configuration())]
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
                super::workspaces::CHECKOUT,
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
                super::workspaces::CHECKOUT,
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
        named_for(super::workspaces::CHECKOUT, file!(), "atomos_testkit", test)
    );
    let beside = under.path().join(format!("{name}.test"));
    // A link another left at the predictable name, to a file of the
    // tester's: never written through.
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
        at.strip_prefix(under.path()).ok(),
        Some(Path::new(&format!(
            "atomos-qemu-{}",
            named_for(super::workspaces::CHECKOUT, file!(), "atomos_testkit", test)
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
fn a_workspace_is_locked_by_a_file_beside_it_so_a_write_in_it_never_waits_for_its_test() {
    // Cut 7's QEMU rows, 2026-12-31: the test held a lock on its workspace
    // directory, `atomos` locks every directory it writes in for the write
    // (roadmap M0.646), and every `atomos admin init` a test ran in its
    // workspace waited for the test's own process until its 60 s were up.
    // Requirement: what the test runs may lock the workspace's directory
    // while the test holds it; another run of the test may not take it.
    // Technique: the directory locked as a writer locks it, beside a held
    // workspace and a second taking; a link at the lock's name. Oracle:
    // the kernel's lock, and the link's file unwritten.
    let under = tempfile::tempdir().expect("a directory of the test's own");
    let at = super::workspaces::workspace_in(under.path());
    let lock = at.with_extension("lock");
    assert!(
        std::fs::symlink_metadata(&lock).is_ok_and(|lock| lock.is_file()),
        "the lock is a file beside the workspace"
    );
    let directory = std::fs::File::open(&*at).expect("the workspace");
    let written = atomos_syscall_process::locked::Locked::try_exclusive(directory);
    assert!(
        written.is_ok(),
        "a write in the workspace locks its directory beside the test's lock"
    );
    drop(written);
    let again = std::panic::catch_unwind(|| super::workspaces::workspace_in(under.path()))
        .expect_err("refused");
    let said = again.downcast_ref::<String>().map_or_default(String::clone);
    assert!(said.contains("could not be locked for the test"), "{said}");
    // Passed: the lock goes with the workspace.
    let path = at.to_path_buf();
    drop(at);
    assert!(!lock.exists(), "taken away with the workspace");
    // A link another left at the lock's name: never followed.
    let theirs = under.path().join("theirs");
    std::fs::write(&theirs, "theirs").expect("written");
    std::os::unix::fs::symlink(&theirs, &lock).expect("a link");
    let refused = std::panic::catch_unwind(|| super::workspaces::workspace_in(under.path()))
        .expect_err("refused");
    let said = refused
        .downcast_ref::<String>()
        .map_or_default(String::clone);
    assert!(said.contains("could not be opened for the test"), "{said}");
    assert_eq!(
        std::fs::read_to_string(&theirs).ok().as_deref(),
        Some("theirs")
    );
    std::fs::remove_file(&lock).expect("the link taken away");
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
    assert!(said.contains("a-file/atomos-qemu-"), "{said}");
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
    let machine = ended_before_its_line(temporary.path(), "");
    std::fs::write(
        temporary.path().join("own-line.serial.log"),
        b"before \xff after\nPROBE done\n",
    )
    .expect("a writable directory");
    let said = machine.said_on_its_own_line();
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

    use crate::qemu::{attacked, credential, deferred, failing};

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

    #[test]
    fn a_deferred_round_is_asked_by_the_credential_the_daemon_reads() {
        // Oracle: testd's own name for it, /run/credentials/@system/atomos.deferred
        // (docs/boot/testd.md), whose presence alone defers the round.
        assert_eq!(deferred(), credential("atomos.deferred", "asked"));
    }
}

mod told {
    use std::io::BufRead as _;
    use std::time::Duration;

    use crate::qemu::{filled_in, woken_in};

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
    fn what_the_daemon_said_woke_a_unit_is_read_to_its_line_s_end() {
        let said = "[ 9.0] boot\n[ 9.4] atomos-testd[1]: TESTD woken a.service 60005 6 2 900 3";
        assert_eq!(woken_in(said), None, "its line has not ended");
        assert_eq!(
            woken_in(&format!("{said}\n[ 9.5] after\n")),
            Some("TESTD woken a.service 60005 6 2 900 3\n")
        );
        assert_eq!(
            woken_in("TESTD woken failed\tno group\n"),
            Some("TESTD woken failed\tno group\n")
        );
        assert_eq!(woken_in("TESTD round 1\n"), None, "nothing woken");
    }

    #[test]
    fn a_line_told_the_daemon_is_on_its_line_and_its_answer_read_from_after_it() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = super::running_having_said(
            temporary.path(),
            &format!("{}TESTD full old\n", super::kernel_started("enabled")),
        );
        let daemon = super::daemon_line(&machine);
        let transcript = super::transcript_file(&machine);
        // The daemon: reads what it is told, then says its answer in its
        // transcript after what was said before.
        let answering = std::thread::spawn(move || {
            let mut heard = String::new();
            std::io::BufReader::new(daemon)
                .read_line(&mut heard)
                .expect("a line told");
            super::transcribed(&transcript, "TESTD full upper 7\nTESTD full done\n");
            heard
        });
        let answer = machine.filled(crate::timeout::Timeout::Answer.duration());
        assert_eq!(answering.join().expect("it answered"), "full\n");
        // What was said before the line is no answer to it.
        assert_eq!(answer, "TESTD full upper 7\nTESTD full done\n");
    }

    #[test]
    fn what_the_daemon_says_of_one_claim_is_its_whole_line_about_that_claim_alone() {
        use crate::qemu::of_the_claim;
        // Technique: equivalence partitioning over the lines a console
        // holds -- another claim's, another word's, a line not yet ended,
        // one after the kernel's -- for broken, mended and asked. Oracle:
        // docs/boot/testd.md, "What it says" and "Asked on its line".
        let said = "TESTD broke a:bc refused\nTESTD mended a:b\tit is not broken\n[ 9.1] \
                    atomos-testd[7]: TESTD broke a:b otherwise\nTESTD ok a:bc [x:1]\nTESTD ok a:b";
        assert_eq!(
            of_the_claim(said, Some("broke"), "a:b"),
            Some("TESTD broke a:b otherwise\n")
        );
        assert_eq!(
            of_the_claim(said, Some("mended"), "a:b"),
            Some("TESTD mended a:b\tit is not broken\n")
        );
        assert_eq!(
            of_the_claim(said, Some("broke"), "a:bc"),
            Some("TESTD broke a:bc refused\n")
        );
        // An answer is the claim's id with its origin after it; its last
        // line has not ended.
        assert_eq!(of_the_claim(said, None, "a:b"), None);
        assert_eq!(
            of_the_claim(&format!("{said} [y:2]\ttook=3\r\n"), None, "a:b"),
            Some("TESTD ok a:b [y:2]\ttook=3\r\n")
        );
        assert_eq!(of_the_claim("TESTD ok\nTESTD\n", None, "a:b"), None);
    }

    #[test]
    fn a_claim_broken_is_said_with_a_planned_outcome_or_why_it_was_not() {
        use crate::qemu::broken_as_said;
        // Technique: equivalence partitioning over what follows the id on
        // the daemon's line -- each outcome's word, a tab and why, nothing,
        // a word that is no outcome. Oracle: docs/boot/testd.md, "Asked on
        // its line" (2c3f263df1b), and atomos-test-world's outcomes.
        for word in ["otherwise", "refused", "silent", "stopped"] {
            assert_eq!(
                broken_as_said(&format!("TESTD broke a:b {word}\n"), "a:b"),
                Ok(())
            );
        }
        assert_eq!(
            broken_as_said("TESTD broke a:b\tno breaker of its kind\n", "a:b"),
            Ok(())
        );
        for said in [
            "TESTD broke a:b\n",
            "TESTD broke a:b gone\n",
            "TESTD broke a:b \n",
        ] {
            let refused = atomos_error::said(&broken_as_said(said, "a:b").expect_err(said));
            assert!(
                refused.contains("`TESTD broke a:b <outcome>`")
                    && refused.contains("otherwise, refused, silent, stopped"),
                "{refused}"
            );
        }
    }

    #[test]
    #[should_panic(expected = "a claim broken is said with the outcome its breaker plans")]
    fn a_claim_said_broken_without_its_outcome_is_refused_at_once() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine =
            super::running_having_said(temporary.path(), &super::kernel_started("enabled"));
        let daemon = super::daemon_line(&machine);
        let transcript = super::transcript_file(&machine);
        let _answering = std::thread::spawn(move || {
            let mut line = String::new();
            std::io::BufReader::new(daemon)
                .read_line(&mut line)
                .expect("a line told");
            super::transcribed(&transcript, "TESTD broke a:b\n");
        });
        // Refused as soon as the line is there, never after the patience.
        machine.broke("a:b", crate::timeout::Timeout::Answer.duration());
    }

    #[test]
    fn one_claim_is_broken_asked_and_mended_on_the_daemon_s_line_and_answered_after_it() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = super::running_having_said(
            temporary.path(),
            &format!(
                "{}TESTD broke a:b\tit is broken already\nTESTD failed a:b [x:1]\tbefore\n",
                super::kernel_started("enabled")
            ),
        );
        let daemon = super::daemon_line(&machine);
        let transcript = super::transcript_file(&machine);
        // The daemon: answers each of the three lines it is told in its
        // transcript, after what was said before.
        let answering = std::thread::spawn(move || {
            let mut heard = Vec::new();
            let mut lines = std::io::BufReader::new(daemon);
            for answer in [
                "TESTD broke a:b otherwise\n",
                "TESTD failed a:b [x:1]\twhile broken\n",
                "TESTD mended a:b\n",
            ] {
                let mut line = String::new();
                lines.read_line(&mut line).expect("a line told");
                heard.push(line);
                super::transcribed(&transcript, answer);
            }
            heard
        });
        let patience = crate::timeout::Timeout::Answer.duration();
        assert_eq!(
            machine.broke("a:b", patience),
            "TESTD broke a:b otherwise\n"
        );
        assert_eq!(
            machine.asked_once("a:b", patience),
            "TESTD failed a:b [x:1]\twhile broken\n"
        );
        assert_eq!(machine.mended("a:b", patience), "TESTD mended a:b\n");
        assert_eq!(
            answering.join().expect("it answered"),
            ["break a:b\n", "ask a:b\n", "mend a:b\n"]
        );
    }

    #[test]
    fn a_unit_s_wakes_are_asked_over_a_span_and_its_line_read() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = super::running_having_said(
            temporary.path(),
            &format!(
                "{}TESTD woken old.service 1 1 1 1 1\n",
                super::kernel_started("enabled")
            ),
        );
        let daemon = super::daemon_line(&machine);
        let transcript = super::transcript_file(&machine);
        let answering = std::thread::spawn(move || {
            let mut heard = String::new();
            std::io::BufReader::new(daemon)
                .read_line(&mut heard)
                .expect("a line told");
            super::transcribed(&transcript, "TESTD woken a.service 100 1 0 5 0\n");
            heard
        });
        let answer = machine.woken(
            "a.service",
            Duration::from_secs(1),
            crate::timeout::Timeout::Answer.duration(),
        );
        assert_eq!(
            answering.join().expect("it answered"),
            "woken a.service 1\n"
        );
        assert_eq!(answer, "TESTD woken a.service 100 1 0 5 0\n");
    }

    #[test]
    #[should_panic(expected = "no answer to \"ask\" within")]
    fn a_line_the_daemon_never_answers_ends_in_a_panic_that_says_which() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = super::running_having_said(temporary.path(), "");
        let _daemon = super::daemon_line(&machine);
        let _ = machine.ask_again(Duration::ZERO);
    }
}

mod rounds {
    use crate::qemu::{memory, round_in};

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

    #[test]
    fn a_memory_readout_is_read_from_its_first_line_to_its_end_once_that_has_ended() {
        let said = "[ 50.0] TESTD round 2\n[ 50.1] TESTD memory unit a.service 7\n\
                    TESTD memory meminfo MemTotal 2048\nTESTD memory do";
        assert_eq!(memory(said), None, "not ended");
        assert_eq!(
            memory(&format!("{said}ne\nafter\n")),
            Some(
                "TESTD memory unit a.service 7\nTESTD memory meminfo MemTotal 2048\nTESTD memory done\n"
            )
        );
        assert_eq!(memory("TESTD memory done"), None, "no line's end");
    }
}

mod quitting {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::net::Shutdown;
    use std::os::unix::net::UnixListener;
    use std::process::{ChildStdin, Stdio};
    use std::time::Duration;

    use atomos_qemu::directory::Directory;
    use atomos_qemu::verdict::Verdict;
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
        /// Its machine halted before: it answers, writes out [`HELD`]
        /// bytes as QEMU writes what it holds of its disks, and ends with
        /// its status 0.
        Halted,
    }

    /// How many bytes a QEMU whose machine halted writes out before it
    /// ends: many times what its pipe holds, so that it still runs as its
    /// quit is answered.
    const HELD: usize = 64 << 20;

    /// A machine whose QEMU is played: its process `cat`, which ends with
    /// its status 0 when its input is closed, its serial line a file that
    /// says one line -- and the kernel's halt after it, where it halted --,
    /// and its monitor a thread that takes the quit as
    /// `taken` says, and joins with the input where it was not closed.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn played(
        taken: Taken,
    ) -> (
        crate::shallow::Directory,
        Machine,
        std::thread::JoinHandle<Option<ChildStdin>>,
    ) {
        let directory = crate::shallow::directory("played").expect("a directory of the test's own");
        let socket = directory.path().join("qmp.sock");
        let serial = directory.path().join("serial.log");
        let halt = if taken == Taken::Halted {
            "reboot: System halted\n"
        } else {
            ""
        };
        std::fs::write(&serial, format!("said\n{halt}")).expect("its serial line");
        let listener = UnixListener::bind(&socket).expect("bound");
        let mut qemu = crate::run::command("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("cat runs");
        let mut input = qemu.stdin.take();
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
            if taken == Taken::Halted {
                let disks = input.as_mut().expect("its input");
                disks.write_all(&vec![0; HELD]).expect("written out");
            }
            (taken == Taken::Ignored).then_some(input).flatten()
        });
        let launched = atomos_qemu::launch::Launched::adopted(
            qemu,
            &crate::qemu::described(directory.path()),
            &directory.path().join("qemu.log"),
        )
        .expect("adopted");
        let machine = Machine {
            monitors: None,
            launched,
            transcript: crate::qemu::appended::Appended {
                file: Some(directory.path().join(crate::qemu::TRANSCRIPT)),
                from: 0,
            },
            journal: crate::qemu::appended::Appended {
                file: None,
                from: 0,
            },
            // A machine started on firmware without Secure Boot.
            secure_boot: (Verdict::Disabled, directory.path().join("variables.fd")),
            picture: directory.path().join("screen.ppm"),
            records: crate::qemu::Records::Console,
            provoked: None,
            excused: Vec::new(),
            _held: (
                Directory::open(directory.path()).expect("its directory"),
                super::nothing_reserved(),
            ),
        };
        (directory, machine, monitor)
    }

    /// Verifies: a machine told to quit has quit only once QEMU has ended
    /// with its status 0 (the TEST area's rows are owed, roadmap M0.129;
    /// measurement 0417: an end of QEMU's monitor answers `quit` as much
    /// as its answer does). Technique: partition, fault-injection.
    /// Oracle: specification. Escape: ESC-102.
    #[test]
    fn a_qemu_told_to_quit_has_quit_only_once_it_ended_with_its_status_0() {
        let patience = Timeout::Answer.duration();
        // Answered, and ended with 0: quit, and what it said.
        let (_directory, mut machine, monitor) = played(Taken::Answered);
        assert_eq!(machine.quit(patience).expect("quit").console(), "said\n");
        assert!(monitor.join().expect("its monitor").is_none());
        // Its machine halted, which no end of QEMU is: quit once QEMU has
        // written out what it held, and ended with 0.
        let (_directory, mut machine, monitor) = played(Taken::Halted);
        assert_eq!(
            machine.quit(patience).expect("quit").console(),
            "said\nreboot: System halted\n"
        );
        assert!(monitor.join().expect("its monitor").is_none());
        // Killed as it read the command: its monitor's end is its leave
        // taken, and its status says it failed.
        let (_directory, mut machine, monitor) = played(Taken::Killed);
        let failed = machine.quit(patience).expect_err("killed");
        assert!(
            matches!(&failed, Unstopped::Failed { status } if !status.success()),
            "{failed:?}"
        );
        assert_eq!(
            failed.to_string(),
            "QEMU, told to quit, ended with signal: 9 (SIGKILL)"
        );
        drop(monitor.join().expect("its monitor"));
        // Answered, and running on when the time is up.
        let (_directory, mut machine, monitor) = played(Taken::Ignored);
        let unended = machine.quit(Duration::ZERO).expect_err("running");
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
    /// and its answer read from what the machine said after the line,
    /// never before it. Technique: state transition (an answer of an
    /// earlier ask, then the line, then the answer); oracle: the line
    /// the daemon heard and the answer it gave.
    #[test]
    fn a_claim_asked_alone_is_told_by_its_id_and_answered_after_the_line() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = super::running_having_said(
            temporary.path(),
            &format!(
                "{}TESTD failed backup:pulled/files [-]\tan earlier ask\n",
                super::kernel_started("enabled")
            ),
        );
        let daemon = super::daemon_line(&machine);
        let transcript = super::transcript_file(&machine);
        let answering = std::thread::spawn(move || {
            let mut heard = String::new();
            std::io::BufReader::new(daemon)
                .read_line(&mut heard)
                .expect("a line told");
            super::transcribed(
                &transcript,
                "TESTD ok backup:pulled/files [machines.site:3]\n",
            );
            heard
        });
        let answer = machine.asked_once(
            "backup:pulled/files",
            crate::timeout::Timeout::Answer.duration(),
        );
        assert_eq!(
            answering.join().expect("it answered"),
            "ask backup:pulled/files\n"
        );
        assert_eq!(answer, "TESTD ok backup:pulled/files [machines.site:3]\n");
    }

    /// Requirement: as above -- `break <id>` and `mend <id>` told on the
    /// line, each read from what the machine said after its own line.
    /// Technique: state transition (broken, then mended); oracle: the
    /// lines the daemon heard and what it said of each.
    #[test]
    fn a_claim_broken_and_mended_is_told_by_its_id_and_each_said_after_its_line() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = super::running_having_said(
            temporary.path(),
            &format!("{}TESTD mended a:b\n", super::kernel_started("enabled")),
        );
        let daemon = super::daemon_line(&machine);
        let transcript = super::transcript_file(&machine);
        let answering = std::thread::spawn(move || {
            let mut reading = std::io::BufReader::new(daemon);
            let mut heard = Vec::new();
            for said in ["TESTD broke a:b otherwise\n", "TESTD mended a:b\n"] {
                let mut line = String::new();
                reading.read_line(&mut line).expect("a line told");
                heard.push(line);
                super::transcribed(&transcript, said);
            }
            heard
        });
        let patience = crate::timeout::Timeout::Answer.duration();
        let broke = machine.broke("a:b", patience);
        let mended = machine.mended("a:b", patience);
        assert_eq!(
            answering.join().expect("it answered"),
            ["break a:b\n", "mend a:b\n"]
        );
        assert_eq!(
            (broke.as_str(), mended.as_str()),
            ("TESTD broke a:b otherwise\n", "TESTD mended a:b\n")
        );
    }
}

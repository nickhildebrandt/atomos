// SPDX-License-Identifier: Apache-2.0

//! The tests of the harness's machines: what a machine is started with,
//! how its serial line is read and waited on, how it is stopped, and the
//! Secure Boot verdict every boot is held to.

#![cfg(test)]

use std::io::{BufRead as _, Write as _};
use std::path::Path;
use std::time::Duration;

use atomos_qemu::machine::{
    BLOCK, Bus, Disk, Display, Format, Forward, Identity, Network, Serial, Written,
};
use atomos_qemu::tpm::Tpm;
use atomos_qemu::verdict::Verdict;

use super::workspaces::named_for;
use super::{
    Firmware, Machine, Served, answers, asked, bench, beside, booted_from, card, connected,
    credential, deeper_than_an_address, described, emulated, enclosing, esp, failing, heard,
    manufactured, plain, prepared, socket_opened, stopped, user_network, waited, whole_lines,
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
    let read: serde_json::Value =
        serde_json::from_str(&format!("{written}\n]")).expect("a JSON array once closed");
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

/// A second round, as the daemon answers it on its own port.
const ROUND_TWO: &str = "TESTD round 2\nTESTD ok a:b [c:1]\n\
                         TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt\n";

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
    let mut machine = ended_before_its_line(
        &workspace,
        "[    0.000000] Secure boot enabled\nTESTD round 1 starts\nTESTD ok a \n\
         TESTD summary 1 ok\nlogin: ",
    );
    let patience = crate::timeout::Timeout::Answer.duration();
    assert!(
        machine
            .until_asked("login: ", &[], patience)
            .ends_with("login: ")
    );
    assert!(
        machine
            .finished(patience)
            .starts_with("[    0.000000] Secure boot enabled\nTESTD round 1 starts")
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
    // own port.
    let (theirs, mut answering) = with_its_daemon(&mut machine, &workspace);
    let daemon = std::thread::spawn(move || {
        let mut asked = String::new();
        std::io::BufReader::new(theirs)
            .read_line(&mut asked)
            .expect("asked");
        answering.write_all(ROUND_TWO.as_bytes()).expect("answered");
        asked
    });
    assert_eq!(machine.ask_again(patience), ROUND_TWO);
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
        ports: vec![asked(&at), answers(&at)],
        ..described(&at)
    };
    // What a machine before left at each socket.
    for left in ["serial.sock", "asked.sock", "answers.sock", "qmp.sock"] {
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
        (prepared.answers.as_ref().expect("answered"), "answers.sock"),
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

/// Verifies: REQ-TEST-845. Technique: scenario, fault-injection. Oracle:
/// specification (connected once QEMU listens, read for its life, none
/// once QEMU ended).
#[test]
fn its_daemon_s_line_and_answers_port_are_connected_once_qemu_listens_on_them() {
    use std::io::Write as _;
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let prepared = prepared(&atomos_qemu::machine::Machine {
        ports: vec![asked(at), answers(at)],
        ..described(at)
    });
    let listening = |port: &Option<(std::path::PathBuf, std::path::PathBuf)>| {
        std::os::unix::net::UnixListener::bind(&port.as_ref().expect("given").1)
            .expect("QEMU's end")
    };
    let (line, port) = (listening(&prepared.testd), listening(&prepared.answers));
    let mut guest = crate::run::command("sleep")
        .arg("60")
        .spawn()
        .expect("a stand-in for QEMU");
    let (asked_on, answered) = super::connected_to_its_daemon(&prepared, &mut guest);
    assert!(asked_on.is_some(), "its line connected");
    let answered = answered.expect("its answers port connected");
    let (mut machine, _) = port.accept().expect("connected");
    machine.write_all(b"TESTD round 1\n").expect("answered");
    let heard = answered
        .awaited(
            std::time::Instant::now() + crate::timeout::Timeout::Answer.duration(),
            |heard| !heard.is_empty(),
        )
        .heard();
    assert_eq!(heard, "TESTD round 1\n");
    assert_eq!(answered.log(), at.join("answers.log"));
    machine.shutdown(std::net::Shutdown::Both).expect("shut");
    let _ = guest.kill();
    let _ = guest.wait();
    // Its QEMU ended before it listened: neither. Its sockets taken away,
    // as a copy of a listener's descriptor a process forked meanwhile holds
    // would still take a connection (§5d rule 42).
    drop((line, port));
    for given in [&prepared.testd, &prepared.answers] {
        std::fs::remove_file(&given.as_ref().expect("given").0).expect("taken away");
    }
    let (asked_on, answered) = super::connected_to_its_daemon(&prepared, &mut ended_at_once());
    assert!(asked_on.is_none() && answered.is_none());
}

/// Verifies: REQ-TEST-845. Technique: fault-injection. Oracle:
/// specification (a log it cannot keep fails the test at once).
#[test]
#[should_panic(expected = "answers.log: ")]
fn an_answers_port_whose_log_cannot_be_made_fails_the_test() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let prepared = prepared(&atomos_qemu::machine::Machine {
        ports: vec![answers(at)],
        ..described(at)
    });
    // A directory where its log would be.
    std::fs::create_dir(at.join("answers.log")).expect("made");
    let _port =
        std::os::unix::net::UnixListener::bind(&prepared.answers.as_ref().expect("given").1)
            .expect("QEMU's end");
    let _ = super::connected_to_its_daemon(&prepared, &mut ended_at_once());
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
        secure_boot: (Verdict::Enabled, workspace.join("enrolled.vars.fd")),
        line: None,
        qmp: workspace.join("qmp.sock"),
        asked: None,
        answers: None,
        picture: workspace.join("screen.ppm"),
        tpm: Some(ended_at_once()),
    }
}

/// `machine` given a line to its daemon and its daemon's answers port,
/// each a pair's end, its answers logged in `workspace`: the daemon's ends,
/// the line it is told on and the port it answers on.
fn with_its_daemon(
    machine: &mut Machine,
    workspace: &Path,
) -> (
    std::os::unix::net::UnixStream,
    std::os::unix::net::UnixStream,
) {
    let (ours, told) = std::os::unix::net::UnixStream::pair().expect("a line");
    machine.asked = Some(ours);
    let (ours, answering) = std::os::unix::net::UnixStream::pair().expect("a port");
    machine.answers = Some(
        atomos_qemu::answers::Answers::read(ours, &workspace.join("answers.log")).expect("its log"),
    );
    (told, answering)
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
    assert!(crate::listening::ended(machine.pid()));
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
        super::said_all(&["Reached target multi-user.target"], words)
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

#[test]
fn a_running_machine_that_has_not_said_it_yet_is_read_again_until_its_patience_runs_out() {
    // Requirement: a machine still running is read again until what is
    // waited for is said, and no longer than the patience; then all it
    // said is answered (the harness's waiting, §5d rule 35). Technique:
    // boundary of the patience, on a machine whose QEMU stands in as a
    // program that runs on. Oracle: what it said, and the time waited.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let mut machine = ended_before_its_line(temporary.path(), "BdsDxe: starting Boot0001\n");
    stopped(&mut machine.guest);
    machine.guest = crate::run::command("/usr/bin/sleep")
        .arg("60")
        .spawn()
        .expect("sleep runs");
    let patience = Duration::from_millis(500);
    let began = std::time::Instant::now();
    let said = machine
        .try_waiting_for(patience, |whole| whole.contains("TESTD summary"))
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
    let enabled = "BdsDxe: starting Boot0001\n[    0.000000] Secure boot enabled\n\
                   [    1.000000] systemd[1]: Reached target sysinit.target.\n";
    std::fs::write(&machine.serial, enabled).expect("what it said");
    assert_eq!(
        machine.until(
            &["sysinit.target"],
            crate::timeout::Timeout::Boot.duration()
        ),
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
    let mut machine =
        ended_before_its_line(temporary.path(), "[    0.000000] Secure boot disabled\n");
    machine.secure_boot.0 = Verdict::Disabled;
    assert_eq!(machine.said(), "[    0.000000] Secure boot disabled\n");
    std::fs::write(&machine.serial, "[    0.000000] Secure boot enabled\n").expect("what it said");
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
    if crate::golden::Mode::asked().blesses() {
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
            ports: vec![asked(&router), answers(&router)],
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
    assert_eq!(asked(at).socket, at.join("asked.sock"));
    assert_eq!(asked(at).name, "de.ts13.atomos.testd");
    assert_eq!(answers(at).socket, at.join("answers.sock"));
    assert_eq!(answers(at).name, "de.ts13.atomos.answers");
    assert_eq!(described(at).ports, [answers(at)], "every machine answers");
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

    /// Verifies: REQ-TEST-845. Technique: scenario. Oracle: specification
    /// (an answer is read on the answers port, after the line told).
    #[test]
    fn a_line_told_the_daemon_is_on_its_line_and_its_answer_read_from_after_it() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = super::ended_before_its_line(
            temporary.path(),
            "[    0.000000] Secure boot enabled\nTESTD full upper 1\nTESTD full done\n",
        );
        let (daemon, mut answering) = super::with_its_daemon(&mut machine, temporary.path());
        answering
            .write_all(b"TESTD full old\nTESTD full done\n")
            .expect("said before");
        let before = "TESTD full old\nTESTD full done\n";
        let _ = machine.answered(
            "what it said before",
            crate::timeout::Timeout::Answer.duration(),
            |heard| heard == before,
        );
        // The daemon: reads what it is told, then says its answer on its
        // port after what it said before.
        let answered = std::thread::spawn(move || {
            let mut heard = String::new();
            std::io::BufReader::new(daemon)
                .read_line(&mut heard)
                .expect("a line told");
            answering
                .write_all(b"TESTD full upper 7\nTESTD full done\n")
                .expect("said");
            heard
        });
        let answer = machine.filled(crate::timeout::Timeout::Answer.duration());
        assert_eq!(answered.join().expect("it answered"), "full\n");
        // What was said before the line is no answer to it, and the
        // console's lines are none at all.
        assert_eq!(answer, "TESTD full upper 7\nTESTD full done\n");
    }

    /// Verifies: REQ-TEST-845. Technique: boundary-value. Oracle:
    /// specification.
    #[test]
    #[should_panic(expected = "no answer to \"ask\" within")]
    fn a_line_the_daemon_never_answers_ends_in_a_panic_that_says_which() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = super::ended_before_its_line(temporary.path(), "");
        let (_daemon, _answering) = super::with_its_daemon(&mut machine, temporary.path());
        let _ = machine.ask_again(Duration::ZERO);
    }

    /// Verifies: REQ-TEST-844, REQ-TEST-845. Technique: fault-injection.
    /// Oracle: specification (a round held to its summary).
    #[test]
    #[should_panic(expected = "counts 1 failed, and 0 such answers were received")]
    fn a_round_asked_again_whose_failed_answer_was_lost_fails_its_test() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = super::ended_before_its_line(temporary.path(), "");
        let (daemon, mut answering) = super::with_its_daemon(&mut machine, temporary.path());
        let _answered = std::thread::spawn(move || {
            let mut heard = String::new();
            std::io::BufReader::new(daemon)
                .read_line(&mut heard)
                .expect("a line told");
            // The breaker: its failed answer dropped, its summary kept.
            answering
                .write_all(
                    b"TESTD round 2\nTESTD ok a:b [c:1]\n\
                      TESTD summary 1 answered, 1 failed, 0 elsewhere, 0 unbuilt\n",
                )
                .expect("said");
            answering
        });
        let _ = machine.ask_again(crate::timeout::Timeout::Answer.duration());
    }
}

mod reported {
    use std::io::Write as _;

    use atomos_test_world::answer::Speaker;

    /// Verifies: REQ-TEST-845. Technique: scenario. Oracle: specification
    /// (a summary waited for on the answers port, its round whole).
    #[test]
    fn a_report_is_every_answer_once_the_summary_came_its_rounds_whole() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = super::ended_before_its_line(temporary.path(), "");
        let (_daemon, mut answering) = super::with_its_daemon(&mut machine, temporary.path());
        let machine_s = "TESTD round 1\nTESTD failed a:b [c:1]\twhy\nTESTD failed <line 3>\tno tab\n\
                         TESTD summary 0 answered, 2 failed, 0 elsewhere, 0 unbuilt\n";
        // A summary cut short is none: the report waits for the whole one.
        answering
            .write_all(b"TESTD summary 0 answered")
            .expect("said");
        let said = format!(
            "{machine_s}TESTD probed round 1\nTESTD probed ok a:c [c:2]\n\
             TESTD probed summary 1 answered, 0 failed\n"
        );
        answering
            .write_all(format!("\n{said}").as_bytes())
            .expect("said");
        let said = format!("TESTD summary 0 answered\n{said}");
        let patience = crate::timeout::Timeout::Answer.duration();
        assert!(
            machine
                .reported(Speaker::Machine, patience)
                .starts_with(&format!("TESTD summary 0 answered\n{machine_s}"))
        );
        assert_eq!(machine.reported(Speaker::Prober, patience), said);
        assert_eq!(machine.answers(), said);
    }

    /// Verifies: REQ-TEST-845. Technique: fault-injection. Oracle:
    /// specification (a machine that ends without its summary fails).
    #[test]
    #[should_panic(expected = "its answers port ended (Closed)")]
    fn a_machine_that_ends_without_its_summary_fails_its_test_saying_so() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = super::ended_before_its_line(temporary.path(), "boot\n");
        let (_daemon, mut answering) = super::with_its_daemon(&mut machine, temporary.path());
        answering
            .write_all(b"TESTD round 1\nTESTD ok a:b [c:1]\n")
            .expect("said");
        // QEMU's end: its end of the port shut (§5d rule 42).
        answering.shutdown(std::net::Shutdown::Both).expect("shut");
        let _ = machine.reported(Speaker::Machine, crate::timeout::Timeout::Answer.duration());
    }

    /// Verifies: REQ-TEST-843, REQ-TEST-845. Technique: fault-injection.
    /// Oracle: specification.
    #[test]
    #[should_panic(expected = "left 2 line(s) unsent")]
    fn lines_the_daemon_could_not_send_fail_its_report() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = super::ended_before_its_line(temporary.path(), "");
        let (_daemon, mut answering) = super::with_its_daemon(&mut machine, temporary.path());
        answering
            .write_all(
                b"TESTD round 1\nTESTD unsent 2\n\
                  TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt\n",
            )
            .expect("said");
        let _ = machine.reported(Speaker::Machine, crate::timeout::Timeout::Answer.duration());
    }

    /// Verifies: REQ-TEST-845. Technique: boundary-value. Oracle:
    /// specification (a wait ends with its patience, saying so).
    #[test]
    #[should_panic(expected = "its daemon did not answer \"a round\" on its own port: 0ns passed")]
    fn a_wait_for_answers_that_never_came_ends_with_its_patience() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = super::ended_before_its_line(temporary.path(), "");
        let (_daemon, _answering) = super::with_its_daemon(&mut machine, temporary.path());
        let _ = machine.answered("\"a round\"", std::time::Duration::ZERO, |_| false);
    }

    /// Verifies: REQ-TEST-845. Technique: boundary-value. Oracle:
    /// specification.
    #[test]
    #[should_panic(expected = "a machine started with its answers port")]
    fn a_machine_without_its_answers_port_has_no_answers_to_read() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let machine = super::ended_before_its_line(temporary.path(), "");
        let _ = machine.answers();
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

/// A console that carried a round's summary as the daemon said it there,
/// after its kernel's verdict on Secure Boot.
const CARRIED: &str = "[    0.000000] Secure boot enabled\n\
                       [   30.1] atomos-testd[640]: TESTD round 1\n\
                       [   30.2] atomos-testd[640]: TESTD ok a:b [c:1]\t\ttook=2\n\
                       [   30.3] atomos-testd[640]: TESTD summary 1 answered, 0 failed, 0 elsewhere, \
                       0 unbuilt\n";

/// What its daemon answered on its own port of the round [`CARRIED`] says.
const ANSWERED: &str = "TESTD round 1\nTESTD ok a:b [c:1]\t\ttook=2\n\
                        TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt\n";

#[test]
fn its_console_is_read_once_it_carried_the_summary_its_port_did() {
    // Verifies: REQ-TEST-845. Technique: example of a round's summary and
    // of the breaking run's. Oracle: docs/boot/testd.md, "Its answers on a
    // port of their own" -- the console is read as far as the port went.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let machine = ended_before_its_line(temporary.path(), CARRIED);
    assert_eq!(machine.said_as_far_as(ANSWERED), CARRIED);
    let broken = format!(
        "{CARRIED}[   40.0] atomos-testd[640]: TESTD broken summary 1 failed as they should, 0 \
         did not, 0 without a breaker\n"
    );
    let other = tempfile::tempdir().expect("a directory of the test's own");
    let machine = ended_before_its_line(other.path(), &broken);
    let answers = format!(
        "{ANSWERED}TESTD broken summary 1 failed as they should, 0 did not, 0 without a breaker\n"
    );
    assert_eq!(machine.said_as_far_as(&answers), broken);
}

#[test]
fn a_console_that_never_carried_the_summary_its_port_did_fails_the_test() {
    // Verifies: REQ-TEST-845. Technique: fault-injection -- the summary cut
    // off the console, and a second start's summary the console carried
    // once. Oracle: docs/boot/testd.md, "Its answers on a port of their own".
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let cut = CARRIED
        .rsplit_once("[   30.3]")
        .map_or_default(|(kept, _)| kept.to_owned());
    let machine = ended_before_its_line(temporary.path(), &cut);
    let told = failed_saying(|| machine.said_as_far_as(ANSWERED));
    assert!(
        told.contains(
            "\"TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt\" on its console, 1 \
             time(s), as on its own port"
        ),
        "{told}"
    );
    let other = tempfile::tempdir().expect("a directory of the test's own");
    let machine = ended_before_its_line(other.path(), CARRIED);
    let told = failed_saying(|| machine.said_as_far_as(&format!("{ANSWERED}{ANSWERED}")));
    assert!(told.contains("on its console, 2 time(s)"), "{told}");
    let told = failed_saying(|| machine.said_as_far_as("TESTD round 1\n"));
    assert!(
        told.contains("its daemon answered no summary to read its console as far as"),
        "{told}"
    );
}

/// A console that lost lines changes no judgement of a round (docs/boot/
/// testd.md, "Its answers on a port of their own"): a round's real records,
/// its answers port's and its console's, judged as a run judges them with
/// lines taken out of the console; one of the audit's 23 consoles, which
/// lost an answer before there was a port; and a console line torn across
/// two answers. The records and where each came from:
/// tests/fixtures/console-loss/README.md.
mod console_loss {
    use std::io::Write as _;

    use atomos_test_world::answer::{Answer, Speaker};
    use atomos_test_world::summary::{self, Counted, Difference};

    use super::{Machine, ended_before_its_line, failed_saying, plain, with_its_daemon};
    use crate::timeout::Timeout;

    /// What the round's daemon answered on its own port, whole.
    const PORT: &str = include_str!("../../tests/fixtures/console-loss/answers.log");

    /// The machine's console of the same round, which carried every answer.
    const CONSOLE: &str = include_str!("../../tests/fixtures/console-loss/serial.log");

    /// The audit's console, of a run before the port, one answer short.
    const AUDITED: &str = include_str!("../../tests/fixtures/console-loss/audited.serial.log");

    /// Nine lines of a console of a run before the port, on whose fifth an
    /// answer was cut in its middle and the next run on.
    const TORN: &str = include_str!("../../tests/fixtures/console-loss/torn.serial.log");

    /// The round's summary, on both.
    const SUMMARY: &str = "TESTD summary 238 answered, 0 failed, 7 elsewhere, 0 unbuilt";

    /// The lines of [`CONSOLE`] its round lies on, from `TESTD round 1` to
    /// its summary, each counted from one.
    const ROUND: std::ops::RangeInclusive<usize> = 1173..=2148;

    /// The round of [`PORT`] judged as a run judges it, beside `console`:
    /// the machine, in a directory of its own, and what its daemon answered
    /// on its own port, waited for to its summary and held to it
    /// ([`Machine::reported`]) -- its console to be read as far as the port
    /// ([`Machine::said_as_far_as`]).
    fn judged(console: &str) -> (tempfile::TempDir, Machine, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = ended_before_its_line(directory.path(), console);
        let (_told, mut answering) = with_its_daemon(&mut machine, directory.path());
        answering.write_all(PORT.as_bytes()).expect("answered");
        answering
            .shutdown(std::net::Shutdown::Both)
            .expect("its port ended");
        let answers = machine.reported(Speaker::Machine, Timeout::Answer.duration());
        (directory, machine, answers)
    }

    /// [`CONSOLE`] without each line, counted from one, `out` holds of.
    fn without(out: impl Fn(usize, &str) -> bool) -> String {
        CONSOLE
            .split_inclusive('\n')
            .enumerate()
            .filter(|(index, line)| !out(index + 1, line))
            .map(|(_, line)| line)
            .collect()
    }

    /// How many of the round's answers `console` carried.
    fn answers_on(console: &str) -> usize {
        plain(console)
            .lines()
            .filter(|line| line.contains("atomos-testd[660]: TESTD "))
            .filter_map(Answer::read)
            .count()
    }

    /// Verifies: REQ-TEST-845. Technique: fault-injection -- an answer, and
    /// a run of lines among the answers, taken out of a round's real
    /// console. Oracle: the round's real answers port, whole.
    #[test]
    fn a_console_that_lost_answers_changes_nothing_the_round_is_judged_by() {
        let whole = answers_on(CONSOLE);
        assert_eq!(whole, 245, "the console carried every answer the port did");
        let (_directory, machine, answers) = judged(CONSOLE);
        assert_eq!(answers, PORT);
        assert_eq!(machine.said_as_far_as(&answers), CONSOLE);
        // One answer, as the audit's consoles lost one; and a run of a
        // hundred lines in the round's middle, the answers among them.
        let one =
            without(|_, line| line.contains("atomos-testd[660]: TESTD ok identity:image_id "));
        let run = without(|number, _| (1500..1600).contains(&number));
        assert!(
            ROUND.contains(&1500) && ROUND.contains(&1599),
            "the run lies in the round"
        );
        for (cut, lost) in [(one, 1), (run, 34)] {
            assert_eq!(answers_on(&cut), whole - lost, "the answers the cut took");
            let (_directory, machine, answers) = judged(&cut);
            assert_eq!(answers, PORT, "the answers are the port's");
            assert_eq!(
                machine.said_as_far_as(&answers),
                cut,
                "and the console is read"
            );
        }
    }

    /// Verifies: REQ-TEST-845. Technique: fault-injection -- the console's
    /// last lines, and its summary alone, taken out. Oracle: the round's
    /// real answers port, whole; specification (a console short of the
    /// summary its port carried is said by name, not judged as an answer).
    #[test]
    fn a_console_that_lost_its_summary_is_said_by_name_and_the_answers_stay_the_ports() {
        // From the round's last six answers on, its summary among them.
        assert!(ROUND.contains(&2000), "the cut begins in the round");
        let last = without(|number, _| number >= 2000);
        let summary = without(|_, line| line.contains(SUMMARY));
        for cut in [last, summary] {
            let (_directory, machine, answers) = judged(&cut);
            assert_eq!(answers, PORT, "the answers are the port's");
            let told = failed_saying(|| machine.said_as_far_as(&answers));
            assert!(
                told.contains(&format!(
                    "its daemon's summary {SUMMARY:?} on its console, 1 time(s), as on its own \
                     port"
                )),
                "{told}"
            );
        }
    }

    /// Verifies: REQ-TEST-844. Technique: scenario -- one of the audit's 23
    /// consoles, kept from before the port. Oracle: the summary's own
    /// definition ([`summary::differences`]), which the port's round is
    /// held to.
    #[test]
    fn the_audits_console_held_as_the_round_s_record_is_one_answer_short() {
        // The daemon's lines as the console carried them, to its round's
        // summary: the run before the port said no `TESTD round 1`, so it
        // is put before them, as a daemon now says it.
        let carried: Vec<String> = plain(AUDITED)
            .lines()
            .filter_map(|line| line.find("TESTD ").map(|at| line[at..].to_owned()))
            .collect();
        let to = carried
            .iter()
            .position(|line| line.starts_with("TESTD summary "))
            .expect("its summary on its console");
        let record = format!("TESTD round 1\n{}\n", carried[..=to].join("\n"));
        assert_eq!(
            summary::differences(&record),
            vec![Difference::Count {
                summary: "TESTD summary 237 answered, 0 failed, 7 elsewhere, 0 unbuilt".to_owned(),
                counted: Counted::Answered,
                summed: 237,
                received: 236,
            }]
        );
    }

    /// Verifies: REQ-TEST-845. Technique: scenario -- a console line on
    /// which an answer was cut in its middle and the next run on, beside a
    /// getty's reset of the terminal. Oracle: a real answers port of a
    /// desktop machine, which answers the same two claims.
    #[test]
    fn a_console_line_torn_across_two_answers_answers_neither_and_the_port_both() {
        const SCANNER: &str = "desktop:manual/desktop/document-scanner.html";
        const KIOSK: &str = "desktop:no-kiosk";
        let ids = |said: &str| -> Vec<String> {
            said.lines()
                .filter_map(Answer::read)
                .map(|answer| answer.id)
                .collect()
        };
        let on_the_console = ids(&plain(TORN));
        assert_eq!(on_the_console.len(), 5, "{on_the_console:?}");
        assert!(
            !on_the_console.iter().any(|id| id == SCANNER || id == KIOSK),
            "{on_the_console:?}"
        );
        let (_directory, _machine, answers) = judged(TORN);
        let answered = |id: &str| {
            answers
                .lines()
                .filter_map(Answer::read)
                .find(|answer| answer.id == id)
                .expect("answered on the port")
        };
        let scanner = answered(SCANNER);
        assert!(
            scanner
                .reason
                .ends_with("its search index, /usr/share/doc/atomos/html/searchindex-22351f2d.js"),
            "{scanner:?}"
        );
        assert_eq!(scanner.took, Some(0));
        assert_eq!(answered(KIOSK).took, Some(60));
    }
}

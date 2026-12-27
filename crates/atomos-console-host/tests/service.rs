// SPDX-License-Identifier: GPL-3.0-or-later

//! The service on a bus of the test's own, with a service manager of the
//! test's own: a shell started as the person, on a terminal that works,
//! for the caller it admits and for no other.

mod common;

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_console_host::{manager, service, shell};
use atomos_console_model::interface;
use atomos_console_model::status::Status;
use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::{Flags, Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_systemd_client::unit::UnitPath;
use atomos_testkit::bus::Bus;
use atomos_testkit::timeout::Timeout;
use atomos_testkit::waited::received;

use common::systemd::{Fault, State, Systemd, Unit};
use common::world::{
    CONSOLE, Making, PATIENCE, World, console, dictionary, in_the_manager, strings, uid,
};

/// A terminal's controlling side, read on a thread of its own.
struct Terminal {
    writer: File,
    read: mpsc::Receiver<Vec<u8>>,
    seen: Vec<u8>,
    /// The commands [`Terminal::run_after`] had the shell run: each one's
    /// number makes its marks its own.
    commands: u32,
}

impl Terminal {
    fn of(answer: &mut Message) -> (Self, String) {
        let unit = answer.body().expect("a body")[1]
            .string()
            .expect("the unit")
            .to_owned();
        assert_eq!(answer.body().expect("a body")[0], Value::UnixFd(0));
        let controller = answer.take_fds().into_iter().next().expect("the terminal");
        let writer = File::from(controller);
        let mut reader = writer.try_clone().expect("a second descriptor");
        let (sender, read) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buffer = [0_u8; 4096];
            while let Ok(count @ 1..) = reader.read(&mut buffer) {
                if sender.send(buffer[..count].to_vec()).is_err() {
                    return;
                }
            }
        });
        (
            Self {
                writer,
                read,
                seen: Vec::new(),
                commands: 0,
            },
            unit,
        )
    }

    /// Types `text`, as keys are typed: when the program reads it is the
    /// program's.
    fn type_text(&mut self, text: &str) {
        self.writer.write_all(text.as_bytes()).expect("typed");
    }

    /// Waits until the terminal shows `shown`, a word a program writes of
    /// itself where nothing is typed.
    fn showing(&mut self, shown: &str) {
        self.until(&format!("{shown:?}"), |seen| {
            position(seen, shown.as_bytes()).map(drop)
        });
    }

    /// Has the shell run `command`, and returns what it wrote.
    fn run(&mut self, command: &str) -> String {
        self.run_after("", command)
    }

    /// Types `before` and, in the same write, the line that has the shell
    /// run `command`; returns what `command` wrote, read between two marks
    /// the line has the shell print before and after it. What the terminal
    /// shows around them is not the test's to know: a line's echo comes
    /// when the terminal takes the line, and the prompt that asks for it
    /// before or after that, as the shell is quick or slow -- a build
    /// machine under load had its prompt come after the next line's echo,
    /// right before that line's output (`$ 0 0`). Between the marks is what
    /// the command wrote alone: nothing is typed until the end's mark with
    /// its line's end, the shell prompts only once the whole line has run,
    /// and each mark is the shell's own arithmetic, so the echo of the
    /// typed line -- the expression, not its value -- is never taken for
    /// one.
    fn run_after(&mut self, before: &str, command: &str) -> String {
        self.commands += 1;
        let number = self.commands;
        let from = self.seen.len();
        self.type_text(&format!(
            "{before}echo \"begin-$(({number}))\"; {command}; echo \"end-$(({number}))\"\n"
        ));
        let begin = format!("begin-{number}\r\n");
        let end = format!("end-{number}\r\n");
        let written = self.until(&format!("{end:?}"), |seen| {
            let seen = &seen[from..];
            let start = position(seen, begin.as_bytes())? + begin.len();
            let length = position(&seen[start..], end.as_bytes())?;
            Some(seen[start..start + length].to_vec())
        });
        String::from_utf8(written).expect("text")
    }

    /// Reads the terminal until `found` finds what it looks for in all it
    /// has shown, each read an answer's bound at most.
    fn until<T>(&mut self, what: &str, found: impl Fn(&[u8]) -> Option<T>) -> T {
        loop {
            if let Some(value) = found(&self.seen) {
                return value;
            }
            let bytes = received(&self.read, Timeout::Answer).unwrap_or_else(|_| {
                panic!(
                    "the terminal never showed {what}; it showed {:?}",
                    String::from_utf8_lossy(&self.seen)
                )
            });
            self.seen.extend(bytes);
        }
    }
}

/// Where `needle` first is in `haystack`.
fn position(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// The answer to `Inspect` where nothing runs beside the shell.
fn nothing_runs() -> [Value; 2] {
    [Value::Uint32(0), strings(&[])]
}

/// Waits until the service's idle time has been up `times` times with the
/// shell of `unit` running, as the manager is asked: each time, and only
/// then, the service asks it which unit is the shell's (`GetUnit`) before it
/// decides whether to run on.
fn idle_ends(asked: &mpsc::Receiver<String>, unit: &str, times: usize) {
    let mut seen = 0;
    while seen < times {
        let name = received(asked, Timeout::Answer)
            .unwrap_or_else(|_| panic!("the service asked the manager of {unit} {seen} times"));
        if name == unit {
            seen += 1;
        }
    }
}

/// Pings the service, which answers once it has done what it was doing
/// and read what came before: it runs, and whatever it said before the
/// answer is with the client, since the bus keeps the order of what one
/// sender sends to one receiver.
fn pinged(world: &mut World) {
    let ping = Message::method_call("/", interface::PING)
        .and_then(|call| call.with_interface(interface::PEER))
        .and_then(|call| call.with_destination(interface::NAME.word()))
        .expect("a call");
    world
        .client
        .call(&ping, PATIENCE)
        .expect("the service runs and answers");
}

#[test]
fn a_shell_starts_as_the_person_on_a_terminal_that_works() {
    let mut world = World::new("console-shell", Making::default());
    let directory = tempfile::TempDir::new().expect("a directory");
    let mut answer = world
        .open(vec![
            (
                interface::DIRECTORY,
                directory.path().to_string_lossy().as_ref().into(),
            ),
            (interface::TERMINAL_VERSION, 8001_u32.into()),
        ])
        .expect("opened");
    let (mut terminal, unit) = Terminal::of(&mut answer);
    assert!(atomos_peer::unit::is_terminal(&unit), "{unit}");
    let started = world.started();
    assert_eq!(started.len(), 1);
    let (name, properties) = &started[0];
    assert_eq!(name, &unit);
    let path = properties["TTYPath"]
        .string()
        .expect("the terminal")
        .to_owned();
    // The shell is the person's, runs as the person, has the terminal as
    // its own, starts in the directory asked for, and is told what it runs
    // in; the terminal carries what is typed and what is shown.
    let uid = atomos_syscall::process::getuid().as_raw();
    assert_eq!(
        terminal.run("echo \"uid=$(id -u) tty=$(tty) pwd=$(pwd) $TERM $COLORTERM $VTE_VERSION\""),
        format!(
            "uid={uid} tty={path} pwd={} xterm-256color truecolor 8001\r\n",
            directory.path().display()
        )
    );
    // The terminal's size is the window's to set: the service sets none.
    assert_eq!(terminal.run("stty size"), "0 0\r\n");
    // Ctrl+S and Ctrl+Q reach the programs: no software flow control.
    assert_eq!(
        terminal.run("stty -a | tr ' ' '\\n' | grep -x -E -- '-?ix(on|off)'"),
        "-ixon\r\n-ixoff\r\n"
    );
    drop(terminal);
    world.end().expect("the service ends with its bus");
}

#[test]
fn the_unit_is_the_shell_s_own_as_a_terminal_s_child_needs() {
    let mut world = World::new("console-unit", Making::default());
    let mut answer = world.open(Vec::new()).expect("opened");
    let (_terminal, unit) = Terminal::of(&mut answer);
    let started = world.started();
    let properties = &started[0].1;
    let text = |name: &str| properties[name].string().map(str::to_owned);
    assert_eq!(text("Type").as_deref(), Some("exec"));
    assert_eq!(text("ExitType").as_deref(), Some("cgroup"));
    assert_eq!(text("Slice").as_deref(), Some("app.slice"));
    assert_eq!(text("StandardInput").as_deref(), Some("tty"));
    assert_eq!(
        text("WorkingDirectory").as_deref(),
        Some("~"),
        "the home where none was asked"
    );
    assert_eq!(properties["IgnoreSIGPIPE"], Value::Boolean(false));
    assert_eq!(properties["SendSIGHUP"], Value::Boolean(true));
    let environment: Vec<&str> = properties["Environment"]
        .array()
        .expect("as")
        .items()
        .iter()
        .filter_map(Value::string)
        .collect();
    assert_eq!(environment, ["TERM=xterm-256color", "COLORTERM=truecolor"]);
    assert!(unit.starts_with(atomos_peer::unit::TERMINAL_PREFIX));
    world.end().expect("the service ends with its bus");
}

#[test]
fn flow_control_is_kept_where_the_console_asks_for_it() {
    let mut world = World::new("console-flow", Making::default());
    let mut answer = world
        .open(vec![(interface::FLOW_CONTROL, true.into())])
        .expect("opened");
    let (mut terminal, _) = Terminal::of(&mut answer);
    assert_eq!(
        terminal.run("stty -a | tr ' ' '\\n' | grep -x -E -- '-?ixon'"),
        "ixon\r\n"
    );
    world.end().expect("the service ends with its bus");
}

/// What a command writes is read between the marks its line prints, never
/// by where the shell's prompt falls: typed in one write with the line
/// before it, it waits in the terminal while the shell runs the first, and
/// the prompt that asks for it comes after its echo, beside its output --
/// what a build machine under load made of two lines typed apart
/// (2026-12-21). The former reading, by where the prompt falls, failed
/// this in 200 runs of 200.
#[test]
fn a_line_typed_before_the_shell_prompts_for_it_is_read_by_its_own_marks() {
    let mut world = World::new("console-ahead", Making::default());
    let mut answer = world.open(Vec::new()).expect("opened");
    let (mut terminal, _) = Terminal::of(&mut answer);
    assert_eq!(terminal.run_after("stty size\n", "stty size"), "0 0\r\n");
    world.end().expect("the service ends with its bus");
}

#[test]
fn a_command_runs_in_place_of_the_shell() {
    let mut world = World::new("console-command", Making::default());
    let mut answer = world
        .open(vec![(
            interface::COMMAND,
            strings(&["printf", "%s-%s\\n", "ran", "here"]),
        )])
        .expect("opened");
    let (mut terminal, _) = Terminal::of(&mut answer);
    terminal.showing("ran-here");
    world.end().expect("the service ends with its bus");
}

#[test]
fn a_caller_the_manager_places_in_another_unit_is_refused() {
    // The Console's unit is loaded, as the image installs it; the caller's
    // process is in another -- whatever its control group below that unit
    // is named, the manager answers the unit that holds it.
    let mut world = World::new(
        "console-other-unit",
        Making {
            caller: Some(("lane.service".to_owned(), console())),
            ..Making::default()
        },
    );
    world
        .systemd
        .state
        .lock()
        .expect("the state")
        .units
        .insert(CONSOLE.to_owned(), console());
    let refused = world.open(Vec::new()).expect_err("refused");
    let connection::Error::Refused { name, text } = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(name, interface::ACCESS_DENIED);
    assert_eq!(
        text,
        "the caller may not start a shell: the unit \"lane.service\" is not the Console's app \
         unit"
    );
    assert!(world.started().is_empty(), "nothing was started");
    // Inspect asks who calls as well.
    let refused = world
        .call(interface::INSPECT, vec![shell::unit_name([0; 16]).into()])
        .expect_err("refused");
    assert!(
        matches!(refused, connection::Error::Refused { name, .. } if name == interface::ACCESS_DENIED)
    );
    world.end().expect("the service ends with its bus");
}

#[test]
fn a_caller_whose_unit_the_image_did_not_install_is_refused() {
    let home = "/home/anna/.config/systemd/user";
    let installed = console();
    for unit in [
        common::systemd::Unit {
            transient: true,
            ..installed.clone()
        },
        common::systemd::Unit {
            fragment: format!("{home}/app-de.ts13.atomos.Console.service"),
            ..installed.clone()
        },
        common::systemd::Unit {
            fragment: "/usr/../home/anna/unit.service".to_owned(),
            ..installed.clone()
        },
        // A drop-in of the person's can give the image's unit another
        // ExecStart=.
        common::systemd::Unit {
            drop_ins: vec![format!(
                "{home}/app-de.ts13.atomos.Console.service.d/override.conf"
            )],
            ..installed.clone()
        },
    ] {
        let mut world = World::new(
            "console-installed",
            Making {
                caller: Some((CONSOLE.to_owned(), unit)),
                ..Making::default()
            },
        );
        let refused = world.open(Vec::new()).expect_err("refused");
        let connection::Error::Refused { name, text } = refused else {
            panic!("{refused:?}");
        };
        assert_eq!(name, interface::ACCESS_DENIED);
        assert_eq!(
            text,
            format!(
                "the caller may not start a shell: the unit {CONSOLE:?} is not the one the image \
                 installed"
            )
        );
        world.end().expect("the service ends with its bus");
    }
}

// Requirement: a shell is started only for a process of the Console's unit
// (R22.35, M22.24). Technique: equivalence classes of where the caller's
// process runs; oracle: the refusal says why, and nothing is started.
#[test]
fn a_caller_in_no_unit_of_the_person_s_manager_is_refused() {
    let mut world = World::new(
        "console-unplaced",
        Making {
            caller: None,
            ..Making::default()
        },
    );
    let refused = world.open(Vec::new()).expect_err("refused");
    let connection::Error::Refused { name, text } = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(name, interface::ACCESS_DENIED);
    assert_eq!(
        text,
        "the caller runs in no unit of the person's service manager"
    );
    assert_eq!(world.started().len(), 0, "no shell started");
    world.end().expect("the service ends with its bus");
}

/// Verifies: R22.35, REQ-PERM-80. Technique: partition. Oracle: specification.
///
/// A caller of another user than the person the service serves -- the
/// Console's own unit all the same -- is refused before its place is
/// read, said, and nothing started: the service holds the caller to the
/// user it was given, never to the caller's own.
#[test]
fn a_caller_of_another_user_than_the_person_is_refused() {
    let person = uid().wrapping_add(1);
    let mut world = World::new(
        "console-stranger",
        Making {
            person,
            ..Making::default()
        },
    );
    let refused = world.open(Vec::new()).expect_err("refused");
    let connection::Error::Refused { name, text } = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(name, interface::ACCESS_DENIED);
    assert_eq!(
        text,
        format!(
            "the caller could not be told: it runs as user {}, not as the person",
            uid()
        )
    );
    assert_eq!(world.started().len(), 0, "no shell started");
    world.end().expect("the service ends with its bus");
}

/// Verifies: R22.35. Technique: fault-injection. Oracle: specification.
///
/// A caller whose group does not read -- a path seen from another
/// namespace, which climbs -- is not told, never taken for any unit:
/// refused, said, and nothing started.
#[test]
fn a_caller_whose_group_does_not_read_is_refused() {
    let mut world = World::new("console-unread", Making::default());
    atomos_testkit::peers::placed(
        &world.kernel.path().join("proc"),
        std::process::id(),
        "/../../app.slice/app-de.ts13.atomos.Console.service",
    );
    let refused = world.open(Vec::new()).expect_err("refused");
    let connection::Error::Refused { name, text } = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(name, interface::ACCESS_DENIED);
    assert!(
        text.starts_with(
            "the caller could not be told: where its process runs could not be read: "
        ),
        "{text}"
    );
    assert_eq!(world.started().len(), 0, "no shell started");
    world.end().expect("the service ends with its bus");
}

// Requirement: as above. Technique: a group named as an instance of a
// template of the Console's name, which the manager has no unit of (one
// the caller made in its own subtree); oracle: refused, said, and nothing
// started.
#[test]
fn a_caller_in_a_group_the_manager_has_no_unit_of_is_refused() {
    let mut world = World::new("console-unloaded", Making::default());
    atomos_testkit::peers::placed(
        &world.kernel.path().join("proc"),
        std::process::id(),
        &in_the_manager("app-de.ts13.atomos.Console@9.service"),
    );
    let refused = world.open(Vec::new()).expect_err("refused");
    let connection::Error::Refused { name, text } = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(name, interface::ACCESS_DENIED);
    assert_eq!(
        text,
        "the service manager has no unit \"app-de.ts13.atomos.Console@9.service\" loaded"
    );
    assert_eq!(world.started().len(), 0, "no shell started");
    world.end().expect("the service ends with its bus");
}

// Requirement: the caller is the unit the manager runs in its group, never
// a group of that unit's name the caller made elsewhere in the person's
// tree (decision 0216 amended 2026-12-22; the manager's `ControlGroup`, as
// `GetUnitByPIDFD` asked it before). Technique: breaker -- the caller's
// group named as the Console's unit in a slice of the caller's own; oracle:
// refused, said, and nothing started, where the Console's own group is
// served (the other tests).
#[test]
fn a_caller_in_a_group_of_the_console_s_name_elsewhere_is_refused() {
    let mut world = World::new("console-elsewhere", Making::default());
    let uid = uid();
    atomos_testkit::peers::placed(
        &world.kernel.path().join("proc"),
        std::process::id(),
        &format!("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/made.slice/{CONSOLE}"),
    );
    let refused = world.open(Vec::new()).expect_err("refused");
    let connection::Error::Refused { name, text } = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(name, interface::ACCESS_DENIED);
    assert_eq!(
        text,
        format!("the service manager runs {CONSOLE} elsewhere than the caller's group")
    );
    assert_eq!(world.started().len(), 0, "no shell started");
    world.end().expect("the service ends with its bus");
}

/// What tells this test's binary, run again, that it is the caller of a
/// process of its own, and on which bus.
const CALLER: &str = "ATOMOS_CONSOLE_HOST_TEST_CALLER";

// Requirement: R22.35, the pidfd alive after the check. Technique: breaker
// -- the caller, a process of its own placed in the Console's unit, is
// ended while it is identified (after its group was read, before the
// manager described its unit); oracle: it is refused -- whatever holds its
// connection then was never placed -- and the next caller is served.
#[test]
fn a_caller_that_ends_while_it_is_identified_is_refused() {
    if let Some(address) = std::env::var_os(CALLER) {
        // The caller, in a process of its own, which the manager ends: it
        // calls once the test has placed it, as its standard input says.
        let mut placed = [0_u8; 1];
        std::io::Read::read_exact(&mut std::io::stdin(), &mut placed).expect("placed");
        let address = address.to_str().expect("an address");
        let mut connection = Connection::open(address, PATIENCE).expect("the bus");
        let call = Message::method_call(interface::PATH, interface::OPEN)
            .and_then(|call| call.with_interface(interface::INTERFACE))
            .and_then(|call| call.with_destination(interface::NAME.word()))
            .and_then(|call| call.with_body(vec![dictionary(Vec::new())]))
            .expect("a call");
        let _ = connection.call(&call, PATIENCE);
        return;
    }
    let mut world = World::new(
        "console-ends",
        Making {
            state: State {
                fault: Fault::EndsCaller,
                ..State::default()
            },
            ..Making::default()
        },
    );
    world.listen_for_ends();
    let mut caller = atomos_testkit::run::command(std::env::current_exe().expect("this test"))
        .args([
            "--exact",
            "a_caller_that_ends_while_it_is_identified_is_refused",
            "--test-threads=1",
        ])
        .env(CALLER, world.bus.address())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("the caller ran");
    let pid = caller.id();
    atomos_testkit::peers::placed(
        &world.kernel.path().join("proc"),
        pid,
        &in_the_manager(CONSOLE),
    );
    world.systemd.state.lock().expect("the state").ending = Some(
        atomos_syscall::process::pidfd_open(
            atomos_syscall_process::process::Pid::from_raw(
                i32::try_from(pid).expect("a process number"),
            )
            .expect("not nought"),
            atomos_syscall::process::PidfdFlags::empty(),
        )
        .expect("a pidfd"),
    );
    std::io::Write::write_all(caller.stdin.as_mut().expect("its standard input"), b"x")
        .expect("told");
    assert!(
        atomos_testkit::run::ended(&caller, Timeout::Answer).expect("waited for"),
        "the caller ended"
    );
    let status = atomos_testkit::run::reaped(&mut caller, Timeout::Answer).expect("waited for");
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(9),
        "the manager ended the caller"
    );
    // The refusal is answered to nobody; the service goes on serving the
    // next caller, and started nothing for the one that ended.
    world.open(Vec::new()).expect("the next caller's shell");
    assert_eq!(world.started().len(), 1, "no shell for a caller that ended");
    world.end().expect("the service ends with its bus");
}

#[test]
fn options_of_the_wrong_form_are_refused() {
    let mut world = World::new("console-options", Making::default());
    let refusals = [
        (
            vec![dictionary(vec![("colour", "red".into())])],
            "there is no option \"colour\"",
        ),
        (
            vec![dictionary(vec![(interface::DIRECTORY, "relative".into())])],
            "the option \"directory\" is of the wrong type or value",
        ),
        (
            vec![dictionary(vec![(interface::COMMAND, strings(&[]))])],
            "the option \"command\" is of the wrong type or value",
        ),
        (
            vec![dictionary(vec![(interface::FLOW_CONTROL, 1_u32.into())])],
            "the option \"flow-control\" is of the wrong type or value",
        ),
        (
            vec![dictionary(vec![(
                interface::TERMINAL_VERSION,
                "8001".into(),
            )])],
            "the option \"terminal-version\" is of the wrong type or value",
        ),
        (
            vec!["no dictionary".into()],
            "the options are no dictionary of variants",
        ),
        (Vec::new(), "the options are no dictionary of variants"),
    ];
    for (body, said) in refusals {
        let refused = world.call(interface::OPEN, body).expect_err("refused");
        let connection::Error::Refused { name, text } = refused else {
            panic!("{refused:?}");
        };
        assert_eq!(
            (name.as_str(), text.as_str()),
            (interface::INVALID_ARGS, said)
        );
    }
    assert_eq!(world.started().len(), 0, "no shell was started");
    world.end().expect("the service ends with its bus");
}

#[test]
fn a_shell_whose_job_failed_is_the_caller_s_error() {
    let mut world = World::new(
        "console-failed",
        Making {
            state: State {
                result: "failed".to_owned(),
                ..State::default()
            },
            ..Making::default()
        },
    );
    let refused = world.open(Vec::new()).expect_err("refused");
    let connection::Error::Refused { name, text } = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(name, interface::FAILED);
    assert_eq!(
        text,
        "the shell's unit did not start: its job ended as failed"
    );
    world.end().expect("the service ends with its bus");
}

#[test]
fn a_shell_whose_job_never_ends_is_refused_in_time() {
    let mut world = World::new(
        "console-silent",
        Making {
            state: State {
                fault: Fault::Silent,
                ..State::default()
            },
            ..Making::default()
        },
    );
    let asked = Instant::now();
    let refused = world.open(Vec::new()).expect_err("refused");
    let connection::Error::Refused { name, text } = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(name, interface::FAILED);
    assert_eq!(text, "the shell's unit did not start within 10s");
    assert!(asked.elapsed() >= atomos_console_host::manager::PATIENCE);
    world.end().expect("the service ends with its bus");
}

#[test]
fn a_manager_that_cannot_say_the_caller_s_unit_refuses_the_caller() {
    let mut world = World::new("console-busy", Making::default());
    world.systemd.state.lock().expect("the state").busy =
        Some("org.freedesktop.DBus.Error.LimitsExceeded");
    let refused = world.open(Vec::new()).expect_err("refused");
    let connection::Error::Refused { name, text } = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(name, interface::ACCESS_DENIED);
    assert!(text.contains("the manager is busy"), "{text}");
    world.end().expect("the service ends with its bus");
}

/// State transition, the shell's end with its terminal held open; oracle
/// the service's rule that a shell's end is its main process's, as the
/// manager says it, never the terminal's. The job the shell leaves reads
/// the terminal until the test types a line, so the terminal cannot end
/// before then: the end said while it is open is said without it, and the
/// terminal ends only once the job does.
#[test]
fn a_shell_s_end_is_said_though_a_job_it_left_holds_its_terminal_open() {
    let mut world = World::new("console-exited", Making::default());
    world.listen_for_ends();
    let mut answer = world
        .open(vec![(
            interface::COMMAND,
            // A job that outlives the shell, as one an interactive shell
            // disowned does: in a group of its own there, here deaf to the
            // hangup the shell's end sends its group -- ignored before the
            // job is started, which inherits it, so that no hangup comes
            // first. It reads a line of the terminal (its standard output,
            // opened for reading too: a job of a shell without job control
            // reads /dev/null otherwise), and holds it until one is typed.
            strings(&[
                "/bin/sh",
                "-c",
                "trap '' HUP; read -r line <&1 & echo left; exit 3",
            ]),
        )])
        .expect("opened");
    let (mut terminal, unit) = Terminal::of(&mut answer);
    terminal.showing("left");
    assert_eq!(
        world.exited(PATIENCE),
        Some((unit, interface::EXITED, 3)),
        "the end of the shell, with its status"
    );
    // The job it left holds the terminal: no end of it has come.
    assert!(
        !matches!(
            terminal.read.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ),
        "the terminal is still open"
    );
    // The line it waits for ends the job, and the terminal with it.
    terminal.type_text("\n");
    loop {
        match received(&terminal.read, Timeout::Answer) {
            Ok(_) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                panic!("the terminal did not end with the job that held it")
            }
        }
    }
    world.end().expect("the service ends with its bus");
}

#[test]
fn a_shell_a_signal_ended_is_said_with_the_signal() {
    let mut world = World::new("console-killed", Making::default());
    world.listen_for_ends();
    let mut answer = world
        .open(vec![(
            interface::COMMAND,
            strings(&["/bin/sh", "-c", "echo up; kill -TERM $$"]),
        )])
        .expect("opened");
    let (mut terminal, unit) = Terminal::of(&mut answer);
    terminal.showing("up");
    assert_eq!(world.exited(PATIENCE), Some((unit, interface::KILLED, 15)));
    world.end().expect("the service ends with its bus");
}

/// State transition at the end of the idle time with a shell running;
/// oracle the service's rule (`service::run`): it ends when no call came
/// for its idle time and no shell it started runs. Its idle time is up
/// three times without a call -- seen as the manager is asked of the
/// shell's unit, which the service asks only then -- and it runs on and
/// says no end: a ping it answers after the third holds both, since an end
/// it said would come before the answer.
#[test]
fn the_service_runs_while_a_shell_it_started_does() {
    let mut world = World::new(
        "console-alive",
        Making {
            idle: Duration::from_millis(300),
            ..Making::default()
        },
    );
    world.listen_for_ends();
    let asked = world.units_asked();
    let mut answer = world
        .open(vec![(
            interface::COMMAND,
            strings(&["/bin/sh", "-c", "echo waiting; read line; exit 0"]),
        )])
        .expect("opened");
    let (mut terminal, unit) = Terminal::of(&mut answer);
    terminal.showing("waiting");
    // Thrice its idle time without a call, and its shell runs: it does.
    idle_ends(&asked, &unit, 3);
    pinged(&mut world);
    assert_eq!(world.exited(Duration::ZERO), None);
    terminal.type_text("\n");
    assert_eq!(world.exited(PATIENCE), Some((unit, interface::EXITED, 0)));
    let ended = world
        .service
        .take()
        .expect("the service")
        .join()
        .expect("the thread");
    assert!(ended.is_ok(), "idle once no shell runs: {ended:?}");
}

#[test]
fn a_shell_s_end_the_manager_did_not_say_is_read_when_idle() {
    let mut world = World::new(
        "console-quiet",
        Making {
            state: State {
                fault: Fault::Quiet,
                ..State::default()
            },
            idle: Duration::from_millis(300),
            ..Making::default()
        },
    );
    world.listen_for_ends();
    let mut answer = world
        .open(vec![(
            interface::COMMAND,
            strings(&["/bin/sh", "-c", "exit 4"]),
        )])
        .expect("opened");
    let (_, unit) = Terminal::of(&mut answer);
    assert_eq!(world.exited(PATIENCE), Some((unit, interface::EXITED, 4)));
    let ended = world
        .service
        .take()
        .expect("the service")
        .join()
        .expect("the thread");
    assert!(ended.is_ok(), "{ended:?}");
}

#[test]
fn a_call_that_comes_while_a_shell_starts_is_answered_after_it() {
    let (asked, started) = mpsc::channel();
    let (ends, held) = mpsc::channel();
    let mut world = World::new(
        "console-deferred",
        Making {
            state: State {
                asked: Some(asked),
                held: Some(held),
                ..State::default()
            },
            ..Making::default()
        },
    );
    let address = world.bus.address().to_owned();
    let other = std::thread::spawn(move || {
        // The call comes while the shell starts: after the manager was
        // asked to start it, and before it says the start job's end.
        atomos_testkit::waited::received(&started, Timeout::Answer)
            .expect("the manager asked to start the shell");
        let mut client = Connection::open(&address, PATIENCE).expect("a second client");
        let call = Message::method_call(interface::PATH, interface::INSPECT)
            .and_then(|call| call.with_interface(interface::INTERFACE))
            .and_then(|call| call.with_destination(interface::NAME.word()))
            .and_then(|call| call.with_body(vec![shell::unit_name([1; 16]).into()]))
            .expect("a call");
        let serial = client.send(&call, PATIENCE).expect("the call sent");
        // The bus passes a connection's messages on in the order it sent
        // them: once it answered a later call of the same client, the call
        // is on its way to the service, ahead of the job's end the manager
        // says only after the word below.
        client
            .name_owner(interface::NAME.word(), PATIENCE)
            .expect("the bus answers");
        ends.send(()).expect("the manager waits for the job's end");
        let deadline = Instant::now() + PATIENCE;
        loop {
            assert!(
                Instant::now() < deadline,
                "the call answered within its bound"
            );
            let message = client
                .receive(deadline.saturating_duration_since(Instant::now()))
                .expect("received")
                .expect("the call answered within its bound");
            if message.reply_serial() == Some(serial) {
                assert_eq!(message.kind(), Kind::MethodReturn, "{message:?}");
                return message.body().expect("a body").to_vec();
            }
        }
    });
    let mut answer = world.open(Vec::new()).expect("opened");
    let (_terminal, _) = Terminal::of(&mut answer);
    assert_eq!(other.join().expect("the second client"), nothing_runs());
    world.end().expect("the service ends with its bus");
}

#[test]
fn a_shell_s_status_is_what_its_processes_give() {
    let mut world = World::new("console-inspect", Making::default());
    let mut answer = world.open(Vec::new()).expect("opened");
    let (_terminal, unit) = Terminal::of(&mut answer);
    let inspect = |world: &mut World, unit: &str| {
        world
            .call(interface::INSPECT, vec![unit.into()])
            .map(|answer| answer.body().expect("a body").to_vec())
    };
    // The shell's group, as the kernel lists it: a shell and, after a
    // moment, `sudo -i` and an `ssh` beside it.
    let kernel = world.kernel.path().to_path_buf();
    let group = kernel.join("cgroup/app.slice").join(&unit);
    std::fs::create_dir_all(&group).expect("the group");
    let process = |pid: u32, user: u32, cmdline: &[u8]| {
        let directory = kernel.join(format!("proc/{pid}"));
        std::fs::create_dir_all(&directory).expect("the process");
        std::fs::write(
            directory.join("status"),
            format!("Name:\tx\nUid:\t1000\t{user}\t{user}\t{user}\n"),
        )
        .expect("status");
        std::fs::write(directory.join("cmdline"), cmdline).expect("cmdline");
    };
    process(10, 1000, b"/bin/bash\0");
    std::fs::write(group.join("cgroup.procs"), "10\n").expect("listed");
    world.systemd.state.lock().expect("the state").main = 10;
    assert_eq!(
        inspect(&mut world, &unit).expect("answered"),
        nothing_runs()
    );
    process(11, 0, b"sudo\0-i\0");
    process(12, 1000, b"ssh\0server\0");
    process(14, 1000, b"");
    std::fs::write(group.join("cgroup.procs"), "10\n11\n12\n13\n14\n").expect("listed");
    assert_eq!(
        inspect(&mut world, &unit).expect("answered"),
        [
            Value::Uint32(Status::PRIVILEGED | Status::REMOTE),
            strings(&["sudo -i", "ssh server"]),
        ],
        "the shell (10) is not a command beside it, one that ended meanwhile (13) is passed over, and one without arguments (14) has no title"
    );
    // A unit gone is a status of nothing; a name no shell's is refused.
    assert_eq!(
        inspect(&mut world, &shell::unit_name([2; 16])).expect("answered"),
        nothing_runs()
    );
    let refused = inspect(&mut world, "sshd.service").expect_err("refused");
    assert!(
        matches!(refused, connection::Error::Refused { name, .. } if name == interface::INVALID_ARGS)
    );
    world.end().expect("the service ends with its bus");
}

#[test]
fn what_is_no_method_of_the_service_s_is_refused_and_signals_are_passed_over() {
    let mut world = World::new("console-methods", Making::default());
    let refused = world.call("Close", Vec::new()).expect_err("refused");
    assert!(
        matches!(&refused, connection::Error::Refused { name, text } if name == interface::UNKNOWN_METHOD && text == "there is no method \"Close\" here")
    );
    let elsewhere = Message::method_call("/elsewhere", interface::OPEN)
        .and_then(|call| call.with_interface(interface::INTERFACE))
        .and_then(|call| call.with_destination(interface::NAME.word()))
        .expect("a call");
    let refused = world
        .client
        .call(&elsewhere, PATIENCE)
        .expect_err("refused");
    assert!(
        matches!(refused, connection::Error::Refused { name, .. } if name == interface::UNKNOWN_METHOD)
    );
    // A signal to the service, and a call that wants no answer, get none;
    // the next call is answered as before.
    let signal = Message::signal(interface::PATH, interface::INTERFACE, "Ping")
        .and_then(|signal| signal.with_destination(interface::NAME.word()))
        .expect("a signal");
    world.client.send(&signal, PATIENCE).expect("sent");
    let quiet = Message::method_call(interface::PATH, interface::INSPECT)
        .and_then(|call| call.with_interface(interface::INTERFACE))
        .and_then(|call| call.with_destination(interface::NAME.word()))
        .and_then(|call| call.with_body(vec![shell::unit_name([3; 16]).into()]))
        .map(|call| call.with_flags(Flags::NO_REPLY_EXPECTED))
        .expect("a call");
    world.client.send(&quiet, PATIENCE).expect("sent");
    assert_eq!(
        world
            .call(interface::INSPECT, vec![shell::unit_name([3; 16]).into()])
            .expect("answered")
            .body()
            .expect("a body"),
        nothing_runs()
    );
    world.end().expect("the service ends with its bus");
}

#[test]
fn the_service_ends_when_idle_and_refuses_a_name_another_holds() {
    let world = World::new(
        "console-idle",
        Making {
            idle: Duration::from_millis(300),
            ..Making::default()
        },
    );
    let mut world = world;
    let ended = world
        .service
        .take()
        .expect("the service")
        .join()
        .expect("the thread");
    assert!(ended.is_ok(), "idle is a normal end: {ended:?}");
    // The name is free again; a second service where the client holds it
    // is refused.
    assert_eq!(
        world
            .client
            .request_name(interface::NAME, 4, PATIENCE)
            .expect("asked"),
        1
    );
    let mut second = Connection::open(world.bus.address(), PATIENCE).expect("a connection");
    let settings = service::Settings {
        shell: "/bin/sh".into(),
        kernel: atomos_console_host::inspect::Kernel::default(),
        uid: uid(),
        idle: Timeout::Answer.duration(),
    };
    let taken = service::run(&mut second, &settings).expect_err("taken");
    assert!(matches!(taken, service::Error::Taken));
    assert_eq!(
        taken.to_string(),
        "de.ts13.atomos.ConsoleHost is owned by another process"
    );
}

/// The end of a shell is the manager's to say: a change of its unit's
/// service sent to the service by anyone else, by its name, past every
/// match rule, ends nothing. Error guessing, a forged sender; oracle the
/// service's rule that it hears the manager alone. Held once the service
/// has answered a ping sent behind the forged change: it reads what one
/// sender sends in order, and an end it took would be said before the
/// answer.
#[test]
fn a_shell_s_end_another_sender_says_is_not_taken() {
    let mut world = World::new("console-forged", Making::default());
    world.listen_for_ends();
    let mut answer = world
        .open(vec![(
            interface::COMMAND,
            strings(&["/bin/sh", "-c", "echo waiting; read line; exit 5"]),
        )])
        .expect("opened");
    let (mut terminal, unit) = Terminal::of(&mut answer);
    terminal.showing("waiting");
    let service_name = world
        .client
        .name_owner(interface::NAME.word(), PATIENCE)
        .expect("asked")
        .expect("an owner")
        .to_string();
    let variant = |value: Value| Value::Variant(Box::new(value));
    let ended = Array::dictionary(
        Type::String,
        Type::Variant,
        vec![
            ("MainPID".into(), variant(0_u32.into())),
            ("ExecMainCode".into(), variant(1_i32.into())),
            ("ExecMainStatus".into(), variant(0_i32.into())),
        ],
    )
    .expect("a{sv}");
    let forged = Message::signal(
        UnitPath::of(&unit).as_ref(),
        "org.freedesktop.DBus.Properties",
        "PropertiesChanged",
    )
    .and_then(|signal| signal.with_destination(&service_name))
    .and_then(|signal| {
        signal.with_body(vec![
            "org.freedesktop.systemd1.Service".into(),
            Value::Array(ended),
            Value::Array(Array::new(Type::String, Vec::new()).expect("as")),
        ])
    })
    .expect("a signal");
    world.client.send(&forged, PATIENCE).expect("sent");
    pinged(&mut world);
    assert_eq!(
        world.exited(Duration::ZERO),
        None,
        "no end another sender says"
    );
    terminal.type_text("\n");
    assert_eq!(world.exited(PATIENCE), Some((unit, interface::EXITED, 5)));
    world.end().expect("the service ends with its bus");
}

/// A service started again -- after a crash, or a restart -- takes up the
/// shells the manager still runs, and says their ends.
#[test]
fn a_service_started_again_takes_up_the_shells_that_run() {
    let unit = shell::unit_name([7; 16]);
    let shell = atomos_testkit::run::command("/bin/sh")
        .args(["-c", "read -r line; exit 6"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("a shell");
    let mut state = State::default();
    state.units.insert(unit.clone(), Unit::default());
    state.children.push((unit.clone(), shell));
    let mut world = World::new(
        "console-again",
        Making {
            state,
            ..Making::default()
        },
    );
    world.listen_for_ends();
    // Answered once the shells were taken up, as every call is.
    let _inspected = world.call(interface::INSPECT, vec![unit.as_str().into()]);
    let input = world.systemd.state.lock().expect("the state").children[0]
        .1
        .stdin
        .take();
    input
        .expect("the shell's input")
        .write_all(b"\n")
        .expect("written");
    assert_eq!(world.exited(PATIENCE), Some((unit, interface::EXITED, 6)));
    world.end().expect("the service ends with its bus");
}

/// A manager that says every change of every unit, as a busy session's
/// does, keeps no idle service on: the service hears its shells' units
/// alone, and its idle time counts from the last call.
#[test]
fn a_busy_manager_keeps_no_idle_service_on() {
    let mut world = World::new(
        "console-chatty",
        Making {
            state: State {
                fault: Fault::Chatty,
                ..State::default()
            },
            idle: Duration::from_millis(300),
            ..Making::default()
        },
    );
    // Its name let go as it ends: its thread returns then.
    assert!(world.let_go(PATIENCE), "the service ends idle");
    let ended = world
        .service
        .take()
        .expect("the service")
        .join()
        .expect("the thread");
    assert!(ended.is_ok(), "{ended:?}");
}

/// A manager that cannot say whether a shell ended leaves the service on
/// for it, and the end is said once the manager can say it. State
/// transition through the manager's refusals; oracle `reconciled`'s rule
/// (a shell the manager could not say anything of is kept and asked about
/// again). Its idle time is up three times, each refused -- seen as the
/// manager is asked -- and a ping answered after the third holds that the
/// service runs on and said no end.
#[test]
fn a_shell_s_end_the_manager_cannot_say_is_asked_again() {
    let mut world = World::new(
        "console-unreadable",
        Making {
            state: State {
                fault: Fault::Unreadable,
                ..State::default()
            },
            idle: Duration::from_millis(300),
            ..Making::default()
        },
    );
    world.listen_for_ends();
    let asked = world.units_asked();
    let mut answer = world
        .open(vec![(
            interface::COMMAND,
            strings(&["/bin/sh", "-c", "exit 4"]),
        )])
        .expect("opened");
    let (_terminal, unit) = Terminal::of(&mut answer);
    idle_ends(&asked, &unit, 3);
    pinged(&mut world);
    assert_eq!(world.exited(Duration::ZERO), None);
    world.systemd.state.lock().expect("the state").fault = Fault::Quiet;
    assert_eq!(world.exited(PATIENCE), Some((unit, interface::EXITED, 4)));
    world.end().expect("the service ends with its bus");
}

/// An answer of the manager's that comes after the service gave up on it
/// is passed over: the service asks again, and says the shell's end.
#[test]
fn an_answer_that_comes_after_the_service_gave_up_is_passed_over() {
    let mut world = World::new(
        "console-late",
        Making {
            state: State {
                fault: Fault::Late,
                ..State::default()
            },
            idle: Duration::from_millis(300),
            ..Making::default()
        },
    );
    world.listen_for_ends();
    // A shell that runs on, until its terminal closes after the test: the
    // service with it serves on after the late answer, and reads it.
    let mut running = world
        .open(vec![(
            interface::COMMAND,
            strings(&["/bin/sh", "-c", "read -r line; exit 6"]),
        )])
        .expect("opened");
    let (_running, _) = Terminal::of(&mut running);
    let mut answer = world
        .open(vec![(
            interface::COMMAND,
            strings(&["/bin/sh", "-c", "exit 4"]),
        )])
        .expect("opened");
    let (_terminal, unit) = Terminal::of(&mut answer);
    assert_eq!(world.exited(PATIENCE), Some((unit, interface::EXITED, 4)));
    assert_eq!(
        world.systemd.state.lock().expect("the state").fault,
        Fault::Quiet,
        "the late answer was given"
    );
    world.end().expect("the service ends with its bus");
}

/// `Ping`, every peer's, is answered on any object and asks nobody who
/// called: the Console calls it to start the service.
#[test]
fn a_ping_is_answered_whoever_calls() {
    let mut world = World::new(
        "console-ping",
        Making {
            caller: None,
            ..Making::default()
        },
    );
    let ping = Message::method_call("/", interface::PING)
        .and_then(|call| call.with_interface(interface::PEER))
        .and_then(|call| call.with_destination(interface::NAME.word()))
        .expect("a call");
    let answer = world.client.call(&ping, PATIENCE).expect("answered");
    assert_eq!(answer.body().expect("a body"), []);
    world.end().expect("the service ends with its bus");
}

/// A shell whose unit the manager collected before it said the end -- one
/// a service before this one started, say -- is let go when idle: its
/// terminal closed with it, and the service ends once no shell runs. State
/// transition to the service's end; oracle `reconciled`'s rule (a shell
/// whose unit is gone is let go, its end unsaid): every end the service
/// said until it let go of its name is none.
#[test]
fn a_shell_whose_unit_is_gone_is_let_go_when_idle() {
    let mut world = World::new(
        "console-collected",
        Making {
            state: State {
                fault: Fault::Collected,
                ..State::default()
            },
            idle: Duration::from_millis(300),
            ..Making::default()
        },
    );
    world.listen_for_ends();
    let mut answer = world
        .open(vec![(
            interface::COMMAND,
            strings(&["/bin/sh", "-c", "exit 4"]),
        )])
        .expect("opened");
    let (_terminal, _unit) = Terminal::of(&mut answer);
    assert_eq!(
        world.ends_until_let_go(PATIENCE),
        Some(Vec::new()),
        "the service ends, and no end said"
    );
    let ended = world
        .service
        .take()
        .expect("the service")
        .join()
        .expect("the thread");
    assert!(ended.is_ok(), "idle once no shell runs: {ended:?}");
}

/// A manager that answers `GetAll` with nothing names no unit: the caller
/// it was asked about is refused.
#[test]
fn a_manager_that_cannot_describe_the_caller_s_unit_refuses_the_caller() {
    let mut world = World::new(
        "console-formless",
        Making {
            state: State {
                fault: Fault::Formless,
                ..State::default()
            },
            ..Making::default()
        },
    );
    let refused = world.open(Vec::new()).expect_err("refused");
    let connection::Error::Refused { name, text } = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(name, interface::ACCESS_DENIED);
    assert!(
        text.contains("systemd's manager's answer to GetAll is not of its method's shape"),
        "{text}"
    );
    assert_eq!(world.started().len(), 0, "no shell was started");
    world.end().expect("the service ends with its bus");
}

/// A manager that will not list its units keeps the service from
/// starting: the shells a service before it started would run unheard.
#[test]
fn a_manager_that_cannot_list_its_shells_keeps_the_service_from_starting() {
    let bus = Bus::start("console-unlisted");
    let _systemd = Systemd::start(
        bus.address(),
        State {
            fault: Fault::Unlisting,
            ..State::default()
        },
    );
    let mut connection = Connection::open(bus.address(), PATIENCE).expect("a connection");
    let settings = service::Settings {
        shell: "/bin/sh".into(),
        kernel: atomos_console_host::inspect::Kernel::default(),
        uid: uid(),
        idle: Timeout::Answer.duration(),
    };
    let refused = service::run(&mut connection, &settings).expect_err("refused");
    assert!(
        matches!(
            &refused,
            service::Error::Manager(manager::Error::Manager(
                atomos_systemd_client::Error::AccessDenied { text }
            )) if text == "not listed"
        ),
        "{refused:?}"
    );
}

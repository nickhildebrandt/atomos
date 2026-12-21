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
use atomos_dbus::message::{Flags, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_testkit::timeout::Timeout;

use common::bus::Bus;
use common::systemd::{Fault, State, Systemd, Unit};
use common::world::{CONSOLE, Making, PATIENCE, World, console, dictionary, strings};

/// A terminal's controlling side, read on a thread of its own.
struct Terminal {
    writer: File,
    read: mpsc::Receiver<Vec<u8>>,
    seen: Vec<u8>,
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
            },
            unit,
        )
    }

    /// Types `line`, and waits until the terminal shows `shown`.
    fn ask(&mut self, line: &str, shown: &str) -> String {
        self.writer.write_all(line.as_bytes()).expect("typed");
        let deadline = Instant::now() + PATIENCE;
        while !String::from_utf8_lossy(&self.seen).contains(shown) {
            let left = deadline.saturating_duration_since(Instant::now());
            let bytes = self.read.recv_timeout(left).unwrap_or_else(|_| {
                panic!(
                    "the terminal never showed {shown:?}; it showed {:?}",
                    String::from_utf8_lossy(&self.seen)
                )
            });
            self.seen.extend(bytes);
        }
        String::from_utf8_lossy(&self.seen).into_owned()
    }
}

/// The answer to `Inspect` where nothing runs beside the shell.
fn nothing_runs() -> [Value; 2] {
    [Value::Uint32(0), strings(&[])]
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
    let shown = terminal.ask(
        "echo \"uid=$(id -u) tty=$(tty) pwd=$(pwd) $TERM $COLORTERM $VTE_VERSION x$((6*7))x\"\n",
        "x42x",
    );
    assert!(shown.contains(&format!("uid={uid} ")), "{shown}");
    assert!(shown.contains(&format!("tty={path} ")), "{shown}");
    assert!(
        shown.contains(&format!("pwd={} ", directory.path().display())),
        "{shown}"
    );
    assert!(
        shown.contains("xterm-256color truecolor 8001 x42x"),
        "{shown}"
    );
    // The terminal's size is the window's to set, and the shell sees it.
    let shown = terminal.ask("stty size; echo \"s$((1+1))e\"\n", "s2e");
    assert!(
        shown.contains("\r\n0 0\r\n") || shown.contains("\r\n24 80\r\n"),
        "{shown}"
    );
    // Ctrl+S and Ctrl+Q reach the programs: no software flow control.
    let shown = terminal.ask(
        "stty -a | tr ' ' '\\n' | grep -x -- '-ix[a-z]*' | tr '\\n' ' '; echo \"f$((1+1))c\"\n",
        "f2c",
    );
    assert!(shown.contains("-ixon -ixoff "), "{shown}");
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
    let shown = terminal.ask(
        "stty -a | tr ' ' '\\n' | grep -x -- '-*ixon' ; echo \"f$((1+1))c\"\n",
        "f2c",
    );
    assert!(
        shown.contains("ixon\r\nf2c") && !shown.contains("-ixon"),
        "{shown}"
    );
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
    terminal.ask("", "ran-here");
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
        "the caller may not start a shell: the unit \"lane.service\" is not an instance of the \
         Console's app unit"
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
            fragment: format!("{home}/app-atomos-de.ts13.atomos.Console@.service"),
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
                "{home}/app-atomos-de.ts13.atomos.Console@.service.d/override.conf"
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

#[test]
fn a_caller_the_manager_places_in_no_unit_is_refused() {
    let mut world = World::new(
        "console-unloaded",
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
    assert!(
        text.starts_with("the service manager could not say what the caller's unit is"),
        "{text}"
    );
    world.end().expect("the service ends with its bus");
}

/// What tells this test's binary, run again, that it is the caller of a
/// process of its own, and on which bus.
const CALLER: &str = "ATOMOS_CONSOLE_HOST_TEST_CALLER";

/// A caller whose process ends while it is identified is refused, though
/// the manager placed it in the Console's unit (R22.35: the pidfd alive
/// after the check): whatever holds its connection then was never placed.
#[test]
fn a_caller_that_ends_while_it_is_identified_is_refused() {
    if let Some(address) = std::env::var_os(CALLER) {
        // The caller, in a process of its own, which the manager ends.
        let address = address.to_str().expect("an address");
        let mut connection = Connection::open(address, PATIENCE).expect("the bus");
        let call = Message::method_call(interface::PATH, interface::OPEN)
            .and_then(|call| call.with_interface(interface::INTERFACE))
            .and_then(|call| call.with_destination(interface::NAME))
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
    let status = std::process::Command::new(std::env::current_exe().expect("this test"))
        .args([
            "--exact",
            "a_caller_that_ends_while_it_is_identified_is_refused",
            "--test-threads=1",
        ])
        .env(CALLER, world.bus.address())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("the caller ran");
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
            // first.
            strings(&["/bin/sh", "-c", "trap '' HUP; sleep 5 & echo left; exit 3"]),
        )])
        .expect("opened");
    let (mut terminal, unit) = Terminal::of(&mut answer);
    terminal.ask("", "left");
    assert_eq!(
        world.exited(PATIENCE),
        Some((unit, interface::EXITED, 3)),
        "the end of the shell, with its status"
    );
    // The job it left holds the terminal: no end of it has come.
    assert!(
        !matches!(
            terminal.read.recv_timeout(Duration::from_millis(300)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ),
        "the terminal is still open"
    );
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
    terminal.ask("", "up");
    assert_eq!(world.exited(PATIENCE), Some((unit, interface::KILLED, 15)));
    world.end().expect("the service ends with its bus");
}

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
    let mut answer = world
        .open(vec![(
            interface::COMMAND,
            strings(&["/bin/sh", "-c", "echo waiting; read line; exit 0"]),
        )])
        .expect("opened");
    let (mut terminal, unit) = Terminal::of(&mut answer);
    terminal.ask("", "waiting");
    // Thrice its idle time without a call, and its shell runs: it does.
    assert_eq!(world.exited(Duration::from_millis(900)), None);
    assert!(!world.service.as_ref().expect("the service").is_finished());
    terminal.ask("\n", "waiting");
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
    let mut world = World::new(
        "console-deferred",
        Making {
            state: State {
                delay: Duration::from_millis(300),
                ..State::default()
            },
            ..Making::default()
        },
    );
    let address = world.bus.address().to_owned();
    let other = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        let mut client = Connection::open(&address, PATIENCE).expect("a second client");
        let call = Message::method_call(interface::PATH, interface::INSPECT)
            .and_then(|call| call.with_interface(interface::INTERFACE))
            .and_then(|call| call.with_destination(interface::NAME))
            .and_then(|call| call.with_body(vec![shell::unit_name([1; 16]).into()]))
            .expect("a call");
        client
            .call(&call, PATIENCE)
            .map(|answer| answer.body().expect("a body").to_vec())
    });
    let mut answer = world.open(Vec::new()).expect("opened");
    let (_terminal, _) = Terminal::of(&mut answer);
    assert_eq!(
        other.join().expect("the second client").expect("answered"),
        nothing_runs()
    );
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
        .and_then(|call| call.with_destination(interface::NAME))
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
        .and_then(|signal| signal.with_destination(interface::NAME))
        .expect("a signal");
    world.client.send(&signal, PATIENCE).expect("sent");
    let quiet = Message::method_call(interface::PATH, interface::INSPECT)
        .and_then(|call| call.with_interface(interface::INTERFACE))
        .and_then(|call| call.with_destination(interface::NAME))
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
/// match rule, ends nothing.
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
    terminal.ask("", "waiting");
    let service_name = world
        .client
        .name_owner(interface::NAME, PATIENCE)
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
        &manager::object_of(&unit),
        "org.freedesktop.DBus.Properties",
        "PropertiesChanged",
    )
    .and_then(|signal| signal.with_destination(&service_name))
    .and_then(|signal| {
        signal.with_body(vec![
            manager::SERVICE.into(),
            Value::Array(ended),
            Value::Array(Array::new(Type::String, Vec::new()).expect("as")),
        ])
    })
    .expect("a signal");
    world.client.send(&forged, PATIENCE).expect("sent");
    assert_eq!(
        world.exited(Duration::from_millis(300)),
        None,
        "no end another sender says"
    );
    terminal.ask("\n", "waiting");
    assert_eq!(world.exited(PATIENCE), Some((unit, interface::EXITED, 5)));
    world.end().expect("the service ends with its bus");
}

/// A service started again -- after a crash, or a restart -- takes up the
/// shells the manager still runs, and says their ends.
#[test]
fn a_service_started_again_takes_up_the_shells_that_run() {
    let unit = shell::unit_name([7; 16]);
    let shell = std::process::Command::new("/bin/sh")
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
    let started = Instant::now();
    while !world.service.as_ref().expect("the service").is_finished() {
        assert!(started.elapsed() < PATIENCE, "the service ends idle");
        std::thread::sleep(Duration::from_millis(10));
    }
    let ended = world
        .service
        .take()
        .expect("the service")
        .join()
        .expect("the thread");
    assert!(ended.is_ok(), "{ended:?}");
}

/// A manager that cannot say whether a shell ended leaves the service on
/// for it, and the end is said once the manager can say it.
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
    let mut answer = world
        .open(vec![(
            interface::COMMAND,
            strings(&["/bin/sh", "-c", "exit 4"]),
        )])
        .expect("opened");
    let (_terminal, unit) = Terminal::of(&mut answer);
    assert_eq!(world.exited(Duration::from_millis(900)), None);
    assert!(!world.service.as_ref().expect("the service").is_finished());
    world.systemd.state.lock().expect("the state").fault = Fault::Quiet;
    assert_eq!(world.exited(PATIENCE), Some((unit, interface::EXITED, 4)));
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
        .and_then(|call| call.with_destination(interface::NAME))
        .expect("a call");
    let answer = world.client.call(&ping, PATIENCE).expect("answered");
    assert_eq!(answer.body().expect("a body"), []);
    world.end().expect("the service ends with its bus");
}

/// A shell whose unit the manager collected before it said the end -- one
/// a service before this one started, say -- is let go when idle: its
/// terminal closed with it, and the service ends once no shell runs.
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
        world.exited(Duration::from_millis(900)),
        None,
        "no end said"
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
        text.contains("the service manager's answer to GetAll is not of its method's shape"),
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
        idle: Timeout::Answer.duration(),
    };
    let refused = service::run(&mut connection, &settings).expect_err("refused");
    assert!(
        matches!(
            &refused,
            service::Error::Manager(manager::Error::Call(connection::Error::Refused { name, .. }))
                if name == "org.freedesktop.DBus.Error.AccessDenied"
        ),
        "{refused:?}"
    );
}

/// A change of a unit's service in another shape than the manager's --
/// fewer arguments than `PropertiesChanged` has -- says no end, where the
/// same change in its shape does.
#[test]
fn a_change_of_another_shape_says_no_end() {
    let object = manager::object_of(&shell::unit_name([3; 16]));
    let variant = |value: Value| Value::Variant(Box::new(value));
    let changed = || {
        Value::Array(
            Array::dictionary(
                Type::String,
                Type::Variant,
                vec![
                    ("MainPID".into(), variant(0_u32.into())),
                    ("ExecMainCode".into(), variant(1_i32.into())),
                    ("ExecMainStatus".into(), variant(7_i32.into())),
                ],
            )
            .expect("a{sv}"),
        )
    };
    let signal = |body: Vec<Value>| {
        Message::signal(&object, manager::PROPERTIES, "PropertiesChanged")
            .and_then(|signal| signal.with_sender(":1.9"))
            .and_then(|signal| signal.with_body(body))
            .expect("a signal")
    };
    let whole = signal(vec![
        manager::SERVICE.into(),
        changed(),
        Value::Array(Array::new(Type::String, Vec::new()).expect("as")),
    ]);
    assert_eq!(
        manager::main_ended(&whole, ":1.9"),
        Some((object.clone(), 1, 7))
    );
    let short = signal(vec![manager::SERVICE.into()]);
    assert_eq!(manager::main_ended(&short, ":1.9"), None);
}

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
use atomos_dbus::specified::{self, LIMITS_EXCEEDED, PROPERTIES};
use atomos_dbus::value::{Array, Value};
use atomos_journal::Recording;
use atomos_journal::message::console_host::{
    CONSOLE_HOST_CALL_REFUSED, CONSOLE_HOST_SHELL_ENDED, CONSOLE_HOST_SHELL_STARTED,
    CONSOLE_HOST_SHELL_STATE_UNKNOWN, REFUSAL,
};
use atomos_systemd_client::unit::UnitPath;
use atomos_testkit::bus::Bus;
use atomos_testkit::timeout::Timeout;
use atomos_testkit::user_manager::SystemManager;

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
    /// has shown, a [`PATIENCE`] at most.
    fn until<T>(&mut self, what: &str, found: impl Fn(&[u8]) -> Option<T>) -> T {
        let deadline = Instant::now() + PATIENCE;
        loop {
            if let Some(value) = found(&self.seen) {
                return value;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let bytes = self.read.recv_timeout(left).unwrap_or_else(|_| {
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
    // A command line's session: English, its messages and its formats,
    // whatever the session's language the service manager holds -- a
    // German one's here (decision 0413 point 6).
    assert_eq!(
        terminal.run(&format!(
            "echo \"$LANG ${{LANGUAGE-none}} ${{LC_TIME-none}} ${{LC_MESSAGES-none}}\"; \
             env | grep -c -E '^({})='",
            atomos_gettext::locale::BESIDE_LANG.join("|")
        )),
        "C.UTF-8 none none none\r\n0\r\n"
    );
    // The terminal's size is the window's to set: the service sets none.
    assert_eq!(terminal.run("stty size"), "0 0\r\n");
    // Ctrl+S and Ctrl+Q reach the programs: no software flow control.
    assert_eq!(
        terminal.run("stty -a | tr ' ' '\\n' | grep -x -E -- '-?ix(on|off)'"),
        "-ixon\r\n-ixoff\r\n"
    );
    drop(terminal);
    // Said as started, the unit's name and the caller's.
    assert!(
        world
            .said
            .of(&CONSOLE_HOST_SHELL_STARTED)
            .iter()
            .any(|text| text.contains(&unit) && text.contains(CONSOLE)),
        "{:?}",
        world.said.of(&CONSOLE_HOST_SHELL_STARTED)
    );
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
    assert_eq!(
        environment,
        ["TERM=xterm-256color", "COLORTERM=truecolor", "LANG=C.UTF-8"]
    );
    let unset: Vec<&str> = properties["UnsetEnvironment"]
        .array()
        .expect("as")
        .items()
        .iter()
        .filter_map(Value::string)
        .collect();
    assert_eq!(unset, atomos_gettext::locale::BESIDE_LANG);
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
    assert_eq!(name, specified::ACCESS_DENIED.word());
    assert_eq!(
        text,
        "the caller may not start a shell: the unit is no app's own: app.slice/lane.service is \
         in the apps' slice or named as an app's unit, and is no app's own unit there"
    );
    assert!(world.started().is_empty(), "nothing was started");
    // Inspect asks who calls as well.
    let refused = world
        .call(interface::INSPECT, vec![shell::unit_name([0; 16]).into()])
        .expect_err("refused");
    assert!(
        matches!(refused, connection::Error::Refused { name, .. } if name == specified::ACCESS_DENIED.word())
    );
    world.end().expect("the service ends with its bus");
}

/// Verifies: REQ-PERM-98, R22.35, decision 0216 as amended 2026-12-30.
/// Technique: decision table -- the holder the manager, another process,
/// none; the manager running, with no main process, not loaded. Oracle:
/// specification -- the person's manager is the connection whose process
/// PID 1 runs as
/// `user@<uid>.service`'s main process (attack-r19-1); a holder of
/// systemd's name it does not name is asked nothing, and the refusal says
/// the anchoring's word.
#[test]
fn a_caller_is_judged_only_by_the_manager_pid_1_names_hers() {
    let other = atomos_testkit::run::command("sleep")
        .arg("60")
        .spawn()
        .expect("another program");
    // The holder of systemd's name is the test's process: named, it is the
    // person's manager; another process named, it is a program of hers
    // that took the name.
    // And nobody holding the name: the manager gone from the bus.
    let rows = [
        (std::process::id(), true, true, None),
        (other.id(), true, true, Some("impostor")),
        (0, true, true, Some("manager-stopped")),
        (std::process::id(), false, true, Some("manager-unloaded")),
        (std::process::id(), true, false, Some("manager-unheld")),
    ];
    for (main, loaded, held, refusal) in rows {
        let mut world = World::new("console-anchored", Making::default());
        world.system.names(main);
        world.system.loads(loaded);
        if !held {
            world.unheld();
        }
        let opened = world.open(Vec::new());
        let Some(expected) = refusal else {
            let mut answer = opened.expect("opened");
            let _ = Terminal::of(&mut answer);
            assert_eq!(world.started().len(), 1);
            world.end().expect("the service ends with its bus");
            continue;
        };
        let refused = opened.expect_err("refused");
        let connection::Error::Refused { name, text } = refused else {
            panic!("{refused:?}");
        };
        assert_eq!(name, specified::ACCESS_DENIED.word(), "{expected}");
        assert!(
            text.starts_with("the person's service manager was not anchored: "),
            "{text}"
        );
        assert!(
            world.started().is_empty(),
            "nothing was started: {expected}"
        );
        // Inspect asks who calls as well, and is refused alike.
        let refused = world
            .call(interface::INSPECT, vec![shell::unit_name([0; 16]).into()])
            .expect_err("refused");
        assert!(
            matches!(refused, connection::Error::Refused { name, .. } if name == specified::ACCESS_DENIED.word())
        );
        let (ended, said) = world.ended();
        ended.expect("the service ends with its bus");
        assert_eq!(
            said.field_of(&CONSOLE_HOST_CALL_REFUSED, REFUSAL.word()),
            [Some(expected.to_owned()), Some(expected.to_owned())]
        );
    }
    let mut other = other;
    other.kill().expect("killed");
    other.wait().expect("reaped");
}

/// A manager re-executed comes back under a new unique name: the next call
/// anchors it, and the service follows it from then on -- the shell it
/// starts, and that shell's end, are the new connection's.
#[test]
fn a_manager_that_re_executed_is_followed_under_its_new_name() {
    let mut world = World::new("console-reexecuted", Making::default());
    world.listen_for_ends();
    world.reexecuted();
    let mut answer = world
        .open(vec![(
            interface::COMMAND,
            strings(&["/bin/sh", "-c", "echo up; exit 4"]),
        )])
        .expect("opened");
    let (mut terminal, unit) = Terminal::of(&mut answer);
    terminal.showing("up");
    assert_eq!(world.exited(PATIENCE), Some((unit, interface::EXITED, 4)));
    world.end().expect("the service ends with its bus");
}

/// A manager re-executed while a shell runs: the bus's word that its name
/// has a new owner is enough -- no call comes -- for the service to follow
/// the new connection, by whose name the shell's end is then said.
#[test]
fn a_shell_s_end_is_said_by_its_manager_re_executed_while_it_ran() {
    let mut world = World::new("console-reexecuted-shell", Making::default());
    world.listen_for_ends();
    let mut answer = world
        .open(vec![(
            interface::COMMAND,
            strings(&["/bin/sh", "-c", "echo up; read -r line; exit 5"]),
        )])
        .expect("opened");
    let (mut terminal, unit) = Terminal::of(&mut answer);
    terminal.showing("up");
    world.reexecuted();
    // The bus said the name's new owner to the service before the call
    // this makes: it followed the new manager by then.
    world.served_so_far();
    terminal.type_text("\n");
    assert_eq!(world.exited(PATIENCE), Some((unit, interface::EXITED, 5)));
    world.end().expect("the service ends with its bus");
}

/// Requirement: the service follows only the manager the anchoring names
/// (attack-r19-1; decision 0216): a holder that takes systemd's name while
/// PID 1 names another process is not followed; once a caller's call
/// anchors it, the service follows it -- the shell it starts, and that
/// shell's end, are its -- or, where it refuses to say its changes, the
/// call fails and says why. Technique: state transition, the name's new
/// holder refused and then anchored, by whether it subscribes. Oracle: the
/// shell's end said by the holder followed; the manager's refusal in the
/// call's failure.
#[test]
fn a_holder_refused_as_it_took_the_name_is_followed_once_a_call_anchors_it() {
    let other = atomos_testkit::run::command("sleep")
        .arg("60")
        .spawn()
        .expect("another program");
    for refuses in [false, true] {
        let mut world = World::new("console-anchored-late", Making::default());
        world.listen_for_ends();
        world.system.names(other.id());
        world.reexecuted();
        // The bus said the name's new owner to the service before the
        // call this makes: it was refused by then.
        world.served_so_far();
        world.system.names(std::process::id());
        if refuses {
            world.systemd.state.lock().expect("the state").fault = Fault::Unsubscribing;
        }
        let opened = world.open(vec![(
            interface::COMMAND,
            strings(&["/bin/sh", "-c", "echo up; exit 4"]),
        )]);
        if refuses {
            let refused = opened.expect_err("failed");
            let connection::Error::Refused { name, text } = refused else {
                panic!("{refused:?}");
            };
            assert_eq!(name, specified::FAILED.word());
            assert!(text.contains("not subscribed"), "{text}");
        } else {
            let mut answer = opened.expect("opened");
            let (mut terminal, unit) = Terminal::of(&mut answer);
            terminal.showing("up");
            assert_eq!(world.exited(PATIENCE), Some((unit, interface::EXITED, 4)));
        }
        world.end().expect("the service ends with its bus");
    }
    let mut other = other;
    other.kill().expect("killed");
    other.wait().expect("reaped");
}

/// An `Inspect` the manager cannot answer -- it refuses to say which unit
/// the shell is -- fails, and says the manager's refusal.
#[test]
fn an_inspection_the_manager_cannot_answer_fails_and_says_why() {
    let mut world = World::new(
        "console-uninspected",
        Making {
            state: State {
                fault: Fault::Unreadable,
                ..State::default()
            },
            ..Making::default()
        },
    );
    let refused = world
        .call(interface::INSPECT, vec![shell::unit_name([4; 16]).into()])
        .expect_err("failed");
    let connection::Error::Refused { name, text } = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(name, specified::FAILED.word());
    assert!(text.contains("too many"), "{text}");
    world.end().expect("the service ends with its bus");
}

/// Verifies: R22.35. Technique: partition -- transient, a file of the
/// person's under the Console's exact name, one that climbs out of `/usr`,
/// a drop-in of the person's on the image's unit. Oracle: specification --
/// the one proof of an installed app
/// (`atomos_systemd_client::unit::Unit::granted`) over the one judgement
/// of a unit the image installed, whose refusal names what refused it.
#[test]
fn a_caller_whose_unit_the_image_did_not_install_is_refused() {
    let home = "/home/anna/.config/systemd/user";
    let installed = console();
    let drop_in = format!("{home}/app-de.ts13.atomos.Console.service.d/override.conf");
    for (unit, why) in [
        (
            common::systemd::Unit {
                transient: true,
                ..installed.clone()
            },
            "is transient: made at run time, not installed".to_owned(),
        ),
        (
            common::systemd::Unit {
                fragment: format!("{home}/app-de.ts13.atomos.Console.service"),
                ..installed.clone()
            },
            format!(
                "is read from \"{home}/app-de.ts13.atomos.Console.service\", not from under /usr"
            ),
        ),
        (
            common::systemd::Unit {
                fragment: "/usr/../home/anna/unit.service".to_owned(),
                ..installed.clone()
            },
            "is read from \"/usr/../home/anna/unit.service\", not from under /usr".to_owned(),
        ),
        // A drop-in of the person's can give the image's unit another
        // ExecStart=.
        (
            common::systemd::Unit {
                drop_ins: vec![drop_in.clone()],
                ..installed.clone()
            },
            format!("is read from {drop_in:?}, not from under /usr"),
        ),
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
        assert_eq!(name, specified::ACCESS_DENIED.word());
        assert_eq!(
            text,
            format!(
                "the caller may not start a shell: the app de.ts13.atomos.Console's own unit by \
                 its name is not as the image installed it: the unit {CONSOLE} {why}"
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
    assert_eq!(name, specified::ACCESS_DENIED.word());
    assert_eq!(
        text,
        "the caller runs in no unit of the person's service manager"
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
    assert_eq!(name, specified::ACCESS_DENIED.word());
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
    assert_eq!(name, specified::ACCESS_DENIED.word());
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
    let status = caller.wait().expect("waited for");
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
            (specified::INVALID_ARGS.word(), said)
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
    assert_eq!(name, specified::FAILED.word());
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
    assert_eq!(name, specified::FAILED.word());
    assert_eq!(text, "the shell's unit did not start within 10s");
    assert!(asked.elapsed() >= atomos_console_host::manager::PATIENCE);
    world.end().expect("the service ends with its bus");
}

#[test]
fn a_manager_that_cannot_say_the_caller_s_unit_refuses_the_caller() {
    let mut world = World::new("console-busy", Making::default());
    world.systemd.state.lock().expect("the state").busy = Some(LIMITS_EXCEEDED);
    let refused = world.open(Vec::new()).expect_err("refused");
    let connection::Error::Refused { name, text } = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(name, specified::ACCESS_DENIED.word());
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
            // first. The job says its ID, for the test ends it.
            strings(&[
                "/bin/sh",
                "-c",
                "trap '' HUP; sleep 5 & echo left $!; exit 3",
            ]),
        )])
        .expect("opened");
    let (mut terminal, unit) = Terminal::of(&mut answer);
    let job: i32 = terminal.until("the job's ID", |seen| {
        let said = &seen[position(seen, b"left ")? + b"left ".len()..];
        let end = said.iter().position(|byte| !byte.is_ascii_digit())?;
        std::str::from_utf8(&said[..end]).ok()?.parse().ok()
    });
    assert_eq!(
        world.exited(PATIENCE),
        Some((unit.clone(), interface::EXITED, 3)),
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
    // The job, the shell's orphan now, is no child of the test's: the test
    // ends it by the ID it said, and waits until it has ended, so that its
    // program leaves nothing running as it ends.
    atomos_syscall_process::process::kill_process(
        atomos_syscall_process::process::Pid::from_raw(job).expect("a process ID"),
        atomos_syscall_process::process::Signal::KILL,
    )
    .expect("the job ended");
    assert!(
        atomos_testkit::processes::ended_within(job.unsigned_abs(), Timeout::Answer.duration())
            .expect("the wait for the job"),
        "the job has ended"
    );
    // Said in the journal too, with its code and status, once the
    // service is done.
    let (ended, said) = world.ended();
    ended.expect("the service ends with its bus");
    assert!(
        said.of(&CONSOLE_HOST_SHELL_ENDED)
            .iter()
            .any(|text| text.contains(&unit) && text.ends_with("code 1, status 3")),
        "{:?}",
        said.of(&CONSOLE_HOST_SHELL_ENDED)
    );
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
    // Killed by SIGTERM: `waitid(2)`'s `CLD_KILLED`, 2.
    assert_eq!(world.exited(PATIENCE), Some((unit, 2, 15)));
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
    terminal.showing("waiting");
    // Thrice its idle time without a call, and its shell runs: it does.
    assert_eq!(world.exited(Duration::from_millis(900)), None);
    assert!(!world.service.as_ref().expect("the service").is_finished());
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
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the second client's call put 100 ms into the first shell's start, a job of 300 ms; the event would be the manager's word that it was asked to start the shell, and the job's end held until the call was passed on"
        )]
        std::thread::sleep(Duration::from_millis(100));
        let mut client = Connection::open(&address, PATIENCE).expect("a second client");
        let call = Message::method_call(interface::PATH, interface::INSPECT)
            .and_then(|call| call.with_interface(interface::INTERFACE))
            .and_then(|call| call.with_destination(interface::NAME.word()))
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
        matches!(refused, connection::Error::Refused { name, .. } if name == specified::INVALID_ARGS.word())
    );
    world.end().expect("the service ends with its bus");
}

#[test]
fn what_is_no_method_of_the_service_s_is_refused_and_signals_are_passed_over() {
    let mut world = World::new("console-methods", Making::default());
    let refused = world.call("Close", Vec::new()).expect_err("refused");
    assert!(
        matches!(&refused, connection::Error::Refused { name, text } if name == specified::UNKNOWN_METHOD.word() && text == "there is no method \"Close\" here")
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
        matches!(refused, connection::Error::Refused { name, .. } if name == specified::UNKNOWN_METHOD.word())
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
    // Each refusal said, by the method refused.
    let refused = world.said.of(&CONSOLE_HOST_CALL_REFUSED);
    assert!(
        refused.iter().any(|text| text.contains("Close")),
        "{refused:?}"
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
    // The service lets its name go by closing its connection, which the bus
    // reads after the thread has ended, as it reads every connection: the
    // name is free once the bus says so, not once the thread is joined (a
    // request made before was answered "exists", 2026-12-27).
    assert!(
        world.let_go(PATIENCE),
        "the idle service let go of its name"
    );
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
    let mut system = Connection::open(world.system.address(), PATIENCE).expect("a connection");
    let settings = service::Settings {
        shell: "/bin/sh".into(),
        kernel: atomos_console_host::inspect::Kernel::default(),
        idle: Timeout::Answer.duration(),
    };
    let taken = service::run(
        (&mut second, &mut system),
        &settings,
        &mut Recording::default(),
    )
    .expect_err("taken");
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
        PROPERTIES,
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
    assert_eq!(
        world.exited(Duration::from_millis(300)),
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
    // Said as unknown, and asked again.
    assert!(
        world
            .said
            .of(&CONSOLE_HOST_SHELL_STATE_UNKNOWN)
            .iter()
            .any(|text| text.contains(&unit)),
        "{:?}",
        world.said.of(&CONSOLE_HOST_SHELL_STATE_UNKNOWN)
    );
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
        .and_then(|call| call.with_interface(specified::PEER))
        .and_then(|call| call.with_destination(interface::NAME.word()))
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
    assert_eq!(name, specified::ACCESS_DENIED.word());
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
    let played = SystemManager::played("console-unlisted");
    let mut connection = Connection::open(bus.address(), PATIENCE).expect("a connection");
    let mut system = Connection::open(played.address(), PATIENCE).expect("a connection");
    let settings = service::Settings {
        shell: "/bin/sh".into(),
        kernel: atomos_console_host::inspect::Kernel::default(),
        idle: Timeout::Answer.duration(),
    };
    let refused = service::run(
        (&mut connection, &mut system),
        &settings,
        &mut Recording::default(),
    )
    .expect_err("refused");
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

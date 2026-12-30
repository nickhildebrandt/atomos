// SPDX-License-Identifier: Apache-2.0

//! `atomos-init emergency` and `atomos-init rescue`
//! ([`atomos_init::emergency`]): the terminal's keys that signal blocked;
//! systemd's manager asked, over its private socket, which units failed
//! and what it does once the mode's unit ends; the version read from the
//! image, and from the kernel's line whether it is atomos Setup's start;
//! what is said written on the screen and every console the kernel writes
//! to, each by a thread of its own; and Enter, on any of them, waited for
//! -- and then the machine's start tried again, or, on a version on trial,
//! the unit ended, which starts the machine again.
//!
//! The unit runs as root, as `systemd-sulogin-shell` ran, unconfined: it
//! is asked to start the machine again.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_init::boot::Again;
use atomos_init::emergency::{
    self, Mode, RESTARTING, TRYING_AGAIN, keys_not_blocked, not_said_on, not_tried_again,
};
use atomos_systemd_client::manager::{self, Instance, Mode as Queued};
use atomos_systemd_client::service;
use atomos_systemd_client::unit::{self, ActiveState, UnitPath};

/// Where a machine in either mode is asked and spoken to.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Machine<'a> {
    /// systemd's manager, as a D-Bus address.
    pub(crate) manager: &'a str,
    /// The kernel's list of its consoles ([`emergency::KERNEL_CONSOLES`]).
    pub(crate) consoles: &'a str,
    /// Where each console is, by its name ([`emergency::DEVICES`]).
    pub(crate) devices: &'a str,
    /// The image's `os-release`.
    pub(crate) release: &'a str,
    /// The kernel's line, which says whether this is atomos Setup's start.
    pub(crate) cmdline: &'a str,
    /// How long the manager is given to answer each call, its connection
    /// made and the call answered together.
    pub(crate) within: Duration,
}

/// The machine this runs on: its manager's private socket, which root
/// speaks to with the system bus not started -- emergency mode starts
/// none -- and its own files. The manager is given the D-Bus reference
/// implementation's default for a call.
pub(crate) const THIS_MACHINE: Machine<'static> = Machine {
    manager: manager::PRIVATE_SOCKET,
    consoles: emergency::KERNEL_CONSOLES,
    devices: emergency::DEVICES,
    release: "/usr/lib/os-release",
    cmdline: "/proc/cmdline",
    within: Duration::from_secs(25),
};

/// What the manager answered.
struct Asked {
    /// The descriptions of the units it holds failed, in the order of
    /// their words and each once; or why it could not be asked.
    failed: Result<Vec<String>, String>,
    /// Where it starts the machine again once the mode's unit ends -- a
    /// version on trial -- when.
    trial: Option<Again>,
}

/// How long the last words before the mode's unit ends -- Enter heard --
/// are given to be written on every console: a console that holds what is
/// said on it (a serial line stopped by its peer) holds nothing else up.
const WRITTEN_WITHIN: Duration = Duration::from_secs(2);

/// A console spoken to: written by a thread of its own and read by
/// another, so that one whose output is held -- a serial line stopped by
/// `Ctrl-S` under `IXON`, or one with no peer -- holds only what is said on
/// it, never Enter on the others.
struct Console {
    /// The console.
    file: Arc<File>,
    /// What its writer writes, in order, each with whom to tell once it is
    /// written.
    texts: mpsc::Sender<(String, mpsc::Sender<()>)>,
}

impl Console {
    /// `file` spoken to, its writer started.
    fn spoken_to(file: File) -> Self {
        let file = Arc::new(file);
        let (texts, to_write) = mpsc::channel::<(String, mpsc::Sender<()>)>();
        let writing = Arc::clone(&file);
        std::thread::spawn(move || {
            for (text, written) in to_write {
                // A console that refuses it is left as it is: nothing else
                // is left to say it.
                (&*writing).write_all(text.as_bytes()).ok();
                written.send(()).ok();
            }
        });
        Self { file, texts }
    }
}

/// `mode` on `machine`: what is said written on each of its consoles, and
/// Enter waited for on any. The exit status: 0 once the start is tried
/// again or the unit ends to start the machine again, 1 where no console
/// is left to press Enter on -- none opened, what is said written to
/// `said_to` instead, the unit's own standard error, or every one ended.
/// Whether the terminal's keys that signal were `blocked` before
/// ([`crate::sys::keys_blocked`], called before any thread is made, so that
/// every thread has them blocked too) is said first where they were not.
pub(crate) fn entered(
    mode: Mode,
    machine: &Machine<'_>,
    blocked: Result<(), std::io::Error>,
    said_to: &mut impl std::io::Write,
) -> i32 {
    let mut notes = blocked
        .err()
        .map_or_default(|why| keys_not_blocked(&atomos_error::said(&why)));
    let asked = asked(mode, machine);
    let read = std::fs::read_to_string(machine.release);
    let version = atomos_init::slot::version_said(machine.release, read.as_deref());
    let setup = std::fs::read_to_string(machine.cmdline)
        .is_ok_and(|line| atomos_init::boot::asks_for_setup(&line));
    let listed = std::fs::read_to_string(machine.consoles).ok();
    let mut consoles = Vec::new();
    for name in emergency::consoles(listed.as_deref()) {
        let path = Path::new(machine.devices).join(name);
        match crate::sys::console(&path) {
            Ok(console) => consoles.push(Console::spoken_to(console)),
            Err(why) => notes.push_str(&not_said_on(
                &path.display().to_string(),
                &atomos_error::said(&why),
            )),
        }
    }
    // What the machine does said last, below the notes.
    notes.push_str(&emergency::said(
        mode,
        version.line(),
        asked.failed.as_deref().map_err(String::as_str),
        asked.trial.as_ref(),
        setup,
    ));
    let said = notes;
    if consoles.is_empty() {
        said_to.write_all(said.as_bytes()).ok();
        return 1;
    }
    on_every(&consoles, &said);
    let (heard, enter) = mpsc::channel();
    for console in &consoles {
        let (console, heard) = (Arc::clone(&console.file), heard.clone());
        std::thread::spawn(move || enter_waited(&console, &heard));
    }
    drop(heard);
    while enter.recv().is_ok() {
        // The unit ends after either: what is said first written.
        if asked.trial.is_some() {
            written_on_every(&consoles, RESTARTING, WRITTEN_WITHIN);
            return 0;
        }
        written_on_every(&consoles, TRYING_AGAIN, WRITTEN_WITHIN);
        match tried_again(machine, emergency::target(setup)) {
            Ok(()) => return 0,
            Err(why) => {
                on_every(&consoles, &not_tried_again(&why));
            }
        }
    }
    1
}

/// What the manager at `machine` says: the units it holds failed, and the
/// action it takes once `mode`'s unit ends. An action it does not answer
/// is taken as none: Enter then tries the start again, which ends the unit
/// all the same.
fn asked(mode: Mode, machine: &Machine<'_>) -> Asked {
    let mut connection = match PeerConnection::open(machine.manager, machine.within) {
        Ok(connection) => connection,
        Err(why) => {
            return Asked {
                failed: Err(format!(
                    "systemd's manager could not be reached: {}",
                    atomos_error::said(&why)
                )),
                trial: None,
            };
        }
    };
    let failed = manager::units_by_patterns(Instance::System, &[ActiveState::Failed], &[])
        .and_then(|call| call.on(&mut connection, machine.within))
        .map(|units| {
            let mut described: Vec<String> =
                units.into_iter().map(|unit| unit.description).collect();
            described.sort_unstable();
            described.dedup();
            described
        })
        .map_err(|why| atomos_error::said(&why));
    let path = UnitPath::of(mode.unit());
    let restarts = unit::SUCCESS_ACTION
        .of(Instance::System, &path)
        .and_then(|call| call.on(&mut connection, machine.within))
        .is_ok_and(|action| emergency::restarts(&action));
    // When it ends by itself: the unit's `RuntimeMaxSec=`, the trial's.
    let trial = restarts.then(|| {
        let runtime = service::RUNTIME_MAX
            .of(Instance::System, &path)
            .and_then(|call| call.on(&mut connection, machine.within));
        emergency::again(runtime.ok().and_then(emergency::runtime))
    });
    Asked { failed, trial }
}

/// The machine's start tried again: `target`, what the start started,
/// isolated, as `systemd-sulogin-shell` does it -- which stops the mode's
/// unit, and so ends this program. Where it was not queued, why.
fn tried_again(machine: &Machine<'_>, target: &str) -> Result<(), String> {
    let mut connection = PeerConnection::open(machine.manager, machine.within)
        .map_err(|why| atomos_error::said(&why))?;
    manager::start_unit(Instance::System, target, Queued::Isolate)
        .and_then(|call| call.on(&mut connection, machine.within))
        .map(|_| ())
        .map_err(|why| atomos_error::said(&why))
}

/// `text` handed to each of `consoles`' writers; what tells as each has
/// written it.
fn on_every(consoles: &[Console], text: &str) -> mpsc::Receiver<()> {
    let (written, writes) = mpsc::channel();
    for console in consoles {
        console.texts.send((text.to_owned(), written.clone())).ok();
    }
    writes
}

/// `text` handed to each of `consoles`' writers, and waited for until each
/// has written it or `within` has passed: how many wrote it by then.
fn written_on_every(consoles: &[Console], text: &str, within: Duration) -> usize {
    let writes = on_every(consoles, text);
    let until = Instant::now() + within;
    consoles
        .iter()
        .take_while(|_| {
            writes
                .recv_timeout(until.saturating_duration_since(Instant::now()))
                .is_ok()
        })
        .count()
}

/// Each line read on `console` -- a person's Enter -- told to `heard`,
/// until the console ends -- an error, or hung up -- or nobody hears it any
/// more. A read of nothing on a console not hung up is `Ctrl-D`, and the
/// console is read on.
fn enter_waited(console: &File, heard: &mpsc::Sender<()>) {
    let mut line = [0_u8; 256];
    let entered = |read: &[u8]| read.iter().any(|byte| matches!(byte, b'\n' | b'\r'));
    while let Ok(read) = (&*console).read(&mut line)
        && (read > 0 || crate::sys::hung_up(console).is_ok_and(|hung_up| !hung_up))
        && (!entered(line.get(..read).unwrap_or_default()) || heard.send(()).is_ok())
    {}
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::sync::mpsc;

    use atomos_dbus::authentication::Guid;
    use atomos_dbus::message::Message;
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::peer_to_peer::PeerConnection;
    use atomos_dbus::value::{Array, Value};
    use atomos_init::emergency::Mode;
    use atomos_testkit::timeout::Timeout;

    use super::{Machine, entered};

    /// A unit as the manager lists it, `(ssssssouso)`, failed.
    fn failed(name: &str, description: &str) -> Value {
        Value::Struct(vec![
            name.into(),
            description.into(),
            "loaded".into(),
            "failed".into(),
            "failed".into(),
            "".into(),
            Value::ObjectPath(ObjectPath::read("/org/freedesktop/systemd1/unit/a").expect("a")),
            Value::Uint32(0),
            "".into(),
            Value::ObjectPath(ObjectPath::read("/").expect("a path")),
        ])
    }

    /// A manager that answers the calls made of it on `socket`, one
    /// connection each, as a manager whose `failed` units are failed and
    /// whose mode's unit ends with `action`, each call told to `heard` by
    /// its member and body; `connections` of them, then it ends.
    fn a_manager(
        socket: &Path,
        failed_units: Vec<Value>,
        action: &'static str,
        connections: usize,
    ) -> (
        std::thread::JoinHandle<()>,
        mpsc::Receiver<(String, Vec<Value>)>,
    ) {
        a_manager_refusing(socket, failed_units, action, connections, &[])
    }

    /// [`a_manager`], which answers each call of `refused` by its member
    /// with nothing, an answer the client cannot read.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_manager_refusing(
        socket: &Path,
        failed_units: Vec<Value>,
        action: &'static str,
        connections: usize,
        refused: &'static [&'static str],
    ) -> (
        std::thread::JoinHandle<()>,
        mpsc::Receiver<(String, Vec<Value>)>,
    ) {
        let listener = UnixListener::bind(socket).expect("bound");
        let (heard, calls) = mpsc::channel();
        let manager = std::thread::spawn(move || {
            let within = Timeout::Answer.duration();
            for _ in 0..connections {
                let (stream, _) = listener.accept().expect("a connection");
                let mut connection =
                    PeerConnection::accept(stream.into(), Guid::new([7; 16]), within)
                        .expect("accepted");
                while let Ok(Some(call)) = connection.receive(within) {
                    let member = call.member().map_or_default(ToString::to_string);
                    let body = call.body().map_or_default(<[Value]>::to_vec);
                    let answer = Message::method_return(&call)
                        .and_then(|reply| {
                            reply.with_body(match member.as_str() {
                                // An answer of no value, where one is asked
                                // for: what the client takes as no answer.
                                refusal if refused.contains(&refusal) => Vec::new(),
                                "ListUnitsByPatterns" => {
                                    let element = failed("a", "A").type_of();
                                    vec![Value::Array(
                                        Array::new(element, failed_units.clone()).expect("units"),
                                    )]
                                }
                                // The unit's time on trial: the trial
                                // generator's `RuntimeMaxSec=15min`.
                                "Get" if body.get(1) == Some(&Value::from("RuntimeMaxUSec")) => {
                                    vec![Value::Variant(Box::new(Value::Uint64(900_000_000)))]
                                }
                                "Get" => vec![Value::Variant(Box::new(action.into()))],
                                _ => vec![Value::ObjectPath(
                                    ObjectPath::read("/org/freedesktop/systemd1/job/9")
                                        .expect("a job"),
                                )],
                            })
                        })
                        .expect("an answer");
                    let _ = heard.send((member, body));
                    // A send that fails ends the connection: its next
                    // receive fails too.
                    connection.send(&answer, within).ok();
                }
            }
        });
        (manager, calls)
    }

    /// A directory of the test's own.
    fn directory() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-init-entered-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// A console: a pseudo-terminal, its controlling side as a file the
    /// test reads what is said from and types on, and its number, the
    /// name the kernel's list gives it below `/dev/pts`.
    fn a_console() -> (std::fs::File, String) {
        let terminal = atomos_syscall::pseudo_terminal::open().expect("a pseudo-terminal");
        (
            std::fs::File::from(terminal.controller),
            terminal.number.to_string(),
        )
    }

    /// What `controller` shows, read until it holds `wanted`.
    fn shown_until(controller: &mut std::fs::File, wanted: &str) -> String {
        use atomos_syscall::event::{PollFd, PollFlags, poll};
        let mut shown = String::new();
        let mut buffer = [0_u8; 4096];
        while !shown.contains(wanted) {
            // Shown within the bound of an answer, or the program is held.
            let mut asked = [PollFd::new(&*controller, PollFlags::IN)];
            let ready = poll(&mut asked, Some(&Timeout::Answer.duration().into())).expect("polled");
            assert!(
                ready > 0,
                "nothing more was shown before {wanted:?}:\n{shown}"
            );
            let read = controller.read(&mut buffer).expect("read");
            assert!(read > 0, "the console ended before {wanted:?}:\n{shown}");
            // A terminal ends each line it shows with a carriage return.
            shown.push_str(&String::from_utf8_lossy(&buffer[..read]));
            shown = shown.replace("\r\n", "\n");
        }
        shown
    }

    #[test]
    fn what_failed_is_said_on_every_console_and_enter_on_any_tries_the_start_again() {
        let here = directory();
        let socket = here.path().join("private");
        let (manager, calls) = a_manager(
            &socket,
            vec![
                failed("srv.mount", "Broken Mount"),
                failed("b.service", "Another"),
                failed("srv.mount", "Broken Mount"),
            ],
            "none",
            2,
        );
        let ((mut first, one), (mut second, two)) = (a_console(), a_console());
        let consoles = here.path().join("active");
        std::fs::write(&consoles, format!("{one} {two}\n")).expect("written");
        let release = here.path().join("os-release");
        std::fs::write(&release, "IMAGE_VERSION=20261228T1200Z\n").expect("written");
        let address = format!("unix:path={}", socket.display());
        let (consoles, release) = (
            consoles.display().to_string(),
            release.display().to_string(),
        );
        let machine = Machine {
            manager: &address,
            consoles: &consoles,
            devices: "/dev/pts",
            release: &release,
            cmdline: "/nonexistent/cmdline",
            within: Timeout::Answer.duration(),
        };
        let status = std::thread::scope(|scope| {
            let program = scope.spawn(|| {
                let blocked = crate::sys::keys_blocked();
                let status = entered(Mode::Emergency, &machine, blocked, &mut Vec::new());
                (status, keys_blocked())
            });
            let wanted = "Enter tries its start again\n";
            for console in [&mut first, &mut second] {
                let shown = shown_until(console, wanted);
                assert!(
                    shown.contains("atomos-init: the version is 20261228T1200Z, as its image says")
                        && shown.contains(
                            "atomos cannot start: starting the system failed (\"Another\" and \
                             \"Broken Mount\" failed); choose the version before"
                        ),
                    "{shown}"
                );
            }
            second.write_all(b"\n").expect("Enter");
            let status = program.join().expect("the program");
            assert!(
                shown_until(&mut first, "the machine's start is tried again").contains("Enter")
            );
            status
        });
        // Ctrl-C, Ctrl-\ and Ctrl-Z's signals blocked for the program.
        assert_eq!(status, (0, true));
        manager.join().expect("the manager");
        let calls: Vec<(String, Vec<Value>)> = calls.try_iter().collect();
        assert_eq!(
            calls
                .iter()
                .map(|(member, _)| member.as_str())
                .collect::<Vec<_>>(),
            ["ListUnitsByPatterns", "Get", "StartUnit"]
        );
        assert_eq!(
            calls[1].1,
            [
                Value::from("org.freedesktop.systemd1.Unit"),
                Value::from("SuccessAction")
            ]
        );
        assert_eq!(
            calls[2].1,
            [Value::from("default.target"), Value::from("isolate")]
        );
    }

    #[test]
    fn on_trial_enter_ends_the_unit_which_starts_the_machine_again() {
        let here = directory();
        let socket = here.path().join("private");
        let (manager, calls) = a_manager(&socket, Vec::new(), "reboot", 1);
        let (mut console, number) = a_console();
        let consoles = here.path().join("active");
        std::fs::write(&consoles, format!("{number}\n")).expect("written");
        let address = format!("unix:path={}", socket.display());
        let consoles = consoles.display().to_string();
        let machine = Machine {
            manager: &address,
            consoles: &consoles,
            devices: "/dev/pts",
            release: "/nonexistent/os-release",
            cmdline: "/nonexistent/cmdline",
            within: Timeout::Answer.duration(),
        };
        let status = std::thread::scope(|scope| {
            let program = scope.spawn(|| entered(Mode::Rescue, &machine, Ok(()), &mut Vec::new()));
            let shown = shown_until(
                &mut console,
                "rescue mode: there is no login and no shell here\n",
            );
            // One step, the trial's, its time the unit's own.
            assert!(
                shown.contains("could not be read, and the version that runs is not known")
                    && shown.contains(
                        "atomos-init: rescue mode was asked for, and no unit failed; the machine \
                         starts again within 15 minutes and, once this version's tries are used \
                         up, starts the version before; pressing Enter starts it again sooner\n"
                    ),
                "{shown}"
            );
            console.write_all(b"\r").expect("Enter");
            let status = program.join().expect("the program");
            shown_until(
                &mut console,
                "atomos-init: Enter: the machine starts again\n",
            );
            status
        });
        assert_eq!(status, 0);
        manager.join().expect("the manager");
        // Nothing is started: the unit's end restarts the machine. Its time
        // was asked of the manager.
        let calls: Vec<(String, Vec<Value>)> = calls.try_iter().collect();
        assert!(calls.iter().all(|(member, _)| member != "StartUnit"));
        assert!(
            calls.iter().any(|(member, body)| member == "Get"
                && body.get(1) == Some(&Value::from("RuntimeMaxUSec"))),
            "{calls:?}"
        );
    }

    #[test]
    fn a_console_whose_output_is_held_holds_up_neither_what_is_said_nor_enter_on_another() {
        // Technique: fault injection -- a console whose output is never
        // taken, its buffer full, as a serial line stopped by `Ctrl-S` under
        // `IXON` or with no peer is. Oracle: the other console says it all
        // and its Enter tries the start again within the bound of an answer.
        let here = directory();
        let socket = here.path().join("private");
        let (manager, _) = a_manager(&socket, vec![failed("srv.mount", "Broken")], "none", 2);
        let (_held, held_number) = a_console();
        // The held console's buffer filled until a write would wait.
        let follower = std::fs::File::from(
            atomos_syscall::fs::open(
                Path::new("/dev/pts").join(&held_number),
                atomos_syscall::fs::OFlags::WRONLY
                    | atomos_syscall::fs::OFlags::NONBLOCK
                    | atomos_syscall::fs::OFlags::NOCTTY,
                atomos_syscall::fs::Mode::empty(),
            )
            .expect("the held console"),
        );
        let full = (0..4096).any(|_| {
            (&follower)
                .write(&[b'x'; 4096])
                .is_err_and(|error| error.kind() == std::io::ErrorKind::WouldBlock)
        });
        assert!(full, "the held console's buffer never filled");
        let (mut console, number) = a_console();
        let consoles = here.path().join("active");
        // The held console first, as the kernel may list it.
        std::fs::write(&consoles, format!("{held_number} {number}\n")).expect("written");
        // The program's own thread, which a held write would hold for ever:
        // the test waits for it within a bound.
        let leaked = |text: String| -> &'static str { Box::leak(text.into_boxed_str()) };
        let machine = Machine {
            manager: leaked(format!("unix:path={}", socket.display())),
            consoles: leaked(consoles.display().to_string()),
            devices: "/dev/pts",
            release: "/nonexistent/os-release",
            cmdline: "/nonexistent/cmdline",
            within: Timeout::Answer.duration(),
        };
        let (ended, status) = mpsc::channel();
        std::thread::spawn(move || {
            ended
                .send(entered(Mode::Emergency, &machine, Ok(()), &mut Vec::new()))
                .ok();
        });
        shown_until(&mut console, "Enter tries its start again\n");
        console.write_all(b"\n").expect("Enter");
        shown_until(&mut console, "the machine's start is tried again\n");
        assert_eq!(status.recv_timeout(Timeout::Answer.duration()), Ok(0));
        manager.join().expect("the manager");
    }

    #[test]
    fn with_no_manager_it_says_why_and_enter_asks_again_until_the_console_ends() {
        let here = directory();
        let (console, number) = a_console();
        let consoles = here.path().join("active");
        // The second of the kernel's consoles is none that opens: said.
        std::fs::write(&consoles, format!("{number} absent\n")).expect("written");
        let address = format!("unix:path={}", here.path().join("none").display());
        let consoles = consoles.display().to_string();
        let machine = Machine {
            manager: &address,
            consoles: &consoles,
            devices: "/dev/pts",
            release: "/nonexistent/os-release",
            cmdline: "/nonexistent/cmdline",
            within: Timeout::Answer.duration(),
        };
        let mut console = console;
        let status = std::thread::scope(|scope| {
            let program =
                scope.spawn(|| entered(Mode::Emergency, &machine, Ok(()), &mut Vec::new()));
            let shown = shown_until(&mut console, "Enter tries its start again\n");
            assert!(
                shown.contains(
                    "(which units failed is not known: systemd's manager could not be reached: "
                ) && shown.contains(
                    "atomos-init: nothing is said on /dev/pts/absent, which could \
                                     not be opened: "
                ),
                "{shown}"
            );
            console.write_all(b"\n").expect("Enter");
            let shown = shown_until(&mut console, "Enter asks again\n");
            assert!(
                shown.contains("atomos-init: the machine's start could not be tried again: "),
                "{shown}"
            );
            // The console ends: nobody can press Enter any more.
            drop(console);
            program.join().expect("the program")
        });
        assert_eq!(status, 1);
    }

    #[test]
    fn a_manager_that_does_not_answer_and_keys_not_blocked_are_said_and_enter_asks_again() {
        let here = directory();
        let socket = here.path().join("private");
        let refused = &["ListUnitsByPatterns", "StartUnit"];
        let (manager, _) = a_manager_refusing(&socket, Vec::new(), "none", 2, refused);
        let (mut console, number) = a_console();
        let consoles = here.path().join("active");
        std::fs::write(&consoles, format!("{number}\n")).expect("written");
        let address = format!("unix:path={}", socket.display());
        let consoles = consoles.display().to_string();
        let machine = Machine {
            manager: &address,
            consoles: &consoles,
            devices: "/dev/pts",
            release: "/nonexistent/os-release",
            cmdline: "/nonexistent/cmdline",
            within: Timeout::Answer.duration(),
        };
        let status = std::thread::scope(|scope| {
            let blocked = Err(std::io::Error::other("not blocked here"));
            let program =
                scope.spawn(|| entered(Mode::Emergency, &machine, blocked, &mut Vec::new()));
            let shown = shown_until(&mut console, "Enter tries its start again\n");
            // What could not be done is said first, what the machine does
            // last.
            assert!(
                shown.starts_with(
                    "atomos-init: the terminal's keys that end a program could not be blocked: \
                     not blocked here\n"
                ) && shown.contains("(which units failed is not known: "),
                "{shown}"
            );
            console.write_all(b"\n").expect("Enter");
            let shown = shown_until(&mut console, "Enter asks again\n");
            assert!(
                shown.contains("atomos-init: the machine's start could not be tried again: "),
                "{shown}"
            );
            drop(console);
            program.join().expect("the program")
        });
        assert_eq!(status, 1);
        manager.join().expect("the manager");
    }

    #[test]
    fn with_no_console_what_is_said_goes_to_its_own_standard_error() {
        let here = directory();
        let address = format!("unix:path={}", here.path().join("none").display());
        let devices = here.path().display().to_string();
        let machine = Machine {
            manager: &address,
            consoles: "/nonexistent/active",
            devices: &devices,
            release: "/nonexistent/os-release",
            cmdline: "/nonexistent/cmdline",
            within: Timeout::Answer.duration(),
        };
        let mut said = Vec::new();
        assert_eq!(entered(Mode::Emergency, &machine, Ok(()), &mut said), 1);
        let said = String::from_utf8(said).expect("text");
        assert!(
            said.contains("atomos-init: emergency mode: there is no login and no shell here")
                && said.contains("console, which could not be opened: "),
            "{said}"
        );
    }

    /// Whether the calling thread has `SIGINT`, `SIGQUIT` and `SIGTSTP`
    /// blocked, as proc(5)'s `SigBlk` of `/proc/thread-self/status` says it.
    fn keys_blocked() -> bool {
        let status = std::fs::read_to_string("/proc/thread-self/status").expect("its status");
        let blocked = status
            .lines()
            .find_map(|line| line.strip_prefix("SigBlk:"))
            .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
            .expect("its blocked signals");
        // A signal's bit is its number less one.
        [2_u32, 3, 20]
            .into_iter()
            .all(|signal| blocked & (1 << (signal - 1)) != 0)
    }

    #[test]
    fn atomos_setup_s_start_is_tried_again_as_setup_s_and_ctrl_d_ends_nothing() {
        let here = directory();
        let socket = here.path().join("private");
        let (manager, calls) = a_manager(&socket, vec![failed("srv.mount", "Broken")], "none", 2);
        let (mut console, number) = a_console();
        let consoles = here.path().join("active");
        std::fs::write(&consoles, format!("{number}\n")).expect("written");
        // Oracle: the line atomos Setup's profile of the UKI hands the
        // kernel, `boot::SETUP_PARAMETER` last.
        let cmdline = here.path().join("cmdline");
        std::fs::write(&cmdline, "ro quiet systemd.unit=atomos-setup.target\n").expect("written");
        let address = format!("unix:path={}", socket.display());
        let (consoles, cmdline) = (
            consoles.display().to_string(),
            cmdline.display().to_string(),
        );
        let machine = Machine {
            manager: &address,
            consoles: &consoles,
            devices: "/dev/pts",
            release: "/nonexistent/os-release",
            cmdline: &cmdline,
            within: Timeout::Answer.duration(),
        };
        let status = std::thread::scope(|scope| {
            let program =
                scope.spawn(|| entered(Mode::Emergency, &machine, Ok(()), &mut Vec::new()));
            let shown = shown_until(&mut console, "Enter tries its start again\n");
            assert!(
                shown.contains(
                    "atomos Setup cannot start: starting the system failed (\"Broken\" failed)"
                ),
                "{shown}"
            );
            // Ctrl-D, the end of input, a read of nothing, on the one
            // console: no end of it -- the program, left no console, would
            // end with 1 -- nor an Enter.
            console.write_all(b"\x04").expect("Ctrl-D");
            console.write_all(b"\n").expect("Enter");
            program.join().expect("the program")
        });
        assert_eq!(status, 0);
        manager.join().expect("the manager");
        let started: Vec<Vec<Value>> = calls
            .try_iter()
            .filter(|(member, _)| member == "StartUnit")
            .map(|(_, body)| body)
            .collect();
        assert_eq!(
            started,
            [vec![
                Value::from("atomos-setup.target"),
                Value::from("isolate")
            ]]
        );
    }
}

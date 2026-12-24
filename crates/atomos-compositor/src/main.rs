// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-compositor`: the atomos Desktop's compositor.
//!
//! `atomos-compositor` draws on the first DRM device's displays, in the
//! logind session it was started in, which opens the device
//! and the keyboards, mice and touchpads of its seat for it: it needs no
//! right of its own to any of them, and runs as the person whose session
//! it is. Every monitor connected to it is shown, side by side, the
//! built-in panel first, and a monitor plugged in or out is followed.
//! `--device PATH` names the DRM device; `--headless` draws on a
//! 1920x1080 framebuffer at 60 Hz instead, with no seat. `--shell PATH`
//! starts the shell's components from the program at `PATH` --
//! `/usr/lib/atomos/atomos-shell` on a desktop -- and keeps them running;
//! without it the compositor shows windows alone. `--kiosk` makes it a
//! kiosk's (`kiosk`): it serves one client at a time on `wayland-0` -- the
//! program its own unit starts -- full screen on the primary monitor,
//! keeps no key but the chord `--administrator-key CHORD` names, and turns
//! every monitor off after `--blank-after SECONDS` without input where
//! that is given; both come before `--kiosk`. `--greeter PATH` makes it the
//! login screen's (`shell::greeter`): it connects to the login daemon at
//! `--login-socket PATH`, which comes before `--greeter`, starts the
//! greeter at `PATH` -- `/usr/lib/atomos/atomos-greeter` on a machine -- on
//! that connection and on a Wayland socket it connected itself, serves it
//! alone, binds no socket for anybody else, and ends when the greeter ends,
//! with the greeter's exit status as its own. The keyboard's layout is the
//! machine's, as `/etc/default/keyboard` says it. On a DRM device it
//! takes the screen through the handover frame
//! (decision 0269) -- black, with the firmware's logo where the firmware
//! drew it, as `/sys/firmware/acpi/bgrt` describes it -- and reveals its
//! content once a client draws; asked to stop, it conceals the content
//! again before it ends. Its standard input, where
//! it is a virtual terminal, is the session's console, on which a switch of
//! the virtual terminal is made (`console`). It serves Wayland on the first
//! free `wayland-N` under `$XDG_RUNTIME_DIR`, a kiosk on `wayland-0`, and
//! names it in its line `<6>serving wayland-N on ...` -- a kiosk's
//! `<6>serving the kiosk on ..., at PATH`, a greeter's `<6>serving the
//! greeter alone on ...` -- said once it is ready, when it
//! also tells systemd it is (`READY=1`, where `NOTIFY_SOCKET` names
//! where), and that it is alive (`WATCHDOG=1`, every half of
//! `WATCHDOG_USEC`, where systemd watches it); it stops cleanly on SIGTERM,
//! SIGINT or SIGHUP -- as its session's display server, the person's
//! graphical session ended first (`ending`). Before it, it says what a failure in one client's request
//! ends: that client alone, built to unwind as the `release-compositor`
//! profile builds it, or, as a warning, the whole compositor where it was
//! built to abort. SIGUSR1 switches the check of every frame drawn by its
//! damage against it drawn whole on, and off again
//! (`atomos_compositor::compose`). It serves its privileged interfaces on
//! the session's bus, `DBUS_SESSION_BUS_ADDRESS`, where there is one
//! (`interfaces`). A desktop's keeps whether its session is locked in its
//! unit's file descriptor store, and one that comes back after a crash
//! starts locked where the session was locked (`lock_record`). Its lines go
//! to its standard error, as `sd-daemon(3)` prefixes them (`journal`); Mesa
//! may write its own lines there before it.

#![forbid(unsafe_code)]

use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_compositor::console::VirtualTerminal;
use atomos_compositor::ending;
use atomos_compositor::firmware_logo;
use atomos_compositor::frame_clock::FALLBACK_REFRESH_MILLIHERTZ;
use atomos_compositor::headless::Headless;
use atomos_compositor::input::keyboard::{self, Keyboard};
use atomos_compositor::input::{capabilities, layout};
use atomos_compositor::interfaces;
use atomos_compositor::interfaces::callers::Callers;
use atomos_compositor::journal::say;
use atomos_compositor::kiosk::{self, KIOSK_SOCKET, Kiosk};
use atomos_compositor::kms::{self, Kms};
use atomos_compositor::lock_record::{self, Record};
use atomos_compositor::login_daemon::{self, Unreachable};
use atomos_compositor::logind::{self, Logind};
use atomos_compositor::session::{self, Seat, Session};
use atomos_compositor::time::now_us;
use atomos_event_loop::{LoopHandle, Signals};
use atomos_journal::Priority;
use atomos_kiosk_options::Chord;
use atomos_wayland::socket::ListeningSocketSource;

/// The screen the command line asked for.
#[derive(Debug, PartialEq, Eq)]
enum Screen {
    Headless,
    Device(PathBuf),
}

/// What the compositor is: a desktop's, with the shell's program where the
/// command line named one; a kiosk's; or a greeter's, with the greeter's
/// program and the login daemon's socket -- `Login` its path as asked, the
/// connection made to it as served.
#[derive(Debug, PartialEq, Eq)]
enum Profile<Login = PathBuf> {
    Desktop { shell: Option<PathBuf> },
    Kiosk(Kiosk),
    Greeter { program: PathBuf, login: Login },
}

impl Profile {
    /// The profile served: a greeter's connected to the login daemon at
    /// the path asked, by this process, its session's leader
    /// ([`login_daemon::connected`]).
    fn connected(self) -> Result<Profile<UnixStream>, Unreachable> {
        Ok(match self {
            Self::Desktop { shell } => Profile::Desktop { shell },
            Self::Kiosk(kiosk) => Profile::Kiosk(kiosk),
            Self::Greeter { program, login } => Profile::Greeter {
                program,
                login: login_daemon::connected(&login)?,
            },
        })
    }
}

/// What the compositor was asked for: by its command line the screen, and
/// what the compositor is on it; by its environment the session's bus,
/// where it names one.
#[derive(Debug, PartialEq, Eq)]
struct Asked {
    screen: Screen,
    profile: Profile,
    /// `DBUS_SESSION_BUS_ADDRESS`, the bus the privileged interfaces are
    /// served on.
    bus: Option<String>,
}

/// Why the compositor did not start or stopped.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// An argument it does not know.
    #[error(
        "unknown argument {0:?}; known: --headless, --device PATH, --administrator-key CHORD, \
         --blank-after SECONDS, --login-socket PATH, --shell PATH, --kiosk, --greeter PATH"
    )]
    Unknown(String),
    /// `--device` without the path after it.
    #[error("--device needs the path of a DRM device")]
    NoDevicePath,
    /// `--shell` without the path after it.
    #[error("--shell needs the path of the shell's program")]
    NoShellPath,
    /// `--shell` with a path that is not absolute: the program is never
    /// looked for along `PATH` (CONTRIBUTING.md §15.16).
    #[error("--shell needs an absolute path, not {0:?}")]
    RelativeShellPath(PathBuf),
    /// `--greeter` without the path after it.
    #[error("--greeter needs the path of the greeter's program")]
    NoGreeterPath,
    /// `--greeter` with a path that is not absolute, as `--shell`.
    #[error("--greeter needs an absolute path, not {0:?}")]
    RelativeGreeterPath(PathBuf),
    /// `--login-socket` without the path after it.
    #[error("--login-socket needs the path of the login daemon's socket")]
    NoLoginSocket,
    /// `--greeter` without the login daemon's socket before it.
    #[error("--greeter needs the login daemon's socket: --login-socket PATH before it")]
    GreeterWithoutLogin,
    /// `--administrator-key` without the chord after it.
    #[error("--administrator-key needs a chord, as in Ctrl+Alt+F12")]
    NoChord,
    /// `--administrator-key` with what is no chord.
    #[error(transparent)]
    Chord(#[from] atomos_kiosk_options::Malformed),
    /// `--blank-after` without the seconds after it.
    #[error("--blank-after needs a number of seconds")]
    NoSeconds,
    /// `--blank-after` with what is no number of seconds.
    #[error(transparent)]
    Seconds(#[from] kiosk::NoSeconds),
    /// An option of a kiosk's with no `--kiosk` after it.
    #[error("{0} is a kiosk's, and needs --kiosk after it")]
    NotKiosk(&'static str),
    /// An option of a greeter's with no `--greeter` after it.
    #[error("{0} is a greeter's, and needs --greeter after it")]
    NotGreeter(&'static str),
    /// An argument after the one asked.
    #[error("unexpected argument {0:?}")]
    Unexpected(String),
    /// The headless screen could not be made.
    #[error(transparent)]
    Headless(atomos_graphics::Error),
    /// The DRM device could not be set up.
    #[error(transparent)]
    Kms(#[from] kms::Error),
    /// No keymap could be compiled.
    #[error(transparent)]
    Keyboard(#[from] keyboard::Error),
    /// The session in logind could not be had.
    #[error(transparent)]
    Logind(#[from] logind::Error),
    /// The session failed.
    #[error(transparent)]
    Session(#[from] session::Error),
    /// The process could not be made undumpable.
    #[error("the compositor could not be made undumpable")]
    Undumpable(#[source] atomos_syscall_process::Errno),
    /// A desktop's lock's record could not be kept where its unit keeps
    /// one: the session is not served without it.
    #[error(transparent)]
    Unkept(#[from] lock_record::Unkept),
    /// The monotonic clock, which the headless screen's frames are timed
    /// by, did not read.
    #[error("the monotonic clock could not be read")]
    Clock(#[from] atomos_syscall_process::Errno),
    /// What standard input is could not be read.
    #[error("the compositor's standard input could not be read as its console")]
    Console(#[source] std::io::Error),
    /// No socket could be bound.
    #[error("no Wayland socket could be bound")]
    Socket(#[source] wayland_server::BindError),
    /// A kiosk's socket could not be opened to its group.
    #[error("the kiosk's socket could not be opened to its group")]
    SocketMode(#[source] std::io::Error),
    /// The login daemon could not be reached, for the greeter.
    #[error(transparent)]
    Login(#[from] Unreachable),
}

fn main() -> ExitCode {
    match run() {
        Ok(status) => ExitCode::from(status),
        Err(error) => {
            say(Priority::Error, &atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

/// What a failure in one client's request ends, as the build decides it:
/// built to unwind -- the `release-compositor` profile, and every test's
/// build -- the compositor catches it and ends that client alone
/// (`atomos_wayland::clients`); built to abort, as the workspace's
/// `release` profile is, the process ends with every client.
const ISOLATION: (Priority, &str) = if cfg!(panic = "unwind") {
    (
        Priority::Info,
        "a failure in one client's request ends that client alone: built to unwind",
    )
} else {
    (
        Priority::Warning,
        "a failure in one client's request ends the compositor: built to abort, not with the \
         release-compositor profile",
    )
};

/// Runs the compositor as it was asked, to its end: its exit status, a
/// greeter's where it served one.
fn run() -> Result<u8, Error> {
    say(ISOLATION.0, ISOLATION.1);
    // Undumpable before the lock's record is taken back or made: no other
    // process of the person's opens it anew through this process's
    // `/proc/<pid>/fd`, or changes its mode there, nor reads this process's
    // memory -- as the secret service keeps its own (`lock_record`).
    atomos_syscall::process::set_dumpable(false).map_err(Error::Undumpable)?;
    // Then, before anything of the process's makes a descriptor: what
    // systemd kept for the compositor before this one, its lock's record.
    let handed = lock_record::handed(
        std::env::var("LISTEN_PID").ok().as_deref(),
        std::env::var("LISTEN_FDS").ok().as_deref(),
        std::env::var("LISTEN_FDNAMES").ok().as_deref(),
        std::process::id(),
    )?;
    // Whatever is served: a kiosk and a greeter keep no record, but what
    // they were handed and could not take is said all the same.
    if let Some((priority, line)) = handed.said() {
        say(priority, line);
    }
    let asked = asked(
        std::env::args().skip(1),
        std::env::var("DBUS_SESSION_BUS_ADDRESS").ok(),
    )?;
    // Before the screen is taken: a daemon not there leaves it as it is.
    let profile = asked.profile.connected()?;
    // Before the screen is taken too: a desktop's lock's record kept, or the
    // compositor ends with the screen and the seat as they are -- a record
    // that cannot be kept takes no screen at each restart only to let it go.
    let record = match &profile {
        Profile::Desktop { .. } => Some(Record::kept(
            std::env::var("NOTIFY_SOCKET").ok().as_deref(),
            std::env::var("FDSTORE").ok().as_deref(),
            handed,
        )?),
        Profile::Kiosk(_) | Profile::Greeter { .. } => None,
    };
    // Before the screen, whose driver starts threads of its own.
    let signals = session::signals()?;
    let serving = Serving {
        signals,
        keyboard: machine_keyboard()?,
        profile,
        bus: asked.bus,
        firmware: None,
        record,
    };
    match asked.screen {
        Screen::Headless => {
            let size = atomos_graphics::Size {
                width: 1920,
                height: 1080,
            };
            let screen = Headless::new(size, FALLBACK_REFRESH_MILLIHERTZ, now_us()?)
                .map_err(Error::Headless)?;
            serve(screen, serving, None)
        }
        Screen::Device(path) => {
            let seat = Seat::new(Logind::connect(None)?)?;
            let (card, number) = seat.take_device(&path)?;
            // The screen was the firmware's, or another session's.
            let serving = Serving {
                firmware: Some(PathBuf::from(firmware_logo::DIRECTORY)),
                ..serving
            };
            serve(Kms::new(card, &path, number)?, serving, Some(seat))
        }
    }
}

/// The machine's keyboard, what was said of it said.
fn machine_keyboard() -> Result<Keyboard, Error> {
    let (keyboard, said) = Keyboard::machine(
        std::fs::read_to_string(layout::PATH),
        capabilities::of_devices(Path::new(capabilities::DEVICES)),
    )?;
    for (priority, line) in said {
        say(priority, &line);
    }
    Ok(keyboard)
}

/// What every screen is served with, whichever the command line asked for.
struct Serving {
    /// SIGTERM, SIGINT and SIGHUP, and the check's SIGUSR1, blocked before
    /// the screen's driver starts its threads.
    signals: Signals,
    /// The machine's keyboard layout.
    keyboard: Keyboard,
    /// What the compositor is.
    profile: Profile<UnixStream>,
    /// The session's bus, where the environment named one.
    bus: Option<String>,
    /// The directory of the firmware's BGRT, for a screen the firmware or
    /// another session handed over: a DRM device's (decision 0269).
    firmware: Option<PathBuf>,
    /// A desktop's lock's record, kept.
    record: Option<Record>,
}

/// Serves Wayland on `screen`, its keys read by `serving`'s keyboard from
/// `seat`'s devices where it has one, as the desktop's -- its lock kept
/// across a restart, the shell's components started from `serving`'s shell
/// where it names a program --, as a kiosk's, or as a greeter's, and its
/// privileged interfaces served on `serving`'s bus where it names one,
/// until SIGTERM, SIGINT or SIGHUP -- or a greeter's end --, then ended
/// ([`ending`]); says that it serves first, and the outputs it serves on --
/// what the screen found of its monitors follows among the session's lines
/// -- and tells systemd. Its exit status: a greeter's where it served one.
fn serve<S: session::Screen + 'static>(
    screen: S,
    serving: Serving,
    seat: Option<Seat>,
) -> Result<u8, Error> {
    let Serving {
        signals,
        keyboard,
        profile,
        bus,
        firmware,
        record,
    } = serving;
    let shown: Vec<String> = screen
        .heads()
        .iter()
        .map(|head| {
            format!(
                "{}, {} at {}.{:03} Hz",
                head.name,
                head.size,
                head.refresh_millihertz / 1000,
                head.refresh_millihertz % 1000
            )
        })
        .collect();
    let mut session = Session::new(screen, keyboard, seat)?;
    // Before any client is served and any frame drawn: a desktop that comes
    // back to a session left locked starts locked.
    if let Some(mut record) = record {
        for (priority, line) in record.take_said() {
            say(priority, &line);
        }
        let start = record.start();
        say(
            if start.is_locked() {
                Priority::Notice
            } else {
                Priority::Info
            },
            start.said(),
        );
        session.keep_lock(record);
    }
    let (priority, line) = session.serve_dmabuf();
    say(priority, &line);
    session.set_console(VirtualTerminal::standard_input().map_err(Error::Console)?);
    // The screen is taken through the handover frame (decision 0269), which
    // waits for the shell or the greeter, a client of the compositor's own;
    // a desktop without a shell, and a kiosk, whose program its own unit
    // starts, start none, and reveal the content from the first frame.
    let awaits_a_client = matches!(
        &profile,
        Profile::Desktop { shell: Some(_) } | Profile::Greeter { .. }
    );
    session.take_screen_from(firmware.as_deref(), awaits_a_client, now_us()?);
    let (socket, serving) = bound(&mut session, &profile, &shown.join("; "))?;
    // The loop first: from here SIGTERM, SIGINT and SIGHUP are its own, and
    // stop the compositor cleanly, socket removed, however soon they come.
    let mut event_loop = session::event_loop(&mut session, signals)?;
    let listening = match socket {
        Some(socket) => Some(session::listen(&event_loop.handle(), socket)?),
        None => None,
    };
    // A greeter's serves nobody but its greeter: no interface either.
    if matches!(&profile, Profile::Greeter { .. }) {
        say(Priority::Info, NO_INTERFACE_FOR_A_GREETER);
    } else {
        serve_interfaces(&event_loop.handle(), bus.clone())?;
    }
    say(Priority::Info, &session.machine().said());
    // Said at once: what starts the compositor waits for this line, or for
    // systemd to be told.
    say(Priority::Info, &serving);
    let told = std::env::var("NOTIFY_SOCKET").ok();
    if let Err(error) = atomos_journal::notify::notify(told.as_deref(), "READY=1") {
        say(
            Priority::Warning,
            &format!(
                "systemd could not be told the compositor is ready: {}",
                atomos_error::said(&error)
            ),
        );
    }
    // After the loop, which watches each component's pidfd from its first
    // turn on.
    match profile {
        Profile::Desktop {
            shell: Some(program),
        } => session.start_shell(&program, now_us()?),
        Profile::Greeter { program, login } => session.start_greeter(&program, login),
        Profile::Desktop { shell: None } | Profile::Kiosk(_) => {}
    }
    session::serve(
        &mut session,
        &mut event_loop,
        say,
        &mut atomos_journal::notify::Systemd::of_the_process(),
    )?;
    // Asked to stop: the session ends before the screen is given back.
    ending::end(
        &mut session,
        &mut event_loop,
        listening,
        bus.as_deref(),
        say,
    )?;
    Ok(session
        .greeter_ended()
        .map_or(0, atomos_compositor::shell::greeter::Ended::status))
}

/// The socket `session` serves as `profile` says, on the outputs `shown`,
/// and the line that says it serves: the first free `wayland-N` for a
/// desktop's; `wayland-0`, open to its group, for a kiosk's, whose program
/// finds the compositor at that name, as its unit names it; none at all for
/// a greeter's, whose one client comes on the socket the compositor
/// connected itself.
fn bound<S: session::Screen + 'static, Login>(
    session: &mut Session<S>,
    profile: &Profile<Login>,
    shown: &str,
) -> Result<(Option<ListeningSocketSource>, String), Error> {
    Ok(match profile {
        Profile::Desktop { .. } => {
            let socket = ListeningSocketSource::bind_free().map_err(Error::Socket)?;
            let serving = format!("serving {} on {shown}", socket.name());
            (Some(socket), serving)
        }
        Profile::Greeter { .. } => (None, format!("serving the greeter alone on {shown}")),
        Profile::Kiosk(kiosk) => {
            session.set_kiosk(*kiosk, now_us()?);
            let socket = ListeningSocketSource::bind(KIOSK_SOCKET).map_err(Error::Socket)?;
            // Bound: the runtime directory is set.
            let path = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap_or_default())
                .join(KIOSK_SOCKET);
            // The program runs as an account of its own, in the
            // compositor's group: the socket is the group's to connect to,
            // which connect(2) asks write permission on it for. Everything
            // else the compositor makes stays its own.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(KIOSK_SOCKET_MODE))
                .map_err(Error::SocketMode)?;
            let serving = format!("serving the kiosk on {shown}, at {}", path.display());
            (Some(socket), serving)
        }
    })
}

/// What a greeter's compositor says of the privileged interfaces: it
/// serves none, whatever bus it is given -- nobody but its greeter is
/// answered.
const NO_INTERFACE_FOR_A_GREETER: &str =
    "the privileged interfaces are not served: a greeter's compositor answers its greeter alone";

/// Serves the privileged interfaces on the session's bus at `address`, in
/// the loop of `handle`, once a thread of their own opened them. Without a
/// bus -- a headless run outside a session -- the compositor runs without
/// them, and says so.
fn serve_interfaces<S: session::Screen + 'static>(
    handle: &LoopHandle<Session<S>>,
    address: Option<String>,
) -> Result<(), Error> {
    let Some(address) = address else {
        say(
            Priority::Notice,
            "no session bus (DBUS_SESSION_BUS_ADDRESS): the privileged interfaces are not served",
        );
        return Ok(());
    };
    interfaces::start(handle, address, Callers::machine(), say)?;
    Ok(())
}

/// The mode of a kiosk's socket: the compositor's, and its group's -- the
/// program's -- to connect to; nobody else's.
const KIOSK_SOCKET_MODE: u32 = 0o660;

/// An option a profile takes before its word, each once: a kiosk's before
/// `--kiosk`, a greeter's before `--greeter`. Each knows its word and its
/// profile: neither hangs on an order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Preceding {
    /// `--administrator-key CHORD`, a kiosk's.
    AdministratorKey,
    /// `--blank-after SECONDS`, a kiosk's.
    BlankAfter,
    /// `--login-socket PATH`, a greeter's.
    LoginSocket,
}

impl Preceding {
    /// Every one.
    const ALL: [Self; 3] = [Self::AdministratorKey, Self::BlankAfter, Self::LoginSocket];

    /// Its word on the command line.
    const fn word(self) -> &'static str {
        match self {
            Self::AdministratorKey => "--administrator-key",
            Self::BlankAfter => "--blank-after",
            Self::LoginSocket => "--login-socket",
        }
    }

    /// The one whose word `argument` is.
    fn named(argument: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|option| option.word() == argument)
    }

    /// Whether it is a greeter's, not a kiosk's.
    const fn is_a_greeter_s(self) -> bool {
        match self {
            Self::LoginSocket => true,
            Self::AdministratorKey | Self::BlankAfter => false,
        }
    }
}

/// What the compositor was asked: by the command line's `arguments`, the
/// screen first, where they name one; then a kiosk's or a greeter's
/// options, each once, where they name them; then the shell, the kiosk or
/// the greeter, where they name one; by its environment, the session's
/// `bus`, where it names one.
fn asked(arguments: impl Iterator<Item = String>, bus: Option<String>) -> Result<Asked, Error> {
    let mut arguments = arguments.peekable();
    let screen = if arguments
        .next_if(|argument| argument == "--headless")
        .is_some()
    {
        Screen::Headless
    } else if arguments
        .next_if(|argument| argument == "--device")
        .is_some()
    {
        Screen::Device(PathBuf::from(arguments.next().ok_or(Error::NoDevicePath)?))
    } else {
        Screen::Device(PathBuf::from("/dev/dri/card0"))
    };
    let mut kiosk = Kiosk::default();
    let mut login = None;
    let mut options = Vec::new();
    while let Some(option) = arguments
        .peek()
        .and_then(|argument| Preceding::named(argument))
        .filter(|option| !options.contains(option))
    {
        arguments.next();
        match option {
            Preceding::AdministratorKey => {
                let chord = arguments.next().ok_or(Error::NoChord)?;
                kiosk.administrator_key = Some(Chord::read(&chord)?);
            }
            Preceding::BlankAfter => {
                let seconds = arguments.next().ok_or(Error::NoSeconds)?;
                kiosk.blank_after_us = Some(kiosk::blank_after_us(&seconds)?);
            }
            Preceding::LoginSocket => {
                login = Some(PathBuf::from(arguments.next().ok_or(Error::NoLoginSocket)?));
            }
        }
        options.push(option);
    }
    let profile = match arguments.next().as_deref() {
        None => Profile::Desktop { shell: None },
        Some("--shell") => {
            let program = PathBuf::from(arguments.next().ok_or(Error::NoShellPath)?);
            if !program.is_absolute() {
                return Err(Error::RelativeShellPath(program));
            }
            Profile::Desktop {
                shell: Some(program),
            }
        }
        Some("--kiosk") => Profile::Kiosk(kiosk),
        Some("--greeter") => {
            let program = PathBuf::from(arguments.next().ok_or(Error::NoGreeterPath)?);
            if !program.is_absolute() {
                return Err(Error::RelativeGreeterPath(program));
            }
            Profile::Greeter {
                program,
                login: login.ok_or(Error::GreeterWithoutLogin)?,
            }
        }
        Some(other) => return Err(unread(other)),
    };
    // Each option read is its profile's.
    for option in options {
        match (&profile, option.is_a_greeter_s()) {
            (Profile::Kiosk(_), false) | (Profile::Greeter { .. }, true) => {}
            (_, false) => return Err(Error::NotKiosk(option.word())),
            (_, true) => return Err(Error::NotGreeter(option.word())),
        }
    }
    match arguments.next() {
        None => Ok(Asked {
            screen,
            profile,
            bus,
        }),
        Some(extra) => Err(unread(&extra)),
    }
}

/// Why `argument` was not read where it stands: an option the compositor
/// knows, or a word, out of its place; or an option it does not know.
fn unread(argument: &str) -> Error {
    let known = ["--headless", "--device", "--shell", "--kiosk", "--greeter"];
    if argument.starts_with("--")
        && !known.contains(&argument)
        && Preceding::named(argument).is_none()
    {
        Error::Unknown(argument.to_owned())
    } else {
        Error::Unexpected(argument.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_compositor::kiosk::Kiosk;
    use atomos_kiosk_options::Chord;

    use super::{Asked, Error, Preceding, Profile, Screen, asked};

    fn read(arguments: &[&str]) -> Result<Asked, Error> {
        asked(
            arguments.iter().map(|argument| (*argument).to_owned()),
            None,
        )
    }

    fn refused(arguments: &[&str]) -> String {
        read(arguments).err().map_or_else(
            || panic!("{arguments:?} was read"),
            |error| error.to_string(),
        )
    }

    fn desktop(screen: Screen, shell: Option<&str>) -> Asked {
        Asked {
            screen,
            profile: Profile::Desktop {
                shell: shell.map(PathBuf::from),
            },
            bus: None,
        }
    }

    #[test]
    fn no_argument_draws_on_the_first_drm_device() {
        let card = Screen::Device(PathBuf::from("/dev/dri/card0"));
        assert_eq!(read(&[]).ok(), Some(desktop(card, None)));
        assert_eq!(
            read(&["--headless"]).ok(),
            Some(desktop(Screen::Headless, None))
        );
    }

    #[test]
    fn the_session_s_bus_is_the_environment_s_beside_whatever_the_command_line_asks() {
        let bus = String::from("unix:path=/run/atomos-desktop/bus");
        for (arguments, screen, profile) in [
            (
                &[][..],
                Screen::Device(PathBuf::from("/dev/dri/card0")),
                Profile::Desktop { shell: None },
            ),
            (
                &["--headless", "--shell", "/usr/lib/atomos/atomos-shell"][..],
                Screen::Headless,
                Profile::Desktop {
                    shell: Some(PathBuf::from("/usr/lib/atomos/atomos-shell")),
                },
            ),
            (
                &["--headless", "--kiosk"][..],
                Screen::Headless,
                Profile::Kiosk(Kiosk::default()),
            ),
        ] {
            assert_eq!(
                asked(
                    arguments.iter().map(|argument| (*argument).to_owned()),
                    Some(bus.clone())
                )
                .ok(),
                Some(Asked {
                    screen,
                    profile,
                    bus: Some(bus.clone())
                })
            );
        }
    }

    #[test]
    fn the_shell_s_program_follows_the_screen_or_stands_alone() {
        let shell = Some("/usr/lib/atomos/atomos-shell");
        assert_eq!(
            read(&[
                "--device",
                "/dev/dri/card1",
                "--shell",
                "/usr/lib/atomos/atomos-shell"
            ])
            .ok(),
            Some(desktop(
                Screen::Device(PathBuf::from("/dev/dri/card1")),
                shell
            ))
        );
        assert_eq!(
            read(&["--shell", "/usr/lib/atomos/atomos-shell"]).ok(),
            Some(desktop(
                Screen::Device(PathBuf::from("/dev/dri/card0")),
                shell
            ))
        );
        for (arguments, said) in [
            (
                &["--shell"][..],
                "--shell needs the path of the shell's program",
            ),
            (
                &["--shell", "atomos-shell"][..],
                "--shell needs an absolute path, not \"atomos-shell\"",
            ),
            (&["--device"][..], "--device needs the path of a DRM device"),
            (
                &["--headless", "--headless"][..],
                "unexpected argument \"--headless\"",
            ),
            (
                &["--headless", "--shell", "/x", "more"][..],
                "unexpected argument \"more\"",
            ),
            (&["--headless", "word"][..], "unexpected argument \"word\""),
            (
                &["--window"][..],
                "unknown argument \"--window\"; known: --headless, --device PATH, \
                 --administrator-key CHORD, --blank-after SECONDS, --login-socket PATH, \
                 --shell PATH, --kiosk, --greeter PATH",
            ),
        ] {
            assert_eq!(refused(arguments), said, "{arguments:?}");
        }
    }

    #[test]
    fn a_kiosk_comes_last_with_its_options_before_it() {
        assert_eq!(
            read(&[
                "--headless",
                "--blank-after",
                "600",
                "--administrator-key",
                "Ctrl+Alt+F12",
                "--kiosk"
            ])
            .ok(),
            Some(Asked {
                screen: Screen::Headless,
                profile: Profile::Kiosk(Kiosk {
                    administrator_key: Chord::read("Ctrl+Alt+F12").ok(),
                    blank_after_us: Some(600_000_000),
                }),
                bus: None,
            })
        );
        // Without a screen named, and without the kiosk's options.
        assert_eq!(
            read(&["--kiosk"]).ok(),
            Some(Asked {
                screen: Screen::Device(PathBuf::from("/dev/dri/card0")),
                profile: Profile::Kiosk(Kiosk::default()),
                bus: None,
            })
        );
    }

    #[test]
    fn a_kiosk_s_options_are_read_once_each_and_only_for_a_kiosk() {
        for (arguments, said) in [
            (
                &["--kiosk", "/usr/bin/foot"][..],
                "unexpected argument \"/usr/bin/foot\"",
            ),
            (
                &["--kiosk", "--headless"][..],
                "unexpected argument \"--headless\"",
            ),
            (
                &["--administrator-key"][..],
                "--administrator-key needs a chord, as in Ctrl+Alt+F12",
            ),
            (
                &["--administrator-key", "Ctrl+F2", "--kiosk"][..],
                "\"Ctrl+F2\" is not a key chord: two or more of Ctrl, Alt, Shift and Super, in \
                 that order, and a function key from F1 to F12, joined by + -- Ctrl+Alt+F12",
            ),
            (
                &["--blank-after"][..],
                "--blank-after needs a number of seconds",
            ),
            (
                &["--blank-after", "0", "--kiosk"][..],
                "\"0\" is no number of seconds from 1 to 86400",
            ),
            (
                &["--blank-after", "5", "--blank-after", "6", "--kiosk"][..],
                "unexpected argument \"--blank-after\"",
            ),
            (
                &["--blank-after", "5"][..],
                "--blank-after is a kiosk's, and needs --kiosk after it",
            ),
            (
                &["--administrator-key", "Ctrl+Alt+F2", "--shell", "/x"][..],
                "--administrator-key is a kiosk's, and needs --kiosk after it",
            ),
        ] {
            assert_eq!(refused(arguments), said, "{arguments:?}");
        }
    }

    #[test]
    fn a_greeter_comes_last_with_the_login_daemon_s_socket_before_it() {
        assert_eq!(
            read(&[
                "--headless",
                "--login-socket",
                "/run/atomos-login/io.atomos.Login",
                "--greeter",
                "/usr/lib/atomos/atomos-greeter"
            ])
            .ok(),
            Some(Asked {
                screen: Screen::Headless,
                profile: Profile::Greeter {
                    program: PathBuf::from("/usr/lib/atomos/atomos-greeter"),
                    login: PathBuf::from("/run/atomos-login/io.atomos.Login"),
                },
                bus: None,
            })
        );
    }

    #[test]
    fn each_preceding_option_is_named_by_its_word_and_belongs_to_its_profile() {
        // Partition of the options before a profile's word: each read by
        // its own word, whatever the order of `ALL`, and each its one
        // profile's -- `--login-socket` the greeter's, the others the
        // kiosk's; a word of none is no option.
        for (word, option, greeter_s) in [
            ("--administrator-key", Preceding::AdministratorKey, false),
            ("--blank-after", Preceding::BlankAfter, false),
            ("--login-socket", Preceding::LoginSocket, true),
        ] {
            assert_eq!(Preceding::named(word), Some(option), "{word}");
            assert_eq!(option.word(), word);
            assert_eq!(option.is_a_greeter_s(), greeter_s, "{word}");
        }
        assert_eq!(Preceding::ALL.len(), 3);
        for word in ["--kiosk", "--greeter", "--login", "login-socket"] {
            assert_eq!(Preceding::named(word), None, "{word}");
        }
    }

    #[test]
    fn a_greeter_s_option_is_read_once_and_only_for_a_greeter() {
        // Partition: each part missing, out of its place, or another
        // profile's.
        for (arguments, said) in [
            (
                &["--greeter"][..],
                "--greeter needs the path of the greeter's program",
            ),
            (
                &["--login-socket", "/s", "--greeter", "atomos-greeter"][..],
                "--greeter needs an absolute path, not \"atomos-greeter\"",
            ),
            (
                &["--greeter", "/usr/lib/atomos/atomos-greeter"][..],
                "--greeter needs the login daemon's socket: --login-socket PATH before it",
            ),
            (
                &["--login-socket"][..],
                "--login-socket needs the path of the login daemon's socket",
            ),
            (
                &["--login-socket", "/s"][..],
                "--login-socket is a greeter's, and needs --greeter after it",
            ),
            (
                &["--login-socket", "/s", "--kiosk"][..],
                "--login-socket is a greeter's, and needs --greeter after it",
            ),
            (
                &["--login-socket", "/s", "--shell", "/x"][..],
                "--login-socket is a greeter's, and needs --greeter after it",
            ),
            (
                &[
                    "--blank-after",
                    "5",
                    "--login-socket",
                    "/s",
                    "--greeter",
                    "/g",
                ][..],
                "--blank-after is a kiosk's, and needs --kiosk after it",
            ),
            (
                &[
                    "--login-socket",
                    "/s",
                    "--login-socket",
                    "/t",
                    "--greeter",
                    "/g",
                ][..],
                "unexpected argument \"--login-socket\"",
            ),
            (
                &["--login-socket", "/s", "--greeter", "/g", "more"][..],
                "unexpected argument \"more\"",
            ),
        ] {
            assert_eq!(refused(arguments), said, "{arguments:?}");
        }
    }

    #[test]
    fn a_greeter_s_daemon_not_there_is_said_with_its_path() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("io.atomos.Login");
        let profile = Profile::Greeter {
            program: PathBuf::from("/usr/lib/atomos/atomos-greeter"),
            login: path.clone(),
        };
        let refused = profile.connected().expect_err("nobody listens");
        assert_eq!(
            refused.to_string(),
            format!(
                "the login daemon could not be reached at {}",
                path.display()
            )
        );
        // The other profiles connect to nothing.
        assert!(matches!(
            Profile::Kiosk(Kiosk::default()).connected(),
            Ok(Profile::Kiosk(_))
        ));
        assert!(matches!(
            Profile::Desktop { shell: None }.connected(),
            Ok(Profile::Desktop { shell: None })
        ));
    }

    proptest::proptest! {
        // Every chord a kiosk's configuration accepts -- and writes, as its
        // module hands it on -- is the chord the compositor takes: one
        // grammar for both (atomos_kiosk_options).
        #[test]
        fn every_chord_the_configuration_writes_is_the_kiosk_s_chord(
            held in proptest::array::uniform4(proptest::prelude::any::<bool>()),
            function in 1_u8..=12,
        ) {
            if let Some(chord) = Chord::new(held, function) {
                let written = chord.to_string();
                let asked = read(&["--administrator-key", &written, "--kiosk"]).ok();
                proptest::prop_assert_eq!(
                    asked.map(|asked| asked.profile),
                    Some(Profile::Kiosk(Kiosk {
                        administrator_key: Some(chord),
                        blank_after_us: None,
                    }))
                );
            }
        }
    }
}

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
//! that is given; both come before `--kiosk`. The keyboard's layout is the
//! machine's, as `/etc/default/keyboard` says it. On a DRM device it takes the
//! screen through the handover frame (decision 0269) -- black, with the
//! firmware's logo where the firmware drew it, as `/sys/firmware/acpi/bgrt`
//! describes it -- and reveals its content once a client draws; asked to stop,
//! it conceals the content again before it ends. A switch of the virtual
//! terminal, the desktop's Ctrl+Alt+F1 to F12 and the kiosk's administrator's
//! chord alike, is asked of logind (decision 0293). It serves Wayland on the
//! first free `wayland-N` in its runtime directory, a kiosk on `wayland-0` --
//! the directory systemd makes for its unit and names in `$RUNTIME_DIRECTORY`
//! (`RuntimeDirectory=`), never the session's `XDG_RUNTIME_DIR`, which PAM
//! sets last of all to a directory its confinement hides -- and names it in
//! its line `<6>serving wayland-N on ...` -- a kiosk's `<6>serving the kiosk
//! on ..., at PATH` -- said once it is ready, when it also tells systemd it is
//! (`READY=1`, where `NOTIFY_SOCKET` names where), and that it is alive
//! (`WATCHDOG=1`, every half of `WATCHDOG_USEC`, where systemd watches it); it
//! stops cleanly on SIGTERM, SIGINT or SIGHUP -- as its session's display
//! server, the person's graphical session ended first (`ending`). Before it,
//! it says what a failure in one client's request
//! ends: that client alone, built to unwind as the `release-compositor`
//! profile builds it, or, as a warning, the whole compositor where it was
//! built to abort. SIGUSR1 switches the check of every frame drawn by its
//! damage against it drawn whole on, and off again
//! (`atomos_compositor::compose`). It serves its privileged interfaces on
//! the session's bus `--bus ADDRESS` names, where it names one
//! (`interfaces`), which comes after the screen; and once it serves, as its
//! session's display server, it starts on that bus the session's target
//! `--session-target UNIT` names, which comes after the bus
//! (`starting`). The shell's components are
//! told the same runtime directory and bus (`shell::supervisor`). It says
//! its entries through atomos-journal (`journal`, decision 0256): by
//! journald's native protocol where its standard error is journald's
//! stream, as `sd-daemon(3)` text elsewhere; Mesa may write its own lines on
//! that standard error before it.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_compositor::console;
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
use atomos_compositor::logind::{self, Logind};
use atomos_compositor::session::{self, Seat, Session, SessionLocations};
use atomos_compositor::starting;
use atomos_compositor::time::Monotonic;
use atomos_event_loop::{LoopHandle, Signals};
use atomos_journal::Priority;
use atomos_kiosk_options::Chord;
use atomos_wayland::output::Scale;
use atomos_wayland::socket::ListeningSocketSource;

/// The screen the command line asked for.
#[derive(Debug, PartialEq, Eq)]
enum Screen {
    Headless,
    Device(PathBuf),
}

/// What the compositor is: a desktop's, with the shell's program where the
/// command line named one, or a kiosk's.
#[derive(Debug, PartialEq, Eq)]
enum Profile {
    Desktop { shell: Option<PathBuf> },
    Kiosk(Kiosk),
}

/// What the compositor was asked for: by its command line the screen, the
/// session's bus where it names one, and what the compositor is on the
/// screen; by systemd the runtime directory of its unit.
#[derive(Debug, PartialEq, Eq)]
struct Asked {
    screen: Screen,
    profile: Profile,
    /// Where it binds its socket and where the session's bus is, as its
    /// unit told it.
    locations: SessionLocations,
    /// The session's target it starts on the session's bus once it serves,
    /// where the command line names one.
    session_target: Option<String>,
}

/// Why the compositor did not start or stopped.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// An argument it does not know.
    #[error(
        "unknown argument {0:?}; known: --headless, --device PATH, --bus ADDRESS, \
         --session-target UNIT, --administrator-key CHORD, --blank-after SECONDS, --shell PATH, \
         --kiosk"
    )]
    Unknown(String),
    /// `--device` without the path after it.
    #[error("--device needs the path of a DRM device")]
    NoDevicePath,
    /// `--bus` without the address after it.
    #[error("--bus needs the session bus's address, a D-Bus address such as unix:path=...")]
    NoBusAddress,
    /// `--session-target` without the unit after it.
    #[error("--session-target needs the session's target, a unit such as atomos-desktop.target")]
    NoSessionTarget,
    /// A session's target named to a kiosk's compositor.
    #[error("--session-target is a desktop's: a kiosk's program is started by its own unit")]
    KioskSessionTarget,
    /// No runtime directory named.
    #[error(
        "no runtime directory: RUNTIME_DIRECTORY, which systemd sets to the directory of the \
         unit's RuntimeDirectory=, is unset"
    )]
    NoRuntimeDirectory,
    /// A runtime directory that is no absolute path.
    #[error("RUNTIME_DIRECTORY needs an absolute path, not {0:?}")]
    RelativeRuntimeDirectory(PathBuf),
    /// Several runtime directories, which systemd joins with `:` where a
    /// unit names more than one: the compositor binds in one alone.
    #[error(
        "RUNTIME_DIRECTORY names more than one directory, {0:?}, as systemd joins a unit's \
         RuntimeDirectory= entries with ':': the compositor's unit names one"
    )]
    JoinedRuntimeDirectories(PathBuf),
    /// `--shell` without the path after it.
    #[error("--shell needs the path of the shell's program")]
    NoShellPath,
    /// `--shell` with a path that is not absolute: the program is never
    /// looked for along `PATH` (CONTRIBUTING.md §15.16).
    #[error("--shell needs an absolute path, not {0:?}")]
    RelativeShellPath(PathBuf),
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
    /// An argument after the one asked.
    #[error("unexpected argument {0:?}")]
    Unexpected(String),
    /// The headless screen could not be made.
    #[error(transparent)]
    Headless(session::Error),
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
    /// The filter against switching the consoles was not put in place.
    #[error(transparent)]
    Console(#[from] console::Error),
    /// The monotonic clock, which the headless screen's frames are timed
    /// by, did not read.
    #[error("the monotonic clock could not be read")]
    Clock(#[from] atomos_syscall_process::Errno),
    /// No socket could be bound.
    #[error("no Wayland socket could be bound")]
    Socket(#[source] atomos_wayland::socket::Unbound),
    /// The session's start could not be asked on a thread of its own.
    #[error("the session's start could not be asked on a thread of its own")]
    Starting(#[source] std::io::Error),
    /// A kiosk's socket could not be opened to its group.
    #[error("the kiosk's socket could not be opened to its group")]
    SocketMode(#[source] std::io::Error),
}

fn main() -> ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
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

fn run() -> Result<(), Error> {
    // First, before any thread or client (decision 0293, rule 2).
    console::refuse_console_switches()?;
    say(Priority::Info, console::REFUSED);
    say(ISOLATION.0, ISOLATION.1);
    let asked = asked(
        std::env::args().skip(1),
        std::env::var_os("RUNTIME_DIRECTORY"),
    )?;
    // Before the screen, whose driver starts threads of its own.
    let signals = session::signals()?;
    let serving = Serving {
        signals,
        keyboard: machine_keyboard()?,
        profile: asked.profile,
        locations: asked.locations,
        session_target: asked.session_target,
        firmware: None,
    };
    match asked.screen {
        Screen::Headless => {
            let size = atomos_graphics::Size {
                width: 1920,
                height: 1080,
            };
            let screen = Headless::new(size, Scale::ONE, FALLBACK_REFRESH_MILLIHERTZ, Monotonic)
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
    profile: Profile,
    /// Its runtime directory, and the session's bus where the command line
    /// named one.
    locations: SessionLocations,
    /// The session's target it starts once it serves, where the command
    /// line named one.
    session_target: Option<String>,
    /// The directory of the firmware's BGRT, for a screen the firmware or
    /// another session handed over: a DRM device's (decision 0269).
    firmware: Option<PathBuf>,
}

/// Serves Wayland on `screen`, its keys read by `serving`'s keyboard from
/// `seat`'s devices where it has one, as the desktop's -- the shell's
/// components started from `serving`'s shell where it names a program --
/// or as a kiosk's, and its privileged interfaces served on `serving`'s bus
/// where it names one, until SIGTERM, SIGINT or SIGHUP, then ended
/// ([`ending`]); its session's target started once it serves
/// ([`starting`]), where it names one; says that it serves first,
/// and the outputs it serves on -- what the screen found of its monitors
/// follows among the session's lines -- and tells systemd.
fn serve<S: session::Screen + 'static>(
    screen: S,
    serving: Serving,
    seat: Option<Seat>,
) -> Result<(), Error> {
    let Serving {
        signals,
        keyboard,
        profile,
        locations,
        session_target,
        firmware,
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
    let (priority, line) = session.serve_dmabuf();
    say(priority, &line);
    // The screen is taken through the handover frame (decision 0269), which
    // waits for the shell, a desktop's client of its own; a desktop without
    // one, and a kiosk, whose program its own unit starts, start none, and
    // reveal the content from the first frame.
    let awaits_a_client = matches!(&profile, Profile::Desktop { shell: Some(_) });
    session.take_screen_from(firmware.as_deref(), awaits_a_client, session.now_us()?);
    // A kiosk's program finds the compositor at a name of its own, the
    // first, as its unit names it.
    let (socket, serving) = match &profile {
        Profile::Desktop { .. } => {
            let socket = ListeningSocketSource::bind_free(&locations.runtime_directory)
                .map_err(Error::Socket)?;
            let serving = format!("serving {} on {}", socket.name(), shown.join("; "));
            (socket, serving)
        }
        Profile::Kiosk(kiosk) => {
            session.set_kiosk(*kiosk, session.now_us()?);
            let socket = ListeningSocketSource::bind(&locations.runtime_directory, KIOSK_SOCKET)
                .map_err(Error::Socket)?;
            let path = locations.runtime_directory.join(KIOSK_SOCKET);
            // The program runs as an account of its own, in the
            // compositor's group: the socket is the group's to connect to,
            // which connect(2) asks write permission on it for. Everything
            // else the compositor makes stays its own.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(KIOSK_SOCKET_MODE))
                .map_err(Error::SocketMode)?;
            let serving = format!(
                "serving the kiosk on {}, at {}",
                shown.join("; "),
                path.display()
            );
            (socket, serving)
        }
    };
    // The loop first: from here SIGTERM, SIGINT and SIGHUP are its own, and
    // stop the compositor cleanly, socket removed, however soon they come.
    let (mut event_loop, listening) = session::event_loop(&mut session, socket, signals)?;
    serve_interfaces(&event_loop.handle(), locations.bus.clone())?;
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
    if let Profile::Desktop {
        shell: Some(program),
    } = profile
    {
        session.start_shell(&program, &locations, session.now_us()?);
    }
    // Once it serves: the apps the session's target starts connect to it.
    // Its end closes the start before it asks for the session's end.
    let start = starting::Interlock::new();
    if let (Some(address), Some(target)) = (locations.bus.clone(), session_target) {
        starting::begin(&session, (address, target), start.clone(), say)
            .map_err(Error::Starting)?;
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
        (locations.bus.as_deref(), &start),
        say,
    )?;
    Ok(())
}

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
            "no session bus (--bus): the privileged interfaces are not served",
        );
        return Ok(());
    };
    interfaces::start(handle, address, Callers::machine(), say)?;
    Ok(())
}

/// The mode of a kiosk's socket: the compositor's, and its group's -- the
/// program's -- to connect to; nobody else's.
const KIOSK_SOCKET_MODE: u32 = 0o660;

/// The options a kiosk's compositor takes before `--kiosk`.
const KIOSK_OPTIONS: [&str; 2] = ["--administrator-key", "--blank-after"];

/// What the compositor was asked: by the command line's `arguments`, the
/// screen first, where they name one; then the session's bus, where they
/// name one, and the session's target after it, where they name one; then
/// a kiosk's options, each once, where they name them; then
/// the shell or the kiosk, where they name one; by systemd, the unit's
/// `runtime` directory (`$RUNTIME_DIRECTORY`), which it needs.
fn asked(
    arguments: impl Iterator<Item = String>,
    runtime: Option<OsString>,
) -> Result<Asked, Error> {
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
    let bus = if arguments.next_if(|argument| argument == "--bus").is_some() {
        Some(arguments.next().ok_or(Error::NoBusAddress)?)
    } else {
        None
    };
    // Started on the session's bus: named after it alone.
    let session_target = if bus.is_some()
        && arguments
            .next_if(|argument| argument == "--session-target")
            .is_some()
    {
        Some(arguments.next().ok_or(Error::NoSessionTarget)?)
    } else {
        None
    };
    let mut kiosk = Kiosk::default();
    let mut options = Vec::new();
    while let Some(option) = arguments.next_if(|argument| {
        KIOSK_OPTIONS
            .iter()
            .any(|option| argument == option && !options.contains(option))
    }) {
        if option == "--administrator-key" {
            let chord = arguments.next().ok_or(Error::NoChord)?;
            kiosk.administrator_key = Some(Chord::read(&chord)?);
            options.push(KIOSK_OPTIONS[0]);
        } else {
            let seconds = arguments.next().ok_or(Error::NoSeconds)?;
            kiosk.blank_after_us = Some(kiosk::blank_after_us(&seconds)?);
            options.push(KIOSK_OPTIONS[1]);
        }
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
        Some(other) => return Err(unread(other)),
    };
    if let (Profile::Desktop { .. }, Some(option)) = (&profile, options.first()) {
        return Err(Error::NotKiosk(option));
    }
    if matches!(profile, Profile::Kiosk(_)) && session_target.is_some() {
        return Err(Error::KioskSessionTarget);
    }
    if let Some(extra) = arguments.next() {
        return Err(unread(&extra));
    }
    Ok(Asked {
        screen,
        profile,
        locations: SessionLocations {
            runtime_directory: runtime_directory(runtime)?,
            bus,
        },
        session_target,
    })
}

/// The runtime directory systemd named, `runtime`: an absolute path, or
/// none.
fn runtime_directory(runtime: Option<OsString>) -> Result<PathBuf, Error> {
    let runtime = PathBuf::from(runtime.ok_or(Error::NoRuntimeDirectory)?);
    if runtime.as_os_str().as_encoded_bytes().contains(&b':') {
        Err(Error::JoinedRuntimeDirectories(runtime))
    } else if runtime.is_absolute() {
        Ok(runtime)
    } else {
        Err(Error::RelativeRuntimeDirectory(runtime))
    }
}

/// Why `argument` was not read where it stands: an option the compositor
/// knows, or a word, out of its place; or an option it does not know.
fn unread(argument: &str) -> Error {
    let known = [
        "--headless",
        "--device",
        "--bus",
        "--session-target",
        "--administrator-key",
        "--blank-after",
        "--shell",
        "--kiosk",
    ];
    if argument.starts_with("--") && !known.contains(&argument) {
        Error::Unknown(argument.to_owned())
    } else {
        Error::Unexpected(argument.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_compositor::kiosk::Kiosk;
    use atomos_compositor::session::SessionLocations;
    use atomos_kiosk_options::Chord;

    use super::{Asked, Error, Profile, Screen, asked};

    /// The runtime directory the tests' systemd names.
    const RUNTIME: &str = "/run/atomos-desktop";

    fn read(arguments: &[&str]) -> Result<Asked, Error> {
        asked(
            arguments.iter().map(|argument| (*argument).to_owned()),
            Some(RUNTIME.into()),
        )
    }

    /// The locations of a session in [`RUNTIME`], with `bus`.
    fn located(bus: Option<&str>) -> SessionLocations {
        SessionLocations {
            runtime_directory: PathBuf::from(RUNTIME),
            bus: bus.map(str::to_owned),
        }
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
            locations: located(None),
            session_target: None,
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
    fn the_session_s_bus_follows_the_screen_beside_whatever_the_command_line_asks() {
        let bus = "unix:path=/run/atomos-desktop/bus";
        for (arguments, screen, profile) in [
            (
                &["--bus", bus][..],
                Screen::Device(PathBuf::from("/dev/dri/card0")),
                Profile::Desktop { shell: None },
            ),
            (
                &[
                    "--headless",
                    "--bus",
                    bus,
                    "--shell",
                    "/usr/lib/atomos/atomos-shell",
                ][..],
                Screen::Headless,
                Profile::Desktop {
                    shell: Some(PathBuf::from("/usr/lib/atomos/atomos-shell")),
                },
            ),
            (
                &["--headless", "--bus", bus, "--kiosk"][..],
                Screen::Headless,
                Profile::Kiosk(Kiosk::default()),
            ),
        ] {
            assert_eq!(
                read(arguments).ok(),
                Some(Asked {
                    screen,
                    profile,
                    locations: located(Some(bus)),
                    session_target: None,
                }),
                "{arguments:?}"
            );
        }
        for (arguments, said) in [
            (
                &["--bus"][..],
                "--bus needs the session bus's address, a D-Bus address such as unix:path=...",
            ),
            (
                &["--bus", bus, "--headless"][..],
                "unexpected argument \"--headless\"",
            ),
            (
                &["--headless", "--bus", bus, "--bus", bus][..],
                "unexpected argument \"--bus\"",
            ),
        ] {
            assert_eq!(refused(arguments), said, "{arguments:?}");
        }
    }

    #[test]
    fn the_session_s_target_follows_the_session_s_bus_on_a_desktop() {
        let bus = "unix:path=/run/atomos-desktop/bus";
        let target = "atomos-desktop.target";
        for (arguments, shell) in [
            (&["--bus", bus, "--session-target", target][..], None),
            (
                &[
                    "--bus",
                    bus,
                    "--session-target",
                    target,
                    "--shell",
                    "/usr/lib/atomos/atomos-shell",
                ][..],
                Some(PathBuf::from("/usr/lib/atomos/atomos-shell")),
            ),
        ] {
            assert_eq!(
                read(arguments).ok(),
                Some(Asked {
                    screen: Screen::Device(PathBuf::from("/dev/dri/card0")),
                    profile: Profile::Desktop { shell },
                    locations: located(Some(bus)),
                    session_target: Some(target.to_owned()),
                }),
                "{arguments:?}"
            );
        }
        for (arguments, said) in [
            (
                &["--bus", bus, "--session-target"][..],
                "--session-target needs the session's target, a unit such as \
                 atomos-desktop.target",
            ),
            // Started on the session's bus: never without one.
            (
                &["--session-target", target][..],
                "unexpected argument \"--session-target\"",
            ),
            (
                &["--bus", bus, "--session-target", target, "--kiosk"][..],
                "--session-target is a desktop's: a kiosk's program is started by its own unit",
            ),
        ] {
            assert_eq!(refused(arguments), said, "{arguments:?}");
        }
    }

    #[test]
    fn the_runtime_directory_is_the_one_systemd_names_for_the_unit() {
        // Systemd's for the unit, whatever else the command line asks.
        for runtime in ["/run/atomos-desktop", "/run/atomos-kiosk"] {
            assert_eq!(
                asked(
                    ["--headless".to_owned(), "--kiosk".to_owned()].into_iter(),
                    Some(runtime.into())
                )
                .ok()
                .map(|asked| asked.locations.runtime_directory),
                Some(PathBuf::from(runtime))
            );
        }
        // Read after the command line, whose errors come first.
        for (runtime, said) in [
            (
                None,
                "no runtime directory: RUNTIME_DIRECTORY, which systemd sets to the directory of \
                 the unit's RuntimeDirectory=, is unset",
            ),
            (
                Some("run/atomos-desktop"),
                "RUNTIME_DIRECTORY needs an absolute path, not \"run/atomos-desktop\"",
            ),
            // Two RuntimeDirectory= entries, as systemd joins them.
            (
                Some("/run/atomos-desktop:/run/atomos-shader-cache"),
                "RUNTIME_DIRECTORY names more than one directory, \
                 \"/run/atomos-desktop:/run/atomos-shader-cache\", as systemd joins a unit's \
                 RuntimeDirectory= entries with ':': the compositor's unit names one",
            ),
        ] {
            let error = asked(
                ["--headless".to_owned()].into_iter(),
                runtime.map(Into::into),
            )
            .err()
            .map(|error| error.to_string());
            assert_eq!(error.as_deref(), Some(said), "{runtime:?}");
        }
        assert_eq!(
            asked(["--device".to_owned()].into_iter(), None)
                .err()
                .map(|error| error.to_string())
                .as_deref(),
            Some("--device needs the path of a DRM device")
        );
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
                "unknown argument \"--window\"; known: --headless, --device PATH, --bus ADDRESS, \
                 --session-target UNIT, --administrator-key CHORD, --blank-after SECONDS, \
                 --shell PATH, --kiosk",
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
                locations: located(None),
                session_target: None,
            })
        );
        // Without a screen named, and without the kiosk's options.
        assert_eq!(
            read(&["--kiosk"]).ok(),
            Some(Asked {
                screen: Screen::Device(PathBuf::from("/dev/dri/card0")),
                profile: Profile::Kiosk(Kiosk::default()),
                locations: located(None),
                session_target: None,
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

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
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

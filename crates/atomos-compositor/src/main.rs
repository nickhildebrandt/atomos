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
//! without it the compositor shows windows alone, as a kiosk's does. The keyboard's
//! layout is the machine's, as `/etc/default/keyboard` says it. On a
//! DRM device it takes the screen through the handover frame (decision
//! 0269) -- black, with the firmware's logo where the firmware drew it, as
//! `/sys/firmware/acpi/bgrt` describes it -- and reveals its content once a
//! client draws; asked to stop, it conceals the content again before it
//! ends. It serves
//! Wayland on the first
//! free `wayland-N` under `$XDG_RUNTIME_DIR`, and names it in its line
//! `<6>serving wayland-N on ...`, said once it is ready and stops cleanly
//! on SIGTERM or SIGINT. Before it, it says what a failure in one client's
//! request ends: that client alone, built to unwind as the
//! `release-compositor` profile builds it, or, as a warning, the whole
//! compositor where it was built to abort. SIGUSR1 switches the check of
//! every frame drawn by its damage against it drawn whole on, and off
//! again (`atomos_compositor::compose`). It serves its privileged
//! interfaces on the session's bus, `DBUS_SESSION_BUS_ADDRESS`, where there
//! is one (`interfaces`). Its lines go to its standard error, as
//! `sd-daemon(3)` prefixes them (`journal`); Mesa may write its own lines
//! there before it.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_compositor::firmware_logo;
use atomos_compositor::frame_clock::FALLBACK_REFRESH_MILLIHERTZ;
use atomos_compositor::headless::Headless;
use atomos_compositor::input::keyboard::{self, Keyboard};
use atomos_compositor::input::{capabilities, layout};
use atomos_compositor::interfaces;
use atomos_compositor::interfaces::callers::Callers;
use atomos_compositor::journal::say;
use atomos_compositor::kms::{self, Kms};
use atomos_compositor::logind::{self, Logind};
use atomos_compositor::session::{self, Seat, Session};
use atomos_compositor::time::now_us;
use atomos_event_loop::{LoopHandle, Signals};
use atomos_journal::Priority;
use atomos_wayland::socket::ListeningSocketSource;

/// The screen the command line asked for.
#[derive(Debug, PartialEq, Eq)]
enum Screen {
    Headless,
    Device(PathBuf),
}

/// What the compositor was asked for: by its command line the screen, and
/// the shell's program where it named one; by its environment the
/// session's bus, where it names one.
#[derive(Debug, PartialEq, Eq)]
struct Asked {
    screen: Screen,
    shell: Option<PathBuf>,
    /// `DBUS_SESSION_BUS_ADDRESS`, the bus the privileged interfaces are
    /// served on.
    bus: Option<String>,
}

/// Why the compositor did not start or stopped.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// An argument it does not know.
    #[error("unknown argument {0:?}; known: --headless, --device PATH, --shell PATH")]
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
    /// The monotonic clock, which the headless screen's frames are timed
    /// by, did not read.
    #[error("the monotonic clock could not be read")]
    Clock(#[from] atomos_syscall_process::Errno),
    /// No socket could be bound.
    #[error("no Wayland socket could be bound")]
    Socket(#[source] wayland_server::BindError),
}

fn main() -> ExitCode {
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
    say(ISOLATION.0, ISOLATION.1);
    let asked = asked(
        std::env::args().skip(1),
        std::env::var("DBUS_SESSION_BUS_ADDRESS").ok(),
    )?;
    // Before the screen, whose driver starts threads of its own.
    let signals = session::signals()?;
    let serving = Serving {
        signals,
        keyboard: machine_keyboard()?,
        shell: asked.shell,
        bus: asked.bus,
        firmware: None,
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
    /// SIGTERM, SIGINT and the check's SIGUSR1, blocked before the screen's
    /// driver starts its threads.
    signals: Signals,
    /// The machine's keyboard layout.
    keyboard: Keyboard,
    /// The shell's program, where the command line named one.
    shell: Option<PathBuf>,
    /// The session's bus, where the environment named one.
    bus: Option<String>,
    /// The directory of the firmware's BGRT, for a screen the firmware or
    /// another session handed over: a DRM device's (decision 0269).
    firmware: Option<PathBuf>,
}

/// Serves Wayland on `screen`, its keys read by `serving`'s keyboard from
/// `seat`'s devices where it has one, the shell's components started from
/// `serving`'s shell where it names a program and its privileged interfaces
/// served on `serving`'s bus where it names one, until SIGTERM or SIGINT;
/// says the socket's name first, and the outputs it serves on -- what the
/// screen found of its monitors follows among the session's lines.
fn serve<S: session::Screen + 'static>(
    screen: S,
    serving: Serving,
    seat: Option<Seat>,
) -> Result<(), Error> {
    let Serving {
        signals,
        keyboard,
        shell,
        bus,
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
    // The shell is the client the handover frame waits for; without one,
    // the content is revealed from the first frame.
    session.take_screen_from(firmware.as_deref(), shell.is_some(), now_us()?);
    let socket = ListeningSocketSource::bind_free().map_err(Error::Socket)?;
    let socket_name = socket.name().to_owned();
    // The loop first: from here SIGTERM and SIGINT are its own, and stop the
    // compositor cleanly, socket removed, however soon they come.
    let mut event_loop = session::event_loop(&mut session, socket, signals)?;
    serve_interfaces(&event_loop.handle(), bus)?;
    say(Priority::Info, &session.machine().said());
    // Said at once: what starts the compositor waits for this line.
    say(
        Priority::Info,
        &format!("serving {socket_name} on {}", shown.join("; ")),
    );
    // After the loop, which watches each component's pidfd from its first
    // turn on.
    if let Some(program) = shell {
        session.start_shell(&program, now_us()?);
    }
    session::serve(&mut session, &mut event_loop, say)?;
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
            "no session bus (DBUS_SESSION_BUS_ADDRESS): the privileged interfaces are not served",
        );
        return Ok(());
    };
    interfaces::start(handle, address, Callers::machine(), say)?;
    Ok(())
}

/// What the compositor was asked: by the command line's `arguments`, the
/// screen first, where they name one, then the shell, where they name one;
/// by its environment, the session's `bus`, where it names one.
fn asked(arguments: impl Iterator<Item = String>, bus: Option<String>) -> Result<Asked, Error> {
    let mut arguments = arguments.peekable();
    let screen = match arguments
        .next_if(|argument| argument != "--shell")
        .as_deref()
    {
        None => Screen::Device(PathBuf::from("/dev/dri/card0")),
        Some("--headless") => Screen::Headless,
        Some("--device") => {
            Screen::Device(PathBuf::from(arguments.next().ok_or(Error::NoDevicePath)?))
        }
        Some(other) => return Err(Error::Unknown(other.to_owned())),
    };
    let shell = match arguments.next().as_deref() {
        None => None,
        Some("--shell") => {
            let program = PathBuf::from(arguments.next().ok_or(Error::NoShellPath)?);
            if !program.is_absolute() {
                return Err(Error::RelativeShellPath(program));
            }
            Some(program)
        }
        Some(other) => return Err(Error::Unexpected(other.to_owned())),
    };
    match arguments.next() {
        None => Ok(Asked { screen, shell, bus }),
        Some(extra) => Err(Error::Unexpected(extra)),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{Asked, Error, Screen, asked};

    fn read(arguments: &[&str]) -> Result<Asked, Error> {
        asked(
            arguments.iter().map(|argument| (*argument).to_owned()),
            None,
        )
    }

    #[test]
    fn no_argument_draws_on_the_first_drm_device() {
        let card = Screen::Device(PathBuf::from("/dev/dri/card0"));
        assert_eq!(
            read(&[]).ok(),
            Some(Asked {
                screen: card,
                shell: None,
                bus: None
            })
        );
        assert_eq!(
            read(&["--headless"]).ok(),
            Some(Asked {
                screen: Screen::Headless,
                shell: None,
                bus: None
            })
        );
    }

    #[test]
    fn the_session_s_bus_is_the_environment_s_beside_whatever_the_command_line_asks() {
        let bus = String::from("unix:path=/run/atomos-desktop/bus");
        for (arguments, screen, shell) in [
            (
                &[][..],
                Screen::Device(PathBuf::from("/dev/dri/card0")),
                None,
            ),
            (
                &["--headless", "--shell", "/usr/lib/atomos/atomos-shell"][..],
                Screen::Headless,
                Some(PathBuf::from("/usr/lib/atomos/atomos-shell")),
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
                    shell,
                    bus: Some(bus.clone())
                })
            );
        }
    }

    #[test]
    fn the_shell_s_program_follows_the_screen_or_stands_alone() {
        let shell = Some(PathBuf::from("/usr/lib/atomos/atomos-shell"));
        assert_eq!(
            read(&[
                "--device",
                "/dev/dri/card1",
                "--shell",
                "/usr/lib/atomos/atomos-shell"
            ])
            .ok(),
            Some(Asked {
                screen: Screen::Device(PathBuf::from("/dev/dri/card1")),
                shell: shell.clone(),
                bus: None
            })
        );
        assert_eq!(
            read(&["--shell", "/usr/lib/atomos/atomos-shell"]).ok(),
            Some(Asked {
                screen: Screen::Device(PathBuf::from("/dev/dri/card0")),
                shell,
                bus: None
            })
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
            (
                &["--window"][..],
                "unknown argument \"--window\"; known: --headless, --device PATH, --shell PATH",
            ),
        ] {
            assert_eq!(
                read(arguments)
                    .err()
                    .map(|error| error.to_string())
                    .as_deref(),
                Some(said)
            );
        }
    }
}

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
//! 1920x1080 framebuffer at 60 Hz instead, with no seat. The keyboard's
//! layout is the machine's, as `/etc/default/keyboard` says it. It serves
//! Wayland on the first
//! free `wayland-N` under `$XDG_RUNTIME_DIR`, and names it in its line
//! `<6>serving wayland-N on ...`, said once it is ready and stops cleanly
//! on SIGTERM or SIGINT. SIGUSR1 switches the check of every frame drawn
//! by its damage against it drawn whole on, and off again
//! (`atomos_compositor::compose`). Its lines go to its standard error, as
//! `sd-daemon(3)` prefixes them (`journal`); Mesa may write its own lines
//! there before it.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::path::PathBuf;
use std::process::ExitCode;

use atomos_compositor::frame_clock::FALLBACK_REFRESH_MILLIHERTZ;
use atomos_compositor::headless::Headless;
use atomos_compositor::input::keyboard::{self, Keyboard};
use atomos_compositor::input::layout;
use atomos_compositor::journal::say;
use atomos_compositor::kms::{self, Kms};
use atomos_compositor::logind::{self, Logind};
use atomos_compositor::session::{self, Screen, Seat, Session};
use atomos_compositor::time::now_us;
use atomos_journal::Priority;
use atomos_wayland::socket::ListeningSocketSource;
use calloop::signals::Signals;

/// What the command line asked for.
#[derive(Debug, PartialEq, Eq)]
enum Asked {
    Headless,
    Device(PathBuf),
}

/// Why the compositor did not start or stopped.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// An argument it does not know.
    #[error("unknown argument {0:?}; known: --headless, --device PATH")]
    Unknown(String),
    /// `--device` without the path after it.
    #[error("--device needs the path of a DRM device")]
    NoDevicePath,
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
    Clock(#[from] atomos_syscall::Errno),
    /// No socket could be bound.
    #[error("no Wayland socket could be bound")]
    Socket(#[source] wayland_server::BindError),
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            say(Priority::Error, &atomos_journal::said(&error));
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Error> {
    let asked = asked(std::env::args().skip(1))?;
    // Before the screen, whose driver starts threads of its own.
    let signals = session::signals()?;
    let keyboard = machine_keyboard()?;
    match asked {
        Asked::Headless => {
            let size = atomos_graphics::Size {
                width: 1920,
                height: 1080,
            };
            let screen = Headless::new(size, FALLBACK_REFRESH_MILLIHERTZ, now_us()?)
                .map_err(Error::Headless)?;
            serve(screen, signals, keyboard, None)
        }
        Asked::Device(path) => {
            let seat = Seat::new(Logind::connect(None)?)?;
            let (card, number) = seat.take_device(&path)?;
            serve(Kms::new(card, number)?, signals, keyboard, Some(seat))
        }
    }
}

/// The machine's keyboard, what was said of it said.
fn machine_keyboard() -> Result<Keyboard, Error> {
    let (keyboard, said) = Keyboard::machine(std::fs::read_to_string(layout::PATH))?;
    for (priority, line) in said {
        say(priority, &line);
    }
    Ok(keyboard)
}

/// Serves Wayland on `screen`, its keys read by `keyboard` from `seat`'s
/// devices where it has one, until SIGTERM or SIGINT; says the socket's
/// name first, and the outputs it serves on -- what the screen found of
/// its monitors follows among the session's lines.
fn serve<S: Screen + 'static>(
    screen: S,
    signals: Signals,
    keyboard: Keyboard,
    seat: Option<Seat>,
) -> Result<(), Error> {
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
    let socket = ListeningSocketSource::bind_free().map_err(Error::Socket)?;
    let socket_name = socket.name().to_owned();
    // The loop first: from here SIGTERM and SIGINT are its own, and stop the
    // compositor cleanly, socket removed, however soon they come.
    let mut event_loop = session::event_loop(&mut session, socket, signals)?;
    // Said at once: what starts the compositor waits for this line.
    say(
        Priority::Info,
        &format!("serving {socket_name} on {}", shown.join("; ")),
    );
    session::serve(&mut session, &mut event_loop, say)?;
    Ok(())
}

/// The command line's arguments read.
fn asked(mut arguments: impl Iterator<Item = String>) -> Result<Asked, Error> {
    let asked = match arguments.next().as_deref() {
        None => Asked::Device(PathBuf::from("/dev/dri/card0")),
        Some("--headless") => Asked::Headless,
        Some("--device") => {
            Asked::Device(PathBuf::from(arguments.next().ok_or(Error::NoDevicePath)?))
        }
        Some(other) => return Err(Error::Unknown(other.to_owned())),
    };
    match arguments.next() {
        None => Ok(asked),
        Some(extra) => Err(Error::Unexpected(extra)),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{Asked, asked};

    #[test]
    fn no_argument_draws_on_the_first_drm_device() {
        assert_eq!(
            asked(std::iter::empty()).ok(),
            Some(Asked::Device(PathBuf::from("/dev/dri/card0")))
        );
        assert_eq!(
            asked(["--headless".to_owned()].into_iter()).ok(),
            Some(Asked::Headless)
        );
    }
}

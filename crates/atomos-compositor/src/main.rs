// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-compositor`: the atomos Desktop's compositor.
//!
//! `atomos-compositor` draws on the first DRM device's first connected
//! display; `--device PATH` names the device, `--headless` draws on a
//! 1920x1080 framebuffer at 60 Hz instead. It serves Wayland on the first
//! free `wayland-N` under `$XDG_RUNTIME_DIR`, and names it in its line
//! `<6>serving wayland-N on ...`, said once it is ready and stops cleanly
//! on SIGTERM or SIGINT. Its lines go to its standard error, as
//! `sd-daemon(3)` prefixes them (`journal`); Mesa may write its own lines
//! there before it.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::path::PathBuf;
use std::process::ExitCode;

use atomos_compositor::frame_clock::FALLBACK_REFRESH_MILLIHERTZ;
use atomos_compositor::headless::Headless;
use atomos_compositor::journal::say;
use atomos_compositor::kms::{self, Kms};
use atomos_compositor::session::{self, Screen, Session};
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
    /// The session failed.
    #[error(transparent)]
    Session(#[from] session::Error),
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
    let signals = session::stop_signals()?;
    match asked {
        Asked::Headless => {
            let size = atomos_graphics::Size {
                width: 1920,
                height: 1080,
            };
            let screen = Headless::new(size, FALLBACK_REFRESH_MILLIHERTZ, now_us())
                .map_err(Error::Headless)?;
            serve(screen, "HEADLESS-1", signals)
        }
        Asked::Device(path) => serve(Kms::open(&path)?, "DISPLAY-1", signals),
    }
}

/// Serves Wayland on `screen`, its output named `name`, until SIGTERM or
/// SIGINT; says the socket's name first.
fn serve<S: Screen + 'static>(screen: S, name: &str, signals: Signals) -> Result<(), Error> {
    let size = screen.size();
    let refresh = screen.refresh_millihertz();
    let mut session = Session::new(screen, name)?;
    let socket = ListeningSocketSource::bind_free().map_err(Error::Socket)?;
    let socket_name = socket.name().to_owned();
    // The loop first: from here SIGTERM and SIGINT are its own, and stop the
    // compositor cleanly, socket removed, however soon they come.
    let mut event_loop = session::event_loop(&mut session, socket, signals)?;
    // Said at once: what starts the compositor waits for this line.
    say(
        Priority::Info,
        &format!(
            "serving {socket_name} on {name}, {size} at {}.{:03} Hz",
            refresh / 1000,
            refresh % 1000
        ),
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

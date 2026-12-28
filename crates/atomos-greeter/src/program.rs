// SPDX-License-Identifier: GPL-3.0-or-later

//! The program: `atomos-greeter`, a unit of the system manager of its own,
//! `atomos-greeter.service`, run as the greeter's account in that
//! account's session slice. It connects to the login daemon itself, at the
//! socket its command line names -- `atomos-greeter --login-socket PATH`,
//! the path absolute, `/run/atomos-login/de.ts13.atomos.Login` on a
//! machine -- and the daemon answers it by its unit
//! (`atomos_login_client::connection`). It reaches the compositor in
//! greeter mode as any GTK program does, by `WAYLAND_DISPLAY`, which its
//! unit sets; the compositor serves it by its unit too.
//!
//! [`run`] is the machine's: the daemon connected to at the path named,
//! the machine's clock, the system bus for logind and the journal, and the
//! end asked by `SIGTERM` or `SIGINT`. [`serve`] is the same program with
//! what it reaches named, which the tests run on their own.
//!
//! Exit codes: 0 after an end asked for -- the person's session started,
//! the greeter's unit is stopped; 69 (`EX_UNAVAILABLE`) where the greeter
//! has no connection to the daemon -- its command line names no absolute
//! path of the daemon's socket, or nothing listens there -- or lost it:
//! its unit starts it again with a new one, three times in a minute at
//! most, and is failed then -- what follows is the login wiring's (DQ-18,
//! `docs/desktop/login.md`); 70 (`EX_SOFTWARE`) where GTK cannot start.

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::ExitCode;
use std::rc::Rc;
use std::task::Poll;
use std::time::Duration;

use adw::prelude::*;
use atomos_desktop_kit::program::{LOCALE_DIRECTORY, beating};
use atomos_desktop_kit::translation;
use atomos_greeter_model::conversation::Finish;
use atomos_journal::Priority;
use atomos_journal::message::desktop::APP_TOOLKIT_NOT_STARTED;
use atomos_journal::message::greeter::{GREETER_NOT_CONNECTED, GREETER_POWER_MENU_NOT_OFFERED};
use atomos_journal::notify::Systemd;
use atomos_login_client::connection::{self, REPLY_WITHIN};
use atomos_syscall_process::process::Signal;

use crate::clock::{self, Now};
use crate::greeter::Greeter;
use crate::messages::DOMAIN;
use crate::window::{Journal, Window};

/// The exit code of a greeter with no connection to the daemon, or one
/// lost: `EX_UNAVAILABLE`.
pub const UNAVAILABLE: u8 = 69;

/// The exit code of a greeter whose toolkit could not start: `EX_SOFTWARE`.
pub const SOFTWARE: u8 = 70;

/// The option that names the login daemon's socket, followed by its
/// absolute path: the one option the greeter takes, `--version` aside.
pub const LOGIN_SOCKET: &str = "--login-socket";

/// Why the command line names no path of the login daemon's socket.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
enum CommandLine {
    /// No [`LOGIN_SOCKET`].
    #[error("no {} PATH names the login daemon's socket", LOGIN_SOCKET)]
    NoLoginSocket,
    /// [`LOGIN_SOCKET`] without the path after it.
    #[error("{} needs the path of the login daemon's socket", LOGIN_SOCKET)]
    NoPath,
    /// A path that is not absolute.
    #[error("{} needs an absolute path, not \"{}\"", LOGIN_SOCKET, .0.display())]
    RelativePath(PathBuf),
    /// An argument the greeter does not know.
    #[error("unknown argument {:?}; known: {} PATH, --version", .0, LOGIN_SOCKET)]
    Unknown(String),
}

/// The path of the login daemon's socket `arguments` name: exactly
/// [`LOGIN_SOCKET`] and an absolute path.
fn login_socket(arguments: &[String]) -> Result<PathBuf, CommandLine> {
    match arguments {
        [] => Err(CommandLine::NoLoginSocket),
        [option] if option == LOGIN_SOCKET => Err(CommandLine::NoPath),
        [option, path] if option == LOGIN_SOCKET => {
            let path = PathBuf::from(path);
            if path.is_absolute() {
                Ok(path)
            } else {
                Err(CommandLine::RelativePath(path))
            }
        }
        [option, _, unknown, ..] if option == LOGIN_SOCKET => {
            Err(CommandLine::Unknown(unknown.clone()))
        }
        [unknown, ..] => Err(CommandLine::Unknown(unknown.clone())),
    }
}

/// A connection to the login daemon at the socket `arguments` name.
fn connected(arguments: &[String]) -> Result<UnixStream, Box<dyn std::error::Error>> {
    let path = login_socket(arguments)?;
    Ok(connection::connected(&path)?)
}

/// The greeter's stylesheet: gnome-shell's login screen, ported.
pub const STYLESHEET: &str = include_str!("../data/style.css");

/// The bus logind is asked on: the system bus, on a machine.
pub type Bus = Pin<Box<dyn Future<Output = Result<gio::DBusConnection, glib::Error>>>>;

/// What the greeter reaches.
pub struct Settings {
    /// How long a reply of the daemon's is waited for.
    pub within: Duration,
    /// Where what goes wrong is said.
    pub journal: Journal,
    /// The clock.
    pub now: Now,
    /// The bus logind is asked on.
    pub bus: Bus,
    /// Whether the window fills the screen, as on a machine.
    pub fullscreen: bool,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Settings")
            .field("within", &self.within)
            .field("fullscreen", &self.fullscreen)
            .finish_non_exhaustive()
    }
}

/// The machine's settings.
#[must_use]
pub fn machine() -> Settings {
    Settings {
        within: REPLY_WITHIN,
        journal: Rc::new(RefCell::new(atomos_journal::Process)),
        now: clock::system(),
        bus: Box::pin(gio::bus_get_future(gio::BusType::System)),
        fullscreen: true,
    }
}

/// Runs the greeter on the machine.
pub fn run() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, "atomos-greeter") {
        return ExitCode::from(status);
    }
    // The daemon is connected to once, before GTK opens anything: a
    // greeter that cannot reach it ends before it shows a screen.
    let socket = connected(&arguments);
    translation::bind_or_warn(DOMAIN, Path::new(LOCALE_DIRECTORY));
    match socket {
        Ok(socket) => {
            // Told alive by a timer of the main loop `serve` runs, the
            // default context's: a greeter caught in a handler falls
            // silent, and its unit takes it for hung (D-20261224-1434-20).
            let _beating = beating(Systemd::of_the_process(), &glib::MainContext::default());
            serve(machine(), socket, ended_by_signal())
        }
        Err(error) => {
            atomos_journal::say(
                Priority::Error,
                &GREETER_NOT_CONNECTED,
                format_args!(
                    "no connection to the login daemon: {}",
                    atomos_error::said(error.as_ref())
                ),
            );
            ExitCode::from(UNAVAILABLE)
        }
    }
}

/// The end asked for: `SIGTERM`, as the service manager asks it, or
/// `SIGINT`, whichever comes first, from the moment the future is first
/// waited for.
pub fn ended_by_signal() -> impl Future<Output = ()> {
    let mut term = glib_unix::signal_future(Signal::TERM.as_raw());
    let mut interrupt = glib_unix::signal_future(Signal::INT.as_raw());
    std::future::poll_fn(move |context| {
        let term = term.as_mut().poll(context);
        let interrupt = interrupt.as_mut().poll(context);
        if term.is_ready() || interrupt.is_ready() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
}

/// The greeter's look on every display: gnome-shell's login screen is
/// dark, whatever the person's style, and its stylesheet the port's.
pub fn styled() {
    adw::StyleManager::default().set_color_scheme(adw::ColorScheme::ForceDark);
    let provider = gtk::CssProvider::new();
    provider.load_from_string(STYLESHEET);
    gtk::gdk::Display::default().inspect(|display| {
        gtk::style_context_add_provider_for_display(
            display,
            &provider,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    });
}

/// Runs the greeter with `settings`, speaking to the daemon on `socket`,
/// until `until` is ready or the connection is lost.
pub fn serve(
    settings: Settings,
    socket: UnixStream,
    until: impl Future<Output = ()> + 'static,
) -> ExitCode {
    if let Err(error) = adw::init() {
        atomos_journal::say(
            Priority::Critical,
            &APP_TOOLKIT_NOT_STARTED,
            atomos_error::said(&error),
        );
        return ExitCode::from(SOFTWARE);
    }
    styled();
    let window = Window::new();
    window.follow_clock(settings.now.clone());
    let code = Rc::new(Cell::new(ExitCode::SUCCESS));
    let main_loop = glib::MainLoop::new(None, false);
    let greeter = Greeter::new(
        &window,
        socket,
        settings.within,
        settings.journal.clone(),
        glib::clone!(
            #[strong]
            code,
            #[strong]
            main_loop,
            move |finish| {
                if finish == Finish::Unavailable {
                    code.set(ExitCode::from(UNAVAILABLE));
                    main_loop.quit();
                }
            }
        ),
    );
    let context = glib::MainContext::default();
    let bus = settings.bus;
    let journal = settings.journal.clone();
    context.spawn_local(glib::clone!(
        #[weak]
        window,
        async move {
            match bus.await {
                Ok(bus) => window.offer_power(&bus, &journal),
                Err(error) => {
                    journal.borrow_mut().say(
                        Priority::Notice,
                        &GREETER_POWER_MENU_NOT_OFFERED,
                        format_args!(
                            "the power menu offers nothing: the system bus cannot be reached: {}",
                            atomos_error::said(&error)
                        ),
                    );
                }
            }
        }
    ));
    context.spawn_local(glib::clone!(
        #[strong]
        main_loop,
        async move {
            until.await;
            main_loop.quit();
        }
    ));
    if settings.fullscreen {
        window.fullscreen();
    }
    window.present();
    greeter.start();
    main_loop.run();
    window.destroy();
    code.get()
}

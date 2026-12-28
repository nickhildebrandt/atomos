// SPDX-License-Identifier: GPL-3.0-or-later

//! The program: `atomos-greeter`, which the compositor in greeter mode
//! starts as its one client, on the connection to the login daemon it made
//! (`ATOMOS_LOGIN_SOCKET=3`, `atomos_login_client::connection`) beside GTK's own Wayland
//! socket (`WAYLAND_SOCKET`).
//!
//! [`run`] is the machine's: the connection handed over, the machine's
//! clock, the system bus for logind and the journal, and the end asked by
//! `SIGTERM` or `SIGINT`. [`serve`] is the same program with what it
//! reaches named, which the tests run on their own.
//!
//! It takes no word ([`crate::command_line`]), and answers `--help` and
//! `--version`. Exit codes: 0 after an end asked for -- the person's
//! session started, the greeter's unit is stopped; 2 for a word given it;
//! 69 (`EX_UNAVAILABLE`) where the greeter has no connection to the
//! daemon, or lost it: its unit starts it again with a new one, and after
//! three failures in a minute starts the recovery console instead (DQ-18,
//! `docs/desktop/login.md`); 70 (`EX_SOFTWARE`) where GTK cannot start.

use std::cell::Cell;
use std::future::Future;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::pin::Pin;
use std::process::ExitCode;
use std::rc::Rc;
use std::task::Poll;
use std::time::Duration;

use adw::prelude::*;
use atomos_desktop_kit::program::LOCALE_DIRECTORY;
use atomos_desktop_kit::{journal, translation};
use atomos_greeter_model::conversation::Finish;
use atomos_journal::Priority;
use atomos_login_client::connection::{self, REPLY_WITHIN};
use atomos_syscall_process::process::Signal;

use crate::clock::{self, Now};
use crate::command_line;
use crate::greeter::Greeter;
use crate::messages::DOMAIN;
use crate::window::{Journal, Window};

/// The exit code of a greeter with no connection to the daemon, or one
/// lost: `EX_UNAVAILABLE`, as its tree's table says it.
pub const UNAVAILABLE: u8 = command_line::UNAVAILABLE.status;

/// The exit code of a greeter whose toolkit could not start: `EX_SOFTWARE`,
/// as its tree's table says it.
pub const SOFTWARE: u8 = command_line::SOFTWARE.status;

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
        journal: Rc::new(journal::say),
        now: clock::system(),
        bus: Box::pin(gio::bus_get_future(gio::BusType::System)),
        fullscreen: true,
    }
}

/// Runs the greeter on the machine, its command line read before
/// (`src/main.rs`, [`crate::command_line`]).
pub fn run() -> ExitCode {
    // The compositor's connection is taken before GTK opens anything, so
    // that its number is still the compositor's.
    let socket = std::env::var(connection::VARIABLE)
        .map_err(|_| connection::Error::Unset)
        .and_then(|value| connection::taken(&value));
    translate_from(Path::new(LOCALE_DIRECTORY));
    match socket {
        Ok(socket) => serve(machine(), socket, ended_by_signal()),
        Err(error) => {
            journal::failed(
                Priority::Error,
                "the greeter has no connection to the login daemon",
                &error,
            );
            ExitCode::from(UNAVAILABLE)
        }
    }
}

/// The end the service manager or the compositor asks for: `SIGTERM` or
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

/// Binds the greeter's messages to the catalogues under `directory`. Where
/// the binding is refused, the journal says so and the messages stay
/// English.
pub fn translate_from(directory: &Path) {
    if let Err(error) = translation::bind(DOMAIN, directory) {
        journal::failed(
            Priority::Warning,
            "the translations could not be bound",
            &error,
        );
    }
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
        journal::failed(Priority::Critical, "GTK could not start", &error);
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
                Err(error) => journal(
                    Priority::Notice,
                    &format!(
                        "the power menu offers nothing: the system bus cannot be reached: {}",
                        atomos_error::said(&error)
                    ),
                ),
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

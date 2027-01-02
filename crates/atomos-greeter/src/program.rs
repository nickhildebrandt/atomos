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
//! Its words are read by its tree before ([`crate::command_line`]):
//! `--help` and `--version` answered, and a command line without the
//! login daemon's socket refused with the usage status, 2. Exit codes
//! besides: 0 after an end asked for -- the person's session started, the
//! greeter's unit is stopped; 69 (`EX_UNAVAILABLE`) where the greeter has
//! no connection to the daemon -- the path its command line names is no
//! absolute one, or nothing listens there -- or lost it: its unit starts
//! it again with a new one, three times in a minute at most, and is failed
//! then -- what follows is the login wiring's (DQ-18,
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
use atomos_arguments::Invocation;
use atomos_desktop_kit::program::LOCALE_DIRECTORY;
use atomos_desktop_kit::translation;
use atomos_gettext::Message;
use atomos_greeter_model::conversation::Finish;
use atomos_greeter_model::text;
use atomos_journal::Priority;
use atomos_journal::message::greeter::{GREETER_NOT_CONNECTED, GREETER_POWER_MENU_NOT_OFFERED};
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

/// The option that names the login daemon's socket, followed by its
/// absolute path: the one option the greeter takes
/// ([`command_line::LOGIN_SOCKET`]), as a word.
pub const LOGIN_SOCKET: &str = "--login-socket";

/// Why the command line names no path of the login daemon's socket the
/// greeter connects to: its tree requires the option and its path, so
/// only a path that is no absolute one is left to refuse here.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
enum CommandLine {
    /// No [`LOGIN_SOCKET`], which the tree's reading never gives.
    #[error("no {} PATH names the login daemon's socket", LOGIN_SOCKET)]
    NoLoginSocket,
    /// A path that is not absolute.
    #[error("{} needs an absolute path, not \"{}\"", LOGIN_SOCKET, .0.display())]
    RelativePath(PathBuf),
}

/// The path of the login daemon's socket `invocation` names: an absolute
/// one.
fn login_socket(invocation: &Invocation) -> Result<PathBuf, CommandLine> {
    let path = invocation
        .value::<PathBuf>(&command_line::LOGIN_SOCKET)
        .ok()
        .flatten()
        .ok_or(CommandLine::NoLoginSocket)?;
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(CommandLine::RelativePath(path))
    }
}

/// A connection to the login daemon at the socket `invocation` names.
fn connected(invocation: &Invocation) -> Result<UnixStream, Box<dyn std::error::Error>> {
    let path = login_socket(invocation)?;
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
    /// What the list of people says each time it is shown, where anything:
    /// the automatic login that failed for good
    /// ([`command_line::AUTOMATIC_LOGIN_FAILED`]).
    pub told: Option<Message>,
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
        told: None,
    }
}

/// What the list of people says as `invocation` asks: that the machine's
/// automatic login failed, where it names
/// [`command_line::AUTOMATIC_LOGIN_FAILED`].
#[must_use]
pub fn told(invocation: &Invocation) -> Option<Message> {
    invocation
        .flag(&command_line::AUTOMATIC_LOGIN_FAILED)
        .then_some(text::AUTOMATIC_LOGIN_FAILED)
}

/// Runs the greeter on the machine, its command line read before
/// (`src/main.rs`, [`crate::command_line`]).
pub fn run(invocation: &Invocation) -> ExitCode {
    // The daemon is connected to once, before GTK opens anything: a
    // greeter that cannot reach it ends before it shows a screen.
    let socket = connected(invocation);
    let told = told(invocation);
    translation::bind_or_warn(DOMAIN, Path::new(LOCALE_DIRECTORY));
    match socket {
        Ok(socket) => serve(Settings { told, ..machine() }, socket, ended_by_signal()),
        Err(error) => {
            atomos_journal::say(
                Priority::Error,
                &GREETER_NOT_CONNECTED,
                format_args!(
                    "no connection to the login daemon: {}",
                    atomos_desktop_kit::journal::said(error.as_ref())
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
        atomos_journal::desktop::toolkit_not_started(
            &mut atomos_journal::Process,
            atomos_desktop_kit::journal::said(&error),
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
                // Started: the person's session is in front, the daemon's
                // word; the greeter ends with success, its unit stays
                // stopped and its compositor, bound to it, follows
                // (decision 0269: the greeter's unit ends after the
                // person's session is in front).
                if finish == Finish::Unavailable {
                    code.set(ExitCode::from(UNAVAILABLE));
                }
                main_loop.quit();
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
                            atomos_desktop_kit::journal::said(&error)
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
    greeter.tell(settings.told);
    greeter.start();
    main_loop.run();
    window.destroy();
    code.get()
}

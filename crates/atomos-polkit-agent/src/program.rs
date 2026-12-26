// SPDX-License-Identifier: GPL-3.0-or-later

//! The program: the agent of the session it runs in, on the system bus,
//! until the service manager or the compositor ends it.
//!
//! [`run`] is the machine's: logind's records, `/proc`, the account
//! database, polkit's helper socket, the system bus and the journal, and
//! the end asked by `SIGTERM` or `SIGINT`. [`serve`] is the same program
//! with what it reaches named, which the tests run on their own.
//!
//! Exit codes: 0 after an end asked for; 69 (`EX_UNAVAILABLE`) where the
//! agent is in no desktop session, the system bus cannot be reached, or
//! polkitd -- or a polkitd that took its place -- refuses the registration:
//! there is no session to be the agent of, and the compositor
//! starts it again under its budget (rulebook R22.38); 70 (`EX_SOFTWARE`)
//! where GTK cannot start.

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;
use std::task::Poll;

use atomos_desktop_kit::{program, translation};
use atomos_journal::Priority;
use atomos_journal::message::desktop::{APP_TOOLKIT_NOT_STARTED, APP_TRANSLATIONS_NOT_BOUND};
use atomos_journal::message::polkit_agent::{POLKIT_AGENT_ENDED, POLKIT_AGENT_NOT_UNREGISTERED};
use atomos_syscall_process::process::Signal;
use gio::prelude::*;

use crate::agent::{self, Agent, Settings};
use crate::fault;
use crate::messages::DOMAIN;
use crate::session::{Places, Session};

/// The account database on a machine.
pub const ACCOUNTS: &str = "/etc/passwd";

/// The exit code of an agent with no session to serve, or no polkitd to
/// serve it for: `EX_UNAVAILABLE`.
pub const UNAVAILABLE: u8 = 69;

/// The exit code of an agent whose toolkit could not start:
/// `EX_SOFTWARE`.
pub const SOFTWARE: u8 = 70;

/// The account polkitd runs as, as polkit's build and the system bus's
/// policy for its name have it.
pub const AUTHORITY: &str = "polkitd";

/// The machine's settings: polkitd's account, its helper's socket, the
/// machine's places and accounts, the locale the session gave, and the
/// journal.
#[must_use]
pub fn machine() -> Settings {
    Settings {
        authority: AUTHORITY.to_owned(),
        helper: PathBuf::from(atomos_polkit_agent_model::helper::SOCKET),
        places: Places::machine(),
        accounts: PathBuf::from(ACCOUNTS),
        locale: locale(|name| std::env::var(name).ok()),
        journal: Rc::new(RefCell::new(atomos_journal::Process)),
    }
}

/// The locale of the messages, as the C library chooses it: the first of
/// `LC_ALL`, `LC_MESSAGES` and `LANG` that is set and not empty, and `C`
/// where none is.
#[must_use]
pub fn locale(variable: impl Fn(&str) -> Option<String>) -> String {
    ["LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .filter_map(variable)
        .find(|value| !value.is_empty())
        .unwrap_or_else(|| "C".to_owned())
}

/// Runs the agent on the machine.
pub fn run() -> ExitCode {
    serve(
        machine(),
        atomos_syscall::process::getuid().as_raw(),
        std::process::id(),
        gio::bus_get_future(gio::BusType::System),
        ended_by_signal(),
    )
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

/// Binds the agent's messages to the catalogues under `directory`. Where
/// the binding is refused, the journal says so and the messages stay
/// English.
pub fn translate_from(directory: &Path) {
    if let Err(error) = translation::bind(DOMAIN, directory) {
        atomos_journal::say(
            Priority::Warning,
            &APP_TRANSLATIONS_NOT_BOUND,
            atomos_error::said(&error),
        );
    }
}

/// Runs the agent of process `pid`'s session, running as `uid`, with
/// `settings`, on the bus `bus` connects to, until `until` is ready.
pub fn serve(
    settings: Settings,
    uid: u32,
    pid: u32,
    bus: impl Future<Output = Result<gio::DBusConnection, glib::Error>> + 'static,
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
    translate_from(Path::new(program::LOCALE_DIRECTORY));
    let session = match Session::of(&settings.places, uid, pid) {
        Ok(session) => session,
        Err(error) => {
            settings.journal.borrow_mut().say(
                Priority::Error,
                &POLKIT_AGENT_ENDED,
                format_args!(
                    "the polkit agent has no session to serve: {}",
                    atomos_error::said(&error)
                ),
            );
            return ExitCode::from(UNAVAILABLE);
        }
    };
    let code = Rc::new(Cell::new(ExitCode::SUCCESS));
    let main_loop = glib::MainLoop::new(None, false);
    glib::MainContext::default().spawn_local({
        let code = code.clone();
        let main_loop = main_loop.clone();
        async move {
            if let Err(error) = served(settings.clone(), session, bus, until).await {
                settings.journal.borrow_mut().say(
                    Priority::Error,
                    &POLKIT_AGENT_ENDED,
                    atomos_error::said(&error),
                );
                code.set(ExitCode::from(UNAVAILABLE));
            }
            main_loop.quit();
        }
    });
    main_loop.run();
    code.get()
}

/// Why the agent could not serve its session.
#[derive(Debug, thiserror::Error)]
enum Unserved {
    /// The system bus could not be connected to.
    #[error("the system bus cannot be reached")]
    Unreached(#[source] std::io::Error),
    /// polkitd, or the polkitd that took its place, did not take the
    /// agent's registration.
    #[error("the agent could not register")]
    Unregistered(#[source] agent::Error),
}

/// The agent served until `until`: connected, registered, and unregistered
/// at the end.
async fn served(
    settings: Settings,
    session: Session,
    bus: impl Future<Output = Result<gio::DBusConnection, glib::Error>>,
    until: impl Future<Output = ()>,
) -> Result<(), Unserved> {
    let connection = bus
        .await
        .map_err(|error| Unserved::Unreached(fault::from_glib(&error)))?;
    let journal = settings.journal.clone();
    let agent = Agent::new(connection, session, settings);
    agent.register().await.map_err(Unserved::Unregistered)?;
    // The first registration polkitd refuses once it came back ends the
    // agent, as its first refusal does.
    let lost: Rc<RefCell<Option<agent::Error>>> = Rc::default();
    let losing = gio::Cancellable::new();
    agent.follow({
        let lost = lost.clone();
        let losing = losing.clone();
        move |error| {
            lost.replace(Some(error));
            losing.cancel();
        }
    });
    let mut until = std::pin::pin!(until);
    let mut lost_registration = losing.future();
    std::future::poll_fn(|context| {
        if lost_registration.as_mut().poll(context).is_ready() {
            return Poll::Ready(());
        }
        until.as_mut().poll(context)
    })
    .await;
    let ended = lost.take();
    if let Err(error) = agent.unregister().await {
        journal.borrow_mut().say(
            Priority::Notice,
            &POLKIT_AGENT_NOT_UNREGISTERED,
            format_args!(
                "the agent ends unregistered by polkitd: {}",
                atomos_error::said(&error)
            ),
        );
    }
    ended.map_or(Ok(()), |error| Err(Unserved::Unregistered(error)))
}

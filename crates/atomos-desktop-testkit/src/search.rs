// SPDX-License-Identifier: Apache-2.0

//! An app's search provider asked as the shell asks it (decision 0262):
//! over the harness's private session bus, from a connection of the
//! test's own, `org.gnome.Shell.SearchProvider2`'s methods at the
//! application's object path, while the main context runs the app's side.
//!
//! An app's program started as the bus starts it for the shell's search
//! ([`Service`]): a `GApplication` service, [`APP_SERVICE`](atomos_arguments::APP_SERVICE), the
//! option its unit runs it with once the session starts no app (decision
//! 0239), on a session bus of its own; asked as the shell asks it, the
//! windows it shows read from what GTK exports on that bus, and its end
//! waited for.

use std::cell::{Cell, RefCell};
use std::io::Read as _;
use std::path::Path;
use std::process::{Child, ChildStderr, Command, Stdio};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atomos_arguments::APP_SERVICE_NAME;
use atomos_testkit::bus::{Bus, SESSION_BUS};
use atomos_testkit::timeout::Timeout;
use gtk::gio;
use gtk::glib;
use gtk::prelude::*;

use crate::wait::{ran_for, until, until_within};

/// The search's interface, GNOME Shell's.
pub const INTERFACE: &str = "org.gnome.Shell.SearchProvider2";

/// GIO's timeout of a call that has none, `G_MAXINT`: a call is waited for
/// by its category instead ([`CALL`]).
const NO_TIMEOUT: i32 = i32::MAX;

/// The category a call is waited for by (§5d rule 35): a provider's
/// answer may hold the start of a program of its own -- the Calculator's
/// answers helper, started at its first question -- and a test that holds
/// a provider to the shell's second (decision 0262 point 6) measures the
/// answer's time itself.
const CALL: Timeout = Timeout::Start;

/// The shell's side: a connection of its own to the session bus.
#[derive(Debug, Clone)]
pub struct Shell {
    /// The connection.
    connection: gio::DBusConnection,
}

impl Shell {
    /// A connection of the test's own to the session bus, the harness's
    /// private one.
    ///
    /// # Errors
    ///
    /// GIO's, where the bus's address is unknown or the connection fails.
    pub fn connected() -> Result<Self, glib::Error> {
        let address =
            gio::dbus_address_get_for_bus_sync(gio::BusType::Session, gio::Cancellable::NONE)?;
        let connection = gio::DBusConnection::for_address_sync(
            &address,
            gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
                | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
            None,
            gio::Cancellable::NONE,
        )?;
        Ok(Self { connection })
    }

    /// The connection.
    #[must_use]
    pub fn connection(&self) -> &gio::DBusConnection {
        &self.connection
    }

    /// The answer, or the error, of the provider `destination` serves at
    /// `path` to `method` with `parameters`, the main context run until it
    /// comes, the bound of a program's start ([`Timeout::Start`]) at most.
    ///
    /// # Errors
    ///
    /// The provider's error, or the bus's.
    pub fn asked(
        &self,
        destination: &str,
        path: &str,
        method: &str,
        parameters: &glib::Variant,
    ) -> Result<glib::Variant, glib::Error> {
        let answer = Rc::new(RefCell::new(None));
        let kept = answer.clone();
        self.connection.call(
            Some(destination),
            path,
            INTERFACE,
            method,
            Some(parameters),
            None,
            gio::DBusCallFlags::NONE,
            NO_TIMEOUT,
            gio::Cancellable::NONE,
            move |result| {
                kept.replace(Some(result));
            },
        );
        until_within(&format!("the answer to {method}"), CALL, || {
            answer.borrow().is_some()
        });
        // The wait ended with the answer there, or failed the test.
        let none = glib::Error::new(gio::DBusError::NoReply, &format!("no answer to {method}"));
        answer.take().unwrap_or(Err(none))
    }

    /// The results `destination` finds for `terms`: `GetInitialResultSet`.
    ///
    /// # Errors
    ///
    /// As [`Shell::asked`], and `org.freedesktop.DBus.Error.InvalidArgs`
    /// where the answer is no `(as)`.
    pub fn results(
        &self,
        destination: &str,
        path: &str,
        terms: &[&str],
    ) -> Result<Vec<String>, glib::Error> {
        strings(&self.asked(
            destination,
            path,
            "GetInitialResultSet",
            &(terms.to_vec(),).to_variant(),
        )?)
    }

    /// The results `destination` keeps of `previous` for the narrower
    /// `terms`: `GetSubsearchResultSet`.
    ///
    /// # Errors
    ///
    /// As [`Shell::results`].
    pub fn narrowed(
        &self,
        destination: &str,
        path: &str,
        previous: &[String],
        terms: &[&str],
    ) -> Result<Vec<String>, glib::Error> {
        strings(&self.asked(
            destination,
            path,
            "GetSubsearchResultSet",
            &(previous.to_vec(), terms.to_vec()).to_variant(),
        )?)
    }

    /// `GetResultMetas`' `aa{sv}` for `identifiers`.
    ///
    /// # Errors
    ///
    /// As [`Shell::asked`], and `org.freedesktop.DBus.Error.InvalidArgs`
    /// where the answer is no `(aa{sv})`.
    pub fn metas(
        &self,
        destination: &str,
        path: &str,
        identifiers: &[String],
    ) -> Result<glib::Variant, glib::Error> {
        let answer = self.asked(
            destination,
            path,
            "GetResultMetas",
            &(identifiers.to_vec(),).to_variant(),
        )?;
        let unshaped = shaped(&answer, "(aa{sv})");
        (answer.type_().as_str() == "(aa{sv})")
            .then(|| answer.child_value(0))
            .ok_or(unshaped)
    }
}

atomos_error::error! {
    /// Why a [`Service`] could not be started, asked or ended as the test
    /// asked: each says what the program said on its standard error where that
    /// tells why.
    #[derive(Debug)]
    pub enum Unserved {
        /// The program could not be started.
        #[error("the program could not be started")]
        Started(#[source] std::io::Error),
        /// Its standard error could not be read.
        #[error("its standard error could not be read")]
        Unread,
        /// Its bus could not be had.
        #[error("its bus could not be had")]
        Bus(#[source] glib::Error),
        /// It ended before it owned its name, or before it showed a window.
        #[error("it ended first, saying: {0}")]
        Ended(String),
        /// Its objects on the bus could not be read.
        #[error("its objects could not be read")]
        Objects(#[source] glib::Error),
        /// Its objects' description is no description.
        #[error("its objects' description is no description: {0}")]
        Described(String),
        /// It refused to quit.
        #[error("it refused to quit")]
        Quit(#[source] glib::Error),
        /// Its end could not be waited for.
        #[error("its end could not be waited for")]
        Waited(#[source] std::io::Error),
    }
}

/// An app's program started as the bus starts it for a search: a
/// `GApplication` service on a session bus of its own, so that no
/// application of the test's process owns its name there. Dropped, it is
/// killed and waited for -- to no effect where it ended -- so that no
/// program outlives its test.
#[derive(Debug)]
pub struct Service {
    /// Its name on the bus, the app's identifier.
    identifier: String,
    /// The shell's side, on the service's own bus.
    shell: Shell,
    /// What it says on its standard error, and whether it ended.
    said: Said,
    /// The process.
    running: Child,
    /// The bus of its own, served as long as the service is.
    _bus: Bus,
}

impl Service {
    /// The program at `program`, the app `identifier`'s, started with
    /// [`APP_SERVICE`](atomos_arguments::APP_SERVICE) and nothing else on a session bus of its own,
    /// with the test's display, settings and the environment `prepared`
    /// adds; returned once it owns its name there, a start's bound at most.
    ///
    /// # Errors
    ///
    /// [`Unserved`], where it could not be started or ended before it owned
    /// its name.
    pub fn started(
        program: &Path,
        identifier: &str,
        prepared: impl FnOnce(&mut Command),
    ) -> Result<Self, Unserved> {
        let option = format!("--{APP_SERVICE_NAME}");
        Self::started_with(program, &[option.as_str()], identifier, prepared)
    }

    /// The program started with `arguments`, as [`Service::started`]: for
    /// the breaker that starts it as its unit started it before the session
    /// started no app (no argument at all).
    ///
    /// # Errors
    ///
    /// As [`Service::started`].
    pub fn started_with(
        program: &Path,
        arguments: &[&str],
        identifier: &str,
        prepared: impl FnOnce(&mut Command),
    ) -> Result<Self, Unserved> {
        let bus = Bus::start("search-service");
        let mut command = atomos_testkit::run::command(program);
        command
            .args(arguments)
            .env(SESSION_BUS, bus.address())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        prepared(&mut command);
        let mut running = command.spawn().map_err(Unserved::Started)?;
        let said = Said::read(running.stderr.take().ok_or(Unserved::Unread)?)?;
        let connection = gio::DBusConnection::for_address_sync(
            bus.address(),
            gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
                | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
            None,
            gio::Cancellable::NONE,
        )
        .map_err(Unserved::Bus)?;
        let service = Self {
            identifier: identifier.to_owned(),
            shell: Shell { connection },
            said,
            running,
            _bus: bus,
        };
        service.owned()?;
        Ok(service)
    }

    /// The shell's side on the service's bus.
    #[must_use]
    pub const fn shell(&self) -> &Shell {
        &self.shell
    }

    /// The windows it exports on its bus now: their numbers below its
    /// object path's `window` (GTK's `<path>/window/<n>`), in order --
    /// none where its object path has no `window` below it.
    ///
    /// # Errors
    ///
    /// [`Unserved::Objects`] or [`Unserved::Described`], where its objects
    /// could not be read.
    pub fn windows(&self) -> Result<Vec<String>, Unserved> {
        let path = atomos_activation::object_path(&self.identifier);
        let below = self.children(&path)?;
        let mut windows = if below.iter().any(|node| node == "window") {
            self.children(&format!("{path}/window"))?
        } else {
            Vec::new()
        };
        windows.sort_by_key(|name| (name.len(), name.clone()));
        Ok(windows)
    }

    /// Waits until it exports a window, or ends, a start's bound at most;
    /// the windows it exports then. A window an action makes is exported as
    /// the action runs, before the call that ran it is answered.
    ///
    /// # Errors
    ///
    /// [`Unserved::Ended`] where it ended first, or as
    /// [`Service::windows`].
    pub fn shown(&self) -> Result<Vec<String>, Unserved> {
        until_within(
            &format!("a window of {}'s", self.identifier),
            Timeout::Start,
            || self.said.closed() || self.windows().is_ok_and(|windows| !windows.is_empty()),
        );
        (!self.said.closed())
            .then_some(())
            .ok_or(Unserved::Ended(self.said.text()))?;
        self.windows()
    }

    /// Waits for its end by itself: `idle` -- the test's subject, its idle
    /// time after the last call -- and then a start's bound at most, for
    /// GIO's own grace and its exit; how it ended.
    ///
    /// # Errors
    ///
    /// [`Unserved::Waited`], where its end could not be waited for.
    pub fn ended_within(mut self, idle: Duration) -> Result<Ended, Unserved> {
        ran_for(idle);
        until_within(
            &format!(
                "{}'s end, its idle time after its last call",
                self.identifier
            ),
            Timeout::Start,
            || self.said.closed(),
        );
        self.exit()
    }

    /// Asks it to quit (`app.quit`) and waits for its end, an answer's
    /// bound at most: how it ended.
    ///
    /// # Errors
    ///
    /// [`Unserved::Quit`] where it refused, or [`Unserved::Waited`].
    pub fn quit(mut self) -> Result<Ended, Unserved> {
        let quit = glib::Variant::tuple_from_iter([
            "quit".to_variant(),
            Vec::<glib::Variant>::new().to_variant(),
            glib::VariantDict::new(None).end(),
        ]);
        self.shell
            .connection
            .call_sync(
                Some(&self.identifier),
                &atomos_activation::object_path(&self.identifier),
                "org.gtk.Actions",
                "Activate",
                Some(&quit),
                None,
                gio::DBusCallFlags::NONE,
                -1,
                gio::Cancellable::NONE,
            )
            .map_err(Unserved::Quit)?;
        until(
            &format!("{}'s end once asked to quit", self.identifier),
            || self.said.closed(),
        );
        self.exit()
    }

    /// How it ended, once its standard error closed.
    fn exit(&mut self) -> Result<Ended, Unserved> {
        let status = self.running.wait().map_err(Unserved::Waited)?;
        Ok(Ended {
            exit: status.code(),
            said: self.said.text(),
        })
    }

    /// Waits until it owns its name, as it registers, or ends, a start's
    /// bound at most.
    fn owned(&self) -> Result<(), Unserved> {
        let owned = Rc::new(Cell::new(false));
        // Its name taken wakes the wait, and its standard error closed as
        // it ends.
        let watch = gio::bus_watch_name_on_connection(
            &self.shell.connection,
            &self.identifier,
            gio::BusNameWatcherFlags::NONE,
            {
                let owned = owned.clone();
                move |_, _, _| owned.set(true)
            },
            |_, _| {},
        );
        until_within(
            &format!("{} owning its name", self.identifier),
            Timeout::Start,
            || owned.get() || self.said.closed(),
        );
        gio::bus_unwatch_name(watch);
        owned
            .get()
            .then_some(())
            .ok_or(Unserved::Ended(self.said.text()))
    }

    /// The nodes it exports right below `path`, as its introspection names
    /// them.
    fn children(&self, path: &str) -> Result<Vec<String>, Unserved> {
        let answer = self
            .shell
            .connection
            .call_sync(
                Some(&self.identifier),
                path,
                "org.freedesktop.DBus.Introspectable",
                "Introspect",
                None,
                None,
                gio::DBusCallFlags::NONE,
                -1,
                gio::Cancellable::NONE,
            )
            .map_err(Unserved::Objects)?;
        let (xml,) = answer
            .get::<(String,)>()
            .ok_or(Unserved::Described(answer.to_string()))?;
        let nodes = gio::DBusNodeInfo::for_xml(&xml).map_err(Unserved::Objects)?;
        Ok(nodes
            .nodes()
            .iter()
            .filter_map(|node| node.path().map(str::to_owned))
            .collect())
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        // Ended and waited for already where the test passed, which the
        // kill and the wait change nothing of; killed where it failed first.
        let _ = self.running.kill();
        let _ = self.running.wait();
    }
}

/// How a [`Service`] ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    /// Its exit code; none where a signal ended it.
    pub exit: Option<i32>,
    /// What it said on its standard error.
    pub said: String,
}

/// What a [`Service`] says on its standard error, read by a thread of its
/// own as it says it: so that its pipe never fills, and so that its end --
/// the pipe closed with the process -- wakes a wait on the default main
/// context.
#[derive(Debug)]
struct Said {
    /// What it said so far.
    text: Arc<Mutex<Vec<u8>>>,
    /// Whether the pipe was closed: the program ended.
    closed: Arc<AtomicBool>,
}

impl Said {
    /// Reads `stderr` from now on, to its end.
    fn read(mut stderr: ChildStderr) -> Result<Self, Unserved> {
        let text = Arc::new(Mutex::new(Vec::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let (kept, ended) = (text.clone(), closed.clone());
        std::thread::Builder::new()
            .name("service-stderr".to_owned())
            .spawn(move || {
                let mut buffer = [0_u8; 4096];
                while let Ok(read @ 1..) = stderr.read(&mut buffer) {
                    kept.lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .extend_from_slice(buffer.get(..read).unwrap_or_default());
                }
                ended.store(true, Ordering::SeqCst);
                // Wakes the main context's poll, where a wait for the end
                // blocks (`main_loop`).
                glib::MainContext::default().wakeup();
            })
            .map_err(Unserved::Started)?;
        Ok(Self { text, closed })
    }

    /// Whether the program ended: its standard error closed.
    fn closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// What it said so far.
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.text.lock().unwrap_or_else(PoisonError::into_inner))
            .into_owned()
    }
}

/// The strings of an answer of `(as)`.
fn strings(answer: &glib::Variant) -> Result<Vec<String>, glib::Error> {
    answer
        .get::<(Vec<String>,)>()
        .map(|(strings,)| strings)
        .ok_or_else(|| shaped(answer, "(as)"))
}

/// The error of an answer that is not of the type `wanted`.
fn shaped(answer: &glib::Variant, wanted: &str) -> glib::Error {
    glib::Error::new(
        gio::DBusError::InvalidArgs,
        &format!("an answer of {}, not {wanted}", answer.type_()),
    )
}

#[cfg(test)]
mod tests {
    use gtk::gio;
    use gtk::prelude::*;

    use super::{shaped, strings};

    #[test]
    fn an_answer_of_another_type_is_said_with_both_types() {
        assert_eq!(
            strings(&(vec!["a".to_owned()],).to_variant()).ok(),
            Some(vec!["a".to_owned()])
        );
        let refused = strings(&("a",).to_variant())
            .err()
            .unwrap_or_else(|| panic!("(s) read as (as)"));
        assert_eq!(refused.message(), "an answer of (s), not (as)");
        assert!(shaped(&().to_variant(), "(as)").matches(gio::DBusError::InvalidArgs));
    }
}

// SPDX-License-Identifier: Apache-2.0

//! An app held to D-Bus activation, the one way the desktop launches an app
//! (decisions 0238 and 0239), asked as a launcher asks it; and a fake app a
//! launcher's tests ask instead.
//!
//! What a launcher needs of an app ([`violations`]): a desktop entry named
//! by its identifier that says `DBusActivatable=true`; the application
//! registered under that identifier on the bus -- not apart, which no
//! launcher reaches -- at the object path the identifier makes, and
//! [`answered`] there: `Activate` shows a window, and an app that opens no
//! files refuses `Open`; each action the entry names one of the app's own,
//! which `ActivateAction` runs; and, where the entry names types of files,
//! the application opening files, which `Open` asks. GIO serves
//! `org.freedesktop.Application` for such an application; [`ask`] calls it
//! on the test's private bus as Files, the dock and the shell call it, by
//! the one launcher (`atomos_activation`).
//!
//! An app's program started as the bus starts it -- its unit runs it as a
//! `GApplication` service, `--gapplication-service` -- and asked as a
//! launcher asks it ([`started_by_the_bus`]): the windows it then shows, read from what
//! GTK exports on the bus, are the ones the call asked, and no other
//! (rulebook R22.63).
//!
//! The fake app ([`App`]), on the display's own session bus
//! ([`crate::display`]), owns its well-known name, serves
//! `org.freedesktop.Application` at the object path the name makes, and
//! records each call -- `Activate`, `Open`, `ActivateAction` -- with its
//! parameters, or refuses each while it is told to. A test reads back what
//! a launcher asked it, and with which activation token. It serves on a
//! connection of its own, on the test's main thread: a launcher's call is
//! answered as the test's main loop turns, as a `block_on` or a wait for a
//! condition turns it. Dropped, it closes its connection, and its name and
//! object leave the bus with it.
//!
//! A fake app made the person's default app of a type of files
//! ([`Handler`]) is what a launcher of such a file reaches -- GTK's file
//! launcher, GIO's default app --, as the desktop reaches Files for a
//! folder: its desktop entry laid in the person's data and chosen for the
//! type through GIO, which keeps the person's other choices
//! ([`Handler::folders`], the app of folders, in Files's place). Dropped,
//! its entry goes, and the type's former default app is chosen again, once
//! GIO knows it so.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, Stdio};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atomos_activation::{self as activation, ACTIVATABLE, ACTIVATE_ACTION, Request};
use atomos_arguments::APP_SERVICE_NAME;
use atomos_desktop_entry::entry::{Flag, List};
use atomos_desktop_kit::program::Program;
use atomos_testkit::timeout::Timeout;
use gtk::gio;
use gtk::glib;
use gtk::prelude::*;

use crate::wait;

/// The interface an activatable app serves (the Desktop Entry
/// Specification, "D-Bus Activation").
const APPLICATION: &str = r#"<node>
  <interface name="org.freedesktop.Application">
    <method name="Activate">
      <arg type="a{sv}" direction="in"/>
    </method>
    <method name="Open">
      <arg type="as" direction="in"/>
      <arg type="a{sv}" direction="in"/>
    </method>
    <method name="ActivateAction">
      <arg type="s" direction="in"/>
      <arg type="av" direction="in"/>
      <arg type="a{sv}" direction="in"/>
    </method>
  </interface>
</node>"#;

/// The error a refusing app answers with.
pub const REFUSAL: &str = "org.freedesktop.DBus.Error.Failed";

/// The bus's answer to `RequestName` that the name is the caller's now.
const PRIMARY_OWNER: u32 = 1;

/// `RequestName`'s flag that the caller does not wait in a queue for a
/// name another owns.
const DO_NOT_QUEUE: u32 = 4;

/// Why the app could not be served.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The session bus, a connection to it, the interface or the object
    /// could not be had.
    #[error("the app could not be served on the session bus")]
    Unserved(#[source] glib::Error),
    /// The interface's description names no interface of its name.
    #[error("the description of {} names no such interface", activation::INTERFACE)]
    Interface,
    /// The name is another's.
    #[error("the name {name} is another's")]
    Taken {
        /// The name asked for.
        name: String,
    },
    /// The app's desktop entry could not be laid in the person's data.
    #[error("the app's desktop entry could not be written")]
    Entry(#[source] std::io::Error),
    /// GIO could not make the app the default of its type.
    #[error("the app could not be made the default of its type")]
    Chosen(#[source] glib::Error),
}

/// A fake activatable app, serving until it is dropped.
#[derive(Debug)]
pub struct App {
    /// Each call it was made: its method and parameters, in order.
    asked: Rc<RefCell<Vec<(String, glib::Variant)>>>,
    /// Whether it refuses the calls made from now on.
    refusing: Rc<Cell<bool>>,
    /// The connection it serves on, closed as it is dropped.
    connection: gio::DBusConnection,
}

impl App {
    /// The app `name`, serving on the session bus once this returns.
    ///
    /// # Errors
    ///
    /// [`Error`] where the app could not be served on the session bus, or
    /// its name is another's.
    pub fn served(name: &str) -> Result<Self, Error> {
        let address =
            gio::dbus_address_get_for_bus_sync(gio::BusType::Session, gio::Cancellable::NONE)
                .map_err(Error::Unserved)?;
        let connection = gio::DBusConnection::for_address_sync(
            &address,
            gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
                | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
            None,
            gio::Cancellable::NONE,
        )
        .map_err(Error::Unserved)?;
        let node = gio::DBusNodeInfo::for_xml(APPLICATION).map_err(Error::Unserved)?;
        let app = Self {
            asked: Rc::default(),
            refusing: Rc::default(),
            connection,
        };
        let (asked, refusing) = (app.asked.clone(), app.refusing.clone());
        let interface = node
            .lookup_interface(activation::INTERFACE)
            .ok_or(Error::Interface)?;
        // The registration lasts as long as the connection: the app's.
        let _registration = app
            .connection
            .register_object(&activation::object_path(name), &interface)
            .method_call(move |_, _, _, _, method, parameters, invocation| {
                asked.borrow_mut().push((method.to_owned(), parameters));
                if refusing.get() {
                    invocation.return_dbus_error(REFUSAL, "Refused by the test.");
                } else {
                    invocation.return_value(None);
                }
            })
            .build()
            .map_err(Error::Unserved)?;
        let owned = app
            .connection
            .call_sync(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "RequestName",
                Some(&(name, DO_NOT_QUEUE).to_variant()),
                None,
                gio::DBusCallFlags::NONE,
                -1,
                gio::Cancellable::NONE,
            )
            .map_err(Error::Unserved)?;
        if owned.get::<(u32,)>() != Some((PRIMARY_OWNER,)) {
            return Err(Error::Taken {
                name: name.to_owned(),
            });
        }
        Ok(app)
    }

    /// Makes the app refuse the calls made from now on, or answer them.
    pub fn refuse(&self, refusing: bool) {
        self.refusing.set(refusing);
    }

    /// The platform data of each `Activate` it was asked, in order.
    #[must_use]
    pub fn activated(&self) -> Vec<glib::VariantDict> {
        self.asked
            .borrow()
            .iter()
            .filter(|(method, _)| method == activation::ACTIVATE)
            .map(|(_, parameters)| glib::VariantDict::new(Some(&parameters.child_value(0))))
            .collect()
    }

    /// The URIs and platform data of each `Open` it was asked, in order.
    #[must_use]
    pub fn opened(&self) -> Vec<(Vec<String>, glib::VariantDict)> {
        self.asked
            .borrow()
            .iter()
            .filter(|(method, _)| method == activation::OPEN)
            .map(|(_, parameters)| {
                (
                    parameters.child_value(0).get().unwrap_or_default(),
                    glib::VariantDict::new(Some(&parameters.child_value(1))),
                )
            })
            .collect()
    }

    /// The name and the string target, where it has one, of each
    /// `ActivateAction` it was asked, in order: an action a notification's
    /// button or a shell's provider ran.
    #[must_use]
    pub fn actions(&self) -> Vec<(String, Option<String>)> {
        self.asked
            .borrow()
            .iter()
            .filter(|(method, _)| method == ACTIVATE_ACTION)
            .map(|(_, parameters)| {
                let target = parameters
                    .child_value(1)
                    .iter()
                    .next()
                    .and_then(|target| target.as_variant())
                    .and_then(|target| target.str().map(str::to_owned));
                (parameters.child_value(0).get().unwrap_or_default(), target)
            })
            .collect()
    }

    /// The name and the parameter, where it has one, of each
    /// `ActivateAction` it was asked, in order: an action of a parameter of
    /// any type -- the list of URIs a file action is handed (decision
    /// 0329).
    #[must_use]
    pub fn action_parameters(&self) -> Vec<(String, Option<glib::Variant>)> {
        self.asked
            .borrow()
            .iter()
            .filter(|(method, _)| method == ACTIVATE_ACTION)
            .map(|(_, parameters)| {
                let parameter = parameters
                    .child_value(1)
                    .iter()
                    .next()
                    .and_then(|parameter| parameter.as_variant());
                (
                    parameters.child_value(0).get().unwrap_or_default(),
                    parameter,
                )
            })
            .collect()
    }

    /// The platform data of each `ActivateAction` it was asked, in order:
    /// where the activation token came with the action.
    #[must_use]
    pub fn action_data(&self) -> Vec<glib::VariantDict> {
        self.asked
            .borrow()
            .iter()
            .filter(|(method, _)| method == ACTIVATE_ACTION)
            .map(|(_, parameters)| glib::VariantDict::new(Some(&parameters.child_value(2))))
            .collect()
    }

    /// The connection it serves on: a test serves another interface of
    /// the app's on it, as the app would on its own.
    #[must_use]
    pub const fn connection(&self) -> &gio::DBusConnection {
        &self.connection
    }
}

impl Drop for App {
    fn drop(&mut self) {
        // Its name and object leave the bus with the connection.
        let _ = self.connection.close_sync(gio::Cancellable::NONE);
    }
}

/// A fake app ([`App`]) made the person's default app of a type of files,
/// serving until it is dropped.
#[derive(Debug)]
pub struct Handler {
    /// The app.
    app: App,
    /// Its desktop entry, in the person's data.
    entry: PathBuf,
    /// The type of files it is the default of.
    content_type: String,
    /// The type's default app before it, chosen again as it is dropped.
    former: Option<gio::AppInfo>,
}

/// The app the tests make the default of folders, as Files is on the
/// desktop: [`Handler::folders`].
const FOLDERS: &str = "de.ts13.atomos.test.Folders";

/// The type of a folder, which Files opens.
const FOLDER: &str = "inode/directory";

impl Handler {
    /// The app `de.ts13.atomos.test.Folders`, the default of folders,
    /// serving once this returns: what Show in Files reaches in a test, in
    /// Files's place.
    ///
    /// # Errors
    ///
    /// [`Error`] where the app could not be served, its entry could not be
    /// written, or GIO could not make it the default.
    pub fn folders() -> Result<Self, Error> {
        Self::installed(FOLDERS, FOLDER)
    }

    /// The app, serving on a connection of its own: a test pings it there
    /// to take in what it answered ([`wait::answered_through`]).
    #[must_use]
    pub const fn app(&self) -> &App {
        &self.app
    }

    /// The app `name`, an activatable app of `content_type`, serving on
    /// the session bus and GIO's default of the type once this returns;
    /// where it cannot be, nothing of it is left.
    ///
    /// # Errors
    ///
    /// [`Error`] where the app could not be served, its entry could not be
    /// written, or GIO could not make it the default.
    fn installed(name: &str, content_type: &str) -> Result<Self, Error> {
        let app = App::served(name)?;
        let applications = glib::user_data_dir().join("applications");
        std::fs::create_dir_all(&applications).map_err(Error::Entry)?;
        let id = format!("{name}.desktop");
        let handler = Self {
            app,
            entry: applications.join(&id),
            content_type: content_type.to_owned(),
            former: gio::AppInfo::default_for_type(content_type, false),
        };
        let (apps, written) = Apps::changed(|| {
            std::fs::write(
                &handler.entry,
                format!(
                    "[Desktop Entry]\nType=Application\nName={name}\nDBusActivatable=true\n\
                     MimeType={content_type};\nNoDisplay=true\n"
                ),
            )
        });
        written.map_err(Error::Entry)?;
        let mut known = None;
        apps.until(&format!("GIO knows {id}"), || {
            known = gio::AppInfo::all()
                .into_iter()
                .find(|app| app.id().is_some_and(|listed| listed == id));
            known.is_some()
        });
        let (apps, chosen) = Apps::changed(|| {
            known
                .into_iter()
                .try_for_each(|app| app.set_as_default_for_type(content_type))
        });
        chosen.map_err(Error::Chosen)?;
        apps.until(&format!("{id} the default of {content_type}"), || {
            handler.is_default(Some(&id))
        });
        Ok(handler)
    }

    /// The URIs of each `Open` the app was asked, in order, once it was
    /// asked `count` times.
    #[must_use]
    pub fn opened(&self, count: usize) -> Vec<Vec<String>> {
        wait::until(&format!("{count} files opened"), || {
            self.app.opened().len() >= count
        });
        self.app
            .opened()
            .into_iter()
            .map(|(uris, _)| uris)
            .collect()
    }

    /// Whether GIO's default app of the type is the one `id` names, or
    /// none.
    fn is_default(&self, id: Option<&str>) -> bool {
        gio::AppInfo::default_for_type(&self.content_type, false)
            .and_then(|app| app.id())
            .as_deref()
            == id
    }
}

impl Drop for Handler {
    fn drop(&mut self) {
        // The type's former default is chosen again; with none, the
        // person's choices for the type are forgotten, the app's with them.
        // The next test finds GIO knowing it so, and takes it as the former
        // default of its own app.
        let (apps, ()) = Apps::changed(|| {
            let _ = std::fs::remove_file(&self.entry);
            if let Some(former) = &self.former {
                let _ = former.set_as_default_for_type(&self.content_type);
            } else {
                gio::AppInfo::reset_type_associations(&self.content_type);
            }
        });
        // Waited for, not judged: a drop also runs as a failed test unwinds,
        // where a second panic would end every test of the program; a
        // default GIO never came to know shows in the next test's wait.
        let former = self.former.as_ref().and_then(gio::AppInfo::id);
        let _ = apps.waited(wait::LIVENESS, || self.is_default(former.as_deref()));
    }
}

/// A change of GIO's apps or their defaults -- an app's entry written or
/// removed, a default chosen --, watched from before it is made until the
/// test has waited for GIO to know it. GIO reads the apps again on a worker
/// of its own as their files change, and says so on the main context only
/// to whoever holds its monitor (`g_app_info_monitor_get`): a wait on GIO's
/// apps with no monitor held is woken by its bound alone, and fails late
/// ([`wait::Missed::Late`]) -- Files's tests of opening red in 15 of 80
/// runs, none once the monitor was held (row cf2815cc09). A watch is made
/// only with the change it watches, and is waited on once: never taken
/// after the change, never left out of the wait.
#[derive(Debug)]
pub struct Apps {
    monitor: gio::AppInfoMonitor,
    told: Option<glib::SignalHandlerId>,
}

impl Apps {
    /// Watches GIO's apps, makes `change`, and hands back the watch and
    /// what `change` gave.
    #[must_use]
    pub fn changed<T>(change: impl FnOnce() -> T) -> (Self, T) {
        let monitor = gio::AppInfoMonitor::get();
        let told = Some(monitor.connect_changed(|_| {}));
        let made = change();
        (Self { monitor, told }, made)
    }

    /// [`wait::until`] `done` holds of GIO's apps, woken by GIO's word of
    /// them; the watch ends with the wait.
    ///
    /// # Panics
    ///
    /// As [`wait::until`].
    #[track_caller]
    pub fn until(self, what: &str, done: impl FnMut() -> bool) {
        wait::until(what, done);
        drop(self);
    }

    /// [`wait::waited`] `done` holds of GIO's apps, within `bound`, woken
    /// by GIO's word of them; the watch ends with the wait.
    ///
    /// # Errors
    ///
    /// [`wait::Missed`], where `done` is not seen to hold.
    pub fn waited(self, bound: Timeout, done: impl FnMut() -> bool) -> Result<(), wait::Missed> {
        let waited = wait::waited(bound, done);
        drop(self);
        waited
    }
}

impl Drop for Apps {
    fn drop(&mut self) {
        if let Some(told) = self.told.take() {
            self.monitor.disconnect(told);
        }
    }
}

/// The activation token of platform `data` under both its keys -- GTK 4's
/// and GTK 3's -- where it holds them.
#[must_use]
pub fn tokens(data: &glib::VariantDict) -> (Option<String>, Option<String>) {
    let token = |key: &str| data.lookup::<String>(key).ok().flatten();
    (
        token(activation::ACTIVATION_TOKEN),
        token(activation::STARTUP_ID),
    )
}

/// The longest what an activation left pending is dispatched for, once
/// its window shows: a window's first frames and the calls GTK queues
/// take milliseconds, and an app that never idles -- an animation, a
/// source that runs on -- is not waited on past it.
const SETTLING: Duration = Duration::from_secs(1);

/// What keeps the app `program` describes, made as `application`, from
/// being launched by D-Bus activation; its desktop entry's template is
/// `data/<identifier>.desktop.in` under `crate_directory`. One sentence
/// each; empty where nothing does. The identifier is a well-known name a
/// launcher reaches by its desktop file ID by its type, a name within
/// atomos's namespace (decision 0319), and so not asked again.
#[must_use]
pub fn violations(
    program: &Program,
    application: &impl IsA<gio::Application>,
    crate_directory: &Path,
) -> Vec<String> {
    let application = application.as_ref();
    let identifier = program.identifier.word();
    let mut found = Vec::new();
    let named = application.application_id();
    if named.as_deref() != Some(identifier) {
        found.push(format!(
            "the application is {named:?}, and is {identifier}: a launcher reaches it by its \
             desktop file ID"
        ));
    }
    if application
        .flags()
        .contains(gio::ApplicationFlags::NON_UNIQUE)
    {
        found.push(
            "the application runs apart: it registers no name on the bus, and no launcher \
             reaches it"
                .to_owned(),
        );
    } else if !application.is_registered() {
        found.push("the application is not registered on the bus".to_owned());
    } else if application.dbus_object_path().as_deref()
        != Some(activation::object_path(identifier).as_str())
    {
        found.push(format!(
            "the application is at {:?} on the bus, and is at {}",
            application.dbus_object_path(),
            activation::object_path(identifier)
        ));
    } else {
        found.extend(answered(application));
    }
    let template = crate_directory.join(format!("data/{identifier}.desktop.in"));
    let text = match std::fs::read_to_string(&template) {
        Ok(text) => text,
        Err(error) => {
            found.push(format!(
                "the app has no desktop entry {}: {}",
                template.display(),
                atomos_error::said(&error)
            ));
            return found;
        }
    };
    let entry = match atomos_desktop_entry::entry::read(&text) {
        Ok(entry) => entry,
        Err(error) => {
            found.push(format!(
                "its desktop entry {} is none the Desktop Entry Specification allows: {}",
                template.display(),
                atomos_error::said(&error)
            ));
            return found;
        }
    };
    if !entry.is(Flag::DBusActivatable) {
        found.push(format!(
            "its desktop entry does not say {ACTIVATABLE}=true: no launcher starts it"
        ));
    }
    for action in entry.list(List::Actions) {
        if application.lookup_action(&action).is_none() {
            found.push(format!(
                "its desktop entry's action {action} is no action of the app's (app.{action}), \
                 which ActivateAction runs"
            ));
        }
    }
    let opens = application
        .flags()
        .contains(gio::ApplicationFlags::HANDLES_OPEN);
    if !entry.list(List::MimeType).is_empty() && !opens {
        found.push(
            "its desktop entry names types of files, and the application opens no files, \
             which Open asks"
                .to_owned(),
        );
    }
    found
}

/// Asks the app registered as `identifier` on the session bus for
/// `request` with `token`, as a launcher asks it, and runs the main context
/// until it answered: the app, in this process, answers there.
///
/// # Errors
///
/// What the bus or the app answered: an app that opens no files answers
/// `Open` with `org.freedesktop.DBus.Error.NotSupported`.
pub fn ask(identifier: &str, request: Request<'_>, token: Option<&str>) -> Result<(), glib::Error> {
    glib::MainContext::default().block_on(activation::ask(identifier, request, token))
}

/// Whether `application`, handed an empty command line as
/// `g_application_run` hands one before the application registers, goes on
/// to run: its `handle-local-options` handlers run, so that what they open
/// -- an app's settings -- is there for its activation and its `Open`, as
/// in the program. For a test whose application is registered without
/// running it: an app that opens its settings in its local options does
/// nothing when activated before.
#[must_use]
pub fn command_line_read(application: &impl IsA<gio::Application>) -> bool {
    let status: i32 = application
        .as_ref()
        .emit_by_name("handle-local-options", &[&glib::VariantDict::new(None)]);
    status < 0
}

/// The activation token the tests hand an app.
pub const TOKEN: &str = "atomos-test-token";

/// What an app's program did, started as the bus starts it and asked as a
/// launcher asks it ([`started_by_the_bus`]).
#[derive(Debug)]
pub struct Served {
    /// The windows it exported on the bus once it answered: their numbers
    /// below its object path's `window` (GTK's `<path>/window/<n>`), in
    /// order.
    pub windows: Vec<String>,
    /// Its exit code, once asked to quit (`app.quit`); none where a signal
    /// ended it.
    pub exit: Option<i32>,
    /// What it said on its standard error.
    pub errors: String,
}

/// The app `identifier`'s program, at `program`, started as the session
/// bus starts it by its unit -- a `GApplication` service,
/// [`APP_SERVICE`](atomos_arguments::APP_SERVICE) -- on a session bus of its own, so that no application of the test's
/// process owns its name there, with the test's display, settings and the
/// environment `prepared` adds; asked `request` with [`TOKEN`] once it owns
/// its name, as a launcher asks it; then asked to quit. What it showed:
/// the windows it exported once its first window was there -- GTK exports
/// a window as the application takes it, and an app whose handler makes
/// its window on its main loop, after it answered, has made it by then,
/// each window of the call's with it -- and how it ended.
///
/// # Panics
///
/// Where the program does not start, does not own its name within a
/// start's bound, refuses the call, or does not end once asked to quit:
/// the test fails there, with what the program said.
#[must_use]
pub fn started_by_the_bus(
    program: &Path,
    identifier: &str,
    request: Request<'_>,
    prepared: impl FnOnce(&mut Command),
) -> Served {
    let (_bus, connection, said, mut running) = started_as_a_service(program, prepared);
    wait_owned(&connection, identifier, &said);
    // What wakes the waits below: a change of its actions -- a window's are
    // exported with the window, and change as its content comes -- its
    // busy state, which GLib says on the bus as the application marks
    // itself busy and no longer (`org.gtk.Application`'s `Busy`): an app
    // that makes its window after it answered, as the Text Editor does once
    // it restored its session, is busy until the window shows, and the
    // window's export itself says nothing on the bus -- and its standard
    // error, which closes as it ends. From any sender: the bus is the
    // program's alone, and a match on its well-known name drops what comes
    // before GDBus has learned the name's owner, which it asks after.
    let changes = connection.subscribe_to_signal(
        None,
        Some("org.gtk.Actions"),
        Some("Changed"),
        None,
        None,
        gio::DBusSignalFlags::NONE,
        |_| {},
    );
    let busy = connection.subscribe_to_signal(
        None,
        Some("org.freedesktop.DBus.Properties"),
        Some("PropertiesChanged"),
        None,
        Some("org.gtk.Application"),
        gio::DBusSignalFlags::NONE,
        |_| {},
    );
    matched(&connection);
    let answer = glib::MainContext::default().block_on(activation::ask_on(
        &connection,
        identifier,
        request,
        Some(TOKEN),
    ));
    surely(&format!("{identifier} refused the call"), answer);
    // An app may make its window after it answered -- the Text Editor
    // restores its session first, on its main loop -- so the windows are
    // read once the first is there.
    wait::until_within(
        &format!("a window of {identifier}'s"),
        Timeout::Start,
        || {
            assert!(
                !said.closed(),
                "{identifier} ended before it showed a window: {}",
                said.text()
            );
            !exported_windows(&connection, identifier).is_empty()
        },
    );
    let windows = exported_windows(&connection, identifier);
    drop((changes, busy));
    let exit = quit(&connection, identifier, &said, &mut running);
    Served {
        windows,
        exit,
        errors: said.text(),
    }
}

/// How an app's program ended, started as the bus starts it and asked
/// nothing ([`started_by_the_bus_unasked`]).
#[derive(Debug)]
pub struct Unasked {
    /// Its exit code; none where a signal ended it.
    pub exit: Option<i32>,
    /// What it said on its standard error.
    pub errors: String,
}

/// The app `identifier`'s program, at `program`, started as
/// [`started_by_the_bus`] starts it -- a `GApplication` service, on a
/// session bus of its own, with the environment `prepared` adds -- and
/// asked nothing once it owns its name: as a service, it shows no window
/// and ends by itself once unused (GLib's ten seconds), where a program
/// started without [`APP_SERVICE`](atomos_arguments::APP_SERVICE) activates itself, shows its
/// window and runs on. How it ended.
///
/// # Panics
///
/// Where the program does not start, does not own its name within a
/// start's bound, or does not end by itself within it: the test fails
/// there, with what the program said.
#[must_use]
pub fn started_by_the_bus_unasked(
    program: &Path,
    identifier: &str,
    prepared: impl FnOnce(&mut Command),
) -> Unasked {
    let (_bus, connection, said, mut running) = started_as_a_service(program, prepared);
    wait_owned(&connection, identifier, &said);
    // Its standard error closed as it ends wakes the wait; a window it
    // showed holds it, so that it runs on.
    wait::until_within(
        &format!("{identifier}, asked nothing, ending by itself as an unused service"),
        Timeout::Start,
        || said.closed(),
    );
    let ended = running.0.take().map(|mut child| child.wait()).transpose();
    let status = surely(&format!("{identifier}'s end"), ended);
    Unasked {
        exit: status.and_then(|status| status.code()),
        errors: said.text(),
    }
}

/// The program at `program` started with [`APP_SERVICE`](atomos_arguments::APP_SERVICE) as the
/// session bus starts it by its unit, on a session bus of its own, with the
/// test's display and settings and the environment `prepared` adds: the
/// bus, a connection to it, what the program says on its standard error,
/// and the program, ended as it goes.
fn started_as_a_service(
    program: &Path,
    prepared: impl FnOnce(&mut Command),
) -> (atomos_testkit::bus::Bus, gio::DBusConnection, Said, Running) {
    let bus = atomos_testkit::bus::Bus::start("served");
    let mut command = atomos_testkit::run::command(program);
    command
        .arg(format!("--{APP_SERVICE_NAME}"))
        .env(atomos_testkit::bus::SESSION_BUS, bus.address())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    prepared(&mut command);
    let mut child = surely(&program.display().to_string(), command.spawn());
    let said = Said::read(child.stderr.take());
    let running = Running(Some(child));
    let connected = gio::DBusConnection::for_address_sync(
        bus.address(),
        gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
        gio::Cancellable::NONE,
    );
    let connection = surely("the bus of its own", connected);
    (bus, connection, said, running)
}

/// Returns once the bus has the matches `connection` asked for: the bus
/// takes a connection's messages in order, so its answer to a call sent
/// after them says they are in place.
fn matched(connection: &gio::DBusConnection) {
    let answer = connection.call_sync(
        Some("org.freedesktop.DBus"),
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "GetId",
        None,
        None,
        gio::DBusCallFlags::NONE,
        -1,
        gio::Cancellable::NONE,
    );
    surely("the bus of its own", answer);
}

/// Waits until `identifier` owns its name on `connection`'s bus, as it
/// registers; fails the test where it ended before.
fn wait_owned(connection: &gio::DBusConnection, identifier: &str, said: &Said) {
    let owned = Rc::new(Cell::new(false));
    // Its name taken wakes the wait, and its standard error closed as it
    // ends.
    let watch = gio::bus_watch_name_on_connection(
        connection,
        identifier,
        gio::BusNameWatcherFlags::NONE,
        {
            let owned = owned.clone();
            move |_, _, _| owned.set(true)
        },
        |_, _| {},
    );
    wait::until_within(
        &format!("{identifier} owning its name"),
        Timeout::Start,
        || owned.get() || said.closed(),
    );
    gio::bus_unwatch_name(watch);
    assert!(
        owned.get(),
        "{identifier} ended before it owned its name: {}",
        said.text()
    );
}

/// Asks `identifier` to quit (`app.quit`) and waits for its end: its exit
/// code, none where a signal ended it.
fn quit(
    connection: &gio::DBusConnection,
    identifier: &str,
    said: &Said,
    running: &mut Running,
) -> Option<i32> {
    let answer = connection.call_sync(
        Some(identifier),
        &activation::object_path(identifier),
        "org.gtk.Actions",
        "Activate",
        Some(&glib::Variant::tuple_from_iter([
            "quit".to_variant(),
            Vec::<glib::Variant>::new().to_variant(),
            BTreeMap::<String, glib::Variant>::new().to_variant(),
        ])),
        None,
        gio::DBusCallFlags::NONE,
        -1,
        gio::Cancellable::NONE,
    );
    surely(&format!("{identifier} not quit"), answer);
    wait::until_within(
        &format!("{identifier}'s end once asked to quit"),
        Timeout::Answer,
        || said.closed(),
    );
    let ended = running.0.take().map(|mut child| child.wait()).transpose();
    let status = surely(&format!("{identifier}'s end"), ended);
    status.and_then(|status| status.code())
}

/// What a program [`started_by_the_bus`] started says on its standard
/// error, read as it says it by a thread of its own: so that its pipe never
/// fills, and so that its end -- the pipe closed with the process -- wakes
/// a wait on the default main context, which the thread announces
/// ([`wait::announce`]).
struct Said {
    /// What it said so far.
    text: Arc<Mutex<Vec<u8>>>,
    /// Whether the pipe was closed: the program ended.
    closed: Arc<AtomicBool>,
}

impl Said {
    /// Reads `stderr` from now on, to its end.
    fn read(stderr: Option<ChildStderr>) -> Self {
        let text = Arc::new(Mutex::new(Vec::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let (kept, ended) = (text.clone(), closed.clone());
        let reader = std::thread::Builder::new()
            .name("served-stderr".to_owned())
            .spawn(move || {
                kept_to_end(stderr, &kept);
                ended.store(true, Ordering::SeqCst);
                wait::announce();
            });
        let _reader = surely("its reader", reader);
        Self { text, closed }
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

/// What `said` says, kept in `kept` as it comes, to its end: nothing where
/// there is no pipe to read.
fn kept_to_end(said: Option<impl std::io::Read>, kept: &Mutex<Vec<u8>>) {
    let Some(mut said) = said else {
        return;
    };
    let mut buffer = [0_u8; 4096];
    while let Ok(read @ 1..) = said.read(&mut buffer) {
        kept.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(buffer.get(..read).unwrap_or_default());
    }
}

/// What `result` holds, or the test fails there, saying `what` it was and
/// the error with every cause under it.
///
/// # Panics
///
/// Where `result` is an error.
#[track_caller]
fn surely<T, E: std::error::Error>(what: &str, result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => panic!("{what}: {}", atomos_error::said(&error)),
    }
}

/// A program [`started_by_the_bus`] started: killed, should the test fail
/// before it ended, so that no program outlives its test.
struct Running(Option<Child>);

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut()
            && child.try_wait().ok().flatten().is_none()
        {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The windows the application `identifier` exports on `connection`: the
/// nodes below its object path's `window`, by their numbers, in order --
/// none where its object path has no `window` below it yet.
fn exported_windows(connection: &gio::DBusConnection, identifier: &str) -> Vec<String> {
    let path = activation::object_path(identifier);
    if children(connection, identifier, &path)
        .iter()
        .any(|node| node == "window")
    {
        let mut windows = children(connection, identifier, &format!("{path}/window"));
        windows.sort_by_key(|name| (name.len(), name.clone()));
        windows
    } else {
        Vec::new()
    }
}

/// The nodes `identifier` exports right below `path` on `connection`, as
/// its introspection names them.
fn children(connection: &gio::DBusConnection, identifier: &str, path: &str) -> Vec<String> {
    let answered = connection.call_sync(
        Some(identifier),
        path,
        "org.freedesktop.DBus.Introspectable",
        "Introspect",
        None,
        None,
        gio::DBusCallFlags::NONE,
        -1,
        gio::Cancellable::NONE,
    );
    let answer = surely(path, answered);
    let (xml,) = surely(
        &format!("{path} answered {answer}"),
        answer.try_get::<(String,)>(),
    );
    surely(path, gio::DBusNodeInfo::for_xml(&xml))
        .nodes()
        .iter()
        .filter_map(|node| node.path().map(str::to_owned))
        .collect()
}

/// How the app made of `application` answers a launcher, asked as Files,
/// the dock and the shell ask it: `Activate`, with an activation token,
/// shows a window of it -- the one it has, presented again, or a new one
/// -- and an app that opens no files refuses `Open` as unsupported. The
/// app's visible windows are hidden first, so that only a window the
/// activation presents counts; they are shown again, and the windows
/// `Activate` made are destroyed, so that the test goes on as it was. One
/// sentence each; empty where it answers as asked.
#[must_use]
pub fn answered(application: &impl IsA<gio::Application>) -> Vec<String> {
    let application = application.as_ref();
    let windows = || {
        application
            .downcast_ref::<gtk::Application>()
            .map_or_default(gtk::Application::windows)
    };
    let Some(identifier) = application.application_id() else {
        return vec!["the application has no identifier a launcher reaches it by".to_owned()];
    };
    let mut found = Vec::new();
    let before = windows();
    // Hidden first, so that only a window the activation presents counts.
    let hidden: Vec<gtk::Window> = before
        .iter()
        .filter(|window| window.is_visible())
        .cloned()
        .collect();
    for window in &hidden {
        window.set_visible(false);
    }
    let activated = ask(&identifier, Request::Activate, Some(TOKEN));
    if let Err(error) = &activated {
        found.push(format!(
            "Activate was refused: {}",
            atomos_error::said(error)
        ));
    }
    let shown = || windows().iter().any(gtk::prelude::WidgetExt::is_visible);
    let context = glib::MainContext::default();
    if activated.is_ok() {
        // How the wait ended is what `shown` says below, by its finding: a
        // window found only at the bound is a window shown, which is what
        // this check asks.
        wait::held(
            &context,
            &wait::Bound::on(&context, wait::LIVENESS.duration()),
            shown,
        );
    }
    // What the activation left pending, dispatched until nothing is, or
    // for SETTLING at most.
    wait::ran_out(&context, &wait::Bound::on(&context, SETTLING));
    if !shown() {
        found.push("Activate showed no window".to_owned());
    }
    if !application
        .flags()
        .contains(gio::ApplicationFlags::HANDLES_OPEN)
    {
        let uris = ["file:///".to_owned()];
        match ask(&identifier, Request::Open(&uris), Some(TOKEN)) {
            Err(error) if error.matches(gio::DBusError::NotSupported) => {}
            Err(error) => found.push(format!(
                "an app that opens no files refused Open other than as unsupported: {}",
                atomos_error::said(&error)
            )),
            Ok(()) => found.push(
                "an app that opens no files took Open, and refuses it as unsupported".to_owned(),
            ),
        }
    }
    for window in windows() {
        if !before.contains(&window) {
            window.destroy();
        }
    }
    for window in &hidden {
        window.set_visible(true);
    }
    found
}

#[cfg(test)]
mod tests {
    use std::process::Stdio;
    use std::sync::Mutex;

    use atomos_testkit::run::command;

    use super::{Running, kept_to_end, surely};

    /// Equivalence classes of what a started program says on its standard
    /// error -- more than one read's buffer, nothing, no pipe at all --
    /// oracle `std::io::Read`'s contract: every byte said is kept, in
    /// order, and the reading ends at the end.
    /// Verifies: R22.63
    #[test]
    fn what_a_program_says_is_kept_whole_to_its_end() {
        let said: Vec<u8> = (0..10_000_u32)
            .map(|at| u8::try_from(at % 251).expect("a byte"))
            .collect();
        let kept = Mutex::new(Vec::new());
        kept_to_end(Some(said.as_slice()), &kept);
        assert_eq!(*kept.lock().expect("kept"), said);
        let nothing = Mutex::new(Vec::new());
        kept_to_end(Some(&b""[..]), &nothing);
        kept_to_end(None::<&[u8]>, &nothing);
        assert!(nothing.lock().expect("kept").is_empty());
    }

    /// State transition of a started program's guard, oracle `kill(2)` and
    /// `waitpid(2)`: one still running as its test ends is killed and
    /// reaped, so that its process is gone; one that ended is reaped as it
    /// was.
    /// Verifies: R22.63
    #[test]
    fn a_program_still_running_as_its_test_ends_is_killed_and_reaped() {
        let child = command("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("cat started");
        let process = format!("/proc/{}", child.id());
        assert!(std::path::Path::new(&process).exists());
        drop(Running(Some(child)));
        assert!(!std::path::Path::new(&process).exists(), "{process}");
        let mut ended = command("cat")
            .stdin(Stdio::null())
            .spawn()
            .expect("cat started");
        let status = ended.wait().expect("cat ended");
        drop(Running(Some(ended)));
        assert!(status.success());
        drop(Running(None));
    }

    /// Equivalence classes of a result the harness holds, oracle its
    /// specification: a value is handed on, and an error fails the test
    /// saying what it was and the error.
    /// Verifies: R22.63
    #[test]
    fn a_result_held_hands_on_its_value() {
        assert_eq!(surely("a value", Ok::<_, std::io::Error>(7)), 7);
    }

    /// As [`a_result_held_hands_on_its_value`], its error.
    /// Verifies: R22.63
    #[test]
    #[should_panic(expected = "the bus of its own: refused")]
    fn a_result_held_fails_the_test_at_its_error() {
        surely::<(), _>("the bus of its own", Err(std::io::Error::other("refused")));
    }
}

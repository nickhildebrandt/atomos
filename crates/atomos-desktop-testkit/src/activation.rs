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
//! which `ActivateAction` runs; where the entry names types of files, the
//! application opening files, which `Open` asks; and its `Exec` handing it
//! no file on its command line. GIO serves
//! `org.freedesktop.Application` for such an application; [`ask`] calls it
//! on the test's private bus as Files, the dock and the shell call it, by
//! the one launcher (`atomos_activation`).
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

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_activation::{self as activation, ACTIVATABLE, ACTIVATE_ACTION, Request};
use atomos_desktop_kit::program::Program;
use atomos_testkit::timeout::Timeout;
use gtk::gio;
use gtk::glib;
use gtk::prelude::*;

use crate::main_loop;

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

/// The group of a desktop entry's own keys.
const ENTRY_GROUP: &str = "[Desktop Entry]";

/// The letters of the field codes of an `Exec` key a launcher replaces by
/// the files or URLs it opens -- `%f`, `%F`, `%u`, `%U`, and the deprecated
/// `%d`, `%D`, `%n`, `%N`, which some launchers still fill with files'
/// folders and names (the Desktop Entry Specification, "The Exec key"): a
/// launcher that starts the app by its command line puts each document's
/// name there, and journald writes the command line into every entry the
/// process says (`_CMDLINE`, `systemd.journal-fields(7)`), which the owner's
/// rule forbids (D-20261225-0413, roadmap M22.439). An activatable app is
/// handed its documents by `Open`, and its `Exec` names the program and its
/// options alone.
const DOCUMENT_CODES: [char; 8] = ['f', 'F', 'u', 'U', 'd', 'D', 'n', 'N'];

/// Whether the argument `word` of an `Exec` key holds one of the
/// [`DOCUMENT_CODES`]: a `%` and the code's letter, where `%%` is a `%`
/// itself and no field code.
fn hands_documents(word: &str) -> bool {
    let mut characters = word.chars();
    while let Some(character) = characters.next() {
        if character == '%'
            && characters
                .next()
                .is_some_and(|code| DOCUMENT_CODES.contains(&code))
        {
            return true;
        }
    }
    false
}

/// What keeps the app `program` describes, made as `application`, from
/// being launched by D-Bus activation; its desktop entry's template is
/// `data/<identifier>.desktop.in` under `crate_directory`. One sentence
/// each; empty where nothing does.
#[must_use]
pub fn violations(
    program: &Program,
    application: &impl IsA<gio::Application>,
    crate_directory: &Path,
) -> Vec<String> {
    let application = application.as_ref();
    let identifier = program.identifier;
    let mut found = Vec::new();
    if activation::bus_name(&format!("{identifier}.desktop")) != Some(identifier) {
        found.push(format!(
            "the identifier {identifier} is no well-known name a launcher reaches on the bus"
        ));
    }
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
    let value = |key: &str| entry_value(&text, key);
    if value(ACTIVATABLE) != Some("true") {
        found.push(format!(
            "its desktop entry does not say {ACTIVATABLE}=true: no launcher starts it"
        ));
    }
    let handed: Vec<&str> = value("Exec")
        .unwrap_or_default()
        .split_whitespace()
        .filter(|word| hands_documents(word))
        .collect();
    if !handed.is_empty() {
        found.push(format!(
            "its desktop entry's Exec hands the app documents on its command line ({}), which \
             journald writes into every entry the app says: Open hands them",
            handed.join(" ")
        ));
    }
    for action in list(value("Actions")) {
        if application.lookup_action(action).is_none() {
            found.push(format!(
                "its desktop entry's action {action} is no action of the app's (app.{action}), \
                 which ActivateAction runs"
            ));
        }
    }
    let opens = application
        .flags()
        .contains(gio::ApplicationFlags::HANDLES_OPEN);
    if !list(value("MimeType")).is_empty() && !opens {
        found.push(
            "its desktop entry names types of files, and the application opens no files, \
             which Open asks"
                .to_owned(),
        );
    }
    found
}

/// The value of `key` in the `[Desktop Entry]` group of the desktop entry
/// `text`, as the Desktop Entry Specification writes a key: `Key=Value`,
/// spaces around `=` ignored.
fn entry_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let mut in_entry = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            in_entry = line == ENTRY_GROUP;
            continue;
        }
        if !in_entry || line.starts_with('#') {
            continue;
        }
        if let Some((found, value)) = line.split_once('=')
            && found.trim_end() == key
        {
            return Some(value.trim_start());
        }
    }
    None
}

/// The items of a list value, each ended by `;`, the last `;` optional.
fn list(value: Option<&str>) -> Vec<&str> {
    value
        .unwrap_or_default()
        .split(';')
        .filter(|item| !item.is_empty())
        .collect()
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
    if activated.is_ok() {
        main_loop::ran_until(Instant::now() + Timeout::Answer.duration(), shown);
    }
    // What the activation left pending, dispatched until nothing is, or
    // for SETTLING at most.
    main_loop::drained(Instant::now() + SETTLING);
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

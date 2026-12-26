// SPDX-License-Identifier: Apache-2.0

//! What an app is, and the `adw::Application` made of it: the actions every
//! app of the atomos Desktop has, with the keys the GNOME HIG gives them,
//! the standard group of every window's primary menu, and the app's
//! stylesheet on every display it opens (the desktop's rulebook, §7 and
//! §23).

use std::time::Duration;

use adw::prelude::*;

use crate::application::{self, Application};
use crate::operations::{self, Operations};
use crate::shortcuts::{self, Shortcut};
use crate::{about, help, menu, translation};

/// A licence a program, its upstream or a library it links is conveyed
/// under, by its SPDX identifier, with the text Debian's `base-files`
/// installs on every machine: a person reads it offline (GPL-3.0 §0's
/// "Appropriate Legal Notices").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Licence {
    /// `GPL-2.0-or-later`.
    Gpl2OrLater,
    /// `GPL-3.0-or-later`.
    Gpl3OrLater,
    /// `LGPL-2.0-or-later`, the GNU Library General Public License.
    Lgpl2OrLater,
    /// `LGPL-2.1-or-later`.
    Lgpl21OrLater,
    /// `LGPL-3.0-or-later`.
    Lgpl3OrLater,
    /// `Apache-2.0`.
    Apache20,
}

/// Where Debian's `base-files` installs the common licences' texts.
pub const COMMON_LICENCES: &str = "/usr/share/common-licenses";

impl Licence {
    /// Its SPDX identifier.
    #[must_use]
    pub const fn spdx(self) -> &'static str {
        match self {
            Self::Gpl2OrLater => "GPL-2.0-or-later",
            Self::Gpl3OrLater => "GPL-3.0-or-later",
            Self::Lgpl2OrLater => "LGPL-2.0-or-later",
            Self::Lgpl21OrLater => "LGPL-2.1-or-later",
            Self::Lgpl3OrLater => "LGPL-3.0-or-later",
            Self::Apache20 => "Apache-2.0",
        }
    }

    /// The name of its text's file under [`COMMON_LICENCES`].
    #[must_use]
    pub const fn file(self) -> &'static str {
        match self {
            Self::Gpl2OrLater => "GPL-2",
            Self::Gpl3OrLater => "GPL-3",
            Self::Lgpl2OrLater => "LGPL-2",
            Self::Lgpl21OrLater => "LGPL-2.1",
            Self::Lgpl3OrLater => "LGPL-3",
            Self::Apache20 => "Apache-2.0",
        }
    }

    /// The `file://` URI of its text on the machine.
    #[must_use]
    pub fn uri(self) -> String {
        format!("file://{COMMON_LICENCES}/{}", self.file())
    }

    /// Its name, a message of the kit's (`translation::MESSAGES`): the
    /// words GTK's and libadwaita's about dialogs name it by.
    #[must_use]
    pub const fn name(self) -> atomos_gettext::Message {
        match self {
            Self::Gpl2OrLater => translation::GPL_2,
            Self::Gpl3OrLater => translation::GPL_3,
            Self::Lgpl2OrLater => translation::LGPL_2,
            Self::Lgpl21OrLater => translation::LGPL_2_1,
            Self::Lgpl3OrLater => translation::LGPL_3,
            Self::Apache20 => translation::APACHE_2,
        }
    }
}

/// The upstream project an app ports, as its about dialog names it
/// (decision 0103; the desktop's rulebook, R23.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Origin {
    /// The project's name: `GNOME Calculator`.
    pub project: &'static str,
    /// The version ported: `51.1`.
    pub version: &'static str,
    /// Its copyright line, as upstream writes it, as text: the kit
    /// escapes it for the about dialog, which reads it as markup.
    pub copyright: &'static str,
    /// Its authors, as upstream's own about dialog lists them.
    pub authors: &'static [&'static str],
    /// The licence upstream conveys it under; the port takes it under its
    /// "or later" where it is an older GPL (`ATTRIBUTION.md`).
    pub licence: Licence,
}

/// A library an app links beyond those every app links ([`TOOLKIT`]),
/// named in its about dialog's legal notices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Library {
    /// Its name: `MPFR`.
    pub name: &'static str,
    /// The Debian package that installs it, whose copyright file
    /// (`/usr/share/doc/<package>/copyright`) names its authors and
    /// licences: `libmpfr6`.
    pub package: &'static str,
}

/// Data an app shows that is another's, credited in its about dialog beside
/// the app's own licence: the Weather's forecasts, MET Norway's under
/// CC BY 4.0 (decision 0206).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Source {
    /// Its owner, a proper name the dialog shows untranslated: `MET Norway`.
    pub name: &'static str,
    /// What the app says of it, untranslated: a message of the app's domain
    /// whose one placeholder, `%s`, is where the licence's text is on the
    /// machine.
    pub notice: &'static str,
    /// The licence's text under [`COMMON_LICENCES`], as Debian's
    /// `base-files` names it: `CC-BY-4.0`.
    pub licence: &'static str,
}

impl Source {
    /// The `file://` URI of its licence's text on the machine.
    #[must_use]
    pub fn uri(&self) -> String {
        format!("file://{COMMON_LICENCES}/{}", self.licence)
    }
}

/// The libraries every app of the atomos Desktop links: GTK and
/// libadwaita, GLib, and Graphene, whose geometry gtk-rs links directly.
pub const TOOLKIT: [Library; 4] = [
    Library {
        name: "GTK",
        package: "libgtk-4-1",
    },
    Library {
        name: "libadwaita",
        package: "libadwaita-1-0",
    },
    Library {
        name: "GLib",
        package: "libglib2.0-0t64",
    },
    Library {
        name: "Graphene",
        package: "libgraphene-1.0-0",
    },
];

/// What an app is.
#[derive(Debug, Clone, Copy)]
pub struct Program {
    /// Its application identifier, under atomos's namespace (Q-417):
    /// `de.ts13.atomos.Calculator`. It names the app on the bus, its
    /// settings' schema, its desktop file and its icon.
    pub identifier: &'static str,
    /// Its name, untranslated: a message of its domain (`Calculator`).
    pub name: &'static str,
    /// One sentence of what it does, untranslated: a message of its domain.
    pub summary: &'static str,
    /// The primary menu's item that shows the about dialog, with its access
    /// key, untranslated: a message of its domain (`A_bout Calculator`).
    pub about: &'static str,
    /// Its translation domain (`atomos-calculator`).
    pub domain: &'static str,
    /// Its stylesheet, compiled in: what libadwaita does not draw.
    pub stylesheet: &'static str,
    /// Its own licence.
    pub licence: Licence,
    /// What it ports.
    pub origin: Origin,
    /// The libraries it links beyond [`TOOLKIT`].
    pub libraries: &'static [Library],
    /// The data it shows that is another's, each credited with its
    /// licence; none for most apps.
    pub sources: &'static [Source],
    /// Its page of the manual, from the manual's root and without the
    /// extension: `desktop/calculator` (R23.11).
    pub manual: &'static str,
    /// What `app.preferences` shows over the window it is given, where the
    /// app has settings a person changes (R23.10); none where it has none.
    pub preferences: Option<fn(&gtk::Window)>,
    /// The action Ctrl+W activates (R7.1, R23.3): [`CLOSE_WINDOW`] where a
    /// window holds one document; a tabbed app's own action, which closes
    /// the selected tab and the window with its last -- GTK's
    /// `window.close` is also the title bar's close button, and so not
    /// the app's to change.
    pub close: &'static str,
    /// Its keys: one table the accelerators are set from and the shortcuts
    /// dialog is built from (R7.3).
    pub keys: &'static [Shortcut],
    /// How its common keys are written: as every app's, or as a
    /// terminal's.
    pub keyboard: Keyboard,
}

/// How an app's common keys are written ([`Program::common_keys`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keyboard {
    /// The GNOME HIG's keys: `Ctrl+Q`, `Ctrl+W`, `Ctrl+?`, `F1`, `Ctrl+,`.
    Application,
    /// A terminal's. Every key a program in the terminal can read is the
    /// program's -- `Ctrl` with a letter is a control character, `Ctrl+W`
    /// the shell's word erase, `Ctrl+Q` its flow control, `F1` a program's
    /// help (`mc`, `htop`) -- so the app's keys take `Shift` as well
    /// (`Shift+Ctrl+Q`, `Shift+Ctrl+W`), as GNOME Console's and GNOME
    /// Terminal's do, and Help has no key: the primary menu's item opens
    /// the manual (the desktop's rulebook, R7.1 and R18.4). `Ctrl+?` and
    /// `Ctrl+,` are no control character, and keep their keys.
    Terminal,
}

impl Keyboard {
    /// The keys of quitting, closing and the manual, in this writing.
    const fn keys(self) -> (&'static str, &'static str, Option<&'static str>) {
        match self {
            Self::Application => ("<Control>q", "<Control>w", Some("F1")),
            Self::Terminal => ("<Shift><Control>q", "<Shift><Control>w", None),
        }
    }
}

/// The program of the app `widget` is shown in: its window's
/// application's, where the kit made it ([`application`]); nothing for a
/// widget in no window yet, or in another's.
#[must_use]
pub fn of(widget: &impl IsA<gtk::Widget>) -> Option<&'static Program> {
    application::of(widget).and_then(|application| application.program())
}

/// Where the C library finds an app's translations in an image: its default
/// directory, said so that a test can name another.
pub const LOCALE_DIRECTORY: &str = "/usr/share/locale";

/// GTK's action that closes a window through its close request: what
/// Ctrl+W activates in an app without tabs ([`Program::close`]).
pub const CLOSE_WINDOW: &str = "window.close";

/// The key of `app.shortcuts`, in every app (the GNOME HIG, "Keyboard").
const SHORTCUTS_KEY: (&str, &str) = ("app.shortcuts", "<Control>question");

/// The key of `app.preferences`, where the app has preferences.
const PREFERENCES_KEY: (&str, &str) = ("app.preferences", "<Control>comma");

impl Program {
    /// The actions every app of this kind has, each with its key, as its
    /// [`Keyboard`] writes them (the GNOME HIG, "Keyboard"; the desktop's
    /// rulebook, R7.1 and R23.9): quit, close the window or tab, show the
    /// shortcuts, open the manual where it has a key, and show the
    /// preferences where the app has any. The application sets them after
    /// its table ([`application`]); its table lists them, which the test
    /// kit's key check holds it to.
    #[must_use]
    pub fn common_keys(&self) -> Vec<(&'static str, &'static str)> {
        let (quit, close, help) = self.keyboard.keys();
        let mut keys = vec![("app.quit", quit), (self.close, close), SHORTCUTS_KEY];
        keys.extend(help.map(|key| ("app.help", key)));
        keys.extend(self.preferences.map(|_| PREFERENCES_KEY));
        keys
    }
}

/// The application of `program`, with the actions every app has --
/// `app.quit`, `app.about`, `app.shortcuts`, `app.help`, `app.preferences`
/// where it has preferences, and the program's close action -- and their keys,
/// the keys of its table, the standard group of its primary menu added to
/// every window it opens before the window is first drawn, and its
/// stylesheet put on the display when it starts. The program's window is
/// its own to make, in `activate`.
#[must_use]
pub fn application(program: &'static Program, flags: gio::ApplicationFlags) -> adw::Application {
    let application: adw::Application = Application::new(program, flags).upcast();
    let quit = gio::ActionEntry::builder("quit")
        .activate(|application: &adw::Application, _, _| quit(application))
        .build();
    let about = gio::ActionEntry::builder("about")
        .activate(move |application: &adw::Application, _, _| {
            about::dialog(program).present(application.active_window().as_ref());
        })
        .build();
    let keys = gio::ActionEntry::builder("shortcuts")
        .activate(move |application: &adw::Application, _, _| {
            let title = translation::text(program.domain, translation::SHORTCUTS);
            shortcuts::dialog(
                &title,
                &shortcuts::sections(program.domain, program.keys),
                application,
            )
            .present(application.active_window().as_ref());
        })
        .build();
    let manual = gio::ActionEntry::builder("help")
        .activate(move |application: &adw::Application, _, _| {
            help::open(application.active_window().as_ref(), program);
        })
        .build();
    application.add_action_entries([quit, about, keys, manual]);
    if let Some(shown) = program.preferences {
        let preferences = gio::ActionEntry::builder("preferences")
            .activate(move |application: &adw::Application, _, _| {
                if let Some(window) = application.active_window() {
                    shown(&window);
                }
            })
            .build();
        application.add_action_entries([preferences]);
    }
    // The table's keys first, the common ones after: no table can take a
    // common action's key away (R7.1).
    shortcuts::set(&application, program.keys);
    for (action, key) in program.common_keys() {
        application.set_accels_for_action(action, &[key]);
    }
    // A window's content may be set after it joins the application: its
    // menu is completed when it is realized, before its first frame. Its
    // closing asks first while work that writes runs (R23.5), before the
    // window's own close request, its class handler, runs; as the last
    // shown goes, the app's work for views stops.
    application.connect_window_added(move |_, window| {
        window.connect_realize(move |window| menu::complete(window, program));
        window.connect_close_request(operations::closing::requested);
        window.connect_visible_notify(operations::closing::hidden);
    });
    application.connect_window_removed(|application, _| {
        operations::closing::unshown(application.upcast_ref());
    });
    application.connect_startup(move |_| styled(program));
    application
}

/// Runs `serve` with the session bus's connection and the application's
/// object path as `application` registers there: in its `dbus_register`,
/// before GIO asks the bus for the application's name, so that a call the
/// bus starts the application for -- a search's first query, the shell's
/// first reading of its entries (decision 0262) -- finds the objects
/// `serve` serves rather than an application without them. GIO dispatches
/// a call as it arrives, and one that came between the name and the
/// application's `startup` would find nothing. An application registered
/// already -- or one the kit did not make, once it is on the bus -- runs
/// `serve` at once; one that never registers on a bus, never.
pub fn on_registration(
    application: &adw::Application,
    serve: impl Fn(&adw::Application, &gio::DBusConnection, &str) + 'static,
) {
    if let Some(kit) = application.downcast_ref::<Application>() {
        match kit.exported() {
            Some((connection, path)) => serve(application, &connection, &path),
            None => kit.on_registration(application::Registration(Box::new(serve))),
        }
    } else {
        // GIO says its connection and path once it is registered alone.
        let exported = application
            .is_registered()
            .then(|| {
                application
                    .dbus_connection()
                    .zip(application.dbus_object_path())
            })
            .flatten();
        exported.map_or_default(|(connection, path)| serve(application, &connection, &path));
    }
}

/// Ends `application` `idle` after the last call that held it, where it
/// runs as a `GApplication` service -- `--gapplication-service`, the option
/// an app's unit runs it with once the session starts no app (decision
/// 0239): an app the bus started for the shell's search answers, draws no
/// window, and ends by itself, as upstream's search providers end
/// (decision 0262). GIO keeps a service ten seconds after its start; once
/// a call has held it and let it go, it keeps it `idle` after the last
/// -- with no idle time, a service would end as the first call's answer
/// let it go, and the bus start it again for the next. An application
/// started otherwise ends as before, as its last window closes.
pub fn ends_idle_as_a_service(application: &impl IsA<gio::Application>, idle: Duration) {
    let milliseconds = u32::try_from(idle.as_millis()).unwrap_or(u32::MAX);
    application.as_ref().connect_startup(move |application| {
        let service = application
            .flags()
            .contains(gio::ApplicationFlags::IS_SERVICE);
        application.set_inactivity_timeout(if service { milliseconds } else { 0 });
    });
}

/// Makes `application` a process apart: one that registers no name on the
/// bus, so that no launcher reaches it and a later launch does not either
/// (`G_APPLICATION_NON_UNIQUE`). For a launch whose command line asks work
/// of its own -- a batch to run and end, an equation, an editor on its
/// own -- which upstream runs in a process of its own; every other launch,
/// and every start by the bus, is the one instance a launcher reaches by
/// D-Bus activation (decision 0239). Called from `handle-local-options`,
/// before the application registers; one already registered -- run again
/// with another command line, as a test runs it -- stays what it
/// registered as, since GIO keeps a registered application's flags.
pub fn separate(application: &impl IsA<gio::Application>) {
    let application = application.as_ref();
    if !application.is_registered() {
        application.set_flags(application.flags() | gio::ApplicationFlags::NON_UNIQUE);
    }
}

/// Quits as the HIG asks of `app.quit`: every window is closed through its
/// close request -- so that it saves what it keeps, and may ask first --
/// and the application ends where none is left shown (the desktop's
/// rulebook, R7.1). A window that refuses to close keeps it running.
///
/// The last window asks first while work that writes runs, as closing it
/// does (`operations::closing`): its answer decides whether that work runs
/// on. Work that still runs once no window is left -- the work of views,
/// which their windows' closing stopped -- is cancelled, and the
/// application ends when the last of it has ended (R23.5).
///
/// The dialogs over a window are closed first, the top one first:
/// libadwaita hands a window's close request to the dialog over it, which
/// would keep the window, and a question a window asks before it closes is
/// asked again by its close request.
pub fn quit(application: &adw::Application) {
    for window in application.windows() {
        if let Some(window) = window.downcast_ref::<adw::ApplicationWindow>() {
            let dialogs: Vec<adw::Dialog> =
                window.dialogs().iter::<adw::Dialog>().flatten().collect();
            dialogs.iter().rev().for_each(adw::Dialog::force_close);
        }
        window.close();
    }
    if application
        .windows()
        .iter()
        .any(gtk::prelude::WidgetExt::is_visible)
    {
        return;
    }
    // No window is left: the work still running is cancelled, and the
    // application ends as the last of it does, its hold let go -- at once
    // where none runs (the rulebook, R23.5).
    match Operations::of(application) {
        Some(operations) if operations.count() > 0 => operations.cancel_all(),
        _ => application.quit(),
    }
}

/// The kit's own stylesheet: what the widgets it draws need of libadwaita
/// 1.7 -- the shortcuts dialog's key caps, which libadwaita styles only
/// inside a deprecated widget; the operations indicator, the sidebar and
/// the path bar, which are newer than 1.7 or GNOME apps' own; the label
/// colours of an item a person names -- one file per component.
pub const STYLESHEET: &str = concat!(
    include_str!("../data/kit.css"),
    include_str!("../data/operations.css"),
    include_str!("../data/sidebar.css"),
    include_str!("../data/location.css"),
    include_str!("../data/colour.css"),
);

/// The kit's stylesheet and then the program's put on every display the
/// program has open -- the one GTK opened when it started -- above
/// libadwaita's and below the user's.
pub fn styled(program: &Program) {
    let provider = gtk::CssProvider::new();
    provider.load_from_string(&format!("{STYLESHEET}\n{}", program.stylesheet));
    for display in gtk::gdk::DisplayManager::get().list_displays() {
        gtk::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }
}

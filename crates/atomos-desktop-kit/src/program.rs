// SPDX-License-Identifier: Apache-2.0

//! What an app is, and the `adw::Application` made of it: the actions every
//! app of the atomos Desktop has, with the keys the GNOME HIG gives them,
//! the standard group of every window's primary menu, and the app's
//! stylesheet on every display it opens (the desktop's rulebook, §7 and
//! §23).

use std::ops::ControlFlow;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use adw::prelude::*;
use atomos_journal::notify::{Supervisor, Watch};
use atomos_namespace::ReverseDomainName;

use crate::application::{self, Application};
use crate::label::Label;
use crate::operations::{self, Operations};
use crate::shortcuts::{self, Shortcut};
use crate::{about, commands, help, menu, pointer, translation};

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

/// A library an app links, named in its about dialog's legal notices: one
/// every app links ([`TOOLKIT`]), or one only some apps link ([`NAMES`]),
/// whose packages atomos's table of programs declares for each app.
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
    /// `de.ts13.atomos.Calculator`, made by `atomos_namespace::name!`. It
    /// names the app on the bus, its settings' schema, its desktop file and
    /// its icon.
    pub identifier: ReverseDomainName,
    /// Its name, untranslated: a message of its domain (`Calculator`).
    pub name: &'static str,
    /// One sentence of what it does, untranslated: a message of its domain.
    pub summary: &'static str,
    /// The primary menu's item that shows the about dialog, with its access
    /// key, untranslated: a label of its domain (`A_bout Calculator`).
    pub about: Label,
    /// Its translation domain, which is also the name it is installed
    /// under and says with its version (`atomos-calculator`; the desktop's
    /// rulebook, R9.1).
    pub domain: &'static str,
    /// Its stylesheet, compiled in: what libadwaita does not draw.
    pub stylesheet: &'static str,
    /// Its own licence.
    pub licence: Licence,
    /// What it ports.
    pub origin: Origin,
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
    /// Its own keys: the table the accelerators are set from and the
    /// shortcuts dialog is built from after the kit's common rows
    /// ([`shortcuts::common`]; R7.3).
    pub keys: &'static [Shortcut],
    /// How its common keys are written: as every app's, or as a
    /// terminal's.
    pub keyboard: Keyboard,
    /// Its command line: the tree in `atomos-arguments`' model, declared in
    /// its model crate (D-20261223-0659-4), which every start line of its
    /// desktop entry and D-Bus service files is held to; GLib reads the
    /// words themselves until the own application library takes the
    /// hand-over to the app's one instance (05-uiapplication1).
    pub command_line: &'static atomos_arguments::Program,
}

/// How an app's common keys are written ([`shortcuts::common`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keyboard {
    /// The GNOME HIG's keys: `Ctrl+Q`, `Ctrl+W`, `Ctrl+?`, `F1`, `Ctrl+,`.
    Application,
    /// A terminal's. Every key a program in the terminal can read is the
    /// program's -- `Ctrl` with a letter is a control character, `Ctrl+W`
    /// the shell's word erase, `Ctrl+Q` its flow control, `F1` a program's
    /// help (`mc`, `htop`) -- so the app's keys take `Shift` as well
    /// (`Shift+Ctrl+Q`, `Shift+Ctrl+W`), as GNOME Console's and GNOME
    /// Terminal's do, and the manual opens with `Ctrl+F1`, which leaves
    /// `F1` to the program (the owner's decision of 2026-12-22 on the
    /// Console's F1; the desktop's rulebook, R7.1 and R18.4). `Ctrl+?`
    /// and `Ctrl+,` are no control character, and keep their keys.
    Terminal,
}

impl Keyboard {
    /// The keys of quitting, closing and the manual, in this writing.
    pub(crate) const fn keys(
        self,
    ) -> (
        &'static [&'static str],
        &'static [&'static str],
        &'static [&'static str],
    ) {
        match self {
            Self::Application => (&["<Control>q"], &["<Control>w"], &["F1"]),
            Self::Terminal => (
                &["<Shift><Control>q"],
                &["<Shift><Control>w"],
                &["<Control>F1"],
            ),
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

/// The names the about dialog gives the libraries some apps link beyond
/// [`TOOLKIT`], each by its Debian package, and of the data of theirs
/// some read (libgweather's places and catalogues, the Clocks' and the
/// Weather's). Which an app links is not written here but in its manifest
/// (`packages`), as atomos's table of programs declares it
/// ([`Program::libraries`]). The TPM Software Stack's are the login
/// daemon's, which shows no about dialog: named all the same, as every
/// package of the table is.
pub const NAMES: [Library; 17] = [
    Library {
        name: "GMP",
        package: "libgmp10",
    },
    Library {
        name: "MPFR",
        package: "libmpfr6",
    },
    Library {
        name: "MPC",
        package: "libmpc3",
    },
    Library {
        name: "GtkSourceView",
        package: "libgtksourceview-5-0",
    },
    Library {
        name: "VTE",
        package: "libvte-2.91-gtk4-0",
    },
    Library {
        name: "GStreamer",
        package: "libgstreamer1.0-0",
    },
    Library {
        name: "GStreamer Base Plugins",
        package: "libgstreamer-plugins-base1.0-0",
    },
    Library {
        name: "libgweather",
        package: "libgweather-4-common",
    },
    Library {
        name: "liblzma",
        package: "liblzma5",
    },
    Library {
        name: "zlib",
        package: "zlib1g",
    },
    Library {
        name: "libbz2",
        package: "libbz2-1.0",
    },
    Library {
        name: "libzstd",
        package: "libzstd1",
    },
    Library {
        name: "TPM2 Software Stack ESAPI",
        package: "libtss2-esys-3.0.2-0t64",
    },
    Library {
        name: "TPM2 Software Stack marshalling",
        package: "libtss2-mu-4.0.1-0t64",
    },
    Library {
        name: "TPM2 Software Stack response codes",
        package: "libtss2-rc0t64",
    },
    Library {
        name: "TPM2 Software Stack device TCTI",
        package: "libtss2-tcti-device0t64",
    },
    Library {
        name: "TPM2 Software Stack TCTI loader",
        package: "libtss2-tctildr0t64",
    },
];

/// The libraries the app of `identifier` links beyond [`TOOLKIT`]: the
/// packages atomos's table of programs declares for it, in its order, each
/// with its name of [`NAMES`] -- a package that has none there named by
/// itself. None for an identifier the table does not have.
#[must_use]
pub fn libraries(identifier: ReverseDomainName) -> Vec<Library> {
    atomos_programs::PROGRAMS
        .iter()
        .find(|program| program.identifier == Some(identifier))
        .map_or(&[][..], |program| program.packages)
        .iter()
        .map(|&package| {
            NAMES
                .iter()
                .find(|library| library.package == package)
                .copied()
                .unwrap_or(Library {
                    name: package,
                    package,
                })
        })
        .collect()
}

impl Program {
    /// The libraries it links beyond [`TOOLKIT`], as atomos's table of
    /// programs declares them for its identifier ([`libraries`]).
    #[must_use]
    pub fn libraries(&self) -> Vec<Library> {
        libraries(self.identifier)
    }

    /// Binds its messages to the catalogues under `directory`: the
    /// directory the C library finds `<language>/LC_MESSAGES/<domain>.mo`
    /// under -- [`LOCALE_DIRECTORY`] for the program, the directory a test
    /// compiled its catalogues into. Where the binding is refused, the
    /// journal says so and the messages stay English.
    pub fn translate_from(&self, directory: &Path) {
        translation::bind_or_warn(self.domain, directory);
    }

    /// Runs the program as it is installed: its messages bound to the
    /// catalogues the image installs, its application made by `made` --
    /// after the binding, so that its options are described in the
    /// person's language -- and run with the process's arguments. Its exit
    /// code.
    pub fn run(&self, made: impl FnOnce() -> adw::Application) -> glib::ExitCode {
        self.translate_from(Path::new(LOCALE_DIRECTORY));
        made().run()
    }
}

/// The series of GTK whose sources the list of GDK's types [`application`]
/// registers first was read from (measurement 0347). A program running
/// another series runs a GDK the list was not read from; the kit's test of
/// the list says so.
pub const TRANSFORMATIONS_READ_FROM: (u32, u32) = (4, 18);

/// Registers GDK's types that register a value transformation as they are
/// first used: `GdkPaintable`'s interface, as its default is made
/// (`gdkpaintable.c`), and `GdkRectangle` (`gdkrectangle.c`), the only two
/// in GLib, GDK, GTK, libadwaita, Pango, `GdkPixbuf`, graphene and cairo of
/// the series atomos ships (measurement 0347). `GObject` writes its one
/// table of them without a lock, and a program that starts `GStreamer`
/// writes it too (`atomos_gstreamer`): made here, on the thread that makes
/// the application, before the application exists and before the program
/// has a second thread, GDK never writes it later, beside another thread.
fn transformations_registered() {
    gtk::gdk::Rectangle::static_type();
    glib::object::Interface::<gtk::gdk::Paintable>::default();
}

/// The application of `program`, with what every app's has:
///
/// - the option `--version`, which says the program's one line of decision
///   0068 ([`atomos_version::Identity`]) and ends;
/// - its settings, opened as it is launched, before anything of the app's
///   own runs: a schema that is not installed is said on the command line,
///   and the launch ends with 1 (the desktop's rulebook, R13.3). Every
///   start the app serves -- [`connect_activate`], [`connect_open`],
///   [`connect_command_line`], [`connect_local_options`] -- is handed them,
///   and a start before them is served by none;
/// - the actions `app.quit`, `app.about`, `app.shortcuts`, `app.commands`,
///   `app.help`, `app.preferences` where it has preferences, and the
///   program's close action, with their keys, and the keys of its own
///   table;
/// - the standard group of its primary menu, added to every window it
///   opens before the window is first drawn;
/// - every motion GTK makes up itself stopped at each window
///   ([`pointer`](mod@crate::pointer));
/// - its stylesheet, put on the display when it starts.
///
/// GDK's types that register a value transformation as they are first
/// used are registered first, before the application exists. The
/// program's windows are its own to make, in what it connects.
#[must_use]
pub fn application(program: &'static Program, flags: gio::ApplicationFlags) -> adw::Application {
    transformations_registered();
    let application: adw::Application = Application::new(program, flags).upcast();
    application.add_main_option(
        VERSION_OPTION,
        glib::Char::from(b'v'),
        glib::OptionFlags::NONE,
        glib::OptionArg::None,
        &translation::message(program.domain, &translation::OPTION_VERSION),
        None,
    );
    // Connected before any of the app's own: GIO stops at the first
    // handler that ends the launch.
    application.connect_handle_local_options(move |application, options| {
        launched(program, application, options)
    });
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
                &shortcuts::sections(program.domain, &shortcuts::table(program)),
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
    let search = gio::ActionEntry::builder("commands")
        .activate(move |application: &adw::Application, _, _| {
            if let Some(window) = application.active_window() {
                // The search opened, or closed where it was open; none
                // over a window with neither a focus nor a content.
                let _shown = commands::search::open(&window, program);
            }
        })
        .build();
    application.add_action_entries([quit, about, keys, manual, search]);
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
    // The app's own keys first, the common ones after: no table can take a
    // common action's key away (R7.1).
    shortcuts::set(&application, program.keys);
    shortcuts::set(&application, &shortcuts::common(program));
    // A window's content may be set after it joins the application: its
    // menu is completed when it is realized, before its first frame. Its
    // closing asks first while work that writes runs (R23.5), before the
    // window's own close request, its class handler, runs. As the last
    // shown goes, the app's work for views stops. Where a window opens, at
    // which size and whether maximised, is the compositor's, which keeps
    // every window's (R23.13). No widget of it sees a motion GTK made up
    // after a layout (R22.11).
    application.connect_window_added(move |_, window| {
        pointer::synthetic_motion_stopped(window);
        window.connect_realize(move |window| menu::complete(window, program));
        window.connect_close_request(operations::closing::requested);
        window.connect_visible_notify(operations::closing::hidden);
    });
    application.connect_window_removed(|application, _| {
        operations::closing::unshown(application.upcast_ref());
    });
    application.connect_startup(move |_| styled(program));
    // What the settings hold is on the disk before the process ends, after
    // every handler of the app's own, which may write them last.
    application.connect_closure(
        "shutdown",
        true,
        glib::closure_local!(|_: adw::Application| gio::Settings::sync()),
    );
    application
}

/// The option the kit gives every app, `--version` or `-v`, which says the
/// version.
pub const VERSION_OPTION: &str = "version";

/// What the kit does with a launch's options before the app's own see them
/// (`handle-local-options`, in the launching process): `--version` said
/// and the launch ended; or the program's settings opened and kept, or,
/// where they cannot be, said, and the launch ended with 1.
fn launched(
    program: &'static Program,
    application: &adw::Application,
    options: &glib::VariantDict,
) -> ControlFlow<glib::ExitCode> {
    if options.contains(VERSION_OPTION) {
        print_literal(&format!(
            "{}\n",
            atomos_version::Identity::of(program.domain)
        ));
        return ControlFlow::Break(glib::ExitCode::SUCCESS);
    }
    match crate::settings::open(program.identifier) {
        Ok(opened) => {
            set_settings(application, &opened);
            ControlFlow::Continue(())
        }
        Err(error) => {
            printerr_literal(&format!("{}\n", atomos_error::said(&error)));
            ControlFlow::Break(glib::ExitCode::FAILURE)
        }
    }
}

/// Says `text` on the launching process's standard output, as it is: what
/// a launch says before the application registers, where no
/// `gio::ApplicationCommandLine` carries it yet -- the counterpart of its
/// `print_literal` (the desktop's rulebook, R13.3).
pub fn print_literal(text: &str) {
    glib::g_print!("{}", text);
}

/// Says `text` on the launching process's standard error, as it is: the
/// counterpart of `gio::ApplicationCommandLine::printerr_literal` before
/// the application registers (R13.3).
pub fn printerr_literal(text: &str) {
    glib::g_printerr!("{}", text);
}

/// The settings `application`'s launch opened ([`application`]), or a
/// caller gave it ([`set_settings`]); none before either, and none for an
/// application the kit did not make.
#[must_use]
pub fn settings(application: &impl IsA<gio::Application>) -> Option<gio::Settings> {
    application
        .as_ref()
        .downcast_ref::<Application>()
        .and_then(Application::settings)
}

/// Gives `application` the `settings` its starts are handed, in place of
/// any it had: what its launch does as it opens them, and what a caller
/// that opened them itself does -- a test, on a memory backend of its own.
pub fn set_settings(application: &impl IsA<gio::Application>, settings: &gio::Settings) {
    if let Some(application) = application.as_ref().downcast_ref::<Application>() {
        application.set_settings(settings);
    }
}

/// Serves `application`'s activation by `activated`, handed the
/// application and its settings: a launch without arguments, a launcher's
/// `Activate` on the bus (decision 0239). An activation before the settings
/// are open shows nothing.
pub fn connect_activate(
    application: &adw::Application,
    activated: impl Fn(&adw::Application, &gio::Settings) + 'static,
) {
    application.connect_activate(move |application| {
        if let Some(settings) = settings(application) {
            activated(application, &settings);
        }
    });
}

/// Serves `application`'s start-up by `started`, handed the application
/// and its settings: what the app makes once per process, before its first
/// activation, as its actions of the settings. A start-up before the
/// settings are open -- a registration without a launch -- starts nothing.
pub fn connect_startup(
    application: &adw::Application,
    started: impl Fn(&adw::Application, &gio::Settings) + 'static,
) {
    application.connect_startup(move |application| {
        if let Some(settings) = settings(application) {
            started(application, &settings);
        }
    });
}

/// Serves `application`'s `open` by `opened`, handed the application, its
/// settings, the files and the hint (`G_APPLICATION_HANDLES_OPEN`); an
/// `open` before the settings are open opens nothing.
pub fn connect_open(
    application: &adw::Application,
    opened: impl Fn(&adw::Application, &gio::Settings, &[gio::File], &str) + 'static,
) {
    application.connect_open(move |application, files, hint| {
        if let Some(settings) = settings(application) {
            opened(application, &settings, files, hint);
        }
    });
}

/// Serves a command line handed to `application`'s primary process, its own
/// or a later launch's, by `commanded`, handed the application, its
/// settings and the command line, which says what it says through
/// `print_literal` and `printerr_literal` (R13.3), and whose exit code the
/// launch ends with (`G_APPLICATION_HANDLES_COMMAND_LINE`). A command line
/// before the settings are open ends with 1.
pub fn connect_command_line(
    application: &adw::Application,
    commanded: impl Fn(
        &adw::Application,
        &gio::Settings,
        &gio::ApplicationCommandLine,
    ) -> glib::ExitCode
    + 'static,
) {
    // A command line is handled after the kit's options in the launching
    // process opened the settings: the primary's own, or a later launch's,
    // whose primary opened them as it was launched. Only an application
    // never launched has none, and is handed no command line.
    application.connect_command_line(move |application, line| {
        settings(application).map_or(glib::ExitCode::FAILURE, |settings| {
            commanded(application, &settings, line)
        })
    });
}

/// Serves the app's own options in the launching process by `handled`,
/// handed the application, the options and the settings the kit has just
/// opened: after the kit's own, so that neither `--version` nor a missing
/// schema reaches it. What it says, it says through [`print_literal`] and
/// [`printerr_literal`]; `Break` ends the launch with its exit code.
pub fn connect_local_options(
    application: &adw::Application,
    handled: impl Fn(
        &adw::Application,
        &glib::VariantDict,
        &gio::Settings,
    ) -> ControlFlow<glib::ExitCode>
    + 'static,
) {
    // The kit's own handler ran first, and either ended the launch or
    // opened the settings: they are there whenever this one runs.
    application.connect_handle_local_options(move |application, options| {
        settings(application).map_or(ControlFlow::Break(glib::ExitCode::FAILURE), |settings| {
            handled(application, options, &settings)
        })
    });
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
/// runs as a `GApplication` service -- `--gapplication-service`, the switch
/// an app's unit runs it with once the session starts no app, declared once
/// beside the help and the version ([`atomos_arguments::APP_SERVICE`],
/// decision 0239): an app the bus started for the shell's search answers,
/// draws no window, and ends by itself, as upstream's search providers end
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

/// Tells `supervisor` the program is alive at every half of its watchdog's
/// time ([`Watch::beat`], D-20261224-1434-20), by a timer of the main loop of
/// `context`: a loop that stands still, caught in a handler, never turns to
/// it, falls silent, and systemd takes the program for hung and starts it
/// again. A whole half with nothing done rests the watch as every watched
/// loop of the desktop rests (`Watch::until`, REQ-OBSERVE-392): the timer
/// ends, and nothing wakes the program for systemd; a person's input to
/// any of its windows, or [`Beating::woke`], watches it again before the
/// work (`Watch::woken`). The beat, armed, or none where nothing watches.
/// The one form for every GTK program of atomos's that runs as a service:
/// the shell's parts, the login screen.
pub fn beating(
    supervisor: impl Supervisor + Send + 'static,
    context: &glib::MainContext,
) -> Option<Beating> {
    let watch = Watch::of(&supervisor, Instant::now());
    watch.beat().filter(|beat| !beat.is_zero())?;
    let beating = Beating(Arc::new(Mutex::new(Beat {
        supervisor: Box::new(supervisor),
        watch,
        due: false,
        heard: false,
        timer: None,
        context: context.clone(),
    })));
    beating.armed();
    Some(beating)
}

/// A GTK program's watch ([`beating`]): told of the work it does.
#[derive(Clone)]
pub struct Beating(Arc<Mutex<Beat>>);

impl std::fmt::Debug for Beating {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let beat = self.beat_kept();
        formatter
            .debug_struct("Beating")
            .field("watch", &beat.watch)
            .field("due", &beat.due)
            .finish_non_exhaustive()
    }
}

/// What [`Beating`] keeps: systemd, its watch, whether work came since the
/// last wake, whether the windows' input is heard, and the timer armed.
struct Beat {
    supervisor: Box<dyn Supervisor + Send>,
    watch: Watch,
    due: bool,
    heard: bool,
    timer: Option<glib::Source>,
    context: glib::MainContext,
}

impl Beating {
    /// What it keeps, held: the one lock, taken by the main loop's thread
    /// alone, never poisoned by a panic there that would matter.
    fn beat_kept(&self) -> MutexGuard<'_, Beat> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Work came, to be done now: watched again at once where the watch
    /// rests, before the work; told at the next beat otherwise.
    pub fn woke(&self) {
        let resting = {
            let mut beat = self.beat_kept();
            beat.due = true;
            beat.watch.resting()
        };
        if resting {
            {
                let mut beat = self.beat_kept();
                let Beat {
                    supervisor, watch, ..
                } = &mut *beat;
                watch.woken(supervisor.as_mut(), Instant::now(), true);
                beat.due = false;
            }
            self.armed();
        }
    }

    /// The timer armed for the next beat the watch asks (`Watch::until`),
    /// none while it rests.
    fn armed(&self) {
        let mut beat = self.beat_kept();
        if let Some(timer) = beat.timer.take() {
            timer.destroy();
        }
        let now = Instant::now();
        let until = {
            let Beat {
                supervisor, watch, ..
            } = &mut *beat;
            watch.until(supervisor.as_mut(), now, None)
        };
        let Some(until) = until else {
            return;
        };
        let beating = self.clone();
        let timer = glib::timeout_source_new(
            until.saturating_duration_since(now),
            None,
            glib::Priority::DEFAULT,
            move || {
                beating.beat();
                glib::ControlFlow::Break
            },
        );
        timer.attach(Some(&beat.context));
        beat.timer = Some(timer);
    }

    /// The timer's wake: the windows' input heard once GTK runs, the watch
    /// told what came since the last wake, and the next beat armed.
    fn beat(&self) {
        self.heard();
        {
            let mut beat = self.beat_kept();
            beat.timer = None;
            let due = std::mem::take(&mut beat.due);
            let Beat {
                supervisor, watch, ..
            } = &mut *beat;
            watch.woken(supervisor.as_mut(), Instant::now(), due);
        }
        self.armed();
    }

    /// Every window's input, now and as windows come, heard as work
    /// ([`Self::woke`]): from the first beat after GTK started, once.
    fn heard(&self) {
        if self.beat_kept().heard || !gtk::is_initialized_main_thread() {
            return;
        }
        self.beat_kept().heard = true;
        let toplevels = gtk::Window::toplevels();
        let beating = self.clone();
        let hear = move |window: &gtk::Window| {
            let input = gtk::EventControllerLegacy::new();
            input.set_propagation_phase(gtk::PropagationPhase::Capture);
            let beating = beating.clone();
            input.connect_event(move |_, _| {
                beating.woke();
                glib::Propagation::Proceed
            });
            window.add_controller(input);
        };
        let windows = |list: &gio::ListModel, from: u32, count: u32| {
            (from..from.saturating_add(count))
                .filter_map(|at| list.item(at).and_downcast::<gtk::Window>())
                .collect::<Vec<_>>()
        };
        windows(&toplevels, 0, toplevels.n_items())
            .iter()
            .for_each(&hear);
        toplevels.connect_items_changed(move |list, from, _, added| {
            windows(list, from, added).iter().for_each(&hear);
        });
    }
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

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use atomos_journal::notify::Systemd;

    use super::beating;

    /// The datagrams `heard` holds.
    fn told(heard: &UnixDatagram) -> Vec<String> {
        let mut said = [0_u8; 64];
        let mut told = Vec::new();
        while let Ok(length) = heard.recv(&mut said) {
            told.push(String::from_utf8_lossy(&said[..length]).into_owned());
        }
        told
    }

    /// Requirement: D-20261224-1434-20 item 1 and REQ-OBSERVE-392 -- a GTK
    /// program of atomos's that runs as a service, watched as every service
    /// of atomos's own that runs until it is stopped, tells systemd it is
    /// alive from its main loop at every beat while it works, and rests
    /// once a whole beat brought no work: told the watchdog's time again as
    /// work comes. Technique: systemd's notification socket bound by the
    /// test, a watchdog of two milliseconds, the loop turned with work at
    /// every turn until three beats were told, then without until it
    /// rested, then woken; and none watching. Oracle:
    /// `sd_watchdog_enabled(3)` -- told every half of the watchdog's time
    /// -- `sd_notify(3)`, a datagram `WATCHDOG=1` on the socket, and
    /// systemd 257's `WATCHDOG_USEC=` (`atomos_journal::notify::Watch`).
    #[test]
    fn a_program_is_alive_at_every_beat_of_its_main_loop_and_rests_without_work() {
        let place = atomos_testkit::shallow::directory("beating").expect("a directory");
        let notify = place.path().join("notify");
        let heard = UnixDatagram::bind(&notify).expect("systemd's socket");
        heard.set_nonblocking(true).expect("read without waiting");
        let context = glib::MainContext::new();
        let started = std::time::Instant::now();
        let watched = beating(
            Systemd {
                socket: Some(notify.display().to_string()),
                watchdog: Some(std::time::Duration::from_millis(2)),
            },
            &context,
        )
        .expect("watched");
        let mut said = Vec::new();
        while said.iter().filter(|told| *told == "WATCHDOG=1").count() < 3 {
            watched.woke();
            context.iteration(true);
            said.extend(told(&heard));
        }
        assert!(started.elapsed() >= std::time::Duration::from_millis(3));
        assert!(said.iter().all(|told| told == "WATCHDOG=1"), "{said:?}");
        let mut rested = Vec::new();
        while !rested.iter().any(|told| told == "WATCHDOG_USEC=0") {
            context.iteration(true);
            rested.extend(told(&heard));
        }
        assert_eq!(rested.last().map(String::as_str), Some("WATCHDOG_USEC=0"));
        // At rest nothing is armed: no turn of the loop is waited for.
        assert!(!context.iteration(false));
        watched.woke();
        assert_eq!(told(&heard), ["WATCHDOG_USEC=2000"]);
        assert!(beating(Systemd::default(), &context).is_none());
    }
}

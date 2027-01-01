// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `console`: `src/kgx-application.c`; ported to Rust, the common actions the kit's with
//! a terminal's keys, the command taken off the command line first.
//!
//! The application: what the Console is, its command line, its windows
//! and its application-wide actions (upstream's `KgxApplication`,
//! `src/kgx-application.c`). Its common actions are the kit's, with a
//! terminal's keys (the kit's `Keyboard::Terminal`, R7.1).
//!
//! The command a terminal runs is taken off the command line before GLib
//! reads it ([`atomos_console_model::command_line`]) and handed on as the
//! hidden option `--argv`, one word each, so that it reaches the first
//! instance with the rest of the options. A second launch opens a window
//! in the first instance, or a tab with `--tab`. The kit says the version
//! and opens the settings as the Console is launched, and hands them to
//! every start it serves.
//!
//! The text's size is application-wide, as upstream's: `app.zoom-in`,
//! `app.zoom-out` and `app.zoom-normal` change one setting, in tenths,
//! which every terminal follows.

use std::path::{Path, PathBuf};
use std::rc::Rc;

use adw::prelude::*;
use atomos_console_model::command_line::{self, Refusal};
use atomos_console_model::zoom::Scale;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program};
use atomos_journal::Priority;

use crate::keys;
use crate::messages::{self, DOMAIN, translated};
use crate::preferences;
use crate::resources;
use crate::settings::{SCHEMA, keys as setting};
use crate::window::Window;

/// The Console.
pub static PROGRAM: Program = Program {
    identifier: SCHEMA,
    name: messages::CONSOLE.identifier,
    summary: messages::SUMMARY.identifier,
    about: messages::ABOUT,
    domain: DOMAIN,
    stylesheet: include_str!("../data/style.css"),
    licence: Licence::Gpl3OrLater,
    origin: Origin {
        project: "GNOME Console",
        version: "51.0",
        copyright: "\u{a9} 2019-2026 Zander Brown",
        authors: &["Zander Brown"],
        licence: Licence::Gpl3OrLater,
    },
    sources: &[],
    manual: "desktop/console",
    preferences: Some(preferences::present),
    close: keys::CLOSE_TAB,
    keys: &keys::TABLE,
    keyboard: Keyboard::Terminal,
    command_line: &atomos_console_model::command_line::COMMAND_LINE,
};

/// The action its desktop entry's file action names: folders, by their
/// URIs, each opened in a tab (decision 0329).
pub const OPEN_FOLDERS: &str = "open-folders";

/// The option of the command's words, which the program gives itself.
const ARGV: &str = "argv";

/// Runs the Console with the process's arguments, and returns its exit
/// code. Its messages are bound first, then the command's words taken off
/// the command line, a command line the model refuses said; the kit opens
/// the settings as the application is launched: without its schema the
/// Console is not installed, which it says, and starts nothing.
#[must_use]
pub fn run() -> glib::ExitCode {
    PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
    let arguments: Vec<String> = std::env::args_os()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    match arguments_of(&arguments) {
        Ok(arguments) => application().run_with_args(&arguments),
        Err(refusal) => {
            let message = match refusal {
                Refusal::MissingCommand => messages::MISSING_COMMAND,
                Refusal::Both => messages::BOTH_COMMANDS,
            };
            program::printerr_literal(&format!("{}\n", translated(message, &[] as &[&str])));
            glib::ExitCode::FAILURE
        }
    }
}

/// The arguments GLib is handed for the process's `arguments`: the
/// command's words taken off, and given back as `--argv`, one each.
///
/// # Errors
///
/// The model's [`Refusal`] of the command line.
pub fn arguments_of(arguments: &[String]) -> Result<Vec<String>, Refusal> {
    let filtered = command_line::filter(arguments)?;
    let mut given = filtered.options;
    given.extend(
        filtered
            .command
            .into_iter()
            .flatten()
            .map(|word| format!("--{ARGV}={word}")),
    );
    Ok(given)
}

/// The program's status icons, registered as the application starts;
/// without them the tabs show no status, which the journal says.
pub fn started(registered: Result<(), glib::Error>) {
    match registered {
        Ok(()) => resources::icons(),
        Err(error) => atomos_journal::desktop::resources_not_registered(
            &mut atomos_journal::Process,
            Priority::Error,
            format_args!(
                "the status icons could not be registered: {}",
                atomos_desktop_kit::journal::said(&error)
            ),
        ),
    }
}

/// The Console's application, its options and actions in place: the kit
/// hands every start the settings its launch opened. Its windows' tabs'
/// service is checked by the person's manager anchored on the system bus
/// at its fixed place, [`atomos_dbus::address::SYSTEM_BUS`], never where a
/// variable of the environment says.
#[must_use]
pub fn application() -> adw::Application {
    application_on(atomos_dbus::address::SYSTEM_BUS)
}

/// The Console's application as [`application`] makes it, its windows'
/// tabs' service checked by the person's manager anchored on the system
/// bus at `system`: a test's own.
#[must_use]
pub fn application_on(system: &str) -> adw::Application {
    let system: Rc<str> = Rc::from(system);
    let application = program::application(
        &PROGRAM,
        gio::ApplicationFlags::HANDLES_COMMAND_LINE | gio::ApplicationFlags::HANDLES_OPEN,
    );
    options(&application);
    application.connect_startup(|_| started(resources::register()));
    program::connect_command_line(&application, {
        let system = Rc::clone(&system);
        move |application, settings, command_line| {
            opened(application, command_line, settings, &system);
            glib::ExitCode::SUCCESS
        }
    });
    program::connect_open(&application, {
        let system = Rc::clone(&system);
        move |application, settings, folders, _| {
            opened_in(application, settings, folders, &system);
        }
    });
    program::connect_activate(&application, {
        let system = Rc::clone(&system);
        move |application, settings| {
            if let Some(window) = application.active_window() {
                window.present();
            } else {
                window(application, settings, false, None, None, None, &system);
            }
        }
    });
    program::connect_startup(&application, move |application, settings| {
        actions(application, settings, &system);
    });
    application
}

/// The options the Console reads.
fn options(application: &adw::Application) {
    let option = |name: &str,
                  short: u8,
                  flags: glib::OptionFlags,
                  argument: glib::OptionArg,
                  description: atomos_gettext::Message,
                  value: Option<atomos_gettext::Message>| {
        application.add_main_option(
            name,
            glib::Char::from(short),
            flags,
            argument,
            &translated(description, &[] as &[&str]),
            value
                .map(|value| translated(value, &[] as &[&str]))
                .as_deref(),
        );
    };
    option(
        "tab",
        0,
        glib::OptionFlags::NONE,
        glib::OptionArg::None,
        messages::OPTION_TAB,
        None,
    );
    option(
        "working-directory",
        0,
        glib::OptionFlags::NONE,
        glib::OptionArg::Filename,
        messages::OPTION_DIRECTORY,
        Some(messages::OPTION_DIRECTORY_VALUE),
    );
    option(
        "title",
        b'T',
        glib::OptionFlags::NONE,
        glib::OptionArg::String,
        messages::OPTION_TITLE,
        Some(messages::OPTION_TITLE_VALUE),
    );
    // Shown in the help; the model takes it off before GLib reads. No
    // letter: upstream's `-e` is dropped (the port record's D1).
    option(
        "command",
        0,
        glib::OptionFlags::NONE,
        glib::OptionArg::String,
        messages::OPTION_COMMAND,
        Some(messages::OPTION_COMMAND_VALUE),
    );
    option(
        ARGV,
        0,
        glib::OptionFlags::HIDDEN,
        glib::OptionArg::StringArray,
        messages::OPTION_COMMAND,
        None,
    );
}

/// Opens what a command line asks for: a tab in the window last used with
/// `--tab`, else a window, in its directory, running its command; a new
/// window's tabs checked on the system bus at `system`.
fn opened(
    application: &adw::Application,
    command_line: &gio::ApplicationCommandLine,
    settings: &gio::Settings,
    system: &str,
) {
    let options = command_line.options_dict();
    let directory = options
        .lookup::<PathBuf>("working-directory")
        .ok()
        .flatten()
        .map(|directory| match command_line.cwd() {
            Some(cwd) if directory.is_relative() => cwd.join(directory),
            _ => directory,
        });
    let title = options.lookup::<String>("title").ok().flatten();
    let command = options.lookup::<Vec<String>>(ARGV).ok().flatten();
    let tab = options.contains("tab");
    window(
        application,
        settings,
        tab,
        directory,
        command,
        title.as_deref(),
        system,
    );
}

/// Folders a launcher hands over (`Open`, decision 0239): a tab in each,
/// the first in a new window and the rest beside it, as upstream's
/// `kgx_application_open` (`src/kgx-application.c:208-228`) opens them. A
/// file outside the file system, which has no path, opens none. The new
/// window's tabs are checked on the system bus at `system`.
fn opened_in(
    application: &adw::Application,
    settings: &gio::Settings,
    folders: &[gio::File],
    system: &str,
) {
    let mut opened: Option<Window> = None;
    for folder in folders.iter().filter_map(gio::File::path) {
        let window =
            opened.get_or_insert_with(|| Window::on_system_bus(application, settings, system));
        window.add_tab(Some(folder), None, None);
    }
    if let Some(window) = opened {
        window.present();
    }
}

/// A tab in the window last used where `tab` asks and one is open, else
/// a window, its tabs checked on the system bus at `system`, in
/// `directory`, running `command`, titled `title`.
fn window(
    application: &adw::Application,
    settings: &gio::Settings,
    tab: bool,
    directory: Option<PathBuf>,
    command: Option<Vec<String>>,
    title: Option<&str>,
    system: &str,
) {
    let active = application.active_window().and_downcast::<Window>();
    if let Some(window) = active.filter(|_| tab) {
        window.add_tab(directory, command, title);
        window.present();
        return;
    }
    let window = Window::on_system_bus(application, settings, system);
    window.add_tab(directory, command, title);
    window.present();
}

/// The application's own actions: a window or a tab from the desktop
/// entry, a new window's tabs checked on the system bus at `system`, and
/// the zoom, which follows the settings the launch opened from the start
/// on.
fn actions(application: &adw::Application, settings: &gio::Settings, system: &Rc<str>) {
    let new_window = gio::ActionEntry::builder("new-window")
        .activate({
            let settings = settings.clone();
            let system = Rc::clone(system);
            move |application: &adw::Application, _, _| {
                window(application, &settings, false, None, None, None, &system);
            }
        })
        .build();
    let new_tab = gio::ActionEntry::builder("new-tab")
        .activate({
            let settings = settings.clone();
            let system = Rc::clone(system);
            move |application: &adw::Application, _, _| {
                window(application, &settings, true, None, None, None, &system);
            }
        })
        .build();
    // Files's "Open in Console" (decision 0329): the folders a file action
    // hands over, by their URIs, opened as a launcher's `Open` opens them.
    let open_folders = gio::ActionEntry::builder(OPEN_FOLDERS)
        .parameter_type(Some(glib::VariantTy::STRING_ARRAY))
        .activate({
            let settings = settings.clone();
            let system = Rc::clone(system);
            move |application: &adw::Application, _, parameter| {
                let folders: Vec<gio::File> = parameter
                    .and_then(glib::Variant::get::<Vec<String>>)
                    .unwrap_or_default()
                    .iter()
                    .map(|uri| gio::File::for_uri(uri))
                    .collect();
                opened_in(application, &settings, &folders, &system);
            }
        })
        .build();
    application.add_action_entries([new_window, new_tab, open_folders]);
    let zoom = |name: &str, step: fn(Scale) -> Option<Scale>| {
        let action = gio::SimpleAction::new(name, None);
        action.connect_activate({
            let settings = settings.clone();
            move |_, _| {
                // The action is enabled only where the step leads
                // somewhere; at a limit the size stays.
                let scale = Scale::of(settings.double(setting::FONT_SCALE));
                let next = step(scale).unwrap_or(scale);
                let _ = settings.set_double(setting::FONT_SCALE, next.factor());
            }
        });
        application.add_action(&action);
        action
    };
    let larger = zoom("zoom-in", Scale::larger);
    let smaller = zoom("zoom-out", Scale::smaller);
    let normal = zoom("zoom-normal", |_| Some(Scale::default()));
    let enabled = move |settings: &gio::Settings| {
        let scale = Scale::of(settings.double(setting::FONT_SCALE));
        larger.set_enabled(scale.larger().is_some());
        smaller.set_enabled(scale.smaller().is_some());
        normal.set_enabled(scale != Scale::default());
    };
    enabled(settings);
    settings.connect_changed(Some(setting::FONT_SCALE), move |settings, _| {
        enabled(settings);
    });
}

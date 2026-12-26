// SPDX-License-Identifier: GPL-3.0-or-later

//! The application: what the Console is, its command line, its windows
//! and its application-wide actions (upstream's `KgxApplication`,
//! `src/kgx-application.c`). Its common actions are the kit's, with a
//! terminal's keys (the kit's `Keyboard::Terminal`, R7.1).
//!
//! The command a terminal runs is taken off the command line before GLib
//! reads it ([`atomos_console_model::command_line`]) and handed on as the
//! hidden option `--argv`, one word each, so that it reaches the first
//! instance with the rest of the options. A second launch opens a window
//! in the first instance, or a tab with `--tab`.
//!
//! The text's size is application-wide, as upstream's: `app.zoom-in`,
//! `app.zoom-out` and `app.zoom-normal` change one setting, in tenths,
//! which every terminal follows.

use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use adw::prelude::*;
use atomos_console_model::command_line::{self, Refusal};
use atomos_console_model::zoom::Scale;
use atomos_desktop_kit::program::{self, Keyboard, Library, Licence, Origin, Program};
use atomos_desktop_kit::{settings, translation};
use atomos_journal::Priority;
use atomos_journal::message::desktop::{APP_RESOURCES_NOT_REGISTERED, APP_TRANSLATIONS_NOT_BOUND};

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
    about: messages::ABOUT.identifier,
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
    libraries: &[Library {
        name: "VTE",
        package: "libvte-2.91-gtk4-0",
    }],
    sources: &[],
    manual: "desktop/console",
    preferences: Some(preferences::present),
    close: keys::CLOSE_TAB,
    keys: &keys::TABLE,
    keyboard: Keyboard::Terminal,
};

/// The action its desktop entry's file action names: folders, by their
/// URIs, each opened in a tab (decision 0329).
pub const OPEN_FOLDERS: &str = "open-folders";

/// The option of the command's words, which the program gives itself.
const ARGV: &str = "argv";

/// Runs the Console with the process's arguments, and returns its exit
/// code. The settings are opened first: without its schema the Console
/// is not installed, which it says, and starts nothing.
#[must_use]
pub fn run() -> glib::ExitCode {
    translate_from(Path::new(program::LOCALE_DIRECTORY));
    let arguments: Vec<String> = std::env::args_os()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    let arguments = match arguments_of(&arguments) {
        Ok(arguments) => arguments,
        Err(refusal) => {
            let message = match refusal {
                Refusal::MissingCommand => messages::MISSING_COMMAND,
                Refusal::Both => messages::BOTH_COMMANDS,
            };
            glib::g_printerr!("{}\n", translated(message, &[] as &[&str]));
            return glib::ExitCode::FAILURE;
        }
    };
    match settings::open(SCHEMA) {
        Ok(settings) => application(&settings).run_with_args(&arguments),
        Err(error) => {
            glib::g_printerr!("{}\n", atomos_error::said(&error));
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

/// Binds the Console's messages to the catalogues under `directory`.
pub fn translate_from(directory: &Path) {
    if let Err(error) = translation::bind(DOMAIN, directory) {
        atomos_journal::say(
            Priority::Warning,
            &APP_TRANSLATIONS_NOT_BOUND,
            atomos_error::said(&error),
        );
    }
}

/// The program's status icons, registered as the application starts;
/// without them the tabs show no status, which the journal says.
pub fn started(registered: Result<(), glib::Error>) {
    match registered {
        Ok(()) => resources::icons(),
        Err(error) => atomos_journal::say(
            Priority::Error,
            &APP_RESOURCES_NOT_REGISTERED,
            format_args!(
                "the status icons could not be registered: {}",
                atomos_error::said(&error)
            ),
        ),
    }
}

/// The Console's application on its `settings`, its options and actions
/// in place.
#[must_use]
pub fn application(settings: &gio::Settings) -> adw::Application {
    let application = program::application(
        &PROGRAM,
        gio::ApplicationFlags::HANDLES_COMMAND_LINE | gio::ApplicationFlags::HANDLES_OPEN,
    );
    options(&application);
    application.connect_handle_local_options(|_, options| local_options(options));
    application.connect_startup(|_| started(resources::register()));
    application.connect_command_line({
        let settings = settings.clone();
        move |application, command_line| {
            opened(application, command_line, &settings);
            glib::ExitCode::SUCCESS
        }
    });
    application.connect_open({
        let settings = settings.clone();
        move |application, folders, _| opened_in(application, &settings, folders)
    });
    application.connect_activate({
        let settings = settings.clone();
        move |application| {
            if let Some(window) = application.active_window() {
                window.present();
            } else {
                window(application, &settings, false, None, None, None);
            }
        }
    });
    actions(&application, settings);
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
        "version",
        b'v',
        glib::OptionFlags::NONE,
        glib::OptionArg::None,
        messages::OPTION_VERSION,
        None,
    );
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
    // Shown in the help; the model takes it off before GLib reads.
    option(
        "command",
        b'e',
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

/// What the options ask before the application starts: the version, or
/// the rest of the command line, handed to the first instance.
fn local_options(options: &glib::VariantDict) -> ControlFlow<glib::ExitCode> {
    if options.contains("version") {
        glib::g_print!("atomos-console {}\n", atomos_version::STATED);
        return ControlFlow::Break(glib::ExitCode::SUCCESS);
    }
    ControlFlow::Continue(())
}

/// Opens what a command line asks for: a tab in the window last used with
/// `--tab`, else a window, in its directory, running its command.
fn opened(
    application: &adw::Application,
    command_line: &gio::ApplicationCommandLine,
    settings: &gio::Settings,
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
    );
}

/// Folders a launcher hands over (`Open`, decision 0239): a tab in each,
/// the first in a new window and the rest beside it, as upstream's
/// `kgx_application_open` (`src/kgx-application.c:208-228`) opens them. A
/// file outside the file system, which has no path, opens none.
fn opened_in(application: &adw::Application, settings: &gio::Settings, folders: &[gio::File]) {
    let mut opened: Option<Window> = None;
    for folder in folders.iter().filter_map(gio::File::path) {
        let window = opened.get_or_insert_with(|| Window::new(application, settings));
        window.add_tab(Some(folder), None, None);
    }
    if let Some(window) = opened {
        window.present();
    }
}

/// A tab in the window last used where `tab` asks and one is open, else
/// a window, in `directory`, running `command`, titled `title`.
fn window(
    application: &adw::Application,
    settings: &gio::Settings,
    tab: bool,
    directory: Option<PathBuf>,
    command: Option<Vec<String>>,
    title: Option<&str>,
) {
    let active = application.active_window().and_downcast::<Window>();
    if let Some(window) = active.filter(|_| tab) {
        window.add_tab(directory, command, title);
        window.present();
        return;
    }
    let window = Window::new(application, settings);
    window.add_tab(directory, command, title);
    window.present();
}

/// The application's own actions: a window or a tab from the desktop
/// entry, and the zoom.
fn actions(application: &adw::Application, settings: &gio::Settings) {
    let new_window = gio::ActionEntry::builder("new-window")
        .activate({
            let settings = settings.clone();
            move |application: &adw::Application, _, _| {
                window(application, &settings, false, None, None, None);
            }
        })
        .build();
    let new_tab = gio::ActionEntry::builder("new-tab")
        .activate({
            let settings = settings.clone();
            move |application: &adw::Application, _, _| {
                window(application, &settings, true, None, None, None);
            }
        })
        .build();
    // Files's "Open in Console" (decision 0329): the folders a file action
    // hands over, by their URIs, opened as a launcher's `Open` opens them.
    let open_folders = gio::ActionEntry::builder(OPEN_FOLDERS)
        .parameter_type(Some(glib::VariantTy::STRING_ARRAY))
        .activate({
            let settings = settings.clone();
            move |application: &adw::Application, _, parameter| {
                let folders: Vec<gio::File> = parameter
                    .and_then(glib::Variant::get::<Vec<String>>)
                    .unwrap_or_default()
                    .iter()
                    .map(|uri| gio::File::for_uri(uri))
                    .collect();
                opened_in(application, &settings, &folders);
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
    application.connect_startup({
        let settings = settings.clone();
        move |_| {
            enabled(&settings);
            let enabled = enabled.clone();
            settings.connect_changed(Some(setting::FONT_SCALE), move |settings, _| {
                enabled(settings);
            });
        }
    });
}

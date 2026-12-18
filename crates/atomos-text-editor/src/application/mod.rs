// SPDX-License-Identifier: GPL-3.0-or-later

//! The application: what the Text Editor is, its command line, its actions
//! beyond the kit's, and the session behind its windows (GNOME Text Editor
//! 51.0's `src/main.c`, `src/editor-application.c` and
//! `src/editor-application-actions.c`). [`Windows`] makes its windows and
//! opens the session's documents in them.
//!
//! One process serves every launch, as upstream's: a second
//! `atomos-text-editor file` hands its files to the first over D-Bus, and
//! `--standalone` starts a process of its own, which then neither restores
//! nor writes the shared session (upstream wrote it from both, #455). The
//! settings are opened before anything else, so that a missing schema is
//! said on the command line and the program ends, rather than GLib aborting
//! it.

use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Origin, Program};
use atomos_desktop_kit::{journal, settings, translation};
use atomos_journal::Priority;
use atomos_text_editor_model::arguments::{self, Arguments};

mod windows;

use crate::keys;
use crate::messages::{self, DOMAIN, translated};
use crate::recolouring;
use crate::session::Session;
use crate::settings::{SCHEMA, keys as setting};
use crate::style;

pub use windows::Windows;

/// The Text Editor.
pub static PROGRAM: Program = Program {
    identifier: SCHEMA,
    name: messages::TEXT_EDITOR.identifier,
    summary: messages::SUMMARY.identifier,
    domain: DOMAIN,
    stylesheet: include_str!("../../data/style.css"),
    licence: gtk::License::Gpl30,
    origin: Origin {
        project: "GNOME Text Editor",
        version: "51.0",
        website: "https://apps.gnome.org/TextEditor/",
        copyright: "\u{a9} 2020\u{2013}2025 Christian Hergert, et al.",
        licence: gtk::License::Gpl30,
    },
};

/// Where the program keeps its session and its drafts: the user's data
/// directory, under the application's identifier, as upstream keeps them.
#[must_use]
pub fn data_directory() -> PathBuf {
    glib::user_data_dir().join(SCHEMA)
}

/// Runs the Text Editor with the process's arguments, and returns its exit
/// code.
#[must_use]
pub fn run() -> glib::ExitCode {
    translate_from(Path::new(program::LOCALE_DIRECTORY));
    let standalone = arguments::standalone(std::env::args_os().skip(1));
    application(standalone, data_directory()).run()
}

/// Binds the Text Editor's messages to the catalogues under `directory`.
/// Where the binding is refused, the journal says so and the messages stay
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

/// The Text Editor's application, its options and actions in place: one
/// shared by every launch, or, `standalone`, a process of its own. Its
/// session and drafts are kept under `directory`.
#[must_use]
pub fn application(standalone: bool, directory: PathBuf) -> adw::Application {
    let mut flags =
        gio::ApplicationFlags::HANDLES_COMMAND_LINE | gio::ApplicationFlags::HANDLES_OPEN;
    if standalone {
        flags |= gio::ApplicationFlags::NON_UNIQUE;
    }
    let application = built(flags);
    options(&application);
    application.connect_handle_local_options(move |application, options| {
        local_options(application, options, standalone, &directory)
    });
    application
}

/// The Text Editor's application for a caller that opened the settings
/// itself, as the window tests do: a process of its own, its session kept
/// under `directory` and restored and written where `kept`. Its windows,
/// and through them its session, are returned with it.
#[must_use]
pub fn prepared(
    settings: &gio::Settings,
    directory: &Path,
    kept: bool,
) -> (adw::Application, Windows) {
    let session = Session::new(settings, directory);
    session.set_restore_pages(kept && settings.boolean(setting::RESTORE_SESSION));
    session.set_kept(kept);
    let windows = Windows::new(&session);
    let flags = gio::ApplicationFlags::HANDLES_COMMAND_LINE
        | gio::ApplicationFlags::HANDLES_OPEN
        | gio::ApplicationFlags::NON_UNIQUE;
    let application = built(flags);
    served(&application, settings, &windows);
    (application, windows)
}

/// The application of `flags`, its keys set.
fn built(flags: gio::ApplicationFlags) -> adw::Application {
    let application = program::application(&PROGRAM, flags, keys::sections);
    keys::set(&application);
    application
}

/// Connects what the application does once it starts, is handed a command
/// line or files, or is activated, to `windows` under `settings`: made
/// before the application registers, so before any of these is emitted.
fn served(application: &adw::Application, settings: &gio::Settings, windows: &Windows) {
    application.connect_startup(glib::clone!(
        #[strong]
        settings,
        #[strong]
        windows,
        move |application| started(application, &settings, &windows)
    ));
    application.connect_command_line(glib::clone!(
        #[strong]
        windows,
        move |_, line| commanded(line, &windows)
    ));
    application.connect_open(glib::clone!(
        #[strong]
        windows,
        move |_, files, hint| windows.open_files(files, hint == "new-window")
    ));
    application.connect_activate(glib::clone!(
        #[strong]
        windows,
        move |_| windows.activate()
    ));
}

/// The command line's options, described in the user's language.
fn options(application: &adw::Application) {
    let option = |name: &str, short: u8, message| {
        application.add_main_option(
            name,
            glib::Char::from(short),
            glib::OptionFlags::NONE,
            glib::OptionArg::None,
            &translated(message),
            None,
        );
    };
    option("ignore-session", b'i', messages::OPTION_IGNORE_SESSION);
    option("new-window", b'n', messages::OPTION_NEW_WINDOW);
    option("standalone", b's', messages::OPTION_STANDALONE);
    option("version", 0, messages::OPTION_VERSION);
    application.set_option_context_parameter_string(Some(&translated(messages::OPTION_FILES)));
}

/// What the options ask before the application starts: the version, or a
/// session, for which the settings are opened now and the application's
/// handlers connected. A process that ignores the session, or runs on its
/// own, neither restores the shared session nor writes it.
fn local_options(
    application: &adw::Application,
    options: &glib::VariantDict,
    standalone: bool,
    directory: &Path,
) -> ControlFlow<glib::ExitCode> {
    if options.contains("version") {
        glib::g_print!("atomos-text-editor {}\n", atomos_version::STATED);
        return ControlFlow::Break(glib::ExitCode::SUCCESS);
    }
    let opened = match settings::open(SCHEMA) {
        Ok(opened) => opened,
        Err(error) => {
            glib::g_printerr!("{}\n", atomos_journal::said(&error));
            return ControlFlow::Break(glib::ExitCode::FAILURE);
        }
    };
    let ignoring = standalone || options.contains("ignore-session");
    let session = Session::new(&opened, directory);
    session.set_restore_pages(!ignoring && opened.boolean(setting::RESTORE_SESSION));
    session.set_kept(!ignoring);
    served(application, &opened, &Windows::new(&session));
    ControlFlow::Continue(())
}

/// The primary process's start: GtkSourceView, the style schemes, the
/// window's recolouring, the colour scheme the settings choose, the system's
/// monospace font, and the application's actions.
fn started(application: &adw::Application, settings: &gio::Settings, windows: &Windows) {
    sourceview5::init();
    windows.session().set_application(application);
    style::add_schemes(Path::new(style::SCHEMES_DIRECTORY));
    style::follow_variant(settings);
    // The stylesheets go on every display open at the start: the default
    // one, which GTK opened before it.
    for display in gtk::gdk::DisplayManager::get().list_displays() {
        style::follow_contrast(&display);
        recolouring::follow(settings, &display);
    }
    actions(application, settings, windows);
    gtk::Window::set_default_icon_name(SCHEMA);
}

/// A command line handed to the primary process, its own or a later
/// launch's: its files opened, standard input read into a document, or the
/// session restored and shown.
fn commanded(line: &gio::ApplicationCommandLine, windows: &Windows) -> glib::ExitCode {
    let given: Vec<std::ffi::OsString> = line.arguments().into_iter().skip(1).collect();
    let parsed = Arguments::of(&given);
    if parsed.standard_input_twice {
        line.printerr_literal(&format!("{}\n", translated(messages::STANDARD_INPUT_TWICE)));
    }
    let new_window = line.is_remote() && line.options_dict().contains("new-window");
    let files: Vec<gio::File> = parsed
        .files
        .iter()
        .map(|opened| {
            let file = line.create_file_for_arg(&opened.path);
            if let Some(target) = opened.target {
                windows.session().open_at(&file, target);
            }
            file
        })
        .collect();
    let standard_input = parsed.standard_input.then(|| line.stdin()).flatten();
    windows.command(&files, new_window, standard_input);
    glib::ExitCode::SUCCESS
}

/// The application's actions beyond the kit's: a new window, quitting after
/// asking about unsaved documents, removing a recent document, clearing the
/// history, and the style scheme and variant the menu writes.
fn actions(application: &adw::Application, settings: &gio::Settings, windows: &Windows) {
    let session = windows.session();
    let new_window = gio::ActionEntry::builder("new-window")
        .activate(glib::clone!(
            #[strong]
            windows,
            move |_: &adw::Application, _, _| windows.new_window()
        ))
        .build();
    let quit = gio::ActionEntry::builder("quit")
        .activate(glib::clone!(
            #[strong]
            windows,
            move |_: &adw::Application, _, _| windows.quit()
        ))
        .build();
    let remove_recent = gio::ActionEntry::builder("remove-recent")
        .parameter_type(Some(&String::static_variant_type()))
        .activate(glib::clone!(
            #[weak]
            session,
            move |_: &adw::Application, _, parameter| {
                if let Some(key) = parameter.and_then(glib::Variant::str) {
                    session.forget(key);
                }
            }
        ))
        .build();
    application.add_action_entries([new_window, quit, remove_recent]);
    let clear_history = gio::SimpleAction::new("clear-history", None);
    clear_history.connect_activate(glib::clone!(
        #[weak]
        application,
        #[weak]
        session,
        move |_, _| confirm_clear_history(&application, &session)
    ));
    session
        .bind_property("can-clear-history", &clear_history, "enabled")
        .sync_create()
        .build();
    application.add_action(&clear_history);
    application.add_action(&settings.create_action(setting::STYLE_SCHEME));
    application.add_action(&settings.create_action(setting::STYLE_VARIANT));
}

/// Asks before the history of recent documents is cleared (upstream's
/// "Clear File History?").
fn confirm_clear_history(application: &adw::Application, session: &Session) {
    let dialog = adw::AlertDialog::new(
        Some(&translated(messages::CLEAR_HISTORY)),
        Some(&translated(messages::CLEAR_HISTORY_FINAL)),
    );
    dialog.add_responses(&[
        ("cancel", &translated(messages::CANCEL)),
        ("clear-all", &translated(messages::CLEAR_ALL)),
    ]);
    dialog.set_response_appearance("clear-all", adw::ResponseAppearance::Destructive);
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");
    dialog.connect_response(
        Some("clear-all"),
        glib::clone!(
            #[weak]
            session,
            move |_, _| session.clear_history()
        ),
    );
    dialog.present(application.active_window().as_ref());
}

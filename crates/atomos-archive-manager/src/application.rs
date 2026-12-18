// SPDX-License-Identifier: GPL-3.0-or-later

//! The application: what the Archive Manager is, its command line, its
//! actions beyond the kit's, and its windows (File Roller 44.8's
//! `src/fr-application.c` and `src/fr-application-menu.c`).
//!
//! Every launch is a process of its own (`NON_UNIQUE`); the archives on the
//! command line open each in a window, or are what a batch option -- add,
//! extract -- works on, after which the program ends. The settings are
//! opened before anything else, so that a missing schema is said on the
//! command line and the program ends, rather than GLib aborting it.

use std::cell::RefCell;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use adw::prelude::*;
use atomos_archive_manager_model::format::TYPES;
use atomos_desktop_kit::program::{self, Origin, Program};
use atomos_desktop_kit::{journal, settings, translation};
use atomos_journal::Priority;

use crate::batch::{self, Batch};
use crate::keys;
use crate::messages::{self, DOMAIN, Message, translated};
use crate::new_archive::NewArchive;
use crate::session::probe;
use crate::settings::{SCHEMA, keys as setting};
use crate::window::Window;

/// Where the manual's page of the Archive Manager is (upstream opened
/// `help:file-roller`, the Mallard pages, which are not ported).
pub const MANUAL: &str = "https://atomos.ts13.de/manual/archive-manager/";

/// The Archive Manager.
pub static PROGRAM: Program = Program {
    identifier: SCHEMA,
    name: messages::ARCHIVE_MANAGER.identifier,
    summary: messages::SUMMARY.identifier,
    domain: DOMAIN,
    stylesheet: include_str!("../data/style.css"),
    licence: gtk::License::Gpl30,
    origin: Origin {
        project: "File Roller",
        version: "44.8",
        website: "https://gitlab.gnome.org/GNOME/file-roller",
        copyright: "\u{a9} 2001\u{2013}2023 Free Software Foundation, Inc.",
        licence: gtk::License::Gpl20,
    },
};

/// What the command line asked, and the settings opened for it before the
/// application started.
#[derive(Debug, Default)]
struct Launch {
    /// The settings, once opened.
    settings: Option<gio::Settings>,
    /// The batch operation the options asked for, if any.
    batch: Option<Batch>,
}

/// Runs the Archive Manager with the process's arguments, and returns its
/// exit code.
#[must_use]
pub fn run() -> glib::ExitCode {
    translate_from(Path::new(program::LOCALE_DIRECTORY));
    application().run()
}

/// Binds the Archive Manager's messages to the catalogues under
/// `directory`. Where the binding is refused, the journal says so and the
/// messages stay English.
pub fn translate_from(directory: &Path) {
    if let Err(error) = translation::bind(DOMAIN, directory) {
        journal::failed(
            Priority::Warning,
            "the translations could not be bound",
            &error,
        );
    }
}

/// The Archive Manager's application, its options and actions in place.
#[must_use]
pub fn application() -> adw::Application {
    let application = program::application(
        &PROGRAM,
        gio::ApplicationFlags::NON_UNIQUE | gio::ApplicationFlags::HANDLES_OPEN,
        keys::sections,
    );
    let launch = Rc::new(RefCell::new(Launch::default()));
    options(&application);
    application.connect_handle_local_options(glib::clone!(
        #[strong]
        launch,
        move |_, options| local_options(options, &mut launch.borrow_mut())
    ));
    application.connect_activate(glib::clone!(
        #[strong]
        launch,
        move |application| activated(application, &launch.borrow(), &[])
    ));
    application.connect_open(glib::clone!(
        #[strong]
        launch,
        move |application, files, _| {
            let paths: Vec<PathBuf> = files.iter().filter_map(gio::File::path).collect();
            activated(application, &launch.borrow(), &paths);
        }
    ));
    application.connect_shutdown(|_| gio::Settings::sync());
    // What a process left behind is swept once this one runs, off the
    // main thread.
    application.connect_startup(|_| {
        let cache = glib::user_cache_dir().join(DOMAIN);
        glib::spawn_future_local(async move {
            let _ = probe(move || swept(&cache)).await;
        });
    });
    actions(&application);
    keys::set(&application);
    application
}

/// The command line's options, described in the user's language.
fn options(application: &adw::Application) {
    let option = |name: &str,
                  short: u8,
                  argument: glib::OptionArg,
                  message: Message,
                  value: Option<Message>| {
        application.add_main_option(
            name,
            glib::Char::from(short),
            glib::OptionFlags::NONE,
            argument,
            &translated(message),
            value.map(translated).as_deref(),
        );
    };
    option(
        "add-to",
        b'a',
        glib::OptionArg::Filename,
        messages::OPTION_ADD_TO,
        Some(messages::OPTION_ARCHIVE),
    );
    option(
        "add",
        b'd',
        glib::OptionArg::None,
        messages::OPTION_ADD,
        None,
    );
    option(
        "extract-to",
        b'e',
        glib::OptionArg::Filename,
        messages::OPTION_EXTRACT_TO,
        Some(messages::OPTION_FOLDER),
    );
    option(
        "extract",
        b'f',
        glib::OptionArg::None,
        messages::OPTION_EXTRACT,
        None,
    );
    option(
        "extract-here",
        b'h',
        glib::OptionArg::None,
        messages::OPTION_EXTRACT_HERE,
        None,
    );
    option(
        "default-dir",
        0,
        glib::OptionArg::Filename,
        messages::OPTION_DEFAULT_DIR,
        Some(messages::OPTION_FOLDER),
    );
    option(
        "force",
        0,
        glib::OptionArg::None,
        messages::OPTION_FORCE,
        None,
    );
    option(
        "notify",
        0,
        glib::OptionArg::None,
        messages::OPTION_NOTIFY,
        None,
    );
    option(
        "version",
        b'v',
        glib::OptionArg::None,
        messages::OPTION_VERSION,
        None,
    );
}

/// What the options ask before the application starts: the version, or a
/// window or a batch operation, for which the settings are opened now.
fn local_options(options: &glib::VariantDict, launch: &mut Launch) -> ControlFlow<glib::ExitCode> {
    if options.contains("version") {
        glib::g_print!("atomos-archive-manager {}\n", atomos_version::STATED);
        return ControlFlow::Break(glib::ExitCode::SUCCESS);
    }
    let opened = match settings::open(SCHEMA) {
        Ok(opened) => opened,
        Err(error) => {
            glib::g_printerr!("{}\n", atomos_journal::said(&error));
            return ControlFlow::Break(glib::ExitCode::FAILURE);
        }
    };
    launch.batch = batch::from_options(options);
    launch.settings = Some(opened);
    ControlFlow::Continue(())
}

/// A window for what the command line asked: the batch operation on
/// `paths`, or each archive of `paths` in a window of its own, or an
/// empty window.
fn activated(application: &adw::Application, launch: &Launch, paths: &[PathBuf]) {
    let Some(settings) = &launch.settings else {
        return;
    };
    if let Some(batch) = &launch.batch {
        batch::run(application, settings, batch, paths);
        return;
    }
    if paths.is_empty() {
        Window::new(application, settings).present();
        return;
    }
    for path in paths {
        let window = Window::new(application, settings);
        window.present();
        window.open(path);
    }
}

/// The application's actions beyond the kit's: a new archive, opening one,
/// and the manual.
fn actions(application: &adw::Application) {
    let new = gio::ActionEntry::builder("new")
        .activate(|application: &adw::Application, _, _| new_archive(application))
        .build();
    let open = gio::ActionEntry::builder("open")
        .activate(|application: &adw::Application, _, _| open_archive(application))
        .build();
    let help = gio::ActionEntry::builder("help")
        .activate(|application: &adw::Application, _, _| open_manual(application))
        .build();
    // Quitting closes each window, as upstream's: each saves what it keeps,
    // stops its work and removes the members it opened (the kit's quit
    // would end the process under them).
    let quit = gio::ActionEntry::builder("quit")
        .activate(|application: &adw::Application, _, _| quit(application))
        .build();
    application.add_action_entries([new, open, help, quit]);
}

/// Closes every window: the dialogs over one first, the top one first,
/// which would keep it open.
fn quit(application: &adw::Application) {
    for window in application.windows() {
        let dialogs: Vec<adw::Dialog> = window
            .downcast_ref::<adw::ApplicationWindow>()
            .map_or_default(|window| window.dialogs().iter::<adw::Dialog>().flatten().collect());
        dialogs.iter().rev().for_each(adw::Dialog::force_close);
        window.close();
    }
}

/// The name every window's own folder starts with (`opened-<process>-`).
const OPENED: &str = "opened-";

/// The start of the name of a window's own folder, which members are
/// opened from: the process's ID between dashes.
#[must_use]
pub fn opened_prefix() -> String {
    format!("{OPENED}{}-", std::process::id())
}

/// Removes from `cache` the folders members were opened into by a process
/// that ended without removing them -- killed, or crashed -- and leaves
/// those of a process still running.
pub fn swept(cache: &Path) {
    let Ok(entries) = std::fs::read_dir(cache) else {
        return;
    };
    entries
        .flatten()
        .filter(|entry| is_left(&entry.file_name()))
        .for_each(|entry| {
            let _ = std::fs::remove_dir_all(entry.path()).inspect_err(|error| {
                journal::failed(
                    Priority::Warning,
                    "a folder members were opened into could not be removed",
                    error,
                );
            });
        });
}

/// Whether `name` is the folder of a process that has ended.
fn is_left(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .and_then(|name| name.strip_prefix(OPENED))
        .and_then(|rest| rest.split_once('-'))
        .and_then(|(process, _)| process.parse::<u32>().ok())
        .is_some_and(|process| !Path::new("/proc").join(process.to_string()).exists())
}

/// The window an archive is put in: `active` where it shows none, a new
/// one otherwise.
fn free_window(application: &adw::Application, active: &Window) -> Window {
    if !active.session().loaded() {
        return active.clone();
    }
    let window = Window::new(application, &active.settings());
    window.present();
    window
}

/// Asks for a new archive's name, type and folder, and shows it, empty,
/// until files are added.
fn new_archive(application: &adw::Application) {
    let Some(active) = application.active_window().and_downcast::<Window>() else {
        return;
    };
    let settings = active.settings();
    let folder =
        glib::user_special_dir(glib::UserDirectory::Documents).unwrap_or_else(glib::home_dir);
    let dialog = NewArchive::new(
        &folder,
        &translated(messages::NEW_ARCHIVE_NAME),
        &settings.string(setting::DEFAULT_EXTENSION),
    );
    let asked = dialog.choose(&active);
    let application = application.clone();
    glib::spawn_future_local(async move {
        let Some((path, format)) = asked.await else {
            return;
        };
        let (extension, _) = dialog.extension();
        let _ = settings.set_string(setting::DEFAULT_EXTENSION, extension);
        let window = free_window(&application, &active);
        window.session().start(&path, format);
        window.update_actions();
    });
}

/// Asks for an archive to open, and opens it.
fn open_archive(application: &adw::Application) {
    let Some(active) = application.active_window() else {
        return;
    };
    let archives = gtk::FileFilter::new();
    archives.set_name(Some(&translated(messages::ALL_ARCHIVES)));
    for found in &TYPES {
        archives.add_mime_type(found.mime);
    }
    let everything = gtk::FileFilter::new();
    everything.set_name(Some(&translated(messages::ALL_FILES)));
    everything.add_pattern("*");
    let filters = gio::ListStore::new::<gtk::FileFilter>();
    filters.append(&archives);
    filters.append(&everything);
    let dialog = gtk::FileDialog::builder()
        .title(translated(messages::OPEN))
        .modal(true)
        .filters(&filters)
        .default_filter(&archives)
        .build();
    dialog.open(
        Some(&active),
        gio::Cancellable::NONE,
        glib::clone!(
            #[weak]
            application,
            move |chosen| open_chosen(&application, chosen)
        ),
    );
}

/// Opens the archive a file chooser chose, in a window that shows none;
/// nothing where it was dismissed.
pub fn open_chosen(application: &adw::Application, chosen: Result<gio::File, glib::Error>) {
    let Some(active) = application.active_window().and_downcast::<Window>() else {
        return;
    };
    if let Some(path) = chosen.ok().and_then(|file| file.path()) {
        free_window(application, &active).open(&path);
    }
}

/// Opens the manual's page over the active window, saying there where
/// that fails.
fn open_manual(application: &adw::Application) {
    let Some(window) = application.active_window().and_downcast::<Window>() else {
        return;
    };
    gtk::UriLauncher::new(MANUAL).launch(
        Some(&window),
        gio::Cancellable::NONE,
        glib::clone!(
            #[weak]
            window,
            move |result| {
                let _ = result.inspect_err(|error| {
                    journal::failed(Priority::Warning, "the manual could not be opened", error);
                    window.toast(&translated(messages::MANUAL_UNOPENED));
                });
            }
        ),
    );
}

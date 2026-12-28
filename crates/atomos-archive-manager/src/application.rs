// SPDX-License-Identifier: GPL-3.0-or-later

//! The application: what the Archive Manager is, its command line, its
//! actions beyond the kit's, and its windows (File Roller 44.8's
//! `src/fr-application.c` and `src/fr-application-menu.c`).
//!
//! One process serves every launch, reached by its name on the session bus
//! as every app is (decision 0239): the archives on the command line or a
//! launcher's `Open` open each in a window. A batch option -- add, extract
//! -- runs a process apart (`program::separate`), which works on them and
//! then ends. The settings are opened before anything else, so that a
//! missing schema is said on the command line and the program ends, rather
//! than GLib aborting it.

use std::cell::RefCell;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use adw::prelude::*;
use atomos_archive_manager_model::format::TYPES;
use atomos_archive_manager_model::reading::Reader;
use atomos_archive_manager_model::register::Register;
use atomos_desktop_kit::program::{self, Keyboard, Library, Licence, Origin, Program};
use atomos_desktop_kit::{journal, settings, translation};
use atomos_gettext::Message;
use atomos_journal::Priority;

use crate::batch::{self, Batch};
use crate::keys;
use crate::messages::{self, DOMAIN, translated};
use crate::new_archive::NewArchive;
use crate::session::probe;
use crate::settings::{SCHEMA, keys as setting};
use crate::window::Window;

/// Where the archive reader is installed, which parses every archive the
/// Archive Manager opens in a confined process of its own (decision 0139:
/// a helper is a program of the image's own, started by its absolute
/// path): its role's place, a helper's (`atomos_programs`).
pub const READER: &str = atomos_programs::ARCHIVE_READER.path;

/// The Archive Manager.
pub static PROGRAM: Program = Program {
    identifier: SCHEMA,
    name: messages::ARCHIVE_MANAGER.identifier,
    summary: messages::SUMMARY.identifier,
    about: messages::ABOUT.identifier,
    domain: DOMAIN,
    stylesheet: include_str!("../data/style.css"),
    licence: Licence::Gpl3OrLater,
    origin: Origin {
        project: "File Roller",
        version: "44.8",
        copyright: "\u{a9} 2001\u{2013}2023 Free Software Foundation, Inc.",
        // Its about dialog's developers and documenters
        // (`src/fr-application-menu.c`).
        authors: &["Paolo Bacchilega", "Alexander Kirillov", "Breda McColgan"],
        licence: Licence::Gpl2OrLater,
    },
    // The compressors the engine decodes and encodes with, Debian's own
    // (decision 0039).
    libraries: &[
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
    ],
    sources: &[],
    manual: "desktop/archive-manager",
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &keys::TABLE,
    keyboard: Keyboard::Application,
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
    run_with(&Reader::at(READER))
}

/// Runs the Archive Manager with the process's arguments, its archives
/// read by `reader`, and returns its exit code: the program's run, with
/// the installed reader, and its tests', with the reader they built.
#[must_use]
pub fn run_with(reader: &Reader) -> glib::ExitCode {
    translate_from(Path::new(program::LOCALE_DIRECTORY));
    application(reader).run()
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

/// The Archive Manager's application, its options and actions in place,
/// its windows reading archives by `reader`: the one instance a launcher
/// reaches on the bus, and asks to open archives (decision 0239), or a
/// process apart for a batch, which ends with its work.
#[must_use]
pub fn application(reader: &Reader) -> adw::Application {
    let application = program::application(&PROGRAM, gio::ApplicationFlags::HANDLES_OPEN);
    let launch = Rc::new(RefCell::new(Launch::default()));
    let reader = reader.clone();
    options(&application);
    application.connect_handle_local_options(glib::clone!(
        #[strong]
        launch,
        move |application, options| local_options(application, options, &mut launch.borrow_mut())
    ));
    application.connect_activate(glib::clone!(
        #[strong]
        launch,
        #[strong]
        reader,
        move |application| activated(application, &launch.borrow(), &reader, &[])
    ));
    application.connect_open(glib::clone!(
        #[strong]
        launch,
        #[strong]
        reader,
        move |application, files, _| {
            let paths: Vec<PathBuf> = files.iter().filter_map(gio::File::path).collect();
            activated(application, &launch.borrow(), &reader, &paths);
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
fn local_options(
    application: &adw::Application,
    options: &glib::VariantDict,
    launch: &mut Launch,
) -> ControlFlow<glib::ExitCode> {
    if options.contains("version") {
        glib::g_print!("atomos-archive-manager {}\n", atomos_version::STATED);
        return ControlFlow::Break(glib::ExitCode::SUCCESS);
    }
    let opened = match settings::open(SCHEMA) {
        Ok(opened) => opened,
        Err(error) => {
            glib::g_printerr!("{}\n", atomos_error::said(&error));
            return ControlFlow::Break(glib::ExitCode::FAILURE);
        }
    };
    launch.batch = batch::from_options(options);
    // A batch is this launch's own work, which ends the process with it:
    // it runs apart from the instance a launcher reaches.
    if launch.batch.is_some() {
        program::separate(application);
    }
    launch.settings = Some(opened);
    ControlFlow::Continue(())
}

/// A window for what the command line or a launcher asked, reading
/// archives by `reader`: the batch operation on `paths`, or each archive of
/// `paths` in a window of its own -- the window that already shows or opens
/// one presented again, so that an archive asked for twice is read by one
/// reader -- or, asked for none, the window shown last presented again --
/// as upstream's `fr_application_activate` presents a window it has -- or
/// an empty one.
fn activated(application: &adw::Application, launch: &Launch, reader: &Reader, paths: &[PathBuf]) {
    let Some(settings) = &launch.settings else {
        return;
    };
    if let Some(batch) = &launch.batch {
        batch::run(application, settings, reader, batch, paths);
        return;
    }
    if paths.is_empty() {
        match application.active_window() {
            Some(window) => window.present(),
            None => Window::new(application, settings, reader).present(),
        }
        return;
    }
    for path in paths {
        if let Some(window) = holding(application, path) {
            window.present();
            continue;
        }
        let window = Window::new(application, settings, reader);
        window.present();
        window.open(path);
    }
}

/// The window of `application` that shows, opens or starts the archive at
/// `path`, if one does.
fn holding(application: &adw::Application, path: &Path) -> Option<Window> {
    application
        .windows()
        .into_iter()
        .filter_map(|window| window.downcast::<Window>().ok())
        .find(|window| window.session().holds(path))
}

/// The application's actions beyond the kit's: a new archive and opening
/// one.
fn actions(application: &adw::Application) {
    let new = gio::ActionEntry::builder("new")
        .activate(|application: &adw::Application, _, _| new_archive(application))
        .build();
    let open = gio::ActionEntry::builder("open")
        .activate(|application: &adw::Application, _, _| open_archive(application))
        .build();
    application.add_action_entries([new, open]);
}

/// The name every window's own folder starts with (`opened-<process>-`).
const OPENED: &str = "opened-";

/// The start of the name of a window's own folder, which members are
/// opened from: the process's ID between dashes.
#[must_use]
pub fn opened_prefix() -> String {
    format!("{OPENED}{}-", std::process::id())
}

/// The folder in the cache where the partial files of every operation
/// are recorded while they are written ([`Register`]).
const PARTIALS: &str = "partials";

/// The register of the partial files operations write under `cache`: the
/// folders that files being extracted are named in ([`Extracted`]), and the
/// folder a new archive is written in, where it is written under a name of
/// its own ([`Archive`]).
///
/// [`Extracted`]: atomos_archive_manager_model::register::Partial::Extracted
/// [`Archive`]: atomos_archive_manager_model::register::Partial::Archive
#[must_use]
pub fn register(cache: &Path) -> Register {
    Register::at(cache.join(PARTIALS))
}

/// What the journal says of the partial files a sweep `removed`, where
/// it removed any: how many, never which -- a partial file's path names
/// the folder it was written in, which a person named (D-20261225-0413,
/// roadmap M22.439).
fn removed_said(removed: &[PathBuf]) -> Option<String> {
    (!removed.is_empty()).then(|| {
        format!(
            "partial files ended processes left were removed: {}",
            removed.len()
        )
    })
}

/// Removes from `cache` the folders members were opened into by a process
/// that ended without removing them -- killed, or crashed -- and the
/// partial files such a process left wherever it wrote ([`register`]); leaves
/// those of a process still running.
pub fn swept(cache: &Path) {
    match register(cache).swept() {
        Ok(removed) => {
            if let Some(line) = removed_said(&removed) {
                journal::say(Priority::Notice, &line);
            }
        }
        Err(error) => journal::failed(
            Priority::Warning,
            "the partial files ended processes left could not be looked for",
            &error,
        ),
    }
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
/// one otherwise, with `active`'s settings and reader.
fn free_window(application: &adw::Application, active: &Window) -> Window {
    if !active.session().loaded() {
        return active.clone();
    }
    let window = Window::new(application, &active.settings(), &active.session().reader());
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

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::removed_said;

    /// Verifies: REQ-SEC-238. Technique: partition, no partial file
    /// removed and two, whose paths name a person's folder and archive.
    /// Oracle: specification (D-20261225-0413: how many, never which).
    #[test]
    fn a_sweep_says_how_many_partial_files_it_removed_and_never_which() {
        assert_eq!(removed_said(&[]), None);
        let removed = [
            PathBuf::from("/home/ada/Interview-Dr-X/.atomos-partial-1/Letter.txt"),
            PathBuf::from("/home/ada/Interview-Dr-X/.atomos-partial-2/Contract.pdf"),
        ];
        let line = removed_said(&removed).unwrap_or_default();
        assert_eq!(line, "partial files ended processes left were removed: 2");
        for part in removed.iter().flat_map(|path| path.iter()) {
            let part = part.to_string_lossy();
            assert!(
                part == "/" || !line.contains(part.as_ref()),
                "{line} names {part}"
            );
        }
    }
}

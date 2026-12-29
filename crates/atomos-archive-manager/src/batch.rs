// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/fr-application.c`, `src/fr-window.c`,
//! `src/dlg-batch-add.c`, `README_COMMANDLINE`; ported to Rust, the batch run
//! in a process apart and a failure said in its window, which stays open.
//!
//! The command line's batch operations: add files to an archive, or
//! extract archives, in a window that shows the progress and closes when
//! the work is done (File Roller's `fr_application_command_line`,
//! `src/fr-application.c`, and the `fr_window_batch__*` functions of
//! `src/fr-window.c`; `README_COMMANDLINE`).
//!
//! A failure is said in the window, which stays open until the person
//! closes it; with `--notify`, the end is said by a notification as well.

use std::path::{Path, PathBuf};

use adw::prelude::*;
use atomos_archive::name::Name;
use atomos_archive_manager_model::command_line::Batch;
use atomos_archive_manager_model::format;
use atomos_archive_manager_model::reading::{self, Reader};
use atomos_desktop_kit::operations::Scope;

use crate::extract_dialog::{ExtractChoice, ExtractDialog, Selection};
use crate::messages::{self, filled, translated};
use crate::new_archive::NewArchive;
use crate::session::probe;
use crate::window::Window;
use crate::window::operations::{self, Which, alert, failed};

/// The batch operation the options ask for, if any: the model's
/// [`Batch`], which the command line's tree reads it into
/// (`atomos_archive_manager_model::command_line`); GLib's option parser
/// fills it here until the own application library reads the tree
/// (05-uiapplication1).
#[must_use]
pub fn from_options(options: &glib::VariantDict) -> Option<Batch> {
    let path = |name: &str| options.lookup::<PathBuf>(name).ok().flatten();
    let batch = Batch {
        add_to: path("add-to"),
        add: options.contains("add"),
        extract_to: path("extract-to"),
        extract: options.contains("extract"),
        extract_here: options.contains("extract-here"),
        default_dir: path("default-dir"),
        force: options.contains("force"),
        notify: options.contains("notify"),
    };
    batch.asked()
}

/// Runs `batch` on `paths` in a new window, which reads archives by
/// `reader` and closes when it is done; with no paths, the window is shown
/// as it is, as upstream.
pub fn run(
    application: &adw::Application,
    settings: &gio::Settings,
    reader: &Reader,
    batch: &Batch,
    paths: &[PathBuf],
) {
    let window = Window::new(application, settings, reader);
    window.present();
    if paths.is_empty() {
        return;
    }
    let batch = batch.clone();
    let paths = paths.to_vec();
    let application = application.clone();
    glib::spawn_future_local(async move {
        let ended = if batch.adds() {
            add(&window, &batch, paths).await
        } else {
            extract(&window, &batch, &paths).await
        };
        match ended {
            Ended::Done(message) => {
                if batch.notify {
                    let notification = gio::Notification::new(&message);
                    application.send_notification(None, &notification);
                }
                window.close();
            }
            Ended::Cancelled => window.close(),
            Ended::Failed => {}
        }
    });
}

/// How a batch ended.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ended {
    /// Done, said so.
    Done(String),
    /// The person cancelled it.
    Cancelled,
    /// It failed, which the window says.
    Failed,
}

/// The name a person reads of a file.
fn display_name(path: &Path) -> String {
    path.file_name()
        .map_or_default(|name| name.to_string_lossy().into_owned())
}

/// Adds `paths` to the archive `--add-to` names, made where it is not
/// there, or to one the person names.
async fn add(window: &Window, batch: &Batch, paths: Vec<PathBuf>) -> Ended {
    let first = paths.first().cloned().unwrap_or_default();
    let target = if let Some(target) = &batch.add_to {
        target.clone()
    } else {
        let parent = batch
            .default_dir
            .clone()
            .or_else(|| first.parent().map(Path::to_path_buf))
            .unwrap_or_default();
        // Named after the one file, or after the folder of many; made in
        // that folder, or at home where it cannot be written, as upstream
        // (`src/dlg-batch-add.c`).
        let name = if paths.len() == 1 {
            display_name(&first)
        } else {
            display_name(&parent)
        };
        let probed = parent.clone();
        let folder = if probe(move || reading::may_write(&probed)).await == Some(true) {
            parent
        } else {
            glib::home_dir()
        };
        let extension = window
            .settings()
            .string(crate::settings::keys::DEFAULT_EXTENSION);
        let asked = NewArchive::new(&folder, &name, &extension).choose(window);
        match asked.await {
            Some((target, _)) => target,
            None => return Ended::Cancelled,
        }
    };
    let name = display_name(&target);
    let session = window.session();
    let probed = target.clone();
    if probe(move || probed.exists()).await == Some(true) {
        let opened = session
            .open(&target, &filled(messages::LOADING, &[&name]), &Name::root())
            .await;
        if let Err(failure) = opened {
            failed(window, messages::COULD_NOT_OPEN, &[&name], &failure);
            return Ended::Failed;
        }
    } else {
        let found = format::by_name(&name)
            .map(|(found, _)| found)
            .filter(|found| found.creatable);
        let Some(found) = found else {
            alert(
                window,
                &translated(messages::COULD_NOT_CREATE),
                &translated(messages::NOT_SUPPORTED),
            );
            return Ended::Failed;
        };
        session.start(&target, found.format);
    }
    if operations::add_paths(window, paths).await {
        Ended::Done(filled(messages::CREATED, &[&name]))
    } else {
        Ended::Failed
    }
}

/// Extracts each archive of `paths` where the options say.
async fn extract(window: &Window, batch: &Batch, paths: &[PathBuf]) -> Ended {
    let session = window.session();
    for path in paths {
        let name = display_name(path);
        let opened = session
            .open(path, &filled(messages::LOADING, &[&name]), &Name::root())
            .await;
        let archive = match opened {
            Ok(archive) => archive,
            Err(failure) => {
                failed(window, messages::COULD_NOT_OPEN, &[&name], &failure);
                return Ended::Failed;
            }
        };
        let folder = path.parent().map_or_default(Path::to_path_buf);
        let (choice, force) = if let Some(destination) = &batch.extract_to {
            (whole(destination.clone()), batch.force)
        } else if batch.extract_here {
            (whole(here(window, &folder, &name).await), true)
        } else {
            let start = batch.default_dir.clone().unwrap_or(folder);
            let asked =
                ExtractDialog::new(&start, Selection::Absent, &window.settings()).choose(window);
            match asked.await {
                Some(choice) => (choice, batch.force),
                None => return Ended::Cancelled,
            }
        };
        // What the dialog chose is extracted as the window would: its
        // entries, its folders kept or not, newer files left or not.
        let request = operations::requested(window, &archive, &choice);
        let extracted = match request {
            Some(request) => {
                operations::extract_into(window, request, &choice.destination, force, Scope::Write)
                    .await
            }
            None => true,
        };
        if !extracted {
            return Ended::Failed;
        }
    }
    Ended::Done(translated(messages::EXTRACTED))
}

/// Every entry extracted into `destination` with its folders, as the
/// options that name no dialog ask.
fn whole(destination: PathBuf) -> ExtractChoice {
    ExtractChoice {
        destination,
        which: Which::All,
        keep_structure: true,
        skip_newer: false,
    }
}

/// Where `--extract-here` puts an archive's contents: beside it, or, where
/// it holds more than one thing at its top, in a new folder named after
/// it, numbered where that name is taken (upstream's
/// `fr_window_batch__extract_here`).
async fn here(window: &Window, folder: &Path, name: &str) -> PathBuf {
    let tops = window
        .session()
        .archive()
        .map_or(0, |archive| archive.listing.children(&Name::root()).len());
    if tops < 2 {
        return folder.to_owned();
    }
    let stem = format::stem(name).to_owned();
    let folder = folder.to_owned();
    let first = folder.join(&stem);
    probe(move || {
        let mut candidate = folder.join(&stem);
        let mut number = 2;
        while candidate.exists() {
            candidate = folder.join(format!("{stem} ({number})"));
            number += 1;
        }
        candidate
    })
    .await
    .unwrap_or(first)
}

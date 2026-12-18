// SPDX-License-Identifier: GPL-3.0-or-later

//! The archive a window shows, as a `ViewModel` (the rulebook, R4): the
//! archive opened, the folder shown, the way back and forward, the rows of
//! the list, and the work running on it -- File Roller 44.8's `FrWindow`
//! state and `FrArchive`'s asynchronous operations, `src/fr-window.c` and
//! `src/fr-archive.c`.
//!
//! Every operation of the engine runs off the main thread
//! ([`gio::spawn_blocking`]) with a [`Control`] the window's Stop cancels,
//! and its progress is read from the control while it runs; nothing blocks
//! the window (the porting specification, F39). An operation that changes
//! the archive opens it again on the same thread, so that the list is the
//! archive's as written.

mod imp;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use adw::subclass::prelude::*;
use atomos_archive_manager_model::control::{Control, Limits};
use atomos_archive_manager_model::error::Error;
use atomos_archive_manager_model::format::Format;
use atomos_archive_manager_model::listing::Listing;
use atomos_archive_manager_model::naming;
use atomos_archive_manager_model::path::{EntryPath, Refusal};
use atomos_archive_manager_model::reading::{self, Archive};
use gio::prelude::*;

use crate::clock::Local;
use crate::item::Item;

/// How often the progress is read while an operation runs.
const PROGRESS: Duration = Duration::from_millis(100);

/// Why an operation did not end.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// The engine said why.
    #[error(transparent)]
    Engine(#[from] Error),
    /// The operation's thread ended in a panic: a fault of the program.
    #[error("the operation's thread ended in a panic")]
    Panicked,
}

glib::wrapper! {
    /// The archive a window shows.
    pub struct Session(ObjectSubclass<imp::Session>);
}

impl Default for Session {
    fn default() -> Self {
        glib::Object::new()
    }
}

impl Session {
    /// The rows of the list.
    #[must_use]
    pub fn items(&self) -> gio::ListStore {
        self.imp().items.clone()
    }

    /// The rows of the sidebar's top.
    #[must_use]
    pub fn roots(&self) -> gio::ListStore {
        self.imp().roots.clone()
    }

    /// The archive, once opened.
    #[must_use]
    pub fn archive(&self) -> Option<Arc<Archive>> {
        self.imp().archive.borrow().clone()
    }

    /// The archive's file: the opened one's, or the new one's.
    #[must_use]
    pub fn path(&self) -> Option<PathBuf> {
        self.archive()
            .map(|archive| archive.path.clone())
            .or_else(|| {
                self.imp()
                    .pending
                    .borrow()
                    .as_ref()
                    .map(|(path, _)| path.clone())
            })
    }

    /// A new archive's file and format, while it waits for its files.
    #[must_use]
    pub fn pending(&self) -> Option<(PathBuf, Format)> {
        self.imp().pending.borrow().clone()
    }

    /// The folder shown.
    #[must_use]
    pub fn folder(&self) -> EntryPath {
        self.imp().folder.borrow().clone()
    }

    /// Runs `work` off the main thread with a control of its own, saying
    /// `message` and its progress while it runs; Stop cancels it.
    ///
    /// # Errors
    ///
    /// What `work` returns, or [`Failure::Panicked`] where it panicked.
    pub async fn run<T: Send + 'static>(
        &self,
        message: &str,
        work: impl FnOnce(&Control) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Failure> {
        let imp = self.imp();
        // Work asked once the window closed -- a question answered as it
        // went -- never starts.
        if imp.closed.get() {
            return Err(Failure::Engine(Error::Cancelled));
        }
        let control = Arc::new(Control::new());
        imp.controls.borrow_mut().push(control.clone());
        imp.message.replace(message.to_owned());
        imp.fraction.set(0.0);
        imp.busy.set(true);
        self.notify_message();
        self.notify_fraction();
        self.notify_busy();
        let watched = control.clone();
        let progress = glib::timeout_add_local(
            PROGRESS,
            glib::clone!(
                #[weak(rename_to = session)]
                self,
                #[upgrade_or]
                glib::ControlFlow::Break,
                move || {
                    session.progressed(&watched);
                    glib::ControlFlow::Continue
                }
            ),
        );
        let worker = control.clone();
        // The application waits for the work: a window closed or quit
        // while it runs stops it, and it ends -- its temporary files
        // removed -- before the process does (the porting specification,
        // F24).
        let held = gio::Application::default().map(|application| application.hold());
        let result = gio::spawn_blocking(move || work(&worker)).await;
        drop(held);
        progress.remove();
        imp.controls
            .borrow_mut()
            .retain(|running| !Arc::ptr_eq(running, &control));
        imp.busy.set(!imp.controls.borrow().is_empty());
        self.notify_busy();
        result
            .map_err(|_| Failure::Panicked)?
            .map_err(Failure::from)
    }

    /// Shows how far the running operation is.
    fn progressed(&self, control: &Control) {
        self.imp().fraction.set(control.fraction().unwrap_or(0.0));
        self.notify_fraction();
    }

    /// Ends the session as its window closes: what runs is stopped, and
    /// nothing starts after.
    pub fn close(&self) {
        self.imp().closed.set(true);
        self.stop();
    }

    /// Whether the session's window closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.imp().closed.get()
    }

    /// Stops every operation running, if any.
    pub fn stop(&self) {
        self.imp()
            .controls
            .borrow()
            .iter()
            .for_each(|control| control.cancel());
    }

    /// Opens the archive at `path`, saying `message` while it reads it, and
    /// shows `folder` of it where it has one.
    ///
    /// # Errors
    ///
    /// The engine's, where the archive cannot be read.
    pub async fn open(
        &self,
        path: &Path,
        message: &str,
        folder: &EntryPath,
    ) -> Result<Arc<Archive>, Failure> {
        let path = path.to_owned();
        let archive = self
            .run(message, move |control| {
                reading::open(&path, &Limits::default(), control)
            })
            .await?;
        let archive = Arc::new(archive);
        self.show(archive.clone(), folder);
        Ok(archive)
    }

    /// Takes a new archive at `path` of `format`, which is written with its
    /// first files.
    pub fn start(&self, path: &Path, format: Format) {
        let imp = self.imp();
        imp.archive.replace(None);
        imp.pending.replace(Some((path.to_owned(), format)));
        imp.back.borrow_mut().clear();
        imp.forward.borrow_mut().clear();
        imp.folder.replace(EntryPath::root());
        self.described(path, format.is_modifiable(), 0);
        self.shown();
    }

    /// Shows `archive`, at `folder` where it still has it, at its top
    /// otherwise.
    pub fn show(&self, archive: impl Into<Arc<Archive>>, folder: &EntryPath) {
        let archive: Arc<Archive> = archive.into();
        let imp = self.imp();
        let refused = u32::try_from(archive.listing.refused().len()).unwrap_or(u32::MAX);
        let modifiable = archive.modifiable;
        let path = archive.path.clone();
        let kept = archive.listing.is_folder(folder);
        imp.archive.replace(Some(archive));
        imp.pending.replace(None);
        if !kept {
            imp.back.borrow_mut().clear();
            imp.forward.borrow_mut().clear();
        }
        imp.folder.replace(if kept {
            folder.clone()
        } else {
            EntryPath::root()
        });
        self.described(&path, modifiable, refused);
        self.shown();
    }

    /// Says what the session holds.
    fn described(&self, path: &Path, modifiable: bool, refused: u32) {
        let imp = self.imp();
        let title = path
            .file_name()
            .map_or_default(|name| name.to_string_lossy().into_owned());
        imp.title.replace(title);
        imp.loaded.set(true);
        imp.modifiable.set(modifiable);
        imp.refused.set(refused);
        self.notify_title();
        self.notify_loaded();
        self.notify_modifiable();
        self.notify_refused();
        let root = Item::new(&EntryPath::root(), true, 0, None);
        root.set_name(self.title());
        imp.roots.remove_all();
        imp.roots.append(&root);
    }

    /// Fills the list with what is shown now: the folder, every file, or
    /// the files the search finds.
    fn shown(&self) {
        let imp = self.imp();
        let folder = self.folder();
        let rows: Vec<Item> = self.archive().map_or_default(|archive| {
            let listing = &archive.listing;
            let query = self.query();
            let items = if !query.is_empty() {
                listing
                    .files()
                    .into_iter()
                    .filter(|item| naming::matches(&item.path.file_name(), &query))
                    .collect()
            } else if self.all_files() {
                listing.files()
            } else {
                listing.children(&folder)
            };
            items.iter().map(|item| row(listing, item)).collect()
        });
        imp.items.splice(0, imp.items.n_items(), &rows);
        imp.location.replace(format!("/{folder}"));
        imp.can_go_back.set(!imp.back.borrow().is_empty());
        imp.can_go_forward.set(!imp.forward.borrow().is_empty());
        imp.can_go_up.set(!folder.is_root());
        self.notify_location();
        self.notify_can_go_back();
        self.notify_can_go_forward();
        self.notify_can_go_up();
    }

    /// Shows `folder`, remembering the one left to go back to; nothing
    /// where the archive has no such folder.
    pub fn go_to(&self, folder: &EntryPath) {
        let known = self
            .archive()
            .is_some_and(|archive| archive.listing.is_folder(folder));
        if !known || *folder == self.folder() {
            return;
        }
        let imp = self.imp();
        imp.back.borrow_mut().push(self.folder());
        imp.forward.borrow_mut().clear();
        imp.folder.replace(folder.clone());
        self.shown();
    }

    /// Goes back to the folder before.
    pub fn go_back(&self) {
        let imp = self.imp();
        let Some(previous) = imp.back.borrow_mut().pop() else {
            return;
        };
        imp.forward.borrow_mut().push(self.folder());
        imp.folder.replace(previous);
        self.shown();
    }

    /// Goes forward again.
    pub fn go_forward(&self) {
        let imp = self.imp();
        let Some(next) = imp.forward.borrow_mut().pop() else {
            return;
        };
        imp.back.borrow_mut().push(self.folder());
        imp.folder.replace(next);
        self.shown();
    }

    /// Goes to the parent folder.
    pub fn go_up(&self) {
        self.go_to(&self.folder().parent());
    }

    /// Goes to the archive's top.
    pub fn go_home(&self) {
        self.go_to(&EntryPath::root());
    }

    /// Shows the folder a location names, written as the location bar
    /// writes one: `/docs/`, `docs`. Whether the archive has it.
    #[must_use]
    pub fn go_to_location(&self, location: &str) -> bool {
        let folder = match EntryPath::read(location.as_bytes(), &Limits::default()) {
            Ok(folder) => folder,
            Err(Refusal::Empty) => EntryPath::root(),
            Err(_) => return false,
        };
        let known = self
            .archive()
            .is_some_and(|archive| archive.listing.is_folder(&folder));
        if known {
            self.go_to(&folder);
        }
        known
    }

    /// The archive's positions of what `paths` name, folders with all they
    /// hold.
    #[must_use]
    pub fn positions(&self, paths: &[EntryPath]) -> Vec<usize> {
        self.archive()
            .map_or_default(|archive| archive.listing.contents(paths))
    }

    /// The subfolders of `folder`, as rows of the sidebar.
    #[must_use]
    pub fn subfolders(&self, folder: &EntryPath) -> Vec<Item> {
        self.archive().map_or_default(|archive| {
            archive
                .listing
                .subfolders(folder)
                .iter()
                .filter_map(|path| archive.listing.item(path))
                .map(|item| row(&archive.listing, &item))
                .collect()
        })
    }
}

/// The row of one of the listing's items.
fn row(listing: &Listing, item: &atomos_archive_manager_model::listing::Item) -> Item {
    let time = item
        .entry
        .and_then(|index| listing.entries().get(index))
        .and_then(|entry| entry.modified)
        .and_then(|modified| modified.unix(&Local));
    Item::new(
        &item.path,
        item.folder,
        listing.size(item).unwrap_or(0),
        time,
    )
}

/// What `look` finds, looked up off the main thread, where a file system
/// may block (the rulebook, R12.4); nothing where it panicked, which the
/// journal says (R12.2).
pub async fn probe<T: Send + 'static>(look: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    gio::spawn_blocking(look)
        .await
        .inspect_err(|_| {
            atomos_desktop_kit::journal::failed(
                atomos_journal::Priority::Warning,
                "a look at the file system failed",
                &Failure::Panicked,
            );
        })
        .ok()
}

/// What `work` does to the file system, done off the main thread (the
/// rulebook, R12.4); a panic of it as an error of its own.
///
/// # Errors
///
/// What `work` returns, or an error saying it panicked.
pub async fn probe_io<T: Send + 'static>(
    work: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> std::io::Result<T> {
    gio::spawn_blocking(work)
        .await
        .unwrap_or_else(|_| Err(std::io::Error::other(UNPROBED)))
}

/// What a probe that panicked is said as.
const UNPROBED: &str = "the file system's work panicked";

#[cfg(test)]
mod tests {
    use super::{UNPROBED, probe, probe_io};

    #[test]
    fn a_panic_of_work_on_the_file_system_is_an_error() {
        let done = glib::MainContext::new()
            .block_on(probe_io(|| -> std::io::Result<()> { panic!("on purpose") }));
        assert!(done.is_err_and(|error| atomos_journal::said(&error) == UNPROBED));
    }

    #[test]
    fn a_panic_of_a_look_at_the_file_system_finds_nothing() {
        let found = glib::MainContext::new().block_on(probe(|| -> bool { panic!("on purpose") }));
        assert_eq!(found, None);
    }
}

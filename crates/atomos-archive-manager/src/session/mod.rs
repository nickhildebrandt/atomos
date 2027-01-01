// SPDX-License-Identifier: GPL-3.0-or-later

//! The archive a window shows, as a `ViewModel` (the rulebook, R4): the
//! archive opened, the folder shown, the way back and forward, the rows of
//! the list, and the work running on it -- File Roller 44.8's `FrWindow`
//! state and `FrArchive`'s asynchronous operations, `src/fr-window.c` and
//! `src/fr-archive.c`.
//!
//! Every operation of the engine runs off the main thread
//! ([`gio::spawn_blocking`]) with a [`Control`], as one of the kit's
//! [`Operation`]s: the operations indicator shows it and its progress, read
//! from the control while it runs, and its Cancel cancels the control;
//! nothing blocks the window (the porting specification, F39; the
//! rulebook, R23.5). An operation that changes the archive opens it again
//! on the same thread, so that the list is the archive's as written.

mod imp;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use adw::subclass::prelude::*;
use atomos_archive::name::{Bounds, Form, Name, Refusal};
use atomos_archive_manager_model::control::{Control, Limits};
use atomos_archive_manager_model::error::Error;
use atomos_archive_manager_model::format::Format;
use atomos_archive_manager_model::listing::Listing;
use atomos_archive_manager_model::naming;
use atomos_archive_manager_model::reading::{self, Archive, Reader};
use atomos_desktop_kit::operations::{Operation, Operations, Scope};
use atomos_journal::message::archive_manager::ARCHIVE_MANAGER_OPERATION_FAILED;
use atomos_journal::message::desktop::APP_WORK_PANICKED;
use gio::prelude::*;

use crate::clock::Local;
use crate::item::{Item, Size};
use crate::messages::{self, translated};

/// How often the progress is read while an operation runs.
const PROGRESS: Duration = Duration::from_millis(100);

atomos_error::error! {
    /// Why an operation did not end.
    #[derive(Debug)]
    pub enum Failure {
        /// The engine said why.
        #[error(transparent)]
        Engine(#[from] Error),
        /// The operation's thread ended in a panic: a fault of the program.
        #[error("the operation's thread ended in a panic")]
        Panicked,
        /// The window closed before the work started or while it ran: its end
        /// is said by the operations indicator's notification, and the window
        /// shows nothing of it.
        #[error("the window closed while the operation ran")]
        Closed,
    }
}

/// What an operation does to an archive, as the journal says it: by its
/// kind alone, never the archive it does it to, whose name the title the
/// person reads holds (CONTRIBUTING §12d, "No entry holds a person's
/// content"; REQ-SEC-250).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Task {
    /// An archive opened and listed.
    Loading,
    /// Files extracted from it, or the files already at the destination
    /// looked for.
    Extracting,
    /// Files added to it.
    Adding,
    /// Entries deleted from it.
    Deleting,
    /// An entry renamed in it.
    Renaming,
    /// The archive saved anew under another name or type.
    Saving,
    /// Every entry of it read through.
    Testing,
    /// A new archive written with its first files.
    Creating,
}

impl Task {
    /// What the journal says failed, where the task failed with no window
    /// left to say it.
    #[must_use]
    pub const fn failed(self) -> &'static str {
        match self {
            Self::Loading => "an archive could not be loaded after its window closed",
            Self::Extracting => {
                "files could not be extracted from an archive after its window closed"
            }
            Self::Adding => "files could not be added to an archive after its window closed",
            Self::Deleting => {
                "entries could not be deleted from an archive after its window closed"
            }
            Self::Renaming => "an entry could not be renamed in an archive after its window closed",
            Self::Saving => "an archive could not be saved after its window closed",
            Self::Testing => "an archive could not be tested after its window closed",
            Self::Creating => "an archive could not be created after its window closed",
        }
    }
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

    /// The folders at the archive's top, hidden ones too: the sidebar's
    /// folders.
    #[must_use]
    pub fn folders(&self) -> gio::ListStore {
        self.imp().folders.clone()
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

    /// Whether the session shows the archive at `path`, opens it or starts
    /// it: the same file, however its path is written.
    #[must_use]
    pub fn holds(&self, path: &Path) -> bool {
        let canonical =
            |path: &Path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
        let wanted = canonical(path);
        let opening = self.imp().opening.borrow().clone();
        self.path()
            .into_iter()
            .chain(opening)
            .any(|held| canonical(&held) == wanted)
    }

    /// The reader the session's archives are opened by.
    #[must_use]
    pub fn reader(&self) -> Reader {
        self.imp().reader.borrow().clone()
    }

    /// Opens the session's archives by `reader` from now on.
    pub fn read_by(&self, reader: &Reader) {
        self.imp().reader.replace(reader.clone());
    }

    /// A new archive's file and format, while it waits for its files.
    #[must_use]
    pub fn pending(&self) -> Option<(PathBuf, Format)> {
        self.imp().pending.borrow().clone()
    }

    /// The folder shown.
    #[must_use]
    pub fn folder(&self) -> Name {
        self.imp().folder.borrow().clone()
    }

    /// Runs `work`, the `task` it does, off the main thread with a control
    /// of its own, as an operation titled `message` of the application's
    /// operations indicator, which shows its progress and whose Cancel
    /// cancels it. A failure once the window closed is the journal's, said
    /// by the task's kind, never by `message`, which names the archive.
    ///
    /// # Errors
    ///
    /// What `work` returns, [`Failure::Panicked`] where it panicked, or
    /// [`Failure::Closed`] where the window closed before it started or
    /// while it ran.
    pub async fn run<T: Send + 'static>(
        &self,
        scope: Scope,
        task: Task,
        message: &str,
        work: impl FnOnce(&Control) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Failure> {
        let imp = self.imp();
        // Work asked once the window closed -- a question answered as it
        // went -- never starts.
        if imp.closed.get() {
            return Err(Failure::Closed);
        }
        // Its partial files are recorded, so that a later start removes
        // what a killed process left.
        let control = Arc::new(Control::new().recorded_in(crate::application::register(
            &glib::user_cache_dir().join(messages::DOMAIN),
        )));
        imp.controls.borrow_mut().push((control.clone(), scope));
        imp.busy.set(true);
        self.notify_busy();
        // The kit's operation holds the application while the work runs,
        // so that it ends -- its temporary files removed -- before the
        // process does (the porting specification, F24).
        let operation = gio::Application::default()
            .and_then(|application| Operations::of(&application))
            .map(|operations| operations.start(message, scope));
        if let Some(operation) = &operation {
            // The operation's Cancel stops the work. The handler stays
            // with the operation once the work has ended: its Cancel is
            // gone then, and a control cancelled late is read by nobody.
            let control = control.clone();
            let _ = operation
                .cancellable()
                .connect_cancelled(move |_| control.cancel());
        }
        let watched = control.clone();
        let shown = operation.clone();
        let progress = glib::timeout_add_local(PROGRESS, move || {
            if let (Some(operation), Some((done, total))) = (&shown, watched.progress()) {
                operation.progress_in_bytes(done, total);
            }
            glib::ControlFlow::Continue
        });
        let worker = control.clone();
        let outcome = gio::spawn_blocking(move || work(&worker)).await;
        progress.remove();
        if let Some(operation) = &operation {
            ended(operation, &outcome);
        }
        let result = outcome
            .map_err(|_| Failure::Panicked)
            .and_then(|result| result.map_err(Failure::from));
        imp.controls
            .borrow_mut()
            .retain(|(running, _)| !Arc::ptr_eq(running, &control));
        imp.busy.set(!imp.controls.borrow().is_empty());
        self.notify_busy();
        if imp.closed.get() {
            // Nobody is left to read an alert: a failure is the journal's,
            // as the notification says it in words.
            if let Err(failure) = &result
                && !matches!(failure, Failure::Engine(Error::Cancelled))
            {
                atomos_journal::say(
                    atomos_journal::Priority::Warning,
                    &ARCHIVE_MANAGER_OPERATION_FAILED,
                    format_args!(
                        "{}: {}",
                        task.failed(),
                        atomos_desktop_kit::journal::said(failure)
                    ),
                );
            }
            return Err(Failure::Closed);
        }
        result
    }

    /// Ends the session as its window closes: the views' work is stopped,
    /// changes being written run on (the kit's [`Scope`]), and nothing
    /// starts after.
    pub fn close(&self) {
        let imp = self.imp();
        imp.closed.set(true);
        imp.controls
            .borrow()
            .iter()
            .filter(|(_, scope)| *scope == Scope::View)
            .for_each(|(control, _)| control.cancel());
    }

    /// Whether the session's window closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.imp().closed.get()
    }

    /// Opens the archive at `path` by the session's reader, saying
    /// `message` while it reads it, and shows `folder` of it where it has
    /// one.
    ///
    /// # Errors
    ///
    /// The engine's, where the archive cannot be read.
    pub async fn open(
        &self,
        path: &Path,
        message: &str,
        folder: &Name,
    ) -> Result<Arc<Archive>, Failure> {
        let path = path.to_owned();
        let reader = self.reader();
        self.imp().opening.replace(Some(path.clone()));
        let opened = self
            .run(Scope::View, Task::Loading, message, move |control| {
                reading::open(&reader, &path, &Limits::default(), control)
            })
            .await;
        self.imp().opening.replace(None);
        let archive = Arc::new(opened?);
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
        imp.folder.replace(Name::root());
        self.described(path, format.is_modifiable(), 0);
        self.shown();
    }

    /// Shows `archive`, at `folder` where it still has it, at its top
    /// otherwise.
    pub fn show(&self, archive: impl Into<Arc<Archive>>, folder: &Name) {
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
        imp.folder
            .replace(if kept { folder.clone() } else { Name::root() });
        self.described(&path, modifiable, refused);
        self.shown();
    }

    /// Shows `archive` as a write left it, in the folder shown now: the
    /// person may have gone on to another while the write ran.
    pub fn rewritten(&self, archive: impl Into<Arc<Archive>>) {
        self.show(archive, &self.folder());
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
        self.rooted();
    }

    /// Makes the sidebar's rows anew: the archive, and the folders at its
    /// top.
    fn rooted(&self) {
        let imp = self.imp();
        let root = Item::new(&Name::root(), Size::Folder(0), None);
        root.set_name(self.title());
        imp.roots.splice(0, imp.roots.n_items(), &[root]);
        let folders: Vec<Item> = self.archive().map_or_default(|archive| {
            archive
                .listing
                .subfolders(&Name::root())
                .iter()
                .filter_map(|path| archive.listing.item(path))
                .map(|item| row(&archive.listing, &item))
                .collect()
        });
        imp.folders.splice(0, imp.folders.n_items(), &folders);
    }

    /// Fills the list with what is shown now: the folder, every file, or
    /// the files the search finds in the folder and below it -- each
    /// without what is hidden below the folder, unless hidden files are
    /// shown.
    fn shown(&self) {
        let imp = self.imp();
        let folder = self.folder();
        let query = self.query();
        let searched = !query.is_empty();
        // Every file is listed from the archive's top, and searched there.
        let top = if self.all_files() {
            Name::root()
        } else {
            folder.clone()
        };
        let hidden = self.show_hidden();
        let rows: Vec<Item> = self.archive().map_or_default(|archive| {
            let listing = &archive.listing;
            let items = if searched {
                listing
                    .files()
                    .into_iter()
                    .filter(|item| {
                        item.path.starts_with(&top)
                            && naming::matches(&item.path.file_name(), &query)
                    })
                    .collect()
            } else if self.all_files() {
                listing.files()
            } else {
                listing.children(&folder)
            };
            items
                .iter()
                .filter(|item| hidden || !is_hidden(&item.path, &top))
                .map(|item| row(listing, item))
                .collect()
        });
        imp.items.splice(0, imp.items.n_items(), &rows);
        imp.location.replace(format!("/{top}"));
        // Every file's list shows no folder to move from.
        let folders = !self.all_files();
        imp.can_go_back
            .set(folders && !imp.back.borrow().is_empty());
        imp.can_go_forward
            .set(folders && !imp.forward.borrow().is_empty());
        imp.can_go_up.set(folders && !folder.is_root());
        self.notify_location();
        self.notify_can_go_back();
        self.notify_can_go_forward();
        self.notify_can_go_up();
    }

    /// Shows `folder`, remembering the one left to go back to; nothing
    /// where the archive has no such folder.
    pub fn go_to(&self, folder: &Name) {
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
        self.go_to(&Name::root());
    }

    /// Shows the folder a location names, written as the location bar
    /// writes one: `/docs/`, `docs`. Whether the archive has it.
    #[must_use]
    pub fn go_to_location(&self, location: &str) -> bool {
        let folder = match Name::read(location.as_bytes(), Form::Normalised, Bounds::default()) {
            Ok(folder) => folder,
            Err(Refusal::Empty) => Name::root(),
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
    pub fn positions(&self, paths: &[Name]) -> Vec<usize> {
        self.archive()
            // A control nobody cancels: the listing's only refusal is a
            // cancel, so there is no error to lose.
            .and_then(|archive| archive.listing.contents(paths, &Control::new()).ok())
            .unwrap_or_default()
    }
}

/// Ends `operation` as the work ended: done, stopped, or failed with the
/// failure in words, which the indicator and, with no window shown, the
/// notification say.
fn ended<T>(
    operation: &Operation,
    outcome: &Result<Result<T, Error>, Box<dyn std::any::Any + Send>>,
) {
    match outcome {
        Ok(Ok(_)) => operation.finish(),
        Ok(Err(Error::Cancelled)) => operation.cancelled(),
        Ok(Err(error)) => operation.fail(&messages::failure(error)),
        Err(_) => operation.fail(&translated(messages::OPERATION_FAILED)),
    }
}

/// Whether `path` is hidden below `top`: one of its names under `top`
/// starts with a dot, as a hidden file's does on the systems archives
/// come from. A folder entered is shown, hidden or not.
fn is_hidden(path: &Name, top: &Name) -> bool {
    path.below(top)
        .is_some_and(|below| below.components().any(|name| name.first() == Some(&b'.')))
}

/// The row of one of the listing's items.
fn row(listing: &Listing, item: &atomos_archive_manager_model::listing::Item) -> Item {
    let time = item
        .entry
        .and_then(|index| listing.entries().get(index))
        .and_then(|entry| entry.modified)
        .and_then(|modified| modified.unix(&Local));
    let size = if item.folder {
        Size::Folder(u64::try_from(listing.held(&item.path)).unwrap_or(u64::MAX))
    } else {
        Size::File(listing.size(item))
    };
    Item::new(&item.path, size, time)
}

/// What `look` finds, looked up off the main thread, where a file system
/// may block (the rulebook, R12.4); nothing where it panicked, which the
/// journal says (R12.2).
pub async fn probe<T: Send + 'static>(look: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    gio::spawn_blocking(look)
        .await
        .inspect_err(|_| {
            atomos_journal::say(
                atomos_journal::Priority::Error,
                &APP_WORK_PANICKED,
                format_args!(
                    "a look at the file system failed: {}",
                    atomos_desktop_kit::journal::said(&Failure::Panicked)
                ),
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
    work: impl FnOnce() -> Result<T, std::io::Error> + Send + 'static,
) -> Result<T, std::io::Error> {
    gio::spawn_blocking(work)
        .await
        .unwrap_or_else(|_| Err(std::io::Error::other(UNPROBED)))
}

/// What a probe that panicked is said as.
const UNPROBED: &str = "the file system's work panicked";

#[cfg(test)]
mod tests {
    use atomos_desktop_kit::operations::Scope;

    use super::{Session, Task, UNPROBED, probe, probe_io};

    /// Verifies: REQ-SEC-250. Technique: partition -- every kind of task an
    /// operation does, each of which the person's title fills with the
    /// archive's name. Oracle: the journal's content rule (CONTRIBUTING
    /// §12d): what the journal says failed is exactly the task's kind,
    /// which no archive's name fills.
    #[test]
    fn a_task_is_journaled_by_its_kind_alone() {
        let said = [
            (
                Task::Loading,
                "an archive could not be loaded after its window closed",
            ),
            (
                Task::Extracting,
                "files could not be extracted from an archive after its window closed",
            ),
            (
                Task::Adding,
                "files could not be added to an archive after its window closed",
            ),
            (
                Task::Deleting,
                "entries could not be deleted from an archive after its window closed",
            ),
            (
                Task::Renaming,
                "an entry could not be renamed in an archive after its window closed",
            ),
            (
                Task::Saving,
                "an archive could not be saved after its window closed",
            ),
            (
                Task::Testing,
                "an archive could not be tested after its window closed",
            ),
            (
                Task::Creating,
                "an archive could not be created after its window closed",
            ),
        ];
        for (task, text) in said {
            assert_eq!(task.failed(), text, "{task:?}");
        }
    }

    #[test]
    fn a_panic_of_work_on_the_file_system_is_an_error() {
        let done = glib::MainContext::new()
            .block_on(probe_io(|| -> std::io::Result<()> { panic!("on purpose") }));
        assert!(done.is_err_and(|error| atomos_error::said(&error) == UNPROBED));
    }

    /// A session outside an app the kit made runs its work all the same,
    /// with no operation to show it; what is hidden is chosen before an
    /// archive is read.
    #[test]
    fn work_outside_a_kit_app_runs_unshown() {
        assert!(gio::Application::default().is_none(), "a kit app");
        let session = Session::default();
        session.set_show_hidden(true);
        assert!(session.show_hidden());
        let ran = glib::MainContext::new().block_on(session.run(
            Scope::View,
            Task::Testing,
            "Counting",
            |_| Ok(5),
        ));
        assert_eq!(ran.ok(), Some(5));
        assert!(!session.busy());
    }

    #[test]
    fn a_panic_of_a_look_at_the_file_system_finds_nothing() {
        let found = glib::MainContext::new().block_on(probe(|| -> bool { panic!("on purpose") }));
        assert_eq!(found, None);
    }
}

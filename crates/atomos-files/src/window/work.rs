// SPDX-License-Identifier: GPL-3.0-or-later

//! What the window does to files: copy, cut and paste, move to the trash
//! and restore, rename and a new folder, star, undo and redo (GNOME Files
//! 52.alpha's `src/nautilus-files-view.c` and
//! `src/nautilus-file-operations.c`). Each is an operation of the kit's
//! (the rulebook, R23.5; decision 0140), run off the main thread by the
//! model, shown in the operations indicator past a second, cancellable
//! there, and run to its end when the window closes; what it did is kept
//! in the application's history, so that it can be undone.

use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use adw::prelude::*;
use atomos_backup_moment::keeping::{Keeping, LOCAL_KEEP_DAYS};
use atomos_desktop_kit::label::{self, Label};
use atomos_desktop_kit::operations::{Operation, Operations, Scope};
use atomos_desktop_kit::worker;
use atomos_files_model::conflict::{self, Appendix};
use atomos_files_model::location::Location;
use atomos_files_model::messages::Text;
use atomos_files_model::operation::{self, Bounds, Outcome, Placed, Progress, Stopped, Subject};
use atomos_files_model::starred::Starred;
use atomos_files_model::trash::Trash;
use atomos_files_model::undo::{self, Kept, Record};
use atomos_files_model::versions::{self, Remains, Unreplaced};
use atomos_journal::Priority;
use atomos_journal::message::files::FILES_STARS_NOT_MOVED;

use super::Window;
use crate::browser::starred_file;
use crate::item::Item;
use crate::messages::{self, counted, filled, said, translated};
use crate::slot::Slot;

/// The response of a question that declines.
const CANCEL: &str = "cancel";

/// The response of a question that agrees.
const AGREED: &str = "agreed";

/// How often an operation's progress is said at most.
const PROGRESS_EVERY: Duration = Duration::from_millis(100);

/// The MIME type that says a clipboard's files were cut, not copied, as
/// GNOME Files writes it beside the file list.
const CUT_FILES: &str = "x-special/gnome-copied-files";

impl Window {
    /// The tab shown, held weakly by work it asks for: what the work did is
    /// selected there, or read again, where the tab is still open, also
    /// after another tab was selected or the tab moved to another window.
    pub(crate) fn asking(&self) -> glib::WeakRef<Slot> {
        let asking = glib::WeakRef::new();
        asking.set(self.slot().as_ref());
        asking
    }

    /// Puts the selection on the clipboard, `cut` or copied.
    pub(super) fn clip(&self, cut: bool) {
        let paths = self.selected_paths();
        let files: Vec<gio::File> = paths.iter().map(gio::File::for_path).collect();
        let list = gtk::gdk::FileList::from_array(&files);
        let mut special = String::from(if cut { "cut" } else { "copy" });
        for file in &files {
            special.push('\n');
            special.push_str(&file.uri());
        }
        let provider = gtk::gdk::ContentProvider::new_union(&[
            gtk::gdk::ContentProvider::for_value(&list.to_value()),
            gtk::gdk::ContentProvider::for_bytes(
                CUT_FILES,
                &glib::Bytes::from_owned(special.into_bytes()),
            ),
        ]);
        // A clipboard of the window's display never refuses its own
        // provider.
        let _ = self.clipboard().set_content(Some(&provider));
    }

    /// Pastes the clipboard's files into `folder`, the one the tab shown
    /// takes them in ([`crate::browser::Browser::takes_files`]): moved
    /// where they were cut, copied otherwise.
    pub(super) fn paste(&self, folder: PathBuf) {
        let clipboard = self.clipboard();
        // The tab pasted in, taken before the clipboard is read: the
        // person may show another while it is.
        let asking = self.asking();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = window)]
            self,
            async move {
                let cut = cut_marked(&clipboard).await;
                // A clipboard without files pastes nothing.
                let Ok(value) = clipboard
                    .read_value_future(gtk::gdk::FileList::static_type(), glib::Priority::DEFAULT)
                    .await
                else {
                    return;
                };
                let sources: Vec<PathBuf> =
                    value.get::<gtk::gdk::FileList>().map_or_default(|list| {
                        list.files().iter().filter_map(gio::File::path).collect()
                    });
                if !sources.is_empty() {
                    window.transfer(sources, folder, cut, asking);
                }
            }
        ));
    }

    /// Copies or moves `sources` into `destination`, as an operation, for
    /// the tab `asking`, whose selection shows what arrived.
    pub(crate) fn transfer(
        &self,
        sources: Vec<PathBuf>,
        destination: PathBuf,
        cut: bool,
        asking: glib::WeakRef<Slot>,
    ) {
        let target = display_name(&destination);
        let title = match sources.as_slice() {
            [one] => filled(
                if cut {
                    messages::MOVING
                } else {
                    messages::COPYING
                },
                &[&display_name(one), &target],
            ),
            many => counted(
                if cut {
                    messages::MOVING_COUNTED
                } else {
                    messages::COPYING_COUNTED
                },
                count(many.len()),
                &[&target],
            ),
        };
        let history = self.history();
        self.run(
            &title,
            Scope::Write,
            Outcome::default(),
            move |cancel, progress| {
                let first = translated(conflict::COPY);
                let nth = translated(conflict::NTH_COPY);
                let appendix = Appendix {
                    first: &first,
                    nth: &nth,
                };
                let (result, kind) = if cut {
                    let moved = operation::move_to(
                        &sources,
                        &destination,
                        &Bounds::DEFAULT,
                        cancel,
                        progress,
                    );
                    (moved, operation::Operation::Move)
                } else {
                    let copied = operation::copy(
                        &sources,
                        &destination,
                        &appendix,
                        &Bounds::DEFAULT,
                        cancel,
                        progress,
                    );
                    (copied, operation::Operation::Copy)
                };
                if cut {
                    let placed = result.as_ref().map_or_else(
                        |stopped| stopped.outcome.placed.as_slice(),
                        |outcome| outcome.placed.as_slice(),
                    );
                    stars_moved(placed);
                }
                match result {
                    Ok(outcome) => Finished::whole(outcome),
                    Err(Stopped { outcome, error }) => {
                        let item = sources
                            .first()
                            .map_or_default(|source| display_name(source));
                        let subject = Subject {
                            item: &item,
                            name: &item,
                            folder: &target,
                        };
                        Finished::short(outcome, operation_failure(&error, kind, &subject))
                    }
                }
            },
            move |_, outcome| {
                if outcome.placed.is_empty() {
                    return;
                }
                let placed: Vec<PathBuf> = outcome
                    .placed
                    .iter()
                    .map(|placed| placed.to.clone())
                    .collect();
                history.record(if cut {
                    Record::Moved(outcome.placed)
                } else {
                    Record::Copied(outcome.placed)
                });
                if let Some(slot) = asking.upgrade() {
                    slot.select_paths(&placed);
                }
            },
        );
    }

    /// Moves the selection to the trash, said in a toast with Undo.
    pub(super) fn trash(&self) {
        let items = self.selected();
        let paths: Vec<PathBuf> = items.iter().map(Item::path).collect();
        let title = match items.as_slice() {
            [one] => filled(messages::TRASHING, &[&one.name()]),
            many => counted(messages::TRASHING_COUNTED, count(many.len()), &[]),
        };
        let history = self.history();
        let trash = Trash::home(&glib::user_data_dir());
        self.run(
            &title,
            Scope::Write,
            Vec::new(),
            move |cancel, progress| {
                let now = civil_now();
                let total = paths.len();
                let mut trashed = Vec::with_capacity(total);
                for path in &paths {
                    // Ordering: Relaxed -- a cancel flag that is only polled and publishes no data:
                    // on seeing it the work only returns what it did.
                    if cancel.load(Ordering::Relaxed) {
                        return Finished::short(trashed, String::new());
                    }
                    match trash.put(path, &now) {
                        Ok(put) => trashed.push(put),
                        Err(error) => return Finished::short(trashed, said(&error.text())),
                    }
                    progress(&Progress {
                        bytes: 0,
                        total_bytes: 0,
                        items: trashed.len(),
                        total_items: total,
                    });
                }
                Finished::whole(trashed)
            },
            move |window, trashed| {
                let toast = match trashed.as_slice() {
                    [] => return,
                    [one] => filled(messages::MOVED_TO_TRASH, &[&display_name(&one.original)]),
                    many => counted(messages::MOVED_TO_TRASH_COUNTED, count(many.len()), &[]),
                };
                history.record(Record::Trashed(trashed));
                if let Some(window) = window {
                    window.toast(&toast, Some((messages::UNDO, "win.undo")));
                }
            },
        );
    }

    /// Restores the selection of the trash to where it was.
    pub(super) fn restore(&self) {
        let paths = self.selected_paths();
        let trash = Trash::home(&glib::user_data_dir());
        let title = match paths.as_slice() {
            [one] => filled(messages::RESTORING, &[&display_name(one)]),
            many => counted(messages::RESTORING_COUNTED, count(many.len()), &[]),
        };
        let asking = self.asking();
        self.run(
            &title,
            Scope::Write,
            Vec::new(),
            move |cancel, _| {
                let contents = match trash.list(crate::browser::TRASH_ITEMS) {
                    Ok(contents) => contents,
                    Err(error) => return Finished::short(Vec::new(), said(&error.text())),
                };
                let mut restored = Vec::new();
                for entry in contents
                    .entries
                    .iter()
                    .filter(|entry| paths.contains(&entry.file))
                {
                    // Ordering: Relaxed -- a cancel flag that is only polled and publishes no data:
                    // on seeing it the work only returns what it did.
                    if cancel.load(Ordering::Relaxed) {
                        return Finished::short(restored, String::new());
                    }
                    match trash.restore_entry(entry) {
                        Ok(path) => restored.push(path),
                        Err(error) => return Finished::short(restored, said(&error.text())),
                    }
                }
                Finished::whole(restored)
            },
            move |_, _| reread(&asking),
        );
    }

    /// Saves copies of `kept` -- a version, or what a folder's version
    /// holds -- kept at `moment`, seconds of the Unix clock, into `folder`,
    /// as an operation (roadmap M22.23): each under its own name where that
    /// is free, otherwise named by the moment it was kept at, and undone as
    /// a copy is.
    pub(crate) fn save_copies(&self, kept: Vec<PathBuf>, folder: PathBuf, moment: i64) {
        let when = crate::format::kept(moment);
        let title = match kept.as_slice() {
            [one] => filled(messages::SAVING_COPY, &[&display_name(one), &when]),
            many => counted(messages::SAVING_COPIES, count(many.len()), &[&when]),
        };
        let stamp = crate::format::stamp(moment);
        let history = self.history();
        let asking = self.asking();
        self.run(
            &title,
            Scope::Write,
            Outcome::default(),
            move |cancel, progress| match versions::save_copies(
                &kept,
                &folder,
                &stamp,
                &Bounds::DEFAULT,
                cancel,
                progress,
            ) {
                Ok(outcome) => Finished::whole(outcome),
                Err(Stopped { outcome, error }) => {
                    let item = kept.first().map_or_default(|source| display_name(source));
                    let target = display_name(&folder);
                    let subject = Subject {
                        item: &item,
                        name: &item,
                        folder: &target,
                    };
                    let why = operation_failure(&error, operation::Operation::Copy, &subject);
                    Finished::short(outcome, why)
                }
            },
            move |_, outcome| {
                if outcome.placed.is_empty() {
                    return;
                }
                let placed: Vec<PathBuf> = outcome
                    .placed
                    .iter()
                    .map(|placed| placed.to.clone())
                    .collect();
                history.record(Record::Copied(outcome.placed));
                // In a window closed meanwhile there is nothing to select.
                asking.upgrade().inspect(|slot| slot.select_paths(&placed));
            },
        );
    }

    /// Puts the file at `present` in the trash and the earlier version at
    /// `version`, kept at `moment`, in its place, as an operation (roadmap
    /// M22.23): the file now is kept in the trash first, and one undo
    /// gives it back, the version's copy to the trash in its stead
    /// ([`Record::Restored`]).
    pub(crate) fn replace_with(&self, version: PathBuf, present: PathBuf, moment: i64) {
        let title = filled(
            messages::RESTORING_VERSION,
            &[&display_name(&present), &crate::format::kept(moment)],
        );
        let history = self.history();
        let asking = self.asking();
        let trash = Trash::home(&glib::user_data_dir());
        self.run(
            &title,
            Scope::Write,
            (None, Outcome::default()),
            move |cancel, progress| {
                let first = translated(conflict::COPY);
                let nth = translated(conflict::NTH_COPY);
                let appendix = Appendix {
                    first: &first,
                    nth: &nth,
                };
                let replaced = versions::replace(
                    &version,
                    &present,
                    &trash,
                    &civil_now(),
                    &appendix,
                    &Bounds::DEFAULT,
                    cancel,
                    progress,
                );
                match replaced {
                    Ok(replaced) => Finished::whole((Some(replaced.trashed), replaced.copied)),
                    Err(Unreplaced::Trash(error)) => {
                        Finished::short((None, Outcome::default()), said(&error.text()))
                    }
                    Err(Unreplaced::Copy { trashed, stopped }) => {
                        let item = display_name(&version);
                        let folder = present.parent().map_or_default(display_name);
                        let subject = Subject {
                            item: &item,
                            name: &item,
                            folder: &folder,
                        };
                        let why =
                            operation_failure(&stopped.error, operation::Operation::Copy, &subject);
                        Finished::short((Some(trashed), stopped.outcome), why)
                    }
                }
            },
            move |_, (trashed, copied)| {
                let placed: Vec<PathBuf> = copied
                    .placed
                    .iter()
                    .map(|placed| placed.to.clone())
                    .collect();
                match (trashed, placed.as_slice()) {
                    // Whole: one record, undone in one step (decision 0362
                    // point 4, as amended 2026-12-28).
                    (Some(back), [place]) => history.record(Record::Restored {
                        place: place.clone(),
                        back: Box::new(back),
                    }),
                    // Stopped part way: what was done, each undone as its
                    // own; a record of nothing is none.
                    (trashed, _) => {
                        history.record(Record::Trashed(trashed.into_iter().collect()));
                        history.record(Record::Copied(copied.placed));
                    }
                }
                asking.upgrade().inspect(|slot| slot.select_paths(&placed));
            },
        );
    }

    /// Deletes the selection of the trash for good, once the person agrees.
    pub(super) fn delete(&self) {
        let paths = self.selected_paths();
        let names: Vec<String> = self.selected().iter().map(Item::name).collect();
        let heading = match names.as_slice() {
            [one] => filled(messages::PERMANENTLY_DELETE, &[one]),
            many => counted(messages::PERMANENTLY_DELETE_COUNTED, count(many.len()), &[]),
        };
        let title = match names.as_slice() {
            [one] => filled(messages::DELETING, &[one]),
            many => counted(messages::DELETING_COUNTED, count(many.len()), &[]),
        };
        let asking = self.asking();
        let originals = paths.clone();
        let then = move |window: &Self| {
            let trash = Trash::home(&glib::user_data_dir());
            window.run(
                &title,
                Scope::Write,
                (),
                move |cancel, _| {
                    let contents = match trash.list(crate::browser::TRASH_ITEMS) {
                        Ok(contents) => contents,
                        Err(error) => return Finished::short((), said(&error.text())),
                    };
                    for entry in contents
                        .entries
                        .iter()
                        .filter(|entry| paths.contains(&entry.file))
                    {
                        // Ordering: Relaxed -- a cancel flag that is only polled and publishes no
                        // data: on seeing it the work only returns what it did.
                        if cancel.load(Ordering::Relaxed) {
                            return Finished::short((), String::new());
                        }
                        if let Err(error) = trash.delete(entry) {
                            return Finished::short((), said(&error.text()));
                        }
                    }
                    Finished::whole(())
                },
                move |_, ()| reread(&asking),
            );
        };
        // Where the items were, as the trash says it, and where they lie in
        // it: a snapshot taken before an item went to the trash keeps it at
        // its old place, one taken after in the trash.
        let trash = Trash::home(&glib::user_data_dir());
        self.deletion_confirmed(
            heading,
            move || {
                let entries = trash
                    .list(crate::browser::TRASH_ITEMS)
                    .map_or_default(|contents| contents.entries);
                originals
                    .into_iter()
                    .map(|file| {
                        let mut places: Vec<PathBuf> = entries
                            .iter()
                            .filter(|entry| entry.file == file)
                            .filter_map(|entry| entry.original.clone())
                            .collect();
                        places.push(file.clone());
                        (file, places)
                    })
                    .collect()
            },
            then,
            || {},
        );
    }

    /// Asks the person whether to delete for good what `heading` names,
    /// saying under it whether their folders' versions still keep each of
    /// what `places` gives -- each item as it is now, and the places it
    /// was kept at, read off the main thread, as they read the snapshots
    /// -- as it is now or only as it was, and until when the backup keeps
    /// them; then as [`Self::confirmed`].
    fn deletion_confirmed(
        &self,
        heading: String,
        places: impl FnOnce() -> Vec<(PathBuf, Vec<PathBuf>)> + Send + 'static,
        then: impl FnOnce(&Self) + 'static,
        otherwise: impl FnOnce() + 'static,
    ) {
        let table = self.mount_table();
        let backup = self.backup();
        let uid = atomos_syscall::process::getuid().as_raw();
        // Held weakly, and declined where the window is gone by the time
        // the snapshots are read: an undo asked of is given back to the
        // history so.
        let asking = self.downgrade();
        glib::spawn_future_local(async move {
            let read = gio::spawn_blocking(move || {
                let mounts = atomos_mounts::table_at(&table).ok()?;
                Some(
                    places()
                        .iter()
                        .map(|(item, places)| held(item, places, uid, &mounts, &backup))
                        .collect::<Vec<Held>>(),
                )
            })
            .await;
            // A mount table that cannot be read, or work that panicked
            // (R12.2), says so rather than a guess.
            let body = match read {
                Ok(Some(held)) => lost(&held),
                Ok(None) | Err(_) => translated(messages::VERSIONS_UNREAD),
            };
            // A window closed is destroyed and hidden, though something may
            // still hold it: a question shown for it would never be answered.
            match asking.upgrade().filter(WidgetExt::is_visible) {
                Some(window) => {
                    window.confirmed(&heading, &body, messages::DELETE, then, otherwise);
                }
                None => otherwise(),
            }
        });
    }

    /// Empties the trash, once the person agrees; what was put in it can
    /// no longer be undone.
    pub(super) fn empty_trash(&self) {
        let heading = translated(messages::EMPTY_TRASH_HEADING);
        let asking = self.asking();
        let then = move |window: &Self| {
            let trash = Trash::home(&glib::user_data_dir());
            let history = window.history();
            // What was put in the trash can no longer be undone once the
            // trash is empty; an emptying stopped short leaves it undoable.
            window.run(
                &translated(messages::EMPTYING_TRASH),
                Scope::Write,
                false,
                move |cancel, _| match trash.empty(cancel) {
                    Ok(_) => Finished::whole(true),
                    Err(error) => Finished::short(false, said(&error.text())),
                },
                move |_, emptied| {
                    if emptied {
                        history.trash_emptied();
                    }
                    reread(&asking);
                },
            );
        };
        self.confirmed(
            &heading,
            &translated(messages::EMPTY_TRASH_BODY),
            messages::EMPTY_TRASH_RESPONSE,
            then,
            || {},
        );
    }

    /// Asks the person whether to do what `heading` asks, which `body`
    /// says more of; `then` runs where they answer `response`, `otherwise`
    /// where they decline -- by Cancel, Escape or closing the question --,
    /// or where the window is closed with the question unanswered.
    fn confirmed(
        &self,
        heading: &str,
        body: &str,
        response: Label,
        then: impl FnOnce(&Self) + 'static,
        otherwise: impl FnOnce() + 'static,
    ) {
        let dialog = adw::AlertDialog::new(Some(heading), Some(body));
        label::add_responses(
            &dialog,
            &[(CANCEL, messages::CANCEL), (AGREED, response)],
            translated,
        );
        dialog.set_response_appearance(AGREED, adw::ResponseAppearance::Destructive);
        dialog.set_default_response(Some(AGREED));
        dialog.set_close_response(CANCEL);
        let answered = std::rc::Rc::new(std::cell::Cell::new(Some((then, otherwise))));
        let watching = std::rc::Rc::new(std::cell::Cell::new(None));
        let asking = self.downgrade();
        dialog.connect_response(
            None,
            glib::clone!(
                #[strong]
                answered,
                #[strong]
                watching,
                move |_, answer| {
                    let window = asking.upgrade();
                    if let (Some(window), Some(watch)) = (&window, watching.take()) {
                        window.disconnect(watch);
                    }
                    if let Some((then, otherwise)) = answered.take() {
                        match window {
                            Some(window) if answer == AGREED => then(&window),
                            _ => otherwise(),
                        }
                    }
                }
            ),
        );
        // A window destroyed with its question showing takes the question
        // with it, unanswered: declined so, as by Cancel.
        watching.set(Some(self.connect_destroy(move |_| {
            if let Some((_, otherwise)) = answered.take() {
                otherwise();
            }
        })));
        dialog.present(Some(self));
    }

    /// Renames the file at `path` to `name`, kept in the history.
    pub(crate) fn rename_to(&self, path: PathBuf, name: String) {
        let history = self.history();
        let asking = self.asking();
        let title = display_name(&path);
        self.run(
            &title.clone(),
            Scope::Write,
            None,
            move |_, _| {
                let folder = path.parent().map_or_default(display_name);
                let subject = Subject {
                    item: &title,
                    name: &name,
                    folder: &folder,
                };
                let finished = renamed(path.clone(), operation::rename(&path, &name), |error| {
                    operation_failure(error, operation::Operation::Rename, &subject)
                });
                if let Some(placed) = &finished.done {
                    stars_moved(std::slice::from_ref(placed));
                }
                finished
            },
            move |_, placed| {
                let Some(placed) = placed else {
                    return;
                };
                let to = placed.to.clone();
                history.record(Record::Renamed(placed));
                if let Some(slot) = asking.upgrade() {
                    slot.select_paths(&[to]);
                }
            },
        );
    }

    /// Makes the folder `name` in the folder shown, kept in the history.
    pub(crate) fn create_folder(&self, name: String) {
        let Some(parent) = self.browser().and_then(|browser| browser.folder()) else {
            return;
        };
        let history = self.history();
        let asking = self.asking();
        self.run(
            &name.clone(),
            Scope::Write,
            None,
            move |_, _| match operation::create_folder(&parent, &name) {
                Ok(made) => Finished::whole(Some(made)),
                Err(error) => {
                    let folder = display_name(&parent);
                    let subject = Subject {
                        item: &name,
                        name: &name,
                        folder: &folder,
                    };
                    Finished::short(
                        None,
                        operation_failure(&error, operation::Operation::CreateFolder, &subject),
                    )
                }
            },
            move |_, made| {
                let Some(made) = made else {
                    return;
                };
                history.record(Record::CreatedFolder(made.clone()));
                if let Some(slot) = asking.upgrade() {
                    slot.select_paths(&[made]);
                }
            },
        );
    }

    /// Stars or unstars the selection; unstarring in Starred says so in a
    /// toast.
    pub(super) fn star(&self, starred: bool) {
        let items = self.selected();
        let file = starred_file();
        let paths: Vec<PathBuf> = items.iter().map(Item::path).collect();
        let in_starred = self
            .browser()
            .is_some_and(|browser| browser.place() == Location::Starred);
        let asking = self.asking();
        let toast = match items.as_slice() {
            [one] => filled(messages::UNSTARRED, &[&one.name()]),
            many => counted(messages::UNSTARRED_COUNTED, count(many.len()), &[]),
        };
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = window)]
            self,
            async move {
                let saved = gio::spawn_blocking(move || {
                    Starred::change(&file, |kept| {
                        for path in paths {
                            if starred {
                                kept.star(&path);
                            } else {
                                kept.unstar(&path);
                            }
                        }
                    })
                })
                .await;
                match starring_failure(saved) {
                    None => {
                        for item in &items {
                            item.set_starred(starred);
                        }
                        super::actions::enabled(&window);
                        if in_starred && !starred {
                            window.toast(&toast, None);
                            reread(&asking);
                        }
                    }
                    Some(why) => window.toast(&why, None),
                }
            }
        ));
    }

    /// Undoes what was done last. What the undo deletes for good is asked
    /// first: a copy's copies, as upstream asks it, and a folder made that
    /// holds something when it is undone. An empty folder made is deleted
    /// unasked, off the main thread, in the one step that refuses a folder
    /// holding something: what is saved into it meanwhile is asked of.
    pub(super) fn undo(&self, record: Record) {
        match &record {
            Record::Copied(placed) => {
                let heading = match placed.as_slice() {
                    [one] => filled(messages::PERMANENTLY_DELETE, &[&display_name(&one.to)]),
                    many => counted(messages::PERMANENTLY_DELETE_COUNTED, count(many.len()), &[]),
                };
                let copies: Vec<PathBuf> = placed.iter().map(|placed| placed.to.clone()).collect();
                self.undo_asked(heading, copies, record);
            }
            _ => self.undoing(record, false),
        }
    }

    /// Asks `heading` before `record`, taken from the history, is undone,
    /// deleting for good `deleted`, what it deletes; declined, it stays to
    /// be undone.
    fn undo_asked(&self, heading: String, deleted: Vec<PathBuf>, record: Record) {
        let history = self.history();
        let declined = Kept {
            done: None,
            remaining: Some(record.clone()),
        };
        self.deletion_confirmed(
            heading,
            move || {
                deleted
                    .into_iter()
                    .map(|item| (item.clone(), vec![item]))
                    .collect()
            },
            move |window| window.undoing(record, true),
            move || history.undone(Err(declined)),
        );
    }

    /// Undoes `record`, taken from the history, where the person `agreed`
    /// to delete for good what it deletes. A folder made that holds
    /// something, undone unasked, is asked of; its window closed, it stays
    /// to be undone.
    fn undoing(&self, record: Record, agreed: bool) {
        let history = self.history();
        let title = labelled(&record, false);
        let trash = Trash::home(&glib::user_data_dir());
        self.run(
            &title,
            Scope::Write,
            Undone::Ended(Err(Kept::default())),
            move |cancel, progress| {
                undo_concluded(undo::undo(
                    &record,
                    &trash,
                    &civil_now(),
                    agreed,
                    cancel,
                    progress,
                ))
            },
            move |window, undone| match (window, undone) {
                (_, Undone::Ended(ended)) => history.undone(ended),
                (Some(window), Undone::NotEmpty(folder)) => window.undo_asked(
                    filled(messages::PERMANENTLY_DELETE, &[&display_name(&folder)]),
                    vec![folder.clone()],
                    Record::CreatedFolder(folder),
                ),
                (None, Undone::NotEmpty(folder)) => history.undone(Err(Kept {
                    done: None,
                    remaining: Some(Record::CreatedFolder(folder)),
                })),
            },
        );
    }

    /// Redoes what was undone last.
    pub(super) fn redo(&self, record: Record) {
        let history = self.history();
        let title = labelled(&record, true);
        let trash = Trash::home(&glib::user_data_dir());
        self.run(
            &title,
            Scope::Write,
            Err(Kept::default()),
            move |cancel, progress| {
                let first = translated(conflict::COPY);
                let nth = translated(conflict::NTH_COPY);
                let appendix = Appendix {
                    first: &first,
                    nth: &nth,
                };
                let now = civil_now();
                concluded(
                    undo::redo(&record, &trash, &now, &appendix, cancel, progress),
                    false,
                )
            },
            move |_, ended| history.redone(ended),
        );
    }

    /// Runs `work` off the main thread as an operation titled `title`, of
    /// `scope` -- [`Scope::Write`] for every run Files has, as each changes
    /// the disk; `done` is told what it did on the main thread, with the
    /// window where it is still open -- `nothing` where the work panicked.
    /// Why it stopped short is said in the indicator and a toast; a cancel only
    /// in the indicator.
    fn run<T, W, D>(&self, title: &str, scope: Scope, nothing: T, work: W, done: D)
    where
        T: Send + 'static,
        W: FnOnce(&AtomicBool, &mut dyn FnMut(&Progress)) -> Finished<T> + Send + 'static,
        D: FnOnce(Option<Window>, T) + 'static,
    {
        // A window of Files is shown by Files's application, which the kit
        // made with its operations.
        let _ = self
            .application()
            .as_ref()
            .and_then(Operations::of)
            .map(|operations| self.started(operations.start(title, scope), nothing, work, done));
    }

    /// Runs `work` as [`run`](Self::run) says, as the started `operation`.
    fn started<T, W, D>(&self, operation: Operation, nothing: T, work: W, done: D)
    where
        T: Send + 'static,
        W: FnOnce(&AtomicBool, &mut dyn FnMut(&Progress)) -> Finished<T> + Send + 'static,
        D: FnOnce(Option<Window>, T) + 'static,
    {
        let cancel = Arc::new(AtomicBool::new(false));
        // Ordering: Relaxed -- a cancel flag that publishes no data: the work that polls it
        // only stops, reading nothing written here before it.
        operation.cancellable().connect_cancelled(glib::clone!(
            #[strong]
            cancel,
            move |_| cancel.store(true, Ordering::Relaxed)
        ));
        let window = self.downgrade();
        let flag = Arc::clone(&cancel);
        glib::spawn_future_local(async move {
            // The progress reaches the operation on the main thread, which
            // this task holds until the work ends (R12.5).
            let answer = worker::run(
                Arc::clone(&cancel),
                move |progressed: &worker::Sender<f64>| {
                    let mut said = Instant::now();
                    let mut progress = |progress: &Progress| {
                        if said.elapsed() < PROGRESS_EVERY {
                            return;
                        }
                        said = Instant::now();
                        progressed.send(fraction(progress));
                    };
                    work(&flag, &mut progress)
                },
                |fraction| {
                    operation.progress(fraction);
                    ControlFlow::Continue(())
                },
            )
            .await;
            let finished = joined(answer, nothing);
            let window = window.upgrade();
            match &finished.failure {
                None => operation.finish(),
                // Ordering: Relaxed -- the flag publishes no data, and where the work saw it
                // set, its load happens before this one through the work's join, so this sees
                // it too.
                Some(_) if cancel.load(Ordering::Relaxed) => operation.cancelled(),
                Some(why) => {
                    operation.fail(why);
                    if let Some(window) = &window {
                        window.toast(why, None);
                    }
                }
            }
            done(window, finished.done);
        });
    }
}

/// Carries the stars of what moved, each from where it was to where it
/// is, and of the files below a folder moved
/// (`nautilus_tag_manager_update_moved_uris`). The move stands where the
/// list cannot be read or written; the journal says why.
pub(crate) fn stars_moved(placed: &[Placed]) {
    let carried = Starred::change(&starred_file(), |kept| {
        for moved in placed {
            kept.moved(&moved.from, &moved.to);
        }
    });
    if let Err(error) = carried {
        atomos_journal::say(
            Priority::Warning,
            &FILES_STARS_NOT_MOVED,
            format_args!(
                "the stars could not follow the files moved: {}",
                atomos_error::said(&error)
            ),
        );
    }
}

/// Reads the place of the tab `asking` again, where it is still open:
/// the tab the work was asked in.
fn reread(asking: &glib::WeakRef<Slot>) {
    if let Some(slot) = asking.upgrade() {
        slot.browser().reload();
    }
}

/// What an operation's work came to: what it did, which its end is told,
/// and why it stopped short, said, where it did.
#[derive(Debug)]
struct Finished<T> {
    /// What it did.
    done: T,
    /// Why it stopped short, in the person's words; empty for a cancel.
    failure: Option<String>,
}

impl<T> Finished<T> {
    /// Work done whole.
    const fn whole(done: T) -> Self {
        Self {
            done,
            failure: None,
        }
    }

    /// Work that stopped short after `done`, for the reason `why`.
    const fn short(done: T, why: String) -> Self {
        Self {
            done,
            failure: Some(why),
        }
    }
}

/// What an undo came to, for the window.
#[derive(Debug)]
enum Undone {
    /// It ended, as the history keeps it ([`concluded`]).
    Ended(Result<Record, Kept>),
    /// The folder made, undone unasked, holds something now: deleting it
    /// for good with everything in it is asked first.
    NotEmpty(PathBuf),
}

/// What work on GIO's pool came to, as `gio::spawn_blocking` answers it:
/// the work's own end, or `nothing` and a failure where it panicked
/// (R12.2).
fn joined<T>(
    answer: Result<Finished<T>, Box<dyn std::any::Any + Send>>,
    nothing: T,
) -> Finished<T> {
    answer.unwrap_or_else(|_| Finished::short(nothing, translated(messages::WORK_FAILED)))
}

/// Why starring failed, in the person's words; nothing where it was done.
fn starring_failure(
    answer: Result<Result<(), atomos_files_model::starred::Error>, Box<dyn std::any::Any + Send>>,
) -> Option<String> {
    match answer {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(said(&Text::with(
            atomos_files_model::messages::UNHANDLED_ERROR,
            &[&atomos_error::said(&error)],
        ))),
        Err(_) => Some(translated(messages::WORK_FAILED)),
    }
}

/// What the rename of `from` answered, as its work's end: the placement
/// wherever the name was given -- for the history, the stars and an undo
/// --, also where a sync after the name failed (a FAT stick that answers
/// `EIO`), its failure said in `failure`'s words; nothing placed where no
/// name was given.
fn renamed(
    from: PathBuf,
    answered: Result<operation::Given, operation::Error>,
    failure: impl FnOnce(&operation::Error) -> String,
) -> Finished<Option<Placed>> {
    match answered {
        Ok(given) => {
            let placed = Placed {
                from,
                to: given.path,
            };
            match given.unsynced {
                None => Finished::whole(Some(placed)),
                Some(error) => Finished::short(Some(placed), failure(&error)),
            }
        }
        Err(error) => Finished::short(None, failure(&error)),
    }
}

/// Why `error` stopped an operation of `kind` on `subject`, in the
/// person's words: what upstream says under its heading, where it says
/// more, or the heading (the indicator names the operation).
fn operation_failure(
    error: &operation::Error,
    kind: operation::Operation,
    subject: &Subject<'_>,
) -> String {
    let (heading, detail) = error.texts(kind, subject);
    match detail {
        Some(detail) => said(&detail),
        None => said(&heading),
    }
}

/// The title of the operation that undoes `record`, or redoes it where
/// `redo`: the menu item's label, without its access key.
fn labelled(record: &Record, redo: bool) -> String {
    counted(undo::label(record, redo), count(record.count()), &[]).replacen('_', "", 1)
}

/// What an undo, where `back`, or a redo that `ended` so came to, for the
/// history: the record that reverses it, or what the history keeps of it
/// where it stopped short, and why in the person's words where the system
/// refused. The stars of what it moved, whole or in part, follow the files.
fn concluded(ended: Result<Record, undo::Stopped>, back: bool) -> Finished<Result<Record, Kept>> {
    let moves = undo::done(&ended).map_or_default(|done| done.moves(back));
    if !moves.is_empty() {
        stars_moved(&moves);
    }
    match ended {
        Ok(record) => Finished::whole(Ok(record)),
        Err(stopped) => {
            let (kept, error) = stopped.kept();
            Finished::short(Err(kept), error.map_or_default(|error| said(&error.text())))
        }
    }
}

/// What an undo that `ended` so came to, as [`concluded`] says; a folder
/// made, undone unasked, that holds something is handed back to be asked
/// of.
fn undo_concluded(ended: Result<Record, undo::Stopped>) -> Finished<Undone> {
    match ended {
        Err(undo::Stopped {
            cause: undo::Cause::NotEmpty { folder },
            ..
        }) => Finished::whole(Undone::NotEmpty(folder)),
        ended => {
            let Finished { done, failure } = concluded(ended, true);
            Finished {
                done: Undone::Ended(done),
                failure,
            }
        }
    }
}

/// How far `progress` is: by bytes where they are known, by items
/// otherwise.
fn fraction(progress: &Progress) -> f64 {
    let (done, total) = if progress.total_bytes > 0 {
        (progress.bytes, progress.total_bytes)
    } else {
        (count(progress.items), count(progress.total_items))
    };
    if total == 0 {
        0.0
    } else {
        // Counts far below 2^52 are exact as `f64`.
        #[expect(clippy::cast_precision_loss, reason = "a fraction for a pie")]
        let fraction = done as f64 / total as f64;
        fraction
    }
}

/// A count as the messages count.
fn count(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// The local time now, as the trash specification writes a deletion;
/// the epoch's where GLib cannot tell it.
fn civil_now() -> jiff::civil::DateTime {
    let now = glib::DateTime::now_local().ok();
    now.and_then(|now| {
        let part = |value: i32| i8::try_from(value).ok();
        jiff::civil::DateTime::new(
            i16::try_from(now.year()).ok()?,
            part(now.month())?,
            part(now.day_of_month())?,
            part(now.hour())?,
            part(now.minute())?,
            part(now.second())?,
            0,
        )
        .ok()
    })
    .unwrap_or_default()
}

/// Whether a folder's versions hold a place deleted for good, and until
/// when at least.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    /// No version holds it: it cannot be restored.
    Not,
    /// A version holds it as it is now: until the newest of them may be
    /// removed, at these seconds of the Unix clock -- the backup removes a
    /// snapshot once it is [`LOCAL_KEEP_DAYS`] old, at its next run --, or
    /// for as long as it is there, where the backup does not take its
    /// dataset and removes none.
    Stays(Option<i64>),
    /// A version holds it only as it was at the first seconds: until the
    /// second, as [`Held::Stays`] says.
    AsOf(i64, Option<i64>),
}

/// Whether the folder's versions hold `item`, about to be deleted for
/// good, at any of `places` for the person `uid` -- as it is now or only
/// as it was ([`versions::remains`]) -- the mount table `mounts` telling
/// the datasets and the backup's files below `backup` how long it keeps
/// them: until the newest version may be removed where the backup takes
/// the dataset -- or where its files cannot be read, as at least so long
/// holds either way -- and for as long as it is there where it does not.
fn held(
    item: &Path,
    places: &[PathBuf],
    uid: u32,
    mounts: &[atomos_mounts::Mount],
    backup: &Path,
) -> Held {
    let (moment, now) = match versions::remains(item, places, uid, mounts) {
        Remains::Nothing => return Held::Not,
        Remains::Same(moment) => (moment, true),
        Remains::AsOf(moment) => (moment, false),
    };
    // The backup's keeping of the first place on a dataset: for what lies
    // in the trash of a folder elsewhere, where it was.
    let keeping = places
        .iter()
        .map(|place| versions::keeping(place, mounts, backup))
        .find(|keeping| !matches!(keeping, Ok(None)))
        .unwrap_or(Ok(None));
    let until = match keeping {
        Ok(Some(Keeping::NoBackup | Keeping::Untaken)) => None,
        Ok(Some(Keeping::Taken { .. }) | None) | Err(_) => Some(moment.seconds().saturating_add(
            i64::try_from(LOCAL_KEEP_DAYS.saturating_mul(SECONDS_A_DAY)).unwrap_or(i64::MAX),
        )),
    };
    if now {
        Held::Stays(until)
    } else {
        Held::AsOf(moment.seconds(), until)
    }
}

/// The seconds of a day.
const SECONDS_A_DAY: u64 = 86_400;

/// What deleting for good loses, in the person's language, `held` saying
/// of each item deleted whether its folder's versions hold it, as it is
/// now or only as it was, and until when ([`held`]): that it cannot be
/// restored, or that it stays in its folder's versions -- at least until
/// the day before the first one may be removed, where the backup removes
/// any, so that it holds at every hour of the day named -- or stays only
/// as it was when last kept, what changed since lost; and of several, how
/// many each, and that the others cannot be restored.
fn lost(held: &[Held]) -> String {
    let stays: Vec<Option<i64>> = held
        .iter()
        .filter_map(|one| match one {
            Held::Stays(until) => Some(*until),
            Held::Not | Held::AsOf(..) => None,
        })
        .collect();
    let earlier: Vec<Option<i64>> = held
        .iter()
        .filter_map(|one| match one {
            Held::AsOf(_, until) => Some(*until),
            Held::Not | Held::Stays(_) => None,
        })
        .collect();
    // The day before the first removal of those `until` gives.
    let day = |until: &[Option<i64>]| {
        until
            .iter()
            .flatten()
            .min()
            .map(|seconds| crate::format::day_before(*seconds))
    };
    if let [one] = held {
        return match one {
            Held::Not => translated(messages::CANNOT_BE_RESTORED),
            Held::Stays(Some(until)) => {
                filled(messages::STAYS_UNTIL, &[&crate::format::day_before(*until)])
            }
            Held::Stays(None) => translated(messages::STAYS),
            Held::AsOf(moment, Some(until)) => filled(
                messages::STAYS_AS_OF_UNTIL,
                &[
                    &crate::format::kept(*moment),
                    &crate::format::day_before(*until),
                ],
            ),
            Held::AsOf(moment, None) => {
                filled(messages::STAYS_AS_OF, &[&crate::format::kept(*moment)])
            }
        };
    }
    if stays.is_empty() && earlier.is_empty() {
        return translated(messages::NONE_CAN_BE_RESTORED);
    }
    let mut said = Vec::new();
    if !stays.is_empty() {
        let all = stays.len() == held.len();
        said.push(match day(&stays) {
            Some(day) if all => filled(messages::ALL_STAY_UNTIL, &[&day]),
            None if all => translated(messages::ALL_STAY),
            Some(day) => counted(messages::SOME_STAY_UNTIL, count(stays.len()), &[&day]),
            None => counted(messages::SOME_STAY, count(stays.len()), &[]),
        });
    }
    if !earlier.is_empty() {
        said.push(match day(&earlier) {
            Some(day) => counted(
                messages::SOME_STAY_AS_OF_UNTIL,
                count(earlier.len()),
                &[&day],
            ),
            None => counted(messages::SOME_STAY_AS_OF, count(earlier.len()), &[]),
        });
    }
    if stays.len() + earlier.len() < held.len() {
        said.push(translated(messages::OTHERS_CANNOT));
    }
    said.join(" ")
}

/// The name a person reads of `path`.
fn display_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.to_string_lossy().into_owned(),
        |name| name.to_string_lossy().into_owned(),
    )
}

/// Whether the clipboard's GNOME Files mark says its files were cut.
async fn cut_marked(clipboard: &gtk::gdk::Clipboard) -> bool {
    let Ok((stream, _)) = clipboard
        .read_future(&[CUT_FILES], glib::Priority::DEFAULT)
        .await
    else {
        return false;
    };
    stream
        .read_bytes_future(16, glib::Priority::DEFAULT)
        .await
        .is_ok_and(|bytes| bytes.starts_with(b"cut"))
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_files_model::operation::{self, Placed, Progress};

    use super::{Finished, civil_now, display_name, fraction, joined, renamed, starring_failure};

    /// How far an operation is: by bytes where they are known, by items
    /// otherwise, nothing of nothing.
    #[test]
    fn a_fraction_is_by_bytes_then_by_items() {
        let progress = |bytes, total_bytes, items, total_items| Progress {
            bytes,
            total_bytes,
            items,
            total_items,
        };
        assert!((fraction(&progress(1, 4, 9, 10)) - 0.25).abs() < f64::EPSILON);
        assert!((fraction(&progress(0, 0, 1, 2)) - 0.5).abs() < f64::EPSILON);
        assert!(fraction(&progress(0, 0, 0, 0)).abs() < f64::EPSILON);
    }

    /// A path's name, and the root's whole path where it has none.
    #[test]
    fn a_name_is_the_last_part_of_a_path() {
        assert_eq!(display_name(Path::new("/srv/report.txt")), "report.txt");
        assert_eq!(display_name(Path::new("/")), "/");
    }

    /// Verifies: REQ-FILE-10. Technique: fault injection -- a rename whose
    /// sync after the name failed (a FAT stick that answers `EIO`), beside
    /// one that went well and one refused. Oracle: specification -- the
    /// name given is placed, for the history, the stars and an undo, and
    /// its failure said; a name not given places nothing.
    #[test]
    fn a_rename_whose_sync_failed_after_its_name_is_placed_and_its_failure_said() {
        let (from, to) = (
            PathBuf::from("/media/stick/Photos"),
            PathBuf::from("/media/stick/Pictures"),
        );
        let given = |unsynced| {
            Ok(operation::Given {
                path: to.clone(),
                unsynced,
            })
        };
        let said = |error: &operation::Error| error.to_string();
        let placed = Some(Placed {
            from: from.clone(),
            to: to.clone(),
        });
        let cancelled = Some(operation::Error::Cancelled.to_string());
        let whole = renamed(from.clone(), given(None), said);
        assert_eq!((whole.done, whole.failure), (placed.clone(), None));
        let short = renamed(from.clone(), given(Some(operation::Error::Cancelled)), said);
        assert_eq!((short.done, short.failure), (placed, cancelled.clone()));
        let refused = renamed(from, Err(operation::Error::Cancelled), said);
        assert_eq!((refused.done, refused.failure), (None, cancelled));
    }

    /// The local time now is a time of this era.
    #[test]
    fn the_time_now_is_read() {
        assert!(civil_now().year() >= 2024);
    }

    /// The work's end is handed on as it is; a panic is said as a failure
    /// of its own, with nothing done.
    #[test]
    fn a_panic_of_the_work_is_said_as_a_failure() {
        let whole = joined(Ok(Finished::whole(3)), 0);
        assert_eq!((whole.done, whole.failure), (3, None));
        let panicked = joined::<u8>(Err(Box::new("lost")), 0);
        assert_eq!(panicked.done, 0);
        assert!(panicked.failure.is_some_and(|why| !why.is_empty()));
        assert_eq!(starring_failure(Ok(Ok(()))), None);
        assert!(starring_failure(Err(Box::new("lost"))).is_some());
    }
}

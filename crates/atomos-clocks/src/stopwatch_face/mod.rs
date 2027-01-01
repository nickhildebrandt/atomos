// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/stopwatch-face.vala`; ported to Rust, the face a list of
//! several stopwatches kept across a restart.
//!
//! The stopwatches (new in the port: GNOME Clocks' `Stopwatch.Face`,
//! `src/stopwatch-face.vala`, had one stopwatch; the owner asked for
//! several, 2026-12-20): their list, in the order they were added, one
//! stopwatch at first, each row with its time, Lap and Start or Pause; a
//! row activated opens the stopwatch's page (the window's), where its
//! laps are.
//!
//! The stopwatches are kept across a restart, a running one counting on
//! (decision 0138, section 4): [`StopwatchFace::keep_in`] reads them after
//! the window is shown, and every change after is written, the changes of
//! half a second together ([`SETTLE`]), and once more as the application
//! ends ([`StopwatchFace::flush`]). Where the boot's identity cannot be
//! read, they are not kept, and the journal says so; where the file cannot
//! be read, the journal says so, one fresh stopwatch is shown, and the
//! file is left as it is until the stopwatches change.
//!
//! The list has the one shape of the four (decision 0267,
//! [`crate::overview`]): the kit's empty state without stopwatches, and
//! "+" opens the dialog that names and colours a new one. Escape pauses
//! every running stopwatch. Stopwatches deleted -- by a row's button, the
//! page's Delete or the selection's -- are kept, and count on, while their
//! toast offers Undo.

mod imp;

use std::cell::Cell;
use std::io::Write as _;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_clocks_interface::files;
use atomos_clocks_model::moment::Moment;
use atomos_clocks_model::record;
use atomos_clocks_model::stopwatch::{LIMIT, Named};
use atomos_journal::Priority;
use atomos_palette::Accent;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use crate::clock::Clock;
use crate::selection::Selection;
use crate::stopwatch_item::StopwatchItem;
use crate::stopwatch_row::StopwatchRow;
use crate::stopwatch_setup_dialog::StopwatchSetupDialog;
use crate::{binding, messages, overview, stopwatches};

/// How long the stopwatches settle after a change before they are written.
pub const SETTLE: Duration = Duration::from_millis(500);

glib::wrapper! {
    /// The stopwatches.
    pub struct StopwatchFace(ObjectSubclass<imp::StopwatchFace>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl StopwatchFace {
    /// Binds the list (from `constructed`).
    fn wire(&self) {
        let imp = self.imp();
        let selection = imp.selection.clone();
        imp.list.bind_model(Some(self.store()), move |item| {
            binding::row_of(item, |item: &StopwatchItem| {
                let row = StopwatchRow::new(item);
                selection.join(item, &row.select_check(), &row.delete_button());
                row
            })
        });
        imp.list.connect_row_activated(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |_, row| {
                if let Some(row) = row.downcast_ref::<StopwatchRow>() {
                    let item = row.item();
                    face.imp().selection.activated(&item, || {
                        face.emit_by_name::<()>("show-stopwatch", &[&item]);
                    });
                }
            }
        ));
        self.imp().selection.follow(self.store());
        self.store().connect_items_changed(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |_, _, _, _| {
                face.listed();
                face.emit_by_name::<()>("stopwatches-changed", &[]);
            }
        ));
        self.listed();
    }

    /// Counts by `clock`, one fresh stopwatch shown.
    pub fn attach(&self, clock: &Clock) {
        let _ = self.imp().clock.set(clock.clone());
        self.append(&StopwatchItem::new(clock));
    }

    /// The store of the stopwatches.
    fn store(&self) -> &gio::ListStore {
        self.imp()
            .stopwatches
            .get_or_init(gio::ListStore::new::<StopwatchItem>)
    }

    /// The stopwatches, in the order they were added.
    #[must_use]
    pub fn stopwatches(&self) -> Vec<StopwatchItem> {
        self.store().iter::<StopwatchItem>().flatten().collect()
    }

    /// Adds a stopwatch to the list, and keeps it from now on.
    fn append(&self, item: &StopwatchItem) {
        item.connect_changed(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |_| face.changed()
        ));
        self.store().append(item);
    }

    /// Adds a fresh stopwatch (`win.new`); none before the face is attached
    /// to a clock, or beside [`LIMIT`] stopwatches.
    #[must_use]
    pub fn add(&self) -> Option<StopwatchItem> {
        let clock = self.imp().clock.get()?;
        if self.store().n_items() as usize >= LIMIT {
            return None;
        }
        let item = StopwatchItem::new(clock);
        self.append(&item);
        self.changed();
        self.focus_last();
        Some(item)
    }

    /// Moves the focus to the last stopwatch's row.
    fn focus_last(&self) {
        let last = i32::try_from(self.store().n_items()).unwrap_or(i32::MAX) - 1;
        self.imp().focus_row(last);
    }

    /// Pauses every running stopwatch; whether there was one (Escape).
    #[must_use]
    pub fn escape(&self) -> bool {
        let mut paused = false;
        for item in self.stopwatches() {
            paused |= item.pause();
        }
        paused
    }

    /// Opens the dialog that adds a stopwatch, named and coloured
    /// (`win.new`); none before the face is attached to a clock, or beside
    /// [`LIMIT`] stopwatches.
    #[must_use]
    pub fn activate_new(&self) -> Option<StopwatchSetupDialog> {
        self.imp().clock.get()?;
        if self.store().n_items() as usize >= LIMIT {
            return None;
        }
        let dialog = StopwatchSetupDialog::new(None);
        dialog.connect_done(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |dialog| {
                if let Some(item) = face.add() {
                    item.set_name(dialog.name());
                    item.set_colour(dialog.colour().map_or("", Accent::word));
                    // The new row takes the focus once the dialog gave back
                    // the one it took.
                    dialog.connect_closed(glib::clone!(
                        #[weak]
                        face,
                        move |_| face.focus_last()
                    ));
                }
                dialog.close();
            }
        ));
        dialog.present(Some(self));
        Some(dialog)
    }

    /// Deletes the stopwatch `identifier` (its row's delete button).
    pub fn remove(&self, identifier: &str) {
        if let Some(item) = self
            .stopwatches()
            .into_iter()
            .find(|item| item.identifier() == identifier)
        {
            drop(self.delete(&[item]));
        }
    }

    /// Deletes the stopwatches selected.
    pub fn delete_selected(&self) {
        drop(self.delete(&overview::selected(self.store())));
    }

    /// Whether it selects, and how many of its items are selected.
    #[must_use]
    pub fn selection(&self) -> Selection {
        self.imp().selection.clone()
    }

    /// The store the face selects in.
    #[must_use]
    pub fn selection_store(&self) -> gio::ListStore {
        self.store().clone()
    }

    /// Deletes `items`, in a toast that offers Undo while it shows; the
    /// toast, where the face is in a window. They are kept, and count on,
    /// until the toast ends.
    #[must_use]
    pub fn delete(&self, items: &[StopwatchItem]) -> Option<adw::Toast> {
        let taken = overview::take_out(self.store(), items);
        if taken.is_empty() {
            return None;
        }
        self.imp()
            .deleted
            .borrow_mut()
            .extend(taken.iter().cloned());
        let gone: Vec<StopwatchItem> = taken.iter().map(|(_, item)| item.clone()).collect();
        overview::offer_undo(
            self,
            messages::STOPWATCHES_DELETED,
            taken.len(),
            glib::clone!(
                #[weak(rename_to = face)]
                self,
                #[strong]
                gone,
                move || face.undelete(&gone)
            ),
            glib::clone!(
                #[weak(rename_to = face)]
                self,
                move || face.forget(&gone)
            ),
        )
    }

    /// Undo: the stopwatches deleted back where they were, as many as the
    /// list has room for -- a stopwatch added since takes the place of one
    /// deleted, which is then gone -- and kept so.
    fn undelete(&self, items: &[StopwatchItem]) {
        let mut taken: Vec<(u32, StopwatchItem)> = {
            let mut deleted = self.imp().deleted.borrow_mut();
            let (back, kept) = deleted
                .drain(..)
                .partition(|(_, item)| items.contains(item));
            *deleted = kept;
            back
        };
        let listed = usize::try_from(self.store().n_items()).unwrap_or(usize::MAX);
        taken.truncate(LIMIT.saturating_sub(listed));
        overview::put_back(self.store(), &taken);
        self.changed();
    }

    /// The toast of stopwatches deleted ended: they are no longer kept.
    fn forget(&self, items: &[StopwatchItem]) {
        self.imp()
            .deleted
            .borrow_mut()
            .retain(|(_, item)| !items.contains(item));
        self.changed();
    }

    /// The list changed: the list shown, or the page without stopwatches.
    fn listed(&self) {
        let any = self.store().n_items() != 0;
        self.imp()
            .stack
            .set_visible_child_name(if any { "list" } else { "empty" });
    }

    /// Reads the stopwatches kept in `file`, the boot's identity from
    /// `boot`, and keeps them there from now on (decision 0138, section
    /// 4): the application's file and the kernel's identity
    /// ([`stopwatches::file`], [`files::BOOT_ID`]), or a test's. The
    /// reading, on the thread-default main context: it completes once both are
    /// read, or once either failed and the stopwatches are not kept; a
    /// handle dropped lets it run on.
    #[must_use = "the reading's end is said by its handle alone"]
    pub fn keep_in(&self, file: gio::File, boot: gio::File) -> glib::JoinHandle<()> {
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = face)]
            self,
            async move { face.restore(file, boot).await }
        ))
    }

    /// Reads the boot's identity, then the stopwatches kept.
    async fn restore(&self, file: gio::File, boot: gio::File) {
        let boot = match boot.load_contents_future().await {
            Ok((bytes, _)) => files::boot(&bytes),
            Err(error) => {
                crate::journal::stopwatches_not_kept(
                    &mut atomos_journal::Process,
                    Priority::Warning,
                    format_args!(
                        "the boot's identity could not be read, so the stopwatches are not kept: {}",
                        atomos_desktop_kit::journal::said(&error)
                    ),
                );
                return;
            }
        };
        let Some(boot) = boot else {
            crate::journal::stopwatches_not_kept(
                &mut atomos_journal::Process,
                Priority::Warning,
                "the boot's identity is no UUID, so the stopwatches are not kept",
            );
            return;
        };
        let read = file.load_contents_future().await;
        self.imp()
            .keeping
            .replace(Some(imp::Keeping { file, boot }));
        match read {
            Ok((bytes, _)) => match stopwatches::read(&bytes) {
                Ok(kept) => self.restored(kept),
                Err(error) => crate::journal::stopwatch_left_out(
                    &mut atomos_journal::Process,
                    Priority::Warning,
                    format_args!(
                        "the stopwatches kept are left out: {}",
                        atomos_desktop_kit::journal::said(&error)
                    ),
                ),
            },
            Err(error) if error.matches(gio::IOErrorEnum::NotFound) => {}
            Err(error) => {
                // Not kept this time, rather than an empty list written
                // over the file that could not be read.
                self.imp().keeping.replace(None);
                crate::journal::stopwatches_not_kept(
                    &mut atomos_journal::Process,
                    Priority::Warning,
                    format_args!(
                        "the stopwatches kept could not be read, so none are kept: {}",
                        atomos_desktop_kit::journal::said(&error)
                    ),
                );
                return;
            }
        }
        if self.imp().dirty.get() {
            self.schedule();
        }
    }

    /// Shows the stopwatches kept, counted on to now; the fresh one shown
    /// before gives way, unless it was changed already -- then the last kept
    /// gives way to it, as [`LIMIT`] stopwatches at most are kept.
    fn restored(&self, kept: Vec<Result<Named, record::Error>>) {
        let (Some(clock), Some(now)) = (self.imp().clock.get().cloned(), self.now()) else {
            return;
        };
        if !self.imp().dirty.get() {
            self.store().remove_all();
        }
        for named in kept {
            if self.store().n_items() as usize >= LIMIT {
                crate::journal::stopwatch_left_out(
                    &mut atomos_journal::Process,
                    Priority::Warning,
                    "a stopwatch kept is left out: the stopwatches are at their limit",
                );
                break;
            }
            match named {
                Ok(named) => self.append(&StopwatchItem::restored(&named, &now, &clock)),
                Err(error) => {
                    crate::journal::stopwatch_left_out(
                        &mut atomos_journal::Process,
                        Priority::Warning,
                        format_args!(
                            "a stopwatch is left out: {}",
                            atomos_desktop_kit::journal::said(&error)
                        ),
                    );
                }
            }
        }
    }

    /// Whether the stopwatches are kept: the boot's identity is known.
    #[must_use]
    pub fn is_kept(&self) -> bool {
        self.imp().keeping.borrow().is_some()
    }

    /// Now, on both clocks; none while the boot's identity is not known, or
    /// where the kernel would not say the time since boot.
    fn now(&self) -> Option<Moment> {
        let imp = self.imp();
        let clock = imp.clock.get()?;
        let keeping = imp.keeping.borrow();
        Some(Moment {
            boot: keeping.as_ref()?.boot.clone(),
            since_boot: clock.boot()?,
            wall: clock.timestamp(),
        })
    }

    /// The stopwatches as they are kept at `now`: those listed, then those
    /// deleted whose toast still offers Undo.
    fn kept(&self, now: &Moment) -> Vec<Named> {
        let deleted: Vec<StopwatchItem> = self
            .imp()
            .deleted
            .borrow()
            .iter()
            .map(|(_, item)| item.clone())
            .collect();
        self.stopwatches()
            .iter()
            .chain(&deleted)
            .map(|item| item.named(now))
            .collect()
    }

    /// A stopwatch changed: they are written once the changes settle, and
    /// said at once.
    fn changed(&self) {
        self.imp().dirty.set(true);
        self.schedule();
        self.emit_by_name::<()>("stopwatches-changed", &[]);
    }

    /// Calls `then` whenever a stopwatch is added, taken away or changed:
    /// what the shell is told of them (decision 0262).
    pub fn connect_stopwatches_changed<F: Fn(&Self) + 'static>(
        &self,
        then: F,
    ) -> glib::SignalHandlerId {
        self.connect_closure(
            "stopwatches-changed",
            false,
            glib::closure_local!(move |face: &Self| then(face)),
        )
    }

    /// Writes the stopwatches once the changes settle, where they are kept
    /// and no write is waiting.
    fn schedule(&self) {
        let imp = self.imp();
        if !self.is_kept() || imp.waiting.borrow().is_some() {
            return;
        }
        let source = glib::timeout_add_local_once(
            SETTLE,
            glib::clone!(
                #[weak(rename_to = face)]
                self,
                move || {
                    face.imp().waiting.take();
                    face.write();
                }
            ),
        );
        imp.waiting.replace(Some(source));
    }

    /// Writes the stopwatches, unless a write is under way, after which
    /// they are written again.
    fn write(&self) {
        let imp = self.imp();
        let (Some(now), Some(file)) = (
            self.now(),
            imp.keeping
                .borrow()
                .as_ref()
                .map(|keeping| keeping.file.clone()),
        ) else {
            return;
        };
        if imp.writing.get() {
            return;
        }
        imp.dirty.set(false);
        imp.writing.set(true);
        let bytes = stopwatches::written(&self.kept(&now));
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = face)]
            self,
            async move {
                let storing = gio::spawn_blocking(move || stored(&file, &bytes)).await;
                if let Err(error) = joined(storing) {
                    crate::journal::stopwatches_not_written(
                        &mut atomos_journal::Process,
                        Priority::Warning,
                        format_args!(
                            "the stopwatches could not be written: {}",
                            atomos_desktop_kit::journal::said(&error)
                        ),
                    );
                }
                face.imp().writing.set(false);
                if face.imp().dirty.get() {
                    face.schedule();
                }
            }
        ));
    }

    /// Writes the stopwatches now, where they changed since the last write
    /// began, and waits for it: as the application ends, when a toast's
    /// Undo is no longer offered.
    pub fn flush(&self) {
        let imp = self.imp();
        // Deleted, their toast still showing: gone for good now, and the
        // file is to say so.
        let forgotten = !imp.deleted.take().is_empty();
        if let Some(source) = imp.waiting.take() {
            source.remove();
        }
        let (Some(now), Some(file)) = (
            self.now(),
            imp.keeping
                .borrow()
                .as_ref()
                .map(|keeping| keeping.file.clone()),
        ) else {
            return;
        };
        // A write under way would end after this one, and put older
        // stopwatches back: it ends first, within an answer's bound.
        // The context sleeps until the write ends, or the bound passes.
        let passed = Rc::new(Cell::new(false));
        let bound = glib::timeout_add_local_once(
            FLUSH_WAIT,
            glib::clone!(
                #[strong]
                passed,
                move || passed.set(true)
            ),
        );
        let context = glib::MainContext::default();
        while imp.writing.get() && !passed.get() {
            context.iteration(true);
        }
        if !passed.get() {
            bound.remove();
        }
        if !imp.dirty.replace(false) && !forgotten {
            return;
        }
        let bytes = stopwatches::written(&self.kept(&now));
        if let Err(error) = stored(&file, &bytes) {
            crate::journal::stopwatches_not_written(
                &mut atomos_journal::Process,
                Priority::Warning,
                format_args!(
                    "the stopwatches could not be written: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            );
        }
    }

    /// Whether every change was written, and no write is under way.
    #[must_use]
    pub fn is_written(&self) -> bool {
        let imp = self.imp();
        !imp.dirty.get() && !imp.writing.get() && imp.waiting.borrow().is_none()
    }
}

/// How long [`StopwatchFace::flush`] waits for a write under way to end.
const FLUSH_WAIT: Duration = Duration::from_secs(2);

/// Writes `bytes` to `file` whole, its directory made first, readable by
/// the person alone: a reader finds the old stopwatches or the new, and
/// the new survive a power cut once this returns ([`replace`]). On a
/// worker thread as the stopwatches change, on the main thread as the
/// application ends.
fn stored(file: &gio::File, bytes: &glib::Bytes) -> Result<(), Unstored> {
    let path = file.path().ok_or(Unstored::Pathless)?;
    path.parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| {
            replace(
                &path,
                Attributes::mode(0o600),
                Existing::Replaced,
                |mut written| written.write_all(bytes),
            )
        })
        .map_err(Unstored::Unwritten)
}

/// Why the stopwatches were not written: in atomos's own words, which the
/// journal says whole -- never made an error of GLib's, whose text the
/// journal withholds (CONTRIBUTING §12d).
#[derive(Debug, thiserror::Error)]
enum Unstored {
    /// The file is none of the file system's.
    #[error("the stopwatches' file has no path")]
    Pathless,
    /// Its directory could not be made, or the file not replaced.
    #[error("the stopwatches' file could not be replaced")]
    Unwritten(#[source] std::io::Error),
    /// The worker thread that wrote it panicked.
    #[error("the writer of the stopwatches panicked")]
    Panicked,
}

/// What the worker thread that wrote the stopwatches returned; its panic
/// an error, which the journal says as it says a failed write (R12.2).
fn joined(
    stored: Result<Result<(), Unstored>, Box<dyn std::any::Any + Send>>,
) -> Result<(), Unstored> {
    stored.unwrap_or(Err(Unstored::Panicked))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::{Unstored, joined, stored};

    /// Verifies: REQ-FILE-1, REQ-FILE-3 for the stopwatches' file.
    /// Technique: equivalence partitioning -- the file made, replaced, its
    /// directory's place taken by a file, a file without a path. Oracle:
    /// specification -- made with its directory and replaced whole, the
    /// person's alone; the two refusals a failed write that says why.
    #[test]
    fn the_stopwatches_file_is_replaced_whole_and_private() {
        let scratch = tempfile::TempDir::new()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let path = scratch.path().join("atomos-clocks").join("stopwatches");
        let file = gio::File::for_path(&path);
        for contents in [&b"first"[..], b"second, longer than the first"] {
            stored(&file, &glib::Bytes::from(contents))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let read = std::fs::read(&path)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(read, contents);
            let mode = std::fs::metadata(&path)
                .map_or(0, |metadata| metadata.permissions().mode() & 0o7777);
            assert_eq!(mode, 0o600, "the person's alone");
        }
        let in_the_way = scratch.path().join("in-the-way");
        std::fs::write(&in_the_way, b"")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let blocked = stored(
            &gio::File::for_path(in_the_way.join("stopwatches")),
            &glib::Bytes::from(&b"x"[..]),
        );
        assert!(
            matches!(blocked, Err(Unstored::Unwritten(_))),
            "{blocked:?}"
        );
        let pathless = stored(
            &gio::File::for_uri("resource:///stopwatches"),
            &glib::Bytes::from(&b"x"[..]),
        );
        assert!(matches!(pathless, Err(Unstored::Pathless)), "{pathless:?}");
    }

    #[test]
    fn a_writer_that_panicked_is_a_failed_write() {
        let panicked: std::thread::Result<Result<(), Unstored>> = Err(Box::new("a panic"));
        let failed = joined(panicked).err();
        assert!(matches!(failed, Some(Unstored::Panicked)), "{failed:?}");
        assert_eq!(
            Unstored::Panicked.to_string(),
            "the writer of the stopwatches panicked"
        );
        assert!(joined(Ok(Ok(()))).is_ok());
    }
}

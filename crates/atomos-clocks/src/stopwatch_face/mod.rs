// SPDX-License-Identifier: GPL-3.0-or-later

//! The stopwatches (new in the port: GNOME Clocks 51.0's `Stopwatch.Face`,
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
//! Escape pauses every running stopwatch. A stopwatch deleted is kept, and
//! counts on, while its toast offers Undo.

mod imp;

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_clocks_interface::files;
use atomos_clocks_model::moment::Moment;
use atomos_clocks_model::record;
use atomos_clocks_model::stopwatch::{LIMIT, Named};
use atomos_desktop_kit::journal;
use atomos_journal::Priority;

use crate::binding;
use crate::clock::Clock;
use crate::messages::{self, translated};
use crate::stopwatch_item::StopwatchItem;
use crate::stopwatch_row::StopwatchRow;
use crate::stopwatches;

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
        imp.list.bind_model(Some(self.store()), |item| {
            binding::row_of(item, StopwatchRow::new)
        });
        imp.list.connect_row_activated(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |_, row| {
                if let Some(row) = row.downcast_ref::<StopwatchRow>() {
                    face.emit_by_name::<()>("show-stopwatch", &[&row.item()]);
                }
            }
        ));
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
        let last = i32::try_from(self.store().n_items()).unwrap_or(i32::MAX) - 1;
        self.imp().focus_row(last);
        Some(item)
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

    /// Deletes a stopwatch, in a toast that offers Undo while it shows;
    /// the toast, where the stopwatch was listed.
    #[must_use]
    pub fn delete(&self, item: &StopwatchItem) -> Option<adw::Toast> {
        let position = self.store().find(item)?;
        self.store().remove(position);
        self.imp()
            .deleted
            .borrow_mut()
            .push((position, item.clone()));
        let toast = adw::Toast::builder()
            .title(translated(messages::STOPWATCH_DELETED))
            .button_label(translated(messages::UNDO))
            .build();
        toast.connect_button_clicked(glib::clone!(
            #[weak(rename_to = face)]
            self,
            #[weak]
            item,
            move |_| face.undelete(&item)
        ));
        toast.connect_dismissed(glib::clone!(
            #[weak(rename_to = face)]
            self,
            #[weak]
            item,
            move |_| face.forget(&item)
        ));
        if let Some(overlay) = self
            .ancestor(adw::ToastOverlay::static_type())
            .and_downcast::<adw::ToastOverlay>()
        {
            overlay.add_toast(toast.clone());
        }
        Some(toast)
    }

    /// Undo: the stopwatch deleted back where it was.
    fn undelete(&self, item: &StopwatchItem) {
        let position = {
            let mut deleted = self.imp().deleted.borrow_mut();
            let Some(index) = deleted.iter().position(|(_, of)| of == item) else {
                return;
            };
            deleted.remove(index).0
        };
        let store = self.store();
        store.insert(position.min(store.n_items()), item);
    }

    /// The toast of a stopwatch deleted ended: it is no longer kept.
    fn forget(&self, item: &StopwatchItem) {
        let forgotten = {
            let mut deleted = self.imp().deleted.borrow_mut();
            let before = deleted.len();
            deleted.retain(|(_, of)| of != item);
            deleted.len() != before
        };
        if forgotten {
            self.changed();
        }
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
    /// ([`stopwatches::file`], [`files::BOOT_ID`]), or a test's.
    pub fn keep_in(&self, file: gio::File, boot: gio::File) {
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = face)]
            self,
            async move { face.restore(file, boot).await }
        ));
    }

    /// Reads the boot's identity, then the stopwatches kept.
    async fn restore(&self, file: gio::File, boot: gio::File) {
        let boot = match boot.load_contents_future().await {
            Ok((bytes, _)) => files::boot(&bytes),
            Err(error) => {
                journal::failed(
                    Priority::Warning,
                    "the boot's identity could not be read, so the stopwatches are not kept",
                    &error,
                );
                return;
            }
        };
        let Some(boot) = boot else {
            journal::say(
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
                Err(error) => journal::failed(
                    Priority::Warning,
                    "the stopwatches kept are left out",
                    &error,
                ),
            },
            Err(error) if error.matches(gio::IOErrorEnum::NotFound) => {}
            Err(error) => {
                // Not kept this time, rather than an empty list written
                // over the file that could not be read.
                self.imp().keeping.replace(None);
                journal::failed(
                    Priority::Warning,
                    "the stopwatches kept could not be read, so none are kept",
                    &error,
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
                journal::say(
                    Priority::Warning,
                    "a stopwatch kept is left out: the stopwatches are at their limit",
                );
                break;
            }
            match named {
                Ok(named) => self.append(&StopwatchItem::restored(&named, &now, &clock)),
                Err(error) => {
                    journal::failed(Priority::Warning, "a stopwatch is left out", &error);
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
                    journal::failed(
                        Priority::Warning,
                        "the stopwatches could not be kept",
                        &error,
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
        imp.deleted.borrow_mut().clear();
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
        if !imp.dirty.replace(false) {
            return;
        }
        let bytes = stopwatches::written(&self.kept(&now));
        if let Err(error) = stored(&file, &bytes) {
            journal::failed(
                Priority::Warning,
                "the stopwatches could not be kept",
                &error,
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

/// Writes `bytes` to `file`, its directory made first: on a worker
/// thread as the stopwatches change, on the main thread as the
/// application ends.
fn stored(file: &gio::File, bytes: &glib::Bytes) -> Result<(), glib::Error> {
    file.parent()
        .map_or(Ok(()), |parent| directory(&parent))
        .and_then(|()| {
            file.replace_contents(bytes, None, false, files::FLAGS, gio::Cancellable::NONE)
                .map(drop)
        })
}

/// What the worker thread that wrote the stopwatches returned; its panic
/// an error, which the journal says as it says a failed write (R12.2).
fn joined(stored: std::thread::Result<Result<(), glib::Error>>) -> Result<(), glib::Error> {
    stored.unwrap_or_else(|_| {
        Err(glib::Error::new(
            gio::IOErrorEnum::Failed,
            "the writer of the stopwatches panicked",
        ))
    })
}

/// Makes a directory and those above it, where it is not there yet.
fn directory(directory: &gio::File) -> Result<(), glib::Error> {
    match directory.make_directory_with_parents(gio::Cancellable::NONE) {
        Err(error) if !error.matches(gio::IOErrorEnum::Exists) => Err(error),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::joined;

    #[test]
    fn a_writer_that_panicked_is_a_failed_write() {
        let panicked: std::thread::Result<Result<(), glib::Error>> = Err(Box::new("a panic"));
        let failed = joined(panicked).err();
        assert!(failed.as_ref().is_some_and(|error| {
            error.matches(gio::IOErrorEnum::Failed)
                && error.message() == "the writer of the stopwatches panicked"
        }));
        assert!(joined(Ok(Ok(()))).is_ok());
    }
}

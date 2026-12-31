// SPDX-License-Identifier: GPL-3.0-or-later

//! The session: the Calculator's open windows, each with its tabs, every
//! tab a workspace written as a worksheet, kept in one file between runs
//! (roadmap M12.54; new in the port: upstream kept one window's mode,
//! history and names in its settings and files). A window's size and place
//! are the compositor's to keep, as every window's (decision 0361).
//!
//! The file is `windows` under the user's data directory's
//! `atomos-calculator` ([`file()`]), in the worksheet format
//! ([`atomos_calculator_model::workspace::worksheet`]). It is read once, as
//! the first window opens, and written whenever a tab says that what it
//! keeps changed, or a tab is opened, moved or closed:
//! a second after the last change, off the main thread. Every write is
//! numbered as its state is taken, and the writes take turns at one lock,
//! where one older than the file's state is dropped, so that the newest
//! state is the one kept. A window closed among others leaves the
//! session; the last one closed stays in it, as quitting leaves every
//! window, so that the next start opens them again. The application is
//! held while a write is under way, so that the process ends after it;
//! quitting writes on the main thread, as the application then ends
//! whatever holds it. A window opened anew later in the run takes the
//! newest state taken, which a write under way may not have put in the
//! file yet.
//!
//! The windows hold at most [`MOST_TABS`] tabs together, as many as the
//! file keeps: a tab, a window or a closed tab opened again past them is
//! not opened, and the window says so, so that no write leaves a file the
//! next start would set aside.
//!
//! A file that cannot be read is set aside as `windows.unreadable`, or the
//! first of `windows.unreadable.2` to `windows.unreadable.99` not taken,
//! and the window says so; where even that fails, the session is never
//! written, so that nothing the person may still recover is written over.
//!
//! Nor is the file written before it is read (the model's
//! [`worksheet::Known`]): a quit before the first window, which a program
//! the desktop starts for an action alone may be asked, writes nothing, as
//! there is no window to keep, and a new window asked before the first
//! opens the session's windows first (`app.new-window`). A quit after the
//! last window's closing writes what that closing kept, not a session of
//! no window, so that a closing's write that failed is tried again.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use adw::prelude::*;
use atomos_calculator_model::workspace::worksheet::{self, KeptWindow, Known, MOST_TABS};
use atomos_journal::Priority;
use atomos_journal::message::calculator::{
    CALCULATOR_SESSION_NOT_READ, CALCULATOR_SESSION_NOT_SET_ASIDE, CALCULATOR_SESSION_NOT_WRITTEN,
};
use atomos_syscall_process::replacement::{Existing, Name, moved};

use crate::messages::{self, translated};
use crate::task::joined;
use crate::window::Window;

/// How long after the last change the session is written.
const SETTLING: Duration = Duration::from_secs(1);

/// The name a file that could not be read is set aside under, beside it.
const SET_ASIDE: &str = "windows.unreadable";

/// The most files set aside beside the session's: past them, the session
/// is refused.
const MOST_SET_ASIDE: usize = 99;

/// The names a file that could not be read may be set aside under, in
/// the order they are tried.
fn aside_names() -> impl Iterator<Item = String> {
    std::iter::once(SET_ASIDE.to_owned())
        .chain((2..=MOST_SET_ASIDE).map(|number| format!("{SET_ASIDE}.{number}")))
}

/// What a write came to, as its thread ended: none where it wrote the
/// file, else what went wrong.
fn failure(
    written: Result<Result<(), worksheet::Error>, Box<dyn std::any::Any + Send>>,
) -> Option<String> {
    match joined(written) {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(atomos_error::said(&error)),
        Err(panicked) => Some(format!("the writing thread panicked: {}", panicked.said)),
    }
}

/// Writes `windows`, numbered `generation`, in its turn at `last`, the
/// number of the state in the file: a state older than that is dropped.
fn written_in_turn(
    file: &Path,
    windows: &[KeptWindow],
    generation: u64,
    last: &Mutex<u64>,
) -> Result<(), worksheet::Error> {
    // A write that panicked left the number as it was: the file holds a
    // whole state still, written atomically.
    let mut last = last.lock().unwrap_or_else(PoisonError::into_inner);
    if *last >= generation {
        return Ok(());
    }
    worksheet::write_windows(file, windows)?;
    *last = generation;
    Ok(())
}

/// The file the session is kept in.
#[must_use]
pub fn file() -> PathBuf {
    glib::user_data_dir()
        .join("atomos-calculator")
        .join("windows")
}

/// What the last session left.
#[derive(Debug)]
pub enum Restored {
    /// Its windows, none where it kept none.
    Windows(Vec<KeptWindow>),
    /// Its file could not be read, and was set aside under this name.
    SetAside(String),
    /// Its file could neither be read nor set aside: the session is not
    /// written.
    Refused,
}

/// The session of the application's windows; by default one kept nowhere.
#[derive(Debug, Clone, Default)]
pub struct Session(Rc<State>);

/// The session's state.
#[derive(Debug, Default)]
struct State {
    /// The file, where the session is kept.
    file: Option<PathBuf>,
    /// The windows, in the order they opened.
    windows: RefCell<Vec<glib::WeakRef<Window>>>,
    /// The application of the windows, held while a write is under way.
    application: RefCell<Option<glib::WeakRef<gtk::Application>>>,
    /// The write waiting for the changes to settle.
    pending: RefCell<Option<glib::SourceId>>,
    /// How many writes are under way.
    writing: Cell<usize>,
    /// The number of the newest state taken.
    generation: Cell<u64>,
    /// The number of the state in the file, and the lock the writes take
    /// turns at.
    last: Arc<Mutex<u64>>,
    /// What the session knows of its windows: nothing before its file is
    /// read, then the newest state taken in this run.
    known: RefCell<Known>,
    /// Whether the session is never written: its file could not be read.
    refused: Cell<bool>,
    /// Whether every window is being closed, as the application quits, so
    /// that each stays in the session.
    quitting: Cell<bool>,
}

impl Session {
    /// The session kept in `file`.
    #[must_use]
    pub fn kept_in(file: PathBuf) -> Self {
        Self(Rc::new(State {
            file: Some(file),
            ..State::default()
        }))
    }

    /// A session that is kept nowhere: its windows are forgotten as they
    /// close.
    #[must_use]
    pub fn detached() -> Self {
        Self(Rc::new(State {
            known: RefCell::new(Known::Taken(Vec::new())),
            ..State::default()
        }))
    }

    /// Whether the session knows its windows: its file was read, or it is
    /// kept nowhere.
    #[must_use]
    pub fn is_read(&self) -> bool {
        self.0.known.borrow().windows().is_some()
    }

    /// Reads what the last session left: the newest state taken, where
    /// the session was read in this run, else its file's, which the
    /// session knows from then on. A file that cannot be read is set
    /// aside, and where it cannot be, the session is never written.
    #[must_use]
    pub fn restore(&self) -> Restored {
        if let Some(windows) = self.0.known.borrow().windows() {
            return Restored::Windows(windows.to_vec());
        }
        let restored = self.read();
        let windows = match &restored {
            Restored::Windows(windows) => windows.clone(),
            Restored::SetAside(_) | Restored::Refused => Vec::new(),
        };
        self.0.known.replace(Known::Taken(windows));
        restored
    }

    /// Reads the session's file, and sets it aside where it cannot.
    fn read(&self) -> Restored {
        let Some(file) = &self.0.file else {
            return Restored::Windows(Vec::new());
        };
        match worksheet::read_windows(file) {
            Ok(windows) => Restored::Windows(windows),
            Err(error) => {
                atomos_journal::say(
                    Priority::Warning,
                    &CALCULATOR_SESSION_NOT_READ,
                    format_args!(
                        "the windows of the last session, {}, could not be read: {}",
                        file.display(),
                        atomos_error::said(&error)
                    ),
                );
                self.set_aside(file)
            }
        }
    }

    /// Sets an unreadable file aside, beside it, under the first name not
    /// taken.
    fn set_aside(&self, file: &Path) -> Restored {
        let free = aside_names().find(|name| {
            file.with_file_name(name)
                .try_exists()
                .is_ok_and(|taken| !taken)
        });
        let set = free.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("{SET_ASIDE} to {SET_ASIDE}.{MOST_SET_ASIDE} are taken"),
            )
        });
        // Moved, never over a file that took the name since it was found
        // free.
        let moved = set.and_then(|name| {
            moved(
                Name::path(&file),
                Name::path(&file.with_file_name(&name)),
                Existing::Refused,
            )
            .map(|()| name)
        });
        match moved {
            Ok(name) => Restored::SetAside(name),
            Err(error) => {
                atomos_journal::say(
                    Priority::Warning,
                    &CALCULATOR_SESSION_NOT_SET_ASIDE,
                    format_args!(
                        "the unreadable windows, {}, could not be set aside: {}",
                        file.display(),
                        atomos_error::said(&error)
                    ),
                );
                self.0.refused.set(true);
                Restored::Refused
            }
        }
    }

    /// Keeps a window in the session, after those open.
    pub(crate) fn adopt(&self, window: &Window) {
        // A window opened after the last closed is kept again.
        self.0.quitting.set(false);
        self.0.windows.borrow_mut().push(window.downgrade());
        self.0.application.replace(
            gtk::prelude::GtkWindowExt::application(window)
                .map(|application| application.downgrade()),
        );
    }

    /// Tells the session that one of its windows changed: it is written
    /// once the changes settle.
    pub(crate) fn changed(&self) {
        if self.0.file.is_none() || self.0.refused.get() || self.0.quitting.get() {
            return;
        }
        if let Some(pending) = self.0.pending.take() {
            pending.remove();
        }
        let session = Rc::downgrade(&self.0);
        let source = glib::timeout_add_local_once(SETTLING, move || {
            if let Some(state) = session.upgrade() {
                let session = Self(state);
                session.0.pending.replace(None);
                session.write(None);
            }
        });
        self.0.pending.replace(Some(source));
    }

    /// Writes the session as a window closes: without it, where others
    /// stay open; with it, where it is the last, or every window closes
    /// as the application quits.
    pub(crate) fn closing(&self, window: &Window) {
        if self.0.quitting.get() {
            return;
        }
        let open = self.windows();
        let others = open.iter().any(|other| other != window);
        let kept = open
            .iter()
            .filter(|kept| !others || *kept != window)
            .filter_map(Window::kept)
            .collect();
        self.0
            .windows
            .borrow_mut()
            .retain(|kept| kept.upgrade().is_some_and(|open| &open != window));
        self.write(Some(kept));
        if !others {
            // The last window's tabs are in the session now: closing it
            // closes them without writing again.
            self.0.quitting.set(true);
        }
    }

    /// Writes every window, on the main thread, as the application quits:
    /// each then closes without leaving the session. Where the last
    /// window's closing took the session already, and no window opened
    /// since, the quit writes what that closing took, not a session of no
    /// window, which would lose it: so a closing's write that failed is
    /// tried again.
    pub fn quitting(&self) {
        let closed = self
            .0
            .quitting
            .replace(true)
            .then(|| self.0.known.borrow().windows().map(<[KeptWindow]>::to_vec))
            .flatten();
        if let Some((file, generation, windows)) = self.taken(closed) {
            let written = written_in_turn(&file, &windows, generation, &self.0.last);
            self.said(failure(Ok(written)));
        }
    }

    /// The session's open windows: a window destroyed without closing is
    /// not.
    fn windows(&self) -> Vec<Window> {
        self.0
            .windows
            .borrow()
            .iter()
            .filter_map(glib::WeakRef::upgrade)
            .filter(gtk::prelude::WidgetExt::is_visible)
            .collect()
    }

    /// Takes the state to write, `windows` where they were taken already,
    /// and numbers it: none where the session is not written, or its file
    /// is not read yet ([`Known::take`]).
    fn taken(&self, windows: Option<Vec<KeptWindow>>) -> Option<(PathBuf, u64, Vec<KeptWindow>)> {
        let file = self.0.file.clone().filter(|_| !self.0.refused.get())?;
        if let Some(pending) = self.0.pending.take() {
            pending.remove();
        }
        let windows =
            windows.unwrap_or_else(|| self.windows().iter().filter_map(Window::kept).collect());
        let windows = self.0.known.borrow_mut().take(windows)?;
        let generation = self.0.generation.get() + 1;
        self.0.generation.set(generation);
        Some((file, generation, windows))
    }

    /// Writes the windows off the main thread, in their turn; `windows`
    /// where they were taken already.
    fn write(&self, windows: Option<Vec<KeptWindow>>) {
        let Some((file, generation, windows)) = self.taken(windows) else {
            return;
        };
        self.0.writing.set(self.0.writing.get() + 1);
        let held = self
            .0
            .application
            .borrow()
            .as_ref()
            .and_then(glib::WeakRef::upgrade)
            .map(|application| application.hold());
        let last = Arc::clone(&self.0.last);
        let session = self.clone();
        glib::MainContext::default().spawn_local(async move {
            let written =
                gio::spawn_blocking(move || written_in_turn(&file, &windows, generation, &last))
                    .await;
            session.written(failure(written));
            drop(held);
        });
    }

    /// Follows a write's end.
    fn written(&self, failure: Option<String>) {
        self.0.writing.set(self.0.writing.get().saturating_sub(1));
        self.said(failure);
    }

    /// Says a write's failure, where it failed.
    fn said(&self, failure: Option<String>) {
        if let Some(failure) = failure {
            atomos_journal::say(
                Priority::Warning,
                &CALCULATOR_SESSION_NOT_WRITTEN,
                format_args!("the windows could not be kept: {failure}"),
            );
            if let Some(window) = self.windows().first() {
                window.toast(&translated(messages::SESSION_UNSAVED));
            }
        }
    }

    /// Whether the open windows hold fewer tabs than a session keeps,
    /// [`MOST_TABS`], so that one more may open.
    #[must_use]
    pub fn has_room(&self) -> bool {
        let tabs: i32 = self
            .windows()
            .iter()
            .map(|window| window.tab_view().n_pages())
            .sum();
        usize::try_from(tabs).is_ok_and(|tabs| tabs < MOST_TABS)
    }

    /// Tells the open windows that their tabs were counted anew: each
    /// offers a new tab in its overview only where one may open.
    pub(crate) fn tabs_counted(&self) {
        let room = self.has_room();
        for window in self.windows() {
            window.room_changed(room);
        }
    }

    /// Says in the first open window that no tab opens, as the windows
    /// hold as many as a session keeps.
    pub(crate) fn said_full(&self) {
        self.windows()
            .first()
            .iter()
            .for_each(|window| window.said_full());
    }

    /// Whether a write is under way or waiting for the changes to settle.
    #[must_use]
    pub fn is_writing(&self) -> bool {
        self.0.writing.get() > 0 || self.0.pending.borrow().is_some()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use atomos_calculator_model::workspace::worksheet::{self, KeptWindow, Worksheet};

    use super::{MOST_SET_ASIDE, aside_names, failure, written_in_turn};

    /// A window of the session with `tabs` empty tabs, its first selected.
    fn window_of(tabs: usize) -> KeptWindow {
        KeptWindow {
            selected: 0,
            sheets: vec![Worksheet::default(); tabs],
        }
    }

    /// The tabs of the session's first window on file.
    fn tabs_on(file: &std::path::Path) -> usize {
        worksheet::read_windows(file)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))[0]
            .sheets
            .len()
    }

    #[test]
    fn a_state_older_than_the_file_s_is_dropped_and_a_newer_one_written() {
        let directory =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let file = directory.path().join("windows");
        let last = Mutex::new(0);
        let wrote = |tabs, generation| {
            written_in_turn(&file, &[window_of(tabs)], generation, &last)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        };
        wrote(2, 2);
        assert_eq!(tabs_on(&file), 2);
        wrote(1, 1);
        assert_eq!(tabs_on(&file), 2, "the older state is dropped");
        wrote(3, 2);
        assert_eq!(tabs_on(&file), 2, "a state as old is dropped");
        wrote(3, 3);
        assert_eq!(tabs_on(&file), 3);
    }

    #[test]
    fn a_write_after_one_that_panicked_takes_its_turn_still() {
        let directory =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let file = directory.path().join("windows");
        let last = Arc::new(Mutex::new(0));
        let held = Arc::clone(&last);
        let panicked = std::thread::spawn(move || {
            let _turn = held.lock();
            panic!("a writer panics in its turn");
        })
        .join();
        assert!(panicked.is_err());
        assert!(last.is_poisoned());
        written_in_turn(&file, &[window_of(1)], 1, &last)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(tabs_on(&file), 1);
    }

    #[test]
    fn a_failed_write_leaves_the_file_s_state_as_it_was() {
        let directory =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // The writer makes the directories it misses, but not one through a
        // file.
        let plain = directory.path().join("plain");
        std::fs::write(&plain, "").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let file = plain.join("windows");
        let last = Mutex::new(4);
        assert!(written_in_turn(&file, &[window_of(1)], 5, &last).is_err());
        assert_eq!(
            *last
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            4
        );
    }

    #[test]
    fn a_file_is_set_aside_under_the_first_of_ninety_nine_names() {
        let names: Vec<String> = aside_names().collect();
        assert_eq!(names.len(), MOST_SET_ASIDE);
        assert_eq!(names[0], "windows.unreadable");
        assert_eq!(names[1], "windows.unreadable.2");
        assert_eq!(names[MOST_SET_ASIDE - 1], "windows.unreadable.99");
    }

    #[test]
    fn a_write_s_end_is_said_whether_it_failed_or_its_thread_panicked() {
        assert_eq!(failure(Ok(Ok(()))), None);
        let refused = failure(Ok(Err(
            atomos_calculator_model::workspace::worksheet::Error::Entry { line: 2 },
        )));
        assert_eq!(
            refused.as_deref(),
            Some("line 2 is no entry of the format here")
        );
        assert_eq!(
            failure(Err(Box::new("lost"))).as_deref(),
            Some("the writing thread panicked: lost")
        );
    }
}

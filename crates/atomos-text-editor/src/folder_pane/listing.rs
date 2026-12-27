// SPDX-License-Identifier: GPL-3.0-or-later

//! One directory's entries, listed without waiting and followed by one
//! file monitor: the list model the folder pane's tree filters and sorts.
//!
//! GTK's own `GtkDirectoryList` is not used: in GTK 4.18.6 it stops
//! following a directory for good once an entry made or changed is gone
//! before GTK has asked about it -- a file made, its mode changed and
//! removed at once, which a build's temporary files do all the time --
//! and from then on shows nothing made or removed there (found by the
//! pane's window test `the_tree_follows_files_and_rules_as_they_change`,
//! 2026-12-22). Here an entry that is gone by the time it is asked about
//! is simply not there.
//!
//! The entries are asked about in batches as GIO enumerates the directory;
//! the monitor, started first so that nothing made meanwhile is missed,
//! has an entry made, moved in, renamed to, written whole or changed in its
//! attributes asked about again, and one removed, moved out or renamed
//! from taken out. Each answer is taken only where no later event about
//! the same name came meanwhile, so that a slow answer about a file since
//! removed does not bring it back; an entry that could not be asked about
//! is left as it was, as its removal's own event follows. Likewise an
//! entry the enumeration found is taken only where the monitor said
//! nothing of its name since the enumeration began: what the monitor
//! heard is newer, and its own asking decides.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::rc::{Rc, Weak};

use gio::prelude::*;

/// What the tree asks of each entry: its name, the name shown, its type,
/// whether it is hidden, whether it is a symbolic link and its symbolic
/// icon.
const ATTRIBUTES: &str = "standard::name,standard::display-name,standard::type,standard::is-hidden,standard::is-symlink,standard::symbolic-icon";

/// The attribute that holds an entry's file, as `GtkDirectoryList` names it.
pub(super) const FILE_ATTRIBUTE: &str = "standard::file";

/// What is told the name of an entry made, changed or removed.
type Changed = Box<dyn Fn(&OsStr)>;

/// What is told why a directory could not be enumerated.
type Failed = Box<dyn Fn(&glib::Error)>;

/// How many entries are asked about at once while the directory is
/// enumerated.
const BATCH: i32 = 256;

/// A directory's entries, followed.
pub(super) struct Listing {
    /// The directory.
    file: gio::File,
    /// The entries, `gio::FileInfo`s each with its file.
    store: gio::ListStore,
    /// The names of the entries in the store.
    names: RefCell<HashSet<OsString>>,
    /// For each name an answer about is awaited, the number of the event
    /// that asked: an answer is taken only while it is still the latest.
    asked: RefCell<HashMap<OsString, u64>>,
    /// The number of the latest event.
    events: Cell<u64>,
    /// Whether the directory is still being enumerated.
    enumerating: Cell<bool>,
    /// The names the monitor said something of while the directory is
    /// enumerated, which the enumeration's own findings leave alone.
    heard_names: RefCell<HashSet<OsString>>,
    /// The directory's monitor.
    monitor: RefCell<Option<gio::FileMonitor>>,
    /// Told the name of each entry made, changed or removed.
    changed: RefCell<Option<Changed>>,
    /// Told why the directory could not be enumerated.
    failed: RefCell<Option<Failed>>,
}

impl std::fmt::Debug for Listing {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Listing")
            .field("file", &self.file.uri())
            .field("entries", &self.store.n_items())
            .finish_non_exhaustive()
    }
}

impl Listing {
    /// The entries of `file`, enumerated from now on and followed.
    pub(super) fn new(file: &gio::File) -> Rc<Self> {
        let listing = Rc::new(Self {
            file: file.clone(),
            store: gio::ListStore::new::<gio::FileInfo>(),
            names: RefCell::default(),
            asked: RefCell::default(),
            events: Cell::new(0),
            enumerating: Cell::new(true),
            heard_names: RefCell::default(),
            monitor: RefCell::new(None),
            changed: RefCell::new(None),
            failed: RefCell::new(None),
        });
        if let Ok(monitor) =
            file.monitor_directory(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE)
        {
            monitor.connect_changed(glib::clone!(
                #[weak]
                listing,
                move |_, file, other, event| listing.heard(file, other, event)
            ));
            listing.monitor.replace(Some(monitor));
        }
        glib::spawn_future_local(enumerated(Rc::downgrade(&listing), file.clone()));
        listing
    }

    /// The entries, as a list model.
    pub(super) fn model(&self) -> gio::ListModel {
        self.store.clone().upcast()
    }

    /// Has `changed` told the name of each entry made, changed or removed.
    pub(super) fn connect_changed(&self, changed: impl Fn(&OsStr) + 'static) {
        self.changed.replace(Some(Box::new(changed)));
    }

    /// Has `failed` told why the directory could not be enumerated.
    pub(super) fn connect_failed(&self, failed: impl Fn(&glib::Error) + 'static) {
        self.failed.replace(Some(Box::new(failed)));
    }

    /// The monitor's `event` about `file`, `other` the name it was renamed
    /// to where it was.
    fn heard(
        self: &Rc<Self>,
        file: &gio::File,
        other: Option<&gio::File>,
        event: gio::FileMonitorEvent,
    ) {
        let (forgotten, asked) = effects(event, file, other);
        if let Some(file) = forgotten {
            self.forget(file);
        }
        if let Some(file) = asked {
            self.ask(file);
        }
    }

    /// Asks about `file` again, and takes the answer where it is still
    /// the latest and there is one.
    fn ask(self: &Rc<Self>, file: &gio::File) {
        let name = name_of(file);
        let event = self.next_event(&name);
        self.asked.borrow_mut().insert(name.clone(), event);
        let listing = Rc::downgrade(self);
        let file = file.clone();
        glib::spawn_future_local(async move {
            let answer = file
                .query_info_future(
                    ATTRIBUTES,
                    gio::FileQueryInfoFlags::NONE,
                    glib::Priority::DEFAULT,
                )
                .await
                .ok();
            listing
                .upgrade()
                .filter(|listing| listing.asked.borrow().get(&name) == Some(&event))
                .zip(answer)
                .into_iter()
                .for_each(|(listing, info)| listing.answered(&name, &file, &info));
        });
    }

    /// The answer about the entry `name`.
    fn answered(&self, name: &OsStr, file: &gio::File, info: &gio::FileInfo) {
        self.asked.borrow_mut().remove(name);
        info.set_attribute_object(FILE_ATTRIBUTE, file);
        self.put(name, info);
        self.tell(name);
    }

    /// `file` is gone: its entry is taken out, and an answer about it still
    /// awaited is not taken.
    fn forget(&self, file: &gio::File) {
        let name = name_of(file);
        self.next_event(&name);
        self.asked.borrow_mut().remove(&name);
        self.take_out(&name);
        self.tell(&name);
    }

    /// The number of a new event about `name`, kept while the directory
    /// is enumerated.
    fn next_event(&self, name: &OsStr) -> u64 {
        if self.enumerating.get() {
            self.heard_names.borrow_mut().insert(name.to_owned());
        }
        let event = self.events.get().wrapping_add(1);
        self.events.set(event);
        event
    }

    /// Puts `info` in the store as the entry `name`, in place of the one it
    /// had.
    fn put(&self, name: &OsStr, info: &gio::FileInfo) {
        match self.position(name) {
            Some(position) => self.store.splice(position, 1, std::slice::from_ref(info)),
            None => self.store.append(info),
        }
        self.names.borrow_mut().insert(name.to_owned());
    }

    /// Takes the entry `name` out of the store, where it is there.
    fn take_out(&self, name: &OsStr) {
        if self.names.borrow_mut().remove(name)
            && let Some(position) = self.position(name)
        {
            self.store.remove(position);
        }
    }

    /// The position of the entry `name` in the store.
    fn position(&self, name: &OsStr) -> Option<u32> {
        (0..self.store.n_items()).find(|position| {
            self.store
                .item(*position)
                .and_downcast::<gio::FileInfo>()
                .is_some_and(|info| info.name().as_os_str() == name)
        })
    }

    /// Tells that the entry `name` changed.
    fn tell(&self, name: &OsStr) {
        if let Some(changed) = &*self.changed.borrow() {
            changed(name);
        }
    }

    /// Takes a batch of entries the enumeration found, appended at once,
    /// but those the monitor said something of meanwhile.
    fn found(&self, enumerator: &gio::FileEnumerator, infos: &[gio::FileInfo]) {
        let heard = self.heard_names.borrow();
        let fresh: Vec<gio::FileInfo> = infos
            .iter()
            .filter(|info| !heard.contains(info.name().as_os_str()))
            .cloned()
            .collect();
        drop(heard);
        for info in &fresh {
            info.set_attribute_object(FILE_ATTRIBUTE, &enumerator.child(info));
            self.names.borrow_mut().insert(info.name().into_os_string());
        }
        self.store.extend_from_slice(&fresh);
    }

    /// The enumeration ended, with the failure that ended it where one
    /// did, which is told.
    fn ended(&self, failure: Option<&glib::Error>) {
        self.enumerating.set(false);
        self.heard_names.borrow_mut().clear();
        if let (Some(error), Some(failed)) = (failure, &*self.failed.borrow()) {
            failed(error);
        }
    }
}

/// The name of `file`, an entry the monitor told of: a file of the
/// directory, which has one.
fn name_of(file: &gio::File) -> OsString {
    file.basename().unwrap_or_default().into_os_string()
}

/// What the monitor's `event` about `file` does: the entry it takes out,
/// and the one it asks about again -- `other`, for a rename, the name it
/// was renamed to.
fn effects<'a>(
    event: gio::FileMonitorEvent,
    file: &'a gio::File,
    other: Option<&'a gio::File>,
) -> (Option<&'a gio::File>, Option<&'a gio::File>) {
    match event {
        gio::FileMonitorEvent::Created
        | gio::FileMonitorEvent::MovedIn
        | gio::FileMonitorEvent::ChangesDoneHint
        | gio::FileMonitorEvent::AttributeChanged => (None, Some(file)),
        gio::FileMonitorEvent::Deleted | gio::FileMonitorEvent::MovedOut => (Some(file), None),
        gio::FileMonitorEvent::Renamed => (Some(file), other),
        _ => (None, None),
    }
}

/// Enumerates the directory of `listing` into it, a batch at a time, until
/// it is done or the listing is gone; its end is told, with the failure
/// that ended it.
async fn enumerated(listing: Weak<Listing>, file: gio::File) {
    let result = async {
        let enumerator = file
            .enumerate_children_future(
                ATTRIBUTES,
                gio::FileQueryInfoFlags::NONE,
                glib::Priority::DEFAULT,
            )
            .await?;
        loop {
            let infos = enumerator
                .next_files_future(BATCH, glib::Priority::DEFAULT)
                .await?;
            let Some(open) = listing.upgrade().filter(|_| !infos.is_empty()) else {
                return Ok::<(), glib::Error>(());
            };
            open.found(&enumerator, &infos);
        }
    }
    .await;
    listing
        .upgrade()
        .into_iter()
        .for_each(|listing| listing.ended(result.as_ref().err()));
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::rc::Rc;

    use atomos_desktop_testkit::wait::until_undrained_on;
    use gio::prelude::*;

    use super::{Listing, effects};

    /// The names `listing` holds, in its order.
    fn names(listing: &Listing) -> Vec<String> {
        (0..listing.store.n_items())
            .filter_map(|position| listing.store.item(position).and_downcast::<gio::FileInfo>())
            .map(|info| info.name().to_string_lossy().into_owned())
            .collect()
    }

<<<<<<< 0f483eae02
    /// Runs `context`, the thread's own, until `done` holds, within the
    /// timeout of an answer, by `atomos_desktop_testkit::main_loop::waited_on`:
    /// blocked in its poll between looks, woken by the dispatch that changes
    /// what `done` reads -- the enumeration's and the queries' answers -- or
    /// by the bound; what is found holding only when the bound woke it fails
    /// as late.
    fn until(context: &glib::MainContext, what: &str, done: impl Fn() -> bool) {
        atomos_desktop_testkit::main_loop::waited_on(context, Timeout::Answer, done)
            .unwrap_or_else(|missed| panic!("{what} {}", atomos_error::said(&missed)));
    }

||||||| 9cf6fc58702b
    /// Runs `context` until `done`, within the timeout of an answer.
    fn until(context: &glib::MainContext, what: &str, done: impl Fn() -> bool) {
        let deadline = Instant::now() + Timeout::Answer.duration();
        while !done() {
            assert!(Instant::now() < deadline, "{what} did not happen");
            if !context.iteration(false) {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/pauses.tsv): the main context turned, every 5 ms while idle, until it holds; the event it should wait on instead: iteration(true), its timeout a source of the remaining bound"
                )]
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

=======
>>>>>>> caa90019f4
    /// What the monitor says of a name while the directory is enumerated
    /// is newer than what the enumeration, begun before, finds of it: an
    /// entry the monitor said was removed is not brought back by the
    /// enumeration, and one asked about again replaces the one listed; a
    /// listing without a handler is told nothing, and its debug form names
    /// its directory (requirement: the tree follows the folder, M12.22;
    /// technique: state transition, the monitor's event put before the
    /// enumeration's answer -- with a real monitor a race; oracle: the
    /// listing's rule that the monitor's word on a name is the newer).
    #[test]
    fn what_the_monitor_says_during_the_enumeration_is_newer_than_it() {
        let scratch =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for name in ["gone", "kept"] {
            std::fs::write(scratch.path().join(name), name)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let directory = gio::File::for_path(scratch.path());
                let listing: Rc<Listing> = Listing::new(&directory);
                assert!(format!("{listing:?}").contains(directory.uri().as_str()));
                listing.heard(
                    &directory.child("gone"),
                    None,
                    gio::FileMonitorEvent::Deleted,
                );
                until_undrained_on(&context, "the enumeration's end", || {
                    !listing.enumerating.get()
                });
                assert_eq!(names(&listing), ["kept"], "a removed entry brought back");
                listing.heard(
                    &directory.child("kept"),
                    None,
                    gio::FileMonitorEvent::AttributeChanged,
                );
                until_undrained_on(&context, "the answer", || listing.asked.borrow().is_empty());
                assert_eq!(names(&listing), ["kept"], "an entry asked again doubled");
                assert!(!listing.names.borrow().contains(&OsString::from("gone")));
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    /// Each event of a directory's monitor takes an entry out, asks about
    /// one again, both for a rename, or does nothing -- a write in progress,
    /// which the write's end follows, and the volume's own events
    /// (requirement: the tree follows the folder, M12.22; technique:
    /// partition over GIO's monitor events; oracle: GIO's documentation of
    /// each event).
    #[test]
    fn every_monitor_event_takes_out_asks_again_or_does_nothing() {
        let file = gio::File::for_path("/folder/old");
        let other = gio::File::for_path("/folder/new");
        let effect = |event| {
            let (forgotten, asked) = effects(event, &file, Some(&other));
            (
                forgotten.map(|file| file.uri().to_string()),
                asked.map(|file| file.uri().to_string()),
            )
        };
        let old = Some(file.uri().to_string());
        let new = Some(other.uri().to_string());
        for event in [
            gio::FileMonitorEvent::Created,
            gio::FileMonitorEvent::MovedIn,
            gio::FileMonitorEvent::ChangesDoneHint,
            gio::FileMonitorEvent::AttributeChanged,
        ] {
            assert_eq!(effect(event), (None, old.clone()), "{event:?}");
        }
        for event in [
            gio::FileMonitorEvent::Deleted,
            gio::FileMonitorEvent::MovedOut,
        ] {
            assert_eq!(effect(event), (old.clone(), None), "{event:?}");
        }
        assert_eq!(effect(gio::FileMonitorEvent::Renamed), (old.clone(), new));
        for event in [
            gio::FileMonitorEvent::Changed,
            gio::FileMonitorEvent::PreUnmount,
            gio::FileMonitorEvent::Unmounted,
            gio::FileMonitorEvent::Moved,
        ] {
            assert_eq!(effect(event), (None, None), "{event:?}");
        }
    }
}

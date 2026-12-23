// SPDX-License-Identifier: GPL-3.0-or-later

//! What a window browses: the place shown -- a folder, Recent, Starred or
//! the trash -- its items, its history, and a search of it (GNOME Files
//! 52.alpha's `NautilusWindowSlot`, `src/nautilus-window-slot.c`, with what
//! `src/nautilus-directory.c` and `src/nautilus-search-engine.c` give it).
//! The window's `ViewModel` (the rulebook, R4.2): it holds no widget, and the
//! window binds to its properties and its list.
//!
//! Every read runs off the main thread (R12.4) and listens to the flag the
//! next place, query or reload raises (R12.3); a result that comes back
//! for a place no longer shown is dropped. Every read is a look for the
//! view, an operation of the application's (R23.5, `Scope::View`), which
//! the operations indicator and the view's loading page show past a second
//! and whose Cancel raises the read's flag; it ends as the read ends, as it
//! fails, or as cancelled where the next read takes its place or the window
//! goes. A folder shown is watched, and read again a moment after it
//! changes (R22.4).

mod imp;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::operations::{Operation, Operations, Scope};
use atomos_desktop_kit::worker;
use atomos_files_model::listing::{self, Entry, Kind};
use atomos_files_model::location::Location;
use atomos_files_model::messages::Text;
use atomos_files_model::order::{self, Sorted};
use atomos_files_model::search::{self, Hit, Query, SearchBounds};
use atomos_files_model::starred::Starred;
use atomos_files_model::trash::Trash;
use atomos_gettext::Message;

use crate::item::Item;
use crate::messages::{self, said, translated};
use crate::settings::SortColumn;

/// How long a search may run before it stops with what it found.
pub const SEARCH_TIME: Duration = Duration::from_secs(30);
/// How many hits a search lists at most.
pub const SEARCH_RESULTS: usize = 10_000;
/// How many hits a search hands the main thread at once.
pub const SEARCH_BATCH: usize = 64;
/// How many folders deep a search goes.
pub const SEARCH_DEPTH: usize = 64;
/// How long after a change the folder is read again: a burst of changes
/// -- a copy writing many files -- is read once.
pub const SETTLE: Duration = Duration::from_millis(250);
/// How many recent files Recent lists.
pub const RECENT_FILES: usize = 1_000;
/// How many items the trash lists.
pub const TRASH_ITEMS: usize = 100_000;

/// What a view shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosFilesState")]
pub enum State {
    /// The place is being read.
    #[default]
    Loading,
    /// Its items.
    Items,
    /// The place holds nothing.
    Empty,
    /// The search found nothing.
    NoResults,
    /// The place could not be read.
    Failed,
    /// Its read was cancelled, by its Cancel in the operations indicator.
    Cancelled,
}

glib::wrapper! {
    /// The place a window shows, its items and its history.
    pub struct Browser(ObjectSubclass<imp::Browser>);
}

/// An item read off the main thread: its path, entry, content type and
/// the location a view of many folders writes.
type Read = (PathBuf, Entry, String, String);

/// Why a place could not be read, in the person's words.
type Unread = String;

/// A read as it begins: its generation, which a later read's replaces,
/// and its operation.
struct Begun {
    /// The generation of the read.
    generation: u64,
    /// The read's operation.
    operation: Operation,
}

impl Browser {
    /// A browser of `home`'s files, showing nothing yet, whose reads are
    /// operations of `operations`: the application's.
    #[must_use]
    pub fn new(home: &Path, operations: &Operations) -> Self {
        let browser: Self = glib::Object::builder()
            .property("operations", operations)
            .build();
        browser.imp().home.replace(home.to_path_buf());
        browser
    }

    /// Gives the filter and the sort over the items their functions.
    fn made(&self) {
        let imp = self.imp();
        imp.filter.set_filter_func(glib::clone!(
            #[weak(rename_to = browser)]
            self,
            #[upgrade_or]
            true,
            move |object| {
                browser.show_hidden()
                    || object
                        .downcast_ref::<Item>()
                        .is_none_or(|item| !item.hidden())
            }
        ));
        imp.sorter.set_sort_func(glib::clone!(
            #[weak(rename_to = browser)]
            self,
            #[upgrade_or]
            gtk::Ordering::Equal,
            move |a, b| browser.compared(a, b)
        ));
    }

    /// The items the views show: the place's, the hidden ones left out
    /// unless shown, sorted.
    #[must_use]
    pub fn items(&self) -> gio::ListModel {
        self.imp().sorted.clone().upcast()
    }

    /// The place shown.
    #[must_use]
    pub fn place(&self) -> Location {
        self.imp().place.borrow().clone()
    }

    /// The folder shown; none in Recent, Starred and the trash.
    #[must_use]
    pub fn folder(&self) -> Option<PathBuf> {
        match &*self.imp().place.borrow() {
            Location::Folder(folder) => Some(folder.clone()),
            _ => None,
        }
    }

    /// The person's home folder.
    #[must_use]
    pub fn home(&self) -> PathBuf {
        self.imp().home.borrow().clone()
    }

    /// Sorts the items by `column`, reversed or not.
    pub fn set_sort(&self, column: SortColumn, reversed: bool) {
        let imp = self.imp();
        if imp.sort.replace((column, reversed)) != (column, reversed) {
            imp.sorter.changed(gtk::SorterChange::Different);
        }
    }

    /// What the items sort by, and whether reversed.
    #[must_use]
    pub fn sort(&self) -> (SortColumn, bool) {
        self.imp().sort.get()
    }

    /// The order of two items, as the model sorts: folders first, then by
    /// the column.
    fn compared(&self, a: &glib::Object, b: &glib::Object) -> gtk::Ordering {
        let (Some(a), Some(b)) = (a.downcast_ref::<Item>(), b.downcast_ref::<Item>()) else {
            return gtk::Ordering::Equal;
        };
        let (column, reversed) = self.sort();
        let (a_name, b_name, a_kind, b_kind) = (a.name(), b.name(), a.kind(), b.kind());
        order::compare(
            &sorted(a, &a_name, &a_kind),
            &sorted(b, &b_name, &b_kind),
            column.key(),
            reversed,
            true,
        )
        .into()
    }

    /// Whether it has gone nowhere since it was made: no place before or
    /// after the one it shows.
    #[must_use]
    pub fn untouched(&self) -> bool {
        let imp = self.imp();
        imp.back.borrow().is_empty() && imp.forward.borrow().is_empty()
    }

    /// Goes to `place`, the place shown so far kept in the history. The
    /// place shown again is read again only where it failed; a browser that
    /// has read nothing yet reads whatever it is sent to, the place it
    /// starts at (Recent) too.
    pub fn go(&self, place: Location) {
        let imp = self.imp();
        if *imp.place.borrow() == place
            && imp.generation.get() > 0
            && !matches!(imp.state.get(), State::Failed | State::Cancelled)
        {
            return;
        }
        let previous = imp.place.replace(place);
        if imp.generation.get() > 0 {
            imp.back.borrow_mut().push(previous);
        }
        imp.forward.borrow_mut().clear();
        self.shown();
    }

    /// Goes back to the place before.
    pub fn back(&self) {
        let imp = self.imp();
        let Some(place) = imp.back.borrow_mut().pop() else {
            return;
        };
        let previous = imp.place.replace(place);
        imp.forward.borrow_mut().push(previous);
        self.shown();
    }

    /// Goes forward to the place after.
    pub fn forward(&self) {
        let imp = self.imp();
        let Some(place) = imp.forward.borrow_mut().pop() else {
            return;
        };
        let previous = imp.place.replace(place);
        imp.back.borrow_mut().push(previous);
        self.shown();
    }

    /// Goes up to the folder above the folder shown.
    pub fn up(&self) {
        if let Some(parent) = self
            .folder()
            .and_then(|folder| folder.parent().map(Path::to_path_buf))
        {
            self.go(Location::Folder(parent));
        }
    }

    /// Says the place shown and reads it: the path bar's crumbs, the
    /// title, the history's buttons; the search ends.
    fn shown(&self) {
        let imp = self.imp();
        let place = self.place();
        let home = self.home();
        let (root_label, root_icon, location, title) = match &place {
            Location::Folder(folder) => {
                let name = folder.file_name().map_or_else(
                    || translated(messages::COMPUTER),
                    |name| name.to_string_lossy().into_owned(),
                );
                match folder.strip_prefix(&home) {
                    Ok(below) => (
                        translated(messages::HOME),
                        "user-home-symbolic",
                        format!("/{}", below.to_string_lossy()),
                        if below.as_os_str().is_empty() {
                            translated(messages::HOME)
                        } else {
                            name
                        },
                    ),
                    Err(_) => (
                        translated(messages::COMPUTER),
                        "drive-harddisk-symbolic",
                        folder.to_string_lossy().into_owned(),
                        name,
                    ),
                }
            }
            Location::Recent => (
                translated(messages::RECENT),
                "document-open-recent-symbolic",
                "/".into(),
                translated(messages::RECENT),
            ),
            Location::Starred => (
                translated(messages::STARRED),
                "starred-symbolic",
                "/".into(),
                translated(messages::STARRED),
            ),
            Location::Trash => (
                translated(messages::TRASH),
                "user-trash-symbolic",
                "/".into(),
                translated(messages::TRASH),
            ),
        };
        self.set_root_label(root_label);
        self.set_root_icon_name(root_icon);
        self.set_location(location);
        self.set_title(title);
        self.set_can_go_back(!imp.back.borrow().is_empty());
        self.set_can_go_forward(!imp.forward.borrow().is_empty());
        self.set_can_go_up(
            self.folder()
                .is_some_and(|folder| folder.parent().is_some()),
        );
        self.set_folder_shown(self.folder().is_some());
        if !imp.query.borrow().is_empty() {
            imp.query.replace(String::new());
            self.notify_query();
        }
        self.watched();
        self.reload();
    }

    /// The location a path bar's crumb or entry names, under the root the
    /// place shows: a folder below home or below `/`.
    #[must_use]
    pub fn crumb(&self, location: &str) -> Location {
        let below = location.trim_start_matches('/');
        match self.place() {
            Location::Folder(folder) => {
                let home = self.home();
                let root = if folder.starts_with(&home) {
                    home
                } else {
                    PathBuf::from("/")
                };
                Location::Folder(if below.is_empty() {
                    root
                } else {
                    root.join(below)
                })
            }
            other => other,
        }
    }

    /// Reads the place shown again, or searches it where a query is set,
    /// as an operation in place of the read before.
    pub fn reload(&self) {
        let imp = self.imp();
        imp.cancel.borrow().store(true, Ordering::Relaxed);
        let cancel = Arc::new(AtomicBool::new(false));
        imp.cancel.replace(Arc::clone(&cancel));
        let generation = imp.generation.get() + 1;
        imp.generation.set(generation);
        self.set_state(State::Loading);
        self.set_incomplete(false);
        let query = Query::new(&imp.query.borrow());
        let place = self.place();
        let searching = matches!(place, Location::Folder(_)) && query.is_some();
        let operation = self.begun(
            if searching {
                messages::SEARCHING
            } else {
                messages::LOADING
            },
            &cancel,
        );
        let read = Begun {
            generation,
            operation,
        };
        match (&place, query) {
            (Location::Folder(folder), Some(query)) => {
                self.searched(folder.clone(), query, cancel, &read);
            }
            (Location::Folder(folder), None) => {
                let folder = folder.clone();
                self.read(read, move || read_folder(&folder, &cancel));
            }
            (Location::Starred, _) => {
                let starred = starred_file();
                self.read(read, move || read_starred(&starred, &cancel));
            }
            (Location::Trash, _) => {
                let trash = Trash::home(&glib::user_data_dir());
                self.read(read, move || read_trash(&trash));
            }
            (Location::Recent, _) => {
                let paths: Vec<PathBuf> = gtk::RecentManager::default()
                    .items()
                    .iter()
                    .filter_map(|info| gio::File::for_uri(&info.uri()).path())
                    .take(RECENT_FILES)
                    .collect();
                self.read(read, move || Ok(read_paths(&paths, &cancel)));
            }
        }
    }

    /// Runs `work` off the main thread as the `read` begun, and lists what
    /// it read where the place is still the one it read.
    fn read<F>(&self, read: Begun, work: F)
    where
        F: FnOnce() -> Result<Vec<Read>, Unread> + Send + 'static,
    {
        let starred = starred_file();
        let Begun {
            generation,
            operation,
        } = read;
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = browser)]
            self,
            async move {
                let read = gio::spawn_blocking(move || {
                    work().map(|read| marked(read, Starred::load(&starred).ok().as_ref()))
                })
                .await;
                if browser.imp().generation.get() != generation {
                    return;
                }
                // A read cancelled says so, whatever it found before it
                // stopped: a folder it could not list to its end is not
                // shown as empty.
                if operation.cancellable().is_cancelled() {
                    browser.stopped_short(&operation);
                    return;
                }
                match read
                    .unwrap_or_else(|_| Err(translated(atomos_files_model::messages::TROUBLE)))
                {
                    Ok(read) => {
                        browser.ended(&operation, None);
                        browser.listed(&read, true);
                    }
                    Err(why) => {
                        browser.ended(&operation, Some(&why));
                        browser.imp().store.remove_all();
                        browser.set_failure(why);
                        browser.set_state(State::Failed);
                    }
                }
            }
        ));
    }

    /// Starts the operation of the read that begins, titled `title`, whose
    /// Cancel raises `cancel`; the read before, whose result is dropped,
    /// ends as cancelled.
    fn begun(&self, title: Message, cancel: &Arc<AtomicBool>) -> Operation {
        let imp = self.imp();
        if let Some(before) = imp.operation.take() {
            before.cancelled();
        }
        let operation = read_operation(&self.operations(), title, cancel);
        imp.operation.replace(Some(operation.clone()));
        self.notify_operation();
        operation
    }

    /// Ends the read whose `operation` was cancelled -- a listing or a
    /// search -- as cancelled, whatever it found before it stopped: what
    /// it could not read to its end is shown neither as empty nor as
    /// complete.
    fn stopped_short(&self, operation: &Operation) {
        self.ended(operation, None);
        self.imp().store.remove_all();
        self.set_state(State::Cancelled);
    }

    /// Ends the read's `operation`: cancelled where it was, failed saying
    /// `failure` where it failed, else done.
    fn ended(&self, operation: &Operation, failure: Option<&str>) {
        self.imp().operation.replace(None);
        self.notify_operation();
        if operation.cancellable().is_cancelled() {
            operation.cancelled();
        } else if let Some(why) = failure {
            operation.fail(why);
        } else {
            operation.finish();
        }
    }

    /// Lists `read` in place of the items, or after them where it is no
    /// `first` batch.
    fn listed(&self, read: &[(Read, bool)], first: bool) {
        let imp = self.imp();
        let items: Vec<Item> = read
            .iter()
            .map(|((path, entry, content_type, location), starred)| {
                let item = Item::new(path, entry, content_type, location);
                item.set_starred(*starred);
                item
            })
            .collect();
        if first {
            imp.store.splice(0, imp.store.n_items(), &items);
        } else {
            imp.store.extend_from_slice(&items);
        }
        self.stated();
    }

    /// Says what the view shows: its items, or why there are none.
    fn stated(&self) {
        let imp = self.imp();
        if matches!(self.state(), State::Failed) {
            return;
        }
        let shown = imp.filtered.n_items();
        self.set_state(match (shown, imp.query.borrow().is_empty()) {
            (0, true) => State::Empty,
            (0, false) => State::NoResults,
            _ => State::Items,
        });
    }

    /// Searches `folder` and below it for `query` as the `read` begun, its
    /// hits listed in batches as they are found. The search's worker thread
    /// holds neither the browser nor the read's operation: its batches
    /// reach the browser on the main thread through the kit's worker
    /// (R12.5), so that a window closed while it searches lets the browser
    /// go on the main thread, and the search stops (R12.3). The operation
    /// is held there, on the main thread, until the search ends: a read
    /// that replaced it has ended it and raised the generation, so that
    /// what this one still finds is dropped.
    fn searched(&self, folder: PathBuf, query: Query, cancel: Arc<AtomicBool>, read: &Begun) {
        let generation = read.generation;
        let operation = read.operation.clone();
        let imp = self.imp();
        imp.store.remove_all();
        let bounds = SearchBounds {
            hidden: self.show_hidden(),
            results: SEARCH_RESULTS,
            depth: SEARCH_DEPTH,
            deadline: Instant::now().checked_add(SEARCH_TIME),
        };
        let starred = starred_file();
        let stop = Arc::clone(&cancel);
        let search = move |batches: &worker::Sender<Vec<(Read, bool)>>| {
            let kept = Starred::load(&starred).ok();
            let mut batch = Vec::new();
            let outcome = search::search(&folder, &query, &bounds, &stop, &mut |hit: Hit| {
                let location = hit
                    .path
                    .parent()
                    .map_or_else(String::new, |parent| parent.to_string_lossy().into_owned());
                let content_type = content_type(&hit.path, &hit.entry);
                batch.push((hit.path, hit.entry, content_type, location));
                if batch.len() >= SEARCH_BATCH {
                    batches.send(marked(std::mem::take(&mut batch), kept.as_ref()));
                }
            });
            // A search cut short by its bounds says so; one cancelled is
            // no longer shown.
            let incomplete = matches!(
                outcome,
                Ok(search::Outcome::Truncated | search::Outcome::PastDeadline)
            );
            (marked(batch, kept.as_ref()), incomplete)
        };
        let batches = operation.clone();
        let ran = worker::run_for(self, cancel, search, move |browser, batch| {
            browser.found(generation, &batches, &batch, None);
        });
        // Its hits are listed at idle priority, after input and timers: a
        // search that ends as the loading page's second passes shows that
        // page first, whichever of the two the main loop finds first.
        let context = glib::MainContext::ref_thread_default();
        context.spawn_local_with_priority(glib::Priority::DEFAULT_IDLE, async move {
            if let Some((browser, ended)) = ran.await {
                // A search whose worker panicked, which the kit has said to
                // the journal, ended before its end: what it found is shown,
                // and said to be incomplete (R12.2).
                let (rest, incomplete) = ended.unwrap_or((Vec::new(), true));
                browser.found(generation, &operation, &rest, Some(incomplete));
            }
        });
    }

    /// Lists a search's `batch`, where it is still the search shown; at
    /// its end, `done` says whether its bounds cut it short, and a search
    /// whose `operation` was cancelled ends as a read cancelled does.
    fn found(
        &self,
        generation: u64,
        operation: &Operation,
        batch: &[(Read, bool)],
        done: Option<bool>,
    ) {
        if self.imp().generation.get() != generation {
            return;
        }
        self.listed(batch, false);
        if let Some(incomplete) = done {
            if operation.cancellable().is_cancelled() {
                self.stopped_short(operation);
                return;
            }
            self.set_incomplete(incomplete);
            self.ended(operation, None);
        }
    }

    /// Watches the folder shown, and reads it again a moment after it
    /// changes.
    fn watched(&self) {
        let imp = self.imp();
        self.unwatched();
        let Some(folder) = self.folder() else {
            return;
        };
        // GIO answers a monitor for any path, one that never fires where
        // nothing can be watched.
        let monitor = gio::File::for_path(&folder)
            .monitor_directory(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE)
            .inspect(|monitor| {
                monitor.connect_changed(glib::clone!(
                    #[weak(rename_to = browser)]
                    self,
                    move |_, _, _, _| browser.changed()
                ));
            })
            .ok();
        imp.monitor.replace(monitor);
    }

    /// Reads the folder again once its changes have settled.
    fn changed(&self) {
        let imp = self.imp();
        if imp.pending.borrow().is_some() {
            return;
        }
        let source = glib::timeout_add_local_once(
            SETTLE,
            glib::clone!(
                #[weak(rename_to = browser)]
                self,
                move || {
                    browser.imp().pending.replace(None);
                    browser.reload();
                }
            ),
        );
        imp.pending.replace(Some(source));
    }

    /// Ends the work for the place, its operation as cancelled and what it
    /// would still find dropped, and its watch: the window goes.
    pub(crate) fn stopped(&self) {
        let imp = self.imp();
        imp.cancel.borrow().store(true, Ordering::Relaxed);
        imp.generation.set(imp.generation.get() + 1);
        if let Some(operation) = imp.operation.take() {
            operation.cancelled();
            self.notify_operation();
        }
        self.unwatched();
    }

    /// Ends the watch of the place left, and the reading again it asked
    /// for: a reading that waits would read the place gone to instead.
    fn unwatched(&self) {
        let imp = self.imp();
        if let Some(monitor) = imp.monitor.take() {
            monitor.cancel();
        }
        if let Some(source) = imp.pending.take() {
            source.remove();
        }
    }
}

/// What the model sorts of `item`, whose name and type description are
/// `name` and `kind`.
fn sorted<'a>(item: &Item, name: &'a str, kind: &'a str) -> Sorted<'a> {
    let modified = item.modified();
    Sorted {
        name,
        folder: item.folder(),
        size: item.size(),
        modified: (modified != i64::MIN).then_some(modified),
        kind,
    }
}

/// `read`, each marked whether it is starred in `kept`, the list of
/// starred files; none where the list could not be read.
fn marked(read: Vec<Read>, kept: Option<&Starred>) -> Vec<(Read, bool)> {
    read.into_iter()
        .map(|read| {
            let starred = kept.is_some_and(|kept| kept.contains(&read.0));
            (read, starred)
        })
        .collect()
}

/// Where the starred files are kept.
#[must_use]
pub fn starred_file() -> PathBuf {
    glib::user_data_dir()
        .join(crate::messages::DOMAIN)
        .join("starred")
}

/// The content type of `path`, whose entry is `entry`: a folder's, or the
/// one its name says, as GIO guesses it without reading the file.
#[must_use]
pub fn content_type(path: &Path, entry: &Entry) -> String {
    match entry.kind {
        Kind::Folder | Kind::Link { to_folder: true } => "inode/directory".to_owned(),
        _ => gio::content_type_guess(Some(path), None).0.to_string(),
    }
}

/// The entries of `folder`.
fn read_folder(folder: &Path, cancel: &AtomicBool) -> Result<Vec<Read>, Unread> {
    let listing = listing::read(folder, &listing::Bounds::DEFAULT, cancel).map_err(|error| {
        error.text().map_or_else(
            || translated(atomos_files_model::messages::TROUBLE),
            |text| said(&text),
        )
    })?;
    Ok(listing
        .entries
        .into_iter()
        .map(|entry| {
            let path = folder.join(&entry.name);
            let content_type = content_type(&path, &entry);
            (path, entry, content_type, String::new())
        })
        .collect())
}

/// The entries of `paths`, each with the folder it is in; a path that is
/// gone is left out.
fn read_paths(paths: &[PathBuf], cancel: &AtomicBool) -> Vec<Read> {
    paths
        .iter()
        .take_while(|_| !cancel.load(Ordering::Relaxed))
        .filter_map(|path| {
            let entry = listing::entry(path).ok()?;
            let content_type = content_type(path, &entry);
            let location = path
                .parent()
                .map_or_else(String::new, |parent| parent.to_string_lossy().into_owned());
            Some((path.clone(), entry, content_type, location))
        })
        .collect()
}

/// The starred files kept in `file`.
fn read_starred(file: &Path, cancel: &AtomicBool) -> Result<Vec<Read>, Unread> {
    let starred = Starred::load(file).map_err(|error| {
        said(&Text::with(
            atomos_files_model::messages::UNHANDLED_ERROR,
            &[&atomos_error::said(&error)],
        ))
    })?;
    let paths: Vec<PathBuf> = starred.iter().map(Path::to_path_buf).collect();
    Ok(read_paths(&paths, cancel))
}

/// The items of `trash`, each named and placed as where it came from.
fn read_trash(trash: &Trash) -> Result<Vec<Read>, Unread> {
    let contents = trash
        .list(TRASH_ITEMS)
        .map_err(|error| said(&error.text()))?;
    Ok(contents
        .entries
        .into_iter()
        .filter_map(|trashed| {
            let mut entry = listing::entry(&trashed.file).ok()?;
            let original = trashed.original.as_deref();
            entry.display_name = original
                .and_then(Path::file_name)
                .unwrap_or(&trashed.name)
                .to_string_lossy()
                .into_owned();
            let content_type = content_type(&trashed.file, &entry);
            let location = original
                .and_then(Path::parent)
                .map_or_else(String::new, |parent| parent.to_string_lossy().into_owned());
            Some((trashed.file, entry, content_type, location))
        })
        .collect())
}

/// The operation of a read for the view, of `operations`, titled `title`,
/// whose Cancel raises `cancel`.
fn read_operation(operations: &Operations, title: Message, cancel: &Arc<AtomicBool>) -> Operation {
    let operation = operations.start(&translated(title), Scope::View);
    operation.cancellable().connect_cancelled(glib::clone!(
        #[strong]
        cancel,
        move |_| cancel.store(true, Ordering::Relaxed)
    ));
    operation
}

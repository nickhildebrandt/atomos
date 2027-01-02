// SPDX-License-Identifier: GPL-3.0-or-later

//! What a tab browses: the place shown -- a folder, Recent, Starred or
//! the trash -- its items, its history (the model's `navigation`), and a
//! search of it (GNOME Files 52.alpha's `NautilusWindowSlot`,
//! `src/nautilus-window-slot.c`, with what `src/nautilus-directory.c` and
//! `src/nautilus-search-engine.c` give it). The tab's `ViewModel` (the
//! rulebook, R4.2): it holds no widget, and the tab and, while the tab is
//! shown, the window bind to its properties and its list.
//!
//! Every read runs off the main thread (R12.4) and listens to the flag the
//! next place, query or reload raises (R12.3); a result that comes back
//! for a place no longer shown is dropped. A folder shown is watched, and
//! read again a moment after it changes (R22.4); a place read again keeps
//! its items, each told what its file is now, so that the selection, the
//! keyboard's item and the place scrolled to stay the person's
//! (`atomos_files_model::reread`).

mod imp;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::worker;
use atomos_files_model::engine;
use atomos_files_model::hidden::{Said, Saying};
use atomos_files_model::listing::{self, Entry, Kind};
use atomos_files_model::location::Location;
use atomos_files_model::messages::Text;
use atomos_files_model::navigation::Navigation;
use atomos_files_model::order::{self, Sorted};
use atomos_files_model::reread;
use atomos_files_model::search::{self, Hit, Query, SearchBounds};
use atomos_files_model::starred::Starred;
use atomos_files_model::trash;
use atomos_journal::Priority;
use atomos_journal::message::files::FILES_TRASH_NOT_LISTED;
use atomos_trash::Trash;

use crate::item::Item;
use crate::messages::{self, said, translated};
use crate::settings::SortColumn;

/// How long a search may run before it stops with what it found.
pub const SEARCH_TIME: Duration = Duration::from_secs(30);
/// How many hits a search lists at most.
pub const SEARCH_RESULTS: usize = 10_000;
/// How many hits a search hands the main thread at once.
pub const SEARCH_BATCH: usize = 64;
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

impl Browser {
    /// A browser of `home`'s files, showing nothing yet; a `.hidden` list
    /// past its bound said where `said`, the application's for its run, has
    /// not said its place.
    #[must_use]
    pub fn new(home: &Path, mount_table: &Path, said: &Arc<Said>) -> Self {
        let browser: Self = glib::Object::new();
        browser.imp().home.replace(home.to_path_buf());
        browser.imp().said.replace(Arc::clone(said));
        browser.imp().mount_table.replace(mount_table.to_path_buf());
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
        self.imp().navigation.borrow().place().clone()
    }

    /// The place shown and the places before and after it: what a tab
    /// closed keeps, to be opened again by [`resume`](Self::resume).
    #[must_use]
    pub fn navigation(&self) -> Navigation {
        self.imp().navigation.borrow().clone()
    }

    /// Shows the place of `navigation`, its places before and after it
    /// taken as the history: a tab closed, opened again.
    pub fn resume(&self, navigation: Navigation) {
        self.imp().navigation.replace(navigation);
        self.shown();
    }

    /// The folder shown; none in Recent, Starred and the trash.
    #[must_use]
    pub fn folder(&self) -> Option<PathBuf> {
        match self.imp().navigation.borrow().place() {
            Location::Folder(folder) => Some(folder.clone()),
            _ => None,
        }
    }

    /// The folder files put in the place shown go to: the folder shown,
    /// where it was read and no search's hits are shown in its place --
    /// none in Recent, Starred and the trash, in a search, and in a folder
    /// that could not be read. What puts files in the place -- Paste, New
    /// Folder -- asks this one question.
    #[must_use]
    pub fn takes_files(&self) -> Option<PathBuf> {
        self.folder()
            .filter(|_| self.imp().query.borrow().is_empty() && self.state() != State::Failed)
    }

    /// The person's home folder.
    #[must_use]
    pub fn home(&self) -> PathBuf {
        self.imp().home.borrow().clone()
    }

    /// The places the application has said a `.hidden` list past its bound
    /// for in its run.
    fn said(&self) -> Arc<Said> {
        Arc::clone(&self.imp().said.borrow())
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
        let (a_kind, b_kind) = (a.kind(), b.kind());
        order::compare(
            &sorted(a, &a_kind),
            &sorted(b, &b_kind),
            column.key(),
            reversed,
            true,
        )
        .into()
    }

    /// Whether a reading again waits: a change of the folder shown, which
    /// its monitor said, asked for one once the changes have settled
    /// ([`SETTLE`]), and it has not begun.
    #[must_use]
    pub fn awaits_reading_again(&self) -> bool {
        self.imp().pending.borrow().is_some()
    }

    /// Goes to `place`, the place shown so far kept in the history. The
    /// place shown again is read again only where it failed; a browser that
    /// has read nothing yet reads whatever it is sent to, the place it
    /// starts at (Recent) too.
    pub fn go(&self, place: Location) {
        let imp = self.imp();
        let read = imp.generation.get() > 0;
        if read && *imp.navigation.borrow().place() == place && imp.state.get() != State::Failed {
            return;
        }
        if read {
            imp.navigation.borrow_mut().go(place);
        } else {
            imp.navigation.replace(Navigation::new(place));
        }
        self.shown();
    }

    /// Goes back to the place before.
    pub fn back(&self) {
        let went = self.imp().navigation.borrow_mut().back();
        if went {
            self.shown();
        }
    }

    /// Goes forward to the place after.
    pub fn forward(&self) {
        let went = self.imp().navigation.borrow_mut().forward();
        if went {
            self.shown();
        }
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
        self.set_address(atomos_files_model::location::typed(&place));
        self.set_title(title);
        let (back, forward) = {
            let navigation = imp.navigation.borrow();
            (navigation.can_go_back(), navigation.can_go_forward())
        };
        self.set_can_go_back(back);
        self.set_can_go_forward(forward);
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

    /// Reads the place shown again, or searches it where a query is set.
    pub fn reload(&self) {
        let imp = self.imp();
        // Ordering: Relaxed -- a cancel flag that publishes no data: the work that polls it only
        // stops, and what it still answers is dropped by its generation.
        imp.cancel.borrow().store(true, Ordering::Relaxed);
        let cancel = Arc::new(AtomicBool::new(false));
        imp.cancel.replace(Arc::clone(&cancel));
        let generation = imp.generation.get() + 1;
        imp.generation.set(generation);
        self.set_state(State::Loading);
        self.set_incomplete(false);
        let query = Query::new(&imp.query.borrow());
        let place = self.place();
        match (&place, query) {
            (Location::Folder(folder), Some(query)) => {
                self.searched(folder.clone(), query, cancel, generation);
            }
            (Location::Folder(folder), None) => {
                let folder = folder.clone();
                let (home, said) = (self.home(), self.said());
                self.read(generation, move || {
                    Ok((
                        read_folder(&folder, Saying::new(&home, &said), &cancel)?,
                        false,
                    ))
                });
            }
            (Location::Starred, _) => {
                let starred = starred_file();
                let (home, said) = (self.home(), self.said());
                self.read(generation, move || {
                    Ok((
                        read_starred(&starred, Saying::new(&home, &said), &cancel)?,
                        false,
                    ))
                });
            }
            (Location::Trash, _) => {
                let trash = Trash::of_this_process(
                    &glib::user_data_dir(),
                    &self.imp().mount_table.borrow(),
                );
                self.read(generation, move || read_trash(&trash));
            }
            (Location::Recent, _) => {
                let paths: Vec<PathBuf> = gtk::RecentManager::default()
                    .items()
                    .iter()
                    .filter_map(|info| gio::File::for_uri(&info.uri()).path())
                    .take(RECENT_FILES)
                    .collect();
                let (home, said) = (self.home(), self.said());
                self.read(generation, move || {
                    Ok((
                        read_paths(&paths, Saying::new(&home, &said), &cancel),
                        false,
                    ))
                });
            }
        }
    }

    /// Runs `work` off the main thread, and lists what it read where the
    /// place is still the one it read: the items, and whether some of the
    /// place's could not be read.
    fn read<F>(&self, generation: u64, work: F)
    where
        F: FnOnce() -> Result<(Vec<Read>, bool), Unread> + Send + 'static,
    {
        let starred = starred_file();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = browser)]
            self,
            async move {
                let read = gio::spawn_blocking(move || {
                    work().map(|(read, incomplete)| {
                        (
                            marked(read, Starred::load(&starred).ok().as_ref()),
                            incomplete,
                        )
                    })
                })
                .await;
                if browser.imp().generation.get() != generation {
                    return;
                }
                match read
                    .unwrap_or_else(|_| Err(translated(atomos_files_model::messages::TROUBLE)))
                {
                    Ok((read, incomplete)) => {
                        browser.read_listed(read);
                        browser.set_incomplete(incomplete);
                    }
                    Err(why) => {
                        browser.unlisted();
                        browser.set_failure(why);
                        browser.set_state(State::Failed);
                    }
                }
            }
        ));
    }

    /// Lists `read` in place of the items, or after them where it is no
    /// `first` batch.
    fn listed(&self, read: &[(Read, bool)], first: bool) {
        let imp = self.imp();
        let items: Vec<Item> = read.iter().map(item_of).collect();
        if first {
            imp.store.splice(0, imp.store.n_items(), &items);
        } else {
            imp.store.extend_from_slice(&items);
        }
        self.stated();
    }

    /// Lists what a reading of the place shown found. The items of another
    /// place, or of a search, are replaced whole. The items of the place
    /// read again stay the items shown (`atomos_files_model::reread`): each
    /// read otherwise told what it is now, those gone taken away, the new
    /// listed after the rest -- so that what the person did to them, the
    /// selection, the item that has the keyboard and the place scrolled
    /// to, stays theirs, and no other item takes a place gone.
    fn read_listed(&self, read: Vec<(Read, bool)>) {
        let imp = self.imp();
        let place = self.place();
        if imp.listed.borrow().as_ref() != Some(&place) {
            self.listed(&read, true);
            imp.records.replace(read);
            imp.listed.replace(Some(place));
            return;
        }
        let mut records = imp.records.take();
        let changes = reread::changes(&records, read, path_of);
        for (position, ((_, entry, content_type, location), starred)) in &changes.changed {
            let position = u32::try_from(*position).unwrap_or(u32::MAX);
            if let Some(item) = imp.store.item(position).and_downcast::<Item>() {
                item.reread(entry, content_type, location);
                item.set_starred(*starred);
                // Said to the views as the same item again: they find its
                // place in their order and ask its thumbnail anew, and a
                // selection keeps it, as it keeps an item sorted anew.
                imp.store.splice(position, 1, &[item]);
            }
        }
        for position in &changes.gone {
            imp.store
                .remove(u32::try_from(*position).unwrap_or(u32::MAX));
        }
        let new: Vec<Item> = changes.new.iter().map(item_of).collect();
        imp.store.extend_from_slice(&new);
        changes.apply(&mut records);
        imp.records.replace(records);
        self.stated();
    }

    /// Takes every item away, the place they were read of forgotten: a
    /// search lists its own, a place that failed none.
    fn unlisted(&self) {
        let imp = self.imp();
        imp.store.remove_all();
        imp.records.take();
        imp.listed.replace(None);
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

    /// Searches `folder` and below it for `query`, its hits listed in
    /// batches as they are found. The search's worker holds no reference
    /// to the browser: its batches reach it on the main thread through the
    /// kit's worker (R12.5), so that a window closed while it searches lets
    /// the browser go on the main thread, and the search stops (R12.3).
    fn searched(&self, folder: PathBuf, query: Query, cancel: Arc<AtomicBool>, generation: u64) {
        self.unlisted();
        let bounds = SearchBounds {
            hidden: self.show_hidden(),
            results: SEARCH_RESULTS,
            deadline: Instant::now().checked_add(SEARCH_TIME),
        };
        let starred = starred_file();
        let stop = Arc::clone(&cancel);
        let (home, said) = (self.home(), self.said());
        let bus = engine::session_bus();
        let search = move |batches: &worker::Sender<Vec<(Read, bool)>>| {
            let kept = Starred::load(&starred).ok();
            let mut batch = Vec::new();
            let mut found = |hit: Hit| {
                let location = hit
                    .path
                    .parent()
                    .map_or_else(String::new, |parent| parent.to_string_lossy().into_owned());
                let content_type = content_type(&hit.path, &hit.entry);
                batch.push((hit.path, hit.entry, content_type, location));
                if batch.len() >= SEARCH_BATCH {
                    batches.send(marked(std::mem::take(&mut batch), kept.as_ref()));
                }
            };
            let outcome = engine::searched(
                &folder,
                Saying::new(&home, &said),
                bus.as_deref().map_err(Clone::clone),
                &query,
                &bounds,
                &stop,
                &mut found,
            );
            // A search cut short by its bounds says so; one cancelled is
            // no longer shown.
            let incomplete = matches!(
                outcome,
                Ok(search::Outcome::Truncated | search::Outcome::PastDeadline)
            );
            (marked(batch, kept.as_ref()), incomplete)
        };
        let ran = worker::run_for(self, cancel, search, move |browser, batch| {
            browser.found(generation, &batch, None);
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
                browser.found(generation, &rest, Some(incomplete));
            }
        });
    }

    /// Lists a search's `batch`, where it is still the search shown; at
    /// its end, `done` says whether its bounds cut it short.
    fn found(&self, generation: u64, batch: &[(Read, bool)], done: Option<bool>) {
        if self.imp().generation.get() != generation {
            return;
        }
        self.listed(batch, false);
        if let Some(incomplete) = done {
            self.set_incomplete(incomplete);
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

    /// Ends the work for the place, and its watch.
    fn stopped(&self) {
        // Ordering: Relaxed -- a cancel flag that publishes no data: the work that polls it
        // only stops, reading nothing written here before it.
        self.imp().cancel.borrow().store(true, Ordering::Relaxed);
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

/// What the model sorts of `item`, whose type description is `kind`.
fn sorted<'a>(item: &'a Item, kind: &'a str) -> Sorted<'a> {
    let modified = item.modified();
    Sorted {
        name_key: item.name_key(),
        folder: item.folder(),
        size: item.size(),
        modified: (modified != i64::MIN).then_some(modified),
        kind,
    }
}

/// The item of what was read, `read`, starred or not.
fn item_of(((path, entry, content_type, location), starred): &(Read, bool)) -> Item {
    let item = Item::new(path, entry, content_type, location);
    item.set_starred(*starred);
    item
}

/// The path of what was read, `record`: the key a reading again finds an
/// item shown by.
fn path_of(record: &(Read, bool)) -> &PathBuf {
    &record.0.0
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

/// The entries of `folder`; a `.hidden` list past its bound said by
/// `saying`.
fn read_folder(
    folder: &Path,
    saying: Saying<'_>,
    cancel: &AtomicBool,
) -> Result<Vec<Read>, Unread> {
    let listing =
        listing::read(folder, saying, &listing::Bounds::DEFAULT, cancel).map_err(|error| {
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
/// gone is left out. A folder's `.hidden` list past its bound is said by
/// `saying`.
fn read_paths(paths: &[PathBuf], saying: Saying<'_>, cancel: &AtomicBool) -> Vec<Read> {
    listing::entries(paths, saying, cancel)
        .into_iter()
        .map(|(path, entry)| {
            let content_type = content_type(path, &entry);
            let location = path
                .parent()
                .map_or_else(String::new, |parent| parent.to_string_lossy().into_owned());
            (path.to_path_buf(), entry, content_type, location)
        })
        .collect()
}

/// The starred files kept in `file`; a `.hidden` list past its bound said
/// by `saying`.
fn read_starred(file: &Path, saying: Saying<'_>, cancel: &AtomicBool) -> Result<Vec<Read>, Unread> {
    let starred = Starred::load(file).map_err(|error| {
        said(&Text::with(
            atomos_files_model::messages::UNHANDLED_ERROR,
            &[&atomos_error::said(&error)],
        ))
    })?;
    let paths: Vec<PathBuf> = starred.iter().map(Path::to_path_buf).collect();
    Ok(read_paths(&paths, saying, cancel))
}

/// The items of `trash`, each named and placed as where it came from, and
/// whether a disk's trash could not be read.
fn read_trash(trash: &Trash) -> Result<(Vec<Read>, bool), Unread> {
    let contents = trash
        .list(TRASH_ITEMS)
        .map_err(|error| said(&trash::text(&error)))?;
    // A disk whose trash cannot be listed is passed over, the rest shown,
    // the view said to be incomplete (R12.2), and why to the journal.
    for error in &contents.unlisted {
        atomos_journal::say(
            Priority::Warning,
            &FILES_TRASH_NOT_LISTED,
            format_args!(
                "a trash of another file system was not listed: {}",
                atomos_desktop_kit::journal::said(error)
            ),
        );
    }
    let incomplete = !contents.unlisted.is_empty();
    let read = contents
        .entries
        .into_iter()
        .filter_map(|trashed| {
            let file = trashed.file();
            let original = trashed.original.as_deref();
            // Hidden by the name it came with, never by a `.hidden` among
            // the trashed files.
            let shown = original.and_then(Path::file_name).unwrap_or(&trashed.name);
            let entry = listing::trashed(&file, shown).ok()?;
            let content_type = content_type(&file, &entry);
            let location = original
                .and_then(Path::parent)
                .map_or_else(String::new, |parent| parent.to_string_lossy().into_owned());
            Some((file, entry, content_type, location))
        })
        .collect();
    Ok((read, incomplete))
}

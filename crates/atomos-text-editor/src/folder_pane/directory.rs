// SPDX-License-Identifier: GPL-3.0-or-later

//! One directory of the folder pane's tree: its entries, listed without
//! waiting and followed by a file monitor ([`super::listing`]), filtered
//! by its `.gitignore` files and by what the pane shows, and sorted
//! folders first and then by name in the desktop's one order of names
//! ([`atomos_matching::compare_names`], decision 0205: `file2` before
//! `file10`).
//!
//! A directory's entries are a list model that GTK's tree asks for when
//! the directory is expanded and lets go when it is collapsed: the model
//! holds the directory through its filter, and the directory holds the
//! model's parts it changes only weakly, so that a collapsed directory's
//! listing, its monitor and its rules go with its model. A directory
//! knows its parent weakly too, and its open children, so that rules that
//! change in one directory reach every directory below it.
//!
//! The rules are gitignore(5)'s, read by the model's own matcher
//! ([`atomos_text_editor_model::gitignore`]); no Git program is asked and
//! no `.git` directory read (the owner, 2026-12-20). Each directory's
//! `.gitignore` is read on GIO's pool of threads, bounded and only where
//! it is a regular file and no symbolic link, as Git reads it since its
//! version 2.32 ([`crate::worker::regular_file`]), when the directory is
//! listed and again whenever its listing says the file was made, changed
//! or removed; its bytes are the rules, UTF-8 or not, as Git reads them.
//! Its entries are weighed against the rules on GIO's pool too -- by the
//! bytes of their names, and a symbolic link to a directory as no
//! directory, as Git weighs them -- as one entry may cost a hostile file's
//! rules tens of milliseconds at the matcher's bounds: a folder is never
//! held from drawing by what it holds. A weighing begun again, or of a
//! directory collapsed, stops at its next entry.
//!
//! Until its entries have been weighed against the rules read, a
//! directory shows none of them while ignored entries are hidden, so that
//! an ignored entry never shows for a moment and then goes; when the rules
//! change, the decisions before stand until the new ones are weighed, so
//! that an open folder a change leaves shown is not closed meanwhile.
//! When the rules change, the rules in force are made anew and every entry
//! weighed against them, both on the pool (a whole weighing): making them
//! asks the rules above whether the directory itself is ignored, which may
//! cost as much as an entry. An entry listed or changed after that is
//! weighed alone; one listed or changed while a whole weighing runs waits
//! for its end, and is weighed then against the rules it made, so that no
//! weighing against the rules before is taken after it.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt as _;
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use atomos_journal::message::desktop::APP_WORK_PANICKED;
use atomos_journal::message::text_editor::TEXT_EDITOR_IGNORE_RULES_NOT_READ;
use atomos_journal::{Journal, Priority};
use atomos_text_editor_model::gitignore::{self, Ignores, Rules};
use gtk::prelude::*;

use super::listing::Listing;

/// What every directory of one opened folder shares: which entries are
/// shown, and the directories open in the tree by their address, so that
/// an entry finds the directory it is listed in.
#[derive(Debug, Default)]
pub(super) struct Folder {
    /// Whether hidden entries are shown.
    hidden: Cell<bool>,
    /// Whether ignored entries are shown.
    ignored: Cell<bool>,
    /// The directories open in the tree, by their address.
    directories: RefCell<BTreeMap<String, Weak<Directory>>>,
}

impl Folder {
    /// A folder's shared state, showing hidden and ignored entries as
    /// `hidden` and `ignored` say.
    #[must_use]
    pub(super) fn new(hidden: bool, ignored: bool) -> Rc<Self> {
        Rc::new(Self {
            hidden: Cell::new(hidden),
            ignored: Cell::new(ignored),
            directories: RefCell::default(),
        })
    }

    /// Shows or hides the hidden entries of every open directory.
    pub(super) fn set_hidden(&self, shown: bool) {
        self.hidden.set(shown);
        self.refilter();
    }

    /// Shows or hides the ignored entries of every open directory.
    pub(super) fn set_ignored(&self, shown: bool) {
        self.ignored.set(shown);
        self.refilter();
    }

    /// The open directory that lists `entry`, where it is open.
    #[must_use]
    pub(super) fn directory_of(&self, entry: &gio::File) -> Option<Rc<Directory>> {
        let parent = entry.parent()?;
        self.directories
            .borrow()
            .get(parent.uri().as_str())?
            .upgrade()
    }

    /// Every open directory filters its entries again.
    fn refilter(&self) {
        let open: Vec<Rc<Directory>> = self
            .directories
            .borrow()
            .values()
            .filter_map(Weak::upgrade)
            .collect();
        for directory in open {
            directory.refilter(gtk::FilterChange::Different);
        }
    }

    /// Keeps `directory` by its address, and forgets the directories
    /// gone.
    fn register(&self, directory: &Rc<Directory>) {
        let mut directories = self.directories.borrow_mut();
        directories.retain(|_, known| known.strong_count() > 0);
        directories.insert(directory.file.uri().to_string(), Rc::downgrade(directory));
    }
}

/// One directory open in the tree.
#[derive(Debug)]
pub(super) struct Directory {
    /// The directory.
    file: gio::File,
    /// Its name in its parent, as its bytes on the disk; empty for the
    /// opened folder.
    name: OsString,
    /// The directory it is listed in; none for the opened folder.
    parent: Option<Weak<Directory>>,
    /// What the folder's directories share.
    folder: Rc<Folder>,
    /// Its own `.gitignore`, where it has one that was read.
    own: RefCell<Option<Rules>>,
    /// The rules in force for its entries: its own and every directory's
    /// above it, up to the opened folder.
    ignores: RefCell<Ignores>,
    /// Whether its `.gitignore` has been looked for.
    rules_read: Cell<bool>,
    /// Whether its entries have been weighed against the rules read.
    known: Cell<bool>,
    /// For each entry weighed, whether the rules ignore it: weighed on
    /// GIO's pool, as one entry may cost a hostile file's rules tens of
    /// milliseconds (the matcher's measured bound).
    decisions: RefCell<BTreeMap<OsString, bool>>,
    /// While a whole weighing runs, the names listed or changed meanwhile,
    /// weighed once it ends against the rules it made; none otherwise.
    deferred: RefCell<Option<BTreeSet<OsString>>>,
    /// Which whole weighing is the latest: an answer of a weighing begun
    /// before it, by rules since replaced, is not taken, and the weighing
    /// stops at its next entry. Shared with the pool, and moved on when
    /// the directory goes, so that a collapsed directory is weighed no
    /// more.
    weighings: Arc<AtomicU64>,
    /// Which read of its `.gitignore` is the latest: an earlier one that
    /// ends after it is not taken.
    reads: Cell<u64>,
    /// Its entries, as GTK lists and follows them.
    listing: Rc<Listing>,
    /// The filter of its entries, which holds the directory.
    filter: glib::WeakRef<gtk::CustomFilter>,
    /// Its subdirectories open in the tree.
    children: RefCell<Vec<Weak<Directory>>>,
}

impl Directory {
    /// The opened folder `file`: the directory, and its entries as the
    /// tree shows them.
    #[must_use]
    pub(super) fn root(file: &gio::File, folder: &Rc<Folder>) -> (Rc<Self>, gtk::SortListModel) {
        Self::open(file, OsString::new(), None, folder)
    }

    /// The subdirectory `file`, named `name` here, of this directory: the
    /// directory, and its entries.
    #[must_use]
    pub(super) fn child(
        self: &Rc<Self>,
        file: &gio::File,
        name: &OsStr,
    ) -> (Rc<Self>, gtk::SortListModel) {
        let (child, entries) = Self::open(
            file,
            name.to_owned(),
            Some(Rc::downgrade(self)),
            &self.folder,
        );
        let mut children = self.children.borrow_mut();
        children.retain(|known| known.strong_count() > 0);
        children.push(Rc::downgrade(&child));
        (child, entries)
    }

    /// The directory `file`, its rules started from its parent's, its
    /// listing begun and its `.gitignore` read.
    fn open(
        file: &gio::File,
        name: OsString,
        parent: Option<Weak<Self>>,
        folder: &Rc<Folder>,
    ) -> (Rc<Self>, gtk::SortListModel) {
        let listing = Listing::new(file);
        let directory = Rc::new(Self {
            file: file.clone(),
            name,
            parent,
            folder: Rc::clone(folder),
            own: RefCell::new(None),
            ignores: RefCell::new(Ignores::new()),
            rules_read: Cell::new(false),
            known: Cell::new(false),
            decisions: RefCell::default(),
            deferred: RefCell::default(),
            weighings: Arc::default(),
            reads: Cell::new(0),
            listing: Rc::clone(&listing),
            filter: glib::WeakRef::new(),
            children: RefCell::default(),
        });
        directory.recompute();
        listing.model().connect_items_changed(glib::clone!(
            #[weak]
            directory,
            move |model, position, _, added| directory.weigh(model, position, added)
        ));
        let shown = Rc::clone(&directory);
        let filter = gtk::CustomFilter::new(move |item| {
            item.downcast_ref::<gio::FileInfo>()
                .is_some_and(|info| shown.shows(info))
        });
        directory.filter.set(Some(&filter));
        let filtered = gtk::FilterListModel::new(Some(listing.model()), Some(filter));
        let entries = gtk::SortListModel::new(Some(filtered), Some(sorter()));
        folder.register(&directory);
        directory.follow_rules();
        (directory, entries)
    }

    /// Its entries' listing, which tells where it could not be read.
    #[must_use]
    pub(super) fn listing(&self) -> &Listing {
        &self.listing
    }

    /// Whether the tree shows `entry`: a hidden one only where hidden
    /// entries are shown, an ignored one only where ignored entries are,
    /// and while they are not, none before it is weighed against the
    /// rules read.
    fn shows(&self, entry: &gio::FileInfo) -> bool {
        // Asked as an attribute: GIO's resources say nothing of hiding,
        // and `is_hidden` would complain of the missing attribute.
        if entry.boolean(gio::FILE_ATTRIBUTE_STANDARD_IS_HIDDEN) && !self.folder.hidden.get() {
            return false;
        }
        if self.folder.ignored.get() {
            return true;
        }
        self.known.get() && self.decisions.borrow().get(entry.name().as_os_str()) == Some(&false)
    }

    /// Weighs the `count` entries of `model` from `position` against the
    /// rules in force, on GIO's pool, and takes the answer where no whole
    /// weighing began meanwhile; while one runs, keeps their names for its
    /// end.
    fn weigh(self: &Rc<Self>, model: &gio::ListModel, position: u32, count: u32) {
        self.weigh_entries(entries_of(model, position..position.saturating_add(count)));
    }

    /// Weighs `entries` as [`Self::weigh`] does.
    fn weigh_entries(self: &Rc<Self>, entries: Vec<(OsString, bool)>) {
        if let Some(deferred) = self.deferred.borrow_mut().as_mut() {
            deferred.extend(entries.into_iter().map(|(name, _)| name));
            return;
        }
        if entries.is_empty() {
            return;
        }
        // Ordering: Relaxed -- a generation count whose own value is all that is read; what a
        // weighing reads is moved to it, nothing is published through the count.
        let weighing = self.weighings.load(Ordering::Relaxed);
        let ignores = self.ignores.borrow().clone();
        let directory = Rc::downgrade(self);
        let latest = Arc::clone(&self.weighings);
        glib::spawn_future_local(async move {
            let weighed =
                gio::spawn_blocking(move || decided(&ignores, entries, &latest, weighing)).await;
            // Ordering: Relaxed -- a generation count whose own value is all that is read; what a
            // weighing reads is moved to it, nothing is published through the count.
            if let Some(decisions) = answered(weighed, &mut atomos_journal::Process)
                && let Some(directory) = directory
                    .upgrade()
                    .filter(|directory| directory.weighings.load(Ordering::Relaxed) == weighing)
            {
                let change = added(&mut directory.decisions.borrow_mut(), decisions);
                directory.refilter(change);
            }
        });
    }

    /// Reads its `.gitignore` now, and again whenever the file changes.
    fn follow_rules(self: &Rc<Self>) {
        self.listing.connect_changed(glib::clone!(
            #[weak(rename_to = directory)]
            self,
            move |name| {
                if name == gitignore::FILE_NAME {
                    directory.read_rules();
                }
            }
        ));
        self.read_rules();
    }

    /// Reads its `.gitignore` on GIO's pool, and takes its rules once read,
    /// where the directory is still open and no later read began
    /// meanwhile. A directory without a path -- of a resource, or a remote
    /// one GIO reaches without a mount -- has no rules of its own.
    fn read_rules(self: &Rc<Self>) {
        let read = self.reads.get().wrapping_add(1);
        self.reads.set(read);
        let path = self.file.child(gitignore::FILE_NAME).path();
        let directory = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            let text = match path {
                Some(path) => crate::worker::joined(
                    gio::spawn_blocking(move || {
                        crate::worker::regular_file(
                            &path,
                            gitignore::MAXIMUM_FILE_LENGTH,
                            crate::worker::Link::Refused,
                        )
                    })
                    .await,
                ),
                None => Ok(None),
            };
            let rules = rules_of(text, &mut atomos_journal::Process);
            directory
                .upgrade()
                .filter(|directory| directory.reads.get() == read)
                .into_iter()
                .for_each(|directory| directory.take_rules(rules.clone()));
        });
    }

    /// Takes `rules` as its own, now read.
    fn take_rules(self: &Rc<Self>, rules: Option<Rules>) {
        self.own.replace(rules);
        self.rules_read.set(true);
        self.recompute();
    }

    /// Makes the rules in force here again, from its parent's and its own,
    /// and weighs every entry against them, both on GIO's pool (a whole
    /// weighing); once they are taken, every open subdirectory does the
    /// same. The decisions of the rules before stand until the new ones are
    /// weighed, so that an open subdirectory a change leaves shown is not
    /// closed meanwhile.
    fn recompute(self: &Rc<Self>) {
        // Ordering: Relaxed -- a generation count whose own value is all that is read; what a
        // weighing reads is moved to it, nothing is published through the count.
        let weighing = self
            .weighings
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        self.deferred.replace(Some(BTreeSet::new()));
        let own = self.own.borrow().clone();
        let above = self
            .parent
            .as_ref()
            .and_then(Weak::upgrade)
            .map(|parent| parent.ignores.borrow().clone());
        let name = self.name.clone();
        let model = self.listing.model();
        let entries = entries_of(&model, 0..model.n_items());
        let with_rules = self.rules_read.get();
        let directory = Rc::downgrade(self);
        let latest = Arc::clone(&self.weighings);
        glib::spawn_future_local(async move {
            let weighed = gio::spawn_blocking(move || {
                let ignores = match above {
                    Some(above) => above.descend(name.as_bytes(), own),
                    None => Ignores::root(own),
                };
                decided(&ignores, entries, &latest, weighing).map(|decisions| (ignores, decisions))
            })
            .await;
            // Ordering: Relaxed -- a generation count whose own value is all that is read; what a
            // weighing reads is moved to it, nothing is published through the count.
            if let Some((ignores, decisions)) = answered(weighed, &mut atomos_journal::Process)
                && let Some(directory) = directory
                    .upgrade()
                    .filter(|directory| directory.weighings.load(Ordering::Relaxed) == weighing)
            {
                directory.reweighed(ignores, decisions, with_rules);
            }
        });
    }

    /// Takes the rules a whole weighing made, and its decisions in place of
    /// all before, so that the names gone are forgotten; its entries known
    /// from now on where it weighed them against the rules read. A refusal
    /// of its own file that the rules before did not have is said in the
    /// journal. The names listed or changed meanwhile are weighed now, and
    /// every open subdirectory makes its rules again from these.
    fn reweighed(
        self: &Rc<Self>,
        ignores: Ignores,
        decisions: BTreeMap<OsString, bool>,
        with_rules: bool,
    ) {
        if let Some(error) = ignores.refusal()
            && self.ignores.borrow().refusal() != Some(error)
        {
            atomos_journal::say(
                Priority::Warning,
                &TEXT_EDITOR_IGNORE_RULES_NOT_READ,
                format_args!(
                    "the .gitignore file of a folder was not taken into the rules in force: {}",
                    atomos_desktop_kit::journal::said(error)
                ),
            );
        }
        self.ignores.replace(ignores);
        self.decisions.replace(decisions);
        self.known.set(self.known.get() || with_rules);
        self.refilter(gtk::FilterChange::Different);
        let deferred = self.deferred.take().unwrap_or_default();
        let model = self.listing.model();
        self.weigh_entries(
            entries_of(&model, 0..model.n_items())
                .into_iter()
                .filter(|(name, _)| deferred.contains(name))
                .collect(),
        );
        let children: Vec<Rc<Self>> = self
            .children
            .borrow()
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        for child in children {
            child.recompute();
        }
    }

    /// Filters its entries again, as far as `change` says.
    /// A directory whose tree let go of its entries -- the window closing,
    /// another folder opened -- has no filter left, and nothing to filter.
    fn refilter(&self, change: gtk::FilterChange) {
        self.filter
            .upgrade()
            .into_iter()
            .for_each(|filter| filter.changed(change));
    }
}

impl Drop for Directory {
    /// A weighing of a directory gone stops at its next entry.
    fn drop(&mut self) {
        // Ordering: Relaxed -- a generation count whose own value is all that a weighing
        // reads; nothing is published through it.
        self.weighings.fetch_add(1, Ordering::Relaxed);
    }
}

/// Whether `ignores` ignores each of `entries`, a name and whether it is
/// a directory, by the bytes of its name: what the weighing `weighing`
/// answers. None where `latest` moved past it before every entry was
/// weighed: a whole weighing began since, or the directory went.
fn decided(
    ignores: &Ignores,
    entries: Vec<(OsString, bool)>,
    latest: &AtomicU64,
    weighing: u64,
) -> Option<BTreeMap<OsString, bool>> {
    entries
        .into_iter()
        .map(|(name, is_directory)| {
            // Ordering: Relaxed -- a generation count polled as a cancel: only its own
            // value is read, and a stale one only weighs an entry more.
            (latest.load(Ordering::Relaxed) == weighing).then(|| {
                let verdict = ignores.is_ignored(name.as_bytes(), is_directory);
                (name, verdict)
            })
        })
        .collect()
}

/// What a weighing on GIO's pool answered: its decisions, or none where
/// it was overtaken; none, said in `journal`, where it panicked -- its
/// entries then stay as they were filtered, those not yet weighed shown
/// (R12.2).
fn answered<T>(
    weighed: Result<Option<T>, Box<dyn std::any::Any + Send>>,
    journal: &mut dyn Journal,
) -> Option<T> {
    weighed.unwrap_or_else(|_| {
        journal.say(
            Priority::Error,
            &APP_WORK_PANICKED,
            "a weighing of a folder's entries against its .gitignore files panicked",
        );
        None
    })
}

/// The entries of `model` at `positions`: each name, and whether it is a
/// directory -- a symbolic link to one is none, as Git weighs it.
fn entries_of(model: &gio::ListModel, positions: std::ops::Range<u32>) -> Vec<(OsString, bool)> {
    positions
        .filter_map(|at| model.item(at).and_downcast::<gio::FileInfo>())
        .map(|info| {
            // Asked as an attribute, as `shows` asks whether hidden.
            let link = info.boolean(gio::FILE_ATTRIBUTE_STANDARD_IS_SYMLINK);
            (
                info.name().into_os_string(),
                info.file_type() == gio::FileType::Directory && !link,
            )
        })
        .collect()
}

/// Adds the `decisions` of a weighing of entries to those `known`, and
/// answers how the entries are to be filtered again: every one where a
/// decision hides an entry shown before; else only those not shown, so that
/// listing a large directory batch by batch -- a name newly listed, until
/// now not shown, or one weighed again as before -- does not filter every
/// entry each time.
fn added(
    known: &mut BTreeMap<OsString, bool>,
    decisions: BTreeMap<OsString, bool>,
) -> gtk::FilterChange {
    let stricter = decisions
        .iter()
        .any(|(name, ignored)| *ignored && known.get(name) == Some(&false));
    known.extend(decisions);
    if stricter {
        gtk::FilterChange::Different
    } else {
        gtk::FilterChange::LessStrict
    }
}

/// The rules of a `.gitignore` of the directory `directory` whose bytes
/// were read as `text`: none where there is no such file; none, said in
/// `journal`, where it could not be read or read as rules -- a directory
/// whose rules cannot be known shows what they would have hidden rather
/// than hiding it all.
fn rules_of(
    text: Result<Option<Vec<u8>>, std::io::Error>,
    journal: &mut dyn Journal,
) -> Option<Rules> {
    match text.map(|text| text.map(|text| gitignore::read(&text))) {
        Ok(Some(Ok(rules))) => Some(rules),
        Ok(None) => None,
        Ok(Some(Err(error))) => {
            journal.say(
                Priority::Warning,
                &TEXT_EDITOR_IGNORE_RULES_NOT_READ,
                format_args!(
                    "the .gitignore file of a folder was not read as rules: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            );
            None
        }
        Err(error) => {
            journal.say(
                Priority::Warning,
                &TEXT_EDITOR_IGNORE_RULES_NOT_READ,
                format_args!(
                    "the .gitignore file of a folder could not be read: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            );
            None
        }
    }
}

/// The order of a directory's entries: its subdirectories first, then the
/// rest, each by the name shown, in the desktop's one order of names.
fn sorter() -> gtk::Sorter {
    let folders_first = gtk::CustomSorter::new(|first, second| {
        let directory = |item: &glib::Object| {
            item.downcast_ref::<gio::FileInfo>()
                .is_some_and(|info| info.file_type() == gio::FileType::Directory)
        };
        directory(second).cmp(&directory(first)).into()
    });
    let name = gtk::ClosureExpression::with_callback(
        &[] as &[gtk::Expression],
        |values: &[glib::Value]| {
            values
                .first()
                .and_then(|this| this.get::<gio::FileInfo>().ok())
                .map_or_default(|info| info.display_name().to_string())
        },
    );
    let sorter = gtk::MultiSorter::new();
    sorter.append(folders_first);
    sorter.append(atomos_desktop_kit::order::names(name));
    sorter.upcast()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt as _;
    use std::sync::atomic::AtomicU64;

    use atomos_journal::message::desktop::APP_WORK_PANICKED;
    use atomos_journal::message::text_editor::TEXT_EDITOR_IGNORE_RULES_NOT_READ;
    use atomos_journal::{Priority, Recording};
    use atomos_text_editor_model::gitignore;

    use super::{added, answered, decided, rules_of};

    /// A `.gitignore` read is its rules, whatever its bytes; none where
    /// there is none, where it holds what is no rule within the matcher's
    /// bounds, or where it could not be read (requirement: ignoring follows
    /// the folder's `.gitignore` files, M12.22; technique: partition of the
    /// read's outcomes and of the file's encoding; oracle: gitignore(5) for
    /// the rules, which are bytes as Git reads them, the matcher's bounds
    /// for a refusal).
    #[test]
    fn a_rules_file_is_its_rules_or_none_and_a_failure_is_said() {
        let mut journal = Recording::default();
        let rules = rules_of(
            Ok(Some(b"# \xfcber Latin-1\n*.log\n".to_vec())),
            &mut journal,
        )
        .unwrap_or_else(|| panic!("a rule read was not taken"));
        let ignores = gitignore::Ignores::root(Some(rules));
        assert!(ignores.is_ignored("debug.log", false));
        assert!(!ignores.is_ignored("debug.txt", false));
        assert!(
            rules_of(Ok(None), &mut journal).is_none(),
            "no file is no rules"
        );
        assert_eq!(journal.said(), Vec::<&str>::new(), "rules or none, unsaid");
        let beyond = vec![b'x'; gitignore::MAXIMUM_PATTERN_LENGTH + 1];
        assert!(
            rules_of(Ok(Some(beyond)), &mut journal).is_none(),
            "a pattern beyond the bound is no rule"
        );
        let unread = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(
            rules_of(Err(unread), &mut journal).is_none(),
            "an unread file is no rules"
        );
        let said = journal.of(&TEXT_EDITOR_IGNORE_RULES_NOT_READ);
        assert_eq!(said.len(), 2, "each failure said once");
        // Said by what failed, never by the folder, which is the
        // person's (CONTRIBUTING §12d).
        assert!(
            said[0]
                .text
                .starts_with("the .gitignore file of a folder was not read as rules: "),
            "{}",
            said[0].text
        );
        assert!(
            said[1]
                .text
                .starts_with("the .gitignore file of a folder could not be read: "),
            "{}",
            said[1].text
        );
        for entry in said {
            assert_eq!(entry.priority, Priority::Warning);
            assert!(!entry.text.contains("file://"), "{}", entry.text);
        }
    }

    /// A weighing answers for each entry by the bytes of its name and by
    /// its kind (requirement: ignoring follows gitignore(5) for every
    /// entry, M12.22; technique: partition by kind and by encoding; oracle:
    /// gitignore(5)'s directory-only patterns, and `?`, which matches one
    /// byte of a name as Git's wildmatch.c does).
    #[test]
    fn a_weighing_answers_each_entry_by_name_and_kind() {
        let rules = gitignore::read(b"build/\na?b\n")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let ignores = gitignore::Ignores::root(Some(rules));
        let foreign = OsString::from_vec(b"a\xffb".to_vec());
        let latest = AtomicU64::new(1);
        let answered = decided(
            &ignores,
            vec![
                (OsString::from("build"), true),
                (OsString::from("built"), true),
                (foreign.clone(), false),
            ],
            &latest,
            1,
        )
        .unwrap_or_else(|| panic!("a weighing of the latest was stopped"));
        assert_eq!(answered.get(&OsString::from("build")), Some(&true));
        assert_eq!(answered.get(&OsString::from("built")), Some(&false));
        assert_eq!(answered.get(&foreign), Some(&true), "one byte, not U+FFFD");
        let file = decided(&ignores, vec![(OsString::from("build"), false)], &latest, 1);
        assert_eq!(
            file.and_then(|file| file.get(&OsString::from("build")).copied()),
            Some(false),
            "a directory-only pattern ignores no file"
        );
    }

    /// A weighing that is no longer the latest stops and answers nothing
    /// (requirement: no work is spent on rules replaced or a directory
    /// gone, review finding 2 of 2026-12-22; technique: state transition of
    /// the latest weighing; oracle: no answer from the weighing overtaken,
    /// every entry's from the latest).
    #[test]
    fn a_weighing_overtaken_answers_nothing() {
        let ignores = gitignore::Ignores::root(None);
        let latest = AtomicU64::new(2);
        let entries = vec![(OsString::from("a"), false), (OsString::from("b"), true)];
        assert_eq!(decided(&ignores, entries.clone(), &latest, 1), None);
        assert_eq!(
            decided(&ignores, entries, &latest, 2).map(|answered| answered.len()),
            Some(2)
        );
        assert_eq!(
            decided(&ignores, Vec::new(), &latest, 1),
            Some(BTreeMap::new()),
            "nothing to weigh is no work"
        );
    }

    /// A weighing of entries adds its decisions, and filters every entry
    /// again exactly where it hides one shown before, else only those not
    /// shown (requirement: an entry listed shows once weighed, and one the
    /// rules now ignore goes, M12.22; technique: partition of a decision
    /// against the one known -- none, shown, hidden -- each way; oracle: the
    /// specification of `added` and GTK's filter changes, `LessStrict`
    /// filtering only the entries not shown).
    #[test]
    fn a_weighing_of_entries_adds_and_is_stricter_where_it_hides_one_shown() {
        let of = |pairs: &[(&str, bool)]| -> BTreeMap<OsString, bool> {
            pairs
                .iter()
                .map(|(entry, ignored)| (OsString::from(entry), *ignored))
                .collect()
        };
        let mut known = of(&[("shown", false), ("hidden", true)]);
        let less = gtk::FilterChange::LessStrict;
        assert_eq!(
            added(&mut known, of(&[("new", false), ("other", true)])),
            less,
            "none known"
        );
        assert_eq!(
            added(&mut known, of(&[("hidden", false)])),
            less,
            "a hidden one shown"
        );
        assert_eq!(
            added(&mut known, of(&[("shown", false)])),
            less,
            "as before"
        );
        assert_eq!(
            added(&mut known, of(&[("shown", true)])),
            gtk::FilterChange::Different,
            "a shown one hidden"
        );
        assert_eq!(
            known,
            of(&[
                ("shown", true),
                ("hidden", false),
                ("new", false),
                ("other", true)
            ])
        );
    }

    /// A weighing's answer is its decisions, none where it was overtaken,
    /// and none where its worker panicked, which is no panic of the main
    /// thread (requirement: a worker's panic becomes an error said, never
    /// unwrapped, R12.2; technique: partition of what GIO's pool answers;
    /// oracle: R12.2).
    #[test]
    fn a_weighing_that_panicked_answers_nothing() {
        let mut journal = Recording::default();
        assert_eq!(
            answered::<u8>(Ok(Some(1)), &mut journal),
            Some(1),
            "decisions"
        );
        assert_eq!(answered::<u8>(Ok(None), &mut journal), None, "overtaken");
        assert_eq!(journal.said(), Vec::<&str>::new(), "an answer is unsaid");
        assert_eq!(
            answered::<u8>(Err(Box::new("lost")), &mut journal),
            None,
            "panicked"
        );
        assert_eq!(journal.said(), [APP_WORK_PANICKED.name]);
        assert_eq!(journal.entries[0].priority, Priority::Error);
    }
}

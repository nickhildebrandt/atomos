// SPDX-License-Identifier: Apache-2.0

//! The windows and their tabs: order, pinned tabs, who opened whom, each
//! tab's navigation entries with the engine's page states, what is loaded,
//! and what was closed, so that it can be opened again.
//!
//! **A window is kept or private.** A private window's tabs are never
//! written to the session's file ([`Session::write`]) and never yield a visit for
//! the history: [`Session::commit`] gives a [`Visit`] only for a tab of a
//! kept window, and a visit is made nowhere else in the crate, so a private
//! window's navigation cannot reach the history by any path the model has.
//! A private window closed is gone, the tabs closed in it with it.
//!
//! **A tab's entries** are what the back and forward buttons walk: each an
//! address, its title and the engine's page state -- the opaque bytes the
//! engine hands over as a navigation commits (`committed` on the
//! protocol), which restore the page's scroll position and form fields when
//! handed back. A commit of a new entry drops the entries after the current
//! one, as a browser's history does; a tab keeps at most [`MOST_ENTRIES`],
//! the oldest going first, as Chromium bounds a tab's (`kMaxEntryCountMax`
//! is far larger, but its session service persists 50 at most).
//!
//! **Pinned tabs** stand first in their window, in the order they were
//! pinned; every other tab after them. No operation puts an unpinned tab
//! among the pinned ones or the other way round.
//!
//! **A tab opened from another** (a link opened in a new tab) is placed
//! after the tabs its opener opened before it, so that links opened one
//! after another from one page stand in the order they were opened, next
//! to their page; a tab opened by itself goes last.
//!
//! **What was closed** is kept, newest first, up to [`MOST_CLOSED`]
//! things: a tab with its window and place, or a whole window (GNOME Web
//! reopens tabs; reopening a window is atomos's own, strand F's T8).
//! [`Session::reopen`] opens the newest again.
//!
//! **Restore** loads, lazily: a session read back has every tab
//! [`Life::Unloaded`], and [`Session::to_load`] names the selected tab of
//! each window -- what is seen -- to be loaded first; every other tab is
//! loaded when it is selected ([`Selected::load`]).

mod stored;

use std::collections::VecDeque;
use std::fmt;

use crate::address::Address;
use crate::history::{Retitled, Transition, Visit};
use crate::moment::Moment;

/// The most entries a tab keeps.
pub const MOST_ENTRIES: usize = 50;

/// The most closed tabs and windows kept for reopening, as Chromium's
/// `TabRestoreService` keeps them.
pub const MOST_CLOSED: usize = 25;

/// The most bytes of one entry's page state: far beyond what the engine
/// writes for a page with its forms (a few kilobytes), short of what one
/// entry could make of the session's file.
pub const LARGEST_PAGE_STATE: usize = 4 * 1024 * 1024;

/// A window, by a number the session gives it and never gives again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowId(u64);

impl WindowId {
    /// Its number.
    #[must_use]
    pub const fn number(self) -> u64 {
        self.0
    }
}

impl fmt::Display for WindowId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "window {}", self.0)
    }
}

/// A tab, by a number the session gives it and never gives again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TabId(u64);

impl TabId {
    /// Its number.
    #[must_use]
    pub const fn number(self) -> u64 {
        self.0
    }
}

impl fmt::Display for TabId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tab {}", self.0)
    }
}

/// The engine's page state of an entry: bytes the model keeps and hands
/// back, and never reads.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct PageState(Vec<u8>);

impl PageState {
    /// The page state of `bytes`.
    ///
    /// # Errors
    ///
    /// Where they are more than [`LARGEST_PAGE_STATE`].
    pub fn new(bytes: Vec<u8>) -> Result<Self, Error> {
        if bytes.len() > LARGEST_PAGE_STATE {
            return Err(Error::PageStateTooLarge {
                length: bytes.len(),
            });
        }
        Ok(Self(bytes))
    }

    /// Its bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for PageState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Its bytes may hold what a person typed into a form.
        write!(f, "PageState({} bytes)", self.0.len())
    }
}

/// A navigation entry of a tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The address.
    pub address: Address,
    /// The page's title, none until it has one.
    pub title: Option<String>,
    /// The engine's page state.
    pub state: PageState,
}

/// What of a tab is in the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Life {
    /// Its page is loaded and runs.
    Loaded,
    /// Its page is loaded and frozen: no task of it runs
    /// (`crate::discard` decides when).
    Frozen,
    /// Its page was let go for memory; its entries stay, and it is loaded
    /// again from them when it is selected.
    Discarded,
    /// Restored or reopened, and not loaded since.
    Unloaded,
}

impl Life {
    /// Whether the tab must be loaded before it can be shown.
    #[must_use]
    pub const fn needs_load(self) -> bool {
        matches!(self, Self::Discarded | Self::Unloaded)
    }
}

/// Whether a window is written down and remembered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Written to the session's file; its visits go to the history.
    Kept,
    /// Neither: off the record.
    Private,
}

/// A tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tab {
    /// Its number.
    id: TabId,
    /// Whether it is pinned.
    pinned: bool,
    /// The tab it was opened from, if any.
    opener: Option<TabId>,
    /// Its entries, oldest first.
    entries: Vec<Entry>,
    /// The entry shown, an index into `entries`; 0 where there is none.
    current: usize,
    /// What of it is in the engine.
    life: Life,
    /// When it was last seen: selected in a window, or selected away from.
    seen: Moment,
}

impl Tab {
    /// Its number.
    #[must_use]
    pub const fn id(&self) -> TabId {
        self.id
    }

    /// Whether it is pinned.
    #[must_use]
    pub const fn pinned(&self) -> bool {
        self.pinned
    }

    /// The tab it was opened from, if any.
    #[must_use]
    pub const fn opener(&self) -> Option<TabId> {
        self.opener
    }

    /// Its entries, oldest first.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The index of the entry shown.
    #[must_use]
    pub const fn current_index(&self) -> usize {
        self.current
    }

    /// The entry shown, none before its first commit.
    #[must_use]
    pub fn current(&self) -> Option<&Entry> {
        self.entries.get(self.current)
    }

    /// What of it is in the engine.
    #[must_use]
    pub const fn life(&self) -> Life {
        self.life
    }

    /// When it was last seen.
    #[must_use]
    pub const fn seen(&self) -> Moment {
        self.seen
    }
}

/// A window: its tabs in their order, and the one selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    /// Its number.
    id: WindowId,
    /// Kept or private.
    kind: Kind,
    /// Its tabs, pinned ones first.
    tabs: Vec<Tab>,
    /// The tab selected, an index into `tabs`; 0 where there is none.
    selected: usize,
}

impl Window {
    /// Its number.
    #[must_use]
    pub const fn id(&self) -> WindowId {
        self.id
    }

    /// Kept or private.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    /// Its tabs, pinned ones first.
    #[must_use]
    pub fn tabs(&self) -> &[Tab] {
        &self.tabs
    }

    /// The tab selected, none where it has none.
    #[must_use]
    pub fn selected(&self) -> Option<&Tab> {
        self.tabs.get(self.selected)
    }

    /// How many of its tabs are pinned.
    fn pinned(&self) -> usize {
        self.tabs.iter().take_while(|tab| tab.pinned).count()
    }
}

/// Something closed, kept to be opened again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Closed {
    /// A tab, with the window it was in and its place there.
    Tab {
        /// The window it was in.
        window: WindowId,
        /// Its kind, which a window it is reopened in must have.
        kind: Kind,
        /// Its place there.
        index: usize,
        /// The tab.
        tab: Tab,
    },
    /// A window, with all its tabs.
    Window(Window),
}

/// How a navigation committed in a tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Commit {
    /// To a new entry, after the current one.
    New(Entry),
    /// To an entry the tab has: back, forward, a reload, a restore; its
    /// page state as the engine hands it now.
    Existing {
        /// The entry's index.
        index: usize,
        /// Its page state now.
        state: PageState,
    },
}

/// What selecting a tab asks of the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selected {
    /// Whether the tab is to be loaded from its entries first.
    pub load: bool,
    /// Whether it was frozen, and is to be thawed at once: it is loaded
    /// again from here on.
    pub thaw: bool,
}

/// What reopening gave back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reopened {
    /// The window it stands in.
    pub window: WindowId,
    /// The tabs it gave back, to be loaded when selected; the window's
    /// selected one at once.
    pub tabs: Vec<TabId>,
}

/// What closing a tab did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closing {
    /// The tab went; its window stays.
    Tab,
    /// It was its window's last tab, and the window went with it.
    Window(WindowId),
}

atomos_error::error! {
    /// Why an operation on the session was refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// No window of that number is open.
        #[error("{0} is not open")]
        NoWindow(WindowId),
        /// No tab of that number is open.
        #[error("{0} is not open")]
        NoTab(TabId),
        /// The tab has no entry at that index.
        #[error("{tab} has no entry {index}")]
        NoEntry {
            /// The tab.
            tab: TabId,
            /// The index asked for.
            index: usize,
        },
        /// A tab moved between a kept and a private window.
        #[error("{tab} cannot move between a kept and a private window")]
        Kinds {
            /// The tab.
            tab: TabId,
        },
        /// A page state larger than the model keeps.
        #[error("a page state of {length} bytes is more than the {LARGEST_PAGE_STATE} kept")]
        PageStateTooLarge {
            /// Its length.
            length: usize,
        },
    }
}

/// The windows open, their tabs, and what was closed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Session {
    /// The windows, in the order they were opened.
    windows: Vec<Window>,
    /// What was closed, newest first.
    closed: VecDeque<Closed>,
    /// The next number to give a window or a tab.
    next: u64,
}

impl Session {
    /// A session with no window.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The windows open, in the order they were opened.
    #[must_use]
    pub fn windows(&self) -> &[Window] {
        &self.windows
    }

    /// What was closed, newest first.
    pub fn closed(&self) -> impl Iterator<Item = &Closed> {
        self.closed.iter()
    }

    /// The window of number `window`.
    ///
    /// # Errors
    ///
    /// Where it is not open.
    pub fn window(&self, window: WindowId) -> Result<&Window, Error> {
        self.windows
            .iter()
            .find(|open| open.id == window)
            .ok_or(Error::NoWindow(window))
    }

    /// The tab of number `tab`.
    ///
    /// # Errors
    ///
    /// Where it is not open.
    pub fn tab(&self, tab: TabId) -> Result<&Tab, Error> {
        let (window, index) = self.place(tab)?;
        Ok(&self.windows[window].tabs[index])
    }

    /// The window `tab` stands in.
    ///
    /// # Errors
    ///
    /// Where it is not open.
    pub fn window_of(&self, tab: TabId) -> Result<&Window, Error> {
        let (window, _) = self.place(tab)?;
        Ok(&self.windows[window])
    }

    /// Where `tab` stands: its window's index and its own.
    fn place(&self, tab: TabId) -> Result<(usize, usize), Error> {
        self.windows
            .iter()
            .enumerate()
            .find_map(|(window, open)| {
                open.tabs
                    .iter()
                    .position(|candidate| candidate.id == tab)
                    .map(|index| (window, index))
            })
            .ok_or(Error::NoTab(tab))
    }

    /// The index of `window` among the windows.
    fn window_index(&self, window: WindowId) -> Result<usize, Error> {
        self.windows
            .iter()
            .position(|open| open.id == window)
            .ok_or(Error::NoWindow(window))
    }

    /// A number not given before.
    fn number(&mut self) -> u64 {
        let number = self.next;
        self.next += 1;
        number
    }

    /// A new window of `kind`, with no tab, last among the windows.
    pub fn open_window(&mut self, kind: Kind) -> WindowId {
        let id = WindowId(self.number());
        self.windows.push(Window {
            id,
            kind,
            tabs: Vec::new(),
            selected: 0,
        });
        id
    }

    /// A new tab in `window`, with no entry yet, opened from `opener` if
    /// it was: placed after the tabs the opener opened before it, or last.
    /// It is not selected, but where it is its window's first tab.
    ///
    /// # Errors
    ///
    /// Where the window is not open, or the opener is no tab of it.
    pub fn open_tab(
        &mut self,
        window: WindowId,
        opener: Option<TabId>,
        now: Moment,
    ) -> Result<TabId, Error> {
        let window_index = self.window_index(window)?;
        let id = TabId(self.number());
        let open = &mut self.windows[window_index];
        let pinned = open.pinned();
        let index = match opener {
            None => open.tabs.len(),
            Some(opener) => {
                let at = open
                    .tabs
                    .iter()
                    .position(|tab| tab.id == opener)
                    .ok_or(Error::NoTab(opener))?;
                let after = (at + 1).max(pinned);
                after
                    + open.tabs[after..]
                        .iter()
                        .take_while(|tab| tab.opener == Some(opener))
                        .count()
            }
        };
        if index <= open.selected && !open.tabs.is_empty() {
            open.selected += 1;
        }
        open.tabs.insert(
            index,
            Tab {
                id,
                pinned: false,
                opener,
                entries: Vec::new(),
                current: 0,
                life: Life::Loaded,
                seen: now,
            },
        );
        Ok(id)
    }

    /// `tab` selected in its window, the tab selected before it seen now.
    ///
    /// # Errors
    ///
    /// Where it is not open.
    pub fn select(&mut self, tab: TabId, now: Moment) -> Result<Selected, Error> {
        let (window, index) = self.place(tab)?;
        let open = &mut self.windows[window];
        // The window holds `tab`: its selected index names a tab.
        open.tabs[open.selected].seen = now;
        open.selected = index;
        let chosen = &mut open.tabs[index];
        chosen.seen = now;
        let thaw = chosen.life == Life::Frozen;
        if thaw {
            chosen.life = Life::Loaded;
        }
        Ok(Selected {
            load: chosen.life.needs_load(),
            thaw,
        })
    }

    /// A navigation committed in `tab`, at `now`, as `transition` says it
    /// came about: the visit it makes for the history, none for a tab of a
    /// private window or a page restored rather than visited.
    ///
    /// # Errors
    ///
    /// Where the tab is not open, or has no entry the commit names.
    pub fn commit(
        &mut self,
        tab: TabId,
        commit: Commit,
        transition: Transition,
        now: Moment,
    ) -> Result<Option<Visit>, Error> {
        let (window, index) = self.place(tab)?;
        let kind = self.windows[window].kind;
        let open = &mut self.windows[window].tabs[index];
        match commit {
            Commit::New(entry) => {
                open.entries.truncate(open.current + 1);
                open.entries.push(entry);
                if open.entries.len() > MOST_ENTRIES {
                    open.entries.remove(0);
                }
                open.current = open.entries.len() - 1;
            }
            Commit::Existing {
                index: entry,
                state,
            } => {
                let existing = open
                    .entries
                    .get_mut(entry)
                    .ok_or(Error::NoEntry { tab, index: entry })?;
                existing.state = state;
                open.current = entry;
            }
        }
        open.life = Life::Loaded;
        let shown = &open.entries[open.current];
        Ok(match (kind, transition) {
            (Kind::Private, _) | (_, Transition::Restored) => None,
            (Kind::Kept, transition) => Some(Visit::new(
                shown.address.clone(),
                shown.title.clone(),
                now,
                transition,
            )),
        })
    }

    /// The current entry of `tab` given the title and page state the engine
    /// says it has now: the title for the history, none for a tab of a
    /// private window or a page without one.
    ///
    /// # Errors
    ///
    /// Where the tab is not open or has no entry yet.
    pub fn update(
        &mut self,
        tab: TabId,
        title: Option<String>,
        state: PageState,
    ) -> Result<Option<Retitled>, Error> {
        let (window, index) = self.place(tab)?;
        let kind = self.windows[window].kind;
        let open = &mut self.windows[window].tabs[index];
        let current = open.current;
        let entry = open.entries.get_mut(current).ok_or(Error::NoEntry {
            tab,
            index: current,
        })?;
        entry.title = title;
        entry.state = state;
        Ok(match (kind, &entry.title) {
            (Kind::Kept, Some(title)) => Some(Retitled::new(
                entry.address.text().to_owned(),
                title.clone(),
            )),
            _ => None,
        })
    }

    /// `tab` given `life`.
    ///
    /// # Errors
    ///
    /// Where it is not open.
    pub fn set_life(&mut self, tab: TabId, life: Life) -> Result<(), Error> {
        let (window, index) = self.place(tab)?;
        self.windows[window].tabs[index].life = life;
        Ok(())
    }

    /// `tab` pinned, last of its window's pinned tabs, or unpinned, first
    /// of the others.
    ///
    /// # Errors
    ///
    /// Where it is not open.
    pub fn pin(&mut self, tab: TabId, pinned: bool) -> Result<(), Error> {
        let (window, index) = self.place(tab)?;
        let open = &mut self.windows[window];
        if open.tabs[index].pinned == pinned {
            return Ok(());
        }
        let selected = open.tabs.get(open.selected).map(|tab| tab.id);
        let mut moving = open.tabs.remove(index);
        moving.pinned = pinned;
        let place = open.pinned();
        open.tabs.insert(place, moving);
        open.selected = selected
            .and_then(|id| open.tabs.iter().position(|tab| tab.id == id))
            .unwrap_or(0);
        Ok(())
    }

    /// `tab` moved to `index` among the tabs of `window`, held within its
    /// own group: the pinned tabs, or the others. A window it was the last
    /// tab of goes, kept nowhere, as a tab dragged out of a window of one
    /// leaves nothing behind; a private one goes with every tab closed in
    /// it.
    ///
    /// # Errors
    ///
    /// Where the tab or the window is not open, or one of the two windows
    /// is private and the other kept.
    pub fn move_tab(&mut self, tab: TabId, window: WindowId, index: usize) -> Result<(), Error> {
        let (from, at) = self.place(tab)?;
        let to = self.window_index(window)?;
        if self.windows[from].kind != self.windows[to].kind {
            return Err(Error::Kinds { tab });
        }
        let selected_from = self.windows[from]
            .tabs
            .get(self.windows[from].selected)
            .map(Tab::id);
        let selected_to = self.windows[to]
            .tabs
            .get(self.windows[to].selected)
            .map(Tab::id);
        let moving = self.windows[from].tabs.remove(at);
        let target = &mut self.windows[to];
        let pinned = target.pinned();
        let place = if moving.pinned {
            index.min(pinned)
        } else {
            index.clamp(pinned, target.tabs.len())
        };
        target.tabs.insert(place, moving);
        for (window, selected) in [(from, selected_from), (to, selected_to)] {
            let open = &mut self.windows[window];
            open.selected = selected
                .and_then(|id| open.tabs.iter().position(|tab| tab.id == id))
                .unwrap_or_else(|| open.tabs.len().saturating_sub(1).min(open.selected));
        }
        // A window its last tab left is gone, and nothing of it is kept:
        // its tab lives on in the other. A private one is gone with every
        // tab closed in it, as when it is closed.
        if self.windows[from].tabs.is_empty() {
            let gone = self.windows.remove(from);
            if gone.kind == Kind::Private {
                self.forget_closed_in(gone.id);
            }
        }
        Ok(())
    }

    /// `tab` closed, and kept to be reopened where its window is kept; the
    /// window closed with it where it was its last tab.
    ///
    /// # Errors
    ///
    /// Where it is not open.
    pub fn close_tab(&mut self, tab: TabId) -> Result<Closing, Error> {
        let (window, index) = self.place(tab)?;
        if self.windows[window].tabs.len() == 1 {
            let id = self.windows[window].id;
            self.close_window(id)?;
            return Ok(Closing::Window(id));
        }
        let open = &mut self.windows[window];
        let closed = open.tabs.remove(index);
        if open.selected > index || open.selected == open.tabs.len() {
            open.selected -= 1;
        }
        let (id, kind) = (open.id, open.kind);
        self.keep(Closed::Tab {
            window: id,
            kind,
            index,
            tab: closed,
        });
        Ok(Closing::Tab)
    }

    /// `window` closed with all its tabs: kept to be reopened where it is
    /// kept, gone with every tab closed in it where it is private.
    ///
    /// # Errors
    ///
    /// Where it is not open.
    pub fn close_window(&mut self, window: WindowId) -> Result<(), Error> {
        let index = self.window_index(window)?;
        let closed = self.windows.remove(index);
        match closed.kind {
            Kind::Kept => self.keep(Closed::Window(closed)),
            Kind::Private => self.forget_closed_in(window),
        }
        Ok(())
    }

    /// Every tab closed in `window` forgotten.
    fn forget_closed_in(&mut self, window: WindowId) {
        self.closed.retain(|kept| match kept {
            Closed::Tab { window: was, .. } => *was != window,
            Closed::Window(_) => true,
        });
    }

    /// `closed` kept, newest first, the oldest let go past the bound.
    fn keep(&mut self, closed: Closed) {
        self.closed.push_front(closed);
        self.closed.truncate(MOST_CLOSED);
    }

    /// The newest thing closed, opened again: a tab in its window at its
    /// place, or in a new window of its kind where its window is gone; a
    /// window with its tabs. Every tab it gives back is unloaded.
    pub fn reopen(&mut self) -> Option<Reopened> {
        let closed = self.closed.pop_front()?;
        Some(match closed {
            Closed::Tab {
                window,
                kind,
                index,
                mut tab,
            } => {
                tab.life = Life::Unloaded;
                let id = tab.id;
                let window = if let Ok(open) = self.window_index(window) {
                    open
                } else {
                    self.open_window(kind);
                    self.windows.len() - 1
                };
                let open = &mut self.windows[window];
                let pinned = open.pinned();
                let place = if tab.pinned {
                    index.min(pinned)
                } else {
                    index.clamp(pinned, open.tabs.len())
                };
                open.tabs.insert(place, tab);
                open.selected = place;
                Reopened {
                    window: open.id,
                    tabs: vec![id],
                }
            }
            Closed::Window(mut window) => {
                for tab in &mut window.tabs {
                    tab.life = Life::Unloaded;
                }
                let reopened = Reopened {
                    window: window.id,
                    tabs: window.tabs.iter().map(Tab::id).collect(),
                };
                self.windows.push(window);
                reopened
            }
        })
    }

    /// The tabs to load first, as a session is restored: the selected tab
    /// of each window, in the windows' order, where it needs loading.
    #[must_use]
    pub fn to_load(&self) -> Vec<TabId> {
        self.windows
            .iter()
            .filter_map(Window::selected)
            .filter(|tab| tab.life.needs_load())
            .map(Tab::id)
            .collect()
    }

    /// Every open tab, with whether it is visible -- the selected tab of
    /// its window -- for the policy that freezes and discards.
    pub fn tabs(&self) -> impl Iterator<Item = (&Tab, bool)> {
        self.windows.iter().flat_map(|window| {
            window
                .tabs
                .iter()
                .enumerate()
                .map(move |(index, tab)| (tab, index == window.selected))
        })
    }
}

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: Apache-2.0

//! The session's file, `atomos-web-session`: the kept windows, their tabs
//! and entries with the engine's page states, and what was closed in them,
//! written whole by replacement and read back as a session to restore.
//!
//! A private window is not written, nor anything closed in one: the file
//! holds what the person would find again after a restart, and a private
//! window is the one thing they asked never to find again. A session read
//! back has every tab unloaded ([`super::Life::Unloaded`]); what loads
//! first is [`Session::to_load`]'s.
//!
//! The reader holds the file to what the session's operations keep true --
//! each window's pinned tabs first, every index inside its list, every
//! number given once and below the next to give, the bounds on entries,
//! page states and closed things -- and refuses a file that breaks one,
//! naming where: a session restored from such a file would break them in
//! turn.

use std::collections::{BTreeSet, VecDeque};
use std::path::Path;

use atomos_cbor::Value;

use super::{
    Closed, Entry, Kind, LARGEST_PAGE_STATE, Life, MOST_CLOSED, MOST_ENTRIES, PageState, Session,
    Tab, TabId, Window, WindowId,
};
use crate::stored::{
    self, Error, Fields, Format, address_of, address_value, map, moment_of, moment_value, number,
    optional_text_value,
};

/// The format: its name, and at most 512 MiB -- a hundred tabs of fifty
/// entries, each with a page state of a hundred kilobytes.
const FORMAT: Format = Format {
    magic: b"atomos-web-session\n",
    most: 512 * 1024 * 1024,
};

impl Session {
    /// The session `bytes` hold, every tab unloaded.
    ///
    /// # Errors
    ///
    /// Where they are no session's file, or one that breaks what the
    /// session keeps true.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let value = FORMAT.read(bytes)?;
        let fields = Fields::of(&value, "session")?;
        let next = fields.next()?;
        let mut numbers = Numbers {
            given: BTreeSet::new(),
            next,
        };
        let windows = fields
            .array("windows")?
            .iter()
            .enumerate()
            .map(|(index, window)| {
                window_of(
                    window,
                    &format!("session.windows[{index}]"),
                    Kind::Kept,
                    &mut numbers,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let closed = fields.array("closed")?;
        if closed.len() > MOST_CLOSED {
            return Err(Error::malformed("session.closed", "at most 25 things"));
        }
        let closed = closed
            .iter()
            .enumerate()
            .map(|(index, closed)| {
                closed_of(closed, &format!("session.closed[{index}]"), &mut numbers)
            })
            .collect::<Result<VecDeque<_>, _>>()?;
        Ok(Self {
            windows,
            closed,
            next,
        })
    }

    /// The bytes of the session's file: its kept windows and what was
    /// closed in them.
    #[must_use]
    pub fn written(&self) -> Vec<u8> {
        let windows = self
            .windows
            .iter()
            .filter(|window| window.kind == Kind::Kept)
            .map(window_value)
            .collect();
        let closed = self
            .closed
            .iter()
            .filter_map(|closed| match closed {
                Closed::Tab {
                    window,
                    kind: Kind::Kept,
                    index,
                    tab,
                } => Some(map([
                    ("index", number(u64::try_from(*index).unwrap_or(u64::MAX))),
                    ("tab", tab_value(tab)),
                    ("window", number(window.0)),
                ])),
                Closed::Tab {
                    kind: Kind::Private,
                    ..
                } => None,
                Closed::Window(window) => Some(map([("window", window_value(window))])),
            })
            .collect();
        FORMAT.written(&map([
            ("closed", Value::Array(closed)),
            ("next", number(self.next)),
            ("windows", Value::Array(windows)),
        ]))
    }

    /// The session the file at `path` holds; a new one where there is none.
    ///
    /// # Errors
    ///
    /// Where the file cannot be read, or is no session's file.
    pub fn open(path: &Path) -> Result<Self, Error> {
        FORMAT
            .contents(path)?
            .map_or_else(|| Ok(Self::new()), |bytes| Self::read(&bytes))
    }

    /// The session written to the file at `path`, replacing it whole.
    ///
    /// # Errors
    ///
    /// Where it cannot be written, or would be larger than its file may
    /// be ([`Error::TooLarge`]); the file is then as it was.
    pub fn write(&self, path: &Path) -> Result<(), Error> {
        FORMAT.replace(path, &self.written())
    }
}

/// The numbers a file gives, each held to be given once and below the
/// next.
struct Numbers {
    /// Those given so far.
    given: BTreeSet<u64>,
    /// The next the session gives.
    next: u64,
}

impl Numbers {
    /// The number at `place`, one given before the next: a window a tab
    /// was closed in, open or closed since, never one the session numbers
    /// later.
    fn before(&self, value: &Value, place: &str) -> Result<u64, Error> {
        let number: u64 = stored::integer(value, place)?;
        if number >= self.next {
            return Err(Error::malformed(place, "a number below the next"));
        }
        Ok(number)
    }

    /// The number at `place`, given once.
    fn take(&mut self, value: &Value, place: &str) -> Result<u64, Error> {
        let number: u64 = stored::integer(value, place)?;
        if number >= self.next || !self.given.insert(number) {
            return Err(Error::malformed(
                place,
                "a number given once and below the next",
            ));
        }
        Ok(number)
    }
}

/// A window as a value.
fn window_value(window: &Window) -> Value {
    map([
        ("id", number(window.id.0)),
        (
            "selected",
            number(u64::try_from(window.selected).unwrap_or(u64::MAX)),
        ),
        (
            "tabs",
            Value::Array(window.tabs.iter().map(tab_value).collect()),
        ),
    ])
}

/// A tab as a value.
fn tab_value(tab: &Tab) -> Value {
    map([
        (
            "entries",
            Value::Array(
                tab.entries
                    .iter()
                    .map(|entry| {
                        map([
                            ("address", address_value(&entry.address)),
                            ("state", Value::Bytes(entry.state.0.clone())),
                            ("title", optional_text_value(entry.title.as_deref())),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "current",
            number(u64::try_from(tab.current).unwrap_or(u64::MAX)),
        ),
        ("id", number(tab.id.0)),
        (
            "opener",
            tab.opener.map_or(Value::Null, |opener| number(opener.0)),
        ),
        ("pinned", Value::Bool(tab.pinned)),
        ("seen", moment_value(tab.seen)),
    ])
}

/// The window at `place`, of `kind`.
fn window_of(
    value: &Value,
    place: &str,
    kind: Kind,
    numbers: &mut Numbers,
) -> Result<Window, Error> {
    let fields = Fields::of(value, place)?;
    let id = WindowId(numbers.take(fields.get("id")?, &format!("{place}.id"))?);
    let tabs = fields
        .array("tabs")?
        .iter()
        .enumerate()
        .map(|(index, tab)| tab_of(tab, &format!("{place}.tabs[{index}]"), numbers))
        .collect::<Result<Vec<_>, _>>()?;
    let selected: usize = fields.integer("selected")?;
    if selected >= tabs.len().max(1) {
        return Err(Error::malformed(
            format!("{place}.selected"),
            "the index of one of its tabs",
        ));
    }
    if tabs
        .windows(2)
        .any(|pair| !pair[0].pinned && pair[1].pinned)
    {
        return Err(Error::malformed(
            format!("{place}.tabs"),
            "pinned tabs first",
        ));
    }
    Ok(Window {
        id,
        kind,
        tabs,
        selected,
    })
}

/// The tab at `place`, unloaded.
fn tab_of(value: &Value, place: &str, numbers: &mut Numbers) -> Result<Tab, Error> {
    let fields = Fields::of(value, place)?;
    let id = TabId(numbers.take(fields.get("id")?, &format!("{place}.id"))?);
    let entries = fields.array("entries")?;
    if entries.len() > MOST_ENTRIES {
        return Err(Error::malformed(
            format!("{place}.entries"),
            "at most 50 entries",
        ));
    }
    let entries = entries
        .iter()
        .enumerate()
        .map(|(index, entry)| entry_of(entry, &format!("{place}.entries[{index}]")))
        .collect::<Result<Vec<_>, _>>()?;
    let current: usize = fields.integer("current")?;
    if current >= entries.len().max(1) {
        return Err(Error::malformed(
            format!("{place}.current"),
            "the index of one of its entries",
        ));
    }
    Ok(Tab {
        id,
        pinned: fields.boolean("pinned")?,
        opener: fields.optional_integer("opener")?.map(TabId),
        entries,
        current,
        life: Life::Unloaded,
        seen: moment_of(fields.get("seen")?, &format!("{place}.seen"))?,
    })
}

/// The entry at `place`.
fn entry_of(value: &Value, place: &str) -> Result<Entry, Error> {
    let fields = Fields::of(value, place)?;
    let state = fields.bytes("state")?;
    if state.len() > LARGEST_PAGE_STATE {
        return Err(Error::malformed(
            format!("{place}.state"),
            "a page state of at most 4 MiB",
        ));
    }
    Ok(Entry {
        address: address_of(fields.get("address")?, &format!("{place}.address"))?,
        title: fields.optional_text("title")?.map(str::to_owned),
        state: PageState(state.to_vec()),
    })
}

/// The closed thing at `place`.
fn closed_of(value: &Value, place: &str, numbers: &mut Numbers) -> Result<Closed, Error> {
    let fields = Fields::of(value, place)?;
    match fields.optional("tab") {
        Some(tab) => Ok(Closed::Tab {
            window: WindowId(numbers.before(fields.get("window")?, &format!("{place}.window"))?),
            kind: Kind::Kept,
            index: fields.integer("index")?,
            tab: tab_of(tab, &format!("{place}.tab"), numbers)?,
        }),
        None => Ok(Closed::Window(window_of(
            fields.get("window")?,
            &format!("{place}.window"),
            Kind::Kept,
            numbers,
        )?)),
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! What apps provide the shell (decision 0262): the kinds a desktop entry
//! declares by `Implements=`, each provider by its app's name and its
//! object's path ([`Provider`]), the items of the two interfaces of
//! atomos's own -- live items and date-menu entries -- read bounded from
//! what a provider sends, the time an item shows drawn from the one moment
//! the provider gave, and the search's results and their descriptions as
//! the search's interface ([`SEARCH`], GNOME's `SearchProvider2` with the
//! activation token) hands them over.
//!
//! What another process sends is untrusted (the rulebook, R18.2): every
//! text is bounded, a list holds at most [`ITEMS`] items, an item whose
//! key has the wrong type, whose text is too long, whose identifier is
//! repeated, which says more than one time or a colour that is no word of
//! libadwaita's accents (`atomos-palette`) refuses its list
//! whole. A key
//! this reader does not know is passed over, as every reader of an `a{sv}`
//! passes one over.
//!
//! Nothing here reads a clock: the caller hands in `CLOCK_BOOTTIME`'s
//! nanoseconds, the clock the Clocks count by (decision 0110), and shows
//! the text that comes back.

use std::collections::BTreeSet;
use std::fmt;

use atomos_namespace::ReverseDomainName;
use atomos_palette::Accent;

/// The search interface, atomos's own under the desktop shell's name
/// (the coordinator's ruling of 2026-12-31 on the block searchfocus;
/// decision 0262's amendment below point 3, proposed, awaits the owner,
/// Q-736): GNOME's [`GNOME_SEARCH`] in its methods and their
/// meaning, but `ActivateResult` and `LaunchSearch` end in the activation
/// token of the person's act, `s`, where GNOME's end in an X11 time stamp,
/// `u` -- another signature, so another name: a provider written to
/// GNOME's text is never called with what it does not take.
pub const SEARCH: &str = atomos_namespace::name!("DesktopShell", "SearchProvider1").word();

/// GNOME Shell's search interface, `org.gnome.Shell.SearchProvider2`,
/// which the shell does not take: an entry that names it is said, and
/// asked nothing ([`not_taken`]).
pub const GNOME_SEARCH: &str = "org.gnome.Shell.SearchProvider2";

/// The interfaces an entry may name by `Implements=` that the shell does
/// not take, though they are a kind's elsewhere: GNOME's search.
pub const NOT_TAKEN: [&str; 1] = [GNOME_SEARCH];

/// The interfaces of `implements` the shell does not take ([`NOT_TAKEN`]),
/// each once, in the order of [`NOT_TAKEN`]: what an entry that names one
/// meant to provide is not asked of it, and the shell says so.
#[must_use]
pub fn not_taken<S: AsRef<str>>(implements: &[S]) -> Vec<&'static str> {
    NOT_TAKEN
        .into_iter()
        .filter(|refused| {
            implements
                .iter()
                .any(|interface| interface.as_ref() == *refused)
        })
        .collect()
}

/// The live items' interface.
pub const LIVE_ITEMS: ReverseDomainName = atomos_namespace::name!("DesktopShell", "LiveItems1");

/// The date menu's entries' interface.
pub const DATE_MENU: ReverseDomainName = atomos_namespace::name!("DesktopShell", "DateMenu1");

/// The media players' interface, MPRIS 2.2's.
pub const MEDIA: &str = "org.mpris.MediaPlayer2";

/// The file actions' interface (decision 0329): a convention, not a D-Bus
/// interface of its own -- a group of keys of its name in the desktop
/// entry ([`crate::file_action`]), and the app's action it names run by
/// `org.freedesktop.Application.ActivateAction` with the files chosen.
pub const FILE_ACTION: ReverseDomainName = atomos_namespace::name!("FileAction1");

/// The commands' interface (decision 0262 as amended on 2026-12-26): a
/// declaration, not a D-Bus interface of its own -- an app that declares it
/// serves [`SEARCH`] over the commands of its active window at
/// [`Kind::object_path`], beside its own search provider, and the shell
/// asks it of the app whose window has the focus alone
/// ([`crate::commands`]).
pub const COMMANDS: ReverseDomainName = atomos_namespace::name!("DesktopShell", "Commands1");

/// The last element of the object path a provider of [`COMMANDS`] serves
/// at, below its app's own.
pub const COMMANDS_PATH: &str = "commands";

/// The longest a provider is waited for, in milliseconds: a call past it is
/// given up and the provider shows nothing for it (decision 0262, point 6).
pub const DEADLINE_MILLISECONDS: u16 = 1000;

/// The most items a provider's list holds: more than a top bar or a date
/// menu has room for.
pub const ITEMS: usize = 16;

/// The most bytes of an identifier.
pub const ID_BYTES: usize = 128;

/// The most bytes of a title, a subtitle, a button's label, a result's name
/// or description.
pub const TEXT_BYTES: usize = 512;

/// The most bytes of a result's identifier: a file's URI, as the person's
/// search service writes one (decision 0205, point 8) -- a path of
/// `PATH_MAX` bytes, each percent-encoded in three, and the URI's start --
/// so that a deep path, or one of names in another script, is shown.
pub const RESULT_ID_BYTES: usize = 3 * 4096 + 64;

/// The most bytes of an icon's name, a time zone's or an action's detailed
/// name.
pub const NAME_BYTES: usize = 255;

/// The most buttons an item has, as a notification has at most three
/// actions shown.
pub const BUTTONS: usize = 3;

/// The most results of a provider the shell reads: decision 0205's bound
/// on a result set.
pub const RESULTS: usize = 64;

/// The most results of a provider the overview shows, as gnome-shell's
/// list of a provider's results shows at most five rows
/// (`MAX_LIST_SEARCH_RESULTS_ROWS`, `js/ui/search.js`).
pub const SHOWN: usize = 5;

/// A kind of contribution a desktop entry declares by `Implements=`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// Search results ([`SEARCH`]).
    Search,
    /// The commands of the app's active window, found from the overview's
    /// search ([`COMMANDS`]).
    Commands,
    /// Live items ([`LIVE_ITEMS`]).
    LiveItems,
    /// Date-menu entries ([`DATE_MENU`]).
    DateMenu,
    /// A media player ([`MEDIA`]).
    Media,
    /// An action on files ([`FILE_ACTION`]), which Files and the viewers
    /// offer, not the shell.
    FileAction,
}

impl Kind {
    /// Every kind.
    pub const ALL: [Self; 6] = [
        Self::Search,
        Self::Commands,
        Self::LiveItems,
        Self::DateMenu,
        Self::Media,
        Self::FileAction,
    ];

    /// The interface the kind is declared by, and served by at
    /// [`Kind::object_path`] where it is a D-Bus interface: every kind's but
    /// [`Kind::FileAction`]'s, whose action is the app's own, and
    /// [`Kind::Commands`]'s, served as [`SEARCH`].
    #[must_use]
    pub const fn interface(self) -> &'static str {
        match self {
            Self::Search => SEARCH,
            Self::Commands => COMMANDS.word(),
            Self::LiveItems => LIVE_ITEMS.word(),
            Self::DateMenu => DATE_MENU.word(),
            Self::Media => MEDIA,
            Self::FileAction => FILE_ACTION.word(),
        }
    }

    /// The object path the kind is served at by the app whose
    /// `org.freedesktop.Application` is at `application`: that path, as the
    /// Desktop Entry Specification's `Implements=` has it, but for
    /// [`Kind::Commands`], `<application>/commands` ([`COMMANDS_PATH`]),
    /// so that an app's own search provider and its commands are two
    /// objects.
    #[must_use]
    pub fn object_path(self, application: &str) -> String {
        match self {
            Self::Commands => format!("{application}/{COMMANDS_PATH}"),
            Self::Search | Self::LiveItems | Self::DateMenu | Self::Media | Self::FileAction => {
                application.to_owned()
            }
        }
    }

    /// The kinds a desktop entry's `Implements=` list declares, each once,
    /// in the order of [`Kind::ALL`]; an interface that is no kind's is
    /// another reader's.
    #[must_use]
    pub fn declared<S: AsRef<str>>(implements: &[S]) -> BTreeSet<Self> {
        implements
            .iter()
            .filter_map(|interface| {
                Self::ALL
                    .into_iter()
                    .find(|kind| kind.interface() == interface.as_ref())
            })
            .collect()
    }
}

/// A provider the shell reaches: an object on the session bus, named by its
/// app's well-known name and its path. One app can be more than one --
/// Files' search results at its app's path and its commands below it -- so
/// whatever the shell keeps of a provider is kept by both.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Provider {
    /// The app's well-known name on the bus.
    pub bus_name: String,
    /// The object's path.
    pub path: String,
}

impl Provider {
    /// The provider of `kind` of the app named `bus_name` whose
    /// `org.freedesktop.Application` is at `application`.
    #[must_use]
    pub fn of(kind: Kind, bus_name: &str, application: &str) -> Self {
        Self {
            bus_name: bus_name.to_owned(),
            path: kind.object_path(application),
        }
    }
}

impl fmt::Display for Provider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} at {}", self.bus_name, self.path)
    }
}

/// A value of an item's dictionary, by the D-Bus type it came with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// `s`.
    Text(String),
    /// `x`.
    Integer(i64),
    /// `b`.
    Boolean(bool),
    /// `a(ss)`: a label and a detailed action name each.
    Pairs(Vec<(String, String)>),
    /// Any other type.
    Other,
}

/// Why a provider's list, or a result's description, was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// The list, or a result's descriptions, is no `aa{sv}`.
    #[error("the list is no array of dictionaries (aa{{sv}})")]
    Shape,
    /// A key had another type than the interface's.
    #[error("the key {key:?} has the wrong type")]
    Type {
        /// The key.
        key: &'static str,
    },
    /// The identifier is missing or empty.
    #[error("an item has no identifier")]
    Unnamed,
    /// A text is longer than its bound.
    #[error("the key {key:?} is longer than its bound")]
    Long {
        /// The key.
        key: &'static str,
    },
    /// More than one of the keys of time.
    #[error("an item says more than one time")]
    Times,
    /// A colour that is no word of the desktop's label colours.
    #[error("the key \"colour\" names no colour of the desktop's palette")]
    Colour,
    /// A time is before the clock's start or past the calendar's range,
    /// or a zone no name.
    #[error("the key {key:?} holds no time")]
    Time {
        /// The key.
        key: &'static str,
    },
    /// An action is no detailed name of an application's action.
    #[error("{name:?} is no detailed name of an action of the app's")]
    Action {
        /// The name, cut to [`NAME_BYTES`].
        name: String,
    },
    /// More than [`BUTTONS`] buttons.
    #[error("an item has more than {BUTTONS} buttons")]
    Buttons,
    /// Two items with one identifier.
    #[error("two items are named {id:?}")]
    Repeated {
        /// The identifier.
        id: String,
    },
    /// More than [`ITEMS`] items.
    #[error("the list holds more than {ITEMS} items")]
    Full,
}

/// What an item's time is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Time {
    /// A countdown that runs, to this `CLOCK_BOOTTIME` nanosecond.
    CountsDownTo(i64),
    /// A count that runs, from this `CLOCK_BOOTTIME` nanosecond, at which
    /// it would have been nought.
    CountsUpFrom(i64),
    /// A count held at these nanoseconds.
    StandsAt(i64),
    /// A clock of this IANA time zone.
    Zone(String),
    /// A moment of the wall clock, in seconds since the Unix epoch: the time
    /// of day it falls at, in the person's zone and format -- the next
    /// alarm's. It never runs.
    At(i64),
}

/// An application's action, as a detailed name gives it: `app.<name>`, or
/// `app.<name>::<target>` with a string target (GIO's
/// `g_action_parse_detailed_name`, its `::` form).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    /// The action's name, without its `app.`.
    pub name: String,
    /// Its string target, where it has one.
    pub target: Option<String>,
}

impl Action {
    /// The action of the detailed name `detailed`.
    ///
    /// # Errors
    ///
    /// [`Malformed::Action`] where it is longer than [`NAME_BYTES`], not in
    /// the `app.` group, or its name is empty or holds a character other
    /// than ASCII letters, digits, `-` and `.` (GIO's
    /// `g_action_name_is_valid`).
    pub fn read(detailed: &str) -> Result<Self, Malformed> {
        let refused = || Malformed::Action {
            name: cut(detailed, NAME_BYTES),
        };
        if detailed.len() > NAME_BYTES {
            return Err(refused());
        }
        let local = detailed.strip_prefix("app.").ok_or_else(refused)?;
        let (name, target) = match local.split_once("::") {
            Some((name, target)) => (name, Some(target.to_owned())),
            None => (local, None),
        };
        if !is_action_name(name) {
            return Err(refused());
        }
        Ok(Self {
            name: name.to_owned(),
            target,
        })
    }

    /// Its detailed name, as [`Action::read`] reads it back.
    #[must_use]
    pub fn detailed(&self) -> String {
        match &self.target {
            Some(target) => format!("app.{}::{target}", self.name),
            None => format!("app.{}", self.name),
        }
    }
}

/// Whether `name` is the name of an action, without its group: not empty,
/// and ASCII letters, digits, `-` and `.` alone (GIO's
/// `g_action_name_is_valid`).
pub(crate) fn is_action_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
}

/// A button of an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Button {
    /// What it says.
    pub label: String,
    /// What it runs.
    pub action: Action,
}

/// An item a provider gave: a live item or a date-menu entry.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Item {
    /// The provider's identifier of it.
    pub id: String,
    /// What it is.
    pub title: String,
    /// A line more, where there is one.
    pub subtitle: Option<String>,
    /// A themed icon's name, where it has one.
    pub icon: Option<String>,
    /// Its time, where it has one.
    pub time: Option<Time>,
    /// The label colour a person gave it, where they gave one (decision
    /// 0267): it marks the item, as its own app shows it, and never says
    /// anything the title does not.
    pub colour: Option<Accent>,
    /// Whether it asks for attention.
    pub urgent: bool,
    /// What a click on it runs, where anything.
    pub action: Option<Action>,
    /// Its buttons.
    pub buttons: Vec<Button>,
}

impl Item {
    /// The item of one dictionary.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where a key has the wrong type, a text is longer than
    /// its bound, the identifier is missing, more than one time is said, a
    /// moment is before the clock's start (a count up's excepted) or a
    /// zone no name, a colour no word of the palette, an action no detailed
    /// name of an application's action, or there are more than [`BUTTONS`]
    /// buttons.
    pub fn read(entries: &[(String, Value)]) -> Result<Self, Malformed> {
        let mut item = Self::default();
        for (key, value) in entries {
            match (key.as_str(), value) {
                ("id", Value::Text(id)) => item.id = bounded("id", id, ID_BYTES)?,
                ("title", Value::Text(title)) => {
                    item.title = cut(title, TEXT_BYTES);
                }
                ("subtitle", Value::Text(subtitle)) => {
                    item.subtitle = Some(cut(subtitle, TEXT_BYTES));
                }
                ("icon", Value::Text(icon)) => {
                    item.icon = Some(bounded("icon", icon, NAME_BYTES)?);
                }
                ("counts-down-to", Value::Integer(at)) => {
                    item.timed(Time::CountsDownTo(moment("counts-down-to", *at)?))?;
                }
                ("counts-up-from", Value::Integer(at)) => {
                    // The moment it would have been nought, which a count
                    // kept from an earlier boot puts before this one's start.
                    item.timed(Time::CountsUpFrom(*at))?;
                }
                ("stands-at", Value::Integer(at)) => {
                    item.timed(Time::StandsAt(moment("stands-at", *at)?))?;
                }
                ("zone", Value::Text(zone)) => item.timed(Time::Zone(zone_named(zone)?))?,
                ("at", Value::Integer(at)) => item.timed(Time::At(wall_moment(*at)?))?,
                ("colour", Value::Text(word)) => {
                    item.colour = Some(Accent::of_word(word).ok_or(Malformed::Colour)?);
                }
                ("urgent", Value::Boolean(urgent)) => item.urgent = *urgent,
                ("action", Value::Text(action)) => item.action = Some(Action::read(action)?),
                ("buttons", Value::Pairs(buttons)) => item.buttons = read_buttons(buttons)?,
                (key, _) => {
                    if let Some(known) = KEYS.iter().find(|known| **known == key) {
                        return Err(Malformed::Type { key: known });
                    }
                    // Another version's key: not this reader's.
                }
            }
        }
        if item.id.is_empty() {
            return Err(Malformed::Unnamed);
        }
        Ok(item)
    }

    /// The item with `time` as its one time.
    fn timed(&mut self, time: Time) -> Result<(), Malformed> {
        if self.time.replace(time).is_some() {
            return Err(Malformed::Times);
        }
        Ok(())
    }

    /// What the item's time says at `now`, `CLOCK_BOOTTIME`'s nanoseconds,
    /// where it is a count: the countdown's time left, rounded up to the
    /// second, so that it says `0:01` until it ends, and nought after; a
    /// count's time, rounded down. A clock's time is the zone's wall time,
    /// which the caller formats.
    #[must_use]
    pub fn counted(&self, now: i64) -> Option<i64> {
        match self.time.as_ref()? {
            Time::CountsDownTo(end) => {
                let left = end.saturating_sub(now).max(0);
                Some(left.saturating_add(SECOND - 1) / SECOND * SECOND)
            }
            Time::CountsUpFrom(start) => Some(now.saturating_sub(*start).max(0) / SECOND * SECOND),
            Time::StandsAt(at) => Some(*at),
            Time::Zone(_) | Time::At(_) => None,
        }
    }

    /// How long from `now` until the count's shown second changes, where
    /// it runs: the shell's next wake for it. `None` for a count held, a
    /// clock, an item without a time and a countdown that has ended.
    #[must_use]
    pub fn next_change(&self, now: i64) -> Option<i64> {
        match self.time.as_ref()? {
            Time::CountsDownTo(end) if *end > now => {
                let left = end.saturating_sub(now);
                Some(match left % SECOND {
                    0 => SECOND,
                    part => part,
                })
            }
            Time::CountsUpFrom(start) => {
                Some(SECOND - now.saturating_sub(*start).rem_euclid(SECOND))
            }
            _ => None,
        }
    }
}

/// A nanosecond's second.
const SECOND: i64 = 1_000_000_000;

/// Every key of an item.
const KEYS: [&str; 13] = [
    "id",
    "title",
    "subtitle",
    "icon",
    "counts-down-to",
    "counts-up-from",
    "stands-at",
    "zone",
    "at",
    "colour",
    "urgent",
    "action",
    "buttons",
];

/// A provider's list of items, read whole.
///
/// # Errors
///
/// [`Malformed`] where an item does not read ([`Item::read`]), two have one
/// identifier, or there are more than [`ITEMS`].
pub fn read(list: &[Vec<(String, Value)>]) -> Result<Vec<Item>, Malformed> {
    if list.len() > ITEMS {
        return Err(Malformed::Full);
    }
    let mut seen = BTreeSet::new();
    list.iter()
        .map(|entries| {
            let item = Item::read(entries)?;
            if !seen.insert(item.id.clone()) {
                return Err(Malformed::Repeated { id: item.id });
            }
            Ok(item)
        })
        .collect()
}

/// A count's text, as GNOME Clocks shows a timer: `M:SS` below an hour,
/// `H:MM:SS` from an hour on, of the whole seconds of `nanoseconds`.
#[must_use]
pub fn clock_text(nanoseconds: i64) -> String {
    let seconds = nanoseconds.max(0) / SECOND;
    let (hours, minutes, seconds) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    if hours > 0 {
        format!("{hours}:{minutes:02}:{seconds:02}")
    } else {
        format!("{minutes}:{seconds:02}")
    }
}

/// A search result's description, as `GetResultMetas` gives it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Meta {
    /// The result's identifier.
    pub id: String,
    /// Its name.
    pub name: String,
    /// A line more, where there is one.
    pub description: Option<String>,
    /// Its icon, a serialised `GIcon` (`g_icon_to_string`), where it has
    /// one.
    pub icon: Option<String>,
}

impl Meta {
    /// The description of one dictionary: `id`, `name`, `description`,
    /// `gicon`; the specification's other keys (`icon`, `icon-data`,
    /// `clipboardText`) are passed over.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where a key has the wrong type, a text is longer than
    /// its bound or the identifier is missing.
    pub fn read(entries: &[(String, Value)]) -> Result<Self, Malformed> {
        let mut meta = Self::default();
        for (key, value) in entries {
            match (key.as_str(), value) {
                ("id", Value::Text(id)) => meta.id = bounded("id", id, RESULT_ID_BYTES)?,
                ("name", Value::Text(name)) => meta.name = cut(name, TEXT_BYTES),
                ("description", Value::Text(description)) => {
                    meta.description = Some(cut(description, TEXT_BYTES));
                }
                ("gicon", Value::Text(icon)) => {
                    meta.icon = Some(bounded("gicon", icon, TEXT_BYTES)?);
                }
                ("id", _) => return Err(Malformed::Type { key: "id" }),
                ("name", _) => return Err(Malformed::Type { key: "name" }),
                ("description", _) => return Err(Malformed::Type { key: "description" }),
                ("gicon", _) => return Err(Malformed::Type { key: "gicon" }),
                _ => {}
            }
        }
        if meta.id.is_empty() {
            return Err(Malformed::Unnamed);
        }
        Ok(meta)
    }
}

/// The terms of what the person typed: its words, parted at white space,
/// as gnome-shell's `getTermsForSearchString` parts them.
#[must_use]
pub fn terms(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

/// Whether `terms` narrow `previous`: as many terms, each beginning with
/// the term before it, so that a provider is asked to search within its
/// last results (`GetSubsearchResultSet`), as gnome-shell's
/// `_isSubSearch` decides.
#[must_use]
pub fn narrows(previous: &[String], terms: &[String]) -> bool {
    !previous.is_empty()
        && previous.len() == terms.len()
        && previous
            .iter()
            .zip(terms)
            .all(|(before, now)| now.starts_with(before.as_str()))
}

/// The identifiers of a result set the shell keeps: the first
/// [`RESULTS`], each at most [`RESULT_ID_BYTES`] long and none empty -- a
/// provider's other identifiers are none it can describe.
#[must_use]
pub fn results(identifiers: Vec<String>) -> Vec<String> {
    identifiers
        .into_iter()
        .filter(|id| !id.is_empty() && id.len() <= RESULT_ID_BYTES)
        .take(RESULTS)
        .collect()
}

/// `text`, where it is at most `bytes` long.
fn bounded(key: &'static str, text: &str, bytes: usize) -> Result<String, Malformed> {
    if text.len() > bytes {
        return Err(Malformed::Long { key });
    }
    Ok(text.to_owned())
}

/// A moment, where it is no earlier than the clock's start.
fn moment(key: &'static str, at: i64) -> Result<i64, Malformed> {
    if at < 0 {
        return Err(Malformed::Time { key });
    }
    Ok(at)
}

/// A moment of the wall clock, in seconds since the Unix epoch, where it
/// is one the calendar holds (years -9999 to 9999).
fn wall_moment(at: i64) -> Result<i64, Malformed> {
    if jiff::Timestamp::from_second(at).is_err() {
        return Err(Malformed::Time { key: "at" });
    }
    Ok(at)
}

/// A time zone's name, where it is one as the IANA database writes them:
/// not empty, at most [`NAME_BYTES`], of ASCII letters, digits and `/`,
/// `_`, `-`, `+`, no part empty or `..`.
fn zone_named(zone: &str) -> Result<String, Malformed> {
    let valid = !zone.is_empty()
        && zone.len() <= NAME_BYTES
        && zone
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
        && zone
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/_-+".contains(&byte));
    if !valid {
        return Err(Malformed::Time { key: "zone" });
    }
    Ok(zone.to_owned())
}

/// The buttons of their pairs.
fn read_buttons(pairs: &[(String, String)]) -> Result<Vec<Button>, Malformed> {
    if pairs.len() > BUTTONS {
        return Err(Malformed::Buttons);
    }
    pairs
        .iter()
        .map(|(label, action)| {
            Ok(Button {
                label: cut(label, TEXT_BYTES),
                action: Action::read(action)?,
            })
        })
        .collect()
}

/// `text` cut to at most `bytes`, at a character's boundary.
pub(crate) fn cut(text: &str, bytes: usize) -> String {
    text[..text.floor_char_boundary(bytes)].to_owned()
}

#[cfg(test)]
mod tests {
    /// Requirement: the longest result identifier the shell keeps is the
    /// longest the person's search service writes, so that no file it
    /// finds is dropped by the shell for its path's length (decision 0205
    /// point 8; review of M22.48, finding 7). Technique: equivalence of
    /// the two sides' bounds. Oracle: the service's own.
    #[test]
    fn the_longest_identifier_kept_is_the_longest_the_search_writes() {
        assert_eq!(
            crate::provided::RESULT_ID_BYTES,
            atomos_search_interface::IDENTIFIER_BYTES
        );
    }

    /// Verifies: R21.6. Technique: scenario, the one interface the shell
    /// asks and the search service serves, named on both sides (the
    /// service links no GLib, so names it again). Oracle: the shell's own.
    #[test]
    fn the_search_service_serves_the_interface_the_shell_asks() {
        assert_eq!(crate::provided::SEARCH, atomos_search_interface::INTERFACE);
    }

    mod declaration {
        use crate::provided::{
            COMMANDS, DATE_MENU, FILE_ACTION, GNOME_SEARCH, Kind, LIVE_ITEMS, MEDIA, Provider,
            SEARCH, not_taken,
        };

        /// Verifies: R14.3. Technique: partition -- GNOME's search named
        /// alone, beside a kind, twice, and not at all. Oracle:
        /// specification (the coordinator's ruling of 2026-12-31 on
        /// searchfocus, decision 0262's amendment below point 3, proposed,
        /// Q-736: atomos's signature under its own name, GNOME's not taken and
        /// said).
        #[test]
        fn gnome_s_search_is_no_kind_and_is_said_as_not_taken() {
            assert_ne!(SEARCH, GNOME_SEARCH);
            assert_eq!(SEARCH, "de.ts13.atomos.DesktopShell.SearchProvider1");
            assert_eq!(
                Kind::declared(&[GNOME_SEARCH]),
                std::collections::BTreeSet::new()
            );
            assert_eq!(not_taken(&[GNOME_SEARCH]), [GNOME_SEARCH]);
            assert_eq!(
                not_taken(&[GNOME_SEARCH, LIVE_ITEMS.word(), GNOME_SEARCH]),
                [GNOME_SEARCH]
            );
            assert_eq!(
                Kind::declared(&[GNOME_SEARCH, LIVE_ITEMS.word()])
                    .into_iter()
                    .collect::<Vec<_>>(),
                [Kind::LiveItems]
            );
            assert_eq!(not_taken(&[SEARCH, LIVE_ITEMS.word()]), Vec::<&str>::new());
            assert_eq!(not_taken::<&str>(&[]), Vec::<&str>::new());
        }

        /// Verifies: R14.3. Technique: partition, known, unknown and
        /// repeated interfaces. Oracle: specification (decision 0262's
        /// `Implements=`, amended by 0329).
        #[test]
        fn the_kinds_declared_are_those_of_the_known_interfaces_each_once() {
            let declared = Kind::declared(&[
                "org.freedesktop.ImageAcquire",
                DATE_MENU.word(),
                SEARCH,
                DATE_MENU.word(),
                LIVE_ITEMS.word(),
                FILE_ACTION.word(),
                MEDIA,
                COMMANDS.word(),
            ]);
            assert_eq!(
                declared.into_iter().collect::<Vec<_>>(),
                [
                    Kind::Search,
                    Kind::Commands,
                    Kind::LiveItems,
                    Kind::DateMenu,
                    Kind::Media,
                    Kind::FileAction
                ]
            );
            assert_eq!(
                Kind::declared::<&str>(&[]),
                std::collections::BTreeSet::new()
            );
        }

        /// Verifies: R14.3. Technique: scenario, every kind. Oracle:
        /// specification (decisions 0262 and 0329).
        #[test]
        fn each_kind_is_declared_by_its_interface() {
            let interfaces: Vec<&str> = Kind::ALL.iter().map(|kind| kind.interface()).collect();
            assert_eq!(
                interfaces,
                [
                    SEARCH,
                    COMMANDS.word(),
                    LIVE_ITEMS.word(),
                    DATE_MENU.word(),
                    MEDIA,
                    FILE_ACTION.word()
                ]
            );
        }

        /// Verifies: R21.6. Technique: scenario, every kind. Oracle:
        /// specification (decision 0262 point 1, and its amendment of
        /// 2026-12-26: the commands below the app's path).
        #[test]
        fn every_kind_is_served_at_its_app_s_path_but_the_commands_below_it() {
            let application = "/de/ts13/atomos/Files";
            let paths: Vec<String> = Kind::ALL
                .iter()
                .map(|kind| kind.object_path(application))
                .collect();
            assert_eq!(
                paths,
                [
                    application,
                    "/de/ts13/atomos/Files/commands",
                    application,
                    application,
                    application,
                    application
                ]
            );
            let commands = Provider::of(Kind::Commands, "de.ts13.atomos.Files", application);
            assert_eq!(
                commands,
                Provider {
                    bus_name: "de.ts13.atomos.Files".to_owned(),
                    path: "/de/ts13/atomos/Files/commands".to_owned(),
                }
            );
            assert_eq!(
                commands.to_string(),
                "de.ts13.atomos.Files at /de/ts13/atomos/Files/commands"
            );
        }
    }

    mod actions {
        use crate::provided::{Action, Malformed, NAME_BYTES};

        #[test]
        fn an_application_s_action_reads_with_and_without_its_target() {
            assert_eq!(
                Action::read("app.pause-timer::a1"),
                Ok(Action {
                    name: "pause-timer".to_owned(),
                    target: Some("a1".to_owned())
                })
            );
            assert_eq!(
                Action::read("app.show.world"),
                Ok(Action {
                    name: "show.world".to_owned(),
                    target: None
                })
            );
            assert_eq!(
                Action::read("app.stop-alarm::").map(|action| action.detailed()),
                Ok("app.stop-alarm::".to_owned())
            );
        }

        #[test]
        fn an_action_of_another_group_or_an_invalid_name_is_refused() {
            for refused in ["win.close", "app.", "app.a b", "app.x/y::t", "pause"] {
                assert_eq!(
                    Action::read(refused),
                    Err(Malformed::Action {
                        name: refused.to_owned()
                    }),
                    "{refused}"
                );
            }
            let long = format!("app.{}\u{e9}", "a".repeat(NAME_BYTES));
            let Err(Malformed::Action { name }) = Action::read(&long) else {
                panic!("a name past its bound is refused");
            };
            assert!(name.len() <= NAME_BYTES && long.starts_with(&name));
        }

        #[test]
        fn a_detailed_name_reads_back_as_it_was_written() {
            let action = Action {
                name: "reset-timer".to_owned(),
                target: Some("b2".to_owned()),
            };
            assert_eq!(action.detailed(), "app.reset-timer::b2");
            assert_eq!(Action::read(&action.detailed()), Ok(action));
        }
    }

    mod items {
        use atomos_palette::Accent;

        use crate::provided::{
            Action, BUTTONS, Button, ITEMS, Item, Malformed, NAME_BYTES, TEXT_BYTES, Time, Value,
            read,
        };

        fn text(key: &str, value: &str) -> (String, Value) {
            (key.to_owned(), Value::Text(value.to_owned()))
        }

        fn integer(key: &str, value: i64) -> (String, Value) {
            (key.to_owned(), Value::Integer(value))
        }

        #[test]
        fn every_key_of_an_item_is_read() {
            let item = Item::read(&[
                text("id", "t1"),
                text("title", "Eggs"),
                text("subtitle", "Kitchen"),
                text("icon", "timer-symbolic"),
                integer("counts-down-to", 60),
                ("urgent".to_owned(), Value::Boolean(true)),
                text("action", "app.show-timer::t1"),
                (
                    "buttons".to_owned(),
                    Value::Pairs(vec![("Pause".to_owned(), "app.pause-timer::t1".to_owned())]),
                ),
                text("colour", "red"),
                ("another".to_owned(), Value::Other),
            ]);
            assert_eq!(
                item,
                Ok(Item {
                    id: "t1".to_owned(),
                    title: "Eggs".to_owned(),
                    subtitle: Some("Kitchen".to_owned()),
                    icon: Some("timer-symbolic".to_owned()),
                    time: Some(Time::CountsDownTo(60)),
                    colour: Some(Accent::Red),
                    urgent: true,
                    action: Some(Action {
                        name: "show-timer".to_owned(),
                        target: Some("t1".to_owned())
                    }),
                    buttons: vec![Button {
                        label: "Pause".to_owned(),
                        action: Action {
                            name: "pause-timer".to_owned(),
                            target: Some("t1".to_owned())
                        }
                    }],
                })
            );
        }

        #[test]
        fn each_time_is_read_by_its_key() {
            for (entry, time) in [
                (integer("counts-up-from", 5), Time::CountsUpFrom(5)),
                (integer("stands-at", 7), Time::StandsAt(7)),
                (
                    text("zone", "America/Argentina/Buenos_Aires"),
                    Time::Zone("America/Argentina/Buenos_Aires".to_owned()),
                ),
                (
                    text("zone", "Etc/GMT+5"),
                    Time::Zone("Etc/GMT+5".to_owned()),
                ),
                (integer("at", 1_798_786_800), Time::At(1_798_786_800)),
                (integer("at", -86_400), Time::At(-86_400)),
            ] {
                let item = Item::read(&[text("id", "a"), entry]).map(|item| item.time);
                assert_eq!(item, Ok(Some(time)));
            }
        }

        #[test]
        fn a_moment_of_the_wall_clock_never_runs_and_past_the_calendar_is_refused() {
            let item = Item::read(&[text("id", "a"), integer("at", 1_798_786_800)])
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!((item.counted(5), item.next_change(5)), (None, None));
            for at in [i64::MAX, i64::MIN, 253_402_300_800] {
                assert_eq!(
                    Item::read(&[text("id", "a"), integer("at", at)]),
                    Err(Malformed::Time { key: "at" })
                );
            }
        }

        #[test]
        fn an_item_without_an_identifier_is_refused() {
            assert_eq!(
                Item::read(&[text("title", "Eggs")]),
                Err(Malformed::Unnamed)
            );
            assert_eq!(Item::read(&[text("id", "")]), Err(Malformed::Unnamed));
        }

        #[test]
        fn a_known_key_of_the_wrong_type_is_refused() {
            for (key, value) in [
                ("id", Value::Integer(1)),
                ("title", Value::Boolean(true)),
                ("counts-down-to", Value::Text("1".to_owned())),
                ("urgent", Value::Other),
                ("colour", Value::Integer(5)),
                ("buttons", Value::Text("Pause".to_owned())),
            ] {
                let read = Item::read(&[text("id", "a"), (key.to_owned(), value)]);
                assert_eq!(read, Err(Malformed::Type { key }), "{key}");
            }
        }

        #[test]
        fn every_colour_of_the_palette_is_read_by_its_word_and_an_item_without_one_has_none() {
            for colour in Accent::ALL {
                let item = Item::read(&[text("id", "a"), text("colour", colour.word())]);
                assert_eq!(item.map(|item| item.colour), Ok(Some(colour)));
            }
            assert_eq!(
                Item::read(&[text("id", "a")]).map(|item| item.colour),
                Ok(None)
            );
        }

        #[test]
        fn a_colour_that_is_no_word_of_the_palette_refuses_the_item() {
            let long = "r".repeat(TEXT_BYTES);
            for word in ["", "Red", "magenta", "#ff0000", "accent", long.as_str()] {
                assert_eq!(
                    Item::read(&[text("id", "a"), text("colour", word)]),
                    Err(Malformed::Colour),
                    "{word:?}"
                );
            }
        }

        #[test]
        fn a_text_past_its_bound_is_cut_and_a_name_past_its_bound_refused() {
            // A timer's name of the Clocks' may be 1000 characters long: shown
            // cut, at a character's boundary, rather than its list refused.
            let long = format!("a{}", "\u{e4}".repeat(TEXT_BYTES));
            let item = Item::read(&[
                text("id", "a"),
                text("title", &long),
                text("subtitle", &long),
            ])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(
                item.title,
                format!("a{}", "\u{e4}".repeat(TEXT_BYTES / 2 - 1))
            );
            assert_eq!(item.subtitle, Some(item.title.clone()));
            assert_eq!(
                Item::read(&[text("id", &long)]),
                Err(Malformed::Long { key: "id" })
            );
            assert_eq!(
                Item::read(&[text("id", "a"), text("icon", &"i".repeat(NAME_BYTES + 1))]),
                Err(Malformed::Long { key: "icon" })
            );
        }

        #[test]
        fn more_than_one_time_or_a_time_before_the_clock_s_start_is_refused() {
            assert_eq!(
                Item::read(&[
                    text("id", "a"),
                    integer("counts-down-to", 1),
                    text("zone", "UTC")
                ]),
                Err(Malformed::Times)
            );
            for key in ["counts-down-to", "stands-at"] {
                assert_eq!(
                    Item::read(&[text("id", "a"), integer(key, -1)]),
                    Err(Malformed::Time { key })
                );
            }
        }

        #[test]
        fn a_count_up_kept_from_an_earlier_boot_starts_before_this_one() {
            use crate::provided::SECOND;

            let item = Item::read(&[text("id", "a"), integer("counts-up-from", -2 * SECOND)])
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(item.time, Some(Time::CountsUpFrom(-2 * SECOND)));
            assert_eq!(item.counted(3 * SECOND), Some(5 * SECOND));
            assert_eq!(item.next_change(3 * SECOND + 1), Some(SECOND - 1));
        }

        #[test]
        fn a_zone_that_is_no_name_of_the_database_is_refused() {
            let long = "Z".repeat(NAME_BYTES + 1);
            for zone in [
                "",
                "../etc/passwd",
                "Europe//Berlin",
                "Europe/./Berlin",
                "Europe/Berlin ",
                "/UTC",
                long.as_str(),
            ] {
                assert_eq!(
                    Item::read(&[text("id", "a"), text("zone", zone)]),
                    Err(Malformed::Time { key: "zone" }),
                    "{zone:?}"
                );
            }
        }

        #[test]
        fn buttons_past_their_bound_or_with_another_s_action_are_refused() {
            let pair = ("Stop".to_owned(), "app.stop-alarm::a".to_owned());
            assert_eq!(
                Item::read(&[
                    text("id", "a"),
                    (
                        "buttons".to_owned(),
                        Value::Pairs(vec![pair.clone(); BUTTONS + 1])
                    )
                ]),
                Err(Malformed::Buttons)
            );
            assert_eq!(
                Item::read(&[
                    text("id", "a"),
                    (
                        "buttons".to_owned(),
                        Value::Pairs(vec![("Stop".to_owned(), "win.close".to_owned())])
                    )
                ]),
                Err(Malformed::Action {
                    name: "win.close".to_owned()
                })
            );
            assert_eq!(
                Item::read(&[
                    text("id", "a"),
                    (
                        "buttons".to_owned(),
                        Value::Pairs(vec![("S".repeat(TEXT_BYTES + 1), pair.1)])
                    )
                ])
                .map(|item| item.buttons[0].label.len()),
                Ok(TEXT_BYTES)
            );
        }

        #[test]
        fn a_list_is_read_whole_or_refused_whole() {
            let one = vec![text("id", "a")];
            let other = vec![text("id", "b")];
            assert_eq!(
                read(&[one.clone(), other.clone()]).map(|items| items.len()),
                Ok(2)
            );
            assert_eq!(
                read(&[one.clone(), one.clone()]),
                Err(Malformed::Repeated { id: "a".to_owned() })
            );
            assert_eq!(
                read(&[one.clone(), vec![text("title", "none")]]),
                Err(Malformed::Unnamed)
            );
            let full: Vec<Vec<(String, Value)>> = (0..=ITEMS)
                .map(|number| vec![text("id", &number.to_string())])
                .collect();
            assert_eq!(read(&full), Err(Malformed::Full));
            assert_eq!(read(&full[..ITEMS]).map(|items| items.len()), Ok(ITEMS));
        }
    }

    mod times {
        use crate::provided::{Item, Time, clock_text};

        const SECOND: i64 = 1_000_000_000;

        fn timed(time: Time) -> Item {
            Item {
                id: "a".to_owned(),
                time: Some(time),
                ..Item::default()
            }
        }

        #[test]
        fn a_countdown_shows_its_time_left_rounded_up_and_nought_once_it_ended() {
            let timer = timed(Time::CountsDownTo(100 * SECOND));
            assert_eq!(timer.counted(40 * SECOND), Some(60 * SECOND));
            assert_eq!(timer.counted(40 * SECOND + 1), Some(60 * SECOND));
            assert_eq!(timer.counted(100 * SECOND - 1), Some(SECOND));
            assert_eq!(timer.counted(100 * SECOND), Some(0));
            assert_eq!(timer.counted(200 * SECOND), Some(0));
        }

        #[test]
        fn a_countdown_changes_at_each_second_s_edge_until_it_ends() {
            let timer = timed(Time::CountsDownTo(100 * SECOND));
            assert_eq!(timer.next_change(40 * SECOND), Some(SECOND));
            assert_eq!(timer.next_change(40 * SECOND + 250), Some(SECOND - 250));
            assert_eq!(timer.next_change(100 * SECOND), None);
            let far = timed(Time::CountsDownTo(i64::MAX)).next_change(i64::MIN);
            assert!(far.is_some_and(|change| (1..=SECOND).contains(&change)));
        }

        #[test]
        fn a_count_shows_its_whole_seconds_and_changes_at_the_next() {
            let stopwatch = timed(Time::CountsUpFrom(10 * SECOND));
            assert_eq!(stopwatch.counted(15 * SECOND + 999), Some(5 * SECOND));
            assert_eq!(stopwatch.counted(5 * SECOND), Some(0));
            assert_eq!(stopwatch.next_change(15 * SECOND + 250), Some(SECOND - 250));
            assert_eq!(stopwatch.next_change(15 * SECOND), Some(SECOND));
        }

        #[test]
        fn a_count_held_shows_its_time_and_never_changes() {
            let held = timed(Time::StandsAt(61 * SECOND));
            assert_eq!(held.counted(0), Some(61 * SECOND));
            assert_eq!(held.next_change(0), None);
        }

        #[test]
        fn a_clock_and_an_item_without_a_time_count_nothing() {
            let clock = timed(Time::Zone("UTC".to_owned()));
            assert_eq!(clock.counted(0), None);
            assert_eq!(clock.next_change(0), None);
            let plain = Item::default();
            assert_eq!(plain.counted(0), None);
            assert_eq!(plain.next_change(0), None);
        }

        #[test]
        fn a_count_is_written_as_gnome_clocks_writes_a_timer() {
            assert_eq!(clock_text(0), "0:00");
            assert_eq!(clock_text(-SECOND), "0:00");
            assert_eq!(clock_text(59 * SECOND + 999), "0:59");
            assert_eq!(clock_text(61 * SECOND), "1:01");
            assert_eq!(clock_text(3600 * SECOND), "1:00:00");
            assert_eq!(clock_text((36_000 + 61) * SECOND), "10:01:01");
        }
    }

    mod search {
        use crate::provided::{
            Malformed, Meta, RESULT_ID_BYTES, RESULTS, TEXT_BYTES, Value, narrows, results, terms,
        };

        fn text(key: &str, value: &str) -> (String, Value) {
            (key.to_owned(), Value::Text(value.to_owned()))
        }

        fn words(text: &[&str]) -> Vec<String> {
            text.iter().map(|word| (*word).to_owned()).collect()
        }

        #[test]
        fn the_terms_are_the_words_typed() {
            assert_eq!(
                terms("  berlin  time\tzone "),
                words(&["berlin", "time", "zone"])
            );
            assert_eq!(terms(" \t"), Vec::<String>::new());
        }

        #[test]
        fn a_query_narrows_the_last_where_each_term_begins_with_the_one_before() {
            assert!(narrows(&words(&["ber"]), &words(&["berl"])));
            assert!(narrows(&words(&["a", "b"]), &words(&["a", "bc"])));
            assert!(!narrows(&words(&["berl"]), &words(&["ber"])));
            assert!(!narrows(&words(&["a"]), &words(&["a", "b"])));
            assert!(!narrows(&[], &[]));
        }

        #[test]
        fn a_result_set_keeps_its_first_identifiers_that_can_be_described() {
            let deep = "x".repeat(RESULT_ID_BYTES);
            let mut given = vec![String::new(), "x".repeat(RESULT_ID_BYTES + 1), deep.clone()];
            given.extend((0..2 * RESULTS).map(|number| number.to_string()));
            let kept = results(given);
            assert_eq!(kept.len(), RESULTS);
            assert_eq!(
                kept.first(),
                Some(&deep),
                "a file's URI of a deep path kept"
            );
            assert_eq!(kept.get(1).map(String::as_str), Some("0"));
        }

        #[test]
        fn a_description_reads_its_four_keys_and_passes_over_the_rest() {
            assert_eq!(
                Meta::read(&[
                    text("id", "file:///home/ada/a.txt"),
                    text("name", "a.txt"),
                    text("description", "~"),
                    text("gicon", ". GThemedIcon text-x-generic"),
                    ("icon-data".to_owned(), Value::Other),
                ]),
                Ok(Meta {
                    id: "file:///home/ada/a.txt".to_owned(),
                    name: "a.txt".to_owned(),
                    description: Some("~".to_owned()),
                    icon: Some(". GThemedIcon text-x-generic".to_owned()),
                })
            );
        }

        #[test]
        fn a_description_with_a_key_of_the_wrong_type_or_without_its_identifier_is_refused() {
            for key in ["id", "name", "description", "gicon"] {
                assert!(
                    matches!(
                        Meta::read(&[text("id", "a"), (key.to_owned(), Value::Boolean(true))]),
                        Err(Malformed::Type { .. })
                    ),
                    "{key}"
                );
            }
            assert_eq!(Meta::read(&[text("name", "a")]), Err(Malformed::Unnamed));
            let deep = "x".repeat(RESULT_ID_BYTES);
            assert_eq!(
                Meta::read(&[text("id", &deep)]).map(|meta| meta.id),
                Ok(deep.clone())
            );
            assert_eq!(
                Meta::read(&[text("id", &format!("{deep}x"))]),
                Err(Malformed::Long { key: "id" })
            );
            assert_eq!(
                Meta::read(&[
                    text("id", "a"),
                    text("name", &"n".repeat(TEXT_BYTES + 1)),
                    text("description", &"d".repeat(TEXT_BYTES + 1)),
                ])
                .map(|meta| (meta.name.len(), meta.description.map(|text| text.len()))),
                Ok((TEXT_BYTES, Some(TEXT_BYTES)))
            );
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// A text cut to a bound keeps the longest beginning of it that is
        /// whole characters within the bound: an application's identifier,
        /// a window's title, a search result's words alike. Technique:
        /// property, any texts and bounds. Oracle: invariant.
        #[test]
        fn a_cut_keeps_the_longest_whole_characters_within_the_bound(
            text in "\\PC{0,24}",
            bytes in 0usize..64,
        ) {
            let kept = crate::provided::cut(&text, bytes);
            proptest::prop_assert!(text.starts_with(&kept));
            proptest::prop_assert!(kept.len() <= bytes);
            let next = text[kept.len()..].chars().next();
            proptest::prop_assert!(next.is_none_or(|next| kept.len() + next.len_utf8() > bytes));
        }
    }
}

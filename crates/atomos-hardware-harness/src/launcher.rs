// SPDX-License-Identifier: Apache-2.0

//! How a claim opens an app: as the person opens it, through the shell
//! ([`crate::overview`]), by the harness's own keyboard and placing
//! pointer ([`atomos_session_driver::input`]); never by starting its unit
//! alone, whose `--gapplication-service` program shows no window until it
//! is activated (the coordinator's finding on the test laptop,
//! 2026-12-29). Two ways ([`Way`]):
//!
//! - **by its dock item** ([`crate::dock`]): Super, and the app's item in
//!   the overview's dock clicked -- the way of every start measured cold,
//!   as no search's providers run beside it: typing a name into the search
//!   starts each app that answers searches, the app itself among them (a
//!   guest showed it, 2026-12-29);
//! - **by its name** ([`chosen`]): Super, the app's name typed into the
//!   overview's search, then Return.
//!
//! **The name typed** ([`prefix`], [`chosen`]): the shortest beginning of
//! the app's name, as the machine's language names it in the app's own
//! desktop entry ([`names`]), of letters that lie alike on QWERTY, QWERTZ
//! and AZERTY ([`ALIKE`]), and that no other entry's name starts a word
//! with -- so that the keys are right whatever the machine's layout, and
//! the search's first row is the app's. An app without one is not
//! measured, and is listed as such beside the results. The harness holds
//! no keymap.
//!
//! **A launch** ([`Launches::launched`]): the clock read right before the
//! act that opens the app -- the dock item's button pressed, or Return;
//! the overview's opening and the search's wait lie before it, a settling
//! time, never part of a figure -- and the first new window the compositor
//! presents after it. What proves the way right -- the place clicked, or
//! the name typed -- is that window: it must be a process's of the app's
//! own unit's control group. Another app's window, or none, makes the start
//! invalid, said with the app that came; never counted, never silently
//! repeated.

use std::fmt::Write as _;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use atomos_desktop_entry::entry::{self, Entry as DesktopEntry, Flag};
use atomos_desktop_entry::keyfile::Locale;
use atomos_frametrace::suites::{FirstPresented, first_presented};
use atomos_journal::message::compositor::says_window_first_presented;
use atomos_node::journal::file::Entry;
use atomos_syscall::time::{self, ClockId};
use atomos_syscall::uinput::{
    KEY_A, KEY_B, KEY_C, KEY_D, KEY_E, KEY_ENTER, KEY_ESCAPE, KEY_F, KEY_G, KEY_H, KEY_I, KEY_J,
    KEY_K, KEY_L, KEY_M, KEY_N, KEY_O, KEY_P, KEY_Q, KEY_R, KEY_S, KEY_T, KEY_U, KEY_V, KEY_W,
    KEY_X, KEY_Y, KEY_Z,
};
use atomos_syscall_process::Errno;

use crate::claims::resize::Front;
use crate::injection::{Placing, Typing};
use crate::journal_reader::{self, Journals, Waited};
use crate::machine::Machine;
use crate::memory;
use crate::overview::{clicked, docked, emptied, pressed, searched, tapped};
use crate::session;
use crate::starts::App;

/// The letters a key types alike on QWERTY, QWERTZ and AZERTY, each with
/// that key: every letter but those the three swap or move (`a`, `m`, `q`,
/// `w`, `y`, `z`).
pub const ALIKE: [(char, u16); 20] = [
    ('b', KEY_B),
    ('c', KEY_C),
    ('d', KEY_D),
    ('e', KEY_E),
    ('f', KEY_F),
    ('g', KEY_G),
    ('h', KEY_H),
    ('i', KEY_I),
    ('j', KEY_J),
    ('k', KEY_K),
    ('l', KEY_L),
    ('n', KEY_N),
    ('o', KEY_O),
    ('p', KEY_P),
    ('r', KEY_R),
    ('s', KEY_S),
    ('t', KEY_T),
    ('u', KEY_U),
    ('v', KEY_V),
    ('x', KEY_X),
];

/// Every letter with the key that types it on QWERTY, by the key's name in
/// Linux's `input-event-codes.h`.
pub const LETTERS: [(char, u16); 26] = [
    ('a', KEY_A),
    ('b', KEY_B),
    ('c', KEY_C),
    ('d', KEY_D),
    ('e', KEY_E),
    ('f', KEY_F),
    ('g', KEY_G),
    ('h', KEY_H),
    ('i', KEY_I),
    ('j', KEY_J),
    ('k', KEY_K),
    ('l', KEY_L),
    ('m', KEY_M),
    ('n', KEY_N),
    ('o', KEY_O),
    ('p', KEY_P),
    ('q', KEY_Q),
    ('r', KEY_R),
    ('s', KEY_S),
    ('t', KEY_T),
    ('u', KEY_U),
    ('v', KEY_V),
    ('w', KEY_W),
    ('x', KEY_X),
    ('y', KEY_Y),
    ('z', KEY_Z),
];

/// Where the machine's keyboard layout is written, as the compositor reads
/// it (`XKBLAYOUT`, its first layout the one in use at the start).
pub const KEYBOARD: &str = "/etc/default/keyboard";

/// The first layout `text` -- [`KEYBOARD`]'s -- names in `XKBLAYOUT`, bare
/// or quoted; none where it names none.
#[must_use]
pub fn layout(text: &str) -> Option<String> {
    let value = text
        .lines()
        .find_map(|line| line.trim().strip_prefix("XKBLAYOUT="))?;
    let first = value
        .trim_matches(|c| c == '"' || c == '\'')
        .split(',')
        .next()
        .unwrap_or_default()
        .trim();
    (!first.is_empty()).then(|| first.to_owned())
}

/// The letters the harness types where the machine's keyboard `layout` is
/// in use, each by its key in [`LETTERS`]: every letter on QWERTY (`us`,
/// `gb`), every letter but `y` and `z`, which QWERTZ swaps (`de`, `at`,
/// `ch`), and on any other layout, or none read, the letters [`ALIKE`].
#[must_use]
pub fn typable(layout: Option<&str>) -> Vec<char> {
    match layout {
        Some("us" | "gb") => LETTERS.iter().map(|(letter, _)| *letter).collect(),
        Some("de" | "at" | "ch") => LETTERS
            .iter()
            .map(|(letter, _)| *letter)
            .filter(|letter| !matches!(letter, 'y' | 'z'))
            .collect(),
        _ => ALIKE.iter().map(|(letter, _)| *letter).collect(),
    }
}

/// Where the machine's desktop entries lie, in the order the search finds
/// them, below the person's own (`~/.local/share/applications`): the
/// specification's `XDG_DATA_DIRS` by default.
pub const ENTRIES: [&str; 2] = ["/usr/local/share/applications", "/usr/share/applications"];

atomos_error::error! {
    /// Why an app was not opened.
    #[derive(Debug)]
    pub enum Error {
        /// The app of this ID was not opened, as said.
        #[error("{name} was not opened: {why}")]
        Unopened {
            /// The app's ID.
            name: String,
            /// Why not.
            why: String,
        },
    }
}

atomos_error::error! {
    /// Why no window was read.
    #[derive(Debug)]
    pub enum Unseen {
        /// The journal was not read.
        #[error(transparent)]
        Journal(#[from] journal_reader::Error),
        /// No window came -- of the process `pid`, where one is asked -- within
        /// `within`; what of the journal could not be read meanwhile, a line
        /// each.
        #[error("{}", no_window(*pid, *within, unread))]
        NoWindow {
            /// The process whose window was waited for, where one was.
            pid: Option<u32>,
            /// How long it was waited for.
            within: Duration,
            /// What of the journal could not be read.
            unread: Vec<String>,
        },
    }
}

/// The sentence of [`Unseen::NoWindow`].
fn no_window(pid: Option<u32>, within: Duration, unread: &[String]) -> String {
    let mut why = match pid {
        Some(pid) => format!(
            "process {pid} showed no window within {} s",
            within.as_secs()
        ),
        None => format!("no window came within {} s", within.as_secs()),
    };
    if !unread.is_empty() {
        let _ = write!(why, "; of the journal, unread: {}", unread.join("; "));
    }
    why
}

/// One app's launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Launched {
    /// When the act that opened it was made, in microseconds of the boot's
    /// monotonic clock.
    pub requested_us: i64,
    /// The app's own process: the first new window's.
    pub pid: u32,
}

/// What a claim asks the person's launcher: the seam its tests replace.
pub trait Launches {
    /// The app of the ID `name` opened as the person opens it: when, and
    /// its process.
    ///
    /// # Errors
    ///
    /// [`Error`] where it was not opened or its window was another's.
    fn launched(&mut self, name: &str) -> Result<Launched, Error>;
}

/// The shortest beginning of `name` of `letters` -- lower case, as typed --
/// that no word of `others`' names starts with; none where a letter of the
/// name before it is none of them, or the whole name is another's word's
/// beginning.
#[must_use]
pub fn prefix(name: &str, others: &[&str], letters: &[char]) -> Option<String> {
    let words: Vec<String> = others
        .iter()
        .flat_map(|other| other.split(|c: char| !c.is_alphanumeric()))
        .filter(|word| !word.is_empty())
        .map(str::to_lowercase)
        .collect();
    let mut typed = String::new();
    for letter in name.chars().flat_map(char::to_lowercase) {
        if !letters.contains(&letter) {
            return None;
        }
        typed.push(letter);
        if !words.iter().any(|word| word.starts_with(&typed)) {
            return Some(typed);
        }
    }
    None
}

/// The keys that type `typed`, a [`prefix`]'s letters.
#[must_use]
pub fn keys(typed: &str) -> Vec<u16> {
    typed
        .chars()
        .filter_map(|letter| {
            LETTERS
                .iter()
                .find(|(alike, _)| *alike == letter)
                .map(|(_, key)| *key)
        })
        .collect()
}

/// The language the person's manager's `environment` names for messages
/// (`LC_ALL`, `LC_MESSAGES`, then `LANG`, the first set, as gettext takes
/// the messages'); none for C or POSIX in any encoding or modifier, or
/// none: the harness's one reader of a session's language, which the
/// claims that read a session's desktop entries take too.
#[must_use]
pub fn locale(environment: &[String]) -> Option<Locale> {
    let set = |variable: &str| {
        environment
            .iter()
            .find_map(|line| line.strip_prefix(variable)?.strip_prefix('='))
            .filter(|value| !value.is_empty())
    };
    let named = set("LC_ALL")
        .or_else(|| set("LC_MESSAGES"))
        .or_else(|| set("LANG"))?;
    if ["C", "POSIX"].contains(&named.split(['.', '@']).next().unwrap_or(named)) {
        return None;
    }
    Locale::from_str(named).ok()
}

/// A desktop entry of the machine's, named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// Its ID, its file's name without `.desktop`.
    pub id: String,
    /// Its name, as the machine's language names it.
    pub name: String,
    /// The entry, as read.
    pub entry: DesktopEntry,
}

/// Every desktop entry `machine` holds -- in the person's `home`, then
/// [`ENTRIES`], an ID found first hiding the same ID's later --, each by its
/// ID and its name as `locale` names it (the untranslated `Name` where no
/// translation is there); a hidden entry, or one that does not read, none.
#[must_use]
pub fn names(machine: &Machine, home: Option<&Path>, locale: Option<&Locale>) -> Vec<Named> {
    let own = home.map(|home| format!("{}/.local/share/applications", home.display()));
    let mut found: Vec<Named> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for directory in own.iter().map(String::as_str).chain(ENTRIES) {
        let mut files = machine.names(directory);
        files.sort();
        for file in files {
            let Some(id) = file.strip_suffix(".desktop") else {
                continue;
            };
            if seen.iter().any(|known| known == id) {
                continue;
            }
            seen.push(id.to_owned());
            let Some(read) = machine
                .text(&format!("{directory}/{file}"))
                .ok()
                .and_then(|text| entry::read(&text).ok())
                .filter(|read| !read.is(Flag::Hidden))
            else {
                continue;
            };
            // `Name` is a key every entry that reads has.
            let name = locale
                .and_then(|locale| read.string("Name", Some(locale)))
                .or_else(|| read.string("Name", None));
            found.extend(name.map(|name| Named {
                id: id.to_owned(),
                name,
                entry: read,
            }));
        }
    }
    found
}

/// How an app is opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Way {
    /// Its item in the overview's dock clicked, its centre at the logical
    /// pixel `x`, `y` ([`crate::dock`]).
    Docked {
        /// The centre's column.
        x: i32,
        /// Its row.
        y: i32,
    },
    /// Its name's [`prefix`] typed into the overview's search, then Return.
    Typed(String),
}

impl Way {
    /// How an app is opened, as said beside its figures.
    #[must_use]
    pub fn how(&self) -> String {
        match self {
            Self::Docked { x, y } => format!("its dock item at {x}, {y}"),
            Self::Typed(typed) => format!("typing {typed} into the search"),
        }
    }

    /// What was done, as said with a launch that opened nothing.
    fn done(&self) -> String {
        match self {
            Self::Docked { x, y } => format!("its dock item at {x}, {y} clicked"),
            Self::Typed(typed) => format!("{typed} typed into the search, then Return"),
        }
    }
}

/// What a start that showed no window after a dock's click says it did
/// besides its Escapes.
const CLICKED_EMPTY: &str = "; the overview, possibly left open after a dock's click \
                             (queue/00-overviewescape), closed by a click on its empty area";

/// One app as it is opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opening {
    /// The app's ID.
    pub id: String,
    /// Its name, as the machine's language names it.
    pub name: String,
    /// How.
    pub way: Way,
}

/// Each app of `apps` whose desktop entry is among `entries` -- as
/// [`names`] reads them -- opened by the [`prefix`] of its name of
/// `letters` that no other entry's name starts a word with; and a sentence
/// for each app that is not measured: no entry, or no such prefix.
#[must_use]
pub fn chosen(apps: &[App], entries: &[Named], letters: &[char]) -> (Vec<Opening>, Vec<String>) {
    let mut typed = Vec::new();
    let mut unmeasured = Vec::new();
    for app in apps {
        let Some(Named { name, .. }) = entries.iter().find(|entry| entry.id == app.id) else {
            unmeasured.push(format!(
                "{}: not measured, no desktop entry {}.desktop",
                app.name, app.id
            ));
            continue;
        };
        let others: Vec<&str> = entries
            .iter()
            .filter(|entry| entry.id != app.id)
            .map(|entry| entry.name.as_str())
            .collect();
        match prefix(name, &others, letters) {
            Some(prefix) => typed.push(Opening {
                id: app.id.clone(),
                name: name.clone(),
                way: Way::Typed(prefix),
            }),
            None => unmeasured.push(format!(
                "{} ({name}): not measured, no safe name: {}",
                app.name,
                unsafe_why(name, entries, &app.id, letters)
            )),
        }
    }
    (typed, unmeasured)
}

/// Why `name`, the app `id`'s, has no [`prefix`] of `letters` among
/// `entries`: the first letter of it none of them before a beginning no
/// other name's word shares, or the other entries a word of whose names
/// the whole name begins.
fn unsafe_why(name: &str, entries: &[Named], id: &str, letters: &[char]) -> String {
    let lower = name.to_lowercase();
    if let Some(letter) = lower.chars().find(|letter| !letters.contains(letter)) {
        return format!(
            "its letter {letter}, which the harness does not type on this keyboard layout, comes \
             before a beginning of it that no other name's word shares"
        );
    }
    let clashing: Vec<String> = entries
        .iter()
        .filter(|entry| entry.id != id)
        .filter(|entry| {
            entry
                .name
                .split(|c: char| !c.is_alphanumeric())
                .any(|word| word.to_lowercase().starts_with(&lower))
        })
        .map(|entry| format!("{} ({})", entry.name, entry.id))
        .collect();
    format!("the whole of it begins a word of {}", clashing.join(", "))
}

/// The first presentation of a window, of any process, that an entry
/// whose fields `field` reads says: the catalogue's
/// `compositor-window-first-presented`, said by the compositor's program
/// (journald's `_EXE`); none for any other entry.
#[must_use]
pub fn window<'a>(field: impl Fn(&str) -> Option<&'a [u8]>) -> Option<FirstPresented> {
    if !field("MESSAGE_ID").is_some_and(says_window_first_presented)
        || field("_EXE") != Some(session::COMPOSITOR.as_bytes())
    {
        return None;
    }
    first_presented(std::str::from_utf8(field("MESSAGE")?).ok()?)
}

/// The first presentation of a window that `entry` of the journal says.
fn window_in(entry: &Entry) -> Option<FirstPresented> {
    window(|name| entry.field(name))
}

/// What a launch asks of the session's compositor: the first new window
/// -- the seam the launcher's tests replace.
pub trait Windows {
    /// What a launch listens to from before its act on.
    type Listening;

    /// The compositor listened to from now on.
    fn listen(&mut self) -> Self::Listening;

    /// The first window the compositor presented in what `listening` heard.
    ///
    /// # Errors
    ///
    /// [`Unseen`] where none was read.
    fn first(&mut self, listening: Self::Listening) -> Result<FirstPresented, Unseen>;
}

/// The machine's journal, where its compositor says each first
/// presentation, waited for at most `bound`.
#[derive(Debug, Clone, Copy)]
pub struct Journal<'a> {
    machine: &'a Machine,
    bound: Duration,
}

impl<'a> Journal<'a> {
    /// The journal of `machine`, a window waited for at most `bound`.
    #[must_use]
    pub const fn of(machine: &'a Machine, bound: Duration) -> Self {
        Self { machine, bound }
    }
}

impl Windows for Journal<'_> {
    type Listening = Result<Journals, journal_reader::Error>;

    fn listen(&mut self) -> Self::Listening {
        Journals::from_now(self.machine)
    }

    fn first(&mut self, listening: Self::Listening) -> Result<FirstPresented, Unseen> {
        let waited = listening?.first(&|entry| window_in(entry).is_some(), self.bound)?;
        first_window(waited, self.bound)
    }
}

/// The first window the wait came to, or why there was none within
/// `bound`: what of the journal could not be read said with it.
fn first_window(
    Waited { entry, unread }: Waited,
    bound: Duration,
) -> Result<FirstPresented, Unseen> {
    entry
        .and_then(|entry| window_in(&entry))
        .ok_or(Unseen::NoWindow {
            pid: None,
            within: bound,
            unread,
        })
}

/// The boot's monotonic clock now, in microseconds.
///
/// # Errors
///
/// The kernel's refusal to read it.
pub fn monotonic_us() -> Result<i64, Errno> {
    time::clock_gettime(ClockId::Monotonic).map(|now| {
        now.tv_sec
            .saturating_mul(1_000_000)
            .saturating_add(now.tv_nsec / 1_000)
    })
}

/// The person's launcher on a machine: her session's overview, opened by
/// the harness's keyboard and placing pointer `drive`, attached by the
/// claim; `windows` heard for the window that comes; `front` saying where
/// her session stands before each launch; `clock` the boot's monotonic
/// clock; and `openings`, the apps it can open, each by its way.
#[derive(Debug)]
pub struct Shell<'m, D, W, F, K> {
    /// The machine.
    pub machine: &'m Machine,
    /// The keyboard and the placing pointer.
    pub drive: D,
    /// The compositor's word of each new window.
    pub windows: W,
    /// Where the person's session stands.
    pub front: F,
    /// The monotonic clock, in microseconds.
    pub clock: K,
    /// The apps it opens, each by its way.
    pub openings: Vec<Opening>,
    /// How long the overview is given to open before a dock item is
    /// clicked: [`crate::overview::DOCK_SHOWN`] for a measured start.
    pub shown: Duration,
    /// An empty point of the overview's windows' area, in logical pixels:
    /// the screen's centre, where a start that showed no window clicks.
    pub empty: (i32, i32),
}

impl<D, W, F, K> Launches for Shell<'_, D, W, F, K>
where
    D: Typing + Placing,
    W: Windows,
    F: FnMut() -> Front,
    K: FnMut() -> Result<i64, Errno>,
{
    fn launched(&mut self, name: &str) -> Result<Launched, Error> {
        let unopened = |why: String| Error::Unopened {
            name: name.to_owned(),
            why,
        };
        let way = self
            .openings
            .iter()
            .find(|opening| opening.id == name)
            .map(|opening| opening.way.clone())
            .ok_or_else(|| unopened("it has no way to be opened".to_owned()))?;
        let front = (self.front)();
        if front != Front::Open {
            return Err(unopened(front.to_string()));
        }
        let pressing = |error| unopened(atomos_error::said(&error));
        match &way {
            Way::Docked { x, y } => docked(&mut self.drive, (*x, *y), self.shown),
            Way::Typed(typed) => searched(&mut self.drive, &keys(typed)),
        }
        .map_err(pressing)?;
        let listening = self.windows.listen();
        let requested_us = (self.clock)().map_err(|error| {
            unopened(format!(
                "the monotonic clock was not read: {}",
                atomos_error::said(&error)
            ))
        })?;
        match &way {
            Way::Docked { .. } => clicked(&mut self.drive),
            Way::Typed(_) => pressed(&mut self.drive, &tapped(&[], KEY_ENTER)),
        }
        .map_err(pressing)?;
        let window =
            match self.windows.first(listening) {
                Ok(window) => window,
                Err(why) => {
                    // No window came: the overview may still be open, its
                    // search showing; Escape twice closes it -- a search
                    // emptied by the first, where it takes one. Where the
                    // overview is closed, the desktop, no app's window in front
                    // of it, takes them. After a dock's click Escape leaves
                    // nothing -- the click took the keyboard's focus from the
                    // search (queue/00-overviewescape) --: a click on the
                    // overview's empty area leaves it, as the compositor has
                    // it, and touches nothing on an empty desktop. Super is not
                    // pressed: it opens the overview where it was closed.
                    let escape = tapped(&[], KEY_ESCAPE);
                    let left = pressed(&mut self.drive, &[escape.clone(), escape].concat())
                        .and_then(|()| match &way {
                            Way::Docked { .. } => {
                                emptied(&mut self.drive, self.empty).map(|()| CLICKED_EMPTY)
                            }
                            Way::Typed(_) => Ok(""),
                        });
                    let closed = match left {
                        Ok(said) => said.to_owned(),
                        Err(error) => format!(
                            "; and the overview was not closed: {}",
                            atomos_error::said(&error)
                        ),
                    };
                    return Err(unopened(format!(
                        "{}: {}{closed}",
                        way.done(),
                        atomos_error::said(&why)
                    )));
                }
            };
        let unit = atomos_app_id::app_unit(name);
        let came = |group: &str| {
            format!(
                "{}, and the first new window was another's: {} (process {}, in {group}), not \
                 {unit}'s",
                way.done(),
                window.application,
                window.pid
            )
        };
        let pid = u32::try_from(window.pid).map_err(|_| unopened(came("no group")))?;
        match memory::group_of(self.machine, pid) {
            Some(group) if group.rsplit('/').next() == Some(unit.as_str()) => {
                Ok(Launched { requested_us, pid })
            }
            Some(group) => Err(unopened(came(&group))),
            None => Err(unopened(came("no group read"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::path::Path;
    use std::rc::Rc;
    use std::str::FromStr;
    use std::time::Duration;

    use atomos_desktop_entry::keyfile::Locale;
    use atomos_frametrace::suites::FirstPresented;
    use atomos_node::journal::file::Entry;
    use atomos_session_driver::input::keyboard_description;
    use atomos_syscall::uinput::{KEY_ENTER, KEY_ESCAPE, KEY_LEFT_META};
    use atomos_syscall_process::Errno;

    use super::{
        ALIKE, Error, Journal, Launched, Launches, Opening, Shell, Unseen, Way, Windows, chosen,
        first_window, keys, locale, monotonic_us, names, prefix, window,
    };
    use crate::claims::resize::Front;
    use crate::injection::{self, Drive, Placing, Typing};
    use crate::journal_reader::Waited;
    use crate::machine::Machine;
    use crate::session::COMPOSITOR;
    use crate::starts::App;

    fn lay(machine: &Machine, path: &str, text: &str) {
        let path = machine.path(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("laid out");
        std::fs::write(path, text).expect("written");
    }

    fn app(name: &str, id: &str) -> App {
        App {
            name: name.to_owned(),
            id: id.to_owned(),
            unit: atomos_app_id::app_unit(id),
            program: format!("/usr/bin/{name}"),
            needs: Vec::new(),
            helpers: Vec::new(),
        }
    }

    /// Verifies: the name typed is the shortest beginning of letters alike
    /// on the three layouts that begins no other name's word, lower case;
    /// none where a letter is not alike first, or the name is all another
    /// word's beginning. Technique: partition (unique at once, after a
    /// shared beginning, a word inside another name, a letter not alike, a
    /// whole name shared); boundary (one letter). Oracle: specification --
    /// the coordinator's rule of 2026-12-29.
    #[test]
    fn the_name_typed_is_the_shortest_safe_beginning_no_other_name_s_word_starts_with() {
        assert_eq!(
            prefix("Calculator", &["Files", "Text Editor"], &alike()),
            Some("c".to_owned())
        );
        assert_eq!(
            prefix("Files", &["Fonts", "Disk Usage"], &alike()),
            Some("fi".to_owned())
        );
        assert_eq!(
            prefix("Text Editor", &["Terminal", "Image Viewer"], &alike()),
            Some("tex".to_owned())
        );
        assert_eq!(prefix("Dateien", &["Text-Dateneditor"], &alike()), None);
        assert_eq!(prefix("Dokumente", &["Dokumentenscanner"], &alike()), None);
        assert_eq!(prefix("Kalender", &["Karten"], &alike()), None);
        assert_eq!(prefix("Uhr", &["Rechner"], &alike()), Some("u".to_owned()));
        assert_eq!(prefix("", &[], &alike()), None);
        // On QWERTY, a and the rest are typed too.
        let qwerty = super::typable(Some("us"));
        assert_eq!(
            prefix("Calculator", &["Camera", "Clocks"], &qwerty),
            Some("cal".to_owned())
        );
        assert_eq!(
            prefix("Kalender", &["Karten"], &qwerty),
            Some("kal".to_owned())
        );
    }

    /// The letters alike on QWERTY, QWERTZ and AZERTY.
    fn alike() -> Vec<char> {
        super::typable(None)
    }

    /// Verifies: the machine's layout is the first `XKBLAYOUT` names, bare
    /// or quoted, and the letters typed are every letter on QWERTY, all but
    /// y and z on QWERTZ, and those alike on any other layout or none.
    /// Technique: partition. Oracle: specification -- keyboard(5), the
    /// layouts' letter rows.
    #[test]
    fn the_letters_typed_follow_the_machine_s_layout() {
        assert_eq!(
            super::layout("XKBMODEL=\"pc105\"\nXKBLAYOUT=\"de,us\"\n").as_deref(),
            Some("de")
        );
        assert_eq!(super::layout("XKBLAYOUT=us\n").as_deref(), Some("us"));
        assert_eq!(super::layout("XKBLAYOUT=\"\"\n"), None);
        assert_eq!(super::layout("XKBMODEL=pc105\n"), None);
        assert_eq!(super::typable(Some("gb")).len(), 26);
        let qwertz = super::typable(Some("de"));
        assert_eq!(qwertz.len(), 24);
        assert!(!qwertz.contains(&'z') && qwertz.contains(&'a'));
        assert_eq!(super::typable(Some("fr")), alike());
        assert_eq!(alike().len(), ALIKE.len());
    }

    /// Verifies: each letter alike is typed by its own key, the keyboard
    /// the harness makes has each, and nothing else is typed. Technique:
    /// exhaustive over the letters alike. Oracle: specification -- Linux's
    /// `input-event-codes.h`.
    #[test]
    fn each_letter_alike_is_typed_by_its_own_key_which_the_keyboard_has() {
        let keyboard = keyboard_description();
        for (letter, key) in ALIKE {
            assert_eq!(keys(&letter.to_string()), [key]);
            assert!(keyboard.keys.contains(&key), "{letter}");
        }
        assert_eq!(keys("fi"), [ALIKE[4].1, ALIKE[7].1]);
        for (letter, key) in super::LETTERS {
            assert_eq!(keys(&letter.to_string()), [key]);
            assert!(keyboard.keys.contains(&key), "{letter}");
        }
        assert_eq!(keys("-"), Vec::<u16>::new());
        assert!(keyboard.keys.contains(&KEY_ESCAPE));
    }

    /// Verifies: the language is the first of `LC_ALL`, `LC_MESSAGES` and `LANG`
    /// that is set, and none for C, POSIX or none. Technique: partition.
    /// Oracle: specification -- POSIX's locale variables' precedence.
    #[test]
    fn the_machine_s_language_is_its_messages_and_none_for_c() {
        let environment = |lines: &[&str]| -> Vec<String> {
            lines.iter().map(|line| (*line).to_owned()).collect()
        };
        let de = Locale::from_str("de_DE.UTF-8").ok();
        assert_eq!(locale(&environment(&["LANG=de_DE.UTF-8"])), de);
        assert_eq!(
            locale(&environment(&[
                "LANG=en_GB.UTF-8",
                "LC_MESSAGES=de_DE.UTF-8"
            ])),
            de
        );
        assert_eq!(
            locale(&environment(&["LC_ALL=de_DE.UTF-8", "LANG=fr_FR.UTF-8"])),
            de
        );
        assert_eq!(locale(&environment(&["LC_ALL=", "LANG=de_DE.UTF-8"])), de);
        assert_eq!(locale(&environment(&["LANG=C.UTF-8"])), None);
        assert_eq!(locale(&environment(&["LANG=POSIX"])), None);
        assert_eq!(locale(&environment(&["LANG=C"])), None);
        assert_eq!(locale(&environment(&["LANG=POSIX.UTF-8"])), None);
        assert_eq!(locale(&environment(&["LANG=C@euro"])), None);
        assert_eq!(locale(&environment(&["PATH=/usr/bin"])), None);
    }

    /// Verifies: the entries' names are read in the machine's language, the
    /// person's own first, a hidden one, one that does not read and another
    /// file left out; and each app gets its safe name or is said not
    /// measured. Technique: partition. Oracle: specification -- the Desktop
    /// Entry Specification's localized keys and `Hidden`.
    #[test]
    fn the_machine_s_entries_name_each_app_or_say_it_is_not_measured() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let entry = |name: &str, more: &str| {
            format!("[Desktop Entry]\nType=Application\nName={name}\n{more}Exec=x\n")
        };
        lay(
            &machine,
            "/usr/share/applications/org.example.Files.desktop",
            &entry("Files", "Name[de]=Dateien\n"),
        );
        lay(
            &machine,
            "/usr/share/applications/org.example.Clock.desktop",
            &entry("Clock", ""),
        );
        lay(
            &machine,
            "/usr/share/applications/org.example.Gone.desktop",
            &entry("Gone", "Hidden=true\n"),
        );
        lay(
            &machine,
            "/usr/share/applications/broken.desktop",
            "no entry",
        );
        lay(&machine, "/usr/share/applications/README", "not one");
        lay(
            &machine,
            "/usr/local/share/applications/org.example.Clock.desktop",
            &entry("Uhrwerk", ""),
        );
        lay(
            &machine,
            "/home/p/.local/share/applications/org.example.Data.desktop",
            &entry("Data", "Name[de]=Datenbank\n"),
        );
        let de = Locale::from_str("de_DE.UTF-8").ok();
        let read = names(&machine, Some(Path::new("/home/p")), de.as_ref());
        let pairs = |list: &[(&str, &str)]| -> Vec<(String, String)> {
            list.iter()
                .map(|(id, name)| ((*id).to_owned(), (*name).to_owned()))
                .collect()
        };
        let named = |read: &[super::Named]| -> Vec<(String, String)> {
            read.iter()
                .map(|one| (one.id.clone(), one.name.clone()))
                .collect()
        };
        assert!(
            read.iter()
                .all(|one| one.entry.string("Exec", None).as_deref() == Some("x"))
        );
        assert_eq!(
            named(&read),
            pairs(&[
                ("org.example.Data", "Datenbank"),
                ("org.example.Clock", "Uhrwerk"),
                ("org.example.Files", "Dateien"),
            ])
        );
        assert_eq!(
            named(&names(&machine, None, None)),
            pairs(&[
                ("org.example.Clock", "Uhrwerk"),
                ("org.example.Files", "Files")
            ])
        );
        let (typed, unmeasured) = chosen(
            &[
                app("atomos-files", "org.example.Files"),
                app("atomos-clock", "org.example.Clock"),
                app("atomos-maps", "org.example.Maps"),
            ],
            &read,
            &alike(),
        );
        assert_eq!(
            typed,
            [Opening {
                id: "org.example.Clock".to_owned(),
                name: "Uhrwerk".to_owned(),
                way: Way::Typed("u".to_owned()),
            }]
        );
        assert_eq!(typed[0].way.how(), "typing u into the search");
        assert_eq!(
            unmeasured,
            [
                "atomos-files (Dateien): not measured, no safe name: its letter a, which the \
                 harness does not type on this keyboard layout, comes before a beginning of it \
                 that no other name's word shares",
                "atomos-maps: not measured, no desktop entry org.example.Maps.desktop",
            ]
        );
    }

    /// Verifies: a name every beginning of which another entry's name
    /// shares a word with is not measured, and says whose. Technique:
    /// partition. Oracle: specification -- [`super::prefix`].
    #[test]
    fn a_name_another_s_word_begins_with_says_whose() {
        let named = |id: &str, name: &str| super::Named {
            id: id.to_owned(),
            name: name.to_owned(),
            entry: atomos_desktop_entry::entry::read(
                "[Desktop Entry]\nType=Application\nName=x\nExec=x\n",
            )
            .expect("an entry"),
        };
        let entries = [
            named("org.example.Clock", "Uhrwerk"),
            named("org.example.Data", "Uhrwerk Pro"),
        ];
        assert_eq!(
            chosen(
                &[app("atomos-clock", "org.example.Clock")],
                &entries,
                &super::typable(Some("us"))
            )
            .1,
            [
                "atomos-clock (Uhrwerk): not measured, no safe name: the whole of it begins a \
                 word of Uhrwerk Pro (org.example.Data)"
            ]
        );
    }

    /// Verifies: a window is read from the compositor's entry alone, of
    /// any process. Technique: partition (the entry, another message,
    /// another program, no text). Oracle: specification -- the catalogue's
    /// `compositor-window-first-presented` and its fixture line.
    #[test]
    fn a_new_window_is_the_compositor_s_entry_of_any_process() {
        let fixture =
            include_str!("../../atomos-compositor/data/first-presentation.said").trim_end();
        let id = atomos_journal::message::id(
            &atomos_journal::message::compositor::COMPOSITOR_WINDOW_FIRST_PRESENTED,
        );
        let entry = |id: &str, exe: &str, message: Option<&str>| {
            let fields = [
                ("MESSAGE_ID", Some(id.to_owned())),
                ("_EXE", Some(exe.to_owned())),
                ("MESSAGE", message.map(str::to_owned)),
            ];
            window(|name| {
                fields
                    .iter()
                    .find(|(field, _)| *field == name)
                    .and_then(|(_, value)| value.as_deref())
                    .map(str::as_bytes)
            })
        };
        let presented = entry(&id, COMPOSITOR, Some(fixture)).expect("read");
        assert_eq!((presented.pid, presented.at_us), (1234, 5_678_901));
        assert_eq!(
            entry(
                "00000000000000000000000000000000",
                COMPOSITOR,
                Some(fixture)
            ),
            None
        );
        assert_eq!(entry(&id, "/usr/bin/other", Some(fixture)), None);
        assert_eq!(entry(&id, COMPOSITOR, None), None);
    }

    /// Verifies: the journal is listened to from before the act and no
    /// window within the bound is said; the monotonic clock is read.
    /// Technique: partition (no journal; a journal journald wrote, no entry
    /// within a bound of none). Oracle: specification -- the journal's
    /// reader (`crate::journal_reader`).
    #[test]
    fn the_journal_is_listened_to_and_no_new_window_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let mut journal = Journal::of(&machine, Duration::ZERO);
        let listening = journal.listen();
        assert!(
            atomos_error::said(&journal.first(listening).expect_err("no journal"))
                .starts_with("/etc/machine-id could not be read"),
        );
        lay(
            &machine,
            crate::journal_reader::MACHINE_ID,
            "0fec05e2f2524efb82411d5b5587b4a5\n",
        );
        lay(
            &machine,
            crate::journal_reader::BOOT_ID,
            "0fec05e2-f252-4efb-8241-1d5b5587b4a5\n",
        );
        let kept = machine.path(&format!(
            "{}/0fec05e2f2524efb82411d5b5587b4a5",
            crate::journal_reader::JOURNALS[0]
        ));
        std::fs::create_dir_all(&kept).expect("made");
        std::fs::write(
            kept.join("system.journal"),
            atomos_testkit::journal_files::ARCHIVED,
        )
        .expect("written");
        let listening = journal.listen();
        assert_eq!(
            journal
                .first(listening)
                .map_err(|unseen| atomos_error::said(&unseen)),
            Err("no window came within 0 s".to_owned())
        );
        assert!(monotonic_us().expect("read") > 0);
    }

    /// Verifies: the wait's outcome is the entry's window, or no window
    /// said with what of the journal went unread. Technique: partition (an
    /// entry, none, none with lines unread). Oracle: specification -- the
    /// catalogue's `compositor-window-first-presented`.
    #[test]
    fn the_first_window_is_the_entry_waited_for_or_none_with_what_went_unread() {
        let fixture =
            include_str!("../../atomos-compositor/data/first-presentation.said").trim_end();
        let entry = Entry {
            sequence: [0; 16],
            seqnum: 1,
            realtime: 0,
            monotonic: 5_678_901,
            boot_id: [0; 16],
            fields: vec![
                (
                    "MESSAGE_ID".to_owned(),
                    atomos_journal::message::id(
                        &atomos_journal::message::compositor::COMPOSITOR_WINDOW_FIRST_PRESENTED,
                    )
                    .into_bytes(),
                ),
                ("_EXE".to_owned(), COMPOSITOR.as_bytes().to_vec()),
                ("MESSAGE".to_owned(), fixture.as_bytes().to_vec()),
            ],
            unread: Vec::new(),
        };
        let waited = |entry: Option<Entry>, unread: &[&str]| Waited {
            entry,
            unread: unread.iter().map(|line| (*line).to_owned()).collect(),
        };
        let thirty = crate::claims::app_starts::PRESENTED_WITHIN;
        let found = first_window(waited(Some(entry), &[]), thirty).expect("a window");
        assert_eq!((found.pid, found.at_us), (1234, 5_678_901));
        let said = |found: Result<FirstPresented, Unseen>| {
            found.map_err(|unseen| atomos_error::said(&unseen))
        };
        assert_eq!(
            said(first_window(waited(None, &[]), thirty)),
            Err("no window came within 30 s".to_owned())
        );
        assert_eq!(
            said(Err(Unseen::NoWindow {
                pid: Some(1234),
                within: thirty,
                unread: Vec::new(),
            })),
            Err("process 1234 showed no window within 30 s".to_owned())
        );
        assert_eq!(
            said(first_window(
                waited(None, &["user-1000.journal: a field too large"]),
                thirty
            )),
            Err(
                "no window came within 30 s; of the journal, unread: user-1000.journal: a field \
                 too large"
                    .to_owned()
            )
        );
    }

    /// A keyboard that notes each key, refusing the press of `refused`.
    #[derive(Debug, Default)]
    struct Noted {
        keys: Rc<RefCell<Vec<String>>>,
        refused: Option<u16>,
    }

    impl Drive for Noted {
        fn detach(&mut self) -> Result<(), injection::Error> {
            Ok(())
        }

        fn pause(&mut self, duration: Duration) {
            self.keys
                .borrow_mut()
                .push(format!("pause {}", duration.as_millis()));
        }
    }

    impl Typing for Noted {
        fn attach_keyboard(&mut self) -> Result<String, injection::Error> {
            Ok("/dev/input/event9".to_owned())
        }

        fn press(&mut self, code: u16, pressed: bool) -> Result<(), injection::Error> {
            if self.refused == Some(code) && pressed {
                return Err(injection::Error::Detached);
            }
            self.keys.borrow_mut().push(format!(
                "key {code} {}",
                if pressed { "down" } else { "up" }
            ));
            Ok(())
        }
    }

    impl Placing for Noted {
        fn attach_placing(&mut self, width: u32, height: u32) -> Result<String, injection::Error> {
            Ok(format!("/dev/input/event10 over {width} by {height}"))
        }

        fn place(&mut self, x: i32, y: i32) -> Result<(), injection::Error> {
            self.keys.borrow_mut().push(format!("place {x} {y}"));
            Ok(())
        }

        fn hold(&mut self, pressed: bool) -> Result<(), injection::Error> {
            if self.refused == Some(BUTTON) && pressed {
                return Err(injection::Error::Detached);
            }
            self.keys
                .borrow_mut()
                .push(format!("button {}", if pressed { "down" } else { "up" }));
            Ok(())
        }
    }

    /// What [`Noted`] refuses for the placing pointer's button.
    const BUTTON: u16 = u16::MAX;

    /// The windows the compositor presents: `came` for each launch, in
    /// turn, noted as heard.
    struct Came {
        keys: Rc<RefCell<Vec<String>>>,
        came: Vec<Result<FirstPresented, Unseen>>,
    }

    impl Windows for Came {
        type Listening = ();

        fn listen(&mut self) {
            self.keys.borrow_mut().push("listen".to_owned());
        }

        fn first(&mut self, (): ()) -> Result<FirstPresented, Unseen> {
            self.came.remove(0)
        }
    }

    fn came(pid: i64) -> FirstPresented {
        FirstPresented {
            pid,
            application: "org.example.Clock".to_owned(),
            at_us: 9_000_000,
            processor_us: 200_000,
        }
    }

    /// The launcher as its tests play it.
    type Played<'m> = Shell<'m, Noted, Came, Box<dyn FnMut() -> Front>, fn() -> Result<i64, Errno>>;

    /// The played monotonic clock: always 7 s.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the clock's seam, which a machine's clock may refuse"
    )]
    fn seven_seconds() -> Result<i64, Errno> {
        Ok(7_000_000)
    }

    /// A monotonic clock the kernel does not read.
    fn no_clock() -> Result<i64, Errno> {
        Err(Errno::INVAL)
    }

    /// The launcher on `machine`, opening `org.example.Clock` by `way`:
    /// its keys and windows heard noted in `noted`, the windows `came` in
    /// turn, the session standing as `fronts` say in turn and in front
    /// after.
    fn played<'m>(
        machine: &'m Machine,
        (noted, way): (&Rc<RefCell<Vec<String>>>, Way),
        came: Vec<Result<FirstPresented, Unseen>>,
        fronts: Vec<Front>,
    ) -> Played<'m> {
        let mut fronts = fronts.into_iter();
        Shell {
            machine,
            drive: Noted {
                keys: Rc::clone(noted),
                refused: None,
            },
            windows: Came {
                keys: Rc::clone(noted),
                came,
            },
            front: Box::new(move || fronts.next().unwrap_or(Front::Open)),
            clock: seven_seconds,
            openings: vec![Opening {
                id: "org.example.Clock".to_owned(),
                name: "Uhr".to_owned(),
                way,
            }],
            shown: crate::overview::DOCK_SHOWN,
            empty: (640, 400),
        }
    }

    /// A machine whose process 4001 is of the app's own unit, 4002 of
    /// another app's.
    fn with_two_apps(root: &Path) -> Machine {
        let machine = Machine::under(root);
        let slice = "0::/user.slice/user-1000.slice/user@1000.service/app.slice";
        let unit = atomos_app_id::app_unit("org.example.Clock");
        lay(&machine, "/proc/4001/cgroup", &format!("{slice}/{unit}\n"));
        lay(
            &machine,
            "/proc/4002/cgroup",
            &format!("{slice}/app-other.service\n"),
        );
        machine
    }

    fn said(launched: Result<Launched, Error>) -> Result<Launched, String> {
        launched.map_err(|error| atomos_error::said(&error))
    }

    /// Verifies: a launch types Super, the safe name and Return into a
    /// session in front -- the clock read right before Return, after the
    /// search's wait -- and is the first new window's, of the app's own
    /// unit. Technique: state transition. Oracle: specification -- the
    /// coordinator's way of 2026-12-29.
    #[test]
    fn an_app_is_opened_by_its_name_and_proven_by_its_own_window() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = with_two_apps(directory.path());
        let noted = Rc::new(RefCell::new(Vec::new()));
        let mut keyboard = played(
            &machine,
            (&noted, Way::Typed("u".to_owned())),
            vec![Ok(came(4001))],
            Vec::new(),
        );
        assert_eq!(
            said(keyboard.launched("org.example.Clock")),
            Ok(Launched {
                requested_us: 7_000_000,
                pid: 4001
            })
        );
        let (meta, u, enter) = (KEY_LEFT_META, ALIKE[17].1, KEY_ENTER);
        assert_eq!(
            noted.borrow_mut().drain(..).collect::<Vec<_>>(),
            [
                format!("key {meta} down"),
                "pause 2".to_owned(),
                format!("key {meta} up"),
                "pause 2".to_owned(),
                "pause 500".to_owned(),
                format!("key {u} down"),
                "pause 2".to_owned(),
                format!("key {u} up"),
                "pause 2".to_owned(),
                "pause 1500".to_owned(),
                "listen".to_owned(),
                format!("key {enter} down"),
                "pause 2".to_owned(),
                format!("key {enter} up"),
                "pause 2".to_owned(),
            ]
        );
        assert_eq!(
            keyboard.drive.attach_keyboard().ok(),
            Some("/dev/input/event9".to_owned())
        );
        assert!(keyboard.drive.detach().is_ok());
    }

    /// Verifies: a launch by the dock opens the overview by Super, puts
    /// the placing pointer on the item's centre, and clicks it -- the clock
    /// read right before the button is pressed -- and is the first new
    /// window's, of the app's own unit; no key of a name is typed. Technique:
    /// state transition. Oracle: specification -- the coordinator's word of
    /// 2026-12-29.
    #[test]
    fn an_app_is_opened_by_its_dock_item_and_proven_by_its_own_window() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = with_two_apps(directory.path());
        let noted = Rc::new(RefCell::new(Vec::new()));
        let mut shell = played(
            &machine,
            (&noted, Way::Docked { x: 352, y: 746 }),
            vec![Ok(came(4001))],
            Vec::new(),
        );
        assert_eq!(
            said(shell.launched("org.example.Clock")),
            Ok(Launched {
                requested_us: 7_000_000,
                pid: 4001
            })
        );
        let meta = KEY_LEFT_META;
        assert_eq!(
            noted.borrow_mut().drain(..).collect::<Vec<_>>(),
            [
                format!("key {meta} down"),
                "pause 2".to_owned(),
                format!("key {meta} up"),
                "pause 2".to_owned(),
                "pause 1500".to_owned(),
                "place 352 745".to_owned(),
                "pause 40".to_owned(),
                "place 352 746".to_owned(),
                "pause 40".to_owned(),
                "listen".to_owned(),
                "button down".to_owned(),
                "pause 40".to_owned(),
                "button up".to_owned(),
                "pause 2".to_owned(),
            ]
        );
        assert_eq!(
            shell.drive.attach_placing(1280, 800).ok(),
            Some("/dev/input/event10 over 1280 by 800".to_owned())
        );
        shell.windows.came.push(Ok(came(4002)));
        shell.shown = crate::overview::OVERVIEW;
        assert!(
            said(shell.launched("org.example.Clock"))
                .expect_err("another's")
                .contains("its dock item at 352, 746 clicked, and the first new window was")
        );
        assert_eq!(
            noted.borrow().get(4).map(String::as_str),
            Some("pause 500"),
            "the overview given as long as the shell is told"
        );
        shell.drive.refused = Some(BUTTON);
        assert!(
            said(shell.launched("org.example.Clock"))
                .expect_err("refused")
                .starts_with("org.example.Clock was not opened: ")
        );
        // No window came: Escape twice, then a click on the overview's
        // empty area, which an open overview leaves by.
        shell.drive.refused = None;
        shell.windows.came.push(Err(Unseen::NoWindow {
            pid: None,
            within: crate::claims::app_starts::PRESENTED_WITHIN,
            unread: Vec::new(),
        }));
        noted.borrow_mut().clear();
        assert_eq!(
            said(shell.launched("org.example.Clock")),
            Err(
                "org.example.Clock was not opened: its dock item at 352, 746 clicked: no window \
                 came within 30 s; the overview, possibly left open after a dock's click \
                 (queue/00-overviewescape), closed by a click on its empty area"
                    .to_owned()
            )
        );
        assert!(
            noted.borrow().ends_with(&[
                format!("key {KEY_ESCAPE} up"),
                "pause 2".to_owned(),
                "place 640 400".to_owned(),
                "pause 40".to_owned(),
                "button down".to_owned(),
                "pause 40".to_owned(),
                "button up".to_owned(),
                "pause 2".to_owned(),
            ]),
            "{:?}",
            noted.borrow()
        );
    }

    /// Verifies: another app's window, none, a window of no group read or
    /// of no process, a session not in front, a refused key and an app
    /// with no safe name open nothing and say why; with no window the
    /// overview is closed by Escape. Technique: partition. Oracle:
    /// specification -- the coordinator's way of 2026-12-29.
    #[test]
    fn what_is_not_the_app_s_own_window_opens_nothing_and_says_why() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = with_two_apps(directory.path());
        let noted = Rc::new(RefCell::new(Vec::new()));
        let none = || {
            Err(Unseen::NoWindow {
                pid: None,
                within: crate::claims::app_starts::PRESENTED_WITHIN,
                unread: Vec::new(),
            })
        };
        let mut keyboard = played(
            &machine,
            (&noted, Way::Typed("u".to_owned())),
            vec![Ok(came(4002)), none(), Ok(came(4003)), Ok(came(-1)), none()],
            vec![
                Front::Open,
                Front::Open,
                Front::Open,
                Front::Open,
                Front::Locked,
            ],
        );
        let unit = atomos_app_id::app_unit("org.example.Clock");
        let other = format!(
            "org.example.Clock was not opened: u typed into the search, then Return, and the \
             first new window was another's: org.example.Clock (process {}, in {}), not {unit}'s",
            4002, "/user.slice/user-1000.slice/user@1000.service/app.slice/app-other.service"
        );
        assert_eq!(said(keyboard.launched("org.example.Clock")), Err(other));
        noted.borrow_mut().clear();
        assert_eq!(
            said(keyboard.launched("org.example.Clock")),
            Err(
                "org.example.Clock was not opened: u typed into the search, then Return: no \
                 window came within 30 s"
                    .to_owned()
            )
        );
        let escape = [
            format!("key {KEY_ESCAPE} down"),
            "pause 2".to_owned(),
            format!("key {KEY_ESCAPE} up"),
            "pause 2".to_owned(),
        ];
        assert!(noted.borrow().ends_with(&[escape.clone(), escape].concat()));
        assert!(
            said(keyboard.launched("org.example.Clock"))
                .expect_err("no group")
                .contains("(process 4003, in no group read)")
        );
        assert!(
            said(keyboard.launched("org.example.Clock"))
                .expect_err("no process")
                .contains("(process -1, in no group)")
        );
        assert_eq!(
            said(keyboard.launched("org.example.Clock")),
            Err(format!(
                "org.example.Clock was not opened: {}",
                Front::Locked
            ))
        );
        keyboard.drive.refused = Some(KEY_ESCAPE);
        assert!(
            said(keyboard.launched("org.example.Clock"))
                .expect_err("not closed")
                .contains("; and the overview was not closed: ")
        );
        keyboard.drive.refused = None;
        keyboard.clock = no_clock;
        assert!(
            said(keyboard.launched("org.example.Clock"))
                .expect_err("no clock")
                .starts_with(
                    "org.example.Clock was not opened: the monotonic clock was not read: "
                )
        );
        keyboard.drive.refused = Some(KEY_LEFT_META);
        assert!(
            said(keyboard.launched("org.example.Clock"))
                .expect_err("refused")
                .starts_with("org.example.Clock was not opened: ")
        );
        assert_eq!(
            said(keyboard.launched("org.example.Other")),
            Err("org.example.Other was not opened: it has no way to be opened".to_owned())
        );
    }
}

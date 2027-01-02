// SPDX-License-Identifier: Apache-2.0

//! `typed-at-once` and `clicked-at-once`: the overview used at once after
//! Super, as a quick person uses it (the owner, 2026-12-29: a delay or a
//! loss at the first overview "darf auf gar keinen Fall sein"; the
//! coordinator's brief firstoverviewclick, its second addendum). Every
//! other claim that opens something through the overview waits half a
//! second after Super and a second and a half before Return
//! (`files-resize`'s [`OVERVIEW`](crate::overview::OVERVIEW) and
//! [`SEARCHED`](crate::overview::SEARCHED)): a first opening slower than that to take
//! its keys is hidden by the very pause. These wait for nothing.
//!
//! - `typed-at-once`: Super, the app's name and Return, each key held
//!   [`STROKE`] and the next pressed [`BETWEEN`] after the one before -- a
//!   fast typist's pace, 30 to 50 ms --, Return with no pause for the
//!   search's answer: the overview's search is to open what its words find
//!   once they are found (firstoverview's Return).
//! - `clicked-at-once`: Super, and the app's item of the dock clicked
//!   [`STROKE`] after it, the pointer moved there from the row above as
//!   Super was let go.
//!
//! **The app** is named by `--app` ([`App`]), Files where none is: a name
//! the harness's keyboard types on QWERTY and QWERTZ alike. The window that
//! opened is the compositor's word, its first presentation
//! (`compositor-window-first-presented`, roadmap M22.32), the first after
//! Return or the click: the app's own, another's, or none within
//! [`OPENED_WITHIN`]. It is stopped again by its unit afterwards, so that
//! the next run's window is a first one too.
//!
//! **Recorded per start**, run once after each start of the machine (the
//! first overview of a session is the subject; QA runs the claims on the
//! image before the block and after it, ten starts each):
//! - `window-after-asked`: from Return's press, or the click's, to the
//!   first presentation of the window it opened, in microseconds of the
//!   boot's clock, both read on it;
//! - `opening-after-super`: from Super let go to the compositor's word of
//!   the overview's opening, where it says one -- at debug, a line of no
//!   catalogue's message found by its text ([`OPENED`]) in the diagnostic
//!   record of an image that raises the desktop's detail (decision 0352),
//!   or the warning `compositor-overview-late` in the journal --, and that
//!   word in the evidence, read from its fields: its component ready,
//!   awaited -- how long, and whether keys or presses given meanwhile were
//!   held for it -- or unconnected, or late;
//! - `first-frame-after-super`: from Super's release to the blank that
//!   latched the first new frame submitted after it, in the kernel's
//!   record of the frames (`atomos-frametrace`'s input to latch, a key's
//!   input marked between Super's press and its release, the blanks the
//!   machine delivers as it is set), where the record reads -- the time a
//!   person waits for the overview's first picture;
//! - how many characters the overview's search held as Return was pressed
//!   (the shell's debug line [`ENTERED`], its field a number, never the
//!   text: what a person types stays out of the logs), where the shell
//!   says it into the record -- an image before the word says nothing of
//!   it;
//! - what opened, by its application's ID.
//!
//! **Judged**: held where the app's own window came within
//! [`OPENED_WITHIN`] and, typed, the search held every character typed;
//! failed where it held fewer, or another's window came, or none -- what a
//! compositor that drops the keys or the press given before the overview's
//! first picture does ([`judged`]).

use std::cell::RefCell;
use std::cmp::Ordering;
use std::time::Duration;

use atomos_desktop_entry::keyfile::{self, Locale};
use atomos_frametrace::frames;
use atomos_frametrace::latency;
use atomos_frametrace::marker::{Input, Marker};
use atomos_frametrace::run::Invalidity;
use atomos_frametrace::suites::{FirstPresented, first_presented};
use atomos_frametrace::trace;
use atomos_journal::message::compositor::{says_overview_late, says_window_first_presented};
use atomos_node::journal::file::Entry;
use atomos_syscall::time::{ClockId, clock_gettime};
use atomos_syscall::uinput::{
    KEY_A, KEY_E, KEY_ENTER, KEY_F, KEY_H, KEY_I, KEY_L, KEY_LEFT_META, KEY_LEFT_SHIFT, KEY_R,
    KEY_S, KEY_T, KEY_W,
};

use super::renderer;
use super::resize::{self, Person, Screen};
use crate::command::Settings;
use crate::injection::{self, Blanks, Hardware, Placing, Recording, Typing};
use crate::journal_reader::{BATCH, BATCHES, Journals};
use crate::machine::Machine;
use crate::manager::{Manager, Units};
use crate::pace::Wall;
use crate::record::{Measure, Record, Unit, Verdict};
use crate::session;

/// What the compositor says at debug of each opening of the overview: a
/// line of no catalogue's message, found by its text
/// (`atomos_compositor::desktop::OVERVIEW_OPENED`, written again here: the
/// harness depends on none of the desktop's), how it found its component
/// in its fields ([`COMPONENT`], [`AWAITED_USEC`], [`TYPED_HELD`]).
pub const OPENED: &str = "the overview opened";

/// The shell's word of Return pressed in the overview's search: a debug
/// line of no catalogue's message, found by its text
/// (`atomos_shell::overview::SEARCH_ENTERED`, written again here: the
/// harness depends on none of the desktop's), how many characters the
/// search held then in its field ([`CHARACTERS`]).
pub const ENTERED: &str = "Return pressed in the overview's search";

/// The field of the shell's word that says how many characters the search
/// held (`atomos_shell::overview::SEARCH_CHARACTERS`).
pub const CHARACTERS: &str = "ATOMOS_SEARCH_CHARACTERS";

/// The field of an opening that says how it found its component --
/// `ready`, `awaited` or `unconnected`
/// (`atomos_compositor::desktop::OVERVIEW_COMPONENT`).
pub const COMPONENT: &str = "ATOMOS_OVERVIEW_COMPONENT";

/// The field of an awaited opening that says how long it awaited its
/// component's first picture, in microseconds
/// (`atomos_compositor::desktop::OVERVIEW_AWAITED`).
pub const AWAITED_USEC: &str = "ATOMOS_OVERVIEW_AWAITED_USEC";

/// The field of an awaited opening that says whether anything typed or
/// pressed meanwhile was held for its component, never how much
/// (`atomos_compositor::desktop::OVERVIEW_TYPED`).
pub const TYPED_HELD: &str = "ATOMOS_OVERVIEW_TYPED_HELD";

/// What the claims trace to.
pub const REQUIREMENTS: [&str; 4] = ["R21.7", "M22.738", "M22.32", "0263"];

/// How long a key and the pointer's button are held, and the pause
/// between the pointer's placing and its press: the harness's stroke.
pub const STROKE: Duration = Duration::from_millis(2);

/// From one key's press to the next one's: a fast typist's, in the
/// middle of 30 to 50 ms.
pub const BETWEEN: Duration = Duration::from_millis(40);

/// How long the app's window is given to come after Return or the click:
/// a cold start of an app on the laptop, and the search's answer before
/// it.
pub const OPENED_WITHIN: Duration = Duration::from_secs(10);

/// How long the claim's keyboard and pointer are there, used once, before
/// Super: a person's are there long before.
pub const SETTLED: Duration = Duration::from_secs(3);

/// How the overview is used at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// The app's name typed and Return.
    Typed,
    /// The app's dock item clicked.
    Clicked,
}

impl Way {
    /// The claim's word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Typed => "typed-at-once",
            Self::Clicked => "clicked-at-once",
        }
    }

    /// What asks for the app, said.
    const fn asked(self) -> &'static str {
        match self {
            Self::Typed => "its name typed and Return pressed",
            Self::Clicked => "its dock item clicked",
        }
    }
}

/// An app the claims open, by `--app`: one whose name the harness's
/// keyboard types, every letter of it on a key QWERTY and QWERTZ keep in
/// place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum App {
    /// Files.
    Files,
    /// Weather.
    Weather,
}

impl App {
    /// Every app the claims take.
    pub const ALL: [Self; 2] = [Self::Files, Self::Weather];

    /// The word `--app` names it by: its name, as typed.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Files => "files",
            Self::Weather => "weather",
        }
    }

    /// The keys that type its name.
    #[must_use]
    pub const fn keys(self) -> &'static [u16] {
        match self {
            Self::Files => &[KEY_F, KEY_I, KEY_L, KEY_E, KEY_S],
            Self::Weather => &[KEY_W, KEY_E, KEY_A, KEY_T, KEY_H, KEY_E, KEY_R],
        }
    }

    /// Its application's ID, from atomos's one table of programs.
    #[must_use]
    pub fn identifier(self) -> &'static str {
        let program = match self {
            Self::Files => &atomos_programs::FILES,
            Self::Weather => &atomos_programs::WEATHER,
        };
        program
            .identifier
            .map_or("", |identifier| identifier.word())
    }
}

atomos_error::error! {
    /// A word that names no app of [`App::ALL`].
    #[error("--app takes one of {apps}, and was given {given:?}", apps = App::ALL.map(App::word).join(", "), given = .0)]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct UnknownApp(pub String);
}

impl std::str::FromStr for App {
    type Err = UnknownApp;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|app| app.word() == word)
            .ok_or_else(|| UnknownApp(word.to_owned()))
    }
}

/// What a dock item takes beside its icon across, in logical pixels: its
/// tile's padding of 6 at each side and its margin of 2 at each side (the
/// shell's `style.css`, `.dash .overview-icon` and `.dash-item`).
pub const ITEM_BESIDE: i32 = 16;

/// What a dock item's tile takes beside its icon down, in logical pixels:
/// its padding of 6 above and below, and the running dot's 5 under the
/// icon with the tile's spacing of 2 (`.dash .overview-icon`,
/// `.app-grid-running-dot`).
pub const TILE_BESIDE: i32 = 19;

/// The dock's padding at its left and right, and at its top and bottom, in
/// logical pixels (`.dash-background`).
pub const DOCK_PADDING: (i32, i32) = (10, 12);

/// The dock's margin above the screen's bottom, in logical pixels
/// (`.dash-background`).
pub const DOCK_MARGIN: i32 = 12;

/// The top bar's height, in logical pixels: the overview below it is what
/// the dock's icons are sized for.
pub const BAR: i32 = 32;

/// The size the dock draws its icons at, in logical pixels: the
/// stylesheet's first and gnome-shell's (`dash.js:321`), which the shell
/// keeps unless it does not fit ([`Unplaced::Shrunk`]).
pub const ICON: i32 = 64;

/// The share of the overview below the top bar the dock may take, in
/// hundredths: gnome-shell's `DASH_MAX_HEIGHT_RATIO`
/// (`overviewControls.js`), by which the shell draws its icons smaller
/// where [`ICON`] does not fit.
pub const DOCK_SHARE: i32 = 16;

/// How far above an item the pointer rests before the click: twice the
/// largest icon, above the dock however large its icons are drawn.
pub const ABOVE: i32 = 128;

/// An app the dock shows, as its desktop entry says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Docked {
    /// Its desktop entry's ID, without `.desktop`: its application's ID.
    pub id: String,
    /// Its name.
    pub name: String,
}

/// The language and the desktop a person's session reads desktop entries
/// in: its locale and the names of its desktop (`XDG_CURRENT_DESKTOP`),
/// from its environment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reading {
    /// The locale its entries' names are looked up by, where it names one
    /// but C's.
    pub locale: Option<Locale>,
    /// The desktop's names.
    pub desktops: Vec<String>,
}

impl Reading {
    /// The reading of a session whose environment is `environment`, its
    /// entries `NAME=value` apart by NUL: its language as the harness's one
    /// reader of it says ([`crate::launcher::locale`]), and its desktops.
    #[must_use]
    pub fn of(environment: &[u8]) -> Self {
        let entries: Vec<String> = environment
            .split(|byte| *byte == 0)
            .filter_map(|entry| std::str::from_utf8(entry).ok())
            .map(str::to_owned)
            .collect();
        let locale = crate::launcher::locale(&entries);
        let desktops = crate::session::variable(environment, "XDG_CURRENT_DESKTOP")
            .filter(|desktops| !desktops.is_empty())
            .map_or_default(|desktops| desktops.split(':').map(str::to_owned).collect());
        Self { locale, desktops }
    }
}

/// The app `text`, the desktop entry of `id`, shows in the dock of a
/// session that reads entries as `reading` says: one the shell starts --
/// `DBusActivatable=true`, decision 0239 -- and shows -- neither
/// `NoDisplay=true` nor `Hidden=true`, and its desktop among `OnlyShowIn`
/// where that is given, and not among `NotShowIn` --, by the `Name` of its
/// `[Desktop Entry]` group in the session's language, as GIO gives it
/// (`g_app_info_get_name`), read by the one reader of the format
/// (`atomos_desktop_entry`, decision 0342). None for any other.
#[must_use]
pub fn docked(id: &str, text: &str, reading: &Reading) -> Option<Docked> {
    let entry = keyfile::read(text).ok()?;
    let string = |key: &str| {
        entry
            .value(ENTRY, key)
            .and_then(|value| value.string().ok())
    };
    let listed = |key: &str| entry.value(ENTRY, key).and_then(|value| value.list().ok());
    let ours = |desktops: Vec<String>| {
        desktops
            .iter()
            .any(|desktop| reading.desktops.contains(desktop))
    };
    let hidden = ["NoDisplay", "Hidden"]
        .into_iter()
        .any(|key| string(key).as_deref() == Some("true"))
        || listed("OnlyShowIn").is_some_and(|only| !ours(only))
        || listed("NotShowIn").is_some_and(ours);
    let activatable = string("DBusActivatable").as_deref() == Some("true");
    let name = match &reading.locale {
        Some(locale) => entry.localised(ENTRY, "Name", locale),
        None => entry.value(ENTRY, "Name"),
    }
    .and_then(|name| name.string().ok())?;
    (activatable && !hidden).then(|| Docked {
        id: id.to_owned(),
        name,
    })
}

/// The group of a desktop entry's own keys.
const ENTRY: &str = "Desktop Entry";

atomos_error::error! {
    /// Why no place of an app's dock item is known.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unplaced {
        /// The dock shows no such app.
        #[error(
            "the dock shows no {0}: no desktop entry of it in {places} that the shell starts and shows", .0, places = APPLICATIONS
        )]
        Absent(String),
        /// The shell draws the dock's icons smaller than [`ICON`] on this
        /// screen: its items are narrower than the claim places its click by.
        #[error(
            "the dock draws its icons smaller than {icon} pixels on a screen of {width} x {height} \
             with {count} apps, and the claim places its click by {icon}",
            icon = ICON
        )]
        Shrunk {
            /// The screen's width, logical.
            width: i32,
            /// Its height, logical.
            height: i32,
            /// The apps the dock shows.
            count: i32,
        },
    }
}

/// The centre of `id`'s item among `docked`, the apps the dock shows, on
/// `screen`, the tile's middle -- within its icon: the dock holds them by
/// their names folded, then by their IDs (`atomos_shell_model::dock::items`),
/// in a row centred on the screen, each [`ICON`] wide and the tile's and
/// the item's room beside it (the shell's `style.css`), the dock at the
/// screen's bottom.
///
/// # Errors
///
/// [`Unplaced::Absent`] where the dock shows no such app;
/// [`Unplaced::Shrunk`] where the shell draws the icons smaller -- the
/// dock's share of the overview, or the screen's width, too small for
/// them (atomos's shell reads the rule from `atomos-shell-model`, which
/// this program, of another licence, does not link).
pub fn dock_place(docked: &[Docked], id: &str, screen: &Screen) -> Result<(i32, i32), Unplaced> {
    let ordered = dock_order(docked);
    let absent = || Unplaced::Absent(id.to_owned());
    let index = ordered
        .iter()
        .position(|app| app.id == id)
        .and_then(|index| i32::try_from(index).ok())
        .ok_or_else(absent)?;
    let count = i32::try_from(ordered.len()).map_err(|_| absent())?;
    let width = i32::try_from(screen.width).map_err(|_| absent())?;
    let height = i32::try_from(screen.height).map_err(|_| absent())?;
    let (padding_across, padding_down) = DOCK_PADDING;
    let item = ICON + ITEM_BESIDE;
    // The dock's share of the overview, rounded as the shell rounds a
    // length, against what a row of `ICON`s takes down.
    let share = ((height - BAR) * DOCK_SHARE * 2 + 100) / 200;
    if share < 2 * padding_down + TILE_BESIDE + ICON || width < 2 * padding_across + count * item {
        return Err(Unplaced::Shrunk {
            width,
            height,
            count,
        });
    }
    let left = (width - count * item) / 2;
    Ok((
        left + index * item + item / 2,
        height - DOCK_MARGIN - padding_down - i32::midpoint(ICON, TILE_BESIDE),
    ))
}

/// `docked` in the dock's order: by their names folded, then by their IDs
/// (`atomos_shell_model::dock::items`).
#[must_use]
pub fn dock_order(docked: &[Docked]) -> Vec<&Docked> {
    let mut ordered: Vec<&Docked> = docked.iter().collect();
    ordered.sort_by(
        |left, right| match left.name.to_lowercase().cmp(&right.name.to_lowercase()) {
            Ordering::Equal => left.id.cmp(&right.id),
            other => other,
        },
    );
    ordered
}

/// What the claim pressed, said in its record: `id`'s icon, its place in
/// the dock's `docked`, and the point `place` on `screen`.
fn pressed_at(docked: &[Docked], id: &str, place: (i32, i32), screen: &Screen) -> String {
    let ordered = dock_order(docked);
    let names: Vec<&str> = ordered.iter().map(|app| app.name.as_str()).collect();
    let at = ordered
        .iter()
        .position(|app| app.id == id)
        .map_or(0, |at| at + 1);
    format!(
        "pressed {id}'s icon, item {at} of {} in the dock's order by the names of the session's \
         language ({}), at {}, {} of the {} x {} logical screen",
        ordered.len(),
        names.join(", "),
        place.0,
        place.1,
        screen.width,
        screen.height
    )
}

/// Where the desktop entries the shell reads lie.
pub const APPLICATIONS: &str = "/usr/share/applications";

/// The apps the dock of `machine` shows, read from its desktop entries as
/// `reading` says.
fn dock_of(machine: &Machine, reading: &Reading) -> Vec<Docked> {
    let Ok(listed) = std::fs::read_dir(machine.path(APPLICATIONS)) else {
        return Vec::new();
    };
    listed
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let file = entry.file_name();
            let id = file.to_str()?.strip_suffix(".desktop")?.to_owned();
            let text = std::fs::read_to_string(entry.path()).ok()?;
            docked(&id, &text, reading)
        })
        .collect()
}

/// What one use of the overview came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Used {
    /// When Super was let go, in microseconds of the boot's clock.
    pub super_us: i64,
    /// When Return, or the button, was pressed.
    pub asked_us: i64,
    /// The first window presented after it, where one came in time.
    pub presented: Option<FirstPresented>,
    /// The compositor's word of the opening, and when it was said, where
    /// it said one.
    pub opening: Option<(i64, String)>,
    /// How many characters the overview's search held as Return was
    /// pressed, where the shell said it.
    pub entered: Option<usize>,
    /// From Super's release to the first new frame, in nanoseconds, read
    /// in the kernel's record of the frames; or why it was not.
    pub first_frame: Result<i64, String>,
    /// Why the journal could not be waited on, or what of it could not be
    /// read meanwhile: where it is not empty and no window came, the record
    /// says nothing of the change.
    pub unread: Vec<String>,
}

/// `used` judged for `way` and `app`: held where `app`'s own window came,
/// failed where another's or none did.
#[must_use]
pub fn judged(way: Way, app: App, used: &Used) -> Record {
    let mut measures = Vec::new();
    let mut evidence = vec![format!(
        "Super, and {} {} ms of keys apart at most, for {} ({})",
        way.asked(),
        BETWEEN.as_millis(),
        app.word(),
        app.identifier()
    )];
    match &used.first_frame {
        Ok(first_ns) => {
            measures.push(Measure::new(
                "first-frame-after-super",
                first_ns / 1_000,
                Unit::Microseconds,
            ));
            evidence.push(format!(
                "the first new frame after Super's release, in the kernel's record of the \
                 frames: {} us",
                first_ns / 1_000
            ));
        }
        Err(why) => evidence.push(why.clone()),
    }
    if let Some((at_us, said)) = &used.opening {
        measures.push(Measure::new(
            "opening-after-super",
            at_us - used.super_us,
            Unit::Microseconds,
        ));
        evidence.push(format!("the compositor of the opening: {said}"));
    } else {
        evidence.push(
            "the compositor said nothing of the opening: its debug detail is off, or the image \
             has no such word"
                .to_owned(),
        );
    }
    let typed = app.keys().len();
    let lost = match (way, used.entered) {
        (Way::Typed, Some(held)) => {
            evidence.push(format!(
                "the search held {held} of the {typed} characters typed as Return was pressed"
            ));
            held < typed
        }
        (Way::Typed, None) => {
            evidence.push(
                "the shell said nothing of the search as Return was pressed: an image without \
                 the word, or Return reached no search"
                    .to_owned(),
            );
            false
        }
        (Way::Clicked, _) => false,
    };
    // The window is said whatever the search held: "fil" of "files" may
    // find Files all the same, which a lost letter does not excuse.
    let opened = if let Some(presented) = &used.presented {
        measures.push(Measure::new(
            "window-after-asked",
            presented.at_us - used.asked_us,
            Unit::Microseconds,
        ));
        evidence.push(format!(
            "the first window presented after it: {}'s, process {}, {} us after",
            presented.application,
            presented.pid,
            presented.at_us - used.asked_us
        ));
        if presented.application == app.identifier() {
            Verdict::Held
        } else {
            Verdict::Failed
        }
    } else if !used.unread.is_empty() {
        evidence.extend(used.unread.iter().cloned());
        evidence.push(
            "no window was seen presented, and the journal was not read whole: the run says \
             nothing of what was given"
                .to_owned(),
        );
        Verdict::Invalid
    } else {
        evidence.push(format!(
            "no window was presented within {} s: what was given at once went nowhere",
            OPENED_WITHIN.as_secs()
        ));
        Verdict::Failed
    };
    Record {
        verdict: if lost { Verdict::Failed } else { opened },
        claim: way.word().to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        measures,
        evidence,
    }
}

/// A record of `way` that says nothing of the machine, for `why`.
fn unasked(way: Way, verdict: Verdict, why: String) -> Record {
    Record {
        claim: way.word().to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict,
        measures: Vec::new(),
        evidence: vec![why],
    }
}

/// The claim `way` asked of the machine.
#[must_use]
pub fn run(way: Way, machine: &Machine, settings: &Settings) -> Record {
    let app = settings.app.unwrap_or(App::Files);
    let Some(person) = resize::person(machine) else {
        return unasked(
            way,
            Verdict::Unmet,
            format!(
                "no process of a person's user runs {}: no session to open the overview in",
                session::COMPOSITOR
            ),
        );
    };
    let screen = match renderer::read(machine, &[person.pid], (BATCH, BATCHES)) {
        Ok(read) => {
            let lines: Vec<String> = read.lines.into_iter().map(|said| said.text).collect();
            match resize::screen(&lines) {
                Ok(screen) => screen,
                Err(fault) => return unasked(way, Verdict::Unmet, atomos_error::said(&fault)),
            }
        }
        Err(why) => return unasked(way, Verdict::Invalid, atomos_error::said(&why)),
    };
    let docked = dock_of(machine, &reading_of(machine, person.pid));
    let place = match way {
        Way::Typed => None,
        Way::Clicked => match dock_place(&docked, app.identifier(), &screen) {
            Ok(place) => Some(place),
            Err(why) => return unasked(way, Verdict::Unmet, atomos_error::said(&why)),
        },
    };
    // The opening's word is a debug line, kept in the diagnostic record.
    let mut journals = match Journals::from_now_and_the_record(machine) {
        Ok(journals) => journals,
        Err(why) => return unasked(way, Verdict::Invalid, atomos_error::said(&why)),
    };
    let mut drive = Hardware::new(machine, machine.uinput(), Wall);
    let used = used(&mut drive, (app, place), &screen, &mut journals);
    let detached = injection::Drive::detach(&mut drive);
    let mut record = match used {
        Ok(used) => judged(way, app, &used),
        Err(why) => return unasked(way, Verdict::Invalid, atomos_error::said(&why)),
    };
    if let Some(place) = place {
        record
            .evidence
            .insert(1, pressed_at(&docked, app.identifier(), place, &screen));
    }
    closed(machine, &person, app, record, detached)
}

/// How the session of the compositor `pid` reads desktop entries: by its
/// environment, the person's session's; C where it cannot be read.
fn reading_of(machine: &Machine, pid: u32) -> Reading {
    crate::session::environment(machine, pid)
        .map_or_else(|| Reading::of(b""), |environment| Reading::of(&environment))
}

/// `record`, once the app's unit was stopped and the devices taken away:
/// invalid where either was not, as the next run would meet the window.
fn closed(
    machine: &Machine,
    person: &Person,
    app: App,
    mut record: Record,
    detached: Result<(), injection::Error>,
) -> Record {
    let unit = atomos_app_id::app_unit(app.identifier());
    let stopped = Manager::of(machine, person.uid).and_then(|mut manager| manager.stop(&unit));
    if let Err(why) = stopped {
        record.verdict = Verdict::Invalid;
        record.evidence.push(format!(
            "{unit} was not stopped: {}",
            atomos_error::said(&why)
        ));
    }
    if let Err(why) = detached {
        record.verdict = Verdict::Invalid;
        record.evidence.push(format!(
            "the harness's devices were not taken away: {}",
            atomos_error::said(&why)
        ));
    }
    record
}

/// Now, in microseconds of the boot's clock.
fn now_us() -> i64 {
    clock_gettime(ClockId::Monotonic).map_or(0, |now| {
        now.tv_sec
            .saturating_mul(1_000_000)
            .saturating_add(now.tv_nsec / 1_000)
    })
}

/// `key` pressed, held [`STROKE`] and let go.
fn tapped(drive: &mut impl Typing, key: u16) -> Result<(), injection::Error> {
    drive.press(key, true)?;
    drive.pause(STROKE);
    drive.press(key, false)
}

/// When the overview was used at once: Super let go, and Return or the
/// button pressed, in microseconds of the boot's clock; and why the
/// frames were not recorded, where they were not.
struct Played {
    super_us: i64,
    asked_us: i64,
    unrecorded: Option<injection::Error>,
}

/// The overview used at once on `screen` by `drive`, for `app` -- its name
/// typed where `place` is none, else its dock item at `place` clicked --,
/// the kernel's frames recorded from before Super and a key's input marked
/// just before Super's release, at which the compositor opens the
/// overview: the frame that answers it is the first submitted after.
fn played(
    drive: &mut (impl Typing + Placing + Recording),
    (app, place): (App, Option<(i32, i32)>),
    screen: &Screen,
) -> Result<Played, injection::Error> {
    drive.attach_keyboard()?;
    if let Some((x, y)) = place {
        drive.attach_placing(screen.width, screen.height)?;
        // Above the item, over the desktop, so that the move onto it is a
        // motion however the pointer rested.
        drive.place(x, y.saturating_sub(ABOVE))?;
    }
    // The recorder started first, so that its start, which allocates its
    // buffers, lengthens nothing the keys count on; a recorder that does
    // not start leaves the claim to the journal alone.
    let mut unrecorded = drive.record(Blanks::Found).err();
    // A person's keyboard has been there before the overview is opened:
    // the claim's, taken by the compositor, is used once -- a lone Shift --
    // and left [`SETTLED`], so that what is judged is the opening, never
    // a keyboard new in the same moment (the coordinator, 2026-12-30, on
    // QA's first runs).
    tapped(drive, KEY_LEFT_SHIFT)?;
    drive.pause(SETTLED);
    drive.press(KEY_LEFT_META, true)?;
    drive.pause(STROKE);
    if unrecorded.is_none() {
        unrecorded = drive.mark(&Marker::Input(Input::Key)).err();
    }
    drive.press(KEY_LEFT_META, false)?;
    let super_us = now_us();
    let asked_us = match place {
        None => {
            for &key in app.keys() {
                drive.pause(BETWEEN.saturating_sub(STROKE));
                tapped(drive, key)?;
            }
            drive.pause(BETWEEN.saturating_sub(STROKE));
            let asked_us = now_us();
            tapped(drive, KEY_ENTER)?;
            asked_us
        }
        Some((x, y)) => {
            drive.place(x, y)?;
            drive.pause(STROKE);
            let asked_us = now_us();
            drive.hold(true)?;
            drive.pause(STROKE);
            drive.hold(false)?;
            asked_us
        }
    };
    Ok(Played {
        super_us,
        asked_us,
        unrecorded,
    })
}

/// The overview used at once on `screen` by `drive`, for `app`
/// ([`played`]), and what came of it, from `journals` and the frames
/// recorded.
fn used(
    drive: &mut (impl Typing + Placing + Recording),
    (app, place): (App, Option<(i32, i32)>),
    screen: &Screen,
    journals: &mut Journals,
) -> Result<Used, injection::Error> {
    let played = played(drive, (app, place), screen)?;
    let asked_us = played.asked_us;
    // The opening's word and the search's comes before the window, and the
    // read passes them: kept as they are passed.
    let opening = RefCell::new(None);
    let entered = RefCell::new(None);
    let waited = journals.first(
        &|entry| {
            if let Some(said) = opening_of(entry) {
                let _kept = opening.borrow_mut().get_or_insert(said);
            }
            if let Some(held) = entered_of(entry) {
                let _kept = entered.borrow_mut().get_or_insert(held);
            }
            presented_after(entry, asked_us).is_some()
        },
        OPENED_WITHIN,
    );
    let (presented, unread) = match waited {
        Ok(waited) => (
            waited
                .entry
                .and_then(|entry| presented_after(&entry, asked_us)),
            waited.unread,
        ),
        Err(why) => (
            None,
            vec![format!(
                "the journal could not be waited on: {}",
                atomos_error::said(&why)
            )],
        ),
    };
    let first_frame = match played.unrecorded {
        Some(why) => {
            // Stopped all the same where it started and the mark failed.
            let _stopped = drive.recorded();
            Err(format!(
                "the frames were not recorded: {}",
                atomos_error::said(&why)
            ))
        }
        None => drive
            .recorded()
            .map_err(|why| {
                format!(
                    "the frames' record was not read: {}",
                    atomos_error::said(&why)
                )
            })
            .and_then(|text| first_frame_of(&text).map_err(|why| atomos_error::said(&why))),
    };
    Ok(Used {
        super_us: played.super_us,
        asked_us,
        presented,
        opening: opening.into_inner(),
        entered: entered.into_inner(),
        first_frame,
        unread,
    })
}

atomos_error::error! {
    /// Why the first frame after Super was not timed in the frames' record.
    #[derive(Debug)]
    enum Untimed {
        /// The record is no trace the recorder writes.
        #[error("the frames' record does not read")]
        Unread(#[source] trace::Error),
        /// The record's frames are of several outputs.
        #[error("the frames' record does not read")]
        Refused(#[source] frames::Refused),
        /// The record proves nothing: events lost, its start or stop not in
        /// it, or the blanks' handlers late (FL-22).
        #[error("the frames' record does not count: {}", said_each(.0))]
        Invalid(Vec<Invalidity>),
        /// The display traces no vertical blank at all: a virtual GPU's, which
        /// sends its flips' events with no blank behind them, as the desktop
        /// machine's QEMU does.
        #[error(
            "the frames' record holds no vertical blank: the display traces none, as a virtual GPU's \
             does, and no frame can be timed by it"
        )]
        Unblanked,
        /// No new frame was latched after Super's release.
        #[error("the frames' record holds no new frame latched after Super's release")]
        Unanswered,
    }
}

/// Each of `invalid`, said, one after another.
fn said_each(invalid: &[Invalidity]) -> String {
    invalid
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// From Super's release, its input marked, to the blank that latched the
/// first new frame submitted after it, in nanoseconds, in the kernel's trace
/// `text` -- input to latch, as `atomos-frametrace` measures a key's --, or
/// why it cannot be timed there: a record that lost events, lacks its start
/// or stop, or whose blanks' handlers ran late proves nothing (FL-22).
fn first_frame_of(text: &str) -> Result<i64, Untimed> {
    let trace = trace::read(text).map_err(Untimed::Unread)?;
    let measured = latency::measured(&trace, Input::Key).map_err(Untimed::Refused)?;
    if !measured.invalid.is_empty() {
        return Err(Untimed::Invalid(measured.invalid));
    }
    match measured.samples_ns.first() {
        Some(first_ns) => Ok(*first_ns),
        None if measured.handler_lateness_ns.is_empty() => Err(Untimed::Unblanked),
        None => Err(Untimed::Unanswered),
    }
}

/// How many characters the overview's search held as Return was pressed,
/// where `entry` is the shell's word of it ([`ENTERED`], its
/// [`CHARACTERS`]).
fn entered_of(entry: &Entry) -> Option<usize> {
    if entry.field("MESSAGE") != Some(ENTERED.as_bytes()) {
        return None;
    }
    std::str::from_utf8(entry.field(CHARACTERS)?)
        .ok()?
        .parse()
        .ok()
}

/// The window's first presentation `entry` says, where it is the
/// compositor's and after `asked_us`.
fn presented_after(entry: &Entry, asked_us: i64) -> Option<FirstPresented> {
    if !says_window_first_presented(entry.field("MESSAGE_ID")?) {
        return None;
    }
    let text = std::str::from_utf8(entry.field("MESSAGE")?).ok()?;
    first_presented(text).filter(|presented| presented.at_us >= asked_us)
}

/// The compositor's word of an opening of the overview `entry` says, and
/// when, in microseconds of the boot's clock, where it is one: the debug
/// line [`OPENED`] read by its fields -- its [`COMPONENT`], an awaited
/// one's [`AWAITED_USEC`] and [`TYPED_HELD`] beside it -- or `late`, the
/// warning `compositor-overview-late`.
fn opening_of(entry: &Entry) -> Option<(i64, String)> {
    let field = |name: &str| {
        entry
            .field(name)
            .and_then(|value| std::str::from_utf8(value).ok())
    };
    // The warning read through the reader beside the catalogue's message
    // (C-WARNINGS-2): of the opening's words, only the late one is an
    // entry of the catalogue.
    let said = if entry.field("MESSAGE_ID").is_some_and(says_overview_late) {
        "late".to_owned()
    } else if field("MESSAGE") == Some(OPENED) {
        let found = field(COMPONENT)?;
        match (field(AWAITED_USEC), field(TYPED_HELD)) {
            (Some(awaited), Some(typed)) => {
                format!("{found} {awaited} us, input held meanwhile: {typed}")
            }
            (Some(awaited), None) => format!("{found} {awaited} us"),
            (None, _) => found.to_owned(),
        }
    } else {
        return None;
    };
    Some((i64::try_from(entry.monotonic).unwrap_or(i64::MAX), said))
}

#[cfg(test)]
mod tests {
    use atomos_frametrace::suites::FirstPresented;

    use super::{App, Docked, Reading, Used, Way, dock_place, docked, judged, reading_of};
    use crate::claims::resize::Screen;
    use crate::machine::Machine;
    use crate::record::Verdict;

    /// A screen of 1280 x 800, as the desktop machine's.
    fn screen() -> Screen {
        Screen {
            connector: "eDP-1".to_owned(),
            width: 1_280,
            height: 800,
            refresh_millihertz: 60_000,
            line: String::new(),
        }
    }

    fn presented(application: &str) -> FirstPresented {
        FirstPresented {
            pid: 4_321,
            application: application.to_owned(),
            at_us: 1_800_000,
            processor_us: 90_000,
        }
    }

    fn used(presented: Option<FirstPresented>, opening: Option<(i64, String)>) -> Used {
        Used {
            super_us: 1_000_000,
            asked_us: 1_300_000,
            presented,
            opening,
            entered: None,
            first_frame: Err("the frames were not recorded: the test's".to_owned()),
            unread: Vec::new(),
        }
    }

    mod played {
        use std::time::Duration;

        use atomos_frametrace::marker::{Input, Marker};
        use atomos_syscall::uinput::{
            KEY_E, KEY_ENTER, KEY_F, KEY_I, KEY_L, KEY_LEFT_META, KEY_LEFT_SHIFT, KEY_S,
        };

        use super::{App, screen};
        use crate::claims::at_once::{ABOVE, BETWEEN, SETTLED, STROKE, played};
        use crate::injection::{self, Blanks, Drive, Placing, Recording, Typing};

        /// A drive that plays nothing and keeps what it was asked, in
        /// order; its recorder refused where `refuse_record`.
        #[derive(Default)]
        struct Asked {
            asked: Vec<String>,
            refuse_record: bool,
        }

        impl Drive for Asked {
            fn detach(&mut self) -> Result<(), injection::Error> {
                self.asked.push("detach".to_owned());
                Ok(())
            }

            fn pause(&mut self, duration: Duration) {
                self.asked.push(format!("pause {}", duration.as_millis()));
            }
        }

        impl Typing for Asked {
            fn attach_keyboard(&mut self) -> Result<String, injection::Error> {
                self.asked.push("attach keyboard".to_owned());
                Ok("/dev/input/event22".to_owned())
            }

            fn press(&mut self, code: u16, pressed: bool) -> Result<(), injection::Error> {
                self.asked.push(format!("key {code} {pressed}"));
                Ok(())
            }
        }

        impl Placing for Asked {
            fn attach_placing(
                &mut self,
                width: u32,
                height: u32,
            ) -> Result<String, injection::Error> {
                self.asked.push(format!("attach placing {width}x{height}"));
                Ok("/dev/input/event23".to_owned())
            }

            fn place(&mut self, x: i32, y: i32) -> Result<(), injection::Error> {
                self.asked.push(format!("place {x} {y}"));
                Ok(())
            }

            fn hold(&mut self, pressed: bool) -> Result<(), injection::Error> {
                self.asked.push(format!("hold {pressed}"));
                Ok(())
            }
        }

        impl Recording for Asked {
            fn record(&mut self, blanks: Blanks) -> Result<(), injection::Error> {
                self.asked.push(format!("record {blanks:?}"));
                if self.refuse_record {
                    return Err(injection::Error::Unwatched);
                }
                Ok(())
            }

            fn mark(&mut self, marker: &Marker) -> Result<(), injection::Error> {
                self.asked.push(format!("mark {marker:?}"));
                Ok(())
            }

            fn recorded(&mut self) -> Result<String, injection::Error> {
                self.asked.push("recorded".to_owned());
                Ok(String::new())
            }
        }

        /// A key pressed, held a stroke, and let go, as asked.
        fn tap(code: u16) -> [String; 3] {
            [
                format!("key {code} true"),
                format!("pause {}", STROKE.as_millis()),
                format!("key {code} false"),
            ]
        }

        /// What every use asks before and as Super is pressed: the
        /// recorder, a lone Shift, the settling, Super with a key's input
        /// marked between its press and its release.
        fn up_to_super() -> Vec<String> {
            let mut asked = vec!["record Found".to_owned()];
            asked.extend(tap(KEY_LEFT_SHIFT));
            asked.extend([
                format!("pause {}", SETTLED.as_millis()),
                format!("key {KEY_LEFT_META} true"),
                format!("pause {}", STROKE.as_millis()),
                format!("mark {:?}", Marker::Input(Input::Key)),
                format!("key {KEY_LEFT_META} false"),
            ]);
            asked
        }

        /// Verifies: R21.7, M22.751. Technique: scenario. Oracle:
        /// specification (what the drive was asked, in order).
        ///
        /// Typed at once: after Super, each letter of the name a fast
        /// typist's [`BETWEEN`] after the one before, and Return the same
        /// after the last -- no pause for the search's answer, which
        /// would hide the very loss the claim is for (the review of
        /// 2026-12-30, finding 5).
        #[test]
        fn typed_the_name_and_return_follow_super_at_a_typist_s_pace() {
            let mut drive = Asked::default();
            let played = played(&mut drive, (App::Files, None), &screen()).expect("played");
            assert!(played.unrecorded.is_none());
            assert!(played.asked_us >= played.super_us);
            let between = format!("pause {}", BETWEEN.saturating_sub(STROKE).as_millis());
            let mut asked = vec!["attach keyboard".to_owned()];
            asked.extend(up_to_super());
            for key in [KEY_F, KEY_I, KEY_L, KEY_E, KEY_S, KEY_ENTER] {
                asked.push(between.clone());
                asked.extend(tap(key));
            }
            assert_eq!(drive.asked, asked);
        }

        /// Verifies: R21.7, M22.751. Technique: scenario. Oracle:
        /// specification (what the drive was asked, in order).
        ///
        /// Clicked at once: the pointer placed [`ABOVE`] the item before
        /// Super, and moved onto it and clicked a stroke
        /// after Super's release; a recorder that does not start marks
        /// nothing and leaves the use as it is.
        #[test]
        fn clicked_the_item_follows_super_at_once_and_a_refused_recorder_changes_nothing() {
            let mut drive = Asked {
                refuse_record: true,
                ..Asked::default()
            };
            let played =
                played(&mut drive, (App::Files, Some((800, 746))), &screen()).expect("played");
            assert!(played.unrecorded.is_some());
            let stroke = format!("pause {}", STROKE.as_millis());
            let mut asked = vec![
                "attach keyboard".to_owned(),
                "attach placing 1280x800".to_owned(),
                format!("place 800 {}", 746 - ABOVE),
            ];
            asked.extend(
                up_to_super()
                    .into_iter()
                    .filter(|step| !step.starts_with("mark ")),
            );
            asked.extend([
                "place 800 746".to_owned(),
                stroke.clone(),
                "hold true".to_owned(),
                stroke,
                "hold false".to_owned(),
            ]);
            assert_eq!(drive.asked, asked);
        }
    }

    mod judged {
        use super::{App, Verdict, Way, judged, presented, used};

        /// Verifies: R21.7, M22.738. Technique: decision-table. Oracle:
        /// specification.
        ///
        /// The app's own window held, its time from Return said and the
        /// compositor's word of the opening with its time from Super.
        #[test]
        fn the_app_s_own_window_holds_the_claim_with_its_times() {
            let record = judged(
                Way::Typed,
                App::Files,
                &used(
                    Some(presented("de.ts13.atomos.Files")),
                    Some((1_020_000, "ready".to_owned())),
                ),
            );
            assert_eq!(record.claim, "typed-at-once");
            assert_eq!(record.verdict, Verdict::Held);
            let measures: Vec<(&str, i64)> = record
                .measures
                .iter()
                .map(|measure| (measure.name.as_str(), measure.value))
                .collect();
            assert_eq!(
                measures,
                [
                    ("opening-after-super", 20_000),
                    ("window-after-asked", 500_000)
                ]
            );
            assert!(
                record
                    .evidence
                    .contains(&"the compositor of the opening: ready".to_owned()),
                "{:?}",
                record.evidence
            );
        }

        /// Verifies: R21.7, M22.738. Technique: decision-table. Oracle:
        /// specification.
        ///
        /// The breaker's outcomes: a compositor that drops what is given
        /// before the overview's first picture leaves the search with
        /// some letters -- another app opens -- or the click on nothing --
        /// none does: each fails the claim, which says what came.
        #[test]
        fn another_app_s_window_or_none_fails_the_claim() {
            let other = judged(
                Way::Typed,
                App::Files,
                &used(Some(presented("de.ts13.atomos.Weather")), None),
            );
            assert_eq!(other.verdict, Verdict::Failed);
            assert!(other.evidence.iter().any(|line| line.contains(
                "the first window presented after it: de.ts13.atomos.Weather's, process 4321, \
                 500000 us after"
            )));
            let none = judged(Way::Clicked, App::Weather, &used(None, None));
            assert_eq!(none.claim, "clicked-at-once");
            assert_eq!(none.verdict, Verdict::Failed);
            assert_eq!(none.measures, []);
            assert!(
                none.evidence
                    .iter()
                    .any(|line| line.starts_with("no window was presented within 10 s"))
            );
            // The journal not read whole, no window seen: the run says
            // nothing of the change.
            let mut unread = used(None, None);
            unread.unread = vec!["the journal could not be waited on: refused".to_owned()];
            let invalid = judged(Way::Typed, App::Files, &unread);
            assert_eq!(invalid.verdict, Verdict::Invalid);
            assert!(
                invalid
                    .evidence
                    .contains(&"the journal could not be waited on: refused".to_owned())
            );
        }

        /// Verifies: R21.7, M22.751. Technique: decision-table (the
        /// characters the search held as Return was pressed: fewer than
        /// typed, all, unsaid). Oracle: specification.
        ///
        /// Letters lost as the overview opened fail the typed claim even
        /// where the app's window came, as "fil" still finds Files; all of
        /// them hold it; a shell that said nothing of its search -- an
        /// image before the word -- leaves the window to judge alone.
        #[test]
        fn letters_lost_in_the_search_fail_the_claim_where_the_app_opened_all_the_same() {
            let mut lost = used(Some(presented("de.ts13.atomos.Files")), None);
            lost.entered = Some(3);
            let record = judged(Way::Typed, App::Files, &lost);
            assert_eq!(record.verdict, Verdict::Failed);
            assert!(
                record.evidence.contains(
                    &"the search held 3 of the 5 characters typed as Return was pressed".to_owned()
                ),
                "{:?}",
                record.evidence
            );
            assert!(
                record
                    .measures
                    .iter()
                    .any(|measure| measure.name == "window-after-asked")
            );
            let mut whole = used(Some(presented("de.ts13.atomos.Files")), None);
            whole.entered = Some(5);
            assert_eq!(
                judged(Way::Typed, App::Files, &whole).verdict,
                Verdict::Held
            );
            let unsaid = judged(
                Way::Typed,
                App::Files,
                &used(Some(presented("de.ts13.atomos.Files")), None),
            );
            assert_eq!(unsaid.verdict, Verdict::Held);
            assert!(
                unsaid
                    .evidence
                    .iter()
                    .any(|line| line.starts_with("the shell said nothing of the search"))
            );
        }

        /// Verifies: R21.7, M22.751. Technique: decision-table (the
        /// frames recorded and read, or not). Oracle: specification.
        ///
        /// The first new frame after Super's release is measured where the
        /// kernel's record of the frames reads, and where it does not the
        /// record says why and measures nothing of it.
        #[test]
        fn the_first_frame_after_super_is_measured_where_the_frames_were_recorded() {
            let mut recorded = used(Some(presented("de.ts13.atomos.Files")), None);
            recorded.first_frame = Ok(140_000_000);
            let record = judged(Way::Clicked, App::Files, &recorded);
            assert!(
                record
                    .measures
                    .iter()
                    .any(|measure| measure.name == "first-frame-after-super"
                        && measure.value == 140_000),
                "{:?}",
                record.measures
            );
            let unrecorded = judged(
                Way::Clicked,
                App::Files,
                &used(Some(presented("de.ts13.atomos.Files")), None),
            );
            assert!(
                unrecorded
                    .measures
                    .iter()
                    .all(|measure| measure.name != "first-frame-after-super")
            );
            assert!(
                unrecorded
                    .evidence
                    .contains(&"the frames were not recorded: the test's".to_owned())
            );
        }
    }

    mod read {
        use atomos_frametrace::scene::{PERIOD_US, Scene};
        use atomos_journal::message::compositor::COMPOSITOR_OVERVIEW_LATE;
        use atomos_node::journal::file::Entry;

        use crate::claims::at_once::{
            AWAITED_USEC, CHARACTERS, COMPONENT, ENTERED, OPENED, TYPED_HELD, Untimed, entered_of,
            first_frame_of, opening_of,
        };

        /// An entry of the catalogue's message `id`, its text `message`.
        fn entry(id: &str, message: &str) -> Entry {
            said(&[("MESSAGE_ID", id), ("MESSAGE", message)])
        }

        /// An entry of `fields`, said a second into the boot.
        fn said(fields: &[(&str, &str)]) -> Entry {
            Entry {
                sequence: [0; 16],
                seqnum: 1,
                realtime: 0,
                monotonic: 1_000_000,
                boot_id: [0; 16],
                fields: fields
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), value.as_bytes().to_vec()))
                    .collect(),
                unread: Vec::new(),
            }
        }

        /// Verifies: R21.7, M22.738, decision 0352. Technique:
        /// equivalence partitioning (ready, awaited, late, another line,
        /// an opening without its field). Oracle: specification (the
        /// compositor's `OverviewSaid::Opened` and its fields, and the
        /// catalogue's `compositor-overview-late`).
        ///
        /// The opening's word is read from the debug line of no message
        /// by its text and fields, and from the warning by its message;
        /// nothing of another line, nor of an opening that lacks how it
        /// found its component.
        #[test]
        fn the_opening_is_read_from_the_debug_line_s_fields_or_the_warning() {
            let ready = said(&[("MESSAGE", OPENED), (COMPONENT, "ready")]);
            assert_eq!(opening_of(&ready), Some((1_000_000, "ready".to_owned())));
            let awaited = said(&[
                ("MESSAGE", OPENED),
                (COMPONENT, "awaited"),
                (AWAITED_USEC, "412000"),
                (TYPED_HELD, "true"),
            ]);
            assert_eq!(
                opening_of(&awaited).map(|(_, word)| word),
                Some("awaited 412000 us, input held meanwhile: true".to_owned())
            );
            let late_id = atomos_journal::message::id(&COMPOSITOR_OVERVIEW_LATE);
            let late = entry(&late_id, "the overview's component showed no picture");
            assert_eq!(
                opening_of(&late).map(|(_, word)| word),
                Some("late".to_owned())
            );
            assert_eq!(opening_of(&said(&[("MESSAGE", OPENED)])), None);
            assert_eq!(
                opening_of(&said(&[(
                    "MESSAGE",
                    "the overview's component is held ready"
                )])),
                None
            );
        }

        /// Verifies: R21.7, M22.751. Technique: equivalence partitioning
        /// (the shell's word, another text, a word without its number).
        /// Oracle: specification (`atomos-shell`'s overview says it so,
        /// a debug line of no catalogue's message, decision 0352).
        ///
        /// The count the shell said is read from its field, and nothing of
        /// another line or of a word without a number.
        #[test]
        fn the_search_s_count_is_read_from_the_shell_s_word_alone() {
            assert_eq!(
                entered_of(&said(&[("MESSAGE", ENTERED), (CHARACTERS, "5")])),
                Some(5)
            );
            assert_eq!(
                entered_of(&said(&[("MESSAGE", "another line"), (CHARACTERS, "5")])),
                None
            );
            assert_eq!(
                entered_of(&said(&[("MESSAGE", ENTERED), (CHARACTERS, "some")])),
                None
            );
            assert_eq!(entered_of(&said(&[("MESSAGE", ENTERED)])), None);
        }

        /// Verifies: R21.7, M22.751. Technique: decision-table (a frame
        /// answers the mark, none does, no blank is traced, the record
        /// lacks its stop).
        /// Oracle: the scene's own blanks.
        ///
        /// The first frame after Super is its mark to the blank that
        /// latched the first frame submitted after it; a record with no
        /// frame after it, with no blank at all, or without its stop,
        /// measures nothing and says why.
        #[test]
        fn the_first_frame_is_the_blank_that_latched_the_first_frame_after_super() {
            let scene_of = |answered: bool, stopped: bool, blanks: bool| {
                let mut scene = Scene::new();
                scene
                    .mark(Scene::blank_us(0) - 500, "frametrace start")
                    .frame(Scene::blank_us(1) - 4_000)
                    .flip(1, 40)
                    .mark(Scene::blank_us(2) + 100, "frametrace input key");
                if blanks {
                    for blank in 0..8 {
                        scene.blank(blank, 30);
                    }
                }
                if answered {
                    scene.frame(Scene::blank_us(4) - 4_000).flip(4, 40);
                }
                if stopped {
                    scene.mark(Scene::blank_us(8), "frametrace stop");
                }
                scene.text()
            };
            let scene = |answered: bool, stopped: bool| scene_of(answered, stopped, true);
            assert_eq!(
                first_frame_of(&scene(true, true)).ok(),
                Some((2 * PERIOD_US - 100) * 1_000)
            );
            assert!(matches!(
                first_frame_of(&scene(false, true)),
                Err(Untimed::Unanswered)
            ));
            assert!(matches!(
                first_frame_of(&scene_of(true, true, false)),
                Err(Untimed::Unblanked)
            ));
            assert!(matches!(
                first_frame_of(&scene(true, false)),
                Err(Untimed::Invalid(_))
            ));
            assert!(matches!(
                first_frame_of("no trace"),
                Err(Untimed::Unread(_))
            ));
        }
    }

    mod dock {
        use super::{App, Docked, Reading, dock_place, docked, screen};
        use crate::claims::at_once::Unplaced;
        use crate::claims::resize::Screen;

        fn app(id: &str, name: &str) -> Docked {
            Docked {
                id: id.to_owned(),
                name: name.to_owned(),
            }
        }

        /// Verifies: M22.738. Technique: equivalence partitioning. Oracle:
        /// specification (the Desktop Entry Specification's keys).
        #[test]
        fn the_dock_shows_an_entry_the_shell_starts_and_shows() {
            let entry = "[Desktop Entry]\nName=Files\nName[de]=Dateien\nDBusActivatable=true\n\
                         [Desktop Action new]\nName=New Window\n";
            assert_eq!(
                docked("de.ts13.atomos.Files", entry, &Reading::default()),
                Some(app("de.ts13.atomos.Files", "Files"))
            );
            for hidden in ["NoDisplay=true", "Hidden=true"] {
                assert_eq!(
                    docked(
                        "x",
                        &format!("[Desktop Entry]\nName=X\nDBusActivatable=true\n{hidden}\n"),
                        &Reading::default()
                    ),
                    None
                );
            }
            let none = Reading::default();
            assert_eq!(docked("x", "[Desktop Entry]\nName=X\n", &none), None);
            assert_eq!(
                docked("x", "[Desktop Entry]\nDBusActivatable=true\n", &none),
                None
            );
        }

        /// Verifies: M22.751. Technique: equivalence partitioning. Oracle:
        /// specification (the Desktop Entry Specification's localised keys
        /// and `OnlyShowIn`, `NotShowIn`).
        ///
        /// A German session's dock holds Files by its German name, as GIO
        /// gives it, the most particular locale first; an entry shown only
        /// in another desktop, or not in this one, is not in its dock.
        #[test]
        fn a_session_s_dock_holds_its_apps_by_the_names_of_its_language() {
            let reading =
                Reading::of(b"HOME=/home/ada\0LANG=de_DE.UTF-8\0XDG_CURRENT_DESKTOP=atomos\0");
            assert_eq!(reading.locale, "de_DE.UTF-8".parse().ok());
            assert_eq!(reading.desktops, ["atomos"]);
            let entry = "[Desktop Entry]\nName=Files\nName[de]=Dateien\nName[de_AT]=Ordner\n\
                         DBusActivatable=true\n";
            assert_eq!(
                docked("de.ts13.atomos.Files", entry, &reading),
                Some(app("de.ts13.atomos.Files", "Dateien"))
            );
            let austrian = Reading::of(b"LANG=de_AT.UTF-8\0LC_MESSAGES=de_AT@euro\0");
            assert_eq!(austrian.locale, "de_AT@euro".parse().ok());
            assert_eq!(
                docked("de.ts13.atomos.Files", entry, &austrian),
                Some(app("de.ts13.atomos.Files", "Ordner"))
            );
            assert_eq!(Reading::of(b"LANG=C.UTF-8\0").locale, None);
            for (shown, docked_here) in [
                ("OnlyShowIn=GNOME;", false),
                ("OnlyShowIn=GNOME;atomos;", true),
                ("NotShowIn=atomos;", false),
                ("NotShowIn=KDE;", true),
            ] {
                let entry = format!("[Desktop Entry]\nName=X\nDBusActivatable=true\n{shown}\n");
                assert_eq!(
                    docked("x", &entry, &reading).is_some(),
                    docked_here,
                    "{shown}"
                );
            }
        }

        /// Verifies: M22.738, M22.758. Technique: boundary-value analysis.
        /// Oracle: specification (the shell's style: icons of 64, items 80
        /// pixels wide in a centred row, the tiles' middles 65 above the
        /// bottom; smaller icons where 16 % of the overview, or the width,
        /// does not hold them).
        #[test]
        fn an_item_s_centre_follows_the_dock_s_order_of_names() {
            let ten: Vec<Docked> = (0..10)
                .map(|index| app(&format!("app{index}"), &format!("Name {index}")))
                .collect();
            assert_eq!(dock_place(&ten, "app0", &screen()), Ok((280, 735)));
            assert_eq!(dock_place(&ten, "app9", &screen()), Ok((1000, 735)));
            // By the names folded, whatever the entries' order.
            let files = [
                app(App::Weather.identifier(), "Weather"),
                app(App::Files.identifier(), "files"),
            ];
            assert_eq!(
                dock_place(&files, App::Files.identifier(), &screen()),
                Ok((600, 735))
            );
            assert_eq!(
                dock_place(&files, "absent", &screen()),
                Err(Unplaced::Absent("absent".to_owned()))
            );
            // The share of the overview: 16 % of 669 rounds to 107, a row of
            // icons of 64 with the 43 beside them; of 668, to 107 still; of
            // 665, to 106.
            let sized = |width: u32, height: u32| Screen {
                width,
                height,
                ..screen()
            };
            assert!(dock_place(&ten, "app0", &sized(1280, 701)).is_ok());
            assert_eq!(
                dock_place(&ten, "app0", &sized(1280, 697)),
                Err(Unplaced::Shrunk {
                    width: 1280,
                    height: 697,
                    count: 10
                })
            );
            // The width: ten items of 80 and the dock's padding of 10 at
            // each side.
            assert!(dock_place(&ten, "app0", &sized(820, 800)).is_ok());
            assert!(matches!(
                dock_place(&ten, "app0", &sized(819, 800)),
                Err(Unplaced::Shrunk { .. })
            ));
        }
    }

    /// Verifies: M22.738. Technique: equivalence partitioning. Oracle:
    /// specification.
    #[test]
    fn an_app_is_named_by_its_word_and_found_by_its_identifier() {
        assert_eq!("files".parse(), Ok(App::Files));
        assert_eq!("weather".parse(), Ok(App::Weather));
        assert_eq!(
            "clocks".parse::<App>().map_err(|error| error.to_string()),
            Err("--app takes one of files, weather, and was given \"clocks\"".to_owned())
        );
        assert_eq!(App::Files.identifier(), "de.ts13.atomos.Files");
        assert_eq!(App::Weather.identifier(), "de.ts13.atomos.Weather");
        assert_eq!(App::Weather.keys().len(), "weather".len());
    }

    /// Verifies: M22.751. Technique: equivalence partitioning. Oracle:
    /// specification.
    ///
    /// The session's reading is its compositor's environment, as the one
    /// reader of a process's variables has it; a compositor whose
    /// environment cannot be read reads as C.
    #[test]
    fn a_session_reads_by_its_compositor_s_environment_or_as_c() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/proc/314")).expect("laid out");
        std::fs::write(
            machine.path("/proc/314/environ"),
            b"LANG=de_DE.UTF-8\0XDG_CURRENT_DESKTOP=atomos\0",
        )
        .expect("written");
        let read = reading_of(&machine, 314);
        assert_eq!(read.locale, "de_DE.UTF-8".parse().ok());
        assert_eq!(read.desktops, ["atomos"]);
        assert_eq!(reading_of(&machine, 315), Reading::default());
    }
}

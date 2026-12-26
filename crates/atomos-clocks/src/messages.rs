// SPDX-License-Identifier: GPL-3.0-or-later

//! Every message the program's own code shows, untranslated, as GNOME
//! Clocks 51.0 wrote it (`src/*.vala`, `data/ui/shortcuts-dialog.ui`) or as
//! the port adds it, and the one way a message is translated: looked up in
//! the program's domain, then filled.
//!
//! A message is the desktop's one [`Message`] (CONTRIBUTING §5d rule 28):
//! its context, its identifier and its plural form, so that the program's
//! messages, the engine's and the kit's are looked up, listed and held to
//! the translation template alike. The
//! messages of the interface definitions are in `data/ui/`, and the
//! engine's in its own listing ([`atomos_clocks_model::text::messages`]).
//!
//! A place's name is not a message of this domain: libgweather's catalogue
//! translates it ([`place_name`], decision 0108).

use atomos_clocks_interface::messages as service;
use atomos_clocks_model::text::Text;
use atomos_desktop_kit::translation;
use atomos_gettext::Message;
use atomos_places::Name;

/// The program's translation domain.
pub const DOMAIN: &str = "atomos-clocks";

/// The context of the shortcuts dialog's titles, as upstream gives them.
const SHORTCUTS: &str = "shortcut window";

/// The program's name.
pub const CLOCKS: Message = Message::new("Clocks");
/// The program's sentence, its desktop entry's comment.
pub const SUMMARY: Message =
    Message::new("Clocks for world times, plus alarms, stopwatch and a timer");
/// The primary menu's item that shows the about dialog.
pub const ABOUT: Message = Message::new("_About Clocks");

/// The option `--version`.
pub const OPTION_VERSION: Message = Message::new("Print version information and exit");

/// The world face's "+" button: its tooltip and its accessible name.
pub const ADD_WORLD_CLOCK: Message = Message::new("Add World Clock");
/// The title of the alarm setup that adds an alarm, and the alarm face's
/// "+" button: upstream's words, which its catalogues translate (R9.5).
pub const NEW_ALARM: Message = Message::new("New Alarm");
/// The title of the dialog that adds a timer, and the timer face's "+"
/// button.
pub const NEW_TIMER: Message = Message::new("New Timer");
/// The title of the dialog that names and colours a timer.
pub const EDIT_TIMER: Message = Message::new("Edit Timer");
/// The title of a timer without a name.
pub const TIMER: Message = Message::new("Timer");
/// The title of the alarm setup that edits an alarm.
pub const EDIT_ALARM: Message = Message::new("Edit Alarm");
/// The alarm setup's confirmation where it edits an alarm.
pub const DONE: Message = Message::new("_Done");

/// The toast after an alarm is set, `%s` the time until it rings.
pub const ALARM_SET: Message = Message::new("Alarm set for %s from now");

/// The toast of a change of the alarms or timers the alarm service did
/// not make: it refused it, or could not be reached.
pub const NOT_CHANGED: Message = Message::new("Alarms and timers could not be changed");

/// The toast of the sound chooser where the sound chosen could not be
/// played as a preview.
pub const SOUND_NOT_PLAYED: Message = Message::new("The sound could not be played");

/// The stopwatch's start button while it runs.
pub const PAUSE: Message = Message::new("_Pause");
/// The stopwatch's second button while it runs.
pub const LAP: Message = Message::new("_Lap");
/// The stopwatch's start button while it is paused.
pub const RESUME: Message = Message::new("R_esume");
/// The stopwatch's start button while it is reset.
pub const START: Message = Message::new("St_art");
/// The stopwatch's second button while it is paused.
pub const CLEAR: Message = Message::new("_Clear");

/// The title of the dialog that adds a stopwatch, and the stopwatch face's
/// "+" button.
pub const NEW_STOPWATCH: Message = Message::new("New Stopwatch");
/// The title of the dialog that names and colours a stopwatch.
pub const EDIT_STOPWATCH: Message = Message::new("Edit Stopwatch");
/// The title of a stopwatch without a name.
pub const STOPWATCH: Message = Message::new("Stopwatch");
/// How many laps a stopwatch took, as its row says.
pub const LAPS: Message = Message::counted("%s lap", "%s laps");
/// The mark of a stopwatch's fastest lap.
pub const FASTEST: Message = Message::new("Fastest");
/// The mark of a stopwatch's slowest lap.
pub const SLOWEST: Message = Message::new("Slowest");
/// The toast's button that brings what was deleted back.
pub const UNDO: Message = Message::new("_Undo");
/// The toast after world clocks are deleted.
pub const WORLD_CLOCKS_DELETED: Message =
    Message::counted("%s world clock deleted", "%s world clocks deleted");
/// The toast after alarms are deleted.
pub const ALARMS_DELETED: Message = Message::counted("%s alarm deleted", "%s alarms deleted");
/// The toast after stopwatches are deleted.
pub const STOPWATCHES_DELETED: Message =
    Message::counted("%s stopwatch deleted", "%s stopwatches deleted");
/// The toast after timers are deleted.
pub const TIMERS_DELETED: Message = Message::counted("%s timer deleted", "%s timers deleted");
/// The title of the header while items are selected: how many.
pub const SELECTED: Message = Message::counted("%s Selected", "%s Selected");
/// The context of the label colours' names.
const COLOUR: &str = "label colour";
/// A label without a colour.
pub const NO_COLOUR: Message = Message::in_context(COLOUR, "None");
/// libadwaita's accent colours, by their names (decision 0267).
pub const BLUE: Message = Message::in_context(COLOUR, "Blue");
/// Teal.
pub const TEAL: Message = Message::in_context(COLOUR, "Teal");
/// Green.
pub const GREEN: Message = Message::in_context(COLOUR, "Green");
/// Yellow.
pub const YELLOW: Message = Message::in_context(COLOUR, "Yellow");
/// Orange.
pub const ORANGE: Message = Message::in_context(COLOUR, "Orange");
/// Red.
pub const RED: Message = Message::in_context(COLOUR, "Red");
/// Pink.
pub const PINK: Message = Message::in_context(COLOUR, "Pink");
/// Purple.
pub const PURPLE: Message = Message::in_context(COLOUR, "Purple");
/// Slate.
pub const SLATE: Message = Message::in_context(COLOUR, "Slate");
/// The toast after the laps are copied.
pub const LAPS_COPIED: Message = Message::new("Laps copied");
/// The title of the dialog that exports the laps.
pub const EXPORT_LAPS: Message = Message::new("Export Laps");
/// The toast where the laps could not be written to the file chosen.
pub const LAPS_NOT_WRITTEN: Message = Message::new("The laps could not be written");

/// The shortcuts dialog's first section.
pub const SECTION_GENERAL: Message = Message::in_context(SHORTCUTS, "General");
/// The help's shortcut.
pub const SHORTCUT_HELP: Message = Message::in_context(SHORTCUTS, "Show Help");
/// The main menu's shortcut.
pub const SHORTCUT_MENU: Message = Message::in_context(SHORTCUTS, "Open Menu");
/// The shortcuts dialog's own shortcut.
pub const SHORTCUT_SHORTCUTS: Message = Message::in_context(SHORTCUTS, "Keyboard Shortcuts");
/// Closing the window's shortcut (new in the port: upstream's dialog did
/// not list it).
pub const SHORTCUT_CLOSE: Message = Message::in_context(SHORTCUTS, "Close Window");
/// Quitting's shortcut.
pub const SHORTCUT_QUIT: Message = Message::in_context(SHORTCUTS, "Quit");
/// The next section's shortcut.
pub const SHORTCUT_NEXT: Message = Message::in_context(SHORTCUTS, "Go to the Next Section");
/// The previous section's shortcut.
pub const SHORTCUT_PREVIOUS: Message = Message::in_context(SHORTCUTS, "Go to the Previous Section");
/// The world section's shortcut.
pub const SHORTCUT_WORLD: Message = Message::in_context(SHORTCUTS, "Go to the World Section");
/// The alarms section's shortcut.
pub const SHORTCUT_ALARMS: Message = Message::in_context(SHORTCUTS, "Go to the Alarms Section");
/// The stopwatch section's shortcut.
pub const SHORTCUT_STOPWATCH: Message =
    Message::in_context(SHORTCUTS, "Go to the Stopwatch Section");
/// The timer section's shortcut.
pub const SHORTCUT_TIMER: Message = Message::in_context(SHORTCUTS, "Go to the Timer Section");
/// Selecting every item of the face shown (decision 0267).
pub const SHORTCUT_SELECT_ALL: Message = Message::in_context(SHORTCUTS, "Select All");
/// Deleting the items selected.
pub const SHORTCUT_DELETE_SELECTED: Message =
    Message::in_context(SHORTCUTS, "Delete the Selected Items");
/// The world clocks' section.
pub const SECTION_WORLD: Message = Message::in_context(SHORTCUTS, "World Clocks");
/// Adding a world clock.
pub const SHORTCUT_ADD_CLOCK: Message = Message::in_context(SHORTCUTS, "Add a World Clock");
/// The alarms' section.
pub const SECTION_ALARM: Message = Message::in_context(SHORTCUTS, "Alarm");
/// Adding an alarm.
pub const SHORTCUT_ADD_ALARM: Message = Message::in_context(SHORTCUTS, "Add an Alarm");
/// The stopwatch's section.
pub const SECTION_STOPWATCH: Message = Message::in_context(SHORTCUTS, "Stopwatch");
/// Escape on a stopwatch's page: it stops a running stopwatch and clears
/// a stopped one. Upstream listed it as "Pause All" (F27); on the list of
/// stopwatches Escape does pause them all ([`SHORTCUT_TIMER_ESCAPE`]'s
/// title).
pub const SHORTCUT_STOPWATCH_ESCAPE: Message = Message::in_context(SHORTCUTS, "Reset");
/// Adding a stopwatch.
pub const SHORTCUT_NEW_STOPWATCH: Message = Message::in_context(SHORTCUTS, "New Stopwatch");
/// The timers' section.
pub const SECTION_TIMER: Message = Message::in_context(SHORTCUTS, "Timer");
/// The timers' Escape: it pauses every running timer. Upstream listed it as
/// "Reset" (F27).
pub const SHORTCUT_TIMER_ESCAPE: Message = Message::in_context(SHORTCUTS, "Pause All");
/// Starting a new timer.
pub const SHORTCUT_NEW_TIMER: Message = Message::in_context(SHORTCUTS, "New Timer");

/// The desktop entry's search keywords, which the shell's search sets
/// aside from a place's name (decision 0262; [`crate::search_provider`]).
pub const KEYWORDS: Message = Message::new("time;timer;alarm;world clock;stopwatch;time zone;");
/// The word that joins a time to its place in a search, "time in Berlin":
/// the port's.
pub const SEARCH_IN: Message = Message::in_context("search", "in");

/// Every message of the program's own code, in the order the template
/// lists them.
#[must_use]
pub fn all() -> Vec<Message> {
    vec![
        CLOCKS,
        SUMMARY,
        ABOUT,
        OPTION_VERSION,
        ADD_WORLD_CLOCK,
        NEW_ALARM,
        NEW_TIMER,
        EDIT_TIMER,
        TIMER,
        EDIT_ALARM,
        DONE,
        // The alarm service's notifications' messages, whose domain is this
        // program's (decision 0138).
        service::ALARM,
        service::STOP,
        service::SNOOZE,
        ALARM_SET,
        service::TIME_IS_UP,
        service::TIMER_FINISHED,
        NOT_CHANGED,
        SOUND_NOT_PLAYED,
        PAUSE,
        LAP,
        RESUME,
        START,
        CLEAR,
        NEW_STOPWATCH,
        EDIT_STOPWATCH,
        STOPWATCH,
        LAPS,
        FASTEST,
        SLOWEST,
        UNDO,
        WORLD_CLOCKS_DELETED,
        ALARMS_DELETED,
        STOPWATCHES_DELETED,
        TIMERS_DELETED,
        SELECTED,
        NO_COLOUR,
        BLUE,
        TEAL,
        GREEN,
        YELLOW,
        ORANGE,
        RED,
        PINK,
        PURPLE,
        SLATE,
        LAPS_COPIED,
        EXPORT_LAPS,
        LAPS_NOT_WRITTEN,
        SECTION_GENERAL,
        SHORTCUT_HELP,
        SHORTCUT_MENU,
        SHORTCUT_SHORTCUTS,
        SHORTCUT_CLOSE,
        SHORTCUT_QUIT,
        SHORTCUT_NEXT,
        SHORTCUT_PREVIOUS,
        SHORTCUT_WORLD,
        SHORTCUT_ALARMS,
        SHORTCUT_STOPWATCH,
        SHORTCUT_TIMER,
        SHORTCUT_SELECT_ALL,
        SHORTCUT_DELETE_SELECTED,
        SECTION_WORLD,
        SHORTCUT_ADD_CLOCK,
        SECTION_ALARM,
        SHORTCUT_ADD_ALARM,
        SECTION_STOPWATCH,
        SHORTCUT_STOPWATCH_ESCAPE,
        SHORTCUT_NEW_STOPWATCH,
        SECTION_TIMER,
        SHORTCUT_TIMER_ESCAPE,
        SHORTCUT_NEW_TIMER,
        KEYWORDS,
        SEARCH_IN,
    ]
}

/// What a message stands for, said to its translator in the template, for
/// the program's messages upstream commented.
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    match message {
        ADD_WORLD_CLOCK => Some("Translators: Tooltip for the + button"),
        LAPS => Some("Translators: %s is how many laps a stopwatch took, such as 3."),
        WORLD_CLOCKS_DELETED | ALARMS_DELETED | STOPWATCHES_DELETED | TIMERS_DELETED => {
            Some("Translators: %s is how many were deleted, such as 3.")
        }
        SELECTED => Some("Translators: %s is how many items are selected, such as 3."),
        SEARCH_IN => Some(
            "Translators: the word that joins a time to its place in a search of the desktop, as in \"time in Berlin\"; one word, no spaces.",
        ),
        ALARM_SET => {
            Some("Translators: %s is how long until the alarm rings, such as 7 hours, 30 minutes.")
        }
        _ => None,
    }
}

/// A message without values, in the user's language.
#[must_use]
pub fn translated(message: Message) -> String {
    text(&Text::of(message))
}

/// A text in the user's language: each message looked up in the program's
/// domain -- by its context, or by its count where it is a plural -- and
/// its values filled in after their own lookup.
#[must_use]
pub fn text(text: &Text) -> String {
    text.translated(&lookup)
}

/// A message's translation in the program's domain, the form of `count`
/// where it is a plural.
fn lookup(message: &Message, count: Option<u64>) -> String {
    match count {
        Some(count) => translation::counted(DOMAIN, message, count),
        None => translation::message(DOMAIN, message),
    }
}

/// A place's name as its world clock names it, in the shell's date menu
/// and its search too: the city, and its state where it has one, in the
/// user's language.
#[must_use]
pub fn place_title(place: &atomos_places::Place) -> String {
    let name = place_name(&place.name);
    match place.state.as_ref().map(place_name) {
        Some(state) => format!("{name}, {state}"),
        None => name,
    }
}

/// A place's name in the user's language, from libgweather's own catalogue
/// by the context and identifier libgweather looks it up with; English
/// where the catalogue is not installed or does not translate it.
#[must_use]
pub fn place_name(name: &Name) -> String {
    match name.context {
        Some(context) => translation::in_context(atomos_places::DOMAIN, context, name.english),
        None => translation::text(atomos_places::DOMAIN, name.english),
    }
}

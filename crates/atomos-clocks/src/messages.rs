// SPDX-License-Identifier: GPL-3.0-or-later

//! Every message the program's own code shows, untranslated, as GNOME
//! Clocks 51.0 wrote it (`src/*.vala`, `data/ui/shortcuts-dialog.ui`) or as
//! the port adds it, and the one way a message is translated: looked up in
//! the program's domain, then filled.
//!
//! A message is the engine's [`Message`]: its context, its identifier and
//! its plural form, so that the program's messages and the engine's are
//! looked up, listed and held to the translation template alike. The
//! messages of the interface definitions are in `data/ui/`, and the
//! engine's in its own listing ([`atomos_clocks_model::text::messages`]).
//!
//! A place's name is not a message of this domain: libgweather's catalogue
//! translates it ([`place_name`], decision 0121).

use atomos_clocks_model::locations::{self, Name};
use atomos_clocks_model::text::{Message, Text};
use atomos_desktop_kit::translation;

/// The program's translation domain.
pub const DOMAIN: &str = "atomos-clocks";

/// The context of the shortcuts dialog's titles, as upstream gives them.
const SHORTCUTS: &str = "shortcut window";

/// The program's name.
pub const CLOCKS: Message = Message::new("Clocks");
/// The program's sentence, its desktop entry's comment.
pub const SUMMARY: Message =
    Message::new("Clocks for world times, plus alarms, stopwatch and a timer");

/// The option `--version`.
pub const OPTION_VERSION: Message = Message::new("Print version information and exit");

/// The world face's "new" button: its tooltip and its accessible name.
pub const ADD_LOCATION: Message = Message::new("Add Location");
/// The alarm face's "new" button, and the title of the alarm setup.
pub const NEW_ALARM: Message = Message::new("New Alarm");
/// The timer face's "new" button.
pub const NEW_TIMER: Message = Message::new("New Timer");
/// The title of the alarm setup that edits an alarm.
pub const EDIT_ALARM: Message = Message::new("Edit Alarm");
/// The alarm setup's confirmation where it edits an alarm.
pub const DONE: Message = Message::new("_Done");

/// The title of a ringing alarm's notification and of the ringing page.
pub const ALARM: Message = Message::new("Alarm");
/// The notification's button that stops a ringing alarm.
pub const STOP: Message = Message::new("Stop");
/// The notification's button that snoozes a ringing alarm.
pub const SNOOZE: Message = Message::new("Snooze");
/// The toast after an alarm is set, `%s` the time until it rings.
pub const ALARM_SET: Message = Message::new("Alarm set for %s from now");

/// The title of the notification of a timer that ended.
pub const TIME_IS_UP: Message = Message::new("Time is up!");
/// The body of the notification of a timer that ended.
pub const TIMER_FINISHED: Message = Message::new("Timer countdown finished");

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

/// The toast where the manual could not be opened (new in the port:
/// upstream warned only on its standard error).
pub const MANUAL_UNOPENED: Message = Message::new("The manual could not be opened");

/// The shortcuts dialog's first section.
pub const SECTION_GENERAL: Message = Message::in_context(SHORTCUTS, "General");
/// The help's shortcut.
pub const SHORTCUT_HELP: Message = Message::in_context(SHORTCUTS, "Show Help");
/// The main menu's shortcut.
pub const SHORTCUT_MENU: Message = Message::in_context(SHORTCUTS, "Open Menu");
/// The shortcuts dialog's own shortcut.
pub const SHORTCUT_SHORTCUTS: Message = Message::in_context(SHORTCUTS, "Keyboard Shortcuts");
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
/// The stopwatch's Escape: it stops a running stopwatch and clears a
/// stopped one. Upstream listed it as "Pause All" (F27).
pub const SHORTCUT_STOPWATCH_ESCAPE: Message = Message::in_context(SHORTCUTS, "Reset");
/// The timers' section.
pub const SECTION_TIMER: Message = Message::in_context(SHORTCUTS, "Timer");
/// The timers' Escape: it pauses every running timer. Upstream listed it as
/// "Reset" (F27).
pub const SHORTCUT_TIMER_ESCAPE: Message = Message::in_context(SHORTCUTS, "Pause All");
/// Starting a new timer.
pub const SHORTCUT_NEW_TIMER: Message = Message::in_context(SHORTCUTS, "New Timer");

/// Every message of the program's own code, in the order the template
/// lists them.
#[must_use]
pub fn all() -> Vec<Message> {
    vec![
        CLOCKS,
        SUMMARY,
        OPTION_VERSION,
        ADD_LOCATION,
        NEW_ALARM,
        NEW_TIMER,
        EDIT_ALARM,
        DONE,
        ALARM,
        STOP,
        SNOOZE,
        ALARM_SET,
        TIME_IS_UP,
        TIMER_FINISHED,
        PAUSE,
        LAP,
        RESUME,
        START,
        CLEAR,
        MANUAL_UNOPENED,
        SECTION_GENERAL,
        SHORTCUT_HELP,
        SHORTCUT_MENU,
        SHORTCUT_SHORTCUTS,
        SHORTCUT_QUIT,
        SHORTCUT_NEXT,
        SHORTCUT_PREVIOUS,
        SHORTCUT_WORLD,
        SHORTCUT_ALARMS,
        SHORTCUT_STOPWATCH,
        SHORTCUT_TIMER,
        SECTION_WORLD,
        SHORTCUT_ADD_CLOCK,
        SECTION_ALARM,
        SHORTCUT_ADD_ALARM,
        SECTION_STOPWATCH,
        SHORTCUT_STOPWATCH_ESCAPE,
        SECTION_TIMER,
        SHORTCUT_TIMER_ESCAPE,
        SHORTCUT_NEW_TIMER,
    ]
}

/// What a message stands for, said to its translator in the template, for
/// the program's messages upstream commented.
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    match message {
        ADD_LOCATION | NEW_ALARM => Some("Translators: Tooltip for the + button"),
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
    match (message.context, message.plural) {
        (Some(context), _) => translation::in_context(DOMAIN, context, message.identifier),
        (None, Some(plural)) => {
            translation::plural(DOMAIN, message.identifier, plural, count.unwrap_or(1))
        }
        (None, None) => translation::text(DOMAIN, message.identifier),
    }
}

/// A place's name in the user's language, from libgweather's own catalogue
/// by the context and identifier libgweather looks it up with; English
/// where the catalogue is not installed or does not translate it.
#[must_use]
pub fn place_name(name: &Name) -> String {
    match name.context {
        Some(context) => translation::in_context(locations::DOMAIN, context, name.english),
        None => translation::text(locations::DOMAIN, name.english),
    }
}

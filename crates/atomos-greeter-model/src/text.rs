// SPDX-License-Identifier: GPL-3.0-or-later

//! What the greeter says to a person: every message untranslated, as
//! gnome-shell 48.7 writes it (`js/gdm/loginDialog.js`, `authPrompt.js`,
//! `util.js`, `js/ui/shellEntry.js`, the top bar's `js/ui/status/`), so that
//! its translations apply unchanged; the clock's format as gnome-desktop
//! 44.1 writes it; or as the port adds it.
//!
//! The model translates nothing. A message is the desktop's one message
//! type, [`atomos_gettext::Message`] (CONTRIBUTING §5d rule 28): the
//! `msgid` upstream hands `gettext(3)`, byte for byte, the curly
//! apostrophe and the ellipsis included. [`messages`] lists every message,
//! which the program's tests hold against the translation template.

use atomos_gettext::Message;

/// The button below the list of people that asks for an account by name.
pub const NOT_LISTED: Message = Message::new("Not listed?");

/// The entry's hint where the greeter asks for an account by name.
pub(crate) const USERNAME: Message = Message::new("Username");

/// The entry's hint where PAM asks `Password:`, PAM's own word replaced so
/// that it is translated.
pub const PASSWORD: Message = Message::new("Password");

/// The accessible name of the button that goes back to the list
/// (`authPrompt.js`'s cancel button).
pub const CANCEL: Message = Message::new("Cancel");

/// What the greeter says where the login daemon failed closed, or cannot
/// be reached at all (`util.js`, a verifier that could not start).
pub(crate) const AUTHENTICATION_ERROR: Message = Message::new("Authentication error");

/// What the greeter says where an authentication failed and PAM's modules
/// said nothing of why: GDM's worker's words.
pub const FAILED: Message = Message::new("Sorry, that didn\u{2019}t work. Please try again.");

/// The login screen's window, as gnome-shell names it to Ctrl+Alt+Tab and
/// a screen reader.
pub const LOGIN_WINDOW: Message = Message::new("Login Window");

/// The power menu's item that asks to power the machine off: without
/// upstream's ellipsis, as every command's label (the desktop's rulebook,
/// R23.6).
pub const POWER_OFF_ITEM: Message = Message::new("Power Off");

/// The power menu's item that asks to restart the machine.
pub const RESTART_ITEM: Message = Message::new("Restart");

/// The confirmation's title before the machine is powered off.
pub const POWER_OFF_TITLE: Message = Message::in_context("title", "Power Off");

/// The confirmation's title before the machine is restarted.
pub const RESTART_TITLE: Message = Message::in_context("title", "Restart");

/// The confirmation's button that powers the machine off.
pub const POWER_OFF_BUTTON: Message = Message::in_context("button", "Power Off");

/// The confirmation's button that restarts the machine.
pub const RESTART_BUTTON: Message = Message::in_context("button", "Restart");

/// The top bar's power menu, named for a screen reader: "Power Menu", for
/// the menu holds Restart beside Power Off (the coordinator's addendum of
/// 2026-12-28 and ruling D-20261231-1832, in place of gnome-shell's "Power
/// Off Menu", `js/ui/status/system.js`'s indicator); new in the port, its
/// languages English until the translation lane fills them.
pub const POWER_MENU: Message = Message::new("Power Menu");

/// The top bar's clock: gnome-desktop's format of the date and the time in
/// 24-hour mode, the greeter showing gnome-desktop's defaults (the date,
/// no weekday, no seconds); an underscore separates the date from the
/// time.
pub const CLOCK: Message = Message::new("%b %-e_%R");

/// What the greeter says while an account waits after failures, the time
/// left in place of `%s` as minutes and seconds. New in the port: GDM
/// leaves a wait to the words of `pam_faillock`.
pub const WAITING: Message = Message::new("Too many failed attempts. Try again in %s.");

/// What the greeter says where logind refused to power the machine off
/// that the person confirmed (the coordinator's addendum of 2026-12-28;
/// 04-sessionends Do 3: a refused end is said where it was asked). New in
/// the port: gnome-shell says nothing.
pub const POWER_OFF_REFUSED: Message = Message::new("The computer could not be powered off.");

/// What the greeter says where logind refused to restart the machine, as
/// [`POWER_OFF_REFUSED`]. New in the port.
pub const RESTART_REFUSED: Message = Message::new("The computer could not be restarted.");

/// What the greeter says where systemd did not start the person's session.
/// New in the port: GDM's worker starts the session itself.
pub(crate) const SESSION_FAILED: Message = Message::new("The session could not be started.");

/// What the list of people says where the machine's automatic login
/// failed for good: where the machine opens its person's session as it
/// starts, the login screen is started only then (the coordinator's note
/// of 2027-01-01 08:3x: a person at the seat can sign in, and is told in
/// one plain sentence). New in the port, its languages English until the
/// translation lane fills them: GDM says nothing.
pub const AUTOMATIC_LOGIN_FAILED: Message = Message::new("The automatic login failed.");

/// Every message the model and the program can show.
#[must_use]
pub fn messages() -> Vec<Message> {
    vec![
        NOT_LISTED,
        USERNAME,
        PASSWORD,
        CANCEL,
        AUTHENTICATION_ERROR,
        FAILED,
        LOGIN_WINDOW,
        POWER_OFF_ITEM,
        RESTART_ITEM,
        POWER_OFF_TITLE,
        RESTART_TITLE,
        POWER_OFF_BUTTON,
        RESTART_BUTTON,
        POWER_MENU,
        CLOCK,
        WAITING,
        SESSION_FAILED,
        POWER_OFF_REFUSED,
        RESTART_REFUSED,
        AUTOMATIC_LOGIN_FAILED,
    ]
}

/// What a message's translator is told, for the messages upstream tells
/// them of.
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    if message == NOT_LISTED {
        Some(
            "translators: this message is shown below the user list on the login screen. It \
             can be activated to reveal an entry for manually entering the username.",
        )
    } else if message == FAILED {
        Some(
            "Translators: \"that didn't work\" refers to the fact that the requested \
             authentication was not gained; this can happen because of an authentication error \
             (like invalid password), for instance.",
        )
    } else if message == CLOCK {
        Some(
            "Translators: This is the time format with full date used in 24-hour mode. Please \
             keep the underscore to separate the date from the time.",
        )
    } else if message == WAITING {
        Some("The time left, as minutes and seconds: 4:05.")
    } else {
        None
    }
}

/// The time left of a wait, as the message [`WAITING`] shows it: minutes,
/// a colon and two digits of seconds, `4:05`.
#[must_use]
pub fn time_left(seconds: u64) -> String {
    format!("{}:{:02}", seconds / 60, seconds % 60)
}

#[cfg(test)]
mod tests {
    use super::{
        CLOCK, FAILED, NOT_LISTED, PASSWORD, POWER_OFF_BUTTON, POWER_OFF_TITLE, WAITING, messages,
        note, time_left,
    };

    #[test]
    fn a_title_and_a_button_of_one_word_are_two_messages_by_their_context() {
        assert_eq!(POWER_OFF_TITLE.identifier, POWER_OFF_BUTTON.identifier);
        assert_ne!(POWER_OFF_TITLE, POWER_OFF_BUTTON);
    }

    #[test]
    fn upstream_s_notes_go_with_their_messages_and_with_no_other() {
        assert!(note(NOT_LISTED).is_some_and(|note| note.contains("user list")));
        assert!(note(FAILED).is_some_and(|note| note.starts_with("Translators:")));
        assert!(note(CLOCK).is_some_and(|note| note.contains("24-hour")));
        assert!(note(WAITING).is_some_and(|note| note.contains("4:05")));
        assert_eq!(note(PASSWORD), None);
    }

    /// A catalogue's note is a line: one with a line break would be
    /// written as a line the catalogue's reader refuses.
    #[test]
    fn every_note_is_one_line() {
        for message in messages() {
            assert!(
                note(message).is_none_or(|note| !note.contains('\n')),
                "{message:?}"
            );
        }
    }

    /// Boundaries of the clock's two fields: no seconds, a minute, the
    /// last second of an hour, an hour.
    #[test]
    fn the_time_left_is_minutes_and_two_digits_of_seconds() {
        assert_eq!(time_left(0), "0:00");
        assert_eq!(time_left(9), "0:09");
        assert_eq!(time_left(60), "1:00");
        assert_eq!(time_left(3599), "59:59");
        assert_eq!(time_left(3600), "60:00");
    }
}

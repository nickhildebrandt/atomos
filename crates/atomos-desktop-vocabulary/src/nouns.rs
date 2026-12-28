// SPDX-License-Identifier: Apache-2.0

//! The object nouns more than one program of the desktop names a thing by:
//! one noun for one thing, the same in the shell's system menu, in
//! Settings and in the manual. Each is a message in title case, as a
//! heading, a row's title or a button's name writes it; a noun that breaks
//! it is a program that does not compile. A noun is here once a program
//! says it: the devices' nouns ("Output Device", "Input Device", "Volume",
//! "Battery") come with the brief that names them in the shell and in
//! Settings alike (05-soundnames).

use atomos_gettext::Message;

use crate::case::is_title_case;

/// What a refused noun's constructor says, when the program is compiled.
const REFUSED: &str = "an object noun is written in title case (the desktop's rulebook, R23.6)";

/// The noun `text`, a message without context.
///
/// # Panics
///
/// Where `text` is not in title case: in a constant, when the program is
/// compiled.
#[must_use]
pub const fn noun(text: &'static str) -> Message {
    noun_in(None, text)
}

/// The noun `text`, in `context` where it has one: a word that names
/// something else elsewhere.
///
/// # Panics
///
/// Where `text` is not in title case: in a constant, when the program is
/// compiled.
#[must_use]
pub const fn noun_in(context: Option<&'static str>, text: &'static str) -> Message {
    assert!(is_title_case(text), "{}", REFUSED);
    Message {
        context,
        identifier: text,
        plural: None,
    }
}

/// The shell's menu at the top bar's end, of the machine's settings and its
/// session's acts: gnome-shell's accessible name of it, in gnome-shell's
/// context, which GNOME's help calls "the system menu" -- the one name of
/// its accessible name, the manual and the reason it keeps the machine
/// awake with (clarity round 14), never "the quick settings", the name of
/// its grid of toggles alone.
pub const SYSTEM: Message = noun_in(Some("System menu in the top bar"), "System");

/// The row of apps at the overview's bottom (the desktop's rulebook's
/// word, never "Dash").
pub const DOCK: Message = noun("Dock");

/// Every noun of the catalogue, in the order above.
pub const ALL: [Message; 2] = [SYSTEM, DOCK];

#[cfg(test)]
mod tests {
    use atomos_gettext::Message;

    use super::{ALL, DOCK, REFUSED, SYSTEM, noun};

    #[test]
    fn a_noun_is_its_message() {
        assert_eq!(noun("Output Device"), Message::new("Output Device"));
        assert_eq!(DOCK, Message::new("Dock"));
        assert_eq!(
            SYSTEM,
            Message::in_context("System menu in the top bar", "System")
        );
        assert_eq!(ALL, [SYSTEM, DOCK]);
    }

    #[test]
    fn a_noun_in_sentence_case_is_refused_with_the_rule() {
        let refused = std::panic::catch_unwind(|| noun("Output device"));
        let said = refused
            .err()
            .and_then(|payload| payload.downcast_ref::<String>().cloned());
        assert_eq!(said.as_deref(), Some(REFUSED));
    }
}

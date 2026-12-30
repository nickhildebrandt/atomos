// SPDX-License-Identifier: Apache-2.0

//! How atomos writes a time for a person to read: one writer of each kind,
//! toolkit-free, which the desktop's apps, its shell, its lock and its
//! greeter call as the command line does (roadmap M22.352, continuing
//! decision 0331).
//!
//! - **The time of day** ([`clock`]): the desktop's sixteen clock formats,
//!   gnome-desktop's, chosen by the four settings of
//!   `org.gnome.desktop.interface`, the person's 12- or 24-hour choice
//!   among them (R23.10), each colon written as the ratio sign. The Clocks'
//!   faces, the top bar and every list that shows a time of day write it
//!   here, so that 13:01 is "1:01 PM", its colon the ratio sign,
//!   everywhere in `en_US`.
//! - **Dates and ages** ([`age`]): a moment relative to now -- its time of
//!   day today, "Yesterday", its weekday within the week, then its date,
//!   with the year where it is not this one -- the scheme gnome-shell
//!   writes its notifications' times by (`js/misc/dateUtils.js`,
//!   `formatTime`).
//! - **Durations** ([`duration`]): a running face (`5:00`, `1:02:03`, each colon the ratio sign, with
//!   its tenth after the locale's radix where it runs in tenths) and a span
//!   in words (`1 h 5 min`, `3 min 7 s`, `45 s`).
//!
//! Every writer fills a pattern ([`pattern`]) from a civil date and time
//! with the locale's words ([`Words`]). A pattern is written as the
//! `strftime` patterns of GLib's `g_date_time_format` are, which the
//! catalogues translate, but **a number is never padded with a space**:
//! `%e`, `%k` and `%l` write a one-digit day or hour as one digit, so that
//! no date or time on the desktop is indented by a padding its font draws as
//! a figure space.
//!
//! The words and the formats are messages of this crate's own domain,
//! [`DOMAIN`], whose catalogues sit in its `po/` and are laid into every
//! image with a desktop beside the apps' (as GNOME's own libraries keep a
//! domain each: GLib's `glib20`, gnome-desktop's `gnome-desktop-3.0`);
//! their translations are taken from those upstream catalogues, by context
//! and identifier. A program looks a message up through atomos-gettext's one
//! lookup, [`Translation`] (R9-1): the desktop's kit in this domain, the
//! command line in English ([`English`]).
//!
//! [`Translation`]: atomos_gettext::Translation
//! [`English`]: atomos_gettext::English
//!
//! ```
//! use atomos_gettext::English;
//! use atomos_time_notation::{Words, clock};
//! use jiff::civil::date;
//!
//! let at = date(2024, 3, 5).at(13, 1, 0, 0);
//! let words = Words::of(&English);
//! let format = clock::Format { twelve_hours: true, ..clock::Format::default() };
//! assert_eq!(clock::written(format, at, &English, &words), "1\u{2236}01 PM");
//! ```

#![forbid(unsafe_code)]

pub mod age;
pub mod clock;
pub mod duration;
pub mod pattern;
mod words;

use atomos_gettext::Message;

pub use words::Words;

/// The crate's message domain: its catalogues' name, under
/// `/usr/share/locale/<language>/LC_MESSAGES/`.
pub const DOMAIN: &str = "atomos-time-notation";

/// Every message of the domain, in the order of the modules that say
/// them: the template of its catalogues.
#[must_use]
pub fn messages() -> Vec<Message> {
    let mut all = words::messages();
    all.extend(clock::FORMATS);
    all.extend(age::messages());
    all.extend(duration::messages());
    all
}

/// The messages a writer fills with `atomos_gettext::filled`, whose
/// translations must keep their `printf` placeholders: a kept moment's and
/// the spans'. The others are patterns of [`pattern`].
#[must_use]
pub fn filled_messages() -> Vec<Message> {
    let mut all = vec![age::KEPT];
    all.extend(duration::messages());
    all
}

/// The note to translators of `message`, where it has one.
#[must_use]
pub fn note(message: &Message) -> Option<&'static str> {
    clock::note(message)
        .or_else(|| age::note(message))
        .or_else(|| duration::note(message))
        .or_else(|| words::note(message))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_gettext::{English, Message, Translation};

    use super::{messages, note};

    #[test]
    fn english_says_each_message_as_it_is_written() {
        assert_eq!(English.text(&Message::new("%l:%M %p")), "%l:%M %p");
        assert_eq!(
            English.text(&Message::in_context("full month name", "May")),
            "May"
        );
    }

    #[test]
    fn every_message_is_named_once() {
        let all = messages();
        let distinct: BTreeSet<_> = all.iter().collect();
        assert_eq!(distinct.len(), all.len());
    }

    #[test]
    fn every_format_and_every_new_message_has_its_note() {
        let unnoted: Vec<_> = messages()
            .into_iter()
            .filter(|message| note(message).is_none())
            .collect();
        assert_eq!(unnoted, Vec::<Message>::new());
    }
}

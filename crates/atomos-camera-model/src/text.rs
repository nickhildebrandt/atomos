// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `snapshot`: `src/utils.rs`; ported to Rust, each message the desktop's one message
//! type.
//!
//! What the model says to a person: every message untranslated, as GNOME
//! Camera wrote it, so that its translations apply unchanged.
//!
//! The model translates nothing. A message is the desktop's one message
//! type, [`atomos_gettext::Message`] (CONTRIBUTING §5d rule 28): the `msgid`
//! upstream hands `gettext(3)`, byte for byte. The model's messages are the
//! names of the files a capture writes (`src/utils.rs:23, 41`), whose one
//! placeholder, the time, is `printf`'s `%s` (the rulebook's R9.2), where
//! upstream names it `{date}` for `formatx`: [`crate::naming::file_name`]
//! fills it. [`messages`] lists every message
//! the crate can return, which the program's tests hold against the
//! translation template.

use atomos_gettext::Message;

/// The name of a picture's file, `%s` its moment (`src/utils.rs:23`,
/// upstream's `{date}`, which its translators are told not to translate).
pub const PHOTO_FROM: Message = Message::new("Photo from %s");

/// The name of a video's file, `%s` its moment (`src/utils.rs:41`).
pub const RECORDING_FROM: Message = Message::new("Recording from %s");

/// Every message the crate can return: the names of the files.
#[must_use]
pub fn messages() -> Vec<Message> {
    vec![PHOTO_FROM, RECORDING_FROM]
}

#[cfg(test)]
mod tests {
    use super::{PHOTO_FROM, RECORDING_FROM, messages};

    #[test]
    fn the_listing_holds_every_message_once() {
        let all = messages();
        let mut sorted = all.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), all.len(), "a message is listed twice");
        assert_eq!(all, [PHOTO_FROM, RECORDING_FROM]);
        assert_eq!(PHOTO_FROM.identifier, "Photo from %s");
        assert_eq!(RECORDING_FROM.identifier, "Recording from %s");
    }
}

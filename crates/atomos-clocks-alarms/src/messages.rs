// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The messages the service shows, in its notifications: those of
//! `atomos-clocks-interface`, which Clocks lists in its translation
//! template, looked up in the Clocks' own domain.
//!
//! Each is a message without a context or a plural, so a lookup is the C
//! library's `dgettext(3)` in the domain, through GLib.

use atomos_clocks_interface::messages::DOMAIN;
use atomos_gettext::Message;

/// A message in the person's language: its translation in the Clocks'
/// domain, or the message itself where there is none.
#[must_use]
pub fn translated(message: Message) -> String {
    glib::dgettext(Some(DOMAIN), message.identifier).into()
}

#[cfg(test)]
mod tests {
    use atomos_clocks_interface::messages::ALL;

    use super::translated;

    #[test]
    fn a_message_without_a_catalogue_is_itself() {
        for message in ALL {
            assert_eq!(translated(message), message.identifier);
        }
    }
}

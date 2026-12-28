// SPDX-License-Identifier: GPL-3.0-or-later

//! The keys a test counts (roadmap M0.622): where the compositor's command
//! line asks for it (`--count-keys`), which a test image's drop-in alone
//! gives, the session counts every press and release of a key it read from
//! the seat's keyboards, and says it with every one the desktop handed on
//! to the client with the keyboard's focus or to the input method that
//! holds the keyboard ([`crate::desktop::Desktop::keys_handed`]) after each
//! turn of its loop that changed them -- the entry
//! `compositor-keys-counted`, its two counts fields of their own
//! ([`KEYS_READ`], [`KEYS_HANDED`]). A test whose typed keys made nothing
//! reads how far they came: into the compositor or not, and on to the
//! client or not; what QEMU was told to send is the test's own count.
//!
//! Counts alone, never which key, and since the compositor started rather
//! than a key's moment: the entry says the times a key was pressed only as
//! the turn it was said in, which a test image's journal alone holds. No
//! unit an image lays asks for it (`atomos-modules`' desktop tests), and the
//! debug detail that `DEBUG_INVOCATION` is to switch on a person's machine
//! (roadmap M7.73) never includes it.

use atomos_journal::Priority;
use atomos_journal::entry::Entry;
use atomos_journal::field::Field;
use atomos_journal::message::compositor::{COMPOSITOR_KEYS_COUNTED, KEYS_HANDED, KEYS_READ};

use super::{Screen, Session};
use crate::input::Event;

/// The presses and releases of keys counted since the compositor started:
/// read from the seat's keyboards, and handed on to the client with the
/// keyboard's focus or to the input method that holds the keyboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KeysCounted {
    /// Read from the seat's keyboards.
    pub read: u64,
    /// Handed on to the client with the keyboard's focus or to the input
    /// method that holds the keyboard.
    pub handed: u64,
}

/// The counting a test asked for: the keys read so far, and the counts
/// said last.
#[derive(Debug, Default)]
pub(super) struct Counting {
    read: u64,
    said: Option<KeysCounted>,
}

impl<S: Screen> Session<S> {
    /// Counts the keys read from the seat's keyboards and handed on, said
    /// after each turn that changed them ([`Session::say_said`]): what a
    /// test asks at the compositor's start (`--count-keys`), never while it
    /// runs. The first turn says the counts as they are then.
    pub fn count_keys(&mut self) {
        self.counting = Some(Counting::default());
    }

    /// The keys counted so far, where a test asked for them
    /// ([`Session::count_keys`]); none otherwise.
    #[must_use]
    pub fn keys_counted(&self) -> Option<KeysCounted> {
        self.counting.as_ref().map(|counting| KeysCounted {
            read: counting.read,
            handed: self.desktop.keys_handed(),
        })
    }

    /// Counts the presses and releases of keys among `events`, read from
    /// the seat's keyboards, where a test asked for them.
    pub(super) fn count_read(&mut self, events: &[Event]) {
        if let Some(counting) = &mut self.counting {
            let keys = events
                .iter()
                .filter(|event| matches!(event, Event::Key { .. }))
                .count();
            counting.read = counting
                .read
                .saturating_add(u64::try_from(keys).unwrap_or(u64::MAX));
        }
    }

    /// Says the keys counted through `record`, where a test asked for them
    /// and they changed since they were last said: both counts as fields
    /// of their own, which a test reads, and as the entry's text.
    pub(super) fn say_keys_counted(&mut self, record: &mut impl FnMut(&Entry<'_>)) {
        let handed = self.desktop.keys_handed();
        let Some(counting) = &mut self.counting else {
            return;
        };
        let counted = KeysCounted {
            read: counting.read,
            handed,
        };
        if counting.said == Some(counted) {
            return;
        }
        counting.said = Some(counted);
        let (read, handed) = (counted.read.to_string(), counted.handed.to_string());
        record(
            &Entry::new(
                Priority::Info,
                &COMPOSITOR_KEYS_COUNTED,
                &format!(
                    "keys counted: {read} press(es) and release(s) read from the seat's \
                     keyboards, {handed} handed on to the client with the keyboard's focus or \
                     to the input method that holds the keyboard"
                ),
            )
            .with(&[
                Field::new(KEYS_READ, &counted.read),
                Field::new(KEYS_HANDED, &counted.handed),
            ]),
        );
    }
}

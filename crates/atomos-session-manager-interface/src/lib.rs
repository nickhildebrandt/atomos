// SPDX-License-Identifier: Apache-2.0

//! What the session manager and those who ask it speak on the session bus
//! (decision 0209), each interface described once
//! ([`atomos_dbus::description`]) -- the session manager serves GNOME's
//! three methods from their description now and Session1 once
//! D-20261229-0227's move lands (until then the desktop test kit's fake
//! alone serves it), and the shell, the portal and the fake call them by
//! these descriptions, never by a copy of their names (CONTRIBUTING §5d
//! rule 4):
//!
//! - [`session`]: the session manager's own `de.ts13.atomos.Session1`
//!   (D-20261229-0227) -- the session's end, the suspend, what the machine
//!   can do as one record, the inhibitions held, and the question the shell
//!   is asked before the session ends while an app holds it;
//! - [`gnome`]: of GNOME's `org.gnome.SessionManager`, the three methods
//!   Chromium's engine asks first outside a sandbox, and GTK asks for an
//!   application's inhibitions: `Inhibit`, `Uninhibit` and `IsInhibited`.
//!
//! What an inhibition holds off is one set of GTK's and gnome-session's
//! bits ([`Flags`]), carried as bits on GNOME's interface and as words on
//! atomos's own.
//!
//! ```
//! use atomos_session_manager_interface::Flags;
//! use atomos_session_manager_interface::gnome::Inhibit;
//!
//! let asked = Inhibit {
//!     application: "org.chromium.Chromium".to_owned(),
//!     toplevel: 0,
//!     reason: "Playing audio".to_owned(),
//!     flags: Flags::SUSPEND,
//! };
//! let call = asked.call()?;
//! // The session manager reads the call as it was made.
//! assert_eq!(Inhibit::read(call.body()?), Ok(asked));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod gnome;
pub mod session;

use atomos_dbus::message::{self, Unreturned};
use atomos_dbus::value;

/// Why a call, an answer or a signal, or a value in it, is not what the
/// interface says.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// The answer is a refusal, no answer, or not of its signature.
    #[error(transparent)]
    Answer(#[from] Unreturned),
    /// The values are not of the signature their description gives them.
    #[error("the values are not of the signature ({0})")]
    Value(&'static str),
    /// Bits that are no flags, or none at all.
    #[error("{0:#x} names no inhibition's flags")]
    Flags(u32),
    /// A word the interface does not say.
    #[error("the {0} is a word the interface does not say")]
    Word(&'static str),
}

/// Why a message could not be made.
#[derive(Debug, thiserror::Error)]
pub enum Unmade {
    /// The message broke the protocol.
    #[error(transparent)]
    Message(#[from] message::Error),
    /// A value broke its type.
    #[error(transparent)]
    Value(#[from] value::Error),
}

/// Each flag's word on atomos's own interface, in the order of their
/// values.
const WORDS: [(Flags, &str); 5] = [
    (Flags::LOGOUT, "logout"),
    (Flags::SWITCH, "switch"),
    (Flags::SUSPEND, "suspend"),
    (Flags::IDLE, "idle"),
    (Flags::AUTOMOUNT, "automount"),
];

/// What an inhibition holds off: GTK's `GtkApplicationInhibitFlags` and
/// gnome-session's bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Flags(u32);

impl Flags {
    /// The session's end: logout, power-off, restart (`LOGOUT`).
    pub const LOGOUT: Self = Self(1);
    /// The switch to another person's session (`SWITCH`).
    pub const SWITCH: Self = Self(2);
    /// The machine's suspend (`SUSPEND`).
    pub const SUSPEND: Self = Self(4);
    /// The session counted idle: the screen's dimming and blanking, the
    /// lock and the suspend that follow it (`IDLE`).
    pub const IDLE: Self = Self(8);
    /// The automatic mounting of media (gnome-session's `AUTOMOUNT`).
    pub const AUTOMOUNT: Self = Self(16);

    /// Every bit defined, in the order of their values.
    pub const ALL: [Self; 5] = [
        Self::LOGOUT,
        Self::SWITCH,
        Self::SUSPEND,
        Self::IDLE,
        Self::AUTOMOUNT,
    ];

    /// No bit.
    pub const NONE: Self = Self(0);

    /// The flags of `bits`, where every bit is one defined and one is set.
    #[must_use]
    pub fn of(bits: u32) -> Option<Self> {
        let defined = Self::ALL.iter().fold(0, |all, flag| all | flag.0);
        (bits != 0 && bits & !defined == 0).then_some(Self(bits))
    }

    /// The bits, as GNOME's interface carries them.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Whether any bit of `other` is set here too.
    #[must_use]
    pub const fn meets(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// Both together.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Each flag set, by its word, in the order of their values.
    #[must_use]
    pub fn words(self) -> Vec<String> {
        WORDS
            .into_iter()
            .filter(|(flag, _)| self.meets(*flag))
            .map(|(_, word)| word.to_owned())
            .collect()
    }

    /// The flags `words` name, each a flag's word; [`Flags::NONE`] for
    /// none.
    ///
    /// # Errors
    ///
    /// [`Malformed::Word`] for a word that is no flag's.
    pub fn of_words<'a>(words: impl IntoIterator<Item = &'a str>) -> Result<Self, Malformed> {
        words.into_iter().try_fold(Self::NONE, |flags, word| {
            WORDS
                .into_iter()
                .find(|(_, said)| *said == word)
                .map(|(flag, _)| flags.union(flag))
                .ok_or(Malformed::Word("flag"))
        })
    }
}

#[cfg(test)]
mod tests {
    //! The flags as bits and as words.

    use proptest::prelude::*;

    use super::{Flags, Malformed};

    #[test]
    fn each_flag_is_gtk_s_bit_and_bits_beyond_them_are_none() {
        // Technique: boundary. Oracle: GtkApplicationInhibitFlags and
        // gnome-session's GsmInhibitorFlag.
        assert_eq!(Flags::ALL.map(Flags::bits), [1, 2, 4, 8, 16]);
        assert_eq!(Flags::of(0), None);
        assert_eq!(Flags::of(32), None);
        assert_eq!(
            Flags::of(31).map(Flags::words).map(|words| words.len()),
            Some(5)
        );
        assert_eq!(Flags::NONE.words(), Vec::<String>::new());
        assert_eq!(
            Flags::of_words(["idle", "sleep"]),
            Err(Malformed::Word("flag"))
        );
        assert!(Flags::SUSPEND.union(Flags::IDLE).meets(Flags::IDLE));
        assert!(!Flags::SUSPEND.meets(Flags::IDLE));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: decision 0209. Technique: property. Oracle: invariant.
        ///
        /// Any flags are read back from their words as they were.
        #[test]
        fn any_flags_are_read_back_from_their_words(bits in 1_u32..32) {
            let flags = Flags::of(bits).unwrap_or(Flags::NONE);
            let words = flags.words();
            prop_assert_eq!(Flags::of_words(words.iter().map(String::as_str)), Ok(flags));
        }
    }
}

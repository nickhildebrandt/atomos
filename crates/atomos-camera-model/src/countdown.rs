// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `snapshot`: `src/widgets/camera_controls.rs`, `src/widgets/shutter_button.rs`,
//! `data/resources/ui/camera.ui`; ported to Rust, off, 3 and 10 seconds as an enumeration.
//!
//! The countdown before the shutter's command (upstream's `countdown`
//! setting and its menu, `data/resources/ui/camera.ui:562-586`, and the
//! shutter's countdown, `src/widgets/shutter_button.rs`).
//!
//! Upstream offers none, 3, 5 and 10 seconds as an integer setting; the
//! owner asked for off, 3 and 10 seconds (2026-12-22), so the port offers
//! those three as an enumeration, which the settings' schema refuses any
//! other value of.
//!
//! What the window shows while it runs is [`remaining`]: the whole
//! seconds still to go, rounded up, so that a countdown of three shows 3,
//! 2 and 1, each for a second, and the command is given as it would show
//! 0.

use std::time::Duration;

/// How long the shutter waits before its command is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Countdown {
    /// No countdown: the command is given at once.
    #[default]
    Off,
    /// Three seconds.
    Three,
    /// Ten seconds.
    Ten,
}

impl Countdown {
    /// Every countdown, the shortest first.
    pub const ALL: [Self; 3] = [Self::Off, Self::Three, Self::Ten];

    /// Its nick in the settings' schema.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Three => "three-seconds",
            Self::Ten => "ten-seconds",
        }
    }

    /// The countdown the settings' nick `word` names; none for any other.
    #[must_use]
    pub fn of(word: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|countdown| countdown.word() == word)
            .unwrap_or_default()
    }

    /// Its length in whole seconds.
    #[must_use]
    pub const fn seconds(self) -> u64 {
        match self {
            Self::Off => 0,
            Self::Three => 3,
            Self::Ten => 10,
        }
    }

    /// Its length.
    #[must_use]
    pub const fn duration(self) -> Duration {
        Duration::from_secs(self.seconds())
    }
}

/// The whole seconds of `countdown` still to go after `elapsed`, rounded
/// up: what the window shows; zero once it elapsed.
#[must_use]
pub fn remaining(countdown: Countdown, elapsed: Duration) -> u64 {
    let left = countdown.duration().saturating_sub(elapsed);
    let whole = left.as_secs();
    if left.subsec_nanos() == 0 {
        whole
    } else {
        whole + 1
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The periods the keyring keeps (Q-266): as an image ships -- a year's
//! intermediate, renewed a month before it ends, looked at every day -- or,
//! in the long run's test image, short ones, so that a day and a half of a
//! machine's time on the virtual clock renews it dozens of times. Short where
//! its environment says `ATOMOS_PERIODS=short`, which systemd gives every
//! unit where the kernel's command line says `systemd.setenv=` with it --
//! which only the test fitting writes into an image's: an image as built
//! never has it. Not read off `/proc/cmdline`, which the keyring's sandbox
//! does not show it (`ProcSubset=pid`).

use std::time::Duration;

use atomos_vault::authority::INTERMEDIATE_DAYS;

/// The variable that makes the periods short.
pub const VARIABLE: &str = "ATOMOS_PERIODS";

/// The word on the kernel's command line that has systemd give every unit
/// [`VARIABLE`], saying `short`.
pub const SHORT_WORD: &str = "systemd.setenv=ATOMOS_PERIODS=short";

/// A day, in the seconds certificates count in.
const DAY: i64 = 24 * 60 * 60;

/// What the keyring times by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Periods {
    /// How long the servers' intermediate lasts, in seconds from the hour
    /// before it is issued.
    pub lasts: i64,
    /// How long before it ends another is issued, in seconds.
    pub renewed: i64,
    /// How often the watch looks.
    pub every: Duration,
}

impl Periods {
    /// As an image ships them.
    pub const SHIPPED: Self = Self {
        lasts: INTERMEDIATE_DAYS * DAY,
        renewed: crate::watch::RENEWED * DAY,
        every: crate::watch::EVERY,
    };

    /// The long run's: an intermediate ending an hour after it is issued --
    /// two from the hour before, which a clock behind still takes -- renewed
    /// five minutes before it ends, looked at every minute.
    pub const SHORT: Self = Self {
        lasts: 2 * 60 * 60,
        renewed: 5 * 60,
        every: Duration::from_mins(1),
    };

    /// As [`VARIABLE`] says, where it is `said`: short where it says
    /// `short`, as shipped otherwise.
    #[must_use]
    pub fn of(said: Option<&str>) -> Self {
        if said == Some("short") {
            Self::SHORT
        } else {
            Self::SHIPPED
        }
    }

    /// As the keyring's environment says.
    #[must_use]
    pub fn running() -> Self {
        Self::of(std::env::var(VARIABLE).ok().as_deref())
    }
}

// The short intermediate is renewed before it ends: it lasts longer than the
// hour it is issued back from, by more than the renewal's lead.
const _: () = assert!(Periods::SHORT.lasts - 60 * 60 > Periods::SHORT.renewed);

#[cfg(test)]
mod tests {
    use super::Periods;

    #[test]
    fn the_periods_are_short_only_where_the_environment_says_so() {
        assert_eq!(Periods::of(None), Periods::SHIPPED);
        assert_eq!(Periods::of(Some("")), Periods::SHIPPED);
        assert_eq!(Periods::of(Some("shortly")), Periods::SHIPPED);
        assert_eq!(Periods::of(Some("short")), Periods::SHORT);
        assert!(super::SHORT_WORD.ends_with(&format!("{}=short", super::VARIABLE)));
        assert_eq!(Periods::SHIPPED.lasts, 365 * 24 * 60 * 60);
    }
}

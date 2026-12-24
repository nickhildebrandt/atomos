// SPDX-License-Identifier: GPL-3.0-or-later

//! The idle policy (decision 0215): which phases of a person's absence
//! are due after how long, and what reaching one does -- pure, no clock
//! and no process, so that every timing is a test.
//!
//! The timings are GNOME's, ported from gnome-settings-daemon's power
//! plugin (`idle_configure` in `gsd-power-manager.c`, its
//! `gsd-power-constants.h`) and the schemas its keys come from:
//!
//! | Phase | After | GNOME's source |
//! | --- | --- | --- |
//! | [`Phase::Dim`] | half the idle delay, 150 s; 30 s while power-saver is on | `idle-dim`, `IDLE_DELAY_TO_IDLE_DIM_MULTIPLIER` |
//! | [`Phase::Lock`] | the idle delay, 300 s | `org.gnome.desktop.session idle-delay`, `lock-delay` 0 |
//! | [`Phase::Blank`] | 30 s after the lock | `SCREENSAVER_TIMEOUT_BLANK` |
//! | [`Phase::Warning`] | half the sleep delay, 450 s | the sleep warning |
//! | [`Phase::Suspend`] | 900 s, on mains as on battery | `sleep-inactive-*-timeout` |
//!
//! **The count.** Each phase is a notification of the compositor's
//! (`ext-idle-notify-v1`), which counts from the last input -- or from the
//! moment the notification was asked for, whichever is later. A phase
//! whose delay a change leaves as it was keeps counting; one that a change
//! adds or moves is asked for anew and counts from the change. Two things
//! follow, one of them a departure from GNOME:
//!
//! - **A lock restarts the blank, not the suspend.** Locked at 300 s, the
//!   display goes dark 30 s later, and the machine still suspends 900 s
//!   after the last input, as in GNOME.
//! - **An inhibitor's end starts the count, it does not end it.** GNOME
//!   counts from the last input, so a film watched for two hands-free
//!   hours dims, locks and suspends the machine the moment it ends. Here a
//!   phase an inhibitor kept back counts from the inhibitor's release: the
//!   person who just watched gets the whole delay again.
//!
//! **What holds a phase back**, as in GNOME: a session that is not the
//! active one has none; an `idle` inhibitor holds every phase back while
//! the session is unlocked (a locked one still goes dark); a `sleep`
//! inhibitor holds the warning and the suspend; a virtual machine never
//! suspends itself; and a locked session neither dims nor locks again.

use std::time::Duration;

/// How long a locked session waits before its display goes dark, and how
/// long after the lock an unlocked one does (GNOME's
/// `SCREENSAVER_TIMEOUT_BLANK`).
pub const BLANK_AFTER_LOCK: Duration = Duration::from_secs(30);

/// The dim's delay where the session never locks by idleness (GNOME's
/// `IDLE_DIM_BLANK_DISABLED_MIN`).
pub const DIM_WITHOUT_LOCK: Duration = Duration::from_mins(1);

/// The shortest dim worth doing: below it the lock comes soon enough
/// (GNOME's `MINIMUM_IDLE_DIM_DELAY`).
pub const SHORTEST_DIM: Duration = Duration::from_secs(10);

/// How much earlier the warning comes where it would fall on the dim
/// (GNOME's `GSD_OVERLAPPING_SLEEP_WARNING_SEPARATION`).
pub const WARNING_SEPARATION: Duration = Duration::from_secs(30);

/// How long the display comes back when mains is plugged in while the
/// person is away, to show that it charges (GNOME's
/// `POWER_UP_TIME_ON_AC`).
pub const SHOWN_ON_MAINS: Duration = Duration::from_secs(15);

/// A phase of a person's absence, in the order they come.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Phase {
    /// The panel's backlight lowered to [`Timings::idle_brightness`].
    Dim,
    /// The session locked, and logind told it is idle.
    Lock,
    /// The display dark.
    Blank,
    /// A notification that the machine suspends soon.
    Warning,
    /// The machine suspended.
    Suspend,
}

impl Phase {
    /// Every phase, in order.
    pub const ALL: [Self; 5] = [
        Self::Dim,
        Self::Lock,
        Self::Blank,
        Self::Warning,
        Self::Suspend,
    ];

    /// The word the journal and the interface say it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Dim => "dim",
            Self::Lock => "lock",
            Self::Blank => "blank",
            Self::Warning => "warning",
            Self::Suspend => "suspend",
        }
    }
}

/// The delays a person's settings give.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timings {
    /// How long until the session counts as idle and locks; `None` for
    /// never (GNOME's `idle-delay` 0).
    pub idle_delay: Option<Duration>,
    /// Whether the panel dims before that (`idle-dim`).
    pub dim: bool,
    /// The share of full brightness a dimmed panel shows at most, in
    /// percent (`idle-brightness`).
    pub idle_brightness: u8,
    /// How long until the machine suspends on mains; `None` for never.
    pub suspend_on_mains: Option<Duration>,
    /// How long until the machine suspends on battery; `None` for never.
    pub suspend_on_battery: Option<Duration>,
}

impl Timings {
    /// GNOME's defaults: lock at five minutes, dim at half that to 30 %,
    /// suspend at fifteen minutes on mains and on battery.
    pub const GNOME: Self = Self {
        idle_delay: Some(Duration::from_mins(5)),
        dim: true,
        idle_brightness: 30,
        suspend_on_mains: Some(Duration::from_mins(15)),
        suspend_on_battery: Some(Duration::from_mins(15)),
    };
}

/// What the session and the machine are now, as far as the policy asks.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each a condition logind, systemd or the power service reports on its own"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Conditions {
    /// Whether the session is the active one of its seat.
    pub active: bool,
    /// Whether the session is locked.
    pub locked: bool,
    /// Whether something holds `idle` back (logind's block inhibitors).
    pub idle_inhibited: bool,
    /// Whether something holds `sleep` back.
    pub sleep_inhibited: bool,
    /// Whether the machine runs on its battery.
    pub on_battery: bool,
    /// Whether the power-saver profile is in force.
    pub power_saver: bool,
    /// Whether the machine is a virtual one.
    pub virtual_machine: bool,
}

/// The delay of each phase that is due, in the order of [`Phase::ALL`];
/// `None` for one held back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Delays([Option<Duration>; 5]);

impl Delays {
    /// The delay of `phase`, where it is due.
    #[must_use]
    pub const fn of(&self, phase: Phase) -> Option<Duration> {
        self.0[phase as usize]
    }

    /// Every phase that is due, with its delay, in order.
    pub fn due(&self) -> impl Iterator<Item = (Phase, Duration)> + '_ {
        Phase::ALL
            .into_iter()
            .filter_map(|phase| self.of(phase).map(|delay| (phase, delay)))
    }
}

impl std::fmt::Display for Delays {
    /// Each phase's delay in the order of [`Phase::ALL`], as a person reads
    /// them: `150 s, 300 s, ...`, a phase held back `never`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (index, phase) in Phase::ALL.into_iter().enumerate() {
            if index > 0 {
                formatter.write_str(", ")?;
            }
            match self.of(phase) {
                Some(delay) => write!(formatter, "{} s", delay.as_secs())?,
                None => formatter.write_str("never")?,
            }
        }
        Ok(())
    }
}

/// The delays `timings` give under `conditions`.
#[must_use]
pub fn delays(timings: &Timings, conditions: &Conditions) -> Delays {
    let mut delays = [None; 5];
    if !conditions.active || (conditions.idle_inhibited && !conditions.locked) {
        return Delays(delays);
    }
    let dim = if conditions.locked {
        None
    } else if conditions.power_saver {
        Some(BLANK_AFTER_LOCK)
    } else if timings.dim {
        match timings.idle_delay {
            None => Some(DIM_WITHOUT_LOCK),
            Some(delay) => Some(half(delay)).filter(|dim| *dim >= SHORTEST_DIM),
        }
    } else {
        None
    };
    delays[Phase::Dim as usize] = dim;
    if conditions.locked {
        delays[Phase::Blank as usize] = Some(BLANK_AFTER_LOCK);
    } else if let Some(delay) = timings.idle_delay {
        delays[Phase::Lock as usize] = Some(delay);
        delays[Phase::Blank as usize] = Some(delay + BLANK_AFTER_LOCK);
    }
    let suspend = if conditions.on_battery {
        timings.suspend_on_battery
    } else {
        timings.suspend_on_mains
    };
    if let Some(suspend) =
        suspend.filter(|_| !conditions.sleep_inhibited && !conditions.virtual_machine)
    {
        delays[Phase::Suspend as usize] = Some(suspend);
        delays[Phase::Warning as usize] = Some(warning(suspend, dim));
    }
    Delays(delays)
}

/// When the warning comes before a suspend at `suspend`: at half of it,
/// earlier by [`WARNING_SEPARATION`] where that is the dim's moment too --
/// or at half the dim where the separation would reach back past the
/// start -- and never at nought, which is no delay (GNOME's).
fn warning(suspend: Duration, dim: Option<Duration>) -> Duration {
    let mut warning = half(suspend);
    if let Some(dim) = dim.filter(|dim| *dim == warning) {
        warning = if warning > WARNING_SEPARATION {
            warning.saturating_sub(WARNING_SEPARATION)
        } else {
            half(dim)
        };
    }
    if warning < SHORTEST_DIM {
        warning = Duration::from_secs(1);
    }
    warning
}

/// Half of `delay`, in whole seconds, as GNOME counts them.
const fn half(delay: Duration) -> Duration {
    Duration::from_secs(delay.as_secs() / 2)
}

#[cfg(test)]
mod tests {
    //! The delays of every phase under every condition, against GNOME's
    //! numbers.

    use std::time::Duration;

    use proptest::prelude::*;

    use super::{
        BLANK_AFTER_LOCK, Conditions, DIM_WITHOUT_LOCK, Phase, SHORTEST_DIM, Timings, delays,
    };

    /// An active, unlocked session on mains, nothing held back.
    fn plain() -> Conditions {
        Conditions {
            active: true,
            ..Conditions::default()
        }
    }

    /// `seconds` as a delay, as the delays are compared: due.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "compared with a phase's delay, which is an option"
    )]
    fn after(seconds: u64) -> Option<Duration> {
        Some(Duration::from_secs(seconds))
    }

    #[test]
    fn gnome_s_defaults_dim_lock_blank_warn_and_suspend_in_order() {
        let delays = delays(&Timings::GNOME, &plain());
        assert_eq!(
            delays.due().collect::<Vec<_>>(),
            [
                (Phase::Dim, Duration::from_secs(150)),
                (Phase::Lock, Duration::from_mins(5)),
                (Phase::Blank, Duration::from_secs(330)),
                (Phase::Warning, Duration::from_secs(450)),
                (Phase::Suspend, Duration::from_mins(15)),
            ]
        );
    }

    #[test]
    fn a_session_in_the_background_has_no_phase() {
        let conditions = Conditions {
            active: false,
            ..plain()
        };
        assert_eq!(delays(&Timings::GNOME, &conditions).due().count(), 0);
    }

    #[test]
    fn an_idle_inhibitor_holds_back_everything_while_unlocked() {
        let conditions = Conditions {
            idle_inhibited: true,
            ..plain()
        };
        assert_eq!(delays(&Timings::GNOME, &conditions).due().count(), 0);
    }

    #[test]
    fn a_locked_session_goes_dark_after_thirty_seconds_even_when_inhibited() {
        let conditions = Conditions {
            locked: true,
            idle_inhibited: true,
            sleep_inhibited: true,
            ..plain()
        };
        let delays = delays(&Timings::GNOME, &conditions);
        assert_eq!(
            delays.due().collect::<Vec<_>>(),
            [(Phase::Blank, BLANK_AFTER_LOCK)]
        );
    }

    #[test]
    fn a_locked_session_neither_dims_nor_locks_but_still_suspends() {
        let conditions = Conditions {
            locked: true,
            ..plain()
        };
        let delays = delays(&Timings::GNOME, &conditions);
        assert_eq!(delays.of(Phase::Dim), None);
        assert_eq!(delays.of(Phase::Lock), None);
        assert_eq!(delays.of(Phase::Suspend), after(900));
    }

    #[test]
    fn a_sleep_inhibitor_holds_back_the_warning_and_the_suspend_alone() {
        let conditions = Conditions {
            sleep_inhibited: true,
            ..plain()
        };
        let delays = delays(&Timings::GNOME, &conditions);
        assert_eq!(delays.of(Phase::Warning), None);
        assert_eq!(delays.of(Phase::Suspend), None);
        assert_eq!(delays.of(Phase::Lock), after(300));
    }

    #[test]
    fn a_virtual_machine_never_suspends_itself() {
        let conditions = Conditions {
            virtual_machine: true,
            ..plain()
        };
        let delays = delays(&Timings::GNOME, &conditions);
        assert_eq!(delays.of(Phase::Suspend), None);
        assert_eq!(delays.of(Phase::Warning), None);
        assert_eq!(delays.of(Phase::Blank), after(330));
    }

    #[test]
    fn power_saver_dims_after_thirty_seconds() {
        let conditions = Conditions {
            power_saver: true,
            ..plain()
        };
        assert_eq!(
            delays(&Timings::GNOME, &conditions).of(Phase::Dim),
            after(30)
        );
    }

    #[test]
    fn the_battery_s_own_suspend_delay_counts_on_battery() {
        let timings = Timings {
            suspend_on_battery: Some(Duration::from_mins(10)),
            suspend_on_mains: None,
            ..Timings::GNOME
        };
        let on_battery = Conditions {
            on_battery: true,
            ..plain()
        };
        assert_eq!(delays(&timings, &on_battery).of(Phase::Suspend), after(600));
        assert_eq!(delays(&timings, &on_battery).of(Phase::Warning), after(300));
        assert_eq!(delays(&timings, &plain()).of(Phase::Suspend), None);
    }

    #[test]
    fn a_session_that_never_locks_dims_after_a_minute_and_never_blanks() {
        let timings = Timings {
            idle_delay: None,
            ..Timings::GNOME
        };
        let delays = delays(&timings, &plain());
        assert_eq!(delays.of(Phase::Dim), Some(DIM_WITHOUT_LOCK));
        assert_eq!(delays.of(Phase::Lock), None);
        assert_eq!(delays.of(Phase::Blank), None);
    }

    #[test]
    fn a_dim_shorter_than_ten_seconds_is_not_done() {
        let timings = Timings {
            idle_delay: Some(Duration::from_secs(18)),
            ..Timings::GNOME
        };
        assert_eq!(delays(&timings, &plain()).of(Phase::Dim), None);
        let timings = Timings {
            idle_delay: Some(SHORTEST_DIM * 2),
            ..Timings::GNOME
        };
        assert_eq!(
            delays(&timings, &plain()).of(Phase::Dim),
            Some(SHORTEST_DIM)
        );
    }

    #[test]
    fn no_dim_where_the_person_turned_it_off() {
        let timings = Timings {
            dim: false,
            ..Timings::GNOME
        };
        assert_eq!(delays(&timings, &plain()).of(Phase::Dim), None);
    }

    #[test]
    fn the_warning_moves_thirty_seconds_ahead_of_a_dim_at_the_same_moment() {
        let timings = Timings {
            idle_delay: Some(Duration::from_mins(10)),
            suspend_on_mains: Some(Duration::from_mins(10)),
            ..Timings::GNOME
        };
        let delays = delays(&timings, &plain());
        assert_eq!(delays.of(Phase::Dim), after(300));
        assert_eq!(delays.of(Phase::Warning), after(270));
    }

    #[test]
    fn a_short_warning_on_the_dim_comes_at_half_the_dim_or_after_a_second() {
        // Dim and warning both at 25 s: the warning goes to half the dim.
        let timings = Timings {
            idle_delay: Some(Duration::from_secs(50)),
            suspend_on_mains: Some(Duration::from_secs(50)),
            ..Timings::GNOME
        };
        let delays = delays(&timings, &plain());
        assert_eq!(delays.of(Phase::Warning), after(12));
        // Dim and warning both at 12 s: half the dim is under ten seconds.
        let timings = Timings {
            idle_delay: Some(Duration::from_secs(24)),
            suspend_on_mains: Some(Duration::from_secs(24)),
            ..Timings::GNOME
        };
        assert_eq!(
            super::delays(&timings, &plain()).of(Phase::Warning),
            after(1)
        );
    }

    #[test]
    fn every_phase_has_its_word() {
        let words: Vec<&str> = Phase::ALL.iter().map(|phase| phase.word()).collect();
        assert_eq!(words, ["dim", "lock", "blank", "warning", "suspend"]);
    }

    /// Any conditions.
    fn conditions() -> impl Strategy<Value = Conditions> {
        proptest::array::uniform7(any::<bool>()).prop_map(|flags| Conditions {
            active: flags[0],
            locked: flags[1],
            idle_inhibited: flags[2],
            sleep_inhibited: flags[3],
            on_battery: flags[4],
            power_saver: flags[5],
            virtual_machine: flags[6],
        })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_phases_come_in_their_order_and_the_warning_before_the_suspend(
            conditions in conditions(),
            idle in proptest::option::of(1_u64..7_200),
            suspend in proptest::option::of(1_u64..14_400),
        ) {
            let timings = Timings {
                idle_delay: idle.map(Duration::from_secs),
                suspend_on_mains: suspend.map(Duration::from_secs),
                suspend_on_battery: suspend.map(Duration::from_secs),
                ..Timings::GNOME
            };
            let delays = delays(&timings, &conditions);
            if let (Some(lock), Some(blank)) = (delays.of(Phase::Lock), delays.of(Phase::Blank)) {
                prop_assert!(lock < blank);
            }
            // The dim before the lock -- but for the power saver's thirty
            // seconds, which GNOME keeps under a shorter idle delay too:
            // the lock then comes first, and a locked session dims no more.
            if let (Some(dim), Some(lock)) = (delays.of(Phase::Dim), delays.of(Phase::Lock)) {
                prop_assert!(dim < lock || conditions.power_saver);
            }
            if let Some(suspend) = delays.of(Phase::Suspend) {
                let warning = delays.of(Phase::Warning);
                prop_assert!(warning.is_some_and(|warning| warning < suspend || suspend <= Duration::from_secs(1)));
                prop_assert!(!conditions.sleep_inhibited && !conditions.virtual_machine);
            }
            prop_assert!(delays.due().all(|(_, delay)| delay > Duration::ZERO));
        }
    }
}

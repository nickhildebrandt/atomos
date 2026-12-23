// SPDX-License-Identifier: Apache-2.0

//! The empty battery's action (roadmap M22.73, decision 0202 as amended
//! on 2026-12-22): on battery at [`EMPTY`](crate::supply::EMPTY) percent or less the machine is
//! powered off, whether anyone is signed in or not -- `UPower`'s critical
//! action (`PercentageAction` 2, `CriticalPowerAction` `PowerOff`, as
//! atomos has no hibernation), decided here, with nothing done; the
//! program asks systemd ([`crate::poweroff`]).
//!
//! - **Held for a moment.** The first reading of an empty battery starts a
//!   hold; the machine is powered off once the hold has lasted, and every
//!   reading since was of an empty battery. A reading that is not -- mains
//!   plugged in, a charge above [`EMPTY`](crate::supply::EMPTY) or none known -- calls it off,
//!   so that a reading that flaps, as a gauge's does near empty, or a
//!   charger plugged in at the last moment, powers nothing off. The hold
//!   is `UPower`'s `UP_DAEMON_ACTION_DELAY`, 20 seconds, the time a person
//!   present reads the warning in ([`crate::interface::State`]'s
//!   `poweringOff`) and plugs in.
//! - **Counted awake, and begun again after a sleep.** The hold counts the
//!   time the machine is awake ([`Moment::awake`], the monotonic clock),
//!   never the time it was suspended: what a hold protects -- readings
//!   seen, a warning read -- happens only awake. The first reading after a
//!   suspend begins the hold again ([`Turn::Woke`]), so that a machine
//!   whose lid closed during the hold, as one that wakes empty, is powered
//!   off only once it has read its battery empty a whole hold awake and the
//!   person who opened it has seen the warning for as long.
//! - **Asked once, and again where refused.** Once systemd took the
//!   power-off, it is under way, and nothing calls it off: systemd's job
//!   is irreversible. Where it was not taken, it is asked again after a
//!   pause, the battery read again first.

use std::time::Duration;

use crate::supply::Supply;

/// How long an empty battery is held before the machine is powered off:
/// `UPower`'s `UP_DAEMON_ACTION_DELAY`.
pub const HOLD: Duration = Duration::from_secs(20);

/// How long after a refusal the power-off is asked again.
pub const AGAIN: Duration = Duration::from_secs(5);

/// How much more time asleep than at the hold's start is a sleep: the two
/// clocks of a [`Moment`] are read one after the other, microseconds
/// apart, and a second apart only by a suspend.
pub const SLEEP: Duration = Duration::from_secs(1);

/// A moment, by the kernel's two clocks that start at the boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Moment {
    /// The boot clock (`CLOCK_BOOTTIME`): the time since the boot, the
    /// time suspended included.
    pub boot: Duration,
    /// The monotonic clock (`CLOCK_MONOTONIC`): the time since the boot
    /// the machine was awake.
    pub awake: Duration,
}

impl Moment {
    /// The boot's first moment.
    pub const BOOT: Self = Self {
        boot: Duration::ZERO,
        awake: Duration::ZERO,
    };

    /// How long the machine has been suspended since the boot.
    #[must_use]
    pub fn asleep(self) -> Duration {
        self.boot.saturating_sub(self.awake)
    }
}

/// Where the action stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Nothing to do: the machine on mains, its battery above [`EMPTY`](crate::supply::EMPTY),
    /// or its charge not known.
    Clear,
    /// The battery read empty on battery; the machine is powered off at
    /// `due` on the awake clock, unless a reading before says otherwise.
    Held {
        /// When, on the awake clock.
        due: Duration,
        /// How long the machine had been suspended as the hold began.
        asleep: Duration,
    },
    /// systemd took the power-off: the machine is going down.
    Asked,
}

/// What a reading changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Turn {
    /// Nothing.
    None,
    /// An empty battery's hold began.
    Held,
    /// The machine slept during the hold, and the hold began again.
    Woke,
    /// The hold was called off.
    CalledOff,
}

/// The action's state, and its pace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Critical {
    phase: Phase,
    hold: Duration,
    again: Duration,
}

impl Critical {
    /// Nothing to do yet; an empty battery held for `hold`, and a refused
    /// power-off asked again after `again`.
    #[must_use]
    pub const fn new(hold: Duration, again: Duration) -> Self {
        Self {
            phase: Phase::Clear,
            hold,
            again,
        }
    }

    /// Where it stands.
    #[must_use]
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    /// How long an empty battery is held.
    #[must_use]
    pub const fn hold(&self) -> Duration {
        self.hold
    }

    /// How long after a refusal the power-off is asked again.
    #[must_use]
    pub const fn again(&self) -> Duration {
        self.again
    }

    /// Whether the machine is being powered off: held, or asked.
    #[must_use]
    pub fn powering_off(&self) -> bool {
        self.phase != Phase::Clear
    }

    /// A hold of `length` from `now`.
    fn held(now: Moment, length: Duration) -> Phase {
        Phase::Held {
            due: now.awake.saturating_add(length),
            asleep: now.asleep(),
        }
    }

    /// The machine read as `supply` at `now`.
    pub fn read(&mut self, supply: Supply, now: Moment) -> Turn {
        match (self.phase, supply.empty()) {
            (Phase::Clear, true) => {
                self.phase = Self::held(now, self.hold);
                Turn::Held
            }
            (Phase::Held { asleep, .. }, true) if now.asleep() >= asleep.saturating_add(SLEEP) => {
                self.phase = Self::held(now, self.hold);
                Turn::Woke
            }
            (Phase::Held { .. }, false) => {
                self.phase = Phase::Clear;
                Turn::CalledOff
            }
            _ => Turn::None,
        }
    }

    /// How long from `now` until the machine is to be powered off, awake,
    /// where it is held.
    #[must_use]
    pub fn left(&self, now: Moment) -> Option<Duration> {
        match self.phase {
            Phase::Held { due, .. } => Some(due.saturating_sub(now.awake)),
            Phase::Clear | Phase::Asked => None,
        }
    }

    /// Whether it is to be powered off at `now`: held, and the hold over.
    #[must_use]
    pub fn due(&self, now: Moment) -> bool {
        self.left(now).is_some_and(|left| left.is_zero())
    }

    /// What came of asking at `now`: taken, the machine is going down; not
    /// taken, it is asked again after the pause. Where it was not held,
    /// nothing changes.
    pub fn asked(&mut self, taken: bool, now: Moment) {
        if let Phase::Held { .. } = self.phase {
            self.phase = if taken {
                Phase::Asked
            } else {
                Self::held(now, self.again)
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{AGAIN, Critical, HOLD, Moment, Phase, Turn};
    use crate::supply::{Battery, Supply};

    fn draining(percent: u8) -> Supply {
        Supply {
            mains: false,
            battery: Some(Battery {
                percent: Some(percent),
                charging: false,
            }),
        }
    }

    /// A moment `seconds` after the boot, never suspended.
    const fn at(seconds: u64) -> Moment {
        Moment {
            boot: Duration::from_secs(seconds),
            awake: Duration::from_secs(seconds),
        }
    }

    #[test]
    fn the_pace_is_upower_s() {
        let critical = Critical::new(HOLD, AGAIN);
        assert_eq!(
            (critical.hold().as_secs(), critical.again().as_secs()),
            (20, 5)
        );
        assert_eq!(critical.phase(), Phase::Clear);
        assert!(!critical.powering_off());
        assert_eq!(at(7).asleep(), Duration::ZERO);
        assert_eq!(Moment::BOOT, at(0));
    }

    #[test]
    fn an_empty_battery_held_its_moment_is_powered_off() {
        let mut critical = Critical::new(HOLD, AGAIN);
        assert_eq!(critical.read(draining(3), at(100)), Turn::None);
        assert_eq!(critical.read(draining(2), at(110)), Turn::Held);
        assert!(critical.powering_off());
        assert_eq!(critical.left(at(110)), Some(HOLD));
        assert_eq!(critical.read(draining(1), at(120)), Turn::None);
        assert!(!critical.due(at(129)));
        assert!(critical.due(at(130)));
        critical.asked(true, at(130));
        assert_eq!(critical.phase(), Phase::Asked);
        // Under way: a charger plugged in now changes nothing.
        assert_eq!(critical.read(Supply::MAINS, at(131)), Turn::None);
        assert!(critical.powering_off());
        assert_eq!(critical.left(at(131)), None);
        assert!(!critical.due(at(200)));
    }

    #[test]
    fn a_reading_that_is_not_empty_calls_the_hold_off() {
        let mut critical = Critical::new(HOLD, AGAIN);
        critical.read(draining(2), at(0));
        assert_eq!(critical.read(draining(3), at(5)), Turn::CalledOff);
        assert_eq!(critical.phase(), Phase::Clear);
        // Held anew from the next empty reading, not from the first.
        assert_eq!(critical.read(draining(2), at(10)), Turn::Held);
        assert!(!critical.due(at(20)));
        assert_eq!(critical.read(Supply::MAINS, at(25)), Turn::CalledOff);
        // A charge not known is never empty.
        let unknown = Supply {
            mains: false,
            battery: Some(Battery {
                percent: None,
                charging: false,
            }),
        };
        assert_eq!(critical.read(unknown, at(30)), Turn::None);
    }

    #[test]
    fn a_refused_power_off_is_asked_again_after_its_pause() {
        let mut critical = Critical::new(HOLD, AGAIN);
        critical.read(draining(1), at(0));
        critical.asked(false, at(20));
        assert_eq!(
            critical.phase(),
            Phase::Held {
                due: at(25).awake,
                asleep: Duration::ZERO
            }
        );
        assert!(critical.due(at(25)));
        // Asked where nothing is held: nothing changes.
        let mut clear = Critical::new(HOLD, AGAIN);
        clear.asked(true, at(0));
        assert_eq!(clear.phase(), Phase::Clear);
    }
}

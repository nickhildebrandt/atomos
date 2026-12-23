// SPDX-License-Identifier: GPL-3.0-or-later

//! What the settings daemon reads of the machine's power service,
//! `de.ts13.atomos.Power` (decision 0202), and the battery's warning levels it
//! derives (decision 0215). The reader is the daemon's own, as the product
//! links no crate of the service's; its tests hold it to the replies the
//! service's own code writes, and run the service itself.
//!
//! **One reader of the batteries.** The power service reads the kernel's
//! `power_supply` class and takes the batteries together, as `UPower` does --
//! energies summed, a peripheral's battery left out, the machine on mains
//! where any outside supply is on line -- and the settings daemon asks it
//! rather than read them a second time: two readers of one truth would
//! disagree at the edges (a charger the one counts and the other does not).
//!
//! **The levels** are `UPower`'s defaults, as GNOME shows them
//! (`engine_device_warning_changed_cb` in gnome-settings-daemon; `UPower`'s
//! `PercentageLow`, `PercentageCritical` and `PercentageAction`): low at
//! 20 % and below, critical at 5 %, the action's at 2 %, and none while the
//! machine is on mains, a battery charges, or its charge is not known. The
//! action itself -- the machine powered off -- is the power service's, as
//! it was `UPower`'s (roadmap M22.73): it has to happen with no session too.

use serde_json::{Map, Value};

/// The interface's name.
pub const INTERFACE: &str = atomos_namespace::reverse_domain!("Power");

/// Where the power service listens.
pub const SOCKET: &str = atomos_namespace::varlink_socket!("atomos-power", "Power");

/// The method that answers the state, and again at each change.
pub const SUBSCRIBE: &str = atomos_namespace::reverse_domain!("Power", "Subscribe");

/// The charge at and below which a battery is low, in percent.
pub const LOW: u8 = 20;

/// The charge at and below which a battery is critically low.
pub const CRITICAL: u8 = 5;

/// The charge at and below which the machine is powered off.
pub const ACTION: u8 = 2;

/// Why the power service's state could not be read.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// A field missing, or of another type than the interface's.
    #[error("the power service's state has no {0} of its interface's type")]
    Field(&'static str),
}

/// The machine's power, as far as the settings daemon uses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Power {
    /// Whether an outside supply powers it.
    pub mains: bool,
    /// The batteries' charge in percent, where there is a battery that
    /// says it.
    pub percent: Option<u8>,
    /// Whether a battery is being charged.
    pub charging: bool,
    /// Whether the power-saver profile is in force, and why.
    pub saver: Saver,
}

/// Whether the power-saver profile is in force, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Saver {
    /// Another profile is.
    #[default]
    Off,
    /// The person chose it, or a program holds it.
    On,
    /// The power service placed it for the low battery (`lowBattery`),
    /// which the daemon's low-battery notice says.
    ForTheBattery,
}

impl Saver {
    /// Whether power-saver is in force.
    #[must_use]
    pub fn on(self) -> bool {
        self != Self::Off
    }
}

impl Power {
    /// The power a reply's `state` says.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a state of another shape than the interface's.
    pub fn of(parameters: &Map<String, Value>) -> Result<Self, Malformed> {
        let state = parameters
            .get("state")
            .and_then(Value::as_object)
            .ok_or(Malformed::Field("state"))?;
        let mains = state
            .get("mains")
            .and_then(Value::as_bool)
            .ok_or(Malformed::Field("mains"))?;
        let profile = state
            .get("profile")
            .and_then(Value::as_str)
            .ok_or(Malformed::Field("profile"))?;
        let low_battery = state
            .get("lowBattery")
            .and_then(Value::as_bool)
            .ok_or(Malformed::Field("lowBattery"))?;
        let (percent, charging) = match state.get("battery") {
            None | Some(Value::Null) => (None, false),
            Some(Value::Object(battery)) => {
                let percent = match battery.get("percent") {
                    None | Some(Value::Null) => None,
                    Some(percent) => Some(
                        percent
                            .as_u64()
                            .and_then(|percent| u8::try_from(percent).ok())
                            .filter(|percent| *percent <= 100)
                            .ok_or(Malformed::Field("battery.percent"))?,
                    ),
                };
                let charging = battery
                    .get("charging")
                    .and_then(Value::as_bool)
                    .ok_or(Malformed::Field("battery.charging"))?;
                (percent, charging)
            }
            Some(_) => return Err(Malformed::Field("battery")),
        };
        Ok(Self {
            mains,
            percent,
            charging,
            saver: match (profile == "power-saver", low_battery) {
                (false, _) => Saver::Off,
                (true, false) => Saver::On,
                (true, true) => Saver::ForTheBattery,
            },
        })
    }

    /// Whether the machine runs on its battery.
    #[must_use]
    pub const fn on_battery(&self) -> bool {
        !self.mains && self.percent.is_some() && !self.charging
    }

    /// How low the battery is.
    #[must_use]
    pub fn warning(&self) -> Warning {
        match self.percent.filter(|_| self.on_battery()) {
            Some(percent) if percent <= ACTION => Warning::Action,
            Some(percent) if percent <= CRITICAL => Warning::Critical,
            Some(percent) if percent <= LOW => Warning::Low,
            _ => Warning::None,
        }
    }
}

/// How low the battery is, in the order they come.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Warning {
    /// Not low, or not on battery.
    #[default]
    None,
    /// Low.
    Low,
    /// Critically low.
    Critical,
    /// Low enough that the machine is powered off.
    Action,
}

impl Warning {
    /// The word the journal and the interface say it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Low => "low",
            Self::Critical => "critical",
            Self::Action => "action",
        }
    }
}

#[cfg(test)]
mod tests {
    //! The warnings at `UPower`'s levels. What is read of the power
    //! service's state is held to the service's own code in
    //! `tests/power.rs`, which writes every state it reads.

    use proptest::prelude::*;

    use super::{Malformed, Power, Saver, Warning};

    #[test]
    fn the_levels_are_upower_s_and_none_on_mains_or_charging() {
        let at = |percent: u8, mains: bool, charging: bool| {
            Power {
                mains,
                percent: Some(percent),
                charging,
                ..Power::default()
            }
            .warning()
        };
        assert_eq!(at(21, false, false), Warning::None);
        assert_eq!(at(20, false, false), Warning::Low);
        assert_eq!(at(6, false, false), Warning::Low);
        assert_eq!(at(5, false, false), Warning::Critical);
        assert_eq!(at(3, false, false), Warning::Critical);
        assert_eq!(at(2, false, false), Warning::Action);
        assert_eq!(at(0, false, false), Warning::Action);
        assert_eq!(at(1, true, false), Warning::None);
        assert_eq!(at(1, false, true), Warning::None);
        let words: Vec<&str> = [
            Warning::None,
            Warning::Low,
            Warning::Critical,
            Warning::Action,
        ]
        .iter()
        .map(|warning| warning.word())
        .collect();
        assert_eq!(words, ["none", "low", "critical", "action"]);
    }

    #[test]
    fn power_saver_is_on_unless_off_and_a_refusal_names_its_field() {
        assert!(!Saver::Off.on());
        assert!(Saver::On.on());
        assert!(Saver::ForTheBattery.on());
        assert_eq!(
            Malformed::Field("mains").to_string(),
            "the power service's state has no mains of its interface's type"
        );
    }

    proptest! {
        #[test]
        fn a_lower_charge_never_warns_less(high in 0_u8..=100, drop in 0_u8..=100) {
            let low = high.saturating_sub(drop);
            let at = |percent| Power { mains: false, percent: Some(percent), ..Power::default() }.warning();
            prop_assert!(at(low) >= at(high));
        }
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-settings-daemon`: `plugins/power/gsd-power-manager.c`; ported to Rust, the
//! battery read from atomos's power service instead of `UPower`.
//!
//! What the settings daemon reads of the machine's power service,
//! `de.ts13.atomos.Power` (decision 0202), and the battery's warning levels it
//! derives (decision 0215). The reader is the daemon's own, as the product
//! links no crate of the service's; its tests hold it to the replies the
//! service's own code writes, and run the service itself.
//!
//! **One reader of the batteries.** The power service reads the kernel's
//! `power_supply` class and takes the batteries together, as `UPower` does --
//! energies summed, a peripheral's battery left out, the machine on battery
//! whenever one of its batteries discharges, whatever supply from outside
//! is online (decision 0448) -- and the settings daemon asks it
//! rather than read them a second time: two readers of one truth would
//! disagree at the edges (a charger the one counts and the other does not).
//!
//! **The levels** are `UPower`'s defaults, as GNOME shows them
//! (`engine_device_warning_changed_cb` in gnome-settings-daemon; `UPower`'s
//! `PercentageLow` and `PercentageCritical`): low at 20 % and below,
//! critical at 5 %, and none while the machine is on mains, a battery
//! charges, or its charge is not known. **The action's** -- the machine
//! powered off at 2 % -- is the power service's, as it was `UPower`'s
//! (roadmap M22.73): it has to happen with no session too. The daemon warns
//! of it while the service says it powers the machine off
//! (`poweringOff`), and not by a level of its own: the warning that the
//! machine is about to shut down is shown exactly while it is, held and
//! called off as the service holds and calls it off.

use atomos_catalogue::runtime::evaluate::battery_low;
use atomos_catalogue::status::Verdict;
use atomos_json::{Map, Value};

/// The interface's name.
pub const INTERFACE: &str = atomos_namespace::reverse_domain!("Power");

/// Where the power service listens.
pub const SOCKET: &str = atomos_namespace::varlink_socket!("atomos-power", "Power");

/// The method that answers the state, and again at each change.
pub const SUBSCRIBE: &str = atomos_namespace::reverse_domain!("Power", "Subscribe");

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
    /// Whether the power service powers the machine off, its battery
    /// empty.
    pub powering_off: bool,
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
        let powering_off = state
            .get("poweringOff")
            .and_then(Value::as_bool)
            .ok_or(Malformed::Field("poweringOff"))?;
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
            powering_off,
        })
    }

    /// Whether the machine runs on its battery.
    #[must_use]
    pub const fn on_battery(&self) -> bool {
        !self.mains && self.percent.is_some() && !self.charging
    }

    /// How low the battery is: the action's warning while the power
    /// service powers the machine off, whatever the charge it read last.
    #[must_use]
    pub fn warning(&self) -> Warning {
        if self.powering_off {
            return Warning::Action;
        }
        // The battery's row of the runtime catalogue, the one threshold of
        // a low battery (roadmap M7.18): its warning is low, its fault
        // critically low -- `UPower`'s own rule, which puts a battery at its
        // `PercentageCritical`, 5 % by default (`UPower.conf`), at
        // `UP_DEVICE_LEVEL_CRITICAL`, where the row's fault bound lies.
        match battery_low(self.percent, self.on_battery()).verdict {
            Verdict::Fault => Warning::Critical,
            Verdict::Warning => Warning::Low,
            Verdict::Fine | Verdict::Notice | Verdict::Unknown => Warning::None,
        }
    }
}

/// How low the battery is, in the order they come: `UPower`'s
/// `WarningLevel` (`UpDeviceLevel`), the protocol's word the shell's
/// battery indicator speaks -- a domain term of its own, apart from the
/// verdicts' scale (`atomos_catalogue::status::Verdict`, CONTRIBUTING's
/// glossary), so that its `critical` is `UPower`'s "critically low" and no
/// verdict's word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Warning {
    /// Not low, or not on battery.
    #[default]
    None,
    /// Low.
    Low,
    /// Critically low.
    Critical,
    /// Empty: the power service powers the machine off.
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
        // Empty by the charge alone is critical: the action's warning is
        // the power service's word that it powers the machine off.
        assert_eq!(at(1, false, false), Warning::Critical);
        assert_eq!(at(1, true, false), Warning::None);
        assert_eq!(at(1, false, true), Warning::None);
        let powering_off = |mains: bool, percent: Option<u8>| {
            Power {
                mains,
                percent,
                powering_off: true,
                ..Power::default()
            }
            .warning()
        };
        assert_eq!(powering_off(false, Some(1)), Warning::Action);
        // Under way after power was connected, or with the charge gone
        // unknown: still going down.
        assert_eq!(powering_off(true, Some(1)), Warning::Action);
        assert_eq!(powering_off(false, None), Warning::Action);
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
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_lower_charge_never_warns_less(high in 0_u8..=100, drop in 0_u8..=100) {
            let low = high.saturating_sub(drop);
            let at = |percent| Power { mains: false, percent: Some(percent), ..Power::default() }.warning();
            prop_assert!(at(low) >= at(high));
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A profile's row: the value of every knob the machine has, for a
//! profile on mains or on battery ([`row`]), and the row written, each
//! value read back and said met or not ([`apply`]) -- decision 0202.
//!
//! The values are power-profiles-daemon's (0.30), which the research
//! measured and found sound (location-and-power §4): it is the one
//! established daemon whose writes stay within what the firmware and the
//! kernel decide well, and the two drivers' authors recommend it.
//!
//! | Knob | power-saver | balanced | performance |
//! | --- | --- | --- | --- |
//! | energy-performance preference | `power` | `balance_performance`, on battery `balance_power` | `performance` |
//! | governor, `intel_pstate` | `powersave` | `powersave` | `powersave` (`performance` without a preference) |
//! | governor, `amd-pstate-epp` | `powersave` | `powersave` | `performance` |
//! | governor, any other driver | `schedutil` | `schedutil` | `performance` |
//! | boost | off | on | on |
//! | lowest frequency, `amd-pstate-epp` | the processor's lowest | the lowest that still saves | the lowest that still saves |
//! | energy-performance bias (Intel) | 15 | 6, on battery 8 | 0 |
//! | platform profile | `low-power`, `cool` or `quiet` | `balanced` | `performance` or `balanced-performance` |
//!
//! Two departures from power-profiles-daemon, each where it has nothing:
//! a driver whose governor decides the frequency gets `schedutil`, the
//! kernel's default, in the two saving profiles and `performance` in the
//! third, and its boost is switched as `amd-pstate-epp`'s is -- a
//! processor without a preference then still has three profiles.
//!
//! A governor is written before the preference: `amd-pstate-epp` refuses
//! any preference but `performance` under the `performance` governor.

use std::fmt;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_power_interface::profile::Profile;

use crate::machine::{self, Driver, Machine, Policy};

/// One knob's value: the file, relative to sysfs, and what is written.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Setting {
    /// The file.
    pub place: PathBuf,
    /// The value.
    pub value: String,
}

impl Setting {
    /// `value` for the file at `place`.
    fn of(place: impl Into<PathBuf>, value: impl Into<String>) -> Self {
        Self {
            place: place.into(),
            value: value.into(),
        }
    }
}

/// The governor `policy` gets in `profile`, where it offers it.
fn governor(policy: &Policy, profile: Profile) -> Option<&'static str> {
    let wanted = match (&policy.driver, profile) {
        (Driver::IntelPstate, Profile::Performance) if !policy.preference => "performance",
        (Driver::IntelPstate, _)
        | (Driver::AmdPstateEpp, Profile::PowerSaver | Profile::Balanced) => "powersave",
        (Driver::AmdPstateEpp | Driver::Governed(_), Profile::Performance) => "performance",
        (Driver::Governed(_), _) => "schedutil",
    };
    policy.offers(wanted).then_some(wanted)
}

/// The energy-performance preference in `profile`.
fn preference(profile: Profile, on_battery: bool) -> &'static str {
    match (profile, on_battery) {
        (Profile::PowerSaver, _) => "power",
        (Profile::Balanced, false) => "balance_performance",
        (Profile::Balanced, true) => "balance_power",
        (Profile::Performance, _) => "performance",
    }
}

/// The energy-performance bias in `profile`, 0 for performance to 15 for
/// power.
fn bias(profile: Profile, on_battery: bool) -> &'static str {
    match (profile, on_battery) {
        (Profile::PowerSaver, _) => "15",
        (Profile::Balanced, false) => "6",
        (Profile::Balanced, true) => "8",
        (Profile::Performance, _) => "0",
    }
}

/// The boost in `profile`.
fn boost(profile: Profile) -> &'static str {
    if profile == Profile::PowerSaver {
        "0"
    } else {
        "1"
    }
}

/// The platform profile's choice for `profile`: the first of the firmware's
/// that fits, and `balanced` where none does -- never the choice another
/// profile left.
fn platform(choices: &[String], profile: Profile) -> Option<&str> {
    let fitting: &[&str] = match profile {
        Profile::PowerSaver => &["low-power", "cool", "quiet", "balanced"],
        Profile::Balanced => &["balanced"],
        Profile::Performance => &["performance", "balanced-performance", "balanced"],
    };
    fitting
        .iter()
        .find(|choice| choices.iter().any(|offered| offered == *choice))
        .copied()
}

/// The profile a platform profile the firmware switched to by itself
/// stands for -- a maker's key, as power-profiles-daemon reads it: the
/// saving choices power-saver, `balanced` balanced, the fast ones
/// performance; none for a choice of the maker's own (`custom`).
#[must_use]
pub fn followed(choice: &str) -> Option<Profile> {
    match choice {
        "low-power" | "cool" | "quiet" => Some(Profile::PowerSaver),
        "balanced" => Some(Profile::Balanced),
        "performance" | "balanced-performance" => Some(Profile::Performance),
        _ => None,
    }
}

/// What `machine` has now under `sysfs` at the places balanced's row
/// writes, in its order: the settings its kernel and firmware chose, to be
/// written back once nothing is kept or held. A place that cannot be read
/// is left out.
#[must_use]
pub fn own(sysfs: &Path, machine: &Machine) -> Vec<Setting> {
    row(machine, Profile::Balanced, false)
        .into_iter()
        .filter_map(|setting| {
            machine::content(sysfs, &setting.place).map(|value| Setting {
                value: value.trim().to_owned(),
                place: setting.place,
            })
        })
        .collect()
}

/// The row of `profile` for `machine`, on battery or not, in the order it
/// is written.
#[must_use]
pub fn row(machine: &Machine, profile: Profile, on_battery: bool) -> Vec<Setting> {
    let mut row = Vec::new();
    for policy in &machine.policies {
        let place = policy.place();
        if let Some(governor) = governor(policy, profile) {
            row.push(Setting::of(place.join("scaling_governor"), governor));
        }
        if policy.preference {
            row.push(Setting::of(
                place.join("energy_performance_preference"),
                preference(profile, on_battery),
            ));
        }
        if policy.boost {
            row.push(Setting::of(place.join("boost"), boost(profile)));
        }
        if let Some((lowest, saving)) = policy.floor {
            let floor = if profile == Profile::PowerSaver {
                lowest
            } else {
                saving
            };
            row.push(Setting::of(
                place.join("scaling_min_freq"),
                floor.to_string(),
            ));
        }
    }
    if machine.boost && !machine.policies.iter().any(|policy| policy.boost) {
        row.push(Setting::of(machine::BOOST, boost(profile)));
    }
    for number in &machine.biased {
        row.push(Setting::of(
            machine::bias(*number),
            bias(profile, on_battery),
        ));
    }
    if let Some(choice) = machine
        .platform
        .as_deref()
        .and_then(|choices| platform(choices, profile))
    {
        row.push(Setting::of(machine::PLATFORM_PROFILE, choice));
    }
    row
}

/// The profiles `machine` offers: those whose row changes something, and
/// of the two outer ones only those whose row on mains differs from the
/// balanced one and writes the same files -- a profile that would change
/// nothing is not offered, nor one whose value balanced would not write
/// back (a governor the policy offers for one profile alone).
#[must_use]
pub fn offered(machine: &Machine) -> Vec<Profile> {
    let balanced = row(machine, Profile::Balanced, false);
    if balanced.is_empty() {
        return Vec::new();
    }
    let places = |row: &[Setting]| {
        row.iter()
            .map(|setting| setting.place.clone())
            .collect::<Vec<_>>()
    };
    Profile::ALL
        .into_iter()
        .filter(|profile| {
            let own = row(machine, *profile, false);
            *profile == Profile::Balanced || (own != balanced && places(&own) == places(&balanced))
        })
        .collect()
}

/// What writing one setting came to.
#[derive(Debug)]
pub enum Outcome {
    /// It reads back as written.
    Met,
    /// It reads back otherwise: the firmware or the kernel kept another
    /// value.
    Unmet(String),
    /// It could not be written or read back.
    Failed(std::io::Error),
}

/// One setting written, and what came of it.
#[derive(Debug)]
pub struct Applied {
    /// The setting.
    pub setting: Setting,
    /// What came of it.
    pub outcome: Outcome,
}

impl Applied {
    /// Whether it reads back as written.
    #[must_use]
    pub fn met(&self) -> bool {
        matches!(self.outcome, Outcome::Met)
    }
}

impl fmt::Display for Applied {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Setting { place, value } = &self.setting;
        match &self.outcome {
            Outcome::Met => write!(formatter, "{} is {value}", place.display()),
            Outcome::Unmet(read) => write!(
                formatter,
                "{} was set to {value} and reads {read}",
                place.display()
            ),
            Outcome::Failed(error) => write!(
                formatter,
                "{} could not be set to {value}: {}",
                place.display(),
                atomos_error::said(error)
            ),
        }
    }
}

/// `setting` written under `sysfs` in one write, as sysfs takes a value,
/// and read back.
fn written(sysfs: &Path, setting: &Setting) -> Outcome {
    let file = sysfs.join(&setting.place);
    let wrote = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&file)
        .and_then(|mut opened| opened.write_all(setting.value.as_bytes()));
    if let Err(error) = wrote {
        return Outcome::Failed(error);
    }
    match std::fs::read_to_string(&file) {
        Err(error) => Outcome::Failed(error),
        Ok(read) if read.trim() == setting.value => Outcome::Met,
        Ok(read) => Outcome::Unmet(read.trim().to_owned()),
    }
}

/// `row` written under `sysfs` in its order, every value read back.
#[must_use]
pub fn apply(sysfs: &Path, row: &[Setting]) -> Vec<Applied> {
    row.iter()
        .map(|setting| Applied {
            setting: setting.clone(),
            outcome: written(sysfs, setting),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_power_interface::profile::Profile;

    use super::{bias, boost, platform, preference};

    #[test]
    fn balanced_alone_leans_to_saving_on_battery() {
        for profile in [Profile::PowerSaver, Profile::Performance] {
            assert_eq!(preference(profile, false), preference(profile, true));
            assert_eq!(bias(profile, false), bias(profile, true));
        }
        assert_eq!(preference(Profile::Balanced, true), "balance_power");
        assert_eq!(bias(Profile::Balanced, true), "8");
        assert_eq!(boost(Profile::Balanced), "1");
    }

    #[test]
    fn the_platform_profile_takes_the_first_choice_that_fits() {
        let choices: Vec<String> = ["quiet", "cool", "balanced", "balanced-performance"]
            .map(str::to_owned)
            .to_vec();
        assert_eq!(platform(&choices, Profile::PowerSaver), Some("cool"));
        assert_eq!(
            platform(&choices, Profile::Performance),
            Some("balanced-performance")
        );
        assert_eq!(platform(&[], Profile::Balanced), None);
        let balanced = ["balanced".to_owned()];
        assert_eq!(platform(&balanced, Profile::Performance), Some("balanced"));
    }
}

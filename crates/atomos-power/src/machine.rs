// SPDX-License-Identifier: Apache-2.0

//! What the machine's hardware lets the power profiles change, found under
//! its sysfs: the processor's frequency policies -- the driver of each, its
//! governors, its energy-performance preference, its boost and its lowest
//! frequency --, the Intel energy-performance bias of each processor, the
//! firmware's platform profile, and two signs that performance is held
//! back: a `ThinkPad` on a lap, and an Intel processor whose turbo the
//! firmware switched off for heat (decision 0202).
//!
//! What it finds decides what the service does, never the machine's role
//! (Q-631): a server whose processor offers a preference has the profiles
//! a laptop has, and a virtual machine whose processor offers nothing has
//! none.
//!
//! Every place here is relative to the sysfs it is read under, `/sys` on a
//! machine and a directory of a test's in a test, so that the rows the
//! service writes are tested against the trees real machines have.

use std::path::{Path, PathBuf};

/// Where the frequency policies are listed.
pub const POLICIES: &str = "devices/system/cpu/cpufreq";

/// Where the processors are listed, each with its energy-performance bias.
pub const PROCESSORS: &str = "devices/system/cpu";

/// The firmware's platform profile (ACPI), and the choices it offers.
pub const PLATFORM_PROFILE: &str = "firmware/acpi/platform_profile";

/// The choices of [`PLATFORM_PROFILE`].
pub const PLATFORM_CHOICES: &str = "firmware/acpi/platform_profile_choices";

/// Whether a `ThinkPad` lies on a lap, which its firmware answers by holding
/// its power back (`thinkpad_acpi`'s `dytc_lapmode`).
pub const LAP: &str = "devices/platform/thinkpad_acpi/dytc_lapmode";

/// Whether an Intel processor's turbo is off; the service never writes it,
/// so where it reads 1 the firmware switched it off, for heat.
pub const NO_TURBO: &str = "devices/system/cpu/intel_pstate/no_turbo";

/// The boost of a driver that has one switch for every policy
/// (`acpi-cpufreq`).
pub const BOOST: &str = "devices/system/cpu/cpufreq/boost";

/// What of `/sys` the service may write, as its unit's `ReadWritePaths=`
/// names them: the file the unit module reads as it lays the unit, a path
/// a line below its comments, each place a row writes below one of them.
pub const WRITABLE: &str = include_str!("../data/writable");

/// The paths of [`WRITABLE`], as its unit names them: systemd's `-` before
/// one the machine may not have.
pub fn writable() -> impl Iterator<Item = &'static str> {
    WRITABLE
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

/// A frequency driver, of those the rows tell apart.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Driver {
    /// Intel's in active mode: the processor chooses its frequency by the
    /// preference it is given (`intel_pstate`).
    IntelPstate,
    /// AMD's in active mode (`amd-pstate-epp`).
    AmdPstateEpp,
    /// Any other: the kernel's governor chooses the frequency
    /// (`acpi-cpufreq`, `intel_cpufreq`, `amd-pstate`, `cppc_cpufreq`).
    Governed(String),
}

impl Driver {
    /// The driver the kernel names `name`.
    #[must_use]
    pub fn named(name: &str) -> Self {
        match name {
            "intel_pstate" => Self::IntelPstate,
            "amd-pstate-epp" => Self::AmdPstateEpp,
            other => Self::Governed(other.to_owned()),
        }
    }

    /// The name the kernel gives it.
    #[must_use]
    pub fn word(&self) -> &str {
        match self {
            Self::IntelPstate => "intel_pstate",
            Self::AmdPstateEpp => "amd-pstate-epp",
            Self::Governed(name) => name,
        }
    }

    /// Whether the processor chooses its frequency by a preference.
    #[must_use]
    pub fn preferential(&self) -> bool {
        matches!(self, Self::IntelPstate | Self::AmdPstateEpp)
    }
}

/// One frequency policy: the processors that share a clock.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Policy {
    /// Its number, `policyN`.
    pub number: u32,
    /// Its driver.
    pub driver: Driver,
    /// The governors it offers.
    pub governors: Vec<String>,
    /// Whether it has an energy-performance preference to write.
    pub preference: bool,
    /// Whether it has a boost of its own to switch.
    pub boost: bool,
    /// Its lowest frequency, and the lowest at which it still saves power
    /// per operation (`amd_pstate_lowest_nonlinear_freq`), in kHz: where
    /// both are said, the floor the profiles move between.
    pub floor: Option<(u64, u64)>,
}

impl Policy {
    /// Its directory, relative to sysfs.
    #[must_use]
    pub fn place(&self) -> PathBuf {
        Path::new(POLICIES).join(format!("policy{}", self.number))
    }

    /// Whether it offers `governor`.
    #[must_use]
    pub fn offers(&self, governor: &str) -> bool {
        self.governors.iter().any(|offered| offered == governor)
    }
}

/// What the machine's hardware lets the profiles change.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Machine {
    /// Its frequency policies, by number.
    pub policies: Vec<Policy>,
    /// The processors with an energy-performance bias, by number.
    pub biased: Vec<u32>,
    /// Whether one boost switch serves every policy.
    pub boost: bool,
    /// The platform profile's choices, where the firmware has one.
    pub platform: Option<Vec<String>>,
    /// Whether it can say it lies on a lap.
    pub lap: bool,
    /// Whether it can say its turbo is off.
    pub turbo: bool,
}

/// A held-back performance and why, as freedesktop's power-profiles-daemon
/// words it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Degraded {
    /// The machine lies on a lap and its firmware holds it cool.
    Lap,
    /// The firmware switched the turbo off, for heat.
    Heat,
}

impl Degraded {
    /// The word the interface writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Lap => "lap-detected",
            Self::Heat => "high-operating-temperature",
        }
    }
}

/// A file's content, its last newline taken off; none where it cannot be
/// read.
#[must_use]
pub fn content(sysfs: &Path, place: impl AsRef<Path>) -> Option<String> {
    std::fs::read_to_string(sysfs.join(place))
        .ok()
        .map(|text| text.trim_end_matches('\n').to_owned())
}

/// A number a file holds.
fn amount(sysfs: &Path, place: impl AsRef<Path>) -> Option<u64> {
    content(sysfs, place)?.trim().parse().ok()
}

/// The number at the end of `name`, after `prefix`.
fn numbered(name: &str, prefix: &str) -> Option<u32> {
    let digits = name.strip_prefix(prefix)?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The numbers of the entries of `directory` named `prefix` and a number.
fn listed(directory: &Path, prefix: &str) -> Vec<u32> {
    std::fs::read_dir(directory).map_or_else(
        |_| Vec::new(),
        |entries| {
            entries
                .flatten()
                .filter_map(|entry| numbered(&entry.file_name().to_string_lossy(), prefix))
                .collect()
        },
    )
}

/// Policy `number` as sysfs says it; none where it says no driver.
fn policy(sysfs: &Path, number: u32) -> Option<Policy> {
    let place = Path::new(POLICIES).join(format!("policy{number}"));
    let driver = Driver::named(content(sysfs, place.join("scaling_driver"))?.trim());
    let governors = content(sysfs, place.join("scaling_available_governors"))
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let floor = amount(sysfs, place.join("cpuinfo_min_freq"))
        .zip(amount(
            sysfs,
            place.join("amd_pstate_lowest_nonlinear_freq"),
        ))
        .filter(|_| sysfs.join(&place).join("scaling_min_freq").is_file());
    Some(Policy {
        number,
        preference: driver.preferential()
            && sysfs
                .join(&place)
                .join("energy_performance_preference")
                .is_file(),
        boost: sysfs.join(&place).join("boost").is_file(),
        driver,
        governors,
        floor,
    })
}

impl Machine {
    /// What `sysfs` says of the machine.
    #[must_use]
    pub fn found(sysfs: &Path) -> Self {
        let policies = listed(&sysfs.join(POLICIES), "policy")
            .into_iter()
            .filter_map(|number| policy(sysfs, number))
            .collect();
        let biased = listed(&sysfs.join(PROCESSORS), "cpu")
            .into_iter()
            .filter(|number| sysfs.join(bias(*number)).is_file())
            .collect();
        let platform = content(sysfs, PLATFORM_CHOICES)
            .filter(|_| sysfs.join(PLATFORM_PROFILE).is_file())
            .map(|choices| choices.split_whitespace().map(str::to_owned).collect());
        Self::of(
            policies,
            biased,
            sysfs.join(BOOST).is_file(),
            platform,
            (sysfs.join(LAP).is_file(), sysfs.join(NO_TURBO).is_file()),
        )
    }

    /// The machine of these parts, each list put in its numbers' order:
    /// the order a directory lists them in changes nothing (§5d rule 41).
    #[must_use]
    pub fn of(
        mut policies: Vec<Policy>,
        mut biased: Vec<u32>,
        boost: bool,
        platform: Option<Vec<String>>,
        (lap, turbo): (bool, bool),
    ) -> Self {
        policies.sort();
        biased.sort_unstable();
        Self {
            policies,
            biased,
            boost,
            platform,
            lap,
            turbo,
        }
    }

    /// What holds its performance back now, read from `sysfs`.
    #[must_use]
    pub fn degraded(&self, sysfs: &Path) -> Vec<Degraded> {
        let mut degraded = Vec::new();
        if self.lap && content(sysfs, LAP).as_deref().map(str::trim) == Some("1") {
            degraded.push(Degraded::Lap);
        }
        if self.turbo && content(sysfs, NO_TURBO).as_deref().map(str::trim) == Some("1") {
            degraded.push(Degraded::Heat);
        }
        degraded
    }
}

/// Where processor `number`'s energy-performance bias is, relative to
/// sysfs.
#[must_use]
pub fn bias(number: u32) -> PathBuf {
    Path::new(PROCESSORS).join(format!("cpu{number}/power/energy_perf_bias"))
}

#[cfg(test)]
mod tests {
    use super::{Degraded, Driver, numbered};

    #[test]
    fn a_number_follows_its_prefix_and_nothing_else() {
        assert_eq!(numbered("policy12", "policy"), Some(12));
        assert_eq!(numbered("policy", "policy"), None);
        assert_eq!(numbered("policy1a", "policy"), None);
        assert_eq!(numbered("cpufreq", "cpu"), None);
        assert_eq!(numbered("cpu99999999999", "cpu"), None);
    }

    #[test]
    fn a_driver_is_read_back_from_the_kernel_s_name() {
        for name in ["intel_pstate", "amd-pstate-epp", "acpi-cpufreq"] {
            assert_eq!(Driver::named(name).word(), name);
        }
        assert!(Driver::named("intel_pstate").preferential());
        assert!(Driver::named("amd-pstate-epp").preferential());
        assert!(!Driver::named("intel_cpufreq").preferential());
    }

    #[test]
    fn a_degradation_is_worded_as_power_profiles_daemon_words_it() {
        assert_eq!(Degraded::Lap.word(), "lap-detected");
        assert_eq!(Degraded::Heat.word(), "high-operating-temperature");
    }
}

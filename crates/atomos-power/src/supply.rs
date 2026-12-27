// SPDX-License-Identifier: Apache-2.0

//! The machine's power supplies, as the kernel's `power_supply` class says
//! them (`Documentation/ABI/testing/sysfs-class-power`): each supply's
//! `uevent` file read ([`read`]), and the supplies taken together into
//! what the policy needs ([`Supply::of`]) -- whether the machine runs on
//! mains, and how full its batteries are.
//!
//! Only the machine's own supplies count. A battery the kernel scopes to a
//! device (`POWER_SUPPLY_SCOPE=Device`: a mouse's, a headset's) powers that
//! device and not the machine, as `UPower` reads it too; a battery that
//! says it is not present is not there.
//!
//! Several batteries are one: their energies summed, as `UPower`'s
//! composite device sums them, so that a full small battery and an empty
//! large one read as mostly empty. Where a battery says no energy, its
//! charge is summed instead, and where it says neither, the percentages
//! the batteries say are averaged.

use std::fmt;
use std::io::Read as _;
use std::path::Path;

use atomos_catalogue::runtime::evaluate::battery_low;
use atomos_catalogue::status::Verdict;

/// The longest `uevent` file read: the kernel's own buffer for one
/// (`UEVENT_BUFFER_SIZE`) is 2,048 bytes.
pub const LONGEST: usize = 8192;

/// Where under the system's sysfs the supplies are listed.
pub const CLASS: &str = "class/power_supply";

/// The percentage at or below which a battery is empty and the machine is
/// powered off (roadmap M22.73): `UPower`'s `PercentageAction`.
pub const EMPTY: u8 = 2;

/// What a supply is, of what the policy tells apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// Power from outside the machine: mains through an adapter, a USB
    /// port, a dock or a wireless charger.
    Mains,
    /// A battery.
    Battery,
    /// Anything else the kernel names: an unknown supply, a UPS it drives.
    Other,
}

/// Whom a supply powers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    /// The machine, or the kernel does not say.
    System,
    /// A device attached to it: a mouse, a keyboard, a headset.
    Device,
}

/// What a battery says it is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Status {
    /// Being charged.
    Charging,
    /// Powering the machine.
    Discharging,
    /// Held where it is, the charger present: a charge limit, or full.
    NotCharging,
    /// Full.
    Full,
    /// The kernel does not know.
    Unknown,
}

/// An amount now and the amount when full, in the kernel's units -- µWh
/// for energy, µAh for charge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Amount {
    /// Now.
    pub now: u64,
    /// When full.
    pub full: u64,
}

/// One supply, as its `uevent` file says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Source {
    /// What it is.
    pub kind: Kind,
    /// Whom it powers.
    pub scope: Scope,
    /// Whether it supplies power now: said by a supply from outside.
    pub online: Option<bool>,
    /// Whether it is there: said by a battery that can be taken out.
    pub present: Option<bool>,
    /// What a battery says it is doing.
    pub status: Option<Status>,
    /// The percentage a battery says it holds.
    pub capacity: Option<u8>,
    /// Its energy.
    pub energy: Option<Amount>,
    /// Its charge.
    pub charge: Option<Amount>,
}

/// Why a `uevent` file could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Longer than any the kernel writes.
    #[error("it is {0} bytes long, and the kernel writes none longer than {LONGEST}")]
    TooLong(usize),
    /// A line that is no `KEY=value`.
    #[error("line {0} is no KEY=value")]
    Malformed(usize),
    /// A value that is no text.
    #[error("the value of {0} is no UTF-8 text")]
    NotText(String),
    /// A number that does not read.
    #[error("the value of {key} is no number: \"{value}\"")]
    Number {
        /// The key.
        key: String,
        /// Its value.
        value: String,
    },
    /// No `POWER_SUPPLY_TYPE`, which every supply has.
    #[error("it says no POWER_SUPPLY_TYPE")]
    Untyped,
}

/// The value of `key`, which is text.
fn text<'a>(key: &str, value: &'a [u8]) -> Result<&'a str, Error> {
    std::str::from_utf8(value).map_err(|_| Error::NotText(format!("POWER_SUPPLY_{key}")))
}

/// A number the kernel writes, read.
fn number(key: &str, value: &str) -> Result<u64, Error> {
    value.parse::<u64>().map_err(|_| Error::Number {
        key: key.to_owned(),
        value: value.to_owned(),
    })
}

/// A flag the kernel writes as `0` or `1`.
fn flag(key: &str, value: &str) -> Result<bool, Error> {
    Ok(number(key, value)? != 0)
}

/// What a supply is, by the type the kernel names (`power_supply_type_text`).
fn kind(value: &str) -> Kind {
    match value {
        "Battery" => Kind::Battery,
        "Mains" | "Wireless" | "BrickID" => Kind::Mains,
        usb if usb.starts_with("USB") => Kind::Mains,
        _ => Kind::Other,
    }
}

/// A battery's status, by the word the kernel writes (`power_supply_status_text`).
fn status(value: &str) -> Status {
    match value {
        "Charging" => Status::Charging,
        "Discharging" => Status::Discharging,
        "Not charging" => Status::NotCharging,
        "Full" => Status::Full,
        _ => Status::Unknown,
    }
}

/// One supply's `uevent` file, `POWER_SUPPLY_*` lines among others; the
/// keys it does not need are passed over, and so is an empty line.
///
/// # Errors
///
/// [`Error`], naming the line or the key that does not read.
pub fn read(input: &[u8]) -> Result<Source, Error> {
    if input.len() > LONGEST {
        return Err(Error::TooLong(input.len()));
    }
    let mut kind_said = None;
    let mut source = Source {
        kind: Kind::Other,
        scope: Scope::System,
        online: None,
        present: None,
        status: None,
        capacity: None,
        energy: None,
        charge: None,
    };
    let (mut energy, mut charge) = ((None, None), (None, None));
    for (index, line) in input.split(|byte| *byte == b'\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        let Some(equals) = line.iter().position(|byte| *byte == b'=') else {
            return Err(Error::Malformed(index + 1));
        };
        let (key, value) = (&line[..equals], &line[equals + 1..]);
        let Some(key) = key.strip_prefix(b"POWER_SUPPLY_") else {
            continue;
        };
        let key = String::from_utf8_lossy(key);
        let field = |value| text(&key, value);
        match &*key {
            "TYPE" => kind_said = Some(kind(field(value)?)),
            "SCOPE" if field(value)? == "Device" => source.scope = Scope::Device,
            "ONLINE" => source.online = Some(flag(&key, field(value)?)?),
            "PRESENT" => source.present = Some(flag(&key, field(value)?)?),
            "STATUS" => source.status = Some(status(field(value)?)),
            "CAPACITY" => {
                let percent = number(&key, field(value)?)?.min(100);
                source.capacity = Some(u8::try_from(percent).unwrap_or(100));
            }
            "ENERGY_NOW" => energy.0 = Some(number(&key, field(value)?)?),
            "ENERGY_FULL" => energy.1 = Some(number(&key, field(value)?)?),
            "CHARGE_NOW" => charge.0 = Some(number(&key, field(value)?)?),
            "CHARGE_FULL" => charge.1 = Some(number(&key, field(value)?)?),
            _ => {}
        }
    }
    source.kind = kind_said.ok_or(Error::Untyped)?;
    source.energy = amount(energy);
    source.charge = amount(charge);
    Ok(source)
}

/// An amount, where both halves are said and the full one is not nought.
fn amount(said: (Option<u64>, Option<u64>)) -> Option<Amount> {
    match said {
        (Some(now), Some(full)) if full > 0 => Some(Amount { now, full }),
        _ => None,
    }
}

/// The machine's batteries, taken together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Battery {
    /// How full they are, in percent; none where none says.
    pub percent: Option<u8>,
    /// Whether one of them is being charged.
    pub charging: bool,
}

/// What powers the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Supply {
    /// Whether it runs on power from outside: true for a machine with no
    /// battery of its own.
    pub mains: bool,
    /// Its batteries, where it has one.
    pub battery: Option<Battery>,
}

impl Supply {
    /// A machine with no battery, on mains.
    pub const MAINS: Self = Self {
        mains: true,
        battery: None,
    };

    /// The supplies `sources` taken together. The order they come in
    /// changes nothing: every sum and test is over them all (§5d rule 41).
    #[must_use]
    pub fn of(sources: &[Source]) -> Self {
        let own = |source: &&Source| source.scope == Scope::System;
        let batteries: Vec<&Source> = sources
            .iter()
            .filter(own)
            .filter(|source| source.kind == Kind::Battery && source.present != Some(false))
            .collect();
        let outside: Vec<&Source> = sources
            .iter()
            .filter(own)
            .filter(|source| source.kind == Kind::Mains)
            .collect();
        // On battery only where a battery discharges and no supply from
        // outside is on line, as UPower decides: a battery charging, full
        // or held says power comes from outside, whatever is listed.
        let mains = outside.iter().any(|source| source.online == Some(true))
            || !batteries
                .iter()
                .any(|battery| battery.status == Some(Status::Discharging));
        if batteries.is_empty() {
            return Self {
                mains: true,
                battery: None,
            };
        }
        Self {
            mains,
            battery: Some(Battery {
                percent: percent(&batteries),
                charging: batteries
                    .iter()
                    .any(|battery| battery.status == Some(Status::Charging)),
            }),
        }
    }

    /// Whether the machine runs on its batteries.
    #[must_use]
    pub fn on_battery(&self) -> bool {
        !self.mains && self.battery.is_some()
    }

    /// Whether it runs on batteries whose charge is low (P-5, Q-631): at
    /// or past the warning of the battery's row of the runtime catalogue,
    /// the one threshold of a low battery (roadmap M7.18). A battery whose
    /// charge is not known is never low.
    #[must_use]
    pub fn low(&self) -> bool {
        let percent = self.battery.and_then(|battery| battery.percent);
        matches!(
            battery_low(percent, self.on_battery()).verdict,
            Verdict::Warning | Verdict::Fault
        )
    }

    /// Whether it runs on batteries at [`EMPTY`] percent or less: a
    /// battery whose charge is not known is never empty.
    #[must_use]
    pub fn empty(&self) -> bool {
        self.at_most(EMPTY)
    }

    /// Whether it runs on batteries that say `percent` or less.
    fn at_most(self, percent: u8) -> bool {
        self.on_battery()
            && self
                .battery
                .and_then(|battery| battery.percent)
                .is_some_and(|charge| charge <= percent)
    }
}

/// How full `batteries` are together: their energies summed where every
/// one says its energy, their charges where every one says its charge,
/// and otherwise the mean of what each says of itself.
fn percent(batteries: &[&Source]) -> Option<u8> {
    let summed = |amounts: Option<Vec<Amount>>| {
        amounts.and_then(|amounts| {
            let (now, full) = amounts
                .iter()
                .fold((0_u128, 0_u128), |(now, full), amount| {
                    (now + u128::from(amount.now), full + u128::from(amount.full))
                });
            share(now, full)
        })
    };
    let energies = batteries.iter().map(|battery| battery.energy).collect();
    let charges = batteries.iter().map(|battery| battery.charge).collect();
    summed(energies).or_else(|| summed(charges)).or_else(|| {
        let each: Vec<u128> = batteries
            .iter()
            .filter_map(|battery| {
                battery
                    .energy
                    .or(battery.charge)
                    .and_then(|amount| share(u128::from(amount.now), u128::from(amount.full)))
                    .or(battery.capacity)
                    .map(u128::from)
            })
            .collect();
        share(each.iter().sum(), u128::try_from(each.len()).ok()? * 100)
    })
}

/// `now` of `full` in whole percent, rounded to the nearest and at most a
/// hundred; none where `full` is nought.
fn share(now: u128, full: u128) -> Option<u8> {
    if full == 0 {
        return None;
    }
    let percent = ((now * 200 + full) / (full * 2)).min(100);
    u8::try_from(percent).ok()
}

/// A supply the reading passed over, and why.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// The file could not be read.
    #[error("the power supply {0} could not be read")]
    Io(String, #[source] std::io::Error),
    /// It could not be understood.
    #[error("the power supply {0} could not be understood")]
    Malformed(String, #[source] Error),
}

impl fmt::Display for Supply {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mains = if self.mains { "on mains" } else { "on battery" };
        match self.battery {
            None => formatter.write_str("on mains, without a battery"),
            Some(Battery {
                percent: Some(percent),
                charging,
            }) => write!(
                formatter,
                "{mains}, the battery at {percent} %{}",
                if charging { ", charging" } else { "" }
            ),
            Some(Battery { percent: None, .. }) => {
                write!(formatter, "{mains}, the battery's charge unknown")
            }
        }
    }
}

/// Every supply listed under `sysfs`'s [`CLASS`], read: the supplies
/// understood, and those passed over with why. The listing's order changes
/// nothing (§5d rule 41): [`Supply::of`] takes them in any.
#[must_use]
pub fn listed(sysfs: &Path) -> (Vec<Source>, Vec<Unread>) {
    let (mut sources, mut unread) = (Vec::new(), Vec::new());
    let Ok(entries) = std::fs::read_dir(sysfs.join(CLASS)) else {
        // No class at all: a kernel built without it, a container.
        return (sources, unread);
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let mut bytes = Vec::new();
        let read_whole = std::fs::File::open(entry.path().join("uevent"))
            .and_then(|file| file.take(LONGEST as u64 + 1).read_to_end(&mut bytes));
        match read_whole {
            Err(error) => unread.push(Unread::Io(name, error)),
            Ok(_) => match read(&bytes) {
                Ok(source) => sources.push(source),
                Err(error) => unread.push(Unread::Malformed(name, error)),
            },
        }
    }
    (sources, unread)
}

#[cfg(test)]
mod tests {
    use super::{Amount, Error, Kind, Scope, Source, Status, Supply, read, share};

    #[test]
    fn a_laptop_battery_s_file_reads_whole() {
        let source = read(
            b"DEVTYPE=power_supply\nPOWER_SUPPLY_NAME=BAT0\nPOWER_SUPPLY_TYPE=Battery\n\
              POWER_SUPPLY_STATUS=Discharging\nPOWER_SUPPLY_PRESENT=1\n\
              POWER_SUPPLY_ENERGY_FULL=50000000\nPOWER_SUPPLY_ENERGY_NOW=9000000\n\
              POWER_SUPPLY_CAPACITY=18\nPOWER_SUPPLY_MODEL_NAME=\xff\xfe\n",
        );
        assert_eq!(
            source,
            Ok(Source {
                kind: Kind::Battery,
                scope: Scope::System,
                online: None,
                present: Some(true),
                status: Some(Status::Discharging),
                capacity: Some(18),
                energy: Some(Amount {
                    now: 9_000_000,
                    full: 50_000_000
                }),
                charge: None,
            })
        );
    }

    #[test]
    fn each_malformation_is_named() {
        assert_eq!(read(b"POWER_SUPPLY_TYPE"), Err(Error::Malformed(1)));
        assert_eq!(read(b"POWER_SUPPLY_NAME=AC\n"), Err(Error::Untyped));
        assert_eq!(
            read(b"POWER_SUPPLY_TYPE=Mains\nPOWER_SUPPLY_ONLINE=yes\n"),
            Err(Error::Number {
                key: "ONLINE".to_owned(),
                value: "yes".to_owned()
            })
        );
        assert_eq!(
            read(b"POWER_SUPPLY_TYPE=\xc3"),
            Err(Error::NotText("POWER_SUPPLY_TYPE".to_owned()))
        );
        assert_eq!(read(&[b'\n'; 8193]), Err(Error::TooLong(8193)));
    }

    #[test]
    fn a_share_is_rounded_to_the_nearest_percent() {
        assert_eq!(share(1, 3), Some(33));
        assert_eq!(share(2, 3), Some(67));
        assert_eq!(share(1, 200), Some(1));
        assert_eq!(share(5, 4), Some(100));
        assert_eq!(share(1, 0), None);
    }

    #[test]
    fn a_machine_without_supplies_runs_on_mains() {
        assert_eq!(Supply::of(&[]), Supply::MAINS);
        assert!(!Supply::MAINS.on_battery());
        assert!(!Supply::MAINS.low());
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The machine's power supplies, as the kernel's `power_supply` class says
//! them (`Documentation/ABI/testing/sysfs-class-power`): each supply's
//! `uevent` file read ([`read`]), and the supplies taken together into what
//! the policy needs ([`Supply::of`]) -- whether the machine runs on mains,
//! whether a supply from outside is online, and how full its batteries are.
//! A battery's charge control -- the thresholds its charging stops and
//! starts at, how it is to charge, and whether the thresholds are in force
//! -- is read from the files of their own beside it
//! (`charge_control_end_threshold`, `charge_control_start_threshold`,
//! `charge_behaviour`, `charge_types` or `charge_type`): a firmware driver
//! that adds them through the ACPI battery's hooks writes them there and in
//! no `uevent` line, and every driver's property is such a file too
//! ([`threshold`], [`behaviour`], [`charge_type`]). What the batteries hold
//! and how fast that changes is the fuel gauge's ([`crate::gauge`]).
//!
//! Only the machine's own supplies count (amended 2027-01-01, the finding
//! attack-r70-1): a supply whose device the machine's firmware places in
//! the machine, by the one fact of a device's place
//! ([`atomos_device_place::part_of_the_machine`]) -- an ACPI battery or
//! adapter, UCSI's and the embedded controller's supplies, a fuel gauge on
//! the machine's own bus. A supply whose device a person plugs in, pairs
//! or tunnels, or that has none, is left out whatever it says, and said
//! once where its scope would not leave it out ([`Excluded`]): a driver may
//! leave its scope unsaid, and the kernel then calls it the system's -- a
//! 1-Wire adapter at any USB port brings a battery-monitor chip's
//! `ds2760_battery`, which says `Discharging` and the chip's charge. Of the
//! machine's, a battery the kernel scopes to a device
//! (`POWER_SUPPLY_SCOPE=Device`: a built-in stylus's) powers that device
//! and not the machine, as `UPower` reads it too; a battery that says it
//! is not present is not there.
//!
//! Several batteries are one: their energies summed, as `UPower`'s
//! composite device sums them, so that a full small battery and an empty
//! large one read as mostly empty. Where a battery says no energy, its
//! charge is summed instead, and where it says neither, the percentages
//! the batteries say are averaged.
//!
//! **The machine is on battery whenever one of its batteries drains**
//! (decision 0448, amending 0202's rule, which was `UPower`'s), whatever
//! supply from outside is online ([`Source::drains`]): a charger too weak
//! for the load -- a computer's USB port, a phone's charger -- is online
//! while the battery runs down, and a machine called "on mains" then would
//! give no low battery's hold, no notice and no power-off at
//! [`EMPTY`] percent, and die unordered. A battery drains where it says
//! `Discharging`, except where a supply from outside is online and its
//! charge stands above its end threshold in force: its firmware discharges
//! it down to that limit, by design, and power comes from outside again
//! there. A battery whose status is `Unknown`, or that says none, is read
//! by what it says: it does not discharge. One reading cannot tell a
//! falling charge from a steady one, and a battery that says `Unknown`
//! behind a charger the kernel does not list -- a dead one at nought, say
//! -- would otherwise have the machine powered off at every start.
//! Charging, full or not charging, a battery says power comes from outside,
//! whether its charger is listed or not (some USB-C ones are not). That a
//! supply from outside is online is said beside the fact
//! ([`Supply::outside`]), so that the person can be told a charger is
//! connected and the battery still drains.

use std::fmt;
use std::path::Path;

use atomos_catalogue::runtime::evaluate::battery_low;
use atomos_catalogue::status::Verdict;
use atomos_syscall_process::bounded;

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

/// Whether a supply is the machine's, by its device's place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Place {
    /// Its device is part of the machine: the firmware places it there.
    Machine,
    /// Its device is not known to be part of the machine: a person plugs
    /// it in, pairs or tunnels it, it has none, or its place was not read
    /// -- as [`read`] leaves every supply, the `uevent` saying no place.
    Apart,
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

/// How a battery is to charge, as the person or the firmware set it
/// (`charge_behaviour`; `power_supply_charge_behaviour_text`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Behaviour {
    /// Charged as its thresholds say.
    Auto,
    /// Not charged while the charger is present.
    InhibitCharge,
    /// Not charged while the machine is awake.
    InhibitChargeAwake,
    /// Discharged, the charger present.
    ForceDischarge,
}

/// How a battery is charged, as its firmware says
/// (`charge_types`, `charge_type`; `power_supply_charge_type_text`): only
/// `Custom` charges by the thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChargeType {
    /// The firmware does not know.
    Unknown,
    /// Not charged at all (`N/A`).
    NotApplicable,
    /// A trickle.
    Trickle,
    /// Fast.
    Fast,
    /// The firmware's standard way.
    Standard,
    /// The firmware's own adaptive way.
    Adaptive,
    /// By the thresholds `charge_control_start_threshold` and
    /// `charge_control_end_threshold`.
    Custom,
    /// To a level the firmware keeps for a long life (`Long Life`).
    LongLife,
    /// Powered past the battery.
    Bypass,
}

/// A battery's charge control, each part where the battery offers it:
/// the percentage its charging stops at and the one it starts again
/// below, how it is to charge, and the charge type that says whether the
/// thresholds are in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Control {
    /// `charge_control_start_threshold`.
    pub start: Option<u8>,
    /// `charge_control_end_threshold`.
    pub end: Option<u8>,
    /// `charge_behaviour`.
    pub behaviour: Option<Behaviour>,
    /// `charge_types`, or `charge_type` where it offers no `charge_types`.
    pub charge_type: Option<ChargeType>,
}

impl Control {
    /// A battery that offers no charge control.
    pub const NONE: Self = Self {
        start: None,
        end: None,
        behaviour: None,
        charge_type: None,
    };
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
    /// Whether it is the machine's, by its device's place ([`listed`]).
    pub place: Place,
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
    /// The power it gives or takes now, in µW, whichever way it flows.
    pub power: Option<u64>,
    /// The current it gives or takes now, in µA, whichever way it flows.
    pub current: Option<u64>,
    /// Its voltage now, in µV.
    pub voltage: Option<u64>,
    /// Its charge control, from the files beside its `uevent` ([`listed`]).
    pub control: Control,
}

atomos_error::error! {
    /// Why a `uevent` file could not be read.
    #[derive(Debug, Clone, PartialEq, Eq)]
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
        /// A word the kernel does not name for the file's values: none in
        /// brackets among several, or one the kernel does not write.
        #[error("\"{word}\" is no value of {file} the kernel names")]
        Word {
            /// The file.
            file: &'static str,
            /// What it says.
            word: String,
        },
    }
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

/// A number the kernel writes signed -- a power or a current, negative
/// where some drivers say a battery discharges, and a voltage, which no
/// driver should write negative -- read as its magnitude, as `UPower`
/// reads them, so that a sign no battery's charge depends on never costs
/// the battery's reading.
fn magnitude(key: &str, value: &str) -> Result<u64, Error> {
    value
        .parse::<i64>()
        .map(i64::unsigned_abs)
        .map_err(|_| Error::Number {
            key: key.to_owned(),
            value: value.to_owned(),
        })
}

/// A percentage the kernel writes, at most a hundred.
fn percentage(key: &str, value: &str) -> Result<u8, Error> {
    Ok(u8::try_from(number(key, value)?.min(100)).unwrap_or(100))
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
/// keys it does not need are passed over, and so is an empty line. The
/// file says no place: the supply is [`Place::Apart`] until [`listed`]
/// finds its device in the machine.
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
        place: Place::Apart,
        scope: Scope::System,
        online: None,
        present: None,
        status: None,
        capacity: None,
        energy: None,
        charge: None,
        power: None,
        current: None,
        voltage: None,
        control: Control::NONE,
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
            "CAPACITY" => source.capacity = Some(percentage(&key, field(value)?)?),
            "ENERGY_NOW" => energy.0 = Some(number(&key, field(value)?)?),
            "ENERGY_FULL" => energy.1 = Some(number(&key, field(value)?)?),
            "CHARGE_NOW" => charge.0 = Some(number(&key, field(value)?)?),
            "CHARGE_FULL" => charge.1 = Some(number(&key, field(value)?)?),
            "POWER_NOW" => source.power = Some(magnitude(&key, field(value)?)?),
            "CURRENT_NOW" => source.current = Some(magnitude(&key, field(value)?)?),
            "VOLTAGE_NOW" => source.voltage = Some(magnitude(&key, field(value)?)?),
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

/// A threshold file's text, which the kernel ends with a newline.
fn attribute<'a>(name: &str, input: &'a [u8]) -> Result<&'a str, Error> {
    if input.len() > LONGEST {
        return Err(Error::TooLong(input.len()));
    }
    std::str::from_utf8(input)
        .map(str::trim)
        .map_err(|_| Error::NotText(name.to_owned()))
}

/// The file of a battery's threshold, `charge_control_start_threshold` or
/// `charge_control_end_threshold`: a percentage, at most a hundred.
///
/// # Errors
///
/// [`Error`], where it is no number.
pub fn threshold(input: &[u8]) -> Result<u8, Error> {
    percentage(THRESHOLD, attribute(THRESHOLD, input)?)
}

/// What a threshold is called where its value does not read.
const THRESHOLD: &str = "charge_control_threshold";

/// The value in force of a file that lists every value offered, the one
/// in force in brackets (`charge_behaviour`, `charge_types`), or says the
/// one in force alone (`charge_type`); a word may hold a space
/// (`Long Life`).
fn chosen(text: &str) -> &str {
    text.split_once('[')
        .and_then(|(_, rest)| rest.split_once(']'))
        .map_or(text, |(inside, _)| inside)
}

/// The file of a battery's `charge_behaviour`: every behaviour the
/// battery offers, the one in force in brackets, or the one in force
/// alone.
///
/// # Errors
///
/// [`Error::Word`], where none is in force or it is none the kernel names.
pub fn behaviour(input: &[u8]) -> Result<Behaviour, Error> {
    const FILE: &str = "charge_behaviour";
    match chosen(attribute(FILE, input)?) {
        "auto" => Ok(Behaviour::Auto),
        "inhibit-charge" => Ok(Behaviour::InhibitCharge),
        "inhibit-charge-awake" => Ok(Behaviour::InhibitChargeAwake),
        "force-discharge" => Ok(Behaviour::ForceDischarge),
        other => Err(Error::Word {
            file: FILE,
            word: other.to_owned(),
        }),
    }
}

/// The file of a battery's `charge_types` -- every type it offers, the
/// one in force in brackets -- or `charge_type`, the one in force alone.
///
/// # Errors
///
/// [`Error::Word`], where none is in force or it is none the kernel names.
pub fn charge_type(input: &[u8]) -> Result<ChargeType, Error> {
    const FILE: &str = "charge_type";
    match chosen(attribute(FILE, input)?) {
        "Unknown" => Ok(ChargeType::Unknown),
        "N/A" => Ok(ChargeType::NotApplicable),
        "Trickle" => Ok(ChargeType::Trickle),
        "Fast" => Ok(ChargeType::Fast),
        "Standard" => Ok(ChargeType::Standard),
        "Adaptive" => Ok(ChargeType::Adaptive),
        "Custom" => Ok(ChargeType::Custom),
        "Long Life" => Ok(ChargeType::LongLife),
        "Bypass" => Ok(ChargeType::Bypass),
        other => Err(Error::Word {
            file: FILE,
            word: other.to_owned(),
        }),
    }
}

/// The machine's own batteries among `sources`: those the firmware places
/// in the machine, that power it and not a device of its, and that are
/// there.
#[must_use]
pub fn batteries(sources: &[Source]) -> Vec<&Source> {
    sources
        .iter()
        .filter(|source| {
            source.owned() && source.kind == Kind::Battery && source.present != Some(false)
        })
        .collect()
}

/// Whether a supply from outside the machine among `sources` is online:
/// an adapter, a USB port, a dock or a wireless charger of the machine's
/// own, the firmware placing it in the machine, that says it supplies
/// power now.
#[must_use]
pub fn outside(sources: &[Source]) -> bool {
    sources
        .iter()
        .any(|source| source.owned() && source.kind == Kind::Mains && source.online == Some(true))
}

impl Source {
    /// Whether it is the machine's own: placed in the machine by its
    /// firmware first, and then powering the machine, not a device of its.
    #[must_use]
    pub fn owned(&self) -> bool {
        self.place == Place::Machine && self.scope == Scope::System
    }

    /// How full it says it is, in whole percent rounded to the nearest:
    /// its energy's share of full, its charge's where it says no energy,
    /// and its capacity where it says neither; none where it says none.
    #[must_use]
    pub fn percent(&self) -> Option<u8> {
        self.energy
            .or(self.charge)
            .and_then(|amount| share(u128::from(amount.now), u128::from(amount.full)))
            .or(self.capacity)
    }

    /// Whether its thresholds are in force: it says no charge type, or
    /// `Custom`, the one that charges by them, as the kernel's ABI says --
    /// a Dell's stored thresholds stand idle while it charges `Standard`.
    fn by_thresholds(&self) -> bool {
        self.control
            .charge_type
            .is_none_or(|charge_type| charge_type == ChargeType::Custom)
    }

    /// The percentage its charging stops at: its end threshold where that
    /// is in force and below a hundred, and a hundred otherwise.
    #[must_use]
    pub fn end(&self) -> u8 {
        self.control
            .end
            .filter(|end| *end < 100 && self.by_thresholds())
            .unwrap_or(100)
    }

    /// Whether its charge stands above `percent` of full: exactly, by its
    /// energy or its charge where it says one, and otherwise by its
    /// capacity; not where it says none.
    fn above(&self, percent: u8) -> bool {
        match self.energy.or(self.charge).filter(|amount| amount.full > 0) {
            Some(amount) => {
                u128::from(amount.now) * 100 > u128::from(amount.full) * u128::from(percent)
            }
            None => self.capacity.is_some_and(|capacity| capacity > percent),
        }
    }

    /// Whether the machine draws its power from it, `outside` whether a
    /// supply from outside is online ([`outside`]): where it discharges,
    /// unless a supply from outside is online and its charge stands above
    /// its end threshold in force -- its firmware discharging it down to
    /// that limit, after which power comes from outside again. A battery
    /// that says another status, `Unknown` or none, does not drain.
    #[must_use]
    pub fn drains(&self, outside: bool) -> bool {
        self.status == Some(Status::Discharging)
            && !(outside && self.end() < 100 && self.above(self.end()))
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
    /// Whether it runs on power from outside: none of its batteries
    /// drains ([`Source::drains`]); true for a machine with no battery of
    /// its own.
    pub mains: bool,
    /// Whether a supply from outside is online ([`outside`]), whether or
    /// not it powers the machine: online while the machine is on battery,
    /// it is too weak for the load.
    pub outside: bool,
    /// Its batteries, where it has one.
    pub battery: Option<Battery>,
}

impl Supply {
    /// A machine with no battery and no supply listed, on mains: what the
    /// kernel lists of most desktops, whose power supply it does not see.
    pub const MAINS: Self = Self {
        mains: true,
        outside: false,
        battery: None,
    };

    /// The supplies `sources` taken together. The order they come in
    /// changes nothing: every sum and test is over them all (§5d rule 41).
    #[must_use]
    pub fn of(sources: &[Source]) -> Self {
        let batteries = batteries(sources);
        let outside = outside(sources);
        if batteries.is_empty() {
            return Self {
                mains: true,
                outside,
                battery: None,
            };
        }
        Self {
            mains: !batteries.iter().any(|battery| battery.drains(outside)),
            outside,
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
            .filter_map(|battery| battery.percent().map(u128::from))
            .collect();
        share(each.iter().sum(), u128::try_from(each.len()).ok()? * 100)
    })
}

/// `now` of `full` in whole percent, rounded to the nearest and at most a
/// hundred; none where `full` is nought.
pub(crate) fn share(now: u128, full: u128) -> Option<u8> {
    if full == 0 {
        return None;
    }
    let percent = ((now * 200 + full) / (full * 2)).min(100);
    u8::try_from(percent).ok()
}

atomos_error::error! {
    /// A supply the reading passed over, and why.
    #[derive(Debug)]
    pub enum Unread {
        /// The file could not be read.
        #[error("the power supply {0} could not be read")]
        Io(String, #[source] std::io::Error),
        /// It could not be understood.
        #[error("the power supply {0} could not be understood")]
        Malformed(String, #[source] Error),
        /// Where its device is could not be read: the supply is read, and left
        /// out of the machine's.
        #[error("the power supply {0} is left out of the machine's")]
        Place(String, #[source] atomos_device_place::Error),
        /// A file of its charge control could not be read: the supply is read
        /// without that part.
        #[error("the charge control {1} of the power supply {0} could not be read")]
        ControlIo(String, &'static str, #[source] std::io::Error),
        /// A file of its charge control could not be understood: the supply
        /// is read without that part.
        #[error("the charge control {1} of the power supply {0} could not be understood")]
        ControlMalformed(String, &'static str, #[source] Error),
    }
}

atomos_error::error! {
    /// A supply left out of the machine's, its device placed outside the
    /// machine or nowhere ([`Place::Apart`]), and why.
    #[error("the power supply {name} is not the machine's and does not count")]
    #[derive(Debug)]
    pub struct Excluded {
        /// Its name under the class.
        pub name: String,
        /// Why its device is not part of the machine.
        #[source]
        pub source: atomos_device_place::Error,
    }
}

/// What [`listed`] found: every supply understood, the machine's and those
/// left out alike, each with its place; those left out by their place
/// alone -- not scoped to a device, which leaves a supply out as ever --,
/// each with why; and those passed over, each with why.
#[derive(Debug, Default)]
pub struct Listed {
    /// Every supply understood, each with its place ([`Source::place`]).
    pub sources: Vec<Source>,
    /// The supplies among them not placed in the machine, and not scoped
    /// to a device, and why.
    pub excluded: Vec<Excluded>,
    /// The supplies, or parts of them, that could not be read.
    pub unread: Vec<Unread>,
}

impl fmt::Display for Supply {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mains = match (self.mains, self.outside) {
            (true, _) => "on mains",
            (false, false) => "on battery",
            (false, true) => "on battery though a supply from outside is online",
        };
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

/// Every supply listed under `sysfs`'s [`CLASS`], read through the one
/// bounded read (`atomos_syscall_process::bounded`), refused past
/// [`LONGEST`]: the supplies understood, each with its device's place,
/// those left out of the machine's with why, and those passed over with
/// why. The listing's order changes nothing (§5d rule 41): [`Supply::of`]
/// takes them in any.
#[must_use]
pub fn listed(sysfs: &Path) -> Listed {
    let mut listed = Listed::default();
    let Ok(entries) = std::fs::read_dir(sysfs.join(CLASS)) else {
        // No class at all: a kernel built without it, a container.
        return listed;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let read_whole = bounded::read_file(&entry.path().join("uevent"), LONGEST as u64)
            .map_err(std::io::Error::from);
        match read_whole {
            Err(error) => listed.unread.push(Unread::Io(name, error)),
            Ok(bytes) => match read(&bytes) {
                Ok(mut source) => {
                    let device = entry.path().join("device");
                    match atomos_device_place::part_of_the_machine(sysfs, &device) {
                        Ok(()) => source.place = Place::Machine,
                        // A place that does not read is said as a file
                        // that does not (REQ-POWER-8).
                        Err(error @ atomos_device_place::Error::Unread { .. }) => {
                            listed.unread.push(Unread::Place(name.clone(), error));
                        }
                        // A supply its driver scopes to a device is left
                        // out by that as ever, and not said.
                        Err(_) if source.scope == Scope::Device => {}
                        Err(error) => listed.excluded.push(Excluded {
                            name: name.clone(),
                            source: error,
                        }),
                    }
                    if source.kind == Kind::Battery {
                        source.control = controlled(&entry.path(), &name, &mut listed.unread);
                    }
                    listed.sources.push(source);
                }
                Err(error) => listed.unread.push(Unread::Malformed(name, error)),
            },
        }
    }
    listed
}

/// The file `file` of the supply at `directory`, read through the one
/// bounded read to [`LONGEST`] and understood by `reader`; none where the
/// supply has no such file, and none, said into `unread`, where it cannot
/// be read or understood.
fn offered<T>(
    directory: &Path,
    name: &str,
    file: &'static str,
    reader: fn(&[u8]) -> Result<T, Error>,
    unread: &mut Vec<Unread>,
) -> Option<T> {
    let read_whole =
        bounded::read_file(&directory.join(file), LONGEST as u64).map_err(std::io::Error::from);
    let failed = match read_whole {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => Unread::ControlIo(name.to_owned(), file, error),
        Ok(bytes) => match reader(&bytes) {
            Ok(value) => return Some(value),
            Err(error) => Unread::ControlMalformed(name.to_owned(), file, error),
        },
    };
    unread.push(failed);
    None
}

/// The charge control of the battery `name` at `directory`, each file
/// that cannot be read said into `unread`.
fn controlled(directory: &Path, name: &str, unread: &mut Vec<Unread>) -> Control {
    Control {
        start: offered(
            directory,
            name,
            "charge_control_start_threshold",
            threshold,
            unread,
        ),
        end: offered(
            directory,
            name,
            "charge_control_end_threshold",
            threshold,
            unread,
        ),
        behaviour: offered(directory, name, "charge_behaviour", behaviour, unread),
        // `charge_types`, the kernel's newer file, lists every type; a
        // battery that offers it is read by it alone.
        charge_type: if directory.join("charge_types").exists() {
            offered(directory, name, "charge_types", charge_type, unread)
        } else {
            offered(directory, name, "charge_type", charge_type, unread)
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{Amount, Control, Error, Kind, Place, Scope, Source, Status, Supply, read, share};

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
                place: Place::Apart,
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
                power: None,
                current: None,
                voltage: None,
                control: Control::NONE,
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

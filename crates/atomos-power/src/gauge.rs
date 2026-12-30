// SPDX-License-Identifier: Apache-2.0

//! The batteries' fuel gauge (rulebook R21.4: "charge, state and time
//! left ... the charge limit where the firmware offers one"): what the
//! machine's batteries hold, how fast that changes and the limit their
//! charging stops at, read from their supplies ([`Reading::of`]); and from
//! these the time until they are empty while they discharge and until
//! they are full while they charge ([`Gauge::read`]). It is a function of
//! the readings and the moments they were taken at, never of how they
//! were read.
//!
//! **The method is `UPower`'s** (master, `src/up-device-battery.c`): the
//! time is what is left divided by the rate the hardware reports now,
//! `POWER_NOW`, or `CURRENT_NOW` where the battery counts charge
//! (`Documentation/ABI/testing/sysfs-class-power`); a rate of 0.01 W or
//! less is no flow ([`LEAST`]), one above 300 W no reading ([`GREATEST`]);
//! and for [`DISTRUST`] after a discontinuity -- the first reading, the
//! charge beginning to flow the other way or stopping, a suspend -- the
//! rate is not trusted, as it still says the power before it. No average
//! is taken beyond that: the firmware's rate is its own average already,
//! and `UPower` 0.99's average of four readings is gone from its master.
//! Where a battery that charges or discharges says no rate, no time is
//! given (roadmap M22.704): `UPower` estimates one from the energy's steps
//! then, and the laptop's measurement through QA decides whether atomos
//! needs that. A battery at rest that says no rate adds nought to the
//! others', as `UPower`'s composite device counts it: an ACPI battery
//! leaves `POWER_NOW` out where its firmware says the rate is unknown.
//!
//! **Empty is where the machine powers itself off** ([`supply::EMPTY`],
//! roadmap M22.73), not nought: the time to empty is the time until the
//! charge reads [`supply::EMPTY`] percent, rounded to the nearest as the
//! service rounds it -- the time the machine still runs, and so said only
//! while the machine draws its power from its batteries
//! ([`Source::drains`]): a battery its firmware discharges down to its
//! limit while a supply from outside is online gives none. **Full is the
//! charge limit** where the battery's charging stops below a hundred
//! (`charge_control_end_threshold`): the time to full is the time the
//! charger still works, and the limit is said with it, so that it is shown
//! as the time until that limit; GNOME and macOS show no time at a limit,
//! as `UPower` counts to a hundred.
//!
//! **A battery held at its limit is not "not charging".** The kernel says
//! both `Not charging`; the gauge tells them apart by the charge control
//! beside it: held where its charging is to stop below a hundred, it
//! charges as its thresholds say (`charge_behaviour` `auto`, or none
//! offered) and its charge is at the threshold its charging starts again
//! below -- or, where it offers no start between nought and the end, at
//! most a percent below the end threshold, as the firmware's own percent
//! and the service's, rounded from the energy, may differ by one. A battery
//! whose charge type the firmware says (`charge_types`, `charge_type`)
//! keeps its thresholds in force only while that type is `Custom`, as the
//! ABI says: a Dell's stored thresholds stand idle while it charges
//! `Standard` or `Adaptive` ([`Source::end`], which the supply's reading
//! shares).
//!
//! Several batteries are one, as [`Supply`](crate::supply::Supply) takes
//! them: summed in energy where every one says its energy, in charge
//! where every one says its charge, and otherwise no time.

use std::time::Duration;

use crate::critical::{Moment, SLEEP};
use crate::supply::{self, Amount, Behaviour, Source, Status};

/// How long after a discontinuity the rate is not trusted: `UPower`'s
/// `UP_DAEMON_DISTRUST_RATE_TIMEOUT`.
pub const DISTRUST: Duration = Duration::from_secs(10);

/// The greatest rate, in µW, that is no flow: `UPower`'s 0.01 W.
pub const LEAST: u128 = 10_000;

/// The greatest rate, in µW, a battery is believed: `UPower`'s
/// `MAX_DISCHARGE_RATE`, 300 W.
pub const GREATEST: u128 = 300_000_000;

/// Which way the batteries' charge flows, by what they say they do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Flow {
    /// One discharges, none charges.
    Discharging,
    /// One charges, none discharges.
    Charging,
    /// None charges or discharges, or one does each.
    Neither,
}

/// The unit the batteries count in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Unit {
    /// Energy: µWh, and µW a rate.
    Energy,
    /// Charge: µAh, and µA a rate.
    Charge,
}

/// How fast the charge flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Rate {
    /// In the store's unit an hour: µW or µA.
    pub hourly: u128,
    /// In µW, which its bounds are.
    pub power: u128,
}

/// What the batteries hold, in one unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Store {
    /// The unit.
    pub unit: Unit,
    /// What they hold now.
    pub now: u128,
    /// What they hold full.
    pub full: u128,
    /// What they hold where their charging stops: full, or their limit's
    /// share of it.
    pub target: u128,
    /// What they still take before their charging stops: each battery's
    /// own way to its own target, summed, so that a battery held above
    /// its limit hides nothing another still takes.
    pub missing: u128,
    /// How fast it changes; none where a battery says no rate, or one
    /// beyond [`GREATEST`].
    pub rate: Option<Rate>,
}

/// The batteries read at one moment, taken together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Reading {
    /// Which way their charge flows.
    pub flow: Flow,
    /// What they hold, where they say it in one unit.
    pub store: Option<Store>,
    /// The limit their charging stops at, in percent of full, where it is
    /// below a hundred: their end thresholds weighed by what each holds
    /// full, or the one every battery says where they say no amount in
    /// one unit.
    pub limit: Option<u8>,
    /// Whether one of them is held at its limit and none charges or
    /// discharges.
    pub held: bool,
    /// Whether the machine draws its power from them
    /// ([`Source::drains`]): a battery its firmware discharges down to its
    /// limit while a supply from outside is online flows out, but the
    /// machine does not run on it, and no time to empty is said.
    pub drains: bool,
}

impl Reading {
    /// The machine's batteries among `sources` taken together. The order
    /// they come in changes nothing.
    #[must_use]
    pub fn of(sources: &[Source]) -> Self {
        let batteries = supply::batteries(sources);
        let outside = supply::outside(sources);
        let says = |status| {
            batteries
                .iter()
                .any(|battery| battery.status == Some(status))
        };
        let flow = match (says(Status::Discharging), says(Status::Charging)) {
            (true, false) => Flow::Discharging,
            (false, true) => Flow::Charging,
            _ => Flow::Neither,
        };
        let stored = |unit| {
            batteries
                .iter()
                .map(|battery| held_in(battery, unit))
                .collect::<Option<Vec<_>>>()
                .and_then(|each| summed(unit, &each))
        };
        let store = stored(Unit::Energy).or_else(|| stored(Unit::Charge));
        // Where they say no amount in one unit, one end threshold that
        // every battery says is theirs together.
        let ends: Vec<u8> = batteries.iter().map(|battery| battery.end()).collect();
        let limit = store
            .and_then(|store| supply::share(store.target, store.full))
            .or_else(|| {
                ends.first()
                    .copied()
                    .filter(|first| ends.iter().all(|end| end == first))
            })
            .filter(|limit| *limit < 100);
        Self {
            flow,
            store,
            limit,
            held: flow == Flow::Neither && batteries.iter().any(|battery| at_limit(battery)),
            drains: batteries.iter().any(|battery| battery.drains(outside)),
        }
    }
}

/// One battery's part of a store in `unit`: its amount now and full, its
/// target, and its rate; the rate none where it says none.
type Part = (Amount, u128, Option<Rate>);

/// What `battery` holds in `unit`, where it says it in that unit; a
/// battery at rest that says no rate has a rate of nought.
fn held_in(battery: &Source, unit: Unit) -> Option<Part> {
    let amount = match unit {
        Unit::Energy => battery.energy,
        Unit::Charge => battery.charge,
    }?;
    let target = u128::from(amount.full) * u128::from(battery.end()) / 100;
    // A current times a voltage is a power, and a power by a voltage a
    // current: µA x µV / 10^6 is µW.
    let (power, current, voltage) = (
        battery.power.map(u128::from),
        battery.current.map(u128::from),
        battery
            .voltage
            .map(u128::from)
            .filter(|voltage| *voltage > 0),
    );
    let power = power.or_else(|| Some(current? * voltage? / 1_000_000));
    let hourly = match unit {
        Unit::Energy => power,
        Unit::Charge => current.or_else(|| Some(power? * 1_000_000 / voltage?)),
    };
    let at_rest = !matches!(battery.status, Some(Status::Charging | Status::Discharging));
    let rate = hourly
        .zip(power)
        .map(|(hourly, power)| Rate { hourly, power })
        .or_else(|| {
            at_rest.then_some(Rate {
                hourly: 0,
                power: 0,
            })
        });
    Some((amount, target, rate))
}

/// `parts` summed into one store in `unit`; none where there is no part.
fn summed(unit: Unit, parts: &[Part]) -> Option<Store> {
    if parts.is_empty() {
        return None;
    }
    let total = |of: fn(&Part) -> u128| parts.iter().map(of).sum::<u128>();
    let rates: Option<Vec<Rate>> = parts.iter().map(|part| part.2).collect();
    let rate = rates
        .filter(|rates| rates.iter().all(|rate| rate.power <= GREATEST))
        .map(|rates| Rate {
            hourly: rates.iter().map(|rate| rate.hourly).sum(),
            power: rates.iter().map(|rate| rate.power).sum(),
        });
    Some(Store {
        unit,
        now: total(|part| u128::from(part.0.now)),
        full: total(|part| u128::from(part.0.full)),
        target: total(|part| part.1),
        missing: total(|part| part.1.saturating_sub(u128::from(part.0.now))),
        rate,
    })
}

/// Whether `battery` is held at its charge limit: not charging, its
/// charging to stop below a hundred, charged as its thresholds say, and
/// its charge at the threshold it starts again below -- or a percent
/// below the end threshold at most, where it offers no start between
/// nought and the end: `thinkpad_acpi` says a start of 0 for the
/// firmware's own, which starts below no charge, and a start at or above
/// the end is no start at all.
fn at_limit(battery: &Source) -> bool {
    let end = battery.end();
    if end == 100 {
        return false;
    }
    let charge = battery.percent();
    battery.status == Some(Status::NotCharging)
        && battery
            .control
            .behaviour
            .is_none_or(|behaviour| behaviour == Behaviour::Auto)
        && charge.is_some_and(|charge| {
            let start = battery
                .control
                .start
                .filter(|start| (1..end).contains(start))
                .unwrap_or(end.saturating_sub(1));
            charge >= start
        })
}

/// What the gauge says of the batteries at a moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Gauged {
    /// The limit their charging stops at, below a hundred percent.
    pub limit: Option<u8>,
    /// Whether they are held at it.
    pub held: bool,
    /// How long until they are empty, while they discharge and the rate
    /// is trusted.
    pub to_empty: Option<Duration>,
    /// How long until they are full, or at their limit, while they
    /// charge and the rate is trusted.
    pub to_full: Option<Duration>,
}

impl Gauged {
    /// Nothing known: a machine without batteries, or before a reading.
    pub const UNKNOWN: Self = Self {
        limit: None,
        held: false,
        to_empty: None,
        to_full: None,
    };
}

/// The gauge's memory between readings: where the last one stood, and
/// since when the rate is trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gauge {
    /// How long after a discontinuity the rate is not trusted.
    distrust: Duration,
    /// The last reading's flow and the moment it was taken at.
    last: Option<(Flow, Moment)>,
    /// When the rate is trusted again, on the boot clock, while a
    /// discontinuity's distrust lasts and the charge flows.
    trusted: Option<Duration>,
}

impl Gauge {
    /// A gauge that has read nothing, which trusts no rate for
    /// `distrust` after a discontinuity ([`DISTRUST`] on a machine).
    #[must_use]
    pub const fn new(distrust: Duration) -> Self {
        Self {
            distrust,
            last: None,
            trusted: None,
        }
    }

    /// What `reading`, taken at `at`, says: the times while the rate is
    /// trusted, none for [`DISTRUST`] after a discontinuity -- this the
    /// gauge's first reading, the flow another than the last reading's,
    /// or the machine suspended since.
    pub fn read(&mut self, reading: &Reading, at: Moment) -> Gauged {
        let continuous = self.last.is_some_and(|(flow, last)| {
            flow == reading.flow && at.asleep() < last.asleep().saturating_add(SLEEP)
        });
        if !continuous {
            self.trusted = Some(at.boot.saturating_add(self.distrust));
        }
        self.last = Some((reading.flow, at));
        if self.trusted.is_some_and(|trusted| at.boot >= trusted) || reading.flow == Flow::Neither {
            self.trusted = None;
        }
        let (to_empty, to_full) = match (self.trusted, reading.store) {
            (None, Some(store)) => left(reading.flow, reading.drains, &store),
            _ => (None, None),
        };
        Gauged {
            limit: reading.limit,
            held: reading.held,
            to_empty,
            to_full,
        }
    }

    /// When the rate is trusted again on the boot clock, where the last
    /// reading came during a discontinuity's distrust and the charge
    /// flows: a reading then says the time.
    #[must_use]
    pub const fn trusted(&self) -> Option<Duration> {
        self.trusted
    }
}

/// The times `store` says while its charge flows by `flow`, the rate
/// trusted: the time to empty only where the machine `drains` it.
fn left(flow: Flow, drains: bool, store: &Store) -> (Option<Duration>, Option<Duration>) {
    let Some(rate) = store
        .rate
        .filter(|rate| rate.power > LEAST && rate.hourly > 0)
    else {
        return (None, None);
    };
    let lasting = |amount: u128| {
        let seconds = amount * 3600 / rate.hourly;
        Duration::from_secs(u64::try_from(seconds).unwrap_or(u64::MAX))
    };
    match flow {
        Flow::Discharging if drains => {
            // The least charge that reads above EMPTY percent, rounded to
            // the nearest: (EMPTY + 1/2) % of full, rounded up.
            let empty = (store.full * (2 * u128::from(supply::EMPTY) + 1)).div_ceil(200);
            (Some(lasting(store.now.saturating_sub(empty))), None)
        }
        Flow::Charging => (None, Some(lasting(store.missing))),
        Flow::Discharging | Flow::Neither => (None, None),
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! The forecast service's answer as the Weather's model reads it
//! (`atomos_weather_model::forecast::read`; CONTRIBUTING.md 7: every parser
//! boundary; rules R18.2, R22.6): the first byte chooses the place's zone
//! of `ZONES`, the rest is read as JSON, as atomos-varlink
//! hands a reply's parameters on, then as a reply's parameters and as an
//! error reply's of each of the interface's errors. A reading never
//! panics; what reads keeps the reader's bounds -- at most `STEPS` steps
//! strictly in order of time, at most three periods each, of rising
//! length, every number finite, every symbol of a symbol's form and read
//! back the same from its code, one MET added as unknown -- and every view
//! of the model computes over it without a fault.

use atomos_forecasts_interface::symbol::well_formed;
use atomos_weather_model::condition::Symbol;
use atomos_weather_model::forecast::{self, Forecast, STEPS};
use atomos_weather_model::units::{System, Units};
use atomos_weather_model::{TimeZone, Value, current, days, hours, trends};

/// Zones of the tz database the days are split in: UTC, whole hours with
/// and without daylight saving time, half and quarter hours, both
/// hemispheres and both sides of the date line.
const ZONES: [&str; 8] = [
    "UTC",
    "Europe/London",
    "America/Chicago",
    "Asia/Kolkata",
    "Asia/Kathmandu",
    "Australia/Adelaide",
    "Pacific/Chatham",
    "Pacific/Pago_Pago",
];

/// The interface's errors, and one it does not declare.
const ERRORS: [&str; 4] = [
    "de.ts13.atomos.Forecasts.NotHeld",
    "de.ts13.atomos.Forecasts.Unavailable",
    "de.ts13.atomos.Forecasts.TooMany",
    "org.varlink.service.InvalidParameter",
];

/// Whether `forecast` keeps the reader's bounds.
fn bounded(forecast: &Forecast) -> bool {
    forecast.steps.len() <= STEPS
        && forecast
            .steps
            .windows(2)
            .all(|pair| pair[0].time < pair[1].time)
        && forecast.steps.iter().all(|step| {
            step.temperature.is_finite()
                && step.periods.len() <= 3
                && step
                    .periods
                    .windows(2)
                    .all(|pair| pair[0].length < pair[1].length)
                && step.periods.iter().all(|period| {
                    let code = period.symbol.code();
                    well_formed(&code)
                        && code.parse::<Symbol>() == Ok(period.symbol)
                        && (period.symbol.condition().is_some()
                            || (period.symbol.severity() == 0
                                && period.symbol.precipitation().is_none()))
                })
        })
}

/// One run: the first byte as the zone, the rest as the parameters of a
/// reply.
fn exercise(data: &[u8]) {
    let Some((choice, rest)) = data.split_first() else {
        return;
    };
    let name = ZONES[usize::from(*choice) % ZONES.len()];
    let Ok(zone) = TimeZone::get(name) else {
        return;
    };
    let Ok(value) = serde_json::from_slice::<Value>(rest) else {
        return;
    };
    for error in ERRORS {
        let _ = forecast::failed(error, &value).to_string();
    }
    let Ok(read) = forecast::read(&value) else {
        return;
    };
    assert!(bounded(&read), "a forecast read beyond the reader's bounds");
    let units = Units {
        system: System::UnitedStates,
        radix: ',',
    };
    for now in [read.fetched, read.updated, read.expires] {
        let week = days::days(&read, now, &zone);
        assert!(week.days.len() <= days::LIMIT);
        let _ = hours::hours(&read, now, &zone, units.system);
        if let Some(conditions) = current::current(&read, now, &zone) {
            let _ = conditions.details.wind(units).to_string();
            let _ = conditions.feels_like(units);
            if let Some(text) = conditions.condition() {
                assert!(!text.to_string().is_empty());
            }
        }
        for symbol in week.days.iter().filter_map(|day| day.symbol) {
            assert!(!symbol.icon().small().is_empty());
        }
        assert!(trends::trends(&read, now, &zone).len() <= 4);
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_weather_forecast: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

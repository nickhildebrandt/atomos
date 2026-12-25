// SPDX-License-Identifier: GPL-3.0-or-later

//! The forecast service's answer read: a reply of `de.ts13.atomos.Forecasts`
//! (`crates/atomos-forecasts/data/de.ts13.atomos.Forecasts.varlink`, decision
//! 0206) made a typed, bounded [`Forecast`], or the typed [`Error`] the
//! service answered instead.
//!
//! libgweather read MET's classic XML with unchecked lookups, which
//! crashed it and GNOME Shell on a malformed answer (lg#353), and paired
//! each instant with the period that ends at it, a symbol one period late
//! (the porting specification's F1). The service reads MET's answer and
//! serves each step with the periods that **start** at it; this module
//! reads the service's answer as strictly as its interface types it:
//!
//! - the input is the reply's parameters, `{"forecast": {...}}`, as
//!   atomos-varlink hands them on: JSON already read, so the reader takes a
//!   [`serde_json::Value`] ([`read`]); an error reply's name and parameters
//!   are read by [`failed`];
//! - every field the interface declares is read at its exact type: an
//!   `int` is a JSON integer (`1.0` is refused), a `float` any number, a
//!   `?float` a number, `null` or absent; a field the interface does not
//!   declare is refused, not ignored -- the service and the app are built
//!   from one tree and shipped in one image, so an unknown field is a
//!   mismatch between them, which is said rather than read past;
//! - every number is in its quantity's range (a temperature within
//!   ±100 °C, a fraction or probability within 0 to 100 %, a direction
//!   within 0 to 360 degrees), every time an instant jiff can hold;
//! - at most [`STEPS`] steps, strictly in order of time; at most three
//!   periods a step, of 1, 6 and 12 hours, each length once and the
//!   shortest first; every symbol of a symbol's form ([`Symbol`]), one
//!   of MET's or a code MET added, read as unknown.
//!
//! A value MET did not give stays `None` and is shown as an em dash, never
//! as 0 (F3).

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value};

use crate::condition::Symbol;

/// The steps a forecast holds at most: MET's `complete` gives about 85.
pub const STEPS: usize = 200;

/// The interface's name, before each of its errors' names.
pub const INTERFACE: &str = atomos_namespace::reverse_domain!("Forecasts");

/// The characters of a value an error repeats at most.
const QUOTED: usize = 64;

/// A forecast: the cell MET was asked for, MET's model run, the service's
/// fetch and how long it is current, and the steps.
#[derive(Debug, Clone, PartialEq)]
pub struct Forecast {
    /// The cell's centre, degrees north.
    pub latitude: f64,
    /// The cell's centre, degrees east.
    pub longitude: f64,
    /// The altitude MET gives the cell, in metres.
    pub altitude: Option<f64>,
    /// When MET's model run was made.
    pub updated: Timestamp,
    /// When the service fetched it.
    pub fetched: Timestamp,
    /// Until when it is current; a time past says it could not be fetched
    /// again.
    pub expires: Timestamp,
    /// The steps, in order of time.
    pub steps: Vec<Step>,
}

/// One step: the instant's values and the periods that start at it.
#[derive(Debug, Clone, PartialEq)]
pub struct Step {
    /// The instant.
    pub time: Timestamp,
    /// The air's temperature, in degrees Celsius.
    pub temperature: f64,
    /// Its 10th percentile.
    pub temperature_percentile_10: Option<f64>,
    /// Its 90th percentile.
    pub temperature_percentile_90: Option<f64>,
    /// The apparent temperature, MET's.
    pub apparent_temperature: Option<f64>,
    /// The wind's speed, in metres per second.
    pub wind_speed: Option<f64>,
    /// The speed of its gusts, in metres per second.
    pub wind_speed_of_gust: Option<f64>,
    /// The direction it blows from, in degrees from north.
    pub wind_from_direction: Option<f64>,
    /// The relative humidity, in percent.
    pub relative_humidity: Option<f64>,
    /// The air pressure at sea level, in hectopascals.
    pub air_pressure_at_sea_level: Option<f64>,
    /// The sky covered by clouds, in percent.
    pub cloud_area_fraction: Option<f64>,
    /// The area in fog, in percent.
    pub fog_area_fraction: Option<f64>,
    /// The dew point, in degrees Celsius.
    pub dew_point_temperature: Option<f64>,
    /// The ultraviolet index of a clear sky.
    pub ultraviolet_index_clear_sky: Option<f64>,
    /// The periods that start at the step, the shortest first.
    pub periods: Vec<Period>,
}

/// How long a period lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Length {
    /// One hour.
    OneHour,
    /// Six hours.
    SixHours,
    /// Twelve hours.
    TwelveHours,
}

/// A period after a step: its symbol and what falls in it.
#[derive(Debug, Clone, PartialEq)]
pub struct Period {
    /// How long it lasts.
    pub length: Length,
    /// MET's symbol of it.
    pub symbol: Symbol,
    /// The precipitation expected, in millimetres.
    pub precipitation: Option<f64>,
    /// The least precipitation likely.
    pub precipitation_minimum: Option<f64>,
    /// The most precipitation likely.
    pub precipitation_maximum: Option<f64>,
    /// The probability of precipitation, in percent.
    pub precipitation_probability: Option<f64>,
    /// The probability of thunder, in percent.
    pub thunder_probability: Option<f64>,
    /// The lowest temperature in it, for six hours.
    pub temperature_minimum: Option<f64>,
    /// The highest temperature in it, for six hours.
    pub temperature_maximum: Option<f64>,
}

/// Why no forecast could be had, as the service says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cause {
    /// The network failed.
    Network,
    /// MET throttled the machine.
    Throttled,
    /// MET refused the machine.
    Refused,
    /// MET's answer was no forecast.
    Malformed,
    /// The service could not read or keep its own state.
    State,
}

/// What is wrong with a field of the answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// It is not there.
    Missing,
    /// It is of another type.
    Mistyped {
        /// What the interface declares.
        expected: &'static str,
    },
    /// The interface declares no such field.
    Undeclared,
    /// Its value is outside its quantity's range.
    OutOfRange,
    /// Its time is not after the step's before it.
    Unordered,
    /// Its period's length is the one before it, or shorter.
    Repeated,
    /// It is of no symbol's form.
    Symbol {
        /// The code, its first characters.
        code: String,
    },
    /// It holds more entries than the reader takes.
    TooMany {
        /// The entries it may hold.
        limit: usize,
    },
}

/// Why the answer is no forecast.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// `NotHeld`: the service holds no forecast of the cell, which a
    /// search asks for alone.
    #[error("the forecast service holds no forecast of the place")]
    NotHeld,
    /// `Unavailable`: none is held, and none could be fetched.
    #[error("the forecast service has no forecast of the place, and could fetch none: {cause}")]
    Unavailable {
        /// Why.
        cause: Cause,
    },
    /// `TooMany`: the service serves or fetches as many as it holds.
    #[error("the forecast service is serving and fetching as much as it may")]
    TooMany,
    /// An error the interface does not declare, such as Varlink's own.
    #[error(
        "the forecast service answered the error {error:?}, which its interface does not declare"
    )]
    Undeclared {
        /// The error's name, its first characters.
        error: String,
    },
    /// An answer that is not the interface's.
    #[error("the forecast service's answer is malformed: {at} {fault}")]
    Malformed {
        /// The field, by its path: `forecast.steps[3].periods[0].symbol`.
        at: String,
        /// What is wrong with it.
        fault: Fault,
    },
}

impl Length {
    /// The hours it lasts.
    #[must_use]
    pub fn hours(self) -> i64 {
        match self {
            Self::OneHour => 1,
            Self::SixHours => 6,
            Self::TwelveHours => 12,
        }
    }

    /// The time it lasts.
    #[must_use]
    pub(crate) fn duration(self) -> SignedDuration {
        SignedDuration::from_hours(self.hours())
    }
}

impl Cause {
    /// The interface's word for it.
    #[must_use]
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Throttled => "throttled",
            Self::Refused => "refused",
            Self::Malformed => "malformed",
            Self::State => "state",
        }
    }
}

impl std::fmt::Display for Cause {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Network => "the network failed",
            Self::Throttled => "MET Norway throttles the machine for a while",
            Self::Refused => "MET Norway refuses the machine for a while",
            Self::Malformed => "MET Norway's answer was no forecast",
            Self::State => "the forecast service could not read or keep its own state",
        })
    }
}

impl std::fmt::Display for Fault {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => formatter.write_str("is missing"),
            Self::Mistyped { expected } => write!(formatter, "is not {expected}"),
            Self::Undeclared => formatter.write_str("is no field of the interface"),
            Self::OutOfRange => formatter.write_str("is outside its quantity's range"),
            Self::Unordered => formatter.write_str("is not after the step's before it"),
            Self::Repeated => formatter.write_str("is no longer than the period before it"),
            Self::Symbol { code } => write!(formatter, "{code:?} is no symbol's form"),
            Self::TooMany { limit } => write!(formatter, "holds more than {limit} entries"),
        }
    }
}

impl Step {
    /// The period of `length` that starts at the step, where MET gives it.
    #[must_use]
    pub fn period(&self, length: Length) -> Option<&Period> {
        self.periods.iter().find(|period| period.length == length)
    }

    /// The shortest period that starts at the step.
    #[must_use]
    pub(crate) fn shortest(&self) -> Option<&Period> {
        self.periods.iter().min_by_key(|period| period.length)
    }

    /// How long the step stands for: its shortest period, an hour where it
    /// has none.
    #[must_use]
    pub(crate) fn stands_for(&self) -> SignedDuration {
        self.shortest()
            .map_or(Length::OneHour, |period| period.length)
            .duration()
    }
}

impl Forecast {
    /// The step in force at `now`: the last at or before it, while its
    /// shortest period lasts (an hour where it has none). None before the
    /// first step and after the last has run out.
    #[must_use]
    pub fn step_at(&self, now: Timestamp) -> Option<&Step> {
        self.steps
            .iter()
            .rev()
            .find(|step| step.time <= now)
            .filter(|step| {
                step.time
                    .checked_add(step.stands_for())
                    .ok()
                    .is_none_or(|end| now < end)
            })
    }

    /// Whether the forecast is current at `now`: before its `expires`.
    #[must_use]
    pub fn is_current(&self, now: Timestamp) -> bool {
        now < self.expires
    }
}

/// The parameters of a reply to `Forecast` or `Held` read: `{"forecast":
/// {...}}`, the interface's `CellForecast`.
///
/// # Errors
///
/// [`Error::Malformed`], naming the field and what is wrong with it.
pub fn read(parameters: &Value) -> Result<Forecast, Error> {
    let fields = Fields::of(parameters, String::from("parameters"))?;
    let forecast = Fields::of(fields.required("forecast")?, String::from("forecast"))?;
    fields.declared(&["forecast"])?;
    read_forecast(&forecast)
}

/// An error reply read: its name, `de.ts13.atomos.Forecasts.<error>`, and its
/// parameters, made the error the interface declares -- or
/// [`Error::Undeclared`] for another name, and [`Error::Malformed`] for
/// parameters that are not the error's.
#[must_use]
pub fn failed(error: &str, parameters: &Value) -> Error {
    match failure(error, parameters) {
        Ok(error) | Err(error) => error,
    }
}

/// The error an error reply names, or why its parameters are not that
/// error's.
fn failure(error: &str, parameters: &Value) -> Result<Error, Error> {
    let name = error
        .strip_prefix(INTERFACE)
        .and_then(|rest| rest.strip_prefix('.'));
    let fields = Fields::of(parameters, String::from("parameters"))?;
    match name {
        Some("NotHeld") => {
            fields.declared(&[])?;
            Ok(Error::NotHeld)
        }
        Some("TooMany") => {
            fields.declared(&[])?;
            Ok(Error::TooMany)
        }
        Some("Unavailable") => {
            let word = fields.string("cause")?;
            fields.declared(&["cause"])?;
            let cause = [
                Cause::Network,
                Cause::Throttled,
                Cause::Refused,
                Cause::Malformed,
                Cause::State,
            ]
            .into_iter()
            .find(|cause| cause.word() == word)
            .ok_or_else(|| fields.fault("cause", Fault::OutOfRange))?;
            Ok(Error::Unavailable { cause })
        }
        _ => Ok(Error::Undeclared {
            error: error.chars().take(QUOTED).collect(),
        }),
    }
}

/// The interface's `CellForecast` read.
fn read_forecast(fields: &Fields<'_>) -> Result<Forecast, Error> {
    let latitude = fields.float("latitude", -90.0..=90.0)?;
    let longitude = fields.float("longitude", -180.0..=180.0)?;
    let altitude = fields.optional("altitude", -1000.0..=10000.0)?;
    let updated = fields.time("updated")?;
    let fetched = fields.time("fetched")?;
    let expires = fields.time("expires")?;
    let entries = fields.array("steps", STEPS)?;
    let mut steps: Vec<Step> = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let at = format!("{}.steps[{index}]", fields.at);
        let step = read_step(&Fields::of(entry, at)?)?;
        if steps.last().is_some_and(|before| before.time >= step.time) {
            return Err(Error::Malformed {
                at: format!("{}.steps[{index}].time", fields.at),
                fault: Fault::Unordered,
            });
        }
        steps.push(step);
    }
    fields.declared(&[
        "latitude",
        "longitude",
        "altitude",
        "updated",
        "fetched",
        "expires",
        "steps",
    ])?;
    Ok(Forecast {
        latitude,
        longitude,
        altitude,
        updated,
        fetched,
        expires,
        steps,
    })
}

/// A temperature's range, in degrees Celsius.
const TEMPERATURE: std::ops::RangeInclusive<f64> = -100.0..=100.0;
/// A fraction's or a probability's range, in percent.
const PERCENTAGE: std::ops::RangeInclusive<f64> = 0.0..=100.0;
/// A wind's speed's range, in metres per second.
const SPEED: std::ops::RangeInclusive<f64> = 0.0..=150.0;
/// An amount of precipitation's range, in millimetres.
const AMOUNT: std::ops::RangeInclusive<f64> = 0.0..=1000.0;

/// The interface's `Step` read.
fn read_step(fields: &Fields<'_>) -> Result<Step, Error> {
    let time = fields.time("time")?;
    let temperature = fields.float("temperature", TEMPERATURE)?;
    let temperature_percentile_10 = fields.optional("temperature_percentile_10", TEMPERATURE)?;
    let temperature_percentile_90 = fields.optional("temperature_percentile_90", TEMPERATURE)?;
    let apparent_temperature = fields.optional("apparent_temperature", TEMPERATURE)?;
    let wind_speed = fields.optional("wind_speed", SPEED)?;
    let wind_speed_of_gust = fields.optional("wind_speed_of_gust", SPEED)?;
    let wind_from_direction = fields.optional("wind_from_direction", 0.0..=360.0)?;
    let relative_humidity = fields.optional("relative_humidity", PERCENTAGE)?;
    let air_pressure_at_sea_level = fields.optional("air_pressure_at_sea_level", 500.0..=1500.0)?;
    let cloud_area_fraction = fields.optional("cloud_area_fraction", PERCENTAGE)?;
    let fog_area_fraction = fields.optional("fog_area_fraction", PERCENTAGE)?;
    let dew_point_temperature = fields.optional("dew_point_temperature", TEMPERATURE)?;
    let ultraviolet_index_clear_sky = fields.optional("ultraviolet_index_clear_sky", 0.0..=50.0)?;
    let entries = fields.array("periods", 3)?;
    let mut periods: Vec<Period> = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let at = format!("{}.periods[{index}]", fields.at);
        let period = read_period(&Fields::of(entry, at)?)?;
        if periods
            .last()
            .is_some_and(|before| before.length >= period.length)
        {
            return Err(Error::Malformed {
                at: format!("{}.periods[{index}].hours", fields.at),
                fault: Fault::Repeated,
            });
        }
        periods.push(period);
    }
    fields.declared(&[
        "time",
        "temperature",
        "temperature_percentile_10",
        "temperature_percentile_90",
        "apparent_temperature",
        "wind_speed",
        "wind_speed_of_gust",
        "wind_from_direction",
        "relative_humidity",
        "air_pressure_at_sea_level",
        "cloud_area_fraction",
        "fog_area_fraction",
        "dew_point_temperature",
        "ultraviolet_index_clear_sky",
        "periods",
    ])?;
    Ok(Step {
        time,
        temperature,
        temperature_percentile_10,
        temperature_percentile_90,
        apparent_temperature,
        wind_speed,
        wind_speed_of_gust,
        wind_from_direction,
        relative_humidity,
        air_pressure_at_sea_level,
        cloud_area_fraction,
        fog_area_fraction,
        dew_point_temperature,
        ultraviolet_index_clear_sky,
        periods,
    })
}

/// The interface's `Period` read.
fn read_period(fields: &Fields<'_>) -> Result<Period, Error> {
    let length = match fields.integer("hours")? {
        1 => Length::OneHour,
        6 => Length::SixHours,
        12 => Length::TwelveHours,
        _ => return Err(fields.fault("hours", Fault::OutOfRange)),
    };
    let code = fields.string("symbol")?;
    let symbol = code.parse::<Symbol>().map_err(|malformed| {
        fields.fault(
            "symbol",
            Fault::Symbol {
                code: malformed.code,
            },
        )
    })?;
    let period = Period {
        length,
        symbol,
        precipitation: fields.optional("precipitation", AMOUNT)?,
        precipitation_minimum: fields.optional("precipitation_minimum", AMOUNT)?,
        precipitation_maximum: fields.optional("precipitation_maximum", AMOUNT)?,
        precipitation_probability: fields.optional("precipitation_probability", PERCENTAGE)?,
        thunder_probability: fields.optional("thunder_probability", PERCENTAGE)?,
        temperature_minimum: fields.optional("temperature_minimum", TEMPERATURE)?,
        temperature_maximum: fields.optional("temperature_maximum", TEMPERATURE)?,
    };
    fields.declared(&[
        "hours",
        "symbol",
        "precipitation",
        "precipitation_minimum",
        "precipitation_maximum",
        "precipitation_probability",
        "thunder_probability",
        "temperature_minimum",
        "temperature_maximum",
    ])?;
    Ok(period)
}

/// An object of the answer, with the path it is at.
struct Fields<'a> {
    /// Its fields.
    object: &'a Map<String, Value>,
    /// Its path.
    at: String,
}

impl<'a> Fields<'a> {
    /// `value` as an object, or the fault that it is none.
    fn of(value: &'a Value, at: String) -> Result<Self, Error> {
        match value {
            Value::Object(object) => Ok(Self { object, at }),
            _ => Err(Error::Malformed {
                at,
                fault: Fault::Mistyped {
                    expected: "an object",
                },
            }),
        }
    }

    /// The error of `field`'s `fault`.
    fn fault(&self, field: &str, fault: Fault) -> Error {
        Error::Malformed {
            at: format!("{}.{field}", self.at),
            fault,
        }
    }

    /// `field`, which must be there and not null.
    fn required(&self, field: &str) -> Result<&'a Value, Error> {
        match self.object.get(field) {
            None | Some(Value::Null) => Err(self.fault(field, Fault::Missing)),
            Some(value) => Ok(value),
        }
    }

    /// `field`, a number in `range`.
    fn float(&self, field: &str, range: std::ops::RangeInclusive<f64>) -> Result<f64, Error> {
        self.number(field, self.required(field)?, range)
    }

    /// `field`, a number in `range`, `null` or absent.
    fn optional(
        &self,
        field: &str,
        range: std::ops::RangeInclusive<f64>,
    ) -> Result<Option<f64>, Error> {
        match self.object.get(field) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => self.number(field, value, range).map(Some),
        }
    }

    /// `value` of `field`, a number in `range`.
    fn number(
        &self,
        field: &str,
        value: &Value,
        range: std::ops::RangeInclusive<f64>,
    ) -> Result<f64, Error> {
        let number = value.as_f64().ok_or_else(|| {
            self.fault(
                field,
                Fault::Mistyped {
                    expected: "a number",
                },
            )
        })?;
        if range.contains(&number) {
            Ok(number)
        } else {
            Err(self.fault(field, Fault::OutOfRange))
        }
    }

    /// `field`, an integer of 64 bits.
    fn integer(&self, field: &str) -> Result<i64, Error> {
        self.required(field)?.as_i64().ok_or_else(|| {
            self.fault(
                field,
                Fault::Mistyped {
                    expected: "an integer of 64 bits",
                },
            )
        })
    }

    /// `field`, seconds since the Unix epoch.
    fn time(&self, field: &str) -> Result<Timestamp, Error> {
        Timestamp::from_second(self.integer(field)?)
            .map_err(|_| self.fault(field, Fault::OutOfRange))
    }

    /// `field`, a string.
    fn string(&self, field: &str) -> Result<&'a str, Error> {
        self.required(field)?.as_str().ok_or_else(|| {
            self.fault(
                field,
                Fault::Mistyped {
                    expected: "a string",
                },
            )
        })
    }

    /// `field`, an array of `limit` entries at most.
    fn array(&self, field: &str, limit: usize) -> Result<&'a Vec<Value>, Error> {
        let entries = self.required(field)?.as_array().ok_or_else(|| {
            self.fault(
                field,
                Fault::Mistyped {
                    expected: "an array",
                },
            )
        })?;
        if entries.len() > limit {
            return Err(self.fault(field, Fault::TooMany { limit }));
        }
        Ok(entries)
    }

    /// Nothing but `known` fields: the first other, in the order of its
    /// name, refused.
    fn declared(&self, known: &[&str]) -> Result<(), Error> {
        match self
            .object
            .keys()
            .filter(|key| !known.contains(&key.as_str()))
            .min()
        {
            Some(key) => {
                let field: String = key.chars().take(QUOTED).collect();
                Err(self.fault(&field, Fault::Undeclared))
            }
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use serde_json::json;

    use super::{Cause, Error, Fault, Length, failed, read};

    /// A step of the interface, at `time`, with one period of an hour.
    fn step(time: i64) -> serde_json::Value {
        json!({
            "time": time,
            "temperature": 3.4,
            "periods": [{"hours": 1, "symbol": "cloudy"}],
        })
    }

    /// A forecast of the interface with `steps`, as the service's writer
    /// sets its fields.
    fn answer(steps: &[serde_json::Value]) -> serde_json::Value {
        let mut forecast = json!({
            "latitude": 59.92, "longitude": 10.74, "altitude": null,
            "updated": 1_766_276_932, "fetched": 1_766_279_221, "expires": 1_766_281_033,
        });
        forecast["steps"] = serde_json::Value::from(steps.to_vec());
        json!({ "forecast": forecast })
    }

    #[test]
    fn a_forecast_of_the_interface_reads() {
        let answered = read(&answer(&[step(1_766_278_800), step(1_766_282_400)])).map(|forecast| {
            (
                forecast.steps.len(),
                forecast.altitude,
                forecast.steps[0].temperature,
                forecast.steps[0].wind_speed,
                forecast.steps[0].periods[0].length,
                forecast.fetched.as_second(),
            )
        });
        assert_eq!(
            answered,
            Ok((2, None, 3.4, None, Length::OneHour, 1_766_279_221))
        );
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "a table of faults, one row each")]
    fn every_fault_names_its_field() {
        let rows: Vec<(serde_json::Value, &str, Fault)> = vec![
            (
                json!([]),
                "parameters",
                Fault::Mistyped {
                    expected: "an object",
                },
            ),
            (json!({}), "parameters.forecast", Fault::Missing),
            (json!({"forecast": {}}), "forecast.latitude", Fault::Missing),
            (
                json!({"forecast": {}, "extra": 1}),
                "parameters.extra",
                Fault::Undeclared,
            ),
            (
                {
                    let mut value = answer(&[]);
                    value["other"] = json!(1);
                    value
                },
                "parameters.other",
                Fault::Undeclared,
            ),
            (
                {
                    let mut value = answer(&[]);
                    value["forecast"]["latitude"] = json!("north");
                    value
                },
                "forecast.latitude",
                Fault::Mistyped {
                    expected: "a number",
                },
            ),
            (
                {
                    let mut value = answer(&[]);
                    value["forecast"]["latitude"] = json!(91);
                    value
                },
                "forecast.latitude",
                Fault::OutOfRange,
            ),
            (
                {
                    let mut value = answer(&[]);
                    value["forecast"]["updated"] = json!(1.5);
                    value
                },
                "forecast.updated",
                Fault::Mistyped {
                    expected: "an integer of 64 bits",
                },
            ),
            (
                {
                    let mut value = answer(&[]);
                    value["forecast"]["fetched"] = json!(i64::MAX);
                    value
                },
                "forecast.fetched",
                Fault::OutOfRange,
            ),
            (
                {
                    let mut value = answer(&[]);
                    value["forecast"]["steps"] = json!({});
                    value
                },
                "forecast.steps",
                Fault::Mistyped {
                    expected: "an array",
                },
            ),
            (
                answer(&vec![step(1); 201]),
                "forecast.steps",
                Fault::TooMany { limit: 200 },
            ),
            (
                answer(&[step(2), step(2)]),
                "forecast.steps[1].time",
                Fault::Unordered,
            ),
            (
                answer(&[json!(3)]),
                "forecast.steps[0]",
                Fault::Mistyped {
                    expected: "an object",
                },
            ),
            (
                {
                    let mut value = answer(&[step(1)]);
                    value["forecast"]["zone"] = json!("UTC");
                    value
                },
                "forecast.zone",
                Fault::Undeclared,
            ),
            (
                {
                    let mut entry = step(1);
                    entry["wind_speed"] = json!(-1);
                    answer(&[entry])
                },
                "forecast.steps[0].wind_speed",
                Fault::OutOfRange,
            ),
            (
                {
                    let mut entry = step(1);
                    entry["periods"] = json!([
                        {"hours": 6, "symbol": "rain"},
                        {"hours": 1, "symbol": "rain"}
                    ]);
                    answer(&[entry])
                },
                "forecast.steps[0].periods[1].hours",
                Fault::Repeated,
            ),
            (
                {
                    let mut entry = step(1);
                    entry["periods"] = json!([{"hours": 3, "symbol": "rain"}]);
                    answer(&[entry])
                },
                "forecast.steps[0].periods[0].hours",
                Fault::OutOfRange,
            ),
            (
                {
                    let mut entry = step(1);
                    entry["periods"] = json!([{"hours": 1, "symbol": "Rain"}]);
                    answer(&[entry])
                },
                "forecast.steps[0].periods[0].symbol",
                Fault::Symbol {
                    code: "Rain".to_owned(),
                },
            ),
            (
                {
                    let mut entry = step(1);
                    entry["periods"] = json!([{"hours": 1, "symbol": 7}]);
                    answer(&[entry])
                },
                "forecast.steps[0].periods[0].symbol",
                Fault::Mistyped {
                    expected: "a string",
                },
            ),
            (
                {
                    let mut entry = step(1);
                    entry["periods"] = json!([{"hours": 1, "symbol": "rain", "wind": 1}]);
                    answer(&[entry])
                },
                "forecast.steps[0].periods[0].wind",
                Fault::Undeclared,
            ),
            (
                {
                    let mut entry = step(1);
                    entry["periods"] =
                        json!([{"hours": 1, "symbol": "rain", "precipitation": "a lot"}]);
                    answer(&[entry])
                },
                "forecast.steps[0].periods[0].precipitation",
                Fault::Mistyped {
                    expected: "a number",
                },
            ),
            (
                {
                    let mut entry = step(1);
                    entry["periods"] = json!([1, 2, 3, 4]);
                    answer(&[entry])
                },
                "forecast.steps[0].periods",
                Fault::TooMany { limit: 3 },
            ),
        ];
        for (value, at, fault) in rows {
            assert_eq!(
                read(&value),
                Err(Error::Malformed {
                    at: at.to_owned(),
                    fault
                }),
                "{value}"
            );
        }
    }

    #[test]
    fn a_fault_is_said_with_its_field() {
        let error = read(&json!({})).expect_err("malformed");
        assert_eq!(
            error.to_string(),
            "the forecast service's answer is malformed: parameters.forecast is missing"
        );
        let said = |fault: Fault| fault.to_string();
        assert_eq!(said(Fault::Undeclared), "is no field of the interface");
        assert_eq!(said(Fault::OutOfRange), "is outside its quantity's range");
        assert_eq!(said(Fault::Unordered), "is not after the step's before it");
        assert_eq!(
            said(Fault::Repeated),
            "is no longer than the period before it"
        );
        assert_eq!(
            said(Fault::Symbol {
                code: "x".to_owned()
            }),
            "\"x\" is no symbol's form"
        );
        assert_eq!(
            said(Fault::TooMany { limit: 3 }),
            "holds more than 3 entries"
        );
        assert_eq!(
            said(Fault::Mistyped {
                expected: "a string"
            }),
            "is not a string"
        );
    }

    #[test]
    fn the_interface_s_errors_are_read_typed() {
        assert_eq!(
            failed("de.ts13.atomos.Forecasts.NotHeld", &json!({})),
            Error::NotHeld
        );
        assert_eq!(
            failed("de.ts13.atomos.Forecasts.TooMany", &json!({})),
            Error::TooMany
        );
        for cause in [
            Cause::Network,
            Cause::Throttled,
            Cause::Refused,
            Cause::Malformed,
            Cause::State,
        ] {
            assert_eq!(
                failed(
                    "de.ts13.atomos.Forecasts.Unavailable",
                    &json!({"cause": cause.word()})
                ),
                Error::Unavailable { cause }
            );
        }
        assert_eq!(
            failed(
                "org.varlink.service.MethodNotFound",
                &json!({"method": "x"})
            ),
            Error::Undeclared {
                error: "org.varlink.service.MethodNotFound".to_owned()
            }
        );
        assert_eq!(
            failed("de.ts13.atomos.ForecastsX.NotHeld", &json!({})),
            Error::Undeclared {
                error: "de.ts13.atomos.ForecastsX.NotHeld".to_owned()
            }
        );
        assert_eq!(
            failed(
                "de.ts13.atomos.Forecasts.Unavailable",
                &json!({"cause": "flood"})
            ),
            Error::Malformed {
                at: "parameters.cause".to_owned(),
                fault: Fault::OutOfRange
            }
        );
        assert_eq!(
            failed("de.ts13.atomos.Forecasts.NotHeld", &json!({"why": 1})),
            Error::Malformed {
                at: "parameters.why".to_owned(),
                fault: Fault::Undeclared
            }
        );
        assert_eq!(
            failed("de.ts13.atomos.Forecasts.TooMany", &json!(null)),
            Error::Malformed {
                at: "parameters".to_owned(),
                fault: Fault::Mistyped {
                    expected: "an object"
                }
            }
        );
        assert_eq!(
            failed(&"x".repeat(100), &json!({})),
            Error::Undeclared {
                error: "x".repeat(64)
            }
        );
    }

    #[test]
    fn each_error_says_what_happened() {
        assert_eq!(
            Error::NotHeld.to_string(),
            "the forecast service holds no forecast of the place"
        );
        assert_eq!(
            Error::Unavailable {
                cause: Cause::Network
            }
            .to_string(),
            "the forecast service has no forecast of the place, and could fetch none: \
             the network failed"
        );
        let causes = [
            (
                Cause::Throttled,
                "MET Norway throttles the machine for a while",
            ),
            (Cause::Refused, "MET Norway refuses the machine for a while"),
            (Cause::Malformed, "MET Norway's answer was no forecast"),
            (
                Cause::State,
                "the forecast service could not read or keep its own state",
            ),
        ];
        for (cause, said) in causes {
            assert_eq!(cause.to_string(), said);
        }
        assert_eq!(
            Error::TooMany.to_string(),
            "the forecast service is serving and fetching as much as it may"
        );
        assert!(
            Error::Undeclared {
                error: "e".to_owned()
            }
            .to_string()
            .contains("\"e\"")
        );
    }

    #[test]
    fn the_step_in_force_is_the_last_begun_while_it_lasts() {
        let mut six = step(7200);
        six["periods"] = json!([{"hours": 6, "symbol": "rain"}]);
        let mut last = step(7200 + 6 * 3600);
        last["periods"] = json!([]);
        let forecast = read(&answer(&[step(3600), six, last])).expect("read");
        let at = |seconds: i64| {
            forecast
                .step_at(Timestamp::from_second(seconds).expect("a time"))
                .map(|step| step.time.as_second())
        };
        assert_eq!(at(3599), None, "before the first step");
        assert_eq!(at(3600), Some(3600));
        assert_eq!(at(7199), Some(3600));
        assert_eq!(at(7200 + 5 * 3600), Some(7200), "six hours long");
        assert_eq!(at(7200 + 6 * 3600 + 3599), Some(7200 + 6 * 3600), "an hour");
        assert_eq!(at(7200 + 7 * 3600), None, "run out");
        assert!(forecast.is_current(Timestamp::from_second(1_766_281_032).expect("a time")));
        assert!(!forecast.is_current(Timestamp::from_second(1_766_281_033).expect("a time")));
        assert_eq!(forecast.steps[1].stands_for(), Length::SixHours.duration());
        assert_eq!(Length::TwelveHours.hours(), 12);
    }
}

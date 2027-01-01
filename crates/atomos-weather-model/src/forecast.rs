// SPDX-License-Identifier: GPL-3.0-or-later

//! The forecast service's answer read: a reply of `de.ts13.atomos.Forecasts`
//! (decision 0206) made a typed, bounded [`Forecast`], or the typed
//! [`Error`] the service answered instead.
//!
//! libgweather read MET's classic XML with unchecked lookups, which
//! crashed it and GNOME Shell on a malformed answer (lg#353), and paired
//! each instant with the period that ends at it, a symbol one period late
//! (the porting specification's F1). The service reads MET's answer and
//! serves each step with the periods that **start** at it; this module
//! reads the service's answer as strictly as its interface types it:
//!
//! - the reply is read by the interface's own reader
//!   (`atomos_forecasts_interface::reply`), the one definition the service
//!   writes it by (CONTRIBUTING §5d rule 4): every field at its exact
//!   type, a field the interface does not declare refused, at most
//!   [`STEPS`] steps strictly in order of time, the periods of a step of 1,
//!   6 and 12 hours each once and the shortest first, every symbol of a
//!   symbol's form; an error reply's name and parameters are read by
//!   [`failed`];
//! - what it reads is then made this engine's: every number in its
//!   quantity's range (a temperature within ±100 °C, a fraction or
//!   probability within 0 to 100 %, a direction within 0 to 360 degrees),
//!   every time an instant jiff can hold, every symbol one of MET's or a
//!   code MET added, read as unknown ([`Symbol`]).
//!
//! A value MET did not give stays `None` and is shown as an em dash, never
//! as 0 (F3).

use std::ops::RangeInclusive;

use atomos_forecasts_interface::forecast as interface;
use atomos_forecasts_interface::reply::{self, Cause, Refusal};
use atomos_json::Value;
use jiff::{SignedDuration, Timestamp};

use crate::condition::Symbol;

/// The steps a forecast holds at most, as the interface bounds them: MET's
/// `complete` gives about 85.
pub const STEPS: usize = interface::STEPS;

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

/// What is wrong with a field of the answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// The interface's reader refused it: missing, of another type, a
    /// field the interface does not declare, out of order or past a bound.
    Unread {
        /// What is wrong with it, as the reader says it.
        why: &'static str,
    },
    /// Its value is outside its quantity's range.
    OutOfRange,
    /// It is of no symbol's form.
    Symbol {
        /// The code, its first characters.
        code: String,
    },
}

atomos_error::error! {
    /// Why the answer is no forecast.
    #[derive(Debug, Clone, PartialEq, Eq)]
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

impl std::fmt::Display for Fault {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unread { why } => formatter.write_str(why),
            Self::OutOfRange => formatter.write_str("is outside its quantity's range"),
            Self::Symbol { code } => write!(formatter, "{code:?} is no symbol's form"),
        }
    }
}

impl From<interface::Error> for Error {
    /// The interface's refusal of a forecast, as the field it names: a
    /// forecast that is too long or no JSON at all is the whole forecast's.
    fn from(error: interface::Error) -> Self {
        let (at, why) = match error {
            interface::Error::Invalid { at, why } => (at, why),
            interface::Error::TooLarge => (String::from("forecast"), "is longer than is read"),
            interface::Error::Json(_) => (String::from("forecast"), "is no JSON"),
        };
        Self::Malformed {
            at,
            fault: Fault::Unread { why },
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
    made(&reply::read(parameters)?)
}

/// An error reply read: its name, `de.ts13.atomos.Forecasts.<error>`, and its
/// parameters, made the error the interface declares -- or
/// [`Error::Undeclared`] for another name, and [`Error::Malformed`] for
/// parameters that are not the error's.
#[must_use]
pub fn failed(error: &str, parameters: &Value) -> Error {
    match reply::refusal(error, parameters) {
        Ok(Some(Refusal::NotHeld)) => Error::NotHeld,
        Ok(Some(Refusal::Unavailable(cause))) => Error::Unavailable { cause },
        Ok(Some(Refusal::TooMany)) => Error::TooMany,
        Ok(None) => Error::Undeclared {
            error: error.chars().take(QUOTED).collect(),
        },
        Err(malformed) => Error::from(malformed),
    }
}

/// A temperature's range, in degrees Celsius.
const TEMPERATURE: RangeInclusive<f64> = -100.0..=100.0;
/// A fraction's or a probability's range, in percent.
const PERCENTAGE: RangeInclusive<f64> = 0.0..=100.0;
/// A wind's speed's range, in metres per second.
const SPEED: RangeInclusive<f64> = 0.0..=150.0;
/// An amount of precipitation's range, in millimetres.
const AMOUNT: RangeInclusive<f64> = 0.0..=1000.0;

/// `value` at `at`, which must be in `range`.
fn within(value: f64, range: RangeInclusive<f64>, at: &str) -> Result<f64, Error> {
    if range.contains(&value) {
        Ok(value)
    } else {
        Err(Error::Malformed {
            at: at.to_owned(),
            fault: Fault::OutOfRange,
        })
    }
}

/// `value` of `field` of what is at `at`, where it is there, which must be
/// in `range`.
fn optional(
    value: Option<f64>,
    range: RangeInclusive<f64>,
    at: &str,
    field: &str,
) -> Result<Option<f64>, Error> {
    value
        .map(|value| within(value, range, &format!("{at}.{field}")))
        .transpose()
}

/// `seconds` at `at` since the Unix epoch, as an instant jiff holds.
fn instant(seconds: i64, at: &str) -> Result<Timestamp, Error> {
    Timestamp::from_second(seconds).map_err(|_| Error::Malformed {
        at: at.to_owned(),
        fault: Fault::OutOfRange,
    })
}

/// The forecast the interface's reader read, made this engine's.
///
/// # Errors
///
/// [`Error::Malformed`], naming the field outside its quantity's range or
/// the symbol of no symbol's form.
fn made(forecast: &interface::Forecast) -> Result<Forecast, Error> {
    let at = "forecast";
    let steps = forecast
        .steps
        .iter()
        .enumerate()
        .map(|(index, step)| made_step(step, &format!("{at}.steps[{index}]")))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Forecast {
        // On the Earth already: the interface's reader refuses a position
        // beyond it.
        latitude: forecast.latitude,
        longitude: forecast.longitude,
        altitude: optional(forecast.altitude, -1000.0..=10000.0, at, "altitude")?,
        updated: instant(forecast.updated, &format!("{at}.updated"))?,
        fetched: instant(forecast.fetched, &format!("{at}.fetched"))?,
        expires: instant(forecast.expires, &format!("{at}.expires"))?,
        steps,
    })
}

/// A step the interface's reader read, at `at`, made this engine's.
fn made_step(step: &interface::Step, at: &str) -> Result<Step, Error> {
    let periods = step
        .periods
        .iter()
        .enumerate()
        .map(|(index, period)| made_period(period, &format!("{at}.periods[{index}]")))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Step {
        time: instant(step.time, &format!("{at}.time"))?,
        temperature: within(step.temperature, TEMPERATURE, &format!("{at}.temperature"))?,
        temperature_percentile_10: optional(
            step.temperature_percentile_10,
            TEMPERATURE,
            at,
            "temperature_percentile_10",
        )?,
        temperature_percentile_90: optional(
            step.temperature_percentile_90,
            TEMPERATURE,
            at,
            "temperature_percentile_90",
        )?,
        apparent_temperature: optional(
            step.apparent_temperature,
            TEMPERATURE,
            at,
            "apparent_temperature",
        )?,
        wind_speed: optional(step.wind_speed, SPEED, at, "wind_speed")?,
        wind_speed_of_gust: optional(step.wind_speed_of_gust, SPEED, at, "wind_speed_of_gust")?,
        wind_from_direction: optional(
            step.wind_from_direction,
            0.0..=360.0,
            at,
            "wind_from_direction",
        )?,
        relative_humidity: optional(step.relative_humidity, PERCENTAGE, at, "relative_humidity")?,
        air_pressure_at_sea_level: optional(
            step.air_pressure_at_sea_level,
            500.0..=1500.0,
            at,
            "air_pressure_at_sea_level",
        )?,
        cloud_area_fraction: optional(
            step.cloud_area_fraction,
            PERCENTAGE,
            at,
            "cloud_area_fraction",
        )?,
        fog_area_fraction: optional(step.fog_area_fraction, PERCENTAGE, at, "fog_area_fraction")?,
        dew_point_temperature: optional(
            step.dew_point_temperature,
            TEMPERATURE,
            at,
            "dew_point_temperature",
        )?,
        ultraviolet_index_clear_sky: optional(
            step.ultraviolet_index_clear_sky,
            0.0..=50.0,
            at,
            "ultraviolet_index_clear_sky",
        )?,
        periods,
    })
}

/// A period the interface's reader read, at `at`, made this engine's.
fn made_period(period: &interface::Period, at: &str) -> Result<Period, Error> {
    let length = match period.hours {
        1 => Length::OneHour,
        6 => Length::SixHours,
        12 => Length::TwelveHours,
        _ => {
            return Err(Error::Malformed {
                at: format!("{at}.hours"),
                fault: Fault::OutOfRange,
            });
        }
    };
    let symbol = period
        .symbol
        .parse::<Symbol>()
        .map_err(|malformed| Error::Malformed {
            at: format!("{at}.symbol"),
            fault: Fault::Symbol {
                code: malformed.code,
            },
        })?;
    Ok(Period {
        length,
        symbol,
        precipitation: optional(period.precipitation, AMOUNT, at, "precipitation")?,
        precipitation_minimum: optional(
            period.precipitation_minimum,
            AMOUNT,
            at,
            "precipitation_minimum",
        )?,
        precipitation_maximum: optional(
            period.precipitation_maximum,
            AMOUNT,
            at,
            "precipitation_maximum",
        )?,
        precipitation_probability: optional(
            period.precipitation_probability,
            PERCENTAGE,
            at,
            "precipitation_probability",
        )?,
        thunder_probability: optional(
            period.thunder_probability,
            PERCENTAGE,
            at,
            "thunder_probability",
        )?,
        temperature_minimum: optional(
            period.temperature_minimum,
            TEMPERATURE,
            at,
            "temperature_minimum",
        )?,
        temperature_maximum: optional(
            period.temperature_maximum,
            TEMPERATURE,
            at,
            "temperature_maximum",
        )?,
    })
}

#[cfg(test)]
mod tests {
    use atomos_forecasts_interface::forecast as interface;
    use atomos_forecasts_interface::reply::{CAUSES, Cause, Refusal};
    use atomos_json::json;
    use jiff::Timestamp;

    use super::{Error, Fault, Length, failed, made, read};

    /// A step of the interface, at `time`, with one period of an hour.
    fn step(time: i64) -> atomos_json::Value {
        json!({
            "time": time,
            "temperature": 3.4,
            "periods": [{"hours": 1, "symbol": "cloudy"}],
        })
    }

    /// A forecast of the interface with `steps`, as the service's writer
    /// sets its fields.
    fn answer(steps: &[atomos_json::Value]) -> atomos_json::Value {
        let mut forecast = json!({
            "latitude": 59.92, "longitude": 10.74, "altitude": null,
            "updated": 1_766_276_932, "fetched": 1_766_279_221, "expires": 1_766_281_033,
        });
        forecast["steps"] = atomos_json::Value::from(steps.to_vec());
        json!({ "forecast": forecast })
    }

    /// The interface's forecast of one step of one period, every field
    /// within its range.
    fn read_by_the_interface() -> interface::Forecast {
        interface::Forecast {
            latitude: 59.92,
            longitude: 10.74,
            updated: 1_766_276_932,
            fetched: 1_766_279_221,
            expires: 1_766_281_033,
            steps: vec![interface::Step {
                time: 1_766_278_800,
                temperature: 3.4,
                periods: vec![interface::Period {
                    hours: 1,
                    symbol: "cloudy".to_owned(),
                    ..interface::Period::default()
                }],
                ..interface::Step::default()
            }],
            ..interface::Forecast::default()
        }
    }

    /// Technique: example. Oracle: specification, the interface's
    /// `CellForecast` as the service writes it.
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

    /// Technique: partition, what the interface's reader refuses, said as
    /// the field it names. Oracle: specification, the interface's
    /// definition, read by its own reader (CONTRIBUTING §5d rule 4).
    #[test]
    fn what_the_interface_refuses_is_malformed_at_its_field() {
        let mut extra = answer(&[step(1)]);
        extra["forecast"]["zone"] = json!("UTC");
        for (value, at, why) in [
            (json!([]), "parameters", "is no object"),
            (json!({}), "parameters.forecast", "is missing"),
            (extra, "forecast.zone", "is no field of the interface"),
            (
                answer(&[step(2), step(2)]),
                "forecast.steps[1].time",
                "is not after the step before it",
            ),
        ] {
            assert_eq!(
                read(&value),
                Err(Error::Malformed {
                    at: at.to_owned(),
                    fault: Fault::Unread { why }
                }),
                "{value}"
            );
        }
        assert_eq!(
            read(&json!({})).expect_err("malformed").to_string(),
            "the forecast service's answer is malformed: parameters.forecast is missing"
        );
    }

    /// Technique: boundary values, each quantity just past its range, and
    /// a time jiff cannot hold. Oracle: specification, the module's ranges
    /// (a temperature within ±100 °C, a percentage within 0 to 100, ...).
    #[test]
    fn a_value_outside_its_quantity_s_range_is_named() {
        let mut first = step(1);
        first["periods"] = json!([{"hours": 1, "symbol": "cloudy"}]);
        let base = answer(&[first]);
        let forecast = [
            ("altitude", json!(10_001.0)),
            ("updated", json!(i64::MAX)),
            ("fetched", json!(i64::MIN)),
            ("expires", json!(i64::MAX)),
        ];
        let step = [
            ("time", json!(i64::MAX)),
            ("temperature", json!(100.1)),
            ("temperature_percentile_10", json!(-100.1)),
            ("temperature_percentile_90", json!(100.1)),
            ("apparent_temperature", json!(-101.0)),
            ("wind_speed", json!(-1.0)),
            ("wind_speed_of_gust", json!(150.1)),
            ("wind_from_direction", json!(360.1)),
            ("relative_humidity", json!(100.1)),
            ("air_pressure_at_sea_level", json!(499.9)),
            ("cloud_area_fraction", json!(-0.1)),
            ("fog_area_fraction", json!(100.1)),
            ("dew_point_temperature", json!(100.1)),
            ("ultraviolet_index_clear_sky", json!(50.1)),
        ];
        let period = [
            ("precipitation", json!(-0.1)),
            ("precipitation_minimum", json!(1000.1)),
            ("precipitation_maximum", json!(-1.0)),
            ("precipitation_probability", json!(100.1)),
            ("thunder_probability", json!(-0.1)),
            ("temperature_minimum", json!(-100.1)),
            ("temperature_maximum", json!(100.1)),
        ];
        let places = forecast
            .into_iter()
            .map(|(field, value)| ("/forecast", "forecast", field, value))
            .chain(
                step.into_iter()
                    .map(|(field, value)| ("/forecast/steps/0", "forecast.steps[0]", field, value)),
            )
            .chain(period.into_iter().map(|(field, value)| {
                (
                    "/forecast/steps/0/periods/0",
                    "forecast.steps[0].periods[0]",
                    field,
                    value,
                )
            }));
        for (pointer, at, field, value) in places {
            let mut changed = base.clone();
            changed.pointer_mut(pointer).expect("its place")[field] = value;
            assert_eq!(
                read(&changed),
                Err(Error::Malformed {
                    at: format!("{at}.{field}"),
                    fault: Fault::OutOfRange
                }),
                "{at}.{field}"
            );
        }
        assert_eq!(
            Fault::OutOfRange.to_string(),
            "is outside its quantity's range"
        );
    }

    /// Technique: partition, each length and a symbol of no form, which
    /// the interface's reader never hands on. Oracle: specification, the
    /// lengths 1, 6 and 12 hours, and a symbol MET could send.
    #[test]
    fn each_length_reads_and_a_symbol_of_no_form_is_named() {
        for (hours, length) in [
            (1, Length::OneHour),
            (6, Length::SixHours),
            (12, Length::TwelveHours),
        ] {
            let mut forecast = read_by_the_interface();
            forecast.steps[0].periods[0].hours = hours;
            let read = made(&forecast).expect("read");
            assert_eq!(read.steps[0].periods[0].length, length);
            assert_eq!(length.hours(), i64::from(hours));
        }
        let mut forecast = read_by_the_interface();
        forecast.steps[0].periods[0].hours = 3;
        assert_eq!(
            made(&forecast),
            Err(Error::Malformed {
                at: "forecast.steps[0].periods[0].hours".to_owned(),
                fault: Fault::OutOfRange
            })
        );
        let mut forecast = read_by_the_interface();
        forecast.steps[0].periods[0].symbol = "Rain".to_owned();
        let refused = made(&forecast).expect_err("refused");
        assert_eq!(
            refused,
            Error::Malformed {
                at: "forecast.steps[0].periods[0].symbol".to_owned(),
                fault: Fault::Symbol {
                    code: "Rain".to_owned()
                }
            }
        );
        assert_eq!(
            refused.to_string(),
            "the forecast service's answer is malformed: \
             forecast.steps[0].periods[0].symbol \"Rain\" is no symbol's form"
        );
    }

    /// Technique: partition, each of the interface's errors: too long, no
    /// JSON and a field it names. Oracle: specification, the whole
    /// forecast is named where no field is.
    #[test]
    fn each_refusal_of_the_interface_s_is_said_at_its_place() {
        let json = atomos_json::from_str::<atomos_json::Value>("{").expect_err("no JSON");
        for (error, at, why) in [
            (
                interface::Error::TooLarge,
                "forecast",
                "is longer than is read",
            ),
            (interface::Error::Json(json), "forecast", "is no JSON"),
            (
                interface::Error::Invalid {
                    at: "forecast.steps".to_owned(),
                    why: "holds no step",
                },
                "forecast.steps",
                "holds no step",
            ),
        ] {
            assert_eq!(
                Error::from(error),
                Error::Malformed {
                    at: at.to_owned(),
                    fault: Fault::Unread { why }
                }
            );
        }
    }

    /// Technique: partition, each error the interface declares, one it
    /// does not, and parameters that are not the error's. Oracle:
    /// specification, the interface's errors, read by its own reader.
    #[test]
    fn the_interface_s_errors_are_read_typed() {
        for (refusal, error) in [
            (Refusal::NotHeld, Error::NotHeld),
            (Refusal::TooMany, Error::TooMany),
        ]
        .into_iter()
        .chain(CAUSES.map(|cause| (Refusal::Unavailable(cause), Error::Unavailable { cause })))
        {
            let reply = refusal.reply();
            assert_eq!(
                failed(
                    &reply.error.expect("an error"),
                    &atomos_json::Value::Object(reply.parameters)
                ),
                error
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
            failed(&"x".repeat(100), &json!({})),
            Error::Undeclared {
                error: "x".repeat(64)
            }
        );
        assert_eq!(
            failed("de.ts13.atomos.Forecasts.NotHeld", &json!({"why": 1})),
            Error::Malformed {
                at: "parameters.why".to_owned(),
                fault: Fault::Unread {
                    why: "is no field of the interface"
                }
            }
        );
    }

    /// Technique: partition, each error. Oracle: specification, what the
    /// person is told of it.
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

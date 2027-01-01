// SPDX-License-Identifier: Apache-2.0

//! A forecast as the service holds and answers it and the Weather reads
//! it -- the `CellForecast`, `Step` and `Period` of
//! `de.ts13.atomos.Forecasts` -- written as the interface's JSON
//! ([`Forecast::json`]) and read back from it ([`read`], [`from_value`]):
//! the one definition both sides hold, which the service's cache reads
//! what it kept with too.
//!
//! The reader's parts -- [`object`], [`field`], [`number`], [`optional`],
//! [`only`], [`symbol()`] and the bounds of steps and periods
//! ([`steps_checked`], [`periods_checked`]) -- are the service's too, for
//! MET's answer and its own files, so that every value of a forecast is
//! read one way wherever it comes from.
//!
//! **Bounded and checked**, however it was made: at most [`STEPS`] steps,
//! their times strictly increasing; each step's periods
//! of 1, 6 and 12 hours ([`HOURS`]), each at most once, shortest first, each
//! with a symbol of a symbol's form ([`crate::symbol::well_formed`]) --
//! which code it is, known or one MET added, is the model's to read; every
//! number finite,
//! the centre a position on the Earth. A value that breaks one is refused
//! with an [`Error`] that names where it is. Every field is the
//! interface's; one it does not have is refused, so that what reads is
//! what the writer wrote.

use atomos_json::{Map, Value};

use crate::symbol;

/// The most steps a forecast has: MET's complete answer has some 90, ten
/// days of them.
pub const STEPS: usize = 200;

/// The lengths a period has, in hours, in the order a step lists them.
pub const HOURS: [u8; 3] = [1, 6, 12];

/// The longest text read: a cache's file or an answer, unpacked.
pub const LARGEST: usize = 1 << 20;

/// What MET forecasts for a period after a step's time.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Period {
    /// How long it is, in hours: one of [`HOURS`].
    pub hours: u8,
    /// MET's symbol for it, such as `partlycloudy_day`.
    pub symbol: String,
    /// The precipitation expected, in millimetres.
    pub precipitation: Option<f64>,
    /// The least of it likely.
    pub precipitation_minimum: Option<f64>,
    /// The most of it likely.
    pub precipitation_maximum: Option<f64>,
    /// How likely any precipitation is, in percent.
    pub precipitation_probability: Option<f64>,
    /// How likely thunder is, in percent.
    pub thunder_probability: Option<f64>,
    /// The lowest temperature, in degrees Celsius.
    pub temperature_minimum: Option<f64>,
    /// The highest temperature, in degrees Celsius.
    pub temperature_maximum: Option<f64>,
}

/// One step of a forecast: the instant's values and its periods.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Step {
    /// Its time, in seconds since 1970.
    pub time: i64,
    /// The air's temperature, in degrees Celsius.
    pub temperature: f64,
    /// Its 10th percentile.
    pub temperature_percentile_10: Option<f64>,
    /// Its 90th percentile.
    pub temperature_percentile_90: Option<f64>,
    /// The temperature it feels like.
    pub apparent_temperature: Option<f64>,
    /// The wind's speed, in metres per second.
    pub wind_speed: Option<f64>,
    /// Its gusts' speed.
    pub wind_speed_of_gust: Option<f64>,
    /// Where it comes from, in degrees of the compass.
    pub wind_from_direction: Option<f64>,
    /// The relative humidity, in percent.
    pub relative_humidity: Option<f64>,
    /// The pressure at sea level, in hectopascals.
    pub air_pressure_at_sea_level: Option<f64>,
    /// How much of the sky clouds cover, in percent.
    pub cloud_area_fraction: Option<f64>,
    /// How much of it fog covers, in percent.
    pub fog_area_fraction: Option<f64>,
    /// The dew point, in degrees Celsius.
    pub dew_point_temperature: Option<f64>,
    /// The ultraviolet index under a clear sky.
    pub ultraviolet_index_clear_sky: Option<f64>,
    /// The periods after it, shortest first.
    pub periods: Vec<Period>,
}

/// A forecast of one cell.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Forecast {
    /// The latitude of the cell's centre, which MET was asked for.
    pub latitude: f64,
    /// Its longitude.
    pub longitude: f64,
    /// The altitude MET gives it, in metres.
    pub altitude: Option<f64>,
    /// When MET's model run was made, in seconds since 1970.
    pub updated: i64,
    /// When the service fetched it.
    pub fetched: i64,
    /// Until when it is current.
    pub expires: i64,
    /// Its steps, in order of time.
    pub steps: Vec<Step>,
}

atomos_error::error! {
    /// Why a forecast, or MET's answer, could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// It is longer than [`LARGEST`].
        #[error("it is longer than the {LARGEST} bytes read")]
        TooLarge,
        /// It is no JSON.
        #[error("it is no JSON")]
        Json(#[source] atomos_json::Error),
        /// A value is not as it must be.
        #[error("{at} {why}")]
        Invalid {
            /// Where it is, as a path of fields and indices: `steps[3].time`.
            at: String,
            /// What is wrong with it.
            why: &'static str,
        },
    }
}

/// The error of the value at `at`.
#[must_use]
pub fn invalid(at: &str, why: &'static str) -> Error {
    Error::Invalid {
        at: at.to_owned(),
        why,
    }
}

/// `value` as an object.
///
/// # Errors
///
/// [`Error::Invalid`] at `at`, where it is none.
pub fn object<'a>(value: &'a Value, at: &str) -> Result<&'a Map<String, Value>, Error> {
    value.as_object().ok_or_else(|| invalid(at, "is no object"))
}

/// The field `name` of `object`, which must be there.
///
/// # Errors
///
/// [`Error::Invalid`] at the field, where it is missing.
pub fn field<'a>(object: &'a Map<String, Value>, name: &str, at: &str) -> Result<&'a Value, Error> {
    object
        .get(name)
        .ok_or_else(|| invalid(&format!("{at}.{name}"), "is missing"))
}

/// The number `value` at `at`, which must be finite.
///
/// # Errors
///
/// [`Error::Invalid`] at `at`, where it is no finite number.
pub fn number(value: &Value, at: &str) -> Result<f64, Error> {
    value
        .as_f64()
        .filter(|number| number.is_finite())
        .ok_or_else(|| invalid(at, "is no finite number"))
}

/// The number in the field `name` of `object`, where it is there and not
/// null.
///
/// # Errors
///
/// [`Error::Invalid`] at the field, where it is no finite number.
pub fn optional(object: &Map<String, Value>, name: &str, at: &str) -> Result<Option<f64>, Error> {
    match object.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => number(value, &format!("{at}.{name}")).map(Some),
    }
}

/// The whole number `value` at `at`.
fn whole(value: &Value, at: &str) -> Result<i64, Error> {
    value
        .as_i64()
        .ok_or_else(|| invalid(at, "is no whole number"))
}

/// Refuse a field of `object` that none of `known` names.
///
/// # Errors
///
/// [`Error::Invalid`] at the first such field.
pub fn only(object: &Map<String, Value>, known: &[&str], at: &str) -> Result<(), Error> {
    match object.keys().find(|key| !known.contains(&key.as_str())) {
        Some(key) => Err(invalid(
            &format!("{at}.{key}"),
            "is no field of the interface",
        )),
        None => Ok(()),
    }
}

/// The names of a period's numbers, in the order the interface lists them.
pub const PERIOD_NUMBERS: [&str; 7] = [
    "precipitation",
    "precipitation_minimum",
    "precipitation_maximum",
    "precipitation_probability",
    "thunder_probability",
    "temperature_minimum",
    "temperature_maximum",
];

/// The names of a step's optional numbers, in the order the interface
/// lists them.
pub const STEP_NUMBERS: [&str; 13] = [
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
    // Not optional, and listed here so that the step's fields are known.
    "temperature",
];

impl Period {
    /// Its optional numbers, by name, in [`PERIOD_NUMBERS`]'s order.
    fn numbers(&self) -> [Option<f64>; 7] {
        [
            self.precipitation,
            self.precipitation_minimum,
            self.precipitation_maximum,
            self.precipitation_probability,
            self.thunder_probability,
            self.temperature_minimum,
            self.temperature_maximum,
        ]
    }

    /// Its optional numbers set from `numbers`, in [`PERIOD_NUMBERS`]'s
    /// order.
    #[must_use]
    pub fn with_numbers(mut self, numbers: [Option<f64>; 7]) -> Self {
        [
            self.precipitation,
            self.precipitation_minimum,
            self.precipitation_maximum,
            self.precipitation_probability,
            self.thunder_probability,
            self.temperature_minimum,
            self.temperature_maximum,
        ] = numbers;
        self
    }

    /// The period as the interface writes it.
    #[must_use]
    pub fn json(&self) -> Value {
        let mut object = Map::new();
        object.insert("hours".to_owned(), Value::from(self.hours));
        object.insert("symbol".to_owned(), Value::from(self.symbol.as_str()));
        put(&mut object, &PERIOD_NUMBERS, &self.numbers());
        Value::Object(object)
    }
}

impl Step {
    /// Its optional numbers, by name, in [`STEP_NUMBERS`]'s order, the
    /// temperature last.
    fn numbers(&self) -> [Option<f64>; 13] {
        [
            self.temperature_percentile_10,
            self.temperature_percentile_90,
            self.apparent_temperature,
            self.wind_speed,
            self.wind_speed_of_gust,
            self.wind_from_direction,
            self.relative_humidity,
            self.air_pressure_at_sea_level,
            self.cloud_area_fraction,
            self.fog_area_fraction,
            self.dew_point_temperature,
            self.ultraviolet_index_clear_sky,
            Some(self.temperature),
        ]
    }

    /// Its optional numbers set from the first twelve of `numbers`, in
    /// [`STEP_NUMBERS`]'s order.
    #[must_use]
    pub fn with_numbers(mut self, numbers: &[Option<f64>; 12]) -> Self {
        [
            self.temperature_percentile_10,
            self.temperature_percentile_90,
            self.apparent_temperature,
            self.wind_speed,
            self.wind_speed_of_gust,
            self.wind_from_direction,
            self.relative_humidity,
            self.air_pressure_at_sea_level,
            self.cloud_area_fraction,
            self.fog_area_fraction,
            self.dew_point_temperature,
            self.ultraviolet_index_clear_sky,
        ] = *numbers;
        self
    }

    /// The step as the interface writes it.
    #[must_use]
    pub fn json(&self) -> Value {
        let mut object = Map::new();
        object.insert("time".to_owned(), Value::from(self.time));
        put(&mut object, &STEP_NUMBERS, &self.numbers());
        object.insert(
            "periods".to_owned(),
            Value::Array(self.periods.iter().map(Period::json).collect()),
        );
        Value::Object(object)
    }
}

/// Each of `values` that is there put into `object` under its name.
fn put(object: &mut Map<String, Value>, names: &[&str], values: &[Option<f64>]) {
    for (name, value) in names.iter().zip(values) {
        if let Some(value) = value {
            object.insert((*name).to_owned(), Value::from(*value));
        }
    }
}

impl Forecast {
    /// The forecast as the interface writes it: a number that is not there
    /// is left out.
    #[must_use]
    pub fn json(&self) -> Value {
        let mut object = Map::new();
        object.insert("latitude".to_owned(), Value::from(self.latitude));
        object.insert("longitude".to_owned(), Value::from(self.longitude));
        if let Some(altitude) = self.altitude {
            object.insert("altitude".to_owned(), Value::from(altitude));
        }
        object.insert("updated".to_owned(), Value::from(self.updated));
        object.insert("fetched".to_owned(), Value::from(self.fetched));
        object.insert("expires".to_owned(), Value::from(self.expires));
        object.insert(
            "steps".to_owned(),
            Value::Array(self.steps.iter().map(Step::json).collect()),
        );
        Value::Object(object)
    }
}

/// Refuse `steps` where they break a bound: more than [`STEPS`], their
/// times not strictly increasing; `at` is where they are. A forecast of no
/// step is the interface's (`steps: []Step`), which the Weather shows as
/// such; that MET's answer holds one at least is the service's to check.
///
/// # Errors
///
/// [`Error::Invalid`], naming the bound broken.
pub fn steps_checked(steps: &[Step], at: &str) -> Result<(), Error> {
    if steps.len() > STEPS {
        return Err(invalid(at, "holds more than 200 steps"));
    }
    match steps
        .windows(2)
        .position(|pair| pair.first().map(|step| step.time) >= pair.get(1).map(|step| step.time))
    {
        Some(index) => Err(invalid(
            &format!("{at}[{}].time", index + 1),
            "is not after the step before it",
        )),
        None => Ok(()),
    }
}

/// Refuse `periods` where their hours are not each of [`HOURS`] at most
/// once, shortest first; `at` is the step's path.
///
/// # Errors
///
/// [`Error::Invalid`] at the first period out of order.
pub fn periods_checked(periods: &[Period], at: &str) -> Result<(), Error> {
    let mut longest = 0;
    for (index, period) in periods.iter().enumerate() {
        if !HOURS.contains(&period.hours) || period.hours <= longest {
            return Err(invalid(
                &format!("{at}.periods[{index}].hours"),
                "is no period of 1, 6 or 12 hours after the step's shorter ones",
            ));
        }
        longest = period.hours;
    }
    Ok(())
}

/// The symbol `value` at `at`, of a symbol's form.
///
/// # Errors
///
/// [`Error::Invalid`] at `at`, where it is no string of the form.
pub fn symbol(value: &Value, at: &str) -> Result<String, Error> {
    value
        .as_str()
        .filter(|symbol| symbol::well_formed(symbol))
        .map(str::to_owned)
        .ok_or_else(|| invalid(at, "is no symbol's form"))
}

/// The period `value` at `at`, as the interface writes it.
fn period(value: &Value, at: &str) -> Result<Period, Error> {
    let object = object(value, at)?;
    let mut known = PERIOD_NUMBERS.to_vec();
    known.extend(["hours", "symbol"]);
    only(object, &known, at)?;
    let hours = field(object, "hours", at)?
        .as_u64()
        .and_then(|hours| u8::try_from(hours).ok())
        .ok_or_else(|| invalid(&format!("{at}.hours"), "is no number of hours"))?;
    let symbol = symbol(field(object, "symbol", at)?, &format!("{at}.symbol"))?;
    let mut numbers = [None; 7];
    for (number, name) in numbers.iter_mut().zip(PERIOD_NUMBERS) {
        *number = optional(object, name, at)?;
    }
    Ok(Period {
        hours,
        symbol,
        ..Period::default()
    }
    .with_numbers(numbers))
}

/// The step `value` at `at`, as the interface writes it.
fn step(value: &Value, at: &str) -> Result<Step, Error> {
    let object = object(value, at)?;
    let mut known = STEP_NUMBERS.to_vec();
    known.extend(["time", "periods"]);
    only(object, &known, at)?;
    let time = whole(field(object, "time", at)?, &format!("{at}.time"))?;
    let temperature = number(
        field(object, "temperature", at)?,
        &format!("{at}.temperature"),
    )?;
    let mut numbers = [None; 12];
    for (number, name) in numbers.iter_mut().zip(STEP_NUMBERS) {
        *number = optional(object, name, at)?;
    }
    let periods_at = format!("{at}.periods");
    let Value::Array(listed) = field(object, "periods", at)? else {
        return Err(invalid(&periods_at, "is no list"));
    };
    let periods = listed
        .iter()
        .enumerate()
        .map(|(index, value)| period(value, &format!("{periods_at}[{index}]")))
        .collect::<Result<Vec<_>, _>>()?;
    periods_checked(&periods, at)?;
    Ok(Step {
        time,
        temperature,
        periods,
        ..Step::default()
    }
    .with_numbers(&numbers))
}

/// The forecast `value` at `at`, as the interface writes it.
///
/// # Errors
///
/// [`Error::Invalid`], naming where it breaks a bound.
pub fn from_value(value: &Value, at: &str) -> Result<Forecast, Error> {
    let object = object(value, at)?;
    only(
        object,
        &[
            "latitude",
            "longitude",
            "altitude",
            "updated",
            "fetched",
            "expires",
            "steps",
        ],
        at,
    )?;
    let place = |name: &str, most: f64| -> Result<f64, Error> {
        let path = format!("{at}.{name}");
        let value = number(field(object, name, at)?, &path)?;
        if value.abs() > most {
            return Err(invalid(&path, "is beyond the Earth"));
        }
        Ok(value)
    };
    let latitude = place("latitude", 90.0)?;
    let longitude = place("longitude", 180.0)?;
    let moment = |name: &str| whole(field(object, name, at)?, &format!("{at}.{name}"));
    let steps_at = format!("{at}.steps");
    let Value::Array(listed) = field(object, "steps", at)? else {
        return Err(invalid(&steps_at, "is no list"));
    };
    let steps = listed
        .iter()
        .enumerate()
        .map(|(index, value)| step(value, &format!("{steps_at}[{index}]")))
        .collect::<Result<Vec<_>, _>>()?;
    steps_checked(&steps, &steps_at)?;
    Ok(Forecast {
        latitude,
        longitude,
        altitude: optional(object, "altitude", at)?,
        updated: moment("updated")?,
        fetched: moment("fetched")?,
        expires: moment("expires")?,
        steps,
    })
}

/// A forecast as the interface writes it, at most [`LARGEST`] bytes.
///
/// # Errors
///
/// [`Error`]: too long, no JSON, or a value that breaks a bound, named.
pub fn read(input: &[u8]) -> Result<Forecast, Error> {
    if input.len() > LARGEST {
        return Err(Error::TooLarge);
    }
    let value: Value = atomos_json::from_slice(input).map_err(Error::Json)?;
    from_value(&value, "forecast")
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_json::{Value, json};
    use atomos_testkit::floats;
    use proptest::prelude::*;

    use super::{Error, Forecast, LARGEST, Period, STEPS, Step, read};

    /// A forecast of two steps, every field of the first given.
    pub(crate) fn sample() -> Forecast {
        Forecast {
            latitude: 59.92,
            longitude: 10.76,
            altitude: Some(3.0),
            updated: 1_797_812_932,
            fetched: 1_797_816_664,
            expires: 1_797_817_033,
            steps: vec![
                Step {
                    time: 1_797_814_800,
                    temperature: 3.4,
                    temperature_percentile_10: Some(2.5),
                    temperature_percentile_90: Some(4.2),
                    apparent_temperature: Some(2.1),
                    wind_speed: Some(1.5),
                    wind_speed_of_gust: Some(2.7),
                    wind_from_direction: Some(87.0),
                    relative_humidity: Some(98.5),
                    air_pressure_at_sea_level: Some(1002.1),
                    cloud_area_fraction: Some(100.0),
                    fog_area_fraction: Some(2.4),
                    dew_point_temperature: Some(3.0),
                    ultraviolet_index_clear_sky: Some(0.0),
                    periods: vec![
                        Period {
                            hours: 1,
                            symbol: "cloudy".to_owned(),
                            precipitation: Some(0.0),
                            precipitation_minimum: Some(0.0),
                            precipitation_maximum: Some(0.1),
                            precipitation_probability: Some(0.7),
                            thunder_probability: Some(0.1),
                            ..Period::default()
                        },
                        Period {
                            hours: 6,
                            symbol: "fog".to_owned(),
                            temperature_minimum: Some(2.8),
                            temperature_maximum: Some(3.3),
                            ..Period::default()
                        },
                        Period {
                            hours: 12,
                            symbol: "clearsky_night".to_owned(),
                            ..Period::default()
                        },
                    ],
                },
                Step {
                    time: 1_797_818_400,
                    temperature: -2.0,
                    ..Step::default()
                },
            ],
        }
    }

    /// Technique: example, a forecast of every field and one of no step.
    /// Oracle: round trip, what the service writes is what the Weather
    /// reads, a number not there left out.
    #[test]
    fn a_forecast_written_reads_back_as_itself() {
        let stepless = Forecast {
            steps: Vec::new(),
            ..sample()
        };
        assert_eq!(
            read(stepless.json().to_string().as_bytes()).expect("read back"),
            stepless
        );
        let forecast = sample();
        let written = forecast.json().to_string();
        assert_eq!(read(written.as_bytes()).expect("read back"), forecast);
        // A number that is not there is left out, not written null.
        assert!(!written.contains("null"), "{written}");
        assert!(
            written.contains(r#"{"periods":[],"temperature":-2.0,"time":1797818400}"#),
            "{written}"
        );
        let mut without = forecast;
        without.altitude = None;
        assert!(!without.json().to_string().contains("altitude"));
    }

    /// `value` with what is at `pointer` (RFC 6901) set to `to`, or taken
    /// away where `to` is none; the whole, where `pointer` is empty.
    pub(crate) fn changed(mut value: Value, pointer: &str, to: Option<Value>) -> Value {
        let Some((parent, key)) = pointer.rsplit_once('/') else {
            return to.unwrap_or(Value::Null);
        };
        match (value.pointer_mut(parent).expect("its parent"), to) {
            (Value::Object(object), Some(to)) => {
                object.insert(key.to_owned(), to);
            }
            (Value::Object(object), None) => {
                object.remove(key);
            }
            (Value::Array(array), Some(to)) => {
                array[key.parse::<usize>().expect("an index")] = to;
            }
            _ => panic!("{pointer} is no place a value is set"),
        }
        value
    }

    /// What `value` is refused with, said.
    fn refused(value: &Value) -> String {
        atomos_error::said(&read(value.to_string().as_bytes()).expect_err("refused"))
    }

    /// Technique: partition, each bound broken once. Oracle:
    /// specification, the interface's description and the module's bounds,
    /// each refusal naming where it is.
    #[test]
    fn a_value_that_breaks_a_bound_is_refused_by_where_it_is() {
        let base = || sample().json();
        let cases: [(&str, Option<Value>, &str); 15] = [
            (
                "/latitude",
                Some(json!(90.5)),
                "forecast.latitude is beyond the Earth",
            ),
            (
                "/longitude",
                Some(json!("east")),
                "forecast.longitude is no finite number",
            ),
            (
                "/updated",
                Some(json!(1.5)),
                "forecast.updated is no whole number",
            ),
            ("/expires", None, "forecast.expires is missing"),
            (
                "/extra",
                Some(json!(1)),
                "forecast.extra is no field of the interface",
            ),
            ("/steps", Some(json!({})), "forecast.steps is no list"),
            (
                "/steps/1/time",
                Some(json!(1_797_814_800)),
                "forecast.steps[1].time is not after the step before it",
            ),
            (
                "/steps/0/temperature",
                Some(Value::Null),
                "forecast.steps[0].temperature is no finite number",
            ),
            (
                "/steps/0/wind_speed",
                Some(json!("fast")),
                "forecast.steps[0].wind_speed is no finite number",
            ),
            (
                "/steps/0/periods",
                Some(json!(1)),
                "forecast.steps[0].periods is no list",
            ),
            (
                "/steps/0/periods/0/symbol",
                Some(json!("Sunny")),
                "forecast.steps[0].periods[0].symbol is no symbol's form",
            ),
            (
                "/steps/0/periods/0/hours",
                Some(json!(300)),
                "forecast.steps[0].periods[0].hours is no number of hours",
            ),
            (
                "/steps/0/periods/1/hours",
                Some(json!(1)),
                "forecast.steps[0].periods[1].hours is no period of 1, 6 or 12 hours after the step's shorter ones",
            ),
            (
                "/steps/0/periods/2/hours",
                Some(json!(24)),
                "forecast.steps[0].periods[2].hours is no period of 1, 6 or 12 hours after the step's shorter ones",
            ),
            (
                "/steps/0/periods/0",
                Some(json!([])),
                "forecast.steps[0].periods[0] is no object",
            ),
        ];
        for (pointer, to, said) in cases {
            assert_eq!(refused(&changed(base(), pointer, to)), said, "{pointer}");
        }
        assert_eq!(refused(&json!([])), "forecast is no object");
        let mut many = sample();
        many.steps = (0..=i64::try_from(STEPS).expect("a count"))
            .map(|time| Step {
                time,
                ..Step::default()
            })
            .collect();
        assert_eq!(
            refused(&many.json()),
            "forecast.steps holds more than 200 steps"
        );
        // A null for a number not there reads as its absence.
        let mut nulled = sample().json();
        nulled["altitude"] = Value::Null;
        assert_eq!(
            read(nulled.to_string().as_bytes()).expect("read").altitude,
            None
        );
    }

    /// Technique: boundary value, one byte past the bound, and no JSON.
    /// Oracle: specification, [`LARGEST`].
    #[test]
    fn what_is_too_long_or_no_json_is_refused_before_it_is_read() {
        assert!(matches!(
            read(&vec![b' '; LARGEST + 1]),
            Err(Error::TooLarge)
        ));
        assert_eq!(
            Error::TooLarge.to_string(),
            "it is longer than the 1048576 bytes read"
        );
        let error = read(b"{").expect_err("no JSON");
        assert!(matches!(error, Error::Json(_)));
        assert!(atomos_error::said(&error).starts_with("it is no JSON: "));
    }

    /// Any number a forecast may hold, or none.
    fn maybe() -> impl Strategy<Value = Option<f64>> {
        proptest::option::of(floats::within(-1.0e6_f64..1.0e6))
    }

    /// Any period of `hours`.
    fn period(hours: u8) -> impl Strategy<Value = Period> {
        (
            proptest::sample::select(vec![
                "cloudy",
                "fog",
                "clearsky_day",
                "rainshowers_polartwilight",
                "sandstorm_night",
            ]),
            proptest::array::uniform7(maybe()),
        )
            .prop_map(move |(symbol, numbers)| {
                Period {
                    hours,
                    symbol: symbol.to_owned(),
                    ..Period::default()
                }
                .with_numbers(numbers)
            })
    }

    /// Any step at `time`.
    fn step(time: i64) -> impl Strategy<Value = Step> {
        (
            floats::within(-100.0_f64..100.0),
            proptest::array::uniform12(maybe()),
            proptest::option::of(period(1)),
            proptest::option::of(period(6)),
            proptest::option::of(period(12)),
        )
            .prop_map(move |(temperature, numbers, one, six, twelve)| {
                Step {
                    time,
                    temperature,
                    periods: [one, six, twelve].into_iter().flatten().collect(),
                    ..Step::default()
                }
                .with_numbers(&numbers)
            })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property, any forecast within the bounds. Oracle:
        /// round trip.
        #[test]
        fn every_forecast_written_reads_back_as_itself(
            latitude in floats::within(-90.0_f64..=90.0),
            longitude in floats::within(-180.0_f64..=180.0),
            altitude in maybe(),
            moments in proptest::array::uniform3(0_i64..4_000_000_000),
            steps in proptest::collection::vec(step(0), 0..12),
        ) {
            let forecast = Forecast {
                latitude,
                longitude,
                altitude,
                updated: moments[0],
                fetched: moments[1],
                expires: moments[2],
                steps: steps
                    .into_iter()
                    .zip(0_i64..)
                    .map(|(step, hour)| Step { time: hour * 3_600, ..step })
                    .collect(),
            };
            prop_assert_eq!(read(forecast.json().to_string().as_bytes()).expect("read back"), forecast);
        }

        /// Technique: property, any bytes. Oracle: robustness, a forecast
        /// or a refusal, never a panic.
        #[test]
        fn any_bytes_are_a_forecast_or_refused_and_never_a_panic(
            bytes in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let _ = read(&bytes);
        }
    }
}

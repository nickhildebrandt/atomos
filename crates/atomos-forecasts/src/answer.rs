// SPDX-License-Identifier: Apache-2.0

//! MET Norway's answer -- `locationforecast/2.0/complete`, `GeoJSON` -- read
//! into the steps of a [`Forecast`]: the one reader of what MET sends
//! (decision 0206; fuzzed by `read_forecasts_answer`).
//!
//! What it takes, and from where: the altitude, the third of the
//! geometry's coordinates; the model run's time, `properties.meta.updated_at`;
//! and each entry of `properties.timeseries` -- its `time`, the instant's
//! details, and its `next_1_hours`, `next_6_hours` and `next_12_hours`,
//! each a symbol and the details MET gives. What else MET sends is passed
//! over, so that a field it adds reads; what it takes is held to the
//! forecast's bounds (`atomos_forecasts_interface::forecast`) and to its own: a moment as RFC
//! 3339 writes it at UTC, a temperature at every instant, a symbol in each
//! period. A value that breaks one is refused, named by its path in the
//! answer: `answer.properties.timeseries[3].data.instant.details.air_temperature`.
//!
//! **What it passes over is never held** (its private `Kept`): the answer
//! is read into a tree of what the reader reads alone -- the fields it
//! names, at most [`forecast::STEPS`] and one entries of the time series, a
//! value where a number or a string is read -- and the rest is read past as
//! it comes. A tree of the whole answer costs what its shape says, not its
//! length: a megabyte of objects of one field each was a hundred megabytes
//! held, and sixteen such fetches at once 1.4 GB (2026-12-21).

use atomos_forecasts_interface::forecast::{
    self, Error, Forecast, LARGEST, Period, STEPS, Step, field, invalid, number, object, optional,
};
use atomos_json::{Map, Value};
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use crate::cell::Cell;

/// What MET's answer holds of a forecast.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    /// The altitude MET gives the position, in metres.
    pub altitude: Option<f64>,
    /// When the model run was made, in seconds since 1970.
    pub updated: i64,
    /// The steps, in order of time.
    pub steps: Vec<Step>,
}

impl Answer {
    /// The forecast of `cell` it is, fetched at `fetched` and current until
    /// `expires`.
    #[must_use]
    pub fn forecast(self, cell: &Cell, fetched: i64, expires: i64) -> Forecast {
        Forecast {
            latitude: cell.latitude(),
            longitude: cell.longitude(),
            altitude: self.altitude,
            updated: self.updated,
            fetched,
            expires,
            steps: self.steps,
        }
    }
}

/// MET's names of a step's numbers, in the order of the step's
/// ([`Step`]): MET's `air_temperature` is read on its own.
const INSTANT: [&str; 12] = [
    "air_temperature_percentile_10",
    "air_temperature_percentile_90",
    "apparent_air_temperature",
    "wind_speed",
    "wind_speed_of_gust",
    "wind_from_direction",
    "relative_humidity",
    "air_pressure_at_sea_level",
    "cloud_area_fraction",
    "fog_area_fraction",
    "dew_point_temperature",
    "ultraviolet_index_clear_sky",
];

/// MET's names of a period's numbers, in the order of the period's
/// ([`Period`]).
const NEXT: [&str; 7] = [
    "precipitation_amount",
    "precipitation_amount_min",
    "precipitation_amount_max",
    "probability_of_precipitation",
    "probability_of_thunder",
    "air_temperature_min",
    "air_temperature_max",
];

/// The moment `value` at `at` names.
fn moment(value: &Value, at: &str) -> Result<i64, Error> {
    value
        .as_str()
        .and_then(crate::time::moment)
        .ok_or_else(|| invalid(at, "is no moment of RFC 3339 at UTC"))
}

/// The period of `hours` MET gives in `data`'s `next_<hours>_hours`, where
/// it gives one.
fn period(data: &Map<String, Value>, hours: u8, at: &str) -> Result<Option<Period>, Error> {
    let name = format!("next_{hours}_hours");
    let Some(value) = data.get(&name) else {
        return Ok(None);
    };
    let at = format!("{at}.{name}");
    let next = object(value, &at)?;
    let summary_at = format!("{at}.summary");
    let summary = object(field(next, "summary", &at)?, &summary_at)?;
    let symbol = forecast::symbol(
        field(summary, "symbol_code", &summary_at)?,
        &format!("{summary_at}.symbol_code"),
    )?;
    let mut numbers = [None; 7];
    if let Some(details) = next.get("details") {
        let details_at = format!("{at}.details");
        let details = object(details, &details_at)?;
        for (number, name) in numbers.iter_mut().zip(NEXT) {
            *number = optional(details, name, &details_at)?;
        }
    }
    Ok(Some(
        Period {
            hours,
            symbol,
            ..Period::default()
        }
        .with_numbers(numbers),
    ))
}

/// The step of the entry `value` of the time series, at `at`.
fn step(value: &Value, at: &str) -> Result<Step, Error> {
    let entry = object(value, at)?;
    let time = moment(field(entry, "time", at)?, &format!("{at}.time"))?;
    let data_at = format!("{at}.data");
    let data = object(field(entry, "data", at)?, &data_at)?;
    let instant_at = format!("{data_at}.instant");
    let instant = object(field(data, "instant", &data_at)?, &instant_at)?;
    let details_at = format!("{instant_at}.details");
    let details = object(field(instant, "details", &instant_at)?, &details_at)?;
    let temperature = number(
        field(details, "air_temperature", &details_at)?,
        &format!("{details_at}.air_temperature"),
    )?;
    let mut numbers = [None; 12];
    for (number, name) in numbers.iter_mut().zip(INSTANT) {
        *number = optional(details, name, &details_at)?;
    }
    let mut periods = Vec::new();
    for hours in forecast::HOURS {
        periods.extend(period(data, hours, &data_at)?);
    }
    Ok(Step {
        time,
        temperature,
        periods,
        ..Step::default()
    }
    .with_numbers(&numbers))
}

/// The altitude in `root`'s geometry, its third coordinate, where it gives
/// one.
fn altitude(root: &Map<String, Value>) -> Result<Option<f64>, Error> {
    let Some(geometry) = root.get("geometry") else {
        return Ok(None);
    };
    let geometry = object(geometry, "answer.geometry")?;
    let at = "answer.geometry.coordinates";
    let Some(Value::Array(coordinates)) = geometry.get("coordinates") else {
        return Err(invalid(at, "is no list"));
    };
    if !(2..=3).contains(&coordinates.len()) {
        return Err(invalid(at, "is no position of two or three coordinates"));
    }
    let mut read = Vec::new();
    for (index, coordinate) in coordinates.iter().enumerate() {
        read.push(number(coordinate, &format!("{at}[{index}]"))?);
    }
    Ok(read.get(2).copied())
}

/// How much of a value of MET's answer is held as it is read: the part the
/// reader reads, and nothing of what it passes over.
#[derive(Debug, Clone, Copy)]
enum Kept {
    /// A number, a string, a boolean or null, as it is; a list or an
    /// object as an empty one, its content read past -- refused as the
    /// value it is not, as it would be whole.
    Scalar,
    /// An object, of its fields those the function names, each held as it
    /// says.
    Object(fn(&str) -> Option<Kept>),
    /// A list, of its entries the first `count`, each held as `entry` says.
    List {
        /// How many entries are held.
        count: usize,
        /// How each is held.
        entry: &'static Kept,
    },
}

/// The answer's fields read.
fn root(name: &str) -> Option<Kept> {
    match name {
        "geometry" => Some(Kept::Object(geometry)),
        "properties" => Some(Kept::Object(properties)),
        _ => None,
    }
}

/// The geometry's: its coordinates, a fourth held, so that a list longer
/// than a position is refused as one.
fn geometry(name: &str) -> Option<Kept> {
    (name == "coordinates").then_some(Kept::List {
        count: 4,
        entry: &Kept::Scalar,
    })
}

/// The properties': the model run, and the time series -- an entry past
/// [`STEPS`] held, so that a longer one is refused as one.
fn properties(name: &str) -> Option<Kept> {
    match name {
        "meta" => Some(Kept::Object(meta)),
        "timeseries" => Some(Kept::List {
            count: STEPS + 1,
            entry: &Kept::Object(entry),
        }),
        _ => None,
    }
}

/// The model run's: its time.
fn meta(name: &str) -> Option<Kept> {
    (name == "updated_at").then_some(Kept::Scalar)
}

/// An entry's of the time series: its time and its data.
fn entry(name: &str) -> Option<Kept> {
    match name {
        "time" => Some(Kept::Scalar),
        "data" => Some(Kept::Object(data)),
        _ => None,
    }
}

/// An entry's data: the instant, and each period of [`forecast::HOURS`].
fn data(name: &str) -> Option<Kept> {
    if name == "instant" {
        return Some(Kept::Object(instant));
    }
    forecast::HOURS
        .iter()
        .any(|hours| name == format!("next_{hours}_hours"))
        .then_some(Kept::Object(next))
}

/// The instant's: its details.
fn instant(name: &str) -> Option<Kept> {
    (name == "details").then_some(Kept::Object(instant_details))
}

/// The instant's details: the temperature and [`INSTANT`].
fn instant_details(name: &str) -> Option<Kept> {
    (name == "air_temperature" || INSTANT.contains(&name)).then_some(Kept::Scalar)
}

/// A period's: its summary and its details.
fn next(name: &str) -> Option<Kept> {
    match name {
        "summary" => Some(Kept::Object(summary)),
        "details" => Some(Kept::Object(next_details)),
        _ => None,
    }
}

/// A period's summary: its symbol.
fn summary(name: &str) -> Option<Kept> {
    (name == "symbol_code").then_some(Kept::Scalar)
}

/// A period's details: [`NEXT`].
fn next_details(name: &str) -> Option<Kept> {
    NEXT.contains(&name).then_some(Kept::Scalar)
}

impl<'de> DeserializeSeed<'de> for Kept {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Kept {
    type Value = Value;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut entries = Vec::new();
        if let Self::List { count, entry } = self {
            while entries.len() < count {
                let Some(value) = seq.next_element_seed(*entry)? else {
                    return Ok(Value::Array(entries));
                };
                entries.push(value);
            }
        }
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Value::Array(entries))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some(name) = map.next_key::<String>()? {
            let held = match self {
                Self::Object(fields) => fields(&name),
                Self::Scalar | Self::List { .. } => None,
            };
            match held {
                Some(held) => {
                    object.insert(name, map.next_value_seed(held)?);
                }
                None => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(Value::Object(object))
    }
}

/// The tree of `input` the reader reads ([`Kept`]).
fn kept(input: &[u8]) -> Result<Value, atomos_json::Error> {
    let mut deserializer = atomos_json::Deserializer::from_slice(input);
    let value = Kept::Object(root).deserialize(&mut deserializer)?;
    deserializer.end()?;
    Ok(value)
}

/// MET's complete answer, unpacked, at most [`LARGEST`] bytes.
///
/// # Errors
///
/// [`Error`]: too long, no JSON, or a value that breaks a bound, named by
/// its path in the answer.
pub fn read(input: &[u8]) -> Result<Answer, Error> {
    if input.len() > LARGEST {
        return Err(Error::TooLarge);
    }
    let value = kept(input).map_err(Error::Json)?;
    let root = object(&value, "answer")?;
    let altitude = altitude(root)?;
    let properties_at = "answer.properties";
    let properties = object(field(root, "properties", "answer")?, properties_at)?;
    let meta_at = "answer.properties.meta";
    let meta = object(field(properties, "meta", properties_at)?, meta_at)?;
    let updated = moment(
        field(meta, "updated_at", meta_at)?,
        "answer.properties.meta.updated_at",
    )?;
    let series_at = "answer.properties.timeseries";
    let Value::Array(series) = field(properties, "timeseries", properties_at)? else {
        return Err(invalid(series_at, "is no list"));
    };
    let steps = series
        .iter()
        .enumerate()
        .map(|(index, entry)| step(entry, &format!("{series_at}[{index}]")))
        .collect::<Result<Vec<_>, _>>()?;
    if steps.is_empty() {
        return Err(invalid(series_at, "holds no step"));
    }
    forecast::steps_checked(&steps, series_at)?;
    Ok(Answer {
        altitude,
        updated,
        steps,
    })
}

#[cfg(test)]
mod tests {
    use atomos_forecasts_interface::forecast::{Error, Period, STEPS};
    use atomos_json::{Value, json};

    use super::{Answer, Kept, kept, read};
    use crate::cell::Cell;
    use crate::tests::changed;

    /// MET's complete answer for Oslo, trimmed to its first entries.
    fn oslo() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/met/oslo-complete.json"
        );
        atomos_json::from_slice(&std::fs::read(path).expect("the fixture")).expect("JSON")
    }

    #[test]
    fn met_s_answer_for_oslo_is_read_whole() {
        let answer = read(oslo().to_string().as_bytes()).expect("read");
        assert_eq!(answer.altitude, Some(3.0));
        assert_eq!(answer.updated, 1_797_812_932);
        let first = answer.steps.first().expect("a step");
        assert_eq!(first.time, 1_797_814_800);
        assert_eq!(first.temperature, 3.4);
        assert_eq!(first.temperature_percentile_10, Some(2.5));
        assert_eq!(first.temperature_percentile_90, Some(4.2));
        assert_eq!(first.apparent_temperature, Some(2.1));
        assert_eq!(first.wind_speed, Some(1.5));
        assert_eq!(first.wind_speed_of_gust, Some(2.7));
        assert_eq!(first.wind_from_direction, Some(87.0));
        assert_eq!(first.relative_humidity, Some(98.5));
        assert_eq!(first.air_pressure_at_sea_level, Some(1002.1));
        assert_eq!(first.cloud_area_fraction, Some(100.0));
        assert_eq!(first.fog_area_fraction, Some(2.4));
        assert_eq!(first.dew_point_temperature, Some(3.0));
        assert_eq!(first.ultraviolet_index_clear_sky, Some(0.0));
        assert_eq!(
            first.periods,
            [
                Period {
                    hours: 1,
                    symbol: "cloudy".to_owned(),
                    precipitation: Some(0.0),
                    precipitation_minimum: Some(0.0),
                    precipitation_maximum: Some(0.0),
                    precipitation_probability: Some(0.7),
                    thunder_probability: Some(0.1),
                    ..Period::default()
                },
                Period {
                    hours: 6,
                    symbol: "fog".to_owned(),
                    precipitation: Some(0.0),
                    precipitation_minimum: Some(0.0),
                    precipitation_maximum: Some(0.0),
                    precipitation_probability: Some(0.0),
                    temperature_minimum: Some(2.8),
                    temperature_maximum: Some(3.3),
                    ..Period::default()
                },
                Period {
                    hours: 12,
                    symbol: "cloudy".to_owned(),
                    precipitation_probability: Some(0.6),
                    ..Period::default()
                },
            ]
        );
        // The last entry: the instant alone, without gusts or fog.
        let last = answer.steps.last().expect("a step");
        assert_eq!(last.periods.len(), 0);
        assert_eq!(last.wind_speed_of_gust, None);
        let forecast = answer
            .clone()
            .forecast(&Cell::of(59.91, 10.75).expect("a cell"), 10, 20);
        assert_eq!(
            (
                forecast.latitude,
                forecast.longitude,
                forecast.fetched,
                forecast.expires
            ),
            (59.92, 10.76, 10, 20)
        );
        assert_eq!(forecast.steps, answer.steps);
    }

    /// What `value` is refused with, said.
    fn refused(value: &Value) -> String {
        atomos_error::said(&read(value.to_string().as_bytes()).expect_err("refused"))
    }

    #[test]
    fn a_value_that_breaks_a_bound_is_refused_by_its_path_in_the_answer() {
        let series = "answer.properties.timeseries";
        let first = "/properties/timeseries/0/data";
        let cases: [(String, Option<Value>, String); 15] = [
            (
                format!("{first}/instant/details/air_temperature"),
                Some(json!("warm")),
                format!("{series}[0].data.instant.details.air_temperature is no finite number"),
            ),
            (
                String::new(),
                Some(json!([])),
                "answer is no object".to_owned(),
            ),
            (
                "/properties".to_owned(),
                None,
                "answer.properties is missing".to_owned(),
            ),
            (
                "/properties/meta".to_owned(),
                Some(Value::Null),
                "answer.properties.meta is no object".to_owned(),
            ),
            (
                "/properties/meta/updated_at".to_owned(),
                Some(json!("yesterday")),
                "answer.properties.meta.updated_at is no moment of RFC 3339 at UTC".to_owned(),
            ),
            (
                "/properties/timeseries".to_owned(),
                Some(json!({})),
                format!("{series} is no list"),
            ),
            (
                "/properties/timeseries".to_owned(),
                Some(json!([])),
                format!("{series} holds no step"),
            ),
            (
                "/properties/timeseries/1/time".to_owned(),
                Some(json!("2026-12-21T01:00:00Z")),
                format!("{series}[1].time is not after the step before it"),
            ),
            (
                format!("{first}/instant/details/air_temperature"),
                None,
                format!("{series}[0].data.instant.details.air_temperature is missing"),
            ),
            (
                format!("{first}/instant/details/wind_speed"),
                Some(json!("calm")),
                format!("{series}[0].data.instant.details.wind_speed is no finite number"),
            ),
            (
                format!("{first}/next_6_hours/summary/symbol_code"),
                Some(json!("sunny day")),
                format!("{series}[0].data.next_6_hours.summary.symbol_code is no symbol's form"),
            ),
            (
                format!("{first}/next_1_hours/summary"),
                None,
                format!("{series}[0].data.next_1_hours.summary is missing"),
            ),
            (
                format!("{first}/next_12_hours/details"),
                Some(json!([])),
                format!("{series}[0].data.next_12_hours.details is no object"),
            ),
            (
                format!("{first}/next_12_hours/details/probability_of_precipitation"),
                Some(json!(true)),
                format!(
                    "{series}[0].data.next_12_hours.details.probability_of_precipitation is no finite number"
                ),
            ),
            (
                "/properties/timeseries/0".to_owned(),
                Some(json!(7)),
                format!("{series}[0] is no object"),
            ),
        ];
        for (pointer, to, said) in cases {
            assert_eq!(refused(&changed(oslo(), &pointer, to)), said, "{pointer}");
        }
    }

    #[test]
    fn a_geometry_that_is_no_position_is_refused_by_its_path() {
        let cases: [(String, Option<Value>, String); 4] = [
            (
                "/geometry".to_owned(),
                Some(json!(1)),
                "answer.geometry is no object".to_owned(),
            ),
            (
                "/geometry/coordinates".to_owned(),
                Some(json!("here")),
                "answer.geometry.coordinates is no list".to_owned(),
            ),
            (
                "/geometry/coordinates".to_owned(),
                Some(json!([1])),
                "answer.geometry.coordinates is no position of two or three coordinates".to_owned(),
            ),
            (
                "/geometry/coordinates/2".to_owned(),
                Some(json!("high")),
                "answer.geometry.coordinates[2] is no finite number".to_owned(),
            ),
        ];
        for (pointer, to, said) in cases {
            assert_eq!(refused(&changed(oslo(), &pointer, to)), said, "{pointer}");
        }
    }

    #[test]
    fn an_answer_too_long_or_of_more_steps_than_held_is_refused() {
        let series = "answer.properties.timeseries";
        let mut long = oslo();
        let entry = long["properties"]["timeseries"][0].clone();
        long["properties"]["timeseries"] = Value::Array(
            (0..201)
                .map(|hour| {
                    let mut entry = entry.clone();
                    entry["time"] = json!(format!(
                        "2026-12-{:02}T{:02}:00:00Z",
                        1 + hour / 24,
                        hour % 24
                    ));
                    entry
                })
                .collect(),
        );
        assert_eq!(
            atomos_error::said(&read(long.to_string().as_bytes()).expect_err("refused")),
            format!("{series} holds more than 200 steps")
        );
        assert!(matches!(
            read(&vec![
                b' ';
                atomos_forecasts_interface::forecast::LARGEST + 1
            ]),
            Err(Error::TooLarge)
        ));
        assert!(matches!(read(b"{"), Err(Error::Json(_))));
    }

    #[test]
    fn what_met_adds_or_leaves_out_beside_what_is_read_reads() {
        let mut value = oslo();
        value["properties"]["timeseries"][0]["data"]["next_3_hours"] = json!({"new": 1});
        value["properties"]["meta"]["units"] = json!(null);
        value.as_object_mut().expect("an object").remove("geometry");
        value["properties"]["timeseries"][0]["data"]["next_12_hours"]
            .as_object_mut()
            .expect("a period")
            .remove("details");
        let answer: Answer = read(value.to_string().as_bytes()).expect("read");
        assert_eq!(answer.altitude, None);
        let twelve = answer.steps[0].periods.last().expect("a period");
        assert_eq!((twelve.hours, twelve.precipitation_probability), (12, None));
        let mut two = oslo();
        two["geometry"]["coordinates"] = json!([10.75, 59.91]);
        assert_eq!(
            read(two.to_string().as_bytes()).expect("read").altitude,
            None
        );
    }

    #[test]
    fn a_symbol_met_adds_is_passed_on_and_the_forecast_read_whole() {
        let mut value = oslo();
        value["properties"]["timeseries"][0]["data"]["next_1_hours"]["summary"]["symbol_code"] =
            json!("sandstorm_day");
        let answer: Answer = read(value.to_string().as_bytes()).expect("read");
        assert_eq!(answer.steps[0].periods[0].symbol, "sandstorm_day");
        assert_eq!(answer.steps.len(), read_oslo().steps.len());
    }

    /// MET's answer for Oslo, read.
    fn read_oslo() -> Answer {
        read(oslo().to_string().as_bytes()).expect("read")
    }

    #[test]
    fn what_the_reader_passes_over_is_never_held() {
        let mut value = oslo();
        let updated = value["properties"]["meta"]["updated_at"].clone();
        value["padding"] = json!([{ "": 0 }, { "": 0 }]);
        value["properties"]["meta"]["units"] = json!({ "air_temperature": "celsius" });
        value["geometry"]["coordinates"] = json!([1, 2, 3, 4, 5]);
        let first = "/properties/timeseries/0/data";
        value = changed(
            value,
            &format!("{first}/instant/details/air_temperature"),
            Some(json!([[1], { "a": 1 }])),
        );
        value = changed(value, &format!("{first}/next_3_hours"), Some(json!({})));
        for added in [
            "/properties/added",
            "/properties/timeseries/0/added",
            &format!("{first}/next_1_hours/added"),
        ] {
            value = changed(value, added, Some(json!([1])));
        }
        let held = kept(value.to_string().as_bytes()).expect("JSON");
        assert_eq!(held.get("padding"), None);
        assert_eq!(held["properties"].get("added"), None);
        assert_eq!(held["properties"]["timeseries"][0].get("added"), None);
        assert_eq!(held["properties"]["meta"], json!({ "updated_at": updated }));
        assert_eq!(held["geometry"], json!({ "coordinates": [1, 2, 3, 4] }));
        let data = &held["properties"]["timeseries"][0]["data"];
        assert_eq!(data["instant"]["details"]["air_temperature"], json!([]));
        assert_eq!(data.get("next_3_hours"), None);
        assert_eq!(data["next_1_hours"].get("added"), None);
        assert_eq!(
            data["next_6_hours"]["summary"],
            json!({ "symbol_code": "fog" })
        );
        // Of a longer time series, an entry past the steps held; an object
        // where a list is read, and a list where an object is, held empty.
        let long = json!({ "properties": { "timeseries": vec![json!(1); STEPS + 5] } });
        let held = kept(long.to_string().as_bytes()).expect("JSON");
        assert_eq!(held["properties"]["timeseries"], json!(vec![1; STEPS + 1]));
        assert_eq!(
            kept(br#"{"properties":{"timeseries":{"a":1}}}"#).expect("JSON"),
            json!({ "properties": { "timeseries": {} } })
        );
        assert_eq!(kept(b"[1, 2]").expect("JSON"), json!([]));
        // A value as it is, and what follows the answer refused.
        for scalar in ["true", "null", "-1", "18446744073709551615", "1.5", "\"a\""] {
            assert_eq!(
                kept(scalar.as_bytes()).expect("JSON"),
                atomos_json::from_str::<Value>(scalar).expect("JSON"),
                "{scalar}"
            );
        }
        assert!(kept(b"{} {}").is_err());
        assert_eq!(
            (&Kept::Scalar as &dyn serde::de::Expected).to_string(),
            "a JSON value"
        );
    }
}

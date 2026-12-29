// SPDX-License-Identifier: Apache-2.0
//
// From jaq-std 3.0.4's `src/time.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-std`: `src/time.rs`; dates and times by `jiff` 1.
//!
//! Dates and times of the library: seconds since the Unix epoch, ISO 8601
//! text, and jq's "broken down time", an array of the year, the month from
//! 0, the day of the month, the hour, the minute, the second (with its
//! fraction), the day of the week from Sunday as 0 and the day of the year
//! from 0.
//!
//! A number of seconds that is no integer within the range of `i64`, or a
//! second of a broken down time that is none of a minute's, is refused as
//! no time, where jaq-std cast it to an integer, NaN to 0.

use jiff::civil::DateTime;
use jiff::fmt::strtime;
use jiff::{Timestamp, tz};

use super::{ValT, ValTx, integer_of};
use crate::language::{Error, ValR};

/// The nearest float to an integer.
#[expect(
    clippy::cast_precision_loss,
    reason = "an integer beyond 2 to the power 53 is meant as the float nearest it"
)]
fn float_of(integer: i64) -> f64 {
    integer as f64
}

/// The error of a value that is no time.
fn no_time<V: ValT>(v: &V) -> Error<V> {
    Error::str(format_args!("cannot convert {v} to time"))
}

/// Convert a UNIX epoch timestamp with optional fractions.
fn epoch_to_timestamp<V: ValT>(v: &V) -> Result<Timestamp, Error<V>> {
    let microseconds = match v.as_isize() {
        Some(seconds) => i64::try_from(seconds)
            .ok()
            .and_then(|seconds| seconds.checked_mul(1_000_000)),
        None => integer_of(v.try_as_f64()? * 1e6),
    };
    let microseconds = microseconds.ok_or_else(|| no_time(v))?;
    Timestamp::from_microsecond(microseconds).map_err(Error::str)
}

/// Convert a date-time pair to a UNIX epoch timestamp.
fn timestamp_to_epoch<V: ValT>(ts: Timestamp, frac: bool) -> ValR<V> {
    if frac {
        Ok(V::from(float_of(ts.as_microsecond()) / 1e6))
    } else {
        // A timestamp's seconds, within 10,000 years of 1970 either way,
        // fit the integer of any machine of 64 bits.
        isize::try_from(ts.as_second())
            .map(V::from)
            .map_err(Error::str)
    }
}

/// The date and time of a broken down time, or none where it is not one;
/// jiff's error where its parts name no date and time.
fn array_to_datetime<V: ValT>(v: &[V]) -> Option<Result<DateTime, jiff::Error>> {
    let [year, month, day, hour, minute, second, ..] = v else {
        return None;
    };
    let second = second.as_f64()?;
    let small = |value: &V| -> Option<i8> { value.as_isize()?.try_into().ok() };
    Some(DateTime::new(
        year.as_isize()?.try_into().ok()?,
        small(month)?.checked_add(1)?,
        small(day)?,
        small(hour)?,
        small(minute)?,
        i8::try_from(integer_of(second.floor())?).ok()?,
        i32::try_from(integer_of(second.fract() * 1e9)?).ok()?,
    ))
}

/// Convert a `DateTime` to a "broken down time" array
fn datetime_to_array<V: ValT>(dt: DateTime) -> [V; 8] {
    [
        V::from(isize::from(dt.year())),
        V::from(isize::from(dt.month()) - 1),
        V::from(isize::from(dt.day())),
        V::from(isize::from(dt.hour())),
        V::from(isize::from(dt.minute())),
        if dt.subsec_nanosecond() > 0 {
            V::from(f64::from(dt.second()) + f64::from(dt.subsec_nanosecond()) / 1e9)
        } else {
            V::from(isize::from(dt.second()))
        },
        V::from(isize::from(dt.weekday().to_sunday_zero_offset())),
        V::from(isize::from(dt.day_of_year()) - 1),
    ]
}

/// Parse an ISO 8601 timestamp string to a number holding the equivalent UNIX timestamp
/// (seconds elapsed since 1970/01/01).
///
/// Actually, this parses RFC 3339; see
/// <https://ijmacd.github.io/rfc3339-iso8601/> for differences.
/// jq also only parses a very restricted subset of ISO 8601.
pub(crate) fn from_iso8601<V: ValT>(s: &str) -> ValR<V> {
    timestamp_to_epoch(s.parse().map_err(Error::str)?, s.contains('.'))
}

/// Format a number as an ISO 8601 timestamp string.
pub(crate) fn to_iso8601<V: ValT>(v: &V) -> Result<String, Error<V>> {
    let ts = if let Some(i) = v.as_isize() {
        Timestamp::from_second(i64::try_from(i).map_err(Error::str)?)
    } else {
        let microseconds = integer_of(v.try_as_f64()? * 1e6).ok_or_else(|| no_time(v))?;
        Timestamp::from_microsecond(microseconds)
    };
    Ok(ts.map_err(Error::str)?.to_string())
}

/// Format a date (either number or array) in a given timezone.
///
/// When the input is a "broken down time" array,
/// then it is assumed to be in the given timezone.
/// When the input is an integer, i.e. a Unix epoch,
/// then it is *converted* to the given timezone.
pub(crate) fn strftime<V: ValT>(v: &V, fmt: &str, tz: tz::TimeZone) -> ValR<V> {
    let zoned = match v.clone().into_vec() {
        Ok(array) => array_to_datetime(&array)
            .ok_or_else(|| no_time(v))?
            .and_then(|dt| dt.to_zoned_datetime(tz))
            .map_err(Error::str)?,
        Err(_) => epoch_to_timestamp(v)?.to_zoned_datetime(tz),
    };
    strtime::format(fmt, &zoned)
        .map(V::from)
        .map_err(Error::str)
}

/// Convert an epoch timestamp to a "broken down time" array.
pub(crate) fn gmtime<V: ValT>(v: &V, tz: tz::TimeZone) -> ValR<V> {
    let dt = DateTime::from(epoch_to_timestamp(v)?.to_zoned_datetime(tz));
    Ok(datetime_to_array(dt).into_iter().collect())
}

/// Parse a string into a "broken down time" array.
pub(crate) fn strptime<V: ValT>(s: &str, fmt: &str) -> ValR<V> {
    let mut bdt = strtime::BrokenDownTime::parse(fmt, s).map_err(Error::str)?;
    if bdt.offset().is_none() && bdt.iana_time_zone().is_none() {
        bdt.set_offset(Some(tz::Offset::UTC));
    }
    let dt = DateTime::from(bdt.to_zoned_datetime().map_err(Error::str)?);
    Ok(datetime_to_array(dt).into_iter().collect())
}

/// Parse an array into a UNIX epoch timestamp.
pub(crate) fn mktime<V: ValT>(v: &V) -> ValR<V> {
    let ts = array_to_datetime(&v.clone().into_vec()?)
        .ok_or_else(|| no_time(v))?
        .and_then(|dt| dt.to_zoned_datetime(tz::TimeZone::UTC))
        .map_err(Error::str)?
        .timestamp();
    timestamp_to_epoch(ts, ts.subsec_nanosecond() > 0)
}

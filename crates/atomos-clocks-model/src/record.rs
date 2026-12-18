// SPDX-License-Identifier: GPL-3.0-or-later

//! The settings' records of alarms and timers, read and written: the
//! `serialize` and `deserialize` of `Alarm.Item`
//! (`src/alarm-item.vala:302-378`) and `Timer.Item`
//! (`src/timer-item.vala:69-97`), with the port's keys (the porting
//! specification, section 2.4).
//!
//! The settings keep each as an `a{sv}`, the GNOME idiom for a record; the
//! program reads the variant into a [`Record`] -- each key with its value,
//! a type this crate does not take kept as its `GVariant` type string -- and
//! hands it here. A record is untrusted input (rules R18.2): one with a
//! key of the wrong type, a value out of range, an unknown sound or day, a
//! key given twice or a required key missing is refused whole with an
//! [`Error`] naming the key, where upstream's `(int32) val` casts aborted
//! (F36). Unknown keys are passed over. There are no fallbacks for
//! upstream's older keys (`active`, `sound_uri`): no compatibility before
//! atomos 1.0.
//!
//! | Record | Key | Type | Meaning |
//! |---|---|---|---|
//! | alarm | `id` | s | 32 lowercase hexadecimal digits |
//! | alarm | `name` | s | the name, possibly empty, 1,000 characters at most |
//! | alarm | `hour`, `minute` | i | the wall-clock time |
//! | alarm | `days` | ai | ISO 8601 weekdays it repeats on |
//! | alarm | `ring-time` | s | RFC 3339 instant of the next ring, absent when off |
//! | alarm | `snooze-minutes`, `ring-minutes` | i | one of [`DURATIONS`] |
//! | alarm | `sound` | s | a sound's word ([`Sound::word`]) |
//! | timer | `duration` | i | seconds, 1 to [`MAXIMUM`] |
//! | timer | `name` | s | the title, possibly empty, 1,000 characters at most |

use jiff::Timestamp;

use crate::alarm::{Alarm, DURATIONS};
use crate::sound::Sound;
use crate::timer::{MAXIMUM, Timer};
use crate::weekdays::Weekdays;

/// The characters a name holds at most: a bound on what a record makes
/// the program keep and show.
pub const NAME_LIMIT: usize = 1_000;

/// The characters of a value an error repeats at most.
const QUOTED: usize = 64;

/// A value of a record, by its `GVariant` type.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// `s`: a string.
    Text(String),
    /// `i`: a number, as the schema's records hold it; a number of another
    /// type is [`Value::Other`].
    Integer(i64),
    /// `ai`: an array of numbers.
    Integers(Vec<i64>),
    /// A type this crate does not take, by its `GVariant` type string.
    Other(String),
}

impl Value {
    /// The `GVariant` type string of the value.
    #[must_use]
    pub fn type_string(&self) -> String {
        match self {
            Self::Text(_) => "s".to_owned(),
            Self::Integer(_) => "i".to_owned(),
            Self::Integers(_) => "ai".to_owned(),
            Self::Other(type_string) => quoted(type_string),
        }
    }
}

/// A record: its keys with their values, in the order given.
pub type Record = Vec<(String, Value)>;

/// A record refused, and the key that refused it.
#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    /// A key the record needs is not there.
    #[error("the record has no {key}")]
    Missing {
        /// The key.
        key: &'static str,
    },
    /// A key given twice.
    #[error("the record gives {key} twice")]
    Repeated {
        /// The key.
        key: &'static str,
    },
    /// A key whose value is of another type.
    #[error("the {key} of the record is of the type {found}, not {expected}")]
    WrongType {
        /// The key.
        key: &'static str,
        /// The type the key takes.
        expected: &'static str,
        /// The value's type string, its first characters.
        found: String,
    },
    /// A number outside the key's range.
    #[error("the {key} of the record, {value}, is out of its range")]
    OutOfRange {
        /// The key.
        key: &'static str,
        /// The number.
        value: i64,
    },
    /// A day number outside 1 to 7.
    #[error("the days of the record name {day}, which is no ISO weekday")]
    UnknownDay {
        /// The number.
        day: i64,
    },
    /// A sound no word of [`Sound`] names.
    #[error("the sound of the record, {word:?}, is no sound of the Clocks")]
    UnknownSound {
        /// The word, its first characters.
        word: String,
    },
    /// A ring time that is no RFC 3339 instant.
    #[error("the ring-time of the record, {value:?}, is no instant")]
    BadInstant {
        /// The value, its first characters.
        value: String,
        /// Why jiff reads no instant in it.
        #[source]
        source: jiff::Error,
    },
    /// An identifier that is not 32 lowercase hexadecimal digits.
    #[error("the id of the record, {value:?}, is not 32 hexadecimal digits")]
    MalformedId {
        /// The value, its first characters.
        value: String,
    },
    /// A name longer than [`NAME_LIMIT`].
    #[error("the {key} of the record is {length} characters long, beyond the 1,000 kept")]
    TooLong {
        /// The key.
        key: &'static str,
        /// Its length in characters.
        length: usize,
    },
}

/// A record's known keys, each found once at most.
struct Fields<'a> {
    /// The record.
    record: &'a [(String, Value)],
}

impl<'a> Fields<'a> {
    /// The value of a key, if the record gives it once.
    fn optional(&self, key: &'static str) -> Result<Option<&'a Value>, Error> {
        let mut found = self
            .record
            .iter()
            .filter(|(name, _)| name == key)
            .map(|(_, value)| value);
        let first = found.next();
        if found.next().is_some() {
            return Err(Error::Repeated { key });
        }
        Ok(first)
    }

    /// The value of a key the record needs.
    fn required(&self, key: &'static str) -> Result<&'a Value, Error> {
        self.optional(key)?.ok_or(Error::Missing { key })
    }

    /// A string.
    fn text(&self, key: &'static str) -> Result<&'a str, Error> {
        match self.required(key)? {
            Value::Text(text) => Ok(text),
            other => Err(wrong(key, "s", other)),
        }
    }

    /// A name, bounded.
    fn name(&self, key: &'static str) -> Result<String, Error> {
        let name = self.text(key)?;
        let length = name.chars().count();
        if length > NAME_LIMIT {
            return Err(Error::TooLong { key, length });
        }
        Ok(name.to_owned())
    }

    /// A number within a range.
    fn integer(&self, key: &'static str, lowest: i64, highest: i64) -> Result<i64, Error> {
        match self.required(key)? {
            Value::Integer(value) if (lowest..=highest).contains(value) => Ok(*value),
            Value::Integer(value) => Err(Error::OutOfRange { key, value: *value }),
            other => Err(wrong(key, "i", other)),
        }
    }

    /// A number of minutes, one of [`DURATIONS`].
    fn minutes(&self, key: &'static str) -> Result<u8, Error> {
        let value = self.integer(key, 0, 255)?;
        DURATIONS
            .into_iter()
            .find(|minutes| i64::from(*minutes) == value)
            .ok_or(Error::OutOfRange { key, value })
    }
}

/// The error of a value of another type than the key takes.
fn wrong(key: &'static str, expected: &'static str, found: &Value) -> Error {
    Error::WrongType {
        key,
        expected,
        found: found.type_string(),
    }
}

/// A value as an error repeats it: its first characters.
fn quoted(value: &str) -> String {
    value.chars().take(QUOTED).collect()
}

/// A small number of a record, which [`Fields::integer`] held to its
/// range.
fn small(value: i64) -> u8 {
    u8::try_from(value).unwrap_or_default()
}

/// The alarm a record holds, ready, on with its ring time or off without.
///
/// # Errors
///
/// [`Error`], naming the key, for a record that is not an alarm the port
/// wrote.
pub fn alarm(record: &[(String, Value)]) -> Result<Alarm, Error> {
    let fields = Fields { record };
    let id = fields.text("id")?;
    if id.len() != 32
        || !id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(Error::MalformedId { value: quoted(id) });
    }
    let name = fields.name("name")?;
    let hour = small(fields.integer("hour", 0, 23)?);
    let minute = small(fields.integer("minute", 0, 59)?);
    let days = match fields.required("days")? {
        Value::Integers(numbers) => Weekdays::from_iso_numbers(numbers)?,
        other => return Err(wrong("days", "ai", other)),
    };
    let ring_time = match fields.optional("ring-time")? {
        None => None,
        Some(Value::Text(text)) => {
            Some(
                text.parse::<Timestamp>()
                    .map_err(|source| Error::BadInstant {
                        value: quoted(text),
                        source,
                    })?,
            )
        }
        Some(other) => return Err(wrong("ring-time", "s", other)),
    };
    let snooze_minutes = fields.minutes("snooze-minutes")?;
    let ring_minutes = fields.minutes("ring-minutes")?;
    let word = fields.text("sound")?;
    let sound = Sound::of_word(word).ok_or_else(|| Error::UnknownSound { word: quoted(word) })?;
    let mut alarm = Alarm::new(id.to_owned(), hour, minute);
    alarm.name = name;
    alarm.days = days;
    alarm.snooze_minutes = snooze_minutes;
    alarm.ring_minutes = ring_minutes;
    alarm.sound = sound;
    alarm.restore(ring_time);
    Ok(alarm)
}

/// An alarm's record: its settings and its ring time where it is on. Its
/// state is not kept: an alarm read back is ready.
#[must_use]
pub fn alarm_record(alarm: &Alarm) -> Record {
    let mut record = vec![
        ("id".to_owned(), Value::Text(alarm.id.clone())),
        ("name".to_owned(), Value::Text(alarm.name.clone())),
        ("hour".to_owned(), Value::Integer(i64::from(alarm.hour))),
        ("minute".to_owned(), Value::Integer(i64::from(alarm.minute))),
        ("days".to_owned(), Value::Integers(alarm.days.iso_numbers())),
    ];
    if let Some(ring_time) = alarm.ring_time() {
        record.push(("ring-time".to_owned(), Value::Text(ring_time.to_string())));
    }
    record.extend([
        (
            "snooze-minutes".to_owned(),
            Value::Integer(i64::from(alarm.snooze_minutes)),
        ),
        (
            "ring-minutes".to_owned(),
            Value::Integer(i64::from(alarm.ring_minutes)),
        ),
        (
            "sound".to_owned(),
            Value::Text(alarm.sound.word().to_owned()),
        ),
    ]);
    record
}

/// The timer a record holds, stopped.
///
/// # Errors
///
/// [`Error`], naming the key, for a record that is not a timer the port
/// wrote.
pub fn timer(record: &[(String, Value)]) -> Result<Timer, Error> {
    let fields = Fields { record };
    let duration = fields.integer("duration", 1, i64::from(MAXIMUM))?;
    let name = fields.name("name")?;
    Ok(Timer::new(u32::try_from(duration).unwrap_or(MAXIMUM), name))
}

/// A timer's record: its duration and its title. Its countdown is not
/// kept (a running timer across a restart is the porting specification's
/// D26).
#[must_use]
pub fn timer_record(timer: &Timer) -> Record {
    vec![
        (
            "duration".to_owned(),
            Value::Integer(i64::from(timer.duration)),
        ),
        ("name".to_owned(), Value::Text(timer.name.clone())),
    ]
}

#[cfg(test)]
mod tests {
    use atomos_journal::said;

    use super::{Error, Value, alarm, alarm_record, quoted, small, timer, timer_record};
    use crate::alarm::Alarm;
    use crate::timer::Timer;

    /// What the journal is told of `error`.
    fn told(error: &Error) -> String {
        said(error)
    }

    /// A record of keys and values.
    fn record(pairs: &[(&str, Value)]) -> Vec<(String, Value)> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), value.clone()))
            .collect()
    }

    /// The record of a ready alarm at 07:30 on weekdays.
    fn written() -> Vec<(String, Value)> {
        let mut alarm = Alarm::new("0123456789abcdef0123456789abcdef".to_owned(), 7, 30);
        alarm.days = crate::weekdays::Weekdays::WORKDAYS;
        alarm.restore(Some(jiff::Timestamp::UNIX_EPOCH));
        alarm_record(&alarm)
    }

    /// The record written, a key's value replaced.
    fn with(key: &str, value: &Value) -> Vec<(String, Value)> {
        written()
            .into_iter()
            .map(|(name, old)| {
                if name == key {
                    (name, value.clone())
                } else {
                    (name, old)
                }
            })
            .collect()
    }

    #[test]
    fn an_alarm_reads_back_as_written() {
        let read = alarm(&written());
        assert_eq!(read.as_ref().ok().map(alarm_record), Some(written()));
        assert_eq!(
            read.ok().and_then(|alarm| alarm.ring_time()),
            Some(jiff::Timestamp::UNIX_EPOCH)
        );
        let off = Alarm::new("0123456789abcdef0123456789abcdef".to_owned(), 0, 0);
        assert_eq!(alarm(&alarm_record(&off)).ok(), Some(off));
    }

    #[test]
    fn a_timer_reads_back_as_written() {
        let written = Timer::new(90, "Tea".to_owned());
        assert_eq!(timer(&timer_record(&written)).ok(), Some(written));
    }

    #[test]
    fn every_fault_is_refused_with_its_key() {
        let refused = |record: Vec<(String, Value)>| alarm(&record).err().map(|error| said(&error));
        assert_eq!(
            refused(with("id", &Value::Text("ABC".to_owned()))),
            Some(told(&Error::MalformedId {
                value: "ABC".to_owned()
            }))
        );
        assert_eq!(
            refused(with(
                "id",
                &Value::Text("0123456789ABCDEF0123456789abcdef".to_owned())
            )),
            Some(told(&Error::MalformedId {
                value: "0123456789ABCDEF0123456789abcdef".to_owned()
            }))
        );
        assert_eq!(
            refused(with("hour", &Value::Integer(24))),
            Some(told(&Error::OutOfRange {
                key: "hour",
                value: 24
            }))
        );
        assert_eq!(
            refused(with("minute", &Value::Text("5".to_owned()))),
            Some(told(&Error::WrongType {
                key: "minute",
                expected: "i",
                found: "s".to_owned()
            }))
        );
        assert_eq!(
            refused(with("name", &Value::Integers(vec![1]))),
            Some(told(&Error::WrongType {
                key: "name",
                expected: "s",
                found: "ai".to_owned()
            }))
        );
        assert_eq!(
            refused(with("name", &Value::Text("x".repeat(1_001)))),
            Some(told(&Error::TooLong {
                key: "name",
                length: 1_001
            }))
        );
    }

    #[test]
    fn every_fault_of_days_time_and_sound_is_refused_with_its_key() {
        let refused = |record: Vec<(String, Value)>| alarm(&record).err().map(|error| said(&error));
        assert_eq!(
            refused(with("days", &Value::Integers(vec![8]))),
            Some(told(&Error::UnknownDay { day: 8 }))
        );
        assert_eq!(
            refused(with("days", &Value::Integer(1))),
            Some(told(&Error::WrongType {
                key: "days",
                expected: "ai",
                found: "i".to_owned()
            }))
        );
        assert_eq!(
            refused(with("ring-time", &Value::Text("tomorrow".to_owned()))),
            "tomorrow"
                .parse::<jiff::Timestamp>()
                .err()
                .map(|source| told(&Error::BadInstant {
                    value: "tomorrow".to_owned(),
                    source,
                }))
        );
        assert_eq!(
            refused(with("ring-time", &Value::Other("(ii)".to_owned()))),
            Some(told(&Error::WrongType {
                key: "ring-time",
                expected: "s",
                found: "(ii)".to_owned()
            }))
        );
        assert_eq!(
            refused(with("snooze-minutes", &Value::Integer(7))),
            Some(told(&Error::OutOfRange {
                key: "snooze-minutes",
                value: 7
            }))
        );
        assert_eq!(
            refused(with("ring-minutes", &Value::Integer(-1))),
            Some(told(&Error::OutOfRange {
                key: "ring-minutes",
                value: -1
            }))
        );
        assert_eq!(
            refused(with("sound", &Value::Text("trumpet".to_owned()))),
            Some(told(&Error::UnknownSound {
                word: "trumpet".to_owned()
            }))
        );
        let mut twice = written();
        twice.push(("hour".to_owned(), Value::Integer(8)));
        assert_eq!(refused(twice), Some(told(&Error::Repeated { key: "hour" })));
        let without: Vec<(String, Value)> = written()
            .into_iter()
            .filter(|(key, _)| key != "sound")
            .collect();
        assert_eq!(
            refused(without),
            Some(told(&Error::Missing { key: "sound" }))
        );
        let mut unknown = written();
        unknown.push(("colour".to_owned(), Value::Other("b".to_owned())));
        assert!(alarm(&unknown).is_ok(), "an unknown key is passed over");
    }

    #[test]
    fn a_timer_is_refused_out_of_range() {
        let refused = |record: Vec<(String, Value)>| timer(&record).err().map(|error| said(&error));
        assert_eq!(
            refused(record(&[
                ("duration", Value::Integer(0)),
                ("name", Value::Text(String::new()))
            ])),
            Some(told(&Error::OutOfRange {
                key: "duration",
                value: 0
            }))
        );
        assert_eq!(
            refused(record(&[("duration", Value::Integer(5))])),
            Some(told(&Error::Missing { key: "name" }))
        );
    }

    #[test]
    fn errors_repeat_a_value_s_first_characters() {
        assert_eq!(quoted(&"y".repeat(500)).chars().count(), 64);
        assert_eq!(Value::Other("a".repeat(100)).type_string().len(), 64);
        assert_eq!(small(300), 0);
    }
}

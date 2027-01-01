// SPDX-License-Identifier: GPL-3.0-or-later

//! The records of alarms, timers and stopwatches, read and written: the
//! `serialize` and `deserialize` of `Alarm.Item`
//! (`src/alarm-item.vala:302-378`) and `Timer.Item`
//! (`src/timer-item.vala:69-97`), with the port's keys (the porting
//! specification, section 2.4), and the stopwatches a person keeps, new in
//! the port (decision 0138, section 4).
//!
//! Each is kept as an `a{sv}`, the GNOME idiom for a record; the
//! program reads the variant into a [`Record`] -- each key with its value,
//! a type this crate does not take kept as its `GVariant` type string -- and
//! hands it here. A record is untrusted input (rules R18.2): one with a
//! key of the wrong type, a value out of range, an unknown sound, colour or day, a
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
//! | alarm | `hour`, `minute` | x | the wall-clock time |
//! | alarm | `days` | ax | ISO 8601 weekdays it repeats on |
//! | alarm | `ring-time` | s | RFC 3339 instant of the next ring, absent when off |
//! | alarm | `state` | s | `ready`, `ringing`, `snoozing` or `missed` ([`alarm::State::word`]); `ready` or `missed` when off |
//! | alarm | `snooze-minutes`, `ring-minutes` | x | one of [`DURATIONS`] |
//! | alarm | `sound` | s | a sound's word ([`Sound::word`]) |
//! | alarm | `colour` | s | its name's colour's word ([`Accent::word`]); absent for none |
//! | timer | `id` | s | 32 lowercase hexadecimal digits |
//! | timer | `duration` | x | seconds, 1 to [`MAXIMUM`] |
//! | timer | `name` | s | the title, possibly empty, 1,000 characters at most |
//! | timer | `colour` | s | its title's colour's word ([`Accent::word`]); absent for none |
//! | timer | `state` | s | `stopped`, `running` or `paused` ([`timer::State::word`]) |
//! | timer | `remaining` | x | paused only: nanoseconds that remained, no more than its duration |
//! | timer | `ends-boot` | s | running only: the boot whose clock it ends by, a UUID ([`moment::is_boot`]) |
//! | timer | `ends` | x | running only: nanoseconds since that boot it ends at |
//! | timer | `ends-wall` | s | running only: RFC 3339 instant it ends at, to the nanosecond |
//! | stopwatch | `id` | s | 32 lowercase hexadecimal digits |
//! | stopwatch | `name` | s | the name, possibly empty, 1,000 characters at most |
//! | stopwatch | `colour` | s | its name's colour's word ([`Accent::word`]); absent for none |
//! | stopwatch | `state` | s | `reset`, `running` or `stopped` ([`State::word`]) |
//! | stopwatch | `counted` | x | nanoseconds counted before it last started; stopped, all it counted |
//! | stopwatch | `started-boot` | s | running only: the boot it last started in, a UUID ([`moment::is_boot`]) |
//! | stopwatch | `started` | x | running only: nanoseconds since that boot it last started at |
//! | stopwatch | `started-wall` | s | running only: RFC 3339 instant it last started at, to the nanosecond |
//! | stopwatch | `laps` | ax | the laps' nanoseconds, the oldest first, [`LAP_LIMIT`] at most |
//!
//! Every number is an `x`, 64 bits, so that a span is kept to the
//! nanosecond; a reset stopwatch counted nothing and has no laps, and a
//! stopped one's laps add up to no more than it counted.

use std::time::Duration;

use atomos_palette::Accent;
use jiff::Timestamp;

use crate::alarm::{self, Alarm, DURATIONS};
use crate::moment::{self, Moment};
use crate::sound::Sound;
use crate::stopwatch::{Kept, LAP_LIMIT, Named, State};
use crate::timer::{self, MAXIMUM, Progress, Timer};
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
    /// `x`: a number of 64 bits, as the records hold every number; a number
    /// of another type is [`Value::Other`].
    Integer(i64),
    /// `ax`: an array of such numbers.
    Integers(Vec<i64>),
    /// A type this crate does not take, by its `GVariant` type string.
    Other(String),
}

impl Value {
    /// The `GVariant` type string of the value.
    #[must_use]
    pub(crate) fn type_string(&self) -> String {
        match self {
            Self::Text(_) => "s".to_owned(),
            Self::Integer(_) => "x".to_owned(),
            Self::Integers(_) => "ax".to_owned(),
            Self::Other(type_string) => quoted(type_string),
        }
    }
}

/// A record: its keys with their values, in the order given.
pub type Record = Vec<(String, Value)>;

atomos_error::error! {
    /// A record refused, and the key that refused it.
    #[derive(Debug, Clone)]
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
        /// A colour no word of [`Accent`] names.
        #[error("the colour of the record, {word:?}, is no colour of the Clocks")]
        UnknownColour {
            /// The word, its first characters.
            word: String,
        },
        /// An instant that is no RFC 3339 instant.
        #[error("the {key} of the record, {value:?}, is no instant")]
        BadInstant {
            /// The key.
            key: &'static str,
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
        /// A state no word of the record's kind names.
        #[error("the state of the record, {word:?}, is no state of {kind}")]
        UnknownState {
            /// What the record is of, with its article: "an alarm", "a timer",
            /// "a stopwatch".
            kind: &'static str,
            /// The word, its first characters.
            word: String,
        },
        /// A boot's identity that is not a UUID as the kernel writes one.
        #[error("the {key} of the record, {value:?}, is no boot's identity")]
        MalformedBoot {
            /// The key.
            key: &'static str,
            /// The value, its first characters.
            value: String,
        },
        /// A key that does not go with the record's state: a moment where
        /// nothing runs, what remains where a timer does not pause, time
        /// counted or laps where a stopwatch is reset, laps longer than what it
        /// counted, a state other than ready where an alarm is off.
        #[error("the {key} of the record does not go with {kind} that is {state}")]
        Inconsistent {
            /// What the record is of, with its article.
            kind: &'static str,
            /// The key.
            key: &'static str,
            /// The state's word.
            state: &'static str,
        },
        /// A list of more items than are kept.
        #[error("the {key} of the record are {count}, beyond the {limit} kept")]
        TooMany {
            /// The key.
            key: &'static str,
            /// How many the record gives.
            count: usize,
            /// How many are kept at most.
            limit: usize,
        },
        /// A name longer than [`NAME_LIMIT`].
        #[error("the {key} of the record is {length} characters long, beyond the 1,000 kept")]
        TooLong {
            /// The key.
            key: &'static str,
            /// Its length in characters.
            length: usize,
        },
        /// A moment that lies further from now than a record's number of
        /// nanoseconds holds (`i64::MAX`, some 292 years), so it could not be
        /// written back as it was read.
        #[error("the {key} of the record lies beyond the nanoseconds a record holds")]
        Unrepresentable {
            /// The key.
            key: &'static str,
        },
    }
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
            other => Err(wrong(key, "x", other)),
        }
    }

    /// A span of nanoseconds, none or more.
    fn nanoseconds(&self, key: &'static str) -> Result<Duration, Error> {
        let value = self.integer(key, 0, i64::MAX)?;
        Ok(Duration::from_nanos(
            u64::try_from(value).unwrap_or_default(),
        ))
    }

    /// An RFC 3339 instant.
    fn instant(&self, key: &'static str) -> Result<Timestamp, Error> {
        let text = self.text(key)?;
        text.parse::<Timestamp>()
            .map_err(|source| Error::BadInstant {
                key,
                value: quoted(text),
                source,
            })
    }

    /// An identifier: 32 lowercase hexadecimal digits.
    fn id(&self) -> Result<String, Error> {
        let id = self.text("id")?;
        if id.len() != 32
            || !id
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(Error::MalformedId { value: quoted(id) });
        }
        Ok(id.to_owned())
    }

    /// A moment on both clocks, by the keys of its boot, of its time since
    /// that boot in nanoseconds and of its wall clock's instant.
    fn moment(&self, [boot, since_boot, wall]: [&'static str; 3]) -> Result<Moment, Error> {
        let identity = self.text(boot)?;
        if !moment::is_boot(identity) {
            return Err(Error::MalformedBoot {
                key: boot,
                value: quoted(identity),
            });
        }
        Ok(Moment {
            boot: identity.to_owned(),
            since_boot: self.nanoseconds(since_boot)?,
            wall: self.instant(wall)?,
        })
    }

    /// That none of `keys` is given: the error of the first that is, which
    /// does not go with `kind` in `state`.
    fn absent(
        &self,
        keys: &[&'static str],
        kind: &'static str,
        state: &'static str,
    ) -> Result<(), Error> {
        for &key in keys {
            if self.optional(key)?.is_some() {
                return Err(Error::Inconsistent { kind, key, state });
            }
        }
        Ok(())
    }

    /// The colour of a name: none where the record gives none, and a word
    /// of [`Accent`] where it gives one.
    fn colour(&self) -> Result<Option<Accent>, Error> {
        match self.optional("colour")? {
            None => Ok(None),
            Some(Value::Text(word)) => Accent::of_word(word)
                .map(Some)
                .ok_or_else(|| Error::UnknownColour { word: quoted(word) }),
            Some(other) => Err(wrong("colour", "s", other)),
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

/// The alarm a record holds: on with its ring time or off without, in the
/// state it was kept in.
///
/// # Errors
///
/// [`Error`], naming the key, for a record that is not an alarm the port
/// wrote: an alarm that is off is ready or missed, and one ringing or
/// snoozed without a ring time is refused.
pub fn alarm(record: &[(String, Value)]) -> Result<Alarm, Error> {
    let fields = Fields { record };
    let id = fields.id()?;
    let name = fields.name("name")?;
    let hour = small(fields.integer("hour", 0, 23)?);
    let minute = small(fields.integer("minute", 0, 59)?);
    let days = match fields.required("days")? {
        Value::Integers(numbers) => Weekdays::from_iso_numbers(numbers)?,
        other => return Err(wrong("days", "ax", other)),
    };
    let ring_time = match fields.optional("ring-time")? {
        None => None,
        Some(_) => Some(fields.instant("ring-time")?),
    };
    let word = fields.text("state")?;
    let state = alarm::State::of_word(word).ok_or_else(|| Error::UnknownState {
        kind: "an alarm",
        word: quoted(word),
    })?;
    if ring_time.is_none() && matches!(state, alarm::State::Ringing | alarm::State::Snoozing) {
        return Err(Error::Inconsistent {
            kind: "an alarm",
            key: "state",
            state: state.word(),
        });
    }
    let snooze_minutes = fields.minutes("snooze-minutes")?;
    let ring_minutes = fields.minutes("ring-minutes")?;
    let word = fields.text("sound")?;
    let sound = Sound::of_word(word).ok_or_else(|| Error::UnknownSound { word: quoted(word) })?;
    let colour = fields.colour()?;
    let mut alarm = Alarm::new(id, hour, minute);
    alarm.name = name;
    alarm.colour = colour;
    alarm.days = days;
    alarm.snooze_minutes = snooze_minutes;
    alarm.ring_minutes = ring_minutes;
    alarm.sound = sound;
    alarm.restore(ring_time, state);
    Ok(alarm)
}

/// An alarm's record: its settings, its ring time where it is on, and its
/// state.
#[must_use]
pub fn alarm_record(alarm: &Alarm) -> Record {
    let mut record = vec![
        ("id".to_owned(), Value::Text(alarm.id.clone())),
        ("name".to_owned(), Value::Text(alarm.name.clone())),
    ];
    record.extend(coloured(alarm.colour));
    record.extend([
        ("hour".to_owned(), Value::Integer(i64::from(alarm.hour))),
        ("minute".to_owned(), Value::Integer(i64::from(alarm.minute))),
        ("days".to_owned(), Value::Integers(alarm.days.iso_numbers())),
    ]);
    if let Some(ring_time) = alarm.ring_time() {
        record.push(("ring-time".to_owned(), Value::Text(ring_time.to_string())));
    }
    record.extend([
        (
            "state".to_owned(),
            Value::Text(alarm.state().word().to_owned()),
        ),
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

/// The `colour` key of a name's colour: none where it has none.
fn coloured(colour: Option<Accent>) -> Option<(String, Value)> {
    colour.map(|colour| ("colour".to_owned(), Value::Text(colour.word().to_owned())))
}

/// The timer a record holds, read `now`: stopped, paused with what
/// remained, or running to the moment it ends, which counts on this boot's
/// clock where it was kept in this boot and by the wall clock across a
/// restart ([`Moment::on_this_boot`]) -- a timer whose end passed while the
/// machine was off ends now.
///
/// # Errors
///
/// [`Error`], naming the key, for a record that is not a timer the port
/// wrote: one that holds a key its state does not have -- what remains
/// where it is not paused, the moment it ends where it does not run --,
/// more remaining than its duration, or an end, reckoned across a restart,
/// further off than a record's nanoseconds hold, besides every fault an
/// alarm's record is refused for.
pub fn timer(record: &[(String, Value)], now: &Moment) -> Result<Timer, Error> {
    let fields = Fields { record };
    let id = fields.id()?;
    let duration = fields.integer("duration", 1, i64::from(MAXIMUM))?;
    let name = fields.name("name")?;
    let word = fields.text("state")?;
    let state = timer::State::of_word(word).ok_or_else(|| Error::UnknownState {
        kind: "a timer",
        word: quoted(word),
    })?;
    let colour = fields.colour()?;
    let mut timer = Timer::new(id, u32::try_from(duration).unwrap_or(MAXIMUM), name);
    timer.colour = colour;
    let kind = "a timer";
    timer.progress = match state {
        timer::State::Stopped => {
            fields.absent(&ENDS, kind, state.word())?;
            fields.absent(&["remaining"], kind, state.word())?;
            Progress::Stopped
        }
        timer::State::Paused => {
            fields.absent(&ENDS, kind, state.word())?;
            let remaining = fields.nanoseconds("remaining")?;
            if remaining > Duration::from_secs(u64::from(timer.duration)) {
                return Err(Error::Inconsistent {
                    kind,
                    key: "remaining",
                    state: state.word(),
                });
            }
            Progress::Paused { remaining }
        }
        timer::State::Running => {
            fields.absent(&["remaining"], kind, state.word())?;
            // Across a restart the end is reckoned by the wall clock, and so
            // can lie beyond what the record's nanoseconds hold: refused, as
            // it could not be written back as read.
            let deadline = now.on_this_boot(&fields.moment(ENDS)?);
            if deadline > Duration::from_nanos(i64::MAX.unsigned_abs()) {
                return Err(Error::Unrepresentable { key: ENDS[2] });
            }
            Progress::Running { deadline }
        }
    };
    Ok(timer)
}

/// The keys of the moment a running timer ends.
const ENDS: [&str; 3] = ["ends-boot", "ends", "ends-wall"];

/// A timer's record, written `now`: its identifier, duration, title and
/// state, and what remains where it is paused or the moment it ends on both
/// clocks where it runs.
#[must_use]
pub fn timer_record(timer: &Timer, now: &Moment) -> Record {
    let mut record = vec![
        ("id".to_owned(), Value::Text(timer.id.clone())),
        (
            "duration".to_owned(),
            Value::Integer(i64::from(timer.duration)),
        ),
        ("name".to_owned(), Value::Text(timer.name.clone())),
    ];
    record.extend(coloured(timer.colour));
    record.push((
        "state".to_owned(),
        Value::Text(timer.state().word().to_owned()),
    ));
    match timer.progress {
        Progress::Stopped => {}
        Progress::Paused { remaining } => {
            record.push((
                "remaining".to_owned(),
                Value::Integer(nanoseconds(remaining)),
            ));
        }
        Progress::Running { deadline } => {
            let ends = now.at(deadline);
            record.extend([
                ("ends-boot".to_owned(), Value::Text(ends.boot)),
                (
                    "ends".to_owned(),
                    Value::Integer(nanoseconds(ends.since_boot)),
                ),
                ("ends-wall".to_owned(), Value::Text(ends.wall.to_string())),
            ]);
        }
    }
    record
}

/// The stopwatch a record holds, as it was kept: its identifier and name,
/// its state, what it counted, its laps, and while it runs the moment it
/// started on both clocks.
///
/// # Errors
///
/// [`Error`], naming the key, for a record that is not a stopwatch the
/// port wrote: one that holds a key its state does not have -- a moment it
/// started where it does not run, time or laps where it is reset -- or
/// laps that took longer than it counted, besides every fault an alarm's
/// record is refused for.
pub fn stopwatch(record: &[(String, Value)]) -> Result<Named, Error> {
    let fields = Fields { record };
    let id = fields.id()?;
    let name = fields.name("name")?;
    let colour = fields.colour()?;
    let word = fields.text("state")?;
    let state = State::of_word(word).ok_or_else(|| Error::UnknownState {
        kind: "a stopwatch",
        word: quoted(word),
    })?;
    let counted = fields.nanoseconds("counted")?;
    let laps = match fields.required("laps")? {
        Value::Integers(laps) if laps.len() > LAP_LIMIT => {
            return Err(Error::TooMany {
                key: "laps",
                count: laps.len(),
                limit: LAP_LIMIT,
            });
        }
        Value::Integers(laps) => laps
            .iter()
            .map(|lap| {
                u64::try_from(*lap)
                    .map(Duration::from_nanos)
                    .map_err(|_| Error::OutOfRange {
                        key: "laps",
                        value: *lap,
                    })
            })
            .collect::<Result<Vec<Duration>, Error>>()?,
        other => return Err(wrong("laps", "ax", other)),
    };
    let inconsistent = |key| Error::Inconsistent {
        kind: "a stopwatch",
        key,
        state: state.word(),
    };
    let started = if state == State::Running {
        Some(fields.moment(STARTED)?)
    } else {
        fields.absent(&STARTED, "a stopwatch", state.word())?;
        None
    };
    // No sum of laps overflows: each is less than 2^63 ns, and there are
    // 10,000 at most.
    let lapped = laps
        .iter()
        .fold(Duration::ZERO, |sum, lap| sum.saturating_add(*lap));
    let refused = match state {
        State::Reset if !counted.is_zero() => Some("counted"),
        State::Reset if !laps.is_empty() => Some("laps"),
        State::Stopped if lapped > counted => Some("laps"),
        State::Reset | State::Running | State::Stopped => None,
    };
    if let Some(key) = refused {
        return Err(inconsistent(key));
    }
    Ok(Named {
        id,
        name,
        colour,
        kept: Kept {
            state,
            counted,
            started,
            laps,
        },
    })
}

/// The keys of the moment a running stopwatch started.
const STARTED: [&str; 3] = ["started-boot", "started", "started-wall"];

/// A stopwatch's record: its identifier, name, state, what it counted and
/// its laps, and while it runs the moment it started on both clocks.
#[must_use]
pub fn stopwatch_record(named: &Named) -> Record {
    let kept = &named.kept;
    let mut record = vec![
        ("id".to_owned(), Value::Text(named.id.clone())),
        ("name".to_owned(), Value::Text(named.name.clone())),
    ];
    record.extend(coloured(named.colour));
    record.extend([
        (
            "state".to_owned(),
            Value::Text(kept.state.word().to_owned()),
        ),
        (
            "counted".to_owned(),
            Value::Integer(nanoseconds(kept.counted)),
        ),
    ]);
    if let Some(started) = &kept.started {
        record.extend([
            ("started-boot".to_owned(), Value::Text(started.boot.clone())),
            (
                "started".to_owned(),
                Value::Integer(nanoseconds(started.since_boot)),
            ),
            (
                "started-wall".to_owned(),
                Value::Text(started.wall.to_string()),
            ),
        ]);
    }
    record.push((
        "laps".to_owned(),
        Value::Integers(kept.laps.iter().copied().map(nanoseconds).collect()),
    ));
    record
}

/// A span's nanoseconds, the most a record's number holds at most.
fn nanoseconds(span: Duration) -> i64 {
    i64::try_from(span.as_nanos()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_error::said;
    use atomos_palette::Accent;

    use super::{
        Error, Value, alarm, alarm_record, nanoseconds, quoted, small, stopwatch, stopwatch_record,
        timer, timer_record,
    };
    use crate::alarm::Alarm;
    use crate::alarm::tests::new_id;
    use crate::moment::Moment;
    use crate::stopwatch::{Kept, LAP_LIMIT, Named, State};
    use crate::timer::Timer;

    /// A second, the unit the tests move their clocks and spans by.
    const SECOND: Duration = Duration::from_secs(1);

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
        alarm.restore(
            Some(jiff::Timestamp::UNIX_EPOCH),
            crate::alarm::State::Ready,
        );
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

    /// A boot's identity.
    const BOOT: &str = "6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b";

    /// Another boot's.
    const OTHER_BOOT: &str = "00000000-1111-2222-3333-444444444444";

    /// A moment of a boot, seconds since it and on the wall clock.
    fn moment_of(boot: &str, since_boot: u64, wall: i64) -> Moment {
        Moment {
            boot: boot.to_owned(),
            since_boot: Duration::from_secs(since_boot),
            wall: jiff::Timestamp::from_second(wall).unwrap_or(jiff::Timestamp::UNIX_EPOCH),
        }
    }

    #[test]
    fn a_missed_one_time_alarm_reads_back_missed_and_off() {
        let mut once = Alarm::new("0123456789abcdef0123456789abcdef".to_owned(), 7, 30);
        let now = jiff::Timestamp::UNIX_EPOCH.to_zoned_datetime(jiff::tz::TimeZone::UTC);
        once.reset(&now);
        once.stop(&now, true);
        assert_eq!(once.state(), crate::alarm::State::Missed);
        assert_eq!(once.ring_time(), None);
        let read = alarm(&alarm_record(&once));
        assert_eq!(read.as_ref().ok(), Some(&once));
        assert!(read.is_ok_and(|alarm| !alarm.is_active()));
    }

    #[test]
    fn an_alarm_keeps_its_state_and_one_that_is_off_must_be_ready() {
        let mut ringing = Alarm::new("0123456789abcdef0123456789abcdef".to_owned(), 7, 30);
        ringing.restore(
            Some(jiff::Timestamp::UNIX_EPOCH),
            crate::alarm::State::Ringing,
        );
        assert_eq!(alarm(&alarm_record(&ringing)).ok(), Some(ringing.clone()));
        let off_but_ringing: Vec<(String, Value)> = alarm_record(&ringing)
            .into_iter()
            .filter(|(key, _)| key != "ring-time")
            .collect();
        assert_eq!(
            alarm(&off_but_ringing).err().map(|error| said(&error)),
            Some(told(&Error::Inconsistent {
                kind: "an alarm",
                key: "state",
                state: "ringing"
            }))
        );
        assert_eq!(
            told(&Error::Inconsistent {
                kind: "an alarm",
                key: "state",
                state: "ringing"
            }),
            "the state of the record does not go with an alarm that is ringing"
        );
        assert_eq!(
            alarm(&with("state", &Value::Text("rang".to_owned())))
                .err()
                .map(|error| said(&error)),
            Some(told(&Error::UnknownState {
                kind: "an alarm",
                word: "rang".to_owned()
            }))
        );
        assert_eq!(
            told(&Error::UnknownState {
                kind: "an alarm",
                word: "rang".to_owned()
            }),
            "the state of the record, \"rang\", is no state of an alarm"
        );
    }

    #[test]
    fn a_timer_reads_back_as_written_in_each_of_its_states() {
        let now = moment_of(BOOT, 100, 10_000);
        let mut written = Timer::new(new_id(), 90, "Tea".to_owned());
        assert_eq!(
            timer(&timer_record(&written, &now), &now).ok(),
            Some(written.clone())
        );
        written.start(40 * SECOND);
        let record = timer_record(&written, &now);
        assert!(record.contains(&("ends".to_owned(), Value::Integer(130_000_000_000))));
        assert!(record.contains(&(
            "ends-wall".to_owned(),
            Value::Text("1970-01-01T02:47:10Z".to_owned())
        )));
        assert_eq!(timer(&record, &now).ok(), Some(written.clone()));
        written.pause(70 * SECOND);
        let record = timer_record(&written, &now);
        assert!(record.contains(&("remaining".to_owned(), Value::Integer(60_000_000_000))));
        assert_eq!(timer(&record, &now).ok(), Some(written));
    }

    #[test]
    fn a_running_timer_counts_on_across_a_restart_by_the_wall_clock() {
        let then = moment_of(BOOT, 100, 10_000);
        let mut written = Timer::new(new_id(), 90, String::new());
        written.start(100 * SECOND);
        let record = timer_record(&written, &then);
        // Restarted: 50 s later by the wall clock, 20 s into the new boot.
        let now = moment_of(OTHER_BOOT, 20, 10_050);
        let read = timer(&record, &now).ok();
        assert_eq!(read.as_ref().and_then(Timer::deadline), Some(60 * SECOND));
        // Off past its end: it ends now.
        let late = moment_of(OTHER_BOOT, 20, 20_000);
        let read = timer(&record, &late).ok();
        assert_eq!(read.as_ref().and_then(Timer::deadline), Some(20 * SECOND));
        assert!(read.is_some_and(|timer| timer.ended(20 * SECOND)));
    }

    #[test]
    fn a_running_timer_whose_end_lies_beyond_a_record_s_nanoseconds_is_refused() {
        // Kept in another boot, it ends in 2926 by the wall clock: further
        // off than the record's nanoseconds hold, so it could not be written
        // back as it was read (found by the fuzz target check_clocks_records).
        let record = record(&[
            (
                "id",
                Value::Text("0123456789abcdef0123456789abcdef".to_owned()),
            ),
            ("duration", Value::Integer(90)),
            ("name", Value::Text(String::new())),
            ("state", Value::Text("running".to_owned())),
            ("ends-boot", Value::Text(OTHER_BOOT.to_owned())),
            ("ends", Value::Integer(1)),
            ("ends-wall", Value::Text("2926-01-01T00:01:00Z".to_owned())),
        ]);
        let now = moment_of(BOOT, 86_400, 1_767_225_600);
        assert_eq!(
            timer(&record, &now).err().map(|error| said(&error)),
            Some(told(&Error::Unrepresentable { key: "ends-wall" }))
        );
        assert_eq!(
            told(&Error::Unrepresentable { key: "ends-wall" }),
            "the ends-wall of the record lies beyond the nanoseconds a record holds"
        );
        // An end just within them reads, and writes back as it was read.
        let mut within = record.clone();
        within.retain(|(key, _)| key != "ends-wall");
        within.push((
            "ends-wall".to_owned(),
            Value::Text("2100-01-01T00:00:00Z".to_owned()),
        ));
        let read = timer(&within, &now);
        assert!(read.is_ok());
        let read = read.ok();
        assert_eq!(
            read.as_ref()
                .and_then(|kept| timer(&timer_record(kept, &now), &now).ok()),
            read
        );
    }

    #[test]
    fn a_timer_record_with_keys_its_state_lacks_or_does_not_have_is_refused() {
        let now = moment_of(BOOT, 100, 10_000);
        let mut running = Timer::new(new_id(), 90, String::new());
        running.start(SECOND);
        let mut paused = Timer::new(new_id(), 90, String::new());
        paused.start(SECOND);
        paused.pause(2 * SECOND);
        let stopped = Timer::new(new_id(), 90, String::new());
        let refused =
            |record: &[(String, Value)]| timer(record, &now).err().map(|error| said(&error));
        let inconsistent = |key, state| {
            Some(told(&Error::Inconsistent {
                kind: "a timer",
                key,
                state,
            }))
        };
        let plus = |timer: &Timer, key: &str, value: Value| {
            let mut record = timer_record(timer, &now);
            record.push((key.to_owned(), value));
            record
        };
        assert_eq!(
            refused(&plus(&stopped, "ends", Value::Integer(1))),
            inconsistent("ends", "stopped")
        );
        assert_eq!(
            refused(&plus(&stopped, "remaining", Value::Integer(1))),
            inconsistent("remaining", "stopped")
        );
        assert_eq!(
            refused(&plus(&paused, "ends-boot", Value::Text(BOOT.to_owned()))),
            inconsistent("ends-boot", "paused")
        );
        assert_eq!(
            refused(&plus(&running, "remaining", Value::Integer(1))),
            inconsistent("remaining", "running")
        );
        let too_much: Vec<(String, Value)> = timer_record(&paused, &now)
            .into_iter()
            .map(|(key, value)| match key.as_str() {
                "remaining" => (key, Value::Integer(90_000_000_001)),
                _ => (key, value),
            })
            .collect();
        assert_eq!(refused(&too_much), inconsistent("remaining", "paused"));
        let unbooted: Vec<(String, Value)> = timer_record(&running, &now)
            .into_iter()
            .map(|(key, value)| match key.as_str() {
                "ends-boot" => (key, Value::Text("boot".to_owned())),
                _ => (key, value),
            })
            .collect();
        assert_eq!(
            refused(&unbooted),
            Some(told(&Error::MalformedBoot {
                key: "ends-boot",
                value: "boot".to_owned()
            }))
        );
        let unknown: Vec<(String, Value)> = timer_record(&stopped, &now)
            .into_iter()
            .map(|(key, value)| match key.as_str() {
                "state" => (key, Value::Text("ringing".to_owned())),
                _ => (key, value),
            })
            .collect();
        assert_eq!(
            refused(&unknown),
            Some(told(&Error::UnknownState {
                kind: "a timer",
                word: "ringing".to_owned()
            }))
        );
        let nameless: Vec<(String, Value)> = timer_record(&stopped, &now)
            .into_iter()
            .filter(|(key, _)| key != "id")
            .collect();
        assert_eq!(
            refused(&nameless),
            Some(told(&Error::Missing { key: "id" }))
        );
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
                expected: "x",
                found: "s".to_owned()
            }))
        );
        assert_eq!(
            refused(with("name", &Value::Integers(vec![1]))),
            Some(told(&Error::WrongType {
                key: "name",
                expected: "s",
                found: "ax".to_owned()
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
                expected: "ax",
                found: "x".to_owned()
            }))
        );
        assert_eq!(
            refused(with("ring-time", &Value::Text("tomorrow".to_owned()))),
            "tomorrow"
                .parse::<jiff::Timestamp>()
                .err()
                .map(|source| told(&Error::BadInstant {
                    key: "ring-time",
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
        unknown.push(("shade".to_owned(), Value::Other("b".to_owned())));
        assert!(alarm(&unknown).is_ok(), "an unknown key is passed over");
    }

    #[test]
    fn a_colour_is_kept_by_its_word_after_the_name_and_an_unknown_one_is_refused() {
        let mut coloured = Alarm::new("0123456789abcdef0123456789abcdef".to_owned(), 7, 30);
        coloured.colour = Some(Accent::Teal);
        let written = alarm_record(&coloured);
        assert_eq!(
            written.get(2),
            Some(&("colour".to_owned(), Value::Text("teal".to_owned()))),
            "the colour follows the name"
        );
        assert_eq!(alarm(&written).ok(), Some(coloured));
        let plain = Alarm::new("0123456789abcdef0123456789abcdef".to_owned(), 7, 30);
        assert!(
            alarm_record(&plain).iter().all(|(key, _)| key != "colour"),
            "no colour, no key"
        );
        let now = moment_of(BOOT, 1, 1);
        let mut timed = Timer::new(new_id(), 60, "Tea".to_owned());
        timed.colour = Some(Accent::Yellow);
        assert_eq!(timer(&timer_record(&timed, &now), &now).ok(), Some(timed));
        let named = Named {
            colour: Some(Accent::Slate),
            ..running()
        };
        assert_eq!(stopwatch(&stopwatch_record(&named)).ok(), Some(named));
        let refused = |record: Vec<(String, Value)>| alarm(&record).err().map(|error| told(&error));
        let mut unknown = written.clone();
        unknown[2].1 = Value::Text("chartreuse".to_owned());
        assert_eq!(
            refused(unknown),
            Some("the colour of the record, \"chartreuse\", is no colour of the Clocks".to_owned())
        );
        let mut typed = written.clone();
        typed[2].1 = Value::Integer(3);
        assert_eq!(
            refused(typed),
            Some(told(&Error::WrongType {
                key: "colour",
                expected: "s",
                found: "x".to_owned()
            }))
        );
        let mut twice = written;
        twice.push(("colour".to_owned(), Value::Text("red".to_owned())));
        assert_eq!(
            refused(twice),
            Some(told(&Error::Repeated { key: "colour" }))
        );
    }

    #[test]
    fn a_timer_is_refused_out_of_range() {
        let now = moment_of(BOOT, 1, 1);
        let refused =
            |record: Vec<(String, Value)>| timer(&record, &now).err().map(|error| said(&error));
        let id = (
            "id",
            Value::Text("0123456789abcdef0123456789abcdef".to_owned()),
        );
        assert_eq!(
            refused(record(&[
                id.clone(),
                ("duration", Value::Integer(0)),
                ("name", Value::Text(String::new()))
            ])),
            Some(told(&Error::OutOfRange {
                key: "duration",
                value: 0
            }))
        );
        assert_eq!(
            refused(record(&[id, ("duration", Value::Integer(5))])),
            Some(told(&Error::Missing { key: "name" }))
        );
    }

    /// A running stopwatch's record, two laps taken.
    fn running() -> Named {
        Named {
            id: "fedcba9876543210fedcba9876543210".to_owned(),
            name: "Intervals".to_owned(),
            colour: None,
            kept: Kept {
                state: State::Running,
                counted: Duration::new(1, 500_000_000),
                started: Some(Moment {
                    boot: "6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b".to_owned(),
                    since_boot: Duration::new(3_600, 123_456_789),
                    wall: jiff::Timestamp::new(1_709_628_060, 987_654_321)
                        .unwrap_or(jiff::Timestamp::UNIX_EPOCH),
                }),
                laps: vec![Duration::new(0, 1), Duration::new(0, 900_000_000)],
            },
        }
    }

    /// A stopwatch's record, a key's value replaced, or the key left out.
    fn changed(named: &Named, key: &str, value: Option<&Value>) -> Vec<(String, Value)> {
        stopwatch_record(named)
            .into_iter()
            .filter_map(|(name, old)| {
                if name == key {
                    value.map(|value| (name, value.clone()))
                } else {
                    Some((name, old))
                }
            })
            .collect()
    }

    #[test]
    fn a_stopwatch_reads_back_as_written_to_the_nanosecond() {
        let written = running();
        assert_eq!(stopwatch(&stopwatch_record(&written)).ok(), Some(written));
        let keys: Vec<String> = stopwatch_record(&running())
            .into_iter()
            .map(|(key, _)| key)
            .collect();
        assert_eq!(
            keys,
            [
                "id",
                "name",
                "state",
                "counted",
                "started-boot",
                "started",
                "started-wall",
                "laps"
            ]
        );
        let stopped = Named {
            kept: Kept {
                state: State::Stopped,
                started: None,
                ..running().kept
            },
            ..running()
        };
        assert_eq!(stopwatch(&stopwatch_record(&stopped)).ok(), Some(stopped));
        let reset = Named {
            kept: Kept {
                state: State::Reset,
                counted: Duration::ZERO,
                started: None,
                laps: Vec::new(),
            },
            ..running()
        };
        assert_eq!(stopwatch(&stopwatch_record(&reset)).ok(), Some(reset));
    }

    #[test]
    fn every_fault_of_a_stopwatch_is_refused_with_its_key() {
        let refused =
            |record: Vec<(String, Value)>| stopwatch(&record).err().map(|error| said(&error));
        let named = running();
        assert_eq!(
            refused(changed(
                &named,
                "state",
                Some(&Value::Text("paused".to_owned()))
            )),
            Some(told(&Error::UnknownState {
                kind: "a stopwatch",
                word: "paused".to_owned()
            }))
        );
        assert_eq!(
            refused(changed(&named, "id", Some(&Value::Text("1".to_owned())))),
            Some(told(&Error::MalformedId {
                value: "1".to_owned()
            }))
        );
        assert_eq!(
            refused(changed(&named, "counted", Some(&Value::Integer(-1)))),
            Some(told(&Error::OutOfRange {
                key: "counted",
                value: -1
            }))
        );
        assert_eq!(
            refused(changed(&named, "laps", Some(&Value::Integers(vec![5, -2])))),
            Some(told(&Error::OutOfRange {
                key: "laps",
                value: -2
            }))
        );
        assert_eq!(
            refused(changed(
                &named,
                "laps",
                Some(&Value::Integers(vec![1; LAP_LIMIT + 1]))
            )),
            Some(told(&Error::TooMany {
                key: "laps",
                count: LAP_LIMIT + 1,
                limit: LAP_LIMIT
            }))
        );
        assert_eq!(
            refused(changed(&named, "laps", Some(&Value::Integer(1)))),
            Some(told(&Error::WrongType {
                key: "laps",
                expected: "ax",
                found: "x".to_owned()
            }))
        );
        assert_eq!(
            refused(changed(
                &named,
                "started-boot",
                Some(&Value::Text("boot".to_owned()))
            )),
            Some(told(&Error::MalformedBoot {
                key: "started-boot",
                value: "boot".to_owned()
            }))
        );
        assert_eq!(
            refused(changed(&named, "started-wall", None)),
            Some(told(&Error::Missing {
                key: "started-wall"
            }))
        );
        assert_eq!(
            refused(changed(
                &named,
                "started-wall",
                Some(&Value::Text("noon".to_owned()))
            )),
            "noon"
                .parse::<jiff::Timestamp>()
                .err()
                .map(|source| told(&Error::BadInstant {
                    key: "started-wall",
                    value: "noon".to_owned(),
                    source,
                }))
        );
    }

    #[test]
    fn a_stopwatch_s_keys_must_go_with_its_state() {
        let refused =
            |record: Vec<(String, Value)>| stopwatch(&record).err().map(|error| said(&error));
        let named = running();
        let stopped = changed(&named, "state", Some(&Value::Text("stopped".to_owned())));
        assert_eq!(
            refused(stopped),
            Some(told(&Error::Inconsistent {
                kind: "a stopwatch",
                key: "started-boot",
                state: "stopped"
            }))
        );
        let without = |state: &str, keys: &[&str], extra: &[(&str, Value)]| {
            let mut record: Vec<(String, Value)> =
                changed(&named, "state", Some(&Value::Text(state.to_owned())))
                    .into_iter()
                    .filter(|(key, _)| !keys.contains(&key.as_str()))
                    .collect();
            record.extend(
                extra
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), value.clone())),
            );
            refused(record)
        };
        let moment_keys = ["started-boot", "started", "started-wall"];
        assert_eq!(
            without("stopped", &["started-boot", "started-wall"], &[]),
            Some(told(&Error::Inconsistent {
                kind: "a stopwatch",
                key: "started",
                state: "stopped"
            }))
        );
        assert_eq!(
            without(
                "stopped",
                &[&moment_keys[..], &["counted"]].concat(),
                &[("counted", Value::Integer(1))]
            ),
            Some(told(&Error::Inconsistent {
                kind: "a stopwatch",
                key: "laps",
                state: "stopped"
            })),
            "laps of 0.900000001 s in a stopwatch that counted 1 ns"
        );
        assert_eq!(
            without("reset", &moment_keys, &[]),
            Some(told(&Error::Inconsistent {
                kind: "a stopwatch",
                key: "counted",
                state: "reset"
            }))
        );
        assert_eq!(
            without(
                "reset",
                &[&moment_keys[..], &["counted"]].concat(),
                &[("counted", Value::Integer(0))]
            ),
            Some(told(&Error::Inconsistent {
                kind: "a stopwatch",
                key: "laps",
                state: "reset"
            }))
        );
        let mut twice = changed(&named, "state", Some(&Value::Text("stopped".to_owned())))
            .into_iter()
            .filter(|(key, _)| !moment_keys.contains(&key.as_str()))
            .collect::<Vec<_>>();
        twice.push(("started".to_owned(), Value::Integer(1)));
        twice.push(("started".to_owned(), Value::Integer(2)));
        assert_eq!(
            refused(twice),
            Some(told(&Error::Repeated { key: "started" }))
        );
    }

    #[test]
    fn a_span_beyond_a_record_s_number_is_written_as_its_largest() {
        assert_eq!(nanoseconds(Duration::MAX), i64::MAX);
        assert_eq!(nanoseconds(Duration::new(2, 0)), 2_000_000_000);
    }

    #[test]
    fn errors_repeat_a_value_s_first_characters() {
        assert_eq!(quoted(&"y".repeat(500)).chars().count(), 64);
        assert_eq!(Value::Other("a".repeat(100)).type_string().len(), 64);
        assert_eq!(small(300), 0);
    }
}

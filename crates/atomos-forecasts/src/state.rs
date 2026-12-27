// SPDX-License-Identifier: Apache-2.0

//! What the service keeps of its own beside the forecasts, in its cache
//! directory, so that a start -- it ends after a minute with nothing to do,
//! and socket activation starts it again -- does not lift it (decision
//! 0206, point 4): MET's last request to wait, the cells asked of MET for
//! each user in the last hour, each user's cells not to be asked again
//! before a moment, when a deprecated product was last said, and until
//! when MET is asked nothing, after a start found no state that reads.
//!
//! Written as JSON by [`State::json`] and read back by [`read`], bounded:
//! at most [`ENTRIES`] entries in each list, each a cell's centre, every
//! moment a whole number of seconds since 1970; a field it does not know
//! is refused.

use atomos_forecasts_interface::forecast::{Error, field, invalid, number, object};
use atomos_forecasts_interface::reply::Cause;
use atomos_json::{Map, Value, json};

use crate::cell::Cell;

/// The longest state read: a few hundred bytes an entry.
pub const LARGEST: usize = 256 * 1024;

/// The most entries in each of the state's lists: more than the waits
/// seven hours of the service's requests can leave (`crate::service`).
pub const ENTRIES: usize = 512;

/// What MET asked the machine for, and until when.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
    /// The status it answered: 429, to wait, or 403, refused.
    pub status: u16,
    /// Until when no request is made, in seconds since 1970.
    pub until: i64,
}

/// A cell asked of MET for a user: the user whose program called, by its
/// number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asked {
    /// The cell.
    pub cell: Cell,
    /// The user.
    pub uid: u32,
    /// When it was last asked for the user, in seconds since 1970.
    pub at: i64,
}

/// A user's cell not asked of MET again before a moment, after a request
/// for it failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wait {
    /// The cell.
    pub cell: Cell,
    /// The user it was asked for.
    pub uid: u32,
    /// Until when it is not asked, in seconds since 1970.
    pub until: i64,
    /// How many requests for it failed in a row on the network.
    pub failures: u32,
    /// Why the last failed: [`Cause::Network`] or [`Cause::Malformed`].
    pub cause: Cause,
}

/// The service's own state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct State {
    /// What MET last asked the machine to wait for, where it did.
    pub backoff: Option<Backoff>,
    /// Each cell asked of MET for a user, and when it last was, in the
    /// order asked.
    pub fetched: Vec<Asked>,
    /// The users' cells not asked of MET before a moment.
    pub waits: Vec<Wait>,
    /// When the journal was last told that MET deprecated the product.
    pub deprecation_said: Option<i64>,
    /// Until when MET is asked nothing: the hour after a start found the
    /// state kept unreadable, whose lists and waits it cannot know
    /// (decision 0206, point 4).
    pub closed_until: Option<i64>,
}

/// The entry of `cell`: its position, and `fields` beside it.
fn written<const N: usize>(cell: &Cell, fields: [(&str, Value); N]) -> Value {
    let mut entry = Map::new();
    entry.insert("latitude".to_owned(), Value::from(cell.latitude()));
    entry.insert("longitude".to_owned(), Value::from(cell.longitude()));
    for (name, value) in fields {
        entry.insert(name.to_owned(), value);
    }
    Value::Object(entry)
}

impl State {
    /// The state as it is kept.
    #[must_use]
    pub fn json(&self) -> Vec<u8> {
        let mut object = Map::new();
        if let Some(backoff) = self.backoff {
            object.insert(
                "backoff".to_owned(),
                json!({ "status": backoff.status, "until": backoff.until }),
            );
        }
        let fetched = self
            .fetched
            .iter()
            .map(|asked| {
                written(
                    &asked.cell,
                    [
                        ("uid", Value::from(asked.uid)),
                        ("at", Value::from(asked.at)),
                    ],
                )
            })
            .collect();
        object.insert("fetched".to_owned(), Value::Array(fetched));
        let waits = self
            .waits
            .iter()
            .map(|wait| {
                written(
                    &wait.cell,
                    [
                        ("uid", Value::from(wait.uid)),
                        ("until", Value::from(wait.until)),
                        ("failures", Value::from(wait.failures)),
                        ("cause", Value::from(wait.cause.word())),
                    ],
                )
            })
            .collect();
        object.insert("waits".to_owned(), Value::Array(waits));
        if let Some(said) = self.deprecation_said {
            object.insert("deprecation_said".to_owned(), Value::from(said));
        }
        if let Some(until) = self.closed_until {
            object.insert("closed_until".to_owned(), Value::from(until));
        }
        Value::Object(object).to_string().into_bytes()
    }
}

/// A moment at `at`: a whole number of seconds since 1970.
fn moment(value: &Value, at: &str) -> Result<i64, Error> {
    value
        .as_i64()
        .filter(|moment| *moment >= 0)
        .ok_or_else(|| invalid(at, "is no moment since 1970"))
}

/// The entry `value` at `at`: the cell whose centre it names, and its
/// fields, none but `fields` beside the position.
fn entry<'a>(
    value: &'a Value,
    at: &str,
    fields: &[&str],
) -> Result<(Cell, &'a Map<String, Value>), Error> {
    let entry = object(value, at)?;
    if let Some(key) = entry.keys().find(|key| {
        !["latitude", "longitude"].contains(&key.as_str()) && !fields.contains(&key.as_str())
    }) {
        return Err(invalid(&format!("{at}.{key}"), "is no field of the state"));
    }
    let latitude = number(field(entry, "latitude", at)?, &format!("{at}.latitude"))?;
    let longitude = number(field(entry, "longitude", at)?, &format!("{at}.longitude"))?;
    let cell =
        Cell::centred_at(latitude, longitude).ok_or_else(|| invalid(at, "is no cell's centre"))?;
    Ok((cell, entry))
}

/// The moment in the field `name` of `entry`, at `at`.
fn moment_in(entry: &Map<String, Value>, name: &str, at: &str) -> Result<i64, Error> {
    moment(field(entry, name, at)?, &format!("{at}.{name}"))
}

/// The whole number of at most 32 bits in the field `name` of `entry`.
fn count_in(entry: &Map<String, Value>, name: &str, at: &str) -> Result<u32, Error> {
    field(entry, name, at)?
        .as_u64()
        .and_then(|count| u32::try_from(count).ok())
        .ok_or_else(|| invalid(&format!("{at}.{name}"), "is no whole number of 32 bits"))
}

/// The list `name` of `root`, at most [`ENTRIES`] entries, each read by
/// `each`.
fn list<T>(
    root: &Map<String, Value>,
    name: &str,
    each: impl Fn(&Value, &str) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    let at = format!("state.{name}");
    let Value::Array(listed) = field(root, name, "state")? else {
        return Err(invalid(&at, "is no list"));
    };
    if listed.len() > ENTRIES {
        return Err(invalid(&at, "holds more than 512 entries"));
    }
    listed
        .iter()
        .enumerate()
        .map(|(index, value)| each(value, &format!("{at}[{index}]")))
        .collect()
}

/// The cell `value` at `at` was asked of MET for a user at.
fn asked(value: &Value, at: &str) -> Result<Asked, Error> {
    let (cell, entry) = entry(value, at, &["uid", "at"])?;
    Ok(Asked {
        cell,
        uid: count_in(entry, "uid", at)?,
        at: moment_in(entry, "at", at)?,
    })
}

/// The user's cell `value` at `at` is not asked before a moment.
fn wait(value: &Value, at: &str) -> Result<Wait, Error> {
    let (cell, entry) = entry(value, at, &["uid", "until", "failures", "cause"])?;
    let cause = match field(entry, "cause", at)?.as_str() {
        Some("network") => Cause::Network,
        Some("malformed") => Cause::Malformed,
        _ => {
            return Err(invalid(
                &format!("{at}.cause"),
                "is neither network nor malformed",
            ));
        }
    };
    Ok(Wait {
        cell,
        uid: count_in(entry, "uid", at)?,
        until: moment_in(entry, "until", at)?,
        failures: count_in(entry, "failures", at)?,
        cause,
    })
}

/// The backoff `value`.
fn backoff(value: &Value) -> Result<Backoff, Error> {
    let backoff = object(value, "state.backoff")?;
    let status = field(backoff, "status", "state.backoff")?
        .as_u64()
        .filter(|status| matches!(status, 403 | 429))
        .and_then(|status| u16::try_from(status).ok())
        .ok_or_else(|| invalid("state.backoff.status", "is neither 403 nor 429"))?;
    let until = moment_in(backoff, "until", "state.backoff")?;
    Ok(Backoff { status, until })
}

/// The state as it is kept, at most [`LARGEST`] bytes.
///
/// # Errors
///
/// [`Error`]: too long, no JSON, or a value that breaks a bound, named.
pub fn read(input: &[u8]) -> Result<State, Error> {
    if input.len() > LARGEST {
        return Err(Error::TooLarge);
    }
    let value: Value = atomos_json::from_slice(input).map_err(Error::Json)?;
    let root = object(&value, "state")?;
    if let Some(key) = root.keys().find(|key| {
        ![
            "backoff",
            "fetched",
            "waits",
            "deprecation_said",
            "closed_until",
        ]
        .contains(&key.as_str())
    }) {
        return Err(invalid(&format!("state.{key}"), "is no field of the state"));
    }
    Ok(State {
        backoff: root.get("backoff").map(backoff).transpose()?,
        fetched: list(root, "fetched", asked)?,
        waits: list(root, "waits", wait)?,
        deprecation_said: root
            .get("deprecation_said")
            .map(|value| moment(value, "state.deprecation_said"))
            .transpose()?,
        closed_until: root
            .get("closed_until")
            .map(|value| moment(value, "state.closed_until"))
            .transpose()?,
    })
}

#[cfg(test)]
mod tests {
    use atomos_forecasts_interface::forecast::Error;
    use atomos_forecasts_interface::reply::Cause;
    use atomos_json::{Value, json};
    use atomos_testkit::floats;
    use proptest::prelude::*;

    use super::{Asked, Backoff, ENTRIES, LARGEST, State, Wait, read};
    use crate::cell::Cell;
    use crate::tests::changed;

    fn state() -> State {
        let oslo = Cell::of(59.91, 10.75).expect("a cell");
        let sydney = Cell::of(-33.87, 151.21).expect("a cell");
        State {
            backoff: Some(Backoff {
                status: 429,
                until: 1_797_817_633,
            }),
            fetched: vec![
                Asked {
                    cell: oslo,
                    uid: 1_000,
                    at: 1_797_817_000,
                },
                Asked {
                    cell: sydney,
                    uid: 2_000,
                    at: 1_797_817_010,
                },
            ],
            waits: vec![
                Wait {
                    cell: sydney,
                    uid: 2_000,
                    until: 1_797_817_130,
                    failures: 2,
                    cause: Cause::Network,
                },
                Wait {
                    cell: oslo,
                    uid: 1_000,
                    until: 1_797_818_800,
                    failures: 0,
                    cause: Cause::Malformed,
                },
            ],
            deprecation_said: Some(1_797_800_000),
            closed_until: Some(1_797_820_000),
        }
    }

    #[test]
    fn the_state_written_reads_back_as_itself() {
        assert_eq!(read(&state().json()).expect("read back"), state());
        let empty = State::default();
        assert_eq!(empty.json(), br#"{"fetched":[],"waits":[]}"#);
        assert_eq!(read(&empty.json()).expect("read back"), empty);
    }

    fn refused(value: &Value) -> String {
        atomos_error::said(&read(value.to_string().as_bytes()).expect_err("refused"))
    }

    #[test]
    fn a_value_that_breaks_a_bound_is_refused_by_where_it_is() {
        let base = || -> Value { atomos_json::from_slice(&state().json()).expect("JSON") };
        let cases: [(&str, Option<Value>, &str); 22] = [
            ("", Some(json!(1)), "state is no object"),
            (
                "/extra",
                Some(json!(1)),
                "state.extra is no field of the state",
            ),
            ("/backoff", Some(json!([])), "state.backoff is no object"),
            (
                "/backoff/status",
                Some(json!(503)),
                "state.backoff.status is neither 403 nor 429",
            ),
            (
                "/backoff/until",
                Some(json!(-1)),
                "state.backoff.until is no moment since 1970",
            ),
            ("/fetched", None, "state.fetched is missing"),
            ("/fetched", Some(json!({})), "state.fetched is no list"),
            (
                "/fetched/0/longitude",
                Some(json!(10.75)),
                "state.fetched[0] is no cell's centre",
            ),
            (
                "/fetched/0/latitude",
                Some(json!(95.0)),
                "state.fetched[0] is no cell's centre",
            ),
            (
                "/fetched/1/near",
                Some(json!(true)),
                "state.fetched[1].near is no field of the state",
            ),
            ("/fetched/1/at", None, "state.fetched[1].at is missing"),
            (
                "/fetched/0/uid",
                Some(json!(-1)),
                "state.fetched[0].uid is no whole number of 32 bits",
            ),
            (
                "/fetched/0/uid",
                Some(json!(4_294_967_296_u64)),
                "state.fetched[0].uid is no whole number of 32 bits",
            ),
            ("/fetched/0/uid", None, "state.fetched[0].uid is missing"),
            (
                "/fetched/0",
                Some(json!([])),
                "state.fetched[0] is no object",
            ),
            (
                "/asked",
                Some(json!([])),
                "state.asked is no field of the state",
            ),
            ("/waits/0/uid", None, "state.waits[0].uid is missing"),
            (
                "/waits/0/cause",
                Some(json!("throttled")),
                "state.waits[0].cause is neither network nor malformed",
            ),
            (
                "/waits/1/failures",
                Some(json!(1.5)),
                "state.waits[1].failures is no whole number of 32 bits",
            ),
            ("/waits/1/until", None, "state.waits[1].until is missing"),
            (
                "/deprecation_said",
                Some(json!("today")),
                "state.deprecation_said is no moment since 1970",
            ),
            (
                "/closed_until",
                Some(json!(-5)),
                "state.closed_until is no moment since 1970",
            ),
        ];
        for (pointer, to, said) in cases {
            assert_eq!(refused(&changed(base(), pointer, to)), said, "{pointer}");
        }
    }

    #[test]
    fn a_list_past_its_entries_and_a_state_past_its_bytes_are_refused() {
        let cell = Cell::of(0.0, 0.0).expect("a cell");
        let many = State {
            fetched: vec![
                Asked {
                    cell,
                    uid: 0,
                    at: 0
                };
                ENTRIES + 1
            ],
            ..State::default()
        };
        assert_eq!(
            refused(&atomos_json::from_slice(&many.json()).expect("JSON")),
            format!("state.fetched holds more than {ENTRIES} entries")
        );
        assert!(matches!(
            read(&vec![b' '; LARGEST + 1]),
            Err(Error::TooLarge)
        ));
        assert!(matches!(read(b"{"), Err(Error::Json(_))));
    }

    #[test]
    fn a_state_with_every_list_full_is_within_its_bound_in_bytes() {
        let cell = Cell::of(-89.99, -179.99).expect("a cell");
        let full = State {
            backoff: Some(Backoff {
                status: 403,
                until: i64::MAX,
            }),
            fetched: vec![
                Asked {
                    cell,
                    uid: u32::MAX,
                    at: i64::MAX
                };
                ENTRIES
            ],
            waits: vec![
                Wait {
                    cell,
                    uid: u32::MAX,
                    until: i64::MAX,
                    failures: u32::MAX,
                    cause: Cause::Malformed,
                };
                ENTRIES
            ],
            deprecation_said: Some(i64::MAX),
            closed_until: Some(i64::MAX),
        };
        let written = full.json();
        assert!(written.len() <= LARGEST, "{}", written.len());
        assert_eq!(read(&written).expect("read back"), full);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_state_written_reads_back_as_itself(
            backoff in proptest::option::of((prop_oneof![Just(403_u16), Just(429_u16)], 0_i64..4_000_000_000)),
            fetched in proptest::collection::vec((floats::within(-90.0_f64..=90.0), floats::within(-180.0_f64..=180.0), any::<u32>(), 0_i64..4_000_000_000), 0..60),
            waits in proptest::collection::vec((floats::within(-90.0_f64..=90.0), floats::within(-180.0_f64..=180.0), any::<u32>(), 0_i64..4_000_000_000, any::<u32>(), any::<bool>()), 0..60),
            said in proptest::option::of(0_i64..4_000_000_000),
            closed in proptest::option::of(0_i64..4_000_000_000),
        ) {
            let cell = |latitude, longitude| Cell::of(latitude, longitude).expect("a cell");
            let state = State {
                backoff: backoff.map(|(status, until)| Backoff { status, until }),
                fetched: fetched
                    .into_iter()
                    .map(|(latitude, longitude, uid, at)| Asked { cell: cell(latitude, longitude), uid, at })
                    .collect(),
                waits: waits
                    .into_iter()
                    .map(|(latitude, longitude, uid, until, failures, network)| Wait {
                        cell: cell(latitude, longitude),
                        uid,
                        until,
                        failures,
                        cause: if network { Cause::Network } else { Cause::Malformed },
                    })
                    .collect(),
                deprecation_said: said,
                closed_until: closed,
            };
            prop_assert_eq!(read(&state.json()).expect("read back"), state);
        }

        #[test]
        fn any_bytes_are_a_state_or_refused_and_never_a_panic(
            bytes in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let _ = read(&bytes);
        }
    }
}

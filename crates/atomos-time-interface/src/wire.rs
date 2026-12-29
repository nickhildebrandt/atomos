// SPDX-License-Identifier: Apache-2.0

//! A [`Synchronisation`] as the interface carries it: written as the
//! description's `Synchronisation` ([`Synchronisation::wire`]) and read
//! back -- the one reader of it ([`Synchronisation::read`]), every field
//! held to its type and bounds, a field the type does not have refused, a
//! reason said with `unsettable` alone and always with it.
//!
//! **Bounds.** A reply is at most [`LONGEST`] bytes; a synchronisation
//! names [`SOURCES`] sources at most, and a name, an operator or a reason
//! is at most [`TEXT`] bytes and holds no control character. The writer
//! holds to them too -- a longer text cut at a character's edge, a control
//! character written as a space, sources past the bound left out -- so
//! that no reply a server writes is one its client refuses: [`LONGEST`]
//! holds the longest it can write, every text of characters JSON writes
//! twice as long (`"` and `\`).

use atomos_json::{Map, Value};
use atomos_varlink::message::Reply;

use crate::{BootMoment, LeapSecond, Source, Standing, State, Synchronisation};

/// The longest reply a client reads, NUL not counted.
pub const LONGEST: usize = 512 * 1024;

/// The most sources a synchronisation names.
pub const SOURCES: usize = 128;

/// The longest name, operator or reason, in bytes.
pub const TEXT: usize = 512;

/// The reply's one parameter.
pub const PARAMETER: &str = "synchronisation";

/// Why a reply carries no synchronisation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// A field the type must have, missing.
    #[error("{0} is not said")]
    Missing(&'static str),
    /// A field that is not of its type, or outside its range.
    #[error("{0} is not of its type")]
    Type(&'static str),
    /// A field the type does not have.
    #[error("{0:?} is no field of it")]
    Unknown(String),
    /// A word that is none of its field's.
    #[error("{word:?} is none of the words of {field}")]
    Word {
        /// The field.
        field: &'static str,
        /// The word.
        word: String,
    },
    /// A text or a list longer than the interface takes.
    #[error("{0} is longer than the interface takes")]
    Long(&'static str),
    /// A text with a control character in it.
    #[error("{0} holds a control character")]
    Control(&'static str),
    /// A reason where the clock is not unsettable, or none where it is.
    #[error("a reason is said with unsettable alone, and always with it")]
    Reason,
}

impl Synchronisation {
    /// The synchronisation as the interface's `Synchronisation`: a field
    /// that is none left out, every text and the sources held to their
    /// bounds.
    #[must_use]
    pub fn wire(&self) -> Value {
        let mut object = Map::new();
        object.insert("standing".to_owned(), self.standing.word().into());
        if let Standing::Unsettable { reason } = &self.standing {
            object.insert("reason".to_owned(), bounded(reason).into());
        }
        known(&mut object, "offset", self.offset);
        known(&mut object, "uncertainty", self.uncertainty);
        object.insert("quorum".to_owned(), self.quorum.into());
        object.insert("stratum".to_owned(), self.stratum.into());
        object.insert("reference".to_owned(), self.reference.into());
        known(&mut object, "rootDelay", self.root_delay);
        known(&mut object, "rootDispersion", self.root_dispersion);
        known(&mut object, "updated", self.updated);
        object.insert("leap".to_owned(), self.leap.word().into());
        if let Some(moment) = self.trusted {
            let mut trusted = Map::new();
            trusted.insert("realtime".to_owned(), moment.realtime.into());
            trusted.insert("boottime".to_owned(), moment.boottime.into());
            object.insert("trusted".to_owned(), Value::Object(trusted));
        }
        object.insert("jumped".to_owned(), self.jumped.into());
        object.insert(
            "sources".to_owned(),
            Value::Array(
                self.sources
                    .iter()
                    .take(SOURCES)
                    .map(Source::wire)
                    .collect(),
            ),
        );
        Value::Object(object)
    }

    /// The synchronisation `value` is.
    ///
    /// # Errors
    ///
    /// [`Malformed`], naming the first field that is not what the
    /// interface says.
    pub fn read(value: &Value) -> Result<Self, Malformed> {
        let object = fields(
            value,
            "synchronisation",
            &[
                "standing",
                "reason",
                "offset",
                "uncertainty",
                "quorum",
                "stratum",
                "reference",
                "rootDelay",
                "rootDispersion",
                "updated",
                "leap",
                "trusted",
                "jumped",
                "sources",
            ],
        )?;
        let reason = text(object, "reason")?;
        let standing = match (word(object, "standing")?, reason) {
            ("unset", None) => Standing::Unset,
            ("synchronised", None) => Standing::Synchronised,
            ("holdover", None) => Standing::Holdover,
            ("unsettable", Some(reason)) => Standing::Unsettable { reason },
            ("unset" | "synchronised" | "holdover" | "unsettable", _) => {
                return Err(Malformed::Reason);
            }
            (other, _) => {
                return Err(Malformed::Word {
                    field: "standing",
                    word: other.to_owned(),
                });
            }
        };
        let leap = word(object, "leap")?;
        let sources = match object.get("sources") {
            Some(Value::Array(sources)) if sources.len() > SOURCES => {
                return Err(Malformed::Long("sources"));
            }
            Some(Value::Array(sources)) => {
                sources.iter().map(Source::read).collect::<Result<_, _>>()?
            }
            Some(_) => return Err(Malformed::Type("sources")),
            None => return Err(Malformed::Missing("sources")),
        };
        Ok(Self {
            standing,
            offset: nanoseconds(object, "offset")?,
            uncertainty: nanoseconds(object, "uncertainty")?,
            quorum: number(object, "quorum")?,
            stratum: number(object, "stratum")?,
            reference: number(object, "reference")?,
            root_delay: length(object, "rootDelay")?,
            root_dispersion: length(object, "rootDispersion")?,
            updated: nanoseconds(object, "updated")?,
            leap: LeapSecond::EVERY
                .into_iter()
                .find(|known| known.word() == leap)
                .ok_or_else(|| Malformed::Word {
                    field: "leap",
                    word: leap.to_owned(),
                })?,
            trusted: moment(object, "trusted")?,
            jumped: match object.get("jumped") {
                Some(Value::Bool(jumped)) => *jumped,
                Some(_) => return Err(Malformed::Type("jumped")),
                None => return Err(Malformed::Missing("jumped")),
            },
            sources,
        })
    }

    /// The reply that carries it, the last to its call unless
    /// `continues`.
    #[must_use]
    pub fn reply(&self, continues: bool) -> Reply {
        let mut parameters = Map::new();
        parameters.insert(PARAMETER.to_owned(), self.wire());
        Reply {
            parameters,
            continues,
            error: None,
        }
    }

    /// The synchronisation a reply of `Status` or `Watch` carries, read
    /// from its `parameters`.
    ///
    /// # Errors
    ///
    /// [`Malformed`], where they carry none.
    pub fn replied(parameters: &Map<String, Value>) -> Result<Self, Malformed> {
        if let Some(unknown) = parameters.keys().find(|name| *name != PARAMETER) {
            return Err(Malformed::Unknown(unknown.clone()));
        }
        Self::read(
            parameters
                .get(PARAMETER)
                .ok_or(Malformed::Missing(PARAMETER))?,
        )
    }
}

impl Source {
    /// The source as the interface's `Source`.
    fn wire(&self) -> Value {
        let mut object = Map::new();
        object.insert("name".to_owned(), bounded(&self.name).into());
        if let Some(operator) = &self.operator {
            object.insert("operator".to_owned(), bounded(operator).into());
        }
        object.insert("state".to_owned(), self.state.word().into());
        known(&mut object, "offset", self.offset);
        known(&mut object, "uncertainty", self.uncertainty);
        if let Some(reason) = &self.reason {
            object.insert("reason".to_owned(), bounded(reason).into());
        }
        Value::Object(object)
    }

    /// The source `value` is.
    fn read(value: &Value) -> Result<Self, Malformed> {
        let object = fields(
            value,
            "a source",
            &[
                "name",
                "operator",
                "state",
                "offset",
                "uncertainty",
                "reason",
            ],
        )?;
        let state = word(object, "state")?;
        Ok(Self {
            name: text(object, "name")?.ok_or(Malformed::Missing("name"))?,
            operator: text(object, "operator")?,
            state: State::EVERY
                .into_iter()
                .find(|known| known.word() == state)
                .ok_or_else(|| Malformed::Word {
                    field: "state",
                    word: state.to_owned(),
                })?,
            offset: nanoseconds(object, "offset")?,
            uncertainty: nanoseconds(object, "uncertainty")?,
            reason: text(object, "reason")?,
        })
    }
}

/// `text` cut to [`TEXT`] bytes at a character's edge, each control
/// character in it a space.
fn bounded(text: &str) -> String {
    let mut end = text.len().min(TEXT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end]
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect()
}

/// `value` written into `object` as `name`, where it is known.
fn known(object: &mut Map<String, Value>, name: &str, value: Option<i64>) {
    if let Some(value) = value {
        object.insert(name.to_owned(), value.into());
    }
}

/// `value`'s fields, where it is an object of no field but `names`.
fn fields<'a>(
    value: &'a Value,
    what: &'static str,
    names: &[&str],
) -> Result<&'a Map<String, Value>, Malformed> {
    let Value::Object(object) = value else {
        return Err(Malformed::Type(what));
    };
    match object.keys().find(|name| !names.contains(&name.as_str())) {
        Some(unknown) => Err(Malformed::Unknown(unknown.clone())),
        None => Ok(object),
    }
}

/// The word field `name` holds.
fn word<'a>(object: &'a Map<String, Value>, name: &'static str) -> Result<&'a str, Malformed> {
    match object.get(name) {
        Some(Value::String(word)) => Ok(word),
        Some(_) => Err(Malformed::Type(name)),
        None => Err(Malformed::Missing(name)),
    }
}

/// The text field `name` holds, of [`TEXT`] bytes at most and no control
/// character; none where it is absent or null.
fn text(object: &Map<String, Value>, name: &'static str) -> Result<Option<String>, Malformed> {
    match object.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if text.len() > TEXT => Err(Malformed::Long(name)),
        Some(Value::String(text)) if text.chars().any(char::is_control) => {
            Err(Malformed::Control(name))
        }
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(Malformed::Type(name)),
    }
}

/// The nanoseconds field `name` holds; none where it is absent or null.
fn nanoseconds(object: &Map<String, Value>, name: &'static str) -> Result<Option<i64>, Malformed> {
    match object.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value.as_i64().map(Some).ok_or(Malformed::Type(name)),
    }
}

/// The length of time field `name` holds, in nanoseconds, none where it is
/// absent or null: a root delay or dispersion, which RFC 5905 section 7.3
/// says in an unsigned format -- a round trip and a bound, neither ever
/// negative.
///
/// # Errors
///
/// [`Malformed::Type`] for a negative one, outside its range, as for one
/// of another type.
fn length(object: &Map<String, Value>, name: &'static str) -> Result<Option<i64>, Malformed> {
    match nanoseconds(object, name)? {
        Some(negative) if negative < 0 => Err(Malformed::Type(name)),
        length => Ok(length),
    }
}

/// The moment field `name` holds, both its clocks' nanoseconds said;
/// none where it is absent or null.
fn moment(
    object: &Map<String, Value>,
    name: &'static str,
) -> Result<Option<BootMoment>, Malformed> {
    match object.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let moment = fields(value, name, &["realtime", "boottime"])?;
            let clock =
                |clock: &'static str| nanoseconds(moment, clock)?.ok_or(Malformed::Missing(clock));
            Ok(Some(BootMoment {
                realtime: clock("realtime")?,
                boottime: clock("boottime")?,
            }))
        }
    }
}

/// The whole number field `name` holds, within `T`'s range.
fn number<T: TryFrom<u64>>(
    object: &Map<String, Value>,
    name: &'static str,
) -> Result<T, Malformed> {
    let value = object.get(name).ok_or(Malformed::Missing(name))?;
    value
        .as_u64()
        .and_then(|value| T::try_from(value).ok())
        .ok_or(Malformed::Type(name))
}

#[cfg(test)]
mod tests {
    use atomos_json::{Map, Value, json};
    use proptest::prelude::{Just, Strategy, any, prop, prop_assert_eq, prop_oneof, proptest};

    use super::{LONGEST, Malformed, SOURCES, TEXT};
    use crate::tests::synchronised;
    use crate::{BootMoment, LeapSecond, Source, Standing, State, Synchronisation};

    #[test]
    fn a_synchronisation_reads_back_as_itself_from_its_reply() {
        let said = synchronised();
        let reply = said.reply(true);
        assert!(reply.continues);
        assert_eq!(Synchronisation::replied(&reply.parameters), Ok(said));
        let unsettable = Synchronisation {
            standing: Standing::Unsettable {
                reason: "no server to ask".to_owned(),
            },
            ..Synchronisation::default()
        };
        let reply = unsettable.reply(false);
        assert!(!reply.continues);
        assert_eq!(
            reply.parameters["synchronisation"]["reason"],
            "no server to ask"
        );
        assert_eq!(Synchronisation::replied(&reply.parameters), Ok(unsettable));
    }

    #[test]
    fn a_field_that_is_none_is_left_out_and_read_as_none_or_null() {
        let wire = Synchronisation::default().wire();
        assert_eq!(
            wire,
            json!({
                "standing": "unset",
                "quorum": 0,
                "stratum": 16,
                "reference": 0,
                "leap": "none",
                "jumped": false,
                "sources": [],
            })
        );
        let mut nulled = wire;
        for name in [
            "offset",
            "uncertainty",
            "rootDelay",
            "rootDispersion",
            "updated",
            "reason",
            "trusted",
        ] {
            nulled[name] = Value::Null;
        }
        assert_eq!(
            Synchronisation::read(&nulled),
            Ok(Synchronisation::default())
        );
    }

    /// `change` made to a synchronised clock's wire, read.
    fn changed(change: impl FnOnce(&mut Value)) -> Result<Synchronisation, Malformed> {
        let mut wire = synchronised().wire();
        change(&mut wire);
        Synchronisation::read(&wire)
    }

    /// A change made to a synchronisation's wire form.
    type Change = Box<dyn FnOnce(&mut Value)>;

    #[test]
    fn a_source_that_is_none_is_refused_naming_its_field() {
        let cases: [(Change, Malformed); 6] = [
            (
                Box::new(|wire: &mut Value| wire["sources"][0] = json!("a")),
                Malformed::Type("a source"),
            ),
            (
                Box::new(|wire: &mut Value| wire["sources"][0]["state"] = json!("lost")),
                Malformed::Word {
                    field: "state",
                    word: "lost".to_owned(),
                },
            ),
            (
                Box::new(|wire: &mut Value| wire["sources"][0]["name"] = Value::Null),
                Malformed::Missing("name"),
            ),
            (
                Box::new(|wire: &mut Value| wire["sources"][0]["weight"] = json!(1)),
                Malformed::Unknown("weight".to_owned()),
            ),
            (
                Box::new(|wire: &mut Value| {
                    wire["sources"][0]["name"] = json!("n".repeat(TEXT + 1));
                }),
                Malformed::Long("name"),
            ),
            (
                Box::new(|wire: &mut Value| {
                    wire["sources"] = Value::Array(vec![json!({}); SOURCES + 1]);
                }),
                Malformed::Long("sources"),
            ),
        ];
        for (change, refused) in cases {
            assert_eq!(changed(change), Err(refused.clone()), "{refused}");
        }
    }

    #[test]
    fn what_is_no_synchronisation_is_refused_naming_its_field() {
        assert_eq!(
            Synchronisation::read(&json!([])),
            Err(Malformed::Type("synchronisation"))
        );
        for (change, refused) in [
            (
                Box::new(|wire: &mut Value| wire["extra"] = json!(1)) as Change,
                Malformed::Unknown("extra".to_owned()),
            ),
            (
                Box::new(|wire: &mut Value| drop(wire.as_object_mut().map(|o| o.remove("quorum")))),
                Malformed::Missing("quorum"),
            ),
            (
                Box::new(|wire: &mut Value| {
                    drop(wire.as_object_mut().map(|o| o.remove("standing")));
                }),
                Malformed::Missing("standing"),
            ),
            (
                Box::new(|wire: &mut Value| {
                    drop(wire.as_object_mut().map(|o| o.remove("sources")));
                }),
                Malformed::Missing("sources"),
            ),
            (
                Box::new(|wire: &mut Value| wire["standing"] = json!(1)),
                Malformed::Type("standing"),
            ),
            (
                Box::new(|wire: &mut Value| wire["standing"] = json!("set")),
                Malformed::Word {
                    field: "standing",
                    word: "set".to_owned(),
                },
            ),
            (
                Box::new(|wire: &mut Value| wire["leap"] = json!("both")),
                Malformed::Word {
                    field: "leap",
                    word: "both".to_owned(),
                },
            ),
            (
                Box::new(|wire: &mut Value| wire["stratum"] = json!(256)),
                Malformed::Type("stratum"),
            ),
            (
                Box::new(|wire: &mut Value| wire["quorum"] = json!(-1)),
                Malformed::Type("quorum"),
            ),
            (
                Box::new(|wire: &mut Value| wire["offset"] = json!(1.5)),
                Malformed::Type("offset"),
            ),
            (
                Box::new(|wire: &mut Value| wire["reason"] = json!("why")),
                Malformed::Reason,
            ),
            (
                Box::new(|wire: &mut Value| wire["standing"] = json!("unsettable")),
                Malformed::Reason,
            ),
            (
                Box::new(|wire: &mut Value| wire["reason"] = json!(7)),
                Malformed::Type("reason"),
            ),
            (
                Box::new(|wire: &mut Value| wire["sources"] = json!({})),
                Malformed::Type("sources"),
            ),
            (
                Box::new(|wire: &mut Value| {
                    drop(wire.as_object_mut().map(|o| o.remove("jumped")));
                }),
                Malformed::Missing("jumped"),
            ),
            (
                Box::new(|wire: &mut Value| wire["jumped"] = json!("yes")),
                Malformed::Type("jumped"),
            ),
        ] {
            assert_eq!(changed(change), Err(refused.clone()), "{refused}");
        }
    }

    /// Verifies: REQ-TIME-257. Technique: boundary. Oracle: specification.
    ///
    /// A root delay and a root dispersion are lengths, never negative (RFC
    /// 5905 section 7.3's unsigned short format): each read at nought and
    /// at one nanosecond, and refused a nanosecond below nought, naming
    /// its field -- the other kept as it was.
    #[test]
    fn a_root_delay_or_dispersion_is_read_from_nought_and_refused_below_it() {
        for field in ["rootDelay", "rootDispersion"] {
            for (nanoseconds, taken) in [(-1_i64, false), (0, true), (1, true)] {
                let read = changed(|wire| wire[field] = json!(nanoseconds));
                if taken {
                    let read = read.expect("read");
                    let said = if field == "rootDelay" {
                        read.root_delay
                    } else {
                        read.root_dispersion
                    };
                    assert_eq!(said, Some(nanoseconds), "{field} {nanoseconds}");
                } else {
                    assert_eq!(read, Err(Malformed::Type(field)), "{field} {nanoseconds}");
                }
            }
        }
    }

    #[test]
    fn what_is_no_trusted_time_is_refused_naming_its_field() {
        for (change, refused) in [
            (
                Box::new(|wire: &mut Value| wire["trusted"] = json!(12)) as Change,
                Malformed::Type("trusted"),
            ),
            (
                Box::new(|wire: &mut Value| wire["trusted"] = json!({"realtime": 1})),
                Malformed::Missing("boottime"),
            ),
            (
                Box::new(|wire: &mut Value| {
                    wire["trusted"] = json!({"realtime": 1, "boottime": 2.5});
                }),
                Malformed::Type("boottime"),
            ),
            (
                Box::new(|wire: &mut Value| {
                    wire["trusted"] = json!({"realtime": 1, "boottime": 2, "zone": 0});
                }),
                Malformed::Unknown("zone".to_owned()),
            ),
        ] {
            assert_eq!(changed(change), Err(refused.clone()), "{refused}");
        }
    }

    #[test]
    fn a_reply_without_its_synchronisation_or_with_more_is_refused() {
        let mut parameters = Map::new();
        assert_eq!(
            Synchronisation::replied(&parameters),
            Err(Malformed::Missing("synchronisation"))
        );
        parameters.insert("other".to_owned(), json!(1));
        assert_eq!(
            Synchronisation::replied(&parameters),
            Err(Malformed::Unknown("other".to_owned()))
        );
    }

    #[test]
    fn the_writer_holds_to_the_bounds_its_reader_takes() {
        // A reason longer than the bound, its last character astride it,
        // and more sources than a synchronisation names.
        let reason = format!("{}\u{e9}", "r".repeat(TEXT - 1));
        let said = Synchronisation {
            standing: Standing::Unsettable {
                reason: reason.clone(),
            },
            sources: vec![
                Source {
                    name: "s".repeat(TEXT * 2),
                    operator: None,
                    state: State::Unreached,
                    offset: None,
                    uncertainty: None,
                    reason: Some(reason),
                };
                SOURCES + 3
            ],
            ..Synchronisation::default()
        };
        let read = Synchronisation::read(&said.wire()).expect("read back");
        let Standing::Unsettable { reason } = &read.standing else {
            panic!("{read:?}");
        };
        assert_eq!(reason, &"r".repeat(TEXT - 1));
        assert_eq!(read.sources.len(), SOURCES);
        assert_eq!(read.sources[0].name.len(), TEXT);
        let longest = said.reply(true).json().len();
        assert!(longest < LONGEST, "{longest}");
    }

    /// Requirement: no reply a server writes is one its client refuses
    /// (the module's bounds). Technique: boundary value -- every text at
    /// its bound of characters JSON writes twice as long, and of control
    /// characters, which it writes six times as long; as many sources as
    /// a synchronisation names. Oracle: the reader, and [`LONGEST`].
    #[test]
    fn the_longest_reply_the_writer_can_write_is_read_and_control_characters_are_spaces() {
        let source = |text: &str| Source {
            name: text.to_owned(),
            operator: Some(text.to_owned()),
            state: State::Outvoted,
            offset: Some(i64::MIN),
            uncertainty: Some(i64::MAX),
            reason: Some(text.to_owned()),
        };
        for text in ["\"".repeat(TEXT), "\\".repeat(TEXT), "\u{1}".repeat(TEXT)] {
            let said = Synchronisation {
                standing: Standing::Unsettable {
                    reason: text.clone(),
                },
                sources: vec![source(&text); SOURCES],
                trusted: Some(BootMoment {
                    realtime: i64::MIN,
                    boottime: i64::MIN,
                }),
                jumped: true,
                ..Synchronisation::default()
            };
            let written = said.reply(true).json();
            assert!(written.len() <= LONGEST, "{}", written.len());
            let read = Synchronisation::read(&said.wire()).expect("read back");
            assert_eq!(read.sources.len(), SOURCES);
            if text.starts_with('\u{1}') {
                assert_eq!(read.sources[0].name, " ".repeat(TEXT));
            } else {
                assert_eq!(read, said);
            }
        }
        let mut wire = Synchronisation::default().wire();
        wire["sources"] = json!([{"name": "a\nb", "state": "unreached"}]);
        assert_eq!(
            Synchronisation::read(&wire),
            Err(Malformed::Control("name"))
        );
    }

    /// Any synchronisation within the interface's bounds.
    fn any_synchronisation() -> impl Strategy<Value = Synchronisation> {
        let standing = prop_oneof![
            Just(Standing::Unset),
            Just(Standing::Synchronised),
            Just(Standing::Holdover),
            "\\PC{1,40}".prop_map(|reason| Standing::Unsettable { reason }),
        ];
        let source = (
            "\\PC{1,40}",
            prop::option::of("\\PC{0,20}"),
            prop::sample::select(State::EVERY.to_vec()),
            prop::option::of(any::<i64>()),
            prop::option::of(any::<i64>()),
            prop::option::of("\\PC{0,40}"),
        )
            .prop_map(
                |(name, operator, state, offset, uncertainty, reason)| Source {
                    name,
                    operator,
                    state,
                    offset,
                    uncertainty,
                    reason,
                },
            );
        (
            standing,
            prop::option::of(any::<i64>()),
            prop::option::of(any::<i64>()),
            any::<u16>(),
            any::<u8>(),
            any::<u32>(),
            // A root delay and dispersion are lengths, never negative.
            (
                prop::option::of(0..=i64::MAX),
                prop::option::of(0..=i64::MAX),
                prop::option::of(any::<i64>()),
            ),
            (
                prop::sample::select(LeapSecond::EVERY.to_vec()),
                prop::option::of((any::<i64>(), any::<i64>())),
                any::<bool>(),
            ),
            prop::collection::vec(source, 0..4),
        )
            .prop_map(
                |(
                    standing,
                    offset,
                    uncertainty,
                    quorum,
                    stratum,
                    reference,
                    root,
                    (leap, trusted, jumped),
                    sources,
                )| {
                    Synchronisation {
                        standing,
                        offset,
                        uncertainty,
                        quorum: usize::from(quorum),
                        stratum,
                        reference,
                        root_delay: root.0,
                        root_dispersion: root.1,
                        updated: root.2,
                        leap,
                        trusted: trusted
                            .map(|(realtime, boottime)| BootMoment { realtime, boottime }),
                        jumped,
                        sources,
                    }
                },
            )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn any_synchronisation_within_the_bounds_reads_back_as_itself(said in any_synchronisation()) {
            let reply = said.reply(false);
            prop_assert_eq!(Synchronisation::replied(&reply.parameters), Ok(said));
        }

        #[test]
        fn any_json_is_read_or_refused_and_a_read_one_writes_back(text in "\\PC{0,200}") {
            if let Ok(value) = atomos_json::from_str::<Value>(&text)
                && let Ok(read) = Synchronisation::read(&value)
            {
                prop_assert_eq!(Synchronisation::read(&read.wire()), Ok(read));
            }
        }
    }
}

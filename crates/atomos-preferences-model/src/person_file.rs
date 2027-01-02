// SPDX-License-Identifier: Apache-2.0

//! The person's file of a program, `$XDG_CONFIG_HOME/<identifier>/preferences`
//! (decision 0398): one CBOR map of each setting's name to the
//! value the person set, in RFC 8949 section 4.2.1's deterministic form,
//! so that equal values give equal bytes. An entry the program does not
//! understand -- a name it has no person's setting of, a value of another
//! type or outside the bounds, as an older or a newer version of the
//! program wrote it -- is left out of use, named among the dropped, and
//! kept for the next write unchanged (the coordinator's condition (a) of
//! 2026-12-26); only a file that is no map is refused whole.
//!
//! ```
//! use atomos_gettext::Message;
//! use atomos_preferences_model::{
//!     Admission, Applies, Constant, DecidedBy, Definition, Evidence, Kind, Person, Serves,
//!     Travels, Value, Values, Way, person_file,
//! };
//!
//! static DEFINITIONS: [Definition; 1] = [Definition {
//!     name: "dark",
//!     kind: Kind::Boolean,
//!     summary: Message::new("Dark appearance"),
//!     decided_by: DecidedBy::Person(Person {
//!         initial: Constant::Boolean(false),
//!         source: Evidence::gnome("50"),
//!         travels: Travels::Yes,
//!         serves: Serves::Way(Way::Work),
//!         admitted_by: Admission::Record("0410"),
//!         private: false,
//!         executes: false,
//!         command_only: None,
//!         offer: None,
//!     }),
//!     applies: Applies::Live,
//! }];
//!
//! let mut values = Values::new(&DEFINITIONS);
//! values.insert("dark", Value::Boolean(true))?;
//! let bytes = person_file::write(&values, &person_file::Kept::default())?;
//! assert_eq!(bytes, b"\xa1\x64dark\xf5");
//! let read = person_file::read(&bytes, &DEFINITIONS)?;
//! assert_eq!(read.values, values);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use atomos_cbor::{Admission, Form, Map};

use crate::checked::Values;
use crate::definition::{DecidedBy, Definition};
use crate::encoding;
use crate::value::Refusal;

/// The most bytes the file may take (decision 0398).
pub const FILE_BOUND: usize = 1024 * 1024;

/// What the reader admits: the file's bound, no tag, floats, any form --
/// the file is written deterministically, and read whatever wrote it.
const ADMISSION: Admission<'static> = Admission {
    depth: 16,
    length: FILE_BOUND,
    tags: &[],
    floats: true,
    form: None,
};

/// The file read.
#[derive(Debug, Clone, PartialEq)]
pub struct Read {
    /// The values the program understands.
    pub values: Values,
    /// The entries it does not, kept for the next write.
    pub kept: Kept,
    /// What was left out of use, and why.
    pub dropped: Vec<Dropped>,
}

/// The entries of a file a program does not understand, kept as they were
/// read so that the next write keeps them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Kept(Vec<(atomos_cbor::Value, atomos_cbor::Value)>);

impl Kept {
    /// How many entries are kept.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether none is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The entry named `name` taken away, where one is kept: a value the
    /// person sets anew replaces the one not understood.
    pub fn remove(&mut self, name: &str) {
        let key = atomos_cbor::Value::Text(name.to_owned());
        self.0.retain(|(kept, _)| *kept != key);
    }
}

/// An entry left out of use: its name, as text where it is one, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dropped {
    /// The entry's name, or none where its key is no text.
    pub name: Option<String>,
    /// Why it was left out of use.
    pub why: Why,
}

atomos_error::error! {
    /// Why an entry was left out of use.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Why {
        /// Its key is no text.
        #[error("its key is no name")]
        NoName,
        /// The program has no setting of that name: a newer version's, or one
        /// taken away.
        #[error("the program has no setting of that name")]
        Unknown,
        /// The setting is no person's: the file holds no other.
        #[error("the setting is no person's")]
        NotThePersons,
        /// Its value is no value of the setting's kind.
        #[error(transparent)]
        Value(Refusal),
    }
}

atomos_error::error! {
    /// Why a file is refused whole: it is no CBOR map.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Malformed {
        /// It is no well-formed CBOR within the bounds.
        #[error("the file is no CBOR within the bounds")]
        Cbor(#[from] atomos_cbor::Error),
        /// It is CBOR, but no map.
        #[error("the file is no map")]
        NoMap,
    }
}

/// The file `bytes` held, read against `definitions`.
///
/// # Errors
///
/// [`Malformed`] where the bytes are no CBOR map within the file's bound.
pub fn read(bytes: &[u8], definitions: &'static [Definition]) -> Result<Read, Malformed> {
    let decoded = atomos_cbor::read(bytes, &ADMISSION)?;
    let atomos_cbor::Value::Map(map) = decoded.value else {
        return Err(Malformed::NoMap);
    };
    let mut read = Read {
        values: Values::new(definitions),
        kept: Kept::default(),
        dropped: Vec::new(),
    };
    for (key, value) in &map {
        match understood(key, value, definitions) {
            Ok((definition, value)) => read.values.insert_checked(definition, value),
            Err(dropped) => {
                read.dropped.push(dropped);
                read.kept.0.push((key.clone(), value.clone()));
            }
        }
    }
    Ok(read)
}

/// The setting and value of an entry, where the program understands it.
fn understood(
    key: &atomos_cbor::Value,
    value: &atomos_cbor::Value,
    definitions: &'static [Definition],
) -> Result<(&'static Definition, crate::value::Value), Dropped> {
    let Some(name) = key.as_text() else {
        return Err(Dropped {
            name: None,
            why: Why::NoName,
        });
    };
    let dropped = |why| Dropped {
        name: Some(name.to_owned()),
        why,
    };
    let definition = definitions
        .iter()
        .find(|definition| definition.name == name)
        .ok_or_else(|| dropped(Why::Unknown))?;
    if !matches!(definition.decided_by, DecidedBy::Person(_)) {
        return Err(dropped(Why::NotThePersons));
    }
    encoding::read(&definition.kind, value)
        .map(|value| (definition, value))
        .map_err(|refusal| dropped(Why::Value(refusal)))
}

atomos_error::error! {
    /// Why a file is not written.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unwritten {
        /// It would pass the file's bound.
        #[error("the preferences would take {0} bytes, more than the file's 1 MiB")]
        TooLarge(usize),
        /// The codec refused it: no value of a setting holds a tag, so it never
        /// does.
        #[error("the preferences could not be written as CBOR")]
        Cbor(#[from] atomos_cbor::Error),
    }
}

/// The file of `values` and the entries `kept`, in the deterministic form.
///
/// # Errors
///
/// [`Unwritten::TooLarge`] where it would pass [`FILE_BOUND`].
pub fn write(values: &Values, kept: &Kept) -> Result<Vec<u8>, Unwritten> {
    let mut map = Map::new();
    for (key, value) in &kept.0 {
        map.insert(key.clone(), value.clone());
    }
    for (definition, value) in values.iter() {
        map.insert(
            atomos_cbor::Value::Text(definition.name.to_owned()),
            encoding::written(value, &definition.kind),
        );
    }
    let bytes = atomos_cbor::write(&atomos_cbor::Value::Map(map), Form::Deterministic)?;
    if bytes.len() > FILE_BOUND {
        return Err(Unwritten::TooLarge(bytes.len()));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{Strategy, any, proptest};
    use proptest::sample::select;
    use proptest::{collection, option};

    use super::{Dropped, FILE_BOUND, Kept, Malformed, Unwritten, Why, read, write};
    use crate::tests::{DEFINITIONS, definition};
    use crate::{DecidedBy, Definition, Kind, ObjectName, Refusal, Value, Values};

    /// A value of `kind` drawn within its bounds.
    pub(crate) fn drawn(kind: &'static Kind) -> proptest::strategy::BoxedStrategy<Value> {
        match *kind {
            Kind::Boolean => any::<bool>().prop_map(Value::Boolean).boxed(),
            Kind::Integer { minimum, maximum } => {
                (minimum..=maximum).prop_map(Value::Integer).boxed()
            }
            Kind::Unsigned { minimum, maximum } => {
                (minimum..=maximum).prop_map(Value::Unsigned).boxed()
            }
            Kind::Float { minimum, maximum } => atomos_testkit::floats::within(minimum..=maximum)
                .prop_map(Value::Float)
                .boxed(),
            Kind::Text { length } => collection::vec(select(&b" az~"[..]), 0..=length.min(24))
                .prop_map(|bytes| Value::Text(bytes.into_iter().map(char::from).collect()))
                .boxed(),
            Kind::Choice { choices } => select(choices)
                .prop_map(|word| Value::Choice(word.to_owned()))
                .boxed(),
            Kind::TextList { items, length } => collection::vec(
                collection::vec(select(&b"ab"[..]), 0..=length.min(8))
                    .prop_map(|bytes| bytes.into_iter().map(char::from).collect::<String>()),
                0..=items,
            )
            .prop_map(Value::TextList)
            .boxed(),
            Kind::Record { fields } => fields
                .iter()
                .map(|field| drawn(field.kind))
                .collect::<Vec<_>>()
                .prop_map(Value::Record)
                .boxed(),
            Kind::Picture => option::of(any::<[u8; 32]>())
                .prop_map(|digest| Value::Picture(digest.as_ref().map(ObjectName::of_digest)))
                .boxed(),
        }
    }

    /// The fixture's person's settings.
    fn persons() -> impl Iterator<Item = &'static Definition> {
        DEFINITIONS
            .iter()
            .filter(|definition| matches!(definition.decided_by, DecidedBy::Person(_)))
    }

    /// Values drawn for some of the fixture's person's settings, in a
    /// drawn order of insertion.
    fn drawn_values() -> impl Strategy<Value = Vec<(&'static str, Value)>> {
        persons()
            .map(|definition| {
                option::of(drawn(&definition.kind))
                    .prop_map(move |value| value.map(|value| (definition.name, value)))
            })
            .collect::<Vec<_>>()
            .prop_map(|drawn| drawn.into_iter().flatten().collect::<Vec<_>>())
            .prop_shuffle()
    }

    /// The values `drawn`, inserted in their order.
    fn inserted(drawn: &[(&'static str, Value)]) -> Values {
        let mut values = Values::new(&DEFINITIONS);
        for (name, value) in drawn {
            values
                .insert(name, value.clone())
                .unwrap_or_else(|refused| panic!("{name}: {}", atomos_error::said(&refused)));
        }
        values
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Values written read back as themselves, and equal values give
        /// equal bytes whatever the order they were set in.
        ///
        /// Verifies: REQ-PREFERENCES-4. Technique: property, round trip over random values and orders. Oracle: inverse, equivalence.
        #[test]
        fn values_read_back_as_themselves_and_equal_values_give_equal_bytes(
            drawn in drawn_values(),
        ) {
            let values = inserted(&drawn);
            let bytes = write(&values, &Kept::default())
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let read = read(&bytes, &DEFINITIONS)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(&read.values, &values);
            assert_eq!(read.dropped, []);
            let mut reversed = drawn.clone();
            reversed.reverse();
            assert_eq!(write(&inserted(&reversed), &Kept::default()).ok(), Some(bytes));
        }

        /// Any bytes are read or refused, never a panic.
        ///
        /// Verifies: REQ-PREFERENCES-5. Technique: property over random bytes. Oracle: totality.
        #[test]
        fn any_bytes_are_read_or_refused(bytes in collection::vec(any::<u8>(), 0..64)) {
            if let Ok(read) = read(&bytes, &DEFINITIONS) {
                assert_eq!(read.dropped.len(), read.kept.len());
            }
        }
    }

    /// Each type's file, held to its golden: one setting set alone.
    ///
    /// Verifies: REQ-PREFERENCES-4. Technique: golden, one file for each type. Oracle: the approved golden copy, `tests/golden/person-file/<setting>.hex`, each file written as hexadecimal.
    #[test]
    fn each_type_s_file_is_its_golden() {
        let cases = [
            ("dark", Value::Boolean(true)),
            ("offset", Value::Integer(-10)),
            ("repeat_delay", Value::Unsigned(1500)),
            ("text_scale", Value::Float(1.25)),
            ("greeting", Value::Text("Gr\u{fc}\u{df} dich".into())),
            ("accent", Value::Choice("teal".into())),
            (
                "recent",
                Value::TextList(vec!["a.txt".into(), "b.txt".into()]),
            ),
            (
                "window",
                Value::Record(vec![Value::Unsigned(1280), Value::Unsigned(720)]),
            ),
            (
                "background",
                Value::Picture(Some(ObjectName::of_digest(&[0x5a; 32]))),
            ),
            ("layout", Value::Text("de".into())),
        ];
        for (name, value) in cases {
            let mut values = Values::new(&DEFINITIONS);
            values
                .insert(name, value)
                .unwrap_or_else(|refused| panic!("{name}: {}", atomos_error::said(&refused)));
            let bytes = write(&values, &Kept::default())
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            atomos_testkit::golden::held(
                concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/person-file/").to_owned()
                    + name
                    + ".hex",
                atomos_hexadecimal::encode(&bytes) + "\n",
            );
            assert_eq!(
                read(&bytes, &DEFINITIONS).map(|read| read.values).ok(),
                Some(values)
            );
        }
    }

    /// A file laid out by hand from RFC 8949 reads as its values, and is
    /// what the writer writes: `{"dark": true, "offset": -2}` (section 3,
    /// major types 0, 1, 3, 5 and 7; section 4.2.1's key order).
    ///
    /// Verifies: REQ-PREFERENCES-4. Technique: specification example. Oracle: RFC 8949 sections 3 and 4.2.1.
    #[test]
    fn a_file_laid_out_by_hand_from_rfc_8949_reads_and_is_written_alike() {
        let by_hand = b"\xa2\x64dark\xf5\x66offset\x21";
        let read = read(by_hand, &DEFINITIONS)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(read.values.get("dark"), Some(&Value::Boolean(true)));
        assert_eq!(read.values.get("offset"), Some(&Value::Integer(-2)));
        assert_eq!(
            write(&read.values, &read.kept).ok().as_deref(),
            Some(&by_hand[..])
        );
    }

    /// What a newer or an older program wrote is left out of use, named,
    /// and written again unchanged; what is understood is read.
    ///
    /// Verifies: REQ-PREFERENCES-5. Technique: partition, a file of every kind of entry not understood. Oracle: specification.
    #[test]
    fn what_another_version_wrote_is_kept_and_named_never_lost() {
        // {"dark": true, "newer": 1, "offset": "two", "repeat_delay": 5,
        //  "channel": "testing", 7: 0}
        let by_hand = b"\xa6\x07\x00\x64dark\xf5\x65newer\x01\x66offset\x63two\
            \x67channel\x67testing\x6crepeat_delay\x05";
        let read = read(by_hand, &DEFINITIONS)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(read.values.iter().count(), 1);
        let named = |name: &str, why| Dropped {
            name: Some(name.to_owned()),
            why,
        };
        assert_eq!(
            read.dropped,
            [
                Dropped {
                    name: None,
                    why: Why::NoName
                },
                named("channel", Why::NotThePersons),
                named("newer", Why::Unknown),
                named("offset", Why::Value(Refusal::Type)),
                named("repeat_delay", Why::Value(Refusal::Range)),
            ]
        );
        assert_eq!(read.kept.len(), 5);
        assert_eq!(
            write(&read.values, &read.kept).ok().as_deref(),
            Some(&by_hand[..])
        );
        let mut kept = read.kept.clone();
        kept.remove("offset");
        assert_eq!(kept.len(), 4);
        assert!(!kept.is_empty());
    }

    /// A file that is no map, or no CBOR within the bound, is refused whole.
    ///
    /// Verifies: REQ-PREFERENCES-5, REQ-PREFERENCES-12. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_file_that_is_no_map_is_refused_whole() {
        assert_eq!(read(b"\x80", &DEFINITIONS), Err(Malformed::NoMap));
        assert!(matches!(
            read(b"\xa1", &DEFINITIONS),
            Err(Malformed::Cbor(_))
        ));
        assert!(matches!(read(b"", &DEFINITIONS), Err(Malformed::Cbor(_))));
        let mut too_long = vec![0xa0];
        too_long.resize(FILE_BOUND + 1, 0);
        assert!(matches!(
            read(&too_long, &DEFINITIONS),
            Err(Malformed::Cbor(_))
        ));
    }

    /// A file that would pass 1 MiB is not written.
    ///
    /// Verifies: REQ-PREFERENCES-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_file_over_its_bound_is_not_written() {
        // 4,096 texts of 64 KiB are 256 MiB: the kept entry is the way to
        // pass the bound with a value no setting takes.
        let mut kept = Kept::default();
        kept.0.push((
            atomos_cbor::Value::Text("newer".into()),
            atomos_cbor::Value::Bytes(vec![0; FILE_BOUND]),
        ));
        let values = Values::new(&DEFINITIONS);
        assert!(
            matches!(write(&values, &kept), Err(Unwritten::TooLarge(length)) if length > FILE_BOUND)
        );
        assert_eq!(definition("dark").name, "dark");
    }

    /// A list holding a value that is no text and a record of other fields
    /// are left out of use with their reasons and kept.
    ///
    /// Verifies: REQ-PREFERENCES-5. Technique: partition. Oracle: RFC 8949 section 3, by hand.
    #[test]
    fn a_list_or_a_record_of_another_form_is_left_out_and_kept() {
        // {"recent": ["a", 1], "window": {"depth": 1, "width": 1}}
        let other_fields = b"\xa2\x66recent\x82\x61a\x01\x66window\xa2\x65depth\x01\x65width\x01";
        // {"window": {"width": 1}}
        let one_field = b"\xa1\x66window\xa1\x65width\x01";
        let dropped = |name: &str, refusal| Dropped {
            name: Some(name.to_owned()),
            why: Why::Value(refusal),
        };
        for (bytes, expected) in [
            (
                &other_fields[..],
                vec![
                    dropped("recent", Refusal::Type),
                    dropped("window", Refusal::Fields),
                ],
            ),
            (&one_field[..], vec![dropped("window", Refusal::Fields)]),
        ] {
            let read = read(bytes, &DEFINITIONS)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(read.dropped, expected);
            assert_eq!(read.kept.len(), expected.len());
            assert!(read.values.is_empty());
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A draft's index: the parts of its version, each by its label and its
//! number, in its app's order. The store writes it last, over the one
//! before, so a reader meets one version whole: the parts an index names
//! are on the disk before it is.
//!
//! It also says the highest number the draft has given a part, so that no
//! number is given twice in a draft's life -- not even one whose part has
//! gone since -- and a number a caller still holds never comes to mean
//! another part.
//!
//! It is written in CBOR, the one encoding of an app's own small files
//! (decision 0322), in its deterministic form (RFC 8949 section 4.2.1): a
//! map of two keys, `given`, the highest number given as an unsigned
//! integer (0 where none was), and `parts`, an array of pairs, each the
//! label as text and the number as an unsigned integer. In CBOR's
//! diagnostic notation, the Document Scanner's draft of two pages, whose
//! third page was removed:
//!
//! ```text
//! {"given": 4, "parts": [["record", 4], ["page", 1], ["page", 2]]}
//! ```
//!
//! The file lies in the person's home, where any program of hers may
//! write, so [`read`] admits only that: [`LONGEST_INDEX`] bytes, three
//! levels, no tag, no float, the deterministic form, at most [`MOST_PARTS`]
//! parts, every label a label, no number twice and none above the highest
//! given.

use atomos_cbor::{Admission, Form, Map, Value};

use crate::names::{LONGEST_LABEL, Label, Part};

/// The most parts a draft holds: a thousand pages of a scanned document
/// and their record, and room beside them.
pub const MOST_PARTS: usize = 1024;

/// The key the parts are written under.
const PARTS: &str = "parts";

/// The key the highest number given is written under.
const GIVEN: &str = "given";

/// The most bytes a part's pair takes: the pair's head, the label's head
/// and its longest text, and the number's head and its eight bytes.
const LONGEST_PAIR: usize = 1 + 2 + LONGEST_LABEL + 9;

/// The longest index read, in bytes: the map's head, its keys, the
/// highest number's nine bytes, the array's head, and [`MOST_PARTS`] of the
/// longest pairs -- so every index the store writes is one [`read`] takes.
pub const LONGEST_INDEX: usize =
    1 + 1 + GIVEN.len() + 9 + 1 + PARTS.len() + 3 + MOST_PARTS * LONGEST_PAIR;

/// What [`read`] admits.
const ADMISSION: Admission<'static> = Admission {
    depth: 3,
    length: LONGEST_INDEX,
    tags: &[],
    floats: false,
    form: Some(Form::Deterministic),
};

atomos_error::error! {
    /// Why bytes are no index.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// They are no CBOR the index admits.
        #[error("the index is not CBOR of its form")]
        Cbor(#[from] atomos_cbor::Error),
        /// The item is not the index's shape: a map of `given`, a number, and
        /// `parts` alone, each part a pair of a text and a number.
        #[error("the index is not a map of the highest number given and its parts")]
        Shape,
        /// It names more parts than a draft holds.
        #[error("the index names {count} parts, more than the {MOST_PARTS} a draft holds")]
        TooManyParts {
            /// How many it names.
            count: usize,
        },
        /// A label is no label.
        #[error("a part's label is refused")]
        Label(#[source] crate::names::Unnamed),
        /// A number is no part's.
        #[error("a part's number {number} is no part's")]
        Number {
            /// The number.
            number: i128,
        },
        /// It names a part twice.
        #[error("the index names part {part} twice")]
        PartTwice {
            /// The part.
            part: Part,
        },
        /// It names a part above the highest number it says was given.
        #[error("the index names part {part}, above the highest number {given} it gave")]
        Beyond {
            /// The part.
            part: Part,
            /// The highest number given.
            given: u64,
        },
    }
}

/// A draft's index: its parts in its app's order, and the highest number
/// its draft gave.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Index {
    /// The parts.
    parts: Vec<(Label, Part)>,
    /// The highest number given, 0 where none was.
    given: u64,
}

impl Index {
    /// The index of `parts`, of a draft that gave numbers up to `given`.
    ///
    /// # Errors
    ///
    /// [`Error::TooManyParts`] past [`MOST_PARTS`], [`Error::PartTwice`]
    /// where a number stands twice, [`Error::Beyond`] where one is above
    /// `given`.
    pub fn of(parts: Vec<(Label, Part)>, given: u64) -> Result<Self, Error> {
        if parts.len() > MOST_PARTS {
            return Err(Error::TooManyParts { count: parts.len() });
        }
        let mut numbers: Vec<Part> = parts.iter().map(|(_, part)| *part).collect();
        numbers.sort_unstable();
        let twice = numbers.windows(2).find_map(|pair| match pair {
            [one, other] if one == other => Some(*one),
            _ => None,
        });
        if let Some(part) = twice {
            return Err(Error::PartTwice { part });
        }
        if let Some(part) = numbers.last().filter(|part| part.number() > given) {
            return Err(Error::Beyond { part: *part, given });
        }
        Ok(Self { parts, given })
    }

    /// The highest number its draft gave a part, 0 where none.
    #[must_use]
    pub const fn given(&self) -> u64 {
        self.given
    }

    /// The parts, in the app's order.
    #[must_use]
    pub fn parts(&self) -> &[(Label, Part)] {
        &self.parts
    }

    /// Whether the index names `part`.
    #[must_use]
    pub fn names(&self, part: Part) -> bool {
        self.parts.iter().any(|(_, named)| *named == part)
    }

    /// The index's bytes, as [`read`] reads them.
    ///
    /// # Errors
    ///
    /// None the deterministic form has: every value has a writing in it.
    pub fn bytes(&self) -> Result<Vec<u8>, atomos_cbor::Error> {
        let pairs = self
            .parts
            .iter()
            .map(|(label, part)| Value::Array(vec![label.word().into(), part.number().into()]))
            .collect::<Vec<Value>>();
        let mut map = Map::new();
        map.insert(Value::from(GIVEN), Value::from(self.given));
        map.insert(Value::from(PARTS), Value::Array(pairs));
        atomos_cbor::write(&Value::Map(map), Form::Deterministic)
    }
}

/// The index `input` holds.
///
/// # Errors
///
/// [`Error`]: the first thing that makes `input` no index.
pub fn read(input: &[u8]) -> Result<Index, Error> {
    let decoded = atomos_cbor::read(input, &ADMISSION)?;
    let Value::Map(map) = decoded.value else {
        return Err(Error::Shape);
    };
    let (given, pairs) = match (
        map.len(),
        map.get(&Value::from(GIVEN)),
        map.get(&Value::from(PARTS)),
    ) {
        (2, Some(Value::Integer(given)), Some(Value::Array(pairs))) => (
            u64::try_from(given.value()).map_err(|_| Error::Shape)?,
            pairs,
        ),
        _ => return Err(Error::Shape),
    };
    if pairs.len() > MOST_PARTS {
        return Err(Error::TooManyParts { count: pairs.len() });
    }
    let parts = pairs
        .iter()
        .map(|pair| match pair.as_array() {
            Some([Value::Text(label), Value::Integer(number)]) => {
                let label = label.parse::<Label>().map_err(Error::Label)?;
                let part = u64::try_from(number.value())
                    .ok()
                    .and_then(Part::numbered)
                    .ok_or(Error::Number {
                        number: number.value(),
                    })?;
                Ok((label, part))
            }
            _ => Err(Error::Shape),
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Index::of(parts, given)
}

#[cfg(test)]
mod tests {
    //! The index's grammar: what it writes reads back, every refusal at its
    //! place, and the longest index the store writes read.

    use atomos_cbor::{Form, Map, Value};
    use proptest::prelude::{prop, prop_assert_eq, proptest};

    use super::{Error, Index, LONGEST_INDEX, MOST_PARTS, read};
    use crate::names::{LONGEST_LABEL, Label, Part};

    /// The label `word`.
    fn label(word: &str) -> Label {
        word.parse().expect("a label")
    }

    /// The part numbered `number`.
    fn part(number: u64) -> Part {
        Part::numbered(number).expect("a number")
    }

    /// `value` written in the deterministic form.
    fn written(value: &Value) -> Vec<u8> {
        atomos_cbor::write(value, Form::Deterministic).expect("written")
    }

    /// A map of `given` and `parts`.
    fn of_parts(given: u64, parts: Value) -> Value {
        let mut map = Map::new();
        map.insert("given".into(), given.into());
        map.insert("parts".into(), parts);
        Value::Map(map)
    }

    /// Verifies: R22.13. Technique: example -- the module's own. Oracle:
    /// specification -- RFC 8949's encoding of the diagnostic notation in
    /// the module's documentation, written out by hand.
    #[test]
    fn the_documented_index_is_written_as_rfc_8949_encodes_it() {
        let index = Index::of(
            vec![
                (label("record"), part(4)),
                (label("page"), part(1)),
                (label("page"), part(2)),
            ],
            4,
        )
        .expect("an index");
        let mut expected = vec![0xa2, 0x65];
        expected.extend_from_slice(b"given");
        expected.push(0x04);
        expected.push(0x65);
        expected.extend_from_slice(b"parts");
        expected.push(0x83);
        for (word, number) in [("record", 4_u8), ("page", 1), ("page", 2)] {
            expected.push(0x82);
            expected.push(0x60 + u8::try_from(word.len()).expect("short"));
            expected.extend_from_slice(word.as_bytes());
            expected.push(number);
        }
        assert_eq!(index.bytes(), Ok(expected.clone()));
        assert_eq!(read(&expected), Ok(index.clone()));
        assert!(index.names(part(2)));
        assert!(!index.names(part(3)));
        assert_eq!(index.parts().len(), 3);
        assert_eq!(index.given(), 4);
        assert_eq!(
            read(&Index::default().bytes().expect("written")),
            Ok(Index::default())
        );
    }

    /// Verifies: R22.13. Technique: boundary values -- the most parts with
    /// the longest labels and the largest numbers, and one part more.
    /// Oracle: specification -- [`LONGEST_INDEX`] holds the longest index
    /// written, and no more than [`MOST_PARTS`] are named.
    #[test]
    fn the_longest_index_written_is_read_and_one_part_more_is_refused() {
        let longest = "a".repeat(LONGEST_LABEL);
        let parts: Vec<(Label, Part)> = (0..MOST_PARTS)
            .map(|offset| (label(&longest), part(u64::MAX - offset as u64)))
            .collect();
        let index = Index::of(parts.clone(), u64::MAX).expect("an index");
        let bytes = index.bytes().expect("written");
        assert!(bytes.len() <= LONGEST_INDEX, "{} bytes", bytes.len());
        assert_eq!(read(&bytes), Ok(index));
        let mut more = parts;
        more.push((label("a"), part(1)));
        assert_eq!(
            Index::of(more.clone(), u64::MAX),
            Err(Error::TooManyParts {
                count: MOST_PARTS + 1
            })
        );
        let pairs: Vec<Value> = more
            .iter()
            .map(|(_, number)| Value::Array(vec!["a".into(), number.number().into()]))
            .collect();
        assert_eq!(
            read(&written(&of_parts(u64::MAX, Value::Array(pairs)))),
            Err(Error::TooManyParts {
                count: MOST_PARTS + 1
            })
        );
    }

    /// Verifies: R22.13. Technique: equivalence partitioning -- each way
    /// an item is not the index's shape, a label refused, a number of no
    /// part, a part twice, one above the highest given, CBOR not in its
    /// form. Oracle: specification -- the module's grammar, each refusal
    /// its own.
    #[test]
    fn each_way_of_being_no_index_is_refused_as_itself() {
        let pair = |word: &str, number: i64| Value::Array(vec![word.into(), number.into()]);
        let only_parts = {
            let mut map = Map::new();
            map.insert("parts".into(), Value::Array(Vec::new()));
            Value::Map(map)
        };
        let shapes = [
            Value::Array(Vec::new()),
            Map::new().into(),
            only_parts.clone(),
            of_parts(1, Value::Null),
            {
                let mut map = Map::new();
                map.insert("given".into(), (-1_i64).into());
                map.insert("parts".into(), Value::Array(Vec::new()));
                Value::Map(map)
            },
            of_parts(1, Value::Array(vec![Value::Array(vec!["page".into()])])),
            of_parts(
                1,
                Value::Array(vec![Value::Array(vec![1_u64.into(), "page".into()])]),
            ),
            {
                let mut map = Map::new();
                map.insert("given".into(), 0_u64.into());
                map.insert("parts".into(), Value::Array(Vec::new()));
                map.insert("more".into(), Value::Null);
                Value::Map(map)
            },
        ];
        for shape in shapes {
            assert_eq!(read(&written(&shape)), Err(Error::Shape), "{shape:?}");
        }
        assert!(matches!(
            read(&written(&of_parts(1, Value::Array(vec![pair("Page", 1)])))),
            Err(Error::Label(_))
        ));
        for number in [0, -1] {
            assert_eq!(
                read(&written(&of_parts(
                    1,
                    Value::Array(vec![pair("page", number)])
                ))),
                Err(Error::Number {
                    number: i128::from(number)
                })
            );
        }
        assert_eq!(
            read(&written(&of_parts(
                2,
                Value::Array(vec![pair("page", 2), pair("record", 2)])
            ))),
            Err(Error::PartTwice { part: part(2) })
        );
        assert_eq!(
            read(&written(&of_parts(2, Value::Array(vec![pair("page", 3)])))),
            Err(Error::Beyond {
                part: part(3),
                given: 2
            })
        );
        // Not in the deterministic form: one written in two bytes.
        let mut wide = written(&of_parts(1, Value::Array(vec![pair("page", 1)])));
        let last = wide.len() - 1;
        wide.splice(last.., [0x18, 0x01]);
        assert!(matches!(read(&wide), Err(Error::Cbor(_))));
        assert!(matches!(read(&[0xff]), Err(Error::Cbor(_))));
        assert_eq!(
            Error::Shape.to_string(),
            "the index is not a map of the highest number given and its parts"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: R22.13. Technique: property -- any parts a draft
        /// holds. Oracle: invariant -- the index written reads back as
        /// itself.
        #[test]
        fn an_index_written_reads_back_as_itself(
            parts in prop::collection::btree_map(1_u64.., "[a-z][a-z0-9-]{0,30}[a-z0-9]", 0..40)
        ) {
            let parts: Vec<(Label, Part)> = parts
                .into_iter()
                .map(|(number, word)| (label(&word), part(number)))
                .collect();
            let given = parts.iter().map(|(_, part)| part.number()).max().unwrap_or(0);
            let index = Index::of(parts, given).expect("an index");
            prop_assert_eq!(read(&index.bytes().expect("written")), Ok(index));
        }

        /// Verifies: R22.13. Technique: property -- any bytes. Oracle:
        /// invariant -- an index read is written as the bytes it was read
        /// from, its form being the one deterministic form.
        #[test]
        fn an_index_read_is_the_bytes_it_was_read_from(input in prop::collection::vec(prop::num::u8::ANY, 0..200)) {
            if let Ok(index) = read(&input) {
                prop_assert_eq!(index.bytes(), Ok(input));
            }
        }
    }
}

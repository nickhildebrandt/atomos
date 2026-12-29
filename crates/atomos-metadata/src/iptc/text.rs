// SPDX-License-Identifier: Apache-2.0

//! A stream's text, decoded and set by the character set its 1:90 names.
//!
//! Where 1:90 holds `ESC % G` the text is UTF-8. Unmarked text is read as
//! the Metadata Working Group's Guidelines 2.0 (section 2.4) and `ExifTool`
//! read it: bytes that are valid UTF-8 as UTF-8, any other as ISO 8859-1.
//! Text set that is not ASCII marks the stream UTF-8 and writes every
//! other text of the application record (record 2) again in UTF-8, so
//! that the stream holds one encoding; its binary datasets -- 2:00, 2:125
//! and 2:200 to 2:202 in IIM 4.2 -- are kept as they are.

use super::{CODED_CHARACTER_SET, Dataset, Error, Iim, Tag, UTF8_ESCAPE};

/// The datasets of record 2 that hold binary values, not text (IIM 4.2:
/// Record Version, Rasterized Caption, the Object Data Preview's File
/// Format, its Version and its Data).
const BINARY: [u8; 5] = [0, 125, 200, 201, 202];

impl Iim {
    /// Whether 1:90 names UTF-8 as the stream's character set.
    #[must_use]
    pub fn is_utf8(&self) -> bool {
        self.datasets
            .iter()
            .find(|dataset| dataset.tag == CODED_CHARACTER_SET)
            .is_some_and(|dataset| dataset.value == UTF8_ESCAPE)
    }

    /// The text of every dataset of `tag`, in order: UTF-8 where 1:90
    /// marks it (a byte that breaks it read as U+FFFD), otherwise UTF-8
    /// where the bytes are valid UTF-8 and ISO 8859-1 where not.
    #[must_use]
    pub fn texts(&self, tag: Tag) -> Vec<String> {
        let utf8 = self.is_utf8();
        self.datasets
            .iter()
            .filter(|dataset| dataset.tag == tag)
            .map(|dataset| decoded(&dataset.value, utf8))
            .collect()
    }

    /// Sets the datasets of `tag` to `values`: one dataset each, at the
    /// place of the first dataset of `tag` (every other removed), or where
    /// there was none, after the last dataset of a lower tag -- IIM orders
    /// datasets by record, and 2:00 stays first in record 2. Text that is
    /// not ASCII in a stream not marked UTF-8 marks 1:90 so (adding it
    /// where missing) and writes the other text of record 2 again in UTF-8.
    /// An empty `values` removes the datasets of `tag`.
    ///
    /// # Errors
    ///
    /// [`Error::Long`] for a value, or another text written again in
    /// UTF-8, longer than IIM 4.2 allows its dataset; the stream is then
    /// left as it was.
    pub(crate) fn set_texts(&mut self, tag: Tag, values: &[String]) -> Result<(), Error> {
        for value in values {
            bounded(tag, value.as_bytes())?;
        }
        let marking = !self.is_utf8() && values.iter().any(|value| !value.is_ascii());
        let first = self.datasets.iter().position(|dataset| dataset.tag == tag);
        let fresh: Vec<Dataset> = values
            .iter()
            .map(|value| Dataset {
                tag,
                value: value.as_bytes().to_vec(),
            })
            .collect();
        let mut datasets = Vec::with_capacity(self.datasets.len().saturating_add(fresh.len()));
        for (place, dataset) in self.datasets.iter().enumerate() {
            if dataset.tag == tag {
                if Some(place) == first {
                    datasets.extend_from_slice(&fresh);
                }
            } else if marking && dataset.tag == CODED_CHARACTER_SET {
                datasets.push(marker());
            } else if marking && is_text(dataset.tag) {
                let value = decoded(&dataset.value, false).into_bytes();
                if value != dataset.value {
                    bounded(dataset.tag, &value)?;
                }
                datasets.push(Dataset {
                    tag: dataset.tag,
                    value,
                });
            } else {
                datasets.push(dataset.clone());
            }
        }
        if first.is_none() {
            inserted(&mut datasets, tag, fresh);
        }
        if marking
            && !datasets
                .iter()
                .any(|dataset| dataset.tag == CODED_CHARACTER_SET)
        {
            inserted(&mut datasets, CODED_CHARACTER_SET, vec![marker()]);
        }
        self.datasets = datasets;
        Ok(())
    }

    /// Removes every dataset of `tag`, and gives them in order.
    pub(crate) fn remove(&mut self, tag: Tag) -> Vec<Dataset> {
        let (removed, kept) = std::mem::take(&mut self.datasets)
            .into_iter()
            .partition(|dataset| dataset.tag == tag);
        self.datasets = kept;
        removed
    }
}

/// 1:90 marking the stream UTF-8.
fn marker() -> Dataset {
    Dataset {
        tag: CODED_CHARACTER_SET,
        value: UTF8_ESCAPE.to_vec(),
    }
}

/// Whether `tag` holds text that a stream marked UTF-8 writes in UTF-8.
fn is_text(tag: Tag) -> bool {
    tag.record == 2 && !BINARY.contains(&tag.number)
}

/// `bytes` as text: UTF-8 where `utf8`, otherwise UTF-8 where valid and
/// ISO 8859-1 (whose bytes are the first 256 code points) where not.
fn decoded(bytes: &[u8], utf8: bool) -> String {
    if utf8 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    std::str::from_utf8(bytes).map_or_else(
        |_| bytes.iter().copied().map(char::from).collect(),
        str::to_owned,
    )
}

/// `value` held to the maximum IIM 4.2 gives `tag`, where it gives one.
fn bounded(tag: Tag, value: &[u8]) -> Result<(), Error> {
    if let (Some(name), Some(maximum)) = (tag.name(), tag.maximum())
        && value.len() > maximum
    {
        return Err(Error::Long {
            record: tag.record,
            number: tag.number,
            name,
            length: value.len(),
            maximum,
        });
    }
    Ok(())
}

/// `fresh` put into `datasets` after the last dataset whose tag is lower
/// than `tag`, or first where none is.
fn inserted(datasets: &mut Vec<Dataset>, tag: Tag, fresh: Vec<Dataset>) {
    let place = datasets
        .iter()
        .rposition(|dataset| dataset.tag < tag)
        .map_or(0, |place| place.saturating_add(1));
    datasets.splice(place..place, fresh);
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};
    use proptest::strategy::{Just, Strategy};

    use super::{decoded, is_text};
    use crate::iptc::{
        BYLINE, CAPTION, CITY, CODED_CHARACTER_SET, COUNTRY_CODE, Dataset, Error, Iim, KEYWORDS,
        OBJECT_NAME, RECORD_VERSION, Tag, UTF8_ESCAPE,
    };

    fn dataset(tag: Tag, value: &[u8]) -> Dataset {
        Dataset {
            tag,
            value: value.to_vec(),
        }
    }

    fn stream(datasets: Vec<Dataset>) -> Iim {
        Iim {
            datasets,
            padding: 0,
        }
    }

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    /// Verifies: REQ-METADATA-13. Technique: partition. Oracle: specification.
    #[test]
    fn only_the_utf8_escape_in_1_90_marks_the_stream() {
        assert!(!stream(vec![]).is_utf8());
        assert!(stream(vec![dataset(CODED_CHARACTER_SET, &[0x1B, 0x25, 0x47])]).is_utf8());
        // ESC . A: ISO 8859-1's upper half, which is not UTF-8.
        assert!(!stream(vec![dataset(CODED_CHARACTER_SET, &[0x1B, 0x2E, 0x41])]).is_utf8());
    }

    /// Verifies: REQ-METADATA-13. Technique: partition. Oracle: specification.
    #[test]
    fn text_is_decoded_by_the_character_set_marked() {
        // "Muenchen" with u-umlaut: 0xFC in ISO 8859-1, C3 BC in UTF-8.
        let latin = dataset(CITY, b"M\xFCnchen");
        let utf8 = dataset(CITY, b"M\xC3\xBCnchen");
        let unmarked = stream(vec![latin.clone(), utf8.clone()]);
        assert_eq!(
            unmarked.texts(CITY),
            strings(&["M\u{fc}nchen", "M\u{fc}nchen"])
        );
        let marked = stream(vec![
            dataset(CODED_CHARACTER_SET, &UTF8_ESCAPE),
            latin,
            utf8,
        ]);
        assert_eq!(
            marked.texts(CITY),
            strings(&["M\u{fffd}nchen", "M\u{fc}nchen"])
        );
        assert_eq!(marked.texts(CAPTION), Vec::<String>::new());
    }

    /// Verifies: REQ-METADATA-13. Technique: partition. Oracle: specification.
    #[test]
    fn texts_set_take_the_place_of_the_first_of_their_tag() {
        let mut iim = stream(vec![
            dataset(RECORD_VERSION, &[0, 4]),
            dataset(KEYWORDS, b"a"),
            dataset(OBJECT_NAME, b"title"),
            dataset(KEYWORDS, b"b"),
        ]);
        iim.set_texts(KEYWORDS, &strings(&["x", "y", "z"]))
            .expect("short keywords");
        assert_eq!(
            iim,
            stream(vec![
                dataset(RECORD_VERSION, &[0, 4]),
                dataset(KEYWORDS, b"x"),
                dataset(KEYWORDS, b"y"),
                dataset(KEYWORDS, b"z"),
                dataset(OBJECT_NAME, b"title"),
            ])
        );
        iim.set_texts(KEYWORDS, &[]).expect("nothing to bound");
        assert_eq!(
            iim,
            stream(vec![
                dataset(RECORD_VERSION, &[0, 4]),
                dataset(OBJECT_NAME, b"title")
            ])
        );
    }

    /// Verifies: REQ-METADATA-13. Technique: partition. Oracle: specification.
    #[test]
    fn a_new_tag_goes_after_the_last_lower_tag() {
        let mut iim = stream(vec![
            dataset(RECORD_VERSION, &[0, 4]),
            dataset(OBJECT_NAME, b"title"),
            dataset(CAPTION, b"words"),
        ]);
        iim.set_texts(CITY, &strings(&["Bonn"]))
            .expect("a short city");
        assert_eq!(
            iim,
            stream(vec![
                dataset(RECORD_VERSION, &[0, 4]),
                dataset(OBJECT_NAME, b"title"),
                dataset(CITY, b"Bonn"),
                dataset(CAPTION, b"words"),
            ])
        );
        let mut empty = Iim::default();
        empty
            .set_texts(OBJECT_NAME, &strings(&["title"]))
            .expect("a short title");
        assert_eq!(empty, stream(vec![dataset(OBJECT_NAME, b"title")]));
    }

    /// Verifies: REQ-METADATA-13. Technique: decision-table. Oracle: specification.
    #[test]
    fn text_beyond_ascii_marks_the_stream_utf8_and_writes_record_2_again() {
        let mut iim = stream(vec![
            dataset(
                Tag {
                    record: 1,
                    number: 20,
                },
                b"\xE9",
            ),
            dataset(RECORD_VERSION, &[0, 4]),
            dataset(OBJECT_NAME, b"M\xFCnchen"),
            dataset(
                Tag {
                    record: 2,
                    number: 202,
                },
                b"\xFF\xD8",
            ),
            dataset(CAPTION, b"plain"),
        ]);
        iim.set_texts(CITY, &strings(&["K\u{f6}ln"]))
            .expect("a short city");
        assert_eq!(
            iim,
            stream(vec![
                dataset(
                    Tag {
                        record: 1,
                        number: 20
                    },
                    b"\xE9"
                ),
                dataset(CODED_CHARACTER_SET, &UTF8_ESCAPE),
                dataset(RECORD_VERSION, &[0, 4]),
                dataset(OBJECT_NAME, b"M\xC3\xBCnchen"),
                dataset(CITY, b"K\xC3\xB6ln"),
                dataset(
                    Tag {
                        record: 2,
                        number: 202
                    },
                    b"\xFF\xD8"
                ),
                dataset(CAPTION, b"plain"),
            ])
        );
        assert_eq!(iim.texts(OBJECT_NAME), strings(&["M\u{fc}nchen"]));
        // Marked already: nothing else is written again.
        iim.set_texts(BYLINE, &strings(&["J\u{fc}rgen"]))
            .expect("a short name");
        assert_eq!(iim.texts(BYLINE), strings(&["J\u{fc}rgen"]));
        assert_eq!(iim.datasets.len(), 8);
    }

    /// Verifies: REQ-METADATA-13. Technique: partition. Oracle: specification.
    #[test]
    fn another_character_set_marked_gives_way_to_utf8_in_its_place() {
        let mut iim = stream(vec![
            dataset(CODED_CHARACTER_SET, &[0x1B, 0x2E, 0x41]),
            dataset(RECORD_VERSION, &[0, 4]),
        ]);
        iim.set_texts(CITY, &strings(&["\u{c5}re"]))
            .expect("a short city");
        assert_eq!(
            iim,
            stream(vec![
                dataset(CODED_CHARACTER_SET, &UTF8_ESCAPE),
                dataset(RECORD_VERSION, &[0, 4]),
                dataset(CITY, b"\xC3\x85re"),
            ])
        );
    }

    /// Verifies: REQ-METADATA-13. Technique: boundary. Oracle: specification.
    #[test]
    fn a_value_past_its_maximum_is_refused_and_the_stream_kept() {
        let mut iim = stream(vec![dataset(OBJECT_NAME, b"old")]);
        iim.set_texts(OBJECT_NAME, &["a".repeat(64)])
            .expect("64 bytes fit");
        assert_eq!(iim.texts(OBJECT_NAME), vec!["a".repeat(64)]);
        assert_eq!(
            iim.set_texts(OBJECT_NAME, &["a".repeat(65)]),
            Err(Error::Long {
                record: 2,
                number: 5,
                name: "Object Name",
                length: 65,
                maximum: 64,
            })
        );
        // 17 two-byte letters: 34 bytes past the city's 32.
        assert_eq!(
            iim.set_texts(CITY, &["\u{fc}".repeat(17)]),
            Err(Error::Long {
                record: 2,
                number: 90,
                name: "City",
                length: 34,
                maximum: 32,
            })
        );
        assert_eq!(iim.texts(OBJECT_NAME), vec!["a".repeat(64)]);
        assert_eq!(iim.texts(CITY), Vec::<String>::new());
    }

    /// Verifies: REQ-METADATA-13. Technique: boundary. Oracle: specification.
    #[test]
    fn a_text_grown_past_its_maximum_by_utf8_is_refused() {
        // Two ISO 8859-1 bytes become four in UTF-8, past the code's three.
        let before = stream(vec![dataset(COUNTRY_CODE, b"\xC4\xD6")]);
        let mut iim = before.clone();
        assert_eq!(
            iim.set_texts(OBJECT_NAME, &strings(&["\u{e9}"])),
            Err(Error::Long {
                record: 2,
                number: 100,
                name: "Country/Primary Location Code",
                length: 4,
                maximum: 3,
            })
        );
        assert_eq!(iim, before);
        // A text past its maximum as read, valid UTF-8 already, is kept.
        let mut long = stream(vec![dataset(COUNTRY_CODE, b"DEUT")]);
        long.set_texts(OBJECT_NAME, &strings(&["\u{e9}"]))
            .expect("nothing grows");
        assert_eq!(long.texts(COUNTRY_CODE), strings(&["DEUT"]));
    }

    /// Verifies: REQ-METADATA-13. Technique: partition. Oracle: specification.
    #[test]
    fn removing_a_tag_gives_its_datasets_in_order() {
        let mut iim = stream(vec![
            dataset(KEYWORDS, b"a"),
            dataset(OBJECT_NAME, b"title"),
            dataset(KEYWORDS, b"b"),
        ]);
        assert_eq!(
            iim.remove(KEYWORDS),
            vec![dataset(KEYWORDS, b"a"), dataset(KEYWORDS, b"b")]
        );
        assert_eq!(iim, stream(vec![dataset(OBJECT_NAME, b"title")]));
        assert_eq!(iim.remove(CITY), vec![]);
    }

    fn streams() -> impl Strategy<Value = Iim> {
        let tag = (1_u8..=3, any::<u8>()).prop_map(|(record, number)| Tag { record, number });
        let one = (tag, proptest::collection::vec(any::<u8>(), 0..16))
            .prop_map(|(tag, value)| Dataset { tag, value });
        (
            proptest::collection::vec(one, 0..10),
            proptest::option::of(Just(CODED_CHARACTER_SET)),
            proptest::bool::ANY,
        )
            .prop_map(|(mut datasets, coded, utf8)| {
                if let Some(tag) = coded {
                    let value = if utf8 {
                        UTF8_ESCAPE.to_vec()
                    } else {
                        vec![0x1B, 0x2E, 0x41]
                    };
                    datasets.insert(0, Dataset { tag, value });
                }
                Iim {
                    datasets,
                    padding: 0,
                }
            })
    }

    fn settable() -> impl Strategy<Value = Tag> {
        proptest::sample::select(vec![
            OBJECT_NAME,
            KEYWORDS,
            BYLINE,
            CITY,
            CAPTION,
            Tag {
                record: 2,
                number: 230,
            },
        ])
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-METADATA-13. Technique: property. Oracle: invariant.
        #[test]
        fn setting_texts_changes_only_their_tag_and_the_marking(
            before in streams(),
            tag in settable(),
            values in proptest::collection::vec(
                proptest::collection::vec(any::<char>(), 0..8).prop_map(String::from_iter),
                0..4,
            ),
        ) {
            let mut after = before.clone();
            if after.set_texts(tag, &values).is_err() {
                prop_assert_eq!(after, before);
                return Ok(());
            }
            prop_assert_eq!(after.texts(tag), values.clone());
            let marked = values.iter().any(|value| !value.is_ascii());
            prop_assert_eq!(after.is_utf8(), before.is_utf8() || marked);
            let others = |iim: &Iim| -> Vec<Dataset> {
                iim.datasets
                    .iter()
                    .filter(|dataset| dataset.tag != tag && dataset.tag != CODED_CHARACTER_SET)
                    .cloned()
                    .collect()
            };
            let (kept, now) = (others(&before), others(&after));
            prop_assert_eq!(kept.len(), now.len());
            for (old, new) in kept.iter().zip(&now) {
                prop_assert_eq!(old.tag, new.tag);
                if is_text(old.tag) {
                    prop_assert_eq!(
                        decoded(&old.value, before.is_utf8()),
                        decoded(&new.value, after.is_utf8())
                    );
                } else {
                    prop_assert_eq!(&old.value, &new.value);
                }
            }
            let records: Vec<u8> = after.datasets.iter().map(|dataset| dataset.tag.record).collect();
            let sorted = before.datasets.iter().map(|dataset| dataset.tag.record).is_sorted();
            prop_assert!(!sorted || records.is_sorted());
        }
    }
}

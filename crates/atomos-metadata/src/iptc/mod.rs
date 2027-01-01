// SPDX-License-Identifier: Apache-2.0

//! IPTC's Information Interchange Model (IIM 4.2) as its native model: the
//! datasets of a stream in the order they were written, read and written
//! back byte for byte, with their text decoded and set by the coded
//! character set the stream names (`text`), and the Photoshop image
//! resource blocks that carry the stream in a file with the digest that
//! ties it to the XMP (`resources`).
//!
//! A dataset is a tag marker (`0x1C`), a record number, a dataset number
//! and its value's length: two big-endian bytes, or -- where their top bit
//! is set -- the count of the bytes that follow and hold the length (IIM
//! 4.2 section 1.5, the extended dataset). Zero bytes after the last
//! dataset, which some writers leave as padding, are kept as their count,
//! so that a stream read is written back whole.

mod text;

pub mod resources;

atomos_error::error! {
    /// What breaks the reading or the writing of a stream or a section of
    /// image resources, and where.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A byte where a dataset must start that is not the tag marker, and
        /// not zero padding running to the end.
        #[error("the byte at {at} is no IIM tag marker")]
        Marker {
            /// The byte's offset.
            at: usize,
        },
        /// A dataset whose header, length or value runs past the end.
        #[error("the IIM dataset at byte {at} runs past the end")]
        Dataset {
            /// The offset of its tag marker.
            at: usize,
        },
        /// An extended dataset whose length is held in no bytes, or in more
        /// than eight.
        #[error("the IIM dataset at byte {at} holds its length in {count} bytes, outside 1 to 8")]
        LengthCount {
            /// The offset of its tag marker.
            at: usize,
            /// The count of bytes it gives.
            count: u16,
        },
        /// A value longer than IIM 4.2 allows its dataset, which is refused
        /// rather than cut.
        #[error(
            "the IIM dataset {record}:{number:02} ({name}) would hold {length} bytes, past its maximum of {maximum}"
        )]
        Long {
            /// The dataset's record.
            record: u8,
            /// The dataset's number.
            number: u8,
            /// The dataset's name in IIM 4.2.
            name: &'static str,
            /// The value's length in bytes.
            length: usize,
            /// The most bytes IIM 4.2 allows it.
            maximum: usize,
        },
        /// An image resource block whose signature is none of
        /// [`resources::SIGNATURES`].
        #[error("the image resource at byte {at} has no signature known")]
        Signature {
            /// The block's offset.
            at: usize,
        },
        /// An image resource block whose name, size or data runs past the end.
        #[error("the image resource at byte {at} runs past the end")]
        Resource {
            /// The block's offset.
            at: usize,
        },
        /// A resource name longer than a Pascal string's 255 bytes.
        #[error(
            "the image resource {id:#06x} has a name of {length} bytes, past a Pascal string's 255"
        )]
        Name {
            /// The resource's id.
            id: u16,
            /// The name's length in bytes.
            length: usize,
        },
        /// Resource data longer than its four-byte size can say.
        #[error("the image resource {id:#06x} has more data than four bytes count")]
        Size {
            /// The resource's id.
            id: u16,
        },
        /// The cryptography library refused to compute MD5, in its words.
        #[error("the MD5 digest of the IIM was refused: {0}")]
        Digest(String),
    }
}

/// Which dataset: its record (1 the envelope, 2 the application record)
/// and its number within the record. Tags order by record first, as IIM
/// orders its datasets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tag {
    /// The record number.
    pub record: u8,
    /// The dataset number.
    pub number: u8,
}

/// The tag of `number` in `record`.
const fn tag(record: u8, number: u8) -> Tag {
    Tag { record, number }
}

/// 1:90 Coded Character Set: the escape sequence (ISO 2022) naming the
/// character set of the stream's text.
pub const CODED_CHARACTER_SET: Tag = tag(1, 90);
/// 2:00 Record Version: the version of the application record, in two
/// binary bytes; the first dataset of record 2.
pub const RECORD_VERSION: Tag = tag(2, 0);
/// 2:05 Object Name: the title.
pub const OBJECT_NAME: Tag = tag(2, 5);
/// 2:25 Keywords, one per dataset.
pub const KEYWORDS: Tag = tag(2, 25);
/// 2:55 Date Created, `CCYYMMDD`.
pub const DATE_CREATED: Tag = tag(2, 55);
/// 2:60 Time Created, `HHMMSS+HHMM`.
pub const TIME_CREATED: Tag = tag(2, 60);
/// 2:62 Digital Creation Date, `CCYYMMDD`.
pub const DIGITAL_CREATION_DATE: Tag = tag(2, 62);
/// 2:63 Digital Creation Time, `HHMMSS+HHMM`.
pub const DIGITAL_CREATION_TIME: Tag = tag(2, 63);
/// 2:80 By-line: a creator, one per dataset.
pub const BYLINE: Tag = tag(2, 80);
/// 2:85 By-line Title: a creator's title.
pub const BYLINE_TITLE: Tag = tag(2, 85);
/// 2:90 City.
pub const CITY: Tag = tag(2, 90);
/// 2:92 Sub-location.
pub const SUBLOCATION: Tag = tag(2, 92);
/// 2:95 Province/State.
pub const PROVINCE_STATE: Tag = tag(2, 95);
/// 2:100 Country/Primary Location Code (ISO 3166 three letters).
pub const COUNTRY_CODE: Tag = tag(2, 100);
/// 2:101 Country/Primary Location Name.
pub const COUNTRY_NAME: Tag = tag(2, 101);
/// 2:105 Headline.
pub const HEADLINE: Tag = tag(2, 105);
/// 2:110 Credit.
pub const CREDIT: Tag = tag(2, 110);
/// 2:115 Source.
pub const SOURCE: Tag = tag(2, 115);
/// 2:116 Copyright Notice.
pub const COPYRIGHT_NOTICE: Tag = tag(2, 116);
/// 2:120 Caption/Abstract: the description.
pub const CAPTION: Tag = tag(2, 120);
/// 2:122 Writer/Editor: who wrote the caption.
pub const WRITER_EDITOR: Tag = tag(2, 122);

/// What 1:90 holds where the stream's text is UTF-8: the ISO 2022 escape
/// sequence `ESC % G` (ISO-IR 196).
pub const UTF8_ESCAPE: [u8; 3] = [0x1B, 0x25, 0x47];

/// The datasets named here, with their names and the most bytes IIM 4.2
/// allows each (its record 1 and 2 tables; a fixed length counts as its
/// maximum).
const KNOWN: [(Tag, &str, usize); 21] = [
    (CODED_CHARACTER_SET, "Coded Character Set", 32),
    (RECORD_VERSION, "Record Version", 2),
    (OBJECT_NAME, "Object Name", 64),
    (KEYWORDS, "Keywords", 64),
    (DATE_CREATED, "Date Created", 8),
    (TIME_CREATED, "Time Created", 11),
    (DIGITAL_CREATION_DATE, "Digital Creation Date", 8),
    (DIGITAL_CREATION_TIME, "Digital Creation Time", 11),
    (BYLINE, "By-line", 32),
    (BYLINE_TITLE, "By-line Title", 32),
    (CITY, "City", 32),
    (SUBLOCATION, "Sub-location", 32),
    (PROVINCE_STATE, "Province/State", 32),
    (COUNTRY_CODE, "Country/Primary Location Code", 3),
    (COUNTRY_NAME, "Country/Primary Location Name", 64),
    (HEADLINE, "Headline", 256),
    (CREDIT, "Credit", 32),
    (SOURCE, "Source", 32),
    (COPYRIGHT_NOTICE, "Copyright Notice", 128),
    (CAPTION, "Caption/Abstract", 2000),
    (WRITER_EDITOR, "Writer/Editor", 32),
];

impl Tag {
    /// Its name in IIM 4.2, for the datasets named here.
    #[must_use]
    pub fn name(self) -> Option<&'static str> {
        KNOWN
            .iter()
            .find(|(tag, _, _)| *tag == self)
            .map(|(_, name, _)| *name)
    }

    /// The most bytes IIM 4.2 allows its value, for the datasets named
    /// here.
    #[must_use]
    pub fn maximum(self) -> Option<usize> {
        KNOWN
            .iter()
            .find(|(tag, _, _)| *tag == self)
            .map(|(_, _, maximum)| *maximum)
    }
}

/// The tag marker that opens every dataset.
const MARKER: u8 = 0x1C;

/// The longest value the short form's two bytes hold: their top bit marks
/// the extended form.
const SHORT_LONGEST: usize = 0x7FFF;

/// The most bytes an extended dataset's length is read from: a length
/// past eight bytes counts more than any input holds.
const LENGTH_BYTES: u16 = 8;

/// One dataset: which, and its value's bytes as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dataset {
    /// Its record and number.
    pub tag: Tag,
    /// Its value.
    pub value: Vec<u8>,
}

/// A stream of datasets, in the order they were written.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Iim {
    /// The datasets, in order.
    pub datasets: Vec<Dataset>,
    /// How many zero bytes follow the last dataset.
    pub padding: usize,
}

/// The stream `input` holds.
///
/// # Errors
///
/// [`Error::Marker`] where a dataset must start but none does,
/// [`Error::Dataset`] for a dataset that runs past the end,
/// [`Error::LengthCount`] for an extended length held in no bytes or in
/// more than eight.
pub fn read(input: &[u8]) -> Result<Iim, Error> {
    let mut datasets = Vec::new();
    let mut at = 0;
    while let Some(rest) = input.get(at..).filter(|rest| !rest.is_empty()) {
        if rest.first() != Some(&MARKER) {
            if rest.iter().all(|byte| *byte == 0) {
                return Ok(Iim {
                    datasets,
                    padding: rest.len(),
                });
            }
            return Err(Error::Marker { at });
        }
        let (dataset, next) = dataset(input, at)?;
        datasets.push(dataset);
        at = next;
    }
    Ok(Iim {
        datasets,
        padding: 0,
    })
}

/// The dataset whose tag marker is at `at`, and the offset after it.
fn dataset(input: &[u8], at: usize) -> Result<(Dataset, usize), Error> {
    let header_end = at.saturating_add(5);
    let Some(&[_, record, number, high, low]) = input.get(at..header_end) else {
        return Err(Error::Dataset { at });
    };
    let declared = u16::from_be_bytes([high, low]);
    let (length, start) = if declared & 0x8000 == 0 {
        (usize::from(declared), header_end)
    } else {
        let count = declared & 0x7FFF;
        if count == 0 || count > LENGTH_BYTES {
            return Err(Error::LengthCount { at, count });
        }
        let start = header_end.saturating_add(usize::from(count));
        let bytes = input.get(header_end..start).ok_or(Error::Dataset { at })?;
        let length = bytes
            .iter()
            .fold(0_u64, |length, byte| (length << 8) | u64::from(*byte));
        (usize::try_from(length).unwrap_or(usize::MAX), start)
    };
    let end = start.saturating_add(length);
    let value = input.get(start..end).ok_or(Error::Dataset { at })?;
    let dataset = Dataset {
        tag: tag(record, number),
        value: value.to_vec(),
    };
    Ok((dataset, end))
}

impl Iim {
    /// The stream's bytes: each dataset with the short length form where
    /// its value fits it and the extended form, its length in four bytes
    /// (eight past what four count), above; then the padding.
    #[must_use]
    pub(crate) fn written(&self) -> Vec<u8> {
        let mut written = Vec::new();
        for dataset in &self.datasets {
            written.extend_from_slice(&[MARKER, dataset.tag.record, dataset.tag.number]);
            let length = dataset.value.len();
            if length <= SHORT_LONGEST {
                let short = u16::try_from(length).unwrap_or(u16::MAX);
                written.extend_from_slice(&short.to_be_bytes());
            } else {
                let bytes = length.to_be_bytes();
                let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
                let held = bytes
                    .get(zeros.min(bytes.len().saturating_sub(4))..)
                    .unwrap_or_default();
                written.extend_from_slice(&[0x80, u8::try_from(held.len()).unwrap_or(u8::MAX)]);
                written.extend_from_slice(held);
            }
            written.extend_from_slice(&dataset.value);
        }
        written.resize(written.len().saturating_add(self.padding), 0);
        written
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert_eq, proptest};
    use proptest::strategy::Strategy;

    use super::{
        CAPTION, CITY, CODED_CHARACTER_SET, Dataset, Error, Iim, OBJECT_NAME, RECORD_VERSION, Tag,
        read,
    };

    fn dataset(record: u8, number: u8, value: &[u8]) -> Dataset {
        Dataset {
            tag: Tag { record, number },
            value: value.to_vec(),
        }
    }

    /// Verifies: REQ-METADATA-13. Technique: partition. Oracle: specification.
    #[test]
    fn short_datasets_are_read_in_order() {
        // IIM 4.2 section 1.5: 1C, record, number, two length bytes, value.
        let bytes = [
            0x1C, 0x02, 0x00, 0x00, 0x02, 0x00, 0x04, //
            0x1C, 0x02, 0x19, 0x00, 0x03, b'o', b'n', b'e', //
            0x1C, 0x02, 0x05, 0x00, 0x00, //
            0x1C, 0x02, 0x19, 0x00, 0x03, b't', b'w', b'o',
        ];
        let iim = read(&bytes).expect("a stream");
        assert_eq!(
            iim,
            Iim {
                datasets: vec![
                    dataset(2, 0, &[0, 4]),
                    dataset(2, 25, b"one"),
                    dataset(2, 5, b""),
                    dataset(2, 25, b"two"),
                ],
                padding: 0,
            }
        );
        assert_eq!(iim.written(), bytes);
    }

    /// Verifies: REQ-METADATA-13. Technique: partition. Oracle: specification.
    #[test]
    fn an_extended_length_is_read_from_its_counted_bytes() {
        // The length's top bit set: its low 15 bits count the bytes that
        // hold the length -- here two, holding 3.
        let bytes = [0x1C, 0x02, 0x78, 0x80, 0x02, 0x00, 0x03, b'a', b'b', b'c'];
        assert_eq!(
            read(&bytes),
            Ok(Iim {
                datasets: vec![dataset(2, 120, b"abc")],
                padding: 0,
            })
        );
    }

    /// Verifies: REQ-METADATA-13. Technique: boundary. Oracle: specification.
    #[test]
    fn a_value_of_32767_bytes_takes_the_short_form_and_one_more_the_extended() {
        let short = Iim {
            datasets: vec![dataset(2, 202, &[7; 32_767])],
            padding: 0,
        };
        let written = short.written();
        assert_eq!(written.get(..5), Some(&[0x1C, 0x02, 0xCA, 0x7F, 0xFF][..]));
        assert_eq!(written.len(), 5 + 32_767);
        assert_eq!(read(&written), Ok(short));
        let extended = Iim {
            datasets: vec![dataset(2, 202, &[7; 32_768])],
            padding: 0,
        };
        let written = extended.written();
        assert_eq!(
            written.get(..9),
            Some(&[0x1C, 0x02, 0xCA, 0x80, 0x04, 0x00, 0x00, 0x80, 0x00][..])
        );
        assert_eq!(written.len(), 9 + 32_768);
        assert_eq!(read(&written), Ok(extended));
    }

    /// Verifies: REQ-METADATA-13. Technique: partition. Oracle: specification.
    #[test]
    fn zero_padding_after_the_last_dataset_is_kept() {
        let bytes = [0x1C, 0x02, 0x5A, 0x00, 0x01, b'X', 0x00, 0x00, 0x00];
        let iim = read(&bytes).expect("a stream");
        assert_eq!(
            iim,
            Iim {
                datasets: vec![dataset(2, 90, b"X")],
                padding: 3,
            }
        );
        assert_eq!(iim.written(), bytes);
        assert_eq!(read(&[]), Ok(Iim::default()));
    }

    /// Verifies: REQ-METADATA-20. Technique: partition. Oracle: specification.
    #[test]
    fn broken_streams_are_refused_at_the_byte_that_breaks_them() {
        let one = [0x1C, 0x02, 0x05, 0x00, 0x01, b'a'];
        assert_eq!(
            read(&[&one[..], &[0x00, 0x1C]].concat()),
            Err(Error::Marker { at: 6 })
        );
        assert_eq!(
            read(&[&one[..], b"x"].concat()),
            Err(Error::Marker { at: 6 })
        );
        assert_eq!(
            read(&[&one[..], &[0x1C, 0x02]].concat()),
            Err(Error::Dataset { at: 6 })
        );
        assert_eq!(
            read(&[0x1C, 0x02, 0x05, 0x00, 0x02, b'a']),
            Err(Error::Dataset { at: 0 })
        );
        assert_eq!(
            read(&[0x1C, 0x02, 0x05, 0x80, 0x00]),
            Err(Error::LengthCount { at: 0, count: 0 })
        );
        assert_eq!(
            read(&[0x1C, 0x02, 0x05, 0x80, 0x09]),
            Err(Error::LengthCount { at: 0, count: 9 })
        );
        assert_eq!(
            read(&[0x1C, 0x02, 0x05, 0x80, 0x02, 0x00]),
            Err(Error::Dataset { at: 0 })
        );
        assert_eq!(
            read(&[
                0x1C, 0x02, 0x05, 0x80, 0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
            ]),
            Err(Error::Dataset { at: 0 })
        );
    }

    /// Verifies: REQ-METADATA-13. Technique: partition. Oracle: specification.
    #[test]
    fn known_datasets_carry_their_names_and_maxima() {
        assert_eq!(OBJECT_NAME.name(), Some("Object Name"));
        assert_eq!(OBJECT_NAME.maximum(), Some(64));
        assert_eq!(CAPTION.maximum(), Some(2000));
        assert_eq!(CITY.maximum(), Some(32));
        assert_eq!(CODED_CHARACTER_SET.maximum(), Some(32));
        assert_eq!(RECORD_VERSION.name(), Some("Record Version"));
        let unknown = Tag {
            record: 2,
            number: 200,
        };
        assert_eq!((unknown.name(), unknown.maximum()), (None, None));
    }

    fn streams() -> impl Strategy<Value = Iim> {
        let one = (
            any::<u8>(),
            any::<u8>(),
            proptest::collection::vec(any::<u8>(), 0..64),
        )
            .prop_map(|(record, number, value)| dataset(record, number, &value));
        let long = (any::<u8>(), 32_700_usize..32_800)
            .prop_map(|(number, length)| dataset(2, number, &vec![0xA5; length]));
        (
            proptest::collection::vec(one, 0..12),
            proptest::option::of(long),
            0_usize..4,
        )
            .prop_map(|(mut datasets, long, padding)| {
                datasets.extend(long);
                Iim { datasets, padding }
            })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-METADATA-13. Technique: property. Oracle: relation.
        #[test]
        fn every_stream_written_reads_back_as_itself(iim in streams()) {
            prop_assert_eq!(read(&iim.written()), Ok(iim));
        }

        /// Verifies: REQ-METADATA-20. Technique: property. Oracle: invariant.
        #[test]
        fn any_bytes_read_to_a_stream_or_a_refusal(
            bytes in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            if let Ok(iim) = read(&bytes) {
                prop_assert_eq!(read(&iim.written()), Ok(iim));
            }
            let marked: Vec<u8> = bytes.chunks(6).flat_map(|chunk| [&[0x1C][..], chunk].concat()).collect();
            if let Ok(iim) = read(&marked) {
                prop_assert_eq!(read(&iim.written()), Ok(iim));
            }
        }
    }
}

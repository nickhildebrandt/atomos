// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s`: `crates/s3s/src/xml/generated.rs`; a part's number held to
//! S3's range and the body bounded.
//!
//! `CompleteMultipartUpload`'s body: the parts an object is made of, each
//! by its number and the entity tag its upload answered, with the
//! checksum of the part where the client asked for one, as s3s's
//! generated readers of `CompletedMultipartUpload` and `CompletedPart`
//! read them.
//!
//! A part's number is S3's, 1 to 10,000; whether the parts stand in
//! ascending order and name uploaded parts is the upload's to judge
//! (`InvalidPartOrder`, `InvalidPart`), which knows them. A checksum is
//! kept as its text, base64 as the client wrote it: its algorithm checks
//! it against the part's (roadmap M23.2).

use super::{Error, bounds, document, judged, required, text};
use crate::etag::{self, EntityTag};

/// The most parts an upload has, as S3 allows.
pub const MOST_PARTS: usize = 10_000;

/// What may be read: ten thousand parts, each a number, an entity tag and
/// a checksum or two of under a hundred bytes with their markup -- under
/// 600 bytes a part, 6 MB in all, in 8 MiB; and eight elements a part,
/// which a part of more checksums than a client sends overruns.
const BOUNDS: atomos_xml::Bounds = bounds(8 * 1024 * 1024, 81_920);

/// The checksums a part may carry, by element: what the Smithy model's
/// `CompletedPart` names, in its order.
const CHECKSUMS: [&str; 10] = [
    "ChecksumCRC32",
    "ChecksumCRC32C",
    "ChecksumCRC64NVME",
    "ChecksumSHA1",
    "ChecksumSHA256",
    "ChecksumSHA512",
    "ChecksumMD5",
    "ChecksumXXHASH64",
    "ChecksumXXHASH3",
    "ChecksumXXHASH128",
];

/// One part of the object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    /// Its number: 1 to 10,000.
    pub number: u16,
    /// The entity tag its upload answered.
    pub entity_tag: EntityTag,
    /// Its checksums, each by its element's name -- `ChecksumCRC32` --
    /// and its text, in the order the model names them.
    pub checksums: Vec<(&'static str, String)>,
}

/// A `<CompleteMultipartUpload>` body: its parts, in the order written,
/// one at least.
///
/// # Errors
///
/// [`Error`]: no XML within the bounds, an element the shape does not
/// have, no part or more than [`MOST_PARTS`], a part's number outside 1 to
/// 10,000, and an entity tag that is no tag.
pub fn read(input: &[u8]) -> Result<Vec<Part>, Error> {
    let root = document(input, &BOUNDS, "CompleteMultipartUpload")?;
    let listed = judged(&root, "CompleteMultipartUpload", &["Part"], &[])?;
    if listed.is_empty() {
        return Err(Error::Missing {
            inside: "CompleteMultipartUpload",
            element: "Part",
        });
    }
    if listed.len() > MOST_PARTS {
        return Err(Error::Many {
            element: "Part",
            most: MOST_PARTS,
        });
    }
    listed
        .iter()
        .map(|part| {
            let mut known = vec!["PartNumber", "ETag"];
            known.extend(CHECKSUMS);
            judged(part, "Part", &known, &[])?;
            let number = required(part, "Part", "PartNumber")?
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|number| (1..=10_000).contains(number))
                .ok_or(Error::Value {
                    element: "PartNumber",
                })?;
            let entity_tag =
                etag::read(required(part, "Part", "ETag")?.trim()).map_err(Error::EntityTag)?;
            let mut checksums = Vec::new();
            for name in CHECKSUMS {
                if let Some(value) = text(part, "Part", name)? {
                    checksums.push((name, value.trim().to_owned()));
                }
            }
            Ok(Part {
                number,
                entity_tag,
                checksums,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{MOST_PARTS, Part, read};
    use crate::etag;

    // Partition: S3's documented example, and a part with its checksums
    // (oracle: the CompleteMultipartUpload API reference).
    #[test]
    fn s3_s_example_reads_as_its_parts() {
        let body = br#"<CompleteMultipartUpload xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Part>
    <PartNumber>1</PartNumber>
    <ETag>"a54357aff0632cce46d942af68356b38"</ETag>
  </Part>
  <Part>
    <ETag>&quot;0c78aef83f66abc1fa1e8477f296d394&quot;</ETag>
    <PartNumber> 10000 </PartNumber>
    <ChecksumSHA256>n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=</ChecksumSHA256>
    <ChecksumCRC32>AAAAAA==</ChecksumCRC32>
  </Part>
</CompleteMultipartUpload>"#;
        let read = read(body).expect("read");
        assert_eq!(
            read,
            vec![
                Part {
                    number: 1,
                    entity_tag: etag::read("\"a54357aff0632cce46d942af68356b38\"").expect("a tag"),
                    checksums: Vec::new(),
                },
                Part {
                    number: 10_000,
                    entity_tag: etag::read("\"0c78aef83f66abc1fa1e8477f296d394\"").expect("a tag"),
                    checksums: vec![
                        ("ChecksumCRC32", "AAAAAA==".to_owned()),
                        (
                            "ChecksumSHA256",
                            "n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=".to_owned()
                        ),
                    ],
                },
            ]
        );
    }

    // Boundary: a part's number 1 and 10,000 are read, 0 and 10,001 and
    // what is no number refused.
    #[test]
    fn a_part_s_number_is_held_to_one_to_ten_thousand() {
        let body = |number: &str| {
            format!(
                "<CompleteMultipartUpload><Part><PartNumber>{number}</PartNumber><ETag>\"e\"</ETag></Part></CompleteMultipartUpload>"
            )
        };
        assert!(read(body("1").as_bytes()).is_ok());
        assert!(read(body("10000").as_bytes()).is_ok());
        for refused in ["0", "10001", "-1", "one", "", "99999999999"] {
            let refused = read(body(refused).as_bytes()).expect_err("refused");
            assert_eq!(
                refused.to_string(),
                "<PartNumber> holds a value it does not take"
            );
        }
    }

    // Boundary: ten thousand parts are read, one more refused.
    #[test]
    fn ten_thousand_parts_are_read_and_one_more_is_refused() {
        let body = |count: usize| {
            let parts: String = (1..=count)
                .map(|number| {
                    let number = number.min(10_000);
                    format!("<Part><PartNumber>{number}</PartNumber><ETag>\"e\"</ETag></Part>")
                })
                .collect::<Vec<_>>()
                .concat();
            format!("<CompleteMultipartUpload>{parts}</CompleteMultipartUpload>")
        };
        assert_eq!(
            read(body(MOST_PARTS).as_bytes()).expect("read").len(),
            MOST_PARTS
        );
        let refused = read(body(MOST_PARTS + 1).as_bytes()).expect_err("too many");
        assert_eq!(refused.to_string(), "the body holds more than 10000 <Part>");
    }

    // Partition: every other refusal.
    #[test]
    fn completions_that_do_not_read_are_refused_by_name() {
        let refused = |body: &[u8]| read(body).expect_err("refused").to_string();
        assert_eq!(
            refused(b"<CompleteMultipartUpload/>"),
            "<CompleteMultipartUpload> holds no <Part>"
        );
        assert_eq!(
            refused(b"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber></Part></CompleteMultipartUpload>"),
            "<Part> holds no <ETag>"
        );
        assert_eq!(
            refused(b"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>\"\n\"</ETag></Part></CompleteMultipartUpload>"),
            "an entity tag is refused"
        );
        assert_eq!(
            refused(b"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>\"e\"</ETag><ChecksumADLER32>x</ChecksumADLER32></Part></CompleteMultipartUpload>"),
            "<Part> holds <ChecksumADLER32>, which it does not have"
        );
    }
}

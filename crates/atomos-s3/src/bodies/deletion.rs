// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s`: `crates/s3s/src/xml/generated.rs`; at most a thousand
//! objects, and an object's version refused.
//!
//! `DeleteObjects`' body, `<Delete>`: the objects to delete, at most a
//! thousand, each by its key and, for a conditional delete, its entity
//! tag; and whether the answer leaves out what was deleted (`<Quiet>`), as
//! s3s's generated readers of `Delete` and `ObjectIdentifier` read them.
//!
//! An object's version is refused: atomos keeps none (S3 Q10). Its
//! `LastModifiedTime` and `Size`, the conditions S3 takes for directory
//! buckets alone, are refused as well.

use super::{Error, Space, bounds, document, judged, required, text};
use crate::address::Key;
use crate::etag::{self, EntityTag};

/// The most objects one body deletes, as S3 allows.
pub const MOST_OBJECTS: usize = 1000;

/// What may be read: a thousand objects of 1,024-byte keys, each byte
/// written as a character reference of up to six bytes, with room for
/// the markup; and six elements an object at the most.
const BOUNDS: atomos_xml::Bounds = bounds(8 * 1024 * 1024, 8 * 1024);

/// One object to delete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    /// Its key, as written: not trimmed, since a key may begin or end with
    /// white space.
    pub key: Key,
    /// The entity tag it must have to be deleted, if the delete is
    /// conditional.
    pub entity_tag: Option<EntityTag>,
}

/// A `<Delete>` body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deletion {
    /// The objects, in the order written: one at least.
    pub objects: Vec<Object>,
    /// Whether the answer names only what could not be deleted.
    pub quiet: bool,
}

/// A `<Delete>` body.
///
/// # Errors
///
/// [`Error`]: no XML within the bounds, no object or more than
/// [`MOST_OBJECTS`], an element `<Delete>` or `<Object>` does not have or
/// one atomos does not serve, a key that is no key, an entity tag that is
/// no tag, and a `<Quiet>` that is neither `true` nor `false`.
pub fn read(input: &[u8]) -> Result<Deletion, Error> {
    let root = document(input, &BOUNDS, "Delete")?;
    let children = judged(&root, "Delete", &["Object", "Quiet"], &[])?;
    let quiet = match text(&root, "Delete", "Quiet")?.map(str::trim) {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => return Err(Error::Value { element: "Quiet" }),
    };
    let listed: Vec<_> = children
        .iter()
        .filter(|child| child.is(Space::S3, "Object"))
        .collect();
    if listed.is_empty() {
        return Err(Error::Missing {
            inside: "Delete",
            element: "Object",
        });
    }
    if listed.len() > MOST_OBJECTS {
        return Err(Error::Many {
            element: "Object",
            most: MOST_OBJECTS,
        });
    }
    let objects = listed
        .into_iter()
        .map(|object| {
            judged(
                object,
                "Object",
                &["Key", "ETag"],
                &[
                    ("VersionId", "atomos keeps no versions"),
                    ("LastModifiedTime", "a condition of directory buckets"),
                    ("Size", "a condition of directory buckets"),
                ],
            )?;
            let key = required(object, "Object", "Key")?
                .parse()
                .map_err(Error::Key)?;
            let entity_tag = text(object, "Object", "ETag")?
                .map(|tag| etag::read(tag.trim()).map_err(Error::EntityTag))
                .transpose()?;
            Ok(Object { key, entity_tag })
        })
        .collect::<Result<_, Error>>()?;
    Ok(Deletion { objects, quiet })
}

#[cfg(test)]
mod tests {
    use super::{Deletion, MOST_OBJECTS, Object, read};
    use crate::bodies::Error;
    use crate::etag;

    fn object(key: &str) -> Object {
        Object {
            key: key.parse().expect("a key"),
            entity_tag: None,
        }
    }

    // Partition: S3's documented example, in S3's namespace and in none
    // (oracle: the DeleteObjects API reference's request body).
    #[test]
    fn s3_s_example_reads_in_its_namespace_and_in_none() {
        let namespaced = br#"<?xml version="1.0" encoding="UTF-8"?>
<Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Object><Key>sample1.txt</Key></Object>
  <Object><Key> spaced key </Key><ETag>"abc"</ETag></Object>
  <Quiet>true</Quiet>
</Delete>"#;
        let expected = Deletion {
            objects: vec![
                object("sample1.txt"),
                Object {
                    key: " spaced key ".parse().expect("a key"),
                    entity_tag: Some(etag::read("\"abc\"").expect("a tag")),
                },
            ],
            quiet: true,
        };
        assert_eq!(read(namespaced).expect("read"), expected);
        let plain = b"<Delete><Object><Key>a</Key></Object><Quiet> false </Quiet></Delete>";
        assert_eq!(
            read(plain).expect("read"),
            Deletion {
                objects: vec![object("a")],
                quiet: false
            }
        );
        let quiet_absent = b"<Delete><Object><Key>a&amp;b</Key></Object></Delete>";
        assert!(!read(quiet_absent).expect("read").quiet);
        assert_eq!(
            read(quiet_absent).expect("read").objects,
            vec![object("a&b")]
        );
    }

    // Boundary: a thousand objects are read, a thousand and one refused.
    #[test]
    fn a_thousand_objects_are_read_and_one_more_is_refused() {
        let body = |count: usize| {
            let objects: String = (0..count)
                .map(|at| format!("<Object><Key>{at}</Key></Object>"))
                .collect::<Vec<_>>()
                .concat();
            format!("<Delete>{objects}</Delete>")
        };
        assert_eq!(
            read(body(MOST_OBJECTS).as_bytes())
                .expect("read")
                .objects
                .len(),
            MOST_OBJECTS
        );
        let refused = read(body(MOST_OBJECTS + 1).as_bytes()).expect_err("too many");
        assert_eq!(
            refused.to_string(),
            "the body holds more than 1000 <Object>"
        );
    }

    // Partition: every refusal of a `<Delete>`.
    #[test]
    fn deletes_atomos_cannot_serve_as_written_are_refused_by_name() {
        let refused = |body: &[u8]| read(body).expect_err("refused").to_string();
        assert_eq!(refused(b"<Delete/>"), "<Delete> holds no <Object>");
        assert_eq!(
            refused(b"<Delete><Object><Key>a</Key><VersionId>1</VersionId></Object></Delete>"),
            "<VersionId> is not served: atomos keeps no versions"
        );
        assert_eq!(
            refused(b"<Delete><Object><Key>a</Key><Size>1</Size></Object></Delete>"),
            "<Size> is not served: a condition of directory buckets"
        );
        assert_eq!(
            refused(b"<Delete><Object><Name>a</Name></Object></Delete>"),
            "<Object> holds <Name>, which it does not have"
        );
        assert_eq!(
            refused(b"<Delete><Object/></Delete>"),
            "<Object> holds no <Key>"
        );
        assert_eq!(
            refused(b"<Delete><Object><Key>a</Key><Key>b</Key></Object></Delete>"),
            "<Object> holds <Key> more than once"
        );
        assert_eq!(
            refused(b"<Delete><Object><Key></Key></Object></Delete>"),
            "an object's key is refused"
        );
        assert_eq!(
            refused(b"<Delete><Object><Key>a</Key><ETag>a b</ETag></Object></Delete>"),
            "an entity tag is refused"
        );
        assert_eq!(
            refused(b"<Delete><Object><Key>a</Key></Object><Quiet>yes</Quiet></Delete>"),
            "<Quiet> holds a value it does not take"
        );
        assert_eq!(
            refused(b"<Delete><Object><Key>k</Key><ETag><Foo/>\"abc\"</ETag></Object></Delete>"),
            "<ETag> holds <Foo>, which it does not have"
        );
        assert!(matches!(
            read(b"<Delete><Object><Key>a</Key></Object><Quiet>1</Quiet><Quiet>1</Quiet></Delete>"),
            Err(Error::Repeated { .. })
        ));
    }
}

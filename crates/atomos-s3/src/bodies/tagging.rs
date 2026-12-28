// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s`: `crates/s3s/src/xml/generated.rs`; bounded by S3's own
//! bounds.
//!
//! `PutObjectTagging`'s body, `<Tagging>`: an object's tags, at most ten,
//! each a key and a value. s3s's generated readers of `Tagging`, `TagSet`
//! and `Tag` bound none of them; the bounds are S3's own (the user guide's
//! "Categorizing your storage using tags"): a key of 1 to 128 characters,
//! a value of up to
//! 256, each of letters, numbers, spaces and `+ - = . _ : / @`, no key
//! twice, and none beginning `aws:`, which AWS reserves.

use super::{Error, abridged, bounds, document, judged, once, required};

/// The most tags an object has, as S3 allows.
pub const MOST_TAGS: usize = 10;

/// The longest key, in characters.
const LONGEST_KEY: usize = 128;

/// The longest value, in characters.
const LONGEST_VALUE: usize = 256;

/// What may be read: ten tags of S3's longest key and value, each
/// character written as a reference of up to ten bytes, in 64 KiB; and
/// room for a few more tags than allowed, so that too many is said as
/// such.
const BOUNDS: atomos_xml::Bounds = bounds(64 * 1024, 128);

/// One tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag {
    /// Its key: 1 to 128 characters.
    pub key: String,
    /// Its value: up to 256 characters.
    pub value: String,
}

/// A `<Tagging>` body: the tags, in the order written, no key twice.
///
/// # Errors
///
/// [`Error`]: no XML within the bounds, an element the shape does not
/// have, more than [`MOST_TAGS`] tags, a key or value of a length or a
/// character S3 does not allow, a key that begins `aws:`, and a key
/// given twice.
pub fn read(input: &[u8]) -> Result<Vec<Tag>, Error> {
    let root = document(input, &BOUNDS, "Tagging")?;
    judged(&root, "Tagging", &["TagSet"], &[])?;
    let set = once(&root, "Tagging", "TagSet")?.ok_or(Error::Missing {
        inside: "Tagging",
        element: "TagSet",
    })?;
    let listed = judged(set, "TagSet", &["Tag"], &[])?;
    if listed.len() > MOST_TAGS {
        return Err(Error::Many {
            element: "Tag",
            most: MOST_TAGS,
        });
    }
    let mut tags: Vec<Tag> = Vec::with_capacity(listed.len());
    for tag in listed {
        judged(tag, "Tag", &["Key", "Value"], &[])?;
        let key = required(tag, "Tag", "Key")?;
        let value = required(tag, "Tag", "Value")?;
        let key_length = key.chars().count();
        if !(1..=LONGEST_KEY).contains(&key_length) || !allowed(key) || key.starts_with("aws:") {
            return Err(Error::Value { element: "Key" });
        }
        if value.chars().count() > LONGEST_VALUE || !allowed(value) {
            return Err(Error::Value { element: "Value" });
        }
        if tags.iter().any(|known| known.key == key) {
            return Err(Error::DuplicateTag { key: abridged(key) });
        }
        tags.push(Tag {
            key: key.to_owned(),
            value: value.to_owned(),
        });
    }
    Ok(tags)
}

/// Whether every character of `text` is one a tag may hold: a letter, a
/// number, a space, or one of `+ - = . _ : / @`.
fn allowed(text: &str) -> bool {
    text.chars().all(|character| {
        character.is_alphanumeric() || character == ' ' || "+-=._:/@".contains(character)
    })
}

#[cfg(test)]
mod tests {
    use super::{MOST_TAGS, Tag, read};

    fn tag(key: &str, value: &str) -> Tag {
        Tag {
            key: key.to_owned(),
            value: value.to_owned(),
        }
    }

    fn body(tags: &[(&str, &str)]) -> String {
        let tags = tags
            .iter()
            .map(|(key, value)| format!("<Tag><Key>{key}</Key><Value>{value}</Value></Tag>"))
            .collect::<Vec<_>>()
            .concat();
        format!(
            "<Tagging xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><TagSet>{tags}</TagSet></Tagging>"
        )
    }

    // Partition: S3's example, an empty set, and every character a tag may
    // hold (oracle: the PutObjectTagging reference and the user guide's
    // character set).
    #[test]
    fn tags_s3_allows_are_read_in_their_order() {
        assert_eq!(
            read(body(&[("Key4", "Value4"), ("Key3", "")]).as_bytes()).expect("read"),
            vec![tag("Key4", "Value4"), tag("Key3", "")]
        );
        assert_eq!(read(body(&[]).as_bytes()).expect("read"), Vec::new());
        assert_eq!(
            read(body(&[("\u{e4} +-=._:/@ 1", "\u{4e2d} v")]).as_bytes()).expect("read"),
            vec![tag("\u{e4} +-=._:/@ 1", "\u{4e2d} v")]
        );
    }

    // Boundary: ten tags, a key of 128 characters and a value of 256 are
    // read; one more of each is refused.
    #[test]
    fn the_bounds_of_s3_s_tags_hold_at_their_edges() {
        let keys: Vec<String> = (0..=MOST_TAGS).map(|at| format!("k{at}")).collect();
        let pairs: Vec<(&str, &str)> = keys.iter().map(|key| (key.as_str(), "v")).collect();
        assert_eq!(
            read(body(&pairs[..MOST_TAGS]).as_bytes())
                .expect("read")
                .len(),
            MOST_TAGS
        );
        let refused = read(body(&pairs).as_bytes()).expect_err("eleven");
        assert_eq!(refused.to_string(), "the body holds more than 10 <Tag>");

        let key = "\u{e4}".repeat(128);
        let value = "v".repeat(256);
        assert!(read(body(&[(&key, &value)]).as_bytes()).is_ok());
        let refused = read(body(&[(&format!("{key}a"), "v")]).as_bytes()).expect_err("long key");
        assert_eq!(refused.to_string(), "<Key> holds a value it does not take");
        let refused =
            read(body(&[("k", &format!("{value}v"))]).as_bytes()).expect_err("long value");
        assert_eq!(
            refused.to_string(),
            "<Value> holds a value it does not take"
        );
    }

    // Partition: every other refusal.
    #[test]
    fn tags_s3_does_not_allow_are_refused() {
        let refused = |text: &str| read(text.as_bytes()).expect_err("refused").to_string();
        assert_eq!(
            refused(&body(&[("", "v")])),
            "<Key> holds a value it does not take"
        );
        assert_eq!(
            refused(&body(&[("aws:k", "v")])),
            "<Key> holds a value it does not take"
        );
        assert_eq!(
            refused(&body(&[("k!", "v")])),
            "<Key> holds a value it does not take"
        );
        assert_eq!(
            refused(&body(&[("k", "v#")])),
            "<Value> holds a value it does not take"
        );
        assert_eq!(
            refused(&body(&[("k", "1"), ("k", "2")])),
            "two tags have the key `k`"
        );
        assert_eq!(refused("<Tagging/>"), "<Tagging> holds no <TagSet>");
        assert_eq!(
            refused("<Tagging><TagSet><Tag><Key>k</Key></Tag></TagSet></Tagging>"),
            "<Tag> holds no <Value>"
        );
        assert_eq!(
            refused("<Tagging><TagSet><Other/></TagSet></Tagging>"),
            "<TagSet> holds <Other>, which it does not have"
        );
    }
}

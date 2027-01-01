// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s`: `crates/s3s/src/dto/etag.rs`,
//! `crates/s3s/src/dto/etag_condition.rs`; a tag held to RFC 9110's `etagc`.
//!
//! An entity tag (RFC 9110 section 8.8.3) and the conditions of
//! `If-Match` and `If-None-Match` (sections 13.1.1 and 13.1.2), with S3's
//! `x-amz-copy-source-if-match` and `-if-none-match` read the same way. A
//! condition is a list of tags, as s3s pull request 946 reads one.
//!
//! What changed against upstream, and why:
//!
//! - An opaque tag holds RFC 9110's `etagc` alone -- `!`, `#` to `~` --
//!   where upstream took any byte from space up but DEL, a quote and a
//!   space among them, so that a tag it read could not be written back.
//!   Bytes past ASCII (the RFC's `obs-text`) are refused: no client sends
//!   them, and a tag is text here.
//! - An unquoted tag of letters, digits and `-` is still read, as a strong
//!   tag, because S3 reads one so (upstream kept it for the same reason);
//!   it is written back quoted.
//! - A list's empty elements are passed over, as RFC 9110 section 5.6.1
//!   asks of a list's reader, where upstream refused them; a comma inside
//!   a tag's quotes is the tag's, as upstream reads it; `*` inside a
//!   list is refused, as the grammar `"*" / #entity-tag` has it, where
//!   upstream read the whole list as `*`.

use std::fmt;

/// An entity tag: its opaque text, and whether it is weak.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EntityTag {
    /// The text between the quotes, each character an `etagc`.
    opaque: String,
    /// Whether it is weak (`W/`).
    weak: bool,
}

atomos_error::error! {
    /// Why a value is no entity tag, or no list of them.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A character an opaque tag cannot hold: a quote, a space, a control
        /// character or one past ASCII.
        #[error("an entity tag holds a character RFC 9110 does not allow in one")]
        Character,
        /// Not a quoted tag, a weak one, or S3's unquoted form.
        #[error("the value is no entity tag as RFC 9110 writes one")]
        Malformed,
        /// A condition of no tag at all.
        #[error("the condition names no entity tag")]
        Empty,
    }
}

impl EntityTag {
    /// A strong tag of `opaque`, as S3 makes one: the MD5 of an object in
    /// hexadecimal, or the multipart form `<md5>-<parts>`.
    ///
    /// # Errors
    ///
    /// [`Error::Character`] where `opaque` holds a character no tag can.
    pub fn strong(opaque: &str) -> Result<Self, Error> {
        opaque_of(opaque).map(|opaque| Self {
            opaque,
            weak: false,
        })
    }

    /// Its opaque text, without quotes.
    #[must_use]
    pub fn opaque(&self) -> &str {
        &self.opaque
    }

    /// Whether it is weak.
    #[must_use]
    pub fn is_weak(&self) -> bool {
        self.weak
    }

    /// The strong comparison (RFC 9110 section 8.8.3.2): both strong and
    /// the same text.
    #[must_use]
    pub fn matches_strongly(&self, other: &Self) -> bool {
        !self.weak && !other.weak && self.opaque == other.opaque
    }

    /// The weak comparison: the same text, whether or not either is weak.
    #[must_use]
    pub fn matches_weakly(&self, other: &Self) -> bool {
        self.opaque == other.opaque
    }
}

impl fmt::Display for EntityTag {
    /// The tag as an `ETag` header writes it: quoted, `W/` before a weak
    /// one.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let weak = if self.weak { "W/" } else { "" };
        write!(formatter, "{weak}\"{}\"", self.opaque)
    }
}

/// An opaque tag's text, each character an `etagc`: `!` or `#` to `~`.
fn opaque_of(text: &str) -> Result<String, Error> {
    if text
        .bytes()
        .all(|byte| byte == b'!' || (b'#'..=b'~').contains(&byte))
    {
        Ok(text.to_owned())
    } else {
        Err(Error::Character)
    }
}

/// An entity tag as a header writes one: `"<opaque>"`, `W/"<opaque>"`, or
/// S3's unquoted form of letters, digits and `-`, read as strong.
///
/// # Errors
///
/// [`Error`]: a value of none of these forms, or a tag with a character
/// no opaque tag holds.
pub fn read(value: &str) -> Result<EntityTag, Error> {
    let (weak, quoted) = match value.strip_prefix("W/") {
        Some(rest) => (true, rest),
        None => (false, value),
    };
    if let Some(inner) = quoted
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    {
        return opaque_of(inner).map(|opaque| EntityTag { opaque, weak });
    }
    if !weak
        && !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Ok(EntityTag {
            opaque: value.to_owned(),
            weak: false,
        });
    }
    Err(Error::Malformed)
}

/// What an `If-Match` or `If-None-Match` asks of the current tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    /// `*`: any current representation.
    Any,
    /// One or more tags, in the order written.
    Tags(Vec<EntityTag>),
}

impl Condition {
    /// An `If-Match` or `If-None-Match` value: `*`, or a list of entity tags
    /// (RFC 9110 section 13.1.1), the list's empty elements and the space
    /// around its elements passed over (section 5.6.1). The list is split at
    /// each comma outside a tag's quotes: a comma is an `etagc`, and a tag may
    /// hold one.
    ///
    /// # Errors
    ///
    /// [`Error`]: a list of no tag, an element that is no tag -- a quote left
    /// open among them -- or `*` among other elements.
    pub fn read(value: &str) -> Result<Self, Error> {
        let trimmed = value.trim_matches(is_space);
        if trimmed == "*" {
            return Ok(Self::Any);
        }
        let mut tags = Vec::new();
        let mut quoted = false;
        let mut start = 0;
        for (at, character) in trimmed.char_indices() {
            match character {
                '"' => quoted = !quoted,
                ',' if !quoted => {
                    element(&trimmed[start..at], &mut tags)?;
                    start = at + 1;
                }
                _ => {}
            }
        }
        element(&trimmed[start..], &mut tags)?;
        if tags.is_empty() {
            return Err(Error::Empty);
        }
        Ok(Self::Tags(tags))
    }

    /// Whether `If-Match` holds for a representation whose tag is
    /// `current`: `*`, or a tag that matches it strongly (RFC 9110 section
    /// 13.1.1).
    #[must_use]
    pub fn matches_strongly(&self, current: &EntityTag) -> bool {
        match self {
            Self::Any => true,
            Self::Tags(tags) => tags.iter().any(|tag| tag.matches_strongly(current)),
        }
    }

    /// Whether `If-None-Match` finds a match for a representation whose
    /// tag is `current`: `*`, or a tag that matches it weakly (RFC 9110
    /// section 13.1.2) -- the condition then is false.
    #[must_use]
    pub fn matches_weakly(&self, current: &EntityTag) -> bool {
        match self {
            Self::Any => true,
            Self::Tags(tags) => tags.iter().any(|tag| tag.matches_weakly(current)),
        }
    }
}

impl fmt::Display for Condition {
    /// The header's value: `*`, or the tags with `, ` between.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => formatter.write_str("*"),
            Self::Tags(tags) => {
                for (at, tag) in tags.iter().enumerate() {
                    if at > 0 {
                        formatter.write_str(", ")?;
                    }
                    write!(formatter, "{tag}")?;
                }
                Ok(())
            }
        }
    }
}

/// A list's element, read onto `tags` unless it is empty.
fn element(text: &str, tags: &mut Vec<EntityTag>) -> Result<(), Error> {
    let text = text.trim_matches(is_space);
    if !text.is_empty() {
        tags.push(read(text)?);
    }
    Ok(())
}

/// Whether `character` is optional white space (RFC 9110 section 5.6.3).
fn is_space(character: char) -> bool {
    character == ' ' || character == '\t'
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Condition, EntityTag, Error, read};

    fn tag(opaque: &str, weak: bool) -> EntityTag {
        EntityTag {
            opaque: opaque.to_owned(),
            weak,
        }
    }

    // Partition: the three forms a tag is written in (oracle: RFC 9110
    // section 8.8.3, and S3's unquoted form).
    #[test]
    fn a_strong_a_weak_and_an_unquoted_tag_read_as_what_they_name() {
        assert_eq!(read("\"abc\""), Ok(tag("abc", false)));
        assert_eq!(read("W/\"abc\""), Ok(tag("abc", true)));
        assert_eq!(
            read("9b2cf535f27731c974343645a3985328-2"),
            Ok(tag("9b2cf535f27731c974343645a3985328-2", false))
        );
        assert_eq!(read("\"\""), Ok(tag("", false)));
    }

    // Partition: what is no tag, and an opaque text of a character no
    // `etagc` is (oracle: the grammar's character set).
    #[test]
    fn values_of_no_tag_s_form_or_with_a_character_no_tag_holds_are_refused() {
        for malformed in ["", "\"abc", "abc\"", "W/abc", "W/", "a b", "a_b", "\""] {
            assert_eq!(read(malformed), Err(Error::Malformed), "{malformed:?}");
        }
        for character in [
            "\"a\"b\"",
            "\"a b\"",
            "\"a\u{7f}\"",
            "\"\u{e9}\"",
            "\"a\tb\"",
        ] {
            assert_eq!(read(character), Err(Error::Character), "{character:?}");
        }
        assert_eq!(EntityTag::strong("a b"), Err(Error::Character));
    }

    // Boundary: the edges of `etagc` -- `!`, `#`, `~` held; space, `"`
    // and DEL not.
    #[test]
    fn the_edges_of_the_tag_character_set_are_held_and_their_neighbours_refused() {
        assert_eq!(read("\"!#~\""), Ok(tag("!#~", false)));
        for neighbour in [" ", "\"", "\u{7f}"] {
            assert_eq!(EntityTag::strong(neighbour), Err(Error::Character));
        }
    }

    // Combinatorial: strong and weak comparison over every pairing of
    // strength (oracle: RFC 9110 section 8.8.3.2's table).
    #[test]
    fn the_comparisons_follow_rfc_9110_s_table() {
        let cases = [
            (tag("1", true), tag("1", true), false, true),
            (tag("1", true), tag("2", true), false, false),
            (tag("1", true), tag("1", false), false, true),
            (tag("1", false), tag("1", false), true, true),
        ];
        for (one, other, strong, weak) in cases {
            assert_eq!(one.matches_strongly(&other), strong, "{one} {other}");
            assert_eq!(one.matches_weakly(&other), weak, "{one} {other}");
        }
        let made = EntityTag::strong("d41d8cd98f00b204e9800998ecf8427e").expect("a tag");
        assert_eq!(made.opaque(), "d41d8cd98f00b204e9800998ecf8427e");
        assert!(!made.is_weak());
        assert!(tag("x", true).is_weak());
    }

    // Partition: `*`, one tag, a list with space and empty elements
    // (s3s pull request 946; RFC 9110 section 5.6.1).
    #[test]
    fn a_condition_reads_as_any_or_as_its_list_of_tags() {
        assert_eq!(Condition::read(" * "), Ok(Condition::Any));
        assert_eq!(
            Condition::read("\"a\""),
            Ok(Condition::Tags(vec![tag("a", false)]))
        );
        assert_eq!(
            Condition::read(" \"a\" ,, W/\"b\",\t,c-1 "),
            Ok(Condition::Tags(vec![
                tag("a", false),
                tag("b", true),
                tag("c-1", false)
            ]))
        );
        assert_eq!(
            Condition::read("\"a,b\", W/\",\""),
            Ok(Condition::Tags(vec![tag("a,b", false), tag(",", true)]))
        );
    }

    // Partition: a list of nothing, `*` among tags, and a bad element.
    #[test]
    fn a_condition_of_no_tag_of_a_star_among_tags_or_of_a_bad_tag_is_refused() {
        assert_eq!(Condition::read(""), Err(Error::Empty));
        assert_eq!(Condition::read(" , ,"), Err(Error::Empty));
        assert_eq!(Condition::read("\"a\", *"), Err(Error::Malformed));
        assert_eq!(Condition::read("\"a\", \"b c\""), Err(Error::Character));
        assert_eq!(Condition::read("\"a, b"), Err(Error::Malformed));
        assert_eq!(
            Error::Empty.to_string(),
            "the condition names no entity tag"
        );
    }

    // Decision table: If-Match is strong, If-None-Match weak, and `*`
    // matches every current tag (oracle: RFC 9110 sections 13.1.1, 13.1.2).
    #[test]
    fn if_match_compares_strongly_and_if_none_match_weakly() {
        let current = tag("1", false);
        let listed = Condition::Tags(vec![tag("0", false), tag("1", true)]);
        assert!(!listed.matches_strongly(&current));
        assert!(listed.matches_weakly(&current));
        assert!(Condition::Any.matches_strongly(&current));
        assert!(Condition::Any.matches_weakly(&tag("1", true)));
        let exact = Condition::Tags(vec![tag("1", false)]);
        assert!(exact.matches_strongly(&current));
        assert!(!Condition::Tags(vec![tag("2", false)]).matches_weakly(&current));
    }

    // The values written, as headers write them.
    #[test]
    fn tags_and_conditions_are_written_as_their_headers_write_them() {
        assert_eq!(tag("a", false).to_string(), "\"a\"");
        assert_eq!(tag("a", true).to_string(), "W/\"a\"");
        assert_eq!(Condition::Any.to_string(), "*");
        assert_eq!(
            Condition::Tags(vec![tag("a", false), tag("b", true)]).to_string(),
            "\"a\", W/\"b\""
        );
    }

    fn tags() -> impl Strategy<Value = EntityTag> {
        ("[!#-~]{0,40}", any::<bool>()).prop_map(|(opaque, weak)| EntityTag { opaque, weak })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        // Property: a tag written reads as itself.
        #[test]
        fn a_tag_written_reads_as_itself(written in tags()) {
            prop_assert_eq!(read(&written.to_string()), Ok(written));
        }

        // Property: a condition written reads as itself.
        #[test]
        fn a_condition_written_reads_as_itself(listed in proptest::collection::vec(tags(), 1..8)) {
            let condition = Condition::Tags(listed);
            prop_assert_eq!(Condition::read(&condition.to_string()), Ok(condition));
        }

        // Property: any text read as a condition is written as one that
        // reads the same.
        #[test]
        fn any_condition_read_is_written_as_one_that_reads_the_same(text in "[ ,*W/\"a-c!~-]{0,40}|.{0,200}") {
            if let Ok(condition) = Condition::read(&text) {
                prop_assert_eq!(Condition::read(&condition.to_string()), Ok(condition));
            }
        }
    }
}

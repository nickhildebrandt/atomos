// SPDX-License-Identifier: Apache-2.0

//! A name a feed lists, or a configuration allows: a DNS name of two labels
//! at least, in lower case, held to what a zone can say of it.
//!
//! What a feed may list is narrower than what DNS allows, on purpose. A
//! label of letters, digits, hyphens and underscores -- the last for the
//! service names some malware hides under -- at most 63 of them, at most 253
//! in all; two labels at least, so that no feed blocks a whole top-level
//! domain; no address written as a name; and nothing a zone file reads as
//! more than a name -- a wildcard, a space, a parenthesis, a semicolon.
//! Upper case is read as lower: DNS compares names without it.

use std::fmt;

/// A name, checked.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(pub(crate) String);

impl Name {
    /// The name, in lower case, without a final dot.
    #[must_use]
    pub fn as_text(&self) -> &str {
        &self.0
    }

    /// Whether this name is `other` or lies below it.
    #[must_use]
    pub fn is_within(&self, other: &Self) -> bool {
        self.0 == other.0
            || self
                .0
                .strip_suffix(&other.0)
                .is_some_and(|before| before.ends_with('.'))
    }
}

impl fmt::Display for Name {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

atomos_error::error! {
    /// Why a text is no name.
    #[error("{text:?} is no name a feed lists: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// The text, as it was.
        pub text: String,
        /// What is wrong with it.
        pub why: &'static str,
    }
}

/// The longest name DNS carries, without its final dot.
const LONGEST: usize = 253;

/// The longest label.
const LONGEST_LABEL: usize = 63;

/// `text` as a name: a final dot taken away, upper case read as lower.
///
/// # Errors
///
/// [`Error`] where it is empty or too long, has fewer than two labels, an
/// empty label or one too long, a byte no label of a feed's holds, a label
/// that begins or ends with a hyphen, or is an IPv4 address.
pub fn read(text: &str) -> Result<Name, Error> {
    let refused = |why| Error {
        text: text.to_owned(),
        why,
    };
    let name = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
    if name.is_empty() {
        return Err(refused("it is empty"));
    }
    if name.len() > LONGEST {
        return Err(refused("it is longer than 253 characters"));
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 {
        return Err(refused(
            "it has one label, and would block a whole top-level domain",
        ));
    }
    for label in &labels {
        if label.is_empty() {
            return Err(refused("it has an empty label"));
        }
        if label.len() > LONGEST_LABEL {
            return Err(refused("a label is longer than 63 characters"));
        }
        if !label.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        }) {
            return Err(refused(
                "it holds a character no label does: letters, digits, '-' and '_' alone",
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(refused("a label begins or ends with a hyphen"));
        }
    }
    if name.parse::<std::net::Ipv4Addr>().is_ok() {
        return Err(refused("it is an address, not a name"));
    }
    Ok(Name(name))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{Error, read};

    #[test]
    fn a_name_is_read_in_lower_case_without_its_final_dot() {
        let name = read("Evil.Example.COM.").expect("a name");
        assert_eq!(name.as_text(), "evil.example.com");
        assert_eq!(name.to_string(), "evil.example.com");
        assert_eq!(
            read("_dmarc.xn--bcher-kva.example")
                .expect("a name")
                .as_text(),
            "_dmarc.xn--bcher-kva.example"
        );
    }

    #[test]
    fn what_is_no_name_is_refused_with_why() {
        let why = |text: &str| read(text).expect_err("refused").why;
        assert_eq!(why(""), "it is empty");
        assert_eq!(why("."), "it is empty");
        assert_eq!(
            why("com"),
            "it has one label, and would block a whole top-level domain"
        );
        assert_eq!(why("a..example"), "it has an empty label");
        assert_eq!(
            why(&format!("{}.example", "a".repeat(64))),
            "a label is longer than 63 characters"
        );
        assert_eq!(
            why(&format!("{}.example", ["a"; 130].join("."))),
            "it is longer than 253 characters"
        );
        for text in [
            "*.example.com",
            "a b.example",
            "a;b.example",
            "\u{e9}.example",
            "a(.b",
        ] {
            assert!(why(text).contains("no label does"), "{text:?}");
        }
        assert_eq!(why("-a.example"), "a label begins or ends with a hyphen");
        assert_eq!(why("a-.example"), "a label begins or ends with a hyphen");
        assert_eq!(why("192.0.2.1"), "it is an address, not a name");
        assert_eq!(
            read("com").expect_err("refused").to_string(),
            "\"com\" is no name a feed lists: it has one label, and would block a whole \
             top-level domain"
        );
        assert_eq!(
            read("x"),
            Err(Error {
                text: "x".to_owned(),
                why: "it has one label, and would block a whole top-level domain"
            })
        );
    }

    #[test]
    fn a_name_is_within_itself_and_its_parents_alone() {
        let name = |text| read(text).expect("a name");
        let parent = name("example.com");
        assert!(name("example.com").is_within(&parent));
        assert!(name("a.b.example.com").is_within(&parent));
        assert!(!name("badexample.com").is_within(&parent));
        assert!(!parent.is_within(&name("a.example.com")));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_name_read_reads_again_as_itself(text in any::<String>()) {
            if let Ok(name) = read(&text) {
                assert_eq!(read(name.as_text()), Ok(name.clone()));
                assert!(name.as_text().len() <= 253);
            }
        }
    }
}

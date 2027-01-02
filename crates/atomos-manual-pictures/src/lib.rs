// SPDX-License-Identifier: Apache-2.0

//! The manual's pictures as `manual/pictures.yaml` lists them and
//! `manual/pictures.lock` pins them (decision 0087, amended 2026-12-22;
//! CONTRIBUTING §8a): the list read ([`listed`]), and each pin read
//! ([`pins`]) and written ([`lock`]) -- by one definition for the two that
//! read them.
//!
//! - **The manual's build** makes each picture from the test's reference
//!   picture it names, and fails where its pixels are not the ones its
//!   words were last read against; `cargo xtask manual update` writes the
//!   lock after a person read them again.
//! - **The repository's rule** (C-PICTURES-1, in `atomos-conformance`)
//!   holds each source's bytes in the index to the SHA-256 the lock keeps
//!   of them ([`source`]): exact, with no decoder and no history, at every
//!   commit -- where the build's own check runs only in the documentation
//!   stage, hours after a change that blessed a picture anew without
//!   reading its words again.
//!
//! A pin is a line `<id> <pixels> <source>`: the picture's id, the SHA-256
//! of the pixels its words were read against (the manual's build's framed
//! digest of its size and pixels), and the SHA-256 of its source's bytes
//! when they were pinned.
//!
//! ```
//! let one = atomos_manual_pictures::source(b"one\n");
//! let pins = std::collections::BTreeMap::from([(
//!     "files-search".to_owned(),
//!     atomos_manual_pictures::Pin { pixels: one.clone(), source: one },
//! )]);
//! let text = atomos_manual_pictures::lock(&pins);
//! assert_eq!(atomos_manual_pictures::pins(&text), Ok(pins));
//! ```
//!
//! **A crate of its own**, beneath both: the build links the whole
//! product, which the CI's driver never links (decision 0200), and a second
//! reading of either file would drift from the first.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Deserialize;

/// The list of the pictures, from the workspace's root.
pub const LIST: &str = "manual/pictures.yaml";

/// The pins of their words, from the workspace's root.
pub const LOCK: &str = "manual/pictures.lock";

/// The command that pins them, as a fault names it.
pub const PIN: &str = "cargo xtask manual update";

/// `pictures.yaml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Listed {
    /// Every picture of the manual.
    pictures: Vec<Entry>,
}

/// One picture, as `pictures.yaml` names it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Its name, which a page names it by and its file is called.
    pub id: String,
    /// The reference picture it is, from the workspace's root:
    /// `tests/golden/<topic>/<name>.png` or `.ppm.gz` of its crate, flat or
    /// in its place (`crates/[<place>/]<crate>/tests/golden/...`).
    pub source: String,
    /// What it shows, for whoever cannot see it.
    pub alt: String,
    /// What to notice in it, under it.
    pub caption: String,
}

/// The pictures `text`, a `pictures.yaml`, names, in its order.
///
/// # Errors
///
/// [`atomos_yaml::Error`], at its line and column: the text is not the
/// list.
pub fn listed(text: &str) -> Result<Vec<Entry>, atomos_yaml::Error> {
    atomos_yaml::read::<Listed>(text).map(|listed| listed.pictures)
}

/// What a picture's words were last read against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    /// The SHA-256 of its pixels, as the manual's build names them, in
    /// lower-case hex.
    pub pixels: String,
    /// The SHA-256 of its source's bytes ([`source`]), in lower-case hex.
    pub source: String,
}

atomos_error::error! {
    /// A line of the lock that is no pin.
    #[error(
        "{LOCK}, line {line}, is not a picture's id, the SHA-256 of its pixels and the SHA-256 of \
         its source: {said:?}"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Malformed {
        /// Its number, from 1.
        pub line: usize,
        /// What it says.
        pub said: String,
    }
}

/// The SHA-256 of a source's `bytes`, in lower-case hex: what the lock
/// keeps of it.
#[must_use]
pub fn source(bytes: &[u8]) -> String {
    atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes))
}

/// Whether `word` is a SHA-256 as the lock writes one.
fn is_digest(word: &str) -> bool {
    word.len() == 64
        && word
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

/// The pins `text`, a `pictures.lock`, holds, by the picture's id; its
/// comments and empty lines are no pin.
///
/// # Errors
///
/// [`Malformed`]: the first line that is no pin.
pub fn pins(text: &str) -> Result<BTreeMap<String, Pin>, Malformed> {
    let mut pinned = BTreeMap::new();
    for (number, line) in text.lines().enumerate() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        match line.split(' ').collect::<Vec<_>>().as_slice() {
            [id, pixels, source] if !id.is_empty() && is_digest(pixels) && is_digest(source) => {
                pinned.insert(
                    (*id).to_owned(),
                    Pin {
                        pixels: (*pixels).to_owned(),
                        source: (*source).to_owned(),
                    },
                );
            }
            _ => {
                return Err(Malformed {
                    line: number + 1,
                    said: line.to_owned(),
                });
            }
        }
    }
    Ok(pinned)
}

/// `pictures.lock` as [`PIN`] writes it: every pin of `pins`, by the
/// picture's id, after a comment that says what it is.
#[must_use]
pub fn lock(pins: &BTreeMap<String, Pin>) -> String {
    let mut text = String::from(
        "# The pictures of the manual (pictures.yaml), each with the SHA-256 of the pixels\n\
         # its alt text and caption were last read against and the SHA-256 of its\n\
         # source's bytes then. @generated by `cargo xtask manual update`; the manual's build\n\
         # names every picture whose pixels changed since, the repository's rule\n\
         # (C-PICTURES-1) every one whose source's bytes did.\n",
    );
    for (id, pin) in pins {
        let _ = writeln!(text, "{id} {} {}", pin.pixels, pin.source);
    }
    text
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{Pin, listed, lock, pins, source};

    /// The SHA-256 of `one\n`, computed elsewhere (Python's hashlib).
    const ONE: &str = "2c8b08da5ce60398e1f19af0e5dccc744df274b826abe585eaba68c525434806";

    /// Verifies: the lock's form, written and read by one definition.
    /// Technique: round trip over the partition of a lock -- no pin, one,
    /// two in the order of their ids. Oracle: the pins read are the pins
    /// written, and a source's digest is SHA-256's, held to another
    /// implementation's answer.
    #[test]
    fn a_lock_written_reads_back_as_its_pins() {
        assert_eq!(source(b"one\n"), ONE);
        let pin = |digest: &str| Pin {
            pixels: digest.to_owned(),
            source: ONE.to_owned(),
        };
        for pinned in [
            BTreeMap::new(),
            BTreeMap::from([("a".to_owned(), pin(ONE))]),
            BTreeMap::from([
                ("b".to_owned(), pin(ONE)),
                ("a".to_owned(), pin(&"0".repeat(64))),
            ]),
        ] {
            assert_eq!(pins(&lock(&pinned)), Ok(pinned));
        }
    }

    /// Verifies: a line that is no pin is refused, by its number.
    /// Technique: partition of the ways a line breaks -- the lock's old
    /// form without the source's digest, a digest in capitals, a word too
    /// many. Oracle: the line's number and words.
    #[test]
    fn a_line_that_is_no_pin_is_refused_by_its_number() {
        for line in [
            format!("a {ONE}"),
            format!("a {ONE} {}", ONE.to_uppercase()),
            format!("a {ONE} {ONE} {ONE}"),
            format!(" {ONE} {ONE}"),
        ] {
            let refused = pins(&format!("# a comment\n\n{line}\n")).expect_err(&line);
            assert_eq!((refused.line, refused.said), (3, line));
        }
    }

    /// Verifies: the list read as the manual names its pictures, and a
    /// field it does not know refused. Technique: one list, one with a
    /// field too many. Oracle: the entries written.
    #[test]
    fn the_list_is_read_with_every_field_and_no_other() {
        let text = "pictures:\n  - id: a\n    source: crates/x/tests/golden/t/a.png\n    \
                    alt: \"An A.\"\n    caption: \"Its A.\"\n";
        let read = listed(text).expect("the list");
        assert_eq!(read.len(), 1);
        assert_eq!(
            (read[0].id.as_str(), read[0].source.as_str()),
            ("a", "crates/x/tests/golden/t/a.png")
        );
        assert!(listed(&format!("{text}    size: 3\n")).is_err());
    }
}

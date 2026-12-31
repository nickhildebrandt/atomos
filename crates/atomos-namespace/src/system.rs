// SPDX-License-Identifier: Apache-2.0

//! The name the system goes by: one file of the tree,
//! [`docs/system-name`](../../../docs/system-name), read here as the
//! program is compiled and held to `os-release(5)`'s characters of `ID=`
//! there ([decision 0429](../../../docs/decisions/0429-an-own-atomos-is-the-same-tree-with-its-maker-s-two-files.md)).
//! An own atomos is the same tree with this file and the release key's
//! changed and nothing else of the project's; every place that writes the
//! system's name -- `os-release`'s `NAME=` and `ID=`, the firmware's boot
//! entry, the settings' About -- reads [`NAME`], so that the file decides
//! all of them.
//!
//! The file's text is the name and one line's end: no other character
//! than the ones `os-release(5)` allows `ID=` -- `a` to `z`, `0` to `9`,
//! `.`, `_` and `-` -- and at least one. A file that holds another is no
//! program: its build stops, naming the file and the character, as a name
//! [`name_of`] is given stops any build:
//!
//! ```compile_fail,E0080
//! const NAME: &str = atomos_namespace::system::name_of("My OS\n");
//! ```
//!
//! ```
//! const NAME: &str = atomos_namespace::system::name_of("kestrel\n");
//! assert_eq!(NAME, "kestrel");
//! ```

/// Where the name lies, from the repository's root.
pub const FILE: &str = "docs/system-name";

/// The name the system goes by, in the form `os-release(5)` asks of `ID=`:
/// lower case, no space. `atomos` in atomos's own tree.
pub const NAME: &str = name_of(include_str!("../../../docs/system-name"));

/// The name the name file's text `text` says, as [`named`] reads it.
///
/// # Panics
///
/// Where `text` names no system: as the program is compiled, where the
/// name is a constant -- [`NAME`] is -- its build stops, saying the file
/// and the character the refusal names.
#[must_use]
pub const fn name_of(text: &str) -> &str {
    match named(text) {
        Ok(name) => name,
        Err(refused) => {
            let said = refused.said();
            panic!("{}", said.text())
        }
    }
}

/// Why a name file's text names no system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused<'a> {
    /// It holds no character before its line's end.
    Empty,
    /// It holds `character`, which `os-release(5)` refuses in `ID=`.
    Character(&'a str),
}

/// The longest refusal said: the file, the character -- four bytes at
/// most -- and the sentence around them.
const SAID: usize = 128;

/// A refusal said whole, for the build's stop, which cannot format.
struct Said {
    /// Its bytes, the first `length` of them said.
    bytes: [u8; SAID],
    /// How many are said.
    length: usize,
}

impl Said {
    /// `parts` one after another.
    const fn of(parts: [&str; 3]) -> Self {
        let mut said = Self {
            bytes: [0; SAID],
            length: 0,
        };
        let mut part = 0;
        while part < parts.len() {
            let bytes = parts[part].as_bytes();
            let mut at = 0;
            while at < bytes.len() {
                said.bytes[said.length] = bytes[at];
                said.length += 1;
                at += 1;
            }
            part += 1;
        }
        said
    }

    /// What is said.
    const fn text(&self) -> &str {
        text_of(self.bytes.split_at(self.length).0)
    }
}

/// `bytes` as text, or [`FILE`] where they are none: what a refusal says
/// is its parts joined whole, each text, so it is text.
const fn text_of(bytes: &[u8]) -> &str {
    match core::str::from_utf8(bytes) {
        Ok(text) => text,
        Err(_) => FILE,
    }
}

impl Refused<'_> {
    /// The refusal, naming [`FILE`] and what it holds.
    const fn said(self) -> Said {
        match self {
            Self::Empty => Said::of([
                FILE,
                " names no system: os-release(5) asks ID= for one character at least",
                "",
            ]),
            Self::Character(character) => Said::of([
                FILE,
                " holds a character os-release(5) refuses in ID=: ",
                character,
            ]),
        }
    }
}

/// The name `text` -- a name file's -- says: the text before its one
/// line's end, of `os-release(5)`'s characters of `ID=` alone.
///
/// # Errors
///
/// [`Refused::Empty`] where it says none, and [`Refused::Character`] with
/// the first character `os-release(5)` refuses, a second line's end among
/// them.
pub const fn named(text: &str) -> Result<&str, Refused<'_>> {
    let name = match text.as_bytes() {
        [.., b'\n'] => text.split_at(text.len() - 1).0,
        _ => text,
    };
    if name.is_empty() {
        return Err(Refused::Empty);
    }
    let bytes = name.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        if !(byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || byte == b'.'
            || byte == b'_'
            || byte == b'-')
        {
            // UTF-8's first byte says how many bytes its character takes.
            let width = match byte.leading_ones() {
                2 => 2,
                3 => 3,
                4 => 4,
                _ => 1,
            };
            return Err(Refused::Character(name.split_at(at).1.split_at(width).0));
        }
        at += 1;
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{FILE, NAME, Refused, name_of, named, text_of};

    /// Whether `text` is of os-release(5)'s `ID` characters, as the
    /// specification lists them.
    fn of_an_id(text: &str) -> bool {
        !text.is_empty()
            && text
                .chars()
                .all(|c| matches!(c, 'a'..='z' | '0'..='9' | '.' | '_' | '-'))
    }

    /// Verifies: REQ-NAMESPACE-16. Technique: partition. Oracle:
    /// specification.
    ///
    /// The name is the tree's one file -- as the test reads it from the
    /// tree, its line's end taken away -- of os-release(5)'s `ID`
    /// characters, and this module is the one source that compiles it in
    /// (decision 0429: the build reads each file once).
    #[test]
    fn the_name_is_the_tree_s_file_read_once_and_one_an_id_may_be() {
        let file = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/system-name"
        ))
        .expect("the tree's name file");
        assert_eq!(Some(NAME), file.strip_suffix('\n'));
        assert!(of_an_id(NAME), "{NAME}");
        let readers = atomos_testkit::workspace::compiled_in(
            Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/..")),
            Path::new(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../docs/system-name"
            )),
        )
        .expect("the crates read");
        assert_eq!(
            readers,
            [Path::new(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/src/system.rs"
            ))]
        );
        assert_eq!(FILE, "docs/system-name");
    }

    /// Verifies: REQ-NAMESPACE-16. Technique: partition. Oracle:
    /// specification.
    ///
    /// The function the build reads the name by stops on a name
    /// os-release(5) refuses, with the sentence the build stops with.
    #[test]
    #[should_panic(expected = "docs/system-name holds a character os-release(5) refuses in ID=:  ")]
    fn a_name_os_release_refuses_stops_the_build_with_its_sentence() {
        let _ = name_of("my os\n");
    }

    /// Verifies: REQ-NAMESPACE-16. Technique: partition, boundary. Oracle:
    /// specification.
    ///
    /// An empty file, one of a line's end alone, a capital, a space, a
    /// character of two, three and four bytes, a second line, each at the
    /// start, the middle and the end: os-release(5)'s `ID` characters, and
    /// the sentence the build stops with written by hand.
    #[test]
    fn a_character_os_release_refuses_is_named_with_the_file() {
        assert_eq!(named(""), Err(Refused::Empty));
        assert_eq!(named("\n"), Err(Refused::Empty));
        for (text, character) in [
            ("Atomos\n", "A"),
            ("my os\n", " "),
            ("caf\u{e9}\n", "\u{e9}"),
            ("os\u{2014}x", "\u{2014}"),
            ("\u{1f600}os", "\u{1f600}"),
            ("atomos\n\n", "\n"),
            ("atomos\nmore\n", "\n"),
            ("atomos\r\n", "\r"),
            ("a/b", "/"),
        ] {
            assert_eq!(named(text), Err(Refused::Character(character)), "{text:?}");
        }
        assert_eq!(
            Refused::Character("\u{e9}").said().text(),
            "docs/system-name holds a character os-release(5) refuses in ID=: \u{e9}"
        );
        assert_eq!(
            Refused::Empty.said().text(),
            "docs/system-name names no system: os-release(5) asks ID= for one character at least"
        );
        assert_eq!(
            text_of(b"\xff"),
            FILE,
            "bytes that are no text say the file"
        );
    }

    /// Verifies: REQ-NAMESPACE-16. Technique: partition, boundary. Oracle:
    /// specification.
    ///
    /// Any name of `ID=`'s characters, the bounds of each class among them,
    /// is taken with its line's end or without: the text before it.
    #[test]
    fn a_name_of_the_characters_of_an_id_is_taken_without_its_line_s_end() {
        for name in ["atomos", "a", "z", "0", "9", "my-os_2.0", "."] {
            assert_eq!(name_of(&format!("{name}\n")), name);
            assert_eq!(named(&format!("{name}\n")), Ok(name));
            assert_eq!(named(name), Ok(name));
            assert!(of_an_id(name), "{name}");
        }
    }
}

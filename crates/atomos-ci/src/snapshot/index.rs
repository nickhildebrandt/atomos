// SPDX-License-Identifier: Apache-2.0

//! crates.io's index entries as the advisory snapshot keeps them (decision
//! 0125 §6; [`super::adopted`]), and the one judgement of what it keeps:
//! a version adopted code follows is kept only where an entry of the
//! crate, found where cargo keeps it for the crate's name, is in cargo's
//! layout and holds that version ([`unkept`]). The deps stage's skip
//! (`crate::adopted::unjudged`), the snapshot's check given a checkout
//! ([`super::check_adopted`]) and its refresh, of what cargo audit
//! fetched, all ask it -- the crate's name alone is not enough: an entry
//! fetched before a version was published does not hold it, and the yanked
//! check could not judge that version.
//!
//! An entry is the file cargo caches beneath a registry's `.cache`
//! (cargo's `CURRENT_CACHE_VERSION`, [`LAYOUT`]): the layout's byte, the
//! index format's version in four bytes, the index's revision ended by a
//! NUL, then for each version its number and its record -- the index's
//! line of JSON -- each ended by a NUL. Of the record, nothing is read
//! here: cargo audit reads it.

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};

/// The layout cargo writes an entry in: one of another layout is refused,
/// never guessed at.
pub const LAYOUT: u8 = 3;

atomos_error::error! {
    /// An entry that is not in the layout cargo writes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// Its header -- the layout's byte and the index format's four -- is
        /// cut short.
        #[error("its header ends after {0} of its 5 bytes")]
        Short(usize),
        /// It is written in another layout.
        #[error("it is written in layout {0}, not {LAYOUT}")]
        Layout(u8),
        /// A field is not ended by a NUL.
        #[error("its field at byte {0} is not ended")]
        Unended(usize),
        /// A version's number is empty or no text.
        #[error("its version at byte {0} is no number")]
        Unnumbered(usize),
        /// A version's number is not followed by its record.
        #[error("its version {0} has no record")]
        Unrecorded(String),
    }
}

/// The versions the entry `entry` holds, read in cargo's layout.
///
/// # Errors
///
/// [`Malformed`]: the entry is not in that layout, saying where.
pub fn read(entry: &[u8]) -> Result<BTreeSet<String>, Malformed> {
    /// The field that starts `bytes`, at byte `at` of the entry, and what
    /// follows its NUL.
    fn field(bytes: &[u8], at: usize) -> Result<(&[u8], &[u8]), Malformed> {
        let end = bytes
            .iter()
            .position(|byte| *byte == 0)
            .ok_or(Malformed::Unended(at))?;
        Ok((&bytes[..end], &bytes[end + 1..]))
    }
    let (&layout, rest) = entry.split_first().ok_or(Malformed::Short(0))?;
    if layout != LAYOUT {
        return Err(Malformed::Layout(layout));
    }
    let mut rest = rest.get(4..).ok_or(Malformed::Short(entry.len()))?;
    let mut at = 5;
    let (revision, after) = field(rest, at)?;
    at += revision.len() + 1;
    rest = after;
    let mut versions = BTreeSet::new();
    while !rest.is_empty() {
        let (number, after) = field(rest, at)?;
        let number = std::str::from_utf8(number)
            .ok()
            .filter(|number| !number.is_empty())
            .ok_or(Malformed::Unnumbered(at))?;
        at += number.len() + 1;
        if after.is_empty() {
            return Err(Malformed::Unrecorded(number.to_owned()));
        }
        let (record, after) = field(after, at)?;
        at += record.len() + 1;
        versions.insert(number.to_owned());
        rest = after;
    }
    Ok(versions)
}

/// Where cargo keeps the entry of the crate `name` beneath a registry's
/// `.cache`: its name in lower case, beneath `1` or `2` for a name of so
/// many letters, `3/<its first>` for three, and its first two and next two
/// letters for a longer one. None for a name that is no crate's, as
/// crates.io takes one -- a letter, then letters, digits, `-` and `_`, 64 at
/// most: whatever another's declaration says, no path beyond the registry's
/// is ever read for it.
#[must_use]
pub fn cached(name: &str) -> Option<PathBuf> {
    let is_crate_name = name.len() <= 64
        && name
            .bytes()
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    if !is_crate_name {
        return None;
    }
    let name = name.to_ascii_lowercase();
    let prefix = match name.len() {
        1 => "1".to_owned(),
        2 => "2".to_owned(),
        3 => format!("3/{}", &name[..1]),
        _ => format!("{}/{}", &name[..2], &name[2..4]),
    };
    Some(Path::new(&prefix).join(name))
}

/// A version followed that the snapshot's index entries do not hold.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unkept {
    /// The upstream crate.
    pub upstream: String,
    /// The version its code follows.
    pub follows: String,
    /// Where its entry is kept but is not cargo's: the entry and why.
    pub unread: Option<String>,
}

impl fmt::Display for Unkept {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {}", self.upstream, self.follows)?;
        match &self.unread {
            Some(why) => write!(formatter, " ({why})"),
            None => Ok(()),
        }
    }
}

/// `unkept`, said as a list: each crate and version, in their order.
#[must_use]
pub fn said(unkept: &[Unkept]) -> String {
    unkept
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Each of the versions `followed` -- each a crate and a version -- that
/// no entry under `registry` -- a cargo home's `registry`, as the snapshot
/// keeps one -- holds: the entry found where cargo keeps it for the
/// crate's name ([`cached`]) and its versions read ([`read`]), in any of
/// the registry's indexes; in the order of their names. A registry that
/// cannot be listed keeps none.
#[must_use]
pub fn unkept<'a>(
    followed: impl IntoIterator<Item = (&'a str, &'a str)>,
    registry: &Path,
) -> Vec<Unkept> {
    let caches: Vec<PathBuf> = std::fs::read_dir(registry.join("index")).map_or_else(
        |_| Vec::new(),
        |indexes| {
            let mut caches: Vec<PathBuf> = indexes
                .filter_map(Result::ok)
                .map(|index| index.path().join(".cache"))
                .collect();
            caches.sort();
            caches
        },
    );
    let followed: BTreeSet<(&str, &str)> = followed.into_iter().collect();
    let mut missing = Vec::new();
    for (upstream, follows) in followed {
        let mut unread = None;
        let mut held = false;
        let entries = cached(upstream).map_or_else(Vec::new, |entry| {
            caches.iter().map(|cache| cache.join(&entry)).collect()
        });
        for path in entries {
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            match read(&bytes) {
                Ok(versions) => held |= versions.contains(follows),
                Err(why) => {
                    unread = Some(format!("{} is no entry cargo wrote: {why}", path.display()));
                }
            }
        }
        if !held {
            missing.push(Unkept {
                upstream: upstream.to_owned(),
                follows: follows.to_owned(),
                unread,
            });
        }
    }
    missing
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use proptest::prelude::*;

    use super::{Malformed, Unkept, cached, read, said, unkept};

    /// An entry as cargo caches it, holding `versions`.
    fn entry(versions: &[&str]) -> String {
        let mut entry = String::from("\u{3}\u{2}\0\0\0etag: \"0\"\0");
        for version in versions {
            entry.extend([version, "\0{\"vers\":\"", version, "\"}\0"]);
        }
        entry
    }

    /// Verifies: REQ-CI-648. Technique: syntax -- cargo's layout and each
    /// way out of it: no header, a short one, another layout, a revision,
    /// a number or a record unended, an empty number, one that is no text,
    /// a number with no record. Oracle: specification -- cargo's cache
    /// layout, the versions in it or where it departs.
    #[test]
    fn an_entry_is_read_in_cargo_s_layout_or_refused_saying_where() {
        assert_eq!(
            read(entry(&["1.0.0", "0.9.0"]).as_bytes()),
            Ok(["0.9.0".to_owned(), "1.0.0".to_owned()].into())
        );
        assert_eq!(read(entry(&[]).as_bytes()), Ok([].into()));
        for (bytes, refused) in [
            (&b""[..], Malformed::Short(0)),
            (b"\x03\x02\0", Malformed::Short(3)),
            (b"\x02\x02\0\0\0r\0", Malformed::Layout(2)),
            (b"\x03\x02\0\0\0revision", Malformed::Unended(5)),
            (b"\x03\x02\0\0\0r\x001.0.0", Malformed::Unended(7)),
            (b"\x03\x02\0\0\0r\x001.0.0\0{}", Malformed::Unended(13)),
            (b"\x03\x02\0\0\0r\0\0{}\0", Malformed::Unnumbered(7)),
            (b"\x03\x02\0\0\0r\0\xff\0{}\0", Malformed::Unnumbered(7)),
            (
                b"\x03\x02\0\0\0r\x001.0.0\0",
                Malformed::Unrecorded("1.0.0".to_owned()),
            ),
        ] {
            assert_eq!(read(bytes), Err(refused), "{bytes:?}");
        }
        for (refused, said) in [
            (
                Malformed::Short(3),
                "its header ends after 3 of its 5 bytes",
            ),
            (Malformed::Layout(4), "it is written in layout 4, not 3"),
            (Malformed::Unended(7), "its field at byte 7 is not ended"),
            (
                Malformed::Unnumbered(7),
                "its version at byte 7 is no number",
            ),
            (
                Malformed::Unrecorded("1.0.0".to_owned()),
                "its version 1.0.0 has no record",
            ),
        ] {
            assert_eq!(refused.to_string(), said);
        }
    }

    /// Verifies: REQ-CI-648, REQ-CI-651. Technique: boundary values over a name's
    /// length -- one, two, three, four letters and more, 64 and 65 -- and
    /// its case; equivalence partitioning over names that are no crate's,
    /// a path out of the registry among them. Oracle: specification --
    /// cargo's places beneath `.cache`, crates.io's names.
    #[test]
    fn an_entry_is_found_where_cargo_keeps_it_for_the_name() {
        for (name, at) in [
            ("a", "1/a"),
            ("Ab", "2/ab"),
            ("rug", "3/r/rug"),
            ("calloop", "ca/ll/calloop"),
            ("Foreign-Types", "fo/re/foreign-types"),
        ] {
            assert_eq!(cached(name), Some(PathBuf::from(at)), "{name}");
        }
        assert_eq!(
            cached(&"a".repeat(64)).map(|at| at.ends_with("a".repeat(64))),
            Some(true)
        );
        for name in [
            "",
            "r\u{fc}g",
            "../../../.ssh/id",
            "a/b",
            "a.b",
            "1abc",
            "-a",
            &"a".repeat(65),
        ] {
            assert_eq!(cached(name), None, "{name}");
        }
    }

    /// `files` written under `root`, each a path and its bytes.
    fn written(root: &Path, files: &[(&str, &str)]) {
        for (path, text) in files {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a file's directory")).expect("made");
            std::fs::write(path, text).expect("written");
        }
    }

    /// Verifies: REQ-CI-648. Technique: equivalence partitioning over an
    /// entry -- missing, holding the version, holding others only, in
    /// another layout, in a second index of the registry -- and over the
    /// registry: none, or one that is no directory. Oracle: specification
    /// -- each version no entry holds, in the order of the names, with the
    /// entry's fault where it is no cargo's.
    #[test]
    fn a_version_is_kept_only_where_an_entry_in_cargo_s_layout_holds_it() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let registry = directory.path();
        let first = "index/index.crates.io-1949cf8c6b5b557f/.cache";
        let second = "index/index.crates.io-0000000000000000/.cache";
        let older = entry(&["0.9.0"]);
        let one = entry(&["0.9.0", "1.0.0"]);
        written(
            registry,
            &[
                (&format!("{first}/3/r/rug"), &older),
                (&format!("{second}/3/r/rug"), &one),
                (&format!("{first}/up/st/upstream"), &one),
                (&format!("{first}/ru/st/rustix"), &older),
                (&format!("{first}/ca/ll/calloop"), "\u{4}\0\0\0\0r\0"),
            ],
        );
        let followed = [
            ("upstream", "1.0.0"),
            ("rug", "1.0.0"),
            ("rustix", "1.0.0"),
            ("calloop", "1.0.0"),
            ("gone", "1.0.0"),
            ("upstream", "1.0.0"),
        ];
        let missing = unkept(followed, registry);
        let calloop = registry.join(format!("{first}/ca/ll/calloop"));
        assert_eq!(
            missing,
            [
                Unkept {
                    upstream: "calloop".to_owned(),
                    follows: "1.0.0".to_owned(),
                    unread: Some(format!(
                        "{} is no entry cargo wrote: it is written in layout 4, not 3",
                        calloop.display()
                    )),
                },
                Unkept {
                    upstream: "gone".to_owned(),
                    follows: "1.0.0".to_owned(),
                    unread: None,
                },
                Unkept {
                    upstream: "rustix".to_owned(),
                    follows: "1.0.0".to_owned(),
                    unread: None,
                },
            ]
        );
        assert_eq!(
            said(&missing),
            format!(
                "calloop 1.0.0 ({} is no entry cargo wrote: it is written in layout 4, not 3), \
                 gone 1.0.0, rustix 1.0.0",
                calloop.display()
            )
        );
        // Kept in one index of two: kept; a name that is no crate's: unkept.
        assert_eq!(unkept([("rug", "1.0.0")], registry), []);
        assert_eq!(
            said(&unkept([("r\u{fc}g", "1.0.0")], registry)),
            "r\u{fc}g 1.0.0"
        );
        // A registry that cannot be listed keeps none: none there, or one
        // that is no directory.
        assert_eq!(
            said(&unkept([("upstream", "1.0.0")], &registry.join("absent"))),
            "upstream 1.0.0"
        );
        let file = directory.path().join("a-file");
        std::fs::write(&file, "no registry").expect("written");
        assert_eq!(
            said(&unkept([("upstream", "1.0.0")], &file)),
            "upstream 1.0.0"
        );
        // An entry that cannot be read is none.
        std::fs::remove_file(registry.join(format!("{second}/3/r/rug"))).expect("removed");
        std::fs::create_dir(registry.join(format!("{second}/3/r/rug"))).expect("made");
        assert_eq!(said(&unkept([("rug", "1.0.0")], registry)), "rug 1.0.0");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-648. Any bytes are read or refused, never a
        /// panic: an entry comes from the network, through cargo.
        #[test]
        fn any_bytes_are_read_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..64), head in proptest::collection::vec(any::<u8>(), 0..8)) {
            let _ = read(&bytes);
            let mut entry = vec![3, 2, 0, 0, 0];
            entry.extend_from_slice(&head);
            entry.extend_from_slice(&bytes);
            let _ = read(&entry);
        }

        /// Verifies: REQ-CI-648. An entry written in cargo's layout reads
        /// back as the versions it was written with.
        #[test]
        fn an_entry_written_reads_back_as_its_versions(versions in proptest::collection::btree_set("[0-9a-z.+-]{1,12}", 0..6), revision in "[ -~]{0,20}") {
            let mut entry = vec![3, 2, 0, 0, 0];
            entry.extend_from_slice(revision.as_bytes());
            entry.push(0);
            for version in &versions {
                entry.extend_from_slice(version.as_bytes());
                entry.push(0);
                entry.extend_from_slice(b"{}");
                entry.push(0);
            }
            prop_assert_eq!(read(&entry), Ok(versions));
        }
    }
}

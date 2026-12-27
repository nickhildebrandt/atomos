// SPDX-License-Identifier: Apache-2.0

//! The units of an upstream at the version adopted code follows, as
//! `ci/adopted/<upstream>.units` records them: one line a unit, by its path
//! from the upstream's root, a file (`src/pipe.rs`, `protocol/wayland.dtd`)
//! or a directory ending in `/` (`src/mm/`, `lib/`), no unit inside another
//! and none outside the root. Of a crate, the units of its `src/`; of a
//! project that is no crate, the directories or files its code is cut from.
//! Recorded beside the kept files so that what was followed and what was
//! not taken are held to the upstream offline.

use std::collections::BTreeMap;

/// Where a path from an upstream's root leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Place {
    /// Beneath the root: no `/` before it, no segment `..`, `.` or empty
    /// but a last one, which a directory's `/` ends in.
    Beneath,
    /// In the repository beside a crate's release (decision 0348: s3s's
    /// generator, `codegen/`, beside the crate it generates): `../` once or
    /// more, then a directory and its `src/`, beneath it as a path beneath
    /// the root is, read at the commit the release was packaged from.
    Beside,
    /// Outside the root, or nowhere in it.
    Outside,
}

/// Where the path `path` from an upstream's root leads, as the records of
/// `ci/adopted/` name one.
pub(super) fn place(path: &str) -> Place {
    let mut rest = path;
    let mut beside = false;
    while let Some(after) = rest.strip_prefix("../") {
        rest = after;
        beside = true;
    }
    let name = rest.strip_suffix('/').unwrap_or(rest);
    let clean = |text: &str| {
        !text.is_empty()
            && !text
                .split('/')
                .any(|segment| ["", ".", ".."].contains(&segment))
    };
    if !clean(name) {
        Place::Outside
    } else if !beside {
        Place::Beneath
    } else if name.split_once("/src").is_some_and(|(directory, after)| {
        clean(directory) && (after.is_empty() || after.starts_with('/'))
    }) {
        Place::Beside
    } else {
        Place::Outside
    }
}

/// Why a `.units` could not be read: the first line out of its form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A line that is no unit: empty, or holding a space.
    #[error(
        "line {line} is no unit of an upstream: a file, or a directory ending in /, by its path \
         from the upstream's root, without a space"
    )]
    Form {
        /// The line, from one.
        line: usize,
    },
    /// A line whose path leaves the upstream's root, or names nothing in
    /// it.
    #[error(
        "line {line} names {unit}, which is no unit beneath the upstream's root: no / before it, \
         no segment .., . or empty"
    )]
    Outside {
        /// The line, from one.
        line: usize,
        /// The path.
        unit: String,
    },
    /// A line that names a unit a line before it named.
    #[error("line {line} names {unit} a second time")]
    Twice {
        /// The line, from one.
        line: usize,
        /// The unit.
        unit: String,
    },
    /// A unit inside another, one of the two named a line before.
    #[error("line {line}: {inner} lies in {outer}, and no unit lies in another")]
    Within {
        /// The line, from one.
        line: usize,
        /// The unit inside.
        inner: String,
        /// The unit that holds it.
        outer: String,
    },
}

impl Error {
    /// The line it is on, from one.
    #[must_use]
    pub fn line(&self) -> usize {
        match self {
            Self::Form { line }
            | Self::Outside { line, .. }
            | Self::Twice { line, .. }
            | Self::Within { line, .. } => *line,
        }
    }
}

/// The unit of `units` that holds the upstream file or unit `path`: `path`
/// itself, or the directory above it that is a unit; looked up by `path`'s
/// own directories, so that the work grows with its depth alone.
#[must_use]
pub fn holding<'a, T>(units: &'a BTreeMap<String, T>, path: &str) -> Option<&'a str> {
    let ends = path
        .char_indices()
        .filter(|(_, character)| *character == '/')
        .map(|(index, _)| index + 1);
    std::iter::once(path.len())
        .chain(ends)
        .filter_map(|end| units.get_key_value(&path[..end]))
        .map(|(unit, _)| unit.as_str())
        .next()
}

/// A unit of `units` that `unit` holds, other than `unit` itself.
fn held<'a, T>(units: &'a BTreeMap<String, T>, unit: &str) -> Option<&'a str> {
    if !unit.ends_with('/') {
        return None;
    }
    units
        .range::<str, _>((std::ops::Bound::Excluded(unit), std::ops::Bound::Unbounded))
        .next()
        .map(|(other, _)| other.as_str())
        .filter(|other| other.starts_with(unit))
}

/// The units the `.units` `text` records, each with its line.
///
/// # Errors
///
/// [`Error`]: the first line out of its form.
pub fn read(text: &str) -> Result<BTreeMap<String, usize>, Error> {
    let mut units: BTreeMap<String, usize> = BTreeMap::new();
    for (index, unit) in text.lines().enumerate() {
        let line = index + 1;
        if unit.is_empty() || unit.chars().any(char::is_whitespace) {
            return Err(Error::Form { line });
        }
        if place(unit) == Place::Outside {
            return Err(Error::Outside {
                line,
                unit: unit.to_owned(),
            });
        }
        // A file and a directory of one name are one entry of a directory.
        let other_form = if unit.ends_with('/') {
            unit.trim_end_matches('/').to_owned()
        } else {
            format!("{unit}/")
        };
        if units.contains_key(unit) || units.contains_key(&other_form) {
            return Err(Error::Twice {
                line,
                unit: unit.to_owned(),
            });
        }
        let within = holding(&units, unit)
            .map(|outer| (unit, outer))
            .or_else(|| held(&units, unit).map(|inner| (inner, unit)));
        if let Some((inner, outer)) = within {
            return Err(Error::Within {
                line,
                inner: inner.to_owned(),
                outer: outer.to_owned(),
            });
        }
        units.insert(unit.to_owned(), line);
    }
    Ok(units)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;

    use super::{Error, holding, read};

    /// Verifies: REQ-CI-635.
    ///
    /// REQ-CI-635 (what of an upstream was not taken, held to its
    /// units). Technique: partition, a file and a directory unit of a
    /// crate's src/ and of a project's other directories, and each way a
    /// line leaves its form. Oracle: specification (a unit is a path from
    /// the upstream's root, a directory ending in /, without a space).
    #[test]
    fn a_unit_is_a_file_or_a_directory_beneath_the_upstream_s_root() {
        assert_eq!(
            read("src/mm/\nsrc/pipe.rs\nsrc/a/b/\nprotocol/wayland.dtd\nlib/\n")
                .map(|units| units.into_iter().collect::<Vec<_>>()),
            Ok(vec![
                ("lib/".to_owned(), 5),
                ("protocol/wayland.dtd".to_owned(), 4),
                ("src/a/b/".to_owned(), 3),
                ("src/mm/".to_owned(), 1),
                ("src/pipe.rs".to_owned(), 2)
            ])
        );
        for text in ["", "src/a b.rs", "lib/\tdecode.c"] {
            assert_eq!(
                read(&format!("src/x.rs\n{text}\n")),
                Err(Error::Form { line: 2 }),
                "{text:?}"
            );
        }
    }

    /// Verifies: REQ-CI-635.
    ///
    /// REQ-CI-635 (a unit is a path beneath the upstream's root).
    /// Technique: partition, each way a path leaves the root or names
    /// nothing in it. Oracle: specification (no `/` before it, no segment
    /// `..`, `.` or empty).
    #[test]
    fn a_unit_outside_the_upstream_s_root_is_refused() {
        for unit in [
            "/",
            "/usr/include/",
            "../quirc/lib/",
            "src/../../a/",
            "src/a/../",
            "src//",
            "src/a//b.rs",
            "src//a.rs",
            "src/./a.rs",
        ] {
            let refused = read(&format!("src/x.rs\n{unit}\n")).expect_err("outside");
            assert_eq!(
                (refused.line(), &refused),
                (
                    2,
                    &Error::Outside {
                        line: 2,
                        unit: unit.to_owned()
                    }
                ),
                "{unit:?}"
            );
        }
        assert_eq!(
            Error::Outside {
                line: 3,
                unit: "../a/".to_owned()
            }
            .to_string(),
            "line 3 names ../a/, which is no unit beneath the upstream's root: no / before it, no \
             segment .., . or empty"
        );
    }

    /// Verifies: REQ-CI-635. Technique: partition, a unit twice, a unit
    /// inside one named before and one holding one named before. Oracle:
    /// specification (each unit once, none inside another).
    #[test]
    fn a_unit_twice_or_inside_another_is_named_with_its_line() {
        assert_eq!(
            read("src/mm/\nsrc/mm/\n"),
            Err(Error::Twice {
                line: 2,
                unit: "src/mm/".to_owned()
            })
        );
        assert_eq!(
            read("src/mm\nsrc/mm/\n"),
            Err(Error::Twice {
                line: 2,
                unit: "src/mm/".to_owned()
            })
        );
        assert_eq!(
            read("src/mm/\nsrc/mm\n"),
            Err(Error::Twice {
                line: 2,
                unit: "src/mm".to_owned()
            })
        );
        assert_eq!(
            read("src/a/b/\nsrc/a/\n").map_err(|error| error.to_string()),
            Err("line 2: src/a/b/ lies in src/a/, and no unit lies in another".to_owned())
        );
        assert_eq!(
            read("src/a/\nsrc/a/b/c.rs\nsrc/b.rs\n").map_err(|error| error.line()),
            Err(2)
        );
        assert!(read("src/a.rs\nsrc/a/\nsrc/ab/\nsrc/a.rsx\n").is_ok());
        let inside = read("src/mm/\nsrc/mm/map.rs\n").expect_err("inside");
        assert_eq!(
            (inside.line(), inside.to_string()),
            (
                2,
                "line 2: src/mm/map.rs lies in src/mm/, and no unit lies in another".to_owned()
            )
        );
        assert_eq!(
            read("src/mm/map.rs\nsrc/mm/\n"),
            Err(Error::Within {
                line: 2,
                inner: "src/mm/map.rs".to_owned(),
                outer: "src/mm/".to_owned()
            })
        );
        assert_eq!(
            Error::Form { line: 4 }.line()
                + Error::Twice {
                    line: 5,
                    unit: String::new()
                }
                .line(),
            9
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-635. Technique: property. Oracle: invariant (a
        /// directory unit holds exactly the paths beneath it; a file unit
        /// holds itself alone).
        #[test]
        fn a_directory_holds_what_lies_beneath_it(
            directory in "src/[a-z]{1,6}/",
            file in "[a-z]{1,6}\\.rs",
            other in "src/[a-z]{1,6}\\.rs",
        ) {
            let beneath = format!("{directory}{file}");
            let units: BTreeMap<String, usize> = [(directory.clone(), 1), (other.clone(), 2)].into();
            prop_assert_eq!(holding(&units, &beneath), Some(directory.as_str()));
            prop_assert_eq!(holding(&units, &directory), Some(directory.as_str()));
            prop_assert_eq!(holding(&units, &other), Some(other.as_str()));
            prop_assert_eq!(holding(&units, &format!("{other}/{file}")), None);
            prop_assert_eq!(holding(&units, "src/NONE/x.rs"), None);
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A change of one file, classed for the selection: within the bodies of
//! named functions alone, or whole.
//!
//! A file's change is its functions' alone where every one of its hunks,
//! read against the old side's syntax and the new side's, lies within the
//! body of one function on each side, of the same name on both
//! (`atomos_conformance::bodies::Bodies::place`), none of them one the
//! compiler may run while it builds; and where the file is Rust on both
//! sides under the same path, and no code that runs while the compiler
//! builds -- a build script, or a crate a build script or a procedural
//! macro links ([`Compiled`]); and where no hunk moves the lines after
//! it in a file that says where its code is written (`line!`, `column!`,
//! `#[track_caller]`, `Location::caller`), whose other functions would
//! answer anew. Every other change is [`Change::Whole`].
//!
//! A change of a body can alter more than what its function does when it
//! runs: an `async fn`'s future, or an `impl Trait` it returns, may gain
//! or lose `Send`; such a change is the compiler's to find, and every test
//! program is still built whatever the selection runs.

use std::collections::{BTreeMap, BTreeSet};

use atomos_conformance::bodies::{self, Bodies, Place};

use crate::repository::{Hunk, Sides};

/// A file's change, classed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Within the bodies of the functions of `path` named, alone.
    Bodies {
        /// The file, from the repository's root.
        path: String,
        /// The functions' names within the file.
        names: BTreeSet<String>,
    },
    /// Any other change of the file at this path, which crate-level
    /// `affected` reaches.
    Whole(String),
}

impl Change {
    /// The file it changes.
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::Bodies { path, .. } | Self::Whole(path) => path,
        }
    }
}

/// The crates whose code runs while the compiler builds: whose functions'
/// runs no test's counters see.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Compiled {
    /// Each such crate's directory, from the repository's root, ending in
    /// `/`: a crate a build script or a procedural macro links, or one
    /// that is a procedural macro.
    pub crates: BTreeSet<String>,
}

impl Compiled {
    /// Whether the Rust file at `path` may run while the compiler builds: a
    /// crate's build script, or any file of a crate [`Compiled::crates`]
    /// names.
    #[must_use]
    pub fn holds(&self, path: &str) -> bool {
        path.rsplit('/').next() == Some("build.rs")
            || self
                .crates
                .iter()
                .any(|directory| path.starts_with(directory.as_str()))
    }
}

/// The change of the file `sides` names, from `old` to `new` -- its bytes
/// on each side, none on a side that does not hold it -- classed. Each
/// side's path a change takes whole is its own change.
#[must_use]
pub fn classified(
    sides: &Sides,
    old: Option<&[u8]>,
    new: Option<&[u8]>,
    compiled: &Compiled,
) -> Vec<Change> {
    let whole = || {
        let paths: BTreeSet<&String> = sides.old.iter().chain(&sides.new).collect();
        paths
            .into_iter()
            .map(|path| Change::Whole(path.clone()))
            .collect()
    };
    let (Some(old_path), Some(new_path), Some(old), Some(new)) = (&sides.old, &sides.new, old, new)
    else {
        return whole();
    };
    if old_path != new_path
        || std::path::Path::new(new_path)
            .extension()
            .is_none_or(|extension| extension != "rs")
        || compiled.holds(new_path)
    {
        return whole();
    }
    if sides
        .hunks
        .iter()
        .any(|hunk| hunk.old_count != hunk.new_count)
        && [old, new].into_iter().any(placing)
    {
        return whole();
    }
    let (Ok(before), Ok(after)) = (bodies::read(old_path, old), bodies::read(new_path, new)) else {
        return whole();
    };
    match named(&sides.hunks, &before, &after) {
        Some(names) if !names.is_empty() => vec![Change::Bodies {
            path: new_path.clone(),
            names,
        }],
        // A change Git says of no line -- a mode alone -- changes no body.
        Some(_) => Vec::new(),
        None => whole(),
    }
}

/// Whether the Rust text `bytes` says where its code is written: a line or
/// column of its own, or a caller's.
fn placing(bytes: &[u8]) -> bool {
    [
        &b"line!"[..],
        b"column!",
        b"track_caller",
        b"Location::caller",
    ]
    .iter()
    .any(|said| bytes.windows(said.len()).any(|window| window == *said))
}

/// The names of the functions whose bodies alone `hunks` change, read
/// against `before`, the old side's, and `after`, the new side's: none
/// where a hunk lies outside one body on either side, in a function the
/// compiler may run, or in functions of two names.
fn named(hunks: &[Hunk], before: &Bodies, after: &Bodies) -> Option<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for hunk in hunks {
        let old_lines: Vec<usize> = (hunk.old_start..hunk.old_start + hunk.old_count).collect();
        let new_lines: Vec<usize> = (hunk.new_start..hunk.new_start + hunk.new_count).collect();
        let function = |bodies: &Bodies, lines: &[usize], gap: usize| match bodies.place(lines, gap)
        {
            Place::Body(index) => bodies
                .functions
                .get(index)
                .filter(|function| !function.evaluated)
                .map(|function| function.name.clone()),
            Place::Outside => None,
        };
        let old = function(before, &old_lines, hunk.old_start)?;
        let new = function(after, &new_lines, hunk.new_start)?;
        if old != new {
            return None;
        }
        names.insert(old);
    }
    Some(names)
}

/// The changes `sides` and the files' bytes on each side, `bytes` by
/// path and side (`false` the old), classed, in the order of the files.
#[must_use]
pub fn every(
    sides: &[Sides],
    bytes: &BTreeMap<(bool, String), Vec<u8>>,
    compiled: &Compiled,
) -> Vec<Change> {
    sides
        .iter()
        .flat_map(|file| {
            let side = |new: bool, path: &Option<String>| {
                path.as_ref()
                    .and_then(|path| bytes.get(&(new, path.clone())))
                    .map(Vec::as_slice)
            };
            let changes = classified(
                file,
                side(false, &file.old),
                side(true, &file.new),
                compiled,
            );
            // Read, the file's syntax is held no more.
            bodies::forget_spans();
            changes
        })
        .collect()
}

#[cfg(test)]
mod tests {
    //! Verifies: M0.614 (each kind of change outside a function's
    //! body is taken whole, a change inside one body is that function's).

    use std::collections::{BTreeMap, BTreeSet};

    use super::{Change, Compiled, classified, every};
    use crate::repository::{Hunk, Sides};

    /// A crate's file.
    const PATH: &str = "crates/a/src/lib.rs";

    /// The old side: two functions and a constant.
    const OLD: &str = "\
const LIMIT: u32 = 3;

fn first() -> u32 {
    let a = 1;
    a + LIMIT
}

fn second() -> u32 {
    2
}

const fn evaluated() -> u32 {
    4
}
";

    /// The sides of a change of `PATH` with `hunks`.
    fn sides(hunks: &[(usize, usize, usize, usize)]) -> Sides {
        Sides {
            old: Some(PATH.to_owned()),
            new: Some(PATH.to_owned()),
            hunks: hunks
                .iter()
                .map(|&(old_start, old_count, new_start, new_count)| Hunk {
                    old_start,
                    old_count,
                    new_start,
                    new_count,
                })
                .collect(),
        }
    }

    /// `OLD` changed to `new` by `hunks`, classed with no crate compiled.
    fn changed(new: &str, hunks: &[(usize, usize, usize, usize)]) -> Vec<Change> {
        classified(
            &sides(hunks),
            Some(OLD.as_bytes()),
            Some(new.as_bytes()),
            &Compiled::default(),
        )
    }

    /// A change of the functions `names` of `PATH`.
    fn bodies(names: &[&str]) -> Vec<Change> {
        vec![Change::Bodies {
            path: PATH.to_owned(),
            names: names.iter().map(|name| (*name).to_owned()).collect(),
        }]
    }

    /// A change of `PATH` taken whole.
    fn whole() -> Vec<Change> {
        vec![Change::Whole(PATH.to_owned())]
    }

    // Technique: partition over where a hunk lies; oracle: the module's
    // definition of a change of a function's body alone.
    #[test]
    fn a_change_inside_bodies_is_theirs_and_one_outside_them_is_whole() {
        // A line of `first`'s body altered.
        let altered = OLD.replace("let a = 1;", "let a = 10;");
        assert_eq!(changed(&altered, &[(4, 1, 4, 1)]), bodies(&["first"]));
        // A line put into `second`'s body, and one into `first`'s.
        let added = OLD
            .replace("    2\n", "    let b = 2;\n    b\n")
            .replace("let a = 1;", "let a = 1;\n    let _ = a;");
        assert_eq!(
            changed(&added, &[(4, 0, 5, 1), (9, 1, 10, 2)]),
            bodies(&["first", "second"])
        );
        // The constant, the signature, a brace's line.
        let constant = OLD.replace("LIMIT: u32 = 3", "LIMIT: u32 = 4");
        assert_eq!(changed(&constant, &[(1, 1, 1, 1)]), whole());
        let signature = OLD.replace("fn second() -> u32", "fn second() -> u64");
        assert_eq!(changed(&signature, &[(8, 1, 8, 1)]), whole());
        // A function added between two others: outside every body.
        let function = OLD.replace("fn second", "fn third() {}\n\nfn second");
        assert_eq!(changed(&function, &[(7, 0, 8, 2)]), whole());
        // A body the compiler may run.
        let evaluated = OLD.replace("    4\n", "    5\n");
        assert_eq!(changed(&evaluated, &[(13, 1, 13, 1)]), whole());
    }

    /// A file of every kind of item.
    const ITEMS: &str = "\
use std::fmt;

static COUNT: u32 = 1;

type Count = u32;

macro_rules! twice {
    ($e:expr) => { $e * 2 };
}

struct Item;

impl fmt::Display for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, \"{}\", twice!(COUNT))
    }
}

#[inline]
fn third() -> Count {
    3
}
";

    // Technique: partition over the kinds of item a line is of; oracle:
    // the module's definition -- a body's line is its function's, every
    // other item's whole.
    #[test]
    fn a_change_of_any_item_but_a_body_is_whole() {
        let one_line = |from: &str, to: &str| {
            assert!(ITEMS.contains(from), "{from}");
            let line = ITEMS
                .lines()
                .position(|line| line.contains(from.trim_end()))
                .map_or(0, |at| at + 1);
            classified(
                &sides(&[(line, 1, line, 1)]),
                Some(ITEMS.as_bytes()),
                Some(ITEMS.replacen(from, to, 1).as_bytes()),
                &Compiled::default(),
            )
        };
        for (from, to) in [
            ("use std::fmt;", "use std::fmt as format;"),
            ("COUNT: u32 = 1", "COUNT: u32 = 2"),
            ("type Count = u32", "type Count = u64"),
            ("$e * 2", "$e * 3"),
            ("impl fmt::Display", "impl fmt::Debug"),
            ("#[inline]", "#[inline(always)]"),
        ] {
            assert_eq!(one_line(from, to), whole(), "{from}");
        }
        assert_eq!(
            one_line("twice!(COUNT)", "twice!(COUNT + 1)"),
            bodies(&["<Item as fmt::Display>::fmt"])
        );
        assert_eq!(one_line("    3\n", "    4\n"), bodies(&["third"]));
    }

    // Technique: boundary on whether a hunk moves the lines after it, in a
    // file that says where its code is written; oracle: `line!`, whose
    // answer every later line's change of place alters.
    #[test]
    fn a_change_that_moves_lines_a_file_says_of_is_whole() {
        let placed = OLD.replace("    2\n", "    let _ = line!();\n    2\n");
        let altered = placed.replace("let a = 1;", "let a = 10;");
        let lengthened = placed.replace("let a = 1;", "let a = 1;\n    let _ = a;");
        let classed = |new: &str, hunk| {
            classified(
                &sides(&[hunk]),
                Some(placed.as_bytes()),
                Some(new.as_bytes()),
                &Compiled::default(),
            )
        };
        assert_eq!(classed(&altered, (4, 1, 4, 1)), bodies(&["first"]));
        assert_eq!(classed(&lengthened, (4, 0, 5, 1)), whole());
        // Where no text says of its place, the same change is the body's.
        let unplaced = OLD.replace("let a = 1;", "let a = 1;\n    let _ = a;");
        assert_eq!(changed(&unplaced, &[(4, 0, 5, 1)]), bodies(&["first"]));
    }

    // Technique: partition over a hunk whose two sides lie in functions of
    // two names, and over the files of one change; oracle: the module's
    // definition -- a body is one function's on both sides.
    #[test]
    fn a_hunk_in_two_functions_bodies_is_whole_and_each_file_is_classed_alone() {
        let renamed = OLD.replace("fn second()", "fn third()");
        assert_eq!(changed(&renamed, &[(9, 1, 9, 1)]), whole());
        let altered = OLD.replace("let a = 1;", "let a = 10;");
        let mut data = sides(&[(1, 1, 1, 1)]);
        data.old = Some("crates/a/data/table.txt".to_owned());
        data.new = data.old.clone();
        let bytes = BTreeMap::from([
            ((false, PATH.to_owned()), OLD.as_bytes().to_vec()),
            ((true, PATH.to_owned()), altered.into_bytes()),
        ]);
        assert_eq!(
            every(
                &[sides(&[(4, 1, 4, 1)]), data],
                &bytes,
                &Compiled::default()
            ),
            [
                bodies(&["first"]).remove(0),
                Change::Whole("crates/a/data/table.txt".to_owned())
            ]
        );
    }

    // Technique: partition over the kinds of file and their sides; oracle:
    // the module's list of what is taken whole.
    #[test]
    fn a_file_that_is_no_rust_on_both_sides_under_one_path_is_whole() {
        let altered = OLD.replace("let a = 1;", "let a = 10;");
        let hunk = [(4, 1, 4, 1)];
        let mut moved = sides(&hunk);
        moved.new = Some("crates/a/src/other.rs".to_owned());
        assert_eq!(
            classified(
                &moved,
                Some(OLD.as_bytes()),
                Some(altered.as_bytes()),
                &Compiled::default()
            ),
            [
                Change::Whole(PATH.to_owned()),
                Change::Whole("crates/a/src/other.rs".to_owned())
            ]
        );
        let mut added = sides(&[(0, 0, 1, 14)]);
        added.old = None;
        assert_eq!(
            classified(&added, None, Some(OLD.as_bytes()), &Compiled::default()),
            whole()
        );
        let mut data = sides(&hunk);
        data.old = Some("crates/a/data/table.txt".to_owned());
        data.new = data.old.clone();
        assert_eq!(
            classified(&data, Some(b"a\n"), Some(b"b\n"), &Compiled::default()),
            [Change::Whole("crates/a/data/table.txt".to_owned())]
        );
        assert_eq!(
            classified(
                &sides(&hunk),
                Some(b"fn ("),
                Some(altered.as_bytes()),
                &Compiled::default()
            ),
            whole()
        );
        // A change Git says of no line -- a mode alone -- changes no body,
        // and nothing.
        assert_eq!(
            classified(
                &sides(&[]),
                Some(OLD.as_bytes()),
                Some(OLD.as_bytes()),
                &Compiled::default()
            ),
            []
        );
    }

    // Technique: partition over code that runs while the compiler builds;
    // oracle: cargo's build scripts and the crates they link.
    #[test]
    fn code_that_runs_while_the_compiler_builds_is_whole() {
        let altered = OLD.replace("let a = 1;", "let a = 10;");
        let compiled = Compiled {
            crates: BTreeSet::from(["crates/a/".to_owned()]),
        };
        assert_eq!(
            classified(
                &sides(&[(4, 1, 4, 1)]),
                Some(OLD.as_bytes()),
                Some(altered.as_bytes()),
                &compiled
            ),
            whole()
        );
        let mut script = sides(&[(4, 1, 4, 1)]);
        script.old = Some("crates/b/build.rs".to_owned());
        script.new = script.old.clone();
        assert_eq!(
            classified(
                &script,
                Some(OLD.as_bytes()),
                Some(altered.as_bytes()),
                &Compiled::default()
            ),
            [Change::Whole("crates/b/build.rs".to_owned())]
        );
    }
}

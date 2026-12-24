// SPDX-License-Identifier: Apache-2.0

//! A list of mutants as cargo-mutants writes it for a run: `caught.txt`,
//! `missed.txt`, `timeout.txt` and `unviable.txt`, a mutant a line, named
//! as `cargo mutants --list` names it -- its file, line and column, and
//! what it changed: `crates/atomos-cache/src/lib.rs:257:34: replace || with
//! && in Store::get`.
//!
//! A mutant is known across runs by its file and its mutation
//! ([`Mutant::key`]), not by its line: an edit above it moves the line, as
//! `.cargo/mutants.toml` says of the names it matches, and the function's
//! name in the mutation's text keeps it apart from its neighbours.

/// A mutant of a run's list.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mutant {
    /// Its file, from the workspace's root.
    pub path: String,
    /// Its line, from one.
    pub line: u32,
    /// Its column, from one.
    pub column: u32,
    /// What it changed: `replace || with && in Store::get`.
    pub mutation: String,
}

impl Mutant {
    /// What it is known by across runs: its file and its mutation.
    #[must_use]
    pub fn key(&self) -> (&str, &str) {
        (&self.path, &self.mutation)
    }

    /// Its name, as cargo-mutants writes it.
    #[must_use]
    pub fn name(&self) -> String {
        format!(
            "{}:{}:{}: {}",
            self.path, self.line, self.column, self.mutation
        )
    }
}

/// The name of the function a mutation is made in, as cargo-mutants names
/// it: the last part of the path after ` in ` -- `replace || with && in
/// Store::get`, `delete match arm None in main` -- or, where the mutation
/// replaces a function's body, the path it replaces -- `replace
/// <impl Display for Job>::fmt -> std::fmt::Result with Ok(Default::default())`.
/// None where the mutation names no function as a Rust identifier: what it
/// cannot read, it does not guess.
#[must_use]
pub fn function(mutation: &str) -> Option<&str> {
    let path = if let Some((_, path)) = mutation.rsplit_once(" in ") {
        path
    } else {
        let replaced = mutation.strip_prefix("replace ")?;
        let end = replaced.find(" -> ").or_else(|| replaced.rfind(" with "))?;
        &replaced[..end]
    };
    // The part after the last `::` outside any `<...>`.
    let mut depth = 0_u32;
    let mut start = 0;
    let bytes = path.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        match byte {
            b'<' => depth += 1,
            b'>' => depth = depth.checked_sub(1)?,
            b':' if depth == 0 && bytes.get(index + 1) == Some(&b':') => start = index + 2,
            _ => {}
        }
    }
    let name = &path[start..];
    let identifier = name
        .bytes()
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    (depth == 0 && identifier).then_some(name)
}

/// A line that names no mutant, each condition a variant.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misread {
    /// No `: ` between the place and the mutation.
    #[error("line {0} names no place before `: ` and a mutation after it")]
    NoMutation(usize),
    /// A place that is not `<file>:<line>:<column>`.
    #[error("line {0} names its place otherwise than <file>:<line>:<column>")]
    NoPlace(usize),
    /// A line or a column that is no whole number from one.
    #[error("line {0} names a line or a column that is no whole number from one")]
    NoNumber(usize),
}

/// The mutants a list of a run names, in its order; an empty line is none.
///
/// # Errors
///
/// The first line that names no mutant, by its number from one.
pub fn read(text: &str) -> Result<Vec<Mutant>, Misread> {
    let mut mutants = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        if line.is_empty() {
            continue;
        }
        let (place, mutation) = line
            .split_once(": ")
            .filter(|(_, mutation)| !mutation.is_empty())
            .ok_or(Misread::NoMutation(number))?;
        let mut parts = place.rsplitn(3, ':');
        let (Some(column), Some(at), Some(path)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(Misread::NoPlace(number));
        };
        if path.is_empty() {
            return Err(Misread::NoPlace(number));
        }
        let whole = |digits: &str| {
            digits
                .parse::<u32>()
                .ok()
                .filter(|value| *value > 0 && digits.bytes().all(|byte| byte.is_ascii_digit()))
                .ok_or(Misread::NoNumber(number))
        };
        mutants.push(Mutant {
            path: path.to_owned(),
            line: whole(at)?,
            column: whole(column)?,
            mutation: mutation.to_owned(),
        });
    }
    Ok(mutants)
}

#[cfg(test)]
mod tests {
    /// Partition of mutations by the way cargo-mutants names their
    /// function -- an operator's or an arm's `in <path>`, a body replaced
    /// with or without a return type, an `impl`'s method -- and what names
    /// none as an identifier.
    #[test]
    fn a_mutation_names_the_function_it_is_made_in() {
        for (mutation, name) in [
            ("replace || with && in Store::get", Some("get")),
            ("delete match arm Some(\"x\") in main", Some("main")),
            ("replace f -> bool with true", Some("f")),
            ("replace Root::clients with ()", Some("clients")),
            (
                "replace <impl serde::de::Visitor<'de> for Visitor>::expecting -> std::fmt::Result with Ok(Default::default())",
                Some("expecting"),
            ),
            (
                "delete field protocol from struct Offer expression in a_stranger",
                Some("a_stranger"),
            ),
            ("delete ! in <impl Display for Job>::fmt", Some("fmt")),
            ("replace + with -", None),
            ("swap x", None),
            ("replace <impl A for B> with ()", None),
            ("replace + with - in <impl A for B>>::f", None),
            ("replace + with - in a::9b", None),
            ("replace + with - in a::", None),
        ] {
            assert_eq!(super::function(mutation), name, "{mutation}");
        }
    }

    use proptest::prelude::*;

    use super::{Misread, Mutant, read};

    /// Specification: cargo-mutants' name of a mutant, `<file>:<line>:
    /// <column>: <mutation>`, read field by field, a mutation that holds
    /// `: ` or `::` kept whole.
    #[test]
    fn a_list_reads_into_its_mutants_in_order() {
        let text = "crates/atomos-cache/src/lib.rs:257:34: replace || with && in Store::get\n\
                    \n\
                    crates/a/src/b.rs:1:1: replace f -> Result<(), E> with Ok(()): a note\n";
        assert_eq!(
            read(text),
            Ok(vec![
                Mutant {
                    path: "crates/atomos-cache/src/lib.rs".to_owned(),
                    line: 257,
                    column: 34,
                    mutation: "replace || with && in Store::get".to_owned(),
                },
                Mutant {
                    path: "crates/a/src/b.rs".to_owned(),
                    line: 1,
                    column: 1,
                    mutation: "replace f -> Result<(), E> with Ok(()): a note".to_owned(),
                },
            ])
        );
        assert_eq!(read(""), Ok(Vec::new()));
    }

    /// Partition of the malformed lines, each named by its line.
    #[test]
    fn a_line_that_names_no_mutant_is_refused_by_its_number() {
        assert_eq!(read("a.rs:1:2 replace"), Err(Misread::NoMutation(1)));
        assert_eq!(read("a.rs:1:2: "), Err(Misread::NoMutation(1)));
        assert_eq!(read("\n1:2: replace x"), Err(Misread::NoPlace(2)));
        assert_eq!(read(":1:2: replace x"), Err(Misread::NoPlace(1)));
        assert_eq!(read("a.rs:x:2: replace x"), Err(Misread::NoNumber(1)));
        assert_eq!(read("a.rs:0:2: replace x"), Err(Misread::NoNumber(1)));
        assert_eq!(read("a.rs:1:+2: replace x"), Err(Misread::NoNumber(1)));
    }

    /// A mutant is known by its file and mutation, never by its line.
    #[test]
    fn a_mutant_is_known_by_its_file_and_mutation() {
        let mutant = |line| Mutant {
            path: "a.rs".to_owned(),
            line,
            column: 3,
            mutation: "replace < with <= in f".to_owned(),
        };
        assert_eq!(mutant(1).key(), mutant(40).key());
        assert_eq!(mutant(7).name(), "a.rs:7:3: replace < with <= in f");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property (round trip): every mutant's name reads as that
        /// mutant again.
        #[test]
        fn a_mutant_s_name_reads_as_itself(
            path in "[a-z/_.-]{1,30}",
            line in 1u32..100_000,
            column in 1u32..500,
            mutation in "[ -~]{1,60}",
        ) {
            let mutant = Mutant { path, line, column, mutation };
            prop_assert_eq!(read(&mutant.name()), Ok(vec![mutant]));
        }
    }
}

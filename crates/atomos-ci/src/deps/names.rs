// SPDX-License-Identifier: Apache-2.0

//! §5d rule 55: a crate living text names is a crate of ours (REQ-DEP-288).
//! Living text is what is read as the repository says it today: the
//! comments of Rust, documentation comments among them; the comments of a
//! manifest, a script, a table and YAML, a line each begun by `#`; every
//! page of Markdown; and everything under `manual/`. A record -- a
//! decision, a measurement, the planning documents and `QUESTIONS.md`
//! ([`crate::restructure::text::Form::Record`]) -- keeps the words it was
//! written with, a crate gone since among them.
//!
//! A crate is named in two written forms: a path through `crates/<name>`,
//! and a Rust path, `atomos_<word>::`, the crate's name with `_` for `-`.
//! Each name so written is a member of the workspace or of the fuzz
//! targets', as Cargo says them -- a list of what is, never of what is not
//! -- so that a crate removed or renamed leaves no living text that names
//! it by its old name. A name that ends in `-` or `_` before a placeholder,
//! `crates/atomos-<name>` or `atomos_testkit_<job>::`, is a pattern, not a
//! name.

use std::collections::BTreeSet;
use std::ops::Range;

use crate::restructure::lexer;
use crate::restructure::text::{self, Form};

/// What of a file's text is living.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Living {
    /// All of it: a page of Markdown, or the manual's.
    Whole,
    /// The comments of Rust.
    Comments,
    /// Each line begun by `#`, blanks before it aside.
    Hashed,
}

/// The extensions whose files comment a line by beginning it with `#`.
const HASHED: [&str; 6] = ["toml", "sh", "py", "tsv", "yaml", "yml"];

/// What of the file at `path` is living text, where any is.
fn living(path: &str) -> Option<Living> {
    if text::form(path) == Form::Record {
        None
    } else if path.starts_with("manual/") || text::extended(path, "md") {
        Some(Living::Whole)
    } else if text::extended(path, "rs") {
        Some(Living::Comments)
    } else if HASHED
        .iter()
        .any(|extension| text::extended(path, extension))
    {
        Some(Living::Hashed)
    } else {
        None
    }
}

/// Whether `byte` goes on a word, so that a form begun right after it is
/// part of another word.
fn in_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Each crate `text` names, by where its name begins, in order: its name
/// as Cargo says it, with `-`.
#[must_use]
pub fn named(text: &str) -> Vec<(usize, String)> {
    let bytes = text.as_bytes();
    let before = |at: usize| at.checked_sub(1).map(|before| bytes[before]);
    let mut found = Vec::new();
    for (at, form) in text.match_indices("crates/atomos-") {
        if before(at).is_some_and(|byte| in_word(byte) || matches!(byte, b'-' | b'.')) {
            continue;
        }
        let start = at + form.len() - "atomos-".len();
        let length = bytes[start..]
            .iter()
            .take_while(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || **byte == b'-')
            .count();
        let name = &text[start..start + length];
        if !name.ends_with('-') && !bytes.get(start + length).copied().is_some_and(in_word) {
            found.push((start, name.to_owned()));
        }
    }
    for (at, _) in text.match_indices("atomos_") {
        if before(at).is_some_and(in_word) {
            continue;
        }
        let length = bytes[at..]
            .iter()
            .take_while(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || **byte == b'_')
            .count();
        let word = &text[at..at + length];
        if !word.ends_with('_') && text[at + length..].starts_with("::") {
            found.push((at, word.replace('_', "-")));
        }
    }
    found.sort();
    found
}

/// Each crate the living text of the file at `path`, `text`, names, by the
/// line it is named on, counted from 1, in order: the lines counted once
/// through the file, from each name to the next, never again from its
/// start.
fn named_in(path: &str, text: &str) -> Vec<(usize, String)> {
    let parts: Vec<Range<usize>> = match living(path) {
        None => Vec::new(),
        Some(Living::Whole) => std::iter::once(0..text.len()).collect(),
        Some(Living::Comments) => lexer::comments(text),
        Some(Living::Hashed) => {
            let mut at = 0;
            text.split_inclusive('\n')
                .filter_map(|line| {
                    let start = at;
                    at += line.len();
                    line.trim_start()
                        .starts_with('#')
                        .then_some(start..start + line.len())
                })
                .collect()
        }
    };
    parts
        .into_iter()
        .flat_map(|part| {
            named(&text[part.clone()])
                .into_iter()
                .map(move |(at, name)| (part.start + at, name))
        })
        .scan((0, 1), |(counted, line), (at, name)| {
            *line += text[*counted..at].matches('\n').count();
            *counted = at;
            Some((*line, name))
        })
        .collect()
}

/// What is said of `files`, each a path and its bytes, against `crates`,
/// the names of the members of the workspace and of the fuzz targets': a
/// finding for each crate a living text names that is none of them, by
/// its file and line, in order. A file that is no UTF-8 holds no text.
#[must_use]
pub fn findings<'a>(
    files: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    crates: &BTreeSet<String>,
) -> Vec<String> {
    files
        .into_iter()
        .filter_map(|(path, bytes)| Some((path, std::str::from_utf8(bytes).ok()?)))
        .flat_map(|(path, text)| {
            named_in(path, text)
                .into_iter()
                .filter(|(_, name)| !crates.contains(name))
                .map(move |(line, name)| {
                    format!(
                        "{path}:{line}: names the crate {name}, which is no member of the workspace or of the fuzz targets: living text names a crate by the name it has (CONTRIBUTING §5d rule 55, REQ-DEP-288)"
                    )
                })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{findings, named};

    /// The crates of a tree the cases name against.
    fn crates() -> BTreeSet<String> {
        ["atomos-alpha", "atomos-beta-gamma", "atomos-fuzz"]
            .map(str::to_owned)
            .into()
    }

    /// Verifies: REQ-DEP-288. Technique: partition -- each written form,
    /// a name in another word, a pattern before a placeholder, a word that
    /// goes on, and a path of no crate's. Oracle: specification -- the two
    /// forms name a crate, with `-` for `_`, and nothing else does.
    #[test]
    fn a_crate_is_named_by_its_directory_and_by_its_rust_path_alone() {
        let text = "crates/atomos-alpha/src and ../crates/atomos-beta-gamma, \
                    atomos_beta_gamma::Read and ::atomos_alpha::x; \
                    mycrates/atomos-no, crates/atomos-<name>, crates/atomos-x_y, \
                    atomos_testkit_<job>::, my_atomos_no::, atomos_no, `atomos-no`, \
                    ATOMOS_NO::, crates/atomos-no.rs";
        let said: Vec<String> = named(text).into_iter().map(|(_, name)| name).collect();
        assert_eq!(
            said,
            [
                "atomos-alpha",
                "atomos-beta-gamma",
                "atomos-beta-gamma",
                "atomos-alpha",
                "atomos-no",
            ]
        );
    }

    /// Verifies: REQ-DEP-288. Technique: partition -- a crate gone, named
    /// in a documentation comment, in code, in a decision and in a page;
    /// a crate renamed, named by its old name in a comment of a manifest
    /// and of a script, and by its new one; and a file that is no UTF-8.
    /// Oracle: specification -- a living text that names a crate that is
    /// no member fails, by its file and line; code, a record and a member
    /// pass.
    #[test]
    fn a_living_text_that_names_a_crate_gone_or_by_its_old_name_fails() {
        let files: [(&str, &[u8]); 8] = [
            (
                "crates/atomos-alpha/src/lib.rs",
                b"//! Built on atomos_gone::Thing.\nfn f() { let _ = \"crates/atomos-gone\"; }\n/// atomos_alpha::f\n",
            ),
            (
                "docs/decisions/0001-gone.md",
                b"`atomos_gone::Thing`, crates/atomos-gone",
            ),
            (
                "docs/page.md",
                b"# A page\n\nSee crates/atomos-gone/data.\n\natomos_alpha::f, then\natomos_old::x.\n",
            ),
            (
                "crates/atomos-alpha/Cargo.toml",
                b"[package]\n# The renamed crate's twin, crates/atomos-beta.\nname = \"atomos-beta\"\n",
            ),
            ("ci/run.sh", b"  # crates/atomos-beta-gamma, crates/atomos-beta\nx crates/atomos-beta\n"),
            ("manual/src/a.txt", b"atomos_fuzz::read"),
            ("manual/picture.png", &[0xff, 0xfe, b'a']),
            ("crates/atomos-alpha/data/notes.txt", b"crates/atomos-gone"),
        ];
        let rule =
            "living text names a crate by the name it has (CONTRIBUTING §5d rule 55, REQ-DEP-288)";
        assert_eq!(
            findings(files, &crates()),
            [
                format!(
                    "crates/atomos-alpha/src/lib.rs:1: names the crate atomos-gone, which is no member of the workspace or of the fuzz targets: {rule}"
                ),
                format!(
                    "docs/page.md:3: names the crate atomos-gone, which is no member of the workspace or of the fuzz targets: {rule}"
                ),
                format!(
                    "docs/page.md:6: names the crate atomos-old, which is no member of the workspace or of the fuzz targets: {rule}"
                ),
                format!(
                    "crates/atomos-alpha/Cargo.toml:2: names the crate atomos-beta, which is no member of the workspace or of the fuzz targets: {rule}"
                ),
                format!(
                    "ci/run.sh:1: names the crate atomos-beta, which is no member of the workspace or of the fuzz targets: {rule}"
                ),
            ]
        );
    }
}

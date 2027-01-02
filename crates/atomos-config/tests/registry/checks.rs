// SPDX-License-Identifier: Apache-2.0

//! The language's checks that read every path of the schema, on the
//! registry's walk (decision 0320; the serde walk's `tests/schema_fields.rs`
//! until the registry): every key a word of the rules', and every field
//! derived into an expectation or listed as one nothing can assert -- the
//! derivation's string literals read as Rust's tokens.

use std::collections::BTreeSet;
use std::path::Path;

use atomos_config::schema::registry::{File, Kind, registry};

use crate::common::words::key_form;

/// Every path of both files, once each, whichever file writes it.
pub(crate) fn every_path() -> BTreeSet<String> {
    File::ALL
        .into_iter()
        .flat_map(|file| registry().paths(file))
        .map(|path| path.path)
        .collect()
}

/// The words the glossary names as the ones not to use
/// (docs/schema/rules.md, "The glossary"), each where another is the word.
const NOT_THE_WORD: [&str; 18] = [
    "ip",
    "cmd",
    "exec",
    "src",
    "dst",
    "source_address",
    "interval",
    "period",
    "max_age",
    "max_size",
    "deadline",
    "egress",
    "ingress",
    "comment",
    "allowed_from",
    "expose",
    "account",
    "teams",
];

/// The beginnings of a flag named negatively or as a switch, where the
/// property is named positively.
const SWITCHES: [&str; 4] = ["enable_", "disable_", "no_", "use_"];

/// Each key of `paths` that is no word of the rules', with why.
pub(crate) fn unruly_keys<'a>(paths: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut refused = Vec::new();
    for path in paths {
        for word in path.split('.') {
            if !key_form(word) {
                refused.push(format!("{path}: {word} is not a word in snake_case"));
            } else if NOT_THE_WORD.contains(&word)
                || SWITCHES.iter().any(|switch| word.starts_with(switch))
            {
                refused.push(format!(
                    "{path}: {word} is a word the rules name the one not to use"
                ));
            }
        }
    }
    refused
}

/// The values of the string literals of `text`, Rust's source, read as
/// its tokens: in a macro's arguments too, an escape read as what it
/// stands for, and never a comment's text.
///
/// # Errors
///
/// A text that is not Rust's tokens.
pub(crate) fn literals(text: &str) -> Result<BTreeSet<String>, String> {
    let tokens: proc_macro2::TokenStream = text
        .parse()
        .map_err(|error| format!("not Rust: {error:?}"))?;
    let mut out = BTreeSet::new();
    literal_values(tokens, &mut out);
    Ok(out)
}

/// The values of the string literals among `tokens`, at any depth, into
/// `out`.
fn literal_values(tokens: proc_macro2::TokenStream, out: &mut BTreeSet<String>) {
    for token in tokens {
        match token {
            proc_macro2::TokenTree::Group(group) => literal_values(group.stream(), out),
            proc_macro2::TokenTree::Literal(literal) => {
                if let syn::Lit::Str(text) = syn::Lit::new(literal) {
                    out.insert(text.value());
                }
            }
            proc_macro2::TokenTree::Ident(_) | proc_macro2::TokenTree::Punct(_) => {}
        }
    }
}

/// The paths a table of fields nothing asserts exempts: the paths in
/// backticks in the first column of each of its rows -- never one a
/// reason mentions.
pub(crate) fn exempted(table: &str) -> BTreeSet<String> {
    let mut exempt = BTreeSet::new();
    for row in table.lines().filter(|row| row.starts_with('|')) {
        let first = row.split('|').nth(1).unwrap_or_default();
        for (index, part) in first.split('`').enumerate() {
            if index % 2 == 1
                && part.starts_with(|character: char| {
                    character.is_ascii_lowercase() || character == '_'
                })
                && part.chars().all(|character| {
                    character.is_ascii_lowercase()
                        || character.is_ascii_digit()
                        || character == '_'
                        || character == '.'
                })
            {
                exempt.insert(part.to_owned());
            }
        }
    }
    exempt
}

/// Every path of `paths` that neither a literal of the derivation names
/// whole nor the table exempts. A check's field in a step,
/// `tests.steps.<field>`, is the test's own, `tests.<field>`: a step is one
/// check written as a test is, and the derivation makes its claim as it
/// makes the test's, carried at the step's path
/// (`expectations/operator_tests.rs`) -- claimed or exempt where the test's
/// field is. An act has no test's field and is held on its own.
pub(crate) fn unclaimed(
    paths: &BTreeSet<String>,
    claimed: &BTreeSet<String>,
    exempt: &BTreeSet<String>,
) -> Vec<String> {
    let held = |path: &str| claimed.contains(path) || exempt.contains(path);
    paths
        .iter()
        .filter(|path| {
            !held(path)
                && !path
                    .strip_prefix("tests.steps.")
                    .is_some_and(|field| held(&format!("tests.{field}")))
        })
        .cloned()
        .collect()
}

/// Every string literal of the derivation's Rust files under `directory`,
/// at any depth.
pub(crate) fn claimed_under(directory: &Path) -> BTreeSet<String> {
    let mut claimed = BTreeSet::new();
    let mut waiting = vec![directory.to_owned()];
    while let Some(directory) = waiting.pop() {
        for entry in std::fs::read_dir(&directory).expect("the derivation's directory") {
            let path = entry.expect("an entry of the derivation").path();
            if path.is_dir() {
                waiting.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let text = std::fs::read_to_string(&path).expect("a file of the derivation");
                claimed.extend(
                    literals(&text).unwrap_or_else(|why| panic!("{}: {why}", path.display())),
                );
            }
        }
    }
    claimed
}

/// Every path of both files its kind exempts from a claim of its own: a
/// container -- a list, a feature or a part, whose children carry every
/// claim -- and a removed key, refused wherever it is written.
pub(crate) fn exempt_by_kind() -> BTreeSet<String> {
    File::ALL
        .into_iter()
        .flat_map(|file| registry().paths(file))
        .filter(|path| path.field.kind.holds_others() || path.field.kind == Kind::Removed)
        .map(|path| path.path)
        .collect()
}

/// Each row of the table that `listed` holds and that says nothing the
/// registry and the derivation do not: a path an expectation carries
/// (`claimed`), or one its kind exempts (`by_kind`) -- each with why.
pub(crate) fn needless_rows(
    listed: &BTreeSet<String>,
    claimed: &BTreeSet<String>,
    by_kind: &BTreeSet<String>,
) -> Vec<String> {
    listed
        .iter()
        .filter_map(|path| {
            if by_kind.contains(path) {
                Some(format!(
                    "{path}: exempt by its kind, a container or a removed key"
                ))
            } else if claimed.contains(path) {
                Some(format!("{path}: an expectation carries it"))
            } else {
                None
            }
        })
        .collect()
}

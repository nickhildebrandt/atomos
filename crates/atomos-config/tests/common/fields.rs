// SPDX-License-Identifier: Apache-2.0

//! The table of every field, docs/schema/fields.md, read as its rows: the
//! one statement of each field's kind and of what its absence means: held
//! to the schema and the rules by `tests/it/field_kinds.rs` and
//! `tests/it/defaults.rs`, and the module pages' tables of parameters held to
//! it by `tests/it/parameter_tables.rs`.

use std::collections::BTreeMap;
use std::path::Path;

/// What the table calls each file's section, and the file it is.
const SECTIONS: [(&str, &str); 2] = [
    ("## A machine's file", "machine"),
    ("## The project file", "project"),
];

/// One field's row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Row {
    /// Its kind, as the rulebook names it: `choice`, `fact`, `removed` ...
    pub(crate) kind: String,
    /// What a file that does not write it gets: a value, words, or the
    /// refusal -- `choice-not-written: ...`, `Refused: ...`.
    pub(crate) absent: String,
}

impl Row {
    /// Whether the field is written where it applies, with no value in its
    /// place where it is not: a choice (decision 0100) or a field the
    /// reader refuses missing (rules.md D4).
    pub(crate) fn has_no_default(&self) -> bool {
        self.is_a_choice() || self.absent.starts_with("Refused")
    }

    /// Whether a missing one is refused as a choice not written.
    pub(crate) fn is_a_choice(&self) -> bool {
        self.absent.starts_with("choice-not-written")
    }

    /// Its default where the row says it as one value -- `consumer`, `true`,
    /// `1d` -- before any word about it. A default said in words -- a
    /// derivation, "none" -- is not a value a file can write.
    pub(crate) fn one_value(&self) -> Option<&str> {
        let value = self
            .absent
            .split([',', ';', ':'])
            .next()
            .unwrap_or_default()
            .trim();
        let a_value = !value.is_empty()
            && !value.contains([' ', '<', '`'])
            && !["none", "derived", "nothing", "nobody", "nowhere"].contains(&value)
            && !value.to_ascii_lowercase().starts_with("refused")
            && value != "choice-not-written";
        a_value.then_some(value)
    }
}

/// One row of the table, where it stands: the file whose section it is in,
/// `machine` or `project`, the field's path, its kind and its absence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listed {
    pub(crate) file: String,
    pub(crate) path: String,
    pub(crate) kind: String,
    pub(crate) absent: String,
}

impl Listed {
    /// The row, with the field it is of.
    pub(crate) fn new(file: &str, path: &str, kind: &str, absent: &str) -> Self {
        Self {
            file: file.to_owned(),
            path: path.to_owned(),
            kind: kind.to_owned(),
            absent: absent.to_owned(),
        }
    }
}

/// The table's text, from this crate's directory.
pub(crate) fn table() -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/schema/fields.md"),
    )
    .expect("the table of the fields")
}

/// The rows of `table`, in their order, each of the section it stands in: a
/// line `| `<path>` | <kind> | <absent> |`, the path of lower-case letters,
/// digits, `_` and `.`, the kind of lower-case letters, under a heading of
/// [`SECTIONS`]. A line of another shape is no row.
pub(crate) fn listed(table: &str) -> Vec<Listed> {
    let mut file = None;
    let mut out = Vec::new();
    for line in table.lines() {
        if line.starts_with("## ") {
            file = SECTIONS
                .iter()
                .find(|(heading, _)| line.trim() == *heading)
                .map(|(_, file)| *file);
            continue;
        }
        let Some(file) = file else { continue };
        if let Some((path, kind, absent)) = cells(line) {
            out.push(Listed::new(file, path, kind, absent));
        }
    }
    out
}

/// A row's three cells, where `line` is one.
fn cells(line: &str) -> Option<(&str, &str, &str)> {
    let (path, rest) = line.strip_prefix("| `")?.split_once("` | ")?;
    let (kind, rest) = rest.split_once(" | ")?;
    let absent = rest.trim_end().strip_suffix(" |")?;
    let path_ok = !path.is_empty()
        && path.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_.".contains(&byte)
        });
    let kind_ok = !kind.is_empty() && kind.bytes().all(|byte| byte.is_ascii_lowercase());
    (path_ok && kind_ok && !absent.is_empty()).then_some((path, kind, absent))
}

/// Every row of the table, by the file whose section it is in, `machine` or
/// `project`, and the field's path.
pub(crate) fn rows() -> BTreeMap<(String, String), Row> {
    listed(&table())
        .into_iter()
        .map(|listed| {
            (
                (listed.file, listed.path),
                Row {
                    kind: listed.kind,
                    absent: listed.absent,
                },
            )
        })
        .collect()
}

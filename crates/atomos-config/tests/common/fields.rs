// SPDX-License-Identifier: Apache-2.0

//! The table of every field, the schema registry's (decision 0320), read
//! as its rows: the one statement of each field's kind and of what its
//! absence means, generated from the descriptions beside the reader's types
//! and shown in docs/schema/fields.md; `tests/it/defaults.rs` holds the
//! schema's defaults to it, and `tests/it/parameter_tables.rs` the module
//! pages' tables of parameters.

use std::collections::BTreeMap;

use atomos_config::schema::registry::{File, registry};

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
        self.absent
            .trim_start_matches("Refused: ")
            .starts_with("choice-not-written")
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

/// Every row of the table, by the file whose section it is in, `image` or
/// `project`, and the field's path.
pub(crate) fn rows() -> BTreeMap<(String, String), Row> {
    let mut out = BTreeMap::new();
    for file in File::ALL {
        for path in registry().paths(file) {
            out.insert(
                (file.word().to_owned(), path.path),
                Row {
                    kind: path.field.kind.word().to_owned(),
                    absent: path.field.absence.to_string(),
                },
            );
        }
    }
    out
}

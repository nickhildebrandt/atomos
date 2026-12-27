// SPDX-License-Identifier: Apache-2.0

//! What a list declares of itself in its header: its kind and its columns.
//!
//! Two lines of the header, the comment lines before its first row, say it,
//! each once:
//!
//! - `# kind: data` -- each row states a fact a rule needs, with why -- or
//!   `# kind: exceptions` -- each row admits a breach of a rule;
//! - `# columns:` and the columns a row has, in order, a tab before each:
//!   a word or words for a column every row has; `why`, the row's reason;
//!   `#<unit>`, a figure, a whole number of the unit, that only falls in a
//!   crate (`#lines`); `[<key>:]`, a column a row may have, written
//!   `<key>: <value>` in its place.
//!
//! A third line, `# whole: #<unit>`, may say that a row of the list can
//! except the whole of its subject in that unit -- a file's every line --
//! so that the same subject later counted in that unit, in a list of
//! figures, is narrowed, not risen. Every row of such a list names its
//! scope: one of its `[key:]` columns, or the word `whole` after its
//! subject.
//!
//! The columns of a debt or a grant -- `until:`, `row:` and `granted:` --
//! are the rule's own, never declared: they stand before `why`, or at a
//! row's end in a list that has none.

/// What a list's rows are (decision 0279 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A row states a fact a rule needs, with its reason; a row of it that
    /// admits a breach says so as a debt.
    Data,
    /// A row admits a breach: a debt, or a grant of the owner's.
    Exceptions,
}

/// A column a list declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Column {
    /// A column every row has, by its name: `why` the reason.
    Named(String),
    /// A figure every row has: a whole number of the unit named.
    Figure(String),
    /// A column a row may have, by its key.
    Keyed(String),
}

/// What a list says of its rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration {
    /// Its kind.
    pub kind: Kind,
    /// Its columns, in order.
    pub columns: Vec<Column>,
    /// The unit whose whole a row without a keyed column excepts.
    pub whole: Option<String>,
}

/// What is wrong with a list's declaration, each condition a variant.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// No line says the kind.
    #[error(
        "declares no kind: write `# kind: data` (each row a fact a rule needs, with why) or `# kind: \
         exceptions` (each row a breach: a debt or the owner's grant) before its first row, with \
         `# columns:` beside it, and in its prose why (CONTRIBUTING §10)"
    )]
    NoKind,
    /// A kind that is neither.
    #[error(
        "declares the kind `{0}`: a list is `data` or `exceptions`, written `# kind: data` or `# \
         kind: exceptions`"
    )]
    UnknownKind(String),
    /// Two lines say the kind.
    #[error("declares its kind twice: keep one `# kind:` line")]
    KindTwice,
    /// No line says the columns.
    #[error(
        "declares no columns: write `# columns:` and its rows' columns, a tab before each -- a name, \
         `#<unit>` for a figure, `[key:]` for one a row may have, and `why` -- before its first \
         row, as `# columns:<TAB>path<TAB>why` (CONTRIBUTING §10)"
    )]
    NoColumns,
    /// Two lines say the columns.
    #[error("declares its columns twice: keep one `# columns:` line")]
    ColumnsTwice,
    /// A key that is not lower-case letters.
    #[error("declares the column `{0}`: a key is lower-case letters, `[key:]`; write it so")]
    KeyNotLowerCase(String),
    /// A debt's or a grant's key declared.
    #[error(
        "declares `{0}`, a debt's or a grant's column, which every list has without declaring it: \
         take it out of `# columns:`; a debt's row writes `until: <YYYY-MM-DD>` and `row: \
         M<milestone>.<item>`, a grant's `granted: Q-<n>`, each a column before its why"
    )]
    DebtColumnDeclared(String),
    /// A figure whose unit is not lower-case letters.
    #[error(
        "declares the figure `{0}`: a figure is `#` and its unit, lower-case letters, as `#lines`"
    )]
    FigureUnit(String),
    /// A key's column written without its brackets.
    #[error(
        "declares the column `{0}`: a key's column is written `[key:]` -- a column a row may have, \
         `key: value` in its rows -- a figure `#<unit>`, and a name without `:`, `[` or `]`"
    )]
    KeyUnbracketed(String),
    /// A column declared twice.
    #[error("declares the column `{0}` twice: name each column once")]
    ColumnTwice(String),
    /// No column says what a row is about.
    #[error(
        "declares no column that says what a row is about: name it first in `# columns:`, as `path`"
    )]
    NoSubject,
    /// More than one figure.
    #[error("declares more than one figure: a list counts one unit, a `#<unit>` column")]
    FiguresTwice,
    /// No column for the rows' reason.
    #[error(
        "declares no column `{WHY}`: every row of a list says why it stands -- add `{WHY}` to `# \
         columns:` and a reason to each row"
    )]
    NoReason,
    /// Two lines say the unit a row excepts whole.
    #[error("declares twice what a row excepts whole: keep one `# whole:` line")]
    WholeTwice,
    /// A unit a row excepts whole not written as a figure's.
    #[error("declares `{0}` excepted whole: write `# whole: #<unit>`, lower-case letters")]
    WholeUnit(String),
}

/// The keys of a debt's and a grant's columns, in the order they stand.
pub const DEBT_KEYS: [&str; 3] = ["until", "row", "granted"];

/// The column of a row's reason.
pub const WHY: &str = "why";

impl Declaration {
    /// The keys of the optional columns the list declares.
    #[must_use = "the keys are the list's optional columns"]
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.columns.iter().filter_map(|column| match column {
            Column::Keyed(key) => Some(key.as_str()),
            Column::Named(_) | Column::Figure(_) => None,
        })
    }
}

/// The declaration of the list `text` holds, its reason required unless
/// `reasonless`; or, where it is no declaration, what is wrong, each by its
/// line (nought for the list as a whole).
///
/// # Errors
///
/// Each line of the header that is no declaration, with its
/// [`Malformed`]: nought for a line the list lacks.
pub fn declared(text: &str, reasonless: bool) -> Result<Declaration, Vec<(usize, Malformed)>> {
    let mut kinds = Vec::new();
    let mut columns = Vec::new();
    let mut wholes = Vec::new();
    for (number, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let Some(comment) = line.strip_prefix('#') else {
            break;
        };
        let comment = comment.trim_start();
        if let Some(kind) = comment.strip_prefix("kind:") {
            kinds.push((number + 1, kind.trim()));
        } else if let Some(said) = comment.strip_prefix("columns:") {
            columns.push((number + 1, said));
        } else if let Some(said) = comment.strip_prefix("whole:") {
            wholes.push((number + 1, said.trim()));
        }
    }
    let mut wrong = Vec::new();
    let kind = match kinds.as_slice() {
        [(_, "data")] => Some(Kind::Data),
        [(_, "exceptions")] => Some(Kind::Exceptions),
        [] => {
            wrong.push((0, Malformed::NoKind));
            None
        }
        [(number, other)] => {
            wrong.push((*number, Malformed::UnknownKind((*other).to_owned())));
            None
        }
        [_, (number, _), ..] => {
            wrong.push((*number, Malformed::KindTwice));
            None
        }
    };
    let declared_columns = match columns.as_slice() {
        [(number, said)] => match read_columns(said, reasonless) {
            Ok(columns) => Some(columns),
            Err(why) => {
                wrong.push((*number, why));
                None
            }
        },
        [] => {
            wrong.push((0, Malformed::NoColumns));
            None
        }
        [_, (number, _), ..] => {
            wrong.push((*number, Malformed::ColumnsTwice));
            None
        }
    };
    let whole = match wholes.as_slice() {
        [] => None,
        [(number, said)] => {
            let unit = said.strip_prefix('#').filter(|unit| {
                !unit.is_empty() && unit.bytes().all(|byte| byte.is_ascii_lowercase())
            });
            if unit.is_none() {
                wrong.push((*number, Malformed::WholeUnit((*said).to_owned())));
            }
            unit.map(str::to_owned)
        }
        [_, (number, _), ..] => {
            wrong.push((*number, Malformed::WholeTwice));
            None
        }
    };
    match (kind, declared_columns) {
        (Some(kind), Some(columns)) if wrong.is_empty() => Ok(Declaration {
            kind,
            columns,
            whole,
        }),
        _ => Err(wrong),
    }
}

/// The columns `said` declares, a tab before each.
fn read_columns(said: &str, reasonless: bool) -> Result<Vec<Column>, Malformed> {
    let mut columns = Vec::new();
    let mut names = Vec::new();
    for token in said.split('\t').map(str::trim) {
        if token.is_empty() {
            continue;
        }
        let column = if let Some(key) = token
            .strip_prefix('[')
            .and_then(|key| key.strip_suffix(":]"))
        {
            if key.is_empty() || !key.bytes().all(|byte| byte.is_ascii_lowercase()) {
                return Err(Malformed::KeyNotLowerCase(token.to_owned()));
            }
            if DEBT_KEYS.contains(&key) {
                return Err(Malformed::DebtColumnDeclared(token.to_owned()));
            }
            Column::Keyed(key.to_owned())
        } else if let Some(unit) = token.strip_prefix('#') {
            if unit.is_empty() || !unit.bytes().all(|byte| byte.is_ascii_lowercase()) {
                return Err(Malformed::FigureUnit(token.to_owned()));
            }
            Column::Figure(unit.to_owned())
        } else if token.contains([':', '[', ']']) {
            return Err(Malformed::KeyUnbracketed(token.to_owned()));
        } else {
            Column::Named(token.to_owned())
        };
        let name = token.to_owned();
        if names.contains(&name) {
            return Err(Malformed::ColumnTwice(name));
        }
        names.push(name);
        columns.push(column);
    }
    let figures = columns
        .iter()
        .filter(|column| matches!(column, Column::Figure(_)))
        .count();
    let subjects = columns
        .iter()
        .filter(|column| matches!(column, Column::Named(name) if name != WHY))
        .count();
    let why = columns.contains(&Column::Named(WHY.to_owned()));
    if subjects == 0 {
        Err(Malformed::NoSubject)
    } else if figures > 1 {
        Err(Malformed::FiguresTwice)
    } else if !why && !reasonless {
        Err(Malformed::NoReason)
    } else {
        Ok(columns)
    }
}

#[cfg(test)]
mod tests {
    use super::{Column, Declaration, Kind, declared};

    fn named(name: &str) -> Column {
        Column::Named(name.to_owned())
    }

    /// Partition over the header's forms, each against the grammar of
    /// CONTRIBUTING §10 (C-LISTS-1) as the oracle: a declaration read, and
    /// each way one is not.
    ///
    /// Verifies: C-LISTS-1
    #[test]
    fn a_header_declares_its_kind_and_columns_once_each() {
        assert_eq!(
            declared(
                "# prose\n#  kind: exceptions\n# columns:\tpath\t[lines:]\t#lines\twhy\n\
                 # whole: #lines\nrow\n# kind: data\n",
                false
            ),
            Ok(Declaration {
                kind: Kind::Exceptions,
                columns: vec![
                    named("path"),
                    Column::Keyed("lines".to_owned()),
                    Column::Figure("lines".to_owned()),
                    named("why"),
                ],
                whole: Some("lines".to_owned()),
            })
        );
        let wrong = |text: &str| match declared(text, false) {
            Ok(declaration) => panic!("{text:?} read as {declaration:?}"),
            Err(wrong) => wrong
                .into_iter()
                .map(|(line, why)| format!("{line}: {why}"))
                .collect::<Vec<_>>()
                .join("; "),
        };
        let columns = "# columns:\tpath\twhy\n";
        // Each message says the fix: the header's lines to write.
        assert!(wrong(columns).starts_with("0: declares no kind: write `# kind: data`"));
        assert!(
            wrong(&format!("# kind: lists\n{columns}")).starts_with("1: declares the kind `lists`")
        );
        assert!(
            wrong(&format!("# kind: data\n# kind: data\n{columns}"))
                .starts_with("2: declares its kind twice")
        );
        assert!(
            wrong("# kind: data\n")
                .starts_with("0: declares no columns: write `# columns:` and its rows' columns")
        );
        assert!(
            wrong(&format!("# kind: data\n{columns}{columns}"))
                .starts_with("3: declares its columns twice")
        );
        for (said, why) in [
            (
                "path\t[until:]\twhy",
                "a debt's or a grant's column, which every list has without declaring it: take it \
                 out of `# columns:`",
            ),
            ("path\t[Lines:]\twhy", "a key is lower-case letters"),
            ("path\t[:]\twhy", "a key is lower-case letters"),
            ("path\t#\twhy", "a figure is `#` and its unit"),
            (
                "path\tsites: <n>\twhy",
                "a key's column is written `[key:]` -- a column a row may have",
            ),
            ("path\tpath\twhy", "declares the column `path` twice"),
            ("why", "declares no column that says what a row is about"),
            ("path\t#lines\t#bytes\twhy", "more than one figure"),
            (
                "path\tliteral",
                "declares no column `why`: every row of a list says why it stands -- add `why`",
            ),
        ] {
            let said = wrong(&format!("# kind: data\n# columns:\t{said}\n"));
            assert!(said.starts_with("2: ") && said.contains(why), "{said}");
        }
        for (whole, why) in [
            ("# whole: lines\n", "2: declares `lines` excepted whole"),
            ("# whole: #\n", "2: declares `#` excepted whole"),
            ("# whole: #Lines\n", "2: declares `#Lines` excepted whole"),
            (
                "# whole: #lines\n# whole: #lines\n",
                "3: declares twice what a row excepts whole",
            ),
        ] {
            let said = wrong(&format!("# kind: data\n{whole}{columns}"));
            assert!(said.starts_with(why), "{said}");
        }
        // A row ends the header: a declaration after it is none.
        assert!(wrong("row\n# kind: data\n# columns:\tpath\twhy\n").contains("no kind"));
        // A list whose reason is another's question declares none.
        assert!(declared("# kind: exceptions\n# columns:\tpath\t#lines\n", true).is_ok());
    }

    /// Example: the keys a row may carry are the declared `[key:]` columns,
    /// in order, wherever they stand; the oracle is the declaration itself.
    ///
    /// Verifies: C-LISTS-1
    #[test]
    fn a_declaration_says_its_optional_keys() {
        let declaration = declared(
            "# kind: data\n# columns:\tpath\t[varies:]\twhy\t[open:]\n",
            false,
        )
        .expect("declared");
        assert_eq!(declaration.keys().collect::<Vec<_>>(), ["varies", "open"]);
    }
}

// SPDX-License-Identifier: MIT OR Apache-2.0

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
//! A fourth line, `# subjects:`, may say what a named column's every cell
//! names in the tree -- `<column>: <kind>`, a tab before each -- so that a
//! row whose subject is gone is found (C-LISTS-3): the kinds are the
//! lists' rule's to read, the line only that each names a column declared.
//!
//! The columns of a debt or a grant -- `until:`, `row:` and `granted:` --
//! are the rule's own, never declared: they stand before `why`, or at a
//! row's end in a list that has none.
//!
//! A header that is no declaration is refused line by line, each wrong
//! line at its place ([`Wrong::At`]); a line the header lacks has no place,
//! and is said of the table ([`Wrong::Lacks`]).

use atomos_text_location::Location;

use crate::line::{self, Line};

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
    /// What a named column's cells name in the tree, each said as
    /// `# subjects:` writes it: the column, and the kind as written.
    pub subjects: Vec<Subject>,
    /// Where its `# columns:` line declares its first column.
    pub at: Location,
}

/// What every cell of a named column names, as `# subjects:` says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    /// The column, by its name.
    pub column: String,
    /// The kind of thing its cells name, as written after `: `.
    pub kind: String,
}

/// A line a list's header lacks, each a variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Lack {
    /// No line says the kind.
    #[error(
        "declares no kind: write `# kind: data` (each row a fact a rule needs, with why) or `# kind: \
         exceptions` (each row a breach: a debt or the owner's grant) before its first row, with \
         `# columns:` beside it, and in its prose why (CONTRIBUTING §10)"
    )]
    Kind,
    /// No line says the columns.
    #[error(
        "declares no columns: write `# columns:` and its rows' columns, a tab before each -- a name, \
         `#<unit>` for a figure, `[key:]` for one a row may have, and `why` -- before its first \
         row, as `# columns:<TAB>path<TAB>why` (CONTRIBUTING §10)"
    )]
    Columns,
}

/// What is wrong with a list's header: a line it lacks, or a line that is
/// wrong, at its place.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Wrong {
    /// A line the header lacks: said of the table, which has no place for
    /// it.
    #[error("the table {0}")]
    Lacks(Lack),
    /// A line that is no declaration, at its place.
    #[error("line {}, column {} {why}", at.line(), at.column())]
    At {
        /// Where: the word or the column that is wrong.
        at: Location,
        /// Why.
        why: Malformed,
    },
}

/// What is wrong with a list's declaration, each condition a variant.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// A kind that is neither.
    #[error(
        "declares the kind `{0}`: a list is `data` or `exceptions`, written `# kind: data` or `# \
         kind: exceptions`"
    )]
    UnknownKind(String),
    /// Two lines say the kind.
    #[error("declares its kind twice: keep one `# kind:` line")]
    KindTwice,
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
    /// Two lines say what the columns name.
    #[error("declares twice what its columns name: keep one `# subjects:` line")]
    SubjectsTwice,
    /// A subject not written `<column>: <kind>`.
    #[error(
        "declares the subject `{0}`: write each as `<column>: <kind>`, a tab before each, as \
         `# subjects:<TAB>path: path`"
    )]
    SubjectUnwritten(String),
    /// A subject of a column the list does not declare by its name.
    #[error(
        "declares what `{0}` names, which is no named column of `# columns:`: name a column it \
         declares, never `why`, a figure or a key"
    )]
    SubjectOfNoColumn(String),
    /// Two subjects of one column.
    #[error("declares what `{0}` names twice: one kind a column")]
    SubjectTwice(String),
}

impl Wrong {
    /// Its line, counting from one, where it is at one: none for a line
    /// the header lacks.
    #[must_use]
    pub fn line(&self) -> Option<usize> {
        match self {
            Self::Lacks(_) => None,
            Self::At { at, .. } => usize::try_from(at.line()).ok(),
        }
    }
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
/// `reasonless`; or, where it is no declaration, what is wrong.
///
/// # Errors
///
/// Each line the header lacks, and each line of it that is no declaration,
/// at its place, with its [`Malformed`].
pub fn declared(text: &str, reasonless: bool) -> Result<Declaration, Vec<Wrong>> {
    let mut kinds = Vec::new();
    let mut columns = Vec::new();
    let mut wholes = Vec::new();
    let mut subjects = Vec::new();
    for line in line::lines(text) {
        if line.text.trim().is_empty() {
            continue;
        }
        let Some(comment) = line.text.strip_prefix('#') else {
            break;
        };
        let comment = comment.trim_start();
        let begins = line.text.len() - comment.len();
        if let Some(kind) = comment.strip_prefix("kind:") {
            kinds.push((line, begins, said(&line, kind)));
        } else if let Some(said) = comment.strip_prefix("columns:") {
            columns.push((line, begins, line.text.len() - said.len()));
        } else if let Some(whole) = comment.strip_prefix("whole:") {
            wholes.push((line, said(&line, whole)));
        } else if let Some(said) = comment.strip_prefix("subjects:") {
            subjects.push((line, begins, line.text.len() - said.len()));
        }
    }
    let mut wrong = Vec::new();
    let mut at = |line: &Line<'_>, byte: usize, why: Malformed| {
        wrong.push(Wrong::At {
            at: line.place(byte),
            why,
        });
    };
    let kind = match kinds.as_slice() {
        [(_, _, (_, "data"))] => Some(Kind::Data),
        [(_, _, (_, "exceptions"))] => Some(Kind::Exceptions),
        [] => None,
        [(line, _, (byte, other))] => {
            at(line, *byte, Malformed::UnknownKind((*other).to_owned()));
            None
        }
        [_, (line, begins, _), ..] => {
            at(line, *begins, Malformed::KindTwice);
            None
        }
    };
    let declared_columns = match columns.as_slice() {
        [(line, begins, from)] => match read_columns(line, *from, reasonless) {
            Ok(columns) => Some(columns),
            Err((byte, why)) => {
                at(line, byte.unwrap_or(*begins), why);
                None
            }
        },
        [] => None,
        [_, (line, begins, _), ..] => {
            at(line, *begins, Malformed::ColumnsTwice);
            None
        }
    };
    let whole = match wholes.as_slice() {
        [] => None,
        [(line, (byte, said))] => {
            let unit = said.strip_prefix('#').filter(|unit| {
                !unit.is_empty() && unit.bytes().all(|byte| byte.is_ascii_lowercase())
            });
            if unit.is_none() {
                at(line, *byte, Malformed::WholeUnit((*said).to_owned()));
            }
            unit.map(str::to_owned)
        }
        [_, (line, (byte, _)), ..] => {
            at(line, *byte, Malformed::WholeTwice);
            None
        }
    };
    let subjects = declared_columns
        .as_ref()
        .map_or_else(Vec::new, |(columns, _)| {
            subjects_of(&subjects, columns).unwrap_or_else(|(line, byte, why)| {
                at(&line, byte, why);
                Vec::new()
            })
        });
    let mut lacking = Vec::new();
    if kinds.is_empty() {
        lacking.push(Wrong::Lacks(Lack::Kind));
    }
    if columns.is_empty() {
        lacking.push(Wrong::Lacks(Lack::Columns));
    }
    lacking.append(&mut wrong);
    match (kind, declared_columns) {
        (Some(kind), Some((columns, at))) if lacking.is_empty() => Ok(Declaration {
            kind,
            columns,
            whole,
            subjects,
            at,
        }),
        _ => Err(lacking),
    }
}

/// The subjects the header's `# subjects:` lines, `said`, declare of
/// `columns`: none where it has none; or what is wrong, at its line and
/// byte -- the line twice, or a subject of the one line.
fn subjects_of<'t>(
    said: &[(Line<'t>, usize, usize)],
    columns: &[Column],
) -> Result<Vec<Subject>, (Line<'t>, usize, Malformed)> {
    match said {
        [] => Ok(Vec::new()),
        [(line, _, from)] => {
            read_subjects(line, *from, columns).map_err(|(byte, why)| (*line, byte, why))
        }
        [_, (line, begins, _), ..] => Err((*line, *begins, Malformed::SubjectsTwice)),
    }
}

/// The subjects `line` declares from its byte `from` on, a tab before
/// each, of `columns`; or what is wrong, at the subject that is.
fn read_subjects(
    line: &Line<'_>,
    from: usize,
    columns: &[Column],
) -> Result<Vec<Subject>, (usize, Malformed)> {
    let mut subjects: Vec<Subject> = Vec::new();
    let said = line.text.get(from..).unwrap_or_default();
    let mut start = from;
    for written in said.split('\t') {
        let begins = start + (written.len() - written.trim_start().len());
        start += written.len() + 1;
        let token = written.trim();
        if token.is_empty() {
            continue;
        }
        let wrong = |why: Malformed| Err((begins, why));
        let Some((column, kind)) = token
            .split_once(": ")
            .map(|(column, kind)| (column.trim(), kind.trim()))
            .filter(|(column, kind)| !column.is_empty() && !kind.is_empty())
        else {
            return wrong(Malformed::SubjectUnwritten(token.to_owned()));
        };
        if column == WHY || !columns.contains(&Column::Named(column.to_owned())) {
            return wrong(Malformed::SubjectOfNoColumn(column.to_owned()));
        }
        if subjects.iter().any(|subject| subject.column == column) {
            return wrong(Malformed::SubjectTwice(column.to_owned()));
        }
        subjects.push(Subject {
            column: column.to_owned(),
            kind: kind.to_owned(),
        });
    }
    Ok(subjects)
}

/// What `value`, the rest of a header's `line` after its word, says,
/// trimmed, beside its first byte in the line.
fn said<'t>(line: &Line<'t>, value: &'t str) -> (usize, &'t str) {
    let trimmed = value.trim_start();
    (line.text.len() - trimmed.len(), trimmed.trim_end())
}

/// The columns `line` declares from its byte `from` on, a tab before each,
/// and where the first is; or what is wrong, at the column that is where
/// one is.
fn read_columns(
    line: &Line<'_>,
    from: usize,
    reasonless: bool,
) -> Result<(Vec<Column>, Location), (Option<usize>, Malformed)> {
    let mut columns = Vec::new();
    let mut names = Vec::new();
    let mut first = None;
    let said = line.text.get(from..).unwrap_or_default();
    let mut start = from;
    for written in said.split('\t') {
        let begins = start + (written.len() - written.trim_start().len());
        start += written.len() + 1;
        let token = written.trim();
        if token.is_empty() {
            continue;
        }
        let wrong = |why: Malformed| Err((Some(begins), why));
        let column = if let Some(key) = token
            .strip_prefix('[')
            .and_then(|key| key.strip_suffix(":]"))
        {
            if key.is_empty() || !key.bytes().all(|byte| byte.is_ascii_lowercase()) {
                return wrong(Malformed::KeyNotLowerCase(token.to_owned()));
            }
            if DEBT_KEYS.contains(&key) {
                return wrong(Malformed::DebtColumnDeclared(token.to_owned()));
            }
            Column::Keyed(key.to_owned())
        } else if let Some(unit) = token.strip_prefix('#') {
            if unit.is_empty() || !unit.bytes().all(|byte| byte.is_ascii_lowercase()) {
                return wrong(Malformed::FigureUnit(token.to_owned()));
            }
            if columns
                .iter()
                .any(|column| matches!(column, Column::Figure(_)))
            {
                return wrong(Malformed::FiguresTwice);
            }
            Column::Figure(unit.to_owned())
        } else if token.contains([':', '[', ']']) {
            return wrong(Malformed::KeyUnbracketed(token.to_owned()));
        } else {
            Column::Named(token.to_owned())
        };
        let name = token.to_owned();
        if names.contains(&name) {
            return wrong(Malformed::ColumnTwice(name));
        }
        first.get_or_insert(begins);
        names.push(name);
        columns.push(column);
    }
    let subjects = columns
        .iter()
        .filter(|column| matches!(column, Column::Named(name) if name != WHY))
        .count();
    let why = columns.contains(&Column::Named(WHY.to_owned()));
    if subjects == 0 {
        Err((first, Malformed::NoSubject))
    } else if !why && !reasonless {
        Err((Some(line.text.len()), Malformed::NoReason))
    } else {
        Ok((columns, line.place(first.unwrap_or(from))))
    }
}

#[cfg(test)]
mod tests {
    use atomos_text_location::Location;

    use super::{Column, Declaration, Kind, Lack, Subject, Wrong, declared};

    fn named(name: &str) -> Column {
        Column::Named(name.to_owned())
    }

    /// What is wrong with the header `text`, each said, a semicolon between.
    fn wrong(text: &str) -> String {
        declared(text, false)
            .expect_err("no declaration")
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// Partition over the header's forms, each against the grammar of
    /// CONTRIBUTING §10 (C-LISTS-1) as the oracle: a declaration read, and
    /// each way one is not, each wrong line at its place (C-REFUSALS-1) and
    /// a line the header lacks said of the table.
    /// Verifies: C-LISTS-1, C-REFUSALS-1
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
                subjects: Vec::new(),
                at: Location::new(3, 12, 39),
            })
        );
        let columns = "# columns:\tpath\twhy\n";
        // Each message says the fix: the header's lines to write.
        assert!(wrong(columns).starts_with("the table declares no kind: write `# kind: data`"));
        assert_eq!(
            declared(columns, false),
            Err(vec![Wrong::Lacks(Lack::Kind)])
        );
        // A wrong line gives its line; a line the header lacks, none.
        let lines: Vec<Option<usize>> = declared("# kind: lists\n", false)
            .expect_err("no declaration")
            .iter()
            .map(Wrong::line)
            .collect();
        assert_eq!(lines, [None, Some(1)]);
        assert!(
            wrong(&format!("# kind: lists\n{columns}"))
                .starts_with("line 1, column 9 declares the kind `lists`")
        );
        assert!(
            wrong(&format!("# kind: data\n# kind: data\n{columns}"))
                .starts_with("line 2, column 3 declares its kind twice")
        );
        assert!(wrong("# kind: data\n").starts_with(
            "the table declares no columns: write `# columns:` and its rows' columns"
        ));
        assert!(
            wrong(&format!("# kind: data\n{columns}{columns}"))
                .starts_with("line 3, column 3 declares its columns twice")
        );
        // A row ends the header: a declaration after it is none.
        assert!(wrong("row\n# kind: data\n# columns:\tpath\twhy\n").contains("no kind"));
        // A list whose reason is another's question declares none.
        assert!(declared("# kind: exceptions\n# columns:\tpath\t#lines\n", true).is_ok());
    }

    /// Partition over a header's wrong columns and wrong whole, each
    /// against the grammar of CONTRIBUTING §10 (C-LISTS-1) as the oracle,
    /// each at the place of what is wrong (C-REFUSALS-1).
    /// Verifies: C-LISTS-1, C-REFUSALS-1
    #[test]
    fn a_header_s_wrong_column_or_whole_is_refused_at_its_place() {
        let columns = "# columns:\tpath\twhy\n";
        for (said, at, why) in [
            (
                "path\t[until:]\twhy",
                "line 2, column 17 ",
                "a debt's or a grant's column, which every list has without declaring it: take it \
                 out of `# columns:`",
            ),
            (
                "path\t[Lines:]\twhy",
                "line 2, column 17 ",
                "a key is lower-case letters",
            ),
            (
                "path\t[:]\twhy",
                "line 2, column 17 ",
                "a key is lower-case letters",
            ),
            (
                "path\t#\twhy",
                "line 2, column 17 ",
                "a figure is `#` and its unit",
            ),
            (
                "path\tsites: <n>\twhy",
                "line 2, column 17 ",
                "a key's column is written `[key:]` -- a column a row may have",
            ),
            (
                "path\tpath\twhy",
                "line 2, column 17 ",
                "declares the column `path` twice",
            ),
            (
                "why",
                "line 2, column 12 ",
                "declares no column that says what a row is about",
            ),
            (
                "path\t#lines\t#bytes\twhy",
                "line 2, column 24 ",
                "more than one figure",
            ),
            (
                "path\tliteral",
                "line 2, column 24 ",
                "declares no column `why`: every row of a list says why it stands -- add `why`",
            ),
        ] {
            let said = wrong(&format!("# kind: data\n# columns:\t{said}\n"));
            assert!(said.starts_with(at) && said.contains(why), "{said}");
        }
        for (whole, why) in [
            (
                "# whole: lines\n",
                "line 2, column 10 declares `lines` excepted whole",
            ),
            (
                "# whole: #\n",
                "line 2, column 10 declares `#` excepted whole",
            ),
            (
                "# whole: #Lines\n",
                "line 2, column 10 declares `#Lines` excepted whole",
            ),
            (
                "# whole: #lines\n# whole: #lines\n",
                "line 3, column 10 declares twice what a row excepts whole",
            ),
        ] {
            let said = wrong(&format!("# kind: data\n{whole}{columns}"));
            assert!(said.starts_with(why), "{said}");
        }
    }

    /// Decision table over `# subjects:`: each named column's kind read in
    /// order; a subject not written `<column>: <kind>`, of a column not
    /// declared by its name -- `why`, a figure, a key, a misspelt one -- a
    /// column given twice, and the line twice, each refused at its place
    /// (C-REFUSALS-1). Oracle: the grammar of CONTRIBUTING §10.
    /// Verifies: C-LISTS-1, C-REFUSALS-1, REQ-CI-6182
    #[test]
    fn a_header_says_what_its_named_columns_name_once_each() {
        let columns = "# kind: data\n# columns:\tpath\tfunction\t#lines\t[open:]\twhy\n";
        assert_eq!(
            declared(
                &format!("{columns}# subjects:\tpath: path\tfunction: item in path\n"),
                false
            )
            .map(|declaration| declaration.subjects),
            Ok(vec![
                Subject {
                    column: "path".to_owned(),
                    kind: "path".to_owned(),
                },
                Subject {
                    column: "function".to_owned(),
                    kind: "item in path".to_owned(),
                },
            ])
        );
        for (said, why) in [
            (
                "path",
                "line 3, column 13 declares the subject `path`: write each as `<column>: <kind>`",
            ),
            ("path: ", "line 3, column 13 declares the subject `path:`"),
            (": path", "line 3, column 13 declares the subject `: path`"),
            (
                "why: path",
                "line 3, column 13 declares what `why` names, which is no named column",
            ),
            (
                "lines: path",
                "line 3, column 13 declares what `lines` names",
            ),
            ("open: path", "line 3, column 13 declares what `open` names"),
            (
                "paths: path",
                "line 3, column 13 declares what `paths` names",
            ),
            (
                "path: path\tpath: crate",
                "line 3, column 24 declares what `path` names twice",
            ),
        ] {
            let refused = wrong(&format!("{columns}# subjects:\t{said}\n"));
            assert!(refused.starts_with(why), "{said}: {refused}");
        }
        let twice = declared(
            &format!("{columns}# subjects:\tpath: path\n# subjects:\tpath: path\n"),
            false,
        )
        .expect_err("twice");
        assert_eq!(twice.len(), 1);
        assert_eq!(twice[0].line(), Some(4));
        assert!(
            twice[0]
                .to_string()
                .starts_with("line 4, column 3 declares twice what its columns name")
        );
        // Where the columns do not read, the subjects are not judged.
        assert_eq!(
            declared("# kind: data\n# subjects:\tpath: path\n", false)
                .expect_err("no columns")
                .len(),
            1
        );
    }

    /// Example: the keys a row may carry are the declared `[key:]` columns,
    /// in order, wherever they stand; the oracle is the declaration itself.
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

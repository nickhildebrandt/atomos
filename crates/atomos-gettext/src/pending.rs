// SPDX-License-Identifier: MIT OR Apache-2.0

//! The list of messages a desktop app's catalogues do not translate yet,
//! `po/untranslated.tsv` (the desktop's rulebook, R9.5), read here for the
//! app's translations test, which lets a listed language leave a listed
//! message untranslated. The release, which signs no commit whose lists hold
//! a row for a language that ships, reads the rows itself, as lines
//! (`atomos-ci`'s `release::held`): it may not link the desktop's crates
//! (decision 0103).
//!
//! A row is three columns separated by tabs, the message's context (empty
//! for none), its identifier, and why it is listed -- the release it must be
//! translated by -- a tab, a line feed and a backslash in the first two
//! written `\t`, `\n` and `\\`. A line that begins with `#` is a comment, and
//! an empty line is none.

/// A row of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The line it is on, counted from one.
    pub line: usize,
    /// The message's context, where the column is not empty.
    pub context: Option<String>,
    /// The message's identifier, unescaped.
    pub identifier: String,
    /// Why the message is listed, as written.
    pub why: String,
}

atomos_error::error! {
    /// Why a list does not read. Every variant names the line, counted from one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A row has not three columns.
        #[error("line {line}: a row has three columns, context, identifier and why")]
        Columns {
            /// The line.
            line: usize,
        },
        /// A row names no message, or does not say why.
        #[error("line {line}: a row names its message and says why")]
        Unexplained {
            /// The line.
            line: usize,
        },
        /// A backslash is no escape of the list's.
        #[error(
            "line {line}: a backslash before {following} is no escape of the list, which writes \\t, \\n and \\\\"
        )]
        Escape {
            /// The line.
            line: usize,
            /// What follows the backslash.
            following: String,
        },
    }
}

/// The rows of the list `text`, in its order.
///
/// # Errors
///
/// [`Error`], naming the first line that does not read.
pub fn rows(text: &str) -> Result<Vec<Row>, Error> {
    let mut rows = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let number = index + 1;
        let columns: Vec<&str> = line.split('\t').collect();
        let [context, identifier, why] = columns[..] else {
            return Err(Error::Columns { line: number });
        };
        if why.trim().is_empty() || identifier.is_empty() {
            return Err(Error::Unexplained { line: number });
        }
        rows.push(Row {
            line: number,
            context: if context.is_empty() {
                None
            } else {
                Some(unescaped(context, number)?)
            },
            identifier: unescaped(identifier, number)?,
            why: why.to_owned(),
        });
    }
    Ok(rows)
}

/// A column of line `line` with its escapes undone.
fn unescaped(written: &str, line: usize) -> Result<String, Error> {
    let mut text = String::with_capacity(written.len());
    let mut characters = written.chars();
    while let Some(character) = characters.next() {
        if character != '\\' {
            text.push(character);
            continue;
        }
        match characters.next() {
            Some('t') => text.push('\t'),
            Some('n') => text.push('\n'),
            Some('\\') => text.push('\\'),
            other => {
                return Err(Error::Escape {
                    line,
                    following: other.map_or_else(
                        || String::from("the column's end"),
                        |character| format!("{character:?}"),
                    ),
                });
            }
        }
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, Row, rows};

    /// Verifies: R9.5. Technique: equivalence partitioning -- rows with and
    /// without a context, escapes, comments. Oracle: the list's format as R9.5
    /// writes it.
    #[test]
    fn a_list_s_rows_are_read_with_their_escapes_undone_and_its_comments_left_out() {
        let read = rows(
            "# A comment.\n\nmenu\tSave\tnew in the port: 1.0\n\tTab\\there\\nand \\\\ back\tby 1.0\n",
        );
        assert_eq!(
            read,
            Ok(vec![
                Row {
                    line: 3,
                    context: Some("menu".to_owned()),
                    identifier: "Save".to_owned(),
                    why: "new in the port: 1.0".to_owned(),
                },
                Row {
                    line: 4,
                    context: None,
                    identifier: "Tab\there\nand \\ back".to_owned(),
                    why: "by 1.0".to_owned(),
                },
            ])
        );
        assert_eq!(rows("# only a comment\n"), Ok(Vec::new()));
    }

    /// Verifies: R9.5. Technique: error guessing -- too few columns, no why, an
    /// unknown escape. Oracle: the line number of the row written.
    #[test]
    fn a_row_that_does_not_read_is_refused_at_its_line() {
        // Partition: too few columns, too many, no identifier, no reason,
        // an unknown escape, an escape at the column's end.
        let cases: [(&str, Error); 6] = [
            ("\tSave\n", Error::Columns { line: 1 }),
            ("#\n\tSave\twhy\tmore\n", Error::Columns { line: 2 }),
            ("\t\twhy\n", Error::Unexplained { line: 1 }),
            ("\tSave\t \n", Error::Unexplained { line: 1 }),
            (
                "\tSa\\ve\twhy\n",
                Error::Escape {
                    line: 1,
                    following: "'v'".to_owned(),
                },
            ),
            (
                "ctx\\\tSave\twhy\n",
                Error::Escape {
                    line: 1,
                    following: "the column's end".to_owned(),
                },
            ),
        ];
        for (text, error) in cases {
            assert_eq!(rows(text), Err(error), "{text:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R9.5. Technique: property-based round trip. Oracle: the
        /// identifier written.
        #[test]
        fn an_identifier_written_with_the_list_s_escapes_reads_back(
            identifier in "[^\\x00]{1,30}"
        ) {
            let written = identifier
                .replace('\\', "\\\\")
                .replace('\t', "\\t")
                .replace('\n', "\\n");
            prop_assume!(!written.contains('\r'));
            let read = rows(&format!("\t{written}\twhy\n"));
            prop_assert_eq!(read.map(|rows| rows[0].identifier.clone()), Ok(identifier));
        }
    }
}

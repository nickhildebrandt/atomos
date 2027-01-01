// SPDX-License-Identifier: MIT OR Apache-2.0

//! Why a line of a table is no row, and where: the crate's one refusal of a
//! row, whichever reader refused it -- a [`crate::Form`]'s, a
//! [`crate::Kinded`] form's, a list's ([`crate::list::rows`]).

use atomos_text_location::Location;

/// What makes a line no row of its table, each condition a variant.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misfit {
    /// The line ends before the column named.
    #[error("has no column `{0}`: write it, a tab before it")]
    Missing(String),
    /// The column named is empty, or white space alone.
    #[error("has the column `{0}` empty: every row writes every column")]
    Empty(String),
    /// An empty column of a list's row -- two tabs in a row, or one at an
    /// end -- where the list's optional columns leave which it is open.
    #[error("has an empty column: separate its columns by one tab each")]
    EmptyColumn,
    /// A carriage return in a column, which a line of a table ends with or
    /// holds nowhere.
    #[error("has a carriage return in a column: a column holds no line's end")]
    CarriageReturn,
    /// A column past the last its table declares, as written.
    #[error(
        "has more columns than are declared, from `{0}` on: declare the column, or take it off"
    )]
    Extra(String),
    /// A kind no form of the table declares.
    #[error("has the kind `{said}`, which no form of its table declares: write one of {kinds}")]
    UnknownKind {
        /// The kind, as written.
        said: String,
        /// The kinds the table's forms declare, each in backticks, a comma
        /// between two.
        kinds: String,
    },
    /// A row read by a form that is not its kind's: the reader's fault,
    /// said at the kind's column.
    #[error(
        "has the kind `{}`, whose columns its table declares as `{}`, read as `{}`: read a row by \
         its kind's form",
        .0.kind,
        .0.declared,
        .0.read
    )]
    OtherForm(Box<OtherForm>),
    /// A backslash in an escaped column that begins none of the one
    /// escape's four ([`escape`](fn@crate::escape)), as written with what follows it.
    #[error(
        "has the unknown escape `{0}`: write a backslash as `\\\\`, a tab as `\\t`, a line feed as \
         `\\n` and a carriage return as `\\r`"
    )]
    Escape(String),
    /// A figure that is no whole number, as written.
    #[error("says `{0}` where its figure, a whole number, stands")]
    NotAFigure(String),
    /// A keyed column where a named one stands, or past the row's end.
    #[error(
        "has `{0}` out of place or misspelt: a key's column stands where `# columns:` declares it, \
         written `key: value`"
    )]
    Misplaced(String),
    /// A debt's or a grant's column misspelt or out of order.
    #[error(
        "has `{0}` out of place or misspelt: write until: <YYYY-MM-DD>, row: M<milestone>.<item> \
         and granted: Q-<n>, each a column, in that order, before its why"
    )]
    DebtMisplaced(String),
}

/// A kind's columns read or written by a form that is not the kind's
/// ([`Misfit::OtherForm`], [`crate::Unwritable::OtherForm`]): held apart, so
/// that a refusal is no larger for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherForm {
    /// The kind, as written.
    pub kind: String,
    /// The names of the kind's columns its table declares, a space between
    /// two.
    pub declared: String,
    /// The names of the form's columns, a space between two.
    pub read: String,
}

/// A line of a table that is no row of its form: where -- its line, and the
/// column in characters where what is wrong begins -- and why.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {}, column {} {misfit}", at.line(), at.column())]
pub struct Refused {
    /// Where: the column that is wrong, or the line's end where one is
    /// missing.
    pub at: Location,
    /// Why it is no row.
    pub misfit: Misfit,
}

impl Refused {
    /// Its line, counting from one, as the line a reader numbers rows by.
    #[must_use]
    pub fn line(&self) -> usize {
        usize::try_from(self.at.line()).unwrap_or(usize::MAX)
    }
}

#[cfg(test)]
mod tests {
    use atomos_text_location::Location;

    use super::{Misfit, Refused};

    /// Verifies: REQ-CI-6087, C-REFUSALS-1. Technique: partition. Oracle:
    /// specification (a refusal said names its line and its column, and its
    /// line is the line a reader numbers rows by).
    #[test]
    fn a_refusal_says_its_line_and_column_and_gives_its_line() {
        let refused = Refused {
            at: Location::new(7, 3, 40),
            misfit: Misfit::NotAFigure("seven".to_owned()),
        };
        assert_eq!(refused.line(), 7);
        assert_eq!(
            refused.to_string(),
            "line 7, column 3 says `seven` where its figure, a whole number, stands"
        );
    }
}

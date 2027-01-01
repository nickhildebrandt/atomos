// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tab-separated values, read once (IANA's `text/tab-separated-values`):
//! the one reader of every table of the workspace, the CI's driver's and
//! the product's alike (decision 0200: a function both need lives in a
//! leaf beneath both, never twice).
//!
//! - [`Form`]: a table's columns, declared by its reader once, by name and
//!   in their order; every row read by them, refused at its line and column
//!   where a column is missing, empty or one too many, and written by them;
//! - [`Escaped`]: a form whose named columns hold any text, written in the
//!   one escape ([`escape()`], [`unescape`]) and read back as they were;
//! - [`Kinded`]: a table whose rows begin with the same columns, one of them
//!   the row's kind, and go on in the kind's own form;
//! - [`cells`]: a line's cells, read under no form, for what reads any
//!   table alike (a merge of two sides of one);
//! - [`declaration`]: what one of the repository's lists declares of itself
//!   in its header, its kind and its columns (CONTRIBUTING §10), which a
//!   list's reader holds its form to ([`Form::declared`]);
//! - [`list`]: a list's rows, each read against its declaration -- its
//!   optional `[key:]` columns, its figure, and a debt's and a grant's
//!   columns, which a form of named columns alone cannot read, handed on as
//!   written: a debt is read by the repository's rules
//!   (`atomos_roadmap::Debt`), no part of a table's form.
//!
//! Every refusal of a row is one [`Refused`]: its place, the line and the
//! column in characters (atomos-text-location's `Location`, C-REFUSALS-1),
//! and why, a [`Misfit`].
//!
//! It depends on `thiserror` and the one place type alone, so that no
//! program that reads a table carries the repository's bookkeeping.
//!
//! A reader declares its table's form once, reads each row into its own
//! row type, and refuses a line by the line and the column it is at:
//!
//! ```
//! use atomos_text_location::Location;
//! use atomos_tsv::{Form, Misfit, Refused};
//!
//! /// A row of the host's tools.
//! struct Tool<'t> {
//!     kind: &'t str,
//!     name: &'t str,
//! }
//!
//! const TOOLS: Form<3> = Form::new(["kind", "name", "why"]);
//!
//! let text = "# kind: data\n# columns:\tkind\tname\twhy\npackage\tgit\tthe sources\n";
//! TOOLS.declared(text).expect("the list declares the form its reader reads");
//! let tools: Vec<Tool> = TOOLS
//!     .rows(text)
//!     .map(|row| row.map(|row| {
//!         let [kind, name, _why] = row.values;
//!         Tool { kind, name }
//!     }))
//!     .collect::<Result<_, _>>()
//!     .expect("every line a row");
//! assert_eq!((tools[0].kind, tools[0].name), ("package", "git"));
//!
//! let refused = TOOLS.rows("program\tcargo\n").next();
//! assert_eq!(
//!     refused,
//!     Some(Err(Refused {
//!         at: Location::new(1, 14, 13),
//!         misfit: Misfit::Missing("why".to_owned()),
//!     }))
//! );
//! ```

#![forbid(unsafe_code)]

pub mod declaration;
mod escape;
mod form;
mod kinded;
mod line;
pub mod list;
mod refusal;

pub use escape::{UnknownEscape, escape, unescape};
pub use form::{
    Cells, Escaped, EscapedRows, Fields, Form, Rows, Undeclared, Unescaped, Unwritable, cells,
};
pub use kinded::{Kinded, KindedRow, KindedRows};
pub use refusal::{Misfit, OtherForm, Refused};

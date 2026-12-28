// SPDX-License-Identifier: Apache-2.0

//! Tab-separated values, read once (IANA's `text/tab-separated-values`):
//! the one reader of every table of the workspace, the CI's driver's and
//! the product's alike (decision 0200: a function both need lives in a
//! leaf beneath both, never twice).
//!
//! - [`Form`]: a table's columns, declared by its reader once, by name and
//!   in their order; every row read by them, refused at its line where a
//!   column is missing, empty or one too many, and written by them;
//! - [`facts`]: what a table says of itself in lines of its prose a mark
//!   begins, each a key and a value, refused by its line alone where it is
//!   none;
//! - [`declaration`]: what one of the repository's lists declares of itself
//!   in its header, its kind and its columns (CONTRIBUTING §10), which a
//!   list's reader holds its form to ([`Form::declared`]);
//! - [`list`]: a list's rows, each read against its declaration -- its
//!   optional `[key:]` columns, its figure, and a debt's and a grant's
//!   columns, which a form of named columns alone cannot read.
//!
//! A leaf, on `thiserror` alone.
//!
//! A reader declares its table's form once, reads each row into its own
//! row type, and refuses a line by the line it is on:
//!
//! ```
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
//! assert_eq!(refused, Some(Err(Refused { line: 1, misfit: Misfit::Missing("why") })));
//! ```

#![forbid(unsafe_code)]

pub mod declaration;
mod form;
pub mod list;

pub use form::{
    Fact, Fields, Form, Misfit, Refused, Rows, Undeclared, Unstated, Unwritable, facts,
};

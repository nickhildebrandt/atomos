// SPDX-License-Identifier: Apache-2.0

//! What tests find an element by: its role, name, states and value, with
//! strict queries and a text golden (decision 0393, design §1 C6).
//!
//! Tests find an element by what a person sees of it -- its [`Role`] and
//! its name -- never by a class name or its place in the tree, and assert
//! its [`States`] and [`Value`] as text. The node the runtime keeps for an
//! element implements [`Source`] and gives its [`Semantics`] when asked:
//! the tree is read from those nodes when a test or the development
//! inspector asks, so that no second tree is kept and a running app
//! computes nothing for it. It never leaves the process.
//!
//! - [`find`] is the strict query: exactly one element of a role and a
//!   name, below any node; none and several are both an [`Error`] naming
//!   what is there.
//! - [`golden`] writes the tree as text, one element a line,
//!   `role "name" [states] value`, nested by indentation, in reading order.
//!
//! ```
//! use atomos_semantics::{Role, Semantics, Source, State, States, find, golden};
//!
//! /// A node of a tree: an app's runtime keeps nodes of its own.
//! struct Node {
//!     semantics: Option<Semantics>,
//!     children: Vec<Node>,
//! }
//!
//! impl Source for &Node {
//!     fn semantics(&self) -> Option<Semantics> {
//!         self.semantics.clone()
//!     }
//!
//!     fn children(&self) -> impl Iterator<Item = Self> {
//!         self.children.iter()
//!     }
//! }
//!
//! let element = |semantics: Semantics| Node { semantics: Some(semantics), children: Vec::new() };
//! let window = Node {
//!     semantics: Some(Semantics::new(Role::Window, "Calculator")),
//!     // A node only of layout: its children stand in its place.
//!     children: vec![Node {
//!         semantics: None,
//!         children: vec![
//!             element(Semantics::new(Role::Button, "Equals")),
//!             element(
//!                 Semantics::new(Role::ToggleButton, "Advanced")
//!                     .with_states(States::default().with(State::Checked)),
//!             ),
//!         ],
//!     }],
//! };
//!
//! assert_eq!(
//!     golden(&window),
//!     "window \"Calculator\"\n  button \"Equals\"\n  toggle-button \"Advanced\" [checked]\n",
//! );
//! let advanced = find(&window, Role::ToggleButton, "Advanced")?;
//! assert!(advanced.semantics.as_ref().is_some_and(|it| it.states().contains(State::Checked)));
//! assert!(find(&window, Role::Button, "Equal").is_err());
//! # Ok::<(), atomos_semantics::Error>(())
//! ```

#![forbid(unsafe_code)]

mod golden;
mod query;
mod role;
mod semantics;
mod source;
mod state;

pub use golden::golden;
pub use query::{Error, find};
pub use role::Role;
pub use semantics::{Semantics, Value};
pub use source::Source;
pub use state::{State, States};

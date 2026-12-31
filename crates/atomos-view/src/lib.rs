// SPDX-License-Identifier: Apache-2.0

//! The view runtime of atomos's own user interface library
//! ([decision 0393](../../../docs/decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md),
//! the desktop's rulebook R4.3): models, view functions, the element tree and
//! its keyed difference.
//!
//! A view is a plain Rust function of the window's state. It runs in a
//! scope, reads the state only through its [`ViewContext`], and returns an
//! [`Element`]. The [`Runtime`] owns the state; a handler changes it through
//! a [`WriteContext`], and the one flush of a turn runs again only the
//! scopes whose reads changed, comparing each new output with the shown one
//! into the [`Change`]s of the retained tree, each tagged with the
//! [`Phase`] it invalidates. Every run is recorded with the read that caused
//! it ([`Rerun`]), and a debug build runs each view function twice to find
//! one that is no function of its props and its reads ([`Checking`]).
//!
//! The window's time is its module [`time`]: the one clock, the main loop
//! whose turn runs the handlers, the flush and the frames in one order, the
//! executor, timers, workers, the frame clock and the loop's watchdog.
//!
//! A handle -- a [`Model`], a [`NodeId`] -- is `Clone` and not `Copy`: it
//! holds its runtime's identity, an allocation the runtime and its handles
//! share, so that a runtime refuses another's handle and no later runtime
//! takes the address over while a handle lives, with no global of the
//! process to count runtimes (CONTRIBUTING §5d rule 54).
//!
//! What it does not hold: the retained nodes themselves, their layout and
//! drawing, events beyond a handler's dispatch, animations and the lists --
//! the library's next blocks (design §5).
//!
//! ```
//! use atomos_view::{Cause, Change, Event, Kind, Node, Phase, Property, Runtime, scope};
//!
//! struct Button;
//! impl Kind for Button {
//!     const WORD: &'static str = "button";
//! }
//! struct Label;
//! impl Property for Label {
//!     type Value = String;
//!     const WORD: &'static str = "label";
//!     const PHASE: Phase = Phase::Layout;
//! }
//! struct Activate;
//! impl Event for Activate {
//!     type Payload = ();
//!     const WORD: &'static str = "activate";
//! }
//!
//! struct Counter {
//!     clicks: u64,
//! }
//!
//! fn counter(view: &mut atomos_view::ViewContext<'_, Counter>) -> Node<Counter> {
//!     let clicks = view.select(|counter: &Counter| counter.clicks);
//!     view.node(Button)
//!         .set(Label, format!("{clicks} clicks"))
//!         .on(Activate, |counter, ()| counter.clicks += 1)
//! }
//!
//! let mut runtime = Runtime::new(|_| Counter { clicks: 0 });
//! let shown = runtime.mount(scope((), counter))?;
//! let Some(Change::Root { node }) = shown.changes.last() else {
//!     panic!("the first flush shows the root last");
//! };
//!
//! // The button pressed: the handler counts, the view runs again, and the
//! // one change is the label's.
//! assert!(runtime.dispatch(node, Activate, &())?);
//! let flushed = runtime.flush()?;
//! assert!(matches!(flushed.changes.as_slice(), [Change::Set { .. }]));
//! assert!(matches!(flushed.reruns[0].cause, Cause::Selected { .. }));
//! # Ok::<(), atomos_view::Error>(())
//! ```

#![forbid(unsafe_code)]

mod change;
mod element;
mod error;
mod model;
mod record;
mod runtime;
mod scope;
pub mod time;
mod view;
mod write;

pub use change::{Change, NodeId, Phase};
pub use element::{Element, Event, EventId, Key, Kind, KindId, Node, Property, PropertyId, Value};
pub use error::Error;
pub use model::{Model, Models, Origin};
pub use record::{Cause, Counts, Flushed, Rerun};
pub use runtime::{Checking, Runtime};
pub use scope::scope;
pub use view::ViewContext;
pub use write::{EffectContext, WriteContext};

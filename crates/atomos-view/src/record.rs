// SPDX-License-Identifier: Apache-2.0

//! What a flush did and why (frameworks §7 rule 15): the changes it hands
//! the retained tree, each scope it ran with the read that made it run, and
//! the counts of every computation it ran -- scopes, selections, effects --
//! and of the changes by phase, which the budgets of the test world are
//! held to. The runtime keeps
//! nothing of it past the flush: the caller -- the display, the test world,
//! the inspector -- takes what it needs.

use std::fmt;
use std::panic::Location;

use crate::change::{Change, Phase};
use crate::signal::Origin;

/// Why a scope ran.
///
/// ```
/// use atomos_view::{Cause, Kind, NodeElement, Runtime, StateContext};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
///
/// fn number(view: &mut StateContext<'_, u64>) -> NodeElement {
///     let number = view.select(|number: &u64| *number);
///     NodeElement::new(Label).key(number)
/// }
///
/// let mut runtime = Runtime::new(|_| 0_u64);
/// assert_eq!(runtime.mount((), number)?.reruns[0].cause, Cause::Mounted);
/// runtime.handle(|number| **number += 1)?;
/// let cause = runtime.flush()?.reruns[0].cause;
/// assert!(cause.to_string().starts_with("the value it selected from the state at "));
/// # Ok::<(), atomos_view::Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// It was shown for the first time.
    Mounted,
    /// The scope around it ran and gave it other props.
    Props,
    /// What it read whole changed.
    Read {
        /// What it read.
        origin: Origin,
        /// Where the view read it.
        at: &'static Location<'static>,
    },
    /// A value it selected changed.
    Selected {
        /// What the value is selected from.
        origin: Origin,
        /// Where the view selected it.
        at: &'static Location<'static>,
    },
}

impl fmt::Display for Cause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mounted => formatter.write_str("it was shown for the first time"),
            Self::Props => formatter.write_str("the scope around it gave it other props"),
            Self::Read { origin, at } => {
                write!(formatter, "{origin}, which it read whole at {at}, changed")
            }
            Self::Selected { origin, at } => write!(
                formatter,
                "the value it selected from {origin} at {at} changed"
            ),
        }
    }
}

/// One run of a scope, and why.
///
/// ```
/// use atomos_view::{Kind, NodeElement, Runtime, StateContext};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
///
/// fn title(_: &mut StateContext<'_, ()>) -> NodeElement {
///     NodeElement::new(Label)
/// }
///
/// let mut runtime = Runtime::new(|_| ());
/// let shown = runtime.mount((), title)?;
/// assert!(shown.reruns[0].view.ends_with("::title"));
/// assert!(shown.reruns[0].to_string().ends_with("::title ran: it was shown for the first time"));
/// # Ok::<(), atomos_view::Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rerun {
    /// The path of the view function that ran.
    pub view: &'static str,
    /// Why it ran.
    pub cause: Cause,
}

impl fmt::Display for Rerun {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} ran: {}", self.view, self.cause)
    }
}

/// How much work a flush did, counted: what a budget of the test world
/// holds, the same in every build. The work of the retained tree is
/// counted by its changes, each by the phase it invalidates; how many nodes
/// a phase then reaches is the retained tree's own count.
///
/// ```
/// use atomos_view::{Counts, Kind, NodeElement, Runtime, StateContext};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
///
/// fn number(view: &mut StateContext<'_, u64>) -> NodeElement {
///     let even = view.select(|number: &u64| number % 2 == 0);
///     NodeElement::new(Label).key(u64::from(even))
/// }
///
/// let mut runtime = Runtime::new(|_| 0_u64);
/// runtime.mount((), number)?;
/// runtime.handle(|number| **number += 2)?;
/// // The value was computed again, found the same, and nothing ran.
/// assert_eq!(runtime.flush()?.counts, Counts { evaluated: 1, ..Counts::default() });
/// # Ok::<(), atomos_view::Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts {
    /// Scopes run.
    pub ran: usize,
    /// Scopes passed over whole: their props unchanged, and no value they
    /// read changed.
    pub skipped: usize,
    /// Selections computed again after a change of what they select from.
    pub evaluated: usize,
    /// Effects run: kept effects woken or just declared, and one-off
    /// effects the handlers left.
    pub effects: usize,
    /// Changes that invalidate the paint alone.
    pub paint: usize,
    /// Changes that invalidate the layout.
    pub layout: usize,
    /// Changes of the structure.
    pub structure: usize,
}

impl Counts {
    /// Counts `change` by its phase.
    pub(crate) fn count(&mut self, change: &Change) {
        match change.phase() {
            Phase::Paint => self.paint += 1,
            Phase::Layout => self.layout += 1,
            Phase::Structure => self.structure += 1,
        }
    }
}

/// What a flush did: the changes in the order they apply, the scopes it
/// ran in the order they ran, each with its cause, and the counts.
///
/// ```
/// use atomos_view::{Flushed, Runtime};
///
/// // A flush with nothing to do does nothing.
/// assert_eq!(Runtime::new(|_| ()).flush()?, Flushed::default());
/// # Ok::<(), atomos_view::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Flushed {
    /// The changes of the retained tree.
    pub changes: Vec<Change>,
    /// The scopes run.
    pub reruns: Vec<Rerun>,
    /// The work counted.
    pub counts: Counts,
}

impl Flushed {
    /// Adds `change`, counted by its phase.
    pub(crate) fn change(&mut self, change: Change) {
        self.counts.count(&change);
        self.changes.push(change);
    }
}

#[cfg(test)]
mod tests {
    use std::panic::Location;

    use super::{Cause, Counts, Flushed, Rerun};
    use crate::change::{Change, ViewNodeId};
    use crate::signal::Identity;
    use crate::signal::Origin;

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_run_is_said_with_its_view_and_its_cause() {
        let at = Location::caller();
        let origin = Origin::Signal {
            index: 2,
            type_path: "files::Listing",
        };
        let said = [
            Cause::Mounted,
            Cause::Props,
            Cause::Read { origin, at },
            Cause::Selected {
                origin: Origin::State,
                at,
            },
        ]
        .map(|cause| {
            Rerun {
                view: "files::row",
                cause,
            }
            .to_string()
        });
        assert_eq!(said[0], "files::row ran: it was shown for the first time");
        assert_eq!(
            said[1],
            "files::row ran: the scope around it gave it other props"
        );
        assert_eq!(
            said[2],
            format!(
                "files::row ran: signal 2 (files::Listing), which it read whole at {at}, changed"
            )
        );
        assert_eq!(
            said[3],
            format!("files::row ran: the value it selected from the state at {at} changed")
        );
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_change_is_counted_by_its_phase() {
        let mut flushed = Flushed::default();
        let node = ViewNodeId::new(Identity::new(), 0, 0);
        flushed.change(Change::Root { node: node.clone() });
        flushed.change(Change::Remove { node: node.clone() });
        assert_eq!(
            flushed.counts,
            Counts {
                structure: 2,
                ..Counts::default()
            }
        );
        assert_eq!(
            flushed.changes,
            [Change::Root { node: node.clone() }, Change::Remove { node }]
        );
    }
}

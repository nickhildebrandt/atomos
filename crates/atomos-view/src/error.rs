// SPDX-License-Identifier: Apache-2.0

//! What the runtime refuses. Each refusal is a fault of the program, found
//! in a view's output or by the debug check of its view functions -- a
//! duplicated key too, which says the view keys a list by something other
//! than its entries' identities; the runtime that refused stays refused, and
//! says the same refusal to every later call, since the retained tree no
//! longer shows its state.
//!
//! **Until a refused flush changes nothing** (roadmap M22.500, the block
//! uiview2's first item), a refusal ends the window's runtime, in a release
//! build too. So a list's key comes from the model's own identity -- a
//! row's number in the model's table, an id the model made unique -- never
//! from foreign text the model has not made unique: two files `A.txt` and
//! `a.txt` on a share that ignores case, or an id a provider sends twice.

use std::panic::Location;

use crate::element::Key;

atomos_error::error! {
    /// A refusal of the runtime.
    ///
    /// ```
    /// use atomos_view::{Error, Kind, Node, Runtime, StateContext};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn twice(_: &mut StateContext<'_, ()>) -> Node {
    ///     Node::new(Label).keyed([("notes.txt", Node::new(Label)), ("notes.txt", Node::new(Label))])
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| ());
    /// let refusal = runtime.mount((), twice).err();
    /// assert!(matches!(&refusal, Some(Error::Duplicated { view, .. }) if view.ends_with("::twice")));
    /// // Refused once, refused from then on.
    /// assert_eq!(runtime.flush().err(), refusal);
    /// ```
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// Two children of one node had the same key: a key is the entry's own
        /// identity in its model, never foreign text the model has not made
        /// unique (the module's documentation).
        #[error(
            "two children of one node in the output of {view} have the key {key}: a key tells a child apart from its siblings, so each entry of a list gives a key no other entry has: its own identity in its model, never foreign text -- a file's name, a provider's id -- the model has not made unique (the desktop's rulebook, R4.3, rule 7)"
        )]
        Duplicated {
            /// The view function whose output held them.
            view: &'static str,
            /// The key both had.
            key: Key,
        },
        /// A view function's second run, on the same props and state, gave
        /// other elements than its first.
        #[error(
            "the view function {view} gave other elements when it ran a second time on the same props and state: it reads what the runtime does not record -- a global, a clock, a random number -- or changes what it reads; a view is a function of its props and of what it reads through its context (the desktop's rulebook, R4.3, rule 2)"
        )]
        Unequal {
            /// The view function.
            view: &'static str,
        },
        /// A value a view function selected changed, and nothing a handler
        /// marked says so: a view or a selection changed state, a handler
        /// changed it through a shared reference, or the selection reads
        /// something besides state.
        #[error(
            "the value the view function {view} selected at {at} changed without a handler marking what it is selected from: state is changed only in a handler that takes it mutably -- never in a view or a selection, and never through a shared reference such as a `Cell`, in a handler either -- and a selection reads the state alone, never a clock or a global (the desktop's rulebook, R4.3, rules 2 and 3)"
        )]
        Written {
            /// The view function.
            view: &'static str,
            /// Where it selected the value.
            at: &'static Location<'static>,
        },
        /// A value a view function selected is not equal to itself, as a
        /// `NaN` is not.
        #[error(
            "the value the view function {view} selected at {at} is not equal to itself, as a NaN is not, so no flush can find it unchanged: select a value equal to itself -- a number's bits, or the number rounded (the desktop's rulebook, R4.3, rule 2)"
        )]
        Irreflexive {
            /// The view function.
            view: &'static str,
            /// Where it selected the value.
            at: &'static Location<'static>,
        },
        /// A scope that did not run in a flush, its props and the values it
        /// selected unchanged, gives other elements than the ones it shows.
        #[error(
            "the view function {view} did not run, its props and the values it selected unchanged, yet it now gives other elements: it reads what its props and its context do not hold -- a global, a clock -- or state changed outside a handler; read state through the context and change it in a handler (the desktop's rulebook, R4.3, rule 2)"
        )]
        Untracked {
            /// The view function.
            view: &'static str,
        },
        /// A node a view function gave holds a handler another runtime's view
        /// made: of another window, or of another state.
        #[error(
            "a node in the output of {view} holds a handler of {event} that another runtime's view made: a handler acts on the state of the window whose view made it, so each window's view makes its own handlers through its context and never keeps one for another window (the desktop's rulebook, R4.3, rule 3)"
        )]
        ForeignHandler {
            /// The view function whose output held it.
            view: &'static str,
            /// The word of the event it answers.
            event: &'static str,
        },
        /// A view function gave a scope that reads another state than the
        /// runtime's: one a runtime of another state's view made. A view of the
        /// same state another runtime's view made runs here as its own.
        #[error(
            "the output of {view} shows the view function {scope}, a view of the state {state}, which is not this runtime's state: a view of a state runs only in a runtime of that state, so a window's view shows views of its own state alone and never keeps one for a window of another (the desktop's rulebook, R4.3, rule 2)"
        )]
        ForeignState {
            /// The view function whose output held it.
            view: &'static str,
            /// The view function of the scope.
            scope: &'static str,
            /// The path of the state's type it reads.
            state: &'static str,
        },
    }
}

#[cfg(test)]
mod tests {
    use std::panic::Location;

    use super::Error;
    use crate::element::Key;

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_refusal_names_the_view_function_and_says_what_to_do() {
        let at = Location::caller();
        let duplicated = Error::Duplicated {
            view: "files::list",
            key: Key::from("notes.txt"),
        };
        assert!(duplicated.to_string().starts_with(
            "two children of one node in the output of files::list have the key \"notes.txt\":"
        ));
        let unequal = Error::Unequal { view: "files::row" }.to_string();
        assert!(unequal.starts_with("the view function files::row gave other elements"));
        let written = Error::Written {
            view: "files::row",
            at,
        }
        .to_string();
        assert!(written.contains(&format!(
            "selected at {at} changed without a handler marking what it is selected from"
        )));
        assert!(
            written
                .contains("never through a shared reference such as a `Cell`, in a handler either")
        );
        let irreflexive = Error::Irreflexive {
            view: "files::progress",
            at,
        }
        .to_string();
        assert!(irreflexive.starts_with(&format!(
            "the value the view function files::progress selected at {at} is not equal to itself"
        )));
        let untracked = Error::Untracked { view: "files::row" }.to_string();
        assert!(untracked.starts_with("the view function files::row did not run"));
        assert!(untracked.contains("read state through the context"));
        let handler = Error::ForeignHandler {
            view: "files::row",
            event: "activate",
        }
        .to_string();
        assert!(handler.starts_with(
            "a node in the output of files::row holds a handler of activate that another runtime's view made:"
        ));
        let state = Error::ForeignState {
            view: "files::window",
            scope: "files::row",
            state: "files::Listing",
        }
        .to_string();
        assert!(state.starts_with(
            "the output of files::window shows the view function files::row, a view of the state files::Listing, which is not this runtime's state:"
        ));
    }
}

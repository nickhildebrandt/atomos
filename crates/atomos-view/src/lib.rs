// SPDX-License-Identifier: Apache-2.0

//! The view runtime of atomos's own user interface library
//! ([decision 0393](../../../docs/decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md),
//! the desktop's rulebook R4.3): signals, view functions, the element tree
//! and its keyed difference.
//!
//! A view is a plain Rust function of the window's state. It runs in a
//! scope, reads the state and the signals beside it only through its
//! context, and returns an [`Element`]. The [`Runtime`] owns the state and
//! the signals; a handler changes them through a [`WriteContext`], and the
//! one flush of a turn runs again only the computations whose reads changed
//! -- the scopes, comparing each new output with the shown one into the
//! [`Change`]s of the retained tree, each tagged with the [`Phase`] it
//! invalidates, and the effects. Every run is recorded with the read that
//! caused it ([`Rerun`]), and a debug build runs each view function twice to
//! find one that is no function of its props and its reads ([`Checking`]).
//!
//! The window's time is its module [`time`]: the one clock, the main loop
//! whose turn runs the handlers, the flush and the frames in one order, the
//! executor, timers, workers, the frame clock and the loop's watchdog.
//!
//! **Signals** ([`Signal`]) are the values the runtime owns beside the
//! state: the app's own, living as long as the window, and those a
//! component keeps ([`ViewContext::keep`]), owned by its scope and freed
//! with it. Every read of one is tracked, and a write wakes exactly its
//! readers. A control shows and changes one value through a [`Binding`],
//! made from a signal -- the app's, one a model holds, or one the component
//! keeps ([`ViewContext::binding`], the one form) -- and a list reads a
//! [`Collection`]: its order in the list's view, each item in its row's, so
//! that a change of one item runs only the computations that read it.
//!
//! A component never sees the app's state type: a [`NodeElement`] and an
//! [`Element`] name none, a component's scope reads through a
//! [`ViewContext`], which has none, and it takes [`Handler`]s typed by what
//! their events carry alone, which the app's view makes from closures over
//! its state ([`StateContext::handler`]), and [`Binding`]s. What it keeps
//! and is bound to it writes by handlers of its own, closures over the
//! signals alone ([`ViewContext::handler`], through a [`SignalContext`]).
//! So a component is one function, compiled once in its own crate, for
//! every app.
//!
//! A handle of a node or a handler -- a [`ViewNodeId`], a [`Handler`] -- is
//! `Clone` and not `Copy`: it holds its runtime's identity, an allocation
//! the runtime and its handles share, so that a runtime refuses another's
//! handle and no later runtime takes the address over while a handle lives,
//! with no global of the process to count runtimes (CONTRIBUTING §5d rule
//! 54). A [`Signal`] is `Copy`, and carries a stamp its runtime drew in its
//! place: a freed or a foreign one is refused with a stated error.
//!
//! What it does not hold: the retained nodes themselves, their layout and
//! drawing, events beyond a handler's dispatch, animations and the lists --
//! the library's next blocks (design §5).
//!
//! ```
//! use atomos_view::{Cause, Change, Event, Kind, NodeElement, Phase, Property, Runtime, StateContext};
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
//! fn counter(view: &mut StateContext<'_, Counter>) -> NodeElement {
//!     let clicks = view.select(|counter: &Counter| counter.clicks);
//!     NodeElement::new(Button)
//!         .set(Label, format!("{clicks} clicks"))
//!         .on(Activate, view.handler(|counter, ()| counter.clicks += 1))
//! }
//!
//! let mut runtime = Runtime::new(|_| Counter { clicks: 0 });
//! let shown = runtime.mount((), counter)?;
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

mod binding;
mod change;
mod collection;
mod effect;
mod element;
mod error;
mod handler;
mod record;
mod runtime;
mod scope;
mod sealed;
mod signal;
mod state;
pub mod time;
mod view;
mod write;

pub use binding::{Binding, Lock, Readable};
pub use change::{Change, Phase, ViewNodeId};
pub use collection::{Collection, Items};
pub use effect::{EffectContext, ROUNDS};
pub use element::{
    Element, Event, EventId, Key, Kind, KindId, NodeElement, Property, PropertyId, PropertyValue,
};
pub use error::Error;
pub use handler::Handler;
pub use record::{Cause, Counts, Flushed, Rerun};
pub use runtime::{Checking, Runtime};
pub use scope::{Output, scope};
pub use signal::{Origin, Signal, Signals};
pub use state::StateContext;
pub use view::ViewContext;
pub use write::SignalContext;
pub use write::WriteContext;

#[cfg(test)]
mod tests {
    /// The Rust of each example in the documentation of the item whose
    /// first line in `source` -- a file of this crate -- is `item`, in
    /// order: what a refused example and its accepted twin are compared by.
    /// The item's attributes may stand between its documentation and it.
    pub(crate) fn examples(source: &str, item: &str) -> Vec<String> {
        let lines: Vec<&str> = source.lines().collect();
        let end = lines.iter().position(|line| *line == item).unwrap_or(0);
        let start = lines[..end]
            .iter()
            .rposition(|line| {
                let line = line.trim_start();
                !(line.starts_with("///") || line.starts_with("#["))
            })
            .map_or(0, |before| before + 1);
        let mut examples = Vec::new();
        let mut example: Option<String> = None;
        for line in lines[start..end]
            .iter()
            .filter_map(|line| line.trim_start().strip_prefix("///"))
            .map(|line| line.strip_prefix(' ').unwrap_or(line))
        {
            match (&mut example, line.starts_with("```")) {
                (None, true) => example = Some(String::new()),
                (Some(_), true) => examples.extend(example.take()),
                (Some(text), false) => {
                    text.push_str(line);
                    text.push('\n');
                }
                (None, false) => {}
            }
        }
        examples
    }

    /// The crate's sources, by their paths under `src`.
    const SOURCES: [(&str, &str); 18] = [
        ("binding.rs", include_str!("binding.rs")),
        ("change.rs", include_str!("change.rs")),
        ("collection.rs", include_str!("collection.rs")),
        ("effect.rs", include_str!("effect.rs")),
        ("element.rs", include_str!("element.rs")),
        ("error.rs", include_str!("error.rs")),
        ("handler.rs", include_str!("handler.rs")),
        ("lib.rs", include_str!("lib.rs")),
        ("record.rs", include_str!("record.rs")),
        ("runtime/mod.rs", include_str!("runtime/mod.rs")),
        ("runtime/nodes.rs", include_str!("runtime/nodes.rs")),
        ("runtime/tree.rs", include_str!("runtime/tree.rs")),
        ("scope.rs", include_str!("scope.rs")),
        ("sealed.rs", include_str!("sealed.rs")),
        ("signal.rs", include_str!("signal.rs")),
        ("state.rs", include_str!("state.rs")),
        ("view.rs", include_str!("view.rs")),
        ("write.rs", include_str!("write.rs")),
    ];

    /// Whether `text` names `Any` as a word of its own.
    fn names_any(text: &str) -> bool {
        text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .any(|word| word == "Any")
    }

    /// What of `source` an app reaches by its types, each declaration as
    /// one text: a public item's declaration -- a public field's, a public
    /// function's signature --, a public trait's or enum's whole body, each
    /// `impl` header and each associated type; comments and the tests left
    /// out.
    fn public_signatures(source: &str) -> Vec<String> {
        let product = source
            .split("\n#[cfg(test)]\nmod tests {")
            .next()
            .unwrap_or(source);
        let mut signatures = Vec::new();
        // The declaration read, and the line ending it where that is a
        // closing brace rather than the end of a signature.
        let mut reading: Option<(String, Option<String>)> = None;
        for line in product.lines() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            let indent = line.strip_suffix(code).unwrap_or_default();
            let associated = code.starts_with("type ") && !indent.is_empty();
            if reading.is_none()
                && !(code.starts_with("pub ") || code.starts_with("impl") || associated)
            {
                continue;
            }
            let (text, end) = reading.get_or_insert_with(|| {
                let whole = code.starts_with("pub trait ") || code.starts_with("pub enum ");
                (String::new(), whole.then(|| format!("{indent}}}")))
            });
            text.push_str(code);
            text.push('\n');
            let field = text.strip_prefix("pub ").is_some_and(|rest| {
                rest.split_once(':')
                    .is_some_and(|(name, _)| name.chars().all(|c| c.is_alphanumeric() || c == '_'))
            });
            let ended = match end {
                Some(end) => line == end,
                None => {
                    code.ends_with('{') || code.ends_with(';') || (field && code.ends_with(','))
                }
            };
            if ended {
                signatures.extend(reading.take().map(|(text, _)| text));
            }
        }
        signatures
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_public_signature_is_read_whole_and_a_private_one_or_a_comment_not_at_all() {
        let source = concat!(
            "/// Gives `&dyn Any`.\n",
            "pub(crate) fn hidden(&self) -> &dyn Any {}\n",
            "fn private() -> Box<dyn Any> {}\n",
            "type Call = Box<dyn Any>;\n",
            "pub struct Handler {\n",
            "    slot: Rc<dyn Any>,\n",
            "    pub shown: u32,\n",
            "}\n",
            "pub fn as_any(\n",
            "    self,\n",
            ") -> Box<dyn Any> {\n",
            "}\n",
            "pub trait Kind {\n",
            "    fn any(&self) -> &dyn Any;\n",
            "}\n",
            "pub enum PropertyValue {\n",
            "    Any(Box<dyn Any>),\n",
            "}\n",
            "impl AsRef<dyn Any> for Handler {\n",
            "    type Target = dyn Any;\n",
            "}\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    pub fn tested() -> Box<dyn Any> {}\n",
            "}\n",
        );
        assert_eq!(
            public_signatures(source),
            [
                "pub struct Handler {\n",
                "pub shown: u32,\n",
                "pub fn as_any(\nself,\n) -> Box<dyn Any> {\n",
                "pub trait Kind {\nfn any(&self) -> &dyn Any;\n}\n",
                "pub enum PropertyValue {\nAny(Box<dyn Any>),\n}\n",
                "impl AsRef<dyn Any> for Handler {\n",
                "type Target = dyn Any;\n",
            ]
        );
        assert!(names_any("-> &dyn Any {") && names_any("Any(x)"));
        assert!(!names_any("fn as_any(&self) -> AnyThing"));
    }

    /// Verifies: R4.3. Technique: exhaustive. Oracle: specification.
    #[test]
    fn no_public_signature_of_the_crate_gives_or_takes_an_any() {
        // Every module of the crate is read.
        let read: Vec<&str> = SOURCES.iter().map(|(path, _)| *path).collect();
        for (directory, source) in [("", SOURCES[7].1), ("runtime/", SOURCES[9].1)] {
            for module in source.lines().filter_map(|line| {
                line.strip_prefix("mod ")
                    .and_then(|rest| rest.strip_suffix(';'))
            }) {
                let file = format!("{directory}{module}.rs");
                let nested = format!("{directory}{module}/mod.rs");
                assert!(
                    read.contains(&file.as_str()) || read.contains(&nested.as_str()),
                    "{file} is not read"
                );
            }
        }
        let reached: Vec<(&str, String)> = SOURCES
            .iter()
            .flat_map(|(path, source)| {
                public_signatures(source)
                    .into_iter()
                    .map(move |signature| (*path, signature))
            })
            .filter(|(_, signature)| names_any(signature))
            .collect();
        assert!(
            reached.is_empty(),
            "an app reaches a value of any type through: {reached:?}"
        );
    }

    /// Verifies: R4.3. Technique: exhaustive. Oracle: specification. The
    /// one binding an app reaches is [`crate::Binding`]: no other public
    /// type is named a binding, and no public type, type alias or field
    /// holds a function or a closure a value could be read or written
    /// through.
    #[test]
    fn the_one_binding_an_app_reaches_is_binding() {
        let signatures: Vec<String> = SOURCES
            .iter()
            .flat_map(|(_, source)| public_signatures(source))
            .collect();
        let named: Vec<String> = signatures
            .iter()
            .filter_map(|signature| {
                let rest = ["pub struct ", "pub enum ", "pub trait ", "pub type "]
                    .iter()
                    .find_map(|head| signature.strip_prefix(head))?;
                Some(
                    rest.chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_')
                        .collect(),
                )
            })
            .filter(|name: &String| name.contains("Bind") || name.contains("Bound"))
            .collect();
        assert_eq!(named, ["Binding"]);
        let holding: Vec<&String> = signatures
            .iter()
            .filter(|signature| {
                !["pub fn ", "pub const fn ", "pub trait ", "impl", "type "]
                    .iter()
                    .any(|head| signature.starts_with(head))
            })
            .filter(|signature| signature.contains("Fn(") || signature.contains("fn("))
            .collect();
        assert_eq!(holding, Vec::<&String>::new());
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn an_item_s_examples_are_those_of_its_own_documentation_alone() {
        let source = concat!(
            "/// Before.\n",
            "/// ```\n",
            "/// before();\n",
            "/// ```\n",
            "fn before() {}\n",
            "\n",
            "    /// The item.\n",
            "    ///\n",
            "    /// ```compile_fail\n",
            "    /// refused();\n",
            "    /// ```\n",
            "    /// ```\n",
            "    /// accepted();\n",
            "    ///\n",
            "    /// ```\n",
            "    #[must_use]\n",
            "    fn item() {}\n",
        );
        assert_eq!(
            examples(source, "    fn item() {}"),
            ["refused();\n", "accepted();\n\n"]
        );
        assert_eq!(examples(source, "fn before() {}"), ["before();\n"]);
    }
}

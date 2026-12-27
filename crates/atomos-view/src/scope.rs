// SPDX-License-Identifier: Apache-2.0

//! Scopes (frameworks §7 rules 2 and 6): a view function with its props,
//! whose output the runtime keeps and runs again only when its props differ
//! from last time or a value it read through its context changed.

use std::any::{Any, TypeId, type_name};
use std::marker::PhantomData;

use crate::element::Element;
use crate::model::Models;
use crate::view::{Finding, Pass, ViewContext};

/// A scope as the runtime holds it, its props' and its function's types
/// forgotten.
pub(crate) trait Scoped<S: 'static> {
    /// The view function's own type: two scopes of one type run the same
    /// function on props of the same type.
    fn view_type(&self) -> TypeId;
    /// The view function's path, as a record and an error name it.
    fn view(&self) -> &'static str;
    /// Whether `other` runs the same view function.
    fn same_view(&self, other: &dyn Scoped<S>) -> bool {
        self.view_type() == other.view_type()
    }
    /// Whether `other`'s props equal these; false for another function.
    fn props_equal(&self, other: &dyn Scoped<S>) -> bool;
    /// Runs the view function on the props over `state` and `models`, for
    /// `pass`; gives its output, and what the run concluded
    /// ([`ViewContext::conclude`]).
    fn run<'a>(
        &'a self,
        state: &'a S,
        models: &'a Models,
        pass: Pass<'a, S>,
    ) -> (Element<S>, Option<Finding>);
    /// The scope as [`Any`], to compare its props with another's.
    fn as_any(&self) -> &dyn Any;
}

/// A view function `F` and its props `P`; `R` is what `F` returns.
struct Scope<P, F, R> {
    props: P,
    view: F,
    returns: PhantomData<fn() -> R>,
}

impl<S, P, F, R> Scoped<S> for Scope<P, F, R>
where
    S: 'static,
    P: PartialEq + 'static,
    F: Fn(&mut ViewContext<'_, S, P>) -> R + 'static,
    R: Into<Element<S>> + 'static,
{
    fn view_type(&self) -> TypeId {
        TypeId::of::<F>()
    }

    fn view(&self) -> &'static str {
        type_name::<F>()
    }

    fn props_equal(&self, other: &dyn Scoped<S>) -> bool {
        other
            .as_any()
            .downcast_ref::<Self>()
            .is_some_and(|other| other.props == self.props)
    }

    fn run<'a>(
        &'a self,
        state: &'a S,
        models: &'a Models,
        pass: Pass<'a, S>,
    ) -> (Element<S>, Option<Finding>) {
        let mut context = ViewContext::new(state, models, &self.props, pass);
        let element = (self.view)(&mut context).into();
        (element, context.conclude())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// A scope: `view` run with `props`, its output standing where the
/// scope's element stands (frameworks §7 rule 6). The view reads its props
/// from its context ([`ViewContext::props`]).
///
/// The runtime runs `view` again only when the props differ from the ones
/// it ran with, by their `PartialEq`, or when a value `view` read through
/// its [`ViewContext`] changed; otherwise the scope is skipped with its
/// whole subtree. A collection in the props is compared by the revision its
/// model keeps, never element by element.
///
/// `view` captures nothing: a function or a closure that names no variable
/// around it, so that its props and its context are the only ways it has to
/// the state, and every read of state is one the runtime records (rule 2).
/// A closure that captures a variable is refused where it is built, as
/// the code is made for its types, and so is a function pointer, which
/// hides which function it is:
///
/// ```compile_fail
/// use atomos_view::{Element, Kind, ViewContext, scope};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
///
/// let shown = 7_u64;
/// let element: Element<()> = scope((), move |view: &mut ViewContext<'_, ()>| view.node(Label).key(shown));
/// ```
///
/// Its twin, the number written in the closure instead of captured, is
/// accepted, so the refusal above is the capture's and nothing else's:
///
/// ```
/// use atomos_view::{Element, Kind, ViewContext, scope};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
///
/// let shown = 7_u64;
/// let element: Element<()> = scope((), move |view: &mut ViewContext<'_, ()>| view.node(Label).key(7_u64));
/// ```
///
/// The same scope with the number as its props, which the runtime
/// compares. A scope's function is known by its type: two closures are two
/// functions, even where their text is the same, so a function that more
/// than one place shows is a named one.
///
/// ```
/// use atomos_view::{Element, Kind, Node, ViewContext, scope};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
///
/// fn shown(view: &mut ViewContext<'_, (), u64>) -> Node<()> {
///     view.node(Label).key(*view.props())
/// }
///
/// let number = 7_u64;
/// let element: Element<()> = scope(number, shown);
/// assert_eq!(element, scope(7_u64, shown));
/// assert_ne!(element, scope(8_u64, shown));
/// ```
#[must_use]
pub fn scope<S, P, F, R>(props: P, view: F) -> Element<S>
where
    S: 'static,
    P: PartialEq + 'static,
    F: Fn(&mut ViewContext<'_, S, P>) -> R + 'static,
    R: Into<Element<S>> + 'static,
{
    const {
        assert!(
            size_of::<F>() == 0,
            "a view function is a named function or a closure that captures nothing, never a function pointer: it reads state only through its props and its context, and is known by its own type (the desktop's rulebook, R4.3, rule 2)"
        );
    }
    Element::scope(Box::new(Scope {
        props,
        view,
        returns: PhantomData::<fn() -> R>,
    }))
}

#[cfg(test)]
mod tests {
    use super::scope;
    use crate::element::{Body, Element, Kind, Node};
    use crate::view::ViewContext;

    struct Label;
    impl Kind for Label {
        const WORD: &'static str = "label";
    }

    fn shown(view: &mut ViewContext<'_, (), u64>) -> Node<()> {
        view.node(Label).key(*view.props())
    }

    /// The Rust of each example in this file's documentation, in order.
    fn examples() -> Vec<String> {
        let mut examples = Vec::new();
        let mut example: Option<String> = None;
        for line in include_str!("scope.rs")
            .lines()
            .filter_map(|line| line.strip_prefix("/// "))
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

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn the_refused_capture_and_its_accepted_twin_differ_by_the_capture_alone() {
        let examples = examples();
        assert_eq!(examples.len(), 3);
        assert_eq!(examples[0].replace("key(shown)", "key(7_u64)"), examples[1]);
        assert!(
            examples[0]
                .contains("move |view: &mut ViewContext<'_, ()>| view.node(Label).key(shown)")
        );
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_scope_is_the_same_as_another_by_its_function_and_its_props() {
        let first: Element<()> = scope(1_u64, shown);
        assert_eq!(first, scope(1_u64, shown));
        assert_ne!(first, scope(2_u64, shown));
        assert_ne!(
            first,
            scope(1_u64, |view: &mut ViewContext<'_, (), u64>| view
                .node(Label)
                .key(*view.props()))
        );
        assert!(matches!(
            first.body(),
            Body::Scope(scoped) if scoped.view() == concat!(module_path!(), "::shown")
        ));
        assert_eq!(
            format!("{first:?}"),
            concat!(
                "Element { key: None, scope: \"",
                module_path!(),
                "::shown\" }"
            )
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Scopes (frameworks §7 rules 2 and 6): a view function with its props,
//! whose output the runtime keeps and runs again only when its props differ
//! from last time or a value it read through its context changed.
//!
//! A scope is of one of two kinds. A component's ([`scope`]) runs on its
//! props and the models through a [`ViewContext`], which names no app's
//! state, so the component is one function for every app. A view of the
//! window's state ([`crate::StateContext::scope`], and the root a runtime
//! mounts) reads the state through a [`StateContext`] of the state's type;
//! the element holding it forgets that type, and the runtime takes it back
//! where the scope is shown, refusing a view of another state
//! ([`crate::Error::ForeignState`]).

use std::any::{Any, TypeId, type_name};
use std::marker::PhantomData;

use crate::element::Element;
use crate::model::Models;
use crate::state::{StateContext, Tracked};
use crate::view::{Finding, Pass, Record, ViewContext};

/// What every scope says of itself, whatever its kind.
pub(crate) trait Named {
    /// The view function's own type: two scopes of one type run the same
    /// function on props of the same type.
    fn view_type(&self) -> TypeId;
    /// The view function's path, as a record and an error name it.
    fn view(&self) -> &'static str;
    /// Whether `other` -- another scope, as [`Any`] -- runs the same
    /// function on equal props.
    fn props_equal(&self, other: &dyn Any) -> bool;
}

/// A scope as an element holds it, to be compared with another's.
pub(crate) trait Compared: Named {
    /// The scope as [`Any`], to compare its props with another's.
    fn as_any(&self) -> &dyn Any;
}

/// A component's scope, which reads no state.
pub(crate) trait Component: Compared {
    /// Runs the view function on the props over `models`, for `pass`;
    /// gives its output, and what the run concluded
    /// ([`ViewContext::conclude`]).
    fn run<'a>(&'a self, models: &'a Models, pass: Pass<'a, Record>) -> (Element, Option<Finding>);
}

/// A view of a state, its state's type forgotten, as an element holds it.
pub(crate) trait Stated: Compared {
    /// The path of the state's type.
    fn state(&self) -> &'static str;
    /// The scope as a runtime of its state runs it: a [`Run`] of that
    /// state, boxed again so that the state's type is forgotten.
    fn into_any(self: Box<Self>) -> Box<dyn Any>;
}

/// A scope as the runtime of the state `S` runs it.
pub(crate) trait Run<S: 'static>: Named {
    /// Runs the view function on the props over `state` and `models`, for
    /// `pass`; gives its output, and what the run concluded.
    fn run<'a>(
        &'a self,
        state: &'a S,
        models: &'a Models,
        pass: Pass<'a, Tracked<S>>,
    ) -> (Element, Option<Finding>);
}

/// A scope as an element holds it.
pub(crate) enum Scope {
    /// A component's.
    Component(Box<dyn Component>),
    /// A view of a state.
    State(Box<dyn Stated>),
}

impl Scope {
    /// What the scope says of itself.
    fn named(&self) -> &dyn Compared {
        match self {
            Self::Component(component) => &**component,
            Self::State(stated) => &**stated,
        }
    }

    /// The view function's own type.
    pub(crate) fn view_type(&self) -> TypeId {
        self.named().view_type()
    }

    /// The view function's path.
    pub(crate) fn view(&self) -> &'static str {
        self.named().view()
    }

    /// The scope as [`Any`].
    pub(crate) fn as_any(&self) -> &dyn Any {
        self.named().as_any()
    }

    /// Whether `other` runs the same view function on equal props.
    pub(crate) fn same(&self, other: &Self) -> bool {
        self.view_type() == other.view_type() && self.named().props_equal(other.as_any())
    }
}

impl Named for Box<dyn Component> {
    fn view_type(&self) -> TypeId {
        (**self).view_type()
    }

    fn view(&self) -> &'static str {
        (**self).view()
    }

    fn props_equal(&self, other: &dyn Any) -> bool {
        (**self).props_equal(other)
    }
}

/// A component runs alike in the runtime of every state.
impl<S: 'static> Run<S> for Box<dyn Component> {
    fn run<'a>(
        &'a self,
        _: &'a S,
        models: &'a Models,
        pass: Pass<'a, Tracked<S>>,
    ) -> (Element, Option<Finding>) {
        (**self).run(models, pass.record())
    }
}

/// A component's view function `F` and its props `P`; `R` is what `F`
/// returns.
struct ComponentScope<P, F, R> {
    props: P,
    view: F,
    returns: PhantomData<fn() -> R>,
}

impl<P, F, R> Named for ComponentScope<P, F, R>
where
    P: PartialEq + 'static,
    F: Fn(&mut ViewContext<'_, P>) -> R + 'static,
    R: Into<Element> + 'static,
{
    fn view_type(&self) -> TypeId {
        TypeId::of::<F>()
    }

    fn view(&self) -> &'static str {
        type_name::<F>()
    }

    fn props_equal(&self, other: &dyn Any) -> bool {
        other
            .downcast_ref::<Self>()
            .is_some_and(|other| other.props == self.props)
    }
}

impl<P, F, R> Compared for ComponentScope<P, F, R>
where
    P: PartialEq + 'static,
    F: Fn(&mut ViewContext<'_, P>) -> R + 'static,
    R: Into<Element> + 'static,
{
    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl<P, F, R> Component for ComponentScope<P, F, R>
where
    P: PartialEq + 'static,
    F: Fn(&mut ViewContext<'_, P>) -> R + 'static,
    R: Into<Element> + 'static,
{
    fn run<'a>(&'a self, models: &'a Models, pass: Pass<'a, Record>) -> (Element, Option<Finding>) {
        let mut context = ViewContext::new(models, &self.props, pass);
        let element = (self.view)(&mut context).into();
        (element, context.conclude())
    }
}

/// A view function `F` of the state `S` and its props `P`; `R` is what `F`
/// returns.
struct StateScope<S, P, F, R> {
    props: P,
    view: F,
    reads: PhantomData<fn(&S) -> R>,
}

impl<S, P, F, R> Named for StateScope<S, P, F, R>
where
    S: 'static,
    P: PartialEq + 'static,
    F: Fn(&mut StateContext<'_, S, P>) -> R + 'static,
    R: Into<Element> + 'static,
{
    fn view_type(&self) -> TypeId {
        TypeId::of::<F>()
    }

    fn view(&self) -> &'static str {
        type_name::<F>()
    }

    fn props_equal(&self, other: &dyn Any) -> bool {
        other
            .downcast_ref::<Self>()
            .is_some_and(|other| other.props == self.props)
    }
}

impl<S, P, F, R> Compared for StateScope<S, P, F, R>
where
    S: 'static,
    P: PartialEq + 'static,
    F: Fn(&mut StateContext<'_, S, P>) -> R + 'static,
    R: Into<Element> + 'static,
{
    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl<S, P, F, R> Stated for StateScope<S, P, F, R>
where
    S: 'static,
    P: PartialEq + 'static,
    F: Fn(&mut StateContext<'_, S, P>) -> R + 'static,
    R: Into<Element> + 'static,
{
    fn state(&self) -> &'static str {
        type_name::<S>()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        let run: Box<dyn Run<S>> = self;
        Box::new(run)
    }
}

impl<S, P, F, R> Run<S> for StateScope<S, P, F, R>
where
    S: 'static,
    P: PartialEq + 'static,
    F: Fn(&mut StateContext<'_, S, P>) -> R + 'static,
    R: Into<Element> + 'static,
{
    fn run<'a>(
        &'a self,
        state: &'a S,
        models: &'a Models,
        pass: Pass<'a, Tracked<S>>,
    ) -> (Element, Option<Finding>) {
        let mut context = StateContext::new(state, models, &self.props, pass);
        let element = (self.view)(&mut context).into();
        (element, context.conclude())
    }
}

/// The element of a view of the state `S`: `view` run with `props`. The
/// one place such a scope is made, for [`crate::StateContext::scope`] and
/// the root a runtime mounts.
pub(crate) fn of_state<S, P, F, R>(props: P, view: F) -> Element
where
    S: 'static,
    P: PartialEq + 'static,
    F: Fn(&mut StateContext<'_, S, P>) -> R + 'static,
    R: Into<Element> + 'static,
{
    const {
        assert!(
            size_of::<F>() == 0,
            "a view function is a named function or a closure that captures nothing, never a function pointer: it reads state only through its props and its context, and is known by its own type (the desktop's rulebook, R4.3, rule 2)"
        );
    }
    Element::scope(Scope::State(Box::new(StateScope {
        props,
        view,
        reads: PhantomData::<fn(&S) -> R>,
    })))
}

/// A component's scope: `view` run with `props`, its output standing where
/// the scope's element stands (frameworks §7 rule 6). The view reads its
/// props from its context ([`ViewContext::props`]), and the models through
/// it; it names no app's state, so the component is one function for every
/// app. A view of the window's state is a scope of
/// [`crate::StateContext::scope`].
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
/// use atomos_view::{Element, Kind, Node, ViewContext, scope};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
///
/// let shown = 7_u64;
/// let element: Element = scope((), move |_: &mut ViewContext<'_>| Node::new(Label).key(shown));
/// ```
///
/// Its twin, the number written in the closure instead of captured, is
/// accepted, so the refusal above is the capture's and nothing else's:
///
/// ```
/// use atomos_view::{Element, Kind, Node, ViewContext, scope};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
///
/// let shown = 7_u64;
/// let element: Element = scope((), move |_: &mut ViewContext<'_>| Node::new(Label).key(7_u64));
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
/// fn shown(view: &mut ViewContext<'_, u64>) -> Node {
///     Node::new(Label).key(*view.props())
/// }
///
/// let number = 7_u64;
/// let element: Element = scope(number, shown);
/// assert_eq!(element, scope(7_u64, shown));
/// assert_ne!(element, scope(8_u64, shown));
/// ```
#[must_use]
pub fn scope<P, F, R>(props: P, view: F) -> Element
where
    P: PartialEq + 'static,
    F: Fn(&mut ViewContext<'_, P>) -> R + 'static,
    R: Into<Element> + 'static,
{
    const {
        assert!(
            size_of::<F>() == 0,
            "a view function is a named function or a closure that captures nothing, never a function pointer: it reads state only through its props and its context, and is known by its own type (the desktop's rulebook, R4.3, rule 2)"
        );
    }
    Element::scope(Scope::Component(Box::new(ComponentScope {
        props,
        view,
        returns: PhantomData::<fn() -> R>,
    })))
}

#[cfg(test)]
mod tests {
    use super::{Component, Run, Scope, of_state, scope};
    use crate::element::{Body, Element, Kind, Node};
    use crate::model::Models;
    use crate::state::{StateContext, Tracked};
    use crate::view::{Pass, Record, ViewContext};

    struct Label;
    impl Kind for Label {
        const WORD: &'static str = "label";
    }

    fn shown(view: &mut ViewContext<'_, u64>) -> Node {
        Node::new(Label).key(*view.props())
    }

    fn counted(view: &mut StateContext<'_, u64, u64>) -> Node {
        Node::new(Label).key(*view.props())
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn the_refused_capture_and_its_accepted_twin_differ_by_the_capture_alone() {
        let examples = crate::tests::examples(
            include_str!("scope.rs"),
            "pub fn scope<P, F, R>(props: P, view: F) -> Element",
        );
        assert_eq!(examples.len(), 3);
        assert_eq!(examples[0].replace("key(shown)", "key(7_u64)"), examples[1]);
        assert!(examples[0].contains("move |_: &mut ViewContext<'_>| Node::new(Label).key(shown)"));
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_scope_is_the_same_as_another_by_its_function_and_its_props() {
        let first: Element = scope(1_u64, shown);
        assert_eq!(first, scope(1_u64, shown));
        assert_ne!(first, scope(2_u64, shown));
        let again = |view: &mut ViewContext<'_, u64>| Node::new(Label).key(*view.props());
        assert_ne!(first, scope(1_u64, again));
        assert_eq!(ran(scope(1_u64, again)), ran(scope(1_u64, shown)));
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

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_view_of_the_state_is_the_same_as_another_by_its_function_and_its_props_alone() {
        let first = of_state(1_u64, counted);
        assert_eq!(first, of_state(1_u64, counted));
        assert_ne!(first, of_state(2_u64, counted));
        assert_ne!(first, scope(1_u64, shown));
        assert_ne!(scope(1_u64, shown), first);
        assert!(matches!(
            first.body(),
            Body::Scope(Scope::State(stated))
                if stated.state() == "u64" && stated.view().ends_with("::counted")
        ));
    }

    /// What `element` shows: a component's scope run once over no models, a
    /// view of the state run as a runtime of a `u64` of 7 runs it; none
    /// where it is a node, or a view of another state.
    fn ran(element: Element) -> Option<Element> {
        let models = Models::new();
        match element.into_parts().1 {
            Body::Node(_) => None,
            Body::Scope(Scope::Component(component)) => {
                let shown =
                    Component::run(&*component, &models, Pass::Tracking(&mut Record::default()));
                Some(shown.0)
            }
            Body::Scope(Scope::State(stated)) => {
                let run = stated.into_any().downcast::<Box<dyn Run<u64>>>().ok()?;
                Some(run.run(&7, &models, Pass::Tracking(&mut Tracked::new())).0)
            }
        }
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_scope_runs_its_function_on_its_props_and_a_view_of_the_state_only_over_its_state() {
        let label = |key: u64| -> Option<Element> { Some(Node::new(Label).key(key).into()) };
        assert_eq!(ran(Node::new(Label).into()), None);
        assert_eq!(ran(scope(3_u64, shown)), label(3));
        assert_eq!(ran(of_state(4_u64, counted)), label(4));
        assert_eq!(ran(of_state(5_u64, state_shown)), label(7));
        // A runtime of a `u64` takes no view of a `u32`, which a runtime of
        // a `u32` runs.
        assert_eq!(ran(of_state((), other_state)), None);
        let mut tracked = Tracked::new();
        let models = Models::new();
        let shown = other_state(&mut StateContext::new(
            &1_u32,
            &models,
            &(),
            Pass::Tracking(&mut tracked),
        ));
        assert_eq!(Element::from(shown), Node::new(Label).into());
    }

    /// A view showing the state it reads.
    fn state_shown(view: &mut StateContext<'_, u64, u64>) -> Node {
        Node::new(Label).key(*view.state())
    }

    /// A view of another state than the runtime's, which it never runs.
    fn other_state(_: &mut StateContext<'_, u32>) -> Node {
        Node::new(Label)
    }
}

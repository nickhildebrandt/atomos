// SPDX-License-Identifier: Apache-2.0

//! Handlers (frameworks §7 rule 3): what a node answers an event with. A
//! view of the window's state makes one from a closure over that state
//! ([`crate::StateContext::handler`]); a component takes it typed by what
//! the event carries alone, [`Handler<P>`], so that no component sees the
//! app's state type, and is one function for every app.
//!
//! A handler is kept at its place in its view, as a selected value is: the
//! view's next run gives the same handler at the same place, holding the
//! closure that run made. So a component given it is skipped while nothing
//! else of its props changed, and its nodes still run the closure the view
//! gave last.
//!
//! A handler belongs to its place, not to what its closure captured. One
//! made in a loop over rows holds the closure of whichever row stands at
//! its place in the view's newest run: given to that run's output, it is
//! always the right row's; kept beyond it -- in the state or a model, as a
//! dialog's action to run later -- it would run another row's closure once
//! the rows moved, unseen, as it still equals itself. So a handler goes to
//! the output of the run that made it alone, never into the state or a
//! model (the desktop's rulebook, R4.3 rule 3); the form a handler made in
//! a list finally takes is left to the second **Left** point of the
//! roadmap's row M22.779.
//!
//! A handler holds its runtime's identity. The runtime takes it in where a
//! node holding it is shown, as a handler of its own state, and refuses one
//! another runtime made ([`crate::Error::ForeignHandler`]); what a node holds
//! is then of the runtime's own state, and dispatching it cannot fail.

use std::any::{Any, TypeId, type_name};
use std::cell::RefCell;
use std::fmt;
use std::marker::PhantomData;
use std::rc::Rc;

use crate::model::Identity;
use crate::write::WriteContext;

/// A handler's closure over the state `S`, answering a payload of `Q`:
/// boxed where the app's view gives it, so that nothing of the runtime is
/// compiled again for each closure but the box.
pub(crate) type Closure<S, Q> = Box<dyn Fn(&mut WriteContext<'_, S>, &Q)>;

/// A handler's closure, its payload's type forgotten: it says whether the
/// payload was its own and it ran.
type Call<S> = Box<dyn Fn(&mut WriteContext<'_, S>, &dyn Any) -> bool>;

/// `closure`, its payload's type forgotten.
fn erase<S: 'static, Q: 'static>(closure: Closure<S, Q>) -> Call<S> {
    Box::new(move |context, payload| {
        payload.downcast_ref::<Q>().is_some_and(|payload| {
            closure(context, payload);
            true
        })
    })
}

/// A handler's place in the view that made it, over the state `S`: the
/// closure the view's newest run gave there.
pub(crate) struct Slot<S: 'static> {
    /// The runtime whose view made it.
    brand: Identity,
    /// The type of the closures given there.
    function: TypeId,
    /// The newest closure. Only a view's run replaces it, and no view runs
    /// while a handler does, so it is never replaced while it runs.
    call: RefCell<Call<S>>,
}

impl<S: 'static> Slot<S> {
    /// A place holding `closure`, of the type `function`, made by the view
    /// of the runtime whose identity is `brand`.
    pub(crate) fn new<Q: 'static>(
        brand: Identity,
        function: TypeId,
        closure: Closure<S, Q>,
    ) -> Self {
        Self {
            brand,
            function,
            call: RefCell::new(erase(closure)),
        }
    }

    /// Whether the place holds closures of the type `function`, which a run
    /// giving such a closure there keeps.
    pub(crate) fn holds(&self, function: TypeId) -> bool {
        self.function == function
    }

    /// Holds `closure` from now on, in place of the closure before it.
    pub(crate) fn renew<Q: 'static>(&self, closure: Closure<S, Q>) {
        *self.call.borrow_mut() = erase(closure);
    }

    /// Runs the newest closure with `payload` where it is its event's
    /// payload, and says whether it ran.
    pub(crate) fn call(&self, context: &mut WriteContext<'_, S>, payload: &dyn Any) -> bool {
        (self.call.borrow())(context, payload)
    }
}

/// A handler a node holds, its payload's type forgotten.
#[derive(Clone)]
pub(crate) struct Erased {
    /// Its place: a [`Slot`] of the state of the runtime that made it.
    slot: Rc<dyn Any>,
}

impl Erased {
    /// The handler's place, as the runtime of the state `S` whose identity
    /// is `brand` holds it: none where another runtime made it.
    pub(crate) fn bind<S: 'static>(&self, brand: &Identity) -> Option<Rc<Slot<S>>> {
        Rc::clone(&self.slot)
            .downcast::<Slot<S>>()
            .ok()
            .filter(|slot| slot.brand == *brand)
    }
}

impl PartialEq for Erased {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.slot, &other.slot)
    }
}

/// What a node answers an event carrying a `P` with: a closure over the
/// window's state, which the app's view made ([`crate::StateContext::handler`])
/// and a component takes without knowing that state.
///
/// Two handlers are equal when they are the same place of the same view,
/// whose newest closure both run: a component given the handler its parent
/// gave last time is skipped, and runs the parent's newest closure all the
/// same. So a handler belongs to its place: one made in a loop runs the
/// closure of whichever row stands there in the newest run, and goes to
/// that run's output alone, never into the state or a model to be run
/// later (the desktop's rulebook, R4.3 rule 3).
///
/// A component takes a handler and gives it to a node, and is one function
/// for every app, whatever its state:
///
/// ```
/// use atomos_view::{Change, Event, Handler, Kind, Node, Runtime, StateContext};
///
/// struct Button;
/// impl Kind for Button {
///     const WORD: &'static str = "button";
/// }
/// struct Activate;
/// impl Event for Activate {
///     type Payload = ();
///     const WORD: &'static str = "activate";
/// }
///
/// /// A component: no state type in sight, no generic parameter.
/// fn button(pressed: Handler<()>) -> Node {
///     Node::new(Button).on(Activate, pressed)
/// }
///
/// // Two apps of two states use it alike.
/// fn counter(view: &mut StateContext<'_, u32>) -> Node {
///     button(view.handler(|count, ()| **count += 1))
/// }
/// fn shouter(view: &mut StateContext<'_, String>) -> Node {
///     button(view.handler(|text, ()| text.push('!')))
/// }
///
/// let mut counting = Runtime::new(|_| 0_u32);
/// let Some(Change::Root { node }) = counting.mount((), counter)?.changes.pop() else {
///     panic!("the first flush shows the root last");
/// };
/// assert!(counting.dispatch(&node, Activate, &())?);
///
/// let mut shouting = Runtime::new(|_| String::from("hey"));
/// let Some(Change::Root { node }) = shouting.mount((), shouter)?.changes.pop() else {
///     panic!("the first flush shows the root last");
/// };
/// assert!(shouting.dispatch(&node, Activate, &())?);
/// assert_eq!((*counting.state(), shouting.state().as_str()), (1, "hey!"));
/// # Ok::<(), atomos_view::Error>(())
/// ```
///
/// A component that takes a closure over a state in place of a handler is
/// refused where it gives it to a node, which takes a handler alone:
///
/// ```compile_fail
/// use atomos_view::{Event, Handler, Kind, Node, WriteContext};
///
/// struct Button;
/// impl Kind for Button {
///     const WORD: &'static str = "button";
/// }
/// struct Activate;
/// impl Event for Activate {
///     type Payload = ();
///     const WORD: &'static str = "activate";
/// }
///
/// fn button(pressed: impl Fn(&mut WriteContext<'_, u32>, &()) + 'static) -> Node {
///     Node::new(Button).on(Activate, pressed)
/// }
/// ```
///
/// Its twin, the handler typed by its payload alone, is accepted, so the
/// refusal above is the closure's and nothing else's:
///
/// ```
/// use atomos_view::{Event, Handler, Kind, Node, WriteContext};
///
/// struct Button;
/// impl Kind for Button {
///     const WORD: &'static str = "button";
/// }
/// struct Activate;
/// impl Event for Activate {
///     type Payload = ();
///     const WORD: &'static str = "activate";
/// }
///
/// fn button(pressed: Handler<()>) -> Node {
///     Node::new(Button).on(Activate, pressed)
/// }
/// ```
pub struct Handler<P: 'static> {
    erased: Erased,
    payload: PhantomData<fn(&P)>,
}

impl<P: 'static> Handler<P> {
    /// The handler held at `slot`.
    pub(crate) fn new<S: 'static>(slot: Rc<Slot<S>>) -> Self {
        Self {
            erased: Erased { slot },
            payload: PhantomData,
        }
    }

    /// The handler as a node holds it.
    pub(crate) fn erased(self) -> Erased {
        self.erased
    }
}

impl<P: 'static> Clone for Handler<P> {
    fn clone(&self) -> Self {
        Self {
            erased: self.erased.clone(),
            payload: PhantomData,
        }
    }
}

impl<P: 'static> PartialEq for Handler<P> {
    fn eq(&self, other: &Self) -> bool {
        self.erased == other.erased
    }
}

impl<P: 'static> Eq for Handler<P> {}

impl<P: 'static> fmt::Debug for Handler<P> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Handler<{}>", type_name::<P>())
    }
}

#[cfg(test)]
mod tests {
    use std::any::TypeId;
    use std::rc::Rc;

    use super::{Handler, Slot};
    use crate::model::{Identity, Models};
    use crate::write::{WriteContext, Written};

    /// Counts one more, whatever the payload's text.
    fn counting(count: &mut WriteContext<'_, u32>, _: &String) {
        **count += 1;
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_component_taking_a_closure_and_its_accepted_twin_differ_by_the_handler_s_type_alone() {
        let examples = crate::tests::examples(
            include_str!("handler.rs"),
            "pub struct Handler<P: 'static> {",
        );
        let closure = "pressed: impl Fn(&mut WriteContext<'_, u32>, &()) + 'static";
        assert_eq!(examples.len(), 3);
        assert!(examples[1].contains(closure));
        assert_eq!(
            examples[1].replace(closure, "pressed: Handler<()>"),
            examples[2]
        );
    }

    /// Runs `slot` with `payload` over a state of `count`, and gives what it
    /// said and the count after.
    fn run(slot: &Slot<u32>, count: u32, payload: &dyn std::any::Any) -> (bool, u32) {
        let mut state = count;
        let mut models = Models::new();
        let mut written = Written::default();
        let mut effects = Vec::new();
        let mut schedule = crate::time::Schedule::default();
        let mut context = WriteContext::new(
            &mut state,
            &mut models,
            &mut written,
            &mut effects,
            &mut schedule,
        );
        let ran = slot.call(&mut context, payload);
        (ran, *context)
    }

    /// A place holding [`counting`], made by the runtime of `brand`.
    fn counter(brand: Identity) -> Slot<u32> {
        Slot::new(brand, TypeId::of::<u32>(), Box::new(counting))
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_handler_runs_only_with_its_own_event_s_payload() {
        let slot = counter(Identity::new());
        assert_eq!(run(&slot, 0, &String::from("seven")), (true, 1));
        assert_eq!(run(&slot, 0, &"another payload"), (false, 0));
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_renewed_place_runs_its_newest_closure_and_holds_the_type_it_was_made_with() {
        let slot = counter(Identity::new());
        assert!(slot.holds(TypeId::of::<u32>()) && !slot.holds(TypeId::of::<()>()));
        slot.renew::<String>(Box::new(|count, typed| {
            **count += u32::try_from(typed.len()).unwrap_or(u32::MAX);
        }));
        assert_eq!(run(&slot, 0, &String::from("seven")), (true, 5));
        assert!(slot.holds(TypeId::of::<u32>()));
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_handler_is_bound_by_the_runtime_of_its_state_that_made_it_and_no_other() {
        let brand = Identity::new();
        let handler: Handler<String> = Handler::new(Rc::new(counter(brand.clone())));
        let erased = handler.clone().erased();
        assert!(erased.bind::<u32>(&brand).is_some());
        // Another runtime of the same state, and the same runtime's
        // identity asked for another state.
        assert!(erased.bind::<u32>(&Identity::new()).is_none());
        assert!(erased.bind::<String>(&brand).is_none());
        assert_eq!(handler, handler.clone());
        let other: Handler<String> = Handler::new(Rc::new(counter(brand)));
        assert_ne!(handler, other);
        assert_eq!(format!("{handler:?}"), "Handler<alloc::string::String>");
    }
}

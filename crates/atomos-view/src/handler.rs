// SPDX-License-Identifier: Apache-2.0

//! Handlers (frameworks §7 rule 3): what a node answers an event with. A
//! view of the window's state makes one from a closure over that state
//! ([`crate::StateContext::handler`]); a component takes it typed by what
//! the event carries alone, [`Handler<P>`], so that no component sees the
//! app's state type, and is one function for every app. A component makes
//! its own from a closure over the signals alone -- the values it keeps,
//! the bindings it is given ([`crate::ViewContext::handler`]) -- kept and
//! dispatched as a view of the state's is.
//!
//! A handler is kept at its place in its view, as a selected value is: the
//! view's next run gives the same handler at the same place, holding the
//! closure that run made. So a component given it is skipped while nothing
//! else of its props changed, and its nodes still run the closure the view
//! gave last.
//!
//! A handler belongs to its place. One made in a loop over rows is made for
//! its row ([`crate::StateContext::handler_for`]): its place is the row's
//! key, so it is the same handler while its row stands and runs that row's
//! newest closure wherever the row moves, and kept beyond the view's output
//! -- a dialog's action in the state, to run later -- it still acts on its
//! own row. Once its row is gone, or its view's scope removed, it runs
//! nothing. A handler made by its place in the order of the view's calls
//! ([`crate::StateContext::handler`]) is for the view's fixed shape: in a
//! loop it would hold whichever row stands at its place (the desktop's
//! rulebook, R4.3 rule 3).
//!
//! A handler holds its runtime's identity. The runtime takes it in where a
//! node holding it is shown, as a handler of its own state, and refuses one
//! another runtime made ([`crate::Error::ForeignHandler`]); what a node holds
//! is then of the runtime's own state, and dispatching it cannot fail.

use std::any::{Any, TypeId, type_name};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::marker::PhantomData;
use std::rc::Rc;

use crate::element::Key;
use crate::signal::{Identity, Signals};
use crate::write::{SignalContext, WriteContext};

/// A handler's closure over the state `S`, answering a payload of `Q`:
/// boxed where the app's view gives it, so that nothing of the runtime is
/// compiled again for each closure but the box.
pub(crate) type Closure<S, Q> = Box<dyn Fn(&mut WriteContext<'_, S>, &Q)>;

/// A component's handler's closure, over the signals alone, answering a
/// payload of `Q`.
pub(crate) type SignalClosure<Q> = Box<dyn Fn(&mut SignalContext<'_>, &Q)>;

/// A handler's closure over the state `S`, its payload's type forgotten: it
/// says whether the payload was its own and it ran.
pub(crate) type Call<S> = dyn Fn(&mut WriteContext<'_, S>, &dyn Any) -> bool;

/// A component's handler's closure, its payload's type forgotten.
pub(crate) type SignalCall = dyn Fn(&mut SignalContext<'_>, &dyn Any) -> bool;

/// A handler's place in the view that made it: the closure, of the kind
/// `F`, the view's newest run gave there.
pub(crate) struct Place<F: ?Sized + 'static> {
    /// The runtime whose view made it.
    brand: Identity,
    /// The type of the closures given there.
    function: TypeId,
    /// The newest closure. Only a view's run replaces it, and no view runs
    /// while a handler does, so it is never replaced while it runs.
    call: RefCell<Box<F>>,
    /// Whether the place still stands: a place whose scope was removed, or
    /// a row's place whose row is gone, runs nothing from then on.
    standing: Cell<bool>,
}

/// The place of a handler a view of the state `S` made.
pub(crate) type Slot<S> = Place<Call<S>>;

/// The place of a handler a component made, over the signals alone.
pub(crate) type SignalSlot = Place<SignalCall>;

impl<F: ?Sized + 'static> Place<F> {
    /// A place holding `call`, of the type `function`, made by the view of
    /// the runtime whose identity is `brand`.
    fn holding(brand: Identity, function: TypeId, call: Box<F>) -> Self {
        Self {
            brand,
            function,
            call: RefCell::new(call),
            standing: Cell::new(true),
        }
    }

    /// Whether the place holds closures of the type `function`, which a run
    /// giving such a closure there keeps.
    pub(crate) fn holds(&self, function: TypeId) -> bool {
        self.function == function
    }

    /// Takes the place down: it runs nothing from now on, or, in a round
    /// of a flush that is refused, again as before (`signals`' journal).
    pub(crate) fn retire(self: &Rc<Self>, signals: &Signals) {
        if self.standing.replace(false) {
            let place = Rc::clone(self);
            signals.on_roll_back(move || place.standing.set(true));
        }
    }

    /// Holds `call` from now on, in place of the closure before it, which
    /// it holds again where the round of the flush is refused.
    fn hold(self: &Rc<Self>, call: Box<F>, signals: &Signals) {
        let before = self.call.replace(call);
        let place = Rc::clone(self);
        signals.on_roll_back(move || drop(place.call.replace(before)));
    }
}

impl<S: 'static> Place<Call<S>> {
    /// A place holding `closure`, of the type `function`, made by the view
    /// of the runtime whose identity is `brand`.
    pub(crate) fn new<Q: 'static>(
        brand: Identity,
        function: TypeId,
        closure: Closure<S, Q>,
    ) -> Self {
        Self::holding(brand, function, erase(closure))
    }

    /// Holds `closure` from now on, in place of the closure before it, as
    /// [`Place::hold`] says.
    pub(crate) fn renew<Q: 'static>(self: &Rc<Self>, closure: Closure<S, Q>, signals: &Signals) {
        self.hold(erase(closure), signals);
    }

    /// Runs the newest closure with `payload` where the place stands and
    /// the payload is its event's, and says whether it ran.
    pub(crate) fn call(&self, context: &mut WriteContext<'_, S>, payload: &dyn Any) -> bool {
        self.standing.get() && (self.call.borrow())(context, payload)
    }
}

impl Place<SignalCall> {
    /// A place holding `closure`, of the type `function`, made by a
    /// component of the runtime whose identity is `brand`.
    pub(crate) fn of_signals<Q: 'static>(
        brand: Identity,
        function: TypeId,
        closure: SignalClosure<Q>,
    ) -> Self {
        Self::holding(brand, function, erase_signals(closure))
    }

    /// Holds `closure` from now on, in place of the closure before it, as
    /// [`Place::hold`] says.
    pub(crate) fn renew_signals<Q: 'static>(
        self: &Rc<Self>,
        closure: SignalClosure<Q>,
        signals: &Signals,
    ) {
        self.hold(erase_signals(closure), signals);
    }

    /// Runs the newest closure with `payload` where the place stands and
    /// the payload is its event's, and says whether it ran.
    pub(crate) fn call_signals(&self, context: &mut SignalContext<'_>, payload: &dyn Any) -> bool {
        self.standing.get() && (self.call.borrow())(context, payload)
    }
}

/// `closure`, its payload's type forgotten.
fn erase<S: 'static, Q: 'static>(closure: Closure<S, Q>) -> Box<Call<S>> {
    Box::new(move |context, payload| {
        payload.downcast_ref::<Q>().is_some_and(|payload| {
            closure(context, payload);
            true
        })
    })
}

/// A component's `closure`, its payload's type forgotten.
fn erase_signals<Q: 'static>(closure: SignalClosure<Q>) -> Box<SignalCall> {
    Box::new(move |context, payload| {
        payload.downcast_ref::<Q>().is_some_and(|payload| {
            closure(context, payload);
            true
        })
    })
}

/// A handler as the runtime of the state `S` holds it on a node: a view of
/// the state's, or a component's.
pub(crate) enum Target<S: 'static> {
    /// A view of the state made it: it changes the state.
    State(Rc<Slot<S>>),
    /// A component made it: it changes signals alone.
    Signals(Rc<SignalSlot>),
}

impl<S: 'static> Target<S> {
    /// Runs the handler with `payload` in `context`, and says whether it
    /// ran; a component's is given the signals of the context alone.
    pub(crate) fn call(&self, context: &mut WriteContext<'_, S>, payload: &dyn Any) -> bool {
        match self {
            Self::State(slot) => slot.call(context, payload),
            Self::Signals(slot) => slot.call_signals(&mut context.signal_context(), payload),
        }
    }
}

/// A handler's place made for a row: the row's key, the closure's type,
/// and how many handlers of that type the run made for the row before it.
pub(crate) type RowPlace = (Key, TypeId, usize);

/// The handlers' places one view keeps across its runs: by their place in
/// the order of its calls, and by their row.
pub(crate) struct Places<F: ?Sized + 'static> {
    /// By their place in the order of the view's calls.
    order: Vec<Rc<Place<F>>>,
    /// By the row they were made for.
    rows: BTreeMap<RowPlace, Rc<Place<F>>>,
}

// A copy names the same places: a run that is refused goes back to the
// places before it, the copy it ran on dropped.
impl<F: ?Sized + 'static> Clone for Places<F> {
    fn clone(&self) -> Self {
        Self {
            order: self.order.clone(),
            rows: self.rows.clone(),
        }
    }
}

impl<F: ?Sized + 'static> Default for Places<F> {
    fn default() -> Self {
        Self {
            order: Vec::new(),
            rows: BTreeMap::new(),
        }
    }
}

/// What one run of a view made of its handlers so far.
#[derive(Debug, Default)]
pub(crate) struct Making {
    /// How many it made by their place in the order.
    made: usize,
    /// The rows' places it made one at.
    stood: BTreeSet<RowPlace>,
    /// How many it made for each row, by closure type.
    counted: BTreeMap<(Key, TypeId), usize>,
}

impl Making {
    /// How many handlers the run made so far, in the order and for rows.
    pub(crate) fn count(&self) -> usize {
        self.made + self.counted.values().sum::<usize>()
    }

    /// The place of the next handler of the type `function` made for the
    /// row of `key`.
    fn row(&mut self, key: Key, function: TypeId) -> RowPlace {
        let count = self.counted.entry((key.clone(), function)).or_default();
        let place = (key, function, *count);
        *count += 1;
        place
    }
}

impl<F: ?Sized + 'static> Places<F> {
    /// How many places there are, by the order and by rows.
    #[cfg(test)]
    pub(crate) fn len(&self) -> (usize, usize) {
        (self.order.len(), self.rows.len())
    }

    /// The place at the next place of the order of a tracking run: the one
    /// the run before made there, renewed with `closure` by `renew`, where
    /// it holds closures of the type `function`; else one `made` makes of
    /// `closure`, and every place from there on taken down, in `signals`'
    /// journal.
    pub(crate) fn in_order<C>(
        &mut self,
        making: &mut Making,
        signals: &Signals,
        function: TypeId,
        closure: C,
        renew: impl FnOnce(&Rc<Place<F>>, C),
        made: impl FnOnce(C) -> Place<F>,
    ) -> Rc<Place<F>> {
        let at = making.made;
        making.made += 1;
        if let Some(place) = self.order.get(at).filter(|place| place.holds(function)) {
            renew(place, closure);
            return Rc::clone(place);
        }
        for place in self.order.drain(at.min(self.order.len())..) {
            place.retire(signals);
        }
        let place = Rc::new(made(closure));
        self.order.push(Rc::clone(&place));
        place
    }

    /// The place a checking run finds at the next place of the order: the
    /// tracking run's, or a new one `made` makes of `closure`, which the
    /// check then finds unlike.
    pub(crate) fn found_in_order<C>(
        &self,
        making: &mut Making,
        function: TypeId,
        closure: C,
        made: impl FnOnce(C) -> Place<F>,
    ) -> Rc<Place<F>> {
        let at = making.made;
        making.made += 1;
        self.order
            .get(at)
            .filter(|place| place.holds(function))
            .map_or_else(|| Rc::new(made(closure)), Rc::clone)
    }

    /// The place of a tracking run's next handler of the type `function`
    /// for the row of `key`: the one made there before, renewed with
    /// `closure` by `renew`, else one `made` makes of it.
    pub(crate) fn for_row<C>(
        &mut self,
        making: &mut Making,
        (key, function): (Key, TypeId),
        closure: C,
        renew: impl FnOnce(&Rc<Place<F>>, C),
        made: impl FnOnce(C) -> Place<F>,
    ) -> Rc<Place<F>> {
        let row = making.row(key, function);
        let place = if let Some(place) = self.rows.get(&row) {
            renew(place, closure);
            Rc::clone(place)
        } else {
            let place = Rc::new(made(closure));
            self.rows.insert(row.clone(), Rc::clone(&place));
            place
        };
        making.stood.insert(row);
        place
    }

    /// The place a checking run finds for its next handler of the type
    /// `function` for the row of `key`, else a new one `made` makes of
    /// `closure`.
    pub(crate) fn found_for_row<C>(
        &self,
        making: &mut Making,
        (key, function): (Key, TypeId),
        closure: C,
        made: impl FnOnce(C) -> Place<F>,
    ) -> Rc<Place<F>> {
        let row = making.row(key, function);
        self.rows
            .get(&row)
            .map_or_else(|| Rc::new(made(closure)), Rc::clone)
    }

    /// Ends a tracking run that made `making`: the places past the last it
    /// made in the order, and those of rows it made none for, taken down,
    /// in `signals`' journal.
    pub(crate) fn conclude(&mut self, making: &Making, signals: &Signals) {
        for place in self.order.drain(making.made.min(self.order.len())..) {
            place.retire(signals);
        }
        self.rows.retain(|row, place| {
            let standing = making.stood.contains(row);
            if !standing {
                place.retire(signals);
            }
            standing
        });
    }

    /// Takes every place down, in `signals`' journal: the view's scope is
    /// removed.
    pub(crate) fn retire(&self, signals: &Signals) {
        for place in self.order.iter().chain(self.rows.values()) {
            place.retire(signals);
        }
    }
}

/// A handler a node holds, its payload's type forgotten.
#[derive(Clone)]
pub(crate) struct Erased {
    /// Its place: a [`Slot`] of the state of the runtime that made it, or a
    /// component's [`SignalSlot`].
    slot: Rc<dyn Any>,
}

impl Erased {
    /// The handler as the runtime of the state `S` whose identity is
    /// `brand` holds it: none where another runtime made it, or a view of
    /// another state.
    pub(crate) fn bind<S: 'static>(&self, brand: &Identity) -> Option<Target<S>> {
        let slot = Rc::clone(&self.slot);
        match slot.downcast::<Slot<S>>() {
            Ok(slot) => (slot.brand == *brand).then_some(Target::State(slot)),
            Err(slot) => slot
                .downcast::<SignalSlot>()
                .ok()
                .filter(|slot| slot.brand == *brand)
                .map(Target::Signals),
        }
    }
}

impl PartialEq for Erased {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.slot, &other.slot)
    }
}

/// What a node answers an event carrying a `P` with: a closure over the
/// window's state, which the app's view made ([`crate::StateContext::handler`])
/// and a component takes without knowing that state, or one over the
/// signals alone, which a component made ([`crate::ViewContext::handler`]).
///
/// Two handlers are equal when they are the same place of the same view,
/// whose newest closure both run: a component given the handler its parent
/// gave last time is skipped, and runs the parent's newest closure all the
/// same. A handler made in a loop over rows is made for its row's key
/// ([`crate::StateContext::handler_for`]), so that it follows its row (the
/// desktop's rulebook, R4.3 rule 3).
///
/// A component takes a handler and gives it to a node, and is one function
/// for every app, whatever its state:
///
/// ```
/// use atomos_view::{Change, Event, Handler, Kind, NodeElement, Runtime, StateContext};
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
/// fn button(pressed: Handler<()>) -> NodeElement {
///     NodeElement::new(Button).on(Activate, pressed)
/// }
///
/// // Two apps of two states use it alike.
/// fn counter(view: &mut StateContext<'_, u32>) -> NodeElement {
///     button(view.handler(|count, ()| **count += 1))
/// }
/// fn shouter(view: &mut StateContext<'_, String>) -> NodeElement {
///     button(view.handler(|text, ()| text.push('!')))
/// }
///
/// let mut counting = Runtime::new(|_| 0_u32);
/// let Some(Change::Root { node }) = counting.mount((), counter)?.changes.pop() else {
///     panic!("the first flush shows the root last");
/// };
/// assert!(counting.dispatch(&node, Activate, &()));
///
/// let mut shouting = Runtime::new(|_| String::from("hey"));
/// let Some(Change::Root { node }) = shouting.mount((), shouter)?.changes.pop() else {
///     panic!("the first flush shows the root last");
/// };
/// assert!(shouting.dispatch(&node, Activate, &()));
/// assert_eq!((*counting.state(), shouting.state().as_str()), (1, "hey!"));
/// # Ok::<(), atomos_view::Error>(())
/// ```
///
/// A component that takes a closure over a state in place of a handler is
/// refused where it gives it to a node, which takes a handler alone:
///
/// ```compile_fail
/// use atomos_view::{Event, Handler, Kind, NodeElement, WriteContext};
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
/// fn button(pressed: impl Fn(&mut WriteContext<'_, u32>, &()) + 'static) -> NodeElement {
///     NodeElement::new(Button).on(Activate, pressed)
/// }
/// ```
///
/// Its twin, the handler typed by its payload alone, is accepted, so the
/// refusal above is the closure's and nothing else's:
///
/// ```
/// use atomos_view::{Event, Handler, Kind, NodeElement, WriteContext};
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
/// fn button(pressed: Handler<()>) -> NodeElement {
///     NodeElement::new(Button).on(Activate, pressed)
/// }
/// ```
pub struct Handler<P: 'static> {
    erased: Erased,
    payload: PhantomData<fn(&P)>,
}

impl<P: 'static> Handler<P> {
    /// The handler held at `slot`: a [`Slot`] or a [`SignalSlot`].
    pub(crate) fn new<T: Any>(slot: Rc<T>) -> Self {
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

    use super::{Handler, Making, Places, SignalCall, SignalClosure, SignalSlot, Slot, Target};
    use crate::element::Key;
    use crate::signal::{Identity, Signal, Signals};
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
        let mut signals = Signals::new();
        let mut written = Written::default();
        let mut effects = Vec::new();
        let mut schedule = crate::time::Schedule::default();
        let mut context = WriteContext::new(
            &mut state,
            &mut signals,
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
    fn a_retired_place_runs_nothing() {
        let slot = Rc::new(counter(Identity::new()));
        slot.retire(&Signals::new());
        assert_eq!(run(&slot, 0, &String::from("seven")), (false, 0));
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: the place
    /// before the round.
    #[test]
    fn a_round_rolled_back_holds_the_closure_before_and_stands_again() {
        let slot = Rc::new(counter(Identity::new()));
        let mut signals = Signals::new();
        signals.begin();
        slot.renew::<String>(Box::new(|count, _| **count = 99), &signals);
        slot.retire(&signals);
        // Taken down twice, it stands again once rolled back.
        slot.retire(&signals);
        assert_eq!(run(&slot, 0, &String::from("seven")), (false, 0));
        signals.roll_back();
        assert_eq!(run(&slot, 0, &String::from("seven")), (true, 1));
        // Committed, the change stands.
        signals.begin();
        slot.renew::<String>(Box::new(|count, _| **count = 99), &signals);
        signals.commit();
        signals.roll_back();
        assert_eq!(run(&slot, 0, &String::from("seven")), (true, 99));
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_renewed_place_runs_its_newest_closure_and_holds_the_type_it_was_made_with() {
        let slot = Rc::new(counter(Identity::new()));
        assert!(slot.holds(TypeId::of::<u32>()) && !slot.holds(TypeId::of::<()>()));
        slot.renew::<String>(
            Box::new(|count, typed| {
                **count += u32::try_from(typed.len()).unwrap_or(u32::MAX);
            }),
            &Signals::new(),
        );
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

    /// A component's closure that adds the payload's length to `signal`.
    fn adding(signal: Signal<u32>) -> SignalClosure<String> {
        Box::new(move |signals, typed: &String| {
            *signals.write(signal).expect("the signal is the runtime's") +=
                u32::try_from(typed.len()).unwrap_or(u32::MAX);
        })
    }

    /// Runs `target` with `payload` in a runtime of the state `()` whose
    /// signals are `signals`; gives what it said.
    fn dispatched(target: &Target<()>, signals: &mut Signals, payload: &dyn std::any::Any) -> bool {
        let mut state = ();
        let mut written = Written::default();
        let mut effects = Vec::new();
        let mut schedule = crate::time::Schedule::default();
        target.call(
            &mut WriteContext::new(
                &mut state,
                signals,
                &mut written,
                &mut effects,
                &mut schedule,
            ),
            payload,
        )
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    /// A component's handler is bound by the runtime that made it, of any
    /// state, and runs over its signals; it runs only with its own event's
    /// payload, its newest closure, and nothing once taken down.
    #[test]
    fn a_component_s_handler_runs_over_the_signals_of_the_runtime_that_made_it() {
        let mut signals = Signals::new();
        let brand = signals.identity().clone();
        let count = signals.add(0_u32);
        let slot = Rc::new(SignalSlot::of_signals(
            brand.clone(),
            TypeId::of::<u8>(),
            adding(count),
        ));
        let handler: Handler<String> = Handler::new(Rc::clone(&slot));
        let erased = handler.erased();
        assert!(erased.bind::<u32>(&Identity::new()).is_none());
        let target = erased.bind::<()>(&brand).expect("the runtime made it");
        assert!(dispatched(&target, &mut signals, &String::from("seven")));
        assert!(!dispatched(&target, &mut signals, &"another payload"));
        assert_eq!(signals.get(count), Ok(&5));
        slot.renew_signals::<String>(
            Box::new(move |signals, _| {
                *signals.write(count).expect("the signal is the runtime's") = 0;
            }),
            &Signals::new(),
        );
        assert!(dispatched(&target, &mut signals, &String::from("seven")));
        assert_eq!(signals.get(count), Ok(&0));
        slot.retire(&Signals::new());
        assert!(!dispatched(&target, &mut signals, &String::from("seven")));
    }

    /// A component's place holding [`adding`] over `signal`, of the
    /// closure type `function`.
    fn made(function: TypeId, signal: Signal<u32>) -> SignalSlot {
        SignalSlot::of_signals(Identity::new(), function, adding(signal))
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    /// Places by the order and by rows: found again by a later run and by
    /// a checking run where of the same closure type, made anew where not,
    /// and those a run made none at taken down when it ends.
    #[test]
    fn places_are_kept_by_their_order_and_their_row_and_taken_down_when_unmade() {
        let mut signals = Signals::new();
        let count = signals.add(0_u32);
        let (one, two) = (TypeId::of::<u8>(), TypeId::of::<u16>());
        let journal = Signals::new();
        let renew = |place: &Rc<SignalSlot>, closure| {
            place.renew_signals::<String>(closure, &journal);
        };
        let made_one = move |_: SignalClosure<String>| made(one, count);
        let made_two = move |_: SignalClosure<String>| made(two, count);
        let mut places: Places<SignalCall> = Places::default();
        let mut making = Making::default();
        let first = places.in_order(
            &mut making,
            &journal,
            one,
            adding(count),
            renew,
            |closure| SignalSlot::of_signals(Identity::new(), one, closure),
        );
        let key = (Key::from(1_u64), one);
        let row = places.for_row(&mut making, key.clone(), adding(count), renew, made_one);
        assert_eq!(making.count(), 2);
        places.conclude(&making, &journal);
        assert_eq!(places.len(), (1, 1));
        // The next run of the same closures: the same places, renewed.
        let mut making = Making::default();
        let kept = places.in_order(&mut making, &journal, one, adding(count), renew, made_one);
        let kept_row = places.for_row(&mut making, key.clone(), adding(count), renew, made_one);
        places.conclude(&making, &journal);
        assert!(Rc::ptr_eq(&kept, &first) && Rc::ptr_eq(&kept_row, &row));
        // A checking run finds both, and makes others of another type.
        let mut checking = Making::default();
        let found = places.found_in_order(&mut checking, one, adding(count), made_one);
        let found_row = places.found_for_row(&mut checking, key, adding(count), made_one);
        assert!(Rc::ptr_eq(&found, &first) && Rc::ptr_eq(&found_row, &row));
        let mut checking = Making::default();
        let other = places.found_in_order(&mut checking, two, adding(count), made_two);
        let elsewhere = (Key::from(2_u64), one);
        let other_row = places.found_for_row(&mut checking, elsewhere, adding(count), made_one);
        assert!(!Rc::ptr_eq(&other, &first) && !Rc::ptr_eq(&other_row, &row));
        // A run of another type at the first place, and no row: the
        // places before taken down.
        let mut making = Making::default();
        let again = places.in_order(&mut making, &journal, two, adding(count), renew, made_two);
        places.conclude(&making, &journal);
        assert!(!Rc::ptr_eq(&again, &first));
        assert_eq!(places.len(), (1, 0));
        let mut state = ();
        let mut written = Written::default();
        let mut effects = Vec::new();
        let mut schedule = crate::time::Schedule::default();
        let mut context = WriteContext::new(
            &mut state,
            &mut signals,
            &mut written,
            &mut effects,
            &mut schedule,
        );
        let payload = String::from("seven");
        assert!(!first.call_signals(&mut context.signal_context(), &payload));
        assert!(!row.call_signals(&mut context.signal_context(), &payload));
        assert!(again.call_signals(&mut context.signal_context(), &payload));
        places.clone().retire(&journal);
        assert!(!again.call_signals(&mut context.signal_context(), &payload));
    }
}

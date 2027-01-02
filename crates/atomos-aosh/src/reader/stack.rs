// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/reader/reader.rs`; its `Reader` moved here with
//! its fields private, and its stack of readers written anew in safe Rust.
//!
//! The stack of the readers that are reading, and the one way to reach a
//! reader on it: a hold, which owns the reader while it lasts and lends it
//! back while the code it calls runs.
//!
//! fish 4.10.0 handed out a `&'static mut` to the newest reader as often as
//! it was asked: the read loop kept one while the builtins it ran
//! (`commandline`, `read`, the handlers of the variables the reader watches)
//! took a second through the stack, and a reference outlived the reader's
//! pop. Here the stack is safe Rust, and the compiler and a check at each
//! access hold what fish's callers were asked to keep:
//!
//! - **One holder at a time.** A slot is free, held or lent. A hold takes
//!   the reader's box out of its slot and owns it ([`Held`]); a second hold
//!   of the same reader is refused ([`Refusal::InUse`]) for as long as the
//!   first lasts, so that no two mutable accesses to one reader are ever live.
//! - **Lent for the call, taken back after it.** A holder that calls code
//!   that may reach the stack -- a reader running fish script, which runs
//!   `commandline` -- lends the reader back to its slot for the call
//!   ([`Held::lend`]); a hold made inside the call takes it, gives it back
//!   when it ends, and the holder takes it back as the call returns. The
//!   holder cannot touch the reader while it is lent: the lend borrows the
//!   hold.
//! - **Popped only when free.** A pop of a held or lent reader is refused,
//!   so that no holder ever outlives its reader.
//!
//! A reader is reached through [`Reader`], which pairs a hold with the
//! parser: the parser is read through [`Reader::parser`], and used mutably
//! -- to run fish script, fire events, set variables -- only through
//! [`Reader::with_parser`], which lends the reader for the call. So whatever
//! a reader runs finds it on the stack, as fish's builtins do (`commandline`
//! and `read` in a binding). The compiler holds the mutable uses; the shared
//! parser could still set a variable through its environment's interior
//! mutability (`EnvStack::set`), whose handler would then be refused: the
//! reader's code makes no such call, and a refusal is logged (`reader`).

use std::cell::Cell;
use std::ops::{Deref, DerefMut};

use super::ReaderData;
use crate::parser::Parser;

/// Why the stack refused an access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    /// The stack holds no reader there.
    Empty,
    /// The reader is held, or lent by its holder and so to be taken back:
    /// a hold of a held reader is refused, and a pop of a held or lent one.
    InUse,
}

/// A place on the stack.
enum Slot<T> {
    /// No hold is on the item: a hold may take it, and a pop.
    Free(Box<T>),
    /// The item's holder lent it back while code it calls runs: a hold may
    /// take it, a pop may not.
    Lent(Box<T>),
    /// A holder owns the item's box.
    Held,
}

/// A stack of boxed items that one thread reaches: the readers that are
/// reading, the newest on top.
///
/// It is neither `Send` nor `Sync` (its slots are in a [`Cell`]), so a
/// thread keeps its own; and every access to an item is a [`Held`].
pub(super) struct ReaderStack<T> {
    /// The slots, bottom first.
    slots: Cell<Vec<Slot<T>>>,
}

impl<T> ReaderStack<T> {
    /// An empty stack.
    #[must_use]
    pub(super) const fn new() -> Self {
        Self {
            slots: Cell::new(Vec::new()),
        }
    }

    /// Runs `change` on the slots, taken out of their cell for the call and
    /// put back after it, so that no borrow of them outlives the call;
    /// `change` calls nothing outside this module.
    fn slots<R>(&self, change: impl FnOnce(&mut Vec<Slot<T>>) -> R) -> R {
        let mut slots = self.slots.take();
        let answer = change(&mut slots);
        self.slots.set(slots);
        answer
    }

    /// Puts `item` on top and holds it: the pusher's hold, released as it
    /// drops.
    pub(super) fn push(&self, item: Box<T>) -> Held<'_, T> {
        let depth = self.slots(|slots| {
            let depth = slots.len();
            slots.push(Slot::Held);
            depth
        });
        Held {
            stack: self,
            depth,
            item: Some(item),
            returns_lent: false,
        }
    }

    /// Takes the top item off and gives it back.
    ///
    /// # Errors
    ///
    /// [`Refusal::Empty`] where the stack is empty, and
    /// [`Refusal::InUse`] where the top item is held or lent: it stays.
    pub(super) fn pop(&self) -> Result<Box<T>, Refusal> {
        self.slots(|slots| match slots.pop() {
            None => Err(Refusal::Empty),
            Some(Slot::Free(item)) => Ok(item),
            Some(slot) => {
                slots.push(slot);
                Err(Refusal::InUse)
            }
        })
    }

    /// How many items the stack holds.
    #[must_use]
    pub(super) fn len(&self) -> usize {
        self.slots(|slots| slots.len())
    }

    /// Whether the stack holds no item.
    #[must_use]
    pub(super) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Holds the top item.
    ///
    /// # Errors
    ///
    /// [`Refusal::Empty`] where the stack is empty, and
    /// [`Refusal::InUse`] where the top item is held.
    pub(super) fn hold_top(&self) -> Result<Held<'_, T>, Refusal> {
        self.hold(|slots| slots.len().checked_sub(1))
    }

    /// Holds the item at the place `place` names among the slots.
    fn hold(
        &self,
        place: impl FnOnce(&[Slot<T>]) -> Option<usize>,
    ) -> Result<Held<'_, T>, Refusal> {
        let (depth, slot) = self
            .slots(|slots| {
                let depth = place(slots)?;
                let slot = slots.get_mut(depth)?;
                Some((depth, std::mem::replace(slot, Slot::Held)))
            })
            .ok_or(Refusal::Empty)?;
        let (item, returns_lent) = match slot {
            Slot::Free(item) => (item, false),
            Slot::Lent(item) => (item, true),
            // Replaced by itself: the hold on it stays its holder's.
            Slot::Held => return Err(Refusal::InUse),
        };
        Ok(Held {
            stack: self,
            depth,
            item: Some(item),
            returns_lent,
        })
    }

    /// Whether any item, from the top down, answers `wanted`. Each item is
    /// held while `wanted` reads it, so `wanted` may reach the stack: a push
    /// or a pop of the items above changes nothing of what is asked next.
    ///
    /// # Errors
    ///
    /// [`Refusal::InUse`] where an item asked before one answered is held.
    pub(super) fn any(&self, mut wanted: impl FnMut(&T) -> bool) -> Result<bool, Refusal> {
        let mut depth = self.len();
        while let Some(below) = depth.checked_sub(1) {
            depth = below;
            let item = self.hold(|_| Some(depth))?;
            if wanted(&item) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Puts `slot` at `depth`, a place a holder took and gives back. What
    /// the place held -- only ever the mark of the hold -- is dropped after
    /// the slots are back in their cell.
    fn give_back(&self, depth: usize, slot: Slot<T>) {
        let replaced = self.slots(|slots| {
            slots
                .get_mut(depth)
                .map(|place| std::mem::replace(place, slot))
        });
        drop(replaced);
    }

    /// Takes back the item lent at `depth`, as its holder's lend ends.
    ///
    /// # Panics
    ///
    /// Panics where a hold taken of the item during the lend has not ended:
    /// a hold kept past the call it was taken in (stored away, or forgotten
    /// by `std::mem::forget`), which leaves its holder nothing to go on with.
    fn take_back(&self, depth: usize) -> Box<T> {
        let slot = self.slots(|slots| {
            slots
                .get_mut(depth)
                .map(|slot| std::mem::replace(slot, Slot::Held))
        });
        let Some(Slot::Lent(item)) = slot else {
            panic!(
                "a hold taken of a lent reader ends within the call it was lent for, so its \
                 holder takes it back as the call returns"
            );
        };
        item
    }
}

impl<T> Default for ReaderStack<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> std::fmt::Debug for ReaderStack<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReaderStack")
            .field("len", &self.len())
            .finish()
    }
}

/// A hold on an item of a [`ReaderStack`]: the one access to it while the
/// hold lasts. It owns the item's box, gives mutable access to it, and puts
/// it back when it drops.
pub(super) struct Held<'s, T> {
    /// The stack the item is on.
    stack: &'s ReaderStack<T>,
    /// The item's place on the stack, counted from the bottom.
    depth: usize,
    /// The item's box: none only while [`Held::lend`] runs, which borrows
    /// the hold for that time.
    item: Option<Box<T>>,
    /// Whether the item was lent when the hold took it: it goes back lent,
    /// to the holder that lent it.
    returns_lent: bool,
}

impl<T> Held<'_, T> {
    /// Lends the item back to its slot while `call` runs, and takes it back
    /// as `call` returns: code `call` reaches may hold the item meanwhile
    /// (a builtin a reader's binding runs), and must have ended that hold
    /// by then.
    ///
    /// # Panics
    ///
    /// Panics where a hold taken of the item during `call` outlives it (see
    /// [`ReaderStack::take_back`]).
    pub(super) fn lend<R>(&mut self, call: impl FnOnce() -> R) -> R {
        if let Some(item) = self.item.take() {
            self.stack.give_back(self.depth, Slot::Lent(item));
        }
        let _taken_back = TakeBack { held: self };
        call()
    }
}

/// Takes a lent item back into its hold as the lend ends, on every way out
/// of it.
struct TakeBack<'h, 's, T> {
    /// The hold that lent the item.
    held: &'h mut Held<'s, T>,
}

impl<T> Drop for TakeBack<'_, '_, T> {
    fn drop(&mut self) {
        self.held.item = Some(self.held.stack.take_back(self.held.depth));
    }
}

impl<T> Deref for Held<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        let Some(item) = &self.item else {
            unreachable!("only a lend leaves a hold without its item, and it borrows the hold");
        };
        item
    }
}

impl<T> DerefMut for Held<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        let Some(item) = &mut self.item else {
            unreachable!("only a lend leaves a hold without its item, and it borrows the hold");
        };
        item
    }
}

impl<T> Drop for Held<'_, T> {
    fn drop(&mut self) {
        if let Some(item) = self.item.take() {
            let slot = if self.returns_lent {
                Slot::Lent(item)
            } else {
                Slot::Free(item)
            };
            self.stack.give_back(self.depth, slot);
        }
    }
}

impl<T> std::fmt::Debug for Held<'_, T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Held")
            .field("depth", &self.depth)
            .field("returns_lent", &self.returns_lent)
            .finish_non_exhaustive()
    }
}

/// `Reader` is a hold on a reader's state (`ReaderData`) with the `Parser`
/// it runs fish script on. It dereferences to the state.
///
/// The parser is read through [`Reader::parser`] while the state is held,
/// and used to run anything or change any state only through
/// [`Reader::with_parser`], which lends the reader to its slot for the
/// call: so whatever the call runs (a binding's `commandline`, a prompt, a
/// variable's handler) finds the reader on the stack, and the reader is
/// never reached twice at once.
pub struct Reader<'a> {
    /// The hold on the reader's state.
    data: Held<'static, ReaderData>,
    /// The parser that runs the fish script the reader calls.
    parser: &'a mut Parser,
}

impl<'a> Reader<'a> {
    /// The reader `data` holds, with `parser`.
    pub(super) fn new(data: Held<'static, ReaderData>, parser: &'a mut Parser) -> Self {
        Self { data, parser }
    }

    /// The parser, to read: its variables, its library data, its statuses.
    #[must_use]
    pub fn parser(&self) -> &Parser {
        self.parser
    }

    /// The reader's state, mutably, beside the parser to read: for code that
    /// needs both at once.
    pub(super) fn state_and_parser(&mut self) -> (&mut ReaderData, &Parser) {
        (&mut self.data, self.parser)
    }

    /// Runs `call` with the parser, the reader lent back to its place on the
    /// stack meanwhile and held again as `call` returns: the one way the
    /// reader runs fish script or changes the parser's state, so that what the
    /// script runs (`commandline`, `read`) may hold the reader in turn.
    pub fn with_parser<R>(&mut self, call: impl FnOnce(&mut Parser) -> R) -> R {
        let parser = &mut *self.parser;
        self.data.lend(|| call(parser))
    }

    /// Runs `call` with the reader lent to its slot (see [`Held::lend`]):
    /// for a call that reaches the reader through the stack without the
    /// parser (a terminal's handoff that tells the reader it wrote).
    pub(super) fn lend<R>(&mut self, call: impl FnOnce() -> R) -> R {
        self.data.lend(call)
    }

    /// Ends the hold and gives the parser back, for the reader's pop.
    pub(super) fn into_parser(self) -> &'a mut Parser {
        let Self { data, parser } = self;
        drop(data);
        parser
    }
}

impl std::fmt::Debug for Reader<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Reader")
            .field("data", &*self.data)
            .finish_non_exhaustive()
    }
}

/// `Reader` dereferences to the state it holds.
impl Deref for Reader<'_> {
    type Target = ReaderData;

    fn deref(&self) -> &ReaderData {
        &self.data
    }
}

impl DerefMut for Reader<'_> {
    fn deref_mut(&mut self) -> &mut ReaderData {
        &mut self.data
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::{Held, ReaderStack, Refusal};

    thread_local! {
        /// How many `Counted` items this test's thread has dropped.
        static DROPPED: Cell<usize> = const { Cell::new(0) };
    }

    /// An item that counts its drops in `DROPPED`, and holds a value that
    /// holds write through.
    #[derive(Debug)]
    struct Counted(u32);

    impl Drop for Counted {
        fn drop(&mut self) {
            DROPPED.set(DROPPED.get() + 1);
        }
    }

    /// Verifies: REQ-SHELL-469. Technique: state-transition. Oracle: specification.
    ///
    /// The pusher holds what it pushed: a second hold and a pop are refused
    /// until its hold drops; then the item is held by one more holder at a
    /// time, popped once free, and an empty stack refuses both.
    #[test]
    fn a_pushed_item_is_held_by_its_pusher_until_its_hold_drops() {
        let stack = ReaderStack::new();
        assert!(stack.is_empty());
        let mut pushed = stack.push(Box::new(Counted(1)));
        assert_eq!(stack.len(), 1);
        assert_eq!(stack.hold_top().err(), Some(Refusal::InUse));
        assert_eq!(stack.pop().err(), Some(Refusal::InUse));
        pushed.0 = 2;
        drop(pushed);
        let held = stack.hold_top().unwrap();
        assert_eq!(held.0, 2);
        assert_eq!(stack.hold_top().err(), Some(Refusal::InUse));
        assert_eq!(stack.pop().err(), Some(Refusal::InUse));
        drop(held);
        assert_eq!(stack.pop().map(|item| item.0).ok(), Some(2));
        assert!(stack.is_empty());
        assert_eq!(stack.pop().err(), Some(Refusal::Empty));
        assert_eq!(stack.hold_top().err(), Some(Refusal::Empty));
    }

    /// Verifies: REQ-SHELL-469. Technique: state-transition. Oracle: specification.
    ///
    /// A lent item is held by code inside the lend, which may lend it in
    /// turn; it cannot be popped while lent; what the nested holders wrote
    /// is the holder's once the lend returns, and the holder holds it again.
    #[test]
    fn a_lent_item_is_held_inside_the_lend_and_taken_back_after_it() {
        let stack = ReaderStack::new();
        let mut held = stack.push(Box::new(Counted(1)));
        let answer = held.lend(|| {
            assert_eq!(stack.pop().err(), Some(Refusal::InUse));
            let mut nested = stack.hold_top().unwrap();
            assert_eq!(nested.0, 1);
            nested.0 = 2;
            assert_eq!(stack.hold_top().err(), Some(Refusal::InUse));
            nested.lend(|| {
                let mut innermost = stack.hold_top().unwrap();
                innermost.0 = 3;
            });
            assert_eq!(nested.0, 3);
            drop(nested);
            assert_eq!(stack.pop().err(), Some(Refusal::InUse));
            "lent"
        });
        assert_eq!(answer, "lent");
        assert_eq!(held.0, 3);
        assert_eq!(stack.hold_top().err(), Some(Refusal::InUse));
        drop(held);
        assert_eq!(stack.pop().map(|item| item.0).ok(), Some(3));
    }

    /// Verifies: REQ-SHELL-469. Technique: error guessing. Oracle: specification.
    ///
    /// A hold taken of a lent item and kept past the lend -- forgotten here
    /// -- leaves its holder nothing to take back: the lend's end refuses to
    /// go on, by a panic, rather than give two holders one item.
    #[test]
    #[should_panic(expected = "a hold taken of a lent reader ends within the call it was lent for")]
    fn a_hold_kept_past_its_lend_stops_the_lend_from_returning() {
        let stack = ReaderStack::new();
        let mut held = stack.push(Box::new(Counted(1)));
        held.lend(|| std::mem::forget(stack.hold_top().unwrap()));
    }

    /// Verifies: REQ-SHELL-469. Technique: state-transition. Oracle: specification.
    ///
    /// `any` asks each item from the top down and stops at the first that
    /// answers; a held item it meets first refuses the question; the
    /// question may push and pop above the item it asks.
    #[test]
    fn any_asks_from_the_top_down_and_refuses_at_a_held_item() {
        let stack = ReaderStack::new();
        for value in 1..=3 {
            drop(stack.push(Box::new(Counted(value))));
        }
        let mut asked = Vec::new();
        let found = stack.any(|item| {
            asked.push(item.0);
            if item.0 == 3 {
                for value in 10..30 {
                    drop(stack.push(Box::new(Counted(value))));
                }
                for _ in 10..30 {
                    drop(stack.pop());
                }
                assert_eq!(stack.pop().err(), Some(Refusal::InUse));
            }
            false
        });
        assert_eq!(found, Ok(false));
        assert_eq!(asked, [3, 2, 1]);
        assert_eq!(stack.any(|item| item.0 == 2), Ok(true));
        let held = stack.hold_top().unwrap();
        assert_eq!(stack.any(|item| item.0 == 1), Err(Refusal::InUse));
        drop(held);
        assert_eq!(stack.len(), 3);
    }

    /// Verifies: REQ-SHELL-469. Technique: partition. Oracle: specification.
    ///
    /// A stack made by default is empty, and the stack and its holds write
    /// themselves out by their places, never their items.
    #[test]
    fn a_default_stack_is_empty_and_writes_out_its_length() {
        let stack: ReaderStack<Counted> = ReaderStack::default();
        assert!(stack.is_empty());
        let held = stack.push(Box::new(Counted(7)));
        assert_eq!(format!("{stack:?}"), "ReaderStack { len: 1 }");
        assert_eq!(
            format!("{held:?}"),
            "Held { depth: 0, returns_lent: false, .. }"
        );
    }

    /// The choices of the walks below, taken in turn from a tape that walk
    /// by walk counts through every sequence of choices as an odometer does,
    /// its last choice first: every walk within the bounds is taken once.
    #[derive(Default)]
    struct Choices {
        /// The walk's choices so far, each with how many it was chosen from.
        tape: Vec<(usize, usize)>,
        /// How many of the tape's choices the walk has taken.
        taken: usize,
    }

    impl Choices {
        /// The walk's next choice, one of `0..bound` (`bound` not zero).
        fn below(&mut self, bound: usize) -> usize {
            if self.taken == self.tape.len() {
                self.tape.push((0, bound));
            }
            let (choice, recorded) = self.tape[self.taken];
            assert_eq!(
                recorded, bound,
                "a walk replays the choices before its last"
            );
            self.taken += 1;
            choice
        }

        /// Turns the tape on to the next walk; false once every walk is taken.
        fn next_walk(&mut self) -> bool {
            self.tape.truncate(self.taken);
            self.taken = 0;
            while let Some((choice, bound)) = self.tape.last_mut() {
                *choice += 1;
                if choice < bound {
                    return true;
                }
                self.tape.pop();
            }
            false
        }
    }

    /// The state of a slot, as the model of the stack keeps it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Model {
        Free,
        Lent,
        Held,
    }

    /// The model of the stack: each slot's state and value.
    type Slots = Vec<(Model, u32)>;

    /// What the model says `hold_top` gives: the refusal, or whether the
    /// hold returns the item lent.
    fn expected_hold(slots: &Slots) -> Result<bool, Refusal> {
        match slots.last() {
            None => Err(Refusal::Empty),
            Some((Model::Held, _)) => Err(Refusal::InUse),
            Some((state, _)) => Ok(*state == Model::Lent),
        }
    }

    /// Takes `steps` steps, as `choices` gives them, over `stack` and its
    /// model `slots`, with holds of this frame's own, lending one at most
    /// `depth` deep; every hold this frame took is dropped at its end, as a
    /// call's holds end within it. A question asks for one of the first two
    /// items pushed, or one not pushed yet.
    fn walk<'s>(
        stack: &'s ReaderStack<Counted>,
        slots: &mut Slots,
        choices: &mut Choices,
        depth: u32,
        steps: u32,
        pushed: &mut usize,
    ) {
        let mut holds: Vec<Held<'s, Counted>> = Vec::new();
        for _ in 0..steps {
            assert_eq!(stack.len(), slots.len());
            match choices.below(7) {
                0 => {
                    let value = u32::try_from(*pushed).unwrap();
                    *pushed += 1;
                    holds.push(stack.push(Box::new(Counted(value))));
                    slots.push((Model::Held, value));
                }
                1 => match (stack.hold_top(), expected_hold(slots)) {
                    (Ok(held), Ok(returns_lent)) => {
                        let slot = slots.last_mut().unwrap();
                        assert_eq!(held.0, slot.1);
                        assert_eq!(held.returns_lent, returns_lent);
                        slot.0 = Model::Held;
                        holds.push(held);
                    }
                    (Err(refusal), Err(expected)) => assert_eq!(refusal, expected),
                    (got, expected) => panic!("hold_top gave {got:?}, the model {expected:?}"),
                },
                2 if !holds.is_empty() => {
                    let held = holds.remove(choices.below(holds.len()));
                    slots[held.depth].0 = if held.returns_lent {
                        Model::Lent
                    } else {
                        Model::Free
                    };
                    drop(held);
                }
                3 => {
                    let expected = match slots.last() {
                        None => Err(Refusal::Empty),
                        Some((Model::Free, value)) => Ok(*value),
                        Some(_) => Err(Refusal::InUse),
                    };
                    assert_eq!(stack.pop().map(|item| item.0), expected);
                    if expected.is_ok() {
                        slots.pop();
                    }
                }
                4 if !holds.is_empty() => {
                    let place = choices.below(holds.len());
                    holds[place].0 += 1;
                    slots[holds[place].depth].1 += 1;
                }
                5 if depth > 0 && !holds.is_empty() => {
                    let place = choices.below(holds.len());
                    let mut held = holds.remove(place);
                    slots[held.depth].0 = Model::Lent;
                    held.lend(|| walk(stack, slots, choices, depth - 1, steps / 2, pushed));
                    slots[held.depth].0 = Model::Held;
                    assert_eq!(held.0, slots[held.depth].1);
                    holds.insert(place, held);
                }
                6 => {
                    let target = u32::try_from(choices.below((*pushed).min(2) + 1)).unwrap();
                    let mut expected = Ok(false);
                    for (state, value) in slots.iter().rev() {
                        if *state == Model::Held {
                            expected = Err(Refusal::InUse);
                            break;
                        }
                        if *value == target {
                            expected = Ok(true);
                            break;
                        }
                    }
                    assert_eq!(stack.any(|item| item.0 == target), expected);
                }
                _ => {}
            }
        }
        while let Some(held) = holds.pop() {
            slots[held.depth].0 = if held.returns_lent {
                Model::Lent
            } else {
                Model::Free
            };
        }
    }

    /// Verifies: REQ-SHELL-469. Technique: state-transition. Oracle: invariant.
    ///
    /// Over every walk of four steps -- pushes, holds, nested holds inside
    /// lends two deep (each lend's walk two steps), writes, pops and
    /// questions -- the stack answers as a model of free, lent and held slots
    /// does: a hold is granted only where no other is live, a pop only of a
    /// free item, a write through any hold is the value every later hold
    /// reads, and each item is dropped exactly once.
    #[test]
    fn the_stack_answers_as_its_model_of_free_lent_and_held_slots() {
        let mut choices = Choices::default();
        let mut walks = 0_u32;
        loop {
            DROPPED.set(0);
            let mut pushed = 0;
            {
                let stack = ReaderStack::new();
                let mut slots = Slots::new();
                walk(&stack, &mut slots, &mut choices, 2, 4, &mut pushed);
                assert_eq!(stack.len(), slots.len());
                assert!(slots.iter().all(|(state, _)| *state == Model::Free));
            }
            assert_eq!(DROPPED.get(), pushed, "walk {walks}: {:?}", choices.tape);
            walks += 1;
            if !choices.next_walk() {
                break;
            }
        }
        // The number of walks within these bounds, as a count of the same
        // choices made apart from the stack (a model of slots alone) gives
        // it: the tape took each walk once and left none out.
        assert_eq!(walks, 852_626);
    }
}

// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `vm::context` by Armin Ronacher, under the Apache
// License 2.0 (ATTRIBUTION.md); changed for atomos: no closure a macro would
// capture.

//! The names a render can see: a stack of frames, one for the context the
//! template was given and one for each loop and block inside it, looked
//! through from the innermost out, then the environment's globals. And the
//! stack of values the instructions work on.

use std::collections::BTreeMap;
use std::fmt;

use crate::environment::Environment;
use crate::error::{Error, ErrorKind, defect};
use crate::macros::ok;
use crate::value::Value;
use crate::vm::loop_object::LoopState;

/// How deep frames nest -- loops, `with` blocks, calls -- before a template
/// is refused: far past any template written by hand, and short of the stack.
const MAX_RECURSION: usize = 500;

/// How many variables a frame keeps in a list before it keeps them in a
/// tree. A list is looked through in order: at the handful a frame holds that
/// is faster than a tree, and clearing it, as a loop does each turn, keeps its
/// memory. Past a few dozen it is slower, and a template naming thousands
/// would make every lookup a long walk.
const FEW_LOCALS: usize = 16;

/// The variables a frame sets.
pub(crate) enum Locals<'env> {
    Few(Vec<(&'env str, Value)>),
    #[expect(
        clippy::box_collection,
        reason = "keeps a frame in 128 bytes, moved without a call"
    )]
    Many(Box<BTreeMap<&'env str, Value>>),
}

impl<'env> Locals<'env> {
    fn insert(&mut self, key: &'env str, value: Value) {
        match self {
            Locals::Few(entries) => {
                if let Some(entry) = entries.iter_mut().find(|(name, _)| *name == key) {
                    entry.1 = value;
                } else if entries.len() < FEW_LOCALS {
                    entries.push((key, value));
                } else {
                    let mut many: BTreeMap<_, _> = entries.drain(..).collect();
                    many.insert(key, value);
                    *self = Locals::Many(Box::new(many));
                }
            }
            Locals::Many(entries) => {
                entries.insert(key, value);
            }
        }
    }

    fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Locals::Few(entries) => entries
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| value),
            Locals::Many(entries) => entries.get(key),
        }
    }

    fn clear(&mut self) {
        match self {
            Locals::Few(entries) => entries.clear(),
            Locals::Many(entries) => entries.clear(),
        }
    }
}

/// One level of names: what a loop, a `with` block or the template itself
/// sets, the context it was handed, and the loop it runs, if it is one.
pub(crate) struct Frame<'env> {
    pub(crate) locals: Locals<'env>,
    pub(crate) ctx: Value,
    pub(crate) current_loop: Option<LoopState>,
}

impl<'env> Default for Frame<'env> {
    fn default() -> Frame<'env> {
        Frame::new(Value::UNDEFINED)
    }
}

impl<'env> Frame<'env> {
    /// Creates a new frame with the given context and no validation
    pub(crate) fn new(ctx: Value) -> Frame<'env> {
        Frame {
            locals: Locals::Few(Vec::new()),
            ctx,
            current_loop: None,
        }
    }

    /// Creates a new frame with the given context and validates the value is not invalid
    pub(crate) fn new_checked(root: Value) -> Result<Frame<'env>, Error> {
        Ok(Frame::new(ok!(root.validate())))
    }
}

/// The values the instructions work on: each pushes what it makes and pops
/// what it takes.
pub(crate) struct Stack {
    values: Vec<Value>,
}

impl Default for Stack {
    fn default() -> Stack {
        Stack {
            values: Vec::with_capacity(24),
        }
    }
}

// The code generator emits the instructions that push the values an
// instruction takes before that instruction: a stack short of them is a fault
// in it, never in a template, and the render stops with the engine's
// defect, saying which rule failed.
impl Stack {
    /// Pushes `arg`, for an instruction after this one.
    pub(crate) fn push(&mut self, arg: Value) {
        self.values.push(arg);
    }

    /// Pops the top value, which an earlier instruction pushed.
    pub(crate) fn pop(&mut self) -> Result<Value, Error> {
        self.values
            .pop()
            .ok_or_else(|| defect("an instruction pops only what an earlier one pushed"))
    }

    /// Pops the count an unpacking pushed above what it unpacked.
    pub(crate) fn pop_count(&mut self) -> Result<usize, Error> {
        ok!(self.pop())
            .as_usize()
            .ok_or_else(|| defect("what unpacks values pushes how many it unpacked"))
    }

    /// Where the top `n` values start.
    fn top(&self, n: usize) -> Result<usize, Error> {
        self.values
            .len()
            .checked_sub(n)
            .ok_or_else(|| defect("an instruction takes only what earlier ones pushed"))
    }

    /// Pops the top `n` values, in the order they were pushed.
    pub(crate) fn take_top(&mut self, n: usize) -> Result<Vec<Value>, Error> {
        let start = ok!(self.top(n));
        Ok(self.values.split_off(start))
    }

    /// Turns the top `n` values round, so that what was pushed first is
    /// popped first.
    pub(crate) fn reverse_top(&mut self, n: usize) -> Result<(), Error> {
        let start = ok!(self.top(n));
        self.values[start..].reverse();
        Ok(())
    }

    /// The arguments of a call, the top `n` values in the order they were
    /// pushed; where `n` is none, an unpacking pushed their count above them.
    pub(crate) fn get_call_args(&mut self, n: Option<u16>) -> Result<&[Value], Error> {
        let n = match n {
            Some(n) => usize::from(n),
            None => ok!(self.pop_count()),
        };
        let start = ok!(self.top(n));
        Ok(&self.values[start..])
    }

    /// Drops the top `n` values: a call's arguments, once it was made.
    pub(crate) fn drop_top(&mut self, n: usize) -> Result<(), Error> {
        let start = ok!(self.top(n));
        self.values.truncate(start);
        Ok(())
    }

    /// Pops the top value, if there is one: what the instructions left when
    /// they ended, where they left anything.
    pub(crate) fn try_pop(&mut self) -> Option<Value> {
        self.values.pop()
    }

    /// The top value, left where it is.
    pub(crate) fn peek(&self) -> Result<&Value, Error> {
        self.values
            .last()
            .ok_or_else(|| defect("an instruction looks only at what an earlier one pushed"))
    }
}

/// The frames of names a render can see, from the template's own to the
/// innermost loop or block, and the environment beyond them.
pub(crate) struct Context<'env> {
    env: &'env Environment<'env>,
    /// The template's own frame, the context it was given: always there.
    root: Frame<'env>,
    /// The frames of the loops and blocks inside it, innermost last.
    frames: Vec<Frame<'env>>,
}

impl fmt::Debug for Context<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context")
            .field("frames", &self.depth())
            .finish_non_exhaustive()
    }
}

impl<'env> Context<'env> {
    /// A context whose own frame is `root`.
    pub(crate) fn new(env: &'env Environment<'env>, root: Frame<'env>) -> Context<'env> {
        Context {
            env,
            root,
            frames: Vec::with_capacity(40),
        }
    }

    /// The env
    #[inline]
    pub(crate) fn env(&self) -> &'env Environment<'env> {
        self.env
    }

    /// The frames, innermost first, the template's own last.
    fn innermost_first(&self) -> impl Iterator<Item = &Frame<'env>> {
        self.frames.iter().rev().chain(std::iter::once(&self.root))
    }

    /// The frames, innermost first, the template's own last, to change.
    fn innermost_first_mut(&mut self) -> impl Iterator<Item = &mut Frame<'env>> {
        self.frames
            .iter_mut()
            .rev()
            .chain(std::iter::once(&mut self.root))
    }

    /// Stores a variable in the innermost frame.
    pub(crate) fn store(&mut self, key: &'env str, value: Value) {
        let top = self.frames.last_mut().unwrap_or(&mut self.root);
        top.locals.insert(key, value);
    }

    /// Looks up a variable in the context.
    pub(crate) fn load(&self, key: &str) -> Option<Value> {
        for frame in self.innermost_first() {
            // look at locals first
            if let Some(value) = frame.locals.get(key) {
                return Some(value.clone());
            }

            // if we are a loop, check if we are looking up the special loop var.
            if let Some(ref l) = frame.current_loop
                && l.with_loop_var
                && key == "loop"
            {
                return Some(Value::from_dyn_object(l.object.clone()));
            }

            // perform a fast lookup.  This one will not produce errors if the
            // context is undefined or of the wrong type.
            if let Some(rv) = frame.ctx.get_attr_fast(key) {
                return Some(rv);
            }
        }

        self.env.get_global(key)
    }

    /// Pushes a new layer.
    pub(crate) fn push_frame(&mut self, layer: Frame<'env>) -> Result<(), Error> {
        ok!(self.check_depth());
        self.frames.push(layer);
        Ok(())
    }

    /// Pops the innermost frame a loop or a block pushed.
    pub(crate) fn pop_frame(&mut self) -> Result<Frame<'env>, Error> {
        self.frames
            .pop()
            .ok_or_else(|| defect("a frame is popped only after it was pushed"))
    }

    /// Pops the innermost frame, a loop's, and returns its loop.
    pub(crate) fn pop_loop_frame(&mut self) -> Result<LoopState, Error> {
        ok!(self.pop_frame())
            .current_loop
            .ok_or_else(|| defect("a loop's frame is popped by the loop that pushed it"))
    }

    /// The innermost loop, which an instruction inside a loop's own
    /// instructions works on.
    pub(crate) fn innermost_loop(&mut self) -> Result<&mut LoopState, Error> {
        self.current_loop()
            .ok_or_else(|| defect("an else of a loop is compiled inside the loop"))
    }

    /// Returns the current innermost loop state.
    pub(crate) fn current_loop(&mut self) -> Option<&mut LoopState> {
        self.innermost_first_mut()
            .find_map(|x| x.current_loop.as_mut())
    }

    /// The innermost loop's next item, its frame's names cleared for the turn;
    /// none where the loop is done.
    pub(crate) fn next_loop_item(&mut self) -> Option<Value> {
        let frame = self
            .innermost_first_mut()
            .find(|x| x.current_loop.is_some())?;
        let item = frame.current_loop.as_mut()?.next();
        if item.is_some() {
            frame.locals.clear();
        }
        item
    }

    /// The real depth of the context: the frames inside the template's own,
    /// and it.
    pub(crate) fn depth(&self) -> usize {
        self.frames.len() + 1
    }

    fn check_depth(&self) -> Result<(), Error> {
        if self.depth() > MAX_RECURSION {
            return Err(Error::new(
                ErrorKind::InvalidOperation,
                "recursion limit exceeded",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Context, Frame, Stack};
    use crate::{Environment, Error, ErrorKind, Value};

    /// What the engine answers where one of its parts broke a rule of
    /// another's: its defect, with the rule.
    fn rule_broken<T>(answer: Result<T, Error>) -> String {
        match answer {
            Ok(_) => panic!("the rule held"),
            Err(error) => {
                assert_eq!(error.kind(), ErrorKind::Defect);
                error.to_string()
            }
        }
    }

    /// Each instruction takes from the stack only what earlier ones pushed:
    /// one that takes more stops the render with the engine's defect, naming
    /// the rule -- an empty stack popped, looked at, taken from or turned,
    /// and an unpacking's count that is no count.
    ///
    /// Technique: partition (enough values, too few, a count of the wrong
    /// kind). Oracle: specification (the rule each method states).
    #[test]
    fn a_stack_short_of_what_an_instruction_takes_is_the_engine_s_defect() {
        let mut stack = Stack::default();
        assert_eq!(
            rule_broken(stack.pop()),
            "defect of the engine: an instruction pops only what an earlier one pushed"
        );
        assert_eq!(
            rule_broken(stack.peek()),
            "defect of the engine: an instruction looks only at what an earlier one pushed"
        );
        let short = "defect of the engine: an instruction takes only what earlier ones pushed";
        assert_eq!(rule_broken(stack.take_top(1)), short);
        assert_eq!(rule_broken(stack.reverse_top(1)), short);
        assert_eq!(rule_broken(stack.drop_top(1)), short);
        assert_eq!(rule_broken(stack.get_call_args(Some(1))), short);
        stack.push(Value::from("a"));
        assert_eq!(
            rule_broken(stack.pop_count()),
            "defect of the engine: what unpacks values pushes how many it unpacked"
        );
    }

    /// What an instruction takes it takes in the order it was pushed: a
    /// call's arguments counted by the unpacking above them, the top values
    /// taken off, turned round, dropped.
    ///
    /// Technique: partition. Oracle: specification.
    #[test]
    fn a_stack_hands_its_top_values_in_the_order_they_were_pushed() {
        let mut stack = Stack::default();
        for value in ["a", "b", "c"] {
            stack.push(Value::from(value));
        }
        stack.push(Value::from(2));
        let args = stack.get_call_args(None).map(<[Value]>::to_vec);
        assert_eq!(args.ok(), Some(vec![Value::from("b"), Value::from("c")]));
        assert!(stack.reverse_top(2).is_ok());
        assert_eq!(stack.peek().ok(), Some(&Value::from("b")));
        assert_eq!(
            stack.take_top(2).ok(),
            Some(vec![Value::from("c"), Value::from("b")])
        );
        assert!(stack.drop_top(1).is_ok());
        assert_eq!(stack.try_pop(), None);
    }

    /// A context holds the template's own frame always: a name is set there
    /// where nothing is pushed, a frame pushed ends with its names, and a
    /// frame popped past the pushed ones, a loop's frame that holds no loop
    /// and a loop asked of where none runs are the engine's defect.
    ///
    /// Technique: state-transition (the root alone, a scope pushed and
    /// popped). Oracle: specification.
    #[test]
    fn the_template_s_own_frame_stays_and_a_frame_popped_was_pushed() {
        let environment = Environment::new();
        let mut context = Context::new(&environment, Frame::default());
        assert_eq!(format!("{context:?}"), "Context { frames: 1, .. }");
        context.store("outer", Value::from(1));
        assert!(context.push_frame(Frame::default()).is_ok());
        context.store("inner", Value::from(2));
        assert_eq!(context.depth(), 2);
        assert_eq!(context.load("outer"), Some(Value::from(1)));
        assert_eq!(context.load("inner"), Some(Value::from(2)));
        assert_eq!(
            rule_broken(context.pop_loop_frame()),
            "defect of the engine: a loop's frame is popped by the loop that pushed it"
        );
        assert_eq!(context.load("inner"), None);
        assert_eq!(context.load("outer"), Some(Value::from(1)));
        assert_eq!(
            rule_broken(context.pop_frame()),
            "defect of the engine: a frame is popped only after it was pushed"
        );
        assert_eq!(
            rule_broken(context.innermost_loop()),
            "defect of the engine: an else of a loop is compiled inside the loop"
        );
    }
}

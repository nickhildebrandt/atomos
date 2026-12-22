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
use crate::error::{Error, ErrorKind};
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
// in it, never in a template, and it stops the engine with what it assumed.
impl Stack {
    /// Pushes `arg`, for an instruction after this one.
    pub(crate) fn push(&mut self, arg: Value) {
        self.values.push(arg);
    }

    /// Pops the top value, which an earlier instruction pushed.
    #[track_caller]
    pub(crate) fn pop(&mut self) -> Value {
        self.values
            .pop()
            .unwrap_or_else(|| unreachable!("an instruction pops only what an earlier one pushed"))
    }

    /// Where the top `n` values start.
    #[track_caller]
    fn top(&self, n: usize) -> usize {
        self.values
            .len()
            .checked_sub(n)
            .unwrap_or_else(|| unreachable!("an instruction takes only what earlier ones pushed"))
    }

    /// Turns the top `n` values round, so that what was pushed first is
    /// popped first.
    pub(crate) fn reverse_top(&mut self, n: usize) {
        let start = self.top(n);
        self.values[start..].reverse();
    }

    /// The arguments of a call, the top `n` values in the order they were
    /// pushed; where `n` is none, an unpacking pushed their count above them.
    pub(crate) fn get_call_args(&mut self, n: Option<u16>) -> &[Value] {
        let n = match n {
            Some(n) => usize::from(n),
            // Unpacking pushes the count of what it unpacked.
            None => self
                .pop()
                .as_usize()
                .unwrap_or_else(|| unreachable!("the arguments unpacked are counted")),
        };
        let start = self.top(n);
        &self.values[start..]
    }

    /// Drops the top `n` values: a call's arguments, once it was made.
    pub(crate) fn drop_top(&mut self, n: usize) {
        let start = self.top(n);
        self.values.truncate(start);
    }

    /// Pops the top value, if there is one: what the instructions left when
    /// they ended, where they left anything.
    pub(crate) fn try_pop(&mut self) -> Option<Value> {
        self.values.pop()
    }

    /// The top value, left where it is.
    #[track_caller]
    pub(crate) fn peek(&self) -> &Value {
        self.values.last().unwrap_or_else(|| {
            unreachable!("an instruction looks only at what an earlier one pushed")
        })
    }
}

/// The frames of names a render can see, from the template's own to the
/// innermost loop or block, and the environment beyond them.
pub(crate) struct Context<'env> {
    env: &'env Environment<'env>,
    stack: Vec<Frame<'env>>,
}

impl fmt::Debug for Context<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context")
            .field("frames", &self.stack.len())
            .finish_non_exhaustive()
    }
}

impl<'env> Context<'env> {
    /// Creates an empty context.
    pub(crate) fn new(env: &'env Environment<'env>) -> Context<'env> {
        Context {
            env,
            stack: Vec::with_capacity(40),
        }
    }

    /// Creates a context
    pub(crate) fn new_with_frame(
        env: &'env Environment<'env>,
        frame: Frame<'env>,
    ) -> Context<'env> {
        let mut rv = Context::new(env);
        rv.stack.push(frame);
        rv
    }

    /// The env
    #[inline]
    pub(crate) fn env(&self) -> &'env Environment<'env> {
        self.env
    }

    /// Stores a variable in the context.
    pub(crate) fn store(&mut self, key: &'env str, value: Value) {
        let top = self
            .stack
            .last_mut()
            .unwrap_or_else(|| unreachable!("a context is made with its root frame, which stays"));
        top.locals.insert(key, value);
    }

    /// Looks up a variable in the context.
    pub(crate) fn load(&self, key: &str) -> Option<Value> {
        for frame in self.stack.iter().rev() {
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
        self.stack.push(layer);
        Ok(())
    }

    /// Pops the topmost layer.
    #[track_caller]
    pub(crate) fn pop_frame(&mut self) -> Frame<'env> {
        self.stack
            .pop()
            .unwrap_or_else(|| unreachable!("a frame is popped only after it was pushed"))
    }

    /// Returns the current innermost loop state.
    pub(crate) fn current_loop(&mut self) -> Option<&mut LoopState> {
        self.stack
            .iter_mut()
            .rev()
            .find_map(|x| x.current_loop.as_mut())
    }

    /// The innermost loop's next item, its frame's names cleared for the turn;
    /// none where the loop is done.
    pub(crate) fn next_loop_item(&mut self) -> Option<Value> {
        let frame = self
            .stack
            .iter_mut()
            .rev()
            .find(|x| x.current_loop.is_some())?;
        let item = frame.current_loop.as_mut()?.next();
        if item.is_some() {
            frame.locals.clear();
        }
        item
    }

    /// The real depth of the context.
    pub(crate) fn depth(&self) -> usize {
        self.stack.len()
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

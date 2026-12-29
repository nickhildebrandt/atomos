// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `vm` by Armin Ronacher, under the Apache License 2.0
// (ATTRIBUTION.md); changed for atomos: the fuel always counted, never
// optional, no blocks, macros or other templates, and each instruction a step
// whose error the loop places.

//! The machine that renders: it runs a compiled template's instructions over
//! a stack of values, in the frames of `context`, writing to an `Output`, and
//! pays for each instruction and for what it makes in fuel.

use std::borrow::Cow;

use crate::bounds::{MAX_ITEMS, MAX_TEXT, too_long, too_many};
use crate::compiler::instructions::{
    CompareOp, Instruction, Instructions, LOOP_FLAG_ADJACENT, LOOP_FLAG_RECURSIVE,
    LOOP_FLAG_WITH_LOOP_VAR, MAX_LOCALS,
};
use crate::environment::Environment;
use crate::error::{Error, ErrorKind, defect};
use crate::escaping::{AutoEscape, markup_joined};
use crate::output::Output;
use crate::undefined::{assert_defined, is_true, undefined_lookup};
use crate::value::namespace_object::Namespace;
use crate::value::{Kwargs, ObjectRepr, Value, ValueMap, equal, ops, python_order};
use crate::vm::context::{Frame, Stack};
use crate::vm::loop_object::{Loop, LoopState};

pub(crate) use crate::vm::context::Context;
pub use crate::vm::state::State;

mod context;
pub(crate) mod fuel;
mod loop_object;
mod state;

/// Helps to evaluate something.
pub(crate) struct Vm<'env> {
    env: &'env Environment<'env>,
}

fn get_or_lookup_local<'a, F>(vec: &mut [Option<&'a Value>], index: u8, f: F) -> Option<&'a Value>
where
    F: FnOnce() -> Option<&'a Value>,
{
    if index == !0 {
        f()
    } else if let Some(Some(rv)) = vec.get(index as usize) {
        Some(*rv)
    } else {
        let val = f()?;
        vec[index as usize] = Some(val);
        Some(val)
    }
}

/// Pays for what an operator, a filter, a function or a literal made: text
/// by its length, a list or a table by every object in it -- work no
/// instruction count sees -- and refuses it past the bounds on text and on
/// how deep a value nests.
fn pay_for(state: &State, made: &Value) -> Result<(), Error> {
    // By its bytes: their count is the text's length, and short text checks
    // them for being text each time it is read as text.
    match made.text_bytes() {
        Some(text) if text.len() > MAX_TEXT => Err(too_long()),
        Some(text) => state.spend_text(text.len()),
        None if made.as_object().is_some() => {
            let walked = crate::value::assert_shallow(made, None)?;
            fuel::consume_items(walked + made.len().unwrap_or(0))
        }
        None => Ok(()),
    }
}

/// `left ~ right`: both as text, bounded, and paid for. Where the template
/// is escaped and either is safe, joined as Jinja2's `markup_join` joins
/// them: the other escaped, the whole safe; otherwise as plain text, as its
/// `str_join` does.
fn concat(state: &State, left: &Value, right: &Value) -> Result<Value, Error> {
    assert_defined(left)?;
    assert_defined(right)?;
    let (safe_left, safe_right) = (left.is_safe(), right.is_safe());
    let (left, right) = (state.text_of(left)?, state.text_of(right)?);
    let made = if state.auto_escape() == AutoEscape::Html && (safe_left || safe_right) {
        markup_joined([(&left, safe_left), (&right, safe_right)])?
    } else if left.len() + right.len() > MAX_TEXT {
        return Err(too_long());
    } else {
        Value::from([left, right].concat())
    };
    state.spend_text(made.text_bytes().map_or(0, <[u8]>::len))?;
    Ok(made)
}

fn normalise_filter_test_name(name: &str) -> Cow<'_, str> {
    if name.as_bytes().iter().any(u8::is_ascii_whitespace) {
        let mut normalised = String::with_capacity(name.len());
        normalised.extend(name.chars().filter(|c| !c.is_ascii_whitespace()));
        Cow::Owned(normalised)
    } else {
        Cow::Borrowed(name)
    }
}

impl<'env> Vm<'env> {
    /// Creates a new VM.
    pub(crate) fn new(env: &'env Environment<'env>) -> Vm<'env> {
        Vm { env }
    }

    /// Evaluates the given inputs.
    ///
    /// It returns both the last value left on the stack as well as the state
    /// at the end of the evaluation.
    pub(crate) fn eval<'template>(
        &self,
        instructions: &'template Instructions<'env>,
        root: Value,
        out: &mut Output,
    ) -> Result<(Option<Value>, State<'template, 'env>), Error> {
        let mut state = State::new(
            Context::new(self.env, Frame::new_checked(root)?),
            instructions,
        );
        Self::eval_impl(&mut state, out, Stack::default(), 0).map(|x| (x, state))
    }

    /// The evaluation loop: the instructions run in `state`, from `pc`, one
    /// [step](Self::step) each. An instruction that fails is placed here,
    /// at its counter, so that its error names the line it came from.
    #[inline]
    fn eval_impl(
        state: &mut State<'_, 'env>,
        out: &mut Output,
        stack: Stack,
        mut pc: u32,
    ) -> Result<Option<Value>, Error> {
        let mut registers = Registers {
            stack,
            auto_escape_stack: vec![],
            next_loop_recursion_jump: None,
            loaded_filters: [None; MAX_LOCALS],
            loaded_tests: [None; MAX_LOCALS],
        };
        while let Some(instr) = state.instructions.get(pc) {
            if let Err(mut error) = Self::step(state, out, &mut registers, instr, &mut pc) {
                place_error(&mut error, pc, state);
                return Err(error);
            }
        }

        // The last instruction's work may have spent the last of the fuel
        // inside a value and stopped short there.
        if fuel::ran_out() {
            let mut error = Error::from(ErrorKind::OutOfFuel);
            place_error(&mut error, pc.saturating_sub(1), state);
            return Err(error);
        }
        Ok(registers.stack.try_pop())
    }

    /// The instruction `instr`, at `pc`, run: what it does to the stack,
    /// the state and the output, and `pc` moved to where the machine goes
    /// next -- the instruction after it, or a jump's target. Where it fails,
    /// `pc` is left at the instruction, for the loop to place the error.
    #[expect(
        clippy::inline_always,
        reason = "the step is the loop's body: left a call, it executed 2.6 % more instructions over the site's start page (measurement 0517)"
    )]
    #[inline(always)]
    #[expect(
        clippy::too_many_lines,
        reason = "the interpreter's dispatch: one arm per instruction in one match, each reaching the machine's registers without a further call"
    )]
    #[expect(
        clippy::question_mark,
        reason = "a value looked up is matched whole and pushed: `?` on it, carrying the value through `Try`, executed 0.3 % more instructions over the site's start page and 0.2 % over the firewall's ruleset (measurement 0517)"
    )]
    fn step(
        state: &mut State<'_, 'env>,
        out: &mut Output,
        registers: &mut Registers<'env>,
        instr: &Instruction<'env>,
        pc: &mut u32,
    ) -> Result<(), Error> {
        let stack = &mut registers.stack;
        // Every instruction is metered.
        fuel::track(instr)?;

        match instr {
            Instruction::Swap => {
                let a = stack.pop()?;
                let b = stack.pop()?;
                stack.push(a);
                stack.push(b);
            }
            Instruction::EmitRaw(val) => {
                out.write_str(val).map_err(|_| out.failure())?;
                state.spend_text(out.take_unpaid())?;
            }
            Instruction::Emit => {
                let value = stack.pop()?;
                state.print(&value, out)?;
                state.spend_text(out.take_unpaid())?;
            }
            Instruction::StoreLocal(name) => {
                state.ctx.store(name, stack.pop()?);
            }
            // A value looked up is matched whole -- the value or the error
            // -- and pushed, here and below, without `?` (measurement 0517,
            // the expectation on this function).
            Instruction::Lookup(name) => {
                match state.lookup(name).unwrap_or(Value::UNDEFINED).validate() {
                    Ok(value) => stack.push(value),
                    Err(error) => return Err(error),
                }
            }
            Instruction::GetAttr(name) => {
                let a = stack.pop()?;
                // This is a common enough operation that it's interesting to consider a fast
                // path here.  This is slightly faster than the regular attr lookup because we
                // do not need to pass down the error object for the more common success case.
                // Only when we cannot look up something, we start to consider the undefined
                // special case.
                let found = match a.get_attr_fast(name) {
                    Some(value) => value.validate(),
                    None => undefined_lookup(a.is_undefined()),
                };
                match found {
                    Ok(value) => stack.push(value),
                    Err(error) => return Err(error),
                }
            }
            Instruction::SetAttr(name) => {
                let b = stack.pop()?;
                let a = stack.pop()?;
                let Some(ns) = b.downcast_object_ref::<Namespace>() else {
                    return Err(Error::new(
                        ErrorKind::InvalidOperation,
                        format!("can only assign to namespaces, not {}", b.kind()),
                    ));
                };
                let walked = crate::value::assert_shallow(&a, b.as_object())?;
                fuel::consume_items(walked)?;
                ns.set_value(name, a);
            }
            Instruction::GetItem => {
                let a = stack.pop()?;
                let b = stack.pop()?;
                let found = match b.get_item_opt(&a) {
                    Some(value) => value.validate(),
                    None => undefined_lookup(b.is_undefined()),
                };
                match found {
                    Ok(value) => stack.push(value),
                    Err(error) => return Err(error),
                }
            }
            Instruction::Slice => {
                let step = stack.pop()?;
                let end = stack.pop()?;
                let b = stack.pop()?;
                let a = stack.pop()?;
                if a.is_undefined() {
                    return Err(Error::from(ErrorKind::UndefinedError));
                }
                let made = ops::slice(a, b, end, step)?;
                pay_for(state, &made)?;
                stack.push(made);
            }
            Instruction::LoadConst(value) => {
                stack.push(value.clone());
            }
            // A literal is held to the bound on a list's items as any
            // list the engine makes.
            Instruction::BuildMap(pair_count) => {
                if *pair_count > MAX_ITEMS {
                    return Err(too_many());
                }
                let mut map = ValueMap::new();
                stack.reverse_top(*pair_count * 2)?;
                for _ in 0..*pair_count {
                    let key = stack.pop()?;
                    let value = stack.pop()?;
                    crate::value::assert_key(&key)?;
                    map.insert(key, value);
                }
                let made = Value::from_object(map);
                pay_for(state, &made)?;
                stack.push(made);
            }
            Instruction::BuildKwargs(pair_count) => {
                let mut map = ValueMap::new();
                stack.reverse_top(*pair_count * 2)?;
                for _ in 0..*pair_count {
                    let key = stack.pop()?;
                    let value = stack.pop()?;
                    map.insert(key, value);
                }
                stack.push(Kwargs::wrap(map));
            }
            Instruction::MergeKwargs(count) => {
                let kwargs_sources = stack.take_top(*count)?;
                stack.push(Self::merge_kwargs(kwargs_sources)?);
            }
            Instruction::BuildList(n) => {
                let count = match n {
                    Some(count) => *count,
                    None => stack.pop_count()?,
                };
                if count > MAX_ITEMS {
                    return Err(too_many());
                }
                let made = Value::from_object(stack.take_top(count)?);
                pay_for(state, &made)?;
                stack.push(made);
            }
            Instruction::UnpackList(count) => {
                Self::unpack_list(stack, *count)?;
            }
            Instruction::UnpackLists(count) => {
                let lists = stack.take_top(*count)?;
                let mut len = 0;
                for list in lists {
                    for item in list.try_iter()? {
                        // As many as a list holds: `*text` is a
                        // character each, and text is long.
                        if len == MAX_ITEMS {
                            return Err(Error::new(
                                ErrorKind::InvalidOperation,
                                format!(
                                    "a call with more than {MAX_ITEMS} arguments, \
                                     which no template comes near"
                                ),
                            ));
                        }
                        stack.push(item);
                        len += 1;
                    }
                }
                stack.push(Value::from(len));
            }
            Instruction::Add
            | Instruction::Sub
            | Instruction::Mul
            | Instruction::Div
            | Instruction::IntDiv
            | Instruction::Rem
            | Instruction::Pow => {
                let right = stack.pop()?;
                let left = stack.pop()?;
                let made = match instr {
                    Instruction::Add => ops::add(&left, &right),
                    Instruction::Sub => ops::sub(&left, &right),
                    Instruction::Mul => ops::mul(&left, &right),
                    Instruction::Div => ops::div(&left, &right),
                    Instruction::IntDiv => ops::int_div(&left, &right),
                    Instruction::Rem => ops::rem(&left, &right),
                    _ => ops::pow(&left, &right),
                }?;
                pay_for(state, &made)?;
                stack.push(made);
            }
            Instruction::Eq | Instruction::Ne => {
                let right = stack.pop()?;
                let left = stack.pop()?;
                let equal_asked = matches!(instr, Instruction::Eq);
                stack.push(Value::from(equal(&left, &right)? == equal_asked));
            }
            Instruction::Gt | Instruction::Gte | Instruction::Lt | Instruction::Lte => {
                let right = stack.pop()?;
                let left = stack.pop()?;
                let op = match instr {
                    Instruction::Gt => ">",
                    Instruction::Gte => ">=",
                    Instruction::Lt => "<",
                    _ => "<=",
                };
                stack.push(Value::from(ordered(op, &left, &right)?));
            }
            Instruction::Not => {
                let a = stack.pop()?;
                stack.push(Value::from(!is_true(&a)?));
            }
            Instruction::StringConcat => {
                let a = stack.pop()?;
                let b = stack.pop()?;
                stack.push(concat(state, &b, &a)?);
            }
            Instruction::In => {
                let a = stack.pop()?;
                let b = stack.pop()?;
                // Either side undefined is refused, whether or not an
                // item is compared -- stricter than Jinja2, whose
                // `x in []` is false (`refused-strictly`): a name
                // mistyped is said whatever the list holds.
                assert_defined(&a)?;
                assert_defined(&b)?;
                stack.push(ops::contains(&a, &b)?);
            }
            Instruction::CompareAndPreserve(op) => {
                let b = stack.pop()?;
                let a = stack.pop()?;
                let result = match op {
                    CompareOp::Eq => equal(&a, &b)?,
                    CompareOp::Ne => !equal(&a, &b)?,
                    CompareOp::Lt => ordered("<", &a, &b)?,
                    CompareOp::Lte => ordered("<=", &a, &b)?,
                    CompareOp::Gt => ordered(">", &a, &b)?,
                    CompareOp::Gte => ordered(">=", &a, &b)?,
                    CompareOp::In | CompareOp::NotIn => {
                        assert_defined(&b)?;
                        assert_defined(&a)?;
                        let contains = ops::contains(&b, &a)?.is_true();
                        if matches!(op, CompareOp::NotIn) {
                            !contains
                        } else {
                            contains
                        }
                    }
                };
                stack.push(b);
                stack.push(Value::from(result));
            }
            Instruction::Neg => {
                let a = stack.pop()?;
                assert_defined(&a)?;
                stack.push(ops::neg(&a)?);
            }
            Instruction::Pos => {
                let a = stack.pop()?;
                assert_defined(&a)?;
                stack.push(ops::pos(&a)?);
            }
            Instruction::PushScope => {
                state.ctx.push_frame(Frame::default())?;
            }
            Instruction::PopFrame => {
                state.ctx.pop_frame()?;
            }
            Instruction::PopLoopFrame => {
                let mut l = state.ctx.pop_loop_frame()?;
                if let Some((target, end_capture)) = l.current_recursion_jump.take() {
                    if end_capture {
                        stack.push(out.end_capture(state.auto_escape.get())?);
                    }
                    *pc = target;
                    return Ok(());
                }
            }
            Instruction::PushLoop(flags) => {
                let a = stack.pop()?;
                Self::push_loop(
                    state,
                    &a,
                    *flags,
                    *pc,
                    registers.next_loop_recursion_jump.take(),
                )?;
            }
            Instruction::Iterate(jump_target) => {
                let Some(item) = state.ctx.next_loop_item() else {
                    *pc = *jump_target;
                    return Ok(());
                };
                match item.validate() {
                    Ok(item) => stack.push(item),
                    Err(error) => return Err(error),
                }
            }
            Instruction::PushDidNotIterate => {
                let current = state.ctx.innermost_loop()?;
                stack.push(Value::from(current.did_not_iterate()));
            }
            Instruction::Jump(jump_target) => {
                *pc = *jump_target;
                return Ok(());
            }
            Instruction::JumpIfFalse(jump_target) => {
                let a = stack.pop()?;
                if !is_true(&a)? {
                    *pc = *jump_target;
                    return Ok(());
                }
            }
            Instruction::JumpIfFalseOrPop(jump_target) => {
                if !is_true(stack.peek()?)? {
                    *pc = *jump_target;
                    return Ok(());
                }
                stack.pop()?;
            }
            Instruction::JumpIfTrueOrPop(jump_target) => {
                if is_true(stack.peek()?)? {
                    *pc = *jump_target;
                    return Ok(());
                }
                stack.pop()?;
            }
            Instruction::PushAutoEscape => {
                let a = stack.pop()?;
                registers.auto_escape_stack.push(state.auto_escape.get());
                // Jinja2's: escaped where the value is true, which any
                // text is, `'none'` too.
                state.auto_escape.set(if is_true(&a)? {
                    AutoEscape::Html
                } else {
                    AutoEscape::None
                });
            }
            Instruction::PopAutoEscape => {
                let outer = registers
                    .auto_escape_stack
                    .pop()
                    .ok_or_else(|| defect("an autoescape block ends only after it began"))?;
                state.auto_escape.set(outer);
            }
            Instruction::BeginCapture => {
                out.begin_capture();
            }
            Instruction::EndCapture => {
                stack.push(out.end_capture(state.auto_escape.get())?);
            }
            Instruction::ApplyFilter(name, arg_count, local_id) => {
                let normalised_name = normalise_filter_test_name(name);
                let filter = get_or_lookup_local(&mut registers.loaded_filters, *local_id, || {
                    state.env().get_filter(normalised_name.as_ref())
                })
                .ok_or_else(|| {
                    Error::new(
                        ErrorKind::UnknownFilter,
                        format!("filter {} is unknown", normalised_name.as_ref()),
                    )
                })?;
                let args = stack.get_call_args(*arg_count)?;
                let arg_count = args.len();
                let made = filter.call(state, args)?;
                pay_for(state, &made)?;
                stack.drop_top(arg_count)?;
                stack.push(made);
            }
            Instruction::PerformTest(name, arg_count, local_id) => {
                let normalised_name = normalise_filter_test_name(name);
                let test = get_or_lookup_local(&mut registers.loaded_tests, *local_id, || {
                    state.env().get_test(normalised_name.as_ref())
                })
                .ok_or_else(|| {
                    Error::new(
                        ErrorKind::UnknownTest,
                        format!("test {} is unknown", normalised_name.as_ref()),
                    )
                })?;
                let args = stack.get_call_args(*arg_count)?;
                let arg_count = args.len();
                let passed = test.call(state, args)?;
                stack.drop_top(arg_count)?;
                stack.push(Value::from(passed.is_true()));
            }
            Instruction::CallFunction(name, arg_count) => {
                let args = stack.get_call_args(*arg_count)?;
                let Some(func) = state.lookup(name) else {
                    return Err(Error::new(
                        ErrorKind::UnknownFunction,
                        format!("{name} is unknown"),
                    ));
                };
                // calling loops is a special operation that starts the recursion process.
                // this bypasses the actual `call` implementation which would just fail
                // with an error.
                if let Some(loop_object) = func.downcast_object_ref::<Loop>() {
                    if args.len() != 1 {
                        return Err(Error::new(
                            ErrorKind::InvalidOperation,
                            "loop() takes one argument",
                        ));
                    }
                    *pc = recursed(
                        &mut registers.next_loop_recursion_jump,
                        out,
                        loop_object,
                        *pc,
                        true,
                    )?;
                    return Ok(());
                }
                let made = func.call(state, args)?;
                pay_for(state, &made)?;
                let arg_count = args.len();
                stack.drop_top(arg_count)?;
                stack.push(made);
            }
            Instruction::CallMethod(name, arg_count) => {
                let args = stack.get_call_args(*arg_count)?;
                let arg_count = args.len();
                let made = args[0].call_method(state, name, &args[1..])?;
                stack.drop_top(arg_count)?;
                stack.push(made);
            }
            Instruction::CallObject(arg_count) => {
                let args = stack.get_call_args(*arg_count)?;
                let arg_count = args.len();
                let made = args[0].call(state, &args[1..])?;
                stack.drop_top(arg_count)?;
                stack.push(made);
            }
            Instruction::DupTop => {
                let top = stack.peek()?.clone();
                stack.push(top);
            }
            Instruction::DiscardTop => {
                stack.pop()?;
            }
            Instruction::FastRecurse => {
                let Some(l) = state.ctx.current_loop() else {
                    return Err(Error::new(ErrorKind::UnknownFunction, "loop is unknown"));
                };
                *pc = recursed(
                    &mut registers.next_loop_recursion_jump,
                    out,
                    &l.object,
                    *pc,
                    false,
                )?;
                return Ok(());
            }
        }
        *pc += 1;
        Ok(())
    }

    fn merge_kwargs(values: Vec<Value>) -> Result<Value, Error> {
        let mut rv = ValueMap::new();
        for value in values {
            crate::undefined::assert_defined(&value)?;
            let iter = value
                .as_object()
                .filter(|x| x.repr() == ObjectRepr::Map)
                .and_then(crate::value::DynObject::try_iter_pairs)
                .ok_or_else(|| {
                    Error::new(
                        ErrorKind::InvalidOperation,
                        format!(
                            "attempted to apply keyword arguments from non map (got {})",
                            value.kind()
                        ),
                    )
                })?;
            for (key, value) in iter {
                // Names, as Python has keyword arguments.
                if key.as_str().is_none() {
                    return Err(Error::new(
                        ErrorKind::InvalidOperation,
                        "keywords must be strings",
                    ));
                }
                rv.insert(key, value);
            }
        }
        Ok(Kwargs::wrap(rv))
    }

    fn push_loop(
        state: &mut State<'_, 'env>,
        iterable: &Value,
        flags: u8,
        pc: u32,
        current_recursion_jump: Option<(u32, bool)>,
    ) -> Result<(), Error> {
        let iter = assert_defined(iterable)
            .and_then(|()| iterable.turns())
            .map_err(|mut error| {
                if let Some((jump_instr, _)) = current_recursion_jump {
                    // When a recursion error happens, we need to process the error at both the
                    // recursion call site and the loop definition.  This is because the error
                    // happens at the recursion call site, but the loop definition is where the
                    // recursion is defined.  This helps provide a more helpful error message.
                    // For better reporting we basically turn this around.  jump_pc - 1 is the
                    // location of FastRecurse or CallFunction.
                    place_error(&mut error, pc, state);
                    let mut call_error = Error::new(
                        ErrorKind::InvalidOperation,
                        "cannot recurse because of non-iterable value",
                    );
                    place_error(&mut call_error, jump_instr - 1, state);
                    call_error.with_source(error)
                } else {
                    error
                }
            })?;
        // A loop knows how long it is, as Jinja2's does: what does not say is
        // gone through first, into a list.
        // Most say it as they start; text says it when counted.
        let exact = match iter.size_hint() {
            (lower, Some(upper)) if lower == upper => Some(lower),
            _ => iterable.len(),
        };
        let (iter, len) = if let Some(len) = exact {
            (iter, len)
        } else {
            let items = crate::bounds::collect_bounded(iter)?;
            let len = items.len();
            (Value::from(items).turns()?, len)
        };
        let depth = state
            .ctx
            .current_loop()
            .filter(|x| x.object.recurse_jump_target.is_some())
            .map_or(0, |x| x.object.depth + 1);
        state.ctx.push_frame(Frame {
            current_loop: Some(LoopState::new(
                iter,
                len,
                depth,
                flags & LOOP_FLAG_WITH_LOOP_VAR != 0,
                flags & LOOP_FLAG_ADJACENT != 0,
                (flags & LOOP_FLAG_RECURSIVE != 0).then_some(pc),
                current_recursion_jump,
            )),
            ..Frame::default()
        })
    }

    /// Unpacks what is on top of the stack into `count` values, as Python
    /// unpacks: anything that can be gone through, text among it, holding
    /// exactly that many -- and no more of it taken than tells which.
    fn unpack_list(stack: &mut Stack, count: usize) -> Result<(), Error> {
        let top = stack.pop()?;
        let iter = top.try_iter().map_err(|_| {
            Error::new(
                ErrorKind::CannotUnpack,
                format!("cannot unpack {}", top.kind()),
            )
        })?;

        let mut n = 0;
        for item in iter.take(count.saturating_add(1)) {
            stack.push(item);
            n += 1;
        }

        if n == count {
            stack.reverse_top(n)
        } else {
            stack.drop_top(n)?;
            Err(Error::new(
                ErrorKind::CannotUnpack,
                if n > count {
                    format!("too many values to unpack (expected {count})")
                } else {
                    format!("not enough values to unpack (expected {count}, got {n})")
                },
            ))
        }
    }
}

/// What one evaluation keeps from one instruction to the next, beside its
/// state: the stack of values, the escaping of the `autoescape` blocks it
/// is inside, the jump a recursive loop's call leaves for the loop it
/// starts, and the filters and tests each looked up once.
struct Registers<'env> {
    stack: Stack,
    auto_escape_stack: Vec<AutoEscape>,
    next_loop_recursion_jump: Option<(u32, bool)>,
    loaded_filters: [Option<&'env Value>; MAX_LOCALS],
    loaded_tests: [Option<&'env Value>; MAX_LOCALS],
}

/// Whether `left op right` holds, as Python orders, both defined.
fn ordered(op: &str, left: &Value, right: &Value) -> Result<bool, Error> {
    assert_defined(left)?;
    assert_defined(right)?;
    python_order(op, left, right)
}

/// A recursive loop's call, `loop(...)` (`capture`, its output taken as
/// the call's value) or its fast form: the next instruction kept as where
/// the loop it starts returns to, and the counter of the loop's head to
/// jump to. Each loop pushed memorises `next_loop_recursion_jump` as its
/// exit.
fn recursed(
    next_loop_recursion_jump: &mut Option<(u32, bool)>,
    out: &mut Output,
    loop_object: &Loop,
    pc: u32,
    capture: bool,
) -> Result<u32, Error> {
    let Some(jump_target) = loop_object.recurse_jump_target else {
        return Err(Error::new(
            ErrorKind::InvalidOperation,
            "cannot recurse outside of recursive loop",
        ));
    };
    *next_loop_recursion_jump = Some((pc + 1, capture));
    if capture {
        out.begin_capture();
    }
    Ok(jump_target)
}

#[inline(never)]
#[cold]
fn place_error(error: &mut Error, pc: u32, state: &State) {
    // Work inside a value that ran out of fuel stopped short, and what it
    // answered then may be what failed here: the fuel is the reason.
    if fuel::ran_out() && error.kind() != ErrorKind::OutOfFuel {
        *error = Error::from(ErrorKind::OutOfFuel);
    }
    // only attach line information if the error does not have line info yet.
    if error.line().is_none() {
        if let Some(span) = state.instructions.get_span(pc) {
            error.set_filename_and_span(state.instructions.name(), span);
        } else {
            error.set_filename_and_line(state.instructions.name(), state.instructions.get_line(pc));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Vm;
    use crate::compiler::instructions::{Instruction, Instructions};
    use crate::output::Output;
    use crate::{Environment, ErrorKind, Value};

    /// An `autoescape` block ends only after it began: instructions that end
    /// one alone stop the render with the engine's defect, naming the rule,
    /// at no line, as none was given.
    ///
    /// Technique: state-transition (an end without its beginning). Oracle:
    /// specification.
    #[test]
    fn an_autoescape_block_ended_before_it_began_is_the_engine_s_defect() {
        let environment = Environment::new();
        let mut code = Instructions::new("defect");
        code.add(Instruction::PopAutoEscape);
        let mut text = String::new();
        let mut out = Output::new(&mut text);
        let answer = Vm::new(&environment).eval(&code, Value::from(()), &mut out);
        let error = answer.map(drop).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Defect);
        assert_eq!(error.line(), None);
        assert_eq!(
            error.detail(),
            Some("an autoescape block ends only after it began")
        );
    }
}

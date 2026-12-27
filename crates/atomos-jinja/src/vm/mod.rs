// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `vm` by Armin Ronacher, under the Apache License 2.0
// (ATTRIBUTION.md); changed for atomos: the fuel always counted, never
// optional, and no blocks, macros or other templates.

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
use crate::macros::{ok, some};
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
        let val = some!(f());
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
            let walked = ok!(crate::value::assert_shallow(made, None));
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
    ok!(assert_defined(left));
    ok!(assert_defined(right));
    let (safe_left, safe_right) = (left.is_safe(), right.is_safe());
    let (left, right) = (ok!(state.text_of(left)), ok!(state.text_of(right)));
    let made = if state.auto_escape() == AutoEscape::Html && (safe_left || safe_right) {
        ok!(markup_joined([(&left, safe_left), (&right, safe_right)]))
    } else if left.len() + right.len() > MAX_TEXT {
        return Err(too_long());
    } else {
        Value::from([left, right].concat())
    };
    ok!(state.spend_text(made.text_bytes().map_or(0, <[u8]>::len)));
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
            Context::new(self.env, ok!(Frame::new_checked(root))),
            instructions,
        );
        Self::eval_impl(&mut state, out, Stack::default(), 0).map(|x| (x, state))
    }

    /// The evaluation loop: the instructions run in `state`, from `pc`.
    #[inline]
    #[expect(
        clippy::too_many_lines,
        reason = "the interpreter's dispatch: one arm per instruction in one loop, each reaching the loop's stack and counter without a call"
    )]
    fn eval_impl(
        state: &mut State<'_, 'env>,
        out: &mut Output,
        mut stack: Stack,
        mut pc: u32,
    ) -> Result<Option<Value>, Error> {
        let mut auto_escape_stack = vec![];
        let mut next_loop_recursion_jump = None;
        let mut loaded_filters = [None; MAX_LOCALS];
        let mut loaded_tests = [None; MAX_LOCALS];

        // If we are extending we are holding the instructions of the target parent
        // template here.  This is used to detect multiple extends and the evaluation
        // uses these instructions when it makes it to the end of the instructions.

        macro_rules! recurse_loop {
            ($capture:expr, $loop_object:expr) => {{
                let Some(jump_target) = $loop_object.recurse_jump_target else {
                    bail!(Error::new(
                        ErrorKind::InvalidOperation,
                        "cannot recurse outside of recursive loop",
                    ))
                };
                // the way this works is that we remember the next instruction
                // as loop exit jump target.  Whenever a loop is pushed, it
                // memorizes the value in `next_loop_iteration_jump` to jump
                // to.
                next_loop_recursion_jump = Some((pc + 1, $capture));
                if $capture {
                    out.begin_capture();
                }
                pc = jump_target;
                continue;
            }};
        }

        while let Some(instr) = state.instructions.get(pc) {
            // if we only have two arguments that we pull from the stack, we
            // can assign them to a and b.  This slightly reduces the amount of
            // code bloat generated here.  Same with the error.
            let a;
            let b;
            let mut error;

            macro_rules! func_binop {
                ($method:ident) => {{
                    b = ctx_ok!(stack.pop());
                    a = ctx_ok!(stack.pop());
                    let made = ctx_ok!(ops::$method(&a, &b));
                    ctx_ok!(pay_for(state, &made));
                    stack.push(made);
                }};
            }

            // `==` and `!=`, which refuse an undefined value anywhere they
            // compare one, inside a list or a table too ([`equal`]).
            macro_rules! equality {
                ($equal:literal) => {{
                    b = ctx_ok!(stack.pop());
                    a = ctx_ok!(stack.pop());
                    stack.push(Value::from(ctx_ok!(equal(&a, &b)) == $equal));
                }};
            }

            macro_rules! order_binop {
                ($op:literal) => {{
                    b = ctx_ok!(stack.pop());
                    a = ctx_ok!(stack.pop());
                    ctx_ok!(assert_defined(&a));
                    ctx_ok!(assert_defined(&b));
                    stack.push(Value::from(ctx_ok!(python_order($op, &a, &b))));
                }};
            }

            macro_rules! bail {
                ($error:expr) => {{
                    error = $error;
                    place_error(&mut error, pc, state);
                    return Err(error);
                }};
            }

            macro_rules! ctx_ok {
                ($expr:expr) => {
                    match $expr {
                        Ok(rv) => rv,
                        Err(error) => bail!(error),
                    }
                };
            }

            macro_rules! assert_valid {
                ($expr:expr) => {{
                    let val = $expr;
                    match val.validate() {
                        Ok(val) => val,
                        Err(error) => bail!(error),
                    }
                }};
            }

            // Every instruction is metered.
            ctx_ok!(fuel::track(instr));

            match instr {
                Instruction::Swap => {
                    a = ctx_ok!(stack.pop());
                    b = ctx_ok!(stack.pop());
                    stack.push(a);
                    stack.push(b);
                }
                Instruction::EmitRaw(val) => {
                    ctx_ok!(out.write_str(val).map_err(|_| out.failure()));
                    ctx_ok!(state.spend_text(out.take_unpaid()));
                }
                Instruction::Emit => {
                    let value = ctx_ok!(stack.pop());
                    ctx_ok!(state.print(&value, out));
                    ctx_ok!(state.spend_text(out.take_unpaid()));
                }
                Instruction::StoreLocal(name) => {
                    state.ctx.store(name, ctx_ok!(stack.pop()));
                }
                Instruction::Lookup(name) => {
                    stack.push(assert_valid!(
                        state.lookup(name).unwrap_or(Value::UNDEFINED)
                    ));
                }
                Instruction::GetAttr(name) => {
                    a = ctx_ok!(stack.pop());
                    // This is a common enough operation that it's interesting to consider a fast
                    // path here.  This is slightly faster than the regular attr lookup because we
                    // do not need to pass down the error object for the more common success case.
                    // Only when we cannot look up something, we start to consider the undefined
                    // special case.
                    stack.push(match a.get_attr_fast(name) {
                        Some(value) => assert_valid!(value),
                        None => ctx_ok!(undefined_lookup(a.is_undefined())),
                    });
                }
                Instruction::SetAttr(name) => {
                    b = ctx_ok!(stack.pop());
                    a = ctx_ok!(stack.pop());
                    if let Some(ns) = b.downcast_object_ref::<Namespace>() {
                        let walked = ctx_ok!(crate::value::assert_shallow(&a, b.as_object()));
                        ctx_ok!(fuel::consume_items(walked));
                        ns.set_value(name, a);
                    } else {
                        bail!(Error::new(
                            ErrorKind::InvalidOperation,
                            format!("can only assign to namespaces, not {}", b.kind())
                        ));
                    }
                }
                Instruction::GetItem => {
                    a = ctx_ok!(stack.pop());
                    b = ctx_ok!(stack.pop());
                    stack.push(match b.get_item_opt(&a) {
                        Some(value) => assert_valid!(value),
                        None => ctx_ok!(undefined_lookup(b.is_undefined())),
                    });
                }
                Instruction::Slice => {
                    let step = ctx_ok!(stack.pop());
                    let end = ctx_ok!(stack.pop());
                    b = ctx_ok!(stack.pop());
                    a = ctx_ok!(stack.pop());
                    if a.is_undefined() {
                        bail!(Error::from(ErrorKind::UndefinedError));
                    }
                    let made = ctx_ok!(ops::slice(a, b, end, step));
                    ctx_ok!(pay_for(state, &made));
                    stack.push(made);
                }
                Instruction::LoadConst(value) => {
                    stack.push(value.clone());
                }
                // A literal is held to the bound on a list's items as any
                // list the engine makes.
                Instruction::BuildMap(pair_count) => {
                    if *pair_count > MAX_ITEMS {
                        bail!(too_many());
                    }
                    let mut map = ValueMap::new();
                    ctx_ok!(stack.reverse_top(*pair_count * 2));
                    for _ in 0..*pair_count {
                        let key = ctx_ok!(stack.pop());
                        let value = ctx_ok!(stack.pop());
                        ctx_ok!(crate::value::assert_key(&key));
                        map.insert(key, value);
                    }
                    let made = Value::from_object(map);
                    ctx_ok!(pay_for(state, &made));
                    stack.push(made);
                }
                Instruction::BuildKwargs(pair_count) => {
                    let mut map = ValueMap::new();
                    ctx_ok!(stack.reverse_top(*pair_count * 2));
                    for _ in 0..*pair_count {
                        let key = ctx_ok!(stack.pop());
                        let value = ctx_ok!(stack.pop());
                        map.insert(key, value);
                    }
                    stack.push(Kwargs::wrap(map));
                }
                Instruction::MergeKwargs(count) => {
                    let kwargs_sources = ctx_ok!(stack.take_top(*count));
                    stack.push(ctx_ok!(Self::merge_kwargs(kwargs_sources)));
                }
                Instruction::BuildList(n) => {
                    let count = match n {
                        Some(count) => *count,
                        None => ctx_ok!(stack.pop_count()),
                    };
                    if count > MAX_ITEMS {
                        bail!(too_many());
                    }
                    let made = Value::from_object(ctx_ok!(stack.take_top(count)));
                    ctx_ok!(pay_for(state, &made));
                    stack.push(made);
                }
                Instruction::UnpackList(count) => {
                    ctx_ok!(Self::unpack_list(&mut stack, *count));
                }
                Instruction::UnpackLists(count) => {
                    let lists = ctx_ok!(stack.take_top(*count));
                    let mut len = 0;
                    for list in lists {
                        for item in ctx_ok!(list.try_iter()) {
                            // As many as a list holds: `*text` is a
                            // character each, and text is long.
                            if len == MAX_ITEMS {
                                bail!(Error::new(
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
                Instruction::Add => func_binop!(add),
                Instruction::Sub => func_binop!(sub),
                Instruction::Mul => func_binop!(mul),
                Instruction::Div => func_binop!(div),
                Instruction::IntDiv => func_binop!(int_div),
                Instruction::Rem => func_binop!(rem),
                Instruction::Pow => func_binop!(pow),
                Instruction::Eq => equality!(true),
                Instruction::Ne => equality!(false),
                Instruction::Gt => order_binop!(">"),
                Instruction::Gte => order_binop!(">="),
                Instruction::Lt => order_binop!("<"),
                Instruction::Lte => order_binop!("<="),
                Instruction::Not => {
                    a = ctx_ok!(stack.pop());
                    stack.push(Value::from(!ctx_ok!(is_true(&a))));
                }
                Instruction::StringConcat => {
                    a = ctx_ok!(stack.pop());
                    b = ctx_ok!(stack.pop());
                    stack.push(ctx_ok!(concat(state, &b, &a)));
                }
                Instruction::In => {
                    a = ctx_ok!(stack.pop());
                    b = ctx_ok!(stack.pop());
                    // Either side undefined is refused, whether or not an
                    // item is compared -- stricter than Jinja2, whose
                    // `x in []` is false (`refused-strictly`): a name
                    // mistyped is said whatever the list holds.
                    ctx_ok!(crate::undefined::assert_defined(&a));
                    ctx_ok!(crate::undefined::assert_defined(&b));
                    stack.push(ctx_ok!(ops::contains(&a, &b)));
                }
                Instruction::CompareAndPreserve(op) => {
                    b = ctx_ok!(stack.pop());
                    a = ctx_ok!(stack.pop());
                    let result = match op {
                        CompareOp::Eq => ctx_ok!(equal(&a, &b)),
                        CompareOp::Ne => !ctx_ok!(equal(&a, &b)),
                        CompareOp::Lt => {
                            ctx_ok!(assert_defined(&a));
                            ctx_ok!(assert_defined(&b));
                            ctx_ok!(python_order("<", &a, &b))
                        }
                        CompareOp::Lte => {
                            ctx_ok!(assert_defined(&a));
                            ctx_ok!(assert_defined(&b));
                            ctx_ok!(python_order("<=", &a, &b))
                        }
                        CompareOp::Gt => {
                            ctx_ok!(assert_defined(&a));
                            ctx_ok!(assert_defined(&b));
                            ctx_ok!(python_order(">", &a, &b))
                        }
                        CompareOp::Gte => {
                            ctx_ok!(assert_defined(&a));
                            ctx_ok!(assert_defined(&b));
                            ctx_ok!(python_order(">=", &a, &b))
                        }
                        CompareOp::In | CompareOp::NotIn => {
                            ctx_ok!(assert_defined(&b));
                            ctx_ok!(assert_defined(&a));
                            let contains = ctx_ok!(ops::contains(&b, &a)).is_true();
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
                    a = ctx_ok!(stack.pop());
                    ctx_ok!(assert_defined(&a));
                    stack.push(ctx_ok!(ops::neg(&a)));
                }
                Instruction::Pos => {
                    a = ctx_ok!(stack.pop());
                    ctx_ok!(assert_defined(&a));
                    stack.push(ctx_ok!(ops::pos(&a)));
                }
                Instruction::PushScope => {
                    ctx_ok!(state.ctx.push_frame(Frame::default()));
                }
                Instruction::PopFrame => {
                    ctx_ok!(state.ctx.pop_frame());
                }
                Instruction::PopLoopFrame => {
                    let mut l = ctx_ok!(state.ctx.pop_loop_frame());
                    if let Some((target, end_capture)) = l.current_recursion_jump.take() {
                        pc = target;
                        if end_capture {
                            stack.push(ctx_ok!(out.end_capture(state.auto_escape.get())));
                        }
                        continue;
                    }
                }
                Instruction::PushLoop(flags) => {
                    a = ctx_ok!(stack.pop());
                    ctx_ok!(Self::push_loop(
                        state,
                        &a,
                        *flags,
                        pc,
                        next_loop_recursion_jump.take()
                    ));
                }
                Instruction::Iterate(jump_target) => {
                    if let Some(item) = state.ctx.next_loop_item() {
                        stack.push(assert_valid!(item));
                    } else {
                        pc = *jump_target;
                        continue;
                    }
                }
                Instruction::PushDidNotIterate => {
                    let current = ctx_ok!(state.ctx.innermost_loop());
                    stack.push(Value::from(current.did_not_iterate()));
                }
                Instruction::Jump(jump_target) => {
                    pc = *jump_target;
                    continue;
                }
                Instruction::JumpIfFalse(jump_target) => {
                    a = ctx_ok!(stack.pop());
                    if !ctx_ok!(is_true(&a)) {
                        pc = *jump_target;
                        continue;
                    }
                }
                Instruction::JumpIfFalseOrPop(jump_target) => {
                    if !ctx_ok!(is_true(ctx_ok!(stack.peek()))) {
                        pc = *jump_target;
                        continue;
                    }
                    ctx_ok!(stack.pop());
                }
                Instruction::JumpIfTrueOrPop(jump_target) => {
                    if ctx_ok!(is_true(ctx_ok!(stack.peek()))) {
                        pc = *jump_target;
                        continue;
                    }
                    ctx_ok!(stack.pop());
                }
                Instruction::PushAutoEscape => {
                    a = ctx_ok!(stack.pop());
                    auto_escape_stack.push(state.auto_escape.get());
                    // Jinja2's: escaped where the value is true, which any
                    // text is, `'none'` too.
                    state.auto_escape.set(if ctx_ok!(is_true(&a)) {
                        AutoEscape::Html
                    } else {
                        AutoEscape::None
                    });
                }
                Instruction::PopAutoEscape => {
                    let outer = ctx_ok!(
                        auto_escape_stack
                            .pop()
                            .ok_or_else(|| defect("an autoescape block ends only after it began"))
                    );
                    state.auto_escape.set(outer);
                }
                Instruction::BeginCapture => {
                    out.begin_capture();
                }
                Instruction::EndCapture => {
                    stack.push(ctx_ok!(out.end_capture(state.auto_escape.get())));
                }
                Instruction::ApplyFilter(name, arg_count, local_id) => {
                    let normalised_name = normalise_filter_test_name(name);
                    let filter = ctx_ok!(
                        get_or_lookup_local(&mut loaded_filters, *local_id, || {
                            state.env().get_filter(normalised_name.as_ref())
                        })
                        .ok_or_else(|| {
                            Error::new(
                                ErrorKind::UnknownFilter,
                                format!("filter {} is unknown", normalised_name.as_ref()),
                            )
                        })
                    );
                    let args = ctx_ok!(stack.get_call_args(*arg_count));
                    let arg_count = args.len();
                    a = ctx_ok!(filter.call(state, args));
                    ctx_ok!(pay_for(state, &a));
                    ctx_ok!(stack.drop_top(arg_count));
                    stack.push(a);
                }
                Instruction::PerformTest(name, arg_count, local_id) => {
                    let normalised_name = normalise_filter_test_name(name);
                    let test = ctx_ok!(
                        get_or_lookup_local(&mut loaded_tests, *local_id, || {
                            state.env().get_test(normalised_name.as_ref())
                        })
                        .ok_or_else(|| {
                            Error::new(
                                ErrorKind::UnknownTest,
                                format!("test {} is unknown", normalised_name.as_ref()),
                            )
                        })
                    );
                    let args = ctx_ok!(stack.get_call_args(*arg_count));
                    let arg_count = args.len();
                    a = ctx_ok!(test.call(state, args));
                    ctx_ok!(stack.drop_top(arg_count));
                    stack.push(Value::from(a.is_true()));
                }
                Instruction::CallFunction(name, arg_count) => {
                    let args = ctx_ok!(stack.get_call_args(*arg_count));
                    let rv = if let Some(func) = state.lookup(name) {
                        // calling loops is a special operation that starts the recursion process.
                        // this bypasses the actual `call` implementation which would just fail
                        // with an error.
                        if let Some(loop_object) = func.downcast_object_ref::<Loop>() {
                            if args.len() != 1 {
                                bail!(Error::new(
                                    ErrorKind::InvalidOperation,
                                    "loop() takes one argument"
                                ));
                            }
                            recurse_loop!(true, loop_object);
                        }
                        let made = ctx_ok!(func.call(state, args));
                        ctx_ok!(pay_for(state, &made));
                        made
                    } else {
                        bail!(Error::new(
                            ErrorKind::UnknownFunction,
                            format!("{name} is unknown"),
                        ));
                    };
                    let arg_count = args.len();
                    ctx_ok!(stack.drop_top(arg_count));
                    stack.push(rv);
                }
                Instruction::CallMethod(name, arg_count) => {
                    let args = ctx_ok!(stack.get_call_args(*arg_count));
                    let arg_count = args.len();
                    a = ctx_ok!(args[0].call_method(state, name, &args[1..]));
                    ctx_ok!(stack.drop_top(arg_count));
                    stack.push(a);
                }
                Instruction::CallObject(arg_count) => {
                    let args = ctx_ok!(stack.get_call_args(*arg_count));
                    let arg_count = args.len();
                    a = ctx_ok!(args[0].call(state, &args[1..]));
                    ctx_ok!(stack.drop_top(arg_count));
                    stack.push(a);
                }
                Instruction::DupTop => {
                    let top = ctx_ok!(stack.peek()).clone();
                    stack.push(top);
                }
                Instruction::DiscardTop => {
                    ctx_ok!(stack.pop());
                }
                Instruction::FastRecurse => {
                    if let Some(l) = state.ctx.current_loop() {
                        recurse_loop!(false, &l.object)
                    }
                    bail!(Error::new(ErrorKind::UnknownFunction, "loop is unknown"))
                }
            }
            pc += 1;
        }

        // The last instruction's work may have spent the last of the fuel
        // inside a value and stopped short there.
        if fuel::ran_out() {
            let mut error = Error::from(ErrorKind::OutOfFuel);
            place_error(&mut error, pc.saturating_sub(1), state);
            return Err(error);
        }
        Ok(stack.try_pop())
    }

    fn merge_kwargs(values: Vec<Value>) -> Result<Value, Error> {
        let mut rv = ValueMap::new();
        for value in values {
            ok!(crate::undefined::assert_defined(&value));
            let iter = ok!(value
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
                }));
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
        let iter = ok!(assert_defined(iterable)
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
            }));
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
            let items = ok!(crate::bounds::collect_bounded(iter));
            let len = items.len();
            (ok!(Value::from(items).turns()), len)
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
        let top = ok!(stack.pop());
        let iter = ok!(top.try_iter().map_err(|_| Error::new(
            ErrorKind::CannotUnpack,
            format!("cannot unpack {}", top.kind())
        )));

        let mut n = 0;
        for item in iter.take(count.saturating_add(1)) {
            stack.push(item);
            n += 1;
        }

        if n == count {
            stack.reverse_top(n)
        } else {
            ok!(stack.drop_top(n));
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

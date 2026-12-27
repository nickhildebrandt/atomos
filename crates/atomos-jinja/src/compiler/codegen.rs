// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `compiler::codegen` by Armin Ronacher, under the
// Apache License 2.0 (ATTRIBUTION.md); changed for atomos: no blocks, macros or
// other templates to lower.

//! The code generator: a syntax tree to the flat list of instructions the
//! machine in `vm` runs.
//!
//! Every construct is lowered here -- loops with their jump targets, `if` and
//! the short circuits of `and` and `or`, the blocks that capture what they
//! write -- and the first filters and tests a template names are given a slot,
//! so that the machine finds them again without a lookup by name.

use std::collections::BTreeMap;

use crate::compiler::ast;
use crate::compiler::instructions::{
    CompareOp, Instruction, Instructions, LOOP_FLAG_ADJACENT, LOOP_FLAG_RECURSIVE,
    LOOP_FLAG_WITH_LOOP_VAR, LocalId, MAX_LOCALS,
};
use crate::compiler::tokens::Span;
use crate::value::{Kwargs, Value, ValueMap};

/// For the first `MAX_LOCALS` filters/tests, an ID is returned for faster lookups from the stack.
fn get_local_id<'source>(ids: &mut BTreeMap<&'source str, LocalId>, name: &'source str) -> LocalId {
    if let Some(id) = ids.get(name) {
        return *id;
    }
    // Past MAX_LOCALS -- which a LocalId holds -- a name is looked up each time.
    match LocalId::try_from(ids.len()) {
        Ok(next_id) if ids.len() < MAX_LOCALS => {
            ids.insert(name, next_id);
            next_id
        }
        _ => !0,
    }
}

fn compare_op(op: ast::CompareOpKind) -> CompareOp {
    match op {
        ast::CompareOpKind::Eq => CompareOp::Eq,
        ast::CompareOpKind::Ne => CompareOp::Ne,
        ast::CompareOpKind::Lt => CompareOp::Lt,
        ast::CompareOpKind::Lte => CompareOp::Lte,
        ast::CompareOpKind::Gt => CompareOp::Gt,
        ast::CompareOpKind::Gte => CompareOp::Gte,
        ast::CompareOpKind::In => CompareOp::In,
        ast::CompareOpKind::NotIn => CompareOp::NotIn,
    }
}

/// The instructions that jump, as the generator emits them before it knows
/// where to.
#[derive(Clone, Copy)]
enum Jump {
    Iterate,
    Always,
    IfFalse,
    IfFalseOrPop,
    IfTrueOrPop,
}

impl Jump {
    /// The instruction that makes this jump to `target`.
    fn to(self, target: u32) -> Instruction<'static> {
        match self {
            Jump::Iterate => Instruction::Iterate(target),
            Jump::Always => Instruction::Jump(target),
            Jump::IfFalse => Instruction::JumpIfFalse(target),
            Jump::IfFalseOrPop => Instruction::JumpIfFalseOrPop(target),
            Jump::IfTrueOrPop => Instruction::JumpIfTrueOrPop(target),
        }
    }
}

/// A jump the generator emitted before it knew its target, which
/// [`CodeGenerator::patch_jump`] points there, once: made only where the jump
/// is added, so a jump patched is always one, and where it was added.
#[must_use = "a jump emitted before its target is known is patched to it"]
struct PendingJump {
    index: u32,
    jump: Jump,
}

/// Provides a convenient interface to creating instructions for the VM.
pub(crate) struct CodeGenerator<'source> {
    instructions: Instructions<'source>,
    current_line: u32,
    span_stack: Vec<Span>,
    filter_local_ids: BTreeMap<&'source str, LocalId>,
    test_local_ids: BTreeMap<&'source str, LocalId>,
    raw_template_bytes: usize,
}

impl<'source> CodeGenerator<'source> {
    /// Creates a new code generator.
    pub(crate) fn new(file: &'source str) -> CodeGenerator<'source> {
        CodeGenerator {
            instructions: Instructions::new(file),
            current_line: 0,
            span_stack: Vec::with_capacity(8),
            filter_local_ids: BTreeMap::new(),
            test_local_ids: BTreeMap::new(),
            raw_template_bytes: 0,
        }
    }

    /// Sets the current location's line.
    pub(crate) fn set_line(&mut self, lineno: u32) {
        self.current_line = lineno;
    }

    /// Sets line from span.
    pub(crate) fn set_line_from_span(&mut self, span: Span) {
        self.set_line(span.start_line);
    }

    /// Pushes a span to the stack
    pub(crate) fn push_span(&mut self, span: Span) {
        self.span_stack.push(span);
        self.set_line_from_span(span);
    }

    /// Pops a span from the stack.
    pub(crate) fn pop_span(&mut self) {
        self.span_stack.pop();
    }

    /// Add a simple instruction with the current location.
    pub(crate) fn add(&mut self, instr: Instruction<'source>) -> u32 {
        if let Some(span) = self.span_stack.last()
            && span.start_line == self.current_line
        {
            return self.instructions.add_with_span(instr, *span);
        }
        self.instructions.add_with_line(instr, self.current_line)
    }

    /// Add a simple instruction with other location.
    pub(crate) fn add_with_span(&mut self, instr: Instruction<'source>, span: Span) -> u32 {
        self.instructions.add_with_span(instr, span)
    }

    /// Returns the next instruction index.
    pub(crate) fn next_instruction(&self) -> u32 {
        self.instructions.next_index()
    }

    /// Adds `jump`, its target not known yet.
    fn add_jump(&mut self, jump: Jump) -> PendingJump {
        PendingJump {
            index: self.add(jump.to(!0)),
            jump,
        }
    }

    /// Starts a for loop: the jump that ends it, which
    /// [`end_for_loop`](Self::end_for_loop) points past it.
    fn start_for_loop(
        &mut self,
        with_loop_var: bool,
        adjacent: bool,
        recursive: bool,
    ) -> PendingJump {
        let mut flags = 0;
        if with_loop_var {
            flags |= LOOP_FLAG_WITH_LOOP_VAR;
        }
        if adjacent {
            flags |= LOOP_FLAG_ADJACENT;
        }
        if recursive {
            flags |= LOOP_FLAG_RECURSIVE;
        }
        self.add(Instruction::PushLoop(flags));
        self.add_jump(Jump::Iterate)
    }

    /// Ends the for loop whose jump out `iterate` is.
    fn end_for_loop(&mut self, iterate: PendingJump, push_did_not_iterate: bool) {
        self.add(Instruction::Jump(iterate.index));
        let loop_end = self.next_instruction();
        if push_did_not_iterate {
            self.add(Instruction::PushDidNotIterate);
        }
        self.add(Instruction::PopLoopFrame);
        self.patch_jump(iterate, loop_end);
    }

    /// Points `pending` to `target`.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "a pending jump is patched once: taking it ends it"
    )]
    fn patch_jump(&mut self, pending: PendingJump, target: u32) {
        self.instructions
            .replace(pending.index, pending.jump.to(target));
    }

    /// Begins a branch taken where the value on the stack is true: the jump
    /// past it, which [`start_else`](Self::start_else) or
    /// [`end_if`](Self::end_if) points.
    fn start_if(&mut self) -> PendingJump {
        self.add_jump(Jump::IfFalse)
    }

    /// Ends the branch whose `condition` jumps past it with a jump to the
    /// end, and begins what follows it: the jump to the end.
    fn start_else(&mut self, condition: PendingJump) -> PendingJump {
        let exit = self.add_jump(Jump::Always);
        let next = self.next_instruction();
        self.patch_jump(condition, next);
        exit
    }

    /// Points `open`, a branch's jump past it or out of it, here.
    fn end_if(&mut self, open: PendingJump) {
        let end = self.next_instruction();
        self.patch_jump(open, end);
    }

    /// Compiles a statement.
    pub(crate) fn compile_stmt(&mut self, stmt: &ast::Stmt<'source>) {
        match stmt {
            ast::Stmt::Template(t) => {
                self.set_line_from_span(t.span());
                self.compile_body(&t.children);
            }
            ast::Stmt::EmitExpr(expr) => {
                self.compile_emit_expr(expr);
            }
            ast::Stmt::EmitRaw(raw) => {
                self.set_line_from_span(raw.span());
                self.compile_raw(raw.raw);
                self.raw_template_bytes += raw.raw.len();
            }
            ast::Stmt::ForLoop(for_loop) => {
                self.compile_for_loop(for_loop);
            }
            ast::Stmt::IfCond(if_cond) => {
                self.compile_if_stmt(if_cond);
            }
            ast::Stmt::WithBlock(with_block) => {
                self.set_line_from_span(with_block.span());
                // Every value is worked out where the block is, before any
                // of its names is set, as Jinja2 has it: `{% with a = 1, b = a
                // %}` is the `a` outside. Then set in order, the last of a
                // name winning.
                for (_, expr) in &with_block.assignments {
                    self.compile_expr(expr);
                }
                self.add(Instruction::BuildList(Some(with_block.assignments.len())));
                self.add(Instruction::PushScope);
                self.add(Instruction::UnpackList(with_block.assignments.len()));
                for (target, _) in &with_block.assignments {
                    self.compile_assignment(target);
                }
                self.compile_body(&with_block.body);
                self.add(Instruction::PopFrame);
            }
            ast::Stmt::Set(set) => {
                self.set_line_from_span(set.span());
                self.compile_expr(&set.expr);
                self.compile_assignment(&set.target);
            }
            // The body of a `set` block, a `filter` block and an `autoescape`
            // block is a scope of its own, as Jinja2 makes it: a name it sets
            // is set in a frame that ends with the block -- a name outside is
            // read, never set again from inside; a namespace's attribute is
            // set in the namespace, wherever that was made -- and a block's
            // filter is applied within it, so that its arguments read what
            // the body set. What the body writes goes where the block's own
            // text goes.
            ast::Stmt::SetBlock(set_block) => {
                self.set_line_from_span(set_block.span());
                self.add(Instruction::BeginCapture);
                self.add(Instruction::PushScope);
                self.compile_body(&set_block.body);
                self.add(Instruction::EndCapture);
                if let Some(ref filter) = set_block.filter {
                    self.compile_expr(filter);
                }
                self.add(Instruction::PopFrame);
                self.compile_assignment(&set_block.target);
            }
            ast::Stmt::AutoEscape(auto_escape) => {
                self.set_line_from_span(auto_escape.span());
                self.compile_expr(&auto_escape.enabled);
                self.add(Instruction::PushAutoEscape);
                self.add(Instruction::PushScope);
                self.compile_body(&auto_escape.body);
                self.add(Instruction::PopFrame);
                self.add(Instruction::PopAutoEscape);
            }
            ast::Stmt::FilterBlock(filter_block) => {
                self.set_line_from_span(filter_block.span());
                self.add(Instruction::BeginCapture);
                self.add(Instruction::PushScope);
                self.compile_body(&filter_block.body);
                self.add(Instruction::EndCapture);
                self.compile_expr(&filter_block.filter);
                self.add(Instruction::PopFrame);
                self.add(Instruction::Emit);
            }
            ast::Stmt::Do(do_tag) => {
                self.compile_do(do_tag);
            }
        }
    }

    /// The statements of a block's body, in turn.
    fn compile_body(&mut self, body: &[ast::Stmt<'source>]) {
        for node in body {
            self.compile_stmt(node);
        }
    }

    fn compile_do(&mut self, do_tag: &ast::Spanned<ast::Do<'source>>) {
        self.set_line_from_span(do_tag.span());
        self.compile_expr(&do_tag.expr);
        self.add(Instruction::DiscardTop);
    }

    /// An `if` statement, its branches in turn: each test jumps past its
    /// body to the next where it is false, and each body jumps to the end --
    /// as many open branches as there are `elif`s, kept in a list rather than
    /// in calls nested once an `elif`.
    fn compile_if_stmt(&mut self, if_cond: &ast::Spanned<ast::IfCond<'source>>) {
        self.set_line_from_span(if_cond.span());
        let mut exits = Vec::with_capacity(if_cond.branches.len());
        let mut condition = None;
        for (test, body) in &if_cond.branches {
            if let Some(previous) = condition {
                exits.push(self.start_else(previous));
            }
            self.push_span(test.span());
            self.compile_expr(test);
            condition = Some(self.start_if());
            self.pop_span();
            self.compile_body(body);
        }
        if !if_cond.else_body.is_empty() {
            condition = condition.map(|open| self.start_else(open));
            self.compile_body(&if_cond.else_body);
        }
        for open in exits.into_iter().chain(condition) {
            self.end_if(open);
        }
    }

    fn compile_emit_expr(&mut self, expr: &ast::Spanned<ast::EmitExpr<'source>>) {
        if let ast::Expr::Call(call) = &expr.expr {
            self.set_line_from_span(expr.expr.span());
            match call.identify_call() {
                ast::CallType::Function(name) if name == "loop" && call.args.len() == 1 => {
                    self.compile_call_args(std::slice::from_ref(&call.args[0]), 0);
                    self.add_with_span(Instruction::FastRecurse, call.span());
                    return;
                }
                _ => {}
            }
        }
        self.push_span(expr.expr.span());
        self.compile_expr(&expr.expr);
        self.add(Instruction::Emit);
        self.pop_span();
    }

    fn compile_for_loop(&mut self, for_loop: &ast::Spanned<ast::ForLoop<'source>>) {
        self.set_line_from_span(for_loop.span());

        // filter expressions work like a nested for loop without
        // the special loop variable. in one loop, the condition is checked and
        // passing items accumulated into a list. in the second, that list is
        // iterated over normally
        let iterate = if let Some(ref filter_expr) = for_loop.filter_expr {
            self.add(Instruction::LoadConst(Value::from(0usize)));
            self.push_span(filter_expr.span());
            self.compile_expr(&for_loop.iter);
            let iterate = self.start_for_loop(false, false, false);
            self.add(Instruction::DupTop);
            self.compile_assignment(&for_loop.target);
            self.compile_expr(filter_expr);
            let condition = self.start_if();
            self.add(Instruction::Swap);
            self.add(Instruction::LoadConst(Value::from(1usize)));
            self.add(Instruction::Add);
            let exit = self.start_else(condition);
            self.add(Instruction::DiscardTop);
            self.end_if(exit);
            self.pop_span();
            self.end_for_loop(iterate, false);
            self.add(Instruction::BuildList(None));
            self.start_for_loop(
                for_loop.uses_loop,
                for_loop.uses_adjacent,
                for_loop.recursive,
            )
        } else {
            self.push_span(for_loop.iter.span());
            self.compile_expr(&for_loop.iter);
            let iterate = self.start_for_loop(
                for_loop.uses_loop,
                for_loop.uses_adjacent,
                for_loop.recursive,
            );
            self.pop_span();
            iterate
        };

        self.compile_assignment(&for_loop.target);
        self.compile_body(&for_loop.body);
        self.end_for_loop(iterate, !for_loop.else_body.is_empty());
        // The `else` body is a scope of its own too, as Jinja2's: a name it
        // sets ends with it.
        if !for_loop.else_body.is_empty() {
            let condition = self.start_if();
            self.add(Instruction::PushScope);
            self.compile_body(&for_loop.else_body);
            self.add(Instruction::PopFrame);
            self.end_if(condition);
        }
    }

    /// Compiles an assignment: the value on the stack set to `target`.
    pub(crate) fn compile_assignment(&mut self, target: &ast::Target<'source>) {
        match target {
            ast::Target::One(ast::Settable::Name(var)) => {
                self.add(Instruction::StoreLocal(var.id));
            }
            ast::Target::One(ast::Settable::Attribute(attr)) => {
                self.push_span(attr.span());
                self.compile_expr(&attr.expr);
                self.add(Instruction::SetAttr(attr.name));
            }
            ast::Target::Unpacked(targets) => {
                self.push_span(targets.span());
                self.add(Instruction::UnpackList(targets.len()));
                for target in targets.iter() {
                    self.compile_assignment(target);
                }
                self.pop_span();
            }
        }
    }

    /// Compiles an expression.
    pub(crate) fn compile_expr(&mut self, expr: &ast::Expr<'source>) {
        // What is made of constants alone the parser folded already
        // (`ast::Folder`), and is loaded as the constant it is.
        match expr {
            ast::Expr::Var(v) => {
                self.set_line_from_span(v.span());
                self.add(Instruction::Lookup(v.id));
            }
            ast::Expr::Const(c) => {
                self.set_line_from_span(c.span());
                self.add(Instruction::LoadConst(c.value.clone()));
            }
            ast::Expr::Slice(s) => {
                self.push_span(s.span());
                self.compile_expr(&s.expr);
                self.compile_or_none(s.start.as_ref());
                self.compile_or_none(s.end.as_ref());
                self.compile_or_none(s.step.as_ref());
                self.add(Instruction::Slice);
                self.pop_span();
            }
            ast::Expr::UnaryOp(c) => self.compile_unary_op(c),
            ast::Expr::BinOp(c) => {
                self.compile_bin_op(c);
            }
            ast::Expr::Compare(c) => {
                self.compile_compare(c);
            }
            ast::Expr::IfElse(i) => self.compile_if_else(i),
            ast::Expr::Filter(f) => {
                self.push_span(f.span());
                if let Some(ref expr) = f.expr {
                    self.compile_expr(expr);
                }
                let arg_count = self.compile_call_args(&f.args, 1);
                let local_id = get_local_id(&mut self.filter_local_ids, f.name);
                self.add(Instruction::ApplyFilter(f.name, arg_count, local_id));
                self.pop_span();
            }
            ast::Expr::Test(f) => {
                self.push_span(f.span());
                self.compile_expr(&f.expr);
                let arg_count = self.compile_call_args(&f.args, 1);
                let local_id = get_local_id(&mut self.test_local_ids, f.name);
                self.add(Instruction::PerformTest(f.name, arg_count, local_id));
                self.pop_span();
            }
            ast::Expr::GetAttr(g) => {
                self.push_span(g.span());
                self.compile_expr(&g.expr);
                self.add(Instruction::GetAttr(g.name));
                self.pop_span();
            }
            ast::Expr::GetItem(g) => {
                self.push_span(g.span());
                self.compile_expr(&g.expr);
                self.compile_expr(&g.subscript_expr);
                self.add(Instruction::GetItem);
                self.pop_span();
            }
            ast::Expr::Call(c) => {
                self.compile_call(c);
            }
            ast::Expr::List(l) => {
                self.set_line_from_span(l.span());
                for item in &l.items {
                    self.compile_expr(item);
                }
                self.add(Instruction::BuildList(Some(l.items.len())));
            }
            ast::Expr::Map(m) => {
                self.set_line_from_span(m.span());
                let mut pairs = 0;
                for (key, value) in m.keys.iter().zip(&m.values) {
                    self.compile_expr(key);
                    self.compile_expr(value);
                    pairs += 1;
                }
                self.add(Instruction::BuildMap(pairs));
            }
        }
    }

    /// Text written out as it stands -- but each line break as `\n`, as
    /// Jinja2 writes `\r\n` and a lone `\r`: the text between them, and a
    /// `\n` for each.
    fn compile_raw(&mut self, raw: &'source str) {
        if !raw.contains('\r') {
            self.add(Instruction::EmitRaw(raw));
            return;
        }
        let mut rest = raw;
        while let Some(at) = rest.find('\r') {
            if at > 0 {
                self.add(Instruction::EmitRaw(&rest[..at]));
            }
            self.add(Instruction::EmitRaw("\n"));
            let skip = if rest[at..].starts_with("\r\n") { 2 } else { 1 };
            rest = &rest[at + skip..];
        }
        if !rest.is_empty() {
            self.add(Instruction::EmitRaw(rest));
        }
    }

    /// An expression, or none where there is none: a slice's missing bound.
    fn compile_or_none(&mut self, expr: Option<&ast::Expr<'source>>) {
        match expr {
            Some(expr) => self.compile_expr(expr),
            None => {
                self.add(Instruction::LoadConst(Value::from(())));
            }
        }
    }

    fn compile_unary_op(&mut self, c: &ast::Spanned<ast::UnaryOp<'source>>) {
        self.set_line_from_span(c.span());
        match c.op {
            ast::UnaryOpKind::Not => {
                self.compile_expr(&c.expr);
                self.add(Instruction::Not);
            }
            // A negation that folds was folded with the expression it is in;
            // this one fails, and fails where the render reaches it.
            ast::UnaryOpKind::Neg => {
                self.compile_expr(&c.expr);
                self.add_with_span(Instruction::Neg, c.span());
            }
            ast::UnaryOpKind::Pos => {
                self.compile_expr(&c.expr);
                self.add_with_span(Instruction::Pos, c.span());
            }
        }
    }

    fn compile_if_else(&mut self, i: &ast::Spanned<ast::IfElse<'source>>) {
        self.set_line_from_span(i.span());
        self.compile_expr(&i.test);
        let condition = self.start_if();
        self.compile_expr(&i.then);
        let exit = self.start_else(condition);
        if let Some(ref otherwise) = i.otherwise {
            self.compile_expr(otherwise);
        } else {
            // A missing `else` is an undefined that prints as nothing even
            // where an undefined name is refused, as in Jinja2.
            self.add(Instruction::LoadConst(Value::SILENT_UNDEFINED));
        }
        self.end_if(exit);
    }

    fn compile_call(&mut self, c: &ast::Spanned<ast::Call<'source>>) {
        self.push_span(c.span());
        match c.identify_call() {
            ast::CallType::Function(name) => {
                let arg_count = self.compile_call_args(&c.args, 0);
                self.add(Instruction::CallFunction(name, arg_count));
            }
            ast::CallType::Method(expr, name) => {
                self.compile_expr(expr);
                let arg_count = self.compile_call_args(&c.args, 1);
                self.add(Instruction::CallMethod(name, arg_count));
            }
            ast::CallType::Object(expr) => {
                self.compile_expr(expr);
                let arg_count = self.compile_call_args(&c.args, 1);
                self.add(Instruction::CallObject(arg_count));
            }
        }
        self.pop_span();
    }

    /// A call's arguments, pushed after the `extra_args` its caller pushed --
    /// the value a filter is applied to, what a method is called on -- in
    /// Python's order, which the parser holds a call to: positional
    /// arguments, one `*args`, keyword arguments, one `**kwargs`. How many
    /// there are, or `None` where a `*args` decides, which the VM counts.
    fn compile_call_args(
        &mut self,
        args: &[ast::CallArg<'source>],
        extra_args: usize,
    ) -> Option<u16> {
        let mut count = extra_args;
        let mut splat = None;
        for arg in args {
            match arg {
                ast::CallArg::Pos(expr) => {
                    self.compile_expr(expr);
                    count += 1;
                }
                ast::CallArg::PosSplat(expr) => splat = Some(expr),
                ast::CallArg::Kwarg(..) | ast::CallArg::KwargSplat(_) => {}
            }
        }
        let has_kwargs = args
            .iter()
            .any(|arg| matches!(arg, ast::CallArg::Kwarg(..) | ast::CallArg::KwargSplat(_)));
        let Some(splat) = splat else {
            if has_kwargs {
                self.compile_kwargs(args);
                count += 1;
            }
            // The parser's limit keeps a call well inside what an
            // instruction counts.
            return u16::try_from(count).ok();
        };
        // The arguments before it as a list, the splatted list, and the
        // keyword arguments as a list of one: unpacked into one run.
        self.add(Instruction::BuildList(Some(count)));
        self.compile_expr(splat);
        let mut lists = 2;
        if has_kwargs {
            self.compile_kwargs(args);
            self.add(Instruction::BuildList(Some(1)));
            lists += 1;
        }
        self.add(Instruction::UnpackLists(lists));
        None
    }

    /// The keyword arguments, as the one value a call takes them in: made
    /// once here where all of them are constants, and otherwise worked out
    /// at the call, merged with what `**kwargs` holds.
    fn compile_kwargs(&mut self, args: &[ast::CallArg<'source>]) {
        let mut constant = ValueMap::new();
        let all_constant = args.iter().all(|arg| match arg {
            ast::CallArg::Kwarg(key, ast::Expr::Const(c)) => {
                constant.insert(Value::from(*key), c.value.clone());
                true
            }
            ast::CallArg::Pos(_) | ast::CallArg::PosSplat(_) => true,
            ast::CallArg::Kwarg(..) | ast::CallArg::KwargSplat(_) => false,
        });
        if all_constant {
            self.add(Instruction::LoadConst(Kwargs::wrap(constant)));
            return;
        }
        let mut count = 0;
        let mut splat = None;
        for arg in args {
            match arg {
                ast::CallArg::Kwarg(key, value) => {
                    self.add(Instruction::LoadConst(Value::from(*key)));
                    self.compile_expr(value);
                    count += 1;
                }
                ast::CallArg::KwargSplat(expr) => splat = Some(expr),
                ast::CallArg::Pos(_) | ast::CallArg::PosSplat(_) => {}
            }
        }
        self.add(Instruction::BuildKwargs(count));
        if let Some(splat) = splat {
            self.compile_expr(splat);
            self.add(Instruction::MergeKwargs(2));
        }
    }

    fn compile_compare(&mut self, c: &ast::Spanned<ast::Compare<'source>>) {
        self.push_span(c.span());
        self.compile_expr(&c.expr);
        // A chain: the parser makes a comparison of one operator a binary
        // operation. Each link but the last keeps its right operand for the
        // next and jumps out where it is false, past the last, to drop it.
        let mut cleanup_jumps = Vec::with_capacity(c.ops.len());
        for (index, op) in c.ops.iter().enumerate() {
            self.compile_expr(&op.expr);
            if index + 1 == c.ops.len() {
                self.emit_compare(op.op);
            } else {
                self.add(Instruction::CompareAndPreserve(compare_op(op.op)));
                cleanup_jumps.push(self.add_jump(Jump::IfFalseOrPop));
            }
        }
        let jump_end = self.add_jump(Jump::Always);
        let cleanup_start = self.next_instruction();
        self.add(Instruction::Swap);
        self.add(Instruction::DiscardTop);
        let end = self.next_instruction();
        for pending in cleanup_jumps {
            self.patch_jump(pending, cleanup_start);
        }
        self.patch_jump(jump_end, end);
        self.pop_span();
    }

    fn emit_compare(&mut self, op: ast::CompareOpKind) {
        self.add(match op {
            ast::CompareOpKind::Eq => Instruction::Eq,
            ast::CompareOpKind::Ne => Instruction::Ne,
            ast::CompareOpKind::Lt => Instruction::Lt,
            ast::CompareOpKind::Lte => Instruction::Lte,
            ast::CompareOpKind::Gt => Instruction::Gt,
            ast::CompareOpKind::Gte => Instruction::Gte,
            ast::CompareOpKind::In | ast::CompareOpKind::NotIn => Instruction::In,
        });
        if matches!(op, ast::CompareOpKind::NotIn) {
            self.add(Instruction::Not);
        }
    }

    fn compile_bin_op(&mut self, c: &ast::Spanned<ast::BinOp<'source>>) {
        self.push_span(c.span());
        let instr = match c.op {
            ast::BinOpKind::Eq => Instruction::Eq,
            ast::BinOpKind::Ne => Instruction::Ne,
            ast::BinOpKind::Lt => Instruction::Lt,
            ast::BinOpKind::Lte => Instruction::Lte,
            ast::BinOpKind::Gt => Instruction::Gt,
            ast::BinOpKind::Gte => Instruction::Gte,
            ast::BinOpKind::ScAnd | ast::BinOpKind::ScOr => {
                // The left operand decides alone where it is false for
                // `and` and true for `or`, and is the value then.
                self.compile_expr(&c.left);
                let jump = if matches!(c.op, ast::BinOpKind::ScAnd) {
                    Jump::IfFalseOrPop
                } else {
                    Jump::IfTrueOrPop
                };
                let decided = self.add_jump(jump);
                self.compile_expr(&c.right);
                let end = self.next_instruction();
                self.patch_jump(decided, end);
                self.pop_span();
                return;
            }
            ast::BinOpKind::Add => Instruction::Add,
            ast::BinOpKind::Sub => Instruction::Sub,
            ast::BinOpKind::Mul => Instruction::Mul,
            ast::BinOpKind::Div => Instruction::Div,
            ast::BinOpKind::FloorDiv => Instruction::IntDiv,
            ast::BinOpKind::Rem => Instruction::Rem,
            ast::BinOpKind::Pow => Instruction::Pow,
            ast::BinOpKind::Concat => Instruction::StringConcat,
            ast::BinOpKind::In => Instruction::In,
        };
        self.compile_expr(&c.left);
        self.compile_expr(&c.right);
        self.add(instr);
        self.pop_span();
    }

    /// Converts the compiler into the instructions.
    pub(crate) fn finish(self) -> Instructions<'source> {
        self.instructions
    }
}

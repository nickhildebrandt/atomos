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

/// Represents an open block of code that does not yet have updated
/// jump targets.
enum PendingBlock {
    Branch {
        jump_instr: u32,
    },
    Loop {
        iter_instr: u32,
        jump_instrs: Vec<u32>,
    },
    ScBool {
        jump_instrs: Vec<u32>,
    },
}

/// Provides a convenient interface to creating instructions for the VM.
pub(crate) struct CodeGenerator<'source> {
    instructions: Instructions<'source>,
    pending_block: Vec<PendingBlock>,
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
            pending_block: Vec::with_capacity(8),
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

    /// Starts a for loop
    pub(crate) fn start_for_loop(&mut self, with_loop_var: bool, adjacent: bool, recursive: bool) {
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
        let instr = self.add(Instruction::Iterate(!0));
        self.pending_block.push(PendingBlock::Loop {
            iter_instr: instr,
            jump_instrs: Vec::new(),
        });
    }

    /// Ends the open for loop
    pub(crate) fn end_for_loop(&mut self, push_did_not_iterate: bool) {
        if let Some(PendingBlock::Loop {
            iter_instr,
            jump_instrs,
        }) = self.pending_block.pop()
        {
            self.add(Instruction::Jump(iter_instr));
            let loop_end = self.next_instruction();
            if push_did_not_iterate {
                self.add(Instruction::PushDidNotIterate);
            }
            self.add(Instruction::PopLoopFrame);
            for instr in jump_instrs.into_iter().chain(Some(iter_instr)) {
                self.patch_jump(instr, loop_end);
            }
        } else {
            unreachable!("a loop ends only after it began, innermost first")
        }
    }

    /// Points the jump at `instr` to `target`: a jump this generator emitted
    /// before it knew where to, and kept the index of.
    fn patch_jump(&mut self, instr: u32, target: u32) {
        match self.instructions.get_mut(instr) {
            Some(
                Instruction::Iterate(jump)
                | Instruction::Jump(jump)
                | Instruction::JumpIfFalse(jump)
                | Instruction::JumpIfFalseOrPop(jump)
                | Instruction::JumpIfTrueOrPop(jump),
            ) => *jump = target,
            _ => unreachable!("an instruction patched is a jump the generator emitted"),
        }
    }

    /// Begins an if conditional
    pub(crate) fn start_if(&mut self) {
        let jump_instr = self.add(Instruction::JumpIfFalse(!0));
        self.pending_block.push(PendingBlock::Branch { jump_instr });
    }

    /// Begins an else conditional
    pub(crate) fn start_else(&mut self) {
        let jump_instr = self.add(Instruction::Jump(!0));
        self.end_condition(jump_instr + 1);
        self.pending_block.push(PendingBlock::Branch { jump_instr });
    }

    /// Closes the current if block.
    pub(crate) fn end_if(&mut self) {
        self.end_condition(self.next_instruction());
    }

    /// Starts a short-circuited bool block.
    pub(crate) fn start_sc_bool(&mut self) {
        self.pending_block.push(PendingBlock::ScBool {
            jump_instrs: Vec::new(),
        });
    }

    /// Emits a short-circuited bool operator.
    pub(crate) fn sc_bool(&mut self, and: bool) {
        if let Some(&mut PendingBlock::ScBool {
            ref mut jump_instrs,
        }) = self.pending_block.last_mut()
        {
            jump_instrs.push(self.instructions.add(if and {
                Instruction::JumpIfFalseOrPop(!0)
            } else {
                Instruction::JumpIfTrueOrPop(!0)
            }));
        } else {
            unreachable!("a short-circuit operator is compiled inside its block")
        }
    }

    /// Ends a short-circuited bool block.
    pub(crate) fn end_sc_bool(&mut self) {
        let end = self.next_instruction();
        if let Some(PendingBlock::ScBool { jump_instrs }) = self.pending_block.pop() {
            for instr in jump_instrs {
                self.patch_jump(instr, end);
            }
        } else {
            unreachable!("a short-circuited block ends only after it began")
        }
    }

    fn end_condition(&mut self, new_jump_instr: u32) {
        if let Some(PendingBlock::Branch { jump_instr }) = self.pending_block.pop() {
            self.patch_jump(jump_instr, new_jump_instr);
        } else {
            unreachable!("a branch ends only after it began, innermost first")
        }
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
        for (index, (test, body)) in if_cond.branches.iter().enumerate() {
            if index > 0 {
                self.start_else();
            }
            self.push_span(test.span());
            self.compile_expr(test);
            self.start_if();
            self.pop_span();
            self.compile_body(body);
        }
        if !if_cond.else_body.is_empty() {
            self.start_else();
            self.compile_body(&if_cond.else_body);
        }
        for _ in &if_cond.branches {
            self.end_if();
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
        if let Some(ref filter_expr) = for_loop.filter_expr {
            self.add(Instruction::LoadConst(Value::from(0usize)));
            self.push_span(filter_expr.span());
            self.compile_expr(&for_loop.iter);
            self.start_for_loop(false, false, false);
            self.add(Instruction::DupTop);
            self.compile_assignment(&for_loop.target);
            self.compile_expr(filter_expr);
            self.start_if();
            self.add(Instruction::Swap);
            self.add(Instruction::LoadConst(Value::from(1usize)));
            self.add(Instruction::Add);
            self.start_else();
            self.add(Instruction::DiscardTop);
            self.end_if();
            self.pop_span();
            self.end_for_loop(false);
            self.add(Instruction::BuildList(None));
            self.start_for_loop(
                for_loop.uses_loop,
                for_loop.uses_adjacent,
                for_loop.recursive,
            );
        } else {
            self.push_span(for_loop.iter.span());
            self.compile_expr(&for_loop.iter);
            self.start_for_loop(
                for_loop.uses_loop,
                for_loop.uses_adjacent,
                for_loop.recursive,
            );
            self.pop_span();
        }

        self.compile_assignment(&for_loop.target);
        self.compile_body(&for_loop.body);
        self.end_for_loop(!for_loop.else_body.is_empty());
        // The `else` body is a scope of its own too, as Jinja2's: a name it
        // sets ends with it.
        if !for_loop.else_body.is_empty() {
            self.start_if();
            self.add(Instruction::PushScope);
            self.compile_body(&for_loop.else_body);
            self.add(Instruction::PopFrame);
            self.end_if();
        }
    }

    /// Compiles an assignment expression.
    pub(crate) fn compile_assignment(&mut self, expr: &ast::Expr<'source>) {
        match expr {
            ast::Expr::Var(var) => {
                self.add(Instruction::StoreLocal(var.id));
            }
            ast::Expr::List(list) => {
                self.push_span(list.span());
                self.add(Instruction::UnpackList(list.items.len()));
                for expr in &list.items {
                    self.compile_assignment(expr);
                }
                self.pop_span();
            }
            ast::Expr::GetAttr(attr) => {
                self.push_span(attr.span());
                self.compile_expr(&attr.expr);
                self.add(Instruction::SetAttr(attr.name));
            }
            _ => unreachable!(
                "the parser reads an assignment's target as a name, a dotted name or a list of them"
            ),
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
        self.start_if();
        self.compile_expr(&i.then);
        self.start_else();
        if let Some(ref otherwise) = i.otherwise {
            self.compile_expr(otherwise);
        } else {
            // A missing `else` is an undefined that prints as nothing even
            // where an undefined name is refused, as in Jinja2.
            self.add(Instruction::LoadConst(Value::SILENT_UNDEFINED));
        }
        self.end_if();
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
        let mut cleanup_jumps = Vec::new();
        for (index, op) in c.ops.iter().enumerate() {
            self.compile_expr(&op.expr);
            if index + 1 == c.ops.len() {
                self.emit_compare(op.op);
            } else {
                self.add(Instruction::CompareAndPreserve(compare_op(op.op)));
                cleanup_jumps.push(self.add(Instruction::JumpIfFalseOrPop(!0)));
            }
        }
        if !cleanup_jumps.is_empty() {
            let jump_end = self.add(Instruction::Jump(!0));
            let cleanup_start = self.next_instruction();
            self.add(Instruction::Swap);
            self.add(Instruction::DiscardTop);
            let end = self.next_instruction();
            for instr in cleanup_jumps {
                self.patch_jump(instr, cleanup_start);
            }
            self.patch_jump(jump_end, end);
        }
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
                self.start_sc_bool();
                self.compile_expr(&c.left);
                self.sc_bool(matches!(c.op, ast::BinOpKind::ScAnd));
                self.compile_expr(&c.right);
                self.end_sc_bool();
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
        debug_assert!(
            self.pending_block.is_empty(),
            "every block the code generator opens it closes"
        );
        self.instructions
    }
}

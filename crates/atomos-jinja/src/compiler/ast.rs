// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `compiler::ast` by Armin Ronacher, under the Apache
// License 2.0 (ATTRIBUTION.md); changed for atomos: no nodes for blocks, macros
// or other templates; each node holds its depth and the place of its deepest
// leaf, and a tree deeper than `MAX_DEPTH` is refused where it is made.

//! The syntax tree the parser builds and the code generator walks: a
//! statement or an expression for every construct the template language has,
//! each node boxed with the span it was read from, so that an error points at
//! the text it came from.
//!
//! **The tree's depth is bounded where the tree is made.** Each node knows how
//! deep it is -- one level deeper than the deepest node it holds -- and where
//! the leaf its deepest path ends in was read, and is made only through
//! [`Spanned::new`], which refuses one past [`MAX_DEPTH`] at that leaf's place:
//! statements and expressions alike, whatever construct nests them, so that
//! no chain is deep in the tree while it is flat for the parser. Everything
//! that walks the tree after the parser -- the code generator, the drop --
//! descends a frame or a few a level, and so no deeper than that.
//!
//! What can be known before a render is worked out here too, by the
//! [`Folder`] the parser hands each node to as it builds it: an expression of
//! constants alone -- a literal list, `1 + 2`, `'a' ~ 'b'` -- becomes its
//! value. A node is folded once, when it is built, from children folded
//! before it; and only into a value of little text, the template's folding
//! making little text in all. What would make more is left to the render,
//! which bounds it and pays for it in fuel (decision 0030, "the work is
//! bounded, always").

use std::ops::Deref;

use crate::bounds::MAX_ITEMS;
use crate::compiler::tokens::Span;
use crate::value::{Value, ValueMap, ops, python_order};

/// How deep the syntax tree of a template may be, its statements and its
/// expressions alike: the template one level, and each node one deeper than
/// the node that holds it -- a statement in another, an operand of an
/// operator, what a filter, a test or a lookup is applied to, an item of a
/// list. A chain of operators, filters or lookups nests as deep as it is
/// long, and an `if` expression in another's `else` one deeper. What walks
/// the tree after the parser descends a frame or a few a level: at the bound
/// the code generator needs at most 164 KiB of a release build's stack, and
/// a stack of 2 MiB, a thread's of Rust's, runs out only past 13,000 levels
/// (measurement 0546). A thousand is far past what a template written by
/// hand nests, and past what Jinja2 3.1.6 compiles on Python's default
/// recursion limit: a chain of 327 or 328 filters, operators or lookups
/// (measurement 0546).
pub(crate) const MAX_DEPTH: usize = 1000;

/// A node of the syntax tree with the span it was read from, boxed -- so
/// that an enum of nodes stays small -- and with its depth, one level deeper
/// than the deepest node it holds, and the place of the leaf at the end of
/// its deepest path.
pub(crate) struct Spanned<T> {
    inner: Box<Node<T>>,
}

/// What a [`Spanned`] holds.
struct Node<T> {
    value: T,
    span: Span,
    depth: usize,
    deepest_at: Span,
}

/// A node's depth and the place of the leaf its deepest path ends in: what
/// the node that holds it works its own out from.
#[derive(Clone, Copy)]
pub(crate) struct Level {
    pub(crate) depth: usize,
    pub(crate) deepest_at: Span,
}

impl<T: Nested> Spanned<T> {
    /// `node`, read at `span`: one level deeper than the deepest node it
    /// holds. Where that is deeper than `deepest` -- [`MAX_DEPTH`], as the
    /// parser makes every tree -- it is refused, and the error is the place
    /// of the leaf its deepest path ends in: where the template nests too
    /// deep, however many lines the nesting spans, not where reading it
    /// ended or where the outermost construct began. The one way a node that
    /// holds others is made, so that no node of a tree is deeper than its
    /// bound.
    pub(crate) fn new(node: T, span: Span, deepest: usize) -> Result<Spanned<T>, Span> {
        let held = node.deepest_held();
        let depth = held.map_or(0, |level| level.depth) + 1;
        let deepest_at = held.map_or(span, |level| level.deepest_at);
        if depth > deepest {
            return Err(deepest_at);
        }
        Ok(Spanned {
            inner: Box::new(Node {
                value: node,
                span,
                depth,
                deepest_at,
            }),
        })
    }
}

impl<T: Leaf> Spanned<T> {
    /// `node`, read at `span`, which holds no other node: one level deep.
    pub(crate) fn leaf(node: T, span: Span) -> Spanned<T> {
        Spanned {
            inner: Box::new(Node {
                value: node,
                span,
                depth: T::DEPTH,
                deepest_at: span,
            }),
        }
    }
}

impl<T> Spanned<T> {
    /// Where in the source the node was read.
    pub(crate) fn span(&self) -> Span {
        self.inner.span
    }

    /// How deep the node is -- one level deeper than the deepest node it
    /// holds, and one where it holds none -- and where the leaf its deepest
    /// path ends in was read.
    pub(crate) fn level(&self) -> Level {
        Level {
            depth: self.inner.depth,
            deepest_at: self.inner.deepest_at,
        }
    }
}

impl<T> Deref for Spanned<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.inner.value
    }
}

/// A node that may hold others, made by [`Spanned::new`] alone.
pub(crate) trait Nested {
    /// The deepest node it holds: none where it holds none.
    fn deepest_held(&self) -> Option<Level>;
}

/// A node that holds no other -- a name, a constant, text -- made by
/// [`Spanned::leaf`].
pub(crate) trait Leaf {
    /// How deep such a node is: one level, as it holds none.
    const DEPTH: usize = 1;
}

impl Leaf for Var<'_> {}
impl Leaf for Const {}
impl Leaf for EmitRaw<'_> {}

/// The deepest of `levels`, the first of those as deep: none where there
/// are none.
fn deepest(levels: impl IntoIterator<Item = Option<Level>>) -> Option<Level> {
    levels.into_iter().flatten().reduce(|deepest, level| {
        if level.depth > deepest.depth {
            level
        } else {
            deepest
        }
    })
}

/// The deepest statement of `body`.
fn body_level(body: &[Stmt<'_>]) -> Option<Level> {
    deepest(body.iter().map(|stmt| Some(stmt.level())))
}

/// The level of `expr`, none where there is none.
fn optional_level(expr: Option<&Expr<'_>>) -> Option<Level> {
    expr.map(Expr::level)
}

/// The deepest of a call's arguments.
fn arguments_level(args: &[CallArg<'_>]) -> Option<Level> {
    deepest(args.iter().map(|arg| Some(arg.level())))
}

/// A statement node.
pub(crate) enum Stmt<'a> {
    Template(Spanned<Template<'a>>),
    EmitExpr(Spanned<EmitExpr<'a>>),
    EmitRaw(Spanned<EmitRaw<'a>>),
    ForLoop(Spanned<ForLoop<'a>>),
    IfCond(Spanned<IfCond<'a>>),
    WithBlock(Spanned<WithBlock<'a>>),
    Set(Spanned<Set<'a>>),
    SetBlock(Spanned<SetBlock<'a>>),
    AutoEscape(Spanned<AutoEscape<'a>>),
    FilterBlock(Spanned<FilterBlock<'a>>),
    Do(Spanned<Do<'a>>),
}

/// An expression node.
pub(crate) enum Expr<'a> {
    Var(Spanned<Var<'a>>),
    Const(Spanned<Const>),
    Slice(Spanned<Slice<'a>>),
    UnaryOp(Spanned<UnaryOp<'a>>),
    BinOp(Spanned<BinOp<'a>>),
    Compare(Spanned<Compare<'a>>),
    IfElse(Spanned<IfElse<'a>>),
    Filter(Spanned<Filter<'a>>),
    Test(Spanned<Test<'a>>),
    GetAttr(Spanned<GetAttr<'a>>),
    GetItem(Spanned<GetItem<'a>>),
    Call(Spanned<Call<'a>>),
    List(Spanned<List<'a>>),
    Map(Spanned<Map<'a>>),
}

impl Expr<'_> {
    /// Where in the source the expression was read, which an error at render
    /// time points at.
    pub(crate) fn span(&self) -> Span {
        match self {
            Expr::Var(s) => s.span(),
            Expr::Const(s) => s.span(),
            Expr::Slice(s) => s.span(),
            Expr::UnaryOp(s) => s.span(),
            Expr::BinOp(s) => s.span(),
            Expr::Compare(s) => s.span(),
            Expr::IfElse(s) => s.span(),
            Expr::Filter(s) => s.span(),
            Expr::Test(s) => s.span(),
            Expr::GetAttr(s) => s.span(),
            Expr::GetItem(s) => s.span(),
            Expr::Call(s) => s.span(),
            Expr::List(s) => s.span(),
            Expr::Map(s) => s.span(),
        }
    }

    /// How deep the expression is, as a node of the tree, and where.
    pub(crate) fn level(&self) -> Level {
        match self {
            Expr::Var(s) => s.level(),
            Expr::Const(s) => s.level(),
            Expr::Slice(s) => s.level(),
            Expr::UnaryOp(s) => s.level(),
            Expr::BinOp(s) => s.level(),
            Expr::Compare(s) => s.level(),
            Expr::IfElse(s) => s.level(),
            Expr::Filter(s) => s.level(),
            Expr::Test(s) => s.level(),
            Expr::GetAttr(s) => s.level(),
            Expr::GetItem(s) => s.level(),
            Expr::Call(s) => s.level(),
            Expr::List(s) => s.level(),
            Expr::Map(s) => s.level(),
        }
    }
}

impl Stmt<'_> {
    /// How deep the statement is, as a node of the tree, and where.
    pub(crate) fn level(&self) -> Level {
        match self {
            Stmt::Template(s) => s.level(),
            Stmt::EmitExpr(s) => s.level(),
            Stmt::EmitRaw(s) => s.level(),
            Stmt::ForLoop(s) => s.level(),
            Stmt::IfCond(s) => s.level(),
            Stmt::WithBlock(s) => s.level(),
            Stmt::Set(s) => s.level(),
            Stmt::SetBlock(s) => s.level(),
            Stmt::AutoEscape(s) => s.level(),
            Stmt::FilterBlock(s) => s.level(),
            Stmt::Do(s) => s.level(),
        }
    }
}

/// The most text one value folded before a render holds: past it, the
/// operator is left to the render. Upstream's 3.1.0 holds folding to the
/// same kilobyte.
pub(crate) const FOLDED_TEXT_MAX: usize = 1 << 10;

/// The most text the folding of one template makes in all, every value it
/// makes counted, the ones a larger fold then takes in among them: past it,
/// what is left is left to the render. A template's own text is at most 16
/// MiB; its folding is held to a sixteenth of that, whatever it writes.
pub(crate) const FOLDED_TEXT_TOTAL: usize = 1 << 20;

/// Constant folding, which the parser hands every node it builds of
/// operators, lists and tables: a node whose operands are constants becomes
/// the constant it works out to, where that is cheap -- no list or table an
/// operator makes, no text past [`FOLDED_TEXT_MAX`], and no more than
/// [`FOLDED_TEXT_TOTAL`] of text made by one template's folding.
///
/// Its children were folded when they were built, before it, so each value
/// is worked out once; and the length of text is worked out before the text
/// is made, so a fold refused costs nothing.
pub(crate) struct Folder {
    /// What text the template's folding may still make.
    text_left: usize,
}

impl Folder {
    /// The folding of a template, none of its text made yet.
    pub(crate) fn new() -> Folder {
        Folder {
            text_left: FOLDED_TEXT_TOTAL,
        }
    }

    /// `node` as the constant it works out to, where it is made of constants
    /// alone and folding it is cheap; otherwise `node` as it is, which the
    /// render works out -- or refuses, where it fails.
    pub(crate) fn fold<'a, N: Foldable<'a>>(&mut self, node: Spanned<N>) -> Expr<'a> {
        match node.folded(self) {
            Some(value) => Expr::Const(Spanned::leaf(Const { value }, node.span())),
            None => N::into_expr(node),
        }
    }

    fn fold_binop(&mut self, op: BinOpKind, left: &Value, right: &Value) -> Option<Value> {
        // A list or a table an operator makes -- joined, repeated, or
        // written out as text -- is the render's to bound and pay for.
        if matches!(op, BinOpKind::Add | BinOpKind::Mul | BinOpKind::Concat)
            && (left.as_object().is_some() || right.as_object().is_some())
        {
            return None;
        }
        if let Some(length) = text_made(op, left, right) {
            if length > FOLDED_TEXT_MAX.min(self.text_left) {
                return None;
            }
            self.text_left -= length;
        }
        eval_binop(op, left, right)
    }

    /// What text the folding has made so far.
    #[cfg(test)]
    pub(crate) fn text_made(&self) -> usize {
        FOLDED_TEXT_TOTAL - self.text_left
    }
}

/// A node the parser builds of operators, lists and tables, which it hands
/// the folding ([`Folder::fold`]) as it builds it: the only nodes made of
/// constants alone that work out to one.
pub(crate) trait Foldable<'a>: Sized {
    /// The constant the node works out to, where it is made of constants
    /// alone and working it out is cheap.
    fn folded(&self, folder: &mut Folder) -> Option<Value>;

    /// The node as the expression it is, where it is not folded.
    fn into_expr(node: Spanned<Self>) -> Expr<'a>;
}

impl<'a> Foldable<'a> for List<'a> {
    fn folded(&self, _: &mut Folder) -> Option<Value> {
        self.as_const()
    }

    fn into_expr(node: Spanned<Self>) -> Expr<'a> {
        Expr::List(node)
    }
}

impl<'a> Foldable<'a> for Map<'a> {
    fn folded(&self, _: &mut Folder) -> Option<Value> {
        self.as_const()
    }

    fn into_expr(node: Spanned<Self>) -> Expr<'a> {
        Expr::Map(node)
    }
}

impl<'a> Foldable<'a> for UnaryOp<'a> {
    fn folded(&self, _: &mut Folder) -> Option<Value> {
        let value = constant(&self.expr)?;
        match self.op {
            UnaryOpKind::Not => Some(Value::from(!value.is_true())),
            UnaryOpKind::Neg => ops::neg(value).ok(),
            UnaryOpKind::Pos => ops::pos(value).ok(),
        }
    }

    fn into_expr(node: Spanned<Self>) -> Expr<'a> {
        Expr::UnaryOp(node)
    }
}

impl<'a> Foldable<'a> for BinOp<'a> {
    fn folded(&self, folder: &mut Folder) -> Option<Value> {
        folder.fold_binop(self.op, constant(&self.left)?, constant(&self.right)?)
    }

    fn into_expr(node: Spanned<Self>) -> Expr<'a> {
        Expr::BinOp(node)
    }
}

impl<'a> Foldable<'a> for Compare<'a> {
    fn folded(&self, _: &mut Folder) -> Option<Value> {
        fold_compare(self)
    }

    fn into_expr(node: Spanned<Self>) -> Expr<'a> {
        Expr::Compare(node)
    }
}

/// The value of an expression that is a constant.
fn constant<'e>(expr: &'e Expr<'_>) -> Option<&'e Value> {
    match expr {
        Expr::Const(constant) => Some(&constant.value),
        _ => None,
    }
}

/// How long the text is that `op` makes of `left` and `right`, neither a
/// list nor a table, worked out before it is made: none where it makes no
/// text, or fails, which working it out then says.
fn text_made(op: BinOpKind, left: &Value, right: &Value) -> Option<usize> {
    match op {
        BinOpKind::Add => Some(left.as_str()?.len().saturating_add(right.as_str()?.len())),
        BinOpKind::Concat => Some(
            crate::bounds::text_of(left)
                .ok()?
                .len()
                .saturating_add(crate::bounds::text_of(right).ok()?.len()),
        ),
        BinOpKind::Mul => {
            let (text, count) = match (left.as_str(), right.as_str()) {
                (Some(text), None) => (text, right),
                (None, Some(text)) => (text, left),
                _ => return None,
            };
            Some(
                text.len()
                    .saturating_mul(ops::repeat_count(count, "strings").ok()?),
            )
        }
        _ => None,
    }
}

fn fold_compare(compare: &Compare<'_>) -> Option<Value> {
    let mut left = constant(&compare.expr)?;
    for op in &compare.ops {
        let right = constant(&op.expr)?;
        if !eval_compare(op.op, left, right)?.is_true() {
            return Some(Value::from(false));
        }
        left = right;
    }
    Some(Value::from(true))
}

fn eval_binop(op: BinOpKind, left: &Value, right: &Value) -> Option<Value> {
    match op {
        BinOpKind::Add => ops::add(left, right).ok(),
        BinOpKind::Sub => ops::sub(left, right).ok(),
        BinOpKind::Mul => ops::mul(left, right).ok(),
        BinOpKind::Div => ops::div(left, right).ok(),
        BinOpKind::FloorDiv => ops::int_div(left, right).ok(),
        BinOpKind::Rem => ops::rem(left, right).ok(),
        BinOpKind::Pow => ops::pow(left, right).ok(),
        BinOpKind::Concat => {
            let left = crate::bounds::text_of(left).ok()?;
            let right = crate::bounds::text_of(right).ok()?;
            Some(Value::from([left, right].concat()))
        }
        BinOpKind::Eq => crate::value::equal(left, right).ok().map(Value::from),
        BinOpKind::Ne => crate::value::equal(left, right)
            .ok()
            .map(|equal| Value::from(!equal)),
        BinOpKind::Lt => python_order("<", left, right).ok().map(Value::from),
        BinOpKind::Lte => python_order("<=", left, right).ok().map(Value::from),
        BinOpKind::Gt => python_order(">", left, right).ok().map(Value::from),
        BinOpKind::Gte => python_order(">=", left, right).ok().map(Value::from),
        BinOpKind::In => ops::contains(right, left).ok(),
        // Python's `and` and `or` give an operand, not a truth.
        BinOpKind::ScAnd => Some(if left.is_true() {
            right.clone()
        } else {
            left.clone()
        }),
        BinOpKind::ScOr => Some(if left.is_true() {
            left.clone()
        } else {
            right.clone()
        }),
    }
}

fn eval_compare(op: CompareOpKind, left: &Value, right: &Value) -> Option<Value> {
    match op {
        CompareOpKind::Eq => crate::value::equal(left, right).ok().map(Value::from),
        CompareOpKind::Ne => crate::value::equal(left, right)
            .ok()
            .map(|equal| Value::from(!equal)),
        CompareOpKind::Lt => python_order("<", left, right).ok().map(Value::from),
        CompareOpKind::Lte => python_order("<=", left, right).ok().map(Value::from),
        CompareOpKind::Gt => python_order(">", left, right).ok().map(Value::from),
        CompareOpKind::Gte => python_order(">=", left, right).ok().map(Value::from),
        CompareOpKind::In => ops::contains(right, left).ok(),
        CompareOpKind::NotIn => ops::contains(right, left)
            .ok()
            .map(|value| Value::from(!value.is_true())),
    }
}

/// Root template node.
pub(crate) struct Template<'a> {
    pub(crate) children: Vec<Stmt<'a>>,
}

/// What an assignment sets, a loop's or a `with` block's names among them:
/// one name or attribute, or the targets a value is unpacked into, as many
/// as it holds -- what the parser reads there, and nothing else.
pub(crate) enum Target<'a> {
    One(Settable<'a>),
    Unpacked(Spanned<Vec<Target<'a>>>),
}

/// A name an assignment sets, or an attribute of what a name holds -- a
/// namespace's (`{% set ns.found = true %}`).
pub(crate) enum Settable<'a> {
    Name(Spanned<Var<'a>>),
    Attribute(Spanned<GetAttr<'a>>),
}

impl<'a> Settable<'a> {
    /// What the name or attribute holds, read as an expression: what a
    /// further attribute is set on.
    pub(crate) fn into_expr(self) -> Expr<'a> {
        match self {
            Settable::Name(name) => Expr::Var(name),
            Settable::Attribute(attribute) => Expr::GetAttr(attribute),
        }
    }

    /// How deep the name or the attribute is, as a node of the tree, and
    /// where.
    fn level(&self) -> Level {
        match self {
            Settable::Name(name) => name.level(),
            Settable::Attribute(attribute) => attribute.level(),
        }
    }
}

impl Target<'_> {
    /// How deep the target is, as a node of the tree, and where.
    fn level(&self) -> Level {
        match self {
            Target::One(one) => one.level(),
            Target::Unpacked(targets) => targets.level(),
        }
    }
}

impl CallArg<'_> {
    /// How deep the argument's expression is, and where.
    fn level(&self) -> Level {
        match self {
            CallArg::Pos(expr)
            | CallArg::Kwarg(_, expr)
            | CallArg::PosSplat(expr)
            | CallArg::KwargSplat(expr) => expr.level(),
        }
    }
}

impl Nested for Template<'_> {
    fn deepest_held(&self) -> Option<Level> {
        body_level(&self.children)
    }
}

impl Nested for EmitExpr<'_> {
    fn deepest_held(&self) -> Option<Level> {
        Some(self.expr.level())
    }
}

impl Nested for ForLoop<'_> {
    fn deepest_held(&self) -> Option<Level> {
        deepest([
            Some(self.target.level()),
            Some(self.iter.level()),
            optional_level(self.filter_expr.as_ref()),
            body_level(&self.body),
            body_level(&self.else_body),
        ])
    }
}

impl Nested for IfCond<'_> {
    fn deepest_held(&self) -> Option<Level> {
        let branches = self
            .branches
            .iter()
            .map(|(test, body)| deepest([Some(test.level()), body_level(body)]));
        deepest(branches.chain([body_level(&self.else_body)]))
    }
}

impl Nested for WithBlock<'_> {
    fn deepest_held(&self) -> Option<Level> {
        let assignments = self
            .assignments
            .iter()
            .map(|(target, expr)| deepest([Some(target.level()), Some(expr.level())]));
        deepest(assignments.chain([body_level(&self.body)]))
    }
}

impl Nested for Set<'_> {
    fn deepest_held(&self) -> Option<Level> {
        deepest([Some(self.target.level()), Some(self.expr.level())])
    }
}

impl Nested for SetBlock<'_> {
    fn deepest_held(&self) -> Option<Level> {
        deepest([
            Some(self.target.level()),
            optional_level(self.filter.as_ref()),
            body_level(&self.body),
        ])
    }
}

impl Nested for AutoEscape<'_> {
    fn deepest_held(&self) -> Option<Level> {
        deepest([Some(self.enabled.level()), body_level(&self.body)])
    }
}

impl Nested for FilterBlock<'_> {
    fn deepest_held(&self) -> Option<Level> {
        deepest([Some(self.filter.level()), body_level(&self.body)])
    }
}

impl Nested for Do<'_> {
    fn deepest_held(&self) -> Option<Level> {
        Some(self.expr.level())
    }
}

impl Nested for Vec<Target<'_>> {
    fn deepest_held(&self) -> Option<Level> {
        deepest(self.iter().map(|target| Some(target.level())))
    }
}

impl Nested for Slice<'_> {
    fn deepest_held(&self) -> Option<Level> {
        deepest([
            Some(self.expr.level()),
            optional_level(self.start.as_ref()),
            optional_level(self.end.as_ref()),
            optional_level(self.step.as_ref()),
        ])
    }
}

impl Nested for UnaryOp<'_> {
    fn deepest_held(&self) -> Option<Level> {
        Some(self.expr.level())
    }
}

impl Nested for BinOp<'_> {
    fn deepest_held(&self) -> Option<Level> {
        deepest([Some(self.left.level()), Some(self.right.level())])
    }
}

impl Nested for Compare<'_> {
    fn deepest_held(&self) -> Option<Level> {
        let operands = self.ops.iter().map(|op| Some(op.expr.level()));
        deepest([Some(self.expr.level())].into_iter().chain(operands))
    }
}

impl Nested for IfElse<'_> {
    fn deepest_held(&self) -> Option<Level> {
        deepest([
            Some(self.test.level()),
            Some(self.then.level()),
            optional_level(self.otherwise.as_ref()),
        ])
    }
}

impl Nested for Filter<'_> {
    fn deepest_held(&self) -> Option<Level> {
        deepest([
            optional_level(self.expr.as_ref()),
            arguments_level(&self.args),
        ])
    }
}

impl Nested for Test<'_> {
    fn deepest_held(&self) -> Option<Level> {
        deepest([Some(self.expr.level()), arguments_level(&self.args)])
    }
}

impl Nested for GetAttr<'_> {
    fn deepest_held(&self) -> Option<Level> {
        Some(self.expr.level())
    }
}

impl Nested for GetItem<'_> {
    fn deepest_held(&self) -> Option<Level> {
        deepest([Some(self.expr.level()), Some(self.subscript_expr.level())])
    }
}

impl Nested for Call<'_> {
    fn deepest_held(&self) -> Option<Level> {
        deepest([Some(self.expr.level()), arguments_level(&self.args)])
    }
}

impl Nested for List<'_> {
    fn deepest_held(&self) -> Option<Level> {
        deepest(self.items.iter().map(|item| Some(item.level())))
    }
}

impl Nested for Map<'_> {
    fn deepest_held(&self) -> Option<Level> {
        deepest(
            self.keys
                .iter()
                .chain(&self.values)
                .map(|item| Some(item.level())),
        )
    }
}

/// A for loop.
pub(crate) struct ForLoop<'a> {
    pub(crate) target: Target<'a>,
    pub(crate) iter: Expr<'a>,
    pub(crate) filter_expr: Option<Expr<'a>>,
    pub(crate) recursive: bool,
    /// Whether the body names `loop`, which only such a loop keeps.
    pub(crate) uses_loop: bool,
    /// Whether the body may ask `loop` for the items around the one it is
    /// at, which only such a loop looks ahead for.
    pub(crate) uses_adjacent: bool,
    pub(crate) body: Vec<Stmt<'a>>,
    pub(crate) else_body: Vec<Stmt<'a>>,
}

/// An `if` statement: the `if` and each `elif` after it, as a test and the
/// body it guards, in the order written, and what an `else` holds.
///
/// The branches are a list, not an `if` nested in the `else` of the one
/// before: a chain of `elif` is as deep as one `if`, however long it is, for
/// everything that walks or drops it.
pub(crate) struct IfCond<'a> {
    pub(crate) branches: Vec<(Expr<'a>, Vec<Stmt<'a>>)>,
    pub(crate) else_body: Vec<Stmt<'a>>,
}

/// A with block.
pub(crate) struct WithBlock<'a> {
    pub(crate) assignments: Vec<(Target<'a>, Expr<'a>)>,
    pub(crate) body: Vec<Stmt<'a>>,
}

/// A set statement.
pub(crate) struct Set<'a> {
    pub(crate) target: Target<'a>,
    pub(crate) expr: Expr<'a>,
}

/// A set capture statement.
pub(crate) struct SetBlock<'a> {
    pub(crate) target: Target<'a>,
    pub(crate) filter: Option<Expr<'a>>,
    pub(crate) body: Vec<Stmt<'a>>,
}

/// An auto escape control block.
pub(crate) struct AutoEscape<'a> {
    pub(crate) enabled: Expr<'a>,
    pub(crate) body: Vec<Stmt<'a>>,
}

/// Applies filters to a block.
pub(crate) struct FilterBlock<'a> {
    pub(crate) filter: Expr<'a>,
    pub(crate) body: Vec<Stmt<'a>>,
}

/// An expression worked out for what it does, and what it gives thrown
/// away: `{% do x %}`, from Jinja2's `do` extension.
pub(crate) struct Do<'a> {
    pub(crate) expr: Expr<'a>,
}

/// Outputs the expression.
pub(crate) struct EmitExpr<'a> {
    pub(crate) expr: Expr<'a>,
}

/// Outputs raw template code.
pub(crate) struct EmitRaw<'a> {
    pub(crate) raw: &'a str,
}

/// Looks up a variable.
pub(crate) struct Var<'a> {
    pub(crate) id: &'a str,
}

/// Loads a constant
pub(crate) struct Const {
    pub(crate) value: Value,
}

/// Represents a slice.
pub(crate) struct Slice<'a> {
    pub(crate) expr: Expr<'a>,
    pub(crate) start: Option<Expr<'a>>,
    pub(crate) end: Option<Expr<'a>>,
    pub(crate) step: Option<Expr<'a>>,
}

/// A kind of unary operator.
pub(crate) enum UnaryOpKind {
    Not,
    Neg,
    Pos,
}

/// An unary operator expression.
pub(crate) struct UnaryOp<'a> {
    pub(crate) op: UnaryOpKind,
    pub(crate) expr: Expr<'a>,
}

/// A kind of comparison operator.
#[derive(Clone, Copy)]
pub(crate) enum CompareOpKind {
    Eq,
    Ne,
    Lt,
    Lte,
    Gt,
    Gte,
    In,
    NotIn,
}

/// A kind of binary operator.
#[derive(Clone, Copy)]
pub(crate) enum BinOpKind {
    Eq,
    Ne,
    Lt,
    Lte,
    Gt,
    Gte,
    ScAnd,
    ScOr,
    Add,
    Sub,
    Mul,
    Div,
    FloorDiv,
    Rem,
    Pow,
    Concat,
    In,
}

/// A binary operator expression.
pub(crate) struct BinOp<'a> {
    pub(crate) op: BinOpKind,
    pub(crate) left: Expr<'a>,
    pub(crate) right: Expr<'a>,
}

/// A comparison operand in a chained comparison.
pub(crate) struct CompareOp<'a> {
    pub(crate) op: CompareOpKind,
    pub(crate) expr: Expr<'a>,
}

/// A chained comparison expression.
pub(crate) struct Compare<'a> {
    pub(crate) expr: Expr<'a>,
    pub(crate) ops: Vec<CompareOp<'a>>,
}

/// An if expression.
pub(crate) struct IfElse<'a> {
    pub(crate) test: Expr<'a>,
    pub(crate) then: Expr<'a>,
    pub(crate) otherwise: Option<Expr<'a>>,
}

/// A filter expression.
pub(crate) struct Filter<'a> {
    pub(crate) name: &'a str,
    pub(crate) expr: Option<Expr<'a>>,
    pub(crate) args: Vec<CallArg<'a>>,
}

/// A test expression.
pub(crate) struct Test<'a> {
    pub(crate) name: &'a str,
    pub(crate) expr: Expr<'a>,
    pub(crate) args: Vec<CallArg<'a>>,
}

/// An attribute lookup expression.
pub(crate) struct GetAttr<'a> {
    pub(crate) expr: Expr<'a>,
    pub(crate) name: &'a str,
}

/// An item lookup expression.
pub(crate) struct GetItem<'a> {
    pub(crate) expr: Expr<'a>,
    pub(crate) subscript_expr: Expr<'a>,
}

/// Calls something.
pub(crate) struct Call<'a> {
    pub(crate) expr: Expr<'a>,
    pub(crate) args: Vec<CallArg<'a>>,
}

/// A call argument helper
pub(crate) enum CallArg<'a> {
    Pos(Expr<'a>),
    Kwarg(&'a str, Expr<'a>),
    PosSplat(Expr<'a>),
    KwargSplat(Expr<'a>),
}

/// Creates a list of values.
pub(crate) struct List<'a> {
    pub(crate) items: Vec<Expr<'a>>,
}

impl List<'_> {
    /// The list as one value, where every item is a constant and the items
    /// are within the bound on a list's, which the render refuses a list
    /// past.
    pub(crate) fn as_const(&self) -> Option<Value> {
        if self.items.len() > MAX_ITEMS {
            return None;
        }
        let mut items = Vec::with_capacity(self.items.len());
        for item in &self.items {
            let Expr::Const(item) = item else {
                return None;
            };
            items.push(item.value.clone());
        }
        Some(Value::from(items))
    }
}

/// Creates a map of values.
pub(crate) struct Map<'a> {
    pub(crate) keys: Vec<Expr<'a>>,
    pub(crate) values: Vec<Expr<'a>>,
}

impl Map<'_> {
    /// The table as one value, where every key and every value is a constant
    /// and every key is one a table takes, within the bound on a table's
    /// pairs; a key it refuses, or a table past the bound, is left to the
    /// render, which refuses it (`{{ {{}: 2} }}`, as Jinja2 does).
    pub(crate) fn as_const(&self) -> Option<Value> {
        if self.keys.len() > MAX_ITEMS {
            return None;
        }
        let mut rv = ValueMap::new();
        for (key, value) in self.keys.iter().zip(self.values.iter()) {
            let (Expr::Const(key), Expr::Const(value)) = (key, value) else {
                return None;
            };
            if crate::value::assert_key(&key.value).is_err() {
                return None;
            }
            rv.insert(key.value.clone(), value.value.clone());
        }
        Some(Value::from_object(rv))
    }
}

/// Defines the specific type of call.
pub(crate) enum CallType<'ast, 'source> {
    Function(&'source str),
    Method(&'ast Expr<'source>, &'source str),
    Object(&'ast Expr<'source>),
}

impl<'a> Call<'a> {
    /// Try to isolate a method call.
    ///
    /// name + call and attribute lookup + call are really method
    /// calls which are easier to handle for the compiler as a separate
    /// thing.
    pub(crate) fn identify_call(&self) -> CallType<'_, 'a> {
        match self.expr {
            Expr::Var(ref var) => CallType::Function(var.id),
            Expr::GetAttr(ref attr) => CallType::Method(&attr.expr, attr.name),
            _ => CallType::Object(&self.expr),
        }
    }
}

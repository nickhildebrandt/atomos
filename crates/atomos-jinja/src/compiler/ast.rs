// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `compiler::ast` by Armin Ronacher, under the Apache
// License 2.0 (ATTRIBUTION.md); changed for atomos: no nodes for blocks, macros
// or other templates.

//! The syntax tree the parser builds and the code generator walks: a
//! statement or an expression for every construct the template language has,
//! each node boxed with the span it was read from, so that an error points at
//! the text it came from.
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

/// Container for nodes with location info.
///
/// This container fulfills two purposes: it adds location information
/// to nodes, but it also ensures the nodes is heap allocated.  The
/// latter is useful to ensure that enum variants do not cause the enum
/// to become too large.
pub(crate) struct Spanned<T> {
    inner: Box<(T, Span)>,
}

impl<T> Spanned<T> {
    /// Creates a new spanned node.
    pub(crate) fn new(node: T, span: Span) -> Spanned<T> {
        Spanned {
            inner: Box::new((node, span)),
        }
    }

    /// Accesses the span.
    pub(crate) fn span(&self) -> Span {
        self.inner.1
    }
}

impl<T> Deref for Spanned<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.inner.0
    }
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
            Some(value) => Expr::Const(Spanned::new(Const { value }, node.span())),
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

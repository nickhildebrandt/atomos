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
//! What can be known before a render is worked out here too: an expression of
//! constants alone -- a literal list, `1 + 2`, `'a' ~ 'b'` -- is folded to its
//! value, bounded as the same expression would be at render time.

use std::ops::Deref;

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

    /// The expression's value, where it is made of constants alone and can be
    /// worked out before a render; none where a name, a call or a filter is in
    /// it, or where working it out would fail, which the render then says.
    pub(crate) fn as_const(&self) -> Option<Value> {
        match self {
            Expr::Const(c) => Some(c.value.clone()),
            Expr::List(l) => l.as_const(),
            Expr::Map(m) => m.as_const(),
            Expr::UnaryOp(c) => match c.op {
                UnaryOpKind::Not => c.expr.as_const().map(|value| Value::from(!value.is_true())),
                UnaryOpKind::Neg => c.expr.as_const().and_then(|v| ops::neg(&v).ok()),
                UnaryOpKind::Pos => c.expr.as_const().and_then(|v| ops::pos(&v).ok()),
            },
            Expr::BinOp(c) => {
                let (Some(left), Some(right)) = (c.left.as_const(), c.right.as_const()) else {
                    return None;
                };
                eval_binop(c.op, &left, &right)
            }
            Expr::Compare(c) => {
                let mut left = c.expr.as_const()?;
                for op in &c.ops {
                    let right = op.expr.as_const()?;
                    if !eval_compare(op.op, &left, &right)?.is_true() {
                        return Some(Value::from(false));
                    }
                    left = right;
                }
                Some(Value::from(true))
            }
            _ => None,
        }
    }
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
            // Past the bound it is left to the render, which refuses it.
            (left.len() + right.len() <= crate::bounds::MAX_TEXT)
                .then(|| Value::from([left, right].concat()))
        }
        BinOpKind::Eq => Some(Value::from(left == right)),
        BinOpKind::Ne => Some(Value::from(left != right)),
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
        CompareOpKind::Eq => Some(Value::from(left == right)),
        CompareOpKind::Ne => Some(Value::from(left != right)),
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

/// A for loop.
pub(crate) struct ForLoop<'a> {
    pub(crate) target: Expr<'a>,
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

/// An if/else condition.
pub(crate) struct IfCond<'a> {
    pub(crate) expr: Expr<'a>,
    pub(crate) true_body: Vec<Stmt<'a>>,
    pub(crate) false_body: Vec<Stmt<'a>>,
}

/// A with block.
pub(crate) struct WithBlock<'a> {
    pub(crate) assignments: Vec<(Expr<'a>, Expr<'a>)>,
    pub(crate) body: Vec<Stmt<'a>>,
}

/// A set statement.
pub(crate) struct Set<'a> {
    pub(crate) target: Expr<'a>,
    pub(crate) expr: Expr<'a>,
}

/// A set capture statement.
pub(crate) struct SetBlock<'a> {
    pub(crate) target: Expr<'a>,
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
    /// The list as one value, where every item is a constant.
    pub(crate) fn as_const(&self) -> Option<Value> {
        if !self.items.iter().all(|x| matches!(x, Expr::Const(_))) {
            return None;
        }

        let items = self.items.iter();
        let sequence = items.filter_map(|expr| match expr {
            Expr::Const(v) => Some(v.value.clone()),
            _ => None,
        });

        Some(Value::from(sequence.collect::<Vec<_>>()))
    }
}

/// Creates a map of values.
pub(crate) struct Map<'a> {
    pub(crate) keys: Vec<Expr<'a>>,
    pub(crate) values: Vec<Expr<'a>>,
}

impl Map<'_> {
    /// The table as one value, where every key and every value is a constant.
    pub(crate) fn as_const(&self) -> Option<Value> {
        if !self.keys.iter().all(|x| matches!(x, Expr::Const(_)))
            || !self.values.iter().all(|x| matches!(x, Expr::Const(_)))
        {
            return None;
        }

        let mut rv = ValueMap::new();
        for (key, value) in self.keys.iter().zip(self.values.iter()) {
            if let (Expr::Const(maybe_key), Expr::Const(value)) = (key, value) {
                rv.insert(maybe_key.value.clone(), value.value.clone());
            }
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

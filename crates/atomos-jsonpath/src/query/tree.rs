// SPDX-License-Identifier: Apache-2.0

//! A query as it was read: its segments and selectors, and its filters'
//! expressions, each already of the type its place takes (RFC 9535,
//! section 2.4.3), so that evaluating one never meets a type it cannot
//! use.

use crate::equality::Number;
use crate::iregexp::Regexp;

/// A segment: its selectors, applied to each input node (a child segment)
/// or to each input node and each of its descendants (a descendant
/// segment).
#[derive(Debug, Clone)]
pub(crate) struct Segment {
    /// Whether it is a descendant segment, `..`.
    pub(crate) descendant: bool,
    /// Its selectors, in order.
    pub(crate) selectors: Vec<Selector>,
}

/// A selector (RFC 9535, section 2.3).
#[derive(Debug, Clone)]
pub(crate) enum Selector {
    /// An object's member by its name.
    Name(String),
    /// Every element or member.
    Wildcard,
    /// An array's element by its index, from the end where it is negative.
    Index(i64),
    /// An array's elements from a start to an end by a step.
    Slice(Slice),
    /// The elements or members a logical expression holds for.
    Filter(Box<Logical>),
}

/// A slice's parameters, each as written or left out.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Slice {
    /// Where it starts.
    pub(crate) start: Option<i64>,
    /// Where it ends, not included.
    pub(crate) end: Option<i64>,
    /// Its step; 1 where left out.
    pub(crate) step: Option<i64>,
}

/// Where a query inside a filter starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Start {
    /// `$`, the document's root.
    Root,
    /// `@`, the node the enclosing filter is applied to.
    Current,
}

/// A query inside a filter: a start and its segments.
#[derive(Debug, Clone)]
pub(crate) struct FilterQuery {
    /// Where it starts.
    pub(crate) start: Start,
    /// Its segments, in order.
    pub(crate) segments: Vec<Segment>,
}

/// A singular query: a start, then names and indexes alone, so that it
/// selects at most one node.
#[derive(Debug, Clone)]
pub(crate) struct SingularQuery {
    /// Where it starts.
    pub(crate) start: Start,
    /// Its steps.
    pub(crate) steps: Vec<Step>,
}

/// A step of a singular query.
#[derive(Debug, Clone)]
pub(crate) enum Step {
    /// A member by its name.
    Name(String),
    /// An element by its index, from the end where it is negative.
    Index(i64),
}

/// A logical expression: what a filter, `!`, `&&`, `||` and a test take,
/// of `LogicalType`.
#[derive(Debug, Clone)]
pub(crate) enum Logical {
    /// True where any of these is.
    Or(Vec<Logical>),
    /// True where all of these are.
    And(Vec<Logical>),
    /// True where this is not.
    Not(Box<Logical>),
    /// True where the query selects a node.
    Exists(FilterQuery),
    /// A function of a logical result.
    Test(Box<Test>),
    /// A comparison of two values.
    Comparison(Box<Comparison>),
}

/// A function of a logical result: `match` and `search`.
#[derive(Debug, Clone)]
pub(crate) struct Test {
    /// Whether the whole text must match (`match`), or a part (`search`).
    pub(crate) whole: bool,
    /// The text.
    pub(crate) text: Comparable,
    /// The I-Regexp.
    pub(crate) pattern: Pattern,
}

/// The I-Regexp `match` or `search` is given.
#[derive(Debug, Clone)]
pub(crate) enum Pattern {
    /// A literal, read once with the query: the regexp, or nothing where
    /// the literal is no I-Regexp, so that the function is false.
    Literal(Option<Regexp>),
    /// A value found as the query is evaluated, read each time.
    Found(Comparable),
}

/// A comparison of two values.
#[derive(Debug, Clone)]
pub(crate) struct Comparison {
    /// The left side.
    pub(crate) left: Comparable,
    /// The operator.
    pub(crate) operator: Operator,
    /// The right side.
    pub(crate) right: Comparable,
}

/// A comparison's operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operator {
    /// `==`.
    Equal,
    /// `!=`.
    NotEqual,
    /// `<`.
    Less,
    /// `<=`.
    LessOrEqual,
    /// `>`.
    Greater,
    /// `>=`.
    GreaterOrEqual,
}

/// A value an expression takes, of `ValueType`: a literal, a singular
/// query's node, or a function of a value result.
#[derive(Debug, Clone)]
pub(crate) enum Comparable {
    /// A literal.
    Literal(Literal),
    /// The value of the node a singular query selects, or nothing.
    Singular(SingularQuery),
    /// A function of a value result.
    Function(Box<Function>),
}

/// A function of a value result: `length`, `count` and `value`.
#[derive(Debug, Clone)]
pub(crate) enum Function {
    /// The length of a string, an array or an object.
    Length(Comparable),
    /// How many nodes a query selects.
    Count(FilterQuery),
    /// The value of the one node a query selects, or nothing.
    Value(FilterQuery),
}

/// A literal: a number, a string, `true`, `false` or `null`.
#[derive(Debug, Clone)]
pub(crate) enum Literal {
    /// A number.
    Number(Number),
    /// A string.
    String(String),
    /// `true` or `false`.
    Boolean(bool),
    /// `null`.
    Null,
}

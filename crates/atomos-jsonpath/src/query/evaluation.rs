// SPDX-License-Identifier: Apache-2.0

//! A query asked of a document (RFC 9535, sections 2.1.2 to 2.6): each
//! segment applied to every node the one before selected, filters
//! evaluated with their comparisons and functions, and the work counted
//! as it is done.
//!
//! The nodes of the query itself carry where they are, so that each
//! selected node's Normalized Path can be said; a query inside a filter
//! needs only values, and carries nothing. A descendant segment walks the
//! document with a stack of its own, so a document nested however deeply
//! is walked without a recursion.

use std::cmp::Ordering;

use atomos_json::Value;

use super::Node;
use super::tree::{
    Comparable, Comparison, FilterQuery, Function, Literal, Logical, Operator, Pattern, Segment,
    Selector, SingularQuery, Slice, Start, Step, Test,
};
use crate::equality::{Number, equal_within};
use crate::path::{Element, NormalizedPath};
use crate::work::{Exceeded, Work};

/// The nodes `segments` select of `document`, within `most` units of
/// work.
pub(super) fn select<'a>(
    segments: &[Segment],
    document: &'a Value,
    most: u64,
) -> Result<Vec<Node<'a>>, Exceeded> {
    let mut evaluation = Evaluation {
        root: document,
        work: Work::new(most),
    };
    let mut links = Vec::new();
    let start = Tracked {
        value: document,
        link: None,
    };
    let selected = evaluation.segments(segments, start, &mut links)?;
    selected
        .into_iter()
        .map(|node| evaluation.node(node, &links))
        .collect()
}

/// A step from a node to its child, as a segment takes it.
#[derive(Debug, Clone, Copy)]
enum Edge<'a> {
    /// To a member, by its name.
    Member(&'a str),
    /// To an element, by its index.
    Element(usize),
}

/// A node of the query itself's step back to its parent.
#[derive(Debug)]
struct Link<'a> {
    /// The parent's link; none for the root.
    parent: Option<usize>,
    /// The step from the parent.
    edge: Edge<'a>,
}

/// A node a segment hands on: its value, and whatever it carries of where
/// it is.
trait Place<'a>: Copy {
    /// What children are recorded in.
    type Trail;

    /// The node's value.
    fn value(self) -> &'a Value;

    /// Its child `value`, reached by `edge`.
    fn child(self, value: &'a Value, edge: Edge<'a>, trail: &mut Self::Trail) -> Self;
}

/// A node of a query inside a filter: its value alone.
impl<'a> Place<'a> for &'a Value {
    type Trail = ();

    fn value(self) -> &'a Value {
        self
    }

    fn child(self, value: &'a Value, _: Edge<'a>, (): &mut ()) -> Self {
        value
    }
}

/// A node of the query itself: its value, and its link to its parent.
#[derive(Debug, Clone, Copy)]
struct Tracked<'a> {
    /// Its value.
    value: &'a Value,
    /// Its link in the trail; none for the root.
    link: Option<usize>,
}

impl<'a> Place<'a> for Tracked<'a> {
    type Trail = Vec<Link<'a>>;

    fn value(self) -> &'a Value {
        self.value
    }

    fn child(self, value: &'a Value, edge: Edge<'a>, trail: &mut Vec<Link<'a>>) -> Self {
        trail.push(Link {
            parent: self.link,
            edge,
        });
        Self {
            value,
            link: Some(trail.len() - 1),
        }
    }
}

/// A value a comparison or a function takes (`ValueType`), or nothing.
#[derive(Debug, Clone, Copy)]
enum Datum<'v> {
    /// No value: an empty nodelist, or a function's Nothing.
    Nothing,
    /// A node's value.
    Value(&'v Value),
    /// A literal of the query.
    Literal(&'v Literal),
    /// A count: what `length` and `count` give.
    Count(usize),
}

/// A datum as a comparison sees it.
#[derive(Debug, Clone, Copy)]
enum Seen<'v> {
    /// Nothing.
    Nothing,
    /// `null`.
    Null,
    /// `true` or `false`.
    Boolean(bool),
    /// A number.
    Number(Number),
    /// A string.
    String(&'v str),
    /// An array or an object.
    Structured(&'v Value),
}

impl Seen<'_> {
    /// The bytes it holds, where it is a string; none otherwise.
    fn text_length(self) -> usize {
        match self {
            Self::String(string) => string.len(),
            _ => 0,
        }
    }
}

impl<'v> Datum<'v> {
    /// What a comparison sees of it.
    fn seen(self) -> Seen<'v> {
        match self {
            Self::Nothing => Seen::Nothing,
            Self::Value(Value::Null) | Self::Literal(Literal::Null) => Seen::Null,
            Self::Value(Value::Bool(truth)) | Self::Literal(Literal::Boolean(truth)) => {
                Seen::Boolean(*truth)
            }
            Self::Value(Value::Number(number)) => Seen::Number(Number::of(number)),
            Self::Literal(Literal::Number(number)) => Seen::Number(*number),
            Self::Value(Value::String(string)) | Self::Literal(Literal::String(string)) => {
                Seen::String(string)
            }
            Self::Value(structured) => Seen::Structured(structured),
            Self::Count(count) => {
                Seen::Number(Number::Integer(i128::try_from(count).unwrap_or(i128::MAX)))
            }
        }
    }

    /// The string it is, where it is one.
    fn string(self) -> Option<&'v str> {
        match self {
            Self::Value(Value::String(string)) | Self::Literal(Literal::String(string)) => {
                Some(string)
            }
            _ => None,
        }
    }
}

/// A query being asked of a document.
#[derive(Debug)]
struct Evaluation<'a> {
    /// The document's root, which `$` names inside a filter.
    root: &'a Value,
    /// The work left.
    work: Work,
}

impl<'a> Evaluation<'a> {
    /// The nodes `segments` select, from `start`.
    fn segments<P: Place<'a>>(
        &mut self,
        segments: &[Segment],
        start: P,
        trail: &mut P::Trail,
    ) -> Result<Vec<P>, Exceeded> {
        self.work.spend(1)?;
        let mut nodes = vec![start];
        for segment in segments {
            nodes = self.segment(segment, nodes, trail)?;
        }
        Ok(nodes)
    }

    /// The nodes `segment` selects from each of `input`, in order.
    fn segment<P: Place<'a>>(
        &mut self,
        segment: &Segment,
        input: Vec<P>,
        trail: &mut P::Trail,
    ) -> Result<Vec<P>, Exceeded> {
        let mut output = Vec::new();
        for node in input {
            if !segment.descendant {
                self.selectors(&segment.selectors, node, &mut output, trail)?;
                continue;
            }
            // The node, then its descendants, each before its own and an
            // array's in their order (section 2.5.2.2).
            let mut pending = vec![node];
            while let Some(visited) = pending.pop() {
                self.work.spend(1)?;
                self.selectors(&segment.selectors, visited, &mut output, trail)?;
                match visited.value() {
                    Value::Array(items) => {
                        for (index, item) in items.iter().enumerate().rev() {
                            pending.push(visited.child(item, Edge::Element(index), trail));
                        }
                    }
                    Value::Object(members) => {
                        for (name, value) in members.iter().rev() {
                            pending.push(visited.child(value, Edge::Member(name), trail));
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(output)
    }

    /// The nodes `selectors` select from `node`, added to `output` in
    /// order.
    fn selectors<P: Place<'a>>(
        &mut self,
        selectors: &[Selector],
        node: P,
        output: &mut Vec<P>,
        trail: &mut P::Trail,
    ) -> Result<(), Exceeded> {
        for selector in selectors {
            self.work.spend(1)?;
            match (selector, node.value()) {
                (Selector::Name(name), Value::Object(members)) => {
                    if let Some((key, value)) = members.get_key_value(name.as_str()) {
                        self.work.spend(1)?;
                        output.push(node.child(value, Edge::Member(key), trail));
                    }
                }
                (Selector::Wildcard, Value::Array(items)) => {
                    for (index, item) in items.iter().enumerate() {
                        self.work.spend(1)?;
                        output.push(node.child(item, Edge::Element(index), trail));
                    }
                }
                (Selector::Wildcard, Value::Object(members)) => {
                    for (name, value) in members {
                        self.work.spend(1)?;
                        output.push(node.child(value, Edge::Member(name), trail));
                    }
                }
                (Selector::Index(index), Value::Array(items)) => {
                    if let Some(position) = position(*index, items.len())
                        && let Some(item) = items.get(position)
                    {
                        self.work.spend(1)?;
                        output.push(node.child(item, Edge::Element(position), trail));
                    }
                }
                (Selector::Slice(slice), Value::Array(items)) => {
                    let selected = positions(*slice, items.len())
                        .filter_map(|position| Some((position, items.get(position)?)));
                    for (position, item) in selected {
                        self.work.spend(1)?;
                        output.push(node.child(item, Edge::Element(position), trail));
                    }
                }
                (Selector::Filter(expression), Value::Array(items)) => {
                    for (index, item) in items.iter().enumerate() {
                        self.work.spend(1)?;
                        if self.holds(expression, item)? {
                            output.push(node.child(item, Edge::Element(index), trail));
                        }
                    }
                }
                (Selector::Filter(expression), Value::Object(members)) => {
                    for (name, value) in members {
                        self.work.spend(1)?;
                        if self.holds(expression, value)? {
                            output.push(node.child(value, Edge::Member(name), trail));
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Whether `expression` holds for the current node `current`.
    fn holds(&mut self, expression: &Logical, current: &'a Value) -> Result<bool, Exceeded> {
        self.work.spend(1)?;
        match expression {
            Logical::Or(operands) => {
                for operand in operands {
                    if self.holds(operand, current)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Logical::And(operands) => {
                for operand in operands {
                    if !self.holds(operand, current)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            Logical::Not(operand) => Ok(!self.holds(operand, current)?),
            Logical::Exists(query) => Ok(!self.nodes(query, current)?.is_empty()),
            Logical::Test(test) => self.test(test, current),
            Logical::Comparison(comparison) => self.comparison(comparison, current),
        }
    }

    /// The values a query inside a filter selects, for the current node
    /// `current`.
    fn nodes(
        &mut self,
        query: &FilterQuery,
        current: &'a Value,
    ) -> Result<Vec<&'a Value>, Exceeded> {
        let start = match query.start {
            Start::Root => self.root,
            Start::Current => current,
        };
        self.segments(&query.segments, start, &mut ())
    }

    /// The value of the node a singular query selects, or none.
    fn singular(
        &mut self,
        query: &SingularQuery,
        current: &'a Value,
    ) -> Result<Option<&'a Value>, Exceeded> {
        let mut node = match query.start {
            Start::Root => self.root,
            Start::Current => current,
        };
        for step in &query.steps {
            self.work.spend(1)?;
            let next = match (step, node) {
                (Step::Name(name), Value::Object(members)) => members.get(name.as_str()),
                (Step::Index(index), Value::Array(items)) => {
                    position(*index, items.len()).and_then(|position| items.get(position))
                }
                _ => None,
            };
            let Some(next) = next else {
                return Ok(None);
            };
            node = next;
        }
        Ok(Some(node))
    }

    /// The value `comparable` stands for.
    fn datum<'v>(
        &mut self,
        comparable: &'v Comparable,
        current: &'a Value,
    ) -> Result<Datum<'v>, Exceeded>
    where
        'a: 'v,
    {
        self.work.spend(1)?;
        match comparable {
            Comparable::Literal(literal) => Ok(Datum::Literal(literal)),
            Comparable::Singular(query) => Ok(self
                .singular(query, current)?
                .map_or(Datum::Nothing, Datum::Value)),
            Comparable::Function(function) => self.function(function, current),
        }
    }

    /// What a function of a value result gives.
    fn function<'v>(
        &mut self,
        function: &'v Function,
        current: &'a Value,
    ) -> Result<Datum<'v>, Exceeded>
    where
        'a: 'v,
    {
        match function {
            Function::Length(argument) => match self.datum(argument, current)? {
                Datum::Value(Value::Array(items)) => Ok(Datum::Count(items.len())),
                Datum::Value(Value::Object(members)) => Ok(Datum::Count(members.len())),
                datum => match datum.string() {
                    Some(text) => {
                        let length = text.chars().count();
                        self.work.spend_count(length)?;
                        Ok(Datum::Count(length))
                    }
                    None => Ok(Datum::Nothing),
                },
            },
            Function::Count(query) => Ok(Datum::Count(self.nodes(query, current)?.len())),
            Function::Value(query) => match self.nodes(query, current)?.as_slice() {
                [only] => Ok(Datum::Value(only)),
                _ => Ok(Datum::Nothing),
            },
        }
    }

    /// What `match` or `search` gives: whether its text matches its
    /// I-Regexp, false where either is not one.
    fn test(&mut self, function: &Test, current: &'a Value) -> Result<bool, Exceeded> {
        let Some(text) = self.datum(&function.text, current)?.string() else {
            return Ok(false);
        };
        match &function.pattern {
            Pattern::Literal(Some(regexp)) => regexp.matches(text, function.whole, &mut self.work),
            Pattern::Literal(None) => Ok(false),
            Pattern::Found(found) => {
                let Some(source) = self.datum(found, current)?.string() else {
                    return Ok(false);
                };
                self.work.spend_count(source.chars().count())?;
                match crate::iregexp::Regexp::read(source) {
                    Ok(regexp) => regexp.matches(text, function.whole, &mut self.work),
                    Err(_) => Ok(false),
                }
            }
        }
    }

    /// Whether a comparison holds (section 2.3.5.2.2).
    fn comparison(
        &mut self,
        comparison: &Comparison,
        current: &'a Value,
    ) -> Result<bool, Exceeded> {
        let left = self.datum(&comparison.left, current)?.seen();
        let right = self.datum(&comparison.right, current)?.seen();
        // Two strings are compared a byte at a time.
        self.work
            .spend_count(left.text_length().min(right.text_length()))?;
        match comparison.operator {
            Operator::Equal => self.equal(left, right),
            Operator::NotEqual => Ok(!self.equal(left, right)?),
            Operator::Less => Ok(less(left, right)),
            Operator::LessOrEqual => Ok(less(left, right) || self.equal(left, right)?),
            Operator::Greater => Ok(less(right, left)),
            Operator::GreaterOrEqual => Ok(less(right, left) || self.equal(left, right)?),
        }
    }

    /// Whether two data are equal: Nothing only to Nothing, numbers by
    /// their value, arrays and objects deeply.
    fn equal(&mut self, left: Seen<'_>, right: Seen<'_>) -> Result<bool, Exceeded> {
        match (left, right) {
            (Seen::Nothing, Seen::Nothing) | (Seen::Null, Seen::Null) => Ok(true),
            (Seen::Boolean(left), Seen::Boolean(right)) => Ok(left == right),
            (Seen::Number(left), Seen::Number(right)) => Ok(left.order(right) == Ordering::Equal),
            (Seen::String(left), Seen::String(right)) => Ok(left == right),
            (Seen::Structured(left), Seen::Structured(right)) => {
                equal_within(left, right, &mut self.work)
            }
            _ => Ok(false),
        }
    }

    /// `node` with its Normalized Path, each of its steps a unit of work,
    /// and each byte of a member's name it copies one more.
    fn node(&mut self, node: Tracked<'a>, links: &[Link<'a>]) -> Result<Node<'a>, Exceeded> {
        let mut elements = Vec::new();
        let mut link = node.link;
        while let Some(step) = link.and_then(|index| links.get(index)) {
            self.work.spend(1)?;
            elements.push(match step.edge {
                Edge::Member(name) => {
                    // The path holds a copy of the name.
                    self.work.spend_count(name.len())?;
                    Element::Name(name.to_owned())
                }
                Edge::Element(index) => Element::Index(index),
            });
            link = step.parent;
        }
        elements.reverse();
        Ok(Node {
            path: NormalizedPath::new(elements),
            value: node.value,
        })
    }
}

/// Whether `left` is less than `right`: numbers by their value, strings by
/// their Unicode scalar values, nothing else.
fn less(left: Seen<'_>, right: Seen<'_>) -> bool {
    match (left, right) {
        (Seen::Number(left), Seen::Number(right)) => left.order(right) == Ordering::Less,
        // UTF-8's bytes are in the order of the scalar values they encode.
        (Seen::String(left), Seen::String(right)) => left < right,
        _ => false,
    }
}

/// Where the index `index` points in an array of `length` elements, from
/// its end where it is negative; none before the start.
fn position(index: i64, length: usize) -> Option<usize> {
    let length = i64::try_from(length).unwrap_or(i64::MAX);
    usize::try_from(if index < 0 { length + index } else { index }).ok()
}

/// The positions a slice selects in an array of `length` elements, in the
/// order it selects them (section 2.3.4.2.2).
fn positions(slice: Slice, length: usize) -> impl Iterator<Item = usize> {
    let length = i64::try_from(length).unwrap_or(i64::MAX);
    let step = slice.step.unwrap_or(1);
    let normalised = |index: i64| if index < 0 { length + index } else { index };
    let (first, count) = match step.cmp(&0) {
        Ordering::Greater => {
            let lower = normalised(slice.start.unwrap_or(0)).clamp(0, length);
            let upper = normalised(slice.end.unwrap_or(length)).clamp(0, length);
            (lower, steps_between(lower, upper, step))
        }
        Ordering::Less => {
            let upper = normalised(slice.start.unwrap_or(length - 1)).clamp(-1, length - 1);
            let lower = normalised(slice.end.unwrap_or(-length - 1)).clamp(-1, length - 1);
            (upper, steps_between(lower, upper, -step))
        }
        Ordering::Equal => (0, 0),
    };
    (0..count).filter_map(move |taken| usize::try_from(first + taken * step).ok())
}

/// How many steps of `stride` fit from `lower` up to `upper`, not
/// reaching it.
fn steps_between(lower: i64, upper: i64, stride: i64) -> i64 {
    if upper > lower {
        (upper - lower + stride - 1) / stride
    } else {
        0
    }
}

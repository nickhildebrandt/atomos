// SPDX-License-Identifier: Apache-2.0

//! A schema, read, and a document held to it: the meaning draft 7 or
//! 2020-12 gives every keyword the reader admits, by the dialect of the
//! document it stands in.
//!
//! The schema is a list of nodes, one for each place of its documents that
//! is a schema, and a `$ref` is the number of the node it names: a cycle
//! through properties or items is followed only as deep as the document
//! goes, and the reader refuses one that would be followed in place.

use std::cell::Cell;
use std::cmp::Ordering;
use std::fmt;

use atomos_ecmascript_pattern::{Pattern, Places, Steps};
use atomos_json::{Map, Number, Value};

use crate::format::{Format, Judged};

/// A JSON type, as `type` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Type {
    /// `null`.
    Null,
    /// `true` or `false`.
    Boolean,
    /// An object.
    Object,
    /// An array.
    Array,
    /// Any number.
    Number,
    /// A number whose fraction is nought, `1.0` among them (draft 7).
    Integer,
    /// A string.
    String,
}

impl Type {
    /// The type named `word`, if it is one.
    pub(crate) fn named(word: &str) -> Option<Self> {
        Some(match word {
            "null" => Self::Null,
            "boolean" => Self::Boolean,
            "object" => Self::Object,
            "array" => Self::Array,
            "number" => Self::Number,
            "integer" => Self::Integer,
            "string" => Self::String,
            _ => return None,
        })
    }

    /// The word the type is named by.
    fn word(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Boolean => "boolean",
            Self::Object => "object",
            Self::Array => "array",
            Self::Number => "number",
            Self::Integer => "integer",
            Self::String => "string",
        }
    }

    /// Whether `value` is of the type.
    fn holds(self, value: &Value) -> bool {
        match (self, value) {
            (Self::Null, Value::Null)
            | (Self::Boolean, Value::Bool(_))
            | (Self::Object, Value::Object(_))
            | (Self::Array, Value::Array(_))
            | (Self::Number, Value::Number(_))
            | (Self::String, Value::String(_)) => true,
            (Self::Integer, Value::Number(number)) => {
                number.is_i64()
                    || number.is_u64()
                    || number.as_f64().is_some_and(|float| float.fract() == 0.0)
            }
            _ => false,
        }
    }
}

/// One keyword of a node: one that reaches another node, followed by the
/// walk, or an assertion on the value itself.
#[derive(Debug, Clone)]
pub(crate) enum Check {
    /// `$ref`: the node named -- in draft 7 in place of every other
    /// keyword, in 2020-12 beside them, as the reader keeps them.
    Reference(usize),
    /// `properties`: each property's node.
    Properties(Vec<(String, usize)>),
    /// `additionalProperties`: the node every property not named in
    /// `properties` beside it is held to.
    Additional {
        /// The names `properties` gives.
        named: Vec<String>,
        /// The node.
        node: usize,
    },
    /// `items` in its one form: the node every item is held to.
    Items(usize),
    /// `allOf`.
    AllOf(Vec<usize>),
    /// `anyOf`.
    AnyOf(Vec<usize>),
    /// `oneOf`.
    OneOf(Vec<usize>),
    /// `not`.
    Not(usize),
    /// `if`, with `then` and `else` where they are given.
    Conditional {
        /// `if`.
        condition: usize,
        /// `then`.
        then: Option<usize>,
        /// `else`.
        otherwise: Option<usize>,
    },
    /// An assertion on the value itself, which reaches no other node.
    Asserted(Assertion),
}

/// An assertion on a value itself.
#[derive(Debug, Clone)]
pub(crate) enum Assertion {
    /// The schema `false`: nothing holds.
    Never,
    /// `type`.
    Types(Vec<Type>),
    /// `enum`.
    OneOfValues(Vec<Value>),
    /// `const`.
    Constant(Value),
    /// `required`.
    Required(Vec<String>),
    /// `minItems`.
    MinimumItems(u64),
    /// `uniqueItems: true`.
    UniqueItems,
    /// `minLength`, in characters.
    MinimumLength(u64),
    /// `maxLength`, in characters.
    MaximumLength(u64),
    /// `pattern`, found anywhere in the string.
    Pattern(Box<Pattern>),
    /// `minimum`, inclusive.
    Minimum(Number),
    /// `maximum`, inclusive.
    Maximum(Number),
    /// `format`, asserted.
    Format(Format),
}

/// A place of a schema that is a schema.
#[derive(Debug, Clone)]
pub(crate) struct Node {
    /// Where it is: its document's identifier and its JSON pointer there.
    pub(crate) at: String,
    /// What it asserts.
    pub(crate) checks: Vec<Check>,
}

/// A schema, read: what [`Schema::violations`] holds a document to.
#[derive(Debug, Clone)]
pub struct Schema {
    /// Every node; the first is the root.
    pub(crate) nodes: Vec<Node>,
}

/// One way a document breaks the schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// Where in the document, as a JSON pointer (RFC 6901).
    pub instance: String,
    /// The keyword that is not met.
    pub keyword: &'static str,
    /// Where in the schema it is, its document's identifier and a JSON
    /// pointer.
    pub schema: String,
    /// What is wrong, said for a person.
    pub said: String,
}

impl fmt::Display for Violation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let instance = if self.instance.is_empty() {
            "the document"
        } else {
            &self.instance
        };
        write!(
            formatter,
            "{instance}: {} ({} at {})",
            self.said, self.keyword, self.schema
        )
    }
}

/// A string a format did not judge: one whose host or port only
/// atomos-uri's reader refuses, taken as text (the coordinator,
/// 2026-12-29; `crate::format`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unjudged {
    /// Where in the document, as a JSON pointer (RFC 6901).
    pub instance: String,
    /// What was not judged, and why, said for a person.
    pub said: String,
}

/// A document checked: every violation, and every string a format took
/// as text without judging it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// Every way the document breaks the schema.
    pub violations: Vec<Violation>,
    /// Every string not judged, once each, in the order of their places.
    pub unjudged: Vec<Unjudged>,
}

/// The fewest steps a check may take, whatever the document's size. A
/// step is a node of the schema visited, a comparison of two values
/// (`enum`, `const`, and `uniqueItems`, whose items are compared after
/// sorting them, not each against each), a byte of a string read, and a
/// place a pattern's machine reaches. A schema can be written whose work
/// grows with the power of a document's depth (an `anyOf` of two schemas
/// that each descend into the same property), and a check ends rather
/// than run for ever.
pub const BUDGET: u64 = 10_000_000;

/// The steps a check may take for each value of the document (each
/// object, array, string, number, boolean and null), where that is more
/// than [`BUDGET`]: a check whose work grows with the document's size
/// alone ends, and one that grows faster is stopped. CycloneDX's schema
/// takes under forty for each value of a bill of materials (twenty
/// thousand components: 10.3 million steps for 280,007 values, 0.28 s
/// built for release), and a check that spends a budget whole runs at
/// some forty million steps a second.
pub const PER_VALUE: u64 = 1_000;

/// The steps a check of `document` may take: [`PER_VALUE`] for each of its
/// values, and at least [`BUDGET`].
#[must_use]
pub fn budget(document: &Value) -> u64 {
    let mut values: u64 = 0;
    let mut pending = vec![document];
    while let Some(value) = pending.pop() {
        values = values.saturating_add(1);
        match value {
            Value::Array(items) => pending.extend(items),
            Value::Object(members) => pending.extend(members.values()),
            _ => {}
        }
    }
    values.saturating_mul(PER_VALUE).max(BUDGET)
}

atomos_error::error! {
    /// A document whose check would take more steps than its [`budget`].
    #[error("the document could not be checked within {steps} steps of the schema")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Exhausted {
        /// The steps it was given.
        pub steps: u64,
    }
}

impl Schema {
    /// Every way `document` breaks the schema, in the order the schema
    /// and the document are walked; none where it holds.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] where the check takes more steps than the document's
    /// [`budget`].
    pub fn violations(&self, document: &Value) -> Result<Vec<Violation>, Exhausted> {
        self.checked(document).map(|checked| checked.violations)
    }

    /// `document` checked: every way it breaks the schema, as
    /// [`Schema::violations`] finds them, and every string a format took
    /// as text without judging it.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] where the check takes more steps than the document's
    /// [`budget`].
    pub fn checked(&self, document: &Value) -> Result<Checked, Exhausted> {
        let steps = budget(document);
        let mut walk = Walk::new(self, steps);
        let mut violations = Vec::new();
        walk.check(0, document, &mut String::new(), &mut violations);
        if walk.budget.spent {
            return Err(Exhausted { steps });
        }
        let mut unjudged = walk.unjudged;
        unjudged.sort();
        unjudged.dedup();
        Ok(Checked {
            violations,
            unjudged,
        })
    }
}

/// What is left of a check's [`budget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Budget {
    /// The steps left.
    left: u64,
    /// Whether a step was wanted when none was left.
    spent: bool,
}

/// A pattern's match draws on the check's one budget.
impl Steps for Budget {
    fn take(&mut self, count: u64) -> bool {
        Self::take(self, count)
    }
}

impl Budget {
    /// `steps` steps.
    pub(crate) const fn with(steps: u64) -> Self {
        Self {
            left: steps,
            spent: false,
        }
    }

    /// Takes `steps` steps; whether they were left.
    pub(crate) const fn take(&mut self, steps: u64) -> bool {
        if self.spent || steps > self.left {
            self.left = 0;
            self.spent = true;
            return false;
        }
        self.left -= steps;
        true
    }
}

/// Where a node's next node is held: the value itself, or a member or an
/// item of it, by its step of a JSON pointer.
enum Step<'a> {
    /// The value itself.
    Here,
    /// A member or an item, and the step that names it.
    Into(String, &'a Value),
}

/// One check of a document, and what is left of its budget.
struct Walk<'s> {
    /// The schema.
    schema: &'s Schema,
    /// What is left of the budget.
    budget: Budget,
    /// The pattern machine's places, made once for the whole check.
    places: Places,
    /// Whether only the first violation is wanted, unsaid: inside a
    /// combination (`anyOf`, `oneOf`, `not`, `if`), which asks only
    /// whether a schema holds.
    first: bool,
    /// Every string a format did not judge, inside a combination too.
    unjudged: Vec<Unjudged>,
}

impl<'s> Walk<'s> {
    /// A check of `schema` that may take `steps` steps.
    fn new(schema: &'s Schema, steps: u64) -> Self {
        Self {
            schema,
            budget: Budget::with(steps),
            places: Places::new(),
            first: false,
            unjudged: Vec::new(),
        }
    }

    /// Whether `value`, at `instance`, holds to node `node`: the walk stops
    /// at the first violation, and says none.
    fn holds(&mut self, node: usize, value: &Value, instance: &str) -> bool {
        let outer = std::mem::replace(&mut self.first, true);
        let mut found = Vec::new();
        self.check(node, value, &mut instance.to_owned(), &mut found);
        self.first = outer;
        found.is_empty()
    }

    /// Adds every way `value`, at `instance`, breaks node `node` to
    /// `found`; nothing once the budget is spent.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm for each kind of check a node holds, each read in place"
    )]
    fn check(
        &mut self,
        node: usize,
        value: &Value,
        instance: &mut String,
        found: &mut Vec<Violation>,
    ) {
        if (self.first && !found.is_empty()) || !self.budget.take(1) {
            return;
        }
        let (schema, first) = (self.schema, self.first);
        let at = &schema.nodes[node].at;
        let broken = Cell::new(false);
        let mut violated = |keyword: &'static str, said: fmt::Arguments<'_>| {
            found.push(Violation {
                instance: instance.clone(),
                keyword,
                schema: at.clone(),
                // Unsaid where nobody reads it: formatting a value is as
                // long as the value.
                said: if first {
                    String::new()
                } else {
                    said.to_string()
                },
            });
            broken.set(true);
        };
        let mut next: Vec<(usize, Step<'_>)> = Vec::new();
        for check in &schema.nodes[node].checks {
            if first && broken.get() {
                return;
            }
            match check {
                Check::Reference(target) => next.push((*target, Step::Here)),
                Check::Asserted(assertion) => {
                    let work = Work {
                        budget: &mut self.budget,
                        places: &mut self.places,
                        unjudged: &mut self.unjudged,
                        instance,
                    };
                    asserted(assertion, value, work, &mut violated);
                }
                Check::Properties(properties) => {
                    if let Value::Object(object) = value {
                        for (name, target) in properties {
                            if let Some(member) = object.get(name) {
                                next.push((*target, Step::Into(name.clone(), member)));
                            }
                        }
                    }
                }
                Check::Additional { named, node } => {
                    if let Value::Object(object) = value {
                        for (name, member) in
                            object.iter().filter(|(name, _)| !named.contains(name))
                        {
                            next.push((*node, Step::Into(name.clone(), member)));
                        }
                    }
                }
                Check::Items(target) => {
                    if let Value::Array(items) = value {
                        for (index, item) in items.iter().enumerate() {
                            next.push((*target, Step::Into(index.to_string(), item)));
                        }
                    }
                }
                Check::AllOf(targets) => {
                    next.extend(targets.iter().map(|target| (*target, Step::Here)));
                }
                Check::AnyOf(targets) => {
                    if !targets
                        .iter()
                        .any(|target| self.holds(*target, value, instance))
                    {
                        violated(
                            "anyOf",
                            format_args!(
                                "{} holds to none of the {} schemas",
                                kind(value),
                                targets.len()
                            ),
                        );
                    }
                }
                Check::OneOf(targets) => {
                    let holding = targets
                        .iter()
                        .filter(|target| self.holds(**target, value, instance))
                        .count();
                    if holding != 1 {
                        violated(
                            "oneOf",
                            format_args!(
                                "{} holds to {holding} of the {} schemas, not to exactly one",
                                kind(value),
                                targets.len()
                            ),
                        );
                    }
                }
                Check::Not(target) => {
                    if self.holds(*target, value, instance) {
                        violated(
                            "not",
                            format_args!("{} holds to a schema it must not", kind(value)),
                        );
                    }
                }
                Check::Conditional {
                    condition,
                    then,
                    otherwise,
                } => {
                    let branch = if self.holds(*condition, value, instance) {
                        then
                    } else {
                        otherwise
                    };
                    if let Some(branch) = branch {
                        next.push((*branch, Step::Here));
                    }
                }
            }
        }
        self.descend(next, value, instance, found);
    }

    /// Checks each node of `next` where its step leads from `value`, at
    /// `instance`.
    fn descend(
        &mut self,
        next: Vec<(usize, Step<'_>)>,
        value: &Value,
        instance: &mut String,
        found: &mut Vec<Violation>,
    ) {
        for (target, step) in next {
            if self.first && !found.is_empty() {
                return;
            }
            match step {
                Step::Here => self.check(target, value, instance, found),
                Step::Into(step, child) => {
                    let length = instance.len();
                    instance.push('/');
                    instance.push_str(&step.replace('~', "~0").replace('/', "~1"));
                    self.check(target, child, instance, found);
                    instance.truncate(length);
                }
            }
        }
    }
}

/// What an assertion's work is taken from: the budget, and the pattern
/// machine's places.
struct Work<'w> {
    /// The budget.
    budget: &'w mut Budget,
    /// The pattern machine's places.
    places: &'w mut Places,
    /// The strings a format did not judge.
    unjudged: &'w mut Vec<Unjudged>,
    /// Where the value is.
    instance: &'w str,
}

/// Adds to `violated` each way `value` breaks `assertion`, its work taken
/// from `work`: a string's length a step for each of its bytes, as long as
/// reading it takes.
#[expect(
    clippy::too_many_lines,
    reason = "one arm for each assertion draft 7 makes, each read in place"
)]
fn asserted(
    assertion: &Assertion,
    value: &Value,
    work: Work<'_>,
    violated: &mut dyn FnMut(&'static str, fmt::Arguments<'_>),
) {
    let Work {
        budget,
        places,
        unjudged,
        instance,
    } = work;
    // A string's whole length, paid before it is read.
    let string = |budget: &mut Budget| match value {
        Value::String(text) => budget.take(count(text.len())).then_some(text),
        _ => None,
    };
    match assertion {
        Assertion::Never => violated("false", format_args!("the schema admits nothing here")),
        Assertion::Types(types) => {
            if !types.iter().any(|kind| kind.holds(value)) {
                let words: Vec<&str> = types.iter().map(|kind| kind.word()).collect();
                violated(
                    "type",
                    format_args!("{} is not of the type {}", kind(value), words.join(" or ")),
                );
            }
        }
        Assertion::OneOfValues(values) => {
            if budget.take(count(values.len()))
                && !values.iter().any(|candidate| equal(candidate, value))
            {
                violated(
                    "enum",
                    format_args!("{value} is not one of the values the schema lists"),
                );
            }
        }
        Assertion::Constant(constant) => {
            if budget.take(1) && !equal(constant, value) {
                violated("const", format_args!("{value} is not {constant}"));
            }
        }
        Assertion::Required(names) => {
            if let Value::Object(object) = value {
                for name in names.iter().filter(|name| !object.contains_key(*name)) {
                    violated("required", format_args!("the property {name} is missing"));
                }
            }
        }
        Assertion::MinimumItems(least) => {
            if let Value::Array(items) = value
                && count(items.len()) < *least
            {
                violated(
                    "minItems",
                    format_args!("{} items are fewer than {least}", items.len()),
                );
            }
        }
        Assertion::UniqueItems => {
            if let Value::Array(items) = value
                && let Some((first, second)) = twice(items, budget)
            {
                violated(
                    "uniqueItems",
                    format_args!("items {first} and {second} are equal"),
                );
            }
        }
        Assertion::MinimumLength(least) => {
            if let Some(text) = string(budget)
                && count(text.chars().count()) < *least
            {
                violated(
                    "minLength",
                    format_args!("{value} is shorter than {least} characters"),
                );
            }
        }
        Assertion::MaximumLength(most) => {
            if let Some(text) = string(budget)
                && count(text.chars().count()) > *most
            {
                violated(
                    "maxLength",
                    format_args!("{value} is longer than {most} characters"),
                );
            }
        }
        Assertion::Pattern(pattern) => {
            if let Some(text) = string(budget)
                && pattern.finds(text, budget, places) == Some(false)
            {
                violated(
                    "pattern",
                    format_args!("{value} does not match {}", pattern.source()),
                );
            }
        }
        Assertion::Minimum(least) => {
            if let Value::Number(number) = value
                && compare(number, least) == Ordering::Less
            {
                violated("minimum", format_args!("{number} is less than {least}"));
            }
        }
        Assertion::Maximum(most) => {
            if let Value::Number(number) = value
                && compare(number, most) == Ordering::Greater
            {
                violated("maximum", format_args!("{number} is more than {most}"));
            }
        }
        Assertion::Format(format) => {
            if let Some(text) = string(budget) {
                match format.judged(text) {
                    Judged::Holds => {}
                    Judged::Fails => {
                        violated("format", format_args!("{value} is no {}", format.word()));
                    }
                    Judged::Unjudged(why) => unjudged.push(Unjudged {
                        instance: instance.to_owned(),
                        said: format!(
                            "{value} is taken as a {} and not judged: {}",
                            format.word(),
                            atomos_error::said(&why)
                        ),
                    }),
                }
            }
        }
    }
}

/// A count of items or characters, as a schema's bound is written.
fn count(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

/// What `value` is, said for a person.
fn kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    }
}

/// The first two items of `items` that are equal, by their places; none
/// where `budget` cannot pay for the comparisons.
fn twice(items: &[Value], budget: &mut Budget) -> Option<(usize, usize)> {
    // Sorted, equal items stand side by side, and each run of them in the
    // order of their places (the sort is stable): the first pair is the
    // least of the neighbours that are equal. Whether the budget pays is
    // asked after the sort, whose comparisons a total order must answer.
    let mut places: Vec<usize> = (0..items.len()).collect();
    let mut compared = count(items.len());
    places.sort_by(|left, right| {
        compared = compared.saturating_add(1);
        order(&items[*left], &items[*right])
    });
    if !budget.take(compared) {
        return None;
    }
    places
        .windows(2)
        .filter(|pair| equal(&items[pair[0]], &items[pair[1]]))
        .map(|pair| (pair[0], pair[1]))
        .min()
}

/// JSON Schema's equality (draft 7, core section 4.2.2): numbers equal by
/// value, whatever their spelling (`1` and `1.0`), objects by their
/// members, arrays item by item.
pub(crate) fn equal(left: &Value, right: &Value) -> bool {
    order(left, right) == Ordering::Equal
}

/// A total order of JSON values whose equal ones are those JSON Schema
/// counts equal: values of different kinds by their kinds, numbers by
/// value, strings by their characters, arrays item by item, and objects
/// by their members in the order of their names.
fn order(left: &Value, right: &Value) -> Ordering {
    match (left, right) {
        (Value::Bool(left), Value::Bool(right)) => left.cmp(right),
        (Value::Number(left), Value::Number(right)) => compare(left, right),
        (Value::String(left), Value::String(right)) => left.cmp(right),
        (Value::Array(left), Value::Array(right)) => left
            .iter()
            .zip(right)
            .map(|(left, right)| order(left, right))
            .find(|ordering| ordering.is_ne())
            .unwrap_or_else(|| left.len().cmp(&right.len())),
        (Value::Object(left), Value::Object(right)) => {
            let (left, right) = (members(left), members(right));
            left.iter()
                .zip(&right)
                .map(|((left_name, left), (right_name, right))| {
                    left_name.cmp(right_name).then_with(|| order(left, right))
                })
                .find(|ordering| ordering.is_ne())
                .unwrap_or_else(|| left.len().cmp(&right.len()))
        }
        (left, right) => rank(left).cmp(&rank(right)),
    }
}

/// The members of `object` in the order of their names.
fn members(object: &Map<String, Value>) -> Vec<(&String, &Value)> {
    let mut members: Vec<(&String, &Value)> = object.iter().collect();
    members.sort_by(|left, right| left.0.cmp(right.0));
    members
}

/// The place of `value`'s kind in [`order`].
const fn rank(value: &Value) -> u8 {
    match value {
        Value::Null => 0,
        Value::Bool(_) => 1,
        Value::Number(_) => 2,
        Value::String(_) => 3,
        Value::Array(_) => 4,
        Value::Object(_) => 5,
    }
}

/// An integer a JSON number is, if it is one in `i128`'s range.
fn integer(number: &Number) -> Option<i128> {
    number
        .as_i64()
        .map(i128::from)
        .or_else(|| number.as_u64().map(i128::from))
}

/// The order of two JSON numbers by their exact values: an integer and a
/// float compared without rounding the integer.
pub(crate) fn compare(left: &Number, right: &Number) -> Ordering {
    match (integer(left), integer(right)) {
        (Some(left), Some(right)) => left.cmp(&right),
        (Some(left), None) => against(left, right.as_f64().unwrap_or(0.0)).reverse(),
        (None, Some(right)) => against(right, left.as_f64().unwrap_or(0.0)),
        (None, None) => {
            let (left, right) = (left.as_f64().unwrap_or(0.0), right.as_f64().unwrap_or(0.0));
            left.partial_cmp(&right).unwrap_or(Ordering::Equal)
        }
    }
}

/// The order of `float` against `integer`, exactly.
fn against(integer: i128, float: f64) -> Ordering {
    // Every integer below 2^127 in size is exactly a float's floor or not;
    // a float beyond `i128` is beyond every integer a JSON number holds.
    let floor = float.floor();
    if floor >= 1.7e38 {
        return Ordering::Greater;
    }
    if floor < -1.7e38 {
        return Ordering::Less;
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the floor is an integer within i128's range, checked above"
    )]
    let whole = floor as i128;
    whole.cmp(&integer).then(if float > floor {
        Ordering::Greater
    } else {
        Ordering::Equal
    })
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use atomos_json::{Number, json};

    use super::{
        BUDGET, Budget, PER_VALUE, Type, Walk, budget, compare, equal, kind, order, twice,
    };

    /// The number `value` writes.
    fn number(value: &str) -> Number {
        atomos_json::from_str(value)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    #[test]
    fn numbers_compare_by_value_whatever_their_spelling() {
        assert_eq!(compare(&number("1"), &number("1.0")), Ordering::Equal);
        assert_eq!(compare(&number("1.5"), &number("1")), Ordering::Greater);
        assert_eq!(compare(&number("-2"), &number("-1.5")), Ordering::Less);
        assert_eq!(
            compare(&number("18446744073709551615"), &number("1e19")),
            Ordering::Greater
        );
        assert_eq!(
            compare(&number("9007199254740993"), &number("9007199254740992.0")),
            Ordering::Greater
        );
        assert_eq!(compare(&number("1e300"), &number("5")), Ordering::Greater);
        assert_eq!(compare(&number("-1e300"), &number("5")), Ordering::Less);
        assert_eq!(compare(&number("0.5"), &number("0.25")), Ordering::Greater);
        assert_eq!(
            compare(&number("-9223372036854775808"), &number("1")),
            Ordering::Less
        );
    }

    #[test]
    fn values_are_equal_as_json_schema_counts_equality() {
        assert!(equal(&json!({"a": [1, 2.0]}), &json!({"a": [1.0, 2]})));
        assert!(!equal(&json!({"a": 1}), &json!({"a": 1, "b": 2})));
        assert!(!equal(&json!({"a": 1}), &json!({"b": 1})));
        assert!(!equal(&json!([1]), &json!([1, 1])));
        assert!(!equal(&json!("1"), &json!(1)));
        assert!(equal(&json!(null), &json!(null)));
    }

    #[test]
    fn the_order_of_values_ranks_kinds_then_contents() {
        let ascending = [
            json!(null),
            json!(false),
            json!(true),
            json!(-1),
            json!(0.5),
            json!(""),
            json!("a"),
            json!([]),
            json!([1]),
            json!([1, 0]),
            json!({}),
            json!({"a": 1}),
            json!({"a": 2}),
            json!({"a": 2, "b": 0}),
            json!({"b": 0}),
        ];
        for (index, left) in ascending.iter().enumerate() {
            for (other, right) in ascending.iter().enumerate() {
                assert_eq!(
                    order(left, right),
                    index.cmp(&other),
                    "{left} against {right}"
                );
            }
        }
    }

    #[test]
    fn items_the_budget_cannot_compare_yield_no_pair() {
        let items = [json!(1), json!(2), json!(1.0)];
        assert_eq!(twice(&items, &mut Budget::with(BUDGET)), Some((0, 2)));
        let mut budget = Budget::with(BUDGET);
        assert!(budget.take(BUDGET - 3));
        assert_eq!(twice(&items, &mut budget), None);
        assert!(!budget.take(0), "the budget is spent");
    }

    #[test]
    fn a_spent_budget_takes_nothing_more() {
        let mut budget = Budget::with(BUDGET);
        assert!(!budget.take(BUDGET + 1));
        assert!(!budget.take(0), "spent stays spent");
        let mut budget = Budget::with(BUDGET);
        assert!(budget.take(BUDGET), "the whole budget may be taken");
        assert!(!budget.take(1));
    }

    #[test]
    fn twenty_thousand_components_take_a_small_part_of_their_budget() {
        let published =
            crate::published().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let components: Vec<_> = (0..20_000)
            .map(|index| {
                json!({
                    "type": "library",
                    "bom-ref": format!("component-{index}"),
                    "name": format!("component-{index}"),
                    "version": "1.0.0",
                    "purl": format!("pkg:cargo/component-{index}@1.0.0"),
                    "hashes": [{"alg": "SHA-256", "content": "ab".repeat(32)}]
                })
            })
            .collect();
        let dependencies: Vec<_> = (0..20_000)
            .map(|index| {
                json!({
                    "ref": format!("component-{index}"),
                    "dependsOn": [format!("component-{}", (index + 1) % 20_000)]
                })
            })
            .collect();
        let document = json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
            "version": 1,
            "components": components,
            "dependencies": dependencies
        });
        let steps = budget(&document);
        assert!(
            steps > BUDGET,
            "{steps} steps for twenty thousand components"
        );
        let mut walk = Walk::new(&published, steps);
        let mut found = Vec::new();
        walk.check(0, &document, &mut String::new(), &mut found);
        assert!(found.is_empty(), "{found:?}");
        // Under forty steps for each value, of the thousand it may take.
        let taken = steps - walk.budget.left;
        assert!(taken < steps / 20, "{taken} of {steps} steps");
    }

    #[test]
    fn whether_a_schema_holds_is_known_at_its_first_violation() {
        let read = crate::read(r#"{"items": {"type": "string"}}"#, &[])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let document = json!(vec![1; 1000]);
        let mut walk = Walk::new(&read, BUDGET);
        assert!(!walk.holds(0, &document, ""));
        let taken = BUDGET - walk.budget.left;
        assert!(taken < 5, "{taken} steps to the first violation");
        assert!(!walk.first, "the walk says every violation again after");
        let mut found = Vec::new();
        walk.check(0, &document, &mut String::new(), &mut found);
        assert_eq!(found.len(), 1000);
        assert_eq!(found[999].said, "a number is not of the type string");
    }

    #[test]
    fn a_document_s_budget_grows_with_its_values_above_the_least() {
        assert_eq!(budget(&json!(1)), BUDGET);
        let values: Vec<u64> = (0..20_000).collect();
        // The array and its twenty thousand numbers.
        assert_eq!(budget(&json!(values)), 20_001 * PER_VALUE);
        assert_eq!(
            budget(&json!({"a": [1, {"b": null}], "c": "d"})),
            BUDGET,
            "six values ask for less than the least"
        );
    }

    #[test]
    fn an_integer_is_any_number_whose_fraction_is_nought() {
        assert!(Type::Integer.holds(&json!(1.0)));
        assert!(Type::Integer.holds(&json!(u64::MAX)));
        assert!(!Type::Integer.holds(&json!(1.5)));
        assert!(!Type::Integer.holds(&json!("1")));
        assert!(Type::Number.holds(&json!(1)));
        assert_eq!(Type::named("integer"), Some(Type::Integer));
        assert_eq!(Type::named("float"), None);
        for word in [
            "null", "boolean", "object", "array", "number", "integer", "string",
        ] {
            assert_eq!(Type::named(word).map(Type::word), Some(word));
        }
        assert_eq!(
            [
                json!(null),
                json!(true),
                json!(1),
                json!("a"),
                json!([]),
                json!({})
            ]
            .map(|value| kind(&value)),
            [
                "null",
                "a boolean",
                "a number",
                "a string",
                "an array",
                "an object"
            ]
        );
    }
}

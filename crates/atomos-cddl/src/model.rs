// SPDX-License-Identifier: Apache-2.0

//! A schema's rules made into the definitions code is generated from: each
//! name resolved, each length bounded, and each message's most encoded
//! length and deepest nesting computed from the bounds.
//!
//! Four kinds of definition are made, and nothing else is taken:
//!
//! - a **record**, an array whose members each have a name (`[url: url,
//!   title: title]`), its first member a literal integer where the record
//!   is one alternative of a message choice (`[3, tab: tab]`: its kind);
//! - a **choice** of records, each with a kind of its own (`command = load
//!   / back / ...`): a message, or a field that is one of several records;
//! - an **enumeration** of named integers (`&(cut: 0, copy: 1)`);
//! - an **alias**, a rule that names a bounded scalar (`url = tstr .size
//!   (0..16384)`), resolved into each place that names it.
//!
//! A member's shape is an integer in a range, a boolean, a text or byte
//! string of bounded length, a secret text, a descriptor (an index into the
//! descriptors that travel beside a message, by the rule the options name),
//! a list of a shape bounded in count (`[0*48 path]`), an optional shape
//! (`T / null`), or a record, choice or enumeration by its name. A string
//! without `.size`, a list without an upper bound and an integer without a
//! range are refused: every length a reader admits is stated in the schema.
//!
//! What a string holds is its rule's, as the options name it: a text whose
//! rule is named a secret is a [`Shape::Secret`], held where it is wiped
//! and never printed; a text or byte string whose rule is named public is
//! [`Holding::Public`], printed whole; every other one is
//! [`Holding::Personal`] -- something of a person's, an address, a page's
//! words, what they typed -- printed by its length alone. A rule is named
//! once, and every member that names it, through any alias, takes what it
//! holds.

use std::collections::{BTreeMap, BTreeSet};

use atomos_text_location::Location;

use crate::naming::{RESERVED_MEMBERS, RESERVED_TYPES, is_plain, snake, upper_camel};
use crate::reader::{Control, Member, Occurrence, Rule, Schema, Type};

/// The most arrays a message may nest, the outermost counted: the
/// `max_nesting_level` Chromium's `cbor::Reader` and `cbor::Writer` take
/// by default, under which every message of the schema reads on both sides.
pub const MOST_DEPTH: u8 = 16;

/// The most names one name is resolved through: an alias of an alias,
/// a record whose member names a choice of records. A message is refused
/// past [`MOST_DEPTH`] arrays, and an alias of an alias of a scalar needs
/// a handful; 64 bounds the descent of the model through the rules
/// (C-DEPTH-1) and the work each name's resolution costs, which a chain of
/// as many aliases as a schema holds would make quadratic.
pub const MOST_THROUGH: usize = 64;

/// Why a choice or an enumeration written inside a member is refused.
const INSIDE_A_MEMBER: &str = "a choice or an enumeration inside a member: give it a rule";

/// What the model is made with besides the schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options<'a> {
    /// The rules whose names make a member a descriptor, each a kind of
    /// one: an index into the descriptors that travel beside the message,
    /// of the kind the rule names. Its name alone counts: the index's range
    /// is the generator's, 0 to [`crate::MOST_DESCRIPTORS`], whatever the
    /// rule says.
    pub descriptors: &'a [&'a str],
    /// The rules whose names make a member a secret: each an alias of a
    /// text string ([`Shape::Secret`]).
    pub confidential: &'a [&'a str],
    /// The rules whose names make a member's text or bytes public: nothing
    /// of a person's ([`Holding::Public`]).
    pub public: &'a [&'a str],
    /// The most bytes one message may take, encoded.
    pub most_message: u64,
}

atomos_error::error! {
    /// Why the rules make no model.
    #[error("{what} at {at}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unmodelled {
        /// Where.
        pub at: Location,
        /// What.
        pub what: Gap,
    }
}

atomos_error::error! {
    /// What keeps the rules from making a model.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Gap {
        /// Two rules of one name.
        #[error("a second rule named {0}")]
        Twice(String),
        /// A name no rule and no type of the prelude has.
        #[error("{0}, which no rule defines")]
        Undefined(String),
        /// A rule that names itself, through others or at once.
        #[error("{0}, which is defined through itself")]
        Recursive(String),
        /// A string without a bound on its length.
        #[error("a string without .size")]
        UnboundedString,
        /// An integer without a range.
        #[error("an integer without a range")]
        UnboundedInteger,
        /// A list without an upper bound.
        #[error("a list without an upper bound on its count")]
        UnboundedList,
        /// An integer outside what CBOR's 64-bit integers and Chromium's
        /// `cbor::Value`, which holds `int64_t`, both hold.
        #[error("an integer outside -2^63..2^63-1")]
        OutOfRange,
        /// A member without a name, in a record.
        #[error("a member without a name")]
        Unnamed,
        /// Two members of one name in a record, or two values of one name or
        /// of one number in an enumeration.
        #[error("{0} twice")]
        Repeated(String),
        /// A choice whose alternatives are not each a record of a kind of its
        /// own, nor one type and `null`.
        #[error("a choice of other than records each of a kind of its own, or of a type and null")]
        Choice,
        /// A kind that is no unsigned integer, or one given twice in a choice.
        #[error("the kind {0}, which is negative or given twice")]
        Kind(i128),
        /// A construct the model takes nowhere: a control's argument that is no
        /// integer or range, an `.le` on a string, a list or an optional
        /// directly inside another, an array where a list of one member is
        /// meant.
        #[error("{0}")]
        Shape(&'static str),
        /// A name the generated code cannot carry: not `kebab-case` of words
        /// each begun with a letter ([`crate::naming::is_plain`]), or one that
        /// is a keyword of Rust or C++ or a name the generated code itself
        /// defines, said as the code says it, or a type's whose last word is
        /// `error`, which names a module's own error alone.
        #[error("the name {0}, which is no plain kebab-case or is reserved in the generated code")]
        Name(String),
        /// A message nested deeper, at its most, than Chromium's reader and
        /// writer of CBOR take by default ([`MOST_DEPTH`]).
        #[error("{name} nests {depth} arrays deep, more than the {MOST_DEPTH} Chromium's CBOR takes")]
        TooDeep {
            /// The message.
            name: String,
            /// Its deepest nesting.
            depth: u8,
        },
        /// A name resolved through more than [`MOST_THROUGH`] others.
        #[error("{0}, resolved through more than {MOST_THROUGH} names")]
        Chain(String),
        /// A rule the options name as a secret that is no text string: a secret
        /// is held as text alone, and named where it is the text itself, never
        /// an optional or a list of it.
        #[error("{0}, named as a secret, is no text string")]
        Confidential(String),
        /// A rule the options name as public that is no text or byte string,
        /// or that names a secret.
        #[error("{0}, named as public, is no text or byte string, or is a secret")]
        Public(String),
        /// A message that may name more descriptors than one `sendmsg(2)`
        /// carries ([`crate::MOST_DESCRIPTORS`] and one).
        #[error("{name} may name {most} descriptors, more than the {} one message carries", u64::from(crate::MOST_DESCRIPTORS) + 1)]
        TooManyDescriptors {
            /// The message.
            name: String,
            /// Its most descriptors.
            most: u64,
        },
        /// A message longer, at its most, than the options allow.
        #[error("{name} may take {most} bytes encoded, more than the {bound} a message may")]
        TooLong {
            /// The message.
            name: String,
            /// Its most bytes.
            most: u64,
            /// The bound.
            bound: u64,
        },
    }
}

/// The definitions of a schema, by name, in the order the schema has them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Model {
    /// Every record, choice and enumeration, in the schema's order.
    pub definitions: Vec<Definition>,
}

impl Model {
    /// The definition named `name`.
    #[must_use]
    pub fn definition(&self, name: &str) -> Option<&Definition> {
        self.definitions
            .iter()
            .find(|definition| definition.name == name)
    }

    /// The record named `name`; none where no record is so named.
    #[must_use]
    pub fn record(&self, name: &str) -> Option<&Record> {
        self.definitions
            .iter()
            .find_map(|definition| match &definition.kind {
                Kind::Record(record) if definition.name == name => Some(record),
                Kind::Record(_) | Kind::Choice(_) | Kind::Enumeration(_) => None,
            })
    }
}

/// A definition code is generated for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Definition {
    /// The rule's name.
    pub name: String,
    /// The comment lines above the rule.
    pub documentation: Vec<String>,
    /// What it is.
    pub kind: Kind,
    /// The most bytes a value of it takes, encoded.
    pub most: u64,
    /// The most arrays nested in a value of it, its own counted.
    pub depth: u8,
}

/// What a definition is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// An array of named members.
    Record(Record),
    /// One of several records.
    Choice(Vec<String>),
    /// One of several named integers.
    Enumeration(Vec<Value>),
}

/// An array of named members, the first a literal kind where it has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Its kind: the integer it begins with, where it is one alternative
    /// of a choice.
    pub kind: Option<u64>,
    /// Its fields, in order.
    pub fields: Vec<Field>,
}

/// A named member of a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// Its name.
    pub name: String,
    /// The comment lines above it.
    pub documentation: Vec<String>,
    /// Its shape.
    pub shape: Shape,
}

/// A named value of an enumeration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    /// Its name.
    pub name: String,
    /// The comment lines above it.
    pub documentation: Vec<String>,
    /// Its number.
    pub number: u64,
}

/// The shape of a member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shape {
    /// An integer from `low` to `high`.
    Integer {
        /// The lowest.
        low: i64,
        /// The highest.
        high: i64,
    },
    /// `true` or `false`.
    Bool,
    /// A text string of `least` to `most` bytes of UTF-8.
    Text {
        /// The fewest bytes.
        least: u64,
        /// The most bytes.
        most: u64,
        /// Whose it is.
        holding: Holding,
    },
    /// A byte string of `least` to `most` bytes.
    Bytes {
        /// The fewest bytes.
        least: u64,
        /// The most bytes.
        most: u64,
        /// Whose it is.
        holding: Holding,
    },
    /// A secret text string of `least` to `most` bytes of UTF-8: its rule
    /// is named a secret.
    Secret {
        /// The fewest bytes.
        least: u64,
        /// The most bytes.
        most: u64,
    },
    /// An index into the descriptors beside the message, of the kind its
    /// rule names: each descriptor member of a message, in the order they
    /// come, is the next index from 0.
    Descriptor(String),
    /// `least` to `most` of a shape.
    List {
        /// What each is.
        item: Box<Self>,
        /// The fewest.
        least: u64,
        /// The most.
        most: u64,
    },
    /// A shape, or `null`.
    Optional(Box<Self>),
    /// A record, choice or enumeration, by its name.
    Named(String),
}

impl Shape {
    /// Whether it is a secret: alone, optional or in a list.
    fn secret(&self) -> bool {
        match self {
            Self::Secret { .. } => true,
            Self::Optional(inner) | Self::List { item: inner, .. } => inner.secret(),
            Self::Integer { .. }
            | Self::Bool
            | Self::Text { .. }
            | Self::Bytes { .. }
            | Self::Descriptor(_)
            | Self::Named(_) => false,
        }
    }
}

/// The line the documentation of a member that holds a secret ends with.
pub const SECRET_NOTE: &str = "A secret: wipe it when it goes; never print or log it.";

/// Whose a text or byte string that is no secret is, as the options name
/// its rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holding {
    /// A person's, or what may be: an address they visit, a page's words,
    /// what they typed, a file's name. What is not named public is so.
    Personal,
    /// Nothing of a person's: its rule is named public.
    Public,
}

/// The most bytes the head of an item with the argument `argument` takes
/// (RFC 8949 section 3: one byte, and one, two, four or eight after it).
#[must_use]
pub const fn head(argument: u64) -> u64 {
    match argument {
        0..24 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// The model of `schema`.
///
/// # Errors
///
/// What keeps the rules from making one, at its place.
pub fn model(schema: &Schema, options: &Options<'_>) -> Result<Model, Unmodelled> {
    let mut rules = BTreeMap::new();
    for rule in &schema.rules {
        if rules.insert(rule.name.as_str(), rule).is_some() {
            return Err(Unmodelled {
                at: rule.at,
                what: Gap::Twice(rule.name.clone()),
            });
        }
    }
    let modeller = Modeller { rules, options };
    let mut definitions = Vec::new();
    for rule in &schema.rules {
        if let Some(kind) = modeller.definition(rule)? {
            let said = upper_camel(&rule.name);
            // A type named for an error is the module's own error, never a
            // message's (C-ERROR-3).
            if said.ends_with("Error") {
                return Err(gap(rule.at, Gap::Name(rule.name.clone())));
            }
            nameable(rule.at, &rule.name, &said, RESERVED_TYPES)?;
            definitions.push(Definition {
                name: rule.name.clone(),
                documentation: rule.documentation.clone(),
                kind,
                most: 0,
                depth: 0,
            });
        }
    }
    let mut model = Model { definitions };
    measured(&mut model, schema, options)?;
    Ok(model)
}

/// The rules, and what they are modelled with.
#[derive(Debug)]
struct Modeller<'a> {
    /// Every rule by its name.
    rules: BTreeMap<&'a str, &'a Rule>,
    /// The options.
    options: &'a Options<'a>,
}

/// A refusal at `at`.
const fn gap(at: Location, what: Gap) -> Unmodelled {
    Unmodelled { at, what }
}

/// `name`, said in the generated code as `said`, where it is plain and
/// `said` is none of `reserved`.
fn nameable(at: Location, name: &str, said: &str, reserved: &[&str]) -> Result<(), Unmodelled> {
    if is_plain(name) && !reserved.contains(&said) {
        Ok(())
    } else {
        Err(gap(at, Gap::Name(name.to_owned())))
    }
}

/// Where `definition` begins, where the text says.
fn place(definition: &Type, otherwise: Location) -> Location {
    match definition {
        Type::Name { at, .. }
        | Type::Controlled { at, .. }
        | Type::Array { at, .. }
        | Type::Enumeration { at, .. } => *at,
        Type::Choice(alternatives) => alternatives
            .first()
            .map_or(otherwise, |first| place(first, otherwise)),
        Type::Integer(_) | Type::Range { .. } => otherwise,
    }
}

impl Modeller<'_> {
    /// What `rule` defines, or none where it is an alias, resolved where it
    /// is named.
    fn definition(&self, rule: &Rule) -> Result<Option<Kind>, Unmodelled> {
        let at = rule.at;
        match &rule.definition {
            Type::Array { members, .. } => Ok(Some(Kind::Record(self.record(members)?))),
            Type::Enumeration { values, .. } => {
                let mut names = BTreeSet::new();
                let mut numbers = BTreeSet::new();
                let mut made = Vec::new();
                for value in values {
                    let number =
                        u64::try_from(value.value).map_err(|_| gap(value.at, Gap::OutOfRange))?;
                    if number > i64::MAX.cast_unsigned() {
                        return Err(gap(value.at, Gap::OutOfRange));
                    }
                    nameable(value.at, &value.name, &upper_camel(&value.name), &["Self"])?;
                    if !names.insert(value.name.as_str()) {
                        return Err(gap(value.at, Gap::Repeated(value.name.clone())));
                    }
                    if !numbers.insert(number) {
                        return Err(gap(value.at, Gap::Repeated(number.to_string())));
                    }
                    made.push(Value {
                        name: value.name.clone(),
                        documentation: value.documentation.clone(),
                        number,
                    });
                }
                Ok(Some(Kind::Enumeration(made)))
            }
            Type::Choice(alternatives) if optional(alternatives).is_none() => {
                Ok(Some(Kind::Choice(self.choice(alternatives, at)?)))
            }
            other => {
                // An alias: its shape, and what the options name it as
                // holding, checked once here, and resolved where it is
                // named.
                let shape = self.shape(other, at, &mut Vec::new())?;
                self.held(&rule.name, shape, at)?;
                Ok(None)
            }
        }
    }

    /// The record of `members`.
    fn record(&self, members: &[Member]) -> Result<Record, Unmodelled> {
        let mut kind = None;
        let mut fields = Vec::new();
        let mut names = BTreeSet::new();
        for (index, member) in members.iter().enumerate() {
            if index == 0
                && member.name.is_none()
                && let Type::Integer(value) = member.definition
            {
                let value = u64::try_from(value)
                    .ok()
                    .filter(|value| *value <= i64::MAX.cast_unsigned())
                    .ok_or_else(|| gap(member.at, Gap::Kind(value)))?;
                kind = Some(value);
                continue;
            }
            let Some(name) = &member.name else {
                return Err(gap(member.at, Gap::Unnamed));
            };
            nameable(member.at, name, &snake(name), RESERVED_MEMBERS)?;
            if !names.insert(name.as_str()) {
                return Err(gap(member.at, Gap::Repeated(name.clone())));
            }
            let shape = self.member_shape(member)?;
            let mut documentation = member.documentation.clone();
            if shape.secret() {
                // Both generators write it, so that the C++ that holds the
                // secret in a plain string is told what it owes it.
                if documentation.iter().all(String::is_empty) {
                    documentation = vec![format!("Its `{name}`.")];
                }
                documentation.push(SECRET_NOTE.to_owned());
            }
            fields.push(Field {
                name: name.clone(),
                documentation,
                shape,
            });
        }
        Ok(Record { kind, fields })
    }

    /// The shape of `member`, its occurrence taken in: `?` is refused, as a
    /// member of an array cannot be left out without moving every member
    /// after it; `n*m` is a list.
    fn member_shape(&self, member: &Member) -> Result<Shape, Unmodelled> {
        let shape = self.shape(&member.definition, member.at, &mut Vec::new())?;
        match member.occurrence {
            Occurrence::Once => Ok(shape),
            Occurrence::Optional => Err(gap(
                member.at,
                Gap::Shape("an optional member of an array: write `name: type / null`"),
            )),
            Occurrence::Repeated { most: None, .. } => Err(gap(member.at, Gap::UnboundedList)),
            Occurrence::Repeated { .. } => Err(gap(
                member.at,
                Gap::Shape("a repeated member of a record: write `name: [least*most type]`"),
            )),
        }
    }

    /// The records of a choice, each of a kind of its own.
    fn choice(&self, alternatives: &[Type], at: Location) -> Result<Vec<String>, Unmodelled> {
        let mut names = Vec::new();
        let mut kinds = BTreeSet::new();
        for alternative in alternatives {
            let Type::Name { name, at } = alternative else {
                return Err(gap(place(alternative, at), Gap::Choice));
            };
            let rule = self.rule(name, *at)?;
            let Type::Array { members, .. } = &rule.definition else {
                return Err(gap(*at, Gap::Choice));
            };
            let record = self.record(members)?;
            let Some(kind) = record.kind else {
                return Err(gap(*at, Gap::Choice));
            };
            if !kinds.insert(kind) {
                return Err(gap(rule.at, Gap::Kind(i128::from(kind))));
            }
            names.push(name.clone());
        }
        Ok(names)
    }

    /// The rule named `name`.
    fn rule(&self, name: &str, at: Location) -> Result<&Rule, Unmodelled> {
        self.rules
            .get(name)
            .copied()
            .ok_or_else(|| gap(at, Gap::Undefined(name.to_owned())))
    }

    /// The shape `definition` gives a member; `through` the aliases being
    /// resolved, to find one that names itself.
    fn shape(
        &self,
        definition: &Type,
        at: Location,
        through: &mut Vec<String>,
    ) -> Result<Shape, Unmodelled> {
        match definition {
            Type::Name { name, at } => self.named(name, *at, through),
            Type::Range { low, high } => Ok(Shape::Integer {
                low: integer(*low, at)?,
                high: integer(*high, at)?,
            }),
            Type::Integer(value) => {
                let value = integer(*value, at)?;
                Ok(Shape::Integer {
                    low: value,
                    high: value,
                })
            }
            Type::Controlled {
                target,
                control,
                argument,
                at,
            } => controlled(target, *control, argument, *at),
            Type::Array { members, at } => {
                // A list: one member, repeated a bounded number of times.
                let [member] = members.as_slice() else {
                    return Err(gap(
                        *at,
                        Gap::Shape("an array type that is no list of one member"),
                    ));
                };
                let Occurrence::Repeated { least, most } = member.occurrence else {
                    return Err(gap(
                        *at,
                        Gap::Shape("an array type that is no list of one member"),
                    ));
                };
                let Some(most) = most else {
                    return Err(gap(member.at, Gap::UnboundedList));
                };
                let item = self.shape(&member.definition, member.at, through)?;
                if matches!(item, Shape::List { .. } | Shape::Optional(_)) {
                    return Err(gap(
                        member.at,
                        Gap::Shape("a list of lists or of optionals"),
                    ));
                }
                Ok(Shape::List {
                    item: Box::new(item),
                    least,
                    most,
                })
            }
            Type::Choice(alternatives) => {
                let Some(inner) = optional(alternatives) else {
                    return Err(gap(place(definition, at), Gap::Shape(INSIDE_A_MEMBER)));
                };
                let inner = self.shape(inner, at, through)?;
                if matches!(inner, Shape::Optional(_)) {
                    return Err(gap(at, Gap::Shape("an optional of an optional")));
                }
                Ok(Shape::Optional(Box::new(inner)))
            }
            Type::Enumeration { .. } => {
                Err(gap(place(definition, at), Gap::Shape(INSIDE_A_MEMBER)))
            }
        }
    }

    /// The shape a name gives: a prelude type, an alias resolved, or a
    /// record, choice or enumeration by its name.
    fn named(
        &self,
        name: &str,
        at: Location,
        through: &mut Vec<String>,
    ) -> Result<Shape, Unmodelled> {
        match name {
            "bool" => return Ok(Shape::Bool),
            "tstr" | "text" | "bstr" | "bytes" => return Err(gap(at, Gap::UnboundedString)),
            "uint" | "int" | "nint" => return Err(gap(at, Gap::UnboundedInteger)),
            "null" | "nil" => return Err(gap(at, Gap::Shape("null alone, which carries nothing"))),
            _ => {}
        }
        if self.options.descriptors.contains(&name) {
            self.rule(name, at)?;
            return Ok(Shape::Descriptor(name.to_owned()));
        }
        let rule = self.rule(name, at)?;
        match &rule.definition {
            Type::Array { .. } | Type::Enumeration { .. } => Ok(Shape::Named(name.to_owned())),
            Type::Choice(alternatives) if optional(alternatives).is_none() => {
                Ok(Shape::Named(name.to_owned()))
            }
            other => {
                if through.iter().any(|seen| seen == name) {
                    return Err(gap(at, Gap::Recursive(name.to_owned())));
                }
                if through.len() == MOST_THROUGH {
                    return Err(gap(at, Gap::Chain(name.to_owned())));
                }
                through.push(name.to_owned());
                let shape = self.shape(other, rule.at, through);
                through.pop();
                self.held(name, shape?, rule.at)
            }
        }
    }

    /// `shape`, the alias `name`'s at `at`, as what the options name it as
    /// holding makes it: a secret where it is a text string named a secret,
    /// public where it is a text or byte string named public, and as it is
    /// where it is named neither.
    fn held(&self, name: &str, shape: Shape, at: Location) -> Result<Shape, Unmodelled> {
        if self.options.confidential.contains(&name) {
            return match shape {
                Shape::Text { least, most, .. } => Ok(Shape::Secret { least, most }),
                // An alias of a secret's rule, itself named a secret.
                secret @ Shape::Secret { .. } => Ok(secret),
                _ => Err(gap(at, Gap::Confidential(name.to_owned()))),
            };
        }
        if self.options.public.contains(&name) {
            return match shape {
                Shape::Text { least, most, .. } => Ok(Shape::Text {
                    least,
                    most,
                    holding: Holding::Public,
                }),
                Shape::Bytes { least, most, .. } => Ok(Shape::Bytes {
                    least,
                    most,
                    holding: Holding::Public,
                }),
                _ => Err(gap(at, Gap::Public(name.to_owned()))),
            };
        }
        Ok(shape)
    }
}

/// The shape of `target` under `control`.
fn controlled(
    target: &Type,
    control: Control,
    argument: &Type,
    at: Location,
) -> Result<Shape, Unmodelled> {
    let (low, high) = match argument {
        Type::Integer(value) => (*value, *value),
        Type::Range { low, high } => (*low, *high),
        _ => {
            return Err(gap(
                at,
                Gap::Shape("a control whose argument is no integer or range"),
            ));
        }
    };
    let string = match target {
        Type::Name { name, .. } if matches!(name.as_str(), "tstr" | "text") => Some(true),
        Type::Name { name, .. } if matches!(name.as_str(), "bstr" | "bytes") => Some(false),
        _ => None,
    };
    match (control, string) {
        (Control::Size, Some(text)) => {
            let least = u64::try_from(low).map_err(|_| gap(at, Gap::OutOfRange))?;
            let most = u64::try_from(high).map_err(|_| gap(at, Gap::OutOfRange))?;
            // A person's until its rule is named otherwise.
            let holding = Holding::Personal;
            Ok(if text {
                Shape::Text {
                    least,
                    most,
                    holding,
                }
            } else {
                Shape::Bytes {
                    least,
                    most,
                    holding,
                }
            })
        }
        (Control::AtMost, None) => {
            let Type::Name { name, .. } = target else {
                return Err(gap(at, Gap::Shape(".le on other than uint")));
            };
            if name != "uint" || low != high {
                return Err(gap(
                    at,
                    Gap::Shape(".le on other than uint, or with a range"),
                ));
            }
            Ok(Shape::Integer {
                low: 0,
                high: integer(high, at)?,
            })
        }
        (Control::Size, None) => Err(gap(at, Gap::Shape(".size on other than a string"))),
        (Control::AtMost, Some(_)) => Err(gap(at, Gap::Shape(".le on a string"))),
    }
}

/// `value`, where CBOR's integers and `int64_t` both hold it.
fn integer(value: i128, at: Location) -> Result<i64, Unmodelled> {
    i64::try_from(value).map_err(|_| gap(at, Gap::OutOfRange))
}

/// The type `alternatives` make optional, where they are a type and
/// `null`, in either order.
fn optional(alternatives: &[Type]) -> Option<&Type> {
    match alternatives {
        // A guard is tried on each alternative of the pattern that matches.
        [inner, null] | [null, inner] if is_null(null) && !is_null(inner) => Some(inner),
        _ => None,
    }
}

/// Whether `definition` is `null`.
fn is_null(definition: &Type) -> bool {
    matches!(definition, Type::Name { name, .. } if name == "null" || name == "nil")
}

/// What a value takes at its most: bytes encoded, arrays nested, and
/// descriptors named.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Measure {
    /// The most bytes.
    most: u64,
    /// The deepest nesting.
    depth: u8,
    /// The most descriptors.
    descriptors: u64,
}

/// Each definition's most bytes and deepest nesting, computed in the order
/// of what each names; and every choice's records held to the options'
/// bound on a message.
fn measured(model: &mut Model, schema: &Schema, options: &Options<'_>) -> Result<(), Unmodelled> {
    let index: BTreeMap<String, usize> = model
        .definitions
        .iter()
        .enumerate()
        .map(|(at, definition)| (definition.name.clone(), at))
        .collect();
    let mut known: BTreeMap<String, Measure> = BTreeMap::new();
    let mut visiting = BTreeSet::new();
    for at in 0..model.definitions.len() {
        let name = model.definitions[at].name.clone();
        let measured = measure(model, &index, &name, &mut known, &mut visiting, schema, 0)?;
        model.definitions[at].most = measured.most;
        model.definitions[at].depth = measured.depth;
    }
    for definition in &model.definitions {
        if let Kind::Choice(records) = &definition.kind {
            for record in records {
                let Measure {
                    most,
                    depth,
                    descriptors,
                } = known.get(record).copied().unwrap_or_default();
                if depth > MOST_DEPTH {
                    return Err(gap(
                        rule_place(schema, record),
                        Gap::TooDeep {
                            name: record.clone(),
                            depth,
                        },
                    ));
                }
                if descriptors > u64::from(crate::MOST_DESCRIPTORS) + 1 {
                    return Err(gap(
                        rule_place(schema, record),
                        Gap::TooManyDescriptors {
                            name: record.clone(),
                            most: descriptors,
                        },
                    ));
                }
                if most > options.most_message {
                    let at = rule_place(schema, record);
                    return Err(gap(
                        at,
                        Gap::TooLong {
                            name: record.clone(),
                            most,
                            bound: options.most_message,
                        },
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Where the rule `name` stands.
fn rule_place(schema: &Schema, name: &str) -> Location {
    schema
        .rules
        .iter()
        .find(|rule| rule.name == name)
        .map_or(Location::UNKNOWN, |rule| rule.at)
}

/// What a value of the definition `name` takes at its most.
fn measure(
    model: &Model,
    index: &BTreeMap<String, usize>,
    name: &str,
    known: &mut BTreeMap<String, Measure>,
    visiting: &mut BTreeSet<String>,
    schema: &Schema,
    level: usize,
) -> Result<Measure, Unmodelled> {
    if let Some(found) = known.get(name) {
        return Ok(*found);
    }
    if level == MOST_THROUGH {
        return Err(gap(rule_place(schema, name), Gap::Chain(name.to_owned())));
    }
    if !visiting.insert(name.to_owned()) {
        return Err(gap(
            rule_place(schema, name),
            Gap::Recursive(name.to_owned()),
        ));
    }
    let definition = &model.definitions[index[name]];
    let measured = match &definition.kind {
        Kind::Enumeration(values) => Measure {
            most: values
                .iter()
                .map(|value| head(value.number))
                .max()
                .unwrap_or(1),
            ..Measure::default()
        },
        Kind::Choice(records) => {
            let mut taken = Measure::default();
            for record in records {
                let one = measure(model, index, record, known, visiting, schema, level + 1)?;
                taken.most = taken.most.max(one.most);
                taken.depth = taken.depth.max(one.depth);
                taken.descriptors = taken.descriptors.max(one.descriptors);
            }
            taken
        }
        Kind::Record(record) => {
            let count = record.fields.len() as u64 + u64::from(record.kind.is_some());
            let mut taken = Measure {
                most: head(count) + record.kind.map_or(0, head),
                ..Measure::default()
            };
            for field in &record.fields {
                let one = shape_measure(
                    model,
                    index,
                    &field.shape,
                    known,
                    visiting,
                    schema,
                    level + 1,
                )?;
                taken.most = taken.most.saturating_add(one.most);
                taken.depth = taken.depth.max(one.depth);
                taken.descriptors = taken.descriptors.saturating_add(one.descriptors);
            }
            taken.depth = taken.depth.saturating_add(1);
            taken
        }
    };
    visiting.remove(name);
    known.insert(name.to_owned(), measured);
    Ok(measured)
}

/// What a value of `shape` takes at its most.
fn shape_measure(
    model: &Model,
    index: &BTreeMap<String, usize>,
    shape: &Shape,
    known: &mut BTreeMap<String, Measure>,
    visiting: &mut BTreeSet<String>,
    schema: &Schema,
    level: usize,
) -> Result<Measure, Unmodelled> {
    let only = |most| Measure {
        most,
        ..Measure::default()
    };
    Ok(match shape {
        Shape::Integer { low, high } => {
            let below = if *low < 0 {
                head((-1 - *low).cast_unsigned())
            } else {
                1
            };
            let above = if *high >= 0 {
                head(high.cast_unsigned())
            } else {
                1
            };
            only(below.max(above))
        }
        Shape::Bool => only(1),
        Shape::Text { most, .. } | Shape::Bytes { most, .. } | Shape::Secret { most, .. } => {
            only(head(*most).saturating_add(*most))
        }
        Shape::Descriptor(_) => Measure {
            most: head(u64::from(crate::MOST_DESCRIPTORS)),
            descriptors: 1,
            ..Measure::default()
        },
        Shape::List { item, most, .. } => {
            let one = shape_measure(model, index, item, known, visiting, schema, level)?;
            Measure {
                most: head(*most).saturating_add(one.most.saturating_mul(*most)),
                depth: one.depth.saturating_add(1),
                descriptors: one.descriptors.saturating_mul(*most),
            }
        }
        Shape::Optional(inner) => {
            shape_measure(model, index, inner, known, visiting, schema, level)?
        }
        Shape::Named(name) => measure(model, index, name, known, visiting, schema, level)?,
    })
}

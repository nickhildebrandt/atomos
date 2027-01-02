// SPDX-License-Identifier: Apache-2.0

//! A setting's value as a program holds it, held to its definition's kind
//! and bounds, and the typed handles a program reads and changes a setting
//! by: [`Setting`] for every setting, [`Preference`] for a person's alone,
//! the one that has a change. A handle of the wrong level or type is no
//! constant:
//!
//! ```compile_fail,E0080
//! use atomos_gettext::Message;
//! use atomos_preferences_model::{
//!     Applies, Constant, DecidedBy, Definition, Evidence, Kind, Preference, Product,
//! };
//!
//! const FIXED: Definition = Definition {
//!     name: "ciphers_strict",
//!     kind: Kind::Boolean,
//!     summary: Message::new("Only the strict ciphers"),
//!     decided_by: DecidedBy::Product(Product {
//!         standard: Constant::Boolean(true),
//!         source: Evidence::cryptography("TLS 1.3 only"),
//!         reason: "Every peer atomos speaks to has TLS 1.3.",
//!     }),
//!     applies: Applies::ProgramStart,
//! };
//! const CHANGED: Preference<bool> = Preference::new(&FIXED);
//! ```
//!
//! Nor is a change of a project's setting, which the project's module
//! computes at build:
//!
//! ```compile_fail,E0080
//! use atomos_gettext::Message;
//! use atomos_preferences_model::{
//!     Applies, Constant, DecidedBy, Definition, Kind, Preference, Project,
//! };
//!
//! const CHANNEL: Definition = Definition {
//!     name: "channel",
//!     kind: Kind::Choice { choices: &["stable", "testing"] },
//!     summary: Message::new("The update channel"),
//!     decided_by: DecidedBy::Project(Project {
//!         initial: Some(Constant::Choice("stable")),
//!     }),
//!     applies: Applies::MachineStart,
//! };
//! const CHANGED: Preference<atomos_preferences_model::Word> = Preference::new(&CHANNEL);
//! ```
//!
//! nor of a machine's, which its one writer changes:
//!
//! ```compile_fail,E0080
//! use atomos_gettext::Message;
//! use atomos_preferences_model::{
//!     Applies, Bound, DecidedBy, Definition, Kind, Machine, Preference,
//! };
//!
//! const ZONE: Definition = Definition {
//!     name: "time_zone",
//!     kind: Kind::Text { length: 64 },
//!     summary: Message::new("The machine's time zone"),
//!     decided_by: DecidedBy::Machine(Machine {
//!         bound: Bound::Tzdata,
//!         admitted_by: "D-20261228-0305-9",
//!     }),
//!     applies: Applies::Live,
//! };
//! const CHANGED: Preference<String> = Preference::new(&ZONE);
//! ```
//!
//! Its compiling twin, a person's setting:
//!
//! ```
//! use atomos_gettext::Message;
//! use atomos_preferences_model::{
//!     Admission, Applies, Constant, DecidedBy, Definition, Evidence, Kind, Person, Preference,
//!     Serves, Travels, Way,
//! };
//!
//! const DARK: Definition = Definition {
//!     name: "dark",
//!     kind: Kind::Boolean,
//!     summary: Message::new("Dark appearance"),
//!     decided_by: DecidedBy::Person(Person {
//!         initial: Constant::Boolean(false),
//!         source: Evidence::gnome("50"),
//!         travels: Travels::Yes,
//!         serves: Serves::Way(Way::Work),
//!         admitted_by: Admission::Record("0410"),
//!         private: false,
//!         executes: false,
//!         command_only: None,
//!         offer: None,
//!     }),
//!     applies: Applies::Live,
//! };
//! const CHANGED: Preference<bool> = Preference::new(&DARK);
//! assert_eq!(CHANGED.definition().name, "dark");
//! ```
//!
//! No secret is a setting's value: the trait is sealed, so no type of
//! another crate -- atomos-secret's boxes among them -- is a [`Typed`]
//! (the coordinator's condition (b) of 2026-12-26).
//!
//! ```compile_fail,E0277
//! use atomos_preferences_model::{Definition, Setting};
//!
//! /// A secret's box, as another crate holds one.
//! struct Buffer(Vec<u8>);
//!
//! fn handle(definition: &'static Definition) -> Setting<Buffer> {
//!     Setting::new(definition)
//! }
//! ```

use std::fmt;
use std::marker::PhantomData;

use crate::definition::{Constant, Definition, Kind, Type};

/// A setting's value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// A boolean.
    Boolean(bool),
    /// A signed integer.
    Integer(i64),
    /// An unsigned integer.
    Unsigned(u64),
    /// A finite floating-point number.
    Float(f64),
    /// A text.
    Text(String),
    /// One of a choice's words.
    Choice(String),
    /// A list of texts.
    TextList(Vec<String>),
    /// A record's fields, in its definition's order.
    Record(Vec<Value>),
    /// A picture by its object's name, or none.
    Picture(Option<ObjectName>),
}

/// The name of a picture's object in the program's own directory: the
/// lower-case hexadecimal SHA-256 of its bytes, so that it names the same
/// picture on every device.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectName(String);

/// The digits of an object's name.
const OBJECT_NAME_DIGITS: usize = 64;

impl ObjectName {
    /// The name `text` is, where it is one: 64 lower-case hexadecimal
    /// digits.
    #[must_use]
    pub fn new(text: &str) -> Option<Self> {
        (text.len() == OBJECT_NAME_DIGITS
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
        .then(|| Self(text.to_owned()))
    }

    /// The name of the object whose SHA-256 is `digest`.
    #[must_use]
    pub fn of_digest(digest: &[u8; 32]) -> Self {
        Self(atomos_hexadecimal::encode(digest))
    }

    /// The name, as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ObjectName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Value {
    /// The value a declaration's constant writes, where it is one: a
    /// float that is not finite is none.
    #[must_use]
    pub fn of(constant: &Constant) -> Option<Self> {
        Some(match *constant {
            Constant::Boolean(value) => Self::Boolean(value),
            Constant::Integer(value) => Self::Integer(value),
            Constant::Unsigned(value) => Self::Unsigned(value),
            Constant::Float(value) => {
                if !value.is_finite() {
                    return None;
                }
                Self::Float(value)
            }
            Constant::Text(value) => Self::Text(value.to_owned()),
            Constant::Choice(value) => Self::Choice(value.to_owned()),
            Constant::TextList(values) => {
                Self::TextList(values.iter().map(|&value| value.to_owned()).collect())
            }
            Constant::Record(fields) => {
                Self::Record(fields.iter().map(Self::of).collect::<Option<_>>()?)
            }
            Constant::NoPicture => Self::Picture(None),
        })
    }

    /// Its type.
    #[must_use]
    pub const fn type_of(&self) -> Type {
        match self {
            Self::Boolean(_) => Type::Boolean,
            Self::Integer(_) => Type::Integer,
            Self::Unsigned(_) => Type::Unsigned,
            Self::Float(_) => Type::Float,
            Self::Text(_) => Type::Text,
            Self::Choice(_) => Type::Choice,
            Self::TextList(_) => Type::TextList,
            Self::Record(_) => Type::Record,
            Self::Picture(_) => Type::Picture,
        }
    }
}

atomos_error::error! {
    /// Why a value is not one of a kind.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Refusal {
        /// It is of another type.
        #[error("a value of another type")]
        Type,
        /// It is outside the kind's range.
        #[error("a value outside its range")]
        Range,
        /// A text is longer than the kind admits.
        #[error("a text longer than its bound")]
        Length,
        /// A list holds more items than the kind admits.
        #[error("a list longer than its bound")]
        Items,
        /// A word that is none of the choices.
        #[error("a word that is none of its choices")]
        Choice,
        /// A record of other fields than the kind's.
        #[error("a record of other fields")]
        Fields,
    }
}

/// Why `value` is no value of `kind`, none where it is one.
#[must_use]
pub fn refusal(kind: &Kind, value: &Value) -> Option<Refusal> {
    let within = |inside: bool| (!inside).then_some(Refusal::Range);
    match (kind, value) {
        (Kind::Boolean, Value::Boolean(_)) | (Kind::Picture, Value::Picture(_)) => None,
        (Kind::Integer { minimum, maximum }, Value::Integer(value)) => {
            within((minimum..=maximum).contains(&value))
        }
        (Kind::Unsigned { minimum, maximum }, Value::Unsigned(value)) => {
            within((minimum..=maximum).contains(&value))
        }
        (Kind::Float { minimum, maximum }, Value::Float(value)) => {
            within(value.is_finite() && (minimum..=maximum).contains(&value))
        }
        (Kind::Text { length }, Value::Text(text)) => {
            (text.len() > *length).then_some(Refusal::Length)
        }
        (Kind::Choice { choices }, Value::Choice(word)) => {
            (!choices.contains(&word.as_str())).then_some(Refusal::Choice)
        }
        (Kind::TextList { items, length }, Value::TextList(texts)) => {
            if texts.len() > *items {
                Some(Refusal::Items)
            } else {
                texts
                    .iter()
                    .any(|text| text.len() > *length)
                    .then_some(Refusal::Length)
            }
        }
        (Kind::Record { fields }, Value::Record(values)) => {
            if fields.len() == values.len() {
                fields
                    .iter()
                    .zip(values)
                    .find_map(|(field, value)| refusal(field.kind, value))
            } else {
                Some(Refusal::Fields)
            }
        }
        _ => Some(Refusal::Type),
    }
}

/// The sealing of [`Typed`]: no type outside this crate is a setting's
/// value.
mod sealed {
    /// Implemented by the types of this crate a setting's value is held
    /// in, and no other.
    pub trait Sealed {}
}

/// A type a setting's value is read as and written from, one for each
/// [`Type`]. Sealed: a secret's box, or any type of another crate, is none
/// (the coordinator's condition (b) of 2026-12-26).
pub trait Typed: sealed::Sealed + Sized {
    /// The type of the values it holds.
    const TYPE: Type;

    /// The value as this type, where it is of it.
    fn from_value(value: &Value) -> Option<Self>;

    /// The value it is.
    fn into_value(self) -> Value;
}

/// A choice's word, as [`Kind::Choice`]'s values are read and written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word(pub String);

/// A record's fields, as [`Kind::Record`]'s values are read and written.
#[derive(Debug, Clone, PartialEq)]
pub struct Fields(pub Vec<Value>);

/// A picture, or none, as [`Kind::Picture`]'s values are read and
/// written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picture(pub Option<ObjectName>);

impl sealed::Sealed for bool {}

/// A setting of [`Type::Boolean`], read as the boolean.
impl Typed for bool {
    const TYPE: Type = Type::Boolean;

    fn from_value(value: &Value) -> Option<Self> {
        match value {
            Value::Boolean(value) => Some(*value),
            _ => None,
        }
    }

    fn into_value(self) -> Value {
        Value::Boolean(self)
    }
}

impl sealed::Sealed for i64 {}

/// A setting of [`Type::Integer`], read as the signed integer.
impl Typed for i64 {
    const TYPE: Type = Type::Integer;

    fn from_value(value: &Value) -> Option<Self> {
        match value {
            Value::Integer(value) => Some(*value),
            _ => None,
        }
    }

    fn into_value(self) -> Value {
        Value::Integer(self)
    }
}

impl sealed::Sealed for u64 {}

/// A setting of [`Type::Unsigned`], read as the unsigned integer.
impl Typed for u64 {
    const TYPE: Type = Type::Unsigned;

    fn from_value(value: &Value) -> Option<Self> {
        match value {
            Value::Unsigned(value) => Some(*value),
            _ => None,
        }
    }

    fn into_value(self) -> Value {
        Value::Unsigned(self)
    }
}

impl sealed::Sealed for f64 {}

/// A setting of [`Type::Float`], read as the floating-point number.
impl Typed for f64 {
    const TYPE: Type = Type::Float;

    fn from_value(value: &Value) -> Option<Self> {
        match value {
            Value::Float(value) => Some(*value),
            _ => None,
        }
    }

    fn into_value(self) -> Value {
        Value::Float(self)
    }
}

impl sealed::Sealed for String {}

/// A setting of [`Type::Text`], read as the text.
impl Typed for String {
    const TYPE: Type = Type::Text;

    fn from_value(value: &Value) -> Option<Self> {
        match value {
            Value::Text(value) => Some(value.clone()),
            _ => None,
        }
    }

    fn into_value(self) -> Value {
        Value::Text(self)
    }
}

impl sealed::Sealed for Word {}

/// A setting of [`Type::Choice`], read as the choice's word.
impl Typed for Word {
    const TYPE: Type = Type::Choice;

    fn from_value(value: &Value) -> Option<Self> {
        match value {
            Value::Choice(value) => Some(Word(value.clone())),
            _ => None,
        }
    }

    fn into_value(self) -> Value {
        Value::Choice(self.0)
    }
}

impl sealed::Sealed for Vec<String> {}

/// A setting of [`Type::TextList`], read as the list of texts.
impl Typed for Vec<String> {
    const TYPE: Type = Type::TextList;

    fn from_value(value: &Value) -> Option<Self> {
        match value {
            Value::TextList(value) => Some(value.clone()),
            _ => None,
        }
    }

    fn into_value(self) -> Value {
        Value::TextList(self)
    }
}

impl sealed::Sealed for Fields {}

/// A setting of [`Type::Record`], read as the record's fields.
impl Typed for Fields {
    const TYPE: Type = Type::Record;

    fn from_value(value: &Value) -> Option<Self> {
        match value {
            Value::Record(value) => Some(Fields(value.clone())),
            _ => None,
        }
    }

    fn into_value(self) -> Value {
        Value::Record(self.0)
    }
}

impl sealed::Sealed for Picture {}

/// A setting of [`Type::Picture`], read as the picture.
impl Typed for Picture {
    const TYPE: Type = Type::Picture;

    fn from_value(value: &Value) -> Option<Self> {
        match value {
            Value::Picture(value) => Some(Picture(value.clone())),
            _ => None,
        }
    }

    fn into_value(self) -> Value {
        Value::Picture(self.0)
    }
}

/// A setting of any level, read as `T`.
#[derive(Debug)]
pub struct Setting<T> {
    /// Its definition.
    definition: &'static Definition,
    /// The type it is read as.
    typed: PhantomData<fn() -> T>,
}

impl<T> Clone for Setting<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Setting<T> {}

impl<T: Typed> Setting<T> {
    /// The handle of `definition`, read as `T`.
    ///
    /// # Panics
    ///
    /// Where `T` is not the definition's type: in a constant, the
    /// compiler's error.
    #[must_use]
    pub const fn new(definition: &'static Definition) -> Self {
        assert!(
            definition.kind.type_of() as u8 == T::TYPE as u8,
            "a setting is read as its own type"
        );
        Self {
            definition,
            typed: PhantomData,
        }
    }

    /// Its definition.
    #[must_use]
    pub const fn definition(self) -> &'static Definition {
        self.definition
    }
}

/// A person's setting, read as `T` and changed by the person: the one
/// handle the library's change takes.
#[derive(Debug)]
pub struct Preference<T> {
    /// The setting.
    setting: Setting<T>,
}

impl<T> Clone for Preference<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Preference<T> {}

impl<T: Typed> Preference<T> {
    /// The handle of `definition`, a person's setting, read as `T`.
    ///
    /// # Panics
    ///
    /// Where the definition is no person's setting, or `T` is not its
    /// type: in a constant, the compiler's error.
    #[must_use]
    pub const fn new(definition: &'static Definition) -> Self {
        assert!(
            matches!(definition.decided_by, crate::DecidedBy::Person(_)),
            "only a person's setting is changed"
        );
        Self {
            setting: Setting::new(definition),
        }
    }

    /// The setting, to read.
    #[must_use]
    pub const fn setting(self) -> Setting<T> {
        self.setting
    }

    /// Its definition.
    #[must_use]
    pub const fn definition(self) -> &'static Definition {
        self.setting.definition
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Fields, ObjectName, Picture, Preference, Refusal, Setting, Typed, Value, Word, refusal,
    };
    use crate::Constant;
    use crate::tests::definition;

    /// Each kind takes its values within its bounds and refuses the others,
    /// each with its reason.
    ///
    /// Verifies: REQ-PREFERENCES-3. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn each_kind_takes_its_values_and_refuses_the_others_with_the_reason() {
        let cases: [(&str, Value, Option<Refusal>); 22] = [
            ("dark", Value::Boolean(true), None),
            ("dark", Value::Integer(1), Some(Refusal::Type)),
            ("offset", Value::Integer(-10), None),
            ("offset", Value::Integer(11), Some(Refusal::Range)),
            ("repeat_delay", Value::Unsigned(2000), None),
            ("repeat_delay", Value::Unsigned(99), Some(Refusal::Range)),
            ("text_scale", Value::Float(3.0), None),
            ("text_scale", Value::Float(f64::NAN), Some(Refusal::Range)),
            ("greeting", Value::Text("x".repeat(16)), None),
            (
                "greeting",
                Value::Text("x".repeat(17)),
                Some(Refusal::Length),
            ),
            ("accent", Value::Choice("teal".into()), None),
            ("accent", Value::Choice("red".into()), Some(Refusal::Choice)),
            ("recent", Value::TextList(vec!["a".into(); 4]), None),
            (
                "recent",
                Value::TextList(vec!["a".into(); 5]),
                Some(Refusal::Items),
            ),
            (
                "recent",
                Value::TextList(vec!["a".repeat(33)]),
                Some(Refusal::Length),
            ),
            (
                "window",
                Value::Record(vec![Value::Unsigned(1), Value::Unsigned(10_000)]),
                None,
            ),
            (
                "window",
                Value::Record(vec![Value::Unsigned(1)]),
                Some(Refusal::Fields),
            ),
            (
                "window",
                Value::Record(vec![Value::Unsigned(0), Value::Unsigned(1)]),
                Some(Refusal::Range),
            ),
            ("background", Value::Picture(None), None),
            (
                "background",
                Value::Text(String::new()),
                Some(Refusal::Type),
            ),
            ("layout", Value::Text("de".into()), None),
            ("layout", Value::Boolean(false), Some(Refusal::Type)),
        ];
        for (name, value, refused) in cases {
            assert_eq!(
                refusal(&definition(name).kind, &value),
                refused,
                "{name} {value:?}"
            );
        }
    }

    /// A picture's object is named by the 64 hexadecimal digits of its
    /// SHA-256, and by nothing else.
    ///
    /// Verifies: REQ-PREFERENCES-16. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn an_object_is_named_by_its_digest_alone() {
        let name = ObjectName::of_digest(&[0xab; 32]);
        assert_eq!(name.as_str(), "ab".repeat(32));
        assert_eq!(name.to_string(), "ab".repeat(32));
        assert_eq!(ObjectName::new(&"ab".repeat(32)), Some(name));
        for refused in [
            "AB".repeat(32),
            "ab".repeat(31),
            "g".repeat(64),
            "../x".into(),
        ] {
            assert_eq!(ObjectName::new(&refused), None, "{refused}");
        }
    }

    /// Each type reads the value it writes, and no value of another type.
    ///
    /// Verifies: REQ-PREFERENCES-3. Technique: round trip. Oracle: inverse.
    #[test]
    fn each_type_reads_what_it_writes_and_nothing_else() {
        fn round<T: Typed + Clone + PartialEq + std::fmt::Debug>(value: T) {
            let written = value.clone().into_value();
            assert_eq!(written.type_of(), T::TYPE);
            assert_eq!(T::from_value(&written), Some(value));
            let other = if T::TYPE == crate::Type::Boolean {
                Value::Integer(0)
            } else {
                Value::Boolean(false)
            };
            assert_eq!(T::from_value(&other), None);
        }
        round(true);
        round(-3_i64);
        round(3_u64);
        round(0.5_f64);
        round(String::from("text"));
        round(Word("teal".into()));
        round(vec![String::from("one")]);
        round(Fields(vec![Value::Unsigned(1)]));
        round(Picture(Some(ObjectName::of_digest(&[0; 32]))));
    }

    /// A constant is the value it writes; a float that is not finite is
    /// none.
    ///
    /// Verifies: REQ-PREFERENCES-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_constant_is_the_value_it_writes() {
        assert_eq!(Value::of(&Constant::Float(f64::INFINITY)), None);
        assert_eq!(
            Value::of(&Constant::Record(&[Constant::Float(f64::NAN)])),
            None
        );
        assert_eq!(
            Value::of(&Constant::TextList(&["a", "b"])),
            Some(Value::TextList(vec!["a".into(), "b".into()]))
        );
        assert_eq!(Value::of(&Constant::Unsigned(7)), Some(Value::Unsigned(7)));
        assert_eq!(Value::of(&Constant::Integer(-7)), Some(Value::Integer(-7)));
    }

    /// A handle is made only of its definition's type, and a change's
    /// handle only of a person's setting.
    ///
    /// Verifies: REQ-PREFERENCES-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_handle_is_made_of_its_own_type_and_a_change_s_of_a_person_s_setting() {
        let dark = Preference::<bool>::new(definition("dark"));
        assert_eq!(dark.definition().name, "dark");
        assert_eq!(dark.setting().definition().name, "dark");
        let copied = dark;
        assert_eq!(copied.definition().name, "dark");
        let fixed = Setting::<bool>::new(definition("strict_ciphers"));
        assert_eq!(fixed.definition().name, "strict_ciphers");
        let wrong_type = std::panic::catch_unwind(|| Setting::<u64>::new(definition("dark")));
        assert!(wrong_type.is_err());
        let not_the_persons =
            std::panic::catch_unwind(|| Preference::<bool>::new(definition("strict_ciphers")));
        assert!(not_the_persons.is_err());
    }

    /// A handle is cloned as it is copied.
    ///
    /// Verifies: REQ-PREFERENCES-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_handle_is_cloned_as_it_is_copied() {
        fn cloned<C: Clone>(handle: &C) -> C {
            handle.clone()
        }
        let dark = Preference::<bool>::new(definition("dark"));
        assert_eq!(cloned(&dark).definition().name, "dark");
        assert_eq!(cloned(&dark.setting()).definition().name, "dark");
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A D-Bus value: one of each type of [`Type`], an array holding the type
//! of its elements so that an empty one still says it.

use crate::names::ObjectPath;
use crate::signature::{Signature, Type};

/// Why values could not be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// An array's element is not of the array's element type.
    #[error("an array of {element} was handed a value of {found}")]
    ElementType {
        /// The array's element type, as its signature.
        element: String,
        /// The value's type, as its signature.
        found: String,
    },
    /// A dictionary's key is no basic type.
    #[error("a dictionary's key of {key} is no basic type")]
    Key {
        /// The key's type, as its signature.
        key: String,
    },
}

/// A value of a D-Bus type.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// `y`.
    Byte(u8),
    /// `b`.
    Boolean(bool),
    /// `n`.
    Int16(i16),
    /// `q`.
    Uint16(u16),
    /// `i`.
    Int32(i32),
    /// `u`.
    Uint32(u32),
    /// `x`.
    Int64(i64),
    /// `t`.
    Uint64(u64),
    /// `d`.
    Double(f64),
    /// `s`.
    String(String),
    /// `o`.
    ObjectPath(ObjectPath),
    /// `g`.
    Signature(Signature),
    /// `h`: the index of a descriptor among those its message carries.
    UnixFd(u32),
    /// `a`.
    Array(Array),
    /// `(...)`: its fields, one or more.
    Struct(Vec<Value>),
    /// `{..}`: a key and a value, only ever an element of an array.
    DictEntry(Box<(Value, Value)>),
    /// `v`: a value with its own type.
    Variant(Box<Value>),
}

/// An array: its element type, and elements of that type alone.
#[derive(Debug, Clone, PartialEq)]
pub struct Array {
    element: Type,
    items: Vec<Value>,
}

impl Array {
    /// An array of `element`s holding `items`.
    ///
    /// # Errors
    ///
    /// [`Error::ElementType`] where an item is of another type.
    pub fn new(element: Type, items: Vec<Value>) -> Result<Self, Error> {
        if let Some(stranger) = items.iter().find(|item| item.type_of() != element) {
            return Err(Error::ElementType {
                element: element.to_string(),
                found: stranger.type_of().to_string(),
            });
        }
        Ok(Self { element, items })
    }

    /// An array of bytes, `ay`: each byte an element of the array's own
    /// type, so that it is always made.
    #[must_use]
    pub fn of_bytes(bytes: &[u8]) -> Self {
        Self {
            element: Type::Byte,
            items: bytes.iter().copied().map(Value::Byte).collect(),
        }
    }

    /// An array of object paths, `ao`.
    #[must_use]
    pub fn of_paths(paths: Vec<ObjectPath>) -> Self {
        Self {
            element: Type::ObjectPath,
            items: paths.into_iter().map(Value::ObjectPath).collect(),
        }
    }

    /// An array of strings, `as`: each an element of the array's own type,
    /// so that it is always made.
    #[must_use]
    pub fn of_strings(strings: Vec<String>) -> Self {
        Self {
            element: Type::String,
            items: strings.into_iter().map(Value::String).collect(),
        }
    }

    /// An array of pairs of strings, `a(ss)`: each pair an element of the
    /// array's own type, so that it is always made.
    #[must_use]
    pub fn of_string_pairs(pairs: impl IntoIterator<Item = (String, String)>) -> Self {
        Self {
            element: Type::Struct(vec![Type::String, Type::String]),
            items: pairs
                .into_iter()
                .map(|(first, second)| Value::Struct(vec![first.into(), second.into()]))
                .collect(),
        }
    }

    /// A dictionary of strings to strings, `a{ss}`.
    #[must_use]
    pub fn string_dictionary(entries: impl IntoIterator<Item = (String, String)>) -> Self {
        Self {
            element: Type::DictEntry(Box::new(Type::String), Box::new(Type::String)),
            items: entries
                .into_iter()
                .map(|(key, value)| Value::DictEntry(Box::new((key.into(), value.into()))))
                .collect(),
        }
    }

    /// A dictionary of strings to variants, `a{sv}`: each value wrapped in
    /// its variant.
    #[must_use]
    pub fn variant_dictionary(entries: impl IntoIterator<Item = (String, Value)>) -> Self {
        Self {
            element: Type::DictEntry(Box::new(Type::String), Box::new(Type::Variant)),
            items: entries
                .into_iter()
                .map(|(key, value)| {
                    Value::DictEntry(Box::new((key.into(), Value::Variant(Box::new(value)))))
                })
                .collect(),
        }
    }

    /// A list of dictionaries of strings to variants, `aa{sv}` -- the
    /// idiom of GNOME's interfaces for a list of records --: each
    /// dictionary's values wrapped in their variants, so that it is always
    /// made.
    #[must_use]
    pub fn of_variant_dictionaries<Entries>(dictionaries: impl IntoIterator<Item = Entries>) -> Self
    where
        Entries: IntoIterator<Item = (String, Value)>,
    {
        Self {
            element: Type::Array(Box::new(Type::DictEntry(
                Box::new(Type::String),
                Box::new(Type::Variant),
            ))),
            items: dictionaries
                .into_iter()
                .map(|entries| Value::Array(Self::variant_dictionary(entries)))
                .collect(),
        }
    }

    /// An array of 64-bit integers, `ax`: each an element of the array's
    /// own type, so that it is always made.
    #[must_use]
    pub fn of_int64s(numbers: impl IntoIterator<Item = i64>) -> Self {
        Self {
            element: Type::Int64,
            items: numbers.into_iter().map(Value::Int64).collect(),
        }
    }

    /// An array of variants, `av`: each of `values` in a variant of its
    /// own, so that it is always made.
    #[must_use]
    pub fn of_variants(values: impl IntoIterator<Item = Value>) -> Self {
        Self {
            element: Type::Variant,
            items: values
                .into_iter()
                .map(|value| Value::Variant(Box::new(value)))
                .collect(),
        }
    }

    /// A dictionary: an array of entries of a `key` and a `value` type,
    /// holding `entries`.
    ///
    /// # Errors
    ///
    /// [`Error::Key`] where `key` is no basic type, and
    /// [`Error::ElementType`] where an entry's key or value is of another
    /// type.
    pub fn dictionary(key: Type, value: Type, entries: Vec<(Value, Value)>) -> Result<Self, Error> {
        if !key.is_basic() {
            return Err(Error::Key {
                key: key.to_string(),
            });
        }
        Self::new(
            Type::DictEntry(Box::new(key), Box::new(value)),
            entries
                .into_iter()
                .map(|entry| Value::DictEntry(Box::new(entry)))
                .collect(),
        )
    }

    /// An array of `element`s holding `items` the wire's reader read as
    /// that type: held to it by the reading, not again.
    pub(crate) const fn decoded(element: Type, items: Vec<Value>) -> Self {
        Self { element, items }
    }

    /// The type of its elements.
    #[must_use]
    pub const fn element(&self) -> &Type {
        &self.element
    }

    /// Its elements, in order.
    #[must_use]
    pub fn items(&self) -> &[Value] {
        &self.items
    }

    /// Its elements, taken.
    #[must_use]
    pub fn into_items(self) -> Vec<Value> {
        self.items
    }

    /// Its dictionary entries, each its key and its value, in order: none
    /// where it is no dictionary.
    pub fn entries(&self) -> impl Iterator<Item = (&Value, &Value)> {
        self.items.iter().filter_map(|item| match item {
            Value::DictEntry(entry) => Some((&entry.0, &entry.1)),
            _ => None,
        })
    }

    /// The value of the dictionary entry whose key is the text `key`: the
    /// first, where a sender wrote several.
    #[must_use]
    pub fn entry(&self, key: &str) -> Option<&Value> {
        self.entries()
            .find(|(name, _)| name.string() == Some(key))
            .map(|(_, value)| value)
    }
}

impl Value {
    /// The value's type.
    #[must_use]
    pub fn type_of(&self) -> Type {
        match self {
            Self::Byte(_) => Type::Byte,
            Self::Boolean(_) => Type::Boolean,
            Self::Int16(_) => Type::Int16,
            Self::Uint16(_) => Type::Uint16,
            Self::Int32(_) => Type::Int32,
            Self::Uint32(_) => Type::Uint32,
            Self::Int64(_) => Type::Int64,
            Self::Uint64(_) => Type::Uint64,
            Self::Double(_) => Type::Double,
            Self::String(_) => Type::String,
            Self::ObjectPath(_) => Type::ObjectPath,
            Self::Signature(_) => Type::Signature,
            Self::UnixFd(_) => Type::UnixFd,
            Self::Array(array) => Type::Array(Box::new(array.element.clone())),
            Self::Struct(fields) => Type::Struct(fields.iter().map(Self::type_of).collect()),
            Self::DictEntry(entry) => {
                Type::DictEntry(Box::new(entry.0.type_of()), Box::new(entry.1.type_of()))
            }
            Self::Variant(_) => Type::Variant,
        }
    }

    /// The text of a `s`.
    #[must_use]
    pub fn string(&self) -> Option<&str> {
        match self {
            Self::String(text) => Some(text),
            _ => None,
        }
    }

    /// The text of a `s` or an `o`: what a match rule's `argNpath` reads.
    #[must_use]
    pub fn string_or_path(&self) -> Option<&str> {
        match self {
            Self::String(text) => Some(text),
            Self::ObjectPath(path) => Some(path),
            _ => None,
        }
    }

    /// The path of an `o`.
    #[must_use]
    pub const fn object_path(&self) -> Option<&ObjectPath> {
        match self {
            Self::ObjectPath(path) => Some(path),
            _ => None,
        }
    }

    /// The truth of a `b`.
    #[must_use]
    pub const fn boolean(&self) -> Option<bool> {
        match self {
            Self::Boolean(truth) => Some(*truth),
            _ => None,
        }
    }

    /// The number of an `i`.
    #[must_use]
    pub const fn int32(&self) -> Option<i32> {
        match self {
            Self::Int32(number) => Some(*number),
            _ => None,
        }
    }

    /// The number of an `x`.
    #[must_use]
    pub const fn int64(&self) -> Option<i64> {
        match self {
            Self::Int64(number) => Some(*number),
            _ => None,
        }
    }

    /// The key and the value of a dictionary's entry.
    #[must_use]
    pub fn pair(&self) -> Option<(&Self, &Self)> {
        match self {
            Self::DictEntry(pair) => Some((&pair.0, &pair.1)),
            _ => None,
        }
    }

    /// The byte of a `y`.
    #[must_use]
    pub const fn byte(&self) -> Option<u8> {
        match self {
            Self::Byte(byte) => Some(*byte),
            _ => None,
        }
    }

    /// The number of a `u`.
    #[must_use]
    pub const fn uint32(&self) -> Option<u32> {
        match self {
            Self::Uint32(number) => Some(*number),
            _ => None,
        }
    }

    /// The index of an `h`.
    #[must_use]
    pub const fn unix_fd(&self) -> Option<u32> {
        match self {
            Self::UnixFd(index) => Some(*index),
            _ => None,
        }
    }

    /// The elements of an `a`.
    #[must_use]
    pub const fn array(&self) -> Option<&Array> {
        match self {
            Self::Array(array) => Some(array),
            _ => None,
        }
    }

    /// The fields of a `(...)`.
    #[must_use]
    pub fn fields(&self) -> Option<&[Self]> {
        match self {
            Self::Struct(fields) => Some(fields),
            _ => None,
        }
    }

    /// The value inside a `v`.
    #[must_use]
    pub fn variant(&self) -> Option<&Self> {
        match self {
            Self::Variant(inner) => Some(inner),
            _ => None,
        }
    }
}

impl From<u8> for Value {
    fn from(value: u8) -> Self {
        Self::Byte(value)
    }
}

impl From<bool> for Value {
    fn from(value: bool) -> Self {
        Self::Boolean(value)
    }
}

impl From<i16> for Value {
    fn from(value: i16) -> Self {
        Self::Int16(value)
    }
}

impl From<u16> for Value {
    fn from(value: u16) -> Self {
        Self::Uint16(value)
    }
}

impl From<i32> for Value {
    fn from(value: i32) -> Self {
        Self::Int32(value)
    }
}

impl From<u32> for Value {
    fn from(value: u32) -> Self {
        Self::Uint32(value)
    }
}

impl From<i64> for Value {
    fn from(value: i64) -> Self {
        Self::Int64(value)
    }
}

impl From<u64> for Value {
    fn from(value: u64) -> Self {
        Self::Uint64(value)
    }
}

impl From<f64> for Value {
    fn from(value: f64) -> Self {
        Self::Double(value)
    }
}

impl From<&str> for Value {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<String> for Value {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<ObjectPath> for Value {
    fn from(value: ObjectPath) -> Self {
        Self::ObjectPath(value)
    }
}

impl From<Signature> for Value {
    fn from(value: Signature) -> Self {
        Self::Signature(value)
    }
}

impl From<Array> for Value {
    fn from(value: Array) -> Self {
        Self::Array(value)
    }
}

#[cfg(test)]
mod tests {
    use super::{Array, Error, Value};
    use crate::names::ObjectPath;
    use crate::signature::{Signature, Type};

    #[test]
    fn every_value_says_its_type() {
        let path = ObjectPath::read("/a").expect("good");
        let signature = Signature::read("as").expect("good");
        let values: Vec<Value> = vec![
            7_u8.into(),
            true.into(),
            (-2_i16).into(),
            2_u16.into(),
            (-4_i32).into(),
            4_u32.into(),
            (-8_i64).into(),
            8_u64.into(),
            0.5_f64.into(),
            "text".into(),
            String::from("owned").into(),
            path.clone().into(),
            signature.clone().into(),
            Value::UnixFd(0),
            Array::new(Type::Int32, vec![1_i32.into()])
                .expect("one type")
                .into(),
            Value::Struct(vec![1_u8.into(), "a".into()]),
            Value::Variant(Box::new(1_u32.into())),
        ];
        let types: String = values
            .iter()
            .map(|value| value.type_of().to_string())
            .collect();
        assert_eq!(types, "ybnqiuxtdssoghai(ys)v");
        let entry = Value::DictEntry(Box::new(("k".into(), 1_u32.into())));
        assert_eq!(entry.type_of().to_string(), "{su}");
    }

    #[test]
    fn an_array_holds_its_element_type_alone() {
        assert_eq!(
            Array::new(Type::String, vec!["a".into(), 1_u32.into()]),
            Err(Error::ElementType {
                element: "s".to_owned(),
                found: "u".to_owned()
            })
        );
        let empty = Array::new(Type::ObjectPath, Vec::new()).expect("empty");
        assert_eq!(empty.element(), &Type::ObjectPath);
        assert_eq!(empty.items(), []);
        let array = Array::new(Type::Byte, vec![1_u8.into(), 2_u8.into()]).expect("bytes");
        assert_eq!(array.clone().into_items(), [Value::Byte(1), Value::Byte(2)]);
        assert_eq!(
            Array::new(Type::Byte, vec![1_u32.into()])
                .expect_err("refused")
                .to_string(),
            "an array of y was handed a value of u"
        );
        let strings = Array::of_strings(vec!["a".to_owned(), String::new()]);
        assert_eq!(
            Some(strings),
            Array::new(Type::String, vec!["a".into(), "".into()]).ok()
        );
        assert_eq!(Array::of_strings(Vec::new()).element(), &Type::String);
        assert_eq!(
            Some(Array::of_int64s([-1, 2])),
            Array::new(Type::Int64, vec![(-1_i64).into(), 2_i64.into()]).ok()
        );
        assert_eq!(Array::of_int64s([]).element(), &Type::Int64);
        let variants = Array::of_variants([Value::from(true), Value::Int64(3)]);
        assert_eq!(variants.element(), &Type::Variant);
        assert_eq!(
            variants.items(),
            [
                Value::Variant(Box::new(Value::from(true))),
                Value::Variant(Box::new(Value::Int64(3)))
            ]
        );
        let pairs = Array::of_string_pairs([("a".to_owned(), "b".to_owned())]);
        assert_eq!(Value::from(pairs.clone()).type_of().to_string(), "a(ss)");
        assert_eq!(
            Some(pairs),
            Array::new(
                Type::Struct(vec![Type::String, Type::String]),
                vec![Value::Struct(vec!["a".into(), "b".into()])]
            )
            .ok()
        );
        assert_eq!(
            Array::of_string_pairs([]).element(),
            &Type::Struct(vec![Type::String, Type::String])
        );
    }

    #[test]
    fn a_list_of_variant_dictionaries_is_an_aasv_of_each_dictionary() {
        let list =
            Array::of_variant_dictionaries([vec![("id".to_owned(), Value::from("a"))], Vec::new()]);
        assert_eq!(Value::from(list.clone()).type_of().to_string(), "aa{sv}");
        let first = Array::variant_dictionary([("id".to_owned(), Value::from("a"))]);
        let empty = Array::variant_dictionary([]);
        assert_eq!(
            Some(list),
            Array::new(
                Value::from(empty.clone()).type_of(),
                vec![first.into(), empty.into()]
            )
            .ok()
        );
        let none = Array::of_variant_dictionaries(Vec::<Vec<(String, Value)>>::new());
        assert_eq!(Value::from(none).type_of().to_string(), "aa{sv}");
    }

    #[test]
    fn a_dictionary_has_basic_keys_and_finds_an_entry_by_its_text() {
        let dictionary = Array::dictionary(
            Type::String,
            Type::Variant,
            vec![
                ("Active".into(), Value::Variant(Box::new(true.into()))),
                ("Active".into(), Value::Variant(Box::new(false.into()))),
            ],
        )
        .expect("good");
        assert_eq!(
            dictionary.entry("Active").and_then(Value::variant),
            Some(&Value::Boolean(true))
        );
        assert_eq!(dictionary.entry("Name"), None);
        let numbered = Array::dictionary(
            Type::Uint32,
            Type::Uint32,
            vec![(1_u32.into(), 2_u32.into())],
        )
        .expect("good");
        assert_eq!(numbered.entry("1"), None);
        assert_eq!(
            numbered.entries().collect::<Vec<_>>(),
            vec![(&Value::Uint32(1), &Value::Uint32(2))]
        );
        let listed = Array::new(Type::String, vec!["Active".into()]).expect("good");
        assert_eq!(listed.entries().count(), 0, "a list has no entries");
        assert_eq!(listed.entry("Active"), None);
        assert_eq!(
            Array::dictionary(Type::Variant, Type::String, Vec::new()),
            Err(Error::Key {
                key: "v".to_owned()
            })
        );
        assert_eq!(
            Array::dictionary(Type::Variant, Type::String, Vec::new())
                .expect_err("refused")
                .to_string(),
            "a dictionary's key of v is no basic type"
        );
        assert_eq!(
            Array::dictionary(Type::String, Type::String, vec![("a".into(), 1_u8.into())]),
            Err(Error::ElementType {
                element: "{ss}".to_owned(),
                found: "{sy}".to_owned()
            })
        );
    }

    #[test]
    fn each_accessor_answers_its_own_type_alone() {
        let path = ObjectPath::read("/a").expect("good");
        let text = Value::from("t");
        let object = Value::from(path.clone());
        assert_eq!(text.string(), Some("t"));
        assert_eq!(object.string(), None);
        assert_eq!(text.string_or_path(), Some("t"));
        assert_eq!(object.string_or_path(), Some("/a"));
        assert_eq!(Value::Byte(1).string_or_path(), None);
        assert_eq!(object.object_path(), Some(&path));
        assert_eq!(text.object_path(), None);
        assert_eq!(Value::Boolean(true).boolean(), Some(true));
        assert_eq!(text.boolean(), None);
        assert_eq!(Value::Uint32(3).uint32(), Some(3));
        assert_eq!(text.uint32(), None);
        assert_eq!(Value::Int32(-3).int32(), Some(-3));
        assert_eq!(Value::Uint32(3).int32(), None);
        assert_eq!(Value::Int64(-3).int64(), Some(-3));
        assert_eq!(Value::Int32(-3).int64(), None);
        assert_eq!(Value::Byte(7).byte(), Some(7));
        assert_eq!(text.byte(), None);
        let entry = Value::DictEntry(Box::new((text.clone(), Value::Byte(1))));
        assert_eq!(entry.pair(), Some((&text, &Value::Byte(1))));
        assert_eq!(text.pair(), None);
        assert_eq!(
            Array::of_paths(vec![path.clone()]),
            Array::new(Type::ObjectPath, vec![object.clone()]).expect("paths")
        );
        assert_eq!(
            Array::string_dictionary([("k".to_owned(), "v".to_owned())]),
            Array::dictionary(Type::String, Type::String, vec![("k".into(), "v".into())])
                .expect("a dictionary")
        );
        assert_eq!(
            Array::variant_dictionary([("k".to_owned(), Value::Byte(1))]),
            Array::dictionary(
                Type::String,
                Type::Variant,
                vec![("k".into(), Value::Variant(Box::new(Value::Byte(1))))]
            )
            .expect("a dictionary")
        );
        assert_eq!(
            Array::of_bytes(&[1, 2]),
            Array::new(Type::Byte, vec![Value::Byte(1), Value::Byte(2)]).expect("bytes")
        );
        assert_eq!(Value::UnixFd(2).unix_fd(), Some(2));
        assert_eq!(text.unix_fd(), None);
        let array = Array::new(Type::Byte, Vec::new()).expect("empty");
        assert_eq!(Value::from(array.clone()).array(), Some(&array));
        assert_eq!(text.array(), None);
        assert_eq!(
            Value::Struct(vec![text.clone()]).fields(),
            Some(&[text.clone()][..])
        );
        assert_eq!(text.fields(), None);
        assert_eq!(
            Value::Variant(Box::new(text.clone())).variant(),
            Some(&text)
        );
        assert_eq!(text.variant(), None);
    }
}

// SPDX-License-Identifier: Apache-2.0

//! BlueZ's values as its API writes them: a dictionary of properties,
//! of interfaces, and of the objects `GetManagedObjects` answers with.

use atomos_dbus::names::ObjectPath;
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};

/// `a{sv}`.
pub(crate) fn properties_type() -> Type {
    Type::Array(Box::new(Type::DictEntry(
        Box::new(Type::String),
        Box::new(Type::Variant),
    )))
}

/// `a{sa{sv}}`.
pub(crate) fn interfaces_type() -> Type {
    Type::Array(Box::new(Type::DictEntry(
        Box::new(Type::String),
        Box::new(properties_type()),
    )))
}

/// An `a{sv}` of `properties`.
pub(crate) fn properties(properties: Vec<(String, Value)>) -> Value {
    Array::dictionary(
        Type::String,
        Type::Variant,
        properties
            .into_iter()
            .map(|(name, value)| (Value::from(name), Value::Variant(Box::new(value))))
            .collect(),
    )
    .expect("a dictionary")
    .into()
}

/// An `a{sa{sv}}` of `interfaces`.
pub(crate) fn interfaces(interfaces: Vec<(String, Value)>) -> Value {
    Array::dictionary(
        Type::String,
        properties_type(),
        interfaces
            .into_iter()
            .map(|(name, value)| (Value::from(name), value))
            .collect(),
    )
    .expect("a dictionary")
    .into()
}

/// The `a{oa{sa{sv}}}` of `objects`.
pub(crate) fn managed(objects: Vec<(ObjectPath, Value)>) -> Value {
    Array::dictionary(
        Type::ObjectPath,
        interfaces_type(),
        objects
            .into_iter()
            .map(|(path, interfaces)| (Value::ObjectPath(path), interfaces))
            .collect(),
    )
    .expect("a dictionary")
    .into()
}

/// An `as` of `texts`.
pub(crate) fn strings(texts: &[&str]) -> Value {
    Array::new(
        Type::String,
        texts.iter().map(|text| Value::from(*text)).collect(),
    )
    .expect("an array")
    .into()
}

/// The path `text` is.
pub(crate) fn path(text: &str) -> ObjectPath {
    ObjectPath::read(text).expect("a path")
}

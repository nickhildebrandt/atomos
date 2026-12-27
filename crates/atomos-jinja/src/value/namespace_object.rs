// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `value::namespace_object` by Armin Ronacher, under
// the Apache License 2.0 (ATTRIBUTION.md); changed for atomos: a namespace that
// cannot hold itself, equal only to itself.

//! What `namespace()` makes: the one value a template can change in place, by
//! `{% set ns.name = ... %}`, so that a loop can carry something out of its
//! body.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use crate::macros::some;
use crate::value::lock;
use crate::value::{Object, ObjectRepr, Value};

/// What `namespace()` makes: attributes a `{% set ns.name = ... %}` can
/// change from inside a loop, which the engine finds by its type. Like
/// Jinja2's, it is not a table: its attributes are read by name, and it is
/// neither iterated nor counted.
#[derive(Debug, Default)]
pub(crate) struct Namespace {
    data: Mutex<BTreeMap<Arc<str>, Value>>,
}

impl Object for Namespace {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Plain
    }

    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        lock(&self.data).get(some!(key.as_str())).cloned()
    }

    fn render(self: &Arc<Self>, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        // Copied out first: a value in it may print through this same
        // namespace's lock, which is not one to take twice.
        let data = lock(&self.data).clone();
        f.write_str("<Namespace ")?;
        crate::value::object::table(
            f,
            data.into_iter()
                .map(|(key, value)| (Value::from(&*key), value)),
        )?;
        f.write_str(">")
    }
}

impl Namespace {
    /// Sets the attribute `key` to `value`: what `{% set ns.key = value %}` does.
    pub(crate) fn set_value(&self, key: &str, value: Value) {
        lock(&self.data).insert(key.into(), value);
    }

    /// What it holds, copied out.
    pub(crate) fn values(&self) -> Vec<Value> {
        lock(&self.data).values().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::{self, Write as _};

    use super::Namespace;
    use crate::value::Value;

    /// An output that takes `room` bytes and refuses the write past them.
    struct Refusing {
        room: usize,
        written: String,
    }

    impl fmt::Write for Refusing {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            self.room = self.room.checked_sub(text.len()).ok_or(fmt::Error)?;
            self.written.push_str(text);
            Ok(())
        }
    }

    /// A namespace printed into an output that refuses its table half way
    /// stops at the refused write, its table and its close unwritten, and
    /// says the output refused it.
    ///
    /// Technique: boundary. Oracle: specification (a table is written
    /// "stopping at the first write that fails", `object::table`).
    #[test]
    fn a_namespace_stops_printing_where_the_output_refuses_its_table() {
        let namespace = Namespace::default();
        namespace.set_value("a", Value::from("x"));
        let value = Value::from_object(namespace);
        let mut whole = String::new();
        write!(whole, "{value}").expect("an output with room takes it all");
        assert_eq!(whole, "<Namespace {'a': 'x'}>");
        let mut out = Refusing {
            room: "<Namespace {".len(),
            written: String::new(),
        };
        assert_eq!(write!(out, "{value}"), Err(fmt::Error));
        assert_eq!(out.written, "<Namespace {");
    }
}

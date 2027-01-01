// SPDX-License-Identifier: Apache-2.0

//! The values a person set, each checked against its definition as it is
//! inserted: only a person's setting, of its type, within its bounds.

use std::collections::BTreeMap;

use crate::definition::{DecidedBy, Definition};
use crate::value::{Refusal, Value, refusal};

/// The values a person set for a program's settings, by name, each a
/// person's setting of the definitions they are held to.
#[derive(Debug, Clone, PartialEq)]
pub struct Values {
    /// The program's definitions.
    definitions: &'static [Definition],
    /// The values, by their setting's name.
    entries: BTreeMap<&'static str, (&'static Definition, Value)>,
}

atomos_error::error! {
    /// Why a value was not taken.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Refused {
        /// No setting of the program is so named.
        #[error("no setting is so named")]
        Unknown,
        /// The setting is no person's: fixed by atomos, the project's or the
        /// machine's.
        #[error("the setting is no person's to set")]
        NotThePersons,
        /// The value is no value of the setting's kind.
        #[error(transparent)]
        Value(Refusal),
    }
}

impl Values {
    /// No values, held to `definitions`.
    #[must_use]
    pub const fn new(definitions: &'static [Definition]) -> Self {
        Self {
            definitions,
            entries: BTreeMap::new(),
        }
    }

    /// The definitions they are held to.
    #[must_use]
    pub const fn definitions(&self) -> &'static [Definition] {
        self.definitions
    }

    /// The person's definition named `name`, where the program has one.
    ///
    /// # Errors
    ///
    /// [`Refused::Unknown`] where none is so named,
    /// [`Refused::NotThePersons`] where it is another level's.
    pub fn person_setting(&self, name: &str) -> Result<&'static Definition, Refused> {
        let definition = self
            .definitions
            .iter()
            .find(|definition| definition.name == name)
            .ok_or(Refused::Unknown)?;
        if matches!(definition.decided_by, DecidedBy::Person(_)) {
            Ok(definition)
        } else {
            Err(Refused::NotThePersons)
        }
    }

    /// `value` set for the setting `name`; the value it replaces, if any.
    ///
    /// # Errors
    ///
    /// Those of [`Values::person_setting`], and [`Refused::Value`] where the
    /// value is not of the setting's kind: nothing is changed.
    pub fn insert(&mut self, name: &str, value: Value) -> Result<Option<Value>, Refused> {
        let definition = self.person_setting(name)?;
        if let Some(refused) = refusal(&definition.kind, &value) {
            return Err(Refused::Value(refused));
        }
        Ok(self
            .entries
            .insert(definition.name, (definition, value))
            .map(|(_, replaced)| replaced))
    }

    /// `value`, already held to the person's setting `definition` by its
    /// reader,
    /// set for it.
    pub(crate) fn insert_checked(&mut self, definition: &'static Definition, value: Value) {
        self.entries.insert(definition.name, (definition, value));
    }

    /// The value set for `name`, if any.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.entries.get(name).map(|(_, value)| value)
    }

    /// The value set for `name` taken away; it, if there was one.
    pub fn remove(&mut self, name: &str) -> Option<Value> {
        self.entries.remove(name).map(|(_, value)| value)
    }

    /// Every value set, with its setting's definition, in the names'
    /// order.
    pub fn iter(&self) -> impl Iterator<Item = (&'static Definition, &Value)> {
        self.entries
            .values()
            .map(|(definition, value)| (*definition, value))
    }

    /// Whether no value is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::{Refused, Values};
    use crate::tests::DEFINITIONS;
    use crate::{Refusal, Value};

    /// A value is taken only for a person's setting, of its kind, and a
    /// refusal changes nothing.
    ///
    /// Verifies: REQ-PREFERENCES-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_value_is_taken_only_for_a_person_s_setting_of_its_kind() {
        let mut values = Values::new(&DEFINITIONS);
        assert!(values.is_empty());
        assert_eq!(values.insert("dark", Value::Boolean(true)), Ok(None));
        assert_eq!(
            values.insert("dark", Value::Boolean(false)),
            Ok(Some(Value::Boolean(true)))
        );
        assert_eq!(
            values.insert("nothing", Value::Boolean(true)),
            Err(Refused::Unknown)
        );
        for other in ["strict_ciphers", "channel", "keyboard"] {
            assert_eq!(
                values.insert(other, Value::Boolean(true)),
                Err(Refused::NotThePersons),
                "{other}"
            );
        }
        assert_eq!(
            values.insert("dark", Value::Integer(1)),
            Err(Refused::Value(Refusal::Type))
        );
        assert_eq!(values.get("dark"), Some(&Value::Boolean(false)));
        assert_eq!(
            values
                .iter()
                .map(|(definition, _)| definition.name)
                .collect::<Vec<_>>(),
            ["dark"]
        );
        assert_eq!(values.definitions().len(), DEFINITIONS.len());
        assert_eq!(values.remove("dark"), Some(Value::Boolean(false)));
        assert_eq!(values.remove("dark"), None);
    }
}

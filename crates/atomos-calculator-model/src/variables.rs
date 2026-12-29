// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/math-variables.vala`; ported to Rust, without its file,
//! which a workspace keeps.
//!
//! The variables a person defines: lib/math-variables.vala's
//! `MathVariables`, without its file: a workspace keeps them
//! ([`crate::workspace`]).
//!
//! A variable is a name and a number, the name matched exactly, case
//! included. `x = 5` in an expression and the variables popover's store set
//! one; the popover deletes one. Upstream wrote its file from the thread
//! that evaluated; here the program applies an assignment, which an
//! evaluation returns, on its own thread, and keeps it with the workspace's
//! worksheet.

use std::collections::BTreeMap;

use crate::functions::Change;
use crate::number::Number;

/// The variables of a person, by name.
#[derive(Debug, Clone, Default)]
pub struct Variables {
    values: BTreeMap<String, Number>,
}

impl Variables {
    /// No variables.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The value of a variable.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Number> {
        self.values.get(name)
    }

    /// Whether a variable of the name is defined.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.values.contains_key(name)
    }

    /// Sets a variable, saying whether it was new.
    pub fn set(&mut self, name: &str, value: Number) -> Change {
        match self.values.insert(name.to_owned(), value) {
            Some(_) => Change::Edited,
            None => Change::Added,
        }
    }

    /// Removes a variable.
    pub fn remove(&mut self, name: &str) -> Option<Number> {
        self.values.remove(name)
    }

    /// The variables, by name.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Number)> {
        self.values
            .iter()
            .map(|(name, value)| (name.as_str(), value))
    }

    /// The names that begin with `prefix`, exactly, sorted; none for an
    /// empty prefix (`variables_eligible_for_autocompletion`).
    #[must_use]
    pub fn completions(&self, prefix: &str) -> Vec<&str> {
        if prefix.is_empty() {
            return Vec::new();
        }
        self.values
            .keys()
            .filter(|name| name.starts_with(prefix))
            .map(String::as_str)
            .collect()
    }
}

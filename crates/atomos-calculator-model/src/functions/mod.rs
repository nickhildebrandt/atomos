// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/function-manager.vala`; ported to Rust, without its file,
//! which a workspace keeps.
//!
//! The functions an expression may call: lib/function-manager.vala's
//! `FunctionManager`, without its file: a workspace keeps them
//! ([`crate::workspace`]).
//!
//! The built-in functions are [`builtin`]'s and cannot be redefined; a
//! person's own are [`user`]'s, held here. A name is looked up as written
//! and then lower-cased (`SIN 30` calls `sin`), and `log` followed by
//! subscript digits is the logarithm to that base (`log\u{2082} 8`).

pub mod builtin;
pub mod user;

use std::collections::BTreeMap;

use crate::functions::builtin::Builtin;
use crate::functions::user::UserFunction;
use crate::number::literal;

/// A function a name calls.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Function<'a> {
    /// A built-in function.
    Builtin(&'static Builtin),
    /// A function a person defined.
    User(&'a UserFunction),
}

impl Function<'_> {
    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Builtin(builtin) => builtin.name,
            Self::User(function) => function.name(),
        }
    }

    /// How many arguments it names, and whether its last stands for any
    /// number more (`\u{2026}`).
    #[must_use]
    pub fn arity(&self) -> (usize, bool) {
        match self {
            Self::Builtin(builtin) => (
                builtin.arguments.len(),
                builtin
                    .arguments
                    .last()
                    .is_some_and(|last| *last == "\u{2026}"),
            ),
            Self::User(function) => (function.definition().parameters.len(), false),
        }
    }
}

/// Whether a function definition was added or replaced one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Change {
    /// No function had the name.
    Added,
    /// A function of the name was replaced.
    Edited,
}

/// A function the person defined was not taken: its name is a built-in
/// function's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{name} is a built-in function")]
pub struct BuiltIn {
    /// The name.
    pub name: String,
}

/// The functions a person defined, by name.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Functions {
    user: BTreeMap<String, UserFunction>,
}

impl Functions {
    /// No functions of the person's.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a name calls a function (`is_function_defined`): one of the
    /// person's or a built-in one, as written or lower-cased, or `log` and
    /// subscript digits.
    #[must_use]
    pub fn is_defined(&self, name: &str) -> bool {
        let lowered = name.to_lowercase();
        if lowered
            .strip_prefix("log")
            .is_some_and(|base| literal::subscript_value(base).is_some())
        {
            return true;
        }
        self.get(name).is_some()
    }

    /// The function a name calls, as written or else lower-cased.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Function<'_>> {
        self.exactly(name)
            .or_else(|| self.exactly(&name.to_lowercase()))
    }

    /// The function of exactly this name: a built-in one wins.
    fn exactly(&self, name: &str) -> Option<Function<'_>> {
        builtin::find(name)
            .map(Function::Builtin)
            .or_else(|| self.user.get(name).map(Function::User))
    }

    /// Adds a function, or replaces the person's of its name.
    ///
    /// # Errors
    ///
    /// Its name, as written or lower-cased, is a built-in function's.
    pub fn define(&mut self, function: UserFunction) -> Result<Change, BuiltIn> {
        let name = function.name().to_owned();
        if let Some(Function::Builtin(_)) = self.get(&name) {
            return Err(BuiltIn { name });
        }
        match self.user.insert(name, function) {
            Some(_) => Ok(Change::Edited),
            None => Ok(Change::Added),
        }
    }

    /// Removes the person's function of exactly this name.
    pub fn remove(&mut self, name: &str) -> Option<UserFunction> {
        self.user.remove(name)
    }

    /// The person's functions, by name.
    pub fn user_functions(&self) -> impl Iterator<Item = &UserFunction> {
        self.user.values()
    }

    /// Every function whose name begins with `prefix`, case aside, sorted
    /// by name (`functions_eligible_for_autocompletion`).
    #[must_use]
    pub fn completions(&self, prefix: &str) -> Vec<Function<'_>> {
        let prefix = prefix.to_lowercase();
        let mut found: Vec<Function<'_>> = builtin::all()
            .map(Function::Builtin)
            .chain(self.user.values().map(Function::User))
            .filter(|function| function.name().to_lowercase().starts_with(&prefix))
            .collect();
        found.sort_by(|left, right| left.name().cmp(right.name()));
        found
    }
}

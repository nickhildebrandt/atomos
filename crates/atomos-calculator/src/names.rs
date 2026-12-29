// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/math-variables.vala`, `lib/function-manager.vala`; ported to
//! Rust, each tab's workspace with names of its own, the scope's logic the engine's.
//!
//! The person's variables and functions in one workspace: the scope every
//! view of a tab shares (the owner's decision Q5 of 2026-12-20), which the
//! tab's equation solves with and the popovers list.
//!
//! Upstream's `MathVariables` and `FunctionManager`
//! (`lib/math-variables.vala`, `lib/function-manager.vala`) were one store
//! every window shared, read from two files and written back as they
//! changed. Here each tab's workspace has its own, and the scope's logic --
//! the definitions that wait for what they call, the circles of calls
//! refused -- is the engine's ([`Scope`]); the names are kept with the
//! tab's worksheet, which the session writes. A change is told to the one
//! listener the tab sets, so that the session keeps it.
//!
//! The units and conversion keywords a definition is read with are in the
//! person's language; the settings are the workspace's.

use std::cell::RefCell;
use std::rc::Rc;

use atomos_calculator_model::constants;
use atomos_calculator_model::equation::Settings;
use atomos_calculator_model::error::Error;
use atomos_calculator_model::functions::Function;
use atomos_calculator_model::functions::user::{Definition, UserFunction};
use atomos_calculator_model::number::{Number, RandomStream};
use atomos_calculator_model::session::{Job, Session};
use atomos_calculator_model::units::Units;
use atomos_calculator_model::variables::Variables;
use atomos_calculator_model::workspace::scope::{Reading, Scope};

use crate::messages::{self, translated};

/// A workspace's variables and functions, shared by its equation and its
/// popovers.
#[derive(Clone)]
pub struct Names(Rc<RefCell<Store>>);

impl std::fmt::Debug for Names {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("Names")
            .field(&self.0.borrow().scope)
            .finish()
    }
}

/// What the names are, and what they are read with.
struct Store {
    /// The variables and functions.
    scope: Scope,
    /// The units, with their symbols in the person's language.
    units: Units,
    /// The conversion keywords in the person's language, lower-cased.
    keywords: Vec<String>,
    /// How a definition is read: the workspace's settings.
    settings: Settings,
    /// Told of every change, where the tab listens.
    changed: Option<Rc<dyn Fn()>>,
}

impl Store {
    /// Runs `act` on the scope, with the reading of the store's settings,
    /// units and keywords.
    fn with_scope<T>(&mut self, act: impl FnOnce(&mut Scope, &Reading<'_>) -> T) -> T {
        let keywords: Vec<&str> = self.keywords.iter().map(String::as_str).collect();
        let reading = Reading {
            settings: self.settings,
            units: &self.units,
            keywords: &keywords,
        };
        act(&mut self.scope, &reading)
    }
}

impl Names {
    /// An empty scope, its definitions read with `settings`.
    #[must_use]
    pub fn new(settings: Settings) -> Self {
        Self(Rc::new(RefCell::new(Store {
            scope: Scope::new(),
            units: Units::with_translations(|symbols| translated(*symbols)),
            keywords: [messages::IN, messages::TO]
                .into_iter()
                .map(|keyword| translated(keyword).to_lowercase())
                .collect(),
            settings,
            changed: None,
        })))
    }

    /// Takes the variables and definitions a worksheet keeps.
    pub(crate) fn restore(&self, variables: &Variables, definitions: Vec<Definition>) {
        self.0.borrow_mut().with_scope(|scope, reading| {
            for (name, value) in variables.iter() {
                scope.assign(name, value.clone(), reading);
            }
            scope.restore(definitions, reading);
        });
    }

    /// Sets the one listener told of every change.
    pub(crate) fn connect_changed(&self, listener: impl Fn() + 'static) {
        self.0.borrow_mut().changed = Some(Rc::new(listener));
    }

    /// Reads definitions with these settings from now on.
    pub(crate) fn set_settings(&self, settings: Settings) {
        self.0.borrow_mut().settings = settings;
    }

    /// Tells the listener of a change.
    fn changed(&self) {
        let listener = self.0.borrow().changed.clone();
        if let Some(listener) = listener {
            listener();
        }
    }

    /// Starts a solve of the session with the names, its `rand` drawing
    /// from the stream `random` gives where a job starts.
    ///
    /// # Errors
    ///
    /// What `random` answered where it gave no stream.
    pub(crate) fn solve<E>(
        &self,
        session: &mut Session,
        random: impl FnOnce() -> Result<RandomStream, E>,
    ) -> Result<Option<Job>, E> {
        let store = self.0.borrow();
        let keywords: Vec<&str> = store.keywords.iter().map(String::as_str).collect();
        session.solve(
            store.scope.variables(),
            store.scope.functions(),
            &store.units,
            &keywords,
            random,
        )
    }

    /// Sets a variable.
    pub(crate) fn assign(&self, name: &str, value: Number) {
        self.0
            .borrow_mut()
            .with_scope(|scope, reading| scope.assign(name, value, reading));
        self.changed();
    }

    /// Defines a function, in place of any of its name.
    ///
    /// # Errors
    ///
    /// The function would call itself, directly or through others: the
    /// engine's error says the chain.
    pub(crate) fn define(&self, function: UserFunction) -> Result<(), Error> {
        self.0
            .borrow_mut()
            .with_scope(|scope, reading| scope.define(function, reading))?;
        self.changed();
        Ok(())
    }

    /// Deletes a variable.
    pub(crate) fn delete_variable(&self, name: &str) {
        let removed = self.0.borrow_mut().scope.remove_variable(name);
        if removed {
            self.changed();
        }
    }

    /// Deletes a function, parsed or not.
    pub(crate) fn delete_function(&self, name: &str) {
        let removed = self.0.borrow_mut().scope.remove_function(name);
        if removed {
            self.changed();
        }
    }

    /// The variables, by name.
    pub(crate) fn variables(&self) -> Vec<(String, Number)> {
        self.0
            .borrow()
            .scope
            .variables()
            .iter()
            .map(|(name, value)| (name.to_owned(), value.clone()))
            .collect()
    }

    /// What a worksheet keeps of the names: the variables, and every
    /// definition, by name.
    pub(crate) fn kept(&self) -> (Variables, Vec<Definition>) {
        let store = self.0.borrow();
        (store.scope.variables().clone(), store.scope.definitions())
    }

    /// The definitions of the person's functions, those that do not parse
    /// among them, by name.
    pub(crate) fn user_functions(&self) -> Vec<Definition> {
        self.0.borrow().scope.definitions()
    }

    /// Whether a name is a variable or a constant.
    pub(crate) fn is_variable_or_constant(&self, name: &str) -> bool {
        self.0.borrow().scope.variables().contains(name) || constants::is_constant(name)
    }

    /// Whether a name is a built-in function's.
    pub(crate) fn is_built_in_function(&self, name: &str) -> bool {
        matches!(
            self.0.borrow().scope.functions().get(name),
            Some(Function::Builtin(_))
        )
    }

    /// Whether a name calls a function.
    pub(crate) fn is_function(&self, name: &str) -> bool {
        self.0.borrow().scope.functions().is_defined(name)
    }

    /// The functions a typed prefix begins, each with what the completion
    /// says of it: a built-in one's description, a person's definition.
    pub(crate) fn function_completions(&self, typed: &str) -> Vec<(String, String)> {
        self.0
            .borrow()
            .scope
            .functions()
            .completions(typed)
            .into_iter()
            .map(|function| {
                let details = match function {
                    Function::Builtin(builtin) => translated(builtin.description),
                    Function::User(user) => {
                        let definition = user.definition();
                        let written = format!(
                            "{}({})={}",
                            definition.name,
                            definition.parameters.join(";"),
                            definition.expression
                        );
                        if definition.description.is_empty() {
                            written
                        } else {
                            format!("{written}\n{}", definition.description)
                        }
                    }
                };
                (format!("{}()", function.name()), details)
            })
            .collect()
    }

    /// The variables a typed prefix begins, with their values.
    pub(crate) fn variable_completions(&self, typed: &str) -> Vec<(String, Number)> {
        let store = self.0.borrow();
        let variables = store.scope.variables();
        variables
            .completions(typed)
            .into_iter()
            .filter_map(|name| {
                variables
                    .get(name)
                    .map(|value| (name.to_owned(), value.clone()))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use atomos_calculator_model::equation::Settings;

    use super::Names;

    #[test]
    fn names_are_described_by_their_scope() {
        let described = format!("{:?}", Names::new(Settings::default()));
        assert!(described.starts_with("Names(Scope"), "{described}");
    }
}

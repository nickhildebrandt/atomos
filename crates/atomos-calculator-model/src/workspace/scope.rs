// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The names of a workspace: its variables and its functions, one scope
//! that every view of the workspace reads and writes (the owner's decision
//! Q5 of 2026-12-20: one shared workspace across the views).
//!
//! A variable holds a number. A function is kept as its definition, parsed
//! once in the scope it is defined in; a definition that does not parse --
//! it calls a function not defined yet, or one deleted since -- waits, and
//! is parsed again whenever a name is added, until it does or the person
//! deletes it ([`Scope::definitions`] lists both kinds).
//!
//! The functions form a graph: an edge leads from a function to each of the
//! person's functions its expression calls. The language has no condition
//! that could end a recursion, so a function that would call itself,
//! directly or through others, could only run until the budget's call
//! depth stops it; [`Scope::define`] refuses such a definition instead, and
//! says the chain of calls that closes the circle.

use std::collections::{BTreeMap, BTreeSet};

use crate::budget::{Budget, Limits};
use crate::equation::{self, Environment, Settings};
use crate::error::{Error, Kind};
use crate::functions::user::{Definition, UserFunction};
use crate::functions::{Function, Functions};
use crate::number::Number;
use crate::parser::{NodeKind, Tree};
use crate::text::{self, Text};
use crate::units::Units;
use crate::variables::Variables;

/// The most functions a scope holds, parsed and waiting: far above what a
/// person defines in one workspace, and low enough that the definitions a
/// worksheet brings are parsed at its opening in a moment -- each waiting
/// one parsed again at most once per one that is added.
pub const MOST_FUNCTIONS: usize = 128;

/// What a definition of a function is parsed with beside the scope's own
/// names: the settings, the units and the conversion keywords.
#[derive(Debug, Clone, Copy)]
pub struct Reading<'a> {
    /// How the expression is read.
    pub settings: Settings,
    /// The units, with their symbols in the person's language.
    pub units: &'a Units,
    /// The conversion keywords, in lower case.
    pub keywords: &'a [&'a str],
}

/// The variables and functions of a workspace.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    /// The variables.
    variables: Variables,
    /// The functions whose definitions parse.
    functions: Functions,
    /// The definitions that do not parse yet, as they were written, by name.
    waiting: BTreeMap<String, Definition>,
}

impl Scope {
    /// A scope without names.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The variables.
    #[must_use]
    pub const fn variables(&self) -> &Variables {
        &self.variables
    }

    /// The functions whose definitions parse, beside the built-in ones.
    #[must_use]
    pub const fn functions(&self) -> &Functions {
        &self.functions
    }

    /// Sets a variable, and parses again the definitions that wait.
    pub fn assign(&mut self, name: &str, value: Number, reading: &Reading<'_>) {
        self.variables.set(name, value);
        self.resolve(reading);
    }

    /// Deletes a variable; whether there was one.
    pub fn remove_variable(&mut self, name: &str) -> bool {
        self.variables.remove(name).is_some()
    }

    /// Defines a function, in place of any of its name, and parses again
    /// the definitions that wait.
    ///
    /// # Errors
    ///
    /// The function would call itself, directly or through the person's
    /// other functions: the error names the chain of calls. A new name is
    /// refused where the scope holds [`MOST_FUNCTIONS`] already. A name that
    /// is a built-in function's is refused before a definition is made of
    /// it.
    pub fn define(&mut self, function: UserFunction, reading: &Reading<'_>) -> Result<(), Error> {
        if !self.is_defined_function(function.name()) && self.function_count() >= MOST_FUNCTIONS {
            return Err(Error::new(
                Kind::Invalid,
                Text::with(text::FUNCTIONS_TOO_MANY, &[&MOST_FUNCTIONS.to_string()]),
            ));
        }
        if let Some(circle) = self.circle(&function) {
            return Err(Error::new(
                Kind::Invalid,
                Text::with(
                    text::FUNCTION_CIRCLE,
                    &[function.name(), &circle.join(" \u{2192} ")],
                ),
            ));
        }
        self.waiting.remove(function.name());
        // The program refuses a built-in function's name before it makes a
        // definition of it, so the definition is taken.
        let _ = self.functions.define(function);
        self.resolve(reading);
        Ok(())
    }

    /// Deletes a function, parsed or waiting; whether there was one.
    pub fn remove_function(&mut self, name: &str) -> bool {
        let parsed = self.functions.remove(name).is_some();
        self.waiting.remove(name).is_some() || parsed
    }

    /// Takes definitions read from a worksheet: each parsed, in whatever
    /// order they call each other, and those that do not parse kept
    /// waiting. A definition of a name the scope has already defined is
    /// left out, so that what was set meanwhile stays, and so is every one
    /// past [`MOST_FUNCTIONS`].
    pub fn restore(&mut self, definitions: Vec<Definition>, reading: &Reading<'_>) {
        for definition in definitions {
            if !self.is_defined_function(&definition.name) && self.function_count() < MOST_FUNCTIONS
            {
                self.waiting.insert(definition.name.clone(), definition);
            }
        }
        self.resolve(reading);
    }

    /// How many functions the person defined, parsed and waiting.
    fn function_count(&self) -> usize {
        self.functions.user_functions().count() + self.waiting.len()
    }

    /// Every definition, those that parse and those that wait, by name.
    #[must_use]
    pub fn definitions(&self) -> Vec<Definition> {
        let mut definitions: Vec<Definition> = self
            .functions
            .user_functions()
            .map(|function| function.definition().clone())
            .chain(self.waiting.values().cloned())
            .collect();
        definitions.sort_by(|left, right| left.name.cmp(&right.name));
        definitions
    }

    /// The definitions that do not parse, by name.
    pub fn waiting(&self) -> impl Iterator<Item = &Definition> {
        self.waiting.values()
    }

    /// Whether the person defined a function of this name, parsed or not.
    #[must_use]
    pub fn is_defined_function(&self, name: &str) -> bool {
        self.waiting.contains_key(name)
            || matches!(self.functions.get(name), Some(Function::User(user)) if user.name() == name)
    }

    /// The environment an expression of the scope is evaluated in.
    #[must_use]
    pub fn environment<'a>(
        &'a self,
        reading: &Reading<'a>,
        answer: Option<&'a Number>,
    ) -> Environment<'a> {
        Environment {
            settings: reading.settings,
            variables: &self.variables,
            functions: &self.functions,
            units: reading.units,
            answer,
            keywords: reading.keywords,
        }
    }

    /// Parses the definitions that wait, sweep after sweep while one more
    /// does: one may call a function another defines, and each defined in
    /// a sweep is seen by those after it. A definition that would close a
    /// circle of calls keeps waiting.
    fn resolve(&mut self, reading: &Reading<'_>) {
        loop {
            let waiting: Vec<Definition> = self.waiting.values().cloned().collect();
            let mut defined = false;
            for definition in waiting {
                let name = definition.name.clone();
                let environment = self.environment(reading, None);
                let budget = &mut Budget::new(Limits::interactive());
                if let Ok(function) = equation::define(definition, &environment, budget)
                    && self.circle(&function).is_none()
                {
                    self.waiting.remove(&name);
                    let _ = self.functions.define(function);
                    defined = true;
                }
            }
            if !defined {
                break;
            }
        }
    }

    /// The chain of calls by which `function`, defined in the scope, would
    /// call itself: its name first and last, and each function between;
    /// none where it would not. The graph is walked depth first, each
    /// function once, on a stack of its own, so that no chain of calls
    /// deepens the program's.
    fn circle(&self, function: &UserFunction) -> Option<Vec<String>> {
        let name = function.name();
        let mut path = vec![name.to_owned()];
        let mut seen = BTreeSet::new();
        // Each function on the path, with its callees and the next to take.
        let mut stack = vec![(self.callees(function.body()), 0)];
        while let Some((callees, next)) = stack.last_mut() {
            let Some(callee) = callees.get(*next).cloned() else {
                stack.pop();
                path.pop();
                continue;
            };
            *next += 1;
            if callee == name {
                path.push(callee);
                return Some(path);
            }
            if !seen.insert(callee.clone()) {
                continue;
            }
            let further = match self.functions.get(&callee) {
                Some(Function::User(user)) => self.callees(user.body()),
                _ => Vec::new(),
            };
            path.push(callee);
            stack.push((further, 0));
        }
        None
    }

    /// The person's functions a tree calls, by the name each is defined
    /// under, each once, in the order first called; its arguments' trees
    /// included.
    fn callees(&self, tree: &Tree) -> Vec<String> {
        let mut found = Vec::new();
        self.collect_callees(tree, &mut found);
        found
    }

    /// Adds the person's functions a tree calls to `found`: each defined
    /// one by its name, and each name as written -- one deleted since the
    /// tree was parsed, or one whose lower case it calls now -- which a
    /// definition of it would make the call's.
    fn collect_callees(&self, tree: &Tree, found: &mut Vec<String>) {
        for node in &tree.nodes {
            match &node.kind {
                NodeKind::FunctionName => {
                    let written = node.value.as_deref().unwrap_or_default();
                    let resolved = self.functions.get(written);
                    if let Some(Function::User(user)) = &resolved {
                        push_once(found, user.name());
                    }
                    // A call is looked up by the name as written first, its
                    // lower case after: the name as written is a call too,
                    // which a definition of it would take (`F` calls `f`
                    // until `F` is defined).
                    if !matches!(resolved, Some(Function::Builtin(_))) {
                        push_once(found, written);
                    }
                    // A negative superscript calls the inverse where the
                    // person defined one (`f\u{207b}\u{b9}`).
                    let inverse = format!("{written}\u{207b}\u{b9}");
                    if let Some(Function::User(user)) = self.functions.get(&inverse) {
                        push_once(found, user.name());
                    }
                }
                NodeKind::FunctionArguments { arguments, .. } => {
                    for argument in arguments.iter().flatten() {
                        self.collect_callees(argument, found);
                    }
                }
                _ => {}
            }
        }
    }
}

/// Adds a name to a list that does not hold it yet.
fn push_once(found: &mut Vec<String>, name: &str) {
    if !found.iter().any(|held| held == name) {
        found.push(name.to_owned());
    }
}

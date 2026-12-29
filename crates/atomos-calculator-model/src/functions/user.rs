// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/math-function.vala`, `lib/function-manager.vala`; ported to
//! Rust, the expression parsed once and a call bounded in depth.
//!
//! The functions a person defines: lib/math-function.vala's `MathFunction`
//! and lib/function-manager.vala's reading of a definition.
//!
//! A definition is written `name(a; b) = expression @ description`. Upstream
//! kept the expression as text, re-lexed and re-parsed it at every call with
//! the caller's names in scope, and called itself without bound until the
//! stack ran out (the porting specification, 13 #4 and #7). Here the
//! expression is parsed once, when the function is defined, in the base it
//! was written in, with its parameters, the constants and the person's
//! variables in scope -- no caller's -- and a call deeper than the budget's
//! `call_depth` fails.

use crate::parser::Tree;

/// What a definition says: the function's name, its parameters, its
/// expression and description as written, and the base its numbers are
/// in.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Definition {
    /// The function's name.
    pub name: String,
    /// The names of its parameters, in order.
    pub parameters: Vec<String>,
    /// Its expression, as written.
    pub expression: String,
    /// Its description, as written; empty where there is none.
    pub description: String,
    /// The base the expression's numbers are written in.
    pub base: u32,
}

impl Definition {
    /// Reads `name(a;b)=expression@description` as upstream's
    /// `parse_function_from_string` does: split at the first `=`, the first
    /// `@` after it and the first `(`, the closing brackets dropped from the
    /// parameters, every part trimmed.
    #[must_use]
    pub fn read(text: &str, base: u32) -> Option<Self> {
        let (left, right) = text.split_once('=')?;
        let (expression, description) = right.split_once('@').unwrap_or((right, ""));
        let (name, parameters) = left.trim().split_once('(')?;
        let parameters = parameters.trim().replace(')', "");
        let parameters = if parameters.is_empty() {
            Vec::new()
        } else {
            parameters.split(';').map(str::to_owned).collect()
        };
        Some(Self {
            name: name.trim().to_owned(),
            parameters,
            expression: expression.trim().to_owned(),
            description: description.trim().to_owned(),
            base,
        })
    }

    /// The definition written as a person writes it, which [`Definition::read`]
    /// reads back.
    #[must_use]
    pub fn written(&self) -> String {
        let mut text = format!(
            "{}({})={}",
            self.name,
            self.parameters.join(";"),
            self.expression
        );
        if !self.description.is_empty() {
            text.push('@');
            text.push_str(&self.description);
        }
        text
    }

    /// Whether the name and every parameter are letters alone
    /// (`is_name_valid`).
    #[must_use]
    pub(crate) fn has_valid_names(&self) -> bool {
        is_name_valid(&self.name)
            && self
                .parameters
                .iter()
                .all(|parameter| is_name_valid(parameter))
    }
}

/// Whether a name is letters alone, as a function's and its parameters'
/// must be.
#[must_use]
pub fn is_name_valid(name: &str) -> bool {
    name.chars()
        .all(|letter| letter.is_alphabetic() && !letter.is_numeric())
}

/// A function a person defined, its expression parsed.
#[derive(Debug, Clone, PartialEq)]
pub struct UserFunction {
    definition: Definition,
    body: Tree,
}

impl UserFunction {
    /// A function of its definition and the tree of its expression.
    #[must_use]
    pub fn new(definition: Definition, body: Tree) -> Self {
        Self { definition, body }
    }

    /// Its definition.
    #[must_use]
    pub fn definition(&self) -> &Definition {
        &self.definition
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.definition.name
    }

    /// The tree of its expression.
    #[must_use]
    pub fn body(&self) -> &Tree {
        &self.body
    }
}

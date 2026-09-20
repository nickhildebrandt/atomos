// SPDX-License-Identifier: Apache-2.0

//! Errors, and the source locations that make them actionable.
//!
//! §6 treats error messages as a product feature: every one names where it
//! happened, what was expected against what was found, and what the reader can
//! do about it. The location is carried from the parser through validation
//! rather than reconstructed, because a reconstructed location is a guess.

use std::fmt;

/// A position in a configuration file, one-based, as a reader counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Location {
    /// One-based line number.
    pub line: u64,
    /// One-based column number.
    pub column: u64,
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.column)
    }
}

/// Everything that can go wrong turning a file into a validated configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The YAML did not fit the schema.
    #[error("{path}{}: {message}", Opt(*location))]
    Parse {
        /// The file the source came from.
        path: String,
        /// Where in it, when the parser could say.
        location: Option<Location>,
        /// What the parser objected to.
        message: String,
    },

    /// The YAML parsed, but the configuration it describes is not valid.
    ///
    /// Boxed because it is much larger than the other variants, and it travels
    /// in the `Err` of every validation function.
    #[error(transparent)]
    Invalid(#[from] Box<Invalid>),
}

/// A declaration that cannot be built, and what to do about it.
#[derive(Debug, thiserror::Error)]
#[error(
    "{path}:{location}: {field}: {problem}\n  expected: {expected}\n  found:    {found}\n  {remedy}"
)]
pub struct Invalid {
    /// The file the source came from.
    pub path: String,
    /// The declaration at fault.
    pub location: Location,
    /// The field path, as the user wrote it, e.g. `system.hostname`.
    pub field: String,
    /// What is wrong, in one clause.
    pub problem: String,
    /// What would have been accepted.
    pub expected: String,
    /// What was there instead.
    pub found: String,
    /// What to do about it.
    pub remedy: String,
}

impl Invalid {
    /// Wrap into the boxed error variant the validators return.
    #[must_use]
    pub fn at(self) -> ConfigError {
        ConfigError::Invalid(Box::new(self))
    }
}

/// Renders an optional location as `:line:column`, or nothing.
struct Opt(Option<Location>);

impl fmt::Display for Opt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(l) => write!(f, ":{l}"),
            None => Ok(()),
        }
    }
}

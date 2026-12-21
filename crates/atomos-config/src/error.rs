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
pub enum Error {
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

    /// A single declaration is not valid on its own terms. Level one.
    ///
    /// Boxed because it is much larger than the other variants, and it travels
    /// in the `Err` of every validation function.
    #[error(transparent)]
    Invalid(#[from] Box<Invalid>),

    /// Two or more declarations are each valid and disagree with each other.
    /// Level two.
    #[error(transparent)]
    Contradiction(#[from] Box<Contradiction>),

    /// Choices not written where they apply, every one of them
    /// (`choice-not-written`, Q-518): the files are incomplete, which no
    /// acknowledgement answers.
    #[error(transparent)]
    Unwritten(#[from] Box<crate::choices::Unwritten>),

    /// Findings that hold the command, every one of them (decision 0154):
    /// each held finding about the configuration no acknowledgement
    /// answers, and each refused one.
    #[error(transparent)]
    Unacknowledged(#[from] Box<crate::warnings::Unacknowledged>),
}

impl Error {
    /// The field the configuration is refused at: the one the error names
    /// first, `syntax` where the parser refused it -- what a page that shows
    /// a refused configuration names in its fence (`yaml refused syntax`).
    #[must_use]
    pub fn field(&self) -> &str {
        match self {
            Self::Parse { .. } => "syntax",
            Self::Invalid(invalid) => &invalid.field,
            Self::Contradiction(contradiction) => &contradiction.primary.field,
            Self::Unwritten(unwritten) => unwritten
                .missing
                .first()
                .map_or("choices", |missing| missing.field.as_str()),
            Self::Unacknowledged(unacknowledged) => unacknowledged
                .findings
                .first()
                .and_then(|stopped| stopped.warning.at.as_ref())
                .map_or("acknowledge", |(field, _)| field.as_str()),
        }
    }
}

/// One place in the file that a contradiction involves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    /// Where it was written.
    pub location: Location,
    /// The field path, as the user wrote it.
    pub field: String,
    /// What this place contributes to the contradiction, in one clause.
    pub note: String,
}

impl fmt::Display for Anchor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "line {}: {}: {}",
            self.location.line, self.field, self.note
        )
    }
}

/// Declarations that are each valid and cannot both hold.
///
/// This is what level two reports, and the reason it is its own type: a
/// contradiction has no single line at fault. Pointing at one of the two and
/// calling it the error sends the reader to a line that is very likely correct.
#[derive(Debug, thiserror::Error)]
pub struct Contradiction {
    /// The file the source came from.
    pub path: String,
    /// What cannot hold, in one clause.
    pub problem: String,
    /// The declaration to report first.
    pub primary: Anchor,
    /// The others it disagrees with. Empty when the other half is an
    /// *absence*, which has no line to point at.
    pub related: Vec<Anchor>,
    /// What to do about it.
    pub remedy: String,
}

impl fmt::Display for Contradiction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}: {}\n  {}",
            self.path, self.primary.location, self.problem, self.primary
        )?;
        for anchor in &self.related {
            write!(f, "\n  {anchor}")?;
        }
        write!(f, "\n  {}", self.remedy)
    }
}

impl Contradiction {
    /// Wrap into the boxed error variant the coherence checks return.
    #[must_use]
    pub fn at(self) -> Error {
        Error::Contradiction(Box::new(self))
    }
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
    /// The field path, as the user wrote it, e.g. `hostname`.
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
    pub fn at(self) -> Error {
        Error::Invalid(Box::new(self))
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

#[cfg(test)]
mod tests {
    use std::fmt::{self, Write as _};

    use super::{Anchor, Contradiction, Error, Invalid, Location};

    #[test]
    fn a_parse_error_the_parser_could_not_place_is_said_without_a_place() {
        let error = Error::Parse {
            path: "gw.yaml".to_owned(),
            location: None,
            message: "not YAML".to_owned(),
        };
        assert_eq!(error.to_string(), "gw.yaml: not YAML");
        assert_eq!(error.field(), "syntax");
    }

    #[test]
    fn an_error_names_the_field_it_is_refused_at_first() {
        let place = Location { line: 3, column: 5 };
        let invalid = Invalid {
            path: "gw.yaml".to_owned(),
            location: place,
            field: "hostname".to_owned(),
            problem: "too long".to_owned(),
            expected: "a name".to_owned(),
            found: "x".to_owned(),
            remedy: "shorten it".to_owned(),
        }
        .at();
        assert_eq!(invalid.field(), "hostname");
        let contradiction = Error::Contradiction(Box::new(Contradiction {
            path: "gw.yaml".to_owned(),
            problem: "two things".to_owned(),
            primary: Anchor {
                location: place,
                field: "pools".to_owned(),
                note: "one".to_owned(),
            },
            related: Vec::new(),
            remedy: "say one".to_owned(),
        }));
        assert_eq!(contradiction.field(), "pools");
    }

    #[test]
    fn a_contradiction_stops_where_what_it_is_written_to_fails() {
        // A writer that takes nothing: the first write's error is the whole
        // rendering's.
        struct Refusing;
        impl fmt::Write for Refusing {
            fn write_str(&mut self, _: &str) -> fmt::Result {
                Err(fmt::Error)
            }
        }
        let contradiction = Contradiction {
            path: "gw.yaml".to_owned(),
            problem: "two things".to_owned(),
            primary: Anchor {
                location: Location { line: 1, column: 1 },
                field: "name".to_owned(),
                note: "one".to_owned(),
            },
            related: Vec::new(),
            remedy: "say one".to_owned(),
        };
        assert_eq!(write!(Refusing, "{contradiction}"), Err(fmt::Error));
    }
}

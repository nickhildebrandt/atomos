// SPDX-License-Identifier: Apache-2.0

//! Errors, and the source locations that make them actionable.
//!
//! §6 treats error messages as a product feature: every one names where it
//! happened, what was expected against what was found, and what the reader can
//! do about it. The location is carried from the parser through validation
//! rather than reconstructed, because a reconstructed location is a guess.
//!
//! Every error is an entry of the one catalogue (CONTRIBUTING §6a, roadmap
//! M3.114, decision 0282's E1): [`Error::entry`] names it, and the label a
//! command says it with carries its identifier -- `error[value-refused]:` --
//! taken from the entry where the command says it
//! ([`Error::diagnostics`]), never written into its text a second time.

use std::fmt;

/// A position in a configuration file, one-based, as a reader counts: in
/// the file's order, line by line, then column by column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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
    /// Its entry of the catalogue: what it is looked up by.
    #[must_use]
    pub fn entry(&self) -> &'static atomos_catalogue::Entry {
        match self {
            Self::Parse { .. } => &crate::warnings::SCHEMA_MISMATCH,
            Self::Invalid(_) => &crate::warnings::VALUE_REFUSED,
            Self::Contradiction(_) => &crate::warnings::CONTRADICTION,
            Self::Unwritten(_) => &crate::warnings::CHOICE_NOT_WRITTEN,
            Self::Unacknowledged(_) => &crate::warnings::FINDING_NOT_ACKNOWLEDGED,
        }
    }

    /// Each diagnostic it is, with the entry its label names: one for each
    /// choice not written and each finding that stops the command, each a
    /// diagnostic of its own as a compiler says several (decision 0154),
    /// and the error whole for the rest.
    #[must_use]
    pub fn diagnostics(&self) -> Vec<(&'static atomos_catalogue::Entry, String)> {
        match self {
            Self::Unwritten(unwritten) => unwritten
                .missing
                .iter()
                .map(|missing| (&crate::warnings::CHOICE_NOT_WRITTEN, missing.to_string()))
                .collect(),
            Self::Unacknowledged(unacknowledged) => unacknowledged
                .findings
                .iter()
                .map(|stopped| (stopped.entry(), stopped.to_string()))
                .collect(),
            Self::Parse { .. } | Self::Invalid(_) | Self::Contradiction(_) => {
                vec![(self.entry(), self.to_string())]
            }
        }
    }

    /// It, a declaration refused on its own terms said at the field
    /// `refield` makes of the one it names -- a check refused as a check, said
    /// of the place it is written in, among a test's steps or a site's --
    /// and any other error as it is.
    #[must_use]
    pub(crate) fn refielded(self, refield: impl FnOnce(&str) -> String) -> Self {
        match self {
            Self::Invalid(mut invalid) => {
                invalid.field = refield(&invalid.field);
                Self::Invalid(invalid)
            }
            other => other,
        }
    }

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

    /// Partition of the errors a field is made anew of: a declaration
    /// refused, said at the new field; any other error as it is. Oracle:
    /// the error's own field (`Error::field`).
    #[test]
    fn a_refusal_is_said_at_the_field_made_of_its_own_and_another_error_as_it_is() {
        let invalid = Error::from(Box::new(Invalid {
            path: "gw.yaml".to_owned(),
            location: Location { line: 3, column: 5 },
            field: "tests.unit".to_owned(),
            problem: "no unit".to_owned(),
            expected: "a unit".to_owned(),
            found: "x".to_owned(),
            remedy: "name one".to_owned(),
        }));
        let steps = |field: &str| field.replacen("tests.", "tests.steps.", 1);
        assert_eq!(invalid.refielded(steps).field(), "tests.steps.unit");
        let parse = Error::Parse {
            path: "gw.yaml".to_owned(),
            location: None,
            message: "not YAML".to_owned(),
        };
        assert_eq!(parse.refielded(steps).field(), "syntax");
    }

    #[test]
    fn a_parse_error_the_parser_could_not_place_is_said_without_a_place() {
        let error = Error::Parse {
            path: "gw.yaml".to_owned(),
            location: None,
            message: "not YAML".to_owned(),
        };
        assert_eq!(error.to_string(), "gw.yaml: not YAML");
        assert_eq!(
            error
                .diagnostics()
                .into_iter()
                .map(|(entry, text)| (entry.id, text))
                .collect::<Vec<_>>(),
            [("schema-mismatch", "gw.yaml: not YAML".to_owned())]
        );
        assert_eq!(error.field(), "syntax");
        assert_eq!(error.entry().id, "schema-mismatch");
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
        assert_eq!(invalid.entry().id, "value-refused");
        assert!(
            invalid
                .to_string()
                .starts_with("gw.yaml:3:5: hostname: too long"),
            "{invalid}"
        );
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
        assert_eq!(contradiction.entry().id, "contradiction");
        assert_eq!(
            contradiction.to_string(),
            "gw.yaml:3:5: two things\n  line 3: pools: one\n  say one"
        );
    }

    /// Partition of the errors by their kind (decision 0282, E1): each
    /// variant is one entry of the catalogue, refused, with its page.
    #[test]
    fn every_error_is_an_entry_of_the_catalogue_that_is_refused() {
        let unwritten = Error::Unwritten(Box::new(crate::choices::Unwritten {
            missing: Vec::new(),
        }));
        let unacknowledged = crate::warnings::Unacknowledged {
            findings: Vec::new(),
        }
        .at();
        assert_eq!(unwritten.entry().id, "choice-not-written");
        assert_eq!(unacknowledged.entry().id, "finding-not-acknowledged");
        for error in [unwritten, unacknowledged] {
            assert_eq!(error.entry().kind, atomos_catalogue::Kind::Refused);
            assert_eq!(
                crate::warnings::entry(error.entry().id),
                Some(error.entry())
            );
        }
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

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
//!
//! What an error is shown as to a person -- its line, masked, and what is
//! refused marked beneath it -- is [`crate::diagnostic`]'s: an error carries
//! its places, and its text says what is wrong, never where a second time.
//! Its `Display` is the same in one paragraph without the lines, for a log.

use std::fmt;

use atomos_yaml::Spanned;

use crate::diagnostic::{Diagnostic, Place};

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
    #[error("{path}{}: {}{message}", Opt(*location), Field(field))]
    Parse {
        /// The file the source came from.
        path: String,
        /// Where in it, when the parser could say.
        location: Option<Location>,
        /// The field it is at, as the configuration names a field: empty
        /// where the grammar refused the text before any field was known.
        /// Boxed, as `help` is, so that the error every reading returns
        /// stays small.
        field: Box<str>,
        /// What the parser objected to.
        message: String,
        /// What to write, where a mend is known: the key a key nobody
        /// knows was probably meant to be, the words a choice has.
        help: Option<Box<str>>,
        /// Whether `field` is a key its block does not take -- one nobody
        /// knows, or one the language removed: what is written under it
        /// may be a secret's field mistyped, and is shown as a secret's,
        /// and the refusal is said of the block the key is in.
        withheld: bool,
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

    /// A field that asks for a part of atomos nothing builds yet, said at
    /// its line after every other finding of its file (D-20261226-1701,
    /// [`crate::unbuilt`]): no acknowledgement answers it.
    #[error(transparent)]
    Unbuilt(#[from] Box<crate::unbuilt::Refused>),

    /// Every refusal one reading of a project said, independent of each
    /// other, two at least, in the order the files were read
    /// (D-20261225-0413-6): what a person mends in one pass.
    #[error("{}", Listed(.0))]
    Refusals(Vec<Error>),
}

/// Several refusals, each on its paragraph.
struct Listed<'a>(&'a [Error]);

impl fmt::Display for Listed<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, error) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str("\n")?;
            }
            write!(f, "{error}")?;
        }
        Ok(())
    }
}

/// A field's path before what is said of it: nothing where there is none.
struct Field<'a>(&'a str);

impl fmt::Display for Field<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            Ok(())
        } else {
            write!(f, "{}: ", self.0)
        }
    }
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
            Self::Unbuilt(_) => &crate::warnings::PART_NOT_BUILT,
            Self::Refusals(refusals) => refusals
                .first()
                .map_or(&crate::warnings::SCHEMA_MISMATCH, Self::entry),
        }
    }

    /// `refusals`, each of them: the one alone where there is one, every
    /// one -- each of several flattened into its own -- where there are
    /// more; `None` where there is none.
    #[must_use]
    pub fn every(refusals: Vec<Self>) -> Option<Self> {
        let mut refusals = refusals.into_iter();
        let first = refusals.next()?;
        Some(Self::several(first, refusals.collect()))
    }

    /// `first` and the refusals after it, as [`Error::every`] says them.
    #[must_use]
    pub fn several(first: Self, rest: Vec<Self>) -> Self {
        let mut flat: Vec<Self> = Vec::new();
        for refused in std::iter::once(first).chain(rest) {
            match refused {
                Self::Refusals(several) => flat.extend(several),
                one => flat.push(one),
            }
        }
        match flat.pop() {
            Some(last) if flat.is_empty() => last,
            Some(last) => {
                flat.push(last);
                Self::Refusals(flat)
            }
            None => Self::Refusals(flat),
        }
    }

    /// Each diagnostic it is, with the entry its label names: one for each
    /// choice not written, each finding that stops the command and each
    /// refusal of several, each a diagnostic of its own as a compiler says
    /// several (decision 0154), and the error whole for the rest.
    #[must_use]
    pub fn diagnostics(&self) -> Vec<Diagnostic> {
        match self {
            Self::Unwritten(unwritten) => unwritten
                .missing
                .iter()
                .map(crate::choices::Missing::diagnostic)
                .collect(),
            Self::Unacknowledged(unacknowledged) => unacknowledged
                .findings
                .iter()
                .map(crate::warnings::Stopped::diagnostic)
                .collect(),
            Self::Refusals(refusals) => {
                let mut said: Vec<Diagnostic> =
                    refusals.iter().flat_map(Self::diagnostics).collect();
                // What is under every key a file's block does not take is
                // a secret's in each line of that file shown, not only in
                // its own refusal's: another refusal's line may hold it.
                let withheld: Vec<(String, String)> = said
                    .iter()
                    .filter_map(|one| {
                        one.primary
                            .as_ref()
                            .map(|place| (&place.path, &one.withheld))
                    })
                    .flat_map(|(path, fields)| {
                        fields.iter().map(|field| (path.clone(), field.clone()))
                    })
                    .collect();
                for one in &mut said {
                    let path = one.primary.as_ref().map(|place| place.path.clone());
                    for (file, field) in &withheld {
                        if path.as_ref() == Some(file) && !one.withheld.contains(field) {
                            one.withheld.push(field.clone());
                        }
                    }
                }
                said
            }
            Self::Parse {
                path,
                location,
                field,
                message,
                help,
                withheld,
            } => {
                let said_of: &str = if *withheld {
                    field.rsplit_once('.').map_or("", |(block, _)| block)
                } else {
                    field
                };
                // A removed key's refusal: the key refused, said of its
                // block, and its mend as `help:`.
                let removal = crate::schema::removed::said_and_mend(message, field);
                let header = removal
                    .as_ref()
                    .map_or(message.as_str(), |(refused, _)| refused.as_str());
                let mut said = Diagnostic::new(self.entry(), format!("{}{header}", Field(said_of)));
                said.primary = Some(Place {
                    path: path.clone(),
                    location: *location,
                    note: None,
                });
                said.help = removal
                    .map(|(_, mend)| mend.to_owned())
                    .or_else(|| help.as_deref().map(str::to_owned));
                said.withheld = withheld.then(|| field.to_string()).into_iter().collect();
                vec![said]
            }
            Self::Invalid(invalid) => {
                let mut said = Diagnostic::new(
                    self.entry(),
                    format!("{}{}", Field(&invalid.field), invalid.problem),
                );
                said.primary = Some(Place {
                    path: invalid.path.clone(),
                    location: Some(invalid.location),
                    note: None,
                });
                said.expected = Some(invalid.expected.clone());
                said.found = Some(invalid.found.clone());
                said.help = Some(invalid.remedy.clone());
                vec![said]
            }
            Self::Unbuilt(refused) => vec![refused.diagnostic(self.entry())],
            Self::Contradiction(contradiction) => {
                let place = |anchor: &Anchor| Place {
                    path: anchor
                        .file
                        .clone()
                        .unwrap_or_else(|| contradiction.path.clone()),
                    location: Some(anchor.location),
                    note: Some(format!("{}: {}", anchor.field, anchor.note)),
                };
                let mut said = Diagnostic::new(self.entry(), contradiction.problem.clone());
                said.primary = Some(place(&contradiction.primary));
                said.related = contradiction.related.iter().map(place).collect();
                said.help = Some(contradiction.remedy.clone());
                vec![said]
            }
        }
    }

    /// Its refusals parted by `waits`, which says of a place -- a file as
    /// the commands name it, and a line and column in it -- whether a value
    /// a reading did not run stands there (R139-7): every refusal none of
    /// whose places waits, together, where there is any; and each refusal
    /// one of whose places waits -- a contradiction's of any of its places
    /// -- in the order they are said. A choice not written and a finding
    /// that holds the command are of no value put in, and stand.
    #[must_use]
    pub fn parted(self, waits: impl Fn(&str, Location) -> bool) -> (Option<Self>, Vec<Self>) {
        let leaves = match self {
            Self::Refusals(several) => several,
            one => vec![one],
        };
        let (waiting, standing): (Vec<Self>, Vec<Self>) = leaves
            .into_iter()
            .partition(|refused| refused.places().any(|(path, at)| waits(path, at)));
        (Self::every(standing), waiting)
    }

    /// The places a refusal is said at, each a file as the commands name
    /// it and a line and column in it: a contradiction's every place, and
    /// none of a choice not written or a finding.
    pub fn places(&self) -> Box<dyn Iterator<Item = (&str, Location)> + '_> {
        match self {
            Self::Parse {
                path,
                location: Some(location),
                ..
            } => Box::new(std::iter::once((path.as_str(), *location))),
            Self::Invalid(invalid) => {
                Box::new(std::iter::once((invalid.path.as_str(), invalid.location)))
            }
            Self::Contradiction(contradiction) => Box::new(
                std::iter::once(&contradiction.primary)
                    .chain(&contradiction.related)
                    .map(|anchor| {
                        (
                            anchor.file.as_deref().unwrap_or(&contradiction.path),
                            anchor.location,
                        )
                    }),
            ),
            Self::Unbuilt(refused) => {
                Box::new(std::iter::once((refused.path.as_str(), refused.location)))
            }
            Self::Refusals(several) => Box::new(several.iter().flat_map(Self::places)),
            Self::Parse { location: None, .. } | Self::Unwritten(_) | Self::Unacknowledged(_) => {
                Box::new(std::iter::empty())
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

    /// The entries its diagnostics name beside the ones their labels name:
    /// each held finding a stop says no acknowledgement answers, in the
    /// order they are said -- whose page is what a reader of the stop reads
    /// on to (roadmap M14.8).
    #[must_use]
    pub fn named(&self) -> Vec<&'static atomos_catalogue::Entry> {
        match self {
            Self::Unacknowledged(unacknowledged) => unacknowledged
                .findings
                .iter()
                .map(|stopped| stopped.warning.entry)
                .filter(|entry| entry.kind != atomos_catalogue::Kind::Refused)
                .collect(),
            Self::Refusals(refusals) => refusals.iter().flat_map(Self::named).collect(),
            // A part not built is refused, whose entry no label names
            // beside its own.
            Self::Parse { .. }
            | Self::Invalid(_)
            | Self::Unbuilt(_)
            | Self::Contradiction(_)
            | Self::Unwritten(_) => Vec::new(),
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
            Self::Unbuilt(refused) => &refused.field,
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
            Self::Refusals(refusals) => refusals.first().map_or("syntax", Self::field),
        }
    }
}

/// One place in the file that a contradiction involves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    /// The file it is in, where it is another than the contradiction's own.
    pub file: Option<String>,
    /// Where it was written.
    pub location: Location,
    /// The field path, as the user wrote it.
    pub field: String,
    /// What this place contributes to the contradiction, in one clause.
    pub note: String,
}

impl Anchor {
    /// Its field, its file before it where that is another than the
    /// contradiction's own -- `atomos.project.yaml: networks.range` -- as a
    /// refusal said in one paragraph names it.
    #[must_use]
    pub fn qualified_field(&self) -> String {
        match &self.file {
            Some(file) => format!("{file}: {}", self.field),
            None => self.field.clone(),
        }
    }
}

impl fmt::Display for Anchor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "line {}: {}: {}",
            self.location.line,
            self.qualified_field(),
            self.note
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

    /// The refusal of `address`, a URL `field` of the file `path` holds:
    /// `found:` is the address as a refusal shows it, and only that --
    /// what is refused in it, part by part, quoting no user, password,
    /// query or fragment, nor any part of a text that holds an `@`
    /// ([`atomos_uri::Written`]); the field's own words say what is wrong,
    /// what is expected and what to do: the problem, the expected and the
    /// remedy, in this order. A refusal of such a field is built here, from
    /// the address read, so that the text as written cannot reach a
    /// person's screen (CONTRIBUTING.md §6, "never a secret"):
    ///
    /// ```
    /// use atomos_config::error::Invalid;
    /// use atomos_config::schema::address::Url;
    /// use atomos_text_location::Location;
    /// use atomos_yaml::Spanned;
    ///
    /// let to = Spanned::new(Url::read("https://ship:s3cret@example.com"), Location::UNKNOWN);
    /// let refused = Invalid::of_address(
    ///     "atomos.project.yaml",
    ///     "telemetry.to",
    ///     &to,
    ///     ("not the address of a receiver over HTTPS", "https://example.com", "write it"),
    /// );
    /// assert_eq!(refused.found, "an address with a user and a password before its host (not shown)");
    /// assert_eq!(refused.remedy, "write it");
    /// ```
    ///
    /// Where the address may be a password cut short at a `/`, `?` or `#`,
    /// the remedy says how to write it ([`atomos_uri::Written::mend`]):
    ///
    /// ```
    /// use atomos_config::error::Invalid;
    /// use atomos_config::schema::address::Url;
    /// use atomos_text_location::Location;
    /// use atomos_yaml::Spanned;
    ///
    /// let to = Spanned::new(Url::read("https://ship:s3cret#PW@example.com"), Location::UNKNOWN);
    /// let refused = Invalid::of_address("p.yaml", "telemetry.to", &to, ("bad", "https://e", "write it"));
    /// assert_eq!(refused.found, "the port is no number from 0 to 65535, at byte 13 (the address holds an `@` after it)");
    /// assert_eq!(
    ///     refused.remedy,
    ///     "write it; where a password holds a `/`, `?` or `#`, write them %2F, %3F and %23: each \
    ///      ends the authority before its `@`",
    /// );
    /// ```
    ///
    /// The text as written is no address it takes:
    ///
    /// ```compile_fail,E0308
    /// use atomos_config::error::Invalid;
    /// use atomos_text_location::Location;
    /// use atomos_yaml::Spanned;
    ///
    /// let to = Spanned::new("https://ship:s3cret@example.com".to_owned(), Location::UNKNOWN);
    /// let _ = Invalid::of_address(
    ///     "atomos.project.yaml",
    ///     "telemetry.to",
    ///     &to,
    ///     ("not the address of a receiver over HTTPS", "https://example.com", "write it"),
    /// );
    /// ```
    #[must_use]
    pub fn of_address(
        path: &str,
        field: &str,
        address: &Spanned<crate::schema::address::Url>,
        (problem, expected, remedy): (&str, &str, &str),
    ) -> Self {
        Self {
            path: path.to_owned(),
            location: crate::schema::at(address),
            field: field.to_owned(),
            problem: problem.to_owned(),
            expected: expected.to_owned(),
            found: address.value.to_string(),
            remedy: match address.value.mend() {
                Some(mend) => format!("{remedy}; {mend}"),
                None => remedy.to_owned(),
            },
        }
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
            field: Box::default(),
            message: "not YAML".to_owned(),
            help: None,
            withheld: false,
        };
        assert_eq!(parse.refielded(steps).field(), "syntax");
    }

    /// A refusal at `line`, column 1, of `path`.
    fn invalid_at(path: &str, line: u64) -> Error {
        Error::from(Box::new(Invalid {
            path: path.to_owned(),
            location: Location { line, column: 1 },
            field: "f".to_owned(),
            problem: "no".to_owned(),
            expected: "yes".to_owned(),
            found: "no".to_owned(),
            remedy: "mend".to_owned(),
        }))
    }

    /// Verifies: REQ-CONFIG-724. Technique: partition over each kind of
    /// refusal -- placed and not, a parse error placed and not, a
    /// contradiction by its first place and by another, a choice not
    /// written, several and several within several --
    /// parted by one place that waits. Oracle: `Error::parted`'s contract
    /// -- a refusal waits where any of its places does, and the rest stand
    /// together in their order.
    #[test]
    fn a_refusal_waits_where_one_of_its_places_waits_and_every_other_stands() {
        let waits = |path: &str, at: Location| path == "gw.yaml" && at.line == 7;
        let anchor = |line| Anchor {
            file: None,
            location: Location { line, column: 1 },
            field: "f".to_owned(),
            note: "here".to_owned(),
        };
        let contradiction = |primary, related: u64| {
            Contradiction {
                path: "gw.yaml".to_owned(),
                problem: "both".to_owned(),
                primary: anchor(primary),
                related: vec![anchor(related)],
                remedy: "one".to_owned(),
            }
            .at()
        };
        let unplaced = Error::Parse {
            path: "gw.yaml".to_owned(),
            location: None,
            field: Box::default(),
            message: "not YAML".to_owned(),
            help: None,
            withheld: false,
        };
        let placed = Error::Parse {
            path: "gw.yaml".to_owned(),
            location: Some(Location { line: 7, column: 3 }),
            field: Box::default(),
            message: "not a number".to_owned(),
            help: None,
            withheld: false,
        };
        let unwritten = Error::from(Box::new(crate::choices::Unwritten {
            missing: Vec::new(),
        }));
        let (left, waiting) = Error::Refusals(vec![
            invalid_at("gw.yaml", 7),
            invalid_at("other.yaml", 7),
            contradiction(7, 2),
            contradiction(2, 7),
            contradiction(2, 3),
            unplaced,
            placed,
            unwritten,
            Error::Refusals(vec![invalid_at("gw.yaml", 7)]),
        ])
        .parted(waits);
        assert_eq!(waiting.len(), 5, "{waiting:?}");
        assert!(
            matches!(
                &left,
                Some(Error::Refusals(left)) if left.len() == 4
                    && matches!(&left[0], Error::Invalid(invalid) if invalid.path == "other.yaml")
            ),
            "several stand, the first first: {left:?}"
        );
        let (left, waiting) = invalid_at("gw.yaml", 7).parted(waits);
        assert!(left.is_none() && waiting.len() == 1);
        let (left, waiting) = invalid_at("gw.yaml", 8).parted(waits);
        assert!(left.is_some() && waiting.is_empty());
    }

    #[test]
    fn a_parse_error_the_parser_could_not_place_is_said_without_a_place() {
        let error = Error::Parse {
            path: "gw.yaml".to_owned(),
            location: None,
            field: Box::default(),
            message: "not YAML".to_owned(),
            help: None,
            withheld: false,
        };
        assert_eq!(error.to_string(), "gw.yaml: not YAML");
        let said = error.diagnostics();
        assert_eq!(said.len(), 1);
        assert_eq!(said[0].entry.id, "schema-mismatch");
        assert_eq!(said[0].message, "not YAML");
        assert_eq!(
            said[0].rendered(&|_: &str| None).laid_out(None),
            [" --> gw.yaml"]
        );
        assert_eq!(error.field(), "syntax");
        assert_eq!(error.entry().id, "schema-mismatch");
    }

    /// Partition of how refusals are put together: none, one, several,
    /// several of several, and an empty several. Oracle: the refusals
    /// handed in, each once, in their order.
    #[test]
    fn every_refusal_of_a_reading_is_one_error_whose_diagnostics_are_each() {
        let parse = |line: u64, field: &str| Error::Parse {
            path: "gw.yaml".to_owned(),
            location: Some(Location { line, column: 1 }),
            field: field.into(),
            message: "unknown field".to_owned(),
            help: Some("did you mean `a`?".into()),
            withheld: field.contains('.'),
        };
        assert!(Error::every(Vec::new()).is_none());
        let one = Error::every(vec![parse(1, "b")]).expect("one");
        assert!(matches!(one, Error::Parse { .. }), "{one}");
        assert_eq!(one.field(), "syntax");
        let several = Error::every(vec![
            parse(1, "b"),
            Error::Refusals(vec![parse(2, "c"), parse(3, "e.d")]),
        ])
        .expect("several");
        let Error::Refusals(flat) = &several else {
            panic!("{several}");
        };
        assert_eq!(flat.len(), 3);
        assert_eq!(several.field(), "syntax");
        assert_eq!(several.entry().id, "schema-mismatch");
        // Refusals of the file name no held finding to read on to: each is
        // its own entry's, said at its label.
        assert_eq!(several.named(), Vec::<&atomos_catalogue::Entry>::new());
        assert_eq!(
            several.to_string(),
            "gw.yaml:1:1: b: unknown field\ngw.yaml:2:1: c: unknown field\n\
             gw.yaml:3:1: e.d: unknown field"
        );
        let said = several.diagnostics();
        assert_eq!(
            said.iter()
                .map(|said| said.message.as_str())
                .collect::<Vec<_>>(),
            ["b: unknown field", "c: unknown field", "e: unknown field"]
        );
        // What is written under a key nobody knows is shown as a secret's,
        // and its refusal is said of the block it is in.
        // Every refusal of the file hides what is under each key not taken
        // in it: `b` and `c` are in no block, so only `e.d` is withheld.
        assert_eq!(said[0].withheld, ["e.d"]);
        assert_eq!(said[2].withheld, ["e.d"]);
        assert_eq!(said[0].help.as_deref(), Some("did you mean `a`?"));
        // Several of none is still the refusal it was handed.
        let empty = Error::several(Error::Refusals(Vec::new()), Vec::new());
        assert!(matches!(&empty, Error::Refusals(none) if none.is_empty()));
        assert_eq!(empty.field(), "syntax");
        assert_eq!(empty.entry().id, "schema-mismatch");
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
                file: None,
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
        let said = invalid.diagnostics();
        assert_eq!(
            (
                said[0].message.as_str(),
                said[0].expected.as_deref(),
                said[0].found.as_deref(),
                said[0].help.as_deref()
            ),
            (
                "hostname: too long",
                Some("a name"),
                Some("x"),
                Some("shorten it")
            )
        );
        let other = Anchor {
            file: Some("atomos.project.yaml".to_owned()),
            location: Location { line: 9, column: 1 },
            field: "networks".to_owned(),
            note: "two".to_owned(),
        };
        assert_eq!(
            other.to_string(),
            "line 9: atomos.project.yaml: networks: two"
        );
        let Error::Contradiction(mut contradiction) = contradiction else {
            panic!("a contradiction");
        };
        contradiction.related.push(other);
        let said = Error::Contradiction(contradiction).diagnostics();
        let places: Vec<(&str, Option<&str>)> = said[0]
            .primary
            .iter()
            .chain(&said[0].related)
            .map(|place| (place.path.as_str(), place.note.as_deref()))
            .collect();
        assert_eq!(
            places,
            [
                ("gw.yaml", Some("pools: one")),
                ("atomos.project.yaml", Some("networks: two"))
            ]
        );
        assert_eq!(said[0].help.as_deref(), Some("say one"));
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
                file: None,
                location: Location { line: 1, column: 1 },
                field: "name".to_owned(),
                note: "one".to_owned(),
            },
            related: Vec::new(),
            remedy: "say one".to_owned(),
        };
        assert_eq!(write!(Refusing, "{contradiction}"), Err(fmt::Error));
    }

    /// Technique: error guessing (two refusals on one line, one a key
    /// nobody knows). Oracle: the line of the other refusal shows what is
    /// under that key as a secret's -- the fixed number of asterisks.
    #[test]
    fn a_key_not_taken_is_withheld_in_every_line_its_file_shows() {
        let text = "pppoe: {user: [x], pasword: S3cretS3cret}\n";
        let refused = |column: u64, field: &str, withheld: bool| Error::Parse {
            path: "gw.yaml".to_owned(),
            location: Some(Location { line: 1, column }),
            field: field.into(),
            message: "refused".to_owned(),
            help: None,
            withheld,
        };
        let both = Error::several(
            refused(15, "pppoe.user", false),
            vec![refused(20, "pppoe.pasword", true)],
        );
        let said = both.diagnostics();
        let source = |path: &str| (path == "gw.yaml").then(|| text.to_owned());
        let user = said[0].rendered(&source).laid_out(None).join("\n");
        let whole = "*".repeat(atomos_yaml::excerpt::WHOLE);
        // The closing brace too: what follows a secret on its line is drawn
        // with it.
        assert!(user.contains(&format!("pasword: {whole}\n")), "{user}");
        assert!(!user.contains("S3cret"), "{user}");
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Relationships between binary packages, as Debian Policy 7.1 writes them
//! in `Depends`, `Pre-Depends`, `Recommends`, `Suggests`, `Enhances`,
//! `Breaks` and `Conflicts`: `libc6 (>= 2.38), default-dbus | dbus-x11,
//! perl:any`.
//!
//! - **A relationship** is one of the list between commas; it is satisfied
//!   by any one of its alternatives, between bars.
//! - **An alternative** is a package's name (Policy 5.6.1), an architecture
//!   qualifier after a colon -- `:any`, `:native` or an architecture's name
//!   (Multi-Arch) -- and a version constraint in parentheses: an operator,
//!   `<<`, `<=`, `=`, `>=` or `>>`, and a version (Policy 5.6.12). The
//!   obsolete `<` and `>` are read as dpkg still reads them, as `<=` and
//!   `>=`.
//! - **White space**, line breaks among it, means nothing between the
//!   parts: the field is a folded one.
//!
//! The architecture and build-profile restrictions a source package's
//! `Build-Depends` writes in brackets and angle brackets are no part of a
//! binary package's relationships, and are refused as dpkg refuses them.

use std::cmp::Ordering;
use std::fmt;

use crate::version::{self, compare};

atomos_error::error! {
    /// Why a field is not a list of relationships.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// An alternative of nothing: two commas or bars with nothing between,
        /// or one at either end.
        #[error("{field:?}: an alternative with no package in it")]
        Empty {
            /// The field.
            field: String,
        },
        /// A name that is not a package's.
        #[error("{written:?}: not a package's name as Debian Policy 5.6.1 allows one")]
        Name {
            /// The alternative.
            written: String,
        },
        /// An architecture qualifier that is no architecture's name.
        #[error("{written:?}: its architecture qualifier is not an architecture's name")]
        Architecture {
            /// The alternative.
            written: String,
        },
        /// A constraint that is not one operator and one version in
        /// parentheses, or something after it.
        #[error("{written:?}: not a version constraint in parentheses")]
        Constraint {
            /// The alternative.
            written: String,
        },
        /// An operator Policy does not know.
        #[error("{written:?}: not one of the operators <<, <=, =, >= and >>")]
        Operator {
            /// The alternative.
            written: String,
        },
        /// A constraint's version that is not one.
        #[error("{written:?}: its constraint's version does not read")]
        Version {
            /// The alternative.
            written: String,
            /// Why it does not, boxed so that every error of a field stays a
            /// few words wide wherever it is carried.
            #[source]
            why: Box<version::Error>,
        },
    }
}

/// How a version must compare with the one a constraint names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operator {
    /// `<<`
    Earlier,
    /// `<=`
    EarlierOrEqual,
    /// `=`
    Equal,
    /// `>=`
    LaterOrEqual,
    /// `>>`
    Later,
}

impl Operator {
    /// The operator `written`, the obsolete `<` and `>` as dpkg reads them.
    fn of(written: &str) -> Option<Self> {
        Some(match written {
            "<<" => Self::Earlier,
            "<=" | "<" => Self::EarlierOrEqual,
            "=" => Self::Equal,
            ">=" | ">" => Self::LaterOrEqual,
            ">>" => Self::Later,
            _ => return None,
        })
    }

    /// Whether `ordering` -- a version against the named one -- is allowed.
    #[must_use]
    pub fn allows(self, ordering: Ordering) -> bool {
        match self {
            Self::Earlier => ordering == Ordering::Less,
            Self::EarlierOrEqual => ordering != Ordering::Greater,
            Self::Equal => ordering == Ordering::Equal,
            Self::LaterOrEqual => ordering != Ordering::Less,
            Self::Later => ordering == Ordering::Greater,
        }
    }

    /// The operator as Policy writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Earlier => "<<",
            Self::EarlierOrEqual => "<=",
            Self::Equal => "=",
            Self::LaterOrEqual => ">=",
            Self::Later => ">>",
        }
    }
}

/// A version constraint: an operator and the version it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Constraint {
    /// The operator.
    pub operator: Operator,
    /// The version.
    pub version: String,
}

/// One alternative of a relationship.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alternative {
    /// The package's name, real or virtual.
    pub name: String,
    /// Its architecture qualifier, where it writes one.
    pub architecture: Option<String>,
    /// Its version constraint, where it writes one.
    pub constraint: Option<Constraint>,
}

impl Alternative {
    /// Whether a real package at `version` satisfies it.
    #[must_use]
    pub fn allows(&self, version: &str) -> bool {
        self.constraint.as_ref().is_none_or(|constraint| {
            constraint
                .operator
                .allows(compare(version, &constraint.version))
        })
    }

    /// Whether a package that provides this name at `provided` -- a
    /// version, or none -- satisfies it: any does where no version is
    /// asked for, and only one that provides a version where one is
    /// (Policy 7.5).
    #[must_use]
    pub fn allows_provided(&self, provided: Option<&str>) -> bool {
        match (&self.constraint, provided) {
            (None, _) => true,
            (Some(_), Some(version)) => self.allows(version),
            (Some(_), None) => false,
        }
    }
}

impl fmt::Display for Alternative {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.name)?;
        if let Some(architecture) = &self.architecture {
            write!(formatter, ":{architecture}")?;
        }
        match &self.constraint {
            Some(constraint) => write!(
                formatter,
                " ({} {})",
                constraint.operator.word(),
                constraint.version
            ),
            None => Ok(()),
        }
    }
}

/// A relationship: its alternatives, never none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relation {
    /// The alternatives, in the order written: the first that can be had
    /// is the one taken where none is satisfied.
    pub alternatives: Vec<Alternative>,
}

impl fmt::Display for Relation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (at, alternative) in self.alternatives.iter().enumerate() {
            if at > 0 {
                formatter.write_str(" | ")?;
            }
            write!(formatter, "{alternative}")?;
        }
        Ok(())
    }
}

/// White space between a relationship's parts: a folded field's.
const BLANK: [char; 3] = [' ', '\t', '\n'];

/// The relationships `field` lists; none for an empty field.
///
/// # Errors
///
/// [`Error`], for the first alternative that does not read.
pub fn read(field: &str) -> Result<Vec<Relation>, Error> {
    if field.trim_matches(BLANK).is_empty() {
        return Ok(Vec::new());
    }
    field
        .split(',')
        .map(|relation| {
            let alternatives = relation
                .split('|')
                .map(|written| alternative(written.trim_matches(BLANK), field))
                .collect::<Result<_, _>>()?;
            Ok(Relation { alternatives })
        })
        .collect()
}

/// One alternative, `name[:architecture] [(operator version)]`, of `field`.
fn alternative(written: &str, field: &str) -> Result<Alternative, Error> {
    if written.is_empty() {
        return Err(Error::Empty {
            field: field.to_owned(),
        });
    }
    let refused = |error: fn(String) -> Error| Err(error(written.to_owned()));
    let (head, constraint) = match written.split_once('(') {
        Some((head, rest)) => {
            let Some(inside) = rest.strip_suffix(')') else {
                return refused(|written| Error::Constraint { written });
            };
            (head.trim_matches(BLANK), Some(inside.trim_matches(BLANK)))
        }
        None => (written, None),
    };
    let (name, architecture) = match head.split_once(':') {
        Some((name, architecture)) => (name, Some(architecture)),
        None => (head, None),
    };
    if !crate::name::readable(name) {
        return refused(|written| Error::Name { written });
    }
    if architecture.is_some_and(|architecture| !is_architecture(architecture)) {
        return refused(|written| Error::Architecture { written });
    }
    let constraint = match constraint {
        Some(inside) => {
            let split = inside
                .find(|character: char| !"<=>".contains(character))
                .unwrap_or(inside.len());
            let (operator, version) = inside.split_at(split);
            let Some(operator) = Operator::of(operator) else {
                return refused(|written| Error::Operator { written });
            };
            let version = version.trim_matches(BLANK);
            if let Err(why) = version::read(version) {
                return Err(Error::Version {
                    written: written.to_owned(),
                    why: Box::new(why),
                });
            }
            Some(Constraint {
                operator,
                version: version.to_owned(),
            })
        }
        None => None,
    };
    Ok(Alternative {
        name: name.to_owned(),
        architecture: architecture.map(str::to_owned),
        constraint,
    })
}

/// Whether `text` is an architecture qualifier: `any`, `native`, or an
/// architecture's name as dpkg-architecture(1) has one -- lower-case
/// letters, digits and hyphens, starting with a letter or a digit.
fn is_architecture(text: &str) -> bool {
    text.starts_with(|first: char| first.is_ascii_lowercase() || first.is_ascii_digit())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use super::{Alternative, Constraint, Error, Operator, read};
    use crate::version;

    // Technique: equivalence classes of Policy 7.1's grammar -- names,
    // qualifiers, each operator, alternatives, white space -- and the
    // boundaries of an operator's ordering; oracle: the policy.

    fn alternative(
        name: &str,
        architecture: Option<&str>,
        constraint: Option<(Operator, &str)>,
    ) -> Alternative {
        Alternative {
            name: name.to_owned(),
            architecture: architecture.map(str::to_owned),
            constraint: constraint.map(|(operator, version)| Constraint {
                operator,
                version: version.to_owned(),
            }),
        }
    }

    #[test]
    fn a_field_reads_as_its_relationships_and_their_alternatives() {
        let read = read("libc6 (>= 2.38), default-dbus | dbus-x11,\n perl:any, bb\t(<<\t2)")
            .expect("it reads");
        let alternatives: Vec<Vec<Alternative>> = read
            .into_iter()
            .map(|relation| relation.alternatives)
            .collect();
        assert_eq!(
            alternatives,
            [
                vec![alternative(
                    "libc6",
                    None,
                    Some((Operator::LaterOrEqual, "2.38"))
                )],
                vec![
                    alternative("default-dbus", None, None),
                    alternative("dbus-x11", None, None)
                ],
                vec![alternative("perl", Some("any"), None)],
                vec![alternative("bb", None, Some((Operator::Earlier, "2")))],
            ]
        );
    }

    #[test]
    fn an_empty_field_names_nothing() {
        assert_eq!(read(""), Ok(Vec::new()));
        assert_eq!(read(" \n\t"), Ok(Vec::new()));
    }

    #[test]
    fn every_operator_reads_and_allows_what_its_name_says() {
        use Ordering::{Equal, Greater, Less};
        // The obsolete `<` and `>` are written again as dpkg reads them.
        for (written, operator, allowed, again) in [
            ("<<", Operator::Earlier, [true, false, false], "<<"),
            ("<=", Operator::EarlierOrEqual, [true, true, false], "<="),
            ("<", Operator::EarlierOrEqual, [true, true, false], "<="),
            ("=", Operator::Equal, [false, true, false], "="),
            (">=", Operator::LaterOrEqual, [false, true, true], ">="),
            (">", Operator::LaterOrEqual, [false, true, true], ">="),
            (">>", Operator::Later, [false, false, true], ">>"),
        ] {
            let relations = read(&format!("aa ({written} 1)")).expect(written);
            let constraint = relations[0].alternatives[0]
                .constraint
                .clone()
                .expect("one");
            assert_eq!(constraint.operator, operator, "{written}");
            let answers = [Less, Equal, Greater].map(|ordering| operator.allows(ordering));
            assert_eq!(answers, allowed, "{written}");
            assert_eq!(
                relations[0].to_string(),
                format!("aa ({again} 1)"),
                "{written}"
            );
        }
    }

    #[test]
    fn a_relationship_is_written_as_policy_writes_one() {
        let relations = read("aa:amd64(>>1:2-3)|bb , cc").expect("it reads");
        let written: Vec<String> = relations.iter().map(ToString::to_string).collect();
        assert_eq!(written, ["aa:amd64 (>> 1:2-3) | bb", "cc"]);
        let again = read(&written.join(", ")).expect("it reads again");
        assert_eq!(again, relations);
    }

    #[test]
    fn a_constraint_allows_the_versions_it_names() {
        let at_least = alternative("aa", None, Some((Operator::LaterOrEqual, "2")));
        assert!(at_least.allows("2"));
        assert!(at_least.allows("2.1"));
        assert!(!at_least.allows("1.9"));
        let any = alternative("aa", None, None);
        assert!(any.allows("0"));
        // A virtual package satisfies aa versioned relationship only where
        // it is provided at aa version (Policy 7.5).
        assert!(any.allows_provided(None));
        assert!(at_least.allows_provided(Some("3")));
        assert!(!at_least.allows_provided(Some("1")));
        assert!(!at_least.allows_provided(None));
    }

    #[test]
    fn what_policy_does_not_allow_in_a_relationship_is_refused() {
        let owned = |text: &str| text.to_owned();
        for (field, refused) in [
            (
                "aa, , bb",
                Error::Empty {
                    field: owned("aa, , bb"),
                },
            ),
            (
                "aa |",
                Error::Empty {
                    field: owned("aa |"),
                },
            ),
            (
                "aa,",
                Error::Empty {
                    field: owned("aa,"),
                },
            ),
            (
                "Aa",
                Error::Name {
                    written: owned("Aa"),
                },
            ),
            (
                "aa bb",
                Error::Name {
                    written: owned("aa bb"),
                },
            ),
            (
                "aa [amd64]",
                Error::Name {
                    written: owned("aa [amd64]"),
                },
            ),
            (
                "aa <!nocheck>",
                Error::Name {
                    written: owned("aa <!nocheck>"),
                },
            ),
            (
                "aa:",
                Error::Architecture {
                    written: owned("aa:"),
                },
            ),
            (
                "aa:Any",
                Error::Architecture {
                    written: owned("aa:Any"),
                },
            ),
            (
                "aa (>= 1",
                Error::Constraint {
                    written: owned("aa (>= 1"),
                },
            ),
            (
                "aa (>= 1) bb",
                Error::Constraint {
                    written: owned("aa (>= 1) bb"),
                },
            ),
            (
                "aa (~ 1)",
                Error::Operator {
                    written: owned("aa (~ 1)"),
                },
            ),
            (
                "aa (1)",
                Error::Operator {
                    written: owned("aa (1)"),
                },
            ),
            (
                "aa (>= )",
                Error::Version {
                    written: owned("aa (>= )"),
                    why: Box::new(version::Error::Empty),
                },
            ),
            (
                "aa (>= 1 2)",
                Error::Version {
                    written: owned("aa (>= 1 2)"),
                    why: Box::new(version::Error::Character(owned("1 2"))),
                },
            ),
        ] {
            assert_eq!(read(field), Err(refused), "{field:?}");
        }
    }
}

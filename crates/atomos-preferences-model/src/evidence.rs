// SPDX-License-Identifier: Apache-2.0

//! Where a standard or an initial value comes from: one closed type of
//! evidence, in configinterface §5's order -- a norm with its clause and
//! version, an RFC with its section, the cryptography standard, the
//! upstream's own secure recommendation at its version, the newest GNOME's
//! value at its version, a measurement by its number -- and, past that
//! order, a decision of atomos's by its number, for a value no norm,
//! upstream or measurement gives: the desktop's backgrounds start with no
//! picture, as the images carry none (decision 0340, its amendment of
//! 2026-12-26). Each is made by its constructor alone, which refuses one
//! without the part that makes it evidence: in a `const` declaration, that
//! refusal is the compiler's error.
//!
//! ```compile_fail,E0080
//! use atomos_preferences_model::Evidence;
//!
//! const NO_CLAUSE: Evidence = Evidence::norm("DISA STIG", "", "V2R1");
//! ```
//!
//! Its compiling twin:
//!
//! ```
//! use atomos_preferences_model::Evidence;
//!
//! const STIG: Evidence = Evidence::norm("DISA STIG", "V-258077", "V2R1");
//! assert_eq!(STIG.to_string(), "DISA STIG, V-258077, version V2R1");
//! ```

use std::fmt;

/// Where a standard or an initial value comes from (configinterface §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Evidence(Kind);

/// The kinds of evidence, in configinterface §5's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A law or a norm, its clause, its version.
    Norm {
        /// The norm.
        name: &'static str,
        /// The clause.
        clause: &'static str,
        /// The version.
        version: &'static str,
    },
    /// An RFC's number and section.
    Rfc {
        /// The number.
        number: u16,
        /// The section.
        section: &'static str,
    },
    /// The cryptography standard's clause (CONTRIBUTING §4, "Cryptography:
    /// one library, the standard, never our own").
    Cryptography {
        /// The clause.
        clause: &'static str,
    },
    /// The upstream project's own secure recommendation, at its version.
    Upstream {
        /// The project.
        project: &'static str,
        /// The version.
        version: &'static str,
    },
    /// The newest GNOME's value, at its version.
    Gnome {
        /// The version.
        version: &'static str,
    },
    /// A measurement of atomos's, by its number in `docs/measurements`.
    Measurement {
        /// The number.
        number: u16,
    },
    /// A decision of atomos's, by its number in `docs/decisions`.
    Decision {
        /// The number.
        number: u16,
    },
}

impl Evidence {
    /// A law or a norm, by its name, clause and version.
    ///
    /// # Panics
    ///
    /// Where a part is empty: in a constant, the compiler's error.
    #[must_use]
    pub const fn norm(name: &'static str, clause: &'static str, version: &'static str) -> Self {
        assert!(!name.is_empty(), "a norm is named");
        assert!(!clause.is_empty(), "a norm is cited by its clause");
        assert!(!version.is_empty(), "a norm is cited at its version");
        Self(Kind::Norm {
            name,
            clause,
            version,
        })
    }

    /// An RFC, by its number and section.
    ///
    /// # Panics
    ///
    /// Where the number is 0 or the section empty: in a constant, the
    /// compiler's error.
    #[must_use]
    pub const fn rfc(number: u16, section: &'static str) -> Self {
        assert!(number > 0, "an RFC has a number");
        assert!(!section.is_empty(), "an RFC is cited by its section");
        Self(Kind::Rfc { number, section })
    }

    /// The cryptography standard, by its clause.
    ///
    /// # Panics
    ///
    /// Where the clause is empty: in a constant, the compiler's error.
    #[must_use]
    pub const fn cryptography(clause: &'static str) -> Self {
        assert!(
            !clause.is_empty(),
            "the cryptography standard is cited by its clause"
        );
        Self(Kind::Cryptography { clause })
    }

    /// The upstream project's own secure recommendation, at its version.
    ///
    /// # Panics
    ///
    /// Where a part is empty: in a constant, the compiler's error.
    #[must_use]
    pub const fn upstream(project: &'static str, version: &'static str) -> Self {
        assert!(!project.is_empty(), "the upstream project is named");
        assert!(
            !version.is_empty(),
            "an upstream recommendation is cited at its version"
        );
        Self(Kind::Upstream { project, version })
    }

    /// The newest GNOME's value, at its version.
    ///
    /// # Panics
    ///
    /// Where the version is empty: in a constant, the compiler's error.
    #[must_use]
    pub const fn gnome(version: &'static str) -> Self {
        assert!(!version.is_empty(), "GNOME's value is cited at its version");
        Self(Kind::Gnome { version })
    }

    /// A measurement of atomos's, by its number. That the number is one of
    /// `docs/measurements` is the table test's, which reads the directory
    /// ([`Evidence::measured`]).
    ///
    /// # Panics
    ///
    /// Where the number is 0: in a constant, the compiler's error.
    #[must_use]
    pub const fn measurement(number: u16) -> Self {
        assert!(number > 0, "a measurement has a number");
        Self(Kind::Measurement { number })
    }

    /// The measurement's number, where the evidence is one.
    #[must_use]
    pub const fn measured(self) -> Option<u16> {
        match self.0 {
            Kind::Measurement { number } => Some(number),
            _ => None,
        }
    }

    /// A decision of atomos's, by its number: for a value that no norm,
    /// upstream or measurement gives, but a decision of the product. That
    /// the number is one of `docs/decisions` is the table test's, which
    /// reads the directory ([`Evidence::decided`]).
    ///
    /// # Panics
    ///
    /// Where the number is 0: in a constant, the compiler's error.
    #[must_use]
    pub const fn decision(number: u16) -> Self {
        assert!(number > 0, "a decision has a number");
        Self(Kind::Decision { number })
    }

    /// The decision's number, where the evidence is one.
    #[must_use]
    pub const fn decided(self) -> Option<u16> {
        match self.0 {
            Kind::Decision { number } => Some(number),
            _ => None,
        }
    }
}

impl fmt::Display for Evidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Kind::Norm {
                name,
                clause,
                version,
            } => write!(formatter, "{name}, {clause}, version {version}"),
            Kind::Rfc { number, section } => write!(formatter, "RFC {number}, section {section}"),
            Kind::Cryptography { clause } => {
                write!(formatter, "the cryptography standard, {clause}")
            }
            Kind::Upstream { project, version } => {
                write!(
                    formatter,
                    "{project}'s own recommendation, version {version}"
                )
            }
            Kind::Gnome { version } => write!(formatter, "GNOME {version}'s value"),
            Kind::Measurement { number } => write!(formatter, "measurement {number:04}"),
            Kind::Decision { number } => write!(formatter, "decision {number:04}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Evidence;

    /// Each kind of evidence is said with what makes it evidence, and a
    /// measurement answers its number.
    ///
    /// Verifies: REQ-PREFERENCES-1. Technique: partition. Oracle: specification.
    #[test]
    fn each_kind_is_said_with_what_makes_it_evidence() {
        assert_eq!(
            Evidence::rfc(8949, "4.2.1").to_string(),
            "RFC 8949, section 4.2.1"
        );
        assert_eq!(
            Evidence::cryptography("TLS 1.3 only").to_string(),
            "the cryptography standard, TLS 1.3 only"
        );
        assert_eq!(
            Evidence::upstream("OpenSSH", "10.2").to_string(),
            "OpenSSH's own recommendation, version 10.2"
        );
        assert_eq!(Evidence::gnome("50").to_string(), "GNOME 50's value");
        assert_eq!(Evidence::measurement(35).to_string(), "measurement 0035");
        assert_eq!(Evidence::measurement(35).measured(), Some(35));
        assert_eq!(Evidence::gnome("50").measured(), None);
        assert_eq!(Evidence::decision(340).to_string(), "decision 0340");
        assert_eq!(Evidence::decision(340).decided(), Some(340));
        assert_eq!(Evidence::measurement(35).decided(), None);
    }

    /// Verifies: REQ-PREFERENCES-1. Technique: boundary. Oracle: specification.
    ///
    /// A decision without its number is refused.
    #[test]
    #[should_panic(expected = "a decision has a number")]
    fn a_decision_without_a_number_is_refused() {
        let _refused = Evidence::decision(0);
    }

    /// An upstream recommendation without its version is refused.
    ///
    /// Verifies: REQ-PREFERENCES-1. Technique: partition. Oracle: specification.
    #[test]
    #[should_panic(expected = "an upstream recommendation is cited at its version")]
    fn an_upstream_recommendation_without_its_version_is_refused() {
        let _refused = Evidence::upstream("OpenSSH", "");
    }

    /// Verifies: REQ-PREFERENCES-1. Technique: boundary. Oracle: specification.
    ///
    /// A measurement without its number is refused.
    #[test]
    #[should_panic(expected = "a measurement has a number")]
    fn a_measurement_without_a_number_is_refused() {
        let _refused = Evidence::measurement(0);
    }

    /// A norm without its clause is refused.
    ///
    /// Verifies: REQ-PREFERENCES-1. Technique: partition. Oracle: specification.
    #[test]
    #[should_panic(expected = "a norm is cited by its clause")]
    fn a_norm_without_its_clause_is_refused() {
        let _refused = Evidence::norm("DISA STIG", "", "V2R1");
    }

    /// A norm is said by its name, clause and version.
    ///
    /// Verifies: REQ-PREFERENCES-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_norm_is_said_by_its_name_clause_and_version() {
        let norm = std::hint::black_box(Evidence::norm("DISA STIG", "V-258077", "V2R1"));
        assert_eq!(norm.to_string(), "DISA STIG, V-258077, version V2R1");
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The hand lists of the software-advisory step: what atomos advises
//! against by its own word rather than a feed's, versioned with atomos and
//! reviewed with every release
//! ([decision 0162](../../../docs/decisions/0162-one-software-advisory-step.md)).
//! Each row names a package exactly -- never a pattern, so that nothing is
//! advised against that the row does not name (Q-567: no false positives)
//! -- the list it is on, why, and the decision that says so.
//!
//! **Against atomos's principles** ([`AGAINST_PRINCIPLES`]): no compilers
//! or languages are in an image; foreign programs, and the languages they are
//! written in, run in the dev environments (decision 0300, point 12; the
//! owner, 2026-12-23 02:29 and 04:09). A project that installs one is
//! warned, and acknowledges it with its reason.
//!
//! **Provided by atomos** ([`List::ProvidedByAtomos`]): software whose job
//! atomos already does -- avahi-daemon beside atomos's own mDNS reflection
//! (Q-574). Its rows are not kept by hand here: the conflict detection
//! derives them (evening item 3.7, CD-F7; carried by the brief
//! 02-conflictadvisory), and the list is the slot its answer takes.

use atomos_security_documents::cyclonedx::Document;

/// A list of the step's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum List {
    /// What runs against atomos's principles.
    AgainstPrinciples,
    /// What atomos already provides: derived by the conflict detection.
    ProvidedByAtomos,
}

impl List {
    /// The words a finding names it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::AgainstPrinciples => "against atomos's principles",
            Self::ProvidedByAtomos => "provided by atomos",
        }
    }
}

/// One row of a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Advised {
    /// The package, as Debian names its binary package: matched exactly.
    pub package: &'static str,
    /// The list it is on.
    pub list: List,
    /// Why atomos advises against it.
    pub why: &'static str,
    /// The decision that says so.
    pub decided: &'static str,
}

/// Why a compiler or a language is advised against in an image.
const LANGUAGES: &str = "no compilers or languages are in an image: foreign programs, and the \
                         languages they are written in, run in the dev environments";

/// Where it is decided.
const POINT_12: &str = "decision 0300, point 12";

/// One row against atomos's principles, a language's or a compiler's.
const fn language(package: &'static str) -> Advised {
    Advised {
        package,
        list: List::AgainstPrinciples,
        why: LANGUAGES,
        decided: POINT_12,
    }
}

/// The list against atomos's principles: the compilers and the languages
/// Debian 13 ships as packages a project could install -- each by the
/// name Debian gives the package that holds the compiler or the
/// interpreter itself, and the name of the release's own version where
/// Debian's is a dependency of it (`python3` and `python3.13`). Libraries
/// a program links against at run time are none of them: `libpython3.13`
/// runs no program of a person's.
pub const AGAINST_PRINCIPLES: &[Advised] = &[
    language("gcc"),
    language("gcc-14"),
    language("g++"),
    language("g++-14"),
    language("clang"),
    language("clang-19"),
    language("rustc"),
    language("cargo"),
    language("golang-go"),
    language("golang-1.24-go"),
    language("python3"),
    language("python3.13"),
    language("ruby"),
    language("ruby3.3"),
    language("nodejs"),
    language("php"),
    language("php8.4-cli"),
    language("default-jdk"),
    language("default-jre"),
    language("default-jre-headless"),
    language("openjdk-21-jdk"),
    language("openjdk-21-jdk-headless"),
    language("openjdk-21-jre"),
    language("openjdk-21-jre-headless"),
    language("lua5.4"),
    language("tcl8.6"),
];

/// A package of an image a row names: the row, and the version the image
/// holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// The row.
    pub advised: Advised,
    /// The version the image holds, where its bill names one.
    pub version: Option<String>,
}

/// Each package of `bill` -- a Debian package of Debian's, by its package
/// URL (`pkg:deb/debian/<name>`) -- that a row of `rows` names, in the
/// order of the rows, once however many architectures hold it.
#[must_use]
pub fn held(bill: &Document, rows: &[Advised]) -> Vec<Held> {
    rows.iter()
        .filter_map(|advised| {
            let component = bill.components.iter().find(|component| {
                component.purl.as_ref().is_some_and(|purl| {
                    purl.kind == "deb"
                        && purl.namespace == ["debian"]
                        && purl.name == advised.package
                })
            })?;
            Some(Held {
                advised: *advised,
                version: component.version.clone(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_security_documents::cyclonedx;
    use atomos_security_documents::evidence::Writer;

    use super::{AGAINST_PRINCIPLES, Advised, Held, List, held};

    fn bill(components: &str) -> cyclonedx::Document {
        let text = format!(
            "{{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.6\", \"version\": 1, \
             \"components\": [{components}]}}"
        );
        cyclonedx::read(text.as_bytes())
            .and_then(|read| read.attributed(Writer::Atomos))
            .expect("a bill")
    }

    fn package(name: &str, namespace: &str) -> String {
        format!(
            "{{\"type\": \"library\", \"name\": \"{name}\", \"version\": \"3.13.5-2\", \
             \"purl\": \"pkg:deb/{namespace}/{name}@3.13.5-2?arch=amd64&distro=trixie\"}}"
        )
    }

    #[test]
    fn every_row_names_one_package_exactly_and_why_with_its_decision() {
        // Requirement: a hand list versioned with atomos, each row matched
        // by its exact name, with its reason (decision 0162). Technique: a
        // check of the table's every row. Oracle: Debian's package names --
        // lower case, digits, `+`, `-` and `.` (Debian Policy 5.6.1).
        for (index, row) in AGAINST_PRINCIPLES.iter().enumerate() {
            assert!(
                row.package.bytes().all(|byte| byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || b"+-.".contains(&byte)),
                "{}",
                row.package
            );
            assert!(
                AGAINST_PRINCIPLES[index + 1..]
                    .iter()
                    .all(|other| other.package != row.package),
                "{} twice",
                row.package
            );
            assert_eq!(row.list, List::AgainstPrinciples);
            assert!(row.decided.starts_with("decision "), "{}", row.decided);
        }
        assert_eq!(
            [List::AgainstPrinciples, List::ProvidedByAtomos].map(List::word),
            ["against atomos's principles", "provided by atomos"]
        );
        // A language's row, made as the table makes each: its reason and
        // its decision those of point 12.
        assert_eq!(
            super::language("gcc"),
            Advised {
                package: "gcc",
                list: List::AgainstPrinciples,
                why: super::LANGUAGES,
                decided: "decision 0300, point 12",
            }
        );
    }

    #[test]
    fn a_row_holds_debian_s_package_of_its_exact_name_alone() {
        // Requirement: exact names, never a text search (decision 0162).
        // Technique: equivalence partitioning -- the named package, a name
        // it is the beginning of, a library of the language, and the same
        // name of another namespace. Oracle: the row's name.
        let found = held(
            &bill(
                &[
                    package("python3", "debian"),
                    package("python3-yaml", "debian"),
                    package("libpython3.13", "debian"),
                    package("python3.13", "atomos"),
                    "{\"type\": \"file\", \"name\": \"python3.13\"}".to_owned(),
                ]
                .join(", "),
            ),
            AGAINST_PRINCIPLES,
        );
        assert_eq!(
            found,
            vec![Held {
                advised: Advised {
                    package: "python3",
                    list: List::AgainstPrinciples,
                    why: super::LANGUAGES,
                    decided: super::POINT_12,
                },
                version: Some("3.13.5-2".to_owned()),
            }]
        );
        assert_eq!(held(&bill(""), AGAINST_PRINCIPLES), Vec::new());
    }
}

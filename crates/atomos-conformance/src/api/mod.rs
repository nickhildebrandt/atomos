// SPDX-License-Identifier: Apache-2.0

//! `Q-355 lint`: the atomos API Standard's lint ([the
//! standard](../../../../docs/api/standard.md), the owner's Q-354, Q-355
//! and Q-418; roadmap M0.35).
//!
//! Every `OpenAPI` 3.2 document of the workspace -- a file named
//! `openapi.json` beside the crate that serves its API, or under
//! `docs/api/` -- is read by `atomos-openapi` into its typed model and held
//! to every rule of the standard whose check is `lint`. What the standard
//! forbids and the model has no place for is refused by the reader, by the
//! rule that forbids it ([`CONSTRUCTED`]); every other rule is a [`Check`]
//! over the model, each declaring in its own definition the rules it
//! verifies and its class (decision 0279), and each finding naming the
//! rule, the JSON Pointer into the document, what was expected and what was
//! found, and what to do (CONTRIBUTING §6).
//!
//! The standard's tables are read too: a rule whose check names `lint` and
//! that no check holds, and a check that holds a rule which is no `lint`
//! row of the standard, are findings of the standard's page, so that the
//! standard and its lint cannot drift apart (roadmap M0.2's registry, the
//! standard's "The checks").
//!
//! What a check holds of a rule is its mechanical part, said in its
//! statement; where a rule's check names `review` beside `lint`, the rest
//! is a reader's.

mod checks;
mod context;
mod instances;
mod shapes;

use std::collections::BTreeSet;
use std::fmt;

use atomos_openapi::document::Document;
use atomos_openapi::json::Pointer;

use crate::markdown;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

pub(crate) use context::Context;

/// The rule's id (decision 0279).
const ID: &str = "C-API-2";

/// The standard's page.
pub(crate) const STANDARD: &str = "docs/api/standard.md";

/// The file name of an API's description (the standard's API-010, served at
/// `/openapi.json` by API-017).
const DOCUMENT: &str = "openapi.json";

/// Where descriptions are: beside the crates that serve them, and the
/// standard's own example under `docs/api/`.
const PLACES: &[&str] = &["crates/", "docs/api/"];

/// The rules the reader holds by construction: what the standard forbids
/// has no place in `atomos-openapi`'s model, and is refused where it stands
/// by the rule that forbids it -- a member, a method, a security scheme, a
/// format, and a native API's parameter named for what the standard
/// forbids (offset paging, a selection, a version, a soft delete's records)
/// with the soft delete's `:undelete`.
pub(crate) const CONSTRUCTED: &[&str] = &[
    "API-010", "API-012", "API-020", "API-022", "API-023", "API-105", "API-106", "API-144",
    "API-704", "API-708", "API-829", "API-1001",
];

/// A place in a document that breaks a rule of the standard.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Violation {
    /// The rule's identifier, `API-<n>`.
    pub(crate) rule: &'static str,
    /// Where it is.
    pub(crate) at: Pointer,
    /// What the rule asks for there.
    pub(crate) expected: String,
    /// What the document holds there.
    pub(crate) found: String,
    /// What to do.
    pub(crate) remedy: &'static str,
}

impl fmt::Display for Violation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} at '{}': expected {}, found {}; {}",
            self.rule, self.at, self.expected, self.found, self.remedy
        )
    }
}

/// A check of the lint: the rules it verifies, its class, what it states,
/// and every place of a document that breaks it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Check {
    /// The rules it verifies, by their identifiers in the standard.
    pub(crate) verifies: &'static [&'static str],
    /// Its class (decision 0279).
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "declared for the registry of rules (M0.2), and read by the tests that hold each check"
        )
    )]
    pub(crate) class: Class,
    /// What it states of a document, as a sentence: the part of its rules
    /// a program holds.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "declared for the registry of rules (M0.2), and read by the tests that hold each check"
        )
    )]
    pub(crate) statement: &'static str,
    /// Every place of the document that breaks it.
    pub(crate) found: fn(&Context<'_>) -> Vec<Violation>,
}

/// Every rule the lint holds: the reader's and the checks', each once.
pub(crate) fn verified() -> BTreeSet<&'static str> {
    CONSTRUCTED
        .iter()
        .copied()
        .chain(
            checks::CHECKS
                .iter()
                .flat_map(|check| check.verifies.iter().copied()),
        )
        .collect()
}

/// Every violation of `document`, in the order of the checks.
pub(crate) fn lint(document: &Document) -> Vec<Violation> {
    let context = Context::new(document);
    checks::CHECKS
        .iter()
        .flat_map(|check| (check.found)(&context))
        .collect()
}

/// Every finding of a document's bytes at `path`: its reader's refusals,
/// or the checks' violations.
fn described(path: &str, bytes: &[u8]) -> Vec<Finding> {
    let finding = |message: String| Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule: ID,
        message,
    };
    match atomos_openapi::read(bytes) {
        Ok(document) => lint(&document)
            .into_iter()
            .map(|violation| finding(violation.to_string()))
            .collect(),
        Err(atomos_openapi::Error::Refused(refusals)) => refusals
            .into_iter()
            .map(|refusal| {
                finding(format!(
                    "{refusal}; the model of the standard's profile has no place for it: \
                     write what the rule asks for in its place"
                ))
            })
            .collect(),
        Err(atomos_openapi::Error::Malformed(malformed)) => vec![Finding {
            line: malformed.line,
            column: malformed.column,
            ..finding(format!(
                "API-010: the description is no I-JSON text ({}); write it as JSON, each member \
                 of an object once",
                malformed.why
            ))
        }],
    }
}

/// The `lint` rows of the standard's `page`: each rule's identifier and its
/// line, but a withdrawn one's.
pub(crate) fn lint_rows(page: &str) -> Vec<(String, usize)> {
    let mut fenced = false;
    let mut rows = Vec::new();
    for (number, line) in (1..).zip(page.lines()) {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        let cells = markdown::cells(line);
        if fenced || cells.len() != 5 || !cells[0].starts_with("API-") || cells[1] == "withdrawn" {
            continue;
        }
        if cells[4].split(',').any(|kind| kind.trim() == "lint") {
            rows.push((cells[0].to_owned(), number));
        }
    }
    rows
}

/// The standard's `lint` rows held to `held`, the rules the lint holds:
/// a row no check holds, and a rule held that is no row, each a finding of
/// the page.
pub(crate) fn registered(page: &str, held: &BTreeSet<&str>) -> Vec<Finding> {
    let rows = lint_rows(page);
    let finding = |line: usize, message: String| Finding {
        path: STANDARD.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    };
    let mut found: Vec<Finding> = rows
        .iter()
        .filter(|(rule, _)| !held.contains(rule.as_str()))
        .map(|(rule, line)| {
            finding(
                *line,
                format!(
                    "{rule}'s check names lint, and no check of the lint holds it: build its \
                     check in atomos-conformance's api module, or name the check that holds it"
                ),
            )
        })
        .collect();
    let listed: BTreeSet<&str> = rows.iter().map(|(rule, _)| rule.as_str()).collect();
    found.extend(held.iter().filter(|rule| !listed.contains(*rule)).map(|rule| {
        finding(
            0,
            format!(
                "the lint holds {rule}, which is no rule of the standard whose check names lint: \
                 name lint in its row, or take the rule from the check"
            ),
        )
    }));
    found
}

/// Every finding of the rule over `tree`.
///
/// The registry is the standard's page as the lint was built with it, held
/// to the checks built beside it: the two are compiled together, so a page
/// and checks that drift apart fail every run of the lint -- and a tree of
/// a test's own, with a page of its own for another rule, is judged by its
/// documents alone.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut found = registered(PAGE.1, &verified());
    for (path, bytes) in tree.under(PLACES) {
        if path.rsplit('/').next() == Some(DOCUMENT) {
            found.extend(described(path, bytes));
        }
    }
    found
}

/// The standard's page as it is, every `lint` row with its check.
const PAGE: (&str, &str) = (STANDARD, include_str!("../../../../docs/api/standard.md"));

/// The standard's example, which keeps every rule.
const EXAMPLE: (&str, &str) = (
    "docs/api/example/openapi.json",
    include_str!("../../../../docs/api/example/openapi.json"),
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every OpenAPI document of the workspace keeps every rule of the API Standard whose check \
            is lint, and the lint holds exactly those rules",
    verifies: &[],
    // The documents matched to the standard's rules, and the standard's
    // table matched to the lint's checks.
    class: Class::Positive,
    set: Set::Lint,
    // The standard's table against the lint's checks, whichever file
    // changed.
    reach: Reach::Tree,
    places: &[STANDARD, "crates/", "docs/api/"],
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a description that is no JSON",
            files: &[
                PAGE,
                ("crates/atomos-example/openapi.json", "{\"openapi\": "),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-example/openapi.json",
                line: 1,
                says: "API-010: the description is no I-JSON text",
            }]),
        },
        Breaker {
            name: "a description with a webhook",
            files: &[
                PAGE,
                (
                    "crates/atomos-example/openapi.json",
                    "{\"openapi\": \"3.2.0\", \"info\": {\"title\": \"T\", \"version\": \"1.0.0\"}, \
                     \"webhooks\": {}}",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-example/openapi.json",
                line: 0,
                says: "API-829 at '/webhooks'",
            }]),
        },
        Breaker {
            name: "a description of the profile that keeps no rule",
            files: &[
                PAGE,
                (
                    "crates/atomos-example/openapi.json",
                    "{\"openapi\": \"3.2.0\", \"info\": {\"title\": \"T\", \"version\": \"1\"}}",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-example/openapi.json",
                    line: 0,
                    says: "API-013 at '/info/version': expected the API's version, MAJOR.MINOR.PATCH",
                },
                Expected {
                    path: "crates/atomos-example/openapi.json",
                    line: 0,
                    says: "API-013 at '/info/description': expected the API's description",
                },
                Expected {
                    path: "crates/atomos-example/openapi.json",
                    line: 0,
                    says: "API-013 at '/info/license': expected the API's licence",
                },
                Expected {
                    path: "crates/atomos-example/openapi.json",
                    line: 0,
                    says: "API-013 at '/info/contact/name': expected the project's name",
                },
                Expected {
                    path: "crates/atomos-example/openapi.json",
                    line: 0,
                    says: "API-013 at '/info/contact/url': expected the project's website",
                },
                Expected {
                    path: "crates/atomos-example/openapi.json",
                    line: 0,
                    says: "API-013 at '/info/contact/email': expected the project's one address",
                },
                Expected {
                    path: "crates/atomos-example/openapi.json",
                    line: 0,
                    says: "API-013 at '/info/x-api-id': expected a UUID given once",
                },
                Expected {
                    path: "crates/atomos-example/openapi.json",
                    line: 0,
                    says: "API-013 at '/info/x-audience': expected one of external-partner, component-internal",
                },
                Expected {
                    path: "crates/atomos-example/openapi.json",
                    line: 0,
                    says: "API-023 at '/components/securitySchemes': expected a scheme of type mutualTLS",
                },
                Expected {
                    path: "crates/atomos-example/openapi.json",
                    line: 0,
                    says: "API-023 at '/security': expected a top-level security requiring a declared scheme",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "the standard and its example, and a JSON file of another name",
        files: &[PAGE, EXAMPLE, ("crates/atomos-example/data.json", "{")],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests;

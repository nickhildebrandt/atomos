// SPDX-License-Identifier: Apache-2.0

//! The checks of the lint, by the sections of the standard whose rules
//! they hold, each declaring the rules it verifies and its class.

mod collections;
mod description;
mod names;
mod resources;
mod responses;
mod security;
mod values;

use atomos_openapi::document::{Departure, Schema};
use atomos_openapi::json::{Json, Pointer};

use super::{Check, Violation};

/// Every check, in the order of the standard's sections.
pub(crate) const CHECKS: &[Check] = &[
    description::RESOLVED,
    description::DEPARTURES,
    description::INFO,
    description::OPERATION_IDS,
    description::DESCRIPTIONS,
    description::EXAMPLES,
    description::CLOSED_REQUESTS,
    description::VALUE_TYPES,
    description::FORMATS,
    description::ONE_OF,
    description::SECURITY_SCHEMES,
    resources::PATHS,
    resources::DEPTH,
    resources::SINGLETONS,
    resources::METHODS,
    resources::CUSTOM_METHODS,
    resources::STANDARD_FIELDS,
    resources::REFERENCES,
    resources::CREATE,
    resources::UPDATE,
    resources::IMMUTABLE,
    resources::VALIDATE_ONLY,
    names::GRAMMAR,
    names::ENUMERATIONS,
    names::SEGMENTS,
    names::FIELDS,
    names::RESOURCE_NAMES,
    values::EXACT,
    values::MEDIA_TYPES,
    values::VALUES,
    values::NULLS,
    values::LISTS,
    values::ONE_TYPE,
    values::DERIVED,
    values::MAPS,
    values::FRACTIONS,
    values::FREE_TEXT,
    responses::STATUSES,
    responses::CONDITIONS,
    responses::PARAMETERS,
    responses::PROBLEMS,
    responses::PROBLEM_MEMBERS,
    responses::CODES,
    responses::NAMESPACE,
    responses::PRECONDITIONS,
    responses::IDEMPOTENCY,
    collections::PAGED,
    collections::ENVELOPE,
    collections::PAGE_PARAMETERS,
    collections::FILTER,
    collections::ORDER,
    collections::WHOLE,
    collections::ACCEPTED,
    collections::OPERATIONS,
    collections::OPERATION,
    collections::KEPT,
    collections::STREAM,
    collections::EVENT_TYPES,
    security::BOUNDS,
    security::EXTENSIBLE,
    security::DEPRECATION,
    security::SUNSET,
    security::AUTHENTICATED,
    security::RIGHTS,
    security::QUERIES,
    security::SECRETS,
    security::HANDED_OVER,
    security::PERSONAL_DATA,
    security::DIALECTS,
];

/// A violation of `rule` at `at`.
pub(super) fn violation(
    rule: &'static str,
    at: &Pointer,
    expected: impl Into<String>,
    found: impl Into<String>,
    remedy: &'static str,
) -> Violation {
    Violation {
        rule,
        at: at.clone(),
        expected: expected.into(),
        found: found.into(),
        remedy,
    }
}

/// `text`, quoted and escaped as a JSON string, as a finding names it.
pub(super) fn quoted(text: &str) -> String {
    Json::String(text.to_owned()).to_string()
}

/// Whether `text` is English words in `snake_case`, the standard's
/// API-200: `^[a-z][a-z0-9]*(_[a-z0-9]+)*$`.
pub(super) fn is_snake(text: &str) -> bool {
    text.starts_with(|first: char| first.is_ascii_lowercase())
        && text.split('_').all(|word| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

/// Whether `departures` departs from `rule`, a SHOULD, with a reason.
pub(super) fn departed(departures: &[Departure], rule: &str) -> bool {
    departures
        .iter()
        .any(|departure| departure.rule == rule && !departure.reason.trim().is_empty())
}

/// Whether `schema` is a string whose form the schema itself does not
/// close: no `enum`, `const`, `format` or `pattern`, and no `$ref` to a
/// value type.
pub(super) fn is_free_string(schema: &Schema) -> bool {
    schema.reference.is_none()
        && schema
            .types
            .contains(&atomos_openapi::document::Type::String)
        && schema.enumeration.is_none()
        && schema.constant.is_none()
        && schema.format.is_none()
        && schema.pattern.is_none()
}

#[cfg(test)]
mod tests {
    use super::is_snake;

    /// Verifies: REQ-API-5. Technique: partition and boundary of the
    /// grammar. Oracle: the standard's API-200,
    /// `^[a-z][a-z0-9]*(_[a-z0-9]+)*$`.
    #[test]
    fn a_name_is_snake_case_words_as_the_standard_s_grammar_writes_them() {
        for name in ["a", "page_size", "x86_64", "v2"] {
            assert!(is_snake(name), "{name}");
        }
        for name in [
            "",
            "_a",
            "a_",
            "a__b",
            "pageSize",
            "page-size",
            "1a",
            "\u{e4}",
        ] {
            assert!(!is_snake(name), "{name}");
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Names (the standard's API-2xx): the grammar of every name, enumeration
//! values, path segments, header fields and the names of resources.
//!
//! The rules of a name's words -- whole words in British English, the
//! glossary's word, a yes/no field named positively, an instant named for
//! its event, a quantity without its unit (API-201 to API-204, API-208,
//! API-209) -- are a reader's until the one dictionary of every name atomos
//! writes is built (decision 0279, item 12.5; the owner's F6): their only
//! mechanical form without it is a list of refused words, a scan decision
//! 0279 admits as no new check (section 2, class R).

use atomos_ecmascript_pattern::Pattern;
use atomos_openapi::document::{DIALECT_PATH, Format, Location, Schema, Type};

use super::{departed, is_snake, quoted, violation};
use crate::Class;
use crate::api::context::{DISCOVERY, EXTENSIBLE_MARKER, is_template};
use crate::api::{Check, Context};

/// The grammar of a name a client chooses (API-220).
pub(super) const NAME_GRAMMAR: &str = "^[a-z][a-z0-9-]{0,62}$";

/// Every name the native API defines a reader writes: every member of the
/// document's own schemas, every query parameter, and every operation's
/// identifier, each with its place.
fn names<'a>(context: &Context<'a>) -> Vec<(&'a str, atomos_openapi::json::Pointer)> {
    let document = context.document;
    let mut names: Vec<(&str, atomos_openapi::json::Pointer)> = context
        .members()
        .into_iter()
        .map(|(name, schema)| (name, schema.at.clone()))
        .collect();
    for (item, operation) in &context.operations {
        names.extend(
            document
                .parameters(item, operation)
                .into_iter()
                .filter(|parameter| matches!(parameter.location, Location::Query | Location::Path))
                .map(|parameter| (parameter.name.as_str(), parameter.at.clone())),
        );
        names.extend(
            operation
                .operation_id
                .as_deref()
                .map(|identifier| (identifier, operation.at.join("operationId"))),
        );
    }
    names.sort();
    names.dedup();
    names
}

/// API-200: every name is English words in `snake_case`.
pub(super) const GRAMMAR: Check = Check {
    verifies: &["API-200"],
    class: Class::Positive,
    statement: "every member, query and path parameter and operationId is snake_case, \
                ^[a-z][a-z0-9]*(_[a-z0-9]+)*$",
    found: |context| {
        names(context)
            .into_iter()
            .filter(|(name, _)| !is_snake(name))
            .map(|(name, at)| {
                violation(
                    "API-200",
                    &at,
                    "English words in snake_case, ^[a-z][a-z0-9]*(_[a-z0-9]+)*$",
                    quoted(name),
                    "write the name as the configuration writes its keys",
                )
            })
            .collect()
    },
};

/// The values of `schema`'s enumeration: its `enum`, or an extensible
/// enumeration's `examples`.
pub(super) fn values(schema: &Schema) -> Vec<&str> {
    let extensible = schema
        .description
        .as_deref()
        .is_some_and(|description| description.starts_with(EXTENSIBLE_MARKER));
    let listed = schema.enumeration.iter().flatten();
    let examples = schema.examples.iter().filter(|_| extensible);
    listed
        .chain(examples)
        .filter_map(|value| match value {
            atomos_openapi::json::Json::String(text) => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

/// API-206: an enumeration's values.
pub(super) const ENUMERATIONS: Check = Check {
    verifies: &["API-206"],
    class: Class::Positive,
    statement: "every value of an enumeration, closed or extensible, is a snake_case word, and none \
                is unspecified",
    found: |context| {
        context
            .own()
            .flat_map(|(_, schema)| schema.every())
            .flat_map(|schema| values(schema).into_iter().map(move |value| (schema, value)))
            .filter(|(_, value)| !is_snake(value) || *value == "unspecified")
            .map(|(schema, value)| {
                violation(
                    "API-206",
                    &schema.at,
                    "snake_case English words, and no unspecified: an absent field means its default",
                    quoted(value),
                    "write the value as the configuration writes one",
                )
            })
            .collect()
    },
};

/// Whether `segment` is a version: `v` and digits.
fn is_version(segment: &str) -> bool {
    segment.strip_prefix('v').is_some_and(|digits| {
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// API-210: a path segment.
pub(super) const SEGMENTS: Check = Check {
    verifies: &["API-210"],
    class: Class::Positive,
    statement: "no path has an empty segment or a trailing slash, a file's extension, an api segment \
                or a version, but the description's own path, the API catalogue's and a dialect's",
    found: |context| {
        context
            .document
            .paths
            .iter()
            .filter(|item| {
                item.path != "/"
                    && !DISCOVERY.contains(&item.path.as_str())
                    && !item.path.starts_with(DIALECT_PATH)
            })
            .filter(|item| {
                let segments: Vec<&str> = item.path.trim_start_matches('/').split('/').collect();
                item.path.ends_with('/')
                    || segments.iter().any(|segment| {
                        segment.is_empty()
                            || *segment == "api"
                            || is_version(segment)
                            || (!is_template(segment)
                                && segment
                                    .split(':')
                                    .next()
                                    .is_some_and(|name| name.contains('.')))
                    })
            })
            .map(|item| {
                violation(
                    "API-210",
                    &item.at,
                    "collections, names and a custom method alone, no extension, /api or version",
                    quoted(&item.path),
                    "name things in the path, and let the description say the version",
                )
            })
            .collect()
    },
};

/// Whether `field` is written as the registered fields are: words of
/// letters and digits apart by hyphens, each beginning with a capital, and
/// no `X-` prefix.
fn is_field_name(field: &str) -> bool {
    !field.starts_with("X-")
        && field.split('-').all(|word| {
            word.starts_with(|first: char| first.is_ascii_uppercase())
                && word.bytes().all(|byte| byte.is_ascii_alphanumeric())
        })
}

/// API-211: an HTTP field atomos defines.
pub(super) const FIELDS: Check = Check {
    verifies: &["API-211"],
    class: Class::Positive,
    statement: "every header a parameter or a response names is letters and digits in capitalised \
                words apart by hyphens, with no X- prefix, or departs from API-211 with its reason",
    found: |context| {
        let document = context.document;
        let mut found = Vec::new();
        for (item, operation) in &context.operations {
            if departed(&operation.departures, "API-211") {
                continue;
            }
            let mut fields: Vec<(&str, atomos_openapi::json::Pointer)> = document
                .parameters(item, operation)
                .into_iter()
                .filter(|parameter| parameter.location == Location::Header)
                .map(|parameter| (parameter.name.as_str(), parameter.at.clone()))
                .collect();
            for named in &operation.responses {
                if let Some(response) = document.response(&named.item) {
                    fields.extend(
                        response
                            .headers
                            .iter()
                            .map(|header| (header.name.as_str(), response.at.join("headers"))),
                    );
                }
            }
            found.extend(fields.into_iter().filter(|(field, _)| !is_field_name(field)).map(|(field, at)| {
                violation(
                    "API-211",
                    &at,
                    "capitalised words of letters and digits apart by hyphens, no X- prefix: Idempotency-Key",
                    quoted(field),
                    "take a registered field where one says the thing, or name the field as they are named",
                )
            }));
        }
        found.sort();
        found.dedup();
        found
    },
};

/// API-220, API-221: the name of a resource.
pub(super) const RESOURCE_NAMES: Check = Check {
    verifies: &["API-220", "API-221"],
    class: Class::Positive,
    statement: "a kind's name is the component name of the name grammar, or a UUID the server \
                assigns, and is immutable or readOnly",
    found: |context| {
        let mut found = Vec::new();
        for kind in &context.kinds {
            let Some(name) = context
                .schema(kind)
                .and_then(|schema| schema.properties.iter().find(|named| named.name == "name"))
            else {
                continue;
            };
            let schema = &name.item;
            let chosen = schema.reference.as_deref() == Some("#/components/schemas/name")
                && context.schema("name").is_some_and(|grammar| {
                    grammar.pattern.as_ref().map(Pattern::source) == Some(NAME_GRAMMAR)
                        && grammar.types == [Type::String]
                });
            let assigned = schema.format == Some(Format::Uuid) && schema.read_only;
            if !chosen && !assigned {
                found.push(violation(
                    "API-220",
                    &schema.at,
                    format!("a $ref to the component name, the grammar {NAME_GRAMMAR}, or a server's UUID"),
                    schema.reference.as_deref().map_or_else(|| "a name of its own form".to_owned(), quoted),
                    "refer to the one grammar of a name a client chooses",
                ));
            }
            if !schema.immutable && !schema.read_only {
                found.push(violation(
                    "API-221",
                    &schema.at,
                    "x-atomos-immutable: true, or readOnly for a name the server assigns",
                    "a name an update may change",
                    "a name never changes: mark it immutable",
                ));
            }
        }
        found
    },
};

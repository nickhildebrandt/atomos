// SPDX-License-Identifier: Apache-2.0

//! Values and representations (the standard's API-3xx): I-JSON's numbers,
//! the media types, the rulebook's value types, `null`, lists, one type a
//! field, the derived request schemas, maps, fractions and free text.

use atomos_openapi::document::{Additional, Method, Status, Type};

use super::{quoted, violation};
use crate::Class;
use crate::api::{Check, Violation, instances, shapes};

/// The members named for a value type of the rulebook, which refer to its
/// one component (API-302).
const VALUE_MEMBERS: [&str; 8] = [
    "size", "share", "timeout", "every", "keep", "at", "port", "rate",
];

/// The longest `display_name` and `description` (API-309).
const FREE_TEXT_BOUNDS: [(&str, u64); 2] = [("display_name", 256), ("description", 4096)];

/// API-300: every value in the document is I-JSON.
pub(super) const EXACT: Check = Check {
    verifies: &["API-300"],
    class: Class::Positive,
    statement: "every example, default, enumeration and constant holds no number beyond IEEE 754 \
                double precision",
    found: |context| {
        instances::values(context.document)
            .into_iter()
            .flat_map(|(at, value)| instances::inexact(value, &at))
            .map(|at| {
                violation(
                    "API-300",
                    &at,
                    "a number I-JSON holds exactly, at most 2^53 - 1",
                    "an integer beyond it",
                    "write a count that may exceed 2^53 - 1 as a string of digits",
                )
            })
            .collect()
    },
};

/// API-301: a body's media type.
pub(super) const MEDIA_TYPES: Check = Check {
    verifies: &["API-301"],
    class: Class::Positive,
    statement: "a request is application/json, or application/merge-patch+json for a PATCH; a \
                successful response application/json, or text/event-stream for the event stream",
    found: |context| {
        let document = context.document;
        let mut found = Vec::new();
        for (item, operation) in &context.operations {
            let allowed: &[&str] = if operation.method == Method::Patch {
                &["application/merge-patch+json"]
            } else {
                &["application/json"]
            };
            let body = operation
                .request_body
                .as_ref()
                .and_then(|body| document.request_body(body));
            for media in body.into_iter().flat_map(|body| body.content.iter()) {
                if !allowed.contains(&media.name.as_str()) {
                    found.push(violation(
                        "API-301",
                        &media.at,
                        allowed.join(" or "),
                        quoted(&media.name),
                        "take a request in the media type the standard names",
                    ));
                }
            }
            for (status, response) in document.answers(operation) {
                if !matches!(status, Status::Code(200..=299)) {
                    continue;
                }
                let streams = item.path == "/events";
                for media in &response.content {
                    let fits = media.name == "application/json"
                        || (streams && media.name == "text/event-stream");
                    if !fits {
                        found.push(violation(
                            "API-301",
                            &media.at,
                            "application/json, or text/event-stream for GET /events",
                            quoted(&media.name),
                            "answer in the media type the standard names",
                        ));
                    }
                }
            }
        }
        found
    },
};

/// API-302: a value through its one component.
pub(super) const VALUES: Check = Check {
    verifies: &["API-302"],
    class: Class::Positive,
    statement: "a member named for a value type of the rulebook -- size, share, timeout, every, keep, \
                at, port, rate -- refers to the value type's one component",
    found: |context| {
        context
            .members()
            .into_iter()
            .filter(|(name, schema)| VALUE_MEMBERS.contains(name) && schema.reference.is_none())
            .map(|(name, schema)| {
                violation(
                    "API-302",
                    &schema.at,
                    "a $ref to the value type's component, its form the rulebook's",
                    format!("{} written in place", quoted(name)),
                    "write the value as the configuration writes it, through its one component",
                )
            })
            .collect()
    },
};

/// API-303: no `null` but in a merge patch.
pub(super) const NULLS: Check = Check {
    verifies: &["API-303"],
    class: Class::Positive,
    statement: "null is a type only of a member of a <kind>_update schema",
    found: |context| {
        context
            .own()
            .filter(|(name, _)| !name.ends_with("_update"))
            .flat_map(|(_, schema)| schema.every())
            .filter(|schema| schema.types.contains(&Type::Null))
            .map(|schema| {
                violation(
                    "API-303",
                    &schema.at.join("type"),
                    "no null: an absent member means its default",
                    "the type null",
                    "leave the member out where it has no value",
                )
            })
            .collect()
    },
};

/// API-304: a request's list names nothing twice.
pub(super) const LISTS: Check = Check {
    verifies: &["API-304"],
    class: Class::Positive,
    statement: "every array of a request's schema has uniqueItems: true",
    found: |context| {
        context
            .request_schemas()
            .into_iter()
            .filter(|schema| schema.types.contains(&Type::Array) && !schema.unique_items)
            .map(|schema| {
                violation(
                    "API-304",
                    &schema.at,
                    "uniqueItems: true, a list naming nothing twice",
                    "a list that may repeat",
                    "refuse a duplicate, naming the first",
                )
            })
            .collect()
    },
};

/// API-305: a field has one type.
pub(super) const ONE_TYPE: Check = Check {
    verifies: &["API-305"],
    class: Class::Positive,
    statement: "no schema has more than one type but null",
    found: |context| {
        context
            .own()
            .flat_map(|(_, schema)| schema.every())
            .filter(|schema| {
                schema
                    .types
                    .iter()
                    .filter(|kind| **kind != Type::Null)
                    .count()
                    > 1
            })
            .map(|schema| {
                let types: Vec<&str> = schema.types.iter().map(|kind| kind.word()).collect();
                violation(
                    "API-305",
                    &schema.at.join("type"),
                    "one type",
                    format!("[{}]", types.join(", ")),
                    "give each source a field of its own, and write exactly one",
                )
            })
            .collect()
    },
};

/// API-306: the request schemas derived from the resource schema.
pub(super) const DERIVED: Check = Check {
    verifies: &["API-306", "API-1006"],
    // The documents' request schemas held to the derivation the check
    // makes of their resource schema: no generator writes them, so it is
    // the positive form (decision 0279; decision 0412 point 10).
    class: Class::Positive,
    statement: "every <kind>_create and <kind>_update is the derivation of <kind>'s resource schema: \
                the same members but readOnly ones, closed, their required, types and values as the \
                derivation makes them",
    found: shapes::derived,
};

/// API-307: a map's keys are chosen names.
pub(super) const MAPS: Check = Check {
    verifies: &["API-307"],
    class: Class::Positive,
    statement: "a map, additionalProperties with a schema, names no fixed members beside its keys",
    found: |context| {
        context
            .own()
            .flat_map(|(_, schema)| schema.every())
            .filter(|schema| {
                matches!(schema.additional_properties, Some(Additional::Schema(_)))
                    && !schema.properties.is_empty()
            })
            .map(|schema| {
                violation(
                    "API-307",
                    &schema.at,
                    "a map of chosen names alone, or an object of named members",
                    "both",
                    "make a fixed set of keys an object with named members",
                )
            })
            .collect()
    },
};

/// API-308: a fraction is a measured quantity of observed state.
pub(super) const FRACTIONS: Check = Check {
    verifies: &["API-308"],
    class: Class::Positive,
    statement: "a member of type number is readOnly observed state, its unit in its description",
    found: |context| {
        context
            .members()
            .into_iter()
            .filter(|(_, schema)| schema.types.contains(&Type::Number) && (!schema.read_only || schema.description.is_none()))
            .map(|(name, schema)| {
                violation(
                    "API-308",
                    &schema.at,
                    "a number only for a measured quantity of observed state, readOnly, its unit described",
                    quoted(name),
                    "write the value in the rulebook's form, or mark the measurement readOnly and name its unit",
                )
            })
            .collect()
    },
};

/// API-309: free text bounded.
pub(super) const FREE_TEXT: Check = Check {
    verifies: &["API-309"],
    class: Class::Positive,
    statement: "display_name is bounded by maxLength 256 at most, description by 4096 at most",
    found: |context| {
        let mut found: Vec<Violation> = Vec::new();
        for (name, schema) in context.members() {
            let Some((_, bound)) = FREE_TEXT_BOUNDS.iter().find(|(member, _)| *member == name)
            else {
                continue;
            };
            if schema.reference.is_none() && schema.max_length.is_none_or(|length| length > *bound)
            {
                found.push(violation(
                    "API-309",
                    &schema.at,
                    format!("maxLength of {bound} at most"),
                    schema.max_length.map_or_else(
                        || "no bound".to_owned(),
                        |length| format!("maxLength {length}"),
                    ),
                    "bound the free text, and argue a higher bound in the description",
                ));
            }
        }
        found
    },
};

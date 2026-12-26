// SPDX-License-Identifier: Apache-2.0

//! The resource model (the standard's API-1xx): paths of collections and
//! names, the standard and custom methods, the standard fields, references,
//! creates, updates, immutable members, `validate_only` and no soft delete.

use atomos_openapi::document::{DIALECT_PATH, Format, Location, Method, Type};

use super::{departed, is_snake, quoted, violation};
use crate::Class;
use crate::api::context::{DISCOVERY, shape};
use crate::api::{Check, Context};

/// The standard fields every resource carries (API-130).
const STANDARD_FIELDS_OF: [&str; 5] = ["name", "uuid", "created", "updated", "entity_tag"];

/// The standard fields that are output only (API-131).
const OUTPUT_ONLY: [&str; 4] = ["uuid", "created", "updated", "entity_tag"];

/// Every path of the native API with its path item, but the description's
/// own and the API catalogue.
fn resource_paths<'a>(context: &Context<'a>) -> Vec<&'a atomos_openapi::document::PathItem> {
    context
        .document
        .paths
        .iter()
        .filter(|item| {
            !DISCOVERY.contains(&item.path.as_str())
                && item.path != "/"
                && !item.path.starts_with(DIALECT_PATH)
        })
        .collect()
}

/// API-100, API-101, API-103: a path names a thing.
pub(super) const PATHS: Check = Check {
    verifies: &["API-100", "API-101", "API-103"],
    class: Class::Positive,
    statement: "every path but a custom method's is read by GET, and is collections and names in turn -- /<collection>/{name}, a child in its \
                parent's collection -- a singleton or a custom method after them, each collection's \
                identifier in snake_case",
    found: |context| {
        let mut found = Vec::new();
        for item in resource_paths(context) {
            match shape(&item.path) {
                None => found.push(violation(
                    "API-101",
                    &item.at,
                    "a path of collections and names in turn, /<collection>/{name}",
                    quoted(&item.path),
                    "model the API as resources: a path names a thing, its method says what is done",
                )),
                Some(shape) => {
                    if shape.verb.is_none() && !item.operations.iter().any(|operation| operation.method == Method::Get) {
                        found.push(violation(
                            "API-100",
                            &item.at,
                            "a resource or a collection, which GET reads",
                            format!("{} with no GET", quoted(&item.path)),
                            "model the thing as a resource the API can read, and change it by its methods",
                        ));
                    }
                    found.extend(shape.collections.iter().filter(|collection| !is_snake(collection)).map(
                    |collection| {
                        violation(
                            "API-103",
                            &item.at,
                            "a collection's identifier, the kind's plural noun in snake_case",
                            quoted(collection),
                            "name the collection as the configuration names a block of the kind",
                        )
                    },
                ));
                }
            }
        }
        found
    },
};

/// API-102: at most a parent and its child.
pub(super) const DEPTH: Check = Check {
    verifies: &["API-102"],
    class: Class::Positive,
    statement: "a path is at most two resources deep, or departs from API-102 with its reason",
    found: |context| {
        resource_paths(context)
            .into_iter()
            .filter(|item| shape(&item.path).is_some_and(|shape| shape.collections.len() > 2))
            .filter(|item| !departed(&item.departures, "API-102"))
            .map(|item| {
                violation(
                    "API-102",
                    &item.at,
                    "a parent and its child at most",
                    quoted(&item.path),
                    "flatten the path, or argue a third level in x-atomos-departure",
                )
            })
            .collect()
    },
};

/// API-104: a singleton is read and updated.
pub(super) const SINGLETONS: Check = Check {
    verifies: &["API-104"],
    class: Class::Positive,
    statement: "a singleton -- a segment after a name that no path names a resource of -- is read \
                and updated alone, never created or deleted",
    found: |context| {
        resource_paths(context)
            .into_iter()
            .filter(|item| context.singleton(&item.path))
            .flat_map(|item| item.operations.iter())
            .filter(|operation| matches!(operation.method, Method::Post | Method::Delete))
            .map(|operation| {
                violation(
                    "API-104",
                    &operation.at,
                    "GET and PATCH alone on a singleton",
                    operation.method.to_string(),
                    "read and update a singleton; it is never created or deleted",
                )
            })
            .collect()
    },
};

/// API-105: the standard methods' shapes.
pub(super) const METHODS: Check = Check {
    verifies: &["API-105"],
    class: Class::Positive,
    statement: "list and create are on a collection, get, update and delete on a resource, update \
                on a singleton too, and a custom method is POST or GET",
    found: |context| {
        let mut found = Vec::new();
        for item in resource_paths(context) {
            let Some(shape) = shape(&item.path) else {
                continue;
            };
            let singleton = context.singleton(&item.path);
            for operation in &item.operations {
                let fits = match (operation.method, shape.verb.is_some(), shape.item) {
                    (Method::Get | Method::Head, _, _) | (Method::Delete, false, true) => true,
                    (Method::Post, true, _) | (Method::Post, false, false) => !singleton,
                    (Method::Patch, false, item) => item || singleton,
                    _ => false,
                };
                if !fits {
                    found.push(violation(
                        "API-105",
                        &operation.at,
                        "a standard method in its shape: list GET and create POST on a collection, get \
                         GET, update PATCH and delete DELETE on a resource",
                        format!("{} {}", operation.method, item.path),
                        "give the method the shape the standard names, or make it a custom method",
                    ));
                }
            }
        }
        found
    },
};

/// API-107: a custom method's verb.
pub(super) const CUSTOM_METHODS: Check = Check {
    verifies: &["API-107"],
    class: Class::Positive,
    statement: "a custom method is :<verb> in snake_case after a resource or a collection, by POST, or \
                by GET where it is safe",
    found: |context| {
        let mut found = Vec::new();
        for item in resource_paths(context) {
            let Some(verb) = shape(&item.path).and_then(|shape| shape.verb) else {
                continue;
            };
            if !is_snake(verb) {
                found.push(violation(
                    "API-107",
                    &item.at,
                    "a custom method's verb in snake_case",
                    quoted(verb),
                    "name the custom method by an English verb in snake_case",
                ));
            }
            found.extend(
                item.operations
                    .iter()
                    .filter(|operation| !matches!(operation.method, Method::Post | Method::Get))
                    .map(|operation| {
                        violation(
                            "API-107",
                            &operation.at,
                            "POST, or GET for a safe custom method",
                            operation.method.to_string(),
                            "send a custom method by POST",
                        )
                    }),
            );
        }
        found
    },
};

/// API-130, API-131: the standard fields.
pub(super) const STANDARD_FIELDS: Check = Check {
    verifies: &["API-130", "API-131"],
    class: Class::Positive,
    statement: "every kind's resource schema carries name, uuid, created, updated and entity_tag, \
                and uuid, created, updated and entity_tag are readOnly",
    found: |context| {
        let mut found = Vec::new();
        for kind in &context.kinds {
            let Some(schema) = context.schema(kind) else {
                continue;
            };
            for field in STANDARD_FIELDS_OF {
                match schema.properties.iter().find(|named| named.name == field) {
                    None => found.push(violation(
                        "API-130",
                        &schema.at.join("properties"),
                        format!("the standard field {}", quoted(field)),
                        "none",
                        "carry the standard fields, each with the same name, type and meaning in every kind",
                    )),
                    Some(named) if OUTPUT_ONLY.contains(&field) && !named.item.read_only => found.push(violation(
                        "API-131",
                        &named.item.at,
                        "readOnly: true, an output-only field",
                        "a field a request may write",
                        "mark it readOnly; a request that writes it is refused with 422",
                    )),
                    Some(_) => {}
                }
            }
        }
        found
    },
};

/// API-132: a reference is a bare name.
pub(super) const REFERENCES: Check = Check {
    verifies: &["API-132"],
    class: Class::Positive,
    statement: "no member of a kind is a reference by an identifier, a path or a URI: none is named \
                <kind>_id, <kind>_path or <kind>_uri, or carries format: uri, uri-reference or iri",
    found: |context| {
        context
            .kinds
            .iter()
            .flat_map(|kind| context.members_of(kind))
            .filter(|(name, schema)| {
                ["_id", "_path", "_uri"].iter().any(|suffix| name.ends_with(suffix))
                    || matches!(schema.format, Some(Format::Uri | Format::UriReference | Format::Iri))
            })
            .map(|(name, schema)| {
                violation(
                    "API-132",
                    &schema.at,
                    "a reference as the bare name, in a field named for its kind",
                    quoted(name),
                    "refer to another resource by its bare name, never a path, a URI or an identifier",
                )
            })
            .collect()
    },
};

/// API-133: a client-chosen name is in the create's body.
pub(super) const CREATE: Check = Check {
    verifies: &["API-133"],
    class: Class::Positive,
    statement: "a create's body names the resource by its member name, and no parameter carries it",
    found: |context| {
        let document = context.document;
        let mut found = Vec::new();
        for (item, operation) in &context.operations {
            let creates = operation.method == Method::Post
                && shape(&item.path).is_some_and(|shape| !shape.item && shape.verb.is_none());
            if !creates {
                continue;
            }
            let named = operation
                .request_body
                .as_ref()
                .and_then(|body| document.request_body(body))
                .into_iter()
                .flat_map(|body| body.content.iter())
                .filter_map(|media| media.schema.as_ref())
                .map(|schema| document.resolved(schema))
                .any(|schema| schema.properties.iter().any(|named| named.name == "name"));
            if !named {
                found.push(violation(
                    "API-133",
                    &operation.at.join("requestBody"),
                    "a body with the member name, the name the client chooses",
                    "none",
                    "give the new resource's name in the body",
                ));
            }
            found.extend(
                document
                    .parameters(item, operation)
                    .into_iter()
                    .filter(|parameter| {
                        parameter.location == Location::Query && parameter.name.ends_with("_id")
                    })
                    .map(|parameter| {
                        violation(
                            "API-133",
                            &parameter.at,
                            "the name in the body, no parameter",
                            quoted(&parameter.name),
                            "move the name into the body as its member name",
                        )
                    }),
            );
        }
        found
    },
};

/// API-136: an update is a JSON Merge Patch.
pub(super) const UPDATE: Check = Check {
    verifies: &["API-136"],
    class: Class::Positive,
    statement: "every PATCH takes application/merge-patch+json alone and answers 200",
    found: |context| {
        let document = context.document;
        let mut found = Vec::new();
        for (_, operation) in &context.operations {
            if operation.method != Method::Patch {
                continue;
            }
            let types: Vec<&str> = operation
                .request_body
                .as_ref()
                .and_then(|body| document.request_body(body))
                .map_or_else(Vec::new, |body| {
                    body.content
                        .iter()
                        .map(|media| media.name.as_str())
                        .collect()
                });
            if types != ["application/merge-patch+json"] {
                found.push(violation(
                    "API-136",
                    &operation.at.join("requestBody"),
                    "application/merge-patch+json alone",
                    format!("[{}]", types.join(", ")),
                    "take an update as a JSON Merge Patch (RFC 7396)",
                ));
            }
            let answers = operation
                .responses
                .iter()
                .any(|named| named.name == "200" || named.name == "202");
            if !answers {
                found.push(violation(
                    "API-136",
                    &operation.at.join("responses"),
                    "200 with the whole representation",
                    "no 200",
                    "answer an update with the resource as it is now",
                ));
            }
        }
        found
    },
};

/// API-139: an immutable member is one a request writes.
pub(super) const IMMUTABLE: Check = Check {
    verifies: &["API-139"],
    class: Class::Positive,
    statement: "a member marked x-atomos-immutable is one a create writes: never readOnly",
    found: |context| {
        context
            .members()
            .into_iter()
            .filter(|(_, schema)| schema.immutable && schema.read_only)
            .map(|(name, schema)| {
                violation(
                    "API-139",
                    &schema.at,
                    "an immutable member written at creation",
                    format!("{} readOnly and immutable", quoted(name)),
                    "mark a member immutable only where a create writes it",
                )
            })
            .collect()
    },
};

/// API-141: `validate_only`.
pub(super) const VALIDATE_ONLY: Check = Check {
    verifies: &["API-141"],
    class: Class::Positive,
    statement: "a validate_only parameter is a boolean of the query, on a method that changes",
    found: |context| {
        let document = context.document;
        let mut found = Vec::new();
        for (item, operation) in &context.operations {
            for parameter in document.parameters(item, operation) {
                if parameter.name != "validate_only" {
                    continue;
                }
                let boolean = parameter
                    .value_schema()
                    .is_some_and(|schema| schema.types == [Type::Boolean]);
                let mutating = matches!(
                    operation.method,
                    Method::Post | Method::Patch | Method::Delete
                );
                if parameter.location != Location::Query || !boolean || !mutating {
                    found.push(violation(
                        "API-141",
                        &parameter.at,
                        "validate_only, a boolean query parameter of a mutating method",
                        format!(
                            "{} in {} of {}",
                            quoted(&parameter.name),
                            parameter.location.word(),
                            operation.method
                        ),
                        "offer validate_only as AIP-163 has it, on a method that changes",
                    ));
                }
            }
        }
        found
    },
};

// SPDX-License-Identifier: Apache-2.0

//! Collections, long-running operations and the event stream (the
//! standard's API-7xx and API-8xx): paging by a cursor, one envelope, the
//! whole representation, operations as resources, and the stream of
//! `CloudEvents`.

use atomos_openapi::document::{Location, Method, Operation, PathItem, Schema, Status, Type};
use atomos_openapi::json::{Json, Pointer};

use super::{departed, quoted, violation};
use crate::Class;
use crate::api::context::{DISCOVERY, component, shape};
use crate::api::{Check, Context, Violation};

/// The members of a page, each its one envelope's (API-701): nothing else,
/// a count of the collection least of all (API-704).
const PAGE_MEMBERS: [&str; 2] = ["items", "next_page_token"];

/// The media type of a `CloudEvent` in its JSON form, which an event's
/// `data` carries (API-826; `CloudEvents`' JSON Event Format, section 3).
const CLOUD_EVENT: &str = "application/cloudevents+json";

/// The fields of Server-Sent Events an event of the stream has (API-820,
/// API-826).
const EVENT_FIELDS: [&str; 3] = ["id", "event", "data"];

/// The states of an operation (API-803).
const STATES: [&str; 5] = ["queued", "running", "succeeded", "failed", "cancelled"];

/// The event stream's path (API-820).
const EVENTS: &str = "/events";

/// Every list method: a `GET` of a collection, but the event stream.
fn lists<'a>(context: &Context<'a>) -> Vec<(&'a PathItem, &'a Operation)> {
    context
        .operations
        .iter()
        .copied()
        .filter(|(item, operation)| {
            operation.method == Method::Get
                && item.path != EVENTS
                && !DISCOVERY.contains(&item.path.as_str())
                && shape(&item.path).is_some_and(|shape| !shape.item && shape.verb.is_none())
                && !context.singleton(&item.path)
        })
        .collect()
}

/// The schema a successful `200` of `operation` answers with, resolved.
fn answer<'a>(context: &Context<'a>, operation: &'a Operation) -> Option<&'a Schema> {
    operation
        .responses
        .iter()
        .filter(|named| named.name == "200")
        .filter_map(|named| context.document.response(&named.item))
        .flat_map(|response| response.content.iter())
        .find_map(|media| media.schema.as_ref())
        .map(|schema| context.document.resolved(schema))
}

/// The query parameter `name` of `operation` of `item`.
fn query<'a>(
    context: &Context<'a>,
    item: &'a PathItem,
    operation: &'a Operation,
    name: &str,
) -> Option<&'a atomos_openapi::document::Parameter> {
    context
        .document
        .parameters(item, operation)
        .into_iter()
        .find(|parameter| parameter.location == Location::Query && parameter.name == name)
}

/// API-700: every list is paged.
pub(super) const PAGED: Check = Check {
    verifies: &["API-700"],
    class: Class::Positive,
    statement: "every list method takes page_size and page_token",
    found: |context| {
        lists(context)
            .into_iter()
            .filter(|(item, operation)| {
                query(context, item, operation, "page_size").is_none()
                    || query(context, item, operation, "page_token").is_none()
            })
            .map(|(item, operation)| {
                violation(
                    "API-700",
                    &operation.at.join("parameters"),
                    "page_size and page_token, a list paged from its first version",
                    format!("GET {} unpaged", item.path),
                    "page the list by an opaque cursor",
                )
            })
            .collect()
    },
};

/// API-701: one envelope, closed: no count of the collection beside its
/// items (API-704, whose parameters the reader refuses).
pub(super) const ENVELOPE: Check = Check {
    verifies: &["API-701"],
    class: Class::Positive,
    statement: "a list answers an object whose members are exactly items, an array, which is \
                required, and next_page_token, a string, which is not",
    found: |context| {
        lists(context)
            .into_iter()
            .filter(|(_, operation)| {
                !answer(context, operation).is_some_and(|page| {
                    let members: Vec<&str> = page
                        .properties
                        .iter()
                        .map(|named| named.name.as_str())
                        .collect();
                    let member = |name: &str| {
                        page.properties
                            .iter()
                            .find(|named| named.name == name)
                            .map(|named| &named.item)
                    };
                    members.len() == PAGE_MEMBERS.len()
                        && PAGE_MEMBERS.iter().all(|name| members.contains(name))
                        && member("items").is_some_and(|items| items.types == [Type::Array])
                        && page.required.iter().any(|required| required == "items")
                        && member("next_page_token")
                            .is_some_and(|token| token.types == [Type::String])
                        && !page
                            .required
                            .iter()
                            .any(|required| required == "next_page_token")
                })
            })
            .map(|(item, operation)| {
                violation(
                    "API-701",
                    &operation.at.join("responses").join("200"),
                    "an object of items and, where a further page exists, next_page_token, and no \
                     other member: no count of the collection",
                    format!("GET {}'s answer", item.path),
                    "answer every list with the one envelope",
                )
            })
            .collect()
    },
};

/// API-702: the page's parameters.
pub(super) const PAGE_PARAMETERS: Check = Check {
    verifies: &["API-702"],
    class: Class::Positive,
    statement: "page_size is an integer of minimum 0 and a maximum, page_token a string",
    found: |context| {
        let mut found = Vec::new();
        for (item, operation) in lists(context) {
            if let Some(size) = query(context, item, operation, "page_size") {
                let fits = size.schema.as_ref().is_some_and(|schema| {
                    schema.types == [Type::Integer]
                        && schema.minimum.is_some_and(|minimum| minimum.value() == 0.0)
                        && schema.maximum.is_some()
                });
                if !fits {
                    found.push(violation(
                        "API-702",
                        &size.at,
                        "an integer of minimum 0 and the collection's maximum",
                        quoted(&size.name),
                        "describe page_size as AIP-158 has it",
                    ));
                }
            }
            if let Some(token) = query(context, item, operation, "page_token")
                && token
                    .value_schema()
                    .is_none_or(|schema| schema.types != [Type::String])
            {
                found.push(violation(
                    "API-702",
                    &token.at,
                    "a string, the token the last page gave",
                    quoted(&token.name),
                    "describe page_token as a string",
                ));
            }
        }
        found
    },
};

/// A check that `name`, where a list takes it, is a string of the query,
/// for the SHOULD `rule`.
fn string_parameter(
    context: &Context<'_>,
    name: &str,
    rule: &'static str,
    remedy: &'static str,
) -> Vec<Violation> {
    context
        .operations
        .iter()
        .filter(|(_, operation)| !departed(&operation.departures, rule))
        .flat_map(|(item, operation)| context.document.parameters(item, operation))
        .filter(|parameter| parameter.name == name)
        .filter(|parameter| {
            parameter.location != Location::Query
                || parameter
                    .value_schema()
                    .is_none_or(|schema| schema.types != [Type::String])
        })
        .map(|parameter| {
            violation(
                rule,
                &parameter.at,
                format!("{name}, a string of the query"),
                format!(
                    "{} in {}",
                    quoted(&parameter.name),
                    parameter.location.word()
                ),
                remedy,
            )
        })
        .collect()
}

/// API-706: a filter.
pub(super) const FILTER: Check = Check {
    verifies: &["API-706"],
    class: Class::Positive,
    statement: "filter, where taken, is one string of the query, or departs from API-706",
    found: |context| {
        string_parameter(
            context,
            "filter",
            "API-706",
            "take one AIP-160 expression in filter",
        )
    },
};

/// API-707: an order.
pub(super) const ORDER: Check = Check {
    verifies: &["API-707"],
    class: Class::Positive,
    statement: "order_by, where taken, is one string of the query, or departs from API-707",
    found: |context| {
        string_parameter(
            context,
            "order_by",
            "API-707",
            "take the fields in order_by, each with desc",
        )
    },
};

/// API-709: a list's items are its kind's one shape (API-708's selections
/// are refused by the reader).
pub(super) const WHOLE: Check = Check {
    verifies: &["API-709"],
    class: Class::Positive,
    statement: "a list's items are the resource schema its get answers with: one shape of a kind, \
                read whole",
    found: |context| {
        let mut found: Vec<Violation> = Vec::new();
        for (item, operation) in lists(context) {
            let member = format!("{}/{{", item.path);
            let get = context.operations.iter().find(|(other, operation)| {
                operation.method == Method::Get
                    && other.path.starts_with(&member)
                    && shape(&other.path).is_some_and(|shape| {
                        shape.item
                            && shape.verb.is_none()
                            && shape.collections.len() == shape_depth(&item.path)
                    })
            });
            let (Some((_, get)), Some(page)) = (get, answer(context, operation)) else {
                continue;
            };
            let listed = page
                .properties
                .iter()
                .find(|named| named.name == "items")
                .and_then(|named| named.item.items.as_deref())
                .and_then(component);
            let whole = get
                .responses
                .iter()
                .filter(|named| named.name == "200")
                .filter_map(|named| context.document.response(&named.item))
                .flat_map(|response| response.content.iter())
                .find_map(|media| media.schema.as_ref().and_then(component));
            if listed != whole {
                found.push(violation(
                    "API-709",
                    &operation.at.join("responses").join("200"),
                    format!(
                        "items of the resource schema, {}",
                        whole.map_or_else(|| "none".to_owned(), quoted)
                    ),
                    listed.map_or_else(|| "another schema".to_owned(), quoted),
                    "list the resources whole, as their get answers with them",
                ));
            }
        }
        found
    },
};

/// How many collections `path` names.
fn shape_depth(path: &str) -> usize {
    shape(path).map_or(0, |shape| shape.collections.len())
}

/// The header names a response lists.
fn headers(response: &atomos_openapi::document::Response) -> Vec<&str> {
    response
        .headers
        .iter()
        .map(|named| named.name.as_str())
        .collect()
}

/// API-800, API-801: a long-running method.
pub(super) const ACCEPTED: Check = Check {
    verifies: &["API-800", "API-801"],
    class: Class::Positive,
    statement: "a 202 carries Content-Location and Retry-After and the operation as its body, and an \
                operation that answers 202 answers no other success",
    found: |context| {
        let mut found = Vec::new();
        for (_, operation) in &context.operations {
            let statuses = Context::statuses(operation);
            if !statuses.contains(&Status::Code(202)) {
                continue;
            }
            if statuses.iter().any(|status| matches!(status, Status::Code(code) if (200..300).contains(code) && *code != 202)) {
                found.push(violation(
                    "API-801",
                    &operation.at.join("responses"),
                    "202 alone among its successes: long-running always, or never",
                    "202 beside another success",
                    "make the method long-running by its description, always",
                ));
            }
            let accepted = operation
                .responses
                .iter()
                .filter(|named| named.name == "202")
                .filter_map(|named| context.document.response(&named.item));
            for response in accepted {
                let listed = headers(response);
                let body = response
                    .content
                    .iter()
                    .find_map(|media| media.schema.as_ref().and_then(component));
                if !listed.contains(&"Content-Location")
                    || !listed.contains(&"Retry-After")
                    || body != Some("operation")
                {
                    found.push(violation(
                        "API-800",
                        &response.at,
                        "Content-Location, Retry-After, and the operation as the body",
                        format!(
                            "[{}] and {}",
                            listed.join(", "),
                            body.map_or_else(|| "no operation".to_owned(), quoted)
                        ),
                        "answer 202 with the operation and where and when to read it",
                    ));
                }
            }
        }
        found
    },
};

/// Whether the document answers any operation with `202`.
fn accepts(context: &Context<'_>) -> bool {
    context
        .operations
        .iter()
        .any(|(_, operation)| Context::statuses(operation).contains(&Status::Code(202)))
}

/// API-802: the one collection of operations.
pub(super) const OPERATIONS: Check = Check {
    verifies: &["API-802"],
    class: Class::Positive,
    statement: "where an operation answers 202, the document lists GET /operations, GET \
                /operations/{name} and POST /operations/{name}:cancel",
    found: |context| {
        if !accepts(context) {
            return Vec::new();
        }
        let has = |path: &str, method: Method| {
            context.document.paths.iter().any(|item| {
                item.path == path
                    && item
                        .operations
                        .iter()
                        .any(|operation| operation.method == method)
            })
        };
        [
            ("/operations", Method::Get),
            ("/operations/{name}", Method::Get),
            ("/operations/{name}:cancel", Method::Post),
        ]
        .into_iter()
        .filter(|(path, method)| !has(path, *method))
        .map(|(path, method)| {
            violation(
                "API-802",
                &Pointer::root().join("paths"),
                format!("{method} {path}"),
                "none",
                "serve every operation as a resource of the one collection /operations",
            )
        })
        .collect()
    },
};

/// API-803: an operation's state and problem.
pub(super) const OPERATION: Check = Check {
    verifies: &["API-803"],
    class: Class::Positive,
    statement: "the operation's schema has state, whose values are queued, running, succeeded, \
                failed and cancelled, and problem",
    found: |context| {
        if !accepts(context) {
            return Vec::new();
        }
        let at = Pointer::root()
            .join("components")
            .join("schemas")
            .join("operation");
        let Some(operation) = context.schema("operation") else {
            return vec![violation(
                "API-803",
                &at,
                "the operation's resource schema",
                "none",
                "describe the operation as a resource",
            )];
        };
        let member = |name: &str| {
            operation
                .properties
                .iter()
                .find(|named| named.name == name)
                .map(|named| &named.item)
        };
        let states: Vec<&str> = member("state").map_or_else(Vec::new, super::names::values);
        let mut found = Vec::new();
        if states != STATES {
            found.push(violation(
                "API-803",
                &at.join("properties").join("state"),
                format!("the states {}", STATES.join(", ")),
                format!("[{}]", states.join(", ")),
                "give the operation the five states, the last three final",
            ));
        }
        if member("problem").is_none() {
            found.push(violation(
                "API-803",
                &at.join("properties"),
                "problem, the failed operation's problem detail",
                "none",
                "carry the problem of a failed operation",
            ));
        }
        found
    },
};

/// The days a text says, written as the rulebook writes a duration in
/// days: digits and `d`.
fn days(text: &str) -> Vec<u64> {
    text.split(|character: char| !character.is_ascii_alphanumeric())
        .filter_map(|word| word.strip_suffix('d'))
        .filter_map(|digits| digits.parse().ok())
        .collect()
}

/// API-806: how long an operation is kept.
pub(super) const KEPT: Check = Check {
    verifies: &["API-806"],
    class: Class::Positive,
    statement: "GET /operations/{name}'s description says how long an operation is kept, in days, \
                7d at least",
    found: |context| {
        context
            .operations
            .iter()
            .filter(|(item, operation)| {
                item.path == "/operations/{name}" && operation.method == Method::Get
            })
            .filter(|(_, operation)| {
                !operation
                    .description
                    .as_deref()
                    .is_some_and(|description| days(description).iter().any(|kept| *kept >= 7))
            })
            .map(|(_, operation)| {
                violation(
                    "API-806",
                    &operation.at.join("description"),
                    "how long an operation is kept after it is final, 7d at least",
                    operation
                        .description
                        .as_deref()
                        .map_or_else(|| "none".to_owned(), quoted),
                    "say for how long the operation is kept",
                )
            })
            .collect()
    },
};

/// API-820, API-826: the event stream described.
pub(super) const STREAM: Check = Check {
    verifies: &["API-820", "API-826"],
    class: Class::Positive,
    statement: "GET /events answers 200 text/event-stream, each event described by its itemSchema \
                with the required fields id, event and data, its data a CloudEvent in its JSON form \
                held to the CloudEvent's component by contentSchema, and the stream by no whole schema",
    found: |context| {
        let mut found = Vec::new();
        for (item, operation) in &context.operations {
            if item.path != EVENTS || operation.method != Method::Get {
                continue;
            }
            let streams: Vec<_> = operation
                .responses
                .iter()
                .filter(|named| named.name == "200")
                .filter_map(|named| context.document.response(&named.item))
                .flat_map(|response| response.content.iter())
                .filter(|media| media.name == "text/event-stream")
                .collect();
            if streams.is_empty() {
                found.push(violation(
                    "API-820",
                    &operation.at.join("responses"),
                    "200 of text/event-stream",
                    "none",
                    "serve the stream as Server-Sent Events",
                ));
            }
            for media in streams {
                if media.item_schema.is_none() || media.schema.is_some() {
                    found.push(violation(
                        "API-826",
                        &media.at,
                        "itemSchema for each event, and no schema of the whole stream",
                        "the stream described otherwise",
                        "describe each event by OpenAPI 3.2's itemSchema",
                    ));
                }
                let Some(item) = media.item_schema.as_ref() else {
                    continue;
                };
                let event = context.document.resolved(item);
                let field = |name: &str| event.properties.iter().find(|named| named.name == name);
                if EVENT_FIELDS.iter().any(|name| {
                    field(name).is_none() || !event.required.iter().any(|required| required == name)
                }) {
                    found.push(violation(
                        "API-826",
                        &event.at,
                        "an event of the required fields id, event and data",
                        "an event without them",
                        "describe each event by its Server-Sent Events fields",
                    ));
                }
                if let Some(data) = field("data")
                    && !carries_cloud_event(context, &data.item)
                {
                    found.push(violation(
                        "API-826",
                        &data.item.at,
                        format!("data a string whose contentMediaType is {CLOUD_EVENT} and whose \
                                 contentSchema refers to the component that is the CloudEvent"),
                        "data described otherwise",
                        "describe the event's data as Server-Sent Events carry it, a CloudEvent in its JSON form",
                    ));
                }
            }
        }
        found
    },
};

/// Whether `data` is a string of a `CloudEvent` in its JSON form, held to
/// the component that is the `CloudEvent` -- one with the attribute
/// `specversion` -- as an event's `data` is described (API-826):
/// Server-Sent Events carry text.
fn carries_cloud_event(context: &Context<'_>, data: &Schema) -> bool {
    data.types == [Type::String]
        && data.content_media_type.as_deref() == Some(CLOUD_EVENT)
        && data
            .content_schema
            .as_deref()
            .and_then(component)
            .and_then(|name| context.schema(name))
            .is_some_and(|event| {
                event
                    .properties
                    .iter()
                    .any(|named| named.name == "specversion")
            })
}

/// The text of `json`'s member `name`, where it is a string.
fn member_text<'a>(json: &'a Json, name: &str) -> Option<&'a str> {
    match json.member(name) {
        Some(Json::String(text)) => Some(text),
        _ => None,
    }
}

/// Every `CloudEvent` `type` the document writes, with its place: in the
/// events' examples and in the values of the `CloudEvent`'s `type`.
fn event_types(context: &Context<'_>) -> Vec<(Pointer, String)> {
    let mut types = Vec::new();
    for name in &context.foreign {
        let Some(schema) = context.schema(name) else {
            continue;
        };
        for (index, example) in schema.examples.iter().enumerate() {
            let at = schema.at.join("examples").join(index);
            if let Some(kind) = member_text(example, "type")
                && example.member("specversion").is_some()
            {
                types.push((at.join("type"), kind.to_owned()));
            }
            // An event's data is the CloudEvent as a string of JSON: its
            // type is said at the string, the deepest place a pointer names.
            if let Some(Json::String(data)) = example.member("data")
                && let Ok(event) = atomos_openapi::json::read(data.as_bytes())
                && let Some(kind) = member_text(&event, "type")
            {
                types.push((at.join("data"), kind.to_owned()));
            }
        }
        if schema
            .properties
            .iter()
            .any(|named| named.name == "specversion")
            && let Some(kind) = schema.properties.iter().find(|named| named.name == "type")
        {
            for value in super::names::values(&kind.item) {
                types.push((kind.item.at.clone(), value.to_owned()));
            }
        }
    }
    types
}

/// API-822: each event a `CloudEvent` in atomos's namespace.
pub(super) const EVENT_TYPES: Check = Check {
    verifies: &["API-822"],
    class: Class::Positive,
    statement: "every CloudEvent type the document writes begins de.ts13.atomos., built from \
                atomos-namespace's reverse domain",
    found: |context| {
        let prefix = format!("{}.", atomos_namespace::REVERSE_DOMAIN);
        event_types(context)
            .into_iter()
            .filter(|(_, kind)| !kind.starts_with(&prefix))
            .map(|(at, kind)| {
                violation(
                    "API-822",
                    &at,
                    format!("a type in the reverse-DNS form of atomos's namespace, {prefix}<kind>.<change>"),
                    quoted(&kind),
                    "build the event's type from the namespace, atomos-namespace's REVERSE_DOMAIN",
                )
            })
            .collect()
    },
};

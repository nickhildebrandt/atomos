// SPDX-License-Identifier: Apache-2.0

//! Methods, status codes and errors (the standard's API-4xx and API-5xx),
//! concurrency and idempotency (API-6xx): the statuses an operation lists,
//! the problems it answers with, and the fields a change requires.

use std::collections::BTreeSet;

use atomos_openapi::document::{Format, Location, Method, Status};
use atomos_openapi::json::{Json, Pointer};

use super::{quoted, violation};
use crate::Class;
use crate::api::context::shape;
use crate::api::{Check, Context, Violation};

/// The status codes IANA's HTTP Status Code Registry holds (RFC 9110
/// §16.2.1, read 2026-12-25), but its unused 306 and 418.
const REGISTERED: [u16; 61] = [
    100, 101, 102, 103, 200, 201, 202, 203, 204, 205, 206, 207, 208, 226, 300, 301, 302, 303, 304,
    305, 307, 308, 400, 401, 402, 403, 404, 405, 406, 407, 408, 409, 410, 411, 412, 413, 414, 415,
    416, 417, 421, 422, 423, 424, 425, 426, 428, 429, 431, 451, 500, 501, 502, 503, 504, 505, 506,
    507, 508, 510, 511,
];

/// The statuses API-403 gives a condition, and no others.
const CONDITIONED: [u16; 24] = [
    200, 201, 202, 204, 304, 400, 401, 403, 404, 405, 406, 409, 410, 412, 413, 414, 415, 422, 428,
    429, 431, 500, 501, 503,
];

/// The members of a problem detail (RFC 9457 §3.1) every problem carries.
const PROBLEM_MEMBERS_OF: [&str; 4] = ["type", "title", "status", "detail"];

/// API-402: every status is registered and specific.
pub(super) const STATUSES: Check = Check {
    verifies: &["API-402"],
    class: Class::Positive,
    statement: "every response is listed under a status IANA registers, never a range or default",
    found: |context| {
        let mut found = Vec::new();
        for (_, operation) in &context.operations {
            for named in &operation.responses {
                let specific = named
                    .name
                    .parse::<u16>()
                    .is_ok_and(|code| REGISTERED.contains(&code));
                if !specific {
                    found.push(violation(
                        "API-402",
                        &operation.at.join("responses").join(&named.name),
                        "a status IANA registers, the most specific that fits",
                        quoted(&named.name),
                        "list every status the operation sends, each by its code",
                    ));
                }
            }
        }
        found
    },
};

/// The success an operation of `method` on `path` answers with: its
/// statuses, the asynchronous `202` among them.
fn successes(method: Method, path: &str) -> &'static [u16] {
    let shape = shape(path);
    let custom = shape.as_ref().is_some_and(|shape| shape.verb.is_some());
    match method {
        Method::Get | Method::Head => &[200],
        Method::Post if custom => &[200, 202],
        Method::Post => &[201, 202],
        Method::Patch => &[200, 202],
        Method::Delete => &[204, 202],
        Method::Put => &[200, 201],
    }
}

/// API-403: the statuses for their conditions.
pub(super) const CONDITIONS: Check = Check {
    verifies: &["API-403"],
    class: Class::Positive,
    statement: "an operation answers its success by its method's status -- 200, 201 a create, 202 a \
                long-running one, 204 a delete -- and lists no status the standard gives no condition",
    found: |context| {
        let mut found = Vec::new();
        for (item, operation) in &context.operations {
            let listed = Context::statuses(operation);
            let succeeds = successes(operation.method, &item.path);
            if !succeeds
                .iter()
                .any(|code| listed.contains(&Status::Code(*code)))
            {
                let codes: Vec<String> = succeeds.iter().map(ToString::to_string).collect();
                found.push(violation(
                    "API-403",
                    &operation.at.join("responses"),
                    format!("its success, {}", codes.join(" or ")),
                    "none",
                    "answer the method's success with the status API-403 gives it",
                ));
            }
            for status in listed {
                if let Status::Code(code) = status
                    && !CONDITIONED.contains(&code)
                {
                    found.push(violation(
                        "API-403",
                        &operation.at.join("responses").join(code),
                        "a status API-403 gives a condition",
                        code.to_string(),
                        "send the status the standard gives the condition",
                    ));
                }
            }
        }
        found
    },
};

/// API-409: an operation refuses a parameter it does not define.
pub(super) const PARAMETERS: Check = Check {
    verifies: &["API-409"],
    class: Class::Positive,
    statement: "every operation lists 400, the answer to a query parameter it does not define",
    found: |context| {
        context
            .operations
            .iter()
            .filter(|(_, operation)| !Context::statuses(operation).contains(&Status::Code(400)))
            .map(|(_, operation)| {
                violation(
                    "API-409",
                    &operation.at.join("responses"),
                    "400, the refusal of a parameter the operation does not define",
                    "no 400",
                    "refuse an unknown parameter, naming it, and list the status",
                )
            })
            .collect()
    },
};

/// Every response of `context` whose status is `4xx` or `5xx`.
fn errors<'a>(context: &Context<'a>) -> Vec<&'a atomos_openapi::document::Response> {
    let mut errors: Vec<_> = context
        .operations
        .iter()
        .flat_map(|(_, operation)| operation.responses.iter())
        .filter(|named| named.name.starts_with('4') || named.name.starts_with('5'))
        .filter_map(|named| context.document.response(&named.item))
        .collect();
    errors.sort_by(|one, other| one.at.cmp(&other.at));
    errors.dedup_by(|one, other| one.at == other.at);
    errors
}

/// API-500: every error is a problem.
pub(super) const PROBLEMS: Check = Check {
    verifies: &["API-500"],
    class: Class::Positive,
    statement: "every 4xx and 5xx response's content is application/problem+json alone",
    found: |context| {
        errors(context)
            .into_iter()
            .filter(|response| {
                response.content.len() != 1
                    || response.content[0].name != "application/problem+json"
            })
            .map(|response| {
                let types: Vec<&str> = response
                    .content
                    .iter()
                    .map(|media| media.name.as_str())
                    .collect();
                violation(
                    "API-500",
                    &response.at.join("content"),
                    "application/problem+json alone",
                    format!("[{}]", types.join(", ")),
                    "answer every error with a problem detail of RFC 9457",
                )
            })
            .collect()
    },
};

/// The problem's schema of every error response, with its place.
fn problem_schemas<'a>(context: &Context<'a>) -> Vec<&'a atomos_openapi::document::Schema> {
    let mut schemas: Vec<_> = errors(context)
        .into_iter()
        .flat_map(|response| response.content.iter())
        .filter_map(|media| media.schema.as_ref())
        .map(|schema| context.document.resolved(schema))
        .collect();
    schemas.sort_by(|one, other| one.at.cmp(&other.at));
    schemas.dedup_by(|one, other| one.at == other.at);
    schemas
}

/// API-501: a problem's members.
pub(super) const PROBLEM_MEMBERS: Check = Check {
    verifies: &["API-501"],
    class: Class::Positive,
    statement: "a problem's schema requires type, an absolute URI, title, status and detail, and has \
                no instance",
    found: |context| {
        let mut found = Vec::new();
        for schema in problem_schemas(context) {
            for member in PROBLEM_MEMBERS_OF {
                if !schema.required.iter().any(|required| required == member) {
                    found.push(violation(
                        "API-501",
                        &schema.at.join("required"),
                        format!("the member {} required", quoted(member)),
                        "not required",
                        "carry RFC 9457's members in every problem",
                    ));
                }
            }
            let typed = schema
                .properties
                .iter()
                .find(|named| named.name == "type")
                .is_some_and(|named| named.item.format == Some(Format::Uri));
            if !typed {
                found.push(violation(
                    "API-501",
                    &schema.at.join("properties"),
                    "type, an absolute URI: format: uri",
                    "none",
                    "describe type as the absolute URI of the problem's page",
                ));
            }
            if let Some(instance) = schema
                .properties
                .iter()
                .find(|named| named.name == "instance")
            {
                found.push(violation(
                    "API-501",
                    &instance.item.at,
                    "no instance: the occurrence is found by trace",
                    quoted("instance"),
                    "leave instance out",
                ));
            }
        }
        found
    },
};

/// Every example of a problem: each error response's, and its schema's.
fn problem_examples<'a>(context: &Context<'a>) -> Vec<(Pointer, &'a Json)> {
    let document = context.document;
    let mut examples = Vec::new();
    for response in errors(context) {
        for media in &response.content {
            examples.extend(
                media
                    .example
                    .iter()
                    .map(|example| (media.at.join("example"), example)),
            );
            for named in &media.examples {
                if let Some(example) = document.example(&named.item)
                    && let Some(value) = &example.value
                {
                    examples.push((example.value_at.clone(), value));
                }
            }
        }
    }
    for schema in problem_schemas(context) {
        examples.extend(
            schema
                .examples
                .iter()
                .enumerate()
                .map(|(index, example)| (schema.at.join("examples").join(index), example)),
        );
    }
    examples.sort_by(|one, other| one.0.cmp(&other.0));
    examples.dedup_by(|one, other| one.0 == other.0);
    examples
}

/// A string member `name` of `example`.
fn text<'a>(example: &'a Json, name: &str) -> Option<&'a str> {
    match example.member(name) {
        Some(Json::String(text)) => Some(text),
        _ => None,
    }
}

/// Whether `code` is of the catalogue's grammar: lowercase words joined by
/// hyphens (decision 0042).
fn is_code(code: &str) -> bool {
    code.starts_with(|first: char| first.is_ascii_lowercase())
        && code.split('-').all(|word| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

/// API-502, API-506: a problem's code, and its type ending in it.
pub(super) const CODES: Check = Check {
    verifies: &["API-502", "API-506"],
    class: Class::Positive,
    statement: "every problem's example has a code of the catalogue's grammar, lowercase words joined \
                by hyphens, and a type whose last segment it is",
    found: |context| {
        let mut found = Vec::new();
        for (at, example) in problem_examples(context) {
            let code = text(example, "code");
            if !code.is_some_and(is_code) {
                found.push(violation(
                    "API-502",
                    &at.join("code"),
                    "a code of the catalogue of errors, lowercase words joined by hyphens",
                    code.map_or_else(|| "none".to_owned(), quoted),
                    "give the problem its code in the catalogue's grammar",
                ));
            }
            let last = text(example, "type").and_then(|kind| kind.rsplit('/').next());
            if code.is_some() && last != code {
                found.push(violation(
                    "API-506",
                    &at.join("type"),
                    "a type whose last segment is the problem's code",
                    last.map_or_else(|| "none".to_owned(), quoted),
                    "end the problem's type in its code, so that the two never disagree",
                ));
            }
        }
        found
    },
};

/// API-507: a problem's type is in atomos's namespace.
pub(super) const NAMESPACE: Check = Check {
    verifies: &["API-507"],
    class: Class::Positive,
    statement: "every problem's type in an example begins https://atomos.ts13.de/problems/, built from \
                atomos-namespace's domain",
    found: |context| {
        let base = format!("https://{}/problems/", atomos_namespace::DOMAIN);
        problem_examples(context)
            .into_iter()
            .filter(|(_, example)| {
                !text(example, "type").is_some_and(|kind| kind.starts_with(&base))
            })
            .map(|(at, example)| {
                violation(
                    "API-507",
                    &at.join("type"),
                    format!("a URI in atomos's one namespace, {base}<code>"),
                    text(example, "type").map_or_else(|| "none".to_owned(), quoted),
                    "build the problem's type from the namespace, atomos-namespace's DOMAIN",
                )
            })
            .collect()
    },
};

/// Whether `operation` of `path` changes a resource: a `PATCH`, a
/// `DELETE`, or a custom method on a resource.
fn changes(method: Method, path: &str) -> bool {
    match method {
        Method::Patch | Method::Delete | Method::Put => true,
        Method::Post => shape(path).is_some_and(|shape| shape.verb.is_some() && shape.item),
        Method::Get | Method::Head => false,
    }
}

/// The required header parameters `operation` of `item` takes.
fn required_headers<'a>(
    context: &Context<'a>,
    item: &'a atomos_openapi::document::PathItem,
    operation: &'a atomos_openapi::document::Operation,
) -> BTreeSet<&'a str> {
    context
        .document
        .parameters(item, operation)
        .into_iter()
        .filter(|parameter| parameter.location == Location::Header && parameter.required)
        .map(|parameter| parameter.name.as_str())
        .collect()
}

/// API-602: a change is conditional.
pub(super) const PRECONDITIONS: Check = Check {
    verifies: &["API-602"],
    class: Class::Positive,
    statement: "every PATCH, DELETE and custom method on a resource requires If-Match and lists 412 \
                and 428",
    found: |context| {
        let mut found: Vec<Violation> = Vec::new();
        for (item, operation) in &context.operations {
            if !changes(operation.method, &item.path) {
                continue;
            }
            let statuses = Context::statuses(operation);
            let conditional = required_headers(context, item, operation).contains("If-Match")
                && statuses.contains(&Status::Code(412))
                && statuses.contains(&Status::Code(428));
            if !conditional {
                found.push(violation(
                    "API-602",
                    &operation.at,
                    "If-Match required, and 412 and 428 listed",
                    format!("{} {}", operation.method, item.path),
                    "make the change conditional on the entity tag the client saw",
                ));
            }
        }
        found
    },
};

/// API-610: every `POST` carries an idempotency key.
pub(super) const IDEMPOTENCY: Check = Check {
    verifies: &["API-610"],
    class: Class::Positive,
    statement: "every POST requires the header Idempotency-Key",
    found: |context| {
        context
            .operations
            .iter()
            .filter(|(item, operation)| {
                operation.method == Method::Post
                    && !required_headers(context, item, operation).contains("Idempotency-Key")
            })
            .map(|(item, operation)| {
                violation(
                    "API-610",
                    &operation.at.join("parameters"),
                    "the header Idempotency-Key, required",
                    format!("POST {} without it", item.path),
                    "require Idempotency-Key, a UUID the client makes for the request",
                )
            })
            .collect()
    },
};

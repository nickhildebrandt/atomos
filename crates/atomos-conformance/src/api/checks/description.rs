// SPDX-License-Identifier: Apache-2.0

//! The description (the standard's API-0xx): its departures, its
//! information, its operations' identifiers and descriptions, its examples,
//! its closed requests, its value types and formats, its compositions and
//! its means of authentication.

use std::collections::BTreeSet;

use atomos_openapi::document::{
    Additional, Document, Example, Format, Header, MediaType, Method, Parameter, Referable,
    Reference, RequestBody, Response, Schema, SecurityKind,
};
use atomos_openapi::json::Pointer;

use super::{is_snake, quoted, violation};
use crate::Class;
use crate::api::context::{DISCOVERY, is_open, is_uuid, shape};
use crate::api::{Check, Context, Violation, instances};

/// The audiences of Zalando's #219 the standard takes (API-013).
const AUDIENCES: [&str; 2] = ["external-partner", "component-internal"];

/// The names of an instant or a day (the standard's API-208).
pub(super) const INSTANTS: [&str; 6] = [
    "created", "updated", "deleted", "expires", "started", "finished",
];

/// Every departure of the document: its paths', operations' and schemas'.
fn departures<'a>(context: &Context<'a>) -> Vec<&'a atomos_openapi::document::Departure> {
    let document = context.document;
    let mut found: Vec<_> = document
        .paths
        .iter()
        .flat_map(|item| item.departures.iter())
        .collect();
    found.extend(
        document
            .operations()
            .flat_map(|(_, operation)| operation.departures.iter()),
    );
    found.extend(
        document
            .components
            .schemas
            .iter()
            .flat_map(|named| named.item.every())
            .flat_map(|schema| schema.departures.iter()),
    );
    found
}

/// The reference `item` is, where it names nothing the document holds.
fn dangling<'a, T>(item: &'a Referable<T>, resolved: Option<&T>) -> Option<&'a Reference> {
    match item {
        Referable::Reference(reference) if resolved.is_none() => Some(reference),
        _ => None,
    }
}

/// Every reference of `document` to an object of a kind other than a
/// schema that names nothing the document holds, and every schema it
/// holds, each once.
fn references(document: &Document) -> (Vec<&Reference>, Vec<&Schema>) {
    let components = &document.components;
    let mut lost: Vec<&Reference> = Vec::new();
    let mut parameters: Vec<&Referable<Parameter>> = components
        .parameters
        .iter()
        .map(|named| &named.item)
        .collect();
    let mut bodies: Vec<&Referable<RequestBody>> = components
        .request_bodies
        .iter()
        .map(|named| &named.item)
        .collect();
    let mut responses: Vec<&Referable<Response>> = components
        .responses
        .iter()
        .map(|named| &named.item)
        .collect();
    let mut headers: Vec<&Referable<Header>> =
        components.headers.iter().map(|named| &named.item).collect();
    let mut examples: Vec<&Referable<Example>> = components
        .examples
        .iter()
        .map(|named| &named.item)
        .collect();
    for item in &document.paths {
        parameters.extend(item.parameters.iter());
        for operation in &item.operations {
            parameters.extend(operation.parameters.iter());
            bodies.extend(operation.request_body.iter());
            responses.extend(operation.responses.iter().map(|named| &named.item));
        }
    }
    let mut schemas: Vec<&Schema> = components
        .schemas
        .iter()
        .flat_map(|named| named.item.every())
        .collect();
    let mut media: Vec<&MediaType> = Vec::new();
    for parameter in parameters {
        lost.extend(dangling(parameter, document.parameter(parameter)));
        if let Some(parameter) = document.parameter(parameter) {
            schemas.extend(parameter.schema.iter().flat_map(Schema::every));
            media.extend(parameter.content.iter());
            examples.extend(parameter.examples.iter().map(|named| &named.item));
        }
    }
    for body in bodies {
        lost.extend(dangling(body, document.request_body(body)));
        media.extend(
            document
                .request_body(body)
                .into_iter()
                .flat_map(|body| body.content.iter()),
        );
    }
    for response in responses {
        lost.extend(dangling(response, document.response(response)));
        if let Some(response) = document.response(response) {
            headers.extend(response.headers.iter().map(|named| &named.item));
            media.extend(response.content.iter());
        }
    }
    for header in headers {
        lost.extend(dangling(header, document.header(header)));
        schemas.extend(
            document
                .header(header)
                .and_then(|header| header.schema.as_ref())
                .into_iter()
                .flat_map(Schema::every),
        );
    }
    for type_of in media {
        schemas.extend(
            type_of
                .schema
                .iter()
                .chain(type_of.item_schema.iter())
                .flat_map(Schema::every),
        );
        examples.extend(type_of.examples.iter().map(|named| &named.item));
    }
    for example in examples {
        lost.extend(dangling(example, document.example(example)));
    }
    lost.sort_by(|one, other| one.at.cmp(&other.at));
    lost.dedup_by(|one, other| one.at == other.at);
    schemas.sort_by(|one, other| one.at.cmp(&other.at));
    schemas.dedup_by(|one, other| one.at == other.at);
    (lost, schemas)
}

/// API-010: every reference names what the document holds.
pub(super) const RESOLVED: Check = Check {
    verifies: &["API-010"],
    class: Class::Positive,
    statement: "every $ref names a component the document holds, of the kind it stands in place of",
    found: |context| {
        let document = context.document;
        let (lost, schemas) = references(document);
        let mut found: Vec<Violation> = lost
            .into_iter()
            .map(|reference| (reference.at.join("$ref"), reference.target.as_str()))
            .chain(schemas.into_iter().filter_map(|schema| {
                let target = schema.reference.as_deref()?;
                document.schema(target).is_none().then(|| (schema.at.join("$ref"), target))
            }))
            .map(|(at, target)| {
                violation(
                    "API-010",
                    &at,
                    "a $ref to a component of its kind the document holds as an object",
                    quoted(target),
                    "refer to the component itself, not to a reference, or write the object in place",
                )
            })
            .collect();
        found.sort();
        found.dedup();
        found
    },
};

/// API-012: a departure names a rule and its reason.
pub(super) const DEPARTURES: Check = Check {
    verifies: &["API-012"],
    class: Class::Positive,
    statement: "every x-atomos-departure names a rule of the standard, API- and its number, and the \
                reason",
    found: |context| {
        departures(context)
            .into_iter()
            .filter(|departure| {
                let digits = departure.rule.strip_prefix("API-").unwrap_or_default();
                digits.is_empty()
                    || !digits.bytes().all(|byte| byte.is_ascii_digit())
                    || departure.reason.trim().is_empty()
            })
            .map(|departure| {
                violation(
                    "API-012",
                    &departure.at,
                    "a departure naming its rule, API- and its number, and a reason",
                    format!(
                        "the rule {} and the reason {}",
                        quoted(&departure.rule),
                        quoted(&departure.reason)
                    ),
                    "name the SHOULD departed from and say why",
                )
            })
            .collect()
    },
};

/// Whether `text` is Semantic Versioning's `MAJOR.MINOR.PATCH`, with no
/// pre-release or build suffix and no leading zero.
fn is_version(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && (part.len() == 1 || !part.starts_with('0'))
        })
}

/// API-013: the version, the information and the contact.
pub(super) const INFO: Check = Check {
    verifies: &["API-013"],
    class: Class::Positive,
    statement: "info.version is MAJOR.MINOR.PATCH; title, description and license are given; contact \
                is the project's website and its one address; x-api-id is a UUID and x-audience one \
                of Zalando's two the standard takes",
    found: |context| {
        let info = &context.document.info;
        let website = format!("https://{}", atomos_namespace::DOMAIN);
        let mut found = Vec::new();
        let mut expect = |at: Pointer, holds: bool, expected: String, was: String| {
            if !holds {
                found.push(violation(
                    "API-013",
                    &at,
                    expected,
                    was,
                    "write the document's information as the standard's API-013 lists it",
                ));
            }
        };
        let said =
            |value: Option<&String>| value.map_or_else(|| "none".to_owned(), |value| quoted(value));
        expect(
            info.at.join("version"),
            is_version(&info.version),
            "the API's version, MAJOR.MINOR.PATCH".to_owned(),
            quoted(&info.version),
        );
        expect(
            info.at.join("description"),
            info.description.is_some(),
            "the API's description".to_owned(),
            "none".to_owned(),
        );
        expect(
            info.at.join("license"),
            info.license.is_some(),
            "the API's licence".to_owned(),
            "none".to_owned(),
        );
        let contact = info.contact.as_ref();
        expect(
            info.at.join("contact").join("name"),
            contact.is_some_and(|contact| contact.name.is_some()),
            "the project's name".to_owned(),
            said(contact.and_then(|contact| contact.name.as_ref())),
        );
        expect(
            info.at.join("contact").join("url"),
            contact.and_then(|contact| contact.url.as_deref()) == Some(website.as_str()),
            format!("the project's website, {website}"),
            said(contact.and_then(|contact| contact.url.as_ref())),
        );
        expect(
            info.at.join("contact").join("email"),
            contact.and_then(|contact| contact.email.as_deref()) == Some(atomos_namespace::ADDRESS),
            format!("the project's one address, {}", atomos_namespace::ADDRESS),
            said(contact.and_then(|contact| contact.email.as_ref())),
        );
        expect(
            info.at.join("x-api-id"),
            info.api_id.as_deref().is_some_and(is_uuid),
            "a UUID given once, in its lowercase canonical form".to_owned(),
            said(info.api_id.as_ref()),
        );
        expect(
            info.at.join("x-audience"),
            info.audience
                .as_deref()
                .is_some_and(|audience| AUDIENCES.contains(&audience)),
            format!("one of {}", AUDIENCES.join(", ")),
            said(info.audience.as_ref()),
        );
        found
    },
};

/// The prefix an `operationId` of `method` on `path` begins with: its
/// standard method's verb, or its custom method's.
fn verb_of(method: Method, path: &str) -> Option<String> {
    if DISCOVERY.contains(&path) || path == "/" {
        return Some("get_".to_owned());
    }
    let shape = shape(path)?;
    if let Some(verb) = shape.verb {
        return Some(format!("{verb}_"));
    }
    match (method, shape.item) {
        (Method::Get, true) => Some("get_".to_owned()),
        (Method::Get, false) => Some("list_".to_owned()),
        (Method::Post, false) => Some("create_".to_owned()),
        (Method::Patch, _) => Some("update_".to_owned()),
        (Method::Delete, _) => Some("delete_".to_owned()),
        _ => None,
    }
}

/// API-014: every operation's identifier names its method and resource.
pub(super) const OPERATION_IDS: Check = Check {
    verifies: &["API-014"],
    class: Class::Positive,
    statement: "every operation has an operationId in snake_case, once in the document, beginning \
                with its method's verb -- list_, get_, create_, update_, delete_ or the custom method's",
    found: |context| {
        let mut seen = BTreeSet::new();
        let mut found = Vec::new();
        for (item, operation) in &context.operations {
            let at = operation.at.join("operationId");
            let Some(identifier) = operation.operation_id.as_deref() else {
                found.push(violation(
                    "API-014",
                    &at,
                    "an operationId naming the method and the resource",
                    "none",
                    "give the operation its identifier, the CLI verb's source",
                ));
                continue;
            };
            let prefix = verb_of(operation.method, &item.path);
            let named = is_snake(identifier)
                && prefix.as_deref().is_none_or(|prefix| {
                    identifier
                        .strip_prefix(prefix)
                        .is_some_and(|rest| !rest.is_empty())
                });
            if !named || !seen.insert(identifier) {
                found.push(violation(
                    "API-014",
                    &at,
                    format!(
                        "an identifier once in the document, in snake_case, {}",
                        prefix.map_or_else(
                            || "naming its method".to_owned(),
                            |prefix| format!("beginning {prefix}")
                        )
                    ),
                    quoted(identifier),
                    "name the operation as its method and its resource",
                ));
            }
        }
        found
    },
};

/// Whether `text` is a sentence: it begins with a capital letter or with
/// Zalando's marker of an extensible enumeration, and ends with a full
/// stop.
fn is_sentence(text: &str) -> bool {
    let text = text.trim();
    (text.starts_with(|first: char| first.is_ascii_uppercase())
        || text.starts_with("[Extensible enum] "))
        && text.ends_with('.')
}

/// API-015: every schema, parameter, response and operation is described.
pub(super) const DESCRIPTIONS: Check = Check {
    verifies: &["API-015"],
    class: Class::Positive,
    statement: "every operation, parameter, response, component schema and member has a description, \
                a sentence: a capital first and a full stop last",
    found: |context| {
        let document = context.document;
        let mut described: Vec<(Pointer, Option<&str>)> = Vec::new();
        for (item, operation) in &context.operations {
            described.push((operation.at.clone(), operation.description.as_deref()));
            for parameter in document.parameters(item, operation) {
                described.push((parameter.at.clone(), parameter.description.as_deref()));
            }
            for named in &operation.responses {
                if let Some(response) = document.response(&named.item) {
                    described.push((response.at.clone(), Some(response.description.as_str())));
                }
            }
        }
        for (_, schema) in context.own() {
            described.push((schema.at.clone(), schema.description.as_deref()));
            for member in schema
                .every()
                .iter()
                .flat_map(|schema| schema.properties.iter())
            {
                described.push((member.item.at.clone(), member.item.description.as_deref()));
            }
        }
        described.sort();
        described.dedup();
        described
            .into_iter()
            .filter(|(_, description)| !description.is_some_and(is_sentence))
            .map(|(at, description)| {
                violation(
                    "API-015",
                    &at.join("description"),
                    "a description, a sentence for a human reader",
                    description.map_or_else(|| "none".to_owned(), quoted),
                    "describe it in a sentence of the project's British English",
                )
            })
            .collect()
    },
};

/// API-016: every example is valid, and every body's schema has one.
pub(super) const EXAMPLES: Check = Check {
    verifies: &["API-016"],
    class: Class::Positive,
    statement: "every example of a schema, a media type and a parameter is valid against its schema, \
                and every component a request or a response is has an example",
    found: instances::examples,
};

/// Whether `schema` is closed: `additionalProperties: false` or
/// `unevaluatedProperties: false`.
fn is_closed(schema: &Schema) -> bool {
    schema.additional_properties == Some(Additional::Allowed(false))
        || schema.unevaluated_properties == Some(false)
}

/// Whether `schema` is an object with named members, not a map.
fn is_object(schema: &Schema) -> bool {
    schema.reference.is_none()
        && (schema
            .types
            .contains(&atomos_openapi::document::Type::Object)
            || !schema.properties.is_empty())
        && !matches!(schema.additional_properties, Some(Additional::Schema(_)))
}

/// API-018: a request's schema is closed, a response's open.
pub(super) const CLOSED_REQUESTS: Check = Check {
    verifies: &["API-018"],
    class: Class::Positive,
    statement: "every object of a request's schema is closed, at every depth and through every \
                reference, and no object of a successful response's schema is, at any depth, but a \
                component a request reaches, which is the request's",
    found: |context| {
        let mut found: Vec<Violation> = context
            .request_schemas()
            .into_iter()
            .filter(|schema| is_object(schema) && !is_closed(schema))
            .map(|schema| {
                violation(
                    "API-018",
                    &schema.at,
                    "a closed object: additionalProperties: false",
                    "an open object",
                    "close the request's schema, so that a request names nothing the API does not know",
                )
            })
            .collect();
        found.extend(
            context
                .response_schemas()
                .into_iter()
                .filter(|schema| is_closed(schema))
                .map(|schema| {
                    violation(
                        "API-018",
                        &schema.at,
                        "an open object, with neither additionalProperties nor unevaluatedProperties false",
                        "a closed object",
                        "open the response's schema, so that a client reads a response that says more",
                    )
                }),
        );
        found
    },
};

/// API-019: a value type's pattern stands in its one component.
pub(super) const VALUE_TYPES: Check = Check {
    verifies: &["API-019"],
    class: Class::Positive,
    statement: "a pattern stands only in a component of its own, the value type's, which every use \
                refers to by $ref",
    found: |context| {
        let mut inline: Vec<&Schema> = context
            .own()
            .flat_map(|(_, schema)| schema.every().into_iter().skip(1))
            .collect();
        for (item, operation) in &context.operations {
            inline.extend(
                context
                    .document
                    .parameters(item, operation)
                    .into_iter()
                    .filter_map(|parameter| parameter.value_schema())
                    .flat_map(Schema::every),
            );
        }
        inline
            .into_iter()
            .filter(|schema| schema.pattern.is_some())
            .map(|schema| {
                violation(
                    "API-019",
                    &schema.at.join("pattern"),
                    "a $ref to the value type's one component",
                    "a pattern written in place",
                    "refer to the value type's component, generated from the Rust type that reads it",
                )
            })
            .collect()
    },
};

/// API-021: a value of a format's form carries the format.
pub(super) const FORMATS: Check = Check {
    verifies: &["API-021"],
    class: Class::Positive,
    statement: "a member named uuid carries format: uuid, and an instant's or a day's -- created, \
                updated, deleted, expires, started, finished -- format: date-time or date",
    found: |context| {
        context
            .members()
            .into_iter()
            .filter(|(_, schema)| schema.reference.is_none())
            .filter_map(|(name, schema)| {
                let (holds, expected) = if name == "uuid" {
                    (schema.format == Some(Format::Uuid), "format: uuid")
                } else if INSTANTS.contains(&name) {
                    (
                        matches!(schema.format, Some(Format::DateTime | Format::Date)),
                        "format: date-time, or date for a day",
                    )
                } else {
                    return None;
                };
                (!holds).then(|| {
                    violation(
                        "API-021",
                        &schema.at,
                        expected,
                        schema.format.map_or_else(
                            || "no format".to_owned(),
                            |format| format!("format: {}", format.word()),
                        ),
                        "give the value the format whose form it is",
                    )
                })
            })
            .collect()
    },
};

/// API-022: `oneOf` says only which one of a set of members is present.
pub(super) const ONE_OF: Check = Check {
    verifies: &["API-022"],
    class: Class::Positive,
    statement: "every branch of a oneOf differs in required alone",
    found: |context| {
        context
            .document
            .components
            .schemas
            .iter()
            .flat_map(|named| named.item.every())
            .flat_map(|schema| schema.one_of.iter())
            .filter(|branch| {
                **branch
                    != Schema {
                        at: branch.at.clone(),
                        required: branch.required.clone(),
                        description: branch.description.clone(),
                        ..Schema::default()
                    }
            })
            .map(|branch| {
                violation(
                    "API-022",
                    &branch.at,
                    "a branch that says only which members are required",
                    "a branch with keywords of its own",
                    "make each kind a member of its own, and let oneOf say which one is present",
                )
            })
            .collect()
    },
};

/// API-023: the means of authentication declared and required.
pub(super) const SECURITY_SCHEMES: Check = Check {
    verifies: &["API-023"],
    class: Class::Positive,
    statement: "the document declares a client certificate's scheme, requires it by a top-level \
                security, every requirement names a declared scheme, and SCIM's client-credentials \
                scheme is required by a dialect's operations alone",
    found: |context| {
        let document = context.document;
        let schemes = &document.components.security_schemes;
        let mut found = Vec::new();
        if !schemes
            .iter()
            .any(|named| named.item.kind == SecurityKind::MutualTls)
        {
            found.push(violation(
                "API-023",
                &Pointer::root().join("components").join("securitySchemes"),
                "a scheme of type mutualTLS, the client certificate",
                "none",
                "declare the client certificate's scheme",
            ));
        }
        if document.security.as_ref().is_none_or(Vec::is_empty) {
            found.push(violation(
                "API-023",
                &Pointer::root().join("security"),
                "a top-level security requiring a declared scheme",
                "none",
                "require the means of authentication for every operation",
            ));
        }
        let requirements = document.security.iter().flatten().chain(
            document
                .operations()
                .flat_map(|(_, operation)| operation.security.iter().flatten()),
        );
        found.extend(
            document
                .operations()
                .filter(|(item, operation)| {
                    is_open(&item.path, operation.method)
                        && operation
                            .security
                            .as_ref()
                            .is_none_or(|security| !security.is_empty())
                })
                .map(|(item, operation)| {
                    violation(
                        "API-023",
                        &operation.at.join("security"),
                        "security: [], said where an operation is open without a credential",
                        format!("{} {} without it", operation.method, item.path),
                        "say that the operation is open with security: []",
                    )
                }),
        );
        for requirement in requirements {
            for (scheme, _) in &requirement.schemes {
                if !schemes.iter().any(|named| named.name == *scheme) {
                    found.push(violation(
                        "API-023",
                        &requirement.at.join(scheme),
                        "a scheme components.securitySchemes declares",
                        quoted(scheme),
                        "declare the scheme, or require a declared one",
                    ));
                }
            }
        }
        found.extend(client_credentials_outside_a_dialect(context));
        found
    },
};

/// Every requirement of SCIM's access token outside a dialect's own
/// operations (API-023, API-1304): the top-level one, which binds every
/// operation that says none, and a native operation's.
fn client_credentials_outside_a_dialect(context: &Context<'_>) -> Vec<Violation> {
    let document = context.document;
    let granted: Vec<&str> = document
        .components
        .security_schemes
        .iter()
        .filter(|named| matches!(named.item.kind, SecurityKind::ClientCredentials(_)))
        .map(|named| named.name.as_str())
        .collect();
    let native = context
        .operations
        .iter()
        .flat_map(|(_, operation)| operation.security.iter().flatten());
    document
        .security
        .iter()
        .flatten()
        .chain(native)
        .flat_map(|requirement| {
            requirement
                .schemes
                .iter()
                .filter(|(scheme, _)| granted.contains(&scheme.as_str()))
                .map(|(scheme, _)| {
                    violation(
                        "API-023",
                        &requirement.at.join(scheme),
                        "SCIM's access token required by a dialect's own operations alone",
                        quoted(scheme),
                        "require the client-credentials scheme in the security of the dialect's operations, and nowhere else",
                    )
                })
        })
        .collect()
}

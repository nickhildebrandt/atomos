// SPDX-License-Identifier: Apache-2.0

//! Behaviour under load, versioning, security and the dialects (the
//! standard's API-9xx to API-13xx): bounded requests, no version in a
//! request, open enumerations, deprecation, authentication and rights,
//! secrets and personal data, and the dialects' place.

use std::collections::BTreeSet;

use atomos_openapi::document::{DIALECT_PATH, Location, Method, Schema, Status, Type};
use atomos_openapi::json::Pointer;

use super::{is_free_string, quoted, violation};
use crate::Class;
use crate::api::context::{
    DIALECT, EXTENSIBLE_MARKER, component, is_open, reachable, shape, within,
};
use crate::api::{Check, Context, Violation};

/// The words of a member that holds a secret (API-1108).
const SECRET_WORDS: [&str; 10] = [
    "password",
    "passwords",
    "passphrase",
    "passphrases",
    "secret",
    "secrets",
    "credential",
    "credentials",
    "token",
    "tokens",
];

/// The names with the word token that name no secret: a page's token is
/// opaque and bound to its caller (the standard's API-703).
const PAGE_TOKENS: [&str; 2] = ["page_token", "next_page_token"];

/// API-904: every request is bounded.
pub(super) const BOUNDS: Check = Check {
    verifies: &["API-904"],
    class: Class::Positive,
    statement: "every free string of a request's body, query and headers has a maxLength, and every \
                array of a request's body a maxItems",
    found: |context| {
        let mut found: Vec<Violation> = context
            .every_request_schema()
            .into_iter()
            .filter(|schema| {
                (is_free_string(schema) && schema.max_length.is_none())
                    || (schema.types.contains(&Type::Array) && schema.max_items.is_none())
            })
            .map(|schema| {
                violation(
                    "API-904",
                    &schema.at,
                    "a bound: maxLength for a string, maxItems for an array",
                    "none",
                    "bound the value, and refuse a request over it before it is read further",
                )
            })
            .collect();
        for (item, operation) in &context.every {
            for parameter in context.document.parameters(item, operation) {
                if parameter.location == Location::Path {
                    continue;
                }
                if let Some(schema) = parameter.value_schema()
                    && is_free_string(schema)
                    && schema.max_length.is_none()
                {
                    found.push(violation(
                        "API-904",
                        &schema.at,
                        "maxLength, the parameter's bound",
                        quoted(&parameter.name),
                        "bound the parameter",
                    ));
                }
            }
        }
        found.sort();
        found.dedup();
        found
    },
};

/// API-1006: a response's enumeration is open.
pub(super) const EXTENSIBLE: Check = Check {
    verifies: &["API-1006"],
    class: Class::Positive,
    statement: "no schema a successful response is or reaches by reference holds a closed enum, but \
                a component a request reaches, which is the request's: an enumeration there is a \
                string whose examples list its values and whose description begins [Extensible enum]",
    found: |context| {
        context
            .response_schemas()
            .into_iter()
            .filter(|schema| schema.enumeration.is_some())
            .map(|schema| {
                violation(
                    "API-1006",
                    &schema.at.join("enum"),
                    format!("an open enumeration: examples, and a description beginning {EXTENSIBLE_MARKER}"),
                    "a closed enum",
                    "open the enumeration, so that a client generated from it takes a value added later",
                )
            })
            .collect()
    },
};

/// The headers every successful response of `operation` lists, each
/// response's own.
fn success_headers<'a>(
    context: &Context<'a>,
    operation: &'a atomos_openapi::document::Operation,
) -> Vec<(Pointer, Vec<&'a str>)> {
    context
        .document
        .answers(operation)
        .filter(|(status, _)| matches!(status, Status::Code(200..=299)))
        .map(|(_, response)| {
            (
                response.at.clone(),
                response
                    .headers
                    .iter()
                    .map(|named| named.name.as_str())
                    .collect(),
            )
        })
        .collect()
}

/// API-1010: a deprecated operation says so on every answer.
pub(super) const DEPRECATION: Check = Check {
    verifies: &["API-1010"],
    class: Class::Positive,
    statement: "every successful response of a deprecated operation lists the header Deprecation",
    found: |context| {
        context
            .operations
            .iter()
            .filter(|(_, operation)| operation.deprecated)
            .flat_map(|(_, operation)| success_headers(context, operation))
            .filter(|(_, headers)| !headers.contains(&"Deprecation"))
            .map(|(at, _)| {
                violation(
                    "API-1010",
                    &at.join("headers"),
                    "the header Deprecation, the instant of deprecation",
                    "none",
                    "answer a deprecated part with Deprecation on every response",
                )
            })
            .collect()
    },
};

/// API-1011: a sunset follows a deprecation.
pub(super) const SUNSET: Check = Check {
    verifies: &["API-1011"],
    class: Class::Positive,
    statement: "a response that lists Sunset lists Deprecation too, of a deprecated operation",
    found: |context| {
        context
            .operations
            .iter()
            .flat_map(|(_, operation)| {
                success_headers(context, operation)
                    .into_iter()
                    .map(move |(at, headers)| (operation.deprecated, at, headers))
            })
            .filter(|(deprecated, _, headers)| {
                headers.contains(&"Sunset") && (!deprecated || !headers.contains(&"Deprecation"))
            })
            .map(|(_, at, _)| {
                violation(
                    "API-1011",
                    &at.join("headers"),
                    "Sunset only beside Deprecation, of a deprecated operation",
                    "Sunset alone",
                    "deprecate the part before its day of removal is fixed",
                )
            })
            .collect()
    },
};

/// API-1101: every request authenticated.
pub(super) const AUTHENTICATED: Check = Check {
    verifies: &["API-1101"],
    // The absence is the security property itself: no operation a
    // stranger reaches without a credential, but the three that describe
    // the API and hold nothing of anyone's (decision 0279, class S).
    class: Class::Security,
    statement: "every operation requires a credential but GET /, GET /openapi.json and the API \
                catalogue's GET, which alone say security: []",
    found: |context| {
        let document = context.document;
        context
            .every
            .iter()
            .filter(|(item, operation)| {
                let open = operation.security.as_ref().map_or_else(
                    || document.security.as_ref().is_none_or(Vec::is_empty),
                    |security| {
                        security.is_empty()
                            || security
                                .iter()
                                .any(|requirement| requirement.schemes.is_empty())
                    },
                );
                open && !is_open(&item.path, operation.method)
            })
            .map(|(item, operation)| {
                violation(
                    "API-1101",
                    &operation.at.join("security"),
                    "a credential required",
                    format!("{} {} open", operation.method, item.path),
                    "require a credential: there is no anonymous access to a resource",
                )
            })
            .collect()
    },
};

/// API-1105: every operation states its right.
pub(super) const RIGHTS: Check = Check {
    verifies: &["API-1105"],
    class: Class::Positive,
    statement: "every operation that requires a credential states its own security, each requirement \
                naming the right it needs as a scope",
    found: |context| {
        context
            .every
            .iter()
            .filter(|(item, operation)| !is_open(&item.path, operation.method))
            .filter(|(_, operation)| {
                !operation.security.as_ref().is_some_and(|security| {
                    !security.is_empty()
                        && security.iter().all(|requirement| {
                            requirement
                                .schemes
                                .iter()
                                .all(|(_, scopes)| !scopes.is_empty())
                        })
                })
            })
            .map(|(item, operation)| {
                violation(
                    "API-1105",
                    &operation.at.join("security"),
                    "the right the method requires, a scope of its security",
                    format!("{} {} without its right", operation.method, item.path),
                    "state the right of the configuration's role that the method requires",
                )
            })
            .collect()
    },
};

/// Whether `name` names a secret.
fn is_secret(name: &str) -> bool {
    !PAGE_TOKENS.contains(&name)
        && name
            .split(['_', '-'])
            .any(|word| SECRET_WORDS.contains(&word.to_ascii_lowercase().as_str()))
}

/// The components a custom method answers with, each the answer's own:
/// where a secret is handed over (the standard's API-1108, API-1113), and
/// so not write-only. A component such an answer only reaches is no
/// answer's own, and its secrets are held as every other's.
fn handed<'a>(context: &Context<'a>) -> BTreeSet<&'a str> {
    context
        .contents()
        .into_iter()
        .filter(|(item, _, status, _)| {
            *status == Status::Code(200)
                && shape(&item.path).is_some_and(|shape| shape.verb.is_some())
        })
        .filter_map(|(_, _, _, media)| media.schema.as_ref().and_then(component))
        .collect()
}

/// Whether `schema`, or the component it refers to, holds personal data.
fn is_personal(context: &Context<'_>, schema: &Schema) -> bool {
    schema.personal_data || context.document.resolved(schema).personal_data
}

/// The query parameter of a SCIM filter (RFC 7644 §3.4.2.2).
const SCIM_FILTER: &str = "filter";

/// API-1107: no secret and no personal data in a query or a path.
pub(super) const QUERIES: Check = Check {
    verifies: &["API-1107"],
    // The absence is the security property itself: a secret or a person's
    // data in a URL is kept by every log and proxy on its way, where no
    // erasure reaches it (decision 0279, class S; CONTRIBUTING §12).
    class: Class::Security,
    statement: "no query parameter holds a secret or personal data -- SCIM's filter excepted, which \
                may hold personal data (Q-419) --, and no path parameter personal data but a \
                resource's own name",
    found: |context| {
        let mut found: Vec<Violation> = Vec::new();
        for (item, operation) in &context.every {
            for parameter in context.document.parameters(item, operation) {
                let personal = parameter
                    .value_schema()
                    .is_some_and(|schema| is_personal(context, schema));
                let secret = is_secret(&parameter.name)
                    || parameter.value_schema().is_some_and(|schema| {
                        schema.write_only || context.document.resolved(schema).write_only
                    });
                // SCIM's filter, which an identity provider sends in the
                // query string, is the owner's exception (Q-419, API-1305):
                // personal data there, never a secret.
                let filter = item.path.starts_with(DIALECT_PATH)
                    && operation.method == Method::Get
                    && parameter.name == SCIM_FILTER;
                let refused = match parameter.location {
                    Location::Query | Location::QueryString => (personal && !filter) || secret,
                    Location::Path => secret || (personal && parameter.name != "name"),
                    Location::Header | Location::Cookie => false,
                };
                if refused {
                    found.push(violation(
                        "API-1107",
                        &parameter.at,
                        "no secret and no personal data where logs and proxies keep them",
                        format!(
                            "{} in the {}",
                            quoted(&parameter.name),
                            parameter.location.word()
                        ),
                        "carry the value in the body, which no log line records",
                    ));
                }
            }
        }
        found.sort();
        found.dedup();
        found
    },
};

/// API-1108: a secret is write-only.
pub(super) const SECRETS: Check = Check {
    verifies: &["API-1108"],
    // The absence is the security property itself: a secret no
    // representation repeats is one no read, cache or log of a response
    // discloses (decision 0279, class S).
    class: Class::Security,
    statement: "every member named for a secret -- password, passphrase, secret, credential, token, \
                but a page's token -- is writeOnly, a dialect's too, but in the component that is \
                a custom method's answer, which hands it over",
    found: |context| {
        let handed = handed(context);
        let mut found: Vec<Violation> = context
            .every_member()
            .into_iter()
            .filter(|(name, schema)| {
                is_secret(name) && !schema.write_only && !within(&schema.at, &handed)
            })
            .map(|(name, schema)| {
                violation(
                    "API-1108",
                    &schema.at,
                    "writeOnly: true, a secret no representation repeats",
                    quoted(name),
                    "mark the secret writeOnly",
                )
            })
            .collect();
        found.sort();
        found.dedup();
        found
    },
};

/// API-1113: a secret is answered only by the method that hands it over.
pub(super) const HANDED_OVER: Check = Check {
    verifies: &["API-1113"],
    // The absence is the security property itself: a secret leaves the
    // server only by the custom method that hands it over and is written
    // to the ledger as a read, never by a read of the resource that holds
    // it (decision 0279, class S).
    class: Class::Security,
    statement: "a successful response of a standard method, the event stream's among them, carries \
                no secret that is not writeOnly, at any depth and through any reference: only a \
                custom method hands one over",
    found: |context| {
        let mut found = Vec::new();
        for (item, operation, status, media) in context.contents() {
            let custom = shape(&item.path).is_some_and(|shape| shape.verb.is_some());
            if custom || !matches!(status, Status::Code(200..=299)) {
                continue;
            }
            found.extend(
                media
                    .schema
                    .iter()
                    .chain(media.item_schema.iter())
                    .flat_map(|schema| reachable(context.document, schema))
                    .flat_map(|schema| schema.properties.iter())
                    .filter(|named| is_secret(&named.name) && !named.item.write_only)
                    .map(|named| {
                        violation(
                            "API-1113",
                            &named.item.at,
                            "a secret only in the answer of the custom method that hands it over",
                            format!("{} in {} {}", quoted(&named.name), operation.method, item.path),
                            "hand a secret over by a custom method of its own, written to the ledger as a read",
                        )
                    }),
            );
        }
        found.sort();
        found.dedup();
        found
    },
};

/// API-1115: personal data stays out of events.
pub(super) const PERSONAL_DATA: Check = Check {
    verifies: &["API-1115"],
    // The absence is the security property itself: every follower of the
    // stream receives each event, whatever its right to the record, so a
    // person's data there would reach whoever follows (decision 0279,
    // class S).
    class: Class::Security,
    statement: "the data of a CloudEvent an event stream's itemSchema reaches -- or all the stream \
                reaches, where it reaches no CloudEvent's data -- holds no member marked \
                x-atomos-personal-data but its resource's name, at any depth, through any reference \
                or branch",
    found: |context| {
        let document = context.document;
        let mut found = Vec::new();
        for (_, _, _, media) in context.contents() {
            let Some(item) = &media.item_schema else {
                continue;
            };
            let events: Vec<&Schema> = reachable(document, item)
                .into_iter()
                .filter(|schema| {
                    schema
                        .properties
                        .iter()
                        .any(|named| named.name == "specversion")
                })
                .collect();
            // Where the stream reaches no CloudEvent's data, all it reaches
            // is held as data: the check fails closed.
            let data: Vec<&Schema> = events
                .iter()
                .filter_map(|event| event.properties.iter().find(|named| named.name == "data"))
                .map(|named| &named.item)
                .collect();
            let held = if data.is_empty() { vec![item] } else { data };
            for data in held {
                found.extend(
                    reachable(document, data)
                        .into_iter()
                        .flat_map(|schema| schema.properties.iter())
                        .filter(|named| named.name != "name" && is_personal(context, &named.item))
                        .map(|named| {
                            violation(
                                "API-1115",
                                &named.item.at,
                                "no personal data in an event's data but the resource's name",
                                quoted(&named.name),
                                "carry the name and the entity tag; the reader reads the record by its right",
                            )
                        }),
                );
            }
        }
        found.sort();
        found.dedup();
        found
    },
};

/// API-1300: a dialect under its own tag and path.
pub(super) const DIALECTS: Check = Check {
    verifies: &["API-1300"],
    class: Class::Positive,
    statement: "every operation under /scim/v2/ carries a tag of kind dialect, and every operation of \
                such a tag is under /scim/v2/",
    found: |context| {
        let document = context.document;
        let dialects: Vec<&str> = document
            .tags
            .iter()
            .filter(|tag| tag.kind.as_deref() == Some(DIALECT))
            .map(|tag| tag.name.as_str())
            .collect();
        document
            .operations()
            .filter(|(item, operation)| {
                let tagged = operation.tags.iter().any(|tag| dialects.contains(&tag.as_str()));
                tagged != item.path.starts_with(DIALECT_PATH)
            })
            .map(|(item, operation)| {
                violation(
                    "API-1300",
                    &operation.at.join("tags"),
                    format!("a dialect's operations under {DIALECT_PATH} and its tag of kind {DIALECT}, and no others"),
                    format!("{} {}", operation.method, item.path),
                    "describe a dialect under its own tag, held to Security, Behaviour under load and Observability alone",
                )
            })
            .collect()
    },
};

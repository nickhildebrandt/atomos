// SPDX-License-Identifier: Apache-2.0

//! The lint proved on the standard's example, which keeps every rule, and
//! on documents made from it by one edit each that breaks one rule: a
//! metamorphic relation whose oracle is the rule's text, the edit's
//! violation named by the rule and found where the edit is.

use std::collections::BTreeSet;

use atomos_openapi::document::SecurityKind;
use atomos_openapi::json::{Json, Pointer};
use proptest::prelude::*;

use super::checks::CHECKS;
use super::{CONSTRUCTED, Context, EXAMPLE, PAGE, lint, lint_rows, registered, verified};

/// An edit: the pointer of the member or item to set, and its new value
/// as JSON text, or none to take it away.
type Edit = (&'static str, Option<&'static str>);

/// One edit of the example per breaker, each breaking the rule it names.
const BREAKERS: &[(&str, &[Edit])] = &[
    ("API-010", &[("/openapi", Some(r#""3.1.0""#))]),
    (
        "API-010",
        &[(
            "/paths/~1people/get/parameters/0",
            Some(r##"{"$ref": "#/components/parameters/missing"}"##),
        )],
    ),
    ("API-012", &[("/info/x-unknown", Some("true"))]),
    (
        "API-012",
        &[(
            "/paths/~1people/x-atomos-departure",
            Some(r#"[{"rule": "Zalando-1", "reason": "r"}]"#),
        )],
    ),
    (
        "API-013",
        &[("/info/contact/email", Some(r#""someone@example.org""#))],
    ),
    (
        "API-014",
        &[("/paths/~1people/get/operationId", Some(r#""get_people""#))],
    ),
    (
        "API-015",
        &[("/paths/~1people/get/description", Some(r#""lists people""#))],
    ),
    (
        "API-016",
        &[("/components/schemas/person/examples/0/state", Some("7"))],
    ),
    (
        "API-018",
        &[(
            "/components/schemas/person_create/additionalProperties",
            None,
        )],
    ),
    (
        "API-019",
        &[(
            "/components/schemas/person/properties/description/pattern",
            Some(r#""^.*$""#),
        )],
    ),
    (
        "API-020",
        &[(
            "/components/schemas/person/properties/description/format",
            Some(r#""duration""#),
        )],
    ),
    (
        "API-021",
        &[("/components/schemas/person/properties/uuid/format", None)],
    ),
    (
        "API-022",
        &[(
            "/components/schemas/person/discriminator",
            Some(r#"{"propertyName": "state"}"#),
        )],
    ),
    (
        "API-022",
        &[(
            "/components/schemas/person_create/oneOf",
            Some(r#"[{"required": ["name"], "type": "object"}]"#),
        )],
    ),
    ("API-023", &[("/paths/~1openapi.json/get/security", None)]),
    (
        "API-023",
        &[(
            "/components/securitySchemes/client_certificate",
            Some(r#"{"type": "apiKey", "name": "k", "in": "header"}"#),
        )],
    ),
    ("API-023", &[("/security", None)]),
    ("API-100", &[("/paths/~1people/get", None)]),
    (
        "API-101",
        &[("/paths/~1people~1{name}~1{other}", Some("{}"))],
    ),
    (
        "API-102",
        &[("/paths/~1a~1{a}~1b~1{b}~1c~1{c}", Some("{}"))],
    ),
    ("API-103", &[("/paths/~1Peoples", Some("{}"))]),
    (
        "API-104",
        &[(
            "/paths/~1people~1{name}~1settings",
            Some(r#"{"delete": {"responses": {}}}"#),
        )],
    ),
    (
        "API-105",
        &[("/paths/~1people/patch", Some(r#"{"responses": {}}"#))],
    ),
    (
        "API-105",
        &[("/paths/~1people/options", Some(r#"{"responses": {}}"#))],
    ),
    (
        "API-106",
        &[("/paths/~1people/put", Some(r#"{"responses": {}}"#))],
    ),
    (
        "API-107",
        &[(
            "/paths/~1operations~1{name}:Cancel_It",
            Some(r#"{"post": {"responses": {}}}"#),
        )],
    ),
    (
        "API-130",
        &[("/components/schemas/person/properties/uuid", None)],
    ),
    (
        "API-131",
        &[(
            "/components/schemas/person/properties/uuid/readOnly",
            Some("false"),
        )],
    ),
    (
        "API-132",
        &[(
            "/components/schemas/person/properties/group_id",
            Some(r#"{"type": "string", "description": "A group."}"#),
        )],
    ),
    (
        "API-133",
        &[("/components/schemas/person_create/properties/name", None)],
    ),
    (
        "API-136",
        &[(
            "/paths/~1people~1{name}/patch/requestBody/content",
            Some(
                r##"{"application/json": {"schema": {"$ref": "#/components/schemas/person_update"}}}"##,
            ),
        )],
    ),
    (
        "API-139",
        &[(
            "/components/schemas/person/properties/uuid/x-atomos-immutable",
            Some("true"),
        )],
    ),
    (
        "API-141",
        &[(
            "/paths/~1people/get/parameters/2",
            Some(
                r#"{"name": "validate_only", "in": "query", "description": "Checks alone.", "schema": {"type": "boolean"}}"#,
            ),
        )],
    ),
    (
        "API-144",
        &[(
            "/paths/~1people~1{name}:undelete",
            Some(r#"{"post": {"responses": {}}}"#),
        )],
    ),
    (
        "API-200",
        &[(
            "/components/schemas/person/properties/displayName",
            Some(r#"{"type": "string", "description": "A name."}"#),
        )],
    ),
    (
        "API-206",
        &[(
            "/components/schemas/person/properties/state/examples",
            Some(r#"["active", "LOCKED"]"#),
        )],
    ),
    (
        "API-210",
        &[("/paths/~1people~1", Some(r#"{"get": {"responses": {}}}"#))],
    ),
    (
        "API-211",
        &[(
            "/components/parameters/if_match/name",
            Some(r#""X-If-Match""#),
        )],
    ),
    (
        "API-220",
        &[("/components/schemas/name/pattern", Some(r#""^[a-z]+$""#))],
    ),
    (
        "API-221",
        &[(
            "/components/schemas/person/properties/name/x-atomos-immutable",
            Some("false"),
        )],
    ),
    (
        "API-300",
        &[(
            "/components/schemas/person/examples/0/count",
            Some("9007199254740993"),
        )],
    ),
    (
        "API-301",
        &[(
            "/paths/~1people/post/requestBody/content",
            Some(
                r##"{"application/xml": {"schema": {"$ref": "#/components/schemas/person_create"}}}"##,
            ),
        )],
    ),
    (
        "API-302",
        &[(
            "/components/schemas/person/properties/timeout",
            Some(r#"{"type": "string", "description": "How long."}"#),
        )],
    ),
    (
        "API-303",
        &[(
            "/components/schemas/person/properties/description/type",
            Some(r#"["string", "null"]"#),
        )],
    ),
    (
        "API-304",
        &[(
            "/components/schemas/person_create/properties/aliases",
            Some(
                r#"{"type": "array", "maxItems": 4, "items": {"type": "string", "maxLength": 9}, "description": "Other names."}"#,
            ),
        )],
    ),
    (
        "API-305",
        &[(
            "/components/schemas/person/properties/description/type",
            Some(r#"["string", "integer"]"#),
        )],
    ),
    (
        "API-306",
        &[(
            "/components/schemas/person_update/properties/description/type",
            Some(r#""string""#),
        )],
    ),
    (
        "API-307",
        &[(
            "/components/schemas/person/properties/labels",
            Some(
                r#"{"type": "object", "description": "Labels.", "properties": {"a": {"type": "string", "description": "A."}}, "additionalProperties": {"type": "string"}}"#,
            ),
        )],
    ),
    (
        "API-308",
        &[(
            "/components/schemas/person/properties/weight",
            Some(r#"{"type": "number", "description": "A weight."}"#),
        )],
    ),
    (
        "API-309",
        &[(
            "/components/schemas/person/properties/display_name/maxLength",
            Some("1000"),
        )],
    ),
    (
        "API-402",
        &[(
            "/paths/~1people/get/responses/default",
            Some(r#"{"description": "Anything."}"#),
        )],
    ),
    ("API-403", &[("/paths/~1people/post/responses/201", None)]),
    ("API-409", &[("/paths/~1people/get/responses/400", None)]),
    (
        "API-500",
        &[(
            "/components/responses/not_found/content",
            Some(r##"{"application/json": {"schema": {"$ref": "#/components/schemas/problem"}}}"##),
        )],
    ),
    (
        "API-501",
        &[(
            "/components/schemas/problem/properties/instance",
            Some(r#"{"type": "string", "description": "The occurrence."}"#),
        )],
    ),
    (
        "API-502",
        &[(
            "/components/responses/not_found/content/application~1problem+json/example/code",
            Some(r#""Not_Found""#),
        )],
    ),
    (
        "API-506",
        &[(
            "/components/responses/not_found/content/application~1problem+json/example/type",
            Some(r#""https://atomos.ts13.de/problems/missing""#),
        )],
    ),
    (
        "API-507",
        &[(
            "/components/responses/not_found/content/application~1problem+json/example/type",
            Some(r#""https://atomos.example/problems/not-found""#),
        )],
    ),
    (
        "API-602",
        &[("/paths/~1people~1{name}/patch/parameters", None)],
    ),
    ("API-610", &[("/paths/~1people/post/parameters", None)]),
    ("API-700", &[("/paths/~1people/get/parameters", None)]),
    (
        "API-701",
        &[(
            "/components/schemas/person_page/required",
            Some(r#"["items", "next_page_token"]"#),
        )],
    ),
    (
        "API-702",
        &[("/components/parameters/page_size/schema/minimum", None)],
    ),
    (
        "API-704",
        &[(
            "/paths/~1people/get/parameters/2",
            Some(
                r#"{"name": "offset", "in": "query", "description": "Skips.", "schema": {"type": "integer"}}"#,
            ),
        )],
    ),
    (
        "API-706",
        &[(
            "/paths/~1people/get/parameters/2",
            Some(
                r#"{"name": "filter", "in": "header", "description": "Filters.", "schema": {"type": "string", "maxLength": 9}}"#,
            ),
        )],
    ),
    (
        "API-707",
        &[(
            "/paths/~1people/get/parameters/2",
            Some(
                r#"{"name": "order_by", "in": "header", "description": "Orders.", "schema": {"type": "string", "maxLength": 9}}"#,
            ),
        )],
    ),
    (
        "API-708",
        &[(
            "/paths/~1people/get/parameters/2",
            Some(
                r#"{"name": "fields", "in": "query", "description": "Selects.", "schema": {"type": "string", "maxLength": 9}}"#,
            ),
        )],
    ),
    (
        "API-709",
        &[(
            "/components/schemas/person_page/properties/items/items/$ref",
            Some(r##""#/components/schemas/operation""##),
        )],
    ),
    (
        "API-800",
        &[(
            "/paths/~1operations~1{name}:cancel/post/responses/202/headers/Retry-After",
            None,
        )],
    ),
    (
        "API-801",
        &[(
            "/paths/~1operations~1{name}:cancel/post/responses/200",
            Some(
                r##"{"description": "Done.", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/operation"}}}}"##,
            ),
        )],
    ),
    (
        "API-802",
        &[
            ("/paths/~1operations~1{name}:cancel", None),
            (
                "/paths/~1people/post/responses/202",
                Some(r#"{"description": "Accepted."}"#),
            ),
        ],
    ),
    (
        "API-803",
        &[(
            "/components/schemas/operation/properties/state/examples",
            Some(r#"["queued", "running", "succeeded", "failed"]"#),
        )],
    ),
    (
        "API-806",
        &[(
            "/paths/~1operations~1{name}/get/description",
            Some(r#""Reads an operation.""#),
        )],
    ),
    (
        "API-820",
        &[(
            "/paths/~1events/get/responses/200/content",
            Some(r##"{"application/json": {"schema": {"$ref": "#/components/schemas/event"}}}"##),
        )],
    ),
    (
        "API-822",
        &[(
            "/components/schemas/cloud_event/properties/type/examples",
            Some(r#"["org.example.atomos.person.created"]"#),
        )],
    ),
    (
        "API-826",
        &[(
            "/paths/~1events/get/responses/200/content/text~1event-stream/schema",
            Some(r#"{"type": "string"}"#),
        )],
    ),
    (
        "API-826",
        &[(
            "/components/schemas/event/properties/data",
            Some(
                r##"{"$ref": "#/components/schemas/cloud_event", "description": "The CloudEvent."}"##,
            ),
        )],
    ),
    ("API-829", &[("/webhooks", Some("{}"))]),
    // A request's member bounded nowhere, behind a reference.
    (
        "API-904",
        &[
            (
                "/components/schemas/person_create/properties/address",
                Some(
                    r##"{"$ref": "#/components/schemas/postal_address", "description": "Where."}"##,
                ),
            ),
            (
                "/components/schemas/postal_address",
                Some(
                    r#"{"type": "object", "description": "An address.", "additionalProperties": false,
                        "properties": {"street": {"type": "string", "description": "The street."}}}"#,
                ),
            ),
        ],
    ),
    // A secret a custom method hands over, read by GET behind a reference.
    ("API-1113", KEY_MATERIAL),
    // The same secret sent to every follower of the stream.
    (
        "API-1113",
        &[
            KEY_MATERIAL[0],
            KEY_MATERIAL[1],
            (
                "/components/schemas/person_change/properties/material",
                Some(
                    r##"{"$ref": "#/components/schemas/key_material", "description": "The key."}"##,
                ),
            ),
        ],
    ),
    // A stream that reaches no CloudEvent, its personal data held all the
    // same.
    (
        "API-1115",
        &[(
            "/paths/~1events/get/responses/200/content/text~1event-stream/itemSchema",
            Some(
                r#"{"type": "object", "description": "An event.",
                    "properties": {"data": {"type": "string", "description": "D.", "x-atomos-personal-data": true}}}"#,
            ),
        )],
    ),
    // An event's data held to a component that is no CloudEvent.
    (
        "API-826",
        &[(
            "/components/schemas/event/properties/data/contentSchema",
            Some(r##"{"$ref": "#/components/schemas/person_change"}"##),
        )],
    ),
    // An event whose id is no required field.
    (
        "API-826",
        &[(
            "/components/schemas/event/required",
            Some(r#"["event", "data"]"#),
        )],
    ),
    // An event type outside the namespace, in the CloudEvent an event's
    // example carries as text.
    (
        "API-822",
        &[(
            "/components/schemas/event/examples/0/data",
            Some(r#""{\"specversion\": \"1.0\", \"type\": \"org.example.person.updated\"}""#),
        )],
    ),
    // A response's enumeration closed behind a reference.
    (
        "API-1006",
        &[
            (
                "/components/schemas/person/properties/state",
                Some(
                    r##"{"$ref": "#/components/schemas/person_state", "description": "The state."}"##,
                ),
            ),
            (
                "/components/schemas/person_state",
                Some(
                    r#"{"type": "string", "description": "A state.", "enum": ["active", "locked"]}"#,
                ),
            ),
        ],
    ),
    // A response's object closed behind a reference only responses reach.
    (
        "API-018",
        &[
            (
                "/components/schemas/person/properties/address",
                Some(
                    r##"{"$ref": "#/components/schemas/postal_address", "description": "Where."}"##,
                ),
            ),
            (
                "/components/schemas/postal_address",
                Some(
                    r#"{"type": "object", "description": "An address.", "additionalProperties": false,
                        "properties": {"street": {"type": "string", "description": "The street."}}}"#,
                ),
            ),
        ],
    ),
    // SCIM's access token required of every operation.
    (
        "API-023",
        &[
            ("/components/securitySchemes/scim_token", Some(SCIM_TOKEN)),
            ("/security/1", Some(r#"{"scim_token": ["scim"]}"#)),
        ],
    ),
    (
        "API-904",
        &[(
            "/components/schemas/person_create/properties/description/maxLength",
            None,
        )],
    ),
    (
        "API-1001",
        &[(
            "/paths/~1people/get/parameters/2",
            Some(
                r#"{"name": "api_version", "in": "query", "description": "A version.", "schema": {"type": "string", "maxLength": 9}}"#,
            ),
        )],
    ),
    (
        "API-1006",
        &[(
            "/components/schemas/person/properties/state/enum",
            Some(r#"["active", "locked"]"#),
        )],
    ),
    (
        "API-1010",
        &[("/paths/~1people~1{name}/get/deprecated", Some("true"))],
    ),
    (
        "API-1011",
        &[(
            "/paths/~1people~1{name}/get/responses/200/headers/Sunset",
            Some(r#"{"description": "When it goes.", "schema": {"type": "string"}}"#),
        )],
    ),
    ("API-1101", &[("/paths/~1people/get/security", Some("[]"))]),
    (
        "API-1105",
        &[(
            "/paths/~1people/get/security/0/client_certificate",
            Some("[]"),
        )],
    ),
    (
        "API-1107",
        &[(
            "/paths/~1people/get/parameters/2",
            Some(
                r#"{"name": "display_name", "in": "query", "description": "A name.", "schema": {"type": "string", "maxLength": 9, "x-atomos-personal-data": true}}"#,
            ),
        )],
    ),
    (
        "API-1108",
        &[(
            "/components/schemas/person/properties/password",
            Some(r#"{"type": "string", "description": "The password."}"#),
        )],
    ),
    (
        "API-1113",
        &[(
            "/components/schemas/person/properties/password",
            Some(r#"{"type": "string", "description": "The password."}"#),
        )],
    ),
    (
        "API-1115",
        &[(
            "/components/schemas/person_change/properties/display_name",
            Some(r#"{"type": "string", "description": "A name.", "x-atomos-personal-data": true}"#),
        )],
    ),
    (
        "API-1300",
        &[(
            "/paths/~1scim~1v2~1Users",
            Some(r#"{"get": {"responses": {}}}"#),
        )],
    ),
    // A second breaker of a rule, each a class of its own the first leaves.
    (
        "API-018",
        &[(
            "/components/schemas/person/additionalProperties",
            Some("false"),
        )],
    ),
    (
        "API-021",
        &[(
            "/components/schemas/person/properties/uuid/format",
            Some(r#""date""#),
        )],
    ),
    (
        "API-107",
        &[(
            "/paths/~1operations~1{name}:cancel/delete",
            Some(r#"{"responses": {"204": {"description": "Gone."}}}"#),
        )],
    ),
    (
        "API-133",
        &[(
            "/paths/~1people/post/parameters",
            Some(
                r#"[{"name": "person_id", "in": "query", "description": "I.", "schema": {"type": "string", "maxLength": 9}}]"#,
            ),
        )],
    ),
    (
        "API-141",
        &[(
            "/paths/~1people/get/parameters/2",
            Some(
                r#"{"name": "validate_only", "in": "query", "description": "V.", "schema": {"type": "boolean"}}"#,
            ),
        )],
    ),
    (
        "API-144",
        &[(
            "/paths/~1people/get/parameters/2",
            Some(
                r#"{"name": "show_deleted", "in": "query", "description": "S.", "schema": {"type": "boolean"}}"#,
            ),
        )],
    ),
    (
        "API-301",
        &[(
            "/paths/~1people~1{name}/get/responses/200/content/text~1html",
            Some(r#"{"schema": {"type": "string"}}"#),
        )],
    ),
    (
        "API-403",
        &[(
            "/paths/~1people/get/responses/418",
            Some(r#"{"description": "No."}"#),
        )],
    ),
    (
        "API-701",
        &[(
            "/components/schemas/person_page/properties/total_size",
            Some(r#"{"type": "integer", "description": "The count."}"#),
        )],
    ),
    (
        "API-706",
        &[(
            "/paths/~1people/get/parameters/2",
            Some(
                r#"{"name": "filter", "in": "query", "description": "Filters.", "schema": {"type": "integer"}}"#,
            ),
        )],
    ),
    (
        "API-210",
        &[("/paths/~1v1~1people", Some(r#"{"summary": "Versioned."}"#))],
    ),
    (
        "API-306",
        &[
            (
                "/components/schemas/person/properties/aliases",
                Some(
                    r#"{"type": "array", "description": "Other names.", "maxItems": 4, "items": {"type": "string", "maxLength": 9}}"#,
                ),
            ),
            (
                "/components/schemas/person_create/properties/aliases",
                Some(
                    r#"{"type": "array", "description": "Other names.", "maxItems": 4, "items": {"type": "integer"}}"#,
                ),
            ),
        ],
    ),
    (
        "API-306",
        &[
            (
                "/components/schemas/person/properties/aliases",
                Some(
                    r#"{"type": "array", "description": "Other names.", "maxItems": 4, "items": {"type": "string", "maxLength": 9}}"#,
                ),
            ),
            (
                "/components/schemas/person_create/properties/aliases",
                Some(r#"{"type": "array", "description": "Other names.", "maxItems": 4}"#),
            ),
        ],
    ),
];

/// The places a breaker's rule is found at where that is not where its edit
/// is: the place the rule's text puts the finding, which lacks what the
/// edit took away elsewhere.
const ELSEWHERE: &[(&str, &str)] = &[
    // The create whose body lacks the name.
    ("API-133", "/paths/~1people/post/requestBody"),
    // The member that is a name of the grammar.
    ("API-220", "/components/schemas/person/properties/name"),
    // The list whose answer is no page of the envelope, or of another kind.
    ("API-701", "/paths/~1people/get/responses/200"),
    ("API-709", "/paths/~1people/get/responses/200"),
    // The answer of the deprecated operation that lacks the field.
    (
        "API-1010",
        "/paths/~1people~1{name}/get/responses/200/headers",
    ),
];

/// SCIM's access token: OAuth 2.0's client-credentials grant (Q-419,
/// API-1304).
const SCIM_TOKEN: &str = r#"{"type": "oauth2", "description": "SCIM's access token.",
    "oauth2MetadataUrl": "https://management.example.org/.well-known/oauth-authorization-server",
    "flows": {"clientCredentials": {"tokenUrl": "https://management.example.org/scim/token",
        "refreshUrl": "https://management.example.org/scim/token", "scopes": {"scim": "SCIM's users."}}}}"#;

/// A person whose key material a custom method hands over, and whose
/// read carries it too, behind a reference (the review's API-1113 case).
const KEY_MATERIAL: &[Edit] = &[
    (
        "/components/schemas/key_material",
        Some(
            r#"{"type": "object", "description": "A key's material.",
                "properties": {"secret": {"type": "string", "description": "The key."}}}"#,
        ),
    ),
    (
        "/paths/~1people~1{name}:reveal_key",
        Some(
            r##"{"post": {"operationId": "reveal_key", "description": "Hands the key over.",
                "security": [{"client_certificate": ["people.reveal"]}],
                "parameters": [{"$ref": "#/components/parameters/name"}],
                "responses": {"200": {"description": "The key.",
                    "content": {"application/json": {"schema": {"$ref": "#/components/schemas/key_material"}}}}}}}"##,
        ),
    ),
    (
        "/components/schemas/person/properties/material",
        Some(r##"{"$ref": "#/components/schemas/key_material", "description": "The key."}"##),
    ),
];

/// The example as a JSON value.
fn example() -> Json {
    atomos_openapi::json::read(EXAMPLE.1.as_bytes()).expect("the example is JSON")
}

/// `value` with the member or item `pointer` names set to `new`, or taken
/// away: an item one past an array's end is appended.
fn edited(value: &mut Json, tokens: &[String], new: Option<Json>) {
    let Some((last, parents)) = tokens.split_last() else {
        return;
    };
    let mut place = value;
    for token in parents {
        place = match place {
            Json::Object(members) => {
                &mut members
                    .iter_mut()
                    .find(|(name, _)| name == token)
                    .unwrap_or_else(|| panic!("no member {token}"))
                    .1
            }
            Json::Array(items) => &mut items[token.parse::<usize>().expect("an index")],
            _ => panic!("no container at {token}"),
        };
    }
    match (place, new) {
        (Json::Object(members), Some(new)) => {
            match members.iter_mut().find(|(name, _)| name == last) {
                Some((_, old)) => *old = new,
                None => members.push((last.clone(), new)),
            }
        }
        (Json::Object(members), None) => members.retain(|(name, _)| name != last),
        (Json::Array(items), Some(new)) => {
            let index: usize = last.parse().expect("an index");
            if index == items.len() {
                items.push(new);
            } else {
                items[index] = new;
            }
        }
        (Json::Array(items), None) => {
            items.remove(last.parse::<usize>().expect("an index"));
        }
        _ => panic!("no container for {last}"),
    }
}

/// The example with `edits` made, as bytes.
fn broken(edits: &[Edit]) -> Vec<u8> {
    let mut value = example();
    for (pointer, new) in edits {
        let pointer: Pointer = pointer.parse().expect("a pointer");
        let new = new.map(|text| atomos_openapi::json::read(text.as_bytes()).expect("JSON"));
        edited(&mut value, pointer.steps(), new);
    }
    value.to_string().into_bytes()
}

/// Every finding of a document's bytes, its rule and its place: its
/// reader's refusals, or the checks' violations.
fn findings(bytes: &[u8]) -> Vec<(&'static str, Pointer)> {
    match atomos_openapi::read(bytes) {
        Ok(document) => lint(&document)
            .into_iter()
            .map(|violation| (violation.rule, violation.at))
            .collect(),
        Err(atomos_openapi::Error::Refused(refusals)) => refusals
            .into_iter()
            .map(|refusal| (refusal.rule, refusal.at))
            .collect(),
        Err(atomos_openapi::Error::Malformed(_)) => vec![("API-010", Pointer::root())],
    }
}

/// Every rule a document's bytes break.
fn broken_rules(bytes: &[u8]) -> BTreeSet<&'static str> {
    findings(bytes).into_iter().map(|(rule, _)| rule).collect()
}

/// Whether a finding at `at` points at what an edit at `edit` changed:
/// the one place is within the other.
fn points_at(at: &Pointer, edit: &Pointer) -> bool {
    at.steps().starts_with(edit.steps()) || edit.steps().starts_with(at.steps())
}

/// Verifies: REQ-API-5. Technique: partition, the class of documents that
/// keep every rule. Oracle: the standard, which its example is written to.
#[test]
fn the_standard_s_example_keeps_every_rule_of_the_lint() {
    let document =
        atomos_openapi::read(EXAMPLE.1.as_bytes()).expect("the example is of the profile");
    let found: Vec<String> = lint(&document).iter().map(ToString::to_string).collect();
    assert_eq!(found, Vec::<String>::new());
}

/// Verifies: REQ-API-3, REQ-API-5. Technique: metamorphic, one edit of the
/// example per breaker. Oracle: the rule's text, which the edit breaks, at
/// the place the edit changed -- or the place that holds it, or that lacks
/// what the edit took away.
#[test]
fn every_breaker_breaks_the_rule_it_names_where_the_edit_is() {
    let mut missed: Vec<String> = Vec::new();
    for (rule, edits) in BREAKERS {
        let found = findings(&broken(edits));
        let mut places: Vec<Pointer> = edits
            .iter()
            .map(|(pointer, _)| pointer.parse().expect("a pointer"))
            .collect();
        places.extend(
            ELSEWHERE
                .iter()
                .filter(|(elsewhere, _)| elsewhere == rule)
                .map(|(_, pointer)| pointer.parse().expect("a pointer")),
        );
        let hit = found
            .iter()
            .any(|(broken, at)| broken == rule && places.iter().any(|place| points_at(at, place)));
        if !hit {
            missed.push(format!("{rule}: {edits:?} found {found:?}"));
        }
    }
    assert!(missed.is_empty(), "{}", missed.join("\n"));
}

/// The example with SCIM's users served as a dialect: its tag, its access
/// token by the client-credentials grant, a `GET` filtered by a person's
/// name in the query string and paged by RFC 7644's index, and a `PUT`.
const DIALECT: &[Edit] = &[
    ("/components/securitySchemes/scim_token", Some(SCIM_TOKEN)),
    (
        "/tags/1",
        Some(r#"{"name": "scim", "kind": "dialect", "description": "SCIM 2.0's users."}"#),
    ),
    (
        "/paths/~1scim~1v2~1Users",
        Some(
            r##"{"get": {"operationId": "listUsers", "tags": ["scim"], "description": "The users a filter selects.",
                "security": [{"scim_token": ["scim"]}],
                "parameters": [{"name": "filter", "in": "query", "description": "A SCIM filter.",
                    "schema": {"type": "string", "maxLength": 256, "x-atomos-personal-data": true}},
                    {"name": "start", "in": "query", "description": "SCIM's index, RFC 7644's.",
                    "schema": {"type": "integer", "minimum": 1}}],
                "responses": {"200": {"description": "The users.",
                    "content": {"application/scim+json": {"schema": {"$ref": "#/components/schemas/scim_users"}}}}}}}"##,
        ),
    ),
    (
        "/paths/~1scim~1v2~1Users~1{id}",
        Some(
            r#"{"put": {"operationId": "replaceUser", "tags": ["scim"], "description": "A user replaced.",
                "security": [{"client_certificate": ["scim"]}],
                "parameters": [{"name": "id", "in": "path", "required": true, "description": "The user's id.",
                    "schema": {"type": "string", "maxLength": 64}}],
                "requestBody": {"content": {"application/scim+json": {"schema": {"type": "object",
                    "properties": {"userName": {"type": "string", "maxLength": 64, "description": "The name."}}}}}},
                "responses": {"200": {"description": "The user."}}}}"#,
        ),
    ),
    (
        "/components/schemas/scim_users",
        Some(
            r#"{"type": "object", "description": "SCIM's users.",
                "properties": {"totalResults": {"type": "integer", "description": "How many."}}}"#,
        ),
    ),
];

/// Verifies: REQ-API-3, REQ-API-5. Technique: partition, a dialect beside
/// the native API, then each of the Security rules that bind it broken.
/// Oracle: the standard's API-1300, API-1302 and Q-419's exception: a
/// dialect speaks its RFC -- `PUT`, its names, its filter in the query --
/// and is held to Security all the same.
#[test]
fn a_dialect_speaks_its_rfc_and_is_held_to_security() {
    let document = atomos_openapi::read(&broken(DIALECT)).expect("a dialect's PUT is read");
    let found: Vec<String> = lint(&document).iter().map(ToString::to_string).collect();
    assert_eq!(found, Vec::<String>::new());
    let open = [
        DIALECT,
        &[("/paths/~1scim~1v2~1Users/get/security", Some("[]"))],
    ]
    .concat();
    assert!(broken_rules(&broken(&open)).contains("API-1101"));
    let secret = [
        DIALECT,
        &[(
            "/paths/~1scim~1v2~1Users/get/parameters/0/schema/writeOnly",
            Some("true"),
        )],
    ]
    .concat();
    assert!(broken_rules(&broken(&secret)).contains("API-1107"));
    let untagged = [
        DIALECT,
        &[("/paths/~1scim~1v2~1Users~1{id}/put/tags", Some("[]"))],
    ]
    .concat();
    assert!(broken_rules(&broken(&untagged)).contains("API-1300"));
    let unbounded = [
        DIALECT,
        &[
            (
                "/paths/~1scim~1v2~1Users~1{id}/put/requestBody/content/application~1scim+json/schema",
                Some(r##"{"$ref": "#/components/schemas/scim_user"}"##),
            ),
            (
                "/components/schemas/scim_user",
                Some(r#"{"type": "object", "description": "A user.", "properties": {"displayName": {"type": "string", "description": "The name."}}}"#),
            ),
        ],
    ]
    .concat();
    let found = findings(&broken(&unbounded));
    assert!(
        found.iter().any(|(rule, at)| *rule == "API-904"
            && at.to_string() == "/components/schemas/scim_user/properties/displayName"),
        "a dialect's request is bounded behind a reference too: {found:?}"
    );
    let native_after = [
        DIALECT,
        &[(
            "/paths/~1zones",
            Some(
                r#"{"get": {"parameters": [{"name": "start", "in": "query", "schema": {"type": "integer"}}],
                    "responses": {"200": {"description": "Zones."}}}}"#,
            ),
        )],
    ]
    .concat();
    let found = findings(&broken(&native_after));
    assert!(
        found.iter().any(|(rule, at)| *rule == "API-704"
            && at.to_string() == "/paths/~1zones/get/parameters/0/name"),
        "a native path after a dialect's is native: {found:?}"
    );
    let native_token = [
        DIALECT,
        &[(
            "/paths/~1people/get/security/0",
            Some(r#"{"scim_token": ["scim"]}"#),
        )],
    ]
    .concat();
    let found = findings(&broken(&native_token));
    assert!(
        found.iter().any(|(rule, at)| *rule == "API-023"
            && at.to_string() == "/paths/~1people/get/security/0/scim_token"),
        "{found:?}"
    );
    let flow = document
        .components
        .security_schemes
        .iter()
        .find_map(|named| match &named.item.kind {
            SecurityKind::ClientCredentials(flow) => Some(flow),
            _ => None,
        })
        .expect("the client-credentials scheme");
    assert_eq!(flow.endpoint, "https://management.example.org/scim/token");
    assert_eq!(
        flow.refresh_endpoint.as_deref(),
        Some(flow.endpoint.as_str())
    );
    assert_eq!(flow.scopes.len(), 1);
    assert_eq!(
        (flow.scopes[0].name.as_str(), flow.scopes[0].item.as_str()),
        ("scim", "SCIM's users.")
    );
}

/// Verifies: REQ-API-3, REQ-API-5. Technique: state transition, a secret
/// handed over by its custom method alone, then read by a standard method
/// too, behind a reference. Oracle: the standard's API-1108 and API-1113:
/// a component a custom method answers with hands its secret over, and a
/// standard method's answer carries none, at any depth.
#[test]
fn a_secret_is_handed_over_by_its_custom_method_and_by_no_read() {
    let handed_alone = &KEY_MATERIAL[..2];
    let rules = broken_rules(&broken(handed_alone));
    assert!(
        !rules.contains("API-1108") && !rules.contains("API-1113"),
        "{rules:?}"
    );
    let found = findings(&broken(KEY_MATERIAL));
    assert!(
        found.iter().any(|(rule, at)| *rule == "API-1113"
            && at.to_string() == "/components/schemas/key_material/properties/secret"),
        "{found:?}"
    );
    let reached_only = [
        KEY_MATERIAL[0],
        KEY_MATERIAL[1],
        (
            "/paths/~1people~1{name}:reveal_key/post/responses/200/content/application~1json/schema",
            Some(r##"{"$ref": "#/components/schemas/key_answer"}"##),
        ),
        (
            "/components/schemas/key_answer",
            Some(
                r##"{"type": "object", "description": "The answer.",
                    "properties": {"material": {"$ref": "#/components/schemas/key_material"}}}"##,
            ),
        ),
    ];
    let found = findings(&broken(&reached_only));
    assert!(
        found.iter().any(|(rule, at)| *rule == "API-1108"
            && at.to_string() == "/components/schemas/key_material/properties/secret"),
        "a component an answer only reaches is no answer's own: {found:?}"
    );
}

/// Verifies: REQ-API-5. Technique: boundary, a pattern whose match takes
/// more steps than a string's match is granted. Oracle: invariant, a value
/// is never called valid against a pattern no match was found for.
#[test]
fn a_match_that_takes_more_than_its_steps_is_said_as_a_failure() {
    let edits: &[Edit] = &[(
        "/components/schemas/case",
        Some(r#"{"type": "string", "pattern": "a{0,1000}b"}"#),
    )];
    let edited = atomos_openapi::read(&broken(edits)).expect("of the profile");
    let case = edited
        .schema("#/components/schemas/case")
        .expect("the case");
    let value = Json::String("a".repeat(2000));
    let why = super::instances::invalid(&edited, case, &value, &super::instances::Walk::default())
        .expect("no verdict is no pass");
    assert!(
        why.ends_with(&format!(
            "was not matched against within {} steps",
            super::instances::PATTERN_STEPS
        )),
        "{why}"
    );
}

/// Verifies: REQ-API-6. Technique: partition, a problem type and an event
/// type each outside the namespace. Oracle: the owner's Q-417, the
/// namespace `atomos-namespace` spells.
#[test]
fn a_type_outside_the_namespace_is_found_where_it_is_written() {
    let problem = "/components/responses/not_found/content/application~1problem+json/example/type";
    let found = findings(&broken(&[(
        problem,
        Some(r#""https://example.org/problems/not-found""#),
    )]));
    assert!(
        found
            .iter()
            .any(|(rule, at)| *rule == "API-507"
                && points_at(at, &problem.parse().expect("a pointer"))),
        "{found:?}"
    );
    let event = "/components/schemas/cloud_event/properties/type/examples/0";
    let found = findings(&broken(&[(event, Some(r#""org.example.person.created""#))]));
    assert!(
        found
            .iter()
            .any(|(rule, at)| *rule == "API-822"
                && points_at(at, &event.parse().expect("a pointer"))),
        "{found:?}"
    );
}

/// Verifies: REQ-API-7. Technique: partition, the contact's website and
/// address each another. Oracle: the owner's Q-420 and Q-417.
#[test]
fn a_contact_other_than_the_project_s_is_found() {
    for (pointer, value) in [
        ("/info/contact/url", r#""https://example.org""#),
        ("/info/contact/email", r#""someone@example.org""#),
    ] {
        let found = findings(&broken(&[(pointer, Some(value))]));
        assert!(
            found.iter().any(|(rule, at)| *rule == "API-013"
                && points_at(at, &pointer.parse().expect("a pointer"))),
            "{pointer}: {found:?}"
        );
    }
}

/// Verifies: REQ-API-5. Technique: boundary, a cycle of references through
/// both branches of a oneOf, which a walk bounded only in depth follows
/// 2^32 times. Oracle: invariant, the lint ends and says the example's
/// failure.
#[test]
fn a_cycle_of_references_through_one_of_ends_the_walk() {
    let cycle = r##"{"description": "A cycle.", "oneOf": [{"$ref": "#/components/schemas/cycle"}, {"$ref": "#/components/schemas/cycle"}], "examples": [1]}"##;
    let found = findings(&broken(&[("/components/schemas/cycle", Some(cycle))]));
    assert!(
        found.iter().any(|(rule, at)| *rule == "API-016"
            && at.to_string() == "/components/schemas/cycle/examples/0"),
        "{found:?}"
    );
}

/// Verifies: REQ-API-4, REQ-API-5. Technique: exhaustive over the lint's
/// rules. Oracle: invariant, a rule held is a rule with a breaker.
#[test]
fn every_rule_the_lint_holds_has_a_breaker() {
    let broken: BTreeSet<&str> = BREAKERS.iter().map(|(rule, _)| *rule).collect();
    let held = verified();
    assert_eq!(
        held.difference(&broken).collect::<Vec<_>>(),
        Vec::<&&str>::new()
    );
    assert_eq!(
        broken.difference(&held).collect::<Vec<_>>(),
        Vec::<&&str>::new()
    );
}

/// Verifies: REQ-API-4. Technique: exhaustive over the checks and the
/// breakers. Oracle: invariant, a check says only the rules it verifies,
/// and each check finds at least one breaker.
#[test]
fn every_check_finds_a_breaker_and_names_only_its_own_rules() {
    let documents: Vec<_> = BREAKERS
        .iter()
        .filter_map(|(_, edits)| atomos_openapi::read(&broken(edits)).ok())
        .collect();
    for check in CHECKS {
        let mut found_any = false;
        for document in &documents {
            for violation in (check.found)(&Context::new(document)) {
                found_any = true;
                assert!(
                    check.verifies.contains(&violation.rule),
                    "{}: {violation}",
                    check.statement
                );
            }
        }
        assert!(found_any, "no breaker is found by: {}", check.statement);
        assert!(!check.verifies.is_empty() && !check.statement.is_empty());
        assert!(check.class.letter().is_ascii_uppercase());
    }
}

/// Verifies: REQ-API-4. Technique: partition, the page as it is. Oracle:
/// the standard's tables, whose lint rows are the rules the lint holds.
#[test]
fn the_lint_holds_exactly_the_standard_s_lint_rows() {
    assert_eq!(registered(PAGE.1, &verified()), Vec::new());
    let rows: BTreeSet<String> = lint_rows(PAGE.1)
        .into_iter()
        .map(|(rule, _)| rule)
        .collect();
    let held: BTreeSet<String> = verified().into_iter().map(str::to_owned).collect();
    assert_eq!(rows, held);
    assert!(CONSTRUCTED.iter().all(|rule| rows.contains(*rule)));
}

/// Verifies: REQ-API-4. Technique: fault injection, a check taken away and
/// a check of no row. Oracle: specification, M0.2's registry: both are
/// findings.
#[test]
fn a_rule_without_its_check_and_a_check_without_its_rule_are_found() {
    let mut held = verified();
    assert!(held.remove("API-013"));
    held.insert("API-9999");
    let said: Vec<String> = registered(PAGE.1, &held)
        .iter()
        .map(|finding| finding.message.clone())
        .collect();
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(said[0].starts_with("API-013's check names lint, and no check of the lint holds it"));
    assert!(said[1].starts_with("the lint holds API-9999, which is no rule of the standard"));
}

/// Verifies: REQ-API-4. Technique: partition of a row's forms: a lint
/// row, a withdrawn one, one of other checks, one in a fence. Oracle: the
/// standard's form of a rule row.
#[test]
fn only_a_standing_rule_whose_check_names_lint_is_a_lint_row() {
    let page = "| ID | Level | Rule | Source | Check |\n| --- | --- | --- | --- | --- |\n\
                | API-001 | MUST | A. | b | review, lint |\n\
                | API-002 | withdrawn | A. | b | -- |\n\
                | API-003 | MUST | A. | b | fuzz |\n\
                | API-004 | MUST | A. | b | linting |\n\
                ```\n| API-005 | MUST | A. | b | lint |\n```\n";
    assert_eq!(lint_rows(page), [("API-001".to_owned(), 3)]);
}

/// The value `kind` of edit puts at a place that holds `old`: one of
/// another kind, a word no list of the profile holds, or nothing.
fn other_than(old: &Json, kind: usize) -> Option<Json> {
    match kind {
        0 => None,
        1 if matches!(old, Json::String(_)) => {
            Some(Json::Number(atomos_openapi::json::Number::Integer(7)))
        }
        1 => Some(Json::String("x".to_owned())),
        2 if matches!(old, Json::String(_)) => Some(Json::String("x".to_owned())),
        _ => Some(Json::Object(vec![(
            "unknown".to_owned(),
            Json::Boolean(true),
        )])),
    }
}

/// Verifies: REQ-API-2, REQ-API-3, REQ-API-5. Technique: exhaustive, every
/// place of the example taken away, set to a value of another kind, set to
/// a word no list holds, and every object given a member nobody names.
/// Oracle: invariant -- the reader and the lint answer and never panic, and
/// a refusal names a rule of the standard within the edit's place or above
/// it.
#[test]
fn every_place_of_the_example_changed_is_read_refused_where_it_is_or_judged() {
    let base = example();
    let mut places = Vec::new();
    collect(&base, &Pointer::root(), &mut places);
    let mut objects: Vec<Pointer> = places
        .iter()
        .filter(|place| matches!(base.at(place), Some(Json::Object(_))))
        .cloned()
        .collect();
    objects.push(Pointer::root());
    let mut missed: Vec<String> = Vec::new();
    for place in &places {
        let old = base.at(place).expect("a place of the example");
        for kind in 0..3 {
            let mut value = base.clone();
            edited(&mut value, place.steps(), other_than(old, kind));
            if let Err(atomos_openapi::Error::Refused(refusals)) =
                atomos_openapi::read(value.to_string().as_bytes())
            {
                if !refusals.iter().all(|refusal| {
                    refusal.rule.starts_with("API-") && points_at(&refusal.at, place)
                }) {
                    missed.push(format!("{place} ({kind}): {refusals:?}"));
                }
            } else {
                let _ = broken_rules(value.to_string().as_bytes());
            }
        }
    }
    for object in &objects {
        let mut value = base.clone();
        let mut steps = object.steps().to_vec();
        steps.push("unknown".to_owned());
        edited(&mut value, &steps, Some(Json::Boolean(true)));
        let _ = findings(value.to_string().as_bytes());
    }
    assert!(missed.is_empty(), "{}", missed.join("\n"));
}

/// Each schema and a value, and whether the value is valid against it.
const INSTANCES: &[(&str, &str, bool)] = &[
    (r#"{"type": "integer"}"#, "2.0", true),
    (r#"{"type": "integer"}"#, "2.5", false),
    (r#"{"type": "object"}"#, "{}", true),
    (
        r#"{"type": "string", "format": "date-time"}"#,
        r#""2026-12-25T10:00:00Z""#,
        true,
    ),
    (
        r#"{"type": "string", "format": "date-time"}"#,
        r#""2026-12-25""#,
        false,
    ),
    (
        r#"{"type": "string", "format": "date-time"}"#,
        r#""2026-12-25 10:00:00+01""#,
        false,
    ),
    (
        r#"{"type": "string", "format": "date-time"}"#,
        r#""2026-12-25T10:00:00Z[Europe/Berlin]""#,
        false,
    ),
    (
        r#"{"type": "string", "format": "date"}"#,
        r#""2026-12-25""#,
        true,
    ),
    (
        r#"{"type": "string", "format": "date"}"#,
        r#""2026-13-01""#,
        false,
    ),
    (
        r#"{"type": "string", "format": "uri"}"#,
        r#""urn:atomos""#,
        true,
    ),
    (r#"{"type": "string", "format": "uri"}"#, r#""1x:y""#, false),
    (
        r#"{"type": "string", "format": "email"}"#,
        r#""ada@ts13.de""#,
        true,
    ),
    (
        r#"{"type": "string", "format": "email"}"#,
        r#""ada""#,
        false,
    ),
    (
        r#"{"type": "string", "format": "hostname"}"#,
        r#""anything""#,
        true,
    ),
    (
        r#"{"type": "string", "minLength": 2, "maxLength": 3}"#,
        r#""abcd""#,
        false,
    ),
    (
        r#"{"type": "string", "minLength": 2, "maxLength": 3}"#,
        r#""abc""#,
        true,
    ),
    // ECMA-262's classes, where Rust's regex and PCRE differ.
    (r#"{"type": "string", "pattern": "^\\d$"}"#, r#""3""#, true),
    (
        r#"{"type": "string", "pattern": "^\\d$"}"#,
        "\"\u{663}\"",
        false,
    ),
    (r#"{"type": "string", "pattern": "^.$"}"#, r#""\r""#, false),
    (r#"{"type": "string", "pattern": "b"}"#, r#""abc""#, true),
    // A string's content of JSON, decoded and held to its schema.
    (CONTENT, r#""{\"a\": 1}""#, true),
    (CONTENT, r#""{}""#, false),
    (CONTENT, r#""a""#, false),
    (
        r#"{"type": "string", "contentMediaType": "text/plain", "contentSchema": {"required": ["a"]}}"#,
        r#""a""#,
        true,
    ),
    (
        r#"{"type": "string", "contentMediaType": "application/cloudevents+json; charset=utf-8",
            "contentSchema": {"required": ["a"]}}"#,
        r#""{}""#,
        false,
    ),
    (
        r#"{"type": "string", "contentMediaType": "text/x+json", "contentSchema": {"required": ["a"]}}"#,
        r#""{}""#,
        true,
    ),
    (
        r#"{"type": "number", "exclusiveMinimum": 1, "exclusiveMaximum": 3}"#,
        "1",
        false,
    ),
    (
        r#"{"type": "number", "exclusiveMinimum": 1, "exclusiveMaximum": 3}"#,
        "3",
        false,
    ),
    (
        r#"{"type": "number", "exclusiveMinimum": 1, "exclusiveMaximum": 3}"#,
        "2",
        true,
    ),
    (r#"{"type": "number", "maximum": 5}"#, "6", false),
    (r#"{"type": "array", "maxItems": 1}"#, "[1, 2]", false),
    (r#"{"type": "array", "uniqueItems": true}"#, "[1, 1]", false),
    (r#"{"type": "array", "uniqueItems": true}"#, "[1, 2]", true),
    (
        r#"{"type": "object", "additionalProperties": false}"#,
        r#"{"a": 1}"#,
        false,
    ),
    (
        r#"{"type": "object", "additionalProperties": {"type": "string"}}"#,
        r#"{"a": 1}"#,
        false,
    ),
    (
        r#"{"type": "object", "additionalProperties": {"type": "string"}}"#,
        r#"{"a": "b"}"#,
        true,
    ),
    (r#"{"allOf": [{"type": "string"}]}"#, "1", false),
];

/// A string whose content is JSON of an object that requires `a`.
const CONTENT: &str = r#"{"type": "string", "contentMediaType": "application/json",
    "contentSchema": {"type": "object", "required": ["a"]}}"#;

/// Verifies: REQ-API-5. Technique: partition and boundary, a value either
/// side of each keyword the validator reads. Oracle: JSON Schema 2020-12
/// Validation, each keyword's meaning.
#[test]
fn an_instance_is_held_to_each_keyword_as_json_schema_means_it() {
    for (schema, value, valid) in INSTANCES {
        let edits: &[Edit] = &[("/components/schemas/case", Some(*schema))];
        let edited = atomos_openapi::read(&broken(edits)).expect("of the profile");
        let case = edited
            .schema("#/components/schemas/case")
            .expect("the case");
        let value = atomos_openapi::json::read(value.as_bytes()).expect("JSON");
        let why =
            super::instances::invalid(&edited, case, &value, &super::instances::Walk::default());
        assert_eq!(why.is_none(), *valid, "{schema} {value}: {why:?}");
    }
}

/// Members of the profile the example has no need of: servers, a token's
/// schemes, a component example, request body and the other parameter
/// locations, and a schema closed by `unevaluatedProperties`.
const EVERY_MEMBER: &[Edit] = &[
    (
        "/servers",
        Some(r#"[{"url": "https://example.org", "description": "The server.", "name": "one"}]"#),
    ),
    (
        "/components/securitySchemes/token",
        Some(
            r#"{"type": "http", "scheme": "bearer", "bearerFormat": "JWT", "description": "A token."}"#,
        ),
    ),
    (
        "/components/examples",
        Some(
            r#"{"ada": {"summary": "Ada.", "description": "A person.", "dataValue": {"name": "ada"},
                "serializedValue": "{}", "externalValue": "ada.json"},
                "old": {"value": {"name": "ada"}}, "none": {"summary": "Nothing."},
                "gone": {"dataValue": {"type": "https://atomos.ts13.de/problems/not-found", "code": "not-found"}}}"#,
        ),
    ),
    (
        "/components/requestBodies",
        Some(
            r##"{"person": {"description": "A person.", "required": true,
                "content": {"application/json": {"schema": {"$ref": "#/components/schemas/person_create"}}}}}"##,
        ),
    ),
    (
        "/paths/~1people/get/parameters/2",
        Some(
            r#"{"name": "c", "in": "cookie", "description": "C.", "schema": {"type": "string", "maxLength": 9}}"#,
        ),
    ),
    (
        "/paths/~1people/get/parameters/3",
        Some(
            r#"{"name": "q", "in": "querystring", "description": "Q.",
                "content": {"application/x-www-form-urlencoded": {"schema": {"type": "object"}}}}"#,
        ),
    ),
    (
        "/components/schemas/person_create/unevaluatedProperties",
        Some("false"),
    ),
    ("/paths/~1people/get/parameters/2/example", Some(r#""c""#)),
    (
        "/paths/~1people/post/parameters",
        Some(
            r#"[{"name": "validate_only", "in": "query", "description": "V.", "schema": {"type": "boolean"}}]"#,
        ),
    ),
    (
        "/components/schemas/person/properties/display_name/default",
        Some(r#""Ada""#),
    ),
    (
        "/paths/~1people/post/requestBody/content/application~1json/examples",
        Some(r##"{"ada": {"$ref": "#/components/examples/ada"}}"##),
    ),
    (
        "/components/responses/not_found/content/application~1problem+json/examples",
        Some(
            r##"{"gone": {"$ref": "#/components/examples/gone"}, "nothing": {"$ref": "#/components/examples/none"}}"##,
        ),
    ),
    (
        "/paths/~1people/get/x-atomos-departure",
        Some(r#"[{"rule": "API-211", "reason": "A reason."}, {"rule": "API-x", "reason": " "}]"#),
    ),
    (
        "/paths/~1people~1{name}/head",
        Some(
            r#"{"operationId": "head_person", "description": "Whether it is.", "responses": {"200": {"description": "It is."}}}"#,
        ),
    ),
];

/// Verifies: REQ-API-2. Technique: partition, each member of the profile
/// the example does not use. Oracle: `OpenAPI` 3.2, whose objects hold them.
#[test]
fn every_member_the_profile_holds_is_read() {
    let document = atomos_openapi::read(&broken(EVERY_MEMBER)).expect("of the profile");
    assert_eq!(document.servers.len(), 1);
    assert_eq!(document.components.examples.len(), 4);
    assert_eq!(document.components.request_bodies.len(), 1);
    let ada = document
        .example(&document.components.examples[0].item)
        .expect("an example");
    assert_eq!(
        ada.value_at.to_string(),
        "/components/examples/ada/dataValue"
    );
    let none = document
        .example(&document.components.examples[2].item)
        .expect("an example");
    assert_eq!(
        (none.value.as_ref(), none.value_at.to_string()),
        (None, "/components/examples/none".to_owned())
    );
    let found: Vec<&str> = lint(&document)
        .iter()
        .map(|violation| violation.rule)
        .collect();
    assert!(
        !found.contains(&"API-010"),
        "every reference resolves: {found:?}"
    );
}

/// A value of each class the profile refuses, the rule it breaks and
/// where it stands.
const REFUSED: &[(Edit, &str, &str)] = &[
    (
        (
            "/components/securitySchemes/basic",
            Some(r#"{"type": "http", "scheme": "basic"}"#),
        ),
        "API-023",
        "/components/securitySchemes/basic/scheme",
    ),
    (
        (
            "/components/securitySchemes/bound",
            Some(r#"{"type": "http", "scheme": "DPoP"}"#),
        ),
        "API-023",
        "/components/securitySchemes/bound/scheme",
    ),
    (
        (
            "/paths/~1people/get/parameters/2",
            Some(
                r#"{"name": "c", "in": "query", "schema": {"type": "string"},
                    "content": {"text/plain": {"schema": {"type": "string"}}}}"#,
            ),
        ),
        "API-010",
        "/paths/~1people/get/parameters/2",
    ),
    (
        (
            "/components/schemas/person_create/unevaluatedProperties",
            Some("1"),
        ),
        "API-010",
        "/components/schemas/person_create/unevaluatedProperties",
    ),
    (
        (
            "/paths/~1people/get/responses/600",
            Some(r#"{"description": "No."}"#),
        ),
        "API-010",
        "/paths/~1people/get/responses/600",
    ),
    (
        ("/components/schemas/name/pattern", Some(r#""(?<=a)b""#)),
        "API-010",
        "/components/schemas/name/pattern",
    ),
    (
        (
            "/components/securitySchemes/scim_token",
            Some(
                r#"{"type": "oauth2", "flows": {"implicit": {"authorizationUrl": "https://a.example/", "scopes": {}}}}"#,
            ),
        ),
        "API-023",
        "/components/securitySchemes/scim_token/flows/implicit",
    ),
    (
        (
            "/components/securitySchemes/scim_token",
            Some(r#"{"type": "oauth2", "flows": {}}"#),
        ),
        "API-023",
        "/components/securitySchemes/scim_token/flows",
    ),
    (
        (
            "/components/securitySchemes/scim_token",
            Some(r#"{"type": "oauth2"}"#),
        ),
        "API-010",
        "/components/securitySchemes/scim_token",
    ),
    (
        (
            "/components/securitySchemes/scim_token",
            Some(
                r#"{"type": "oauth2", "flows": {"clientCredentials": {"tokenUrl": "https://a.example/"}}}"#,
            ),
        ),
        "API-010",
        "/components/securitySchemes/scim_token/flows/clientCredentials",
    ),
    (
        (
            "/components/securitySchemes/scim_token",
            Some(
                r#"{"type": "oauth2", "flows": {"clientCredentials": {"tokenUrl": "https://a.example/", "scopes": {"s": 1}}}}"#,
            ),
        ),
        "API-010",
        "/components/securitySchemes/scim_token/flows/clientCredentials/scopes/s",
    ),
    (
        (
            "/paths/~1people/get/parameters/2",
            Some(
                r#"{"name": "Version", "in": "header", "description": "V.", "schema": {"type": "string", "maxLength": 9}}"#,
            ),
        ),
        "API-1001",
        "/paths/~1people/get/parameters/2/name",
    ),
];

/// Verifies: REQ-API-2, REQ-API-3. Technique: partition, a value of each
/// class the profile refuses. Oracle: the standard's rule for each, at the
/// place the value stands.
#[test]
fn each_value_the_profile_refuses_is_refused_by_its_rule_where_it_stands() {
    for ((pointer, value), rule, at) in REFUSED {
        let found = findings(&broken(&[(*pointer, *value)]));
        assert!(
            found
                .iter()
                .any(|(broken, place)| broken == rule && place.to_string() == *at),
            "{pointer}: {found:?}"
        );
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-API-2, REQ-API-5. Technique: property, a member of
    /// the example set to any small value. Oracle: invariant, the reader
    /// and the lint answer and never panic.
    #[test]
    fn any_edit_of_the_example_is_read_and_judged_without_a_panic(
        at in 0usize..4096,
        text in prop_oneof![Just("null"), Just("1"), Just("\"x\""), Just("[]"), Just("{}"), Just("true")],
    ) {
        let mut value = example();
        let mut places = Vec::new();
        collect(&value, &Pointer::root(), &mut places);
        let place = &places[at % places.len()];
        edited(&mut value, place.steps(), Some(atomos_openapi::json::read(text.as_bytes()).expect("JSON")));
        let _ = broken_rules(value.to_string().as_bytes());
    }
}

/// Every place within `value`, at `at`.
fn collect(value: &Json, at: &Pointer, places: &mut Vec<Pointer>) {
    if !at.steps().is_empty() {
        places.push(at.clone());
    }
    match value {
        Json::Object(members) => members
            .iter()
            .for_each(|(name, item)| collect(item, &at.join(name), places)),
        Json::Array(items) => items
            .iter()
            .enumerate()
            .for_each(|(index, item)| collect(item, &at.join(index), places)),
        _ => {}
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The values a document writes -- its examples, defaults, enumerations and
//! constants -- and an instance held to a schema of the profile, by the
//! JSON Schema 2020-12 meaning of each keyword the profile reads (the
//! standard's API-016, API-300).
//!
//! A `pattern` is ECMA-262's, as JSON Schema 2020-12 asks, read by the
//! document's reader and matched by the workspace's one matcher of that
//! dialect, `atomos-ecmascript-pattern`, within [`PATTERN_STEPS`] steps; a
//! match that takes more is said as the instance's failure, so that no
//! example is called valid against a pattern no match was found for. A
//! string whose `contentMediaType` is JSON, `application/json` or a type of
//! the suffix `+json`, is decoded and held to its
//! `contentSchema`, as JSON Schema 2020-12 (validation, section 8) lets a
//! validator do: so a Server-Sent Event's example is judged by the
//! `CloudEvent` it carries. A chain of `$ref` is followed at most [`DEPTH`]
//! deep and for at most [`STEPS`] schemas.

use std::cell::Cell;
use std::collections::BTreeSet;

use atomos_ecmascript_pattern::Places;
use atomos_openapi::document::{Additional, Document, Format, MediaType, Schema, Type};
use atomos_openapi::json::{Json, Number, Pointer};

use super::context::is_uuid;
use super::{Context, Violation};

/// The most schemas one instance is held to, its references, compositions
/// and members followed: a bound on the breadth of the walk, which a
/// cycle of references through `oneOf` would otherwise make exponential.
const STEPS: usize = 4096;

/// The deepest one instance is followed into a schema and its references.
const DEPTH: usize = 64;

/// The steps of the pattern machine one string's match may take: a
/// thousand times what the longest pattern of the standard's example takes
/// for its longest example.
pub(crate) const PATTERN_STEPS: u64 = 1_000_000;

/// Whether `media` is JSON, by its essence: `application/json`, or a type of
/// the structured syntax suffix `+json` (RFC 6839 section 3.1), whatever its
/// parameters.
fn is_json(media: &str) -> bool {
    let essence = media
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    essence == "application/json"
        || essence
            .split_once('/')
            .is_some_and(|(kind, subtype)| kind == "application" && subtype.ends_with("+json"))
}

/// How far the walk of one instance has gone: the schemas it was held to,
/// and how deep it stands now.
#[derive(Debug, Default)]
pub(crate) struct Walk {
    steps: Cell<usize>,
    depth: Cell<usize>,
}

/// Every value the document writes as data, with its place: each
/// schema's examples, default, enumeration and constant, and each media
/// type's, parameter's and component's example.
pub(crate) fn values(document: &Document) -> Vec<(Pointer, &Json)> {
    let mut found: Vec<(Pointer, &Json)> = Vec::new();
    let mut schemas: Vec<&Schema> = document
        .components
        .schemas
        .iter()
        .flat_map(|named| named.item.every())
        .collect();
    let mut media: Vec<&MediaType> = Vec::new();
    for (item, operation) in document.operations() {
        for parameter in document.parameters(item, operation) {
            schemas.extend(parameter.value_schema().into_iter().flat_map(Schema::every));
            found.extend(
                parameter
                    .example
                    .iter()
                    .map(|example| (parameter.at.join("example"), example)),
            );
        }
        if let Some(body) = operation
            .request_body
            .as_ref()
            .and_then(|body| document.request_body(body))
        {
            media.extend(body.content.iter());
        }
        for named in &operation.responses {
            if let Some(response) = document.response(&named.item) {
                media.extend(response.content.iter());
            }
        }
    }
    for type_of in media {
        schemas.extend(
            type_of
                .schema
                .iter()
                .chain(type_of.item_schema.iter())
                .flat_map(Schema::every),
        );
        found.extend(
            type_of
                .example
                .iter()
                .map(|example| (type_of.at.join("example"), example)),
        );
    }
    for named in &document.components.examples {
        if let Some(example) = document.example(&named.item)
            && let Some(value) = &example.value
        {
            found.push((example.value_at.clone(), value));
        }
    }
    for schema in schemas {
        found.extend(
            schema
                .examples
                .iter()
                .enumerate()
                .map(|(index, example)| (schema.at.join("examples").join(index), example)),
        );
        found.extend(
            schema
                .default
                .iter()
                .map(|value| (schema.at.join("default"), value)),
        );
        found.extend(
            schema
                .constant
                .iter()
                .map(|value| (schema.at.join("const"), value)),
        );
        found.extend(
            schema
                .enumeration
                .iter()
                .flatten()
                .enumerate()
                .map(|(index, value)| (schema.at.join("enum").join(index), value)),
        );
    }
    found.sort_by(|one, other| one.0.cmp(&other.0));
    found.dedup_by(|one, other| one.0 == other.0);
    found
}

/// Every place within `value`, at `at`, of an integer I-JSON does not
/// hold exactly.
pub(crate) fn inexact(value: &Json, at: &Pointer) -> Vec<Pointer> {
    match value {
        Json::Number(number) if !number.is_exact() => vec![at.clone()],
        Json::Array(items) => items
            .iter()
            .enumerate()
            .flat_map(|(index, item)| inexact(item, &at.join(index)))
            .collect(),
        Json::Object(members) => members
            .iter()
            .flat_map(|(name, item)| inexact(item, &at.join(name)))
            .collect(),
        _ => Vec::new(),
    }
}

/// Whether `value` is of `kind`, as JSON Schema reads a type: an integer
/// is a number with no fraction.
fn is_of(value: &Json, kind: Type) -> bool {
    match (kind, value) {
        (Type::Null, Json::Null)
        | (Type::Boolean, Json::Boolean(_))
        | (Type::Number, Json::Number(_))
        | (Type::String, Json::String(_))
        | (Type::Array, Json::Array(_))
        | (Type::Object, Json::Object(_))
        | (Type::Integer, Json::Number(Number::Integer(_))) => true,
        (Type::Integer, Json::Number(Number::Fraction(fraction))) => fraction.fract() == 0.0,
        _ => false,
    }
}

/// Whether `text` has the form of `format`, for the formats whose form
/// atomos's values take: an instant, a day, a UUID, a URI and an address;
/// the others are annotations here.
fn has_form(text: &str, format: Format) -> bool {
    match format {
        Format::DateTime => atomos_timestamp::read(text).is_ok_and(|read| !read.has_suffix()),
        Format::Date => text.len() == 10 && text.parse::<jiff::civil::Date>().is_ok(),
        Format::Uuid => is_uuid(&text.to_ascii_lowercase()),
        Format::Uri => text.split_once(':').is_some_and(|(scheme, _)| {
            scheme.starts_with(|first: char| first.is_ascii_alphabetic())
                && scheme
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte))
        }),
        Format::Email | Format::IdnEmail => text
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.')),
        _ => true,
    }
}

/// Why `value` is not valid against `schema` of `document`, if it is not:
/// the first keyword it fails, at its place within the value.
pub(crate) fn invalid(
    document: &Document,
    schema: &Schema,
    value: &Json,
    steps: &Walk,
) -> Option<String> {
    steps.steps.set(steps.steps.get() + 1);
    if steps.steps.get() > STEPS {
        return Some(format!(
            "a schema whose references and compositions hold it to more than {STEPS} schemas"
        ));
    }
    let depth = steps.depth.get();
    if depth > DEPTH {
        return Some(format!("a schema nested deeper than {DEPTH} references"));
    }
    steps.depth.set(depth + 1);
    let why = held(document, schema, value, steps);
    steps.depth.set(depth);
    why
}

/// Why `value` is not valid against `schema` itself, its reference
/// followed: [`invalid`]'s work, one step deeper.
fn held(document: &Document, schema: &Schema, value: &Json, steps: &Walk) -> Option<String> {
    if let Some(target) = &schema.reference {
        let Some(referred) = document.schema(target) else {
            return Some(format!("$ref {target}, which the document does not hold"));
        };
        if let Some(why) = invalid(document, referred, value, steps) {
            return Some(why);
        }
    }
    if !schema.types.is_empty() && !schema.types.iter().any(|kind| is_of(value, *kind)) {
        let types: Vec<&str> = schema.types.iter().map(|kind| kind.word()).collect();
        return Some(format!(
            "{} where the type is {}",
            value.kind(),
            types.join(" or ")
        ));
    }
    if let Some(values) = &schema.enumeration
        && !values.contains(value)
    {
        return Some(format!("{value}, which the enum does not list"));
    }
    if let Some(constant) = &schema.constant
        && constant != value
    {
        return Some(format!("{value} where the const is {constant}"));
    }
    match value {
        Json::String(text) => {
            string(schema, text).or_else(|| content(document, schema, text, steps))
        }
        Json::Number(number) => number_of(schema, *number),
        Json::Array(items) => array(document, schema, items, steps),
        Json::Object(members) => object(document, schema, members, steps),
        Json::Null | Json::Boolean(_) => None,
    }
    .or_else(|| composed(document, schema, value, steps))
}

/// Why the string `text` fails `schema`'s keywords of a string.
fn string(schema: &Schema, text: &str) -> Option<String> {
    let length = u64::try_from(text.chars().count()).unwrap_or(u64::MAX);
    if schema.min_length.is_some_and(|least| length < least)
        || schema.max_length.is_some_and(|most| length > most)
    {
        return Some(format!(
            "a string of {length} characters, outside its bounds"
        ));
    }
    if let Some(format) = schema.format
        && !has_form(text, format)
    {
        return Some(format!("\"{text}\", not of the format {}", format.word()));
    }
    let pattern = schema.pattern.as_ref()?;
    let source = pattern.source();
    let mut left = PATTERN_STEPS;
    match pattern.finds(text, &mut left, &mut Places::new()) {
        None => Some(format!(
            "\"{text}\", which the pattern {source} was not matched against within {PATTERN_STEPS} steps"
        )),
        Some(found) => {
            (!found).then(|| format!("\"{text}\", which the pattern {source} does not match"))
        }
    }
}

/// Why the JSON `text` carries fails `schema`'s `contentSchema`, where its
/// `contentMediaType` is JSON.
fn content(document: &Document, schema: &Schema, text: &str, steps: &Walk) -> Option<String> {
    let inner = schema.content_schema.as_deref()?;
    let media = schema
        .content_media_type
        .as_deref()
        .filter(|media| is_json(media))?;
    match atomos_openapi::json::read(text.as_bytes()) {
        Err(malformed) => Some(format!(
            "a string that is no JSON ({}), where its contentMediaType is {media}",
            malformed.why
        )),
        Ok(decoded) => invalid(document, inner, &decoded, steps)
            .map(|why| format!("its content, {media}: {why}")),
    }
}

/// Why `number` fails `schema`'s bounds.
fn number_of(schema: &Schema, number: Number) -> Option<String> {
    let value = number.value();
    let below = schema.minimum.is_some_and(|least| value < least.value())
        || schema
            .exclusive_minimum
            .is_some_and(|least| value <= least.value());
    let above = schema.maximum.is_some_and(|most| value > most.value())
        || schema
            .exclusive_maximum
            .is_some_and(|most| value >= most.value());
    (below || above).then(|| format!("{number}, outside its bounds"))
}

/// Why `items` fail `schema`'s keywords of an array.
fn array(document: &Document, schema: &Schema, items: &[Json], steps: &Walk) -> Option<String> {
    let count = u64::try_from(items.len()).unwrap_or(u64::MAX);
    if schema.min_items.is_some_and(|least| count < least)
        || schema.max_items.is_some_and(|most| count > most)
    {
        return Some(format!("an array of {count} items, outside its bounds"));
    }
    if schema.unique_items {
        let written: BTreeSet<String> = items.iter().map(ToString::to_string).collect();
        if written.len() != items.len() {
            return Some("an array that names an item twice".to_owned());
        }
    }
    let each = schema.items.as_deref()?;
    items.iter().enumerate().find_map(|(index, item)| {
        invalid(document, each, item, steps).map(|why| format!("item {index}: {why}"))
    })
}

/// Why `members` fail `schema`'s keywords of an object.
fn object(
    document: &Document,
    schema: &Schema,
    members: &[(String, Json)],
    steps: &Walk,
) -> Option<String> {
    if let Some(absent) = schema
        .required
        .iter()
        .find(|required| !members.iter().any(|(name, _)| name == *required))
    {
        return Some(format!("no member \"{absent}\", which is required"));
    }
    for (name, value) in members {
        let property = schema.properties.iter().find(|named| named.name == *name);
        let why = match (property, &schema.additional_properties) {
            (Some(property), _) => invalid(document, &property.item, value, steps),
            (None, Some(Additional::Allowed(false))) => {
                Some("a member the schema does not name, which it closes".to_owned())
            }
            (None, Some(Additional::Schema(each))) => invalid(document, each, value, steps),
            (None, _) => None,
        };
        if let Some(why) = why {
            return Some(format!("member \"{name}\": {why}"));
        }
    }
    None
}

/// Why `value` fails `schema`'s compositions.
fn composed(document: &Document, schema: &Schema, value: &Json, steps: &Walk) -> Option<String> {
    if let Some(why) = schema
        .all_of
        .iter()
        .find_map(|part| invalid(document, part, value, steps))
    {
        return Some(why);
    }
    if schema.one_of.is_empty() {
        return None;
    }
    let valid = schema
        .one_of
        .iter()
        .filter(|branch| invalid(document, branch, value, steps).is_none())
        .count();
    (valid != 1).then(|| format!("a value {valid} branches of oneOf hold, not exactly one"))
}

/// API-016: every example valid, and every body's schema with one.
pub(crate) fn examples(context: &Context<'_>) -> Vec<Violation> {
    let document = context.document;
    let mut found = Vec::new();
    let mut said = |at: Pointer, why: String| {
        found.push(super::checks::violation(
            "API-016",
            &at,
            "an example valid against its schema",
            why,
            "mend the example, or the schema it is to hold to",
        ));
    };
    for schema in document
        .components
        .schemas
        .iter()
        .flat_map(|named| named.item.every())
    {
        for (index, example) in schema.examples.iter().enumerate() {
            if let Some(why) = invalid(document, schema, example, &Walk::default()) {
                said(schema.at.join("examples").join(index), why);
            }
        }
    }
    let mut media: Vec<&MediaType> = Vec::new();
    for (_, operation) in &context.operations {
        if let Some(body) = operation
            .request_body
            .as_ref()
            .and_then(|body| document.request_body(body))
        {
            media.extend(body.content.iter());
        }
        for named in &operation.responses {
            media.extend(
                document
                    .response(&named.item)
                    .into_iter()
                    .flat_map(|response| response.content.iter()),
            );
        }
    }
    media.sort_by(|one, other| one.at.cmp(&other.at));
    media.dedup_by(|one, other| one.at == other.at);
    for type_of in media {
        let Some(schema) = type_of.schema.as_ref().or(type_of.item_schema.as_ref()) else {
            continue;
        };
        let written = type_of
            .example
            .iter()
            .map(|example| (type_of.at.join("example"), example))
            .chain(
                type_of
                    .examples
                    .iter()
                    .filter_map(|named| document.example(&named.item))
                    .filter_map(|example| {
                        example
                            .value
                            .as_ref()
                            .map(|value| (example.value_at.clone(), value))
                    }),
            );
        for (at, example) in written {
            if let Some(why) = invalid(document, schema, example, &Walk::default()) {
                said(at, why);
            }
        }
    }
    for name in context.requests.iter().chain(context.responses.iter()) {
        if let Some(schema) = context.schema(name)
            && schema.examples.is_empty()
        {
            found.push(super::checks::violation(
                "API-016",
                &schema.at.join("examples"),
                "at least one example of the body's schema",
                "none",
                "give the schema an example a reader and the fuzzing start from",
            ));
        }
    }
    found
}

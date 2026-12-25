// SPDX-License-Identifier: Apache-2.0

//! The request schemas derived from a kind's resource schema (the
//! standard's API-306), and the closed enumerations of a request held to
//! the open ones of the response (API-1006).
//!
//! **`<kind>_create`** is the resource schema without its `readOnly`
//! members, at every depth, closed, requiring what the resource requires
//! and does not mark `readOnly`; **`<kind>_update`** the same members,
//! closed at every depth, nothing required, `null` added to the type of
//! every member that has a default or may be absent and to no other, a
//! list's items in the create schema's form. An extensible enumeration of
//! the resource -- its values in `examples` -- is a closed `enum` of the
//! same values in both. A member that refers to a component by `$ref`
//! keeps the reference: the profile has no type to add `null` to there.
//!
//! The derivation is computed afresh and compared with the document's two
//! schemas by their shape: the members, their types and references, what
//! is required, what is closed, and the enumerations' values.

use std::collections::{BTreeMap, BTreeSet};

use atomos_openapi::document::{Additional, Schema, Type};
use atomos_openapi::json::{Json, Pointer};

use super::checks::violation;
use super::context::EXTENSIBLE_MARKER;
use super::{Context, Violation};

/// Which request schema is derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// `<kind>_create`.
    Create,
    /// `<kind>_update`.
    Update,
}

impl Form {
    /// The suffix of the component's name.
    fn suffix(self) -> &'static str {
        match self {
            Self::Create => "_create",
            Self::Update => "_update",
        }
    }
}

/// What the comparison reads of a schema.
#[derive(Debug, Clone, PartialEq, Default)]
struct Shape {
    types: BTreeSet<Type>,
    reference: Option<String>,
    closed: bool,
    required: BTreeSet<String>,
    members: BTreeMap<String, Shape>,
    items: Option<Box<Shape>>,
    values: Option<Vec<Json>>,
    one_of: bool,
}

/// Whether `schema` is an object of named members.
fn is_object(schema: &Schema) -> bool {
    schema.reference.is_none()
        && (schema.types.contains(&Type::Object) || !schema.properties.is_empty())
}

/// The shape of a schema as the document writes it.
fn written(schema: &Schema) -> Shape {
    Shape {
        types: schema.types.iter().copied().collect(),
        reference: schema.reference.clone(),
        closed: schema.additional_properties == Some(Additional::Allowed(false))
            || schema.unevaluated_properties == Some(false),
        required: schema.required.iter().cloned().collect(),
        members: schema
            .properties
            .iter()
            .map(|named| (named.name.clone(), written(&named.item)))
            .collect(),
        items: schema
            .items
            .as_deref()
            .map(|items| Box::new(written(items))),
        values: schema.enumeration.clone(),
        one_of: !schema.one_of.is_empty(),
    }
}

/// The values of the resource's enumeration, open or closed.
fn values(schema: &Schema) -> Option<Vec<Json>> {
    let extensible = schema
        .description
        .as_deref()
        .is_some_and(|description| description.starts_with(EXTENSIBLE_MARKER));
    if extensible {
        Some(schema.examples.clone())
    } else {
        schema.enumeration.clone()
    }
}

/// The shape `form` derives from the resource's schema `schema`.
fn derive(schema: &Schema, form: Form) -> Shape {
    let members: BTreeMap<String, Shape> = schema
        .properties
        .iter()
        .filter(|named| !named.item.read_only)
        .map(|named| {
            let mut member = derive(&named.item, form);
            let optional = !schema.required.contains(&named.name) || named.item.default.is_some();
            if form == Form::Update && optional && !member.types.is_empty() {
                member.types.insert(Type::Null);
            }
            (named.name.clone(), member)
        })
        .collect();
    let required = match form {
        Form::Create => schema
            .required
            .iter()
            .filter(|name| members.contains_key(*name))
            .cloned()
            .collect(),
        Form::Update => BTreeSet::new(),
    };
    Shape {
        types: schema.types.iter().copied().collect(),
        reference: schema.reference.clone(),
        closed: is_object(schema),
        required,
        members,
        items: schema
            .items
            .as_deref()
            .map(|items| Box::new(derive(items, Form::Create))),
        values: values(schema),
        one_of: form == Form::Create && !schema.one_of.is_empty(),
    }
}

/// The first place `found` differs from `expected`, at `at`: the rule it
/// breaks, what was expected and what was found.
fn differs(
    expected: &Shape,
    found: &Shape,
    at: &Pointer,
) -> Option<(&'static str, Pointer, String, String)> {
    let words = |types: &BTreeSet<Type>| {
        types
            .iter()
            .map(|kind| kind.word())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let names = |set: &mut dyn Iterator<Item = &String>| {
        set.map(String::as_str).collect::<Vec<_>>().join(", ")
    };
    if expected.values != found.values {
        let said = |values: &Option<Vec<Json>>| {
            values.as_ref().map_or_else(
                || "no enum".to_owned(),
                |values| {
                    format!(
                        "enum [{}]",
                        values
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                },
            )
        };
        return Some((
            "API-1006",
            at.join("enum"),
            said(&expected.values),
            said(&found.values),
        ));
    }
    let pairs: [(bool, &str, String, String); 6] = [
        (
            expected.types != found.types,
            "type",
            words(&expected.types),
            words(&found.types),
        ),
        (
            expected.reference != found.reference,
            "$ref",
            expected.reference.clone().unwrap_or_default(),
            found.reference.clone().unwrap_or_default(),
        ),
        (
            expected.closed != found.closed,
            "additionalProperties",
            format!("closed: {}", expected.closed),
            format!("closed: {}", found.closed),
        ),
        (
            expected.required != found.required,
            "required",
            names(&mut expected.required.iter()),
            names(&mut found.required.iter()),
        ),
        (
            expected.members.keys().ne(found.members.keys()),
            "properties",
            names(&mut expected.members.keys()),
            names(&mut found.members.keys()),
        ),
        (
            expected.one_of != found.one_of,
            "oneOf",
            format!("oneOf: {}", expected.one_of),
            format!("oneOf: {}", found.one_of),
        ),
    ];
    if let Some((_, keyword, wanted, was)) = pairs.into_iter().find(|(differ, ..)| *differ) {
        return Some((
            "API-306",
            at.join(keyword),
            format!("[{wanted}]"),
            format!("[{was}]"),
        ));
    }
    for (name, member) in &expected.members {
        if let Some(difference) = found
            .members
            .get(name)
            .and_then(|other| differs(member, other, &at.join("properties").join(name)))
        {
            return Some(difference);
        }
    }
    match (&expected.items, &found.items) {
        (Some(expected), Some(found)) => differs(expected, found, &at.join("items")),
        (None, None) => None,
        _ => Some((
            "API-306",
            at.join("items"),
            "the resource's items".to_owned(),
            "other items".to_owned(),
        )),
    }
}

/// API-306, API-1006: every request schema of a kind is its derivation.
pub(crate) fn derived(context: &Context<'_>) -> Vec<Violation> {
    let mut found = Vec::new();
    for (name, schema) in context.own() {
        let Some((kind, form)) = [Form::Create, Form::Update]
            .into_iter()
            .find_map(|form| name.strip_suffix(form.suffix()).map(|kind| (kind, form)))
        else {
            continue;
        };
        let Some(resource) = context.schema(kind) else {
            found.push(violation(
                "API-306",
                &schema.at,
                format!("the resource schema {kind} it is derived from"),
                "none",
                "derive the request schemas from the kind's one resource schema",
            ));
            continue;
        };
        if let Some((rule, at, expected, was)) =
            differs(&derive(resource, form), &written(schema), &schema.at)
        {
            found.push(violation(
                rule,
                &at,
                format!("{expected}, as {kind}'s resource schema derives it"),
                was,
                "generate the request schemas from the resource schema; never write them by hand",
            ));
        }
    }
    found
}

// SPDX-License-Identifier: Apache-2.0

//! What the checks read of a document beside its model: which operations
//! are the native API's, which components are the bodies of requests and of
//! responses, which are a kind's resource schema, which another
//! specification's envelope, and the shape of each path.

use std::collections::BTreeSet;

use atomos_openapi::document::{
    Document, MediaType, Method, Operation, PathItem, SCHEMAS, Schema, Status,
};
use atomos_openapi::json::Pointer;

/// The paths a native API serves that are no resource of it: the
/// description itself and the API catalogue (the standard's API-017).
pub(crate) const DISCOVERY: [&str; 2] = ["/openapi.json", "/.well-known/api-catalog"];

/// Zalando's marker of an extensible enumeration, which its description
/// begins with (the standard's API-1006).
pub(crate) const EXTENSIBLE_MARKER: &str = "[Extensible enum]";

/// The tag kind that marks a dialect's operations (the standard's
/// API-1300).
pub(crate) const DIALECT: &str = "dialect";

/// The shape of a path of the resource model (the standard's API-101,
/// API-104, API-107).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Shape<'a> {
    /// The collections, outermost first.
    pub(crate) collections: Vec<&'a str>,
    /// Whether it ends in a resource's name, `{name}`; where it does not,
    /// it names its last collection, or a singleton ([`Context::singleton`]).
    pub(crate) item: bool,
    /// The custom method's verb, after `:`.
    pub(crate) verb: Option<&'a str>,
}

/// Whether `segment` is a template, `{name}`.
pub(crate) fn is_template(segment: &str) -> bool {
    segment.len() > 2 && segment.starts_with('{') && segment.ends_with('}')
}

/// The shape of `path`, where it is one of the resource model:
/// collections and names in turn, a singleton after a name, and a custom
/// method's verb after the last segment.
pub(crate) fn shape(path: &str) -> Option<Shape<'_>> {
    let rest = path.strip_prefix('/')?;
    let (rest, verb) = match rest.rsplit_once(':') {
        Some((rest, verb)) if !verb.contains('/') => (rest, Some(verb)),
        _ => (rest, None),
    };
    let segments: Vec<&str> = rest.split('/').collect();
    let mut shape = Shape {
        collections: Vec::new(),
        item: false,
        verb,
    };
    for (index, segment) in segments.iter().enumerate() {
        if segment.is_empty() || segment.contains(['{', '}']) && !is_template(segment) {
            return None;
        }
        match (index % 2, is_template(segment)) {
            (0, false) => {
                shape.collections.push(segment);
                shape.item = false;
            }
            (1, true) => shape.item = true,
            _ => return None,
        }
    }
    Some(shape)
}

/// Whether `text` is a UUID in its lowercase canonical form, `8-4-4-4-12`
/// hexadecimal digits (RFC 9562).
pub(crate) fn is_uuid(text: &str) -> bool {
    let groups: Vec<&str> = text.split('-').collect();
    groups.len() == 5
        && groups.iter().zip([8, 4, 4, 4, 12]).all(|(group, length)| {
            group.len() == length
                && group
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

/// Whether `path` and `method` are open without a credential (the
/// standard's API-1101): `GET /`, the description and the API catalogue.
pub(crate) fn is_open(path: &str, method: Method) -> bool {
    method == Method::Get && (path == "/" || DISCOVERY.contains(&path))
}

/// The component a `$ref` names, by its name.
pub(crate) fn component(schema: &Schema) -> Option<&str> {
    schema.reference.as_deref()?.strip_prefix(SCHEMAS)
}

/// A document, and what the checks read of it.
#[derive(Debug)]
pub(crate) struct Context<'a> {
    /// The document.
    pub(crate) document: &'a Document,
    /// The native API's operations, with their path items: every one but
    /// a dialect's.
    pub(crate) operations: Vec<(&'a PathItem, &'a Operation)>,
    /// Every operation, a dialect's among them: Security, Behaviour under
    /// load and Observability bind a dialect wholly (the standard's
    /// API-1302).
    pub(crate) every: Vec<(&'a PathItem, &'a Operation)>,
    /// The components a request's body is.
    pub(crate) requests: BTreeSet<&'a str>,
    /// The components a successful response's JSON body is.
    pub(crate) responses: BTreeSet<&'a str>,
    /// The kinds: the components a `GET` of a resource answers with.
    pub(crate) kinds: BTreeSet<&'a str>,
    /// The components that are another specification's envelope: an event
    /// stream's item, Server-Sent Events' fields, and the component its
    /// `data`'s content is held to, `CloudEvents`' attributes.
    pub(crate) foreign: BTreeSet<&'a str>,
    /// The schemas written in place in a body of the native API's
    /// operations, a request's or a response's, referring to no component.
    pub(crate) inline: Vec<&'a Schema>,
    /// Those of them that are a request's body.
    pub(crate) inline_requests: Vec<&'a Schema>,
    /// The components only a dialect's operations reach: its RFC's own
    /// schemas, which the native API's rules do not judge.
    pub(crate) dialect: BTreeSet<&'a str>,
    /// The schemas of a dialect's bodies, a request's and a response's, a
    /// component referred to as the component, each with whether it is a
    /// request's.
    pub(crate) dialect_bodies: Vec<(bool, &'a Schema)>,
}

/// The schemas of `operation`'s bodies, each with whether it is a
/// request's: its request body's media types' and its responses'.
fn bodies<'a>(document: &'a Document, operation: &'a Operation) -> Vec<(bool, &'a Schema)> {
    let mut bodies: Vec<(bool, &Schema)> = operation
        .request_body
        .as_ref()
        .and_then(|body| document.request_body(body))
        .into_iter()
        .flat_map(|body| body.content.iter())
        .filter_map(|media| media.schema.as_ref())
        .map(|schema| (true, schema))
        .collect();
    bodies.extend(
        document
            .answers(operation)
            .flat_map(|(_, response)| response.content.iter())
            .flat_map(|media| media.schema.iter().chain(media.item_schema.iter()))
            .map(|schema| (false, schema)),
    );
    bodies
}

/// Every schema within `root` and within each component it reaches by
/// `$ref`, at any depth: what a value held to `root` may hold.
pub(crate) fn reachable<'a>(document: &'a Document, root: &'a Schema) -> Vec<&'a Schema> {
    let mut schemas = root.every();
    for name in reached(document, std::iter::once(root)) {
        if let Some(component) = document.schema(&format!("{SCHEMAS}{name}")) {
            schemas.extend(component.every());
        }
    }
    schemas
}

/// Whether `at` lies within one of the components `names`.
pub(crate) fn within(at: &Pointer, names: &BTreeSet<&str>) -> bool {
    matches!(at.steps(), [components, schemas, name, ..]
        if components == "components" && schemas == "schemas" && names.contains(name.as_str()))
}

/// `schemas` each once, by its place, in the order of their places.
fn distinct(mut schemas: Vec<&Schema>) -> Vec<&Schema> {
    schemas.sort_by(|one, other| one.at.cmp(&other.at));
    schemas.dedup_by(|one, other| one.at == other.at);
    schemas
}

/// The properties of every schema within `schemas`, each with its name.
fn properties<'a>(schemas: impl Iterator<Item = &'a Schema>) -> Vec<(&'a str, &'a Schema)> {
    schemas
        .flat_map(Schema::every)
        .flat_map(|schema| {
            schema
                .properties
                .iter()
                .map(|named| (named.name.as_str(), &named.item))
        })
        .collect()
}

/// The components `roots` refer to, and those they refer to in turn, at
/// any depth.
fn reached<'a>(
    document: &'a Document,
    roots: impl Iterator<Item = &'a Schema>,
) -> BTreeSet<&'a str> {
    let mut reached: BTreeSet<&str> = BTreeSet::new();
    let mut walk: Vec<&Schema> = roots.collect();
    while let Some(schema) = walk.pop() {
        for name in schema.every().into_iter().filter_map(component) {
            if reached.insert(name)
                && let Some(next) = document.schema(&format!("{SCHEMAS}{name}"))
            {
                walk.push(next);
            }
        }
    }
    reached
}

impl<'a> Context<'a> {
    /// What the checks read of `document`.
    pub(crate) fn new(document: &'a Document) -> Self {
        let dialects: BTreeSet<&str> = document
            .tags
            .iter()
            .filter(|tag| tag.kind.as_deref() == Some(DIALECT))
            .map(|tag| tag.name.as_str())
            .collect();
        let every: Vec<(&PathItem, &Operation)> = document.operations().collect();
        let operations: Vec<(&PathItem, &Operation)> = every
            .iter()
            .copied()
            .filter(|(_, operation)| {
                !operation
                    .tags
                    .iter()
                    .any(|tag| dialects.contains(tag.as_str()))
            })
            .collect();
        let mut context = Self {
            document,
            operations,
            every,
            requests: BTreeSet::new(),
            responses: BTreeSet::new(),
            kinds: BTreeSet::new(),
            foreign: BTreeSet::new(),
            inline: Vec::new(),
            inline_requests: Vec::new(),
            dialect: BTreeSet::new(),
            dialect_bodies: Vec::new(),
        };
        context.divide();
        for (item, operation) in context.operations.clone() {
            if let Some(body) = operation
                .request_body
                .as_ref()
                .and_then(|body| document.request_body(body))
            {
                for media in &body.content {
                    context
                        .requests
                        .extend(media.schema.as_ref().and_then(component));
                }
            }
            for (status, response) in document.answers(operation) {
                if !matches!(status, Status::Code(200..=299)) {
                    continue;
                }
                for media in &response.content {
                    if let Some(name) = media.schema.as_ref().and_then(component) {
                        context.responses.insert(name);
                        let gets_item = operation.method == Method::Get
                            && shape(&item.path)
                                .is_some_and(|shape| shape.item && shape.verb.is_none());
                        if gets_item {
                            context.kinds.insert(name);
                        }
                    }
                    context.envelope(media);
                }
            }
        }
        context
    }

    /// The bodies of the native API written in place, and the components
    /// only a dialect's operations reach, with the dialect's bodies.
    fn divide(&mut self) {
        let document = self.document;
        let native: Vec<(bool, &Schema)> = self
            .operations
            .iter()
            .flat_map(|&(_, operation)| bodies(document, operation))
            .collect();
        for (request, schema) in &native {
            if component(schema).is_none() {
                self.inline.push(schema);
                if *request {
                    self.inline_requests.push(schema);
                }
            }
        }
        let parameters = |operations: &[(&'a PathItem, &'a Operation)]| -> Vec<&'a Schema> {
            operations
                .iter()
                .flat_map(|&(item, operation)| document.parameters(item, operation))
                .filter_map(|parameter| parameter.value_schema())
                .collect()
        };
        let dialect_operations: Vec<(&PathItem, &Operation)> = self
            .every
            .iter()
            .copied()
            .filter(|(_, operation)| {
                !self
                    .operations
                    .iter()
                    .any(|(_, native)| std::ptr::eq(*native, *operation))
            })
            .collect();
        let reached_natively = reached(
            document,
            native
                .iter()
                .map(|(_, schema)| *schema)
                .chain(parameters(&self.operations)),
        );
        let dialect_bodies: Vec<(bool, &Schema)> = dialect_operations
            .iter()
            .flat_map(|&(_, operation)| bodies(document, operation))
            .collect();
        self.dialect = reached(
            document,
            dialect_bodies
                .iter()
                .map(|(_, schema)| *schema)
                .chain(parameters(&dialect_operations)),
        )
        .difference(&reached_natively)
        .copied()
        .collect();
        self.dialect_bodies = dialect_bodies
            .into_iter()
            .map(|(request, schema)| (request, document.resolved(schema)))
            .collect();
    }

    /// The components of an event stream's envelope `media` names: its
    /// item's, and the one its `data`'s content is held to.
    fn envelope(&mut self, media: &'a MediaType) {
        let Some(item) = media.item_schema.as_ref() else {
            return;
        };
        self.foreign.extend(component(item));
        let data = self
            .document
            .resolved(item)
            .properties
            .iter()
            .find(|named| named.name == "data")
            .and_then(|named| named.item.content_schema.as_deref())
            .and_then(component);
        self.foreign.extend(data);
    }

    /// The component schema `name`, where the document holds it.
    pub(crate) fn schema(&self, name: &str) -> Option<&'a Schema> {
        self.document
            .components
            .schemas
            .iter()
            .find(|named| named.name == name)
            .map(|named| &named.item)
    }

    /// Every component of the document's own -- not another
    /// specification's envelope -- with its name.
    pub(crate) fn own(&self) -> impl Iterator<Item = (&'a str, &'a Schema)> + '_ {
        self.document
            .components
            .schemas
            .iter()
            .filter(|named| {
                !self.foreign.contains(named.name.as_str())
                    && !self.dialect.contains(named.name.as_str())
            })
            .map(|named| (named.name.as_str(), &named.item))
    }

    /// Every member of every schema of the document's own, with its name
    /// and its schema: the properties of each component and of every
    /// schema within it.
    pub(crate) fn members(&self) -> Vec<(&'a str, &'a Schema)> {
        properties(
            self.own()
                .map(|(_, schema)| schema)
                .chain(self.inline.iter().copied()),
        )
    }

    /// Every member a request or a response carries, a dialect's among
    /// them -- Security binds a dialect wholly (the standard's API-1302) --:
    /// [`members`](Self::members), and those of the dialect's components and
    /// of its bodies written in place.
    pub(crate) fn every_member(&self) -> Vec<(&'a str, &'a Schema)> {
        let mut members = self.members();
        members.extend(properties(
            self.dialect
                .iter()
                .filter_map(|name| self.schema(name))
                .chain(self.dialect_bodies.iter().map(|(_, schema)| *schema)),
        ));
        members
    }

    /// Every schema a request's body is held to, a dialect's among them --
    /// Behaviour under load binds a dialect wholly (API-1302) --: the
    /// native API's [`request_schemas`](Self::request_schemas), and every
    /// schema within a dialect's request bodies.
    pub(crate) fn every_request_schema(&self) -> Vec<&'a Schema> {
        let mut schemas = self.request_schemas();
        schemas.extend(
            self.dialect_bodies
                .iter()
                .filter(|(request, _)| *request)
                .flat_map(|(_, schema)| reachable(self.document, schema)),
        );
        distinct(schemas)
    }

    /// The members of `name`'s component and of every schema within it.
    pub(crate) fn members_of(&self, name: &str) -> Vec<(&'a str, &'a Schema)> {
        self.schema(name).map_or_else(Vec::new, |schema| {
            schema
                .every()
                .into_iter()
                .flat_map(|schema| {
                    schema
                        .properties
                        .iter()
                        .map(|named| (named.name.as_str(), &named.item))
                })
                .collect()
        })
    }

    /// Every schema of the native API's requests -- the components they are
    /// and the schemas written in place --, of every schema within them, and
    /// of every component they reach by `$ref` at any depth: what a request
    /// may carry.
    pub(crate) fn request_schemas(&self) -> Vec<&'a Schema> {
        distinct(
            self.requests
                .iter()
                .filter_map(|name| self.schema(name))
                .chain(self.inline_requests.iter().copied())
                .flat_map(|schema| reachable(self.document, schema))
                .collect(),
        )
    }

    /// Every schema of the native API's successful responses -- the
    /// components they are, but another specification's envelope -- and
    /// of every component they reach by `$ref` at any depth, but those a
    /// request reaches: a component a request reaches is the request's,
    /// closed and closed in its enumerations, as the standard's API-306
    /// derives a request's schemas, at every depth, from the resource
    /// schema.
    pub(crate) fn response_schemas(&self) -> Vec<&'a Schema> {
        let roots: Vec<&Schema> = self
            .requests
            .iter()
            .filter_map(|name| self.schema(name))
            .chain(self.inline_requests.iter().copied())
            .collect();
        let mut requested = reached(self.document, roots.into_iter());
        requested.extend(self.requests.iter().copied());
        distinct(
            self.responses
                .iter()
                .filter(|name| !requested.contains(*name) && !self.foreign.contains(*name))
                .filter_map(|name| self.schema(name))
                .flat_map(|schema| reachable(self.document, schema))
                .filter(|schema| !within(&schema.at, &requested))
                .collect(),
        )
    }

    /// Every media type of every response of every operation, a
    /// dialect's among them, with its response's status and the operation.
    pub(crate) fn contents(&self) -> Vec<(&'a PathItem, &'a Operation, Status, &'a MediaType)> {
        let mut contents = Vec::new();
        for (item, operation) in &self.every {
            for (status, response) in self.document.answers(operation) {
                for media in &response.content {
                    contents.push((*item, *operation, status, media));
                }
            }
        }
        contents
    }

    /// The statuses `operation` lists.
    pub(crate) fn statuses(operation: &Operation) -> BTreeSet<Status> {
        operation
            .responses
            .iter()
            .filter_map(|named| named.name.parse::<u16>().ok().map(Status::Code))
            .collect()
    }

    /// Whether `path` names a singleton: a segment after a resource's name
    /// that no path of the document names a resource of (the standard's
    /// API-104).
    pub(crate) fn singleton(&self, path: &str) -> bool {
        let below = format!("{path}/{{");
        shape(path)
            .is_some_and(|shape| !shape.item && shape.verb.is_none() && shape.collections.len() > 1)
            && !self
                .document
                .paths
                .iter()
                .any(|item| item.path.starts_with(&below))
    }
}

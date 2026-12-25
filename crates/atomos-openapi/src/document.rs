// SPDX-License-Identifier: Apache-2.0

//! The typed model of an `OpenAPI` 3.2 document of the atomos profile: the
//! objects of the `OpenAPI` Specification 3.2 and the keywords of JSON Schema
//! 2020-12 that the atomos API Standard's rules use, and nothing they
//! refuse. What the standard forbids has no field to be written in -- a
//! webhook, a callback, a `PUT` or an `OPTIONS` operation, a
//! `discriminator`, an API key or an OAuth 2.0 flow but the
//! client-credentials grant, a `format: duration`, an extension it does
//! not name, a pattern no ECMA-262 matcher reads -- so that the reader
//! refuses it where it stands
//! ([`crate::read`]).
//!
//! Every object keeps the place it was read at, a JSON Pointer
//! ([`Pointer`]), so that a finding about it names that place.

use std::fmt;

use atomos_ecmascript_pattern::Pattern;

use crate::json::{Json, Number, Pointer};

/// A document: the `OpenAPI` Object.
#[derive(Debug, Clone, PartialEq)]
pub struct Document {
    /// `openapi`: the version of the specification it is written to.
    pub openapi: String,
    /// `info`.
    pub info: Info,
    /// `servers`.
    pub servers: Vec<Server>,
    /// `paths`, in their written order.
    pub paths: Vec<PathItem>,
    /// `components`.
    pub components: Components,
    /// `security`: the requirements every operation has unless it says
    /// its own; none where the document does not say them.
    pub security: Option<Vec<SecurityRequirement>>,
    /// `tags`.
    pub tags: Vec<Tag>,
}

/// The Info Object, with the standard's two extensions of Zalando's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// Where it is.
    pub at: Pointer,
    /// `title`.
    pub title: String,
    /// `summary`.
    pub summary: Option<String>,
    /// `description`.
    pub description: Option<String>,
    /// `contact`.
    pub contact: Option<Contact>,
    /// `license`.
    pub license: Option<License>,
    /// `version`.
    pub version: String,
    /// `x-api-id`.
    pub api_id: Option<String>,
    /// `x-audience`.
    pub audience: Option<String>,
}

/// The Contact Object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    /// Where it is.
    pub at: Pointer,
    /// `name`.
    pub name: Option<String>,
    /// `url`.
    pub url: Option<String>,
    /// `email`.
    pub email: Option<String>,
}

/// The License Object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct License {
    /// Where it is.
    pub at: Pointer,
    /// `name`.
    pub name: String,
    /// `identifier`: an SPDX licence expression.
    pub identifier: Option<String>,
    /// `url`.
    pub url: Option<String>,
}

/// The Server Object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// Where it is.
    pub at: Pointer,
    /// `url`.
    pub url: String,
    /// `description`.
    pub description: Option<String>,
    /// `name`.
    pub name: Option<String>,
}

/// The Tag Object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag {
    /// Where it is.
    pub at: Pointer,
    /// `name`.
    pub name: String,
    /// `summary`.
    pub summary: Option<String>,
    /// `description`.
    pub description: Option<String>,
    /// `parent`.
    pub parent: Option<String>,
    /// `kind`.
    pub kind: Option<String>,
}

/// A SHOULD of the standard an API departs from, at the place it departs:
/// an item of `x-atomos-departure` (the standard's API-012).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Departure {
    /// Where it is.
    pub at: Pointer,
    /// The rule's identifier, `API-<n>`.
    pub rule: String,
    /// Why the API departs from it.
    pub reason: String,
}

/// A value of a map of the document -- a path, a component, a property --
/// with its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named<T> {
    /// The key.
    pub name: String,
    /// The value.
    pub item: T,
}

/// An object that may stand in its place or be referred to (the
/// Reference Object).
#[derive(Debug, Clone, PartialEq)]
pub enum Referable<T> {
    /// A reference to a component.
    Reference(Reference),
    /// The object itself.
    Item(T),
}

/// The Reference Object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    /// Where it is.
    pub at: Pointer,
    /// `$ref`: the URI of what it refers to.
    pub target: String,
}

/// Where a dialect is served: SCIM 2.0's base, its version in the path
/// as RFC 7644 §3.13 gives it (the standard's API-1300). A path below it
/// is the dialect's, which speaks its RFCs: `PUT` is read there alone.
pub const DIALECT_PATH: &str = "/scim/v2/";

/// An HTTP method the profile describes: the standard methods' and a
/// custom method's (the standard's API-105 and API-107), `HEAD`, and a
/// dialect's `PUT` (API-1300).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Method {
    /// `GET`.
    Get,
    /// `HEAD`.
    Head,
    /// `POST`.
    Post,
    /// `PATCH`.
    Patch,
    /// `DELETE`.
    Delete,
    /// `PUT`: a dialect's alone, under [`DIALECT_PATH`]; a native API
    /// never uses it (API-106).
    Put,
}

impl Method {
    /// Every method, in the order a Path Item Object's fields are read.
    pub const EVERY: [Self; 6] = [
        Self::Get,
        Self::Head,
        Self::Post,
        Self::Patch,
        Self::Delete,
        Self::Put,
    ];

    /// The method's field in a Path Item Object: `get`, `head`, `post`,
    /// `patch`, `delete`, `put`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Head => "head",
            Self::Post => "post",
            Self::Patch => "patch",
            Self::Delete => "delete",
            Self::Put => "put",
        }
    }
}

impl fmt::Display for Method {
    /// The method as HTTP writes it: `GET`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.word().to_ascii_uppercase())
    }
}

/// The Path Item Object, with the path it is the item of.
#[derive(Debug, Clone, PartialEq)]
pub struct PathItem {
    /// Where it is.
    pub at: Pointer,
    /// The path template: `/people/{name}`.
    pub path: String,
    /// `summary`.
    pub summary: Option<String>,
    /// `description`.
    pub description: Option<String>,
    /// `parameters`: those of every operation of the path.
    pub parameters: Vec<Referable<Parameter>>,
    /// The operations, in the order of [`Method::EVERY`].
    pub operations: Vec<Operation>,
    /// `x-atomos-departure`.
    pub departures: Vec<Departure>,
}

/// The Operation Object, with its method.
#[derive(Debug, Clone, PartialEq)]
pub struct Operation {
    /// Where it is.
    pub at: Pointer,
    /// Its method.
    pub method: Method,
    /// `operationId`.
    pub operation_id: Option<String>,
    /// `summary`.
    pub summary: Option<String>,
    /// `description`.
    pub description: Option<String>,
    /// `tags`.
    pub tags: Vec<String>,
    /// `parameters`.
    pub parameters: Vec<Referable<Parameter>>,
    /// `requestBody`.
    pub request_body: Option<Referable<RequestBody>>,
    /// `responses`, in their written order.
    pub responses: Vec<Named<Referable<Response>>>,
    /// `deprecated`.
    pub deprecated: bool,
    /// `security`: its own requirements, where it says them.
    pub security: Option<Vec<SecurityRequirement>>,
    /// `x-atomos-departure`.
    pub departures: Vec<Departure>,
}

/// Where a parameter is (`in`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Location {
    /// `query`.
    Query,
    /// `querystring`: the whole query string as one value.
    QueryString,
    /// `header`.
    Header,
    /// `path`.
    Path,
    /// `cookie`.
    Cookie,
}

impl Location {
    /// The location as `in` writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::QueryString => "querystring",
            Self::Header => "header",
            Self::Path => "path",
            Self::Cookie => "cookie",
        }
    }
}

/// The Parameter Object.
#[derive(Debug, Clone, PartialEq)]
pub struct Parameter {
    /// Where it is.
    pub at: Pointer,
    /// `name`.
    pub name: String,
    /// `in`.
    pub location: Location,
    /// `description`.
    pub description: Option<String>,
    /// `required`.
    pub required: bool,
    /// `deprecated`.
    pub deprecated: bool,
    /// `schema`.
    pub schema: Option<Schema>,
    /// `content`: the parameter's media type and its schema, in place of
    /// `schema`.
    pub content: Vec<MediaType>,
    /// `example`.
    pub example: Option<Json>,
    /// `examples`.
    pub examples: Vec<Named<Referable<Example>>>,
}

impl Parameter {
    /// The schema the parameter's value is held to: its `schema`, or that
    /// of its one media type of `content`.
    #[must_use]
    pub fn value_schema(&self) -> Option<&Schema> {
        self.schema
            .as_ref()
            .or_else(|| self.content.iter().find_map(|media| media.schema.as_ref()))
    }
}

/// The Request Body Object.
#[derive(Debug, Clone, PartialEq)]
pub struct RequestBody {
    /// Where it is.
    pub at: Pointer,
    /// `description`.
    pub description: Option<String>,
    /// `required`.
    pub required: bool,
    /// `content`.
    pub content: Vec<MediaType>,
}

/// The Media Type Object, with the media type it is the content of.
#[derive(Debug, Clone, PartialEq)]
pub struct MediaType {
    /// Where it is.
    pub at: Pointer,
    /// The media type: `application/json`.
    pub name: String,
    /// `schema`: the whole content's.
    pub schema: Option<Schema>,
    /// `itemSchema`: each item's, for a sequential media type such as
    /// `text/event-stream`.
    pub item_schema: Option<Schema>,
    /// `example`.
    pub example: Option<Json>,
    /// `examples`.
    pub examples: Vec<Named<Referable<Example>>>,
}

/// A key of the Responses Object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Status {
    /// A status code, `200`.
    Code(u16),
    /// A range, `4XX`, by its first digit.
    Range(u8),
    /// `default`.
    Default,
}

impl Status {
    /// The key of a Responses Object read as a status: `default`, a range
    /// such as `4XX`, or a code from 100 to 599; none for another key.
    #[must_use]
    pub fn of(key: &str) -> Option<Self> {
        let bytes = key.as_bytes();
        if key == "default" {
            Some(Self::Default)
        } else if bytes.len() == 3 && (b'1'..=b'5').contains(&bytes[0]) && &bytes[1..] == b"XX" {
            Some(Self::Range(bytes[0] - b'0'))
        } else if bytes.len() == 3
            && (b'1'..=b'5').contains(&bytes[0])
            && bytes.iter().all(u8::is_ascii_digit)
        {
            key.parse().ok().map(Self::Code)
        } else {
            None
        }
    }
}

/// The Response Object.
#[derive(Debug, Clone, PartialEq)]
pub struct Response {
    /// Where it is.
    pub at: Pointer,
    /// `summary`.
    pub summary: Option<String>,
    /// `description`.
    pub description: String,
    /// `headers`.
    pub headers: Vec<Named<Referable<Header>>>,
    /// `content`.
    pub content: Vec<MediaType>,
}

/// The Header Object.
#[derive(Debug, Clone, PartialEq)]
pub struct Header {
    /// Where it is.
    pub at: Pointer,
    /// `description`.
    pub description: Option<String>,
    /// `required`.
    pub required: bool,
    /// `deprecated`.
    pub deprecated: bool,
    /// `schema`.
    pub schema: Option<Schema>,
}

/// The Example Object.
#[derive(Debug, Clone, PartialEq)]
pub struct Example {
    /// Where it is.
    pub at: Pointer,
    /// `summary`.
    pub summary: Option<String>,
    /// `description`.
    pub description: Option<String>,
    /// `dataValue`, or `value`: the example as the data it describes.
    pub value: Option<Json>,
    /// Where [`value`](Self::value) stands: the member it was read from,
    /// or the object where it has none.
    pub value_at: Pointer,
}

/// The kinds of security scheme the standard allows (API-023): the client
/// certificate, a token bound to the client's key by its certificate
/// (`DPoP` struck, D-20261229-1822), and SCIM's access token by the
/// client-credentials grant (API-1304).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityKind {
    /// `mutualTLS`.
    MutualTls,
    /// `http` with the scheme `Bearer`, for a certificate-bound token.
    Bearer,
    /// `oauth2` with the `clientCredentials` flow alone: SCIM's access
    /// token, the owner's exception (Q-419), which a dialect's operations
    /// alone may require.
    ClientCredentials(ClientCredentials),
}

/// The OAuth Flow Object of the client-credentials grant (RFC 6749
/// section 4.4): where a client obtains its token, and the scopes it may
/// ask for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCredentials {
    /// Where it is.
    pub at: Pointer,
    /// `tokenUrl`: the authorisation server's endpoint a client obtains
    /// its token from (RFC 6749 section 3.2).
    pub endpoint: String,
    /// `refreshUrl`: the endpoint a client renews it at.
    pub refresh_endpoint: Option<String>,
    /// `scopes`: each scope's name and its description.
    pub scopes: Vec<Named<String>>,
}

/// The Security Scheme Object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityScheme {
    /// Where it is.
    pub at: Pointer,
    /// Its kind.
    pub kind: SecurityKind,
    /// `description`.
    pub description: Option<String>,
}

/// The Security Requirement Object: each scheme's name and its scopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityRequirement {
    /// Where it is.
    pub at: Pointer,
    /// Each scheme required, with its scopes.
    pub schemes: Vec<(String, Vec<String>)>,
}

/// The Components Object, but for `callbacks`, which the profile has not.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Components {
    /// `schemas`.
    pub schemas: Vec<Named<Schema>>,
    /// `responses`.
    pub responses: Vec<Named<Referable<Response>>>,
    /// `parameters`.
    pub parameters: Vec<Named<Referable<Parameter>>>,
    /// `examples`.
    pub examples: Vec<Named<Referable<Example>>>,
    /// `requestBodies`.
    pub request_bodies: Vec<Named<Referable<RequestBody>>>,
    /// `headers`.
    pub headers: Vec<Named<Referable<Header>>>,
    /// `securitySchemes`.
    pub security_schemes: Vec<Named<SecurityScheme>>,
}

/// A JSON Schema type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Type {
    /// `null`.
    Null,
    /// `boolean`.
    Boolean,
    /// `integer`.
    Integer,
    /// `number`.
    Number,
    /// `string`.
    String,
    /// `array`.
    Array,
    /// `object`.
    Object,
}

impl Type {
    /// Every type, in the order of their declarations.
    pub const EVERY: [Self; 7] = [
        Self::Null,
        Self::Boolean,
        Self::Integer,
        Self::Number,
        Self::String,
        Self::Array,
        Self::Object,
    ];

    /// The type as `type` writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Boolean => "boolean",
            Self::Integer => "integer",
            Self::Number => "number",
            Self::String => "string",
            Self::Array => "array",
            Self::Object => "object",
        }
    }
}

/// A format of JSON Schema 2020-12 (Validation §7.3) or of the `OpenAPI`
/// Format Registry the profile allows: every one but `duration`, whose
/// form is not the rulebook's (the standard's API-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Format {
    /// `date`: RFC 3339's `full-date`.
    Date,
    /// `date-time`: RFC 3339's `date-time`.
    DateTime,
    /// `time`: RFC 3339's `full-time`.
    Time,
    /// `email`.
    Email,
    /// `idn-email`.
    IdnEmail,
    /// `hostname`.
    Hostname,
    /// `ipv4`.
    Ipv4,
    /// `ipv6`.
    Ipv6,
    /// `uri`.
    Uri,
    /// `uri-reference`.
    UriReference,
    /// `iri`.
    Iri,
    /// `uuid`: RFC 9562's.
    Uuid,
    /// `regex`.
    Regex,
    /// `int32`.
    Int32,
    /// `int64`.
    Int64,
    /// `float`.
    Float,
    /// `double`.
    Double,
}

impl Format {
    /// Every format, in the order of their declarations.
    pub const EVERY: [Self; 17] = [
        Self::Date,
        Self::DateTime,
        Self::Time,
        Self::Email,
        Self::IdnEmail,
        Self::Hostname,
        Self::Ipv4,
        Self::Ipv6,
        Self::Uri,
        Self::UriReference,
        Self::Iri,
        Self::Uuid,
        Self::Regex,
        Self::Int32,
        Self::Int64,
        Self::Float,
        Self::Double,
    ];

    /// The format as `format` writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Date => "date",
            Self::DateTime => "date-time",
            Self::Time => "time",
            Self::Email => "email",
            Self::IdnEmail => "idn-email",
            Self::Hostname => "hostname",
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
            Self::Uri => "uri",
            Self::UriReference => "uri-reference",
            Self::Iri => "iri",
            Self::Uuid => "uuid",
            Self::Regex => "regex",
            Self::Int32 => "int32",
            Self::Int64 => "int64",
            Self::Float => "float",
            Self::Double => "double",
        }
    }
}

/// What `additionalProperties` says.
#[derive(Debug, Clone, PartialEq)]
pub enum Additional {
    /// `true` or `false`.
    Allowed(bool),
    /// A schema each further member's value is held to: a map.
    Schema(Box<Schema>),
}

/// A schema: the JSON Schema 2020-12 keywords the profile holds, and the
/// standard's extensions of it.
#[derive(Debug, Clone, PartialEq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is a keyword of JSON Schema or an extension of the standard's, read as the document writes it"
)]
pub struct Schema {
    /// Where it is.
    pub at: Pointer,
    /// `$ref`.
    pub reference: Option<String>,
    /// `type`: one type, or several.
    pub types: Vec<Type>,
    /// `format`.
    pub format: Option<Format>,
    /// `pattern`: ECMA-262's, read as JSON Schema 2020-12 asks; a pattern
    /// the workspace's matcher does not read has no place here.
    pub pattern: Option<Pattern>,
    /// `minLength`.
    pub min_length: Option<u64>,
    /// `maxLength`.
    pub max_length: Option<u64>,
    /// `minimum`.
    pub minimum: Option<Number>,
    /// `maximum`.
    pub maximum: Option<Number>,
    /// `exclusiveMinimum`.
    pub exclusive_minimum: Option<Number>,
    /// `exclusiveMaximum`.
    pub exclusive_maximum: Option<Number>,
    /// `minItems`.
    pub min_items: Option<u64>,
    /// `maxItems`.
    pub max_items: Option<u64>,
    /// `uniqueItems`.
    pub unique_items: bool,
    /// `enum`.
    pub enumeration: Option<Vec<Json>>,
    /// `const`.
    pub constant: Option<Json>,
    /// `properties`, in their written order.
    pub properties: Vec<Named<Schema>>,
    /// `required`.
    pub required: Vec<String>,
    /// `additionalProperties`.
    pub additional_properties: Option<Additional>,
    /// `unevaluatedProperties`.
    pub unevaluated_properties: Option<bool>,
    /// `items`.
    pub items: Option<Box<Schema>>,
    /// `oneOf`.
    pub one_of: Vec<Schema>,
    /// `allOf`.
    pub all_of: Vec<Schema>,
    /// `contentMediaType`: the media type of a string's content, such as
    /// the JSON a Server-Sent Event's `data` carries.
    pub content_media_type: Option<String>,
    /// `contentSchema`: the schema of a string's content, decoded by its
    /// `contentMediaType`.
    pub content_schema: Option<Box<Schema>>,
    /// `title`.
    pub title: Option<String>,
    /// `description`.
    pub description: Option<String>,
    /// `default`.
    pub default: Option<Json>,
    /// `examples`.
    pub examples: Vec<Json>,
    /// `readOnly`.
    pub read_only: bool,
    /// `writeOnly`.
    pub write_only: bool,
    /// `deprecated`.
    pub deprecated: bool,
    /// `x-atomos-immutable` (API-139).
    pub immutable: bool,
    /// `x-atomos-personal-data` (API-1115).
    pub personal_data: bool,
    /// `x-atomos-departure`.
    pub departures: Vec<Departure>,
}

/// Where a component of `components.schemas` is referred to from: the
/// prefix of its `$ref`.
pub const SCHEMAS: &str = "#/components/schemas/";

impl Document {
    /// Every operation of the document, with the path item it is of, in
    /// their order.
    pub fn operations(&self) -> impl Iterator<Item = (&PathItem, &Operation)> {
        self.paths.iter().flat_map(|item| {
            item.operations
                .iter()
                .map(move |operation| (item, operation))
        })
    }

    /// The component `components.schemas.<name>` a `$ref` names, where the
    /// document holds it.
    #[must_use]
    pub fn schema(&self, reference: &str) -> Option<&Schema> {
        let name = reference.strip_prefix(SCHEMAS)?;
        self.components
            .schemas
            .iter()
            .find(|named| named.name == name)
            .map(|named| &named.item)
    }

    /// `schema` itself, or, where it is no more than a `$ref`, the
    /// component it names, followed as far as the document holds them and
    /// at most as many times as it has components.
    #[must_use]
    pub fn resolved<'a>(&'a self, schema: &'a Schema) -> &'a Schema {
        let mut resolved = schema;
        for _ in 0..=self.components.schemas.len() {
            match resolved
                .reference
                .as_deref()
                .and_then(|target| self.schema(target))
            {
                Some(next) => resolved = next,
                None => break,
            }
        }
        resolved
    }

    /// The parameter `parameter` is or refers to, where the document holds
    /// it.
    #[must_use]
    pub fn parameter<'a>(&'a self, parameter: &'a Referable<Parameter>) -> Option<&'a Parameter> {
        resolve(
            parameter,
            "#/components/parameters/",
            &self.components.parameters,
        )
    }

    /// The responses of `operation`, each with the status its key says --
    /// a response the operation refers to has its status there, and none of
    /// its own -- where the document holds it.
    pub fn answers<'a>(
        &'a self,
        operation: &'a Operation,
    ) -> impl Iterator<Item = (Status, &'a Response)> + 'a {
        operation
            .responses
            .iter()
            .filter_map(|named| Some((Status::of(&named.name)?, self.response(&named.item)?)))
    }

    /// The response `response` is or refers to, where the document holds
    /// it.
    #[must_use]
    pub fn response<'a>(&'a self, response: &'a Referable<Response>) -> Option<&'a Response> {
        resolve(
            response,
            "#/components/responses/",
            &self.components.responses,
        )
    }

    /// The request body `body` is or refers to, where the document holds
    /// it.
    #[must_use]
    pub fn request_body<'a>(&'a self, body: &'a Referable<RequestBody>) -> Option<&'a RequestBody> {
        resolve(
            body,
            "#/components/requestBodies/",
            &self.components.request_bodies,
        )
    }

    /// The header `header` is or refers to, where the document holds it.
    #[must_use]
    pub fn header<'a>(&'a self, header: &'a Referable<Header>) -> Option<&'a Header> {
        resolve(header, "#/components/headers/", &self.components.headers)
    }

    /// The example `example` is or refers to, where the document holds it.
    #[must_use]
    pub fn example<'a>(&'a self, example: &'a Referable<Example>) -> Option<&'a Example> {
        resolve(example, "#/components/examples/", &self.components.examples)
    }

    /// Every parameter an operation of `item` takes: the path item's and
    /// its own, its own in place of one of the same name and location.
    #[must_use]
    pub fn parameters<'a>(
        &'a self,
        item: &'a PathItem,
        operation: &'a Operation,
    ) -> Vec<&'a Parameter> {
        let own: Vec<&Parameter> = operation
            .parameters
            .iter()
            .filter_map(|parameter| self.parameter(parameter))
            .collect();
        item.parameters
            .iter()
            .filter_map(|parameter| self.parameter(parameter))
            .filter(|shared| {
                !own.iter()
                    .any(|mine| mine.name == shared.name && mine.location == shared.location)
            })
            .chain(own.iter().copied())
            .collect()
    }
}

/// The object `item` is or refers to, by its component of `components`
/// under `prefix`: a reference to a reference is followed no further.
fn resolve<'a, T>(
    item: &'a Referable<T>,
    prefix: &str,
    components: &'a [Named<Referable<T>>],
) -> Option<&'a T> {
    match item {
        Referable::Item(item) => Some(item),
        Referable::Reference(reference) => {
            let name = reference.target.strip_prefix(prefix)?;
            match components
                .iter()
                .find(|named| named.name == name)
                .map(|named| &named.item)
            {
                Some(Referable::Item(item)) => Some(item),
                _ => None,
            }
        }
    }
}

impl Schema {
    /// Every schema within this one, itself first, breadth first: its
    /// properties', items', `additionalProperties`', compositions' and
    /// content's.
    #[must_use]
    pub fn every(&self) -> Vec<&Self> {
        let mut found = vec![self];
        let mut at = 0;
        while let Some(schema) = found.get(at).copied() {
            found.extend(schema.children());
            at += 1;
        }
        found
    }

    /// The schemas directly within this one.
    #[must_use]
    pub fn children(&self) -> Vec<&Self> {
        let mut children: Vec<&Self> = self.properties.iter().map(|named| &named.item).collect();
        children.extend(self.items.as_deref());
        if let Some(Additional::Schema(schema)) = &self.additional_properties {
            children.push(schema);
        }
        children.extend(self.one_of.iter());
        children.extend(self.all_of.iter());
        children.extend(self.content_schema.as_deref());
        children
    }
}

#[cfg(test)]
mod tests {
    use super::{Location, Method, Status};

    /// Verifies: REQ-API-2. Technique: partition, every location and
    /// method. Oracle: `OpenAPI` 3.2's Parameter and Path Item Objects, whose
    /// words they are.
    #[test]
    fn every_location_and_method_is_said_by_the_word_the_specification_writes() {
        let locations: Vec<&str> = [
            Location::Query,
            Location::QueryString,
            Location::Header,
            Location::Path,
            Location::Cookie,
        ]
        .into_iter()
        .map(Location::word)
        .collect();
        assert_eq!(
            locations,
            ["query", "querystring", "header", "path", "cookie"]
        );
        let methods: Vec<String> = Method::EVERY
            .into_iter()
            .map(|method| method.to_string())
            .collect();
        assert_eq!(methods, ["GET", "HEAD", "POST", "PATCH", "DELETE", "PUT"]);
    }

    /// Verifies: REQ-API-2. Technique: boundary, each class of a key of a
    /// Responses Object and the keys just outside them. Oracle: `OpenAPI`
    /// 3.2's Responses Object.
    #[test]
    fn a_status_is_read_from_its_key_and_nothing_else_is() {
        assert_eq!(Status::of("default"), Some(Status::Default));
        assert_eq!(Status::of("4XX"), Some(Status::Range(4)));
        assert_eq!(Status::of("100"), Some(Status::Code(100)));
        assert_eq!(Status::of("599"), Some(Status::Code(599)));
        for key in ["600", "099", "4xx", "6XX", "20", "2000", "", "Default"] {
            assert_eq!(Status::of(key), None, "{key}");
        }
    }
}

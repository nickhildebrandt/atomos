// SPDX-License-Identifier: Apache-2.0

//! The document read into its typed model ([`crate::document`]), every
//! member it does not know refused where it stands, all of them at once.
//!
//! A member the profile has no field for is refused for the rule of the
//! atomos API Standard that excludes it: `webhooks` and `callbacks` for
//! API-829, `put` for API-106, the other methods for API-105,
//! `discriminator` for API-022, an extension the standard does not name for
//! API-012, an API key, a scheme of `http` other than a bound token's or an
//! OAuth 2.0 flow other than the client-credentials grant for API-023,
//! `format: duration` for API-020; any other member, and a value of another
//! kind than the specification's, for API-010, the description being an
//! `OpenAPI` 3.2 document of the profile -- a `pattern` among them that is
//! no ECMA-262 pattern the workspace's matcher reads.
//!
//! A native API's parameters are refused by name where the standard
//! forbids what the name is for, as `put` is refused where the standard
//! forbids the method: offset paging (`offset`, `skip`, `page`,
//! `page_number`, `start`) for API-704, a selection or an embedding of
//! members (`fields`, `read_mask`, `select`, `expand`, `embed`, `view`) for
//! API-708, a version (`version`, `api_version`, `api-version`) for
//! API-1001, and the deleted records of a soft delete (`show_deleted`) for
//! API-144, whose `:undelete` is refused where a path names it. A
//! dialect's paths, below [`DIALECT_PATH`], speak their RFCs, and these
//! names are read there.

use std::fmt;

use atomos_ecmascript_pattern::Pattern;

use crate::document::{
    Additional, ClientCredentials, Components, Contact, DIALECT_PATH, Departure, Document, Example,
    Format, Header, Info, License, Location, MediaType, Method, Named, Operation, Parameter,
    PathItem, Referable, Reference, RequestBody, Response, Schema, SecurityKind,
    SecurityRequirement, SecurityScheme, Server, Status, Tag, Type,
};
use crate::json::{self, Json, Malformed, Number, Pointer};

/// The versions of the specification the profile reads: 3.2 and its
/// patches.
pub const VERSIONS: &str = "3.2.";

/// The rule of an `OpenAPI` 3.2 document of the profile (API-010), which a
/// member or a value of no other rule breaks.
const DESCRIPTION: &str = "API-010";

/// The extensions the standard names (API-012), each with the objects it
/// stands in.
const EXTENSIONS: &str = "x-atomos-immutable and x-atomos-personal-data in a schema, \
                          x-atomos-departure in a path, an operation or a schema, \
                          and x-api-id and x-audience in info";

/// A member or a value the profile refuses, and the rule it breaks.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Refusal {
    /// Where it is.
    pub at: Pointer,
    /// The rule of the API Standard it breaks: `API-010`.
    pub rule: &'static str,
    /// What the profile holds there.
    pub expected: String,
    /// What the document holds there.
    pub found: String,
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} at '{}': expected {}, found {}",
            self.rule, self.at, self.expected, self.found
        )
    }
}

/// Why a text is no document of the profile.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is no JSON, or an object of it names a member twice.
    #[error("the document is no I-JSON text")]
    Malformed(#[from] Malformed),
    /// It is JSON, and these of its members are not of the profile: each
    /// one found, in the order of the document.
    #[error("{} of the document's members or values are not of the atomos profile of OpenAPI 3.2, the first {}", .0.len(), .0.first().map_or_else(String::new, ToString::to_string))]
    Refused(Vec<Refusal>),
}

/// `input` read as an `OpenAPI` 3.2 document of the atomos profile, in JSON.
///
/// # Errors
///
/// [`Error::Malformed`] where it is no I-JSON text, and
/// [`Error::Refused`] with every member and value that is not of the
/// profile.
pub fn read(input: &[u8]) -> Result<Document, Error> {
    let value = json::read(input)?;
    let mut reader = Reader::default();
    let document = reader.document(&value);
    match (document, reader.refusals.is_empty()) {
        (Some(document), true) => Ok(document),
        _ => Err(Error::Refused(reader.refusals)),
    }
}

/// The value `json` holds, quoted, as a finding says it: a short string or
/// number whole, anything else by its kind.
fn found(json: &Json) -> String {
    let long = matches!(json, Json::String(text) if text.chars().count() > 40);
    if long || matches!(json, Json::Array(_) | Json::Object(_)) {
        json.kind().to_owned()
    } else {
        json.to_string()
    }
}

/// The refusals read so far, and whether the path item being read is a
/// dialect's.
#[derive(Debug, Default)]
struct Reader {
    refusals: Vec<Refusal>,
    dialect: bool,
}

/// An object's members, each taken once; what is left at the end is
/// refused.
#[derive(Debug)]
struct Members<'a> {
    at: Pointer,
    what: &'static str,
    entries: &'a [(String, Json)],
    taken: Vec<bool>,
}

impl<'a> Members<'a> {
    /// The member `name`, taken, with its place.
    fn take(&mut self, name: &str) -> Option<(&'a Json, Pointer)> {
        let index = self.entries.iter().position(|(member, _)| member == name)?;
        self.taken[index] = true;
        Some((&self.entries[index].1, self.at.join(name)))
    }

    /// Every member not taken yet, taken, with its place: a map's.
    fn rest(&mut self) -> Vec<(&'a str, &'a Json, Pointer)> {
        let mut rest = Vec::new();
        for (index, (name, value)) in self.entries.iter().enumerate() {
            if !self.taken[index] {
                self.taken[index] = true;
                rest.push((name.as_str(), value, self.at.join(name)));
            }
        }
        rest
    }
}

/// A member the profile has no field for because the standard excludes
/// it: its name, the rule and what stands in its place.
type Excluded = (&'static str, &'static str, &'static str);

/// What a Path Item Object may not hold, and why.
const PATH_EXCLUDED: &[Excluded] = &[
    (
        "put",
        "API-106",
        "no PUT outside a dialect: a resource is created by POST and changed by PATCH",
    ),
    (
        "options",
        "API-105",
        "the standard methods and custom methods alone: GET, HEAD, POST, PATCH, DELETE",
    ),
    (
        "trace",
        "API-105",
        "the standard methods and custom methods alone: GET, HEAD, POST, PATCH, DELETE",
    ),
    (
        "query",
        "API-105",
        "the standard methods and custom methods alone: GET, HEAD, POST, PATCH, DELETE",
    ),
    (
        "additionalOperations",
        "API-105",
        "the standard methods and custom methods alone: GET, HEAD, POST, PATCH, DELETE",
    ),
];

/// What the `OpenAPI` Object and the Components Object may not hold.
const CALLS_EXCLUDED: &[Excluded] = &[
    (
        "webhooks",
        "API-829",
        "no webhooks: whoever follows changes reads the event stream",
    ),
    (
        "callbacks",
        "API-829",
        "no callbacks: the server calls no address a client names",
    ),
];

/// What a native API's parameter may not be named, and why: each name is
/// for what the standard forbids.
const PARAMETER_EXCLUDED: &[Excluded] = &[
    ("offset", "API-704", PAGING),
    ("skip", "API-704", PAGING),
    ("page", "API-704", PAGING),
    ("page_number", "API-704", PAGING),
    ("start", "API-704", PAGING),
    ("fields", "API-708", WHOLE),
    ("read_mask", "API-708", WHOLE),
    ("select", "API-708", WHOLE),
    ("expand", "API-708", WHOLE),
    ("embed", "API-708", WHOLE),
    ("view", "API-708", WHOLE),
    ("version", "API-1001", UNVERSIONED),
    ("api_version", "API-1001", UNVERSIONED),
    ("api-version", "API-1001", UNVERSIONED),
    ("show_deleted", "API-144", NO_SOFT_DELETE),
];

/// What stands in the place of offset paging (API-704).
const PAGING: &str =
    "paging by page_size and the opaque page_token alone: no offset, skip or page number";

/// What stands in the place of a selection (API-708).
const WHOLE: &str =
    "a whole representation of one shape: no parameter selecting or embedding members";

/// What stands in the place of a version in a request (API-1001).
const UNVERSIONED: &str = "no version in a request: the description's info.version is the API's";

/// What stands in the place of a soft delete (API-144).
const NO_SOFT_DELETE: &str =
    "no soft delete: a record deleted is gone, and one set aside has a state changed by PATCH";

/// What an OAuth Flows Object may not hold: every flow but the client
/// credentials grant.
const FLOWS_EXCLUDED: &[Excluded] = &[
    ("implicit", "API-023", CLIENT_CREDENTIALS),
    ("password", "API-023", CLIENT_CREDENTIALS),
    ("authorizationCode", "API-023", CLIENT_CREDENTIALS),
    ("deviceAuthorization", "API-023", CLIENT_CREDENTIALS),
];

/// The one OAuth 2.0 flow the profile holds (API-023, API-1304).
const CLIENT_CREDENTIALS: &str =
    "the clientCredentials flow alone, SCIM's access token by the client-credentials grant";

/// What a schema may not hold.
const SCHEMA_EXCLUDED: &[Excluded] = &[(
    "discriminator",
    "API-022",
    "no discriminator: each kind of object a member of its own, exactly one of them written",
)];

impl Reader {
    /// A refusal at `at`.
    fn refuse(
        &mut self,
        at: &Pointer,
        rule: &'static str,
        expected: impl Into<String>,
        found: impl Into<String>,
    ) {
        self.refusals.push(Refusal {
            at: at.clone(),
            rule,
            expected: expected.into(),
            found: found.into(),
        });
    }

    /// `json` as an object, `what` the specification calls it; refused
    /// where it is another kind of value.
    fn members<'a>(
        &mut self,
        json: &'a Json,
        at: &Pointer,
        what: &'static str,
    ) -> Option<Members<'a>> {
        if let Json::Object(members) = json {
            Some(Members {
                at: at.clone(),
                what,
                entries: members,
                taken: vec![false; members.len()],
            })
        } else {
            self.refuse(at, DESCRIPTION, what, found(json));
            None
        }
    }

    /// Every member of `members` not taken, refused: for the rule
    /// `excluded` names, for API-012 where it is an extension, or for
    /// API-010.
    fn finish(&mut self, mut members: Members<'_>, excluded: &[Excluded]) {
        let what = members.what;
        for (name, _, at) in members.rest() {
            if let Some((_, rule, instead)) = excluded.iter().find(|(member, _, _)| *member == name)
            {
                self.refuse(&at, rule, *instead, format!("the member \"{name}\""));
            } else if name.starts_with("x-") {
                self.refuse(
                    &at,
                    "API-012",
                    format!("an extension the standard names, where it stands: {EXTENSIONS}"),
                    format!("the member \"{name}\""),
                );
            } else {
                self.refuse(
                    &at,
                    DESCRIPTION,
                    format!("a member the OpenAPI 3.2 {what} defines and the profile holds"),
                    format!("the member \"{name}\""),
                );
            }
        }
    }

    /// The string `name` of `members`, where it is one.
    fn string(&mut self, members: &mut Members<'_>, name: &str) -> Option<String> {
        let (json, at) = members.take(name)?;
        if let Json::String(text) = json {
            Some(text.clone())
        } else {
            self.refuse(
                &at,
                DESCRIPTION,
                format!("\"{name}\", a string"),
                found(json),
            );
            None
        }
    }

    /// The string `name` of `members`, which the specification requires:
    /// refused where it is absent, and empty then.
    fn required(&mut self, members: &mut Members<'_>, name: &str) -> String {
        if members.entries.iter().any(|(member, _)| member == name) {
            self.string(members, name).unwrap_or_default()
        } else {
            let at = members.at.clone();
            let what = members.what;
            self.refuse(
                &at,
                DESCRIPTION,
                format!("\"{name}\", which the {what} requires"),
                "none",
            );
            String::new()
        }
    }

    /// The boolean `name` of `members`, `false` where it is absent.
    fn boolean(&mut self, members: &mut Members<'_>, name: &str) -> bool {
        match members.take(name) {
            None => false,
            Some((Json::Boolean(value), _)) => *value,
            Some((json, at)) => {
                self.refuse(
                    &at,
                    DESCRIPTION,
                    format!("\"{name}\", a boolean"),
                    found(json),
                );
                false
            }
        }
    }

    /// The non-negative integer `name` of `members`, where it is one.
    fn count(&mut self, members: &mut Members<'_>, name: &str) -> Option<u64> {
        let (json, at) = members.take(name)?;
        match json {
            Json::Number(Number::Integer(integer)) if *integer >= 0 => u64::try_from(*integer).ok(),
            _ => {
                self.refuse(
                    &at,
                    DESCRIPTION,
                    format!("\"{name}\", a non-negative integer"),
                    found(json),
                );
                None
            }
        }
    }

    /// The number `name` of `members`, where it is one.
    fn number(&mut self, members: &mut Members<'_>, name: &str) -> Option<Number> {
        let (json, at) = members.take(name)?;
        if let Json::Number(number) = json {
            Some(*number)
        } else {
            self.refuse(
                &at,
                DESCRIPTION,
                format!("\"{name}\", a number"),
                found(json),
            );
            None
        }
    }

    /// The array of strings `name` of `members`, empty where it is absent.
    fn strings(&mut self, members: &mut Members<'_>, name: &str) -> Vec<String> {
        let Some((json, at)) = members.take(name) else {
            return Vec::new();
        };
        let Json::Array(items) = json else {
            self.refuse(
                &at,
                DESCRIPTION,
                format!("\"{name}\", an array of strings"),
                found(json),
            );
            return Vec::new();
        };
        let mut strings = Vec::new();
        for (index, item) in items.iter().enumerate() {
            if let Json::String(text) = item {
                strings.push(text.clone());
            } else {
                self.refuse(&at.join(index), DESCRIPTION, "a string", found(item));
            }
        }
        strings
    }

    /// The map `name` of `members`, each value read by `read`, in their
    /// order; empty where it is absent.
    fn map<T>(
        &mut self,
        members: &mut Members<'_>,
        name: &str,
        what: &'static str,
        mut read: impl FnMut(&mut Self, &str, &Json, &Pointer) -> Option<T>,
    ) -> Vec<Named<T>> {
        let Some((json, at)) = members.take(name) else {
            return Vec::new();
        };
        let Some(mut map) = self.members(json, &at, what) else {
            return Vec::new();
        };
        map.rest()
            .into_iter()
            .filter_map(|(key, value, at)| {
                read(self, key, value, &at).map(|item| Named {
                    name: key.to_owned(),
                    item,
                })
            })
            .collect()
    }

    /// The array `name` of `members`, each item read by `read`; empty
    /// where it is absent.
    fn array<T>(
        &mut self,
        members: &mut Members<'_>,
        name: &str,
        mut read: impl FnMut(&mut Self, &Json, &Pointer) -> Option<T>,
    ) -> Vec<T> {
        let Some((json, at)) = members.take(name) else {
            return Vec::new();
        };
        let Json::Array(items) = json else {
            self.refuse(
                &at,
                DESCRIPTION,
                format!("\"{name}\", an array"),
                found(json),
            );
            return Vec::new();
        };
        items
            .iter()
            .enumerate()
            .filter_map(|(index, item)| read(self, item, &at.join(index)))
            .collect()
    }

    /// The object `name` of `members`, read by `read`, where it is there.
    fn object<T>(
        &mut self,
        members: &mut Members<'_>,
        name: &str,
        read: impl FnOnce(&mut Self, &Json, &Pointer) -> Option<T>,
    ) -> Option<T> {
        let (json, at) = members.take(name)?;
        read(self, json, &at)
    }

    /// An object that may be a Reference Object: the reference, or the
    /// object read by `read`.
    fn referable<T>(
        &mut self,
        json: &Json,
        at: &Pointer,
        read: impl FnOnce(&mut Self, &Json, &Pointer) -> Option<T>,
    ) -> Option<Referable<T>> {
        if json.member("$ref").is_none() {
            return read(self, json, at).map(Referable::Item);
        }
        let mut members = self.members(json, at, "Reference Object")?;
        let target = self.required(&mut members, "$ref");
        let _ = self.string(&mut members, "summary");
        let _ = self.string(&mut members, "description");
        self.finish(members, &[]);
        Some(Referable::Reference(Reference {
            at: at.clone(),
            target,
        }))
    }

    /// `x-atomos-departure` of `members`: an array of objects, each a
    /// rule's identifier and the reason.
    fn departures(&mut self, members: &mut Members<'_>) -> Vec<Departure> {
        self.array(members, "x-atomos-departure", |reader, json, at| {
            let mut members =
                reader.members(json, at, "departure, an object of \"rule\" and \"reason\"")?;
            let rule = reader.required(&mut members, "rule");
            let reason = reader.required(&mut members, "reason");
            reader.finish(members, &[]);
            Some(Departure {
                at: at.clone(),
                rule,
                reason,
            })
        })
    }

    /// The `OpenAPI` Object.
    fn document(&mut self, json: &Json) -> Option<Document> {
        let mut members = self.members(json, &Pointer::root(), "OpenAPI Object")?;
        let openapi = self.required(&mut members, "openapi");
        if !openapi.starts_with(VERSIONS)
            && let Some((json @ Json::String(_), at)) = members.take("openapi")
        {
            self.refuse(
                &at,
                DESCRIPTION,
                "\"openapi\" 3.2.<patch>, OpenAPI 3.2 (Q-418)",
                found(json),
            );
        }
        let _ = self.string(&mut members, "$self");
        let _ = self.string(&mut members, "jsonSchemaDialect");
        let info = self
            .object(&mut members, "info", Self::info)
            .unwrap_or_else(|| {
                let at = Pointer::root();
                self.refuse(
                    &at,
                    DESCRIPTION,
                    "\"info\", which the OpenAPI Object requires",
                    "none",
                );
                Info {
                    at: at.join("info"),
                    title: String::new(),
                    summary: None,
                    description: None,
                    contact: None,
                    license: None,
                    version: String::new(),
                    api_id: None,
                    audience: None,
                }
            });
        let servers = self.array(&mut members, "servers", Self::server);
        let paths = self
            .object(&mut members, "paths", |reader, json, at| {
                let mut paths = reader.members(json, at, "Paths Object")?;
                let items = paths
                    .rest()
                    .into_iter()
                    .filter_map(|(path, value, at)| reader.path_item(path, value, &at))
                    .collect();
                Some(items)
            })
            .unwrap_or_default();
        let components = self
            .object(&mut members, "components", Self::components)
            .unwrap_or_default();
        let security = self.security(&mut members);
        let tags = self.array(&mut members, "tags", Self::tag);
        let _ = members.take("externalDocs");
        self.finish(members, CALLS_EXCLUDED);
        Some(Document {
            openapi,
            info,
            servers,
            paths,
            components,
            security,
            tags,
        })
    }

    /// `security` of `members`: an array of Security Requirement Objects,
    /// where it is there.
    fn security(&mut self, members: &mut Members<'_>) -> Option<Vec<SecurityRequirement>> {
        let (json, at) = members.take("security")?;
        let Json::Array(items) = json else {
            self.refuse(
                &at,
                DESCRIPTION,
                "\"security\", an array of Security Requirement Objects",
                found(json),
            );
            return Some(Vec::new());
        };
        let mut requirements = Vec::new();
        for (index, item) in items.iter().enumerate() {
            let at = at.join(index);
            let Some(mut requirement) = self.members(item, &at, "Security Requirement Object")
            else {
                continue;
            };
            let mut schemes = Vec::new();
            for (name, value, at) in requirement.rest() {
                let mut scopes = Vec::new();
                if let Json::Array(listed) = value {
                    for (index, scope) in listed.iter().enumerate() {
                        if let Json::String(scope) = scope {
                            scopes.push(scope.clone());
                        } else {
                            self.refuse(
                                &at.join(index),
                                DESCRIPTION,
                                "a scope, a string",
                                found(scope),
                            );
                        }
                    }
                } else {
                    self.refuse(
                        &at,
                        DESCRIPTION,
                        "the scheme's scopes, an array of strings",
                        found(value),
                    );
                }
                schemes.push((name.to_owned(), scopes));
            }
            requirements.push(SecurityRequirement { at, schemes });
        }
        Some(requirements)
    }

    /// The Info Object.
    fn info(&mut self, json: &Json, at: &Pointer) -> Option<Info> {
        let mut members = self.members(json, at, "Info Object")?;
        let title = self.required(&mut members, "title");
        let summary = self.string(&mut members, "summary");
        let description = self.string(&mut members, "description");
        let _ = self.string(&mut members, "termsOfService");
        let contact = self.object(&mut members, "contact", |reader, json, at| {
            let mut members = reader.members(json, at, "Contact Object")?;
            let contact = Contact {
                at: at.clone(),
                name: reader.string(&mut members, "name"),
                url: reader.string(&mut members, "url"),
                email: reader.string(&mut members, "email"),
            };
            reader.finish(members, &[]);
            Some(contact)
        });
        let license = self.object(&mut members, "license", |reader, json, at| {
            let mut members = reader.members(json, at, "License Object")?;
            let license = License {
                at: at.clone(),
                name: reader.required(&mut members, "name"),
                identifier: reader.string(&mut members, "identifier"),
                url: reader.string(&mut members, "url"),
            };
            reader.finish(members, &[]);
            Some(license)
        });
        let version = self.required(&mut members, "version");
        let api_id = self.string(&mut members, "x-api-id");
        let audience = self.string(&mut members, "x-audience");
        self.finish(members, &[]);
        Some(Info {
            at: at.clone(),
            title,
            summary,
            description,
            contact,
            license,
            version,
            api_id,
            audience,
        })
    }

    /// A Server Object.
    fn server(&mut self, json: &Json, at: &Pointer) -> Option<Server> {
        let mut members = self.members(json, at, "Server Object")?;
        let server = Server {
            at: at.clone(),
            url: self.required(&mut members, "url"),
            description: self.string(&mut members, "description"),
            name: self.string(&mut members, "name"),
        };
        self.finish(members, &[]);
        Some(server)
    }

    /// A Tag Object.
    fn tag(&mut self, json: &Json, at: &Pointer) -> Option<Tag> {
        let mut members = self.members(json, at, "Tag Object")?;
        let tag = Tag {
            at: at.clone(),
            name: self.required(&mut members, "name"),
            summary: self.string(&mut members, "summary"),
            description: self.string(&mut members, "description"),
            parent: self.string(&mut members, "parent"),
            kind: self.string(&mut members, "kind"),
        };
        let _ = members.take("externalDocs");
        self.finish(members, &[]);
        Some(tag)
    }

    /// A Path Item Object of the path `path`.
    fn path_item(&mut self, path: &str, json: &Json, at: &Pointer) -> Option<PathItem> {
        let mut members = self.members(json, at, "Path Item Object")?;
        self.dialect = path.starts_with(DIALECT_PATH);
        let verb = path
            .rsplit('/')
            .next()
            .and_then(|segment| segment.split_once(':'))
            .map(|(_, verb)| verb);
        if !self.dialect && verb == Some("undelete") {
            self.refuse(
                at,
                "API-144",
                NO_SOFT_DELETE,
                format!("the path \"{path}\""),
            );
        }
        let summary = self.string(&mut members, "summary");
        let description = self.string(&mut members, "description");
        let parameters = self.array(&mut members, "parameters", |reader, json, at| {
            reader.referable(json, at, Self::parameter)
        });
        let mut operations = Vec::new();
        for method in Method::EVERY {
            if method == Method::Put && !path.starts_with(DIALECT_PATH) {
                continue;
            }
            if let Some((json, at)) = members.take(method.word()) {
                operations.extend(self.operation(method, json, &at));
            }
        }
        let _ = self.array(&mut members, "servers", Self::server);
        let departures = self.departures(&mut members);
        self.finish(members, PATH_EXCLUDED);
        self.dialect = false;
        Some(PathItem {
            at: at.clone(),
            path: path.to_owned(),
            summary,
            description,
            parameters,
            operations,
            departures,
        })
    }

    /// An Operation Object of `method`.
    fn operation(&mut self, method: Method, json: &Json, at: &Pointer) -> Option<Operation> {
        let mut members = self.members(json, at, "Operation Object")?;
        let tags = self.strings(&mut members, "tags");
        let summary = self.string(&mut members, "summary");
        let description = self.string(&mut members, "description");
        let _ = members.take("externalDocs");
        let operation_id = self.string(&mut members, "operationId");
        let parameters = self.array(&mut members, "parameters", |reader, json, at| {
            reader.referable(json, at, Self::parameter)
        });
        let request_body = self.object(&mut members, "requestBody", |reader, json, at| {
            reader.referable(json, at, Self::request_body)
        });
        let responses = self
            .object(&mut members, "responses", |reader, json, at| {
                let mut responses = reader.members(json, at, "Responses Object")?;
                let read = responses
                    .rest()
                    .into_iter()
                    .filter_map(|(key, value, at)| {
                        reader.status(key, &at)?;
                        reader
                            .referable(value, &at, Self::response)
                            .map(|item| Named {
                                name: key.to_owned(),
                                item,
                            })
                    })
                    .collect();
                Some(read)
            })
            .unwrap_or_else(|| {
                self.refuse(
                    at,
                    DESCRIPTION,
                    "\"responses\", which the Operation Object requires",
                    "none",
                );
                Vec::new()
            });
        let deprecated = self.boolean(&mut members, "deprecated");
        let security = self.security(&mut members);
        let _ = self.array(&mut members, "servers", Self::server);
        let departures = self.departures(&mut members);
        self.finish(members, CALLS_EXCLUDED);
        Some(Operation {
            at: at.clone(),
            method,
            operation_id,
            summary,
            description,
            tags,
            parameters,
            request_body,
            responses,
            deprecated,
            security,
            departures,
        })
    }

    /// A key of the Responses Object.
    fn status(&mut self, key: &str, at: &Pointer) -> Option<Status> {
        let status = Status::of(key);
        if status.is_none() {
            self.refuse(
                at,
                DESCRIPTION,
                "a status code from 100 to 599, a range such as 4XX, or default",
                format!("the key \"{key}\""),
            );
        }
        status
    }

    /// A Parameter Object.
    fn parameter(&mut self, json: &Json, at: &Pointer) -> Option<Parameter> {
        let mut members = self.members(json, at, "Parameter Object")?;
        let name = self.required(&mut members, "name");
        let lower = name.to_ascii_lowercase();
        if !self.dialect
            && let Some((_, rule, instead)) = PARAMETER_EXCLUDED
                .iter()
                .find(|(excluded, _, _)| *excluded == lower)
        {
            self.refuse(
                &at.join("name"),
                rule,
                *instead,
                format!("the parameter \"{name}\""),
            );
        }
        let location = match self.required(&mut members, "in").as_str() {
            "query" => Location::Query,
            "querystring" => Location::QueryString,
            "header" => Location::Header,
            "path" => Location::Path,
            "cookie" => Location::Cookie,
            other => {
                if !other.is_empty() {
                    self.refuse(
                        &at.join("in"),
                        DESCRIPTION,
                        "query, querystring, header, path or cookie",
                        format!("\"{other}\""),
                    );
                }
                Location::Query
            }
        };
        let description = self.string(&mut members, "description");
        let required = self.boolean(&mut members, "required");
        let deprecated = self.boolean(&mut members, "deprecated");
        let _ = self.boolean(&mut members, "allowEmptyValue");
        let _ = self.boolean(&mut members, "allowReserved");
        let _ = self.string(&mut members, "style");
        let _ = self.boolean(&mut members, "explode");
        let schema = self.object(&mut members, "schema", Self::schema);
        let content = self.content(&mut members);
        if schema.is_some() == (content.len() == 1) {
            self.refuse(
                at,
                DESCRIPTION,
                "a parameter's schema or its content of one media type, exactly one of the two",
                format!(
                    "{} and {} media types",
                    if schema.is_some() {
                        "a schema"
                    } else {
                        "no schema"
                    },
                    content.len()
                ),
            );
        }
        let example = members.take("example").map(|(json, _)| json.clone());
        let examples = self.examples(&mut members);
        self.finish(members, &[]);
        Some(Parameter {
            at: at.clone(),
            name,
            location,
            description,
            required,
            deprecated,
            schema,
            content,
            example,
            examples,
        })
    }

    /// `examples` of `members`: a map of Example Objects or references.
    fn examples(&mut self, members: &mut Members<'_>) -> Vec<Named<Referable<Example>>> {
        self.map(
            members,
            "examples",
            "map of Example Objects",
            |reader, _, json, at| reader.referable(json, at, Self::example),
        )
    }

    /// An Example Object.
    fn example(&mut self, json: &Json, at: &Pointer) -> Option<Example> {
        let mut members = self.members(json, at, "Example Object")?;
        let summary = self.string(&mut members, "summary");
        let description = self.string(&mut members, "description");
        let data = members
            .take("dataValue")
            .map(|(json, at)| (json.clone(), at));
        let value = members.take("value").map(|(json, at)| (json.clone(), at));
        let (value, value_at) = data
            .or(value)
            .map_or((None, at.clone()), |(json, at)| (Some(json), at));
        let _ = self.string(&mut members, "serializedValue");
        let _ = self.string(&mut members, "externalValue");
        self.finish(members, &[]);
        Some(Example {
            at: at.clone(),
            summary,
            description,
            value,
            value_at,
        })
    }

    /// `content` of `members`: a map of media types.
    fn content(&mut self, members: &mut Members<'_>) -> Vec<MediaType> {
        self.map(
            members,
            "content",
            "map of Media Type Objects",
            Self::media_type,
        )
        .into_iter()
        .map(|named| named.item)
        .collect()
    }

    /// A Media Type Object of the media type `name`.
    fn media_type(&mut self, name: &str, json: &Json, at: &Pointer) -> Option<MediaType> {
        let mut members = self.members(json, at, "Media Type Object")?;
        let schema = self.object(&mut members, "schema", Self::schema);
        let item_schema = self.object(&mut members, "itemSchema", Self::schema);
        let example = members.take("example").map(|(json, _)| json.clone());
        let examples = self.examples(&mut members);
        self.finish(members, &[]);
        Some(MediaType {
            at: at.clone(),
            name: name.to_owned(),
            schema,
            item_schema,
            example,
            examples,
        })
    }

    /// A Request Body Object.
    fn request_body(&mut self, json: &Json, at: &Pointer) -> Option<RequestBody> {
        let mut members = self.members(json, at, "Request Body Object")?;
        let body = RequestBody {
            at: at.clone(),
            description: self.string(&mut members, "description"),
            required: self.boolean(&mut members, "required"),
            content: self.content(&mut members),
        };
        self.finish(members, &[]);
        Some(body)
    }

    /// A Response Object.
    fn response(&mut self, json: &Json, at: &Pointer) -> Option<Response> {
        let mut members = self.members(json, at, "Response Object")?;
        let summary = self.string(&mut members, "summary");
        let description = self.required(&mut members, "description");
        let headers = self.map(
            &mut members,
            "headers",
            "map of Header Objects",
            |reader, _, json, at| reader.referable(json, at, Self::header),
        );
        let content = self.content(&mut members);
        let _ = members.take("links");
        self.finish(members, &[]);
        Some(Response {
            at: at.clone(),
            summary,
            description,
            headers,
            content,
        })
    }

    /// A Header Object.
    fn header(&mut self, json: &Json, at: &Pointer) -> Option<Header> {
        let mut members = self.members(json, at, "Header Object")?;
        let header = Header {
            at: at.clone(),
            description: self.string(&mut members, "description"),
            required: self.boolean(&mut members, "required"),
            deprecated: self.boolean(&mut members, "deprecated"),
            schema: self.object(&mut members, "schema", Self::schema),
        };
        let _ = self.string(&mut members, "style");
        let _ = self.boolean(&mut members, "explode");
        let _ = members.take("example");
        let _ = self.examples(&mut members);
        self.finish(members, &[]);
        Some(header)
    }

    /// The Components Object.
    fn components(&mut self, json: &Json, at: &Pointer) -> Option<Components> {
        let mut members = self.members(json, at, "Components Object")?;
        let components = Components {
            schemas: self.map(
                &mut members,
                "schemas",
                "map of Schema Objects",
                |reader, _, json, at| reader.schema(json, at),
            ),
            responses: self.map(
                &mut members,
                "responses",
                "map of Response Objects",
                |reader, _, json, at| reader.referable(json, at, Self::response),
            ),
            parameters: self.map(
                &mut members,
                "parameters",
                "map of Parameter Objects",
                |reader, _, json, at| reader.referable(json, at, Self::parameter),
            ),
            examples: self.examples(&mut members),
            request_bodies: self.map(
                &mut members,
                "requestBodies",
                "map of Request Body Objects",
                |reader, _, json, at| reader.referable(json, at, Self::request_body),
            ),
            headers: self.map(
                &mut members,
                "headers",
                "map of Header Objects",
                |reader, _, json, at| reader.referable(json, at, Self::header),
            ),
            security_schemes: self.map(
                &mut members,
                "securitySchemes",
                "map of Security Scheme Objects",
                |reader, _, json, at| reader.security_scheme(json, at),
            ),
        };
        self.finish(members, CALLS_EXCLUDED);
        Some(components)
    }

    /// A Security Scheme Object: a client certificate, or a bound token.
    fn security_scheme(&mut self, json: &Json, at: &Pointer) -> Option<SecurityScheme> {
        let mut members = self.members(json, at, "Security Scheme Object")?;
        let kind_of = self.required(&mut members, "type");
        let description = self.string(&mut members, "description");
        let _ = self.boolean(&mut members, "deprecated");
        let allowed = "a scheme of type mutualTLS, of type http with the scheme Bearer or DPoP, \
                       or of type oauth2 with the clientCredentials flow alone";
        let kind = match kind_of.as_str() {
            "mutualTLS" => Some(SecurityKind::MutualTls),
            "http" => {
                let scheme = self.required(&mut members, "scheme");
                let _ = self.string(&mut members, "bearerFormat");
                if scheme.eq_ignore_ascii_case("bearer") {
                    Some(SecurityKind::Bearer)
                } else if scheme.eq_ignore_ascii_case("dpop") {
                    Some(SecurityKind::Dpop)
                } else {
                    self.refuse(
                        &at.join("scheme"),
                        "API-023",
                        allowed,
                        format!("the scheme \"{scheme}\""),
                    );
                    None
                }
            }
            "oauth2" => {
                let _ = self.string(&mut members, "oauth2MetadataUrl");
                if !members.entries.iter().any(|(name, _)| name == "flows") {
                    self.refuse(
                        at,
                        DESCRIPTION,
                        "\"flows\", which a scheme of type oauth2 requires",
                        "none",
                    );
                }
                self.object(&mut members, "flows", Self::flows)
                    .map(SecurityKind::ClientCredentials)
            }
            "" => None,
            other => {
                for name in [
                    "name",
                    "in",
                    "flows",
                    "openIdConnectUrl",
                    "oauth2MetadataUrl",
                ] {
                    let _ = members.take(name);
                }
                self.refuse(
                    &at.join("type"),
                    "API-023",
                    allowed,
                    format!("the type \"{other}\""),
                );
                None
            }
        };
        self.finish(members, &[]);
        Some(SecurityScheme {
            at: at.clone(),
            kind: kind?,
            description,
        })
    }

    /// The OAuth Flows Object: the client-credentials grant's flow, every
    /// other refused.
    fn flows(&mut self, json: &Json, at: &Pointer) -> Option<ClientCredentials> {
        let mut members = self.members(json, at, "OAuth Flows Object")?;
        let flow = self.object(&mut members, "clientCredentials", |reader, json, at| {
            let mut members = reader.members(json, at, "OAuth Flow Object")?;
            let endpoint = reader.required(&mut members, "tokenUrl");
            let refresh_endpoint = reader.string(&mut members, "refreshUrl");
            let scopes = if members.entries.iter().any(|(name, _)| name == "scopes") {
                reader.map(
                    &mut members,
                    "scopes",
                    "map of scopes",
                    |reader, _, json, at| {
                        if let Json::String(text) = json {
                            Some(text.clone())
                        } else {
                            reader.refuse(
                                at,
                                DESCRIPTION,
                                "a scope's description, a string",
                                found(json),
                            );
                            None
                        }
                    },
                )
            } else {
                reader.refuse(
                    at,
                    DESCRIPTION,
                    "\"scopes\", which the OAuth Flow Object requires",
                    "none",
                );
                Vec::new()
            };
            reader.finish(members, &[]);
            Some(ClientCredentials {
                at: at.clone(),
                endpoint,
                refresh_endpoint,
                scopes,
            })
        });
        if flow.is_none()
            && !members
                .entries
                .iter()
                .any(|(name, _)| name == "clientCredentials")
        {
            self.refuse(at, "API-023", CLIENT_CREDENTIALS, "no clientCredentials");
        }
        self.finish(members, FLOWS_EXCLUDED);
        flow
    }

    /// A schema.
    fn schema(&mut self, json: &Json, at: &Pointer) -> Option<Schema> {
        let mut members = self.members(json, at, "Schema Object")?;
        let mut schema = Schema {
            at: at.clone(),
            reference: self.string(&mut members, "$ref"),
            types: match members.take("type") {
                None => Vec::new(),
                Some((json, at)) => self.types(json, &at),
            },
            ..Schema::default()
        };
        self.validation(&mut members, &mut schema);
        self.applicators(&mut members, &mut schema);
        self.annotations(&mut members, &mut schema);
        self.finish(members, SCHEMA_EXCLUDED);
        Some(schema)
    }

    /// A schema's keywords of validation but `type`: its format, its
    /// bounds, its values.
    fn validation(&mut self, members: &mut Members<'_>, schema: &mut Schema) {
        schema.format = self.string(members, "format").and_then(|word| {
            let format = Format::EVERY.into_iter().find(|format| format.word() == word);
            if format.is_none() {
                let at = schema.at.join("format");
                if word == "duration" {
                    self.refuse(
                        &at,
                        "API-020",
                        "no format: duration, which is ISO 8601's form and not the rulebook's; the value type's pattern",
                        "format \"duration\"",
                    );
                } else {
                    self.refuse(
                        &at,
                        DESCRIPTION,
                        "a format of JSON Schema 2020-12 or of the OpenAPI Format Registry",
                        format!("\"{word}\""),
                    );
                }
            }
            format
        });
        schema.pattern = self.string(members, "pattern").and_then(|source| {
            Pattern::read(&source)
                .map_err(|refused| {
                    self.refuse(
                        &schema.at.join("pattern"),
                        DESCRIPTION,
                        "an ECMA-262 pattern of the syntax the workspace's matcher reads, as JSON \
                         Schema 2020-12 asks",
                        format!(
                            "{}: {}",
                            Json::String(source.clone()),
                            atomos_error::said(&refused)
                        ),
                    );
                })
                .ok()
        });
        schema.min_length = self.count(members, "minLength");
        schema.max_length = self.count(members, "maxLength");
        schema.minimum = self.number(members, "minimum");
        schema.maximum = self.number(members, "maximum");
        schema.exclusive_minimum = self.number(members, "exclusiveMinimum");
        schema.exclusive_maximum = self.number(members, "exclusiveMaximum");
        schema.min_items = self.count(members, "minItems");
        schema.max_items = self.count(members, "maxItems");
        schema.unique_items = self.boolean(members, "uniqueItems");
        schema.enumeration = members.take("enum").and_then(|(json, at)| match json {
            Json::Array(values) => Some(values.clone()),
            other => {
                self.refuse(&at, DESCRIPTION, "\"enum\", an array", found(other));
                None
            }
        });
        schema.constant = members.take("const").map(|(json, _)| json.clone());
        schema.required = self.strings(members, "required");
    }

    /// A schema's keywords that apply schemas: its properties, its items,
    /// its compositions.
    fn applicators(&mut self, members: &mut Members<'_>, schema: &mut Schema) {
        schema.properties = self.map(
            members,
            "properties",
            "map of schemas",
            |reader, _, json, at| reader.schema(json, at),
        );
        schema.additional_properties =
            members
                .take("additionalProperties")
                .and_then(|(json, at)| match json {
                    Json::Boolean(allowed) => Some(Additional::Allowed(*allowed)),
                    other => self
                        .schema(other, &at)
                        .map(|schema| Additional::Schema(Box::new(schema))),
                });
        schema.unevaluated_properties =
            members
                .take("unevaluatedProperties")
                .and_then(|(json, at)| match json {
                    Json::Boolean(allowed) => Some(*allowed),
                    other => {
                        self.refuse(
                            &at,
                            DESCRIPTION,
                            "\"unevaluatedProperties\", a boolean",
                            found(other),
                        );
                        None
                    }
                });
        schema.items = self.object(members, "items", Self::schema).map(Box::new);
        schema.one_of = self.array(members, "oneOf", Self::schema);
        schema.all_of = self.array(members, "allOf", Self::schema);
        schema.content_media_type = self.string(members, "contentMediaType");
        schema.content_schema = self
            .object(members, "contentSchema", Self::schema)
            .map(Box::new);
    }

    /// A schema's annotations, and the standard's extensions.
    fn annotations(&mut self, members: &mut Members<'_>, schema: &mut Schema) {
        schema.title = self.string(members, "title");
        schema.description = self.string(members, "description");
        schema.default = members.take("default").map(|(json, _)| json.clone());
        schema.examples = members
            .take("examples")
            .map_or_else(Vec::new, |(json, at)| match json {
                Json::Array(values) => values.clone(),
                other => {
                    self.refuse(&at, DESCRIPTION, "\"examples\", an array", found(other));
                    Vec::new()
                }
            });
        schema.read_only = self.boolean(members, "readOnly");
        schema.write_only = self.boolean(members, "writeOnly");
        schema.deprecated = self.boolean(members, "deprecated");
        schema.immutable = self.boolean(members, "x-atomos-immutable");
        schema.personal_data = self.boolean(members, "x-atomos-personal-data");
        schema.departures = self.departures(members);
    }

    /// `type`: a type's word, or an array of them.
    fn types(&mut self, json: &Json, at: &Pointer) -> Vec<Type> {
        let words: Vec<(&Json, Pointer)> = match json {
            Json::Array(items) => items
                .iter()
                .enumerate()
                .map(|(index, item)| (item, at.join(index)))
                .collect(),
            other => vec![(other, at.clone())],
        };
        let mut types = Vec::new();
        for (word, at) in words {
            match Type::EVERY.into_iter().find(|kind| Json::String(kind.word().to_owned()) == *word) {
                Some(kind) => types.push(kind),
                None => self.refuse(
                    &at,
                    DESCRIPTION,
                    "a type of JSON Schema: null, boolean, integer, number, string, array or object",
                    found(word),
                ),
            }
        }
        types
    }
}

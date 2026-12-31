// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s`: `codegen/src/v1/fvr.rs`, `codegen/src/v1/ops.rs`; the router
//! a table of rules, where s3s generates a dispatch.
//!
//! The operation catalogue: every operation of the model with its HTTP
//! binding as the router reads it, each either served -- a variant of
//! `Operation` -- or refused by its name.
//!
//! s3s's `collect_operations`, `PathPattern`, `collect_routes`,
//! `required_headers` and `required_query_strings` (`ops.rs`) emit each
//! operation's whole code and a router generated as bit-parallel dispatch
//! (`fvr.rs`). Here the router is a table, one rule an operation, which
//! `atomos-s3`'s `operation` module interprets: the rules are read where a
//! person can check them against the model, and the choice among them is
//! written once, by hand, where its tests are. A rule holds what tells its operation apart:
//!
//! - its method and the shape of its path -- the service, a bucket or an
//!   object;
//! - its *tag*, the one query parameter of its URI given without a value
//!   (`?acl`), and its *patterns*, those given with one (`list-type=2`);
//! - its *identifier*, the URI's `x-id`, which SDKs may send and the
//!   router reads only to choose among rules nothing else tells apart;
//! - the query parameters and headers its input requires (`uploadId`,
//!   `x-amz-copy-source`), which tell apart the rules of one path that
//!   carry no tag.
//!
//! An operation of a path of its own (`/WriteGetObjectResponse`, which S3
//! Object Lambda addresses by a host of its own) has no rule, and is never
//! served: the path is read as a bucket's name, and S3's bucket names are
//! lower case, so the request's address is refused before a rule is read.

use std::collections::BTreeSet;

use proc_macro2::TokenStream;
use quote::quote;

use crate::Error;
use crate::documentation::{inner, outer};
use crate::model::{HEADER, HTTP, Model, QUERY, REQUIRED, Shape};
use crate::naming::{ident, is_identifier};
use crate::pins::Served;

/// The namespace of the model's shapes.
pub(crate) const NAMESPACE: &str = "com.amazonaws.s3#";

/// An operation of the model, read for its rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Bound {
    /// Its name: `GetObject`.
    pub(crate) name: String,
    /// Its HTTP method: `GET`.
    pub(crate) method: String,
    /// Its URI as the model writes it.
    pub(crate) uri: String,
    /// The shape of its path.
    pub(crate) path: Path,
    /// Its tag.
    pub(crate) tag: Option<String>,
    /// Its patterns, each a parameter and its value.
    pub(crate) patterns: Vec<(String, String)>,
    /// Its identifier, the URI's `x-id`.
    pub(crate) identifier: Option<String>,
    /// The query parameters its input requires.
    pub(crate) query: Vec<String>,
    /// The headers its input requires, in lower case.
    pub(crate) headers: Vec<String>,
}

/// The shape of an operation's path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Path {
    /// `/`: the service.
    Root,
    /// `/{Bucket}`.
    Bucket,
    /// `/{Bucket}/{Key+}`.
    Object,
    /// A path of its own: `/WriteGetObjectResponse`, which has no rule.
    Literal(String),
}

/// The service's operations, each read for its rule, in the order of
/// their names.
///
/// # Errors
///
/// [`Error`] for a model with no service, an operation it names that it
/// does not define or that has no HTTP binding the router can read.
pub(crate) fn operations(model: &Model) -> Result<Vec<Bound>, Error> {
    let service = model
        .shapes
        .values()
        .find(|shape| shape.kind == "service")
        .ok_or(Error::Serviceless)?;
    let mut bound = Vec::new();
    for target in &service.operations {
        let shape = defined(model, &target.target)?;
        bound.push(operation(model, &target.target, shape)?);
    }
    bound.sort_by(|one, other| one.name.cmp(&other.name));
    Ok(bound)
}

/// The shape `name` of `model`.
///
/// # Errors
///
/// [`Error::Undefined`] where the model defines none.
pub(crate) fn defined<'a>(model: &'a Model, name: &str) -> Result<&'a Shape, Error> {
    model.shapes.get(name).ok_or_else(|| Error::Undefined {
        shape: name.to_owned(),
    })
}

/// The operation `target`, read for its rule.
fn operation(model: &Model, target: &str, shape: &Shape) -> Result<Bound, Error> {
    let name = target.strip_prefix(NAMESPACE).unwrap_or(target).to_owned();
    let unbound = || Error::Unbound {
        operation: name.clone(),
    };
    let http = shape.traits.get(HTTP).ok_or_else(unbound)?;
    let method = http
        .get("method")
        .and_then(atomos_json::Value::as_str)
        .ok_or_else(unbound)?
        .to_owned();
    let uri = http
        .get("uri")
        .and_then(atomos_json::Value::as_str)
        .ok_or_else(unbound)?
        .to_owned();
    let unread = || Error::Uri {
        operation: name.clone(),
        uri: uri.clone(),
    };
    let (path, query) = uri.split_once('?').unwrap_or((&uri, ""));
    let path = match path {
        "/" => Path::Root,
        "/{Bucket}" => Path::Bucket,
        "/{Bucket}/{Key+}" => Path::Object,
        literal => Path::Literal(
            literal
                .strip_prefix('/')
                .filter(|rest| is_identifier(rest))
                .ok_or_else(unread)?
                .to_owned(),
        ),
    };
    let (mut tag, mut patterns, mut identifier) = (None, Vec::new(), None);
    for parameter in query.split('&').filter(|parameter| !parameter.is_empty()) {
        match parameter.split_once('=') {
            Some(("x-id", value)) => identifier = Some(value.to_owned()),
            Some((key, value)) => patterns.push((key.to_owned(), value.to_owned())),
            None if tag.is_none() => tag = Some(parameter.to_owned()),
            None => return Err(unread()),
        }
    }
    let (mut query, mut headers) = (Vec::new(), Vec::new());
    if let Some(input) = &shape.input {
        for (_, member) in &defined(model, &input.target)?.members.0 {
            if !member.has(REQUIRED) {
                continue;
            }
            if let Some(parameter) = member.text(QUERY) {
                query.push(parameter.to_owned());
            }
            if let Some(header) = member.text(HEADER) {
                headers.push(header.to_ascii_lowercase());
            }
        }
    }
    Ok(Bound {
        name,
        method,
        uri,
        path,
        tag,
        patterns,
        identifier,
        query,
        headers,
    })
}

/// The file of the catalogue: the served operations, in the order the
/// pins list them, and every operation's rule.
///
/// # Errors
///
/// [`Error::Unserved`] where an operation served is none of the model's,
/// [`Error::Method`] where an operation's method is none of the five the
/// router reads.
pub(crate) fn generated(operations: &[Bound], served: &[Served]) -> Result<TokenStream, Error> {
    for wanted in served {
        if !operations
            .iter()
            .any(|bound| bound.name == wanted.operation)
        {
            return Err(Error::Unserved {
                operation: wanted.operation.clone(),
            });
        }
    }
    let serving: BTreeSet<&str> = served
        .iter()
        .map(|wanted| wanted.operation.as_str())
        .collect();
    let variants = served.iter().map(|wanted| {
        let name = ident(&wanted.operation);
        let uri = operations
            .iter()
            .find(|bound| bound.name == wanted.operation)
            .map_or_else(String::new, |bound| {
                format!("{} {}", bound.method, bound.uri)
            });
        let documentation = outer(&format!(
            "`{}`, `{uri}`: {}.",
            wanted.operation,
            wanted.class.word()
        ));
        quote!(#documentation #name,)
    });
    let names: Vec<_> = served
        .iter()
        .map(|wanted| ident(&wanted.operation))
        .collect();
    let words = served.iter().map(|wanted| wanted.operation.as_str());
    let count = proc_macro2::Literal::usize_unsuffixed(served.len());
    let mut rules = Vec::new();
    for bound in operations {
        rules.extend(rule(bound, serving.contains(bound.name.as_str()))?);
    }
    let rule_count = proc_macro2::Literal::usize_unsuffixed(rules.len());
    let module = inner(&format!(
        "The operation catalogue, from AWS's Smithy model of S3: the {} operations atomos\n\
         serves, and the rule of {} of the model's {}, served or refused by its name; the\n\
         others' paths are their own, which no bucket's name is.",
        served.len(),
        rules.len(),
        operations.len()
    ));
    let summary = outer(
        "An operation atomos serves (own-s3-gateway Part I section 2): each with its HTTP\n\
         binding in the model and why it is served. Every other operation of the model is\n\
         refused by its name.",
    );
    let all = outer("Every operation served, in the order the pins list them.");
    let word = outer("The operation's name, as the model writes it.");
    let table = outer("Every operation's rule, in the order of their names.");
    Ok(quote! {
        #module
        use super::{Path, Rule, Target};
        #summary
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Operation {
            #(#variants)*
        }
        impl Operation {
            #all
            pub const ALL: [Self; #count] = [#(Self::#names),*];
            #word
            #[must_use]
            pub fn word(self) -> &'static str {
                match self {
                    #(Self::#names => #words,)*
                }
            }
        }
        #table
        pub(super) const RULES: [Rule; #rule_count] = [#(#rules),*];
    })
}

/// The rule of `bound`, served or refused; none for a path of its own,
/// which no request's address reaches.
///
/// # Errors
///
/// [`Error::Method`] for a method none of the five the router reads --
/// `DELETE`, `GET`, `HEAD`, `POST`, `PUT` --
/// [`Error::Uri`] for a path of its own served.
fn rule(bound: &Bound, served: bool) -> Result<Option<TokenStream>, Error> {
    let method = match bound.method.as_str() {
        "DELETE" | "GET" | "HEAD" | "POST" | "PUT" => &bound.method,
        _ => {
            return Err(Error::Method {
                operation: bound.name.clone(),
                method: bound.method.clone(),
            });
        }
    };
    let path = match &bound.path {
        Path::Root => quote!(Path::Root),
        Path::Bucket => quote!(Path::Bucket),
        Path::Object => quote!(Path::Object),
        Path::Literal(_) if served => {
            return Err(Error::Uri {
                operation: bound.name.clone(),
                uri: bound.uri.clone(),
            });
        }
        Path::Literal(_) => return Ok(None),
    };
    let optional = |value: &Option<String>| {
        value
            .as_ref()
            .map_or_else(|| quote!(None), |text| quote!(Some(#text)))
    };
    let tag = optional(&bound.tag);
    let identifier = optional(&bound.identifier);
    let patterns = bound
        .patterns
        .iter()
        .map(|(key, value)| quote!((#key, #value)));
    let query = &bound.query;
    let headers = &bound.headers;
    let name = &bound.name;
    let target = if served {
        let variant = ident(name);
        quote!(Target::Served(Operation::#variant))
    } else {
        quote!(Target::Refused(#name))
    };
    Ok(Some(quote! {
        Rule {
            method: #method,
            path: #path,
            tag: #tag,
            patterns: &[#(#patterns),*],
            identifier: #identifier,
            query: &[#(#query),*],
            headers: &[#(#headers),*],
            target: #target,
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::{Bound, Path, generated, operations};
    use crate::Error;
    use crate::model::read;
    use crate::pins::{Class, Served};

    /// A model of one service and the operations `shapes` add, each
    /// `(name, method, uri, input members)`.
    fn model(operations: &[(&str, &str, &str, &str)]) -> crate::model::Model {
        let names: Vec<String> = operations
            .iter()
            .map(|(name, ..)| format!(r#"{{"target": "com.amazonaws.s3#{name}"}}"#))
            .collect();
        let mut shapes = vec![format!(
            r#""com.amazonaws.s3#S": {{"type": "service", "operations": [{}]}}"#,
            names.join(",")
        )];
        for (name, method, uri, members) in operations {
            shapes.push(format!(
                r#""com.amazonaws.s3#{name}": {{"type": "operation",
                    "input": {{"target": "com.amazonaws.s3#{name}Request"}},
                    "traits": {{"smithy.api#http": {{"method": "{method}", "uri": "{uri}"}}}}}},
                  "com.amazonaws.s3#{name}Request": {{"type": "structure", "members": {{{members}}}}}"#
            ));
        }
        read(format!(r#"{{"shapes": {{{}}}}}"#, shapes.join(",")).as_bytes()).expect("a model")
    }

    const UPLOAD: &str = r#""Bucket": {"target": "a", "traits": {"smithy.api#httpLabel": {}, "smithy.api#required": {}}},
        "PartNumber": {"target": "a", "traits": {"smithy.api#httpQuery": "partNumber", "smithy.api#required": {}}},
        "Source": {"target": "a", "traits": {"smithy.api#httpHeader": "X-Amz-Copy-Source", "smithy.api#required": {}}},
        "Optional": {"target": "a", "traits": {"smithy.api#httpHeader": "x-amz-optional"}}"#;

    /// Partition: each shape of a path, a tag, patterns, an identifier,
    /// and required members of the query and the headers.
    #[test]
    fn an_operation_s_uri_and_required_members_are_read_into_its_rule() {
        let bound = operations(&model(&[
            (
                "UploadPartCopy",
                "PUT",
                "/{Bucket}/{Key+}?x-id=UploadPartCopy",
                UPLOAD,
            ),
            (
                "Select",
                "POST",
                "/{Bucket}/{Key+}?select&select-type=2",
                "",
            ),
            ("ListBuckets", "GET", "/?x-id=ListBuckets", ""),
            ("GetBucketAcl", "GET", "/{Bucket}?acl", ""),
            (
                "WriteGetObjectResponse",
                "POST",
                "/WriteGetObjectResponse",
                "",
            ),
        ]))
        .expect("the operations read");
        let names: Vec<&str> = bound.iter().map(|one| one.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "GetBucketAcl",
                "ListBuckets",
                "Select",
                "UploadPartCopy",
                "WriteGetObjectResponse"
            ]
        );
        assert_eq!(bound[0].path, Path::Bucket);
        assert_eq!(bound[0].tag.as_deref(), Some("acl"));
        assert_eq!(bound[1].path, Path::Root);
        assert_eq!(bound[1].identifier.as_deref(), Some("ListBuckets"));
        assert_eq!(bound[2].tag.as_deref(), Some("select"));
        assert_eq!(
            bound[2].patterns,
            [("select-type".to_owned(), "2".to_owned())]
        );
        assert_eq!(
            bound[3],
            Bound {
                name: "UploadPartCopy".to_owned(),
                method: "PUT".to_owned(),
                uri: "/{Bucket}/{Key+}?x-id=UploadPartCopy".to_owned(),
                path: Path::Object,
                tag: None,
                patterns: Vec::new(),
                identifier: Some("UploadPartCopy".to_owned()),
                query: vec!["partNumber".to_owned()],
                headers: vec!["x-amz-copy-source".to_owned()],
            }
        );
        assert_eq!(
            bound[4].path,
            Path::Literal("WriteGetObjectResponse".to_owned())
        );
        let served = [Served {
            operation: "GetBucketAcl".to_owned(),
            class: Class::Needed,
        }];
        let text = generated(&bound, &served).expect("generated").to_string();
        assert!(
            text.contains("Target :: Served (Operation :: GetBucketAcl)"),
            "{text}"
        );
        assert!(
            text.contains("Target :: Refused (\"ListBuckets\")"),
            "{text}"
        );
        assert!(!text.contains("WriteGetObjectResponse"), "{text}");
        assert!(text.contains("[Rule ; 4]"), "{text}");
        let own = [Served {
            operation: "WriteGetObjectResponse".to_owned(),
            class: Class::Needed,
        }];
        let refused = generated(&bound, &own).expect_err("a path of its own served");
        assert!(
            matches!(&refused, Error::Uri { operation, .. } if operation == "WriteGetObjectResponse"),
            "{refused:?}"
        );
        assert!(
            text.contains("patterns : & [(\"select-type\" , \"2\")]"),
            "{text}"
        );
        assert!(
            text.contains("headers : & [\"x-amz-copy-source\"]"),
            "{text}"
        );
    }

    /// Partition: what the router could not read is refused, by name.
    #[test]
    fn a_model_the_router_cannot_read_is_refused_by_what_it_lacks() {
        for (operations, expected) in [
            (
                &[("A", "GET", "/{Bucket}?a&b", "")][..],
                "the operation A's URI \"/{Bucket}?a&b\" is none the router reads",
            ),
            (
                &[("A", "GET", "/a/b", "")][..],
                "the operation A's URI \"/a/b\" is none the router reads",
            ),
        ] {
            let refused = super::operations(&model(operations)).expect_err("refused");
            assert_eq!(refused.to_string(), expected);
        }
        // A required member's target is never read: only its traits are.
        assert!(
            super::operations(&model(&[(
                "A",
                "GET",
                "/",
                r#""M": {"target": "x", "traits": {"smithy.api#required": {}}}"#
            )]))
            .is_ok()
        );
        let unbound = read(
            br#"{"shapes": {"s#S": {"type": "service", "operations": [{"target": "s#A"}]},
                "s#A": {"type": "operation"}}}"#,
        )
        .expect("a model");
        assert_eq!(
            super::operations(&unbound)
                .expect_err("refused")
                .to_string(),
            "the operation s#A has no HTTP binding the router reads"
        );
        let methodless = read(
            br#"{"shapes": {"s#S": {"type": "service", "operations": [{"target": "s#A"}]},
                "s#A": {"type": "operation", "traits": {"smithy.api#http": {"uri": "/"}}}}}"#,
        )
        .expect("a model");
        assert!(matches!(
            super::operations(&methodless),
            Err(Error::Unbound { .. })
        ));
        let uriless = read(
            br#"{"shapes": {"s#S": {"type": "service", "operations": [{"target": "s#A"}]},
                "s#A": {"type": "operation", "traits": {"smithy.api#http": {"method": "GET"}}}}}"#,
        )
        .expect("a model");
        assert!(matches!(
            super::operations(&uriless),
            Err(Error::Unbound { .. })
        ));
        let inputless = read(
            br#"{"shapes": {"s#S": {"type": "service", "operations": [{"target": "s#A"}]},
                "s#A": {"type": "operation", "input": {"target": "s#Nothing"},
                    "traits": {"smithy.api#http": {"method": "GET", "uri": "/"}}}}}"#,
        )
        .expect("a model");
        assert_eq!(
            super::operations(&inputless)
                .expect_err("refused")
                .to_string(),
            "the model defines no shape s#Nothing"
        );
        let serviceless = read(br#"{"shapes": {}}"#).expect("a model");
        assert_eq!(
            super::operations(&serviceless)
                .expect_err("refused")
                .to_string(),
            "the model defines no service"
        );
        let missing =
            read(br#"{"shapes": {"s#S": {"type": "service", "operations": [{"target": "s#A"}]}}}"#)
                .expect("a model");
        assert!(matches!(
            super::operations(&missing),
            Err(Error::Undefined { .. })
        ));
    }

    #[test]
    fn an_operation_served_that_the_model_lacks_or_an_unknown_method_is_refused() {
        let bound = operations(&model(&[("A", "PATCH", "/", "")])).expect("read");
        let unknown = [Served {
            operation: "B".to_owned(),
            class: Class::Probed,
        }];
        assert_eq!(
            generated(&bound, &unknown)
                .expect_err("refused")
                .to_string(),
            "the pins serve the operation B, which the model does not define"
        );
        assert_eq!(
            generated(&bound, &[]).expect_err("refused").to_string(),
            "the operation A's method PATCH is none the router reads"
        );
    }
}

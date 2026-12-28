// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s`: `codegen/src/v1/dto.rs`, `codegen/src/v1/ops.rs`; the
//! bindings as data, where s3s generates the code that fills each input.
//!
//! The bindings: each served operation's input members as the model binds
//! them to a request -- a label of the path, a query parameter, a header,
//! a prefix of headers, the body -- with what each is and whether atomos
//! reads it or refuses it wherever it is given.
//!
//! s3s's generator generates each input as a structure and the code that
//! fills it from a request. Here the bindings are data the service layer
//! reads (roadmap M23.1, part 2), and the members the pins refuse -- the
//! capabilities roadmap M23.5 and S3 Q10 rule out -- are refused by the
//! data itself, so that no operation can read one by forgetting it.

use std::collections::BTreeSet;

use proc_macro2::TokenStream;
use quote::quote;

use crate::Error;
use crate::catalogue::{NAMESPACE, defined};
use crate::documentation::{inner, outer};
use crate::model::{HEADER, LABEL, Member, Model, QUERY, REQUIRED};
use crate::naming::ident;
use crate::pins::{Refusal, Served};

/// The trait of a member bound to every header whose name begins so.
const PREFIX: &str = "smithy.api#httpPrefixHeaders";

/// The trait of a member bound to the body.
const PAYLOAD: &str = "smithy.api#httpPayload";

/// The trait of a time's format.
const TIMESTAMP_FORMAT: &str = "smithy.api#timestampFormat";

/// The file of the bindings of the operations `served`, the members
/// `refused` refused.
///
/// # Errors
///
/// [`Error::Unrefusable`] where a member refused is no member of an
/// operation served; [`Error::Unbound`] where a member has no binding;
/// [`Error::Undefined`] for a shape the model lacks.
pub(crate) fn generated(
    model: &Model,
    served: &[Served],
    refused: &[Refusal],
) -> Result<TokenStream, Error> {
    let mut seen = BTreeSet::new();
    let mut constants = Vec::new();
    let mut arms = Vec::new();
    for wanted in served {
        let operation = defined(model, &format!("{NAMESPACE}{}", wanted.operation))?;
        let mut bindings = Vec::new();
        if let Some(input) = &operation.input {
            for (name, member) in &defined(model, &input.target)?.members.0 {
                seen.insert(name.as_str());
                bindings.push(binding(model, &wanted.operation, name, member, refused)?);
            }
        }
        let constant = ident(&upper_snake(&wanted.operation));
        let variant = ident(&wanted.operation);
        let documentation = outer(&format!("`{}`'s members.", wanted.operation));
        constants.push(quote! {
            #documentation
            const #constant: &[Binding] = &[#(#bindings),*];
        });
        arms.push(quote!(Self::#variant => #constant,));
    }
    for refusal in refused {
        if let Some(member) = refusal
            .members
            .iter()
            .find(|member| !seen.contains(member.as_str()))
        {
            return Err(Error::Unrefusable {
                member: member.clone(),
            });
        }
    }
    let module = inner(
        "Each served operation's input members as AWS's Smithy model of S3 binds them to a\n\
         request, each read or refused.",
    );
    let summary = outer(
        "Its input's members as the model binds them to a request, in the model's order:\n\
         each read, or refused wherever it is given.",
    );
    Ok(quote! {
        #module
        use super::{Binding, Disposition, Format, Kind, Location, Operation};
        impl Operation {
            #summary
            #[must_use]
            pub fn bindings(self) -> &'static [Binding] {
                match self {
                    #(#arms)*
                }
            }
        }
        #(#constants)*
    })
}

/// The binding of the member `name` of `operation`'s input.
fn binding(
    model: &Model,
    operation: &str,
    name: &str,
    member: &Member,
    refused: &[Refusal],
) -> Result<TokenStream, Error> {
    let location = if member.has(LABEL) {
        quote!(Location::Label)
    } else if let Some(parameter) = member.text(QUERY) {
        quote!(Location::Query(#parameter))
    } else if let Some(header) = member.text(HEADER) {
        let header = header.to_ascii_lowercase();
        quote!(Location::Header(#header))
    } else if let Some(prefix) = member.text(PREFIX) {
        let prefix = prefix.to_ascii_lowercase();
        quote!(Location::Prefix(#prefix))
    } else if member.has(PAYLOAD) {
        quote!(Location::Payload)
    } else {
        return Err(Error::Unbound {
            operation: format!("{operation}.{name}"),
        });
    };
    let kind = kind(model, &format!("{operation}.{name}"), member)?;
    let required = member.has(REQUIRED);
    let disposition = refused
        .iter()
        .find(|refusal| refusal.members.iter().any(|refused| refused == name))
        .map_or_else(
            || quote!(Disposition::Read),
            |refusal| {
                let why = &refusal.why;
                quote!(Disposition::Refused(#why))
            },
        );
    Ok(quote! {
        Binding {
            member: #name,
            location: #location,
            kind: #kind,
            required: #required,
            disposition: #disposition,
        }
    })
}

/// What `member` is: its shape's type, a time with its format -- the
/// member's, its shape's, or Smithy's default for where it is bound.
fn kind(model: &Model, name: &str, member: &Member) -> Result<TokenStream, Error> {
    let target = member.target.as_str();
    let unwritable = |what: &str| Error::Unwritable {
        member: name.to_owned(),
        what: what.to_owned(),
    };
    let kind = match target {
        "smithy.api#String" => "string",
        "smithy.api#Integer" => "integer",
        "smithy.api#Long" => "long",
        "smithy.api#Boolean" => "boolean",
        "smithy.api#Blob" => "blob",
        "smithy.api#Timestamp" => "timestamp",
        _ => defined(model, target)?.kind.as_str(),
    };
    let short = |name: &str| name.strip_prefix(NAMESPACE).unwrap_or(name).to_owned();
    Ok(match kind {
        "integer" => quote!(Kind::Integer),
        "long" => quote!(Kind::Long),
        "boolean" => quote!(Kind::Boolean),
        "blob" => quote!(Kind::Blob),
        "timestamp" => {
            let format = member
                .text(TIMESTAMP_FORMAT)
                .or_else(|| {
                    model
                        .shapes
                        .get(target)
                        .and_then(|shape| shape.text(TIMESTAMP_FORMAT))
                })
                .unwrap_or(if member.has(HEADER) {
                    "http-date"
                } else {
                    "date-time"
                });
            let format = match format {
                "http-date" => quote!(Format::HttpDate),
                "epoch-seconds" => quote!(Format::EpochSeconds),
                "date-time" => quote!(Format::DateTime),
                other => return Err(unwritable(other)),
            };
            quote!(Kind::Timestamp(#format))
        }
        "enum" => {
            let name = short(target);
            quote!(Kind::Enumeration(#name))
        }
        "list" => {
            let element = defined(model, target)?
                .member
                .as_ref()
                .map_or_else(String::new, |element| short(&element.target));
            quote!(Kind::List(#element))
        }
        "map" => quote!(Kind::Map),
        "structure" => {
            let name = short(target);
            quote!(Kind::Structure(#name))
        }
        "string" => quote!(Kind::Text),
        other => return Err(unwritable(other)),
    })
}

/// `name` in upper snake case, as a constant is named: `ListObjectsV2` is
/// `LIST_OBJECTS_V2`.
fn upper_snake(name: &str) -> String {
    let mut snake = String::with_capacity(name.len() + 4);
    let mut previous: Option<char> = None;
    for character in name.chars() {
        if character.is_ascii_uppercase()
            && previous.is_some_and(|before| before.is_ascii_lowercase() || before.is_ascii_digit())
        {
            snake.push('_');
        }
        snake.push(character.to_ascii_uppercase());
        previous = Some(character);
    }
    snake
}

#[cfg(test)]
mod tests {
    use super::{generated, upper_snake};
    use crate::model::read;
    use crate::pins::{Class, Refusal, Served};

    const MODEL: &[u8] = br#"{"shapes": {
        "com.amazonaws.s3#Put": {"type": "operation", "input": {"target": "com.amazonaws.s3#PutRequest"}},
        "com.amazonaws.s3#List": {"type": "operation"},
        "com.amazonaws.s3#PutRequest": {"type": "structure", "members": {
            "Bucket": {"target": "com.amazonaws.s3#Name", "traits": {"smithy.api#httpLabel": {}, "smithy.api#required": {}}},
            "PartNumber": {"target": "smithy.api#Integer", "traits": {"smithy.api#httpQuery": "partNumber"}},
            "Length": {"target": "com.amazonaws.s3#Length", "traits": {"smithy.api#httpHeader": "Content-Length"}},
            "Lock": {"target": "smithy.api#Boolean", "traits": {"smithy.api#httpHeader": "x-amz-lock"}},
            "Body": {"target": "smithy.api#Blob", "traits": {"smithy.api#httpPayload": {}}},
            "Since": {"target": "smithy.api#Timestamp", "traits": {"smithy.api#httpHeader": "If-Modified-Since"}},
            "Until": {"target": "com.amazonaws.s3#Until", "traits": {"smithy.api#httpHeader": "x-amz-until"}},
            "After": {"target": "smithy.api#Timestamp", "traits": {"smithy.api#httpQuery": "after"}},
            "Epoch": {"target": "smithy.api#Timestamp", "traits": {"smithy.api#httpQuery": "epoch", "smithy.api#timestampFormat": "epoch-seconds"}},
            "Class": {"target": "com.amazonaws.s3#StorageClass", "traits": {"smithy.api#httpHeader": "x-amz-storage-class"}},
            "Attributes": {"target": "com.amazonaws.s3#AttributesList", "traits": {"smithy.api#httpHeader": "x-amz-attributes"}},
            "Bare": {"target": "com.amazonaws.s3#Bare", "traits": {"smithy.api#httpHeader": "x-amz-bare"}},
            "Metadata": {"target": "com.amazonaws.s3#Metadata", "traits": {"smithy.api#httpPrefixHeaders": "X-Amz-Meta-"}},
            "Tagging": {"target": "com.amazonaws.s3#Tagging", "traits": {"smithy.api#httpPayload": {}}},
            "Name": {"target": "smithy.api#String", "traits": {"smithy.api#httpHeader": "x-amz-name"}},
            "Offset": {"target": "smithy.api#Long", "traits": {"smithy.api#httpQuery": "offset"}}
        }},
        "com.amazonaws.s3#Odd": {"type": "operation", "input": {"target": "com.amazonaws.s3#OddRequest"}},
        "com.amazonaws.s3#OddRequest": {"type": "structure", "members": {
            "Choice": {"target": "com.amazonaws.s3#Choice", "traits": {"smithy.api#httpHeader": "x-amz-choice"}}}},
        "com.amazonaws.s3#Choice": {"type": "union", "members": {}},
        "com.amazonaws.s3#Clock": {"type": "operation", "input": {"target": "com.amazonaws.s3#ClockRequest"}},
        "com.amazonaws.s3#ClockRequest": {"type": "structure", "members": {
            "When": {"target": "smithy.api#Timestamp", "traits": {"smithy.api#httpHeader": "x-amz-when", "smithy.api#timestampFormat": "julian"}}}},
        "com.amazonaws.s3#Name": {"type": "string"},
        "com.amazonaws.s3#Length": {"type": "long"},
        "com.amazonaws.s3#Until": {"type": "timestamp", "traits": {"smithy.api#timestampFormat": "date-time"}},
        "com.amazonaws.s3#StorageClass": {"type": "enum", "members": {}},
        "com.amazonaws.s3#AttributesList": {"type": "list", "member": {"target": "com.amazonaws.s3#StorageClass"}},
        "com.amazonaws.s3#Bare": {"type": "list"},
        "com.amazonaws.s3#Metadata": {"type": "map"},
        "com.amazonaws.s3#Tagging": {"type": "structure", "members": {}},
        "com.amazonaws.s3#Unbound": {"type": "operation", "input": {"target": "com.amazonaws.s3#UnboundRequest"}},
        "com.amazonaws.s3#UnboundRequest": {"type": "structure", "members": {
            "Loose": {"target": "smithy.api#String"}}}
    }}"#;

    fn served(operations: &[&str]) -> Vec<Served> {
        operations
            .iter()
            .map(|operation| Served {
                operation: (*operation).to_owned(),
                class: Class::Needed,
            })
            .collect()
    }

    fn refusing(members: &[&str]) -> Vec<Refusal> {
        vec![Refusal {
            members: members.iter().map(|member| (*member).to_owned()).collect(),
            why: "object lock".to_owned(),
        }]
    }

    /// Partition: every location, every kind, a time's format by the
    /// member, its shape and Smithy's default for its location, a member
    /// required, refused and read; an operation without input.
    #[test]
    fn every_location_and_kind_of_a_member_is_bound_as_the_model_says() {
        let model = read(MODEL).expect("a model");
        let text = generated(&model, &served(&["Put", "List"]), &refusing(&["Lock"]))
            .expect("generated")
            .to_string();
        for expected in [
            "Self :: Put => PUT",
            "Self :: List => LIST",
            "const LIST : & [Binding] = & []",
            "member : \"Bucket\" , location : Location :: Label , kind : Kind :: Text , required : true",
            "location : Location :: Query (\"partNumber\") , kind : Kind :: Integer , required : false",
            "location : Location :: Header (\"content-length\") , kind : Kind :: Long",
            "location : Location :: Query (\"offset\") , kind : Kind :: Long",
            "kind : Kind :: Boolean , required : false , disposition : Disposition :: Refused (\"object lock\")",
            "location : Location :: Payload , kind : Kind :: Blob",
            "Header (\"if-modified-since\") , kind : Kind :: Timestamp (Format :: HttpDate)",
            "Header (\"x-amz-until\") , kind : Kind :: Timestamp (Format :: DateTime)",
            "Query (\"after\") , kind : Kind :: Timestamp (Format :: DateTime)",
            "Query (\"epoch\") , kind : Kind :: Timestamp (Format :: EpochSeconds)",
            "kind : Kind :: Enumeration (\"StorageClass\")",
            "kind : Kind :: List (\"StorageClass\")",
            "kind : Kind :: List (\"\")",
            "location : Location :: Prefix (\"x-amz-meta-\") , kind : Kind :: Map",
            "kind : Kind :: Structure (\"Tagging\")",
            "member : \"Name\" , location : Location :: Header (\"x-amz-name\") , kind : Kind :: Text , required : false , disposition : Disposition :: Read",
        ] {
            assert!(text.contains(expected), "{expected}\n{text}");
        }
    }

    /// A member refused that no operation served has, a member with no
    /// binding, and an operation the model lacks are refused by name.
    #[test]
    fn a_binding_the_generator_cannot_write_is_refused_by_name() {
        let model = read(MODEL).expect("a model");
        for (operations, refused, expected) in [
            (
                &["Put"][..],
                &["Nowhere"][..],
                "the pins refuse the member Nowhere, which no operation served has",
            ),
            (
                &["Unbound"],
                &[],
                "the operation Unbound.Loose has no HTTP binding the router reads",
            ),
            (
                &["Missing"],
                &[],
                "the model defines no shape com.amazonaws.s3#Missing",
            ),
            (
                &["Odd"],
                &[],
                "the member Odd.Choice is of union, which the bindings do not write",
            ),
            (
                &["Clock"],
                &[],
                "the member Clock.When is of julian, which the bindings do not write",
            ),
        ] {
            let refused =
                generated(&model, &served(operations), &refusing(refused)).expect_err("refused");
            assert_eq!(refused.to_string(), expected);
        }
    }

    #[test]
    fn a_constant_s_name_is_the_operation_s_in_upper_snake_case() {
        for (name, expected) in [
            ("ListObjectsV2", "LIST_OBJECTS_V2"),
            ("GetObjectAcl", "GET_OBJECT_ACL"),
            ("UploadPartCopy", "UPLOAD_PART_COPY"),
        ] {
            assert_eq!(upper_snake(name), expected);
        }
    }
}

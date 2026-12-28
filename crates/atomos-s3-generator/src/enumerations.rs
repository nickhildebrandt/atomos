// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s`: `codegen/src/v1/dto.rs`; a word the model does not name
//! refused.
//!
//! The enumerations of the model the operations served reach -- through
//! their inputs and outputs, every structure, list and map below them --
//! each generated with the word every value is written with, and read
//! back from it, a word the model does not name refused.
//!
//! s3s's `collect_rust_types` writes the enumerations as string
//! enumerations, and keeps a word the model does not name as a value of
//! its own, so that a newer client's is passed on; atomos refuses it, so
//! that a value no code of atomos's knows is never stored or acted on as
//! if it were one.

use std::collections::BTreeSet;

use proc_macro2::TokenStream;
use quote::quote;

use crate::Error;
use crate::catalogue::{NAMESPACE, defined};
use crate::documentation::{inner, outer};
use crate::model::{ENUM_VALUE, Model};
use crate::naming::{camel, ident, is_identifier};
use crate::pins::Served;

/// The enumerations the operations `served` reach, by their absolute
/// names.
///
/// # Errors
///
/// [`Error::Undefined`] where a shape reached is none of the model's.
pub(crate) fn reached(model: &Model, served: &[Served]) -> Result<BTreeSet<String>, Error> {
    let mut seen = BTreeSet::new();
    let mut enumerations = BTreeSet::new();
    let mut waiting: Vec<String> = Vec::new();
    for wanted in served {
        let operation = defined(model, &format!("{NAMESPACE}{}", wanted.operation))?;
        waiting.extend(operation.input.iter().map(|target| target.target.clone()));
        waiting.extend(operation.output.iter().map(|target| target.target.clone()));
    }
    while let Some(name) = waiting.pop() {
        if name.starts_with("smithy.api#") || !seen.insert(name.clone()) {
            continue;
        }
        let shape = defined(model, &name)?;
        if shape.kind == "enum" {
            enumerations.insert(name);
            continue;
        }
        waiting.extend(
            shape
                .members
                .0
                .iter()
                .map(|(_, member)| member.target.clone()),
        );
        for member in [&shape.member, &shape.key, &shape.value]
            .into_iter()
            .flatten()
        {
            waiting.push(member.target.clone());
        }
    }
    Ok(enumerations)
}

/// The file of the enumerations `names` of `model`.
///
/// # Errors
///
/// [`Error::Identifier`] where a name is no identifier, [`Error::Twice`]
/// where two values of an enumeration have one name or one word.
pub(crate) fn generated(model: &Model, names: &BTreeSet<String>) -> Result<TokenStream, Error> {
    let mut items = Vec::new();
    for name in names {
        items.push(enumeration(model, name)?);
    }
    let module = inner(&format!(
        "The {} enumerations of AWS's Smithy model of S3 the operations served reach, each\n\
         value with the word S3 writes it with; a word the model does not name is refused\n\
         ([`super::Unknown`]).",
        names.len()
    ));
    Ok(quote! {
        #module
        use super::Unknown;
        #(#items)*
    })
}

/// The enumeration `name` of `model`.
fn enumeration(model: &Model, name: &str) -> Result<TokenStream, Error> {
    let shape = defined(model, name)?;
    let short = name.strip_prefix(NAMESPACE).unwrap_or(name);
    let unidentified = |text: &str| Error::Identifier {
        name: text.to_owned(),
    };
    if !is_identifier(short) {
        return Err(unidentified(short));
    }
    let mut values: Vec<(String, String)> = Vec::new();
    for (member, traits) in &shape.members.0 {
        let variant = camel(member);
        if !is_identifier(&variant) {
            return Err(unidentified(member));
        }
        let word = traits.text(ENUM_VALUE).unwrap_or(member).to_owned();
        if let Some((twice, _)) = values
            .iter()
            .find(|(earlier, written)| *earlier == variant || *written == word)
        {
            return Err(Error::Twice {
                enumeration: short.to_owned(),
                value: twice.clone(),
            });
        }
        values.push((variant, word));
    }
    let type_name = ident(short);
    let variants = values.iter().map(|(variant, word)| {
        let documentation = outer(&format!("`{word}`."));
        let variant = ident(variant);
        quote!(#documentation #variant,)
    });
    let names: Vec<_> = values.iter().map(|(variant, _)| ident(variant)).collect();
    let words = values.iter().map(|(_, word)| word);
    let count = proc_macro2::Literal::usize_unsuffixed(values.len());
    let summary = outer(&format!(
        "The model's `{short}`: the words S3 writes it with."
    ));
    let all = outer("Every value, in the model's order.");
    let word = outer("The word the value is written with.");
    let read = outer("The value written as `word`.");
    Ok(quote! {
        #summary
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum #type_name {
            #(#variants)*
        }
        impl #type_name {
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
        impl std::str::FromStr for #type_name {
            type Err = Unknown;
            #read
            fn from_str(word: &str) -> Result<Self, Self::Err> {
                Self::ALL
                    .into_iter()
                    .find(|value| value.word() == word)
                    .ok_or_else(|| Unknown::of(#short, word))
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{generated, reached};
    use crate::model::read;
    use crate::pins::{Class, Served};

    const MODEL: &[u8] = br#"{"shapes": {
        "com.amazonaws.s3#Get": {"type": "operation",
            "input": {"target": "com.amazonaws.s3#GetRequest"},
            "output": {"target": "com.amazonaws.s3#GetOutput"}},
        "com.amazonaws.s3#GetRequest": {"type": "structure", "members": {
            "Class": {"target": "com.amazonaws.s3#StorageClass"},
            "Name": {"target": "smithy.api#String"},
            "Again": {"target": "com.amazonaws.s3#StorageClass"}}},
        "com.amazonaws.s3#GetOutput": {"type": "structure", "members": {
            "Tags": {"target": "com.amazonaws.s3#Tags"},
            "Map": {"target": "com.amazonaws.s3#Map"}}},
        "com.amazonaws.s3#Tags": {"type": "list", "member": {"target": "com.amazonaws.s3#Mode"}},
        "com.amazonaws.s3#Map": {"type": "map", "key": {"target": "smithy.api#String"},
            "value": {"target": "com.amazonaws.s3#Status"}},
        "com.amazonaws.s3#StorageClass": {"type": "enum", "members": {
            "STANDARD": {"target": "smithy.api#Unit", "traits": {"smithy.api#enumValue": "STANDARD"}},
            "GLACIER_IR": {"target": "smithy.api#Unit", "traits": {"smithy.api#enumValue": "GLACIER_IR"}}}},
        "com.amazonaws.s3#Mode": {"type": "enum", "members": {
            "aws_kms": {"target": "smithy.api#Unit", "traits": {"smithy.api#enumValue": "aws:kms"}}}},
        "com.amazonaws.s3#Status": {"type": "enum", "members": {
            "Enabled": {"target": "smithy.api#Unit"}}},
        "com.amazonaws.s3#Unreached": {"type": "enum", "members": {}},
        "com.amazonaws.s3#Bad": {"type": "enum", "members": {
            "1x": {"target": "smithy.api#Unit"}}},
        "com.amazonaws.s3#Twice": {"type": "enum", "members": {
            "A": {"target": "smithy.api#Unit", "traits": {"smithy.api#enumValue": "a"}},
            "B": {"target": "smithy.api#Unit", "traits": {"smithy.api#enumValue": "a"}}}},
        "com.amazonaws.s3#Bad-Name": {"type": "enum", "members": {}}
    }}"#;

    fn served(operation: &str) -> Vec<Served> {
        vec![Served {
            operation: operation.to_owned(),
            class: Class::Needed,
        }]
    }

    /// The enumerations reached through a structure, a list's member and a
    /// map's value, each once, and no other.
    #[test]
    fn the_enumerations_reached_are_those_below_the_operations_served() {
        let model = read(MODEL).expect("a model");
        let found = reached(&model, &served("Get")).expect("reached");
        let names: Vec<&str> = found.iter().map(String::as_str).collect();
        assert_eq!(
            names,
            [
                "com.amazonaws.s3#Mode",
                "com.amazonaws.s3#Status",
                "com.amazonaws.s3#StorageClass"
            ]
        );
        let text = generated(&model, &found).expect("generated").to_string();
        assert!(
            text.contains("pub enum StorageClass { # [doc = \" `STANDARD`.\"] Standard"),
            "{text}"
        );
        assert!(text.contains("Self :: AwsKms => \"aws:kms\""), "{text}");
        assert!(text.contains("Self :: Enabled => \"Enabled\""), "{text}");
        assert!(
            text.contains("Unknown :: of (\"StorageClass\" , word)"),
            "{text}"
        );
        assert_eq!(
            reached(&model, &served("Nothing"))
                .expect_err("refused")
                .to_string(),
            "the model defines no shape com.amazonaws.s3#Nothing"
        );
    }

    /// Partition: an enumeration's name, a value's name, and two values
    /// of one name or one word.
    #[test]
    fn an_enumeration_that_cannot_be_written_is_refused_by_name() {
        let model = read(MODEL).expect("a model");
        for (name, expected) in [
            (
                "com.amazonaws.s3#Bad",
                "the model's name 1x is no identifier of Rust",
            ),
            (
                "com.amazonaws.s3#Bad-Name",
                "the model's name Bad-Name is no identifier of Rust",
            ),
            (
                "com.amazonaws.s3#Twice",
                "the enumeration Twice has the value A twice",
            ),
            (
                "com.amazonaws.s3#None",
                "the model defines no shape com.amazonaws.s3#None",
            ),
        ] {
            let refused =
                generated(&model, &BTreeSet::from([name.to_owned()])).expect_err("refused");
            assert_eq!(refused.to_string(), expected);
        }
    }
}

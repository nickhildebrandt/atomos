// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s`: `codegen/src/v1/error.rs`; the codes read from AWS's
//! documented table alone.
//!
//! S3's error codes: read from AWS's documented table, as s3s keeps it
//! (`data/s3_error_codes.json`, with the codes S3 answers but does not
//! document in `data/s3_extra_error_codes.json`), and generated as one
//! enumeration with each code's word and HTTP status.
//!
//! s3s's generator reads the codes from the model's documentation of
//! `Error.Code` and fills them up from the table. Here the table alone is
//! read: it is AWS's current list, where the
//! model's prose is older and HTML. Kept as s3s keeps them: the table's
//! groups of S3 itself and of its tagging, never those of the operations
//! atomos refuses (replication, `SelectObjectContent`); no code that is no
//! identifier (`503 SlowDown`, a misprint of `SlowDown`, and the `KMS.`
//! codes of a key service atomos does not use); and no code without an
//! HTTP status, which SOAP alone answers. A code in two groups is the
//! first's. A description is written in ASCII; one that cannot be is
//! refused, and the pins amend it (`amended`).

use std::collections::BTreeMap;

use proc_macro2::{Literal, TokenStream};
use quote::quote;
use serde::Deserialize;

use crate::Error;
use crate::documentation::{inner, outer, plain_block};
use crate::naming::{ident, is_identifier};

/// The groups of the table whose codes are generated, in the order a code
/// in two of them is taken.
pub(crate) const GROUPS: [&str; 2] = ["S3", "Tagging"];

/// The most lines Clippy's `too_many_lines` lets a function have.
const LONGEST: usize = 100;

/// One documented code.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Documented {
    /// Its word: `AccessDenied`.
    pub code: String,
    /// AWS's description.
    pub description: String,
    /// The HTTP status it is answered with; none for a code of SOAP's.
    pub http_status_code: Option<u16>,
    /// The group of the table it is in.
    #[serde(skip)]
    pub group: String,
}

atomos_error::error! {
    /// A table of error codes is not the table's shape.
    #[error("the error codes are no table of AWS's")]
    #[derive(Debug)]
    pub struct Malformed(#[source] pub atomos_json::Error);
}

/// Every code of the table in `bytes`, each with its group, in the
/// table's order.
///
/// # Errors
///
/// [`Malformed`] for bytes that are no table of groups of codes.
pub fn read(bytes: &[u8]) -> Result<Vec<Documented>, Malformed> {
    let groups: crate::model::Ordered<Vec<Documented>> =
        atomos_json::from_slice(bytes).map_err(Malformed)?;
    Ok(groups
        .0
        .into_iter()
        .flat_map(|(group, codes)| {
            codes.into_iter().map(move |code| Documented {
                group: group.clone(),
                ..code
            })
        })
        .collect())
}

/// The codes generated from `documented`, by their words: those of
/// [`GROUPS`], identifiers, with an HTTP status, a code in two groups the
/// first's.
#[must_use]
pub(crate) fn kept(documented: &[Documented]) -> BTreeMap<&str, (&str, u16)> {
    let mut kept = BTreeMap::new();
    for group in GROUPS {
        for code in documented.iter().filter(|code| code.group == group) {
            if let (true, Some(status)) = (is_identifier(&code.code), code.http_status_code) {
                kept.entry(code.code.as_str())
                    .or_insert((code.description.as_str(), status));
            }
        }
    }
    kept
}

/// The file of the error codes.
///
/// # Errors
///
/// [`Error::Unprintable`] for a code kept whose description holds a
/// character documentation in ASCII does not write.
pub(crate) fn generated(documented: &[Documented]) -> Result<TokenStream, Error> {
    let kept = kept(documented);
    let count = kept.len();
    let length = Literal::usize_unsuffixed(count);
    let variants = kept
        .iter()
        .map(|(word, (description, status))| {
            let block = plain_block(description).map_err(|character| Error::Unprintable {
                code: (*word).to_owned(),
                character,
            })?;
            let name = ident(word);
            let documentation = outer(&format!(
                "`{word}`, answered with HTTP {status}:\n\n{block}"
            ));
            Ok(quote!(#documentation #name,))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let names: Vec<_> = kept.keys().map(|word| ident(word)).collect();
    let words = kept.keys();
    // One arm a status, its codes the arm's alternatives, in the order of
    // the statuses.
    let mut by_status: BTreeMap<u16, Vec<_>> = BTreeMap::new();
    for (word, (_, status)) in &kept {
        by_status.entry(*status).or_default().push(ident(word));
    }
    let arms = by_status.iter().map(|(status, codes)| {
        let status = Literal::u16_unsuffixed(*status);
        quote!(#(Self::#codes)|* => #status,)
    });
    let module = inner(
        "S3's error codes, from AWS's documented table: each one's word and the HTTP status\n\
         it is answered with.",
    );
    let summary = outer(&format!(
        "An S3 error code: one of the {count} codes S3 documents, the words a response's\n\
         `<Code>` holds."
    ));
    // A match of an arm a code is as long as the table: longer than
    // Clippy's bound on a function, which is said where it is passed.
    let long = (count + 4 > LONGEST).then(
        || quote!(#[expect(clippy::too_many_lines, reason = "one arm a code of S3's table")]),
    );
    let all = outer("Every code, in the order of their words.");
    let word = outer("The word the code is written with in a response.");
    let status = outer("The HTTP status the code is answered with.");
    Ok(quote! {
        #module
        #summary
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum Code {
            #(#variants)*
        }
        impl Code {
            #all
            pub const ALL: [Self; #length] = [#(Self::#names),*];
            #word
            #[must_use]
            #long
            pub fn word(self) -> &'static str {
                match self {
                    #(Self::#names => #words,)*
                }
            }
            #status
            #[must_use]
            #long
            pub fn status(self) -> u16 {
                match self {
                    #(#arms)*
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{generated, kept, read};
    use crate::Error;

    const TABLE: &[u8] = br#"{
        "S3": [
            {"code": "AccessDenied", "description": "Access Denied", "http_status_code": 403},
            {"code": "503 SlowDown", "description": "Slow Down", "http_status_code": 503},
            {"code": "KMS.NotFoundException", "description": "None", "http_status_code": 400},
            {"code": "MissingAttachment", "description": "SOAP", "http_status_code": null},
            {"code": "InvalidTag", "description": "S3's own", "http_status_code": 400}
        ],
        "Tagging": [
            {"code": "InvalidTag", "description": "the tagging's", "http_status_code": 400},
            {"code": "TooManyTags", "description": "Too many", "http_status_code": 400}
        ],
        "SelectObjectContent": [
            {"code": "Busy", "description": "Select's", "http_status_code": 503}
        ]
    }"#;

    /// Partition: a code of a group kept, of a group not, no identifier,
    /// without a status, and in two groups.
    #[test]
    fn the_codes_kept_are_identifiers_with_a_status_of_s3_s_groups() {
        let documented = read(TABLE).expect("a table");
        assert_eq!(documented.len(), 8);
        assert_eq!(documented[5].group, "Tagging");
        let kept = kept(&documented);
        let words: Vec<&str> = kept.keys().copied().collect();
        assert_eq!(words, ["AccessDenied", "InvalidTag", "TooManyTags"]);
        assert_eq!(kept["InvalidTag"], ("S3's own", 400));
        let text = generated(&documented).expect("generated").to_string();
        assert!(text.contains("pub const ALL : [Self ; 3]"), "{text}");
        assert!(text.contains("Self :: AccessDenied => 403"), "{text}");
        assert!(
            text.contains("Self :: InvalidTag | Self :: TooManyTags => 400"),
            "{text}"
        );
    }

    /// Boundary: a table as long as Clippy's bound on a function says it
    /// passes it, a shorter one does not.
    #[test]
    fn a_table_longer_than_clippy_s_bound_says_its_matches_pass_it() {
        let table = |count: usize| {
            let codes: Vec<String> = (0..count)
                .map(|at| {
                    format!(r#"{{"code": "C{at}", "description": "d", "http_status_code": 400}}"#)
                })
                .collect();
            format!(r#"{{"S3": [{}]}}"#, codes.join(","))
        };
        let long = generated(&read(table(97).as_bytes()).expect("a table"))
            .expect("generated")
            .to_string();
        assert_eq!(
            long.matches("clippy :: too_many_lines").count(),
            2,
            "{long}"
        );
        let short = generated(&read(table(96).as_bytes()).expect("a table"))
            .expect("generated")
            .to_string();
        assert!(!short.contains("too_many_lines"), "{short}");
    }

    /// A description with a no-break space written with a plain one; one
    /// with a letter outside ASCII refused by its code, while a code not
    /// kept is never judged.
    #[test]
    fn a_description_outside_ascii_is_refused_by_its_code_unless_a_space() {
        let spaced = read(
            br#"{"S3": [{"code": "A", "description": "not\u00a0signed.", "http_status_code": 403},
                        {"code": "503 B", "description": "\u00c2", "http_status_code": 503}]}"#,
        )
        .expect("a table");
        let text = generated(&spaced).expect("generated").to_string();
        assert!(text.contains("not signed."), "{text}");
        let stray = read(
            br#"{"S3": [{"code": "A", "description": "not signed.\u00c2", "http_status_code": 403}]}"#,
        )
        .expect("a table");
        let refused = generated(&stray).expect_err("refused");
        assert!(
            matches!(&refused, Error::Unprintable { code, character: '\u{c2}' } if code == "A"),
            "{refused:?}"
        );
    }

    #[test]
    fn a_table_of_another_shape_is_malformed() {
        let refused = read(br#"{"S3": [{"code": "A"}]}"#).expect_err("no table");
        assert_eq!(refused.to_string(), "the error codes are no table of AWS's");
    }
}

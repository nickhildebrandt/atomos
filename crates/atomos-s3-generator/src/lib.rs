// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Rust code generated from AWS's Smithy model of S3, for the code
//! `atomos-s3` checks in (roadmap M23.1, decision 0348): generated once,
//! by `cargo xtask build generated s3`, into readable files that are never
//! edited by hand -- never at build time, by a build script or a macro. It
//! is adopted ahead of the code that will call what it generates: only
//! `atomos-manual-build` links it, as ci/dependency-direction.tsv's row of
//! `atomos-manual-build` admits ("the S3 operations' code generated from
//! AWS's pinned model"), and `atomos-s3`'s `operation` module, which it
//! writes, will be called by the service layer of roadmap row M23.1, part
//! 2.
//!
//! s3s's generator adopted (CONTRIBUTING.md §5d rule 47): its reading of
//! the model, its operations' HTTP bindings, its error codes and its
//! enumerations, followed file by file and held to atomos's rules, and
//! trimmed to what atomos serves. What differs, each where it is made:
//!
//! - **The inputs are pinned**: the model and the error codes' tables are
//!   files of `atomos-s3`'s `model/`, each held to its SHA-256 before it is
//!   read ([`pins`]).
//! - **What atomos does not serve is refused by name**: every operation of
//!   the model has its rule, and an operation the pins do not serve is
//!   refused by one generated refusal naming it, never accepted and
//!   ignored (`catalogue`).
//! - **A table, not a dispatcher**: the router is one rule an operation,
//!   interpreted by `atomos-s3`'s `operation` module, where s3s generates
//!   a bit-parallel dispatch over the same conditions (`catalogue`).
//! - **A word the model does not name is refused**, where s3s keeps it as
//!   a value of its own (`enumerations`).
//! - **No panic**: a model the generator cannot read is an [`Error`], where
//!   s3s's generator asserts.
//! - **Tokens, formatted by prettyplease**, where s3s writes text and runs
//!   rustfmt: generating runs no program (§3).
//! - **Bindings as data**: each served operation's input members as the
//!   model binds them to a request, each read or refused by the pins,
//!   where s3s generates a structure and the code that fills it
//!   (`bindings`).
//!
//! What s3s generates and atomos does not, for now: the operations' input
//! and output structures and their XML, the operation trait, the access
//! checks, and the conversions to AWS's SDK and to `MinIO`'s model -- the
//! service layer's (roadmap M23.1, part 2), which reads requests by the
//! rules and bindings here.

#![forbid(unsafe_code)]

mod bindings;
mod catalogue;
pub mod codes;
mod documentation;
mod enumerations;
mod file;
pub mod model;
mod naming;
pub mod pins;

use std::collections::BTreeMap;
use std::path::Path;

/// The generated files: each one's path, relative to `atomos-s3`'s root,
/// and its text.
pub type Files = BTreeMap<String, String>;

/// Where the operation catalogue goes, in `atomos-s3`.
pub const CATALOGUE: &str = "src/operation/catalogue.rs";

/// Where the error codes go, in `atomos-s3`.
pub const CODES: &str = "src/operation/codes.rs";

/// Where the enumerations go, in `atomos-s3`.
pub const ENUMERATIONS: &str = "src/operation/enumerations.rs";

/// Where the bindings go, in `atomos-s3`.
pub const BINDINGS: &str = "src/operation/bindings.rs";

atomos_error::error! {
    /// Why no code was generated.
    #[derive(Debug)]
    pub enum Error {
        /// The pins, or a file they name, are refused.
        #[error("the model's pins or files are refused")]
        Pins(#[from] pins::Error),
        /// The model defines no service.
        #[error("the model defines no service")]
        Serviceless,
        /// A shape named is not defined.
        #[error("the model defines no shape {shape}")]
        Undefined {
            /// Its absolute name.
            shape: String,
        },
        /// An operation has no HTTP binding.
        #[error("the operation {operation} has no HTTP binding the router reads")]
        Unbound {
            /// The operation.
            operation: String,
        },
        /// An operation's URI is none the router reads: a path other than the
        /// service, a bucket, an object or a word, or two tags.
        #[error("the operation {operation}'s URI {uri:?} is none the router reads")]
        Uri {
            /// The operation.
            operation: String,
            /// Its URI.
            uri: String,
        },
        /// An operation's method is none of the five the router reads.
        #[error("the operation {operation}'s method {method} is none the router reads")]
        Method {
            /// The operation.
            operation: String,
            /// Its method.
            method: String,
        },
        /// The pins serve an operation the model does not define.
        #[error("the pins serve the operation {operation}, which the model does not define")]
        Unserved {
            /// The operation.
            operation: String,
        },
        /// A name of the model is no identifier of Rust.
        #[error("the model's name {name} is no identifier of Rust")]
        Identifier {
            /// The name.
            name: String,
        },
        /// The pins refuse a member no operation served has.
        #[error("the pins refuse the member {member}, which no operation served has")]
        Unrefusable {
            /// The member.
            member: String,
        },
        /// A member is of a shape or a time's format the bindings do not
        /// write.
        #[error("the member {member} is of {what}, which the bindings do not write")]
        Unwritable {
            /// The operation and the member: `PutObject.Body`.
            member: String,
            /// The shape's type, or the time's format.
            what: String,
        },
        /// An error code's description holds a character documentation in
        /// ASCII does not write: neither printable ASCII nor white space.
        #[error(
            "the description of the error code {code} holds {character:?}, which documentation in \
             ASCII does not write; the pins amend it"
        )]
        Unprintable {
            /// The code.
            code: String,
            /// The character.
            character: char,
        },
        /// Two values of an enumeration have one name or one word.
        #[error("the enumeration {enumeration} has the value {value} twice")]
        Twice {
            /// The enumeration.
            enumeration: String,
            /// The value.
            value: String,
        },
        /// The generated code is no Rust prettyplease can format: a fault of
        /// this crate's, never of the model's.
        #[error("the code generated for {file} is no Rust file")]
        Unformatted {
            /// The file.
            file: String,
            /// What did not parse.
            #[source]
            cause: syn::Error,
        },
    }
}

/// The code generated from `sources`.
///
/// # Errors
///
/// [`Error`] where the model is not one the generator reads, or serves
/// an operation it does not define.
pub fn generate(sources: &pins::Sources) -> Result<Files, Error> {
    let operations = catalogue::operations(&sources.model)?;
    let reached = enumerations::reached(&sources.model, &sources.served)?;
    let mut files = Files::new();
    for (path, body) in [
        (
            BINDINGS,
            bindings::generated(&sources.model, &sources.served, &sources.refused)?,
        ),
        (
            CATALOGUE,
            catalogue::generated(&operations, &sources.served)?,
        ),
        (CODES, codes::generated(&sources.codes)?),
        (
            ENUMERATIONS,
            enumerations::generated(&sources.model, &reached)?,
        ),
    ] {
        files.insert(path.to_owned(), file::text(path, body)?);
    }
    Ok(files)
}

/// The code of `atomos-s3`, whose root is `root`, generated from the files
/// its pins name.
///
/// # Errors
///
/// [`Error::Pins`] where the pins or a file they name are refused; any
/// other [`Error`] of [`generate`].
pub fn regenerated(root: &Path) -> Result<Files, Error> {
    generate(&pins::sources(root)?)
}

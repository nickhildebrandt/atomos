// SPDX-License-Identifier: Apache-2.0

//! CDDL, the Concise Data Definition Language (RFC 8610), read once for
//! the workspace, and the codecs its rules describe generated from it: Rust
//! on `atomos-cbor` and C++ on Chromium's `//components/cbor`. The browser's
//! seam protocol is written once as a schema (roadmap M22.701), and both of its ends are generated from that one text.
//!
//! # What is read
//!
//! CDDL describes any CBOR; a codec is generated for the part of it a
//! protocol of records needs, and the rest is refused by name at its line
//! and column ([`reader`]):
//!
//! - rules `name = type`, each once; comments directly above a rule or a
//!   member are its documentation;
//! - arrays of named members, `[tab: tab, url: url]`, a record; a record
//!   that begins with an integer literal, `[3, tab: tab]`, is a message of
//!   that kind;
//! - a choice of such records, `command = hello / load / ...`, each of a
//!   kind of its own; and `type / null`, an optional value;
//! - an enumeration of named integers, `&(cut: 0, copy: 1)`;
//! - `uint .le n`, integer ranges `low..high`, `bool`, `tstr .size
//!   (least..most)`, `bstr .size (least..most)`, and a list of a bounded
//!   count, `[least*most type]`.
//!
//! Every length is bounded in the schema: a string without `.size`, an
//! integer without a range and a list without an upper bound are refused
//! ([`model::Gap`]). From the bounds the most bytes each message takes
//! encoded is computed, and a schema whose message could take more than
//! the bound on a message is refused: a message that fits its record is a
//! property of the schema, not of each sender's care. Maps, generics,
//! sockets, group choices and the other controls are not read: a protocol
//! of fixed records needs none of them, and a map's order of keys is the
//! one place where `atomos-cbor`'s deterministic form and Chromium's
//! canonical form differ.
//!
//! # What is generated
//!
//! [`rust::generated`] writes the types and their `wire::Item`s that the
//! crate generated into reads and writes them by; [`cpp::generated`]
//! writes the header, the source and the differential and fuzz test of the
//! same types for Chromium's tree. Both carry the schema's FNV-1a of 128
//! bits, the first message each side sends ([`generate`]).
//!
//! # Secrets and a person's data
//!
//! The options name the rules whose values are secrets -- a password, a
//! PIN -- once, as they name the rules of descriptors (`confidential`, a
//! name the lexicon of secrets below does not take for one's value): every
//! member whose rule is one, through any alias, is a secret, which the
//! Rust holds in `atomos_secret::SecretString` -- in secret memory, wiped
//! when it goes, its `Debug` the type and `withheld` -- and no record or
//! message that holds one is `Clone`, so that no copy of it is made by a
//! clone of the message. Every other text or byte string is a person's
//! -- an address they visit, a page's words, what they typed -- held in
//! the crate's `wire::Personal`, whose `Debug` says its length alone, but
//! where its rule is named public: the schema's digest, the engine's
//! version. A member named as a secret by the words of CONTRIBUTING §5d
//! rule 48 whose rule is none of the secrets is refused
//! ([`Error::Unsecret`]): the name and the rule cannot disagree.
//!
//! The crate does no input or output: `cargo xtask build generated
//! web-protocol` (`atomos-manual-build`) reads the schema and writes the
//! files [`protocols`] names; the lint stage's rule C-GENERATED-3 generates them
//! again from the schema and compares, byte for byte, so that a schema
//! changed without its code is refused before anything is built.
//!
//! # Example
//!
//! A schema of two messages, and the code generated from it:
//!
//! ```
//! use atomos_cddl::{Options, generate};
//!
//! let schema = "; What one side says.\nmessage = ping / pong\n\n\
//!     ; A ping.\nping = [0, id: 0..255]\n\n\
//!     ; Its answer.\npong = [1, id: 0..255]\n";
//! let options = Options {
//!     schema: "ping.cddl",
//!     descriptors: &["sealed-file"],
//!     confidential: &[],
//!     public: &[],
//!     most_message: 65_536,
//!     roots: &["message"],
//! };
//! let output = generate(schema, &options)?;
//! let (name, module) = &output.rust[0];
//! assert_eq!(name, "mod.rs");
//! assert!(module.contains("pub enum Message {"));
//! assert!(module.contains("pub struct Ping {"));
//! assert_eq!(output.cpp[0].0, "protocol.h");
//! # Ok::<(), atomos_cddl::Error>(())
//! ```

#![forbid(unsafe_code)]

pub mod cpp;
pub mod layout;
pub mod model;
pub mod naming;
pub mod protocols;
pub mod reader;
pub mod rust;

/// Files generated: each file's name and its text.
pub type Generated = Vec<(String, String)>;

/// The most descriptors one message names: the kernel's `SCM_MAX_FD`,
/// 253, the most one `sendmsg(2)` carries, numbered from 0.
pub const MOST_DESCRIPTORS: u8 = 252;

/// What a protocol is generated with besides its schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options<'a> {
    /// The schema's path in the repository, which every file names.
    pub schema: &'a str,
    /// The rules whose names make a member a descriptor, each a kind of
    /// one the receiver holds it to.
    pub descriptors: &'a [&'a str],
    /// The rules whose names make a member a secret: each an alias of a
    /// text string, held in `atomos_secret::SecretString`.
    pub confidential: &'a [&'a str],
    /// The rules whose names make a member's text or bytes public, printed
    /// whole by its `Debug`: each an alias of a text or byte string that
    /// holds nothing of a person's. Every other text or byte string that
    /// is no secret is a person's.
    pub public: &'a [&'a str],
    /// The most bytes one message may take, encoded.
    pub most_message: u64,
    /// The choices that are a message of one side.
    pub roots: &'a [&'a str],
}

/// The files of a protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// The Rust module's files.
    pub rust: Generated,
    /// The C++ files.
    pub cpp: Generated,
}

atomos_error::error! {
    /// Why no code was generated.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The text is no schema this reader takes.
        #[error("the schema is not read")]
        Refused(#[source] reader::Refused),
        /// The rules make no model.
        #[error("the schema's rules describe no protocol")]
        Unmodelled(#[source] model::Unmodelled),
        /// A choice the options name as a message is none of the schema's.
        #[error("{0}, named as a message, is no choice of the schema")]
        Root(String),
        /// A message named as the codecs' own module is: `mod` or `others`,
        /// whose file would be another's.
        #[error("{0}, named as a message, takes the name of the codecs' own module")]
        Reserved(String),
        /// A rule the options name as a secret or as public is no alias of the
        /// schema: none of its rules, or a record, a choice or an enumeration.
        #[error("{0}, named as a secret or as public, is no alias of the schema")]
        Unheld(String),
        /// A rule the options name both as a secret and as public.
        #[error("{0} is named both as a secret and as public")]
        Both(String),
        /// A member named as a secret by the words of CONTRIBUTING §5d rule 48
        /// whose value holds text or bytes, and whose rule is none of the
        /// secrets: it would be held as plain text.
        #[error("{record}.{member} is named as a secret, and its rule is none of the secrets")]
        Unsecret {
            /// The record.
            record: String,
            /// The member.
            member: String,
        },
    }
}

/// The Rust and C++ of the schema `text`, each stating the text's FNV-1a of
/// 128 bits, its most significant byte first.
///
/// The hash tells two sides built from different schemas apart, which no
/// one chooses but the tree both are built from: a number that changes when
/// the bytes do is what it needs, not a cryptographic one. It is the
/// workspace's one FNV-1a, a leaf on nothing, so that the lint stage, which
/// generates the code again (C-GENERATED-3), links no crate of the product
/// (decision 0200).
///
/// # Errors
///
/// A text that is no schema, rules that describe no protocol, a root that
/// is no choice of them or takes the codecs' own module's name, a rule
/// named a secret or public that is no alias of the schema or is named
/// both, or a member named as a secret whose rule is none of the secrets.
pub fn generate(text: &str, options: &Options<'_>) -> Result<Output, Error> {
    let schema = reader::read(text).map_err(Error::Refused)?;
    if let Some(both) = options
        .confidential
        .iter()
        .find(|secret| options.public.contains(*secret))
    {
        return Err(Error::Both((*both).to_owned()));
    }
    let model = model::model(
        &schema,
        &model::Options {
            descriptors: options.descriptors,
            confidential: options.confidential,
            public: options.public,
            most_message: options.most_message,
        },
    )
    .map_err(Error::Unmodelled)?;
    // An alias is a rule of the schema the model made no definition of.
    for held in options.confidential.iter().chain(options.public) {
        let alias =
            schema.rules.iter().any(|rule| rule.name == *held) && model.definition(held).is_none();
        if !alias {
            return Err(Error::Unheld((*held).to_owned()));
        }
    }
    for root in options.roots {
        let found = model.definitions.iter().any(|definition| {
            definition.name == *root && matches!(definition.kind, model::Kind::Choice(_))
        });
        if !found {
            return Err(Error::Root((*root).to_owned()));
        }
        if rust::RESERVED.contains(&naming::snake(root).as_str()) {
            return Err(Error::Reserved((*root).to_owned()));
        }
    }
    for definition in &model.definitions {
        if let model::Kind::Record(record) = &definition.kind
            && let Some(open) = record.fields.iter().find(|field| rust::unsecret(field))
        {
            return Err(Error::Unsecret {
                record: definition.name.clone(),
                member: open.name.clone(),
            });
        }
    }
    let hash = atomos_checksum::fnv::hash128(text.as_bytes(), atomos_checksum::fnv::START128);
    let digest = hash.to_be_bytes();
    Ok(Output {
        rust: rust::generated(
            &model,
            &digest,
            options.schema,
            options.most_message,
            options.roots,
        ),
        cpp: cpp::generated(
            &model,
            &digest,
            options.schema,
            options.most_message,
            options.roots,
        ),
    })
}

#[cfg(test)]
mod tests;

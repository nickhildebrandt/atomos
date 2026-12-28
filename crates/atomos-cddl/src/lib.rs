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
//! The crate does no input or output: `cargo xtask generate web-protocol`
//! (`atomos-manual-build`) reads the schema and writes the files
//! [`protocols`] names; the lint stage's rule C-GENERATED-3 generates them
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
//!     most_message: 65_536,
//!     roots: &["message"],
//!     withheld: &[],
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
    /// The most bytes one message may take, encoded.
    pub most_message: u64,
    /// The choices that are a message of one side.
    pub roots: &'a [&'a str],
    /// The records that carry a secret: each member of theirs that holds
    /// text or bytes is named by a word of the secret words' list, so that
    /// the generated `Debug` withholds it (§5d rule 48).
    pub withheld: &'a [&'a str],
}

/// The files of a protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// The Rust module's files.
    pub rust: Generated,
    /// The C++ files.
    pub cpp: Generated,
}

/// Why no code was generated.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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
    /// A record the options name as carrying a secret is none of the
    /// schema's.
    #[error("{0}, named as withheld, is no record of the schema")]
    Unrecorded(String),
    /// A member of a record that carries a secret holds text or bytes and
    /// is named by no word of the secret words' list: its derived `Debug`
    /// would print it.
    #[error(
        "{record}.{member} holds text or bytes of a record that carries a secret, and its name says no secret"
    )]
    Unwithheld {
        /// The record.
        record: String,
        /// The member.
        member: String,
    },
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
/// is no choice of them or takes the codecs' own module's name, or a
/// record that carries a secret and is none of the schema's or names a
/// member that holds one otherwise.
pub fn generate(text: &str, options: &Options<'_>) -> Result<Output, Error> {
    let schema = reader::read(text).map_err(Error::Refused)?;
    let model = model::model(
        &schema,
        &model::Options {
            descriptors: options.descriptors,
            most_message: options.most_message,
        },
    )
    .map_err(Error::Unmodelled)?;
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
    for withheld in options.withheld {
        let fields = model
            .definitions
            .iter()
            .find_map(|definition| match &definition.kind {
                model::Kind::Record(record) if definition.name == *withheld => Some(&record.fields),
                _ => None,
            })
            .ok_or_else(|| Error::Unrecorded((*withheld).to_owned()))?;
        if let Some(open) = fields
            .iter()
            .find(|field| rust::holds_data(&field.shape) && !rust::withheld(field))
        {
            return Err(Error::Unwithheld {
                record: (*withheld).to_owned(),
                member: open.name.clone(),
            });
        }
    }
    let hash = atomos_crc::fnv::hash128(text.as_bytes(), atomos_crc::fnv::START128);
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

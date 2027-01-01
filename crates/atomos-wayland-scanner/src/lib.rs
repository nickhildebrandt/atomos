// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Rust code generated from the XML of Wayland protocols, for the code the
//! atomos Desktop checks in (roadmap M22.74, the owner's decision of
//! 2026-12-21): generated once, by `cargo xtask build generated`, into
//! readable files that are never edited by hand -- never at build time by a
//! macro, which no reader of the repository can read and no review can see
//! change.
//!
//! wayland-scanner 0.31.11 adopted (CONTRIBUTING.md §5d rule 47, declared
//! in the crate's manifest): its model, its reader and its generators, followed
//! file by file and held to atomos's rules. What differs, each where it is
//! made:
//!
//! - **The reader refuses** what `wayland.dtd` does not allow -- its order
//!   and multiplicity included -- what libwayland's own scanner refuses,
//!   and a name that is no identifier, instead of panicking or passing over
//!   it, each at its file, line and column ([`read`]); through atomos-xml,
//!   the one XML reader of atomos.
//! - **What is generated is chosen**: each side of each protocol, and of a
//!   side the interfaces its pin lists, where it lists them
//!   ([`pins`]); a message that makes an object of an interface it names
//!   only on the wire -- the registry's bind, which the Wayland libraries
//!   serve and send themselves -- is generated on no side, since
//!   `wayland-backend` panics on it in a server.
//! - **References are resolved** across every protocol generated together,
//!   to the one path each has; one that names nothing fails generation
//!   (`scope`).
//! - **Nothing is `#[non_exhaustive]`**: a new message or value is found by
//!   every `match` it matters to, the moment the code is generated again
//!   (§5d rule 26) -- and no enumeration carries a hidden variant for a
//!   lifetime it does not need (`messages`).
//! - **No panic, no repair**: a malformed message -- a string that is not
//!   UTF-8 among them, which wayland-scanner repairs -- is the protocol's
//!   `BadMessage`; a string to send is a `WireString`, which cannot hold
//!   the NUL the wire cannot carry, so sending has no failure of its own
//!   (`messages`).
//! - **An enumeration's versions are data**: each value says the version
//!   it came in, and whether a number is valid at a version is a function
//!   of the type, as libwayland's `*_is_valid` (`enumerations`).
//! - **No C**: no table for libwayland's C library, and so no `unsafe`
//!   (`interfaces`).
//! - **Documentation as written**: the protocol's prose is plain text and
//!   stays it (`documentation`).
//! - **The tables held to the XML**: what each interface's table must say
//!   is worked out from the model apart from the generator, and a
//!   generated table is read back from its text, so that a test, a property
//!   test and the fuzz target compare the two ([`tables`]).
//! - **One file an interface and side**, formatted by prettyplease
//!   ([`generate`]).

#![forbid(unsafe_code)]

pub mod attribution;
mod client;
mod documentation;
mod enumerations;
mod interfaces;
mod messages;
mod naming;
mod object;
pub mod pins;
pub mod protocol;
mod reader;
mod scope;
mod server;
pub mod tables;
mod tree;

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::protocol::Protocol;

pub use crate::reader::{Invalid, MOST_BYTES, Refused, read};
pub use crate::tree::generate;

/// The module of the core protocol, `wayland.xml`: the one whose client
/// side is `wayland-client`'s own.
pub(crate) const CORE: &str = "wayland";

/// The side of the protocol code is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    /// A compositor's: it receives requests and sends events.
    Server,
    /// A client's: it sends requests and receives events.
    Client,
}

impl Side {
    /// The word the side is written with, as a module and a feature.
    #[must_use]
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Client => "client",
        }
    }
}

/// One protocol to generate the code of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// The module its code is in: `xdg_shell`.
    pub module: String,
    /// Its XML's file, named in each generated file's header.
    pub file: String,
    /// The protocol, as [`read`] read it.
    pub protocol: Protocol,
    /// The sides to generate the code of.
    pub sides: Vec<Side>,
    /// For each side whose interfaces are chosen, the interfaces it is
    /// generated for, by name; a side not here is generated for every
    /// interface of the protocol.
    pub interfaces: BTreeMap<Side, Vec<String>>,
}

impl Source {
    /// Whether `interface`'s code is generated for `side`.
    pub(crate) fn generates(&self, side: Side, interface: &str) -> bool {
        self.sides.contains(&side)
            && self
                .interfaces
                .get(&side)
                .is_none_or(|listed| listed.iter().any(|name| name == interface))
    }
}

/// The generated files: each one's path, relative to the directory the code
/// goes in, and its text.
pub type Tree = BTreeMap<PathBuf, String>;

atomos_error::error! {
    /// Why no code was generated.
    #[derive(Debug)]
    pub enum Error {
        /// Two protocols define one interface.
        #[error("two protocols define the interface {interface}")]
        Defined {
            /// The interface.
            interface: String,
        },
        /// A name refers to no interface or enumeration of the protocols
        /// generated together.
        #[error("{by} names {name}, which no protocol generated together defines")]
        Unresolved {
            /// The name.
            name: String,
            /// The message or argument that names it.
            by: String,
        },
        /// A reference to an interface whose code is not generated for the
        /// side.
        #[error("{by} names {interface}, whose {side} side is not generated", side = side.word())]
        Ungenerated {
            /// The interface.
            interface: String,
            /// The side.
            side: Side,
            /// The message that names it.
            by: String,
        },
        /// A side's list names an interface its protocol does not define.
        #[error("the {side} side of {module} lists {interface}, which its protocol does not define", side = side.word())]
        Unlisted {
            /// The protocol's module.
            module: String,
            /// The side.
            side: Side,
            /// The interface listed.
            interface: String,
        },
        /// A message that makes an object of an interface it names only on the
        /// wire -- the registry's bind -- in an interface generated for a side:
        /// `wayland-backend` panics on one a server receives, and the core's
        /// registry, the one that has it, is served and sent by the Wayland
        /// libraries themselves.
        #[error("{by} makes an object of any interface, whose code no side generates")]
        Untyped {
            /// The message.
            by: String,
        },
        /// The generated code is no Rust prettyplease can format: a fault of
        /// this crate's, never of the XML's.
        #[error("the code generated for {path} is no Rust file", path = path.display())]
        Unformatted {
            /// The file.
            path: PathBuf,
            /// What did not parse.
            #[source]
            cause: syn::Error,
        },
    }
}

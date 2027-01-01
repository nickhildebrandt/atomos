// SPDX-License-Identifier: Apache-2.0

//! The browser's seam protocol (roadmap M22.701):
//! what the surface (`atomos-web`) and the engine host
//! (`atomos-web-engine`, C++ beside Chromium's unchanged tree) say to each
//! other, written once in CDDL (RFC 8610) in this crate's `protocol.cddl`.
//!
//! # One definition, two generated ends
//!
//! `cargo xtask build generated web-protocol` reads the schema with
//! `atomos-cddl` and writes this crate's `src/generated/` -- a Rust type
//! for each rule, its encoding on `atomos-cbor` -- and the engine host's
//! `engine/web/protocol/` -- the same types and their encoding on
//! Chromium's `//components/cbor`, and their differential and fuzz test.
//! Neither is edited by hand: the lint stage generates both again from the
//! schema and compares them byte for byte (C-GENERATED-3), and
//! `cargo xtask validate generated` holds the schema's digest they carry.
//!
//! # The wire
//!
//! One message is one record of a `SOCK_SEQPACKET` pair, a CBOR array in
//! RFC 8949's deterministic form whose first member is its kind
//! ([`Command`] the surface's, [`Event`] the engine host's). Every length
//! is bounded in the schema, and the generator refuses a schema in which a
//! message could take more than [`MOST_MESSAGE`] bytes: larger data
//! travels beside a message as a sealed memory file
//! (`atomos_confinement::sealed`), named by a [`wire::Descriptor`]. The
//! first message each side sends is its hello, carrying the schema's
//! FNV-1a of 128 bits ([`SCHEMA_DIGEST`]); a request's id is chosen by its asker and
//! named by its answer; a request of the engine carries the deadline after
//! which the engine host refuses by itself.
//!
//! # Secrets and a person's data
//!
//! What a message carries of a person's is held by its kind, as the schema
//! names each rule: a password, a PIN and a value the password manager
//! fills in `atomos_secret::SecretString` -- secret memory, wiped when it
//! goes, never printed --, no message that holds one `Clone`; every other
//! text or byte string but the schema's digest and Chromium's version in
//! [`wire::Personal`], printed by its length alone. Every copy the codec
//! and the seam make in ordinary memory on the way -- the CBOR values, the
//! bytes written, the record received -- is wiped before they return
//! ([`wire`]).
//!
//! # Untrusted
//!
//! The surface reads every message of the engine host as untrusted input,
//! through one reader: [`seam::Seam::receive`] decodes the record with
//! [`wire::decode`] -- every bound, every kind, every descriptor's turn
//! checked, never a panic, whatever the bytes ([`wire::Malformed`]) -- and
//! holds the descriptors that came to the count the message names. The
//! reader is fuzzed (`decode_web_protocol`), and so is the engine host's
//! generated C++ reader (its `FUZZ_TEST`).
//!
//! # Example
//!
//! The surface's end greets the engine's, which a test stands in for here,
//! each step in its turn, and asks for a page:
//!
//! ```
//! use atomos_web_protocol::wire::Personal;
//! use atomos_web_protocol::{Command, Load, Transition, seam};
//!
//! let (surface, engine) = seam::pair()?;
//! surface.send_hello(None)?;
//! assert!(engine.read_hello()?.is_none(), "no Wayland connection was sent");
//! engine.send_hello("159.0.8154.112")?;
//! assert_eq!(surface.read_hello()?, "159.0.8154.112");
//! let load = Load {
//!     tab: 1,
//!     url: Personal::new("https://example.org/".to_owned()),
//!     transition: Transition::Typed,
//! };
//! surface.send(&Command::Load(load.clone()), &[])?;
//! let received = engine.receive()?.expect("a message");
//! assert!(matches!(received.message, Command::Load(read) if read == load));
//! # Ok::<(), seam::Error>(())
//! ```

#![forbid(unsafe_code)]

// Generated, and formatted by the generator: rustfmt leaves it as it is.
#[rustfmt::skip]
mod generated;
pub mod seam;
pub mod wire;

pub use generated::*;

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: Apache-2.0

//! The keys the language once had and has no more, refused with why (Q-331).
//!
//! A key whose meaning went to another key is no case here: the parser
//! refuses it as a key nobody knows and offers the keys its block has, the
//! successor among them. A key whose function left the language altogether
//! has no successor to offer, so its refusal names the decision that took
//! it and what follows it: the key stays a field of its block, of a type
//! that is never read. Absent, it is nothing; written, with a value or with
//! none, it is refused where its value begins. A refusal of a key nobody
//! knows offers the keys its block takes, and a removed key is none of them;
//! a key nobody knows that is near a removed key its block refuses says that
//! key's refusal too ([`meant`]). A removal is a key of the blocks that
//! refuse it alone: no block of the language takes the same word as a key
//! of its own, which `docs/schema/fields.md` holds, a test reading it.

use std::marker::PhantomData;

use serde::de::{Deserialize, Deserializer, Error};

/// Why a key left the language, and what follows it.
pub trait Removal {
    /// The key, as a file writes it: one of [`REMOVALS`].
    const KEY: &'static str;
    /// The refusal, said where the key's value begins: the decision that
    /// took the key, and what to write instead or what to wait for.
    const WHY: &'static str;
}

/// Every removal: its key, as a file writes it, and its refusal. A key
/// here is left out of the keys a refusal of a key nobody knows offers,
/// since no file may write one; it is a removal's wherever a block reads
/// it, and never a key of the language's in another block.
pub const REMOVALS: &[(&str, &str)] = &[
    (Postgres::KEY, Postgres::WHY),
    (ClientGroups::KEY, ClientGroups::WHY),
];

/// Whether `key` is a removal's.
#[must_use]
pub fn is_removed(key: &str) -> bool {
    REMOVALS.iter().any(|(removed, _)| *removed == key)
}

/// The refusal of the removed key `field` was probably meant as, where it
/// is none and a block refused it as a key nobody knows: a removal its
/// block still refuses (`expected`, the keys the block reads) and
/// [`crate::near::NEAR`] edits or fewer from it -- `client_group` for
/// `client_groups`. So that a near miss hears why the key went, not only
/// that the word is unknown.
#[must_use]
pub fn meant(field: &str, expected: &[&str]) -> Option<&'static str> {
    let refused = REMOVALS.iter().filter(|(key, _)| expected.contains(key));
    let near = crate::near::nearest(field, refused.clone().map(|(key, _)| *key));
    refused
        .filter(|(key, _)| near.contains(key))
        .map(|(_, why)| *why)
        .next()
}

/// A key the language has no more: refused, wherever it is written, with
/// `R`'s reason. No value of it is ever read, so nothing after the reader
/// can depend on one.
#[derive(Debug, Clone, Copy)]
pub struct Removed<R>(PhantomData<R>);

impl<R> Default for Removed<R> {
    /// The key not written.
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<'de, R: Removal> Deserialize<'de> for Removed<R> {
    fn deserialize<D: Deserializer<'de>>(_deserializer: D) -> Result<Self, D::Error> {
        Err(D::Error::custom(R::WHY))
    }
}

/// `postgres`, the machine's own PostgreSQL from Debian's packages, and the
/// operator's test that queried it: removed on 2026-12-16 (the owner's
/// decision, Q-362), as PostgreSQL runs only through `CloudNativePG` in k3s,
/// even on one machine -- one way for one function.
#[derive(Debug, Clone, Copy)]
pub enum Postgres {}

impl Removal for Postgres {
    const KEY: &'static str = "postgres";
    const WHY: &'static str = "postgres is no key any more: PostgreSQL runs only through \
         CloudNativePG in k3s (Q-362, the owner's decision of 2026-12-16), which is not built \
         yet (roadmap M5.9); the native PostgreSQL module is removed, and with it its block and its \
         kind of test. Take it out";
}

/// `client_groups`, the firewall's named sets of clients inside a network,
/// the routes narrowed to them, their rates and ceilings, the DHCP
/// reservations of their clients, and the DNS allowances scoped to them:
/// removed on 2026-12-16 (the owner's decision). atomos manages networks
/// alone: an address or a hardware address inside a network is no boundary
/// a firewall can hold, since any client there may take it, and a second
/// way of segmenting beside the networks. A device's network comes from its
/// 802.1X certificate or its port, at run time.
#[derive(Debug, Clone, Copy)]
pub enum ClientGroups {}

impl Removal for ClientGroups {
    const KEY: &'static str = "client_groups";
    const WHY: &'static str = "client_groups is no key any more: atomos manages networks alone, \
         and a device's network comes from its 802.1X certificate or its port (the owner's \
         decision of 2026-12-16); give a class of devices that needs other rules a network of \
         its own, and route that network. Take it out";
}

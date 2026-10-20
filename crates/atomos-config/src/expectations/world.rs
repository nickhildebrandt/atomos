// SPDX-License-Identifier: Apache-2.0

//! The world the claims ask about, as the prober serves it
//! ([`docs/boot/testd.md`]): its names, and the address it answers each with.
//! One place for the claims that ask and the zone that answers, which is
//! signed from these.
//!
//! [`docs/boot/testd.md`]: ../../../../docs/boot/testd.md

/// The name a machine's resolver proves it reaches the world with
/// (`dns:reaches/`), whose address has stood since 1993.
pub const REACHED: (&str, [u8; 4]) = ("a.root-servers.net", [198, 41, 0, 4]);

/// A name answered with an address of a private network, as a rebinding
/// attack does, which a resolver that asks only the internet must not pass
/// on (`dns:refuses_rebinding`) -- under `.example`, which no real name is.
pub const REBINDING: (&str, [u8; 4]) = ("rebinding.example", [192, 168, 1, 5]);

/// A name the world serves with the signature over its address broken: what
/// a validating resolver refuses, and one that does not validate passes on
/// (`dns:refuses_forgeries`).
pub const FORGED: (&str, [u8; 4]) = ("bogus.example", [192, 0, 2, 66]);

/// Every name the world has.
pub const NAMES: [(&str, [u8; 4]); 3] = [REACHED, REBINDING, FORGED];

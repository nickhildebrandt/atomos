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

/// Let's Encrypt's ACME server, where it stands in the real world: where the
/// world answers a machine that asks for a certificate every browser trusts
/// (Q-202), with its own ACME server -- no test asks the real one.
pub const ACME: (&str, [u8; 4]) = ("acme-v02.api.letsencrypt.org", [172, 65, 32, 248]);

/// Every name the world has.
pub const NAMES: [(&str, [u8; 4]); 4] = [REACHED, REBINDING, FORGED, ACME];

/// Where the time servers every machine keeps time from by default stand
/// (Q-150): at their addresses in the real world, as the world's names do
/// where they can. The world adds them to its names for a machine that keeps
/// time from them, and serves the time there.
pub const CLOCKS: [(&str, [u8; 4]); 4] = [
    ("ptbtime1.ptb.de", [192, 53, 103, 108]),
    ("ptbtime4.ptb.de", [194, 94, 95, 123]),
    ("sth1.nts.netnod.se", [194, 58, 207, 69]),
    ("sth2.nts.netnod.se", [194, 58, 207, 74]),
];

#[cfg(test)]
mod tests {
    #[test]
    fn the_world_has_a_place_for_every_server_a_machine_keeps_time_from() {
        let placed: Vec<&str> = super::CLOCKS.iter().map(|(name, _)| *name).collect();
        assert_eq!(placed, crate::schema::time::SERVERS);
    }
}

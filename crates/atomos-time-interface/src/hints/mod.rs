// SPDX-License-Identifier: Apache-2.0

//! Where the time servers atomos recommends stand, beside their names:
//! their addresses, as DNS answered for them on the day each was resolved
//! ([`shipped`], the table [`TABLE`]) -- what root hints are to a resolver
//! (Debian's `dns-root-data`), a locator for when names cannot be asked
//! yet.
//!
//! **Why.** A router asks its time servers' names of its own resolver,
//! which asks the world's over DNS over TLS and judges the upstream's
//! certificate by the machine's clock. Where that clock lies before the
//! certificate began or after it ended -- an old image, a long power-off
//! across a rotation -- no name resolves, the clock is never set, and
//! every client of the router inherits it. The time service then asks a
//! server at the addresses shipped beside its name
//! (`atomos_time::synchronise::exchanged`).
//!
//! **A hint is a locator, never a proof.** NTS's key exchange is made with
//! the server's *name* as the name TLS asks for (SNI) and as the name its
//! certificate must carry, judged exactly as for an address DNS gave; an
//! address that answers with another name's certificate is no answer, and
//! a stale one answers nothing. The name stays the first way: a hint is
//! asked only where the name gave no address or none of its addresses
//! agreed keys.
//!
//! The table is a tracked data file, `data/hints.tsv`, which the CI's
//! scheduled job `clock-hints` holds to what DNS answers daily and `cargo
//! xtask schedule run clock-hints --write` writes again, the servers whose
//! addresses changed dated the day it resolved them: never resolved while
//! an image is built, which stays reproducible.
//!
//! ```
//! use atomos_time_interface::hints;
//!
//! let shipped = hints::of("ptbtime1.ptb.de");
//! assert_ne!(shipped.len(), 0);
//! assert!(shipped.iter().all(|address| hints::locator(*address)));
//! assert_eq!(hints::of("PTBtime1.PTB.de."), shipped);
//! assert_eq!(hints::of("clock.example.net").len(), 0);
//! ```

use std::net::IpAddr;

use atomos_tsv::Form;

/// The table, as the repository holds it: a server, one of its addresses
/// and the day it was resolved, a row each.
pub const TABLE: &str = include_str!("../../data/hints.tsv");

/// The table's columns, declared in its header.
pub const FORM: Form<3> = Form::new(["server", "address", "resolved"]);

/// One address a time server's name was resolved to, on a day: a row of
/// the table, a server's rows one after the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hint<'a> {
    /// The server's name, in small letters, without the root's dot.
    pub server: &'a str,
    /// One of its addresses: IPv4's before IPv6's, each family's in the
    /// order DNS gave them.
    pub address: IpAddr,
    /// The day its addresses were resolved, as ISO 8601 writes a date
    /// (`2026-12-31`): the same on each row of a server.
    pub resolved: &'a str,
}

/// The table's rows ([`TABLE`]), in its order: each that reads as a server,
/// a locator ([`locator`]) and a day -- every one, by the crate's test.
#[must_use]
pub fn shipped() -> Vec<Hint<'static>> {
    FORM.rows(TABLE)
        .filter_map(Result::ok)
        .filter_map(|row| {
            let [server, address, resolved] = row.values;
            let address: IpAddr = address.parse().ok().filter(|address| locator(*address))?;
            Some(Hint {
                server,
                address,
                resolved,
            })
        })
        .collect()
}

/// The addresses shipped beside `server`, a name written in any case and
/// with or without the root's dot (RFC 4343), in the table's order: none
/// for a server the table does not hold.
#[must_use]
pub fn of(server: &str) -> Vec<IpAddr> {
    let name = server.strip_suffix('.').unwrap_or(server);
    shipped()
        .iter()
        .filter(|hint| hint.server.eq_ignore_ascii_case(name))
        .map(|hint| hint.address)
        .collect()
}

/// Whether `address` can stand for a server beside its name: one that may
/// number a host's interface ([`atomos_ip_address::assignable`]) and is
/// reached without a zone ([`atomos_ip_address::zoned`]) -- never "this
/// network", the loopback, a multicast group, reserved space, a broadcast
/// or an IPv6 link-local address. The rule the table, the project's
/// `addresses` and the time service's file are held to alike.
#[must_use]
pub fn locator(address: IpAddr) -> bool {
    atomos_ip_address::assignable(address) && !atomos_ip_address::zoned(address)
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{FORM, TABLE, locator, of, shipped};

    /// Verifies: REQ-TIME-280. Technique: exhaustive. Oracle: specification.
    /// The table declares the columns its reader reads, and every row of it is read: none dropped
    /// for a column, an address that is none, or one that is no locator.
    #[test]
    fn every_row_of_the_table_is_read() {
        assert!(
            FORM.declared(TABLE).is_ok(),
            "the table's header declares its columns"
        );
        let rows = TABLE
            .lines()
            .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
            .count();
        assert_eq!(shipped().len(), rows);
    }

    /// Verifies: REQ-TIME-280. Technique: exhaustive. Oracle: invariant.
    /// Every server's rows stand together, its name in small letters and no address, each address a
    /// locator and none twice, IPv4's before IPv6's, all resolved on one day ISO 8601 writes.
    #[test]
    fn every_server_s_rows_are_its_locators_resolved_on_one_day() {
        let hints = shipped();
        assert_ne!(hints.len(), 0);
        for (index, hint) in hints.iter().enumerate() {
            assert_eq!(hint.server, hint.server.to_ascii_lowercase());
            assert!(hint.server.parse::<IpAddr>().is_err(), "{}", hint.server);
            assert!(!hint.server.ends_with('.'), "{}", hint.server);
            assert!(locator(hint.address), "{}: {}", hint.server, hint.address);
            let earlier = &hints[..index];
            assert!(
                !earlier.contains(hint),
                "{} {} twice",
                hint.server,
                hint.address
            );
            if let Some(before) = earlier.last()
                && before.server == hint.server
            {
                assert_eq!(before.resolved, hint.resolved, "{}", hint.server);
                assert!(
                    before.address.is_ipv4() || hint.address.is_ipv6(),
                    "{}: IPv4's first",
                    hint.server
                );
            } else {
                assert!(
                    earlier.iter().all(|row| row.server != hint.server),
                    "{}'s rows apart",
                    hint.server
                );
            }
            let day: Vec<&str> = hint.resolved.split('-').collect();
            assert!(
                matches!(day.as_slice(), [year, month, date]
                    if year.len() == 4 && month.len() == 2 && date.len() == 2),
                "{}",
                hint.resolved
            );
            assert!(
                day.iter()
                    .all(|part| part.bytes().all(|byte| byte.is_ascii_digit())),
                "{}",
                hint.resolved
            );
        }
    }

    /// Verifies: REQ-TIME-279, REQ-TIME-280. Technique: partition. Oracle: specification.
    /// A server is found in any case and with the root's dot, every row of it in order, and one the
    /// table does not hold has no hint.
    #[test]
    fn a_server_is_found_by_its_name_however_written() {
        let hints = shipped();
        let first = hints[0].server;
        let rows: Vec<IpAddr> = hints
            .iter()
            .filter(|hint| hint.server == first)
            .map(|hint| hint.address)
            .collect();
        assert_ne!(rows.len(), 0);
        assert_eq!(of(first), rows);
        assert_eq!(of(&first.to_ascii_uppercase()), rows);
        assert_eq!(of(&format!("{first}.")), rows);
        assert_eq!(of("clock.example.net").len(), 0);
        assert_eq!(of("").len(), 0);
    }

    /// Verifies: REQ-TIME-278. Technique: partition, boundary. Oracle: specification.
    /// A locator is an address a host may have that is reached without a zone.
    #[test]
    fn a_locator_is_an_assignable_address_without_a_zone() {
        for (address, located) in [
            ("192.53.103.108", true),
            ("10.0.0.123", true),
            ("2001:638:610:be01::108", true),
            ("0.0.0.0", false),
            ("127.0.0.1", false),
            ("224.0.0.1", false),
            ("255.255.255.255", false),
            ("240.0.0.1", false),
            ("::", false),
            ("::1", false),
            ("ff02::1", false),
            ("fe80::1", false),
        ] {
            let parsed: IpAddr = address.parse().expect("an address");
            assert_eq!(locator(parsed), located, "{address}");
        }
    }
}

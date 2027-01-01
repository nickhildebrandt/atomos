// SPDX-License-Identifier: Apache-2.0

//! The scope table generated from IANA's registries as they stood at their
//! last updates, dated copies in `data/` (`make-fixtures.sh` beside them
//! fetches them again), and held to them: `src/table.rs` is what this test
//! writes from them under `ATOMOS_BLESS=1` (CONTRIBUTING §5d rule 7), and
//! every row of both special-purpose registries is the table's, in order,
//! with its block, its name, its *Globally Reachable* and its
//! *Forwardable*; IPv4's multicast is the address space registry's sixteen
//! `/8`s; every other row of the IPv6 address space registry is the
//! table's, neither registry saying whether a router forwards them. Each
//! row's scope is the one its name and RFC give it, which this test names
//! apart from the table.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::Path;

use atomos_ip_address::{
    BLOCKS, Block, Family, Forwarding, Prefix, Reach, Registry, Scope, cover, number,
};

/// The IPv4 Special-Purpose Address Registry, updated 2026-12-08.
const IPV4_SPECIAL: &str = include_str!("../data/iana-ipv4-special-registry-2026-12-08.csv");

/// The IPv6 Special-Purpose Address Registry, updated 2025-10-09.
const IPV6_SPECIAL: &str = include_str!("../data/iana-ipv6-special-registry-2025-10-09.csv");

/// The IPv4 Address Space registry, updated 2025-10-10.
const IPV4_SPACE: &str = include_str!("../data/ipv4-address-space-2025-10-10.csv");

/// The IPv6 Address Space registry, updated 2025-10-23.
const IPV6_SPACE: &str = include_str!("../data/ipv6-address-space-2025-10-23.csv");

/// The records of a CSV file as RFC 4180 writes them: commas and line
/// ends inside quotes are the field's, and a doubled quote is one. The
/// header is the first record.
fn records(text: &str) -> Vec<Vec<String>> {
    let (mut out, mut record, mut field, mut quoted) =
        (Vec::new(), Vec::new(), String::new(), false);
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        match (character, quoted) {
            ('"', true) if characters.peek() == Some(&'"') => {
                field.push('"');
                characters.next();
            }
            ('"', _) => quoted = !quoted,
            (',', false) => record.push(std::mem::take(&mut field)),
            ('\n', false) => {
                record.push(std::mem::take(&mut field));
                out.push(std::mem::take(&mut record));
            }
            (other, _) => field.push(other),
        }
    }
    if !field.is_empty() || !record.is_empty() {
        record.push(field);
        out.push(record);
    }
    out
}

/// `text` without a footnote's mark, `[1]`, which is no part of a block or
/// a verdict.
fn bare(text: &str) -> &str {
    text.split(" [").next().unwrap_or_default().trim()
}

/// The block `written` is, as IANA writes one: `10.0.0.0/8`, or IPv4's
/// address space's `010/8` -- the first octet alone, with its noughts.
fn block(written: &str) -> Prefix {
    let (address, length) = written.split_once('/').expect("a prefix length");
    let length: u8 = length.parse().expect("a prefix length");
    let address: IpAddr = address.parse().unwrap_or_else(|_| {
        let first: u8 = address.parse().expect("an octet");
        IpAddr::from([first, 0, 0, 0])
    });
    Prefix::new(address, length).expect("a prefix")
}

/// A verdict of the *Forwardable* column.
fn forwarding(verdict: &str) -> Forwarding {
    match bare(verdict) {
        "True" => Forwarding::Forwarded,
        "False" => Forwarding::Withheld,
        "" => Forwarding::Unstated,
        other => panic!("a verdict of {other:?}"),
    }
}

/// A verdict of the *Globally Reachable* column.
fn reach(verdict: &str) -> Reach {
    match bare(verdict) {
        "True" => Reach::Global,
        "False" => Reach::Limited,
        "N/A" => Reach::NotApplicable,
        "" => Reach::Unstated,
        other => panic!("a verdict of {other:?}"),
    }
}

/// The scope a registry's row is, by its name and the RFC it cites: the
/// oracle the table's own scopes are held to.
fn scope_named(name: &str) -> Scope {
    match name {
        "\"This network\"" | "\"This host on this network\"" | "Unspecified Address" => {
            Scope::Unspecified
        }
        "Loopback" | "Loopback Address" => Scope::Loopback,
        "Link Local" | "Link-Local Unicast" => Scope::LinkLocal,
        "Private-Use" | "Unique-Local" => Scope::Private,
        "Shared Address Space" => Scope::Shared,
        "Documentation (TEST-NET-1)"
        | "Documentation (TEST-NET-2)"
        | "Documentation (TEST-NET-3)"
        | "Documentation" => Scope::Documentation,
        "Benchmarking" => Scope::Benchmarking,
        "Reserved" | "Reserved by IETF" => Scope::Reserved,
        "Limited Broadcast" => Scope::Broadcast,
        "Multicast" => Scope::Multicast,
        "Global Unicast" => Scope::Global,
        "IETF Protocol Assignments"
        | "IPv4 Service Continuity Prefix"
        | "IPv4 dummy address"
        | "Port Control Protocol Anycast"
        | "Traversal Using Relays around NAT Anycast"
        | "NAT64/DNS64 Discovery"
        | "AS112-v4"
        | "AMT"
        | "Deprecated (6to4 Relay Anycast)"
        | "6a44-relay anycast address"
        | "Direct Delegation AS112 Service"
        | "IPv4-mapped Address"
        | "IPv4-IPv6 Translat."
        | "Discard-Only Address Block"
        | "Dummy IPv6 Prefix"
        | "TEREDO"
        | "DNS-SD Service Registration Protocol Anycast"
        | "AS112-v6"
        | "Deprecated (previously ORCHID)"
        | "ORCHIDv2"
        | "Drone Remote ID Protocol Entity Tags (DETs) Prefix"
        | "6to4"
        | "Segment Routing (SRv6) SIDs" => Scope::Special,
        other => panic!("a row named {other:?}, which no scope is given: name its scope"),
    }
}

/// A row of the table, as this test reads the registries.
#[derive(Debug, PartialEq, Eq)]
struct Row {
    prefix: Prefix,
    name: String,
    scope: Scope,
    reach: Reach,
    forwarding: Forwarding,
}

/// The table's rows of `family` from `registry`, in order.
fn ours(family: Family, registry: Registry) -> Vec<Row> {
    BLOCKS
        .iter()
        .filter(|block| block.prefix.family() == family && block.registry == registry)
        .map(
            |&Block {
                 prefix,
                 name,
                 scope,
                 reach,
                 forwarding,
                 ..
             }| Row {
                prefix,
                name: name.to_owned(),
                scope,
                reach,
                forwarding,
            },
        )
        .collect()
}

/// The rows of a special-purpose registry: a line naming two blocks two
/// rows.
fn special(registry: &str) -> Vec<Row> {
    let records = records(registry);
    let header = &records[0];
    let column = |name: &str| {
        header
            .iter()
            .position(|field| field == name)
            .unwrap_or_else(|| panic!("a registry's header without {name:?}"))
    };
    let (blocks, names, verdicts, forwardable) = (
        column("Address Block"),
        column("Name"),
        column("Globally Reachable"),
        column("Forwardable"),
    );
    records[1..]
        .iter()
        .flat_map(|record| {
            record[blocks].split(',').map(move |written| Row {
                prefix: block(bare(written)),
                name: record[names].clone(),
                scope: scope_named(&record[names]),
                reach: reach(&record[verdicts]),
                forwarding: forwarding(&record[forwardable]),
            })
        })
        .collect()
}

/// IPv4's multicast as the address space registry designates it, its
/// rows covered by the fewest networks.
fn ipv4_multicast() -> Vec<Row> {
    let records = records(IPV4_SPACE);
    cover(
        Family::Ipv4,
        records[1..]
            .iter()
            .filter(|record| record[1] == "Multicast")
            .map(|record| block(&record[0]))
            .map(|prefix| (number(prefix.address()), number(prefix.last()))),
    )
    .into_iter()
    .map(|prefix| Row {
        prefix,
        name: "Multicast".to_owned(),
        scope: Scope::Multicast,
        reach: Reach::Limited,
        forwarding: Forwarding::Unstated,
    })
    .collect()
}

/// The rows of the IPv6 address space registry the special-purpose
/// registry does not name as well, in order: reserved space and multicast
/// reached by nobody, global unicast by the internet (RFC 4291).
fn ipv6_space() -> Vec<Row> {
    let named: Vec<Prefix> = special(IPV6_SPECIAL).iter().map(|row| row.prefix).collect();
    records(IPV6_SPACE)[1..]
        .iter()
        .map(|record| (block(&record[0]), record[1].clone()))
        .filter(|(prefix, _)| !named.contains(prefix))
        .map(|(prefix, name)| Row {
            prefix,
            scope: scope_named(&name),
            reach: if name == "Global Unicast" {
                Reach::Global
            } else {
                Reach::Limited
            },
            forwarding: Forwarding::Unstated,
            name,
        })
        .collect()
}

/// Every row of the table, in its order, with the registry it is of:
/// IPv4's special purposes, IPv4's multicast, IPv6's special purposes,
/// IPv6's address space.
fn registries() -> Vec<(Registry, Row)> {
    let of = |registry: Registry| move |row: Row| (registry, row);
    special(IPV4_SPECIAL)
        .into_iter()
        .map(of(Registry::SpecialPurpose))
        .chain(ipv4_multicast().into_iter().map(of(Registry::AddressSpace)))
        .chain(
            special(IPV6_SPECIAL)
                .into_iter()
                .map(of(Registry::SpecialPurpose)),
        )
        .chain(ipv6_space().into_iter().map(of(Registry::AddressSpace)))
        .collect()
}

/// rustfmt's `fn_call_width` (60, its default): a call whose arguments are
/// wider is laid out an argument a line.
const CALL_WIDTH: usize = 60;

/// A prefix as the table writes it, a constant: `Prefix::block(...)`'s
/// arguments, the address its octets or segments.
fn arguments(prefix: Prefix) -> String {
    let address = match prefix.address() {
        IpAddr::V4(address) => {
            let [a, b, c, d] = address.octets();
            format!("IpAddr::V4(Ipv4Addr::from_octets([{a}, {b}, {c}, {d}]))")
        }
        IpAddr::V6(address) => {
            let segments: Vec<String> = address
                .segments()
                .iter()
                .map(|segment| {
                    if *segment == 0 {
                        "0".to_owned()
                    } else {
                        format!("{segment:#x}")
                    }
                })
                .collect();
            let segments = segments.join(", ");
            // rustfmt's width of a call's arguments, past which it lays
            // them out a line each: an array of segments too wide, then, on
            // lines of its own (only within a `Prefix::block` itself laid
            // out a line an argument, as every IPv6 row's is).
            if format!("Ipv6Addr::from_segments([{segments}])").len() > CALL_WIDTH {
                format!(
                    "IpAddr::V6(Ipv6Addr::from_segments([\n                {segments},\n            \
                     ]))"
                )
            } else {
                format!("IpAddr::V6(Ipv6Addr::from_segments([{segments}]))")
            }
        }
    };
    format!("{address}, {}", prefix.length())
}

/// `src/table.rs` as the registries make it, laid out as rustfmt lays it.
fn table(rows: &[(Registry, Row)]) -> String {
    let mut out = String::from(
        "// SPDX-License-Identifier: Apache-2.0\n\n\
         //! The scope table, @generated by `tests/registry.rs` from IANA's\n\
         //! registries as dated copies in `data/` hold them, and written again\n\
         //! by it under `ATOMOS_BLESS=1`: never edited by hand (CONTRIBUTING\n\
         //! §5d rule 7, decision 0364).\n\n\
         use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};\n\n\
         use crate::prefix::Prefix;\n\
         use crate::scope::{Block, Forwarding, Reach, Registry, Scope};\n\n\
         /// Every block of IANA's registries this crate holds: the IPv4\n\
         /// Special-Purpose Address Registry as updated on 2026-12-08, the IPv6 one\n\
         /// as updated on 2025-10-09, each row in the registry's order; IPv4's\n\
         /// multicast from the IPv4 Address Space registry of 2025-10-10, its\n\
         /// sixteen `/8`s as one block; and every row of the IPv6 Address Space\n\
         /// registry of 2025-10-23 that the special-purpose registry does not name\n\
         /// as well.\n\
         pub const BLOCKS: &[Block] = &[\n",
    );
    for (registry, row) in rows {
        let arguments = arguments(row.prefix);
        let prefix = if arguments.len() > CALL_WIDTH {
            let (address, length) = arguments.rsplit_once(", ").unwrap_or_default();
            format!("Prefix::block(\n            {address},\n            {length},\n        )")
        } else {
            format!("Prefix::block({arguments})")
        };
        let _ = write!(
            out,
            "    Block {{\n        prefix: {prefix},\n        name: {:?},\n        \
             registry: Registry::{registry:?},\n        scope: Scope::{:?},\n        \
             reach: Reach::{:?},\n        forwarding: Forwarding::{:?},\n    }},\n",
            row.name, row.scope, row.reach, row.forwarding
        );
    }
    out.push_str("];\n");
    out
}

/// Requirement: the table is generated from the registries, never written
/// by hand (CONTRIBUTING §5d rule 7, M3.237). Technique: the table the
/// dated copies make, against the one the crate compiles; written again
/// under `ATOMOS_BLESS=1`. Oracle: the registries, dated copies.
#[test]
fn the_table_is_what_the_registries_make() {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/table.rs");
    atomos_testkit::golden::held(&file, table(&registries()));
    let ours: Vec<(Registry, Row)> = BLOCKS
        .iter()
        .map(|block| {
            (
                block.registry,
                Row {
                    prefix: block.prefix,
                    name: block.name.to_owned(),
                    scope: block.scope,
                    reach: block.reach,
                    forwarding: block.forwarding,
                },
            )
        })
        .collect();
    assert_eq!(ours, registries());
}

/// Requirement: the scope table is IANA's IPv4 Special-Purpose Address
/// Registry, row for row (M3.237; RFC 6890). Technique: table test of
/// every row. Oracle: the registry, a dated copy.
#[test]
fn every_row_of_the_ipv4_special_purpose_registry_is_held_with_its_scope() {
    assert_eq!(
        ours(Family::Ipv4, Registry::SpecialPurpose),
        special(IPV4_SPECIAL)
    );
}

/// Requirement: the scope table is IANA's IPv6 Special-Purpose Address
/// Registry, row for row (M3.237; RFC 6890). Technique: table test of
/// every row. Oracle: the registry, a dated copy.
#[test]
fn every_row_of_the_ipv6_special_purpose_registry_is_held_with_its_scope() {
    assert_eq!(
        ours(Family::Ipv6, Registry::SpecialPurpose),
        special(IPV6_SPECIAL)
    );
}

/// Requirement: IPv4's multicast is the address space registry's (RFC
/// 5771). Technique: the registry's rows designated multicast, covered
/// by the fewest networks. Oracle: the IPv4 Address Space registry.
#[test]
fn ipv4_s_multicast_is_the_address_space_registry_s() {
    for row in ours(Family::Ipv4, Registry::AddressSpace) {
        assert_eq!(row.scope, scope_named(&row.name));
        assert_eq!(row.reach, Reach::Limited, "a group is no host's");
    }
    assert_eq!(ours(Family::Ipv4, Registry::AddressSpace), ipv4_multicast());
}

/// Requirement: IPv6's address space is the registry's, every row the
/// special-purpose registry does not name as well; reserved space and
/// multicast are reached by nobody, global unicast by the internet (RFC
/// 4291). Technique: table test of every row. Oracle: the IPv6 Address
/// Space registry and RFC 4291 sections 2.4 and 2.7.
#[test]
fn every_other_row_of_the_ipv6_address_space_registry_is_held_with_its_scope() {
    assert_eq!(ours(Family::Ipv6, Registry::AddressSpace), ipv6_space());
}

/// Requirement: every IPv6 address is in a block of the address space
/// registry, as the registry divides the whole space (RFC 4291 section
/// 2.4). Technique: the cover of every IPv6 block. Oracle: `::/0`.
#[test]
fn the_ipv6_address_space_registry_holds_every_ipv6_address() {
    let whole = cover(
        Family::Ipv6,
        BLOCKS
            .iter()
            .filter(|block| block.prefix.family() == Family::Ipv6)
            .map(|block| (number(block.prefix.address()), number(block.prefix.last()))),
    );
    assert_eq!(whole, [Prefix::every(Family::Ipv6)]);
}

/// Requirement: the CSV reader reads IANA's files as RFC 4180 writes them.
/// Technique: a quoted comma, a doubled quote, a footnote, a line end
/// inside quotes. Oracle: RFC 4180 section 2.
#[test]
fn a_csv_record_s_quoted_commas_quotes_and_lines_are_read_as_iana_means_them() {
    assert_eq!(
        records("\"192.0.0.170/32, 192.0.0.171/32\",\"\"\"This\"\"\",False [1]\nx,\"a\nb\"\n"),
        [
            vec!["192.0.0.170/32, 192.0.0.171/32", "\"This\"", "False [1]"],
            vec!["x", "a\nb"],
        ]
    );
    assert_eq!(bare("False [1]"), "False");
    assert_eq!(block("224/8"), "224.0.0.0/8".parse().expect("a prefix"));
    assert_eq!(reach(""), Reach::Unstated);
    assert_eq!(reach("N/A [2]"), Reach::NotApplicable);
    assert_eq!(forwarding("False [1]"), Forwarding::Withheld);
    assert_eq!(forwarding(""), Forwarding::Unstated);
}

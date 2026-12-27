// SPDX-License-Identifier: Apache-2.0

//! The bogons the firewall refuses, held to IANA's Special-Purpose Address
//! Registries (RFC 6890) as they stood at their last updates, dated copies
//! in `tests/fixtures/iana/` (`make-fixtures.sh` fetches them again): every
//! block marked *globally reachable: false*, less every block inside one
//! marked true or not applicable -- and, beside the registries, IPv4's
//! multicast, which is never a source, and over IPv6 all but the global
//! unicast space (RFC 4291 2.4).

use std::net::{IpAddr, Ipv4Addr};

use atomos_config::filtering::BOGONS;

/// A set of addresses as its runs, each the first and the last address:
/// sorted, and none touching another.
type Runs = Vec<(u128, u128)>;

/// The IPv4 registry as IANA published it at its update of 2026-12-08.
const IPV4: &str = include_str!("fixtures/iana/iana-ipv4-special-registry-2026-12-08.csv");

/// The IPv6 registry as IANA published it at its update of 2025-10-09.
const IPV6: &str = include_str!("fixtures/iana/iana-ipv6-special-registry-2025-10-09.csv");

/// The fields of one line of IANA's CSV: commas inside quotes are the
/// field's, and a doubled quote is one.
fn fields(line: &str) -> Vec<String> {
    let (mut out, mut field, mut quoted) = (Vec::new(), String::new(), false);
    let mut characters = line.chars().peekable();
    while let Some(character) = characters.next() {
        match (character, quoted) {
            ('"', true) if characters.peek() == Some(&'"') => {
                field.push('"');
                characters.next();
            }
            ('"', _) => quoted = !quoted,
            (',', false) => out.push(std::mem::take(&mut field)),
            (other, _) => field.push(other),
        }
    }
    out.push(field);
    out
}

/// The run `written` is: an address of either family and its prefix
/// length, or an address alone.
fn run(written: &str) -> (u128, u128) {
    let (base, length) = written.split_once('/').unwrap_or((written, ""));
    let (first, bits) = match base
        .parse::<IpAddr>()
        .unwrap_or_else(|_| panic!("{written}"))
    {
        IpAddr::V4(address) => (u128::from(u32::from(address)), 32),
        IpAddr::V6(address) => (u128::from(address), 128),
    };
    let length: u32 = if length.is_empty() {
        bits
    } else {
        length.parse().expect("a prefix length")
    };
    let host = (u128::MAX >> (128 - bits)).checked_shr(length).unwrap_or(0);
    assert_eq!(first & host, 0, "{written} has a host bit set");
    (first, first | host)
}

/// `runs` sorted, and those that overlap or touch made one.
fn merged(mut runs: Runs) -> Runs {
    runs.sort_unstable();
    let mut out: Runs = Vec::new();
    for (first, last) in runs {
        match out.last_mut() {
            Some((_, end)) if first <= end.saturating_add(1) => *end = (*end).max(last),
            _ => out.push((first, last)),
        }
    }
    out
}

/// What of `from` is in none of `taken`.
fn less(from: &Runs, taken: &Runs) -> Runs {
    let mut out = Vec::new();
    for &(mut first, last) in from {
        let mut whole = true;
        for &(cut_first, cut_last) in taken {
            if cut_last < first || cut_first > last {
                continue;
            }
            if cut_first > first {
                out.push((first, cut_first - 1));
            }
            if cut_last >= last {
                whole = false;
                break;
            }
            first = cut_last + 1;
        }
        if whole {
            out.push((first, last));
        }
    }
    merged(out)
}

/// What a registry says of its blocks' reach: those marked *globally
/// reachable: false*, and those marked true or not applicable, each merged.
/// A deprecated block, its fields empty, says neither.
struct Reach {
    unreachable: Runs,
    reachable: Runs,
}

/// What a registry says no internet sender has: the blocks marked
/// *globally reachable: false*, less those inside them marked true or not
/// applicable.
fn not_globally_reachable(registry: &str) -> Runs {
    let reach = registry_runs(registry);
    less(&reach.unreachable, &reach.reachable)
}

/// A registry's blocks by their reach.
fn registry_runs(registry: &str) -> Reach {
    let mut header = None;
    let (mut unreachable, mut reachable) = (Vec::new(), Vec::new());
    for line in registry.lines().filter(|line| !line.is_empty()) {
        let fields = fields(line);
        let Some(column) = header else {
            header = fields.iter().position(|name| name == "Globally Reachable");
            assert!(header.is_some(), "a registry's header: {line}");
            continue;
        };
        // A footnote's mark, `[1]`, is no part of a block or a verdict.
        let bare = |text: &str| {
            text.split(" [")
                .next()
                .unwrap_or_default()
                .trim()
                .to_owned()
        };
        let verdict = bare(&fields[column]);
        for block in fields[0].split(',') {
            let block = run(&bare(block));
            match verdict.as_str() {
                "False" => unreachable.push(block),
                "True" | "N/A" => reachable.push(block),
                "" => {}
                other => panic!("a verdict of {other:?}: {line}"),
            }
        }
    }
    Reach {
        unreachable: merged(unreachable),
        reachable: merged(reachable),
    }
}

/// Verifies: REQ-FIREWALL-93. Technique: exhaustive.
/// Oracle: specification (IANA's IPv4 Special-Purpose Address Registry of 2026-12-08).
#[test]
fn the_bogons_are_the_registry_s_unreachable_blocks_and_multicast() {
    let registry = not_globally_reachable(IPV4);
    let expected = merged([registry, vec![run("224.0.0.0/3")]].concat());
    let ours = merged(
        BOGONS
            .iter()
            .map(|(base, length)| run(&format!("{}/{length}", Ipv4Addr::from(*base))))
            .collect(),
    );
    assert_eq!(ours, expected);
    // The table holds no block twice.
    assert_eq!(ours.len(), merged(ours.clone()).len());
}

#[test]
fn the_ipv6_bogons_are_the_registry_s_unreachable_blocks_and_all_but_global_unicast() {
    let (base, length) = atomos_config::ipv6::GLOBAL_UNICAST;
    let global = vec![run(&format!("{base}/{length}"))];
    let outside = less(&vec![(0, u128::MAX)], &global);
    let registry = registry_runs(IPV6);
    let expected = less(
        &merged([registry.unreachable, outside].concat()),
        &registry.reachable,
    );
    let ours: Runs = atomos_config::ipv6::BOGONS
        .iter()
        .map(|(first, last)| (u128::from(*first), u128::from(*last)))
        .collect();
    // Exactly the table's runs, each apart from the next.
    assert_eq!(ours, expected);
}

#[test]
fn a_csv_line_s_quoted_commas_and_footnotes_are_read_as_iana_means_them() {
    assert_eq!(
        fields("\"192.0.0.170/32, 192.0.0.171/32\",\"\"\"This\"\"\",False [1]"),
        ["192.0.0.170/32, 192.0.0.171/32", "\"This\"", "False [1]"]
    );
    assert_eq!(run("192.0.0.9"), (0xc000_0009, 0xc000_0009));
    assert_eq!(run("10.0.0.0/8"), (0x0a00_0000, 0x0aff_ffff));
    assert_eq!(run("0.0.0.0/0"), (0, 0xffff_ffff));
    assert_eq!(run("::1"), (1, 1));
    assert_eq!(run("fe80::/10"), (0xfe80 << 112, (0xfec0 << 112) - 1));
    assert_eq!(run("::/0"), (0, u128::MAX));
    // Two runs that touch are one; what is taken out of the middle leaves
    // two.
    assert_eq!(merged(vec![(5, 9), (0, 4)]), [(0, 9)]);
    assert_eq!(less(&vec![(0, 9)], &vec![(3, 4)]), [(0, 2), (5, 9)]);
    assert_eq!(less(&vec![(0, 9)], &vec![(0, 9)]), []);
}

// SPDX-License-Identifier: Apache-2.0

//! The faults a module's breakers plant with commands of their own beside
//! what atomos wrote -- what this machine sends dropped, the resolver or a
//! network's view told something, an address made one there is no way to,
//! a path covered -- each taken away again, and each saying the outcome it
//! makes of its claim (Q-230, M3.226). A module of its own beside
//! `expectations` so that neither file is longer than the rule's bound
//! (C-LENGTH-1).

use super::{Breaker, Outcome, quoted, reading};
use crate::schema::dns::RESOLVER_UNIT;

/// A breaker that drops what this machine sends that `matched` -- an
/// `nftables` match -- in a table of its own beside atomos's, and takes the
/// table away again (Q-230): the firewall atomos wrote is never touched.
/// Its claim, a command on this machine that sends it, meets another
/// answer: the command ends, under its own patience, failing.
pub(super) fn dropped_on_the_way_out(matched: &str) -> Breaker {
    dropped_on_the_way_out_and(matched, None)
}

/// [`dropped_on_the_way_out`], and `then` run once the table is there.
pub(super) fn dropped_on_the_way_out_and(matched: &str, then: Option<&str>) -> Breaker {
    let then = then.map_or_else(String::new, |then| format!(" && {then}"));
    Breaker::Commands {
        breaks: format!(
            "nft add table inet atomos_broken && nft add chain inet atomos_broken out '{{ type \
             filter hook output priority 0; }}' && nft add rule inet atomos_broken out {matched} \
             drop{then}"
        ),
        mends: "nft delete table inet atomos_broken".to_owned(),
        outcome: Outcome::Otherwise,
    }
}

/// Where a breaker tells the resolver something for a moment: read after
/// what atomos wrote, from the directory Unbound's configuration reads last.
const BROKEN_RESOLVER: &str = "/etc/unbound/atomos.d/zz-atomos-broken.conf";

/// A breaker that tells the resolver `lines` for a moment -- a fragment of
/// Unbound's configuration, read after what atomos wrote -- and takes them
/// back: read again each time (`systemctl reload`), which forgets what it
/// remembered and what it was told of the leases' names, told it again
/// within seconds by the service that reads Kea's leases. Readable by
/// all, whatever the breaker's mask: Unbound reads its configuration again as
/// its own user, and one it cannot read ends it at the reload (decision
/// 0313, its amendment of 2026-12-26) -- every name unanswered until it is
/// mended, not the one claim the breaker asks of it. Its claim meets
/// another answer: the resolver answers as it is told.
pub(super) fn told_the_resolver(lines: &[&str]) -> Breaker {
    let words: Vec<String> = lines.iter().map(|line| quoted(line)).collect();
    Breaker::Commands {
        breaks: format!(
            "printf '%s\\n' {} > {BROKEN_RESOLVER} && chmod 0644 {BROKEN_RESOLVER} && systemctl \
             reload {RESOLVER_UNIT}",
            words.join(" ")
        ),
        mends: format!("rm {BROKEN_RESOLVER} && systemctl reload {RESOLVER_UNIT}"),
        outcome: Outcome::Otherwise,
    }
}

/// A breaker of a name the resolver answers a client on `network` (Q-230):
/// the running Unbound told, through its control socket, what `network`'s
/// view answers of `name` -- that it is nowhere, or, given `address`, that
/// it is at that address alone -- by a zone of the name's own in that
/// view; and the zone taken away again, with whatever it was given, which
/// leaves the view as it was written.
///
/// The view is what a client on the network is answered from first
/// (`view-first`, `atomos_modules::unbound::serve`). It holds the records
/// of the names the network is told -- the machine's own, its pair's, its
/// neighbours' -- in the one zone its records make, `.`, transparent, so
/// that a zone of the server's alone is never asked for them from there;
/// a name it holds no record of falls through to the server's zones. A
/// zone of the name's own is the closest to the name in the view, whether
/// or not the view holds it, and so answers it either way, as it says.
/// Nothing is read again: the resolver answers throughout, so a client that
/// asks while the name is broken is told the name does not exist, or the
/// address, and is never left without an answer; and the service that
/// tells Unbound the leases' names, which tells the server alone, leaves the
/// view as the breaker made it. Told by the test daemon, over the
/// resolver's control socket by atomos's own client: no image carries
/// Debian's `unbound-control` (decision 0313).
pub(super) fn told_the_view(network: &str, name: &str, address: Option<&str>) -> Breaker {
    // A name written whole, with its root's dot, is the same name.
    let name = name.strip_suffix('.').unwrap_or(name);
    let (view, zone) = (quoted(network), quoted(&format!("{name}.")));
    let testd = reading::TESTD;
    Breaker::Commands {
        breaks: match address {
            None => format!("{testd} view-local-zone {view} {zone} always_nxdomain"),
            Some(address) => format!(
                "{testd} view-local-zone {view} {zone} static && {testd} view-local-data {view} \
                 {zone} {}",
                quoted(address)
            ),
        },
        mends: format!("{testd} view-local-zone-remove {view} {zone}"),
        outcome: Outcome::Otherwise,
    }
}

/// A breaker that makes `address` one the machine has no way to, by a rule
/// asked before every table of routes, and takes the rule away again
/// (Q-230): no route is touched. Its claim, a route asked of the kernel,
/// meets another answer: no route there.
pub(super) fn unreachable(address: &str) -> Breaker {
    let rule = format!("to {address}/32 unreachable priority 1");
    Breaker::Commands {
        breaks: format!("ip rule add {rule}"),
        mends: format!("ip rule del {rule}"),
        outcome: Outcome::Otherwise,
    }
}

/// A breaker that lays an empty filesystem over `path`, which hides what is
/// mounted there from everything that looks, and takes it away again
/// (Q-230): what is underneath stays mounted, and whoever holds a file there
/// keeps it. Its claim meets another answer: the empty filesystem, or what
/// is not in it.
pub(super) fn covered(path: &str) -> Breaker {
    let path = quoted(path);
    Breaker::Commands {
        breaks: format!("mount -t tmpfs atomos-broken {path}"),
        mends: format!("umount {path}"),
        outcome: Outcome::Otherwise,
    }
}

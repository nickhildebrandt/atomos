// SPDX-License-Identifier: Apache-2.0

//! What the machine's network holds at a moment (`network` on the daemon's
//! line, docs/boot/testd.md): how full the kernel's connection table is,
//! the firewall's ruleset with each rule's counter and each named set's
//! elements and their timeouts, and the neighbours the kernel knows.
//! `atomos test` asks it the moment the prober says a claim failed that it
//! asked across the machine, so that what dropped the packet -- a rule's
//! counter, a set that holds the sender, a table full, a neighbour gone
//! stale -- is kept where only the machine sees it, beside the prober's
//! own state as it said it.

use std::time::Duration;

use atomos_test_answer::escape;

use crate::answer::output_within;
use crate::tracked;

/// How long `nft` and `ip` are each given to say what they hold: a ruleset
/// of a gateway's, its sets full, is printed in well under a second.
const PATIENCE: Duration = Duration::from_secs(30);

/// Where the network's state is read from.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Network<'a> {
    /// The kernel's `/proc/sys/net/netfilter`, which says how full the
    /// connection table is ([`tracked`]).
    pub(crate) netfilter: &'a str,
    /// The kernel's `/proc/net`, which says what it counted of the
    /// handshakes it was sent ([`counters`](crate::counters)).
    pub(crate) net: &'a str,
    /// The command that prints the ruleset, each rule's counter with it
    /// and each set without its elements, as `nft --terse list ruleset`
    /// does: after a flood, the sets of a guard below the SYN proxy's
    /// threshold hold thousands of its forged sources, whose lines the
    /// machine's console took longer to say than `atomos test` waits for
    /// the answer, and its next question went unanswered (decision 0465).
    pub(crate) ruleset: &'a [&'a str],
    /// The command that prints the neighbours the kernel knows, with their
    /// state, as `ip neigh show` does.
    pub(crate) neighbours: &'a [&'a str],
}

/// The machine the daemon runs on.
pub(crate) const MACHINE: Network<'static> = Network {
    netfilter: tracked::NETFILTER,
    net: crate::counters::NET,
    ruleset: &["nft", "--terse", "list", "ruleset"],
    neighbours: &["ip", "neigh", "show"],
};

/// What `network` holds, said a line each: `TESTD network tracked` with the
/// table's two counts, each line the ruleset printed after `TESTD network
/// ruleset` and a tab, each neighbour after `TESTD network neighbours` and a
/// tab -- escaped as a field is -- `failed` after the part's word and after
/// a tab why, for what could not be read, and `TESTD network done` after
/// the last.
pub(crate) fn told(network: &Network<'_>) -> Vec<String> {
    let mut said = vec![format!(
        "TESTD network {}",
        tracked::words(tracked::read(network.netfilter))
    )];
    for (part, argv) in [
        ("ruleset", network.ruleset),
        ("neighbours", network.neighbours),
    ] {
        match output_within(argv, PATIENCE) {
            Ok(ran) if ran.worked => said.extend(
                ran.printed
                    .lines()
                    .map(|line| format!("TESTD network {part}\t{}", escape(line))),
            ),
            Ok(ran) => said.push(format!(
                "TESTD network {part} failed\t{}",
                escape(ran.said.trim())
            )),
            Err(why) => said.push(format!(
                "TESTD network {part} failed\t{}",
                escape(&why.to_string())
            )),
        }
    }
    said.push("TESTD network done".to_owned());
    said
}

#[cfg(test)]
mod tests {
    use super::{Network, told};

    #[test]
    fn each_part_is_said_a_line_each_and_the_last_says_it_is_done() {
        // Technique: partition -- each part read, and each not. Oracle:
        // docs/boot/testd.md, `network`: the table's counts, every line of
        // the ruleset and of the neighbours after its part's word and a
        // tab, escaped as a field is (nft indents by tabs), `failed` and why
        // for a part that could not be read, and `done` last.
        let netfilter = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::write(netfilter.path().join("nf_conntrack_count"), "212\n").expect("written");
        std::fs::write(netfilter.path().join("nf_conntrack_max"), "167772\n").expect("written");
        let at = netfilter.path().to_string_lossy().into_owned();
        let read = Network {
            netfilter: &at,
            net: &at,
            ruleset: &["printf", "table inet atomos {\n\tset atomos_new {\n}\n"],
            neighbours: &[
                "printf",
                "172.16.20.254 dev dmz lladdr 52:54:00:12:34:56 REACHABLE\n",
            ],
        };
        assert_eq!(
            told(&read),
            [
                "TESTD network tracked 212 167772",
                "TESTD network ruleset\ttable inet atomos {",
                "TESTD network ruleset\t\\tset atomos_new {",
                "TESTD network ruleset\t}",
                "TESTD network neighbours\t172.16.20.254 dev dmz lladdr 52:54:00:12:34:56 \
                 REACHABLE",
                "TESTD network done",
            ]
        );

        let unread = Network {
            netfilter: "/nonexistent/atomos-testd",
            net: "/nonexistent/atomos-testd",
            ruleset: &["false"],
            neighbours: &["/nonexistent/atomos-testd/ip"],
        };
        let said = told(&unread);
        assert_eq!(said.len(), 4, "{said:?}");
        assert!(
            said[0].starts_with("TESTD network tracked failed\t"),
            "{said:?}"
        );
        assert!(
            said[1].starts_with("TESTD network ruleset failed\t"),
            "{said:?}"
        );
        assert!(
            said[2].starts_with("TESTD network neighbours failed\t"),
            "{said:?}"
        );
        assert_eq!(said[3], "TESTD network done");
    }
}

// SPDX-License-Identifier: Apache-2.0

//! IPv6's own parts of the ruleset (A-6, F06, Q-570): the boundary drawn by
//! the set of the links IPv6 is taken on, before the kernel reassembles
//! fragments; that set; and what a host takes of `ICMPv6` where IPv6 is on,
//! built only where a link may take it at all ([`ipv6::taken_anywhere`]).

use atomos_config::ipv6;
use atomos_config::schema::Config;
use atomos_modulekit::module::Error;
use atomos_ruleset::rules::make::{self, ACCEPT, COUNTER, DROP};
use atomos_ruleset::rules::{
    Base, Chain, ChainKind, Field, Hook, Interval, Key, Policy, Rule, Set, families,
};

use super::Transport;
use super::tunnels::addresses;

/// The priority of the boundary's chain on the prerouting hook: below the
/// kernel's reassembly of fragments, at -400, and so below everything else
/// there.
const BOUNDARY_PRIORITY: i32 = -500;

/// Where IPv6 is taken at all, a chain of its own and the first the
/// prerouting hook runs (`boundary`): on the links of the set
/// [`ipv6::LINKS`] ([`ipv6_links`]), and on no other -- every network this
/// machine serves, switches or routes is IPv4's alone (F06, Q-570), and so
/// is an interface nobody added. Dropped, counted, before the kernel
/// reassembles fragments, so that a fragment from such a link is never held
/// waiting for the rest, nor the connection tracker asked; with the set
/// empty, all of it.
pub(super) fn ipv6_boundary() -> Chain {
    Chain {
        name: "boundary".to_owned(),
        line: 0,
        comment: Some(
            "IPv6 where this machine joins a network somebody else runs, as a\n\
             client (A-6), and nowhere else: what it serves, switches or routes\n\
             is IPv4's alone (F06). Before the kernel reassembles fragments,\n\
             which it does at -400: a fragment from elsewhere is never held."
                .to_owned(),
        ),
        base: Some(Base {
            kind: ChainKind::Filter,
            hook: Hook::Prerouting,
            priority: BOUNDARY_PRIORITY,
            policy: Policy::Accept,
        }),
        rules: vec![
            Rule::of(vec![make::names(Field::InputInterface, &["lo"]), ACCEPT]),
            Rule::of(vec![
                make::family(families::IPV6),
                make::not_member(Field::InputInterface, ipv6::LINKS),
                COUNTER,
                DROP,
            ]),
        ],
    }
}

/// The set of the links IPv6 is taken on ([`ipv6::LINKS`]): the interfaces
/// of the networks it may be on ([`ipv6::networks`], A-6) as the image
/// writes it. On a machine with a desktop ([`ipv6::joins_at_run_time`]),
/// one it joins at run time is to be added through the firewall owner's
/// socket (roadmap M21.19, M21.31, not built yet), which is bound to add no
/// interface but one the configuration does not name, never the loopback
/// -- what the proof holds the set to (`Additions::Joined`). On every
/// other machine nothing joins a link at run time, and the set is declared
/// constant, the kernel holding it to what is given here.
pub(super) fn ipv6_links(config: &Config) -> Set {
    let networks = ipv6::networks(config);
    let joins = ipv6::joins_at_run_time(config);
    let changed = if joins {
        "joins at run time on a network nobody named, to be added while it is\n\
         on it by the firewall's owner (roadmap M21.19, not built yet), never\n\
         the loopback or a network named here. Empty, IPv6 is taken nowhere."
    } else {
        "joins at run time: none, as only a desktop joins a link nobody named.\n\
         Empty, IPv6 is taken nowhere."
    };
    let mut set = Set::new(ipv6::LINKS, Key::Interface).commented(format!(
        "The links IPv6 is taken on: those of the networks this machine joins\n\
         as a client and somebody else runs (A-6), as written here, and one it\n\
         {changed}"
    ));
    set.constant = !joins;
    set.elements = (!networks.is_empty()).then(|| make::named(&networks));
    set
}

/// The `ICMPv6` message types `words` name, each as its number.
///
/// # Errors
///
/// [`Error::Unsupported`] for a word nftables has no number for: a defect
/// of [`ipv6::ESSENTIALS`], never of a configuration.
fn icmpv6_types(words: &[&str]) -> Result<Vec<Interval>, Error> {
    words
        .iter()
        .map(|word| {
            make::icmp_type(word, true)
                .map(Interval::of)
                .ok_or_else(|| Error::Unsupported {
                    module: super::ID,
                    problem: format!(
                        "the ICMPv6 type `{word}` of an essential message has no number \
                         nftables knows"
                    ),
                })
        })
        .collect()
}

/// What a host takes of `ICMPv6` where IPv6 is on (`neighbours`):
/// [`ipv6::ESSENTIALS`], each from the link alone, by its hop limit -- and
/// every other `ICMPv6` message dropped, counted. Nothing where no link may
/// take IPv6 ([`ipv6::taken_anywhere`]).
///
/// # Errors
///
/// [`Error::Unsupported`] for an essential's message type nftables has no
/// number for: a defect of [`ipv6::ESSENTIALS`], never of a configuration.
pub(super) fn neighbours(config: &Config) -> Result<Vec<Rule>, Error> {
    if !ipv6::taken_anywhere(config) {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for essential in ipv6::ESSENTIALS {
        let types = icmpv6_types(essential.types)?;
        let mut terms = vec![
            make::is(Field::Icmpv6Type, &types),
            make::is(
                Field::Ipv6HopLimit,
                &[Interval::of(essential.hop_limit.into())],
            ),
        ];
        if essential.link_local_source {
            terms.push(make::is(
                Field::Ipv6Source,
                &[addresses(atomos_ip_address::IPV6_LINK_LOCAL)],
            ));
        }
        terms.push(ACCEPT);
        let first = out.is_empty();
        let rule = Rule::of(terms).commented(essential.because);
        out.push(if first {
            rule.headed(
                "What a host needs of ICMPv6 where IPv6 is on (RFC 4890 4.4). The\n\
                 errors of its own conversations -- Packet Too Big among them, which\n\
                 path MTU discovery is (RFC 8201) -- are related, above; the rest\n\
                 comes from the link alone, which its hop limit proves.",
            )
        } else {
            rule
        });
    }
    out.push(
        Rule::of(vec![
            make::protocol(&[Transport::Icmpv6.number()]),
            COUNTER,
            DROP,
        ])
        .headed(
            "Every other ICMPv6 message: an echo, as over IPv4 on a network this\n\
             machine does not serve (Q-255), and what a host does not act on. A\n\
             redirect (RFC 4890 4.4.4) the tracker found invalid above, as no\n\
             conversation begins with one; this holds it too.",
        ),
    );
    Ok(out)
}

#[cfg(test)]
mod tests {
    use atomos_config::ipv6;
    use atomos_ruleset::rules::{Rule, make};

    use super::{icmpv6_types, ipv6_boundary};

    #[test]
    fn every_essential_message_type_has_its_number() {
        for essential in ipv6::ESSENTIALS {
            for word in essential.types {
                assert!(make::icmp_type(word, true).is_some(), "{word}");
            }
        }
    }

    /// Verifies: REQ-FIREWALL-158. Technique: error guessing -- a type
    /// word nftables has no number for. Oracle: specification (a defect of
    /// the essentials' list is refused, said, never written as no rule).
    #[test]
    fn a_message_type_without_a_number_is_refused_naming_it() {
        assert_eq!(
            icmpv6_types(&["nd-neighbor-solicit"])
                .map(|types| types.len())
                .ok(),
            Some(1)
        );
        let error = icmpv6_types(&["nd-neighbor-solicit", "no-such-message"])
            .expect_err("a word of no number");
        let said = atomos_error::said(&error);
        assert!(said.contains("`no-such-message`"), "{said}");
    }

    #[test]
    fn the_boundary_drops_ipv6_off_the_links_set_before_reassembly() {
        let chain = ipv6_boundary();
        let said: Vec<String> = chain.rules.iter().map(Rule::text).collect();
        assert_eq!(
            said,
            [
                "iifname \"lo\" accept".to_owned(),
                format!("meta nfproto ipv6 iifname != @{} counter drop", ipv6::LINKS),
            ]
        );
        assert_eq!(chain.base.map(|base| base.priority), Some(-500));
    }
}

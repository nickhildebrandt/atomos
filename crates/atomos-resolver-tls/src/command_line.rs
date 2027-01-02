// SPDX-License-Identifier: Apache-2.0

//! The service's command line, `atomos-resolver-tls UNBOUND ACCOUNT
//! CONNECTIONS NETWORK...`, read by its tree in `atomos-arguments`' model
//! before anything starts (the owner, 2026-12-23, D-20261223-0659-4), so
//! that `--help` and `--version` are answered as every program of atomos
//! answers them and any other command line is refused in GNU's words with
//! the usage status: where Unbound takes connections that begin with PROXY
//! v2's header, an address and port of the loopback; the account Unbound
//! runs as, whose end of a connection alone is sent a byte
//! ([`crate::peer`]); how many connections it takes at once; and the
//! prefixes of the networks served, which share them. Each operand is read
//! where it stands, as the program takes it, so that one that does not
//! read is refused, saying why; [`told`] reads an invocation of the tree as
//! what the run is [`Told`]. Its unit is written by the build
//! (`atomos_modules::unbound::front_unit`).

use std::ffi::OsStr;
use std::net::SocketAddr;

use atomos_arguments::{
    Argument, Arity, Command, Exit, FAILURE, FromArgument, Invocation, Kind, Operand, Program,
    SUCCESS, USAGE, Unreadable,
};
use atomos_error::said;
use atomos_ip_address::Prefix;

/// The service's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the program ends with: its help or its version said; failed, said
/// in the journal -- no socket handed, no account, no certificate, or a
/// socket no longer served; or its command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The place of Unbound's address and port among the operands.
pub const UNBOUND: usize = 0;

/// The place of Unbound's account among the operands.
pub const ACCOUNT: usize = 1;

/// The place of the count of connections among the operands.
pub const CONNECTIONS: usize = 2;

/// The place of the first served network among the operands.
pub const NETWORKS: usize = 3;

/// The program.
static ROOT: Command = Command {
    description: "Serves the router's resolver over TLS on the sockets systemd binds for it on \
                  port 853 (RFC 7858), under the certificate and key the keyring issues it: \
                  each query is handed to Unbound over a connection of the loopback that \
                  begins with the client's address (PROXY v2), once Unbound's account is seen \
                  to hold its other end, so that Unbound answers it as it answers the same \
                  client on port 53. Its unit, atomos-resolver-tls.service, starts it; what \
                  it says goes to the journal.",
    operands: &[
        Operand::new(
            Argument::new("UNBOUND", Kind::Text).read_as::<Unbound>(),
            Arity::One,
            "where Unbound takes connections that begin with PROXY v2's header: an address \
             and port of the loopback, ADDRESS:PORT",
        ),
        Operand::new(
            Argument::new("ACCOUNT", Kind::Text).read_as::<String>(),
            Arity::One,
            "the account Unbound runs as, read from the account database: whose end of a \
             connection alone is sent a byte",
        ),
        Operand::new(
            Argument::new("CONNECTIONS", Kind::Count).read_as::<usize>(),
            Arity::One,
            "how many connections it hands Unbound at once, as many as Unbound takes there, \
             shared among the networks",
        ),
        Operand::new(
            Argument::new("NETWORK", Kind::Text).read_as::<Network>(),
            Arity::Some,
            "a served network, by the prefix its clients' addresses are in, ADDRESS/LENGTH",
        ),
    ],
    exits: &EXITS,
    ..Command::named("atomos-resolver-tls", "Serve the resolver over TLS")
};

/// Where Unbound takes connections that begin with PROXY v2's header, an
/// address and its port, read as the standard library reads a socket's
/// address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unbound(pub SocketAddr);

impl FromArgument for Unbound {
    const KIND: Kind = Kind::Text;

    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        String::from_argument(word)?
            .parse()
            .map(Self)
            .map_err(|_| Unreadable::because("not an address and its port, ADDRESS:PORT"))
    }
}

/// A served network, by the prefix its clients' addresses are in, read by
/// the one reader of an address's prefix (decision 0364), what is wrong
/// with one said as that reader says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network(pub Prefix);

impl FromArgument for Network {
    const KIND: Kind = Kind::Text;

    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        String::from_argument(word)?
            .parse::<Prefix>()
            .map(Self)
            .map_err(|error| Unreadable::because(said(&error)))
    }
}

/// What a run is told by its command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Told {
    /// Where Unbound takes connections that begin with PROXY v2's header.
    pub unbound: SocketAddr,
    /// The account Unbound runs as.
    pub account: String,
    /// How many connections are handed Unbound at once.
    pub connections: usize,
    /// The served networks, one at least, in the order given.
    pub networks: Vec<Prefix>,
}

/// What `invocation` tells the run; nothing where an operand is missing or
/// does not read as the tree declares it, which the tree's reading never
/// gives.
#[must_use]
pub fn told(invocation: &Invocation) -> Option<Told> {
    let Unbound(unbound) = invocation
        .operand::<Unbound>(UNBOUND)
        .ok()?
        .into_iter()
        .next()?;
    let account = invocation
        .operand::<String>(ACCOUNT)
        .ok()?
        .into_iter()
        .next()?;
    let connections = invocation
        .operand::<usize>(CONNECTIONS)
        .ok()?
        .into_iter()
        .next()?;
    let networks: Vec<Prefix> = invocation
        .operand::<Network>(NETWORKS)
        .ok()?
        .into_iter()
        .map(|Network(prefix)| prefix)
        .collect();
    if networks.is_empty() {
        return None;
    }
    Some(Told {
        unbound,
        account,
        connections,
        networks,
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    use atomos_arguments::{Invocation, faults};
    use atomos_ip_address::Prefix;
    use atomos_testkit::command_line::started;

    use super::{COMMAND_LINE, Told, told};

    /// What `words` tell a run, or why they start none.
    fn told_by(words: &[&str]) -> Result<Option<Told>, String> {
        started(&COMMAND_LINE, words)
            .map(|invocation| told(&invocation))
            .map_err(|why| why.to_string())
    }

    /// The prefixes `written`, each read as the unit writes it.
    fn prefixes(written: &[&str]) -> Vec<Prefix> {
        written
            .iter()
            .map(|written| {
                written
                    .parse::<Prefix>()
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            })
            .collect()
    }

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- the start lines the
    /// unit writes, with one network and with two, and Unbound at an
    /// address of IPv6's loopback. Oracle: specification (the unbound
    /// module's front unit: Unbound's port of PROXY v2, its account, 256
    /// connections, each served network's prefix).
    #[test]
    fn the_start_lines_the_unit_writes_are_read_with_their_operands() {
        let cases: [(&[&str], Told); 3] = [
            (
                &["127.0.0.1:8853", "unbound", "256", "192.168.10.0/24"],
                Told {
                    unbound: SocketAddr::from((Ipv4Addr::LOCALHOST, 8853)),
                    account: "unbound".to_owned(),
                    connections: 256,
                    networks: prefixes(&["192.168.10.0/24"]),
                },
            ),
            (
                &[
                    "127.0.0.1:8853",
                    "unbound",
                    "256",
                    "192.168.10.0/24",
                    "192.168.11.0/28",
                ],
                Told {
                    unbound: SocketAddr::from((Ipv4Addr::LOCALHOST, 8853)),
                    account: "unbound".to_owned(),
                    connections: 256,
                    networks: prefixes(&["192.168.10.0/24", "192.168.11.0/28"]),
                },
            ),
            (
                &["[::1]:8853", "unbound", "1", "2001:db8::/64"],
                Told {
                    unbound: SocketAddr::from((Ipv6Addr::LOCALHOST, 8853)),
                    account: "unbound".to_owned(),
                    connections: 1,
                    networks: prefixes(&["2001:db8::/64"]),
                },
            ),
        ];
        for (words, expected) in cases {
            assert_eq!(told_by(words), Ok(Some(expected)), "{words:?}");
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- no operand, each
    /// operand missing after the ones before it, an address without its
    /// port and one that is none, a count that is none, has a sign or is
    /// out of range, a network that is none and a second one too long, an
    /// option. Oracle: specification (GNU's refusals, as `atomos-arguments`
    /// words them; the prefix's reader's words).
    #[test]
    fn a_command_line_it_does_not_take_is_refused_in_gnu_s_words() {
        let unbound = "127.0.0.1:8853";
        let network = "192.168.10.0/24";
        let cases: [(&[&str], &str); 13] = [
            (&[], "missing unbound operand"),
            (&[unbound], "missing account operand"),
            (&[unbound, "unbound"], "missing connections operand"),
            (&[unbound, "unbound", "256"], "missing network operand"),
            (&[unbound, "256", network], "missing network operand"),
            (
                &["no address", "unbound", "256", network],
                "invalid unbound 'no address': not an address and its port, \
                 ADDRESS:PORT",
            ),
            (
                &["127.0.0.1", "unbound", "256", network],
                "invalid unbound '127.0.0.1': not an address and its port, \
                 ADDRESS:PORT",
            ),
            (
                &[unbound, "unbound", "no number", network],
                "invalid connections 'no number': write a whole number",
            ),
            (
                &[unbound, "unbound", "+256", network],
                "invalid connections '+256': write a whole number",
            ),
            (
                &[unbound, "unbound", "99999999999999999999999", network],
                "invalid connections '99999999999999999999999': write a whole number from 0 \
                 to 18446744073709551615",
            ),
            (
                &[unbound, "unbound", "256", "no network"],
                "invalid network 'no network': \"no network\" is no address \
                 with its prefix length: write `192.0.2.1/24` or `2001:db8::1/64`, the length \
                 at most 32 for IPv4 and 128 for IPv6",
            ),
            (
                &[unbound, "unbound", "256", network, "192.168.11.0/33"],
                "invalid network '192.168.11.0/33': \"192.168.11.0/33\" is no \
                 address with its prefix length: write `192.0.2.1/24` or `2001:db8::1/64`, \
                 the length at most 32 for IPv4 and 128 for IPv6",
            ),
            (
                &["--port", unbound, "unbound", "256", network],
                "unrecognized option '--port'",
            ),
        ];
        for (words, why) in cases {
            let refused = told_by(words).err();
            let said = refused
                .as_deref()
                .and_then(|refused| refused.split_once("is refused by its tree: "))
                .map(|(_, why)| why);
            assert_eq!(said, Some(why), "{words:?}: {refused:?}");
        }
    }

    /// Verifies: REQ-ARG-17. Technique: boundary -- an invocation with no
    /// operand, and one with every operand but a network, which only a
    /// hand-made invocation is. Oracle: specification (nothing told: the
    /// program ends with the usage status).
    #[test]
    fn an_invocation_the_tree_never_gives_tells_nothing() {
        let of = |operands: &[&str], assigned: Vec<usize>| Invocation {
            path: vec![COMMAND_LINE.root],
            given: Vec::new(),
            operands: operands.iter().map(|word| OsString::from(*word)).collect(),
            assigned,
        };
        assert_eq!(told(&of(&[], Vec::new())), None);
        assert_eq!(
            told(&of(&["127.0.0.1:8853", "unbound", "256"], vec![0, 1, 2])),
            None
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition (every start line the
    /// modules write of it, read in their golden copies, and the files
    /// that hold them). Oracle: specification (the tree, by which the
    /// program reads its words).
    #[test]
    fn every_start_line_the_modules_write_is_read_by_the_tree() {
        let read = atomos_testkit::command_line::unread_shipped(
            &COMMAND_LINE,
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        );
        assert_eq!(read.unread, Vec::<String>::new());
        assert_eq!(
            read.places,
            ["/etc/systemd/system/atomos-resolver-tls.service"]
        );
    }
}

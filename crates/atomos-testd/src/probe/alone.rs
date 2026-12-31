// SPDX-License-Identifier: Apache-2.0

//! A network's DHCP server asked from a VLAN of its port (docs/boot/testd.md:
//! `dhcp-alone`, roadmap M5.270, measurement 0487).
//!
//! The kernel hands a frame that arrives on a port to the port's packet
//! sockets before it hands it to the VLAN's interface, its tag taken into
//! the socket buffer's own data first (`__netif_receive_skb_core`): a DHCP
//! server whose packet socket is on the port hears every VLAN's clients as
//! its own, unless it refuses a frame whose tag the kernel took off. A host
//! on the VLAN then takes the network's addresses, its whole pool, and
//! releases or declines its clients' leases by their identity.
//!
//! The prober asks as such a host does, from the card that carries the
//! network untagged and the VLAN tagged -- the network's wire, in its
//! namespace -- where `ask-from-vlan`, this daemon again, sends from
//! [`Card::Tagged`] a discovery untagged, as the network's own client asks,
//! and a discovery and a request naming the network's server, each with the
//! VLAN's tag, and hears the answers to them on the same card: the network's
//! server's come back untagged, the VLAN's own server's tagged, which the
//! kernel hands the card's packet socket with the tag taken off. The
//! network's server's answer to the untagged discovery, and the VLAN's own
//! server's to the tagged one, show that both reached the machine, so that
//! the network's server's silence to the tagged ones is told from a frame
//! lost -- or dropped by the ingress program, which holds the VLAN's
//! newcomers to their budget, spent by a flood just before. The packet
//! socket sends on the card by its name in the namespace, `wire`, asked
//! for once it is opened, as the LLDP agent's is (`announcing`): no
//! client's message is waited for to learn it from.

use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::os::fd::OwnedFd;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_dhcp::message::Kind;
use atomos_interface_name::InterfaceName;
use atomos_syscall::net::{self, AddressFamily, SocketAddrLink, SocketAddress, SocketType, eth};

use super::handed_until;
use super::hardware::Card;
use super::starvation::{SharedRunner, packet_socket};
use super::{Prober, Stand, announcing, itself};
use crate::answer::Answer;
use crate::ingress::frames::{answered, discovery, request, tagged};

/// How the prober asks: how many rounds at most, and how long the answers
/// to each are heard.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Asking {
    /// Rounds at most: one the network's server answered the untagged
    /// discovery of is the last.
    pub(crate) rounds: u8,
    /// How long the answers to each round are heard.
    pub(crate) heard_for: Duration,
}

/// Three rounds of two seconds: a round whose messages the ingress program
/// dropped -- a newcomer's budget per port spent by a flood just before,
/// refilled at four a second -- is asked again.
pub(crate) const ASKING: Asking = Asking {
    rounds: 3,
    heard_for: Duration::from_secs(2),
};

/// The mark of the prober's transactions here, in their first byte; the
/// last is the round, its highest bit set for the untagged discovery's.
const MARK: u32 = 0xa1 << 24;

/// The bit of a transaction's last byte that marks the untagged
/// discovery's.
const UNTAGGED: u32 = 0x80;

/// Each kind of message as `ask-from-vlan` names it: one word each, so a
/// kind no server should send is said as itself and read back as itself.
const KINDS: [(Kind, &str); 9] = [
    (Kind::Discover, "discover"),
    (Kind::Offer, "offer"),
    (Kind::Request, "request"),
    (Kind::Decline, "decline"),
    (Kind::Ack, "ack"),
    (Kind::Nak, "nak"),
    (Kind::Release, "release"),
    (Kind::Inform, "inform"),
    (Kind::ForceRenew, "forcerenew"),
];

/// A server's answer to the prober's host, as `ask-from-vlan` says it: to
/// what it sent untagged or tagged, its kind, its server's identifier and
/// the address it is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Heard {
    untagged: bool,
    kind: Kind,
    server: Option<Ipv4Addr>,
    address: Ipv4Addr,
}

impl Heard {
    /// How `ask-from-vlan` says it: `tagged offer 10.30.0.1 10.30.0.100`, a
    /// server that named none `-`.
    fn written(&self) -> String {
        let sent = if self.untagged { "untagged" } else { "tagged" };
        let kind = KINDS
            .iter()
            .find(|(kind, _)| *kind == self.kind)
            .map_or("", |(_, word)| word);
        let server = self
            .server
            .map_or_else(|| "-".to_owned(), |server| server.to_string());
        format!("{sent} {kind} {server} {}", self.address)
    }

    /// What `line` says, where it is one [`Heard::written`] wrote.
    fn read(line: &str) -> Option<Self> {
        let mut words = line.split_whitespace();
        let untagged = match words.next()? {
            "untagged" => true,
            "tagged" => false,
            _ => return None,
        };
        let word = words.next()?;
        let (kind, _) = KINDS.iter().find(|(_, named)| *named == word)?;
        let kind = *kind;
        let server = match words.next()? {
            "-" => None,
            written => Some(written.parse().ok()?),
        };
        let address = words.next()?.parse().ok()?;
        words.next().is_none().then_some(Self {
            untagged,
            kind,
            server,
            address,
        })
    }
}

/// The packet socket `ask-from-vlan` asks on, and the address of the card
/// it sends on: the namespace's `wire`, by its index asked for on a socket
/// any process may make, then `starvation::packet_socket`'s, which needs
/// `CAP_NET_RAW` -- the prober's where it stands.
///
/// # Errors
///
/// No card of the name here, or a socket the kernel refused.
pub(crate) fn on_the_wire() -> Result<(OwnedFd, SocketAddrLink), std::io::Error> {
    on_card(&announcing::CARD)
}

/// [`on_the_wire`] on the card of `name`: its address, then the packet
/// socket.
fn on_card(name: &InterfaceName) -> Result<(OwnedFd, SocketAddrLink), std::io::Error> {
    let asking = net::socket(AddressFamily::INET, SocketType::DGRAM, None)?;
    let index = atomos_syscall_process::netdevice::name_to_index(asking, name)?;
    let card = SocketAddrLink::new(eth::ALL, index, [0xff; 6]);
    Ok((packet_socket()?, card))
}

/// `ask-from-vlan` on the machine's wire: [`ask_from_vlan`] on the card
/// [`on_the_wire`] opens, as [`ASKING`] says.
pub(crate) fn asked_from_vlan(arguments: &[String]) -> ExitCode {
    ask_from_vlan(arguments, on_the_wire, &ASKING)
}

/// `ask-from-vlan <vlan> <server> <address>`: from [`Card::Tagged`] a
/// discovery untagged, and a discovery and a request for `address` naming
/// `server`, tagged with `vlan`, sent on the socket and to the card `open`
/// gives -- [`on_the_wire`]'s -- as `asking` says. Said as a line for
/// each answer to them heard ([`Heard::written`]).
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn ask_from_vlan<Card: SocketAddress>(
    arguments: &[String],
    open: impl FnOnce() -> Result<(OwnedFd, Card), std::io::Error>,
    asking: &Asking,
) -> ExitCode {
    let [vlan, server, address] = arguments else {
        eprintln!("ask-from-vlan takes three arguments: a VLAN id, a server and an address");
        return ExitCode::FAILURE;
    };
    let (Some(vlan), Ok(server), Ok(address)) = (
        vlan.parse::<u16>()
            .ok()
            .filter(|vlan| (1..4095).contains(vlan)),
        server.parse::<Ipv4Addr>(),
        address.parse::<Ipv4Addr>(),
    ) else {
        eprintln!(
            "ask-from-vlan: {vlan:?} {server:?} {address:?} is no VLAN id, server and address"
        );
        return ExitCode::FAILURE;
    };
    match open().and_then(|(socket, card)| asked((&socket, &card), (vlan, server, address), asking))
    {
        Ok(heard) => {
            let said = heard.iter().fold(String::new(), |mut said, heard| {
                let _ = writeln!(said, "{}", heard.written());
                said
            });
            print!("{said}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ask-from-vlan: {}", atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

/// The rounds `asking` says on `socket`, sent to `card`, each a discovery
/// untagged, and a discovery and a request for `address` naming `server`,
/// tagged with `vlan`: every answer to [`Card::Tagged`] in one of the prober's
/// transactions heard, until a round in which `server` answered the
/// untagged discovery and a server what was sent tagged is over.
#[expect(
    clippy::disallowed_methods,
    reason = "the probe asks for a lease untagged and tagged on a packet socket, the answers its claim judges (ci/raw-datagram-senders.tsv)"
)]
fn asked(
    (socket, card): (&OwnedFd, &impl SocketAddress),
    (vlan, server, address): (u16, Ipv4Addr, Ipv4Addr),
    asking: &Asking,
) -> Result<Vec<Heard>, std::io::Error> {
    let hardware = Card::Tagged.address();
    let mut heard = Vec::new();
    for round in 0..asking.rounds {
        let xid = MARK | u32::from(round);
        for frame in [
            discovery(hardware, xid | UNTAGGED),
            tagged(&discovery(hardware, xid), vlan),
            tagged(&request(hardware, xid, (address, server)), vlan),
        ] {
            net::sendto(socket, &frame, card)?;
        }
        handed_until(socket, Instant::now() + asking.heard_for, |frame| {
            if let Some(answer) = answered(frame)
                .filter(|answer| answer.hardware == hardware && (answer.xid & !0xff) == MARK)
            {
                heard.push(Heard {
                    untagged: answer.xid & UNTAGGED != 0,
                    kind: answer.kind,
                    server: answer.server,
                    address: answer.address,
                });
            }
            false
        })?;
        // Both ways heard: the network's server answered its own discovery,
        // and a server the tagged ones -- they passed the machine's ingress
        // program, whose VLAN's budget a flood just before may have spent.
        let own = heard
            .iter()
            .any(|heard| heard.untagged && heard.server == Some(server));
        if own && heard.iter().any(|heard| !heard.untagged) {
            break;
        }
    }
    Ok(heard)
}

/// The answer to what `ask-from-vlan` said, asked on `from` for `served`'s
/// server, whose identifier is `identifier`: held where that server
/// answered the untagged discovery and nothing tagged, and `from`'s own
/// server what was sent tagged. Only an answer that crossed fails as the
/// breaker makes it fail: a probe that was not asked, or a server that said
/// nothing, is answered as what it is.
fn judged(
    said: Result<String, String>,
    (from, served): (&str, &str),
    identifier: Ipv4Addr,
) -> Answer {
    let said = match said {
        Ok(said) => said,
        Err(why) => return Answer::Unasked(format!("not asked: {why}")),
    };
    let mut heard = Vec::new();
    for line in said.lines().filter(|line| !line.trim().is_empty()) {
        match Heard::read(line) {
            Some(one) => heard.push(one),
            None => {
                return Answer::Unasked(format!(
                    "not asked: ask-from-vlan said {line:?}, which is no answer heard"
                ));
            }
        }
    }
    let listed = |heard: &[&Heard]| {
        heard
            .iter()
            .map(|heard| heard.written())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let its = |untagged: bool| -> Vec<&Heard> {
        heard
            .iter()
            .filter(|heard| heard.untagged == untagged && heard.server == Some(identifier))
            .collect()
    };
    let (crossed, own) = (its(false), its(true));
    if !crossed.is_empty() {
        return Answer::Failed(format!(
            "{served}'s DHCP server at {identifier} answered what a host on {from} sent: {} -- a \
             host on a VLAN of the port takes {served}'s addresses, and can release or decline \
             its clients' leases (measurement 0487)",
            listed(&crossed)
        ));
    }
    if own.is_empty() {
        return Answer::Silent(format!(
            "{served}'s DHCP server at {identifier} answered no discovery of its own network's \
             from the card that carries {from} too: its silence to what was sent on {from} is \
             not told from a frame lost"
        ));
    }
    let vlan_s: Vec<&Heard> = heard.iter().filter(|heard| !heard.untagged).collect();
    if vlan_s.is_empty() {
        return Answer::Silent(format!(
            "no server answered what was sent on {from}: whether it reached the machine -- past \
             the ingress program, which holds {from}'s newcomers to their budget -- is not told"
        ));
    }
    Answer::Measured(format!(
        "{served}'s server {identifier} answered its own network ({}) and nothing sent on {from}; \
         {from}'s own answered ({})",
        listed(&own),
        listed(&vlan_s)
    ))
}

impl Prober {
    /// `dhcp-alone`: from the card that carries `served` untagged and
    /// `from` tagged, a discovery untagged, and a discovery and a request
    /// naming `served`'s server tagged with `from`'s VLAN, and whatever
    /// answers them heard there -- run by `runner` in `served`'s namespace.
    pub(super) fn heard_alone(
        &self,
        (from, served): (&str, &str),
        runner: SharedRunner<'_>,
    ) -> Answer {
        let asked = self.asked_on_the_port((from, served));
        let (namespace, vlan, identifier, address, program) = match asked {
            Ok(asked) => asked,
            Err(why) => return Answer::Unasked(format!("not asked: {why}")),
        };
        let said = runner(&[
            "ip",
            "netns",
            "exec",
            namespace,
            &program,
            "ask-from-vlan",
            &vlan.to_string(),
            &identifier.to_string(),
            &address.to_string(),
        ]);
        judged(said, (from, served), identifier)
    }

    /// Where `dhcp-alone` asks on `served` for `from`: `served`'s namespace,
    /// `from`'s VLAN, `served`'s server -- by the identifier it handed the
    /// prober, or else the machine's address there -- the address asked
    /// for, the last of `served`'s range or else the server's own, and this
    /// daemon -- or why it cannot.
    fn asked_on_the_port(
        &self,
        (from, served): (&str, &str),
    ) -> Result<(&str, u16, Ipv4Addr, Ipv4Addr, String), String> {
        let (Some(vlan_side), Some(port)) = (self.side(from), self.side(served)) else {
            return Err(format!(
                "the prober does not stand on both {from} and {served}"
            ));
        };
        for side in [vlan_side, port] {
            if let Stand::Not(why) = &side.stand {
                return Err(format!("{}: {why}", side.network.name));
            }
        }
        let trunk = match (&vlan_side.wire, &port.wire, vlan_side.network.vlan) {
            (Some(tagged), Some(untagged), Some(vlan))
                if tagged.tagged && !untagged.tagged && tagged.mac == untagged.mac =>
            {
                Some(vlan)
            }
            _ => None,
        };
        let Some(vlan) = trunk else {
            return Err(format!(
                "no card of the prober's carries {served} untagged and {from} tagged"
            ));
        };
        let Some(identifier) = self
            .leased
            .get(served)
            .and_then(|lease| lease.server)
            .or_else(|| self.targets.get(served).copied())
        else {
            return Err(format!("{served}'s server is not known"));
        };
        let address = port.network.range.map_or(identifier, |(_, last)| last);
        Ok((
            port.namespace.as_str(),
            vlan,
            identifier,
            address,
            itself()?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::os::fd::OwnedFd;
    use std::process::ExitCode;
    use std::time::Duration;

    use atomos_dhcp::message::{self, Kind, Message};
    use atomos_dhcp::option;
    use atomos_interface_name::InterfaceName;

    use super::super::hardware::Card;
    use super::super::tests::standing;
    use super::super::{Address, Internet, Network, Side, Stand, Wire, dhcp};
    use super::{
        Asking, Heard, KINDS, MARK, UNTAGGED, ask_from_vlan, asked, judged, on_card, on_the_wire,
    };
    use crate::answer::Answer;

    const PRIVATE_S: Ipv4Addr = Ipv4Addr::new(192, 168, 10, 1);
    const VOICE_S: Ipv4Addr = Ipv4Addr::new(10, 30, 0, 1);

    /// Rounds short enough for a test: a second of answers each, which a
    /// server on the loopback answers within.
    const SHORT: Asking = Asking {
        rounds: 3,
        heard_for: Duration::from_secs(1),
    };

    /// A network of the prober's.
    fn network(name: &str, vlan: Option<u16>) -> Network {
        Network {
            name: name.to_owned(),
            provider: true,
            address: Address::Dhcp,
            vlan,
            internet: Internet::None,
            range: (name == "private").then_some((
                Ipv4Addr::new(192, 168, 10, 100),
                Ipv4Addr::new(192, 168, 10, 200),
            )),
            subnet: None,
        }
    }

    /// The prober as it stands on a gateway's trunk: `private` untagged and
    /// `voice` tagged with 30 on the card `voice_card`, `dmz` on a card of
    /// its own, and `lab` tagged with 40 on the trunk, not stood on.
    fn on_the_trunk(voice_card: &str) -> super::super::Prober {
        let side = |name: &str, vlan: Option<u16>, mac: &str, stand: Stand| Side {
            network: network(name, vlan),
            wire: Some(Wire {
                network: name.to_owned(),
                mac: mac.to_owned(),
                tagged: vlan.is_some(),
            }),
            namespace: format!("probe-{name}"),
            stand,
            named: None,
            another: None,
        };
        let mut prober = standing(vec![
            side("private", None, "52:54:00:00:31:02", Stand::Client),
            side("voice", Some(30), voice_card, Stand::Client),
            side("dmz", None, "52:54:00:00:31:03", Stand::Client),
            side("lab", Some(40), "52:54:00:00:31:02", Stand::Not("asleep")),
        ]);
        prober.leased.insert(
            "private".to_owned(),
            dhcp::Lease {
                server: Some(PRIVATE_S),
                domain: None,
            },
        );
        prober
    }

    /// What `ask-from-vlan` says where the untagged network's server
    /// answers its own discovery alone and the VLAN's its own.
    fn apart() -> String {
        format!("untagged offer {PRIVATE_S} 192.168.10.150\ntagged offer {VOICE_S} 10.30.0.100\n")
    }

    #[test]
    fn the_prober_asks_from_the_trunk_s_card_in_the_untagged_network_s_namespace() {
        let prober = on_the_trunk("52:54:00:00:31:02");
        let asked = std::sync::Mutex::new(Vec::new());
        let runner = |argv: &[&str]| -> Result<String, String> {
            asked.lock().expect("the list").push(argv.join(" "));
            Ok(apart())
        };
        let answer = prober.heard_alone(("voice", "private"), &runner);
        assert_eq!(
            answer,
            Answer::Measured(
                "private's server 192.168.10.1 answered its own network (untagged offer \
                 192.168.10.1 192.168.10.150) and nothing sent on voice; voice's own answered \
                 (tagged offer 10.30.0.1 10.30.0.100)"
                    .to_owned()
            )
        );
        let asked = asked.into_inner().expect("the list");
        assert_eq!(asked.len(), 1, "{asked:?}");
        assert!(
            asked[0].starts_with("ip netns exec probe-private "),
            "{asked:?}"
        );
        assert!(
            asked[0].ends_with(" ask-from-vlan 30 192.168.10.1 192.168.10.200"),
            "{asked:?}"
        );
    }

    #[test]
    fn a_claim_of_the_kind_is_asked_from_the_vlan_it_names_first() {
        // ingress:dhcp_alone/private/voice, as atomos-config writes it:
        // asked from voice for private -- not asked here, as private's
        // server is not known, before anything is run.
        let mut prober = on_the_trunk("52:54:00:00:31:02");
        prober.leased.clear();
        let claim = crate::claim::Claim {
            id: "ingress:dhcp_alone/private/voice".to_owned(),
            live: true,
            origin: "-".to_owned(),
            kind: "dhcp-alone".to_owned(),
            fields: ["voice", "private"].map(str::to_owned).to_vec(),
        };
        assert_eq!(prober.asked_from(&claim), Some("voice"));
        assert_eq!(
            prober.answered(&claim, false),
            Some(Answer::Unasked(
                "not asked: private's server is not known".to_owned()
            ))
        );
    }

    #[test]
    fn a_vlan_the_prober_does_not_carry_beside_the_network_is_not_asked() {
        let never = |argv: &[&str]| -> Result<String, String> {
            panic!("asked {argv:?}");
        };
        // The VLAN on a card of its own.
        let apart = on_the_trunk("52:54:00:00:31:09");
        assert_eq!(
            apart.heard_alone(("voice", "private"), &never),
            Answer::Unasked(
                "not asked: no card of the prober's carries private untagged and voice tagged"
                    .to_owned()
            )
        );
        let prober = on_the_trunk("52:54:00:00:31:02");
        // Two untagged networks, a network it does not stand on, one it
        // stands beside asleep, and the VLAN asked of another card's
        // network.
        for (from, served, said) in [
            (
                "dmz",
                "private",
                "no card of the prober's carries private untagged and dmz tagged",
            ),
            (
                "voice",
                "office",
                "the prober does not stand on both voice and office",
            ),
            ("lab", "private", "lab: asleep"),
            (
                "voice",
                "dmz",
                "no card of the prober's carries dmz untagged and voice tagged",
            ),
        ] {
            assert_eq!(
                prober.heard_alone((from, served), &never),
                Answer::Unasked(format!("not asked: {said}")),
                "{from} {served}"
            );
        }
        let mut unknown = on_the_trunk("52:54:00:00:31:02");
        unknown.leased.clear();
        assert_eq!(
            unknown.heard_alone(("voice", "private"), &never),
            Answer::Unasked("not asked: private's server is not known".to_owned())
        );
        // The machine's address there stands for the server it did not name.
        unknown.targets.insert("private".to_owned(), PRIVATE_S);
        let asked = std::sync::Mutex::new(String::new());
        let runner = |argv: &[&str]| -> Result<String, String> {
            *asked.lock().expect("the line") = argv.join(" ");
            Err("ask-from-vlan: no right".to_owned())
        };
        assert_eq!(
            unknown.heard_alone(("voice", "private"), &runner),
            Answer::Unasked("not asked: ask-from-vlan: no right".to_owned())
        );
        assert!(
            asked
                .into_inner()
                .expect("the line")
                .ends_with(" 30 192.168.10.1 192.168.10.200")
        );
    }

    #[test]
    fn any_answer_of_the_untagged_network_s_server_to_the_vlan_is_the_hole() {
        let own = format!("untagged offer {PRIVATE_S} 192.168.10.150\n");
        for (said, held) in [
            (apart(), true),
            // Nothing answered what was sent tagged: nothing told.
            (own.clone(), false),
            (
                format!("{}tagged offer {PRIVATE_S} 192.168.10.101\n", apart()),
                false,
            ),
            (
                format!("{own}tagged ack {PRIVATE_S} 192.168.10.200\n"),
                false,
            ),
            (format!("{own}tagged nak {PRIVATE_S} 0.0.0.0\n"), false),
            // The VLAN's own server answering what was sent untagged is no
            // answer of the network's.
            (format!("untagged offer {VOICE_S} 10.30.0.100\n"), false),
        ] {
            let answer = judged(Ok(said.clone()), ("voice", "private"), PRIVATE_S);
            assert_eq!(
                matches!(answer, Answer::Measured(_)),
                held,
                "{said}: {answer:?}"
            );
        }
        assert_eq!(
            judged(
                Ok(format!("{own}tagged ack {PRIVATE_S} 192.168.10.200\n")),
                ("voice", "private"),
                PRIVATE_S
            ),
            Answer::Failed(
                "private's DHCP server at 192.168.10.1 answered what a host on voice sent: \
                 tagged ack 192.168.10.1 192.168.10.200 -- a host on a VLAN of the port takes \
                 private's addresses, and can release or decline its clients' leases \
                 (measurement 0487)"
                    .to_owned()
            )
        );
        // What was sent tagged answered by nobody -- dropped on its way,
        // or by the ingress program -- is no silence of the network's.
        assert_eq!(
            judged(Ok(own), ("voice", "private"), PRIVATE_S),
            Answer::Silent(
                "no server answered what was sent on voice: whether it reached the machine -- \
                 past the ingress program, which holds voice's newcomers to their budget -- is \
                 not told"
                    .to_owned()
            )
        );
        // The network's server silent to its own network too: nothing told.
        for said in [
            String::new(),
            format!("tagged offer {VOICE_S} 10.30.0.100\n"),
        ] {
            assert_eq!(
                judged(Ok(said), ("voice", "private"), PRIVATE_S),
                Answer::Silent(
                    "private's DHCP server at 192.168.10.1 answered no discovery of its own \
                     network's from the card that carries voice too: its silence to what was \
                     sent on voice is not told from a frame lost"
                        .to_owned()
                )
            );
        }
        assert_eq!(
            judged(Ok("offer\n".to_owned()), ("voice", "private"), PRIVATE_S),
            Answer::Unasked(
                "not asked: ask-from-vlan said \"offer\", which is no answer heard".to_owned()
            )
        );
    }

    #[test]
    fn an_answer_is_said_and_read_back_as_written() {
        for heard in [
            Heard {
                untagged: false,
                kind: Kind::Offer,
                server: Some(VOICE_S),
                address: Ipv4Addr::new(10, 30, 0, 100),
            },
            Heard {
                untagged: true,
                kind: Kind::Ack,
                server: Some(PRIVATE_S),
                address: Ipv4Addr::new(192, 168, 10, 200),
            },
            Heard {
                untagged: false,
                kind: Kind::Nak,
                server: None,
                address: Ipv4Addr::UNSPECIFIED,
            },
        ] {
            assert_eq!(Heard::read(&heard.written()), Some(heard));
        }
        // Every kind, the ones no server should send among them, is read
        // back as the kind it was.
        for (kind, word) in KINDS {
            let other = Heard {
                untagged: true,
                kind,
                server: None,
                address: Ipv4Addr::UNSPECIFIED,
            };
            assert_eq!(other.written(), format!("untagged {word} - 0.0.0.0"));
            assert_eq!(Heard::read(&other.written()), Some(other));
        }
        assert_eq!(
            KINDS.len(),
            usize::from(Kind::ForceRenew.code()),
            "each kind named"
        );
        for not in [
            "",
            "tagged",
            "tagged offer",
            "tagged offer 10.30.0.1",
            "tagged offer 10.30.0.1 10.30.0.100 more",
            "offer 10.30.0.1 10.30.0.100",
            "both offer 10.30.0.1 10.30.0.100",
            "tagged other 10.30.0.1 10.30.0.100",
            "tagged offer server 10.30.0.100",
            "tagged offer 10.30.0.1 address",
        ] {
            assert_eq!(Heard::read(not), None, "{not:?}");
        }
    }

    /// A socket on the loopback, standing in for the packet socket: what a
    /// datagram holds is the frame.
    fn loopback() -> std::net::UdpSocket {
        std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket")
    }

    /// The client's message in `frame`, and whether it was tagged with VLAN
    /// 30 -- a frame tagged otherwise refused.
    fn sent(frame: &[u8]) -> (Message, bool) {
        let tagged = frame[12..14] == [0x81, 0x00];
        if tagged {
            assert_eq!(frame[14..16], 30_u16.to_be_bytes(), "the VLAN's id");
        }
        let at = if tagged { 18 } else { 14 };
        let message =
            atomos_dhcp::datagram::read(&frame[at..], atomos_dhcp::datagram::Checksum::Ready)
                .ok()
                .and_then(|datagram| message::read(datagram.payload.bytes()).ok())
                .expect("a client's message");
        (message, tagged)
    }

    /// The answer of the server at `server` to the client's message in
    /// `frame`, untagged as the kernel hands it a packet socket: an offer
    /// to a discovery, an acknowledgement to a request, of the same
    /// transaction and card.
    fn answer_of(frame: &[u8], server: Ipv4Addr) -> Vec<u8> {
        let (asked, _) = sent(frame);
        let kind = if asked.kind == Kind::Discover {
            Kind::Offer
        } else {
            Kind::Ack
        };
        let mut reply = Message::new(kind, asked.transaction, asked.hardware);
        reply.your_address = Ipv4Addr::new(10, 30, 0, 100);
        reply
            .options
            .insert(option::SERVER_IDENTIFIER, server.octets().to_vec());
        let mut out = frame[..12].to_vec();
        out.extend_from_slice(&[0x08, 0x00]);
        let written = reply.bytes();
        let answer = atomos_dhcp::datagram::Datagram {
            source: SocketAddrV4::new(server, 67),
            destination: SocketAddrV4::new(Ipv4Addr::BROADCAST, 68),
            payload: atomos_dhcp::datagram::Payload::new(&written).expect("a message fits"),
        };
        out.extend_from_slice(&answer.bytes());
        out
    }

    /// Which server answers a message sent untagged, and which one sent
    /// tagged, at the far end -- none, for either, answering nothing.
    #[derive(Clone, Copy)]
    struct Servers {
        untagged: Option<Ipv4Addr>,
        tagged: Option<Ipv4Addr>,
    }

    /// The card's client at the far end of a socket, answering it until it
    /// is ended ([`far_end`]).
    struct FarEnd {
        /// The client's address: the card the prober sends to.
        card: SocketAddrV4,
        /// The client's socket, shut for reading to end it.
        ending: std::net::UdpSocket,
        /// The client, which says what it was sent.
        client: std::thread::JoinHandle<Vec<Vec<u8>>>,
    }

    impl FarEnd {
        /// The client ended, and what it was sent: its socket shut for
        /// reading, which wakes its waiting receive, and the receive, once
        /// nothing is left queued, comes to the end.
        fn ended(self) -> Vec<Vec<u8>> {
            atomos_syscall::net::shutdown_reading(&self.ending)
                .expect("the client's socket shut for reading");
            self.client.join().expect("the far end")
        }
    }

    /// The card's client at the far end of `socket`: it sends nothing of
    /// its own -- the prober waits for no message to learn its card from --
    /// and answers each message of the prober's as `servers` say, until it
    /// is ended. It is connected to `socket`, so that the kernel hands it
    /// that socket's datagrams alone.
    fn far_end(socket: &OwnedFd, servers: Servers) -> FarEnd {
        let client = loopback();
        let at = std::net::UdpSocket::from(socket.try_clone().expect("a second descriptor"))
            .local_addr()
            .expect("its address");
        client.connect(at).expect("connected");
        let card = match client.local_addr().expect("the client's address") {
            std::net::SocketAddr::V4(card) => card,
            std::net::SocketAddr::V6(_) => unreachable!("bound on 127.0.0.1"),
        };
        let ending = client.try_clone().expect("a handle to end the client by");
        let client = std::thread::spawn(move || {
            let mut frames = Vec::new();
            let mut frame = [0_u8; 1_500];
            loop {
                match client.recv(&mut frame) {
                    // The end: shut for reading, and nothing left queued --
                    // the prober sends no empty datagram.
                    Ok(0) => break frames,
                    Ok(length) => {
                        frames.push(frame[..length].to_vec());
                        let (_, tagged) = sent(&frame[..length]);
                        let server = if tagged {
                            servers.tagged
                        } else {
                            servers.untagged
                        };
                        // A frame of nobody's answer first, which the
                        // prober passes over, as it passes over the wire's
                        // other traffic.
                        let _ = client.send(&[0_u8; 60]);
                        if let Some(server) = server {
                            let _ = client.send(&answer_of(&frame[..length], server));
                        }
                    }
                    // An error the socket was left with, said once: the next
                    // receive waits again.
                    Err(_) => {}
                }
            }
        });
        FarEnd {
            card,
            ending,
            client,
        }
    }

    #[test]
    fn a_round_the_untagged_network_s_server_answered_its_own_in_is_the_last() {
        let socket = OwnedFd::from(loopback());
        let far = far_end(
            &socket,
            Servers {
                untagged: Some(PRIVATE_S),
                tagged: Some(VOICE_S),
            },
        );
        let heard = asked(
            (&socket, &far.card),
            (30, PRIVATE_S, Ipv4Addr::new(192, 168, 10, 200)),
            &SHORT,
        )
        .expect("asked");
        let frames = far.ended();
        drop(socket);
        // One round: the untagged discovery, then the tagged discovery and
        // request, each from the prober's host, in the prober's
        // transactions.
        let sent: Vec<(Kind, u32, bool)> = frames
            .iter()
            .map(|frame| {
                assert_eq!(frame[6..12], Card::Tagged.address());
                let (message, tagged) = sent(frame);
                assert_eq!(message.hardware.0, Card::Tagged.address());
                (message.kind, message.transaction, tagged)
            })
            .collect();
        assert_eq!(
            sent,
            [
                (Kind::Discover, MARK | UNTAGGED, false),
                (Kind::Discover, MARK, true),
                (Kind::Request, MARK, true)
            ]
        );
        assert_eq!(
            heard,
            [
                Heard {
                    untagged: true,
                    kind: Kind::Offer,
                    server: Some(PRIVATE_S),
                    address: Ipv4Addr::new(10, 30, 0, 100),
                },
                Heard {
                    untagged: false,
                    kind: Kind::Offer,
                    server: Some(VOICE_S),
                    address: Ipv4Addr::new(10, 30, 0, 100),
                },
                Heard {
                    untagged: false,
                    kind: Kind::Ack,
                    server: Some(VOICE_S),
                    address: Ipv4Addr::new(10, 30, 0, 100),
                }
            ]
        );
    }

    #[test]
    fn rounds_go_on_while_either_way_goes_unanswered() {
        // Only the VLAN's server answering, or only the network's: every
        // round asked, and each of its answers heard.
        for (servers, server, answers) in [
            (
                Servers {
                    untagged: None,
                    tagged: Some(VOICE_S),
                },
                VOICE_S,
                6,
            ),
            (
                Servers {
                    untagged: Some(PRIVATE_S),
                    tagged: None,
                },
                PRIVATE_S,
                3,
            ),
        ] {
            let socket = OwnedFd::from(loopback());
            let far = far_end(&socket, servers);
            let heard = asked(
                (&socket, &far.card),
                (30, PRIVATE_S, Ipv4Addr::new(192, 168, 10, 200)),
                &SHORT,
            )
            .expect("asked");
            assert_eq!(far.ended().len(), 9);
            drop(socket);
            assert_eq!(heard.len(), answers);
            assert!(heard.iter().all(|heard| heard.server == Some(server)));
        }
        // Nobody answering: every round asked, nothing heard; each round's
        // transactions its own.
        let socket = OwnedFd::from(loopback());
        let far = far_end(
            &socket,
            Servers {
                untagged: None,
                tagged: None,
            },
        );
        let heard = asked(
            (&socket, &far.card),
            (30, PRIVATE_S, Ipv4Addr::new(192, 168, 10, 200)),
            &SHORT,
        )
        .expect("asked");
        let transactions: Vec<u32> = far
            .ended()
            .iter()
            .map(|frame| sent(frame).0.transaction)
            .collect();
        drop(socket);
        assert_eq!(
            transactions,
            [
                MARK | UNTAGGED,
                MARK,
                MARK,
                MARK | UNTAGGED | 1,
                MARK | 1,
                MARK | 1,
                MARK | UNTAGGED | 2,
                MARK | 2,
                MARK | 2
            ]
        );
        assert_eq!(heard, []);
    }

    #[test]
    fn ask_from_vlan_takes_a_vlan_a_server_and_an_address_and_says_why_it_could_not_ask() {
        let arguments = |words: &[&str]| -> Vec<String> {
            words.iter().map(|word| (*word).to_owned()).collect()
        };
        let unopened = || -> Result<(OwnedFd, SocketAddrV4), std::io::Error> {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        };
        for wrong in [
            &[][..],
            &["30", "192.168.10.1"][..],
            &["0", "192.168.10.1", "192.168.10.200"][..],
            &["4095", "192.168.10.1", "192.168.10.200"][..],
            &["voice", "192.168.10.1", "192.168.10.200"][..],
            &["30", "server", "192.168.10.200"][..],
            &["30", "192.168.10.1", "address"][..],
        ] {
            assert_eq!(
                ask_from_vlan::<SocketAddrV4>(&arguments(wrong), || panic!("opened"), &SHORT),
                ExitCode::FAILURE,
                "{wrong:?}"
            );
        }
        assert_eq!(
            ask_from_vlan(
                &arguments(&["30", "192.168.10.1", "192.168.10.200"]),
                unopened,
                &SHORT
            ),
            ExitCode::FAILURE
        );
        // Asked on the loopback: said, and done.
        let socket = OwnedFd::from(loopback());
        let far = far_end(
            &socket,
            Servers {
                untagged: Some(PRIVATE_S),
                tagged: Some(VOICE_S),
            },
        );
        let handed = (socket.try_clone().expect("a second descriptor"), far.card);
        assert_eq!(
            ask_from_vlan(
                &arguments(&["30", "192.168.10.1", "192.168.10.200"]),
                || Ok(handed),
                &SHORT
            ),
            ExitCode::SUCCESS
        );
        assert_eq!(far.ended().len(), 3);
        drop(socket);
    }

    #[test]
    fn the_wire_is_asked_for_by_its_name_and_a_namespace_without_it_is_refused() {
        // No card of the namespace's name where tests run: refused as the
        // kernel says, before a packet socket is asked for -- the prober
        // never waits for a client's message to learn the card from.
        let refused = on_the_wire().expect_err("no card named wire here");
        assert_eq!(
            refused.raw_os_error(),
            Some(atomos_syscall_process::Errno::NODEV.raw_os_error())
        );
        // A card that is there -- the loopback, in every namespace -- is
        // found, and the packet socket opened on it or refused for want of
        // CAP_NET_RAW, as `starvation::packet_socket` is: never another
        // failure.
        let opened = on_card(&InterfaceName::LOOPBACK);
        assert!(
            opened.as_ref().is_ok()
                || opened
                    .as_ref()
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied),
            "{opened:?}"
        );
    }
}

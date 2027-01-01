// SPDX-License-Identifier: Apache-2.0

//! What multicast DNS sent on a link is held to (RFC 6762): the one
//! judgement of a datagram, which the traffic classification of
//! atomos-config asks of what a machine sent (`traffic:encrypted`,
//! STD-SEC-59) and the reflector of atomos-reflect holds what it passes on
//! to (decision 0284), so that a gateway's own reflection is never a
//! finding of its own run.
//!
//! A datagram conforms ([`conforming`]) where
//!
//! - it is an mDNS message as [`crate::message`] reads one -- whole, or as
//!   far as it was kept where it was cut -- a standard query or response
//!   with no response code (sections 18.3 and 18.11);
//! - as a response, it comes from port 5353 (section 6), holds no question
//!   unless it is a legacy answer to another port (sections 6 and 6.7), and
//!   to the group says the identifier nought (section 18.1);
//! - as a query by unicast, it goes to a responder's port 5353 (section
//!   5.5), where one to the group may come from any port (section 5.1);
//! - and every name it asks of or answers for lies within the link's zones
//!   ([`Link::holds`], sections 3 and 4).

use std::net::Ipv4Addr;

use atomos_dns::message::{Flag, Message};
use atomos_dns::name::Name;
use atomos_ip_address::Prefix;

use crate::browse::PORT;
use crate::message::{self, Malformed};

/// The zones multicast DNS speaks of on every link, each its labels from
/// the left: the link's own names, `local.` (RFC 6762 section 3), and the
/// reverse zones of link-local addresses, IPv4's `169.254.0.0/16` and
/// IPv6's `fe80::/10` (section 4).
const ZONES: [&[&str]; 6] = [
    &["local"],
    &["254", "169", "in-addr", "arpa"],
    &["8", "e", "f", "ip6", "arpa"],
    &["9", "e", "f", "ip6", "arpa"],
    &["a", "e", "f", "ip6", "arpa"],
    &["b", "e", "f", "ip6", "arpa"],
];

/// The links multicast DNS is spoken on, as a machine knows them: its own
/// addresses, and the networks it provides, each its own address there
/// with the network's prefix.
#[derive(Debug, Clone, Copy)]
pub struct Link<'a> {
    /// The machine's own addresses.
    pub own: &'a [Ipv4Addr],
    /// The networks it provides.
    pub networks: &'a [(Ipv4Addr, u8)],
}

impl Link<'_> {
    /// Whether `name` lies within the link's zones: below `local.` or one
    /// of the link-local reverse zones (`254.169.in-addr.arpa.`, and
    /// `8.e.f.ip6.arpa.` to `b.e.f.ip6.arpa.`), or the reverse name of an
    /// IPv4 address of the machine's own or on one of its networks -- as a
    /// responder publishes its own address's, and as the reflector passes
    /// on a device's.
    #[must_use]
    pub fn holds(&self, name: &Name) -> bool {
        let labels: Vec<&[u8]> = name.labels().collect();
        ZONES.iter().any(|zone| {
            labels.len() >= zone.len()
                && labels[labels.len() - zone.len()..]
                    .iter()
                    .zip(zone.iter())
                    .all(|(label, of)| label.eq_ignore_ascii_case(of.as_bytes()))
        }) || reversed(&labels).is_some_and(|address| {
            self.own.contains(&address)
                || self
                    .networks
                    .iter()
                    .any(|network| on_network(address, *network))
        })
    }
}

/// Whether `address` lies on `network`, an address of the machine's there
/// with the network's prefix; a prefix past 32 holds nobody.
#[must_use]
pub fn on_network(address: Ipv4Addr, (own, prefix): (Ipv4Addr, u8)) -> bool {
    Prefix::new(own.into(), prefix).is_ok_and(|link| link.contains(address.into()))
}

/// The IPv4 address whose reverse name `labels` are (RFC 1035 section
/// 3.5): its four octets in decimal, as written with no leading zero, the
/// last first, under `in-addr.arpa.`.
fn reversed(labels: &[&[u8]]) -> Option<Ipv4Addr> {
    let &[fourth, third, second, first, in_addr, arpa] = labels else {
        return None;
    };
    if !in_addr.eq_ignore_ascii_case(b"in-addr") || !arpa.eq_ignore_ascii_case(b"arpa") {
        return None;
    }
    let octet = |label: &[u8]| {
        let text = std::str::from_utf8(label).ok()?;
        let octet: u8 = text.parse().ok()?;
        (octet.to_string() == text).then_some(octet)
    };
    Some(Ipv4Addr::new(
        octet(first)?,
        octet(second)?,
        octet(third)?,
        octet(fourth)?,
    ))
}

/// How a datagram of multicast DNS goes, and between which ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// To its group's port 5353, over IPv4 or IPv6, from the port `from`.
    Group {
        /// The port it was sent from.
        from: u16,
    },
    /// From the port `from` to the port `to` of one peer on the link: a
    /// response to who asked for one by unicast (section 5.4) or from
    /// another port (section 6.7), or a query to a responder (section 5.5).
    Unicast {
        /// The port it was sent from.
        from: u16,
        /// The peer's port it was sent to.
        to: u16,
    },
}

/// A datagram of multicast DNS as it was sent.
#[derive(Debug, Clone, Copy)]
pub struct Datagram<'a> {
    /// Its bytes: all of them, or the first, where it was cut.
    pub bytes: &'a [u8],
    /// Whether `bytes` are all of it.
    pub whole: bool,
    /// How it goes.
    pub way: Way,
}

atomos_error::error! {
    /// Why a datagram is no multicast DNS as RFC 6762 has it sent.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Nonconforming {
        /// No mDNS message, or one every receiver ignores.
        #[error(transparent)]
        Malformed(#[from] Malformed),
        /// A response, not a legacy one, that holds questions, which no
        /// response but a legacy one holds (section 6).
        #[error(
            "a response that holds questions, which only a legacy answer holds (RFC 6762, section 6)"
        )]
        ResponseWithQuestions,
        /// A response to the group that says an identifier, which a response
        /// to the group says as nought (section 18.1).
        #[error(
            "a response to the group of the identifier {0}, which is nought on every response to \
             it (RFC 6762, section 18.1)"
        )]
        ResponseIdentified(u16),
        /// A response from another port than 5353, which every receiver
        /// ignores (section 6).
        #[error("a response from port {0}, which every receiver ignores (RFC 6762, section 6)")]
        ResponseFromAnotherPort(u16),
        /// A query by unicast to another port than a responder's (section
        /// 5.5).
        #[error("a query to port {0}, which is no responder's (RFC 6762, section 5.5)")]
        QueryToAnotherPort(u16),
        /// A name asked of or answered for beyond the link's zones (sections 3
        /// and 4).
        #[error("the name {0}, beyond the link's zones (RFC 6762, sections 3 and 4)")]
        NameBeyondTheLink(Name),
    }
}

/// The message `datagram` is, where it conforms to RFC 6762 as sent on
/// `link` (the module's rules).
///
/// # Errors
///
/// [`Nonconforming`]: the first rule it breaks.
pub fn conforming(datagram: &Datagram<'_>, link: &Link<'_>) -> Result<Message, Nonconforming> {
    let message = if datagram.whole {
        message::read(datagram.bytes)
    } else {
        message::read_cut(datagram.bytes)
    }?;
    let (from, to) = match datagram.way {
        Way::Group { from } => (from, PORT),
        Way::Unicast { from, to } => (from, to),
    };
    let response = message.flags.has(Flag::Response);
    if response {
        if from != PORT {
            return Err(Nonconforming::ResponseFromAnotherPort(from));
        }
        // A legacy answer, which repeats its question (section 6.7), goes
        // to another port than 5353; every other response holds none
        // (section 6).
        if to == PORT && !message.questions.is_empty() {
            return Err(Nonconforming::ResponseWithQuestions);
        }
        if matches!(datagram.way, Way::Group { .. }) && message.id != 0 {
            return Err(Nonconforming::ResponseIdentified(message.id));
        }
    } else if to != PORT {
        // A query to the group goes to 5353 by its way; one by unicast
        // goes to a responder's port (section 5.5).
        return Err(Nonconforming::QueryToAnotherPort(to));
    }
    let beyond = message
        .questions
        .iter()
        .map(|question| &question.name)
        .chain(
            message
                .answers
                .iter()
                .chain(&message.authorities)
                .chain(&message.additionals)
                .map(|record| &record.name),
        )
        .find(|name| !link.holds(name))
        .cloned();
    match beyond {
        Some(name) => Err(Nonconforming::NameBeyondTheLink(name)),
        None => Ok(message),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_dns::message::{CLASS_IN, Data, Flag, Flags, Message, Question, Record, TYPE_PTR};
    use atomos_dns::name::Name;

    use super::{Datagram, Link, Nonconforming, Way, conforming};
    use crate::message::Malformed;

    /// The machine's own address, beyond every network it provides: an
    /// uplink's.
    const UPLINK: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);

    /// The network the machine provides: 192.168.1.0/24.
    const OFFICE: (Ipv4Addr, u8) = (Ipv4Addr::new(192, 168, 1, 1), 24);

    /// The link of the tests: the machine's uplink address, and the
    /// network 192.168.1.0/24 it provides.
    fn link() -> Link<'static> {
        Link {
            own: &[UPLINK],
            networks: &[OFFICE],
        }
    }

    /// `text` as a name, which it is.
    fn name(text: &str) -> Name {
        text.parse().expect("a name")
    }

    /// A question for `text`'s PTR records.
    fn question(text: &str) -> Question {
        Question {
            name: name(text),
            kind: TYPE_PTR,
            class: CLASS_IN,
        }
    }

    /// An A record of `text`.
    fn record(text: &str) -> Record {
        Record {
            name: name(text),
            class: CLASS_IN,
            ttl: 120,
            data: Data::Address4(Ipv4Addr::new(192, 168, 1, 20)),
        }
    }

    /// A response of `id` answering with `answers`, holding `questions`.
    fn response(id: u16, questions: &[&str], answers: &[&str]) -> Vec<u8> {
        Message {
            id,
            flags: Flags::default()
                .with(Flag::Response, true)
                .with(Flag::Authoritative, true),
            questions: questions.iter().map(|text| question(text)).collect(),
            answers: answers.iter().map(|text| record(text)).collect(),
            ..Message::default()
        }
        .bytes()
        .expect("written")
    }

    /// A query of `id` asking `questions`.
    fn query(id: u16, questions: &[&str]) -> Vec<u8> {
        Message {
            id,
            questions: questions.iter().map(|text| question(text)).collect(),
            ..Message::default()
        }
        .bytes()
        .expect("written")
    }

    /// What `bytes`, kept whole, going `way`, come to.
    fn judged(bytes: &[u8], way: Way) -> Result<Message, Nonconforming> {
        conforming(
            &Datagram {
                bytes,
                whole: true,
                way,
            },
            &link(),
        )
    }

    /// Verifies: STD-SEC-59. Technique: decision-table. Oracle: specification.
    ///
    /// RFC 6762's rules for what is sent, by port and way (sections 5.1,
    /// 5.4, 5.5, 6, 6.7, 18.1): every rule of way x query or response x
    /// ports, against the sections' words.
    #[test]
    fn a_datagram_conforms_by_its_way_and_its_ports_as_rfc_6762_has_them() {
        let announced = response(0, &[], &["printer.local"]);
        let asked = query(7, &["_ipp._tcp.local"]);
        // Section 5.1: a one-shot query to the group from any port.
        assert!(judged(&asked, Way::Group { from: 49_152 }).is_ok());
        // Section 6: a response from 5353.
        assert!(judged(&announced, Way::Group { from: 5353 }).is_ok());
        assert_eq!(
            judged(&announced, Way::Group { from: 49_152 }),
            Err(Nonconforming::ResponseFromAnotherPort(49_152))
        );
        assert_eq!(
            judged(
                &announced,
                Way::Unicast {
                    from: 49_152,
                    to: 40_000
                }
            ),
            Err(Nonconforming::ResponseFromAnotherPort(49_152)),
            "by unicast as to the group"
        );
        // Section 18.1: a response to the group says the identifier nought.
        assert_eq!(
            judged(
                &response(7, &[], &["printer.local"]),
                Way::Group { from: 5353 }
            ),
            Err(Nonconforming::ResponseIdentified(7))
        );
        // Sections 5.4 and 6.7: a unicast response to a QU asker's 5353, and
        // a legacy answer, its identifier and question repeated, to the
        // asker's own port.
        assert!(
            judged(
                &announced,
                Way::Unicast {
                    from: 5353,
                    to: 5353
                }
            )
            .is_ok()
        );
        let legacy = response(7, &["printer.local"], &["printer.local"]);
        assert!(
            judged(
                &legacy,
                Way::Unicast {
                    from: 5353,
                    to: 40_000
                }
            )
            .is_ok()
        );
        // Section 6: no response but a legacy one holds a question.
        assert_eq!(
            judged(
                &legacy,
                Way::Unicast {
                    from: 5353,
                    to: 5353
                }
            ),
            Err(Nonconforming::ResponseWithQuestions)
        );
        assert_eq!(
            judged(&legacy, Way::Group { from: 5353 }),
            Err(Nonconforming::ResponseWithQuestions)
        );
        // Section 5.5: a query by unicast goes to a responder's port.
        assert!(
            judged(
                &asked,
                Way::Unicast {
                    from: 5353,
                    to: 5353
                }
            )
            .is_ok()
        );
        assert!(
            judged(
                &asked,
                Way::Unicast {
                    from: 40_000,
                    to: 5353
                }
            )
            .is_ok()
        );
        assert_eq!(
            judged(
                &asked,
                Way::Unicast {
                    from: 5353,
                    to: 40_000
                }
            ),
            Err(Nonconforming::QueryToAnotherPort(40_000))
        );
    }

    /// Verifies: STD-SEC-59. Technique: partition. Oracle: specification.
    ///
    /// A datagram that is no mDNS message, or one every receiver ignores,
    /// conforms to nothing; a cut one is read as far as it was kept
    /// (sections 18.3, 18.11).
    #[test]
    fn what_is_no_mdns_message_conforms_to_nothing() {
        assert_eq!(
            judged(b"plaintext", Way::Group { from: 5353 }),
            Err(Nonconforming::Malformed(Malformed::Wire(
                atomos_dns::Error::new(0, atomos_dns::Fault::HeaderCutShort)
            )))
        );
        let mut update = query(0, &["printer.local"]);
        update[2] = 0x28;
        assert_eq!(
            judged(&update, Way::Group { from: 5353 }),
            Err(Nonconforming::Malformed(Malformed::Operation(5)))
        );
        let asked = query(0, &["_ipp._tcp.local", "_ipp._tcp.local"]);
        let cut = |bytes: &[u8]| {
            conforming(
                &Datagram {
                    bytes,
                    whole: false,
                    way: Way::Group { from: 5353 },
                },
                &link(),
            )
        };
        assert!(
            cut(&asked[..36]).is_ok_and(|message| message.questions.len() == 1),
            "a cut datagram, read as far as it was kept"
        );
        assert!(
            matches!(
                cut(&asked),
                Err(Nonconforming::Malformed(Malformed::Wire(_)))
            ),
            "a message that ends within what was kept, while more followed"
        );
        assert_eq!(
            Nonconforming::Malformed(Malformed::ResponseCode(3)).to_string(),
            "the response code 3, which every receiver ignores (RFC 6762, section 18.11)",
            "said as its cause says it"
        );
    }

    /// Verifies: STD-SEC-59. Technique: partition, boundary. Oracle: specification.
    ///
    /// Every name a datagram asks of or answers for lies in the link's
    /// zones (RFC 6762 sections 3 and 4, RFC 1035 section 3.5): `local.`,
    /// the link-local reverse zones, the reverse name of an address of the
    /// machine's own or on a network it provides -- each zone, the label
    /// beside it, a reverse name in a non-canonical spelling, the
    /// network's edges, each of a message's sections.
    #[test]
    fn every_name_lies_within_the_link_s_zones() {
        let link = link();
        for within in [
            "local",
            "Printer.LOCAL",
            "7.1.254.169.in-addr.arpa",
            "0.8.e.f.ip6.arpa",
            "1.9.e.f.ip6.arpa",
            "2.a.e.f.ip6.arpa",
            "3.b.E.F.ip6.ARPA",
            "7.113.0.203.in-addr.arpa",
            "0.1.168.192.in-addr.arpa",
            "255.1.168.192.in-addr.arpa",
        ] {
            assert!(link.holds(&name(within)), "{within}");
        }
        for beyond in [
            "printer.example.com",
            "local.example.com",
            "254.169.in-addr.arpa.example",
            "1.c.e.f.ip6.arpa",
            "8.113.0.203.in-addr.arpa",
            "20.2.168.192.in-addr.arpa",
            "020.1.168.192.in-addr.arpa",
            "256.1.168.192.in-addr.arpa",
            "x.1.168.192.in-addr.arpa",
            "1.168.192.in-addr.arpa",
            "20.1.168.192.in-addr.example",
            "20.1.168.192.ip6.arpa",
        ] {
            assert!(!link.holds(&name(beyond)), "{beyond}");
        }
        assert!(
            !Link {
                own: &[],
                networks: &[(Ipv4Addr::new(192, 168, 1, 1), 33)],
            }
            .holds(&name("1.1.168.192.in-addr.arpa")),
            "a prefix past 32 holds nobody"
        );
        assert!(
            Link {
                own: &[],
                networks: &[(Ipv4Addr::new(192, 168, 1, 1), 0)],
            }
            .holds(&name("1.0.0.10.in-addr.arpa")),
            "a prefix of nought holds every address"
        );
        let asked = query(0, &["_ipp._tcp.local", "printer.example.com"]);
        assert_eq!(
            judged(&asked, Way::Group { from: 5353 }),
            Err(Nonconforming::NameBeyondTheLink(name(
                "printer.example.com"
            ))),
            "a question's name"
        );
        let answered = response(0, &[], &["printer.local", "8.113.0.203.in-addr.arpa"]);
        assert_eq!(
            judged(&answered, Way::Group { from: 5353 }).map_err(|error| error.to_string()),
            Err(
                "the name 8.113.0.203.in-addr.arpa, beyond the link's zones (RFC 6762, sections \
                 3 and 4)"
                    .to_owned()
            ),
            "a record's name"
        );
        let mut authority = Message {
            authorities: vec![record("printer.example.com")],
            ..Message::default()
        };
        authority.questions.push(question("printer.local"));
        let probe = authority.bytes().expect("written");
        assert_eq!(
            judged(&probe, Way::Group { from: 5353 }),
            Err(Nonconforming::NameBeyondTheLink(name(
                "printer.example.com"
            ))),
            "an authority record's name"
        );
        let additional = Message {
            flags: Flags::default().with(Flag::Response, true),
            additionals: vec![Record {
                data: Data::Address4(Ipv4Addr::LOCALHOST),
                ..record("printer.example.com")
            }],
            ..Message::default()
        }
        .bytes()
        .expect("written");
        assert_eq!(
            judged(&additional, Way::Group { from: 5353 }),
            Err(Nonconforming::NameBeyondTheLink(name(
                "printer.example.com"
            ))),
            "an additional record's name"
        );
    }
}

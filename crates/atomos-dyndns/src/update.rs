// SPDX-License-Identifier: Apache-2.0

//! RFC 2136: the domain's address replaced in its zone, by a DNS UPDATE to the
//! zone's primary server, signed with the key it shares (TSIG).
//!
//! Over TLS (DNS over TLS, RFC 7858; its port, 853, where the block names
//! none), the server's certificate checked against the machine's trust store
//! for the name or the address the block gives it -- RFC 8310's strict
//! profile, an address among the certificate's address names: nothing
//! leaves the machine in the clear (STD-SEC-59), and TSIG still signs the
//! update and is checked on the answer, TLS or not. A stream, too, because an
//! update is a few hundred bytes and a stream is what every server answers
//! updates on without truncating, so there is no second attempt to make. The
//! zone is found as `nsupdate` finds it when it is not told: by asking the
//! server, over the same TLS, for the domain's SOA and taking the zone the
//! answer names -- the question signed with the update's key and the
//! answer believed only where the key signed it (RFC 8945 signs any
//! message), so that nobody between can name the zone an update goes to.
//! Each message goes after its length, by `atomos_dns::tcp`.

use std::net::{Ipv4Addr, TcpStream};
use std::str::FromStr;
use std::time::Duration;

use atomos_cryptography::tls::{self, Client, Uninterrupted};
use atomos_dns::message::{
    CLASS_ANY, CLASS_IN, Data, Flags, Message, OPCODE_UPDATE, Question, RCODE_FORMERR,
    RCODE_NOERROR, RCODE_NOTAUTH, RCODE_NOTIMP, RCODE_NOTZONE, RCODE_REFUSED, RCODE_SERVFAIL,
    Record, TYPE_A, TYPE_SOA,
};
use atomos_dns::name::Name;
use atomos_dns_exchange::{Answer, Unanswered};

use crate::tsig::{self, Key, Unbelieved, Unsigned};

/// How long the record may be kept by whoever asks: a minute, so that a
/// changed address reaches them within one.
pub const TTL: u32 = 60;

/// How long a server is waited for.
const PATIENCE: Duration = Duration::from_secs(10);

/// What a primary that takes no DNS over TLS needs, as the program says it.
const NEEDED: &str = "the zone's primary takes updates over DNS over TLS (RFC 7858), with a \
                      certificate for the name or the address it is asked by -- BIND's `tls` and \
                      `listen-on port 853 tls`";

atomos_error::error! {
    /// What went wrong.
    #[derive(Debug)]
    pub enum Error {
        /// The server could not be reached, or stopped answering.
        #[error("{server}")]
        Unreachable {
            /// Where.
            server: String,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// Nothing listens on the server's port: no DNS over TLS there.
        #[error("{server} refused the connection: {NEEDED}")]
        Closed {
            /// Where.
            server: String,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// No TLS came about with the server: it speaks none on the port, or
        /// its certificate does not prove the name or address it is asked by to
        /// the machine's trust store. A connection that fails inside the
        /// handshake -- a bound passed, a reset -- is [`Error::Unreachable`],
        /// never this: nothing is wrong with the server's TLS for all it says.
        #[error("{server} held no TLS that proves it: {NEEDED}")]
        Untrusted {
            /// Where.
            server: String,
            /// Why the handshake failed.
            #[source]
            source: tls::Error,
        },
        /// What came back is not a DNS message, or a name given is none a
        /// message carries.
        #[error("a DNS message or name that is not one")]
        Malformed(#[from] atomos_dns::Error),
        /// The root where a domain or a zone is named: no record is kept there.
        #[error("the root where a domain or zone is named")]
        Root,
        /// What came back answers another question.
        #[error("an answer to another question")]
        Stranger,
        /// The update could not be signed.
        #[error("the update could not be signed")]
        Unsigned(#[from] Unsigned),
        /// An answer nobody can say the server signed.
        #[error(transparent)]
        Unbelieved(#[from] Unbelieved),
        /// The server says no: nothing mends that but somebody changing the key,
        /// the zone or the server.
        #[error("the server refused: {0}")]
        Refused(&'static str),
        /// The server says the domain is not in the zone the update named
        /// (NOTZONE): a zone learned before and changed since, or a domain
        /// that is in none of the server's.
        #[error("the server refused: {NOT_ZONE}")]
        NotZone,
        /// An error code this client has no answer for: one RFC 2136 section
        /// 2.2 gives a prerequisite, which this client never sends (NXDOMAIN,
        /// YXDOMAIN, YXRRSET, NXRRSET), or one it does not give an update at
        /// all. What it means for the update is not known here, so it is no
        /// reason to stop.
        #[error("the server answered with an error this client does not know (RCODE {0})")]
        Unknown(u8),
        /// The server failed in itself (SERVFAIL), which it may not the next
        /// time.
        #[error("the server failed to make the update (SERVFAIL)")]
        Failed,
        /// The server names no zone for the domain.
        #[error("the server names no zone that {0} is in")]
        NoZone(String),
    }
}

/// What the server's NOTZONE says.
pub const NOT_ZONE: &str = "NOTZONE: the domain is not in the zone";

/// Where updates go: the zone's primary server, and its port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// Its name or its IPv4 address, which its certificate proves.
    pub host: String,
    /// DNS over TLS's, [`atomos_dns::TLS_PORT`] (RFC 7858 section 3.1),
    /// unless the block says otherwise.
    pub port: u16,
}

atomos_error::error! {
    /// A server written with what is no port after its colon.
    #[error("a server is a name or an address, and a port from 1 to 65535 after a colon")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Portless;
}

impl FromStr for Server {
    type Err = Portless;

    /// As the block writes it: `ns1.example.net`, `192.0.2.53:8853`.
    fn from_str(written: &str) -> Result<Self, Portless> {
        match written.rsplit_once(':') {
            Some((host, port)) => Ok(Self {
                host: host.to_owned(),
                port: port.parse().ok().filter(|port| *port > 0).ok_or(Portless)?,
            }),
            None => Ok(Self {
                host: written.to_owned(),
                port: atomos_dns::TLS_PORT,
            }),
        }
    }
}

impl Server {
    /// One message there, over TLS by `client` for the name or the address
    /// the server is asked by, and its answer: one exchange over the stream
    /// (`atomos-dns-exchange`), the answer held to the message's id and its
    /// zone, which stands where a question does (RFC 2136 section 2.3).
    fn exchange(&self, client: &Client, message: &[u8]) -> Result<Answer, Error> {
        let server = format!("{}:{}", self.host, self.port);
        let unreachable = |source| Error::Unreachable {
            server: server.clone(),
            source,
        };
        // The machine's resolver, asked within the update's patience and
        // again where it says its failure is temporary (atomos-https).
        let address = atomos_https::socket_addresses(&self.host, self.port, Some(PATIENCE))
            .map_err(unreachable)?
            .into_iter()
            .find(std::net::SocketAddr::is_ipv4)
            .ok_or_else(|| unreachable(std::io::Error::other("it has no IPv4 address")))?;
        let connected = TcpStream::connect_timeout(&address, PATIENCE).map_err(|source| {
            if source.kind() == std::io::ErrorKind::ConnectionRefused {
                Error::Closed {
                    server: server.clone(),
                    source,
                }
            } else {
                unreachable(source)
            }
        })?;
        let mut stream = client
            .connect(&self.host, Uninterrupted::new(connected, PATIENCE))
            .map_err(|refused| match refused {
                tls::Error::Transport { host, source } => Error::Unreachable {
                    server: server.clone(),
                    source: std::io::Error::new(
                        source.kind(),
                        tls::Error::Transport { host, source },
                    ),
                },
                source => Error::Untrusted {
                    server: server.clone(),
                    source,
                },
            })?;
        // A message this crate makes is never longer than its length can
        // say: `Message::bytes` and TSIG's signing refuse one first.
        let answer =
            atomos_dns_exchange::ask_on(&mut stream, message).map_err(|refused| match refused {
                Unanswered::Unreached(source) => unreachable(source),
                Unanswered::Query(error) | Unanswered::Unreadable(error) => Error::Malformed(error),
                Unanswered::Unasked => Error::Stranger,
            })?;
        stream.close();
        Ok(answer)
    }
}

/// `text` as a name, in lower case, and never the root: the form TSIG digests names in (RFC
/// 8945 section 4.3.3) and a server compares them without regard to case
/// anyway.
fn named(text: &str) -> Result<Name, Error> {
    let name = text.parse::<Name>()?;
    if name.is_root() {
        return Err(Error::Root);
    }
    Ok(name.lowercased())
}

/// The zone `domain` is in, as `server` says over TLS by `client` in an
/// answer signed with `key` at `now` to the question signed with it: the
/// owner of the SOA it answers with -- in the answer where the domain is the
/// zone's apex, in the authority section where it is a name within it.
///
/// # Errors
///
/// [`Error`] where the server cannot be asked, its answer is unsigned or
/// forged, or it names no zone.
pub fn zone_of(
    server: &Server,
    client: &Client,
    key: &Key,
    domain: &str,
    (id, now): (u16, u64),
) -> Result<String, Error> {
    let query = Message {
        id,
        questions: vec![Question {
            name: named(domain)?,
            kind: TYPE_SOA,
            class: CLASS_IN,
        }],
        ..Message::default()
    }
    .bytes()?;
    let (signed, mac) = tsig::sign(&query, key, now)?;
    let answer = server.exchange(client, &signed)?;
    // Believed first, as an update's answer is: an unsigned SOA could name
    // any zone.
    tsig::verify(&answer.bytes, key, &mac, now)?;
    zone_in(&answer.message, domain)
}

/// The zone a server's answer to the question for `domain`'s SOA names: one
/// the domain is in, or none -- an SOA of some other zone is not the domain's
/// whatever else the server says.
///
/// # Errors
///
/// [`Error`] where the domain is no name, or the answer names no zone the
/// domain is in.
pub fn zone_in(answer: &Message, domain: &str) -> Result<String, Error> {
    let domain = named(domain)?;
    answer
        .answers
        .iter()
        .chain(&answer.authorities)
        .filter(|record| matches!(record.data, Data::StartOfAuthority { .. }))
        .map(|record| &record.name)
        .find(|zone| !zone.is_root() && domain.is_within(zone))
        .map(|zone| zone.lowercased().to_string())
        .ok_or_else(|| Error::NoZone(domain.to_string()))
}

/// The update that makes `address` the domain's one address in `zone`:
/// the domain's A records deleted, and the one added (RFC 2136 §2.5.2,
/// §2.5.1), unsigned.
///
/// # Errors
///
/// [`Error::Malformed`] for a name a message cannot carry.
pub fn message(id: u16, zone: &str, domain: &str, address: Ipv4Addr) -> Result<Vec<u8>, Error> {
    let owner = named(domain)?;
    Ok(Message {
        id,
        flags: Flags::default().with_opcode(OPCODE_UPDATE),
        questions: vec![Question {
            name: named(zone)?,
            kind: TYPE_SOA,
            class: CLASS_IN,
        }],
        authorities: vec![
            // Every A record of the name, gone.
            Record {
                name: owner.clone(),
                class: CLASS_ANY,
                ttl: 0,
                data: Data::Other {
                    kind: TYPE_A,
                    data: Vec::new(),
                },
            },
            // And the one there is.
            Record {
                name: owner,
                class: CLASS_IN,
                ttl: TTL,
                data: Data::Address4(address),
            },
        ],
        ..Message::default()
    }
    .bytes()?)
}

/// Make `address` the domain's address in `zone` at `server`, over TLS by
/// `client`, signed with `key` at `now`.
///
/// # Errors
///
/// [`Error`]: the server unreachable, refusing the connection or holding no
/// TLS that proves it, its answer unsigned or forged, or the update refused.
pub fn send(
    server: &Server,
    client: &Client,
    key: &Key,
    (zone, domain): (&str, &str),
    address: Ipv4Addr,
    (id, now): (u16, u64),
) -> Result<(), Error> {
    let (signed, mac) = tsig::sign(&message(id, zone, domain, address)?, key, now)?;
    let answer = server.exchange(client, &signed)?;
    // Believed first: an unsigned "refused" is as much anybody's as an
    // unsigned "done".
    tsig::verify(&answer.bytes, key, &mac, now)?;
    match answer.message.flags.rcode() {
        RCODE_NOERROR => Ok(()),
        RCODE_REFUSED => Err(Error::Refused("REFUSED: the key may not update this name")),
        RCODE_NOTAUTH => Err(Error::Refused(
            "NOTAUTH: the server is not the zone's primary",
        )),
        RCODE_FORMERR => Err(Error::Refused(
            "FORMERR: the server could not read the update",
        )),
        RCODE_NOTIMP => Err(Error::Refused("NOTIMP: the server takes no updates")),
        RCODE_NOTZONE => Err(Error::NotZone),
        RCODE_SERVFAIL => Err(Error::Failed),
        unknown => Err(Error::Unknown(unknown)),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_dns::message::{
        CLASS_IN, Data, Flag, Message, Question, RCODE_NXDOMAIN, Record, TYPE_SOA,
    };
    use atomos_dns::name::Name;

    use super::{Error, Portless, Server, message, zone_in};

    /// The answer to the SOA question for `asked`, with the SOA of the zone
    /// `zone` in its authority section, as a server answers for a name that
    /// has no SOA of its own: NXDOMAIN, with authority.
    fn soa(asked: &str, zone: &str) -> Message {
        let query = Message {
            id: 7,
            questions: vec![Question {
                name: asked.parse().expect("a name"),
                kind: TYPE_SOA,
                class: CLASS_IN,
            }],
            ..Message::default()
        };
        let mut answer = Message::reply_to(&query);
        answer.flags = answer
            .flags
            .with(Flag::Authoritative, true)
            .with_rcode(RCODE_NXDOMAIN);
        // The primary's name and the mailbox, the root's for brevity.
        answer.authorities.push(Record {
            name: zone.parse().expect("a zone"),
            class: CLASS_IN,
            ttl: 3600,
            data: Data::StartOfAuthority {
                primary: Name::root(),
                mailbox: Name::root(),
                serial: 0,
                refresh: 0,
                retry: 0,
                expire: 0,
                minimum: 0,
            },
        });
        answer
    }

    #[test]
    fn the_zone_is_one_the_domain_is_in() {
        let zone = |asked, zone| zone_in(&soa(asked, zone), "Office.Example.com.").ok();
        assert_eq!(
            zone("office.example.com", "example.com"),
            Some("example.com".to_owned())
        );
        // A zone further up is still one the domain is in.
        assert_eq!(zone("office.example.com", "com"), Some("com".to_owned()));
        // Another zone's, and one whose name only ends the same.
        assert_eq!(zone("office.example.com", "example.net"), None);
        assert_eq!(zone("office.example.com", "ample.com"), None);
        // And the root's, which nobody updates a name through.
        assert!(matches!(
            zone_in(&soa("office.example.com", "."), "office.example.com"),
            Err(Error::NoZone(_))
        ));
    }

    #[test]
    fn an_update_replaces_the_domain_s_a_records_in_its_zone() {
        let written = message(
            0x1234,
            "example.com",
            "office.example.com",
            Ipv4Addr::new(203, 0, 113, 7),
        )
        .expect("a message");
        let mut expected = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 2, 0, 0];
        expected.extend_from_slice(b"\x07example\x03com\x00\x00\x06\x00\x01");
        // The names compressed as RFC 1035 section 4.1.4 writes them: the
        // owner's `example.com` points back at the zone's (offset 12), the
        // second owner at the first (offset 29).
        expected.extend_from_slice(b"\x06office\xc0\x0c");
        expected.extend_from_slice(&[0, 1, 0, 0xFF, 0, 0, 0, 0, 0, 0]);
        expected.extend_from_slice(b"\xc0\x1d");
        expected.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 7]);
        assert_eq!(written, expected);
    }

    #[test]
    fn the_root_names_no_domain_and_no_zone() {
        let address = Ipv4Addr::new(203, 0, 113, 7);
        for (zone, domain) in [("example.com", ""), (".", "office.example.com")] {
            assert!(
                matches!(message(1, zone, domain, address), Err(Error::Root)),
                "{zone:?} {domain:?}"
            );
        }
        assert!(matches!(
            zone_in(&soa("example.com", "example.com"), "."),
            Err(Error::Root)
        ));
        assert!(matches!(
            message(1, "example..com", "office.example.com", address),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn a_server_is_a_host_and_a_port_where_not_dns_over_tls_s() {
        assert_eq!(
            "ns1.example.net".parse::<Server>(),
            Ok(Server {
                host: "ns1.example.net".to_owned(),
                port: 853,
            }),
            "DNS over TLS's port, RFC 7858 section 3.1"
        );
        assert_eq!(
            "ns1.example.net:8853".parse::<Server>().map(|s| s.port),
            Ok(8853)
        );
        assert_eq!("ns1:0".parse::<Server>(), Err(Portless));
        assert_eq!(
            Portless.to_string(),
            "a server is a name or an address, and a port from 1 to 65535 after a colon"
        );
    }
}

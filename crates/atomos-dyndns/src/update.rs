// SPDX-License-Identifier: Apache-2.0

//! RFC 2136: the domain's address replaced in its zone, by a DNS UPDATE to the
//! zone's primary server, signed with the key it shares (TSIG).
//!
//! Over TCP: an update is a few hundred bytes, and TCP is what every server
//! answers updates on without truncating, so there is no second attempt to
//! make. The zone is found as `nsupdate` finds it when it is not told: by
//! asking the server for the domain's SOA and taking the zone the answer
//! names.

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpStream, ToSocketAddrs as _};
use std::str::FromStr;
use std::time::Duration;

use crate::tsig::{self, Key, Unbelieved};
use crate::wire::{self, CLASS_ANY, CLASS_IN, Malformed, TYPE_A, TYPE_SOA};

/// How long the record may be kept by whoever asks: a minute, so that a
/// changed address reaches them within one.
pub const TTL: u32 = 60;

/// How long a server is waited for.
const PATIENCE: Duration = Duration::from_secs(10);

/// The opcode of an update (RFC 2136 §1.3), where the header keeps it.
const UPDATE: u16 = 5 << 11;

/// What went wrong.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The server could not be reached, or stopped answering.
    #[error("{server}")]
    Unreachable {
        /// Where.
        server: String,
        /// What the system said.
        source: std::io::Error,
    },
    /// What came back is not an answer.
    #[error(transparent)]
    Malformed(#[from] Malformed),
    /// An answer nobody can say the server signed.
    #[error(transparent)]
    Unbelieved(#[from] Unbelieved),
    /// The server says no: nothing mends that but somebody changing the key,
    /// the zone or the server.
    #[error("the server refused: {0}")]
    Refused(&'static str),
    /// The server failed in itself (SERVFAIL), which it may not the next
    /// time.
    #[error("the server failed to make the update (SERVFAIL)")]
    Failed,
    /// The server names no zone for the domain.
    #[error("the server names no zone that {0} is in")]
    NoZone(String),
}

/// Where updates go: the zone's primary server, and its port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// A name or an address.
    pub host: String,
    /// 53 unless the block says otherwise.
    pub port: u16,
}

/// A server written with what is no port after its colon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a server is a name or an address, and a port from 1 to 65535 after a colon")]
pub struct Portless;

impl FromStr for Server {
    type Err = Portless;

    /// As the block writes it: `ns1.example.net`, `192.0.2.53:5353`.
    fn from_str(written: &str) -> Result<Self, Portless> {
        match written.rsplit_once(':') {
            Some((host, port)) => Ok(Self {
                host: host.to_owned(),
                port: port.parse().ok().filter(|port| *port > 0).ok_or(Portless)?,
            }),
            None => Ok(Self {
                host: written.to_owned(),
                port: 53,
            }),
        }
    }
}

impl Server {
    /// One message there, and its answer.
    fn exchange(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let unreachable = |source| Error::Unreachable {
            server: format!("{}:{}", self.host, self.port),
            source,
        };
        let address = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(unreachable)?
            .find(std::net::SocketAddr::is_ipv4)
            .ok_or_else(|| unreachable(std::io::Error::other("it has no IPv4 address")))?;
        let mut stream = TcpStream::connect_timeout(&address, PATIENCE).map_err(unreachable)?;
        stream
            .set_read_timeout(Some(PATIENCE))
            .and_then(|()| stream.set_write_timeout(Some(PATIENCE)))
            .map_err(unreachable)?;
        let length = u16::try_from(message.len())
            .map_err(|_| Malformed("a message longer than TCP's length prefix"))?;
        stream
            .write_all(&[&length.to_be_bytes(), message].concat())
            .map_err(unreachable)?;
        let mut prefix = [0u8; 2];
        stream.read_exact(&mut prefix).map_err(unreachable)?;
        let mut answer = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
        stream.read_exact(&mut answer).map_err(unreachable)?;
        if answer.get(0..2) != message.get(0..2) {
            return Err(Malformed("an answer to another question").into());
        }
        Ok(answer)
    }
}

/// The zone `domain` is in, as `server` says: the owner of the SOA it answers
/// with -- in the answer where the domain is the zone's apex, in the
/// authority section where it is a name within it.
///
/// # Errors
///
/// [`Error`] where the server cannot be asked or names no zone.
pub fn zone_of(server: &Server, domain: &str, id: u16) -> Result<String, Error> {
    let mut query = header(id, 0, [1, 0, 0, 0]);
    query.extend_from_slice(&wire::name(domain)?);
    query.extend_from_slice(&TYPE_SOA.to_be_bytes());
    query.extend_from_slice(&CLASS_IN.to_be_bytes());
    zone_in(&server.exchange(&query)?, domain)
}

/// The zone a server's answer to the question for `domain`'s SOA names: one
/// the domain is in, or none -- an SOA of some other zone is not the domain's
/// whatever else the server says.
///
/// # Errors
///
/// [`Error`] where the answer is not one, or names no zone the domain is in.
pub fn zone_in(answer: &[u8], domain: &str) -> Result<String, Error> {
    let [answers, authority, _] = wire::records(answer)?;
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    answers
        .iter()
        .chain(&authority)
        .filter(|record| record.kind == TYPE_SOA)
        .map(|record| record.name.clone())
        .find(|zone| {
            !zone.is_empty()
                && (domain == *zone
                    || domain
                        .strip_suffix(zone.as_str())
                        .is_some_and(|within| within.ends_with('.')))
        })
        .ok_or(Error::NoZone(domain))
}

/// The update that makes `address` the domain's one address in `zone`:
/// the domain's A records deleted, and the one added (RFC 2136 §2.5.2,
/// §2.5.1), unsigned.
///
/// # Errors
///
/// [`Malformed`] for a name a message cannot carry.
pub fn message(id: u16, zone: &str, domain: &str, address: Ipv4Addr) -> Result<Vec<u8>, Malformed> {
    let mut out = header(id, UPDATE, [1, 0, 2, 0]);
    out.extend_from_slice(&wire::name(zone)?);
    out.extend_from_slice(&TYPE_SOA.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    let owner = wire::name(domain)?;
    // Every A record of the name, gone.
    out.extend_from_slice(&owner);
    out.extend_from_slice(&TYPE_A.to_be_bytes());
    out.extend_from_slice(&CLASS_ANY.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    // And the one there is.
    out.extend_from_slice(&owner);
    out.extend_from_slice(&TYPE_A.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out.extend_from_slice(&TTL.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&address.octets());
    Ok(out)
}

/// Make `address` the domain's address in `zone` at `server`, signed with
/// `key` at `now`.
///
/// # Errors
///
/// [`Error`]: the server unreachable, its answer unsigned or forged, or the
/// update refused.
pub fn send(
    server: &Server,
    key: &Key,
    (zone, domain): (&str, &str),
    address: Ipv4Addr,
    (id, now): (u16, u64),
) -> Result<(), Error> {
    let (signed, mac) = tsig::sign(&message(id, zone, domain, address)?, key, now)?;
    let answer = server.exchange(&signed)?;
    // Believed first: an unsigned "refused" is as much anybody's as an
    // unsigned "done".
    tsig::verify(&answer, key, &mac, now)?;
    match wire::rcode(&answer) {
        0 => Ok(()),
        5 => Err(Error::Refused("REFUSED: the key may not update this name")),
        9 => Err(Error::Refused(
            "NOTAUTH: the server is not the zone's primary",
        )),
        10 => Err(Error::Refused("NOTZONE: the domain is not in the zone")),
        2 => Err(Error::Failed),
        _ => Err(Error::Refused("an error this client does not know")),
    }
}

/// A header: the id, the flags, and the four counts.
fn header(id: u16, flags: u16, counts: [u16; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    for count in counts {
        out.extend_from_slice(&count.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{Error, Portless, Server, message, zone_in};
    use crate::wire::{self, CLASS_IN, TYPE_SOA};

    /// An answer to the SOA question for `asked`, with the SOA of the zone
    /// `written` in its authority section, as a server answers for a name
    /// that has no SOA of its own.
    fn soa(asked: &str, written: &[u8]) -> Vec<u8> {
        let mut answer = vec![0, 7, 0x84, 0x03, 0, 1, 0, 0, 0, 1, 0, 0];
        answer.extend_from_slice(&wire::name(asked).expect("a name"));
        answer.extend_from_slice(&TYPE_SOA.to_be_bytes());
        answer.extend_from_slice(&CLASS_IN.to_be_bytes());
        answer.extend_from_slice(written);
        answer.extend_from_slice(&TYPE_SOA.to_be_bytes());
        answer.extend_from_slice(&CLASS_IN.to_be_bytes());
        answer.extend_from_slice(&3600u32.to_be_bytes());
        // The primary's name and the mailbox, the root's for brevity, and the
        // five numbers.
        answer.extend_from_slice(&22u16.to_be_bytes());
        answer.extend_from_slice(&[0; 22]);
        answer
    }

    #[test]
    fn the_zone_is_one_the_domain_is_in() {
        let zone = |asked, zone| {
            zone_in(
                &soa(asked, &wire::name(zone).expect("a name")),
                "Office.Example.com.",
            )
            .ok()
        };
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
            zone_in(&soa("office.example.com", &[0]), "office.example.com"),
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
        let owner = b"\x06office\x07example\x03com\x00";
        expected.extend_from_slice(owner);
        expected.extend_from_slice(&[0, 1, 0, 0xFF, 0, 0, 0, 0, 0, 0]);
        expected.extend_from_slice(owner);
        expected.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 7]);
        assert_eq!(written, expected);
    }

    #[test]
    fn a_server_is_a_host_and_a_port_where_not_53() {
        assert_eq!(
            "ns1.example.net".parse::<Server>(),
            Ok(Server {
                host: "ns1.example.net".to_owned(),
                port: 53
            })
        );
        assert_eq!(
            "192.0.2.53:5353".parse::<Server>().map(|s| s.port),
            Ok(5353)
        );
        assert_eq!("ns1:0".parse::<Server>(), Err(Portless));
        assert_eq!(
            Portless.to_string(),
            "a server is a name or an address, and a port from 1 to 65535 after a colon"
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A service that answers on the network and binds nothing itself: the
//! sockets systemd binds for it ([`Service::serving`]), the `.socket` unit
//! that says them, who may send to them, and what such a unit cannot say.

use atomos_config::schema::networks::{parse_cidr, parse_octets};
use atomos_unit_file::written::{Part, Unit, literal};

use super::Service;

/// The sockets on the network systemd binds for a service
/// ([`Service::serving`]): on each address, one of each kind for each port,
/// so that an answer leaves from the address it was asked on.
///
/// Bound whether or not the machine holds the address yet (`FreeBind=yes`):
/// an address NetworkManager gives a card after `sockets.target`, and a
/// router pair's shared address, which one member holds at a time
/// (decision 0128) -- the other binds it all the same, and answers on it the
/// moment it takes it over.
///
/// Who may send to them is said on the socket unit (`IPAddressAllow=`, and
/// every other address refused, `IPAddressDeny=any`): systemd makes each
/// socket in the socket unit's own control group, whose packet filter is
/// the one that sees its packets -- the service's list covers the sockets
/// it opens itself and never one it is handed (systemd.resource-control(5)).
/// So the service's unit says the same list too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Serving {
    /// The addresses the sockets are bound to, IPv4 addresses as written.
    pub addresses: Vec<String>,
    /// The ports of its datagram sockets (`ListenDatagram=`), one on each
    /// address.
    pub datagrams: Vec<u16>,
    /// The ports of its stream sockets (`ListenStream=`), one on each
    /// address.
    pub streams: Vec<u16>,
    /// The networks the sockets take packets from, as subnets
    /// (`192.168.10.0/24`): no other address reaches them.
    pub from: Vec<String>,
}

/// The directives that let the subnets `from` alone reach a unit's sockets
/// (`IPAddressAllow=`), every other address refused (`IPAddressDeny=any`),
/// each its name and its value.
fn allowed(from: &[String]) -> [(&'static str, String); 2] {
    [
        ("IPAddressAllow", from.join(" ")),
        ("IPAddressDeny", "any".to_owned()),
    ]
}

/// Where `service` answers on the network, the addresses its sockets take
/// packets from, said on its own unit too, for anything it would open
/// itself.
pub(super) fn what_it_may_be_sent(part: &mut Part, service: &Service) {
    if let Some(serving) = &service.serving {
        for (directive, value) in allowed(&serving.from) {
            part.directive(directive, value);
        }
    }
}

/// The `.socket` unit of a service [`Service::serving`] on `serving`: on
/// each address a socket of each kind for each port, bound whether the
/// machine holds the address yet or not, open to the networks it serves
/// alone, every socket handed to the one process it starts.
pub(super) fn served_unit(service: &Service, serving: &Serving) -> Unit {
    let mut what = Part::new("Unit");
    what.directive(
        "Description",
        format!("The sockets of: {}", literal(&service.program.description)),
    );
    let mut socket = Part::new("Socket");
    for address in &serving.addresses {
        for port in &serving.datagrams {
            socket.directive("ListenDatagram", format!("{address}:{port}"));
        }
        for port in &serving.streams {
            socket.directive("ListenStream", format!("{address}:{port}"));
        }
    }
    socket.directive("FreeBind", "yes");
    for (directive, value) in allowed(&serving.from) {
        socket.directive(directive, value);
    }
    socket.directive("Accept", "no");
    let mut install = Part::new("Install");
    install.directive("WantedBy", "sockets.target");
    let mut unit = Unit::new();
    unit.push(what).push(socket).push(install);
    unit
}

/// What in a service's sockets on the network ([`Service::serving`]) a
/// socket unit cannot say as it was given, if anything: a socket of records
/// beside them, whose unit has their unit's name; no address, an address
/// that is no IPv4 address as written; no port, port 0, which binds one
/// the kernel picks; and no network allowed, or one that is no subnet.
pub(super) fn unsayable_serving(service: &Service) -> Option<String> {
    let serving = service.serving.as_ref()?;
    if service.listening.is_some() || service.accepting.is_some() {
        return Some(
            "it is handed a socket of records, or connections accepted, and sockets on the \
             network, whose socket units would be one file"
                .to_owned(),
        );
    }
    if serving.addresses.is_empty() {
        return Some("it serves on no address".to_owned());
    }
    if let Some(address) = serving
        .addresses
        .iter()
        .find(|address| parse_octets(address).is_none())
    {
        return Some(format!(
            "{address:?} is not an IPv4 address a socket is bound to"
        ));
    }
    let mut ports = serving.datagrams.iter().chain(&serving.streams).peekable();
    if ports.peek().is_none() || ports.any(|port| *port == 0) {
        return Some(
            "it serves on no port, or on port 0, which binds whichever the kernel picks".to_owned(),
        );
    }
    if serving.from.is_empty() {
        return Some("its sockets take packets from no network".to_owned());
    }
    serving
        .from
        .iter()
        .find(|subnet| parse_cidr(subnet).is_none())
        .map(|subnet| format!("{subnet:?} is not a network its sockets take packets from"))
}

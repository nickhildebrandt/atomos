// SPDX-License-Identifier: Apache-2.0

//! The machine's IPv4 addresses, as a process without privilege reads
//! them: dumped over route netlink (`RTM_GETADDR`, rtnetlink(7)), framed and
//! read by atomos-netlink, the one reading of netlink (decision 0312), and
//! their changes waited for as the kernel announces them to the IPv4
//! addresses' group (`RTNLGRP_IPV4_IFADDR`), which any process may join --
//! by the dump and the waiting the observer of isolation reads its table by
//! ([`crate::isolation::kernel`]). Nothing is written: the addresses are
//! the leases', which NetworkManager keeps.

use atomos_netlink::route::KernelAddress;
use atomos_netlink::{AddressFamily, AddressMessage, Answer, Heard, RouteNetlinkMessage};

use crate::isolation::kernel::{self, Error, Group};

/// `RTMGRP_IPV4_IFADDR`: the group the kernel announces each IPv4 address
/// added or removed to (rtnetlink(7)).
pub const IPV4_ADDRESSES: u32 = 0x10;

/// The IPv4 addresses' announcements ([`IPV4_ADDRESSES`]).
pub const ADDRESS_CHANGES: Group = Group {
    bits: IPV4_ADDRESSES,
    joining: "joining the addresses' announcements",
    waiting: "waiting for the addresses' announcements",
    reading: "reading the addresses' announcements",
};

/// Every IPv4 address of every link now.
///
/// # Errors
///
/// [`Error`]: what the kernel refused, or an answer it did not end.
pub fn addresses() -> Result<Vec<KernelAddress>, Error> {
    kernel::dumped(
        || {
            let mut asked = AddressMessage::default();
            asked.header.family = AddressFamily::Inet;
            RouteNetlinkMessage::GetAddress(asked)
        },
        ("asking for the addresses", "reading the addresses"),
        read,
    )
}

/// The IPv4 addresses one datagram of a dump's `answer` holds, added to
/// `found`: whether the dump is done.
///
/// # Errors
///
/// What the kernel answered instead of its addresses
/// ([`atomos_netlink::Error`]).
pub fn read(
    answer: &mut Answer,
    datagram: &[u8],
    found: &mut Vec<KernelAddress>,
) -> Result<bool, atomos_netlink::Error> {
    let heard = answer.read(datagram, |message| {
        if let RouteNetlinkMessage::NewAddress(message) = message
            && message.header.family == AddressFamily::Inet
        {
            found.extend(atomos_netlink::route::address(&message));
        }
    })?;
    Ok(heard != Heard::Continues)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_netlink::{
        AddressAttribute, AddressFamily, AddressMessage, DoneMessage, LinkMessage, NLM_F_DUMP,
        NLM_F_MULTIPART, NetlinkHeader, NetlinkMessage, NetlinkPayload, Requests,
        RouteNetlinkMessage,
    };

    use super::{ADDRESS_CHANGES, addresses, read};
    use crate::isolation::kernel::Announcements;

    /// `messages` of the dump of sequence 1, as the kernel writes them.
    fn datagram(messages: Vec<NetlinkPayload<RouteNetlinkMessage>>) -> Vec<u8> {
        let mut bytes = Vec::new();
        for payload in messages {
            let mut header = NetlinkHeader::default();
            header.sequence_number = 1;
            header.flags = NLM_F_MULTIPART;
            let mut message = NetlinkMessage::new(header, payload);
            message.finalize();
            let mut buffer = vec![0; message.buffer_len()];
            message.serialize(&mut buffer);
            bytes.extend_from_slice(&buffer);
        }
        bytes
    }

    fn address(family: AddressFamily, local: std::net::IpAddr, length: u8) -> AddressMessage {
        let mut message = AddressMessage::default();
        message.header.family = family;
        message.header.index = 2;
        message.header.prefix_len = length;
        message.attributes.push(AddressAttribute::Local(local));
        message
    }

    /// Verifies: a dump's IPv4 addresses are read with their link and
    /// prefix, an IPv6 address and a message that is no address are passed
    /// over, and the dump's end ends the reading. Technique: scenario over
    /// a dump of two datagrams. Oracle: rtnetlink(7)'s address message.
    #[test]
    fn a_dump_s_ipv4_addresses_are_read_until_its_end() {
        let request = Requests::default().framed(
            RouteNetlinkMessage::GetAddress(AddressMessage::default()),
            NLM_F_DUMP,
        );
        let mut answer = request.answer();
        let mut found = Vec::new();
        let first = datagram(vec![
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewAddress(address(
                AddressFamily::Inet,
                [192, 168, 39, 10].into(),
                24,
            ))),
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewAddress(address(
                AddressFamily::Inet6,
                "fd00::1".parse().expect("an address"),
                64,
            ))),
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(LinkMessage::default())),
        ]);
        assert!(!read(&mut answer, &first, &mut found).expect("read"));
        let end = datagram(vec![NetlinkPayload::Done(DoneMessage::default())]);
        assert!(read(&mut answer, &end, &mut found).expect("read"));
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            (found[0].link, found[0].local.to_string()),
            (2, "192.168.39.10/24".to_owned())
        );
    }

    /// Verifies: the kernel's own addresses are dumped without privilege,
    /// the loopback's among them, and their announcements are joined and
    /// waited on. Technique: scenario on the test's own network. Oracle:
    /// the kernel (`RTM_GETADDR` dumps to any process, and any process may
    /// join `RTNLGRP_IPV4_IFADDR`); that an announcement wakes a wait is
    /// `tests/overlap.rs`'s, in a network of the test's own.
    #[test]
    fn the_kernel_s_addresses_are_dumped_and_heard_without_privilege() {
        let held = addresses().expect("the kernel's addresses");
        assert!(
            held.iter()
                .any(|address| address.local.to_string() == "127.0.0.1/8"),
            "{held:?}"
        );
        let announcements = Announcements::of(ADDRESS_CHANGES).expect("joined");
        announcements.waited(Some(Duration::ZERO)).expect("waited");
    }
}

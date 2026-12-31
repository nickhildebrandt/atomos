// SPDX-License-Identifier: Apache-2.0

//! `nf_tables` (`linux/netfilter/nf_tables.h`): the tables the kernel holds
//! -- each by its family and name, with its flags (dormant, owned,
//! persistent), its number of chains, its handle and the port of the
//! socket that owns it --, a table's sets ([`sets`]) and their elements,
//! read; and a transaction of them written as one batch ([`batch`]), what
//! the firewall's owner (roadmap M21.19, `atomos-firewall`) holds its
//! table by. What the Network Manager reads before its first link goes up
//! (research §4.13, O3) is the tables' dump ([`Tables`]); the owner's
//! read-back is the dumps of a table's sets ([`sets::Sets`]) and of a
//! set's elements ([`sets::SetElements`]). The chains and rules are read
//! and written here too once that owner loads its ruleset (roadmap
//! M21.57), never beside it.
//!
//! A message of `nf_tables` is a netlink message whose type is the
//! subsystem's number (`NFNL_SUBSYS_NFTABLES`, 10) above the message's,
//! then `struct nfgenmsg` -- the family, the version, a resource id --,
//! then attributes whose numbers are in network byte order. Every message
//! of `nfnetlink` asks `CAP_NET_ADMIN` over the network namespace's user
//! namespace, a read included: without it the kernel answers `EPERM`.

pub mod batch;
pub mod sets;

use netlink_packet_core::{NetlinkDeserializable, NetlinkHeader, NetlinkSerializable};

use crate::attributes::{self, Malformed};

/// `NFNL_SUBSYS_NFTABLES`, shifted into a message type's high byte.
const SUBSYSTEM: u16 = 10 << 8;

/// `NFT_MSG_NEWTABLE`, `NFT_MSG_GETTABLE`, `NFT_MSG_NEWSET`,
/// `NFT_MSG_GETSET`, `NFT_MSG_NEWSETELEM` and `NFT_MSG_GETSETELEM`.
const NEW_TABLE: u16 = SUBSYSTEM;
const GET_TABLE: u16 = SUBSYSTEM | 1;
const NEW_SET: u16 = SUBSYSTEM | 0x09;
const GET_SET: u16 = SUBSYSTEM | 0x0a;
const NEW_SET_ELEMENT: u16 = SUBSYSTEM | 0x0c;
const GET_SET_ELEMENT: u16 = SUBSYSTEM | 0x0d;

/// `NFT_MSG_DELTABLE`, `NFT_MSG_DELSET`, `NFT_MSG_DESTROYTABLE` and
/// `NFT_MSG_DESTROYSET`: a table or a set gone, as a commit announces it.
const DELETE_TABLE: u16 = SUBSYSTEM | 0x02;
const DELETE_SET: u16 = SUBSYSTEM | 0x0b;
const DESTROY_TABLE: u16 = SUBSYSTEM | 0x1a;
const DESTROY_SET: u16 = SUBSYSTEM | 0x1d;

/// `NFNLGRP_NFTABLES`: the group whose members hear every change of
/// `nf_tables` a transaction commits, whoever made it -- a table, a set,
/// an element made or taken away.
pub const GROUP: u32 = 7;

/// The size of `struct nfgenmsg`.
const HEADER: usize = 4;

/// `NFNETLINK_V0`.
const VERSION: u8 = 0;

/// `NFTA_TABLE_NAME`, `_FLAGS`, `_USE`, `_HANDLE` and `_OWNER`.
const NAME: u16 = 1;
const FLAGS: u16 = 2;
const CHAINS: u16 = 3;
const HANDLE: u16 = 4;
const OWNER: u16 = 7;

/// `NFT_TABLE_F_DORMANT`, `NFT_TABLE_F_OWNER` and `NFT_TABLE_F_PERSIST`.
const DORMANT: u32 = 0x1;
const OWNED: u32 = 0x2;
const PERSIST: u32 = 0x4;

/// The family of a table: the packets its chains see (`NFPROTO_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TableFamily {
    /// IPv4 and IPv6 both (`NFPROTO_INET`).
    Inet,
    /// IPv4 (`NFPROTO_IPV4`, nft's `ip`).
    Ipv4,
    /// ARP (`NFPROTO_ARP`).
    Arp,
    /// A card's ingress and egress (`NFPROTO_NETDEV`).
    Netdev,
    /// A bridge's frames (`NFPROTO_BRIDGE`).
    Bridge,
    /// IPv6 (`NFPROTO_IPV6`, nft's `ip6`).
    Ipv6,
}

impl TableFamily {
    /// The family of the kernel's number; none for a number no table has.
    #[must_use]
    pub fn of(number: u8) -> Option<Self> {
        match number {
            1 => Some(Self::Inet),
            2 => Some(Self::Ipv4),
            3 => Some(Self::Arp),
            5 => Some(Self::Netdev),
            7 => Some(Self::Bridge),
            10 => Some(Self::Ipv6),
            _ => None,
        }
    }

    /// The kernel's number for it (`NFPROTO_*`).
    #[must_use]
    pub fn number(self) -> u8 {
        match self {
            Self::Inet => 1,
            Self::Ipv4 => 2,
            Self::Arp => 3,
            Self::Netdev => 5,
            Self::Bridge => 7,
            Self::Ipv6 => 10,
        }
    }

    /// Its word in nft's language (`nft list tables`).
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Inet => "inet",
            Self::Ipv4 => "ip",
            Self::Arp => "arp",
            Self::Netdev => "netdev",
            Self::Bridge => "bridge",
            Self::Ipv6 => "ip6",
        }
    }
}

/// A table, by its family and name: what a change or a dump of its sets
/// names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TableName {
    /// Its family.
    pub family: TableFamily,
    /// Its name.
    pub name: String,
}

/// The longest name of a table, its NUL not counted
/// (`NFT_TABLE_MAXNAMELEN` less one).
const LONGEST_TABLE: usize = 255;

impl TableName {
    /// Its name, where `nf_tables` holds it as a table's.
    ///
    /// # Errors
    ///
    /// [`sets::Refusal::Name`] for a name empty, longer than 255 bytes or
    /// holding a NUL.
    fn checked(&self) -> Result<&str, sets::Refusal> {
        if self.name.is_empty() || self.name.len() > LONGEST_TABLE || self.name.contains('\0') {
            return Err(sets::Refusal::Name);
        }
        Ok(&self.name)
    }
}

/// A table, as the kernel says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    /// Its family.
    pub family: TableFamily,
    /// Its name.
    pub name: String,
    /// Whether it is dormant: its chains see no packet.
    pub dormant: bool,
    /// Whether a socket owns it: no other may change or delete it.
    pub owned: bool,
    /// Whether it outlives its owner.
    pub persist: bool,
    /// How many chains it has.
    pub chains: u32,
    /// Its handle.
    pub handle: u64,
    /// The netlink port of the socket that owns it, where one does.
    pub owner: Option<u32>,
}

/// `nf_tables`' messages, as atomos reads them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NfTables {
    /// A table (`NFT_MSG_NEWTABLE`).
    Table(Table),
}

impl NetlinkDeserializable for NfTables {
    type Error = Malformed;

    fn deserialize(header: &NetlinkHeader, payload: &[u8]) -> Result<Self, Malformed> {
        if header.message_type != NEW_TABLE {
            return Err(Malformed);
        }
        let (generic, bytes) = payload.split_at_checked(HEADER).ok_or(Malformed)?;
        let family = TableFamily::of(generic[0]).ok_or(Malformed)?;
        let said = attributes::by_kind(bytes)?;
        let flags = attributes::u32_network(said.get(&FLAGS).ok_or(Malformed)?)?;
        Ok(Self::Table(Table {
            family,
            name: attributes::string_of(said.get(&NAME).ok_or(Malformed)?)?,
            dormant: flags & DORMANT != 0,
            owned: flags & OWNED != 0,
            persist: flags & PERSIST != 0,
            chains: attributes::u32_network(said.get(&CHAINS).ok_or(Malformed)?)?,
            handle: attributes::u64_network(said.get(&HANDLE).ok_or(Malformed)?)?,
            owner: said
                .get(&OWNER)
                .map(|port| attributes::u32_network(port))
                .transpose()?,
        }))
    }
}

/// A change of the namespace's tables or of their sets, as [`GROUP`]
/// announces it: a table or a set made, changed or gone. An element's
/// change is no such change, and is passed over
/// ([`crate::Announcement`]); what changed is read again by a dump, never
/// from the announcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Changed {
    /// A table.
    Table,
    /// A set.
    Set,
}

impl Changed {
    /// The change a message of `message_type` announces, where it is one.
    fn of(message_type: u16) -> Option<Self> {
        match message_type {
            NEW_TABLE | DELETE_TABLE | DESTROY_TABLE => Some(Self::Table),
            NEW_SET | DELETE_SET | DESTROY_SET => Some(Self::Set),
            _ => None,
        }
    }
}

impl NetlinkDeserializable for Changed {
    type Error = Malformed;

    fn deserialize(header: &NetlinkHeader, _: &[u8]) -> Result<Self, Malformed> {
        Self::of(header.message_type).ok_or(Malformed)
    }
}

impl crate::Announcement for Changed {
    fn reads(message_type: u16, _: &[u8]) -> bool {
        Self::of(message_type).is_some()
    }
}

/// The request for every table of every family (`NFT_MSG_GETTABLE`,
/// `NFPROTO_UNSPEC`, asked as a dump).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Tables;

impl NetlinkSerializable for Tables {
    fn message_type(&self) -> u16 {
        GET_TABLE
    }

    fn buffer_len(&self) -> usize {
        HEADER
    }

    fn serialize(&self, buffer: &mut [u8]) {
        buffer.copy_from_slice(&[0, VERSION, 0, 0]);
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{
        DoneMessage, NLM_F_DUMP, NLM_F_MULTIPART, NetlinkDeserializable, NetlinkHeader,
        NetlinkMessage, NetlinkPayload, NetlinkSerializable,
    };
    use proptest::prelude::{any, proptest};

    use super::{Changed, NfTables, Table, TableFamily, Tables};
    use crate::attributes::{Malformed, Writer};
    use crate::{Heard, Requests};

    /// A table's message's payload as `nf_tables_fill_table_info` writes
    /// it: `nfgenmsg`, then the name, flags, use and handle in network
    /// byte order, and the owner's port where it is owned.
    fn table(family: u8, name: &str, flags: u32, owner: Option<u32>) -> Vec<u8> {
        let mut writer = Writer::new();
        writer
            .string(1, name)
            .u32_network(2, flags)
            .u32_network(3, 4)
            .put(4 | 0x4000, &9_u64.to_be_bytes());
        if let Some(port) = owner {
            writer.u32_network(7, port);
        }
        [vec![family, 0, 0, 0], writer.bytes().expect("written")].concat()
    }

    fn header(message_type: u16) -> NetlinkHeader {
        let mut header = NetlinkHeader::default();
        header.message_type = message_type;
        header
    }

    /// Verifies: REQ-NETLINK-25. Technique: partition. Oracle: specification.
    #[test]
    fn a_table_is_read_with_its_family_flags_and_owner() {
        assert_eq!(
            NfTables::deserialize(&header(0x0a00), &table(1, "atomos", 0x6, Some(77))),
            Ok(NfTables::Table(Table {
                family: TableFamily::Inet,
                name: "atomos".to_owned(),
                dormant: false,
                owned: true,
                persist: true,
                chains: 4,
                handle: 9,
                owner: Some(77),
            }))
        );
        let Ok(NfTables::Table(dormant)) =
            NfTables::deserialize(&header(0x0a00), &table(10, "filter", 0x1, None))
        else {
            panic!("a table");
        };
        assert_eq!(
            (
                dormant.family,
                dormant.dormant,
                dormant.owned,
                dormant.owner
            ),
            (TableFamily::Ipv6, true, false, None)
        );
    }

    /// Verifies: REQ-NETLINK-25. Technique: partition, each message type
    /// of a table's and a set's change, a rule's destruction (the number
    /// beside a set's), an element's, a commit's and another subsystem's. Oracle: specification,
    /// `linux/netfilter/nf_tables.h` and `linux/netfilter/nfnetlink.h`.
    /// The group's announcements of a table or a set made, changed or gone
    /// are read as such, in order; an element's change and another
    /// subsystem's message are passed over; the group is the kernel's.
    #[test]
    fn a_table_s_or_a_set_s_change_is_heard_and_an_element_s_passed_over() {
        let message = |message_type: u16| {
            let mut bytes = Vec::new();
            let length = 16_u32 + 4;
            bytes.extend_from_slice(&length.to_ne_bytes());
            bytes.extend_from_slice(&message_type.to_ne_bytes());
            bytes.extend_from_slice(&[0; 10]);
            bytes.extend_from_slice(&[1, 0, 0, 0]);
            bytes
        };
        let datagram = [
            0x0a00, 0x0a02, 0x0a1a, 0x0a09, 0x0a0b, 0x0a1d, 0x0a1c, 0x0a0c, 0x0a0e, 0x0a10, 0x0100,
        ]
        .into_iter()
        .flat_map(message)
        .collect::<Vec<_>>();
        let mut heard = Vec::new();
        crate::announced::<Changed>(&datagram, |changed| heard.push(changed))
            .expect("announcements");
        assert_eq!(
            heard,
            [
                Changed::Table,
                Changed::Table,
                Changed::Table,
                Changed::Set,
                Changed::Set,
                Changed::Set
            ]
        );
        assert_eq!(Changed::deserialize(&header(0x0a0c), &[]), Err(Malformed));
        assert_eq!(super::GROUP, libc::NFNLGRP_NFTABLES.cast_unsigned());
    }

    /// Verifies: REQ-NETLINK-25, REQ-NETLINK-4. Technique: partition. Oracle: specification.
    #[test]
    fn what_is_no_table_is_malformed() {
        // Another message of the subsystem, another subsystem's.
        assert_eq!(
            NfTables::deserialize(&header(0x0a03), &table(1, "atomos", 0, None)),
            Err(Malformed)
        );
        assert_eq!(
            NfTables::deserialize(&header(0x0100), &table(1, "atomos", 0, None)),
            Err(Malformed)
        );
        // A family no table has, no `nfgenmsg`, no flags.
        assert_eq!(
            NfTables::deserialize(&header(0x0a00), &table(0, "atomos", 0, None)),
            Err(Malformed)
        );
        assert_eq!(
            NfTables::deserialize(&header(0x0a00), &[1, 0]),
            Err(Malformed)
        );
        let mut writer = Writer::new();
        writer.string(1, "atomos");
        let flagless = [vec![1, 0, 0, 0], writer.bytes().expect("written")].concat();
        assert_eq!(
            NfTables::deserialize(&header(0x0a00), &flagless),
            Err(Malformed)
        );
        // An owner's port that is no 32-bit number.
        let mut short_owner = table(1, "atomos", 0x2, None);
        let mut writer = Writer::new();
        writer.put(7, &[0, 1]);
        short_owner.extend(writer.bytes().expect("written"));
        assert_eq!(
            NfTables::deserialize(&header(0x0a00), &short_owner),
            Err(Malformed)
        );
    }

    /// Verifies: REQ-NETLINK-25. Technique: partition. Oracle: specification.
    /// The families' numbers and words are `NFPROTO_*`'s and nft's.
    #[test]
    fn the_families_are_the_kernel_s_and_said_as_nft_says_them() {
        assert_eq!(libc::NFPROTO_INET, 1);
        for (number, family, word) in [
            (libc::NFPROTO_INET, TableFamily::Inet, "inet"),
            (libc::NFPROTO_IPV4, TableFamily::Ipv4, "ip"),
            (libc::NFPROTO_ARP, TableFamily::Arp, "arp"),
            (libc::NFPROTO_NETDEV, TableFamily::Netdev, "netdev"),
            (libc::NFPROTO_BRIDGE, TableFamily::Bridge, "bridge"),
            (libc::NFPROTO_IPV6, TableFamily::Ipv6, "ip6"),
        ] {
            let number = u8::try_from(number).expect("a family");
            assert_eq!(TableFamily::of(number), Some(family));
            assert_eq!(family.number(), number);
            assert_eq!(family.word(), word);
        }
        for none in [0, 4, 6, 8, 9, 11, 255] {
            assert_eq!(TableFamily::of(none), None, "{none}");
        }
        assert_eq!(
            u16::try_from(libc::NFNL_SUBSYS_NFTABLES << 8 | libc::NFT_MSG_GETTABLE),
            Ok(Tables.message_type())
        );
    }

    /// Verifies: REQ-NETLINK-25, REQ-NETLINK-1. Technique: partition. Oracle: specification.
    /// The request: `NFT_MSG_GETTABLE` of no family, version 0, framed as
    /// a dump; and its answer read by the one reader.
    #[test]
    fn every_table_is_asked_in_one_dump_and_read_by_the_one_reader() {
        let asked = Requests::default().framed(Tables, NLM_F_DUMP);
        assert_eq!(&asked.bytes()[16..], [0, 0, 0, 0]);
        assert_eq!(asked.bytes().len(), 20);
        let mut reply = NetlinkHeader::default();
        reply.message_type = 0x0a00;
        reply.flags = NLM_F_MULTIPART;
        reply.sequence_number = asked.sequence();
        let payload = table(1, "atomos", 0, None);
        let mut bytes = vec![0; 16];
        bytes[..4].copy_from_slice(
            &u32::try_from(16 + payload.len())
                .expect("short")
                .to_ne_bytes(),
        );
        bytes[4..6].copy_from_slice(&0x0a00_u16.to_ne_bytes());
        bytes[6..8].copy_from_slice(&NLM_F_MULTIPART.to_ne_bytes());
        bytes[8..12].copy_from_slice(&asked.sequence().to_ne_bytes());
        bytes.extend(payload);
        let mut answer = asked.answer();
        let mut read = Vec::new();
        let heard = answer.read(&bytes, |NfTables::Table(table)| read.push(table.name));
        assert_eq!(heard.expect("read"), Heard::Continues);
        assert_eq!(read, ["atomos"]);
        let mut done =
            NetlinkMessage::<Tables>::new(reply, NetlinkPayload::Done(DoneMessage::default()));
        done.finalize();
        let mut end = vec![0; done.buffer_len()];
        done.serialize(&mut end);
        assert_eq!(
            answer.read(&end, |_: NfTables| {}).expect("read"),
            Heard::Dumped
        );
    }

    /// Verifies: REQ-NETLINK-25, REQ-NETLINK-3. Technique: partition. Oracle: specification.
    /// The fuzz target's seeds read as the kernel's answers they stand
    /// for: the policy table and an owned, persistent table of IPv6, and
    /// the refusal of a reader without `CAP_NET_ADMIN`.
    #[test]
    fn the_fuzzers_seeds_are_read() {
        let read = |name: &str| {
            let mut answer = Requests::default().framed(Tables, NLM_F_DUMP).answer();
            let mut tables = Vec::new();
            let heard = answer.read(
                &crate::seed("read_nftables_table", name),
                |NfTables::Table(table)| tables.push(table),
            );
            (heard, tables)
        };
        let (heard, tables) = read("tables.bin");
        assert_eq!(heard.expect("read"), Heard::Dumped);
        assert_eq!(
            tables,
            [
                Table {
                    family: TableFamily::Inet,
                    name: "atomos".to_owned(),
                    dormant: false,
                    owned: false,
                    persist: false,
                    chains: 3,
                    handle: 1,
                    owner: None,
                },
                Table {
                    family: TableFamily::Ipv6,
                    name: "fw".to_owned(),
                    dormant: false,
                    owned: true,
                    persist: true,
                    chains: 0,
                    handle: 2,
                    owner: Some(4242),
                },
            ]
        );
        let (heard, _) = read("refused.bin");
        assert_eq!(heard.expect_err("refused").errno(), Some(1));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NETLINK-25, REQ-NETLINK-4. Technique: property. Oracle: invariant.
        /// Property: any bytes are read as a table or refused, never a panic.
        #[test]
        fn any_bytes_are_read_as_a_table_or_refused(
            bytes in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let _ = NfTables::deserialize(&header(0x0a00), &bytes);
        }
    }
}

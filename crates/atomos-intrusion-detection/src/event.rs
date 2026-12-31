// SPDX-License-Identifier: Apache-2.0

//! The anomalies the packet path finds, each a typed value: what a rule's
//! `decode-event` names, said by its word, and counted.
//!
//! **Words.** Where Suricata 8 has the event, the word is Suricata's
//! (`src/decode-events.c`, its `decoder.` taken off as a rule writes it),
//! so that a carried rule matches: `ipv4.frag_overlap`, `icmpv6.pkt_too_small`,
//! `ipv6.exthdr_dupl_fh`. Where Suricata has none -- an IPv4 checksum, a
//! source route, a window scale past 14, a chain past eight extension
//! headers, a tunnel not followed, and the defragmenter's findings but an
//! overlap, a datagram too long and IPv6's unaligned fragment --, the word
//! is the block's own, the defragmenter's under `defrag.`.
//!
//! An event never stops a frame by itself: a frame whose IPv4 header
//! carries a malformed option is still followed, as a target would read
//! it, and the event says what was odd; a frame whose layer cannot be read
//! at all stops at the last layer that could, with the event that says
//! why. A frame may carry several events; [`Events`] holds them as one
//! word of bits, so that saying them costs no allocation.

use std::fmt;

/// An anomaly of a frame, a fragment or a datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum DecodeEvent {
    /// A frame shorter than an Ethernet header.
    EthernetTooSmall,
    /// An 802.1Q or 802.1ad tag cut short.
    VlanHeaderTooSmall,
    /// More than three tags in a frame, as Suricata 8 counts them: past
    /// them the frame is not read.
    VlanTooManyLayers,
    /// An IPv4 packet shorter than its fixed header.
    Ipv4TooSmall,
    /// An IPv4 header length below twenty bytes.
    Ipv4HeaderTooSmall,
    /// An IPv4 total length below its header's length.
    Ipv4LengthSmallerThanHeader,
    /// An IPv4 packet the frame holds fewer bytes of than its total length.
    Ipv4Truncated,
    /// An IPv4 packet whose version field is not 4.
    Ipv4WrongVersion,
    /// An IPv4 header whose checksum does not add up: the packet is read
    /// all the same, as a sniffer must, and the event says so.
    Ipv4ChecksumInvalid,
    /// An IPv4 option whose length runs past the header.
    Ipv4OptionInvalidLength,
    /// An IPv4 option of a type that is not assigned.
    Ipv4OptionUnknown,
    /// An IPv4 option that appears twice.
    Ipv4OptionDuplicate,
    /// An IPv4 option malformed in its own fields (a route's pointer, a
    /// timestamp's).
    Ipv4OptionMalformed,
    /// A strict or loose source route option, which a target may follow.
    Ipv4OptionSourceRoute,
    /// An IPv6 packet shorter than its fixed header.
    Ipv6TooSmall,
    /// An IPv6 packet the frame holds fewer bytes of than its payload
    /// length says.
    Ipv6Truncated,
    /// An IPv6 packet whose version field is not 6.
    Ipv6WrongVersion,
    /// An extension header cut short or running past the packet.
    Ipv6ExtensionHeaderTruncated,
    /// A hop-by-hop header after the first place (RFC 8200 section 4.1).
    Ipv6HopByHopNotFirst,
    /// A second hop-by-hop header.
    Ipv6DuplicateHopByHop,
    /// A second routing header.
    Ipv6DuplicateRouting,
    /// A second fragment header.
    Ipv6DuplicateFragment,
    /// A third destination options header: RFC 8200 section 4.1 allows
    /// one before a routing header and one before the transport.
    Ipv6DuplicateDestination,
    /// A second authentication header.
    Ipv6DuplicateAuthentication,
    /// A routing header of type 0, deprecated by RFC 5095.
    Ipv6RoutingType0,
    /// An options header whose options run past it or are malformed.
    Ipv6OptionMalformed,
    /// A chain of more extension headers than the reader follows.
    Ipv6ExtensionChainTooLong,
    /// A fragment header with offset nought and no more fragments, an
    /// atomic fragment (RFC 6946): read as the whole datagram it is.
    Ipv6AtomicFragment,
    /// IPv4 carried over IPv6 or the other way: the inner packet is not
    /// read by this block.
    TunnelNotFollowed,
    /// A TCP segment shorter than its fixed header.
    TcpTooSmall,
    /// A TCP data offset below five words: Suricata reads it as an options
    /// length past the forty bytes there is room for.
    TcpHeaderTooSmall,
    /// A TCP data offset past the segment: Suricata's segment too small
    /// for its header's length.
    TcpHeaderTooLarge,
    /// A TCP option whose length runs past the header, or is below two.
    TcpOptionInvalidLength,
    /// A TCP option that appears twice.
    TcpOptionDuplicate,
    /// A window scale above 14 (RFC 7323 section 2.3), which a target
    /// reads as 14.
    TcpWindowScaleTooLarge,
    /// A UDP datagram shorter than its header.
    UdpTooSmall,
    /// A UDP length past the packet: the datagram is read to the packet's
    /// end.
    UdpTruncated,
    /// A UDP length below its header's eight bytes: the datagram is read
    /// to the packet's end.
    UdpLengthInvalid,
    /// An ICMP message shorter than its header.
    Icmpv4TooSmall,
    /// An ICMP for IPv6 message shorter than its header.
    Icmpv6TooSmall,
    /// An IPv4 fragment of a datagram longer than 65,535 bytes.
    Ipv4FragmentTooLarge,
    /// An IPv6 fragment of a datagram whose payload is longer than 65,535
    /// bytes.
    Ipv6FragmentTooLarge,
    /// An IPv4 fragment that overlaps another of its datagram, whatever
    /// its bytes, as Suricata says it.
    Ipv4FragmentOverlap,
    /// An IPv6 fragment that overlaps another of its datagram, whatever
    /// its bytes, as Suricata says it.
    Ipv6FragmentOverlap,
    /// A fragment that overlaps another where their bytes agree, said
    /// beside the version's overlap.
    FragmentOverlapSame,
    /// An IPv4 fragment whose data is not a multiple of eight bytes though
    /// more follow it.
    FragmentNotAligned,
    /// An IPv6 fragment whose data is not a multiple of eight bytes though
    /// more follow it (RFC 8200 section 4.5).
    Ipv6FragmentInvalidLength,
    /// A first fragment too short to hold the transport's header
    /// (RFC 1858, RFC 7112): the tiny fragment of an evasion.
    FragmentTiny,
    /// A second last fragment, or data past the last one.
    FragmentAfterLast,
    /// A datagram's fragments given up before they were whole: its time
    /// ran out, or the memory bound took it.
    FragmentTimeout,
    /// A datagram discarded whole by Linux's rules, as its target
    /// discards it: a fragment overlapped it, its ends disagreed, a
    /// fragment held no byte, or, whole, it was too long or its ECN marks
    /// mixed (`crate::defragment`'s "Linux's own rules").
    FragmentDiscarded,
    /// A network's datagrams discarded by Linux's rules and not said on
    /// their own -- past a source's discards said in a second, or past
    /// the network's room of sources --: said once a second at most for
    /// each network, with their count
    /// ([`crate::defragment::UnsaidDiscards`]).
    FragmentDiscardsUnsaid,
    /// A fragment inside a datagram joined from fragments past the most
    /// layers of fragmentation joined ([`crate::engine::Limits::FRAGMENT_LAYERS`]):
    /// neither joined nor followed.
    FragmentNestedTooDeep,
}

impl DecodeEvent {
    /// Every event, in the order of their bits.
    pub const ALL: [Self; 53] = [
        Self::EthernetTooSmall,
        Self::VlanHeaderTooSmall,
        Self::VlanTooManyLayers,
        Self::Ipv4TooSmall,
        Self::Ipv4HeaderTooSmall,
        Self::Ipv4LengthSmallerThanHeader,
        Self::Ipv4Truncated,
        Self::Ipv4WrongVersion,
        Self::Ipv4ChecksumInvalid,
        Self::Ipv4OptionInvalidLength,
        Self::Ipv4OptionUnknown,
        Self::Ipv4OptionDuplicate,
        Self::Ipv4OptionMalformed,
        Self::Ipv4OptionSourceRoute,
        Self::Ipv6TooSmall,
        Self::Ipv6Truncated,
        Self::Ipv6WrongVersion,
        Self::Ipv6ExtensionHeaderTruncated,
        Self::Ipv6HopByHopNotFirst,
        Self::Ipv6DuplicateHopByHop,
        Self::Ipv6DuplicateRouting,
        Self::Ipv6DuplicateFragment,
        Self::Ipv6DuplicateDestination,
        Self::Ipv6DuplicateAuthentication,
        Self::Ipv6RoutingType0,
        Self::Ipv6OptionMalformed,
        Self::Ipv6ExtensionChainTooLong,
        Self::Ipv6AtomicFragment,
        Self::TunnelNotFollowed,
        Self::TcpTooSmall,
        Self::TcpHeaderTooSmall,
        Self::TcpHeaderTooLarge,
        Self::TcpOptionInvalidLength,
        Self::TcpOptionDuplicate,
        Self::TcpWindowScaleTooLarge,
        Self::UdpTooSmall,
        Self::UdpTruncated,
        Self::UdpLengthInvalid,
        Self::Icmpv4TooSmall,
        Self::Icmpv6TooSmall,
        Self::Ipv4FragmentTooLarge,
        Self::Ipv6FragmentTooLarge,
        Self::Ipv4FragmentOverlap,
        Self::Ipv6FragmentOverlap,
        Self::FragmentOverlapSame,
        Self::FragmentNotAligned,
        Self::Ipv6FragmentInvalidLength,
        Self::FragmentTiny,
        Self::FragmentAfterLast,
        Self::FragmentTimeout,
        Self::FragmentDiscarded,
        Self::FragmentDiscardsUnsaid,
        Self::FragmentNestedTooDeep,
    ];

    /// The word a rule's `decode-event` names it by: the layer, a dot, the
    /// anomaly.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::EthernetTooSmall => "ethernet.pkt_too_small",
            Self::VlanHeaderTooSmall => "vlan.header_too_small",
            Self::VlanTooManyLayers => "vlan.too_many_layers",
            Self::Ipv4TooSmall => "ipv4.pkt_too_small",
            Self::Ipv4HeaderTooSmall => "ipv4.hlen_too_small",
            Self::Ipv4LengthSmallerThanHeader => "ipv4.iplen_smaller_than_hlen",
            Self::Ipv4Truncated => "ipv4.trunc_pkt",
            Self::Ipv4WrongVersion => "ipv4.wrong_ip_version",
            Self::Ipv4ChecksumInvalid => "ipv4.checksum_invalid",
            Self::Ipv4OptionInvalidLength => "ipv4.opt_invalid_len",
            Self::Ipv4OptionUnknown => "ipv4.opt_unknown",
            Self::Ipv4OptionDuplicate => "ipv4.opt_duplicate",
            Self::Ipv4OptionMalformed => "ipv4.opt_malformed",
            Self::Ipv4OptionSourceRoute => "ipv4.opt_source_route",
            Self::Ipv6TooSmall => "ipv6.pkt_too_small",
            Self::Ipv6Truncated => "ipv6.trunc_pkt",
            Self::Ipv6WrongVersion => "ipv6.wrong_ip_version",
            Self::Ipv6ExtensionHeaderTruncated => "ipv6.trunc_exthdr",
            Self::Ipv6HopByHopNotFirst => "ipv6.hopopts_not_first",
            Self::Ipv6DuplicateHopByHop => "ipv6.exthdr_dupl_hh",
            Self::Ipv6DuplicateRouting => "ipv6.exthdr_dupl_rh",
            Self::Ipv6DuplicateFragment => "ipv6.exthdr_dupl_fh",
            Self::Ipv6DuplicateDestination => "ipv6.exthdr_dupl_dh",
            Self::Ipv6DuplicateAuthentication => "ipv6.exthdr_dupl_ah",
            Self::Ipv6RoutingType0 => "ipv6.rh_type_0",
            Self::Ipv6OptionMalformed => "ipv6.exthdr_invalid_optlen",
            Self::Ipv6ExtensionChainTooLong => "ipv6.exthdr_too_many",
            Self::Ipv6AtomicFragment => "ipv6.exthdr_useless_fh",
            Self::TunnelNotFollowed => "ipv6.ip_in_ip_not_followed",
            Self::TcpTooSmall => "tcp.pkt_too_small",
            Self::TcpHeaderTooSmall => "tcp.invalid_optlen",
            Self::TcpHeaderTooLarge => "tcp.hlen_too_small",
            Self::TcpOptionInvalidLength => "tcp.opt_invalid_len",
            Self::TcpOptionDuplicate => "tcp.opt_duplicate",
            Self::TcpWindowScaleTooLarge => "tcp.wscale_too_large",
            Self::UdpTooSmall => "udp.hlen_too_small",
            Self::UdpTruncated => "udp.pkt_too_small",
            Self::UdpLengthInvalid => "udp.len_invalid",
            Self::Icmpv4TooSmall => "icmpv4.pkt_too_small",
            Self::Icmpv6TooSmall => "icmpv6.pkt_too_small",
            Self::Ipv4FragmentTooLarge => "ipv4.frag_pkt_too_large",
            Self::Ipv6FragmentTooLarge => "ipv6.frag_pkt_too_large",
            Self::Ipv4FragmentOverlap => "ipv4.frag_overlap",
            Self::Ipv6FragmentOverlap => "ipv6.frag_overlap",
            Self::FragmentOverlapSame => "defrag.overlap_same",
            Self::FragmentNotAligned => "defrag.not_aligned",
            Self::Ipv6FragmentInvalidLength => "ipv6.frag_invalid_length",
            Self::FragmentTiny => "defrag.tiny",
            Self::FragmentAfterLast => "defrag.after_last",
            Self::FragmentTimeout => "defrag.timeout",
            Self::FragmentDiscarded => "defrag.discarded",
            Self::FragmentDiscardsUnsaid => "defrag.discards_unsaid",
            Self::FragmentNestedTooDeep => "defrag.nested_too_deep",
        }
    }

    /// Its bit in [`Events`].
    const fn bit(self) -> u64 {
        1 << self as u8
    }
}

impl fmt::Display for DecodeEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

// Every event has its bit in one word.
const _: () = assert!(DecodeEvent::ALL.len() <= 64);

/// The events of one frame, fragment or datagram: a set, one bit each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Events(u64);

impl Events {
    /// No event.
    pub const NONE: Self = Self(0);

    /// The set with `event` in it.
    pub fn insert(&mut self, event: DecodeEvent) {
        self.0 |= event.bit();
    }

    /// Whether `event` is in the set.
    #[must_use]
    pub const fn contains(self, event: DecodeEvent) -> bool {
        self.0 & event.bit() != 0
    }

    /// Whether the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The events of both sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// The events in the set, in the order of [`DecodeEvent::ALL`].
    pub fn iter(self) -> impl Iterator<Item = DecodeEvent> {
        // Each set bit in turn, lowest first: an empty set, a packet's
        // usual one, is no work.
        let mut left = self.0;
        std::iter::from_fn(move || {
            let place = left.trailing_zeros() as usize;
            left &= left.wrapping_sub(1);
            DecodeEvent::ALL.get(place).copied()
        })
    }
}

impl FromIterator<DecodeEvent> for Events {
    fn from_iter<I: IntoIterator<Item = DecodeEvent>>(events: I) -> Self {
        let mut set = Self::NONE;
        for event in events {
            set.insert(event);
        }
        set
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{DecodeEvent, Events};

    /// Verifies: REQ-IDS-12. Technique: partition. Oracle: specification.
    #[test]
    fn every_event_has_a_bit_and_a_name_of_its_own_in_the_order_of_its_declaration() {
        let names: BTreeSet<&str> = DecodeEvent::ALL.iter().map(|event| event.word()).collect();
        assert_eq!(names.len(), DecodeEvent::ALL.len());
        for (index, event) in DecodeEvent::ALL.into_iter().enumerate() {
            assert_eq!(event as usize, index);
            assert_eq!(event.to_string(), event.word());
            let (layer, anomaly) = event.word().split_once('.').expect("a dot");
            assert!(!layer.is_empty() && !anomaly.is_empty());
        }
    }

    /// Suricata 8.0.2's `decode-event` words of the layers the packet path
    /// reads (`src/decode-events.c`, `decoder.` taken off).
    const SURICATA: [&str; 73] = [
        "ethernet.pkt_too_small",
        "ethernet.unknown_ethertype",
        "vlan.header_too_small",
        "vlan.unknown_type",
        "vlan.too_many_layers",
        "ipv4.pkt_too_small",
        "ipv4.hlen_too_small",
        "ipv4.iplen_smaller_than_hlen",
        "ipv4.trunc_pkt",
        "ipv4.opt_invalid",
        "ipv4.opt_invalid_len",
        "ipv4.opt_malformed",
        "ipv4.opt_pad_required",
        "ipv4.opt_eol_required",
        "ipv4.opt_duplicate",
        "ipv4.opt_unknown",
        "ipv4.wrong_ip_version",
        "ipv4.icmpv6",
        "ipv4.frag_pkt_too_large",
        "ipv4.frag_overlap",
        "ipv4.frag_ignored",
        "icmpv4.pkt_too_small",
        "icmpv4.unknown_type",
        "icmpv4.unknown_code",
        "icmpv4.ipv4_trunc_pkt",
        "icmpv4.ipv4_unknown_ver",
        "icmpv6.unknown_type",
        "icmpv6.unknown_code",
        "icmpv6.pkt_too_small",
        "icmpv6.ipv6_unknown_version",
        "icmpv6.ipv6_trunc_pkt",
        "icmpv6.mld_message_with_invalid_hl",
        "icmpv6.unassigned_type",
        "icmpv6.experimentation_type",
        "ipv6.pkt_too_small",
        "ipv6.trunc_pkt",
        "ipv6.trunc_exthdr",
        "ipv6.exthdr_dupl_fh",
        "ipv6.exthdr_useless_fh",
        "ipv6.exthdr_dupl_rh",
        "ipv6.exthdr_dupl_hh",
        "ipv6.exthdr_dupl_dh",
        "ipv6.exthdr_dupl_ah",
        "ipv6.exthdr_dupl_eh",
        "ipv6.exthdr_invalid_optlen",
        "ipv6.wrong_ip_version",
        "ipv6.exthdr_ah_res_not_null",
        "ipv6.hopopts_unknown_opt",
        "ipv6.hopopts_only_padding",
        "ipv6.dstopts_unknown_opt",
        "ipv6.dstopts_only_padding",
        "ipv6.rh_type_0",
        "ipv6.zero_len_padn",
        "ipv6.fh_non_zero_reserved_field",
        "ipv6.data_after_none_header",
        "ipv6.unknown_next_header",
        "ipv6.icmpv4",
        "ipv6.frag_pkt_too_large",
        "ipv6.frag_overlap",
        "ipv6.frag_invalid_length",
        "ipv6.frag_ignored",
        "ipv6.ipv4_in_ipv6_too_small",
        "ipv6.ipv4_in_ipv6_wrong_version",
        "ipv6.ipv6_in_ipv6_too_small",
        "ipv6.ipv6_in_ipv6_wrong_version",
        "tcp.pkt_too_small",
        "tcp.hlen_too_small",
        "tcp.invalid_optlen",
        "tcp.opt_invalid_len",
        "tcp.opt_duplicate",
        "udp.pkt_too_small",
        "udp.hlen_too_small",
        "udp.len_invalid",
    ];

    /// Verifies: REQ-IDS-12. Technique: decision-table. Oracle: reference
    /// implementation (Suricata 8.0.2's `decode-events.c`).
    #[test]
    fn an_event_suricata_has_is_said_by_suricata_s_word_and_only_its_own_by_the_block_s() {
        use DecodeEvent::{
            FragmentAfterLast, FragmentDiscarded, FragmentDiscardsUnsaid, FragmentNestedTooDeep,
            FragmentNotAligned, FragmentOverlapSame, FragmentTimeout, FragmentTiny,
            Ipv4ChecksumInvalid, Ipv4OptionSourceRoute, Ipv6ExtensionChainTooLong,
            Ipv6HopByHopNotFirst, TcpWindowScaleTooLarge, TunnelNotFollowed,
        };
        // The events Suricata 8 does not have.
        let own = [
            Ipv4ChecksumInvalid,
            Ipv4OptionSourceRoute,
            Ipv6HopByHopNotFirst,
            Ipv6ExtensionChainTooLong,
            TunnelNotFollowed,
            TcpWindowScaleTooLarge,
            FragmentOverlapSame,
            FragmentNotAligned,
            FragmentTiny,
            FragmentAfterLast,
            FragmentTimeout,
            FragmentDiscarded,
            FragmentDiscardsUnsaid,
            FragmentNestedTooDeep,
        ];
        for event in DecodeEvent::ALL {
            assert_eq!(
                SURICATA.contains(&event.word()),
                !own.contains(&event),
                "{event:?} said {}",
                event.word()
            );
        }
        // A few by name, each split where Suricata splits it.
        for (event, word) in [
            (DecodeEvent::Ipv4FragmentOverlap, "ipv4.frag_overlap"),
            (DecodeEvent::Ipv6FragmentOverlap, "ipv6.frag_overlap"),
            (DecodeEvent::Icmpv6TooSmall, "icmpv6.pkt_too_small"),
            (DecodeEvent::Ipv6DuplicateFragment, "ipv6.exthdr_dupl_fh"),
            (DecodeEvent::Ipv6AtomicFragment, "ipv6.exthdr_useless_fh"),
            (DecodeEvent::TcpHeaderTooLarge, "tcp.hlen_too_small"),
        ] {
            assert_eq!(event.word(), word);
        }
    }

    /// Verifies: REQ-IDS-12. Technique: partition. Oracle: specification.
    #[test]
    fn a_set_holds_what_was_put_in_and_nothing_else() {
        let set: Events = [DecodeEvent::TcpTooSmall, DecodeEvent::FragmentTimeout]
            .into_iter()
            .collect();
        assert!(!set.is_empty() && Events::NONE.is_empty());
        assert_eq!(
            set.iter().collect::<Vec<_>>(),
            [DecodeEvent::TcpTooSmall, DecodeEvent::FragmentTimeout]
        );
        let more = set.union([DecodeEvent::EthernetTooSmall].into_iter().collect());
        assert!(more.contains(DecodeEvent::EthernetTooSmall));
        assert!(!set.contains(DecodeEvent::EthernetTooSmall));
    }
}

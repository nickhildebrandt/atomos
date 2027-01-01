// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The pre-filter's steps, each a rule of its decision table, and its
//! budgets at their boundaries.

mod steps {
    use std::net::SocketAddr;
    use std::num::{NonZeroU32, NonZeroUsize};
    use std::sync::Arc;

    use atomos_cryptography::quic::{ContactKey, Link};
    use atomos_secret::SecretBox;
    use bytes::{Bytes, BytesMut};
    use proptest::prelude::*;

    use crate::crypto::Cryptography;
    use crate::link::{Received, Transport};
    use crate::packet::{
        FixedLengthConnectionIdParser, Header, InitialHeader, PacketNumber, PartialDecode,
    };
    use crate::prefilter::{Admission, Budgets, Dropped, Prefilter, Rate};
    use crate::shared::ConnectionId;
    use crate::{Instant, MIN_INITIAL_SIZE, Side};

    /// The cryptography of the project whose contact key is 32 times
    /// `byte`.
    pub(super) fn crypto(byte: u8) -> Cryptography {
        let link = Link::new(&ContactKey::new(SecretBox::new(Box::new([byte; 32]))))
            .expect("the link's keys are made");
        Cryptography::new(Arc::new(link), Vec::new())
    }

    /// Budgets wide enough that no test of a step meets them.
    pub(super) fn wide() -> Budgets {
        let many = NonZeroU32::new(1_000_000).expect("a million is not nought");
        Budgets {
            per_source: Rate {
                per_second: many,
                burst: many,
            },
            overall: Rate {
                per_second: many,
                burst: many,
            },
            sources: NonZeroUsize::new(1_000).expect("a thousand is not nought"),
            first_destinations: NonZeroUsize::new(1_000).expect("a thousand is not nought"),
        }
    }

    /// The answering end's address.
    pub(super) fn server() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 2], 4433))
    }

    /// The starting end's address.
    pub(super) fn client() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 3], 50_000))
    }

    /// A transport of project `byte`.
    pub(super) fn transport(byte: u8, now: Instant) -> Transport {
        Transport::new(&crypto(byte), wide(), now).expect("the transport is made")
    }

    /// The first datagram of a connection a transport of project `byte`
    /// starts to [`server`]: one Initial, padded to 1,200 bytes.
    pub(super) fn keyed_initial(byte: u8, now: Instant) -> Vec<u8> {
        let mut starter = transport(byte, now);
        let (_, mut connection) = starter.connect(now, server()).expect("it starts");
        let mut buffer = Vec::new();
        let transmit = connection
            .poll_transmit(now, 1, &mut buffer)
            .expect("its first Initial");
        buffer.truncate(transmit.size);
        buffer
    }

    /// A long header packet: `first`, `version`, a 16-byte destination ID
    /// of `fill`, no source ID, for an Initial (`first & 0x30 == 0`) an
    /// empty token, then a two-byte length and `payload` bytes of `fill`.
    pub(super) fn long(first: u8, version: u32, fill: u8, payload: u16) -> Vec<u8> {
        let mut packet = vec![first];
        packet.extend_from_slice(&version.to_be_bytes());
        packet.push(16);
        packet.extend_from_slice(&[fill; 16]);
        packet.push(0);
        if first & 0x30 == 0 {
            packet.push(0);
        }
        if first & 0x30 != 0x30 {
            packet.extend_from_slice(&(0x4000 | payload).to_be_bytes());
        }
        packet.extend(std::iter::repeat_n(fill, usize::from(payload)));
        packet
    }

    /// What project 7's answering end's pre-filter makes of `datagram`
    /// from [`client`].
    fn admitted(datagram: &[u8]) -> Result<Admission, Dropped> {
        let now = Instant::now();
        let end = transport(7, now);
        let mut prefilter = Prefilter::new(crypto(7), wide());
        prefilter.admit(end.endpoint(), now, client(), None, datagram)
    }

    /// The link's version of project 7.
    fn version() -> u32 {
        crypto(7).versions()[0]
    }

    /// Verifies: REQ-QUIC-11. Technique: partition. Oracle: specification.
    ///
    /// Decision 0382, item 9: the service says each drop by its reason's
    /// word, so every reason has a word of its own, in lower case.
    #[test]
    fn every_reason_for_a_drop_has_a_word_of_its_own() {
        let words = [
            (Dropped::Unreadable, "unreadable"),
            (Dropped::Foreign, "foreign"),
            (Dropped::Short, "short"),
            (Dropped::Unopened, "unopened"),
            (Dropped::Unkeyed, "unkeyed"),
            (Dropped::Replayed, "replayed"),
            (Dropped::Unanswered, "unanswered"),
            (Dropped::Unknown, "unknown"),
            (Dropped::Source, "source"),
            (Dropped::Overall, "overall"),
            (Dropped::Sources, "sources"),
        ];
        for (reason, word) in words {
            assert_eq!(reason.word(), word, "{reason:?}");
        }
        let distinct: std::collections::BTreeSet<_> =
            words.iter().map(|(reason, _)| reason.word()).collect();
        assert_eq!(distinct.len(), words.len());
    }

    /// Verifies: REQ-QUIC-11. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_keyholders_initial_opens_and_goes_to_the_endpoint() {
        let datagram = keyed_initial(7, Instant::now());
        assert_eq!(admitted(&datagram), Ok(Admission::Initial));
    }

    /// Verifies: REQ-QUIC-11. Technique: decision-table. Oracle: specification.
    #[test]
    fn an_initial_of_another_projects_key_is_dropped_as_foreign() {
        // Another contact key is another version: step 1 drops it before
        // any key is derived.
        let datagram = keyed_initial(8, Instant::now());
        assert_eq!(admitted(&datagram), Err(Dropped::Foreign));
    }

    /// Verifies: REQ-QUIC-11. Technique: decision-table, fault-injection. Oracle: specification.
    #[test]
    fn an_initial_with_one_byte_changed_does_not_open() {
        let mut datagram = keyed_initial(7, Instant::now());
        let last = datagram.len() - 1;
        datagram[last] ^= 1;
        assert_eq!(admitted(&datagram), Err(Dropped::Unopened));
    }

    /// A client's Initial of the link's version to destination ID `id`, no
    /// source ID or token, packet number 0 in four bytes, a PING padded to
    /// 1,200 bytes, sealed and protected under the Initial keys of `id`.
    fn sealed_initial(id: &[u8]) -> Vec<u8> {
        sealed_initial_of(0xc3, id)
    }

    /// [`sealed_initial`] with the first byte `first`, its packet number's
    /// length four bytes still.
    fn sealed_initial_of(first: u8, id: &[u8]) -> Vec<u8> {
        const NUMBER_LENGTH: usize = 4;
        let keys = crypto(7)
            .initial_keys(version(), &ConnectionId::new(id), Side::Client)
            .expect("the Initial keys are made");
        let mut packet = vec![first];
        packet.extend_from_slice(&version().to_be_bytes());
        packet.push(u8::try_from(id.len()).expect("an ID of under 256 bytes"));
        packet.extend_from_slice(id);
        // No source ID, no token, then the length of what follows.
        packet.extend_from_slice(&[0, 0, 0, 0]);
        let length_at = packet.len() - 2;
        let number_at = packet.len();
        packet.extend_from_slice(&[0; NUMBER_LENGTH]);
        let header_length = packet.len();
        packet.push(0x01);
        packet.resize(usize::from(MIN_INITIAL_SIZE), 0);
        let length = u16::try_from(packet.len() - number_at).expect("under 16,384");
        packet[length_at..number_at].copy_from_slice(&(0x4000 | length).to_be_bytes());
        keys.packet
            .local
            .encrypt(0, &mut packet, header_length)
            .expect("the packet is sealed");
        keys.header
            .local
            .encrypt(number_at, &mut packet)
            .expect("the header is protected");
        packet
    }

    /// Verifies: REQ-QUIC-11. Technique: boundary. Oracle: specification.
    ///
    /// An Initial that opens is let through with a destination ID of 8
    /// bytes, and dropped with one of 7, shorter than RFC 9000 section 7.2
    /// lets a client's first be: the endpoint would answer it with a close,
    /// which is no Retry.
    #[test]
    fn an_initial_to_an_id_shorter_than_eight_bytes_is_dropped() {
        assert_eq!(admitted(&sealed_initial(&[1; 8])), Ok(Admission::Initial));
        assert_eq!(admitted(&sealed_initial(&[1; 7])), Err(Dropped::Unopened));
    }

    /// Verifies: REQ-QUIC-11, REQ-QUIC-1. Technique: partition. Oracle: specification.
    ///
    /// RFC 9000 section 17.2: the reserved bits of a long header are zero.
    /// A keyholder's Initial with them set opens, so the pre-filter lets it
    /// through; the endpoint then drops it, and nothing is sent.
    #[test]
    fn a_keyholders_initial_with_its_reserved_bits_set_is_ignored_unanswered() {
        let now = Instant::now();
        let datagram = sealed_initial_of(0xc3 | 0x0c, &[1; 8]);
        assert_eq!(admitted(&datagram), Ok(Admission::Initial));
        let mut end = transport(7, now);
        let mut answer = Vec::new();
        let received = end.receive(
            now,
            client(),
            None,
            None,
            BytesMut::from(&datagram[..]),
            &mut answer,
        );
        assert!(matches!(received, Received::Ignored), "{received:?}");
        assert_eq!(answer, b"");
    }

    /// Verifies: REQ-QUIC-11, REQ-QUIC-1. Technique: scenario. Oracle: specification.
    ///
    /// A keyholder's attempt that shows the token of the Retry it was
    /// answered with is accepted at once. One whose first packet then
    /// breaks the protocol -- a `MAX_DATA` frame, which no Initial carries
    /// (RFC 9000 section 12.4, table 3) -- is refused, its connection gone,
    /// and the close the endpoint writes is sent back.
    #[test]
    fn a_validated_attempt_whose_first_packet_breaks_the_protocol_is_answered_with_a_close() {
        const TAG_LENGTH: usize = 16;
        let now = Instant::now();
        let mut end = transport(7, now);
        let first = keyed_initial(7, now);
        let mut answer = Vec::new();
        let received = end.receive(
            now,
            client(),
            None,
            None,
            BytesMut::from(&first[..]),
            &mut answer,
        );
        let Received::Retried(retry) = received else {
            panic!("an Initial without a token is retried, not {received:?}");
        };
        answer.truncate(retry.size);
        // The Retry's source ID is where the client sends next; its token
        // comes before its integrity tag.
        let (decode, _) = PartialDecode::new(
            BytesMut::from(&answer[..]),
            &FixedLengthConnectionIdParser::new(16),
            &[version()],
            false,
        )
        .expect("the Retry is read");
        let retry = decode.finish(None).expect("a Retry has no protection");
        let Header::Retry {
            src_cid: dst_cid, ..
        } = retry.header
        else {
            panic!("a Retry is read as one");
        };
        let token = Bytes::copy_from_slice(&retry.payload[..retry.payload.len() - TAG_LENGTH]);

        let keys = crypto(7)
            .initial_keys(version(), &dst_cid, Side::Client)
            .expect("the Initial keys are made");
        let header = Header::Initial(InitialHeader {
            dst_cid,
            src_cid: ConnectionId::new(&[2; 8]),
            token,
            number: PacketNumber::U8(0),
            version: version(),
        });
        let mut datagram = Vec::new();
        let partial = header.encode(&mut datagram);
        datagram.extend_from_slice(&[0x10, 0x05]);
        datagram.resize(usize::from(MIN_INITIAL_SIZE), 0);
        partial
            .finish(
                &mut datagram,
                &keys.header.local,
                Some((0, &keys.packet.local)),
            )
            .expect("the packet is sealed and protected");

        let mut answer = Vec::new();
        let received = end.receive(
            now,
            client(),
            None,
            None,
            BytesMut::from(&datagram[..]),
            &mut answer,
        );
        let Received::Answered(close) = received else {
            panic!("the refused attempt is answered with a close, not {received:?}");
        };
        assert_eq!(close.destination, client());
        assert_eq!(close.size, answer.len());
        assert_eq!(end.endpoint().known_connections(), 0);
    }

    /// Verifies: REQ-QUIC-11, REQ-QUIC-1. Technique: boundary. Oracle: specification.
    ///
    /// RFC 9000 section 17.2: an Initial's length says where its packet
    /// ends within the datagram. One whose length runs a byte past the
    /// datagram's end does not read; one whose length ends its packet
    /// before the sample header protection takes (RFC 9001 section 5.4.2)
    /// does not open, whatever follows it.
    #[test]
    fn an_initial_whose_length_overruns_or_leaves_no_sample_is_dropped() {
        let mut overrun = long(0xc0, version(), 0x5a, 1_200);
        overrun.pop();
        assert_eq!(admitted(&overrun), Err(Dropped::Unreadable));
        let mut unsampled = long(0xc0, version(), 0x5a, 4);
        unsampled.resize(1_200, 0x5a);
        assert_eq!(admitted(&unsampled), Err(Dropped::Unopened));
    }

    /// Verifies: REQ-QUIC-11. Technique: decision-table. Oracle: specification.
    #[test]
    fn an_initial_of_the_links_version_that_is_junk_does_not_open() {
        let datagram = long(0xc0, version(), 0x5a, 1_200);
        assert_eq!(admitted(&datagram), Err(Dropped::Unopened));
    }

    /// Verifies: REQ-QUIC-11. Technique: boundary. Oracle: specification.
    #[test]
    fn an_initial_one_byte_short_of_1200_is_dropped_before_it_is_opened() {
        let mut datagram = keyed_initial(7, Instant::now());
        assert_eq!(
            datagram.len(),
            1_200,
            "a client pads its first Initial to 1,200"
        );
        datagram.truncate(1_199);
        assert_eq!(admitted(&datagram), Err(Dropped::Short));
    }

    /// Verifies: REQ-QUIC-11. Technique: decision-table, partition. Oracle: specification.
    #[test]
    fn quic_version_1_and_2_and_version_negotiation_are_foreign() {
        for version in [1, 0x6b33_43cf, 0, 0x0a0a_0a0a] {
            let datagram = long(0xc0, version, 1, 1_200);
            assert_eq!(
                admitted(&datagram),
                Err(Dropped::Foreign),
                "version {version:#x}"
            );
        }
    }

    /// Verifies: REQ-QUIC-11. Technique: decision-table, partition. Oracle: specification.
    #[test]
    fn a_handshake_a_zero_rtt_and_an_unawaited_retry_of_the_links_version_go_unanswered() {
        for first in [0xe0, 0xd0, 0xf0] {
            let datagram = long(first, version(), 2, 100);
            assert_eq!(
                admitted(&datagram),
                Err(Dropped::Unanswered),
                "type {first:#x}"
            );
        }
    }

    /// Verifies: REQ-QUIC-11, REQ-QUIC-10. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_short_header_of_no_live_connection_is_unknown() {
        let mut datagram = vec![0x40];
        datagram.extend_from_slice(&[3; 16]);
        datagram.extend_from_slice(&[4; 40]);
        assert_eq!(admitted(&datagram), Err(Dropped::Unknown));
    }

    /// Verifies: REQ-QUIC-11. Technique: partition. Oracle: specification.
    #[test]
    fn nothing_one_byte_and_an_unset_fixed_bit_are_unreadable() {
        assert_eq!(admitted(&[]), Err(Dropped::Unreadable));
        assert_eq!(admitted(&[0xc0]), Err(Dropped::Unreadable));
        let mut datagram = long(0xc0, version(), 1, 1_200);
        datagram[0] = 0x80;
        assert_eq!(admitted(&datagram), Err(Dropped::Unreadable));
    }

    /// Verifies: REQ-QUIC-11. Technique: decision-table, scenario. Oracle: specification.
    #[test]
    fn a_retry_the_starter_awaits_is_live_at_the_starter() {
        let now = Instant::now();
        let mut answering = transport(7, now);
        let mut starting = transport(7, now);
        let (_, mut connection) = starting.connect(now, server()).expect("it starts");
        let mut buffer = Vec::new();
        let transmit = connection
            .poll_transmit(now, 1, &mut buffer)
            .expect("its first Initial");
        buffer.truncate(transmit.size);
        let mut answer = Vec::new();
        let received = answering.receive(
            now,
            client(),
            None,
            None,
            BytesMut::from(&buffer[..]),
            &mut answer,
        );
        let Received::Retried(retry) = received else {
            panic!("an Initial without a token is retried, not {received:?}");
        };
        answer.truncate(retry.size);
        let mut prefilter = Prefilter::new(crypto(7), wide());
        assert_eq!(
            prefilter.admit(starting.endpoint(), now, server(), None, &answer),
            Ok(Admission::Live)
        );
        // At an end that awaits nothing, the same Retry goes unanswered.
        assert_eq!(
            prefilter.admit(answering.endpoint(), now, server(), None, &answer),
            Err(Dropped::Unanswered)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-QUIC-1, REQ-QUIC-11. Technique: property. Oracle: specification.
        #[test]
        fn no_datagram_of_arbitrary_bytes_is_let_through_or_panics(
            datagram in proptest::collection::vec(any::<u8>(), 0..1_400)
        ) {
            prop_assert_ne!(admitted(&datagram), Ok(Admission::Initial));
        }

        /// Verifies: REQ-QUIC-11. Technique: property. Oracle: specification.
        #[test]
        fn an_initial_of_the_links_version_with_arbitrary_payload_never_opens(
            payload in proptest::collection::vec(any::<u8>(), 1_200..1_300)
        ) {
            let mut datagram = long(0xc0, version(), 0, 0);
            let length = u16::try_from(payload.len()).expect("under 16,384");
            let at = datagram.len() - 2;
            datagram[at..].copy_from_slice(&(0x4000 | length).to_be_bytes());
            datagram.extend_from_slice(&payload);
            prop_assert_eq!(admitted(&datagram), Err(Dropped::Unopened));
        }
    }
}

mod budgets {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::num::{NonZeroU32, NonZeroUsize};

    use super::steps::crypto;
    use crate::prefilter::{Budgets, Dropped, Prefilter, Rate, Source};
    use crate::{Duration, Instant};

    /// A rate of `per_second`, `burst` at once.
    fn rate(per_second: u32, burst: u32) -> Rate {
        Rate {
            per_second: NonZeroU32::new(per_second).expect("a rate"),
            burst: NonZeroU32::new(burst).expect("a burst"),
        }
    }

    /// Verifies: REQ-QUIC-12. Technique: boundary. Oracle: specification.
    ///
    /// A rate's interval is a second shared by the rate, rounded up to the
    /// nanosecond: exact where the rate divides a second, a nanosecond
    /// longer where it does not, so that no more is let through than the
    /// rate says, and a nanosecond for every rate above a billion, so that
    /// none is unbounded.
    #[test]
    fn a_rates_interval_is_a_second_shared_and_rounded_up() {
        assert_eq!(rate(10, 1).interval(), Duration::from_millis(100));
        assert_eq!(rate(3, 1).interval(), Duration::from_nanos(333_333_334));
        assert_eq!(rate(1_000_000_000, 1).interval(), Duration::from_nanos(1));
        assert_eq!(rate(u32::MAX, 1).interval(), Duration::from_nanos(1));
    }

    /// A pre-filter whose budgets are `per_source`, `overall` and
    /// `sources`.
    fn prefilter(per_source: Rate, overall: Rate, sources: usize) -> Prefilter {
        Prefilter::new(
            crypto(7),
            Budgets {
                per_source,
                overall,
                sources: NonZeroUsize::new(sources).expect("sources"),
                first_destinations: NonZeroUsize::new(1_000).expect("a thousand is not nought"),
            },
        )
    }

    /// The IPv4 address 192.0.2.`last`.
    fn address(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    /// Verifies: REQ-QUIC-12. Technique: boundary. Oracle: specification.
    #[test]
    fn a_source_gets_its_burst_at_once_and_not_one_more() {
        let mut filter = prefilter(rate(10, 3), rate(1_000, 1_000), 10);
        let now = Instant::now();
        for _ in 0..3 {
            assert_eq!(filter.spend(Source::of(address(1)), now), Ok(()));
        }
        assert_eq!(
            filter.spend(Source::of(address(1)), now),
            Err(Dropped::Source)
        );
        // Another source has its own budget.
        assert_eq!(filter.spend(Source::of(address(2)), now), Ok(()));
    }

    /// Verifies: REQ-QUIC-12. Technique: boundary. Oracle: specification.
    #[test]
    fn a_spent_budget_lets_one_more_through_after_one_interval_and_not_before() {
        let mut filter = prefilter(rate(10, 1), rate(1_000, 1_000), 10);
        let now = Instant::now();
        assert_eq!(filter.spend(Source::of(address(1)), now), Ok(()));
        let interval = Duration::from_millis(100);
        let before = (now + interval)
            .checked_sub(Duration::from_nanos(1))
            .expect("a moment after the start");
        assert_eq!(
            filter.spend(Source::of(address(1)), before),
            Err(Dropped::Source)
        );
        assert_eq!(filter.spend(Source::of(address(1)), now + interval), Ok(()));
    }

    /// Verifies: REQ-QUIC-12. Technique: boundary. Oracle: specification.
    #[test]
    fn the_overall_budget_holds_across_sources() {
        let mut filter = prefilter(rate(10, 10), rate(10, 2), 10);
        let now = Instant::now();
        assert_eq!(filter.spend(Source::of(address(1)), now), Ok(()));
        assert_eq!(filter.spend(Source::of(address(2)), now), Ok(()));
        assert_eq!(
            filter.spend(Source::of(address(3)), now),
            Err(Dropped::Overall)
        );
        // A drop over the overall budget spends nothing of the source's.
        assert_eq!(filter.sources(), 2);
    }

    /// Verifies: REQ-QUIC-12. Technique: boundary, state-transition. Oracle: specification.
    #[test]
    fn a_full_table_of_sources_takes_a_new_one_once_a_held_budget_has_filled() {
        let mut filter = prefilter(rate(10, 1), rate(1_000, 1_000), 2);
        let now = Instant::now();
        assert_eq!(filter.spend(Source::of(address(1)), now), Ok(()));
        assert_eq!(filter.spend(Source::of(address(2)), now), Ok(()));
        assert_eq!(
            filter.spend(Source::of(address(3)), now),
            Err(Dropped::Sources)
        );
        // Within the sweep's interval nothing is swept again.
        let later = now + Duration::from_millis(500);
        assert_eq!(
            filter.spend(Source::of(address(3)), later),
            Err(Dropped::Sources)
        );
        let refilled = now + Duration::from_secs(1);
        assert_eq!(filter.spend(Source::of(address(3)), refilled), Ok(()));
        assert_eq!(filter.sources(), 1);
    }

    /// Verifies: REQ-QUIC-12. Technique: partition. Oracle: specification.
    #[test]
    fn an_ipv6_64_prefix_is_one_source_and_a_mapped_ipv4_address_its_ipv4_one() {
        let one: IpAddr = "2001:db8:1:2::1".parse().expect("an address");
        let two: IpAddr = "2001:db8:1:2:ffff::7".parse().expect("an address");
        let other: IpAddr = "2001:db8:1:3::1".parse().expect("an address");
        assert_eq!(Source::of(one), Source::of(two));
        assert_ne!(Source::of(one), Source::of(other));
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped());
        assert_eq!(Source::of(mapped), Source::of(address(1)));
        assert_ne!(
            Source::of(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            Source::of(address(1))
        );
    }
}

/// The first destination IDs the pre-filter holds against replays: a
/// keyholder's Initial replayed from forged sources is dropped before it
/// spends a budget, before, during and after the holder's own Initials.
mod replays {
    use std::net::SocketAddr;
    use std::num::{NonZeroU32, NonZeroUsize};

    use super::steps::{client, crypto, keyed_initial, transport, wide};
    use crate::link::Transport;
    use crate::prefilter::{Admission, Budgets, Dropped, Prefilter, Rate};
    use crate::{Duration, Instant};

    /// A forged source, 198.51.100.`last`.
    fn forged(last: u8) -> SocketAddr {
        SocketAddr::from(([198, 51, 100, last], 40_000))
    }

    /// An answering end of project 7 at `now`, and a pre-filter whose
    /// overall budget lets `overall` datagrams through at once and no more
    /// within a second, holding at most `firsts` first destination IDs.
    fn guarded(now: Instant, overall: u32, firsts: usize) -> (Transport, Prefilter) {
        let budgets = Budgets {
            overall: Rate {
                per_second: NonZeroU32::MIN,
                burst: NonZeroU32::new(overall).expect("a burst"),
            },
            first_destinations: NonZeroUsize::new(firsts).expect("a bound"),
            ..wide()
        };
        (transport(7, now), Prefilter::new(crypto(7), budgets))
    }

    /// Verifies: REQ-QUIC-11, REQ-QUIC-12. Technique: scenario. Oracle: specification.
    ///
    /// Replays of a holder's earlier Initial sent before its next one,
    /// replays of that one between its own copies, and replays of it after
    /// them are each dropped as replays without spending the overall
    /// budget: with room for exactly the holder's four Initials, every one
    /// of them is let through.
    #[test]
    fn replays_before_during_and_after_a_holders_initial_spend_none_of_its_budget() {
        let now = Instant::now();
        let (end, mut filter) = guarded(now, 4, 16);
        let holder = client();
        let earlier = keyed_initial(7, now);
        let mut admit = |from: SocketAddr, datagram: &[u8]| {
            filter.admit(end.endpoint(), now, from, None, datagram)
        };
        assert_eq!(admit(holder, &earlier), Ok(Admission::Initial));
        // Before: the earlier Initial, captured and replayed.
        for last in 1..=20 {
            assert_eq!(admit(forged(last), &earlier), Err(Dropped::Replayed));
        }
        // During: the next attempt's Initial and its copies, replayed
        // between them.
        let next = keyed_initial(7, now);
        for last in 21..=23 {
            assert_eq!(admit(holder, &next), Ok(Admission::Initial));
            assert_eq!(admit(forged(last), &next), Err(Dropped::Replayed));
        }
        // After.
        for last in 24..=40 {
            assert_eq!(admit(forged(last), &next), Err(Dropped::Replayed));
        }
        // The overall budget held exactly the holder's four.
        assert_eq!(admit(holder, &next), Err(Dropped::Overall));
        assert_eq!(filter.sources(), 1, "no replay took a source's budget");
    }

    /// Verifies: REQ-QUIC-11. Technique: scenario. Oracle: specification.
    ///
    /// A replay that races ahead of its holder's Initial holds the ID for
    /// its own source, and the holder's copy is dropped as the replay; the
    /// holder's next attempt, under a new ID, passes.
    #[test]
    fn a_replay_racing_ahead_costs_its_holder_that_one_attempt() {
        let now = Instant::now();
        let (end, mut filter) = guarded(now, 8, 16);
        let raced = keyed_initial(7, now);
        let mut admit = |from: SocketAddr, datagram: &[u8]| {
            filter.admit(end.endpoint(), now, from, None, datagram)
        };
        assert_eq!(admit(forged(1), &raced), Ok(Admission::Initial));
        assert_eq!(admit(client(), &raced), Err(Dropped::Replayed));
        let next = keyed_initial(7, now);
        assert_eq!(admit(client(), &next), Ok(Admission::Initial));
    }

    /// Verifies: REQ-QUIC-11. Technique: boundary. Oracle: specification.
    ///
    /// An ID is held for the Retry token's lifetime: a nanosecond before it
    /// ends another source's copy is a replay, once it has ended that copy
    /// is a first Initial of its own.
    #[test]
    fn an_id_is_held_for_the_retry_tokens_lifetime_and_not_beyond() {
        let now = Instant::now();
        let (end, mut filter) = guarded(now, 8, 16);
        let lifetime = end
            .endpoint()
            .retry_token_lifetime()
            .expect("the end answers attempts");
        let initial = keyed_initial(7, now);
        assert_eq!(
            filter.admit(end.endpoint(), now, client(), None, &initial),
            Ok(Admission::Initial)
        );
        let just_before = (now + lifetime)
            .checked_sub(Duration::from_nanos(1))
            .expect("an instant after the start");
        assert_eq!(
            filter.admit(end.endpoint(), just_before, forged(1), None, &initial),
            Err(Dropped::Replayed)
        );
        assert_eq!(
            filter.admit(end.endpoint(), now + lifetime, forged(1), None, &initial),
            Ok(Admission::Initial)
        );
        // Now the ID is the forged source's, and the holder's copy the
        // replay.
        assert_eq!(
            filter.admit(end.endpoint(), now + lifetime, client(), None, &initial),
            Err(Dropped::Replayed)
        );
    }

    /// Verifies: REQ-QUIC-11, REQ-QUIC-12. Technique: boundary. Oracle: specification.
    ///
    /// A full table of IDs holds the ones it has: a new ID goes on to the
    /// budgets unheld, so a replay of it from elsewhere passes too, but no
    /// replay of other captured Initials pushes a holder's ID out; a stale
    /// entry makes room once its lifetime is over.
    #[test]
    fn a_full_table_of_ids_keeps_a_holders_and_holds_no_new_one() {
        let now = Instant::now();
        let (end, mut filter) = guarded(now, 64, 1);
        let held = keyed_initial(7, now);
        let unheld = keyed_initial(7, now);
        let mut admit = |at: Instant, from: SocketAddr, datagram: &[u8]| {
            filter.admit(end.endpoint(), at, from, None, datagram)
        };
        assert_eq!(admit(now, client(), &held), Ok(Admission::Initial));
        assert_eq!(admit(now, forged(1), &unheld), Ok(Admission::Initial));
        assert_eq!(admit(now, forged(2), &unheld), Ok(Admission::Initial));
        assert_eq!(admit(now, forged(3), &held), Err(Dropped::Replayed));
        let lifetime = end
            .endpoint()
            .retry_token_lifetime()
            .expect("the end answers attempts");
        let later = now + lifetime;
        assert_eq!(admit(later, forged(4), &unheld), Ok(Admission::Initial));
        assert_eq!(admit(later, forged(5), &unheld), Err(Dropped::Replayed));
    }
}

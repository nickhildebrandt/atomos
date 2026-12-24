// SPDX-License-Identifier: Apache-2.0

//! A DHCP message read and written (RFC 2131, 2132, 3396): its fixed part,
//! its options joined and split, the overloaded fields, and every way bytes
//! are no message.

use std::net::Ipv4Addr;

use atomos_dhcp::message::{
    self, CLIENT_PORT, Error, Field, HardwareAddress, Kind, MINIMUM_LENGTH, Message, Op, Options,
    SERVER_PORT,
};
use atomos_dhcp::{option, search};
use proptest::prelude::*;

/// The card of the messages written by hand here.
const HANDWRITTEN_CARD: [u8; 6] = [0x02, 0x00, 0x5e, 0x10, 0x20, 0x30];

/// A message as a peer writes it, byte by byte: a reply of the transaction
/// `0xdeadbeef` to [`HANDWRITTEN_CARD`], its server-name and boot-file
/// fields `server_name` and `boot_file`, and `options` after the cookie as
/// they are.
fn handwritten(server_name: &[u8], boot_file: &[u8], options: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; 236];
    bytes[0] = 2;
    bytes[1] = 1;
    bytes[2] = 6;
    bytes[3] = 1;
    bytes[4..8].copy_from_slice(&0xdead_beef_u32.to_be_bytes());
    bytes[8..10].copy_from_slice(&7u16.to_be_bytes());
    bytes[10] = 0x80;
    bytes[11] = 0x01;
    bytes[12..16].copy_from_slice(&[10, 0, 0, 1]);
    bytes[16..20].copy_from_slice(&[10, 0, 0, 2]);
    bytes[20..24].copy_from_slice(&[10, 0, 0, 3]);
    bytes[24..28].copy_from_slice(&[10, 0, 0, 4]);
    bytes[28..34].copy_from_slice(&HANDWRITTEN_CARD);
    bytes[44..44 + server_name.len()].copy_from_slice(server_name);
    bytes[108..108 + boot_file.len()].copy_from_slice(boot_file);
    bytes.extend_from_slice(&[99, 130, 83, 99]);
    bytes.extend_from_slice(options);
    bytes
}

#[test]
fn every_fixed_field_is_read_where_rfc_2131_puts_it() {
    let read = message::read(&handwritten(&[], &[], &[53, 1, 5, 255])).expect("a message");
    assert_eq!(read.op, Op::Reply);
    assert_eq!(read.kind, Kind::Ack);
    assert_eq!(read.hops, 1);
    assert_eq!(read.transaction, 0xdead_beef);
    assert_eq!(read.seconds, 7);
    assert!(
        read.broadcast,
        "the broadcast flag, whatever the flags' other bits"
    );
    assert_eq!(read.client_address, Ipv4Addr::new(10, 0, 0, 1));
    assert_eq!(read.your_address, Ipv4Addr::new(10, 0, 0, 2));
    assert_eq!(read.server_address, Ipv4Addr::new(10, 0, 0, 3));
    assert_eq!(read.relay_address, Ipv4Addr::new(10, 0, 0, 4));
    assert_eq!(read.hardware, HardwareAddress(HANDWRITTEN_CARD));
    assert!(read.options.is_empty(), "the message type is no option");
    assert_eq!(read.options.len(), 0);
}

#[test]
fn a_written_message_is_read_back_as_itself_and_padded_to_bootp_s_minimum() {
    let mut written = Message::new(
        Kind::Discover,
        0x0102_0304,
        HardwareAddress(HANDWRITTEN_CARD),
    );
    written.seconds = 3;
    written.broadcast = true;
    written
        .options
        .insert(option::CLIENT_IDENTIFIER, vec![1, 2, 3]);
    written.options.insert(option::RAPID_COMMIT, Vec::new());
    let bytes = written.bytes();
    assert_eq!(bytes.len(), MINIMUM_LENGTH);
    assert_eq!(&bytes[..4], &[1, 1, 6, 0], "a request, on Ethernet");
    assert_eq!(&bytes[10..12], &[0x80, 0], "the broadcast flag alone");
    assert_eq!(
        &bytes[240..251],
        &[53, 1, 1, 61, 3, 1, 2, 3, 80, 0, 255],
        "the message type first, then the options in their order, then the end"
    );
    assert!(bytes[251..].iter().all(|byte| *byte == 0), "padded");
    assert_eq!(message::read(&bytes), Ok(written));
}

#[test]
fn a_message_longer_than_bootp_s_minimum_is_not_padded() {
    let mut written = Message::new(Kind::Offer, 1, HardwareAddress::default());
    written.options.insert(option::MESSAGE, vec![b'x'; 100]);
    let bytes = written.bytes();
    assert_eq!(bytes.len(), 240 + 3 + 102 + 1);
    assert_eq!(bytes.last(), Some(&option::END));
}

#[test]
fn a_new_message_goes_the_way_its_kind_does() {
    for kind in [Kind::Offer, Kind::Ack, Kind::Nak, Kind::ForceRenew] {
        assert_eq!(
            Message::new(kind, 0, HardwareAddress::default()).op,
            Op::Reply
        );
    }
    for kind in [
        Kind::Discover,
        Kind::Request,
        Kind::Decline,
        Kind::Release,
        Kind::Inform,
    ] {
        let message = Message::new(kind, 9, HardwareAddress::BROADCAST);
        assert_eq!(message.op, Op::Request);
        assert_eq!(message.transaction, 9);
        assert_eq!(message.your_address, Ipv4Addr::UNSPECIFIED);
        assert!(!message.broadcast);
    }
}

#[test]
fn an_option_longer_than_255_bytes_is_split_and_joined_again() {
    // RFC 3396, section 5: a value of 600 bytes in parts of 255, 255 and 90.
    let mut written = Message::new(Kind::Ack, 1, HardwareAddress::default());
    let long: Vec<u8> = (0..600u16)
        .map(|at| u8::try_from(at % 251).expect("small"))
        .collect();
    written.options.insert(option::DOMAIN_SEARCH, long.clone());
    let bytes = written.bytes();
    assert_eq!(&bytes[243..245], &[119, 255]);
    assert_eq!(&bytes[243 + 257..243 + 259], &[119, 255]);
    assert_eq!(&bytes[243 + 514..243 + 516], &[119, 90]);
    let read = message::read(&bytes).expect("a message");
    assert_eq!(
        read.options.get(option::DOMAIN_SEARCH),
        Some(long.as_slice())
    );
}

#[test]
fn an_option_given_more_than_once_is_one_option_in_the_order_it_came() {
    // RFC 3396, section 7: the parts joined, in the order of their first
    // appearance; pads skipped wherever they are.
    let read = message::read(&handwritten(
        &[],
        &[],
        &[
            3, 4, 10, 0, 0, 1, 0, 0, 53, 1, 2, 6, 4, 9, 9, 9, 9, 3, 4, 10, 0, 0, 2,
        ],
    ))
    .expect("a message");
    assert_eq!(read.kind, Kind::Offer);
    assert_eq!(read.options.codes().collect::<Vec<_>>(), [3, 6]);
    assert_eq!(
        read.options.get(option::ROUTER),
        Some(&[10, 0, 0, 1, 10, 0, 0, 2][..])
    );
    assert_eq!(
        option::addresses(read.options.get(option::ROUTER).expect("routers")),
        Ok(vec![Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)])
    );
}

#[test]
fn the_overloaded_fields_are_read_after_the_options_the_boot_file_first() {
    // RFC 3396, section 6: the options field, then the boot file, then the
    // server name; option 15's parts joined across all three.
    let both = handwritten(
        &[15, 1, b'c', 255],
        &[15, 1, b'b', 56, 2, b'h', b'i'],
        &[52, 1, 3, 15, 1, b'a', 53, 1, 5, 255],
    );
    let read = message::read(&both).expect("a message");
    assert_eq!(read.options.get(option::DOMAIN_NAME), Some(&b"abc"[..]));
    assert_eq!(read.options.get(option::MESSAGE), Some(&b"hi"[..]));
    assert!(
        !read.options.contains(option::OVERLOAD),
        "the overload is framing"
    );

    let file = handwritten(&[15, 1, b'z'], &[12, 2, b'p', b'c'], &[52, 1, 1, 53, 1, 2]);
    let read = message::read(&file).expect("a message");
    assert_eq!(read.options.get(option::HOST_NAME), Some(&b"pc"[..]));
    assert!(
        !read.options.contains(option::DOMAIN_NAME),
        "the server name is a name"
    );

    let name = handwritten(&[15, 1, b'z'], &[12, 2, b'p', b'c'], &[52, 1, 2, 53, 1, 2]);
    let read = message::read(&name).expect("a message");
    assert_eq!(read.options.get(option::DOMAIN_NAME), Some(&b"z"[..]));
    assert!(
        !read.options.contains(option::HOST_NAME),
        "the boot file is a file"
    );

    // Without the overload, both fields are what they say and no options.
    let none = handwritten(&[15, 1, b'z'], &[12, 2, b'p', b'c'], &[53, 1, 2]);
    assert!(message::read(&none).expect("a message").options.is_empty());
}

#[test]
fn a_message_without_the_end_option_ends_where_its_bytes_do() {
    let read =
        message::read(&handwritten(&[], &[], &[53, 1, 6, 54, 4, 10, 0, 0, 9])).expect("a message");
    assert_eq!(read.kind, Kind::Nak);
    assert_eq!(
        read.options.server_identifier(),
        Some(Ok(Ipv4Addr::new(10, 0, 0, 9)))
    );
}

/// `bytes` refused as `expected`, which says `said`.
fn message_refused(bytes: &[u8], expected: Error, said: &str) {
    let error = message::read(bytes).expect_err("no message");
    assert_eq!(error, expected);
    assert_eq!(error.to_string(), said);
}

#[test]
fn every_way_bytes_are_no_message_is_refused_and_said() {
    let refused = message_refused;
    refused(
        &[0; 239],
        Error::Short(239),
        "239 bytes are shorter than a DHCP message's fixed part and cookie, 240",
    );
    let mut operation = handwritten(&[], &[], &[53, 1, 1]);
    operation[0] = 3;
    refused(
        &operation,
        Error::Operation(3),
        "the operation 3 is neither a request (1) nor a reply (2)",
    );
    for (kind, length) in [(6, 6), (1, 16)] {
        let mut hardware = handwritten(&[], &[], &[53, 1, 1]);
        hardware[1] = kind;
        hardware[2] = length;
        refused(
            &hardware,
            Error::Hardware { kind, length },
            &format!("hardware of type {kind} and {length} bytes is not Ethernet's (1, 6)"),
        );
    }
    let mut cookie = handwritten(&[], &[], &[53, 1, 1]);
    cookie[239] = 98;
    refused(
        &cookie,
        Error::Cookie,
        "the magic cookie (99, 130, 83, 99) is not after the fixed part",
    );
    refused(
        &handwritten(&[], &[], &[53, 1, 1, 12]),
        Error::Overrun {
            code: 12,
            field: Field::Options,
        },
        "option 12 runs past the end of the options field",
    );
    refused(
        &handwritten(&[], &[], &[53, 1, 1, 12, 3, b'a']),
        Error::Overrun {
            code: 12,
            field: Field::Options,
        },
        "option 12 runs past the end of the options field",
    );
    let mut file = handwritten(&[], &[], &[52, 1, 1, 53, 1, 1]);
    file[108 + 126] = 15;
    file[108 + 127] = 4;
    refused(
        &file,
        Error::Overrun {
            code: 15,
            field: Field::BootFile,
        },
        "option 15 runs past the end of the boot-file field",
    );
    let mut name = handwritten(&[], &[], &[52, 1, 2, 53, 1, 1]);
    name[44 + 63] = 15;
    refused(
        &name,
        Error::Overrun {
            code: 15,
            field: Field::ServerName,
        },
        "option 15 runs past the end of the server-name field",
    );
}

#[test]
fn a_message_whose_overload_or_type_is_amiss_is_refused_and_said() {
    let refused = message_refused;
    let overload = "the overload option (52) is not one byte of 1, 2 or 3 in the options field \
                    (RFC 2132, section 9.3)";
    refused(
        &handwritten(&[], &[], &[52, 1, 4, 53, 1, 1]),
        Error::Overload,
        overload,
    );
    refused(
        &handwritten(&[], &[], &[52, 2, 1, 1, 53, 1, 1]),
        Error::Overload,
        overload,
    );
    refused(
        &handwritten(&[], &[52, 1, 1], &[52, 1, 1, 53, 1, 1]),
        Error::Overload,
        overload,
    );
    refused(
        &handwritten(&[], &[], &[1, 4, 255, 255, 255, 0, 255]),
        Error::Untyped,
        "no message type (option 53): a BOOTP message, not a DHCP message",
    );
    let kind = "the message type (option 53) is not one byte of 1 to 9";
    refused(&handwritten(&[], &[], &[53, 1, 10]), Error::Kind, kind);
    refused(&handwritten(&[], &[], &[53, 1, 0]), Error::Kind, kind);
    refused(
        &handwritten(&[], &[], &[53, 1, 1, 53, 1, 1]),
        Error::Kind,
        kind,
    );
}

#[test]
fn every_message_type_is_its_code_and_its_name() {
    let kinds = [
        (Kind::Discover, 1, "DHCPDISCOVER"),
        (Kind::Offer, 2, "DHCPOFFER"),
        (Kind::Request, 3, "DHCPREQUEST"),
        (Kind::Decline, 4, "DHCPDECLINE"),
        (Kind::Ack, 5, "DHCPACK"),
        (Kind::Nak, 6, "DHCPNAK"),
        (Kind::Release, 7, "DHCPRELEASE"),
        (Kind::Inform, 8, "DHCPINFORM"),
        (Kind::ForceRenew, 9, "DHCPFORCERENEW"),
    ];
    for (kind, code, name) in kinds {
        assert_eq!(kind.code(), code);
        assert_eq!(Kind::of(code), Some(kind));
        assert_eq!(kind.to_string(), name);
    }
    assert_eq!(Kind::of(0), None);
    assert_eq!(Kind::of(10), None);
}

#[test]
fn a_card_s_address_is_said_in_six_pairs_of_hexadecimal_digits() {
    let card = HardwareAddress([0x02, 0x00, 0x5e, 0x0a, 0xbc, 0xff]);
    assert_eq!(card.to_string(), "02:00:5e:0a:bc:ff");
    assert_eq!(HardwareAddress::BROADCAST.to_string(), "ff:ff:ff:ff:ff:ff");
}

#[test]
fn options_are_set_replaced_taken_away_and_reordered() {
    let mut options = Options::new();
    assert!(options.is_empty());
    options.insert(option::ROUTER, vec![1, 1, 1, 1]);
    options.insert(option::HOST_NAME, b"pc".to_vec());
    options.insert(option::RAPID_COMMIT, Vec::new());
    options.insert(option::ROUTER, vec![2, 2, 2, 2]);
    assert_eq!(
        options.codes().collect::<Vec<_>>(),
        [3, 12, 80],
        "replaced in place"
    );
    assert_eq!(options.get(option::ROUTER), Some(&[2, 2, 2, 2][..]));
    assert!(options.rapid_commit());
    assert_eq!(options.len(), 3);
    options.reorder(&[2, 0, 1]);
    assert_eq!(options.codes().collect::<Vec<_>>(), [80, 3, 12]);
    assert_eq!(options.remove(option::ROUTER), Some(vec![2, 2, 2, 2]));
    assert_eq!(options.remove(option::ROUTER), None);
    assert!(!options.contains(option::ROUTER));
    assert_eq!(options.codes().collect::<Vec<_>>(), [80, 12]);
    assert_eq!(options.client_identifier(), None);
    options.insert(option::CLIENT_IDENTIFIER, vec![1, 9]);
    assert_eq!(options.client_identifier(), Some(&[1, 9][..]));
}

#[test]
fn an_address_option_is_read_and_a_malformed_one_says_its_code() {
    let mut options = Options::new();
    assert_eq!(options.server_identifier(), None);
    assert_eq!(options.requested_address(), None);
    options.insert(option::SERVER_IDENTIFIER, vec![192, 0, 2, 1]);
    options.insert(option::REQUESTED_ADDRESS, vec![192, 0, 2]);
    assert_eq!(
        options.server_identifier(),
        Some(Ok(Ipv4Addr::new(192, 0, 2, 1)))
    );
    let error = options
        .requested_address()
        .expect("present")
        .expect_err("three bytes");
    assert_eq!(error.code, option::REQUESTED_ADDRESS);
    assert_eq!(
        error.to_string(),
        "option 50 is malformed: not one address of four bytes"
    );
}

#[test]
#[should_panic(expected = "option 53 is the framing's or the message type, never set as an option")]
fn the_message_type_is_never_set_as_an_option() {
    Options::new().insert(option::MESSAGE_TYPE, vec![1]);
}

#[test]
#[should_panic(expected = "option 52 is the framing's or the message type, never set as an option")]
fn the_overload_is_never_set_as_an_option() {
    Options::new().insert(option::OVERLOAD, vec![1]);
}

#[test]
#[should_panic(expected = "[0, 0] is no permutation of 2 options")]
fn a_reorder_that_is_no_permutation_is_a_programming_error() {
    let mut options = Options::new();
    options.insert(option::ROUTER, vec![1, 1, 1, 1]);
    options.insert(option::HOST_NAME, b"pc".to_vec());
    options.reorder(&[0, 0]);
}

#[test]
fn the_ports_are_bootp_s() {
    assert_eq!((SERVER_PORT, CLIENT_PORT), (67, 68));
}

#[test]
fn the_fuzzer_s_seeds_are_messages_a_server_or_client_sends() {
    // Its runs start from messages the reader takes, of both ways.
    let seed = |name: &str| {
        let bytes = std::fs::read(format!(
            "{}/../../fuzz/corpus/read_dhcp4_message/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("a seed");
        message::read(&bytes).expect("a seed is a message")
    };
    assert_eq!(seed("discover.bin").kind, Kind::Discover);
    let ack = seed("ack.bin");
    assert_eq!(ack.kind, Kind::Ack);
    // Its options read too, so that a run reaches what reads them.
    let names = search::read(
        ack.options
            .get(option::DOMAIN_SEARCH)
            .expect("search domains"),
    )
    .expect("search domains");
    assert_eq!(names.len(), 2);
    let routes = option::classless_routes(
        ack.options
            .get(option::CLASSLESS_STATIC_ROUTE)
            .expect("classless routes"),
    )
    .expect("classless routes");
    assert_eq!(routes.len(), 2);
    let offer = seed("overloaded.bin");
    assert_eq!(offer.kind, Kind::Offer);
    assert!(offer.options.contains(option::ROUTER) && offer.options.contains(option::LEASE_TIME));
}

/// A message of any kind, fields and options a writer may set.
fn any_message() -> impl Strategy<Value = Message> {
    let options = proptest::collection::vec(
        (
            (1u8..=254).prop_filter("framing and the type", |code| {
                *code != option::OVERLOAD && *code != option::MESSAGE_TYPE
            }),
            proptest::collection::vec(any::<u8>(), 0..300),
        ),
        0..6,
    );
    (
        1u8..=9,
        any::<(u8, u32, u16, bool)>(),
        any::<[u32; 4]>(),
        any::<[u8; 6]>(),
        options,
    )
        .prop_map(
            |(code, (hops, transaction, seconds, broadcast), addresses, card, entries)| {
                let kind = Kind::of(code).expect("a code of 1 to 9");
                let mut message = Message::new(kind, transaction, HardwareAddress(card));
                message.hops = hops;
                message.seconds = seconds;
                message.broadcast = broadcast;
                message.client_address = Ipv4Addr::from(addresses[0]);
                message.your_address = Ipv4Addr::from(addresses[1]);
                message.server_address = Ipv4Addr::from(addresses[2]);
                message.relay_address = Ipv4Addr::from(addresses[3]);
                for (code, value) in entries {
                    message.options.insert(code, value);
                }
                message
            },
        )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_dhcp_message_written_reads_back_as_itself(written in any_message()) {
        prop_assert_eq!(message::read(&written.bytes()), Ok(written));
    }

    #[test]
    fn any_bytes_are_a_dhcp_message_or_refused(
        bytes in proptest::collection::vec(any::<u8>(), 0..600),
    ) {
        let _ = message::read(&bytes);
    }

    #[test]
    fn any_options_after_a_valid_head_are_a_dhcp_message_or_refused(
        tail in proptest::collection::vec(any::<u8>(), 0..400),
    ) {
        let mut bytes = handwritten(&[], &[], &[52, 1, 3]);
        bytes.extend_from_slice(&tail);
        if let Ok(read) = message::read(&bytes) {
            prop_assert!(!read.options.contains(option::MESSAGE_TYPE));
            prop_assert!(!read.options.contains(option::OVERLOAD));
            prop_assert!(!read.options.contains(option::PAD));
            prop_assert!(!read.options.contains(option::END));
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! EDNS (RFC 6891, decision 0271): the OPT pseudo-record's fields -- the
//! payload in its class, the extended response code, the version and the
//! DO bit in its TTL (sections 6.1.2 to 6.1.4) -- and its attributes, an
//! Extended DNS Error among them (RFC 8914); a message's one OPT, and the
//! root's alone.
//!
//! The oracle is the wire layout the RFCs give, written here byte by byte
//! -- never the crate's writer -- each refusal one equivalence class of
//! malformed input at its boundary; the round trip through a whole message
//! is a property.

mod common;

use atomos_dns::edns::{self, Attribute, Edns, Explanation};
use atomos_dns::message::{self, CLASS_IN, Data, Flags, Message, Record, TYPE_OPT};
use atomos_dns::name::Name;
use atomos_dns::{Error, Fault};
use proptest::collection::vec;
use proptest::prelude::*;

use common::name;

/// An OPT as RFC 6891 section 6.1.2 lays it out: `owner` as it is on the
/// wire, type 41, the payload in its class, `ttl` -- the extended code,
/// the version and the flags -- and `data` after its length.
fn opt(owner: &[u8], payload: u16, ttl: [u8; 4], data: &[u8]) -> Vec<u8> {
    let mut bytes = owner.to_vec();
    bytes.extend_from_slice(&TYPE_OPT.to_be_bytes());
    bytes.extend_from_slice(&payload.to_be_bytes());
    bytes.extend_from_slice(&ttl);
    bytes.extend_from_slice(&u16::try_from(data.len()).expect("short").to_be_bytes());
    bytes.extend_from_slice(data);
    bytes
}

/// A response of id 0x1234, flags QR, RD and RA, no question and
/// `additionals` laid out as they are.
fn response(additionals: &[Vec<u8>]) -> Vec<u8> {
    let count = u16::try_from(additionals.len()).expect("few");
    let mut bytes = vec![0x12, 0x34, 0x81, 0x80, 0, 0, 0, 0, 0, 0];
    bytes.extend_from_slice(&count.to_be_bytes());
    for additional in additionals {
        bytes.extend_from_slice(additional);
    }
    bytes
}

/// An attribute as section 6.1.2 lays it out: its code, the length of its
/// value, and the value.
fn attribute(code: u16, value: &[u8]) -> Vec<u8> {
    let mut bytes = code.to_be_bytes().to_vec();
    bytes.extend_from_slice(&u16::try_from(value.len()).expect("short").to_be_bytes());
    bytes.extend_from_slice(value);
    bytes
}

/// An OPT record owned by the root, of a payload of 1232 and nothing in
/// its TTL, whose data is `data`.
fn opt_record(data: &[u8]) -> Record {
    Record {
        name: Name::root(),
        class: 1232,
        ttl: 0,
        data: Data::Other {
            kind: TYPE_OPT,
            data: data.to_vec(),
        },
    }
}

/// An OPT read gives each field as it lies on the wire and its attributes
/// in their order, and written back is the record it was read from, byte
/// for byte; the Z bits are read as nothing. Technique: equivalence
/// classes of the TTL -- an extended code with DO, a version alone, Z
/// alone -- and of the attributes -- a value, an empty value, an Extended
/// DNS Error. Oracle: RFC 6891 sections 6.1.2 (class the payload; the
/// attributes' layout), 6.1.3 (TTL: EXTENDED-RCODE, VERSION, DO, Z) and
/// 6.1.4 (Z "ignored by receivers"), laid out here byte by byte.
#[test]
fn an_opt_is_read_field_by_field_and_written_back_as_it_was() {
    let cookie = [1, 2, 3, 4, 5, 6, 7, 8];
    let error = [&[0, 6][..], b"bogus"].concat();
    let data = [
        attribute(10, &cookie),
        attribute(12, &[]),
        attribute(edns::EXTENDED_ERROR, &error),
    ]
    .concat();
    let bytes = response(&[opt(b"\x00", 1232, [1, 0, 0x80, 0], &data)]);
    let read = message::read(&bytes).expect("a message");
    let said = Edns::of(&read).expect("an OPT").expect("one OPT");
    assert_eq!(
        said,
        Edns {
            payload: 1232,
            extended_rcode: 1,
            version: 0,
            dnssec_ok: true,
            attributes: vec![
                Attribute {
                    code: 10,
                    value: cookie.to_vec(),
                },
                Attribute {
                    code: 12,
                    value: Vec::new(),
                },
                Attribute {
                    code: 15,
                    value: error,
                },
            ],
        }
    );
    let written = said.record().expect("written");
    assert_eq!(written, read.additionals[0]);
    let again = Message {
        additionals: vec![written],
        ..read
    };
    assert_eq!(again.bytes(), Ok(bytes), "byte for byte");
    for (ttl, version, dnssec_ok) in [([0, 1, 0, 0], 1, false), ([0, 0, 0x40, 0x01], 0, false)] {
        let read = message::read(&response(&[opt(b"\x00", 512, ttl, &[])])).expect("a message");
        let said = Edns::of(&read).expect("an OPT").expect("one OPT");
        assert_eq!(
            (said.extended_rcode, said.version, said.dnssec_ok),
            (0, version, dnssec_ok),
            "{ttl:?}"
        );
        assert_eq!(said.attributes, Vec::<atomos_dns::edns::Attribute>::new());
    }
}

/// A message of two OPTs is refused, whoever owns them. Technique:
/// equivalence classes -- two owned by the root, one by the root and one by
/// another name. Oracle: RFC 6891 section 6.1.1 ("If a query message with
/// more than one OPT RR is received, a FORMERR (RCODE=1) MUST be
/// returned").
#[test]
fn a_message_of_two_opts_is_refused() {
    let root = opt(b"\x00", 1232, [0; 4], &[]);
    let other = opt(b"\x07example\x00", 1232, [0; 4], &[]);
    for pair in [[root.clone(), root.clone()], [other, root]] {
        let read = message::read(&response(&pair)).expect("a message");
        assert_eq!(Edns::of(&read), Err(Error::new(0, Fault::OptTwice)));
    }
}

/// A message of no OPT, or of one owned by another name than the root,
/// says nothing of EDNS; a record of another type is no OPT. Technique:
/// equivalence classes of the additional section. Oracle: RFC 6891 section
/// 6.1.2 (the OPT's NAME "MUST be 0 (root domain)").
#[test]
fn an_opt_owned_by_another_name_than_the_root_is_no_edns() {
    let owned = opt(b"\x07example\x00", 1232, [0; 4], &[]);
    let read = message::read(&response(&[owned])).expect("a message");
    assert_eq!(Edns::of(&read), Ok(None));
    let none = message::read(&response(&[])).expect("a message");
    assert_eq!(Edns::of(&none), Ok(None));
    let address = Record {
        name: name("example"),
        class: CLASS_IN,
        ttl: 60,
        data: Data::Address4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    };
    assert_eq!(Edns::read(&address), Err(Error::new(0, Fault::NoOpt)));
}

/// An attribute whose code, length or value its OPT's data does not hold
/// whole is refused at the attribute's first byte, read alone and in a
/// message alike. Technique: boundary values -- cut within the code and
/// length, within the value, by one byte, after a whole attribute.
/// Oracle: RFC 6891 section 6.1.2's layout: four octets, then
/// OPTION-LENGTH octets.
#[test]
fn an_attribute_cut_short_is_refused_where_it_begins() {
    let whole = attribute(12, &[]);
    for (data, at) in [
        (vec![0, 10, 0], 0),
        (vec![0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7], 0),
        ([&whole[..], &[0, 10]].concat(), 4),
        ([&whole[..], &[0, 10, 0, 2, 9]].concat(), 4),
    ] {
        let refused = Error::new(at, Fault::AttributePastData);
        assert_eq!(Edns::read(&opt_record(&data)), Err(refused), "{data:?}");
        let read = message::read(&response(&[opt(b"\x00", 1232, [0; 4], &data)]))
            .expect("a message: the OPT's data is its bytes");
        assert_eq!(Edns::of(&read), Err(refused), "{data:?}");
    }
}

/// The response code is twelve bits: the OPT's eight above the header's
/// four. Technique: boundary values -- no extended code, the first
/// extended code (BADVERS), every bit set. Oracle: RFC 6891 section 6.1.3
/// ("the upper 8 bits of extended 12-bit RCODE") and section 9 (BADVERS
/// is 16).
#[test]
fn the_response_code_is_the_opt_s_eight_bits_above_the_header_s_four() {
    let with = |extended_rcode| Edns {
        payload: 1232,
        extended_rcode,
        version: 0,
        dnssec_ok: false,
        attributes: Vec::new(),
    };
    let header = |rcode| Flags::default().with_rcode(rcode);
    assert_eq!(with(1).rcode(header(0)), 16, "BADVERS");
    assert_eq!(with(0).rcode(header(message::RCODE_NXDOMAIN)), 3);
    assert_eq!(with(1).rcode(header(7)), 23);
    assert_eq!(with(0xFF).rcode(header(0x0F)), 0x0FFF);
}

/// A message's whole response code is its OPT's bits above its header's:
/// BADVERS where the header says NOERROR; the header's alone where there
/// is no OPT, or where its OPTs do not read. Technique: equivalence
/// classes of the additional section -- one OPT, none, two. Oracle: RFC
/// 6891 sections 6.1.1 (one OPT) and 6.1.3, and section 9 (BADVERS is 16).
#[test]
fn a_message_s_response_code_is_its_opt_s_bits_above_its_header_s() {
    let with = |rcode: u8, additionals: &[Vec<u8>]| {
        let mut bytes = response(additionals);
        bytes[3] |= rcode;
        message::read(&bytes).expect("a message")
    };
    let badvers = opt(b"\x00", 1232, [1, 0, 0, 0], &[]);
    assert_eq!(
        edns::response_code(&with(0, std::slice::from_ref(&badvers))),
        edns::RCODE_BADVERS
    );
    assert_eq!(edns::response_code(&with(message::RCODE_NXDOMAIN, &[])), 3);
    assert_eq!(
        edns::response_code(&with(message::RCODE_SERVFAIL, &[badvers.clone(), badvers])),
        2
    );
}

/// An Extended DNS Error is read from its attribute and written to it: the
/// info code, then the text in UTF-8, empty or not; the Extended DNS
/// Errors of an OPT are its attributes of code 15 alone, in their order.
/// Technique: equivalence classes -- with text and without, among other
/// attributes. Oracle: RFC 8914 section 2's layout (OPTION-CODE 15,
/// INFO-CODE, EXTRA-TEXT "may be zero octets") and section 4.7 (info code
/// 6, "DNSSEC Bogus").
#[test]
fn an_extended_dns_error_is_its_info_code_and_its_text() {
    let bogus = Explanation {
        info_code: 6,
        text: "DNSSEC Bogus: no signature over example. A".to_owned(),
    };
    let written = bogus.attribute();
    assert_eq!(
        written,
        Attribute {
            code: 15,
            value: [&[0, 6][..], b"DNSSEC Bogus: no signature over example. A"].concat(),
        }
    );
    assert_eq!(Explanation::read(&written), Ok(bogus.clone()));
    let unreachable = Attribute {
        code: edns::EXTENDED_ERROR,
        value: vec![0, 22],
    };
    let said = Edns {
        payload: 1232,
        extended_rcode: 0,
        version: 0,
        dnssec_ok: false,
        attributes: vec![
            Attribute {
                code: 10,
                value: vec![0; 8],
            },
            written,
            unreachable,
        ],
    };
    assert_eq!(
        said.explanations(),
        Ok(vec![
            bogus,
            Explanation {
                info_code: 22,
                text: String::new(),
            },
        ])
    );
}

/// An Extended DNS Error shorter than its info code is refused at its
/// first byte, and one whose text is no UTF-8 at the byte of the value
/// where its UTF-8 breaks. Technique: boundary values -- no byte, one byte
/// -- and equivalence classes of text -- a byte no UTF-8 begins with, a
/// character cut short. Oracle: RFC 8914 section 2 (INFO-CODE 16 bits;
/// EXTRA-TEXT "UTF-8-encoded").
#[test]
fn an_extended_dns_error_cut_short_or_of_text_no_utf_8_is_refused() {
    let of = |value: &[u8]| {
        Explanation::read(&Attribute {
            code: edns::EXTENDED_ERROR,
            value: value.to_vec(),
        })
    };
    for short in [&[][..], &[6]] {
        assert_eq!(
            of(short),
            Err(Error::new(0, Fault::AttributePastData)),
            "{short:?}"
        );
    }
    assert_eq!(
        of(&[0, 6, b'o', b'k', 0xFF]),
        Err(Error::new(4, Fault::TextNotUtf8))
    );
    assert_eq!(of(&[0, 6, 0xC3]), Err(Error::new(2, Fault::TextNotUtf8)));
    let said = Edns {
        payload: 1232,
        extended_rcode: 0,
        version: 0,
        dnssec_ok: false,
        attributes: vec![Attribute {
            code: edns::EXTENDED_ERROR,
            value: vec![6],
        }],
    };
    assert_eq!(
        said.explanations(),
        Err(Error::new(0, Fault::AttributePastData))
    );
}

/// An attribute whose value is longer than its length can say is refused
/// by the writer at the byte of the data where it would begin. Technique:
/// boundary value -- 65,536 bytes, one more than two octets say, after an
/// attribute of six bytes. Oracle: RFC 6891 section 6.1.2 (OPTION-LENGTH
/// two octets).
#[test]
fn an_attribute_longer_than_its_length_can_say_is_refused_by_the_writer() {
    let with = |length: usize| Edns {
        payload: 1232,
        extended_rcode: 0,
        version: 0,
        dnssec_ok: false,
        attributes: vec![
            Attribute {
                code: 12,
                value: vec![0; 2],
            },
            Attribute {
                code: 12,
                value: vec![0; length],
            },
        ],
    };
    assert_eq!(
        with(65_536).record(),
        Err(Error::new(6, Fault::DataTooLong))
    );
}

/// Any EDNS: a payload, an extended code, a version, DO and up to four
/// attributes of up to 40 bytes each.
fn any_edns() -> impl Strategy<Value = Edns> {
    (
        any::<(u16, u8, u8, bool)>(),
        vec((any::<u16>(), vec(any::<u8>(), 0..=40)), 0..=4),
    )
        .prop_map(
            |((payload, extended_rcode, version, dnssec_ok), attributes)| Edns {
                payload,
                extended_rcode,
                version,
                dnssec_ok,
                attributes: attributes
                    .into_iter()
                    .map(|(code, value)| Attribute { code, value })
                    .collect(),
            },
        )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Every EDNS written as its record reads back as itself through a
    /// whole message: its bytes, the message's reader and [`Edns::of`].
    /// Technique: property-based over any fields and attributes. Oracle:
    /// the round trip -- RFC 6891 section 6.1.2's layout written and read.
    #[test]
    fn every_edns_written_reads_back_as_itself_through_a_message(said in any_edns()) {
        let record = said.record().expect("written");
        let bytes = Message {
            id: 7,
            additionals: vec![record],
            ..Message::default()
        }
        .bytes()
        .expect("a message");
        let read = message::read(&bytes).expect("read");
        prop_assert_eq!(Edns::of(&read), Ok(Some(said)));
    }
}

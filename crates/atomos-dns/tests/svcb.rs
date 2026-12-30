// SPDX-License-Identifier: Apache-2.0

//! A service binding's parameters (decision 0271; RFC 9460 section 2.2):
//! RFC 9460's own test vectors read as what their figures say and made
//! again as the same bytes; each rule of the reader and the writer broken
//! once, refused with its fault at its byte; and over generated input,
//! parameters made read back as themselves and any bytes read or refused,
//! never a panic.
//!
//! Technique: example-based against the RFC's vectors, one refusal per
//! rule, and property-based with proptest. Oracle: RFC 9460's Appendix D,
//! sections 2.2, 7 and 8, and the round trip.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use atomos_dns::name;
use atomos_dns::svcb::{self, ALPN, MANDATORY, NO_DEFAULT_ALPN, Param, Params};
use atomos_dns::{Error, Fault};
use proptest::collection::vec;
use proptest::prelude::*;

/// What follows an SVCB record's priority and target in its data `rdata`:
/// its service parameters.
fn after_target(rdata: &[u8]) -> &[u8] {
    let (_, after) = name::read(rdata, 2, 0).expect("a target");
    &rdata[after..]
}

/// The parameters `params` are, which break no rule.
fn made(params: impl IntoIterator<Item = Param>) -> Params {
    Params::new(params).expect("parameters that break no rule")
}

/// The fault `input` is refused for, and its byte.
fn refused_at(input: &[u8]) -> (Fault, usize) {
    let error = svcb::read(input).expect_err("refused");
    (error.fault, error.at)
}

#[test]
fn rfc_9460_s_service_mode_vectors_are_read_as_their_figures_say() {
    // RFC 9460 Appendix D.2, Figures 3 to 10: each record's data, its
    // parameters after its priority and target.
    let vectors: [(&[u8], Vec<Param>); 8] = [
        (b"\x00\x01\x00", Vec::new()),
        (
            b"\x00\x10\x03foo\x07example\x03com\x00\x00\x03\x00\x02\x00\x35",
            vec![Param::Port(53)],
        ),
        (
            b"\x00\x01\x03foo\x07example\x03com\x00\x02\x9b\x00\x05hello",
            vec![Param::Other {
                key: 667,
                value: b"hello".to_vec(),
            }],
        ),
        (
            b"\x00\x01\x03foo\x07example\x03com\x00\x02\x9b\x00\x09hello\xd2qoo",
            vec![Param::Other {
                key: 667,
                value: b"hello\xd2qoo".to_vec(),
            }],
        ),
        (
            b"\x00\x01\x03foo\x07example\x03com\x00\x00\x06\x00\x20\
              \x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\
              \x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x53\x00\x01",
            vec![Param::Ipv6Hint(vec![
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0x53, 1),
            ])],
        ),
        (
            b"\x00\x01\x07example\x03com\x00\x00\x06\x00\x10\
              \x20\x01\x0d\xb8\x01\x22\x03\x44\x00\x00\x00\x00\xc0\x00\x02\x21",
            vec![Param::Ipv6Hint(vec![Ipv6Addr::new(
                0x2001, 0xdb8, 0x122, 0x344, 0, 0, 0xc000, 0x0221,
            )])],
        ),
        (
            b"\x00\x10\x03foo\x07example\x03org\x00\
              \x00\x00\x00\x04\x00\x01\x00\x04\
              \x00\x01\x00\x09\x02h2\x05h3-19\
              \x00\x04\x00\x04\xc0\x00\x02\x01",
            vec![
                Param::Ipv4Hint(vec![Ipv4Addr::new(192, 0, 2, 1)]),
                Param::Alpn(vec![b"h2".to_vec(), b"h3-19".to_vec()]),
                Param::Mandatory(vec![ALPN, svcb::IPV4_HINT]),
            ],
        ),
        (
            b"\x00\x10\x03foo\x07example\x03org\x00\x00\x01\x00\x0c\x08f\\oo,bar\x02h2",
            vec![Param::Alpn(vec![b"f\\oo,bar".to_vec(), b"h2".to_vec()])],
        ),
    ];
    for (rdata, params) in vectors {
        let wire = after_target(rdata);
        let read = svcb::read(wire).expect("parameters");
        let expected = made(params);
        assert_eq!(read, expected, "{wire:02x?}");
        assert_eq!(expected.wire(), wire, "written in the keys' order");
    }
}

#[test]
fn a_parameter_is_found_by_its_key_and_the_rest_in_their_order() {
    let params = made([
        Param::Port(853),
        Param::Alpn(vec![b"dot".to_vec()]),
        Param::DohPath("/dns-query{?dns}".to_owned()),
    ]);
    assert_eq!(params.get(svcb::PORT), Some(&Param::Port(853)));
    assert_eq!(params.get(svcb::ECH), None);
    let keys: Vec<u16> = params.iter().map(Param::key).collect();
    assert_eq!(keys, [ALPN, svcb::PORT, svcb::DOH_PATH]);
    assert!(Params::default().is_empty() && Params::default().wire().is_empty());
    assert!(!params.is_empty());
}

#[test]
fn a_parameter_cut_short_or_out_of_order_is_refused_where_it_breaks() {
    // RFC 9460 section 2.2: the end within a parameter, and keys not
    // strictly increasing -- Figure 11's key repeated among them.
    let cases: [(&[u8], Fault, usize); 4] = [
        (b"\x00\x03\x00", Fault::ParamPastEnd, 0),
        (b"\x00\x03\x00\x02\x00", Fault::ParamPastEnd, 4),
        (
            b"\x00\x7b\x00\x03abc\x00\x7b\x00\x03def",
            Fault::KeysNotIncreasing,
            7,
        ),
        (
            b"\x00\x03\x00\x02\x00\x35\x00\x01\x00\x03\x02h2",
            Fault::KeysNotIncreasing,
            6,
        ),
    ];
    for (input, fault, at) in cases {
        assert_eq!(refused_at(input), (fault, at), "{input:02x?}");
    }
}

#[test]
fn a_value_not_of_its_key_s_form_is_refused_at_its_value() {
    // RFC 9460 Figures 12 and 13, and the lengths sections 7 and 8 give.
    let length = Fault::ParamValueLength;
    let cases: [(&[u8], Fault, usize); 13] = [
        (b"\x00\x00\x00\x00", length, 4),
        (b"\x00\x00\x00\x03\x00\x01\x00", length, 4),
        (b"\x00\x01\x00\x00", length, 4),
        (b"\x00\x03\x00\x00", length, 4),
        (b"\x00\x03\x00\x03\x00\x35\x00", length, 4),
        (b"\x00\x04\x00\x00", length, 4),
        (b"\x00\x04\x00\x05\xc0\x00\x02\x01\x00", length, 4),
        (b"\x00\x06\x00\x00", length, 4),
        (
            b"\x00\x06\x00\x0f\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            length,
            4,
        ),
        (b"\x00\x01\x00\x03\x02h2\x00\x02\x00\x03abc", length, 11),
        (b"\x00\x01\x00\x04\x02h2\x00", Fault::AlpnIdEmpty, 7),
        (b"\x00\x01\x00\x03\x03h2", Fault::AlpnIdPastValue, 4),
        (b"\x00\x07\x00\x04/a\xffb", Fault::PathNotUtf8, 6),
    ];
    for (input, fault, at) in cases {
        assert_eq!(refused_at(input), (fault, at), "{input:02x?}");
    }
}

#[test]
fn parameters_that_do_not_agree_are_refused() {
    // RFC 9460 Figures 14 to 16, section 8, and section 7.1.1's
    // no-default-alpn, which needs alpn beside it.
    let cases: [(&[u8], Fault, usize); 5] = [
        (b"\x00\x00\x00\x02\x00\x7b", Fault::MandatoryKeyAbsent, 4),
        (
            b"\x00\x00\x00\x04\x00\x01\x00\x03\x00\x01\x00\x03\x02h2",
            Fault::MandatoryKeyAbsent,
            6,
        ),
        (b"\x00\x00\x00\x02\x00\x00", Fault::MandatoryListsItself, 4),
        (
            b"\x00\x00\x00\x04\x00\x7b\x00\x7b\x00\x7b\x00\x03abc",
            Fault::MandatoryNotIncreasing,
            6,
        ),
        (
            b"\x00\x02\x00\x00\x00\x03\x00\x02\x01\xbb",
            Fault::NoDefaultAlpnAlone,
            0,
        ),
    ];
    for (input, fault, at) in cases {
        assert_eq!(refused_at(input), (fault, at), "{input:02x?}");
    }
    assert_eq!(
        Error::new(4, Fault::MandatoryKeyAbsent).to_string(),
        "a mandatory key with no parameter of its own at byte 4"
    );
}

#[test]
fn what_no_parameters_carry_is_refused_by_the_writer() {
    assert_eq!(
        Params::new([Param::Port(53), Param::Ech(vec![0; 65_536])]),
        Err(Error::new(6, Fault::ParamTooLong)),
        "a value past its two bytes of length, written after the port"
    );
    assert_eq!(
        Params::new([Param::Alpn(vec![b"h2".to_vec(), vec![b'a'; 256]])]),
        Err(Error::new(7, Fault::AlpnIdTooLong))
    );
    assert_eq!(
        Params::new([Param::Port(1), Param::Port(2)]),
        Err(Error::new(6, Fault::KeysNotIncreasing))
    );
    assert_eq!(
        Params::new([Param::NoDefaultAlpn]),
        Err(Error::new(0, Fault::NoDefaultAlpnAlone))
    );
    let typed = made([Param::Other {
        key: svcb::PORT,
        value: vec![0, 53],
    }]);
    assert_eq!(
        typed,
        made([Param::Port(53)]),
        "a typed key read as its type"
    );
}

/// Any parameter of the keys the crate reads, and of others, each within
/// its key's form.
fn svc_param() -> impl Strategy<Value = Param> {
    prop_oneof![
        vec(vec(any::<u8>(), 1..=12), 1..=4).prop_map(Param::Alpn),
        Just(Param::NoDefaultAlpn),
        any::<u16>().prop_map(Param::Port),
        vec(any::<u32>().prop_map(Ipv4Addr::from), 1..=4).prop_map(Param::Ipv4Hint),
        vec(any::<u8>(), 0..=24).prop_map(Param::Ech),
        vec(any::<u128>().prop_map(Ipv6Addr::from), 1..=3).prop_map(Param::Ipv6Hint),
        vec(any::<char>(), 0..=16)
            .prop_map(|characters| Param::DohPath(characters.into_iter().collect())),
        (8_u16.., vec(any::<u8>(), 0..=24)).prop_map(|(key, value)| Param::Other { key, value }),
    ]
}

/// Parameters that agree: one of each key, no-default-alpn only beside
/// alpn, and a mandatory list of some of the keys there.
fn svc_params() -> impl Strategy<Value = Params> {
    (vec(svc_param(), 0..=6), vec(any::<bool>(), 8)).prop_map(|(params, listed)| {
        let mut by_key = BTreeMap::new();
        for param in params {
            by_key.insert(param.key(), param);
        }
        if !by_key.contains_key(&ALPN) {
            by_key.remove(&NO_DEFAULT_ALPN);
        }
        let keys: Vec<u16> = by_key
            .keys()
            .zip(listed)
            .filter(|(_, listed)| *listed)
            .map(|(key, _)| *key)
            .collect();
        if !keys.is_empty() {
            by_key.insert(MANDATORY, Param::Mandatory(keys));
        }
        made(by_key.into_values().rev())
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn parameters_made_read_back_as_themselves(params in svc_params()) {
        prop_assert_eq!(svcb::read(params.wire()), Ok(params.clone()));
        prop_assert_eq!(Params::new(params.iter().cloned()), Ok(params));
    }

    #[test]
    fn any_bytes_are_parameters_or_refused(bytes in vec(any::<u8>(), 0..=64)) {
        if let Ok(read) = svcb::read(&bytes) {
            prop_assert_eq!(read.wire(), &bytes[..]);
        }
    }

    #[test]
    fn any_keys_and_values_framed_are_parameters_that_write_back_or_refused(
        pairs in vec((0_u16..=9, vec(any::<u8>(), 0..=10)), 0..=5),
    ) {
        let mut bytes = Vec::new();
        for (key, value) in &pairs {
            bytes.extend_from_slice(&key.to_be_bytes());
            bytes.extend_from_slice(&u16::try_from(value.len()).expect("short").to_be_bytes());
            bytes.extend_from_slice(value);
        }
        if let Ok(read) = svcb::read(&bytes) {
            prop_assert_eq!(read.wire(), &bytes[..]);
            prop_assert_eq!(Params::new(read.iter().cloned()), Ok(read));
        }
    }
}

#[test]
fn parameters_are_shown_as_their_list_and_walked_in_their_key_s_order() {
    let params = made([Param::Port(853), Param::Alpn(vec![b"dot".to_vec()])]);
    assert_eq!(
        format!("{params:?}"),
        "Params([Alpn([[100, 111, 116]]), Port(853)])"
    );
    let mut walked = Vec::new();
    for param in &params {
        walked.push(param.clone());
    }
    assert_eq!(walked, params.iter().cloned().collect::<Vec<_>>());
}

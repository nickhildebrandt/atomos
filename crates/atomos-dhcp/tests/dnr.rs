// SPDX-License-Identifier: Apache-2.0

//! The network's encrypted resolvers as option 162 names them (RFC 9463
//! section 5.1): RFC 9463's own name, a router's resolver written byte for
//! byte, ADN-only mode, each rule of section 3.1.8 and the format broken
//! once and refused with its fault at its byte, and the fuzzer's seeds;
//! then over generated input, instances written read back as themselves
//! and any bytes read or refused, never a panic.
//!
//! Technique: example-based against the RFC's figures, one refusal per
//! rule, and property-based with proptest. Oracle: RFC 9463 sections
//! 3.1.8 and 5.1, RFC 9460 section 2.2, and the round trip.

use std::net::Ipv4Addr;

use atomos_dhcp::dnr::{self, Error, Fault, Instance};
use atomos_dhcp::option::ENCRYPTED_DNS;
use atomos_dns::name::Name;
use atomos_dns::svcb::{self, Param, Params};
use atomos_testkit::golden;
use proptest::collection::vec;
use proptest::prelude::*;

/// The name `text` writes, which is one.
fn adn_of(text: &str) -> Name {
    text.parse().expect("a name")
}

/// The instance naming the resolver `name` alone, of `priority` (ADN-only
/// mode, RFC 9463 section 3.1.6): its parts written as option 162 carries
/// them, and read.
fn named_alone(priority: u16, name: &Name) -> Instance {
    let wire = name.wire();
    let length = u16::try_from(wire.len() + 3).expect("a short name");
    let value = [
        &length.to_be_bytes()[..],
        &priority.to_be_bytes(),
        &[u8::try_from(wire.len()).expect("a short name")],
        wire,
    ]
    .concat();
    let mut read = dnr::read(&value).expect("an instance");
    assert_eq!(read.len(), 1, "{value:02x?}");
    read.remove(0)
}

/// Service parameters that say DNS over TLS: `alpn=dot`.
fn alpn_dot() -> Params {
    Params::new([Param::Alpn(vec![b"dot".to_vec()])]).expect("parameters")
}

/// The fault option 162's `value` is refused for, and its byte.
fn dnr_refused_at(value: &[u8]) -> (Fault, usize) {
    let error = dnr::read(value).expect_err("refused");
    (error.fault, error.at)
}

#[test]
fn the_option_s_code_is_iana_s() {
    // RFC 9463 section 9.2: OPTION_V4_DNR.
    assert_eq!(ENCRYPTED_DNS, 162);
}

#[test]
fn rfc_9463_s_name_alone_is_an_adn_only_instance_of_three_bytes_more() {
    // Figure 2's "doh1.example.com.", 18 bytes; section 5.1: an instance of
    // a name alone says a length of the name's and 3.
    let name = b"\x04doh1\x07example\x03com\x00";
    let value = [&[0x00, 18 + 3, 0x00, 0x01, 18][..], name].concat();
    let read = dnr::read(&value).expect("an instance");
    let [instance] = read.as_slice() else {
        panic!("one instance: {read:?}");
    };
    assert_eq!(instance.priority(), 1);
    assert_eq!(instance.name(), &adn_of("doh1.example.com"));
    assert!(instance.is_name_only());
    assert_eq!(instance.addresses(), &[] as &[Ipv4Addr]);
    assert_eq!(instance.parameters(), None);
    assert_eq!(dnr::bytes(&read), value);
}

#[test]
fn a_router_s_own_resolver_is_written_byte_for_byte_and_read_back() {
    let instance = Instance::new(
        1,
        adn_of("router.home.arpa"),
        vec![Ipv4Addr::new(192, 168, 1, 1)],
        alpn_dot(),
    )
    .expect("an instance");
    let value = [
        &[0x00, 0x22, 0x00, 0x01, 18][..],
        b"\x06router\x04home\x04arpa\x00",
        &[4, 192, 168, 1, 1],
        b"\x00\x01\x00\x04\x03dot",
    ]
    .concat();
    assert_eq!(dnr::bytes(std::slice::from_ref(&instance)), value);
    let read = dnr::read(&value).expect("an instance");
    assert_eq!(read, [instance]);
    assert_eq!(read[0].priority(), 1);
    assert_eq!(read[0].name(), &adn_of("ROUTER.home.arpa"));
    assert_eq!(read[0].addresses(), [Ipv4Addr::new(192, 168, 1, 1)]);
    assert_eq!(read[0].parameters(), Some(&alpn_dot()));
    assert!(!read[0].is_name_only());
}

#[test]
fn an_option_cut_short_or_of_no_instance_is_refused_where_it_breaks() {
    let cases: [(&[u8], Fault, usize); 6] = [
        (b"", Fault::Empty, 0),
        (b"\x00", Fault::InstancePastEnd, 0),
        (b"\x00\x05\x00\x01", Fault::InstancePastEnd, 0),
        (b"\x00\x01\x00", Fault::FieldPastInstance, 3),
        (b"\x00\x04\x00\x01\x05\x03", Fault::FieldPastInstance, 5),
        (
            b"\x00\x0b\x00\x01\x03\x01a\x00\x08\xc0\xa8\x01\x01",
            Fault::FieldPastInstance,
            9,
        ),
    ];
    for (value, fault, at) in cases {
        assert_eq!(dnr_refused_at(value), (fault, at), "{value:02x?}");
    }
    let second_cut = [&b"\x00\x06\x00\x01\x03\x01a\x00"[..], b"\x00"].concat();
    assert_eq!(
        dnr::read(&second_cut),
        Err(Error::new(8, Fault::InstancePastEnd)),
        "a second instance cut within its length"
    );
}

#[test]
fn a_name_that_is_none_or_not_whole_is_refused() {
    // RFC 9463 section 3.1.8: an ADN present, as RFC 8415 section 10
    // writes it -- uncompressed.
    let cases: [(&[u8], Fault, usize); 6] = [
        (b"\x00\x03\x00\x01\x00", Fault::NoName, 4),
        // The root, which no certificate is for.
        (b"\x00\x04\x00\x01\x01\x00", Fault::NoName, 4),
        (
            b"\x00\x05\x00\x01\x02\x03a",
            Fault::Name(atomos_dns::Error::new(0, atomos_dns::Fault::LabelPastEnd)),
            5,
        ),
        (
            b"\x00\x06\x00\x01\x03\x02ab",
            Fault::Name(atomos_dns::Error::new(3, atomos_dns::Fault::NamePastEnd)),
            8,
        ),
        (
            b"\x00\x08\x00\x01\x05\x01a\xc0\x00\x00",
            Fault::NameCompressed,
            7,
        ),
        (
            b"\x00\x07\x00\x01\x04\x01a\x00\x00",
            Fault::NameNotFilled,
            8,
        ),
    ];
    for (value, fault, at) in cases {
        assert_eq!(dnr_refused_at(value), (fault, at), "{value:02x?}");
    }
}

#[test]
fn more_than_a_name_without_an_address_or_with_hints_is_refused() {
    // RFC 9463 section 3.1.8: an address or more, parameters as RFC 9460
    // section 2.2 writes them, and neither ipv4hint nor ipv6hint.
    let named = b"\x00\x01\x03\x01a\x00";
    let instance = |rest: &[u8]| {
        let length = u16::try_from(named.len() + rest.len()).expect("short");
        [&length.to_be_bytes()[..], named, rest].concat()
    };
    let address = b"\x04\xc0\xa8\x01\x01";
    let cases = [
        (instance(b"\x00"), Fault::NoAddress, 8),
        (instance(b"\x03\xc0\xa8\x01"), Fault::AddressLength, 8),
        (
            instance(&[&address[..], b"\x00\x03\x00"].concat()),
            Fault::Parameters(atomos_dns::Error::new(0, atomos_dns::Fault::ParamPastEnd)),
            13,
        ),
        (
            instance(&[&address[..], b"\x00\x04\x00\x04\xc0\xa8\x01\x01"].concat()),
            Fault::AddressHint,
            13,
        ),
        (
            instance(&[&address[..], b"\x00\x06\x00\x10", &[0x20; 16]].concat()),
            Fault::AddressHint,
            13,
        ),
    ];
    for (value, fault, at) in cases {
        assert_eq!(dnr_refused_at(&value), (fault, at), "{value:02x?}");
    }
    assert_eq!(
        Error::new(8, Fault::NoAddress).to_string(),
        "no address at byte 8"
    );
}

#[test]
fn an_instance_is_made_only_as_option_162_carries_it() {
    let name = adn_of("dot.example");
    let one = vec![Ipv4Addr::new(192, 0, 2, 1)];
    assert_eq!(
        Instance::new(1, Name::root(), one.clone(), alpn_dot()),
        Err(Fault::NoName),
        "the root"
    );
    assert_eq!(
        Instance::new(1, name.clone(), Vec::new(), alpn_dot()),
        Err(Fault::NoAddress)
    );
    let hinted = Params::new([Param::Ipv4Hint(one.clone())]).expect("parameters");
    assert_eq!(
        Instance::new(1, name.clone(), one.clone(), hinted),
        Err(Fault::AddressHint)
    );
    let many = vec![Ipv4Addr::new(192, 0, 2, 1); 64];
    assert_eq!(
        Instance::new(1, name.clone(), many, alpn_dot()),
        Err(Fault::TooLong),
        "64 addresses, past their length byte"
    );
    let most = vec![Ipv4Addr::new(192, 0, 2, 1); 63];
    assert!(Instance::new(1, name.clone(), most, alpn_dot()).is_ok());
    let large = Params::new([Param::Other {
        key: 65_280,
        value: vec![0; 65_530],
    }])
    .expect("parameters");
    assert_eq!(
        Instance::new(1, name, one, large),
        Err(Fault::TooLong),
        "past the instance's two bytes of length"
    );
}

#[test]
fn the_fuzzer_s_seeds_are_written_as_they_are_read() {
    let router = Instance::new(
        1,
        adn_of("router.home.arpa"),
        vec![Ipv4Addr::new(192, 168, 1, 1)],
        alpn_dot(),
    )
    .expect("an instance");
    let name_only = named_alone(1, &adn_of("doh1.example.com"));
    let doh = Instance::new(
        1,
        adn_of("doh1.example.com"),
        vec![Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)],
        Params::new([
            Param::Alpn(vec![b"h2".to_vec(), b"h3".to_vec()]),
            Param::Port(443),
            Param::DohPath("/dns-query{?dns}".to_owned()),
        ])
        .expect("parameters"),
    )
    .expect("an instance");
    let dot = named_alone(2, &adn_of("dot.example.com"));
    let seeds = [
        ("router.bin", vec![router]),
        ("adn-only.bin", vec![name_only]),
        ("two-resolvers.bin", vec![doh, dot]),
    ];
    for (file, instances) in &seeds {
        let bytes = dnr::bytes(instances);
        golden::held(
            format!(
                "{}/../../fuzz/corpus/read_dhcp4_dnr/{file}",
                env!("CARGO_MANIFEST_DIR")
            ),
            &bytes,
        );
        assert_eq!(&dnr::read(&bytes).expect("a seed is an option"), instances);
    }
}

/// Any instance: a name of one to four labels, named alone or reached at
/// one to four addresses with parameters of the kinds a resolver is given.
fn any_dnr_instance() -> impl Strategy<Value = Instance> {
    let name = vec("[a-z0-9]{1,10}", 1..=4)
        .prop_map(|labels| Name::from_labels(labels).expect("a short name"));
    let parameters = (
        proptest::option::of(vec(vec(any::<u8>(), 1..=8), 1..=3)),
        proptest::option::of(any::<u16>()),
        proptest::option::of(vec(any::<u8>(), 0..=300)),
    )
        .prop_map(|(alpn, port, other)| {
            let params = alpn
                .map(Param::Alpn)
                .into_iter()
                .chain(port.map(Param::Port))
                .chain(other.map(|value| Param::Other { key: 9, value }));
            Params::new(params).expect("parameters")
        });
    (
        any::<u16>(),
        name,
        proptest::option::of((
            vec(any::<u32>().prop_map(Ipv4Addr::from), 1..=4),
            parameters,
        )),
    )
        .prop_map(|(priority, name, endpoint)| match endpoint {
            None => named_alone(priority, &name),
            Some((addresses, parameters)) => {
                Instance::new(priority, name, addresses, parameters).expect("an instance")
            }
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn instances_written_read_back_as_themselves(
        instances in vec(any_dnr_instance(), 1..=3),
    ) {
        let bytes = dnr::bytes(&instances);
        prop_assert_eq!(dnr::read(&bytes), Ok(instances));
    }

    #[test]
    fn any_bytes_are_an_option_or_refused(bytes in vec(any::<u8>(), 0..=64)) {
        if let Ok(instances) = dnr::read(&bytes) {
            prop_assert!(!instances.is_empty());
            prop_assert_eq!(dnr::bytes(&instances), bytes);
            for instance in &instances {
                prop_assert!(!instance.name().is_root());
                prop_assert_eq!(instance.is_name_only(), instance.addresses().is_empty());
                if let Some(parameters) = instance.parameters() {
                    prop_assert!(parameters.get(svcb::IPV4_HINT).is_none());
                    prop_assert!(parameters.get(svcb::IPV6_HINT).is_none());
                }
            }
        }
    }
}

#[test]
fn an_instance_is_shown_as_its_parts_without_its_bytes() {
    let shown = format!("{:?}", named_alone(7, &adn_of("doh1.example.com")));
    assert!(
        shown.starts_with("Instance { priority: 7, name: "),
        "{shown}"
    );
    assert!(shown.ends_with("endpoint: None, .. }"), "{shown}");
}

// SPDX-License-Identifier: Apache-2.0

//! What the bytes of each kind of option mean (RFC 2132, 3442, 8910): every
//! reader, what it takes and what it refuses, and the writers.

use std::net::Ipv4Addr;

use atomos_dhcp::option::{self, CaptivePortal, ClasslessRoute, Error};
use proptest::prelude::*;

/// The reason an option reader gave, its code unknown to it.
fn refused_because(error: Error) -> &'static str {
    assert_eq!(error.code, 0, "a reader is not told its option's code");
    error.reason
}

#[test]
fn addresses_and_numbers_are_read_by_their_length() {
    assert_eq!(
        option::address(&[192, 0, 2, 1]),
        Ok(Ipv4Addr::new(192, 0, 2, 1))
    );
    let error = option::address(&[192, 0, 2]).expect_err("three bytes");
    assert_eq!(
        error.to_string(),
        "option 0 is malformed: not one address of four bytes"
    );
    assert_eq!(
        option::addresses(&[192, 0, 2, 1, 198, 51, 100, 7]),
        Ok(vec![
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(198, 51, 100, 7)
        ])
    );
    for malformed in [&[][..], &[1, 2, 3, 4, 5][..]] {
        assert_eq!(
            refused_because(option::addresses(malformed).expect_err("refused")),
            "not one address or more of four bytes each"
        );
    }
    assert_eq!(option::seconds(&[0, 0, 0x0e, 0x10]), Ok(3600));
    assert_eq!(
        refused_because(option::seconds(&[1]).expect_err("one byte")),
        "not a number of four bytes"
    );
    assert_eq!(option::short(&[0x05, 0xdc]), Ok(1500));
    assert_eq!(
        refused_because(option::short(&[5, 220, 0]).expect_err("three bytes")),
        "not a number of two bytes"
    );
}

#[test]
fn a_mask_is_the_length_of_its_prefix_and_back() {
    for (mask, length) in [
        ([0, 0, 0, 0], 0),
        ([255, 0, 0, 0], 8),
        ([255, 255, 255, 0], 24),
        ([255, 255, 255, 252], 30),
        ([255, 255, 255, 255], 32),
    ] {
        assert_eq!(option::prefix_length(&mask), Ok(length), "{mask:?}");
        assert_eq!(option::mask(length), mask);
    }
    assert_eq!(option::mask(40), [255; 4], "beyond 32 is all of it");
    assert_eq!(
        refused_because(option::prefix_length(&[255, 0, 255, 0]).expect_err("holes")),
        "a mask whose ones are not all before its noughts"
    );
    assert_eq!(
        refused_because(option::prefix_length(&[0, 0, 0, 1]).expect_err("ones last")),
        "a mask whose ones are not all before its noughts"
    );
    assert_eq!(
        refused_because(option::prefix_length(&[255, 255]).expect_err("two bytes")),
        "not a mask of four bytes"
    );
}

#[test]
fn text_is_printable_ascii_its_trailing_noughts_taken_away() {
    assert_eq!(
        option::text(b"lan.example\0\0"),
        Ok("lan.example".to_owned())
    );
    assert_eq!(option::text(b"a b~"), Ok("a b~".to_owned()));
    for empty in [&b""[..], &b"\0\0"[..]] {
        assert_eq!(
            refused_because(option::text(empty).expect_err("empty")),
            "empty text"
        );
    }
    for unprintable in [
        &b"a\nb"[..],
        &b"a\0b"[..],
        &[b'a', 0x7f][..],
        &[0xc3, 0xbc][..],
    ] {
        assert_eq!(
            refused_because(option::text(unprintable).expect_err("unprintable")),
            "text that is not printable ASCII"
        );
    }
}

#[test]
fn a_domain_name_and_a_host_name_are_held_to_their_forms() {
    assert_eq!(
        option::domain_name(b"Lan.Example.ORG.").map(|name| name.to_string()),
        Ok("lan.example.org".to_owned())
    );
    assert_eq!(
        refused_because(option::domain_name(b"lan;rm -rf").expect_err("a shell's")),
        "no domain's name of letters, digits and hyphens"
    );
    assert_eq!(
        refused_because(option::domain_name(b"").expect_err("empty")),
        "empty text"
    );
}

#[test]
fn classless_routes_are_read_as_rfc_3442_writes_them() {
    // The RFC's own encodings: the default route in one byte, 10/8 in two,
    // 10.17/16 in three, 10.27.129/24 in four, 10.229.0.128/25 in five, and
    // a host route in all five -- each followed by its router.
    let bytes = [
        0, 192, 0, 2, 1, //
        8, 10, 192, 0, 2, 2, //
        16, 10, 17, 0, 0, 0, 0, //
        24, 10, 27, 129, 192, 0, 2, 3, //
        25, 10, 229, 0, 128, 192, 0, 2, 4, //
        32, 10, 1, 2, 3, 192, 0, 2, 5,
    ];
    let route = |destination: [u8; 4], length: u8, router: [u8; 4]| ClasslessRoute {
        destination: Ipv4Addr::from(destination),
        length,
        router: Ipv4Addr::from(router),
    };
    let expected = vec![
        route([0, 0, 0, 0], 0, [192, 0, 2, 1]),
        route([10, 0, 0, 0], 8, [192, 0, 2, 2]),
        route([10, 17, 0, 0], 16, [0, 0, 0, 0]),
        route([10, 27, 129, 0], 24, [192, 0, 2, 3]),
        route([10, 229, 0, 128], 25, [192, 0, 2, 4]),
        route([10, 1, 2, 3], 32, [192, 0, 2, 5]),
    ];
    assert_eq!(option::classless_routes(&bytes), Ok(expected.clone()));
    assert_eq!(option::classless_routes_bytes(&expected), bytes);
    // A destination's bits past its prefix are taken away: it is a network.
    assert_eq!(
        option::classless_routes(&[9, 10, 255, 1, 1, 1, 1]),
        Ok(vec![route([10, 128, 0, 0], 9, [1, 1, 1, 1])])
    );
}

#[test]
fn a_malformed_route_discards_the_whole_option() {
    for (bytes, reason) in [
        (&[][..], "no route"),
        (
            &[33, 10, 0, 0, 0, 0, 1, 1, 1, 1][..],
            "a prefix longer than 32 bits",
        ),
        (&[24, 10, 0][..], "a route that runs past the option's end"),
        (
            &[24, 10, 0, 0, 1, 1, 1][..],
            "a route that runs past the option's end",
        ),
        (
            &[8, 10, 1, 1, 1, 1, 16, 10][..],
            "a route that runs past the option's end",
        ),
    ] {
        assert_eq!(
            refused_because(option::classless_routes(bytes).expect_err("malformed")),
            reason,
            "{bytes:?}"
        );
    }
}

#[test]
fn the_captive_portal_is_an_https_uri_or_none() {
    assert_eq!(
        option::captive_portal(b"urn:ietf:params:capport:unrestricted"),
        Ok(CaptivePortal::Unrestricted)
    );
    assert_eq!(
        option::captive_portal(b"https://portal.example/api"),
        Ok(CaptivePortal::Api("https://portal.example/api".to_owned()))
    );
    // An IPv6 literal, read as one, is a host.
    assert_eq!(
        option::captive_portal(b"https://[2001:db8::1]:8443/api"),
        Ok(CaptivePortal::Api(
            "https://[2001:db8::1]:8443/api".to_owned()
        ))
    );
    for (bytes, reason) in [
        (
            &b"http://portal.example/"[..],
            "neither the URN of no portal nor an https URI",
        ),
        (
            &b"urn:ietf:params:capport:other"[..],
            "neither the URN of no portal nor an https URI",
        ),
        (&b"https://"[..], "an https URI without a host"),
        (&b"https:/api"[..], "an https URI without a host"),
        (
            &b"https://a b"[..],
            "text that is no URI by RFC 3986's grammar",
        ),
        (
            &b"https://[2001:db8::1/api"[..],
            "text that is no URI by RFC 3986's grammar",
        ),
        (&b"\x01"[..], "text that is not printable ASCII"),
    ] {
        assert_eq!(
            refused_because(option::captive_portal(bytes).expect_err("refused")),
            reason
        );
    }
}

#[test]
fn an_android_hotspot_says_it_is_metered_in_the_vendor_s_bytes() {
    assert!(option::metered(b"ANDROID_METERED"));
    assert!(option::metered(b"\x01\x02ANDROID_METERED\x00"));
    assert!(!option::metered(b"ANDROID_METERE"));
    assert!(!option::metered(b""));
}

#[test]
fn the_codes_are_rfc_2132_s_and_those_after_it() {
    let codes = [
        (option::PAD, 0),
        (option::SUBNET_MASK, 1),
        (option::ROUTER, 3),
        (option::DOMAIN_NAME_SERVER, 6),
        (option::HOST_NAME, 12),
        (option::DOMAIN_NAME, 15),
        (option::INTERFACE_MTU, 26),
        (option::BROADCAST_ADDRESS, 28),
        (option::STATIC_ROUTE, 33),
        (option::NTP_SERVERS, 42),
        (option::VENDOR_SPECIFIC, 43),
        (option::REQUESTED_ADDRESS, 50),
        (option::LEASE_TIME, 51),
        (option::OVERLOAD, 52),
        (option::MESSAGE_TYPE, 53),
        (option::SERVER_IDENTIFIER, 54),
        (option::PARAMETER_REQUEST_LIST, 55),
        (option::MESSAGE, 56),
        (option::MAXIMUM_MESSAGE_SIZE, 57),
        (option::RENEWAL_TIME, 58),
        (option::REBINDING_TIME, 59),
        (option::VENDOR_CLASS_IDENTIFIER, 60),
        (option::CLIENT_IDENTIFIER, 61),
        (option::RAPID_COMMIT, 80),
        (option::CLIENT_FQDN, 81),
        (option::IPV6_ONLY_PREFERRED, 108),
        (option::CAPTIVE_PORTAL, 114),
        (option::DOMAIN_SEARCH, 119),
        (option::CLASSLESS_STATIC_ROUTE, 121),
        (option::MICROSOFT_CLASSLESS_STATIC_ROUTE, 249),
        (option::WEB_PROXY_AUTO_DISCOVERY, 252),
        (option::END, 255),
    ];
    for (code, number) in codes {
        assert_eq!(code, number);
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn classless_routes_written_read_back_as_themselves(
        routes in proptest::collection::vec((any::<u32>(), 0u8..=32, any::<u32>()), 1..8),
    ) {
        let routes: Vec<ClasslessRoute> = routes
            .into_iter()
            .map(|(destination, length, router)| ClasslessRoute {
                destination: Ipv4Addr::from(
                    destination & u32::from_be_bytes(option::mask(length)),
                ),
                length,
                router: Ipv4Addr::from(router),
            })
            .collect();
        prop_assert_eq!(
            option::classless_routes(&option::classless_routes_bytes(&routes)),
            Ok(routes)
        );
    }

    #[test]
    fn any_bytes_are_classless_routes_or_refused(
        bytes in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        if let Ok(routes) = option::classless_routes(&bytes) {
            for route in routes {
                prop_assert!(route.length <= 32);
                let host = u32::from(route.destination) & !u32::from_be_bytes(option::mask(route.length));
                prop_assert_eq!(host, 0);
            }
        }
    }
}

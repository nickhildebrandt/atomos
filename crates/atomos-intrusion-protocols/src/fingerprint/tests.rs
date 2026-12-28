// SPDX-License-Identifier: Apache-2.0

//! JA3's, JA3S's and JA4's fingerprints held to their specifications'
//! own examples and to each rule they state.

use super::{Carrier, ja3, ja3s, ja4};
use crate::tls::hello::{
    ClientHello, Extension, SIGNATURE_ALGORITHMS, SUPPORTED_GROUPS, ServerHello,
};
use crate::tls::tests::{alpn, listed, point_formats, server_name, versions};

/// The hello of JA4's technical details (the `FoxIO-LLC/ja4` repository,
/// "JA4: TLS Client Fingerprint"), whose fingerprint it gives as
/// `t13d1516h2_8daaf6152771_e5627efa2ab1`: fifteen cipher suites and a
/// greased one, sixteen extensions and a greased one -- the server name
/// and ALPN among them -- TLS 1.3 offered, `h2` first.
fn foxio() -> ClientHello {
    let mut ciphers = vec![0x1a1a];
    ciphers.extend([
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ]);
    let empty = |kind| Extension {
        kind,
        data: Vec::new(),
    };
    ClientHello {
        legacy_version: 0x0303,
        random: [7; 32],
        session: vec![1; 32],
        ciphers,
        compressions: vec![0],
        extensions: vec![
            empty(0x2a2a),
            server_name(b"example.test"),
            empty(0x0017),
            empty(0xff01),
            listed(SUPPORTED_GROUPS, &[0x3a3a, 0x001d, 0x0017, 0x0018]),
            point_formats(&[0]),
            empty(0x0023),
            alpn(&[b"h2", b"http/1.1"]),
            empty(0x0005),
            listed(
                SIGNATURE_ALGORITHMS,
                &[
                    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
                ],
            ),
            empty(0x0012),
            empty(0x0033),
            empty(0x002d),
            versions(&[0x4a4a, 0x0304, 0x0303]),
            empty(0x001b),
            empty(0x0015),
            empty(0x4469),
        ],
    }
}

/// Verifies: REQ-IDS-30. Technique: scenario. Oracle: reference.
#[test]
fn ja4_of_its_specification_s_example_is_the_one_it_gives() {
    assert_eq!(
        ja4(&foxio(), Carrier::Tcp),
        "t13d1516h2_8daaf6152771_e5627efa2ab1"
    );
    assert_eq!(
        ja4(&foxio(), Carrier::Quic),
        "q13d1516h2_8daaf6152771_e5627efa2ab1"
    );
}

/// Verifies: REQ-IDS-30. Technique: partition. Oracle: specification.
#[test]
fn ja3_writes_its_five_lists_in_decimal_without_grease() {
    let hello = foxio();
    assert_eq!(
        ja3(&hello),
        "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,\
         0-23-65281-10-11-35-16-5-13-18-51-45-43-27-21-17513,29-23-24,0"
    );
    // A hello of TLS 1.0 with no extensions at all: three empty lists.
    let bare = ClientHello {
        legacy_version: 0x0301,
        extensions: Vec::new(),
        ciphers: vec![0x002f],
        ..hello
    };
    assert_eq!(ja3(&bare), "769,47,,,");
}

/// Verifies: REQ-IDS-30. Technique: partition. Oracle: specification.
#[test]
fn ja3s_writes_the_chosen_suite_and_the_extensions() {
    let hello = ServerHello {
        legacy_version: 0x0303,
        random: [0; 32],
        session: Vec::new(),
        cipher: 0x1301,
        compression: 0,
        extensions: vec![
            Extension {
                kind: 0x002b,
                data: vec![3, 4],
            },
            Extension {
                kind: 0x0033,
                data: Vec::new(),
            },
            Extension {
                kind: 0xfafa,
                data: Vec::new(),
            },
        ],
    };
    assert_eq!(ja3s(&hello), "771,4865,43-51");
}

/// Verifies: REQ-IDS-30. Technique: partition. Oracle: specification.
#[test]
fn ja4_s_parts_follow_each_rule_of_its_specification() {
    // The version: supported_versions' highest; else the hello's own; a
    // version JA4 has no name for is `00`.
    let mut hello = foxio();
    hello
        .extensions
        .retain(|extension| extension.kind != 0x002b);
    assert!(ja4(&hello, Carrier::Tcp).starts_with("t12d1515h2_"));
    hello.legacy_version = 0x0302;
    assert!(ja4(&hello, Carrier::Tcp).starts_with("t11"));
    for (version, written) in [
        (0x0301, "10"),
        (0x0300, "s3"),
        (0x0002, "s2"),
        (0xfeff, "d1"),
        (0xfefd, "d2"),
        (0xfefc, "d3"),
        (0x0305, "00"),
    ] {
        hello.legacy_version = version;
        assert_eq!(&ja4(&hello, Carrier::Tcp)[1..3], written, "{version:#06x}");
    }
    // No server name: `i`; no ALPN: `00`.
    let mut hello = foxio();
    hello
        .extensions
        .retain(|extension| extension.kind != 0x0000 && extension.kind != 0x0010);
    let fingerprint = ja4(&hello, Carrier::Tcp);
    assert!(
        fingerprint.starts_with("t13i151400_8daaf6152771_"),
        "{fingerprint}"
    );
    // The removed extensions are no part of the third hash, so it stays.
    assert!(fingerprint.ends_with("_e5627efa2ab1"), "{fingerprint}");
}

/// Verifies: REQ-IDS-30. Technique: boundary. Oracle: specification.
#[test]
fn ja4_s_protocol_is_its_first_and_last_character_or_their_hexadecimal_digits() {
    let with = |protocol: &[u8]| {
        let mut hello = foxio();
        for extension in &mut hello.extensions {
            if extension.kind == 0x0010 {
                *extension = alpn(&[protocol]);
            }
        }
        ja4(&hello, Carrier::Tcp)[8..10].to_owned()
    };
    // Boundaries: one character, both alphanumeric, either not; an empty
    // first protocol.
    assert_eq!(with(b"h"), "hh");
    assert_eq!(with(b"http/1.1"), "h1");
    assert_eq!(with(b"\xab"), "ab");
    assert_eq!(with(b"\xab\xcd"), "ad");
    assert_eq!(with(b"a\xcd"), "6d");
    assert_eq!(with(b"\xcda"), "c1");
    assert_eq!(with(b""), "00");
}

/// Verifies: REQ-IDS-30. Technique: boundary. Oracle: specification.
#[test]
fn ja4_s_counts_stop_at_99_and_empty_lists_hash_to_zeros() {
    let hello = ClientHello {
        legacy_version: 0x0303,
        random: [0; 32],
        session: Vec::new(),
        ciphers: (1..=120).collect(),
        compressions: vec![0],
        extensions: (100..=220)
            .map(|kind| Extension {
                kind,
                data: Vec::new(),
            })
            .collect(),
    };
    assert!(ja4(&hello, Carrier::Tcp).starts_with("t12i999900_"));
    let empty = ClientHello {
        ciphers: Vec::new(),
        extensions: Vec::new(),
        ..hello
    };
    assert_eq!(
        ja4(&empty, Carrier::Tcp),
        "t12i000000_000000000000_000000000000"
    );
}

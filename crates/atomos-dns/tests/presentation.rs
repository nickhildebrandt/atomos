// SPDX-License-Identifier: Apache-2.0

//! A record as text (decision 0271): a name written whole with `\DDD` for
//! every byte that is no ASCII letter, digit, `-` or `_` (RFC 1035 section
//! 5.1), a type's and a class's mnemonic or their generic form, and a
//! record's line -- its data by its fields, or as RFC 3597 section 5's
//! `\# <length> <hexadecimal>`.
//!
//! The oracle is the text the RFCs give each field, written out here by
//! hand; each case is one equivalence class of bytes, types or data.

mod common;

use std::net::{Ipv4Addr, Ipv6Addr};

use atomos_dns::message::{CLASS_ANY, CLASS_IN, Data, Record, TYPE_A};
use atomos_dns::name::Name;
use atomos_dns::presentation;
use atomos_dns::tsig::{Signature, hmac_sha256};
use proptest::prelude::*;

use common::{a_name, name};

/// A record of `data` owned by `owner`, of class IN, kept an hour.
fn owned_an_hour(owner: &str, data: Data) -> Record {
    Record {
        name: name(owner),
        class: CLASS_IN,
        ttl: 3600,
        data,
    }
}

/// A name is written with its final dot or without, the root as `.`
/// either way; its letters in the case they were made, and each byte a
/// zone file's reader takes for a separator, a comment, a quote or an
/// escape -- and each byte above 127 -- as `\DDD`. Technique: equivalence
/// classes of a label's bytes -- letters, digits, `-` and `_`; a space, a
/// dot, a quote, a backslash, a semicolon; a byte above 127 -- and the
/// root. Oracle: RFC 1035 section 5.1 (`\DDD` "the octet corresponding to
/// the decimal number"; a name with its final dot "absolute").
#[test]
fn a_name_is_written_with_each_byte_no_letter_digit_hyphen_or_underscore_escaped() {
    assert_eq!(presentation::absolute(&Name::root()), ".");
    assert_eq!(presentation::text(&Name::root()), ".");
    let plain = name("_ipp._tcp.Printer-2.lan");
    assert_eq!(presentation::absolute(&plain), "_ipp._tcp.Printer-2.lan.");
    assert_eq!(presentation::text(&plain), "_ipp._tcp.Printer-2.lan");
    let odd = Name::from_labels([b"a b.c\"d\\e;\xC8".as_slice(), b"local"]).expect("a name");
    assert_eq!(
        presentation::absolute(&odd),
        r"a\032b\046c\034d\092e\059\200.local."
    );
    assert_eq!(
        presentation::text(&odd),
        r"a\032b\046c\034d\092e\059\200.local"
    );
    assert_eq!(
        presentation::text(&odd)
            .parse::<Name>()
            .map(|again| again.wire().to_vec()),
        Ok(odd.wire().to_vec()),
        "the text names the name again"
    );
    // A line feed and UTF-8's bytes escaped too; `-`, `_` and digits not.
    let mixed = Name::from_labels([
        b"a b".as_slice(),
        b"c.d",
        b"e\\f",
        b"g\nh",
        b"\xc3\xa9",
        b"x-_9",
    ])
    .expect("a name");
    assert_eq!(
        presentation::text(&mixed),
        r"a\032b.c\046d.e\092f.g\010h.\195\169.x-_9"
    );
    assert_eq!(
        presentation::absolute(&name("A.Root-Servers.NET.").lowercased()),
        "a.root-servers.net."
    );
}

/// Each type this crate names is written by its mnemonic, any other as
/// `TYPE` and its number; a class likewise as `CLASS` and its number.
/// Technique: every mnemonic, and boundary values of the generic form --
/// 0, the first private type 65280, 65535. Oracle: IANA's registry of
/// types and classes (RFC 1035 section 3.2.2, RFC 3596, RFC 2782, RFC
/// 6891, RFC 4034, RFC 8945, RFC 2136) and RFC 3597 section 5 ("the word
/// "TYPE" immediately followed by the decimal RR type number", and "CLASS"
/// likewise).
#[test]
fn a_type_and_a_class_are_written_by_their_mnemonics_or_generically() {
    for (kind, mnemonic) in [
        (1, "A"),
        (2, "NS"),
        (5, "CNAME"),
        (6, "SOA"),
        (12, "PTR"),
        (15, "MX"),
        (16, "TXT"),
        (28, "AAAA"),
        (33, "SRV"),
        (41, "OPT"),
        (46, "RRSIG"),
        (47, "NSEC"),
        (48, "DNSKEY"),
        (250, "TSIG"),
        (255, "ANY"),
        (0, "TYPE0"),
        (1234, "TYPE1234"),
        (65_280, "TYPE65280"),
        (u16::MAX, "TYPE65535"),
    ] {
        assert_eq!(presentation::kind(kind), mnemonic);
    }
    for (class, mnemonic) in [
        (1, "IN"),
        (254, "NONE"),
        (255, "ANY"),
        (3, "CLASS3"),
        (0, "CLASS0"),
    ] {
        assert_eq!(presentation::class(class), mnemonic);
    }
}

/// A record is written as a zone file's line: its owner whole, its TTL,
/// class and type, and its data by its fields -- an address as its text,
/// each name whole, numbers in decimal, each text string quoted with a
/// quote and a backslash escaped and every other byte outside printable
/// ASCII as `\DDD`. Technique: one equivalence class a type the crate
/// reads into fields. Oracle: RFC 1035 section 5.1 (the line, `\X`,
/// `\DDD`, quoted strings) and the data's order of RFC 1035 section 3.3.13
/// (SOA), RFC 3596 section 2 (AAAA) and RFC 2782 (SRV's priority, weight,
/// port and target).
#[test]
fn a_record_is_written_as_a_zone_file_s_line_by_its_fields() {
    for (data, line) in [
        (
            Data::Address4(Ipv4Addr::new(192, 0, 2, 1)),
            "host.example. 3600 IN A 192.0.2.1",
        ),
        (
            Data::Address6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
            "host.example. 3600 IN AAAA 2001:db8::1",
        ),
        (
            Data::NameServer(name("ns.example")),
            "host.example. 3600 IN NS ns.example.",
        ),
        (
            Data::CanonicalName(name("www.example")),
            "host.example. 3600 IN CNAME www.example.",
        ),
        (
            Data::Pointer(name("printer.example")),
            "host.example. 3600 IN PTR printer.example.",
        ),
        (
            Data::StartOfAuthority {
                primary: name("ns.example"),
                mailbox: name("hostmaster.example"),
                serial: 2026,
                refresh: 3600,
                retry: 600,
                expire: 86_400,
                minimum: 60,
            },
            "host.example. 3600 IN SOA ns.example. hostmaster.example. 2026 3600 600 86400 60",
        ),
        (
            Data::Text(vec![
                b"say \"hi\"".to_vec(),
                b"a\\b".to_vec(),
                vec![b'x', 0, b'y', 0x7F, 0xFF],
                Vec::new(),
            ]),
            r#"host.example. 3600 IN TXT "say \"hi\"" "a\\b" "x\000y\127\255" """#,
        ),
        (
            Data::Service {
                priority: 0,
                weight: 5,
                port: 631,
                target: name("printer.example"),
            },
            "host.example. 3600 IN SRV 0 5 631 printer.example.",
        ),
    ] {
        assert_eq!(
            presentation::record(&owned_an_hour("host.example", data)),
            line
        );
    }
}

/// A record of a type the crate does not read into fields is written in
/// RFC 3597's generic form, and so is one of no data, an update's, and a
/// TXT of no string, which its own form cannot say. Technique: equivalence
/// classes -- an unknown type, a known type kept as its bytes with no
/// data, a TXT with no data. Oracle: RFC 3597 section 5 (`\#`, the length
/// in decimal, the data in hexadecimal; for data of zero length "only the
/// \# token and the single zero", its example `b.example. HS TYPE62347 \#
/// 0`) and RFC 1035 section 3.3.14 (TXT: "One or more <character-string>s").
#[test]
fn a_record_the_crate_does_not_read_is_written_in_rfc_3597_s_generic_form() {
    let unknown = owned_an_hour(
        "example",
        Data::Other {
            kind: 65_280,
            data: vec![0x0A, 0x0B, 0x0C],
        },
    );
    assert_eq!(
        presentation::record(&unknown),
        r"example. 3600 IN TYPE65280 \# 3 0a0b0c"
    );
    let deleted = Record {
        name: name("a.example"),
        class: CLASS_ANY,
        ttl: 0,
        data: Data::Other {
            kind: TYPE_A,
            data: Vec::new(),
        },
    };
    assert_eq!(presentation::record(&deleted), r"a.example. 0 ANY A \# 0");
    let silent = owned_an_hour("a.example", Data::Text(Vec::new()));
    assert_eq!(
        presentation::record(&silent),
        r"a.example. 3600 IN TXT \# 0"
    );
}

/// A transaction signature, which no zone file holds, is written by its
/// fields: its algorithm's name whole, the time, the fudge, the MAC in
/// hexadecimal, the original id, the error and the other data in
/// hexadecimal -- `-` for no bytes, so that no field is an empty word.
/// Technique: equivalence classes -- a MAC and no other data, no MAC and
/// other data -- and the boundary of a time past 48 bits, which the text
/// writes as the number it is. Oracle: RFC 8945 section 4.2's fields in
/// their order.
#[test]
fn a_transaction_signature_is_written_by_its_fields() {
    let signature = Signature {
        algorithm: hmac_sha256(),
        signed: 1,
        fudge: 300,
        mac: vec![0xAB],
        original_id: 0x1234,
        error: 0,
        other: Vec::new(),
    };
    let signed = Record {
        name: name("key"),
        class: CLASS_ANY,
        ttl: 0,
        data: Data::TransactionSignature(signature.clone()),
    };
    assert_eq!(
        presentation::record(&signed),
        "key. 0 ANY TSIG hmac-sha256. 1 300 ab 4660 0 -"
    );
    let other = Record {
        data: Data::TransactionSignature(Signature {
            signed: 1 << 48,
            mac: Vec::new(),
            error: 18,
            other: vec![0, 0, 0x60, 0, 0, 2],
            ..signature
        }),
        ..signed
    };
    assert_eq!(
        presentation::record(&other),
        "key. 0 ANY TSIG hmac-sha256. 281474976710656 300 - 4660 18 000060000002"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Any name's text is printable ASCII alone -- no space, no control,
    /// no byte above 127 -- and names the same labels again. Technique:
    /// property-based over 0 to 8 labels of 1 to 20 arbitrary bytes.
    /// Oracle: RFC 1035 section 5.1's `\DDD`, read back by the master
    /// file's reader (`str::parse::<Name>`).
    #[test]
    fn any_name_s_text_is_printable_ascii_and_names_it_again(written in a_name()) {
        let text = presentation::text(&written);
        prop_assert!(text.bytes().all(|byte| byte.is_ascii_graphic()), "{}", text);
        let again: Name = text.parse().expect("a name's text");
        prop_assert_eq!(again.wire(), written.wire());
    }
}

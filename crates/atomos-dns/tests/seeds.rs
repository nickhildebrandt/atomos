// SPDX-License-Identifier: Apache-2.0

//! The seeds of the fuzz targets `read_dns_message`, `read_dns_name`,
//! `read_svc_params` and `read_dns_records`, each written by the crate's
//! own writer or, where compressed, assembled byte by byte, and held to
//! what is written now; `ATOMOS_BLESS=1 cargo test -p atomos-dns --test
//! seeds` writes them again. Each is read as what it is, so that a run
//! starts deep in the reader: a response compressed as RFC 1035 section
//! 4.1.4 compresses, a response of every type, a signed update; a name
//! through pointers, the longest name, a name's text, and a pointer to
//! itself; RFC 9460's parameters of three keys bound by `mandatory`, a DNS
//! over HTTPS server's, and a key of no name; RFC 4034's example DNSKEY,
//! RRSIG and NSEC, and an OPT's data with a cookie and an Extended DNS
//! Error.

mod common;

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use atomos_dns::dnssec::{Key, NextSecure, PROTOCOL, RecordSignature, ZONE_KEY};
use atomos_dns::edns::{Attribute, Edns, Explanation};
use atomos_dns::message::{
    self, CLASS_IN, Data, Flag, Flags, Message, OPCODE_UPDATE, Question, TYPE_A, TYPE_MX,
    TYPE_NSEC, TYPE_OPT, TYPE_RRSIG, TYPE_SOA,
};
use atomos_dns::name::{self, Name};
use atomos_dns::svcb::{self, Param, Params};
use atomos_dns::tsig::{self, Signature, hmac_sha256};
use atomos_dns::{Error, Fault};
use atomos_testkit::golden;

use common::{name, owned};

/// The directory of `target`'s corpus.
fn corpus(target: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target)
}

#[test]
fn the_message_reader_s_seeds_are_written_as_they_are_read() {
    // RFC 1035 section 4.1.4's names: F.ISI.ARPA at 12, FOO.F.ISI.ARPA a
    // label and a pointer to it, ARPA a pointer into it.
    let mut compressed = Message {
        id: 0x5eed,
        flags: Flags::default().with(Flag::Response, true),
        questions: vec![Question {
            name: name("F.ISI.ARPA"),
            kind: message::TYPE_PTR,
            class: CLASS_IN,
        }],
        ..Message::default()
    }
    .bytes()
    .expect("written");
    compressed[7] = 1;
    compressed
        .extend_from_slice(b"\x03FOO\xC0\x0C\x00\x0C\x00\x01\x00\x00\x00\x3C\x00\x02\xC0\x12");
    let every = Message {
        id: 0x5eed,
        flags: Flags::default().with(Flag::Response, true),
        questions: Vec::new(),
        answers: vec![
            owned("a.example", Data::Address4(Ipv4Addr::new(192, 0, 2, 1))),
            owned("a.example", Data::Address6(Ipv6Addr::LOCALHOST)),
            owned("example", Data::NameServer(name("ns.example"))),
            owned("www.example", Data::CanonicalName(name("a.example"))),
            owned(
                "example",
                Data::StartOfAuthority {
                    primary: name("ns.example"),
                    mailbox: name("hostmaster.example"),
                    serial: 1,
                    refresh: 3600,
                    retry: 600,
                    expire: 86_400,
                    minimum: 60,
                },
            ),
            owned("a.example", Data::Text(vec![b"k=v".to_vec()])),
            owned(
                "_ipp._tcp.example",
                Data::Service {
                    priority: 0,
                    weight: 0,
                    port: 631,
                    target: name("a.example"),
                },
            ),
        ],
        ..Message::default()
    };
    let update = Message {
        id: 0x5eed,
        flags: Flags::default().with_opcode(OPCODE_UPDATE),
        questions: vec![Question {
            name: name("example"),
            kind: TYPE_SOA,
            class: CLASS_IN,
        }],
        authorities: vec![owned(
            "a.example",
            Data::Address4(Ipv4Addr::new(192, 0, 2, 7)),
        )],
        ..Message::default()
    }
    .bytes()
    .expect("written");
    let signature = Signature {
        algorithm: hmac_sha256(),
        signed: 1_760_000_000,
        fudge: 300,
        mac: vec![0; 32],
        original_id: 0x5eed,
        error: 0,
        other: Vec::new(),
    };
    let signed = tsig::signed(&update, &name("key.example"), &signature).expect("signed");
    let seeds = [
        ("rfc1035-compressed.bin", compressed),
        ("every-type.bin", every.bytes().expect("written")),
        ("signed-update.bin", signed),
    ];
    let directory = corpus("read_dns_message");
    for (file, bytes) in &seeds {
        golden::held(directory.join(file), bytes);
    }
    let read = |index: usize| message::read(&seeds[index].1).expect("a seed is a message");
    assert_eq!(
        read(0).answers,
        [owned("FOO.F.ISI.ARPA", Data::Pointer(name("ARPA")))]
    );
    assert_eq!(read(1), every);
    let split = tsig::read(&seeds[2].1).expect("a message").expect("signed");
    assert_eq!((split.unsigned, split.signature), (update, signature));
    assert_eq!(read(2).authorities[0].kind(), TYPE_A);
}

#[test]
fn the_name_reader_s_seeds_are_written_as_they_are_read() {
    // Each where names begin, where the name starts, and its bytes.
    let framed = |origin: u8, at: u8, bytes: &[u8]| [&[origin, at][..], bytes].concat();
    let mut longest = b"\x01a".repeat(127);
    longest.push(0);
    let seeds = [
        (
            "compressed.bin",
            framed(0, 12, b"\x01F\x03ISI\x04ARPA\x00\x03FOO\xC0\x00"),
        ),
        ("longest.bin", framed(0, 0, &longest)),
        ("escaped-text.bin", framed(0, 0, b"a\\.b\\032c.example.")),
        ("pointer-to-itself.bin", framed(0, 2, b"\x01a\xC0\x02")),
    ];
    let directory = corpus("read_dns_name");
    for (file, bytes) in &seeds {
        golden::held(directory.join(file), bytes);
    }
    let read = |index: usize| {
        let [origin, at, bytes @ ..] = &seeds[index].1[..] else {
            panic!("framed");
        };
        name::read(bytes, usize::from(*at), usize::from(*origin))
    };
    assert_eq!(read(0), Ok((name("FOO.F.ISI.ARPA"), 18)));
    assert_eq!(read(1).map(|(read, _)| read.wire_length()), Ok(255));
    assert_eq!(
        "a\\.b\\032c.example."
            .parse::<Name>()
            .map(|read| read.label_count()),
        Ok(2)
    );
    assert_eq!(read(3), Err(Error::new(2, Fault::PointerNotBackward)));
}

#[test]
fn the_service_parameters_reader_s_seeds_are_written_as_they_are_read() {
    let made = |params: Vec<Param>| {
        Params::new(params)
            .expect("parameters that agree")
            .wire()
            .to_vec()
    };
    let seeds = [
        (
            "rfc9460-mandatory.bin",
            made(vec![
                Param::Mandatory(vec![svcb::ALPN, svcb::IPV4_HINT]),
                Param::Alpn(vec![b"h2".to_vec(), b"h3-19".to_vec()]),
                Param::Ipv4Hint(vec![Ipv4Addr::new(192, 0, 2, 1)]),
            ]),
        ),
        (
            "doh.bin",
            made(vec![
                Param::Alpn(vec![b"h2".to_vec(), b"h3".to_vec()]),
                Param::Port(443),
                Param::DohPath("/dns-query{?dns}".to_owned()),
            ]),
        ),
        (
            "unknown-key.bin",
            made(vec![Param::Other {
                key: 667,
                value: b"hello\xd2qoo".to_vec(),
            }]),
        ),
    ];
    let directory = corpus("read_svc_params");
    for (file, bytes) in &seeds {
        golden::held(directory.join(file), bytes);
    }
    let read = |index: usize| svcb::read(&seeds[index].1).expect("a seed is parameters");
    assert_eq!(read(0).iter().count(), 3);
    assert_eq!(read(1).get(svcb::PORT), Some(&Param::Port(443)));
    assert_eq!(read(2).iter().map(Param::key).collect::<Vec<_>>(), [667]);
}

#[test]
fn the_record_readers_seeds_are_written_as_they_are_read() {
    // RFC 4034's examples: section 2.3's key, section 3.3's signature,
    // section 4.3's proof; and an OPT's attributes, a client's cookie (RFC
    // 7873 section 4) and an Extended DNS Error (RFC 8914 section 2).
    let key = Key {
        flags: ZONE_KEY,
        protocol: PROTOCOL,
        algorithm: 5,
        public: common::rfc_4034_public_key(),
    };
    let signature = RecordSignature {
        covered: TYPE_A,
        algorithm: 5,
        labels: 3,
        original_ttl: 86_400,
        expiration: 1_048_354_263,
        inception: 1_045_762_263,
        key_tag: 2642,
        signer: name("example.com"),
        signature: common::rfc_4034_signature(),
    };
    let proof = NextSecure {
        next: name("host.example.com"),
        kinds: vec![TYPE_A, TYPE_MX, TYPE_RRSIG, TYPE_NSEC, 1234],
    };
    let edns = Edns {
        payload: 1232,
        extended_rcode: 0,
        version: 0,
        dnssec_ok: true,
        attributes: vec![
            Attribute {
                code: 10,
                value: vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF],
            },
            Explanation {
                info_code: 6,
                text: "DNSSEC Bogus".to_owned(),
            }
            .attribute(),
        ],
    };
    let opt = edns.record().expect("written");
    let Data::Other {
        data: attributes, ..
    } = opt.data.clone()
    else {
        panic!("an OPT's data is its bytes");
    };
    let seeds = [
        ("rfc4034-dnskey.bin", key.rdata()),
        ("rfc4034-rrsig.bin", signature.rdata()),
        ("rfc4034-nsec.bin", proof.rdata()),
        ("opt-extended-error.bin", attributes),
    ];
    let directory = corpus("read_dns_records");
    for (file, bytes) in &seeds {
        golden::held(directory.join(file), bytes);
    }
    assert_eq!(Key::read(&seeds[0].1), Ok(key));
    assert_eq!(RecordSignature::read(&seeds[1].1), Ok(signature));
    assert_eq!(seeds[2].1, common::rfc_4034_next_secure());
    assert_eq!(NextSecure::read(&seeds[2].1), Ok(proof));
    assert_eq!(opt.kind(), TYPE_OPT);
    assert_eq!(Edns::read(&opt), Ok(edns));
}

// SPDX-License-Identifier: Apache-2.0

//! The fuzz target `read_mdns_message`'s seeds, each written by the
//! crate's own writer -- but one, compressed as a responder writes it,
//! assembled byte by byte -- and held to what the writer writes now;
//! `ATOMOS_BLESS=1 cargo test -p atomos-mdns --test seeds` writes them
//! again. Each is read as what it is, so that a run starts deep in the
//! reader.

mod common;

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use atomos_dns::message::{Data, Flag, Message, TYPE_PTR, TYPE_SRV, TYPE_TXT};
use atomos_error::said;
use atomos_mdns::browse::{instances, missing};
use atomos_mdns::message;

use common::{instance, name, question, record, responding, uscan};

#[test]
fn the_fuzzer_s_seeds_are_written_by_the_writer() {
    let directory =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/read_mdns_message");
    let host = name("Canon-LiDE-400.local");
    let canon = instance("Canon LiDE 400");
    let ask = question(&uscan(), TYPE_PTR);
    let text = [
        "txtvers=1",
        "rs=eSCL",
        "vers=2.63",
        "ty=Canon LiDE 400",
        "cs=color,grayscale",
        "is=platen",
        "pdl=application/pdf,image/jpeg",
        "UUID=00000000-0000-1000-8000-0018fe000001",
    ]
    .map(|pair| pair.as_bytes().to_vec())
    .to_vec();
    let answer = Message {
        id: 0x5eed,
        flags: responding(),
        questions: vec![ask.clone()],
        answers: vec![record(&uscan(), Data::Pointer(canon.clone()))],
        authorities: Vec::new(),
        additionals: vec![
            record(
                &canon,
                Data::Service {
                    priority: 0,
                    weight: 0,
                    port: 80,
                    target: host.clone(),
                },
            ),
            record(&canon, Data::Text(text)),
            record(&host, Data::Address4(Ipv4Addr::new(192, 168, 1, 40))),
            record(
                &host,
                Data::Address6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x40)),
            ),
        ],
    };
    // The same service and instance, compressed as a responder writes
    // them: the question's name at 12, the answer's owner a pointer to
    // it, and the instance a label and a pointer to it -- PTR, IN, a TTL
    // of 120 and 17 bytes of data.
    let mut compressed = Message {
        id: 0x5eed,
        flags: responding(),
        questions: vec![ask.clone()],
        ..Message::default()
    }
    .bytes()
    .expect("written");
    compressed[7] = 1;
    compressed.extend_from_slice(b"\xC0\x0C\x00\x0C\x00\x01\x00\x00\x00\x78\x00\x11");
    compressed.extend_from_slice(b"\x0ECanon LiDE 400\xC0\x0C");
    let seeds = [
        (
            "uscan-query.bin",
            message::query(0x5eed, &[ask]).expect("written"),
        ),
        ("uscan-answer.bin", answer.bytes().expect("written")),
        ("uscan-compressed.bin", compressed),
    ];
    let blessing = std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1");
    for (file, bytes) in &seeds {
        let path = directory.join(file);
        if blessing {
            std::fs::write(&path, bytes).expect("the seed written");
        }
        let kept = std::fs::read(&path).unwrap_or_else(|error| {
            panic!(
                "{} could not be read; ATOMOS_BLESS=1 writes it: {}",
                path.display(),
                said(&error)
            )
        });
        assert!(
            &kept == bytes,
            "{} is other than the writer writes; ATOMOS_BLESS=1 writes it again",
            path.display()
        );
    }
    let read = |index: usize| message::read(&seeds[index].1).expect("a seed is a message");
    assert!(!read(0).flags.has(Flag::Response), "the query");
    assert_eq!(read(1), answer);
    let found = instances(&[read(1)], &[uscan()]);
    assert_eq!(found.len(), 1);
    assert_eq!(
        found[0].text.value_text("ty").as_deref(),
        Some("Canon LiDE 400")
    );
    assert_eq!(read(2).answers[0].data, Data::Pointer(canon.clone()));
    assert_eq!(
        missing(&[read(2)], &[uscan()]),
        [question(&canon, TYPE_TXT), question(&canon, TYPE_SRV)],
        "the compressed answer names the instance alone"
    );
}

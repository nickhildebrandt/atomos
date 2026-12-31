// SPDX-License-Identifier: Apache-2.0

//! The writer that compresses names (RFC 1035 section 4.1.4; decision
//! 0271, amended 2026-12-30): RFC 1035's own example laid out, each type's
//! names compressed where unicast DNS or multicast DNS lets them be and
//! nowhere else, pointers only back and only as far as fourteen bits
//! reach, a name's case kept, and what would pass a size limit not
//! written, the writer as if it had never been handed it.
//!
//! Oracles: RFC 1035 section 4.1.4's example, the table of each type's
//! standard in the writer's documentation, and the one reader, which
//! refuses a pointer that does not point back (RFC 9267 section 2).

mod common;

use atomos_dns::message::{
    self, CLASS_ANY, CLASS_IN, Data, Flags, HEADER, Message, Question, Record, TYPE_A, TYPE_MX,
    TYPE_NSEC,
};
use atomos_dns::name::Name;
use atomos_dns::tsig::{Signature, hmac_sha256};
use atomos_dns::writer::{Compression, Section, Writer};
use atomos_dns::{Error, Fault};

use common::name;

/// A question for `text`'s A records.
fn asking(text: &str) -> Question {
    Question {
        name: name(text),
        kind: TYPE_A,
        class: CLASS_IN,
    }
}

/// A record of `owner` saying `data`.
fn saying(owner: &str, data: Data) -> Record {
    Record {
        name: name(owner),
        class: CLASS_IN,
        ttl: 120,
        data,
    }
}

/// `answers` written as the only section of a message, by `compression`.
fn written(compression: Compression, answers: &[Record]) -> Vec<u8> {
    let mut writer = Writer::new(0, Flags::default(), compression);
    for answer in answers {
        writer.record(Section::Answer, answer).expect("written");
    }
    writer.finish().expect("within a message")
}

/// The data of the only answer of `bytes`, as it lies on the wire.
fn data_on_the_wire(bytes: &[u8], owner: usize) -> &[u8] {
    let start = HEADER + owner + 10;
    let length = usize::from(u16::from_be_bytes([bytes[start - 2], bytes[start - 1]]));
    &bytes[start..start + length]
}

#[test]
fn rfc_1035_s_example_is_written_with_its_pointers() {
    // Verifies: REQ-FORMAT-288; RFC 1035 section 4.1.4's example -- F.ISI.ARPA whole,
    // FOO.F.ISI.ARPA as FOO and a pointer to it, ARPA a pointer alone, the
    // root its one byte -- here from byte 12, the first a name may take.
    let questions = ["F.ISI.ARPA", "FOO.F.ISI.ARPA", "ARPA"].map(asking);
    let root = Question {
        name: Name::root(),
        kind: TYPE_A,
        class: CLASS_IN,
    };
    let mut writer = Writer::new(0, Flags::default(), Compression::Unicast);
    for question in questions.iter().chain([&root]) {
        writer.question(question).expect("written");
    }
    let bytes = writer.finish().expect("written");
    let fields = b"\x00\x01\x00\x01";
    let mut expected = vec![0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0];
    expected.extend_from_slice(b"\x01F\x03ISI\x04ARPA\x00");
    expected.extend_from_slice(fields);
    expected.extend_from_slice(b"\x03FOO\xC0\x0C");
    expected.extend_from_slice(fields);
    // ARPA's label begins at 18: 12, then F's two bytes and ISI's four.
    expected.extend_from_slice(b"\xC0\x12");
    expected.extend_from_slice(fields);
    expected.push(0);
    expected.extend_from_slice(fields);
    assert_eq!(bytes, expected);
    let read = message::read(&bytes).expect("read");
    assert_eq!(
        read.questions,
        questions.iter().chain([&root]).cloned().collect::<Vec<_>>()
    );
}

#[test]
fn a_name_equal_but_for_case_is_written_as_it_is() {
    // Verifies: RFC 4343 -- names compare without regard to case, but a
    // pointer would give the later name the earlier's bytes: only a suffix
    // of the same bytes is pointed to, and each name reads back as it was.
    let answers = [
        saying("Laser.local", Data::Address4([10, 0, 0, 5].into())),
        saying("laser.local", Data::Address4([10, 0, 0, 6].into())),
    ];
    let bytes = written(Compression::Multicast, &answers);
    let read = message::read(&bytes).expect("read");
    let spelled: Vec<Vec<u8>> = read
        .answers
        .iter()
        .map(|answer| answer.name.wire().to_vec())
        .collect();
    assert_eq!(
        spelled,
        [
            b"\x05Laser\x05local\x00".to_vec(),
            b"\x05laser\x05local\x00".to_vec()
        ]
    );
    // The second's own label, then a pointer to `local` of the first.
    let second = HEADER + 13 + 10 + 4;
    assert_eq!(&bytes[second..second + 8], b"\x05laser\xC0\x12");
}

#[test]
fn an_srv_s_target_and_an_nsec_s_next_name_are_compressed_in_multicast_dns_alone() {
    // Verifies: RFC 2782 ("name compression is not to be used for this
    // field") and RFC 4034 section 4.1.1 for unicast DNS; RFC 6762 section
    // 18.14, which lists SRV and NSEC, for multicast DNS. Technique:
    // equivalence classes (unicast, multicast) over the two types.
    let target = name("laser.local");
    let service = saying(
        "Laser._ipp._tcp.local",
        Data::Service {
            priority: 0,
            weight: 0,
            port: 631,
            target: target.clone(),
        },
    );
    let nsec = saying(
        "Laser._ipp._tcp.local",
        Data::Other {
            kind: TYPE_NSEC,
            data: [target.wire(), b"\x00\x01\x40"].concat(),
        },
    );
    let address = saying("laser.local", Data::Address4([10, 0, 0, 5].into()));
    for (compression, compressed) in [
        (Compression::Unicast, false),
        (Compression::Multicast, true),
    ] {
        for record in [&service, &nsec] {
            let bytes = written(compression, &[address.clone(), record.clone()]);
            let read = message::read(&bytes).expect("read");
            assert_eq!(&read.answers[1], record, "{compression:?}");
            // The record is the message's last: its data ends it, the name
            // a pointer to the address's owner at 12, or whole.
            let bitmap: &[u8] = if record.kind() == TYPE_NSEC {
                b"\x00\x01\x40"
            } else {
                b""
            };
            assert_eq!(
                bytes.ends_with(&[&b"\xC0\x0C"[..], bitmap].concat()),
                compressed,
                "{compression:?}: {bytes:?}"
            );
            assert_eq!(
                bytes.ends_with(&[target.wire(), bitmap].concat()),
                !compressed,
                "{compression:?}: {bytes:?}"
            );
        }
    }
}

#[test]
fn rfc_1035_s_types_are_compressed_as_each_standard_lets_them_be() {
    // Verifies: REQ-FORMAT-288; RFC 1035 section 3.3 and RFC 3597 section 4 (unicast: the
    // names of RFC 1035's types, MD to MINFO and MX among them); RFC 6762
    // section 18.14 (multicast: MX, but none of MD, MF, MB, MG, MR and
    // MINFO). Technique: decision table over type and rules. Oracle: the
    // data on the wire begins with a pointer to `example` or with the name
    // whole.
    let host = name("mail.example");
    let mx = Data::Other {
        kind: TYPE_MX,
        data: [&b"\x00\x0A"[..], host.wire()].concat(),
    };
    let one = |kind: u16| Data::Other {
        kind,
        data: host.wire().to_vec(),
    };
    let minfo = Data::Other {
        kind: 14,
        data: [host.wire(), host.wire()].concat(),
    };
    let rows: [(Data, usize, bool, bool); 8] = [
        (mx, 2, true, true),
        (one(3), 0, true, false),
        (one(4), 0, true, false),
        (one(7), 0, true, false),
        (one(8), 0, true, false),
        (one(9), 0, true, false),
        (minfo, 0, true, false),
        (Data::NameServer(host.clone()), 0, true, true),
    ];
    let owner = name("example");
    for (data, fixed, unicast, multicast) in rows {
        for (compression, compressed) in [
            (Compression::Unicast, unicast),
            (Compression::Multicast, multicast),
        ] {
            let record = Record {
                name: owner.clone(),
                class: CLASS_IN,
                ttl: 60,
                data: data.clone(),
            };
            let bytes = written(compression, std::slice::from_ref(&record));
            assert_eq!(
                message::read(&bytes).expect("read").answers,
                std::slice::from_ref(&record),
                "{compression:?} {}",
                record.kind()
            );
            let on_the_wire = data_on_the_wire(&bytes, owner.wire_length());
            // `mail` and a pointer to the owner's `example` at 12.
            assert_eq!(
                on_the_wire[fixed..].starts_with(b"\x04mail\xC0\x0C"),
                compressed,
                "{compression:?} {}: {on_the_wire:?}",
                record.kind()
            );
        }
    }
}

#[test]
fn names_within_other_data_are_written_as_their_bytes() {
    // Verifies: RFC 3597 section 4 ("MUST NOT compress domain names
    // embedded in the RDATA of types that are ... not well-known") and RFC
    // 8945 section 4.2 (a signature's algorithm "MUST NOT be compressed").
    // Boundary: a type the reader keeps as bytes holding a name, an MX
    // whose bytes are not its layout -- a byte after its name, a label of
    // 64 bytes (RFC 1035 section 2.3.4: 63 at most), a name of 321 bytes
    // (255 at most) -- and a signature after the name of its algorithm.
    let owner = name("hmac-sha256");
    let unknown = Data::Other {
        kind: 65_280,
        data: owner.wire().to_vec(),
    };
    let mx = |name: &[u8]| Data::Other {
        kind: TYPE_MX,
        data: [&b"\x00\x0A"[..], name].concat(),
    };
    let not_laid_out = mx(&[owner.wire(), b"\x01"].concat());
    let long_label = mx(&[&[64_u8][..], &[b'x'; 64], b"\x00"].concat());
    let long_name = mx(&[[&[63_u8][..], &[b'x'; 63]].concat().repeat(5), vec![0]].concat());
    for data in [unknown, not_laid_out, long_label, long_name] {
        let record = saying("hmac-sha256", data.clone());
        let bytes = written(Compression::Multicast, &[record]);
        let Data::Other { data: whole, .. } = &data else {
            panic!("bytes");
        };
        assert_eq!(data_on_the_wire(&bytes, owner.wire_length()), &whole[..]);
    }
    let signature = Record {
        name: name("hmac-sha256"),
        class: CLASS_ANY,
        ttl: 0,
        data: Data::TransactionSignature(Signature {
            algorithm: hmac_sha256(),
            signed: 1_700_000_000,
            fudge: 300,
            mac: vec![7; 32],
            original_id: 1,
            error: 0,
            other: Vec::new(),
        }),
    };
    // A signature is the last additional record (RFC 8945 section 5.1).
    let mut writer = Writer::new(0, Flags::default(), Compression::Unicast);
    writer
        .record(Section::Additional, &signature)
        .expect("written");
    let bytes = writer.finish().expect("written");
    assert!(
        data_on_the_wire(&bytes, owner.wire_length()).starts_with(hmac_sha256().wire()),
        "the algorithm whole, though its name was written before"
    );
    assert_eq!(
        message::read(&bytes).expect("read").additionals,
        [signature]
    );
}

#[test]
fn no_pointer_is_made_to_a_name_a_pointer_cannot_reach() {
    // Verifies: RFC 1035 section 4.1.4 -- a pointer's offset is fourteen
    // bits. Boundary: a name first written past byte 16,383 is written
    // whole again; one written before it is pointed to from anywhere.
    let early = saying("early.local", Data::Address4([10, 0, 0, 1].into()));
    let filler = saying("filler.local", Data::Text(vec![vec![b'x'; 255]; 64]));
    let late = saying("late.example", Data::Address4([10, 0, 0, 2].into()));
    let bytes = written(
        Compression::Unicast,
        &[
            early.clone(),
            filler,
            late.clone(),
            early.clone(),
            late.clone(),
        ],
    );
    // From the end: late whole, 14 bytes and its fields; before it early,
    // a pointer and its fields. Late was first written at 16,442 -- past
    // 0x3FFF, which no pointer reaches: early's 39 bytes after the header,
    // filler's 9, 10 and 16,384.
    let tail = &bytes[bytes.len() - (14 + 10 + 4) - (2 + 10 + 4)..];
    assert_eq!(
        &bytes[16_442..16_456],
        late.name.wire(),
        "late first, whole"
    );
    assert_eq!(&tail[..2], b"\xC0\x0C", "early a pointer");
    assert_eq!(&tail[16..30], late.name.wire(), "late whole again");
    let read = message::read(&bytes).expect("read");
    assert_eq!(read.answers[3], early);
    assert_eq!(read.answers[4], late);
}

#[test]
fn what_would_pass_a_limit_is_not_written_and_leaves_the_writer_as_it_was() {
    // Verifies: Writer::record_within and Writer::question_within -- a
    // record or a question that makes the message longer than the limit
    // is taken back whole: its bytes, its count and the suffixes a later
    // name may point to. Boundary: a limit of exactly the length written,
    // and one byte less. Oracle: a writer that never wrote what was taken
    // back, its suffix office.local pointed to by nothing.
    let first = saying("printer.local", Data::Address4([10, 0, 0, 5].into()));
    let taken_back = saying("scanner.office.local", Data::Address4([10, 0, 0, 6].into()));
    let after = saying("copier.office.local", Data::Address4([10, 0, 0, 7].into()));
    let question = asking("files.example");
    let mut writer = Writer::new(7, Flags::default(), Compression::Multicast);
    assert!(writer.question_within(&question, usize::MAX));
    assert!(writer.record_within(Section::Answer, &first, usize::MAX));
    let size = writer.size();
    let exactly = {
        let mut probe = writer.clone();
        assert!(probe.record_within(Section::Additional, &taken_back, usize::MAX));
        probe.size()
    };
    assert!(!writer.record_within(Section::Additional, &taken_back, exactly - 1));
    assert_eq!((writer.size(), writer.counts()), (size, [1, 1, 0, 0]));
    let mut asking_again = writer.clone();
    assert!(!asking_again.question_within(&question, size));
    let mut fitting = writer.clone();
    assert!(fitting.record_within(Section::Additional, &taken_back, exactly));
    assert_eq!(fitting.counts(), [1, 1, 0, 1]);
    writer
        .record(Section::Answer, &after)
        .expect("an answer again");
    assert_eq!(writer.finish().expect("written"), {
        let mut never = Writer::new(7, Flags::default(), Compression::Multicast);
        never.question(&question).expect("written");
        never.record(Section::Answer, &first).expect("written");
        never.record(Section::Answer, &after).expect("written");
        never.finish().expect("written")
    });
}

#[test]
fn a_message_s_parts_are_written_in_their_order() {
    // Verifies: RFC 1035 section 4.1 -- the questions, then the answers,
    // the authority and the additional records. Boundary: one part after a
    // later one, refused and nothing of it written; a record whose data no
    // message carries leaves nothing behind.
    let record = saying("a.local", Data::Address4([10, 0, 0, 1].into()));
    let question = asking("a.local");
    let mut writer = Writer::new(0, Flags::default(), Compression::Unicast);
    writer.record(Section::Authority, &record).expect("written");
    let size = writer.size();
    assert_eq!(
        writer
            .record(Section::Answer, &record)
            .map_err(|error| error.fault),
        Err(Fault::SectionOutOfOrder)
    );
    assert_eq!(
        writer.question(&question).map_err(|error| error.fault),
        Err(Fault::SectionOutOfOrder)
    );
    let too_long = saying("a.local", Data::Text(vec![vec![b'x'; 256]]));
    assert_eq!(
        writer.record(Section::Additional, &too_long),
        Err(Error::new(size + 2 + 10, Fault::TextStringTooLong))
    );
    assert_eq!((writer.size(), writer.counts()), (size, [0, 0, 1, 0]));
    writer
        .record(Section::Additional, &record)
        .expect("in order");
    let read = message::read(&writer.finish().expect("written")).expect("read");
    assert_eq!((read.authorities.len(), read.additionals.len()), (1, 1));
}

#[test]
fn a_message_s_records_written_compressed_read_back_as_they_were() {
    // Verifies: the multicast DNS responses a reflector passes -- a
    // service's pointer, SRV, TXT, address and NSEC, each name shared --
    // shrink by the names they share and read back as written. Oracle: the
    // reader, and the same message written whole by its parts' lengths.
    let instance = name("Laser._ipp._tcp.local");
    let host = name("laser.local");
    let answers = vec![
        saying("_ipp._tcp.local", Data::Pointer(instance.clone())),
        saying(
            "Laser._ipp._tcp.local",
            Data::Service {
                priority: 0,
                weight: 0,
                port: 631,
                target: host.clone(),
            },
        ),
        saying(
            "Laser._ipp._tcp.local",
            Data::Text(vec![b"txtvers=1".to_vec()]),
        ),
        saying("laser.local", Data::Address4([10, 0, 2, 5].into())),
        saying(
            "laser.local",
            Data::Other {
                kind: TYPE_NSEC,
                data: [host.wire(), b"\x00\x01\x40"].concat(),
            },
        ),
    ];
    let message = Message {
        answers,
        ..Message::default()
    };
    let compressed = message.multicast_bytes().expect("written");
    let whole: usize = HEADER
        + message
            .answers
            .iter()
            .map(|record| record.name.wire_length() + 10)
            .sum::<usize>()
        + instance.wire_length()
        + 6
        + host.wire_length()
        + 10
        + 4
        + host.wire_length()
        + 3;
    assert_eq!((compressed.len(), whole), (128, 223));
    assert_eq!(message::read(&compressed), Ok(message));
}

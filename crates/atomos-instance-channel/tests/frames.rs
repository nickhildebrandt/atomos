// SPDX-License-Identifier: Apache-2.0

//! The instance channel's frames against the format decision 0374
//! specifies: each message at its least and its most, every bound and the
//! value past it, a name that is not the format's, a kind of the other
//! way, trailing bytes; and for any message and any bytes, one encoding.

mod common;

use atomos_instance_channel::{
    Answer, CERTIFICATE, CREDENTIAL, CREDENTIAL_SECRET, Challenge, Direction, ENCRYPTED_SECRET,
    Enrolment, Error, HEADER, Header, Issued, Kind, LONGEST_CHAIN, MAGIC, NONCE, Octets,
    OutOfBounds, Proof, Reason, Refusal, Request, TPM_STRUCTURE, is_instance,
};
use proptest::prelude::{Just, Strategy, any, prop, prop_assert_eq, prop_oneof, proptest};

use common::{enrolment, octets, proof};

/// A challenge whose fields are each `length` bytes long, at most their
/// bound.
fn challenge(length: usize) -> Answer {
    Answer::Challenge(Challenge {
        credential: octets(length.min(CREDENTIAL), 0xc1),
        encrypted_secret: octets(length.min(ENCRYPTED_SECRET), 0xe5),
        certification_nonce: [0x01; NONCE],
        quote_nonce: [0x02; NONCE],
    })
}

/// The answer of `count` certificates of `length` bytes each.
fn issued(count: usize, length: usize) -> Answer {
    Answer::Issued(
        Issued::new(
            (0..count)
                .map(|at| octets(length, u8::try_from(at).expect("few")))
                .collect(),
        )
        .expect("within the chain's bound"),
    )
}

/// The frame of `kind` with `body`, its header written by hand from the
/// specification.
fn framed(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut frame = MAGIC.to_vec();
    frame.push(kind);
    frame.extend_from_slice(&u16::try_from(body.len()).expect("short").to_be_bytes());
    frame.extend_from_slice(body);
    frame
}

/// A field of bytes as the specification writes it: its length, then the
/// bytes.
fn field(bytes: &[u8]) -> Vec<u8> {
    let mut field = u16::try_from(bytes.len())
        .expect("short")
        .to_be_bytes()
        .to_vec();
    field.extend_from_slice(bytes);
    field
}

/// Verifies: REQ-IDENTITY-309. Technique: partition. Oracle: specification.
#[test]
fn each_message_is_the_frame_the_specification_writes_field_by_field() {
    let request = enrolment(3);
    let body = [field(&[0xe1; 3]), field(&[0xa1; 3])].concat();
    assert_eq!(request.encoded(), framed(1, &body));
    assert_eq!(Request::read(&framed(1, &body)), Ok(request));
    let body: Vec<u8> = [
        field(&[0x5e; 2]),
        field(&[0x1c; 2]),
        field(&[0xce; 2]),
        field(&[0xc5; 2]),
        field(&[0x90; 2]),
        field(&[0x95; 2]),
    ]
    .concat();
    assert_eq!(proof(2).encoded(), framed(2, &body));
    let body = [
        field(&[0xc1; 4]),
        field(&[0xe5; 4]),
        vec![0x01; 32],
        vec![0x02; 32],
    ]
    .concat();
    assert_eq!(challenge(4).encoded(), framed(17, &body));
    let body = [vec![2], field(&[0; 5]), field(&[1; 5])].concat();
    assert_eq!(issued(2, 5).encoded(), framed(18, &body));
    let Ok(Answer::Issued(chain)) = Answer::read(&framed(18, &body)) else {
        panic!("a chain of two");
    };
    assert_eq!(
        chain
            .certificates()
            .iter()
            .map(|certificate| certificate.bytes().to_vec())
            .collect::<Vec<_>>(),
        [vec![0; 5], vec![1; 5]]
    );
    // Each message names the kind its frame carries.
    for (request, kind) in [(enrolment(1), Kind::Enrolment), (proof(1), Kind::Proof)] {
        assert_eq!(request.kind(), kind);
        assert_eq!(request.encoded()[MAGIC.len()], kind.number());
    }
    for (answer, kind) in [
        (challenge(1), Kind::Challenge),
        (issued(1, 1), Kind::Issued),
        (
            Answer::Refusal(Refusal {
                reason: Reason::Quote,
            }),
            Kind::Refusal,
        ),
    ] {
        assert_eq!(answer.kind(), kind);
        assert_eq!(answer.encoded()[MAGIC.len()], kind.number());
    }
    for reason in Reason::ALL {
        let refusal = Answer::Refusal(Refusal { reason });
        assert_eq!(refusal.encoded(), framed(19, &[reason.number()]));
        assert_eq!(Answer::read(&framed(19, &[reason.number()])), Ok(refusal));
    }
    assert_eq!(&MAGIC[..], b"atomos-instance");
    assert_eq!(HEADER, 18);
}

/// Verifies: REQ-IDENTITY-309. Technique: boundary. Oracle: specification.
#[test]
fn every_field_is_read_from_one_byte_to_its_bound_and_refused_empty_or_past_it() {
    // The least and the most of every message, and one short of the most
    // (§7a rule 6), read back.
    for request in [
        enrolment(1),
        enrolment(TPM_STRUCTURE - 1),
        enrolment(CERTIFICATE - 1),
        enrolment(CERTIFICATE),
        proof(1),
        proof(CREDENTIAL_SECRET - 1),
        proof(TPM_STRUCTURE - 1),
        proof(TPM_STRUCTURE),
    ] {
        assert_eq!(Request::read(&request.encoded()), Ok(request));
    }
    for answer in [
        challenge(1),
        challenge(CREDENTIAL - 1),
        challenge(ENCRYPTED_SECRET - 1),
        challenge(ENCRYPTED_SECRET),
        issued(1, 1),
        issued(LONGEST_CHAIN - 1, CERTIFICATE - 1),
        issued(LONGEST_CHAIN, CERTIFICATE),
    ] {
        assert_eq!(Answer::read(&answer.encoded()), Ok(answer));
    }
    // Each bound: the value at it is a field, the value past it and none
    // are not, made or read.
    for (longest, made) in [
        (
            CERTIFICATE,
            Octets::<CERTIFICATE>::new(vec![0; CERTIFICATE + 1]).map(drop),
        ),
        (
            TPM_STRUCTURE,
            Octets::<TPM_STRUCTURE>::new(vec![0; TPM_STRUCTURE + 1]).map(drop),
        ),
        (
            CREDENTIAL,
            Octets::<CREDENTIAL>::new(vec![0; CREDENTIAL + 1]).map(drop),
        ),
        (
            ENCRYPTED_SECRET,
            Octets::<ENCRYPTED_SECRET>::new(vec![0; ENCRYPTED_SECRET + 1]).map(drop),
        ),
        (
            CREDENTIAL_SECRET,
            Octets::<CREDENTIAL_SECRET>::new(vec![0; CREDENTIAL_SECRET + 1]).map(drop),
        ),
    ] {
        assert_eq!(
            made,
            Err(OutOfBounds {
                length: longest + 1,
                longest
            })
        );
    }
    assert_eq!(
        Octets::<CERTIFICATE>::new(Vec::new()),
        Err(OutOfBounds {
            length: 0,
            longest: CERTIFICATE
        })
    );
    assert_eq!(
        Octets::<TPM_STRUCTURE>::new(vec![7; TPM_STRUCTURE]).map(|field| field.bytes().len()),
        Ok(TPM_STRUCTURE)
    );
    // Read: an attestation key one past its bound, and one empty.
    for (length, refused) in [(TPM_STRUCTURE + 1, TPM_STRUCTURE + 1), (0, 0)] {
        let body = [field(&[1; 8]), field(&vec![2; length])].concat();
        assert_eq!(
            Request::read(&framed(1, &body)),
            Err(Error::Field {
                field: "attestation key",
                length: refused,
                longest: TPM_STRUCTURE
            })
        );
    }
}

/// Verifies: REQ-IDENTITY-309. Technique: boundary. Oracle: specification.
#[test]
fn a_chain_is_one_to_its_bound_of_certificates_each_a_field() {
    // A chain of none and one past its bound, made and read.
    assert_eq!(
        Issued::new(Vec::new()),
        Err(OutOfBounds {
            length: 0,
            longest: LONGEST_CHAIN
        })
    );
    assert_eq!(
        Issued::new(vec![octets(1, 0); LONGEST_CHAIN + 1]),
        Err(OutOfBounds {
            length: LONGEST_CHAIN + 1,
            longest: LONGEST_CHAIN
        })
    );
    for count in [0, 5] {
        assert_eq!(
            Answer::read(&framed(18, &[count])),
            Err(Error::Count { count })
        );
    }
    // A chain whose second certificate is empty.
    let body = [vec![2], field(&[1; 3]), field(&[])].concat();
    assert_eq!(
        Answer::read(&framed(18, &body)),
        Err(Error::Field {
            field: "certificate",
            length: 0,
            longest: CERTIFICATE
        })
    );
}

/// Verifies: REQ-IDENTITY-309. Technique: partition. Oracle: specification.
/// The kinds each way are the ones its reader reads, and no others: a kind
/// added to a way fails here before a reader takes it for another.
#[test]
fn the_kinds_of_each_way_are_the_ones_its_reader_reads() {
    let of_way = |way: Direction| -> Vec<u8> {
        (0..=u8::MAX)
            .filter(|number| Kind::of(*number).is_some_and(|kind| kind.direction() == way))
            .collect()
    };
    assert_eq!(of_way(Direction::Request), [1, 2]);
    assert_eq!(of_way(Direction::Answer), [17, 18, 19]);
}

/// Verifies: REQ-IDENTITY-309. Technique: boundary, partition. Oracle: specification.
#[test]
fn a_header_is_read_to_its_kind_s_bound_and_refused_past_it_without_its_name_or_of_another_way() {
    let header = |kind: u8, length: u16| {
        let mut bytes = [0; HEADER];
        bytes[..MAGIC.len()].copy_from_slice(MAGIC);
        bytes[MAGIC.len()] = kind;
        bytes[MAGIC.len() + 1..].copy_from_slice(&length.to_be_bytes());
        bytes
    };
    for kind in Kind::ALL {
        let longest = u16::try_from(kind.longest_body()).expect("every bound below 2^16");
        let way = kind.direction();
        assert_eq!(
            Header::read(header(kind.number(), longest), way),
            Ok(Header {
                kind,
                length: usize::from(longest)
            })
        );
        assert_eq!(
            Header::read(header(kind.number(), longest + 1), way),
            Err(Error::Length {
                kind,
                length: usize::from(longest) + 1
            })
        );
        assert_eq!(Kind::of(kind.number()), Some(kind));
    }
    // The bounds as the specification sums them.
    assert_eq!(Kind::Enrolment.longest_body(), 2 + 4096 + 2 + 1024);
    assert_eq!(Kind::Proof.longest_body(), 2 + 64 + 5 * (2 + 1024));
    assert_eq!(Kind::Challenge.longest_body(), 2 + 132 + 2 + 512 + 64);
    assert_eq!(Kind::Issued.longest_body(), 1 + 4 * (2 + 4096));
    assert_eq!(Kind::Refusal.longest_body(), 1);
    // A number no kind has; a kind of the other way, each way.
    for number in [0, 3, 16, 20, 32, 33, 255] {
        assert_eq!(
            Header::read(header(number, 0), Direction::Request),
            Err(Error::Kind { number })
        );
    }
    assert_eq!(
        Header::read(header(17, 1), Direction::Request),
        Err(Error::Direction {
            kind: Kind::Challenge,
            way: Direction::Request
        })
    );
    assert_eq!(
        Request::read(&challenge(1).encoded()),
        Err(Error::Direction {
            kind: Kind::Challenge,
            way: Direction::Request
        })
    );
    assert_eq!(
        Answer::read(&enrolment(1).encoded()),
        Err(Error::Direction {
            kind: Kind::Enrolment,
            way: Direction::Answer
        })
    );
    // Not the format's name: one byte changed, and another format's
    // bytes -- an SSH client's greeting among them.
    let mut renamed = header(1, 0);
    renamed[0] = b'A';
    assert_eq!(Header::read(renamed, Direction::Request), Err(Error::Magic));
    assert_eq!(
        Request::read(b"SSH-2.0-OpenSSH_10.0\r\n"),
        Err(Error::Magic)
    );
}

/// Verifies: REQ-IDENTITY-309. Technique: boundary, partition. Oracle: specification.
#[test]
fn a_frame_cut_short_or_followed_by_bytes_or_naming_an_unknown_reason_is_refused() {
    let frame = proof(9).encoded();
    // Cut anywhere: within the header, within the body.
    for cut in [0, HEADER - 1, HEADER, frame.len() - 1] {
        assert_eq!(Request::read(&frame[..cut]), Err(Error::Short), "{cut}");
    }
    // A body its header calls longer than its fields: the last field
    // reaches past the body's end.
    let body = [field(&[1; 4]), vec![0, 9, 1]].concat();
    assert_eq!(Request::read(&framed(1, &body)), Err(Error::Short));
    // Bytes after the frame, and bytes inside the body after its last
    // field.
    let mut longer = frame.clone();
    longer.push(0);
    assert_eq!(Request::read(&longer), Err(Error::Trailing { count: 1 }));
    let body = [field(&[1; 4]), field(&[2; 4]), vec![0, 0]].concat();
    assert_eq!(
        Request::read(&framed(1, &body)),
        Err(Error::Trailing { count: 2 })
    );
    // A nonce cut short, an unknown reason, a refusal with nothing.
    let body = [field(&[1]), field(&[2]), vec![0; NONCE + 3]].concat();
    assert_eq!(Answer::read(&framed(17, &body)), Err(Error::Short));
    for number in [0, 10, 255] {
        assert_eq!(
            Answer::read(&framed(19, &[number])),
            Err(Error::Reason { number })
        );
    }
    assert_eq!(Answer::read(&framed(19, &[])), Err(Error::Short));
    for (reason, number) in Reason::ALL.into_iter().zip(1..) {
        assert_eq!(reason.number(), number);
        assert_eq!(Reason::of(number), Some(reason));
    }
}

/// Verifies: REQ-IDENTITY-309. Technique: partition. Oracle: specification.
#[test]
fn only_a_context_id_above_the_host_s_is_an_instance_s() {
    // vsock(7): 0 the hypervisor, 1 the local loopback, 2 the host, and
    // `VMADDR_CID_ANY` no peer at all.
    for cid in [0, 1, 2, u32::MAX] {
        assert!(!is_instance(cid), "{cid}");
    }
    for cid in [3, 2_145_716_117, u32::MAX - 1] {
        assert!(is_instance(cid), "{cid}");
    }
}

/// Any field of 1 to `LONGEST` bytes.
fn any_octets<const LONGEST: usize>() -> impl Strategy<Value = Octets<LONGEST>> {
    prop::collection::vec(any::<u8>(), 1..=LONGEST)
        .prop_map(|bytes| Octets::new(bytes).expect("within"))
}

/// Any request.
fn any_request() -> impl Strategy<Value = Request> {
    prop_oneof![
        (any_octets(), any_octets()).prop_map(|(endorsement_certificate, attestation_key)| {
            Request::Enrolment(Enrolment {
                endorsement_certificate,
                attestation_key,
            })
        }),
        (
            any_octets(),
            any_octets(),
            any_octets(),
            any_octets(),
            any_octets(),
            any_octets()
        )
            .prop_map(
                |(
                    credential_secret,
                    instance_key,
                    certification,
                    certification_signature,
                    quote,
                    quote_signature,
                )| {
                    Request::Proof(Proof {
                        credential_secret,
                        instance_key,
                        certification,
                        certification_signature,
                        quote,
                        quote_signature,
                    })
                }
            ),
    ]
}

/// Any answer.
fn any_answer() -> impl Strategy<Value = Answer> {
    prop_oneof![
        (
            any_octets(),
            any_octets(),
            any::<[u8; NONCE]>(),
            any::<[u8; NONCE]>()
        )
            .prop_map(
                |(credential, encrypted_secret, certification_nonce, quote_nonce)| {
                    Answer::Challenge(Challenge {
                        credential,
                        encrypted_secret,
                        certification_nonce,
                        quote_nonce,
                    })
                }
            ),
        prop::collection::vec(any_octets(), 1..=LONGEST_CHAIN)
            .prop_map(|chain| Answer::Issued(Issued::new(chain).expect("within"))),
        prop::sample::select(Reason::ALL.to_vec())
            .prop_map(|reason| Answer::Refusal(Refusal { reason })),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-IDENTITY-309. Technique: property. Oracle: relation.
    #[test]
    fn any_message_is_read_back_from_its_frame(
        request in any_request(), answer in any_answer()
    ) {
        prop_assert_eq!(Request::read(&request.encoded()), Ok(request));
        prop_assert_eq!(Answer::read(&answer.encoded()), Ok(answer));
    }

    /// Verifies: REQ-IDENTITY-309. Technique: property. Oracle: invariant.
    /// Canonical: whatever bytes are read as a message are that message's
    /// one frame, byte for byte; any others are refused, never a panic.
    #[test]
    fn any_bytes_read_as_a_message_are_its_one_frame(
        kind in prop_oneof![Just(1_u8), Just(2), Just(17), Just(18), Just(19), any::<u8>()],
        body in prop::collection::vec(any::<u8>(), 0..600),
        lengths in prop::collection::vec(0_u16..40, 1..8),
    ) {
        // Bodies of short fields as often as bytes at random, so that the
        // reader's acceptance is reached, not only its refusals.
        let fields: Vec<u8> = lengths.iter().flat_map(|length| field(&vec![3; usize::from(*length)])).collect();
        for input in [framed(kind, &body), framed(kind, &fields), framed(kind, &[[1].as_slice(), &fields].concat())] {
            if let Ok(request) = Request::read(&input) {
                prop_assert_eq!(request.encoded(), input.clone());
            }
            if let Ok(answer) = Answer::read(&input) {
                prop_assert_eq!(answer.encoded(), input.clone());
            }
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The reader of requests and the key's holder as two ends of a socket
//! pair (CONTRIBUTING §11d): the partition over the forms a request is
//! signed in -- in its `Authorization` header, as a presigned URL, and
//! with an `aws-chunked` body without and with a signed trailer -- read by
//! a reader whose signer is the holder across the pair, and by one whose
//! signer is the one that holds keys, in its own process: each form comes
//! to the same, a request whose string to sign differs by a byte is
//! refused alike, and the holder refuses any other kind of request by
//! name. The oracle is the reading in one process, which atomos-s3's own
//! tests hold to AWS's documented examples.

use std::os::fd::OwnedFd;

use atomos_cryptography::digest;
use atomos_event_loop::EventLoop;
use atomos_http::{Request, RequestLine};
use atomos_s3::Timestamp;
use atomos_s3::chunked::{Decoder, Limits};
use atomos_s3::signature::seam::Answer;
use atomos_s3::signature::{
    AccessKeys, AmzDate, Body, CanonicalRequest, Claim, Credential, Signature, Signed, Signer,
    Unjudged, Verdict, Verified, canonical_request, header_line, verify,
};
use atomos_s3_keys::{Remote, hold};
use atomos_secret::SecretString;
use atomos_syscall::net::{AddressFamily, SocketType, socketpair};

/// AWS's examples' access key.
const ACCESS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";

/// AWS's examples' scope.
const SCOPE: &str = "20130524/us-east-1/s3/aws4_request";

/// The signature of AWS's "Example: GET Object".
const GET_OBJECT: &str = "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41";

/// The signature of AWS's presigned-URL example.
const PRESIGNED: &str = "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404";

/// The seed of AWS's streaming example, and its chunks' signatures.
const STREAMING: [&str; 4] = [
    "4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9",
    "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648",
    "0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497",
    "b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9",
];

/// The examples' one key, as the signer holds it.
fn example() -> AccessKeys {
    AccessKeys::new([(
        ACCESS_KEY.to_owned(),
        SecretString::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into()),
    )])
    .expect("the examples' key")
}

/// A head of `method` for `target` with `headers`.
fn head(method: &str, target: &str, headers: &[(&str, &str)]) -> Request {
    headers.iter().fold(
        Request::new(RequestLine::new(method, target).expect("a request line")),
        |head, (name, value)| head.with(name, value).expect("a field"),
    )
}

/// A form a request is signed in: its head, its body, and the claims a
/// reader that reads it asks, in their order.
struct Case {
    /// What it is.
    name: &'static str,
    /// The head.
    head: Request,
    /// The body, where it is `aws-chunked`.
    body: Option<Vec<u8>>,
    /// What each claim is over and the signature it carries.
    claims: Vec<(Signed, Signature)>,
}

/// The signature `text` writes.
fn signature(text: &str) -> Signature {
    Signature::read(text.as_bytes()).expect("a signature")
}

/// The SHA-256 of `bytes`.
fn sha256(bytes: &[u8]) -> [u8; 32] {
    digest::standard(digest::Standard::AwsSignatureV4, bytes)
}

/// AWS's "Example: GET Object", signed in its header.
fn header_signed() -> Case {
    let canonical = "GET\n/test.txt\n\nhost:examplebucket.s3.amazonaws.com\nrange:bytes=0-9\nx-amz-content-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\nx-amz-date:20130524T000000Z\n\nhost;range;x-amz-content-sha256;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    Case {
        name: "header-signed",
        head: head(
            "GET",
            "/test.txt",
            &[
                ("host", "examplebucket.s3.amazonaws.com"),
                ("range", "bytes=0-9"),
                (
                    "x-amz-content-sha256",
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                ),
                ("x-amz-date", "20130524T000000Z"),
                (
                    "authorization",
                    &format!(
                        "AWS4-HMAC-SHA256 Credential={ACCESS_KEY}/{SCOPE},SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature={GET_OBJECT}"
                    ),
                ),
            ],
        ),
        body: None,
        claims: vec![(Signed::request(canonical), signature(GET_OBJECT))],
    }
}

/// AWS's presigned-URL example.
fn presigned() -> Case {
    let canonical = "GET\n/test.txt\nX-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host\nhost:examplebucket.s3.amazonaws.com\n\nhost\nUNSIGNED-PAYLOAD";
    Case {
        name: "presigned",
        head: head(
            "GET",
            &format!(
                "/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature={PRESIGNED}"
            ),
            &[("host", "examplebucket.s3.amazonaws.com")],
        ),
        body: None,
        claims: vec![(Signed::request(canonical), signature(PRESIGNED))],
    }
}

/// AWS's streaming example: three chunks, no trailer.
fn chunked() -> Case {
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={ACCESS_KEY}/{SCOPE},SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class,Signature={}",
        STREAMING[0]
    );
    let head = head(
        "PUT",
        "/examplebucket/chunkObject.txt",
        &[
            ("host", "s3.amazonaws.com"),
            ("x-amz-date", "20130524T000000Z"),
            ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
            ("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
            ("content-encoding", "aws-chunked"),
            ("x-amz-decoded-content-length", "66560"),
            ("content-length", "66824"),
            ("authorization", &authorization),
        ],
    );
    let canonical = "PUT\n/examplebucket/chunkObject.txt\n\ncontent-encoding:aws-chunked\ncontent-length:66824\nhost:s3.amazonaws.com\nx-amz-content-sha256:STREAMING-AWS4-HMAC-SHA256-PAYLOAD\nx-amz-date:20130524T000000Z\nx-amz-decoded-content-length:66560\nx-amz-storage-class:REDUCED_REDUNDANCY\n\ncontent-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class\nSTREAMING-AWS4-HMAC-SHA256-PAYLOAD";
    let mut body = Vec::new();
    let mut claims = vec![(Signed::request(canonical), signature(STREAMING[0]))];
    for (at, size) in [65_536, 1_024, 0].into_iter().enumerate() {
        let data = vec![b'a'; size];
        body.extend_from_slice(
            format!("{size:x};chunk-signature={}\r\n", STREAMING[at + 1]).as_bytes(),
        );
        body.extend_from_slice(&data);
        body.extend_from_slice(b"\r\n");
        claims.push((
            Signed::Chunk {
                previous: signature(STREAMING[at]),
                chunk: sha256(&data),
            },
            signature(STREAMING[at + 1]),
        ));
    }
    Case {
        name: "aws-chunked",
        head,
        body: Some(body),
        claims,
    }
}

/// A body of one chunk and a signed trailer, signed here as a client
/// holding the examples' key signs it.
fn chunked_with_trailer() -> Case {
    let keys = example();
    let credential = Credential::read(&format!("{ACCESS_KEY}/{SCOPE}")).expect("a credential");
    let date = AmzDate::read(b"20130524T000000Z").expect("a date");
    let sign = |over: &Signed| {
        keys.sign(&credential, date, over)
            .expect("signed")
            .expect("the examples' key")
    };
    let fields = [
        ("host", "s3.amazonaws.com"),
        (
            "x-amz-content-sha256",
            "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER",
        ),
        ("x-amz-date", "20130524T000000Z"),
        ("x-amz-decoded-content-length", "4"),
        ("x-amz-trailer", "x-amz-checksum-crc32"),
    ];
    let lines: Vec<(&str, String)> = fields
        .iter()
        .map(|(name, value)| (*name, header_line([*value].into_iter())))
        .collect();
    let query = atomos_uri::Query::default();
    let canonical = canonical_request(&CanonicalRequest {
        method: "PUT",
        path: "/examplebucket/trailed.txt",
        query: &query,
        unsigned_parameter: None,
        headers: &lines,
        payload: "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER",
    })
    .expect("a canonical request");
    let request = Signed::request(&canonical);
    let seed = sign(&request);
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={ACCESS_KEY}/{SCOPE},SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-trailer,Signature={seed}"
    );
    let mut headers = fields.to_vec();
    headers.push(("authorization", &authorization));
    let first = Signed::Chunk {
        previous: seed,
        chunk: sha256(b"data"),
    };
    let first_signature = sign(&first);
    let completion = Signed::Chunk {
        previous: first_signature,
        chunk: sha256(b""),
    };
    let completion_signature = sign(&completion);
    let trailer = Signed::Trailer {
        previous: completion_signature,
        trailer: sha256(b"x-amz-checksum-crc32:rfWBCw==\n"),
    };
    let trailer_signature = sign(&trailer);
    let body = format!(
        "4;chunk-signature={first_signature}\r\ndata\r\n0;chunk-signature={completion_signature}\r\nx-amz-checksum-crc32:rfWBCw==\r\nx-amz-trailer-signature:{trailer_signature}\r\n\r\n"
    );
    Case {
        name: "aws-chunked with a trailer",
        head: head("PUT", "/examplebucket/trailed.txt", &headers),
        body: Some(body.into_bytes()),
        claims: vec![
            (request, seed),
            (first, first_signature),
            (completion, completion_signature),
            (trailer, trailer_signature),
        ],
    }
}

/// A signer that asks `inner` and records every claim it asked, in order.
struct Recording<S> {
    /// Who judges.
    inner: S,
    /// What was asked.
    asked: std::cell::RefCell<Vec<Claim>>,
}

impl<S: Signer> Signer for Recording<S> {
    fn matches(&self, claim: &Claim) -> Result<Verdict, Unjudged> {
        self.asked.borrow_mut().push(claim.clone());
        self.inner.matches(claim)
    }
}

/// What reading `case` came to through `signer`: who signed it, the
/// body's bytes handed on, and how many headers its trailer gave -- or the
/// refusal, said.
fn read(case: &Case, signer: &impl Signer) -> Result<(String, Vec<u8>, usize), String> {
    let now = Timestamp::from_second(1_369_353_600).expect("the examples' time");
    let said = |error: &dyn std::error::Error| atomos_error::said(error);
    let Verified::Signed { access_key, body } =
        verify(&case.head, signer, now).map_err(|error| said(&error))?
    else {
        return Err("anonymous".to_owned());
    };
    let Body::Chunked {
        form,
        seed,
        decoded_length,
        trailers,
    } = body
    else {
        return Ok((access_key, Vec::new(), 0));
    };
    let chain = seed.map(|seed| seed.chain(signer));
    let mut decoder = Decoder::new(form, chain, decoded_length, trailers, Limits::DEFAULT)
        .map_err(|error| said(&error))?;
    let mut delivered = Vec::new();
    decoder
        .push(case.body.as_deref().unwrap_or_default(), &mut |bytes| {
            delivered.extend_from_slice(bytes);
        })
        .map_err(|error| said(&error))?;
    let trailer = decoder.finish().map_err(|error| said(&error))?;
    Ok((access_key, delivered, trailer.len()))
}

/// `case` with the first byte of its first chunk's data changed, where its
/// body is `aws-chunked`: the chunk another than the one signed.
fn swapped(case: &Case) -> Option<Case> {
    let mut body = case.body.clone()?;
    let data = body.windows(2).position(|pair| pair == b"\r\n")? + 2;
    body[data] ^= 1;
    Some(Case {
        name: case.name,
        head: case.head.clone(),
        body: Some(body),
        claims: Vec::new(),
    })
}

/// `case` with its signed header `name` given as `value`: its string to
/// sign a byte off.
fn changed(case: Case, name: &str, value: &str) -> Case {
    let head =
        case.head
            .fields()
            .iter()
            .fold(Request::new(case.head.line().clone()), |head, field| {
                let given = if field.named(name) {
                    value.as_bytes()
                } else {
                    field.value()
                };
                head.with(field.name(), given).expect("a field")
            });
    Case { head, ..case }
}

/// The holder of the examples' key, on a loop of its own in a thread of
/// its own, serving `connection`; whether its run ended without a fault.
fn holding(connection: OwnedFd) -> std::thread::JoinHandle<bool> {
    std::thread::spawn(move || {
        let mut event_loop = EventLoop::<()>::new().expect("a loop");
        hold(
            &event_loop.handle(),
            connection,
            example(),
            event_loop.stop(),
        )
        .expect("held");
        event_loop.run(&mut (), |()| None).is_ok()
    })
}

#[test]
fn every_signed_form_comes_to_the_same_across_the_pair_as_in_one_process() {
    // Partition: the four signed forms, each whole and with a signed
    // header a byte off. Oracle: the reading in one process.
    let (reader, holder) =
        socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a pair");
    let serving = holding(holder);
    let remote = Recording {
        inner: Remote::new(reader),
        asked: std::cell::RefCell::new(Vec::new()),
    };
    let in_process = example();
    for (case, header) in [
        (header_signed(), ("range", "bytes=0-8")),
        (presigned(), ("host", "examplebucket.s3.amazonaws.con")),
        (chunked(), ("x-amz-storage-class", "REDUCED_REDUNDANCZ")),
        (
            chunked_with_trailer(),
            ("x-amz-trailer", "x-amz-checksum-crc32c"),
        ),
    ] {
        let name = case.name;
        let across = read(&case, &remote);
        assert!(across.is_ok(), "{name}: {across:?}");
        assert_eq!(across, read(&case, &in_process), "{name}");
        let asked: Vec<(Signed, Signature)> = remote
            .asked
            .take()
            .into_iter()
            .map(|claim| (claim.over, claim.signature))
            .collect();
        assert_eq!(asked, case.claims, "{name}");
        if let Some(swapped) = swapped(&case) {
            // A chunk's bytes a byte off: refused at that chunk, the first,
            // after the request's claim and the chunk's own were asked.
            let refused = read(&swapped, &remote);
            assert_eq!(
                refused,
                Err("chunk 0's signature does not hold".to_owned()),
                "{name}"
            );
            assert_eq!(refused, read(&swapped, &in_process), "{name}");
            assert_eq!(remote.asked.take().len(), 2, "{name}");
        }
        let off = changed(case, header.0, header.1);
        let refused = read(&off, &remote);
        assert_eq!(
            refused,
            Err("the signature does not match".to_owned()),
            "{name}"
        );
        assert_eq!(refused, read(&off, &in_process), "{name}");
        // Refused at the request's own claim: no body was read.
        assert_eq!(remote.asked.take().len(), 1, "{name}");
    }
    drop(remote);
    assert!(serving.join().expect("ended"));
}

#[test]
fn a_request_to_the_holder_of_any_other_kind_is_refused_by_name() {
    // Partition: a record whose operation is none of the seam's two, sent
    // on the pair as a reader's request is; and one of no version of the
    // seam's. Each is answered as refused, naming why, and the holder
    // goes on.
    let (reader, holder) =
        socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a pair");
    let serving = holding(holder);
    let records = atomos_signer::session::Records::within(reader, atomos_s3_keys::PATIENCE);
    for (record, said) in [
        (
            vec![1, 3, 0, 0],
            "no operation of the seam is named by 3; its two are request (1) and chain-step (2)",
        ),
        (vec![2, 1], "a record of the seam's version 2, not 1"),
    ] {
        let answered = records.exchange(&record).expect("answered");
        assert_eq!(
            Answer::read(&answered).expect("an answer"),
            Answer::Refused(said.to_owned())
        );
    }
    drop(records);
    assert!(serving.join().expect("ended"));
}

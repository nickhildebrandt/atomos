// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The decoder's tests: AWS's documented examples as known answers, the
//! limit's boundaries, the chain's transitions, a partition of every
//! refusal, and any fragmentation of a body against its one push.

#![cfg(test)]

use atomos_cryptography::digest::{self, Sha2};
use atomos_cryptography::mac;
use atomos_http::Fields;
use atomos_secret::SecretString;
use proptest::prelude::*;

use super::{Decoder, Error, Limits, MOST_SIGNED_CHUNK, SIGNED_CHUNK};
use crate::signature::{
    AccessKeys, AmzDate, Chain, Claim, Credential, Seed, Signature, Signer, Streaming, Unjudged,
    Verdict,
};

/// A form, its chain where it is signed, and the trailer's headers its
/// request declares.
type Form = (Streaming, Option<Chain<AccessKeys>>, Vec<String>);

/// The trailer every test declares that names no other: a CRC-32.
const CRC32: &str = "x-amz-checksum-crc32";

/// Chunks signed from `seed`, no trailer.
fn signed(seed: &str) -> Form {
    (Streaming::SignedChunks, Some(chain(seed)), Vec::new())
}

/// Chunks signed from `seed`, and a signed trailer of `names`.
fn signed_trailer(seed: &str, names: &[&str]) -> Form {
    (
        Streaming::SignedChunksAndTrailer,
        Some(chain(seed)),
        names.iter().map(|name| (*name).to_owned()).collect(),
    )
}

/// Chunks unsigned, and a trailer of `names`.
fn unsigned_trailer(names: &[&str]) -> Form {
    (
        Streaming::UnsignedChunksAndTrailer,
        None,
        names.iter().map(|name| (*name).to_owned()).collect(),
    )
}

/// A decoder of `form`.
fn decoder(form: Form, length: u64, limits: Limits) -> Decoder<AccessKeys> {
    Decoder::new(form.0, form.1, length, form.2, limits).expect("a decoder")
}

/// The secret access key of AWS's examples.
const SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

/// The time of AWS's examples.
const DATE: &str = "20130524T000000Z";

/// The scope of AWS's examples.
const SCOPE: &str = "20130524/us-east-1/s3/aws4_request";

/// The seed of AWS's streaming example: the signature of its request.
const SEED: &str = "4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9";

/// The seed of AWS's example with a trailer.
const TRAILER_SEED: &str = "106e2a8a18243abcf37539882f36619c00e2dfc72633413f02d3b74544bfeb8e";

/// The SHA-256 of nothing.
const NOTHING: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// An access key ID of no account: what is signed here never names it --
/// a chunk's and a trailer's strings to sign carry the scope alone, and a
/// request's claim its canonical digest -- so AWS's examples hold under it.
const ACCESS_KEY: &str = "AKIDEXAMPLE";

/// The key AWS's examples sign their chunks with, derived as AWS's
/// "derive a signing key" page writes it -- here, from the page, not by
/// the signer the decoder asks.
fn key() -> mac::Key {
    mac::Key::over(Sha2::Sha256, format!("AWS4{SECRET}").as_bytes())
        .and_then(|key| key.chained(b"20130524"))
        .and_then(|key| key.chained(b"us-east-1"))
        .and_then(|key| key.chained(b"s3"))
        .and_then(|key| key.chained(b"aws4_request"))
        .expect("a key")
}

/// The signature `key` makes of `text`, in its 64 digits.
fn signed_by_key(text: &str) -> String {
    atomos_hexadecimal::encode(key().sign::<32>(text.as_bytes()).expect("signed"))
}

/// The one key of AWS's examples, as the signer holds it.
fn keys() -> AccessKeys {
    AccessKeys::new([(ACCESS_KEY.to_owned(), SecretString::new(SECRET.into()))]).expect("keys")
}

/// The seed of AWS's examples' chain, its request's signature `seed`.
fn seed(seed: &str) -> Seed {
    Seed {
        credential: Credential::read(&format!("{ACCESS_KEY}/{SCOPE}")).expect("a credential"),
        date: AmzDate::read(DATE.as_bytes()).expect("a date"),
        signature: Signature::read(seed.as_bytes()).expect("a seed"),
    }
}

/// The chain of AWS's examples from `seed`, walked by the signer that
/// holds their key.
fn chain(from: &str) -> Chain<AccessKeys> {
    seed(from).chain(keys())
}

/// A chunk's signature over `previous`, as AWS's streaming page writes
/// its string to sign -- written here from the page, not from the
/// decoder's chain.
fn chunk_signature(previous: &str, data: &[u8]) -> String {
    let hash = atomos_hexadecimal::encode(digest::standard(digest::Standard::AwsSignatureV4, data));
    signed_by_key(&format!(
        "AWS4-HMAC-SHA256-PAYLOAD\n{DATE}\n{SCOPE}\n{previous}\n{NOTHING}\n{hash}"
    ))
}

/// A trailer's signature over `previous`, as AWS's trailer page writes its
/// string to sign.
fn trailer_signature(previous: &str, canonical: &str) -> String {
    let hash = atomos_hexadecimal::encode(digest::standard(
        digest::Standard::AwsSignatureV4,
        canonical.as_bytes(),
    ));
    signed_by_key(&format!(
        "AWS4-HMAC-SHA256-TRAILER\n{DATE}\n{SCOPE}\n{previous}\n{hash}"
    ))
}

/// A body of `chunks` -- signed from `seed` where there is one -- and a
/// trailer of `trailer` where there is one, signed where the body is: the
/// form AWS's pages and the SDKs write, ending in the empty line.
fn body(chunks: &[&[u8]], seed: Option<&str>, trailer: Option<&[(&str, &str)]>) -> Vec<u8> {
    let mut written = Vec::new();
    let mut previous = seed.map(str::to_owned);
    for data in chunks.iter().chain([&&b""[..]]) {
        match &mut previous {
            Some(previous) => {
                let signature = chunk_signature(previous, data);
                written.extend_from_slice(
                    format!("{:x};chunk-signature={signature}\r\n", data.len()).as_bytes(),
                );
                *previous = signature;
            }
            None => written.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes()),
        }
        if !data.is_empty() {
            written.extend_from_slice(data);
            written.extend_from_slice(b"\r\n");
        }
    }
    if let Some(headers) = trailer {
        let mut sorted = headers.to_vec();
        sorted.sort_unstable();
        let mut canonical = String::new();
        for (name, value) in &sorted {
            canonical.push_str(name);
            canonical.push(':');
            canonical.push_str(value);
            canonical.push('\n');
        }
        for (name, value) in headers {
            written.extend_from_slice(format!("{name}:{value}\r\n").as_bytes());
        }
        if let Some(previous) = &previous {
            let signature = trailer_signature(previous, &canonical);
            written
                .extend_from_slice(format!("x-amz-trailer-signature:{signature}\r\n").as_bytes());
        }
    }
    written.extend_from_slice(b"\r\n");
    written
}

/// What `form` decodes `input` to, pushed in pieces of `piece` bytes:
/// the bytes delivered, and the trailer or the refusal.
fn decoded(
    form: Form,
    length: u64,
    limits: Limits,
    input: &[u8],
    piece: usize,
) -> (Vec<u8>, Result<Fields, Error>) {
    let mut decoder = decoder(form, length, limits);
    let mut delivered = Vec::new();
    for part in input.chunks(piece.max(1)) {
        if let Err(error) = decoder.push(part, &mut |bytes| delivered.extend_from_slice(bytes)) {
            return (delivered, Err(error));
        }
    }
    (delivered, decoder.finish())
}

/// AWS's streaming example: 66,560 bytes of `a` as a chunk of 64 KiB, one
/// of 1 KiB and the completion chunk, each with the signature the page
/// documents.
fn aws_example() -> Vec<u8> {
    let mut written = Vec::new();
    for (size, signature) in [
        (
            0x10000,
            "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648",
        ),
        (
            0x400,
            "0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497",
        ),
    ] {
        written.extend_from_slice(format!("{size:x};chunk-signature={signature}\r\n").as_bytes());
        written.extend(std::iter::repeat_n(b'a', size));
        written.extend_from_slice(b"\r\n");
    }
    written.extend_from_slice(b"0;chunk-signature=b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9\r\n\r\n");
    written
}

// Known answer, oracle: AWS's "Signature calculations for the
// Authorization header: transferring payload in multiple chunks", its
// example's chunk signatures; whole, and a byte at a time.
#[test]
fn aws_s_streaming_example_is_decoded_whole_and_a_byte_at_a_time() {
    let example = aws_example();
    for piece in [example.len(), 1, 7] {
        let (delivered, finished) = decoded(signed(SEED), 66_560, Limits::DEFAULT, &example, piece);
        assert_eq!(delivered, vec![b'a'; 66_560]);
        assert!(finished.expect("the body ends").is_empty());
    }
}

// Known answer, oracle: AWS's "Signature calculation: including trailing
// headers", its example's chunk and trailer signatures.
#[test]
fn aws_s_example_with_a_trailer_is_decoded_and_its_checksum_given_out() {
    let mut example = Vec::new();
    for (size, signature) in [
        (
            0x10000,
            "b474d8862b1487a5145d686f57f013e54db672cee1c953b3010fb58501ef5aa2",
        ),
        (
            0x400,
            "1c1344b170168f8e65b41376b44b20fe354e373826ccbbe2c1d40a8cae51e5c7",
        ),
    ] {
        example.extend_from_slice(format!("{size:x};chunk-signature={signature}\r\n").as_bytes());
        example.extend(std::iter::repeat_n(b'a', size));
        example.extend_from_slice(b"\r\n");
    }
    example.extend_from_slice(
        b"0;chunk-signature=2ca2aba2005185cf7159c6277faf83795951dd77a3a99e6e65d5c9f85863f992\r\n\
          x-amz-checksum-crc32c:sOO8/Q==\r\n\
          x-amz-trailer-signature:d81f82fc3505edab99d459891051a732e8730629a2e4a59689829ca17fe2e435\r\n\r\n",
    );
    let (delivered, finished) = decoded(
        signed_trailer(TRAILER_SEED, &["x-amz-checksum-crc32c"]),
        66_560,
        Limits::DEFAULT,
        &example,
        example.len(),
    );
    assert_eq!(delivered.len(), 66_560);
    let trailer = finished.expect("the body ends");
    assert_eq!(trailer.len(), 1);
    assert_eq!(trailer.get("x-amz-checksum-crc32c"), Some(&b"sOO8/Q=="[..]));
    // The tests' own writer, held to the same page: what the other tests
    // build their bodies with makes AWS's signatures.
    let a = vec![b'a'; 0x10000];
    let written = body(
        &[&a, &a[..0x400]],
        Some(TRAILER_SEED),
        Some(&[("x-amz-checksum-crc32c", "sOO8/Q==")]),
    );
    assert_eq!(written, example);
}

// Boundary, oracle: the limit (roadmap M23.1, 8-16 MiB): a signed chunk of
// exactly the limit is decoded, one byte more is refused at its size line
// with nothing held.
#[test]
fn a_signed_chunk_of_the_limit_is_decoded_and_one_byte_more_refused_at_its_size_line() {
    for most in [SIGNED_CHUNK, MOST_SIGNED_CHUNK] {
        let limits = Limits::DEFAULT.with_signed_chunk(most).expect("a limit");
        assert_eq!(limits.signed_chunk(), most);
        let data = vec![b'z'; most];
        let length = u64::try_from(most).expect("a length");
        let (delivered, finished) = decoded(
            signed(SEED),
            length,
            limits,
            &body(&[&data], Some(SEED), None),
            1 << 20,
        );
        assert_eq!(delivered.len(), most);
        assert!(finished.is_ok());
        let line = format!("{:x};chunk-signature={SEED}\r\n", most + 1);
        let mut decoder = decoder(signed(SEED), length + 1, limits);
        let refused = decoder.push(line.as_bytes(), &mut |_| panic!("nothing is delivered"));
        assert!(
            matches!(refused, Err(Error::ChunkSize { declared, most: bound }) if declared == length + 1 && bound == most),
            "{refused:?}"
        );
        assert_eq!(decoder.held(), 0);
    }
    assert_eq!(SIGNED_CHUNK, 8 << 20);
    assert_eq!(MOST_SIGNED_CHUNK, 16 << 20);
}

// Boundary: no limit is none or past the most.
#[test]
fn a_limit_of_none_or_past_the_most_is_refused() {
    for bytes in [0, MOST_SIGNED_CHUNK + 1] {
        let refused = Limits::DEFAULT.with_signed_chunk(bytes);
        assert!(matches!(refused, Err(Error::Limit { bytes: asked }) if asked == bytes));
    }
    assert_eq!(Limits::DEFAULT.signed_chunk(), SIGNED_CHUNK);
    assert_eq!(
        Error::Limit { bytes: 0 }.to_string(),
        "a signed chunk may be held up to 16777216 bytes, not 0"
    );
}

// Invariant (s3s pull request 895), oracle: memory bounded by the
// declared chunk, not by the stream: chunks sent a byte at a time never make room for more than
// the largest chunk declared.
#[test]
fn chunks_sent_a_byte_at_a_time_hold_no_more_than_the_declared_chunk() {
    let data = vec![b'q'; 1024];
    let input = body(&[&data, &data, &data, &data[..10]], Some(SEED), None);
    let mut decoder = decoder(signed(SEED), 3 * 1024 + 10, Limits::DEFAULT);
    let mut delivered = 0;
    for byte in &input {
        decoder
            .push(std::slice::from_ref(byte), &mut |bytes| {
                delivered += bytes.len();
            })
            .expect("decoded");
        assert!(decoder.held() <= 1024, "{} held", decoder.held());
    }
    assert_eq!(delivered, 3 * 1024 + 10);
    assert!(decoder.finish().is_ok());
}

// State transition, oracle: a chunk's bytes only after its signature held
// -- a chain broken at chunk k, by its signature or its bytes, is refused
// before chunk k is delivered and after every chunk before it was.
#[test]
fn a_chain_broken_at_any_chunk_is_refused_before_that_chunk_is_delivered() {
    let chunks: [&[u8]; 3] = [b"first", b"second", b"third"];
    let whole = body(&chunks, Some(SEED), None);
    let starts: Vec<usize> = whole
        .windows(17)
        .enumerate()
        .filter(|(_, window)| *window == b";chunk-signature=")
        .map(|(at, _)| at + 17)
        .collect();
    assert_eq!(starts.len(), 4);
    for (broken, &at) in starts.iter().enumerate() {
        let before: Vec<u8> = chunks[..broken.min(3)].concat();
        // Its signature changed.
        let mut forged = whole.clone();
        forged[at] = if forged[at] == b'0' { b'1' } else { b'0' };
        let length = u64::try_from(chunks.concat().len()).expect("a length");
        let (delivered, finished) = decoded(signed(SEED), length, Limits::DEFAULT, &forged, 1);
        let chunk = u64::try_from(broken).expect("a place");
        assert!(
            matches!(finished, Err(Error::ChunkSignature { chunk: at }) if at == chunk),
            "{finished:?}"
        );
        assert_eq!(delivered, before);
        // Its bytes changed: the first byte after the size line.
        if broken < 3 {
            let mut changed = whole.clone();
            changed[at + 64 + 2] ^= 0x20;
            let (delivered, finished) = decoded(signed(SEED), length, Limits::DEFAULT, &changed, 3);
            assert!(matches!(finished, Err(Error::ChunkSignature { chunk: at }) if at == chunk));
            assert_eq!(delivered, before);
        }
    }
}

// State transition: a chunk's bytes signed with the right key under
// another seed are no chunk of this request's chain.
#[test]
fn a_chunk_signed_from_another_seed_is_refused() {
    let input = body(&[b"data"], Some(TRAILER_SEED), None);
    let (delivered, finished) = decoded(signed(SEED), 4, Limits::DEFAULT, &input, 64);
    assert_eq!(delivered, b"");
    assert!(matches!(finished, Err(Error::ChunkSignature { chunk: 0 })));
}

// State transition, the breaker of the chain: two chunks of a body signed
// whole, swapped -- each carrying its own signature, a link of the chain
// but not at its place -- fail at the first swapped, its bytes and every
// byte after it held back.
#[test]
fn a_chain_with_two_chunks_swapped_fails_at_the_first_of_them() {
    let chunks: [&[u8]; 3] = [b"first", b"second", b"third"];
    let line = |data: &[u8], previous: &str| {
        let signature = chunk_signature(previous, data);
        (
            format!("{:x};chunk-signature={signature}\r\n", data.len()),
            signature,
        )
    };
    let (first, after_first) = line(chunks[0], SEED);
    let (second, after_second) = line(chunks[1], &after_first);
    let (third, after_third) = line(chunks[2], &after_second);
    let (completion, _) = line(b"", &after_third);
    let mut swapped = Vec::new();
    for (size_line, data) in [
        (&first, chunks[0]),
        (&third, chunks[2]),
        (&second, chunks[1]),
    ] {
        swapped.extend_from_slice(size_line.as_bytes());
        swapped.extend_from_slice(data);
        swapped.extend_from_slice(b"\r\n");
    }
    swapped.extend_from_slice(completion.as_bytes());
    swapped.extend_from_slice(b"\r\n");
    let length = u64::try_from(chunks.concat().len()).expect("a length");
    let (delivered, finished) = decoded(signed(SEED), length, Limits::DEFAULT, &swapped, 7);
    assert!(
        matches!(finished, Err(Error::ChunkSignature { chunk: 1 })),
        "{finished:?}"
    );
    assert_eq!(delivered, b"first");
}

/// A signer that answers every claim as `answer` says, and counts what it
/// was asked.
#[derive(Debug)]
struct Answering {
    /// What it answers.
    answer: fn() -> Result<Verdict, Unjudged>,
    /// How many claims it was asked.
    asked: std::cell::Cell<usize>,
}

impl Signer for Answering {
    fn matches(&self, _: &Claim) -> Result<Verdict, Unjudged> {
        self.asked.set(self.asked.get() + 1);
        (self.answer)()
    }
}

// Partition: what a signer answers of a chunk's or the trailer's claim --
// no such access key any more, or no verdict at all -- refuses the body at
// that link, its bytes held back, and says why.
#[test]
fn a_link_the_signer_holds_no_key_for_or_gives_no_verdict_on_is_refused_there() {
    let decoded_by = |answer: fn() -> Result<Verdict, Unjudged>, form: Streaming, input: &[u8]| {
        let signer = Answering {
            answer,
            asked: std::cell::Cell::new(0),
        };
        let declared = if form.trailed() {
            vec![CRC32.to_owned()]
        } else {
            Vec::new()
        };
        let mut decoder = Decoder::new(
            form,
            Some(seed(SEED).chain(&signer)),
            4,
            declared,
            Limits::DEFAULT,
        )
        .expect("a decoder");
        let mut delivered = Vec::new();
        let pushed = decoder.push(input, &mut |bytes| delivered.extend_from_slice(bytes));
        let finished = pushed.and_then(|()| decoder.finish().map(|_| ()));
        (delivered, finished, signer.asked.get())
    };
    let input = body(&[b"data"], Some(SEED), None);
    let (delivered, finished, asked) = decoded_by(
        || Ok(Verdict::UnknownAccessKey),
        Streaming::SignedChunks,
        &input,
    );
    assert!(matches!(finished, Err(Error::ChunkSignature { chunk: 0 })));
    assert_eq!((delivered.as_slice(), asked), (&b""[..], 1));
    let gone: fn() -> Result<Verdict, Unjudged> =
        || Err(Unjudged::Refused("the holder is gone".to_owned()));
    let (delivered, finished, asked) = decoded_by(gone, Streaming::SignedChunks, &input);
    assert!(
        matches!(&finished, Err(Error::Unjudged { why: Unjudged::Refused(why) }) if why == "the holder is gone"),
        "{finished:?}"
    );
    assert_eq!((delivered.as_slice(), asked), (&b""[..], 1));
    // The trailer's link: every chunk holds, the trailer's claim is
    // answered as the signer says.
    let trailed = body(&[b"data"], Some(SEED), Some(&[(CRC32, "sOO8/Q==")]));
    let unknown: fn() -> Result<Verdict, Unjudged> = || Ok(Verdict::UnknownAccessKey);
    let by_signature: fn(&Error) -> bool = |error| matches!(error, Error::TrailerSignature);
    let unjudged: fn(&Error) -> bool = |error| matches!(error, Error::Unjudged { .. });
    for (answer, refused) in [(unknown, by_signature), (gone, unjudged)] {
        let holds_until_the_trailer = Answering {
            answer,
            asked: std::cell::Cell::new(0),
        };
        let signer = ChunksHold {
            trailer: &holds_until_the_trailer,
        };
        let mut decoder = Decoder::new(
            Streaming::SignedChunksAndTrailer,
            Some(seed(SEED).chain(signer)),
            4,
            vec![CRC32.to_owned()],
            Limits::DEFAULT,
        )
        .expect("a decoder");
        let finished = decoder
            .push(&trailed, &mut |_| {})
            .and_then(|()| decoder.finish().map(|_| ()));
        assert!(finished.as_ref().is_err_and(refused), "{finished:?}");
        assert_eq!(holds_until_the_trailer.asked.get(), 1);
    }
}

/// A signer that holds every chunk's claim and hands the trailer's to
/// `trailer`.
#[derive(Debug)]
struct ChunksHold<'a> {
    /// Who judges the trailer.
    trailer: &'a Answering,
}

impl Signer for ChunksHold<'_> {
    fn matches(&self, claim: &Claim) -> Result<Verdict, Unjudged> {
        match claim.over {
            crate::signature::Signed::Trailer { .. } => self.trailer.matches(claim),
            _ => Ok(Verdict::Holds),
        }
    }
}

/// Whether `input`, pushed whole to a decoder of `form` for `length`
/// bytes, is refused as `refusal` says.
fn refused(form: Form, length: u64, input: &[u8], refusal: impl Fn(&Error) -> bool) -> bool {
    let (_, finished) = decoded(form, length, Limits::DEFAULT, input, input.len());
    finished.as_ref().is_err_and(refusal)
}

// Partition: the framing's refusals -- every way a body is not the form.
#[test]
fn a_body_outside_its_form_is_refused_by_its_own_refusal() {
    let signature = chunk_signature(SEED, b"abc");
    // A size line that is none, and one past its longest.
    assert!(refused(
        unsigned_trailer(&[CRC32]),
        3,
        b"x\r\n",
        |error| matches!(error, Error::SizeLine)
    ));
    assert!(refused(
        unsigned_trailer(&[CRC32]),
        3,
        &[b'0'; 200],
        |error| matches!(error, Error::SizeLine)
    ));
    // Data not followed by CRLF.
    assert!(refused(
        unsigned_trailer(&[CRC32]),
        3,
        b"3\r\nabcX",
        |error| matches!(error, Error::ChunkEnd)
    ));
    assert!(refused(
        unsigned_trailer(&[CRC32]),
        3,
        b"3\r\nabc\rX",
        |error| matches!(error, Error::ChunkEnd)
    ));
    // A signature where the form has none, and none where it has.
    let unsigned_with_signature = format!("3;chunk-signature={signature}\r\nabc\r\n");
    assert!(refused(
        unsigned_trailer(&[CRC32]),
        3,
        unsigned_with_signature.as_bytes(),
        |error| matches!(error, Error::UnexpectedChunkSignature)
    ));
    assert!(refused(signed(SEED), 3, b"3\r\nabc\r\n", |error| matches!(
        error,
        Error::MissingChunkSignature
    )));
    // Longer and shorter than declared.
    assert!(refused(
        unsigned_trailer(&[CRC32]),
        2,
        b"3\r\nabc\r\n",
        |error| matches!(
            error,
            Error::Longer {
                declared: 3,
                remaining: 2
            }
        )
    ));
    assert!(refused(
        unsigned_trailer(&[CRC32]),
        4,
        b"3\r\nabc\r\n0\r\n",
        |error| matches!(error, Error::Shorter { remaining: 1 })
    ));
    // The input ending inside a line, a chunk, its CRLF, and before the
    // completion chunk.
    for cut in [&b"3"[..], b"3\r\nab", b"3\r\nabc\r", b"3\r\nabc\r\n"] {
        assert!(refused(
            unsigned_trailer(&[CRC32]),
            3,
            cut,
            |error| matches!(error, Error::Incomplete)
        ));
    }
}

// Partition: the trailer's refusals, by form.
#[test]
fn a_trailer_outside_its_form_is_refused_by_its_own_refusal() {
    let unsigned = |headers: &str| format!("3\r\nabc\r\n0\r\n{headers}\r\n").into_bytes();
    // A trailer form without a trailer.
    assert!(refused(
        unsigned_trailer(&[CRC32]),
        3,
        &unsigned(""),
        |error| matches!(error, Error::MissingTrailer { name } if name == CRC32)
    ));
    // A trailer where the form has none.
    let mut trailed = body(&[b"abc"], Some(SEED), None);
    trailed.truncate(trailed.len() - 2);
    trailed.extend_from_slice(b"x-amz-checksum-crc32:AAAAAA==\r\n\r\n");
    assert!(refused(signed(SEED), 3, &trailed, |error| matches!(
        error,
        Error::UnexpectedTrailer
    )));
    // A trailer form whose request declares none: the body ends at its
    // completion chunk, and a header after it is refused.
    let none = || unsigned_trailer(&[]);
    assert!(refused(
        none(),
        3,
        &unsigned("x-amz-checksum-crc32:AAAAAA==\r\n"),
        |error| matches!(error, Error::UnexpectedTrailer)
    ));
    for ended in [&b"3\r\nabc\r\n0\r\n\r\n"[..], b"3\r\nabc\r\n0\r\n"] {
        let (delivered, finished) = decoded(none(), 3, Limits::DEFAULT, ended, 2);
        assert_eq!(delivered, b"abc");
        assert!(finished.is_ok_and(|trailer| trailer.is_empty()));
    }
    let signed_none = body(&[b"abc"], Some(SEED), None);
    let (_, finished) = decoded(
        signed_trailer(SEED, &[]),
        3,
        Limits::DEFAULT,
        &signed_none,
        9,
    );
    assert!(finished.is_ok_and(|trailer| trailer.is_empty()));
    // A header the request does not declare, beside the declared one.
    assert!(refused(
        unsigned_trailer(&[CRC32]),
        3,
        &unsigned("x-amz-checksum-crc32:AAAAAA==\r\nx-amz-checksum-sha256:AAAA\r\n"),
        |error| matches!(error, Error::UndeclaredTrailer { name } if name == "x-amz-checksum-sha256")
    ));
    // A signed trailer without its signature, and a trailer signature in an
    // unsigned body.
    let mut no_signature = body(&[b"abc"], Some(SEED), None);
    no_signature.truncate(no_signature.len() - 2);
    no_signature.extend_from_slice(b"x-amz-checksum-crc32:AAAAAA==\r\n\r\n");
    assert!(refused(
        signed_trailer(SEED, &[CRC32]),
        3,
        &no_signature,
        |error| matches!(error, Error::UnsignedTrailer)
    ));
    let with_signature = unsigned(&format!(
        "x-amz-checksum-crc32:AAAAAA==\r\nx-amz-trailer-signature:{SEED}\r\n"
    ));
    assert!(refused(
        unsigned_trailer(&[CRC32]),
        3,
        &with_signature,
        |error| matches!(error, Error::SignedTrailer)
    ));
    // A trailer signature that does not hold: the trailer's value changed.
    let good = body(
        &[b"abc"],
        Some(SEED),
        Some(&[("x-amz-checksum-crc32", "AAAAAA==")]),
    );
    let text = String::from_utf8(good)
        .expect("text")
        .replace("AAAAAA==", "AAAAAB==");
    assert!(refused(
        signed_trailer(SEED, &[CRC32]),
        3,
        text.as_bytes(),
        |error| matches!(error, Error::TrailerSignature)
    ));
    // A line that is no header, and a line ended by a bare line feed.
    assert!(refused(
        unsigned_trailer(&[CRC32]),
        3,
        &unsigned("no header\r\n"),
        |error| matches!(error, Error::Trailer)
    ));
    assert!(refused(
        unsigned_trailer(&[CRC32]),
        3,
        b"3\r\nabc\r\n0\r\na:b\n",
        |error| matches!(error, Error::Trailer)
    ));
    // A trailer past its bound.
    let long = unsigned(&format!("x-amz-checksum-crc32:{}\r\n", "v".repeat(5000)));
    assert!(refused(
        unsigned_trailer(&[CRC32]),
        3,
        &long,
        |error| matches!(error, Error::TrailerSize { most: 4096 })
    ));
    // The input ending inside a trailer line.
    assert!(refused(
        unsigned_trailer(&[CRC32]),
        3,
        b"3\r\nabc\r\n0\r\na:b",
        |error| matches!(error, Error::Incomplete)
    ));
}

// State transition: the body's end is final -- a byte after it is
// refused, and every call after a refusal is refused.
#[test]
fn a_byte_after_the_end_is_refused_and_a_refusal_is_final() {
    let input = body(
        &[b"abc"],
        None,
        Some(&[("x-amz-checksum-crc32", "AAAAAA==")]),
    );
    let mut decoder = decoder(unsigned_trailer(&[CRC32]), 3, Limits::DEFAULT);
    decoder.push(&input, &mut |_| {}).expect("decoded");
    decoder
        .push(&[], &mut |_| {})
        .expect("nothing more is nothing");
    assert!(matches!(
        decoder.push(b"x", &mut |_| {}),
        Err(Error::AfterEnd)
    ));
    assert!(matches!(
        decoder.push(b"", &mut |_| {}),
        Err(Error::Stopped)
    ));
    assert!(matches!(
        decoder.push(b"x", &mut |_| {}),
        Err(Error::Stopped)
    ));
    assert!(matches!(decoder.finish(), Err(Error::Stopped)));
}

// Partition: the empty line that ends a body may be left out at the
// input's end, in either kind of form; a body left at its trailer's start
// in a trailer form lacks the trailer its request declares.
#[test]
fn the_last_empty_line_may_be_left_out_at_the_input_s_end() {
    let mut unended = body(&[b"abc"], Some(SEED), None);
    unended.truncate(unended.len() - 2);
    let (delivered, finished) = decoded(signed(SEED), 3, Limits::DEFAULT, &unended, 5);
    assert_eq!(delivered, b"abc");
    assert!(finished.is_ok_and(|trailer| trailer.is_empty()));
    let mut trailed = body(
        &[b"abc"],
        None,
        Some(&[("x-amz-checksum-crc32", "AAAAAA==")]),
    );
    trailed.truncate(trailed.len() - 2);
    let (_, finished) = decoded(unsigned_trailer(&[CRC32]), 3, Limits::DEFAULT, &trailed, 5);
    assert!(finished.is_ok_and(|trailer| trailer.len() == 1));
    assert!(refused(
        unsigned_trailer(&[CRC32]),
        3,
        b"3\r\nabc\r\n0\r\n",
        |error| matches!(error, Error::MissingTrailer { name } if name == CRC32)
    ));
}

// Partition: a signed form is decoded along a chain, an unsigned one
// along none.
#[test]
fn a_form_is_decoded_along_a_chain_exactly_where_it_is_signed() {
    for form in Streaming::ALL {
        let with = Decoder::new(form, Some(chain(SEED)), 0, Vec::new(), Limits::DEFAULT);
        let without = Decoder::<AccessKeys>::new(form, None, 0, Vec::new(), Limits::DEFAULT);
        assert_eq!(with.is_ok(), form.signed());
        assert_eq!(without.is_ok(), !form.signed());
        let refusal = if form.signed() {
            without.err()
        } else {
            with.err()
        };
        assert!(matches!(refusal, Some(Error::Chain { form: refused }) if refused == form));
    }
    assert_eq!(
        Error::Chain {
            form: Streaming::SignedChunks
        }
        .to_string(),
        "a body of STREAMING-AWS4-HMAC-SHA256-PAYLOAD is decoded with a chain where it is signed and without one where it is not"
    );
}

// Partition, oracle: `x-amz-trailer` (AWS's "including trailing
// headers"): a declaration for a form without a trailer, a name that is
// no lower-case header name, one named twice, the signature's own name,
// and more names than the limit are each refused before a byte is read.
#[test]
fn a_declaration_outside_the_form_or_the_names_is_refused_before_a_byte_is_read() {
    let names = |names: &[&str]| {
        names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>()
    };
    let refused = Decoder::new(
        Streaming::SignedChunks,
        Some(chain(SEED)),
        0,
        names(&[CRC32]),
        Limits::DEFAULT,
    );
    assert!(matches!(
        refused,
        Err(Error::DeclaredTrailer {
            form: Streaming::SignedChunks
        })
    ));
    for (declared, name) in [
        (&[CRC32, CRC32][..], CRC32),
        (&["X-Amz-Checksum-Crc32"], "X-Amz-Checksum-Crc32"),
        (&[""], ""),
        (&["x-amz-trailer-signature"], "x-amz-trailer-signature"),
    ] {
        let refused = Decoder::<AccessKeys>::new(
            Streaming::UnsignedChunksAndTrailer,
            None,
            0,
            names(declared),
            Limits::DEFAULT,
        );
        assert!(
            matches!(&refused, Err(Error::Declaration { name: refused }) if refused == name),
            "{declared:?}"
        );
    }
    let nine = (0..9).map(|at| format!("x-amz-meta-{at}")).collect();
    let refused = Decoder::<AccessKeys>::new(
        Streaming::UnsignedChunksAndTrailer,
        None,
        0,
        nine,
        Limits::DEFAULT,
    );
    assert!(matches!(refused, Err(Error::TrailerHeaders { most: 8 })));
    let eight = (0..8).map(|at| format!("x-amz-meta-{at}")).collect();
    assert!(
        Decoder::<AccessKeys>::new(
            Streaming::UnsignedChunksAndTrailer,
            None,
            0,
            eight,
            Limits::DEFAULT
        )
        .is_ok()
    );
}

// Every refusal of a chunk says what was refused, as a sentence.
#[test]
fn every_refusal_of_a_chunk_says_what_it_refused() {
    for (error, said) in [
        (
            Error::SizeLine,
            "a chunk's size line is not a size in hexadecimal and at most its signature, ended by CRLF",
        ),
        (
            Error::MissingChunkSignature,
            "a chunk of a signed body carries no signature",
        ),
        (
            Error::UnexpectedChunkSignature,
            "a chunk of an unsigned body carries a signature",
        ),
        (
            Error::ChunkSize {
                declared: 9,
                most: 8,
            },
            "a signed chunk of 9 bytes is larger than the 8 bytes one may be",
        ),
        (
            Error::Longer {
                declared: 3,
                remaining: 2,
            },
            "a chunk of 3 bytes makes the body longer than the 2 bytes it has left of its declared length",
        ),
        (
            Error::Shorter { remaining: 1 },
            "the body ends 1 bytes short of its declared length",
        ),
        (Error::ChunkEnd, "a chunk's data is not followed by CRLF"),
        (
            Error::ChunkSignature { chunk: 2 },
            "chunk 2's signature does not hold",
        ),
        (
            Error::Unjudged {
                why: Unjudged::Refused("the holder is gone".to_owned()),
            },
            "no verdict could be had on the body's signature",
        ),
        (Error::AfterEnd, "bytes follow the body's end"),
        (Error::Incomplete, "the input ends before the body does"),
        (Error::Stopped, "the body was refused before"),
    ] {
        assert_eq!(error.to_string(), said);
    }
    let unjudged = Error::Unjudged {
        why: Unjudged::Refused("the holder is gone".to_owned()),
    };
    assert!(std::error::Error::source(&unjudged).is_some());
}

// Every refusal of a trailer says what was refused, as a sentence.
#[test]
fn every_refusal_of_a_trailer_says_what_it_refused() {
    for (error, said) in [
        (
            Error::Trailer,
            "a trailer line is no header of a name and a value of visible ASCII, ended by CRLF",
        ),
        (
            Error::DuplicateTrailer {
                name: "a".to_owned(),
            },
            "the trailer gives a twice",
        ),
        (
            Error::TrailerHeaders { most: 8 },
            "the trailer has more than the 8 headers it may have",
        ),
        (
            Error::TrailerSize { most: 9 },
            "the trailer is longer than the 9 bytes it may be",
        ),
        (
            Error::UnexpectedTrailer,
            "the body has a trailer its request declares none of",
        ),
        (
            Error::UndeclaredTrailer {
                name: "b".to_owned(),
            },
            "the trailer gives b, which x-amz-trailer does not declare",
        ),
        (
            Error::MissingTrailer {
                name: "c".to_owned(),
            },
            "the trailer lacks c, which x-amz-trailer declares",
        ),
        (
            Error::DeclaredTrailer {
                form: Streaming::SignedChunks,
            },
            "a body of STREAMING-AWS4-HMAC-SHA256-PAYLOAD declares a trailer, which its form has not",
        ),
        (
            Error::Declaration {
                name: "D".to_owned(),
            },
            "x-amz-trailer declares D, which is no lower-case header name, a name declared twice, or the trailer's signature",
        ),
        (
            Error::UnsignedTrailer,
            "the trailer carries no x-amz-trailer-signature",
        ),
        (
            Error::SignedTrailer,
            "the trailer of an unsigned body carries a signature",
        ),
        (
            Error::TrailerSignature,
            "the trailer's signature does not hold",
        ),
    ] {
        assert_eq!(error.to_string(), said);
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    // Property, oracle: the decoding is the body's, not its pieces' -- any
    // fragmentation of a body of any chunks delivers the bytes and the
    // trailer its one push does, signed or not.
    #[test]
    fn any_fragmentation_decodes_as_one_push(
        chunks in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..300), 0..5),
        signed in any::<bool>(),
        pieces in proptest::collection::vec(1_usize..64, 1..40),
    ) {
        let slices: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
        let whole: Vec<u8> = chunks.concat();
        let length = u64::try_from(whole.len()).expect("a length");
        let trailer = [("x-amz-checksum-sha256", "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=")];
        let input = body(&slices, signed.then_some(SEED), Some(&trailer));
        let declared = ["x-amz-checksum-sha256"];
        let form = || if signed { signed_trailer(SEED, &declared) } else { unsigned_trailer(&declared) };
        let mut decoder = decoder(form(), length, Limits::DEFAULT);
        let mut delivered = Vec::new();
        let mut rest = input.as_slice();
        for piece in pieces.iter().cycle() {
            if rest.is_empty() {
                break;
            }
            let (part, tail) = rest.split_at((*piece).min(rest.len()));
            decoder.push(part, &mut |bytes| delivered.extend_from_slice(bytes)).expect("decoded");
            rest = tail;
        }
        let trailer_read = decoder.finish().expect("ended");
        let (once, finished) = decoded(form(), length, Limits::DEFAULT, &input, input.len());
        prop_assert_eq!(&delivered, &whole);
        prop_assert_eq!(&once, &whole);
        prop_assert_eq!(finished.expect("ended"), trailer_read);
    }

    // Invariant: no input makes the decoder panic, and it never delivers
    // more than the declared length.
    #[test]
    fn any_input_delivers_no_more_than_the_declared_length(
        input in proptest::collection::vec(any::<u8>(), 0..400),
        length in 0_u64..64,
        piece in 1_usize..50,
    ) {
        let (delivered, _) = decoded(unsigned_trailer(&[CRC32]), length, Limits::DEFAULT, &input, piece);
        prop_assert!(u64::try_from(delivered.len()).expect("a length") <= length);
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A whole request through the crate's public interface, as the service
//! layer of roadmap M23.1's second part will take it: its head verified,
//! then its `aws-chunked` body pushed through the decoder the verification
//! hands on, along the chain the head's signature starts. The oracle is
//! AWS's streaming example ("Signature Calculations for the Authorization
//! Header: Transferring Payload in Multiple Chunks"): its head, its seed
//! signature and the three chunk signatures it publishes, each also
//! recomputed by Python's hmac and hashlib before it was written here.

use atomos_s3::chunked::{Decoder, Error, Limits};
use atomos_s3::signature::{Body, Keys, Streaming, Verified, verify};
use atomos_s3::{Parts, Timestamp};
use atomos_secret::SecretString;

/// AWS's examples' access key.
const ACCESS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";

/// AWS's examples' one key.
struct Example;

impl Keys for Example {
    fn secret(&self, access_key: &str) -> Option<SecretString> {
        (access_key == ACCESS_KEY)
            .then(|| SecretString::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into()))
    }
}

/// The signatures AWS's example publishes for its chunks: of 64 KiB, of
/// 1 KiB, and of the completion chunk.
const CHUNKS: [&str; 3] = [
    "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648",
    "0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497",
    "b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9",
];

/// The example's head, as its client sends it.
fn head() -> Parts {
    let request = http::Request::builder()
        .method("PUT")
        .uri("/examplebucket/chunkObject.txt")
        .header("host", "s3.amazonaws.com")
        .header("x-amz-date", "20130524T000000Z")
        .header("x-amz-storage-class", "REDUCED_REDUNDANCY")
        .header("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
        .header("content-encoding", "aws-chunked")
        .header("x-amz-decoded-content-length", "66560")
        .header("content-length", "66824")
        .header(
            "authorization",
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,\
             SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;\
             x-amz-decoded-content-length;x-amz-storage-class,\
             Signature=4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9",
        )
        .body(())
        .expect("a request");
    request.into_parts().0
}

/// The example's body, its chunks signed by `signatures`.
fn body(signatures: [&str; 3]) -> Vec<u8> {
    let mut out = Vec::new();
    for (size, signature) in [65_536, 1_024, 0].into_iter().zip(signatures) {
        out.extend_from_slice(format!("{size:x};chunk-signature={signature}\r\n").as_bytes());
        out.extend(std::iter::repeat_n(b'a', size));
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// The decoder the verified head hands on.
fn decoder() -> Decoder {
    let now = Timestamp::from_second(1_369_353_600).expect("the example's time");
    let Verified::Signed {
        access_key,
        body:
            Body::Chunked {
                form,
                seed,
                decoded_length,
                trailers,
            },
    } = verify(&head(), &Example, now).expect("verified")
    else {
        panic!("a signed aws-chunked body");
    };
    assert_eq!(access_key, ACCESS_KEY);
    assert_eq!(form, Streaming::SignedChunks);
    Decoder::new(form, seed, decoded_length, trailers, Limits::DEFAULT).expect("a decoder")
}

#[test]
fn aws_s_streaming_example_is_verified_and_its_body_decoded_along_its_chain() {
    let mut decoder = decoder();
    let mut delivered = Vec::new();
    decoder
        .push(&body(CHUNKS), &mut |bytes| {
            delivered.extend_from_slice(bytes);
        })
        .expect("every chunk's signature holds");
    assert!(decoder.finish().expect("complete").is_empty());
    assert_eq!(delivered, vec![b'a'; 66_560]);
}

#[test]
fn a_chunk_signed_off_the_head_s_chain_is_refused_before_its_bytes_are_handed_on() {
    // Partition: the second chunk carries the first's signature, a link
    // of the chain but not its own.
    let mut decoder = decoder();
    let mut delivered = Vec::new();
    let refused = decoder.push(&body([CHUNKS[0], CHUNKS[0], CHUNKS[2]]), &mut |bytes| {
        delivered.extend_from_slice(bytes);
    });
    assert!(
        matches!(refused, Err(Error::ChunkSignature { chunk: 1 })),
        "{refused:?}"
    );
    assert_eq!(delivered, vec![b'a'; 65_536]);
}

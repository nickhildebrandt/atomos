// SPDX-License-Identifier: Apache-2.0

//! An `aws-chunked` body as atomos-s3's decoder takes it (§7: every parser
//! boundary; roadmap M23.1): any bytes, in pieces as long as the input's
//! second byte says, in the form its first byte names -- signed along the
//! chain of AWS's streaming example, signed with a trailer, or unsigned
//! with one -- a trailer form declaring the CRC-32 its seeds carry, or,
//! every other choice, no trailer. Decoded or refused, never a panic; never more bytes delivered
//! than the declared length, its next two bytes; never more held for a
//! signed chunk than the limit (#895); a refusal final; a trailer of the
//! declared header alone.
//!
//! Checksums: the signature of each signed chunk and of a signed trailer,
//! HMAC-SHA256 along the chain from the request's own, which the decoder's
//! signer -- the one that holds keys, `AccessKeys`, asked through the seam
//! -- judges before the decoder hands a chunk's bytes on, applied by
//! `signed` under the target's own key, AWS's example's, derived here as
//! AWS's page derives it: each body is decoded as it came, and a signed
//! one again with every signature its size lines and its trailer carry
//! written as a client holding the key writes it. A body so signed through
//! every signature its form checks is never refused for a signature: were
//! the chain's string to sign or the trailer's canonical form to part from
//! the decoder's, the seeds signed anew would fail, not pass the layer by
//! no more. The CRC-32 a trailer declares is given out, never checked.

use atomos_cryptography::digest::{self, Sha2};
use atomos_cryptography::mac;
use atomos_s3::chunked::{Decoder, Error, Limits};
use atomos_s3::signature::{AccessKeys, AmzDate, Credential, Seed, Signature, Streaming};
use atomos_secret::SecretString;

/// The most a signed chunk may hold here: small enough for an input to
/// declare more.
const MOST: usize = 4096;

/// What a size line carries its chunk's signature after.
const EXTENSION: &[u8] = b";chunk-signature=";

/// The trailer's header that carries its signature.
const TRAILER_SIGNATURE: &str = "x-amz-trailer-signature";

/// How far [`signed`] wrote a body's signatures, each step past the one
/// before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Reach {
    /// Not through the completion chunk: the body left the form before it.
    Partway,
    /// Through the completion chunk, the trailer's signature not written.
    Completion,
    /// Through the completion chunk and the trailer's signature.
    Trailer,
}

/// The SHA-256 of nothing, in hexadecimal: a chunk's string to sign holds
/// it where a header's hash would be.
const NOTHING: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// The secret of AWS's streaming example.
const SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

/// The seed of AWS's streaming example: its request's time and signature,
/// and a credential of its scope under an access key ID of no account,
/// which no chunk's string to sign names.
fn seed() -> Seed {
    Seed {
        credential: Credential::read("AKIDEXAMPLE/20130524/us-east-1/s3/aws4_request")
            .expect("a credential"),
        date: AmzDate::read(b"20130524T000000Z").expect("a date"),
        signature: Signature::read(
            b"4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9",
        )
        .expect("a seed"),
    }
}

/// The example's key as the decoder's signer holds it.
fn keys() -> AccessKeys {
    AccessKeys::new([("AKIDEXAMPLE".to_owned(), SecretString::new(SECRET.into()))])
        .expect("the example's key")
}

/// The example's signing key, derived as AWS's "derive a signing key"
/// page writes it: the client's, apart from the signer the decoder asks.
fn key() -> Option<mac::Key> {
    mac::Key::over(Sha2::Sha256, format!("AWS4{SECRET}").as_bytes())
        .and_then(|key| key.chained(b"20130524"))
        .and_then(|key| key.chained(b"us-east-1"))
        .and_then(|key| key.chained(b"s3"))
        .and_then(|key| key.chained(b"aws4_request"))
        .ok()
}

/// The place of the first CRLF in `bytes` from `at`.
fn line_end(bytes: &[u8], at: usize) -> Option<usize> {
    let rest = bytes.get(at..)?;
    rest.windows(2)
        .position(|pair| pair == b"\r\n")
        .map(|place| at + place)
}

/// The signature `seed`'s chain gives the string to sign that begins with
/// `algorithm` and ends with `hashes`, over the signature before it.
fn sign(seed: &Seed, previous: &str, algorithm: &str, hashes: &str) -> Option<String> {
    let text = format!(
        "{algorithm}\n{}\n{}\n{previous}\n{hashes}",
        seed.date,
        seed.credential.scope()
    );
    key()?
        .sign::<32>(text.as_bytes())
        .ok()
        .map(atomos_hexadecimal::encode)
}

/// `body` with every chunk's signature written along the chain of AWS's
/// streaming example, and the trailer's after them, as a client holding
/// the key writes them (AWS's "Signature calculations for the
/// Authorization header: transferring payload in multiple chunks" and
/// "... including trailing headers"): where a size line holds its size in
/// hexadecimal and the extension, the 64 characters after it are the
/// chunk's signature, made over the chunk's bytes as the line counts them.
/// The walk stops where the body leaves that form, its rest as it came;
/// how far it came is said beside the body.
fn signed(body: &[u8]) -> (Vec<u8>, Reach) {
    let seed = seed();
    let mut written = body.to_vec();
    let mut previous = seed.signature.to_string();
    let mut at = 0;
    loop {
        let Some(end) = line_end(body, at) else {
            return (written, Reach::Partway);
        };
        let line = &body[at..end];
        let Some(digits) = line.iter().position(|byte| *byte == b';') else {
            return (written, Reach::Partway);
        };
        let (size, extension) = line.split_at(digits);
        let Some(size) = std::str::from_utf8(size)
            .ok()
            .filter(|size| !size.is_empty() && size.len() <= 16)
            .and_then(|size| u64::from_str_radix(size, 16).ok())
        else {
            return (written, Reach::Partway);
        };
        if extension.len() != EXTENSION.len() + 64 || !extension.starts_with(EXTENSION) {
            return (written, Reach::Partway);
        }
        let data = end + 2;
        let Some(data_end) = usize::try_from(size)
            .ok()
            .and_then(|size| data.checked_add(size))
            .filter(|data_end| *data_end <= body.len())
        else {
            return (written, Reach::Partway);
        };
        let hash = atomos_hexadecimal::encode(digest::standard(
            digest::Standard::AwsSignatureV4,
            &body[data..data_end],
        ));
        let Some(signature) = sign(
            &seed,
            &previous,
            "AWS4-HMAC-SHA256-PAYLOAD",
            &format!("{NOTHING}\n{hash}"),
        ) else {
            return (written, Reach::Partway);
        };
        written[end - 64..end].copy_from_slice(signature.as_bytes());
        previous = signature;
        if size == 0 {
            return trailer_signed(&seed, &previous, written, data);
        }
        if body.get(data_end..data_end + 2) != Some(b"\r\n") {
            return (written, Reach::Partway);
        }
        at = data_end + 2;
    }
}

/// `written` with the signature of the trailer that begins at `at`, after
/// the completion chunk whose signature is `previous`, written in its line
/// of `x-amz-trailer-signature`: made over every other header as
/// `name:value` and a line feed, its name in lower case, its value without
/// the blanks around it, in the order of the names. Said beside it: whether
/// that signature was written.
fn trailer_signed(
    seed: &Seed,
    previous: &str,
    mut written: Vec<u8>,
    at: usize,
) -> (Vec<u8>, Reach) {
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut signature_value = None;
    let mut line = at;
    while let Some(end) = line_end(&written, line) {
        if end == line {
            break;
        }
        // A line that is no text is no header the decoder takes.
        let Ok(text) = std::str::from_utf8(&written[line..end]) else {
            return (written, Reach::Completion);
        };
        let Some((name, value)) = text.split_once(':') else {
            return (written, Reach::Completion);
        };
        let name = name.to_ascii_lowercase();
        let trimmed = value.trim_matches([' ', '\t']);
        if name == TRAILER_SIGNATURE {
            let start =
                line + name.len() + 1 + (value.len() - value.trim_start_matches([' ', '\t']).len());
            signature_value = Some(start..start + trimmed.len());
        } else {
            headers.push((name, trimmed.to_owned()));
        }
        line = end + 2;
    }
    let Some(place) = signature_value else {
        return (written, Reach::Completion);
    };
    headers.sort();
    let canonical: String = headers
        .iter()
        .map(|(name, value)| format!("{name}:{value}\n"))
        .collect();
    let hash = atomos_hexadecimal::encode(digest::standard(
        digest::Standard::AwsSignatureV4,
        canonical.as_bytes(),
    ));
    let Some(signature) = sign(seed, previous, "AWS4-HMAC-SHA256-TRAILER", &hash) else {
        return (written, Reach::Completion);
    };
    written.splice(place, signature.into_bytes());
    (written, Reach::Trailer)
}

/// `body` decoded in pieces of `piece` in the form and declaration
/// `choice` names, its declared length `length`: what it was refused with
/// first, where it was.
fn decode(choice: usize, piece: u8, length: u64, body: &[u8]) -> Option<Error> {
    let form = Streaming::ALL[choice % Streaming::ALL.len()];
    let chain = form.signed().then(|| seed().chain(keys()));
    // A trailer form declares the CRC-32 its seeds carry, or, every other
    // choice, nothing: a body that ends at its completion chunk.
    let declared = if form.trailed() && (choice / Streaming::ALL.len()) % 2 == 0 {
        vec!["x-amz-checksum-crc32".to_owned()]
    } else {
        Vec::new()
    };
    let limits = Limits::DEFAULT.with_signed_chunk(MOST).expect("a limit");
    let mut decoder =
        Decoder::new(form, chain, length, declared, limits).expect("a decoder of its form");
    let mut delivered = 0_u64;
    let mut refusal = None;
    for part in body.chunks(usize::from(piece).max(1)) {
        let pushed = decoder.push(part, &mut |bytes| {
            delivered += u64::try_from(bytes.len()).expect("a length");
        });
        assert!(delivered <= length, "no more is delivered than declared");
        assert!(decoder.held() <= MOST, "no more is held than the limit");
        if refusal.is_some() {
            assert!(pushed.is_err(), "a refusal is final");
        }
        if let Err(refused) = pushed {
            refusal.get_or_insert(refused);
        }
    }
    match decoder.finish() {
        Ok(trailer) => {
            assert!(refusal.is_none(), "a refused body does not end");
            assert_eq!(delivered, length, "a body that ends is its declared length");
            assert!(
                form.trailed() || trailer.is_empty(),
                "a trailer only where the form has one"
            );
            None
        }
        Err(refused) => refusal.or(Some(refused)),
    }
}

/// One run: the header bytes, then the body -- as it came, and a signed
/// form's signed anew where that changes it. A body signed through every
/// signature its form checks -- the completion chunk's, and the trailer's
/// where the form has one -- is not refused for a signature.
fn exercise(data: &[u8]) {
    let [form, piece, high, low, body @ ..] = data else {
        return;
    };
    let choice = usize::from(*form);
    let length = u64::from(u16::from_be_bytes([*high, *low]));
    let refusal = decode(choice, *piece, length, body);
    let form = Streaming::ALL[choice % Streaming::ALL.len()];
    if form.signed() {
        let (written, reach) = signed(body);
        let refusal = if written == body {
            refusal
        } else {
            decode(choice, *piece, length, &written)
        };
        let checked = if form.trailed() {
            Reach::Trailer
        } else {
            Reach::Completion
        };
        if reach >= checked {
            assert!(
                !matches!(
                    refusal,
                    Some(Error::ChunkSignature { .. } | Error::TrailerSignature)
                ),
                "a body signed anew passes its signatures: {refusal:?}"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

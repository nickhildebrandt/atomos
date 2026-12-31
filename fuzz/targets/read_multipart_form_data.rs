// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-FORMAT-274, REQ-FORMAT-275, REQ-FORMAT-276. Technique: property. Oracle: relation, invariant.
//! A `multipart/form-data` body as `atomos-http` reads it over a stream
//! for the web guard (the roadmap's M5.223): any bytes, under the boundary
//! `b`, read as parts or refused, never a panic; the same whether they
//! come whole or in runs as long as the first byte says; every reading
//! takes no more than it was given and names content inside what it took;
//! no more parts and no longer names and contents than the limits; and
//! parts read written again as a browser writes them and read back as
//! themselves. The body is as RFC 7578 and RFC 2046 section 5.1 say, read
//! under small limits; it is any client's of a web application behind
//! atomos's edge, before it is known who sends.
//!
//! Its seeds are a browser's body of a field, a file and an empty file
//! input, a preamble, a boundary in a part's content, a folded head and an
//! unclosed body.
//!
//! Checksums: none.

use atomos_http::Limits as HeadLimits;
use atomos_http::multipart::{Boundary, Error, Found, Limits, Reader};

/// The limits the input is read within: small, so that the fuzzer meets
/// them.
const LIMITS: Limits = Limits {
    parts: 4,
    head: HeadLimits {
        line: 96,
        fields: 2,
        head: 192,
    },
    name: 16,
    value: 64,
    file: 128,
};

/// A part as it was read: its name, its file's name, its media type's
/// text and its content.
type Read = (String, Option<String>, Option<String>, Vec<u8>);

/// The parts `body` reads to under the boundary `b`, handed to the reader
/// in runs of `run` bytes, each reading held to its laws.
fn read_in_runs(body: &[u8], run: usize) -> Result<Vec<Read>, Error> {
    let boundary = Boundary::read("multipart/form-data; boundary=b").expect("the boundary b");
    let mut reader = Reader::new(&boundary, LIMITS);
    let mut held = Vec::new();
    let mut parts: Vec<Read> = Vec::new();
    let mut given = 0;
    loop {
        let step = reader.read(&held)?;
        assert!(step.taken <= held.len());
        let wanting = step.found == Found::Wanting;
        match step.found {
            Found::Part(part) => {
                assert!(parts.len() < LIMITS.parts);
                assert!(!part.name().is_empty() && part.name().len() <= LIMITS.name);
                parts.push((
                    part.name().to_owned(),
                    part.filename().map(str::to_owned),
                    part.media_type().map(|media_type| {
                        format!("{}/{}", media_type.top_level(), media_type.subtype())
                    }),
                    Vec::new(),
                ));
            }
            Found::Content(range) => {
                assert!(!range.is_empty() && range.end <= step.taken);
                let part = parts.last_mut().expect("content follows a part's head");
                part.3.extend_from_slice(&held[range]);
                let most = if part.1.is_some() {
                    LIMITS.file
                } else {
                    LIMITS.value
                };
                assert!(part.3.len() as u64 <= most);
            }
            Found::Wanting | Found::Closed => {}
        }
        held.drain(..step.taken);
        if wanting {
            if given == body.len() {
                reader.end(&held)?;
                return Ok(parts);
            }
            let next = (given + run).min(body.len());
            held.extend_from_slice(&body[given..next]);
            given = next;
        }
    }
}

/// `parts` written as a browser writes a body under the boundary `b`.
fn written(parts: &[Read]) -> Vec<u8> {
    let mut body = Vec::new();
    for (name, filename, media_type, content) in parts {
        body.extend_from_slice(
            format!("--b\r\nContent-Disposition: form-data; name=\"{name}\"").as_bytes(),
        );
        if let Some(filename) = filename {
            body.extend_from_slice(format!("; filename=\"{filename}\"").as_bytes());
        }
        if let Some(media_type) = media_type {
            body.extend_from_slice(format!("\r\nContent-Type: {media_type}").as_bytes());
        }
        body.extend_from_slice(b"\r\n\r\n");
        body.extend_from_slice(content);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(b"--b--\r\n");
    body
}

/// One run: the body read whole and in runs the first byte chooses, and
/// what it reads to written and read again.
fn exercise(data: &[u8]) {
    let Some((&choice, body)) = data.split_first() else {
        return;
    };
    let whole = read_in_runs(body, body.len().max(1));
    let runs = read_in_runs(body, usize::from(choice % 32) + 1);
    assert_eq!(whole, runs);
    if let Ok(parts) = whole {
        // A name or file's name with a quote or a line's end writes no
        // part a browser writes; every other part reads back as itself.
        let plain = |text: &str| !text.contains(['"', '\r', '\n']);
        if parts
            .iter()
            .all(|(name, filename, _, _)| plain(name) && filename.as_deref().is_none_or(plain))
        {
            assert_eq!(read_in_runs(&written(&parts), 7), Ok(parts));
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

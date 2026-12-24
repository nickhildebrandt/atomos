// SPDX-License-Identifier: Apache-2.0

//! A whole request head as `atomos-s3`'s SigV4 verification reads it
//! (roadmap M23.1): the input is a method, a request target and header
//! lines, one per line, `name: value`; the verification ends in who signed
//! it or a refusal, never in a panic, and a request signed in no way --
//! no `Authorization`, no presigned query -- is never answered as signed,
//! and one that gives any part of a signature -- an `Authorization`, a
//! query parameter `X-Amz-*` -- is never answered as anonymous.
//! The one key it knows is AWS's examples', at their time, so that a
//! seed of AWS's own examples reaches the comparison of signatures.

use atomos_s3::signature::{Keys, Query, Verified, verify};
use atomos_secret::SecretString;

/// The query parameters of a presigned URL, as SigV4 names them.
const PRESIGNING: [&str; 7] = [
    "X-Amz-Algorithm",
    "X-Amz-Credential",
    "X-Amz-Date",
    "X-Amz-Expires",
    "X-Amz-SignedHeaders",
    "X-Amz-Signature",
    "X-Amz-Security-Token",
];

/// AWS's examples' one key.
struct Example;

impl Keys for Example {
    fn secret(&self, access_key: &str) -> Option<SecretString> {
        (access_key == "AKIAIOSFODNN7EXAMPLE")
            .then(|| SecretString::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into()))
    }
}

/// One run: the head built from the input's lines, then verified.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut lines = text.split('\n');
    let Some((method, target)) = lines.next().and_then(|line| line.split_once(' ')) else {
        return;
    };
    let mut builder = http::Request::builder().method(method).uri(target);
    for line in lines {
        if let Some((name, value)) = line.split_once(": ") {
            builder = builder.header(name, value);
        }
    }
    let Ok(request) = builder.body(()) else {
        return;
    };
    let (parts, ()) = request.into_parts();
    let Ok(now) = jiff::Timestamp::from_second(1_369_353_600) else {
        return;
    };
    let unsigned = !parts.headers.contains_key(http::header::AUTHORIZATION)
        && !parts
            .uri
            .query()
            .is_some_and(|query| query.contains("X-Amz-Algorithm"));
    let presigning = parts
        .uri
        .query()
        .and_then(|query| Query::read(query).ok())
        .is_some_and(|query| PRESIGNING.iter().any(|name| query.has(name)));
    match verify(&parts, &Example, now) {
        Ok(Verified::Signed { .. }) => {
            assert!(!unsigned, "a request signed in no way is never signed");
        }
        Ok(Verified::Anonymous { .. }) => {
            assert!(
                !parts.headers.contains_key(http::header::AUTHORIZATION) && !presigning,
                "a request that gives any part of a signature is never anonymous"
            );
        }
        Err(_) => {}
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("verify_s3_request: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

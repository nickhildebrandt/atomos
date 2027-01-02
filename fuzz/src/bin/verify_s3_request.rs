// SPDX-License-Identifier: Apache-2.0

//! A whole request head as `atomos-s3`'s SigV4 verification reads it
//! (decision 0348, roadmap M23.1): the input is a method, a request target
//! and header lines, one per line, `name: value`, the head built of them as
//! atomos-http holds one (its request line, and each line that is a field by
//! HTTP's one grammar of a field line, a name given twice kept twice and
//! found in any case); the verification ends in who signed it or a refusal,
//! never in a panic, and a request signed in no way -- no `Authorization`,
//! no presigned query -- is never answered as signed, and one that gives any
//! part of a signature -- an `Authorization`, a query parameter `X-Amz-*` --
//! is never answered as anonymous. It knows AWS's examples' key, at their
//! time, so that a seed of AWS's own examples reaches the comparison of
//! signatures, and a key of its own.
//!
//! Checksums: the request's SigV4 signature, HMAC-SHA256 under the key its
//! credential names over the canonical request, which `verify` compares
//! before it answers a request as signed, applied by `signed` under the
//! keys the target knows: each head is verified as it came, and
//! again with its signature -- in its `Authorization`, or its query's
//! `X-Amz-Signature` -- written as a client holding the key writes it.
//! The target signs through the public functions `verify` itself calls --
//! `header_line`, `canonical_request`, `string_to_sign`, `SigningKey` --
//! so that a head it signed and `verify` refuses as `Mismatch` is a
//! rewrite that does not pass the layer: what it holds is that the rewrite
//! matches `verify`'s reading of the head, not that `verify` reads it as
//! SigV4 says. A fault of those functions is in both and found by their
//! own tests against AWS's examples, not here. The body's SHA-256 is not
//! compared here: `verify` hands its check on.

use atomos_http::{Field, Request, RequestLine};
use atomos_s3::signature::{
    AmzDate, Authorization, CanonicalRequest, Credential, Error, Keys, Presigned, SignedHeaders,
    SigningKey, UNSIGNED, Verified, canonical_request, header_line, string_to_sign, verify,
};
use atomos_secret::SecretString;
use atomos_uri::Query;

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

/// What an `Authorization` header's signature follows.
const AUTHORIZATION_SIGNATURE: &str = "Signature=";

/// What a presigned URL's signature follows.
const QUERY_SIGNATURE: &str = "X-Amz-Signature=";

/// The keys it knows: AWS's examples' one, and the target's own, which
/// its seeds signed anew name.
struct Example;

impl Keys for Example {
    fn secret(&self, access_key: &str) -> Option<SecretString> {
        match access_key {
            "AKIAIOSFODNN7EXAMPLE" => Some(SecretString::new(
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            )),
            "ATOMOSFUZZTARGET" => Some(SecretString::new("the fuzz target's own".into())),
            _ => None,
        }
    }
}

/// The head `text` writes: its first line a method and a target, each
/// other line a field where it reads as one.
fn head(text: &str) -> Option<Request> {
    let mut lines = text.split('\n');
    let (method, target) = lines.next()?.split_once(' ')?;
    let line = RequestLine::new(method, target).ok()?;
    Some(
        lines
            .filter_map(|line| Field::read(line.as_bytes()).ok())
            .fold(Request::new(line), |head, field| {
                head.with(field.name(), field.value())
                    .expect("a field read is one a request holds")
            }),
    )
}

/// The one value of the header `name` of `head`, as text.
fn value<'a>(head: &'a Request, name: &'a str) -> Option<&'a str> {
    let mut values = head.fields().all(name);
    let first = values.next()?;
    values.next().is_none().then_some(())?;
    std::str::from_utf8(first).ok()
}

/// The query of `head`'s target, where it is in the origin form and has
/// one.
fn query(head: &Request) -> Option<&str> {
    head.line().origin().and_then(|(_, query)| query)
}

/// The signature SigV4 makes of `head` for `credential` at `date`: its
/// canonical request, each header `signed_headers` names on its line, the
/// query but `unsigned_parameter`, the payload line `payload`.
fn signature_of(
    head: &Request,
    credential: &Credential,
    signed_headers: &SignedHeaders,
    unsigned_parameter: Option<&str>,
    payload: &str,
    date: AmzDate,
) -> Option<String> {
    let (path, query) = head.line().origin()?;
    let query = Query::read(query.unwrap_or("")).ok()?;
    let mut lines = Vec::new();
    for name in signed_headers.names() {
        let values: Vec<&str> = head
            .fields()
            .all(name)
            .map(std::str::from_utf8)
            .collect::<Result<_, _>>()
            .ok()?;
        lines.push((name, header_line(values.into_iter())));
    }
    let canonical = canonical_request(&CanonicalRequest {
        method: head.method(),
        path,
        query: &query,
        unsigned_parameter,
        headers: &lines,
        payload,
    })
    .ok()?;
    let secret = Example.secret(credential.access_key())?;
    let key = SigningKey::derive(&secret, credential.scope()).ok()?;
    key.sign(string_to_sign(date, credential.scope(), &canonical).as_bytes())
        .ok()
        .map(|signature| signature.to_string())
}

/// Where a head carries its signature.
#[derive(Debug, Clone, Copy)]
enum Carrier {
    /// Its `Authorization` header.
    Header,
    /// Its query's `X-Amz-Signature`.
    Query,
}

/// The signature a client holding the key its credential names makes of
/// the head `text` writes, as `verify` holds it -- for its `Authorization`
/// header where it carries one, for its query otherwise -- the one it
/// carries, and where. None where it has neither, or neither reads as SigV4's.
fn signatures(text: &str) -> Option<(String, String, Carrier)> {
    let head = head(text)?;
    if let Some(authorization) = value(&head, "authorization") {
        let read = Authorization::read(authorization).ok()?;
        let date = AmzDate::read(value(&head, "x-amz-date")?.as_bytes()).ok()?;
        let payload = value(&head, "x-amz-content-sha256")?;
        let made = signature_of(
            &head,
            &read.credential,
            &read.signed_headers,
            None,
            payload,
            date,
        )?;
        return Some((made, read.signature.to_string(), Carrier::Header));
    }
    let query = Query::read(query(&head)?).ok()?;
    let read = Presigned::read(&query).ok()??;
    let payload = value(&head, "x-amz-content-sha256").unwrap_or(UNSIGNED);
    let made = signature_of(
        &head,
        &read.credential,
        &read.signed_headers,
        Some("X-Amz-Signature"),
        payload,
        read.date,
    )?;
    Some((made, read.signature.to_string(), Carrier::Query))
}

/// `line` with the value after the last `marker` in it, up to `end` or its
/// end, made `new`.
fn replaced(line: &str, marker: &str, end: char, new: &str) -> Option<String> {
    let from = line.rfind(marker)? + marker.len();
    let length = line[from..].find(end).unwrap_or(line.len() - from);
    Some(format!("{}{new}{}", &line[..from], &line[from + length..]))
}

/// `text` with its signature written as a client holding the key its
/// credential names signs the head it writes, as `verify` holds it: in the
/// `Authorization` header's line, or in the query of the first line. None
/// where the head carries no signature as SigV4 writes one, or where the
/// signature written is not the one it then carries, the one it is made
/// over unchanged: so that a head handed on signed is signed as `verify`
/// reads it, by construction.
fn signed(text: &str) -> Option<String> {
    let (made, _, carrier) = signatures(text)?;
    let written: Vec<String> = text
        .split('\n')
        .enumerate()
        .map(|(number, line)| {
            let carries = match carrier {
                Carrier::Header => {
                    number > 0
                        && line
                            .split_once(": ")
                            .is_some_and(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                }
                Carrier::Query => number == 0,
            };
            let (marker, end) = match carrier {
                Carrier::Header => (AUTHORIZATION_SIGNATURE, ','),
                Carrier::Query => (QUERY_SIGNATURE, '&'),
            };
            carries
                .then(|| replaced(line, marker, end, &made))
                .flatten()
                .unwrap_or_else(|| line.to_owned())
        })
        .collect();
    let written = written.join("\n");
    let (again, carried, _) = signatures(&written)?;
    (again == made && carried == made).then_some(written)
}

/// The head `text` writes verified, held to what its signing says; and
/// how `verify` answered.
fn verified(text: &str) -> Option<Result<Verified, Error>> {
    let head = head(text)?;
    let now = jiff::Timestamp::from_second(1_369_353_600).ok()?;
    let authorised = head.fields().get("authorization").is_some();
    let unsigned =
        !authorised && !query(&head).is_some_and(|query| query.contains("X-Amz-Algorithm"));
    let presigning = query(&head)
        .and_then(|query| Query::read(query).ok())
        .is_some_and(|query| PRESIGNING.iter().any(|name| query.has(name)));
    let answer = verify(&head, &Example, now);
    match &answer {
        Ok(Verified::Signed { .. }) => {
            assert!(!unsigned, "a request signed in no way is never signed");
        }
        Ok(Verified::Anonymous { .. }) => {
            assert!(
                !authorised && !presigning,
                "a request that gives any part of a signature is never anonymous"
            );
        }
        Err(_) => {}
    }
    Some(answer)
}

/// One run: the head built from the input's lines and verified, as it came
/// and signed anew where that changes it -- the rewrite then passing the
/// comparison of signatures.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    verified(text);
    if let Some(written) = signed(text)
        && written != text
        && let Some(answer) = verified(&written)
    {
        assert!(
            !matches!(answer, Err(Error::Mismatch)),
            "a head signed anew passes verify's comparison of signatures"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

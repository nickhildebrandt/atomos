// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s`: `crates/s3s/src/ops/signature.rs`; rewritten without its
//! configuration, every refusal always on.
//!
//! `SigV4`, as atomos verifies it: a request is signed in its
//! `Authorization` header, or in its query as a presigned URL, or not at
//! all -- and never two of these, never ambiguously, and never with a part
//! that changes what it does left unsigned.
//!
//! [`verify`] reads a request's head and answers who signed it and how
//! its body is to be read: unsigned, checked against a signed digest at
//! its end ([`DigestCheck`]), or as an `aws-chunked` body whose chain
//! starts at the request's own signature ([`Seed`], which
//! [`crate::chunked`] continues). It refuses, each with S3's code:
//!
//! - an `Authorization` header given twice -- s3s 0.17.0 reads that as no
//!   header and serves the request anonymously (s3s pull request 934);
//! - an `x-amz-*` header the signature does not cover (GHSA-94jf-pgr5-43m6:
//!   such a header changes what a signed request does), and a `Host` it
//!   does not cover (s3s's `require_signed_host` of s3s pull request 905,
//!   here always on);
//! - `SigV2` in a header or a query, a POST policy's form upload, `SigV4a`'s
//!   ECDSA, a streaming body behind a presigned URL, and a session token
//!   atomos never issued: not served, `NotImplemented` or `InvalidToken`;
//! - a scope of another region or service than atomos's one, a request
//!   more than fifteen minutes from the service's clock, a presigned URL
//!   past its validity or signed for longer than a week.
//!
//! What it follows holds s3s pull request 905, s3s pull request 906,
//! s3s pull request 923, s3s pull request 924, s3s pull request 934,
//! s3s pull request 942 and s3s pull request 965. What s3s lets a service
//! switch off -- `SigV2`, POST policy, an unsigned host, an allow-list of
//! unsigned `x-amz-*` headers -- atomos never serves, so there is nothing
//! to switch.

mod authorization;
mod canonical;
mod credential;
mod date;
mod key;
mod payload;
mod presigned;

use atomos_http::{Fields, Request};
use atomos_secret::SecretString;
use atomos_uri::Query;
use jiff::Timestamp;

use crate::operation::Code;

pub use self::authorization::{Authorization, Malformed as AuthorizationMalformed};
pub(crate) use self::canonical::lower_case_token;
pub use self::canonical::{
    ALGORITHM, Request as CanonicalRequest, SignedHeaders, Slash, Unlisted, canonical_request,
    header_line, string_to_sign, uri_encoded,
};
pub use self::credential::{
    Credential, LONGEST_ACCESS_KEY, Malformed as CredentialMalformed, Scope,
};
pub use self::date::{AmzDate, Malformed as DateMalformed};
pub use self::key::{SIGNATURE, Signature, SigningKey, Unkeyed, Unwritten};
pub use self::payload::{
    ContentSha256, DigestCheck, MOST_TRAILERS, Malformed as ContentSha256Malformed, Mismatch,
    Streaming, Trailers, UNSIGNED, Undeclared,
};
pub(crate) use self::payload::{TRAILER_SIGNATURE, declarable};
pub use self::presigned::{LONGEST_VALIDITY, Malformed as PresignedMalformed, Presigned};

/// The one region atomos's S3 serves: the region every SDK assumes when
/// it is given none, so that no client needs a setting for it.
pub const REGION: &str = "us-east-1";

/// The service a scope names.
pub const SERVICE: &str = "s3";

/// How far, in seconds, a request's time may be from the service's
/// clock: S3's fifteen minutes.
pub const SKEW: i64 = 900;

/// The secret access keys a service holds, looked up by their IDs.
pub trait Keys {
    /// The secret of `access_key`, or `None` where no such key is held.
    fn secret(&self, access_key: &str) -> Option<SecretString>;
}

/// Who a request is from, and how its body is read.
#[derive(Debug)]
pub enum Verified {
    /// No signature: what the service may serve without one, and nothing
    /// else.
    Anonymous {
        /// How its body is read.
        body: Body,
    },
    /// Signed by `access_key`'s secret.
    Signed {
        /// The access key's ID.
        access_key: String,
        /// How its body is read.
        body: Body,
    },
}

/// How a request's body is read.
#[derive(Debug)]
pub enum Body {
    /// As it comes: no digest was signed.
    Unsigned,
    /// As it comes, and refused at its end unless it is the body signed.
    Digest(DigestCheck),
    /// As an `aws-chunked` body: its chain from `seed` where its chunks
    /// are signed.
    Chunked {
        /// Its form.
        form: Streaming,
        /// Where its chain starts, for a signed form.
        seed: Option<Seed>,
        /// Its length decoded, as `x-amz-decoded-content-length` says.
        decoded_length: u64,
        /// The trailer's headers `x-amz-trailer` declares, by their names
        /// in lower case: none for a form without a trailer.
        trailers: Vec<String>,
    },
}

/// Where a signed `aws-chunked` body's chain starts: the request's key,
/// time, scope and signature, which its first chunk's signature follows.
#[derive(Debug)]
pub struct Seed {
    /// The key every chunk is signed with.
    pub key: SigningKey,
    /// The request's time.
    pub date: AmzDate,
    /// The request's scope.
    pub scope: Scope,
    /// The request's own signature.
    pub signature: Signature,
}

atomos_error::error! {
    /// Why a request is refused before anything of it is served.
    #[derive(Debug)]
    pub enum Error {
        /// `Authorization` given more than once.
        #[error("the Authorization header is given more than once")]
        RepeatedAuthorization,
        /// A header, or a part of the query, given more than once where it is
        /// read as one: `Host`, `x-amz-date`, `x-amz-content-sha256`.
        #[error("{0} is given more than once")]
        RepeatedHeader(&'static str),
        /// Both an `Authorization` header and a presigned URL's query.
        #[error("only one way of signing is allowed: an Authorization header or a presigned URL")]
        TwoWays,
        /// `SigV2`, in a header or a query.
        #[error("Signature Version 2 is not served; sign with SigV4")]
        SignatureVersion2,
        /// A POST policy's form upload.
        #[error("POST policy uploads are not served")]
        PostPolicy,
        /// An algorithm other than `AWS4-HMAC-SHA256`: `SigV4a`'s ECDSA.
        #[error("no signing algorithm but AWS4-HMAC-SHA256 is served")]
        Algorithm,
        /// A session token, which atomos never issues.
        #[error("session tokens are not issued here")]
        SessionToken,
        /// The `Authorization` header is not `SigV4`'s.
        #[error("the Authorization header is malformed")]
        Authorization(#[source] AuthorizationMalformed),
        /// The `Authorization` header is not text.
        #[error("the Authorization header is not text")]
        AuthorizationText,
        /// The presigned URL's parameters are not `SigV4`'s.
        #[error("the presigned URL's parameters are malformed")]
        Presigned(#[source] PresignedMalformed),
        /// The query does not read: a byte RFC 3986 does not take in one, a
        /// `%` not followed by two hexadecimal digits, or a name or a value
        /// that decodes to no UTF-8.
        #[error("the request's query is not percent-encoded UTF-8")]
        Query(#[source] atomos_uri::Error),
        /// The path holds a `%` not followed by two hexadecimal digits.
        #[error("the request's path is not percent-encoded")]
        Path(#[source] atomos_uri::percent::Error),
        /// A request's target in another form than the origin form,
        /// `/path?query` (RFC 9112 section 3.2): an absolute form's authority
        /// would stand beside `Host`, which is the one signed, and the
        /// authority and asterisk forms ask no object.
        #[error("a request's target is its path and query, never an absolute URI")]
        AbsoluteTarget,
        /// `x-amz-decoded-content-length` is missing from an `aws-chunked`
        /// request, or is no number of bytes.
        #[error("an aws-chunked request says its length decoded in x-amz-decoded-content-length")]
        DecodedLength,
        /// `x-amz-trailer` is no list of header names, or is given for a body
        /// that has no trailer.
        #[error("x-amz-trailer names the headers of an aws-chunked body's trailer, and nothing else")]
        Trailers,
        /// `x-amz-date` is missing.
        #[error("a signed request carries its time in x-amz-date")]
        MissingDate,
        /// `x-amz-date` is not `SigV4`'s.
        #[error("x-amz-date is malformed")]
        Date(#[source] DateMalformed),
        /// The scope's day is not the request's.
        #[error("the credential's day is not the day of the request's time")]
        Day,
        /// The scope names another region.
        #[error("the credential's region is {0:?}; this service is in us-east-1")]
        Region(String),
        /// The scope names another service.
        #[error("the credential's service is {0:?}, not s3")]
        Service(String),
        /// The request's time is more than [`SKEW`] from the service's clock.
        #[error("the request's time is more than fifteen minutes from the service's")]
        Skewed,
        /// The presigned URL's validity is over.
        #[error("the presigned URL has expired")]
        Expired,
        /// `x-amz-content-sha256` is missing from a request signed in its
        /// header.
        #[error("a request signed in its Authorization header carries x-amz-content-sha256")]
        MissingContentSha256,
        /// `x-amz-content-sha256` is not `SigV4`'s.
        #[error("x-amz-content-sha256 is malformed")]
        ContentSha256(#[source] ContentSha256Malformed),
        /// A streaming body this request cannot carry: `SigV4a`'s, any behind a
        /// presigned URL, a signed one without a signature.
        #[error("this streaming body is not served for this request")]
        Streaming,
        /// A header the request carries that the signature must cover and
        /// does not: `Host` and every `x-amz-*` header.
        #[error("the header {0} is not signed")]
        Unsigned(String),
        /// A header the signature covers that the request does not carry, or
        /// carries as no text.
        #[error("the signed header {0} is missing or not text")]
        SignedHeader(String),
        /// No key of this ID is held.
        #[error("no access key of this ID is held")]
        UnknownAccessKey,
        /// The signature is not the request's.
        #[error("the signature does not match")]
        Mismatch,
        /// The key could not be made or used.
        #[error("the signature could not be computed")]
        Unkeyed(#[source] Unkeyed),
    }
}

impl Error {
    /// The S3 error code a client is answered with: S3's own answer to the
    /// same request where S3 documents one.
    #[must_use]
    pub fn code(&self) -> Code {
        match self {
            Self::RepeatedAuthorization
            | Self::SignatureVersion2
            | Self::PostPolicy
            | Self::Algorithm
            | Self::Streaming => Code::NotImplemented,
            Self::RepeatedHeader(_) | Self::TwoWays => Code::InvalidArgument,
            Self::SessionToken => Code::InvalidToken,
            Self::Authorization(_)
            | Self::AuthorizationText
            | Self::Region(_)
            | Self::Service(_) => Code::AuthorizationHeaderMalformed,
            Self::Presigned(_) => Code::AuthorizationQueryParametersError,
            Self::Query(_) | Self::Path(_) => Code::InvalidURI,
            Self::AbsoluteTarget
            | Self::DecodedLength
            | Self::Trailers
            | Self::MissingContentSha256
            | Self::ContentSha256(_) => Code::InvalidRequest,
            Self::MissingDate | Self::Date(_) | Self::Expired | Self::Unsigned(_) => {
                Code::AccessDenied
            }
            Self::Skewed => Code::RequestTimeTooSkewed,
            Self::Day | Self::SignedHeader(_) | Self::Mismatch => Code::SignatureDoesNotMatch,
            Self::UnknownAccessKey => Code::InvalidAccessKeyId,
            Self::Unkeyed(_) => Code::InternalError,
        }
    }
}

/// The header that carries the request's signature.
const AUTHORIZATION: &str = "authorization";

/// The header that names whom the request asks.
const HOST: &str = "host";

/// The header that names the media type of the request's body.
const CONTENT_TYPE: &str = "content-type";

/// The header that carries the request's time.
const DATE: &str = "x-amz-date";

/// The header that carries what the request says of its body.
const CONTENT_SHA256: &str = "x-amz-content-sha256";

/// The header that declares an `aws-chunked` body's length decoded.
const DECODED_LENGTH: &str = "x-amz-decoded-content-length";

/// The header that declares the names of an `aws-chunked` body's trailer.
const TRAILER: &str = "x-amz-trailer";

/// The header a session token comes in, and its parameter.
const SECURITY_TOKEN: &str = "x-amz-security-token";

/// Who signed `request`, at the service's clock `now`, with a key of
/// `keys`, and how its body is read.
///
/// # Errors
///
/// [`Error`], naming why it is refused.
pub fn verify(request: &Request, keys: &impl Keys, now: Timestamp) -> Result<Verified, Error> {
    let fields = request.fields();
    let (path, query) = request.line().origin().ok_or(Error::AbsoluteTarget)?;
    let target = Target {
        path,
        query: Query::read(query.unwrap_or("")).map_err(Error::Query)?,
    };
    let mut given = fields.all(AUTHORIZATION);
    let authorization = given.next();
    if given.next().is_some() {
        return Err(Error::RepeatedAuthorization);
    }
    let query = &target.query;
    if query.has("AWSAccessKeyId") || query.has("Signature") {
        return Err(Error::SignatureVersion2);
    }
    if request.method() == "POST"
        && fields.get(CONTENT_TYPE).is_some_and(|value| {
            value
                .to_ascii_lowercase()
                .starts_with(b"multipart/form-data")
        })
    {
        return Err(Error::PostPolicy);
    }
    if fields.get(SECURITY_TOKEN).is_some() || query.has("X-Amz-Security-Token") {
        return Err(Error::SessionToken);
    }
    let presigned = Presigned::read(query);
    match (authorization, presigned) {
        (Some(_), Ok(Some(_)) | Err(_)) => Err(Error::TwoWays),
        (Some(value), Ok(None)) => {
            let text = std::str::from_utf8(value).map_err(|_| Error::AuthorizationText)?;
            if text.starts_with("AWS ") {
                return Err(Error::SignatureVersion2);
            }
            if text.starts_with("AWS4-ECDSA-P256-SHA256") {
                return Err(Error::Algorithm);
            }
            let read = Authorization::read(text).map_err(Error::Authorization)?;
            by_header(request, &target, &read, keys, now)
        }
        (None, Err(PresignedMalformed::Algorithm(_))) => Err(Error::Algorithm),
        (None, Err(malformed)) => Err(Error::Presigned(malformed)),
        (None, Ok(Some(read))) => by_query(request, &target, &read, keys, now),
        (None, Ok(None)) => anonymous(fields),
    }
}

/// A request's target in the origin form: its path as it came, and its
/// query read.
struct Target<'request> {
    /// The path, percent-encoded as it came.
    path: &'request str,
    /// The query, its names and values decoded.
    query: Query,
}

/// A request signed in its `Authorization` header.
fn by_header(
    request: &Request,
    target: &Target<'_>,
    read: &Authorization,
    keys: &impl Keys,
    now: Timestamp,
) -> Result<Verified, Error> {
    let headers = request.fields();
    let date = unique(headers, DATE)?.ok_or(Error::MissingDate)?;
    let date = AmzDate::read(date).map_err(Error::Date)?;
    scoped(&read.credential, date)?;
    if (now.as_second() - date.instant().as_second()).abs() > SKEW {
        return Err(Error::Skewed);
    }
    let payload = unique(headers, CONTENT_SHA256)?.ok_or(Error::MissingContentSha256)?;
    let content = ContentSha256::read(payload).map_err(Error::ContentSha256)?;
    if content == ContentSha256::Ecdsa {
        return Err(Error::Streaming);
    }
    // Read as text above: a value of ContentSha256 is ASCII.
    let payload_line = String::from_utf8_lossy(payload);
    let (key, signature) = signed(
        request,
        target,
        &read.credential,
        &read.signed_headers,
        None,
        &payload_line,
        date,
        keys,
    )?;
    if signature != read.signature {
        return Err(Error::Mismatch);
    }
    let body = match content {
        ContentSha256::Digest(expected) => {
            unchunked(headers)?;
            Body::Digest(DigestCheck::new(expected))
        }
        ContentSha256::Streaming(form) => chunked(
            headers,
            form,
            form.signed().then(|| Seed {
                key,
                date,
                scope: read.credential.scope().clone(),
                signature: read.signature,
            }),
        )?,
        ContentSha256::Unsigned | ContentSha256::Ecdsa => unchunked(headers)?,
    };
    Ok(Verified::Signed {
        access_key: read.credential.access_key().to_owned(),
        body,
    })
}

/// A request signed in its query, a presigned URL.
fn by_query(
    request: &Request,
    target: &Target<'_>,
    read: &Presigned,
    keys: &impl Keys,
    now: Timestamp,
) -> Result<Verified, Error> {
    scoped(&read.credential, read.date)?;
    let age = now.as_second() - read.date.instant().as_second();
    if age < -SKEW {
        return Err(Error::Skewed);
    }
    if age > i64::from(read.validity) {
        return Err(Error::Expired);
    }
    // S3 signs the header's value where the request carries one, and
    // `UNSIGNED-PAYLOAD` where it does not (s3s pull request 923): the
    // value is bound either way.
    let payload = unique(request.fields(), CONTENT_SHA256)?;
    let content = payload
        .map(ContentSha256::read)
        .transpose()
        .map_err(Error::ContentSha256)?;
    if matches!(
        content,
        Some(ContentSha256::Streaming(_) | ContentSha256::Ecdsa)
    ) {
        return Err(Error::Streaming);
    }
    let payload_line = payload.map_or(
        std::borrow::Cow::Borrowed(UNSIGNED),
        String::from_utf8_lossy,
    );
    let (_, signature) = signed(
        request,
        target,
        &read.credential,
        &read.signed_headers,
        Some(presigned::SIGNATURE_PARAMETER),
        &payload_line,
        read.date,
        keys,
    )?;
    if signature != read.signature {
        return Err(Error::Mismatch);
    }
    let body = match content {
        Some(ContentSha256::Digest(expected)) => {
            unchunked(request.fields())?;
            Body::Digest(DigestCheck::new(expected))
        }
        _ => unchunked(request.fields())?,
    };
    Ok(Verified::Signed {
        access_key: read.credential.access_key().to_owned(),
        body,
    })
}

/// The body of a request in the `aws-chunked` `form`: its decoded length
/// and its trailer's names, each read from the header that declares it.
fn chunked(headers: &Fields, form: Streaming, seed: Option<Seed>) -> Result<Body, Error> {
    let length = unique(headers, DECODED_LENGTH)?.ok_or(Error::DecodedLength)?;
    let decoded_length = decimal(length).ok_or(Error::DecodedLength)?;
    let trailers = match unique(headers, TRAILER)? {
        None => Vec::new(),
        Some(_) if !form.trailed() => return Err(Error::Trailers),
        Some(text) => {
            let text = std::str::from_utf8(text).map_err(|_| Error::Trailers)?;
            Trailers::read(text)
                .map_err(|_| Error::Trailers)?
                .into_names()
        }
    };
    Ok(Body::Chunked {
        form,
        seed,
        decoded_length,
        trailers,
    })
}

/// The body of a request in no `aws-chunked` form, which declares no
/// trailer: one that does is refused, a trailer no body of its form
/// carries.
fn unchunked(headers: &Fields) -> Result<Body, Error> {
    if headers.get(TRAILER).is_some() {
        return Err(Error::Trailers);
    }
    Ok(Body::Unsigned)
}

/// The number decimal digits `text` write, at most twenty of them and
/// within 64 bits.
fn decimal(text: &[u8]) -> Option<u64> {
    if text.is_empty() || text.len() > 20 || !text.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(text).ok()?.parse().ok()
}

/// A request signed in no way.
fn anonymous(headers: &Fields) -> Result<Verified, Error> {
    let content = unique(headers, CONTENT_SHA256)?
        .map(ContentSha256::read)
        .transpose()
        .map_err(Error::ContentSha256)?;
    let body = match content {
        None | Some(ContentSha256::Unsigned) => unchunked(headers)?,
        Some(ContentSha256::Digest(expected)) => {
            unchunked(headers)?;
            Body::Digest(DigestCheck::new(expected))
        }
        // Read as s3s pull request 953 reads it: an unsigned body needs no
        // signature.
        Some(ContentSha256::Streaming(Streaming::UnsignedChunksAndTrailer)) => {
            chunked(headers, Streaming::UnsignedChunksAndTrailer, None)?
        }
        Some(ContentSha256::Streaming(_) | ContentSha256::Ecdsa) => return Err(Error::Streaming),
    };
    Ok(Verified::Anonymous { body })
}

/// The scope's day, region and service against the request's time and
/// atomos's own.
fn scoped(credential: &Credential, date: AmzDate) -> Result<(), Error> {
    let scope = credential.scope();
    if scope.day() != date.day() {
        return Err(Error::Day);
    }
    if scope.region() != REGION {
        return Err(Error::Region(scope.region().to_owned()));
    }
    if scope.service() != SERVICE {
        return Err(Error::Service(scope.service().to_owned()));
    }
    Ok(())
}

/// The signing key and the signature of `request` as its client must
/// have signed it, once every header that must be signed is.
#[expect(
    clippy::too_many_arguments,
    reason = "the parts of one canonical request, each from its own place"
)]
fn signed(
    request: &Request,
    target: &Target<'_>,
    credential: &Credential,
    signed_headers: &SignedHeaders,
    unsigned_parameter: Option<&str>,
    payload_line: &str,
    date: AmzDate,
    keys: &impl Keys,
) -> Result<(SigningKey, Signature), Error> {
    let headers = request.fields();
    if headers.count(HOST) > 1 {
        return Err(Error::RepeatedHeader("Host"));
    }
    for field in headers {
        // A name is matched without regard to case, and signed in lower
        // case (RFC 9110 section 5.1; SigV4's canonical headers).
        let name = field.name().to_ascii_lowercase();
        let covered = name == HOST || (name.starts_with("x-amz-") && name != CONTENT_SHA256);
        if covered && !signed_headers.contains(&name) {
            return Err(Error::Unsigned(name));
        }
    }
    if !signed_headers.contains(HOST) {
        return Err(Error::Unsigned(HOST.to_owned()));
    }
    let mut lines = Vec::new();
    for name in signed_headers.names() {
        let values: Vec<&str> = headers
            .all(name)
            .map(std::str::from_utf8)
            .collect::<Result<_, _>>()
            .map_err(|_| Error::SignedHeader(name.to_owned()))?;
        if values.is_empty() {
            return Err(Error::SignedHeader(name.to_owned()));
        }
        lines.push((name, header_line(values.into_iter())));
    }
    let canonical = canonical_request(&CanonicalRequest {
        method: request.method(),
        path: target.path,
        query: &target.query,
        unsigned_parameter,
        headers: &lines,
        payload: payload_line,
    })
    .map_err(Error::Path)?;
    let secret = keys
        .secret(credential.access_key())
        .ok_or(Error::UnknownAccessKey)?;
    let key = SigningKey::derive(&secret, credential.scope()).map_err(Error::Unkeyed)?;
    let signature = key
        .sign(string_to_sign(date, credential.scope(), &canonical).as_bytes())
        .map_err(Error::Unkeyed)?;
    Ok((key, signature))
}

/// The one value of the header `name`, if the request carries it.
fn unique<'a>(headers: &'a Fields, name: &'static str) -> Result<Option<&'a [u8]>, Error> {
    let mut values = headers.all(name);
    let first = values.next();
    if values.next().is_some() {
        return Err(Error::RepeatedHeader(name));
    }
    Ok(first)
}

#[cfg(test)]
mod tests;

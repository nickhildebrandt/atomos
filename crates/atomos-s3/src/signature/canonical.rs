// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s-sigv4`: `crates/s3s-sigv4/src/methods.rs`; one function for the
//! header and the presigned form.
//!
//! `SigV4`'s canonical request and the string it signs: a request's method,
//! path, query, signed headers and payload line written in the one form
//! both sides compute, and the list of headers a signature covers.
//!
//! s3s-sigv4's `uri_encode`, `create_canonical_request`,
//! `create_presigned_canonical_request` and `create_string_to_sign`,
//! rewritten: one function for the header and the presigned form, the
//! query sorted by name and then by value as `SigV4` says (s3s sorts by
//! name alone, so that two values of one name keep the order they came
//! in), a path decoded and encoded again strictly --
//! a `%` not followed by two hexadecimal digits is refused, never passed
//! on -- and the signed headers' list read to what `SigV4` allows: lower
//! case, in ascending order, each once.

use std::fmt;

// A request's query, its names and values decoded: atomos-uri's, the one
// reader of a query (RFC 3986 section 3.4), which reads a `+` as a `+`, as
// `SigV4` encodes a space `%20`.
use atomos_uri::Query;
use atomos_uri::percent::{self, Bare};

use crate::signature::{AmzDate, Scope, Signed};

/// The algorithm a string to sign names: the one atomos verifies.
pub const ALGORITHM: &str = "AWS4-HMAC-SHA256";

/// The most headers a signature may cover: more than any client signs,
/// few enough that a list of them costs nothing.
pub(crate) const MOST_SIGNED_HEADERS: usize = 64;

/// The headers a signature covers, as `SignedHeaders=` and
/// `X-Amz-SignedHeaders` write them: lower-case names apart by `;`, in
/// ascending order, each once.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SignedHeaders {
    /// The names, in order.
    names: Vec<String>,
}

/// The list is not as `SigV4` writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unlisted {
    /// No name, an empty name, or a byte no header name holds in lower
    /// case.
    #[error("signed headers are lower-case header names apart by ';'")]
    Name,
    /// A name not after the one before it: out of order, or given twice.
    #[error("signed headers are in ascending order, each once")]
    Order,
    /// More than 64 names.
    #[error("a signature covers at most 64 headers")]
    Many,
}

impl SignedHeaders {
    /// The list `text` writes.
    ///
    /// # Errors
    ///
    /// [`Unlisted`], saying how it is not `SigV4`'s.
    pub fn read(text: &str) -> Result<Self, Unlisted> {
        let mut names: Vec<String> = Vec::new();
        for name in text.split(';') {
            if names.len() == MOST_SIGNED_HEADERS {
                return Err(Unlisted::Many);
            }
            if !lower_case_token(name) {
                return Err(Unlisted::Name);
            }
            if names.last().is_some_and(|last| last.as_str() >= name) {
                return Err(Unlisted::Order);
            }
            names.push(name.to_owned());
        }
        Ok(Self { names })
    }

    /// Whether `name`, in lower case, is signed.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.names
            .binary_search_by(|signed| signed.as_str().cmp(name))
            .is_ok()
    }

    /// The names, in order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.names.iter().map(String::as_str)
    }
}

impl fmt::Display for SignedHeaders {
    /// As [`SignedHeaders::read`] reads it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.names.join(";"))
    }
}

/// Whether `name` is a header's name written in lower case: a token, as
/// HTTP's one grammar reads one (RFC 9110 section 5.6.2), without an
/// upper-case letter. The one predicate of the crate's: a signed header's
/// name and a declared trailer's are each read by it.
pub(crate) fn lower_case_token(name: &str) -> bool {
    atomos_http::token(name.as_bytes()) && !name.bytes().any(|byte| byte.is_ascii_uppercase())
}

/// What `SigV4`'s `UriEncode` leaves bare in a path: the unreserved
/// characters and `/`.
const PATH: Bare = percent::UNRESERVED.with(b"/");

/// `bytes` as `SigV4`'s `UriEncode` writes them: every byte but the
/// unreserved `A-Z a-z 0-9 - . _ ~` as `%XX` in upper case, and `/` kept
/// where `slash` says so.
#[must_use]
pub fn uri_encoded(bytes: &[u8], slash: Slash) -> String {
    percent::write(bytes, slash.bare())
}

/// Whether [`uri_encoded`] keeps `/`: in a path it does, in a query it
/// does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slash {
    /// Written as it is.
    Kept,
    /// Written `%2F`.
    Encoded,
}

impl Slash {
    /// The bytes `UriEncode` leaves bare with this choice.
    const fn bare(self) -> Bare {
        match self {
            Self::Kept => PATH,
            Self::Encoded => percent::UNRESERVED,
        }
    }
}

/// What the canonical request is made of.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// The method, as sent: `GET`.
    pub method: &'a str,
    /// The path as sent, percent-encoded.
    pub path: &'a str,
    /// The query.
    pub query: &'a Query,
    /// The query parameter the canonical query leaves out: a presigned
    /// URL's `X-Amz-Signature`.
    pub unsigned_parameter: Option<&'a str>,
    /// Each signed header, by its lower-case name, with its values joined
    /// as [`header_line`] joins them.
    pub headers: &'a [(&'a str, String)],
    /// The payload line: a digest, `UNSIGNED-PAYLOAD` or a streaming form.
    pub payload: &'a str,
}

/// The canonical request of `request`.
///
/// # Errors
///
/// [`percent::Error`], for a path with a `%` not followed by two
/// hexadecimal digits.
pub fn canonical_request(request: &Request<'_>) -> Result<String, percent::Error> {
    let mut out = String::with_capacity(256);
    out.push_str(request.method);
    out.push('\n');
    let path = percent::read(request.path.as_bytes())?;
    if path.is_empty() {
        out.push('/');
    } else {
        out.push_str(&uri_encoded(&path, Slash::Kept));
    }
    out.push('\n');
    let mut query: Vec<(String, String)> = request
        .query
        .pairs()
        .filter(|(name, _)| Some(*name) != request.unsigned_parameter)
        .map(|(name, value)| {
            (
                uri_encoded(name.as_bytes(), Slash::Encoded),
                uri_encoded(value.as_bytes(), Slash::Encoded),
            )
        })
        .collect();
    query.sort();
    let written: Vec<String> = query
        .into_iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    out.push_str(&written.join("&"));
    out.push('\n');
    for (name, value) in request.headers {
        out.push_str(name);
        out.push(':');
        out.push_str(value);
        out.push('\n');
    }
    out.push('\n');
    let names: Vec<&str> = request.headers.iter().map(|(name, _)| *name).collect();
    out.push_str(&names.join(";"));
    out.push('\n');
    out.push_str(request.payload);
    Ok(out)
}

/// The values of one signed header as its canonical line holds them: each
/// trimmed, each run of spaces and tabs inside it one space, the values
/// joined by `,` in the order they came.
#[must_use]
pub fn header_line<'a>(values: impl Iterator<Item = &'a str>) -> String {
    let normalised: Vec<String> = values
        .map(|value| {
            value
                .split([' ', '\t'])
                .filter(|word| !word.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect();
    normalised.join(",")
}

/// What a chunk's string to sign begins with.
const CHUNK: &str = "AWS4-HMAC-SHA256-PAYLOAD";

/// What the trailer's string to sign begins with.
const TRAILER: &str = "AWS4-HMAC-SHA256-TRAILER";

/// The SHA-256 of nothing, in hexadecimal: the line a chunk's string to
/// sign holds where a header's hash would be.
const NOTHING: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// The string to sign of `over` at `date` for `scope`: its algorithm's
/// line, the time and the scope, then -- for a chunk or a trailer -- the
/// signature before it, and the digests, each in lower-case hexadecimal
/// (AWS's "Create a string to sign", and "Signature calculations for the
/// Authorization header: transferring payload in multiple chunks" and
/// "... including trailing headers"). The signer builds it ([`Signer`]),
/// from the parts a claim names.
///
/// [`Signer`]: crate::signature::Signer
#[must_use]
pub fn string_to_sign(date: AmzDate, scope: &Scope, over: &Signed) -> String {
    match over {
        Signed::Request { canonical } => format!(
            "{ALGORITHM}\n{date}\n{scope}\n{}",
            atomos_hexadecimal::encode(canonical)
        ),
        Signed::Chunk { previous, chunk } => format!(
            "{CHUNK}\n{date}\n{scope}\n{previous}\n{NOTHING}\n{}",
            atomos_hexadecimal::encode(chunk)
        ),
        Signed::Trailer { previous, trailer } => format!(
            "{TRAILER}\n{date}\n{scope}\n{previous}\n{}",
            atomos_hexadecimal::encode(trailer)
        ),
    }
}

#[cfg(test)]
mod tests {
    use atomos_uri::{Component, Fault, Query, percent};
    use proptest::prelude::*;

    use super::{
        Request, SignedHeaders, Slash, Unlisted, canonical_request, header_line, lower_case_token,
        string_to_sign, uri_encoded,
    };
    use crate::signature::{AmzDate, Scope, Signed};

    #[test]
    fn a_lower_case_token_is_rfc_9110_s_token_without_its_capitals() {
        // Partition: a token of every class of tchar in lower case, one
        // with a capital, one with a separator, and the empty word. Oracle:
        // RFC 9110 section 5.6.2's grammar.
        for (name, read) in [
            ("x-amz-date", true),
            ("a1!#$%&'*+-.^_`|~", true),
            ("X-Amz-Date", false),
            ("x-amz date", false),
            ("x;amz", false),
            ("", false),
        ] {
            assert_eq!(lower_case_token(name), read, "{name:?}");
        }
    }

    #[test]
    fn aws_s_get_object_example_is_canonicalised_as_aws_documents() {
        // Oracle: the S3 API reference's "Example: GET Object" (header
        // signing): its canonical request and string to sign, word for
        // word.
        let headers = [
            ("host", "examplebucket.s3.amazonaws.com".to_owned()),
            ("range", "bytes=0-9".to_owned()),
            (
                "x-amz-content-sha256",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned(),
            ),
            ("x-amz-date", "20130524T000000Z".to_owned()),
        ];
        let query = Query::default();
        let canonical = canonical_request(&Request {
            method: "GET",
            path: "/test.txt",
            query: &query,
            unsigned_parameter: None,
            headers: &headers,
            payload: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        })
        .expect("canonical");
        assert_eq!(
            canonical,
            "GET\n/test.txt\n\nhost:examplebucket.s3.amazonaws.com\nrange:bytes=0-9\nx-amz-content-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\nx-amz-date:20130524T000000Z\n\nhost;range;x-amz-content-sha256;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let date = AmzDate::read(b"20130524T000000Z").expect("a date");
        let scope = Scope::new("20130524", "us-east-1", "s3").expect("a scope");
        assert_eq!(
            string_to_sign(date, &scope, &Signed::request(&canonical)),
            "AWS4-HMAC-SHA256\n20130524T000000Z\n20130524/us-east-1/s3/aws4_request\n7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972"
        );
    }

    #[test]
    fn the_query_is_sorted_by_name_and_then_by_value() {
        // Oracle: SigV4's canonical query ("sort the parameter names ...
        // parameters with duplicate names should be sorted by value").
        let query = Query::read("b=2&a=z&a=y&prefix=a%2Fb%20c&list-type=2").expect("read");
        let canonical = canonical_request(&Request {
            method: "GET",
            path: "",
            query: &query,
            unsigned_parameter: Some("b"),
            headers: &[],
            payload: "UNSIGNED-PAYLOAD",
        })
        .expect("canonical");
        assert_eq!(
            canonical,
            "GET\n/\na=y&a=z&list-type=2&prefix=a%2Fb%20c\n\n\nUNSIGNED-PAYLOAD"
        );
    }

    #[test]
    fn a_path_is_decoded_and_encoded_again_as_uri_encode_does() {
        // Oracle: SigV4's UriEncode, which S3 applies once to the key: a
        // client's `%7e`, `%2D` and a raw `!` come out as SigV4's spelling.
        let query = Query::default();
        let canonical = canonical_request(&Request {
            method: "PUT",
            path: "/bucket/a%7eb%2D!c/d%20e+%C3%A4",
            query: &query,
            unsigned_parameter: None,
            headers: &[],
            payload: "UNSIGNED-PAYLOAD",
        })
        .expect("canonical");
        assert_eq!(
            canonical,
            "PUT\n/bucket/a~b-%21c/d%20e%2B%C3%A4\n\n\n\nUNSIGNED-PAYLOAD"
        );
    }

    /// The canonical request of a `PUT` of `path` with no query, no
    /// headers and no signed payload.
    fn canonical_path(path: &str) -> Result<String, percent::Error> {
        canonical_request(&Request {
            method: "PUT",
            path,
            query: &Query::default(),
            unsigned_parameter: None,
            headers: &[],
            payload: "UNSIGNED-PAYLOAD",
        })
    }

    #[test]
    fn a_percent_sign_without_two_digits_is_refused() {
        // Partition: malformed escapes, in a path and in a query, and
        // escapes of either case, of a slash and a bare `+`, which decode.
        for (path, offset) in [
            ("/%", 1),
            ("/%4", 1),
            ("/%4g", 1),
            ("/a%zz", 2),
            ("/%%41", 1),
        ] {
            assert_eq!(
                canonical_path(path),
                Err(percent::Error { offset }),
                "{path}"
            );
        }
        for (text, offset) in [("a=%ff", 2), ("%ff=a", 0)] {
            let refused = Query::read(text).expect_err("no UTF-8");
            assert_eq!((refused.fault, refused.offset), (Fault::QueryText, offset));
        }
        let refused = Query::read("a=%4").expect_err("a broken escape");
        assert_eq!(refused.fault, Fault::Escape(Component::Query));
        assert_eq!(
            canonical_path("/%41%2f%2F+"),
            Ok("PUT\n/A//%2B\n\n\n\nUNSIGNED-PAYLOAD".to_owned())
        );
    }

    #[test]
    fn a_query_byte_rfc_3986_does_not_take_is_refused_where_it_stands() {
        // Partition: a bracket, a brace and a quote written bare, which
        // the reader before atomos-uri passed on and which a client
        // escapes. Oracle: RFC 3986 section 3.4's `query`.
        for (text, byte) in [("a=[1]", b'['), ("a={1}", b'{'), ("a=\"1\"", b'"')] {
            let refused = Query::read(text).expect_err("refused");
            assert_eq!(
                (refused.fault, refused.offset),
                (
                    Fault::Byte {
                        component: Component::Query,
                        byte
                    },
                    2
                ),
                "{text}"
            );
        }
    }

    #[test]
    fn a_query_reads_names_values_and_bare_names() {
        // Partition: `name=value`, a bare `name`, `name=`, empty pairs.
        let query = Query::read("uploads&a=1&&b=&a=2&").expect("read");
        assert_eq!(
            query.pairs().collect::<Vec<_>>(),
            [("uploads", ""), ("a", "1"), ("b", ""), ("a", "2")]
        );
        assert_eq!(query.values("a").collect::<Vec<_>>(), ["1", "2"]);
        assert!(query.has("uploads"));
        assert!(!query.has("versionId"));
    }

    #[test]
    fn signed_headers_are_lower_case_ascending_and_each_once() {
        // Partition: valid, out of order, repeated, upper case, empty,
        // too many. Oracle: SigV4's SignedHeaders.
        let signed = SignedHeaders::read("host;range;x-amz-date").expect("read");
        assert!(signed.contains("range"));
        assert!(!signed.contains("x-amz-content-sha256"));
        assert_eq!(
            signed.names().collect::<Vec<_>>(),
            ["host", "range", "x-amz-date"]
        );
        assert_eq!(signed.to_string(), "host;range;x-amz-date");
        for (text, refusal) in [
            ("range;host", Unlisted::Order),
            ("host;host", Unlisted::Order),
            ("Host", Unlisted::Name),
            ("", Unlisted::Name),
            ("host;", Unlisted::Name),
            ("ho st", Unlisted::Name),
        ] {
            assert_eq!(SignedHeaders::read(text), Err(refusal), "{text}");
            assert_ne!(refusal.to_string(), "");
        }
        let most: Vec<String> = (0..64).map(|index| format!("h{index:03}")).collect();
        assert!(SignedHeaders::read(&most.join(";")).is_ok());
        let more: Vec<String> = (0..65).map(|index| format!("h{index:03}")).collect();
        assert_eq!(SignedHeaders::read(&more.join(";")), Err(Unlisted::Many));
    }

    #[test]
    fn a_header_s_values_are_trimmed_collapsed_and_joined() {
        // Oracle: SigV4's canonical headers ("Trimall").
        assert_eq!(header_line(["  a   b \t c  ", "d"].into_iter()), "a b c,d");
        assert_eq!(header_line([""].into_iter()), "");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn what_uri_encode_writes_decodes_to_the_bytes_it_was_given(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            // Property: UriEncode is undone by percent-decoding, with
            // and without its slashes.
            for slash in [Slash::Kept, Slash::Encoded] {
                let written = uri_encoded(&bytes, slash);
                prop_assert_eq!(percent::read(written.as_bytes()), Ok(bytes.clone()));
                prop_assert_eq!(written.contains('/'), slash == Slash::Kept && bytes.contains(&b'/'));
            }
        }

        #[test]
        fn a_query_written_from_its_pairs_reads_back_to_them(
            pairs in proptest::collection::vec(("[a-z-]{1,8}", "\\PC{0,8}"), 0..6)
        ) {
            // Property: names and values encoded as SigV4 encodes them
            // read back to themselves, in their order.
            let written: Vec<String> = pairs
                .iter()
                .map(|(name, value)| {
                    format!(
                        "{}={}",
                        uri_encoded(name.as_bytes(), Slash::Encoded),
                        uri_encoded(value.as_bytes(), Slash::Encoded)
                    )
                })
                .collect();
            let query = Query::read(&written.join("&")).expect("read");
            let read: Vec<(String, String)> =
                query.pairs().map(|(name, value)| (name.to_owned(), value.to_owned())).collect();
            prop_assert_eq!(read, pairs);
        }
    }
}

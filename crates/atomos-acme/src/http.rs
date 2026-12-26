// SPDX-License-Identifier: Apache-2.0

//! The HTTP messages of the protocol, as values: a request a client sends
//! and a server is handed, a response a server answers and a client is
//! handed. The transport is the caller's -- atomos-https on a client, the
//! CA's listener on a server -- and so are TLS and the connection's limits
//! (RFC 8555 section 6.1).

use jiff::Timestamp;

use crate::resource::Url;

/// A request's body media type: a JWS (RFC 8555 section 6.2).
pub const JOSE: &str = "application/jose+json";

/// A problem document's media type (RFC 7807).
pub const PROBLEM: &str = "application/problem+json";

/// An object's media type.
pub const JSON: &str = "application/json";

/// A certificate chain's media type (RFC 8555 section 9.1).
pub const CHAIN: &str = "application/pem-certificate-chain";

/// A request's method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// GET: the directory, a nonce, renewal information.
    Get,
    /// HEAD: a nonce.
    Head,
    /// POST: everything signed.
    Post,
}

impl Method {
    /// Its name.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
        }
    }
}

/// A request: a POST's body is a JWS, sent as [`JOSE`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Its method.
    pub method: Method,
    /// Where it is sent.
    pub url: Url,
    /// The media type of its body, the header field `Content-Type`: a
    /// POST's is [`JOSE`], and a server answers any other with 415 (RFC
    /// 8555 section 6.2).
    pub content_type: Option<String>,
    /// Its body: empty but for a POST.
    pub body: Vec<u8>,
}

impl Request {
    /// A POST of the JWS `body` to `url`, sent as [`JOSE`].
    #[must_use]
    pub fn post(url: Url, body: Vec<u8>) -> Self {
        Self {
            method: Method::Post,
            url,
            content_type: Some(JOSE.to_owned()),
            body,
        }
    }

    /// A request by `method` to `url` with no body: a GET or a HEAD.
    #[must_use]
    pub const fn bodiless(method: Method, url: Url) -> Self {
        Self {
            method,
            url,
            content_type: None,
            body: Vec::new(),
        }
    }

    /// Whether its body is sent as [`JOSE`]: the media type alone, its
    /// case ignored and any parameter after it (RFC 9110 section 8.3.1).
    #[must_use]
    pub fn is_jose(&self) -> bool {
        self.content_type.as_deref().is_some_and(|media| {
            media
                .split(';')
                .next()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case(JOSE))
        })
    }
}

/// A response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Its status.
    pub status: u16,
    /// Its header fields, by name and value, in the order sent.
    pub headers: Vec<(String, String)>,
    /// Its body.
    pub body: Vec<u8>,
}

impl Response {
    /// The value of its first header field `name`, compared without regard
    /// to case (RFC 9110 section 5.1).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// Whether its body is a problem document: its status says an error or
    /// its media type a problem.
    #[must_use]
    pub fn is_problem(&self) -> bool {
        self.status >= 400
            || self
                .header("Content-Type")
                .is_some_and(|media| media.starts_with(PROBLEM))
    }
}

/// How long to wait before asking again, as `Retry-After` says (RFC 9110
/// section 10.2.3): a number of seconds, or an instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pause {
    /// So many seconds.
    Seconds(u64),
    /// Until then.
    Until(Timestamp),
}

impl Pause {
    /// The pause `text`, a `Retry-After` value, says: delay-seconds, or an
    /// HTTP-date (RFC 9110 section 5.6.7).
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        let text = text.trim();
        if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) {
            return text.parse().ok().map(Self::Seconds);
        }
        jiff::fmt::rfc2822::DateTimeParser::new()
            .parse_timestamp(text)
            .ok()
            .map(Self::Until)
    }
}

#[cfg(test)]
mod tests {
    use super::{Method, Pause, Request, Response};
    use crate::resource::Url;

    /// Verifies: REQ-ACME-15. Technique: partition. Oracle: specification.
    #[test]
    fn retry_after_is_read_as_seconds_or_an_http_date() {
        assert_eq!(Pause::read("120"), Some(Pause::Seconds(120)));
        assert_eq!(Pause::read(" 0 "), Some(Pause::Seconds(0)));
        assert_eq!(
            Pause::read("Fri, 31 Dec 1999 23:59:59 GMT"),
            Some(Pause::Until(
                "1999-12-31T23:59:59Z".parse().expect("an instant")
            ))
        );
        for refused in ["", "-1", "1.5", "soon", "99999999999999999999999"] {
            assert_eq!(Pause::read(refused), None, "{refused}");
        }
    }

    /// Verifies: REQ-ACME-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_header_is_found_without_regard_to_case_and_a_problem_by_status_or_type() {
        let response = Response {
            status: 200,
            headers: vec![
                ("replay-nonce".to_owned(), "abc".to_owned()),
                (
                    "Content-Type".to_owned(),
                    "application/problem+json".to_owned(),
                ),
            ],
            body: Vec::new(),
        };
        assert_eq!(response.header("Replay-Nonce"), Some("abc"));
        assert_eq!(response.header("Location"), None);
        assert!(response.is_problem());
        let plain = Response {
            status: 201,
            headers: Vec::new(),
            body: Vec::new(),
        };
        assert!(!plain.is_problem());
        assert!(
            Response {
                status: 404,
                ..plain
            }
            .is_problem()
        );
        assert_eq!(
            [Method::Get, Method::Head, Method::Post].map(Method::word),
            ["GET", "HEAD", "POST"]
        );
    }

    /// Verifies: REQ-ACME-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_post_is_sent_as_jose_and_its_type_is_read_without_case_or_parameters() {
        let url = Url::new("https://ca.example/new-order");
        assert!(Request::post(url.clone(), Vec::new()).is_jose());
        let bodiless = Request::bodiless(Method::Get, url);
        assert!(!bodiless.is_jose());
        for (media, jose) in [
            ("Application/JOSE+JSON", true),
            ("application/jose+json; charset=utf-8", true),
            (" application/jose+json ", true),
            ("application/json", false),
            ("application/jose", false),
            ("", false),
        ] {
            let request = Request {
                content_type: Some(media.to_owned()),
                ..bodiless.clone()
            };
            assert_eq!(request.is_jose(), jose, "{media}");
        }
    }
}

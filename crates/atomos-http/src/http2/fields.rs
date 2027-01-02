// SPDX-License-Identifier: Apache-2.0

//! Follows `h2`: `src/frame/headers.rs`, `src/proto/peer.rs`; the crate's own
//! `Request`, `Response` and `Fields` in place of the `http` crate's, names
//! held to lower case and values to RFC 9110's grammar, `:authority` and `Host`
//! agreeing (RUSTSEC-2026-0388), `:scheme` the connection's own, a `101`
//! refused, trailers held to the rules of HTTP/1.1's and the extended CONNECT's
//! `:protocol` left out are atomos's own.
//!
//! What is h2's: a field block's pseudo-header fields read before its regular
//! ones, each once, the connection-specific fields refused, `te` other than
//! `trailers` refused, the decoded size counted 32 bytes a field and every
//! `content-length` agreeing.
//!
//! A message's head as HTTP/2 carries it (RFC 9113 section 8): a field
//! block whose pseudo-header fields -- `:method`, `:scheme`, `:authority`,
//! `:path` of a request, `:status` of a response -- come first, each once,
//! and whose regular fields are named in lower case. A block is read into
//! the crate's one message model -- [`Request`], [`Response`], [`Fields`]
//! -- and a message written from it, so that a message is the same thing
//! whichever version of HTTP carries it.

use std::ops::Range;
use std::sync::Arc;

use super::hpack;
use crate::authority::{Authority, Hostless, Scheme, Target};
use crate::{Field, Fields, Invalid, Request, RequestLine, Response, StatusLine, framing, grammar};

/// What a field block is expected to hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Expected {
    /// A request's head: a server reads it.
    Request,
    /// A response's head, interim or final: a client reads it.
    Response,
    /// A trailer section: no pseudo-header field.
    Trailers,
}

atomos_error::error! {
    /// Why a field block is no message this endpoint takes: a malformed one
    /// (RFC 9113 section 8.1.1, API-1116), or one whose field list passed
    /// [`super::Limits::field_list`]; the connection kept. A server's caller
    /// answers such a request with its problem, a client's stream is reset.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// The field list decodes past [`super::Limits::field_list`], each
        /// field counted as its name, its value and 32 bytes: a request is
        /// answered `431` (RFC 6585 section 5).
        #[error(
            "the field list decodes past the SETTINGS_MAX_HEADER_LIST_SIZE announced (RFC 9113 section 6.5.2)"
        )]
        Large,
        /// A pseudo-header field after a regular one, twice, of a name RFC 9113
        /// does not define, or in a message that does not take it.
        #[error(
            "the pseudo-header field {name} comes twice, after a regular field, or where its message takes none (RFC 9113 section 8.3)"
        )]
        Pseudo {
            /// Its name.
            name: &'static str,
        },
        /// A pseudo-header field a message must carry is missing.
        #[error("the message lacks its pseudo-header field {name} (RFC 9113 section 8.3)")]
        Lacking {
            /// Its name.
            name: &'static str,
        },
        /// A field's name with a capital letter or a byte no token holds.
        #[error(
            "a field's name holds a capital letter or a byte no token holds (RFC 9113 section 8.2.1)"
        )]
        Name,
        /// A field's value with a control character, or white space around it.
        #[error(
            "a field's value holds a control character or white space before or after it (RFC 9113 section 8.2.1)"
        )]
        Value,
        /// A connection-specific field -- `connection`, `keep-alive`,
        /// `proxy-connection`, `transfer-encoding`, `upgrade` -- or a `te`
        /// other than `trailers` (API-1116).
        #[error(
            "the connection-specific field {name}, which no message of HTTP/2 carries (RFC 9113 section 8.2.2)"
        )]
        Connection {
            /// Its name.
            name: &'static str,
        },
        /// A trailer that frames, routes or rules the connection (RFC 9110
        /// section 6.5.1).
        #[error("the trailer {name} frames, routes or rules the connection (RFC 9110 section 6.5.1)")]
        Trailer {
            /// Its name.
            name: &'static str,
        },
        /// A `content-length` that is no number, or two that differ.
        #[error("the content-length is not one number (RFC 9110 section 8.6)")]
        Length,
        /// A method that is no token, or a path that is no request target of a
        /// form its method takes.
        #[error("the :method or :path does not read as a request's (RFC 9113 section 8.3.1)")]
        Target,
        /// A `:scheme` other than the connection's.
        #[error("the :scheme is not the connection's own (RFC 9113 section 8.3.1)")]
        Scheme,
        /// An authority that does not read, two that differ, or none at all.
        #[error(
            "the request's authority does not read, or :authority and Host differ (RFC 9113 section 8.3.1)"
        )]
        Authority(#[source] Hostless),
        /// A `:status` that is no number from 100 to 599 other than 101, which
        /// HTTP/2 does not carry (RFC 9113 section 8.6).
        #[error("the :status is not three digits from 100 to 599, or is 101 (RFC 9113 section 8.3.2)")]
        Status,
    }
}

/// What a field block was read as.
#[derive(Debug)]
pub(crate) enum Message {
    /// A request, with the authority it asks.
    Request {
        head: Request,
        authority: Authority,
        target: Target,
        length: Option<u64>,
    },
    /// A response.
    Response { head: Response, length: Option<u64> },
    /// Trailers.
    Trailers(Fields),
}

impl Message {
    /// The length its `content-length` says, where it is a head that says
    /// one.
    pub(crate) fn length(&self) -> Option<u64> {
        match self {
            Self::Request { length, .. } | Self::Response { length, .. } => *length,
            Self::Trailers(_) => None,
        }
    }

    /// Whether it is a request of `HEAD`, whose response has no content.
    pub(crate) fn asks_head(&self) -> bool {
        matches!(self, Self::Request { head, .. } if head.method() == "HEAD")
    }

    /// The response it is; none for a request or trailers.
    pub(crate) fn response(self) -> Option<Response> {
        match self {
            Self::Response { head, .. } => Some(head),
            Self::Request { .. } | Self::Trailers(_) => None,
        }
    }

    /// The request it is, as a server read it; none for a response or
    /// trailers.
    pub(crate) fn inbound(self) -> Option<super::Inbound> {
        match self {
            Self::Request {
                head,
                authority,
                target,
                length,
            } => Some(super::Inbound {
                head,
                authority,
                target,
                length,
            }),
            Self::Response { .. } | Self::Trailers(_) => None,
        }
    }
}

/// A field block's decoding: the message, or why it is none -- the HPACK
/// state kept whatever it is, since the decoder is the connection's.
#[derive(Debug)]
pub(crate) enum Read {
    /// The block was read.
    Message(Message),
    /// The block is a malformed message: a stream error.
    Malformed(Malformed),
    /// The block's decoded size is past the limit: the stream is refused,
    /// and a block past four times it ends the connection, as h2 ends it
    /// (`MAX_HEADER_LIST_ABUSE_MULTIPLIER`).
    Large { size: usize },
}

/// The pseudo-header fields' names, in the order they are written.
const PSEUDO: [&str; 5] = [":method", ":scheme", ":authority", ":path", ":status"];

/// The fields RFC 9113 section 8.2.2 calls connection-specific.
const CONNECTION: [&str; 5] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

/// The size a field counts for in a field list (RFC 9113 section 6.5.2).
fn size(name: &[u8], value: &[u8]) -> usize {
    name.len().saturating_add(value.len()).saturating_add(32)
}

/// What a field block decodes to, kept by the connection from block to
/// block so that reading one allocates for its message alone: each field's
/// name and value after the others, and where each regular field lies.
#[derive(Debug, Default)]
pub(crate) struct Scratch {
    bytes: Vec<u8>,
    /// Each regular field: where its name begins, where its value begins,
    /// where it ends.
    fields: Vec<(usize, usize, usize)>,
    /// A request's `cookie` fields' values, joined into one field after
    /// the block is read.
    cookies: Vec<Range<usize>>,
}

impl Scratch {
    /// The bytes it holds allocated, whether used or not.
    pub(crate) fn held(&self) -> usize {
        self.bytes.capacity()
            + self.fields.capacity() * size_of::<(usize, usize, usize)>()
            + self.cookies.capacity() * size_of::<Range<usize>>()
    }

    /// Each of its buffers held to `kept` bytes, after a block that needed
    /// more.
    pub(crate) fn release(&mut self, kept: usize) {
        self.bytes.clear();
        self.bytes.shrink_to(kept);
        self.fields.clear();
        self.fields
            .shrink_to(kept / size_of::<(usize, usize, usize)>());
        self.cookies.clear();
        self.cookies.shrink_to(kept / size_of::<Range<usize>>());
    }
}

/// Reads the field block `block` as `expected` on a connection of
/// `scheme`, its decoded size held to `most`, into `scratch`.
///
/// # Errors
///
/// [`hpack::Undecodable`]: the block does not decode, a connection error of
/// `COMPRESSION_ERROR`.
pub(crate) fn read(
    decoder: &mut hpack::Decoder,
    scratch: &mut Scratch,
    block: &[u8],
    expected: Expected,
    scheme: Scheme,
    most: usize,
) -> Result<Read, hpack::Undecodable> {
    scratch.bytes.clear();
    scratch.fields.clear();
    scratch.cookies.clear();
    // Where the first `cookie` field of a request stands among the others.
    let mut cookie_at = None;
    let mut pseudo: [Option<Range<usize>>; 5] = Default::default();
    let mut size_read = 0_usize;
    let mut malformed = None;
    let mut regular = false;
    decoder.decode(block, |name, value| {
        size_read = size_read.saturating_add(size(name, value));
        if size_read > most || malformed.is_some() {
            return;
        }
        if name.first() == Some(&b':') {
            let slot = PSEUDO.iter().position(|known| known.as_bytes() == name);
            let allowed = matches!(
                (expected, slot),
                (Expected::Request, Some(0..=3)) | (Expected::Response, Some(4))
            );
            let name = slot.map_or(":", |slot| PSEUDO[slot]);
            match slot {
                Some(slot) if allowed && !regular && pseudo[slot].is_none() => {
                    let start = scratch.bytes.len();
                    scratch.bytes.extend_from_slice(value);
                    pseudo[slot] = Some(start..scratch.bytes.len());
                }
                _ => malformed = Some(Malformed::Pseudo { name }),
            }
            return;
        }
        regular = true;
        if !grammar::token(name) || name.iter().any(u8::is_ascii_uppercase) {
            malformed = Some(Malformed::Name);
        } else if !grammar::value(value) {
            malformed = Some(Malformed::Value);
        } else if let Some(name) = CONNECTION.iter().find(|known| known.as_bytes() == name) {
            malformed = Some(Malformed::Connection { name });
        } else if name == b"te" && value != b"trailers" {
            malformed = Some(Malformed::Connection { name: "te" });
        } else if name == b"cookie" && expected == Expected::Request {
            // Each crumb may come as a field of its own (RFC 9113 section
            // 8.2.3): kept to be joined.
            cookie_at.get_or_insert(scratch.fields.len());
            let start = scratch.bytes.len();
            scratch.bytes.extend_from_slice(value);
            scratch.cookies.push(start..scratch.bytes.len());
        } else {
            let start = scratch.bytes.len();
            scratch.bytes.extend_from_slice(name);
            let value_start = scratch.bytes.len();
            scratch.bytes.extend_from_slice(value);
            scratch
                .fields
                .push((start, value_start, scratch.bytes.len()));
        }
    })?;
    if size_read > most {
        return Ok(Read::Large { size: size_read });
    }
    if let Some(malformed) = malformed {
        return Ok(Read::Malformed(malformed));
    }
    // A request's cookie crumbs are one `cookie` field, joined by "; ",
    // before the request goes to an application or to HTTP/1.1 (RFC 9113
    // section 8.2.3), where its first crumb stood.
    if let Some(at) = cookie_at {
        let start = scratch.bytes.len();
        scratch.bytes.extend_from_slice(b"cookie");
        let value_start = scratch.bytes.len();
        for (index, crumb) in scratch.cookies.iter().enumerate() {
            if index > 0 {
                scratch.bytes.extend_from_slice(b"; ");
            }
            scratch.bytes.extend_from_within(crumb.clone());
        }
        let end = scratch.bytes.len();
        scratch.fields.insert(at, (start, value_start, end));
    }
    // Every regular field shares one allocation, made at its exact size
    // once the block is read: no map is reserved from a hint of earlier
    // blocks' fields, which h2 pull request 1019 mends in h2's.
    let fields = if scratch.fields.is_empty() {
        Fields::default()
    } else {
        let shared: Arc<[u8]> = Arc::from(&scratch.bytes[..]);
        Fields::of(
            scratch
                .fields
                .iter()
                .map(|&(start, value, end)| Field::shared(&shared, start..value, end))
                .collect(),
        )
    };
    let pseudo = pseudo.map(|range| range.map(|range| &scratch.bytes[range]));
    Ok(match message(pseudo, fields, expected, scheme) {
        Ok(message) => Read::Message(message),
        Err(malformed) => Read::Malformed(malformed),
    })
}

/// The message the pseudo-header fields and the regular `fields` make.
fn message(
    pseudo: [Option<&[u8]>; 5],
    fields: Fields,
    expected: Expected,
    scheme: Scheme,
) -> Result<Message, Malformed> {
    let [method, scheme_said, authority, path, status] = pseudo;
    match expected {
        Expected::Trailers => {
            if let Some(name) = framing::untrailed(&fields) {
                return Err(Malformed::Trailer { name });
            }
            Ok(Message::Trailers(fields))
        }
        Expected::Response => {
            let status = status.ok_or(Malformed::Lacking { name: ":status" })?;
            let status = std::str::from_utf8(status)
                .ok()
                .filter(|digits| {
                    digits.len() == 3 && digits.bytes().all(|byte| byte.is_ascii_digit())
                })
                .and_then(|digits| digits.parse::<u16>().ok())
                .filter(|&status| status != 101)
                .ok_or(Malformed::Status)?;
            let line = StatusLine::new(status).map_err(|_| Malformed::Status)?;
            let length = length(&fields)?;
            Ok(Message::Response {
                head: Response::of(line, fields),
                length,
            })
        }
        Expected::Request => {
            let method = method.ok_or(Malformed::Lacking { name: ":method" })?;
            let method = std::str::from_utf8(method).map_err(|_| Malformed::Target)?;
            let host = match fields.count("host") {
                0 => None,
                1 => fields.get("host"),
                _ => return Err(Malformed::Authority(Hostless::Repeated)),
            };
            let connect = method == "CONNECT";
            let (target, path) = if connect {
                // A tunnel's request carries no :scheme and no :path
                // (RFC 9113 section 8.5).
                if scheme_said.is_some() || path.is_some() {
                    return Err(Malformed::Pseudo {
                        name: if path.is_some() { ":path" } else { ":scheme" },
                    });
                }
                let written = authority.ok_or(Malformed::Lacking { name: ":authority" })?;
                let written = std::str::from_utf8(written).map_err(|_| Malformed::Target)?;
                let target = Target::read(method, written).map_err(Malformed::Authority)?;
                (target, written)
            } else {
                let said = scheme_said.ok_or(Malformed::Lacking { name: ":scheme" })?;
                if said != scheme.word().as_bytes() {
                    return Err(Malformed::Scheme);
                }
                let path = path.ok_or(Malformed::Lacking { name: ":path" })?;
                let path = std::str::from_utf8(path).map_err(|_| Malformed::Target)?;
                let target = Target::read(method, path).map_err(|_| Malformed::Target)?;
                if !matches!(target, Target::Origin | Target::Asterisk) {
                    return Err(Malformed::Target);
                }
                (target, path)
            };
            // The authority: :authority, or Host where a request was
            // translated from HTTP/1.1; both agreeing where both came,
            // compared as canonical -- a host's case and the scheme's own
            // port are no difference (RFC 9113 section 8.3.1, RFC 3986
            // section 6.2.2; RUSTSEC-2026-0388).
            let authority = match (authority, host) {
                (Some(said), Some(host)) => {
                    let canonical = Authority::read(said, scheme).map_err(Malformed::Authority)?;
                    if Authority::read(host, scheme).map_err(Malformed::Authority)? != canonical {
                        return Err(Malformed::Authority(Hostless::Repeated));
                    }
                    said
                }
                (Some(said), None) => said,
                (None, Some(host)) => host,
                (None, None) => return Err(Malformed::Authority(Hostless::Missing)),
            };
            let authority = match &target {
                Target::Authority(authority) => authority.clone(),
                _ => Authority::read(authority, scheme).map_err(Malformed::Authority)?,
            };
            let line = RequestLine::new(method, path).map_err(|_| Malformed::Target)?;
            let length = length(&fields)?;
            if connect && length.is_some() {
                return Err(Malformed::Length);
            }
            Ok(Message::Request {
                head: Request::of(line, fields),
                authority,
                target,
                length,
            })
        }
    }
}

/// The length every `content-length` of `fields` says, the same in each.
fn length(fields: &Fields) -> Result<Option<u64>, Malformed> {
    let mut said = None;
    for value in fields.all("content-length") {
        let value = framing::decimal(value).ok_or(Malformed::Length)?;
        if said.is_some_and(|said| said != value) {
            return Err(Malformed::Length);
        }
        said = Some(value);
    }
    Ok(said)
}

/// How a message's content is sent after its head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Content {
    /// None: the head ends the stream.
    Empty,
    /// This many bytes, said in `content-length` and held to by the
    /// sending side.
    Length(u64),
    /// As many bytes as come before the stream's end, no length said.
    Streamed,
}

/// Writes the field block of `request` asked on a connection of `scheme`
/// after `out`: `:authority` from its `Host`, which is not sent itself
/// (RFC 9113 section 8.3.1), its regular fields' names in lower case.
///
/// # Errors
///
/// [`Invalid::Framing`] for a field of the machine's own in `request`,
/// [`Invalid::Forwarding`] for a request without exactly one `Host`.
pub(crate) fn write_request(
    encoder: &mut hpack::Encoder,
    names: &mut Vec<u8>,
    request: &Request,
    scheme: Scheme,
    content: Content,
    out: &mut Vec<u8>,
) -> Result<(), Invalid> {
    let fields = request.fields();
    framing::unowned(fields)?;
    if fields.count("Host") != 1 {
        return Err(Invalid::Forwarding { name: "Host" });
    }
    let host = fields.get("Host").unwrap_or_default();
    let connect = request.method() == "CONNECT";
    let method: (&[u8], &[u8]) = (b":method", request.method().as_bytes());
    let authority: (&[u8], &[u8]) = (b":authority", host);
    let every = [
        method,
        (b":scheme", scheme.word().as_bytes()),
        authority,
        (b":path", request.target().as_bytes()),
    ];
    let tunnel = [method, authority];
    let pseudo: &[(&[u8], &[u8])] = if connect { &tunnel } else { &every };
    write(encoder, names, pseudo, fields, Some("Host"), content, out);
    Ok(())
}

/// Writes the field block of `response` after `out`, its regular fields'
/// names in lower case.
///
/// # Errors
///
/// [`Invalid::Framing`] for a field of the machine's own in `response`.
/// Its status is the caller's to hold to: a `101`, which HTTP/2 does not
/// carry, is refused before.
pub(crate) fn write_response(
    encoder: &mut hpack::Encoder,
    names: &mut Vec<u8>,
    response: &Response,
    content: Content,
    out: &mut Vec<u8>,
) -> Result<(), Invalid> {
    framing::unowned(response.fields())?;
    let status = crate::response::digits(response.status());
    write(
        encoder,
        names,
        &[(b":status", &status)],
        response.fields(),
        None,
        content,
        out,
    );
    Ok(())
}

/// Writes the trailer section `trailers` as a field block after `out`.
///
/// # Errors
///
/// [`Invalid::Framing`] for a trailer that frames, routes or rules the
/// connection (RFC 9110 section 6.5.1).
pub(crate) fn write_trailers(
    encoder: &mut hpack::Encoder,
    names: &mut Vec<u8>,
    trailers: &Fields,
    out: &mut Vec<u8>,
) -> Result<(), Invalid> {
    if let Some(name) = framing::untrailed(trailers) {
        return Err(Invalid::Framing { name });
    }
    write(encoder, names, &[], trailers, None, Content::Empty, out);
    Ok(())
}

/// Writes `pseudo`, then `fields` but `left` with their names in lower
/// case, then the `content-length` `content` says, as one field block.
fn write(
    encoder: &mut hpack::Encoder,
    names: &mut Vec<u8>,
    pseudo: &[(&[u8], &[u8])],
    fields: &Fields,
    left: Option<&str>,
    content: Content,
    out: &mut Vec<u8>,
) {
    names.clear();
    for field in fields {
        names.extend(field.name().bytes().map(|byte| byte.to_ascii_lowercase()));
    }
    let mut digits = [0_u8; 20];
    let length = match content {
        Content::Length(length) => Some(framing::digits(length, &mut digits)),
        Content::Empty | Content::Streamed => None,
    };
    let names: &[u8] = names;
    let regular = fields
        .iter()
        .scan(0, |start, field| {
            let range = *start..*start + field.name().len();
            *start = range.end;
            Some((field, range))
        })
        .filter(|(field, _)| left.is_none_or(|left| !field.named(left)))
        .map(|(field, range)| (&names[range], field.value()));
    let length = length.map(|digits| (&b"content-length"[..], digits));
    encoder.encode(pseudo.iter().copied().chain(regular).chain(length), out);
}

#[cfg(test)]
mod tests {
    use super::Message;
    use crate::Fields;

    #[test]
    fn trailers_are_neither_a_response_nor_a_request() {
        // A connection yields a head of its side's kind alone; the other
        // kinds convert to none. Technique: partition, trailers against
        // both conversions. Oracle: specification (RFC 9113 section 8.1,
        // a message's field blocks).
        assert!(Message::Trailers(Fields::default()).response().is_none());
        assert_eq!(Message::Trailers(Fields::default()).length(), None);
        assert!(Message::Trailers(Fields::default()).inbound().is_none());
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A flow's protocol found by its first bytes, on any port: a rule of
//! protocol `http` matches HTTP on port 8443 as on 80, and
//! `app-layer-protocol` names what the bytes are, not what the port
//! suggests (roadmap M5.258).
//!
//! Each direction's first bytes are probed on their own: a request's
//! method and a space, or `HTTP/` and a version, for HTTP; a handshake
//! record of TLS carrying a hello of the direction's party; a message of
//! DNS whose header and first question read, after its length on TCP.
//! A probe that the bytes so far neither prove nor refuse asks for more.
//! Only the protocols this crate reads are found; the others are
//! 09-idsparsers' (roadmap M5.265) and are unknown until it lands.

use atomos_dns::message;

use crate::Direction;

/// What a probe takes a flow to be carried over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// A stream (TCP).
    Stream,
    /// Datagrams (UDP), each probed whole.
    Datagram,
}

/// An application protocol this crate reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// HTTP/1 (RFC 9112).
    Http,
    /// TLS (RFC 8446, RFC 5246).
    Tls,
    /// DNS (RFC 1035).
    Dns,
}

impl Protocol {
    /// Its name, as a rule's header and `app-layer-protocol` write it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Tls => "tls",
            Self::Dns => "dns",
        }
    }
}

/// What a probe of a direction's first bytes found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probed {
    /// The protocol the bytes are.
    Found(Protocol),
    /// More bytes could make the bytes so far a protocol this crate reads.
    More,
    /// No protocol this crate reads begins so.
    Unknown,
}

/// The methods a request is probed by: RFC 9110's, PATCH (RFC 5789) and
/// those of distributed authoring (RFC 4918), which servers of the web
/// take.
const METHODS: [&[u8]; 16] = [
    b"GET",
    b"HEAD",
    b"POST",
    b"PUT",
    b"DELETE",
    b"CONNECT",
    b"OPTIONS",
    b"TRACE",
    b"PATCH",
    b"PROPFIND",
    b"PROPPATCH",
    b"MKCOL",
    b"COPY",
    b"MOVE",
    b"LOCK",
    b"UNLOCK",
];

/// What the first bytes `bytes` of `direction` over `transport` are.
#[must_use]
pub fn probe(transport: Transport, direction: Direction, bytes: &[u8]) -> Probed {
    probed(transport, direction, bytes).0
}

/// A protocol's probe of a direction's first bytes.
type Probe = fn(Direction, &[u8]) -> Probed;

/// What `bytes` of `direction` probe as, and whether they are a client's
/// request line begun and not yet ended -- what the probe holds on to past
/// its bound, up to the line's, before the server's first bytes decide --
/// from the one reading of them.
pub(crate) fn probed(transport: Transport, direction: Direction, bytes: &[u8]) -> (Probed, bool) {
    let (first, rest): (Probed, &[Probe]) = match transport {
        Transport::Stream => (http(direction, bytes), &[tls, dns_stream]),
        Transport::Datagram => (dns_datagram(direction, bytes), &[]),
    };
    if let Probed::Found(_) = first {
        return (first, false);
    }
    let pending = transport == Transport::Stream
        && direction == Direction::ToServer
        && first == Probed::More
        && bytes.iter().any(|&byte| byte != b'\r' && byte != b'\n');
    let mut more = first == Probed::More;
    for probe in rest {
        match probe(direction, bytes) {
            Probed::Found(protocol) => return (Probed::Found(protocol), false),
            Probed::More => more = true,
            Probed::Unknown => {}
        }
    }
    (if more { Probed::More } else { Probed::Unknown }, pending)
}

/// HTTP/1: after any empty lines, which a server passes over (RFC 9112
/// section 2.2), a request's method of [`METHODS`] and a space, or any
/// other method's whole request line, whose version is `HTTP/`, a digit,
/// a dot and a digit; a response's `HTTP/`, a digit, a dot and a digit.
fn http(direction: Direction, bytes: &[u8]) -> Probed {
    match direction {
        Direction::ToServer => {
            let blank = bytes
                .iter()
                .take_while(|&&byte| byte == b'\r' || byte == b'\n')
                .count();
            let begun = &bytes[blank..];
            let mut more = begun.is_empty();
            for method in METHODS {
                match method_begins(begun, method) {
                    Probed::Found(protocol) => return Probed::Found(protocol),
                    Probed::More => more = true,
                    Probed::Unknown => {}
                }
            }
            match request_line(begun) {
                Probed::Unknown if more => Probed::More,
                probed => probed,
            }
        }
        Direction::ToClient => shaped(bytes, b"HTTP/#.#", Protocol::Http),
    }
}

/// Whether `bytes` begin with `method` and a space (`Found`), are a
/// beginning of them (`More`), or neither: compared in place, nothing
/// made for it.
fn method_begins(bytes: &[u8], method: &[u8]) -> Probed {
    let request = method.iter().chain(b" ");
    if !bytes.iter().zip(request).all(|(byte, want)| byte == want) {
        Probed::Unknown
    } else if bytes.len() > method.len() {
        Probed::Found(Protocol::Http)
    } else {
        Probed::More
    }
}

/// A request line of any method: a token, a space, and a line that ends
/// in a space and HTTP's version once it ended.
fn request_line(bytes: &[u8]) -> Probed {
    let method = bytes
        .iter()
        .take_while(|&&byte| atomos_http::observer::token_byte(byte))
        .count();
    match bytes.get(method) {
        _ if method == 0 => return Probed::Unknown,
        None => return Probed::More,
        Some(b' ') => {}
        Some(_) => return Probed::Unknown,
    }
    let Some(end) = bytes.iter().position(|&byte| byte == b'\n') else {
        return Probed::More;
    };
    let line = &bytes[..end];
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    match line.len().checked_sub(9).map(|at| &line[at..]) {
        Some([b' ', version @ ..]) => match shaped(version, b"HTTP/#.#", Protocol::Http) {
            Probed::Found(protocol) => Probed::Found(protocol),
            Probed::More | Probed::Unknown => Probed::Unknown,
        },
        _ => Probed::Unknown,
    }
}

/// Whether `bytes` begin as `shape`, each `#` of which is any decimal
/// digit (`Found`), are a beginning of it (`More`), or neither.
fn shaped(bytes: &[u8], shape: &[u8], protocol: Protocol) -> Probed {
    for (at, want) in shape.iter().enumerate() {
        let Some(&byte) = bytes.get(at) else {
            return Probed::More;
        };
        let holds = if *want == b'#' {
            byte.is_ascii_digit()
        } else {
            byte == *want
        };
        if !holds {
            return Probed::Unknown;
        }
    }
    Probed::Found(protocol)
}

/// TLS: a handshake record of version 3.x whose first message is the
/// direction's hello -- the client's to the server, the server's to the
/// client.
fn tls(direction: Direction, bytes: &[u8]) -> Probed {
    let hello = match direction {
        Direction::ToServer => 1,
        Direction::ToClient => 2,
    };
    let wanted = [Some(22), Some(3), None, None, None, Some(hello)];
    for (at, want) in wanted.iter().enumerate() {
        let Some(&byte) = bytes.get(at) else {
            return Probed::More;
        };
        let holds = match (at, want) {
            (2, _) => byte <= 4,
            (_, Some(want)) => byte == *want,
            (_, None) => true,
        };
        if !holds {
            return Probed::Unknown;
        }
    }
    Probed::Found(Protocol::Tls)
}

/// DNS: a header whose response bit is the direction's and whose
/// operation DNS defines, and a first question that reads.
fn dns_datagram(direction: Direction, bytes: &[u8]) -> Probed {
    let Ok(prefix) = message::read_prefix(bytes) else {
        return Probed::Unknown;
    };
    let response = prefix.message.flags.has(message::Flag::Response);
    let opcode = prefix.message.flags.opcode();
    if response != (direction == Direction::ToClient)
        || !matches!(opcode, 0 | 1 | 2 | 4 | 5)
        || prefix.counts[0] != 1
        || prefix.message.questions.len() != 1
    {
        return Probed::Unknown;
    }
    Probed::Found(Protocol::Dns)
}

/// DNS over TCP: a length that a header fits in; flags, once they came,
/// whose response bit is the direction's and whose operation DNS defines;
/// a count of questions, once it came, of one; and [`dns_datagram`]'s probe of the
/// message, once it is whole.
fn dns_stream(direction: Direction, bytes: &[u8]) -> Probed {
    let [high, low, rest @ ..] = bytes else {
        return Probed::More;
    };
    let length = usize::from(u16::from_be_bytes([*high, *low]));
    if length < message::HEADER {
        return Probed::Unknown;
    }
    if let Some(&[first, second]) = rest.get(2..4) {
        let flags = message::Flags::from_bits(u16::from_be_bytes([first, second]));
        if flags.has(message::Flag::Response) != (direction == Direction::ToClient)
            || !matches!(flags.opcode(), 0 | 1 | 2 | 4 | 5)
        {
            return Probed::Unknown;
        }
    }
    if rest.get(4..6).is_some_and(|questions| questions != [0, 1]) {
        return Probed::Unknown;
    }
    if rest.len() < length {
        return Probed::More;
    }
    dns_datagram(direction, &rest[..length])
}

#[cfg(test)]
mod tests;

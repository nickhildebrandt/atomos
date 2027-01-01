// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! An intermediary's rules (RFC 9110 section 7.6, RFC 9112 section 9;
//! the advisories of Pingora 2025-2026 and Kettle's "HTTP/1.1 must die"),
//! as types: a request is forwarded only as one a server read
//! ([`Forwarded::request`] takes a [`crate::server::Inbound`], which only the
//! server's machine makes), so that a proxy forwards nothing it did not
//! read as strictly as it reads; and what it forwards is rebuilt rather
//! than copied:
//!
//! - every field of the connection -- `Connection` and each field it
//!   names, `Keep-Alive`, `Proxy-Connection`, `TE`, `Transfer-Encoding`,
//!   `Upgrade`, `Proxy-Authorization` and `Proxy-Authenticate` -- is
//!   dropped (Pingora's RUSTSEC-2026-0390), and the framing is the
//!   forwarding machine's own, never the peer's bytes;
//! - the target is the origin form and `Host` the one canonical authority
//!   the server read, so that the next hop cannot be told another host
//!   than the proxy judged (RUSTSEC-2026-0388, -0035);
//! - a `GET`, `HEAD` or `OPTIONS` with content is not forwarded (Kettle's
//!   first remedy: a body where none is meant is how a desync is made);
//! - `CONNECT` is no request to forward but a tunnel the proxy opens
//!   itself, after its own `2xx` ([`crate::server::Answer::respond`]);
//! - an offer to switch is forwarded as the machine's own `Upgrade`, and
//!   nothing after the request's head reaches the next hop before its
//!   `101` comes back: the server's machine reads nothing past a head
//!   without content, and a tunnel is only made of a `101`
//!   (RUSTSEC-2026-0033);
//! - a client machine that failed is consumed by its failure, so no
//!   connection to the next hop is used again after an error;
//! - every request forwarded and every answer passed back says the proxy
//!   in `Via` (RFC 9110 section 7.6.3, a proxy's MUST), written by the
//!   machine as `1.1 <pseudonym>`: the pseudonym a [`Pseudonym`] the
//!   caller must give, a neutral word of its choosing, so that the
//!   machine's own name never goes out and no proxy built here leaves
//!   itself out; a `Via` that came is kept before it, so that a loop can
//!   be told;
//! - a field a proxy adds -- `Forwarded` (RFC 7239) among them -- is
//!   added by [`Forwarded::with`], which refuses the fields the machine
//!   writes itself and `Host`;
//! - an answer passed back is framed as the next hop framed it
//!   ([`Passed::framing`]): a `HEAD`'s and a `304`'s length passed on
//!   without content, one read to its close passed on in chunks.

use crate::authority::Target;
use crate::client::{Idle, Requesting};
use crate::framing::{self, Framing, Method, Unframed};
use crate::server::Inbound;
use crate::{Field, Fields, Invalid, Request, RequestLine, Response, grammar};

/// The fields the forwarding machine writes from what the server read and
/// the proxy's pseudonym, which no caller gives.
const ROUTING: [&str; 2] = ["Host", "Via"];

/// The name a proxy gives itself in `Via` (RFC 9110 section 7.6.3): a
/// token, a neutral word the caller chooses -- never the machine's own
/// name, which the field would otherwise tell every next hop and every
/// client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pseudonym(String);

impl Pseudonym {
    /// `word` as a proxy's pseudonym.
    ///
    /// # Errors
    ///
    /// [`Invalid::Pseudonym`] for a word that is no token.
    pub fn new(word: &str) -> Result<Self, Invalid> {
        if grammar::token(word.as_bytes()) {
            Ok(Self(word.to_owned()))
        } else {
            Err(Invalid::Pseudonym)
        }
    }

    /// The word.
    #[must_use]
    pub fn word(&self) -> &str {
        &self.0
    }

    /// `Via: 1.1 <pseudonym>`: the proxy that received a message of
    /// HTTP/1.1, the one version it reads.
    fn via(&self) -> Field {
        Field::trusted(b"Via", format!("1.1 {}", self.0).as_bytes())
    }
}

atomos_error::error! {
    /// Why a request read is not forwarded.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unforwardable {
        /// A `GET`, `HEAD` or `OPTIONS` with content.
        #[error("a GET, HEAD or OPTIONS request with content is not forwarded")]
        Content,
        /// `CONNECT`: a tunnel the proxy opens itself, never a request it
        /// forwards.
        #[error("a CONNECT request is a tunnel the proxy opens, not a request it forwards")]
        Tunnel,
    }
}

impl Unforwardable {
    /// The status a proxy answers it with: `400` for content where none is
    /// meant, `405` for a `CONNECT` a proxy that forwards does not take.
    #[must_use]
    pub fn status(self) -> u16 {
        match self {
            Self::Content => 400,
            Self::Tunnel => 405,
        }
    }
}

/// A request as a proxy forwards it: built from one its server read, the
/// fields of the connection dropped, its target in the origin form, its
/// `Host` the canonical authority, the proxy said in `Via`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forwarded {
    head: Request,
    framing: Framing,
    expects: bool,
    upgrade: Option<String>,
}

impl Forwarded {
    /// `inbound`, made a request to forward by the proxy `via` names.
    ///
    /// # Errors
    ///
    /// [`Unforwardable`]: a `GET`, `HEAD` or `OPTIONS` with content, or a
    /// `CONNECT`.
    pub fn request(inbound: &Inbound, via: &Pseudonym) -> Result<Self, Unforwardable> {
        let head = inbound.head();
        let method = head.method();
        let target = match inbound.target() {
            Target::Authority(_) => return Err(Unforwardable::Tunnel),
            Target::Origin | Target::Asterisk => head.target(),
            Target::Absolute { path, .. } => &head.target()[*path..],
        };
        if matches!(method, "GET" | "HEAD" | "OPTIONS") && !inbound.framing().is_empty() {
            return Err(Unforwardable::Content);
        }
        // A path the absolute form left empty -- `*` for `OPTIONS`, which
        // asks the server as a whole (RFC 9112 section 3.2.4) -- or that a
        // query begins.
        let target = if target.starts_with('/') || target == "*" {
            target.to_owned()
        } else if target.is_empty() && method == "OPTIONS" {
            "*".to_owned()
        } else {
            format!("/{target}")
        };
        let mut fields = Fields::default();
        fields.push(Field::trusted(
            b"Host",
            inbound.authority().to_string().as_bytes(),
        ));
        for field in end_to_end(head.fields(), &["Host"]) {
            fields.push(field.clone());
        }
        fields.push(via.via());
        Ok(Self {
            // The method and the target were read, so are of the grammar.
            head: Request::of(RequestLine::trusted(head.line(), target), fields),
            framing: inbound.framing(),
            expects: inbound.expects(),
            upgrade: inbound.offer().map(str::to_owned),
        })
    }

    /// It, with the field `name: value` added after its others: one the
    /// proxy adds, such as `Forwarded` (RFC 7239).
    ///
    /// # Errors
    ///
    /// [`Invalid::Framing`] for a field the forwarding machine writes from
    /// the framing and the connection, [`Invalid::Forwarding`] for `Host`
    /// and `Via`, which it writes from what the server read and the
    /// pseudonym; [`Invalid::FieldName`] and [`Invalid::FieldValue`] for
    /// a field that would not read.
    pub fn with(mut self, name: &str, value: impl AsRef<[u8]>) -> Result<Self, Invalid> {
        if let Some(own) = framing::OWN
            .iter()
            .find(|own| own.eq_ignore_ascii_case(name))
        {
            return Err(Invalid::Framing { name: own });
        }
        if let Some(routing) = ROUTING
            .iter()
            .find(|routing| routing.eq_ignore_ascii_case(name))
        {
            return Err(Invalid::Forwarding { name: routing });
        }
        self.head = self.head.with(name, value)?;
        Ok(self)
    }

    /// Its head, without the fields the forwarding machine writes.
    #[must_use]
    pub fn head(&self) -> &Request {
        &self.head
    }

    /// How its content is framed: as the request read was.
    #[must_use]
    pub fn framing(&self) -> Framing {
        self.framing
    }

    /// The protocol it offers to switch to, where it offers one.
    #[must_use]
    pub fn upgrade(&self) -> Option<&str> {
        self.upgrade.as_deref()
    }

    /// It, to be sent on `idle`, a connection to the next hop: framed as
    /// it was read, expecting `100-continue` where it did, offering to
    /// switch where it did.
    ///
    /// # Errors
    ///
    /// [`Invalid`]: as [`Idle::request`] refuses; never for a request
    /// built here, whose head holds none of the machine's fields.
    pub fn send(self, idle: Idle) -> Result<Requesting, Invalid> {
        let mut requesting = idle.request(self.head, self.framing)?;
        if self.expects {
            requesting = requesting.expecting();
        }
        match self.upgrade {
            Some(protocol) => requesting.upgrading(&protocol),
            None => Ok(requesting),
        }
    }
}

/// An answer as a proxy passes it back: its head without the fields of
/// the connection and with the proxy said in `Via`, and how its content
/// is framed on the way back, which the proxy's server machine writes
/// ([`crate::server::Answer::respond`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passed {
    head: Response,
    framing: Framing,
}

impl Passed {
    /// Its head, without the fields the server machine writes.
    #[must_use]
    pub fn head(&self) -> &Response {
        &self.head
    }

    /// How its content is framed: as the next hop framed it -- a `HEAD`'s
    /// and a `304`'s length too, which tells that of a content they do not
    /// carry -- in chunks where it was read to its close, none on a `1xx`
    /// and a `204`.
    #[must_use]
    pub fn framing(&self) -> Framing {
        self.framing
    }
}

/// `response`, an answer the next hop gave to `asked`, as the proxy `via`
/// names passes it back: the fields of the connection dropped, so that
/// the proxy's own server machine frames it and rules its connection,
/// and the framing it is written with.
///
/// # Errors
///
/// [`Unframed`]: the answer's framing fields do not read -- never for an
/// answer the client machine read, which reads them alike.
pub fn response(response: Response, asked: &Inbound, via: &Pseudonym) -> Result<Passed, Unframed> {
    let framing = framing::passed(
        response.fields(),
        response.status(),
        Method::of(asked.head().method()),
    )?;
    let (line, fields) = response.into_parts();
    let mut kept: Vec<Field> = end_to_end(&fields, &[]).cloned().collect();
    kept.push(via.via());
    Ok(Passed {
        head: Response::of(line, Fields::of(kept)),
        framing,
    })
}

/// The fields of the connection that are not the machines' own: each
/// authenticates the client to the one proxy next to it (RFC 9110 sections
/// 11.7.1 and 11.7.2), whichever way it travels, and is dropped both ways.
const PROXY: [&str; 2] = ["Proxy-Authenticate", "Proxy-Authorization"];

/// The fields of `fields` that are not the connection's -- neither one of
/// the machine's own, nor one of [`PROXY`], nor one `Connection` names --
/// nor one of `also`, which the forwarding machine writes itself.
fn end_to_end<'fields>(
    fields: &'fields Fields,
    also: &'fields [&'fields str],
) -> impl Iterator<Item = &'fields Field> {
    fields.iter().filter(move |field| {
        !framing::OWN.iter().any(|name| field.named(name))
            && !PROXY.iter().any(|name| field.named(name))
            && !also.iter().any(|name| field.named(name))
            && !fields.lists("Connection", field.name())
    })
}

#[cfg(test)]
mod tests {
    use super::{Forwarded, Pseudonym, Unforwardable, response};
    use crate::client::{Idle, Sent};
    use crate::server::{Heard, Inbound, Receiving};
    use crate::{
        Fields, Framing, Head, Invalid, Limits, MessageLimits, Response, Scheme, StatusLine,
        Unframed,
    };

    const LIMITS: MessageLimits = MessageLimits {
        head: Limits::STANDARD,
        length: 1 << 20,
        extension: 64,
        trailers: 256,
        interim: 4,
    };

    fn inbound(head: &str) -> Inbound {
        match Receiving::new(LIMITS, Scheme::Https).read(head.as_bytes()) {
            Ok(Heard::Arrived(arrival)) => arrival.request,
            other => panic!("{head:?} read as {other:?}"),
        }
    }

    /// The pseudonym the tests' proxy goes by.
    fn via() -> Pseudonym {
        Pseudonym::new("gateway").expect("a token")
    }

    /// The request `head` reads as, forwarded by the tests' proxy.
    fn forwarded(head: &str) -> Result<Forwarded, Unforwardable> {
        Forwarded::request(&inbound(head), &via())
    }

    fn written(forwarded: Forwarded) -> String {
        let mut out = Vec::new();
        #[expect(
            clippy::disallowed_methods,
            reason = "the crate's own test of a forwarded request sent through its client machine"
        )]
        let sent = forwarded
            .send(Idle::new(LIMITS))
            .expect("a request")
            .send(&mut out);
        assert!(matches!(
            sent,
            Sent::Receiving(_) | Sent::Uploading(_) | Sent::Awaiting(_)
        ));
        String::from_utf8(out).expect("text")
    }

    /// Verifies: REQ-HTTP-25, REQ-HTTP-26. Technique: partition. Oracle: specification.
    #[test]
    fn a_request_is_forwarded_without_its_connection_s_fields_to_the_one_authority() {
        let post = forwarded(
            "POST http://Example.TEST:80/a?b HTTP/1.1\r\nHost: other.test\r\nConnection: keep-alive, X-Secret\r\nKeep-Alive: timeout=5\r\nX-Secret: s\r\nTE: trailers\r\nProxy-Authorization: Basic x\r\nAccept: */*\r\nContent-Length: 2\r\n\r\n",
        )
        .expect("forwarded");
        assert_eq!(post.framing(), crate::Framing::Length(2));
        assert_eq!(post.upgrade(), None);
        assert_eq!(post.head().target(), "/a?b");
        assert_eq!(
            written(post),
            "POST /a?b HTTP/1.1\r\nHost: example.test\r\nAccept: */*\r\nVia: 1.1 gateway\r\nContent-Length: 2\r\n\r\n"
        );
        let asterisk = forwarded("OPTIONS * HTTP/1.1\r\nHost: a.test\r\n\r\n").expect("forwarded");
        assert_eq!(
            written(asterisk),
            "OPTIONS * HTTP/1.1\r\nHost: a.test\r\nVia: 1.1 gateway\r\n\r\n"
        );
        let query =
            forwarded("GET https://a.test?q HTTP/1.1\r\nHost: a.test\r\n\r\n").expect("forwarded");
        assert_eq!(query.head().target(), "/?q");
        let bare =
            forwarded("GET https://a.test HTTP/1.1\r\nHost: a.test\r\n\r\n").expect("forwarded");
        assert_eq!(bare.head().target(), "/");
        // OPTIONS of an absolute form without a path asks the server as a
        // whole (RFC 9112 section 3.2.4).
        let whole =
            forwarded("OPTIONS http://a.test HTTP/1.1\r\nHost: a.test\r\n\r\n").expect("forwarded");
        assert_eq!(whole.head().target(), "*");
        let rooted = forwarded("OPTIONS http://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n")
            .expect("forwarded");
        assert_eq!(rooted.head().target(), "/");
    }

    /// Verifies: REQ-HTTP-25, REQ-HTTP-26. Technique: partition. Oracle: specification.
    #[test]
    fn the_proxy_is_said_in_via_after_those_the_request_came_through() {
        // RFC 9110 section 7.6.3: each proxy appends itself, by the
        // pseudonym it is given, so that a loop can be told; its own name
        // never goes out.
        let through = forwarded(
            "GET / HTTP/1.1\r\nHost: a.test\r\nVia: 1.1 edge, 1.1 inner\r\nAccept: */*\r\n\r\n",
        )
        .expect("forwarded");
        assert_eq!(
            written(through),
            "GET / HTTP/1.1\r\nHost: a.test\r\nVia: 1.1 edge, 1.1 inner\r\nAccept: */*\r\nVia: 1.1 gateway\r\n\r\n"
        );
        assert_eq!(via().word(), "gateway");
        for word in ["", "two words", "proxy.example:8080/x", "caf\u{e9}"] {
            assert_eq!(Pseudonym::new(word), Err(Invalid::Pseudonym), "{word:?}");
        }
        assert_eq!(
            Pseudonym::new("p.example").map(|via| via.word().to_owned()),
            Ok("p.example".to_owned())
        );
    }

    /// Verifies: REQ-HTTP-10, REQ-HTTP-25, REQ-HTTP-26. Technique: partition.
    /// Oracle: specification.
    #[test]
    fn a_field_the_proxy_adds_is_added_but_never_one_the_machine_writes() {
        let added = forwarded("GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
            .expect("forwarded")
            .with("Forwarded", "for=192.0.2.60;proto=https")
            .expect("an end-to-end field");
        assert_eq!(
            written(added),
            "GET / HTTP/1.1\r\nHost: a.test\r\nVia: 1.1 gateway\r\nForwarded: for=192.0.2.60;proto=https\r\n\r\n"
        );
        let request = || forwarded("GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").expect("forwarded");
        for (name, why) in [
            (
                "content-length",
                Invalid::Framing {
                    name: "Content-Length",
                },
            ),
            (
                "Transfer-Encoding",
                Invalid::Framing {
                    name: "Transfer-Encoding",
                },
            ),
            ("Connection", Invalid::Framing { name: "Connection" }),
            ("upgrade", Invalid::Framing { name: "Upgrade" }),
            ("Expect", Invalid::Framing { name: "Expect" }),
            ("host", Invalid::Forwarding { name: "Host" }),
            ("VIA", Invalid::Forwarding { name: "Via" }),
            ("Bad Name", Invalid::FieldName),
        ] {
            assert_eq!(request().with(name, "x").err(), Some(why), "{name}");
        }
        assert_eq!(
            request().with("X-Note", " x").err(),
            Some(Invalid::FieldValue)
        );
        assert!(
            Invalid::Forwarding { name: "Via" }
                .to_string()
                .starts_with("the field Via says ")
        );
    }

    /// Verifies: REQ-HTTP-25. Technique: partition. Oracle: specification.
    #[test]
    fn content_where_none_is_meant_and_a_tunnel_are_not_forwarded() {
        for method in ["GET", "HEAD", "OPTIONS"] {
            let head = format!("{method} / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 1\r\n\r\n");
            assert_eq!(forwarded(&head), Err(Unforwardable::Content));
            let none = format!("{method} / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 0\r\n\r\n");
            assert!(forwarded(&none).is_ok(), "{method}");
        }
        assert_eq!(
            forwarded("CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n"),
            Err(Unforwardable::Tunnel)
        );
        assert_eq!(Unforwardable::Content.status(), 400);
        assert_eq!(Unforwardable::Tunnel.status(), 405);
        for why in [Unforwardable::Content, Unforwardable::Tunnel] {
            assert!(why.to_string().starts_with("a "));
        }
    }

    /// Verifies: REQ-HTTP-19, REQ-HTTP-25, REQ-HTTP-26. Technique: partition.
    /// Oracle: specification.
    #[test]
    fn an_offer_to_switch_and_an_expectation_are_the_machine_s_to_write() {
        let chat = forwarded(
            "GET /chat HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: k\r\n\r\n",
        )
        .expect("forwarded");
        assert_eq!(chat.upgrade(), Some("websocket"));
        assert_eq!(
            written(chat),
            "GET /chat HTTP/1.1\r\nHost: a.test\r\nSec-WebSocket-Key: k\r\nVia: 1.1 gateway\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n"
        );
        // Upgrade without Connection naming it is no offer (RFC 9110
        // section 7.8), and is dropped as a field of the connection.
        let unnamed =
            forwarded("GET / HTTP/1.1\r\nHost: a.test\r\nUpgrade: h2c\r\n\r\n").expect("forwarded");
        assert_eq!(unnamed.upgrade(), None);
        assert_eq!(
            written(unnamed),
            "GET / HTTP/1.1\r\nHost: a.test\r\nVia: 1.1 gateway\r\n\r\n"
        );
        let expecting = forwarded(
            "PUT / HTTP/1.1\r\nHost: a.test\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n",
        )
        .expect("forwarded");
        assert_eq!(
            written(expecting),
            "PUT / HTTP/1.1\r\nHost: a.test\r\nVia: 1.1 gateway\r\nContent-Length: 3\r\nExpect: 100-continue\r\n\r\n"
        );
    }

    /// Verifies: REQ-HTTP-19, REQ-HTTP-25, REQ-HTTP-26. Technique: partition.
    /// Oracle: specification.
    #[test]
    fn an_offer_is_forwarded_only_as_a_list_of_protocols_and_is_always_sent() {
        // Partition of `Upgrade` beside `Connection: upgrade`: empty, only
        // empty elements, an element that is no protocol -- no offer, which
        // a server may pass over (RFC 9110 section 7.8), so the request is
        // forwarded and sent without one -- and protocols in two fields,
        // with versions and empty elements between, forwarded as one list.
        for upgrade in [
            "",
            " , ,",
            "web socket",
            "websocket/",
            "/13",
            "h2c, b\u{e4}d",
        ] {
            let head = format!(
                "GET / HTTP/1.1\r\nHost: a.test\r\nUpgrade: {upgrade}\r\nConnection: upgrade\r\n\r\n"
            );
            assert!(!inbound(&head).upgrade(), "{upgrade:?}");
            let plain = forwarded(&head).expect("forwarded");
            assert_eq!(plain.upgrade(), None, "{upgrade:?}");
            assert_eq!(
                written(plain),
                "GET / HTTP/1.1\r\nHost: a.test\r\nVia: 1.1 gateway\r\n\r\n",
                "{upgrade:?}"
            );
        }
        let listed = forwarded(
            "GET / HTTP/1.1\r\nHost: a.test\r\nUpgrade: , websocket/13\r\nUpgrade: h2c ,\r\nConnection: Upgrade\r\n\r\n",
        )
        .expect("forwarded");
        assert_eq!(listed.upgrade(), Some("websocket/13, h2c"));
        assert!(written(listed).ends_with(
            "Via: 1.1 gateway\r\nUpgrade: websocket/13, h2c\r\nConnection: upgrade\r\n\r\n"
        ));
    }

    /// Verifies: REQ-HTTP-25, REQ-HTTP-26, REQ-HTTP-27. Technique: partition.
    /// Oracle: specification.
    #[test]
    fn the_proxy_s_credentials_and_challenges_are_dropped_whichever_way_they_travel() {
        // Each of RFC 9110 sections 11.7.1 and 11.7.2's fields is for the
        // one proxy next to its sender: neither is forwarded, nor passed
        // back, in the direction it belongs to or the other.
        for field in [
            "Proxy-Authorization: Basic c2VjcmV0",
            "Proxy-Authenticate: Basic",
        ] {
            let request = forwarded(&format!(
                "GET / HTTP/1.1\r\nHost: a.test\r\n{field}\r\nAccept: */*\r\n\r\n"
            ))
            .expect("forwarded");
            assert_eq!(
                written(request),
                "GET / HTTP/1.1\r\nHost: a.test\r\nAccept: */*\r\nVia: 1.1 gateway\r\n\r\n",
                "{field}"
            );
            let passed = response(
                answer(
                    format!("HTTP/1.1 200 OK\r\n{field}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                ),
                &inbound("GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"),
                &via(),
            )
            .expect("passed");
            assert_eq!(
                passed.head().fields(),
                &Fields::default()
                    .with("Via", "1.1 gateway")
                    .expect("a field"),
                "{field}"
            );
        }
    }

    /// The head `input` reads as.
    fn answer(input: &[u8]) -> Response {
        Response::read(input, &Limits::STANDARD)
            .expect("it reads")
            .expect("it is whole")
            .head
    }

    /// Verifies: REQ-HTTP-27. Technique: partition. Oracle: specification.
    #[test]
    fn an_answer_is_passed_back_without_its_connection_s_fields() {
        let passed = response(
            answer(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nConnection: close, X-Hop\r\nX-Hop: 1\r\nProxy-Authenticate: Basic\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n",
            ),
            &inbound("GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"),
            &via(),
        )
        .expect("passed");
        assert_eq!(
            passed.head().line(),
            &StatusLine::new(407).expect("a status")
        );
        assert_eq!(
            passed.head().fields(),
            &Fields::default()
                .with("Content-Type", "text/plain")
                .and_then(|fields| fields.with("Via", "1.1 gateway"))
                .expect("fields")
        );
        assert_eq!(passed.framing(), Framing::Chunked);
    }

    /// Verifies: REQ-HTTP-27. Technique: partition. Oracle: specification.
    #[test]
    fn an_answer_is_passed_back_framed_as_the_next_hop_framed_it() {
        // Partition of RFC 9112 section 6.3 as a proxy passes an answer
        // on: a HEAD's and a 304's length told without content, a length
        // and chunks as they came, a content read to its close in chunks,
        // none on a 1xx, a 204 and a 2xx to CONNECT.
        let get = inbound("GET / HTTP/1.1\r\nHost: a.test\r\n\r\n");
        let head = inbound("HEAD /big.iso HTTP/1.1\r\nHost: a.test\r\n\r\n");
        let connect = inbound("CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n");
        for (asked, input, framing) in [
            (
                &head,
                &b"HTTP/1.1 200 OK\r\nContent-Length: 5000000000\r\n\r\n"[..],
                Framing::Length(5_000_000_000),
            ),
            (
                &head,
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                Framing::Chunked,
            ),
            (&head, b"HTTP/1.1 200 OK\r\n\r\n", Framing::Empty),
            (
                &get,
                b"HTTP/1.1 304 Not Modified\r\nContent-Length: 1234\r\n\r\n",
                Framing::Length(1234),
            ),
            (&get, b"HTTP/1.1 304 Not Modified\r\n\r\n", Framing::Empty),
            (
                &get,
                b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n",
                Framing::Length(3),
            ),
            (
                &get,
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                Framing::Chunked,
            ),
            (&get, b"HTTP/1.1 200 OK\r\n\r\n", Framing::Chunked),
            (
                &get,
                b"HTTP/1.1 204 No Content\r\nContent-Length: 7\r\n\r\n",
                Framing::Empty,
            ),
            (&get, b"HTTP/1.1 103 Early Hints\r\n\r\n", Framing::Empty),
            (
                &connect,
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n",
                Framing::Empty,
            ),
            (
                &connect,
                b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 7\r\n\r\n",
                Framing::Length(7),
            ),
        ] {
            let passed = response(answer(input), asked, &via()).expect("passed");
            assert_eq!(
                passed.framing(),
                framing,
                "{}",
                String::from_utf8_lossy(input)
            );
        }
        // Framing fields that do not read are refused, as the client
        // machine refuses them.
        assert_eq!(
            response(
                answer(b"HTTP/1.1 200 OK\r\nContent-Length: 1, 2\r\n\r\n"),
                &head,
                &via()
            )
            .err(),
            Some(Unframed::Length)
        );
    }

    /// Verifies: REQ-HTTP-27. Technique: scenario. Oracle: specification.
    #[test]
    fn a_head_s_length_passed_back_is_written_by_the_proxy_s_server_without_content() {
        // The proxy's own server machine writes the length a HEAD's answer
        // passed back tells, and no content after it.
        use crate::server::{Next, Responded};

        let asked = "HEAD /big.iso HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let Ok(Heard::Arrived(arrival)) =
            Receiving::new(LIMITS, Scheme::Https).read(asked.as_bytes())
        else {
            panic!("{asked:?} did not arrive");
        };
        let passed = response(
            answer(b"HTTP/1.1 200 OK\r\nContent-Length: 5000000000\r\nContent-Type: application/octet-stream\r\n\r\n"),
            &arrival.request,
            &via(),
        )
        .expect("passed");
        let Next::Answer(answer) = arrival.next else {
            panic!("a HEAD has no content to read");
        };
        let mut out = Vec::new();
        let responded = answer
            .respond(passed.head(), passed.framing(), &mut out)
            .expect("written");
        assert!(matches!(responded, Responded::Done(_)));
        assert_eq!(
            String::from_utf8(out).expect("text"),
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nVia: 1.1 gateway\r\nContent-Length: 5000000000\r\n\r\n"
        );
    }
}

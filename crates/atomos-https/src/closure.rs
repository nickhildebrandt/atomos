// SPDX-License-Identifier: Apache-2.0

//! Whether a response over TLS came whole where its connection ended
//! without TLS's closure: RFC 9112 section 9.8's incomplete close, the one
//! place atomos takes such an end for anything but an error -- and only
//! from a server of the world's or a device's.
//!
//! atomos's TLS reads the peer's `close_notify` alone as the end of a
//! stream (decision 0261, amended 2026-12-23): a stream that ends without
//! it, or is reset, may be cut short at any byte (RFC 8446 section 6.1),
//! and is an error. Between atomos's own programs that stays so: an agent
//! of atomos's own endpoints, which trusts roots atomos holds, follows its
//! responses strictly ([`Closure::strict`]), and any end without the
//! closure it reads is [`Incomplete`], whatever the framing says (the
//! coordinator's ruling of 2026-12-23 22:42). A server of the world, or a
//! device, often closes without the alert, and HTTP says by itself
//! where most responses end; RFC 9112 section 9.8 says what a client then
//! takes: a response is complete where it brought as much as its
//! `Content-Length` said, or its terminal chunk; one with neither is
//! complete only with the closure alert, since taking an incomplete one as
//! complete "could expose implementations to attack".
//!
//! `ureq` draws no such line: it takes an unexpected end of the file, a
//! reset and an abort alike for the end of the connection, and a body
//! without a length as complete at it (`ureq` 3.4.2, `run.rs`,
//! `BodyHandler::do_read`). So the TLS transport follows each response as
//! it passes ([`Framing`], the same follower IPP over USB's links use),
//! and an end of the connection other than the closure reaches `ureq` as
//! such an end, which it takes for the close, only where the response came
//! whole by its framing -- `ureq` then ends the body by its own framing, a
//! trailer cut after the terminal chunk included; anywhere else as
//! [`Incomplete`], an error `ureq` does not take for the end. A caller
//! tells a response cut short either way by [`cut_short`].

use std::io;

use crate::framing::Framing;

/// The connection ended without TLS's closure before the response came
/// whole by its framing.
#[derive(Debug, thiserror::Error)]
#[error(
    "the server ended the connection before its response was whole, without TLS's \
     close_notify (RFC 9112 section 9.8)"
)]
pub struct Incomplete(#[source] pub io::Error);

/// The response a connection over TLS receives, followed to its end.
#[derive(Debug)]
pub(crate) struct Closure {
    following: Following,
    /// Whether the server is one of atomos's own, whose every end without
    /// the closure is an error: no RFC 9112 section 9.8 leniency.
    strict: bool,
}

/// What is known of the response being received.
#[derive(Debug, Default)]
enum Following {
    /// No request was sent yet.
    #[default]
    Idle,
    /// A response is followed.
    Response(Framing),
    /// The response does not say where it ends, by its framing: a body
    /// without a length or chunks, or one that does not read.
    Unframed,
}

/// A sink that drops what it is given: the follower keeps nothing of the
/// response, which `ureq` reads.
struct Dropped;

impl<'byte> Extend<&'byte u8> for Dropped {
    fn extend<T: IntoIterator<Item = &'byte u8>>(&mut self, _: T) {}
}

impl Closure {
    /// The follower of a connection to a server of the world's or a
    /// device's: an end without the closure is taken where the response
    /// came whole by its framing (RFC 9112 section 9.8).
    pub(crate) fn lenient() -> Self {
        Self {
            following: Following::Idle,
            strict: false,
        }
    }

    /// The follower of a connection to one of atomos's own servers: every
    /// end without the closure is [`Incomplete`].
    pub(crate) fn strict() -> Self {
        Self {
            following: Following::Idle,
            strict: true,
        }
    }

    /// The request beginning with `request` is sent: a response to it is
    /// followed from its first byte, where none is under way -- the last
    /// came whole by its framing, or none came yet. The bytes of a
    /// request's body, sent after its head, change nothing.
    pub(crate) fn sent(&mut self, request: &[u8]) {
        let under_way = match &self.following {
            Following::Idle => false,
            Following::Response(framing) => !framing.complete_by_its_framing(),
            Following::Unframed => true,
        };
        if !under_way {
            self.following = Following::Response(Framing::new(request.starts_with(b"HEAD ")));
        }
    }

    /// `bytes` of the response came.
    pub(crate) fn received(&mut self, bytes: &[u8]) {
        if let Following::Response(framing) = &mut self.following
            && framing.take(bytes, &mut Dropped).is_err()
        {
            self.following = Following::Unframed;
        }
    }

    /// What `ureq` is told of a read that failed with `error`: where it is
    /// an end of the connection other than the closure -- an unexpected
    /// end of the file, a reset or an abort, each of which `ureq` takes for
    /// the close -- the error itself if the server is not one of atomos's
    /// own and the response came whole by its framing, else
    /// [`Incomplete`]; any other error as it is.
    pub(crate) fn failed(&self, error: io::Error) -> io::Error {
        let cut = matches!(
            error.kind(),
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
        );
        let whole = matches!(
            &self.following,
            Following::Response(framing) if framing.complete_by_its_framing()
        );
        if cut && (self.strict || !whole) {
            io::Error::other(Incomplete(error))
        } else {
            error
        }
    }
}

/// Whether `error`, a request's, is its response cut short: ended before
/// the end its framing says, as `ureq` says it (`UnexpectedEof`), or by a
/// connection over TLS that ended without the closure before the response
/// was whole ([`Incomplete`]).
#[must_use]
pub(crate) fn cut_short(error: &ureq::Error) -> bool {
    matches!(error, ureq::Error::Io(error)
        if error.kind() == io::ErrorKind::UnexpectedEof
            || error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<Incomplete>())
                .is_some())
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::{Closure, Incomplete, cut_short};

    /// The ends of a connection `ureq` takes for its close.
    const CUTS: [io::ErrorKind; 3] = [
        io::ErrorKind::UnexpectedEof,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::ConnectionAborted,
    ];

    /// What `closure` tells `ureq` of an end of the connection of `kind`.
    fn at(closure: &Closure, kind: io::ErrorKind) -> io::Error {
        closure.failed(kind.into())
    }

    /// Whether `told` is the incomplete close.
    fn is_incomplete(told: &io::Error) -> bool {
        told.get_ref()
            .and_then(|inner| inner.downcast_ref::<Incomplete>())
            .is_some()
    }

    /// Partition of the ends `ureq` takes for the close: each is handed on
    /// as it came, for `ureq` to end the body by its framing, where the
    /// response came whole; before, it is the incomplete close (RFC 9112
    /// section 9.8), of the kind `Other`, which `ureq` does not take for
    /// the close.
    #[test]
    fn every_end_ureq_takes_for_the_close_is_judged_by_the_framing() {
        let mut closure = Closure::lenient();
        closure.sent(b"GET / HTTP/1.1\r\n\r\n");
        closure.received(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\no");
        for kind in CUTS {
            let told = at(&closure, kind);
            assert!(is_incomplete(&told), "{kind:?}");
            assert_eq!(told.kind(), io::ErrorKind::Other, "{kind:?}");
        }
        closure.received(b"k");
        for kind in CUTS {
            assert_eq!(at(&closure, kind).kind(), kind, "{kind:?}");
        }
    }

    /// The same partition for a server of atomos's own: every end without
    /// the closure is incomplete, before the response came whole by its
    /// framing and after (decision 0261 as amended, the ruling of
    /// 2026-12-23 22:42); any other failure is handed on as it is.
    #[test]
    fn every_end_without_the_closure_is_incomplete_from_a_server_of_atomos_s_own() {
        let mut closure = Closure::strict();
        closure.sent(b"GET / HTTP/1.1\r\n\r\n");
        closure.received(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\no");
        for whole in [false, true] {
            if whole {
                closure.received(b"k");
            }
            for kind in CUTS {
                let told = at(&closure, kind);
                assert!(is_incomplete(&told), "{kind:?}, whole: {whole}");
                assert_eq!(told.kind(), io::ErrorKind::Other, "{kind:?}");
            }
        }
        assert_eq!(
            at(&closure, io::ErrorKind::TimedOut).kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn any_other_failure_is_handed_on_as_it_is() {
        let closure = Closure::lenient();
        let timed_out = at(&closure, io::ErrorKind::TimedOut);
        assert_eq!(timed_out.kind(), io::ErrorKind::TimedOut);
        assert!(timed_out.get_ref().is_none(), "the read's own error");
    }

    /// State transition of the follower: nothing sent, a response under
    /// way, a body without a length, a response to `HEAD`, a request's
    /// body sent after its head, and a trailer cut after the terminal
    /// chunk.
    #[test]
    fn the_follower_begins_a_response_with_each_request_and_not_within_one() {
        let mut closure = Closure::lenient();
        let eof = io::ErrorKind::UnexpectedEof;
        assert!(is_incomplete(&at(&closure, eof)), "nothing asked");
        closure.sent(b"POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\n");
        closure.sent(b"HEAD");
        closure.received(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n");
        assert!(
            is_incomplete(&at(&closure, eof)),
            "the body is the POST's, not a HEAD's: three bytes are owed"
        );
        closure.received(b"yes");
        closure.sent(b"HEAD / HTTP/1.1\r\n\r\n");
        closure.received(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n");
        assert_eq!(
            at(&closure, eof).kind(),
            eof,
            "no body follows a HEAD's head"
        );
        closure.sent(b"GET /chunks HTTP/1.1\r\n\r\n");
        closure
            .received(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nExp");
        assert_eq!(
            at(&closure, eof).kind(),
            eof,
            "a trailer cut after the terminal chunk"
        );
        closure.sent(b"GET / HTTP/1.1\r\n\r\n");
        assert!(
            is_incomplete(&at(&closure, eof)),
            "a request after a terminal chunk is followed from its own response's beginning"
        );
        let mut closure = Closure::lenient();
        closure.sent(b"GET / HTTP/1.1\r\n\r\n");
        closure.received(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nall of it");
        assert!(
            is_incomplete(&at(&closure, eof)),
            "a body without a length is complete only with the closure"
        );
        closure.received(b"more");
        closure.sent(b"GET /again HTTP/1.1\r\n\r\n");
        assert!(
            is_incomplete(&at(&closure, eof)),
            "a connection whose response has no end is not asked again"
        );
    }

    /// Partition of a request's failures: cut short by `ureq`'s framing or
    /// by the incomplete close, or neither.
    #[test]
    fn a_response_cut_short_is_told_by_either_end() {
        let ended = ureq::Error::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Peer disconnected",
        ));
        assert!(cut_short(&ended));
        let incomplete = ureq::Error::Io(io::Error::other(Incomplete(
            io::ErrorKind::ConnectionReset.into(),
        )));
        assert!(cut_short(&incomplete));
        let reset = ureq::Error::Io(io::ErrorKind::ConnectionReset.into());
        assert!(!cut_short(&reset));
        assert!(!cut_short(&ureq::Error::BodyStalled));
    }
}

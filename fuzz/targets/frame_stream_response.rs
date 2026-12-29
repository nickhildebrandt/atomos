// SPDX-License-Identifier: Apache-2.0

//! Where the answers a server sends over a connection end (§7: every
//! outermost reader is fuzzed raw, C-FUZZ-2; the study qualityconcept's
//! R6; archreview-r80 R80-2 as a class): the one client's driver,
//! `atomos_http_agent`, reading a stream whose every byte is the input, as
//! `atomos-https` hands it a TCP connection or TLS over one -- the head read
//! by atomos-http's one reader of heads within its limits, the body to its
//! length, its last chunk or the connection's end, the connection kept for
//! the next request and asked again. `frame_link_response` reads the same
//! over a device's links. The server is any HTTP server or forward proxy
//! atomos asks. The input's first byte says how the connection is made;
//! the rest is what the server sends:
//!
//! - bit 0: whether the stream is TLS's, whose end without its closure
//!   cuts what came before it short (`Incomplete`), or plain TCP's, whose
//!   end ends a body that runs to it;
//! - bit 1: whether the first request is a `HEAD`, its answer bodiless;
//! - bit 2: whether the connection is a proxy's tunnel first, its answer to
//!   `CONNECT` read before the origin's (`atomos_http_agent::tunnelled`)
//!   and held to as atomos-https's proxy holds it (`Proxy::opened`);
//! - bit 3: whether a second request follows on the connection kept.
//!
//! What is checked, and nothing more: nothing panics; an answer read has a
//! status of HTTP's, and a body no longer than its bound.
//!
//! Its seeds are answers Python 3.13.5's `http.server` wrote, recorded off
//! its socket (2026-12-28) -- one with a length, one chunked with a
//! trailer, one ended by the connection's close, a `HEAD`'s, two on one
//! connection, a `404`'s -- over TCP and over TLS, and two behind a
//! tunnel's `200` as RFC 9110 section 9.3.6 writes it. One more,
//! `lighttpd-first-record-over-tls`, is the first TLS record of
//! gmplib.org's answer of GMP 6.3.0 (lighttpd/1.4.85, recorded by curl on
//! a build VM, 2026-12-31; fetchsplice): its 226-byte head as it came, a
//! `Content-Length` far past the bound, and the 16,158 bytes of body that
//! fill the record to 16,384 -- a count of four bytes a position in place
//! of GMP's own, which are LGPL-3.0-or-later or GPL-2.0-or-later and enter
//! the tree only as decision 0103 grants -- and then the end.
//!
//! Checksums: none.

use std::io::{Read, Write};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use atomos_fuzz::peer::Peer;
use atomos_http_agent::policy;
use atomos_http_agent::{
    Address, Bound, Client, Connect, Connection, Failure, Servers, Step, Stream, Times, tunnelled,
};
use atomos_https::Proxy;
use atomos_secret::Buffer;

/// What every request asks for.
const ADDRESS: &str = "https://fuzzed.invalid/feed";

/// The proxy a tunnel is asked of.
const PROXY: &str = "http://proxy.invalid:3128";

/// [`PROXY`]'s host and port, which the tunnel's failures name.
const PROXY_AT: &str = "proxy.invalid:3128";

/// The most an answer's body may hold.
const BODY: u64 = 1 << 16;

/// A connection whose far end is the input's.
#[derive(Debug)]
struct Wired {
    peer: Peer,
    secured: bool,
}

impl Read for Wired {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let came = self.peer.read(buffer)?;
        // TLS reads 0 at its closure alone, which no input can send: an
        // end is the cut its `Stream` says.
        if came == 0 && self.secured && !buffer.is_empty() {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        Ok(came)
    }
}

impl Write for Wired {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.peer.write(buffer)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.peer.flush()
    }
}

impl Stream for Wired {
    fn until(&mut self, _: Instant) {}

    // Each read is of the input, which ends: nothing waits for a stop.
    fn heeding(&mut self, _: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>) {}

    // A server answers a request after it, so nothing waits on a kept
    // connection before the next is sent.
    fn reusable(&mut self) -> bool {
        true
    }

    fn secured(&self) -> bool {
        self.secured
    }
}

/// The one connection a run makes, handed out once; a second is refused,
/// as by a server that is gone.
#[derive(Debug)]
struct Once {
    wired: Mutex<Option<Wired>>,
    /// The proxy whose tunnel the connection is first, if it is one.
    tunnel: Option<Proxy>,
}

impl Connect for Once {
    fn connect(&self, address: &Address, times: &Times) -> Result<Connection, Failure> {
        let taken = self.wired.lock().ok().and_then(|mut wired| wired.take());
        let Some(mut wired) = taken else {
            return Err(Failure::Unconnected {
                at: address.authority(),
                cause: std::io::ErrorKind::ConnectionRefused.into(),
            });
        };
        if let Some(proxy) = &self.tunnel {
            let connecting = times.of(Step::Connect);
            let answer = tunnelled(
                &mut wired,
                PROXY_AT,
                &address.authority(),
                |head| Buffer::from(head),
                &connecting,
            )?;
            // Held to the tunnel as atomos-https's proxy holds it.
            proxy
                .opened(&answer)
                .map_err(|refused| Failure::Proxy(std::io::Error::other(refused)))?;
        }
        Ok(Connection::new(Box::new(wired), Servers::Others, address))
    }
}

/// An answer read whole, or its failure, held to what it may be.
fn held(asked: Result<atomos_http_agent::Answer, Failure>) {
    let Ok(answer) = asked else {
        return;
    };
    let status = answer.status();
    assert!((100..=599).contains(&status), "a status of {status}");
    if let Ok(body) = answer.read() {
        let length = u64::try_from(body.len()).unwrap_or(u64::MAX);
        assert!(length <= BODY, "a body of {length} bytes past its bound");
    }
}

/// One run: the first byte as the module says, the rest the server's.
fn exercise(data: &[u8]) {
    let Some((&first, said)) = data.split_first() else {
        return;
    };
    let connector = Once {
        wired: Mutex::new(Some(Wired {
            peer: Peer::saying(said),
            secured: first & 1 != 0,
        })),
        tunnel: (first & 4 != 0).then(|| Proxy::read(PROXY).expect("a proxy's address")),
    };
    let client = Client::connecting(policy::FEEDS, Box::new(connector), Some(1));
    let bound = Bound::new(BODY, Duration::from_secs(5));
    let first_answer = if first & 2 != 0 {
        client.head(ADDRESS).call(bound)
    } else {
        client.get(ADDRESS).call(bound)
    };
    held(first_answer);
    if first & 8 != 0 {
        held(client.get(ADDRESS).call(bound));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

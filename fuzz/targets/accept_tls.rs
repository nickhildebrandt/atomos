// SPDX-License-Identifier: Apache-2.0

//! A TLS server of atomos's handshaking with a client whose every byte is
//! the input (§7: every outermost reader is fuzzed raw, C-FUZZ-2; the
//! study qualityconcept's R6): its records, the ClientHello and its
//! extensions, and what follows read by OpenSSL's libssl through
//! atomos-openssl, so that a fault of the foreign reader is found as
//! atomos's. The input's first byte says which server of
//! `atomos_cryptography::tls` accepts, by its value modulo four:
//!
//! - 0: `Server::accept`, as atomos's servers of the network accept a
//!   connection;
//! - 1: `Receiver::accept`, a machine's receiver of pushed versions, which
//!   asks the client for a certificate an administrator's key issued and
//!   admits none here;
//! - 2: `NtsServer::accept`, the key exchange of Network Time Security
//!   (RFC 8915), whose choice among the protocols a ClientHello offers by
//!   ALPN is atomos's own reading;
//! - 3: `nonblocking::Session::handshake` of an `Acceptor`'s session, as
//!   atomos-reactor's servers of many connections make each one's,
//!   offering HTTP/1.1, its handshake made.
//!
//! The rest is the client's side of the connection, as it comes off the
//! socket, of any client on the network of a server of atomos's. What is
//! checked, and nothing more:
//!
//! - nothing panics;
//! - no handshake completes: TLS 1.3 alone, the server's key share fresh
//!   each handshake, so a client that is only bytes cannot finish it with
//!   the keys the shares derive. One that completes is a client admitted
//!   that holds no key.
//!
//! Its seeds are clients' first flights recorded off a loopback socket
//! between OpenSSL 3.5.10's `s_client` and `s_server` (2026-12-28): a
//! ClientHello offering the hybrid group, one offering X25519 alone, and
//! one of TLS 1.2, which each server refuses, each the client's bytes as
//! they came -- for the first server, and the two of TLS 1.3 for the
//! others.
//!
//! Every end that verifies its peer judges by [`atomos_fuzz::revocation`]'s
//! source (decision 0415 item 5): the check describes each chain the
//! input presents -- its hashes, its serial, its embedded timestamps --
//! in every handshake that reaches it.
//!
//! Checksums: none: what follows the ClientHello is under keys the
//! handshake derives from the server's fresh share, which no input can
//! hold; the plain records before them, which carry no tag, are what the
//! input reaches.

use std::io::{Read, Write};

use atomos_cryptography::tls::nonblocking::{Acceptor, Session, Step};
use atomos_cryptography::tls::{Error, Identity, NtsServer, Receiver, Server, Stream};
use atomos_fuzz::peer::Peer;

/// The name each server is certified for.
const HOST: &str = "fuzzed.invalid";

/// The four servers, each under a key made for the run.
struct Servers {
    /// A server of the network.
    server: Server,
    /// A machine's receiver of pushed versions, admitting nobody.
    receiver: Receiver,
    /// A server of Network Time Security's key exchange.
    nts: NtsServer,
    /// A server of many connections over sockets that do not wait.
    acceptor: Acceptor,
}

/// The servers, made once.
fn prepare() -> Servers {
    let server = Server::self_certified(HOST).expect("a server for the run");
    let (key, _) = Identity::generated().expect("a machine's key for the run");
    // Valid from 1970's first second for a day: the client, the input,
    // judges no date.
    let certificate = atomos_pki::profile::pinned(HOST, key.expose_secret().as_bytes(), 0)
        .expect("a receiver's certificate for the run");
    let receiver = Receiver::new(
        &certificate,
        &key,
        Vec::new(),
        Vec::new(),
        atomos_fuzz::revocation::checked(),
    )
    .expect("a receiver for the run");
    let (certificate, key) = NtsServer::self_certified(HOST).expect("a time server's key");
    let nts = NtsServer::presenting(certificate.as_bytes(), key.expose_secret().as_bytes())
        .expect("a time server for the run");
    let acceptor = Acceptor::self_certified(HOST, &[b"http/1.1"]).expect("a reactor's server");
    Servers {
        server,
        receiver,
        nts,
        acceptor,
    }
}

/// What a handshake ended in: a completed one fails the run.
fn ended<S: Read + Write>(handshake: Result<Stream<S>, Error>) {
    match handshake {
        Ok(mut stream) => {
            // Read what follows, so that the failure says what was read.
            let mut buffer = [0_u8; 4096];
            while let Ok(1..) = stream.read(&mut buffer) {}
            panic!("a handshake completed with a client that holds no key");
        }
        Err(refused) => {
            let _ = atomos_error::said(&refused);
        }
    }
}

/// One run: the first byte as the module says, the rest as the client's
/// side of the connection.
fn exercise(servers: &Servers, data: &[u8]) {
    let Some((&first, said)) = data.split_first() else {
        return;
    };
    let peer = Peer::saying(said);
    match first % 4 {
        0 => ended(servers.server.accept(peer)),
        1 => ended(servers.receiver.accept(peer).map(|(stream, _)| stream)),
        2 => ended(servers.nts.accept(peer)),
        _ => stepped(&servers.acceptor, peer),
    }
}

/// A session of `acceptor` over `peer`, its handshake made: the peer
/// never makes it wait, its end is an end. A completed one fails the run.
fn stepped(acceptor: &Acceptor, peer: Peer) {
    let mut session: Session<Peer> = match acceptor.session(peer) {
        Ok(session) => session,
        Err(unmade) => panic!("a session not made: {}", atomos_error::said(&unmade)),
    };
    match session.handshake() {
        Ok(Step::Done(())) => panic!("a handshake completed with a client that holds no key"),
        Ok(Step::Wants(_)) => {}
        Err(refused) => {
            let _ = atomos_error::said(&refused);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run_with(prepare, exercise);
}

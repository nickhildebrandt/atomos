// SPDX-License-Identifier: Apache-2.0

//! A TLS client of atomos's handshaking with a server whose every byte is
//! the input (§7: every outermost reader is fuzzed raw, C-FUZZ-2; the
//! study qualityconcept's R6): the records, the handshake's messages and
//! the certificates in them read by OpenSSL's libssl through
//! atomos-openssl, so that a fault of the foreign reader is found as
//! atomos's. The input's first byte says which client of
//! `atomos_cryptography::tls` handshakes, by its value modulo four:
//!
//! - 0: `Client::connect`, over which every HTTPS request of atomos-https,
//!   and so every program's, goes -- TLS 1.2 and 1.3, offering HTTP/1.1;
//! - 1: `Device::connect`, atomos-https's client of a device on the
//!   network taken by its key's fingerprint, none confirmed -- TLS 1.3
//!   alone, offering HTTP/1.1;
//! - 2: `Pinned::connect`, `atomos publish`'s client of a machine's
//!   receiver, taking it by its key and showing a certificate an
//!   administrator's key issued -- TLS 1.3 alone;
//! - 3: `NtsClient::connect`, the key exchange of Network Time Security
//!   (RFC 8915), the machine's clock not set -- TLS 1.3 alone.
//!
//! The rest is the server's side of the connection, as it comes off the
//! socket: a ServerHello, a HelloRetryRequest, TLS 1.2's plain Certificate
//! and ServerKeyExchange, an alert, or anything. What TLS 1.3 sends after
//! its ServerHello is under keys of the client's fresh share, so a client
//! of TLS 1.3 alone is reached up to its ServerHello and the
//! HelloRetryRequest; the certificates are reached over TLS 1.2. What is
//! checked, and nothing more:
//!
//! - nothing panics;
//! - no handshake completes: each client trusts a root, a pin or a
//!   fingerprint of a key of P-384 made for the run that no input holds,
//!   or none, so a server that is only bytes can neither prove that key
//!   nor show a chain to it. One that completes is a server admitted that
//!   is none.
//!
//! Its seeds are servers' flights recorded off a loopback socket between
//! OpenSSL 3.5.10's `s_server` and `s_client` (2026-12-28): TLS 1.3 with
//! the hybrid group and with X25519, and TLS 1.2, each the server's bytes
//! as they came; and the recorded TLS 1.3 flight cut after its
//! ServerHello -- for the first client, and the TLS 1.3 ones for the
//! others.
//!
//! Every end that verifies its peer judges by [`atomos_fuzz::revocation`]'s
//! source (decision 0415 item 5): the check describes each chain the
//! input presents -- its hashes, its serial, its embedded timestamps --
//! in every handshake that reaches it.
//!
//! Checksums: none: the records' MACs and AEAD tags are under keys the
//! handshake derives from the client's fresh share, which no input can
//! hold; the plain records before them, which carry no tag, are what the
//! input reaches.

use std::io::{Read, Write};

use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::tls::admission::Asked;
use atomos_cryptography::tls::{
    Client, Dates, Device, Error, Identity, NtsClient, Pin, Pinned, Server, Stream,
};
use atomos_fuzz::peer::Peer;

/// The name each client asks for or calls the server by.
const HOST: &str = "fuzzed.invalid";

/// The four clients, each trusting a key made for the run alone.
struct Clients {
    /// The client of every HTTPS request.
    client: Client,
    /// The client of a device taken by its key.
    device: Device,
    /// The client of a machine's receiver.
    pinned: Pinned,
    /// The client of Network Time Security's key exchange.
    nts: NtsClient,
}

/// The clients, made once.
fn prepare() -> Clients {
    let server = Server::self_certified(HOST).expect("a server for the run");
    let client = Client::trusting_only(
        server.certificate().as_bytes(),
        atomos_cryptography::tls::revocation::Authority::Project,
        atomos_fuzz::revocation::checked(),
    )
    .and_then(|client| client.offering(&[b"http/1.1"]))
    .expect("a client trusting it");
    let device = Device::new()
        .and_then(|device| device.offering(&[b"http/1.1"]))
        .expect("a device's client");
    let (_, public) = Identity::generated().expect("a machine's key for the run");
    let pin = Pin::read(&public).expect("its pin");
    let administrator =
        atomos_pki::profile::key(KeyKind::FuzzTarget).expect("an administrator's key for the run");
    let credential = atomos_pki::profile::admitted(
        &administrator,
        &Asked {
            administrator: "fuzzer",
            principal: "update:fuzzed",
            // The first hour of 1970: no credential lives longer than an
            // hour, and the server, the input, judges no date.
            from: 0,
            until: 3_600,
        },
    )
    .expect("a certificate an administrator's key issued");
    let pinned = Pinned::new(&pin, &credential, atomos_fuzz::revocation::checked())
        .expect("a receiver's client");
    let nts = NtsClient::trusting_only(
        server.certificate().as_bytes(),
        atomos_cryptography::tls::revocation::Authority::Project,
        atomos_fuzz::revocation::checked(),
    )
    .expect("a time client trusting the run's root");
    Clients {
        client,
        device,
        pinned,
        nts,
    }
}

/// What a handshake ended in: a completed one fails the run.
fn ended<S: Read + Write>(handshake: Result<Stream<S>, Error>) {
    match handshake {
        Ok(mut stream) => {
            // Read what follows, so that the failure says what was read.
            let mut buffer = [0_u8; 4096];
            while let Ok(1..) = stream.read(&mut buffer) {}
            panic!("a handshake completed with a server that holds no trusted key");
        }
        Err(refused) => {
            let _ = atomos_error::said(&refused);
        }
    }
}

/// One run: the first byte as the module says, the rest as the server's
/// side of the connection.
fn exercise(clients: &Clients, data: &[u8]) {
    let Some((&first, said)) = data.split_first() else {
        return;
    };
    let peer = Peer::saying(said);
    match first % 4 {
        0 => ended(clients.client.connect(HOST, peer)),
        1 => ended(clients.device.connect(HOST, peer, None)),
        2 => ended(clients.pinned.connect(HOST, peer)),
        _ => {
            let dates = Dates {
                floor: 0,
                unsynchronised: true,
            };
            ended(
                clients
                    .nts
                    .connect(HOST, peer, dates)
                    .map(|(stream, _)| stream),
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run_with(prepare, exercise);
}

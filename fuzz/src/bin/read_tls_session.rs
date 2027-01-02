// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-CRYPTO-277. Technique: fuzz. Oracle: invariant.
//!
//! A peer's bytes through a TLS session of atomos's, at both ends
//! (archreview-r62 R62-1, item 2; §7: every parser boundary), each input
//! run two ways over the NTS key exchange's ends of `atomos-cryptography`
//! -- its server presenting the fixture certificate and agreeing
//! `ntske/1` by ALPN, its client trusting the fixture root and offering
//! `ntske/1`:
//!
//! - as a peer: the input is what the peer sent, read by the server and
//!   then by the client, each over a stream that hands out the input and
//!   takes whatever the session writes;
//! - between them: the client and the server speak to each other over a
//!   pair of sockets, the server on a thread of its own, and the input is a
//!   list of changes to the bytes on the wire -- four bytes each: the
//!   direction (the first byte's low bit, 0 toward the server), the offset
//!   in that direction's stream (two bytes, least significant first) and
//!   the mask its byte is changed by --, so that a session completes where
//!   no change lands, and each record of the handshake is reached changed.
//!
//! The ends are the crate's own, under its policy, and reach OpenSSL
//! through `atomos-openssl` as every TLS session of atomos does: the BIO
//! callbacks' counts, their answer to `BIO_CTRL_EOF`, the choice of a
//! protocol, the chain's verification, the exporter. The binding itself is
//! no dependency of the fuzz targets: only `atomos-cryptography` may name
//! it (C-CRYPTO-1). What is checked, and nothing more:
//!
//! - every input is read on or refused without a panic, at both ends;
//! - a session that completes is read to its end the same way;
//! - every call that answers done -- each handshake, read, write and the
//!   export of keys -- leaves OpenSSL's error queue of its thread empty
//!   (REQ-CRYPTO-276), as `atomos-cryptography`'s `tls::harness` reads it,
//!   behind a feature no build of the main workspace turns on
//!   (`fuzzing-only`, C-CRYPTO-3): an error left there would be taken for
//!   the next call's own (archreview-r75 R75-1).
//!
//! The peer is anybody who reaches a TLS port of atomos's, or answers its
//! connections.
//!
//! Its seeds are recorded handshakes of these two ends: a client's
//! flights, a server's answer to them, and each cut short; and, between
//! the ends, a session no change lands in and one whose ServerHello is
//! changed.
//!
//! Every end that verifies its peer judges by [`atomos_fuzz::revocation`]'s
//! source (decision 0415 item 5): the check describes each chain the
//! input presents -- its hashes, its serial, its embedded timestamps --
//! in every handshake that reaches it.
//!
//! Checksums: none: the records this target's input reaches are those TLS
//! 1.3 sends in the clear -- a hello, a retry, an alert, a change of cipher
//! spec -- which carry none; a record after them is protected under keys
//! of the run's own key exchange, which no input made before the run can
//! hold, and is refused as a peer without the keys is refused. Between the
//! ends, a change to a protected record is refused by its AEAD tag, which
//! is the layer itself; the handshake's messages behind that protection
//! are read by `read_quic_handshake`, whose input OpenSSL takes as their
//! plaintext.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use atomos_cryptography::tls::harness::queue_is_empty;
use atomos_cryptography::tls::{Dates, NtsClient, NtsServer, Uninterrupted};

/// The fixture certificate, its key and the root that issued it, as the
/// binding's TLS tests take them.
const CERTIFICATE: &[u8] =
    include_bytes!("../../../crates/atomos-openssl/tests/fixtures/tls/cert.pem");
const KEY: &[u8] = include_bytes!("../../../crates/atomos-openssl/tests/fixtures/tls/key.pem");
const ROOT: &[u8] = include_bytes!("../../../crates/atomos-openssl/tests/fixtures/tls/root-ca.pem");

/// How long an end waits for the other's bytes before it gives up: a
/// change that makes each end wait for the other ends the run so.
const WAIT: Duration = Duration::from_secs(1);

/// The exporter's label of NTS (RFC 8915 section 5.1).
const EXPORTER: &str = "EXPORTER-network-time-security";

/// What the client asks of the server, which the server writes back.
const REQUEST: &[u8] = b"an NTS request";

/// The most bytes of application data a completed session is read for.
const READ_AT_MOST: usize = 1 << 16;

/// The name the client asks the server for, the fixture certificate's.
const NAME: &str = "foobar.com";

/// The dates the client judges the certificate by: a set clock, a floor
/// of 1970, so that the certificate's own validity decides.
const DATES: Dates = Dates {
    floor: 0,
    unsynchronised: false,
};

/// The peer: the input as its stream, what the session writes taken and
/// dropped.
struct Peer<'a> {
    /// What the peer sent that was not read yet.
    unread: &'a [u8],
}

impl Read for Peer<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = buffer.len().min(self.unread.len());
        let (now, later) = self.unread.split_at(count);
        if let Some(into) = buffer.get_mut(..count) {
            into.copy_from_slice(now);
        }
        self.unread = later;
        Ok(count)
    }
}

impl Write for Peer<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The two ends, made once before the runs.
struct Ends {
    server: NtsServer,
    client: NtsClient,
}

/// The server and the client.
fn prepare() -> Ends {
    Ends {
        server: NtsServer::presenting(CERTIFICATE, KEY).expect("the fixture server"),
        client: NtsClient::trusting_only(
            ROOT,
            atomos_cryptography::tls::revocation::Authority::Project,
            atomos_fuzz::revocation::checked(),
        )
        .expect("a client of the fixture root"),
    }
}

/// Holds that the call just answered done left no error queued: `after`
/// names it.
fn left_none(after: &str) {
    assert!(queue_is_empty(), "an error left queued after {after}");
}

/// A completed session read to its end, or to its first refusal.
fn read_to_end(stream: &mut impl Read) {
    let mut buffer = [0_u8; 4096];
    let mut read = 0;
    while read < READ_AT_MOST {
        match stream.read(&mut buffer) {
            Ok(0) => {
                left_none("a read of the session's end");
                break;
            }
            Ok(count) => {
                left_none("a read");
                read += count;
            }
            Err(_) => break,
        }
    }
}

/// One run: the input as the client's stream to the server, then as the
/// server's to the client; then as changes to a session between them. The
/// queue is emptied before each, so that what a run finds there is its
/// own.
fn exercise(ends: &Ends, data: &[u8]) {
    let _ = queue_is_empty();
    if let Ok(mut stream) = ends.server.accept(Peer { unread: data }) {
        left_none("the server's handshake");
        read_to_end(&mut stream);
    }
    let _ = queue_is_empty();
    if let Ok((mut stream, _)) = ends.client.connect(NAME, Peer { unread: data }, DATES) {
        left_none("the client's handshake");
        read_to_end(&mut stream);
    }
    between(ends, data);
}

/// One change to the bytes on the wire.
struct Change {
    /// Toward the server, or toward the client.
    toward_server: bool,
    /// The byte's offset in its direction's stream.
    at: usize,
    /// What the byte is changed by (exclusive or).
    mask: u8,
}

/// The changes `data` lists, four bytes each; a rest shorter is none.
fn changes(data: &[u8]) -> Vec<Change> {
    let (whole, _) = data.as_chunks::<4>();
    whole
        .iter()
        .map(|&[direction, low, high, mask]| Change {
            toward_server: direction & 1 == 0,
            at: usize::from(u16::from_le_bytes([low, high])),
            mask,
        })
        .collect()
}

/// `bytes`, which begin at `start` of the stream toward the server or
/// toward the client, with the changes of that direction that land in
/// them applied.
fn changed(changes: &[Change], toward_server: bool, start: usize, bytes: &mut [u8]) {
    for change in changes
        .iter()
        .filter(|change| change.toward_server == toward_server)
    {
        if let Some(byte) = change
            .at
            .checked_sub(start)
            .and_then(|index| bytes.get_mut(index))
        {
            *byte ^= change.mask;
        }
    }
}

/// The client's end of the wire: what it writes changed on the way to the
/// server, what it reads changed on the way from it.
struct Wire<'a> {
    /// The socket to the server, each read and write waiting no longer
    /// than [`WAIT`].
    socket: Uninterrupted<UnixStream>,
    /// The input's changes.
    changes: &'a [Change],
    /// How many bytes went toward the server.
    sent: usize,
    /// How many came from it.
    received: usize,
}

impl Read for Wire<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.socket.read(buffer)?;
        if let Some(read) = buffer.get_mut(..count) {
            changed(self.changes, false, self.received, read);
        }
        self.received += count;
        Ok(count)
    }
}

impl Write for Wire<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut sent = bytes.to_vec();
        changed(self.changes, true, self.sent, &mut sent);
        let count = self.socket.write(&sent)?;
        self.sent += count;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

/// The client and the server speaking over a pair of sockets, the server
/// on a thread of its own, the wire changed as `data` lists.
fn between(ends: &Ends, data: &[u8]) {
    let changes = changes(data);
    let Ok((client, server)) = UnixStream::pair() else {
        return;
    };
    std::thread::scope(|scope| {
        scope.spawn(|| serve(&ends.server, Uninterrupted::new(server, WAIT)));
        talk(
            &ends.client,
            Wire {
                socket: Uninterrupted::new(client, WAIT),
                changes: &changes,
                sent: 0,
                received: 0,
            },
        );
    });
}

/// The server's side: the handshake, the request read and written back,
/// the session closed.
fn serve(server: &NtsServer, socket: Uninterrupted<UnixStream>) {
    let _ = queue_is_empty();
    let Ok(mut stream) = server.accept(socket) else {
        return;
    };
    left_none("the server's handshake");
    let mut request = [0_u8; 64];
    if let Ok(count) = stream.read(&mut request) {
        left_none("the server's read");
        if let Some(request) = request.get(..count)
            && stream.write_all(request).is_ok()
        {
            left_none("the server's write");
        }
    }
    stream.close();
}

/// The client's side: the handshake, the keys exported, the request
/// written, the answer read to the session's end.
fn talk(client: &NtsClient, wire: Wire<'_>) {
    let _ = queue_is_empty();
    let Ok((mut stream, _)) = client.connect(NAME, wire, DATES) else {
        return;
    };
    left_none("the client's handshake");
    let mut keys = [0_u8; 32];
    if stream
        .exported_into(EXPORTER, &[0, 0, 0, 15, 0], &mut keys)
        .is_ok()
    {
        left_none("the export of keys");
    }
    if stream.write_all(REQUEST).is_ok() {
        left_none("the client's write");
        read_to_end(&mut stream);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run_with(prepare, exercise);
}

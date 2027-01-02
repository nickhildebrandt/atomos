// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IDS-23, REQ-IDS-26, REQ-IDS-28, REQ-IDS-32. Technique: fuzz. Oracle: invariant.
//! A flow's application layer as the intrusion detection engine reads it
//! (§7: every parser boundary, the outermost reader fed raw bytes;
//! roadmap M5.258), by `atomos_intrusion_protocols::Application`: its
//! protocol found by its first bytes, then HTTP/1, TLS or DNS read through
//! their one readers. Anybody on a network may send it.
//!
//! The input's first octet says whether the flow is a stream or datagrams
//! and how many pieces each direction's bytes come in; the next two how
//! many of the bytes after them the client sent, the rest the server's.
//! On a stream each direction's bytes come in pieces, the directions taking
//! turns; as datagrams each piece is one datagram. Each reading ends in
//! what was seen, never a panic; its memory stays within the flow's budget
//! and its work within the bytes handed twice, once more for each piece a
//! probe read all it held again, and what each response's codings decoded
//! to; and no buffer of a body is longer than the bound it is kept to.
//!
//! Checksums: none.

use atomos_budget::{Budget, Limits, Resource};
use atomos_intrusion_protocols::buffer::Buffer;
use atomos_intrusion_protocols::detect::Transport;
use atomos_intrusion_protocols::{Application, Bounds, Direction, Output, http};

/// One run: the flow's transport and pieces, the client's bytes, the
/// server's.
fn exercise(data: &[u8]) {
    let Some((&[shape, high, low], rest)) = data.split_first_chunk::<3>() else {
        return;
    };
    let transport = if shape & 0x80 == 0 {
        Transport::Stream
    } else {
        Transport::Datagram
    };
    let pieces = usize::from(shape & 0x07) + 1;
    let length = usize::from(u16::from_be_bytes([high, low])).min(rest.len());
    let (client, server) = rest.split_at(length);
    let limits = Limits {
        bytes: 1 << 20,
        work: 1 << 22,
    };
    let budget = Budget::new(limits);
    let mut application = Application::new(transport, budget.clone(), Bounds::STANDARD);
    let mut out = Output::default();
    let size = |bytes: &[u8]| bytes.len().div_ceil(pieces).max(1);
    let mut to_server = client.chunks(size(client));
    let mut to_client = server.chunks(size(server));
    loop {
        let sent = to_server.next();
        if let Some(piece) = sent {
            application.read(Direction::ToServer, piece, &mut out);
        }
        let answered = to_client.next();
        if let Some(piece) = answered {
            application.read(Direction::ToClient, piece, &mut out);
        }
        assert!(budget.drawn(Resource::Bytes) <= limits.bytes);
        if sent.is_none() && answered.is_none() {
            break;
        }
    }
    application.close(Direction::ToServer, &mut out);
    application.close(Direction::ToClient, &mut out);
    let bodies = out
        .buffers
        .iter()
        .filter(|inspected| inspected.buffer == Buffer::HttpResponseBody)
        .count() as u64;
    let decoded = bodies * http::CODINGS as u64 * Bounds::STANDARD.decoded.expanded_bytes;
    let probed = pieces as u64 * data.len() as u64;
    assert!(budget.drawn(Resource::Work) <= 2 * data.len() as u64 + probed + decoded);
    for inspected in &out.buffers {
        if matches!(
            inspected.buffer,
            Buffer::HttpRequestBody | Buffer::HttpResponseBody | Buffer::FileData
        ) {
            assert!(inspected.bytes.len() <= Bounds::STANDARD.http.content);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

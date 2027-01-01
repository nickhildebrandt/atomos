// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-QUIC-1, REQ-QUIC-3, REQ-QUIC-4, REQ-QUIC-19. Technique: fuzz, property. Oracle: invariant.
//!
//! A link's connection behind its handshake, driven by a peer holding its
//! keys (§7: "A protocol a server keeps state for is driven, not only
//! read"): the two ends of `atomos-quic`'s link transport on its profile,
//! connected in one process on a clock of their own by `harness::Linked`,
//! and a sequence of 1-RTT packets of any frames the input writes, each
//! protected under the live keys of one end and handed to the other's
//! transport. Whatever the frames: no panic; each end holds of what its
//! peer sent no more than its windows' bound (decision 0382 item 7), keeps
//! no more receiving halves than the streams the profile grants, and
//! queues, as each packet leaves its queue, no more retirements of its
//! peer's connection IDs than their bound (RUSTSEC-2026-0339) and the
//! retirements its acknowledgements found lost, which come back into the
//! queue -- those acknowledged raise the bound by none; and an end that
//! closes its connection closes it with a code RFC 9000 section 20.1
//! lists, never `INTERNAL_ERROR`.
//!
//! The input: its first byte's bit 0 has the answering end's application
//! read its streams as the data comes rather than in order, bit 1 the
//! starting end's, and bit 2 hands every record on as a datagram as it
//! came; then records, each a byte -- bit 0 the end that receives, the
//! starting end where set; bit 1 whether that end's application reads its
//! streams after; bits 2 to 7 the time that passes before, in steps of 20
//! ms -- two bytes of length, big-endian, and the frames, cut to what
//! remains. At most 256 records are read.
//!
//! Checksums: the AEAD tag of the 1-RTT packet protection, under keys the
//! handshake derives, which the receiving end checks before it reads a
//! frame, applied by `sealed` under the live keys of the sending end
//! (`atomos-quic`'s `harness`, behind its feature `harness`, one its
//! manifest lists as `fuzzing-only`, C-CRYPTO-3): every mutation of the
//! frames reaches the connection's state; with bit 2 of the first byte the
//! records are handed on unchanged, so that the check itself stays fuzzed.

use std::time::Duration;

use atomos_quic::Lost;
use atomos_quic::harness::{Linked, Role, named};

/// The most records one input runs, so that no input runs longer than a
/// few hundred packets take.
const RECORDS: usize = 256;

/// `frames` in a 1-RTT packet protected under the keys of the end other
/// than `to`, handed to `to`: the layer applied as a peer holding the keys
/// applies it.
fn sealed(linked: &mut Linked, to: Role, frames: &[u8]) {
    linked.deliver(to, frames);
}

/// Holds both ends to the invariants: within their bounds, and closed by
/// themselves only with a code RFC 9000 names.
fn held(linked: &Linked) {
    for role in [Role::Answering, Role::Starting] {
        let held = linked.held(role);
        assert!(held.within(), "{role:?} holds past its bounds: {held:?}");
        if let Some(Lost::TransportError(error)) = linked.lost(role) {
            assert!(named(error.code), "{role:?} closed with {:?}", error.code);
        }
    }
}

fn exercise(data: &[u8]) {
    let Some((&modes, mut rest)) = data.split_first() else {
        return;
    };
    let mut linked = Linked::connected(0).expect("the link's two ends connect");
    if modes & 0x01 != 0 {
        linked.read_unordered(Role::Answering);
    }
    if modes & 0x02 != 0 {
        linked.read_unordered(Role::Starting);
    }
    let raw = modes & 0x04 != 0;
    for _ in 0..RECORDS {
        let Some((&record, after)) = rest.split_first() else {
            break;
        };
        let Some((length, after)) = after.split_first_chunk::<2>() else {
            break;
        };
        let length = usize::from(u16::from_be_bytes(*length)).min(after.len());
        let (frames, after) = after.split_at(length);
        rest = after;
        let to = if record & 0x01 == 0 {
            Role::Answering
        } else {
            Role::Starting
        };
        linked.wait(Duration::from_millis(20 * u64::from(record >> 2)));
        if raw {
            linked.receive(to, frames);
        } else {
            sealed(&mut linked, to, frames);
        }
        if record & 0x02 != 0 {
            linked.read(to);
        }
        held(&linked);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

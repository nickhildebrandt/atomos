// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TPM-40. Technique: property. Oracle: relation.
//! A TPM's answers as atomos's own transmission interface reads them off
//! the kernel's resource manager (the brief tpmtransport): a message of TPM
//! 2.0, framed by its header's size (TPM 2.0 Part 1, section 18), read by
//! `atomos_tss2::transport::read` before the ESAPI sees a byte of it. A
//! TPM on the machine's bus can be replaced or listened to (decision
//! 0333's attacker), so whatever answers in its place may send it.
//!
//! The reading ends in a message or a named fault, never a panic; a
//! message is what the bytes began with, its size as its header says it,
//! bounded by the most a response may be before it is believed; no byte is
//! asked of the device past it; and the answer is the same whether the
//! bytes come whole or in reads of the length the first byte says.
//!
//! Checksums: none.

use atomos_tss2::transport::{Message, read};

/// A device whose answer is `bytes`, handed on in reads of at most `piece`
/// bytes; and how many it handed.
struct Device<'a> {
    bytes: &'a [u8],
    piece: usize,
    handed: usize,
}

impl std::io::Read for Device<'_> {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        let left = &self.bytes[self.handed..];
        let count = left.len().min(into.len()).min(self.piece);
        into[..count].copy_from_slice(&left[..count]);
        self.handed += count;
        Ok(count)
    }
}

/// What the transport reads of `bytes` in reads of `piece`, said, and how
/// many bytes it took.
fn taken(bytes: &[u8], piece: usize) -> (Result<Vec<u8>, String>, usize) {
    let mut device = Device {
        bytes,
        piece,
        handed: 0,
    };
    let read = read(&mut device).map_err(|fault| fault.to_string());
    (read, device.handed)
}

/// One run: the first byte says how long each read is (it, plus one); the
/// rest is the device's answer.
fn exercise(data: &[u8]) {
    let Some((&first, bytes)) = data.split_first() else {
        return;
    };
    let piece = usize::from(first) + 1;
    let (whole, taken_whole) = taken(bytes, usize::MAX);
    let (pieces, taken) = taken(bytes, piece);
    assert_eq!(pieces, whole, "in reads of {piece}");
    assert_eq!(taken, taken_whole, "in reads of {piece}");
    if let Ok(message) = whole {
        assert!((10..=Message::MOST).contains(&message.len()));
        assert_eq!(message, bytes[..taken], "what the bytes began with");
        let size = u32::from_be_bytes([message[2], message[3], message[4], message[5]]);
        assert_eq!(usize::try_from(size).ok(), Some(message.len()), "its size");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

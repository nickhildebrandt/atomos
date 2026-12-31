// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TEST-895. Technique: fuzz. Oracle: invariant.
//!
//! What a test machine's probe hands the test on its port, as the test
//! harness reads it (`atomos_testkit_machines::qemu::probe_data`, §7: every parser
//! boundary): pieces one after another, each a line `<name> <length>
//! <SHA-256>` and then its bytes, every piece taken whole, or the first
//! that is not, refused, naming it.
//!
//! The input is the port's file, as QEMU wrote it. Nothing panics. Data
//! that reads is read the same again; with one byte after it, or its last
//! byte taken away, it never reads as the same pieces: a byte planted or
//! missing is never taken. Its seeds are two pieces, one of them empty, a
//! piece whose bytes hold line ends, and a piece cut short.
//!
//! Checksums: the SHA-256 each piece's line says of its bytes; recomputed
//! by `recomputed`, the input also read unchanged.

use atomos_testkit_machines::qemu::probe_data::read;

/// One run: the input read as it is and with each piece's digest made the
/// digest of the bytes its length names.
fn exercise(data: &[u8]) {
    held(data);
    held(&recomputed(data));
}

/// `data` read, and where it reads, read the same again, and not so with
/// a byte after it or its last byte gone.
fn held(data: &[u8]) {
    let Ok(pieces) = read(data) else {
        return;
    };
    assert_eq!(read(data).ok(), Some(pieces.clone()), "read again");
    let mut planted = data.to_vec();
    planted.push(b'\n');
    assert_ne!(read(&planted).ok(), Some(pieces.clone()), "a byte after it");
    if let Some((_, without)) = data.split_last() {
        assert_ne!(read(without).ok(), Some(pieces), "its last byte gone");
    }
}

/// `data` with the digest in every line of a piece -- three words, its
/// length a decimal number the bytes after it hold -- the SHA-256 of those
/// bytes: what a probe that sent them would have written.
fn recomputed(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut rest = data;
    while let Some(end) = rest.iter().position(|byte| *byte == b'\n') {
        let (line, after) = rest.split_at(end);
        let after = after.get(1..).unwrap_or_default();
        let words: Vec<&[u8]> = line.split(|byte| *byte == b' ').collect();
        let piece = match words.as_slice() {
            [name, length, _] => std::str::from_utf8(length)
                .ok()
                .and_then(|written| written.parse::<usize>().ok())
                .filter(|count| *count <= after.len())
                .map(|count| (name, length, count)),
            _ => None,
        };
        let Some((name, length, count)) = piece else {
            out.extend_from_slice(line);
            out.push(b'\n');
            rest = after;
            continue;
        };
        let (bytes, next) = after.split_at(count);
        let digest = atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes));
        let space = b" ".as_slice();
        for part in [
            *name,
            space,
            *length,
            space,
            digest.as_bytes(),
            b"\n".as_slice(),
        ] {
            out.extend_from_slice(part);
        }
        out.extend_from_slice(bytes);
        rest = next;
    }
    out.extend_from_slice(rest);
    out
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

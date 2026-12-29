// SPDX-License-Identifier: Apache-2.0

//! Where a response a scanner sends over IPP over USB ends (decision 0305,
//! roadmap M22.95): the bytes of an interface, as the one client's driver
//! reads them over a link -- stray bytes before the status line passed
//! over, the head read by atomos-http's one reader of heads within its
//! limits, the body to its length or its last chunk by atomos-http's
//! client machine, never a byte asked of the interface past the answer's
//! end. The device writes every byte of them, in transfers of any length.
//!
//! The stray bytes are passed over within 64 KiB. The status, body or
//! failure, and the bytes taken off the interface, are the same whether
//! they come whole or in transfers of the length the first byte says. The
//! device is the scanner on the interface, or whatever device answers in
//! its place.
//!
//! Its seed `bare-return-before-a-line-feed` is the first campaign's crash
//! minimised (2026-12-29): a chunk's line `0\rd\n` after a chunk of data,
//! whose receive asks for the line with it -- refused for its line feed
//! alone whole, and for its carriage return alone in transfers of four,
//! which atomos-http now refuses alike, for the fault its first bytes
//! show.
//!
//! Checksums: none.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use atomos_http_agent::{Bound, Client, Link, Links, policy};

/// An interface whose device has written `bytes`, handed on in transfers
/// of at most `transfer` bytes, and nothing after them: a device that has
/// nothing more to say, said at once as a time run out.
struct Interface {
    bytes: Vec<u8>,
    transfer: usize,
    taken: Arc<AtomicUsize>,
}

impl Link for Interface {
    fn send(&mut self, _: &[u8], _: Option<Instant>) -> std::io::Result<()> {
        Ok(())
    }

    fn receive(&mut self, buffer: &mut [u8], _: Option<Instant>) -> std::io::Result<usize> {
        // Ordering: Relaxed -- the count is the run's own, read once the
        // client and its links went.
        let at = self.taken.load(Ordering::Relaxed);
        let left = self.bytes.get(at..).unwrap_or_default();
        if left.is_empty() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        let came = left.len().min(buffer.len()).min(self.transfer);
        buffer[..came].copy_from_slice(&left[..came]);
        // Ordering: Relaxed -- as the load above: the count is the run's own, read once the
        // client and its links went.
        self.taken.store(at + came, Ordering::Relaxed);
        Ok(came)
    }

    fn reset(&mut self, _: Option<Instant>) -> std::io::Result<()> {
        Ok(())
    }
}

/// What a client over an interface that writes `bytes` in transfers of
/// `transfer` reads for a `GET`, or a `HEAD` where `head` says so: the
/// status and the body, or the failure said; and how many bytes of the
/// interface the answer took.
fn read(bytes: &[u8], transfer: usize, head: bool) -> (Result<(u16, Vec<u8>), String>, usize) {
    let taken = Arc::new(AtomicUsize::new(0));
    let interface = Interface {
        bytes: bytes.to_vec(),
        transfer,
        taken: Arc::clone(&taken),
    };
    let client = Client::over(
        policy::LINKED_SCANNER,
        Links::new(vec![Box::new(interface)], None),
    );
    let bound = Bound::new(1 << 16, Duration::from_secs(5));
    let address = "http://localhost/eSCL/ScannerStatus";
    let asked = if head {
        client.head(address).call(bound)
    } else {
        client.get(address).call(bound)
    };
    let read = asked
        .map_err(|failure| atomos_error::said(&failure))
        .and_then(|answer| {
            let status = answer.status();
            let body = answer
                .read()
                .map_err(|unread| atomos_error::said(&unread))?;
            Ok((status, body))
        });
    // Ordering: Relaxed -- read on the thread that made every receive.
    let count = taken.load(Ordering::Relaxed);
    (read, count)
}

/// One run: the first byte says whether the request was a `HEAD` (its
/// lowest bit) and how long each transfer is (the rest of it, plus one);
/// the rest is the interface's bytes. Taken in those transfers, the
/// response is what it is taken whole: the same status and body or the
/// same failure, and the same bytes taken off the interface -- none past
/// the answer's end, however long a transfer is.
fn exercise(data: &[u8]) {
    let Some((&first, bytes)) = data.split_first() else {
        return;
    };
    let head = first & 1 == 1;
    let transfer = usize::from(first >> 1) + 1;
    let (whole, taken_whole) = read(bytes, usize::MAX, head);
    let (pieces, taken) = read(bytes, transfer, head);
    assert_eq!(pieces, whole, "in transfers of {transfer}");
    if whole.is_ok() {
        assert_eq!(taken, taken_whole, "in transfers of {transfer}");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

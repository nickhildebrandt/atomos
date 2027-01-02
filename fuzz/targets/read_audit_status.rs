// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NETLINK-3, REQ-NETLINK-4. Technique: property. Oracle: invariant.
//!
//! What testd reads of the kernel's audit status (§7: every parser
//! boundary, roadmap M4.97): a datagram of the answer to `AUDIT_GET`, raw
//! bytes, as `atomos_netlink::audit` frames and reads it -- the status, a
//! refusal, or nothing of it.
//!
//! What reads is a status only from a datagram that holds a netlink header
//! and the status's fields within the bytes received, each field the
//! input's own, and a refusal only as an errno; a frame whose length is
//! none -- past the datagram, or within its own header -- refuses the
//! datagram, where the reader archreview-r113 measured aborted on both
//! (the seeds `archreview-r113-*`).
//!
//! Checksums: none.

use atomos_netlink::audit::{self, Status};
use atomos_netlink::{Error, Requests};

/// The bytes of a netlink header.
const HEADER: usize = 16;

/// The bytes of `struct audit_status` the reader reads: `mask` and the
/// seven fields after it.
const FIELDS: usize = 32;

/// One run: read the input as a datagram of the answer to a socket's first
/// request, the status request the seeds answer.
fn exercise(data: &[u8]) {
    let mut requests = Requests::default();
    let request = audit::request(&mut requests);
    let read = audit::read(&mut request.answer(), data);
    // A first frame whose stated length is below its header or past the
    // bytes received refuses the datagram, with its own error.
    if let Some(stated) = data.first_chunk::<4>() {
        let stated = usize::try_from(u32::from_ne_bytes(*stated)).unwrap_or(usize::MAX);
        if stated < HEADER || stated > data.len() {
            assert!(matches!(read, Err(Error::Undecodable)), "{read:?}");
        }
    }
    match read {
        Ok(Some(status)) => {
            assert!(data.len() >= HEADER + FIELDS);
            let Status {
                enabled,
                failure,
                pid,
                rate_limit,
                backlog_limit,
                lost,
                backlog,
            } = status;
            for field in [
                enabled,
                failure,
                pid,
                rate_limit,
                backlog_limit,
                lost,
                backlog,
            ] {
                let bytes = field.to_ne_bytes();
                assert!(data.windows(bytes.len()).any(|window| window == bytes));
            }
        }
        Ok(None) => {}
        Err(error) => assert!(
            matches!(error, Error::Undecodable)
                || error
                    .errno()
                    .is_some_and(|errno| (1..=4095).contains(&errno))
        ),
    }
}

fn main() {
    atomos_fuzz::run(exercise);
}

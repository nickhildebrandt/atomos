// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TIME-253. Technique: fuzz. Oracle: invariant.
//!
//! A resolver's answer to the time service's query for a server's
//! addresses, asked with checking disabled (decision 0207): whatever came
//! back over UDP or TCP, read as a message by `atomos-dns`'s one reader
//! (decision 0271) and then against the query asked.
//!
//! Checksums: none.

use atomos_time::lookup::{Family, query, read};

/// One run: the bytes as the answer.
fn exercise(data: &[u8]) {
    let Ok(asked) = query("nts.example", Family::Ipv4, 0x1234) else {
        return;
    };
    let Ok(answer) = atomos_dns::message::read(data) else {
        return;
    };
    match read(&answer, &asked) {
        Ok(addresses) => {
            let _ = addresses.len();
        }
        Err(unreadable) => {
            let _ = unreadable.to_string();
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

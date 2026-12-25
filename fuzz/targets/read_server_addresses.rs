// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TIME-253. Technique: fuzz. Oracle: invariant.
//!
//! A resolver's answer to the time service's query for a server's
//! addresses, asked with checking disabled (decision 0207): whatever came
//! back over UDP or TCP, read against the query asked by `atomos-dns`'s
//! reader of a message (decision 0271).

use atomos_time::lookup::{Family, query, read};

/// One run: the bytes as the answer.
fn exercise(data: &[u8]) {
    let Ok(asked) = query("nts.example", Family::Ipv4, 0x1234) else {
        return;
    };
    match read(data, &asked) {
        Ok(addresses) => {
            let _ = addresses.len();
        }
        Err(unreadable) => {
            let _ = unreadable.to_string();
        }
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_server_addresses: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

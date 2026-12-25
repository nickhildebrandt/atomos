// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NETLINK-25. Technique: property. Oracle: invariant.
//!
//! What the Network Manager reads of `nf_tables` before its first link goes
//! up (§7: every parser boundary, decision 0360): a datagram of the
//! kernel's answer to a dump of the tables, as `atomos_netlink` frames and
//! reads it -- each message's `nfgenmsg` and the table's attributes in
//! network byte order.
//!
//! What reads is tables each of a family the kernel numbers, named by
//! bytes the input held.

use atomos_netlink::Requests;
use atomos_netlink::nftables::{NfTables, TableFamily, Tables};

/// The headers and attributes a table's message has at least: netlink's
/// header, `nfgenmsg`, a name and three numbers.
const LEAST: usize = 16 + 4 + 4 + 3 * 8;

/// One run: read the input as a datagram of the answer to a socket's first
/// request -- the dump of the tables, which the seeds' messages answer.
fn exercise(data: &[u8]) {
    let mut answer = Requests::default().framed(Tables, 0).answer();
    let mut said: Vec<NfTables> = Vec::new();
    if answer.read(data, |message| said.push(message)).is_err() {
        return;
    }
    assert!(said.len() * LEAST <= data.len());
    for NfTables::Table(table) in &said {
        let name = table.name.as_bytes();
        assert!(name.is_empty() || data.windows(name.len()).any(|bytes| bytes == name));
        // The family is one of the numbers a table's family has.
        let numbers = [1, 2, 3, 5, 7, 10];
        assert!(
            numbers
                .into_iter()
                .filter_map(TableFamily::of)
                .any(|family| family == table.family)
        );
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
        eprintln!("read_nftables_table: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

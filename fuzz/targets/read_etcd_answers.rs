// SPDX-License-Identifier: Apache-2.0

//! What a server reads of its cluster's etcd before the updater restarts
//! it or the test daemon takes its voter (§7: every parser boundary;
//! decision 0148, amended 2026-12-26): its member list as its JSON gateway
//! answers it, the other members its metrics say its raft streams reach,
//! a lease granted and what a transaction came to; and, for a change of
//! the voter set, every member with its addresses and a member's status. The answers are a
//! member's, which anything that holds the cluster's authority may stand
//! for; the reading ends in what it read or a refusal, never a panic.
//!
//! Checksums: none.

use atomos_etcd::answers;

/// One run: the bytes as an answer of etcd's, which its gateway writes as
/// UTF-8 -- read as a member list, a member's metrics, a lease, a
/// transaction's answer, the members with their addresses and a status.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = answers::members(text);
    let _ = answers::active(text);
    let _ = answers::lease(text);
    let _ = answers::transacted(text);
    let _ = answers::listed(text);
    let _ = answers::status(text);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

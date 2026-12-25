// SPDX-License-Identifier: Apache-2.0

//! What `atomos-node cluster-authorities` reads of the vault's entry of a
//! cluster's authorities before it writes them where k3s finds them (§7:
//! every parser boundary; decision 0148): its token, each `file` line and the PEM after
//! it, a certificate held to its own signature, a key to P-384 and to its
//! certificate. Whoever holds the project's vault writes the entry; the
//! reading ends in the authorities or in an error, and what it reads is
//! written back as it was read.
//!
//! Checksums: the SHA-256 of the servers' authority's certificate, its PEM
//! as the entry holds it, which the token in k3s's secure form names.

use atomos_vault::authority::Cluster;

/// One run: the bytes as the entry.
fn exercise(data: &[u8]) {
    if let Ok(cluster) = Cluster::read(data) {
        let entry = cluster.entry();
        let again = Cluster::read(entry.expose_secret());
        assert!(again.is_ok(), "an entry written is read back");
        let _ = cluster.servers();
        let _ = cluster.token();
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
        eprintln!("read_cluster_authorities: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

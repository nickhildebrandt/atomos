// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-VAULT-74, REQ-VAULT-67. Technique: syntax, property. Oracle: relation, invariant.
//!
//! The keyring's table of credentials, a file of it under
//! `/etc/atomos/credentials.d`, as the keyring reads each at its start
//! (§7: every parser boundary; Q-115, Q-128, decision 0128): a line for
//! each grant -- `give`, `keep`, `issue`, `peer` or `pool` -- its fields
//! apart by tabs, beside comments and empty lines for a person. The build's
//! modules write it; a line the keyring would not take is a fault, so the
//! whole file is refused at its first such line.
//!
//! A table read is held to what it was read from: written again as the
//! modules write it, one line a grant, it says exactly the grant lines the
//! input said, each as often -- none lost, none changed, none made, none
//! taken twice but a `keep`, which grants nothing more said again -- and
//! reads back as itself; a refusal names the file and a line the text has.
//! Its seeds are the tables the modules' goldens hold, as the build writes
//! them, a `peer` line as Kea writes it, one with the line ends of another
//! system, and one refused line of each kind of refusal the reader says.
//!
//! Checksums: none.

use atomos_keyring::credentials::{ISSUED, POOL_KEY, Table};

/// The name the input is read under, which a refusal says.
const FILE: &str = "input";

/// The unit and the credential `table` gives as `entry`: each entry a
/// certificate the keyring issues names -- its own, its key's, its pair's
/// authority's -- is given to one unit under one credential.
fn given_as<'a>(table: &'a Table, entry: &str) -> (&'a str, &'a str) {
    let mut given = table
        .credentials_given()
        .filter(|&(_, _, is)| is == entry)
        .map(|(unit, credential, _)| (unit, credential));
    let first = given.next().expect("an issued entry is given");
    assert_eq!(given.next(), None, "an issued entry given twice");
    first
}

/// The table's lines as the modules write them, one for each grant, in
/// order: `give`, `pool` and `keep` from what is given and kept, `issue`
/// and `peer` from the certificates the keyring issues.
fn written(table: &Table) -> Vec<String> {
    let mut lines = Vec::new();
    for (unit, credential, entry) in table.credentials_given() {
        if let Some(pool) = entry.strip_prefix(POOL_KEY) {
            lines.push(format!("pool\t{unit}\t{credential}\t{pool}"));
        } else if !entry.starts_with(ISSUED) {
            lines.push(format!("give\t{unit}\t{credential}\t{entry}"));
        }
    }
    for (unit, entry) in table.entries_kept() {
        lines.push(format!("keep\t{unit}\t{entry}"));
    }
    for server in table.servers() {
        let (unit, certificate) = given_as(table, server.certificate);
        let (of, key) = given_as(table, &server.key);
        assert_eq!(of, unit, "a server's key given to another unit");
        lines.push(format!(
            "issue\t{unit}\t{certificate}\t{key}\t{}\t{}",
            server.issuing,
            server.names.join(",")
        ));
    }
    for peer in table.peers() {
        let (unit, certificate) = given_as(table, peer.certificate);
        assert_eq!(
            unit, peer.unit,
            "a pair member's certificate given to another unit"
        );
        let [key, anchor] = [&peer.key, &peer.anchor].map(|entry| {
            let (of, credential) = given_as(table, entry);
            assert_eq!(
                of, unit,
                "a pair member's key or anchor given to another unit"
            );
            credential
        });
        lines.push(format!(
            "peer\t{unit}\t{certificate}\t{key}\t{anchor}\t{}\t{}",
            peer.authority,
            peer.names.join(",")
        ));
    }
    lines.sort_unstable();
    lines
}

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut table = Table::default();
    match table.read(FILE, text) {
        Ok(()) => {
            let mut said: Vec<&str> = text
                .lines()
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .collect();
            said.sort_unstable();
            // A `keep` said again grants nothing more; any other grant
            // line said twice is one the reader must have refused.
            said.dedup_by(|line, before| line == before && line.starts_with("keep\t"));
            let lines = written(&table);
            assert_eq!(
                lines, said,
                "a table that, written again, says other grants than it was read from"
            );
            let mut again = Table::default();
            let read = again.read(FILE, &lines.join("\n"));
            assert!(read.is_ok(), "a table written again refused: {read:?}");
            assert_eq!(again, table, "a table that reads otherwise written again");
        }
        Err(malformed) => {
            assert_eq!(malformed.file, FILE);
            assert!(
                (1..=text.lines().count()).contains(&malformed.line),
                "a refusal at a line the table does not have: {malformed}"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

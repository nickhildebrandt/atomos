// SPDX-License-Identifier: Apache-2.0

//! The table of which of NetworkManager's secrets are which entries of the
//! vault, `/etc/atomos/secrets`, as the keyring reads it once the vault is
//! open (§7: every parser boundary; decision 0032): a line for each secret
//! a profile leaves to an agent, its uuid, network, setting, key and entry
//! apart by tabs. The build writes it, and a line it would not write is a
//! fault, so the whole table is refused at its first such line.
//!
//! A table read is held to what its type promises: each secret's key the
//! one NetworkManager asks its setting by, and the table written again by
//! its one writer, `atomos_settings::secrets::written`, which the
//! profiles' maker writes it with and which holds what it writes to this
//! reader, neither refused nor read as another table; a refusal names
//! a line the text has. Its seeds are a
//! table of each of the three settings with its header, a uuid in upper
//! case, a secret listed twice, a line of four fields, and the empty table.
//!
//! Checksums: none.

use atomos_settings::secrets::{Left, Row, Table, read, written};

/// The settings and keys a profile leaves to an agent, as decision 0032 and
/// the module say them: a PPPoE password, a WLAN's passphrase, a
/// `WireGuard` access's private key -- the oracle, written apart from the
/// reader's own list.
const LEFT_TO_AN_AGENT: [(&str, &str); 3] = [
    ("pppoe", "password"),
    ("802-11-wireless-security", "psk"),
    ("wireguard", "private-key"),
];

/// The table's rows, as the profiles' maker hands them to the writer: each
/// secret by the setting it is left to an agent in.
fn rows(table: &Table) -> Vec<Row<'_>> {
    table
        .iter()
        .map(|((uuid, setting), secret)| {
            let left = Left::named(setting).expect("a setting a profile leaves to an agent");
            Row {
                uuid,
                left,
                network: &secret.network,
                entry: &secret.entry,
            }
        })
        .collect()
}

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match read(text) {
        Ok(table) => {
            for ((_, setting), secret) in &table {
                assert!(
                    LEFT_TO_AN_AGENT.contains(&(setting.as_str(), secret.key)),
                    "a secret NetworkManager does not leave to an agent"
                );
            }
            let again = written("fuzz", &rows(&table))
                .ok()
                .and_then(|text| read(&text).ok());
            assert_eq!(
                again,
                Some(table),
                "a table read that is refused or reads otherwise written again"
            );
        }
        Err(malformed) => {
            assert!(
                (1..=text.lines().count()).contains(&malformed.line()),
                "a refusal at a line the table does not have: {malformed}"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

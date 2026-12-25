// SPDX-License-Identifier: Apache-2.0

//! The table of which of NetworkManager's secrets are which entries of the
//! vault, `/etc/atomos/secrets`, as the keyring reads it once the vault is
//! open (§7: every parser boundary; decision 0032): a line for each secret
//! a profile leaves to an agent, its uuid, network, setting, key and entry
//! apart by tabs. The build writes it, and a line it would not write is a
//! fault, so the whole table is refused at its first such line.
//!
//! A table read is held to what its type promises: each secret's key the
//! one NetworkManager asks its setting by, and every secret written again
//! as the profiles' maker writes it (`atomos-settings`' `profiles`) read as
//! the same table; a refusal names a line the text has. Its seeds are a
//! table of each of the three settings with its header, a uuid in upper
//! case, a secret listed twice, a line of four fields, and the empty table.
//!
//! Checksums: none.

use atomos_keyring::secrets::{Table, read};

/// The settings and keys a profile leaves to an agent, as decision 0032 and
/// the module say them: a PPPoE password, a WLAN's passphrase, a
/// `WireGuard` access's private key -- the oracle, written apart from the
/// reader's own list.
const LEFT_TO_AN_AGENT: [(&str, &str); 3] = [
    ("pppoe", "password"),
    ("802-11-wireless-security", "psk"),
    ("wireguard", "private-key"),
];

/// The table's lines as the profiles' maker writes them.
fn written(table: &Table) -> String {
    table
        .iter()
        .map(|((uuid, setting), secret)| {
            format!(
                "{uuid}\t{}\t{setting}\t{}\t{}\n",
                secret.network, secret.key, secret.entry
            )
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
            assert_eq!(
                read(&written(&table)).ok(),
                Some(table),
                "a table that reads otherwise written again"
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

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("read_secret_table: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

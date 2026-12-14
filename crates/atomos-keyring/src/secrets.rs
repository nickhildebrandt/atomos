// SPDX-License-Identifier: Apache-2.0

//! Which of NetworkManager's secrets are which entries of the vault: the table
//! made with the machine's profiles (decision 0032), read once the vault is
//! open.
//!
//! A line for each secret a profile leaves to an agent: the profile's uuid,
//! the network's name, the setting and key NetworkManager asks by, and the
//! entry -- names, all of them, never a secret. The build or the installer
//! wrote it, so a line that is not one they write is a fault, and no part of
//! the table is answered from.

use std::collections::BTreeMap;

/// Where the profiles' maker writes it, beside the profiles.
pub const TABLE: &str = "/etc/atomos/secrets";

/// The settings and keys a profile leaves to an agent, by NetworkManager's
/// names: a PPPoE password, a WLAN's passphrase, a `WireGuard` access's
/// private key.
const LEFT_TO_AN_AGENT: [(&str, &str); 3] = [
    ("pppoe", "password"),
    ("802-11-wireless-security", "psk"),
    ("wireguard", "private-key"),
];

/// One secret NetworkManager may ask for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Secret {
    /// The network it is the secret of: what the journal says it gave.
    pub network: String,
    /// The key it is under, in its setting.
    pub key: &'static str,
    /// The vault entry it is.
    pub entry: String,
}

/// The table: each secret by its profile's uuid and its setting.
pub type Table = BTreeMap<(String, String), Secret>;

/// Why the table is not one the profiles' maker writes.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("line {line} of {TABLE} is not one the profiles are made with: {why}")]
pub struct Malformed {
    line: usize,
    why: &'static str,
}

/// The table, from its text.
///
/// # Errors
///
/// [`Malformed`], at the first line that is not a uuid, a network, a setting
/// and key left to an agent, and an entry's name, each once.
pub fn read(text: &str) -> Result<Table, Malformed> {
    let mut table = Table::new();
    for (index, line) in text.lines().enumerate() {
        let malformed = |why| Malformed {
            line: index + 1,
            why,
        };
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let [uuid, network, setting, key, entry] = fields[..] else {
            return Err(malformed("five fields, apart by tabs"));
        };
        if !is_uuid(uuid) {
            return Err(malformed("a uuid first"));
        }
        if network.is_empty() || network.chars().any(char::is_whitespace) {
            return Err(malformed("a network's name second"));
        }
        let Some(&(_, key)) = LEFT_TO_AN_AGENT
            .iter()
            .find(|&&(known, known_key)| known == setting && known_key == key)
        else {
            return Err(malformed(
                "a setting and its key that a profile leaves to an agent",
            ));
        };
        if atomos_vault::usable_name(entry).is_err() {
            return Err(malformed("an entry's name last"));
        }
        let secret = Secret {
            network: network.to_owned(),
            key,
            entry: entry.to_owned(),
        };
        if table
            .insert((uuid.to_owned(), setting.to_owned()), secret)
            .is_some()
        {
            return Err(malformed("a secret listed once"));
        }
    }
    Ok(table)
}

/// Whether `text` is a uuid as the profiles' maker writes one: lower-case
/// hexadecimal, eight, four, four, four and twelve.
fn is_uuid(text: &str) -> bool {
    let groups: Vec<&str> = text.split('-').collect();
    groups.iter().map(|group| group.len()).eq([8, 4, 4, 4, 12])
        && groups.iter().all(|group| {
            group
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

#[cfg(test)]
mod tests {
    use super::{Secret, read};

    const UUID: &str = "0f4e3c2a-1b2c-8d3e-9f40-112233445566";

    #[test]
    fn a_table_gives_each_secret_by_its_profile_and_setting() {
        let table = read(&format!(
            "# Written by atomos for gateway.\n\
             {UUID}\texternal\tpppoe\tpassword\tisp\n\
             \n\
             0f4e3c2a-1b2c-8d3e-9f40-aabbccddeeff\tguests\t802-11-wireless-security\tpsk\twlan\n\
             0f4e3c2a-1b2c-8d3e-9f40-ffeeddccbbaa\tvpn\twireguard\tprivate-key\twireguard_vpn\n"
        ))
        .unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(table.len(), 3);
        assert_eq!(
            table.get(&(
                "0f4e3c2a-1b2c-8d3e-9f40-ffeeddccbbaa".to_owned(),
                "wireguard".to_owned()
            )),
            Some(&Secret {
                network: "vpn".to_owned(),
                key: "private-key",
                entry: "wireguard_vpn".to_owned(),
            })
        );
        assert_eq!(
            table.get(&(UUID.to_owned(), "pppoe".to_owned())),
            Some(&Secret {
                network: "external".to_owned(),
                key: "password",
                entry: "isp".to_owned(),
            })
        );
        assert!(read("").unwrap_or_else(|why| panic!("{why}")).is_empty());
    }

    #[test]
    fn a_line_the_profiles_maker_would_not_write_is_refused_with_its_number() {
        for (text, why) in [
            (format!("{UUID}\texternal\tpppoe\tpassword"), "five fields"),
            (format!("{UUID} external pppoe password isp"), "five fields"),
            (
                format!("{UUID}\texternal\tpppoe\tpassword\tisp\textra"),
                "five fields",
            ),
            (
                "not-a-uuid\texternal\tpppoe\tpassword\tisp".to_owned(),
                "a uuid",
            ),
            (
                format!("{}\texternal\tpppoe\tpassword\tisp", UUID.to_uppercase()),
                "a uuid",
            ),
            (
                format!("{UUID}\t\tpppoe\tpassword\tisp"),
                "a network's name",
            ),
            (
                format!("{UUID}\tex ternal\tpppoe\tpassword\tisp"),
                "a network's name",
            ),
            (
                format!("{UUID}\texternal\tpppoe\tusername\tisp"),
                "leaves to an agent",
            ),
            (
                format!("{UUID}\texternal\t802-1x\tpassword\tisp"),
                "leaves to an agent",
            ),
            (
                format!("{UUID}\texternal\tpppoe\tpsk\tisp"),
                "leaves to an agent",
            ),
            (
                format!("{UUID}\texternal\tpppoe\tpassword\t"),
                "an entry's name",
            ),
            (
                format!(
                    "{UUID}\texternal\tpppoe\tpassword\tisp\n{UUID}\tother\tpppoe\tpassword\tisp2"
                ),
                "listed once",
            ),
        ] {
            let error = read(&text).expect_err(&text);
            assert!(
                error.to_string().contains(why),
                "{text:?}: {}",
                atomos_journal::said(&error)
            );
        }
        let error = read(&format!("# a remark\n\n{UUID}\tx")).expect_err("a short line");
        assert!(
            error.to_string().starts_with("line 3 of "),
            "{}",
            atomos_journal::said(&error)
        );
    }

    proptest::proptest! {
        /// Whatever the table holds, it is read or refused at a line.
        #[test]
        fn any_table_is_read_or_refused(text in "(([0-9a-f-]{0,40}|[^\n]{0,20})\t?){0,6}(\n[^\n]{0,60}){0,4}") {
            let _ = read(&text);
        }
    }
}

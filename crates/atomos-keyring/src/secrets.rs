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
/// private key -- and, beside these, each foreign peer's preshared key
/// ([`PEER`], [`PRESHARED`]).
const LEFT_TO_AN_AGENT: [(&str, &str); 3] = [
    ("pppoe", "password"),
    ("802-11-wireless-security", "psk"),
    ("wireguard", "private-key"),
];

/// How NetworkManager names a `WireGuard` peer's setting in a profile, its
/// public key after it: where a foreign device's preshared key is
/// (decision 0066), which NetworkManager asks for with the access's
/// private key, in the `wireguard` setting's `peers`.
pub const PEER: &str = "wireguard-peer.";

/// The key a peer's preshared key is under, in its setting.
pub const PRESHARED: &str = "preshared-key";

/// The public key of the peer whose setting `setting` is, where it is a
/// `WireGuard` peer's: 44 characters of base64, the last `=`, as
/// NetworkManager's keyfile writes it.
#[must_use]
pub fn peer_of(setting: &str) -> Option<&str> {
    setting.strip_prefix(PEER).filter(|public| {
        public.len() == 44
            && public.ends_with('=')
            && public[..43]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    })
}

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

atomos_error::error! {
    /// Why the table is not one the profiles' maker writes.
    #[error("line {line} of {TABLE} is not one the profiles are made with: {why}")]
    #[derive(Debug, PartialEq, Eq)]
    pub struct Malformed {
        line: usize,
        why: &'static str,
    }
}

impl Malformed {
    /// The number of the line refused, from one.
    #[must_use]
    pub fn line(&self) -> usize {
        self.line
    }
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
        let Some(key) = LEFT_TO_AN_AGENT
            .iter()
            .find(|&&(known, known_key)| known == setting && known_key == key)
            .map(|&(_, key)| key)
            .or_else(|| (peer_of(setting).is_some() && key == PRESHARED).then_some(PRESHARED))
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

    /// A peer's public key, with a slash and a plus in it.
    const PHONE: &str = "A/XkExx6MBEb8xo1qz06XPX6fpOQPIY9wPIPjPEHXwM=";

    #[test]
    fn a_table_gives_each_secret_by_its_profile_and_setting() {
        let table = read(&format!(
            "# Written by atomos for gateway.\n\
             {UUID}\texternal\tpppoe\tpassword\tisp\n\
             \n\
             0f4e3c2a-1b2c-8d3e-9f40-aabbccddeeff\tguests\t802-11-wireless-security\tpsk\twlan\n\
             0f4e3c2a-1b2c-8d3e-9f40-ffeeddccbbaa\tvpn\twireguard\tprivate-key\twireguard_vpn\n\
             0f4e3c2a-1b2c-8d3e-9f40-ffeeddccbbaa\tvpn\twireguard-peer.{PHONE}\tpreshared-key\t\
             wireguard_preshared_vpn_phone\n"
        ))
        .unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(table.len(), 4);
        // A foreign peer's preshared key, by the group NetworkManager
        // writes the peer in.
        assert_eq!(
            table.get(&(
                "0f4e3c2a-1b2c-8d3e-9f40-ffeeddccbbaa".to_owned(),
                format!("wireguard-peer.{PHONE}")
            )),
            Some(&Secret {
                network: "vpn".to_owned(),
                key: "preshared-key",
                entry: "wireguard_preshared_vpn_phone".to_owned(),
            })
        );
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
                format!("{UUID}\tvpn\twireguard-peer.{PHONE}\tprivate-key\tvpn"),
                "leaves to an agent",
            ),
            (
                format!("{UUID}\tvpn\twireguard\tpreshared-key\tvpn"),
                "leaves to an agent",
            ),
            (
                format!(
                    "{UUID}\tvpn\twireguard-peer.{}\tpreshared-key\tvpn",
                    PHONE.get(..43).expect("44 characters")
                ),
                "leaves to an agent",
            ),
            (
                format!(
                    "{UUID}\tvpn\twireguard-peer.{}!=\tpreshared-key\tvpn",
                    PHONE.get(..42).expect("44 characters")
                ),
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
                atomos_error::said(&error)
            );
        }
        let error = read(&format!("# a remark\n\n{UUID}\tx")).expect_err("a short line");
        assert_eq!(
            error.line(),
            3,
            "counted from one, remarks and empty lines among them"
        );
        assert!(
            error.to_string().starts_with("line 3 of "),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// The cases the properties below draw since their classes are
    /// Unicode's, pinned: a network's name beyond ASCII is read, and one
    /// that holds Unicode's white space -- a no-break space, an ideographic
    /// space, a next line -- is refused at its line. Technique: equivalence
    /// partition (white space and other text, ASCII's and beyond). Oracle:
    /// specification -- the reader refuses a name with white space.
    #[test]
    fn a_network_s_name_is_any_text_without_unicode_s_white_space() {
        let table = read(&format!("{UUID}\tB\u{fc}ro\tpppoe\tpassword\tisp\n"))
            .unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(
            table
                .get(&(UUID.to_owned(), "pppoe".to_owned()))
                .map(|secret| secret.network.as_str()),
            Some("B\u{fc}ro")
        );
        for space in ['\u{a0}', '\u{3000}', '\u{85}'] {
            let text = format!("# a remark\n{UUID}\tB\u{fc}ro{space}x\tpppoe\tpassword\tisp\n");
            let error = read(&text).expect_err(&text);
            assert_eq!(error.line(), 2, "{text:?}");
            assert!(
                error.to_string().contains("a network's name"),
                "{text:?}: {}",
                atomos_error::said(&error)
            );
        }
    }

    /// A line as the profiles' maker writes it (`atomos-settings`'
    /// `profiles::secrets`, decision 0032): the uuid, the network, the
    /// setting, its key and the entry, apart by tabs.
    fn line_of(uuid: &str, network: &str, (setting, key): (&str, &str), entry: &str) -> String {
        format!("{uuid}\t{network}\t{setting}\t{key}\t{entry}\n")
    }

    /// A secret of the table: a uuid, a network's name, which of the
    /// settings left to an agent, and an entry's name -- each of the forms
    /// the module says the maker writes.
    fn a_secret() -> impl proptest::strategy::Strategy<Value = (String, String, usize, String)> {
        (
            "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            // A network's name is any text without white space, Unicode's
            // as the reader refuses it: "B\u{fc}ro" as much as "office".
            "[\\PC&&\\S]{1,15}",
            0..super::LEFT_TO_AN_AGENT.len(),
            "[a-z0-9_-]{1,24}",
        )
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Totality (§7: a parser answers or refuses): whatever the table
        /// holds, it is read -- never more secrets than it has lines -- or
        /// refused at one of its lines.
        #[test]
        fn any_table_is_read_or_refused(text in "(([0-9a-f-]{0,40}|[^\n]{0,20})\t?){0,6}(\n[^\n]{0,60}){0,4}") {
            let lines = text.lines().count();
            match read(&text) {
                Ok(table) => proptest::prop_assert!(table.len() <= lines),
                Err(malformed) => proptest::prop_assert!((1..=lines).contains(&malformed.line)),
            }
        }

        /// Round trip with the maker's form (decision 0032): the lines the
        /// profiles' maker writes for any secrets -- each profile's setting
        /// once -- read as those secrets, whatever header, empty lines and
        /// remarks lie between them (a metamorphic relation: they change
        /// nothing).
        #[test]
        fn the_lines_the_maker_writes_read_back_as_its_secrets(
            secrets in proptest::collection::vec(a_secret(), 0..8),
            remarks in proptest::collection::vec(proptest::option::of("(# [ -~]{0,20})?"), 8),
        ) {
            let mut wanted = super::Table::new();
            let mut text = "# Written by atomos for gw: which vault entry each secret its\n".to_owned();
            for ((uuid, network, setting, entry), remark) in secrets.iter().zip(&remarks) {
                let (setting, key) = super::LEFT_TO_AN_AGENT[*setting];
                let listed = (uuid.clone(), setting.to_owned());
                if wanted.contains_key(&listed) {
                    continue;
                }
                wanted.insert(listed, Secret { network: network.clone(), key, entry: entry.clone() });
                if let Some(remark) = remark {
                    text.push_str(remark);
                    text.push('\n');
                }
                text.push_str(&line_of(uuid, network, (setting, key), entry));
            }
            proptest::prop_assert_eq!(read(&text), Ok(wanted));
        }

        /// Error guessing, one field of each kind put out of form, with the
        /// module's specification as the oracle (decision 0032: no part of
        /// the table is answered from): good lines, then one the maker
        /// would not write, then anything, is refused at that line's number.
        #[test]
        fn a_table_is_refused_at_its_first_line_out_of_form(
            secrets in proptest::collection::vec(a_secret(), 0..5),
            broken in (a_secret(), 0usize..6),
            // Any of Unicode's white space but the table's own separators.
            space in "[\\p{White_Space}&&[^\t\n]]",
            rest in "[ -~\t\n]{0,40}",
        ) {
            let mut text = String::new();
            let mut held = std::collections::BTreeSet::new();
            for (uuid, network, setting, entry) in &secrets {
                if held.insert((uuid.clone(), *setting)) {
                    text.push_str(&line_of(uuid, network, super::LEFT_TO_AN_AGENT[*setting], entry));
                }
            }
            let at = text.lines().count() + 1;
            let ((uuid, network, setting, entry), field) = broken;
            let pair = super::LEFT_TO_AN_AGENT[setting];
            let out_of_form = match field {
                0 => {
                    let upper = uuid.to_uppercase().replace(|c: char| c.is_ascii_digit(), "G");
                    line_of(&upper, &network, pair, &entry)
                }
                1 => line_of(&uuid, &format!("{network}{space}x"), pair, &entry),
                2 => line_of(&uuid, &network, ("802-1x", "password"), &entry),
                3 => line_of(&uuid, &network, pair, &format!("{entry}!")),
                4 => format!("{uuid}\t{network}\t{}\t{}\n", pair.0, pair.1),
                _ => line_of(&uuid, &network, pair, &entry).repeat(2),
            };
            text.push_str(&out_of_form);
            text.push_str(&rest);
            let at = if field == 5 && !held.contains(&(uuid, setting)) { at + 1 } else { at };
            proptest::prop_assert_eq!(read(&text).map_err(|malformed| malformed.line), Err(at));
        }
    }
}

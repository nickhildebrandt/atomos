// SPDX-License-Identifier: Apache-2.0

//! Which of NetworkManager's secrets are which entries of the vault: the
//! table made with the machine's profiles (decision 0032), written by the
//! profiles' maker ([`written`]) and read by the keyring once the vault is
//! open ([`read`]) -- the one writer and the one reader, side by side.
//!
//! A line for each secret a profile leaves to an agent: the profile's uuid,
//! the network's name, the setting and key NetworkManager asks by, and the
//! entry -- names, all of them, never a secret. The build or the installer
//! wrote it, so a line that is not one they write is a fault, and no part of
//! the table is answered from.

use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Where the profiles' maker writes it, beside the profiles, and the
/// keyring reads it.
pub const TABLE: &str = "/etc/atomos/secrets";

/// A setting and its key a profile leaves to an agent, by NetworkManager's
/// names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Left {
    /// A PPPoE password.
    PppoePassword,
    /// A WLAN's passphrase.
    WirelessPassphrase,
    /// A `WireGuard` access's private key.
    WireguardKey,
}

impl Left {
    /// Every one, in the order the table's tests draw them.
    pub const ALL: [Self; 3] = [
        Self::PppoePassword,
        Self::WirelessPassphrase,
        Self::WireguardKey,
    ];

    /// The setting NetworkManager asks by.
    #[must_use]
    pub const fn setting(self) -> &'static str {
        match self {
            Self::PppoePassword => "pppoe",
            Self::WirelessPassphrase => "802-11-wireless-security",
            Self::WireguardKey => "wireguard",
        }
    }

    /// The key in [`Self::setting`] the secret is under.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::PppoePassword => "password",
            Self::WirelessPassphrase => "psk",
            Self::WireguardKey => "private-key",
        }
    }

    /// The one left to an agent in `setting`, by NetworkManager's name;
    /// none for a setting a profile leaves nothing of to an agent.
    #[must_use]
    pub fn named(setting: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|left| left.setting() == setting)
    }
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

/// One secret as the profiles' maker lists it, a line of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row<'a> {
    /// The uuid of the profile that leaves it to an agent, lower-case
    /// hexadecimal, eight, four, four, four and twelve.
    pub uuid: &'a str,
    /// Which of the settings left to an agent it is.
    pub left: Left,
    /// The network's name, with no white space in it.
    pub network: &'a str,
    /// The vault entry it is, a name the vault can hold.
    pub entry: &'a str,
}

/// What the writer refuses: a table [`read`] would not read back as the
/// secrets it was given.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Unwritable {
    /// A name no line holds: one with a line's end in it.
    #[error("the secret table's {field} is {value:?}, which no line holds")]
    Unlined {
        /// Which name: the machine's, a uuid, a network's or an entry's.
        field: &'static str,
        /// What it was to be.
        value: String,
    },
    /// A table the keyring would refuse as it reads it.
    #[error("the keyring would refuse the secret table")]
    Refused(#[source] Malformed),
}

/// The table of `machine`'s profiles, the host name its settings give it:
/// a header naming it, then a line for each of `rows` in its order, the
/// uuid, the network, the setting, its key and the entry, apart by tabs --
/// written by the table's one writer and held to the keyring's own reader,
/// so that nothing it refuses is written, and read back as those secrets.
///
/// # Errors
///
/// [`Unwritable::Unlined`] for a name with a line's end in it, and
/// [`Unwritable::Refused`] for a table the keyring refuses: a network's
/// name with white space in it, an entry's name the vault cannot hold, a
/// secret listed twice.
pub fn written(machine: &str, rows: &[Row<'_>]) -> Result<String, Unwritable> {
    let names = rows.iter().flat_map(|row| {
        [
            ("uuid", row.uuid),
            ("network", row.network),
            ("entry", row.entry),
        ]
    });
    if let Some((field, value)) = std::iter::once(("machine", machine))
        .chain(names)
        .find(|(_, value)| value.contains(['\n', '\r']))
    {
        return Err(Unwritable::Unlined {
            field,
            value: value.to_owned(),
        });
    }
    let mut text = format!(
        "# Written by atomos for {machine}: which vault entry each secret its\n\
         # profiles leave to an agent is.\n"
    );
    for row in rows {
        let _ = writeln!(
            text,
            "{}\t{}\t{}\t{}\t{}",
            row.uuid,
            row.network,
            row.left.setting(),
            row.left.key(),
            row.entry
        );
    }
    read(&text).map_err(Unwritable::Refused)?;
    Ok(text)
}

/// Why the table is not one the profiles' maker writes.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("line {line} of {TABLE} is not one the profiles are made with: {why}")]
pub struct Malformed {
    line: usize,
    why: &'static str,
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
        let Some(left) = Left::named(setting).filter(|left| left.key() == key) else {
            return Err(malformed(
                "a setting and its key that a profile leaves to an agent",
            ));
        };
        if atomos_vault::usable_name(entry).is_err() {
            return Err(malformed("an entry's name last"));
        }
        let secret = Secret {
            network: network.to_owned(),
            key: left.key(),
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
    use super::{Left, Malformed, Row, Secret, Table, Unwritable, read, written};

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
        .expect("a table");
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
        assert!(read("").expect("a table").is_empty());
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
        let table = read(&format!("{UUID}\tB\u{fc}ro\tpppoe\tpassword\tisp\n")).expect("a table");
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

    /// Verifies: REQ-VAULT-134. Technique: partition -- each of the
    /// settings left to an agent, a table of none. Oracle: the table as the
    /// profiles' maker wrote it by hand before its writer stood beside the
    /// reader (a metamorphic relation: the move changes no byte), read back
    /// as the same secrets.
    #[test]
    fn the_writer_writes_the_lines_the_maker_wrote_and_they_read_back() {
        let rows = [
            Row {
                uuid: UUID,
                left: Left::PppoePassword,
                network: "external",
                entry: "isp",
            },
            Row {
                uuid: "0f4e3c2a-1b2c-8d3e-9f40-aabbccddeeff",
                left: Left::WirelessPassphrase,
                network: "guests",
                entry: "wlan",
            },
            Row {
                uuid: "0f4e3c2a-1b2c-8d3e-9f40-ffeeddccbbaa",
                left: Left::WireguardKey,
                network: "vpn",
                entry: "wireguard_vpn",
            },
        ];
        let text = written("gw01", &rows).expect("written");
        assert_eq!(
            text,
            format!(
                "# Written by atomos for gw01: which vault entry each secret its\n\
                 # profiles leave to an agent is.\n\
                 {UUID}\texternal\tpppoe\tpassword\tisp\n\
                 0f4e3c2a-1b2c-8d3e-9f40-aabbccddeeff\tguests\t802-11-wireless-security\tpsk\twlan\n\
                 0f4e3c2a-1b2c-8d3e-9f40-ffeeddccbbaa\tvpn\twireguard\tprivate-key\twireguard_vpn\n"
            )
        );
        let table = read(&text).expect("a table");
        assert_eq!(table.len(), 3);
        assert_eq!(
            table.get(&(UUID.to_owned(), "pppoe".to_owned())),
            Some(&Secret {
                network: "external".to_owned(),
                key: "password",
                entry: "isp".to_owned(),
            })
        );
        assert!(
            read(&written("gw01", &[]).expect("written"))
                .expect("a table")
                .is_empty()
        );
    }

    /// Verifies: REQ-VAULT-134. Technique: partition. Oracle:
    /// NetworkManager's names of the settings and keys a profile leaves to
    /// an agent (nm-settings-nmcli(5)): each named by its setting, and no
    /// other setting names one.
    #[test]
    fn each_setting_left_to_an_agent_is_named_by_its_setting_alone() {
        for left in Left::ALL {
            assert_eq!(Left::named(left.setting()), Some(left));
        }
        assert_eq!(
            Left::ALL.map(|left| (left.setting(), left.key())),
            [
                ("pppoe", "password"),
                ("802-11-wireless-security", "psk"),
                ("wireguard", "private-key"),
            ]
        );
        assert_eq!(Left::named("802-1x"), None);
        assert_eq!(Left::named(""), None);
    }

    /// Verifies: REQ-VAULT-134. Technique: boundary -- one byte, a line of
    /// five empty fields, a tab alone. Oracle: specification -- each refused
    /// at its line, by what comes first.
    #[test]
    fn one_byte_or_empty_fields_are_refused_at_their_line() {
        let why = |text: &str| read(text).expect_err(text).to_string();
        assert!(why("x").starts_with("line 1 of "), "{}", why("x"));
        assert!(why("x").ends_with("five fields, apart by tabs"));
        assert!(why("\t").ends_with("five fields, apart by tabs"));
        assert!(why("\t\t\t\t").ends_with("a uuid first"));
    }

    /// Verifies: decision 0432 point 2 and REQ-VAULT-134. Technique:
    /// partition -- a network's or a tunnel's name with a space in it, one
    /// with a tab, an entry's name the vault cannot hold, a secret listed
    /// twice. Oracle: specification -- the keyring's own reader, over the
    /// same lines laid out by hand under a header of two: the writer
    /// refuses each with the very refusal the keyring would give at boot.
    #[test]
    fn the_writer_refuses_what_the_keyring_would_refuse_with_its_refusal() {
        let row = |network, entry| Row {
            uuid: UUID,
            left: Left::WireguardKey,
            network,
            entry,
        };
        for (rows, line) in [
            (vec![row("v pn", "wireguard_vpn")], 3),
            (vec![row("v\tpn", "wireguard_vpn")], 3),
            (vec![row("vpn", "Wireguard!")], 3),
            (vec![row("vpn", "one"), row("other", "two")], 4),
        ] {
            let by_hand: String = rows
                .iter()
                .map(|row| {
                    line_of(
                        row.uuid,
                        row.network,
                        (row.left.setting(), row.left.key()),
                        row.entry,
                    )
                })
                .collect();
            let keyring = read(&format!("# a\n# b\n{by_hand}")).expect_err(&by_hand);
            assert_eq!(keyring.line(), line, "{by_hand:?}");
            assert_eq!(
                written("gw01", &rows),
                Err(Unwritable::Refused(keyring)),
                "{by_hand:?}"
            );
        }
        let refused = written("gw01", &[row("v pn", "wireguard_vpn")]).expect_err("a space");
        assert_eq!(
            atomos_error::said(&refused),
            "the keyring would refuse the secret table: line 3 of /etc/atomos/secrets is not one \
             the profiles are made with: a network's name second"
        );
    }

    /// Verifies: decision 0432 point 2. Technique: partition -- a line's
    /// end in each name the table holds: the machine's, a uuid, a
    /// network's, an entry's, a carriage return among them. Oracle:
    /// specification -- a name no line holds is refused as such, since an
    /// entry's name ending in one, laid out by hand, reads back as another
    /// entry.
    #[test]
    fn the_writer_refuses_a_line_s_end_in_any_name() {
        let row = |uuid, network, entry| Row {
            uuid,
            left: Left::WirelessPassphrase,
            network,
            entry,
        };
        let unlined = |field, value: &str| -> Result<String, Unwritable> {
            Err(Unwritable::Unlined {
                field,
                value: value.to_owned(),
            })
        };
        assert_eq!(written("gw\n01", &[]), unlined("machine", "gw\n01"));
        assert_eq!(
            written("gw01", &[row("0f4e\n", "guests", "wlan")]),
            unlined("uuid", "0f4e\n")
        );
        assert_eq!(
            written("gw01", &[row(UUID, "gu\nests", "wlan")]),
            unlined("network", "gu\nests")
        );
        let refused = written("gw01", &[row(UUID, "guests", "wlan\r")]);
        assert_eq!(refused, unlined("entry", "wlan\r"));
        assert_eq!(
            refused.map_err(|unwritable| unwritable.to_string()),
            Err("the secret table's entry is \"wlan\\r\", which no line holds".to_owned())
        );
        let by_hand = line_of(
            UUID,
            "guests",
            ("802-11-wireless-security", "psk"),
            "wlan\r",
        );
        assert_eq!(
            read(&by_hand).map(|table| {
                table
                    .into_values()
                    .map(|secret| secret.entry)
                    .collect::<Vec<_>>()
            }),
            Ok(vec!["wlan".to_owned()])
        );
    }

    /// Verifies: REQ-VAULT-134 and C-TECHNOLOGIES-1. Technique: boundary -- an
    /// entry's name of 64 characters, the most the vault holds, and one of
    /// 65; a network's name of 64 KiB. Oracle: specification -- the vault's
    /// rule on a name, 1 to 64 characters, is the one bound of a line, its
    /// uuid, setting and key being of fixed forms: a network's name has no
    /// bound on its length, so a line of any length is read whole, never
    /// cut, and one past the longest entry is refused at its line.
    #[test]
    fn an_entry_s_name_reads_up_to_the_vault_s_longest_and_a_network_s_at_any_length() {
        let longest = "e".repeat(64);
        let network = "n".repeat(64 * 1024);
        let mut wanted = Table::new();
        wanted.insert(
            (UUID.to_owned(), "pppoe".to_owned()),
            Secret {
                network: network.clone(),
                key: "password",
                entry: longest.clone(),
            },
        );
        let pair = (Left::PppoePassword.setting(), Left::PppoePassword.key());
        assert_eq!(
            read(&line_of(UUID, &network, pair, &longest)),
            Ok(wanted.clone())
        );
        let text = written(
            "gw01",
            &[Row {
                uuid: UUID,
                left: Left::PppoePassword,
                network: &network,
                entry: &longest,
            }],
        )
        .expect("written");
        assert_eq!(read(&text), Ok(wanted));
        let past = format!(
            "# a remark\n{}",
            line_of(UUID, "external", pair, &"e".repeat(65))
        );
        assert_eq!(
            read(&past),
            Err(Malformed {
                line: 2,
                why: "an entry's name last"
            })
        );
    }

    /// A line as the profiles' maker wrote it by hand before its writer
    /// stood beside the reader (decision 0032): the uuid, the network, the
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
            0..super::Left::ALL.len(),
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
                let left = super::Left::ALL[*setting];
                let (setting, key) = (left.setting(), left.key());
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

        /// Verifies: REQ-VAULT-134. Technique: property (round trip).
        /// Oracle: relation -- the table the writer writes for any secrets,
        /// each profile's setting once, reads back as those secrets, each
        /// of its lines the one the maker wrote by hand.
        #[test]
        fn any_secrets_written_read_back_as_themselves(
            secrets in proptest::collection::vec(a_secret(), 0..8),
            machine in "[a-z][a-z0-9-]{0,62}",
        ) {
            let mut wanted = super::Table::new();
            let mut rows = Vec::new();
            let mut by_hand = String::new();
            for (uuid, network, setting, entry) in &secrets {
                let left = Left::ALL[*setting];
                if wanted.contains_key(&(uuid.clone(), left.setting().to_owned())) {
                    continue;
                }
                wanted.insert(
                    (uuid.clone(), left.setting().to_owned()),
                    Secret { network: network.clone(), key: left.key(), entry: entry.clone() },
                );
                rows.push(Row { uuid, left, network, entry });
                by_hand.push_str(&line_of(uuid, network, (left.setting(), left.key()), entry));
            }
            let text = written(&machine, &rows).expect("written");
            proptest::prop_assert!(text.ends_with(&by_hand), "{}", text);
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
                    let left = super::Left::ALL[*setting];
                    text.push_str(&line_of(uuid, network, (left.setting(), left.key()), entry));
                }
            }
            let at = text.lines().count() + 1;
            let ((uuid, network, setting, entry), field) = broken;
            let left = super::Left::ALL[setting];
            let pair = (left.setting(), left.key());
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

        /// Verifies: decision 0432 point 2. Technique: property. Oracle:
        /// relation -- for any network's and entry's names, spaces, tabs,
        /// line ends and nothing at all among them, what the writer writes
        /// the keyring reads back as the same secret, and what it refuses
        /// is a line the keyring refuses, or reads as another secret, where
        /// the line is laid out by hand as the maker wrote it.
        #[test]
        fn the_writer_writes_exactly_what_the_keyring_reads_back(
            network in "[a-z \\t\\n\\r\\u{a0}#]{0,6}",
            entry in "[a-z_ \\t\\n\\r]{0,6}",
        ) {
            let left = Left::PppoePassword;
            let mut wanted = Table::new();
            wanted.insert(
                (UUID.to_owned(), left.setting().to_owned()),
                Secret { network: network.clone(), key: left.key(), entry: entry.clone() },
            );
            let by_hand = line_of(UUID, &network, (left.setting(), left.key()), &entry);
            let row = Row { uuid: UUID, left, network: &network, entry: &entry };
            if let Ok(text) = written("gw", &[row]) {
                proptest::prop_assert!(text.ends_with(&by_hand), "{}", text);
                proptest::prop_assert_eq!(read(&text), Ok(wanted));
            } else {
                proptest::prop_assert_ne!(read(&by_hand), Ok(wanted));
            }
        }
    }
}

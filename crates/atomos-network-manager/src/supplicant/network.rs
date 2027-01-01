// SPDX-License-Identifier: Apache-2.0

//! The network block `wpa_supplicant` is told to join (`AddNetwork`'s
//! `a{sv}`), built from typed parts alone: [`Block`].
//!
//! **Only the fields atomos means can be said.** A block is made of its
//! SSID, its key management, its protection of management frames, its
//! passphrase and whether it is hidden; it writes those as the fields of
//! [`FIELDS`] and nothing else. `wpa_supplicant`'s other fields include
//! paths it loads code from (`opensc_engine_path`, `pkcs11_engine_path`,
//! `pkcs11_module_path`; CVE-2024-5290's class), and no value atomos holds
//! can become one of them.
//!
//! **What a text field becomes.** `wpa_supplicant` 2.10 quotes a text it is
//! handed for any field but its unquoted ones (`key_mgmt`, `proto`,
//! `pairwise`, `group`): `psk` becomes a passphrase, never a raw key, and
//! an SSID goes as bytes, which it writes in hexadecimal. A passphrase is
//! held to IEEE 802.11's (8 to 63 printable ASCII characters, annex J.4.1)
//! where a pre-shared key may use it; SAE takes any password without a
//! control character, as `sae_password`, where only SAE is asked.
//!
//! **Where management frames are protected, everything that protects them
//! is asked** (decision 0355): a block with protection asks operating
//! channel validation (`ocv`) and beacon protection (`beacon_prot`) as
//! well, by construction -- no block has the one without the others.
//! `wpa_supplicant` 2.10 takes each only where the card's driver says it
//! can, from nl80211's extended features (`wpas_glue.c`: beacon protection
//! where the driver names `BEACON_PROTECTION` or `BEACON_PROTECTION_CLIENT`;
//! `wpa_supplicant.c`: OCV where the supplicant's own SME runs, as on every
//! mac80211 card, or the driver names `OPERATING_CHANNEL_VALIDATION`), and
//! each holds only with an access point that offers it, so a card or a
//! network without them is joined as before. SAE-PK needs no field: once
//! the supplicant is built with it, its default (`sae_pk` 0) uses it
//! wherever the access point offers it and the password has its form.

use atomos_cryptography::secret;
use atomos_dbus::signature::Type;
use atomos_dbus::value::{self, Array, Value};
use atomos_secret::SecretString;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::supplicant::elements::LONGEST_SSID;

/// Every field a block may write.
pub const FIELDS: [&str; 12] = [
    "ssid",
    "key_mgmt",
    "ieee80211w",
    "ocv",
    "beacon_prot",
    "proto",
    "pairwise",
    "group",
    "psk",
    "sae_password",
    "scan_ssid",
    "bgscan",
];

/// The ciphers a block allows, pairwise and group: CCMP and GCMP, never
/// TKIP or WEP.
pub const CIPHERS: &str = "CCMP GCMP CCMP-256 GCMP-256";

/// The background scan of a joined network (`wpa_supplicant`'s `simple`
/// module, as NetworkManager sets it for an ESS of several BSSs): every
/// 30 seconds below -65 dBm, every 300 above.
pub const BACKGROUND_SCAN: &str = "simple:30:-65:300";

/// The longest SAE password a block takes, in bytes.
pub const LONGEST_SAE_PASSWORD: usize = 128;

atomos_error::error! {
    /// Why a block could not be made.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// An SSID of no byte, or longer than 32.
        #[error("an SSID is 1 to 32 bytes, and this one is {0}")]
        Ssid(usize),
        /// A block with no key management.
        #[error("a network block names at least one key management")]
        NoKeyManagement,
        /// A passphrase a pre-shared key cannot use, where one is asked.
        #[error(
            "a pre-shared key's passphrase is 8 to 63 printable ASCII characters (IEEE 802.11 annex J.4.1)"
        )]
        Passphrase,
        /// A password SAE cannot use.
        #[error("an SAE password is 1 to 128 bytes without a control character")]
        SaePassword,
        /// A network that authenticates by a secret, and was given none.
        #[error("the network authenticates by a passphrase, and none was given")]
        NoPassphrase,
        /// A network that authenticates by no secret, and was given one.
        #[error("the network authenticates by no passphrase, and one was given")]
        UnaskedPassphrase,
    }
}

/// A key management `wpa_supplicant` joins with (`key_mgmt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyManagement {
    /// No key: an open network.
    None,
    /// A pre-shared key: WPA2-Personal.
    WpaPsk,
    /// A pre-shared key with SHA-256.
    WpaPskSha256,
    /// A pre-shared key with fast transition.
    FtPsk,
    /// SAE: WPA3-Personal.
    Sae,
    /// SAE with fast transition.
    FtSae,
    /// Opportunistic wireless encryption: Enhanced Open.
    Owe,
}

impl KeyManagement {
    /// The word `wpa_supplicant` names it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::WpaPsk => "WPA-PSK",
            Self::WpaPskSha256 => "WPA-PSK-SHA256",
            Self::FtPsk => "FT-PSK",
            Self::Sae => "SAE",
            Self::FtSae => "FT-SAE",
            Self::Owe => "OWE",
        }
    }

    /// Whether it proves a pre-shared key's passphrase.
    #[must_use]
    pub const fn is_psk(self) -> bool {
        matches!(self, Self::WpaPsk | Self::WpaPskSha256 | Self::FtPsk)
    }

    /// Whether it is SAE.
    #[must_use]
    pub const fn is_sae(self) -> bool {
        matches!(self, Self::Sae | Self::FtSae)
    }

    /// The key management an interface's `CurrentAuthMode` names, as
    /// `wpa_supplicant` 2.10 words it for a personal or open network
    /// (`wpa_key_mgmt_txt`); `None` for any other word.
    #[must_use]
    pub fn of_auth_mode(word: &str) -> Option<Self> {
        Some(match word {
            "NONE" => Self::None,
            "WPA2-PSK" => Self::WpaPsk,
            "WPA2-PSK-SHA256" => Self::WpaPskSha256,
            "FT-PSK" => Self::FtPsk,
            "SAE" => Self::Sae,
            "FT-SAE" => Self::FtSae,
            "OWE" => Self::Owe,
            _ => return None,
        })
    }
}

/// How management frames are protected (IEEE 802.11w, `ieee80211w`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protection {
    /// Not at all: an open network.
    Disabled,
    /// Where the access point offers it.
    Optional,
    /// Always: an access point without it is not joined.
    Required,
}

impl Protection {
    /// The number `wpa_supplicant` names it by.
    #[must_use]
    pub const fn number(self) -> u32 {
        match self {
            Self::Disabled => 0,
            Self::Optional => 1,
            Self::Required => 2,
        }
    }

    /// Whether management frames are protected, always or wherever the
    /// access point offers it -- and with them the operating channel
    /// validated and the beacons protected (both IEEE 802.11-2020, and WPA3
    /// since the Wi-Fi Alliance's update of December 2020), which rest on
    /// protected management frames and are asked wherever those are
    /// (decision 0355).
    #[must_use]
    pub const fn protects(self) -> bool {
        !matches!(self, Self::Disabled)
    }
}

/// A passphrase -- a pre-shared key's or SAE's password --, held in the
/// one secret type (decision 0156): wiped when it goes, never printed, and
/// read only by [`Passphrase::expose_secret`], which the block's one write
/// to `wpa_supplicant` calls ([`Block::properties`]). Compared in constant
/// time; written to and read from a profile's file as its text.
#[derive(Clone)]
pub struct Passphrase(SecretString);

impl Passphrase {
    /// `text` as a passphrase: its buffer becomes the secret's, or is wiped.
    #[must_use]
    pub fn new(text: String) -> Self {
        Self(SecretString::from(text))
    }

    /// The text, to be handed on: the one way to it.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }

    /// Whether a pre-shared key can use it: 8 to 63 printable ASCII
    /// characters.
    #[must_use]
    pub fn suits_a_psk(&self) -> bool {
        let text = self.expose_secret();
        (8..=63).contains(&text.len()) && text.bytes().all(|byte| (0x20..0x7f).contains(&byte))
    }

    /// Whether SAE can use it: 1 to 128 bytes, no control character.
    #[must_use]
    pub fn suits_sae(&self) -> bool {
        let text = self.expose_secret();
        (1..=LONGEST_SAE_PASSWORD).contains(&text.len()) && !text.chars().any(char::is_control)
    }
}

impl PartialEq for Passphrase {
    /// The same text, compared in a time that depends on its length alone
    /// (`atomos_cryptography::secret::equal`): the secret type itself has
    /// no comparison, as its crate links no cryptography.
    fn eq(&self, other: &Self) -> bool {
        secret::equal(
            self.expose_secret().as_bytes(),
            other.expose_secret().as_bytes(),
        )
    }
}

impl Eq for Passphrase {}

impl std::fmt::Debug for Passphrase {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Passphrase(..)")
    }
}

impl Serialize for Passphrase {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.expose_secret())
    }
}

impl<'de> Deserialize<'de> for Passphrase {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

/// A network block, each part checked when made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    ssid: Vec<u8>,
    key_management: Vec<KeyManagement>,
    protection: Protection,
    passphrase: Option<Passphrase>,
    hidden: bool,
    hash_to_element_only: bool,
}

impl Block {
    /// The block of the network `ssid`, joined by one of `key_management`
    /// with `protection`, proved by `passphrase` where it is proved by one,
    /// and looked for by its name where `hidden`.
    ///
    /// # Errors
    ///
    /// [`Error`] for an SSID out of its bounds, no key management, a
    /// passphrase missing, unasked for, or one its key management cannot
    /// use.
    pub fn new(
        ssid: Vec<u8>,
        key_management: Vec<KeyManagement>,
        protection: Protection,
        passphrase: Option<Passphrase>,
        hidden: bool,
    ) -> Result<Self, Error> {
        if ssid.is_empty() || ssid.len() > LONGEST_SSID {
            return Err(Error::Ssid(ssid.len()));
        }
        if key_management.is_empty() {
            return Err(Error::NoKeyManagement);
        }
        let proved = key_management
            .iter()
            .any(|management| management.is_psk() || management.is_sae());
        match (&passphrase, proved) {
            (None, true) => return Err(Error::NoPassphrase),
            (Some(_), false) => return Err(Error::UnaskedPassphrase),
            (Some(passphrase), true) => {
                let psk = key_management.iter().any(|management| management.is_psk());
                if psk && !passphrase.suits_a_psk() {
                    return Err(Error::Passphrase);
                }
                if !psk && !passphrase.suits_sae() {
                    return Err(Error::SaePassword);
                }
            }
            (None, false) => {}
        }
        Ok(Self {
            ssid,
            key_management,
            protection,
            passphrase,
            hidden,
            hash_to_element_only: false,
        })
    }

    /// The block, its SAE by hash-to-element alone (`SaePwe` 1): no
    /// hunting and pecking, whose timing a twin could measure.
    #[must_use]
    pub const fn by_hash_to_element_alone(mut self) -> Self {
        self.hash_to_element_only = true;
        self
    }

    /// Whether its SAE is by hash-to-element alone.
    #[must_use]
    pub const fn hash_to_element_only(&self) -> bool {
        self.hash_to_element_only
    }

    /// Its SSID.
    #[must_use]
    pub fn ssid(&self) -> &[u8] {
        &self.ssid
    }

    /// Its key management.
    #[must_use]
    pub fn key_management(&self) -> &[KeyManagement] {
        &self.key_management
    }

    /// Its protection of management frames.
    #[must_use]
    pub const fn protection(&self) -> Protection {
        self.protection
    }

    /// Whether it is hidden: looked for by its name.
    #[must_use]
    pub const fn hidden(&self) -> bool {
        self.hidden
    }

    /// The `a{sv}` `AddNetwork` is handed.
    ///
    /// # Errors
    ///
    /// None in fact: every key is a text, every value a variant and every
    /// byte a byte, the types the arrays hold; atomos-dbus checks them all.
    pub fn properties(&self) -> Result<Value, value::Error> {
        let words: Vec<&str> = self
            .key_management
            .iter()
            .map(|management| management.word())
            .collect();
        let mut entries: Vec<(&str, Value)> = vec![
            (
                "ssid",
                Array::new(
                    Type::Byte,
                    self.ssid.iter().copied().map(Value::Byte).collect(),
                )?
                .into(),
            ),
            ("key_mgmt", words.join(" ").into()),
            ("ieee80211w", self.protection.number().into()),
        ];
        // Both are fields of 2.10, `beacon_prot` in every build and `ocv`
        // only in one with `CONFIG_OCV`: without it `AddNetwork` refuses the
        // whole block (decision 0355).
        if self.protection.protects() {
            entries.extend([("ocv", 1_u32.into()), ("beacon_prot", 1_u32.into())]);
        }
        if self.key_management != [KeyManagement::None] {
            entries.extend([
                ("proto", "RSN".into()),
                ("pairwise", CIPHERS.into()),
                ("group", CIPHERS.into()),
            ]);
        }
        if let Some(passphrase) = &self.passphrase {
            let psk = self
                .key_management
                .iter()
                .any(|management| management.is_psk());
            entries.push((
                if psk { "psk" } else { "sae_password" },
                passphrase.expose_secret().into(),
            ));
        }
        if self.hidden {
            entries.push(("scan_ssid", 1_u32.into()));
        }
        entries.push(("bgscan", BACKGROUND_SCAN.into()));
        dictionary(entries)
    }
}

/// An `a{sv}` of `entries`.
///
/// # Errors
///
/// None in fact: every key is a text and every value a variant, the
/// dictionary's own types.
pub fn dictionary(entries: Vec<(&str, Value)>) -> Result<Value, value::Error> {
    let entries = entries
        .into_iter()
        .map(|(key, value)| (key.into(), Value::Variant(Box::new(value))))
        .collect();
    Ok(Array::dictionary(Type::String, Type::Variant, entries)?.into())
}

#[cfg(test)]
mod tests {
    use atomos_dbus::value::Value;

    use super::{
        BACKGROUND_SCAN, Block, CIPHERS, Error, FIELDS, KeyManagement, Passphrase, Protection,
    };

    /// The block's fields and their values, in order.
    fn fields(block: &Block) -> Vec<(String, Value)> {
        block
            .properties()
            .unwrap()
            .array()
            .unwrap()
            .items()
            .iter()
            .map(|item| {
                let Value::DictEntry(entry) = item else {
                    unreachable!("a block is a map")
                };
                (
                    entry.0.string().unwrap().to_owned(),
                    entry.1.variant().unwrap().clone(),
                )
            })
            .collect()
    }

    fn passphrase(text: &str) -> Passphrase {
        Passphrase::new(text.to_owned())
    }

    #[test]
    fn a_wpa3_transition_block_says_what_wpa_supplicant_needs() {
        let block = Block::new(
            b"home".to_vec(),
            vec![
                KeyManagement::Sae,
                KeyManagement::WpaPsk,
                KeyManagement::WpaPskSha256,
            ],
            Protection::Optional,
            Some(passphrase("correct horse")),
            false,
        )
        .unwrap();
        let said = fields(&block);
        let words: Vec<&str> = said.iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(
            words,
            [
                "ssid",
                "key_mgmt",
                "ieee80211w",
                "ocv",
                "beacon_prot",
                "proto",
                "pairwise",
                "group",
                "psk",
                "bgscan"
            ]
        );
        assert_eq!(said[1].1, Value::from("SAE WPA-PSK WPA-PSK-SHA256"));
        assert_eq!(said[2].1, Value::Uint32(1));
        assert_eq!(said[3].1, Value::Uint32(1));
        assert_eq!(said[4].1, Value::Uint32(1));
        assert_eq!(said[5].1, Value::from("RSN"));
        assert_eq!(said[6].1, Value::from(CIPHERS));
        assert_eq!(said[8].1, Value::from("correct horse"));
        assert_eq!(said[9].1, Value::from(BACKGROUND_SCAN));
        let name: Vec<Value> = b"home".iter().copied().map(Value::Byte).collect();
        assert_eq!(said[0].1.array().unwrap().items(), name.as_slice());
        assert_eq!(block.ssid(), b"home");
        assert_eq!(block.protection(), Protection::Optional);
        assert!(!block.hidden());
    }

    #[test]
    fn an_sae_only_block_proves_its_password_as_sae_s() {
        let block = Block::new(
            b"office".to_vec(),
            vec![KeyManagement::Sae, KeyManagement::FtSae],
            Protection::Required,
            Some(passphrase("short")),
            true,
        )
        .unwrap();
        let said = fields(&block);
        assert!(said.contains(&("sae_password".to_owned(), Value::from("short"))));
        assert!(said.contains(&("scan_ssid".to_owned(), Value::Uint32(1))));
        assert!(said.contains(&("ieee80211w".to_owned(), Value::Uint32(2))));
        assert!(said.contains(&("key_mgmt".to_owned(), Value::from("SAE FT-SAE"))));
        assert_eq!(
            block.key_management(),
            [KeyManagement::Sae, KeyManagement::FtSae]
        );
        assert!(block.hidden());
    }

    #[test]
    fn open_and_owe_blocks_carry_no_secret() {
        let open = Block::new(
            b"cafe".to_vec(),
            vec![KeyManagement::None],
            Protection::Disabled,
            None,
            false,
        )
        .unwrap();
        let said: Vec<String> = fields(&open).into_iter().map(|(key, _)| key).collect();
        assert_eq!(said, ["ssid", "key_mgmt", "ieee80211w", "bgscan"]);
        let owe = Block::new(
            b"cafe".to_vec(),
            vec![KeyManagement::Owe],
            Protection::Required,
            None,
            false,
        )
        .unwrap();
        let said = fields(&owe);
        assert!(said.contains(&("key_mgmt".to_owned(), Value::from("OWE"))));
        assert!(said.contains(&("proto".to_owned(), Value::from("RSN"))));
        assert!(
            !said
                .iter()
                .any(|(key, _)| key == "psk" || key == "sae_password")
        );
    }

    #[test]
    fn a_block_writes_no_field_beyond_its_list_whatever_it_holds() {
        for management in [
            KeyManagement::None,
            KeyManagement::WpaPsk,
            KeyManagement::WpaPskSha256,
            KeyManagement::FtPsk,
            KeyManagement::Sae,
            KeyManagement::FtSae,
            KeyManagement::Owe,
        ] {
            let secret = (management.is_psk() || management.is_sae())
                .then(|| Passphrase::new("a passphrase".to_owned()));
            for hidden in [false, true] {
                let block = Block::new(
                    vec![b'x'; 32],
                    vec![management],
                    Protection::Required,
                    secret.clone(),
                    hidden,
                )
                .unwrap();
                for (key, _) in fields(&block) {
                    assert!(FIELDS.contains(&key.as_str()), "{key}");
                    assert!(!key.contains("path") && !key.contains("engine"), "{key}");
                }
            }
        }
    }

    /// Requirement: decision 0355 -- wherever management frames are
    /// protected, the operating channel is validated and the beacons are
    /// protected; where they are not, neither is asked, since both rest on
    /// them. Technique: combinatorial, every key management by every
    /// protection, hidden or not; oracle: the decision's rule, written out
    /// as a table of each protection's fields.
    #[test]
    fn a_protected_block_validates_its_channel_and_its_beacons_and_an_unprotected_one_neither() {
        for management in [
            KeyManagement::None,
            KeyManagement::WpaPsk,
            KeyManagement::WpaPskSha256,
            KeyManagement::FtPsk,
            KeyManagement::Sae,
            KeyManagement::FtSae,
            KeyManagement::Owe,
        ] {
            let secret = (management.is_psk() || management.is_sae())
                .then(|| Passphrase::new("a passphrase".to_owned()));
            for (protection, asked) in [
                (Protection::Disabled, None),
                (Protection::Optional, Some(Value::Uint32(1))),
                (Protection::Required, Some(Value::Uint32(1))),
            ] {
                for hidden in [false, true] {
                    let block = Block::new(
                        b"net".to_vec(),
                        vec![management],
                        protection,
                        secret.clone(),
                        hidden,
                    )
                    .unwrap();
                    let said = fields(&block);
                    let keys: Vec<&str> = said.iter().map(|(key, _)| key.as_str()).collect();
                    let value = |key: &str| {
                        said.iter()
                            .find(|(said, _)| said == key)
                            .map(|(_, value)| value.clone())
                    };
                    assert_eq!(value("ocv"), asked, "{keys:?}");
                    assert_eq!(value("beacon_prot"), asked, "{keys:?}");
                }
            }
        }
        assert_eq!(
            [
                Protection::Disabled,
                Protection::Optional,
                Protection::Required
            ]
            .map(Protection::protects),
            [false, true, true]
        );
    }

    #[test]
    fn what_cannot_be_a_block_is_refused_naming_why() {
        let sae = || vec![KeyManagement::Sae];
        let psk = || vec![KeyManagement::WpaPsk];
        let none = || vec![KeyManagement::None];
        let long = "x".repeat(64);
        let longer = "x".repeat(129);
        let cases = [
            (
                Vec::new(),
                sae(),
                Protection::Required,
                Some("p"),
                Error::Ssid(0),
            ),
            (
                vec![1; 33],
                sae(),
                Protection::Required,
                Some("p"),
                Error::Ssid(33),
            ),
            (
                vec![1],
                Vec::new(),
                Protection::Required,
                None,
                Error::NoKeyManagement,
            ),
            (
                vec![1],
                sae(),
                Protection::Required,
                None,
                Error::NoPassphrase,
            ),
            (
                vec![1],
                none(),
                Protection::Disabled,
                Some("p"),
                Error::UnaskedPassphrase,
            ),
            (
                vec![1],
                psk(),
                Protection::Optional,
                Some("seven77"),
                Error::Passphrase,
            ),
            (
                vec![1],
                psk(),
                Protection::Optional,
                Some(long.as_str()),
                Error::Passphrase,
            ),
            (
                vec![1],
                psk(),
                Protection::Optional,
                Some("eight888\n"),
                Error::Passphrase,
            ),
            (
                vec![1],
                psk(),
                Protection::Optional,
                Some("acht \u{e4}\u{f6}\u{fc}"),
                Error::Passphrase,
            ),
            (
                vec![1],
                sae(),
                Protection::Required,
                Some(""),
                Error::SaePassword,
            ),
            (
                vec![1],
                sae(),
                Protection::Required,
                Some("a\nb"),
                Error::SaePassword,
            ),
            (
                vec![1],
                sae(),
                Protection::Required,
                Some(longer.as_str()),
                Error::SaePassword,
            ),
        ];
        for (ssid, managements, protection, secret, refused) in cases {
            let made = Block::new(ssid, managements, protection, secret.map(passphrase), false);
            assert_eq!(made, Err(refused));
        }
    }

    #[test]
    fn a_refusal_says_the_standard_and_sae_takes_what_a_psk_cannot() {
        let sae = || vec![KeyManagement::Sae];
        assert_eq!(
            Error::Passphrase.to_string(),
            "a pre-shared key's passphrase is 8 to 63 printable ASCII characters (IEEE 802.11 annex J.4.1)"
        );
        // SAE takes what a pre-shared key cannot: a long password, or one in
        // UTF-8.
        assert!(
            Block::new(
                vec![1],
                sae(),
                Protection::Required,
                Some(passphrase("acht \u{e4}\u{f6}\u{fc}")),
                false
            )
            .is_ok()
        );
    }

    #[test]
    fn a_passphrase_is_never_written_where_it_is_read() {
        let block = Block::new(
            b"home".to_vec(),
            vec![KeyManagement::WpaPsk],
            Protection::Optional,
            Some(passphrase("secret words")),
            false,
        )
        .unwrap();
        assert!(!format!("{block:?}").contains("secret words"));
        assert_eq!(
            format!("{:?}", Passphrase::new("x".to_owned())),
            "Passphrase(..)"
        );
    }

    #[test]
    fn a_passphrase_equals_the_same_text_alone() {
        let held = passphrase("correct horse");
        assert_eq!(held, passphrase("correct horse"));
        assert_eq!(held.clone(), held);
        // Another byte, one byte more or less, or none: another passphrase.
        for other in ["correct horsf", "correct horse!", "correct hors", ""] {
            assert_ne!(held, passphrase(other), "{other}");
        }
    }

    #[test]
    fn the_auth_mode_wpa_supplicant_says_names_its_key_management() {
        let read: Vec<Option<KeyManagement>> = [
            "NONE",
            "WPA2-PSK",
            "WPA2-PSK-SHA256",
            "FT-PSK",
            "SAE",
            "FT-SAE",
            "OWE",
            "EAP-TLS",
            "INACTIVE",
        ]
        .into_iter()
        .map(KeyManagement::of_auth_mode)
        .collect();
        assert_eq!(
            read,
            [
                Some(KeyManagement::None),
                Some(KeyManagement::WpaPsk),
                Some(KeyManagement::WpaPskSha256),
                Some(KeyManagement::FtPsk),
                Some(KeyManagement::Sae),
                Some(KeyManagement::FtSae),
                Some(KeyManagement::Owe),
                None,
                None,
            ]
        );
    }

    #[test]
    fn a_block_takes_sae_by_hash_to_element_alone_where_it_is_told() {
        let made = Block::new(
            b"home".to_vec(),
            vec![KeyManagement::Sae],
            Protection::Required,
            Some(passphrase("correct horse")),
            false,
        )
        .unwrap();
        assert!(!made.hash_to_element_only());
        let made = made.by_hash_to_element_alone();
        assert!(made.hash_to_element_only());
        // Nothing of it in the block `wpa_supplicant` is handed: 2.10 holds
        // it for the interface alone.
        for (key, _) in fields(&made) {
            assert!(FIELDS.contains(&key.as_str()), "{key}");
        }
    }

    #[test]
    fn every_key_management_and_protection_has_its_word() {
        let words: Vec<&str> = [
            KeyManagement::None,
            KeyManagement::WpaPsk,
            KeyManagement::WpaPskSha256,
            KeyManagement::FtPsk,
            KeyManagement::Sae,
            KeyManagement::FtSae,
            KeyManagement::Owe,
        ]
        .into_iter()
        .map(KeyManagement::word)
        .collect();
        assert_eq!(
            words,
            [
                "NONE",
                "WPA-PSK",
                "WPA-PSK-SHA256",
                "FT-PSK",
                "SAE",
                "FT-SAE",
                "OWE"
            ]
        );
        let numbers: Vec<u32> = [
            Protection::Disabled,
            Protection::Optional,
            Protection::Required,
        ]
        .into_iter()
        .map(Protection::number)
        .collect();
        assert_eq!(numbers, [0, 1, 2]);
    }
}

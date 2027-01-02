// SPDX-License-Identifier: Apache-2.0

//! What atomos asks of `wpa_supplicant` over a card's control socket
//! (hostap 2.12.2, `wpa_supplicant/ctrl_iface.c`), made of typed parts
//! alone: [`Request`], written by [`Request::text`].
//!
//! **No value can end a request or begin another.** A request is one
//! datagram, and `wpa_supplicant` reads the whole datagram as one command,
//! each value up to the end of it. So every word of a request is one of
//! this module's own, every number is written in decimal, an SSID in
//! hexadecimal (hostap's unquoted form of a byte string), and the one text
//! a person gives -- a passphrase -- is quoted and held to no control
//! character by its type ([`Quoted`]): neither a newline nor anything else
//! that could be read as the end of a line can stand in it.
//!
//! **What is never asked.** No request names a path, an engine or a module
//! (`pkcs11_engine_path`, `pkcs11_module_path`, `opensc_engine_path`;
//! CVE-2024-5290's class): a network block's fields are [`Field`]'s alone,
//! the settings [`Setting`]'s, and nothing else can be written.

use atomos_secret::Buffer;

use crate::supplicant::network::{BACKGROUND_SCAN, CIPHERS, KeyManagement, Protection};

/// The longest request `wpa_supplicant` reads: its buffer of a datagram
/// (`CTRL_IFACE_MAX_LEN`, 8,192 bytes, `ctrl_iface_unix.c`).
pub const LONGEST_REQUEST: usize = 8192;

/// Why a request could not be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A text to be quoted that holds a control character: a newline, or
    /// anything else that could end a line.
    #[error("a quoted value holds a control character, which could end the request")]
    ControlCharacter,
    /// A request longer than `wpa_supplicant` reads.
    #[error("a request of {0} bytes is longer than wpa_supplicant reads ({LONGEST_REQUEST})")]
    TooLong(usize),
}

/// A text written between quotes, as `wpa_supplicant` reads a string
/// value: free of every control character (`char::is_control`: C0, DEL
/// and C1), so that nothing in it can end the request. A quote inside it is
/// taken as it is: `wpa_supplicant` reads a quoted value up to its last
/// quote (`wpa_config_parse_string`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Quoted<'a>(&'a str);

impl<'a> Quoted<'a> {
    /// `text`, to be written between quotes.
    ///
    /// # Errors
    ///
    /// [`Error::ControlCharacter`] where `text` holds a control character.
    pub fn new(text: &'a str) -> Result<Self, Error> {
        if text.chars().any(char::is_control) {
            return Err(Error::ControlCharacter);
        }
        Ok(Self(text))
    }
}

impl std::fmt::Debug for Quoted<'_> {
    /// Never the text: a quoted value may be a passphrase.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Quoted(..)")
    }
}

/// A setting of the interface's (`SET`, `wpa_supplicant`'s global
/// configuration, which its process holds for its one interface).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setting {
    /// `pmf 1`: management frames protected wherever the network offers it
    /// (decision 0243, point 3).
    ProtectedFrames,
    /// `sae_pwe 1`: SAE's password element by hashing to it alone (H2E).
    HashToElementAlone,
    /// `sae_pwe 2`: by either, as the access point offers.
    HashToElementOrLooping,
}

impl Setting {
    /// The setting's name and value, as `SET` takes them.
    const fn words(self) -> &'static str {
        match self {
            Self::ProtectedFrames => "pmf 1",
            Self::HashToElementAlone => "sae_pwe 1",
            Self::HashToElementOrLooping => "sae_pwe 2",
        }
    }
}

/// A field of a network block (`SET_NETWORK`), each with the value it is
/// written with: the fields of [`crate::supplicant::network::FIELDS`] and
/// no other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field<'a> {
    /// `ssid`, in hexadecimal.
    Ssid(&'a [u8]),
    /// `key_mgmt`, its words apart by spaces.
    KeyManagement(&'a [KeyManagement]),
    /// `ieee80211w`, the protection of management frames.
    Protection(Protection),
    /// `ocv 1`: the operating channel validated (decision 0355).
    ChannelValidation,
    /// `beacon_prot 1`: the beacons protected (decision 0355).
    BeaconProtection,
    /// `proto RSN`.
    Protocol,
    /// `pairwise`, the ciphers of [`CIPHERS`].
    Pairwise,
    /// `group`, the ciphers of [`CIPHERS`].
    Group,
    /// `psk`, a pre-shared key's passphrase, quoted.
    Psk(Quoted<'a>),
    /// `sae_password`, SAE's password, quoted.
    SaePassword(Quoted<'a>),
    /// `scan_ssid 1`: looked for by its name, a hidden network.
    ScanSsid,
    /// `bgscan`, [`BACKGROUND_SCAN`], quoted.
    BackgroundScan,
}

impl Field<'_> {
    /// The field's name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Ssid(_) => "ssid",
            Self::KeyManagement(_) => "key_mgmt",
            Self::Protection(_) => "ieee80211w",
            Self::ChannelValidation => "ocv",
            Self::BeaconProtection => "beacon_prot",
            Self::Protocol => "proto",
            Self::Pairwise => "pairwise",
            Self::Group => "group",
            Self::Psk(_) => "psk",
            Self::SaePassword(_) => "sae_password",
            Self::ScanSsid => "scan_ssid",
            Self::BackgroundScan => "bgscan",
        }
    }

    /// The field's value written into `text`.
    fn write(&self, text: &mut Buffer) {
        match self {
            Self::Ssid(ssid) => text.extend_from_slice(atomos_hexadecimal::encode(ssid).as_bytes()),
            Self::KeyManagement(managements) => {
                for (index, management) in managements.iter().enumerate() {
                    if index > 0 {
                        text.push(b' ');
                    }
                    text.extend_from_slice(management.word().as_bytes());
                }
            }
            Self::Protection(protection) => {
                text.extend_from_slice(protection.number().to_string().as_bytes());
            }
            Self::ChannelValidation | Self::BeaconProtection | Self::ScanSsid => text.push(b'1'),
            Self::Protocol => text.extend_from_slice(b"RSN"),
            Self::Pairwise | Self::Group => text.extend_from_slice(CIPHERS.as_bytes()),
            Self::Psk(quoted) | Self::SaePassword(quoted) => quote(text, *quoted),
            Self::BackgroundScan => quote(text, Quoted(BACKGROUND_SCAN)),
        }
    }
}

/// Which BSS a `BSS` request asks for, by `wpa_supplicant`'s numbers of
/// its BSSs (`struct wpa_bss`'s `id`, given each BSS once and never again
/// while the process runs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    /// The first it holds (`FIRST`).
    First,
    /// The one after that of this number (`NEXT-<id>`).
    Next(u32),
    /// The one of this number (`ID-<id>`): never a bare number, which
    /// `wpa_supplicant` reads as a place in its list.
    Id(u32),
}

/// What a `BSS` request asks of a BSS (`MASK=`, `WPA_BSS_MASK_*` of
/// `wpa_ctrl.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mask {
    /// Its record without its elements: its number, BSSID, frequency,
    /// capabilities and signal (`ID | BSSID | FREQ | CAPABILITIES |
    /// LEVEL`).
    Record,
    /// Its information elements alone (`IE`): an answer is 4,096 bytes at
    /// most (`reply_size`), so alone they may be 2,045 bytes, the most the
    /// socket carries (decision 0243, point 1).
    Elements,
}

impl Mask {
    /// The mask's bits, in hexadecimal as `BSS` reads them.
    const fn bits(self) -> &'static str {
        match self {
            Self::Record => "97",
            Self::Elements => "400",
        }
    }
}

/// What a `GET_CAPABILITY` request asks that is answered with words: what
/// `wpa_supplicant` derived the card can do, from its driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    /// `key_mgmt`: the key managements.
    KeyManagement,
    /// `sae`: SAE's forms (`H2E`, `PK`).
    Sae,
}

impl Capability {
    /// The capability's word.
    const fn word(self) -> &'static str {
        match self {
            Self::KeyManagement => "key_mgmt",
            Self::Sae => "sae",
        }
    }
}

/// What a `GET_CAPABILITY` request asks that is answered `supported` or
/// `not supported` (`ctrl_iface.c`): whether the card can do it, as
/// `wpa_supplicant` derived from its driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Support {
    /// `ocv`: whether the operating channel is validated.
    ChannelValidation,
    /// `beacon_prot`: whether beacons are protected.
    BeaconProtection,
}

impl Support {
    /// The capability's word.
    const fn word(self) -> &'static str {
        match self {
            Self::ChannelValidation => "ocv",
            Self::BeaconProtection => "beacon_prot",
        }
    }
}

/// A scan asked for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Scan {
    /// The SSIDs asked for by name: the hidden networks looked for.
    pub ssids: Vec<Vec<u8>>,
    /// The frequencies scanned, in MHz; none for every channel.
    pub frequencies: Vec<u32>,
}

/// A request of `wpa_supplicant`'s, each of its parts typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request<'a> {
    /// `ATTACH`: what it says unasked sent to the socket that asks it.
    Attach,
    /// `PING`: answered `PONG` after every request sent before it.
    Ping,
    /// `STATUS`: the interface's state.
    Status,
    /// `SET`: a setting.
    Set(Setting),
    /// `BSS_EXPIRE_AGE`: how old, in seconds, a BSS not seen again may be.
    BssExpireAge(u32),
    /// `BSS_EXPIRE_COUNT`: after how many scans without it a BSS goes.
    BssExpireCount(u32),
    /// `MAC_RAND_SCAN scan enable=1`: each scan's probes from a random
    /// address of the driver's making, all of it random but the bits
    /// that make it locally administered and unicast -- no address and no
    /// mask named, so none of the card's own is kept.
    RandomScanAddress,
    /// `SCAN`: a scan, of the SSIDs and on the frequencies asked.
    Scan(&'a Scan),
    /// `REMOVE_NETWORK all`: every network block removed.
    RemoveNetworks,
    /// `ADD_NETWORK`: a network block added, answered with its number.
    AddNetwork,
    /// `SET_NETWORK`: a field of the block of this number.
    SetNetwork {
        /// The block's number.
        id: u32,
        /// The field, with its value.
        field: Field<'a>,
    },
    /// `SELECT_NETWORK`: the block of this number joined, and no other.
    SelectNetwork(u32),
    /// `BSS`: what it holds of a BSS.
    Bss {
        /// Which.
        which: Which,
        /// What of it.
        mask: Mask,
    },
    /// `GET_CAPABILITY`: what it derived the card can do.
    Capability(Capability),
    /// `GET_CAPABILITY`: whether it derived the card can do something.
    Supports(Support),
}

impl Request<'_> {
    /// The request's command: its first word.
    #[must_use]
    pub const fn command(&self) -> &'static str {
        match self {
            Self::Attach => "ATTACH",
            Self::Ping => "PING",
            Self::Status => "STATUS",
            Self::Set(_) => "SET",
            Self::BssExpireAge(_) => "BSS_EXPIRE_AGE",
            Self::BssExpireCount(_) => "BSS_EXPIRE_COUNT",
            Self::RandomScanAddress => "MAC_RAND_SCAN",
            Self::Scan(_) => "SCAN",
            Self::RemoveNetworks => "REMOVE_NETWORK",
            Self::AddNetwork => "ADD_NETWORK",
            Self::SetNetwork { .. } => "SET_NETWORK",
            Self::SelectNetwork(_) => "SELECT_NETWORK",
            Self::Bss { .. } => "BSS",
            Self::Capability(_) | Self::Supports(_) => "GET_CAPABILITY",
        }
    }

    /// The request's text, one datagram's: in a buffer wiped when it goes,
    /// as a block's field may carry a passphrase.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] for a request longer than `wpa_supplicant` reads
    /// -- a scan of more frequencies than any card has.
    pub fn text(&self) -> Result<Buffer, Error> {
        let mut text = Buffer::with_capacity(64);
        put(&mut text, self.command());
        match self {
            Self::Attach | Self::Ping | Self::Status | Self::AddNetwork => {}
            Self::RandomScanAddress => put(&mut text, " scan enable=1"),
            Self::RemoveNetworks => put(&mut text, " all"),
            Self::Set(setting) => {
                put(&mut text, " ");
                put(&mut text, setting.words());
            }
            Self::BssExpireAge(number)
            | Self::BssExpireCount(number)
            | Self::SelectNetwork(number) => put(&mut text, &format!(" {number}")),
            Self::Scan(scan) => {
                for ssid in &scan.ssids {
                    put(&mut text, " ssid ");
                    put(&mut text, &atomos_hexadecimal::encode(ssid));
                }
                if !scan.frequencies.is_empty() {
                    let frequencies: Vec<String> =
                        scan.frequencies.iter().map(u32::to_string).collect();
                    put(&mut text, " freq=");
                    put(&mut text, &frequencies.join(","));
                }
            }
            Self::SetNetwork { id, field } => {
                put(&mut text, &format!(" {id} {} ", field.name()));
                field.write(&mut text);
            }
            Self::Bss { which, mask } => {
                put(
                    &mut text,
                    &match which {
                        Which::First => " FIRST".to_owned(),
                        Which::Next(id) => format!(" NEXT-{id}"),
                        Which::Id(id) => format!(" ID-{id}"),
                    },
                );
                put(&mut text, " MASK=");
                put(&mut text, mask.bits());
            }
            Self::Capability(capability) => {
                put(&mut text, " ");
                put(&mut text, capability.word());
            }
            Self::Supports(support) => {
                put(&mut text, " ");
                put(&mut text, support.word());
            }
        }
        if text.len() > LONGEST_REQUEST {
            return Err(Error::TooLong(text.len()));
        }
        Ok(text)
    }
}

/// `words` written into `text`.
fn put(text: &mut Buffer, words: &str) {
    text.extend_from_slice(words.as_bytes());
}

/// `quoted` written between quotes into `text`.
fn quote(text: &mut Buffer, quoted: Quoted<'_>) {
    text.push(b'"');
    text.extend_from_slice(quoted.0.as_bytes());
    text.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::{
        Capability, Error, Field, LONGEST_REQUEST, Mask, Quoted, Request, Scan, Setting, Support,
        Which,
    };
    use crate::supplicant::network::{KeyManagement, Protection};

    /// The text of `request`, as a string.
    fn text(request: &Request<'_>) -> String {
        String::from_utf8(request.text().unwrap().expose_secret().to_vec()).unwrap()
    }

    /// Verifies: REQ-WIFI-5. Technique: partition. Oracle: specification.
    #[test]
    fn every_request_is_written_as_the_control_interface_reads_it() {
        let scan = Scan {
            ssids: vec![b"home".to_vec(), vec![0, 0xff]],
            frequencies: vec![2412, 5180],
        };
        let cases = [
            (Request::Attach, "ATTACH"),
            (Request::Ping, "PING"),
            (Request::Status, "STATUS"),
            (Request::Set(Setting::ProtectedFrames), "SET pmf 1"),
            (Request::Set(Setting::HashToElementAlone), "SET sae_pwe 1"),
            (
                Request::Set(Setting::HashToElementOrLooping),
                "SET sae_pwe 2",
            ),
            (Request::BssExpireAge(250), "BSS_EXPIRE_AGE 250"),
            (Request::BssExpireCount(2), "BSS_EXPIRE_COUNT 2"),
            (Request::RandomScanAddress, "MAC_RAND_SCAN scan enable=1"),
            (Request::Scan(&Scan::default()), "SCAN"),
            (
                Request::Scan(&scan),
                "SCAN ssid 686f6d65 ssid 00ff freq=2412,5180",
            ),
            (Request::RemoveNetworks, "REMOVE_NETWORK all"),
            (Request::AddNetwork, "ADD_NETWORK"),
            (Request::SelectNetwork(3), "SELECT_NETWORK 3"),
            (
                Request::Bss {
                    which: Which::First,
                    mask: Mask::Record,
                },
                "BSS FIRST MASK=97",
            ),
            (
                Request::Bss {
                    which: Which::Next(7),
                    mask: Mask::Record,
                },
                "BSS NEXT-7 MASK=97",
            ),
            (
                Request::Bss {
                    which: Which::Id(7),
                    mask: Mask::Elements,
                },
                "BSS ID-7 MASK=400",
            ),
            (
                Request::Capability(Capability::KeyManagement),
                "GET_CAPABILITY key_mgmt",
            ),
            (Request::Capability(Capability::Sae), "GET_CAPABILITY sae"),
            (
                Request::Supports(Support::ChannelValidation),
                "GET_CAPABILITY ocv",
            ),
            (
                Request::Supports(Support::BeaconProtection),
                "GET_CAPABILITY beacon_prot",
            ),
        ];
        for (request, said) in cases {
            assert_eq!(text(&request), said);
            assert!(said.starts_with(request.command()));
        }
        // What a refusal of the catching up names.
        assert_eq!(Request::Ping.command(), "PING");
    }

    /// Verifies: REQ-WIFI-5. Technique: partition. Oracle: specification.
    #[test]
    fn every_field_of_a_block_is_written_with_its_typed_value() {
        let managements = [KeyManagement::Sae, KeyManagement::WpaPsk];
        let passphrase = Quoted::new("correct \"horse\"").unwrap();
        let cases = [
            (Field::Ssid(b"home"), "ssid 686f6d65"),
            (Field::KeyManagement(&managements), "key_mgmt SAE WPA-PSK"),
            (Field::Protection(Protection::Required), "ieee80211w 2"),
            (Field::ChannelValidation, "ocv 1"),
            (Field::BeaconProtection, "beacon_prot 1"),
            (Field::Protocol, "proto RSN"),
            (Field::Pairwise, "pairwise CCMP GCMP CCMP-256 GCMP-256"),
            (Field::Group, "group CCMP GCMP CCMP-256 GCMP-256"),
            (Field::Psk(passphrase), "psk \"correct \"horse\"\""),
            (
                Field::SaePassword(passphrase),
                "sae_password \"correct \"horse\"\"",
            ),
            (Field::ScanSsid, "scan_ssid 1"),
            (Field::BackgroundScan, "bgscan \"simple:30:-65:300\""),
        ];
        for (field, said) in cases {
            let request = Request::SetNetwork { id: 0, field };
            assert_eq!(text(&request), format!("SET_NETWORK 0 {said}"));
            assert_eq!(said.split(' ').next(), Some(field.name()));
        }
    }

    /// Verifies: REQ-WIFI-5. Technique: partition. Oracle: specification.
    ///
    /// No value can end a request or begin another (decision 0243 point 1
    /// as amended): every control character of C0, DEL and C1 in a value to
    /// be quoted is refused by the type, and every printable text taken,
    /// quotes included.
    #[test]
    fn a_value_with_a_control_character_is_refused_at_its_type() {
        for control in (0_u32..0x20).chain(0x7f..0xa0) {
            let character = char::from_u32(control).unwrap();
            let text = format!("pass{character}word");
            assert_eq!(
                Quoted::new(&text),
                Err(Error::ControlCharacter),
                "{control}"
            );
        }
        for text in ["", "a\"b", "acht \u{e4}\u{f6}\u{fc}", "~!@#$%^&*()"] {
            assert!(Quoted::new(text).is_ok(), "{text}");
        }
        assert_eq!(
            Error::ControlCharacter.to_string(),
            "a quoted value holds a control character, which could end the request"
        );
        assert_eq!(
            format!("{:?}", Quoted::new("secret").unwrap()),
            "Quoted(..)"
        );
    }

    /// Verifies: REQ-WIFI-5. Technique: partition. Oracle: specification.
    #[test]
    fn a_request_longer_than_wpa_supplicant_reads_is_refused() {
        let scan = Scan {
            ssids: Vec::new(),
            frequencies: vec![5180; LONGEST_REQUEST / 5],
        };
        let refused = Request::Scan(&scan).text().unwrap_err();
        assert!(matches!(refused, Error::TooLong(length) if length > LONGEST_REQUEST));
        assert!(
            refused
                .to_string()
                .contains("longer than wpa_supplicant reads (8192)")
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! What `wpa_supplicant` answers a request with, read into typed records
//! (hostap 2.12.2, `wpa_supplicant/ctrl_iface.c`): [`read_reply`],
//! [`read_network`], [`read_status`], [`read_bss`], [`read_elements`],
//! [`read_capability`] and [`read_supported`] -- the readers the fuzz target
//! `read_supplicant_answer` feeds.
//!
//! **Bounded, and strict about what is read.** An answer is one datagram
//! of 4,096 bytes at most ([`LONGEST_ANSWER`], `reply_size`), its lines
//! `key=value` where it describes something. A key atomos reads is held to
//! the form `ctrl_iface.c` writes it in and refuses the whole answer where
//! it is of another; a key it does not read is passed over, as a newer
//! `wpa_supplicant` adds some. What anyone in radio range shapes -- a
//! BSS's elements -- is read as the hexadecimal it comes in, and is
//! [`crate::supplicant::elements`]'s to read after. An SSID is never read
//! from an answer: `wpa_supplicant` writes it escaped (`wpa_ssid_txt`),
//! and atomos reads a BSS's from its elements and a network's by its
//! block's number.

use atomos_network_plan::HardwareAddress;

/// The longest answer `wpa_supplicant` gives: its buffer of a reply
/// (`reply_size`, 4,096 bytes).
pub const LONGEST_ANSWER: usize = 4096;

/// What `wpa_supplicant` answers `PING` with.
pub const PONG: &[u8] = b"PONG\n";

/// The longest word of an answer atomos keeps: a state, a key
/// management's name, a capability.
pub const LONGEST_WORD: usize = 64;

/// The most words a capability is answered with.
pub const MOST_WORDS: usize = 64;

/// The capability bit of an infrastructure network's access point (IEEE
/// 802.11-2020, section 9.4.1.4: ESS).
const ESS: u16 = 1 << 0;

/// The capability bit of a network that encrypts (Privacy).
const PRIVACY: u16 = 1 << 4;

/// Why an answer was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// An answer longer than `wpa_supplicant` gives.
    #[error("an answer of {0} bytes is longer than wpa_supplicant gives ({LONGEST_ANSWER})")]
    TooLong(usize),
    /// An answer of another form than its request's: no line, or a word
    /// where a `key=value` line should be.
    #[error("the answer is not of its request's form")]
    Form,
    /// A value atomos reads that is not of its form.
    #[error("the answer's {key} is not {expected}")]
    Value {
        /// The key.
        key: &'static str,
        /// What it should be.
        expected: &'static str,
    },
    /// A value atomos needs, missing.
    #[error("the answer says no {0}")]
    Missing(&'static str),
}

/// What a request that does something was answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// `OK`: done.
    Done,
    /// `FAIL`: refused.
    Failed,
    /// `FAIL-BUSY`: refused while a scan of its runs.
    Busy,
    /// `UNKNOWN COMMAND`: a request this build does not know.
    Unknown,
}

impl std::fmt::Display for Reply {
    /// The reply as `wpa_supplicant` says it.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Done => "OK",
            Self::Failed => "FAIL",
            Self::Busy => "FAIL-BUSY",
            Self::Unknown => "UNKNOWN COMMAND",
        })
    }
}

/// An interface's state (`wpa_supplicant`'s `enum wpa_states`, as
/// `STATUS` says it: `wpa_supplicant_state_txt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    /// Not associated, nor trying.
    Disconnected,
    /// No network enabled to try.
    Inactive,
    /// The interface is disabled: rfkill, or its link down.
    InterfaceDisabled,
    /// Looking for a network.
    Scanning,
    /// Authenticating with an access point: SAE's exchange happens here.
    Authenticating,
    /// Associating with an access point.
    Associating,
    /// Associated, keys not yet agreed.
    Associated,
    /// The four-way handshake: a pre-shared key is proved here.
    FourWayHandshake,
    /// The group key handshake.
    GroupHandshake,
    /// Joined: keys agreed, traffic may flow.
    Completed,
    /// A state `wpa_supplicant` has no name for, or one a newer one adds.
    Unknown,
}

impl State {
    /// Every state.
    pub const ALL: [Self; 11] = [
        Self::Disconnected,
        Self::Inactive,
        Self::InterfaceDisabled,
        Self::Scanning,
        Self::Authenticating,
        Self::Associating,
        Self::Associated,
        Self::FourWayHandshake,
        Self::GroupHandshake,
        Self::Completed,
        Self::Unknown,
    ];

    /// The word `STATUS` says it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Disconnected => "DISCONNECTED",
            Self::Inactive => "INACTIVE",
            Self::InterfaceDisabled => "INTERFACE_DISABLED",
            Self::Scanning => "SCANNING",
            Self::Authenticating => "AUTHENTICATING",
            Self::Associating => "ASSOCIATING",
            Self::Associated => "ASSOCIATED",
            Self::FourWayHandshake => "4WAY_HANDSHAKE",
            Self::GroupHandshake => "GROUP_HANDSHAKE",
            Self::Completed => "COMPLETED",
            Self::Unknown => "UNKNOWN",
        }
    }
}

/// What `STATUS` says of the interface that atomos reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// `wpa_state`.
    pub state: State,
    /// `bssid`: the access point it is associated with.
    pub bssid: Option<[u8; 6]>,
    /// `freq`: that access point's frequency, in MHz.
    pub frequency: Option<u32>,
    /// `id`: the network block it is on.
    pub id: Option<u32>,
    /// `key_mgmt`: how the network it is on authenticates, as
    /// `wpa_key_mgmt_txt` names it (`SAE`, `WPA2-PSK`, `OWE`, `NONE`, ...).
    pub key_management: Option<String>,
    /// `sae_h2e`: whether SAE found its password element by hashing to it.
    pub hash_to_element: Option<bool>,
}

/// What a `BSS` request of [`crate::supplicant::request::Mask::Record`]
/// says of a BSS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bss {
    /// `id`: `wpa_supplicant`'s number of it.
    pub id: u32,
    /// `bssid`.
    pub bssid: [u8; 6],
    /// `freq`, in MHz.
    pub frequency: u32,
    /// `capabilities`: its capability information (IEEE 802.11-2020,
    /// section 9.4.1.4).
    pub capabilities: u16,
    /// `level`: its signal, in dBm.
    pub signal: i32,
}

impl Bss {
    /// Whether it encrypts (the Privacy bit).
    #[must_use]
    pub const fn privacy(&self) -> bool {
        self.capabilities & PRIVACY != 0
    }

    /// Whether it is an access point of an infrastructure network (the
    /// ESS bit) -- not an ad-hoc or a mesh station of the same name.
    #[must_use]
    pub const fn infrastructure(&self) -> bool {
        self.capabilities & ESS != 0
    }
}

/// What a request that does something was answered with.
///
/// # Errors
///
/// [`Error`] for an answer that is none of the four.
pub fn read_reply(answer: &[u8]) -> Result<Reply, Error> {
    match bounded(answer)? {
        b"OK\n" => Ok(Reply::Done),
        b"FAIL\n" => Ok(Reply::Failed),
        b"FAIL-BUSY\n" => Ok(Reply::Busy),
        b"UNKNOWN COMMAND\n" => Ok(Reply::Unknown),
        _ => Err(Error::Form),
    }
}

/// The number of the network block `ADD_NETWORK` added, or the reply it
/// was refused with.
///
/// # Errors
///
/// [`Error`] for an answer that is neither a number nor a reply.
pub fn read_network(answer: &[u8]) -> Result<Result<u32, Reply>, Error> {
    if let Ok(reply) = read_reply(answer) {
        return Ok(Err(reply));
    }
    let line = bounded(answer)?.strip_suffix(b"\n").ok_or(Error::Form)?;
    number(line, "network").map(Ok)
}

/// What `STATUS` says.
///
/// # Errors
///
/// [`Error`] for an answer with no state, or a value atomos reads of
/// another form.
pub fn read_status(answer: &[u8]) -> Result<Status, Error> {
    let mut state = None;
    let mut status = Status {
        state: State::Unknown,
        bssid: None,
        frequency: None,
        id: None,
        key_management: None,
        hash_to_element: None,
    };
    for (key, value) in lines(answer)? {
        match key {
            b"wpa_state" => {
                let word = word(value, "wpa_state")?;
                state = Some(
                    State::ALL
                        .into_iter()
                        .find(|state| state.word() == word)
                        .unwrap_or(State::Unknown),
                );
            }
            b"bssid" => status.bssid = Some(hardware(value, "bssid")?),
            b"freq" => status.frequency = Some(number(value, "freq")?),
            b"id" => status.id = Some(number(value, "id")?),
            b"key_mgmt" => status.key_management = Some(word(value, "key_mgmt")?.to_owned()),
            b"sae_h2e" => {
                status.hash_to_element = Some(match value {
                    b"0" => false,
                    b"1" => true,
                    _ => {
                        return Err(Error::Value {
                            key: "sae_h2e",
                            expected: "0 or 1",
                        });
                    }
                });
            }
            _ => {}
        }
    }
    status.state = state.ok_or(Error::Missing("wpa_state"))?;
    Ok(status)
}

/// What a `BSS` request of its record says: `None` for an empty answer,
/// the BSS not held (or none after the one asked about).
///
/// # Errors
///
/// [`Error`] for a record without its number, BSSID, frequency,
/// capabilities or signal, or one of them of another form.
pub fn read_bss(answer: &[u8]) -> Result<Option<Bss>, Error> {
    if bounded(answer)?.is_empty() {
        return Ok(None);
    }
    let (mut id, mut bssid, mut frequency, mut capabilities, mut signal) =
        (None, None, None, None, None);
    for (key, value) in lines(answer)? {
        match key {
            b"id" => id = Some(number(value, "id")?),
            b"bssid" => bssid = Some(hardware(value, "bssid")?),
            b"freq" => frequency = Some(number(value, "freq")?),
            b"capabilities" => {
                let digits = value.strip_prefix(b"0x").ok_or(Error::Value {
                    key: "capabilities",
                    expected: "0x and four hexadecimal digits",
                })?;
                let bytes: [u8; 2] =
                    atomos_hexadecimal::decode(digits).map_err(|_| Error::Value {
                        key: "capabilities",
                        expected: "0x and four hexadecimal digits",
                    })?;
                capabilities = Some(u16::from_be_bytes(bytes));
            }
            b"level" => {
                signal = Some(
                    text(value, "level")?
                        .parse::<i32>()
                        .map_err(|_| Error::Value {
                            key: "level",
                            expected: "a whole number",
                        })?,
                );
            }
            _ => {}
        }
    }
    Ok(Some(Bss {
        id: id.ok_or(Error::Missing("id"))?,
        bssid: bssid.ok_or(Error::Missing("bssid"))?,
        frequency: frequency.ok_or(Error::Missing("freq"))?,
        capabilities: capabilities.ok_or(Error::Missing("capabilities"))?,
        signal: signal.ok_or(Error::Missing("level"))?,
    }))
}

/// What a `BSS` request of its elements alone says: the elements' bytes,
/// or `None` for an empty answer -- a BSS no longer held, or one whose
/// elements do not fit in an answer, whose announcement is unreadable
/// (decision 0243, point 1).
///
/// # Errors
///
/// [`Error`] for an answer that is no `ie=` line, or hexadecimal of
/// another form.
pub fn read_elements(answer: &[u8]) -> Result<Option<Vec<u8>>, Error> {
    if bounded(answer)?.is_empty() {
        return Ok(None);
    }
    let lines = lines(answer)?;
    let [(b"ie", digits)] = lines.as_slice() else {
        return Err(Error::Form);
    };
    atomos_hexadecimal::decode(digits)
        .map(Some)
        .map_err(|_| Error::Value {
            key: "ie",
            expected: "lower-case hexadecimal, two digits a byte",
        })
}

/// What `GET_CAPABILITY` says: its words, [`MOST_WORDS`] of
/// [`LONGEST_WORD`] bytes at most -- an empty list where the card can
/// do none of it.
///
/// # Errors
///
/// [`Error`] for an answer of more words, or a longer one, or one that is
/// no printable word.
pub fn read_capability(answer: &[u8]) -> Result<Vec<String>, Error> {
    let line = bounded(answer)?;
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let words: Vec<&[u8]> = line
        .split(|byte| *byte == b' ')
        .filter(|word| !word.is_empty())
        .collect();
    if words.len() > MOST_WORDS {
        return Err(Error::Value {
            key: "capability",
            expected: "64 words at most",
        });
    }
    words
        .into_iter()
        .map(|said| word(said, "capability").map(str::to_owned))
        .collect()
}

/// What `GET_CAPABILITY` says of what the card can or cannot do
/// (`ocv`, `beacon_prot`): `supported` or `not supported`, as
/// `ctrl_iface.c` writes it, a newline after it or not.
///
/// # Errors
///
/// [`Error::Value`] for any other answer.
pub fn read_supported(answer: &[u8]) -> Result<bool, Error> {
    let line = bounded(answer)?;
    match line.strip_suffix(b"\n").unwrap_or(line) {
        b"supported" => Ok(true),
        b"not supported" => Ok(false),
        _ => Err(Error::Value {
            key: "capability",
            expected: "supported or not supported",
        }),
    }
}

/// `answer`, where it is no longer than `wpa_supplicant` answers.
fn bounded(answer: &[u8]) -> Result<&[u8], Error> {
    if answer.len() > LONGEST_ANSWER {
        return Err(Error::TooLong(answer.len()));
    }
    Ok(answer)
}

/// A line's key and value.
type Line<'a> = (&'a [u8], &'a [u8]);

/// Each `key=value` line of `answer`, each ended by a newline.
fn lines(answer: &[u8]) -> Result<Vec<Line<'_>>, Error> {
    let answer = bounded(answer)?;
    let body = answer.strip_suffix(b"\n").ok_or(Error::Form)?;
    body.split(|byte| *byte == b'\n')
        .map(|line| {
            let at = line
                .iter()
                .position(|byte| *byte == b'=')
                .ok_or(Error::Form)?;
            Ok((&line[..at], &line[at + 1..]))
        })
        .collect()
}

/// `value` as text of printable ASCII.
fn text<'a>(value: &'a [u8], key: &'static str) -> Result<&'a str, Error> {
    std::str::from_utf8(value)
        .ok()
        .filter(|text| text.bytes().all(|byte| byte.is_ascii_graphic()))
        .ok_or(Error::Value {
            key,
            expected: "printable ASCII",
        })
}

/// `value` as a word: printable ASCII of [`LONGEST_WORD`] bytes at most.
fn word<'a>(value: &'a [u8], key: &'static str) -> Result<&'a str, Error> {
    if value.is_empty() || value.len() > LONGEST_WORD {
        return Err(Error::Value {
            key,
            expected: "a word of 1 to 64 bytes",
        });
    }
    text(value, key)
}

/// `value` as a number in decimal.
fn number(value: &[u8], key: &'static str) -> Result<u32, Error> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return Err(Error::Value {
            key,
            expected: "a number in decimal",
        });
    }
    text(value, key)?.parse().map_err(|_| Error::Value {
        key,
        expected: "a number in decimal",
    })
}

/// `value` as a hardware address, as `MACSTR` writes one.
fn hardware(value: &[u8], key: &'static str) -> Result<[u8; 6], Error> {
    text(value, key)?
        .parse::<HardwareAddress>()
        .map(HardwareAddress::octets)
        .map_err(|_| Error::Value {
            key,
            expected: "a hardware address, six pairs of hexadecimal digits apart by colons",
        })
}

#[cfg(test)]
mod tests {
    use super::{
        Bss, Error, LONGEST_ANSWER, MOST_WORDS, Reply, State, Status, read_bss, read_capability,
        read_elements, read_network, read_reply, read_status, read_supported,
    };

    /// Verifies: REQ-WIFI-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_reply_is_one_of_four_words() {
        assert_eq!(read_reply(b"OK\n"), Ok(Reply::Done));
        assert_eq!(read_reply(b"FAIL\n"), Ok(Reply::Failed));
        assert_eq!(read_reply(b"FAIL-BUSY\n"), Ok(Reply::Busy));
        assert_eq!(read_reply(b"UNKNOWN COMMAND\n"), Ok(Reply::Unknown));
        for reply in [Reply::Done, Reply::Failed, Reply::Busy, Reply::Unknown] {
            let said = format!("{reply}\n");
            assert_eq!(read_reply(said.as_bytes()), Ok(reply));
        }
        for other in [&b"OK"[..], b"ok\n", b"", b"3\n"] {
            assert_eq!(read_reply(other), Err(Error::Form));
        }
    }

    /// Verifies: REQ-WIFI-6. Technique: partition. Oracle: specification.
    #[test]
    fn an_added_network_is_its_number_or_the_refusal() {
        assert_eq!(read_network(b"0\n"), Ok(Ok(0)));
        assert_eq!(read_network(b"17\n"), Ok(Ok(17)));
        assert_eq!(read_network(b"FAIL\n"), Ok(Err(Reply::Failed)));
        assert_eq!(read_network(b"17"), Err(Error::Form));
        assert_eq!(
            read_network(b"-1\n"),
            Err(Error::Value {
                key: "network",
                expected: "a number in decimal"
            })
        );
        assert!(read_network(b"99999999999\n").is_err());
    }

    /// A `STATUS` of a station joined by SAE, as 2.12.2's
    /// `wpa_supplicant_ctrl_iface_status` and `wpa_sm_get_status` write
    /// it (record 0539's join).
    const JOINED: &[u8] = b"bssid=02:00:00:00:01:00\nfreq=2412\nssid=sae-net\nid=0\n\
mode=station\npairwise_cipher=CCMP\ngroup_cipher=CCMP\nkey_mgmt=SAE\npmf=2\n\
mgmt_group_cipher=BIP\nsae_group=19\nsae_h2e=1\nsae_pk=0\nwpa_state=COMPLETED\n\
address=02:00:00:00:08:00\nuuid=d4b7f1e2-0000-5000-8000-020000000800\n";

    /// Verifies: REQ-WIFI-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_status_is_read_as_ctrl_iface_writes_it() {
        assert_eq!(
            read_status(JOINED),
            Ok(Status {
                state: State::Completed,
                bssid: Some([2, 0, 0, 0, 1, 0]),
                frequency: Some(2412),
                id: Some(0),
                key_management: Some("SAE".to_owned()),
                hash_to_element: Some(true),
            })
        );
        let idle = read_status(b"wpa_state=DISCONNECTED\naddress=02:00:00:00:08:00\n").unwrap();
        assert_eq!(idle.state, State::Disconnected);
        assert_eq!(idle.bssid, None);
        for state in State::ALL {
            let said = format!("wpa_state={}\n", state.word());
            assert_eq!(read_status(said.as_bytes()).unwrap().state, state);
        }
        assert_eq!(
            read_status(b"wpa_state=DANCING\n").unwrap().state,
            State::Unknown
        );
        assert_eq!(
            read_status(b"sae_h2e=0\nwpa_state=COMPLETED\n")
                .unwrap()
                .hash_to_element,
            Some(false)
        );
    }

    /// Verifies: REQ-WIFI-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_status_of_another_form_is_refused_naming_what() {
        let cases: [(&[u8], &str); 8] = [
            (b"address=x\n", "the answer says no wpa_state"),
            (
                b"wpa_state=COMPLETED",
                "the answer is not of its request's form",
            ),
            (b"wpa_state\n", "the answer is not of its request's form"),
            (
                b"wpa_state=\n",
                "the answer's wpa_state is not a word of 1 to 64 bytes",
            ),
            (
                b"bssid=02:00:00:00:01\nwpa_state=COMPLETED\n",
                "the answer's bssid is not a hardware address, six pairs of hexadecimal digits apart by colons",
            ),
            (
                b"freq=24x2\nwpa_state=COMPLETED\n",
                "the answer's freq is not a number in decimal",
            ),
            (
                b"key_mgmt=S\x07E\nwpa_state=COMPLETED\n",
                "the answer's key_mgmt is not printable ASCII",
            ),
            (
                b"sae_h2e=2\nwpa_state=COMPLETED\n",
                "the answer's sae_h2e is not 0 or 1",
            ),
        ];
        for (answer, said) in cases {
            assert_eq!(read_status(answer).unwrap_err().to_string(), said);
        }
        let long = vec![b'x'; LONGEST_ANSWER + 1];
        assert_eq!(read_status(&long), Err(Error::TooLong(LONGEST_ANSWER + 1)));
    }

    /// Verifies: REQ-WIFI-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_bss_s_record_is_read_and_an_empty_answer_is_none() {
        let record = b"id=7\nbssid=02:00:00:00:02:00\nfreq=5180\ncapabilities=0x0411\nlevel=-42\n";
        let bss = read_bss(record).unwrap().unwrap();
        assert_eq!(
            bss,
            Bss {
                id: 7,
                bssid: [2, 0, 0, 0, 2, 0],
                frequency: 5180,
                capabilities: 0x0411,
                signal: -42,
            }
        );
        assert!(bss.privacy() && bss.infrastructure());
        let ad_hoc = Bss {
            capabilities: 0x0002,
            ..bss
        };
        assert!(!ad_hoc.privacy() && !ad_hoc.infrastructure());
        assert_eq!(read_bss(b""), Ok(None));
        // A key the mask did not ask for, as a later hostap may add one.
        let more = b"id=7\nbssid=02:00:00:00:02:00\nnoise=-92\nfreq=5180\ncapabilities=0x0411\nlevel=-42\n";
        assert_eq!(read_bss(more), Ok(Some(bss)));
        for (cut, missing) in [
            (
                &b"bssid=02:00:00:00:02:00\nfreq=1\ncapabilities=0x0001\nlevel=1\n"[..],
                "id",
            ),
            (b"id=1\nfreq=1\ncapabilities=0x0001\nlevel=1\n", "bssid"),
            (
                b"id=1\nbssid=02:00:00:00:02:00\ncapabilities=0x0001\nlevel=1\n",
                "freq",
            ),
            (
                b"id=1\nbssid=02:00:00:00:02:00\nfreq=1\nlevel=1\n",
                "capabilities",
            ),
            (
                b"id=1\nbssid=02:00:00:00:02:00\nfreq=1\ncapabilities=0x0001\n",
                "level",
            ),
        ] {
            assert_eq!(read_bss(cut), Err(Error::Missing(missing)));
        }
        for (wrong, key) in [
            (&b"capabilities=0411\n"[..], "capabilities"),
            (b"capabilities=0x04\n", "capabilities"),
            (b"level=-4x\n", "level"),
            (b"id=x\n", "id"),
        ] {
            assert!(matches!(read_bss(wrong), Err(Error::Value { key: said, .. }) if said == key));
        }
    }

    /// Verifies: REQ-WIFI-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_bss_s_elements_are_read_from_their_hexadecimal() {
        assert_eq!(
            read_elements(b"ie=0004686f6d65\n"),
            Ok(Some(vec![0, 4, b'h', b'o', b'm', b'e']))
        );
        assert_eq!(read_elements(b"ie=\n"), Ok(Some(Vec::new())));
        // The whole record is empty where it does not fit (record 0539).
        assert_eq!(read_elements(b""), Ok(None));
        assert_eq!(
            read_elements(b"ie=0\n"),
            Err(Error::Value {
                key: "ie",
                expected: "lower-case hexadecimal, two digits a byte"
            })
        );
        assert_eq!(read_elements(b"ie=00\nid=1\n"), Err(Error::Form));
        assert_eq!(read_elements(b"beacon_ie=00\n"), Err(Error::Form));
        // 2,045 bytes of elements: the most an answer of 4,096 bytes holds.
        let mut most = b"ie=".to_vec();
        most.extend(atomos_hexadecimal::encode(vec![0xdd; 2045]).as_bytes());
        most.push(b'\n');
        assert_eq!(most.len(), 4094);
        assert_eq!(
            read_elements(&most).unwrap().map(|bytes| bytes.len()),
            Some(2045)
        );
    }

    /// Verifies: REQ-WIFI-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_capability_is_its_words() {
        assert_eq!(
            read_capability(b"NONE WPA-PSK WPA-EAP SAE OWE\n").unwrap(),
            ["NONE", "WPA-PSK", "WPA-EAP", "SAE", "OWE"]
        );
        assert_eq!(read_capability(b"H2E PK\n").unwrap(), ["H2E", "PK"]);
        assert_eq!(read_capability(b"supported\n").unwrap(), ["supported"]);
        assert_eq!(read_capability(b"\n").unwrap(), Vec::<String>::new());
        let many = "W ".repeat(MOST_WORDS + 1);
        assert!(read_capability(many.as_bytes()).is_err());
        assert!(read_capability(b"S\x01E\n").is_err());
        assert!(read_capability("x".repeat(65).as_bytes()).is_err());
    }

    /// Verifies: REQ-WIFI-6. Technique: partition. Oracle: specification
    /// (hostap 2.12.2's `ctrl_iface.c`).
    #[test]
    fn what_the_card_can_or_cannot_do_is_supported_or_not() {
        assert_eq!(read_supported(b"supported"), Ok(true));
        assert_eq!(read_supported(b"supported\n"), Ok(true));
        assert_eq!(read_supported(b"not supported"), Ok(false));
        assert_eq!(read_supported(b"not supported\n"), Ok(false));
        for other in [&b"FAIL\n"[..], b"supported\n\n", b"not", b""] {
            assert!(
                matches!(read_supported(other), Err(Error::Value { .. })),
                "{other:?}"
            );
        }
        assert_eq!(
            read_supported(&[b's'; LONGEST_ANSWER + 1]),
            Err(Error::TooLong(LONGEST_ANSWER + 1))
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! What `wpa_supplicant` says unasked on the socket that asked for it
//! (`ATTACH`), read into typed [`Event`]s: [`read`], the one reader of
//! them -- the fuzz target `read_supplicant_event` feeds it.
//!
//! An event is one datagram, `<level>` and then its text, as hostap
//! 2.12.2 writes it (`wpa_msg`, the names of `src/common/wpa_ctrl.h`).
//! Only what atomos acts on is read: a join completed, a disconnection
//! with its reason, an authentication and an association refused with
//! their status, a network held back with why, a network not found, a
//! scan's end, a BSS seen or gone, an operating channel that failed its
//! validation, an unprotected beacon, a request for a secret, and the
//! supplicant ending. Anything else -- the supplicant's own log lines
//! among them -- is no event.
//!
//! **Who sent it is the kernel's to say:** the socket it comes on is
//! connected to the card's supplicant, and a connected datagram socket
//! takes datagrams from its peer alone. **What it says is bounded:** a
//! datagram is read within [`LONGEST_EVENT`] bytes, each number within its
//! type, and an SSID `wpa_supplicant` writes escaped into an event is
//! never read -- a network is known by its block's number (`id=`).

use atomos_network_plan::HardwareAddress;

/// The longest event read: an answer's bound, `reply_size`, which every
/// event of `wpa_msg`'s stays within.
pub const LONGEST_EVENT: usize = 4096;

/// The longest word an event names a thing by: a secret's field, a
/// frame's kind.
pub const LONGEST_WORD: usize = 64;

/// Why an event was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A datagram longer than any event.
    #[error("an event of {0} bytes is longer than any wpa_supplicant says ({LONGEST_EVENT})")]
    TooLong(usize),
    /// A datagram with no `<level>` before its text.
    #[error("an event begins with no <level>")]
    Level,
    /// An event atomos reads that does not carry what it should.
    #[error("the event {name} does not carry {what}")]
    Shape {
        /// The event.
        name: &'static str,
        /// What it lacks, or holds of another form.
        what: &'static str,
    },
}

/// Why `wpa_supplicant` held a network back for a while
/// (`CTRL-EVENT-SSID-TEMP-DISABLED`'s `reason=`, `wpas_auth_failed`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// `WRONG_KEY`: the four-way handshake of a pre-shared key failed as a
    /// wrong passphrase makes it fail (`could_be_psk_mismatch`: a
    /// connection lost in the first four-way handshake with a pre-shared
    /// key, never SAE's, but for an inactivity or a mismatched element it
    /// said itself).
    WrongKey,
    /// `AUTH_FAILED`: an authentication failed.
    AuthenticationFailed,
    /// `CONN_FAILED`: connections failed.
    ConnectionFailed,
    /// `NO_PSK_AVAILABLE`: the block has no key to offer.
    NoKey,
    /// Another reason, by its word.
    Other(String),
}

/// A secret's field `wpa_supplicant` asks for (`CTRL-REQ-<field>-<id>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requested {
    /// The field: `PSK_PASSPHRASE`, `PASSWORD`, `IDENTITY`, ...
    pub field: String,
    /// The network block it asks it of.
    pub id: u32,
}

/// What `wpa_supplicant` said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// `CTRL-EVENT-CONNECTED`: a join completed -- keys agreed, traffic may
    /// flow -- with the access point `bssid`: after an association and
    /// after each roam.
    Connected {
        /// The access point.
        bssid: [u8; 6],
        /// The network block joined; `None` for none (`id=-1`).
        id: Option<u32>,
    },
    /// `CTRL-EVENT-DISCONNECTED`: an association ended.
    Disconnected {
        /// The access point it was with, or tried.
        bssid: [u8; 6],
        /// The IEEE 802.11 reason (table 9-49).
        reason: u16,
        /// Whether this station chose it.
        locally_generated: bool,
    },
    /// `CTRL-EVENT-AUTH-REJECT`: an access point refused an authentication.
    AuthenticationRejected {
        /// The access point.
        bssid: [u8; 6],
        /// The authentication algorithm (3: SAE).
        algorithm: u16,
        /// The transaction refused (SAE: 1 commit, 2 confirm).
        transaction: u16,
        /// The status it was refused with (table 9-50).
        status: u16,
    },
    /// `CTRL-EVENT-ASSOC-REJECT`: an access point refused an association.
    AssociationRejected {
        /// The status it was refused with.
        status: u16,
    },
    /// `CTRL-EVENT-SSID-TEMP-DISABLED`: a network held back for a while.
    Held {
        /// The network block.
        id: u32,
        /// Why.
        why: Held,
    },
    /// `CTRL-EVENT-NETWORK-NOT-FOUND`: no access point of the blocks in the
    /// last scan's results.
    NetworkNotFound,
    /// `CTRL-EVENT-SCAN-RESULTS`: a scan ended, its results taken in.
    ScanResults,
    /// `CTRL-EVENT-SCAN-FAILED`: a scan could not be made.
    ScanFailed,
    /// `CTRL-EVENT-BSS-ADDED`: a BSS seen first.
    BssAdded {
        /// `wpa_supplicant`'s number of it.
        id: u32,
        /// Its BSSID.
        bssid: [u8; 6],
    },
    /// `CTRL-EVENT-BSS-REMOVED`: a BSS gone.
    BssRemoved {
        /// `wpa_supplicant`'s number of it.
        id: u32,
        /// Its BSSID.
        bssid: [u8; 6],
    },
    /// `OCV-FAILURE`: an access point's operating channel information did
    /// not match the channel joined (IEEE 802.11-2020, section 12.2.9).
    ChannelValidationFailed {
        /// The access point.
        bssid: [u8; 6],
        /// The frame it came in (`eapol-key-m3`, `saquery-req`, ...).
        frame: String,
    },
    /// `CTRL-EVENT-UNPROT-BEACON`: a beacon without its protection from an
    /// access point that protects its beacons.
    UnprotectedBeacon {
        /// The access point.
        bssid: [u8; 6],
    },
    /// `CTRL-REQ-`: the supplicant asks for a secret of a network block.
    Requested(Requested),
    /// `CTRL-EVENT-TERMINATING`: the supplicant ends, and every block it
    /// held with it.
    Terminating,
}

/// What `datagram` tells, where it is an event atomos reads; `None` for
/// anything else.
///
/// # Errors
///
/// [`Error`] where the datagram is longer than any event, has no level, or
/// is an event atomos reads that does not carry what it should.
pub fn read(datagram: &[u8]) -> Result<Option<Event>, Error> {
    if datagram.len() > LONGEST_EVENT {
        return Err(Error::TooLong(datagram.len()));
    }
    let text = level(datagram)?;
    // `wpa_msg` ends no event with a newline; a line of the log may.
    let text = text.strip_suffix(b"\n").unwrap_or(text);
    let (name, rest) = split_name(text);
    let event = match name {
        b"CTRL-EVENT-CONNECTED" => connected(rest)?,
        b"CTRL-EVENT-DISCONNECTED" => Event::Disconnected {
            bssid: hardware(
                value(rest, b"bssid").ok_or(shape("CTRL-EVENT-DISCONNECTED", "its bssid"))?,
                "CTRL-EVENT-DISCONNECTED",
            )?,
            reason: short(
                value(rest, b"reason"),
                "CTRL-EVENT-DISCONNECTED",
                "its reason",
            )?,
            locally_generated: value(rest, b"locally_generated") == Some(b"1"),
        },
        b"CTRL-EVENT-AUTH-REJECT" => Event::AuthenticationRejected {
            bssid: hardware(word(rest, 0), "CTRL-EVENT-AUTH-REJECT")?,
            algorithm: short(
                value(rest, b"auth_type"),
                "CTRL-EVENT-AUTH-REJECT",
                "its auth_type",
            )?,
            transaction: short(
                value(rest, b"auth_transaction"),
                "CTRL-EVENT-AUTH-REJECT",
                "its auth_transaction",
            )?,
            status: short(
                value(rest, b"status_code"),
                "CTRL-EVENT-AUTH-REJECT",
                "its status_code",
            )?,
        },
        b"CTRL-EVENT-ASSOC-REJECT" => Event::AssociationRejected {
            status: short(
                value(rest, b"status_code"),
                "CTRL-EVENT-ASSOC-REJECT",
                "its status_code",
            )?,
        },
        b"CTRL-EVENT-SSID-TEMP-DISABLED" => held(rest)?,
        b"CTRL-EVENT-NETWORK-NOT-FOUND" => Event::NetworkNotFound,
        b"CTRL-EVENT-SCAN-RESULTS" => Event::ScanResults,
        b"CTRL-EVENT-SCAN-FAILED" => Event::ScanFailed,
        b"CTRL-EVENT-BSS-ADDED" => {
            let (id, bssid) = bss(rest, "CTRL-EVENT-BSS-ADDED")?;
            Event::BssAdded { id, bssid }
        }
        b"CTRL-EVENT-BSS-REMOVED" => {
            let (id, bssid) = bss(rest, "CTRL-EVENT-BSS-REMOVED")?;
            Event::BssRemoved { id, bssid }
        }
        b"OCV-FAILURE" => Event::ChannelValidationFailed {
            bssid: hardware(
                value(rest, b"addr").ok_or(shape("OCV-FAILURE", "its addr"))?,
                "OCV-FAILURE",
            )?,
            frame: bounded_word(
                value(rest, b"frame").ok_or(shape("OCV-FAILURE", "its frame"))?,
                "OCV-FAILURE",
                "its frame",
            )?
            .to_owned(),
        },
        b"CTRL-EVENT-UNPROT-BEACON" => Event::UnprotectedBeacon {
            bssid: hardware(word(rest, 0), "CTRL-EVENT-UNPROT-BEACON")?,
        },
        b"CTRL-EVENT-TERMINATING" => Event::Terminating,
        _ => match text.strip_prefix(b"CTRL-REQ-") {
            Some(request) => Event::Requested(requested(request)?),
            None => return Ok(None),
        },
    };
    Ok(Some(event))
}

/// `CTRL-EVENT-CONNECTED`'s `rest`: `- Connection to <bssid> completed
/// [id=<n> id_str=...]`.
fn connected(rest: &[u8]) -> Result<Event, Error> {
    let rest = rest
        .strip_prefix(b"- Connection to ")
        .ok_or(shape("CTRL-EVENT-CONNECTED", "its access point"))?;
    let bssid = hardware(word(rest, 0), "CTRL-EVENT-CONNECTED")?;
    let id = find(rest, b"[id=")
        .map(|at| signed(until(&rest[at + 4..], b' '), "CTRL-EVENT-CONNECTED"))
        .transpose()?
        .flatten();
    Ok(Event::Connected { bssid, id })
}

/// `CTRL-EVENT-SSID-TEMP-DISABLED`'s `rest`: `id=<n> ssid="<escaped>"
/// auth_failures=<n> duration=<n> reason=<word>`. The SSID, which anyone
/// in range names and which may hold ` reason=` itself, lies before the
/// reason, so the reason is the last.
fn held(rest: &[u8]) -> Result<Event, Error> {
    let name = "CTRL-EVENT-SSID-TEMP-DISABLED";
    let id = value(rest, b"id").ok_or(shape(name, "its id"))?;
    let at = rfind(rest, b" reason=").ok_or(shape(name, "its reason"))?;
    let why = match &rest[at + 8..] {
        b"WRONG_KEY" => Held::WrongKey,
        b"AUTH_FAILED" => Held::AuthenticationFailed,
        b"CONN_FAILED" => Held::ConnectionFailed,
        b"NO_PSK_AVAILABLE" => Held::NoKey,
        other => Held::Other(bounded_word(other, name, "its reason")?.to_owned()),
    };
    Ok(Event::Held {
        id: number(id, name, "its id")?,
        why,
    })
}

/// A BSS event's `rest`, `<id> <bssid>`, of the event `name`.
fn bss(rest: &[u8], name: &'static str) -> Result<(u32, [u8; 6]), Error> {
    Ok((
        number(word(rest, 0), name, "its number")?,
        hardware(word(rest, 1), name)?,
    ))
}

/// The text after a datagram's `<level>`.
fn level(datagram: &[u8]) -> Result<&[u8], Error> {
    let rest = datagram.strip_prefix(b"<").ok_or(Error::Level)?;
    let close = rest
        .iter()
        .position(|byte| *byte == b'>')
        .ok_or(Error::Level)?;
    if close == 0 || !rest[..close].iter().all(u8::is_ascii_digit) {
        return Err(Error::Level);
    }
    Ok(&rest[close + 1..])
}

/// An event's name and the text after it: its first word, and what
/// follows the space after it.
fn split_name(text: &[u8]) -> (&[u8], &[u8]) {
    match text.iter().position(|byte| *byte == b' ') {
        Some(at) => (&text[..at], &text[at + 1..]),
        None => (text, &b""[..]),
    }
}

/// A `CTRL-REQ-<field>-<id>:<text>` request's field and block, its text
/// passed over.
fn requested(request: &[u8]) -> Result<Requested, Error> {
    const NAME: &str = "CTRL-REQ-";
    let head = until(request, b':');
    let dash = head
        .iter()
        .rposition(|byte| *byte == b'-')
        .ok_or(shape(NAME, "its field and block"))?;
    let field = &head[..dash];
    if field.is_empty()
        || field.len() > LONGEST_WORD
        || !field
            .iter()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || *byte == b'_')
    {
        return Err(shape(NAME, "a field's name"));
    }
    Ok(Requested {
        field: String::from_utf8_lossy(field).into_owned(),
        id: number(&head[dash + 1..], NAME, "its block")?,
    })
}

/// The refusal of `name` for lacking `what`.
const fn shape(name: &'static str, what: &'static str) -> Error {
    Error::Shape { name, what }
}

/// The `index`th space-apart word of `text`, empty where it has none.
fn word(text: &[u8], index: usize) -> &[u8] {
    text.split(|byte| *byte == b' ').nth(index).unwrap_or(b"")
}

/// `text` up to the first `end`, or whole.
fn until(text: &[u8], end: u8) -> &[u8] {
    text.iter()
        .position(|byte| *byte == end)
        .map_or(text, |at| &text[..at])
}

/// Where `needle` first stands in `text`.
fn find(text: &[u8], needle: &[u8]) -> Option<usize> {
    text.windows(needle.len())
        .position(|window| window == needle)
}

/// Where `needle` last stands in `text`.
fn rfind(text: &[u8], needle: &[u8]) -> Option<usize> {
    text.windows(needle.len())
        .rposition(|window| window == needle)
}

/// The value of the space-apart word `key=value` of `text`, the first.
fn value<'a>(text: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    text.split(|byte| *byte == b' ').find_map(|word| {
        word.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix(b"="))
    })
}

/// `text` as a hardware address, as `MACSTR` writes one.
fn hardware(text: &[u8], name: &'static str) -> Result<[u8; 6], Error> {
    std::str::from_utf8(text)
        .ok()
        .and_then(|text| text.parse::<HardwareAddress>().ok())
        .map(HardwareAddress::octets)
        .ok_or(shape(name, "a hardware address where it names one"))
}

/// `text` as a number in decimal.
fn number(text: &[u8], name: &'static str, what: &'static str) -> Result<u32, Error> {
    if text.is_empty() || !text.iter().all(u8::is_ascii_digit) {
        return Err(shape(name, what));
    }
    std::str::from_utf8(text)
        .ok()
        .and_then(|text| text.parse().ok())
        .ok_or(shape(name, what))
}

/// `text`, where it is there, as a number of 16 bits.
fn short(text: Option<&[u8]>, name: &'static str, what: &'static str) -> Result<u16, Error> {
    let number = number(text.ok_or(shape(name, what))?, name, what)?;
    u16::try_from(number).map_err(|_| shape(name, what))
}

/// `text` as a block's number where it is one, `None` for `-1`, none.
fn signed(text: &[u8], name: &'static str) -> Result<Option<u32>, Error> {
    if text == b"-1" {
        return Ok(None);
    }
    number(text, name, "its block").map(Some)
}

/// `text` as a word: printable ASCII of [`LONGEST_WORD`] bytes at most.
fn bounded_word<'a>(
    text: &'a [u8],
    name: &'static str,
    what: &'static str,
) -> Result<&'a str, Error> {
    std::str::from_utf8(text)
        .ok()
        .filter(|text| {
            !text.is_empty()
                && text.len() <= LONGEST_WORD
                && text.bytes().all(|byte| byte.is_ascii_graphic())
        })
        .ok_or(shape(name, what))
}

#[cfg(test)]
mod tests {
    use super::{Error, Event, Held, LONGEST_EVENT, LONGEST_WORD, Requested, read};

    const AP: [u8; 6] = [2, 0, 0, 0, 1, 0];

    /// Each of `cases`' lines read as its event.
    fn read_as(cases: Vec<(&[u8], Event)>) {
        for (datagram, event) in cases {
            assert_eq!(
                read(datagram),
                Ok(Some(event)),
                "{}",
                String::from_utf8_lossy(datagram)
            );
        }
    }

    /// Verifies: REQ-WIFI-6. Technique: partition. Oracle: specification.
    ///
    /// A join's events as 2.12.2 sends them: record 0539's captures (the
    /// cases `wrongpsk`, `wrongsae`, `ocvpsk`, `ocvsae`) and the forms of
    /// `events.c` and `sme.c`.
    #[test]
    fn every_event_of_a_join_is_read_as_hostap_writes_it() {
        read_as(vec![
            (
                b"<3>CTRL-EVENT-CONNECTED - Connection to 02:00:00:00:01:00 completed [id=0 id_str=]",
                Event::Connected {
                    bssid: AP,
                    id: Some(0),
                },
            ),
            (
                b"<3>CTRL-EVENT-CONNECTED - Connection to 02:00:00:00:01:00 completed [id=-1 id_str=]",
                Event::Connected { bssid: AP, id: None },
            ),
            (
                b"<3>CTRL-EVENT-DISCONNECTED bssid=02:00:00:00:01:00 reason=15",
                Event::Disconnected {
                    bssid: AP,
                    reason: 15,
                    locally_generated: false,
                },
            ),
            (
                b"<3>CTRL-EVENT-DISCONNECTED bssid=02:00:00:00:01:00 reason=4 locally_generated=1",
                Event::Disconnected {
                    bssid: AP,
                    reason: 4,
                    locally_generated: true,
                },
            ),
            (
                b"<3>CTRL-EVENT-AUTH-REJECT 02:00:00:00:01:00 auth_type=3 auth_transaction=2 status_code=15",
                Event::AuthenticationRejected {
                    bssid: AP,
                    algorithm: 3,
                    transaction: 2,
                    status: 15,
                },
            ),
            (
                b"<3>CTRL-EVENT-ASSOC-REJECT bssid=02:00:00:00:01:00 status_code=17",
                Event::AssociationRejected { status: 17 },
            ),
            (
                b"<3>CTRL-EVENT-ASSOC-REJECT status_code=1 timeout",
                Event::AssociationRejected { status: 1 },
            ),
        ]);
    }

    /// Verifies: REQ-WIFI-6. Technique: partition. Oracle: specification.
    ///
    /// The events around a join as 2.12.2 sends them: a network held, the
    /// scans, the BSSs, operating channel validation, a request for a secret
    /// and the end (`events.c`, `notify.c`, `wpa_supplicant.c`).
    #[test]
    fn every_other_event_atomos_reads_is_read_as_hostap_writes_it() {
        read_as(vec![
            (
                b"<3>CTRL-EVENT-SSID-TEMP-DISABLED id=0 ssid=\"psk-net\" auth_failures=1 duration=10 reason=WRONG_KEY",
                Event::Held {
                    id: 0,
                    why: Held::WrongKey,
                },
            ),
            (
                b"<3>CTRL-EVENT-SSID-TEMP-DISABLED id=0 ssid=\"sae-net\" auth_failures=1 duration=10 reason=CONN_FAILED",
                Event::Held {
                    id: 0,
                    why: Held::ConnectionFailed,
                },
            ),
            (
                b"<3>CTRL-EVENT-SSID-TEMP-DISABLED id=4 ssid=\"x\" auth_failures=3 duration=30 reason=AUTH_FAILED",
                Event::Held {
                    id: 4,
                    why: Held::AuthenticationFailed,
                },
            ),
            (
                b"<3>CTRL-EVENT-SSID-TEMP-DISABLED id=4 ssid=\"x\" auth_failures=1 duration=10 reason=NO_PSK_AVAILABLE",
                Event::Held {
                    id: 4,
                    why: Held::NoKey,
                },
            ),
            (
                b"<3>CTRL-EVENT-SSID-TEMP-DISABLED id=4 ssid=\"x\" auth_failures=1 duration=10 reason=NEW_ONE",
                Event::Held {
                    id: 4,
                    why: Held::Other("NEW_ONE".to_owned()),
                },
            ),
            (b"<3>CTRL-EVENT-NETWORK-NOT-FOUND", Event::NetworkNotFound),
            (b"<3>CTRL-EVENT-SCAN-RESULTS ", Event::ScanResults),
            (b"<3>CTRL-EVENT-SCAN-RESULTS", Event::ScanResults),
            (b"<3>CTRL-EVENT-SCAN-FAILED ret=-16 retry=1", Event::ScanFailed),
            (
                b"<2>CTRL-EVENT-BSS-ADDED 7 02:00:00:00:01:00",
                Event::BssAdded { id: 7, bssid: AP },
            ),
            (
                b"<2>CTRL-EVENT-BSS-REMOVED 7 02:00:00:00:01:00",
                Event::BssRemoved { id: 7, bssid: AP },
            ),
            (
                b"<3>OCV-FAILURE addr=02:00:00:00:01:00 frame=eapol-key-m3 error=primary channel mismatch in received OCI (we use 2437 but receiver is using 2412)",
                Event::ChannelValidationFailed {
                    bssid: AP,
                    frame: "eapol-key-m3".to_owned(),
                },
            ),
            (
                b"<3>CTRL-EVENT-UNPROT-BEACON 02:00:00:00:01:00",
                Event::UnprotectedBeacon { bssid: AP },
            ),
            (
                b"<3>CTRL-REQ-PSK_PASSPHRASE-0:PSK passphrase needed for SSID home",
                Event::Requested(Requested {
                    field: "PSK_PASSPHRASE".to_owned(),
                    id: 0,
                }),
            ),
            (
                b"<3>CTRL-REQ-NEW_PASSWORD-12:New password needed for SSID x",
                Event::Requested(Requested {
                    field: "NEW_PASSWORD".to_owned(),
                    id: 12,
                }),
            ),
            (b"<3>CTRL-EVENT-TERMINATING", Event::Terminating),
            (b"<3>CTRL-EVENT-TERMINATING\n", Event::Terminating),
        ]);
    }

    /// Verifies: REQ-WIFI-6. Technique: partition. Oracle: specification.
    #[test]
    fn what_atomos_does_not_act_on_is_no_event() {
        for datagram in [
            &b"<3>CTRL-EVENT-NETWORK-ADDED 0"[..],
            b"<3>SME: Trying to authenticate with 02:00:00:00:00:00 (SSID='sae-net' freq=2412 MHz)",
            b"<3>Added BSSID 02:00:00:00:00:00 into ignore list, ignoring for 10 seconds",
            b"<3>WPA: 4-Way Handshake failed - pre-shared key may be incorrect",
            b"<3>CTRL-EVENT-SUBNET-STATUS-UPDATE status=0",
            b"<3>Unknown event 37",
            b"<3>",
            b"<2>CTRL-EVENT-SCAN-STARTED ",
        ] {
            assert_eq!(
                read(datagram),
                Ok(None),
                "{}",
                String::from_utf8_lossy(datagram)
            );
        }
    }

    /// Verifies: REQ-WIFI-6. Technique: partition. Oracle: specification.
    ///
    /// An SSID is anyone's to name, and `wpa_supplicant` writes it into
    /// the event: one that holds ` reason=` itself does not change the
    /// reason read.
    #[test]
    fn an_ssid_that_names_a_reason_does_not_change_the_one_read() {
        let forged = b"<3>CTRL-EVENT-SSID-TEMP-DISABLED id=2 ssid=\"a reason=WRONG_KEY b\" auth_failures=1 duration=10 reason=CONN_FAILED";
        assert_eq!(
            read(forged),
            Ok(Some(Event::Held {
                id: 2,
                why: Held::ConnectionFailed
            }))
        );
    }

    /// Verifies: REQ-WIFI-6. Technique: partition. Oracle: specification.
    #[test]
    fn an_event_without_what_it_carries_is_refused_naming_it() {
        let cases: [(&[u8], &str); 14] = [
            (
                b"<3>CTRL-EVENT-CONNECTED - Connection to 02:00:00 completed",
                "the event CTRL-EVENT-CONNECTED does not carry a hardware address where it names one",
            ),
            (
                b"<3>CTRL-EVENT-CONNECTED Connection to",
                "the event CTRL-EVENT-CONNECTED does not carry its access point",
            ),
            (
                b"<3>CTRL-EVENT-CONNECTED - Connection to 02:00:00:00:01:00 completed [id=x id_str=]",
                "the event CTRL-EVENT-CONNECTED does not carry its block",
            ),
            (
                b"<3>CTRL-EVENT-DISCONNECTED reason=3",
                "the event CTRL-EVENT-DISCONNECTED does not carry its bssid",
            ),
            (
                b"<3>CTRL-EVENT-DISCONNECTED bssid=02:00:00:00:01:00 reason=70000",
                "the event CTRL-EVENT-DISCONNECTED does not carry its reason",
            ),
            (
                b"<3>CTRL-EVENT-AUTH-REJECT 02:00:00:00:01:00 auth_type=3 status_code=1",
                "the event CTRL-EVENT-AUTH-REJECT does not carry its auth_transaction",
            ),
            (
                b"<3>CTRL-EVENT-ASSOC-REJECT bssid=02:00:00:00:01:00",
                "the event CTRL-EVENT-ASSOC-REJECT does not carry its status_code",
            ),
            (
                b"<3>CTRL-EVENT-SSID-TEMP-DISABLED ssid=\"x\" reason=WRONG_KEY",
                "the event CTRL-EVENT-SSID-TEMP-DISABLED does not carry its id",
            ),
            (
                b"<3>CTRL-EVENT-SSID-TEMP-DISABLED id=1 ssid=\"x\"",
                "the event CTRL-EVENT-SSID-TEMP-DISABLED does not carry its reason",
            ),
            (
                b"<3>CTRL-EVENT-SSID-TEMP-DISABLED id=1 ssid=\"x\" reason=",
                "the event CTRL-EVENT-SSID-TEMP-DISABLED does not carry its reason",
            ),
            (
                b"<2>CTRL-EVENT-BSS-ADDED x 02:00:00:00:01:00",
                "the event CTRL-EVENT-BSS-ADDED does not carry its number",
            ),
            (
                b"<3>OCV-FAILURE frame=eapol-key-m3",
                "the event OCV-FAILURE does not carry its addr",
            ),
            (
                b"<3>CTRL-REQ-psk-0:x",
                "the event CTRL-REQ- does not carry a field's name",
            ),
            (
                b"<3>CTRL-REQ-PASSWORD:x",
                "the event CTRL-REQ- does not carry its field and block",
            ),
        ];
        for (datagram, said) in cases {
            assert_eq!(
                read(datagram).unwrap_err().to_string(),
                said,
                "{}",
                String::from_utf8_lossy(datagram)
            );
        }
        assert!(matches!(
            read(b"<3>CTRL-EVENT-BSS-REMOVED 1 xx"),
            Err(Error::Shape { .. })
        ));
        assert!(matches!(
            read(b"<3>CTRL-EVENT-DISCONNECTED bssid=02:00:00:00:01 reason=3"),
            Err(Error::Shape { .. })
        ));
        assert!(matches!(
            read(b"<3>OCV-FAILURE addr=02:00 frame=eapol-key-m3"),
            Err(Error::Shape { .. })
        ));
        let long = format!(
            "<3>OCV-FAILURE addr=02:00:00:00:01:00 frame={}",
            "m".repeat(LONGEST_WORD + 1)
        );
        assert!(matches!(read(long.as_bytes()), Err(Error::Shape { .. })));
        assert!(matches!(
            read(b"<3>OCV-FAILURE addr=02:00:00:00:01:00"),
            Err(Error::Shape { .. })
        ));
        assert!(matches!(
            read(b"<3>CTRL-EVENT-UNPROT-BEACON"),
            Err(Error::Shape { .. })
        ));
        assert!(matches!(
            read(b"<3>CTRL-REQ-PASSWORD-x:y"),
            Err(Error::Shape { .. })
        ));
    }

    /// Verifies: REQ-WIFI-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_datagram_without_its_level_or_longer_than_any_event_is_refused() {
        for datagram in [&b"CTRL-EVENT-TERMINATING"[..], b"<>x", b"<3x>y", b"<3"] {
            assert_eq!(read(datagram), Err(Error::Level));
        }
        let long = vec![b'<'; LONGEST_EVENT + 1];
        assert_eq!(read(&long), Err(Error::TooLong(LONGEST_EVENT + 1)));
        assert_eq!(Error::Level.to_string(), "an event begins with no <level>");
    }
}

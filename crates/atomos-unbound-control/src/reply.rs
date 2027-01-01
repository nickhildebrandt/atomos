// SPDX-License-Identifier: Apache-2.0

//! Unbound's answer to a command, read.
//!
//! Unbound writes its answer as lines of text and closes the connection
//! (`daemon/remote.c`): `ok` alone for a command done that has nothing to
//! say; lines of what it says otherwise -- `zone <name> has no contents`
//! for a zone reloaded empty, its statistics for `stats`; and a first line
//! that begins with `error` where it refused the command, saying why (`error
//! no auth-zone <name>`, `error failed to read <name>`). Its own client
//! tells a refusal by that first line alone (`smallapp/unbound-control.c`,
//! `go_cmd`), and so does [`read`].
//!
//! The answer comes from Unbound's process, over a socket only its group
//! reaches; it is read as any input is all the same: total, within
//! [`MOST`] bytes, and as text a journal line may carry, every character
//! but the line's end and a tab a printable one.
//!
//! What Unbound says of a command is read further where a caller acts on
//! it: its list of authority zones ([`auth_zones`]), a line for each.

use atomos_dns::name::Name;

/// The most bytes of an answer read: the longest atomos asks for is a line
/// that names a zone, and `stats` of a machine with many threads is some
/// kilobytes.
pub const MOST: usize = 64 * 1024;

/// What Unbound answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// `ok`: done, with nothing to say.
    Done,
    /// Done, and what it said, its lines as written.
    Said(String),
    /// Refused, and why: its whole answer, the first line beginning with
    /// `error`.
    Refused(String),
}

atomos_error::error! {
    /// Why an answer does not read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Malformed {
        /// Nothing: Unbound closed the connection without an answer, as it does
        /// with a request it does not read at all.
        #[error("Unbound closed the connection without an answer")]
        Empty,
        /// More than [`MOST`] bytes.
        #[error("the answer is longer than the {MOST} bytes read of one")]
        TooLong,
        /// A byte that is no printable character, a tab or a line's end.
        #[error("the byte at {at} of the answer is no text Unbound writes")]
        NotText {
            /// Where, from the answer's first byte.
            at: usize,
        },
        /// The answer stops within a line: the connection closed before
        /// Unbound ended it.
        #[error("the answer ends within its last line")]
        CutShort,
    }
}

/// `answer`, all Unbound wrote before it closed the connection, read.
///
/// # Errors
///
/// [`Malformed`]: an empty answer, one longer than [`MOST`], one with a
/// byte that is no text of Unbound's, or one that stops within a line.
pub fn read(answer: &[u8]) -> Result<Reply, Malformed> {
    if answer.is_empty() {
        return Err(Malformed::Empty);
    }
    if answer.len() > MOST {
        return Err(Malformed::TooLong);
    }
    if let Some(at) = answer
        .iter()
        .position(|&byte| !(byte.is_ascii_graphic() || matches!(byte, b' ' | b'\t' | b'\n')))
    {
        return Err(Malformed::NotText { at });
    }
    if answer.last() != Some(&b'\n') {
        return Err(Malformed::CutShort);
    }
    // ASCII alone, by the check above.
    let text = String::from_utf8_lossy(answer).into_owned();
    if text.starts_with("error") {
        return Ok(Reply::Refused(text));
    }
    if text == "ok\n" {
        return Ok(Reply::Done);
    }
    Ok(Reply::Said(text))
}

/// One of Unbound's authority zones, as its list of them says it
/// (`list_auth_zones`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthZone {
    /// The zone's name.
    pub name: Name,
    /// What it holds.
    pub state: ZoneState,
    /// When Unbound acquired what it holds, in seconds since 1970 UTC, where
    /// it says (`soa_zone_acquired`): after a serial, for a zone read or
    /// transferred since Unbound started.
    pub acquired: Option<u32>,
}

/// What Unbound says of an authority zone's contents
/// (`do_list_auth_zones`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneState {
    /// `serial <n>`: read, its start of authority's serial `n`.
    Serial(u32),
    /// `no serial`: held with no start of authority, as a zone whose file
    /// is not there yet is.
    NoSerial,
    /// `expired`: a secondary's zone its primary did not refresh in time.
    Expired,
}

atomos_error::error! {
    /// Why an answer is no list of authority zones: its first line that is no
    /// zone's, by its number from 1.
    #[error("line {line} of Unbound's list of its authority zones is none it writes: {text:?}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NotAZoneList {
        /// The line's number, from 1.
        pub line: usize,
        /// The line.
        pub text: String,
    }
}

/// `said`, Unbound's answer to `list_auth_zones` (a [`Reply::Said`]'s
/// text), read: a zone for each line, `<name><TAB><state>` -- the name as
/// Unbound writes one, its final dot included, read as a name's text is
/// read (RFC 1035 section 5.1), and the state `serial <n>`, `no serial` or
/// `expired` -- in Unbound's order; none where it said nothing. After a
/// serial Unbound may write when it acquired the zone, `<TAB> since <s>`
/// and, where its C library formats times, ` <local time>` as
/// `%Y-%m-%dT%H:%M:%S` writes it: the seconds read, the local time, which
/// says them again, held to its form alone.
///
/// # Errors
///
/// [`NotAZoneList`]: a line with no tab, no name or the root's, a name
/// longer than a name is, a serial or a time of acquiring that is no
/// decimal number of at most 32 bits, a local time of another form, or
/// another state.
pub fn auth_zones(said: &str) -> Result<Vec<AuthZone>, NotAZoneList> {
    said.split_terminator('\n')
        .enumerate()
        .map(|(at, text)| {
            zone(text).ok_or_else(|| NotAZoneList {
                line: at + 1,
                text: text.to_owned(),
            })
        })
        .collect()
}

/// One line of a list of authority zones, read: a zone, or none.
fn zone(text: &str) -> Option<AuthZone> {
    let (name, state) = text.split_once('\t')?;
    let (state, acquired) = match state {
        "no serial" => (ZoneState::NoSerial, None),
        "expired" => (ZoneState::Expired, None),
        _ => {
            let (serial, acquired) = match state.strip_prefix("serial ")?.split_once("\t since ") {
                Some((serial, since)) => (serial, Some(acquired_at(since)?)),
                None => (state.strip_prefix("serial ")?, None),
            };
            (ZoneState::Serial(decimal(serial)?), acquired)
        }
    };
    // Unbound writes no zone at the root, nor one without its name.
    if name.is_empty() || name == "." {
        return None;
    }
    Some(AuthZone {
        name: name.parse().ok()?,
        state,
        acquired,
    })
}

/// When Unbound says it acquired a zone, `<s>` or `<s> <local time>`,
/// read: the seconds.
fn acquired_at(since: &str) -> Option<u32> {
    let (seconds, local) = match since.split_once(' ') {
        Some((seconds, local)) => (seconds, Some(local)),
        None => (since, None),
    };
    // `%Y-%m-%dT%H:%M:%S`: a year of four digits, then two digits each.
    let formed = |local: &str| {
        local.len() == 19
            && local.bytes().enumerate().all(|(at, byte)| match at {
                4 | 7 => byte == b'-',
                10 => byte == b'T',
                13 | 16 => byte == b':',
                _ => byte.is_ascii_digit(),
            })
    };
    if !local.is_none_or(formed) {
        return None;
    }
    decimal(seconds)
}

/// A decimal number of at most 32 bits, its digits alone, read.
fn decimal(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::{AuthZone, MOST, Malformed, NotAZoneList, Reply, ZoneState, auth_zones, read};

    /// Verifies: REQ-UNBOUND-2. Technique: partition. Oracle: specification.
    #[test]
    fn ok_is_done_an_error_first_is_refused_and_anything_else_is_said() {
        assert_eq!(read(b"ok\n"), Ok(Reply::Done));
        assert_eq!(
            read(b"error no auth-zone a.example\n"),
            Ok(Reply::Refused("error no auth-zone a.example\n".to_owned()))
        );
        // A refusal is told by its first line alone, as Unbound's own
        // client tells it; `error:` with its colon is one too.
        assert_eq!(
            read(b"error: no SOA in zone after read a.example\nmore\n"),
            Ok(Reply::Refused(
                "error: no SOA in zone after read a.example\nmore\n".to_owned()
            ))
        );
        assert_eq!(
            read(b"zone a.example has no contents\n"),
            Ok(Reply::Said("zone a.example has no contents\n".to_owned()))
        );
        // `ok` among other lines, or an error that is not first, is said.
        assert_eq!(read(b"ok\nok\n"), Ok(Reply::Said("ok\nok\n".to_owned())));
        assert_eq!(
            read(b"thread0.num.queries=1\nerror later\n"),
            Ok(Reply::Said(
                "thread0.num.queries=1\nerror later\n".to_owned()
            ))
        );
        assert_eq!(read(b"a\tb\n"), Ok(Reply::Said("a\tb\n".to_owned())));
    }

    /// Verifies: REQ-UNBOUND-3. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn an_answer_empty_too_long_not_text_or_cut_short_is_malformed() {
        assert_eq!(read(b""), Err(Malformed::Empty));
        let mut longest = vec![b'a'; MOST - 1];
        longest.push(b'\n');
        assert!(matches!(read(&longest), Ok(Reply::Said(_))));
        longest.insert(0, b'a');
        assert_eq!(read(&longest), Err(Malformed::TooLong));
        assert_eq!(read(b"ok\r\n"), Err(Malformed::NotText { at: 2 }));
        assert_eq!(read(b"\0"), Err(Malformed::NotText { at: 0 }));
        assert_eq!(read(b"ok\n\xc3\xa9\n"), Err(Malformed::NotText { at: 3 }));
        assert_eq!(read(b"\x7f\n"), Err(Malformed::NotText { at: 0 }));
        assert_eq!(read(b"ok"), Err(Malformed::CutShort));
        assert_eq!(read(b"ok\nerr"), Err(Malformed::CutShort));
    }

    /// Verifies: REQ-UNBOUND-22. Technique: partition. Oracle: specification.
    #[test]
    fn a_list_of_zones_is_a_name_and_a_state_a_line_and_none_where_nothing_was_said() {
        let zone = |name: &str, state, acquired| AuthZone {
            name: name.parse().expect("a name"),
            state,
            acquired,
        };
        assert_eq!(
            auth_zones(
                "absent.atomos.ts13.de.\tno serial\n\
                 feodo.threats.atomos.ts13.de.\tserial 4294967295\t since 1798354245 \
                 2026-12-27T06:50:45\n\
                 a\\032b.example.\tserial 0\n\
                 timeless.example.\tserial 3\t since 0\n\
                 kept.example.\texpired\n"
            ),
            Ok(vec![
                zone("absent.atomos.ts13.de", ZoneState::NoSerial, None),
                zone(
                    "feodo.threats.atomos.ts13.de",
                    ZoneState::Serial(u32::MAX),
                    Some(1_798_354_245)
                ),
                zone("a\\032b.example", ZoneState::Serial(0), None),
                zone("timeless.example", ZoneState::Serial(3), Some(0)),
                zone("kept.example", ZoneState::Expired, None),
            ])
        );
        assert_eq!(auth_zones(""), Ok(Vec::new()));
        // Each line that is no zone's, by its number.
        for (said, line) in [
            ("ok\n", 1),
            ("a.example.\tserial 1\nb.example. serial 2\n", 2),
            ("a.example.\tserial\n", 1),
            ("a.example.\tserial \n", 1),
            ("a.example.\tserial +1\n", 1),
            ("a.example.\tserial 4294967296\n", 1),
            ("a.example.\tserial 1 2\n", 1),
            ("a.example.\tfresh\n", 1),
            ("\tserial 1\n", 1),
            (".\tserial 1\n", 1),
            ("a..example.\tserial 1\n", 1),
            ("a.example.\tserial 1\t since\n", 1),
            ("a.example.\tserial 1\t since \n", 1),
            ("a.example.\tserial 1\t since 4294967296\n", 1),
            ("a.example.\tserial 1\t since 1 2026-12-27 06:50:45\n", 1),
            ("a.example.\tserial 1\t since 1 2026-12-27T06:50:4\n", 1),
            ("a.example.\tserial 1\t since 1 strftime-err-1\n", 1),
            ("a.example.\tserial 1\tsince 1\n", 1),
            ("a.example.\tno serial\t since 1\n", 1),
            ("a.example.\texpired\t since 1\n", 1),
        ] {
            let text = said.split_terminator('\n').nth(line - 1).expect("the line");
            assert_eq!(
                auth_zones(said),
                Err(NotAZoneList {
                    line,
                    text: text.to_owned()
                }),
                "{said:?}"
            );
        }
        assert_eq!(
            NotAZoneList {
                line: 2,
                text: "x".to_owned()
            }
            .to_string(),
            "line 2 of Unbound's list of its authority zones is none it writes: \"x\""
        );
    }

    mod properties {
        use proptest::prelude::*;

        use super::super::{MOST, Malformed, Reply, ZoneState, auth_zones, read};

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            /// Verifies: REQ-UNBOUND-3. Technique: property. Oracle: invariant.
            #[test]
            fn any_bytes_read_to_a_reply_or_a_reason(answer in proptest::collection::vec(any::<u8>(), 0..512)) {
                match read(&answer) {
                    Ok(Reply::Done) => prop_assert_eq!(&answer[..], b"ok\n"),
                    Ok(Reply::Said(text) | Reply::Refused(text)) => {
                        prop_assert_eq!(text.as_bytes(), &answer[..]);
                    }
                    Err(Malformed::NotText { at }) => {
                        let byte = answer[at];
                        prop_assert!(!(byte.is_ascii_graphic() || matches!(byte, b' ' | b'\t' | b'\n')));
                    }
                    Err(Malformed::Empty) => prop_assert!(answer.is_empty()),
                    Err(Malformed::CutShort) => prop_assert_ne!(answer.last(), Some(&b'\n')),
                    Err(Malformed::TooLong) => prop_assert!(answer.len() > MOST),
                }
            }

            /// Verifies: REQ-UNBOUND-2. Technique: property. Oracle: specification.
            #[test]
            fn every_answer_whose_first_line_begins_with_error_is_a_refusal(
                rest in "[ -~]{0,40}",
                more in "([ -~]{0,20}\n){0,3}",
            ) {
                let answer = format!("error{rest}\n{more}");
                prop_assert_eq!(read(answer.as_bytes()), Ok(Reply::Refused(answer.clone())));
            }

            /// Verifies: REQ-UNBOUND-4, REQ-UNBOUND-22. Technique: property.
            /// Oracle: invariant.
            #[test]
            fn any_text_reads_to_a_zone_a_line_or_the_line_that_is_none(said in "[ -~\t\n]{0,200}") {
                match auth_zones(&said) {
                    Ok(zones) => prop_assert_eq!(zones.len(), said.split_terminator('\n').count()),
                    Err(refused) => {
                        let line = said.split_terminator('\n').nth(refused.line - 1);
                        prop_assert_eq!(line, Some(refused.text.as_str()));
                    }
                }
            }

            /// Verifies: REQ-UNBOUND-22. Technique: property. Oracle: relation.
            #[test]
            fn any_zone_unbound_writes_reads_back_as_its_name_and_state(
                labels in proptest::collection::vec("[a-z0-9_-]{1,20}", 1..=4),
                serial in proptest::option::of(any::<u32>()),
                acquired in proptest::option::of(any::<u32>()),
                local in "([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})?",
            ) {
                let name = format!("{}.", labels.join("."));
                let since = |acquired: Option<u32>| match (acquired, local.as_str()) {
                    (None, _) => String::new(),
                    (Some(at), "") => format!("\t since {at}"),
                    (Some(at), local) => format!("\t since {at} {local}"),
                };
                let (state, acquired, written) = match serial {
                    Some(serial) => (ZoneState::Serial(serial), acquired, format!("serial {serial}{}", since(acquired))),
                    None => (ZoneState::NoSerial, None, "no serial".to_owned()),
                };
                let zones = auth_zones(&format!("{name}\t{written}\n")).expect("a zone");
                prop_assert_eq!(zones.len(), 1);
                prop_assert_eq!(zones[0].name.to_string(), labels.join("."));
                prop_assert_eq!(zones[0].state, state);
                prop_assert_eq!(zones[0].acquired, acquired);
            }
        }
    }
}

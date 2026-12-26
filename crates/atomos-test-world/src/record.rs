// SPDX-License-Identifier: Apache-2.0

//! The test daemon's records (docs/boot/testd.md, "Said on its line"): each
//! line the daemon says -- an answer, a summary, what came of what it was
//! asked -- travels to the harness as one record on its virtio console port,
//! `de.ts13.atomos.testd`, and never on the serial console, which the kernel and
//! systemd write into where they please (a line cut in two by their words,
//! or six lines lost in a terminal's reset, the 00-testgpu captures of
//! 2026-12-24). The port has one writer, the daemon; a record is how the
//! harness knows each of its lines whole, or knows that one was not.
//!
//! ## A record
//!
//! ```text
//! record   = RS length SP checksum SP payload LF
//! RS       = %x1E            ; ASCII's own record separator
//! length   = 1*7DIGIT        ; the payload's octets, decimal, no leading zero
//! checksum = 8HEXDIG         ; CRC-32 (IEEE 802.3) of the payload, lower case
//! payload  = *OCTET          ; the line, UTF-8, as the daemon says it
//! ```
//!
//! The length says where the payload ends, whatever octets it holds; the
//! separator says where a record begins, so a reader finds the next one
//! after anything that is no record; the checksum says the payload is the
//! one written. The line feed keeps the stream readable a record a line.
//! A line the daemon says holds no line break -- it folds one into `; `
//! before it writes -- and an answer's record holds the lines it wrote, a
//! suite's claim and each of its cases, a line each: [`Reading::said`], the
//! records' payloads one after another, is read back a line an answer.
//!
//! ## Reading
//!
//! [`read`] takes the octets the harness has so far -- QEMU's log of the
//! port, while the machine still runs -- and gives every record that is
//! whole, in order. What is no record is [`Damaged`], said with where it
//! was and why, never read as a line: octets before a separator, a header
//! that is none, a payload the checksum refuses or that is no text, and a
//! record cut short where another follows it (the machine reset within a
//! write). A record not yet whole at the end, with no whole record after
//! it, is [`Reading::pending`]: the rest of it may still come.

use std::fmt::Write as _;

/// The octet a record begins with: ASCII's record separator.
pub const SEPARATOR: u8 = 0x1E;

/// The longest payload a record carries: a mebibyte, far beyond any line
/// the daemon says, so that a length no writer wrote -- seven digits at
/// most -- never holds a reader waiting for octets that will not come.
pub const LONGEST: usize = 1 << 20;

/// The digits a length may have: those of [`LONGEST`].
const LENGTH_DIGITS: usize = 7;

/// The digits of a checksum.
const CHECKSUM_DIGITS: usize = 8;

/// The record carrying `line`: its separator, length, checksum, the line
/// and a line feed.
///
/// # Errors
///
/// [`TooLong`] where `line` is longer than [`LONGEST`]: no reader would
/// take it, so it is never written.
pub fn encoded(line: &str) -> Result<Vec<u8>, TooLong> {
    let payload = line.as_bytes();
    if payload.len() > LONGEST {
        return Err(TooLong(payload.len()));
    }
    let mut header = String::with_capacity(1 + LENGTH_DIGITS + 1 + CHECKSUM_DIGITS + 1);
    header.push(char::from(SEPARATOR));
    let _ = write!(
        header,
        "{} {:08x} ",
        payload.len(),
        atomos_crc::IEEE.checksum(payload)
    );
    let mut record = Vec::with_capacity(header.len() + payload.len() + 1);
    record.extend_from_slice(header.as_bytes());
    record.extend_from_slice(payload);
    record.push(b'\n');
    Ok(record)
}

/// A line longer than a record carries: how many octets it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a line of {0} octets is longer than a record carries ({LONGEST})")]
pub struct TooLong(pub usize);

/// Why octets were read as no record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Damage {
    /// Octets where a record should begin that do not begin with the
    /// separator.
    Stray,
    /// A separator not followed by a length, a space, a checksum and a
    /// space.
    Header,
    /// A length longer than [`LONGEST`].
    Length,
    /// The octet after the payload is no line feed.
    Unended,
    /// The payload is not what its checksum says.
    Checksum,
    /// The payload is no UTF-8.
    Text,
    /// A record cut short, another record begun after it.
    Cut,
}

impl Damage {
    /// Why, in words.
    #[must_use]
    pub fn why(self) -> &'static str {
        match self {
            Self::Stray => "octets that begin no record",
            Self::Header => "a separator with no length and checksum after it",
            Self::Length => "a length longer than a record carries",
            Self::Unended => "no line feed where its length says it ends",
            Self::Checksum => "a payload its checksum refuses",
            Self::Text => "a payload that is no UTF-8",
            Self::Cut => "a record cut short, another begun after it",
        }
    }
}

/// Octets read as no record: from where to where in what was read, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Damaged {
    /// The offset of its first octet.
    pub at: usize,
    /// The offset after its last octet: where the next record, or the end,
    /// begins.
    pub to: usize,
    /// Why it is no record.
    pub damage: Damage,
}

impl std::fmt::Display for Damaged {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "octets {} to {}: {}",
            self.at,
            self.to,
            self.damage.why()
        )
    }
}

/// What octets read as records hold.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reading<'a> {
    /// Each whole record's line, in order.
    pub lines: Vec<&'a str>,
    /// Where each whole record lies in the octets read, from its separator
    /// to after its line feed: one for each of [`Self::lines`], in order.
    /// What a reader reckons from where a record ends -- the stretch a reset
    /// it caused may cut, say -- by the reading itself.
    pub spans: Vec<std::ops::Range<usize>>,
    /// What was no record, in order.
    pub damaged: Vec<Damaged>,
    /// How many octets at the end are a record not yet whole, which more
    /// octets may complete.
    pub pending: usize,
}

impl Reading<'_> {
    /// Every whole record's line, each ended by a line feed: the text a
    /// reader of the daemon's lines reads.
    #[must_use]
    pub fn said(&self) -> String {
        self.lines.iter().fold(String::new(), |mut said, line| {
            said.push_str(line);
            said.push('\n');
            said
        })
    }
}

/// What one record's candidate, at a separator, came to.
enum Candidate<'a> {
    /// A record, and the offset after it.
    Whole(&'a str, usize),
    /// Not whole yet: the octets end within it.
    Short,
    /// No record, and why.
    Bad(Damage),
}

/// The record beginning at `start`, where `bytes[start]` is the separator.
fn candidate(bytes: &[u8], start: usize) -> Candidate<'_> {
    let after = start + 1;
    let Some((length, after)) = number(bytes, after, LENGTH_DIGITS, 10) else {
        let rest = &bytes[after..];
        // A zero with another digit after it is a leading zero, which no
        // more octets make a length: no header, at once, never waited for.
        if rest.len() > 1 && rest.starts_with(b"0") {
            return Candidate::Bad(Damage::Header);
        }
        return short_or(rest, LENGTH_DIGITS, u8::is_ascii_digit);
    };
    if length > LONGEST {
        return Candidate::Bad(Damage::Length);
    }
    let Some((checksum, after)) = number(bytes, after, CHECKSUM_DIGITS, 16) else {
        return short_or(
            &bytes[after..],
            CHECKSUM_DIGITS,
            |byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        );
    };
    let end = after + length;
    let Some(&ended) = bytes.get(end) else {
        return Candidate::Short;
    };
    if ended != b'\n' {
        return Candidate::Bad(Damage::Unended);
    }
    let payload = &bytes[after..end];
    if usize::try_from(atomos_crc::IEEE.checksum(payload)).ok() != Some(checksum) {
        return Candidate::Bad(Damage::Checksum);
    }
    match std::str::from_utf8(payload) {
        Ok(line) => Candidate::Whole(line, end + 1),
        Err(_) => Candidate::Bad(Damage::Text),
    }
}

/// Short where `rest`, the octets after what was read of a header, could
/// still begin its next number -- at most `digits` octets, each a `digit`
/// -- and end there; else a header that is none.
fn short_or<'a>(rest: &[u8], digits: usize, digit: fn(&u8) -> bool) -> Candidate<'a> {
    if rest.len() <= digits && rest.iter().all(digit) {
        Candidate::Short
    } else {
        Candidate::Bad(Damage::Header)
    }
}

/// The number at `from` in `radix`, of at least one and at most `digits`
/// digits (decimal without a leading zero, hexadecimal of exactly
/// `digits` lower-case digits), followed by a space: the number and the
/// offset after the space.
fn number(bytes: &[u8], from: usize, digits: usize, radix: u32) -> Option<(usize, usize)> {
    let rest = bytes.get(from..)?;
    let count = rest
        .iter()
        .take(digits + 1)
        .take_while(|byte| match radix {
            10 => byte.is_ascii_digit(),
            _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        })
        .count();
    let wanted = match radix {
        10 => (1..=digits).contains(&count) && (count == 1 || rest[0] != b'0'),
        _ => count == digits,
    };
    if !wanted || rest.get(count) != Some(&b' ') {
        return None;
    }
    let text = std::str::from_utf8(&rest[..count]).ok()?;
    let value = usize::from_str_radix(text, radix).ok()?;
    Some((value, from + count + 1))
}

/// Every record in `bytes`, what is no record, and how much at the end is
/// not whole yet.
#[must_use]
pub fn read(bytes: &[u8]) -> Reading<'_> {
    let mut reading = Reading::default();
    // Where a candidate not whole yet began: a record cut short, up to the
    // next whole one, if one follows; the pending end if none does.
    let mut short: Option<usize> = None;
    let mut at = 0;
    while at < bytes.len() {
        let start = next_separator(bytes, at);
        if start > at && short.is_none() {
            reading.damaged.push(Damaged {
                at,
                to: start,
                damage: Damage::Stray,
            });
        }
        if start == bytes.len() {
            break;
        }
        match candidate(bytes, start) {
            Candidate::Whole(line, end) => {
                if let Some(from) = short.take() {
                    reading.damaged.push(Damaged {
                        at: from,
                        to: start,
                        damage: Damage::Cut,
                    });
                }
                reading.lines.push(line);
                reading.spans.push(start..end);
                at = end;
            }
            Candidate::Short => {
                short.get_or_insert(start);
                at = start + 1;
            }
            Candidate::Bad(damage) => {
                let to = next_separator(bytes, start + 1);
                if short.is_none() {
                    reading.damaged.push(Damaged {
                        at: start,
                        to,
                        damage,
                    });
                }
                at = to;
            }
        }
    }
    if let Some(from) = short {
        reading.pending = bytes.len() - from;
    }
    reading
}

/// The offset of the next separator from `from`, or the end.
fn next_separator(bytes: &[u8], from: usize) -> usize {
    bytes
        .get(from..)
        .and_then(|rest| rest.iter().position(|byte| *byte == SEPARATOR))
        .map_or(bytes.len(), |found| from + found)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Damage, Damaged, LONGEST, Reading, SEPARATOR, TooLong, encoded, read};

    fn records(lines: &[&str]) -> Vec<u8> {
        lines
            .iter()
            .flat_map(|line| encoded(line).expect("short"))
            .collect()
    }

    /// Verifies: REQ-TEST-2. Technique: boundary. Oracle: specification (the record's grammar; zlib's CRC-32).
    #[test]
    fn a_record_is_its_separator_length_checksum_line_and_line_feed() {
        // CRC-32 of "TESTD ok a [b:1]", as zlib's crc32 says it.
        let checksum = atomos_crc::IEEE.checksum(b"TESTD ok a [b:1]");
        assert_eq!(
            encoded("TESTD ok a [b:1]").expect("short"),
            format!("\u{1e}16 {checksum:08x} TESTD ok a [b:1]\n").into_bytes()
        );
        assert_eq!(
            encoded("").expect("short"),
            b"\x1e0 00000000 \n".to_vec(),
            "an empty line, whose checksum is zero"
        );
    }

    /// Verifies: REQ-TEST-2. Technique: boundary. Oracle: specification (the longest payload).
    #[test]
    fn a_line_longer_than_a_record_carries_is_never_written() {
        let long = "x".repeat(LONGEST + 1);
        assert_eq!(encoded(&long), Err(TooLong(LONGEST + 1)));
        assert_eq!(
            TooLong(LONGEST + 1).to_string(),
            "a line of 1048577 octets is longer than a record carries (1048576)"
        );
        let longest = "x".repeat(LONGEST);
        let record = encoded(&longest).expect("the longest carried");
        assert_eq!(read(&record).lines, [longest.as_str()]);
    }

    /// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (what was written).
    #[test]
    fn records_are_read_back_whole_and_in_order_with_breaks_and_tabs_in_them() {
        let lines = [
            "TESTD ok a [b:1]\t\ttook=1",
            "TESTD rebooting failed\tFailed to reboot:\nbus gone",
            "",
            "ZFS dataset tank 123",
        ];
        let bytes = records(&lines);
        let reading = read(&bytes);
        // Each record from its separator to after its line feed: a header
        // of its separator, its length, a space, eight digits and a space.
        let spans = lines
            .iter()
            .scan(0, |at, line| {
                let start = *at;
                *at += 1 + line.len().to_string().len() + 1 + 8 + 1 + line.len() + 1;
                Some(start..*at)
            })
            .collect::<Vec<_>>();
        assert_eq!(spans.last().map(|last| last.end), Some(bytes.len()));
        assert_eq!(
            reading,
            Reading {
                lines: lines.to_vec(),
                spans,
                damaged: Vec::new(),
                pending: 0,
            }
        );
        assert_eq!(
            reading.said(),
            "TESTD ok a [b:1]\t\ttook=1\nTESTD rebooting failed\tFailed to reboot:\nbus gone\n\n\
             ZFS dataset tank 123\n"
        );
    }

    /// Verifies: REQ-TEST-3. Technique: boundary. Oracle: specification (a pending end).
    #[test]
    fn a_record_not_whole_yet_is_pending_at_every_point_it_can_be_cut() {
        let whole = records(&["TESTD summary 1 answered, 0 failed"]);
        let first = records(&["TESTD ok a [b:1]"]);
        for cut in 1..whole.len() {
            let mut bytes = first.clone();
            bytes.extend_from_slice(&whole[..cut]);
            let reading = read(&bytes);
            assert_eq!(reading.lines, ["TESTD ok a [b:1]"], "cut at {cut}");
            assert_eq!(reading.damaged, [], "cut at {cut}");
            assert_eq!(reading.pending, cut, "cut at {cut}");
        }
    }

    /// Verifies: REQ-TEST-3. Technique: fault-injection. Oracle: specification (the next record read whole).
    #[test]
    fn a_record_cut_short_by_a_reset_is_said_and_the_next_one_read() {
        let cut = records(&["TESTD ok first [a:1]"]);
        let next = records(&["TESTD ok second [a:2]"]);
        for at in 1..cut.len() - 1 {
            let mut bytes = cut[..at].to_vec();
            bytes.extend_from_slice(&next);
            let reading = read(&bytes);
            assert_eq!(reading.lines, ["TESTD ok second [a:2]"], "cut at {at}");
            assert_eq!(reading.pending, 0, "cut at {at}");
            // Said as one stretch of octets up to the next record: cut
            // short where the next record did not fill its length, else
            // whatever its header or payload came to.
            assert_eq!(reading.damaged.len(), 1, "cut at {at}");
            let damaged = reading.damaged[0];
            assert_eq!((damaged.at, damaged.to), (0, at), "cut at {at}");
            assert!(
                matches!(
                    damaged.damage,
                    Damage::Cut | Damage::Header | Damage::Unended | Damage::Checksum
                ),
                "cut at {at}: {damaged:?}"
            );
        }
    }

    /// Verifies: REQ-TEST-3. Technique: fault-injection. Oracle: specification (cut short, the next record read whole).
    #[test]
    fn a_record_whose_length_outruns_what_came_is_cut_short_where_a_whole_one_follows() {
        // A reset within a long record: its length says more than the rest
        // of the log holds, and the next boot's record comes after it.
        let mut bytes = b"\x1e1000 00000000 TESTD ok weather [desktop:35:3]\t/usr/".to_vec();
        let cut = bytes.len();
        bytes.extend_from_slice(&records(&["TESTD ok ssh:host_key_withheld [ssh:-]"]));
        let reading = read(&bytes);
        assert_eq!(reading.lines, ["TESTD ok ssh:host_key_withheld [ssh:-]"]);
        assert_eq!(
            reading.damaged,
            [Damaged {
                at: 0,
                to: cut,
                damage: Damage::Cut
            }]
        );
        assert_eq!(reading.pending, 0);
    }

    /// Verifies: REQ-TEST-3. Technique: fault-injection. Oracle: specification (both records read, the stray stretch said).
    #[test]
    fn what_another_writer_put_between_records_is_said_and_both_records_read() {
        let mut bytes = records(&["TESTD ok a [b:1]"]);
        bytes.extend_from_slice(b"[   15.120799] a");
        bytes.extend_from_slice(&records(&["TESTD ok c [d:2]"]));
        let reading = read(&bytes);
        assert_eq!(reading.lines, ["TESTD ok a [b:1]", "TESTD ok c [d:2]"]);
        // The first record is 30 octets: its separator, `16 `, eight digits
        // and a space, its 16 of payload and a line feed.
        assert_eq!(
            reading.damaged,
            [Damaged {
                at: 30,
                to: 46,
                damage: Damage::Stray
            }]
        );
        assert_eq!(
            reading.damaged[0].to_string(),
            "octets 30 to 46: octets that begin no record"
        );
    }

    /// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (each damage and its words).
    #[test]
    fn each_kind_of_damage_is_said_with_its_reason() {
        let good = |line: &str| encoded(line).expect("short");
        let mut checksum = good("TESTD ok a [b:1]");
        let last = checksum.len() - 2;
        checksum[last] ^= 1;
        let mut unended = good("TESTD ok a [b:1]");
        let end = unended.len() - 1;
        unended[end] = b' ';
        let text = {
            // A payload of one octet that is no UTF-8, with its own checksum.
            let mut record =
                format!("\u{1e}1 {:08x} ", atomos_crc::IEEE.checksum(&[0xFF])).into_bytes();
            record.extend_from_slice(&[0xFF, b'\n']);
            record
        };
        for (bytes, damage) in [
            (checksum, Damage::Checksum),
            (unended, Damage::Unended),
            (text, Damage::Text),
            (b"\x1e12x 00000000 ".to_vec(), Damage::Header),
            (b"\x1e012 00000000 ".to_vec(), Damage::Header),
            (b"\x1e1 0000000g x\n".to_vec(), Damage::Header),
            (b"\x1e1 0000000A x\n".to_vec(), Damage::Header),
            (b"\x1e9999999 00000000 ".to_vec(), Damage::Length),
            (b"stray".to_vec(), Damage::Stray),
        ] {
            let mut followed = bytes.clone();
            followed.extend_from_slice(&good("TESTD ok after [c:3]"));
            let reading = read(&followed);
            assert_eq!(reading.lines, ["TESTD ok after [c:3]"], "{damage:?}");
            assert_eq!(
                reading.damaged,
                [Damaged {
                    at: 0,
                    to: bytes.len(),
                    damage
                }],
                "{damage:?}"
            );
            assert_eq!(reading.pending, 0, "{damage:?}");
        }
        for (damage, why) in [
            (Damage::Stray, "octets that begin no record"),
            (
                Damage::Header,
                "a separator with no length and checksum after it",
            ),
            (Damage::Length, "a length longer than a record carries"),
            (
                Damage::Unended,
                "no line feed where its length says it ends",
            ),
            (Damage::Checksum, "a payload its checksum refuses"),
            (Damage::Text, "a payload that is no UTF-8"),
            (Damage::Cut, "a record cut short, another begun after it"),
        ] {
            assert_eq!(damage.why(), why);
        }
    }

    /// Verifies: REQ-TEST-3. Technique: boundary. Oracle: specification (a pending end).
    #[test]
    fn what_is_no_record_after_a_pending_end_is_part_of_that_end() {
        // A record whose length says more than came, and octets after it
        // that are no record: still the record not whole yet, and nothing
        // said damaged, as the rest of it may still come.
        let mut bytes = b"\x1e40 00000000 TESTD ok".to_vec();
        bytes.push(SEPARATOR);
        bytes.extend_from_slice(b"1x");
        let reading = read(&bytes);
        assert_eq!(reading.lines, Vec::<&str>::new());
        assert_eq!(reading.damaged, []);
        assert_eq!(reading.pending, bytes.len());
    }

    /// Verifies: REQ-TEST-3. Technique: boundary. Oracle: specification (nothing, or a pending end).
    #[test]
    fn nothing_read_is_nothing_said() {
        assert_eq!(read(b""), Reading::default());
        assert_eq!(read(b"").said(), "");
        assert_eq!(read(&[SEPARATOR]).pending, 1);
        assert_eq!(read(b"\x1e1").pending, 2);
        assert_eq!(read(b"\x1e1 0000").pending, 7);
    }

    /// Verifies: REQ-TEST-3. Technique: boundary. Oracle: specification (a length has no leading zero).
    /// A length begun with a zero and another digit after it can never
    /// become one, whatever comes: no header at once, never a pending end
    /// waited for. A zero alone may still be the empty line's length.
    #[test]
    fn a_length_with_a_leading_zero_is_no_header_at_once() {
        for bytes in [&b"\x1e01"[..], b"\x1e00", b"\x1e0123456"] {
            let reading = read(bytes);
            assert_eq!(reading.pending, 0, "{bytes:?}");
            assert_eq!(
                reading.damaged,
                [Damaged {
                    at: 0,
                    to: bytes.len(),
                    damage: Damage::Header
                }],
                "{bytes:?}"
            );
        }
        assert_eq!(read(b"\x1e0").pending, 2, "the empty line's length, maybe");
        assert_eq!(read(b"\x1e0 ").pending, 3);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TEST-3. Technique: property. Oracle: relation (a round trip).
        /// Every sequence of lines, written as records, is read back as
        /// itself, whole.
        #[test]
        fn records_are_read_back_as_the_lines_written(lines in proptest::collection::vec(".*", 0..8)) {
            let bytes: Vec<u8> = lines.iter().flat_map(|line| encoded(line).expect("short")).collect();
            let reading = read(&bytes);
            prop_assert_eq!(&reading.lines, &lines.iter().map(String::as_str).collect::<Vec<_>>());
            prop_assert!(reading.damaged.is_empty());
            prop_assert_eq!(reading.pending, 0);
        }

        /// Verifies: REQ-TEST-3. Technique: property. Oracle: relation (the lines written read back).
        /// Octets of another writer between records -- anything without a
        /// separator -- lose no record, and are said.
        #[test]
        fn foreign_octets_between_records_lose_none(
            lines in proptest::collection::vec("[ -~]{0,40}", 1..6),
            foreign in proptest::collection::vec(proptest::collection::vec(any::<u8>().prop_filter("no separator", |byte| *byte != 0x1E), 0..20), 1..6),
        ) {
            let mut bytes = Vec::new();
            for (index, line) in lines.iter().enumerate() {
                bytes.extend_from_slice(&foreign[index % foreign.len()]);
                bytes.extend_from_slice(&encoded(line).expect("short"));
            }
            let reading = read(&bytes);
            prop_assert_eq!(&reading.lines, &lines.iter().map(String::as_str).collect::<Vec<_>>());
            prop_assert!(reading.damaged.iter().all(|damaged| damaged.damage == Damage::Stray));
            prop_assert_eq!(reading.pending, 0);
        }

        /// Verifies: REQ-TEST-3. Technique: property. Oracle: invariant (no panic, every stretch within the octets read).
        /// Whatever octets are read, the reader ends, never panics, and
        /// every line it gives is a line a record carried whole: its
        /// damage and pending end account for the rest.
        #[test]
        fn any_octets_are_read_without_a_panic(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
            let reading = read(&bytes);
            prop_assert!(reading.pending <= bytes.len());
            prop_assert_eq!(reading.spans.len(), reading.lines.len());
            let mut after = 0;
            for (span, line) in reading.spans.iter().zip(&reading.lines) {
                prop_assert!(after <= span.start && span.end <= bytes.len());
                prop_assert_eq!(bytes.get(span.end - 1 - line.len()..span.end - 1), Some(line.as_bytes()));
                after = span.end;
            }
            for damaged in &reading.damaged {
                prop_assert!(damaged.at < damaged.to && damaged.to <= bytes.len());
            }
        }
    }
}

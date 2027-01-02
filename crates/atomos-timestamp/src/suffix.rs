// SPDX-License-Identifier: Apache-2.0

//! RFC 9557's suffix after RFC 3339's date-time, read by the grammar of its
//! section 4.1 and acted on as sections 3.2 to 3.4 say: a time zone in
//! brackets first, then any number of tags `[key=value]`, each critical
//! where `!` follows its bracket. An elective time zone or tag is passed
//! over, the offset written deciding the instant. A critical time zone is
//! looked up in this machine's tz database, refused where it is not there
//! or where its offset at the instant, to the nearest minute, is not the
//! offset written -- RFC 3339 writes an offset to the minute alone, and a
//! zone's local mean time has seconds (Paris's +00:09:21 before 1911),
//! which Temporal's matching of RFC 9557's strings rounds alike; `Z` and
//! `-00:00` write none, so no zone disagrees with them (section 3.4). A
//! critical tag is acted on where atomos acts on its key -- `u-ca`, the
//! calendar, whose Gregorian (`gregory`, `iso8601`) is the one atomos
//! presents -- and refused otherwise; a key written again with another
//! value is refused where one of them is critical; an experimental key,
//! `_` first, is refused wherever it stands.

use crate::{Cursor, Offset, Part, Refusal, Why, written_offset};

/// The calendars of the Unicode Calendar Identifier a critical `u-ca` may
/// name: the Gregorian, proleptic, in which atomos counts every date.
const PRESENTED: [&str; 2] = ["gregory", "iso8601"];

/// A tag of the suffix, as read.
struct Tag<'a> {
    /// The byte its bracket opens at.
    at: usize,
    /// Whether it is critical.
    critical: bool,
    /// Its key.
    key: &'a str,
    /// Its value, its parts joined by `-`.
    value: &'a str,
}

/// The suffix at `cursor`, read to the text's end and acted on for the
/// instant `instant` written at `offset`: whether there was one.
pub(crate) fn acted(
    cursor: &mut Cursor<'_>,
    instant: jiff::Timestamp,
    offset: Offset,
) -> Result<bool, Refusal> {
    let mut tags = Vec::new();
    let mut first = true;
    while cursor.peek() == Some(b'[') {
        let at = cursor.at;
        cursor.at += 1;
        let critical = cursor.peek() == Some(b'!');
        cursor.at += usize::from(critical);
        let start = cursor.at;
        let rest = &cursor.text[start..];
        let Some(end) = rest.find(']') else {
            let inside = rest
                .bytes()
                .take_while(|byte| is_suffix_byte(*byte))
                .count();
            return Err(cursor.refused(start + inside, Why::Expected(Part::Bracket)));
        };
        let inside = &rest[..end];
        if let Some((key, value)) = inside.split_once('=') {
            if !is_key(key) {
                return Err(cursor.refused(start, Why::Expected(Part::Tag)));
            }
            if !is_value(value) {
                return Err(cursor.refused(start + key.len() + 1, Why::Expected(Part::Tag)));
            }
            if key.starts_with('_') {
                return Err(cursor.refused(at, Why::Experimental));
            }
            tags.push(Tag {
                at,
                critical,
                key,
                value,
            });
        } else if first {
            zone(cursor, (start, inside), critical, instant, offset)?;
        } else {
            return Err(cursor.refused(start, Why::Expected(Part::Tag)));
        }
        first = false;
        cursor.at = start + end + 1;
    }
    if cursor.at != cursor.text.len() {
        return Err(cursor.refused(cursor.at, Why::Expected(Part::SuffixOrEnd)));
    }
    for (index, tag) in tags.iter().enumerate() {
        let earlier = tags[..index].iter().find(|other| other.key == tag.key);
        if let Some(earlier) = earlier
            && earlier.value != tag.value
            && (earlier.critical || tag.critical)
        {
            return Err(cursor.refused(tag.at, Why::CriticalRepeated));
        }
        if tag.critical {
            if tag.key != "u-ca" {
                return Err(cursor.refused(tag.at, Why::CriticalKey));
            }
            if !PRESENTED.contains(&tag.value) {
                return Err(cursor.refused(tag.at, Why::CriticalCalendar));
            }
        }
    }
    Ok(!first)
}

/// Whether `byte` may stand inside a suffix's brackets.
fn is_suffix_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"._-+/:=!".contains(&byte)
}

/// Whether `key` is a suffix key: a small letter or `_`, then small
/// letters, digits, `_` and `-`.
fn is_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first == b'_')
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        })
}

/// Whether `value` is a suffix's values: letters and digits, parts joined
/// by one `-` each.
fn is_value(value: &str) -> bool {
    value
        .split('-')
        .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_alphanumeric()))
}

/// Whether `part` is a part of a time zone's name: a letter, `.` or `_`,
/// then letters, digits, `.`, `_`, `-` and `+`, but neither `.` nor `..`.
fn is_zone_part(part: &str) -> bool {
    let mut bytes = part.bytes();
    let initial = |byte: u8| byte.is_ascii_alphabetic() || byte == b'.' || byte == b'_';
    bytes.next().is_some_and(initial)
        && bytes.all(|byte| initial(byte) || byte.is_ascii_digit() || byte == b'-' || byte == b'+')
        && part != "."
        && part != ".."
}

/// The time zone `name`, read at byte `start`, and acted on where it is
/// critical for `instant` written at `offset`.
fn zone(
    cursor: &Cursor<'_>,
    (start, name): (usize, &str),
    critical: bool,
    instant: jiff::Timestamp,
    offset: Offset,
) -> Result<(), Refusal> {
    let zone_offset = if let Some(sign) = name.bytes().next().filter(|sign| b"+-".contains(sign)) {
        let mut inside = Cursor {
            text: cursor.text,
            at: start + 1,
        };
        let minutes = inside.numeric_offset(sign)?;
        if inside.at != start + name.len() {
            return Err(cursor.refused(inside.at, Why::Expected(Part::Bracket)));
        }
        Some(minutes * 60)
    } else if name.split('/').all(is_zone_part) {
        None
    } else {
        return Err(cursor.refused(start, Why::Expected(Part::TimeZone)));
    };
    if !critical {
        return Ok(());
    }
    let zone_seconds: i32 = match zone_offset {
        Some(seconds) => seconds,
        None => jiff::tz::db()
            .get(name)
            .map_err(|_| cursor.refused(start, Why::CriticalUnknownZone))?
            .to_offset(instant)
            .seconds(),
    };
    let zone_minutes = nearest_minute(zone_seconds);
    match offset {
        Offset::Local(minutes) if minutes != zone_minutes => Err(cursor.refused(
            start,
            Why::CriticalInconsistentZone {
                zone: written_offset(zone_minutes),
                written: written_offset(minutes),
            },
        )),
        Offset::Local(_) | Offset::Unknown => Ok(()),
    }
}

/// `seconds` of an offset in whole minutes, the nearest, a half minute away
/// from zero: the minute RFC 3339 writes an offset to, as Temporal matches
/// a zone's offset with seconds to one written in minutes.
fn nearest_minute(seconds: i32) -> i32 {
    (seconds.abs() + 30) / 60 * seconds.signum()
}

#[cfg(test)]
mod tests {
    use super::nearest_minute;

    /// Verifies: REQ-FORMAT-309. Technique: boundary (a half minute and
    /// the second below it, either sign). Oracle: Temporal's rounding of an
    /// offset to the minute, half away from zero (`halfExpand`).
    #[test]
    fn an_offset_s_seconds_round_to_the_nearest_minute_a_half_away_from_zero() {
        for (seconds, minutes) in [
            (0, 0),
            (29, 0),
            (30, 1),
            (561, 9),
            (3_600, 60),
            (-29, 0),
            (-30, -1),
            (-17_762, -296),
        ] {
            assert_eq!(nearest_minute(seconds), minutes, "{seconds}");
        }
    }
}

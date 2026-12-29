// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The one form the monitors' files are written in, the machine's layouts
//! ([`crate::layout`]) and a person's preferences ([`crate::preference`]):
//! lines of fields apart by a tab, each line ended by a line feed, its
//! first field the word of what it records. A text field is printable ASCII
//! and spaces, trimmed, as a [`Key`] keeps its texts, so that no field can
//! hold a tab or a line's end; an empty field is a value that is none; a
//! number is decimal digits, a minus before it where it may be less than
//! nought, and no nought before another digit. One writer and one reader
//! of each file, and what the writer writes the reader reads back to the
//! same value: the files are read by the compositor of the session, which
//! never links a reader of JSON (whose comparisons with every number would
//! reach the compositor's tests).

use crate::set::Key;

/// Why a line could not be read: its number, from 1, and what is wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Unread {
    /// The line's number.
    pub(crate) line: usize,
    /// What is wrong with it.
    pub(crate) why: &'static str,
}

/// A line of a file: its number and its fields.
pub(crate) struct Line<'a> {
    /// Its number, from 1.
    pub(crate) number: usize,
    /// Its fields.
    pub(crate) fields: Vec<&'a str>,
}

impl Line<'_> {
    /// Why the line is wrong: `why`.
    pub(crate) const fn unread(&self, why: &'static str) -> Unread {
        Unread {
            line: self.number,
            why,
        }
    }

    /// Its fields after the first, where it has `count` of them.
    pub(crate) fn after_its_word(&self, count: usize) -> Result<&[&str], Unread> {
        self.fields
            .get(1..)
            .filter(|rest| rest.len() == count)
            .ok_or_else(|| self.unread("a line of another number of fields"))
    }

    /// The field at `place` as a number, of digits alone.
    pub(crate) fn number<T: std::str::FromStr>(&self, place: usize) -> Result<T, Unread> {
        let field = self.fields.get(place).copied().unwrap_or_default();
        let digits = field.strip_prefix('-').unwrap_or(field);
        let canonical = !digits.is_empty()
            && digits.bytes().all(|byte| byte.is_ascii_digit())
            && (digits == "0" || !digits.starts_with('0'))
            && field != "-0";
        canonical
            .then(|| field.parse().ok())
            .flatten()
            .ok_or_else(|| self.unread("a number that is not one, or not in its range"))
    }

    /// The four fields from `place` on as a monitor's key: maker, product,
    /// serial and connector, each empty where it is none.
    pub(crate) fn key(&self, place: usize) -> Result<Key, Unread> {
        let fields = self
            .fields
            .get(place..place + 4)
            .ok_or_else(|| self.unread("a monitor of fewer fields than four"))?;
        let product = match fields[1] {
            "" => None,
            _ => Some(self.number(place + 1)?),
        };
        let key = Key::of(text(fields[0]), product, text(fields[2]), text(fields[3]));
        // A text that is not kept as it stands -- a space at an end -- is
        // no text the writer writes.
        let kept = [key.manufacturer(), key.serial(), key.connector()];
        let written = [text(fields[0]), text(fields[2]), text(fields[3])];
        if kept != written {
            return Err(self.unread("a monitor's text with a space at an end"));
        }
        Ok(key)
    }
}

/// The text `field` holds; none where it is empty.
fn text(field: &str) -> Option<&str> {
    (!field.is_empty()).then_some(field)
}

/// The lines of `bytes`, each with its number and fields; none for none.
pub(crate) fn lines(bytes: &[u8]) -> Result<Vec<Line<'_>>, Unread> {
    let line_of = |at: usize| bytes[..at].split(|&byte| byte == b'\n').count();
    if let Some(at) = bytes.iter().position(|&byte| {
        !(byte.is_ascii_graphic() || byte == b' ' || byte == b'\t' || byte == b'\n')
    }) {
        return Err(Unread {
            line: line_of(at),
            why: "a character other than printable ASCII, a space or a tab",
        });
    }
    // Every byte is ASCII, so the bytes are UTF-8.
    let text = std::str::from_utf8(bytes).unwrap_or_default();
    let Some(body) = text.strip_suffix('\n') else {
        return if text.is_empty() {
            Ok(Vec::new())
        } else {
            Err(Unread {
                line: line_of(text.len()),
                why: "a last line without its end",
            })
        };
    };
    Ok(body
        .split('\n')
        .enumerate()
        .map(|(index, line)| Line {
            number: index + 1,
            fields: line.split('\t').collect(),
        })
        .collect())
}

/// Writes a line of `fields` to `written`.
pub(crate) fn write_line(written: &mut String, fields: &[&str]) {
    written.push_str(&fields.join("\t"));
    written.push('\n');
}

/// The four fields a monitor's key is written in.
pub(crate) fn key_fields(key: &Key) -> [String; 4] {
    [
        key.manufacturer().unwrap_or_default().to_owned(),
        key.product()
            .map_or_else(String::new, |product| product.to_string()),
        key.serial().unwrap_or_default().to_owned(),
        key.connector().unwrap_or_default().to_owned(),
    ]
}

#[cfg(test)]
mod tests {
    use super::{Unread, key_fields, lines, write_line};
    use crate::set::Key;

    /// Verifies: REQ-DISPLAY-10. Technique: syntax. Oracle: specification.
    #[test]
    fn lines_are_split_into_fields_and_numbered_from_one() {
        let read = lines(b"set\nmonitor\tDEL\t1\t\t\n").expect("lines");
        assert_eq!(read.len(), 2);
        assert_eq!(
            (read[1].number, read[1].fields.as_slice()),
            (2, &["monitor", "DEL", "1", "", ""][..])
        );
        assert_eq!(lines(b"").map(|read| read.len()), Ok(0));
        assert_eq!(
            lines(b"set\nset").err(),
            Some(Unread {
                line: 2,
                why: "a last line without its end"
            })
        );
        assert_eq!(
            lines(b"set\n\xc3\xa9\n").err(),
            Some(Unread {
                line: 2,
                why: "a character other than printable ASCII, a space or a tab"
            })
        );
        assert_eq!(lines(b"a\r\n").err().map(|unread| unread.line), Some(1));
    }

    /// Verifies: REQ-DISPLAY-10. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn a_number_is_digits_alone_within_its_range() {
        let read = lines(b"n\t0\t42\t-7\t007\t+1\t-0\t\t65536\tx\n").expect("lines");
        let line = &read[0];
        assert_eq!(line.number::<u16>(1), Ok(0));
        assert_eq!(line.number::<u16>(2), Ok(42));
        assert_eq!(line.number::<i32>(3), Ok(-7));
        for place in [4, 5, 6, 7, 8, 9, 10] {
            assert!(line.number::<u16>(place).is_err(), "{place}");
        }
        assert!(line.number::<u16>(3).is_err());
        assert!(line.after_its_word(9).is_ok());
        assert_eq!(
            line.after_its_word(2).err().map(|unread| unread.why),
            Some("a line of another number of fields")
        );
    }

    /// Verifies: REQ-DISPLAY-10. Technique: syntax, partition. Oracle: relation.
    #[test]
    fn a_key_is_written_in_four_fields_and_read_back() {
        for key in [
            Key::of(Some("DEL"), Some(41_137), Some("CN0X1 A"), None),
            Key::of(None, None, None, Some("HDMI-A-1")),
            Key::of(Some("DEL"), Some(7), None, Some("DP-5")),
        ] {
            let fields = key_fields(&key);
            let mut written = String::from("monitor");
            for field in &fields {
                written.push('\t');
                written.push_str(field);
            }
            written.push('\n');
            let read = lines(written.as_bytes()).expect("lines");
            assert_eq!(read[0].key(1), Ok(key));
        }
        let read =
            lines(b"monitor\t DEL\t\t\t\nmonitor\tDEL\t\nmonitor\tDEL\tx\t\t\n").expect("lines");
        assert_eq!(
            read[0].key(1).err().map(|unread| unread.why),
            Some("a monitor's text with a space at an end")
        );
        assert_eq!(
            read[1].key(1).err().map(|unread| unread.why),
            Some("a monitor of fewer fields than four")
        );
        assert!(read[2].key(1).is_err());
        let mut written = String::new();
        write_line(&mut written, &["set"]);
        write_line(&mut written, &["a", "b"]);
        assert_eq!(written, "set\na\tb\n");
    }
}

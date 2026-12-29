// SPDX-License-Identifier: Apache-2.0

//! journald's export format (systemd's "Journal Export Format"), as a
//! machine under test hands its journal out (docs/boot/testd.md, "Its
//! journal, as it is written"): the one reader of it that the test kit's
//! readers of a machine's journal share -- its record kept for a failed
//! test ([`crate::evidence`]) and its stops judged ([`crate::stops`]).
//!
//! An entry is its fields, one after the other, and an empty line after
//! the last. A field is `NAME=value` and a line's end where its value holds
//! no line's end and is text; else its name, a line's end, its value's
//! length in eight bytes, little-endian, the value and a line's end.
//! journald forwards every entry with its address last: its time
//! (`__REALTIME_TIMESTAMP=`), then its time since the boot
//! (`__MONOTONIC_TIMESTAMP=`, [`MONOTONIC`]), then the empty line -- as
//! systemd's journald writes it to the socket `ForwardToSocket=` names,
//! read in the journals the test machines handed out (shutdownjudged,
//! 2026-12-29).

/// What journald writes last in every entry it forwards, before the empty
/// line that ends it: its time since the boot.
pub const MONOTONIC: &[u8] = b"__MONOTONIC_TIMESTAMP=";

/// A field of a journal's entry: its name and its value, and whether it was
/// written as binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// Its name.
    pub name: Vec<u8>,
    /// Its value.
    pub value: Vec<u8>,
    /// Written as binary: its name's line, the value's length in eight
    /// bytes, little-endian, then the value and a line's end. Else as
    /// text, `NAME=value` and a line's end.
    pub binary: bool,
}

/// The value of the first field `name` of `entry`, where it is UTF-8.
#[must_use]
pub fn text<'a>(entry: &'a [Field], name: &str) -> Option<&'a str> {
    entry
        .iter()
        .find(|field| field.name == name.as_bytes())
        .and_then(|field| std::str::from_utf8(&field.value).ok())
}

/// When `entry` was written, in microseconds since its boot: its address's
/// [`MONOTONIC`] field. None where it holds none, or none that is a number.
#[must_use]
pub fn since_the_boot(entry: &[Field]) -> Option<u64> {
    let name = MONOTONIC.strip_suffix(b"=")?;
    entry
        .iter()
        .find(|field| field.name == name)
        .and_then(|field| std::str::from_utf8(&field.value).ok())
        .and_then(|micros| micros.parse().ok())
}

/// Where in `export`, from `from` on, the entry after the next one that
/// ends as journald forwards it begins: past a line of [`MONOTONIC`] that
/// an empty line follows -- a field whose text says
/// `__MONOTONIC_TIMESTAMP=` stands at no line's start, or no empty line
/// follows it.
fn after_the_next_end(export: &[u8], from: usize) -> Option<usize> {
    let mut at = from;
    loop {
        let found = at
            + export
                .get(at..)?
                .windows(MONOTONIC.len())
                .position(|window| window == MONOTONIC)?;
        let line_end = found + export[found..].iter().position(|byte| *byte == b'\n')?;
        if (found == 0 || export[found - 1] == b'\n') && export.get(line_end + 1) == Some(&b'\n') {
            return Some(line_end + 2);
        }
        at = found + 1;
    }
}

/// The entries of the journal `export`, each its fields in their order. An
/// empty line ends an entry. A machine writes its journal across all of its
/// starts into one file, so an entry cut short by a stop can stand
/// anywhere, and the next start's first entry follows straight after it:
/// where it was cut in a text field, the two are read as one entry, the cut
/// one's whole fields first; where it was cut in a binary field -- its
/// length runs past the end, or its value is not followed by a line's end --
/// the cut entry keeps its whole fields, and the entries are read on from
/// after the next one that ends as journald forwards it, its time since the
/// boot ([`MONOTONIC`]) and an empty line: no entry after that is lost.
///
/// A field cut short at the end of `export`, and anything after a cut
/// with no end of an entry in it, is not read.
#[must_use]
pub fn entries(export: &[u8]) -> Vec<Vec<Field>> {
    let mut entries = Vec::new();
    let mut fields: Vec<Field> = Vec::new();
    let mut ended = |fields: &mut Vec<Field>| {
        if !fields.is_empty() {
            entries.push(std::mem::take(fields));
        }
    };
    let mut at = 0;
    while let Some(end) = export[at..].iter().position(|byte| *byte == b'\n') {
        let line = &export[at..at + end];
        let after = at + end + 1;
        if line.is_empty() {
            ended(&mut fields);
            at = after;
        } else if let Some(equals) = line.iter().position(|byte| *byte == b'=') {
            fields.push(Field {
                name: line[..equals].to_vec(),
                value: line[equals + 1..].to_vec(),
                binary: false,
            });
            at = after;
        } else {
            let value_at = after.saturating_add(8);
            let value_end = export
                .get(after..value_at)
                .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
                .map(u64::from_le_bytes)
                .and_then(|length| usize::try_from(length).ok())
                .and_then(|length| value_at.checked_add(length))
                .filter(|value_end| export.get(*value_end) == Some(&b'\n'));
            if let Some(value_end) = value_end {
                fields.push(Field {
                    name: line.to_vec(),
                    value: export[value_at..value_end].to_vec(),
                    binary: true,
                });
                at = value_end + 1;
            } else {
                ended(&mut fields);
                at = after_the_next_end(export, after).unwrap_or(export.len());
            }
        }
    }
    ended(&mut fields);
    entries
}

#[cfg(test)]
mod tests {
    use super::{Field, entries, since_the_boot, text};

    /// The entries of `export` as text, each field a name and a value.
    fn read(export: &[u8]) -> Vec<Vec<(String, String)>> {
        entries(export)
            .into_iter()
            .map(|entry| {
                entry
                    .into_iter()
                    .map(|field| {
                        (
                            String::from_utf8(field.name).expect("a name"),
                            String::from_utf8_lossy(&field.value).into_owned(),
                        )
                    })
                    .collect()
            })
            .collect()
    }

    /// A field `name` of the value `value`, as [`read`] gives one.
    fn field(name: &str, value: &str) -> (String, String) {
        (name.to_owned(), value.to_owned())
    }

    /// An entry ended as journald forwards it: `fields`, then its address.
    fn ended(fields: &str, number: &str) -> String {
        format!("{fields}__REALTIME_TIMESTAMP={number}\n__MONOTONIC_TIMESTAMP={number}\n\n")
    }

    #[test]
    fn an_entry_is_read_by_its_text_and_binary_fields_as_journald_forwards_it() {
        // Technique: equivalence classes of a field (text, binary holding a
        // line's end, binary holding a NUL). Oracle: systemd's Journal
        // Export Format, as journald's `ForwardToSocket=` wrote it in a
        // test machine's journal (shutdownjudged, 2026-12-29): the address
        // last.
        let mut export = b"PRIORITY=6\n_SELINUX_CONTEXT\n\x0b\0\0\0\0\0\0\0unconfined\0\n".to_vec();
        export.extend_from_slice(b"MESSAGE\n\x03\0\0\0\0\0\0\0a\nb\n_PID=1\n");
        export.extend_from_slice(ended("", "7").as_bytes());
        let parsed = entries(&export);
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0][1],
            Field {
                name: b"_SELINUX_CONTEXT".to_vec(),
                value: b"unconfined\0".to_vec(),
                binary: true,
            }
        );
        assert_eq!(text(&parsed[0], "MESSAGE"), Some("a\nb"));
        assert_eq!(text(&parsed[0], "_PID"), Some("1"));
        assert_eq!(text(&parsed[0], "__MONOTONIC_TIMESTAMP"), Some("7"));
        assert_eq!(text(&parsed[0], "UNIT"), None);
        // A value that is no UTF-8 is no text.
        let raw = entries(b"MESSAGE\n\x01\0\0\0\0\0\0\0\xff\n\n");
        assert_eq!(text(&raw[0], "MESSAGE"), None);
    }

    #[test]
    fn an_entry_s_time_since_its_boot_is_its_address_s_number() {
        // Technique: equivalence classes of the address's time (a number,
        // not a number, missing). Oracle: systemd's Journal Export Format,
        // `__MONOTONIC_TIMESTAMP` in microseconds.
        let written = entries(ended("_PID=1\n", "5000000").as_bytes());
        assert_eq!(since_the_boot(&written[0]), Some(5_000_000));
        let unread = entries(ended("", "soon").as_bytes());
        assert_eq!(since_the_boot(&unread[0]), None);
        let none = entries(b"_PID=1\n\n");
        assert_eq!(since_the_boot(&none[0]), None);
    }

    #[test]
    fn an_entry_cut_short_keeps_its_whole_fields_and_every_entry_after_the_next_start_s_first() {
        // Technique: equivalence classes of where a machine stopped
        // mid-write before it started again and wrote on (in a text field,
        // in a binary field's value, in its length, between fields, at the
        // file's end), of a field that says `__MONOTONIC_TIMESTAMP=` in its
        // text, and boundary value of a length (the largest). Oracle: the
        // entries written whole before and after each cut, in their order,
        // and the cut entry's whole fields; the next start's first entry
        // read with the cut one where it was cut in a text field or between
        // fields, passed over after a binary field's.
        let mut export = ended("MESSAGE=first boot\n", "1").into_bytes();
        export.extend_from_slice(b"\n");
        export.extend_from_slice(b"_PID=2\nMESSAGE=cut he");
        export.extend_from_slice(ended("MESSAGE=second boot\n", "3").as_bytes());
        export.extend_from_slice(b"_PID=4\nMESSAGE\n\x08\0\0\0\0\0\0\0part");
        export.extend_from_slice(ended("MESSAGE=passed over\n", "5").as_bytes());
        export.extend_from_slice(ended("MESSAGE=third boot\n", "6").as_bytes());
        export.extend_from_slice(b"_PID=7\nMESSAGE\n");
        export.extend_from_slice(&u64::MAX.to_le_bytes());
        export.extend_from_slice(b"MESSAGE=says __MONOTONIC_TIMESTAMP=8 in a value\n");
        export.extend_from_slice(b"__MONOTONIC_TIMESTAMP=9\nnot an empty line\n");
        export.extend_from_slice(ended("MESSAGE=passed over too\n", "10").as_bytes());
        export.extend_from_slice(b"_PID=13\n");
        export.extend_from_slice(ended("MESSAGE=fourth boot\n", "11").as_bytes());
        export.extend_from_slice(b"_PID=12\nMESSAGE=cut at the e");
        let address = |number: &str| {
            vec![
                field("__REALTIME_TIMESTAMP", number),
                field("__MONOTONIC_TIMESTAMP", number),
            ]
        };
        let said = |message: &str, number: &str| {
            let mut entry = vec![field("MESSAGE", message)];
            entry.extend(address(number));
            entry
        };
        let mut fused = vec![
            field("_PID", "2"),
            field("MESSAGE", "cut heMESSAGE=second boot"),
        ];
        fused.extend(address("3"));
        let mut between = vec![field("_PID", "13")];
        between.extend(said("fourth boot", "11"));
        assert_eq!(
            read(&export),
            [
                said("first boot", "1"),
                fused,
                vec![field("_PID", "4")],
                said("third boot", "6"),
                vec![field("_PID", "7")],
                between,
                vec![field("_PID", "12")],
            ]
        );
        // A cut with no entry ended after it: nothing more is read.
        assert_eq!(
            read(b"_PID=1\nMESSAGE\n\x09\0\0\0\0\0\0\0truncated\0"),
            [vec![field("_PID", "1")]]
        );
        assert_eq!(read(b""), Vec::<Vec<(String, String)>>::new());
    }
}

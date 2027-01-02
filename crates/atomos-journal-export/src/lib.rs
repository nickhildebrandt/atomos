// SPDX-License-Identifier: Apache-2.0

//! systemd's Journal Export Format, read by one reader: each entry its
//! fields in their order, a field a line `NAME=value`, or -- a value that
//! is no line of text -- its name alone on a line, the value's length in
//! eight bytes, little-endian, then the value and a line's end; an empty
//! line after each entry.
//!
//! The format is written in two forms, which differ in where an entry's
//! own address stands, and so in how a reader finds the next entry after
//! one a machine's stop cut short:
//!
//! - **`journalctl --output=export`** writes it first: the entry's cursor
//!   (`__CURSOR=`), then its time (`__REALTIME_TIMESTAMP=`) -- read by
//!   [`entries`];
//! - **journald's `ForwardToSocket=`** (journald.conf(5)) writes it last:
//!   the entry's time, then its time since the boot
//!   (`__MONOTONIC_TIMESTAMP=`), then the empty line -- what a machine
//!   under test hands out of its journal (docs/boot/testd.md), read by
//!   [`forwarded`].
//!
//! What is read may be cut anywhere: a machine writes its journal across
//! all of its starts into one file, and a stop mid-write leaves an entry
//! cut short, the next start's first entry straight after it. Each reader
//! keeps a cut entry's whole fields and reads on from where its form says
//! the next entry begins, so that it never fails -- every input has a
//! meaning -- and returns no byte its input does not hold where the format
//! puts a field. A journal followed as journalctl writes it, entry after
//! entry as they come, is read entry by entry by the same reader:
//! [`followed`]. A datagram of journald's native protocol is framed field
//! by field as one entry, and read back as it: [`native`].
//!
//! ## Why it is a crate of its own
//!
//! The format's reader depends on nothing of the journal's sending side, so
//! that what reads an export -- the test kit, the programs' tests, and the
//! CI's driver, which links nothing of the product ([decision
//! 0200](../../../docs/decisions/0200-the-ci-in-rust.md)) -- reaches it
//! alike, and a program that reads one itself will: a leaf of `atomos-error`
//! alone (the coordinator's ruling of
//! 2026-12-30 21:10 on coretech-r91 E91-1; roadmap M7.114).
//!
//! ```
//! let export = b"__CURSOR=s=1\n__REALTIME_TIMESTAMP=7\nMESSAGE=ready\n\n";
//! let read = atomos_journal_export::entries(export);
//! assert_eq!(read[0].text("MESSAGE"), Some("ready"));
//! ```

#![forbid(unsafe_code)]

pub mod followed;
pub mod native;

use std::fmt;
use std::hash::{DefaultHasher, Hasher};

/// What every entry `journalctl --output=export` writes begins with: its
/// cursor.
const CURSOR: &[u8] = b"__CURSOR=";

/// What `journalctl --output=export` writes on the line after an entry's
/// cursor: the entry's time.
const REALTIME: &[u8] = b"__REALTIME_TIMESTAMP=";

/// The name of an entry's time, the first of the two fields of its address
/// journald writes as it forwards it ([`MONOTONIC`] the other).
const REALTIME_NAME: &str = "__REALTIME_TIMESTAMP";

/// The name of what journald writes last in every entry it forwards,
/// before the empty line that ends it: its time since the boot.
const MONOTONIC: &str = "__MONOTONIC_TIMESTAMP";

/// Where an entry's address stands, which says where the next entry
/// begins after a cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// First, as `journalctl --output=export` writes it.
    AddressFirst,
    /// Last, as journald forwards an entry.
    AddressLast,
}

/// A field of a journal's entry: its name and its value, and whether it was
/// written as binary. Shown as a person reads it ([`fmt::Debug`]): its name
/// and its value as text, every byte that is none escaped.
#[derive(Clone, PartialEq, Eq)]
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

impl Field {
    /// The bytes the format frames the field in: its name, `=` or a line's
    /// end and the eight bytes of a binary value's length, its value and
    /// its line's end.
    #[must_use]
    pub fn framed_length(&self) -> usize {
        let around = if self.binary { 10 } else { 2 };
        self.name.len() + self.value.len() + around
    }
}

impl fmt::Debug for Field {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Field")
            .field("name", &format_args!("{}", self.name.escape_ascii()))
            .field("value", &format_args!("{}", self.value.escape_ascii()))
            .field("binary", &self.binary)
            .finish()
    }
}

/// An entry as the export holds it: its fields, in their order -- a name
/// may stand more than once, as journald keeps a field a program said
/// twice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exported {
    /// Its fields, in the order they were written.
    pub fields: Vec<Field>,
}

impl Exported {
    /// The value of the entry's first field named `name`; none where it has
    /// no such field.
    #[must_use]
    pub fn value(&self, name: &str) -> Option<&[u8]> {
        self.fields
            .iter()
            .find(|field| field.name == name.as_bytes())
            .map(|field| field.value.as_slice())
    }

    /// The value of the entry's first field named `name`, as text; none
    /// where it has no such field or its value is no UTF-8.
    #[must_use]
    pub fn text(&self, name: &str) -> Option<&str> {
        self.value(name)
            .and_then(|value| std::str::from_utf8(value).ok())
    }

    /// Whether the entry ends as journald forwards one: its last field its
    /// time since the boot, `__MONOTONIC_TIMESTAMP` -- false for an entry a
    /// stop cut short, or one read with the next start's first.
    #[must_use]
    pub fn addressed_last(&self) -> bool {
        self.fields
            .last()
            .is_some_and(|field| field.name == MONOTONIC.as_bytes())
    }

    /// When the entry was written, in microseconds since its boot: its
    /// address's `__MONOTONIC_TIMESTAMP`. None where it holds none, or none
    /// that is a number.
    #[must_use]
    pub fn since_the_boot(&self) -> Option<u64> {
        self.text(MONOTONIC).and_then(|micros| micros.parse().ok())
    }
}

/// Where in `export`, from `from` on, the next whole entry begins: the
/// first cursor whose line the entry's time follows, as journalctl writes
/// one -- a field's text that says `__CURSOR=` is followed by no time. A
/// line whose first cursor is followed by no time is followed by none for
/// any other cursor in it, so that the search goes on after the line, and
/// every byte is looked at once.
fn next_entry(export: &[u8], from: usize) -> Option<usize> {
    let mut at = from;
    loop {
        let cursor = at
            + export
                .get(at..)?
                .windows(CURSOR.len())
                .position(|window| window == CURSOR)?;
        let line_end = cursor + export[cursor..].iter().position(|byte| *byte == b'\n')?;
        if export[line_end + 1..].starts_with(REALTIME) {
            return Some(cursor);
        }
        at = line_end + 1;
    }
}

/// Where in `export`, from `from` on, the entry after the next one that
/// ends as journald forwards it begins: past a line of `__MONOTONIC_TIMESTAMP=`
/// that an empty line follows -- a field whose text says
/// `__MONOTONIC_TIMESTAMP=` stands at no line's start, or no empty line
/// follows it. A line where the first such text does not end an entry holds
/// none that does, so that the search goes on after the line, and every
/// byte is looked at once.
fn after_the_next_end(export: &[u8], from: usize) -> Option<usize> {
    let name = MONOTONIC.as_bytes();
    let mut at = from;
    loop {
        let found = at
            + export
                .get(at..)?
                .windows(name.len())
                .position(|window| window == name)?;
        let line_end = found + export[found..].iter().position(|byte| *byte == b'\n')?;
        if (found == 0 || export[found - 1] == b'\n')
            && export.get(found + name.len()) == Some(&b'=')
            && export.get(line_end + 1) == Some(&b'\n')
        {
            return Some(line_end + 2);
        }
        at = line_end + 1;
    }
}

/// The entries of the journal `export`, in journald's export format, each
/// its fields in their order. An empty line ends an entry. A machine writes
/// its journal across all of its starts into one file, so an entry cut
/// short by a stop can stand anywhere, and the next start's first entry
/// follows straight after it. A cut entry keeps its whole fields, and the
/// next entry is read from where its cursor begins -- a cursor whose line
/// the entry's time follows, as journalctl writes them, so that a field
/// whose text says `__CURSOR=` is read as a field:
/// - where a line holds such a cursor past its start, or begins with one in
///   the middle of an entry;
/// - where a binary field's length runs past the end, or its value is not
///   followed by a line's end. The next entry is then read from the first
///   such cursor after the field's name.
///
/// A field cut short at the end of `export`, and anything after a cut
/// with no cursor in it, is not read.
///
/// ```
/// use atomos_journal_export::entries;
///
/// let export = b"__CURSOR=s=1\nMESSAGE\n\x09\0\0\0\0\0\0\0two\nlines\n\nMESSAGE=cut";
/// let read = entries(export);
/// assert_eq!(read.len(), 1);
/// assert_eq!(read[0].text("MESSAGE"), Some("two\nlines"));
/// assert!(read[0].fields[1].binary);
/// ```
#[must_use]
pub fn entries(export: &[u8]) -> Vec<Exported> {
    read(export, Form::AddressFirst)
}

/// The entries of the journal `export`, in journald's export format as
/// journald forwards them, each its fields in their order, its address
/// last. An empty line ends an entry. A machine writes its journal across
/// all of its starts into one file, so an entry cut short by a stop can
/// stand anywhere, and the next start's first entry follows straight after
/// it: where it was cut in a text field, the two are read as one entry, the
/// cut one's whole fields first -- nothing marks where a forwarded entry
/// begins --; where it was cut in a binary field -- its length runs past
/// the end, or its value is not followed by a line's end -- the cut entry
/// keeps its whole fields, and the entries are read on from after the next
/// one that ends as journald forwards it, its time since the boot and an
/// empty line: no entry after that is lost.
///
/// A field cut short at the end of `export`, and anything after a cut
/// with no end of an entry in it, is not read.
///
/// ```
/// use atomos_journal_export::forwarded;
///
/// let export = b"_PID=1\n__REALTIME_TIMESTAMP=9\n__MONOTONIC_TIMESTAMP=5\n\n";
/// let read = forwarded(export);
/// assert_eq!(read[0].since_the_boot(), Some(5));
/// ```
#[must_use]
pub fn forwarded(export: &[u8]) -> Vec<Exported> {
    read(export, Form::AddressLast)
}

/// The entries of `export`, written in `form`.
fn read(export: &[u8], form: Form) -> Vec<Exported> {
    let find = |within: &[u8]| {
        within
            .windows(CURSOR.len())
            .position(|window| window == CURSOR)
    };
    let mut entries = Vec::new();
    let mut fields: Vec<Field> = Vec::new();
    let mut ended = |fields: &mut Vec<Field>| {
        if !fields.is_empty() {
            entries.push(Exported {
                fields: std::mem::take(fields),
            });
        }
    };
    let mut at = 0;
    while let Some(end) = export[at..].iter().position(|byte| *byte == b'\n') {
        let line = &export[at..at + end];
        let after = at + end + 1;
        let begins = if form == Form::AddressLast {
            None
        } else if line.starts_with(CURSOR) {
            (!fields.is_empty()).then_some(0)
        } else if export[after..].starts_with(REALTIME) {
            find(line)
        } else {
            None
        };
        if let Some(next) = begins {
            ended(&mut fields);
            at += next;
            continue;
        }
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
                let next = match form {
                    Form::AddressFirst => next_entry(export, after),
                    Form::AddressLast => after_the_next_end(export, after),
                };
                at = next.unwrap_or(export.len());
            }
        }
    }
    ended(&mut fields);
    entries
}

/// Whether `field` is of the entry's address -- where and when the
/// journal keeps it -- rather than of what was said: each name journald
/// and journalctl write of their own begins with two underscores
/// (`__CURSOR`, `__REALTIME_TIMESTAMP`, `__MONOTONIC_TIMESTAMP`,
/// `__SEQNUM`, `__SEQNUM_ID`; systemd.journal-fields(7), "Address
/// Fields").
fn addressing(field: &Field) -> bool {
    field.name.starts_with(b"__")
}

/// `field` framed as the format writes it: `NAME=value` and a line's end,
/// or, binary, its name's line, the value's length in eight bytes,
/// little-endian, the value and a line's end.
fn frame(field: &Field, onto: &mut Vec<u8>) {
    onto.extend_from_slice(&field.name);
    if field.binary {
        onto.push(b'\n');
        onto.extend(
            u64::try_from(field.value.len())
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
    } else {
        onto.push(b'=');
    }
    onto.extend_from_slice(&field.value);
    onto.push(b'\n');
}

/// `entry` written as journald forwards an entry (`ForwardToSocket=`,
/// systemd 257's `server_forward_socket`): each field of what was said in
/// its order, as text or binary as it was read, then the entry's time and
/// its time since the boot -- the two fields of its address journald
/// writes, last -- and an empty line. Nothing of journalctl's own address
/// is written, its cursor and its sequence number; a time the entry holds
/// none of is left out.
///
/// ```
/// use atomos_journal_export::{as_forwarded, entries};
///
/// let export = b"__CURSOR=s=1\n__REALTIME_TIMESTAMP=9\n__MONOTONIC_TIMESTAMP=5\n\
///                __SEQNUM=3\nMESSAGE=ready\n\n";
/// assert_eq!(
///     as_forwarded(&entries(export)[0]),
///     b"MESSAGE=ready\n__REALTIME_TIMESTAMP=9\n__MONOTONIC_TIMESTAMP=5\n\n"
/// );
/// ```
#[must_use]
pub fn as_forwarded(entry: &Exported) -> Vec<u8> {
    let mut framed = Vec::new();
    for field in entry.fields.iter().filter(|field| !addressing(field)) {
        frame(field, &mut framed);
    }
    for name in [REALTIME_NAME, MONOTONIC] {
        if let Some(field) = entry
            .fields
            .iter()
            .find(|field| field.name == name.as_bytes())
        {
            frame(field, &mut framed);
        }
    }
    framed.push(b'\n');
    framed
}

/// Whether `one` and `other` are the same entry of a journal, whichever
/// form each was read from: the same time and time since the boot, and
/// the same fields of what was said, as many of each -- journald forwards
/// an entry's fields in the order the program gave them, and its file
/// keeps them in its own, which journalctl writes. journald writes an
/// entry it forwards with the time it forwarded it at, so the two times
/// are the forwarded entry's and the kept one's alike.
#[must_use]
pub fn same_entry(one: &Exported, other: &Exported) -> bool {
    [REALTIME_NAME, MONOTONIC]
        .iter()
        .all(|name| one.value(name).is_some() && one.value(name) == other.value(name))
        && said(one) == said(other)
}

/// The fields of what `entry` said, each its name and value, in one order
/// whichever the entry was read in ([`same_entry`]).
fn said(entry: &Exported) -> Vec<(&[u8], &[u8])> {
    let mut said: Vec<(&[u8], &[u8])> = entry
        .fields
        .iter()
        .filter(|field| !addressing(field))
        .map(|field| (field.name.as_slice(), field.value.as_slice()))
        .collect();
    said.sort_unstable();
    said
}

/// What was written of a boot's journal, over one read or several that each
/// went on where the one before stopped ([`between`]): how many entries, a
/// running digest of them in their order, and the last. Two are the same
/// where they wrote the same entries in the same order ([`Written::same`]).
/// The digest is std's hash of their bytes: it tells two reads of one
/// journal apart, not a forger's from the machine's.
#[derive(Debug, Default)]
pub struct Written {
    /// How many entries were written.
    entries: u64,
    /// The digest of their bytes, each as it was written.
    digest: DefaultHasher,
    /// The last one written.
    last: Option<Exported>,
}

impl Written {
    /// How many entries were written.
    #[must_use]
    pub fn entries(&self) -> u64 {
        self.entries
    }

    /// The last entry written: where a read that goes on begins.
    #[must_use]
    pub fn last(&self) -> Option<&Exported> {
        self.last.as_ref()
    }

    /// Whether `other` wrote the same entries in the same order.
    #[must_use]
    pub fn same(&self, other: &Self) -> bool {
        (self.entries, self.digest.finish()) == (other.entries, other.digest.finish())
    }

    /// Writes `entry` onto `head`, and counts it.
    fn write(
        &mut self,
        entry: Exported,
        head: &mut impl std::io::Write,
    ) -> Result<(), std::io::Error> {
        let bytes = as_forwarded(&entry);
        head.write_all(&bytes)?;
        self.entries += 1;
        self.digest.write(&bytes);
        self.last = Some(entry);
        Ok(())
    }
}

/// Writes onto `head` the entries of `journal`, journalctl's export of a
/// boot, that stand after `after` -- the last entry handed over by an
/// earlier connection of journald's, none where the boot has had none --
/// and before `first`, the first entry journald forwarded on its connection
/// now, each as journald forwards one ([`as_forwarded`]), and counts them in
/// `written`: what journald took while no socket took it, which it forwarded
/// nowhere. journald forwards an entry before it writes it to its file, one
/// entry at a time, so its file keeps them in the order it forwarded them,
/// and what stands between the two there is all it took while none took them,
/// each once.
///
/// An entry is written once the next has come ([`followed`]), so that one is
/// held back at a time, however long the boot's journal is (row d16b2c2768),
/// and the last of a journal that ends before `first` is never written: its
/// writer may have stopped inside it, and what is left of it reads as an
/// entry with fewer fields.
///
/// Whether `first` was met, and `after` before it ([`same_entry`]): false
/// where `journal` holds them not so -- not yet written, or of another
/// boot --, with what stands after `after` written all the same, never an
/// entry of `first`'s boot of a later time since its start, which the
/// stream after `first` holds: the journal is read no further there. A
/// caller that hands over nothing then asks first, onto
/// [`std::io::sink`].
///
/// # Errors
///
/// What `head` answered a write with.
pub fn between(
    journal: impl std::io::BufRead,
    after: Option<&Exported>,
    first: &Exported,
    written: &mut Written,
    head: &mut impl std::io::Write,
) -> Result<bool, std::io::Error> {
    let mut found = after.is_none();
    let mut latest: Option<Exported> = None;
    for entry in followed::entries(journal) {
        if let Some(whole) = latest.take() {
            written.write(whole, head)?;
        }
        if same_entry(&entry, first) {
            return Ok(found);
        }
        if is_later(&entry, first) {
            return Ok(false);
        }
        if found {
            latest = Some(entry);
        } else {
            found = after.is_some_and(|after| same_entry(&entry, after));
        }
    }
    Ok(false)
}

/// Whether `entry` is of `first`'s boot and was taken later in it, by its
/// time since the boot: false where either names no such time.
fn is_later(entry: &Exported, first: &Exported) -> bool {
    let since = |of: &Exported| of.text(MONOTONIC)?.parse::<u64>().ok();
    entry.value("_BOOT_ID") == first.value("_BOOT_ID")
        && since(entry)
            .zip(since(first))
            .is_some_and(|(entry, first)| entry > first)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::Cell;
    use std::io::{BufReader, Read, Write};

    use proptest::prelude::*;

    use super::{Exported, Field, Written, as_forwarded, between, entries, forwarded, same_entry};

    /// The entries of `export`, `journalctl --output=export`'s form, as
    /// [`as_text`] gives them.
    fn entries_of(export: &[u8]) -> Vec<Vec<(String, String)>> {
        as_text(entries(export))
    }

    /// The entries of `export`, the form journald forwards, as [`as_text`]
    /// gives them.
    fn forwarded_of(export: &[u8]) -> Vec<Vec<(String, String)>> {
        as_text(forwarded(export))
    }

    /// `read` as text, each field a name and a value.
    fn as_text(read: Vec<Exported>) -> Vec<Vec<(String, String)>> {
        read.into_iter()
            .map(|entry| {
                entry
                    .fields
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

    /// A field `name` of the value `value`, as [`entries_of`] gives one.
    fn field(name: &str, value: &str) -> (String, String) {
        (name.to_owned(), value.to_owned())
    }

    /// `field` as the export format writes it, by its `binary`.
    pub(crate) fn framed(field: &Field) -> Vec<u8> {
        let mut bytes = field.name.clone();
        if field.binary {
            bytes.push(b'\n');
            bytes.extend_from_slice(
                &u64::try_from(field.value.len())
                    .expect("short")
                    .to_le_bytes(),
            );
        } else {
            bytes.push(b'=');
        }
        bytes.extend_from_slice(&field.value);
        bytes.push(b'\n');
        bytes
    }

    #[test]
    fn an_entry_cut_short_keeps_its_whole_fields_and_every_entry_after_it() {
        // Technique: equivalence classes of where a machine stopped
        // mid-write before it started again and wrote on (in a binary
        // field's value, in its length, in a text field, between fields,
        // at the file's end), of a field that says `__CURSOR=` in its text,
        // and boundary value of a length (the largest). Oracle: the entries
        // written whole before and after each cut, in their order, and the
        // cut entry's whole fields; an entry begins as journalctl writes
        // one, its cursor and then its time.
        let begun = |number: &str| format!("__CURSOR=s={number}\n__REALTIME_TIMESTAMP={number}\n");
        let mut export = format!("{}MESSAGE=first boot\n\n\n", begun("1")).into_bytes();
        export.extend_from_slice(begun("2").as_bytes());
        export.extend_from_slice(b"MESSAGE\n\x08\0\0\0\0\0\0\0part");
        export.extend_from_slice(format!("{}MESSAGE=second boot\n\n", begun("3")).as_bytes());
        export.extend_from_slice(format!("{}MESSAGE=cut he", begun("4")).as_bytes());
        export.extend_from_slice(format!("{}MESSAGE=third boot\n\n", begun("5")).as_bytes());
        export.extend_from_slice(format!("{}MESSAGE=whole\n", begun("6")).as_bytes());
        export.extend_from_slice(format!("{}MESSAGE=fourth boot\n\n", begun("7")).as_bytes());
        export.extend_from_slice(format!("{}MESSAGE\n", begun("8")).as_bytes());
        export.extend_from_slice(&u64::MAX.to_le_bytes());
        export.extend_from_slice(b"__CURSOR=s=8b in a value\n");
        export.extend_from_slice(format!("{}MESSAGE=fifth boot\n\n", begun("9")).as_bytes());
        export.extend_from_slice(
            format!(
                "{}MESSAGE=it says __CURSOR=s=x in its text\n\n",
                begun("10")
            )
            .as_bytes(),
        );
        export.extend_from_slice(format!("{}MESSAGE=cut at the e", begun("11")).as_bytes());
        let cursor = |number: &str| {
            vec![
                field("__CURSOR", &format!("s={number}")),
                field("__REALTIME_TIMESTAMP", number),
            ]
        };
        let booted = |number: &str, boot: &str| {
            let mut entry = cursor(number);
            entry.push(field("MESSAGE", boot));
            entry
        };
        assert_eq!(
            entries_of(&export),
            [
                booted("1", "first boot"),
                cursor("2"),
                booted("3", "second boot"),
                cursor("4"),
                booted("5", "third boot"),
                booted("6", "whole"),
                booted("7", "fourth boot"),
                cursor("8"),
                booted("9", "fifth boot"),
                booted("10", "it says __CURSOR=s=x in its text"),
                cursor("11"),
            ]
        );
        // A cut with no cursor after it: nothing more is read.
        assert_eq!(
            entries_of(b"__CURSOR=s=1\n\n__CURSOR=s=2\nMESSAGE\n\x09\0\0\0\0\0\0\0truncated\0"),
            [
                vec![field("__CURSOR", "s=1")],
                vec![field("__CURSOR", "s=2")]
            ]
        );
    }

    #[test]
    fn a_field_is_asked_of_an_entry_by_its_name() {
        // Technique: equivalence classes of a field asked (written once,
        // written twice, absent; text, binary, a value holding `=`, a
        // value of no UTF-8) and of an export (two entries, none). Oracle:
        // the Journal Export Format -- a text field `NAME=value`, its name
        // up to the first `=`; a binary one its name, its length and its
        // value -- the first field of a name its value.
        let mut export = b"__CURSOR=s=1\nMESSAGE_ID=be2c\nATOMOS_REALTIME_THREAD=815\n\
                           ATOMOS_REALTIME_THREAD=816\n\nMESSAGE=a=b\nRAW\n"
            .to_vec();
        export.extend_from_slice(&2_u64.to_le_bytes());
        export.extend_from_slice(b"\xff\n\n\n");
        let read = entries(&export);
        assert_eq!(read.len(), 2, "{read:?}");
        assert_eq!(read[0].text("ATOMOS_REALTIME_THREAD"), Some("815"));
        assert_eq!(read[0].text("MESSAGE"), None);
        assert_eq!(read[1].text("MESSAGE"), Some("a=b"));
        assert_eq!(read[1].value("RAW"), Some(&b"\xff\n"[..]));
        assert_eq!(read[1].text("RAW"), None, "no UTF-8: no text");
        assert_eq!(read[1].value("ATOMOS_REALTIME_THREAD"), None);
        assert_eq!(entries(b""), Vec::<Exported>::new());
        // Shown as a person reads it, every byte that is no text escaped.
        assert_eq!(
            format!("{:?}", read[1].fields[1]),
            "Field { name: RAW, value: \\xff\\n, binary: true }"
        );
    }

    #[test]
    fn a_line_of_cursors_no_time_follows_is_passed_whole_after_a_cut() {
        // Technique: boundary value of the search for the next entry after
        // a cut: a line holding several cursors, none followed by a time,
        // then an entry as journalctl begins one. Oracle: the cut entry's
        // whole fields, then the entry, every cursor of the line passed.
        let mut export = b"__CURSOR=s=1\nMESSAGE\n".to_vec();
        export.extend_from_slice(&u64::MAX.to_le_bytes());
        export.extend_from_slice(b"__CURSOR=a __CURSOR=b __CURSOR=c\n");
        export.extend_from_slice(b"__CURSOR=s=2\n__REALTIME_TIMESTAMP=2\nMESSAGE=on\n\n");
        assert_eq!(
            entries_of(&export),
            [
                vec![field("__CURSOR", "s=1")],
                vec![
                    field("__CURSOR", "s=2"),
                    field("__REALTIME_TIMESTAMP", "2"),
                    field("MESSAGE", "on")
                ],
            ]
        );
    }

    #[test]
    fn an_entry_whose_first_field_a_cut_skipped_too_is_read_where_it_begins() {
        // Technique: boundary value of what a cut skips: the next entry's
        // cursor, the very field, standing earlier in a line no time
        // follows (the fuzz target's finding of 2026-12-30, its own check's,
        // which took the first for the entry). Oracle: the entry read where
        // its cursor's line the entry's time follows, its fields whole and
        // one straight after another.
        let mut export = b"__CURSOR=s=1\nMESSAGE\n".to_vec();
        export.extend_from_slice(&u64::MAX.to_le_bytes());
        export.extend_from_slice(b"__CURSOR=s=2\nX=1\nMESSAGE=cut__CURSOR=s=2\n");
        export.extend_from_slice(b"__REALTIME_TIMESTAMP=2\n\n");
        let read = entries(&export);
        assert_eq!(
            entries_of(&export),
            [
                vec![field("__CURSOR", "s=1")],
                vec![field("__CURSOR", "s=2"), field("__REALTIME_TIMESTAMP", "2")],
            ]
        );
        assert!(whole_fields_of(&export, &read));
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
        let parsed = forwarded(&export);
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0].fields[1],
            Field {
                name: b"_SELINUX_CONTEXT".to_vec(),
                value: b"unconfined\0".to_vec(),
                binary: true,
            }
        );
        assert_eq!(parsed[0].text("MESSAGE"), Some("a\nb"));
        assert_eq!(parsed[0].text("_PID"), Some("1"));
        assert_eq!(parsed[0].text("__MONOTONIC_TIMESTAMP"), Some("7"));
        assert_eq!(parsed[0].text("UNIT"), None);
        // A value that is no UTF-8 is no text.
        let raw = forwarded(b"MESSAGE\n\x01\0\0\0\0\0\0\0\xff\n\n");
        assert_eq!(raw[0].text("MESSAGE"), None);
    }

    #[test]
    fn an_entry_s_time_since_its_boot_is_its_address_s_number() {
        // Technique: equivalence classes of the address's time (a number,
        // not a number, missing). Oracle: systemd's Journal Export Format,
        // `__MONOTONIC_TIMESTAMP` in microseconds.
        let written = forwarded(ended("_PID=1\n", "5000000").as_bytes());
        assert_eq!(written[0].since_the_boot(), Some(5_000_000));
        let unread = forwarded(ended("", "soon").as_bytes());
        assert_eq!(unread[0].since_the_boot(), None);
        let none = forwarded(b"_PID=1\n\n");
        assert_eq!(none[0].since_the_boot(), None);
        // Ended as journald forwards an entry, or not: its address last.
        assert!(written[0].addressed_last());
        assert!(!none[0].addressed_last());
        let before = forwarded(b"__MONOTONIC_TIMESTAMP=1\n_PID=1\n\n");
        assert!(!before[0].addressed_last());
    }

    #[test]
    fn a_forwarded_entry_cut_short_keeps_its_whole_fields_and_every_entry_after_the_next_start_s_first()
     {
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
            forwarded_of(&export),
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
            forwarded_of(b"_PID=1\nMESSAGE\n\x09\0\0\0\0\0\0\0truncated\0"),
            [vec![field("_PID", "1")]]
        );
        assert_eq!(forwarded_of(b""), Vec::<Vec<(String, String)>>::new());
        // A cursor and the time after it begin no entry in this form: an
        // entry that says one is read whole.
        assert_eq!(
            forwarded_of(ended("MESSAGE=it says __CURSOR=s=x\n", "14").as_bytes()),
            [said("it says __CURSOR=s=x", "14")]
        );
    }

    #[test]
    fn a_line_of_ends_no_empty_line_follows_is_passed_whole_after_a_cut() {
        // Technique: boundary value of the search for the next entry after
        // a cut in the form journald forwards: a line holding the address's
        // last field's name several times, no empty line after it, then an
        // entry ended as journald ends one. Oracle: the cut entry's whole
        // fields, the entry the end closes passed over, the next read.
        let mut export = b"_PID=1\nMESSAGE\n".to_vec();
        export.extend_from_slice(&u64::MAX.to_le_bytes());
        export.extend_from_slice(b"__MONOTONIC_TIMESTAMP=1 __MONOTONIC_TIMESTAMP=2\nX=1\n");
        export.extend_from_slice(ended("MESSAGE=passed over\n", "3").as_bytes());
        export.extend_from_slice(ended("MESSAGE=on\n", "4").as_bytes());
        assert_eq!(
            forwarded_of(&export),
            [
                vec![field("_PID", "1")],
                vec![
                    field("MESSAGE", "on"),
                    field("__REALTIME_TIMESTAMP", "4"),
                    field("__MONOTONIC_TIMESTAMP", "4")
                ],
            ]
        );
    }

    /// A field's name as a program names it: no `_` first, so that no
    /// name is journald's own address of an entry.
    fn name() -> impl Strategy<Value = Vec<u8>> {
        "[A-Z][A-Z0-9_]{0,7}".prop_map(String::into_bytes)
    }

    /// A field as a program says it: text with no line's end, or any
    /// bytes written as binary.
    fn a_field() -> impl Strategy<Value = Field> {
        prop_oneof![
            (name(), "[ -~]{0,16}").prop_map(|(name, value)| Field {
                name,
                value: value.into_bytes(),
                binary: false,
            }),
            (name(), proptest::collection::vec(any::<u8>(), 0..24)).prop_map(|(name, value)| {
                Field {
                    name,
                    value,
                    binary: true,
                }
            }),
        ]
    }

    /// Entries of one to five fields each.
    pub(crate) fn some_entries() -> impl Strategy<Value = Vec<Exported>> {
        proptest::collection::vec(
            proptest::collection::vec(a_field(), 1..6).prop_map(|fields| Exported { fields }),
            0..6,
        )
    }

    /// `entries` written as the export format writes them, each ended by
    /// its empty line.
    pub(crate) fn exported(entries: &[Exported]) -> Vec<u8> {
        entries.iter().fold(Vec::new(), |mut export, entry| {
            for field in &entry.fields {
                export.extend_from_slice(&framed(field));
            }
            export.push(b'\n');
            export
        })
    }

    /// Whether every field `read` of `input` is a whole field of it: an
    /// entry's fields, as the format frames them, stand one straight after
    /// another -- the reader ends an entry wherever it skips -- after the
    /// entry before it. An entry is looked for whole, since its first field
    /// alone may stand earlier too, in what a cut skipped.
    pub(crate) fn whole_fields_of(input: &[u8], read: &[Exported]) -> bool {
        let mut at = 0;
        read.iter().all(|entry| {
            let bytes: Vec<u8> = entry.fields.iter().flat_map(framed).collect();
            let found = input
                .get(at..)
                .and_then(|rest| rest.windows(bytes.len()).position(|window| window == bytes));
            found.is_some_and(|found| {
                at += found + bytes.len();
                true
            })
        })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: every entry either form's reader returns holds only
        /// whole fields of its input, in its input's order, whatever the
        /// input -- so that nothing is read past its end. Technique:
        /// property over any bytes. Oracle: the export format's own
        /// framing.
        #[test]
        fn any_bytes_are_read_as_whole_fields_of_them(
            input in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            for read in [entries(&input), forwarded(&input)] {
                prop_assert!(whole_fields_of(&input, &read));
                for field in read.iter().flat_map(|entry| &entry.fields) {
                    prop_assert_eq!(field.framed_length(), framed(field).len());
                }
            }
        }

        /// Verifies: an export written whole is read as it was written; one
        /// cut anywhere, the next start's entries straight after the cut,
        /// is read as whole fields of it. Technique: property, round trip
        /// and every cut of an export. Oracle: the entries written, and the
        /// export format's own framing.
        #[test]
        fn entries_written_are_read_back_and_cut_are_read_as_whole_fields(
            said in some_entries(),
            from in any::<proptest::sample::Index>(),
            to in any::<proptest::sample::Index>(),
        ) {
            let export = exported(&said);
            prop_assert_eq!(&entries(&export), &said);
            prop_assert_eq!(&forwarded(&export), &said);
            let (from, to) = (from.index(export.len() + 1), to.index(export.len() + 1));
            let mut cut = export[..from.min(to)].to_vec();
            cut.extend_from_slice(&export[from.max(to)..]);
            prop_assert!(whole_fields_of(&cut, &entries(&cut)));
            prop_assert!(whole_fields_of(&cut, &forwarded(&cut)));
        }
    }

    /// A boot's journal as journalctl writes it: three entries, the second
    /// with a binary value, the second and third of one time.
    const KEPT: &[u8] = b"__CURSOR=s=1\n__REALTIME_TIMESTAMP=100\n__MONOTONIC_TIMESTAMP=10\n\
        __SEQNUM=1\n_BOOT_ID=b\nMESSAGE=Linux version 6\n_TRANSPORT=kernel\n\n\
        __CURSOR=s=2\n__REALTIME_TIMESTAMP=200\n__MONOTONIC_TIMESTAMP=20\n__SEQNUM=2\n\
        _BOOT_ID=b\nMESSAGE\n\x03\0\0\0\0\0\0\0a\nb\n_PID=7\n\n\
        __CURSOR=s=3\n__REALTIME_TIMESTAMP=200\n__MONOTONIC_TIMESTAMP=20\n__SEQNUM=3\n\
        _BOOT_ID=b\n_PID=7\nMESSAGE=later\n\n";

    /// The third of [`KEPT`] as journald forwarded it: its fields in the
    /// order the program gave them, its two times last.
    const FORWARDED_THIRD: &[u8] =
        b"MESSAGE=later\n_PID=7\n_BOOT_ID=b\n__REALTIME_TIMESTAMP=200\n__MONOTONIC_TIMESTAMP=20\n\n";

    /// Verifies: row 8d6b2bf092 (the journal handed over from the boot's
    /// first entry). Technique: round trip. Oracle: [`forwarded`], the
    /// one reader of journald's form, reads back what was written.
    #[test]
    fn an_entry_written_as_journald_forwards_one_reads_back_whole_its_address_last() {
        for entry in entries(KEPT) {
            let written = as_forwarded(&entry);
            let read = forwarded(&written);
            assert_eq!(read.len(), 1, "{}", written.escape_ascii());
            assert!(read[0].addressed_last());
            assert!(same_entry(&read[0], &entry));
            assert!(read[0].value("__CURSOR").is_none() && read[0].value("__SEQNUM").is_none());
        }
    }

    /// Verifies: row 8d6b2bf092. Technique: partition -- the first
    /// forwarded entry found, one of the same time beside it, and none
    /// found; the last handed over by an earlier connection, before it,
    /// the first itself, and not kept. Oracle: journald forwards an entry
    /// before it writes it, one at a time, so what stands before it in its
    /// file was forwarded nowhere, each once.
    #[test]
    fn the_head_is_what_stands_between_the_last_handed_and_the_first_forwarded_entry() {
        let between = |journal: &[u8], after: Option<&Exported>, first: &Exported| {
            let mut head = Vec::new();
            between(journal, after, first, &mut Written::default(), &mut head)
                .expect("a vector takes every write")
                .then_some(head)
        };
        let first = &forwarded(FORWARDED_THIRD)[0];
        let head = between(KEPT, None, first).expect("the third is kept");
        let read = forwarded(&head);
        assert_eq!(read.len(), 2, "{}", head.escape_ascii());
        assert_eq!(read[0].text("MESSAGE"), Some("Linux version 6"));
        assert_eq!(read[1].value("MESSAGE"), Some(&b"a\nb"[..]));
        assert!(read[1].fields.iter().any(|field| field.binary));
        // Of the same time and process as the third, and not it.
        assert!(!same_entry(&read[1], first));
        let unkept = String::from_utf8_lossy(FORWARDED_THIRD).replace("later", "unkept");
        let unkept = forwarded(unkept.as_bytes());
        assert_eq!(between(KEPT, None, &unkept[0]), None);
        // An earlier connection handed the first two over: nothing between.
        let kept = entries(KEPT);
        let handed = forwarded(&as_forwarded(&kept[1]));
        assert_eq!(between(KEPT, Some(&handed[0]), first), Some(Vec::new()));
        // It handed the banner over alone: the second is between.
        let banner = forwarded(&as_forwarded(&kept[0]));
        let head = between(KEPT, Some(&banner[0]), first).expect("both kept");
        assert_eq!(forwarded(&head).len(), 1);
        assert!(same_entry(&forwarded(&head)[0], &kept[1]));
        // The last handed over not kept before the first: not found.
        assert_eq!(between(KEPT, Some(&unkept[0]), first), None);
        assert_eq!(between(KEPT, Some(first), first), None);
    }

    /// Verifies: row d16b2c2768 (a boot's journal is handed over without
    /// being held). Technique: counting -- a journal of 1000 entries that
    /// gives one entry a read, and a head that counts the entries written
    /// onto it. Oracle: no more than the entry being written and the one
    /// after it were read and not yet written, at every write.
    #[test]
    fn the_head_is_written_entry_by_entry_and_one_is_held_at_a_time() {
        const ENTRIES: usize = 1000;
        struct Journal<'a> {
            given: &'a Cell<usize>,
        }
        impl Read for Journal<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> Result<usize, std::io::Error> {
                let number = self.given.get();
                if number > ENTRIES {
                    return Ok(0);
                }
                let entry = entry(number);
                self.given.set(number + 1);
                buffer[..entry.len()].copy_from_slice(&entry);
                Ok(entry.len())
            }
        }
        struct Head<'a> {
            given: &'a Cell<usize>,
            written: usize,
            most: usize,
        }
        impl Write for Head<'_> {
            fn write(&mut self, entry: &[u8]) -> Result<usize, std::io::Error> {
                self.most = self.most.max(self.given.get() - self.written);
                self.written += 1;
                Ok(entry.len())
            }
            fn flush(&mut self) -> Result<(), std::io::Error> {
                Ok(())
            }
        }
        fn entry(number: usize) -> Vec<u8> {
            format!(
                "__CURSOR=s={number}\n__REALTIME_TIMESTAMP={number}\n\
                 __MONOTONIC_TIMESTAMP={number}\nMESSAGE=said\n\n"
            )
            .into_bytes()
        }
        let given = Cell::new(0);
        let mut head = Head {
            given: &given,
            written: 0,
            most: 0,
        };
        let first = entries(&entry(ENTRIES)).remove(0);
        let journal = BufReader::new(Journal { given: &given });
        let mut written = Written::default();
        assert!(between(journal, None, &first, &mut written, &mut head).expect("written"));
        assert_eq!((head.written, head.most), (ENTRIES, 2));
        assert_eq!(written.entries(), 1000);
    }

    /// Verifies: row d16b2c2768 (what a read that does not come to the first
    /// forwarded entry writes). Technique: fault injection -- the journal cut
    /// at every byte before the third entry, and without the third, entries
    /// of a later time, of the same and of another boot in its place.
    /// Oracle: no entry but a whole one of the journal is written, in order,
    /// never the last of a cut journal; none of the boot's later than the
    /// first forwarded; and a second read from the last one written writes
    /// the rest, the two together counted and digested as one whole read.
    #[test]
    fn a_read_that_does_not_come_to_the_first_writes_whole_earlier_entries_alone() {
        let first = &forwarded(FORWARDED_THIRD)[0];
        let kept = entries(KEPT);
        let before: Vec<u8> = kept[..2].iter().flat_map(as_forwarded).collect();
        let banner = as_forwarded(&kept[0]).len();
        let mut whole = Written::default();
        assert!(between(KEPT, None, first, &mut whole, &mut Vec::new()).expect("written"));
        assert_eq!(whole.entries(), 2);

        let third = KEPT
            .windows(b"__CURSOR=s=3".len())
            .position(|at| at == b"__CURSOR=s=3")
            .expect("the third");
        for cut in 0..third {
            let (mut head, mut written) = (Vec::new(), Written::default());
            let met = between(&KEPT[..cut], None, first, &mut written, &mut head);
            assert!(!met.expect("written"), "{cut}");
            assert!(
                head.is_empty() || head == before[..banner],
                "cut at {cut}: {}",
                head.escape_ascii()
            );
            assert!(!written.same(&whole), "{cut}");
            let last = written.last().cloned();
            let met = between(KEPT, last.as_ref(), first, &mut written, &mut head);
            assert!(met.expect("written"), "{cut}");
            assert_eq!(head, before, "{cut}");
            assert!(written.same(&whole), "{cut}");
        }

        let later = b"__CURSOR=s=4\n__REALTIME_TIMESTAMP=300\n__MONOTONIC_TIMESTAMP=30\n\
            _BOOT_ID=b\nMESSAGE=after\n\n__CURSOR=s=5\n__REALTIME_TIMESTAMP=400\n\
            __MONOTONIC_TIMESTAMP=40\n_BOOT_ID=b\nMESSAGE=later still\n\n";
        let lacking = [&KEPT[..third], later].concat();
        let (mut head, mut written) = (Vec::new(), Written::default());
        let met = between(&lacking[..], None, first, &mut written, &mut head);
        assert!(!met.expect("written"));
        assert_eq!(head, before);

        // Another boot's time says nothing of this one's.
        let other = String::from_utf8_lossy(later).replace("_BOOT_ID=b", "_BOOT_ID=a");
        let beside = [other.as_bytes(), KEPT].concat();
        let mut head = Vec::new();
        let met = between(&beside[..], None, first, &mut Written::default(), &mut head);
        assert!(met.expect("written"));
        assert_eq!(forwarded(&head).len(), 4);
    }

    /// Verifies: row d16b2c2768 (two reads of a boot's journal compared).
    /// Technique: partition -- the same entries, one fewer, as many with
    /// one's words changed, and two in the other order. Oracle: the same
    /// entries in the same order alone are the same.
    #[test]
    fn two_reads_are_the_same_where_they_wrote_the_same_entries_in_the_same_order() {
        let first = &forwarded(FORWARDED_THIRD)[0];
        let written = |journal: &[u8]| {
            let mut written = Written::default();
            between(journal, None, first, &mut written, &mut std::io::sink())
                .expect("a sink takes every write");
            written
        };
        let kept = entries(KEPT);
        let third = as_forwarded(&kept[2]);
        let whole = written(KEPT);
        let of = |parts: &[&[u8]]| {
            let export: Vec<u8> = forwarded(&parts.concat())
                .iter()
                .enumerate()
                .flat_map(|(number, entry)| {
                    let mut export = format!("__CURSOR=s={number}\n").into_bytes();
                    for field in &entry.fields {
                        export.extend(framed(field));
                    }
                    export.push(b'\n');
                    export
                })
                .collect();
            written(&export)
        };
        let (one, two) = (as_forwarded(&kept[0]), as_forwarded(&kept[1]));
        let changed = String::from_utf8_lossy(&one).replace("version 6", "version 7");
        assert!(whole.same(&of(&[&one, &two, &third])));
        for other in [
            &[&two[..], &third][..],
            &[changed.as_bytes(), &two, &third],
            &[&two, &one, &third],
        ] {
            assert!(!whole.same(&of(other)));
        }
    }
}

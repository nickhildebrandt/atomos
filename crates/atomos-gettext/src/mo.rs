// SPDX-License-Identifier: Apache-2.0

//! An MO file read: the inverse of [`crate::Catalogue::mo`], and a reader
//! of every file `msgfmt` writes for a catalogue in UTF-8 -- GNU gettext's
//! "The Format of GNU MO Files", read as the C library reads it
//! (`loadmsgcat.c`, `dcigettext.c`).
//!
//! The file is taken in either byte order, as its magic number says, of
//! major revision 0 or 1 -- `msgfmt` writes 1 where a translation uses a
//! flag of glibc's alone, which other C libraries cannot read -- and from
//! minor revision 1 on it may carry system-dependent strings: messages whose original or translation holds a
//! segment the C library writes out as it loads the file -- glibc's `I`
//! flag of a directive, which a translation of GTK's calendar uses for
//! localised digits (`%Id`), or a directive of ISO C's `<inttypes.h>`
//! (`<PRIu64>`). They are read as glibc on x86-64 writes them out
//! (`segment_value`), a message with a segment it does not know left out
//! as the C library leaves it out, and come after the file's other
//! messages.
//!
//! A file is read only where the C library finds in it what the reader
//! does: every table and string inside the file and every string closed by
//! `NUL`; the originals in ascending order of their keys -- which the C
//! library bisects where the file has no hash table, and which makes no key
//! appear twice -- and, where it has one, every key found by the hash table
//! as `dcigettext.c` probes it. A catalogue whose header declares a charset
//! other than UTF-8 is refused, as the PO reader refuses one.

use crate::writing::{MAGIC, hash, hash_of};
use crate::{CONTEXT_SEPARATOR, Catalogue, Entry, Message, plural};

/// Why an MO file was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The file is shorter than its header: seven words, or twelve where
    /// its revision carries system-dependent strings.
    #[error("the MO file is {length} bytes long, shorter than its header")]
    Truncated {
        /// The file's length.
        length: usize,
    },
    /// The first word is the magic number in neither byte order.
    #[error("the MO file begins with {found:#010x}, which is no MO file's magic number")]
    Magic {
        /// The first word, read little-endian.
        found: u32,
    },
    /// The major revision is neither 0 nor 1.
    #[error("the MO file is of revision {revision:#x}, and only major revisions 0 and 1 are read")]
    Revision {
        /// The second word.
        revision: u32,
    },
    /// A table -- of the originals, of the translations, the hash table or
    /// one of the system-dependent strings -- lies past the file's end.
    #[error("the {table} table of {entries} entries at byte {offset} ends past the file's end")]
    TableOutside {
        /// Which table.
        table: &'static str,
        /// Where the header says it begins.
        offset: u32,
        /// How many entries the header gives it.
        entries: u32,
    },
    /// A string lies past the file's end, its closing `NUL` included.
    #[error("{table} string {index} of {length} bytes at byte {offset} ends past the file's end")]
    StringOutside {
        /// Which table names it: `original`, `translation`, `segment`,
        /// `system-dependent original` or `system-dependent translation`.
        table: &'static str,
        /// Its index in the table, from nought.
        index: u32,
        /// Where its descriptor says it begins.
        offset: u32,
        /// The length its descriptor gives it.
        length: u32,
    },
    /// A string is not followed by `NUL`.
    #[error("{table} string {index} is not closed by NUL")]
    Unterminated {
        /// Which table names it.
        table: &'static str,
        /// Its index in the table.
        index: u32,
    },
    /// A string is not UTF-8.
    #[error("{table} string {index} is not UTF-8")]
    Encoding {
        /// Which table names it.
        table: &'static str,
        /// Its index in the table.
        index: u32,
    },
    /// The strings take more bytes than the file holds: several point at
    /// the same bytes.
    #[error("the strings of the MO file take more bytes than its {length}: they overlap")]
    Overlapping {
        /// The file's length.
        length: usize,
    },
    /// An original's key does not come after the one before it.
    #[error("original {index} does not come after original {} in the order of keys", index.saturating_sub(1))]
    Unsorted {
        /// The index of the original out of order.
        index: u32,
    },
    /// A slot of the hash table names a string the file does not have.
    #[error("slot {slot} of the hash table names string {named} of {count}")]
    HashSlot {
        /// The slot.
        slot: u32,
        /// The string it names, counted from one.
        named: u32,
        /// How many strings the file has, the system-dependent ones among
        /// them.
        count: u32,
    },
    /// A key is not found by the hash table, which the C library looks it
    /// up by.
    #[error("original {index} is not found by the hash table")]
    Unhashed {
        /// The index of the original.
        index: u32,
    },
    /// A system-dependent string names a segment the file does not have.
    #[error("{table} string {index} names segment {named} of {count}")]
    Segment {
        /// Which table names the string.
        table: &'static str,
        /// The string's index in the table.
        index: u32,
        /// The segment it names, from nought.
        named: u32,
        /// How many segments the file has.
        count: u32,
    },
    /// The header declares another charset than UTF-8.
    #[error("the catalogue's header declares the charset {charset}, and only UTF-8 is read")]
    Charset {
        /// What the header's `Content-Type` names.
        charset: String,
    },
    /// The file is longer than [`LARGEST`]: no catalogue comes near it,
    /// and one a lookup took would hold a program's memory for nothing.
    #[error(
        "the MO file is {length} bytes long, longer than the {LARGEST} bytes a catalogue is read to"
    )]
    Large {
        /// The file's length.
        length: usize,
    },
}

/// The longest MO file a [`Lookup`] takes: 16 MiB, ten times the largest
/// catalogue Debian 13 installs (libvirt's Ukrainian, 1.7 MB) and some
/// fifty times GTK's.
pub const LARGEST: usize = 16 << 20;

/// The header's words, in the order the file holds them.
#[derive(Debug, Clone, Copy)]
struct Header {
    big_endian: bool,
    count: u32,
    originals: u32,
    translations: u32,
    hash_size: u32,
    hash_at: u32,
    /// The system-dependent strings' words, where the revision has them.
    dependent: Option<Dependent>,
}

/// The words of the header that place the system-dependent strings.
#[derive(Debug, Clone, Copy)]
struct Dependent {
    segments: u32,
    segments_at: u32,
    count: u32,
    originals: u32,
    translations: u32,
}

/// A system-dependent string's index, its original and its translation,
/// written out, without their closing `NUL`s.
type Written = (u32, Vec<u8>, Vec<u8>);

/// A string pair of the file: the names of the tables of its original and
/// its translation, its index there, and the two strings.
type Listed<'a> = ([&'static str; 2], u32, &'a [u8], &'a [u8]);

/// What ends a system-dependent string's list of segments
/// (`SEGMENTS_END`).
const SEGMENTS_END: u32 = u32::MAX;

/// A file being read: its bytes and its byte order.
struct File<'a> {
    bytes: &'a [u8],
    big_endian: bool,
}

impl<'a> File<'a> {
    /// The word at `offset`, where the file holds all four of its bytes.
    fn word(&self, offset: u64) -> Option<u32> {
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(4)?;
        let bytes: [u8; 4] = self.bytes.get(start..end)?.try_into().ok()?;
        Some(if self.big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        })
    }

    /// Whether a table of `entries` entries of `width` words each, at
    /// `offset`, lies inside the file.
    fn holds(&self, offset: u32, entries: u32, width: u64) -> bool {
        let end = u64::from(offset) + u64::from(entries) * width * 4;
        usize::try_from(end).is_ok_and(|end| end <= self.bytes.len())
    }

    /// The `length` bytes at `offset`, where the file holds them.
    fn bytes(&self, offset: u64, length: u64) -> Option<&'a [u8]> {
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(usize::try_from(length).ok()?)?;
        self.bytes.get(start..end)
    }

    /// String `index` of the table at `table` -- a length and an offset
    /// each -- without its closing `NUL`.
    fn string(&self, which: &'static str, table: u32, index: u32) -> Result<&'a [u8], Error> {
        let descriptor = u64::from(table) + u64::from(index) * 8;
        // The table was found inside the file before any string is read.
        let length = self.word(descriptor).unwrap_or_default();
        let offset = self.word(descriptor + 4).unwrap_or_default();
        let outside = Error::StringOutside {
            table: which,
            index,
            offset,
            length,
        };
        let string = self
            .bytes(u64::from(offset), u64::from(length) + 1)
            .ok_or(outside)?;
        match string.split_last() {
            Some((0, string)) => Ok(string),
            _ => Err(Error::Unterminated {
                table: which,
                index,
            }),
        }
    }
}

/// The key an original is looked up by: what comes before its first `NUL`,
/// the plural form after it left off -- what `strcmp` compares.
fn key_of(original: &[u8]) -> &[u8] {
    original.split(|byte| *byte == 0).next().unwrap_or_default()
}

/// What glibc on x86-64 writes a system-dependent segment out as, as
/// `get_sysdep_segment_value` of `loadmsgcat.c` does: the flag `I` as
/// itself, and a directive of `<inttypes.h>` -- `PRI`, a conversion of
/// `d`, `i`, `o`, `u`, `x` and `X`, and a width -- as the length modifier
/// glibc's `<inttypes.h>` gives it, `l` for 64 bits, a pointer, the
/// largest integer and the fast types of 16 bits and more, and none for
/// the rest. None for any other name: the C library leaves a message with
/// it out.
fn segment_value(name: &str) -> Option<String> {
    if name == "I" {
        return Some("I".to_owned());
    }
    let rest = name.strip_prefix("PRI")?;
    let mut characters = rest.chars();
    let conversion = characters
        .next()
        .filter(|conversion| "dioux".contains(*conversion) || *conversion == 'X')?;
    let modifier = match characters.as_str() {
        "8" | "16" | "32" | "LEAST8" | "LEAST16" | "LEAST32" | "FAST8" => "",
        "64" | "LEAST64" | "FAST16" | "FAST32" | "FAST64" | "MAX" | "PTR" => "l",
        _ => return None,
    };
    Some(format!("{modifier}{conversion}"))
}

/// Reads an MO file: every message it holds, the header among them, in the
/// order of their keys, each key once -- the system-dependent ones written
/// out, where the file has a hash table to find them by, and left out where
/// a message of the file's own has the key, as the C library finds that one
/// first; none fuzzy and none with notes, which an MO file does not keep.
/// A message's context is what its key holds before `EOT`, its plural form
/// what its original holds after `NUL`, and its translations the forms its
/// translation holds between `NUL`s. So the catalogue [`Catalogue::mo`]
/// wrote is read back as the messages it wrote, sorted.
///
/// # Errors
///
/// [`Error`] where the file is shorter than its header, its magic number
/// is in neither byte order or its major revision is past 1, a table or a
/// string lies past its end, a string is not closed by `NUL` or not UTF-8,
/// the strings take more bytes than the file holds, the originals are not
/// in ascending order of their keys, a hash table slot names no string or a
/// key is not found by the hash table, a system-dependent string names a
/// segment the file does not have, or the header declares another charset
/// than UTF-8.
pub fn read(bytes: &[u8]) -> Result<Catalogue, Error> {
    let header = header(bytes)?;
    let file = File {
        bytes,
        big_endian: header.big_endian,
    };
    for (table, offset) in [
        ("originals", header.originals),
        ("translations", header.translations),
    ] {
        if !file.holds(offset, header.count, 2) {
            return Err(Error::TableOutside {
                table,
                offset,
                entries: header.count,
            });
        }
    }
    let mut budget = Budget::of(bytes);
    let mut pairs: Vec<(&[u8], &[u8])> = Vec::new();
    for index in 0..header.count {
        let original = file.string("original", header.originals, index)?;
        let translation = file.string("translation", header.translations, index)?;
        budget.spend(original.len() + translation.len() + 2)?;
        if let Some((before, _)) = pairs.last()
            && key_of(before) >= key_of(original)
        {
            return Err(Error::Unsorted { index });
        }
        pairs.push((original, translation));
    }
    hashed(&file, &header, &pairs)?;
    // Without a hash table the C library bisects the file's own originals
    // alone, and never finds a system-dependent one.
    let dependent = match header.dependent {
        Some(dependent) if header.hash_size > 2 => written_out(&file, &dependent, &mut budget)?,
        _ => Vec::new(),
    };
    // Each string with the tables that name it and its index there.
    let listed: Vec<Listed<'_>> = (0..)
        .zip(&pairs)
        .map(|(index, (original, translation))| {
            (["original", "translation"], index, *original, *translation)
        })
        .chain(dependent.iter().map(|(index, original, translation)| {
            (
                ["system-dependent original", "system-dependent translation"],
                *index,
                original.as_slice(),
                translation.as_slice(),
            )
        }))
        .collect();
    // The header first, the first message with the empty key: its charset
    // is judged before any other string is read as UTF-8.
    if let Some(&([_, table], index, _, translation)) = listed
        .iter()
        .find(|(.., original, _)| key_of(original).is_empty())
    {
        let text = decoded(table, index, translation)?;
        let header = Catalogue {
            entries: vec![Entry {
                translations: vec![text],
                ..Entry::default()
            }],
        };
        if let Some(charset) = crate::reading::refused_charset(&header) {
            return Err(Error::Charset { charset });
        }
    }
    let mut catalogue = Catalogue::default();
    for &([originals, translations], index, original, translation) in &listed {
        let original = decoded(originals, index, original)?;
        let translation = decoded(translations, index, translation)?;
        let (key, plural) = match original.split_once('\0') {
            Some((key, plural)) => (key, Some(plural.to_owned())),
            None => (original.as_str(), None),
        };
        let (context, identifier) = match key.split_once(CONTEXT_SEPARATOR) {
            Some((context, identifier)) => (Some(context.to_owned()), identifier),
            None => (None, key),
        };
        catalogue.entries.push(Entry {
            context,
            identifier: identifier.to_owned(),
            plural,
            translations: translation.split('\0').map(str::to_owned).collect(),
            ..Entry::default()
        });
    }
    // In the order of the keys, the first of a key kept: the file's own
    // come first.
    catalogue.entries.sort_by_key(Entry::key);
    catalogue
        .entries
        .dedup_by(|later, first| later.key() == first.key());
    Ok(catalogue)
}

/// `bytes`, string `index` of the table `table`, as UTF-8.
fn decoded(table: &'static str, index: u32, bytes: &[u8]) -> Result<String, Error> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| Error::Encoding { table, index })
}

/// What the strings of a file may take: as many bytes as the file holds.
/// `msgfmt` lays each string once, and a system-dependent string's segments
/// once each; a file whose strings take more points several at the same
/// bytes, which would make a reader copy one string many times over.
struct Budget {
    left: u64,
    length: usize,
}

impl Budget {
    fn of(bytes: &[u8]) -> Self {
        Self {
            left: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            length: bytes.len(),
        }
    }

    /// Spends `bytes` of it, or refuses the file once none are left.
    fn spend(&mut self, bytes: impl TryInto<u64>) -> Result<(), Error> {
        let bytes = bytes.try_into().unwrap_or(u64::MAX);
        self.left = self.left.checked_sub(bytes).ok_or(Error::Overlapping {
            length: self.length,
        })?;
        Ok(())
    }
}

/// The header of `bytes`: its byte order, by the magic number, and its
/// words.
fn header(bytes: &[u8]) -> Result<Header, Error> {
    let truncated = Error::Truncated {
        length: bytes.len(),
    };
    let Some(magic) = bytes.first_chunk::<4>() else {
        return Err(truncated);
    };
    let big_endian = match (u32::from_le_bytes(*magic), u32::from_be_bytes(*magic)) {
        (MAGIC, _) => false,
        (_, MAGIC) => true,
        (found, _) => return Err(Error::Magic { found }),
    };
    let file = File { bytes, big_endian };
    let words: Option<Vec<u32>> = (1..7).map(|at| file.word(at * 4)).collect();
    let Some(&[revision, count, originals, translations, hash_size, hash_at]) = words.as_deref()
    else {
        return Err(truncated);
    };
    if revision >> 16 > 1 {
        return Err(Error::Revision { revision });
    }
    // The minor revision is the word's lower half.
    let dependent = if revision % 0x1_0000 == 0 {
        None
    } else {
        let words: Option<Vec<u32>> = (7..12).map(|at| file.word(at * 4)).collect();
        let Some(&[segments, segments_at, count, originals, translations]) = words.as_deref()
        else {
            return Err(truncated);
        };
        Some(Dependent {
            segments,
            segments_at,
            count,
            originals,
            translations,
        })
    };
    Ok(Header {
        big_endian,
        count,
        originals,
        translations,
        hash_size,
        hash_at,
        dependent,
    })
}

/// That every original's key is found by the hash table, where the file
/// has one: as `dcigettext.c` looks a key up, from the slot of its hash,
/// by steps of one more than its hash modulo the size less two, until a
/// slot names an original with the key or is empty. A slot that names a
/// string past the file's own, a system-dependent one, is passed over:
/// `msgfmt` gives them none, and the C library adds them as it loads the
/// file. A table of fewer than three slots is none: the C library bisects
/// the originals instead.
fn hashed(file: &File<'_>, header: &Header, pairs: &[(&[u8], &[u8])]) -> Result<(), Error> {
    let size = header.hash_size;
    if size <= 2 {
        return Ok(());
    }
    if !file.holds(header.hash_at, size, 1) {
        return Err(Error::TableOutside {
            table: "hash",
            offset: header.hash_at,
            entries: size,
        });
    }
    let strings = header
        .count
        .saturating_add(header.dependent.map_or(0, |dependent| dependent.count));
    for (index, (original, _)) in (0..).zip(pairs) {
        let key = key_of(original);
        let value = hash(key);
        let step = 1 + value % (size - 2);
        let mut slot = value % size;
        let mut found = false;
        // Every slot is visited once at most: a table without an empty
        // slot does not end the search, which the C library would never
        // end.
        for _ in 0..size {
            // The table was found inside the file.
            let named = file
                .word(u64::from(header.hash_at) + u64::from(slot) * 4)
                .unwrap_or_default();
            if named == 0 {
                break;
            }
            if named > strings {
                return Err(Error::HashSlot {
                    slot,
                    named,
                    count: strings,
                });
            }
            // A system-dependent string's key is the one written out.
            let candidate = usize::try_from(named - 1)
                .ok()
                .and_then(|named| pairs.get(named));
            if candidate.is_some_and(|(candidate, _)| key_of(candidate) == key) {
                found = true;
                break;
            }
            slot = if slot >= size - step {
                slot - (size - step)
            } else {
                slot + step
            };
        }
        if !found {
            return Err(Error::Unhashed { index });
        }
    }
    Ok(())
}

/// The system-dependent strings of the file, each original with its
/// translation, written out: those whose segments glibc writes out, in the
/// file's order.
fn written_out(
    file: &File<'_>,
    dependent: &Dependent,
    budget: &mut Budget,
) -> Result<Vec<Written>, Error> {
    if !file.holds(dependent.segments_at, dependent.segments, 2) {
        return Err(Error::TableOutside {
            table: "system-dependent segments",
            offset: dependent.segments_at,
            entries: dependent.segments,
        });
    }
    // A segment's name is counted with its closing NUL, as
    // `loadmsgcat.c` reads it, unlike a message's string.
    let mut values = Vec::new();
    for index in 0..dependent.segments {
        let descriptor = u64::from(dependent.segments_at) + u64::from(index) * 8;
        // The table was found inside the file.
        let length = file.word(descriptor).unwrap_or_default();
        let offset = file.word(descriptor + 4).unwrap_or_default();
        let name =
            file.bytes(u64::from(offset), u64::from(length))
                .ok_or(Error::StringOutside {
                    table: "segment",
                    index,
                    offset,
                    length,
                })?;
        budget.spend(name.len())?;
        let Some((0, name)) = name.split_last() else {
            return Err(Error::Unterminated {
                table: "segment",
                index,
            });
        };
        values.push(std::str::from_utf8(name).ok().and_then(segment_value));
    }
    for (table, offset) in [
        ("system-dependent originals", dependent.originals),
        ("system-dependent translations", dependent.translations),
    ] {
        if !file.holds(offset, dependent.count, 1) {
            return Err(Error::TableOutside {
                table,
                offset,
                entries: dependent.count,
            });
        }
    }
    let mut pairs = Vec::new();
    for index in 0..dependent.count {
        let original = string_written_out(
            file,
            (&values, &mut *budget),
            "system-dependent original",
            dependent.originals,
            index,
        )?;
        let translation = string_written_out(
            file,
            (&values, &mut *budget),
            "system-dependent translation",
            dependent.translations,
            index,
        )?;
        if let (Some(original), Some(translation)) = (original, translation) {
            pairs.push((index, original, translation));
        }
    }
    Ok(pairs)
}

/// System-dependent string `index` of the table at `table`, written out
/// with `values`: its static segments, each followed by the value of the
/// segment it names, but for the last -- which ends with the string's
/// `NUL`, left off. None where it names a segment glibc does not write out.
/// Each of its words and static bytes is spent of `budget`.
fn string_written_out(
    file: &File<'_>,
    (values, budget): (&[Option<String>], &mut Budget),
    which: &'static str,
    table: u32,
    index: u32,
) -> Result<Option<Vec<u8>>, Error> {
    // The table was found inside the file.
    let descriptor = file
        .word(u64::from(table) + u64::from(index) * 4)
        .unwrap_or_default();
    let mut at = u64::from(descriptor);
    let outside = |offset: u64, length: u64| Error::StringOutside {
        table: which,
        index,
        offset: u32::try_from(offset).unwrap_or(u32::MAX),
        length: u32::try_from(length).unwrap_or(u32::MAX),
    };
    let start = file.word(at).ok_or_else(|| outside(at, 4))?;
    budget.spend(4_u8)?;
    let mut statics = u64::from(start);
    let mut written = Vec::new();
    let mut known = true;
    loop {
        let (Some(size), Some(named)) = (file.word(at + 4), file.word(at + 8)) else {
            return Err(outside(at + 4, 8));
        };
        at += 8;
        let segment = file
            .bytes(statics, u64::from(size))
            .ok_or_else(|| outside(statics, u64::from(size)))?;
        budget.spend(segment.len() + 8)?;
        written.extend_from_slice(segment);
        statics += u64::from(size);
        if named == SEGMENTS_END {
            break;
        }
        let Some(value) = values.get(usize::try_from(named).unwrap_or(usize::MAX)) else {
            return Err(Error::Segment {
                table: which,
                index,
                named,
                count: u32::try_from(values.len()).unwrap_or(u32::MAX),
            });
        };
        match value {
            Some(value) => written.extend_from_slice(value.as_bytes()),
            None => known = false,
        }
    }
    if written.pop() != Some(0) {
        return Err(Error::Unterminated {
            table: which,
            index,
        });
    }
    Ok(known.then_some(written))
}

/// An MO file a program looks its messages up in, in place: its header
/// and tables found inside it once, and each message then found by the
/// hash table as `dcigettext.c` finds it -- or, in a file without one, by
/// bisecting its sorted originals -- without reading the others. The bytes
/// are the caller's: a mapping of the file ([`crate::translation::Domain`]
/// maps one of the verified layer), or the file read.
///
/// Every length the file gives is bounded: the file by [`LARGEST`], each
/// table and string by the file's end, the probes of one lookup by the
/// hash table's size, and the system-dependent strings written out by the
/// file's length, as [`read`] bounds them. A file whose strings lie past
/// its end, are not closed by `NUL` or are no UTF-8 has those messages
/// unfound, so that a damaged file shows the English original rather than
/// ending the program; [`read`] is the check that refuses such a file
/// whole, and the build holds every catalogue to it.
#[derive(Debug)]
pub struct Lookup<B> {
    /// The file.
    bytes: B,
    /// Its header's words.
    header: Header,
    /// Its system-dependent strings written out, each original's key with
    /// its translation, in the file's order: the C library adds them to
    /// the hash table as it loads the file, after the file's own.
    dependent: Vec<(Vec<u8>, Vec<u8>)>,
    /// The plural rule its header gives, as the C library takes it.
    rule: plural::Rule,
}

/// Form `index` of `translation`, its forms separated by `NUL`, as
/// `plural_lookup` of `dcigettext.c` skips to it: the first form where the
/// translation, with the `NUL` that ends it in the file, ends before the
/// form begins -- so that a form after the last `NUL` of a translation
/// that ends in one is the empty form there -- and each form read up to
/// its `NUL`.
fn form(translation: &str, index: usize) -> &str {
    let mut start = 0;
    for _ in 0..index {
        match translation[start..].find('\0') {
            Some(at) => start += at + 1,
            None => return translation.split('\0').next().unwrap_or(translation),
        }
    }
    let rest = &translation[start..];
    rest.split('\0').next().unwrap_or(rest)
}

/// The key a message is looked up by: its context, `EOT` and its
/// identifier, or the identifier alone, as bytes.
fn key_bytes<'a>(
    context: Option<&'a str>,
    identifier: &'a str,
) -> impl Iterator<Item = u8> + Clone + 'a {
    context
        .into_iter()
        .flat_map(|context| context.bytes().chain([0x04]))
        .chain(identifier.bytes())
}

impl<B: AsRef<[u8]>> Lookup<B> {
    /// The MO file `bytes`, taken for lookups: its header read, its tables
    /// found inside it, its system-dependent strings written out and its
    /// header's charset and plural rule read.
    ///
    /// # Errors
    ///
    /// [`Error::Large`] for a file past [`LARGEST`]; [`Error::Truncated`],
    /// [`Error::Magic`] and [`Error::Revision`] for a header that does not
    /// read; [`Error::TableOutside`] for a table past the file's end; the
    /// errors of a system-dependent string, as [`read`] gives them; and
    /// [`Error::Charset`] for a header that declares another charset than
    /// UTF-8.
    pub fn new(bytes: B) -> Result<Self, Error> {
        let file_bytes = bytes.as_ref();
        if file_bytes.len() > LARGEST {
            return Err(Error::Large {
                length: file_bytes.len(),
            });
        }
        let header = header(file_bytes)?;
        let file = File {
            bytes: file_bytes,
            big_endian: header.big_endian,
        };
        for (table, offset) in [
            ("originals", header.originals),
            ("translations", header.translations),
        ] {
            if !file.holds(offset, header.count, 2) {
                return Err(Error::TableOutside {
                    table,
                    offset,
                    entries: header.count,
                });
            }
        }
        let hashed = header.hash_size > 2;
        if hashed && !file.holds(header.hash_at, header.hash_size, 1) {
            return Err(Error::TableOutside {
                table: "hash",
                offset: header.hash_at,
                entries: header.hash_size,
            });
        }
        // Without a hash table the C library bisects the file's own
        // originals alone, and never finds a system-dependent one.
        let dependent = match header.dependent {
            Some(dependent) if hashed => {
                written_out(&file, &dependent, &mut Budget::of(file_bytes))?
                    .into_iter()
                    .map(|(_, original, translation)| (key_of(&original).to_vec(), translation))
                    .collect()
            }
            _ => Vec::new(),
        };
        let mut lookup = Self {
            bytes,
            header,
            dependent,
            rule: plural::Rule::germanic(),
        };
        if let Some(text) = lookup.translation(None, "") {
            let text = text.to_owned();
            let entry = Catalogue {
                entries: vec![Entry {
                    translations: vec![text.clone()],
                    ..Entry::default()
                }],
            };
            if let Some(charset) = crate::reading::refused_charset(&entry) {
                return Err(Error::Charset { charset });
            }
            lookup.rule = plural::Rule::of_header(&text);
        }
        Ok(lookup)
    }

    /// The plural rule the file's header gives, as the C library takes it
    /// ([`plural::Rule::of_header`]).
    #[must_use]
    pub fn rule(&self) -> &plural::Rule {
        &self.rule
    }

    /// The translation of `message` for `count`, where the file holds it,
    /// as the C library gives it: for a plural message and a count, the
    /// form the header's rule chooses ([`plural::Rule::chosen`]) -- the
    /// first where the translation ends before it (`plural_lookup` of
    /// `dcigettext.c`); else its first form, up to its first `NUL`, as a C
    /// string is read. `None` where the file does not hold it, and the
    /// caller takes the next catalogue or the original.
    #[must_use]
    pub fn message(&self, message: &Message, count: Option<u64>) -> Option<&str> {
        let translation = self.translation(message.context, message.identifier)?;
        let index = match (message.plural, count) {
            (Some(_), Some(count)) => self.rule.chosen(count),
            _ => 0,
        };
        Some(form(translation, index))
    }

    /// The translation of the key of `context` and `identifier`, every
    /// form of it, `NUL` between two: as `dcigettext.c` finds it, by the
    /// hash table -- the file's own strings first, then the
    /// system-dependent ones written out -- or, without one, by bisecting
    /// the sorted originals. `None` where the file does not hold it, or
    /// its string lies past the file's end or is no UTF-8.
    #[must_use]
    pub fn translation(&self, context: Option<&str>, identifier: &str) -> Option<&str> {
        let key = key_bytes(context, identifier);
        let file = File {
            bytes: self.bytes.as_ref(),
            big_endian: self.header.big_endian,
        };
        let index = if self.header.hash_size > 2 {
            self.hashed_index(&file, &key)
        } else {
            self.bisected_index(&file, &key)
        };
        let translation = match index {
            Some(index) => file
                .string("translation", self.header.translations, index)
                .ok()?,
            None => self
                .dependent
                .iter()
                .find(|(original, _)| original.iter().copied().eq(key.clone()))
                .map(|(_, translation)| translation.as_slice())?,
        };
        std::str::from_utf8(translation).ok()
    }

    /// The index of the file's own original whose key is `key`, found by
    /// the hash table: from the slot of its hash, by steps of one more
    /// than its hash modulo the size less two, until a slot names it or is
    /// empty -- and every slot once at most.
    fn hashed_index(
        &self,
        file: &File<'_>,
        key: &(impl Iterator<Item = u8> + Clone),
    ) -> Option<u32> {
        let size = self.header.hash_size;
        let value = hash_of(key.clone());
        let step = 1 + value % (size - 2);
        let mut slot = value % size;
        for _ in 0..size {
            let named = file.word(u64::from(self.header.hash_at) + u64::from(slot) * 4)?;
            if named == 0 {
                return None;
            }
            // A slot past the file's own strings names a system-dependent
            // one, which `msgfmt` gives none: it is passed over.
            let index = named - 1;
            if index < self.header.count && self.original_is(file, index, key.clone()) {
                return Some(index);
            }
            slot = if slot >= size - step {
                slot - (size - step)
            } else {
                slot + step
            };
        }
        None
    }

    /// The index of the file's own original whose key is `key`, found by
    /// bisecting the originals, which the file holds in ascending order of
    /// their keys.
    fn bisected_index(
        &self,
        file: &File<'_>,
        key: &(impl Iterator<Item = u8> + Clone),
    ) -> Option<u32> {
        let (mut low, mut high) = (0, self.header.count);
        while low < high {
            let middle = low + (high - low) / 2;
            let original = file
                .string("original", self.header.originals, middle)
                .ok()?;
            match key_of(original).iter().copied().cmp(key.clone()) {
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
                std::cmp::Ordering::Equal => return Some(middle),
            }
        }
        None
    }

    /// Whether the file's own original `index` has the key `key`: what its
    /// string holds before its first `NUL`, as `strcmp` compares.
    fn original_is(&self, file: &File<'_>, index: u32, key: impl Iterator<Item = u8>) -> bool {
        file.string("original", self.header.originals, index)
            .is_ok_and(|original| key_of(original).iter().copied().eq(key))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{Strategy, any, prop, proptest};

    use super::{Error, LARGEST, Lookup, form, read, segment_value};
    use crate::{Catalogue, Entry, Message};

    /// A system-dependent string as a file lays it: its static segments,
    /// and the size of each with the segment named after it.
    type Laid<'a> = (&'a [u8], &'a [(u32, u32)]);

    /// A file of minor revision 1, as `msgfmt` lays one out (`write-mo.c`):
    /// the header its one static message, then three system-dependent
    /// ones -- GTK's calendar digits with the flag `I`, a count of
    /// `<PRIu64>`, and one with a segment glibc does not know -- each
    /// original and translation a string of static segments, the segment
    /// it names after each but the last, which ends with `NUL`. `named`
    /// changes the segment the first translation names.
    fn dependent(named: u32) -> Vec<u8> {
        let header_text = b"Content-Type: text/plain; charset=UTF-8\n\0";
        // Static strings, each with its pairs of a size and a segment.
        let strings: [Laid<'_>; 6] = [
            (b"calendar:week:digits\x04%d\0", &[(24, u32::MAX)]),
            (b"%d\0", &[(1, named), (2, u32::MAX)]),
            (b"% files\0", &[(1, 1), (7, u32::MAX)]),
            (b"% Dateien\0", &[(1, 1), (9, u32::MAX)]),
            (b"%d\0", &[(1, 2), (2, u32::MAX)]),
            (b"%d\0", &[(3, u32::MAX)]),
        ];
        let segments: [&[u8]; 3] = [b"I\0", b"PRIu64\0", b"Q\0"];
        let mut file = Vec::new();
        let word = |file: &mut Vec<u8>, value: u32| file.extend_from_slice(&value.to_le_bytes());
        // The header, twelve words: one static string, a hash table of
        // three slots at 112, three segments at 64, three strings, their
        // tables at 88 and 100.
        let layout = [
            0x9504_12de,
            0x0001_0001,
            1,
            48,
            56,
            3,
            112,
            3,
            64,
            3,
            88,
            100,
        ];
        for value in layout {
            word(&mut file, value);
        }
        // The static tables at 48 and 56, the header's original "" and its
        // translation, both laid at 124 and after.
        let mut data: Vec<u8> = Vec::new();
        let at = |data: &Vec<u8>| 124 + u32::try_from(data.len()).unwrap();
        word(&mut file, 0);
        word(&mut file, at(&data));
        data.push(0);
        word(&mut file, u32::try_from(header_text.len() - 1).unwrap());
        word(&mut file, at(&data));
        data.extend_from_slice(header_text);
        // The segments' names at 64.
        for name in segments {
            word(&mut file, u32::try_from(name.len()).unwrap());
            word(&mut file, at(&data));
            data.extend_from_slice(name);
        }
        // The strings' tables at 88 and 100: each its descriptor's offset,
        // the descriptors laid after the strings' data.
        let mut descriptors: Vec<Vec<u32>> = Vec::new();
        for (bytes, pairs) in strings {
            let mut descriptor = vec![at(&data)];
            data.extend_from_slice(bytes);
            for (size, segment) in pairs {
                descriptor.extend([*size, *segment]);
            }
            descriptors.push(descriptor);
        }
        let mut offset = at(&data);
        let mut placed = Vec::new();
        for descriptor in &descriptors {
            placed.push(offset);
            offset += 4 * u32::try_from(descriptor.len()).unwrap();
        }
        // Originals 0, 2, 4 and translations 1, 3, 5.
        for index in [0, 2, 4, 1, 3, 5] {
            word(&mut file, placed[index]);
        }
        // The hash table: the header's key, whose hash is nought, in slot
        // nought; msgfmt gives the system-dependent strings none.
        for slot in [1, 0, 0] {
            word(&mut file, slot);
        }
        assert_eq!(file.len(), 124);
        file.extend_from_slice(&data);
        for descriptor in descriptors {
            for value in descriptor {
                word(&mut file, value);
            }
        }
        file
    }

    /// Verifies: R9.5. Technique: boundary. Oracle: specification.
    #[test]
    fn system_dependent_strings_are_written_out_as_glibc_writes_them() {
        // GTK's catalogues carry `%Id` (the oracle:
        // gtk40.mo of ast, Debian 13, revision 0x10001); `loadmsgcat.c`'s
        // values for x86-64.
        let catalogue =
            read(&dependent(0)).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let pairs: Vec<(Option<&str>, &str, &str)> = catalogue
            .entries
            .iter()
            .map(|entry| {
                (
                    entry.context.as_deref(),
                    entry.identifier.as_str(),
                    entry.translations[0].as_str(),
                )
            })
            .collect();
        assert_eq!(
            pairs,
            [
                (None, "", "Content-Type: text/plain; charset=UTF-8\n"),
                (None, "%lu files", "%lu Dateien"),
                (Some("calendar:week:digits"), "%d", "%Id"),
            ]
        );
        // Without a hash table, the C library bisects the static
        // originals alone, and finds none of them.
        let bisected = read(&with_word(dependent(0), 20, 0))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(bisected.entries.len(), 1);
        // A segment the file does not have.
        assert_eq!(
            read(&dependent(7)),
            Err(Error::Segment {
                table: "system-dependent translation",
                index: 0,
                named: 7,
                count: 3
            })
        );
        // Its header cut after its seventh word, and its tables moved past
        // its end.
        let file = dependent(0);
        assert_eq!(read(&file[..40]), Err(Error::Truncated { length: 40 }));
        for (word, table) in [
            (32, "system-dependent segments"),
            (40, "system-dependent originals"),
            (44, "system-dependent translations"),
        ] {
            let moved = with_word(file.clone(), word, 1 << 20);
            let Err(Error::TableOutside { table: found, .. }) = read(&moved) else {
                panic!("{table} moved past the end");
            };
            assert_eq!(found, table);
        }
        // A segment's name counted without its NUL, and one past the end.
        assert_eq!(
            read(&with_word(file.clone(), 64, 1)),
            Err(Error::Unterminated {
                table: "segment",
                index: 0
            })
        );
        assert!(matches!(
            read(&with_word(file.clone(), 68, 1 << 20)),
            Err(Error::StringOutside {
                table: "segment",
                index: 0,
                ..
            })
        ));
        // A descriptor past the end, and a string whose last segment has
        // no NUL.
        let descriptor = with_word(file.clone(), 88, 1 << 20);
        assert!(matches!(
            read(&descriptor),
            Err(Error::StringOutside {
                table: "system-dependent original",
                index: 0,
                ..
            })
        ));
        let last = file.len() - 4 * 3;
        let unterminated = with_word(file.clone(), last + 4, 2);
        assert_eq!(
            read(&unterminated),
            Err(Error::Unterminated {
                table: "system-dependent translation",
                index: 2
            })
        );
    }

    /// `file` with the first byte of `text` in it made 0xff, no UTF-8.
    fn spoilt(mut file: Vec<u8>, text: &[u8]) -> Vec<u8> {
        let at = file
            .windows(text.len())
            .position(|window| window == text)
            .unwrap_or_else(|| panic!("{text:?} is in the file"));
        file[at] = 0xff;
        file
    }

    /// Verifies: R9.5. Technique: boundary. Oracle: specification.
    #[test]
    fn a_system_dependent_string_past_the_end_or_not_utf_8_is_refused() {
        // GNU gettext's format: a descriptor's pairs inside the file, its
        // strings UTF-8 as the header declares.
        let file = dependent(0);
        let length = u32::try_from(file.len()).unwrap();
        let cut = with_word(file.clone(), 88, length - 4);
        assert_eq!(
            read(&cut),
            Err(Error::StringOutside {
                table: "system-dependent original",
                index: 0,
                offset: length,
                length: 8
            })
        );
        // The last translation's one static segment, its size reaching
        // past the end.
        let last = file.len() - 4 * 3;
        let statics = u32::from_le_bytes(file[last..last + 4].try_into().unwrap());
        assert_eq!(
            read(&with_word(file.clone(), last + 4, length)),
            Err(Error::StringOutside {
                table: "system-dependent translation",
                index: 2,
                offset: statics,
                length
            })
        );
        assert_eq!(
            read(&spoilt(file.clone(), b"calendar")),
            Err(Error::Encoding {
                table: "system-dependent original",
                index: 0
            })
        );
        assert_eq!(
            read(&spoilt(file, b"% Dateien")),
            Err(Error::Encoding {
                table: "system-dependent translation",
                index: 1
            })
        );
    }

    /// Verifies: R9.5. Technique: boundary. Oracle: invariant.
    #[test]
    fn strings_that_take_more_than_the_file_are_refused() {
        // msgfmt lays each string once: three translations pointed at the
        // header's thousand bytes take more than the file holds, which a
        // reader would copy three times over.
        let long = format!("Language: de\nX-Notes: {}\n", "a".repeat(1000));
        let catalogue = Catalogue {
            entries: vec![
                message(None, "", &[&long]),
                message(None, "A", &["a"]),
                message(None, "B", &["b"]),
                message(None, "C", &["c"]),
            ],
        };
        let mut file = catalogue.mo();
        let translations = 28 + 4 * 8;
        let header = file[translations..translations + 8].to_vec();
        for index in 1..4 {
            let at = translations + index * 8;
            file[at..at + 8].copy_from_slice(&header);
        }
        assert_eq!(read(&file), Err(Error::Overlapping { length: file.len() }));
        assert_eq!(
            Error::Overlapping { length: 9 }.to_string(),
            "the strings of the MO file take more bytes than its 9: they overlap"
        );
    }

    /// Verifies: R9.5. Technique: partition. Oracle: specification.
    #[test]
    fn a_segment_is_written_out_as_glibc_s_inttypes_gives_it_on_x86_64() {
        for (name, value) in [
            ("I", Some("I")),
            ("PRId8", Some("d")),
            ("PRIu16", Some("u")),
            ("PRIx32", Some("x")),
            ("PRIX64", Some("lX")),
            ("PRIoLEAST8", Some("o")),
            ("PRIiLEAST64", Some("li")),
            ("PRIdFAST8", Some("d")),
            ("PRIdFAST16", Some("ld")),
            ("PRIuMAX", Some("lu")),
            ("PRIxPTR", Some("lx")),
            ("PRIq64", None),
            ("PRId128", None),
            ("PRI", None),
            ("J", None),
        ] {
            assert_eq!(segment_value(name).as_deref(), value, "{name}");
        }
    }

    fn message(context: Option<&str>, identifier: &str, translations: &[&str]) -> Entry {
        Entry {
            context: context.map(str::to_owned),
            identifier: identifier.to_owned(),
            translations: translations.iter().map(|form| (*form).to_owned()).collect(),
            ..Entry::default()
        }
    }

    /// A catalogue as an MO file holds one: the header and messages with a
    /// context, a plural form and one untranslated later form, in the order
    /// of their keys.
    fn german() -> Catalogue {
        Catalogue {
            entries: vec![
                message(
                    None,
                    "",
                    &["Language: de\nContent-Type: text/plain; charset=UTF-8\n"],
                ),
                Entry {
                    plural: Some("%d files".to_owned()),
                    ..message(None, "%d file", &["%d Datei", "%d Dateien"])
                },
                Entry {
                    plural: Some("%d windows".to_owned()),
                    ..message(None, "%d window", &["%d Fenster", ""])
                },
                message(None, "File", &["Datei"]),
                message(Some("keyboard label"), "Ctrl", &["Strg"]),
                message(Some("verb"), "Open", &["\u{d6}ffnen"]),
            ],
        }
    }

    /// The file `catalogue` writes, its words swapped into big-endian
    /// order: the header's, the tables' and the hash table's -- every word
    /// before the strings.
    fn big_endian(catalogue: &Catalogue) -> Vec<u8> {
        let mut file = catalogue.mo();
        let count = u32::from_le_bytes([file[8], file[9], file[10], file[11]]);
        let size = u32::from_le_bytes([file[20], file[21], file[22], file[23]]);
        let words = 7 + 4 * count + size;
        for word in file.as_chunks_mut::<4>().0.iter_mut().take(words as usize) {
            word.reverse();
        }
        file
    }

    /// `file` with the little-endian word at `offset` set to `value`.
    fn with_word(mut file: Vec<u8>, offset: usize, value: u32) -> Vec<u8> {
        file[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        file
    }

    /// Verifies: R9.5. Technique: partition. Oracle: relation.
    #[test]
    fn a_catalogue_written_reads_back_as_written_in_either_byte_order() {
        let catalogue = german();
        assert_eq!(read(&catalogue.mo()), Ok(catalogue.clone()));
        assert_eq!(read(&big_endian(&catalogue)), Ok(catalogue.clone()));
        let found = catalogue.find(Some("keyboard label"), "Ctrl");
        assert_eq!(
            found.map(|entry| entry.translations.clone()),
            Some(vec!["Strg".to_owned()])
        );
        assert_eq!(catalogue.find(None, "Ctrl"), None);
    }

    /// Verifies: R9.5. Technique: boundary. Oracle: relation.
    #[test]
    fn a_file_without_a_hash_table_is_read_by_its_order() {
        // Size nought, and size two, which the C library takes for none.
        let catalogue = german();
        for size in [0, 2] {
            let file = with_word(catalogue.mo(), 20, size);
            assert_eq!(read(&file), Ok(catalogue.clone()), "size {size}");
        }
    }

    /// Verifies: R9.5. Technique: boundary. Oracle: relation.
    #[test]
    fn a_header_alone_and_nothing_at_all_are_catalogues() {
        let header = Catalogue {
            entries: vec![message(None, "", &["Language: de\n"])],
        };
        assert_eq!(read(&header.mo()), Ok(header));
        assert_eq!(read(&Catalogue::default().mo()), Ok(Catalogue::default()));
    }

    /// Verifies: R9.5. Technique: partition. Oracle: specification.
    #[test]
    fn every_refusal_names_what_is_wrong_in_the_file() {
        let file = german().mo();
        // The originals' table at 28 and the translations' at 28 + 6 * 8;
        // the first original's descriptor at 28, its length then its offset.
        let originals = 28;
        let count = 6;
        let length = u32::try_from(file.len()).unwrap();
        let size = u32::from_le_bytes([file[20], file[21], file[22], file[23]]);
        let cases: Vec<(Vec<u8>, Error)> = vec![
            (file[..27].to_vec(), Error::Truncated { length: 27 }),
            (Vec::new(), Error::Truncated { length: 0 }),
            (
                with_word(file.clone(), 0, 0x1234_5678),
                Error::Magic { found: 0x1234_5678 },
            ),
            (
                with_word(file.clone(), 4, 0x0002_0000),
                Error::Revision {
                    revision: 0x0002_0000,
                },
            ),
            (
                with_word(file.clone(), 12, u32::MAX - 8),
                Error::TableOutside {
                    table: "originals",
                    offset: u32::MAX - 8,
                    entries: count,
                },
            ),
            (
                with_word(file.clone(), 16, length),
                Error::TableOutside {
                    table: "translations",
                    offset: length,
                    entries: count,
                },
            ),
            (
                with_word(file.clone(), 24, length),
                Error::TableOutside {
                    table: "hash",
                    offset: length,
                    entries: size,
                },
            ),
            (
                with_word(file.clone(), originals + 4, u32::MAX),
                Error::StringOutside {
                    table: "original",
                    index: 0,
                    offset: u32::MAX,
                    length: 0,
                },
            ),
            (
                with_word(file.clone(), originals, 1),
                Error::Unterminated {
                    table: "original",
                    index: 0,
                },
            ),
        ];
        for (bytes, refusal) in cases {
            assert_eq!(read(&bytes), Err(refusal));
        }
        // The first translation, the header's, made not UTF-8.
        let mut broken = file.clone();
        let header_at = u32::from_le_bytes([
            file[originals + 8 * count as usize + 4],
            file[originals + 8 * count as usize + 5],
            file[originals + 8 * count as usize + 6],
            file[originals + 8 * count as usize + 7],
        ]) as usize;
        broken[header_at] = 0xff;
        assert_eq!(
            read(&broken),
            Err(Error::Encoding {
                table: "translation",
                index: 0
            })
        );
        // The second original's first byte made the first's: out of order.
        let mut unsorted = file.clone();
        let second = u32::from_le_bytes([file[40], file[41], file[42], file[43]]) as usize;
        unsorted[second] = 0;
        assert_eq!(read(&unsorted), Err(Error::Unsorted { index: 1 }));
    }

    /// Verifies: R9.5. Technique: fault-injection. Oracle: specification.
    #[test]
    fn the_hash_table_is_held_to_every_key_it_is_to_find() {
        let file = german().mo();
        let size = u32::from_le_bytes([file[20], file[21], file[22], file[23]]);
        let at = u32::from_le_bytes([file[24], file[25], file[26], file[27]]) as usize;
        // Emptied, the table finds no key: the first is the header's.
        let mut emptied = file.clone();
        emptied[at..at + 4 * size as usize].fill(0);
        assert_eq!(read(&emptied), Err(Error::Unhashed { index: 0 }));
        // Full of a slot that names the header, it finds only the header,
        // and visits every slot once for any other key.
        let mut full = file.clone();
        for slot in 0..size as usize {
            full[at + 4 * slot..at + 4 * slot + 4].copy_from_slice(&1_u32.to_le_bytes());
        }
        assert_eq!(read(&full), Err(Error::Unhashed { index: 1 }));
        // A slot naming a string the file has not.
        let mut beyond = file.clone();
        for slot in 0..size as usize {
            beyond[at + 4 * slot..at + 4 * slot + 4].copy_from_slice(&99_u32.to_le_bytes());
        }
        let Err(Error::HashSlot { named, count, .. }) = read(&beyond) else {
            panic!("a slot naming string 99 is refused");
        };
        assert_eq!((named, count), (99, 6));
    }

    /// Verifies: R9.5. Technique: partition. Oracle: specification.
    #[test]
    fn a_catalogue_in_another_charset_is_refused() {
        let latin = Catalogue {
            entries: vec![
                message(
                    None,
                    "",
                    &["Content-Type: text/plain; charset=ISO-8859-1\n"],
                ),
                message(None, "File", &["Datei"]),
            ],
        };
        assert_eq!(
            read(&latin.mo()),
            Err(Error::Charset {
                charset: "ISO-8859-1".to_owned()
            })
        );
    }

    /// Verifies: R9.5. Technique: partition. Oracle: specification.
    #[test]
    fn every_refusal_is_said_with_its_place() {
        assert_eq!(
            Error::Unsorted { index: 3 }.to_string(),
            "original 3 does not come after original 2 in the order of keys"
        );
        assert_eq!(
            Error::Magic { found: 0xde12_0495 }.to_string(),
            "the MO file begins with 0xde120495, which is no MO file's magic number"
        );
        assert_eq!(
            Error::HashSlot {
                slot: 4,
                named: 9,
                count: 2
            }
            .to_string(),
            "slot 4 of the hash table names string 9 of 2"
        );
    }

    /// The lookup of the MO file `bytes`, which takes it.
    fn lookup(bytes: Vec<u8>) -> Lookup<Vec<u8>> {
        Lookup::new(bytes).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Each message of `catalogue` the lookup of `bytes` gives, as `read`
    /// gives it: the key and the first form.
    fn looked_up(catalogue: &Catalogue, bytes: Vec<u8>) {
        let lookup = lookup(bytes);
        for entry in &catalogue.entries {
            let found = lookup.translation(entry.context.as_deref(), &entry.identifier);
            let first = found.map(|found| found.split('\0').next().unwrap_or_default());
            assert_eq!(
                first,
                entry.translations.first().map(String::as_str),
                "{:?}",
                entry.key()
            );
        }
    }

    /// Verifies: R9.1. Technique: partition -- by the hash table in either
    /// byte order, by bisection without one, a key absent. Oracle: the
    /// reader of the whole file, `read`, which holds every key found by
    /// the hash table and by the order.
    #[test]
    fn every_message_is_found_in_place_as_the_whole_file_reads_it() {
        let catalogue = german();
        looked_up(&catalogue, catalogue.mo());
        looked_up(&catalogue, big_endian(&catalogue));
        for size in [0, 2] {
            looked_up(&catalogue, with_word(catalogue.mo(), 20, size));
        }
        let hashed = lookup(catalogue.mo());
        assert_eq!(hashed.translation(None, "Ctrl"), None);
        assert_eq!(hashed.translation(None, "Zzz"), None);
        let bisected = lookup(with_word(catalogue.mo(), 20, 0));
        assert_eq!(bisected.translation(None, "Zzz"), None);
        assert_eq!(bisected.translation(None, "!"), None);
    }

    /// Verifies: R9.1. Technique: decision table -- a plural message for
    /// each form, a form past the translation's end, a message that is no
    /// plural, no count. Oracle: glibc's `plural_lookup` and `gettext`, a C
    /// string read to its first `NUL`.
    #[test]
    fn a_plural_message_s_form_is_chosen_as_the_c_library_chooses_it() {
        let lookup = lookup(german().mo());
        let files = Message::counted("%d file", "%d files");
        assert_eq!(lookup.message(&files, Some(1)), Some("%d Datei"));
        assert_eq!(lookup.message(&files, Some(0)), Some("%d Dateien"));
        assert_eq!(lookup.message(&files, None), Some("%d Datei"));
        // A later form left empty is the empty form: glibc counts the
        // translation's closing `NUL` in its length.
        let windows = Message::counted("%d window", "%d windows");
        assert_eq!(lookup.message(&windows, Some(5)), Some(""));
        assert_eq!(lookup.message(&windows, Some(1)), Some("%d Fenster"));
        // A message asked without its plural is the first form.
        assert_eq!(
            lookup.message(&Message::new("%d file"), Some(5)),
            Some("%d Datei")
        );
        assert_eq!(
            lookup.message(&Message::in_context("verb", "Open"), None),
            Some("\u{d6}ffnen")
        );
        assert_eq!(lookup.message(&Message::new("Open"), None), None);
        assert_eq!(lookup.rule().forms(), 2);
        let cases: [(&str, usize, &str); 9] = [
            ("a\0b", 1, "b"),
            ("a\0b", 2, "a"),
            ("a\0", 1, ""),
            ("a\0", 2, "a"),
            ("a\0\0", 1, ""),
            ("a\0\0", 2, ""),
            ("a\0\0", 3, "a"),
            ("a", 1, "a"),
            ("a\0b\0c", 2, "c"),
        ];
        for (translation, index, wanted) in cases {
            assert_eq!(form(translation, index), wanted, "{translation:?} {index}");
        }
    }

    /// Verifies: R9.1. Technique: partition -- the system-dependent strings
    /// glibc writes out, with and without a hash table. Oracle: `read`, and
    /// `loadmsgcat.c`, which adds them to the hash table after the file's
    /// own.
    #[test]
    fn a_system_dependent_message_is_found_as_glibc_writes_it_out() {
        let lookup = lookup(dependent(0));
        assert_eq!(
            lookup.translation(Some("calendar:week:digits"), "%d"),
            Some("%Id")
        );
        assert_eq!(lookup.translation(None, "%lu files"), Some("%lu Dateien"));
        assert_eq!(lookup.translation(None, "% files"), None);
        let bisected = self::lookup(with_word(dependent(0), 20, 0));
        assert_eq!(
            bisected.translation(Some("calendar:week:digits"), "%d"),
            None
        );
        assert!(matches!(
            Lookup::new(dependent(7)),
            Err(Error::Segment { named: 7, .. })
        ));
    }

    /// Verifies: R9.1. Technique: error guessing -- each part of a file a
    /// lookup reads damaged. Oracle: the bounds: a refusal where the
    /// header or a table is past the file, the message unfound where only
    /// its string is, never a read past the file's end.
    #[test]
    fn a_damaged_file_is_refused_or_its_damaged_messages_are_unfound() {
        let file = german().mo();
        assert_eq!(
            Lookup::new(file[..20].to_vec()).map(|_| ()),
            Err(Error::Truncated { length: 20 })
        );
        for (word, table) in [(12, "originals"), (16, "translations"), (24, "hash")] {
            let Err(Error::TableOutside { table: found, .. }) =
                Lookup::new(with_word(file.clone(), word, 1 << 20))
            else {
                panic!("{table} moved past the end");
            };
            assert_eq!(found, table);
        }
        assert!(matches!(
            Lookup::new(vec![0; LARGEST + 1]),
            Err(Error::Large { length }) if length == LARGEST + 1
        ));
        // The originals' table: offset of the second original, past the end.
        let originals = u32::from_le_bytes([file[12], file[13], file[14], file[15]]) as usize;
        let moved = lookup(with_word(file.clone(), originals + 8 + 4, 1 << 20));
        let found: Vec<bool> = german()
            .entries
            .iter()
            .map(|entry| {
                moved
                    .translation(entry.context.as_deref(), &entry.identifier)
                    .is_some()
            })
            .collect();
        assert_eq!(
            found.iter().filter(|found| !**found).count(),
            1,
            "{found:?}"
        );
        // A translation that is no UTF-8 is unfound.
        let spoilt = lookup(spoilt(file.clone(), "Strg".as_bytes()));
        assert_eq!(spoilt.translation(Some("keyboard label"), "Ctrl"), None);
        // A hash table every slot of which names another string: each slot
        // is probed once, and the key is not found.
        let size = u32::from_le_bytes([file[20], file[21], file[22], file[23]]);
        let at = u32::from_le_bytes([file[24], file[25], file[26], file[27]]) as usize;
        let mut full = file.clone();
        for slot in 0..size as usize {
            full = with_word(full, at + slot * 4, 1);
        }
        let full = lookup(full);
        assert_eq!(full.translation(None, "File"), None);
        // A slot naming a string past the file's own is passed over.
        let mut past = file.clone();
        for slot in 0..size as usize {
            past = with_word(past, at + slot * 4, 99);
        }
        assert_eq!(lookup(past).translation(None, "File"), None);
        // A header in another charset.
        let latin = Catalogue {
            entries: vec![message(
                None,
                "",
                &["Content-Type: text/plain; charset=ISO-8859-1\n"],
            )],
        };
        assert_eq!(
            Lookup::new(latin.mo()).map(|_| ()),
            Err(Error::Charset {
                charset: "ISO-8859-1".to_owned()
            })
        );
    }

    /// A string that is no key's separator: neither `NUL` nor `EOT`.
    fn text() -> impl Strategy<Value = String> {
        "[^\\x00\\x04]{0,12}"
    }

    /// An entry an MO file writes: a translation whose first form is said.
    fn entry() -> impl Strategy<Value = Entry> {
        (
            prop::option::of(text()),
            text(),
            prop::option::of(text()),
            "[^\\x00]{1,12}",
            prop::collection::vec("[^\\x00]{0,12}", 0..3),
        )
            .prop_map(|(context, identifier, plural, first, more)| {
                let translations = if plural.is_some() {
                    std::iter::once(first).chain(more).collect()
                } else {
                    vec![first]
                };
                Entry {
                    context,
                    identifier,
                    plural,
                    translations,
                    ..Entry::default()
                }
            })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R9.5. Technique: property. Oracle: relation.
        #[test]
        fn any_catalogue_written_reads_back_as_the_messages_it_wrote(
            entries in prop::collection::vec(entry(), 0..24),
            fuzzy in prop::collection::vec(any::<bool>(), 24),
        ) {
            // One message a key, some fuzzy, each with a note.
            let mut written = Catalogue::default();
            for (entry, fuzzy) in entries.into_iter().zip(fuzzy) {
                if !written.entries.iter().any(|seen| seen.key() == entry.key()) {
                    written.entries.push(Entry { fuzzy, notes: vec!["a note".to_owned()], ..entry });
                }
            }
            // As an MO file keeps them: the fuzzy ones left out but for the
            // header, no notes, sorted by their keys.
            let mut kept: Vec<Entry> = written
                .entries
                .iter()
                .filter(|entry| !entry.fuzzy || (entry.identifier.is_empty() && entry.context.is_none()))
                .map(|entry| Entry { fuzzy: false, notes: Vec::new(), ..entry.clone() })
                .collect();
            kept.sort_by_key(Entry::key);
            let kept = Catalogue { entries: kept };
            let file = written.mo();
            let outcome = read(&file);
            assert_eq!(outcome.as_ref(), Ok(&kept));
            // Written again, the very same bytes.
            assert_eq!(outcome.map(|catalogue| catalogue.mo()), Ok(file.clone()));
            // And every message kept found in place, its whole translation.
            let lookup = Lookup::new(file).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            for entry in &kept.entries {
                assert_eq!(
                    lookup.translation(entry.context.as_deref(), &entry.identifier),
                    Some(entry.translations.join("\0").as_str())
                );
            }
        }

        /// Verifies: R9.1. Technique: property -- any bytes, and any bytes
        /// after a file's header. Oracle: the bounds: a lookup of any key in
        /// a file taken reads nothing past its end, and ends.
        #[test]
        fn any_bytes_are_refused_or_looked_up_in_without_a_fault(
            bytes in prop::collection::vec(any::<u8>(), 0..512),
            key in text(),
        ) {
            let mut file = german().mo();
            file.truncate(28);
            file.extend_from_slice(&bytes);
            for candidate in [bytes, file] {
                if let Ok(lookup) = Lookup::new(candidate) {
                    let _ = lookup.message(&Message::new("File"), Some(2));
                    let _ = lookup.translation(None, &key);
                }
            }
        }
    }
}

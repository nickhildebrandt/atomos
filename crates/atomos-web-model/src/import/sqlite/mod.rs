// SPDX-License-Identifier: Apache-2.0

//! An SQLite database file, read as far as GNOME Web's history needs: the
//! rows of a table, by the names of its columns (SQLite's "Database File
//! Format", sqlite.org/fileformat2.html).
//!
//! **What is read**: the header -- the magic `SQLite format 3`, the page's
//! size, the bytes each page reserves, the pages' count and the text's
//! encoding --; the schema's table on the first page, whose rows name each
//! table's root page and the statement that made it; and a table's B-tree
//! from its root, interior pages and leaves, each row's record with its
//! overflow pages, the values of SQLite's serial types. A table's columns
//! are named by its `CREATE TABLE` statement, read as far as its column
//! definitions' first words: an `INTEGER PRIMARY KEY` column is the row's
//! own number, as SQLite keeps it, and a record shorter than its columns
//! -- a column added later by `ALTER TABLE` -- has nothing in the rest.
//!
//! **Its limits**, each refused with what it is: text in UTF-16; a
//! database whose write-ahead log holds what is not yet in the file
//! (GNOME Web still running, or ended without closing it) is the caller's
//! to refuse, since the log is a file of its own (`<name>-wal`); indexes,
//! views and every other statement are not read; a page reached twice --
//! a B-tree's cycle -- and a tree deeper than 64 pages are refused, and
//! so is every place a page, a cell or a record names outside its page or
//! the file. A table's rows lie each in their own bytes, so a table whose
//! payloads together are longer than the file -- cells naming the same
//! bytes again -- is refused, and so is one of more than 2000
//! columns.

use std::collections::BTreeSet;

/// The magic a database file begins with, its nul included.
pub(crate) const MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// The deepest a B-tree is read.
const DEEPEST: usize = 64;

/// The most columns a table read has: SQLite's own bound,
/// `SQLITE_MAX_COLUMN`, as it is built by default. Each row read is given
/// every column, so a statement of more would make every row large.
pub(crate) const MOST_COLUMNS: usize = 2000;

atomos_error::error! {
    /// Why bytes are no SQLite database this reader reads.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// No SQLite header.
        #[error("no SQLite database: its header is not SQLite's")]
        Header,
        /// Text not in UTF-8.
        #[error("the database keeps its text in UTF-16, which is not read")]
        Encoding,
        /// A page, a cell or a record out of its bounds, or a B-tree's cycle.
        #[error("the database is damaged at page {0}")]
        Damaged(u32),
        /// No table of that name.
        #[error("the database has no table {0}")]
        NoTable(String),
    }
}

/// A value of a column.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Cell {
    /// Nothing.
    Null,
    /// An integer.
    Integer(i64),
    /// A floating-point number.
    Real(f64),
    /// Text.
    Text(String),
    /// Bytes.
    Blob(Vec<u8>),
}

impl Cell {
    /// Its integer, none where it holds none.
    pub(crate) const fn integer(&self) -> Option<i64> {
        match self {
            Self::Integer(value) => Some(*value),
            _ => None,
        }
    }

    /// Its text, none where it holds none.
    pub(crate) fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }
}

/// A table's rows, by its columns' names.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Rows {
    /// The columns' names, in lower case.
    pub(crate) columns: Vec<String>,
    /// Each row's values, a column each.
    pub(crate) rows: Vec<Vec<Cell>>,
}

impl Rows {
    /// The index of the column `name`.
    pub(crate) fn column(&self, name: &str) -> Option<usize> {
        self.columns.iter().position(|column| column == name)
    }
}

/// A database file.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Database<'a> {
    /// Its bytes.
    bytes: &'a [u8],
    /// A page's size.
    page: usize,
    /// The bytes of a page a B-tree uses.
    usable: usize,
    /// How many pages it has.
    pages: u32,
}

/// What a walk of a B-tree has seen and gathered.
struct Walked {
    /// The pages walked.
    seen: BTreeSet<u32>,
    /// The payload bytes left to be read: the file's length, less every
    /// payload read.
    left: usize,
    /// The rows read: each one's number and its record's values.
    rows: Vec<(i64, Vec<Cell>)>,
}

/// The big-endian integer of `length` bytes at `at` in `bytes`.
fn big_endian(bytes: &[u8], at: usize, length: usize) -> Option<u64> {
    bytes.get(at..at.checked_add(length)?).map(|slice| {
        slice
            .iter()
            .fold(0, |value, &byte| (value << 8) | u64::from(byte))
    })
}

/// The varint at `at` in `bytes`, and its length.
fn varint(bytes: &[u8], at: usize) -> Option<(u64, usize)> {
    let mut value: u64 = 0;
    for index in 0..8 {
        let byte = *bytes.get(at + index)?;
        value = (value << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Some((value, index + 1));
        }
    }
    // The ninth byte gives all its eight bits.
    let byte = *bytes.get(at + 8)?;
    Some(((value << 8) | u64::from(byte), 9))
}

/// The database `bytes` hold.
pub(crate) fn read(bytes: &[u8]) -> Result<Database<'_>, Error> {
    if !bytes.starts_with(MAGIC) || bytes.len() < 100 {
        return Err(Error::Header);
    }
    let size = big_endian(bytes, 16, 2).ok_or(Error::Header)?;
    let page = match size {
        1 => 65_536,
        512..=32_768 if size.is_power_of_two() => {
            usize::try_from(size).map_err(|_| Error::Header)?
        }
        _ => return Err(Error::Header),
    };
    let reserved = usize::from(bytes[20]);
    let usable = page
        .checked_sub(reserved)
        .filter(|&usable| usable >= 480)
        .ok_or(Error::Header)?;
    if big_endian(bytes, 56, 4) != Some(1) && big_endian(bytes, 56, 4) != Some(0) {
        return Err(Error::Encoding);
    }
    let pages = u32::try_from(bytes.len() / page).map_err(|_| Error::Header)?;
    Ok(Database {
        bytes,
        page,
        usable,
        pages,
    })
}

impl<'a> Database<'a> {
    /// The bytes of page `number`, counted from one.
    fn page(&self, number: u32) -> Result<&'a [u8], Error> {
        if number == 0 || number > self.pages {
            return Err(Error::Damaged(number));
        }
        let start = (number as usize - 1) * self.page;
        Ok(&self.bytes[start..start + self.page])
    }

    /// Every row of the B-tree of the table rooted at `root`: its number
    /// and its record's values.
    ///
    /// The rows of a table lie each in their own bytes of the file -- its
    /// cell's pointer, its cell and its overflow pages --: together they
    /// are no longer than it, and a tree whose cells name the same bytes
    /// again, to be read many times, is refused there.
    fn rows(&self, root: u32) -> Result<Vec<(i64, Vec<Cell>)>, Error> {
        let mut walked = Walked {
            seen: BTreeSet::new(),
            left: self.bytes.len(),
            rows: Vec::new(),
        };
        self.walk(root, 0, &mut walked)?;
        Ok(walked.rows)
    }

    /// The rows under page `number`, `depth` deep, added to `rows`.
    fn walk(&self, number: u32, depth: usize, walked: &mut Walked) -> Result<(), Error> {
        let damaged = || Error::Damaged(number);
        if depth > DEEPEST || !walked.seen.insert(number) {
            return Err(damaged());
        }
        let page = self.page(number)?;
        let header = if number == 1 { 100 } else { 0 };
        let kind = *page.get(header).ok_or_else(damaged)?;
        let cells = big_endian(page, header + 3, 2).ok_or_else(damaged)?;
        let pointers = header + if kind == 0x05 { 12 } else { 8 };
        for cell in 0..usize::try_from(cells).map_err(|_| damaged())? {
            let at = big_endian(page, pointers + 2 * cell, 2).ok_or_else(damaged)?;
            let at = usize::try_from(at).map_err(|_| damaged())?;
            if at >= self.usable {
                return Err(damaged());
            }
            match kind {
                0x05 => {
                    let child = big_endian(page, at, 4).ok_or_else(damaged)?;
                    self.walk(
                        u32::try_from(child).map_err(|_| damaged())?,
                        depth + 1,
                        walked,
                    )?;
                }
                0x0d => {
                    let row = self.leaf_cell(number, page, at, &mut walked.left)?;
                    walked.rows.push(row);
                }
                _ => return Err(damaged()),
            }
        }
        if kind == 0x05 {
            let right = big_endian(page, header + 8, 4).ok_or_else(damaged)?;
            self.walk(
                u32::try_from(right).map_err(|_| damaged())?,
                depth + 1,
                walked,
            )?;
        }
        Ok(())
    }

    /// The row in the leaf cell at `at` of page `number`, its payload's
    /// length taken from the bytes `left` to be read.
    fn leaf_cell(
        &self,
        number: u32,
        page: &[u8],
        at: usize,
        left: &mut usize,
    ) -> Result<(i64, Vec<Cell>), Error> {
        let damaged = || Error::Damaged(number);
        let (length, size) = varint(page, at).ok_or_else(damaged)?;
        let (rowid, rowid_size) = varint(page, at + size).ok_or_else(damaged)?;
        let length = usize::try_from(length).map_err(|_| damaged())?;
        // The row's own bytes: its pointer, its two varints, its payload.
        *left = length
            .checked_add(2 + size + rowid_size)
            .and_then(|own| left.checked_sub(own))
            .ok_or_else(damaged)?;
        let start = at + size + rowid_size;
        let payload = self.payload(number, page, start, length)?;
        #[expect(
            clippy::cast_possible_wrap,
            reason = "SQLite's row number is a signed 64-bit integer written as a varint's bits"
        )]
        let rowid = rowid as i64;
        Ok((rowid, record(&payload).ok_or_else(damaged)?))
    }

    /// The `length` bytes of a payload that begins at `start` of `page`,
    /// with the overflow pages it spills into.
    fn payload(
        &self,
        number: u32,
        page: &[u8],
        start: usize,
        length: usize,
    ) -> Result<Vec<u8>, Error> {
        let damaged = || Error::Damaged(number);
        let usable = self.usable;
        let most_local = usable - 35;
        let least_local = (usable - 12) * 32 / 255 - 23;
        let local = if length <= most_local {
            length
        } else {
            let spread = least_local + (length - least_local) % (usable - 4);
            if spread <= most_local {
                spread
            } else {
                least_local
            }
        };
        let mut payload = page.get(start..start + local).ok_or_else(damaged)?.to_vec();
        if local == length {
            return Ok(payload);
        }
        let mut next = big_endian(page, start + local, 4).ok_or_else(damaged)?;
        let mut seen = BTreeSet::new();
        while payload.len() < length {
            let overflow = u32::try_from(next).map_err(|_| damaged())?;
            if !seen.insert(overflow) {
                return Err(damaged());
            }
            let bytes = self.page(overflow)?;
            let take = (length - payload.len()).min(usable - 4);
            payload.extend_from_slice(&bytes[4..4 + take]);
            next = big_endian(bytes, 0, 4).ok_or_else(damaged)?;
        }
        Ok(payload)
    }

    /// The rows of the table `name`, by its columns.
    pub(crate) fn table(&self, name: &str) -> Result<Rows, Error> {
        let schema = self.rows(1)?;
        let (root, statement) = schema
            .iter()
            .find_map(|(_, values)| match values.as_slice() {
                [
                    Cell::Text(kind),
                    Cell::Text(named),
                    _,
                    Cell::Integer(root),
                    Cell::Text(statement),
                    ..,
                ] if kind == "table" && named.eq_ignore_ascii_case(name) => {
                    Some((*root, statement.as_str()))
                }
                _ => None,
            })
            .ok_or_else(|| Error::NoTable(name.to_owned()))?;
        let root = u32::try_from(root).map_err(|_| Error::Damaged(1))?;
        let (columns, alias) = columns(statement).ok_or(Error::Damaged(root))?;
        let rows = widened(self.rows(root)?, columns.len(), alias, self.bytes.len())
            .ok_or(Error::Damaged(root))?;
        Ok(Rows { columns, rows })
    }
}

/// The rows `read`, each its number and its record's values, each given
/// all `columns`, the one `alias` names its number; none where they would
/// hold more than `most` values together. A file holds no more values than
/// its length, so a table of many columns whose rows hold few is refused,
/// rather than made many times the file's size.
fn widened(
    read: Vec<(i64, Vec<Cell>)>,
    columns: usize,
    alias: Option<usize>,
    most: usize,
) -> Option<Vec<Vec<Cell>>> {
    let mut left = most;
    let mut rows = Vec::with_capacity(read.len());
    for (rowid, mut values) in read {
        left = left.checked_sub(columns)?;
        values.resize(columns, Cell::Null);
        if let Some(alias) = alias {
            values[alias] = Cell::Integer(rowid);
        }
        rows.push(values);
    }
    Some(rows)
}

/// A record's values: its header's serial types, then their bytes.
fn record(payload: &[u8]) -> Option<Vec<Cell>> {
    let (header, mut at) = varint(payload, 0)?;
    let header = usize::try_from(header).ok()?;
    let mut types = Vec::new();
    while at < header {
        let (kind, size) = varint(payload, at)?;
        types.push(kind);
        at += size;
    }
    let mut body = header;
    let mut values = Vec::with_capacity(types.len());
    for kind in types {
        let integer = |length: usize, body: usize| -> Option<i64> {
            let raw = big_endian(payload, body, length)?;
            let shift = 64 - 8 * u32::try_from(length).ok()?;
            #[expect(
                clippy::cast_possible_wrap,
                reason = "the bits of a two's-complement integer, sign-extended by the shifts"
            )]
            let signed = ((raw << shift) as i64) >> shift;
            Some(signed)
        };
        let (value, length) = match kind {
            0 => (Cell::Null, 0),
            1..=4 => {
                let length = usize::try_from(kind).ok()?;
                (Cell::Integer(integer(length, body)?), length)
            }
            5 => (Cell::Integer(integer(6, body)?), 6),
            6 => (Cell::Integer(integer(8, body)?), 8),
            7 => (Cell::Real(f64::from_bits(big_endian(payload, body, 8)?)), 8),
            8 => (Cell::Integer(0), 0),
            9 => (Cell::Integer(1), 0),
            10 | 11 => return None,
            _ => {
                let length = usize::try_from((kind - 12) / 2).ok()?;
                let bytes = payload.get(body..body.checked_add(length)?)?;
                if kind % 2 == 0 {
                    (Cell::Blob(bytes.to_vec()), length)
                } else {
                    (
                        Cell::Text(String::from_utf8_lossy(bytes).into_owned()),
                        length,
                    )
                }
            }
        };
        values.push(value);
        body = body.checked_add(length)?;
    }
    (body <= payload.len()).then_some(values)
}

/// The columns a `CREATE TABLE` statement names, in lower case, and the one
/// that is the row's number -- an `INTEGER PRIMARY KEY` -- if one is.
fn columns(statement: &str) -> Option<(Vec<String>, Option<usize>)> {
    let open = statement.find('(')?;
    let close = statement.rfind(')')?;
    let inside = statement.get(open + 1..close)?;
    let mut definitions = Vec::new();
    let mut depth = 0_usize;
    let mut start = 0;
    for (index, character) in inside.char_indices() {
        match character {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                definitions.push(&inside[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    definitions.push(&inside[start..]);
    let mut columns = Vec::new();
    let mut alias = None;
    for definition in definitions {
        let words: Vec<String> = definition
            .split_whitespace()
            .map(|word| {
                word.trim_matches(|character| matches!(character, '"' | '`' | '[' | ']'))
                    .to_ascii_lowercase()
            })
            .collect();
        let Some(first) = words.first() else { continue };
        if matches!(
            first.as_str(),
            "primary" | "foreign" | "unique" | "check" | "constraint"
        ) {
            continue;
        }
        let rest = words[1..].join(" ");
        if rest.starts_with("integer primary key") {
            alias = Some(columns.len());
        }
        if columns.len() == MOST_COLUMNS {
            return None;
        }
        columns.push(first.clone());
    }
    Some((columns, alias))
}

#[cfg(test)]
mod tests;

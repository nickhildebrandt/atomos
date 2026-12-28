// SPDX-License-Identifier: Apache-2.0

//! The history's file, `atomos-web-history`: its name on the first line,
//! then a run of records in the append form of a program's state
//! (`atomos-append`, CONTRIBUTING §5d rule 52) -- each a CBOR item framed
//! by its length and its CRC-32C --, appended as it happens.
//!
//! A record is one of four maps: `{"visit": {...}}`, a page visited --
//! its address, when, how, and its title if it had one; `{"title":
//! {...}}`, a title a page gave later; `{"hidden": address}`, a page taken
//! off the start page; `{"cleared": {...}}`, a clear the log could not be
//! written anew for -- a span, its `start` and `end`, or a `site` --, which
//! the reader applies to what the records before it made. A title or a
//! page hidden names a page an earlier visit made.
//!
//! **Appended, synced, and cut short only at its end.** A change's records
//! are written in one `write(2)` at the end of the file opened to append,
//! and synced (`fdatasync(2)`) before the call returns
//! ([`atomos_append::Log`]). A crash or a power cut while a record is
//! written leaves the records before it whole and at most that one torn --
//! cut short, or with a sector of it unwritten, which its CRC-32C tells:
//! the reader reads every whole record up to a last one torn, and reports
//! the bytes of that one ([`Opened::torn`]), which opening then drops by
//! compacting -- the log rewritten whole by replacement, so that the next
//! record is not written after the torn one. Any other fault in the file
//! -- a record that fails its CRC-32C with more behind it, one longer than
//! a record may be, a record whose CBOR is refused -- is no crash's and
//! refuses it.
//!
//! **Compacted** when it holds more than twice what it last compacted to
//! and a mebibyte besides, in place of an append that would make it larger
//! than its reader reads, and at once whenever history is cleared: the
//! index written as a fresh log -- every visit in the order it was
//! recorded, then each page's title and each page hidden once -- and put in
//! place by replacement, so that what was cleared is not on the disk under
//! the file's name.
//!
//! **A clear on a full disk** (the coordinator's ruling of 2026-12-28 on
//! webmodel's review): where the log cannot be written anew, the clear is
//! appended as a record of its own instead, so that what a person cleared
//! never comes back, the log read with the clear applied; its bytes stay
//! until the log is written anew, which each change after it tries first,
//! and the person is told the space is not free yet ([`Cleared::Recorded`]).
//! Where even that record cannot be written, or the log may end inside a
//! record an earlier append failed in, the clear is refused as a whole --
//! the index as it was, an error said -- rather than kept in memory alone
//! and undone at the next start. A log that cannot be compacted otherwise
//! -- the disk full, or the index written whole larger than the reader
//! reads -- is appended to while it is whole, and written anew, never
//! appended to, after an append that failed.

use std::path::{Path, PathBuf};

use atomos_append::{FRAME, Log};
use atomos_cbor::Value;

use super::{Index, Retitled, Transition, Visit};
use crate::address::Site;
use crate::moment::Span;
use crate::stored::{
    Error, Fields, Format, address_of, address_value, item, map, moment_of, moment_value,
    optional_text_value, text, text_value,
};

/// The format: its name, and at most a gibibyte -- ten million visits.
const FORMAT: Format = Format {
    magic: b"atomos-web-history\n",
    most: 1024 * 1024 * 1024,
};

/// What the log grows by past twice its compacted length before it is
/// compacted again: 1 MiB.
const SLACK: u64 = 1024 * 1024;

/// What a log's bytes hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// The index its records make.
    pub index: Index,
    /// The bytes of a last record the file ends inside of, none where it
    /// ends after a whole one.
    pub torn: Option<usize>,
    /// Whether it holds a clear's record: the bytes the clear took from
    /// the index still in the file, until it is written anew.
    pub cleared: bool,
}

/// The index a log's `bytes` hold, and the bytes of a last record cut
/// short, if one was.
///
/// # Errors
///
/// Where they are no history's log, or hold a fault no crash leaves.
pub fn read(bytes: &[u8]) -> Result<Read, Error> {
    let body = FORMAT.body(bytes)?;
    let records = atomos_append::read(body).map_err(|fault| Error::Record {
        format: FORMAT.name(),
        at: FORMAT.magic.len() + fault.at(),
        source: fault,
    })?;
    let mut index = Index::new();
    let mut cleared = false;
    for record in &records.records {
        let decoded = atomos_cbor::read(record.payload, &FORMAT.admission()).map_err(|error| {
            Error::Cbor {
                format: FORMAT.name(),
                at: FORMAT.magic.len() + record.at + FRAME + error.at,
                source: error,
            }
        })?;
        let place = format!("history[{}]", record.at);
        cleared |= apply(&mut index, &decoded.value, &place)?;
    }
    Ok(Read {
        index,
        torn: records.torn.map(|torn| body.len() - torn),
        cleared,
    })
}

/// `records` framed one after another in the append form, each its CBOR
/// item.
///
/// # Errors
///
/// Where one is larger than a record may hold.
fn framed(records: &[Value]) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    for record in records {
        bytes.extend(atomos_append::framed(&item(record)).map_err(|source| {
            Error::RecordTooLarge {
                format: FORMAT.name(),
                source,
            }
        })?);
    }
    Ok(bytes)
}

/// The record `value`, at `place`, applied to `index`; whether it was a
/// clear's.
fn apply(index: &mut Index, value: &Value, place: &str) -> Result<bool, Error> {
    let fields = Fields::of(value, place)?;
    if let Some(visit) = fields.optional("visit") {
        let place = format!("{place}.visit");
        let visit_fields = Fields::of(visit, &place)?;
        let transition =
            Transition::of_word(visit_fields.text("transition")?).ok_or_else(|| {
                Error::malformed(
                    format!("{place}.transition"),
                    "a transition a visit is recorded with",
                )
            })?;
        index.add(&Visit::new(
            address_of(visit_fields.get("address")?, &format!("{place}.address"))?,
            visit_fields.optional_text("title")?.map(str::to_owned),
            moment_of(visit_fields.get("at")?, &format!("{place}.at"))?,
            transition,
        ));
        return Ok(false);
    }
    if let Some(title) = fields.optional("title") {
        let place = format!("{place}.title");
        let title_fields = Fields::of(title, &place)?;
        if !index.retitle(title_fields.text("address")?, title_fields.text("title")?) {
            return Err(Error::malformed(
                place,
                "the title of a page visited before",
            ));
        }
        return Ok(false);
    }
    if let Some(cleared) = fields.optional("cleared") {
        let place = format!("{place}.cleared");
        let cleared_fields = Fields::of(cleared, &place)?;
        *index = match cleared_fields.optional("site") {
            Some(site) => {
                let place = format!("{place}.site");
                let site = Site::named(text(site, &place)?)
                    .map_err(|_| Error::malformed(place, "a site"))?;
                index.cleared_of(&site)
            }
            None => index.cleared(Span {
                start: moment_of(cleared_fields.get("start")?, &format!("{place}.start"))?,
                end: moment_of(cleared_fields.get("end")?, &format!("{place}.end"))?,
            }),
        };
        return Ok(true);
    }
    let hidden = text(fields.get("hidden")?, &format!("{place}.hidden"))?;
    if !index.hide(hidden) {
        return Err(Error::malformed(
            format!("{place}.hidden"),
            "a page visited before",
        ));
    }
    Ok(false)
}

/// A visit's record.
fn visit_record(visit: &Visit) -> Value {
    map([(
        "visit",
        map([
            ("address", address_value(&visit.address)),
            ("at", moment_value(visit.at)),
            ("title", optional_text_value(visit.title.as_deref())),
            ("transition", text_value(visit.transition.word())),
        ]),
    )])
}

/// A title's record.
fn title_record(address: &str, title: &str) -> Value {
    map([(
        "title",
        map([
            ("address", text_value(address)),
            ("title", text_value(title)),
        ]),
    )])
}

/// A hidden page's record.
fn hidden_record(address: &str) -> Value {
    map([("hidden", text_value(address))])
}

/// The record of a clear of `span`.
fn span_cleared_record(span: Span) -> Value {
    map([(
        "cleared",
        map([
            ("end", moment_value(span.end)),
            ("start", moment_value(span.start)),
        ]),
    )])
}

/// The record of a clear of `site`.
fn site_cleared_record(site: &Site) -> Value {
    map([("cleared", map([("site", text_value(site.text()))]))])
}

/// What a clear did on the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cleared {
    /// The log was written anew without what was cleared: its bytes are
    /// gone from the disk.
    Freed,
    /// The log could not be written anew -- the disk full -- and holds a
    /// record of the clear instead: what was cleared never comes back, the
    /// log read with the clear applied, but its bytes stay on the disk
    /// until the log is written anew, which each change tries first. The
    /// space is not free yet.
    Recorded,
}

/// The bytes of a log that holds `index` and nothing else: every visit in
/// the order recorded, then each page's title and each page hidden.
///
/// # Errors
///
/// Where a record is larger than a record may hold: a page's address and
/// title past 16 MiB, which no change the history took holds.
pub fn written(index: &Index) -> Result<Vec<u8>, Error> {
    let mut bytes = FORMAT.magic.to_vec();
    for visited in index.visits() {
        let page = &index.pages()[visited.page];
        bytes.extend(framed(&[visit_record(&Visit::new(
            page.address.clone(),
            None,
            visited.at,
            visited.transition,
        ))])?);
    }
    for page in index.pages() {
        if let Some(title) = &page.title {
            bytes.extend(framed(&[title_record(page.address.text(), title)])?);
        }
    }
    for page in index.pages().iter().filter(|page| page.hidden) {
        bytes.extend(framed(&[hidden_record(page.address.text())])?);
    }
    Ok(bytes)
}

/// The history, and its log on the disk.
#[derive(Debug)]
pub struct History {
    /// The log's path.
    path: PathBuf,
    /// What the log says.
    index: Index,
    /// The log, open to append.
    log: Log,
    /// Its length.
    length: u64,
    /// Its length when it was last compacted.
    compacted: u64,
    /// Whether an append failed, and may have left part of a record at
    /// the log's end: the next change then writes the log anew.
    broken: bool,
    /// Whether the log holds a clear's record, the cleared bytes still on
    /// the disk: the next change writes the log anew first.
    pending: bool,
}

/// A history opened, and what opening found.
#[derive(Debug)]
pub struct Opened {
    /// The history.
    pub history: History,
    /// The bytes of a last record a crash cut short, dropped as the log was
    /// compacted; none where the log ended whole.
    pub torn: Option<usize>,
}

impl History {
    /// The history the log at `path` holds, a new log where there is none.
    ///
    /// # Errors
    ///
    /// Where the log cannot be read or written, or holds a fault no crash
    /// leaves.
    pub fn open(path: &Path) -> Result<Opened, Error> {
        let Some(bytes) = FORMAT.contents(path)? else {
            return Ok(Opened {
                history: Self::rewritten(path, Index::new())?,
                torn: None,
            });
        };
        let read = read(&bytes)?;
        let history = if read.torn.is_some() {
            Self::rewritten(path, read.index)?
        } else {
            // A whole log is not rewritten for being opened: its length
            // is what it was, and grows from there; one that holds a
            // clear's record is written anew at its next change.
            let mut history = Self::appending(path, read.index, bytes.len() as u64)?;
            history.pending = read.cleared;
            history
        };
        Ok(Opened {
            history,
            torn: read.torn,
        })
    }

    /// The history of `index`, its log at `path` written anew.
    fn rewritten(path: &Path, index: Index) -> Result<Self, Error> {
        let bytes = written(&index)?;
        FORMAT.replace(path, &bytes)?;
        Self::appending(path, index, bytes.len() as u64)
    }

    /// The history of `index`, its log at `path` of `length` bytes opened
    /// to append to.
    fn appending(path: &Path, index: Index, length: u64) -> Result<Self, Error> {
        let log = Log::open(path).map_err(FORMAT.failed(path, "opened to append to"))?;
        Ok(Self {
            path: path.to_owned(),
            index,
            log,
            length,
            compacted: length,
            broken: false,
            pending: false,
        })
    }

    /// What the history says.
    #[must_use]
    pub const fn index(&self) -> &Index {
        &self.index
    }

    /// Whether `bytes` appended would keep the log within what its reader
    /// reads.
    fn has_room(&self, bytes: &[u8]) -> bool {
        self.length + bytes.len() as u64 <= (FORMAT.most + FORMAT.magic.len()) as u64
    }

    /// `bytes` written at the log's end and synced; where they could not
    /// be, the log is broken -- it may end inside them -- and the error
    /// says it was `action`.
    fn written_at_end(&mut self, bytes: &[u8], action: &'static str) -> Result<(), Error> {
        if let Err(source) = self.log.append(bytes) {
            self.broken = true;
            return Err(FORMAT.failed(&self.path, action)(source));
        }
        self.length += bytes.len() as u64;
        Ok(())
    }

    /// `bytes`, records framed, appended to the log in one write and
    /// synced; the log compacted where it has grown enough. After an
    /// append that failed, the log is written anew instead, from the
    /// index, which holds the records already: a record is never appended
    /// after part of one. After a clear was recorded, the log is written
    /// anew first, and appended to where it cannot be.
    fn append(&mut self, bytes: &[u8]) -> Result<(), Error> {
        // A log is never appended to past what its reader reads: it is
        // compacted instead, the index holding the records already.
        if self.broken || !self.has_room(bytes) {
            return self.compact();
        }
        if self.pending && self.compact().is_ok() {
            return Ok(());
        }
        self.written_at_end(bytes, "appended to")?;
        if self.length > self.compacted.saturating_mul(2) + SLACK {
            self.compact()?;
        }
        Ok(())
    }

    /// The log written anew from the index; where it cannot be, the log
    /// is as it was.
    fn compact(&mut self) -> Result<(), Error> {
        *self = Self::rewritten(&self.path, self.index.clone())?;
        Ok(())
    }

    /// `visit` recorded.
    ///
    /// # Errors
    ///
    /// Where the visit is larger than a record may hold -- it is then not
    /// recorded --, or where the log cannot be written; the visit is then
    /// in the index alone, and the next compaction writes it.
    pub fn record(&mut self, visit: &Visit) -> Result<(), Error> {
        let bytes = framed(&[visit_record(visit)])?;
        self.index.add(visit);
        self.append(&bytes)
    }

    /// Every visit of `visits` recorded, in one write: another browser's
    /// history imported.
    ///
    /// # Errors
    ///
    /// Where a visit is larger than a record may hold -- none is then
    /// recorded --, or where the log cannot be written.
    pub fn record_all(&mut self, visits: &[Visit]) -> Result<(), Error> {
        let bytes = framed(&visits.iter().map(visit_record).collect::<Vec<_>>())?;
        for visit in visits {
            self.index.add(visit);
        }
        self.append(&bytes)
    }

    /// The title a page gave later, recorded where the history knows the
    /// page.
    ///
    /// # Errors
    ///
    /// Where the title is larger than a record may hold -- it is then not
    /// taken --, or where the log cannot be written.
    pub fn retitle(&mut self, retitled: &Retitled) -> Result<(), Error> {
        let bytes = framed(&[title_record(&retitled.address, &retitled.title)])?;
        if self.index.retitle(&retitled.address, &retitled.title) {
            self.append(&bytes)?;
        }
        Ok(())
    }

    /// The page at `address` taken off the start page, where the history
    /// knows it. Whether it did.
    ///
    /// # Errors
    ///
    /// Where the log cannot be written.
    pub fn hide(&mut self, address: &str) -> Result<bool, Error> {
        let bytes = framed(&[hidden_record(address)])?;
        if !self.index.hide(address) {
            return Ok(false);
        }
        self.append(&bytes)?;
        Ok(true)
    }

    /// Every visit within `span` cleared, from the index and the disk:
    /// the log written anew without them ([`Cleared::Freed`]), or, where it
    /// cannot be, the clear recorded at its end ([`Cleared::Recorded`]).
    ///
    /// # Errors
    ///
    /// Where neither could be written -- the disk full to the last byte, or
    /// the log broken by an append that failed: the clear is then refused
    /// as a whole, nothing cleared, in memory or on the disk.
    pub fn clear(&mut self, span: Span) -> Result<Cleared, Error> {
        let cleared = self.index.cleared(span);
        self.cleared(cleared, &span_cleared_record(span))
    }

    /// Every page of `site` cleared, from the index and the disk, as
    /// [`History::clear`] clears a span.
    ///
    /// # Errors
    ///
    /// As [`History::clear`].
    pub fn clear_site(&mut self, site: &Site) -> Result<Cleared, Error> {
        let cleared = self.index.cleared_of(site);
        self.cleared(cleared, &site_cleared_record(site))
    }

    /// The history become `cleared`, the log written anew, or where it
    /// cannot be, `record` appended; neither, and nothing is cleared.
    fn cleared(&mut self, cleared: Index, record: &Value) -> Result<Cleared, Error> {
        let bytes = framed(std::slice::from_ref(record))?;
        let kept = std::mem::replace(&mut self.index, cleared);
        let Err(error) = self.compact() else {
            return Ok(Cleared::Freed);
        };
        // A log that may end inside a record takes no record after it.
        if self.broken || !self.has_room(&bytes) {
            self.index = kept;
            return Err(error);
        }
        if let Err(error) = self.written_at_end(&bytes, "appended to, and nothing was cleared") {
            self.index = kept;
            return Err(error);
        }
        self.pending = true;
        Ok(Cleared::Recorded)
    }
}

#[cfg(test)]
mod tests;

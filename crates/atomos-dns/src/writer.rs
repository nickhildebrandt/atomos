// SPDX-License-Identifier: Apache-2.0

//! A message written as its questions and records are handed to it, its
//! names compressed (RFC 1035 section 4.1.4): where a name, or a suffix of
//! it, was written before in the same message, it is written as a pointer
//! to that place -- strictly back, as the reader holds every pointer to
//! (RFC 9267 section 2), and only into the message being written, so that
//! a message passed on holds no pointer into one it is no longer in.
//!
//! A suffix is pointed to only where its bytes are those written before,
//! case and all: a name reads back as it was handed, and two names equal
//! but for case (RFC 4343) are each written as they are. Only a label
//! written out is pointed to, and only within the first 16,383 bytes, all
//! a pointer's fourteen bits reach; so each pointer followed takes at
//! least one label, and no name follows more than it has labels.
//!
//! What is compressed besides the questions' and the records' own names
//! (decision 0271, amended 2026-12-30) -- the names within a record's
//! data, by its type and by [`Compression`]:
//!
//! | Type | Unicast DNS | Multicast DNS |
//! | --- | --- | --- |
//! | NS, CNAME, PTR, SOA, MX | yes: RFC 1035 section 3.3, RFC 3597 section 4 | yes: RFC 6762 section 18.14 |
//! | MD, MF, MB, MG, MR, MINFO | yes: RFC 1035 section 3.3, RFC 3597 section 4 | no: RFC 6762 section 18.14 lists none of them |
//! | SRV's target | no: RFC 2782, "name compression is not to be used" | yes: RFC 6762 section 18.14 |
//! | NSEC's next name | no: RFC 4034 section 4.1.1 | yes: RFC 6762 section 18.14 |
//! | TSIG's algorithm | no: RFC 8945 section 4.2 | no |
//! | any other type | no: RFC 3597 section 4 | no: RFC 6762 section 18.14 |
//!
//! A name in the data of a type read as its bytes ([`Data::Other`]) --
//! MD to MINFO, MX, NSEC -- is compressed where the bytes are that type's
//! layout, each name whole; other bytes are written as they are. Every
//! name written out whole is still pointed to from later names: a
//! pointer may lead anywhere before it in a message (RFC 1035 section
//! 4.1.4), and what RFC 3597 section 4 keeps whole is the data, not what
//! points into it.
//!
//! What a size limit asks -- the reflector's datagram, a resolver's
//! payload -- is met by [`Writer::question_within`] and
//! [`Writer::record_within`]: the question or the record written, and
//! taken back whole where the message grew past the limit. The writer
//! takes back only what it wrote within that one call, so no place
//! taken earlier or by another writer can cut it where its bytes or its
//! suffixes no longer are what that place saw.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use crate::message::{
    Data, Flags, HEADER, ONE_NAME_TYPES, Question, Record, TYPE_MINFO, TYPE_MX, TYPE_NSEC, bounded,
};
use crate::name;
use crate::{Error, Fault};

/// The last byte a pointer's fourteen bits reach.
const FARTHEST: usize = 0x3FFF;

/// A pointer's two top bits.
const POINTER: u16 = 0xC000;

/// Which rules the names within a record's data are compressed by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// Unicast DNS's: the names of RFC 1035's own types alone (RFC 3597
    /// section 4).
    Unicast,
    /// Multicast DNS's: the types RFC 6762 section 18.14 lists.
    Multicast,
}

/// The section of a message a record is written into, in their order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Section {
    /// The answers; in an update, the prerequisites.
    Answer,
    /// The authority section; in an update, the updates.
    Authority,
    /// The additional records.
    Additional,
}

impl Section {
    /// Its part of a message: the questions are the first.
    const fn part(self) -> usize {
        match self {
            Self::Answer => 1,
            Self::Authority => 2,
            Self::Additional => 3,
        }
    }
}

/// Where a writer was: what [`Writer::rewind`] takes it back to, within
/// the one call that took it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Mark {
    length: usize,
    suffixes: usize,
    part: usize,
    counts: [u16; 4],
}

/// A message being written: the bytes so far, and the suffixes of the
/// names in them that a later name may point to.
#[derive(Debug, Clone)]
pub struct Writer<'m> {
    out: Vec<u8>,
    compression: Compression,
    /// Each suffix written out, as its uncompressed bytes, at the first
    /// place it was written.
    suffixes: BTreeMap<&'m [u8], u16>,
    /// The suffixes in the order they were first written: what a rewind
    /// forgets again.
    written: Vec<&'m [u8]>,
    /// The part of the message written last: 0 for the questions, then
    /// each [`Section`]'s.
    part: usize,
    /// Whether a name may be written as a pointer: never in a record
    /// written alone ([`Writer::whole`]).
    compressing: bool,
}

impl<'m> Writer<'m> {
    /// A message of `id` and `flags`, no question or record yet, whose
    /// names are compressed by `compression`'s rules.
    #[must_use]
    pub fn new(id: u16, flags: Flags, compression: Compression) -> Self {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&flags.bits().to_be_bytes());
        out.resize(HEADER, 0);
        Self {
            out,
            compression,
            suffixes: BTreeMap::new(),
            written: Vec::new(),
            part: 0,
            compressing: true,
        }
    }

    /// A writer that goes on after `bytes`, a message's header and as much
    /// of it as there is: what it writes, written whole where no name of
    /// its own repeats -- the names of `bytes` are not known to it.
    pub(crate) fn after(bytes: Vec<u8>) -> Self {
        Self {
            out: bytes,
            compression: Compression::Unicast,
            suffixes: BTreeMap::new(),
            written: Vec::new(),
            part: 3,
            compressing: true,
        }
    }

    /// A writer of one record alone, nothing before it and every name in
    /// it written whole: a record in DNSSEC's canonical form (RFC 4034
    /// section 6.2, its names not compressed), which [`crate::dnssec`]
    /// signs over -- the one writer of a record, with no pointer.
    #[must_use]
    pub(crate) fn whole() -> Self {
        Self {
            out: Vec::new(),
            compression: Compression::Unicast,
            suffixes: BTreeMap::new(),
            written: Vec::new(),
            part: 3,
            compressing: false,
        }
    }

    /// The bytes written: for a record written alone ([`Writer::whole`]),
    /// which is no message, unbounded by a message's length.
    #[must_use]
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.out
    }

    /// `question` written next.
    ///
    /// # Errors
    ///
    /// [`Fault::SectionOutOfOrder`] after a record; [`Fault::SectionTooLong`]
    /// for the 65,536th question.
    pub fn question(&mut self, question: &'m Question) -> Result<(), Error> {
        self.count(0)?;
        self.name(question.name.wire(), true);
        self.out.extend_from_slice(&question.kind.to_be_bytes());
        self.out.extend_from_slice(&question.class.to_be_bytes());
        Ok(())
    }

    /// `record` written next, in `section`; where it cannot be, nothing of
    /// it is.
    ///
    /// # Errors
    ///
    /// [`Fault::SectionOutOfOrder`] after a record of a later section;
    /// [`Fault::SectionTooLong`] for a section's 65,536th record;
    /// [`Fault::TextStringTooLong`], [`Fault::DataTooLong`] and
    /// [`Fault::TimeBeyond48Bits`] for data no record carries.
    pub fn record(&mut self, section: Section, record: &'m Record) -> Result<(), Error> {
        let mark = self.mark();
        self.count(section.part())?;
        let written = self.record_after_count(record);
        if written.is_err() {
            self.rewind(mark);
        }
        written
    }

    /// `question` written next where the message is then at most `limit`
    /// bytes long; where it cannot be written or would make it longer,
    /// nothing of it is. Whether it was.
    pub fn question_within(&mut self, question: &'m Question, limit: usize) -> bool {
        let mark = self.mark();
        let fits = self.question(question).is_ok() && self.out.len() <= limit;
        if !fits {
            self.rewind(mark);
        }
        fits
    }

    /// `record` written next, in `section`, where the message is then at
    /// most `limit` bytes long; where it cannot be written or would make it
    /// longer, nothing of it is. Whether it was.
    pub fn record_within(&mut self, section: Section, record: &'m Record, limit: usize) -> bool {
        let mark = self.mark();
        let fits = self.record(section, record).is_ok() && self.out.len() <= limit;
        if !fits {
            self.rewind(mark);
        }
        fits
    }

    /// Where it is now.
    fn mark(&self) -> Mark {
        Mark {
            length: self.out.len(),
            suffixes: self.written.len(),
            part: self.part,
            counts: self.counts(),
        }
    }

    /// Everything written since `mark`, taken by this writer within the
    /// call that rewinds to it, taken back: the bytes, the counts in the
    /// header and the suffixes a later name may point to.
    fn rewind(&mut self, mark: Mark) {
        self.out.truncate(mark.length);
        for (index, count) in mark.counts.iter().enumerate() {
            self.out[4 + 2 * index..6 + 2 * index].copy_from_slice(&count.to_be_bytes());
        }
        for suffix in self.written.drain(mark.suffixes..) {
            self.suffixes.remove(suffix);
        }
        self.part = mark.part;
    }

    /// How many bytes it holds now.
    #[must_use]
    pub fn size(&self) -> usize {
        self.out.len()
    }

    /// How many questions, answers, authority and additional records it
    /// holds.
    #[must_use]
    pub fn counts(&self) -> [u16; 4] {
        [0, 1, 2, 3]
            .map(|index| u16::from_be_bytes([self.out[4 + 2 * index], self.out[5 + 2 * index]]))
    }

    /// The message written.
    ///
    /// # Errors
    ///
    /// [`Fault::MessageTooLong`] where it is longer than 65,535 bytes (RFC
    /// 1035 section 4.2), which the reader refuses.
    pub fn finish(self) -> Result<Vec<u8>, Error> {
        bounded(self.out)
    }

    /// One more in `part`'s count, `part` the one written last from now.
    fn count(&mut self, part: usize) -> Result<(), Error> {
        if part < self.part {
            return Err(Error::new(self.out.len(), Fault::SectionOutOfOrder));
        }
        let at = 4 + 2 * part;
        let count = u16::from_be_bytes([self.out[at], self.out[at + 1]])
            .checked_add(1)
            .ok_or(Error::new(at, Fault::SectionTooLong))?;
        self.out[at..at + 2].copy_from_slice(&count.to_be_bytes());
        self.part = part;
        Ok(())
    }

    /// `record`'s bytes, after its count was raised -- by [`Writer::record`],
    /// or by the caller of [`Writer::after`].
    pub(crate) fn record_after_count(&mut self, record: &'m Record) -> Result<(), Error> {
        self.name(record.name.wire(), true);
        self.out.extend_from_slice(&record.kind().to_be_bytes());
        self.out.extend_from_slice(&record.class.to_be_bytes());
        self.out.extend_from_slice(&record.ttl.to_be_bytes());
        let length_at = self.out.len();
        self.out.extend_from_slice(&[0, 0]);
        let start = self.out.len();
        self.data(&record.data)?;
        let length = u16::try_from(self.out.len() - start)
            .map_err(|_| Error::new(start, Fault::DataTooLong))?;
        self.out[length_at..start].copy_from_slice(&length.to_be_bytes());
        Ok(())
    }

    /// A record's data, its names compressed where its type lets them be.
    fn data(&mut self, data: &'m Data) -> Result<(), Error> {
        let multicast = self.compression == Compression::Multicast;
        match data {
            Data::Address4(address) => self.out.extend_from_slice(&address.octets()),
            Data::Address6(address) => self.out.extend_from_slice(&address.octets()),
            Data::NameServer(name) | Data::CanonicalName(name) | Data::Pointer(name) => {
                self.name(name.wire(), true);
            }
            Data::StartOfAuthority {
                primary,
                mailbox,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                self.name(primary.wire(), true);
                self.name(mailbox.wire(), true);
                for field in [serial, refresh, retry, expire, minimum] {
                    self.out.extend_from_slice(&field.to_be_bytes());
                }
            }
            Data::Text(strings) => {
                for string in strings {
                    let length = u8::try_from(string.len())
                        .map_err(|_| Error::new(self.out.len(), Fault::TextStringTooLong))?;
                    self.out.push(length);
                    self.out.extend_from_slice(string);
                }
            }
            Data::Service {
                priority,
                weight,
                port,
                target,
            } => {
                for field in [priority, weight, port] {
                    self.out.extend_from_slice(&field.to_be_bytes());
                }
                self.name(target.wire(), multicast);
            }
            Data::TransactionSignature(signature) => {
                let start = self.out.len();
                signature
                    .write(&mut self.out)
                    .map_err(|fault| Error::new(start, fault))?;
            }
            Data::Other { kind, data } => self.other(*kind, data),
        }
        Ok(())
    }

    /// The data of a type read as its bytes: where they are the layout of
    /// a type whose names this message compresses, each name whole, those
    /// names compressed; else the bytes as they are.
    fn other(&mut self, kind: u16, data: &'m [u8]) {
        let multicast = self.compression == Compression::Multicast;
        let layout: Option<(usize, usize)> = match kind {
            _ if ONE_NAME_TYPES.contains(&kind) && !multicast => Some((0, 1)),
            TYPE_MINFO if !multicast => Some((0, 2)),
            TYPE_MX => Some((2, 1)),
            TYPE_NSEC if multicast => Some((0, 1)),
            _ => None,
        };
        let names = layout.and_then(|(fixed, count)| {
            let mut at = fixed;
            let mut names = Vec::with_capacity(count);
            for _ in 0..count {
                let length = name::whole_length(data, at)?;
                names.push(&data[at..at + length]);
                at += length;
            }
            // NSEC's type bitmaps follow its name; the others end with
            // their names.
            (kind == TYPE_NSEC || at == data.len()).then_some((fixed, names, at))
        });
        let Some((fixed, names, after)) = names else {
            self.out.extend_from_slice(data);
            return;
        };
        self.out.extend_from_slice(&data[..fixed]);
        for wire in names {
            self.name(wire, true);
        }
        self.out.extend_from_slice(&data[after..]);
    }

    /// The name whose uncompressed bytes `wire` are: where `compress`, its
    /// longest suffix written before as a pointer to it, the labels before
    /// it written out; else whole. Each suffix it writes out is kept for
    /// later names.
    fn name(&mut self, wire: &'m [u8], compress: bool) {
        if !self.compressing {
            self.out.extend_from_slice(wire);
            return;
        }
        let at = self.out.len();
        let mut start = 0;
        while wire[start] != 0 {
            if compress && let Some(&to) = self.suffixes.get(&wire[start..]) {
                self.out.extend_from_slice(&wire[..start]);
                self.out.extend_from_slice(&(POINTER | to).to_be_bytes());
                self.keep(wire, at, start);
                return;
            }
            start += 1 + usize::from(wire[start]);
        }
        self.out.extend_from_slice(wire);
        self.keep(wire, at, start);
    }

    /// The suffixes of `wire` that begin before `end`, written out from
    /// `at`, kept where none was before and a pointer reaches them.
    fn keep(&mut self, wire: &'m [u8], at: usize, end: usize) {
        let mut start = 0;
        while start < end && at + start <= FARTHEST {
            let suffix = &wire[start..];
            // One search a suffix: looked up and kept by the one entry.
            if let Entry::Vacant(vacant) = self.suffixes.entry(suffix) {
                // Within the fourteen bits checked above.
                vacant.insert(u16::try_from(at + start).unwrap_or(0));
                self.written.push(suffix);
            }
            start += 1 + usize::from(wire[start]);
        }
    }
}

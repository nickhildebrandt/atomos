// SPDX-License-Identifier: Apache-2.0

//! What a host answers the requests with (`gitprotocol-v2(5)`): `ls-refs`
//! with a reference a line to a flush; `fetch`, asked with `done`, with its
//! sections -- a `shallow-info` where the request deepened, read past, then
//! `packfile`, whose packets each carry a side band's byte and its data:
//! band 1 the pack, band 2 progress, band 3 the host's refusal -- to a
//! flush. An `ERR` packet in an answer's place is the host's refusal too.

use std::io::{self, Read};

use crate::line::{Lines, Packet, text};
use crate::{Error, ObjectName};

/// The most references a tag's prefix is answered with: the tag itself,
/// and the few whose names its name begins.
pub const MOST_REFERENCES: usize = 256;

/// The longest a section other than the pack's may be, in lines: a
/// `shallow-info` holds a line each commit wanted.
const MOST_LINES: usize = 64;

/// A reference, as `ls-refs` answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    /// Its whole name, `refs/tags/<tag>`.
    pub name: String,
    /// The object it names.
    pub object: ObjectName,
    /// The object an annotated tag names in turn, where it is one.
    pub peeled: Option<ObjectName>,
}

impl Reference {
    /// The commit it stands for: what an annotated tag names, or the
    /// object it names itself.
    #[must_use]
    pub fn commit(&self) -> ObjectName {
        self.peeled.unwrap_or(self.object)
    }
}

/// The references `answer` holds, as `ls-refs` answers: `<name of the
/// object> <reference>`, then its attributes, `peeled:<name>` among them.
///
/// # Errors
///
/// [`Error::Host`] for an `ERR` packet, [`Error::Unexpected`] for a line
/// that is no reference, [`Error::References`] past
/// [`MOST_REFERENCES`], and what a stream of packets is refused for.
pub fn references(answer: impl Read) -> Result<Vec<Reference>, Error> {
    let mut lines = Lines::new(answer);
    let mut references = Vec::new();
    loop {
        let data = match lines.packet()? {
            Some(Packet::Flush) => break,
            Some(Packet::Data(data)) => text(data).to_vec(),
            Some(_) => return Err(special()),
            None => {
                return Err(Error::Cut {
                    inside: "the references",
                });
            }
        };
        refused_by_host(&data)?;
        if references.len() == MOST_REFERENCES {
            return Err(Error::References {
                most: MOST_REFERENCES,
            });
        }
        references.push(reference(&data)?);
    }
    lines.ended()?;
    Ok(references)
}

/// The reference a line of `ls-refs` writes.
fn reference(line: &[u8]) -> Result<Reference, Error> {
    let unexpected = || Error::Unexpected {
        said: crate::said(line),
    };
    let line = std::str::from_utf8(line).map_err(|_| unexpected())?;
    let mut fields = line.split(' ');
    let object = fields.next().ok_or_else(unexpected)?;
    let name = fields
        .next()
        .filter(|name| !name.is_empty())
        .ok_or_else(unexpected)?;
    let mut peeled = None;
    for attribute in fields {
        if let Some(name) = attribute.strip_prefix("peeled:") {
            peeled = Some(ObjectName::read(name)?);
        }
    }
    Ok(Reference {
        name: name.to_owned(),
        object: ObjectName::read(object)?,
        peeled,
    })
}

/// The pack of `answer`, the answer of a `fetch` asked with `done`: its
/// sections before the pack's read -- a `shallow-info` read past -- and the
/// pack's side band read as it is asked for ([`Packfile`]).
///
/// # Errors
///
/// [`Error::Host`] for an `ERR` packet, [`Error::Unexpected`] for a
/// section the request does not ask for or a line that is none, and what a
/// stream of packets is refused for.
pub fn packfile<R: Read>(answer: R) -> Result<Packfile<R>, Error> {
    let mut lines = Lines::new(answer);
    loop {
        let data = match lines.packet()? {
            Some(Packet::Data(data)) => text(data).to_vec(),
            Some(_) => return Err(special()),
            None => {
                return Err(Error::Cut {
                    inside: "the answer",
                });
            }
        };
        refused_by_host(&data)?;
        match data.as_slice() {
            b"packfile" => {
                return Ok(Packfile {
                    lines,
                    pending: Vec::new(),
                    at: 0,
                    ended: false,
                });
            }
            b"shallow-info" => shallow_info(&mut lines)?,
            other => {
                return Err(Error::Unexpected {
                    said: crate::said(other),
                });
            }
        }
    }
}

/// A `shallow-info` section, after its header: `shallow <name>` and
/// `unshallow <name>` lines to a delimiter, read past.
fn shallow_info<R: Read>(lines: &mut Lines<R>) -> Result<(), Error> {
    for _ in 0..=MOST_LINES {
        match lines.packet()? {
            Some(Packet::Delimiter) => return Ok(()),
            Some(Packet::Data(data)) => {
                let line = text(data);
                let name = line
                    .strip_prefix(b"shallow ")
                    .or_else(|| line.strip_prefix(b"unshallow "))
                    .ok_or_else(|| Error::Unexpected {
                        said: crate::said(line),
                    })?;
                ObjectName::read(&String::from_utf8_lossy(name))?;
            }
            Some(_) => return Err(special()),
            None => {
                return Err(Error::Cut {
                    inside: "the shallow-info section",
                });
            }
        }
    }
    Err(Error::Unexpected {
        said: format!("a shallow-info section longer than {MOST_LINES} lines"),
    })
}

/// The pack a `fetch` is answered with, as its side band 1 carries it:
/// read, it gives the pack's bytes and ends at the section's flush. Band 2,
/// progress, is read past; band 3 ends the reading with the host's words
/// ([`Error::Host`]), carried in the read's error ([`Error::of`]).
#[derive(Debug)]
pub struct Packfile<R> {
    /// The answer's packets.
    lines: Lines<R>,
    /// The last band 1 packet's data.
    pending: Vec<u8>,
    /// How much of it was handed on.
    at: usize,
    /// Whether the section's flush was read.
    ended: bool,
}

impl<R: Read> Packfile<R> {
    /// The pack's bytes have ended, and so has the answer.
    ///
    /// # Errors
    ///
    /// [`Error::Trailing`] for a pack's byte not yet read or anything after
    /// the flush, [`Error::Cut`] where the flush was not yet read, and what
    /// a stream of packets is refused for.
    pub fn ended(mut self) -> Result<(), Error> {
        if !self.ended {
            let mut byte = [0_u8; 1];
            if self.read(&mut byte).map_err(Error::of)? != 0 {
                return Err(Error::Trailing);
            }
        }
        self.lines.ended()
    }

    /// The next piece of band 1 into `pending`, or the section's end.
    fn next_piece(&mut self) -> Result<(), Error> {
        loop {
            match self.lines.packet()? {
                Some(Packet::Flush) => {
                    self.ended = true;
                    return Ok(());
                }
                Some(Packet::Data([1, data @ ..])) => {
                    self.pending.clear();
                    self.pending.extend_from_slice(data);
                    self.at = 0;
                    if !self.pending.is_empty() {
                        return Ok(());
                    }
                }
                Some(Packet::Data([2, ..])) => {}
                Some(Packet::Data([3, said @ ..])) => {
                    return Err(Error::Host {
                        said: crate::said(text(said)),
                    });
                }
                Some(Packet::Data([band, ..])) => return Err(Error::Band { band: *band }),
                Some(Packet::Data([])) => {
                    return Err(Error::Unexpected {
                        said: "a packet of no band in the pack's section".to_owned(),
                    });
                }
                Some(_) => return Err(special()),
                None => {
                    return Err(Error::Cut {
                        inside: "the pack's section",
                    });
                }
            }
        }
    }
}

impl<R: Read> Read for Packfile<R> {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, io::Error> {
        if buffer.is_empty() {
            return Ok(0);
        }
        while self.at == self.pending.len() {
            if self.ended {
                return Ok(0);
            }
            self.next_piece()?;
        }
        let taken = buffer.len().min(self.pending.len() - self.at);
        buffer[..taken].copy_from_slice(&self.pending[self.at..self.at + taken]);
        self.at += taken;
        Ok(taken)
    }
}

/// [`Error::Host`] where `line` is an `ERR` packet's.
fn refused_by_host(line: &[u8]) -> Result<(), Error> {
    match line.strip_prefix(b"ERR ") {
        Some(said) => Err(Error::Host {
            said: crate::said(said),
        }),
        None => Ok(()),
    }
}

/// A special packet where a line was to come.
fn special() -> Error {
    Error::Unexpected {
        said: "a special packet where a line was to come".to_owned(),
    }
}

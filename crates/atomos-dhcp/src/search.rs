// SPDX-License-Identifier: Apache-2.0

//! The domains names are searched under, as option 119 carries them (RFC
//! 3397): names in DNS's wire form, one after another, compressed as DNS
//! compresses them (RFC 1035, section 4.1.4) -- a pointer to an earlier
//! name's tail, its offset from the start of the option's joined bytes.
//!
//! The first thing anyone on the link may send that a machine follows
//! pointers in. A pointer may only point back, before the label it stands
//! in for, so that no chain of them loops; every name is held to
//! [`DomainName`]'s form, and a name that is not one refuses the option
//! whole -- what a resolver is told is the network's list or nothing.

use crate::name::{self, DomainName};

/// The most search domains a list may hold: more than any network names,
/// and a bound on what one option makes the machine keep.
pub const MOST: usize = 32;

/// The longest name on the wire (RFC 1035, section 2.3.4): 253 letters,
/// dots and the root as lengths.
const LONGEST_NAME: usize = 255;

/// Why bytes are no list of search domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No name at all.
    #[error("no name")]
    Empty,
    /// A name that runs past the option's end.
    #[error("a name that runs past the option's end at byte {0}")]
    Truncated(usize),
    /// A pointer that does not point before the name, or before the pointer
    /// followed last: one that could loop.
    #[error("a pointer at byte {0} that does not point before what it stands in")]
    Forward(usize),
    /// A label length of the two kinds DNS reserves (RFC 6891, section 5).
    #[error("a label at byte {0} of a kind DNS reserves")]
    Reserved(usize),
    /// A name longer than DNS's 255 bytes (RFC 1035, section 2.3.4), found
    /// at the label at byte {0} that made it so.
    #[error("a name longer than 255 bytes at byte {0}")]
    Long(usize),
    /// A name that is no domain's name a machine takes.
    #[error("a name that is none a machine takes")]
    Name(#[source] name::Error),
    /// More names than a list may hold.
    #[error("more than {MOST} names")]
    Many,
}

/// The search domains `input` lists, in order.
///
/// # Errors
///
/// Where it lists none, more than [`MOST`], or a name that is malformed or
/// none [`DomainName`] takes.
pub fn read(input: &[u8]) -> Result<Vec<DomainName>, Error> {
    let mut names = Vec::new();
    let mut at = 0;
    while at < input.len() {
        let (labels, next) = labels_at(input, at)?;
        names.push(DomainName::of_labels(labels).map_err(Error::Name)?);
        if names.len() > MOST {
            return Err(Error::Many);
        }
        at = next;
    }
    if names.is_empty() {
        return Err(Error::Empty);
    }
    Ok(names)
}

/// The labels of the name at `start`, pointers followed, and where the next
/// name begins. Each pointer points before where the name began, or before
/// where the pointer followed last pointed, so that they point ever further
/// back and no chain of them loops; the name's length is counted label by
/// label, so that one longer than DNS allows is refused at the label that
/// made it so, before any more are kept.
fn labels_at(input: &[u8], start: usize) -> Result<(Vec<&[u8]>, usize), Error> {
    let mut labels = Vec::new();
    // The name on the wire: its labels with their lengths, and the root.
    let mut length_so_far = 1;
    let mut at = start;
    // Where the name, in the option's own bytes, ends: after its first
    // pointer or its root.
    let mut next = None;
    let mut before = start;
    loop {
        let length = *input.get(at).ok_or(Error::Truncated(at))?;
        match length >> 6 {
            0b00 if length == 0 => {
                return Ok((labels, next.unwrap_or(at + 1)));
            }
            0b00 => {
                let label = input
                    .get(at + 1..at + 1 + usize::from(length))
                    .ok_or(Error::Truncated(at))?;
                length_so_far += 1 + label.len();
                if length_so_far > LONGEST_NAME {
                    return Err(Error::Long(at));
                }
                labels.push(label);
                at += 1 + usize::from(length);
            }
            0b11 => {
                let low = *input.get(at + 1).ok_or(Error::Truncated(at))?;
                let target = usize::from(u16::from_be_bytes([length & 0x3f, low]));
                if target >= before {
                    return Err(Error::Forward(at));
                }
                next.get_or_insert(at + 2);
                before = target;
                at = target;
            }
            _ => return Err(Error::Reserved(at)),
        }
    }
}

/// `names` on the wire as option 119 carries them, uncompressed.
#[must_use]
pub fn bytes(names: &[DomainName]) -> Vec<u8> {
    names.iter().flat_map(DomainName::wire).collect()
}

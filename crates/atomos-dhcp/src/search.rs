// SPDX-License-Identifier: Apache-2.0

//! The domains names are searched under, as option 119 carries them (RFC
//! 3397): names in DNS's wire form, one after another, compressed as DNS
//! compresses them (RFC 1035, section 4.1.4) -- a pointer to an earlier
//! name's tail, its offset from the start of the option's joined bytes.
//!
//! The first thing anyone on the link may send that a machine follows
//! pointers in, read by atomos-dns's one reader of a compressed name
//! (decision 0271), whose names begin at the option's first byte: a pointer
//! may only point back, before the label it stands in for, so that no chain
//! of them loops; every name is held to [`DomainName`]'s form, and a name
//! that is not one refuses the option whole -- what a resolver is told is
//! the network's list or nothing.

use crate::name::{self, DomainName};

/// The most search domains a list may hold: more than any network names,
/// and a bound on what one option makes the machine keep.
pub const MOST: usize = 32;

atomos_error::error! {
    /// Why bytes are no list of search domains.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// No name at all.
        #[error("no name")]
        Empty,
        /// A name that breaks DNS's rules: one that runs past the option's end,
        /// a pointer that does not point before what it stands in for, a label
        /// of a kind DNS reserves, a name longer than 255 bytes.
        #[error("a name that is no DNS name")]
        Malformed(#[source] atomos_dns::Error),
        /// A name that is no domain's name a machine takes.
        #[error("a name that is none a machine takes")]
        Name(#[source] name::Error),
        /// More names than a list may hold.
        #[error("more than {MOST} names")]
        Many,
    }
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
        let (name, next) = atomos_dns::name::read(input, at, 0).map_err(Error::Malformed)?;
        names.push(DomainName::of_name(&name).map_err(Error::Name)?);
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

/// `names` on the wire as option 119 carries them, uncompressed.
#[must_use]
pub fn bytes(names: &[DomainName]) -> Vec<u8> {
    names.iter().flat_map(DomainName::wire).copied().collect()
}

// SPDX-License-Identifier: Apache-2.0

//! A transaction signature's framing (RFC 8945): the record a signed
//! message ends with, split off it ([`read`]); what its MAC is computed
//! over ([`covered`]); and a message with its signature appended
//! ([`signed`]).
//!
//! The MAC itself is not computed here: the crate does no cryptography.
//! The caller computes it over what [`covered`] gives, with the key and
//! the algorithm its policy chooses -- atomos-dyndns and the test daemon's
//! provider through atomos-cryptography's HMAC-SHA256 -- and compares it in
//! constant time.

use crate::message::{self, CLASS_ANY, HEADER};
use crate::name::Name;
use crate::writer::Writer;
use crate::{Error, Fault};

/// HMAC-SHA256's name on the wire, as a signature names its algorithm.
const HMAC_SHA256: &[u8] = b"\x0bhmac-sha256\x00";

/// A signature's error: the MAC is not the key's (RFC 8945 section 5.2.2).
pub const BADSIG: u16 = 16;
/// A signature's error: the key is not one the server knows (section
/// 5.2.1).
pub const BADKEY: u16 = 17;
/// A signature's error: signed outside the fudge of the server's clock
/// (section 5.2.3).
pub const BADTIME: u16 = 18;

/// The largest time 48 bits hold.
const LATEST: u64 = (1 << 48) - 1;

/// HMAC-SHA256, as a signature names its algorithm: the one RFC 8945
/// section 6 says every implementation supports, and `tsig-keygen`'s
/// default.
#[must_use]
pub fn hmac_sha256() -> Name {
    Name::from_wire(HMAC_SHA256)
}

/// What a transaction signature's record says (RFC 8945 section 4.2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Signature {
    /// The MAC's algorithm, [`hmac_sha256`].
    pub algorithm: Name,
    /// When it was signed, in seconds since 1970: 48 bits.
    pub signed: u64,
    /// How many seconds apart the two clocks may be.
    pub fudge: u16,
    /// The MAC.
    pub mac: Vec<u8>,
    /// The id of the message as it was signed, which a forwarder may have
    /// changed since.
    pub original_id: u16,
    /// The signature's own error: [`BADSIG`], [`BADKEY`], [`BADTIME`], or
    /// none.
    pub error: u16,
    /// Other data: for [`BADTIME`], the server's time.
    pub other: Vec<u8>,
}

impl Signature {
    /// Its record's data after `out`.
    pub(crate) fn write(&self, out: &mut Vec<u8>) -> Result<(), Fault> {
        out.extend_from_slice(self.algorithm.wire());
        out.extend_from_slice(&time48(self.signed)?);
        out.extend_from_slice(&self.fudge.to_be_bytes());
        push_counted(out, &self.mac)?;
        out.extend_from_slice(&self.original_id.to_be_bytes());
        out.extend_from_slice(&self.error.to_be_bytes());
        push_counted(out, &self.other)
    }
}

/// A signed message, its signature split off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    /// The key's name: the signature's owner.
    pub key: Name,
    /// The signature.
    pub signature: Signature,
    /// The message as it was before it was signed (RFC 8945 section 4.3.2):
    /// without its signature, its additional count one fewer, and the id it
    /// was signed with.
    pub unsigned: Vec<u8>,
}

/// The signature `input` ends with, where it ends with one: its last
/// additional record, which must be the only signature it holds.
///
/// # Errors
///
/// [`Error`] where `input` is no message ([`message::read`]).
pub fn read(input: &[u8]) -> Result<Option<Signed>, Error> {
    let (mut message, last) = message::read_framed(input)?;
    let Some(record) = message.additionals.pop() else {
        return Ok(None);
    };
    let message::Data::TransactionSignature(signature) = record.data else {
        return Ok(None);
    };
    let mut unsigned = input[..last].to_vec();
    let additionals = u16::from_be_bytes([unsigned[10], unsigned[11]]) - 1;
    unsigned[10..12].copy_from_slice(&additionals.to_be_bytes());
    unsigned[0..2].copy_from_slice(&signature.original_id.to_be_bytes());
    Ok(Some(Signed {
        key: record.name,
        signature,
        unsigned,
    }))
}

/// What a MAC is computed over (RFC 8945 section 4.3): for a response, the
/// request's MAC after its length; the message `unsigned`; and the
/// signature's variables -- the key's and the algorithm's names in
/// canonical form, class ANY, a time to live of none, the time, the fudge,
/// the error and the other data. The signature's own MAC is no part of it.
///
/// # Errors
///
/// [`Error`] at the byte of what is computed over where a time beyond 48
/// bits, or a request's MAC or other data too long for its length, would
/// go.
pub fn covered(
    request: Option<&[u8]>,
    unsigned: &[u8],
    key: &Name,
    signature: &Signature,
) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    if let Some(mac) = request {
        push_counted(&mut out, mac).map_err(|fault| Error::new(0, fault))?;
    }
    out.extend_from_slice(unsigned);
    out.extend_from_slice(&key.canonical_wire());
    out.extend_from_slice(&CLASS_ANY.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&signature.algorithm.canonical_wire());
    let time = time48(signature.signed).map_err(|fault| Error::new(out.len(), fault))?;
    out.extend_from_slice(&time);
    out.extend_from_slice(&signature.fudge.to_be_bytes());
    out.extend_from_slice(&signature.error.to_be_bytes());
    let at = out.len();
    push_counted(&mut out, &signature.other).map_err(|fault| Error::new(at, fault))?;
    Ok(out)
}

/// `message`, whole and unsigned, with `signature` by `key` as its last
/// additional record, its additional count one more.
///
/// # Errors
///
/// [`Error`] for a message shorter than its header, one whose additional
/// section is full, a signature no record carries, or a signed message
/// longer than 65,535 bytes.
pub fn signed(message: &[u8], key: &Name, signature: &Signature) -> Result<Vec<u8>, Error> {
    if message.len() < HEADER {
        return Err(Error::new(0, Fault::HeaderCutShort));
    }
    let mut out = message.to_vec();
    let additionals = u16::from_be_bytes([out[10], out[11]])
        .checked_add(1)
        .ok_or(Error::new(10, Fault::SectionTooLong))?;
    out[10..12].copy_from_slice(&additionals.to_be_bytes());
    // Written whole: its algorithm may not be compressed (RFC 8945 section
    // 4.2), and the names of `message` are not known here to point to.
    let record = message::Record {
        name: key.clone(),
        class: CLASS_ANY,
        ttl: 0,
        data: message::Data::TransactionSignature(signature.clone()),
    };
    let mut writer = Writer::after(out);
    writer.record_after_count(&record)?;
    writer.finish()
}

/// `bytes` after their length in two bytes.
fn push_counted(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Fault> {
    let length = u16::try_from(bytes.len()).map_err(|_| Fault::DataTooLong)?;
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// A time as a signature writes it: 48 bits, seconds since 1970.
fn time48(seconds: u64) -> Result<[u8; 6], Fault> {
    if seconds > LATEST {
        return Err(Fault::TimeBeyond48Bits);
    }
    let bytes = seconds.to_be_bytes();
    Ok([bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]])
}

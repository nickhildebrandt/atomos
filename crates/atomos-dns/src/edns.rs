// SPDX-License-Identifier: Apache-2.0

//! EDNS (RFC 6891): what a message says beyond its header, in its one OPT
//! pseudo-record -- the size of datagram its sender takes (the record's
//! class), the upper eight bits of its response code, its version and
//! whether DNSSEC's records are asked for (the record's TTL, RFC 3225's DO
//! bit among its flags), and its attributes, each a code and a value
//! (section 6.1.2) -- among them an Extended DNS Error (RFC 8914), why an
//! answer is what it is.
//!
//! A view over the record [`crate::message`] reads and writes: the message
//! keeps the OPT as its bytes ([`Data::Other`]), and [`Edns::of`] and
//! [`Edns::record`] read and write what it says. Every byte here may come
//! from anybody, so the reader is total, as every reader of the crate is.

use crate::message::{Data, Flags, Message, Record, TYPE_OPT};
use crate::name::Name;
use crate::{Error, Fault};

/// An attribute's code: an Extended DNS Error (RFC 8914 section 2).
pub const EXTENDED_ERROR: u16 = 15;

/// A whole response code: the OPT's version is none the server implements
/// (RFC 6891 sections 6.1.3 and 9), its upper bits in the OPT and its
/// header's NOERROR.
pub const RCODE_BADVERS: u16 = 16;

/// An attribute's code: the agent an authoritative server names for
/// reports of the errors its answers cause, its name in wire form (RFC 9567
/// section 6.2, Report-Channel).
pub const REPORT_CHANNEL: u16 = 18;

/// The whole response code of `message`: its OPT's upper eight bits before
/// its header's four (RFC 6891 section 6.1.3), so that BADVERS, whose
/// header says NOERROR, is read as itself. An OPT that does not read adds no
/// bits: the header's code is what the message says for certain, and the
/// OPT is left to whoever reads it ([`Edns::of`]).
#[must_use]
pub fn response_code(message: &Message) -> u16 {
    match Edns::of(message) {
        Ok(Some(edns)) => edns.rcode(message.flags),
        _ => u16::from(message.flags.rcode()),
    }
}

/// The DO bit among the OPT's flags: DNSSEC's records asked for (RFC 3225
/// section 3).
const DNSSEC_OK: u16 = 0x8000;

/// What a message says of EDNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edns {
    /// The largest datagram its sender takes (RFC 6891 section 6.2.3).
    pub payload: u16,
    /// The response code's upper eight bits (section 6.1.3): with the
    /// header's four, twelve.
    pub extended_rcode: u8,
    /// The version of EDNS it speaks; 0, the one there is.
    pub version: u8,
    /// Whether DNSSEC's records are asked for, the DO bit (RFC 3225).
    pub dnssec_ok: bool,
    /// Its attributes, in the order they came.
    pub attributes: Vec<Attribute>,
}

/// One attribute of EDNS: its code and its value (RFC 6891 section 6.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    /// What it is.
    pub code: u16,
    /// What it says.
    pub value: Vec<u8>,
}

impl Edns {
    /// What `message` says of EDNS: its OPT owned by the root, read; none
    /// where it has no OPT, or one owned by another name, which is no EDNS
    /// (RFC 6891 section 6.1.2: the root's alone).
    ///
    /// # Errors
    ///
    /// [`Fault::OptTwice`] where the message holds more than one OPT, which
    /// a server answers FORMERR (section 6.1.1) -- at byte 0, as no byte of
    /// either record is wrong -- and what [`Edns::read`] refuses.
    pub fn of(message: &Message) -> Result<Option<Self>, Error> {
        let mut options = message
            .additionals
            .iter()
            .filter(|record| record.kind() == TYPE_OPT);
        let first = options.next();
        if options.next().is_some() {
            return Err(Error::new(0, Fault::OptTwice));
        }
        first
            .filter(|record| record.name.is_root())
            .map(Self::read)
            .transpose()
    }

    /// What the OPT `record` says.
    ///
    /// # Errors
    ///
    /// [`Fault::NoOpt`] where it is a record of another type, and
    /// [`Fault::AttributePastData`] at the attribute whose value its data
    /// does not hold whole.
    pub fn read(record: &Record) -> Result<Self, Error> {
        let Data::Other {
            kind: TYPE_OPT,
            data,
        } = &record.data
        else {
            return Err(Error::new(0, Fault::NoOpt));
        };
        let mut attributes = Vec::new();
        let mut at = 0;
        while at < data.len() {
            let fields = data
                .get(at..at + 4)
                .ok_or(Error::new(at, Fault::AttributePastData))?;
            let code = u16::from_be_bytes([fields[0], fields[1]]);
            let length = usize::from(u16::from_be_bytes([fields[2], fields[3]]));
            let value = data
                .get(at + 4..at + 4 + length)
                .ok_or(Error::new(at, Fault::AttributePastData))?;
            attributes.push(Attribute {
                code,
                value: value.to_vec(),
            });
            at += 4 + length;
        }
        let [extended_rcode, version, high, low] = record.ttl.to_be_bytes();
        Ok(Self {
            payload: record.class,
            extended_rcode,
            version,
            dnssec_ok: u16::from_be_bytes([high, low]) & DNSSEC_OK != 0,
            attributes,
        })
    }

    /// It as the OPT record a message carries among its additional ones:
    /// owned by the root, the flags but DO zero (RFC 6891 section 6.1.4).
    ///
    /// # Errors
    ///
    /// [`Fault::DataTooLong`] where an attribute's value is longer than its
    /// length can say.
    pub fn record(&self) -> Result<Record, Error> {
        let mut data = Vec::new();
        for attribute in &self.attributes {
            let length = u16::try_from(attribute.value.len())
                .map_err(|_| Error::new(data.len(), Fault::DataTooLong))?;
            data.extend_from_slice(&attribute.code.to_be_bytes());
            data.extend_from_slice(&length.to_be_bytes());
            data.extend_from_slice(&attribute.value);
        }
        let flags = if self.dnssec_ok { DNSSEC_OK } else { 0 };
        let [high, low] = flags.to_be_bytes();
        Ok(Record {
            name: Name::root(),
            class: self.payload,
            ttl: u32::from_be_bytes([self.extended_rcode, self.version, high, low]),
            data: Data::Other {
                kind: TYPE_OPT,
                data,
            },
        })
    }

    /// The whole response code of a message whose header has `flags`: these
    /// upper eight bits before the header's four (RFC 6891 section 6.1.3).
    #[must_use]
    pub fn rcode(&self, flags: Flags) -> u16 {
        u16::from(self.extended_rcode) << 4 | u16::from(flags.rcode())
    }

    /// The Extended DNS Errors among its attributes (RFC 8914), in their
    /// order: why an answer is what it is.
    ///
    /// # Errors
    ///
    /// What [`Explanation::read`] refuses, for the first that is none.
    pub fn explanations(&self) -> Result<Vec<Explanation>, Error> {
        self.attributes
            .iter()
            .filter(|attribute| attribute.code == EXTENDED_ERROR)
            .map(Explanation::read)
            .collect()
    }
}

/// An Extended DNS Error (RFC 8914 section 2), the server's explanation of
/// its answer: its info code -- why, from IANA's registry -- and what its
/// server says besides, UTF-8, maybe nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Explanation {
    /// Why: 6 a DNSSEC bogus answer, 7 a signature expired, 22 no server
    /// reachable (section 4), and the others IANA registers.
    pub info_code: u16,
    /// What the server says besides, for a person to read.
    pub text: String,
}

impl Explanation {
    /// What the attribute `attribute` says as an Extended DNS Error.
    ///
    /// # Errors
    ///
    /// [`Fault::AttributePastData`] where its value is shorter than an info
    /// code, and [`Fault::TextNotUtf8`] where its text is no UTF-8.
    pub fn read(attribute: &Attribute) -> Result<Self, Error> {
        let (code, text) = attribute
            .value
            .split_first_chunk::<2>()
            .ok_or(Error::new(0, Fault::AttributePastData))?;
        let text = std::str::from_utf8(text)
            .map_err(|refused| Error::new(2 + refused.valid_up_to(), Fault::TextNotUtf8))?;
        Ok(Self {
            info_code: u16::from_be_bytes(*code),
            text: text.to_owned(),
        })
    }

    /// It as the attribute an OPT carries.
    #[must_use]
    pub fn attribute(&self) -> Attribute {
        Attribute {
            code: EXTENDED_ERROR,
            value: [&self.info_code.to_be_bytes()[..], self.text.as_bytes()].concat(),
        }
    }
}

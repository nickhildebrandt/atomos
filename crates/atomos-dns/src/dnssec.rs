// SPDX-License-Identifier: Apache-2.0

//! DNSSEC's records (RFC 4034), read and written: a zone's key
//! ([`Key`], DNSKEY) and its tag (appendix B), a signature over a set of
//! records ([`RecordSignature`], RRSIG) and what it is computed over --
//! the set in canonical form (section 6) -- and the proof of what is not
//! there ([`NextSecure`], NSEC, with its type bitmap).
//!
//! A view over the records [`crate::message`] reads and writes: a message
//! keeps these records as their bytes ([`Data::Other`]), and each type here
//! reads them from those bytes and writes them as [`Data`]. Signing and
//! verifying are the caller's, with `atomos-cryptography`: the crate links
//! no cryptography (decision 0271).
//!
//! The canonical form writes each name a record's data holds in lower case
//! (section 6.2, item 3), but an NSEC's next name, which RFC 6840 section
//! 5.1 keeps as it is. A type of section 6.2's list whose data this crate
//! does not read (RP, AFSDB, RT, SIG, PX, NXT, NAPTR, KX, A6, DNAME) has no
//! canonical form here, and is refused rather than signed as its bytes.

use crate::message::{
    Data, ONE_NAME_TYPES, Record, TYPE_DNSKEY, TYPE_MINFO, TYPE_MX, TYPE_NSEC, TYPE_RRSIG,
};
use crate::name::{self, Name};
use crate::writer::Writer;
use crate::{Error, Fault};

/// The protocol every DNSKEY has (RFC 4034 section 2.1.2).
pub const PROTOCOL: u8 = 3;

/// A DNSKEY's flag: a key of a zone, which signs its records (RFC 4034
/// section 2.1.1).
pub const ZONE_KEY: u16 = 0x0100;

/// A DNSKEY's flag: a secure entry point, the key a parent's DS names (RFC
/// 4034 section 2.1.1, RFC 3757).
pub const SECURE_ENTRY_POINT: u16 = 0x0001;

/// The algorithm RSA/MD5, whose key's tag is read off its modulus (RFC 4034
/// appendix B.1).
const RSA_MD5: u8 = 1;

/// The types of RFC 4034 section 6.2's list whose names this crate does not
/// read from their data: RP, AFSDB, RT, SIG, PX, NXT, NAPTR, KX, A6 and
/// DNAME.
const NAMES_UNREAD: [u16; 10] = [17, 18, 21, 24, 26, 30, 35, 36, 38, 39];

/// A zone's key, DNSKEY (RFC 4034 section 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// Its flags: [`ZONE_KEY`], [`SECURE_ENTRY_POINT`].
    pub flags: u16,
    /// Its protocol, [`PROTOCOL`] in every key.
    pub protocol: u8,
    /// Its algorithm: 8 RSA/SHA-256, 13 ECDSA P-256, 15 Ed25519 (RFC 8624).
    pub algorithm: u8,
    /// The public key, in its algorithm's form.
    pub public: Vec<u8>,
}

impl Key {
    /// The key a DNSKEY's data `data` is.
    ///
    /// # Errors
    ///
    /// [`Fault::DataNotFilled`] where it is shorter than the four bytes
    /// before the public key.
    pub fn read(data: &[u8]) -> Result<Self, Error> {
        let ([high, low, protocol, algorithm], public) = data
            .split_first_chunk::<4>()
            .map(|(fixed, public)| (*fixed, public))
            .ok_or(Error::new(data.len(), Fault::DataNotFilled))?;
        Ok(Self {
            flags: u16::from_be_bytes([high, low]),
            protocol,
            algorithm,
            public: public.to_vec(),
        })
    }

    /// Its record's data on the wire.
    #[must_use]
    pub fn rdata(&self) -> Vec<u8> {
        let mut out = self.flags.to_be_bytes().to_vec();
        out.extend_from_slice(&[self.protocol, self.algorithm]);
        out.extend_from_slice(&self.public);
        out
    }

    /// It as a record's data.
    #[must_use]
    pub fn data(&self) -> Data {
        Data::Other {
            kind: TYPE_DNSKEY,
            data: self.rdata(),
        }
    }

    /// Its tag, as the signatures and the DS that name it carry it (RFC 4034
    /// appendix B): its data summed as 16-bit words, the carry folded in
    /// once -- or, for RSA/MD5, the modulus's last 24 bits but their low
    /// eight (appendix B.1), and 0 for a key too short to hold them.
    #[must_use]
    pub fn tag(&self) -> u16 {
        if self.algorithm == RSA_MD5 {
            return match self.public.as_slice() {
                [.., high, low, _] => u16::from_be_bytes([*high, *low]),
                _ => 0,
            };
        }
        let rdata = self.rdata();
        let sum = rdata.iter().enumerate().fold(0_u32, |sum, (at, byte)| {
            sum + if at % 2 == 0 {
                u32::from(*byte) << 8
            } else {
                u32::from(*byte)
            }
        });
        // The low sixteen bits of the sum with its carry added once, which
        // a u16 holds.
        #[expect(
            clippy::cast_possible_truncation,
            reason = "appendix B keeps the low sixteen bits of the sum"
        )]
        let tag = (sum + (sum >> 16)) as u16;
        tag
    }
}

/// A signature over a set of records -- one owner's of one type and class
/// -- RRSIG (RFC 4034 section 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordSignature {
    /// The type of the set it covers.
    pub covered: u16,
    /// The algorithm it was made with, as the key's.
    pub algorithm: u8,
    /// How many labels the set's owner has, a wildcard's `*` not counted
    /// (section 3.1.3).
    pub labels: u8,
    /// The TTL the set has in its zone.
    pub original_ttl: u32,
    /// When it ends, in seconds since 1970 modulo 2^32 (section 3.1.5).
    pub expiration: u32,
    /// When it begins.
    pub inception: u32,
    /// The tag of the key that made it ([`Key::tag`]).
    pub key_tag: u16,
    /// The zone whose key made it.
    pub signer: Name,
    /// The signature itself, in its algorithm's form.
    pub signature: Vec<u8>,
}

/// The bytes before an RRSIG's signer: its type, algorithm, labels, TTL,
/// expiration, inception and key tag.
const SIGNATURE_FIXED: usize = 18;

impl RecordSignature {
    /// The signature an RRSIG's data `data` is.
    ///
    /// # Errors
    ///
    /// [`Fault::DataNotFilled`] where the data ends before its signer's
    /// name does, what reading the name refuses, and
    /// [`Fault::NameCompressed`] at a pointer in the signer (section 3.1.7:
    /// never compressed).
    pub fn read(data: &[u8]) -> Result<Self, Error> {
        let fixed = data
            .get(..SIGNATURE_FIXED)
            .ok_or(Error::new(data.len(), Fault::DataNotFilled))?;
        let word = |at: usize| u16::from_be_bytes([fixed[at], fixed[at + 1]]);
        let double = |at: usize| {
            u32::from_be_bytes([fixed[at], fixed[at + 1], fixed[at + 2], fixed[at + 3]])
        };
        let (signer, after) = uncompressed(data, SIGNATURE_FIXED)?;
        Ok(Self {
            covered: word(0),
            algorithm: fixed[2],
            labels: fixed[3],
            original_ttl: double(4),
            expiration: double(8),
            inception: double(12),
            key_tag: word(16),
            signer,
            signature: data[after..].to_vec(),
        })
    }

    /// Its fields but the signature, its signer as `signer` writes it.
    fn fields(&self, signer: &[u8]) -> Vec<u8> {
        let mut out = self.covered.to_be_bytes().to_vec();
        out.extend_from_slice(&[self.algorithm, self.labels]);
        for field in [self.original_ttl, self.expiration, self.inception] {
            out.extend_from_slice(&field.to_be_bytes());
        }
        out.extend_from_slice(&self.key_tag.to_be_bytes());
        out.extend_from_slice(signer);
        out
    }

    /// Its record's data on the wire, its signer as it was made.
    #[must_use]
    pub fn rdata(&self) -> Vec<u8> {
        [self.fields(self.signer.wire()), self.signature.clone()].concat()
    }

    /// It as a record's data.
    #[must_use]
    pub fn data(&self) -> Data {
        Data::Other {
            kind: TYPE_RRSIG,
            data: self.rdata(),
        }
    }

    /// What it is computed over, for the set `set` (RFC 4034 section
    /// 3.1.8.1): its own fields but the signature, the signer in canonical
    /// form, then each record of the set in canonical form ([`canonical`])
    /// under the TTL it says, in canonical order and each once (section
    /// 6.3) -- a wildcard's owner as `*` and the labels it says, where the
    /// records' owner has more.
    ///
    /// # Errors
    ///
    /// [`Fault::NotTheSet`] where a record is of another type than it
    /// covers, owned by a name of fewer labels than it says, or of another
    /// owner or class than the set's first (section 3: one set);
    /// [`Fault::CanonicalFormUnread`] for a type whose names this crate
    /// does not read; and a record's data longer than its length can say.
    pub fn signed(&self, set: &[Record]) -> Result<Vec<u8>, Error> {
        let mut records = Vec::with_capacity(set.len());
        let mut first: Option<(Name, u16)> = None;
        for record in set {
            if record.kind() != self.covered {
                return Err(Error::new(0, Fault::NotTheSet));
            }
            let owner = self.owner(&record.name)?;
            let one = (record.name.lowercased(), record.class);
            if first.get_or_insert_with(|| one.clone()) != &one {
                return Err(Error::new(0, Fault::NotTheSet));
            }
            // The owner, type, class, TTL and length before the data.
            let before = owner.wire_length() + 10;
            let canonical = Record {
                name: owner,
                class: record.class,
                ttl: self.original_ttl,
                data: canonical_data(&record.data)?,
            };
            let mut writer = Writer::whole();
            writer.record_after_count(&canonical)?;
            records.push((before, writer.into_bytes()));
        }
        // In the order of their data as octets, a shorter before a longer
        // it begins (section 6.3); a record twice is signed once.
        records.sort_by(|(a, first), (b, second)| first[*a..].cmp(&second[*b..]));
        records.dedup();
        let mut out = self.fields(&self.signer.canonical_wire());
        for (_, record) in records {
            out.extend_from_slice(&record);
        }
        Ok(out)
    }

    /// The owner `owner` is signed as: in lower case, and where it has more
    /// labels than the signature says, the wildcard it was made from (RFC
    /// 4034 section 3.1.8.1).
    fn owner(&self, owner: &Name) -> Result<Name, Error> {
        let labels = usize::from(self.labels);
        let count = owner.label_count();
        if count < labels {
            return Err(Error::new(0, Fault::NotTheSet));
        }
        let lowered = owner.lowercased();
        if count == labels {
            return Ok(lowered);
        }
        Name::from_labels(std::iter::once(&b"*"[..]).chain(lowered.labels().skip(count - labels)))
    }
}

/// The proof of what is not there, NSEC (RFC 4034 section 4): the next
/// owner of the zone in canonical order, and the types its owner has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextSecure {
    /// The next owner in the zone's canonical order; the zone's own name
    /// after its last.
    pub next: Name,
    /// The types its owner has, in ascending order, each once.
    pub kinds: Vec<u16>,
}

impl NextSecure {
    /// The proof an NSEC's data `data` is.
    ///
    /// # Errors
    ///
    /// What reading the name refuses, [`Fault::NameCompressed`] at a
    /// pointer in the next name (section 4.1.1: never compressed), and
    /// [`Fault::TypeBitmap`] at a window of the type bitmap out of order,
    /// empty, longer than 32 octets, past the data's end or ending in a
    /// zero octet (section 4.1.2).
    pub fn read(data: &[u8]) -> Result<Self, Error> {
        let (next, after) = uncompressed(data, 0)?;
        Ok(Self {
            next,
            kinds: kinds(data, after)?,
        })
    }

    /// Its record's data on the wire: the next name as it was made, and the
    /// bitmap of its types (section 4.1.2).
    #[must_use]
    pub fn rdata(&self) -> Vec<u8> {
        let mut out = self.next.wire().to_vec();
        let mut kinds = self.kinds.clone();
        kinds.sort_unstable();
        kinds.dedup();
        for window in kinds.chunk_by(|a, b| a >> 8 == b >> 8) {
            let mut map = [0_u8; 32];
            for kind in window {
                let low = usize::from(kind & 0xff);
                map[low / 8] |= 0x80 >> (low % 8);
            }
            // A window holds at least one type, so its map one set bit.
            let used = map
                .iter()
                .rposition(|octet| *octet != 0)
                .map_or(0, |at| at + 1);
            let [number, _] = window[0].to_be_bytes();
            // At most 32 octets, which a byte says.
            #[expect(clippy::cast_possible_truncation, reason = "at most 32")]
            out.extend_from_slice(&[number, used as u8]);
            out.extend_from_slice(&map[..used]);
        }
        out
    }

    /// It as a record's data.
    #[must_use]
    pub fn data(&self) -> Data {
        Data::Other {
            kind: TYPE_NSEC,
            data: self.rdata(),
        }
    }
}

/// The name at `at` in `data` and the byte after it, where the name is
/// written whole: a pointer in it is refused where it stands, before the
/// name is read.
fn uncompressed(data: &[u8], at: usize) -> Result<(Name, usize), Error> {
    let mut cursor = at;
    while let Some(&length) = data.get(cursor) {
        match length >> 6 {
            0b11 => return Err(Error::new(cursor, Fault::NameCompressed)),
            0b00 if length != 0 => cursor += 1 + usize::from(length),
            // The root's zero, or a label type reading refuses.
            _ => break,
        }
    }
    name::read(data, at, at)
}

/// The types a type bitmap from `at` in `data` to its end says (RFC 4034
/// section 4.1.2): windows in ascending order, each one to 32 octets, its
/// last not zero.
fn kinds(data: &[u8], mut at: usize) -> Result<Vec<u16>, Error> {
    let mut kinds = Vec::new();
    let mut last_window = None;
    while at < data.len() {
        let refused = Error::new(at, Fault::TypeBitmap);
        let [window, length] = data
            .get(at..at + 2)
            .and_then(|fields| <[u8; 2]>::try_from(fields).ok())
            .ok_or(refused)?;
        let map = data
            .get(at + 2..at + 2 + usize::from(length))
            .filter(|map| (1..=32).contains(&map.len()))
            .filter(|map| map.last().is_some_and(|octet| *octet != 0))
            .ok_or(refused)?;
        if last_window.is_some_and(|last| window <= last) {
            return Err(refused);
        }
        last_window = Some(window);
        for (index, octet) in (0_u16..).zip(map) {
            for bit in 0..8 {
                if octet & (0x80 >> bit) != 0 {
                    kinds.push((u16::from(window) << 8) | (index * 8 + bit));
                }
            }
        }
        at += 2 + map.len();
    }
    Ok(kinds)
}

/// `record` in canonical form (RFC 4034 section 6.2), under `ttl`: its
/// owner and the names its data holds in lower case -- an NSEC's next name
/// kept (RFC 6840 section 5.1) -- nothing compressed.
///
/// # Errors
///
/// [`Fault::CanonicalFormUnread`] for a type of section 6.2's list whose
/// names this crate does not read, and a record's data longer than its
/// length can say.
pub fn canonical(record: &Record, ttl: u32) -> Result<Vec<u8>, Error> {
    let canonical = Record {
        name: record.name.lowercased(),
        class: record.class,
        ttl,
        data: canonical_data(&record.data)?,
    };
    let mut writer = Writer::whole();
    writer.record_after_count(&canonical)?;
    Ok(writer.into_bytes())
}

/// `data` with every name section 6.2 lowers in lower case.
fn canonical_data(data: &Data) -> Result<Data, Error> {
    Ok(match data {
        Data::NameServer(name) => Data::NameServer(name.lowercased()),
        Data::CanonicalName(name) => Data::CanonicalName(name.lowercased()),
        Data::Pointer(name) => Data::Pointer(name.lowercased()),
        Data::StartOfAuthority {
            primary,
            mailbox,
            serial,
            refresh,
            retry,
            expire,
            minimum,
        } => Data::StartOfAuthority {
            primary: primary.lowercased(),
            mailbox: mailbox.lowercased(),
            serial: *serial,
            refresh: *refresh,
            retry: *retry,
            expire: *expire,
            minimum: *minimum,
        },
        Data::Service {
            priority,
            weight,
            port,
            target,
        } => Data::Service {
            priority: *priority,
            weight: *weight,
            port: *port,
            target: target.lowercased(),
        },
        // Names alone, written out whole: a length byte is below every
        // upper-case letter, so lowering the whole lowers the labels alone.
        Data::Other { kind, data } if ONE_NAME_TYPES.contains(kind) || *kind == TYPE_MINFO => {
            Data::Other {
                kind: *kind,
                data: data.to_ascii_lowercase(),
            }
        }
        Data::Other {
            kind: TYPE_MX,
            data,
        } => Data::Other {
            kind: TYPE_MX,
            data: match data.split_first_chunk::<2>() {
                Some((preference, exchange)) => {
                    [&preference[..], &exchange.to_ascii_lowercase()].concat()
                }
                None => data.clone(),
            },
        },
        Data::Other {
            kind: TYPE_RRSIG,
            data,
        } => {
            let signature = RecordSignature::read(data)?;
            Data::Other {
                kind: TYPE_RRSIG,
                data: [
                    signature.fields(&signature.signer.canonical_wire()),
                    signature.signature,
                ]
                .concat(),
            }
        }
        Data::Other { kind, .. } if NAMES_UNREAD.contains(kind) => {
            return Err(Error::new(0, Fault::CanonicalFormUnread));
        }
        other => other.clone(),
    })
}

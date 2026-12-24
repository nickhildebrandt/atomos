// SPDX-License-Identifier: Apache-2.0

//! The firmware's event log, in the crypto-agile form of the TCG PC Client
//! Platform Firmware Profile (PFP 1.05 and 1.06, sections 10.2 to 10.4):
//! every measurement the firmware extended into a PCR, with the digest of
//! each bank, as Linux hands it on at
//! `/sys/kernel/security/tpm0/binary_bios_measurements`. Every integer is
//! little-endian.
//!
//! ## The layout
//!
//! The first event is in the SHA-1 form, `TCG_PCClientPCREvent` -- its PCR,
//! a `u32`; its type, a `u32`, [`NO_ACTION`]; a SHA-1 digest of twenty
//! bytes; its size, a `u32`; then its data -- and its data is the Spec ID
//! event, `TCG_EfiSpecIDEventStruct` (section 10.4.5.1): the signature
//! `Spec ID Event03` with its nought, the platform's class (a `u32`), the
//! specification's minor and major version, its errata and the size of a
//! `UINTN` (a byte each), the number of algorithms (a `u32`), then each
//! algorithm's identifier and the size of its digest (a `u16` each), and
//! the vendor's information, a byte that says its size and then that many
//! bytes. A log whose first event is anything else -- a SHA-1-only log of
//! the profile's earlier form among them -- is not read.
//!
//! Every event after it is a `TCG_PCR_EVENT2` (section 10.2.2): its PCR and
//! its type, a `u32` each; the number of its digests, a `u32`, and each
//! digest its algorithm (a `u16`) and as many bytes as the Spec ID event
//! gave that algorithm; its size, a `u32`; then its data. What an event of
//! a variable carries as its data is a `UEFI_VARIABLE_DATA` (section
//! 10.4.4), read by [`Variable::read`].
//!
//! ## The replay
//!
//! A PCR's value is replayed from the log as the TPM computed it
//! ([`Log::replayed`]): from its first value, each event of that PCR
//! extended in the log's order, the new value the SHA-256 of the old value
//! and the event's digest; an event of [`NO_ACTION`] is logged and never
//! extended (section 10.4.5). Every PCR starts as noughts but PCR 0, whose
//! last byte is the locality the TPM was started at where the log says one
//! (`StartupLocality`, section 10.4.5.3).
//!
//! What reads it: the hardware test harness's claim `boot-authority`,
//! which judges from PCR 7's events whether the firmware measured the `db`
//! entry that verified each image it started. The log comes from the
//! firmware, and its reader trusts no size in it: no byte is set aside for
//! a field before the field's bytes are there.

use crate::gpt::Guid;

/// `EV_NO_ACTION`: an event logged and extended into no PCR -- the Spec ID
/// event, the startup locality.
pub const NO_ACTION: u32 = 3;

/// `EV_SEPARATOR`: the end of what the firmware measured into a PCR before
/// it hands over to what it starts.
pub const SEPARATOR: u32 = 4;

/// `EV_EFI_VARIABLE_DRIVER_CONFIG`: a variable that configures the firmware
/// -- `SecureBoot`, `PK`, `KEK`, `db`, `dbx` into PCR 7 -- measured whole.
pub const VARIABLE_DRIVER_CONFIGURATION: u32 = 0x8000_0001;

/// `EV_EFI_VARIABLE_AUTHORITY`: the entry of a signature database that
/// verified an image the firmware started, measured into PCR 7 once
/// (section 10.4.4).
pub const VARIABLE_AUTHORITY: u32 = 0x8000_00E0;

/// How many bytes a SHA-256 digest takes.
const SHA256: usize = 32;

/// `TPM_ALG_SHA256`: the algorithm of the SHA-256 bank.
pub const SHA256_ALGORITHM: u16 = 0x000B;

/// The signature the Spec ID event begins with, its nought included.
const SPECIFICATION_SIGNATURE: &[u8; 16] = b"Spec ID Event03\0";

/// The signature the startup locality's event begins with, before the
/// locality's one byte.
const STARTUP_LOCALITY: &[u8; 16] = b"StartupLocality\0";

/// How many bytes the first event's SHA-1 digest takes.
const SHA1_DIGEST: usize = 20;

/// What the Spec ID event says before its algorithms, past its signature:
/// the platform's class, the two versions, the errata and the size of a
/// `UINTN`.
const SPECIFICATION_FIELDS: usize = 8;

/// The most algorithms a Spec ID event may list: twice the hashes the TCG's
/// algorithm registry has (SHA-1, SHA-256, SHA-384, SHA-512, SM3-256 and
/// SHA3's three), so that no log makes the reader's checks for a listed
/// and a repeated algorithm, a linear search each, grow with its input.
const MOST_ALGORITHMS: u32 = 16;

/// One algorithm the log gives digests of, as the Spec ID event lists it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Algorithm {
    /// The TPM's identifier of it: [`SHA256_ALGORITHM`], `0x0004` for
    /// SHA-1.
    pub identifier: u16,
    /// How many bytes its digest takes.
    pub size: u16,
}

/// One event of the log, after the Spec ID event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// The PCR it was extended into.
    pub pcr: u32,
    /// Its type: [`NO_ACTION`], [`VARIABLE_AUTHORITY`] and the rest.
    pub kind: u32,
    /// Its digest in the SHA-256 bank, where the event gives one.
    pub sha256: Option<[u8; SHA256]>,
    /// Its data.
    pub data: Vec<u8>,
}

/// A whole log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Log {
    /// The algorithms the Spec ID event lists, in its order.
    pub algorithms: Vec<Algorithm>,
    /// Every event after the Spec ID event, first to last.
    pub events: Vec<Event>,
}

/// A `UEFI_VARIABLE_DATA`: a variable as an event of it measures it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variable {
    /// Its vendor's GUID: `EFI_IMAGE_SECURITY_DATABASE_GUID` for `db`.
    pub vendor: Guid,
    /// Its name.
    pub name: String,
    /// What it holds -- for an authority, the `EFI_SIGNATURE_DATA` that
    /// verified the image.
    pub data: Vec<u8>,
}

/// Why bytes are no event log, or no variable of one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The bytes end before a field does.
    #[error("cut short at byte {at}: {what} runs past the end")]
    Ended {
        /// Where the field begins, from the start of the bytes read.
        at: usize,
        /// The field.
        what: &'static str,
    },
    /// The bytes are not laid out as the profile lays them out.
    #[error("not as the TCG PC Client profile lays it out: at byte {at}, {what}")]
    Malformed {
        /// Where, from the start of the bytes read.
        at: usize,
        /// What is wrong there.
        what: &'static str,
    },
    /// An event gives a digest of an algorithm the Spec ID event does not
    /// list, whose size the log therefore does not say.
    #[error(
        "at byte {at}, an event gives a digest of algorithm {algorithm:#06x}, which the Spec ID event does not list"
    )]
    UnknownAlgorithm {
        /// Where the digest begins.
        at: usize,
        /// The algorithm's identifier.
        algorithm: u16,
    },
    /// An event gives more digests than the Spec ID event lists algorithms.
    #[error(
        "at byte {at}, an event gives {count} digests, and the Spec ID event lists {listed} algorithms"
    )]
    Digests {
        /// Where the number of digests is.
        at: usize,
        /// How many the event gives.
        count: u32,
        /// How many algorithms the Spec ID event lists.
        listed: usize,
    },
}

/// The bytes read, and how far.
struct Cursor<'a> {
    /// The bytes.
    input: &'a [u8],
    /// How many of them are read.
    at: usize,
    /// Where `input` begins in what an error counts its bytes from.
    base: usize,
}

impl<'a> Cursor<'a> {
    /// `input`, from its start, which an error counts from `base`.
    fn new(input: &'a [u8], base: usize) -> Self {
        Self { input, at: 0, base }
    }

    /// Where the next field begins, as an error says it.
    fn position(&self) -> usize {
        self.base + self.at
    }

    /// Whether every byte is read.
    fn is_empty(&self) -> bool {
        self.at >= self.input.len()
    }

    /// The next `count` bytes, the field `what`, where there are as many.
    fn take(&mut self, count: usize, what: &'static str) -> Result<&'a [u8], Error> {
        let taken = self
            .at
            .checked_add(count)
            .and_then(|end| self.input.get(self.at..end))
            .ok_or(Error::Ended {
                at: self.position(),
                what,
            })?;
        self.at += count;
        Ok(taken)
    }

    /// The next `N` bytes, the field `what`.
    fn array<const N: usize>(&mut self, what: &'static str) -> Result<[u8; N], Error> {
        let mut array = [0u8; N];
        array.copy_from_slice(self.take(N, what)?);
        Ok(array)
    }

    /// The next byte, the field `what`.
    fn u8(&mut self, what: &'static str) -> Result<u8, Error> {
        Ok(u8::from_le_bytes(self.array(what)?))
    }

    /// The next `u16`, the field `what`.
    fn u16(&mut self, what: &'static str) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.array(what)?))
    }

    /// The next `u32`, the field `what`.
    fn u32(&mut self, what: &'static str) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array(what)?))
    }

    /// The next `u64`, the field `what`.
    fn u64(&mut self, what: &'static str) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.array(what)?))
    }
}

/// A count of bytes a log gives, as an index: one no memory holds where it
/// does not fit, which no input then has as many bytes left for.
fn length(count: u64) -> usize {
    usize::try_from(count).unwrap_or(usize::MAX)
}

/// The log `input` holds: the algorithms its Spec ID event lists, and every
/// event after it.
///
/// # Errors
///
/// [`Error::Malformed`] where the first event is not the Spec ID event, or
/// a field holds what the profile does not allow there;
/// [`Error::Ended`] where the bytes end inside an event;
/// [`Error::Digests`] and [`Error::UnknownAlgorithm`] where an event's
/// digests are not of the algorithms the Spec ID event lists.
pub fn read(input: &[u8]) -> Result<Log, Error> {
    let mut cursor = Cursor::new(input, 0);
    let algorithms = specification(&mut cursor)?;
    let mut events = Vec::new();
    while !cursor.is_empty() {
        events.push(event(&mut cursor, &algorithms)?);
    }
    Ok(Log { algorithms, events })
}

/// The algorithms the Spec ID event at `cursor` lists.
fn specification(cursor: &mut Cursor<'_>) -> Result<Vec<Algorithm>, Error> {
    let malformed = |at: usize, what: &'static str| Error::Malformed { at, what };
    let pcr = cursor.u32("the first event's PCR")?;
    let kind = cursor.u32("the first event's type")?;
    cursor.take(SHA1_DIGEST, "the first event's SHA-1 digest")?;
    let size = length(u64::from(cursor.u32("the first event's size")?));
    let at = cursor.position();
    let mut body = Cursor::new(cursor.take(size, "the Spec ID event")?, at);
    let signature = body
        .take(SPECIFICATION_SIGNATURE.len(), "the signature")
        .ok();
    if pcr != 0 || kind != NO_ACTION || signature != Some(&SPECIFICATION_SIGNATURE[..]) {
        return Err(malformed(
            0,
            "the first event is not the Spec ID event of a crypto-agile log",
        ));
    }
    body.take(
        SPECIFICATION_FIELDS,
        "the Spec ID event's class and versions",
    )?;
    let listed = body.position();
    let count = body.u32("the number of algorithms")?;
    if count > MOST_ALGORITHMS {
        return Err(malformed(
            listed,
            "the Spec ID event lists more algorithms than the TCG's registry has hashes",
        ));
    }
    let mut algorithms: Vec<Algorithm> = Vec::new();
    for _ in 0..count {
        let at = body.position();
        let identifier = body.u16("an algorithm's identifier")?;
        let size = body.u16("an algorithm's digest size")?;
        if algorithms
            .iter()
            .any(|algorithm| algorithm.identifier == identifier)
        {
            return Err(malformed(at, "an algorithm is listed twice"));
        }
        if identifier == SHA256_ALGORITHM && usize::from(size) != SHA256 {
            return Err(malformed(
                at,
                "SHA-256 is listed with a digest size other than 32",
            ));
        }
        algorithms.push(Algorithm { identifier, size });
    }
    let vendor = usize::from(body.u8("the vendor information's size")?);
    body.take(vendor, "the vendor information")?;
    if !body.is_empty() {
        return Err(malformed(
            body.position(),
            "bytes follow the Spec ID event's vendor information",
        ));
    }
    Ok(algorithms)
}

/// The event at `cursor`, its digests of `algorithms`.
fn event(cursor: &mut Cursor<'_>, algorithms: &[Algorithm]) -> Result<Event, Error> {
    let pcr = cursor.u32("an event's PCR")?;
    let kind = cursor.u32("an event's type")?;
    let at = cursor.position();
    let count = cursor.u32("an event's number of digests")?;
    if !usize::try_from(count).is_ok_and(|count| count <= algorithms.len()) {
        return Err(Error::Digests {
            at,
            count,
            listed: algorithms.len(),
        });
    }
    let mut given: Vec<u16> = Vec::new();
    let mut sha256 = None;
    for _ in 0..count {
        let at = cursor.position();
        let identifier = cursor.u16("a digest's algorithm")?;
        let algorithm = algorithms
            .iter()
            .find(|algorithm| algorithm.identifier == identifier)
            .ok_or(Error::UnknownAlgorithm {
                at,
                algorithm: identifier,
            })?;
        if given.contains(&identifier) {
            return Err(Error::Malformed {
                at,
                what: "an event gives one algorithm's digest twice",
            });
        }
        given.push(identifier);
        let digest = cursor.take(usize::from(algorithm.size), "a digest")?;
        if identifier == SHA256_ALGORITHM {
            // The Spec ID event's SHA-256 is 32 bytes, as `specification`
            // holds it to.
            sha256 = <[u8; SHA256]>::try_from(digest).ok();
        }
    }
    let size = length(u64::from(cursor.u32("an event's size")?));
    let data = cursor.take(size, "an event's data")?.to_vec();
    Ok(Event {
        pcr,
        kind,
        sha256,
        data,
    })
}

impl Log {
    /// The value of `pcr`'s SHA-256 bank the log replays to: its first
    /// value, then every event of it but [`NO_ACTION`]'s extended in the
    /// log's order, each extend `sha256` of the old value and the event's
    /// digest. The digest is the caller's, so that a program that may link
    /// no cryptography library of its own -- the hardware test harness asks
    /// the kernel's -- replays with the SHA-256 it has; reading the log
    /// needs none.
    ///
    /// `Ok(None)` where an event extended into `pcr` gives no SHA-256
    /// digest: the log does not say what that event put into the bank, and
    /// a value computed without it would be one the TPM never held, so
    /// there is none to answer.
    ///
    /// # Errors
    ///
    /// The error of `sha256`, where it could not digest.
    pub fn replayed<E>(
        &self,
        pcr: u32,
        sha256: impl Fn(&[u8]) -> Result<[u8; SHA256], E>,
    ) -> Result<Option<[u8; SHA256]>, E> {
        let mut value = [0u8; SHA256];
        if pcr == 0 {
            value[SHA256 - 1] = self.startup_locality().unwrap_or(0);
        }
        for event in self
            .events
            .iter()
            .filter(|event| event.pcr == pcr && event.kind != NO_ACTION)
        {
            let Some(digest) = event.sha256 else {
                return Ok(None);
            };
            value = sha256(&[value, digest].concat())?;
        }
        Ok(Some(value))
    }

    /// The locality the TPM was started at, where the log says it: the
    /// first [`NO_ACTION`] event of PCR 0 whose data is the startup
    /// locality's signature and one byte (section 10.4.5.3).
    fn startup_locality(&self) -> Option<u8> {
        self.events.iter().find_map(|event| {
            match (
                event.pcr,
                event.kind,
                event.data.strip_prefix(STARTUP_LOCALITY),
            ) {
                (0, NO_ACTION, Some(&[locality])) => Some(locality),
                _ => None,
            }
        })
    }
}

impl Variable {
    /// The variable an event's `data` measures.
    ///
    /// # Errors
    ///
    /// [`Error::Ended`] where the bytes end before the name or the data
    /// does; [`Error::Malformed`] where the name is no UTF-16 or bytes
    /// follow the data.
    pub fn read(data: &[u8]) -> Result<Self, Error> {
        let mut cursor = Cursor::new(data, 0);
        let vendor = Guid::stored(cursor.array("the variable's GUID")?);
        let units = cursor.u64("the length of the variable's name")?;
        let size = cursor.u64("the length of the variable's data")?;
        let at = cursor.position();
        let name = cursor.take(length(units.saturating_mul(2)), "the variable's name")?;
        let (units, _) = name.as_chunks::<2>();
        let units: Vec<u16> = units.iter().map(|unit| u16::from_le_bytes(*unit)).collect();
        let name = String::from_utf16(&units).map_err(|_| Error::Malformed {
            at,
            what: "the variable's name is not UTF-16",
        })?;
        let data = cursor.take(length(size), "the variable's data")?.to_vec();
        if !cursor.is_empty() {
            return Err(Error::Malformed {
                at: cursor.position(),
                what: "bytes follow the variable's data",
            });
        }
        Ok(Self { vendor, name, data })
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use atomos_cryptography::digest::sha256;
    use proptest::prelude::*;

    use super::{
        Algorithm, Error, Event, Log, NO_ACTION, SEPARATOR, SHA256_ALGORITHM, VARIABLE_AUTHORITY,
        VARIABLE_DRIVER_CONFIGURATION, Variable, read,
    };
    use crate::gpt::Guid;
    use crate::signature_list::DATABASE_VENDOR;

    /// `TPM_ALG_SHA1`.
    const SHA1: u16 = 0x0004;

    /// The two banks a PC's firmware logs today, as its Spec ID event lists
    /// them.
    const BANKS: [(u16, u16); 2] = [(SHA1, 20), (SHA256_ALGORITHM, 32)];

    /// The Spec ID event's signature, as the profile writes it.
    const SIGNATURE: &[u8] = b"Spec ID Event03\0";

    /// `EFI_IMAGE_SECURITY_DATABASE_GUID`, d719b2cb-3d3a-4596-a3bc-dad00e67656f,
    /// its first three groups stored little-endian.
    const DATABASE_GUID: [u8; 16] = [
        0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65,
        0x6f,
    ];

    /// `n` as a `u32` field.
    fn count(n: usize) -> [u8; 4] {
        u32::try_from(n).expect("a small count").to_le_bytes()
    }

    /// A first event as the profile lays it out (section 10.4.5.1): in the
    /// PCR `pcr`, of type `kind`, its data `signature`, the class and
    /// versions, `algorithms`, and `vendor`'s information.
    fn first_event(
        pcr: u32,
        kind: u32,
        signature: &[u8],
        algorithms: &[(u16, u16)],
        vendor: &[u8],
    ) -> Vec<u8> {
        let mut body = signature.to_vec();
        body.extend(0u32.to_le_bytes());
        body.extend([0, 2, 0, 2]);
        body.extend(count(algorithms.len()));
        for (identifier, size) in algorithms {
            body.extend(identifier.to_le_bytes());
            body.extend(size.to_le_bytes());
        }
        body.push(u8::try_from(vendor.len()).expect("a short vendor"));
        body.extend(vendor);
        let mut log = pcr.to_le_bytes().to_vec();
        log.extend(kind.to_le_bytes());
        log.extend([0; 20]);
        log.extend(count(body.len()));
        log.extend(body);
        log
    }

    /// The Spec ID event of a log of `algorithms`, with no vendor's
    /// information.
    fn header(algorithms: &[(u16, u16)]) -> Vec<u8> {
        first_event(0, NO_ACTION, SIGNATURE, algorithms, &[])
    }

    /// One `TCG_PCR_EVENT2` (section 10.2.2).
    fn event(pcr: u32, kind: u32, digests: &[(u16, &[u8])], data: &[u8]) -> Vec<u8> {
        let mut event = pcr.to_le_bytes().to_vec();
        event.extend(kind.to_le_bytes());
        event.extend(count(digests.len()));
        for (algorithm, digest) in digests {
            event.extend(algorithm.to_le_bytes());
            event.extend(*digest);
        }
        event.extend(count(data.len()));
        event.extend(data);
        event
    }

    /// `event` as a firmware of [`BANKS`] logs it: a SHA-1 digest always,
    /// and its SHA-256 digest where it has one.
    fn logged(event: &Event) -> Vec<u8> {
        let sha1 = [0x5a; 20];
        match &event.sha256 {
            Some(digest) => self::event(
                event.pcr,
                event.kind,
                &[(SHA1, &sha1), (SHA256_ALGORITHM, digest)],
                &event.data,
            ),
            None => self::event(event.pcr, event.kind, &[(SHA1, &sha1)], &event.data),
        }
    }

    /// An event extended with the SHA-256 digest `digest`.
    fn extended(pcr: u32, kind: u32, digest: [u8; 32], data: &[u8]) -> Event {
        Event {
            pcr,
            kind,
            sha256: Some(digest),
            data: data.to_vec(),
        }
    }

    /// `events` as a log of [`BANKS`], read.
    fn log_of(events: &[Event]) -> Log {
        let written: Vec<u8> = [header(&BANKS)]
            .into_iter()
            .chain(events.iter().map(logged))
            .collect::<Vec<_>>()
            .concat();
        read(&written).expect("a log written by the profile's layout")
    }

    /// `pcr` replayed from `log` with OpenSSL's SHA-256, which never fails.
    fn replay(log: &Log, pcr: u32) -> Option<[u8; 32]> {
        log.replayed(pcr, |bytes| Ok::<_, Infallible>(sha256(bytes)))
            .unwrap_or_else(|never| match never {})
    }

    /// The TPM's extend, as TPM 2.0 part 1 section 17.2 defines it:
    /// `SHA-256(old || digest)`.
    fn extend(old: [u8; 32], digest: [u8; 32]) -> [u8; 32] {
        sha256(&[&old[..], &digest[..]].concat())
    }

    /// A log of both banks is read event by event: each event's PCR, type
    /// and data, and its SHA-256 digest where it gives one -- both banks,
    /// the SHA-1 bank alone, or none.
    /// Technique: partition. Oracle: specification.
    #[test]
    fn a_log_is_read_event_by_event_with_each_sha256_digest_it_gives() {
        let written = [
            header(&BANKS),
            event(
                7,
                VARIABLE_DRIVER_CONFIGURATION,
                &[(SHA1, &[1; 20]), (SHA256_ALGORITHM, &[2; 32])],
                b"db",
            ),
            event(7, SEPARATOR, &[(SHA1, &[3; 20])], &[0; 4]),
            event(4, NO_ACTION, &[], b""),
        ]
        .concat();
        assert_eq!(
            read(&written),
            Ok(Log {
                algorithms: vec![
                    Algorithm {
                        identifier: SHA1,
                        size: 20
                    },
                    Algorithm {
                        identifier: SHA256_ALGORITHM,
                        size: 32
                    }
                ],
                events: vec![
                    extended(7, VARIABLE_DRIVER_CONFIGURATION, [2; 32], b"db"),
                    Event {
                        pcr: 7,
                        kind: SEPARATOR,
                        sha256: None,
                        data: vec![0; 4]
                    },
                    Event {
                        pcr: 4,
                        kind: NO_ACTION,
                        sha256: None,
                        data: Vec::new()
                    },
                ]
            })
        );
        let with_vendor = first_event(0, NO_ACTION, SIGNATURE, &BANKS, &[1, 2, 3]);
        assert_eq!(
            read(&with_vendor).map(|log| (log.algorithms.len(), log.events)),
            Ok((2, Vec::new())),
            "a vendor's information is passed over"
        );
    }

    /// Each way a first event is not the Spec ID event of a crypto-agile
    /// log, and each way an event's digests are not of the algorithms it
    /// lists, is refused saying where and what.
    /// Technique: partition. Oracle: specification.
    #[test]
    fn what_is_no_crypto_agile_log_is_refused_saying_where() {
        let not_first = Err(Error::Malformed {
            at: 0,
            what: "the first event is not the Spec ID event of a crypto-agile log",
        });
        assert_eq!(
            read(&first_event(1, NO_ACTION, SIGNATURE, &BANKS, &[])),
            not_first
        );
        assert_eq!(read(&first_event(0, 8, SIGNATURE, &BANKS, &[])), not_first);
        assert_eq!(
            read(&first_event(
                0,
                NO_ACTION,
                b"Spec ID Event02\0",
                &BANKS,
                &[]
            )),
            not_first,
            "the SHA-1 form's Spec ID event"
        );
        let mut short = vec![0; 4];
        short.extend(NO_ACTION.to_le_bytes());
        short.extend([0; 20]);
        short.extend(4u32.to_le_bytes());
        short.extend(b"Spec");
        assert_eq!(
            read(&short),
            not_first,
            "a first event shorter than a signature"
        );
        assert_eq!(
            read(&header(&[(SHA1, 20), (SHA1, 20)])),
            Err(Error::Malformed {
                at: 64,
                what: "an algorithm is listed twice"
            })
        );
        assert_eq!(
            read(&header(&[(SHA256_ALGORITHM, 20)])),
            Err(Error::Malformed {
                at: 60,
                what: "SHA-256 is listed with a digest size other than 32"
            })
        );
        let mut trailing = header(&BANKS);
        trailing[28..32].copy_from_slice(&count(38));
        trailing.push(0);
        assert_eq!(
            read(&trailing),
            Err(Error::Malformed {
                at: 69,
                what: "bytes follow the Spec ID event's vendor information"
            })
        );
        let three = [
            header(&BANKS),
            event(
                0,
                1,
                &[
                    (SHA1, &[0; 20]),
                    (SHA256_ALGORITHM, &[0; 32]),
                    (SHA1, &[0; 20]),
                ],
                b"",
            ),
        ]
        .concat();
        assert_eq!(
            read(&three),
            Err(Error::Digests {
                at: 77,
                count: 3,
                listed: 2
            })
        );
        let unknown = [header(&BANKS), event(0, 1, &[(0x0012, &[0; 32])], b"")].concat();
        assert_eq!(
            read(&unknown),
            Err(Error::UnknownAlgorithm {
                at: 81,
                algorithm: 0x0012
            })
        );
        let twice = [
            header(&BANKS),
            event(0, 1, &[(SHA1, &[0; 20]), (SHA1, &[0; 20])], b""),
        ]
        .concat();
        assert_eq!(
            read(&twice),
            Err(Error::Malformed {
                at: 103,
                what: "an event gives one algorithm's digest twice"
            })
        );
    }

    /// A Spec ID event of more algorithms than the registry has hashes, twice
    /// over, is refused where it says their number; sixteen are read.
    /// Technique: boundary value analysis. Oracle: the reader's bound.
    #[test]
    fn a_spec_id_event_of_more_than_sixteen_algorithms_is_refused() {
        // Identifiers no registered hash has, SHA-256's among them nowhere.
        let many: Vec<(u16, u16)> = (0x100..0x111).map(|identifier| (identifier, 0)).collect();
        assert_eq!(
            read(&header(&many)),
            Err(Error::Malformed {
                at: 56,
                what: "the Spec ID event lists more algorithms than the TCG's registry has hashes"
            })
        );
        let sixteen: Vec<(u16, u16)> = (0x100..0x10f)
            .map(|identifier| (identifier, 0))
            .chain([(SHA256_ALGORITHM, 32)])
            .collect();
        assert_eq!(
            read(&header(&sixteen)).map(|log| log.algorithms.len()),
            Ok(16)
        );
    }

    /// Each refusal says its place and its cause in words.
    /// Technique: partition. Oracle: specification.
    #[test]
    fn every_refusal_says_where_and_what() {
        assert_eq!(
            Error::Ended {
                at: 12,
                what: "an event's data"
            }
            .to_string(),
            "cut short at byte 12: an event's data runs past the end"
        );
        assert_eq!(
            Error::Malformed {
                at: 64,
                what: "an algorithm is listed twice"
            }
            .to_string(),
            "not as the TCG PC Client profile lays it out: at byte 64, an algorithm is listed twice"
        );
        assert_eq!(
            Error::UnknownAlgorithm {
                at: 81,
                algorithm: 0x0012
            }
            .to_string(),
            "at byte 81, an event gives a digest of algorithm 0x0012, which the Spec ID event does not list"
        );
        assert_eq!(
            Error::Digests {
                at: 77,
                count: 3,
                listed: 2
            }
            .to_string(),
            "at byte 77, an event gives 3 digests, and the Spec ID event lists 2 algorithms"
        );
    }

    /// A log cut at any byte is refused as cut short, except where the cut
    /// falls at an event's end, where it reads as the events before it.
    /// Technique: boundary. Oracle: specification.
    #[test]
    fn a_log_cut_at_any_byte_is_refused_but_at_an_event_s_end() {
        let parts = [
            header(&BANKS),
            event(
                0,
                1,
                &[(SHA1, &[1; 20]), (SHA256_ALGORITHM, &[2; 32])],
                b"code",
            ),
            event(7, SEPARATOR, &[(SHA256_ALGORITHM, &[3; 32])], &[0; 4]),
            event(4, NO_ACTION, &[], b"x"),
        ];
        let mut ends = Vec::new();
        let mut end = 0;
        for part in &parts {
            end += part.len();
            ends.push(end);
        }
        let log = parts.concat();
        for cut in 0..=log.len() {
            match (read(&log[..cut]), ends.iter().position(|&end| end == cut)) {
                (Ok(read), Some(after)) => assert_eq!(read.events.len(), after, "cut at {cut}"),
                (Err(Error::Ended { .. }), None) => {}
                (answer, _) => panic!("cut at {cut}: {answer:?}"),
            }
        }
    }

    /// A PCR replays to the SHA-256 of each of its events extended in the
    /// log's order; a [`NO_ACTION`] event and another PCR's event change
    /// nothing; a PCR no event names is noughts.
    /// Technique: partition. Oracle: specification.
    #[test]
    fn a_pcr_replays_to_its_events_extended_in_order_but_those_of_no_action() {
        let log = log_of(&[
            extended(7, VARIABLE_DRIVER_CONFIGURATION, [1; 32], b"db"),
            extended(7, NO_ACTION, [9; 32], b"ignored"),
            extended(1, 1, [8; 32], b"another PCR's"),
            extended(7, SEPARATOR, [2; 32], &[0; 4]),
        ]);
        assert_eq!(
            replay(&log, 7),
            Some(extend(extend([0; 32], [1; 32]), [2; 32]))
        );
        assert_eq!(replay(&log, 1), Some(extend([0; 32], [8; 32])));
        assert_eq!(replay(&log, 3), Some([0; 32]));
    }

    /// PCR 0 starts at the locality the startup locality's event gives, as
    /// its last byte; an event of the startup locality in another PCR, of
    /// another type or of another length starts nothing.
    /// Technique: partition. Oracle: specification.
    #[test]
    fn pcr_0_starts_at_the_locality_its_startup_event_gives() {
        let locality = [&b"StartupLocality\0"[..], &[3]].concat();
        let mut started = [0; 32];
        started[31] = 3;
        let log = log_of(&[
            Event {
                pcr: 0,
                kind: NO_ACTION,
                sha256: None,
                data: locality.clone(),
            },
            extended(0, 8, [1; 32], b"the firmware"),
        ]);
        assert_eq!(replay(&log, 0), Some(extend(started, [1; 32])));
        let elsewhere = log_of(&[
            extended(1, NO_ACTION, [7; 32], &locality),
            extended(0, NO_ACTION, [7; 32], &[&locality[..], &[4]].concat()),
            extended(0, 8, [1; 32], &locality),
        ]);
        assert_eq!(replay(&elsewhere, 0), Some(extend([0; 32], [1; 32])));
        assert_eq!(replay(&elsewhere, 1), Some([0; 32]));
    }

    /// An event extended into a PCR without a SHA-256 digest leaves that
    /// PCR's replay unanswered, and no other PCR's.
    /// Technique: partition. Oracle: specification.
    #[test]
    fn an_event_without_a_sha256_digest_leaves_its_pcr_unreplayed() {
        let log = log_of(&[
            Event {
                pcr: 7,
                kind: SEPARATOR,
                sha256: None,
                data: vec![0; 4],
            },
            Event {
                pcr: 4,
                kind: NO_ACTION,
                sha256: None,
                data: Vec::new(),
            },
            extended(4, 1, [1; 32], b""),
        ]);
        assert_eq!(replay(&log, 7), None);
        assert_eq!(replay(&log, 4), Some(extend([0; 32], [1; 32])));
    }

    /// A digest that fails ends the replay with its error; a PCR with
    /// nothing to extend asks no digest and is its first value.
    /// Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_digest_that_fails_ends_the_replay_with_its_error() {
        let log = log_of(&[extended(7, SEPARATOR, [2; 32], &[0; 4])]);
        let failing = |_: &[u8]| Err::<[u8; 32], _>("no digest");
        assert_eq!(log.replayed(7, failing), Err("no digest"));
        assert_eq!(log.replayed(3, failing), Ok(Some([0; 32])));
    }

    /// A `UEFI_VARIABLE_DATA` as the profile lays it out (section 10.4.4).
    fn variable(vendor: [u8; 16], units: u64, name: &[u16], size: u64, data: &[u8]) -> Vec<u8> {
        let mut variable = vendor.to_vec();
        variable.extend(units.to_le_bytes());
        variable.extend(size.to_le_bytes());
        variable.extend(name.iter().flat_map(|unit| unit.to_le_bytes()));
        variable.extend(data);
        variable
    }

    /// An authority's variable is read as UEFI lays it out: `db` under
    /// `EFI_IMAGE_SECURITY_DATABASE_GUID`, and the entry it holds.
    /// Technique: partition. Oracle: specification.
    #[test]
    fn a_variable_is_read_as_its_vendor_name_and_data() {
        let name: Vec<u16> = "db".encode_utf16().collect();
        let read =
            Variable::read(&variable(DATABASE_GUID, 2, &name, 5, b"entry")).expect("a variable");
        assert_eq!(read.vendor.written(), DATABASE_VENDOR);
        assert_eq!(
            read,
            Variable {
                vendor: Guid::stored(DATABASE_GUID),
                name: "db".to_owned(),
                data: b"entry".to_vec()
            }
        );
    }

    /// Each way bytes are no variable is refused saying where and what:
    /// cut in each field, a name longer than any input, a name that is no
    /// UTF-16, and bytes after the data.
    /// Technique: partition, boundary. Oracle: specification.
    #[test]
    fn what_is_no_variable_is_refused_saying_where() {
        let name: Vec<u16> = "db".encode_utf16().collect();
        let whole = variable(DATABASE_GUID, 2, &name, 5, b"entry");
        let ended = |at: usize, what: &'static str| Err(Error::Ended { at, what });
        assert_eq!(
            Variable::read(&whole[..10]),
            ended(0, "the variable's GUID")
        );
        assert_eq!(
            Variable::read(&whole[..20]),
            ended(16, "the length of the variable's name")
        );
        assert_eq!(
            Variable::read(&whole[..30]),
            ended(24, "the length of the variable's data")
        );
        assert_eq!(
            Variable::read(&whole[..35]),
            ended(32, "the variable's name")
        );
        assert_eq!(
            Variable::read(&variable(DATABASE_GUID, u64::MAX, &name, 5, b"entry")),
            ended(32, "the variable's name"),
            "a name of more units than any input holds"
        );
        assert_eq!(
            Variable::read(&variable(DATABASE_GUID, 2, &name, u64::MAX, b"entry")),
            ended(36, "the variable's data")
        );
        assert_eq!(
            Variable::read(&variable(DATABASE_GUID, 2, &[0xd800, 0x0062], 5, b"entry")),
            Err(Error::Malformed {
                at: 32,
                what: "the variable's name is not UTF-16"
            }),
            "an unpaired surrogate"
        );
        let mut trailing = whole;
        trailing.push(0);
        assert_eq!(
            Variable::read(&trailing),
            Err(Error::Malformed {
                at: 41,
                what: "bytes follow the variable's data"
            })
        );
    }

    /// Any event: its PCR, its type, its data, with or without a SHA-256
    /// digest.
    fn any_event() -> impl Strategy<Value = Event> {
        (
            any::<u32>(),
            any::<u32>(),
            proptest::option::of(any::<[u8; 32]>()),
            proptest::collection::vec(any::<u8>(), 0..48),
        )
            .prop_map(|(pcr, kind, sha256, data)| Event {
                pcr,
                kind,
                sha256,
                data,
            })
    }

    /// An event of one of the first three PCRs, extended or not, with its
    /// SHA-256 digest.
    fn any_extended_event() -> impl Strategy<Value = Event> {
        (
            0u32..3,
            prop_oneof![
                Just(NO_ACTION),
                Just(SEPARATOR),
                Just(VARIABLE_AUTHORITY),
                any::<u32>()
            ],
            any::<[u8; 32]>(),
        )
            .prop_map(|(pcr, kind, digest)| extended(pcr, kind, digest, b"measured"))
    }

    proptest! {
        /// Any events written as the profile lays them out are read back
        /// as themselves.
        /// Technique: property. Oracle: relation.
        #[test]
        fn events_written_are_read_back_as_they_were(
            events in proptest::collection::vec(any_event(), 0..8),
        ) {
            prop_assert_eq!(log_of(&events).events, events);
        }

        /// A PCR's replay is the fold of TPM extends over its events in
        /// order, those of no action left out.
        /// Technique: property. Oracle: specification.
        #[test]
        fn a_replay_is_the_fold_of_the_extends(
            events in proptest::collection::vec(any_extended_event(), 0..12),
        ) {
            let log = log_of(&events);
            for pcr in 0..3 {
                let folded = events
                    .iter()
                    .filter(|event| event.pcr == pcr && event.kind != NO_ACTION)
                    .fold([0; 32], |value, event| {
                        extend(value, event.sha256.expect("every event has its digest"))
                    });
                prop_assert_eq!(replay(&log, pcr), Some(folded));
            }
        }

        /// Any variable written as the profile lays it out is read back as
        /// itself.
        /// Technique: property. Oracle: relation.
        #[test]
        fn a_variable_written_is_read_back_as_it_was(
            vendor in any::<[u8; 16]>(),
            name in any::<String>(),
            data in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            let units: Vec<u16> = name.encode_utf16().collect();
            let written = variable(
                vendor,
                u64::try_from(units.len()).expect("a short name"),
                &units,
                u64::try_from(data.len()).expect("short data"),
                &data,
            );
            prop_assert_eq!(
                Variable::read(&written),
                Ok(Variable { vendor: Guid::stored(vendor), name, data })
            );
        }

        /// Whatever follows a Spec ID event is read or refused, never a
        /// panic, and what is read holds no more data than the input.
        /// Technique: property. Oracle: invariant.
        #[test]
        fn whatever_follows_a_header_is_read_within_its_bytes_or_refused(
            tail in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let input = [header(&BANKS), tail].concat();
            if let Ok(log) = read(&input) {
                let data: usize = log.events.iter().map(|event| event.data.len()).sum();
                prop_assert!(data <= input.len());
            }
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A log replayed: the PCRs its events yield in the SHA-256 bank, and the
//! log held to the values a TPM reads.
//!
//! **The fold.** A PCR is reset when the platform starts, and changes only
//! by an extend, `PCRnew = H(PCRold || digest)` ([`atomos_image::pcr::extend`],
//! TPM 2.0 Library Specification Part 1, version 185, clause 14.2). The firmware extends
//! each event's digest of each bank into its PCR and records the event in
//! the same order (PFP section 10.3, step 3), so the log's events of one
//! PCR, folded from its reset value, give the value the TPM holds -- as
//! long as nothing extended the PCR without recording it. An
//! `EV_NO_ACTION` event extends nothing (PFP section 10.4.5).
//!
//! **The reset values.** TPM 2.0 Part 1, clause 14.1, leaves them to the
//! platform; the PC Client Platform TPM Profile (version 1.07, section
//! 4.7.2, table 15) sets them, and PFP sections 3.3.4 and 10.4.5.3 say how a
//! log shows PCR 0's: every PCR the PFP allots in its table 1 -- 0 to 16,
//! and 23 -- starts as noughts, but PCR 0, which starts as the locality the
//! TPM was started from, its last byte that number, where the log carries a
//! Startup Locality event before anything extends PCR 0. The PCRs 17 to 22
//! start as all ones and belong to a dynamic root of trust, no firmware
//! log's: an event there is refused, as is any number above 23.
//!
//! **What a replay cannot say.** A PCR is a hash chain, and the value a
//! TPM reads names no event: where the replay of a PCR and the TPM's value
//! differ, the error names the PCR and the last of its events in the log,
//! after which the two are known to differ, never the event that was
//! changed. What can be named is an event whose recorded digest is not the
//! digest of its own data, where the PFP says the digest is of the data
//! ([`Log::verify`]): there the log and the firmware first part, and that
//! event is named.

use atomos_cryptography::digest::{Standard, standard};
use atomos_image::pcr::{SHA256_BANK, extend};

use super::{Event, Kind, Log, variable};

/// How many PCRs a PC client's TPM has (PFP table 1): 0 to 23.
pub const PCRS: usize = 24;

/// The signature of the Startup Locality event, `StartupLocality` and its
/// nought (PFP table 42).
pub const STARTUP_LOCALITY: [u8; 16] = *b"StartupLocality\0";

/// Why a log yields no values of its SHA-256 bank.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The log declares no SHA-256 bank, or one of digests of another size
    /// than 32 bytes.
    #[error("the log declares no SHA-256 bank of 32-byte digests, so it yields no value of one")]
    NoBank,
    /// An event that extends a PCR carries no digest of the SHA-256 bank.
    #[error("event {event} extends PCR {pcr} and carries no SHA-256 digest of what it measured")]
    Unmeasured {
        /// The event's index among the log's events.
        event: usize,
        /// The PCR.
        pcr: u32,
    },
    /// An event extends a PCR the PFP allots no firmware.
    #[error(
        "event {event} extends PCR {pcr}, which the PFP allots no firmware (0 to 16 and 23, its \
         table 1)"
    )]
    Unallotted {
        /// The event's index among the log's events.
        event: usize,
        /// The PCR.
        pcr: u32,
    },
    /// A Startup Locality event comes after something extended PCR 0, after
    /// another, or says a locality the PFP does not define.
    #[error(
        "event {event} is a Startup Locality event after PCR 0 was extended or its locality said, \
         or of a locality other than 0, 3 or 4 (PFP section 10.4.5.3)"
    )]
    Locality {
        /// The event's index among the log's events.
        event: usize,
    },
}

/// Where a log and the values a TPM read part.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Disagreement {
    /// The log yields no values to hold to the TPM's.
    #[error(transparent)]
    Unreplayable(#[from] Error),
    /// An event's SHA-256 digest is not the digest of its own data, where
    /// the PFP says it is.
    #[error(
        "event {event} ({kind}) records a SHA-256 digest that is not its data's: the log says \
         another thing than was measured"
    )]
    Digest {
        /// The event's index among the log's events.
        event: usize,
        /// Its type's label.
        kind: &'static str,
    },
    /// A PCR the TPM read holds another value than the log yields.
    #[error(
        "PCR {pcr} reads {read} and the log yields {replayed}, after {}",
        last.map_or("no event of it".to_owned(), |event| format!("its last event, {event}"))
    )]
    Value {
        /// The PCR.
        pcr: u32,
        /// What the TPM read, as hexadecimal.
        read: String,
        /// What the log yields, as hexadecimal.
        replayed: String,
        /// The index of the last event that extends it, where one does.
        last: Option<usize>,
    },
    /// A value was read of a PCR no firmware log speaks for.
    #[error("PCR {pcr} is not one the PFP allots the firmware, and the log says nothing of it")]
    Unallotted {
        /// The PCR.
        pcr: u32,
    },
}

/// What an event extends: a PCR, by its index in [`Pcrs`], with a digest of
/// the SHA-256 bank.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Extension {
    /// The PCR's index.
    pub(super) pcr: usize,
    /// The digest.
    pub(super) digest: [u8; 32],
}

/// The values of the SHA-256 bank a log yields, and for each PCR its last
/// event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pcrs {
    values: [[u8; 32]; PCRS],
    last: [Option<usize>; PCRS],
}

impl Pcrs {
    /// The value the log yields for `pcr`, where the PFP allots it.
    #[must_use]
    pub fn value(&self, pcr: u32) -> Option<[u8; 32]> {
        allotted(pcr).map(|index| self.values[index])
    }

    /// The index of the last event that extends `pcr`, where one does.
    #[must_use]
    pub fn last(&self, pcr: u32) -> Option<usize> {
        allotted(pcr).and_then(|index| self.last[index])
    }
}

/// A log held to the values a TPM read ([`Log::verify`]): what a prediction
/// is made from, so that none is made from a log the TPM never confirmed --
/// one whose firmware extended a PCR without recording it, or one forged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified<'a> {
    /// The log.
    pub(super) log: &'a Log,
    /// What it yields.
    pub(super) pcrs: Pcrs,
    /// What each of its events extends.
    pub(super) extensions: Vec<Option<Extension>>,
    /// Whether the TPM's value of each PCR was held to it.
    pub(super) held: [bool; PCRS],
}

impl<'a> Verified<'a> {
    /// The log.
    #[must_use]
    pub fn log(&self) -> &'a Log {
        self.log
    }

    /// The values it yields, which the TPM read wherever [`Self::held`].
    #[must_use]
    pub fn pcrs(&self) -> &Pcrs {
        &self.pcrs
    }

    /// Whether the TPM's value of `pcr` was read and held to the log.
    #[must_use]
    pub fn held(&self, pcr: u32) -> bool {
        allotted(pcr).is_some_and(|index| self.held[index])
    }
}

/// `pcr` as an index of [`Pcrs`], where the PFP allots it (its table 1).
fn allotted(pcr: u32) -> Option<usize> {
    usize::try_from(pcr)
        .ok()
        .filter(|index| *index <= 16 || *index == 23)
}

/// The locality a Startup Locality event, `data`, says, where it is one.
fn startup_locality(data: &[u8]) -> Option<u8> {
    match data {
        [signature @ .., locality] if signature == STARTUP_LOCALITY => Some(*locality),
        _ => None,
    }
}

/// Whether the PFP says an event of `kind` records the digest of its own
/// data (table 27) -- of those a replay of PCR 7 meets: a variable's value,
/// the entry of db that verified an image, an action and the separator.
/// The separator's error form, whose digest is of the value 1 and whose
/// data is the firmware's to choose (PFP section 3.3.2), is not held, nor
/// is the PFP 1.05 form of an authority, whose digest is of the entry
/// alone (table 27's note).
fn measures_its_data(event: &Event) -> bool {
    match event.kind {
        Kind::VariableDriverConfiguration | Kind::EfiAction => true,
        Kind::Separator => matches!(&event.data[..], [0, 0, 0, 0] | [0xff, 0xff, 0xff, 0xff]),
        _ => false,
    }
}

/// Whether `event`'s SHA-256 digest, `digest`, is what the PFP says it is
/// of: its data's, or, for an authority, its data's or its entry's.
fn digest_holds(event: &Event, digest: &[u8]) -> bool {
    if event.kind == Kind::VariableAuthority {
        return digest == standard(Standard::TcgPcClientEvent, &event.data)
            || variable::read(&event.data)
                .is_ok_and(|entry| digest == standard(Standard::TcgPcClientEvent, &entry.data));
    }
    !measures_its_data(event) || digest == standard(Standard::TcgPcClientEvent, &event.data)
}

impl Log {
    /// What each event extends, by the log's order; nothing for an
    /// `EV_NO_ACTION`.
    ///
    /// # Errors
    ///
    /// As [`Self::replay`], but for the Startup Locality event.
    pub(super) fn extensions(&self) -> Result<Vec<Option<Extension>>, Error> {
        if !self
            .specification
            .algorithms
            .iter()
            .any(|algorithm| algorithm.id == SHA256_BANK && algorithm.size == 32)
        {
            return Err(Error::NoBank);
        }
        self.events
            .iter()
            .enumerate()
            .map(|(index, event)| {
                if event.kind == Kind::NoAction {
                    return Ok(None);
                }
                let pcr = allotted(event.pcr).ok_or(Error::Unallotted {
                    event: index,
                    pcr: event.pcr,
                })?;
                event
                    .digest(SHA256_BANK)
                    .and_then(|digest| digest.try_into().ok())
                    .map(|digest| Some(Extension { pcr, digest }))
                    .ok_or(Error::Unmeasured {
                        event: index,
                        pcr: event.pcr,
                    })
            })
            .collect()
    }

    /// The values its events yield in the SHA-256 bank: every PCR the PFP
    /// allots, from its reset value, each event's SHA-256 digest extended
    /// into its PCR in the log's order.
    ///
    /// # Errors
    ///
    /// [`Error`], naming the event, for a log that declares no
    /// SHA-256 bank of 32-byte digests, an event that extends a PCR with no
    /// digest of it or a PCR the PFP allots no firmware, and a Startup
    /// Locality event out of its place.
    pub fn replay(&self) -> Result<Pcrs, Error> {
        self.folded(&self.extensions()?)
    }

    /// The values `extensions`, this log's, yield (as [`Self::replay`]).
    fn folded(&self, extensions: &[Option<Extension>]) -> Result<Pcrs, Error> {
        let mut pcrs = Pcrs {
            values: [[0; 32]; PCRS],
            last: [None; PCRS],
        };
        let mut locality_said = false;
        for (index, (event, extension)) in self
            .events
            .iter()
            .zip(extensions.iter().copied())
            .enumerate()
        {
            let Some(Extension { pcr, digest }) = extension else {
                if let Some(locality) = startup_locality(&event.data) {
                    if locality_said || pcrs.last[0].is_some() || !matches!(locality, 0 | 3 | 4) {
                        return Err(Error::Locality { event: index });
                    }
                    locality_said = true;
                    pcrs.values[0][31] = locality;
                }
                continue;
            };
            pcrs.values[pcr] = extend(&pcrs.values[pcr], &digest);
            pcrs.last[pcr] = Some(index);
        }
        Ok(pcrs)
    }

    /// The log held to `read`, the values of the SHA-256 bank a TPM read,
    /// each with its PCR: every event of a PCR read whose digest the PFP
    /// says is of its data records its data's, and every PCR read holds
    /// what the log yields. The log as verified, where it holds: what a
    /// prediction is made from.
    ///
    /// # Errors
    ///
    /// [`Disagreement::Digest`], naming the first event of a PCR read whose
    /// digest is not its data's, then [`Disagreement::Value`] for the PCR read that
    /// differs whose last event comes first in the log (a PCR of no event
    /// before all), and [`Disagreement::Unallotted`] for a value read of a
    /// PCR the PFP allots no firmware; [`Disagreement::Unreplayable`] for a
    /// log that yields no values.
    pub fn verify(&self, read: &[(u32, [u8; 32])]) -> Result<Verified<'_>, Disagreement> {
        let extensions = self.extensions()?;
        let pcrs = self.folded(&extensions)?;
        for (index, event) in self.events.iter().enumerate() {
            if let Some(digest) = event.digest(SHA256_BANK)
                && read.iter().any(|(pcr, _)| *pcr == event.pcr)
                && !digest_holds(event, digest)
            {
                return Err(Disagreement::Digest {
                    event: index,
                    kind: event.kind.word(),
                });
            }
        }
        let mut parted: Option<(Option<usize>, Disagreement)> = None;
        let mut held = [false; PCRS];
        for (pcr, value) in read {
            let index = allotted(*pcr).ok_or(Disagreement::Unallotted { pcr: *pcr })?;
            held[index] = true;
            let replayed = pcrs.values[index];
            if replayed == *value {
                continue;
            }
            let last = pcrs.last(*pcr);
            if parted.as_ref().is_none_or(|(earliest, _)| last < *earliest) {
                parted = Some((
                    last,
                    Disagreement::Value {
                        pcr: *pcr,
                        read: atomos_hexadecimal::encode(value),
                        replayed: atomos_hexadecimal::encode(replayed),
                        last,
                    },
                ));
            }
        }
        if let Some((_, disagreement)) = parted {
            return Err(disagreement);
        }
        Ok(Verified {
            log: self,
            pcrs,
            extensions,
            held,
        })
    }
}

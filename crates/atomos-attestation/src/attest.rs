// SPDX-License-Identifier: Apache-2.0

//! What a TPM attests, as it signs it: `TPMS_ATTEST` (TPM 2.0 Part 2,
//! §10.12.12), the structure `TPM2_Quote`, `TPM2_Certify` and
//! `TPM2_GetSessionAuditDigest` hand back inside a `TPM2B_ATTEST`, and the
//! `TPMT_SIGNATURE` over it (§11.3.4) -- read strictly by the one reader
//! atomos has (the coordinator's ruling coretech-r3), so that a verifier
//! and the machine read the same fields the same way.
//!
//! **What the reader holds before anything else reads the structure** (the
//! device identity, as proposed for M18.4): `magic` is `TPM_GENERATED_VALUE` --
//! a restricted key signs any digest the TPM hashed itself, and the magic is
//! what tells an attestation from a structure forged from other data --, and
//! the type is one of the three atomos asks for, each with the fields its union
//! selects. Which signer, which qualifying data and which PCR selection were
//! expected is the verifier's to hold ([`Attest`]'s fields; 03-attestation1
//! completes those checks), and the signature is checked over the bytes as they
//! were signed ([`Signature::verifies`]), never as they are read back.

use atomos_cryptography::public_key;

use crate::marshal::{Malformed, Reader};
use crate::public::{ECDSA, LARGEST_DIGEST, Public};

/// `TPM_GENERATED_VALUE`: the first four bytes of every structure the TPM
/// itself makes and signs.
pub const GENERATED: u32 = 0xff54_4347;

/// `TPM_ST_ATTEST_SESSION_AUDIT`.
pub const SESSION_AUDIT: u16 = 0x8016;
/// `TPM_ST_ATTEST_CERTIFY`.
pub const CERTIFY: u16 = 0x8017;
/// `TPM_ST_ATTEST_QUOTE`.
pub const QUOTE: u16 = 0x8018;

/// The largest Name, in bytes: a digest's identifier and SHA-512's digest.
const LARGEST_NAME: usize = 2 + LARGEST_DIGEST;

/// The most PCR banks a selection names: the PC Client profile's
/// `HASH_COUNT` and more.
const LARGEST_SELECTIONS: u32 = 16;

/// The largest bitmap of PCRs a bank's selection holds, in bytes
/// (`PCR_SELECT_MAX`).
const LARGEST_BITMAP: u8 = 4;

/// The largest `TPMS_ATTEST`, in bytes (`sizeof(TPMS_ATTEST)` on the PC
/// Client profile is below it).
pub const LARGEST: usize = 1024;

/// The PCRs a quote selects in one bank (`TPMS_PCR_SELECTION`, Part 2,
/// §10.6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcrSelection {
    /// The bank, by its digest's identifier.
    pub hash: u16,
    /// The bitmap: PCR `n` is bit `n % 8` of byte `n / 8`.
    pub bitmap: Vec<u8>,
}

impl PcrSelection {
    /// The selection of `pcrs` in the bank of `hash`, its bitmap three bytes
    /// long, as a PC Client TPM of 24 PCRs writes it.
    ///
    /// # Panics
    ///
    /// Never: a PCR beyond 23 is left out.
    #[must_use]
    pub fn of(hash: u16, pcrs: &[u8]) -> Self {
        let mut bitmap = vec![0; 3];
        for &pcr in pcrs.iter().filter(|pcr| **pcr < 24) {
            bitmap[usize::from(pcr / 8)] |= 1 << (pcr % 8);
        }
        Self { hash, bitmap }
    }

    /// The PCRs it selects, lowest first.
    #[must_use]
    pub fn pcrs(&self) -> Vec<u16> {
        (0..self.bitmap.len() * 8)
            .filter(|bit| self.bitmap[bit / 8] & (1 << (bit % 8)) != 0)
            .filter_map(|bit| u16::try_from(bit).ok())
            .collect()
    }
}

/// What an attestation attests, by its type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attested {
    /// `TPMS_CERTIFY_INFO`: the object certified.
    Certify {
        /// Its Name.
        name: Vec<u8>,
        /// Its qualified Name: the digest of its hierarchy's chain of
        /// parents' Names and its own.
        qualified_name: Vec<u8>,
    },
    /// `TPMS_QUOTE_INFO`: the PCRs quoted.
    Quote {
        /// The banks and PCRs selected.
        selection: Vec<PcrSelection>,
        /// The digest of their values, in the selection's order, by the
        /// signing scheme's digest.
        digest: Vec<u8>,
    },
    /// `TPMS_SESSION_AUDIT_INFO`: a session's audit.
    SessionAudit {
        /// Whether every command the session audited was exclusive.
        exclusive: bool,
        /// The session's audit digest.
        digest: Vec<u8>,
    },
}

/// The TPM's clock as an attestation says it (`TPMS_CLOCK_INFO`, Part 2,
/// §10.11.1). Under a key outside the endorsement and the platform
/// hierarchies -- the storage hierarchy's, the null hierarchy's -- the reset
/// and restart counts are offset by a constant of the key's (Part 3, §18.1);
/// the clock never is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clock {
    /// Milliseconds the TPM has run since it was first started or its
    /// clock was set.
    pub clock: u64,
    /// How many times the TPM was reset.
    pub reset_count: u32,
    /// How many times it was restarted or resumed since.
    pub restart_count: u32,
    /// Whether the clock has not gone back since it was last reported.
    pub safe: bool,
}

/// An attestation (`TPMS_ATTEST`), read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attest {
    /// The qualified Name of the key that signed it.
    pub qualified_signer: Vec<u8>,
    /// The qualifying data the caller handed the TPM.
    pub extra_data: Vec<u8>,
    /// The TPM's clock.
    pub clock: Clock,
    /// The TPM's firmware version, offset under a key outside the
    /// endorsement and the platform hierarchies (Part 3, §18.1).
    pub firmware_version: u64,
    /// What it attests.
    pub attested: Attested,
}

impl Attest {
    /// The attestation of `bytes`, a `TPMS_ATTEST` and nothing after it.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for bytes that are none -- among them a magic that is
    /// not `TPM_GENERATED_VALUE` and a type other than a quote's, a
    /// certification's or a session audit's -- naming the first fault.
    pub fn read(bytes: &[u8]) -> Result<Self, Malformed> {
        let mut reader = Reader::new("TPMS_ATTEST", bytes);
        if bytes.len() > LARGEST {
            return Err(reader.fault(format!("{} bytes, more than {LARGEST}", bytes.len())));
        }
        let magic = reader.u32("its magic")?;
        if magic != GENERATED {
            return Err(reader.fault(format!(
                "its magic is {magic:#010x}, not TPM_GENERATED_VALUE: the TPM did not make it"
            )));
        }
        let kind = reader.u16("its type")?;
        if ![CERTIFY, QUOTE, SESSION_AUDIT].contains(&kind) {
            return Err(reader.fault(format!(
                "its type {kind:#06x} is none of a quote, a certification and a session audit"
            )));
        }
        let qualified_signer = reader.sized("its signer", LARGEST_NAME)?.to_vec();
        let extra_data = reader
            .sized("its qualifying data", LARGEST_DIGEST)?
            .to_vec();
        let clock = Clock {
            clock: reader.u64("its clock")?,
            reset_count: reader.u32("its reset count")?,
            restart_count: reader.u32("its restart count")?,
            safe: match reader.u8("its safe flag")? {
                0 => false,
                1 => true,
                other => return Err(reader.fault(format!("its safe flag is {other}"))),
            },
        };
        let firmware_version = reader.u64("its firmware version")?;
        let attested = match kind {
            CERTIFY => Attested::Certify {
                name: reader.sized("the certified Name", LARGEST_NAME)?.to_vec(),
                qualified_name: reader
                    .sized("the certified qualified Name", LARGEST_NAME)?
                    .to_vec(),
            },
            QUOTE => {
                let count = reader.u32("its count of banks")?;
                if count > LARGEST_SELECTIONS {
                    return Err(reader.fault(format!("{count} banks selected")));
                }
                let mut selection = Vec::new();
                for _ in 0..count {
                    let hash = reader.u16("a bank")?;
                    let size = reader.u8("a bitmap's size")?;
                    if size > LARGEST_BITMAP {
                        return Err(reader.fault(format!("a bitmap of {size} bytes")));
                    }
                    let bitmap = reader.take(usize::from(size), "a bitmap")?.to_vec();
                    selection.push(PcrSelection { hash, bitmap });
                }
                let digest = reader.sized("the PCRs' digest", LARGEST_DIGEST)?.to_vec();
                Attested::Quote { selection, digest }
            }
            _ => Attested::SessionAudit {
                exclusive: match reader.u8("its exclusive flag")? {
                    0 => false,
                    1 => true,
                    other => {
                        return Err(reader.fault(format!("its exclusive flag is {other}")));
                    }
                },
                digest: reader.sized("the audit digest", LARGEST_DIGEST)?.to_vec(),
            },
        };
        reader.end()?;
        Ok(Self {
            qualified_signer,
            extra_data,
            clock,
            firmware_version,
            attested,
        })
    }

    /// The attestation of `bytes`, a `TPM2B_ATTEST`, and the `TPMS_ATTEST`
    /// within it -- the bytes the TPM signed.
    ///
    /// # Errors
    ///
    /// As [`Self::read`]'s, and where its size is another.
    pub fn read_sized(bytes: &[u8]) -> Result<(Self, &[u8]), Malformed> {
        let mut reader = Reader::new("TPM2B_ATTEST", bytes);
        let inner = reader.sized("its attestation", LARGEST)?;
        reader.end()?;
        Ok((Self::read(inner)?, inner))
    }
}

/// A signature of the TPM's (`TPMT_SIGNATURE`): ECDSA, the one scheme of
/// atomos's attestation keys (the device identity, as proposed for M18.4;
/// EX-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// The digest it signs, by the TCG's identifier.
    pub hash: u16,
    /// Its `r`, big-endian.
    pub r: Vec<u8>,
    /// Its `s`, big-endian.
    pub s: Vec<u8>,
}

/// `fixedTPM`, `restricted` and `sign` (TPM 2.0 Part 2, §8.3): what a key
/// that signs attestations is.
const ATTESTING: u32 = (1 << 1) | (1 << 16) | (1 << 18);

/// `decrypt`, which no attestation key is.
const DECRYPT: u32 = 1 << 17;

/// The largest integer of an ECDSA signature, in bytes: P-521's.
const LARGEST_INTEGER: usize = 66;

impl Signature {
    /// The signature of `bytes`, a `TPMT_SIGNATURE` of ECDSA and nothing
    /// after it.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for bytes that are none, among them a signature of
    /// another scheme.
    pub fn read(bytes: &[u8]) -> Result<Self, Malformed> {
        let mut reader = Reader::new("TPMT_SIGNATURE", bytes);
        let scheme = reader.u16("its scheme")?;
        if scheme != ECDSA {
            return Err(reader.fault(format!(
                "its scheme {scheme:#06x} is not ECDSA, which atomos's attestation keys sign by"
            )));
        }
        let hash = reader.u16("its digest")?;
        let r = reader.sized("its r", LARGEST_INTEGER)?.to_vec();
        let s = reader.sized("its s", LARGEST_INTEGER)?.to_vec();
        reader.end()?;
        Ok(Self { hash, r, s })
    }

    /// Whether it is `signer`'s ECDSA signature over `bytes` -- the bytes of
    /// a `TPMS_ATTEST` as the TPM handed them over --, by the digest of the
    /// signer's curve's strength, which atomos's keys sign with and which
    /// the signature must name. A signature of a signer that is no ECC key
    /// on P-256 or P-384 is no signature of atomos's, and neither is one of
    /// a signer that is no restricted signing key of a TPM's own
    /// (`fixedTPM`, `restricted`, `sign`, not `decrypt`): an unrestricted
    /// key signs any digest it is handed, a `TPMS_ATTEST` forged with the
    /// magic among them (CVE-2024-29038's class), and only a restricted
    /// key's signature says the TPM made the bytes.
    #[must_use]
    pub fn verifies(&self, signer: &Public, bytes: &[u8]) -> bool {
        if signer.attributes & ATTESTING != ATTESTING || signer.attributes & DECRYPT != 0 {
            return false;
        }
        let Some((curve, _, _)) = signer.point() else {
            return false;
        };
        let strength = match curve {
            public_key::Curve::P256 => 0x000B,
            public_key::Curve::P384 => 0x000C,
        };
        if self.hash != strength {
            return false;
        }
        let (Ok(key), Ok(der)) = (
            signer.subject_public_key_info(),
            public_key::ecdsa_signature(&self.r, &self.s),
        ) else {
            return false;
        };
        public_key::ecdsa_verified(curve, &key, bytes, &der).unwrap_or(false)
    }
}

// SPDX-License-Identifier: Apache-2.0

//! What atomos Setup read of the machine it admits, and proved by its
//! TPM's quote: the device's part of an admission made at installation
//! (roadmap M8.14, as decision 0379 makes it an act of the register).
//!
//! | Line | What it says |
//! | --- | --- |
//! | `machine-id` | the machine's ID, whole: 32 lowercase hexadecimal digits |
//! | `endorsement` | `certified`, then a `certificate` line for each of the endorsement key's certificate and its chain, leaf first, as read from the TPM; or `unverified`, where the TPM has no certificate and the admission acknowledges it (Q-484) |
//! | `srk` | the storage root key's persistent handle, eight hexadecimal digits, and its public area in base64: the key every session is salted by |
//! | `lak` | the attestation key's public area, in base64 |
//! | `under` | the identity id of the administrator's key that signs the act: the list's entry it acts under |
//! | `escrow` | the SHA-256 of the machine's escrow |
//! | `unlock` | the fingerprint of the vault's unlock key |
//! | `quote` | Setup's `TPM2_Quote` by the attestation key, its `TPMS_ATTEST` in base64 |
//! | `quote-signature` | its signature, the `TPMT_SIGNATURE` in base64 |
//!
//! The quote's `qualifyingData` is the digest, framed in the domain
//! [`crate::act::QUOTED`], of the act's statement written without its two
//! quote lines ([`crate::act::Act::quoted`]): every
//! field above it, the act's project, kind, id and subject, the subject's
//! identity, its name, place, role, the register's checkpoint it was made
//! against, and the keys bound to it -- so that no line of the act can be
//! changed without the quote's TPM disowning it. The act carries no time:
//! Setup's clock is not trusted, and the TPM's clock in the quote orders
//! acts.

use std::fmt::Write as _;

use atomos_cryptography::base64;

use crate::identity::Id;

/// The most certificates of the endorsement key's chain an act carries.
pub const CHAIN: usize = 4;

/// The most bytes of one certificate, of a public area, of a quote or of
/// its signature.
pub const PART: usize = 4096;

/// How the endorsement key the admission names was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endorsement {
    /// With its certificate and the chain above it, DER, leaf first.
    Certified(Vec<Vec<u8>>),
    /// With no certificate: admitted under its acknowledgement (Q-484).
    Unverified,
}

/// The device's part of an admission made in atomos Setup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// The machine's ID, whole.
    pub machine: [u8; 16],
    /// Its endorsement key's certificates.
    pub endorsement: Endorsement,
    /// The storage root key's persistent handle.
    pub handle: u32,
    /// The storage root key's public area.
    pub storage: Vec<u8>,
    /// The attestation key's public area.
    pub attestation: Vec<u8>,
    /// The identity id of the administrator's key that signs the act.
    pub under: Id,
    /// The SHA-256 of the machine's escrow.
    pub escrow: [u8; 32],
    /// The fingerprint of the vault's unlock key.
    pub unlock: [u8; 32],
    /// Setup's quote: the `TPMS_ATTEST` the attestation key signed.
    pub quote: Vec<u8>,
    /// The quote's `TPMT_SIGNATURE`.
    pub signature: Vec<u8>,
}

impl Device {
    /// Its lines before the quote's, as an act writes them.
    pub(crate) fn unquoted(&self, text: &mut String) {
        let _ = writeln!(
            text,
            "machine-id {}",
            atomos_hexadecimal::encode(self.machine)
        );
        match &self.endorsement {
            Endorsement::Certified(chain) => {
                text.push_str("endorsement certified\n");
                for certificate in chain {
                    let _ = writeln!(text, "certificate {}", base64::encode(certificate));
                }
            }
            Endorsement::Unverified => text.push_str("endorsement unverified\n"),
        }
        let _ = writeln!(
            text,
            "srk {:08x} {}\nlak {}\nunder {}\nescrow {}\nunlock {}",
            self.handle,
            base64::encode(&self.storage),
            base64::encode(&self.attestation),
            self.under,
            atomos_hexadecimal::encode(self.escrow),
            atomos_hexadecimal::encode(self.unlock)
        );
    }

    /// Its quote's lines, as an act writes them.
    pub(crate) fn quoted(&self, text: &mut String) {
        let _ = writeln!(
            text,
            "quote {}\nquote-signature {}",
            base64::encode(&self.quote),
            base64::encode(&self.signature)
        );
    }
}

/// The bytes `written` says in base64, its one writing, 1 to [`PART`].
pub(crate) fn part(written: &str) -> Option<Vec<u8>> {
    base64::decode(written)
        .ok()
        .filter(|bytes| !bytes.is_empty() && bytes.len() <= PART)
        .filter(|bytes| base64::encode(bytes) == written)
}

/// The machine's ID `written` says: 32 lowercase hexadecimal digits, not
/// all of them noughts, read by the one reader of a machine's ID (roadmap
/// M3.339).
pub(crate) fn machine_id(written: &str) -> Option<[u8; 16]> {
    atomos_uuid::MachineId::read(written)
        .ok()
        .map(|id| id.uuid().bytes())
}

/// The storage root key's handle and public area `written` says: eight
/// lowercase hexadecimal digits, a space, base64.
pub(crate) fn storage(written: &str) -> Option<(u32, Vec<u8>)> {
    let (handle, area) = written.split_once(' ')?;
    if handle.len() != 8
        || !handle
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    Some((u32::from_str_radix(handle, 16).ok()?, part(area)?))
}

/// The 32 bytes `written` says in hexadecimal: a digest.
pub(crate) fn digest(written: &str) -> Option<[u8; 32]> {
    atomos_hexadecimal::decode(written).ok()
}

// SPDX-License-Identifier: Apache-2.0

//! The project's contact key, and what the link derives from it (roadmap
//! M4.189, contactproof section 4.2): the project's QUIC version --
//! its number, its Initial salt, its Retry key and nonce -- and the TLS
//! external pre-shared key, each by HKDF-SHA-384 under a label of its own,
//! so that no two of them are ever the same bytes ([`policy::LINK`]).

use atomos_secret::SecretBox;

use super::version::{RETRY_KEY_LENGTH, RETRY_NONCE_LENGTH, SALT_LENGTH, Version};
use crate::Refused;
use crate::policy;

/// The length of a contact key.
const LENGTH: usize = 32;

/// The length of the link's pre-shared key: SHA-384's, the hash of its one
/// suite (RFC 9846 section 4.3.11).
pub(crate) const PSK_LENGTH: usize = 48;

/// The labels of the derivations, one per use.
const VERSION_LABEL: &[u8] = b"atomos link quic version";
const SALT_LABEL: &[u8] = b"atomos link quic initial salt";
const RETRY_KEY_LABEL: &[u8] = b"atomos link quic retry key";
const RETRY_NONCE_LABEL: &[u8] = b"atomos link quic retry nonce";
const PSK_LABEL: &[u8] = b"atomos link tls psk";

/// The QUIC versions taken, each range inclusive: IANA's registry,
/// permanent and provisional, and the versions in use the QUIC working
/// group lists beyond it (its list "QUIC Versions"), both read on
/// 2026-12-24. A project's number is none of them; a range is wider than
/// what is listed where a family's number space is (Google's).
const TAKEN: [(u32, u32); 21] = [
    // The IETF's (RFC 9000 section 15), version 1 and Version
    // Negotiation's 0 among them.
    (0x0000_0000, 0x0000_ffff),
    // Tencent, TencentQuic.
    (0x0700_7000, 0x0700_700f),
    // NetApp, quant.
    (0x4547_4700, 0x4547_47ff),
    // Private Octopus, picoquic's test version.
    (0x5043_5130, 0x5043_5130),
    // Google, proxied QUIC.
    (0x5052_4f58, 0x5052_4f58),
    // Google QUIC, Q001 to Q099 (IANA: Q043, Q046, Q050).
    (0x5130_3000, 0x5130_39ff),
    // quic-go, "QGO" and a byte.
    (0x5147_4f00, 0x5147_4fff),
    // Google QUIC with TLS, T048 to T099.
    (0x5430_3400, 0x5430_39ff),
    // Anapaya, QUIC over SCION.
    (0x5c10_0000, 0x5c10_000f),
    // IETF, QUIC version 2 (RFC 9369).
    (0x6b33_43cf, 0x6b33_43cf),
    // IETF, SCONE's even signal values (draft-ietf-scone-protocol).
    (0x6f7d_c0fd, 0x6f7d_c0fd),
    // IETF, QUIC version 2's draft code point (RFC 9369).
    (0x709a_50c4, 0x709a_50c4),
    // quicly, "qicly0" and a byte.
    (0x91c1_7000, 0x91c1_70ff),
    // Microsoft, MsQuic.
    (0xabcd_0000, 0xabcd_000f),
    // IETF, SCONE's odd signal values.
    (0xef7d_c0fd, 0xef7d_c0fd),
    // ETH Zurich, measurability experiments.
    (0xf0f0_f0f0, 0xf0f0_f0ff),
    // Telecom Italia, measurability experiments.
    (0xf0f0_f1f0, 0xf0f0_f1ff),
    // quinn-noise.
    (0xf0f0_f2f0, 0xf0f0_f2ff),
    // Mozilla, MozQuic.
    (0xf123_f0c0, 0xf123_f0cf),
    // Facebook, mvfst.
    (0xface_b000, 0xface_b00f),
    // IETF, the drafts of QUIC.
    (0xff00_0000, 0xffff_ffff),
];

/// A project's contact key: 32 random bytes, made with the project, which
/// every device of it holds in its device vault and no image file holds.
pub struct ContactKey(SecretBox<[u8; LENGTH]>);

impl std::fmt::Debug for ContactKey {
    /// Nothing of the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ContactKey { .. }")
    }
}

/// Whether `number` may be a project's QUIC version: not greasing's
/// `0x?a?a?a?a` (RFC 9000 section 15), and none of the versions taken
/// ([`TAKEN`]).
fn admissible(number: u32) -> bool {
    number & 0x0f0f_0f0f != 0x0a0a_0a0a
        && !TAKEN
            .iter()
            .any(|&(first, last)| (first..=last).contains(&number))
}

/// The version number of the derived bytes `bytes`: its two top bits set
/// to `01`, which leaves the IETF's range, the drafts' and most families'
/// (`0x40000000` to `0x7fffffff`; the taken ones in it begin `0x45`,
/// `0x50`, `0x51`, `0x54`, `0x5c`, `0x6b`, `0x6f` and `0x70`), its last
/// nibble moved off `a` (outside greasing), and where it is still taken,
/// its third bit from the top flipped, `0x4`/`0x5` to `0x6`/`0x7` and back,
/// which lands on no taken number (a test walks every one) -- always an
/// admissible number.
fn number_of(bytes: [u8; 4]) -> u32 {
    let mut number = (u32::from_be_bytes(bytes) & 0x3fff_ffff) | 0x4000_0000;
    if number & 0x0f == 0x0a {
        number ^= 0x01;
    }
    if !admissible(number) {
        number ^= 0x2000_0000;
    }
    number
}

impl ContactKey {
    /// The contact key `key`.
    #[must_use]
    pub fn new(key: SecretBox<[u8; LENGTH]>) -> Self {
        ContactKey(key)
    }

    /// `into` filled with the derivation under `label`.
    fn derive(&self, label: &[u8], into: &mut [u8]) -> Result<(), Refused> {
        crate::derive::hkdf(
            policy::LINK.derivation,
            self.0.expose_secret(),
            None,
            label,
            into,
        )?;
        Ok(())
    }

    /// The project's QUIC version: its number and its constants.
    ///
    /// # Errors
    ///
    /// Where OpenSSL refuses.
    pub fn version(&self) -> Result<Version, Refused> {
        let mut number = [0; 4];
        self.derive(VERSION_LABEL, &mut number)?;
        let mut salt = SecretBox::new(Box::new([0; SALT_LENGTH]));
        self.derive(SALT_LABEL, salt.expose_secret_mut())?;
        let mut key = SecretBox::new(Box::new([0; RETRY_KEY_LENGTH]));
        self.derive(RETRY_KEY_LABEL, key.expose_secret_mut())?;
        let mut nonce = SecretBox::new(Box::new([0; RETRY_NONCE_LENGTH]));
        self.derive(RETRY_NONCE_LABEL, nonce.expose_secret_mut())?;
        Ok(Version::new(number_of(number), salt, key, nonce))
    }

    /// The link's TLS external pre-shared key.
    ///
    /// # Errors
    ///
    /// Where OpenSSL refuses.
    pub(crate) fn psk(&self) -> Result<SecretBox<[u8; PSK_LENGTH]>, Refused> {
        let mut psk = SecretBox::new(Box::new([0; PSK_LENGTH]));
        self.derive(PSK_LABEL, psk.expose_secret_mut())?;
        Ok(psk)
    }
}

#[cfg(test)]
mod tests;

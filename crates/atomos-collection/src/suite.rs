// SPDX-License-Identifier: Apache-2.0

//! The suites a collection's key is wrapped to a device by: a closed list,
//! each wrap naming its recipient's (decision 0316 point 4,
//! personalsecrets' change 4). Today it holds one, the cryptography
//! standard's key-wrapping suite; nothing is negotiated, a suite not on the
//! list is refused where it is read, and a weaker suite is never added.

/// A suite a collection's key is wrapped by, as RFC 9180 numbers its parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Suite {
    /// HPKE with the KEM MLKEM1024-P384 (0x0051), the KDF HKDF-SHA384
    /// (0x0002) and the AEAD AES-256-GCM (0x0002), in base mode
    /// (`atomos_cryptography::hpke`).
    HpkeMlkem1024P384,
}

atomos_error::error! {
    /// A suite not on the list: its three identifiers, as a wrap named them.
    #[error(
        "a collection's key is wrapped by HPKE with KEM 0x0051, KDF 0x0002 and AEAD 0x0002 alone, \
         and this wrap names KEM {kem:#06x}, KDF {kdf:#06x} and AEAD {aead:#06x}"
    )]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unlisted {
        /// The KEM's identifier named.
        pub kem: u16,
        /// The KDF's.
        pub kdf: u16,
        /// The AEAD's.
        pub aead: u16,
    }
}

impl Suite {
    /// Every suite on the list.
    pub const ALL: [Self; 1] = [Self::HpkeMlkem1024P384];

    /// Its KEM's, KDF's and AEAD's identifiers, as a wrap names them.
    #[must_use]
    pub const fn identifiers(self) -> [u16; 3] {
        match self {
            Self::HpkeMlkem1024P384 => [0x0051, 0x0002, 0x0002],
        }
    }

    /// The suite the identifiers `[kem, kdf, aead]` name.
    ///
    /// # Errors
    ///
    /// [`Unlisted`], for any suite not on the list.
    pub fn named([kem, kdf, aead]: [u16; 3]) -> Result<Self, Unlisted> {
        Self::ALL
            .into_iter()
            .find(|suite| suite.identifiers() == [kem, kdf, aead])
            .ok_or(Unlisted { kem, kdf, aead })
    }
}

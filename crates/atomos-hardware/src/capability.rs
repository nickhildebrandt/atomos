// SPDX-License-Identifier: Apache-2.0

//! What a machine's processor and platform can do, named as an image asks
//! for it: the processor's read with the CPUID instruction
//! ([`crate::cpuid`]), the platform's from what the kernel says in sysfs
//! ([`crate::inventory`]).
//!
//! A capability is asked for by what it is, never by a model or a version
//! (Q-318), and read as what a program can use: hardware virtualisation
//! the firmware left off is not there.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::level::BASELINE;

/// One capability an image may need.
///
/// Ordered as declared: the order a record writes them in, so that one set
/// is written one way. Written and read by its [`Capability::word`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    /// The microarchitecture level of the psABI everything atomos compiles
    /// assumes, [`BASELINE`] (CONTRIBUTING §5, "Shipping"; decision 0301),
    /// named as the level is: `x86-64-v3`.
    MicroarchitectureLevel,
    /// AES-NI with carry-less multiplication (PCLMULQDQ): AES and its GCM
    /// mode in the processor, in constant time -- where a table-driven AES,
    /// the kernel's `aes-generic` or OpenZFS's fallback, leaks its key
    /// through the cache's timing.
    Aes,
    /// Hardware virtualisation, Intel's VT-x or AMD-V, enabled by the
    /// firmware: what a virtual machine the machine runs needs -- read as
    /// the kernel's `/dev/kvm`, which its module registers only where the
    /// firmware left the extension on.
    Virtualisation,
    /// An IOMMU the kernel uses: what a device handed to a virtual machine
    /// needs -- read as the IOMMU groups the kernel made.
    Iommu,
    /// A TPM 2.0 (Q-343): the vault, device identity and attestation root
    /// in it; a virtual machine's vTPM is one.
    Tpm2,
    /// UEFI firmware, which starts the signed UKI (Q-404).
    Uefi,
    /// Secure Boot in the firmware, which enrols the project's keys (Q-323,
    /// Q-343): the firmware has it, enforcing or not -- in setup mode, as an
    /// installation finds it to enrol them, or turned off, which an
    /// installed machine is said to be at the highest priority
    /// ([`crate::sysfs::SecureBoot`]).
    SecureBoot,
    /// Graphics atomos 1.0 draws a session on: a card other than NVIDIA's,
    /// or, where the machine has no card in PCI at all, the firmware's
    /// framebuffer, drawn in software (decision 0407) -- what a desktop or a
    /// kiosk on a screen needs, read as the machine's PCI functions of the
    /// display class ([`crate::graphics`]). A machine with at least one
    /// card, every one of them NVIDIA's, lacks it.
    Graphics,
}

impl Capability {
    /// Every capability, in their order.
    pub const ALL: [Self; 8] = [
        Self::MicroarchitectureLevel,
        Self::Aes,
        Self::Virtualisation,
        Self::Iommu,
        Self::Tpm2,
        Self::Uefi,
        Self::SecureBoot,
        Self::Graphics,
    ];

    /// The word a record writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::MicroarchitectureLevel => BASELINE.word(),
            Self::Aes => "aes",
            Self::Virtualisation => "virtualisation",
            Self::Iommu => "iommu",
            Self::Tpm2 => "tpm-2.0",
            Self::Uefi => "uefi",
            Self::SecureBoot => "secure-boot",
            Self::Graphics => "graphics",
        }
    }
}

/// As a person reads it.
impl std::fmt::Display for Capability {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::MicroarchitectureLevel => BASELINE.word(),
            Self::Aes => "AES-NI",
            Self::Virtualisation => "VT-x or AMD-V enabled",
            Self::Iommu => "an IOMMU enabled",
            Self::Tpm2 => "TPM 2.0",
            Self::Uefi => "UEFI",
            Self::SecureBoot => "Secure Boot",
            Self::Graphics => "graphics atomos 1.0 draws on (a card other than NVIDIA's, or none)",
        })
    }
}

atomos_error::error! {
    /// A word that names no capability.
    #[error(
        "{0:?} names no capability: one of {level}, aes, virtualisation, iommu, tpm-2.0, uefi, secure-boot or graphics", .0, level = BASELINE.word()
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unknown(pub String);
}

/// As a record writes it: its word.
impl Serialize for Capability {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.word())
    }
}

/// From its word, as a record writes it; any other word is refused naming
/// the words there are.
impl<'de> Deserialize<'de> for Capability {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let word = String::deserialize(deserializer)?;
        word.parse().map_err(serde::de::Error::custom)
    }
}

impl std::str::FromStr for Capability {
    type Err = Unknown;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|capability| capability.word() == word)
            .ok_or_else(|| Unknown(word.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::{Capability, Unknown};
    use crate::level::BASELINE;

    #[test]
    fn every_capability_reads_back_from_its_word() {
        for capability in Capability::ALL {
            assert_eq!(capability.word().parse(), Ok(capability));
            let json = atomos_json::to_string(&capability).expect("a word");
            assert_eq!(json, format!("{:?}", capability.word()));
            assert_eq!(
                atomos_json::from_str::<Capability>(&json).expect("read back"),
                capability
            );
        }
        assert_eq!(
            "avx512".parse::<Capability>(),
            Err(Unknown("avx512".to_owned()))
        );
        // A word of a level below the baseline names none: a record of it
        // is refused, as any unknown word is.
        assert_eq!(
            "x86-64-v2".parse::<Capability>(),
            Err(Unknown("x86-64-v2".to_owned()))
        );
        assert!(atomos_json::from_str::<Capability>("\"x86-64-v2\"").is_err());
        assert!(
            Unknown("x86-64-v2".to_owned())
                .to_string()
                .contains(&format!(
                    "names no capability: one of {}, aes",
                    BASELINE.word()
                ))
        );
        assert!(
            Unknown("avx512".to_owned())
                .to_string()
                .contains("\"avx512\" names no capability")
        );
    }

    #[test]
    fn the_order_declared_is_the_order_of_all() {
        let mut sorted = Capability::ALL;
        sorted.sort();
        assert_eq!(sorted, Capability::ALL);
    }

    #[test]
    fn a_person_reads_each_capability_by_its_usual_name() {
        let said: Vec<String> = Capability::ALL.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "x86-64-v3",
                "AES-NI",
                "VT-x or AMD-V enabled",
                "an IOMMU enabled",
                "TPM 2.0",
                "UEFI",
                "Secure Boot",
                "graphics atomos 1.0 draws on (a card other than NVIDIA's, or none)"
            ]
        );
    }
}

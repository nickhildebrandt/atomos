// SPDX-License-Identifier: Apache-2.0

//! What a machine's processor and platform can do, named as an image asks
//! for it: the processor's read with the CPUID instruction
//! ([`crate::cpuid`]), the platform's from what the kernel says in sysfs
//! ([`crate::inventory`]).
//!
//! A capability is asked for by what it is, never by a model or a version
//! (Q-318), and read as what a program can use: an instruction set whose
//! state the operating system does not save (AVX without the OS's XSAVE)
//! is not there, nor is hardware virtualisation the firmware left off.

use serde::{Deserialize, Serialize};

/// One capability an image may need.
///
/// Ordered as declared: the order a record writes them in, so that one set
/// is written one way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Capability {
    /// The x86-64-v3 microarchitecture level of the psABI -- AVX, AVX2, BMI1,
    /// BMI2, F16C, FMA, LZCNT, MOVBE and XSAVE, over v2's CMPXCHG16B,
    /// LAHF/SAHF, POPCNT, SSE3, SSSE3, SSE4.1 and SSE4.2: what everything
    /// atomos compiles assumes (CONTRIBUTING §5, "Shipping").
    #[serde(rename = "x86-64-v3")]
    MicroarchitectureLevel3,
    /// AES-NI with carry-less multiplication (PCLMULQDQ): AES and its GCM
    /// mode in the processor, in constant time -- where a table-driven AES,
    /// the kernel's `aes-generic` or OpenZFS's fallback, leaks its key
    /// through the cache's timing.
    #[serde(rename = "aes")]
    Aes,
    /// Hardware virtualisation, Intel's VT-x or AMD-V, enabled by the
    /// firmware: what a virtual machine the machine runs needs -- read as
    /// the kernel's `/dev/kvm`, which its module registers only where the
    /// firmware left the extension on.
    #[serde(rename = "virtualisation")]
    Virtualisation,
    /// An IOMMU the kernel uses: what a device handed to a virtual machine
    /// needs -- read as the IOMMU groups the kernel made.
    #[serde(rename = "iommu")]
    Iommu,
    /// A TPM 2.0 (Q-343): the vault, device identity and attestation root
    /// in it; a virtual machine's vTPM is one.
    #[serde(rename = "tpm-2.0")]
    Tpm2,
    /// UEFI firmware, which starts the signed UKI (Q-404).
    #[serde(rename = "uefi")]
    Uefi,
    /// Secure Boot in the firmware, which enrols the project's keys (Q-323,
    /// Q-343): the firmware has it, enforcing or not -- in setup mode, as an
    /// installation finds it to enrol them, or turned off, which an
    /// installed machine is said to be at the highest priority
    /// ([`crate::sysfs::SecureBoot`]).
    #[serde(rename = "secure-boot")]
    SecureBoot,
}

impl Capability {
    /// Every capability, in their order.
    pub const ALL: [Self; 7] = [
        Self::MicroarchitectureLevel3,
        Self::Aes,
        Self::Virtualisation,
        Self::Iommu,
        Self::Tpm2,
        Self::Uefi,
        Self::SecureBoot,
    ];

    /// The word a record writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::MicroarchitectureLevel3 => "x86-64-v3",
            Self::Aes => "aes",
            Self::Virtualisation => "virtualisation",
            Self::Iommu => "iommu",
            Self::Tpm2 => "tpm-2.0",
            Self::Uefi => "uefi",
            Self::SecureBoot => "secure-boot",
        }
    }
}

/// As a person reads it.
impl std::fmt::Display for Capability {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::MicroarchitectureLevel3 => "x86-64-v3",
            Self::Aes => "AES-NI",
            Self::Virtualisation => "VT-x or AMD-V enabled",
            Self::Iommu => "an IOMMU enabled",
            Self::Tpm2 => "TPM 2.0",
            Self::Uefi => "UEFI",
            Self::SecureBoot => "Secure Boot",
        })
    }
}

/// A word that names no capability.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{0:?} names no capability: one of x86-64-v3, aes, virtualisation, iommu, tpm-2.0, uefi or secure-boot"
)]
pub struct Unknown(pub String);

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

    #[test]
    fn every_capability_reads_back_from_its_word() {
        for capability in Capability::ALL {
            assert_eq!(capability.word().parse(), Ok(capability));
            let json = serde_json::to_string(&capability).expect("a word");
            assert_eq!(json, format!("{:?}", capability.word()));
            assert_eq!(
                serde_json::from_str::<Capability>(&json).expect("read back"),
                capability
            );
        }
        assert_eq!(
            "avx512".parse::<Capability>(),
            Err(Unknown("avx512".to_owned()))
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
                "Secure Boot"
            ]
        );
    }
}

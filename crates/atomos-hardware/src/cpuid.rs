// SPDX-License-Identifier: Apache-2.0

//! The processor's capabilities, read with the CPUID instruction -- the
//! processor's own answer, which needs no file of the kernel's, so that the
//! unit that reads it keeps `ProcSubset=pid` and every other part of the
//! updater's sandbox (CONTRIBUTING §15: no exception asked for).
//!
//! Each bit is read with `__cpuid` itself, the instruction executed: the
//! standard library's `is_x86_feature_detected!` answers "yes" without
//! looking for every feature the build targets, and atomos is built for
//! its baseline (`crate::level::BASELINE`, `.cargo/config.toml`, as
//! `docs/boot/atomos-init.md` says of the same check). XSAVE is read as the
//! operating system's (`OSXSAVE`, set by the kernel in CR4), as
//! `/proc/cpuinfo` shows it. Whether the kernel also saves the AVX state
//! (XCR0) needs `XGETBV`, which is no safe call: it is the one bit of
//! x86-64-v3 not read. A kernel of atomos's enables that state on every
//! processor that has AVX; where `atomos` runs on another system, a
//! hypervisor that sets OSXSAVE but leaves the AVX state off would pass
//! this check -- but no program of atomos gets that far there: its
//! runtime's start, compiled for the level, stops at its first AVX
//! instruction, as on every processor without AVX (decision 0301).
//!
//! The processor this runs on answers. Every logical processor of an x86
//! machine answers the same for every bit read here: a hybrid design's
//! cores -- Intel's performance and efficient ones -- share one instruction
//! set, which is why such a design offers no AVX-512 at all.
//!
//! Hardware virtualisation is not read here: the CPUID bits of VT-x and
//! AMD-V say the processor has it, not that the firmware left it on, and
//! the kernel registers `/dev/kvm` only where it did ([`crate::inventory`]).

use std::collections::BTreeSet;

use crate::capability::Capability;
use crate::level::BASELINE;

/// What the processor a machine runs on answers of itself: what it offers a
/// program and whether it says it runs under a hypervisor.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Processor {
    /// Of the capabilities that are the processor's, those it has: the
    /// baseline's level and AES-NI with PCLMULQDQ.
    pub capabilities: BTreeSet<Capability>,
    /// Whether it sets the bit a hypervisor sets for its guests, leaf 1's
    /// ECX bit 31 -- which the processor itself always answers nought
    /// (Intel's Software Developer's Manual, volume 2A, CPUID, table 3-10:
    /// "Not Used. Always returns 0"; the kernel's `X86_FEATURE_HYPERVISOR`).
    /// A hypervisor may hide it: where it is set the machine is a virtual
    /// one, where it is not that is only probable ([`crate::hypervisor`]).
    pub hypervisor: bool,
}

impl Processor {
    /// What the processor this runs on answers.
    #[cfg(target_arch = "x86_64")]
    #[must_use]
    pub fn detected() -> Self {
        Self::answered(|leaf, sub| {
            let said = std::arch::x86_64::__cpuid_count(leaf, sub);
            [said.eax, said.ebx, said.ecx, said.edx]
        })
    }

    /// Nothing, on a processor of no x86.
    #[cfg(not(target_arch = "x86_64"))]
    #[must_use]
    pub fn detected() -> Self {
        Self::answered(|_, _| [0; 4])
    }

    /// What one that answers CPUID as `ask` does says of itself.
    #[must_use]
    pub fn answered(ask: impl Fn(u32, u32) -> [u32; 4]) -> Self {
        let [_, _, one, _] = ask(1, 0);
        Self {
            capabilities: of(&Features::answered(&ask)),
            hypervisor: one >> 31 & 1 == 1,
        }
    }
}

/// The processor's features a capability is read from: one flag each, as
/// the psABI's microarchitecture levels and the instruction sets name them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one flag a feature, as CPUID answers each with a bit of its own"
)]
pub struct Features {
    /// x86-64-v2: CMPXCHG16B.
    pub cmpxchg16b: bool,
    /// x86-64-v2: LAHF and SAHF in 64-bit mode.
    pub lahf_sahf: bool,
    /// x86-64-v2: POPCNT.
    pub popcnt: bool,
    /// x86-64-v2: SSE3.
    pub sse3: bool,
    /// x86-64-v2: SSSE3.
    pub ssse3: bool,
    /// x86-64-v2: SSE4.1.
    pub sse4_1: bool,
    /// x86-64-v2: SSE4.2.
    pub sse4_2: bool,
    /// x86-64-v3: AVX.
    pub avx: bool,
    /// x86-64-v3: AVX2.
    pub avx2: bool,
    /// x86-64-v3: BMI1.
    pub bmi1: bool,
    /// x86-64-v3: BMI2.
    pub bmi2: bool,
    /// x86-64-v3: F16C.
    pub f16c: bool,
    /// x86-64-v3: FMA.
    pub fma: bool,
    /// x86-64-v3: LZCNT.
    pub lzcnt: bool,
    /// x86-64-v3: MOVBE.
    pub movbe: bool,
    /// x86-64-v3: XSAVE, enabled by the operating system (`OSXSAVE`).
    pub xsave: bool,
    /// AES-NI.
    pub aes: bool,
    /// PCLMULQDQ, carry-less multiplication: what GCM's hash needs.
    pub pclmulqdq: bool,
}

impl Features {
    /// What the processor this runs on answers, bit by bit.
    #[cfg(target_arch = "x86_64")]
    #[must_use]
    pub fn detected() -> Self {
        Self::answered(|leaf, sub| {
            let said = std::arch::x86_64::__cpuid_count(leaf, sub);
            [said.eax, said.ebx, said.ecx, said.edx]
        })
    }

    /// Nothing, on a processor of no x86: none of its capabilities.
    #[cfg(not(target_arch = "x86_64"))]
    #[must_use]
    pub fn detected() -> Self {
        Self::answered(|_, _| [0; 4])
    }

    /// What a processor that answers CPUID as `ask` does -- EAX, EBX, ECX
    /// and EDX for a leaf and its subleaf -- says it has (Intel's Software
    /// Developer's Manual, volume 2A, CPUID; AMD's APM, volume 3, appendix
    /// E). Leaf 7 and leaf `0x8000_0001` are read where the highest leaf of
    /// their range, which their range's first leaf names, reaches them; a
    /// processor whose range ends before says none of their bits.
    #[must_use]
    pub fn answered(ask: impl Fn(u32, u32) -> [u32; 4]) -> Self {
        let bit = |register: u32, at: u32| register >> at & 1 == 1;
        let [basic, ..] = ask(0, 0);
        let [_, _, one, _] = ask(1, 0);
        let seven = if basic >= 7 { ask(7, 0)[1] } else { 0 };
        let [highest, ..] = ask(0x8000_0000, 0);
        let extended = if highest >= 0x8000_0001 {
            ask(0x8000_0001, 0)[2]
        } else {
            0
        };
        Self {
            sse3: bit(one, 0),
            pclmulqdq: bit(one, 1),
            ssse3: bit(one, 9),
            fma: bit(one, 12),
            cmpxchg16b: bit(one, 13),
            sse4_1: bit(one, 19),
            sse4_2: bit(one, 20),
            movbe: bit(one, 22),
            popcnt: bit(one, 23),
            aes: bit(one, 25),
            xsave: bit(one, 27),
            avx: bit(one, 28),
            f16c: bit(one, 29),
            bmi1: bit(seven, 3),
            avx2: bit(seven, 5),
            bmi2: bit(seven, 8),
            lahf_sahf: bit(extended, 0),
            lzcnt: bit(extended, 5),
        }
    }
}

/// Which processor this is, as it names itself: its vendor, its brand and
/// its signature -- what the hardware's parts list says of each package
/// ([`crate::parts`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Identity {
    /// The vendor's twelve characters, leaf 0: `GenuineIntel`,
    /// `AuthenticAMD`.
    pub vendor: Vec<u8>,
    /// The brand, leaves `0x8000_0002` to `0x8000_0004`, without the
    /// spaces padding it and what follows its terminating nought; empty
    /// where the extended range does not reach them.
    pub brand: Vec<u8>,
    /// The family, as the manual computes it from leaf 1's EAX: the base
    /// family, plus the extended family where the base is 15.
    pub family: u32,
    /// The model, the extended model before the base model's four bits
    /// where the base family is 6 or 15.
    pub model: u32,
    /// The stepping.
    pub stepping: u32,
}

impl Identity {
    /// Which processor this runs on is.
    #[cfg(target_arch = "x86_64")]
    #[must_use]
    pub fn detected() -> Self {
        Self::answered(|leaf, sub| {
            let said = std::arch::x86_64::__cpuid_count(leaf, sub);
            [said.eax, said.ebx, said.ecx, said.edx]
        })
    }

    /// Nothing, on a processor of no x86.
    #[cfg(not(target_arch = "x86_64"))]
    #[must_use]
    pub fn detected() -> Self {
        Self::answered(|_, _| [0; 4])
    }

    /// Which processor one that answers CPUID as `ask` does is (Intel's
    /// Software Developer's Manual, volume 2A, CPUID, "Processor Brand
    /// String" and figure 3-6, the display family and model; AMD's APM,
    /// volume 3, appendix E.3.2).
    #[must_use]
    pub fn answered(ask: impl Fn(u32, u32) -> [u32; 4]) -> Self {
        let [_, ebx, ecx, edx] = ask(0, 0);
        let vendor = [ebx, edx, ecx]
            .iter()
            .flat_map(|register| register.to_le_bytes())
            .collect();
        let [signature, ..] = ask(1, 0);
        let field = |at: u32, bits: u32| signature >> at & ((1 << bits) - 1);
        let base_family = field(8, 4);
        let family = if base_family == 15 {
            base_family + field(20, 8)
        } else {
            base_family
        };
        let model = if base_family == 6 || base_family == 15 {
            field(16, 4) << 4 | field(4, 4)
        } else {
            field(4, 4)
        };
        let [highest, ..] = ask(0x8000_0000, 0);
        let mut brand: Vec<u8> = if highest >= 0x8000_0004 {
            (0x8000_0002..=0x8000_0004)
                .flat_map(|leaf| ask(leaf, 0))
                .flat_map(u32::to_le_bytes)
                .collect()
        } else {
            Vec::new()
        };
        if let Some(end) = brand.iter().position(|byte| *byte == 0) {
            brand.truncate(end);
        }
        Self {
            vendor,
            brand: brand.trim_ascii().to_vec(),
            family,
            model,
            stepping: field(0, 4),
        }
    }
}

/// The capabilities `features` make: the baseline's level where every
/// flag of it is there ([`BASELINE`]), AES-NI where AES and PCLMULQDQ both
/// are.
#[must_use]
pub fn of(features: &Features) -> BTreeSet<Capability> {
    [
        (Capability::MicroarchitectureLevel, BASELINE.of(features)),
        (Capability::Aes, features.aes && features.pclmulqdq),
    ]
    .into_iter()
    .filter_map(|(capability, has)| has.then_some(capability))
    .collect()
}

/// A Haswell's features, every one read here: what the tests of the
/// levels and of the capabilities start from.
#[cfg(test)]
pub(crate) fn haswell() -> Features {
    Features {
        cmpxchg16b: true,
        lahf_sahf: true,
        popcnt: true,
        sse3: true,
        ssse3: true,
        sse4_1: true,
        sse4_2: true,
        avx: true,
        avx2: true,
        bmi1: true,
        bmi2: true,
        f16c: true,
        fma: true,
        lzcnt: true,
        movbe: true,
        xsave: true,
        aes: true,
        pclmulqdq: true,
    }
}

#[cfg(test)]
mod tests {
    use super::{Features, Identity, Processor, haswell, of};
    use crate::capability::Capability;

    #[test]
    fn a_processor_of_the_baseline_with_aes_ni_has_both_capabilities() {
        assert_eq!(
            of(&haswell()),
            [Capability::MicroarchitectureLevel, Capability::Aes].into()
        );
        assert!(of(&Features::default()).is_empty());
    }

    #[test]
    fn below_the_baseline_is_no_level_and_aes_without_clmul_no_aes_ni() {
        // A Westmere's or a Tremont's: x86-64-v2 and AES-NI, no AVX2 --
        // below the baseline, AES-NI stays.
        let mut short = haswell();
        short.avx2 = false;
        assert_eq!(of(&short), [Capability::Aes].into());
        // AES without carry-less multiplication is not AES-NI as GCM needs
        // it, nor the other way round.
        for take in [
            |f: &mut Features| f.aes = false,
            |f: &mut Features| f.pclmulqdq = false,
        ] {
            let mut short = haswell();
            take(&mut short);
            assert_eq!(of(&short), [Capability::MicroarchitectureLevel].into());
        }
    }

    #[test]
    fn each_bit_is_read_where_its_leaf_is_and_none_where_the_leaf_is_not() {
        // A Haswell's answers, as the manual numbers the bits: leaf 1's ECX,
        // leaf 7's EBX, leaf 0x8000_0001's ECX.
        let leaf_one: u32 = [0, 1, 9, 12, 13, 19, 20, 22, 23, 25, 27, 28, 29]
            .iter()
            .map(|at| 1 << at)
            .sum();
        let leaf_seven: u32 = (1 << 3) | (1 << 5) | (1 << 8);
        let leaf_extended: u32 = 1 | (1 << 5);
        let processor = |basic: u32, highest: u32| {
            move |leaf: u32, sub: u32| {
                assert_eq!(sub, 0, "leaf {leaf:#x}");
                match leaf {
                    0 => [basic, 0, 0, 0],
                    1 => [0, 0, leaf_one, 0],
                    7 => [0, leaf_seven, 0, 0],
                    0x8000_0000 => [highest, 0, 0, 0],
                    0x8000_0001 => [0, 0, leaf_extended, 0],
                    _ => [0; 4],
                }
            }
        };
        assert_eq!(Features::answered(processor(0xd, 0x8000_0008)), haswell());
        // Leaf 7 beyond the basic range, leaf 0x8000_0001 beyond the
        // extended one: their bits are none, whatever a leaf past the end
        // would answer.
        let older = Features::answered(processor(6, 0x8000_0000));
        assert!(!older.avx2 && !older.bmi1 && !older.bmi2 && !older.lzcnt && !older.lahf_sahf);
        assert!(older.aes && older.pclmulqdq && older.avx);
        assert_eq!(of(&older), [Capability::Aes].into());
    }

    /// Requirement: M17.3 -- the parts list names each processor as it
    /// names itself. Technique: equivalence partitioning over the three
    /// ways a signature is read (base family 6, 15, and any other) and a
    /// brand string's range present or not. Oracle: Intel's SDM volume 2A,
    /// figure 3-6, with its worked signatures (a Raptor Lake, `0xb0671`:
    /// family 6, model 0xb7, stepping 1; an AMD Zen 4, `0xa60f12`: family
    /// 0x19, model 0x61, stepping 2; a Pentium's `0x543` with extended-model
    /// bits set, which family 5 does not read: family 5, model 4).
    #[test]
    fn a_processor_is_named_as_its_cpuid_leaves_say() {
        let words = |text: &[u8; 16]| {
            [0, 4, 8, 12]
                .map(|at| u32::from_le_bytes([text[at], text[at + 1], text[at + 2], text[at + 3]]))
        };
        let brand: [&[u8; 16]; 3] = [
            b"  13th Gen Intel",
            b"(R) Core(TM) i7-",
            b"1370P\0\0\0\0\0\0\0\0\0\0\0",
        ];
        let processor = |signature: u32, highest: u32| {
            move |leaf: u32, _: u32| match leaf {
                0 => {
                    let [eax, ebx, edx, ecx] = words(b"\x16\0\0\0GenuineIntel");
                    [eax, ebx, ecx, edx]
                }
                1 => [signature, 0, 0, 0],
                0x8000_0000 => [highest, 0, 0, 0],
                0x8000_0002..=0x8000_0004 => words(brand[(leaf - 0x8000_0002) as usize]),
                _ => [0; 4],
            }
        };
        let named = Identity::answered(processor(0x000b_0671, 0x8000_0008));
        assert_eq!(
            named,
            Identity {
                vendor: b"GenuineIntel".to_vec(),
                brand: b"13th Gen Intel(R) Core(TM) i7-1370P".to_vec(),
                family: 6,
                model: 0xb7,
                stepping: 1,
            }
        );
        let zen = Identity::answered(processor(0x00a6_0f12, 0x8000_0003));
        assert_eq!((zen.family, zen.model, zen.stepping), (0x19, 0x61, 2));
        assert!(zen.brand.is_empty(), "the brand's range not reached");
        let pentium = Identity::answered(processor(0x0005_0543, 0x8000_0004));
        assert_eq!((pentium.family, pentium.model, pentium.stepping), (5, 4, 3));
    }

    #[test]
    fn this_processor_answers_what_its_build_assumes() {
        // atomos is compiled for the baseline (CONTRIBUTING §5): the
        // processor that runs this test has it, and says so.
        let detected = Processor::detected();
        assert!(
            detected
                .capabilities
                .contains(&Capability::MicroarchitectureLevel)
        );
        assert_eq!(detected.capabilities, of(&Features::detected()));
    }

    /// Requirement: D-20261224-0220 -- a virtual machine is told by the
    /// processor's own answer where it gives it. Technique: equivalence
    /// partitioning, the hypervisor bit set and not, on the same features.
    /// Oracle: Intel's SDM volume 2A, CPUID leaf 1, ECX bit 31.
    #[test]
    fn a_processor_says_a_hypervisor_by_leaf_one_s_highest_bit() {
        let answering = |ecx: u32| {
            move |leaf: u32, _: u32| match leaf {
                1 => [0, 0, ecx, 0],
                _ => [0; 4],
            }
        };
        let guest = Processor::answered(answering(1 << 31 | 1 << 25 | 1 << 1));
        assert!(guest.hypervisor);
        assert_eq!(guest.capabilities, [Capability::Aes].into());
        let bare = Processor::answered(answering(1 << 25 | 1 << 1));
        assert!(!bare.hypervisor);
        assert_eq!(bare.capabilities, guest.capabilities);
    }
}

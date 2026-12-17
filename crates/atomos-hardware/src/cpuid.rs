// SPDX-License-Identifier: Apache-2.0

//! The processor's capabilities, read with the CPUID instruction -- the
//! processor's own answer, which needs no file of the kernel's, so that the
//! unit that reads it keeps `ProcSubset=pid` and every other part of the
//! updater's sandbox (CONTRIBUTING §15: no exception asked for).
//!
//! Each bit is read with `__cpuid` itself, the instruction executed: the
//! standard library's `is_x86_feature_detected!` answers "yes" without
//! looking for every feature the build targets, and atomos is built for
//! x86-64-v3 (`.cargo/config.toml`, as `docs/boot/atomos-init.md` says of
//! the same check). XSAVE is read as the operating system's (`OSXSAVE`, set
//! by the kernel in CR4), as `/proc/cpuinfo` shows it. Whether the kernel
//! also saves the AVX state (XCR0) needs `XGETBV`, which is no safe call:
//! it is the one bit not read, and needs none -- a program of atomos runs
//! AVX2 instructions of its own, which fault where that state is off, long
//! before it reads anything.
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

/// What the processor this runs on offers a program, of the capabilities
/// that are the processor's: x86-64-v3 and AES-NI with PCLMULQDQ.
#[must_use]
pub fn capabilities() -> BTreeSet<Capability> {
    of(&Features::detected())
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

/// The capabilities `features` make: x86-64-v3 where every flag of v2 and
/// v3 is there, AES-NI where AES and PCLMULQDQ both are.
#[must_use]
pub fn of(features: &Features) -> BTreeSet<Capability> {
    let level_2 = features.cmpxchg16b
        && features.lahf_sahf
        && features.popcnt
        && features.sse3
        && features.ssse3
        && features.sse4_1
        && features.sse4_2;
    let level_3 = level_2
        && features.avx
        && features.avx2
        && features.bmi1
        && features.bmi2
        && features.f16c
        && features.fma
        && features.lzcnt
        && features.movbe
        && features.xsave;
    [
        (Capability::MicroarchitectureLevel3, level_3),
        (Capability::Aes, features.aes && features.pclmulqdq),
    ]
    .into_iter()
    .filter_map(|(capability, has)| has.then_some(capability))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::{Features, of};
    use crate::capability::Capability;

    /// A Haswell's features: every one read here.
    fn haswell() -> Features {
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

    #[test]
    fn a_processor_with_every_flag_is_x86_64_v3_with_aes_ni() {
        assert_eq!(
            of(&haswell()),
            [Capability::MicroarchitectureLevel3, Capability::Aes].into()
        );
        assert!(of(&Features::default()).is_empty());
    }

    #[test]
    fn one_flag_short_is_no_level_and_aes_without_clmul_no_aes_ni() {
        // Each flag of the levels taken away in turn: x86-64-v3 is gone,
        // AES-NI stays.
        let unset: [fn(&mut Features); 16] = [
            |f| f.cmpxchg16b = false,
            |f| f.lahf_sahf = false,
            |f| f.popcnt = false,
            |f| f.sse3 = false,
            |f| f.ssse3 = false,
            |f| f.sse4_1 = false,
            |f| f.sse4_2 = false,
            |f| f.avx = false,
            |f| f.avx2 = false,
            |f| f.bmi1 = false,
            |f| f.bmi2 = false,
            |f| f.f16c = false,
            |f| f.fma = false,
            |f| f.lzcnt = false,
            |f| f.movbe = false,
            |f| f.xsave = false,
        ];
        for (at, take) in unset.iter().enumerate() {
            let mut short = haswell();
            take(&mut short);
            assert_eq!(of(&short), [Capability::Aes].into(), "flag {at}");
        }
        // AES without carry-less multiplication is not AES-NI as GCM needs
        // it, nor the other way round.
        for take in [
            |f: &mut Features| f.aes = false,
            |f: &mut Features| f.pclmulqdq = false,
        ] {
            let mut short = haswell();
            take(&mut short);
            assert_eq!(of(&short), [Capability::MicroarchitectureLevel3].into());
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

    #[test]
    fn this_processor_answers_what_its_build_assumes() {
        // atomos is compiled for x86-64-v3 (CONTRIBUTING §5): the processor
        // that runs this test has it, and says so.
        assert!(super::capabilities().contains(&Capability::MicroarchitectureLevel3));
        assert_eq!(super::capabilities(), of(&Features::detected()));
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The microarchitecture level of the x86-64 psABI everything atomos
//! compiles assumes, [`BASELINE`] (decision 0301): the one value the
//! processor's capability, the oldest processor its tests boot and
//! `.cargo/config.toml` follow.
//!
//! A level is a set of instruction sets, each level holding the one below
//! (System V ABI, AMD64 supplement, §3.1.1). Its name is the one rustc's
//! `-C target-cpu` and GCC's `-march` take for it.

use crate::cpuid::Features;

/// A microarchitecture level of the x86-64 psABI that atomos builds for.
/// One, by the owner's decision of 2026-12-23 (decision 0301): no older
/// processor is supported, and nothing chooses between levels at run time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// x86-64-v3: AVX, AVX2, BMI1, BMI2, F16C, FMA, LZCNT, MOVBE and XSAVE
    /// enabled by the operating system, over x86-64-v2's CMPXCHG16B,
    /// LAHF/SAHF, POPCNT, SSE3, SSSE3, SSE4.1 and SSE4.2 -- Intel's Core
    /// from Haswell (2013) and its Atom cores from Gracemont (2021), AMD's
    /// Excavator (2015) and Zen; not AMD's low-power Jaguar and Puma.
    V3,
}

/// The level everything atomos compiles assumes (decision 0301): what
/// `.cargo/config.toml` builds for, what every image's requirements name at
/// their minimum and the installer holds a machine to, and the level of
/// the oldest processor the tests boot.
pub const BASELINE: Level = Level::V3;

// The baseline is a fact of every compile, not only of the flags one mode
// hands it: `.cargo/config.toml` names it for rustc and for rustdoc, but
// Cargo ignores a configuration's `rustflags` wherever `RUSTFLAGS` or
// `CARGO_ENCODED_RUSTFLAGS` is set (cargo-afl sets it), and rustdoc reads
// `rustdocflags` alone. A build that is not for every instruction set of
// the level, as rustc's configuration names them, is refused here, and so
// is one for a processor beyond it (the second guard, below): this crate is
// in the graph of every workspace-wide build and of the fuzz build -- not of
// a build of one package that does not link it --, and `compile_error!` is
// met where rustdoc expands the crate for `cargo doc` and the doctests too. LAHF and SAHF, which rustc names no
// configuration for, come with the level's other sets (C-PROCESSOR-2,
// decision 0301).
#[cfg(not(all(
    target_feature = "avx",
    target_feature = "avx2",
    target_feature = "bmi1",
    target_feature = "bmi2",
    target_feature = "cmpxchg16b",
    target_feature = "f16c",
    target_feature = "fma",
    target_feature = "lzcnt",
    target_feature = "movbe",
    target_feature = "popcnt",
    target_feature = "sse3",
    target_feature = "sse4.1",
    target_feature = "sse4.2",
    target_feature = "ssse3",
    target_feature = "xsave"
)))]
compile_error!(
    "this build is not for x86-64-v3, the baseline everything atomos compiles assumes (decision \
     0301): its flags left .cargo/config.toml's out -- RUSTFLAGS or CARGO_ENCODED_RUSTFLAGS set, \
     which Cargo then takes alone, or rustdoc given no rustdocflags; hand it -C \
     target-cpu=x86-64-v3, or add the build's own flags by --config, which Cargo joins to the \
     configuration's"
);

// And a build for a processor beyond the baseline: one of AES-NI and
// PCLMULQDQ, which every processor of the level has and x86-64-v3 does not
// name -- so a build for the machine's own processor (`-C
// target-cpu=native`, as cargo-afl hands it) or for a named one has them --
// or of AVX-512F, x86-64-v4's. Its programs would differ by the machine
// that built them, and reach instructions the baseline's machines lack
// (C-PROCESSOR-2, decision 0301).
#[cfg(any(
    target_feature = "aes",
    target_feature = "pclmulqdq",
    target_feature = "avx512f"
))]
compile_error!(
    "this build is for a processor beyond x86-64-v3, the baseline everything atomos compiles \
     assumes (decision 0301) -- cargo-afl's -C target-cpu=native, say -- whose programs differ \
     by the machine that built them; hand it -C target-cpu=x86-64-v3 after its own flags"
);

atomos_error::error! {
    /// A processor below the baseline as a hypervisor presents it, refused in
    /// one sentence that says why.
    ///
    /// Only there is it said. On a processor that itself lacks the level no
    /// program of atomos reaches a check of its own: the start of its runtime,
    /// compiled for the level, already holds AVX, and the program ends at an
    /// illegal instruction before its first line (decision 0301, measured on
    /// QEMU's Westmere). Where a hypervisor hides instruction sets the hardware
    /// has -- a model below the level on a host of it, as QEMU's `IvyBridge` under
    /// KVM or a migration baseline below Haswell -- the program starts, and this
    /// says why it goes no further.
    #[error(
        "this processor lacks {level} (AVX2, BMI2 and FMA among it), which every program of atomos \
         is compiled for, so atomos does not run on it: a machine of Intel's Core from Haswell, its \
         Atom cores from Gracemont, or AMD's Excavator and Zen (decision 0301)", level = .0.word()
    )]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Below(pub Level);
}

/// That a processor of `features` has the baseline's level.
///
/// # Errors
///
/// [`Below`], where it lacks any instruction set of it.
pub fn held(features: &Features) -> Result<(), Below> {
    if BASELINE.of(features) {
        Ok(())
    } else {
        Err(Below(BASELINE))
    }
}

impl Level {
    /// Its name, as the psABI, rustc's `-C target-cpu`, GCC's `-march` and
    /// a record write it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::V3 => "x86-64-v3",
        }
    }

    /// Whether a processor of `features` has every instruction set of the
    /// level, and of the levels below it.
    #[must_use]
    pub fn of(self, features: &Features) -> bool {
        match self {
            Self::V3 => {
                features.cmpxchg16b
                    && features.lahf_sahf
                    && features.popcnt
                    && features.sse3
                    && features.ssse3
                    && features.sse4_1
                    && features.sse4_2
                    && features.avx
                    && features.avx2
                    && features.bmi1
                    && features.bmi2
                    && features.f16c
                    && features.fma
                    && features.lzcnt
                    && features.movbe
                    && features.xsave
            }
        }
    }

    /// Whether an Intel processor of the CPUID family `family` and model
    /// `model`, as the kernel works them out (`x86_family()`,
    /// `x86_model()`), can have the level: one of family 6 from Haswell's
    /// model 0x3c on -- the level's oldest processor ([`Level::oldest_model`])
    /// and the first with AVX2, every model before it older -- or of a
    /// family above 15, which CPUID counts on from 15; never one of family 6
    /// before Haswell, of a family below 6, of which none is a 64-bit
    /// processor, nor of family 15 -- the Pentium 4 and its Xeons, whose
    /// newest extension is SSE3, below x86-64-v2 already (Intel SDM Vol. 1,
    /// table 2-1 of the processors' extensions; Vol. 4, table 2-1 of the
    /// family 6 models). A model from 0x3c on can still lack the level --
    /// an Atom before Gracemont, a Pentium or Celeron of a Core's model --
    /// which CPUID's bits tell ([`Level::of`]) and the model does not.
    #[must_use]
    pub fn possible_on_intel(self, family: u16, model: u16) -> bool {
        match self {
            Self::V3 => (family == 6 && model >= 0x3c) || family > 15,
        }
    }

    /// QEMU's model of the oldest processor of the level that an image's
    /// requirements admit -- the level's first with AES-NI and PCLMULQDQ --
    /// in the version without TSX, which the build VMs' hosts do not give
    /// and which is no part of the level: Haswell's.
    #[must_use]
    pub fn oldest_model(self) -> &'static str {
        match self {
            Self::V3 => "Haswell-v2",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BASELINE, Below, Level, held};
    use crate::cpuid::{Features, haswell};

    /// The setters that take away each flag the level asks for: x86-64-v2's
    /// seven, then x86-64-v3's own nine.
    const FLAGS: [fn(&mut Features); 16] = [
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

    #[test]
    fn the_level_is_every_flag_of_its_own_and_of_the_level_below() {
        assert!(Level::V3.of(&haswell()));
        assert!(!Level::V3.of(&Features::default()));
        for (at, take) in FLAGS.iter().enumerate() {
            let mut short = haswell();
            take(&mut short);
            assert!(!Level::V3.of(&short), "flag {at}");
        }
        // It asks for no AES-NI: that is a capability of its own.
        let mut without = haswell();
        without.aes = false;
        without.pclmulqdq = false;
        assert!(Level::V3.of(&without));
    }

    #[test]
    fn a_processor_below_the_baseline_is_refused_in_one_sentence_that_says_why() {
        assert_eq!(held(&haswell()), Ok(()));
        // x86-64-v2 with MOVBE and XSAVE, as the small Atom-class cores
        // before Gracemont: nothing of v3's vectors or bit operations.
        let mut older = haswell();
        older.avx = false;
        older.avx2 = false;
        older.bmi1 = false;
        older.bmi2 = false;
        older.f16c = false;
        older.fma = false;
        older.lzcnt = false;
        let refused = held(&older).expect_err("no AVX2");
        assert_eq!(refused, Below(BASELINE));
        let said = refused.to_string();
        assert!(
            said.starts_with(
                "this processor lacks x86-64-v3 (AVX2, BMI2 and FMA among it), which every \
                 program of atomos is compiled for, so atomos does not run on it"
            ),
            "{said}"
        );
        assert_eq!(said.matches(". ").count(), 0, "one sentence: {said}");
    }

    /// Requirement: decision 0301, what can run an image of the level is
    /// told by an Intel processor's family and model where they decide it.
    /// Technique: equivalence partitioning over families and family 6's
    /// models, with their boundaries. Oracle: Intel SDM Vol. 1's processors
    /// and their extensions and Vol. 4's family 6 models -- the Pentium's
    /// family 5, no 64-bit one; the Pentium II's 06-03 and Ivy Bridge's
    /// 06-3a, before AVX2; Haswell's 06-3c, the first with it; Raptor
    /// Lake's 06-ba; the Pentium 4's 15, to SSE3; Diamond Rapids' 19.
    #[test]
    fn an_intel_processor_can_have_the_level_from_haswell_on_and_above_fifteen() {
        for (family, model, possible) in [
            (5, 0x4, false),
            (6, 0x3, false),
            (6, 0x3a, false),
            (6, 0x3c, true),
            (6, 0xba, true),
            (7, 0x3c, false),
            (15, 0x4, false),
            (16, 0x1, true),
            (19, 0x1, true),
        ] {
            assert_eq!(
                Level::V3.possible_on_intel(family, model),
                possible,
                "{family:02x}-{model:02x}"
            );
        }
    }

    #[test]
    fn the_level_is_named_as_the_compilers_and_qemu_name_it() {
        assert_eq!(Level::V3.word(), "x86-64-v3");
        assert_eq!(Level::V3.oldest_model(), "Haswell-v2");
    }

    #[test]
    fn the_baseline_is_the_level_the_workspace_compiles_for() {
        // `.cargo/config.toml`, which every program atomos compiles is
        // built by, names the baseline for Rust and for C.
        let config = include_str!("../../../.cargo/config.toml");
        let word = BASELINE.word();
        assert!(
            config.contains(&format!("rustflags = [\"-C\", \"target-cpu={word}\", ")),
            "{config}"
        );
        assert!(
            config.contains(&format!(
                "CFLAGS_x86_64_unknown_linux_gnu = \"-march={word} "
            )),
            "{config}"
        );
        assert!(
            config.contains(&format!("rustdocflags = [\"-C\", \"target-cpu={word}\", ")),
            "{config}"
        );
    }

    /// Verifies: decision 0301. Technique: scenario, this build. Oracle:
    /// specification -- the instruction sets this build has, read by
    /// rustc's names for them, the names the module's guard says, give
    /// every flag `Level::of` asks for.
    #[test]
    fn rustc_s_names_of_the_instruction_sets_this_build_has_hold_every_flag_the_level_asks() {
        let compiled = Features {
            cmpxchg16b: cfg!(target_feature = "cmpxchg16b"),
            // rustc names no configuration for it; the level brings it.
            lahf_sahf: true,
            popcnt: cfg!(target_feature = "popcnt"),
            sse3: cfg!(target_feature = "sse3"),
            ssse3: cfg!(target_feature = "ssse3"),
            sse4_1: cfg!(target_feature = "sse4.1"),
            sse4_2: cfg!(target_feature = "sse4.2"),
            avx: cfg!(target_feature = "avx"),
            avx2: cfg!(target_feature = "avx2"),
            bmi1: cfg!(target_feature = "bmi1"),
            bmi2: cfg!(target_feature = "bmi2"),
            f16c: cfg!(target_feature = "f16c"),
            fma: cfg!(target_feature = "fma"),
            lzcnt: cfg!(target_feature = "lzcnt"),
            movbe: cfg!(target_feature = "movbe"),
            xsave: cfg!(target_feature = "xsave"),
            ..Features::default()
        };
        assert!(BASELINE.of(&compiled), "{compiled:?}");
    }
}

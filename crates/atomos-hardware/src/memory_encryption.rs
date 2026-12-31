// SPDX-License-Identifier: Apache-2.0

//! Whether the processor encrypts the machine's memory (roadmap M4.202): a
//! sleeping or a running machine holds every key and the person's open
//! data in memory, and a thief who resets it into a program of the thief's
//! own, or takes a module out, reads them -- unless the processor encrypts
//! memory under a key it makes at each power-on and never shows. Then both
//! read ciphertext.
//!
//! | Way | Switched on by | Read from |
//! | --- | --- | --- |
//! | Intel's Total Memory Encryption (TME) | the firmware alone, which locks it | the processor's own answer, CPUID leaf 7, ECX bit 13, that it can; the kernel's word that the firmware switched it on and locked it: it keeps the feature `tme` only then (`detect_tme_early`, `arch/x86/kernel/cpu/intel.c`:157-184, Linux 7.3.10: `TME_ACTIVATE`'s bits 0 and 1, else "x86/tme: not enabled by BIOS" and the feature cleared) |
//! | AMD's Secure Memory Encryption (SME) | the kernel, where the firmware allows it and the command line asks (`mem_encrypt=on`, which every image's line holds) | CPUID `Fn8000_001F_EAX` bit 0, that it can; the kernel's word that it uses it: it keeps the feature `sme` only where it set its mask (`early_detect_mem_encrypt`, `arch/x86/kernel/cpu/amd.c`:589-606) |
//! | AMD's Transparent SME (TSME) | the firmware, every page, the kernel unaware | the platform security processor's own report, `tsme_status` of its PCI function (`Documentation/ABI/testing/sysfs-driver-ccp`, since Linux 5.19), where its driver says it (`psp_security_is_visible`, `drivers/crypto/ccp/hsti.c`:63-73) |
//!
//! The kernel's word is read where a confined reader reads it: the CPU
//! modalias, `/sys/devices/system/cpu/modalias`, which lists every feature
//! the boot processor has as the kernel left it (`print_cpu_modalias`,
//! `drivers/base/cpu.c`:359-380, `boot_cpu_has`) -- never
//! `/proc/cpuinfo`, which the hardware unit's `ProcSubset=pid` hides. Its
//! features are the kernel's numbers (`arch/x86/include/asm/cpufeatures.h`
//! of Linux 7.3.10: `X86_FEATURE_TME` 16*32+13 at line 415,
//! `X86_FEATURE_SME` 19*32+0 at line 463), each word the register of one
//! CPUID leaf. So the list is believed only where it is corroborated: the
//! features of leaf 1's ECX read here are the same in both, and a way of
//! encryption the kernel says it uses is one the processor says it has --
//! the kernel only ever clears these. A list that says otherwise is no
//! reading of this kernel's numbers, and is [`Reading::Unread`].
//!
//! **TME's bypass is not read.** The firmware may switch TME on with its
//! bypass (`TME_ACTIVATE` bit 31), which leaves the memory of `KeyID` 0 --
//! all of the system's -- unencrypted. Linux 7.3.10 does not look at that
//! bit (`detect_tme_early` reads bits 0 and 1 alone), and the register is
//! no file a confined reader can read: `on` of TME means switched on and
//! locked by the firmware, its bypass not said.
//!
//! Two facts are read, each in its state ([`crate::fact`]; the
//! coordinator's ruling of 2026-12-31 03:25): whether memory is encrypted,
//! [`MemoryEncryption`], and the kernel's use of AMD's SME, [`KernelSme`],
//! which amdgpu refuses Raven's graphics under ([`crate::graphics`]). Both
//! are the host's in a virtual machine, whose memory its host encrypts or
//! not (decision 0099's veto); known where the processor offers no way,
//! whatever the kernel's files say; not reported where the kernel writes no
//! modalias. Where AMD's SME is not in use and nothing says whether the
//! firmware's TSME encrypts memory, the kernel's use of SME is known --
//! unused -- and the encryption of memory not reported.
//!
//! The kernel's word is the running kernel's: Linux 7.3.10 drops `tme`
//! where the firmware left TME off, and a kernel before it that kept the
//! feature whatever the firmware did would say `on` -- so where another
//! system runs, TME said on is not judged ([`crate::fitness`]).

use std::path::Path;

use serde::{Serialize, Serializer};

use crate::cpuid::{Features, Processor};
use crate::fact::{Known, Reading};
use crate::hypervisor::Sign;
use crate::sysfs::CpuModalias;

/// The kernel's CPU modalias, under the root.
pub(crate) const MODALIAS: &str = "sys/devices/system/cpu/modalias";

/// The platform security processor's word on TSME, a file of its PCI
/// function.
const TSME_STATUS: &str = "tsme_status";

/// The kernel's number for Intel's TME (`X86_FEATURE_TME`, word 16 -- CPUID
/// leaf 7's ECX -- bit 13).
pub const TME: u16 = 16 * 32 + 13;

/// The kernel's number for AMD's SME (`X86_FEATURE_SME`, word 19 -- CPUID
/// `0x8000_001F`'s EAX -- bit 0).
pub const SME: u16 = 19 * 32;

/// Whether a processor's [`Features`] have one.
type Has = fn(&Features) -> bool;

/// The features of leaf 1's ECX, word 4 of the kernel's, that x86-64-v2
/// needs and the kernel never clears: the same in its list as in CPUID's
/// answer, or its list is numbered otherwise than this reader reads it.
const CORROBORATING: [(u16, Has); 6] = [
    (4 * 32, |features| features.sse3),
    (4 * 32 + 9, |features| features.ssse3),
    (4 * 32 + 13, |features| features.cmpxchg16b),
    (4 * 32 + 19, |features| features.sse4_1),
    (4 * 32 + 20, |features| features.sse4_2),
    (4 * 32 + 23, |features| features.popcnt),
];

/// A way of encrypting memory a processor says it has, by CPUID, whatever
/// its firmware made of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Offered {
    /// Intel's Total Memory Encryption.
    Tme,
    /// AMD's Secure Memory Encryption, which its Transparent SME shares.
    Sme,
}

/// A processor's way of encrypting memory under a key it makes at each
/// power-on and never shows, as it encrypts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Technology {
    /// Intel's Total Memory Encryption: on only where the firmware
    /// switched it on.
    Tme,
    /// AMD's Secure Memory Encryption: on where the firmware allows it and
    /// the kernel asks for it.
    Sme,
    /// AMD's Transparent SME: switched on by the firmware, every page, the
    /// kernel unaware.
    Tsme,
}

/// The way an offer encrypts memory as.
impl From<Offered> for Technology {
    fn from(offered: Offered) -> Self {
        match offered {
            Offered::Tme => Self::Tme,
            Offered::Sme => Self::Sme,
        }
    }
}

/// As a person reads it.
impl std::fmt::Display for Technology {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Tme => "Intel's Total Memory Encryption (TME)",
            Self::Sme => "AMD's Secure Memory Encryption (SME)",
            Self::Tsme => "AMD's Transparent Secure Memory Encryption (TSME)",
        })
    }
}

/// As a person reads it: as the way it offers.
impl std::fmt::Display for Offered {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Technology::from(*self).fmt(formatter)
    }
}

/// Whether, and how, the processor encrypts the machine's memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MemoryEncryption {
    /// The processor offers no way to: neither Intel's TME nor AMD's SME.
    None,
    /// The processor offers it, and memory is not encrypted: Intel's TME
    /// the firmware did not switch on, AMD's SME not in use with TSME off.
    Off(Offered),
    /// Memory is encrypted, by it -- Intel's TME switched on and locked by
    /// the firmware, its bypass not said.
    On(Technology),
}

impl MemoryEncryption {
    /// Every state a reading knows, in its order.
    pub const ALL: [Self; 6] = [
        Self::None,
        Self::Off(Offered::Tme),
        Self::Off(Offered::Sme),
        Self::On(Technology::Tme),
        Self::On(Technology::Sme),
        Self::On(Technology::Tsme),
    ];

    /// The word a record writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Off(Offered::Tme) => "tme-off",
            Self::Off(Offered::Sme) => "sme-off",
            Self::On(Technology::Tme) => "tme-on",
            Self::On(Technology::Sme) => "sme-on",
            Self::On(Technology::Tsme) => "tsme-on",
        }
    }

    /// The state a record's `word` writes; none for any other word.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.word() == word)
    }
}

/// As a record names it: by its word.
impl Serialize for MemoryEncryption {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.word())
    }
}

/// As a person reads it.
impl std::fmt::Display for MemoryEncryption {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => {
                formatter.write_str("none: the processor offers no way to encrypt memory")
            }
            Self::Off(Offered::Tme) => write!(
                formatter,
                "off: {}, not switched on in the firmware",
                Offered::Tme
            ),
            Self::Off(Offered::Sme) => write!(
                formatter,
                "off: {} not in use, and the firmware's TSME off",
                Offered::Sme
            ),
            Self::On(Technology::Tme) => write!(
                formatter,
                "on: {}, switched on and locked by the firmware, its bypass not said",
                Technology::Tme
            ),
            Self::On(technology) => write!(formatter, "on: {technology}"),
        }
    }
}

/// The kernel's use of AMD's SME: what amdgpu refuses Raven's graphics
/// under (`cc_platform_has(CC_ATTR_MEM_ENCRYPT)`, which is the kernel's SME
/// mask, `arch/x86/coco/core.c`:78-79 of Linux 7.3.10 -- never TSME's).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum KernelSme {
    /// The processor offers no SME.
    NotOffered,
    /// The processor offers it, and the kernel did not set its mask.
    Unused,
    /// The kernel encrypts memory with it.
    Used,
}

impl KernelSme {
    /// Every state a reading knows, in its order.
    pub const ALL: [Self; 3] = [Self::NotOffered, Self::Unused, Self::Used];

    /// The word a record writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::NotOffered => "not-offered",
            Self::Unused => "unused",
            Self::Used => "used",
        }
    }

    /// The state a record's `word` writes; none for any other word.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.word() == word)
    }
}

/// As a record names it: by its word.
impl Serialize for KernelSme {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.word())
    }
}

/// The two facts read of a machine's memory encryption, each in its state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encryption {
    /// Whether memory is encrypted.
    pub memory: Reading<MemoryEncryption>,
    /// The kernel's use of AMD's SME.
    pub kernel_sme: Reading<KernelSme>,
}

impl Encryption {
    /// Both facts in one state that is not known.
    fn both(unknown: &Unknown) -> Self {
        Self {
            memory: unknown.reading(),
            kernel_sme: unknown.reading(),
        }
    }
}

/// A state that is not known, which both facts share where what they are
/// read from is not there or does not read.
enum Unknown {
    /// A virtual machine's.
    Host,
    /// Not said: why.
    NotReported(Box<str>),
    /// Not read: which file, and why.
    Unread(Box<str>),
}

impl Unknown {
    /// A reading in this state.
    fn reading<T>(&self) -> Reading<T> {
        match self {
            Self::Host => Reading::Host,
            Self::NotReported(why) => Reading::NotReported(why.clone()),
            Self::Unread(why) => Reading::Unread(why.clone()),
        }
    }
}

/// Whether the processor of the machine whose root is `root` encrypts its
/// memory, and the kernel's use of AMD's SME, the processor answering as
/// `processor` says, the machine a virtual one where `signs` names any sign
/// of it ([`Reading::Host`]). A processor that offers no way is that plain
/// fact, whatever the kernel's files say; the platform security processor
/// is asked of TSME only where the processor offers SME and the kernel does
/// not use it.
#[must_use]
pub fn read(root: &Path, processor: &Processor, signs: &[Sign]) -> Encryption {
    if !signs.is_empty() {
        return Encryption::both(&Unknown::Host);
    }
    let Some(offered) = processor.memory_encryption else {
        return of(processor, &CpuModalias::default(), Ok(None));
    };
    let at = root.join(MODALIAS);
    let unread =
        |unread: crate::inventory::Unread| -> Box<str> { atomos_error::said(&unread).into() };
    let bytes = match crate::inventory::bytes(&at) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            return Encryption::both(&Unknown::NotReported(
                "the kernel writes no CPU modalias (`CONFIG_GENERIC_CPU_AUTOPROBE`), the one \
                 place a confined reader learns whether it kept the processor's encryption of \
                 memory"
                    .into(),
            ));
        }
        Err(error) => return Encryption::both(&Unknown::Unread(unread(error))),
    };
    let text = String::from_utf8_lossy(&bytes);
    let Some(kernel) = crate::sysfs::cpu_modalias(&text) else {
        return Encryption::both(&Unknown::Unread(unread(crate::inventory::malformed(
            &at, &text,
        ))));
    };
    let tsme = if offered == Offered::Sme && !kernel.features.contains(&SME) {
        tsme(root).map_err(unread)
    } else {
        Ok(None)
    };
    of(processor, &kernel, tsme)
}

/// What the platform security processors under `root` say of TSME: on
/// where any says `1`, off where every one that says it says `0`, none
/// where none says it -- the attribute is there only where the processor
/// reports its security (`psp_security_is_visible`).
fn tsme(root: &Path) -> Result<Option<bool>, crate::inventory::Unread> {
    let mut said = None;
    for function in crate::pci::listed(root)? {
        let on = crate::inventory::parsed(&function.at.join(TSME_STATUS), crate::sysfs::switch)?;
        if let Some(on) = on {
            said = Some(said == Some(true) || on);
        }
    }
    Ok(said)
}

/// The facts of a machine of its own whose processor answers as
/// `processor` says, whose kernel's CPU modalias says `kernel`, and whose
/// platform security processor says `tsme` of TSME (none where none says
/// it; why where it does not read) -- the kernel's list believed only where
/// corroborated.
#[must_use]
pub fn of(
    processor: &Processor,
    kernel: &CpuModalias,
    tsme: Result<Option<bool>, Box<str>>,
) -> Encryption {
    let memory = |state| Reading::Known(Known::read(state));
    let sme = |state| Reading::Known(Known::read(state));
    let Some(offered) = processor.memory_encryption else {
        return Encryption {
            memory: memory(MemoryEncryption::None),
            kernel_sme: sme(KernelSme::NotOffered),
        };
    };
    let listed = |feature: u16| kernel.features.contains(&feature);
    let corroborated = CORROBORATING
        .iter()
        .all(|(feature, has)| listed(*feature) == has(&processor.features))
        && (!listed(TME) || offered == Offered::Tme)
        && (!listed(SME) || offered == Offered::Sme);
    if !corroborated {
        return Encryption::both(&Unknown::Unread(
            format!(
                "/{MODALIAS} disagrees with the processor's CPUID answer on a feature both say, \
                 by the numbers of Linux 7.3.10's `cpufeatures.h`: it is no list numbered as it \
                 is read here"
            )
            .into(),
        ));
    }
    if offered == Offered::Tme {
        return Encryption {
            memory: memory(if listed(TME) {
                MemoryEncryption::On(Technology::Tme)
            } else {
                MemoryEncryption::Off(Offered::Tme)
            }),
            kernel_sme: sme(KernelSme::NotOffered),
        };
    }
    // The kernel's own SME first: where TSME is on beside it, the kernel's
    // mask is what its drivers see (`cc_platform_has`).
    if listed(SME) {
        return Encryption {
            memory: memory(MemoryEncryption::On(Technology::Sme)),
            kernel_sme: sme(KernelSme::Used),
        };
    }
    Encryption {
        memory: match tsme {
            Ok(Some(true)) => memory(MemoryEncryption::On(Technology::Tsme)),
            Ok(Some(false)) => memory(MemoryEncryption::Off(Offered::Sme)),
            Ok(None) => Reading::NotReported(
                "AMD's SME is not in use, and whether the firmware's TSME encrypts memory only \
                 the platform security processor says (`tsme_status`), which says nothing here"
                    .into(),
            ),
            Err(why) => Reading::Unread(why),
        },
        kernel_sme: sme(KernelSme::Unused),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fmt::Write as _;
    use std::path::Path;

    use proptest::prelude::*;

    use super::{Encryption, KernelSme, MemoryEncryption, Offered, SME, TME, Technology, of, read};
    use crate::cpuid::{Features, Processor, haswell};
    use crate::fact::{Known, Reading};
    use crate::hypervisor::Sign;
    use crate::sysfs::CpuModalias;

    /// The kernel's numbers of x86-64-v2's features of leaf 1's ECX that
    /// [`haswell`] has, as Linux 7.3.10 numbers them (`cpufeatures.h`:106,
    /// 115, 119, 124, 125, 128).
    const LEAF_ONE: [u16; 6] = [0x80, 0x89, 0x8d, 0x93, 0x94, 0x97];

    /// A processor of [`haswell`]'s features that offers `offered`.
    fn processor(offered: Option<Offered>) -> Processor {
        Processor {
            features: haswell(),
            memory_encryption: offered,
            ..Processor::default()
        }
    }

    /// The kernel's list of a [`haswell`], and `more`.
    fn kernel(more: &[u16]) -> CpuModalias {
        CpuModalias {
            vendor: 0,
            family: 6,
            model: 0x3c,
            features: LEAF_ONE.iter().chain(more).copied().collect(),
        }
    }

    /// Both facts known: memory's `memory`, the kernel's SME `sme`.
    fn known(memory: MemoryEncryption, sme: KernelSme) -> Encryption {
        Encryption {
            memory: Reading::Known(Known::read(memory)),
            kernel_sme: Reading::Known(Known::read(sme)),
        }
    }

    /// Verifies: M4.202. Technique: decision-table. Oracle: specification.
    ///
    /// The two facts by what the processor offers (none, TME, SME), whether
    /// the kernel kept its feature, and TSME's report (on, off, none, not
    /// read). Decided by: the module's table, from `detect_tme_early` and
    /// `early_detect_mem_encrypt` of Linux 7.3.10, the ABI of `tsme_status`,
    /// and the coordinator's ruling of 2026-12-31 03:25 (TSME unsaid is
    /// memory's encryption not reported, the kernel's SME known unused).
    #[test]
    fn each_way_is_read_on_or_off_by_the_kernel_s_word() {
        use KernelSme::{NotOffered, Unused, Used};
        let (tme, sme) = (processor(Some(Offered::Tme)), processor(Some(Offered::Sme)));
        for tsme in [
            Ok(None),
            Ok(Some(false)),
            Ok(Some(true)),
            Err("not read".into()),
        ] {
            // A processor that offers none: the plain fact, whatever else.
            assert_eq!(
                of(&processor(None), &kernel(&[]), tsme.clone()),
                known(MemoryEncryption::None, NotOffered)
            );
            // The test laptop: the processor can, the firmware did not.
            assert_eq!(
                of(&tme, &kernel(&[]), tsme.clone()),
                known(MemoryEncryption::Off(Offered::Tme), NotOffered)
            );
            assert_eq!(
                of(&tme, &kernel(&[TME]), tsme.clone()),
                known(MemoryEncryption::On(Technology::Tme), NotOffered)
            );
            // The kernel's own SME, which its drivers see, before TSME.
            assert_eq!(
                of(&sme, &kernel(&[SME]), tsme),
                known(MemoryEncryption::On(Technology::Sme), Used)
            );
        }
        // SME not in use: off where the security processor says TSME is
        // off, on where it says it is on.
        assert_eq!(
            of(&sme, &kernel(&[]), Ok(Some(false))),
            known(MemoryEncryption::Off(Offered::Sme), Unused)
        );
        assert_eq!(
            of(&sme, &kernel(&[]), Ok(Some(true))),
            known(MemoryEncryption::On(Technology::Tsme), Unused)
        );
        // Nothing says it: memory's encryption not reported, never known;
        // the kernel's SME known unused all the same.
        let unsaid = of(&sme, &kernel(&[]), Ok(None));
        assert!(
            matches!(&unsaid.memory, Reading::NotReported(why) if why.contains("tsme_status")),
            "{unsaid:?}"
        );
        assert_eq!(
            unsaid.kernel_sme,
            Reading::Known(Known::read(KernelSme::Unused))
        );
        let unread = of(&sme, &kernel(&[]), Err("its file, its error".into()));
        assert_eq!(unread.memory, Reading::Unread("its file, its error".into()));
        assert_eq!(unread.kernel_sme, unsaid.kernel_sme);
    }

    /// Verifies: D-20261224-0220. Technique: partition. Oracle: specification.
    ///
    /// A kernel's list that the processor's answer does not corroborate is
    /// no reading of either fact. Inputs: each corroborating feature missing
    /// or added, and a way of encryption the processor does not offer.
    /// Decided by: CPUID's answer, which the kernel's list only ever narrows
    /// (a fact read where it is authoritative, corroborated where its reader
    /// requires it).
    #[test]
    fn a_kernel_s_list_numbered_otherwise_is_no_reading() {
        let unread = |reading: Encryption| {
            matches!(&reading.memory, Reading::Unread(why) if why.contains("modalias"))
                && matches!(&reading.kernel_sme, Reading::Unread(why) if why.contains("modalias"))
        };
        let tme = processor(Some(Offered::Tme));
        for missing in LEAF_ONE {
            let mut short = kernel(&[]);
            short.features.remove(&missing);
            assert!(unread(of(&tme, &short, Ok(None))), "{missing:#x}");
        }
        // A feature of leaf 1 the processor lacks, said by the kernel.
        let mut plain = processor(Some(Offered::Tme));
        plain.features = Features {
            popcnt: false,
            ..haswell()
        };
        assert!(unread(of(&plain, &kernel(&[]), Ok(None))));
        // Another way than the processor offers.
        assert!(unread(of(&tme, &kernel(&[SME]), Ok(None))));
        assert!(unread(of(
            &processor(Some(Offered::Sme)),
            &kernel(&[TME]),
            Ok(None)
        )));
    }

    /// Verifies: M4.202. Technique: partition. Oracle: specification.
    ///
    /// Each word a record writes is its state's alone, and each state says
    /// itself as a person reads it -- TME's on as switched on and locked,
    /// its bypass not said. Inputs: every state of either fact, and a word
    /// of none. Decided by: the record's grammar
    /// ([`crate::inventory`]) and the module's table.
    #[test]
    fn each_state_has_its_word_and_its_sentence() {
        let words: Vec<&str> = MemoryEncryption::ALL
            .iter()
            .map(|state| state.word())
            .collect();
        assert_eq!(
            words,
            ["none", "tme-off", "sme-off", "tme-on", "sme-on", "tsme-on"]
        );
        for state in MemoryEncryption::ALL {
            assert_eq!(MemoryEncryption::of_word(state.word()), Some(state));
            assert_eq!(
                atomos_json::to_string(&state).expect("JSON"),
                format!("\"{}\"", state.word())
            );
        }
        assert_eq!(MemoryEncryption::of_word("tsme-off"), None);
        assert_eq!(MemoryEncryption::of_word("sme-off-tsme-unsaid"), None);
        assert_eq!(
            MemoryEncryption::ALL.map(|state| state.to_string()),
            [
                "none: the processor offers no way to encrypt memory".to_owned(),
                "off: Intel's Total Memory Encryption (TME), not switched on in the firmware"
                    .to_owned(),
                "off: AMD's Secure Memory Encryption (SME) not in use, and the firmware's TSME off"
                    .to_owned(),
                "on: Intel's Total Memory Encryption (TME), switched on and locked by the \
                 firmware, its bypass not said"
                    .to_owned(),
                "on: AMD's Secure Memory Encryption (SME)".to_owned(),
                "on: AMD's Transparent Secure Memory Encryption (TSME)".to_owned(),
            ]
        );
        let words: Vec<&str> = KernelSme::ALL.iter().map(|state| state.word()).collect();
        assert_eq!(words, ["not-offered", "unused", "used"]);
        for state in KernelSme::ALL {
            assert_eq!(KernelSme::of_word(state.word()), Some(state));
            assert_eq!(
                atomos_json::to_string(&state).expect("JSON"),
                format!("\"{}\"", state.word())
            );
        }
        assert_eq!(KernelSme::of_word("none"), None);
        assert_eq!(
            atomos_json::to_string(&Offered::Sme).expect("JSON"),
            "\"sme\""
        );
    }

    /// `contents` at `path` under `root`.
    fn put(root: &Path, path: &str, contents: &str) {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("made");
        std::fs::write(at, contents).expect("written");
    }

    /// The modalias of [`kernel`] with `more`, as the kernel writes it.
    fn modalias(more: &[u16]) -> String {
        let features: BTreeSet<u16> = LEAF_ONE.iter().chain(more).copied().collect();
        let listed = features.iter().fold(String::new(), |mut listed, feature| {
            let _ = write!(listed, ",{feature:04X}");
            listed
        });
        format!("cpu:type:x86,ven0000fam0006mod003C:feature:{listed}\n")
    }

    /// Verifies: M4.202. Technique: partition. Oracle: specification.
    ///
    /// A machine's files are read into both facts in their four states.
    /// Inputs: laid-out machines -- a virtual one, none of a modalias, a
    /// modalias that does not read or says what the kernel never writes, and
    /// each security processor's report of TSME. Decided by: decision 0099's
    /// four states ([`crate::fact`]) and the ABI of `tsme_status`.
    #[test]
    fn a_machine_s_files_are_read_in_four_states() {
        let sme = processor(Some(Offered::Sme));
        let machine = tempfile::tempdir().expect("a directory");
        let root = machine.path();
        let both = |reading: &Encryption, test: &dyn Fn(&str) -> bool| {
            [reading.memory.word(), reading.kernel_sme.word()]
                .iter()
                .all(|word| test(word))
        };
        // A virtual machine's: its host's, whatever its files say.
        let guest = read(root, &sme, &[Sign::Processor]);
        assert_eq!(
            (guest.memory, guest.kernel_sme),
            (Reading::Host, Reading::Host)
        );
        // A processor that offers none: the plain fact, no file read.
        assert_eq!(
            read(root, &processor(None), &[]),
            known(MemoryEncryption::None, KernelSme::NotOffered)
        );
        let missing = read(root, &sme, &[]);
        assert!(
            both(&missing, &|word| word == "not-reported"),
            "{missing:?}"
        );
        assert!(
            matches!(&missing.memory, Reading::NotReported(why) if why.contains("CPU modalias"))
        );
        std::fs::create_dir_all(root.join(super::MODALIAS)).expect("made");
        let unreadable = read(root, &sme, &[]);
        assert!(both(&unreadable, &|word| word == "error"), "{unreadable:?}");
        assert!(matches!(&unreadable.kernel_sme, Reading::Unread(why) if why.contains("modalias")));
        std::fs::remove_dir(root.join(super::MODALIAS)).expect("removed");
        put(root, super::MODALIAS, "cpu:type:x86\n");
        let malformed = read(root, &sme, &[]);
        assert!(both(&malformed, &|word| word == "error"), "{malformed:?}");
        put(root, super::MODALIAS, &modalias(&[]));
        let unsaid = read(root, &sme, &[]);
        assert_eq!(unsaid.memory.word(), "not-reported");
        assert_eq!(
            unsaid.kernel_sme,
            Reading::Known(Known::read(KernelSme::Unused))
        );
        // A function that reports nothing, then the security processor's.
        put(root, "sys/bus/pci/devices/0000:00:00.0/vendor", "0x1022\n");
        assert_eq!(read(root, &sme, &[]), unsaid);
        put(root, "sys/bus/pci/devices/0000:c4:00.2/tsme_status", "0\n");
        assert_eq!(
            read(root, &sme, &[]),
            known(MemoryEncryption::Off(Offered::Sme), KernelSme::Unused)
        );
        put(root, "sys/bus/pci/devices/0000:c5:00.2/tsme_status", "1\n");
        assert_eq!(
            read(root, &sme, &[]),
            known(MemoryEncryption::On(Technology::Tsme), KernelSme::Unused)
        );
        // A report that is no switch: memory's encryption not read, the
        // kernel's SME known all the same.
        put(
            root,
            "sys/bus/pci/devices/0000:c5:00.2/tsme_status",
            "yes\n",
        );
        let refused = read(root, &sme, &[]);
        assert!(
            matches!(&refused.memory, Reading::Unread(why) if why.contains("tsme_status")),
            "{refused:?}"
        );
        assert_eq!(refused.kernel_sme, unsaid.kernel_sme);
        // The kernel's own SME asks no security processor, nor does Intel's.
        put(root, super::MODALIAS, &modalias(&[SME]));
        assert_eq!(
            read(root, &sme, &[]),
            known(MemoryEncryption::On(Technology::Sme), KernelSme::Used)
        );
        put(root, super::MODALIAS, &modalias(&[]));
        assert_eq!(
            read(root, &processor(Some(Offered::Tme)), &[]),
            known(MemoryEncryption::Off(Offered::Tme), KernelSme::NotOffered)
        );
        // A bus that does not list: memory's encryption not read.
        std::fs::remove_dir_all(root.join("sys/bus/pci")).expect("removed");
        put(root, "sys/bus/pci/devices", "no directory");
        assert_eq!(read(root, &sme, &[]).memory.word(), "error");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: D-20261224-0220. Technique: property. Oracle: invariant.
        ///
        /// Memory is said encrypted only where the kernel kept the way the
        /// processor offers or, for SME, the security processor says TSME is
        /// on; said not encrypted only where neither holds and, for SME, the
        /// security processor said TSME off; known in no other case; and the
        /// kernel's SME used exactly where it kept SME. Inputs: every
        /// processor's offer, any further features of the kernel's list
        /// beyond the two ways, the kernel's word on its way, and TSME's
        /// report. Decided by: the definition.
        #[test]
        fn memory_is_said_encrypted_only_where_one_says_so(
            offered in prop_oneof![Just(None), Just(Some(Offered::Tme)), Just(Some(Offered::Sme))],
            more in proptest::collection::btree_set(0_u16..700, 0..12),
            kept in any::<bool>(),
            tsme in prop_oneof![Just(None), Just(Some(false)), Just(Some(true))],
        ) {
            let mut features: BTreeSet<u16> = more
                .into_iter()
                .filter(|feature| ![TME, SME].contains(feature) && !LEAF_ONE.contains(feature))
                .collect();
            features.extend(LEAF_ONE);
            let way = match offered {
                Some(Offered::Tme) => Some(TME),
                Some(Offered::Sme) => Some(SME),
                None => None,
            };
            if kept {
                features.extend(way);
            }
            let reading = of(
                &processor(offered),
                &CpuModalias { vendor: 0, family: 6, model: 0, features },
                Ok(tsme),
            );
            let sme = offered == Some(Offered::Sme);
            let on = offered.is_some() && (kept || (sme && tsme == Some(true)));
            match reading.memory.known().copied() {
                Some(MemoryEncryption::On(_)) => prop_assert!(on),
                Some(MemoryEncryption::Off(way)) => {
                    prop_assert!(!on);
                    prop_assert_eq!(Some(way), offered);
                    prop_assert!(!sme || tsme == Some(false));
                }
                Some(MemoryEncryption::None) => prop_assert!(offered.is_none()),
                None => prop_assert!(sme && !kept && tsme.is_none()),
            }
            let used = reading.kernel_sme.known().copied();
            prop_assert_eq!(used == Some(KernelSme::Used), sme && kept);
            prop_assert_eq!(used == Some(KernelSme::NotOffered), !sme);
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The rules a machine's hardware is judged by beyond the dimensions of
//! its image's requirements (D-20261224-0220; decision 0099 as amended
//! 2026-12-24): each a row of one table, [`RULES`], judged by the one
//! comparison ([`crate::judged::judged`]) wherever a machine's hardware is
//! known -- the installer before it writes, `atomos doctor` -- and never a
//! second engine beside it.
//!
//! **No false alarm, by construction.** A finding exists only where
//!
//! - a rule applies to the image, by what its configuration contains --
//!   never by a role it is given (D-20261223-0828) -- ([`Rule::applies`]);
//! - the rule cites its source, quoted with its place: [`Rule::source`] is
//!   no option, so a rule without one does not compile;
//! - every fact the rule reads is known: a [`Finding`] is made only from a
//!   [`Known`], which only this crate's readers and the reading back of
//!   their record make ([`crate::fact`]).
//!
//! Everything else is silence, or one neutral line of what was not judged
//! ([`NotJudged`]) -- and that line is said only where a rule that applies
//! needed the fact.
//!
//! A rule's finding is an entry of the one catalogue ([`Effect::Raises`]),
//! and its kind is the entry's, one of decision 0154's: refused, held until
//! the machine's file acknowledges it, information. There is no fourth,
//! "advice", kind: 0154 rules a recommendation tier out. A rule without an
//! entry is silent ([`Effect::Silent`]): it documents why a fact is not
//! judged, and says nothing.

use atomos_catalogue::{Entry, Kind};
use serde::{Deserialize, Serialize};

use crate::devices::{Device, Devices, Function};
use crate::fact::{Known, Reading};
use crate::graphics::Card;
use crate::inventory::Inventory;
use crate::memory_encryption::{KernelSme, MemoryEncryption, Offered, Technology};
use crate::vulnerability::Vulnerability;

/// What an image's configuration says that the rules apply by, derived at
/// its build (`atomos_config::requirements::configuration`) and carried in
/// its build's record, so that every place that judges a machine -- the
/// installer, `atomos doctor`, which reads the record and no configuration
/// -- judges it by the same: never a role (D-20261223-0828), only what the
/// configuration contains.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Configuration {
    /// Whether the image carries the processors' microcode -- every real
    /// machine's does (D-20261229-1147-10): where it does not, a virtual
    /// machine's, a flaw the kernel says lacks microcode is its host's, which
    /// loads the microcode, and no finding of this machine's.
    pub microcode: bool,
    /// Whether the image carries a session on the machine's own screen --
    /// the atomos Desktop's compositor, for a desktop or a kiosk on a
    /// graphical display (`atomos_config::schema::desktop::carried`), what
    /// the capability `graphics` is required by (decision 0407):
    /// where it does not, no part of the image draws on a graphics card,
    /// and a rule of a card's driver does not apply (roadmap M4.202, the
    /// coordinator's ruling on review 2's decision 2).
    pub desktop: bool,
    /// The functions of a machine's devices the configuration uses beyond
    /// its disks and its wired sockets, which every machine uses and the
    /// requirements' minimum holds it to ([`Uses`]).
    pub uses: Uses,
    /// The sockets the configuration binds its wired networks to, as it
    /// names them -- a hardware address, a PCI slot (`pci-0000:04:00.0`),
    /// a bond's own each -- in order, each once: the sockets the minimum's
    /// ports are counted from, which a controller without a driver leaves
    /// short (M8.46, [`crate::judged::Judgement::with_named_sockets`]).
    pub sockets: Vec<String>,
}

/// The functions of a machine's devices a configuration uses beyond its
/// disks and its wired sockets: derived from what it contains, as the
/// firmware and the drivers an image carries are (Q-466, roadmap M3.51) --
/// a joined wireless network, a person's session, a hardware category
/// named -- never from a role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each a function a configuration uses or not, apart from the others: a record of them"
)]
pub struct Uses {
    /// Wi-Fi: its category named, which a wireless network joined needs.
    pub wireless: bool,
    /// A screen drawn on: a person's session, a kiosk, a graphics
    /// category named.
    pub display: bool,
    /// Sound: a person's session, the audio category named.
    pub sound: bool,
    /// A camera: a person's session.
    pub camera: bool,
    /// Bluetooth: no configuration of atomos 1.0 uses it (decision 0406).
    pub bluetooth: bool,
}

impl Uses {
    /// No function beyond the disks and sockets: a configuration without a
    /// wireless network, a person's session, a kiosk or a hardware category.
    pub const NONE: Self = Self {
        wireless: false,
        display: false,
        sound: false,
        camera: false,
        bluetooth: false,
    };

    /// Every function a configuration may use beyond its disks and sockets.
    pub const ALL: Self = Self {
        wireless: true,
        display: true,
        sound: true,
        camera: true,
        bluetooth: true,
    };

    /// The functions it uses, in the order [`Function`] lists them.
    pub fn functions(self) -> impl Iterator<Item = Function> {
        [
            (Function::Wireless, self.wireless),
            (Function::Display, self.display),
            (Function::Sound, self.sound),
            (Function::Camera, self.camera),
            (Function::Bluetooth, self.bluetooth),
        ]
        .into_iter()
        .filter_map(|(function, used)| used.then_some(function))
    }
}

/// Whether the system that runs while a machine is read is the image it is
/// judged for: its kernel, its command line and the microcode its UKI loads
/// early are then what the kernel's readings say. It is the image only
/// where the running image's identity -- its `IMAGE_ID` and `IMAGE_VERSION`,
/// which `atomos-init` writes from the measured image -- is the judged
/// build's; anything else, an identity not known among it, is another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Running {
    /// The image judged runs: `atomos doctor --image` of the build the
    /// machine runs, an installation medium that started the machine's own
    /// UKI.
    TheImage,
    /// Another system, or one whose identity is not known: the
    /// installer's, a live system's, a build that is not the one running.
    Another,
}

/// The image a machine is judged for: what its configuration says,
/// whether it is the system that runs while the machine is read, and what
/// the drivers of the system that runs make of the machine's devices --
/// the image's own drivers where it runs ([`crate::devices`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Image<'a> {
    /// What its configuration says.
    pub configuration: &'a Configuration,
    /// Whether it runs.
    pub running: Running,
    /// What the running system's drivers make of the machine's devices.
    pub drivers: &'a Reading<Devices>,
}

/// Where a rule comes from: a work, the place in it, and its words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Source {
    /// The work, as it names itself, with its version.
    pub work: &'static str,
    /// The place in it.
    pub place: &'static str,
    /// Its words, quoted.
    pub quotation: &'static str,
}

/// What a rule does: raise its entry of the one catalogue, or nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// A finding of it is the entry `entry` (decision 0154): its identifier,
    /// its kind -- refused, the installer refuses the machine; held until
    /// the machine's file acknowledges it with a reason, the installer
    /// writes nothing before; information, said as `note[..]` -- and its
    /// page are the entry's (`atomos_catalogue::fitness`).
    Raises(&'static Entry),
    /// Nothing is said: the rule, of the identifier `id`, documents why a
    /// fact is not judged, and has no entry.
    Silent(&'static str),
}

impl Effect {
    /// Its word: the entry's kind as the catalogue writes it, or `silent`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Raises(entry) => entry.kind.word(),
            Self::Silent(_) => "silent",
        }
    }
}

/// When a rule applies: in the configuration's words, and as the image's
/// [`Configuration`] says.
#[derive(Debug, Clone, Copy)]
pub struct Applies {
    /// When, as a person reads it.
    pub when: &'static str,
    /// Whether it applies to the image whose configuration says
    /// `configuration`.
    pub to: fn(&Configuration) -> bool,
}

/// What a rule makes of a machine: its finding, from what it read known,
/// and what it needed and is not known -- neither where everything it read
/// is known and fine.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Outcome {
    /// Its findings, a subject each: made only by [`Finding::raised`],
    /// from a known fact.
    pub raised: Vec<Finding>,
    /// What it could not judge.
    pub not_judged: Option<NotJudged>,
}

/// One rule of the table.
#[derive(Debug)]
pub struct Rule {
    /// What a finding of it does: the entry it raises, or nothing.
    pub effect: Effect,
    /// Where it comes from.
    pub source: Source,
    /// When it applies.
    pub applies: Applies,
    /// What it reads, and how sure that is.
    pub reads: &'static str,
    /// What its finding says before its evidence.
    pub says: &'static str,
    /// Whether what a machine is read to have contradicts its finding: an
    /// acknowledgement of it, written before the machine was read -- from
    /// the build's advice -- is refused as answering nothing only then,
    /// never where the fact is not known, and never where a finding may
    /// since have been mended (decision 0099 as amended 2026-12-24).
    pub contradicts: fn(&Inventory) -> bool,
    /// Its judgement of a machine for an image: what its configuration
    /// says, and whether it runs.
    pub judge: fn(&'static Rule, Image<'_>, &Inventory) -> Outcome,
}

/// Every rule, in the order the documentation lists them.
pub static RULES: &[Rule] = &[
    PROCESSOR_VULNERABLE,
    MEMORY_READABLE_AFTER_RESET,
    GRAPHICS_REFUSED_BY_MEMORY_ENCRYPTION,
    DEVICE_WITHOUT_DRIVER,
];

/// The processor's flaws mitigated (the study hardwarefitness, table row
/// 17): every machine of its own runs programs that must not read each
/// other's data.
pub const PROCESSOR_VULNERABLE: Rule = Rule {
    effect: Effect::Raises(&atomos_catalogue::fitness::PROCESSOR_VULNERABLE),
    source: Source {
        work: "the Linux kernel's ABI, `Documentation/ABI/testing/sysfs-devices-system-cpu`, v6.12",
        place: "`/sys/devices/system/cpu/vulnerabilities`",
        quotation: "\"Vulnerable\" CPU is affected and no mitigation in effect",
    },
    applies: Applies {
        when: "every image: whatever the configuration, the machine runs programs and services \
               that must not read each other's data",
        to: every,
    },
    reads: "each flaw's line the running kernel writes in \
            `/sys/devices/system/cpu/vulnerabilities`; known on a machine of its own, the host's \
            in a virtual machine (any sign of a hypervisor: the processor's bit, the kernel's \
            `/sys/hypervisor`, Hyper-V's bus, the firmware's name), not reported where the kernel \
            lists none or was started with `mitigations=off`, unread where a flaw is said \
            `Vulnerable` and the command line that would say so is not there to read. A flaw \
            the kernel says lacks microcode is the microcode's that runs now: on an image that \
            carries none, a virtual machine's, it is its host's, which loads the microcode; on one \
            that carries it, judged like any other where the image runs -- the \
            running system's `IMAGE_ID` and `IMAGE_VERSION` are the build's, so its early \
            microcode is loaded -- and not reported where another system runs, or one whose \
            identity is not known",
    says: "the kernel says the processor is affected, and no mitigation in effect, by",
    // A flaw the kernel no longer says may have been mended -- by a later
    // microcode, a firmware or a kernel -- and an acknowledgement of it is
    // then no mistake of the configuration's: never contradicted.
    contradicts: never,
    judge: flaws,
};

/// The machine's memory not encrypted where its processor can encrypt it
/// (roadmap M4.202; attack-r33-4, attack-r34-2): every machine of its own
/// holds the vault's keys and its person's open data in memory, and a
/// reset into a program of a thief's own, or a module taken out, reads
/// them. Held until acknowledged only where a person can mend it -- the
/// processor can, and the firmware has it off -- and the plain fact, no
/// finding, where the processor cannot (the coordinator's ruling of
/// 2026-12-30 23:34 on attack-r34 (2)).
pub const MEMORY_READABLE_AFTER_RESET: Rule = Rule {
    effect: Effect::Raises(&atomos_catalogue::fitness::MEMORY_READABLE_AFTER_RESET),
    source: Source {
        work: "the Linux kernel, v7.3.10",
        place: "`arch/x86/kernel/cpu/intel.c`:164-166, `detect_tme_early`",
        quotation: "x86/tme: not enabled by BIOS",
    },
    applies: Applies {
        when: "every image: every machine of its own holds the vault's keys and its person's open \
               data in memory",
        to: every,
    },
    reads: "the processor's own answer whether it can encrypt memory (CPUID: Intel's TME, \
            AMD's SME), the kernel's word whether it does (the features it keeps, in \
            `/sys/devices/system/cpu/modalias`, corroborated by the processor's answer) and the \
            platform security processor's on AMD's TSME (`tsme_status`); known on a machine of \
            its own, the host's in a virtual machine. Intel's TME is the firmware's to switch \
            on: off is judged whatever system runs, on only where the image runs, as an older \
            kernel keeps its feature whatever the firmware did; on means switched on and locked \
            by the firmware, as the kernel reads `TME_ACTIVATE` -- its bypass (bit 31), which \
            leaves the system's memory unencrypted, neither the kernel nor a confined reader \
            reads. AMD's SME is asked for by the image's command line (`mem_encrypt=on`): judged \
            where the image runs, not judged where another system does; not reported where it \
            is not in use and nothing says whether the firmware's TSME encrypts memory. Where \
            AMD's Raven graphics are listed and the image carries a session on the screen, the \
            remedy is TSME, which amdgpu does not refuse. A \
            processor that cannot encrypt memory is the plain fact, no finding",
    says: "the memory is not encrypted, so that a reset into a program of a thief's own, or a \
           memory module taken out, reads every key and every open file it holds:",
    // Memory encryption switched on since in the firmware mends it: an
    // acknowledgement is then no mistake of the configuration's.
    contradicts: never,
    judge: memory_readable,
};

/// What [`MEMORY_READABLE_AFTER_RESET`] makes of `inventory` for `image`: a
/// finding where the processor can encrypt memory and it is known off --
/// AMD's SME only where the image, which asks for it, runs -- the reading
/// not judged where it is not known, and nothing where memory is encrypted
/// or the processor cannot.
fn memory_readable(rule: &'static Rule, image: Image<'_>, inventory: &Inventory) -> Outcome {
    let subject = "whether the processor encrypts memory";
    let unknown = |why: &str| Outcome {
        raised: Vec::new(),
        not_judged: Some(NotJudged::of(
            subject,
            rule.id(),
            &Reading::<()>::NotReported(why.into()),
        )),
    };
    let Reading::Known(state) = &inventory.memory_encryption else {
        return Outcome {
            raised: Vec::new(),
            not_judged: Some(NotJudged::of(
                subject,
                rule.id(),
                &inventory.memory_encryption,
            )),
        };
    };
    let another = image.running == Running::Another;
    match *state.value() {
        MemoryEncryption::None | MemoryEncryption::On(Technology::Sme | Technology::Tsme) => {
            Outcome::default()
        }
        MemoryEncryption::On(Technology::Tme) if !another => Outcome::default(),
        MemoryEncryption::On(Technology::Tme) => unknown(
            "the kernel that runs keeps TME's feature, and another system runs, whose kernel \
             may keep it whatever the firmware did: `atomos doctor --image` on the machine once \
             it runs the image judges it",
        ),
        MemoryEncryption::Off(Offered::Sme) if another => unknown(
            "AMD's SME is asked for by the image's command line, and another system runs: \
             `atomos doctor --image` on the machine once it runs the image judges it",
        ),
        MemoryEncryption::Off(offered) => {
            // AMD's Raven graphics, which amdgpu refuses under SME and not
            // under TSME, change the remedy where SME is off -- for an image
            // that draws on them.
            let ravens = match offered {
                Offered::Sme if image.configuration.desktop => ravens_of(inventory),
                Offered::Sme | Offered::Tme => Vec::new(),
            };
            Outcome {
                raised: vec![Finding::raised(
                    rule,
                    state
                        .clone()
                        .map(|_| Evidence::MemoryEncryption { offered, ravens }),
                )],
                not_judged: None,
            }
        }
    }
}

/// The graphics cards of AMD's Raven family `inventory` has.
fn ravens_of(inventory: &Inventory) -> Vec<Card> {
    inventory
        .graphics
        .iter()
        .filter(|card| card.raven())
        .cloned()
        .collect()
}

/// A graphics card its driver refuses while the kernel encrypts
/// memory with AMD's SME, which every image's command line asks for
/// (`mem_encrypt=on`; roadmap M4.202): AMD's Raven family, whose screen
/// then stays on the firmware's picture without its driver -- never a
/// machine left so silently where the image carries a session on its
/// screen, and nothing said where none draws on the card.
pub const GRAPHICS_REFUSED_BY_MEMORY_ENCRYPTION: Rule = Rule {
    effect: Effect::Raises(&atomos_catalogue::fitness::GRAPHICS_REFUSED_BY_MEMORY_ENCRYPTION),
    source: Source {
        work: "the Linux kernel, v7.3.10",
        place: "`drivers/gpu/drm/amd/amdgpu/amdgpu_drv.c`:2419-2428, `amdgpu_pci_probe`",
        quotation: "SME is not compatible with RAVEN",
    },
    applies: Applies {
        when: "an image that carries a session on the machine's own screen -- `desktop:`, or a \
               kiosk on a graphical display -- what the capability `graphics` is required by: \
               every image's command line asks for \
               AMD's SME (`mem_encrypt=on`), and where nothing draws on a graphics card its \
               driver's refusal leaves the console on the firmware's picture",
        to: drawn,
    },
    reads: "the graphics cards, each PCI function of the display class by its identifiers \
            (decision 0407's reader), against amdgpu's `CHIP_RAVEN` (`1002:15dd`, \
            `1002:15d8`), and the kernel's use of \
            AMD's SME, the fact of its own amdgpu reads (`cc_platform_has`: the kernel's SME \
            mask, never TSME's), from the features the kernel keeps in \
            `/sys/devices/system/cpu/modalias`, corroborated by the processor's answer: raised \
            where the kernel uses SME; where it does not and another system runs, or its use is \
            not known, a Raven card is said as not judged",
    says: "the kernel encrypts memory with AMD's SME, and amdgpu refuses",
    // Memory encryption switched off since, or another GPU, mends it.
    contradicts: never,
    judge: graphics_refused,
};

/// What [`GRAPHICS_REFUSED_BY_MEMORY_ENCRYPTION`] makes of `inventory` for
/// `image`: a finding where a graphics card is of the Raven family and the
/// kernel encrypts memory with SME; not judged where one is and whether
/// the image's kernel uses SME is not known; nothing else.
fn graphics_refused(rule: &'static Rule, image: Image<'_>, inventory: &Inventory) -> Outcome {
    let ravens = ravens_of(inventory);
    if ravens.is_empty() {
        return Outcome::default();
    }
    let not_judged = |reading: &Reading<KernelSme>| Outcome {
        raised: Vec::new(),
        not_judged: Some(NotJudged::of(
            "whether the kernel encrypts memory with SME",
            rule.id(),
            reading,
        )),
    };
    // Whether the kernel encrypts memory with SME: its word where the
    // image, which asks for it, runs; not known where another system runs
    // and the processor offers SME, or where the reading is not known.
    let used = match &inventory.kernel_sme {
        Reading::Known(state) => match *state.value() {
            KernelSme::Used => state,
            KernelSme::Unused if image.running == Running::Another => {
                return not_judged(&Reading::NotReported(
                    format!(
                        "{} is of AMD's Raven family, which amdgpu refuses while the kernel \
                         encrypts memory with SME; whether the image's kernel does is known \
                         where it runs: `atomos doctor --image` on the machine once it runs the \
                         image judges it",
                        listed(&ravens)
                    )
                    .into(),
                ));
            }
            KernelSme::Unused | KernelSme::NotOffered => return Outcome::default(),
        },
        Reading::Host => return Outcome::default(),
        unknown @ (Reading::NotReported(_) | Reading::Unread(_)) => return not_judged(unknown),
    };
    Outcome {
        raised: vec![Finding::raised(
            rule,
            used.clone().map(|_| Evidence::GraphicsRefused(ravens)),
        )],
        not_judged: None,
    }
}

/// A device the image uses and has no driver for (the study
/// hardwarefitness, table row 16 and section 4.2): Wi-Fi, a screen, sound,
/// a camera or Bluetooth the configuration uses, and no device of the
/// machine's of it with a driver. What the disks and the sockets of the
/// minimum need is the minimum's: a controller without a driver is named
/// beside the shortfall it explains ([`crate::judged`]).
pub const DEVICE_WITHOUT_DRIVER: Rule = Rule {
    effect: Effect::Raises(&atomos_catalogue::fitness::DEVICE_WITHOUT_DRIVER),
    source: Source {
        work: "the Linux kernel's ABI, `Documentation/ABI/testing/sysfs-bus-pci`, v6.12",
        place: "`/sys/bus/pci/devices/.../modalias`",
        quotation: "This attribute indicates the PCI ID of the device object.",
    },
    applies: Applies {
        when: "an image whose configuration uses Wi-Fi (its category, which a wireless network \
               joined needs), a screen (a person's session, a kiosk, a graphics category), sound \
               (a person's session, the audio category), a camera (a person's session) or \
               Bluetooth (its category): what it derives the firmware and drivers it carries \
               from (Q-466)",
        to: uses_beyond_the_minimum,
    },
    reads: "each PCI function and USB interface of a function the configuration uses: known \
            without a driver only where none is bound, no module of the running kernel's -- \
            `modules.alias`, the built-in modules' aliases -- matches its `modalias`, a PCI \
            function is not in D3cold nor answers 0xff, and a USB interface is not held by \
            decision 0310 (`authorized` 0), read once udev handled the kernel's announcements; \
            a module that matches and did not bind is not reported, and a firmware's line in \
            the kernel's log is never read. A function works where any of \
            its devices has a driver, or the kernel made its phy, sound card, video device or \
            Bluetooth controller: a second display function behind a bound one is no finding; \
            a board management controller's VGA (ASPEED, Matrox G200 of servers) is no display, \
            bound or not; nor is a function driven from user space (a fingerprint reader, a smart card's reader). Judged where \
            the image runs -- Setup on its own medium, `atomos doctor --image` on the machine \
            that runs it -- and not reported where another system runs",
    says: "the image has no driver for",
    // A driver that a later image brings mends it: never contradicted.
    contradicts: never,
    judge: driverless,
};

/// Whether `configuration` uses a function of a device beyond its disks
/// and sockets.
fn uses_beyond_the_minimum(configuration: &Configuration) -> bool {
    configuration.uses.functions().next().is_some()
}

/// What [`DEVICE_WITHOUT_DRIVER`] makes of the devices the image's drivers
/// were read to make of: for each function the configuration uses and no
/// device of the machine's has a driver for, each of its devices without
/// one, a finding each. Where another system runs, its drivers are not the
/// image's, and nothing is judged.
fn driverless(rule: &'static Rule, image: Image<'_>, _: &Inventory) -> Outcome {
    let not_judged = |reading: &Reading<()>| Outcome {
        raised: Vec::new(),
        not_judged: Some(NotJudged::of("the devices' drivers", rule.id(), reading)),
    };
    let Reading::Known(devices) = image.drivers else {
        return Outcome {
            raised: Vec::new(),
            not_judged: Some(NotJudged::of(
                "the devices' drivers",
                rule.id(),
                image.drivers,
            )),
        };
    };
    if image.running != Running::TheImage {
        return not_judged(&Reading::NotReported(
            "the drivers read are those of the system that runs, and the image's own are read \
             only where it runs: Setup on the image's own medium, or `atomos doctor --image` on \
             the machine once it runs the image, judges them"
                .into(),
        ));
    }
    let raised = image
        .configuration
        .uses
        .functions()
        .filter(|function| !devices.value().working.contains(function))
        .flat_map(|function| devices.value().without_a_driver(function))
        .map(|device| {
            Finding::raised(
                rule,
                devices
                    .clone()
                    .map(|_| Evidence::DeviceWithoutDriver(device.clone())),
            )
        })
        .collect();
    Outcome {
        raised,
        not_judged: None,
    }
}

/// Never: no reading contradicts the finding.
fn never(_: &Inventory) -> bool {
    false
}

/// Every image.
fn every(_: &Configuration) -> bool {
    true
}

/// An image that carries a session on the machine's own screen.
fn drawn(configuration: &Configuration) -> bool {
    configuration.desktop
}

impl Rule {
    /// Its identifier: its entry's, or a silent rule's own.
    #[must_use]
    pub fn id(&self) -> &'static str {
        match self.effect {
            Effect::Raises(entry) => entry.id,
            Effect::Silent(id) => id,
        }
    }

    /// The entry a finding of it is; none for a silent rule.
    #[must_use]
    pub fn entry(&self) -> Option<&'static Entry> {
        match self.effect {
            Effect::Raises(entry) => Some(entry),
            Effect::Silent(_) => None,
        }
    }

    /// Whether a finding of it is of the kind `kind`; never for a silent
    /// rule, which raises none.
    #[must_use]
    pub fn is(&self, kind: Kind) -> bool {
        self.entry().is_some_and(|entry| entry.kind == kind)
    }
}

/// What [`PROCESSOR_VULNERABLE`] makes of `inventory` for `image`: each
/// flaw unmitigated. One the kernel says lacks microcode lacks the microcode
/// running now: on an image that carries none, a virtual machine's, it is
/// its host's, which loads the microcode; on one that carries it and runs,
/// its early microcode is loaded and the flaw still open -- a finding like
/// any other; where another system runs, the image's microcode is not
/// loaded, and the flaw is not judged until `atomos doctor --image` runs on
/// the image.
fn flaws(rule: &'static Rule, image: Image<'_>, inventory: &Inventory) -> Outcome {
    let Reading::Known(flaws) = &inventory.flaws else {
        return Outcome {
            raised: Vec::new(),
            not_judged: Some(NotJudged::of(
                "the processor's flaws",
                rule.id(),
                &inventory.flaws,
            )),
        };
    };
    let judged_now =
        |flaw: &Vulnerability| !flaw.needs_microcode() || image.running == Running::TheImage;
    let (theirs, later): (Vec<_>, Vec<_>) = flaws
        .value()
        .iter()
        .filter(|flaw| image.configuration.microcode || !flaw.needs_microcode())
        .cloned()
        .partition(judged_now);
    let not_judged = (!later.is_empty()).then(|| {
        let names: Vec<&str> = later.iter().map(|flaw| flaw.name.as_str()).collect();
        let why = format!(
            "the kernel says the microcode running now lacks what mitigates {}, and the image's \
             own is loaded only where the image runs: `atomos doctor --image` on the machine \
             once it runs the image judges it",
            names.join(", ")
        );
        NotJudged::of(
            "the processor's flaws that lack microcode",
            rule.id(),
            &Reading::<()>::NotReported(why.into()),
        )
    });
    let raised = (!theirs.is_empty())
        .then(|| Finding::raised(rule, flaws.clone().map(|_| Evidence::Flaws(theirs))))
        .into_iter()
        .collect();
    Outcome { raised, not_judged }
}

/// What a finding stands on: the facts its rule read, known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "facts", rename_all = "kebab-case")]
pub enum Evidence {
    /// The processor's flaws the kernel says are unmitigated.
    Flaws(Vec<Vulnerability>),
    /// The way of encrypting memory the processor offers and that is off,
    /// and AMD's Raven graphics, which change its remedy.
    MemoryEncryption {
        /// The way offered.
        offered: Offered,
        /// The graphics cards amdgpu would refuse under SME.
        ravens: Vec<Card>,
    },
    /// The graphics cards amdgpu refuses while the kernel encrypts memory
    /// with SME.
    GraphicsRefused(Vec<Card>),
    /// A device of a function the configuration uses, which no driver of
    /// the image's takes, and no device of its function works.
    DeviceWithoutDriver(Device),
}

/// As a person reads it: each flaw, and where one lacks microcode the
/// image loads, what that means and what mends it.
impl std::fmt::Display for Evidence {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Flaws(flaws) => {
                let listed: Vec<String> = flaws.iter().map(ToString::to_string).collect();
                formatter.write_str(&listed.join(", "))?;
                if flaws.iter().any(Vulnerability::needs_microcode) {
                    formatter.write_str(
                        " -- the image's microcode is loaded and lacks the fix: update the \
                         machine's firmware to its maker's newest; until then the flaw stays \
                         open, and a program on the machine may read what another keeps",
                    )?;
                }
                Ok(())
            }
            Self::MemoryEncryption { offered, ravens } => {
                write!(formatter, "the processor has {offered}, and it is off -- ")?;
                match offered {
                    Offered::Tme => formatter
                        .write_str("switch Total Memory Encryption on in the firmware's settings"),
                    Offered::Sme if ravens.is_empty() => formatter.write_str(
                        "switch Secure Memory Encryption, or Transparent SME, on in the \
                         firmware's settings",
                    ),
                    Offered::Sme => write!(
                        formatter,
                        "switch Transparent SME on in the firmware's settings, and Secure Memory \
                         Encryption off: amdgpu refuses {}, of AMD's Raven family, under SME, \
                         never under TSME, which encrypts memory all the same",
                        listed(ravens)
                    ),
                }
            }
            Self::GraphicsRefused(ravens) => write!(
                formatter,
                "{}, of AMD's Raven family: the screen stays on the firmware's picture, without \
                 its driver -- switch Secure Memory Encryption off and Transparent SME on in the \
                 firmware's settings, where it offers TSME: memory stays encrypted, and amdgpu \
                 takes the graphics; where it does not, SME off leaves memory unencrypted \
                 (memory-readable-after-reset); or acknowledge it",
                listed(ravens)
            ),
            Self::DeviceWithoutDriver(device) => write!(
                formatter,
                "{device}: no module of its kernel matches it, so {} on this machine -- a limit \
                 of the kernel's support for the hardware, not of this machine",
                device.function.costs()
            ),
        }
    }
}

/// Graphics cards as a person reads them, one and the next.
fn listed(cards: &[Card]) -> String {
    cards
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" and ")
}

/// A finding of a rule: made only from known facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Its rule.
    rule: &'static Rule,
    /// What it stands on.
    evidence: Evidence,
}

/// A rule, as a record names it: by its identifier.
impl Serialize for Rule {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.id())
    }
}

/// Rules are one where their identifiers are.
impl PartialEq for Rule {
    fn eq(&self, other: &Self) -> bool {
        self.id() == other.id()
    }
}

impl Eq for Rule {}

impl Finding {
    /// A finding of `rule`, standing on `evidence`: the one way a finding is
    /// made, and only from what is known.
    #[must_use]
    pub fn raised(rule: &'static Rule, evidence: Known<Evidence>) -> Self {
        Self {
            rule,
            evidence: evidence.into_value(),
        }
    }

    /// Its rule.
    #[must_use]
    pub fn rule(&self) -> &'static Rule {
        self.rule
    }

    /// What it stands on.
    #[must_use]
    pub fn evidence(&self) -> &Evidence {
        &self.evidence
    }

    /// Which of its entry's subjects it is about, where its rule has them:
    /// a device, by where it sits. One acknowledgement answers one subject
    /// (decision 0154).
    #[must_use]
    pub fn subject(&self) -> Option<&str> {
        match &self.evidence {
            Evidence::Flaws(_)
            | Evidence::MemoryEncryption { .. }
            | Evidence::GraphicsRefused(_) => None,
            Evidence::DeviceWithoutDriver(device) => Some(&device.slot),
        }
    }

    /// What it says, as a sentence: its rule's words, then its evidence.
    #[must_use]
    pub fn said(&self) -> String {
        format!("{} {}", self.rule.says, self.evidence)
    }
}

/// A fact a rule that applies, or a level an image asks for, needed and
/// that is not known: said once, neutrally, never as a warning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NotJudged {
    /// What was not judged: a capability's word, or the fact a rule reads.
    pub subject: String,
    /// What needed it: a level of the image's (`minimum`, `recommended`),
    /// or a rule, by its identifier.
    pub needed_by: String,
    /// The fact's state: `not-reported`, `error` or `host`.
    pub state: &'static str,
    /// Why it is not known, as a person reads it.
    pub why: String,
}

impl NotJudged {
    /// Whether the fact was there and could not be read (decision 0308's
    /// `unread`), which is warned of, where any other is said neutrally.
    #[must_use]
    pub fn unread(&self) -> bool {
        self.state == Reading::<()>::Unread(Box::default()).word()
    }

    /// `subject`, which `needed_by` needed, read as `reading`, which is not
    /// known.
    #[must_use]
    pub fn of<T>(subject: &str, needed_by: &str, reading: &Reading<T>) -> Self {
        Self {
            subject: subject.to_owned(),
            needed_by: needed_by.to_owned(),
            state: reading.word(),
            why: reading.why_not().unwrap_or_default(),
        }
    }
}

/// As a sentence: `the processor's flaws, for processor-vulnerable: a
/// virtual machine: ...`.
impl std::fmt::Display for NotJudged {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}, for {}: {}",
            self.subject, self.needed_by, self.why
        )
    }
}

/// Every rule of `rules` that applies to `image`, judged on `inventory`:
/// each finding, and each fact a rule needed and that is not known. A
/// silent rule says nothing, neither a finding nor what it could not judge.
#[must_use]
pub fn judged_by(
    rules: &'static [Rule],
    image: &Image<'_>,
    inventory: &Inventory,
) -> (Vec<Finding>, Vec<NotJudged>) {
    let (mut findings, mut not_judged) = (Vec::new(), Vec::new());
    for rule in rules {
        if !(rule.applies.to)(image.configuration) || rule.entry().is_none() {
            continue;
        }
        let outcome = (rule.judge)(rule, *image, inventory);
        findings.extend(outcome.raised);
        not_judged.extend(outcome.not_judged);
    }
    (findings, not_judged)
}

/// Every rule as the documentation says it, in Markdown: when it applies,
/// what is read and how sure, its source's words with their place, and its
/// effect -- generated from [`RULES`], never written by hand.
#[must_use]
pub fn documented() -> String {
    use std::fmt::Write as _;
    let mut text = String::from(
        "## What is judged beyond the requirements\n\nWherever a machine's hardware is known -- \
         `atomos install` before it writes, `atomos doctor` -- it is judged by the rules below \
         as well. A rule raises a finding only where it applies to the image, cites its source, \
         and every fact it reads is known: read where it is authoritative. A fact that is not \
         reported, or is a virtual machine's host's, is judged neither way and said once, \
         neutrally, as not judged -- only where a rule that applies needed it; one that could \
         not be read is judged neither way and warned of, as `hardware-unread`.\n\n| Finding | When it applies | What is read, and how sure | Source | Effect |\n| \
         --- | --- | --- | --- | --- |\n",
    );
    for rule in RULES {
        let _ = writeln!(
            text,
            "| `{}` | {} | {} | {}, {}: {} | {} |",
            rule.id(),
            rule.applies.when,
            rule.reads,
            rule.source.work,
            rule.source.place,
            rule.source.quotation,
            rule.effect.word()
        );
    }
    text
}

#[cfg(test)]
pub(crate) mod tests {
    use proptest::prelude::*;

    use super::{
        Configuration, DEVICE_WITHOUT_DRIVER, Effect, Evidence, Finding, Image, NotJudged, Outcome,
        RULES, Rule, Running, Uses, judged_by,
    };
    use crate::devices::tests::driverless;
    use crate::devices::{Bus, Device, Devices, Function};
    use crate::fact::{Known, Reading};
    use crate::graphics::Card;
    use crate::inventory::Inventory;
    use crate::memory_encryption::{KernelSme, MemoryEncryption, Offered, Technology};
    use crate::vulnerability::Vulnerability;

    /// A flaw named `name`, as the kernel says it.
    pub(crate) fn flaw(name: &str, said: &str) -> Vulnerability {
        Vulnerability {
            name: name.to_owned(),
            said: said.to_owned(),
        }
    }

    /// How the kernel says a flaw: unmitigated for want of microcode where
    /// `lacking`, in either of its two forms, else unmitigated for another
    /// reason, in words that never name microcode.
    fn said(lacking: bool) -> impl Strategy<Value = String> {
        let other = "[ -LN-ln-~]{0,40}";
        if lacking {
            prop_oneof![
                other.prop_map(|before| format!("Vulnerable: {before}, no microcode")),
                Just("Vulnerable: No microcode".to_owned()),
            ]
            .boxed()
        } else {
            other.prop_map(|after| format!("Vulnerable{after}")).boxed()
        }
    }

    /// A machine as the property draws it: the state of its flaws' reading,
    /// the flaws listed -- each a name, whether it lacks microcode and what
    /// the kernel says of it -- whether the image takes microcode, and
    /// whether the image runs there.
    fn machines() -> impl Strategy<Value = (u8, Vec<(String, bool, String)>, bool, bool)> {
        let listed = proptest::collection::vec(
            ("[a-z_]{1,12}", any::<bool>())
                .prop_flat_map(|(name, lacking)| (Just(name), Just(lacking), said(lacking))),
            0..4,
        );
        (0_u8..4, listed, any::<bool>(), any::<bool>())
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Requirement: D-20261224-0220 (no false alarm, by construction), and
        /// the review of 2026-12-25 (the microcode a flaw lacks is judged where
        /// the image runs). Technique: property over generated machines -- the
        /// flaws in each of their four states, any flaws known, each lacking
        /// microcode or not as it was generated, for an image that takes
        /// microcode or not and that runs or not. Oracle: the generator's own
        /// tag of whether a flaw lacks microcode, never the reader's predicate,
        /// and the definition of the four states ([`crate::fact`]): every
        /// finding's rule applies; its evidence is the known flaws but those
        /// that lack microcode, which are the configuration's where the image
        /// takes none, judged where it runs, and not judged where it does not;
        /// a machine whose flaws are not known yields no finding, and one line
        /// not judged, naming the rule.
        #[test]
        fn a_finding_stands_on_a_known_fact_of_a_rule_that_applies(
            (state, listed, microcode, runs) in machines(),
        ) {
            let flaws: Vec<Vulnerability> =
                listed.iter().map(|(name, _, said)| flaw(name, said)).collect();
            let reading = match state {
                0 => Reading::Known(Known::read(flaws.clone())),
                1 => Reading::NotReported("none listed".into()),
                2 => Reading::Unread("sys/x cannot be read".into()),
                _ => Reading::Host,
            };
            let machine = Inventory { flaws: reading.clone(), ..Inventory::default() };
            let running = if runs { Running::TheImage } else { Running::Another };
            let image = Image {
                configuration: &Configuration { microcode, ..Configuration::default() },
                running,
                drivers: &Reading::Host,
            };
            let (findings, not_judged) = judged_by(RULES, &image, &machine);
            let theirs: Vec<Vulnerability> = listed
                .iter()
                .filter(|(_, lacking, _)| !lacking || (microcode && runs))
                .map(|(name, _, said)| flaw(name, said))
                .collect();
            let later = microcode && !runs && listed.iter().any(|(_, lacking, _)| *lacking);
            for finding in &findings {
                prop_assert!((finding.rule().applies.to)(image.configuration));
                prop_assert_eq!(finding.evidence(), &Evidence::Flaws(theirs.clone()));
            }
            match reading {
                Reading::Known(_) => {
                    prop_assert_eq!(findings.len(), usize::from(!theirs.is_empty()));
                    prop_assert_eq!(not_judged.len(), usize::from(later));
                    for unknown in &not_judged {
                        prop_assert_eq!(unknown.state, "not-reported");
                        prop_assert_eq!(&unknown.needed_by, "processor-vulnerable");
                        prop_assert!(unknown.why.contains("atomos doctor --image"));
                    }
                }
                reading => {
                    prop_assert_eq!(findings, []);
                    prop_assert_eq!(
                        not_judged,
                        [NotJudged::of("the processor's flaws", "processor-vulnerable", &reading)]
                    );
                }
            }
        }
    }

    /// A rule that never applies, one that is silent, and one that finds
    /// nothing: what the table's machinery does with each, beyond the rules
    /// the table holds today.
    static NEVER: Rule = Rule {
        applies: super::Applies {
            when: "no image",
            to: |_| false,
        },
        ..super::PROCESSOR_VULNERABLE
    };
    static SILENT: Rule = Rule {
        effect: Effect::Silent("never-said"),
        ..super::PROCESSOR_VULNERABLE
    };
    static CLEAR: Rule = Rule {
        judge: |_, _, _| Outcome::default(),
        ..super::PROCESSOR_VULNERABLE
    };

    /// Requirement: decision 0154's kinds -- a rule that does not apply is
    /// not asked, a silent rule says nothing, and a rule's kind is its
    /// entry's, written as the catalogue writes it. Technique: decision
    /// table over applies and effect. Oracle: decision 0154's table of
    /// kinds.
    #[test]
    fn a_rule_that_does_not_apply_or_is_silent_says_nothing() {
        let machine = Inventory {
            flaws: Reading::Known(Known::read(vec![flaw("tsa", "Vulnerable")])),
            ..Inventory::default()
        };
        let requirements = Image {
            configuration: &Configuration {
                microcode: true,
                ..Configuration::default()
            },
            running: Running::Another,
            drivers: &Reading::Host,
        };
        for rules in [
            std::slice::from_ref(&NEVER),
            std::slice::from_ref(&SILENT),
            std::slice::from_ref(&CLEAR),
        ] {
            assert_eq!(judged_by(rules, &requirements, &machine), (vec![], vec![]));
        }
        // A silent rule says nothing, not even what it could not judge: a
        // virtual machine's flaws, the host's, are no line of it.
        let guest = Inventory {
            flaws: Reading::Host,
            ..Inventory::default()
        };
        assert_eq!(
            judged_by(std::slice::from_ref(&SILENT), &requirements, &guest),
            (vec![], vec![])
        );
        let (findings, _) = judged_by(RULES, &requirements, &machine);
        assert_eq!(
            findings.iter().map(Finding::said).collect::<Vec<_>>(),
            [
                "the kernel says the processor is affected, and no mitigation in effect, by tsa \
              (Vulnerable)"
            ]
        );
        assert_eq!(
            atomos_json::to_string(&findings).expect("JSON"),
            r#"[{"rule":"processor-vulnerable","evidence":{"kind":"flaws","facts":[{"name":"tsa","said":"Vulnerable"}]}}]"#
        );
        assert_eq!(
            [SILENT.effect, super::PROCESSOR_VULNERABLE.effect].map(Effect::word),
            ["silent", "held until acknowledged"]
        );
        // A silent rule has its own identifier and no entry; a rule that
        // raises one is named and kinded by it alone.
        assert_eq!((SILENT.id(), SILENT.entry()), ("never-said", None));
        assert!(!SILENT.is(atomos_catalogue::Kind::Held));
        // A finding is the same as another of the same rule and evidence.
        assert_eq!(findings, judged_by(RULES, &requirements, &machine).0);
        // A flaw since mended is never a contradiction of its
        // acknowledgement.
        assert!(!(super::PROCESSOR_VULNERABLE.contradicts)(
            &Inventory::default()
        ));
        assert_eq!(
            NotJudged::of(
                "the processor's flaws",
                "processor-vulnerable",
                &Reading::<()>::Host
            )
            .to_string(),
            "the processor's flaws, for processor-vulnerable: a virtual machine: its host has it, \
             and lets the guest see it only in part"
        ); // What could not be read is warned of; the other states are not.
        let unknown = |reading: &Reading<()>| NotJudged::of("x", "y", reading).unread();
        assert!(unknown(&Reading::Unread("sys/x".into())));
        assert!(!unknown(&Reading::Host) && !unknown(&Reading::NotReported("none".into())));
    }

    /// Requirement: decision 0154 (one finding per root cause), the brief
    /// fitnessengine item 4, and the review of 2026-12-25 -- a flaw the
    /// kernel says lacks microcode is the configuration's own where the
    /// image takes none; where it takes it and runs, its early microcode is
    /// loaded and the flaw still open, a finding with its remedy; where
    /// another system runs, or one whose identity is not known, the flaw is
    /// not judged, and the command that judges it is named (D-20261224-0220,
    /// no false alarm). Technique: equivalence partitioning over the build
    /// VM's three lines (two that lack microcode, one that does not), the
    /// image taking microcode or not, and the image running or not. Oracle:
    /// the kernel's lines as atomos-build10 wrote them on 2026-12-24.
    #[test]
    fn a_flaw_that_lacks_microcode_is_judged_where_the_image_runs() {
        let azure = vec![
            flaw("spec_rstack_overflow", "Vulnerable: Safe RET, no microcode"),
            flaw("spec_store_bypass", "Vulnerable"),
            flaw(
                "tsa",
                "Vulnerable: Clear CPU buffers attempted, no microcode",
            ),
        ];
        let named = |microcode: bool, running: Running, flaws: Vec<Vulnerability>| {
            let machine = Inventory {
                flaws: Reading::Known(Known::read(flaws)),
                ..Inventory::default()
            };
            let image = Image {
                configuration: &Configuration {
                    microcode,
                    ..Configuration::default()
                },
                running,
                drivers: &Reading::Host,
            };
            let (findings, not_judged) = judged_by(RULES, &image, &machine);
            (
                findings.iter().map(Finding::said).collect::<Vec<_>>(),
                not_judged
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
            )
        };
        let store_bypass = "the kernel says the processor is affected, and no mitigation in \
                            effect, by spec_store_bypass (Vulnerable)";
        for running in [Running::TheImage, Running::Another] {
            // The image carries no microcode, a virtual machine's: the flaws
            // that lack it are its host's, wherever it runs.
            assert_eq!(
                named(false, running, azure.clone()),
                (vec![store_bypass.to_owned()], vec![])
            );
            assert_eq!(
                named(false, running, vec![azure[0].clone(), azure[2].clone()]),
                (vec![], vec![])
            );
        }
        // The image runs: its microcode is loaded, and the flaws are open.
        assert_eq!(
            named(true, Running::TheImage, azure.clone()),
            (
                vec![
                    "the kernel says the processor is affected, and no mitigation in effect, by \
                     spec_rstack_overflow (Vulnerable: Safe RET, no microcode), spec_store_bypass \
                     (Vulnerable), tsa (Vulnerable: Clear CPU buffers attempted, no microcode) -- \
                     the image's microcode is loaded and lacks the fix: update the machine's \
                     firmware to its maker's newest; until then the flaw stays open, and a \
                     program on the machine may read what another keeps"
                        .to_owned()
                ],
                vec![]
            )
        );
        // Another system runs: what lacks microcode is not judged yet.
        assert_eq!(
            named(true, Running::Another, azure.clone()),
            (
                vec![store_bypass.to_owned()],
                vec![
                    "the processor's flaws that lack microcode, for processor-vulnerable: not \
                     reported: the kernel says the microcode running now lacks what mitigates \
                     spec_rstack_overflow, tsa, and the image's own is loaded only where the \
                     image runs: `atomos doctor --image` on the machine once it runs the image \
                     judges it"
                        .to_owned()
                ]
            )
        );
    }

    /// What `rule` alone makes of `machine`, for an image that takes
    /// microcode where `microcode` says and runs as `running`: each finding
    /// and each line not judged, as said.
    fn said_by(
        rule: &'static Rule,
        machine: &Inventory,
        running: Running,
        configuration: &Configuration,
    ) -> (Vec<String>, Vec<String>) {
        let image = Image {
            configuration,
            running,
            drivers: &Reading::Host,
        };
        let (findings, not_judged) = judged_by(std::slice::from_ref(rule), &image, machine);
        (
            findings.iter().map(Finding::said).collect(),
            not_judged.iter().map(ToString::to_string).collect(),
        )
    }

    /// A known reading of `state`.
    fn known<T>(state: T) -> Reading<T> {
        Reading::Known(Known::read(state))
    }

    /// What [`super::MEMORY_READABLE_AFTER_RESET`] says of a machine whose
    /// memory encryption reads `encryption` and whose graphics cards are
    /// `graphics`, for an image that carries a session on its screen.
    fn memory_beside(
        encryption: Reading<MemoryEncryption>,
        graphics: Vec<Card>,
        running: Running,
        microcode: bool,
    ) -> (Vec<String>, Vec<String>) {
        let machine = Inventory {
            memory_encryption: encryption,
            graphics,
            ..Inventory::default()
        };
        said_by(
            &super::MEMORY_READABLE_AFTER_RESET,
            &machine,
            running,
            &Configuration {
                microcode,
                desktop: true,
                ..Configuration::default()
            },
        )
    }

    /// What [`super::MEMORY_READABLE_AFTER_RESET`] says of a machine whose
    /// memory encryption reads `encryption`, no graphics card.
    fn memory_said(
        encryption: Reading<MemoryEncryption>,
        running: Running,
        microcode: bool,
    ) -> (Vec<String>, Vec<String>) {
        memory_beside(encryption, Vec::new(), running, microcode)
    }

    /// The finding's words before its evidence.
    const NOT_ENCRYPTED: &str = "the memory is not encrypted, so that a reset into a program of \
                                 a thief's own, or a memory module taken out, reads every key \
                                 and every open file it holds:";

    /// Verifies: M4.202, D-20261224-0220. Technique: decision-table. Oracle: specification.
    ///
    /// Inputs: the reading's state (each known state, not reported --
    /// among it AMD's SME unused where nothing says TSME --, unread, the
    /// host's), the image running or not, and the configuration (which the
    /// rule applies to whatever it says). Decided by: decision 0099's four
    /// states and the coordinator's ruling on attack-r34 (2), 2026-12-30
    /// 23:34 -- memory known not encrypted where the processor can encrypt
    /// it is held until acknowledged; a processor that cannot is the plain
    /// fact, no finding; a fact not known is one neutral line. The breaker
    /// -- a finding where the processor cannot encrypt memory -- is the row
    /// of `None`.
    #[test]
    fn memory_not_encrypted_is_held_where_the_processor_can_and_the_fact_where_it_cannot() {
        let tme = format!(
            "{NOT_ENCRYPTED} the processor has Intel's Total Memory Encryption (TME), and it is \
             off -- switch Total Memory Encryption on in the firmware's settings"
        );
        let line = |reading: &Reading<MemoryEncryption>| {
            NotJudged::of(
                "whether the processor encrypts memory",
                "memory-readable-after-reset",
                reading,
            )
            .to_string()
        };
        for microcode in [false, true] {
            for running in [Running::TheImage, Running::Another] {
                // The plain fact: the processor cannot, or memory is
                // encrypted -- nothing said.
                for quiet in [
                    MemoryEncryption::None,
                    MemoryEncryption::On(Technology::Sme),
                    MemoryEncryption::On(Technology::Tsme),
                ] {
                    assert_eq!(
                        memory_said(known(quiet), running, microcode),
                        (vec![], vec![]),
                        "{quiet:?}"
                    );
                }
                // Intel's TME off is the firmware's: judged whatever runs.
                let off = known(MemoryEncryption::Off(Offered::Tme));
                assert_eq!(
                    memory_said(off, running, microcode),
                    (vec![tme.clone()], vec![])
                );
                // Not known: one neutral line, no finding -- among it SME
                // not in use where nothing says TSME.
                for reading in [
                    Reading::Host,
                    Reading::NotReported("no modalias".into()),
                    Reading::NotReported("AMD's SME is not in use, and nothing says TSME".into()),
                    Reading::Unread("sys/x".into()),
                ] {
                    assert_eq!(
                        memory_said(reading.clone(), running, microcode),
                        (vec![], vec![line(&reading)])
                    );
                }
            }
        }
    }

    /// Verifies: M4.202. Technique: partition. Oracle: specification.
    ///
    /// Inputs: the image running or not, for AMD's SME off and Intel's TME
    /// on, and AMD's Raven graphics listed or not beside SME off. Decided by: `sme_enable` of Linux 7.3.10, which switches
    /// SME on only where the line asks for it; `detect_tme_early` of the
    /// same, which drops TME's feature where the firmware left it off -- so
    /// each is judged where the image runs; and `amd_cc_platform_has`
    /// (`arch/x86/coco/core.c`:78-79), the kernel's SME mask alone, which
    /// TSME never sets -- so beside a Raven the remedy is TSME. A finding
    /// is held, its evidence named by its way, and never contradicts its
    /// acknowledgement.
    #[test]
    fn amd_s_sme_and_intel_s_tme_on_are_judged_where_the_image_runs() {
        let doctor = "`atomos doctor --image` on the machine once it runs the image judges it";
        let sme_off = format!(
            "{NOT_ENCRYPTED} the processor has AMD's Secure Memory Encryption (SME), and it is \
             off -- "
        );
        for microcode in [false, true] {
            let off = || known(MemoryEncryption::Off(Offered::Sme));
            let either = format!(
                "{sme_off}switch Secure Memory Encryption, or Transparent SME, on in the \
                 firmware's settings"
            );
            assert_eq!(
                memory_said(off(), Running::TheImage, microcode),
                (vec![either.clone()], vec![])
            );
            // Beside a Raven, TSME alone; beside another card, either.
            assert_eq!(
                memory_beside(off(), vec![intel(), raven()], Running::TheImage, microcode),
                (
                    vec![format!(
                        "{sme_off}switch Transparent SME on in the firmware's settings, and \
                         Secure Memory Encryption off: amdgpu refuses AMD's card 1002:15dd at \
                         0000:05:00.0, of AMD's Raven family, under SME, never under TSME, which \
                         encrypts memory all the same"
                    )],
                    vec![]
                )
            );
            assert_eq!(
                memory_beside(off(), vec![intel()], Running::TheImage, microcode),
                (vec![either], vec![])
            );
            assert_eq!(
                memory_said(off(), Running::Another, microcode),
                (
                    vec![],
                    vec![format!(
                        "whether the processor encrypts memory, for memory-readable-after-reset: \
                         not reported: AMD's SME is asked for by the image's command line, and \
                         another system runs: {doctor}"
                    )]
                )
            );
            let on = || known(MemoryEncryption::On(Technology::Tme));
            assert_eq!(
                memory_said(on(), Running::TheImage, microcode),
                (vec![], vec![])
            );
            assert_eq!(
                memory_said(on(), Running::Another, microcode),
                (
                    vec![],
                    vec![format!(
                        "whether the processor encrypts memory, for memory-readable-after-reset: \
                         not reported: the kernel that runs keeps TME's feature, and another \
                         system runs, whose kernel may keep it whatever the firmware did: {doctor}"
                    )]
                )
            );
        }
        // Intel's TME off beside a Raven: the firmware's TME, as ever.
        assert_eq!(
            memory_beside(
                known(MemoryEncryption::Off(Offered::Tme)),
                vec![raven()],
                Running::TheImage,
                false
            )
            .0,
            [format!(
                "{NOT_ENCRYPTED} the processor has Intel's Total Memory Encryption (TME), and it \
                 is off -- switch Total Memory Encryption on in the firmware's settings"
            )]
        );
        assert!(super::MEMORY_READABLE_AFTER_RESET.is(atomos_catalogue::Kind::Held));
        let machine = Inventory {
            memory_encryption: known(MemoryEncryption::Off(Offered::Tme)),
            ..Inventory::default()
        };
        let image = Image {
            configuration: &Configuration::default(),
            running: Running::Another,
            drivers: &Reading::Host,
        };
        let rule = std::slice::from_ref(&super::MEMORY_READABLE_AFTER_RESET);
        assert_eq!(
            atomos_json::to_string(&judged_by(rule, &image, &machine).0).expect("JSON"),
            r#"[{"rule":"memory-readable-after-reset","evidence":{"kind":"memory-encryption","facts":{"offered":"tme","ravens":[]}}}]"#
        );
        assert!(!(super::MEMORY_READABLE_AFTER_RESET.contradicts)(
            &Inventory::default()
        ));
    }

    /// Verifies: M4.202. Technique: partition. Oracle: specification.
    ///
    /// For an image that draws on no card, SME off beside AMD's Raven
    /// graphics names SME or TSME, as on a machine without a Raven: the
    /// driver's refusal is no concern of it (the ruling on review 2's
    /// decision 2, (a)). Inputs: the image's desktop, a Raven beside SME
    /// off. Decided by: `amd_cc_platform_has`, which TSME never sets, and
    /// the rule's table.
    #[test]
    fn a_headless_image_beside_a_raven_is_told_sme_or_tsme() {
        let either = format!(
            "{NOT_ENCRYPTED} the processor has AMD's Secure Memory Encryption (SME), and it is \
             off -- switch Secure Memory Encryption, or Transparent SME, on in the firmware's \
             settings"
        );
        let headless = Inventory {
            memory_encryption: known(MemoryEncryption::Off(Offered::Sme)),
            graphics: vec![raven()],
            ..Inventory::default()
        };
        let said = |desktop| {
            said_by(
                &super::MEMORY_READABLE_AFTER_RESET,
                &headless,
                Running::TheImage,
                &Configuration {
                    microcode: true,
                    desktop,
                    ..Configuration::default()
                },
            )
            .0
        };
        assert_eq!(said(false), std::slice::from_ref(&either));
        assert_ne!(said(true), [either]);
    }

    /// AMD's Raven graphics, as the kernel lists the function.
    fn raven() -> Card {
        Card {
            address: "0000:05:00.0".to_owned(),
            vendor: 0x1002,
            device: 0x15dd,
            model: None,
        }
    }

    /// Intel's integrated graphics of the test laptop.
    fn intel() -> Card {
        Card {
            address: "0000:00:02.0".to_owned(),
            vendor: 0x8086,
            device: 0xa7a0,
            model: None,
        }
    }

    /// What [`super::GRAPHICS_REFUSED_BY_MEMORY_ENCRYPTION`] says of a
    /// machine whose kernel's use of SME reads `sme` and whose graphics
    /// cards are `graphics`, its memory encryption as a default's, for an
    /// image that carries a session on its screen.
    fn graphics_said(
        sme: Reading<KernelSme>,
        graphics: Vec<Card>,
        running: Running,
    ) -> (Vec<String>, Vec<String>) {
        graphics_for(true, sme, graphics, running)
    }

    /// The same, for an image that carries a session on the machine's own
    /// screen where `desktop` says so.
    fn graphics_for(
        desktop: bool,
        sme: Reading<KernelSme>,
        graphics: Vec<Card>,
        running: Running,
    ) -> (Vec<String>, Vec<String>) {
        let machine = Inventory {
            kernel_sme: sme,
            graphics,
            ..Inventory::default()
        };
        said_by(
            &super::GRAPHICS_REFUSED_BY_MEMORY_ENCRYPTION,
            &machine,
            running,
            &Configuration {
                microcode: false,
                desktop,
                ..Configuration::default()
            },
        )
    }

    /// Verifies: M4.202. Technique: decision-table. Oracle: specification.
    ///
    /// A machine whose graphics would stop under SME is a finding of the
    /// hardware's, held, never a machine left without its driver silently;
    /// its remedy names TSME first, and only for an image that carries a
    /// session on the screen. Inputs: the image's desktop, the kernel's use
    /// of SME (used, unused where the image runs, not offered, the host's)
    /// and the graphics cards (a Raven, another). Decided by: amdgpu's
    /// refusal of `CHIP_RAVEN` under `cc_platform_has(CC_ATTR_MEM_ENCRYPT)`
    /// (Linux 7.3.10, `amdgpu_drv.c`:2419-2428), the kernel's SME mask alone
    /// (`arch/x86/coco/core.c`:78-79), which TSME never sets; the ruling on
    /// review 2's decision 2, (a): the rule applies where a desktop draws.
    #[test]
    fn raven_s_graphics_under_sme_is_held_and_nowhere_else() {
        let used = || known(KernelSme::Used);
        let held = "the kernel encrypts memory with AMD's SME, and amdgpu refuses AMD's card \
                    1002:15dd at 0000:05:00.0, of AMD's Raven family: the screen stays on the \
                    firmware's picture, without its driver -- switch Secure Memory Encryption off and \
                    Transparent SME on in the firmware's settings, where it offers TSME: memory \
                    stays encrypted, and amdgpu takes the graphics; where it does not, SME off \
                    leaves memory unencrypted (memory-readable-after-reset); or acknowledge it";
        for running in [Running::TheImage, Running::Another] {
            // SME used: held where a Raven is there, nothing where none is.
            assert_eq!(
                graphics_said(used(), vec![intel(), raven()], running),
                (vec![held.to_owned()], vec![])
            );
            assert_eq!(
                graphics_said(used(), vec![intel()], running),
                (vec![], vec![])
            );
            // The breaker's side: no SME the kernel uses -- nothing, Raven
            // or not.
            for quiet in [known(KernelSme::NotOffered), Reading::Host] {
                assert_eq!(
                    graphics_said(quiet, vec![raven()], running),
                    (vec![], vec![])
                );
            }
        }
        // SME not in use where the image, which asks for it, runs: the
        // driver takes the GPU, whatever TSME does.
        assert_eq!(
            graphics_said(known(KernelSme::Unused), vec![raven()], Running::TheImage),
            (vec![], vec![])
        );
        // An image that carries no session on the screen: no part of it
        // draws on the card, and the rule does not apply -- SME used and a
        // Raven there, held only for an image with a desktop.
        for running in [Running::TheImage, Running::Another] {
            assert_eq!(
                graphics_for(false, used(), vec![raven()], running),
                (vec![], vec![])
            );
            assert_eq!(
                graphics_for(true, used(), vec![raven()], running),
                (vec![held.to_owned()], vec![])
            );
        }
        let rule = &super::GRAPHICS_REFUSED_BY_MEMORY_ENCRYPTION;
        assert!(rule.is(atomos_catalogue::Kind::Held));
        assert!(!(rule.contradicts)(&Inventory::default()));
    }

    /// Verifies: M4.202, D-20261224-0220. Technique: partition. Oracle: specification.
    ///
    /// Where whether the image's kernel uses SME is not known, a Raven is
    /// said as not judged, naming the command that judges it, and nothing
    /// is said where none is. Inputs: the three readings that leave it
    /// open and the graphics cards. Decided by: the four
    /// states ([`crate::fact`]).
    #[test]
    fn raven_s_graphics_where_the_image_s_sme_is_not_known_is_not_judged() {
        let subject = "whether the kernel encrypts memory with SME, for \
                       graphics-refused-by-memory-encryption";
        let later = format!(
            "{subject}: not reported: AMD's card 1002:15dd at 0000:05:00.0 is of AMD's Raven \
             family, which amdgpu refuses while the kernel encrypts memory with SME; whether the image's \
             kernel does is known where it runs: `atomos doctor --image` on the machine once it \
             runs the image judges it"
        );
        for (unknown, said) in [
            (known(KernelSme::Unused), later),
            (
                Reading::NotReported("no modalias".into()),
                format!("{subject}: not reported: no modalias"),
            ),
            (
                Reading::Unread("sys/x".into()),
                format!("{subject}: could not be read: sys/x"),
            ),
        ] {
            assert_eq!(
                graphics_said(unknown.clone(), vec![raven()], Running::Another),
                (vec![], vec![said])
            );
            assert_eq!(
                graphics_said(unknown, vec![intel()], Running::Another),
                (vec![], vec![])
            );
        }
    }

    /// Requirement: brief onecatalogue item 4 (decision 0154, roadmap
    /// M0.613) -- a rule's finding is the catalogue's entry, by reference:
    /// its identifier and its kind are the entry's, and every entry the
    /// fitness rules raise is a rule's, one each. Technique: exhaustive over
    /// the table. Oracle: `atomos_catalogue::fitness::ENTRIES`.
    #[test]
    fn every_rule_raises_its_entry_of_the_one_catalogue_and_is_named_by_it() {
        let raised: Vec<&Rule> = RULES.iter().filter(|rule| rule.entry().is_some()).collect();
        assert_eq!(raised.len(), atomos_catalogue::fitness::ENTRIES.len());
        for (rule, entry) in raised.into_iter().zip(atomos_catalogue::fitness::ENTRIES) {
            assert!(rule.entry().is_some_and(|own| std::ptr::eq(own, *entry)));
            assert_eq!(rule.id(), entry.id);
            assert!(rule.is(entry.kind));
        }
        assert!(super::PROCESSOR_VULNERABLE.is(atomos_catalogue::Kind::Held));
        assert!(!super::PROCESSOR_VULNERABLE.is(atomos_catalogue::Kind::Refused));
    }

    /// Requirement: D-20261224-0220 item 3 -- every rule cites its source
    /// and the documentation is generated from the table. Technique: golden
    /// file (`ATOMOS_BLESS=1` writes it again). Oracle: the table itself, and
    /// the kernel's ABI's words, held by their text.
    #[test]
    fn every_rule_is_documented_with_its_source_s_words() {
        let documented = super::documented();
        for rule in RULES {
            assert!(!rule.source.quotation.is_empty() && !rule.source.place.is_empty());
            assert!(documented.contains(rule.source.quotation), "{}", rule.id());
        }
        assert!(documented.contains("CPU is affected and no mitigation in effect"));
        atomos_testkit::golden::held(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/fitness/rules.md"),
            &documented,
        );
    }

    /// What [`DEVICE_WITHOUT_DRIVER`] makes of a machine whose devices the
    /// drivers make `drivers` of, for an image that uses `uses` and runs as
    /// `running`: each finding's words and subject, and each line not
    /// judged.
    fn devices_judged(
        uses: Uses,
        running: Running,
        drivers: &Reading<Devices>,
    ) -> (Vec<(String, Option<String>)>, Vec<String>) {
        let image = Image {
            configuration: &Configuration {
                microcode: true,
                desktop: false,
                uses,
                sockets: Vec::new(),
            },
            running,
            drivers,
        };
        let (findings, not_judged) = judged_by(
            std::slice::from_ref(&DEVICE_WITHOUT_DRIVER),
            &image,
            &Inventory::default(),
        );
        (
            findings
                .iter()
                .map(|finding| (finding.said(), finding.subject().map(str::to_owned)))
                .collect(),
            not_judged.iter().map(ToString::to_string).collect(),
        )
    }

    /// Requirement: M8.46 (the study hardwarefitness §4.2, the display
    /// row) -- read from a machine, not drawn by hand: on a laptop whose
    /// bound graphics works, a second display function (03h 80h) without a
    /// driver raises nothing, nor does a second Wi-Fi card beside a working
    /// one; the camera no module matches is held, said once. Technique:
    /// the reader's fixture judged by the rule, every function used.
    /// Oracle: §4.2's table (never a second function behind a bound one)
    /// and the sysfs-bus-pci ABI's files the fixture lays.
    #[test]
    fn a_laptop_read_raises_only_the_function_none_of_whose_devices_works() {
        let root = tempfile::tempdir().expect("a directory");
        crate::devices::tests::laptop(root.path());
        let drivers = crate::devices::read(root.path());
        let (held, unknown) = devices_judged(Uses::ALL, Running::TheImage, &drivers);
        assert_eq!(
            held.into_iter()
                .map(|(_, subject)| subject)
                .collect::<Vec<_>>(),
            [Some("3-3".to_owned())]
        );
        assert!(unknown.is_empty(), "{unknown:?}");
        // The breaker: the bound graphics gone, the second function is
        // the screen's only one, and held.
        std::fs::remove_file(root.path().join("sys/bus/pci/devices/0000:00:02.0/driver"))
            .expect("unbound");
        std::fs::write(
            root.path().join("sys/bus/pci/devices/0000:00:02.0/class"),
            "0x060000\n",
        )
        .expect("no display");
        let drivers = crate::devices::read(root.path());
        let (held, _) = devices_judged(Uses::ALL, Running::TheImage, &drivers);
        assert_eq!(
            held.into_iter()
                .map(|(_, subject)| subject)
                .collect::<Vec<_>>(),
            [Some("0000:00:02.1".to_owned()), Some("3-3".to_owned())]
        );
    }

    /// The devices `driverless` without a driver, the functions `working`
    /// with one, known.
    fn known_devices(working: &[Function], driverless: Vec<Device>) -> Reading<Devices> {
        Reading::Known(Known::read(Devices {
            working: working.iter().copied().collect(),
            driverless,
        }))
    }

    /// Requirement: M8.46 (D-20261224-0220; the study hardwarefitness
    /// §4.2) -- a device without a driver is held only where its function
    /// is one the configuration uses and no device of it works; never a
    /// second display function behind a bound one, a disk's controller or
    /// a socket's, which the minimum
    /// holds; judged where the image runs and not judged elsewhere, nor
    /// where the drivers are not known. Technique: decision table over the
    /// function used, the function working, where the image runs and the reading's state. Oracle: §4.2's table,
    /// row by row.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "a decision table, one row a case with the finding it raises"
    )]
    fn a_device_without_a_driver_is_held_where_its_function_is_used_and_none_works() {
        let wifi = driverless(
            Function::Wireless,
            Bus::Pci,
            "0000:03:00.0",
            [0x14c3, 0x0616],
        );
        let gpu = driverless(
            Function::Display,
            Bus::Pci,
            "0000:01:00.0",
            [0x1002, 0x7480],
        );
        let sound = driverless(Function::Sound, Bus::Pci, "0000:00:1f.3", [0x8086, 0x51ca]);
        let camera = driverless(Function::Camera, Bus::Usb, "3-3", [0x0c45, 0x6366]);
        let bluetooth = driverless(Function::Bluetooth, Bus::Usb, "3-2", [0x8087, 0x0033]);
        let storage = driverless(
            Function::Storage,
            Bus::Pci,
            "0000:05:00.0",
            [0x1000, 0x0097],
        );
        let ethernet = driverless(
            Function::Ethernet,
            Bus::Pci,
            "0000:06:00.0",
            [0x8086, 0x15f3],
        );
        let wireless = Uses {
            wireless: true,
            ..Uses::NONE
        };
        // Wi-Fi used, no Wi-Fi device working: held, the device its
        // subject.
        assert_eq!(
            devices_judged(
                wireless,
                Running::TheImage,
                &known_devices(&[], vec![wifi.clone()])
            ),
            (
                vec![(
                    "the image has no driver for the Wi-Fi controller 14c3:0616 at PCI \
                     0000:03:00.0: no module of its kernel matches it, so Wi-Fi does not work on \
                     this machine -- a limit of the kernel's support for the hardware, not of this \
                     machine"
                        .to_owned(),
                    Some("0000:03:00.0".to_owned())
                )],
                vec![]
            )
        );
        // Another Wi-Fi device works: nothing.
        assert_eq!(
            devices_judged(
                wireless,
                Running::TheImage,
                &known_devices(&[Function::Wireless], vec![wifi.clone()])
            ),
            (vec![], vec![])
        );
        // Wi-Fi not used: the rule does not apply.
        assert_eq!(
            devices_judged(
                Uses::NONE,
                Running::TheImage,
                &known_devices(&[], vec![wifi.clone()])
            ),
            (vec![], vec![])
        );
        // A screen used: a graphics card without a driver is held, unless
        // a display function works already (a board management
        // controller's VGA is none: the reader's).
        let display = Uses {
            display: true,
            ..Uses::NONE
        };
        assert_eq!(
            devices_judged(
                display,
                Running::TheImage,
                &known_devices(&[Function::Display], vec![gpu.clone()])
            ),
            (vec![], vec![])
        );
        let (held, _) = devices_judged(display, Running::TheImage, &known_devices(&[], vec![gpu]));
        assert_eq!(held.len(), 1);
        assert!(
            held[0].0.ends_with(
                "the screen is drawn by the firmware's framebuffer alone, unaccelerated, at the \
                 resolution the firmware set on this machine -- a limit of the kernel's support \
                 for the hardware, not of this machine"
            ),
            "{held:?}"
        );
        // Every function used: sound, a camera and Bluetooth, each its own
        // finding; a disk's controller and a socket's are the minimum's.
        let (held, _) = devices_judged(
            Uses::ALL,
            Running::TheImage,
            &known_devices(&[], vec![storage, ethernet, sound, camera, bluetooth]),
        );
        assert_eq!(
            held.iter()
                .map(|(_, subject)| subject.clone())
                .collect::<Vec<_>>(),
            [
                Some("0000:00:1f.3".to_owned()),
                Some("3-3".to_owned()),
                Some("3-2".to_owned())
            ]
        );
        // Another system runs: its drivers are not the image's, and nothing
        // is judged -- said once, naming what judges it.
        let (held, unknown) =
            devices_judged(wireless, Running::Another, &known_devices(&[], vec![wifi]));
        assert_eq!(held, vec![]);
        assert_eq!(unknown.len(), 1);
        assert!(
            unknown[0]
                .starts_with("the devices' drivers, for device-without-driver: not reported:")
                && unknown[0].contains("Setup on the image's own medium"),
            "{unknown:?}"
        );
        // The drivers not known: not judged, in their state.
        assert_eq!(
            devices_judged(
                wireless,
                Running::TheImage,
                &Reading::NotReported("no tables".into())
            ),
            (
                vec![],
                vec![
                    "the devices' drivers, for device-without-driver: not reported: no tables"
                        .to_owned()
                ]
            )
        );
        // The rule's finding as a record names it; a flaw's has no subject.
        let found = known_devices(
            &[],
            vec![driverless(
                Function::Bluetooth,
                Bus::Usb,
                "1-4",
                [0x8087, 0x0026],
            )],
        );
        let image = Image {
            configuration: &Configuration {
                microcode: true,
                desktop: false,
                uses: Uses::ALL,
                sockets: Vec::new(),
            },
            running: Running::TheImage,
            drivers: &found,
        };
        let (findings, _) = judged_by(RULES, &image, &Inventory::default());
        assert_eq!(
            atomos_json::to_string(&findings).expect("JSON"),
            r#"[{"rule":"device-without-driver","evidence":{"kind":"device-without-driver","facts":{"function":"bluetooth","bus":"usb","slot":"1-4","vendor":"8087","product":"0026"}}}]"#
        );
        let flaw = Finding::raised(
            &super::PROCESSOR_VULNERABLE,
            Known::read(Evidence::Flaws(vec![])),
        );
        assert_eq!(flaw.subject(), None);
        assert!(!(DEVICE_WITHOUT_DRIVER.contradicts)(&Inventory::default()));
        assert_eq!(
            Uses::ALL.functions().collect::<Vec<_>>(),
            [
                Function::Wireless,
                Function::Display,
                Function::Sound,
                Function::Camera,
                Function::Bluetooth
            ]
        );
        assert_eq!(Uses::NONE.functions().count(), 0);
        assert_eq!(Uses::default(), Uses::NONE);
    }

    /// A machine as the property draws it: its devices without a driver,
    /// each the index of its function, its maker and its model; whether
    /// each function has a device that works; and the five switches of
    /// what the configuration uses.
    type Drawn = (Vec<(usize, u16, u16)>, Vec<bool>, Vec<bool>);

    /// The devices of a machine as the property draws them: each a
    /// function, a maker and a model.
    fn machines_devices() -> impl Strategy<Value = Drawn> {
        (
            proptest::collection::vec((0..Function::ALL.len(), any::<u16>(), any::<u16>()), 0..8),
            proptest::collection::vec(any::<bool>(), Function::ALL.len()),
            proptest::collection::vec(any::<bool>(), 5),
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Requirement: M8.46 and D-20261224-0220 (no false alarm, by
        /// construction) -- a finding only for a function the configuration
        /// uses, of a device without a driver, where no device of its
        /// function works; one a device. Technique: property over
        /// generated machines and configurations. Oracle: §4.2's table as
        /// predicates over the generator's own draws -- the functions used
        /// by the five switches drawn, the working functions drawn.
        #[test]
        fn a_finding_is_only_of_a_used_function_none_of_whose_devices_works(
            (drawn, working, used) in machines_devices(),
        ) {
            let uses = Uses {
                wireless: used[0],
                display: used[1],
                sound: used[2],
                camera: used[3],
                bluetooth: used[4],
            };
            let working: Vec<Function> = Function::ALL
                .into_iter()
                .zip(&working)
                .filter_map(|(function, works)| works.then_some(function))
                .collect();
            let devices: Vec<Device> = drawn
                .iter()
                .enumerate()
                .map(|(at, (function, vendor, product))| {
                    driverless(Function::ALL[*function], Bus::Pci, &format!("0000:{at:02x}:00.0"), [*vendor, *product])
                })
                .collect();
            let used_by = |function: Function| match function {
                Function::Wireless => used[0],
                Function::Display => used[1],
                Function::Sound => used[2],
                Function::Camera => used[3],
                Function::Bluetooth => used[4],
                Function::Storage | Function::Ethernet => false,
            };
            let mut expected: Vec<Option<String>> = devices
                .iter()
                .filter(|device| {
                    used_by(device.function) && !working.contains(&device.function)
                })
                .map(|device| Some(device.slot.clone()))
                .collect();
            let (held, unknown) = devices_judged(
                uses,
                Running::TheImage,
                &known_devices(&working, devices),
            );
            let mut subjects: Vec<Option<String>> =
                held.into_iter().map(|(_, subject)| subject).collect();
            subjects.sort();
            expected.sort();
            prop_assert_eq!(subjects, expected);
            prop_assert!(unknown.is_empty());
        }
    }
}

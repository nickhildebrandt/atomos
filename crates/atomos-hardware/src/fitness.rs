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
//! The kinds are decision 0154's ([`Effect`]): refused, held until the
//! machine's file acknowledges it, information, silent. There is no fifth,
//! "advice", kind: 0154 rules a recommendation tier out.

use serde::{Deserialize, Serialize};

use crate::devices::{Device, Devices, Function};
use crate::fact::{Known, Reading};
use crate::inventory::Inventory;
use crate::vulnerability::Vulnerability;

/// What an image's configuration says that the rules apply by, derived at
/// its build (`atomos_config::requirements::configuration`) and carried in
/// its build's record, so that every place that judges a machine -- the
/// installer, `atomos doctor`, which reads the record and no configuration
/// -- judges it by the same: never a role (D-20261223-0828), only what the
/// configuration contains.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Configuration {
    /// Whether the image takes the processors' microcode -- `proprietary:
    /// true` on a machine of its own (Q-521): where it does not, a flaw the
    /// kernel says lacks microcode is `proprietary-left-out`'s, the one root
    /// cause (decision 0154), and no finding of the hardware's.
    pub microcode: bool,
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
    /// Bluetooth: the category named (decision 0226).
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
    /// machine runs, an installer medium that started the machine's own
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

/// What a finding of a rule does: one of decision 0154's kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Effect {
    /// What cannot be: the installer refuses the machine.
    Refused,
    /// Held until the machine's file acknowledges it with a reason: the
    /// installer writes nothing before.
    Held,
    /// No bearing on security, reliability or correctness: said, `note[..]`.
    Information,
    /// Nothing is said: the rule documents why a fact is not judged.
    Silent,
}

impl Effect {
    /// Its word, as the catalogue's kinds are written.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::Held => "held until acknowledged",
            Self::Information => "information",
            Self::Silent => "silent",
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
    /// The identifier of its finding, the catalogue's entry.
    pub id: &'static str,
    /// Where it comes from.
    pub source: Source,
    /// When it applies.
    pub applies: Applies,
    /// What it reads, and how sure that is.
    pub reads: &'static str,
    /// What a finding of it does.
    pub kind: Effect,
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
pub static RULES: &[Rule] = &[PROCESSOR_VULNERABLE, DEVICE_WITHOUT_DRIVER];

/// The processor's flaws mitigated (the study hardwarefitness, table row
/// 17): every machine of its own runs programs that must not read each
/// other's data.
pub const PROCESSOR_VULNERABLE: Rule = Rule {
    id: "processor-vulnerable",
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
            lists none or was started with `mitigations=off`. A flaw the kernel says lacks \
            microcode is the microcode's that runs now: on an image that takes none \
            (`proprietary: false`) it is `proprietary-left-out`'s, one root cause and one \
            finding; on one that takes it, judged like any other where the image runs -- the \
            running system's `IMAGE_ID` and `IMAGE_VERSION` are the build's, so its early \
            microcode is loaded -- and not reported where another system runs, or one whose \
            identity is not known",
    kind: Effect::Held,
    says: "the kernel says the processor is affected, and no mitigation in effect, by",
    // A flaw the kernel no longer says may have been mended -- by a later
    // microcode, a firmware or a kernel -- and an acknowledgement of it is
    // then no mistake of the configuration's: never contradicted.
    contradicts: never,
    judge: flaws,
};

/// A device the image uses and has no driver for (the study
/// hardwarefitness, table row 16 and section 4.2): Wi-Fi, a screen, sound,
/// a camera or Bluetooth the configuration uses, and no device of the
/// machine's of it with a driver. What the disks and the sockets of the
/// minimum need is the minimum's: a controller without a driver is named
/// beside the shortfall it explains ([`crate::judged`]).
pub const DEVICE_WITHOUT_DRIVER: Rule = Rule {
    id: "device-without-driver",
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
    kind: Effect::Held,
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
        not_judged: Some(NotJudged::of("the devices' drivers", rule.id, reading)),
    };
    let Reading::Known(devices) = image.drivers else {
        return Outcome {
            raised: Vec::new(),
            not_judged: Some(NotJudged::of(
                "the devices' drivers",
                rule.id,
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

/// What [`PROCESSOR_VULNERABLE`] makes of `inventory` for `image`: each
/// flaw unmitigated. One the kernel says lacks microcode lacks the microcode
/// running now: on an image that takes none it is `proprietary-left-out`'s,
/// the one root cause; on one that takes it and runs, its early microcode
/// is loaded and the flaw still open -- a finding like any other; where
/// another system runs, the image's microcode is not loaded, and the flaw
/// is not judged until `atomos doctor --image` runs on the image.
fn flaws(rule: &'static Rule, image: Image<'_>, inventory: &Inventory) -> Outcome {
    let Reading::Known(flaws) = &inventory.flaws else {
        return Outcome {
            raised: Vec::new(),
            not_judged: Some(NotJudged::of(
                "the processor's flaws",
                rule.id,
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
            rule.id,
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
            Self::DeviceWithoutDriver(device) => write!(
                formatter,
                "{device}: no module of its kernel matches it, so {} on this machine -- a limit \
                 of the kernel's support for the hardware, not of this machine",
                device.function.costs()
            ),
        }
    }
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
        serializer.serialize_str(self.id)
    }
}

/// Rules are one where their identifiers are.
impl PartialEq for Rule {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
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
            Evidence::Flaws(_) => None,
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
        if !(rule.applies.to)(image.configuration) || rule.kind == Effect::Silent {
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
            rule.id,
            rule.applies.when,
            rule.reads,
            rule.source.work,
            rule.source.place,
            rule.source.quotation,
            rule.kind.word()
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
    use crate::inventory::Inventory;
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
                configuration: &Configuration { microcode, uses: Uses::NONE, sockets: Vec::new() },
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
        kind: Effect::Silent,
        ..super::PROCESSOR_VULNERABLE
    };
    static CLEAR: Rule = Rule {
        judge: |_, _, _| Outcome::default(),
        ..super::PROCESSOR_VULNERABLE
    };

    /// Requirement: decision 0154's kinds -- a rule that does not apply is
    /// not asked, a silent rule says nothing, and each kind is written as
    /// the catalogue writes it. Technique: decision table over applies and
    /// kind. Oracle: decision 0154's table of kinds.
    #[test]
    fn a_rule_that_does_not_apply_or_is_silent_says_nothing() {
        let machine = Inventory {
            flaws: Reading::Known(Known::read(vec![flaw("tsa", "Vulnerable")])),
            ..Inventory::default()
        };
        let requirements = Image {
            configuration: &Configuration {
                microcode: true,
                uses: Uses::NONE,
                sockets: Vec::new(),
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
            serde_json::to_string(&findings).expect("JSON"),
            r#"[{"rule":"processor-vulnerable","evidence":{"kind":"flaws","facts":[{"name":"tsa","said":"Vulnerable"}]}}]"#
        );
        assert_eq!(
            [
                Effect::Refused,
                Effect::Held,
                Effect::Information,
                Effect::Silent
            ]
            .map(Effect::word),
            [
                "refused",
                "held until acknowledged",
                "information",
                "silent"
            ]
        );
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
                    uses: Uses::NONE,
                    sockets: Vec::new(),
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
            // The image takes no microcode: the flaws that lack it are
            // `proprietary-left-out`'s, wherever it runs.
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

    /// Requirement: D-20261224-0220 item 3 -- every rule cites its source
    /// and the documentation is generated from the table. Technique: golden
    /// file (`ATOMOS_BLESS=1` writes it again). Oracle: the table itself, and
    /// the kernel's ABI's words, held by their text.
    #[test]
    fn every_rule_is_documented_with_its_source_s_words() {
        let documented = super::documented();
        for rule in RULES {
            assert!(!rule.source.quotation.is_empty() && !rule.source.place.is_empty());
            assert!(documented.contains(rule.source.quotation), "{}", rule.id);
        }
        assert!(documented.contains("CPU is affected and no mitigation in effect"));
        let golden =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/fitness/rules.md");
        if std::env::var_os("ATOMOS_BLESS").is_some() {
            std::fs::create_dir_all(golden.parent().expect("a parent")).expect("made");
            std::fs::write(&golden, &documented).expect("blessed");
        }
        assert_eq!(
            std::fs::read_to_string(&golden).expect("the golden file"),
            documented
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
                uses: Uses::ALL,
                sockets: Vec::new(),
            },
            running: Running::TheImage,
            drivers: &found,
        };
        let (findings, _) = judged_by(RULES, &image, &Inventory::default());
        assert_eq!(
            serde_json::to_string(&findings).expect("JSON"),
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

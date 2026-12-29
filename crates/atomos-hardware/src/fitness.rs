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

use crate::fact::{Known, Reading};
use crate::inventory::Inventory;
use crate::vulnerability::Vulnerability;

/// What an image's configuration says that the rules apply by, derived at
/// its build (`atomos_config::requirements::configuration`) and carried in
/// its build's record, so that every place that judges a machine -- the
/// installer, `atomos doctor`, which reads the record and no configuration
/// -- judges it by the same: never a role (D-20261223-0828), only what the
/// configuration contains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Configuration {
    /// Whether the image carries the processors' microcode -- every real
    /// machine's does (D-20261229-1147-10): where it does not, a virtual
    /// machine's, a flaw the kernel says lacks microcode is its host's, which
    /// loads the microcode, and no finding of this machine's.
    pub microcode: bool,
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

/// The image a machine is judged for: what its configuration says, and
/// whether it is the system that runs while the machine is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Image {
    /// What its configuration says.
    pub configuration: Configuration,
    /// Whether it runs.
    pub running: Running,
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
    pub to: fn(Configuration) -> bool,
}

/// What a rule makes of a machine: its finding, from what it read known,
/// and what it needed and is not known -- neither where everything it read
/// is known and fine.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Outcome {
    /// Its finding: made only by [`Finding::raised`], from a known fact.
    pub raised: Option<Finding>,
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
    pub judge: fn(&'static Rule, Image, &Inventory) -> Outcome,
}

/// Every rule, in the order the documentation lists them.
pub static RULES: &[Rule] = &[PROCESSOR_VULNERABLE];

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

/// Never: no reading contradicts the finding.
fn never(_: &Inventory) -> bool {
    false
}

/// Every image.
fn every(_: Configuration) -> bool {
    true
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
fn flaws(rule: &'static Rule, image: Image, inventory: &Inventory) -> Outcome {
    let Reading::Known(flaws) = &inventory.flaws else {
        return Outcome {
            raised: None,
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
        .then(|| Finding::raised(rule, flaws.clone().map(|_| Evidence::Flaws(theirs))));
    Outcome { raised, not_judged }
}

/// What a finding stands on: the facts its rule read, known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "facts", rename_all = "kebab-case")]
pub enum Evidence {
    /// The processor's flaws the kernel says are unmitigated.
    Flaws(Vec<Vulnerability>),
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
    image: &Image,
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
        Configuration, Effect, Evidence, Finding, Image, NotJudged, Outcome, RULES, Rule, Running,
        judged_by,
    };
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
            let image = Image { configuration: Configuration { microcode }, running };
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
            configuration: Configuration { microcode: true },
            running: Running::Another,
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
                configuration: Configuration { microcode },
                running,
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
}

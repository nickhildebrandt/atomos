// SPDX-License-Identifier: Apache-2.0

//! §7a rule 14 and §9: the words a fault is classified in, one vocabulary
//! for the escape ledger (`docs/escapes.md`) and for every fix commit's
//! trailers.
//!
//! A fault has, after the orthogonal defect classification (Chillarege et
//! al., IEEE TSE 18(11), 1992), a **type** with its **qualifier** -- what
//! the fix changed, and whether it was missing or incorrect -- a
//! **trigger**, the condition that let it surface, and an **impact**, the
//! quality a person would have lost by it, in §7a rule 13's keys: ODC's own
//! impact attribute is a list of quality characteristics, and atomos's
//! characteristics are rule 13's, never a second list. Beside ODC's
//! attributes stands its **class** ([`FaultClass`]), which says what ODC's
//! type does not: which generator of test cases reaches every fault of its
//! kind ([`FaultClass::remedy`], the study qualityconcept's table of
//! classes against kinds); the **kind** that found it and the kind that
//! should have ([`Kind`]), each acting at a [`Place`] of the way from an
//! edit to the field; and, for an escape, the **remedy** its block added
//! for the whole class ([`Remedy`]) and its **escape class**, why no gate
//! caught it ([`EscapeClass`]).
//!
//! **An escape is a fault found later than the kind that should have found
//! it** ([`Classification::is_escape`]): its finder acts at a later place
//! than the kind expected to find it. A place is where a kind acts, the
//! three stages' table of CONTRIBUTING §10 read in order: before the
//! fault's block lands; on `develop`, by stage 3, the router's continuous
//! jobs and every reading after the landing; on the test laptop; by the
//! owner; in a released image.
//!
//! Each attribute is an enum whose every value has one word, its spelling
//! in a trailer and in the ledger alike ([`Word`]); the ledger's tables of
//! the words are held to these enums by rule C-ESCAPES-1, and the impact's
//! to rule 13's table, so that the code, the ledger and the book are one
//! list.

use std::fmt;

/// An attribute of a fault's classification, each value one word.
pub trait Word: Copy + Eq + 'static {
    /// The attribute's name, as a finding says it: `trigger`.
    const ATTRIBUTE: &'static str;
    /// Every value, in the order the ledger lists them.
    const ALL: &'static [Self];

    /// The word the value is written with, in a trailer and in the ledger.
    fn word(self) -> &'static str;

    /// The value `word` writes, where it writes one.
    #[must_use]
    fn from_word(word: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|value| value.word() == word)
    }

    /// Every word of the attribute, in order, joined by `, `.
    #[must_use]
    fn words() -> String {
        Self::ALL
            .iter()
            .map(|value| value.word())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

atomos_error::error! {
    /// A word no value of an attribute is written with.
    #[error("\"{word}\" is no {attribute} of the vocabulary (one of: {expected})")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unknown {
        /// The attribute, as [`Word::ATTRIBUTE`] names it.
        pub attribute: &'static str,
        /// The word as written.
        pub word: String,
        /// Every word the attribute has, as [`Word::words`] joins them.
        pub expected: String,
    }
}

/// The value of `T` that `word` writes, or why there is none.
///
/// # Errors
///
/// `word` writes no value of `T`.
pub fn read<T: Word>(word: &str) -> Result<T, Unknown> {
    T::from_word(word).ok_or_else(|| Unknown {
        attribute: T::ATTRIBUTE,
        word: word.to_owned(),
        expected: T::words(),
    })
}

/// ODC's defect type: what the fix changed (Chillarege et al., 1992,
/// table I).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FaultType {
    /// A capability, an interface's whole or a structure, missing or wrong.
    Function,
    /// A value, an initialisation.
    Assignment,
    /// How parts speak to one another: a call, a protocol, a table between
    /// them.
    Interface,
    /// A condition or a validation.
    Checking,
    /// Timing or serialisation: the order of what shares a resource.
    Timing,
    /// Build or package: what is built, linked, packed or merged.
    Build,
    /// A document or a message a person reads.
    Documentation,
    /// The efficiency or the correctness of a procedure, mended without a
    /// change of its design.
    Algorithm,
}

impl Word for FaultType {
    const ATTRIBUTE: &'static str = "type";
    const ALL: &'static [Self] = &[
        Self::Function,
        Self::Assignment,
        Self::Interface,
        Self::Checking,
        Self::Timing,
        Self::Build,
        Self::Documentation,
        Self::Algorithm,
    ];

    fn word(self) -> &'static str {
        match self {
            Self::Function => "function",
            Self::Assignment => "assignment",
            Self::Interface => "interface",
            Self::Checking => "checking",
            Self::Timing => "timing",
            Self::Build => "build",
            Self::Documentation => "documentation",
            Self::Algorithm => "algorithm",
        }
    }
}

/// ODC's qualifier of a type: whether the fix added what was not there or
/// changed what was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Qualifier {
    /// The fix added what was not there.
    Missing,
    /// The fix changed what was there.
    Incorrect,
}

impl Word for Qualifier {
    const ATTRIBUTE: &'static str = "qualifier";
    const ALL: &'static [Self] = &[Self::Missing, Self::Incorrect];

    fn word(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Incorrect => "incorrect",
        }
    }
}

/// ODC's trigger: the condition that let the fault surface, of the activity
/// that found it -- a review, a unit test, a function test or a system
/// test. ODC's `backward compatibility` is left out: nothing keeps
/// compatibility before 1.0 (decision 0082). Two of ODC's names are said
/// with the activity's, `function-coverage` and `function-interaction`,
/// where a word of atomos's already has another sense: a measured line's
/// coverage, and rule 13's interaction capability; `concurrency` keeps
/// ODC's name, its sense rule 13's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Trigger {
    /// Review: the design or the code read against its requirement.
    DesignConformance,
    /// Review: the flow of the logic read through.
    LogicFlow,
    /// Review: what another part of the system expects of it.
    LateralCompatibility,
    /// Review: what shares a resource, and when.
    Concurrency,
    /// Review: what a document says against what the code does.
    InternalDocument,
    /// Review: a rule of the language or its libraries.
    LanguageDependency,
    /// Review: what the change does beyond its purpose.
    SideEffects,
    /// Review: a situation the design did not foresee.
    RareSituation,
    /// Unit test: a straight path through the code.
    SimplePath,
    /// Unit test: a path of several branches together.
    ComplexPath,
    /// Function test: one function asked once, with its plain inputs.
    FunctionCoverage,
    /// Function test: one function asked with varied inputs.
    Variation,
    /// Function test: functions asked in a sequence.
    Sequencing,
    /// Function test: functions asked together, each changing the other's
    /// state.
    FunctionInteraction,
    /// System test: a workload or stress.
    Workload,
    /// System test: a recovery or an exception.
    Recovery,
    /// System test: a start or a restart.
    Restart,
    /// System test: the hardware's configuration.
    HardwareConfiguration,
    /// System test: the software's configuration.
    SoftwareConfiguration,
    /// System test: the system used as it is meant to be, nothing
    /// unusual.
    NormalMode,
}

impl Word for Trigger {
    const ATTRIBUTE: &'static str = "trigger";
    const ALL: &'static [Self] = &[
        Self::DesignConformance,
        Self::LogicFlow,
        Self::LateralCompatibility,
        Self::Concurrency,
        Self::InternalDocument,
        Self::LanguageDependency,
        Self::SideEffects,
        Self::RareSituation,
        Self::SimplePath,
        Self::ComplexPath,
        Self::FunctionCoverage,
        Self::Variation,
        Self::Sequencing,
        Self::FunctionInteraction,
        Self::Workload,
        Self::Recovery,
        Self::Restart,
        Self::HardwareConfiguration,
        Self::SoftwareConfiguration,
        Self::NormalMode,
    ];

    fn word(self) -> &'static str {
        match self {
            Self::DesignConformance => "design-conformance",
            Self::LogicFlow => "logic-flow",
            Self::LateralCompatibility => "lateral-compatibility",
            Self::Concurrency => "concurrency",
            Self::InternalDocument => "internal-document",
            Self::LanguageDependency => "language-dependency",
            Self::SideEffects => "side-effects",
            Self::RareSituation => "rare-situation",
            Self::SimplePath => "simple-path",
            Self::ComplexPath => "complex-path",
            Self::FunctionCoverage => "function-coverage",
            Self::Variation => "variation",
            Self::Sequencing => "sequencing",
            Self::FunctionInteraction => "function-interaction",
            Self::Workload => "workload",
            Self::Recovery => "recovery",
            Self::Restart => "restart",
            Self::HardwareConfiguration => "hardware-configuration",
            Self::SoftwareConfiguration => "software-configuration",
            Self::NormalMode => "normal-mode",
        }
    }
}

/// ODC's impact: the quality a person would lose by the fault, as a key of
/// §7a rule 13's table, which rule C-ESCAPES-1 holds this list to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Impact {
    /// Functional suitability.
    Functional,
    /// Performance efficiency: time behaviour.
    TimeBehaviour,
    /// Performance efficiency: capacity.
    Capacity,
    /// Performance efficiency: resource utilisation.
    ResourceUtilisation,
    /// Compatibility.
    Compatibility,
    /// Interaction capability.
    Interaction,
    /// Reliability.
    Reliability,
    /// Security.
    Security,
    /// Maintainability.
    Maintainability,
    /// Flexibility.
    Flexibility,
    /// Safety.
    Safety,
    /// Data integrity.
    Integrity,
    /// Concurrency.
    Concurrency,
    /// Long-running stability.
    Endurance,
    /// Localisation.
    Localisation,
    /// Reproducibility.
    Reproducibility,
}

impl Word for Impact {
    const ATTRIBUTE: &'static str = "impact";
    const ALL: &'static [Self] = &[
        Self::Functional,
        Self::TimeBehaviour,
        Self::Capacity,
        Self::ResourceUtilisation,
        Self::Compatibility,
        Self::Interaction,
        Self::Reliability,
        Self::Security,
        Self::Maintainability,
        Self::Flexibility,
        Self::Safety,
        Self::Integrity,
        Self::Concurrency,
        Self::Endurance,
        Self::Localisation,
        Self::Reproducibility,
    ];

    fn word(self) -> &'static str {
        match self {
            Self::Functional => "functional",
            Self::TimeBehaviour => "performance.time-behaviour",
            Self::Capacity => "performance.capacity",
            Self::ResourceUtilisation => "performance.resource-utilisation",
            Self::Compatibility => "compatibility",
            Self::Interaction => "interaction",
            Self::Reliability => "reliability",
            Self::Security => "security",
            Self::Maintainability => "maintainability",
            Self::Flexibility => "flexibility",
            Self::Safety => "safety",
            Self::Integrity => "integrity",
            Self::Concurrency => "concurrency",
            Self::Endurance => "endurance",
            Self::Localisation => "localisation",
            Self::Reproducibility => "reproducibility",
        }
    }
}

/// The class of a fault: which generator of test cases reaches every fault
/// of its kind, wherever a part has it (the study qualityconcept, §6.3 item
/// 5, with the three classes its fault table counted beside them:
/// resource, integration and the tests' own).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FaultClass {
    /// An order of threads, processes, services or messages; a wait by the
    /// clock.
    Race,
    /// An assumption about the machine a program runs on: its filesystem,
    /// its limits, its paths, its devices.
    Environment,
    /// A resource used up or held: descriptors, memory, disk, time.
    Resource,
    /// Input read wrong: a format, a protocol's bytes.
    Parse,
    /// A verdict of a security policy: who may do what.
    SecurityPolicy,
    /// The states of several machines or programs that agree by a
    /// protocol.
    DistributedProtocol,
    /// A budget of time, memory, power or frames missed.
    Performance,
    /// A value computed wrong.
    Logic,
    /// Two parts that disagree: an interface, a generated file, a document
    /// and its code, a fold of two blocks -- the parts' integration, the
    /// sense the integration test's name has.
    Integration,
    /// A fault of the tests or the CI themselves, the product right.
    TestAndCi,
}

impl Word for FaultClass {
    const ATTRIBUTE: &'static str = "class";
    const ALL: &'static [Self] = &[
        Self::Race,
        Self::Environment,
        Self::Resource,
        Self::Parse,
        Self::SecurityPolicy,
        Self::DistributedProtocol,
        Self::Performance,
        Self::Logic,
        Self::Integration,
        Self::TestAndCi,
    ];

    fn word(self) -> &'static str {
        match self {
            Self::Race => "race",
            Self::Environment => "environment",
            Self::Resource => "resource",
            Self::Parse => "parse",
            Self::SecurityPolicy => "security-policy",
            Self::DistributedProtocol => "distributed-protocol",
            Self::Performance => "performance",
            Self::Logic => "logic",
            Self::Integration => "integration",
            Self::TestAndCi => "test-and-ci",
        }
    }
}

impl FaultClass {
    /// The remedy that reaches every fault of the class, the default an
    /// escape of it adds: the flakes stage's conditions for a race and for
    /// the environment, fault injection for a resource, a fuzz target for a
    /// parse, a decision table over the whole policy, an exhaustive model
    /// of a protocol, a counted budget, a property with its partitions, a
    /// construction both sides share, and a check's breakers.
    #[must_use]
    pub fn remedy(self) -> Remedy {
        match self {
            Self::Race | Self::Environment => Remedy::Generator(Kind::Flakes),
            Self::Resource => Remedy::Generator(Kind::FaultInjection),
            Self::Parse => Remedy::Generator(Kind::Fuzz),
            Self::SecurityPolicy => Remedy::DecisionTable,
            Self::DistributedProtocol => Remedy::Generator(Kind::Model),
            Self::Performance => Remedy::Generator(Kind::Budget),
            Self::Logic => Remedy::Generator(Kind::Property),
            Self::Integration => Remedy::Construction,
            Self::TestAndCi => Remedy::Generator(Kind::Breaker),
        }
    }
}

/// Where a kind acts on the way from an edit to the field, in order: the
/// later, the dearer a fault found there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Place {
    /// Before the fault's block lands: its stages 1 and 2, its own QEMU
    /// tests on a build VM, its reviews.
    Block,
    /// On `develop`, after the landing: stage 3, the router's continuous
    /// jobs, a later block's gate, a reading of what landed.
    Develop,
    /// On the test laptop: the hardware tests and QA's rounds.
    Hardware,
    /// By the owner, at any machine.
    Owner,
    /// In a released image.
    Field,
}

impl Word for Place {
    const ATTRIBUTE: &'static str = "place";
    const ALL: &'static [Self] = &[
        Self::Block,
        Self::Develop,
        Self::Hardware,
        Self::Owner,
        Self::Field,
    ];

    fn word(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Develop => "develop",
            Self::Hardware => "hardware",
            Self::Owner => "owner",
            Self::Field => "field",
        }
    }
}

/// What finds a fault, or should have: a kind of test or check of §7a rule
/// 5's table and §10's stages, each at its place, or one who finds without
/// a kind of its own -- a stage 3's red, a red by chance, a later block, a
/// reading after the landing, the owner, the field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// The compiler, Clippy and the repository's rules.
    Static,
    /// A unit test (L1).
    Unit,
    /// An integration test (L1, L2): a crate's public surface, the
    /// operating system accepting what it sets.
    Integration,
    /// A golden or a reference picture.
    Golden,
    /// A property test over generated inputs.
    Property,
    /// A fault injected where it occurs.
    FaultInjection,
    /// An exhaustive model of a protocol or a schedule.
    Model,
    /// A line coverage left unreached.
    Coverage,
    /// A check's planted cases (§10).
    Breaker,
    /// A system or acceptance test (L3, L4): a machine booted in QEMU.
    Acceptance,
    /// The block's reviews: its own, the independent one, the
    /// coordinator's.
    Review,
    /// The flakes stage: the tests under varied threads, zones, umasks and
    /// networks.
    Flakes,
    /// An oracle test: the program the output is meant for reads it.
    Oracle,
    /// The fuzz targets' campaigns on the router's VM.
    Fuzz,
    /// The mutants on the router's VM.
    Mutation,
    /// The long run: no resource grows.
    Endurance,
    /// An update's path: the release before updated, rolled back, cut at a
    /// step.
    Update,
    /// A performance budget: the bench and budgets stages.
    Budget,
    /// A security advisory of a dependency or an upstream.
    Advisory,
    /// A red of stage 3, of whatever kind.
    Stage3,
    /// A test that failed by chance in a gate after the landing (§7a rule
    /// 15).
    ChanceRed,
    /// A later block's gates or tests, after the fault landed: a test, a
    /// check or a run of another block that met the fault in what had
    /// landed.
    LaterBlock,
    /// A reading of what landed: the standing review, QA's reading of a
    /// fold or a train.
    Audit,
    /// The hardware tests on the test laptop and QA's rounds there.
    Hardware,
    /// The owner.
    Owner,
    /// A released image, in use.
    Field,
}

impl Word for Kind {
    const ATTRIBUTE: &'static str = "kind";
    const ALL: &'static [Self] = &[
        Self::Static,
        Self::Unit,
        Self::Integration,
        Self::Golden,
        Self::Property,
        Self::FaultInjection,
        Self::Model,
        Self::Coverage,
        Self::Breaker,
        Self::Acceptance,
        Self::Review,
        Self::Flakes,
        Self::Oracle,
        Self::Fuzz,
        Self::Mutation,
        Self::Endurance,
        Self::Update,
        Self::Budget,
        Self::Advisory,
        Self::Stage3,
        Self::ChanceRed,
        Self::LaterBlock,
        Self::Audit,
        Self::Hardware,
        Self::Owner,
        Self::Field,
    ];

    fn word(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Unit => "unit",
            Self::Integration => "integration",
            Self::Golden => "golden",
            Self::Property => "property",
            Self::FaultInjection => "fault-injection",
            Self::Model => "model",
            Self::Coverage => "coverage",
            Self::Breaker => "breaker",
            Self::Acceptance => "acceptance",
            Self::Review => "review",
            Self::Flakes => "flakes",
            Self::Oracle => "oracle",
            Self::Fuzz => "fuzz",
            Self::Mutation => "mutation",
            Self::Endurance => "endurance",
            Self::Update => "update",
            Self::Budget => "budget",
            Self::Advisory => "advisory",
            Self::Stage3 => "stage-3",
            Self::ChanceRed => "chance-red",
            Self::LaterBlock => "later-block",
            Self::Audit => "audit",
            Self::Hardware => "hardware",
            Self::Owner => "owner",
            Self::Field => "field",
        }
    }
}

impl Kind {
    /// Where the kind acts, the earliest place of its stage in CONTRIBUTING
    /// §10's table: the flakes stage's rounds run in the stage 2 of the
    /// train that lands a block, a block's own QEMU tests before it is
    /// handed over; the oracle groups are stage 3's, the fuzz campaigns and
    /// the mutants the router's, after the landing. A kind of the block's
    /// place names a find before the fault's block landed; after it, the
    /// finder is named by where it found the fault -- stage 3, a red by
    /// chance, a later block, a reading of what landed.
    #[must_use]
    pub fn place(self) -> Place {
        match self {
            Self::Static
            | Self::Unit
            | Self::Integration
            | Self::Golden
            | Self::Property
            | Self::FaultInjection
            | Self::Model
            | Self::Coverage
            | Self::Breaker
            | Self::Acceptance
            | Self::Review
            | Self::Flakes => Place::Block,
            Self::Oracle
            | Self::Fuzz
            | Self::Mutation
            | Self::Endurance
            | Self::Update
            | Self::Budget
            | Self::Advisory
            | Self::Stage3
            | Self::ChanceRed
            | Self::LaterBlock
            | Self::Audit => Place::Develop,
            Self::Hardware => Place::Hardware,
            Self::Owner => Place::Owner,
            Self::Field => Place::Field,
        }
    }

    /// Whether the kind may be the one that should have found a fault: a
    /// kind of test or check one can add to or strengthen -- not a stage's
    /// red, a red by chance, a later block, a reading after the landing,
    /// the owner or the field, which find what a kind let through.
    #[must_use]
    pub fn may_be_expected(self) -> bool {
        !matches!(
            self,
            Self::Stage3
                | Self::ChanceRed
                | Self::LaterBlock
                | Self::Audit
                | Self::Owner
                | Self::Field
        )
    }

    /// Whether the kind generates the cases of a whole class, so that an
    /// escape's remedy may be one of it: the generators of the class table
    /// ([`FaultClass::remedy`]) and those that reach a class as well --
    /// the long run, an update's path, the hardware tests over every app.
    #[must_use]
    pub fn is_generator(self) -> bool {
        matches!(
            self,
            Self::Property
                | Self::FaultInjection
                | Self::Model
                | Self::Breaker
                | Self::Flakes
                | Self::Fuzz
                | Self::Endurance
                | Self::Update
                | Self::Budget
                | Self::Hardware
        )
    }
}

/// What an escape's block added for the whole class, never for the one
/// fault alone (§7a rule 8): a kind that generates the class's cases, a
/// decision table over a whole policy, a simulator of what the field has,
/// or a construction that leaves the class no way to be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Remedy {
    /// A generator of the class's cases, of the kinds
    /// [`Kind::is_generator`] names.
    Generator(Kind),
    /// A decision table over a whole policy, every rule of it (§7a rule 6's
    /// `decision-table`).
    DecisionTable,
    /// A simulator, or a machine's configuration, that models what the
    /// field has (§7 "A fully testable build, and the simulators that make
    /// it one").
    Simulator,
    /// A construction that makes the class unrepresentable: a type, one
    /// component made the only way by a `disallowed-*` row (§7a rule 17).
    Construction,
}

impl Word for Remedy {
    const ATTRIBUTE: &'static str = "remedy";
    const ALL: &'static [Self] = &[
        Self::Generator(Kind::Property),
        Self::Generator(Kind::FaultInjection),
        Self::Generator(Kind::Model),
        Self::Generator(Kind::Breaker),
        Self::Generator(Kind::Flakes),
        Self::Generator(Kind::Fuzz),
        Self::Generator(Kind::Endurance),
        Self::Generator(Kind::Update),
        Self::Generator(Kind::Budget),
        Self::Generator(Kind::Hardware),
        Self::DecisionTable,
        Self::Simulator,
        Self::Construction,
    ];

    fn word(self) -> &'static str {
        match self {
            Self::Generator(kind) => kind.word(),
            Self::DecisionTable => "decision-table",
            Self::Simulator => "simulator",
            Self::Construction => "construction",
        }
    }
}

impl Remedy {
    /// Whether the remedy reaches the class only where its entry says which
    /// class it reaches beyond its own instance: the hardware tests, the
    /// long run and an update's path run the whole product, and, said of
    /// no class, they are the run that found the fault again (the
    /// coordinator, 2026-12-28 13:37). The ledger writes such a remedy
    /// `<remedy> (<the class it reaches>)`.
    #[must_use]
    pub fn needs_reach(self) -> bool {
        matches!(
            self,
            Self::Generator(Kind::Hardware | Kind::Endurance | Kind::Update)
        )
    }
}

/// Why no gate caught an escape: the ledger's classes of a gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EscapeClass {
    /// Nothing written asked for the behaviour.
    NoRequirement,
    /// A requirement no test verifies.
    UnverifiedRequirement,
    /// The requirement was tested, the class of input that failed was not.
    MissingPartition,
    /// A test reached the fault and could not tell it from the right
    /// output.
    WeakOracle,
    /// The tests' machine, simulator or data lacked what the field has.
    EnvironmentNotModelled,
    /// A test failed now and then and was passed over.
    Flaky,
    /// The check existed and did not run where it should have.
    GateNotRun,
}

impl Word for EscapeClass {
    const ATTRIBUTE: &'static str = "escape class";
    const ALL: &'static [Self] = &[
        Self::NoRequirement,
        Self::UnverifiedRequirement,
        Self::MissingPartition,
        Self::WeakOracle,
        Self::EnvironmentNotModelled,
        Self::Flaky,
        Self::GateNotRun,
    ];

    fn word(self) -> &'static str {
        match self {
            Self::NoRequirement => "no requirement",
            Self::UnverifiedRequirement => "unverified requirement",
            Self::MissingPartition => "missing partition",
            Self::WeakOracle => "weak oracle",
            Self::EnvironmentNotModelled => "environment not modelled",
            Self::Flaky => "flaky",
            Self::GateNotRun => "gate not run",
        }
    }
}

/// A fault's type with its qualifier, as a trailer and the ledger write
/// it: `interface, missing`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Typed {
    /// ODC's type.
    pub fault_type: FaultType,
    /// Its qualifier.
    pub qualifier: Qualifier,
}

impl Typed {
    /// The type and qualifier `text` writes, `<type>, <qualifier>`.
    ///
    /// # Errors
    ///
    /// `text` is not of that form, or names a word of neither.
    pub fn read(text: &str) -> Result<Self, Unknown> {
        let Some((fault_type, qualifier)) = text.split_once(", ") else {
            return Err(Unknown {
                attribute: "type and qualifier",
                word: text.to_owned(),
                expected: format!(
                    "<type>, <qualifier>; a type one of {}, a qualifier one of {}",
                    FaultType::words(),
                    Qualifier::words()
                ),
            });
        };
        Ok(Self {
            fault_type: read(fault_type)?,
            qualifier: read(qualifier)?,
        })
    }
}

impl fmt::Display for Typed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}, {}",
            self.fault_type.word(),
            self.qualifier.word()
        )
    }
}

/// A fault classified whole: what a fix commit's trailers say and an
/// escape's row of the ledger says alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classification {
    /// ODC's type and qualifier.
    pub typed: Typed,
    /// ODC's trigger.
    pub trigger: Trigger,
    /// ODC's impact: the quality of the product the fault touched, which
    /// every fault has but one of the tests and the CI alone
    /// ([`FaultClass::TestAndCi`]), which has none
    /// ([`Classification::impact_is_due`]).
    pub impact: Option<Impact>,
    /// The class.
    pub class: FaultClass,
    /// What found it.
    pub found_by: Kind,
    /// What should have found it.
    pub should_find: Kind,
}

impl Classification {
    /// Whether the fault escaped: its finder acts at a later place than the
    /// kind that should have found it (§7a rule 14) -- found on the test
    /// laptop, on `develop` for a fault its block's gates should have found,
    /// by the owner, in the field.
    #[must_use]
    pub fn is_escape(&self) -> bool {
        self.found_by.place() > self.should_find.place()
    }

    /// Whether the impact is said as the class asks: a fault of the tests
    /// and the CI alone touches no quality of the product, and every other
    /// fault touches one.
    #[must_use]
    pub fn impact_is_due(&self) -> bool {
        self.impact.is_some() != (self.class == FaultClass::TestAndCi)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        Classification, EscapeClass, FaultClass, FaultType, Impact, Kind, Place, Qualifier, Remedy,
        Trigger, Typed, Word, read,
    };

    /// Every word of `T`, given once and read back as its own value.
    fn round_trips<T: Word + std::fmt::Debug>() {
        let words: Vec<&str> = T::ALL.iter().map(|value| value.word()).collect();
        let mut sorted = words.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), words.len(), "{words:?}");
        for value in T::ALL {
            assert_eq!(T::from_word(value.word()), Some(*value));
        }
    }

    /// Verifies: REQ-CI-6123. Technique: exhaustive. Oracle: relation.
    /// Every value of every attribute has one word of its own, and the word
    /// reads back as the value.
    #[test]
    fn every_word_of_every_attribute_names_one_value_and_reads_back() {
        round_trips::<FaultType>();
        round_trips::<Qualifier>();
        round_trips::<Trigger>();
        round_trips::<Impact>();
        round_trips::<FaultClass>();
        round_trips::<Place>();
        round_trips::<Kind>();
        round_trips::<Remedy>();
        round_trips::<EscapeClass>();
    }

    /// Verifies: REQ-CI-6123. Technique: exhaustive. Oracle: specification.
    /// The places stand in the order of the way from an edit to the field,
    /// and each kind acts where §10's table runs it.
    #[test]
    fn each_kind_acts_at_the_place_of_its_stage() {
        assert!(
            Place::ALL.windows(2).all(|pair| pair[0] < pair[1]),
            "{:?}",
            Place::ALL
        );
        let at = |place: Place| -> Vec<&str> {
            Kind::ALL
                .iter()
                .filter(|kind| kind.place() == place)
                .map(|kind| kind.word())
                .collect()
        };
        assert_eq!(
            at(Place::Block),
            [
                "static",
                "unit",
                "integration",
                "golden",
                "property",
                "fault-injection",
                "model",
                "coverage",
                "breaker",
                "acceptance",
                "review",
                "flakes"
            ]
        );
        assert_eq!(
            at(Place::Develop),
            [
                "oracle",
                "fuzz",
                "mutation",
                "endurance",
                "update",
                "budget",
                "advisory",
                "stage-3",
                "chance-red",
                "later-block",
                "audit"
            ]
        );
        assert_eq!(at(Place::Hardware), ["hardware"]);
        assert_eq!(at(Place::Owner), ["owner"]);
        assert_eq!(at(Place::Field), ["field"]);
        let finders_only: Vec<&str> = Kind::ALL
            .iter()
            .filter(|kind| !kind.may_be_expected())
            .map(|kind| kind.word())
            .collect();
        assert_eq!(
            finders_only,
            [
                "stage-3",
                "chance-red",
                "later-block",
                "audit",
                "owner",
                "field"
            ]
        );
    }

    /// Verifies: REQ-CI-6125. Technique: exhaustive. Oracle: specification.
    /// Every class's remedy by default is one of the remedies, the class
    /// table's: a generator, a decision table or a construction.
    #[test]
    fn every_class_has_its_remedy_of_the_class_table() {
        let remedies: Vec<(&str, &str)> = FaultClass::ALL
            .iter()
            .map(|class| (class.word(), class.remedy().word()))
            .collect();
        assert_eq!(
            remedies,
            [
                ("race", "flakes"),
                ("environment", "flakes"),
                ("resource", "fault-injection"),
                ("parse", "fuzz"),
                ("security-policy", "decision-table"),
                ("distributed-protocol", "model"),
                ("performance", "budget"),
                ("logic", "property"),
                ("integration", "construction"),
                ("test-and-ci", "breaker"),
            ]
        );
        for class in FaultClass::ALL {
            assert!(Remedy::ALL.contains(&class.remedy()), "{class:?}");
        }
        for remedy in Remedy::ALL {
            if let Remedy::Generator(kind) = remedy {
                assert!(kind.is_generator(), "{kind:?}");
            }
        }
        let generators = Kind::ALL.iter().filter(|kind| kind.is_generator()).count();
        assert_eq!(
            generators,
            Remedy::ALL
                .iter()
                .filter(|remedy| matches!(remedy, Remedy::Generator(_)))
                .count()
        );
    }

    /// Verifies: REQ-CI-6125. Technique: exhaustive over the remedies.
    /// Oracle: specification (the coordinator, 2026-12-28 13:37): the
    /// hardware tests, the long run and an update's path name the class
    /// they reach; no other remedy need.
    #[test]
    fn a_remedy_that_runs_the_whole_product_says_the_class_it_reaches() {
        let reaching: Vec<&str> = Remedy::ALL
            .iter()
            .filter(|remedy| remedy.needs_reach())
            .map(|remedy| remedy.word())
            .collect();
        assert_eq!(reaching, ["endurance", "update", "hardware"]);
    }

    /// Verifies: REQ-CI-6123. Technique: partition -- a type and qualifier
    /// written whole, without its comma, with a word of neither. Oracle:
    /// specification.
    #[test]
    fn a_type_is_read_with_its_qualifier_after_a_comma() {
        let typed = Typed::read("interface, missing").expect("read");
        assert_eq!(
            (typed.fault_type, typed.qualifier),
            (FaultType::Interface, Qualifier::Missing)
        );
        assert_eq!(typed.to_string(), "interface, missing");
        let unread = Typed::read("interface missing").expect_err("no comma");
        assert_eq!(unread.attribute, "type and qualifier");
        assert!(
            unread
                .expected
                .starts_with("<type>, <qualifier>; a type one of function, ")
        );
        assert_eq!(
            Typed::read("protocol, missing")
                .expect_err("no type")
                .to_string(),
            "\"protocol\" is no type of the vocabulary (one of: function, assignment, interface, \
             checking, timing, build, documentation, algorithm)"
        );
        assert_eq!(
            Typed::read("interface, absent")
                .expect_err("no qualifier")
                .attribute,
            "qualifier"
        );
    }

    /// Verifies: REQ-CI-6124. Technique: decision-table -- rule 14's
    /// places, each finder against kinds of an earlier place, of its own
    /// and of a later one. Oracle: specification (§7a rule 14: found on the
    /// test laptop, in stage 3 or by a later gate for a defect the block's
    /// gates should have found, by the owner, in a released image).
    #[test]
    fn a_fault_is_an_escape_exactly_where_its_finder_acts_later() {
        let classified = |found_by: Kind, should_find: Kind| Classification {
            typed: Typed {
                fault_type: FaultType::Timing,
                qualifier: Qualifier::Incorrect,
            },
            trigger: Trigger::Workload,
            impact: Some(Impact::Reliability),
            class: FaultClass::Race,
            found_by,
            should_find,
        };
        // Each row: what found it, what should have, and whether it
        // escaped, as rule 14 says it.
        let table = [
            (Kind::ChanceRed, Kind::Unit, true),
            (Kind::ChanceRed, Kind::Flakes, true),
            (Kind::LaterBlock, Kind::Property, true),
            (Kind::Stage3, Kind::Acceptance, true),
            (Kind::Audit, Kind::Review, true),
            (Kind::Hardware, Kind::Budget, true),
            (Kind::Hardware, Kind::Static, true),
            (Kind::Owner, Kind::Hardware, true),
            (Kind::Field, Kind::Update, true),
            (Kind::Stage3, Kind::Endurance, false),
            (Kind::Fuzz, Kind::Fuzz, false),
            (Kind::Hardware, Kind::Hardware, false),
            (Kind::Review, Kind::Unit, false),
            (Kind::Flakes, Kind::Flakes, false),
            (Kind::Unit, Kind::Fuzz, false),
            (Kind::Static, Kind::Mutation, false),
        ];
        for (found_by, should_find, escaped) in table {
            assert_eq!(
                classified(found_by, should_find).is_escape(),
                escaped,
                "{found_by:?} against {should_find:?}"
            );
        }
    }

    /// Verifies: REQ-CI-6123. Technique: decision-table -- the class of the
    /// tests and the CI alone and another, each with an impact and
    /// without. Oracle: specification.
    #[test]
    fn a_fault_of_the_product_has_an_impact_and_one_of_the_tests_alone_none() {
        let classified = |class: FaultClass, impact: Option<Impact>| Classification {
            typed: Typed {
                fault_type: FaultType::Checking,
                qualifier: Qualifier::Missing,
            },
            trigger: Trigger::SimplePath,
            impact,
            class,
            found_by: Kind::Unit,
            should_find: Kind::Unit,
        };
        assert!(classified(FaultClass::Logic, Some(Impact::Functional)).impact_is_due());
        assert!(!classified(FaultClass::Logic, None).impact_is_due());
        assert!(classified(FaultClass::TestAndCi, None).impact_is_due());
        assert!(!classified(FaultClass::TestAndCi, Some(Impact::Integrity)).impact_is_due());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-6123. Technique: property. Oracle: invariant.
        /// Any text is read as the one value whose word it is, or refused
        /// naming the attribute and every word it has.
        #[test]
        fn any_text_is_read_as_its_value_or_refused_with_every_word(
            text in "(?s).{0,24}|[a-z-]{1,24}",
        ) {
            match read::<Kind>(&text) {
                Ok(kind) => prop_assert_eq!(kind.word(), text.as_str()),
                Err(unknown) => {
                    prop_assert!(Kind::ALL.iter().all(|kind| kind.word() != text));
                    prop_assert_eq!(unknown.attribute, "kind");
                    prop_assert_eq!(unknown.expected, Kind::words());
                }
            }
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! What a configuration makes of one machine's image, as reading it and
//! planning its build know it before anything is built ([`Image`]), and
//! what changes between two of them ([`compared`]): the model `atomos diff`
//! says, and answers with under `--json`.
//!
//! Each part is the one atomos derives already, never a second derivation
//! of the same thing: the plan's steps and their keys, the decisions every
//! summary says (§6a), the openings the firewall writes its rules from
//! (`atomos_config::openings`), the claims the image is tested against and
//! what the firewall's ruleset answers each claim of who reaches what, as
//! planning answered it (`atomos_modulekit::step::Step::answered`), the
//! findings of the catalogue,
//! and the risk. A thing is known across the two
//! by what it is, never by where it is written -- a step by its module and
//! its summary, a decision by what it is about, an opening whole, a claim
//! by its identifier, a finding by its entry, its subject and the digest of
//! its facts -- so that a line that moved and says the same is no change.

use std::collections::BTreeMap;

use atomos_config::expectations::Origin;
use atomos_engine::miss::Miss;
use atomos_test_world::claim::{Check, Level};
use serde::Serialize;

/// Where a thing is written: a field of the machine's file or of the
/// project's, and its line where somebody wrote it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Written {
    /// The field, as the file writes it: `services.web.ports`.
    pub(crate) field: String,
    /// Its line; absent where the value is a default nobody wrote.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) line: Option<u64>,
    /// Whether the line is the project file's rather than the machine's.
    pub(crate) in_project: bool,
}

impl Written {
    /// Where `field`, written at `location`, is written for the machine
    /// `config` assembles: in the project's file, as that file names it,
    /// where the machine takes the value from the project; else in the
    /// machine's own.
    pub(crate) fn at(
        config: &atomos_config::schema::Config,
        field: &str,
        location: &atomos_config::error::Location,
    ) -> Self {
        let there = config.written_in_the_project(field, *location);
        Self {
            in_project: there.is_some(),
            field: there.unwrap_or_else(|| field.to_owned()),
            line: Some(location.line),
        }
    }

    /// Where a claim comes from.
    pub(crate) fn of(origin: &Origin) -> Self {
        Self {
            field: origin.field().to_owned(),
            line: origin.line(),
            in_project: origin.in_project(),
        }
    }
}

/// As every listing of atomos says a place: `atomos.project.yaml:
/// domain:9`, `packages:12`, or `journal.keep (default)`.
impl std::fmt::Display for Written {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.line {
            Some(line) => {
                let file = if self.in_project {
                    format!("{}: ", atomos_config::project::FILE)
                } else {
                    String::new()
                };
                write!(formatter, "{file}{}:{line}", self.field)
            }
            None => write!(formatter, "{} (default)", self.field),
        }
    }
}

/// One step of a build's plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Step {
    /// The module that takes it.
    pub(crate) module: &'static str,
    /// What it does, as the build says it.
    pub(crate) summary: String,
    /// The key its result is kept under, which chains every step before it.
    pub(crate) key: String,
    /// Its key alone, without the steps it is built on.
    pub(crate) own: String,
    /// Where the configuration asks for it; nothing for the work every
    /// image gets.
    pub(crate) declared: Option<Written>,
}

/// One port the firewall opens, on one network, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Open {
    /// The network it is reached from.
    pub(crate) network: String,
    /// `tcp` or `udp`.
    pub(crate) protocol: &'static str,
    /// The port.
    pub(crate) port: u16,
    /// Why it is open, as the ruleset says it.
    pub(crate) because: String,
    /// Where the configuration asks for it.
    pub(crate) from: Written,
}

impl Open {
    /// Whether it opens what `other` does, wherever each is asked for: a
    /// line moved opens nothing anew.
    fn opens_as(&self, other: &Self) -> bool {
        (&self.network, self.protocol, self.port, &self.because)
            == (&other.network, other.protocol, other.port, &other.because)
    }
}

/// One claim the image makes, which its test holds it to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Claim {
    /// Its identifier, `<area>:<facet>`.
    pub(crate) id: String,
    /// How much it proves.
    pub(crate) level: Level,
    /// What it asks of the machine.
    pub(crate) check: Check,
    /// The declaration it comes from.
    pub(crate) from: Written,
}

/// What the firewall's ruleset answers one claim of who reaches what the
/// image makes (D-20261224-1434-19): the rules themselves, read as the
/// kernel will load them, never a second account of the configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Reached {
    /// How much of what the claim asks is accepted: `reached`, `depends`
    /// (on what a set the machine fills at run time holds), `partly` or
    /// `unreached`.
    pub(crate) verdict: &'static str,
    /// What became of it where it was decided: `accepted` where any of it
    /// is, else `dropped`, or `taken by the SYN proxy` where a handshake
    /// is answered by the machine for the host it is for.
    pub(crate) fate: &'static str,
    /// What decided it, known by what it is wherever it stands: the rule,
    /// `` `<text>` # <comment> ``, or a chain's policy.
    pub(crate) by: String,
    /// What that path assumed of the sets the machine fills at run time.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) assumed: Vec<String>,
}

impl Reached {
    /// What the ruleset answered a claim, as planning kept it.
    fn of(answered: &atomos_modulekit::step::Answered) -> Self {
        Self {
            verdict: answered.verdict,
            fate: answered.fate,
            by: answered.by.clone(),
            assumed: answered.assumed.clone(),
        }
    }
}

/// One claim of who reaches what, with what the ruleset answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reach {
    /// The claim's identifier.
    pub(crate) claim: String,
    /// What the ruleset answers.
    pub(crate) answer: Reached,
    /// The declaration the claim comes from.
    pub(crate) from: Written,
}

/// One finding of the catalogue the configuration raises.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Noted {
    /// Its entry's identifier.
    pub(crate) id: &'static str,
    /// Which of its entry's subjects it is about.
    pub(crate) subject: Option<String>,
    /// The digest of the facts it was raised on.
    pub(crate) digest: Option<String>,
    /// What it says.
    pub(crate) text: String,
    /// The field that raised it, where one did.
    pub(crate) at: Option<Written>,
    /// The reason the configuration acknowledged it with, where it did.
    pub(crate) because: Option<String>,
}

/// What a configuration makes of one machine's image, before it is built;
/// [`Image::default`] is none -- the side of a machine that is not there.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Image {
    /// Its file, as the command names it.
    pub(crate) file: Option<String>,
    /// The steps a build takes, in order.
    pub(crate) steps: Vec<Step>,
    /// The Debian packages its steps install, each once, in the plan's
    /// order.
    pub(crate) packages: Vec<Package>,
    /// What the configuration implies without saying so.
    pub(crate) decisions: Vec<atomos_config::decisions::Decision>,
    /// What the firewall opens.
    pub(crate) openings: Vec<Open>,
    /// The claims the image makes.
    pub(crate) claims: Vec<Claim>,
    /// What the ruleset answers each claim of who reaches what.
    pub(crate) reaches: Vec<Reach>,
    /// The findings the configuration raises.
    pub(crate) findings: Vec<Noted>,
    /// The level of what is at stake on the machine.
    pub(crate) risk: Option<&'static str>,
    /// Each variable a command fills, by its name, with its declaration
    /// in words ([`atomos_engine::variables::Filled::declared`]).
    pub(crate) commands: BTreeMap<String, String>,
    /// Whether a value it was read with is a command's not run: what it
    /// makes depends on a value nobody has here (R139-7).
    pub(crate) waiting: bool,
}

impl Image {
    /// What the configuration `config` in `file`, read with `variables`,
    /// planned as `plan`, raising `findings`, makes of its machine's image:
    /// its claims read from their one derivation, which the plan and the
    /// findings read.
    pub(crate) fn of(
        file: &str,
        (config, variables): (
            &atomos_config::expectations::Claimed,
            &[atomos_engine::variables::Filled],
        ),
        plan: &atomos_engine::plan::Plan,
        findings: &[atomos_config::warnings::Said],
    ) -> Self {
        let claims: Vec<Claim> = config
            .claims()
            .iter()
            .map(|claim| Claim {
                from: Written::of(&claim.origin),
                id: claim.id.clone(),
                level: claim.level,
                check: claim.check.clone(),
            })
            .collect();
        Self {
            reaches: reaches(plan, &claims),
            file: Some(file.to_owned()),
            steps: plan
                .steps
                .iter()
                .map(|planned| Step {
                    module: planned.module.word(),
                    summary: planned.step.summary.clone(),
                    key: planned.key.to_string(),
                    own: planned.own.to_string(),
                    declared: planned
                        .step
                        .declared
                        .as_ref()
                        .map(|declared| Written::at(config, &declared.field, &declared.at)),
                })
                .collect(),
            packages: installed(plan, config),
            decisions: atomos_config::decisions::derive(config),
            openings: atomos_config::openings::openings(config)
                .iter()
                .map(|opening| Open {
                    network: opening.network().to_owned(),
                    protocol: opening.protocol().word(),
                    port: opening.port(),
                    because: opening.because().to_owned(),
                    from: Written::of(opening.origin()),
                })
                .collect(),
            claims,
            findings: findings
                .iter()
                .map(|said| Noted {
                    id: said.warning.id(),
                    subject: said.warning.subject.clone(),
                    digest: said.warning.digest(),
                    text: said.warning.text.clone(),
                    at: said
                        .warning
                        .at
                        .as_ref()
                        .map(|(field, location)| Written::at(config, field, location)),
                    because: said.because.clone(),
                })
                .collect(),
            risk: Some(atomos_config::risk::assess(config).level.word()),
            commands: variables
                .iter()
                .filter_map(|filled| Some((filled.name.clone(), filled.declared.clone()?)))
                .collect(),
            waiting: variables
                .iter()
                .any(|filled| filled.had == atomos_engine::variables::Had::NotRun),
        }
    }
}

/// What planning answered each claim of who reaches what among `claims`
/// -- the firewall's ruleset, kept with its step -- each with where its
/// claim comes from.
fn reaches(plan: &atomos_engine::plan::Plan, claims: &[Claim]) -> Vec<Reach> {
    plan.steps
        .iter()
        .flat_map(|planned| &planned.step.answered)
        .filter_map(|answered| {
            let claim = claims.iter().find(|claim| claim.id == answered.claim)?;
            Some(Reach {
                claim: answered.claim.clone(),
                answer: Reached::of(answered),
                from: claim.from.clone(),
            })
        })
        .collect()
}

/// The Debian packages the steps of `plan` install, each once, with where
/// the first step that installs it is asked for in `config`.
fn installed(
    plan: &atomos_engine::plan::Plan,
    config: &atomos_config::schema::Config,
) -> Vec<Package> {
    once_each(plan.steps.iter().flat_map(|planned| {
        planned.step.installs.iter().map(move |name| Package {
            name: name.clone(),
            from: planned
                .step
                .declared
                .as_ref()
                .map(|declared| Written::at(config, &declared.field, &declared.at)),
        })
    }))
}

/// `packages`, each name once: the first, where it is first asked for.
fn once_each(packages: impl IntoIterator<Item = Package>) -> Vec<Package> {
    let mut once: Vec<Package> = Vec::new();
    for package in packages {
        if once.iter().all(|kept| kept.name != package.name) {
            once.push(package);
        }
    }
    once
}

/// One Debian package a step of the plan installs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Package {
    /// Its name.
    pub(crate) name: String,
    /// Where the step that installs it is asked for; nothing for one every
    /// image gets.
    pub(crate) from: Option<Written>,
}

/// Whether a thing was added, is gone, or is another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Change {
    /// The project has it and its baseline not.
    Added,
    /// The baseline has it and the project not.
    Removed,
    /// Both have it, and it is another.
    Changed,
}

impl Change {
    /// The word a summary says it with.
    pub(crate) const fn word(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Changed => "changed",
        }
    }
}

/// Why a step of the project's plan runs where its baseline's result would
/// not serve, or that a step of the baseline's is gone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "change", rename_all = "snake_case")]
pub(crate) enum Anew {
    /// The baseline has no such step.
    Added,
    /// The step itself is another: what the configuration says of it,
    /// what it reads, or its module.
    Changed,
    /// The step is the same, and is built on another: `on` the first step
    /// before it that is new, changed or gone, or none where only the order
    /// of the steps before it is another.
    BuiltOn {
        /// That step, and what became of it.
        #[serde(skip_serializing_if = "Option::is_none")]
        on: Option<Cause>,
    },
    /// The project has no such step.
    Removed,
}

/// The first step a step is built on that is new, changed or gone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Cause {
    /// Its summary.
    pub(crate) summary: String,
    /// What became of it.
    pub(crate) change: Change,
}

/// Why a step runs anew, as a person reads it.
impl std::fmt::Display for Anew {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Added => formatter.write_str("a new step"),
            // In the words a build says why a step ran: one wording.
            Self::Changed => write!(formatter, "{}", Miss::StepChanged),
            Self::BuiltOn { on: None } => {
                formatter.write_str("built on the steps before it, in another order")
            }
            Self::BuiltOn { on: Some(cause) } => match cause.change {
                Change::Added => write!(formatter, "built on {:?}, which is new", cause.summary),
                Change::Changed => write!(
                    formatter,
                    "{}",
                    Miss::BuiltOnChanged {
                        step: cause.summary.clone()
                    }
                ),
                Change::Removed => write!(
                    formatter,
                    "built where {:?} was, which is gone",
                    cause.summary
                ),
            },
            Self::Removed => formatter.write_str("gone"),
        }
    }
}

/// A step that runs anew, or is gone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct StepChange {
    /// Why.
    #[serde(flatten)]
    pub(crate) why: Anew,
    /// Its place in the project's plan, from 1; absent for a step gone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) position: Option<usize>,
    /// Its module.
    pub(crate) module: &'static str,
    /// What it does.
    pub(crate) summary: String,
    /// What the baseline's same step said it does, where that is another.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) was: Option<String>,
    /// Where the configuration asks for it -- the project's, or the
    /// baseline's for a step gone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) declared: Option<Written>,
}

/// A package installed now, or no longer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct PackageChange {
    /// Which: added or removed.
    pub(crate) change: Change,
    /// Its name.
    pub(crate) name: String,
    /// Where the step that installs it is asked for -- in the project, or
    /// in the baseline for a package no longer installed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) from: Option<Written>,
}

/// A decision that is another, new or gone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct DecisionChange {
    /// Which.
    pub(crate) change: Change,
    /// What it is about: `resolver`, `journal`.
    pub(crate) about: &'static str,
    /// The baseline's answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) was: Option<String>,
    /// The project's answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) now: Option<String>,
    /// What it follows from -- in the project, or in the baseline for a
    /// decision gone.
    pub(crate) because: String,
}

/// A port the firewall opens that it did not, or no longer opens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct OpeningChange {
    /// Which.
    pub(crate) change: Change,
    /// The network it is reached from.
    pub(crate) network: String,
    /// `tcp` or `udp`.
    pub(crate) protocol: &'static str,
    /// The port.
    pub(crate) port: u16,
    /// Why it is open, or was.
    pub(crate) because: String,
    /// Where the configuration asks for it -- in the project, or in the
    /// baseline for an opening closed.
    pub(crate) from: Written,
}

/// A claim added, gone, or asking otherwise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ClaimChange {
    /// Which.
    pub(crate) change: Change,
    /// Its identifier.
    pub(crate) id: String,
    /// The declaration it comes from -- in the project, or in the baseline
    /// for a claim gone.
    pub(crate) from: Written,
}

/// A claim of who reaches what that the ruleset answers otherwise, or
/// that is new or gone with its answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ReachChange {
    /// Which.
    pub(crate) change: Change,
    /// The claim's identifier.
    pub(crate) claim: String,
    /// What the project's ruleset answers it; absent where it is gone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) now: Option<Reached>,
    /// What the baseline's ruleset answered it; absent where it is new.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) was: Option<Reached>,
    /// The declaration the claim comes from -- in the project, or in the
    /// baseline for a claim gone.
    pub(crate) from: Written,
}

/// A finding raised now, or no longer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct FindingChange {
    /// Which: added or removed.
    pub(crate) change: Change,
    /// Its entry's identifier.
    pub(crate) id: &'static str,
    /// Its subject.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) subject: Option<String>,
    /// What it says.
    pub(crate) text: String,
    /// The field that raised it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) at: Option<Written>,
    /// The reason it is acknowledged with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) because: Option<String>,
}

/// The risk, where it is another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RiskChange {
    /// The baseline's level; absent where the machine is new.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) was: Option<&'static str>,
    /// The project's level; absent where the machine is gone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) now: Option<&'static str>,
}

/// What changes in one machine's image between the baseline and the
/// project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Changes {
    /// The machine, by its name.
    pub(crate) machine: String,
    /// Its file in the baseline; absent where the machine is new.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) baseline: Option<String>,
    /// Its file in the project; absent where the machine is gone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) project: Option<String>,
    /// The steps that run anew, in the project's order, then those gone.
    pub(crate) steps: Vec<StepChange>,
    /// How many of the project's steps keep the baseline's key, whose
    /// result a build takes from the cache where it holds it.
    pub(crate) kept: usize,
    /// The packages installed now, or no longer.
    pub(crate) packages: Vec<PackageChange>,
    /// The decisions that are another.
    pub(crate) decisions: Vec<DecisionChange>,
    /// The ports opened or closed.
    pub(crate) openings: Vec<OpeningChange>,
    /// The claims added, gone or asking otherwise.
    pub(crate) claims: Vec<ClaimChange>,
    /// Who reaches what, where the ruleset answers a claim otherwise, and
    /// with the answer where the claim is new or gone.
    pub(crate) reaches: Vec<ReachChange>,
    /// The findings raised or gone.
    pub(crate) findings: Vec<FindingChange>,
    /// The risk, where it is another.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) risk: Option<RiskChange>,
    /// The variables a command fills declared otherwise -- the command,
    /// where it runs, how long it may, how it is read -- new or gone.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) commands: Vec<CommandChange>,
    /// What a command's value not run feeds, on either side: neither
    /// changed nor unchanged, as nobody has the value here (R139-7).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) depending: Vec<Depending>,
}

/// A variable a command fills, declared otherwise on the two sides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct CommandChange {
    /// The variable.
    pub(crate) name: String,
    /// Its declaration in the baseline; absent where it is new.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) was: Option<String>,
    /// Its declaration in the project; absent where it is gone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) now: Option<String>,
}

/// A part of the image a command's value not run feeds: what differs
/// between the readings with the one stand-in and with the other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Depending {
    /// Which kind of part: `build step`, `package`, `decision`, `opening`,
    /// `claim`, `reach`, `finding`, `risk`.
    pub(crate) part: &'static str,
    /// Which, as its section names it.
    pub(crate) what: String,
}

impl Changes {
    /// Whether the project makes the image its baseline makes.
    pub(crate) fn is_empty(&self) -> bool {
        self.steps.is_empty()
            && self.packages.is_empty()
            && self.decisions.is_empty()
            && self.openings.is_empty()
            && self.claims.is_empty()
            && self.reaches.is_empty()
            && self.findings.is_empty()
            && self.risk.is_none()
            && self.commands.is_empty()
            && self.depending.is_empty()
    }
}

/// What changes in the image of `machine` from `baseline` to `project`.
pub(crate) fn compared(machine: &str, baseline: &Image, project: &Image) -> Changes {
    let (steps, kept) = steps(&baseline.steps, &project.steps);
    Changes {
        machine: machine.to_owned(),
        baseline: baseline.file.clone(),
        project: project.file.clone(),
        steps,
        kept,
        packages: packages(&baseline.packages, &project.packages),
        decisions: decisions(&baseline.decisions, &project.decisions),
        openings: openings(&baseline.openings, &project.openings),
        claims: claims(&baseline.claims, &project.claims),
        reaches: reaches_compared(&baseline.reaches, &project.reaches),
        findings: findings(&baseline.findings, &project.findings),
        risk: (baseline.risk != project.risk).then_some(RiskChange {
            was: baseline.risk,
            now: project.risk,
        }),
        commands: commands(&baseline.commands, &project.commands),
        depending: Vec::new(),
    }
}

/// Each variable a command fills declared otherwise in `baseline` and in
/// `project`, new or gone, in the order of their names.
fn commands(
    baseline: &BTreeMap<String, String>,
    project: &BTreeMap<String, String>,
) -> Vec<CommandChange> {
    let names: std::collections::BTreeSet<&String> =
        baseline.keys().chain(project.keys()).collect();
    names
        .into_iter()
        .filter(|name| baseline.get(*name) != project.get(*name))
        .map(|name| CommandChange {
            name: name.clone(),
            was: baseline.get(name).cloned(),
            now: project.get(name).cloned(),
        })
        .collect()
}

/// What changes in the image of `machine` from `baseline` to `project`,
/// each side read with the one stand-in and with the other where a value
/// it was read with is a command's not run (R139-7): a change every
/// pairing of the readings makes, a change; any other part one of them
/// changes, depending on a command's value -- neither changed nor
/// unchanged -- and the steps kept those every pairing keeps.
pub(crate) fn compared_apart(
    machine: &str,
    [baseline, baseline_again]: [&Image; 2],
    [project, project_again]: [&Image; 2],
) -> Changes {
    let each = [
        compared(machine, baseline, project),
        compared(machine, baseline, project_again),
        compared(machine, baseline_again, project),
        compared(machine, baseline_again, project_again),
    ];
    let names: std::collections::BTreeSet<&String> =
        [baseline, baseline_again, project, project_again]
            .iter()
            .flat_map(|image| image.commands.keys())
            .collect();
    let mut depending = Vec::new();
    let mut apart = |part, said: &dyn Fn(usize) -> Vec<String>| {
        for which in 0..each.len() {
            for what in said(which) {
                let one = Depending {
                    part,
                    what: first_form(&names, what),
                };
                if !depending.contains(&one) {
                    depending.push(one);
                }
            }
        }
    };
    let [first, ..] = &each;
    let steps = in_each(&each, |changes| &changes.steps);
    apart("build step", &|which| {
        left(&each[which].steps, &steps, |step| step.summary.clone())
    });
    let packages = in_each(&each, |changes| &changes.packages);
    apart("package", &|which| {
        left(&each[which].packages, &packages, |package| {
            package.name.clone()
        })
    });
    let decisions = in_each(&each, |changes| &changes.decisions);
    apart("decision", &|which| {
        left(&each[which].decisions, &decisions, |decision| {
            decision.about.to_owned()
        })
    });
    let openings = in_each(&each, |changes| &changes.openings);
    apart("opening", &|which| {
        left(&each[which].openings, &openings, |opening| {
            format!(
                "{}/{} from {}",
                opening.protocol, opening.port, opening.network
            )
        })
    });
    let claims = in_each(&each, |changes| &changes.claims);
    apart("claim", &|which| {
        left(&each[which].claims, &claims, |claim| claim.id.clone())
    });
    let reaches = in_each(&each, |changes| &changes.reaches);
    apart("reach", &|which| {
        left(&each[which].reaches, &reaches, |reach| reach.claim.clone())
    });
    let findings = in_each(&each, |changes| &changes.findings);
    apart("finding", &|which| {
        left(&each[which].findings, &findings, |finding| {
            finding.id.to_owned()
        })
    });
    let risk = each
        .iter()
        .all(|changes| changes.risk == first.risk)
        .then(|| first.risk.clone())
        .flatten();
    if each.iter().any(|changes| changes.risk != first.risk) {
        apart("risk", &|_| {
            vec!["the level of what is at stake".to_owned()]
        });
    }
    Changes {
        machine: machine.to_owned(),
        baseline: first.baseline.clone(),
        project: first.project.clone(),
        steps,
        kept: each
            .iter()
            .map(|changes| changes.kept)
            .min()
            .unwrap_or_default(),
        packages,
        decisions,
        openings,
        claims,
        reaches,
        findings,
        risk,
        commands: first.commands.clone(),
        depending,
    }
}

/// `what`, a part as one pairing of the readings says it, said by the
/// stand-in a reading says of each variable `names` holds: the second form
/// is the comparison's own, and names what the first does, so that each
/// part is said once.
fn first_form(names: &std::collections::BTreeSet<&String>, what: String) -> String {
    names.iter().fold(what, |what, name| {
        what.replace(
            &atomos_engine::variables::StandIn::Second.of(name),
            &atomos_engine::variables::StandIn::First.of(name),
        )
    })
}

/// The changes of a kind, `of` each of the four pairings' changes, that
/// every one of them makes, in the first's order.
fn in_each<T: PartialEq + Clone>(each: &[Changes; 4], of: impl Fn(&Changes) -> &Vec<T>) -> Vec<T> {
    of(&each[0])
        .iter()
        .filter(|change| each[1..].iter().all(|other| of(other).contains(change)))
        .cloned()
        .collect()
}

/// Of `changes`, each that is not among `kept`, the changes every pairing
/// makes, said by `said`.
fn left<T: PartialEq>(changes: &[T], kept: &[T], said: impl Fn(&T) -> String) -> Vec<String> {
    changes
        .iter()
        .filter(|change| !kept.contains(change))
        .map(said)
        .collect()
}

/// Each of `steps` by what it is -- its module, its summary, and which of
/// the steps of both it is -- in the plan's order.
fn identities(steps: &[Step]) -> Vec<(&'static str, &str, usize)> {
    let mut seen: BTreeMap<(&'static str, &str), usize> = BTreeMap::new();
    steps
        .iter()
        .map(|step| {
            let count = seen.entry((step.module, &step.summary)).or_default();
            *count += 1;
            (step.module, step.summary.as_str(), *count)
        })
        .collect()
}

/// The project's steps that run anew and why, then the baseline's that are
/// gone; and how many of the project's keep the baseline's key.
fn steps(baseline: &[Step], project: &[Step]) -> (Vec<StepChange>, usize) {
    let before: BTreeMap<(&'static str, &str, usize), usize> = identities(baseline)
        .into_iter()
        .enumerate()
        .map(|(at, identity)| (identity, at))
        .collect();
    let mut matched: Vec<Option<usize>> = identities(project)
        .into_iter()
        .map(|identity| before.get(&identity).copied())
        .collect();
    // A summary may say a value the change changed -- `Configure the
    // journal: in memory, 30 days` -- so a module's one step on each side is
    // its same step. Where a module has several, as `files` has a step for
    // each file, a step left over is known by what it is alone: new, or gone.
    let only = |steps: &[Step], module: &str| {
        let mut of = (0..steps.len()).filter(|at| steps[*at].module == module);
        of.next().filter(|_| of.next().is_none())
    };
    for (step, was) in project.iter().zip(&mut matched) {
        if was.is_none() && only(project, step.module).is_some() {
            *was = only(baseline, step.module);
        }
    }
    let gone: Vec<usize> = (0..baseline.len())
        .filter(|at| !matched.contains(&Some(*at)))
        .collect();
    let mut changes = Vec::new();
    let mut kept = 0;
    // The first change a step of the project's is built on -- a step new or
    // changed, or one gone before it: what every step after it is built on.
    let mut first: Option<Cause> = None;
    for (at, (step, was)) in project.iter().zip(&matched).enumerate() {
        let cause = |change: Change| Cause {
            summary: step.summary.clone(),
            change,
        };
        let (why, causes) = match was.map(|was| (was, &baseline[was])) {
            None => (Anew::Added, Some(cause(Change::Added))),
            Some((_, was)) if was.key == step.key => {
                kept += 1;
                continue;
            }
            Some((_, was)) if was.own != step.own => (Anew::Changed, Some(cause(Change::Changed))),
            Some((was, _)) => {
                let on = first.clone().or_else(|| {
                    gone.iter().find(|gone| **gone < was).map(|gone| Cause {
                        summary: baseline[*gone].summary.clone(),
                        change: Change::Removed,
                    })
                });
                (Anew::BuiltOn { on: on.clone() }, on)
            }
        };
        if first.is_none() {
            first = causes;
        }
        changes.push(StepChange {
            why,
            position: Some(at + 1),
            module: step.module,
            summary: step.summary.clone(),
            was: was
                .map(|was| &baseline[was].summary)
                .filter(|summary| **summary != step.summary)
                .cloned(),
            declared: step.declared.clone(),
        });
    }
    changes.extend(gone.into_iter().map(|at| StepChange {
        why: Anew::Removed,
        position: None,
        module: baseline[at].module,
        summary: baseline[at].summary.clone(),
        was: None,
        declared: baseline[at].declared.clone(),
    }));
    (changes, kept)
}

/// The packages installed that were not, in the project's order, then
/// those no longer installed: a package by its name.
fn packages(baseline: &[Package], project: &[Package]) -> Vec<PackageChange> {
    let (gone, added) = unmatched(baseline, project, |was, now| was.name == now.name);
    let change = |change: Change| {
        move |package: Package| PackageChange {
            change,
            name: package.name,
            from: package.from,
        }
    };
    added
        .into_iter()
        .map(change(Change::Added))
        .chain(gone.into_iter().map(change(Change::Removed)))
        .collect()
}

/// The decisions that are another: one about a thing both decide once,
/// changed from the one answer to the other; every other answer of a thing
/// added or gone. Two answers that are the same are no change, whatever
/// their reasons say -- a reason names its line, and a line moves.
fn decisions(
    baseline: &[atomos_config::decisions::Decision],
    project: &[atomos_config::decisions::Decision],
) -> Vec<DecisionChange> {
    let (gone, added) = unmatched(baseline, project, |was, now| {
        was.about == now.about && was.decided == now.decided
    });
    // What each is about, in the order the project decides it, then the
    // baseline's.
    let mut abouts: Vec<&'static str> = Vec::new();
    for decision in added.iter().chain(&gone) {
        if !abouts.contains(&decision.about) {
            abouts.push(decision.about);
        }
    }
    let mut changes = Vec::new();
    for about in abouts {
        let was: Vec<_> = gone.iter().filter(|each| each.about == about).collect();
        let now: Vec<_> = added.iter().filter(|each| each.about == about).collect();
        if let ([was], [now]) = (was.as_slice(), now.as_slice()) {
            changes.push(DecisionChange {
                change: Change::Changed,
                about,
                was: Some(was.decided.clone()),
                now: Some(now.decided.clone()),
                because: now.because.clone(),
            });
            continue;
        }
        changes.extend(was.into_iter().map(|was| DecisionChange {
            change: Change::Removed,
            about,
            was: Some(was.decided.clone()),
            now: None,
            because: was.because.clone(),
        }));
        changes.extend(now.into_iter().map(|now| DecisionChange {
            change: Change::Added,
            about,
            was: None,
            now: Some(now.decided.clone()),
            because: now.because.clone(),
        }));
    }
    changes
}

/// The ports opened that were not, in the project's order, then those no
/// longer opened.
fn openings(baseline: &[Open], project: &[Open]) -> Vec<OpeningChange> {
    let (gone, added) = unmatched(baseline, project, Open::opens_as);
    let change = |change: Change| {
        move |open: Open| OpeningChange {
            change,
            network: open.network,
            protocol: open.protocol,
            port: open.port,
            because: open.because,
            from: open.from,
        }
    };
    added
        .into_iter()
        .map(change(Change::Added))
        .chain(gone.into_iter().map(change(Change::Removed)))
        .collect()
}

/// The claims added, gone, or asking otherwise, in the order of their
/// identifiers -- which keeps each area's together.
fn claims(baseline: &[Claim], project: &[Claim]) -> Vec<ClaimChange> {
    let by_id = |claims: &[Claim]| {
        let mut by: BTreeMap<String, Vec<Claim>> = BTreeMap::new();
        for claim in claims {
            by.entry(claim.id.clone()).or_default().push(claim.clone());
        }
        by
    };
    let (before, after) = (by_id(baseline), by_id(project));
    let mut ids: Vec<&String> = before.keys().chain(after.keys()).collect();
    ids.sort();
    ids.dedup();
    let mut changes = Vec::new();
    for id in ids {
        let was = before.get(id).map_or(&[][..], Vec::as_slice);
        let now = after.get(id).map_or(&[][..], Vec::as_slice);
        // Claims of one identifier pair in their order: the common ones
        // changed where they ask otherwise, the rest of the baseline's gone
        // and the rest of the project's added.
        let common = was.len().min(now.len());
        let said = |change: Change, claim: &Claim| ClaimChange {
            change,
            id: id.clone(),
            from: claim.from.clone(),
        };
        changes.extend(
            was.iter()
                .zip(now)
                .filter(|(was, now)| was.check != now.check || was.level != now.level)
                .map(|(_, now)| said(Change::Changed, now)),
        );
        changes.extend(was[common..].iter().map(|was| said(Change::Removed, was)));
        changes.extend(now[common..].iter().map(|now| said(Change::Added, now)));
    }
    changes
}

/// Who reaches what, compared: each claim the two rulesets answer
/// otherwise -- by how much is accepted, the rule or policy that decides and
/// what it assumes, never by the rule's line -- then each claim new, then
/// each gone, every one with its answer.
fn reaches_compared(baseline: &[Reach], project: &[Reach]) -> Vec<ReachChange> {
    let mut changes = Vec::new();
    for now in project {
        match baseline.iter().find(|was| was.claim == now.claim) {
            Some(was) if was.answer != now.answer => changes.push(ReachChange {
                change: Change::Changed,
                claim: now.claim.clone(),
                now: Some(now.answer.clone()),
                was: Some(was.answer.clone()),
                from: now.from.clone(),
            }),
            Some(_) => {}
            None => changes.push(ReachChange {
                change: Change::Added,
                claim: now.claim.clone(),
                now: Some(now.answer.clone()),
                was: None,
                from: now.from.clone(),
            }),
        }
    }
    changes.extend(
        baseline
            .iter()
            .filter(|was| project.iter().all(|now| now.claim != was.claim))
            .map(|was| ReachChange {
                change: Change::Removed,
                claim: was.claim.clone(),
                now: None,
                was: Some(was.answer.clone()),
                from: was.from.clone(),
            }),
    );
    changes
}

/// The findings raised that were not, in the project's order, then those
/// no longer raised: a finding by its entry, its subject and its facts.
fn findings(baseline: &[Noted], project: &[Noted]) -> Vec<FindingChange> {
    let (gone, added) = unmatched(baseline, project, |was, now| {
        (was.id, &was.subject, &was.digest) == (now.id, &now.subject, &now.digest)
    });
    let change = |change: Change| {
        move |noted: Noted| FindingChange {
            change,
            id: noted.id,
            subject: noted.subject,
            text: noted.text,
            at: noted.at,
            because: noted.because,
        }
    };
    added
        .into_iter()
        .map(change(Change::Added))
        .chain(gone.into_iter().map(change(Change::Removed)))
        .collect()
}

/// Of `baseline` and `project`, each item no item of the other is `same`
/// as, matched one to one in order: those of the baseline, then those of
/// the project.
fn unmatched<T: Clone>(
    baseline: &[T],
    project: &[T],
    same: impl Fn(&T, &T) -> bool,
) -> (Vec<T>, Vec<T>) {
    let mut taken = vec![false; baseline.len()];
    let mut added = Vec::new();
    for now in project {
        match (0..baseline.len()).find(|at| !taken[*at] && same(&baseline[*at], now)) {
            Some(at) => taken[at] = true,
            None => added.push(now.clone()),
        }
    }
    let gone = baseline
        .iter()
        .zip(taken)
        .filter(|(_, taken)| !taken)
        .map(|(was, _)| was.clone())
        .collect();
    (gone, added)
}

#[cfg(test)]
mod tests {
    use atomos_config::decisions::Decision;
    use atomos_test_world::claim::{Check, Level};
    use proptest::prelude::*;

    use super::{
        Anew, Cause, Change, Claim, CommandChange, Depending, Image, Miss, Noted, Open, Package,
        RiskChange, Step, Written, compared, compared_apart, once_each,
    };

    fn step(summary: &str, key: &str, own: &str) -> Step {
        step_of("files", summary, key, own)
    }

    fn step_of(module: &'static str, summary: &str, key: &str, own: &str) -> Step {
        Step {
            module,
            summary: summary.to_owned(),
            key: key.to_owned(),
            own: own.to_owned(),
            declared: None,
        }
    }

    fn written(field: &str, line: u64) -> Written {
        Written {
            field: field.to_owned(),
            line: Some(line),
            in_project: false,
        }
    }

    fn claim(id: &str, content: &str, line: u64) -> Claim {
        Claim {
            id: id.to_owned(),
            level: Level::One,
            check: Check::FileEquals {
                path: format!("/etc/{id}"),
                content: content.to_owned(),
            },
            from: written("files", line),
        }
    }

    fn decision(about: &'static str, decided: &str, because: &str) -> Decision {
        Decision {
            about,
            decided: decided.to_owned(),
            because: because.to_owned(),
        }
    }

    fn image(steps: Vec<Step>) -> Image {
        Image {
            file: Some("gw.atomos.yaml".to_owned()),
            steps,
            risk: Some("low"),
            ..Image::default()
        }
    }

    /// Verifies: REQ-BUILD-16, REQ-BUILD-383. Technique: the two causes a
    /// diff and a build both say. Oracle: one wording -- a diff says a step
    /// changed, or is built on one that did, in the words a build says why
    /// it ran one ([`Miss`]).
    #[test]
    fn a_cause_a_build_says_too_is_said_in_its_words() {
        assert_eq!(Anew::Changed.to_string(), Miss::StepChanged.to_string());
        let on = Anew::BuiltOn {
            on: Some(Cause {
                summary: "Add users".to_owned(),
                change: Change::Changed,
            }),
        };
        assert_eq!(
            on.to_string(),
            Miss::BuiltOnChanged {
                step: "Add users".to_owned()
            }
            .to_string()
        );
    }

    /// One side of a machine read with a command's value not run: its
    /// steps, the package its value names, its risk, and the variable's
    /// declaration.
    fn waiting(steps: Vec<Step>, package: &str, risk: &'static str) -> Image {
        Image {
            packages: vec![Package {
                name: package.to_owned(),
                from: None,
            }],
            risk: Some(risk),
            commands: [("release".to_owned(), "/usr/bin/git describe".to_owned())].into(),
            waiting: true,
            ..image(steps)
        }
    }

    /// Verifies: REQ-CONFIG-724. Technique: one machine on both sides
    /// read with each stand-in, a part of every kind a value not run feeds
    /// beside parts it does not: a step kept, a step changed alike in each
    /// pairing, a step whose key the value feeds; a package, the risk. And
    /// a variable's declaration otherwise on the two sides. Oracle:
    /// R139-7's form of a comparison -- a change every pairing of the
    /// readings makes is a change, any other part a pairing changes depends
    /// on a command's value, neither changed nor unchanged; steps kept are
    /// those every pairing keeps; a declaration compared as it is written.
    #[test]
    fn a_part_a_value_not_run_feeds_depends_on_it_and_a_change_each_reading_makes_is_one() {
        use atomos_engine::variables::StandIn;
        let (first, second) = (StandIn::First.of("release"), StandIn::Second.of("release"));
        let side = |stand_in: &str, changed: &str| {
            waiting(
                vec![
                    step("kept", "k1", "o1"),
                    step_of("journal", "Configure", changed, changed),
                    step_of("motd", &format!("Write {stand_in}"), stand_in, stand_in),
                ],
                stand_in,
                if stand_in == first { "low" } else { "medium" },
            )
        };
        let (baseline, baseline_again) = (side(&first, "j1"), side(&second, "j1"));
        let (project, project_again) = (side(&first, "j2"), side(&second, "j2"));
        let changes = compared_apart(
            "gw",
            [&baseline, &baseline_again],
            [&project, &project_again],
        );
        assert_eq!(
            changes
                .steps
                .iter()
                .map(|step| step.summary.as_str())
                .collect::<Vec<_>>(),
            ["Configure"],
            "the change each pairing makes"
        );
        assert_eq!(changes.kept, 1, "the step every pairing keeps");
        assert!(changes.packages.is_empty() && changes.risk.is_none());
        // Each part once, by the stand-in a reading says, never the
        // comparison's own second form.
        let depending: Vec<(&str, &str)> = changes
            .depending
            .iter()
            .map(|depending| (depending.part, depending.what.as_str()))
            .collect();
        let written = format!("Write {first}");
        assert_eq!(
            depending,
            [
                ("build step", written.as_str()),
                ("package", first.as_str()),
                ("risk", "the level of what is at stake"),
            ]
        );
        assert!(changes.commands.is_empty(), "declared alike on both sides");
        assert!(!changes.is_empty());
        let mut elsewhere = project.clone();
        elsewhere.commands = [("release".to_owned(), "/usr/bin/git rev-parse".to_owned())].into();
        let changes = compared("gw", &baseline, &elsewhere);
        assert_eq!(
            changes.commands,
            [CommandChange {
                name: "release".to_owned(),
                was: Some("/usr/bin/git describe".to_owned()),
                now: Some("/usr/bin/git rev-parse".to_owned()),
            }]
        );
        assert_eq!(changes.depending, Vec::<Depending>::new());
        let gone = compared("gw", &baseline, &image(Vec::new()));
        assert_eq!(gone.commands[0].now, None);
    }

    /// Verifies: REQ-CONFIG-724. Technique: one machine whose project side
    /// gains a decision, an opening and a finding that each say a value not
    /// run, read with each stand-in, beside a baseline that has none.
    /// Oracle: R139-7's form of a comparison -- what one pairing of the
    /// readings adds and another adds otherwise depends on the command's
    /// value: each said once, by what it is, and none as a change.
    #[test]
    fn a_decision_an_opening_and_a_finding_a_value_not_run_feeds_depend_on_it() {
        use atomos_engine::variables::StandIn;
        let side = |stand_in: &str| Image {
            decisions: vec![decision("hostname", stand_in, "the variable's")],
            openings: vec![Open {
                network: "lan".to_owned(),
                protocol: "tcp",
                port: 22,
                because: stand_in.to_owned(),
                from: written("services", 4),
            }],
            findings: vec![Noted {
                id: "waits-for-the-build",
                subject: None,
                digest: None,
                text: stand_in.to_owned(),
                at: None,
                because: None,
            }],
            ..waiting(Vec::new(), "vim", "low")
        };
        let baseline = waiting(Vec::new(), "vim", "low");
        let changes = compared_apart(
            "gw",
            [&baseline, &baseline],
            [
                &side(&StandIn::First.of("release")),
                &side(&StandIn::Second.of("release")),
            ],
        );
        assert!(
            changes.decisions.is_empty()
                && changes.openings.is_empty()
                && changes.findings.is_empty(),
            "no change every pairing makes alike: {changes:?}"
        );
        let depending: Vec<(&str, &str)> = changes
            .depending
            .iter()
            .map(|depending| (depending.part, depending.what.as_str()))
            .collect();
        assert_eq!(
            depending,
            [
                ("decision", "hostname"),
                ("opening", "tcp/22 from lan"),
                ("finding", "waits-for-the-build"),
            ]
        );
    }

    /// Verifies: REQ-BUILD-16. Technique: one plan of every case -- kept, changed, built on it,
    /// new, gone. Oracle: the chain of keys by hand.
    ///
    /// Each step a build takes anew says why, the first change named by every step built on it
    /// (Q-312's reasons, before the build).
    #[test]
    fn a_step_is_new_changed_built_on_another_or_gone_and_the_first_change_is_named() {
        let baseline = image(vec![
            step("a", "k1", "o1"),
            step("b", "k2", "o2"),
            step("c", "k3", "o3"),
            step_of("keys", "d", "k4", "o4"),
        ]);
        let project = image(vec![
            step("a", "k1", "o1"),
            step("b", "x2", "x2"),
            step("c", "x3", "o3"),
            step_of("users", "e", "x5", "o5"),
        ]);
        let changes = compared("gw", &baseline, &project);
        let said: Vec<(Option<usize>, &str, String)> = changes
            .steps
            .iter()
            .map(|step| (step.position, step.summary.as_str(), step.why.to_string()))
            .collect();
        assert_eq!(
            said,
            [
                (Some(2), "b", "the step changed".to_owned()),
                (Some(3), "c", "built on \"b\", which changed".to_owned()),
                (Some(4), "e", "a new step".to_owned()),
                (None, "d", "gone".to_owned()),
            ]
        );
        assert_eq!(changes.kept, 1);
    }

    /// Verifies: REQ-BUILD-16. Technique: the journal's one step, its keeping changed, beside a
    /// module with a step more. Oracle: by hand.
    ///
    /// A step whose summary names a value the change changed is said changed, with what it said
    /// before, not as one gone and one new.
    #[test]
    fn a_step_whose_summary_says_a_changed_value_is_its_module_s_same_step() {
        let baseline = image(vec![
            step_of("journal", "Configure the journal: 90 days", "k1", "o1"),
            step_of("files", "Write /etc/a", "k2", "o2"),
        ]);
        let project = image(vec![
            step_of("journal", "Configure the journal: 30 days", "x1", "x1"),
            step_of("files", "Write /etc/a", "x2", "o2"),
            step_of("files", "Write /etc/b", "x3", "o3"),
        ]);
        let changes = compared("gw", &baseline, &project);
        let said: Vec<(&str, Option<&str>, String)> = changes
            .steps
            .iter()
            .map(|step| {
                (
                    step.summary.as_str(),
                    step.was.as_deref(),
                    step.why.to_string(),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                (
                    "Configure the journal: 30 days",
                    Some("Configure the journal: 90 days"),
                    "the step changed".to_owned()
                ),
                (
                    "Write /etc/a",
                    None,
                    "built on \"Configure the journal: 30 days\", which changed".to_owned()
                ),
                ("Write /etc/b", None, "a new step".to_owned()),
            ]
        );
    }

    /// Verifies: REQ-BUILD-16. Technique: a module of several steps, one of them kept, one gone
    /// and one new. Oracle: by hand (the review's finding 3).
    ///
    /// Where a module has several steps, one left over is known by what it is: a file written
    /// in another's stead is a new step and a gone one, never the other's step changed.
    #[test]
    fn a_step_of_a_module_of_several_is_known_by_what_it_is_alone() {
        let baseline = image(vec![
            step("Write /etc/a", "k1", "o1"),
            step("Write /etc/b", "k2", "o2"),
        ]);
        let project = image(vec![
            step("Write /etc/b", "x2", "o2"),
            step("Write /etc/c", "x3", "o3"),
        ]);
        let changes = compared("gw", &baseline, &project);
        let said: Vec<(&str, Option<&str>, String)> = changes
            .steps
            .iter()
            .map(|step| {
                (
                    step.summary.as_str(),
                    step.was.as_deref(),
                    step.why.to_string(),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                (
                    "Write /etc/b",
                    None,
                    "built where \"Write /etc/a\" was, which is gone".to_owned()
                ),
                ("Write /etc/c", None, "a new step".to_owned()),
                ("Write /etc/a", None, "gone".to_owned()),
            ]
        );
        assert_eq!(changes.kept, 0);
    }

    /// Verifies: REQ-BUILD-16. Technique: the two causes a chain has besides a new or changed
    /// step. Oracle: the plans by hand.
    ///
    /// A step that changed only because a step before it is gone names that step; one whose
    /// steps before it are only in another order says that.
    #[test]
    fn a_step_built_where_one_went_names_it_and_one_in_another_order_says_so() {
        let baseline = image(vec![step("a", "k1", "o1"), step("b", "k2", "o2")]);
        let project = image(vec![step("b", "x2", "o2")]);
        let changes = compared("gw", &baseline, &project);
        assert_eq!(
            changes.steps[0].why,
            Anew::BuiltOn {
                on: Some(Cause {
                    summary: "a".to_owned(),
                    change: Change::Removed
                })
            }
        );
        assert_eq!(
            changes.steps[0].why.to_string(),
            "built where \"a\" was, which is gone"
        );
        let swapped = compared(
            "gw",
            &image(vec![step("a", "k1", "o1"), step("b", "k2", "o2")]),
            &image(vec![step("b", "x1", "o2"), step("a", "x2", "o1")]),
        );
        assert_eq!(
            swapped
                .steps
                .iter()
                .map(|step| step.why.to_string())
                .collect::<Vec<_>>(),
            [
                "built on the steps before it, in another order",
                "built on the steps before it, in another order"
            ]
        );
        let after_new = compared(
            "gw",
            &image(vec![step("b", "k2", "o2")]),
            &image(vec![step("a", "x1", "o1"), step("b", "x2", "o2")]),
        );
        assert_eq!(
            after_new.steps[1].why.to_string(),
            "built on \"a\", which is new"
        );
    }

    /// Verifies: REQ-BUILD-16. Technique: a changed answer, a moved reason, and an about
    /// decided twice. Oracle: the decisions by hand.
    ///
    /// A decision is known by what it is about, and only its answer decides whether it changed
    /// -- its reason names a line, and a line moves.
    #[test]
    fn a_decision_answered_otherwise_is_changed_and_one_moved_to_another_line_is_none() {
        let baseline = vec![
            decision("journal", "90 days", "line 15"),
            decision("host name", "gw", "line 4"),
            decision("address", "10.0.0.1 on lan", "a"),
            decision("address", "10.0.1.1 on dmz", "b"),
        ];
        let project = vec![
            decision("journal", "30 days", "line 16"),
            decision("host name", "gw", "line 5"),
            decision("address", "10.0.0.1 on lan", "a"),
            decision("address", "10.0.2.1 on wan", "c"),
            decision("address", "10.0.3.1 on lab", "d"),
        ];
        let changes = super::decisions(&baseline, &project);
        let said: Vec<(Change, &str, Option<&str>, Option<&str>)> = changes
            .iter()
            .map(|change| {
                (
                    change.change,
                    change.about,
                    change.was.as_deref(),
                    change.now.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                (Change::Changed, "journal", Some("90 days"), Some("30 days")),
                (Change::Removed, "address", Some("10.0.1.1 on dmz"), None),
                (Change::Added, "address", None, Some("10.0.2.1 on wan")),
                (Change::Added, "address", None, Some("10.0.3.1 on lab")),
            ]
        );
        assert_eq!(changes[0].because, "line 16", "the project's reason");
    }

    /// Verifies: REQ-BUILD-16. Technique: one of each, and a moved one. Oracle: by hand.
    ///
    /// A claim added, gone or asking otherwise is said with the line it comes from; one whose
    /// line moved is no change.
    #[test]
    fn a_claim_is_known_by_its_identifier_and_changes_by_what_it_asks() {
        let baseline = [
            claim("files:a", "1", 10),
            claim("files:b", "2", 11),
            claim("files:c", "3", 12),
        ];
        let project = [
            claim("files:a", "1", 20),
            claim("files:b", "9", 21),
            claim("files:d", "4", 22),
        ];
        let said: Vec<(Change, String, String)> = super::claims(&baseline, &project)
            .into_iter()
            .map(|change| (change.change, change.id, change.from.to_string()))
            .collect();
        assert_eq!(
            said,
            [
                (Change::Changed, "files:b".to_owned(), "files:21".to_owned()),
                (Change::Removed, "files:c".to_owned(), "files:12".to_owned()),
                (Change::Added, "files:d".to_owned(), "files:22".to_owned()),
            ]
        );
        let mut raised = claim("files:a", "1", 10);
        raised.level = Level::Two;
        assert_eq!(
            super::claims(&baseline[..1], &[raised])[0].change,
            Change::Changed,
            "a claim that proves more asks otherwise"
        );
    }

    /// Verifies: REQ-BUILD-16. Technique: partition -- the machine's line, the project's, a
    /// default. Oracle: the listing's form.
    ///
    /// One way of saying where a thing is written (validate --expectations).
    #[test]
    fn a_place_is_said_as_every_listing_says_it() {
        assert_eq!(written("packages", 12).to_string(), "packages:12");
        let project = Written {
            field: "domain".to_owned(),
            line: Some(9),
            in_project: true,
        };
        assert_eq!(project.to_string(), "atomos.project.yaml: domain:9");
        let default = Written {
            field: "journal.keep".to_owned(),
            line: None,
            in_project: false,
        };
        assert_eq!(default.to_string(), "journal.keep (default)");
    }

    /// Verifies: REQ-BUILD-16. Technique: partition -- a package asked for once, one asked for
    /// again by a later step. Oracle: by hand.
    ///
    /// A package is listed once, where it is first asked for.
    #[test]
    fn a_package_two_steps_install_is_listed_once_where_the_first_asks_for_it() {
        let asked = |name: &str, line: u64| Package {
            name: name.to_owned(),
            from: Some(written("packages", line)),
        };
        let once = once_each([asked("tcpdump", 4), asked("curl", 5), asked("tcpdump", 9)]);
        assert_eq!(once, vec![asked("tcpdump", 4), asked("curl", 5)]);
    }

    /// Verifies: REQ-BUILD-16. Technique: one opening closed and one opened, one whose line
    /// moved; a finding whose text alone changed, one added; a machine that is new. Oracle: by
    /// hand.
    ///
    /// The network's part and the findings, each added or gone, an opening with the line that
    /// asks for it; the risk where it is another.
    #[test]
    fn an_opening_and_a_finding_are_added_or_gone_and_the_risk_is_said_where_it_moved() {
        let open = |port: u16, line: u64| Open {
            network: "lan".to_owned(),
            protocol: "tcp",
            port,
            because: "web, which this file asked for".to_owned(),
            from: written("services.reachable_from", line),
        };
        let noted = |id: &'static str, text: &str| Noted {
            id,
            subject: None,
            digest: None,
            text: text.to_owned(),
            at: None,
            because: None,
        };
        let baseline = Image {
            openings: vec![open(22, 3), open(80, 4)],
            findings: vec![noted("data-without-backup", "line 4")],
            ..image(Vec::new())
        };
        let project = Image {
            // 80 asked for on another line: the same opening.
            openings: vec![open(80, 7), open(443, 8)],
            findings: vec![
                noted("data-without-backup", "line 5"),
                noted("no-vault-to-check-against", "none"),
            ],
            risk: Some("medium"),
            ..image(Vec::new())
        };
        let changes = compared("gw", &baseline, &project);
        let ports: Vec<(Change, u16, String)> = changes
            .openings
            .iter()
            .map(|opening| (opening.change, opening.port, opening.from.to_string()))
            .collect();
        assert_eq!(
            ports,
            [
                (Change::Added, 443, "services.reachable_from:8".to_owned()),
                (Change::Removed, 22, "services.reachable_from:3".to_owned())
            ]
        );
        let found: Vec<(Change, &str)> = changes
            .findings
            .iter()
            .map(|finding| (finding.change, finding.id))
            .collect();
        assert_eq!(found, [(Change::Added, "no-vault-to-check-against")]);
        assert_eq!(
            changes.risk,
            Some(RiskChange {
                was: Some("low"),
                now: Some("medium")
            })
        );
        let new = compared("gw", &Image::default(), &project);
        assert_eq!(new.baseline, None);
        assert_eq!(new.openings.len(), 2);
        assert!(
            new.openings
                .iter()
                .all(|opening| opening.change == Change::Added)
        );
        assert_eq!(
            new.risk,
            Some(RiskChange {
                was: None,
                now: Some("medium")
            })
        );
    }

    /// Verifies: REQ-BUILD-16. Technique: one machine with one change of each kind of step.
    /// Oracle: the members by hand.
    ///
    /// The `--json` answer's members (CLI-041), each change by its word and nothing absent
    /// written.
    #[test]
    fn the_answer_names_each_change_and_leaves_out_what_is_absent() {
        let changes = compared(
            "gw",
            &image(vec![step("a", "k1", "o1"), step("b", "k2", "o2")]),
            &image(vec![step("a", "x1", "x1"), step("b", "x2", "o2")]),
        );
        let written = atomos_json::to_value(&changes).expect("serialises");
        assert_eq!(
            written["steps"],
            atomos_json::json!([
                {"change": "changed", "position": 1, "module": "files", "summary": "a"},
                {"change": "built_on", "on": {"summary": "a", "change": "changed"},
                 "position": 2, "module": "files", "summary": "b"},
            ])
        );
        assert_eq!(written["kept"], 0);
        assert!(
            written.get("risk").is_none(),
            "no risk member where it is the same"
        );
        assert_eq!(written["baseline"], "gw.atomos.yaml");
    }

    fn steps_strategy() -> impl Strategy<Value = Vec<Step>> {
        prop::collection::vec((0..4_usize, 0..3_usize, 0..3_usize), 0..8).prop_map(|drawn| {
            drawn
                .into_iter()
                .map(|(name, key, own)| {
                    step(&format!("s{name}"), &format!("k{key}"), &format!("o{own}"))
                })
                .collect()
        })
    }

    fn claims_strategy() -> impl Strategy<Value = Vec<Claim>> {
        prop::collection::vec((0..5_usize, 0..3_usize, 0..50_u64), 0..8).prop_map(|drawn| {
            drawn
                .into_iter()
                .map(|(id, content, line)| {
                    claim(&format!("files:{id}"), &content.to_string(), line)
                })
                .collect()
        })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-BUILD-16. Technique: property, reflexivity. Oracle: the empty change.
        ///
        /// No change is said where there is none.
        #[test]
        fn an_image_compared_with_itself_changes_nothing(
            steps in steps_strategy(),
            claims in claims_strategy(),
        ) {
            let one = Image { claims, ..image(steps.clone()) };
            let changes = compared("gw", &one, &one);
            prop_assert!(changes.is_empty(), "{changes:?}");
            prop_assert_eq!(changes.kept, steps.len());
        }

        /// Verifies: REQ-BUILD-16. Technique: property, metamorphic. Oracle: added and removed
        /// exchanged, changed kept, with the sides swapped.
        ///
        /// A comparison is one relation read both ways.
        #[test]
        fn what_one_way_adds_the_other_way_removes(
            before in claims_strategy(),
            after in claims_strategy(),
        ) {
            let forth = super::claims(&before, &after);
            let back = super::claims(&after, &before);
            let flipped = |change: Change| match change {
                Change::Added => Change::Removed,
                Change::Removed => Change::Added,
                Change::Changed => Change::Changed,
            };
            let mut forth: Vec<(String, Change)> =
                forth.into_iter().map(|change| (change.id, flipped(change.change))).collect();
            let mut back: Vec<(String, Change)> =
                back.into_iter().map(|change| (change.id, change.change)).collect();
            forth.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.word().cmp(b.1.word())));
            back.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.word().cmp(b.1.word())));
            prop_assert_eq!(forth, back);
        }

        /// Verifies: REQ-BUILD-16. Technique: property, partition. Oracle: the counts.
        ///
        /// No step is left unsaid.
        #[test]
        fn every_step_of_the_project_is_kept_or_runs_anew_and_every_one_gone_is_said(
            before in steps_strategy(),
            after in steps_strategy(),
        ) {
            let changes = compared("gw", &image(before.clone()), &image(after.clone()));
            let anew = changes.steps.iter().filter(|step| step.position.is_some()).count();
            prop_assert_eq!(anew + changes.kept, after.len());
            // Every step of the baseline's is the project's, or gone.
            let gone = changes.steps.iter().filter(|step| step.why == Anew::Removed).count();
            let added = changes.steps.iter().filter(|step| step.why == Anew::Added).count();
            prop_assert_eq!(gone + after.len() - added, before.len());
        }
    }
}

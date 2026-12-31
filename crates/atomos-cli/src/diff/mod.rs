// SPDX-License-Identifier: Apache-2.0

//! `atomos diff [-p <path>] [-m <name>]... --baseline <path> [--json]`:
//! what a change of the project changes in each image, before anything is
//! built (the owner, 2026-12-24 14:34 and 14:40: what changes is shown
//! before the build, per image, in one tool with who reaches what).
//!
//! A top-level verb of its own (the command-line standard's CLI-002,
//! argued there): its object is the project, as `validate`'s and `build`'s
//! is, and what it answers is neither a check of one project nor a thing
//! shown in full but the difference of two -- git's, kubectl's and Nix's
//! word for it (`git diff`, `kubectl diff`, `nix store diff-closures`);
//! `plan` is the build's steps already (`validate --plan`), and Azure's
//! `what-if` is no one word. The earlier state is the project's
//! **baseline** (ISO 10007's and IEEE 828's word for the agreed state a
//! change is measured against): a directory, an earlier commit's checkout,
//! since no crate reads a Git repository (CONTRIBUTING §5).
//!
//! Each machine of either, by its name, is read and planned as `validate`
//! reads and plans it ([`crate::validate::read_and_planned`]) and compared
//! ([`compared`]); the routes go to standard error, and the summaries --
//! or, under `--json`, one document -- to standard output (CLI-040,
//! CLI-041). It writes nothing.
//!
//! Both sides are bound by the project's keys: the public halves a build
//! wrote beside the project are the instance's, not a commit's, and a
//! checkout holds none -- what they bind is the same on both sides, and no
//! change. The baseline is read by this atomos: a machine either side of
//! which it refuses -- a checkout older than a change of the
//! configuration's form, say -- is said with what refused it, every other
//! machine is compared all the same, and the command fails at its end.
//!
//! Both sides are planned by this one atomos, so each module's epoch -- in
//! every step's own key -- is the same on both: a step whose own key is
//! another changed with the configuration, never with an epoch, and is
//! said as a build says a step that changed, in its words
//! (`atomos_engine::miss::Miss`). Which part of an epoch moved is said by
//! the build that ran under it, from the record of the one before
//! (REQ-ENGINE-11): only two builds by two atomos have two epochs.

mod compared;

use std::path::Path;

use anyhow::{Context as _, Error};
use atomos_modulekit::proofs::Kept;
use atomos_output::envelope::{self, Finding};
use atomos_output::{Output, Summary};
use serde::Serialize;

use crate::command_line::arguments::{DiffArguments, Project, Scope};
use crate::reading::{self, Keys, Place};
use compared::{Changes, Image};

/// `atomos diff`: each machine of the project and of its baseline,
/// compared.
///
/// # Errors
///
/// A project or a baseline that is no project or does not read, a machine
/// named that neither has, or -- after every other machine is compared -- a
/// machine of either that `validate` refuses.
pub(crate) fn command(arguments: &DiffArguments, output: &Output) -> Result<(), Error> {
    let DiffArguments {
        scope: Scope {
            project: Project { project },
            machines,
        },
        baseline,
        json,
    } = arguments;
    if let Some(project) = project {
        whole(project)?;
    }
    whole(baseline)?;
    let now = reading::located(project.as_deref())?;
    let was = reading::located_without_reminders(baseline)
        .with_context(|| format!("the baseline, {}", baseline.display()))?;
    let mut answered = Machines {
        machines: Vec::new(),
    };
    // The command's own: a ruleset both sides write alike, with all it is
    // proved with, is proved once (D-20261230-0330).
    let proofs = Kept::new();
    for (machine, before, after) in paired(&was.places, &now.places, machines)? {
        // The project's keys, the machine's own among them where it is gone
        // from the project.
        let keys = after.map_or_else(|| Keys::of_machine(&now.home, &machine), Place::bound_by);
        let sides = (
            image(&machine, before, &keys, (output, &proofs)),
            image(&machine, after, &keys, (output, &proofs)),
        );
        let member = match sides {
            (Ok(before), Ok(after)) => {
                Member::Compared(Box::new(compared::compared(&machine, &before, &after)))
            }
            (before, after) => Member::Refused(Refused::of(&machine, (before.err(), after.err()))),
        };
        if !json {
            output.summary(&member.summary());
        }
        answered.machines.push(member);
    }
    if *json {
        atomos_output::answer(
            &envelope::written(&answered, &found(&reading::to_say(output, &now.reminders)))
                .context("writing the answer as JSON")?,
        );
    } else {
        reading::remind(output, &now.reminders);
    }
    let refused: Vec<&str> = answered
        .machines
        .iter()
        .filter_map(|member| match member {
            Member::Compared(_) => None,
            Member::Refused(refused) => Some(refused.machine.as_str()),
        })
        .collect();
    anyhow::ensure!(
        refused.is_empty(),
        "{} not compared: each is said with what refused it, and every other machine was compared",
        refused.join(", ")
    );
    Ok(())
}

/// That `named` names a project, by its directory or its file: what is
/// compared is two projects, and `-m` names a machine of them.
///
/// # Errors
///
/// Anything else: a machine's file, a machine's name, an image.
fn whole(named: &Path) -> Result<(), Error> {
    if named.is_dir() || named.file_name() == Some(atomos_config::project::FILE.as_ref()) {
        return Ok(());
    }
    anyhow::bail!(
        "{} is no project: `atomos diff` compares two projects, each named by its directory or \
         its {}, and `-m` names a machine of them",
        named.display(),
        atomos_config::project::FILE
    )
}

/// What is said of the project's administrators' keys and its recovery
/// key, `reminders`, as the findings of `--json`'s answer: what the summary
/// says at its end.
fn found<'a>(reminders: &[&'a atomos_config::warnings::Warning]) -> Vec<Finding<'a>> {
    reminders
        .iter()
        .map(|reminder| Finding {
            entry: reminder.entry,
            subject: reminder.subject.as_deref(),
            severity: reminder.severity,
            text: &reminder.text,
            because: None,
        })
        .collect()
}

/// What `--json` answers: each machine's changes, or what refused it.
#[derive(Serialize)]
struct Machines {
    /// In the project's order, then the machines only the baseline has.
    machines: Vec<Member>,
}

/// One machine, compared or refused: the answer's member of it.
#[derive(Serialize)]
#[serde(untagged)]
enum Member {
    /// Both its sides read and planned.
    Compared(Box<Changes>),
    /// A side refused.
    Refused(Refused),
}

impl Member {
    /// What it says to a person.
    fn summary(&self) -> Summary {
        match self {
            Self::Compared(changes) => summary(changes),
            Self::Refused(refused) => refused.summary(),
        }
    }
}

/// A machine one side or both of which `validate` refuses: what refused
/// each.
#[derive(Debug, Serialize)]
struct Refused {
    /// The machine's name.
    machine: String,
    /// What refused it, by its side.
    refused: Sides,
}

/// What refused each side of a machine, where it was refused.
#[derive(Debug, Serialize)]
struct Sides {
    /// The baseline's.
    #[serde(skip_serializing_if = "Option::is_none")]
    baseline: Option<String>,
    /// The project's.
    #[serde(skip_serializing_if = "Option::is_none")]
    project: Option<String>,
}

impl Refused {
    /// The machine `machine`, whose baseline's and project's sides were
    /// refused by these errors, where they were.
    fn of(machine: &str, (baseline, project): (Option<Error>, Option<Error>)) -> Self {
        let said = |error: Error| atomos_error::said(error.as_ref());
        Self {
            machine: machine.to_owned(),
            refused: Sides {
                baseline: baseline.map(said),
                project: project.map(said),
            },
        }
    }

    /// What it says to a person: each side refused, and why.
    fn summary(&self) -> Summary {
        let mut summary = Summary::new(format!("Changes to {}", self.machine));
        let Sides { baseline, project } = &self.refused;
        for (side, refused) in [("Baseline", baseline), ("Project", project)] {
            if let Some(refused) = refused {
                summary.row([side.to_owned(), format!("refused: {refused}")]);
            }
        }
        summary.row([
            "Changes",
            "not compared: a side that does not read under this atomos is no image to compare",
        ]);
        summary
    }
}

/// The machine of `place`, read, bound by `keys` and planned on a route of
/// its own, its firewall's proof the one `proofs`, the command's, kept
/// where it kept one; none where there is no place -- the side a machine
/// is not on.
fn image(
    machine: &str,
    place: Option<&Place>,
    keys: &Keys,
    (output, proofs): (&Output, &Kept),
) -> Result<Image, Error> {
    let Some(place) = place else {
        return Ok(Image::default());
    };
    let route = output.route(format!("Plan {machine} from {}", place.file().display()));
    let planned = crate::validate::read_and_planned(place, (keys, None), &route, proofs)?;
    Ok(Image::of(
        &planned.display,
        &planned.read.config,
        &planned.plan,
        &planned.read.warnings(),
    ))
}

/// A machine by its name, and its place in the baseline and in the
/// project, where each has it.
type Pair<'a> = (String, Option<&'a Place>, Option<&'a Place>);

/// The machines of the project, `now`, and of its baseline, `was`, by
/// their names: each of the project's, in its order, with the baseline's
/// of that name where it has one, then each the baseline alone has --
/// those `machines` names alone, where it names any. A project's places
/// are its machines, each with its name.
///
/// # Errors
///
/// A name neither has, which says the names both have.
fn paired<'a>(
    was: &'a [Place],
    now: &'a [Place],
    machines: &[String],
) -> Result<Vec<Pair<'a>>, Error> {
    let named = |places: &'a [Place]| -> Vec<(&'a str, &'a Place)> {
        places
            .iter()
            .filter_map(|place| Some((place.name()?, place)))
            .collect()
    };
    let (was, now) = (named(was), named(now));
    let mut pairs: Vec<Pair<'a>> = now
        .iter()
        .map(|(name, place)| {
            let before = was
                .iter()
                .find(|(earlier, _)| earlier == name)
                .map(|(_, place)| *place);
            ((*name).to_owned(), before, Some(*place))
        })
        .collect();
    for (name, place) in was {
        if !pairs.iter().any(|(paired, _, _)| paired == name) {
            pairs.push((name.to_owned(), Some(place), None));
        }
    }
    if let Some(unknown) = machines
        .iter()
        .find(|machine| !pairs.iter().any(|(name, _, _)| name == *machine))
    {
        anyhow::bail!(
            "neither the project nor its baseline has a machine called {unknown:?}; theirs are {}",
            pairs
                .iter()
                .map(|(name, _, _)| name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if !machines.is_empty() {
        pairs.retain(|(name, _, _)| machines.contains(name));
    }
    Ok(pairs)
}

/// What changes in one machine's image, as a person reads it: its files and
/// counts, then a section for each kind of change it has.
fn summary(changes: &Changes) -> Summary {
    let mut summary = Summary::new(format!("Changes to {}", changes.machine));
    let file = |file: &Option<String>| {
        file.clone()
            .unwrap_or_else(|| "no machine of this name".to_owned())
    };
    summary.row(["Baseline", &file(&changes.baseline)]);
    summary.row(["Project", &file(&changes.project)]);
    if changes.is_empty() {
        summary.row([
            "Changes",
            "none: the project makes the image its baseline makes",
        ]);
        return summary;
    }
    let anew = changes
        .steps
        .iter()
        .filter(|step| step.position.is_some())
        .count();
    summary.row([
        "Build steps".to_owned(),
        format!(
            "{anew} run anew, {} gone; {} keep their keys, and a build takes their results \
             from the cache where it holds them",
            changes.steps.len() - anew,
            changes.kept
        ),
    ]);
    if let Some(risk) = &changes.risk {
        summary.row([
            "Risk".to_owned(),
            format!(
                "{}, was {}",
                risk.now.unwrap_or("none"),
                risk.was.unwrap_or("none")
            ),
        ]);
    }
    built(&mut summary, changes);
    decided(&mut summary, changes);
    if !changes.openings.is_empty() {
        summary.section("Openings");
        let mut table = summary.table(["Change", "Opening", "Why", "From"]);
        for opening in &changes.openings {
            table.row([
                opening.change.word().to_owned(),
                format!(
                    "{}/{} from {}",
                    opening.protocol, opening.port, opening.network
                ),
                opening.because.clone(),
                from(Some(&opening.from)),
            ]);
        }
    }
    claimed(&mut summary, changes);
    reached(&mut summary, changes);
    summary
}

/// The summary's section of who reaches what: each claim of it the
/// ruleset answers otherwise, new or gone, with the answer and what decides
/// it (D-20261224-1434-19).
fn reached(summary: &mut Summary, changes: &Changes) {
    if changes.reaches.is_empty() {
        return;
    }
    summary.section("Reaches");
    let mut table = summary.table(["Change", "Claim", "Answer", "Before", "From"]);
    let said = |reached: &compared::Reached| {
        let when = if reached.assumed.is_empty() {
            String::new()
        } else {
            format!(", when {}", reached.assumed.join(" and "))
        };
        format!(
            "{}, {} by {}{when}",
            reached.verdict, reached.fate, reached.by
        )
    };
    for reach in &changes.reaches {
        table.row([
            reach.change.word().to_owned(),
            reach.claim.clone(),
            reach.now.as_ref().map_or_else(|| "gone".to_owned(), said),
            reach.was.as_ref().map_or_else(|| "new".to_owned(), said),
            from(Some(&reach.from)),
        ]);
    }
}

/// Where `written` is, as a cell of the column `From`: its place, or
/// nothing.
fn from(written: Option<&compared::Written>) -> String {
    written.map_or_else(String::new, ToString::to_string)
}

/// The summary's sections of the build: the steps that run anew or are
/// gone, and the packages installed now or no longer.
fn built(summary: &mut Summary, changes: &Changes) {
    if !changes.steps.is_empty() {
        summary.section("Build");
        let mut table = summary.table(["Step", "Does", "Why", "From"]);
        for step in &changes.steps {
            table.row([
                step.position
                    .map_or_else(|| "-".to_owned(), |position| format!("{position}.")),
                step.summary.clone(),
                step.was.as_ref().map_or_else(
                    || step.why.to_string(),
                    |was| format!("{}; was {was:?}", step.why),
                ),
                from(step.declared.as_ref()),
            ]);
        }
    }
    if !changes.packages.is_empty() {
        summary.section("Packages");
        let mut table = summary.table(["Change", "Package", "From"]);
        for package in &changes.packages {
            table.row([
                package.change.word().to_owned(),
                package.name.clone(),
                from(package.from.as_ref()),
            ]);
        }
    }
}

/// The summary's section of the decisions answered otherwise, new or gone.
fn decided(summary: &mut Summary, changes: &Changes) {
    if changes.decisions.is_empty() {
        return;
    }
    summary.section("Decisions");
    let mut table = summary.table(["Decision", "Decided", "Before", "Why"]);
    for decision in &changes.decisions {
        table.row([
            decision.about.to_owned(),
            decision.now.clone().unwrap_or_else(|| "gone".to_owned()),
            decision.was.clone().unwrap_or_else(|| "new".to_owned()),
            decision.because.clone(),
        ]);
    }
}

/// The summary's sections of the claims and the findings.
fn claimed(summary: &mut Summary, changes: &Changes) {
    if !changes.claims.is_empty() {
        summary.section("Claims");
        let mut table = summary.table(["Change", "Claim", "From"]);
        for claim in &changes.claims {
            table.row([
                claim.change.word().to_owned(),
                claim.id.clone(),
                from(Some(&claim.from)),
            ]);
        }
    }
    if !changes.findings.is_empty() {
        summary.section("Findings");
        let mut table = summary.table(["Change", "Finding", "Says", "From"]);
        for finding in &changes.findings {
            let named = finding.subject.as_ref().map_or_else(
                || finding.id.to_owned(),
                |subject| format!("{} ({subject})", finding.id),
            );
            table.row([
                finding.change.word().to_owned(),
                named,
                finding.text.clone(),
                from(finding.at.as_ref()),
            ]);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_output::Summary;

    use super::{compared, paired, summary};
    use crate::reading::Place;

    fn machine(name: &str) -> Place {
        crate::reading::machine_at(
            Path::new("atomos.project.yaml"),
            name,
            Path::new(&format!("{name}.atomos.yaml")),
        )
    }

    fn names(pairs: &[super::Pair<'_>]) -> Vec<(String, bool, bool)> {
        pairs
            .iter()
            .map(|(name, was, now)| (name.clone(), was.is_some(), now.is_some()))
            .collect()
    }

    /// Verifies: REQ-BUILD-16. Technique: one reminder, its subject set. Oracle: the envelope's
    /// members.
    ///
    /// Under `--json` the reminders the summary says at its end are the envelope's findings
    /// (CLI-041), in the catalogue's shape.
    #[test]
    fn what_the_summary_says_of_the_project_s_keys_is_the_answer_s_findings() {
        let mut reminder = atomos_config::warnings::Warning::new(
            &atomos_config::warnings::VAULT_ENTRY_UNUSED,
            "the vault holds old-key",
        );
        reminder.subject = Some("old-key".to_owned());
        let reminders = [&reminder];
        let written =
            atomos_output::envelope::written(&(), &super::found(&reminders)).expect("written");
        let answer: atomos_json::Value = atomos_json::from_str(&written).expect("JSON");
        assert_eq!(
            answer["findings"],
            atomos_json::json!([{
                "id": "vault-entry-unused",
                "kind": "operational",
                "subject": "old-key",
                "text": "the vault holds old-key",
            }])
        );
    }

    /// Verifies: REQ-BUILD-16. Technique: partition -- in both, only the project's, only the
    /// baseline's. Oracle: by hand.
    ///
    /// Each machine of either is compared by its name, a new one and a gone one among them;
    /// `-m` narrows to those named.
    #[test]
    fn machines_are_paired_by_name_the_project_s_first_and_those_named_alone() {
        let was = [machine("gw"), machine("old")];
        let now = [machine("web"), machine("gw")];
        assert_eq!(
            names(&paired(&was, &now, &[]).expect("paired")),
            [
                ("web".to_owned(), false, true),
                ("gw".to_owned(), true, true),
                ("old".to_owned(), true, false),
            ]
        );
        assert_eq!(
            names(&paired(&was, &now, &["old".to_owned()]).expect("paired")),
            [("old".to_owned(), true, false)]
        );
    }

    /// Verifies: REQ-BUILD-16. Technique: error guessing. Oracle: the message.
    ///
    /// A name that is no machine's is an error naming those there are (§6).
    #[test]
    fn a_machine_neither_has_is_refused_with_the_names_both_have() {
        let error =
            paired(&[machine("gw")], &[machine("web")], &["db".to_owned()]).expect_err("refused");
        assert_eq!(
            error.to_string(),
            "neither the project nor its baseline has a machine called \"db\"; theirs are web, gw"
        );
    }

    /// Verifies: REQ-BUILD-16. Technique: error guessing. Oracle: the
    /// message, which says what is compared and how a machine is named.
    #[test]
    fn what_is_no_project_is_refused_as_a_side_of_a_comparison() {
        let error = super::whole(std::path::Path::new("gw.atomos.yaml")).expect_err("refused");
        assert_eq!(
            error.to_string(),
            "gw.atomos.yaml is no project: `atomos diff` compares two projects, each named by \
             its directory or its atomos.project.yaml, and `-m` names a machine of them"
        );
        super::whole(std::path::Path::new("atomos.project.yaml")).expect("a project's file");
        super::whole(std::path::Path::new(".")).expect("a directory");
    }

    /// Verifies: REQ-BUILD-16. Technique: partition -- the baseline's side refused, then the
    /// project's. Oracle: the summary's rows and the answer's member, by hand.
    ///
    /// A machine a side of which does not read is said with what refused that side, to a person
    /// and in the answer, apart from a compared machine's members.
    #[test]
    fn a_side_refused_is_said_with_what_refused_it() {
        let refused = super::Refused::of("gw", (Some(anyhow::anyhow!("no field formerly")), None));
        let mut expected = Summary::new("Changes to gw");
        expected
            .row(["Baseline", "refused: no field formerly"])
            .row([
                "Changes",
                "not compared: a side that does not read under this atomos is no image to compare",
            ]);
        assert_eq!(super::Member::Refused(refused).summary(), expected);
        let refused = super::Refused::of("gw", (None, Some(anyhow::anyhow!("unreadable"))));
        assert_eq!(
            atomos_json::to_value(&refused).expect("JSON"),
            atomos_json::json!({"machine": "gw", "refused": {"project": "unreadable"}})
        );
    }

    /// Verifies: REQ-BUILD-16. Technique: partition -- no change, a new machine. Oracle: the
    /// summaries by hand.
    ///
    /// The summary says each change in its section, and a machine without one says that in a
    /// row.
    #[test]
    fn an_unchanged_machine_says_so_and_a_changed_one_says_each_change_where_it_is() {
        let same = compared::Image {
            file: Some("gw.atomos.yaml".to_owned()),
            risk: Some("low"),
            ..compared::Image::default()
        };
        let mut expected = Summary::new("Changes to gw");
        expected
            .row(["Baseline", "gw.atomos.yaml"])
            .row(["Project", "gw.atomos.yaml"])
            .row([
                "Changes",
                "none: the project makes the image its baseline makes",
            ]);
        assert_eq!(summary(&compared::compared("gw", &same, &same)), expected);

        let new = compared::Image {
            openings: vec![compared::Open {
                network: "lan".to_owned(),
                protocol: "tcp",
                port: 22,
                because: "ssh, which this file asked for".to_owned(),
                from: at("ssh.reachable_from", 12),
            }],
            ..same.clone()
        };
        let mut expected = Summary::new("Changes to gw");
        expected
            .row(["Baseline", "no machine of this name"])
            .row(["Project", "gw.atomos.yaml"])
            .row([
                "Build steps",
                "0 run anew, 0 gone; 0 keep their keys, and a build takes their results \
                 from the cache where it holds them",
            ])
            .row(["Risk", "low, was none"])
            .section("Openings")
            .table(["Change", "Opening", "Why", "From"])
            .row([
                "added",
                "tcp/22 from lan",
                "ssh, which this file asked for",
                "ssh.reachable_from:12",
            ]);
        assert_eq!(
            summary(&compared::compared("gw", &compared::Image::default(), &new)),
            expected
        );
    }

    fn at(field: &str, line: u64) -> compared::Written {
        compared::Written {
            field: field.to_owned(),
            line: Some(line),
            in_project: false,
        }
    }

    fn step(module: &'static str, summary: &str, key: &str) -> compared::Step {
        compared::Step {
            module,
            summary: summary.to_owned(),
            key: key.to_owned(),
            own: key.to_owned(),
            declared: Some(at("files", 3)),
        }
    }

    fn decision(about: &'static str, decided: &str) -> atomos_config::decisions::Decision {
        atomos_config::decisions::Decision {
            about,
            decided: decided.to_owned(),
            because: "line 9".to_owned(),
        }
    }

    fn claim(id: &str) -> compared::Claim {
        compared::Claim {
            id: id.to_owned(),
            level: atomos_config::expectations::Level::One,
            check: atomos_config::expectations::Check::FileEquals {
                path: "/etc/motd".to_owned(),
                content: id.to_owned(),
            },
            from: at("files", 4),
        }
    }

    fn noted(subject: Option<&str>, place: Option<compared::Written>) -> compared::Noted {
        compared::Noted {
            id: "data-without-backup",
            subject: subject.map(str::to_owned),
            digest: None,
            text: "no hub".to_owned(),
            at: place,
            because: None,
        }
    }

    fn reach(claim: &str, verdict: &'static str, by: &str, assumed: &[&str]) -> compared::Reach {
        let (fate, by) = by.split_once(" by ").expect("a fate and what decided it");
        compared::Reach {
            claim: claim.to_owned(),
            answer: compared::Reached {
                verdict,
                fate: match fate {
                    "accepted" => "accepted",
                    _ => "dropped",
                },
                by: by.to_owned(),
                assumed: assumed.iter().map(|said| (*said).to_owned()).collect(),
            },
            from: at("firewall.routes", 5),
        }
    }

    /// The baseline's claims of who reaches what.
    fn reaches_before() -> Vec<compared::Reach> {
        vec![
            reach(
                "firewall:closed/a->b",
                "unreached",
                "dropped by the policy of the chain forward of the table atomos",
                &[],
            ),
            reach("firewall:routes/a->c", "reached", "accepted by `z`", &[]),
            reach("firewall:echo/a", "reached", "accepted by `e`", &[]),
        ]
    }

    /// The project's claims of who reaches what.
    fn reaches_now() -> Vec<compared::Reach> {
        vec![
            reach("firewall:echo/a", "reached", "accepted by `e`", &[]),
            reach(
                "firewall:closed/a->b",
                "depends",
                "accepted by `x`",
                &["the set s, filled at run time, does not hold its ip saddr"],
            ),
            reach("tests:new", "partly", "accepted by `y`", &[]),
        ]
    }

    /// The Reaches section between [`reaches_before`] and [`reaches_now`].
    fn reaches_rows(expected: &mut Summary) {
        expected
            .section("Reaches")
            .table(["Change", "Claim", "Answer", "Before", "From"])
            .row([
                "changed",
                "firewall:closed/a->b",
                "depends, accepted by `x`, when the set s, filled at run time, does not hold its \
             ip saddr",
                "unreached, dropped by the policy of the chain forward of the table atomos",
                "firewall.routes:5",
            ])
            .row([
                "added",
                "tests:new",
                "partly, accepted by `y`",
                "new",
                "firewall.routes:5",
            ])
            .row([
                "removed",
                "firewall:routes/a->c",
                "gone",
                "reached, accepted by `z`",
                "firewall.routes:5",
            ]);
    }

    fn package(name: &str) -> compared::Package {
        compared::Package {
            name: name.to_owned(),
            from: Some(at("packages", 7)),
        }
    }

    /// Verifies: REQ-BUILD-16. Technique: one of each kind, a machine that is gone. Oracle: the
    /// rows by hand.
    ///
    /// Steps, decisions, claims, findings and who reaches what each in their section, each change
    /// by its word and the line it comes from; an answer the same on both sides is no change.
    #[test]
    fn every_kind_of_change_is_a_row_of_its_section() {
        let baseline = compared::Image {
            file: Some("gw.atomos.yaml".to_owned()),
            steps: vec![
                step("files", "Write files", "k1"),
                step("keys", "Lay keys", "k2"),
                step("journal", "Configure the journal: 90 days", "k3"),
            ],
            decisions: vec![decision("journal", "90 days"), decision("timezone", "UTC")],
            packages: vec![package("vim"), package("htop")],
            claims: vec![claim("files:a")],
            findings: vec![noted(Some("tank"), Some(at("backup", 2)))],
            reaches: reaches_before(),
            risk: Some("low"),
            ..compared::Image::default()
        };
        let project = compared::Image {
            steps: vec![
                step("files", "Write files", "x1"),
                step("journal", "Configure the journal: 30 days", "x3"),
                step("motd", "Write motd", "x4"),
            ],
            decisions: vec![decision("journal", "30 days"), decision("forwarding", "on")],
            packages: vec![package("htop"), package("tcpdump")],
            claims: vec![claim("files:b")],
            findings: vec![noted(None, None)],
            reaches: reaches_now(),
            ..baseline.clone()
        };
        let mut expected = Summary::new("Changes to gw");
        expected
            .row(["Baseline", "gw.atomos.yaml"])
            .row(["Project", "gw.atomos.yaml"])
            .row([
                "Build steps",
                "3 run anew, 1 gone; 0 keep their keys, and a build takes their results \
                 from the cache where it holds them",
            ])
            .section("Build")
            .table(["Step", "Does", "Why", "From"])
            .row(["1.", "Write files", "the step changed", "files:3"])
            .row([
                "2.",
                "Configure the journal: 30 days",
                "the step changed; was \"Configure the journal: 90 days\"",
                "files:3",
            ])
            .row(["3.", "Write motd", "a new step", "files:3"])
            .row(["-", "Lay keys", "gone", "files:3"]);
        expected
            .section("Packages")
            .table(["Change", "Package", "From"])
            .row(["added", "tcpdump", "packages:7"])
            .row(["removed", "vim", "packages:7"]);
        expected
            .section("Decisions")
            .table(["Decision", "Decided", "Before", "Why"])
            .row(["journal", "30 days", "90 days", "line 9"])
            .row(["forwarding", "on", "new", "line 9"])
            .row(["timezone", "gone", "UTC", "line 9"]);
        expected
            .section("Claims")
            .table(["Change", "Claim", "From"])
            .row(["removed", "files:a", "files:4"])
            .row(["added", "files:b", "files:4"]);
        expected
            .section("Findings")
            .table(["Change", "Finding", "Says", "From"])
            .row(["added", "data-without-backup", "no hub", ""])
            .row([
                "removed",
                "data-without-backup (tank)",
                "no hub",
                "backup:2",
            ]);
        reaches_rows(&mut expected);
        assert_eq!(
            summary(&compared::compared("gw", &baseline, &project)),
            expected
        );
        let gone = compared::compared("gw", &baseline, &compared::Image::default());
        assert_eq!(gone.project, None);
        assert_eq!(gone.risk.as_ref().map(|risk| risk.now), Some(None));
    }
}

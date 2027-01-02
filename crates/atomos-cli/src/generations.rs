// SPDX-License-Identifier: Apache-2.0

//! What the build makes for the project's workloads, and how it changes it
//! (roadmap M5.37; research `cluster-secrets.md` §4.5,
//! `platform-services.md` §5.10, §6.4): each entry a workload's `generated`
//! names, made into the project's vault where it lacks it -- 256 random bits,
//! class F, the build its authority, never a person -- and rotated by
//! overlapping generations when an operator asks, one phase a build:
//!
//! - **phase 1**, asked by `atomos key rotate workload-secret`: the next
//!   generation staged beside the active one, for a counterpart that checks
//!   the value to accept both ([`Generations::accepted`]) -- the workload
//!   itself presents the active one alone;
//! - **phase 2**, once every machine that holds the entry runs an image
//!   built while it was staged: the staged generation active, the
//!   workload's copies replaced one by one as their template's annotation
//!   changes;
//! - **phase 3**, once every one runs an image that presents it: the
//!   generation before it retired.
//!
//! No age starts a rotation by itself: a workload's own key turns when an
//! operator asks (the coordinator's ruling of 2026-12-30), and `atomos
//! validate` says how old each one is ([`aged`]).
//!
//! What each machine runs is known from the project's record of what it
//! was published ([`crate::brake`]) and the record of the build of that
//! version, kept where `atomos publish` keeps the versions it pushes
//! ([`crate::publish::store`]): the generations of each entry its image was
//! built with ([`atomos_engine::manifest::Manifest::vault_entries`]).
//! Without a Management Server no machine reports what it runs, and the
//! version published last counts as run. No clock is evidence: a version
//! is the moment of its build's inputs, not of its build (Q-325). The
//! machines that hold a workload's entries are the members of the cluster
//! that runs it, each of which writes the workload's Secret; a build of
//! another machine moves no phase.

use std::path::Path;

use anyhow::{Context as _, Error};
use atomos_brake::class::Class;
use atomos_brake::ledger::Record;
use atomos_config::workload::projection::VaultEntry;
use atomos_output::{Output, Route, Summary};
use atomos_secret::Buffer;
use atomos_vault::generation::{Delivered, Generation, Generations, Instant, Refusal};

use crate::reading::{Place, Resolution};

/// How old the active generation of an entry atomos made for a workload
/// grows before `atomos validate` advises its rotation: 90 days, the period
/// `cluster-secrets.md` §4.5 rotates the project's own keys in. Advice: no
/// build stages one by itself.
pub(crate) const BOUND: u64 = 90 * 24 * 60 * 60;

/// How many letters and digits a value made for a workload has: 43, whose
/// 62 possible characters each give 256.03 bits together -- the 256 random
/// bits the row asks unless a counterpart's format says otherwise.
pub(crate) const LENGTH: usize = 43;

/// Now, as this computer's clock says it, in seconds since the epoch: when
/// a generation enters its state, which is said and never evidence.
pub(crate) fn now() -> Instant {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Every entry the project's workloads declare generated, each once, in
/// order.
pub(crate) fn generated(project: &atomos_config::project::Project) -> Vec<String> {
    let mut entries: Vec<String> = project
        .workloads
        .iter()
        .flat_map(|workload| &workload.generated)
        .map(|made| made.value.entry().to_owned())
        .collect();
    entries.sort_unstable();
    entries.dedup();
    entries
}

/// The machines that hold the workloads' entries: the members of the
/// cluster that runs them, its one site's (roadmap M5.30 says which where
/// several have one).
pub(crate) fn holders(project: &atomos_config::project::Project) -> Vec<String> {
    project
        .sites
        .iter()
        .find_map(|site| site.cluster.as_ref())
        .map_or_else(Vec::new, |block| {
            block
                .value
                .machines
                .iter()
                .map(|machine| machine.value.clone())
                .collect()
        })
}

/// What each machine that holds the workloads' entries runs of them: the
/// generations of each entry its image was built with, one list a holder
/// -- none for a holder whose image is not known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Running(Vec<Option<Vec<VaultEntry>>>);

impl Running {
    /// What it delivered of `entry`: every phase where no machine holds it,
    /// none where one holder's image is not known or says nothing of it.
    pub(crate) fn of(&self, entry: &str) -> Delivered {
        Delivered::of(self.0.iter().map(|image| {
            image
                .as_ref()?
                .iter()
                .find(|held| held.entry == entry)
                .and_then(VaultEntry::built)
        }))
    }
}

/// What each of `holders` runs, as the project's records at `project` say
/// it: the record of the build of the version its last publication done
/// pushed, kept in its store -- none for a holder never published, and for
/// one whose version's record is not kept there: published from another
/// keys directory (`--keys`), or not read.
///
/// # Errors
///
/// A record of the brake that does not read.
pub(crate) fn running(project: &Path, holders: &[String]) -> Result<Running, Error> {
    let mut images = Vec::with_capacity(holders.len());
    for holder in holders {
        let record = crate::brake::record(project, holder)?;
        let last = record
            .entries()
            .iter()
            .filter_map(|entry| match &entry.record {
                Record::Act(acted)
                    if acted.class == Class::Publications && acted.outcome.done() =>
                {
                    acted.objects.first()
                }
                Record::Act(_) | Record::Carried(_) | Record::Broken(_) => None,
            })
            .next_back();
        let store = crate::brake::store_of(project, holder, None);
        images.push(
            last.and_then(|version| crate::publish::store::record_of(&store, version))
                .and_then(|at| std::fs::read_to_string(at).ok())
                .and_then(|text| atomos_engine::manifest::vault_entries(&text)),
        );
    }
    Ok(Running(images))
}

/// One step of an entry's generations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Step {
    /// Its first generation made.
    Made(Generation),
    /// Phase 1: the next generation staged.
    Staged(Generation),
    /// Phase 2: the staged generation made active.
    Activated(Generation),
    /// Phase 3: the generation before the active one retired.
    Retired(Generation),
    /// The next phase waits, for why: a publication to every machine that
    /// holds the entry, above all.
    Waits(Refusal),
}

impl Step {
    /// Whether it changed the vault.
    fn moved(&self) -> bool {
        !matches!(self, Self::Waits(_))
    }

    /// As a summary says it.
    fn said(&self) -> String {
        match self {
            Self::Made(generation) => format!("generation {generation} made, 256 random bits"),
            Self::Staged(generation) => format!(
                "generation {generation} staged beside the active one: it is active in the first \
                 build after every machine that holds it runs an image built since"
            ),
            Self::Activated(generation) => format!(
                "generation {generation} active: the workload's copies are replaced one by one \
                 as each machine that holds it runs an image built since"
            ),
            Self::Retired(generation) => {
                format!("generation {generation} retired: no longer accepted")
            }
            Self::Waits(refusal) => format!("waits: {refusal}"),
        }
    }
}

/// What one entry's generations call for now, by what the vault says of
/// them in the clear: `generations` none where the vault lacks the entry;
/// `asked` where the operator asked for a rotation, which alone starts
/// one.
fn called_for(
    generations: Option<Generations>,
    (now, delivered, asked): (Instant, &Delivered, bool),
) -> Option<Result<Phase, Refusal>> {
    let Some(generations) = generations else {
        return Some(Ok(Phase::Make));
    };
    if generations.staged().is_some() {
        Some(
            generations
                .activated(delivered, now)
                .map(|_| Phase::Activate),
        )
    } else if generations.superseded().is_some() {
        Some(generations.retired(delivered).map(|_| Phase::Retire))
    } else {
        asked.then_some(Ok(Phase::Stage))
    }
}

/// The step an entry's generations take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The first generation made.
    Make,
    /// Phase 1.
    Stage,
    /// Phase 2.
    Activate,
    /// Phase 3.
    Retire,
}

/// A value made for a workload: [`LENGTH`] random letters and digits.
fn made() -> Result<Buffer, Error> {
    let value = atomos_vault::random_secret(LENGTH).context("making the value")?;
    Ok(Buffer::from(value.expose_secret().as_bytes()))
}

/// Phase 1 of a rotation of the workload's entry `entry` in `vault` at
/// `now`: its next generation made and staged beside the active one --
/// what `atomos key rotate workload-secret` asks, and a departure does in
/// its act (`crate::admin::departure`). Answers the generation staged.
///
/// # Errors
///
/// Randomness the machine cannot produce, or generations that refuse the
/// step: a rotation under way.
pub(crate) fn staged(
    vault: &mut atomos_vault::project::Vault,
    entry: &str,
    now: Instant,
) -> Result<Generation, Error> {
    Ok(vault.stage(entry, &made()?, now)?)
}

/// `phase` taken of `entry` in `vault` at `now`, `delivered` the evidence.
fn taken(
    vault: &mut atomos_vault::project::Vault,
    entry: &str,
    phase: Phase,
    (now, delivered): (Instant, &Delivered),
) -> Result<Step, Error> {
    Ok(match phase {
        Phase::Make => Step::Made(vault.put_made(entry, &made()?, now)?),
        Phase::Stage => Step::Staged(staged(vault, entry, now)?),
        Phase::Activate => Step::Activated(vault.activate(entry, delivered, now)?),
        Phase::Retire => Step::Retired(vault.retire(entry, delivered)?),
    })
}

/// What the build of `place` does to the entries the project's workloads
/// declare generated, before the machine's vault is made from the
/// project's: each one the vault lacks made, and each one's rotation under
/// way moved one phase where its last phase was delivered -- under the
/// vault's lock, read again once it is held, and written once. A step of
/// `route` where anything is to do, and nothing where not: the vault is not
/// opened, and nobody asked, where every entry is as it stays.
///
/// # Errors
///
/// A record or a vault that does not read, a vault that does not open or
/// cannot be written, randomness the machine cannot produce.
pub(crate) fn by_the_build(
    place: &Place,
    (route, asking): (&Route, &crate::vault::Asking),
) -> Result<Vec<(String, Step)>, Error> {
    let Place::Machine { project, name, .. } = place else {
        return Ok(Vec::new());
    };
    let entries = generated(project.project());
    let holders = holders(project.project());
    if entries.is_empty() || !(holders.is_empty() || holders.contains(name)) {
        return Ok(Vec::new());
    }
    advanced(project, (&entries, None), (route, asking))
}

/// [`by_the_build`]'s steps for `entries` of `project`, `asked` the one
/// the operator asked to rotate: a step of `route` where any is to be
/// taken.
fn advanced(
    project: &Resolution,
    (entries, asked): (&[String], Option<&str>),
    (route, asking): (&Route, &crate::vault::Asking),
) -> Result<Vec<(String, Step)>, Error> {
    let path = crate::vault::beside(project.file());
    if !path.exists() {
        return Ok(Vec::new());
    }
    let running = running(project.file(), &holders(project.project()))?;
    let now = now();
    let sealed = |path: &Path| -> Result<atomos_vault::project::Sealed, Error> {
        let written =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        atomos_vault::project::read(&written).with_context(|| format!("reading {}", path.display()))
    };
    // Each entry's phase where one is due, and why one waits where it does.
    let due = |sealed: &atomos_vault::project::Sealed| -> Vec<(String, Result<Phase, Refusal>)> {
        entries
            .iter()
            .filter_map(|entry| {
                let asked = asked == Some(entry.as_str());
                called_for(sealed.generations(entry), (now, &running.of(entry), asked))
                    .map(|called| (entry.clone(), called))
            })
            .collect()
    };
    let waiting = |called: Vec<(String, Result<Phase, Refusal>)>| -> Vec<(String, Step)> {
        called
            .into_iter()
            .filter_map(|(entry, called)| called.err().map(|why| (entry, Step::Waits(why))))
            .collect()
    };
    let read = sealed(&path)?;
    // A person's value is never made over nor rotated in their place: the
    // entry is theirs until they take it away.
    if let Some(theirs) = entries
        .iter()
        .find(|entry| read.names().any(|name| name == entry.as_str()) && !read.is_generated(entry))
    {
        anyhow::bail!(
            "{} holds {theirs:?} as a value a person put in, and a workload declares it \
             `generated`: what the build makes, nobody chose -- take the entry away with `atomos \
             vault delete {theirs}` for the build to make it, or take it out of `generated`",
            path.display()
        );
    }
    let called = due(&read);
    if called.iter().all(|(_, called)| called.is_err()) {
        return Ok(waiting(called));
    }
    crate::vault::asked_for_opening(project.file(), asking)?;
    let named: Vec<&str> = entries.iter().map(String::as_str).collect();
    route.step(
        format!("Make and rotate {} in {}", named.join(", "), path.display()),
        || {
            // Written through the vault's guard alone (REQ-VAULT-287).
            let key = crate::vault::administrator_key(asking)?;
            let mut guard = crate::vault::Guard::taken(project.file())?;
            // Read again under the lock: a build beside this one may have
            // taken the step since, and then this one waits.
            let called = due(&sealed(&path)?);
            let mut vault = guard.opened_as_read(project, &key)?;
            let mut steps = Vec::with_capacity(called.len());
            for (entry, called) in called {
                let step = match called {
                    Ok(phase) => taken(&mut vault, &entry, phase, (now, &running.of(&entry)))
                        .with_context(|| format!("the entry {entry:?}"))?,
                    Err(why) => Step::Waits(why),
                };
                steps.push((entry, step));
            }
            if steps.iter().any(|(_, step)| step.moved()) {
                guard.write(&vault)?;
            }
            Ok(steps)
        },
    )
}

/// The objects of `config`'s cluster and the generations its record keeps
/// derived again where the vault's generations are no longer those the
/// project was read with -- this build's step, or another machine's of the
/// same command, moved one -- so that the pod template's annotation is the
/// generation the machine's vault holds active, and the record says what
/// the image was built with; left as they are where none moved.
///
/// # Errors
///
/// A vault that does not read, and what deriving the objects refuses.
pub(crate) fn rederived(
    place: &Place,
    config: &mut atomos_config::schema::Config,
) -> Result<(), Error> {
    let (Place::Machine { project, .. }, Some(cluster)) = (place, config.cluster.as_mut()) else {
        return Ok(());
    };
    let generations = crate::vault::generations(&crate::vault::beside(project.file()))?;
    if generations == project.project().generations {
        return Ok(());
    }
    let given =
        atomos_config::project::cluster_given(project.project(), project.display(), &generations)?;
    cluster.objects = given.objects;
    cluster.generations = given.generations;
    Ok(())
}

/// What a build's summary says of the steps it took: a row each.
pub(crate) fn told(steps: &[(String, Step)], summary: &mut Summary) {
    if steps.is_empty() {
        return;
    }
    summary.section("Generated for the workloads");
    for (entry, step) in steps {
        summary.row([entry.clone(), step.said()]);
    }
}

/// What `atomos validate` says of each entry the project's workloads
/// declare generated that the vault holds, as of `now`: its active
/// generation, since when and how old -- its rotation advised once it is
/// [`BOUND`] old, as no build starts one -- and the rotation under way.
/// None where the vault holds none.
pub(crate) fn aged(project: &Resolution, now: Instant) -> Option<Summary> {
    let held = &project.project().generations;
    let rows: Vec<[String; 2]> = generated(project.project())
        .into_iter()
        .filter_map(|entry| {
            let said = age_said(&entry, held.get(&entry)?, now);
            Some([entry, said])
        })
        .collect();
    (!rows.is_empty()).then(|| {
        let mut summary = Summary::new("Generated for the workloads");
        for row in rows {
            summary.row(row);
        }
        summary
    })
}

/// [`aged`] of `project`, where there is one, said onto `output`.
pub(crate) fn said_of_age(project: Option<&Resolution>, now: Instant, output: &Output) {
    if let Some(aged) = project.and_then(|project| aged(project, now)) {
        output.summary(&aged);
    }
}

/// What [`aged`] says of the entry `entry`, of `generations`.
fn age_said(entry: &str, generations: &Generations, now: Instant) -> String {
    let active = generations.active();
    let mut said = vec![format!("generation {} active", active.generation)];
    if let Some(since) = active.since {
        let age = now.saturating_sub(since);
        said.push(format!(
            "since {}, {} days",
            atomos_engine::moment::recorded(
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(since)
            ),
            age / (24 * 60 * 60)
        ));
        if age >= BOUND && generations.kept().len() == 1 {
            said.push(format!(
                "older than the 90 days the project's own keys are rotated in: `atomos key rotate \
                 workload-secret --of {entry}` starts its rotation"
            ));
        }
    }
    if let Some(staged) = generations.staged() {
        said.push(format!(
            "generation {} staged: its rotation is under way",
            staged.generation
        ));
    }
    if let Some(superseded) = generations.superseded() {
        said.push(format!(
            "generation {} superseded, retired once every machine that holds it runs an image \
             that presents the active one",
            superseded.generation
        ));
    }
    said.join(", ")
}

/// `atomos key rotate workload-secret`: the rotation of the entry `of`
/// names -- the project's one generated entry where it names none --
/// moved one phase now: staged where none is, made active where every
/// machine that holds it runs an image built while it was staged, the one
/// before retired where every one runs an image that presents it. Refused, saying why, before its last phase reached
/// them: a counterpart would refuse the generation the copies present.
///
/// # Errors
///
/// No vault, no such entry, several and none named, a phase refused, and
/// what [`by_the_build`] refuses.
pub(crate) fn rotated(
    project: &Path,
    of: Option<&str>,
    asking: &crate::vault::Asking,
    output: &Output,
) -> Result<(), Error> {
    let path = crate::vault::existing(project)?;
    let read = crate::reading::resolution(project)?;
    let entries = generated(read.project());
    let display = read.display();
    anyhow::ensure!(
        !entries.is_empty(),
        "{display} declares no entry generated for a workload: a workload's `generated` names \
         what the build makes and rotates"
    );
    let entry = match of {
        Some(of) => {
            anyhow::ensure!(
                entries.iter().any(|entry| entry == of),
                "{display} generates no entry {of:?} for a workload: it generates {}",
                entries.join(", ")
            );
            of.to_owned()
        }
        None => match entries.as_slice() {
            [one] => one.clone(),
            _ => anyhow::bail!(
                "{display} generates {} entries for its workloads -- {} -- so --of names which",
                entries.len(),
                entries.join(", ")
            ),
        },
    };
    let written =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let sealed = atomos_vault::project::read(&written)
        .with_context(|| format!("reading {}", path.display()))?;
    let delivered = running(read.file(), &holders(read.project()))?.of(&entry);
    if let Some(Err(refusal)) = called_for(sealed.generations(&entry), (now(), &delivered, true)) {
        anyhow::bail!("the entry {entry:?}: {refusal}");
    }
    let route = output.route(format!("Rotate {entry}"));
    let steps = advanced(
        &read,
        (std::slice::from_ref(&entry), Some(&entry)),
        (&route, asking),
    )?;
    let mut summary = Summary::new("Rotated");
    summary.row(["Vault", &path.display().to_string()]);
    told(&steps, &mut summary);
    summary.section("Publish");
    summary.row(["Machines", &holders(read.project()).join(", ")]);
    summary.row([
        "Then",
        "each further phase follows in the first build after every machine that holds it runs \
         an image built since -- staged, then active, then the one before it retired -- each \
         image a version of its own, which `atomos publish` asks: `atomos lock update` first \
         where the lock has not moved (roadmap M9.78)",
    ]);
    output.summary(&summary);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_brake::class::Class;
    use atomos_brake::ledger::{Acted, Block, Outcome, Record};
    use atomos_config::workload::projection::VaultEntry;
    use atomos_output::Output;
    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::generation::{Built, Delivered, Generation, Generations, Refusal, State};
    use atomos_vault::project;

    use super::{
        BOUND, LENGTH, Phase, Running, Step, advanced, called_for, holders, rotated, running,
    };
    use crate::vault::Asking;

    /// A project of `lines` after its machines and a cluster of three
    /// servers where `clustered`, in a directory of its own, and its vault,
    /// empty, with an asker holding the key it is encrypted to.
    fn a_project(clustered: bool, lines: &str) -> (tempfile::TempDir, PathBuf, Asking, PrivateKey) {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-generations-")
            .tempdir()
            .expect("a directory of the test's own");
        let project = temporary.path().join("atomos.project.yaml");
        let cluster = if clustered {
            "    cluster:\n      machines: [node1, node2, node3]\n"
        } else {
            ""
        };
        std::fs::write(
            &project,
            format!(
                "name: lab\ndomain: lab.example.com\nsites:\n  - name: lab\n    timezone: UTC\n    \
                 people: 10\n{cluster}networks:\n  - name: lab\n    range: 10.9.1.0/24\n    \
                 internet: none\nmachines:\n  - name: node1\n    instances: one\n  - name: \
                 node2\n    instances: one\n  - name: node3\n    instances: one\n  - name: \
                 desk\n    instances: one\n{lines}"
            ),
        )
        .expect("a project");
        let key = PrivateKey::generate().expect("a key");
        let mut vault = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
        vault
            .anchored(&crate::vault::anchor_now(&project).expect("an anchor"))
            .expect("anchored");
        crate::vault::Guard::taken(&project)
            .expect("taken")
            .write(&vault)
            .expect("written");
        (temporary, project, Asking::holding(key.clone()), key)
    }

    /// A workload that reads `entries` as files, each generated.
    fn shop(entries: &[&str]) -> String {
        let named: Vec<String> = entries
            .iter()
            .map(|entry| format!("vault:{entry}"))
            .collect();
        format!(
            "workloads:\n  - name: shop\n    image: registry.example.org/shop@sha256:\
             4f1c0e5b0d6a2f3e4c5b6a7d8e9f00112233445566778899aabbccddeeff0011\n    \
             minimum_replicas: 2\n    maximum_replicas: 2\n    memory: 512MiB\n    \
             secret_files: [{named}]\n    generated: [{named}]\n",
            named = named.join(", ")
        )
    }

    /// The vault beside `project`, opened with `key`.
    fn opened(project: &Path, key: &PrivateKey) -> project::Vault {
        let written = std::fs::read_to_string(crate::vault::beside(project)).expect("the vault");
        project::Vault::open(&written, key).expect("opens")
    }

    /// The steps one build takes of `project`'s generated entries.
    fn built(project: &Path, asking: &Asking) -> Vec<(String, Step)> {
        let read = crate::reading::resolution(project).expect("the project");
        let output = Output::new(false);
        let route = output.route("Build");
        advanced(
            &read,
            (&super::generated(read.project()), None),
            (&route, asking),
        )
        .expect("advanced")
    }

    /// `n` as a generation.
    fn generation(n: u64) -> Generation {
        Generation::of(n).expect("a generation")
    }

    /// Verifies: REQ-CLUSTER-141.
    /// Technique: state transition; oracle: cluster-secrets §4.5 -- each
    /// entry made once, 256 random bits; a rotation asked moves one phase a
    /// build, with nothing between phases where no machine holds the entry;
    /// the value read is the active generation's; settled, a build does
    /// nothing and asks nothing.
    #[test]
    fn a_workload_s_entry_is_made_once_and_rotated_a_phase_a_build() {
        let (_at, project, asking, key) = a_project(false, &shop(&["shop-key", "token"]));
        assert_eq!(
            built(&project, &asking),
            [
                ("shop-key".to_owned(), Step::Made(Generation::FIRST)),
                ("token".to_owned(), Step::Made(Generation::FIRST)),
            ]
        );
        let first = opened(&project, &key).get("shop-key").expect("made");
        assert_eq!(first.expose_secret().len(), LENGTH);
        assert!(first.expose_secret().iter().all(u8::is_ascii_alphanumeric));
        assert_ne!(
            first.expose_secret(),
            opened(&project, &key)
                .get("token")
                .expect("made")
                .expose_secret()
        );
        // Settled and young: nothing to do, so nothing asked -- an asker
        // that holds no key would be refused.
        assert_eq!(built(&project, &Asking::new(true)), []);

        let output = Output::new(false);
        let states = |project: &Path| -> Vec<(Generation, State)> {
            opened(project, &key)
                .generations("shop-key")
                .map_or_else(Vec::new, |generations| generations.kept())
                .iter()
                .map(|kept| (kept.generation, kept.state))
                .collect()
        };
        for expected in [
            vec![
                (generation(1), State::Active),
                (generation(2), State::Staged),
            ],
            vec![
                (generation(1), State::Superseded),
                (generation(2), State::Active),
            ],
            vec![(generation(2), State::Active)],
            vec![
                (generation(2), State::Active),
                (generation(3), State::Staged),
            ],
        ] {
            rotated(&project, Some("shop-key"), &asking, &output).expect("rotated");
            assert_eq!(states(&project), expected);
        }
        let after = opened(&project, &key).get("shop-key").expect("held");
        assert_ne!(after.expose_secret(), first.expose_secret());
    }

    /// `machine` recorded as published `version`, done, whose build's
    /// record says its image was built with `entries`.
    fn published(project: &Path, machine: &str, version: &str, entries: Vec<VaultEntry>) {
        recorded(project, machine, (version, Outcome::Executed));
        let mut record = crate::slot::tests::a_record_of(machine);
        record.vault_entries = entries;
        let store = crate::brake::store_of(project, machine, None);
        let at = crate::publish::store::record_of(&store, version).expect("a version");
        std::fs::create_dir_all(at.parent().expect("its directory")).expect("made");
        std::fs::write(at, record.json()).expect("kept");
    }

    /// The generations of each entry the vault beside `project` holds now,
    /// as the record of a build of now keeps them.
    fn held_now(project: &Path) -> Vec<VaultEntry> {
        VaultEntry::each(&crate::vault::generations(&crate::vault::beside(project)).expect("read"))
    }

    /// `machine` recorded as published `version` by the act's `outcome`.
    fn recorded(project: &Path, machine: &str, (version, outcome): (&str, Outcome)) {
        let mut ledger = crate::brake::record(project, machine).expect("read");
        ledger
            .append(
                crate::brake::now(),
                Record::Act(Acted {
                    class: Class::Publications,
                    actor: "nick".to_owned(),
                    weight: 1,
                    objects: vec![version.to_owned()],
                    statement: [1; 32],
                    outcome,
                }),
            )
            .expect("appended");
        crate::brake::keep(project, machine, &ledger).expect("kept");
    }

    /// Verifies: REQ-CLUSTER-141.
    /// Technique: state transition, decision table; oracle: "phase 2 is
    /// refused until phase 1 was published" -- every member of the cluster
    /// runs an image built while the generation was staged, by the record
    /// of the build of the version it was published last, whatever that
    /// version's moment says: a publication blocked counts as none, one of
    /// an image built before the staging delivers nothing however late its
    /// version names, a version whose record is not kept delivers nothing;
    /// refused before anything is asked, naming why. Phase 3 the same, by
    /// images that present the active generation.
    #[test]
    fn a_phase_waits_until_every_member_runs_an_image_built_since_the_one_before() {
        let (_at, project, asking, key) = a_project(true, &shop(&["shop-key", "token"]));
        let read = crate::reading::resolution(&project).expect("the project");
        let members = holders(read.project());
        assert_eq!(members, ["node1", "node2", "node3"]);
        let output = Output::new(false);
        rotated(&project, Some("shop-key"), &asking, &output).expect("made");
        let before = held_now(&project);
        rotated(&project, Some("shop-key"), &asking, &output).expect("staged");
        let refused =
            rotated(&project, Some("shop-key"), &asking, &output).expect_err("never published");
        let refused = atomos_error::said(refused.as_ref());
        assert!(refused.contains("shop-key"), "{refused}");
        let waits = (
            "shop-key".to_owned(),
            Step::Waits(Refusal::Unpublished {
                staged: generation(2),
            }),
        );
        // The entry a build makes is made beside the one that waits, which
        // the summary names with why.
        assert_eq!(
            built(&project, &asking),
            [
                waits.clone(),
                ("token".to_owned(), Step::Made(generation(1)))
            ]
        );
        // Nothing to make: the wait is said, and nothing asked.
        assert_eq!(
            built(&project, &Asking::new(true)),
            std::slice::from_ref(&waits)
        );
        for machine in ["node1", "node2"] {
            published(&project, machine, "20261230t1000z", held_now(&project));
        }
        // node3: a publication blocked, then one of an image built before
        // the staging under a version later than any clock, then a version
        // whose record is not kept -- none delivers phase 1.
        recorded(
            &project,
            "node3",
            ("20261230t1000z", Outcome::Blocked(Block::Count)),
        );
        assert_eq!(
            built(&project, &Asking::new(true)),
            std::slice::from_ref(&waits)
        );
        published(&project, "node3", "20991231t2359z", before);
        assert_eq!(
            built(&project, &Asking::new(true)),
            std::slice::from_ref(&waits)
        );
        recorded(&project, "node3", ("20261230t1100z", Outcome::Executed));
        assert_eq!(built(&project, &Asking::new(true)), [waits]);
        let staged = held_now(&project);
        published(&project, "node3", "20261230t1200z", staged.clone());
        assert_eq!(
            built(&project, &asking),
            [("shop-key".to_owned(), Step::Activated(generation(2)))]
        );
        assert_eq!(
            opened(&project, &key)
                .generations("shop-key")
                .map(|generations| generations.active().generation),
            Some(generation(2))
        );
        // Phase 3: an image built while it was staged presents the one
        // before -- every member runs one that presents the active one
        // first.
        let unretirable = (
            "shop-key".to_owned(),
            Step::Waits(Refusal::Unretirable {
                active: generation(2),
                superseded: generation(1),
            }),
        );
        assert_eq!(
            built(&project, &Asking::new(true)),
            std::slice::from_ref(&unretirable)
        );
        for machine in ["node1", "node2"] {
            published(&project, machine, "20261230t1300z", held_now(&project));
        }
        assert_eq!(built(&project, &Asking::new(true)), [unretirable]);
        published(&project, "node3", "20261230t1300z", held_now(&project));
        assert_eq!(
            built(&project, &asking),
            [("shop-key".to_owned(), Step::Retired(generation(1)))]
        );
        assert_eq!(
            running(&project, &[]).expect("none").of("shop-key"),
            Delivered::to_no_holder()
        );
    }

    /// Technique: partition of a holder's image (none known, the entry not
    /// in its record, a record that says no generation, the entry's own);
    /// oracle: what a holder runs of an entry is its record's line of it,
    /// or nothing known.
    #[test]
    fn what_a_holder_runs_is_its_record_s_line_of_the_entry() {
        let line = |entry: &str, active| VaultEntry {
            entry: entry.to_owned(),
            active,
            kept: vec![active],
        };
        let built = Built {
            active: generation(3),
            kept: vec![generation(3)],
        };
        assert_eq!(
            Running(vec![Some(vec![line("other", 3), line("shop-key", 3)])]).of("shop-key"),
            Delivered::of([Some(built)])
        );
        for unknown in [
            Running(vec![None]),
            Running(vec![Some(vec![line("other", 3)])]),
            Running(vec![Some(vec![line("shop-key", 0)])]),
        ] {
            assert_eq!(unknown.of("shop-key"), Delivered::of([None]), "{unknown:?}");
        }
        assert_eq!(
            Running(Vec::new()).of("shop-key"),
            Delivered::to_no_holder()
        );
    }

    /// A member's file at `address`, as a cluster's member is written.
    fn member(address: &str) -> String {
        format!(
            "target: vm\nnetworks:\n  - network: lab\n    address: {address}\n\
             pools:\n  - name: data\n    capacity: 8GiB\n    disks: 1\n    \
             encrypted: true\nvault:\n  unlock: hypervisor\nacknowledge:\n  - warning: \
             pool-without-integrity\n    subject: data\n    because: the hypervisor keeps the \
             disk on redundant storage\n"
        )
    }

    /// Verifies: REQ-CLUSTER-140.
    /// Technique: state transition, partition of the machine built (a
    /// member, another machine, an image alone); oracle: cluster-secrets
    /// §4.5, §4.7 -- a member's build makes the entry and moves its
    /// rotation, another machine's moves nothing; the objects a member is
    /// built with carry the generation the vault holds active, though
    /// another machine's build of the same command moved it after the
    /// project was read, and are left as read where none moved.
    #[test]
    fn a_member_s_build_moves_a_phase_and_rolls_the_template_it_is_built_with() {
        let (at, project, asking, _) = a_project(true, &shop(&["shop-key"]));
        for (name, text) in [
            ("node1", member("10.9.1.11")),
            ("node2", member("10.9.1.12")),
            ("node3", member("10.9.1.13")),
            (
                "desk",
                "networks:\n  - network: lab\n    address: 10.9.1.50\n".to_owned(),
            ),
        ] {
            std::fs::write(at.path().join(format!("{name}.atomos.yaml")), text)
                .expect("a machine's file");
        }
        atomos_config::recommended::write(at.path()).expect("its choices written");
        let output = Output::new(false);
        let route = output.route("Build");
        let build = |place: &crate::reading::Place| {
            super::by_the_build(place, (&route, &asking)).expect("built")
        };
        let node = |name: &str| crate::reading::machine_of(&project, name);
        assert_eq!(
            build(&node("node1")),
            [("shop-key".to_owned(), Step::Made(generation(1)))]
        );
        let annotation = |config: &atomos_config::schema::Config| -> String {
            let objects = &config.cluster.as_ref().expect("a member").objects;
            let text = format!("{objects:?}");
            let at = text.find("shop-key=").expect("annotated");
            text[at..at + "shop-key=1".len()].to_owned()
        };
        let place = node("node1");
        let crate::reading::Place::Machine { project: read, .. } = &place else {
            panic!("a machine of the project");
        };
        let mut config = read
            .machine("node1")
            .expect("the member")
            .machine
            .config
            .clone();
        assert_eq!(annotation(&config), "shop-key=1");
        // Staged: the active generation is the same, the objects too; what
        // the record of the member's build says it was built with is not.
        rotated(&project, None, &asking, &output).expect("staged");
        super::rederived(&place, &mut config).expect("derived again");
        assert_eq!(annotation(&config), "shop-key=1");
        let held =
            atomos_image::verity::write(&[7; atomos_image::verity::BLOCK], [1; 32]).expect("held");
        let record = atomos_engine::manifest::Manifest::of(
            &config,
            (std::time::UNIX_EPOCH, "20261230t1000z"),
            (b"MZ, the UKI", &held.verity),
            Vec::new(),
        );
        assert_eq!(
            record.vault_entries,
            [VaultEntry {
                entry: "shop-key".to_owned(),
                active: 1,
                kept: vec![1, 2],
            }]
        );
        for machine in ["node1", "node2", "node3"] {
            published(
                &project,
                machine,
                "20261230t1000z",
                record.vault_entries.clone(),
            );
        }
        // The desk holds none of it: its build moves nothing, nor does an
        // image built alone.
        assert_eq!(build(&node("desk")), []);
        assert_eq!(
            build(&crate::reading::Place::File(
                at.path().join("desk.atomos.yaml")
            )),
            []
        );
        assert_eq!(
            build(&node("node2")),
            [("shop-key".to_owned(), Step::Activated(generation(2)))]
        );
        super::rederived(&place, &mut config).expect("derived again");
        assert_eq!(annotation(&config), "shop-key=2");
        // A machine of no cluster: nothing to derive.
        let mut alone = config.clone();
        alone.cluster = None;
        super::rederived(&place, &mut alone).expect("nothing to derive");
        assert!(alone.cluster.is_none());
    }

    /// Technique: partition of what the vault holds under a generated
    /// entry's name (atomos's value, a person's) and of the project (no
    /// vault beside it, nothing generated); oracle: Do 4's "never by a
    /// person" -- a person's value is refused, saying how to hand the entry
    /// over; with no vault or nothing generated, nothing is done.
    #[test]
    fn a_person_s_value_is_never_taken_for_one_the_build_makes() {
        let (_at, project, asking, key) = a_project(false, &shop(&["shop-key"]));
        let mut vault = opened(&project, &key);
        vault
            .put(
                "shop-key",
                &atomos_secret::Buffer::from(b"chosen".as_slice()),
            )
            .expect("put");
        crate::vault::Guard::taken(&project)
            .expect("taken")
            .write(&vault)
            .expect("written");
        let read = crate::reading::resolution(&project).expect("the project");
        let output = Output::new(false);
        let route = output.route("Build");
        let said = advanced(&read, (&["shop-key".to_owned()], None), (&route, &asking))
            .expect_err("a person's");
        let said = atomos_error::said(said.as_ref());
        assert!(
            said.contains("holds \"shop-key\" as a value a person put in")
                && said.contains("`atomos vault delete shop-key`"),
            "{said}"
        );
        std::fs::remove_file(crate::vault::beside(&project)).expect("taken away");
        assert_eq!(built(&project, &asking), []);
        let (_plain, plain, asking, _) = a_project(false, "");
        assert_eq!(
            super::by_the_build(
                &crate::reading::machine_of(&plain, "node1"),
                (&route, &asking)
            )
            .expect("nothing to do"),
            []
        );
    }

    /// Technique: partition of what `--of` names; oracle: the project's
    /// `generated` lines -- none generated, an entry not generated, and
    /// several with none named are each refused, saying what to name.
    #[test]
    fn a_rotation_is_asked_of_an_entry_a_workload_generates() {
        let output = Output::new(false);
        let (_none, plain, asking, _) = a_project(false, "");
        let said = rotated(&plain, None, &asking, &output).expect_err("nothing generated");
        let said = atomos_error::said(said.as_ref());
        assert!(said.contains("declares no entry generated"), "{said}");
        let (_two, project, asking, _) = a_project(false, &shop(&["shop-key", "token"]));
        let said = rotated(&project, Some("other"), &asking, &output).expect_err("not generated");
        let said = atomos_error::said(said.as_ref());
        assert!(
            said.contains("no entry \"other\" for a workload: it generates shop-key, token"),
            "{said}"
        );
        let said = rotated(&project, None, &asking, &output).expect_err("two");
        let said = atomos_error::said(said.as_ref());
        assert!(
            said.contains("generates 2 entries for its workloads"),
            "{said}"
        );
    }

    /// Technique: partition; oracle: a build's summary names each step,
    /// and says nothing where none was taken.
    #[test]
    fn a_build_s_summary_says_each_step_and_nothing_else() {
        let mut summary = atomos_output::Summary::new("Built");
        super::told(&[], &mut summary);
        let empty = format!("{summary:?}");
        super::told(
            &[
                ("a".to_owned(), Step::Made(generation(1))),
                ("b".to_owned(), Step::Staged(generation(2))),
                ("c".to_owned(), Step::Activated(generation(2))),
                ("d".to_owned(), Step::Retired(generation(1))),
                ("e".to_owned(), Step::Waits(Refusal::NothingStaged)),
            ],
            &mut summary,
        );
        let said = format!("{summary:?}");
        assert_ne!(said, empty);
        for text in [
            "generation 1 made, 256 random bits",
            "generation 2 staged",
            "generation 2 active",
            "generation 1 retired",
            "waits: no generation is staged",
        ] {
            assert!(said.contains(text), "{text}: {said}");
        }
    }

    // Technique: state transition, decision table; oracle:
    // cluster-secrets §4.5 and the ruling of 2026-12-30 -- a missing entry
    // is made, a settled one staged only when asked, whatever its age, a
    // staged one made active once every holder keeps it, a superseded one
    // retired once every holder presents the active one, nothing else.
    #[test]
    fn each_shape_calls_for_its_phase_and_no_other() {
        let made = Generations::first(Some(0));
        let none = Delivered::to_no_holder();
        let image = |generations: &Generations| Delivered::of([Some(Built::of(generations))]);
        assert_eq!(called_for(None, (0, &none, false)), Some(Ok(Phase::Make)));
        assert_eq!(called_for(Some(made), (BOUND * 10, &none, false)), None);
        assert_eq!(
            called_for(Some(made), (1, &none, true)),
            Some(Ok(Phase::Stage))
        );
        let staged = made.staging(4_000).expect("phase 1");
        assert_eq!(
            called_for(Some(staged), (6_000, &image(&staged), false)),
            Some(Ok(Phase::Activate))
        );
        assert!(matches!(
            called_for(Some(staged), (6_000, &image(&made), true)),
            Some(Err(Refusal::Unpublished { .. }))
        ));
        let superseding = staged.activated(&none, 6_000).expect("phase 2");
        assert!(matches!(
            called_for(Some(superseding), (7_000, &image(&staged), false)),
            Some(Err(Refusal::Unretirable { .. }))
        ));
        assert_eq!(
            called_for(Some(superseding), (7_000, &image(&superseding), false)),
            Some(Ok(Phase::Retire))
        );
    }

    /// Verifies: REQ-CLUSTER-141.
    /// Technique: boundary (an entry made at the epoch, older than any
    /// bound); oracle: the ruling of 2026-12-30 -- a workload's own key
    /// turns only when an operator asks: no build stages it by its age, and
    /// `atomos validate` says how old it is and how to rotate it.
    #[test]
    fn no_build_rotates_an_entry_by_its_age_and_validate_says_it() {
        let (_at, project, asking, key) = a_project(false, &shop(&["shop-key", "token"]));
        let mut vault = opened(&project, &key);
        vault
            .put_made(
                "shop-key",
                &atomos_secret::Buffer::from(b"old".as_slice()),
                0,
            )
            .expect("made long ago");
        crate::vault::Guard::taken(&project)
            .expect("taken")
            .write(&vault)
            .expect("written");
        assert_eq!(
            built(&project, &asking),
            [("token".to_owned(), Step::Made(generation(1)))]
        );
        assert_eq!(built(&project, &Asking::new(true)), []);
        let read = crate::reading::resolution(&project).expect("the project");
        super::said_of_age(Some(read.as_ref()), BOUND, &Output::new(false));
        super::said_of_age(None, BOUND, &Output::new(false));
        let said = format!("{:?}", super::aged(&read, BOUND).expect("said"));
        assert!(
            said.contains("generation 1 active, since 1970-01-01T00:00:00Z, 90 days, older than")
                && said.contains("`atomos key rotate workload-secret --of shop-key`"),
            "{said}"
        );
        // Younger than the bound: its age alone. Under way: what is staged,
        // then what is superseded, and no advice.
        let token = |said: &str| said.contains("token") && said.contains("days");
        let said = format!("{:?}", super::aged(&read, BOUND - 1).expect("said"));
        assert!(!said.contains("older than") && token(&said), "{said}");
        let output = Output::new(false);
        rotated(&project, Some("shop-key"), &asking, &output).expect("staged");
        let read = crate::reading::resolution(&project).expect("the project");
        let said = format!("{:?}", super::aged(&read, BOUND).expect("said"));
        assert!(
            said.contains("generation 2 staged: its rotation is under way")
                && !said.contains("older than"),
            "{said}"
        );
        rotated(&project, Some("shop-key"), &asking, &output).expect("active");
        let read = crate::reading::resolution(&project).expect("the project");
        let said = format!("{:?}", super::aged(&read, BOUND).expect("said"));
        assert!(
            said.contains("generation 1 superseded, retired once"),
            "{said}"
        );
        // Nothing generated, or nothing held: nothing said.
        let (_plain, plain, _, _) = a_project(false, &shop(&["shop-key"]));
        let read = crate::reading::resolution(&plain).expect("the project");
        assert!(super::aged(&read, 0).is_none());
    }
}

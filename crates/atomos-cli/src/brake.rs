// SPDX-License-Identifier: Apache-2.0

//! What the velocity brake counts, as the project sees it from here
//! (decision 0097): the record of what was published, `atomos brake show`,
//! and the alerts every run says first.
//!
//! Each machine counts on its own, by its own clocks, in a ledger nobody
//! but its writer writes: that count decides. Without a management server
//! nothing reports it back, so the project keeps a record of its own,
//! beside its file, in `atomos.project.brake/` -- one record a machine,
//! `<machine>.record`: the entries a machine's ledger holds, a line each as
//! its log holds them as leaves ([`Ledger::text`]), which `atomos publish`,
//! `atomos approve` and `atomos admin confirm --statement` append to. A
//! record is no log of the one log engine: it is advice, and a log's word
//! is its evidence's (decision 0307). Each publication is counted against
//! it as the machine will count it -- against the version published before,
//! with the lower of the two limits -- and recorded as the machine will
//! decide it: done, done past a limit, or blocked for a consent until
//! approved. What alerts, is past a limit nobody confirmed, or is blocked
//! there is said before anything else by every `atomos` run in the
//! project's directory.
//!
//! The record is advice. It measures by this computer's wall clock, as its
//! administrator keeps it, and a machine that missed versions, or whose
//! administrators published from elsewhere, counts what it does not hold;
//! a record edited by hand reads as broken, and is said. Its rows are in
//! the repository beside the project's file, so that every administrator
//! sees what the others published.
//!
//! One thing of it is no advice: whether it holds the publication a
//! machine says it took last. Where it does not, another administrator
//! published since this project was read, and `atomos publish` refuses
//! before anything is built (the coordinator's R10-1; decision 0097,
//! amended 2026-12-31): what is built here would replace that publication
//! unseen. Where the record is lost or was never shared, `atomos publish
//! --following <SHA-256>` acknowledges the publication the refusal named
//! and replaces it, saying whose it is and when it was made. The machine
//! holds the same line on its own side, by the publication each manifest
//! follows.

use std::io::Write as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context as _, Error};
use atomos_brake::clock::Reading;
use atomos_brake::decision::{Act, Consent, Decided, Judgement, judged};
use atomos_brake::ledger::{CONFIRMATION, Confirmed, Ledger, Outcome, Record};
use atomos_brake::limits::Limits;
use atomos_config::warnings::{self, Warning};
use atomos_output::{Output, Summary};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use atomos_update::braked::Publish;
use atomos_update::manifest::{Declared, Manifest};
use atomos_vault::administrator::Administrator;

use crate::command_line::arguments::Brakes;
use crate::publish::store::{self, BEFORE, MANIFEST, PLANNED};
use crate::reading;

/// `atomos brake <verb>`.
///
/// # Errors
///
/// As [`shown`].
pub(crate) fn command(what: &Brakes) -> Result<(), Error> {
    let Brakes::Show { config } = what;
    let project = reading::found(config.as_deref())?;
    atomos_output::answer(&shown(&project, &now())?);
    Ok(())
}

/// `atomos admin confirm --statement <statement> --because <why>`: the acts
/// of the statement done past a limit on the machine whose record holds
/// them, and no holder of `full` confirmed, confirmed by the administrator
/// at the keyboard -- one who holds `full`, the actor too (decision 0418
/// item 4) -- signing the machine, the statement and `because`, appended to
/// that record. It ends the reminder every run says first, never the record
/// nor the telling: each computer's next run says the acts as a note, once
/// ([`unsaid`]), and `atomos brake show` keeps who confirmed and why.
/// Rehearsed (`performance`), every check made by the public half of the
/// key at the keyboard, and nothing written or asked -- refused under
/// `--yes` with standard input a terminal, as its run is.
///
/// # Errors
///
/// A reason that is none or more than a line, a statement that is no
/// SHA-256 or holds no act past a limit that waits -- a confirmation that
/// does not hold closes nothing ([`checked`]) -- a key of nobody who holds
/// `full`, a project that does not read, or a record that cannot be read
/// or written.
pub(crate) fn confirmed(
    project: &Path,
    (statement, because): (&str, &str),
    performance: &crate::vault::Performance,
    output: &Output,
) -> Result<(), Error> {
    anyhow::ensure!(
        !because.trim().is_empty() && !because.chars().any(char::is_control),
        "`--because` says, on one line, what was found and why the acts were right"
    );
    let named: [u8; 32] = atomos_hexadecimal::decode(statement)
        .ok()
        .with_context(|| {
            format!(
                "{statement:?} names no statement: `atomos brake show` names each by its \
                 SHA-256, 64 hexadecimal digits"
            )
        })?;
    let read = crate::reading::resolution(project)?;
    let owners = crate::admin::signers(read.display(), read.project());
    let mut waiting = None;
    for machine in recorded_machines(project) {
        let checked = checked(project, &machine, Some(&owners))?;
        let acts = open(&checked.held, &named);
        if !acts.is_empty() {
            waiting = Some((machine, checked.kept, acts));
            break;
        }
    }
    let Some((machine, mut ledger, acts)) = waiting else {
        anyhow::bail!(
            "no act of {statement} done past a limit waits to be confirmed in {}",
            records(project).display()
        );
    };
    performance.before_opening(&[crate::vault::Opening::AdministratorKey])?;
    let own = match performance {
        crate::vault::Performance::Rehearsed { .. } => None,
        crate::vault::Performance::Performed(asking) => {
            crate::vault::asked_for_opening(asking)?;
            Some(crate::vault::administrator_key(asking)?)
        }
    };
    let admin = match &own {
        Some(own) => crate::admin::acting(project, own)?,
        None => crate::admin::acting_rehearsed(project)?,
    };
    let mut confirmation = Confirmed {
        statement: named,
        by: admin.name.clone(),
        signature: String::new(),
        because: because.to_owned(),
    };
    let mut summary = Summary::new(if own.is_some() {
        "Acts past a limit confirmed"
    } else {
        "Acts past a limit would be confirmed"
    });
    summary.row(["Machine", &machine]);
    summary.row(["Acts", &acts.join("; ")]);
    summary.row(["By", &admin.name]);
    summary.row(["Because", because]);
    let Some(own) = own else {
        summary.row([
            "Asked when it runs",
            "the passphrase of your administrator key, which signs the acts and the reason",
        ]);
        output.summary(&summary);
        return Ok(());
    };
    let signature = atomos_vault::administrator::Signature::made(
        &own,
        CONFIRMATION,
        &confirmation.message(&machine),
    )?;
    confirmation.signature = signature
        .to_string()
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    ledger
        .append(now(), Record::Confirmed(confirmation))
        .context("recording the confirmation in the project's record of the brake")?;
    keep(project, &machine, &ledger)?;
    summary.row([
        "Said",
        "no more first by every run; `atomos brake show` keeps the acts, with who confirmed \
         them and why, for every administrator",
    ]);
    output.summary(&summary);
    Ok(())
}

/// The acts of `statement` that `ledger` holds as done past a limit, and
/// no confirmation names, each said as a person reads it.
fn open(ledger: &Ledger, statement: &[u8; 32]) -> Vec<String> {
    let confirmed = ledger.entries().iter().any(|entry| {
        matches!(&entry.record, Record::Confirmed(confirmed) if confirmed.statement == *statement)
    });
    if confirmed {
        return Vec::new();
    }
    ledger
        .entries()
        .iter()
        .filter_map(|entry| match &entry.record {
            Record::Act(acted)
                if acted.statement == *statement && acted.outcome == Outcome::Exceeded =>
            {
                Some(format!(
                    "{} {} by {}",
                    acted.weight, acted.class, acted.actor
                ))
            }
            _ => None,
        })
        .collect()
}

/// The record of a machine, as it is kept and as it holds.
struct Checked {
    /// The record as [`record`] reads it, to append to.
    kept: Ledger,
    /// The same with only the confirmations that hold: what is open and
    /// what alerts is read from it.
    held: Ledger,
    /// Each confirmation that does not hold, said: it closes nothing.
    unheld: Vec<String>,
}

/// The record of `machine` as [`record`] reads it, each confirmation in it
/// held to `owners` -- the project's administrators who hold `full` now.
/// One that does not hold closes nothing and is said: a confirmation
/// changed by hand, or of an administrator removed or holding `full` no
/// more, whose word leaves with them as their word on a recovery key's use
/// does, so that the acts it closed are said again until an owner confirms
/// them. Where the project did not read, and so names no owners, its
/// confirmations are taken as written, never as void, and that they were
/// not held to anyone is said once: the command that reads the project
/// says why it does not read.
///
/// # Errors
///
/// As [`record`].
fn checked(
    project: &Path,
    machine: &str,
    owners: Option<&[Administrator]>,
) -> Result<Checked, Error> {
    let kept = record(project, machine)?;
    let Some(owners) = owners else {
        let unheld = kept
            .entries()
            .iter()
            .any(|entry| matches!(entry.record, Record::Confirmed(_)))
            .then(|| {
                "the confirmations in its record are held to no owner, as the project does not \
                 read"
                    .to_owned()
            })
            .into_iter()
            .collect();
        return Ok(Checked {
            held: kept.clone(),
            kept,
            unheld,
        });
    };
    let mut held = Ledger::default();
    let mut unheld = Vec::new();
    for entry in kept.entries() {
        if let Record::Confirmed(confirmed) = &entry.record
            && let Err(refusal) = confirmed.holds(machine, owners)
        {
            unheld.push(format!(
                "the confirmation of {} by {} closes nothing: {} -- `atomos admin confirm \
                 --statement` it again",
                atomos_hexadecimal::encode(confirmed.statement),
                confirmed.by,
                atomos_error::said(&refusal)
            ));
            continue;
        }
        held.append(entry.at, entry.record.clone())?;
    }
    Ok(Checked { kept, held, unheld })
}

/// Where the versions of `machine` of the project whose file is `project`
/// are kept -- what `atomos publish` pushes, holds back and hands an
/// approval with -- in its keys directory, `keys` where it is not the
/// project's.
pub(crate) fn store_of(project: &Path, machine: &str, keys: Option<&Path>) -> PathBuf {
    keys.map_or_else(
        || crate::material::beside(project).join(machine),
        Path::to_path_buf,
    )
    .join(store::DIRECTORY)
}

/// Where the project whose file is `project` keeps its record: a record a
/// machine, in a directory beside its file.
pub(crate) fn records(project: &Path) -> PathBuf {
    crate::program::beside(project, "brake")
}

/// Where the record of `machine` is.
pub(crate) fn record_at(project: &Path, machine: &str) -> PathBuf {
    records(project).join(format!("{machine}{RECORD}"))
}

/// What a machine's record is named with, after the machine's name.
pub(crate) const RECORD: &str = ".record";

/// Now, as the record measures it: this computer's wall clock, taken as
/// set -- the one clock this computer's record has, and advice, never a
/// machine's count.
pub(crate) fn now() -> Reading {
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
        });
    Reading {
        wall,
        synchronised: true,
        boot: None,
        tpm: None,
    }
}

/// The record of `machine` of the project whose file is `project`: empty
/// where there is none yet.
///
/// # Errors
///
/// One that cannot be read, or does not read as a record.
pub(crate) fn record(project: &Path, machine: &str) -> Result<Ledger, Error> {
    let at = record_at(project, machine);
    match std::fs::read(&at) {
        Ok(bytes) => Ledger::read(&bytes).with_context(|| {
            format!(
                "{} does not read: the record of what was published for {machine} was changed \
                 by hand -- take it back from the repository",
                at.display()
            )
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Ledger::default()),
        Err(error) => Err(error).with_context(|| format!("reading {}", at.display())),
    }
}

/// `ledger` kept as the record of `machine`, replaced whole and durable
/// ([`replace`]), readable by all as the repository's files are.
///
/// # Errors
///
/// What the file system said.
pub(crate) fn keep(project: &Path, machine: &str, ledger: &Ledger) -> Result<(), Error> {
    let at = record_at(project, machine);
    let directory = records(project);
    std::fs::create_dir_all(&directory)
        .with_context(|| format!("creating {}", directory.display()))?;
    replace(
        &at,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut file| file.write_all(ledger.text().as_bytes()),
    )
    .with_context(|| format!("writing {}", at.display()))
}

/// The acts publishing `manifest`, whose bytes' SHA-256 is `statement`,
/// signed by `signer`, makes on a machine that runs what `before` declares
/// -- what it carries itself where nothing was published before -- as the
/// machine counts them (`atomos_update::braked::acts`).
pub(crate) fn acts(
    before: Option<&Declared>,
    manifest: &Manifest,
    (statement, signer): ([u8; 32], &str),
) -> Vec<Act> {
    atomos_update::braked::acts(
        before.unwrap_or(&manifest.declared),
        &Publish {
            statement,
            signer,
            version: &manifest.version,
            follows: manifest.follows,
            declared: &manifest.declared,
        },
    )
}

/// The limits a machine running what `before` declares judges `manifest`
/// by: the lower of the two -- a limit lowered takes effect at once, a
/// raised one only once the version raising it runs.
pub(crate) fn limits(before: Option<&Declared>, manifest: &Manifest) -> Limits {
    before.map_or_else(
        || manifest.declared.limits.clone(),
        |before| before.limits.lower(&manifest.declared.limits),
    )
}

/// What a publication does: its statement and signer, the acts it makes,
/// and each judged.
pub(crate) struct Forecast {
    /// The SHA-256 of its manifest.
    pub(crate) statement: [u8; 32],
    /// Who signed it.
    pub(crate) signer: String,
    /// Its acts.
    pub(crate) acts: Vec<Act>,
    /// Each judged against the record.
    pub(crate) judgements: Vec<Judgement>,
}

impl Forecast {
    /// The consent an approval has to give it, as the machine asks it
    /// ([`atomos_brake::decision::wanted`]).
    pub(crate) fn wants(&self) -> Consent {
        atomos_brake::decision::wanted(&self.judgements)
    }

    /// Its acts appended to `ledger` as `decided`, as the machine records
    /// them ([`atomos_brake::decision::record`]).
    ///
    /// # Errors
    ///
    /// An act the ledger cannot write as it reads.
    pub(crate) fn recorded(
        &self,
        ledger: &mut Ledger,
        at: Reading,
        decided: &Decided,
    ) -> Result<(), Error> {
        atomos_brake::decision::record(ledger, (self.statement, &self.judgements), decided, at)
            .context("recording the publication in the project's record of the brake")
    }
}

/// `manifest`, whose bytes are `bytes`, signed by `signer`, judged against
/// `ledger` as of `now` -- the record of a machine that runs what `before`
/// declares.
pub(crate) fn forecast(
    ledger: &Ledger,
    (before, manifest, bytes): (Option<&Declared>, &Manifest, &[u8]),
    signer: &str,
    now: &Reading,
) -> Forecast {
    let statement = atomos_cryptography::digest::content(bytes);
    let acts = acts(before, manifest, (statement, signer));
    let limits = limits(before, manifest);
    let judgements = acts
        .iter()
        .map(|act| judged(ledger, &limits, now, act.clone()))
        .collect();
    Forecast {
        statement,
        signer: signer.to_owned(),
        acts,
        judgements,
    }
}

/// What a command says of the brake: a note, or an alert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Said {
    /// Worth knowing.
    Note(String),
    /// To be acted on.
    Alert(String),
}

impl Said {
    /// It said onto `output`.
    pub(crate) fn onto(&self, output: &Output) {
        match self {
            Self::Note(text) => output.note(text),
            Self::Alert(text) => output.alert(text),
        }
    }
}

/// What `atomos publish` says of a publication, and whether it holds it
/// back.
#[derive(Debug)]
pub(crate) struct Counted {
    /// Each act's count, and the block or the approval it meets.
    pub(crate) said: Vec<Said>,
    /// Whether its manifest is held back until approved.
    pub(crate) held_back: bool,
}

/// `atomos publish`'s count of a publication to `machine`: `manifest`,
/// whose bytes are `bytes`, signed by `signer` over `before`, judged
/// against the project's record. Held back where `planned` asks it, or
/// where an act wants more than its count -- four eyes, as every
/// publication does where several administrators are trusted, or the
/// recovery key: a publication every machine would block until approved is
/// approved before any counts it, and a routine second pair of eyes never
/// alerts. Otherwise recorded as the machine will decide it: done, and,
/// past a limit, exceeded -- written all the same, as its signer holds
/// `full` and no count blocks a holder of `full` (D-20261224-1452) -- an
/// alert naming the rule it exceeds.
///
/// # Errors
///
/// A record that does not read, or cannot be written.
pub(crate) fn counted(
    (project, machine): (&Path, &str),
    (before, manifest, bytes): (Option<&Declared>, &Manifest, &[u8]),
    (signer, planned): (&str, bool),
) -> Result<Counted, Error> {
    let mut ledger = record(project, machine)?;
    let now = now();
    let forecast = forecast(&ledger, (before, manifest, bytes), signer, &now);
    let statement = atomos_hexadecimal::encode(forecast.statement);
    let mut said: Vec<Said> = forecast
        .judgements
        .iter()
        .map(|judgement| Said::Note(format!("{machine} counts {judgement}")))
        .collect();
    let consented = forecast
        .acts
        .iter()
        .any(|act| act.consent > Consent::Counted);
    if planned || consented {
        let why = if planned {
            String::new()
        } else {
            format!(", as it wants {}", forecast.wants().said())
        };
        said.push(Said::Note(format!(
            "the publication is held back{why}: `atomos approve --machine {machine}` shows its \
             acts, and `atomos publish` pushes it once its approval is complete -- no machine \
             counts it before"
        )));
        return Ok(Counted {
            said,
            held_back: true,
        });
    }
    for (judgement, rule) in forecast
        .judgements
        .iter()
        .filter_map(|judgement| judgement.rule().map(|rule| (judgement, rule)))
    {
        said.push(Said::Alert(format!(
            "{machine} will write this publication, {statement}, past {rule}: its {} {} are \
             recorded as exceeded there and said at the highest priority, and every \
             administrator is told -- no count blocks you, as you hold `full`",
            judgement.act.weight, judgement.act.class
        )));
    }
    forecast.recorded(&mut ledger, now, &Decided::Done)?;
    keep(project, machine, &ledger)?;
    Ok(Counted {
        said,
        held_back: false,
    })
}

/// The limits `project` sets, as its machines' images carry them:
/// atomos's defaults where it sets none.
///
/// # Errors
///
/// Limits that do not hold.
fn limits_of(project: &crate::reading::Resolution) -> Result<Limits, Error> {
    Ok(atomos_config::schema::brake::limits(
        project.display(),
        project.project().brake.as_ref(),
    )?)
}

/// The limits the project's file at `project` sets, as [`limits_of`] says
/// them of the project read: for what is handed the project's file alone,
/// the admission register's acts.
///
/// # Errors
///
/// A file that does not read, or limits that do not hold.
pub(crate) fn project_limits(project: &Path) -> Result<Limits, Error> {
    let read = crate::reading::resolution(project)?;
    limits_of(&read)
}

/// Every machine the record holds, by name, in order.
fn recorded_machines(project: &Path) -> Vec<String> {
    let Ok(listed) = std::fs::read_dir(records(project)) else {
        return Vec::new();
    };
    let mut machines: Vec<String> = listed
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter_map(|name| name.strip_suffix(RECORD).map(str::to_owned))
        .collect();
    machines.sort();
    machines
}

/// What every run says of the project's record before anything else, a
/// sentence each, the machine's name first.
#[derive(Debug, PartialEq, Eq, Default)]
pub(crate) struct Told {
    /// What is blocked, an act past a limit nobody confirmed, a count at
    /// half its limit or more, and a record that does not read or holds a
    /// confirmation that does not hold.
    pub(crate) alerts: Vec<String>,
    /// An act past a limit confirmed, with who confirmed it and why
    /// ([`atomos_brake::decision::confirmed`]): said once on each computer
    /// ([`unsaid`]).
    pub(crate) notes: Vec<String>,
}

/// What the record of the project whose file is `project` tells as of
/// `now` ([`Told`]). The project's file is read for its limits only where
/// there is a record to hold to them: a project that never published from
/// here is not read before the command reads it (§14b). A project that does
/// not read holds the records to atomos's limits here, and is said by the
/// command that reads it.
pub(crate) fn told(project: &Path, now: &Reading) -> Told {
    let machines = recorded_machines(project);
    if machines.is_empty() {
        return Told::default();
    }
    let read = crate::reading::resolution(project).ok();
    let limits = read
        .as_ref()
        .and_then(|read| limits_of(read).ok())
        .unwrap_or_default();
    let owners = read
        .as_ref()
        .map(|read| crate::admin::signers(read.display(), read.project()));
    let mut told = Told::default();
    for machine in machines {
        match checked(project, &machine, owners.as_deref()) {
            Ok(checked) => {
                told.alerts.extend(
                    checked
                        .unheld
                        .iter()
                        .map(|line| format!("{machine}: {line}")),
                );
                told.alerts.extend(
                    atomos_brake::decision::unconfirmed(&checked.held)
                        .into_iter()
                        .chain(atomos_brake::decision::alerts(&checked.held, &limits, now))
                        .map(|alert| format!("{machine}: {alert} -- `atomos brake show`")),
                );
                told.notes.extend(
                    atomos_brake::decision::confirmed(&checked.held)
                        .into_iter()
                        .map(|note| format!("{machine}: {note}")),
                );
            }
            Err(error) => told
                .alerts
                .push(format!("{machine}: {}", atomos_error::said(error.as_ref()))),
        }
    }
    told
}

/// The alerts of the project in the working directory, said first: before
/// anything a command says (decision 0097) -- and then each act past a
/// limit confirmed that this computer has not said yet, as a note
/// ([`unsaid`]). Nothing where there is no project here.
pub(crate) fn alerts_first(output: &Output) {
    let project = Path::new(atomos_config::project::FILE);
    if project.is_file() {
        let told = told(project, &now());
        for alert in &told.alerts {
            output.alert(alert);
        }
        let (notes, unkept) = unsaid(told.notes, said_list().as_deref());
        for note in &notes {
            output.note(note);
        }
        if let Some(why) = UNKEPT.first(unkept) {
            output.note(&why);
        }
    }
}

/// What a run says once, however often it comes to it.
#[derive(Debug, Default)]
pub(crate) struct SaidOnce(AtomicBool);

impl SaidOnce {
    /// Nothing said yet.
    const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    /// `said`, where it is something and nothing was said before; nothing
    /// otherwise.
    pub(crate) fn first(&self, said: Option<String>) -> Option<String> {
        // Ordering: Relaxed -- one flag that no other memory hangs on; the
        // swap alone decides which caller says it.
        said.filter(|_| !self.0.swap(true, Ordering::Relaxed))
    }
}

/// Why this computer cannot keep the closings it said ([`unsaid`]): said
/// once in a run, though the brake's closings and the recovery key's each
/// come to it.
pub(crate) static UNKEPT: SaidOnce = SaidOnce::new();

/// The file, in atomos's state directory, in which this computer keeps the
/// closings it has said.
const SAID: &str = "closings-said";

/// Where this computer keeps the closings it has said
/// ([`unsaid`]): `atomos/closings-said` in the person's state directory --
/// `$XDG_STATE_HOME`, or `$HOME/.local/state` -- where one is known.
pub(crate) fn said_list() -> Option<PathBuf> {
    atomos_directories::Directories::of_this_process()
        .atomos(atomos_directories::Base::State)
        .ok()
        .map(|state| state.join(SAID))
}

/// Of `notes` -- closings, each a sentence: an act past a limit, or a use
/// of the recovery key, confirmed, with who confirmed it and why -- those
/// the list at `list` does not hold yet, each then added to it, by its
/// sentence's SHA-256: every closing is said once on each computer, at the
/// first run after it, however long after and whatever time its record
/// names (decision 0418 item 4: every other administrator is told of it at
/// their next `atomos` run). Where no list is known, every note is
/// returned; where the list cannot be read or written, every note it does
/// not hold is returned, and why it was not kept beside them, so that they
/// are said again at the next run rather than never.
pub(crate) fn unsaid(notes: Vec<String>, list: Option<&Path>) -> (Vec<String>, Option<String>) {
    let Some(list) = list else {
        return (notes, None);
    };
    let read = match std::fs::read_to_string(list) {
        Ok(read) => Ok(read),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(error),
    };
    let kept = read.as_deref().unwrap_or_default();
    let mut said: Vec<String> = kept.lines().map(str::to_owned).collect();
    let fresh: Vec<String> = notes
        .into_iter()
        .filter(|note| !said.contains(&said_as(note)))
        .collect();
    if fresh.is_empty() {
        return (fresh, None);
    }
    said.extend(fresh.iter().map(|note| said_as(note)));
    let written = read.and_then(|_| {
        list.parent()
            .map_or(Ok(()), |directory| {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(directory)
            })
            .and_then(|()| {
                replace(
                    list,
                    Attributes::mode(0o600),
                    Existing::Replaced,
                    |mut file| said.iter().try_for_each(|line| writeln!(file, "{line}")),
                )
            })
    });
    let unkept = written.err().map(|error| {
        format!(
            "this computer cannot keep the closings it said in {}: {} -- they are said again \
             at its next run",
            list.display(),
            atomos_error::said(&error)
        )
    });
    (fresh, unkept)
}

/// Of `reminders`, what this run says -- each said or answered by the
/// command, `diff --json` among them: every one but a use of the recovery
/// key confirmed that this computer has said already, as such a use is said
/// once on each computer, at its first command after the confirmation
/// ([`unsaid`]); the others first, the closings last. Where this computer
/// cannot keep what it said, why is said, once in the run.
pub(crate) fn to_say<'a>(output: &Output, reminders: &'a [Warning]) -> Vec<&'a Warning> {
    let (closings, mut said): (Vec<&Warning>, Vec<&Warning>) = reminders
        .iter()
        .partition(|reminder| reminder.entry.id == warnings::RECOVERY_KEY_USE_CONFIRMED.id);
    let (unsaid, unkept) = unsaid(
        closings
            .iter()
            .map(|closing| closing.text.clone())
            .collect(),
        said_list().as_deref(),
    );
    said.extend(
        closings
            .into_iter()
            .filter(|closing| unsaid.contains(&closing.text)),
    );
    if let Some(why) = UNKEPT.first(unkept) {
        output.note(&why);
    }
    said
}

/// How the list of closings said holds `note`: its SHA-256, in
/// hexadecimal.
fn said_as(note: &str) -> String {
    atomos_hexadecimal::encode(atomos_cryptography::digest::content(note.as_bytes()))
}

/// `atomos brake show`: each machine's record of the project whose file is
/// `project`, as of `now` -- and what the versions kept of each of its
/// machines hold back, publish and hold approvals of.
///
/// # Errors
///
/// A project file that does not read.
pub(crate) fn shown(project: &Path, now: &Reading) -> Result<String, Error> {
    use std::fmt::Write as _;
    let read = crate::reading::resolution(project)?;
    let limits = limits_of(&read)?;
    let mut text = format!(
        "The velocity brake, as {} records what was published from here (decision 0097): \
         advice -- each machine's own count decides.\n",
        records(project).display()
    );
    let machines = recorded_machines(project);
    if machines.is_empty() {
        text.push_str("\nNothing recorded: nothing was published from here.\n");
    }
    let owners = crate::admin::signers(read.display(), read.project());
    for machine in &machines {
        let _ = writeln!(text, "\n== {machine}");
        match checked(project, machine, Some(&owners)) {
            Ok(checked) => {
                for line in checked
                    .unheld
                    .iter()
                    .chain(&atomos_brake::decision::unconfirmed(&checked.held))
                {
                    let _ = writeln!(text, "ALERT: {line}");
                }
                text.push_str(&atomos_update::braked::overview(
                    &checked.held,
                    &limits,
                    now,
                ));
            }
            Err(error) => {
                let _ = writeln!(text, "ALERT: {}", atomos_error::said(error.as_ref()));
            }
        }
    }
    let held = held(project, &read, &owners);
    text.push_str("\n== What the versions kept hold\n");
    if held.is_empty() {
        text.push_str("Nothing published.\n");
    }
    for line in held {
        let _ = writeln!(text, "{line}");
    }
    Ok(text)
}

/// What the versions kept of each machine of the project whose file is
/// `project`, as the command read it (`read`), hold back, publish and hold
/// approvals of, a line each: those `signers` signed, each held to them
/// before it is read ([`crate::publish::kept::manifest_in`]); one that
/// cannot be read, does not read, or no owner signed is shown as an alert,
/// by the check that refused.
fn held(
    project: &Path,
    read: &crate::reading::Resolution,
    signers: &[Administrator],
) -> Vec<String> {
    let mut held = Vec::new();
    for entry in &read.project().machines {
        let machine = entry.name.value.to_string();
        let directory = store_of(project, &machine, None);
        for (file, what) in [
            (PLANNED, "held back, until approved"),
            (MANIFEST, "published"),
            (BEFORE, "published before"),
        ] {
            let kept = match crate::publish::kept::manifest_in(&directory, file, signers) {
                Ok(Some(kept)) => kept,
                Ok(None) => continue,
                Err(error) => {
                    held.push(format!(
                        "{machine}: ALERT: the version kept as {what} is not shown: {}",
                        atomos_error::said(error.as_ref())
                    ));
                    continue;
                }
            };
            let statement = atomos_cryptography::digest::content(&kept.bytes);
            let approval =
                directory.join(atomos_update::source::Request::Approval { statement }.file());
            held.push(format!(
                "{machine}: {} {what}, {}{}",
                kept.manifest.version,
                atomos_hexadecimal::encode(statement),
                if approval.is_file() {
                    ", an approval beside it"
                } else {
                    ""
                }
            ));
        }
    }
    held
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;

    use atomos_brake::class::Class;
    use atomos_brake::clock::Reading;
    use atomos_brake::decision::Decided;
    use atomos_brake::ledger::Outcome;
    use atomos_brake::limits::{Limit, Limits, Scope};
    use atomos_update::manifest::{Declared, Held, Manifest};
    use atomos_vault::administrator::{Administrator, PrivateKey};

    use super::{
        Said, SaidOnce, Told, counted, forecast, keep, record, records, shown, told, unsaid,
    };
    use crate::publish::kept::manifest_in;

    /// An administrator `name` of a key of their own.
    pub(crate) fn administrator(name: &str) -> Administrator {
        Administrator {
            name: name.to_owned(),
            key: PrivateKey::generate()
                .expect("a key")
                .public()
                .expect("public"),
            created: "2026-12-01".parse().expect("a day"),
            expires: "2027-12-01".parse().expect("a day"),
        }
    }

    /// A manifest of `version` of `gw` of `office`, declaring
    /// `administrators`.
    pub(crate) fn manifest(version: &str, administrators: &[Administrator]) -> Manifest {
        let held = Held {
            bytes: 1,
            sha256: [1; 32],
        };
        Manifest {
            project: "office".to_owned(),
            machine: "gw".to_owned(),
            version: version.to_owned(),
            requires: None,
            follows: None,
            root_hash: [2; 32],
            system: held,
            verity: held,
            uki: held,
            requirements: atomos_hardware::requirements::Requirements::default(),
            expires: "2027-01-01".parse().expect("a day"),
            deadline: None,
            declared: Declared::administrators(administrators.to_vec()),
        }
    }

    /// A moment `minutes` after the tests' first.
    fn at(minutes: i64) -> Reading {
        Reading {
            wall: 1_766_000_000_000 + minutes * 60_000,
            synchronised: true,
            boot: None,
            tpm: None,
        }
    }

    /// A project `office` of one machine, `gw`, in `at`: its file.
    fn project(at: &Path) -> std::path::PathBuf {
        let file = at.join("atomos.project.yaml");
        std::fs::write(
            &file,
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  - \
             name: gw\n    instances: one\n",
        )
        .expect("a project");
        file
    }

    /// Requirement: decision 0097 as amended 2026-12-25 and the brief's
    /// "`publish` prints the destructive change until M9.16" -- an entry the
    /// running version keeps and the publication does not is counted as a
    /// deletion, named by its kind and its name, as the machine will count
    /// it; an entry kept is not. Technique: state transition, two entries
    /// kept, one taken out. Oracle: the decision's amendment.
    #[test]
    fn an_entry_taken_out_is_counted_as_a_deletion_naming_it() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-brake-")
            .tempdir()
            .expect("a directory");
        let file = project(temporary.path());
        let ada = administrator("ada");
        let keeping = |version: &str, entries: &str| {
            let mut manifest = manifest(version, std::slice::from_ref(&ada));
            manifest.declared.entries = atomos_brake::kept::Kept::read(entries).expect("entries");
            manifest
        };
        let before = keeping("20261201t0000z", "bucket shop-media\nvolume search-index\n");
        let after = keeping("20261202t0000z", "bucket shop-media\n");
        let said = counted(
            (&file, "gw"),
            (Some(&before.declared), &after, b"after"),
            ("ada", false),
        )
        .expect("said");
        assert!(
            said.said.iter().any(|said| matches!(said, Said::Note(note)
                if note.starts_with("gw counts 1 deletion by ada (volume:search-index)"))),
            "{said:?}"
        );
        assert!(
            !said
                .said
                .iter()
                .any(|said| matches!(said, Said::Note(note) | Said::Alert(note) if note.contains("shop-media"))),
            "{said:?}"
        );
    }

    #[test]
    fn a_publication_wanting_more_than_its_count_is_held_back_and_nothing_recorded() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-brake-")
            .tempdir()
            .expect("a directory");
        let file = project(temporary.path());
        let (ada, bert) = (administrator("ada"), administrator("bert"));
        let before = manifest("20261201t0000z", std::slice::from_ref(&ada));
        // A version that adds an administrator to a project of one: it
        // wants the recovery key, whatever the count, and is held back --
        // nothing recorded until it is approved.
        let after = manifest("20261202t0000z", &[ada.clone(), bert.clone()]);
        let held = counted(
            (&file, "gw"),
            (Some(&before.declared), &after, b"after"),
            ("ada", false),
        )
        .expect("said");
        assert!(held.held_back);
        assert!(
            matches!(&held.said[0], Said::Note(note) if note.starts_with("gw counts 1 publication by ada (20261202t0000z)")),
            "{held:?}"
        );
        assert!(
            matches!(&held.said[1], Said::Note(note) if note.starts_with("gw counts 1 administrator grant by ada (bert), needing the recovery key")),
            "{held:?}"
        );
        assert!(
            matches!(held.said.last(), Some(Said::Note(note)) if note.contains("is held back, as it wants the recovery key: `atomos approve --machine gw`")),
            "{held:?}"
        );
        assert_eq!(record(&file, "gw").expect("read").entries(), []);
        // Where two are trusted, every publication wants four eyes (H2):
        // held back too.
        let two = manifest("20261203t0000z", &[ada.clone(), bert.clone()]);
        let held = counted(
            (&file, "gw"),
            (Some(&after.declared), &two, b"two"),
            ("ada", false),
        )
        .expect("said");
        assert!(held.held_back);
        assert!(
            matches!(&held.said[0], Said::Note(note) if note.starts_with("gw counts 1 publication by ada (20261203t0000z), needing four eyes")),
            "{held:?}"
        );
        assert!(
            matches!(held.said.last(), Some(Said::Note(note)) if note.contains("is held back, as it wants four eyes")),
            "{held:?}"
        );
        // Held back as asked: said, and nothing recorded either.
        let held = counted(
            (&file, "gw"),
            (Some(&before.declared), &before, b"again"),
            ("ada", true),
        )
        .expect("said");
        assert!(held.held_back);
        assert!(
            matches!(held.said.last(), Some(Said::Note(note)) if note.contains("is held back: ")),
            "{held:?}"
        );
        assert_eq!(record(&file, "gw").expect("read").entries(), []);
    }

    /// Requirement: D-20261224-1452 and decision 0418 item 3 -- a
    /// publication past a limit by its signer, who holds `full`, is pushed,
    /// alerted with the rule it exceeds, and recorded as exceeded, as the
    /// machine will decide it. Technique: boundary at the limit. Oracle:
    /// decision 0097 as amended by 0418.
    #[test]
    fn a_publication_past_a_limit_is_pushed_alerted_and_recorded_as_exceeded() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-brake-")
            .tempdir()
            .expect("a directory");
        let file = project(temporary.path());
        let ada = administrator("ada");
        let before = manifest("20261201t0000z", std::slice::from_ref(&ada));
        // One publication an hour: the second published all the same, as
        // the machine is to write it past the limit, alerted and recorded
        // so.
        let mut lowered = manifest("20261204t0000z", std::slice::from_ref(&ada));
        lowered.declared.limits =
            Limits::default().with(Class::Publications, Scope::Actor, Limit { hour: 1, day: 1 });
        let first = counted(
            (&file, "gw"),
            (Some(&before.declared), &lowered, b"first"),
            ("ada", false),
        )
        .expect("recorded");
        assert!(!first.held_back);
        assert!(
            first.said.iter().all(|said| matches!(said, Said::Note(_))),
            "{first:?}"
        );
        let exceeded = counted(
            (&file, "gw"),
            (Some(&before.declared), &lowered, b"second"),
            ("ada", false),
        )
        .expect("recorded");
        assert!(!exceeded.held_back);
        assert_eq!(
            exceeded.said.last(),
            Some(&Said::Alert(format!(
                "gw will write this publication, {}, past the actor's limit of 1 in the last \
                 hour, at 2: its 1 publications are recorded as exceeded there and said at the \
                 highest priority, and every administrator is told -- no count blocks you, as \
                 you hold `full`",
                atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"second"))
            ))),
            "{exceeded:?}"
        );
        let ledger = record(&file, "gw").expect("read");
        assert_eq!(
            ledger
                .entries()
                .iter()
                .filter_map(|entry| entry.acted().map(|acted| acted.outcome.clone()))
                .collect::<Vec<_>>(),
            [Outcome::Executed, Outcome::Exceeded]
        );
        // Said first by every run: the act past the limit, and the
        // counts at half or more.
        assert!(
            told(&file, &super::now())
                .alerts
                .iter()
                .any(|alert| alert.contains("1 publications by ada done past a limit")),
            "exceeded"
        );
        // A publication alone passes and is recorded as done.
        let said =
            counted((&file, "nas"), (None, &before, b"first"), ("ada", false)).expect("recorded");
        assert!(!said.held_back);
        assert!(
            said.said.iter().all(|said| matches!(said, Said::Note(_))),
            "{said:?}"
        );
        let nas = record(&file, "nas").expect("read");
        assert_eq!(nas.entries().len(), 1);
        assert_eq!(
            nas.entries()[0].acted().map(|acted| &acted.outcome),
            Some(&Outcome::Executed)
        );
        // Shown: both machines, the one past its limit alerting.
        let text = shown(&file, &super::now()).expect("shown");
        assert!(
            text.contains("== gw\nALERT: 1 publications by ada done past a limit"),
            "{text}"
        );
        assert!(text.contains("== nas\n"), "{text}");
    }

    /// Verifies: REQ-UPDATE-283. Technique: state-transition -- a list not
    /// there, kept, grown, and one that cannot be written or read. Oracle:
    /// decision 0418 item 4 -- every other administrator is told of a
    /// closing at their next run: once on each computer, whenever it was
    /// closed, and again where the computer cannot keep that it said it.
    #[test]
    fn a_closing_is_said_once_on_each_computer_and_again_where_none_is_kept() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-brake-")
            .tempdir()
            .expect("a directory");
        let notes = |names: &[&str]| -> Vec<String> {
            names.iter().map(|name| (*name).to_owned()).collect()
        };
        let list = temporary.path().join("state/atomos/closings-said");
        assert_eq!(unsaid(notes(&["a", "b"]), None), (notes(&["a", "b"]), None));
        assert_eq!(
            unsaid(notes(&["a", "b"]), Some(&list)),
            (notes(&["a", "b"]), None)
        );
        assert_eq!(
            unsaid(notes(&["a", "b", "c"]), Some(&list)),
            (notes(&["c"]), None)
        );
        assert_eq!(
            unsaid(notes(&["a", "b", "c"]), Some(&list)),
            (notes(&[]), None)
        );
        assert_eq!(
            std::fs::read_to_string(&list)
                .expect("the list")
                .lines()
                .count(),
            3
        );
        // Another computer's list: each said there once too.
        let other = temporary.path().join("other/atomos/closings-said");
        assert_eq!(
            unsaid(notes(&["c", "a"]), Some(&other)),
            (notes(&["c", "a"]), None)
        );
        // A list that cannot be written -- its directory a file -- or read
        // -- a directory: said, and said why, every run.
        let unwritable = temporary.path().join("closings-said/below");
        std::fs::write(temporary.path().join("closings-said"), "").expect("written");
        for unkept in [unwritable.as_path(), temporary.path()] {
            for _ in 0..2 {
                let (said, why) = unsaid(notes(&["a"]), Some(unkept));
                assert_eq!(said, notes(&["a"]));
                assert!(
                    why.is_some_and(|why| why.contains("said again at its next run")),
                    "{unkept:?}"
                );
            }
        }
        // Why is said once in a run, though the brake's closings and the
        // recovery key's each come to it.
        let once = SaidOnce::default();
        assert_eq!(once.first(None), None);
        assert_eq!(once.first(Some("why".to_owned())), Some("why".to_owned()));
        assert_eq!(once.first(Some("why".to_owned())), None);
    }

    #[test]
    fn a_record_changed_by_hand_is_an_alert_and_refused_where_it_is_written_to() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-brake-")
            .tempdir()
            .expect("a directory");
        let file = project(temporary.path());
        assert_eq!(told(&file, &at(0)), Told::default());
        assert!(
            shown(&file, &at(0))
                .expect("shown")
                .contains("Nothing recorded")
        );
        let mut ledger = atomos_brake::ledger::Ledger::default();
        let ada = administrator("ada");
        let after = manifest("20261202t0000z", std::slice::from_ref(&ada));
        // Two publications: the first's entry is what the second's names.
        for bytes in [&b"x"[..], b"y"] {
            forecast(&ledger, (None, &after, bytes), "ada", &at(0))
                .recorded(&mut ledger, at(0), &Decided::Done)
                .expect("recorded");
        }
        keep(&file, "gw", &ledger).expect("kept");
        let at_gw = records(&file).join("gw.record");
        let text = std::fs::read_to_string(&at_gw).expect("read");
        std::fs::write(&at_gw, text.replacen("ada", "eve", 1)).expect("changed");
        let said = told(&file, &at(1)).alerts;
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].starts_with("gw: "), "{said:?}");
        assert!(said[0].contains("changed by hand"), "{said:?}");
        assert!(shown(&file, &at(1)).expect("shown").contains("ALERT: "));
        let refused = format!("{:#}", record(&file, "gw").expect_err("unread"));
        assert!(
            refused.contains("take it back from the repository"),
            "{refused}"
        );
        // A record that cannot be read at all.
        std::fs::remove_file(&at_gw).expect("removed");
        std::fs::create_dir(&at_gw).expect("a directory in its place");
        assert!(format!("{:#}", record(&file, "gw").expect_err("unread")).contains("reading"));
    }

    #[test]
    fn what_the_versions_kept_hold_back_publish_and_hold_approvals_of_is_shown() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-brake-")
            .tempdir()
            .expect("a directory");
        let file = project(temporary.path());
        assert!(
            shown(&file, &at(0))
                .expect("shown")
                .contains("== What the versions kept hold\nNothing published.\n")
        );
        let key = PrivateKey::generate().expect("a key");
        let ada = Administrator {
            key: key.public().expect("public"),
            ..administrator("ada")
        };
        let gw = super::store_of(&file, "gw", None);
        assert_eq!(
            gw,
            temporary
                .path()
                .join("atomos.project.keys/gw")
                .join(super::store::DIRECTORY)
        );
        std::fs::create_dir_all(&gw).expect("made");
        let signed = manifest("20261202t0000z", std::slice::from_ref(&ada))
            .signed(&key)
            .expect("signed");
        std::fs::write(gw.join(super::PLANNED), &signed).expect("written");
        let statement = atomos_cryptography::digest::content(signed.as_bytes());
        std::fs::write(
            gw.join(atomos_update::source::Request::Approval { statement }.file()),
            "an approval",
        )
        .expect("written");
        std::fs::write(gw.join(super::MANIFEST), "no manifest").expect("written");
        // Held to the owner who signed it, then read; one that does not
        // read is said as an alert, by the check that refused.
        let read = crate::reading::resolution(&file).expect("the project");
        let held = super::held(&file, &read, std::slice::from_ref(&ada));
        assert_eq!(
            held,
            [
                format!(
                    "gw: 20261202t0000z held back, until approved, {}, an approval beside it",
                    atomos_hexadecimal::encode(statement)
                ),
                format!(
                    "gw: ALERT: the version kept as published is not shown: {} does not read: \
                     the manifest is no signed statement of the one form: the statement \
                     carries no signature: nobody vouches for it",
                    gw.join(super::MANIFEST).display()
                ),
            ]
        );
        // The project's file here lists no owner: what nobody it admits
        // signed is said as such.
        let text = shown(&file, &at(0)).expect("shown");
        assert!(
            text.contains(&format!(
                "== What the versions kept hold\ngw: ALERT: the version kept as held back, until \
                 approved is not shown: {} is signed by no owner of the project",
                gw.join(super::PLANNED).display()
            )),
            "{text}"
        );
        // One of another key's directory is not this project's to show.
        let elsewhere = temporary.path().join("elsewhere");
        assert_eq!(
            super::store_of(&file, "gw", Some(&elsewhere)),
            elsewhere.join(super::store::DIRECTORY)
        );
        // A project file that does not read shows nothing.
        std::fs::write(&file, "machines: [").expect("written");
        assert!(shown(&file, &at(0)).is_err());
    }

    #[test]
    fn a_record_that_cannot_be_kept_or_a_manifest_that_cannot_be_read_is_said() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-brake-")
            .tempdir()
            .expect("a directory");
        let file = project(temporary.path());
        let ledger = atomos_brake::ledger::Ledger::default();
        // Where the records go, a file: no directory made.
        std::fs::write(records(&file), "a file").expect("written");
        let refused = format!("{:#}", keep(&file, "gw", &ledger).expect_err("unkept"));
        assert!(refused.starts_with("creating "), "{refused}");
        // Where the record goes, a directory that holds something, which
        // no file is renamed over: nothing written.
        std::fs::remove_file(records(&file)).expect("removed");
        std::fs::create_dir_all(records(&file).join("gw.record/inside")).expect("in its place");
        let refused = format!("{:#}", keep(&file, "gw", &ledger).expect_err("unkept"));
        assert!(refused.starts_with("writing "), "{refused}");
        // A manifest that is none, and one that is no file.
        let gw = temporary.path().join("published/gw");
        std::fs::create_dir_all(gw.join(super::MANIFEST)).expect("a directory in its place");
        let refused = format!(
            "{:#}",
            manifest_in(&gw, super::MANIFEST, &[]).expect_err("unread")
        );
        assert!(refused.starts_with("reading "), "{refused}");
        std::fs::write(gw.join(super::BEFORE), "no manifest").expect("written");
        let refused = format!(
            "{:#}",
            manifest_in(&gw, super::BEFORE, &[]).expect_err("unread")
        );
        assert!(refused.contains("does not read"), "{refused}");
        assert!(refused.contains("carries no signature"), "{refused}");
        assert!(
            manifest_in(&gw, super::PLANNED, &[])
                .expect("read")
                .is_none()
        );
    }

    #[test]
    fn an_administrator_s_own_key_taken_away_is_recorded_as_a_response() {
        let ada = administrator("ada");
        let anna = administrator("anna");
        let before = Declared::administrators(vec![ada.clone(), anna.clone()]);
        let after = manifest("20261202t0000z", std::slice::from_ref(&anna));
        let mut ledger = atomos_brake::ledger::Ledger::default();
        forecast(&ledger, (Some(&before), &after, b"x"), "ada", &at(0))
            .recorded(&mut ledger, at(0), &Decided::Done)
            .expect("recorded");
        let outcomes: Vec<(atomos_brake::class::Class, Outcome)> = ledger
            .entries()
            .iter()
            .filter_map(|entry| entry.acted())
            .map(|acted| (acted.class, acted.outcome.clone()))
            .collect();
        assert!(
            outcomes.contains(&(
                atomos_brake::class::Class::AdministratorRemovals,
                Outcome::Responded
            )),
            "{outcomes:?}"
        );
    }
}

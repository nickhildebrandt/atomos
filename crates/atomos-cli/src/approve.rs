// SPDX-License-Identifier: Apache-2.0

//! `atomos approve` (decision 0097): an approval of what the velocity brake
//! holds -- a publication a machine blocked, or one `atomos publish` held
//! back -- or of what it alerts of -- a publication an owner, whom no count
//! blocks, made past a limit (the owner, 2026-12-24 14:52) -- naming every
//! act it covers. For the last it is the acknowledgement that closes the
//! alert: signed by a second person -- an administrator who is not its
//! signer and whom the signer did not add in the last day, or the recovery
//! key -- never by its signer, and handed to the machine with the next push.
//!
//! What is approved is named by a statement a machine said it blocked, the
//! SHA-256 of a manifest, or by a machine: its publication held back where
//! it has one, its publication pushed otherwise -- each as the versions
//! kept of the machine hold it ([`crate::publish::store`]) -- or by a
//! statement a machine's record holds past a limit and open, kept or
//! replaced since: its acts as the record holds them, which the machine
//! names it by too, held to the administrators of the version in place. Each is counted
//! as the machine counts it, against the manifest published before it --
//! kept beside as `manifest.before`, or held back's the one published -- or
//! the one `--against` names, for a machine that missed versions. The approval
//! names, for each statement, its signer and every act: the class, how many
//! and what. A machine takes it only where it names every act the machine
//! counts itself, so that what was signed is never less than what passes.
//!
//! Every act is shown before anything is signed, and asked for with `yes`
//! where a person is there. A second administrator runs the same command:
//! the approval there is shown as the first signed it, counted again, and
//! co-signed only where it names what this count makes; its reason is the
//! first's. Two signatures where the version a machine runs has several
//! administrators -- one of them neither the signer of the publication nor one
//! the signer added in the last day -- the one's where it has one; and the
//! recovery key's, `--recovery`, on its own: what an administrator added to
//! a project of one needs, and what releases after an intrusion. Each is
//! held to the administrators and the recovery key the version the machine
//! runs declares, as the machine holds it.
//!
//! Once complete, each held-back publication is put in place, the approval
//! beside it already, and the project's record says the acts approved:
//! `atomos publish` pushes it next, and hands the machine's writer the
//! approval where it asks. Nothing waits: an approval is complete the
//! moment its last signature is made.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_brake::approval::{self, Approval, Named, Refusal, Statement};
use atomos_brake::decision::Decided;
use atomos_brake::ledger::Record;
use atomos_output::{Output, Summary};
use atomos_syscall_process::replacement::{Attributes, Existing, Name, moved, replace};
use atomos_update::manifest::{Declared, Signed};
use atomos_update::verifier::Verifier as _;
use atomos_vault::administrator::rights::Right;
use atomos_vault::administrator::{Admitted, Day, PrivateKey, PublicKey};

use crate::brake::{self, Forecast};
use crate::command_line::arguments::ApproveArguments;
use crate::publish::store::{self, BEFORE, MANIFEST, PLANNED};
use crate::{reading, vault};

/// `atomos approve`.
///
/// # Errors
///
/// As [`approved`].
pub(crate) fn command(
    arguments: &ApproveArguments,
    yes: bool,
    output: &Output,
) -> Result<(), Error> {
    let project = reading::found(arguments.config.as_deref())?;
    let today = Day::today();
    let shown = |summary: &Summary| {
        output.summary(summary);
        if yes {
            return Ok(());
        }
        crate::admin::confirmation(
            output.suspended(|| atomos_tui::confirm("Sign this approval?", "yes")),
            "an approval is signed only once a person read its acts: run it on a terminal, or \
             with --yes where they were read"
                .to_owned(),
        )
    };
    let asking =
        vault::Asking::new(yes, &arguments.unlocking).reading(&arguments.recovering.recovery_key);
    // The key that signs -- the recovery key's words or the passphrase of
    // an administrator's -- can be had, before any act is shown (CLI-026).
    asking.before_opening(&[if arguments.recovering.recovery {
        vault::Opening::RecoveryKey
    } else {
        vault::Opening::AdministratorKey
    }])?;
    let approved = approved(&project, arguments, (&asking, today), &shown, output)?;
    output.summary(&approved.summary());
    Ok(())
}

/// A publication to approve.
struct Target {
    /// The machine, by name.
    machine: String,
    /// Where its versions are kept.
    directory: PathBuf,
    /// Where it is.
    held: Held,
    /// The SHA-256 of its manifest.
    statement: [u8; 32],
    /// Its manifest's bytes, as kept, and what they say: none for one the
    /// record holds open and no longer kept.
    publication: Option<(Vec<u8>, Signed)>,
    /// What the version the machine runs declares.
    before: Declared,
}

impl Target {
    /// It as an approval says it: the machine, the statement, and whether
    /// it is held back.
    fn said(&self, statement: [u8; 32]) -> (String, [u8; 32], bool) {
        (self.machine.clone(), statement, self.held == Held::Planned)
    }
}

/// Where a publication to approve is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    /// Held back.
    Planned,
    /// In place: pushed, or to be.
    Published,
    /// Replaced since, and held open by the machine's record: past a limit,
    /// not acknowledged.
    Open([u8; 32]),
}

/// What an approval came to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Approved {
    /// The machines, by name, each with its statement and whether it was
    /// held back.
    pub(crate) machines: Vec<(String, [u8; 32], bool)>,
    /// Why.
    pub(crate) because: String,
    /// Who signed it, in order, `+recovery` for the recovery key.
    pub(crate) signed: Vec<String>,
    /// For each machine not yet approved for, what it still needs.
    pub(crate) needs: Vec<(String, String)>,
    /// The machines whose publication, made past a limit, the approval
    /// acknowledged: its alert closed.
    pub(crate) acknowledged: Vec<String>,
}

impl Approved {
    /// Whether every machine takes it.
    pub(crate) fn complete(&self) -> bool {
        self.needs.is_empty()
    }

    /// It, for a person.
    fn summary(&self) -> Summary {
        let mut summary = Summary::new(if self.complete() {
            "Approved"
        } else {
            "Approval awaiting another signature"
        });
        for (machine, statement, planned) in &self.machines {
            summary.row([
                "Machine".to_owned(),
                format!(
                    "{machine}, {}{}",
                    hex::encode(statement),
                    match (planned, self.complete()) {
                        (true, true) => ", held back and now published",
                        (true, false) => ", held back until complete",
                        (false, _) if self.acknowledged.contains(machine) => {
                            ", past a limit and now acknowledged"
                        }
                        (false, _) => "",
                    }
                ),
            ]);
        }
        summary.row(["Because", &self.because]).row([
            "Signed by",
            &atomos_brake::ledger::signers_said(&self.signed),
        ]);
        for (machine, needs) in &self.needs {
            summary.row(["Needs".to_owned(), format!("{machine}: {needs}")]);
        }
        summary
    }
}

/// What `arguments` names approved on `today` with the key `asking`
/// opens -- an administrator's, or the recovery key -- once `shown` has
/// shown every act and the person said yes: signed or co-signed, written
/// beside each publication, and, complete, each held-back publication put
/// in place and the acts recorded as approved. A word of the recovery
/// key's paper the reader corrected is shown on `output`'s terminal alone.
///
/// # Errors
///
/// Nothing named, a statement or machine of which no version is kept, a
/// publication with nothing to count against, a key the project does not admit or that does
/// not sign today, an approval there that names other acts or another
/// reason or is signed with this key already, one that does not hold, a
/// person who did not say yes, or a file that cannot be written.
pub(crate) fn approved(
    project: &Path,
    arguments: &ApproveArguments,
    (asking, today): (&vault::Asking, Day),
    shown: &dyn Fn(&Summary) -> Result<(), Error>,
    output: &Output,
) -> Result<Approved, Error> {
    let read = crate::admin::read(project)?;
    let name = read.name.value.clone();
    // An approval's signers are owners: a machine verifies its approvals
    // against the owners its image lists alone (decision 0096).
    let administrators = crate::admin::owners(project)?;
    // Checked as the project was read: a recovery key that does not read
    // was refused there.
    let recovery = read
        .recovery
        .as_ref()
        .and_then(|recovery| {
            atomos_config::schema::recovery::read(&project.display().to_string(), recovery).ok()
        })
        .map(|recovery| (recovery.key, recovery.scope));
    let targets = targets(project, &name, arguments)?;
    let now = brake::now();
    let forecasts = forecasts(project, &administrators, &targets, &now)?;
    let statements: Vec<Statement> = forecasts
        .iter()
        .map(|forecast| Statement {
            digest: forecast.statement,
            actor: forecast.signer.clone(),
            acts: forecast.acts.iter().map(Named::of).collect(),
        })
        .collect();
    let there = beside(&targets, &forecasts)?;
    let because = reason(there.as_ref(), arguments.because.as_ref())?;
    if let Some(there) = &there {
        anyhow::ensure!(
            there.approval.statements == statements,
            "the approval there names other acts than these publications make, counted again \
             now: take it away to approve these"
        );
    }
    let asked = (
        targets.as_slice(),
        forecasts.as_slice(),
        statements.as_slice(),
    );
    shown(&proposed(asked, (&because, there.as_ref())))?;
    let (key, held, corrected) = signing_key(
        arguments,
        (
            &read.admitted(&project.display().to_string()),
            recovery.as_ref().map(|(key, scope)| (key, scope.as_str())),
        ),
        (asking, today),
    )?;
    paper_said(corrected.as_ref(), output, shown)?;
    let signed = signature(there, (&name, &because, statements), (&key, &held))?;
    let mut signers = Vec::new();
    let mut needs = Vec::new();
    let mut released = Vec::new();
    for (target, forecast) in targets.iter().zip(&forecasts) {
        let ledger = brake::record(project, &target.machine)?;
        match consented(&signed, (&name, target, forecast), (&ledger, &now), today) {
            Ok(by) => {
                signers.clone_from(&by);
                released.push(by);
            }
            Err(refusal) => {
                let (signed, need) = needed(refusal).with_context(|| {
                    format!(
                        "the approval does not hold for {}, and nothing is written",
                        target.machine
                    )
                })?;
                signers = signed;
                needs.push((target.machine.clone(), need));
            }
        }
    }
    for (target, forecast) in targets.iter().zip(&forecasts) {
        written(&target.directory, forecast.statement, &signed.text())?;
    }
    let acknowledged = needs
        .is_empty()
        .then(|| completed(project, (&targets, &forecasts), released, now))
        .transpose()?
        .unwrap_or_default();
    Ok(Approved {
        machines: targets
            .iter()
            .zip(&forecasts)
            .map(|(target, forecast)| target.said(forecast.statement))
            .collect(),
        because,
        signed: signers,
        needs,
        acknowledged,
    })
}

/// Each of `targets` counted as its machine counts it, against the
/// project's record of it as of `now`, its signer one of `administrators`
/// -- or, where the record holds it past a limit and open, as the record
/// holds it.
///
/// # Errors
///
/// A publication signed by none of them, or a record that does not read.
fn forecasts(
    project: &Path,
    administrators: &[atomos_vault::administrator::Administrator],
    targets: &[Target],
    now: &atomos_brake::clock::Reading,
) -> Result<Vec<Forecast>, Error> {
    let verifier = atomos_update::verifier::Ed25519 { administrators };
    let mut forecasts = Vec::with_capacity(targets.len());
    for target in targets {
        let ledger = brake::record(project, &target.machine)?;
        let open = ledger
            .unacknowledged()
            .iter()
            .any(|acted| acted.statement == target.statement);
        let Some((bytes, publication)) = target.publication.as_ref().filter(|_| !open) else {
            forecasts.push(brake::open(
                &ledger,
                target.statement,
                (&target.before.limits, now),
            ));
            continue;
        };
        let signer = verifier
            .authenticated(
                publication.manifest.statement().as_bytes(),
                &publication.signatures,
            )
            .with_context(|| {
                format!(
                    "the publication to {} is signed by no administrator {} admits",
                    target.machine,
                    project.display()
                )
            })?;
        forecasts.push(brake::forecast(
            &ledger,
            (Some(&target.before), &publication.manifest, bytes),
            &signer.name,
            now,
        ));
    }
    Ok(forecasts)
}

/// Why, as the approval says it: the one `there` gives -- which `given`
/// may repeat, and no other -- or `given`, for a first signature.
///
/// # Errors
///
/// Another reason than the one there, or none at all.
fn reason(there: Option<&approval::Signed>, given: Option<&String>) -> Result<String, Error> {
    match (there, given) {
        (Some(there), Some(because)) => {
            anyhow::ensure!(
                *because == there.approval.because,
                "the approval there says why already -- {:?} -- and a second signature signs \
                 that reason: leave out --because",
                there.approval.because
            );
            Ok(because.clone())
        }
        (Some(there), None) => Ok(there.approval.because.clone()),
        (None, Some(because)) => {
            // Signed as given, and read by every machine at the approval's
            // line of its own: refused here what no reader would take.
            anyhow::ensure!(
                approval::is_reason(because),
                "--because {because:?} is no reason an approval can say: a sentence of at most \
                 {} bytes, with no space around it and no control character -- no line break, \
                 no carriage return",
                approval::LONGEST_REASON
            );
            Ok(because.clone())
        }
        (None, None) => anyhow::bail!(
            "an approval says why: name it with --because, in a sentence every administrator \
             reads"
        ),
    }
}

/// Who signed, and what a machine still needs, where `refusal` is one
/// another signature mends.
///
/// # Errors
///
/// `refusal` itself, where no signature mends it.
fn needed(refusal: Refusal) -> Result<(Vec<String>, String), Refusal> {
    match refusal {
        Refusal::Short { signed, required } => Ok((
            signed,
            format!("{required} signatures of administrators it runs with"),
        )),
        Refusal::Recovery { signed } => Ok((
            signed,
            "the recovery key's signature, `atomos approve --recovery`".to_owned(),
        )),
        Refusal::Unsigned => Ok((
            Vec::new(),
            "a signature of an administrator it runs with, or the recovery key's".to_owned(),
        )),
        Refusal::Uninvolved { signed, actor } => Ok((
            signed,
            format!(
                "a signature of an administrator neither {actor} nor one {actor} added in the \
                 last day"
            ),
        )),
        Refusal::Unacknowledged { signed, actor } => Ok((
            signed,
            format!(
                "a second person's signature: an administrator neither {actor} nor one {actor} \
                 added in the last day, or the recovery key's, `atomos approve --recovery`"
            ),
        )),
        refusal => Err(refusal),
    }
}

/// An approval complete for `targets`: each held back put in place, and
/// each recorded as planned or released by those `released` names, as of
/// `now` -- or, where the project's record holds it executed past a limit
/// and open, as acknowledged by them: the machines whose publication it
/// acknowledged. The machine acknowledges it as its next push hands the
/// approval over, and says why where it does not.
///
/// # Errors
///
/// A file that cannot be written, or a record that does not read.
fn completed(
    project: &Path,
    (targets, forecasts): (&[Target], &[Forecast]),
    released: Vec<Vec<String>>,
    now: atomos_brake::clock::Reading,
) -> Result<Vec<String>, Error> {
    let mut acknowledged = Vec::new();
    for ((target, forecast), by) in targets.iter().zip(forecasts).zip(released) {
        let planned = target.held == Held::Planned;
        if planned {
            published(&target.directory)?;
        }
        let mut ledger = brake::record(project, &target.machine)?;
        if forecast.open {
            ledger
                .append(
                    now,
                    Record::Acknowledged {
                        statement: forecast.statement,
                        by,
                    },
                )
                .context("recording the acknowledgement in the project's record of the brake")?;
            acknowledged.push(target.machine.clone());
        } else {
            let decided = if planned {
                Decided::Planned(by)
            } else {
                Decided::Released(by)
            };
            forecast.recorded(&mut ledger, now, &decided)?;
        }
        brake::keep(project, &target.machine, &ledger)?;
    }
    Ok(acknowledged)
}

/// The publications `arguments` names, of the project `name` whose file is
/// `project`, as the versions kept of each machine hold them -- or, for a
/// statement none is, as a machine's record holds it open -- each with what
/// the machine runs: the statements first, then the machines, each machine
/// once.
///
/// # Errors
///
/// Nothing named, a statement that is none, or that no publication kept
/// is and no record holds open; a machine with nothing to approve; a
/// publication of another project or machine; `--against` or `--keys` for
/// more than one; or one with nothing to count against.
fn targets(project: &Path, name: &str, arguments: &ApproveArguments) -> Result<Vec<Target>, Error> {
    anyhow::ensure!(
        !(arguments.statements.is_empty() && arguments.machines.is_empty()),
        "name what to approve: a statement a machine said it blocked, or --machine for a \
         publication held back"
    );
    let stores = stores(project, arguments)?;
    let store = |machine: &str| {
        stores
            .iter()
            .find(|(name, _)| name == machine)
            .map(|(_, directory)| directory.clone())
            .with_context(|| format!("{machine} is no machine of {}", project.display()))
    };
    let mut found: Vec<(String, Held)> = Vec::new();
    for statement in &arguments.statements {
        found.push(held(project, &stores, statement)?);
    }
    for machine in &arguments.machines {
        let directory = store(machine)?;
        let held = if directory.join(PLANNED).is_file() {
            Held::Planned
        } else {
            Held::Published
        };
        found.push((machine.clone(), held));
    }
    // Each machine once, but for statements open on it, each its own.
    let mut seen: Vec<(String, Held)> = Vec::new();
    found.retain(|(machine, held)| {
        let key = (machine.clone(), *held);
        let new = !seen.contains(&key);
        seen.push(key);
        new
    });
    anyhow::ensure!(
        arguments.against.is_none() || found.len() == 1,
        "--against names what one machine runs, and this approves {}: approve that machine on \
         its own",
        found.len()
    );
    let mut targets = Vec::with_capacity(found.len());
    for (machine, held) in found {
        let directory = store(&machine)?;
        let (statement, publication) = match held {
            Held::Open(statement) => (statement, None),
            Held::Planned | Held::Published => {
                let file = if held == Held::Planned {
                    PLANNED
                } else {
                    MANIFEST
                };
                let (bytes, signed) = brake::manifest_in(&directory, file)?.with_context(|| {
                    format!(
                        "{machine} has no publication kept in {} to approve",
                        directory.display()
                    )
                })?;
                anyhow::ensure!(
                    (
                        signed.manifest.project.as_str(),
                        signed.manifest.machine.as_str()
                    ) == (name, machine.as_str()),
                    "{} is of {} of {}, and is approved only as {machine} of {name}",
                    directory.join(file).display(),
                    signed.manifest.machine,
                    signed.manifest.project
                );
                (
                    atomos_cryptography::digest::content(&bytes),
                    Some((bytes, signed)),
                )
            }
        };
        // One open is held to what the machine runs now, the version in
        // place, as the machine holds its acknowledgement.
        let open = brake::record(project, &machine)?
            .unacknowledged()
            .iter()
            .any(|acted| acted.statement == statement);
        let trusting = if open { Held::Open(statement) } else { held };
        let before = counted_against(
            (&machine, &directory, trusting),
            arguments.against.as_deref(),
        )?;
        targets.push(Target {
            machine,
            directory,
            held,
            statement,
            publication,
            before,
        });
    }
    Ok(targets)
}

/// The machine and place of the publication `statement` names among
/// `stores`: held back or published, or held open by the machine's record
/// in the project whose file is `project`.
///
/// # Errors
///
/// A statement that is none, or that no publication kept is and no record
/// holds open; a manifest or a record that cannot be read.
fn held(
    project: &Path,
    stores: &[(String, PathBuf)],
    statement: &str,
) -> Result<(String, Held), Error> {
    let digest = hex::decode(statement)
        .ok()
        .and_then(|digest| <[u8; 32]>::try_from(digest).ok())
        .with_context(|| {
            format!(
                "{statement:?} is no statement: the SHA-256 of a manifest, 64 hexadecimal \
                 digits, as a machine says it"
            )
        })?;
    if let Some(held) = holding(stores, digest)? {
        return Ok(held);
    }
    let machine = open_in(project, stores, digest)?.with_context(|| {
        format!(
            "no publication kept is {statement}, and no machine's record holds it open: it was \
             replaced since, or published from elsewhere"
        )
    })?;
    Ok((machine, Held::Open(digest)))
}

/// What the publication `held` in `directory`, of `machine`, is counted
/// against: the manifest `against` names, or else the one published before
/// it -- the one in place where it is held back, the one kept before where
/// it is in place -- or, for one the record holds open and replaced since,
/// the one in place, whose administrators the machine holds an
/// acknowledgement to.
///
/// # Errors
///
/// `against` unread, or nothing published before.
fn counted_against(
    (machine, directory, held): (&str, &Path, Held),
    against: Option<&Path>,
) -> Result<Declared, Error> {
    if let Some(against) = against {
        let bytes =
            std::fs::read(against).with_context(|| format!("reading {}", against.display()))?;
        return Ok(atomos_update::manifest::read(&bytes)
            .with_context(|| format!("{} does not read", against.display()))?
            .manifest
            .declared);
    }
    let before = if held == Held::Published {
        BEFORE
    } else {
        MANIFEST
    };
    Ok(brake::manifest_in(directory, before)?
        .with_context(|| {
            format!(
                "nothing was published to {machine} before this publication kept in {}, and its \
                 acts are counted against what the machine runs: name that version's manifest \
                 with --against",
                directory.display()
            )
        })?
        .1
        .manifest
        .declared)
}

/// Each machine `arguments` may name, by name, and where its versions are
/// kept: every machine of the project whose file is `project`, in its keys
/// directory -- or the one `--machine` names, in `--keys`.
///
/// # Errors
///
/// A project file that does not read, or `--keys` for more than one
/// machine.
fn stores(project: &Path, arguments: &ApproveArguments) -> Result<Vec<(String, PathBuf)>, Error> {
    if let Some(keys) = &arguments.keys {
        let [machine] = arguments.machines.as_slice() else {
            anyhow::bail!(
                "--keys names where one machine's versions are kept, and this names {}: approve \
                 that machine on its own",
                arguments.machines.len()
            );
        };
        return Ok(vec![(
            machine.clone(),
            brake::store_of(project, machine, Some(keys)),
        )]);
    }
    Ok(crate::admin::read(project)?
        .machines
        .iter()
        .map(|entry| {
            let machine = entry.name.value.to_string();
            let directory = brake::store_of(project, &machine, None);
            (machine, directory)
        })
        .collect())
}

/// The machine and place among `stores` whose manifest's SHA-256 is
/// `digest`: held back or published.
///
/// # Errors
///
/// A manifest that cannot be read.
fn holding(
    stores: &[(String, PathBuf)],
    digest: [u8; 32],
) -> Result<Option<(String, Held)>, Error> {
    for (machine, directory) in stores {
        for (file, held) in [(PLANNED, Held::Planned), (MANIFEST, Held::Published)] {
            let at = directory.join(file);
            if at.is_file()
                && atomos_cryptography::digest::content(
                    &std::fs::read(&at).with_context(|| format!("reading {}", at.display()))?,
                ) == digest
            {
                return Ok(Some((machine.clone(), held)));
            }
        }
    }
    Ok(None)
}

/// The machine among `stores` whose record, in the project whose file is
/// `project`, holds the statement `digest` executed past a limit and open
/// -- what its alert asks `atomos approve` for, whether or not a version
/// was published since (the security review, finding 2).
///
/// # Errors
///
/// A record that does not read.
fn open_in(
    project: &Path,
    stores: &[(String, PathBuf)],
    digest: [u8; 32],
) -> Result<Option<String>, Error> {
    for (machine, _) in stores {
        let ledger = brake::record(project, machine)?;
        if ledger
            .unacknowledged()
            .iter()
            .any(|acted| acted.statement == digest)
        {
            return Ok(Some(machine.clone()));
        }
    }
    Ok(None)
}

/// The approval beside the first publication, where there is one, held to
/// be the same beside every other.
///
/// # Errors
///
/// One that cannot be read or does not read, or a publication beside which
/// there is another or none.
fn beside(targets: &[Target], forecasts: &[Forecast]) -> Result<Option<approval::Signed>, Error> {
    let mut there: Option<(PathBuf, Vec<u8>)> = None;
    for (target, forecast) in targets.iter().zip(forecasts) {
        let at = target.directory.join(approval_file(forecast.statement));
        let read = match std::fs::read(&at) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error).with_context(|| format!("reading {}", at.display())),
        };
        match (&there, read) {
            (None, Some(bytes)) if target.machine == targets[0].machine => {
                there = Some((at, bytes));
            }
            (None, None) => {}
            (Some((_, first)), Some(bytes)) if *first == bytes => {}
            _ => anyhow::bail!(
                "the approvals beside these publications differ -- {} -- and one approval names \
                 them all: approve the machines apart, or take them away",
                at.display()
            ),
        }
    }
    there
        .map(|(at, bytes)| {
            approval::read(&bytes).with_context(|| format!("{} does not read", at.display()))
        })
        .transpose()
}

/// What is to be signed, for the person to read before: each publication, its
/// signer and every act -- what, how many, and the consent it wants -- each
/// act past a limit, as its forecast judges it -- how many, past which
/// limit, since when -- and that the signature acknowledges it, the reason,
/// and who signed it already (the review of brakeadmins, finding 3).
fn proposed(
    (targets, forecasts, statements): (&[Target], &[Forecast], &[Statement]),
    (because, there): (&str, Option<&approval::Signed>),
) -> Summary {
    let mut summary = Summary::new("To be approved");
    for ((target, forecast), statement) in targets.iter().zip(forecasts).zip(statements) {
        summary.section(match (&target.publication, target.held) {
            (Some((_, signed)), Held::Planned) => {
                format!("{}, {} held back", target.machine, signed.manifest.version)
            }
            (Some((_, signed)), _) => {
                format!("{}, {} published", target.machine, signed.manifest.version)
            }
            (None, _) => format!("{}, past a limit and replaced since", target.machine),
        });
        summary
            .row(["Statement".to_owned(), hex::encode(statement.digest)])
            .row(["Signed by", &statement.actor]);
        for act in &statement.acts {
            summary.row([
                "Act".to_owned(),
                format!("{} {}: {}", act.weight, act.class, act.objects.join(", ")),
            ]);
        }
        for judgement in forecast.exceeded() {
            summary.row(["Past its limit".to_owned(), judgement.passed()]);
            summary.row(["Counted".to_owned(), judgement.to_string()]);
        }
        if forecast.open {
            summary.row([
                "Acknowledges",
                "its alert, open since it was executed past its limit: a second person's \
                 signature closes it",
            ]);
        } else if forecast.exceeded().next().is_some() {
            summary.row([
                "Acknowledges",
                "that it goes past its limit: with a second person's signature it passes \
                 planned, and raises no alert",
            ]);
        }
    }
    summary.section("Approval");
    summary.row(["Because", because]);
    if let Some(there) = there {
        summary.row([
            "Signatures".to_owned(),
            format!("{} already", there.signatures.len()),
        ]);
    }
    summary
}

/// The key `arguments` signs with: the recovery key, typed or read from its
/// file, derived under the scope its block records and held to the
/// project's -- or the administrator's, held to the project's `admitted` as
/// an owner signing on `today` -- with its public half, and the word of the
/// recovery key's paper the reader corrected, where it corrected one.
///
/// # Errors
///
/// No recovery key in the project, or another; a key the project does not
/// admit, or that does not sign today.
fn signing_key(
    arguments: &ApproveArguments,
    (admitted, recovery): (&[Admitted], Option<(&PublicKey, &str)>),
    (asking, today): (&vault::Asking, Day),
) -> Result<(PrivateKey, PublicKey, Option<atomos_recovery::Correction>), Error> {
    if arguments.recovering.recovery {
        let (theirs, scope) = recovery.context(
            "the project has no recovery key: `atomos key create recovery` makes one, while an \
             administrator is there to",
        )?;
        let typed = crate::admin::recovery::typed(asking, (scope, theirs))?;
        return Ok((typed.key.key().clone(), theirs.clone(), typed.corrected));
    }
    let (key, signer) = crate::admin::signing(asking, admitted, (Right::Full, today), || {
        "an approval is signed by an owner of the project, one who holds `full` (decision \
         0096), or by its recovery key with --recovery"
            .to_owned()
    })?;
    Ok((key, signer.key.clone(), None))
}

/// The approval signed with `key`, whose public half is `held`: the one
/// `there` co-signed, or else a first one of the project `name`, saying
/// `because` and naming `statements`.
///
/// # Errors
///
/// An approval there signed with this key already, or a signature that
/// cannot be made.
fn signature(
    there: Option<approval::Signed>,
    (name, because, statements): (&str, &str, Vec<Statement>),
    (key, held): (&PrivateKey, &PublicKey),
) -> Result<approval::Signed, Error> {
    match there {
        Some(mut there) => {
            anyhow::ensure!(
                !there.signed_by(held),
                "the approval there is signed with this key already: four eyes are a second \
                 administrator's"
            );
            there.cosign(key).context("co-signing the approval")?;
            Ok(there)
        }
        None => Approval {
            project: name.to_owned(),
            because: because.to_owned(),
            statements,
        }
        .signed(key)
        .context("signing the approval"),
    }
}

/// The word of the recovery key's paper the reader corrected, where it
/// corrected one: on `output`'s terminal alone (CLI-044), and elsewhere
/// its place, in a summary `shown` shows.
///
/// # Errors
///
/// As `shown`.
fn paper_said(
    corrected: Option<&atomos_recovery::Correction>,
    output: &Output,
    shown: &dyn Fn(&Summary) -> Result<(), Error>,
) -> Result<(), Error> {
    let Some(paper) = corrected
        .and_then(|corrected| crate::admin::recovery::corrected_on_paper(corrected, output))
    else {
        return Ok(());
    };
    let mut summary = Summary::new("Recovery key read");
    summary.row(["Paper", &paper]);
    shown(&summary)
}

/// Who `signed` is signed by, as the machine `target` names counts it --
/// held to the administrators and the recovery key the version it runs
/// declares, and to the consent its acts want -- and, for one open or to
/// be executed past a limit, to a second person's acknowledgement: those
/// it releases or acknowledges with, or why not.
fn consented(
    signed: &approval::Signed,
    (project, target, forecast): (&str, &Target, &Forecast),
    (ledger, now): (&atomos_brake::ledger::Ledger, &atomos_brake::clock::Reading),
    today: Day,
) -> Result<Vec<String>, Refusal> {
    let running = &target.before;
    let approvers = signed.approvers(
        project,
        &running.administrators,
        running.recovery.as_ref(),
        today,
    )?;
    let granted = ledger.granted(&forecast.signer, now);
    if !forecast.open {
        approvers.consent(
            forecast.wants(),
            &forecast.signer,
            running.administrators.len(),
            &granted,
        )?;
    }
    // Open, or to be executed past a limit: a second person's, as the
    // machine asks it (the security review's second pass, finding 1).
    if forecast.open || forecast.exceeded().next().is_some() {
        approvers.acknowledge(&forecast.signer, &granted)?;
    }
    Ok(approvers.recorded())
}

/// The name of the approval of the manifest whose SHA-256 is `statement`,
/// as the machine asks for it.
fn approval_file(statement: [u8; 32]) -> String {
    atomos_update::source::Request::Approval { statement }.file()
}

/// `text`, the approval of the manifest whose SHA-256 is `statement`,
/// written into `directory` whole and durable ([`replace`]), readable by
/// all as every published file is.
///
/// # Errors
///
/// What the file system said.
fn written(directory: &Path, statement: [u8; 32], text: &str) -> Result<(), Error> {
    let at = directory.join(approval_file(statement));
    replace(
        &at,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut file| file.write_all(text.as_bytes()),
    )
    .with_context(|| format!("writing {}", at.display()))
}

/// The publication held back in `directory` put in place: the manifest
/// there kept as the one before, and the held-back one renamed over it, the
/// approval beside it already -- what `atomos publish` pushes next, and
/// hands the writer the approval with.
///
/// # Errors
///
/// What the file system said.
fn published(directory: &Path) -> Result<(), Error> {
    store::kept_before(directory)?;
    let at = directory.join(MANIFEST);
    // Over the manifest published, kept as the one before just now: the
    // held-back one is published, and held back no longer, in one step.
    moved(
        Name::path(&directory.join(PLANNED)),
        Name::path(&at),
        Existing::Replaced,
    )
    .and_then(|()| std::fs::File::open(directory)?.sync_all())
    .with_context(|| format!("putting {} in place", at.display()))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_brake::approval::{Approval, LONGEST_REASON, Named, Refusal, Statement};
    use atomos_brake::class::Class;
    use atomos_brake::clock::Reading;
    use atomos_brake::ledger::{Acted, Ledger, Outcome, Record};
    use atomos_brake::limits::{Limit, Limits, Scope};
    use atomos_vault::administrator::{Administrator, PrivateKey};

    use super::{Held, Target, consented};

    /// Requirement: the owner, 2026-12-24 14:52; REQ-UPDATE-192 -- a
    /// publication that goes past a limit is planned only by a second
    /// person's signature, as the machine asks it: its signer alone, the
    /// one administrator, plans nothing; with the recovery key it is
    /// planned (the security review's second pass, finding 1). Technique:
    /// decision table over who signed. Oracle: the machine's rule
    /// (`atomos_update::braked`).
    #[test]
    fn a_publication_to_go_past_a_limit_is_planned_only_by_a_second_person() {
        let (ada, recovery) = (
            PrivateKey::generate().expect("a key"),
            PrivateKey::generate().expect("a key"),
        );
        let administrator = Administrator {
            name: "ada".to_owned(),
            key: ada.public().expect("public"),
            created: "2026-12-01".parse().expect("a day"),
            expires: "2027-12-01".parse().expect("a day"),
        };
        let mut manifest = crate::brake::tests::manifest("20261204T0000Z", &[administrator]);
        manifest.declared.limits =
            Limits::default().with(Class::Publications, Scope::Actor, Limit { hour: 1, day: 9 });
        manifest.declared.recovery = Some(recovery.public().expect("public"));
        let now = Reading {
            wall: 1_766_000_000_000,
            synchronised: true,
            boot: None,
            tpm: None,
        };
        // One publication this hour already.
        let mut ledger = Ledger::default();
        ledger
            .append(
                now,
                Record::Act(Acted {
                    class: Class::Publications,
                    actor: "ada".to_owned(),
                    weight: 1,
                    objects: vec!["20261203T0000Z".to_owned()],
                    statement: [3; 32],
                    outcome: Outcome::Executed,
                }),
            )
            .expect("appended");
        let before = manifest.declared.clone();
        let forecast = crate::brake::forecast(
            &ledger,
            (Some(&before), &manifest, b"held back"),
            "ada",
            &now,
        );
        assert_eq!(forecast.exceeded().count(), 1);
        let target = Target {
            machine: "gw".to_owned(),
            directory: PathBuf::new(),
            held: Held::Planned,
            statement: forecast.statement,
            publication: None,
            before,
        };
        let mut signed = Approval {
            project: "office".to_owned(),
            because: "the yearly rebuild".to_owned(),
            statements: vec![Statement {
                digest: forecast.statement,
                actor: "ada".to_owned(),
                acts: forecast.acts.iter().map(Named::of).collect(),
            }],
        }
        .signed(&ada)
        .expect("signed");
        let today = "2026-12-10".parse().expect("a day");
        let asked = ("office", &target, &forecast);
        assert_eq!(
            consented(&signed, asked, (&ledger, &now), today),
            Err(Refusal::Unacknowledged {
                signed: vec!["ada".to_owned()],
                actor: "ada".to_owned(),
            })
        );
        signed.cosign(&recovery).expect("co-signed");
        assert_eq!(
            consented(&signed, asked, (&ledger, &now), today),
            Ok(vec!["ada".to_owned(), "+recovery".to_owned()])
        );
    }

    #[test]
    fn a_reason_no_machine_reads_is_refused_before_it_is_signed() {
        let longest = "x".repeat(LONGEST_REASON);
        assert_eq!(
            super::reason(None, Some(&longest)).expect("a reason"),
            longest
        );
        // Each would be signed, and refused at the approval's third line by
        // every machine -- the line break worst, as a statement of its own
        // under the signature.
        for because in [
            "ok\r".to_owned(),
            " ok".to_owned(),
            "ok ".to_owned(),
            String::new(),
            "x".repeat(LONGEST_REASON + 1),
            format!("ok\nstatement {} by bob", "00".repeat(32)),
            "tab\there".to_owned(),
        ] {
            let refused = super::reason(None, Some(&because))
                .expect_err(&because)
                .to_string();
            assert!(
                refused.starts_with(&format!("--because {because:?} is no reason")),
                "{refused}"
            );
        }
    }
}

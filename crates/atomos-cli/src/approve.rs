// SPDX-License-Identifier: Apache-2.0

//! `atomos approve` (decision 0097): an approval of what the velocity brake
//! holds -- a publication a machine blocked, or one `atomos publish` held
//! back -- naming every act it covers.
//!
//! What is approved is named by a statement a machine said it blocked, the
//! SHA-256 of a manifest, or by a machine: its publication held back where
//! it has one, its publication pushed otherwise -- each as the versions
//! kept of the machine hold it ([`crate::publish::store`]). Each is counted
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

use atomos_brake::approval::{self, Approval, Named, Refusal, Statement};
use atomos_brake::decision::Decided;
use atomos_error::{Context as _, Error};
use atomos_output::{Output, Summary};
use atomos_syscall_process::replacement::{
    Attributes, Existing, Name, directory_synced, moved, replace,
};
use atomos_update::manifest::Declared;
use atomos_vault::administrator::rights::Right;
use atomos_vault::administrator::{Administrator, Admitted, Day, PrivateKey, PublicKey};

use crate::brake::{self, Forecast};
use crate::command_line::arguments::ApproveArguments;
use crate::publish::kept;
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
    /// Whether it is held back.
    planned: bool,
    /// Its publication, as kept: held to the owners, then read.
    kept: kept::Publication,
    /// What the version the machine runs declares.
    before: Declared,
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
                    atomos_hexadecimal::encode(statement),
                    match (planned, self.complete()) {
                        (true, true) => ", held back and now published",
                        (true, false) => ", held back until complete",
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
    // Read once for the command (§14b): its name, its owners, its
    // machines.
    let read = crate::admin::read(project)?;
    let name = read.name.value.clone();
    // Checked as the project was read: a recovery key that does not read
    // was refused there.
    let recovery = read
        .recovery
        .as_ref()
        .and_then(|recovery| {
            atomos_config::schema::recovery::read(&project.display().to_string(), recovery).ok()
        })
        .map(|recovery| (recovery.key, recovery.scope));
    let targets = targets((project, &read), &name, arguments)?;
    let now = brake::now();
    let forecasts = forecasts(project, &targets, &now)?;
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
    let named_otherwise = |there: &approval::Signed| there.approval.statements != statements;
    if there.as_ref().is_some_and(named_otherwise) {
        return Err(Error::message(
            "the approval there names other acts than these publications make, counted again \
         now: take it away to approve these",
        ));
    }
    shown(&proposed(&targets, &statements, (&because, there.as_ref())))?;
    let (key, held, corrected) = signing_key(
        arguments,
        (
            &read.admitted(&project.display().to_string()),
            recovery.as_ref().map(|(key, scope)| (key, scope.as_str())),
        ),
        (asking, today),
    )?;
    paper_said(corrected.as_ref(), output, shown)?;
    let signed = match there {
        Some(mut there) => {
            if there.signed_by(&held) {
                return Err(Error::message(
                    "the approval there is signed with this key already: four eyes are a second \
                 administrator's",
                ));
            }
            there.cosign(&key).context("co-signing the approval")?;
            there
        }
        None => Approval {
            project: name.clone(),
            because: because.clone(),
            statements,
        }
        .signed(&key)
        .context("signing the approval")?,
    };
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
    if needs.is_empty() {
        completed(project, (&targets, &forecasts), released, now)?;
    }
    Ok(Approved {
        machines: targets
            .iter()
            .zip(&forecasts)
            .map(|(target, forecast)| (target.machine.clone(), forecast.statement, target.planned))
            .collect(),
        because,
        signed: signers,
        needs,
    })
}

/// Each of `targets` counted as its machine counts it, against the
/// project's record of it as of `now`, by the owner who signed it.
///
/// # Errors
///
/// A record that does not read.
fn forecasts(
    project: &Path,
    targets: &[Target],
    now: &atomos_brake::clock::Reading,
) -> Result<Vec<Forecast>, Error> {
    let mut forecasts = Vec::with_capacity(targets.len());
    for target in targets {
        let ledger = brake::record(project, &target.machine)?;
        forecasts.push(brake::forecast(
            &ledger,
            (
                Some(&target.before),
                &target.kept.manifest,
                &target.kept.bytes,
            ),
            &target.kept.signer,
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
            if *because != there.approval.because {
                return Err(Error::message(format!(
                    "the approval there says why already -- {:?} -- and a second signature signs \
                 that reason: leave out --because",
                    there.approval.because
                )));
            }
            Ok(because.clone())
        }
        (Some(there), None) => Ok(there.approval.because.clone()),
        (None, Some(because)) => {
            // Signed as given, and read by every machine at the approval's
            // line of its own: refused here what no reader would take.
            if !approval::is_reason(because) {
                return Err(Error::message(format!(
                    "--because {because:?} is no reason an approval can say: a sentence of at most \
                 {} bytes, with no space around it and no control character -- no line break, \
                 no carriage return",
                    approval::LONGEST_REASON
                )));
            }
            Ok(because.clone())
        }
        (None, None) => Err(Error::message(
            "an approval says why: name it with --because, in a sentence every administrator \
             reads",
        )),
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
        refusal => Err(refusal),
    }
}

/// An approval complete for `targets`: each held back put in place, and
/// each recorded as planned or released by those `released` names, as of
/// `now`.
///
/// # Errors
///
/// A file that cannot be written, or a record that does not read.
fn completed(
    project: &Path,
    (targets, forecasts): (&[Target], &[Forecast]),
    released: Vec<Vec<String>>,
    now: atomos_brake::clock::Reading,
) -> Result<(), Error> {
    for ((target, forecast), by) in targets.iter().zip(forecasts).zip(released) {
        if target.planned {
            published(&target.directory)?;
        }
        let mut ledger = brake::record(project, &target.machine)?;
        let decided = if target.planned {
            Decided::Planned(by)
        } else {
            Decided::Released(by)
        };
        forecast.recorded(&mut ledger, now, &decided)?;
        brake::keep(project, &target.machine, &ledger)?;
    }
    Ok(())
}

/// The publications `arguments` names, of the project `name` whose file is
/// `project` and which reads as `read`, as the versions kept of each machine hold them, each with
/// what the machine runs: the statements first, then the machines, each
/// machine once. Each publication, and what it is counted against, is held
/// to the project's owners by every key its file names for them
/// ([`crate::admin::signers`]) before a line of it is read (REQ-SIGN-215).
///
/// # Errors
///
/// Nothing named, a statement that is none, or that no publication kept
/// is; a machine with nothing to approve; a publication no owner signed,
/// or of another project or machine; `--against` or `--keys` for more than
/// one; or one with nothing to count against.
fn targets(
    (project, read): (&Path, &atomos_config::project::Project),
    name: &str,
    arguments: &ApproveArguments,
) -> Result<Vec<Target>, Error> {
    if arguments.statements.is_empty() && arguments.machines.is_empty() {
        return Err(Error::message(
            "name what to approve: a statement a machine said it blocked, or --machine for a \
         publication held back",
        ));
    }
    let stores = stores((project, read), arguments)?;
    let store = |machine: &str| {
        stores
            .iter()
            .find(|(name, _)| name == machine)
            .map(|(_, directory)| directory.clone())
            .with_context(|| format!("{machine} is no machine of {}", project.display()))
    };
    let mut found: Vec<(String, &'static str)> = Vec::new();
    for statement in &arguments.statements {
        // atomos writes the statement (`brake`, the updater's `Blocked` and
        // `held back` lines) in lower case, but a person carries it here,
        // copied or typed again: it is read in either case, as `hex` read it
        // before the one codec (decision 0053), so that what was approved
        // yesterday is approved the same way tomorrow.
        let digest = atomos_hexadecimal::decode_either_case::<[u8; 32]>(statement)
            .ok()
            .with_context(|| {
                format!(
                    "{statement:?} is no statement: the SHA-256 of a manifest, 64 hexadecimal \
                     digits, as a machine says it"
                )
            })?;
        let held = holding(&stores, digest)?.with_context(|| {
            format!(
                "no publication kept is {statement}: it was replaced since, or published from \
                 elsewhere"
            )
        })?;
        found.push(held);
    }
    for machine in &arguments.machines {
        let directory = store(machine)?;
        let file = if directory.join(PLANNED).is_file() {
            PLANNED
        } else {
            MANIFEST
        };
        found.push((machine.clone(), file));
    }
    let mut seen: Vec<String> = Vec::new();
    found.retain(|(machine, _)| {
        let new = !seen.contains(machine);
        seen.push(machine.clone());
        new
    });
    if !(arguments.against.is_none() || found.len() == 1) {
        return Err(Error::message(format!(
            "--against names what one machine runs, and this approves {}: approve that machine on \
         its own",
            found.len()
        )));
    }
    let signers = crate::admin::signers(&project.display().to_string(), read);
    let mut targets = Vec::with_capacity(found.len());
    for (machine, file) in found {
        let directory = store(&machine)?;
        let kept = kept::manifest_in(&directory, file, &signers)?.with_context(|| {
            format!(
                "{machine} has no publication kept in {} to approve",
                directory.display()
            )
        })?;
        let manifest = &kept.manifest;
        if (manifest.project.as_str(), manifest.machine.as_str()) != (name, machine.as_str()) {
            return Err(Error::message(format!(
                "{} is of {} of {}, and is approved only as {machine} of {name}",
                directory.join(file).display(),
                manifest.machine,
                manifest.project
            )));
        }
        let before = counted_against(
            (&machine, &directory, file),
            (arguments.against.as_deref(), &signers),
        )?;
        targets.push(Target {
            machine,
            directory,
            planned: file == PLANNED,
            kept,
            before,
        });
    }
    Ok(targets)
}

/// What the publication kept as `file` in `directory`, of `machine`, is
/// counted against: the manifest `against` names, or else the one published
/// before it -- the one in place where it is held back, the one kept
/// before where it is in place -- each held to `signers` before it is read.
///
/// # Errors
///
/// `against` unread, unsigned by any of `signers` or not a manifest, or
/// nothing published before.
fn counted_against(
    (machine, directory, file): (&str, &Path, &str),
    (against, signers): (Option<&Path>, &[Administrator]),
) -> Result<Declared, Error> {
    if let Some(against) = against {
        let bytes =
            std::fs::read(against).with_context(|| format!("reading {}", against.display()))?;
        return Ok(kept::opened(against, bytes, signers)?.manifest.declared);
    }
    let before = if file == PLANNED { MANIFEST } else { BEFORE };
    Ok(kept::manifest_in(directory, before, signers)?
        .with_context(|| {
            format!(
                "nothing was published to {machine} before this publication kept in {}, and its \
                 acts are counted against what the machine runs: name that version's manifest \
                 with --against",
                directory.display()
            )
        })?
        .manifest
        .declared)
}

/// Each machine `arguments` may name, by name, and where its versions are
/// kept: every machine of the project whose file is `project`, `read`, in
/// its keys directory -- or the one `--machine` names, in `--keys`.
///
/// # Errors
///
/// `--keys` for more than one machine.
fn stores(
    (project, read): (&Path, &atomos_config::project::Project),
    arguments: &ApproveArguments,
) -> Result<Vec<(String, PathBuf)>, Error> {
    if let Some(keys) = &arguments.keys {
        let [machine] = arguments.machines.as_slice() else {
            return Err(Error::message(format!(
                "--keys names where one machine's versions are kept, and this names {}: approve \
                 that machine on its own",
                arguments.machines.len()
            )));
        };
        return Ok(vec![(
            machine.clone(),
            brake::store_of(project, machine, Some(keys)),
        )]);
    }
    Ok(read
        .machines
        .iter()
        .map(|entry| {
            let machine = entry.name.value.to_string();
            let directory = brake::store_of(project, &machine, None);
            (machine, directory)
        })
        .collect())
}

/// The machine and file among `stores` whose manifest's SHA-256 is
/// `digest`: held back or published.
///
/// # Errors
///
/// A manifest that cannot be read.
fn holding(
    stores: &[(String, PathBuf)],
    digest: [u8; 32],
) -> Result<Option<(String, &'static str)>, Error> {
    for (machine, directory) in stores {
        for file in [PLANNED, MANIFEST] {
            let at = directory.join(file);
            if at.is_file()
                && atomos_cryptography::digest::content(
                    &std::fs::read(&at).with_context(|| format!("reading {}", at.display()))?,
                ) == digest
            {
                return Ok(Some((machine.clone(), file)));
            }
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
            _ => {
                return Err(Error::message(format!(
                    "the approvals beside these publications differ -- {} -- and one approval names \
                 them all: approve the machines apart, or take them away",
                    at.display()
                )));
            }
        }
    }
    there
        .map(|(at, bytes)| {
            approval::read(&bytes).with_context(|| format!("{} does not read", at.display()))
        })
        .transpose()
}

/// What is to be signed, for the person to read before: each publication, its
/// signer and every act -- what, how many, and the consent it wants -- the
/// reason, and who signed it already.
fn proposed(
    targets: &[Target],
    statements: &[Statement],
    (because, there): (&str, Option<&approval::Signed>),
) -> Summary {
    let mut summary = Summary::new("To be approved");
    for (target, statement) in targets.iter().zip(statements) {
        summary.section(format!(
            "{}, {} {}",
            target.machine,
            target.kept.manifest.version,
            if target.planned {
                "held back"
            } else {
                "published"
            }
        ));
        summary
            .row([
                "Statement".to_owned(),
                atomos_hexadecimal::encode(statement.digest),
            ])
            .row(["Signed by", &statement.actor]);
        for act in &statement.acts {
            summary.row([
                "Act".to_owned(),
                format!(
                    "{}: {}",
                    act.class.counted(act.weight),
                    act.objects.join(", ")
                ),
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
/// declares, and to the consent its acts want: those it releases with, or
/// why not.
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
    approvers.consent(
        forecast.wants(),
        &forecast.signer,
        running.administrators.len(),
        &ledger.granted(&forecast.signer, now),
    )?;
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
    .and_then(|()| directory_synced(Name::path(directory)))
    .with_context(|| format!("putting {} in place", at.display()))
}

#[cfg(test)]
mod tests {
    use atomos_brake::approval::LONGEST_REASON;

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

// SPDX-License-Identifier: Apache-2.0

//! `atomos key`: the key material of a project and of its administrators,
//! one noun for all of it (CLI-003; roadmap M3.43). Each key is named by its
//! kind, and each verb takes the kinds it has an act for and no other
//! ([`Created`], [`Rotated`], [`Retired`]), so that a kind without the act is
//! refused as usage and `--help` lists those it has (CLI-027).
//!
//! - **`create`** makes a key where there is none: the project's recovery
//!   key (Q-384), whose words are shown once and typed back from the paper;
//!   a Secure Boot key set of the project (Q-405, crypto-policy section
//!   3.6), in its keys directory above its machines' own, and a machine's
//!   enrolment record naming it; or a machine's PCR
//!   policy key (decision 0065), which a build never makes, since one made
//!   where the machine's was lost seals nothing an installed machine opens.
//! - **`rotate`** replaces a key by a new one and records the old as
//!   replaced: the recovery key, the administrator's own key (Q-389), and
//!   what the project derives into its vault ([`crate::derived`]); and
//!   moves the rotation of an entry the build makes for a workload one
//!   phase by overlapping generations ([`crate::generations`]).
//! - **`retire`** takes away a key a rotation replaced, once nothing needs
//!   it: the administrator's key before its last renewal, and the SSH host
//!   authority a rotation replaced (decision 0268).
//!
//! The acts themselves are where the keys are kept: the recovery key's in
//! [`crate::admin::recovery`], the administrator's in
//! [`crate::admin::renew`], the SSH host authority's in
//! [`crate::ssh_hosts`], what is derived in [`crate::derived`], and the PCR
//! policy key's and the Secure Boot key set's in [`crate::material`]; what is
//! here is which act a command
//! names, the derived keys chosen by their kind, and the command that makes
//! or records a Secure Boot key set, which a build that finds none names.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_cryptography::policy::SecureBootSet as Set;
use atomos_output::{Output, Summary, Verbatim};

use crate::command_line::arguments::{Created, Keys, RecoveryWriting, Retired, Rotated};
use crate::derived;
use crate::enrolment::Record;
use crate::vault::{self, Asking, Performance};
use crate::{admin, generations, material, reading, ssh_hosts};

/// `atomos key <verb> <key>`: each verb, for the kind it names, in the
/// project `-p/--project` names or the one in the working directory.
///
/// # Errors
///
/// A flag of another kind than the one named, no project, and whatever the
/// act refuses.
pub(crate) fn command(what: &Keys, yes: bool, output: &Output) -> Result<(), Error> {
    match what {
        Keys::Create {
            key,
            project,
            machine,
            keys,
            set,
            firmware,
            writing,
            rehearsal,
        } => {
            let project = reading::found(project.project.as_deref())?;
            let performance = Performance::of(*rehearsal, yes);
            let set_flags = [("--set", set.is_some()), ("--firmware", firmware.is_some())];
            match key {
                Created::Recovery => {
                    alone(
                        "recovery",
                        &[("--machine", machine.is_some()), ("--keys", keys.is_some())],
                    )?;
                    alone("recovery", &set_flags)?;
                    admin::recovery::made(&project, written(writing), &performance, output)
                }
                Created::PcrPolicy => {
                    alone("pcr-policy", &recovery_flags(writing))?;
                    alone("pcr-policy", &set_flags)?;
                    let machine = machine.as_deref().context(
                        "a PCR policy key is a machine's own: name the machine with --machine",
                    )?;
                    pcr_policy(&project, (machine, keys.as_deref()), &performance, output)
                }
                Created::SecureBoot => {
                    alone("secure-boot", &recovery_flags(writing))?;
                    anyhow::ensure!(
                        machine.is_some() || keys.is_none(),
                        "--keys names the keys directory of the machine --machine names, whose \
                         enrolment record it holds: name the machine"
                    );
                    let asked =
                        Record::of(set.unwrap_or(Record::DEFAULT.set), firmware.as_deref())?;
                    secure_boot(
                        &project,
                        (machine.as_deref(), keys.as_deref(), &asked),
                        &performance,
                        output,
                    )
                }
            }
        }
        Keys::Rotate {
            key,
            project,
            of,
            at_once,
            writing,
        } => {
            let asking = Asking::new(yes);
            let project = reading::found(project.project.as_deref())?;
            let derived_flags = [("--of", of.is_some()), ("--at-once", *at_once)];
            match key {
                Rotated::Recovery => {
                    alone("recovery", &derived_flags)?;
                    admin::recovery::rotated(&project, written(writing), &asking, output)
                }
                Rotated::Administrator => {
                    alone("administrator", &derived_flags)?;
                    alone("administrator", &recovery_flags(writing))?;
                    admin::renew::renew(&project, false, &asking, output)
                }
                Rotated::WorkloadSecret => {
                    alone("workload-secret", &recovery_flags(writing))?;
                    alone("workload-secret", &[("--at-once", *at_once)])?;
                    generations::rotated(&project, of.as_deref(), &asking, output)
                }
                derived => {
                    alone(&word(*derived), &recovery_flags(writing))?;
                    if *derived != Rotated::SshHostAuthority {
                        alone(&word(*derived), &[("--at-once", *at_once)])?;
                    }
                    rotated(
                        &project,
                        (*derived, of.as_deref(), *at_once),
                        &asking,
                        output,
                    )
                }
            }
        }
        Keys::Retire { key, project } => {
            let project = reading::found(project.project.as_deref())?;
            match key {
                Retired::Administrator => {
                    admin::renew::renew(&project, true, &Asking::new(yes), output)
                }
                Retired::SshHostAuthority => ssh_hosts::retire(&project, output),
            }
        }
    }
}

/// The flags of a new recovery key's words, each with whether it is given.
fn recovery_flags(writing: &RecoveryWriting) -> [(&'static str, bool); 2] {
    [
        ("--recovery-key-file", writing.recovery_key_file.is_some()),
        ("--blank-sheet-output", writing.blank_sheet_output.is_some()),
    ]
}

/// Where a new recovery key's words go, and its blank sheet.
fn written(writing: &RecoveryWriting) -> (Option<&Path>, Option<&Path>) {
    (
        writing.recovery_key_file.as_deref(),
        writing.blank_sheet_output.as_deref(),
    )
}

/// Refused where a flag of `given` is given that the kind `kind` has no use
/// for: a flag of another kind's, which would be said nowhere.
///
/// # Errors
///
/// The first such flag, named with the kind.
fn alone(kind: &str, given: &[(&str, bool)]) -> Result<(), Error> {
    match given.iter().find(|(_, given)| *given) {
        Some((flag, _)) => anyhow::bail!(
            "{flag} is for another kind of key than {kind}, which has no use for it: leave it out"
        ),
        None => Ok(()),
    }
}

/// The word the command line names `kind` by, `ca-root`: its value as the
/// grammar declares it.
pub(crate) fn word(kind: impl clap::ValueEnum + Copy) -> String {
    clap::ValueEnum::to_possible_value(&kind)
        .map_or_else(String::new, |value| value.get_name().to_owned())
}

/// `atomos key create pcr-policy --machine <machine>`: the PCR policy keys
/// of the project's machine `machine` -- the first and the `ready` phase's
/// -- made in its keys directory, `keys` or the project's directory of its
/// keys, each where it is not there, never over one that is (decision
/// 0065). Rehearsed, every check made and nothing written.
///
/// # Errors
///
/// No such machine, a directory that cannot be trusted, both keys there,
/// or one that cannot be made or kept.
fn pcr_policy(
    project: &Path,
    (machine, keys): (&str, Option<&Path>),
    performance: &Performance,
    output: &Output,
) -> Result<(), Error> {
    let reading::Located { places, .. } = reading::located(Some(project))?;
    let directory = keys_of(places, (machine, keys))?;
    let missing = material::missing_pcr_policy_keys(&directory)?;
    let (noun, images) = pcr_policy_made(&missing);
    let kept: Vec<&str> = material::PCR_POLICY_KEYS
        .into_iter()
        .filter(|file| !missing.contains(file))
        .collect();
    let (title, files) = if performance.rehearsed() {
        (format!("{noun} would be made"), missing)
    } else {
        let route = output.route(format!("Make {machine}'s {noun}"));
        let making = route.add(format!(
            "Make the {noun} missing in {}",
            directory.display()
        ));
        route.plan();
        let made = route.run(making, || material::new_pcr_policy_keys(&directory))?;
        (format!("{noun} made"), made)
    };
    let mut summary = Summary::new(title);
    summary.row(["Machine", machine]);
    for file in files {
        summary.row(["File", &directory.join(file).display().to_string()]);
    }
    for file in kept {
        summary.row([
            "Kept",
            &format!("{}, as it was", directory.join(file).display()),
        ]);
    }
    summary.row(["Images", images]);
    output.summary(&summary);
    Ok(())
}

/// What `atomos key create pcr-policy` says it makes of the machine's PCR
/// policy keys, `missing` -- both, or one alone beside the other kept as it
/// was (decision 0065): the words for them, singular where one is made, and
/// what every image of the machine then signs with it or them.
fn pcr_policy_made(missing: &[&str]) -> (&'static str, &'static str) {
    if let [file] = missing {
        let images = if *file == material::PCR_POLICY_READY_KEY {
            "every image of the machine signs its `ready` phase's PCR policy, a person's, with \
             it from its next build on, and the vault's moment with the first key as before"
        } else {
            "every image of the machine signs the vault's moment's PCR policy with it from its \
             next build on: a machine sealed to another key opens what it sealed by its \
             recovery path once, and seals it again"
        };
        ("PCR policy key", images)
    } else {
        (
            "PCR policy keys",
            "every image of the machine signs its PCR policy with them from its next build on, \
             the first key for the vault's moment and the `ready` phase's for a person's: a \
             machine sealed to another key opens what it sealed by its recovery path once, and \
             seals it again",
        )
    }
}

/// The keys directory of the machine `machine` among the project's
/// `places`: `keys`, or the project's directory of its keys.
///
/// # Errors
///
/// No such machine.
fn keys_of(
    places: Vec<reading::Place>,
    (machine, keys): (&str, Option<&Path>),
) -> Result<PathBuf, Error> {
    // `chosen` refuses a machine the project has not, naming those it has.
    let place = reading::chosen(places, &[machine.to_owned()])?
        .into_iter()
        .next()
        .context("the machine named, and none chosen")?;
    Ok(keys.map_or_else(|| place.keys(), Path::to_path_buf))
}

/// `atomos key create secure-boot`: a Secure Boot key set of the project,
/// in its keys directory above its machines' own -- the one place every
/// build, installation and test of its machines reads it -- named after the
/// project (Q-405, crypto-policy section 3.6), and, with `--machine`, the
/// machine's enrolment record naming it, in the machine's keys directory --
/// `keys`, or the project's directory of its keys:
///
/// - The project's first set, `rsa-4096`, where it has none, as `atomos
///   init` makes it: PK and KEK into the vault, the db key and the three
///   certificates into the project's keys.
/// - A further set, weaker than the first, only for a machine whose
///   firmware does not take the first one's strength, said so as it is
///   made, in its own directory below the project's keys
///   ([`material::further_set`]): one set of each strength, which every
///   machine of that firmware's kind is recorded with.
/// - A set the project holds already is not made again: the machine's
///   record names it.
///
/// A set is never made over a part of one (decision 0063). The project's
/// directory of its keys is first named in the project's `.gitignore`, as
/// `atomos init` names it ([`crate::init::keys_ignored`]). Rehearsed, every
/// check made and nothing written or asked.
///
/// # Errors
///
/// No such machine, a further set without one, a set stronger than the
/// project's first, a directory that cannot be trusted, a part of a set
/// there, a `.gitignore` that cannot be read or written, a vault that
/// cannot be opened or keeps the set already, or a set that cannot be made
/// or kept.
fn secure_boot(
    project: &Path,
    (machine, keys, asked): (Option<&str>, Option<&Path>, &Record),
    performance: &Performance,
    output: &Output,
) -> Result<(), Error> {
    let project_keys = material::beside(project);
    let named = admin::read(project)?.name.value;
    let first = held_set(&project_keys)?;
    let directory = set_directory(&project_keys, first, asked.set)?;
    let further = directory != project_keys;
    let recorded = match machine {
        Some(machine) => {
            let reading::Located { places, .. } = reading::located(Some(project))?;
            Some((machine, keys_of(places, (machine, keys))?))
        }
        None if further => anyhow::bail!(
            "{} is weaker than the project's first Secure Boot key set, and a further set is \
             made only for a machine whose firmware does not take the first one's strength \
             (crypto-policy section 3.6): name the machine with --machine",
            asked.set
        ),
        None if asked.firmware.is_some() => anyhow::bail!(
            "--firmware names the firmware of a machine: name the machine with --machine"
        ),
        None => None,
    };
    let making = material::secure_boot_half(&directory).is_none();
    if making || recorded.is_none() {
        // Where it is made: no copy left in a machine's directory, a
        // directory that can be trusted; where it is there and no machine
        // is to be recorded, nothing to do -- a set is never made over one.
        material::no_secure_boot_key(&directory)?;
    }
    if making {
        // The set's PK and KEK are kept in the vault alone: a project with
        // none is refused, rehearsed or not, naming what makes one.
        vault::existing(project)?;
        if let Performance::Performed(asking) = performance {
            vault::asked_for_opening(project, asking)?;
        }
    } else if matches!(first, Some(Held::Pair(_))) && !further && recorded.is_some() {
        anyhow::bail!(
            "{} holds the project's one Secure Boot db key pair, made before the key sets, \
             which its machines are built with unrecorded, as they were: a machine is recorded \
             with a key set alone (crypto-policy section 3.6)",
            project_keys.display()
        );
    }
    let what = if further {
        format!(
            "a further Secure Boot key set, {}, for {}'s firmware {:?}, which does not take the \
             first set's strength",
            asked.set,
            recorded.as_ref().map_or("", |(machine, _)| machine),
            asked.firmware.as_deref().unwrap_or_default()
        )
    } else {
        format!("the project's first Secure Boot key set, {}", asked.set)
    };
    let ignored = if let Performance::Performed(asking) = performance {
        let route = output.route(format!("Make or record {named}'s Secure Boot key set"));
        let ignoring = making.then(|| {
            route.add(format!(
                "Name {} in the project's .gitignore",
                project_keys.display()
            ))
        });
        let laying = making.then(|| {
            route.add(format!(
                "Make {what}: PK and KEK into the vault, the db key and the certificates into \
                 {}",
                directory.display()
            ))
        });
        let recording = recorded.as_ref().map(|(_, keys)| {
            route.add(format!("Write the enrolment record in {}", keys.display()))
        });
        route.plan();
        let ignored = ignoring
            .map(|step| route.run(step, || crate::init::keys_ignored(project)))
            .transpose()?;
        if let Some(step) = laying {
            route.run(step, || {
                material::secure_boot_made(&directory, (&named, asked.set), |vaulted| {
                    vault::secure_boot_kept(project, asking, vaulted)
                })
            })?;
        }
        if let (Some(step), Some((_, keys))) = (recording, &recorded) {
            route.run(step, || {
                let record = asked.of_the_set_in(&directory)?;
                crate::enrolment::write(keys, &record)
            })?;
        }
        ignored
    } else {
        None
    };
    output.summary(&secure_boot_said(
        (performance.rehearsed(), making),
        (&named, recorded.as_ref(), &what),
        &directory,
        ignored.as_deref(),
    ));
    Ok(())
}

/// What `atomos key create secure-boot` did, or would do where `rehearsed`:
/// made the set `what` of the project `named` in `directory` where
/// `making`, or recorded the machine of `recorded` with it, and the lines
/// it named in the project's `.gitignore`, `ignored`.
fn secure_boot_said(
    (rehearsed, making): (bool, bool),
    (named, recorded, what): (&str, Option<&(&str, PathBuf)>, &str),
    directory: &Path,
    ignored: Option<&[String]>,
) -> Summary {
    let title = match (rehearsed, making) {
        (true, true) => "Secure Boot key set would be made",
        (true, false) => "Secure Boot key set would be recorded",
        (false, true) => "Secure Boot key set made",
        (false, false) => "Secure Boot key set recorded",
    };
    let mut summary = Summary::new(title);
    summary.row(["Project", named]);
    if let Some((machine, _)) = recorded {
        summary.row(["Machine", *machine]);
    }
    summary.row(["Set", what]);
    summary.row([
        "Files",
        &format!(
            "{}, and its certificates {}",
            directory.join(material::SECURE_BOOT_KEY).display(),
            [
                material::SECURE_BOOT_CERTIFICATE,
                material::SECURE_BOOT_PLATFORM_CERTIFICATE,
                material::SECURE_BOOT_KEY_EXCHANGE_CERTIFICATE,
            ]
            .map(|file| directory.join(file).display().to_string())
            .join(", ")
        ),
    ]);
    if let Some((_, keys)) = recorded {
        summary.row([
            "Record",
            &keys.join(crate::enrolment::RECORD).display().to_string(),
        ]);
    }
    if let Some(ignored) = ignored {
        summary.row([
            ".gitignore",
            &if ignored.is_empty() {
                "said it already".to_owned()
            } else {
                ignored.join(", ")
            },
        ]);
    }
    summary.row([
        "Images",
        "every image of a machine signed with the set is signed with its db key from its next \
         build on: a machine whose firmware trusts another db certificate starts it only once \
         this set is enrolled",
    ]);
    summary
}

/// What the project's keys hold as its first Secure Boot key set.
#[derive(Clone, Copy)]
enum Held {
    /// The one pair an atomos before the key sets made, of its strength:
    /// its machines are built with it unrecorded, as they were.
    Pair(Set),
    /// A key set, whole.
    Set(Set),
}

impl Held {
    /// Its strength.
    const fn set(self) -> Set {
        match self {
            Self::Pair(set) | Self::Set(set) => set,
        }
    }
}

/// The first set in `directory`, the project's keys, by its db key's size;
/// none where no file of a set is there.
///
/// # Errors
///
/// A part of a set there, or a db key that cannot be read or is no set's.
fn held_set(directory: &Path) -> Result<Option<Held>, Error> {
    if material::secure_boot_half(directory).is_none() {
        return Ok(None);
    }
    let (key, certificate) = material::secure_boot(directory, String::new)?;
    let signer = atomos_engine::secure_boot::Signer::new(key.expose_secret(), &certificate)
        .with_context(|| format!("the Secure Boot db key in {}", directory.display()))?;
    Ok(Some(match material::secure_boot_enrolled(directory)? {
        Some(_) => Held::Set(signer.set()),
        None => Held::Pair(signer.set()),
    }))
}

/// The directory the set `asked` lies in, of the project whose keys are
/// `project_keys` and whose first set is `first`: the project's keys for
/// its first set, or the first one to be made; a further set's own
/// directory for one weaker than the first.
///
/// # Errors
///
/// A first set to be made of another strength than `rsa-4096`, or a set
/// stronger than the project's first.
fn set_directory(project_keys: &Path, first: Option<Held>, asked: Set) -> Result<PathBuf, Error> {
    match first.map(Held::set) {
        None if asked == Record::DEFAULT.set => Ok(project_keys.to_owned()),
        None => anyhow::bail!(
            "the project has no Secure Boot key set yet, and its first is {}, the strongest, \
             which every firmware is given first: `atomos key create secure-boot` makes it; a \
             weaker set is made beside it only for a machine whose firmware does not take it \
             (crypto-policy section 3.6)",
            Record::DEFAULT.set
        ),
        Some(first) if first == asked => Ok(project_keys.to_owned()),
        // A weaker set: the sets are ordered strongest first.
        Some(first) if asked > first => Ok(material::further_set(project_keys, asked)),
        Some(first) => anyhow::bail!(
            "the project's first Secure Boot key set is {first}, and a further set is made only \
             where a machine's firmware does not take the first one's strength: never {asked}, \
             which is stronger (crypto-policy section 3.6)"
        ),
    }
}

/// What makes the Secure Boot key set a build of `place` signs with, said
/// by the build that finds none in `directory` (Q-405, decision 0063): for
/// a project that has none -- a project begun by no `atomos init`, as every
/// copy of an example is -- or a machine whose record names a further set
/// the project does not hold, the command that makes it, as it is typed:
/// `atomos key create secure-boot`, on `atomos init`'s maker. Where that
/// command would refuse, what it refuses with.
pub(crate) fn secure_boot_made_by(place: &reading::Place, directory: &Path) -> String {
    let Some(project) = place.project() else {
        return "`atomos init` makes them for a project".to_owned();
    };
    let record = crate::enrolment::kept(&place.keys()).ok().flatten();
    let further = directory != place.shared_keys();
    match material::no_secure_boot_key(directory) {
        Ok(()) if further => format!(
            "The machine's enrolment record names a further set the project does not hold: \
             `{}` makes it",
            secure_boot_command(project, record.as_ref().map(|record| (place, record)))
        ),
        Ok(()) => format!(
            "A project's machines are signed by its Secure Boot key sets, the first of which \
             `atomos init` makes, and this one has none: `{}` makes it, as `atomos init` does",
            secure_boot_command(project, None)
        ),
        Err(refused) => atomos_error::said(refused.as_ref()),
    }
}

/// `atomos key create secure-boot` for the project whose file is `project`,
/// as it is typed where that project is named from: `-p` with the project's
/// directory where it is not the working directory; and, for a machine's
/// record, its machine, set and firmware.
fn secure_boot_command(project: &Path, recorded: Option<(&reading::Place, &Record)>) -> String {
    let mut typed = vec![
        "atomos".to_owned(),
        "key".to_owned(),
        "create".to_owned(),
        word(Created::SecureBoot),
    ];
    let directory = crate::program::directory_of(project);
    if directory != Path::new(".") {
        typed.extend(["-p".to_owned(), directory.display().to_string()]);
    }
    if let Some((place, record)) = recorded {
        if let Some(machine) = place.name() {
            typed.extend(["--machine".to_owned(), machine.to_owned()]);
        }
        typed.extend(["--set".to_owned(), record.set.word().to_owned()]);
        if let Some(firmware) = &record.firmware {
            typed.extend(["--firmware".to_owned(), format!("{firmware:?}")]);
        }
    }
    typed.join(" ")
}

/// What `project` derives of `kind`, chosen by `of` where it has several
/// -- each key with the machines that need it.
///
/// # Errors
///
/// A machine of the project that does not read, nothing of the kind, nothing
/// `of` names, or several of the kind and none named.
pub(crate) fn chosen(
    project: &reading::Resolution,
    (kind, of): (Rotated, Option<&str>),
) -> Result<(Vec<derived::Key>, Vec<String>), Error> {
    let mut found: BTreeMap<derived::Key, BTreeSet<String>> = BTreeMap::new();
    for machine in project.machines()? {
        for key in derived::needed(&machine.config) {
            if key.rotated() == Some(kind) {
                found.entry(key).or_default().insert(machine.name.clone());
            }
        }
    }
    let display = project.display();
    let named = word(kind);
    anyhow::ensure!(
        !found.is_empty(),
        "{display} derives no key of the kind {named}: no machine of it needs one"
    );
    let several: BTreeSet<&str> = found.keys().map(|key| key.by.as_str()).collect();
    let chosen: Vec<(derived::Key, BTreeSet<String>)> = if let Some(of) = of {
        let chosen: Vec<_> = found
            .iter()
            .filter(|(key, _)| key.by == of || key.entry == of)
            .map(|(key, machines)| (key.clone(), machines.clone()))
            .collect();
        anyhow::ensure!(
            !chosen.is_empty(),
            "{display} derives no {named} key of {of:?}: it derives one of {}",
            several.iter().copied().collect::<Vec<_>>().join(", ")
        );
        chosen
    } else {
        anyhow::ensure!(
            several.len() == 1,
            "{display} derives {} {named} keys -- of {} -- so --of names which",
            several.len(),
            several.iter().copied().collect::<Vec<_>>().join(", ")
        );
        found.into_iter().collect()
    };
    let machines: BTreeSet<String> = chosen
        .iter()
        .flat_map(|(_, machines)| machines.iter().cloned())
        .collect();
    Ok((
        chosen.into_iter().map(|(key, _)| key).collect(),
        machines.into_iter().collect(),
    ))
}

/// `atomos key rotate <kind>` of what the project derives (round 16, M3.5):
/// the key of `kind` that `of` names, or its one, made anew in place of the
/// one the vault holds, its public part with it -- a link's both ends, the
/// root with the certificates issued under it -- and the machines said that
/// are to be built again: each trusts or carries the old one until it is.
/// For the SSH host authority, the one it replaces is trusted beside it
/// until `atomos key retire ssh-host-authority`, or no longer `at_once`.
///
/// # Errors
///
/// If there is no vault, a machine of the project does not read, the key is
/// not chosen, or the vault or a file cannot be written.
fn rotated(
    project: &Path,
    (kind, of, at_once): (Rotated, Option<&str>, bool),
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    let path: PathBuf = vault::existing(project)?;
    // Read once for the command (§14b): what it derives, and the vault
    // held to that very reading.
    let read = reading::resolution(project)?;
    let (mut keys, machines) = chosen(&read, (kind, of))?;
    // The root before what it issues (Q-485).
    derived::in_issuing_order(&mut keys);
    vault::asked_for_opening(project, asking)?;

    let entries = keys
        .iter()
        .map(|key| key.entry.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let route = output.route(format!("Rotate {entries}"));
    let making = route.add(format!("Make {entries} anew in {}", path.display()));
    route.plan();
    let authority = kind == Rotated::SshHostAuthority;
    let files = route.run(making, || {
        let key = vault::administrator_key(asking)?;
        let mut guard = vault::Guard::taken(project)?;
        let beside = if authority {
            vec![ssh_hosts::previous_kept(project, at_once)?]
        } else {
            Vec::new()
        };
        derived::renewed_with(&read, &mut guard, (&keys, beside), &key)
    })?;

    let mut summary = Summary::new("Rotated");
    summary.row(["Vault", &path.display().to_string()]);
    for (key, file) in keys.iter().zip(&files) {
        summary.section(&key.what);
        summary.row(["Entry", &key.entry]);
        summary.row(["File", &file.display().to_string()]);
    }
    summary.section("Build again");
    summary.row(["Machines", &machines.join(", ")]);
    summary.row([
        "Until then",
        "each trusts or carries the old one; a device or a peer given the public part by hand \
         is given the new one",
    ]);
    if authority {
        summary.section("The SSH host authority");
        summary.line(
            "Run on every administrator's computer, so that its client trusts the new authority:",
        );
        summary.block(&Verbatim::new("atomos ssh trust"));
        if at_once {
            summary.row([
                "Trusted no longer",
                "the one it replaced, by the next build of each machine and by `atomos ssh \
                 trust`: a machine not built again since is refused",
            ]);
        } else {
            summary.line(
                "Once every machine is built again -- until then the one it replaced is trusted \
                 beside it:",
            );
            summary.block(&Verbatim::new("atomos key retire ssh-host-authority"));
        }
    }
    output.summary(&summary);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{pcr_policy_made, secure_boot_command};
    use crate::material::{PCR_POLICY_KEY, PCR_POLICY_KEYS, PCR_POLICY_READY_KEY};

    /// Verifies: REQ-SIGN-81. Technique: partition. Oracle: specification.
    #[test]
    fn a_pcr_policy_key_made_alone_is_said_as_one_and_as_the_one_it_is() {
        // Decision 0065: both made are keys; one made alone is a key, and
        // which one it is -- the `ready` phase's never said as the vault's,
        // nor the vault's as a person's.
        let (noun, images) = pcr_policy_made(&PCR_POLICY_KEYS);
        assert_eq!(noun, "PCR policy keys");
        assert!(
            images.contains("signs its PCR policy with them"),
            "{images}"
        );
        let (noun, images) = pcr_policy_made(&[PCR_POLICY_READY_KEY]);
        assert_eq!(noun, "PCR policy key");
        assert!(
            images.contains("`ready` phase's PCR policy")
                && images.contains("with the first key as before"),
            "{images}"
        );
        let (noun, images) = pcr_policy_made(&[PCR_POLICY_KEY]);
        assert_eq!(noun, "PCR policy key");
        assert!(
            images.contains("vault's moment's PCR policy with it") && !images.contains("`ready`"),
            "{images}"
        );
    }

    #[test]
    fn the_key_set_s_command_names_the_project_only_where_it_is_elsewhere() {
        // The project in the working directory: the command as `atomos key
        // create` takes it there.
        for here in ["atomos.project.yaml", "./atomos.project.yaml"] {
            assert_eq!(
                secure_boot_command(Path::new(here), None),
                "atomos key create secure-boot"
            );
        }
        // A project named by its directory.
        assert_eq!(
            secure_boot_command(Path::new("examples/office/atomos.project.yaml"), None),
            "atomos key create secure-boot -p examples/office"
        );
    }
}

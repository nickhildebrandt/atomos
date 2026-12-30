// SPDX-License-Identifier: Apache-2.0

//! `atomos key`: the key material of a project and of its administrators,
//! one noun for all of it (CLI-003; roadmap M3.43). Each key is named by its
//! kind, and each verb takes the kinds it has an act for and no other
//! ([`Created`], [`Rotated`], [`Retired`]), so that a kind without the act is
//! refused as usage and `--help` lists those it has (CLI-027).
//!
//! - **`create`** makes a key where there is none: the project's recovery
//!   key (Q-384), whose words are shown once and typed back from the paper,
//!   or a machine's PCR policy key (decision 0065), which a build never
//!   makes, since one made where the machine's was lost seals nothing an
//!   installed machine opens.
//! - **`rotate`** replaces a key by a new one and records the old as
//!   replaced: the recovery key, the administrator's own key (Q-389), and
//!   what the project derives into its vault ([`crate::derived`]).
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
//! or records a machine's Secure Boot key set, which a build that finds
//! none names (crypto-policy section 3.6).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_cryptography::policy::SecureBootSet as Set;
use atomos_output::{Output, Summary, Verbatim};

use crate::command_line::arguments::{Created, Keys, RecoveryWriting, Rehearsal, Retired, Rotated};
use crate::derived;
use crate::enrolment::Record;
use crate::vault::{self, Asking};
use crate::{admin, material, reading, ssh_hosts};

/// `atomos key <verb> <key>`: each verb, for the kind it names, in the
/// project `-p/--project` names or the one in the working directory.
///
/// # Errors
///
/// A flag of another kind than the one named, no project, and whatever the
/// act refuses.
pub(crate) fn command(what: &Keys, yes: bool, output: &Output) -> Result<(), Error> {
    let asking = Asking::new(yes);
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
            let set_flags = [("--set", set.is_some()), ("--firmware", firmware.is_some())];
            match key {
                Created::Recovery => {
                    alone(
                        "recovery",
                        &[("--machine", machine.is_some()), ("--keys", keys.is_some())],
                    )?;
                    alone("recovery", &set_flags)?;
                    admin::recovery::made(&project, written(writing), (*rehearsal, &asking), output)
                }
                Created::PcrPolicy => {
                    alone("pcr-policy", &recovery_flags(writing))?;
                    alone("pcr-policy", &set_flags)?;
                    let machine = machine.as_deref().context(
                        "a PCR policy key is a machine's own: name the machine with --machine",
                    )?;
                    pcr_policy(&project, (machine, keys.as_deref()), *rehearsal, output)
                }
                Created::SecureBoot => {
                    alone("secure-boot", &recovery_flags(writing))?;
                    let machine = machine.as_deref().context(
                        "a Secure Boot key set is enrolled on a machine and kept with its keys: \
                         name the machine with --machine",
                    )?;
                    let record =
                        Record::of(set.unwrap_or(Record::DEFAULT.set), firmware.as_deref())?;
                    secure_boot(
                        &project,
                        (machine, keys.as_deref(), &record),
                        (*rehearsal, &asking),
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
                Retired::Administrator => admin::renew::renew(&project, true, &asking, output),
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

/// `atomos key create pcr-policy --machine <machine>`: the PCR policy key of
/// the project's machine `machine` made in its keys directory -- `keys`, or
/// the project's directory of its keys -- where there is none, never over
/// one that is there (decision 0065). Rehearsed, every check made and
/// nothing written.
///
/// # Errors
///
/// No such machine, a directory that cannot be trusted, a key there, or one
/// that cannot be made or kept.
fn pcr_policy(
    project: &Path,
    (machine, keys): (&str, Option<&Path>),
    rehearsal: Rehearsal,
    output: &Output,
) -> Result<(), Error> {
    let reading::Located { places, .. } = reading::located(Some(project))?;
    let directory = keys_of(places, (machine, keys))?;
    let file = directory.join(material::PCR_POLICY_KEY);
    material::no_pcr_policy_key(&directory)?;
    let title = if rehearsal.dry_run {
        "PCR policy key would be made"
    } else {
        let route = output.route(format!("Make {machine}'s PCR policy key"));
        let making = route.add(format!("Make a PCR policy key in {}", directory.display()));
        route.plan();
        route.run(making, || material::new_pcr_policy_key(&directory))?;
        "PCR policy key made"
    };
    let mut summary = Summary::new(title);
    summary.row(["Machine", machine]);
    summary.row(["File", &file.display().to_string()]);
    summary.row([
        "Images",
        "every image of the machine signs its PCR policy with it from its next build on: a \
         machine sealed to another key opens its sealed secrets by its recovery path once, \
         and seals them again",
    ]);
    output.summary(&summary);
    Ok(())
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

/// `atomos key create secure-boot --machine <machine>`: the machine's Secure
/// Boot key set, `record.set`, and its enrolment record `record`, in its keys
/// directory -- `keys`, or the project's directory of its keys
/// (crypto-policy section 3.6):
///
/// - where the directory holds the set already, its record alone is
///   written: the set a machine is recorded with, by the firmware that
///   wanted it;
/// - where it holds another set, refused: a machine changes its set only
///   from keys that hold none, as a set is never made over (decision 0063);
/// - where it holds none and another machine of the project holds the set,
///   refused, naming that machine's keys to copy: a project has one set of
///   each size, made once;
/// - else the set is made on its first use -- PK and KEK into the project's
///   vault, the db key, its certificates and the record here -- named after
///   the project (Q-405); in the project's directory of its keys, that
///   directory is first named in the project's `.gitignore`, as `atomos
///   init` names it ([`crate::init::keys_ignored`]).
///
/// Rehearsed, every check made and nothing written or asked.
///
/// # Errors
///
/// No such machine, a directory that cannot be trusted, another set or a
/// part of one there, the set in another machine's keys, a `.gitignore`
/// that cannot be read or written, a vault that cannot be opened or keeps
/// the set already, or a set that cannot be made or kept.
fn secure_boot(
    project: &Path,
    (machine, keys, record): (&str, Option<&Path>, &Record),
    (rehearsal, asking): (Rehearsal, &Asking),
    output: &Output,
) -> Result<(), Error> {
    let reading::Located { places, .. } = reading::located(Some(project))?;
    let kept = kept_set(&places, record.set);
    let directory = keys_of(places, (machine, keys))?;
    let named = admin::read(project)?.name.value;
    let there = held_set(&directory)?;
    let making = secure_boot_wanted(there, (kept.as_deref(), record.set), &directory)?;
    if making {
        // The set's PK and KEK are kept in the vault alone: a project with
        // none is refused, rehearsed or not, naming what makes one.
        vault::existing(project)?;
        if !rehearsal.dry_run {
            vault::asked_for_opening(project, asking)?;
        }
    }
    let the_project_s = material::beside(project);
    let (title, ignored) = match (rehearsal.dry_run, making) {
        (true, true) => ("Secure Boot key set would be made", None),
        (true, false) => ("Secure Boot key set would be recorded", None),
        (false, false) => {
            let route = output.route(format!("Record {machine}'s Secure Boot key set"));
            let recording = route.add(format!(
                "Write the enrolment record in {}",
                directory.display()
            ));
            route.plan();
            route.run(recording, || crate::enrolment::write(&directory, record))?;
            ("Secure Boot key set recorded", None)
        }
        (false, true) => {
            let route = output.route(format!("Make {machine}'s Secure Boot key set"));
            let ignoring = directory.starts_with(&the_project_s).then(|| {
                route.add(format!(
                    "Name {} in the project's .gitignore",
                    the_project_s.display()
                ))
            });
            let making = route.add(format!(
                "Make the key set {}: PK and KEK into the vault, the db key, the certificates \
                 and the enrolment record into {}",
                record.set,
                directory.display()
            ));
            route.plan();
            let ignored = ignoring
                .map(|step| route.run(step, || crate::init::keys_ignored(project)))
                .transpose()?;
            route.run(making, || {
                material::secure_boot_made(&directory, (&named, record), |vaulted| {
                    vault::secure_boot_kept(project, asking, vaulted)
                })
            })?;
            ("Secure Boot key set made", ignored)
        }
    };
    let mut summary = Summary::new(title);
    summary.row(["Machine", machine]);
    summary.row(["Set", record.set.word()]);
    if let Some(firmware) = &record.firmware {
        summary.row(["Firmware", firmware]);
    }
    summary.row([
        "Files",
        &format!(
            "{}, its certificates {}, and the record {}",
            directory.join(material::SECURE_BOOT_KEY).display(),
            [
                material::SECURE_BOOT_CERTIFICATE,
                material::SECURE_BOOT_PLATFORM_CERTIFICATE,
                material::SECURE_BOOT_KEY_EXCHANGE_CERTIFICATE,
            ]
            .map(|file| directory.join(file).display().to_string())
            .join(", "),
            directory.join(crate::enrolment::RECORD).display()
        ),
    ]);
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
        "every image of the machine is signed with the set's db key from its next build on: a \
         machine whose firmware trusts another db certificate starts it only once this set is \
         enrolled",
    ]);
    output.summary(&summary);
    Ok(())
}

/// The set whose db key is in `directory`, a machine's keys directory, by
/// the key's size; none where no file of a set is there.
///
/// # Errors
///
/// A part of a set there, or a db key that cannot be read or is no set's.
fn held_set(directory: &Path) -> Result<Option<Set>, Error> {
    if material::secure_boot_half(directory).is_none() {
        return Ok(None);
    }
    material::secure_boot_whole(directory)?;
    let (key, certificate) = material::secure_boot(directory, String::new)?;
    let signer = atomos_engine::secure_boot::Signer::new(key.expose_secret(), &certificate)
        .with_context(|| format!("the Secure Boot db key in {}", directory.display()))?;
    Ok(Some(signer.set()))
}

/// The keys directory of a machine among `places` that holds the project's
/// set `set`: the project's one of that size, which every other machine of
/// it enrolled with that set takes a copy of.
fn kept_set(places: &[reading::Place], set: Set) -> Option<PathBuf> {
    places
        .iter()
        .map(reading::Place::keys)
        .find(|keys| matches!(held_set(keys), Ok(Some(held)) if held == set))
}

/// Whether the set `set` is to be made in `directory`, which holds the set
/// `there`, where `kept`, a machine's keys, holds the project's set of that
/// size: false where the directory holds it already and its record alone
/// is written.
///
/// # Errors
///
/// Another set there, a directory that cannot hold a new one, or the set
/// kept in another machine's keys, to be copied rather than made twice.
fn secure_boot_wanted(
    there: Option<Set>,
    (kept, set): (Option<&Path>, Set),
    directory: &Path,
) -> Result<bool, Error> {
    match there {
        Some(there) if there == set => return Ok(false),
        Some(there) => anyhow::bail!(
            "{} holds the Secure Boot key set {there}: a machine changes its set only from keys \
             that hold none, as a set is never made over (decision 0063). Move the set's files \
             -- {} -- out of it first, keeping its enrolment record; the project's {there} set \
             stays in the vault and in the keys of each machine enrolled with it",
            directory.display(),
            material::secure_boot_files_said()
        ),
        None => {}
    }
    material::no_secure_boot_key(directory)?;
    if let Some(kept) = kept {
        anyhow::bail!(
            "{} holds the project's Secure Boot key set {set}, made once and copied to every \
             machine enrolled with it: copy its {} into {}{}",
            kept.display(),
            material::SECURE_BOOT_FILES.join(", "),
            directory.display(),
            if set == Record::DEFAULT.set {
                ""
            } else {
                ", then give this command again, which records the set and its firmware there"
            }
        );
    }
    Ok(true)
}

/// What makes the Secure Boot key set a build of `place` signs with, said by
/// the build that finds none in `directory` (Q-405, decision 0063). For a
/// machine of a project none of whose machines holds its `rsa-4096` set --
/// a project begun by no `atomos init`, as every copy of an example is --
/// the command that makes it, as it is typed: `atomos key create
/// secure-boot`, on `atomos init`'s maker. Where that command would refuse,
/// what it refuses with, the project's set to copy among it.
pub(crate) fn secure_boot_made_by(place: &reading::Place, directory: &Path) -> String {
    let reading::Place::Machine { project, name, .. } = place else {
        return "`atomos init` makes them for a project's first machine".to_owned();
    };
    let set = Record::DEFAULT.set;
    let wanted = reading::located(Some(project.file())).and_then(|located| {
        secure_boot_wanted(
            None,
            (kept_set(&located.places, set).as_deref(), set),
            directory,
        )
    });
    let command = || {
        secure_boot_command(
            project.file(),
            name,
            (directory != place.keys()).then_some(directory),
        )
    };
    match wanted.map(|_| crate::vault::existing(project.file())) {
        Ok(Ok(_)) => format!(
            "A project's machines are signed by its key sets, the first of which `atomos init` \
             makes for its first machine and every other machine of it takes a copy of, and this \
             one has none: `{}` makes it, as `atomos init` does",
            command()
        ),
        Ok(Err(no_vault)) => format!(
            "A project's machines are signed by its key sets, the first of which `atomos init` \
             makes for its first machine, its PK and KEK kept in the project's vault, and this \
             one has neither a set nor a vault: {}; then `{}` makes the set, as `atomos init` \
             does",
            atomos_error::said(no_vault.as_ref()),
            command()
        ),
        Err(refused) => atomos_error::said(refused.as_ref()),
    }
}

/// `atomos key create secure-boot` for the machine `machine` of the project
/// whose file is `project`, as it is typed where that project is named from:
/// `-p` with the project's directory where it is not the working directory,
/// and `--keys` where the machine's keys are kept in `keys` rather than in
/// the project's directory of its keys.
fn secure_boot_command(project: &Path, machine: &str, keys: Option<&Path>) -> String {
    let mut typed = vec![
        "atomos".to_owned(),
        "key".to_owned(),
        "create".to_owned(),
        word(Created::SecureBoot),
        "--machine".to_owned(),
        machine.to_owned(),
    ];
    let directory = crate::program::directory_of(project);
    if directory != Path::new(".") {
        typed.extend(["-p".to_owned(), directory.display().to_string()]);
    }
    if let Some(keys) = keys {
        typed.extend(["--keys".to_owned(), keys.display().to_string()]);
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
        if authority {
            ssh_hosts::replacing(project, at_once)?;
        }
        derived::renewed(&read, &mut guard, &keys, &key)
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

    use super::secure_boot_command;

    #[test]
    fn the_key_set_s_command_names_the_project_and_the_keys_only_where_they_are_elsewhere() {
        // The project in the working directory, its machine's keys the
        // project's: the command as `atomos key create` takes it there.
        for here in ["atomos.project.yaml", "./atomos.project.yaml"] {
            assert_eq!(
                secure_boot_command(Path::new(here), "gw01", None),
                "atomos key create secure-boot --machine gw01"
            );
        }
        // A project named by its directory, and keys kept elsewhere.
        assert_eq!(
            secure_boot_command(
                Path::new("examples/office/atomos.project.yaml"),
                "gw01",
                Some(Path::new("/srv/keys/gw01"))
            ),
            "atomos key create secure-boot --machine gw01 -p examples/office --keys \
             /srv/keys/gw01"
        );
    }
}

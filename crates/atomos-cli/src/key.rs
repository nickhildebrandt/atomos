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
//! policy key's and the Secure Boot db key's in [`crate::material`]; what is
//! here is which act a command
//! names, the derived keys chosen by their kind, and the command that makes
//! the project's db key, which a build that finds none names.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_output::{Output, Summary};

use crate::command_line::arguments::{
    Created, Keys, RecoveryWriting, Rehearsal, Retired, Rotated, Unlocking,
};
use crate::derived;
use crate::vault::{self, Asking, Performance};
use crate::{admin, material, reading, ssh_hosts};

/// `atomos key <verb> <key>`: each verb, for the kind it names, in the
/// project `-p/--project` names or the one in the working directory; the
/// passphrase of the administrator's key typed, or read from the file
/// `--passphrase-file` names (CLI-030), for a kind whose act opens it.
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
            writing,
            rehearsal,
            unlocking,
        } => {
            let project = reading::found(project.project.as_deref())?;
            created(
                *key,
                (&project, machine.as_deref(), keys.as_deref()),
                (writing, *rehearsal),
                (yes, unlocking),
                output,
            )
        }
        Keys::Rotate {
            key,
            project,
            of,
            at_once,
            writing,
            unlocking,
        } => {
            let project = reading::found(project.project.as_deref())?;
            let derived_flags = [("--of", of.is_some()), ("--at-once", *at_once)];
            let asking = Asking::new(yes, unlocking);
            match key {
                Rotated::Recovery => {
                    alone("recovery", &derived_flags)?;
                    admin::recovery::rotated(
                        &project,
                        admin::recovery::written(writing),
                        &asking.reading(&writing.typed_back),
                        output,
                    )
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
        Keys::Retire {
            key,
            project,
            unlocking,
        } => {
            let project = reading::found(project.project.as_deref())?;
            match key {
                Retired::Administrator => {
                    admin::renew::renew(&project, true, &Asking::new(yes, unlocking), output)
                }
                Retired::SshHostAuthority => {
                    alone(
                        "ssh-host-authority",
                        &[("--passphrase-file", unlocking.passphrase_file.is_some())],
                    )?;
                    ssh_hosts::retire(&project, output)
                }
            }
        }
    }
}

/// `atomos key create <key>`, in `project`: the recovery key made, its
/// words written as `writing` says, or a machine's PCR policy key or the
/// project's Secure Boot db key in the machine's keys directory -- which
/// open no administrator's key, and refuse `--passphrase-file`.
fn created(
    key: Created,
    (project, machine, keys): (&Path, Option<&str>, Option<&Path>),
    (writing, rehearsal): (&RecoveryWriting, Rehearsal),
    (yes, unlocking): (bool, &Unlocking),
    output: &Output,
) -> Result<(), Error> {
    let unlocked = [("--passphrase-file", unlocking.passphrase_file.is_some())];
    let sources = vault::Sources::new(yes, unlocking);
    match key {
        Created::Recovery => {
            alone(
                "recovery",
                &[("--machine", machine.is_some()), ("--keys", keys.is_some())],
            )?;
            let performance = Performance::of(rehearsal, sources.reading(&writing.typed_back));
            admin::recovery::made(
                project,
                admin::recovery::written(writing),
                &performance,
                output,
            )
        }
        Created::PcrPolicy => {
            alone("pcr-policy", &recovery_flags(writing))?;
            alone("pcr-policy", &unlocked)?;
            let machine = machine
                .context("a PCR policy key is a machine's own: name the machine with --machine")?;
            pcr_policy(
                project,
                (machine, keys),
                &Performance::of(rehearsal, sources),
                output,
            )
        }
        Created::SecureBootDb => {
            alone("secure-boot-db", &recovery_flags(writing))?;
            alone("secure-boot-db", &unlocked)?;
            let machine = machine.context(
                "a Secure Boot db key is kept with a machine's keys: name the machine with \
                 --machine",
            )?;
            secure_boot_db(
                project,
                (machine, keys),
                &Performance::of(rehearsal, sources),
                output,
            )
        }
    }
}

/// The flags of a new recovery key's words, each with whether it is given.
fn recovery_flags(writing: &RecoveryWriting) -> [(&'static str, bool); 3] {
    [
        (
            "--recovery-key-output",
            writing.recovery_key_output.is_some(),
        ),
        ("--blank-sheet-output", writing.blank_sheet_output.is_some()),
        (
            vault::RECOVERY_KEY_FILE,
            writing.typed_back.recovery_key_file.is_some(),
        ),
    ]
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
    performance: &Performance,
    output: &Output,
) -> Result<(), Error> {
    let reading::Located { places, .. } = reading::located(Some(project))?;
    let directory = keys_of(places, (machine, keys))?;
    let file = directory.join(material::PCR_POLICY_KEY);
    material::no_pcr_policy_key(&directory)?;
    let title = if performance.rehearsed() {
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

/// `atomos key create secure-boot-db --machine <machine>`: the project's
/// Secure Boot db key and its certificate, for a project none of whose
/// machines holds one, made in the keys directory of its machine `machine`
/// -- `keys`, or the project's directory of its keys -- as `atomos init`
/// makes them for the first, named after the project (Q-405); never over a
/// half that is there (decision 0063), and never a second for the project,
/// whose machines all take a copy of its one. In the project's directory of
/// its keys, that directory is first named in the project's `.gitignore`, as
/// `atomos init` names it ([`crate::init::keys_ignored`]). Rehearsed, every
/// check made and nothing written.
///
/// # Errors
///
/// No such machine, a directory that cannot be trusted, a half there or in
/// another machine's keys, a `.gitignore` that cannot be read or written, or
/// a pair that cannot be made or kept.
fn secure_boot_db(
    project: &Path,
    (machine, keys): (&str, Option<&Path>),
    performance: &Performance,
    output: &Output,
) -> Result<(), Error> {
    let reading::Located { places, .. } = reading::located(Some(project))?;
    let kept = kept_secure_boot_db(&places);
    let directory = keys_of(places, (machine, keys))?;
    let named = admin::read(project)?.name.value;
    secure_boot_db_wanted(kept.as_deref(), &directory)?;
    // In the project's directory of its keys, that directory is named in the
    // project's `.gitignore` before the private key is written into it, by
    // `atomos init`'s writer: a copy begun by no `init` says it nowhere yet.
    let the_project_s = material::beside(project);
    let (title, ignored) = if performance.rehearsed() {
        ("Secure Boot db key would be made", None)
    } else {
        let route = output.route(format!("Make {machine}'s Secure Boot db key"));
        let ignoring = directory.starts_with(&the_project_s).then(|| {
            route.add(format!(
                "Name {} in the project's .gitignore",
                the_project_s.display()
            ))
        });
        let making = route.add(format!(
            "Make a Secure Boot db key and its certificate in {}",
            directory.display()
        ));
        route.plan();
        let ignored = ignoring
            .map(|step| route.run(step, || crate::init::keys_ignored(project)))
            .transpose()?;
        route.run(making, || material::new_secure_boot_key(&directory, &named))?;
        ("Secure Boot db key made", ignored)
    };
    let mut summary = Summary::new(title);
    summary.row(["Machine", machine]);
    summary.row([
        "Files",
        &format!(
            "{}, and its certificate {}",
            directory.join(material::SECURE_BOOT_KEY).display(),
            directory.join(material::SECURE_BOOT_CERTIFICATE).display()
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
        "every image of the machine is signed with it from its next build on: a machine \
         whose firmware trusts another db certificate starts it only once this one is \
         enrolled",
    ]);
    output.summary(&summary);
    Ok(())
}

/// The first half of the project's Secure Boot db key pair in the keys
/// directory of one of its machines among `places`, where one holds it:
/// the project's one, which every other machine of it takes a copy of.
fn kept_secure_boot_db(places: &[reading::Place]) -> Option<PathBuf> {
    places
        .iter()
        .find_map(|place| material::secure_boot_half(&place.keys()))
}

/// Refused where the project's Secure Boot db key is not to be made in
/// `directory`: a directory that cannot hold a new one, or a project that
/// has one already, `kept` -- made once and copied, never made a second
/// time (decision 0063).
///
/// # Errors
///
/// As said, the project's pair named to copy.
fn secure_boot_db_wanted(kept: Option<&Path>, directory: &Path) -> Result<(), Error> {
    material::no_secure_boot_key(directory)?;
    if let Some(kept) = kept {
        anyhow::bail!(
            "{} is the project's Secure Boot db key, and a project has one, made once and \
             copied to every machine of it: copy it and its certificate into {}",
            kept.display(),
            directory.display()
        );
    }
    Ok(())
}

/// What makes the Secure Boot db key a build of `place` signs with, said by
/// the build that finds none in `directory` (Q-405, decision 0063). For a
/// machine of a project none of whose machines holds one -- a project begun
/// by no `atomos init`, as every copy of an example is -- the command that
/// makes it, as it is typed: `atomos key create secure-boot-db`, on `atomos
/// init`'s maker. Where that command would refuse, what it refuses with, the
/// project's pair to copy among it.
pub(crate) fn secure_boot_db_made_by(place: &reading::Place, directory: &Path) -> String {
    let reading::Place::Machine { project, name, .. } = place else {
        return "`atomos init` makes them for a project's first machine".to_owned();
    };
    let wanted = reading::located(Some(project)).and_then(|located| {
        secure_boot_db_wanted(kept_secure_boot_db(&located.places).as_deref(), directory)
    });
    match wanted {
        Ok(()) => format!(
            "A project has one db key, which `atomos init` makes for its first machine and every \
             other machine of it takes a copy of, and this one has none: `{}` makes it, as \
             `atomos init` does",
            secure_boot_db_command(
                project,
                name,
                (directory != place.keys()).then_some(directory)
            )
        ),
        Err(refused) => atomos_error::said(refused.as_ref()),
    }
}

/// `atomos key create secure-boot-db` for the machine `machine` of the
/// project whose file is `project`, as it is typed where that project is
/// named from: `-p` with the project's directory where it is not the working
/// directory, and `--keys` where the machine's keys are kept in `keys`
/// rather than in the project's directory of its keys.
fn secure_boot_db_command(project: &Path, machine: &str, keys: Option<&Path>) -> String {
    let mut typed = vec![
        "atomos".to_owned(),
        "key".to_owned(),
        "create".to_owned(),
        word(Created::SecureBootDb),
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

/// What the project whose file is `project` derives of `kind`, chosen by
/// `of` where it has several -- each key with the machines that need it.
///
/// # Errors
///
/// A machine of the project that does not read, nothing of the kind, nothing
/// `of` names, or several of the kind and none named.
pub(crate) fn chosen(
    project: &Path,
    (kind, of): (Rotated, Option<&str>),
) -> Result<(Vec<derived::Key>, Vec<String>), Error> {
    let mut found: BTreeMap<derived::Key, BTreeSet<String>> = BTreeMap::new();
    for (machine, config) in reading::every_machine(project)? {
        for key in derived::needed(&config) {
            if key.rotated() == Some(kind) {
                found.entry(key).or_default().insert(machine.clone());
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
    let (mut keys, machines) = chosen(project, (kind, of))?;
    // The root before what it issues (Q-485).
    derived::in_issuing_order(&mut keys);
    vault::asked_for_opening(asking)?;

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
        derived::renewed(&mut guard, &keys, &key)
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
        summary.row([
            "atomos ssh trust",
            "on every administrator's computer: its client trusts the new authority",
        ]);
        summary.row(if at_once {
            [
                "Trusted no longer",
                "the one it replaced, by the next build of each machine and by `atomos ssh \
                 trust`: a machine not built again since is refused",
            ]
        } else {
            [
                "atomos key retire ssh-host-authority",
                "once every machine is built again: until then the one it replaced is trusted \
                 beside it",
            ]
        });
    }
    output.summary(&summary);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::secure_boot_db_command;

    #[test]
    fn the_db_key_s_command_names_the_project_and_the_keys_only_where_they_are_elsewhere() {
        // The project in the working directory, its machine's keys the
        // project's: the command as `atomos key create` takes it there.
        for here in ["atomos.project.yaml", "./atomos.project.yaml"] {
            assert_eq!(
                secure_boot_db_command(Path::new(here), "gw01", None),
                "atomos key create secure-boot-db --machine gw01"
            );
        }
        // A project named by its directory, and keys kept elsewhere.
        assert_eq!(
            secure_boot_db_command(
                Path::new("examples/office/atomos.project.yaml"),
                "gw01",
                Some(Path::new("/srv/keys/gw01"))
            ),
            "atomos key create secure-boot-db --machine gw01 -p examples/office --keys \
             /srv/keys/gw01"
        );
    }
}

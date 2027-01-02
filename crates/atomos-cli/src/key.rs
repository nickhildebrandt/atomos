// SPDX-License-Identifier: Apache-2.0

//! `atomos key`: the key material of a project and of its administrators,
//! one noun for all of it (CLI-003; roadmap M3.43). Each key is named by its
//! kind, and each verb takes the kinds it has an act for and no other
//! ([`Created`], [`Rotated`], [`Retired`]), so that a kind without the act is
//! refused as usage and `--help` lists those it has (CLI-027).
//!
//! - **`create`** makes a key where there is none: the project's recovery
//!   key (Q-384), whose words are shown once and typed back from the paper;
//!   the project's Secure Boot db key (Q-405), in its keys directory above
//!   its machines' own, for a project that has none; or a machine's PCR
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
//! policy key's and the Secure Boot db key's in [`crate::material`]; what is
//! here is which act a command
//! names, the derived keys chosen by their kind, and the command that makes
//! the project's db key, which a build that finds none names.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use atomos_error::{Context as _, Error};
use atomos_output::{Output, Summary, Verbatim};

use crate::command_line::arguments::{
    Created, Keys, RecoveryWriting, Rehearsal, Retired, Rotated, Unlocking,
};
use crate::derived;
use crate::vault::{self, Asking, Performance};
use crate::{admin, generations, material, reading, ssh_hosts};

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
/// project's Secure Boot db key -- which open no administrator's key, and
/// refuse `--passphrase-file`.
fn created(
    key: Created,
    (project, machine, keys): (&Path, Option<&str>, Option<&Path>),
    (writing, rehearsal): (&RecoveryWriting, Rehearsal),
    (yes, unlocking): (bool, &Unlocking),
    output: &Output,
) -> Result<(), Error> {
    let unlocked = [("--passphrase-file", unlocking.passphrase_file.is_some())];
    let performance = Performance::of(rehearsal, yes, unlocking);
    match key {
        Created::Recovery => {
            alone(
                "recovery",
                &[("--machine", machine.is_some()), ("--keys", keys.is_some())],
            )?;
            admin::recovery::made(
                project,
                admin::recovery::written(writing),
                &performance.reading(&writing.typed_back),
                output,
            )
        }
        Created::PcrPolicy => {
            alone("pcr-policy", &recovery_flags(writing))?;
            alone("pcr-policy", &unlocked)?;
            let machine = machine
                .context("a PCR policy key is a machine's own: name the machine with --machine")?;
            pcr_policy(project, (machine, keys), &performance, output)
        }
        Created::SecureBootDb => {
            alone(
                "secure-boot-db",
                &[("--machine", machine.is_some()), ("--keys", keys.is_some())],
            )?;
            alone("secure-boot-db", &recovery_flags(writing))?;
            alone("secure-boot-db", &unlocked)?;
            secure_boot_db(project, &performance, output)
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
        Some((flag, _)) => Err(Error::message(format!(
            "{flag} is for another kind of key than {kind}, which has no use for it: leave it out"
        ))),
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

/// `atomos key create secure-boot-db`: the project's Secure Boot db key and
/// its certificate, for a project that has none, made in the project's keys
/// directory, above its machines' own -- the one place every build,
/// installation and test of its machines reads them -- as `atomos init`
/// makes them, named after the project (Q-405); never over a half that is
/// there (decision 0063). That directory is first named in the project's
/// `.gitignore`, as `atomos init` names it ([`crate::init::keys_ignored`]).
/// Rehearsed, every check made and nothing written.
///
/// # Errors
///
/// A directory that cannot be trusted, a half there, a `.gitignore` that
/// cannot be read or written, or a pair that cannot be made or kept.
fn secure_boot_db(project: &Path, performance: &Performance, output: &Output) -> Result<(), Error> {
    let directory = material::beside(project);
    let named = admin::read(project)?.name.value;
    material::no_secure_boot_key(&directory)?;
    // The project's directory of its keys is named in the project's
    // `.gitignore` before the private key is written into it, by `atomos
    // init`'s writer: a copy begun by no `init` says it nowhere yet.
    let (title, ignored) = if performance.rehearsed() {
        ("Secure Boot db key would be made", None)
    } else {
        let route = output.route(format!("Make {named}'s Secure Boot db key"));
        let ignoring = route.add(format!(
            "Name {} in the project's .gitignore",
            directory.display()
        ));
        let making = route.add(format!(
            "Make a Secure Boot db key and its certificate in {}",
            directory.display()
        ));
        route.plan();
        let ignored = Some(route.run(ignoring, || crate::init::keys_ignored(project))?);
        route.run(making, || material::new_secure_boot_key(&directory, &named))?;
        ("Secure Boot db key made", ignored)
    };
    let mut summary = Summary::new(title);
    summary.row(["Project", &named]);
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
        "every image of every machine of the project is signed with it from its next build \
         on: a machine whose firmware trusts another db certificate starts it only once this \
         one is enrolled",
    ]);
    output.summary(&summary);
    Ok(())
}

/// What makes the project's Secure Boot db key a build of `place` signs
/// with, said by the build that finds none in the project's keys directory
/// (Q-405, decision 0063). For a project that has none -- a project begun by
/// no `atomos init`, as every copy of an example is -- the command that
/// makes it, as it is typed: `atomos key create secure-boot-db`, on `atomos
/// init`'s maker. Where that command would refuse, what it refuses with.
pub(crate) fn secure_boot_db_made_by(place: &reading::Place) -> String {
    let Some(project) = place.project() else {
        return "`atomos init` makes them for a project".to_owned();
    };
    match material::no_secure_boot_key(&place.shared_keys()) {
        Ok(()) => format!(
            "A project has one db key, for all its machines, which `atomos init` makes, and this \
             one has none: `{}` makes it, as `atomos init` does",
            secure_boot_db_command(project)
        ),
        Err(refused) => atomos_error::said(refused.as_ref()),
    }
}

/// `atomos key create secure-boot-db` for the project whose file is
/// `project`, as it is typed where that project is named from
/// ([`create_command`]).
fn secure_boot_db_command(project: &Path) -> String {
    create_command(project, Created::SecureBootDb, &[])
}

/// `atomos key create pcr-policy --machine <machine>` for the machine
/// `machine` of the project whose file is `project`, as it is typed where
/// that project is named from ([`create_command`]) -- with `--keys` where
/// the machine's keys are kept in `keys`, named by a build's `--keys`:
/// what makes the PCR policy keys a build of it finds none of (decision
/// 0065; [`crate::build::provided`]).
pub(crate) fn pcr_policy_command(project: &Path, machine: &str, keys: Option<&Path>) -> String {
    let mut more = vec!["--machine".to_owned(), machine.to_owned()];
    if let Some(keys) = keys {
        more.extend(["--keys".to_owned(), keys.display().to_string()]);
    }
    create_command(project, Created::PcrPolicy, &more)
}

/// `atomos key create <kind>` of `kind` for the project whose file is
/// `project`, as it is typed where that project is named from: the words
/// `more` after the kind, then `-p` with the project's directory where it
/// is not the working directory.
fn create_command(project: &Path, kind: Created, more: &[String]) -> String {
    let mut typed = vec![
        "atomos".to_owned(),
        "key".to_owned(),
        "create".to_owned(),
        word(kind),
    ];
    typed.extend_from_slice(more);
    let directory = crate::program::directory_of(project);
    if directory != Path::new(".") {
        typed.extend(["-p".to_owned(), directory.display().to_string()]);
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
    if found.is_empty() {
        return Err(Error::message(format!(
            "{display} derives no key of the kind {named}: no machine of it needs one"
        )));
    }
    let several: BTreeSet<&str> = found.keys().map(|key| key.by.as_str()).collect();
    let chosen: Vec<(derived::Key, BTreeSet<String>)> = if let Some(of) = of {
        let chosen: Vec<_> = found
            .iter()
            .filter(|(key, _)| key.by == of || key.entry == of)
            .map(|(key, machines)| (key.clone(), machines.clone()))
            .collect();
        if chosen.is_empty() {
            return Err(Error::message(format!(
                "{display} derives no {named} key of {of:?}: it derives one of {}",
                several.iter().copied().collect::<Vec<_>>().join(", ")
            )));
        }
        chosen
    } else {
        if several.len() != 1 {
            return Err(Error::message(format!(
                "{display} derives {} {named} keys -- of {} -- so --of names which",
                several.len(),
                several.iter().copied().collect::<Vec<_>>().join(", ")
            )));
        }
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

    use super::{pcr_policy_made, secure_boot_db_command};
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
    fn the_db_key_s_command_names_the_project_only_where_it_is_elsewhere() {
        // The project in the working directory: the command as `atomos key
        // create` takes it there.
        for here in ["atomos.project.yaml", "./atomos.project.yaml"] {
            assert_eq!(
                secure_boot_db_command(Path::new(here)),
                "atomos key create secure-boot-db"
            );
        }
        // A project named by its directory.
        assert_eq!(
            secure_boot_db_command(Path::new("examples/office/atomos.project.yaml")),
            "atomos key create secure-boot-db -p examples/office"
        );
    }
}

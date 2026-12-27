// SPDX-License-Identifier: Apache-2.0

//! `atomos key <verb>`: the key material of the project's machines (Q-501,
//! roadmap M3.43), of which `create` of the Secure Boot db key is built.
//!
//! `atomos init` makes a project's first machine its db key and
//! certificate; a project copied from an example, or begun any other way,
//! has none, and no build of it is signed without one (Q-405, decision
//! 0063). `atomos key create secure-boot-db --machine <machine>` makes the
//! pair as init makes it, by the same function
//! ([`crate::material::secure_boot_made`]): RSA-2048, as UEFI obliges
//! firmware to verify and the owner released for Secure Boot alone (Nick,
//! 2026-12-25 09:25), the certificate self-signed and named after the
//! project, in the machine's own keys directory, made for the operator
//! alone, with the keys directory named in the project's `.gitignore` as
//! init names it. A key that is there is never written over (CLI-013): a
//! machine whose firmware enrolled it would refuse every image signed by
//! another.

use std::path::{Path, PathBuf};

use anyhow::Error;
use atomos_output::{Output, Summary};

use crate::command_line::arguments::{KeyCreateArguments, KeyName, Keys};
use crate::material::{SECURE_BOOT_CERTIFICATE, SECURE_BOOT_KEY};
use crate::reading::{self, Place};

/// `atomos key <verb>`, as the command line asks it.
///
/// # Errors
///
/// As the verb's.
pub(crate) fn command(what: &Keys, output: &Output) -> Result<(), Error> {
    let Keys::Create(arguments) = what;
    create(arguments, output)
}

/// Where `atomos key create` makes a machine's key: the machine's keys
/// directory, the project's keys directory above it, the project's
/// directory whose `.gitignore` names the latter, and the project's name.
struct Destination {
    /// The machine's own keys, `atomos.project.keys/<machine>/`.
    machine: PathBuf,
    /// The project's keys, `atomos.project.keys/`.
    project_keys: PathBuf,
    /// The project's directory.
    directory: PathBuf,
    /// The project's name, which the certificate is named after.
    project: String,
}

/// `atomos key create <NAME> --machine <machine>`: the key made where the
/// machine has none, or, with `--dry-run`, what would be made said.
///
/// # Errors
///
/// No project there, or no machine of it by that name; a key the machine
/// has already, or half of one; a directory or a file that cannot be made
/// or written, or a key OpenSSL could not make.
fn create(arguments: &KeyCreateArguments, output: &Output) -> Result<(), Error> {
    let KeyCreateArguments {
        name: KeyName::SecureBootDb,
        machine,
        project,
        dry_run,
    } = arguments;
    let places = reading::places(project.project.as_deref())?;
    let destination = destination(&crate::coverage::chosen(
        places,
        std::slice::from_ref(machine),
    )?)?;
    let keys = &destination.machine;
    refused_where_there(keys, machine)?;
    let making = format!(
        "Make the Secure Boot db key and its certificate in {}",
        keys.display()
    );
    if *dry_run {
        let mut summary = Summary::new("Key to be made, nothing changed");
        summary.row(["Key", "secure-boot-db"]);
        summary.row(["Machine", machine.as_str()]);
        summary.row([
            "Would",
            &format!(
                "{} ({SECURE_BOOT_KEY}, {SECURE_BOOT_CERTIFICATE})",
                lowered(&making)
            ),
        ]);
        output.summary(&summary);
        return Ok(());
    }
    let route = output.route(format!("Create secure-boot-db of {machine}"));
    route.step(
        format!("Make the keys directory {}", keys.display()),
        || {
            crate::material::keys_directory(&destination.project_keys)?;
            crate::material::keys_directory(keys)
        },
    )?;
    let made = route.step(making, || {
        crate::material::secure_boot_made(keys, &destination.project)
    })?;
    anyhow::ensure!(made, already(keys, machine));
    let ignored = crate::init::ignored(
        &destination.directory,
        &[format!(
            "/{}/",
            crate::init::file_name(&destination.project_keys)
        )],
    )?;
    route.plan();
    let mut summary = Summary::new("Key created");
    summary.row(["Key", "secure-boot-db"]);
    summary.row(["Machine", machine.as_str()]);
    summary.row([
        "Made",
        &format!(
            "{SECURE_BOOT_KEY} and {SECURE_BOOT_CERTIFICATE} in {}",
            keys.display()
        ),
    ]);
    summary.row([
        "Certificate",
        &format!(
            "atomos {} db, RSA-2048, self-signed, with no expiry of its own",
            destination.project
        ),
    ]);
    summary.row([
        ".gitignore",
        &if ignored.is_empty() {
            "said it already".to_owned()
        } else {
            ignored.join(", ")
        },
    ]);
    output.summary(&summary);
    Ok(())
}

/// `said` with its first letter lower-cased: a step's name in a sentence.
fn lowered(said: &str) -> String {
    let mut letters = said.chars();
    letters.next().map_or_else(String::new, |first| {
        first.to_lowercase().chain(letters).collect()
    })
}

/// Where the key of the one machine of `places` is made.
///
/// # Errors
///
/// A place that is no machine of a project, or a project file that does
/// not read.
fn destination(places: &[Place]) -> Result<Destination, Error> {
    let [place @ Place::Machine { project, .. }] = places else {
        anyhow::bail!("a key is a machine's of a project: name the machine with --machine");
    };
    let display = project.display().to_string();
    let source = std::fs::read_to_string(project)
        .map_err(|error| anyhow::anyhow!("reading {display}: {}", atomos_error::said(&error)))?;
    let (read, _) = reading::project_read(project, &display, &source)?;
    Ok(Destination {
        machine: place.keys(),
        project_keys: place.shared_keys(),
        directory: crate::program::directory_of(project).to_owned(),
        project: read.name.value,
    })
}

/// Refused where the machine has a db key already, both halves: `create`
/// of one there is refused, never taken as making it again (CLI-013).
/// Half of one is [`crate::material::secure_boot_made`]'s to refuse.
///
/// # Errors
///
/// Both halves there.
fn refused_where_there(keys: &Path, machine: &str) -> Result<(), Error> {
    let there = |file: &str| std::fs::symlink_metadata(keys.join(file)).is_ok();
    let both = there(SECURE_BOOT_KEY) && there(SECURE_BOOT_CERTIFICATE);
    anyhow::ensure!(!both, already(keys, machine));
    Ok(())
}

/// The refusal of a key the machine has: before the key is made, and after
/// it where another command made one there meanwhile, which is kept.
fn already(keys: &Path, machine: &str) -> Error {
    anyhow::anyhow!(
        "{machine} has a Secure Boot db key already, in {}: `create` makes one where none is, \
         and never writes over one -- a machine whose firmware enrolled it would refuse every \
         image signed by another",
        keys.display()
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{destination, lowered, refused_where_there};
    use crate::reading::Place;

    #[test]
    fn a_step_s_name_is_said_in_a_sentence_from_a_lower_case_letter() {
        // Technique: example, and the empty boundary.
        assert_eq!(lowered("Make the key"), "make the key");
        assert_eq!(lowered(""), "");
    }

    #[test]
    fn a_key_is_made_for_one_machine_of_a_project_and_for_nothing_else() {
        // Technique: the empty boundary of the places chosen. Oracle: a key
        // is a machine's, in its own keys directory (Q-405).
        let said = destination(&[]).err().map(|error| error.to_string());
        assert_eq!(
            said.as_deref(),
            Some("a key is a machine's of a project: name the machine with --machine")
        );
    }

    #[test]
    fn a_project_file_gone_since_it_was_read_is_said_by_its_path() {
        // Technique: fault injection: the project's file taken away between
        // the places read and the name read. Oracle: the error names the
        // file it could not read (C-ERROR-7).
        let gone = Path::new("/nonexistent/atomos.project.yaml");
        let said = destination(&[Place::Machine {
            project: gone.to_owned(),
            name: "gw01".to_owned(),
            file: Path::new("/nonexistent/gw01.atomos.yaml").to_owned(),
        }])
        .err()
        .map(|error| error.to_string());
        assert!(
            said.as_deref()
                .is_some_and(|said| said.starts_with("reading /nonexistent/atomos.project.yaml: ")),
            "{said:?}"
        );
    }

    #[test]
    fn a_key_the_machine_has_is_refused_and_none_or_half_of_one_is_not_refused_here() {
        // Technique: decision table over the two halves. Oracle: CLI-013,
        // and the half left to `secure_boot_made`'s own refusal.
        let directory = tempfile::Builder::new()
            .prefix("atomos-key-create-")
            .tempdir()
            .expect("a directory of the test's own");
        let keys = directory.path();
        let write = |file: &str| std::fs::write(keys.join(file), "x").expect("written");
        assert!(refused_where_there(keys, "gw01").is_ok(), "none");
        write("secure-boot-db.key");
        assert!(refused_where_there(keys, "gw01").is_ok(), "half");
        write("secure-boot-db.crt");
        let said = refused_where_there(keys, "gw01")
            .expect_err("both")
            .to_string();
        assert_eq!(
            said,
            format!(
                "gw01 has a Secure Boot db key already, in {}: `create` makes one where none \
                 is, and never writes over one -- a machine whose firmware enrolled it would \
                 refuse every image signed by another",
                keys.display()
            )
        );
        assert!(refused_where_there(Path::new("/nonexistent/keys"), "gw01").is_ok());
    }
}

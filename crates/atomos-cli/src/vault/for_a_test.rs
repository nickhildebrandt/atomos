// SPDX-License-Identifier: Apache-2.0

//! What a test opens of the vault an image was built with (Q-170): the
//! vault named for the image -- a machine's own in a file of its own, or as
//! its build wrote it, opened by its passphrase, asked by the vault it
//! opens; or the project's, from which the administrator's key opens the
//! machine's own as a build opens it (realuse-r17-4) -- and the copy of it
//! a test opens in its place, sealed under a passphrase of the run's own.

use std::path::{Path, PathBuf};

use atomos_error::{Context as _, Error};
use atomos_output::Output;
use atomos_secret::SecretBox;
use atomos_vault::compartment::Compartment;
use atomos_vault::{Vault, project};

use super::{
    Asking, MACHINE_PASSPHRASE, Opening, at_a_file, beside, kept_opened, kept_where_witnessed,
    read_vault,
};

/// The vault an image was built with, which its test opens a copy of
/// (Q-170): a file named -- an image's vault, `--vault`, or the one beside
/// its configuration -- or, for a machine of a project, the vault of its own
/// its build made from the project's and the image carries, as it is
/// written.
#[derive(Debug, Clone, Copy)]
pub(crate) enum BuiltWith<'a> {
    /// The vault in this file.
    File(&'a Path),
    /// A machine's own vault, as its image carries it.
    Written(&'a str),
}

impl<'a> BuiltWith<'a> {
    /// The vault a test that follows a build opens a copy of, and the
    /// passphrase that opens it where the test need not ask for one: the
    /// machine's own vault the build `carried`, by the passphrase the build
    /// had; or, where it carried none, the vault `beside` the
    /// configuration, whose passphrase is asked for.
    pub(crate) fn after_a_build(
        carried: Option<&'a (String, SecretBox<str>)>,
        beside: &'a Path,
    ) -> (Self, Option<&'a SecretBox<str>>) {
        match carried {
            Some((own, passphrase)) => (Self::Written(own), Some(passphrase)),
            None => (Self::File(beside), None),
        }
    }
}

/// What a test opens of the vault an image was built with: the vault, the
/// passphrase it opens with where the caller has it -- the build's, of a
/// machine it built -- the keys directory named for the image (`--keys`),
/// whose machine's vault a project's vault keeps, and the machine the image
/// says it is (its `IMAGE_ID`), where it says one, which that keys
/// directory is held to.
pub(crate) type ForATest<'a> = (
    BuiltWith<'a>,
    Option<&'a SecretBox<str>>,
    Option<&'a Path>,
    Option<&'a str>,
);

/// The copy of the vault a test opens in place of the one an image was
/// built with (Q-170): the vault opened as [`as_written`] opens it and
/// sealed under a passphrase of the run's own, which is answered with it,
/// and the vault itself, open, for what the test stands in for to read its
/// own secret from: a provider's password. The vault is neither changed nor
/// handed to anything.
///
/// # Errors
///
/// As [`as_written`], or randomness the machine cannot produce.
pub(crate) fn shadow(
    of: ForATest<'_>,
    asking: &Asking,
    output: &Output,
) -> Result<(String, SecretBox<str>, Vault), Error> {
    let (_, _, vault) = as_written(of, asking, output)?;
    let run = atomos_vault::random_passphrase().context("a passphrase for the test's copy")?;
    let written = vault
        .under(&run)
        .and_then(|copy| copy.written())
        .context("sealing the test's copy of the vault")?;
    Ok((written, run, vault))
}

/// The vault an image was built with as it is written, the passphrase it
/// opens with, and the vault, opened from that very text: what a test hands
/// an image fitted for a test already, which carries the vault it was built
/// with itself, and what [`shadow`] copies.
///
/// - The vault of the project the image's machine is of, the one a build of
///   it opened (`--vault atomos.project.vault`): the machine's vault and its
///   passphrase as its compartment keeps them, opened with the
///   administrator's key as the build opens them ([`kept_for_a_test`]) --
///   nobody is asked the machine's passphrase, which the build made and
///   nobody was told (realuse-r17-4).
/// - A machine's vault in a file of its own -- as `atomos vault show
///   <project> machines/<machine>/vault --reveal` prints it: opened by
///   `opened`, or by its passphrase, asked for by the file's name.
/// - A machine's vault as its build wrote it: by `opened`, the build's, or
///   by its passphrase, asked for as the machine's own vault's.
///
/// What is asked is typed, or read from the file `--vault-passphrase-file`
/// names ([`Asking::vault_passphrase_kept`]). The vault is
/// neither changed nor handed to anything.
///
/// # Errors
///
/// A vault that cannot be read or opened with what was given, or as
/// [`kept_for_a_test`].
pub(crate) fn as_written(
    (built_with, opened, keys, image): ForATest<'_>,
    asking: &Asking,
    output: &Output,
) -> Result<(String, SecretBox<str>, Vault), Error> {
    let (written, what) = match built_with {
        BuiltWith::File(path) => {
            let written = read_vault(path)?;
            // A project's vault by what its first line says it is, read
            // whole or refused as one.
            if written.starts_with(project::MAGIC) {
                return kept_for_a_test((path, &written), (keys, image), asking, output);
            }
            (written, at_a_file(path))
        }
        BuiltWith::Written(written) => (written.to_owned(), "the machine's own vault".to_owned()),
    };
    let passphrase = if let Some(passphrase) = opened {
        SecretBox::new(Box::from(passphrase.expose_secret()))
    } else {
        asking.vault_passphrase_kept(&what)?
    };
    let vault = Vault::open(&written, &passphrase).with_context(|| format!("opening {what}"))?;
    Ok((written, passphrase, vault))
}

/// What a test opens the vault `named` for its image (`--vault`) by, said
/// before its first step ([`super::Sources::before_opening`]): a project's vault,
/// by what its first line says, by the administrator's key, with which the
/// machine's own is opened from it ([`as_written`]); any other -- one that
/// cannot be read too, which its opening then says -- by its own
/// passphrase.
pub(crate) fn opening_for_a_test(named: &Path) -> Opening {
    if read_vault(named).is_ok_and(|written| written.starts_with(project::MAGIC)) {
        Opening::AdministratorKey
    } else {
        Opening::CopiedVault
    }
}

/// What is said where a test opens a machine's passphrase from the
/// project's vault, `name` the machine and `compartment` its compartment:
/// which secret the administrator's key opens, by the name the project's
/// vault keeps it under, before the key's own passphrase is asked.
pub(super) fn opened_for_a_test(name: &str, compartment: &Compartment) -> String {
    format!(
        "{name}'s vault passphrase (kept in the project's vault as \
         {compartment}/{MACHINE_PASSPHRASE}): opened with your key"
    )
}

/// The vault of the machine whose keys directory is `keys`, as the
/// compartment of the project's vault at `vault`, which reads `written`,
/// keeps it, with the passphrase it opens with, as a build opens them
/// ([`kept_opened`]): the administrator's key the one thing asked, the
/// secret it opens said first ([`opened_for_a_test`]). The project is the
/// one whose file is beside the vault; the machine the one the keys
/// directory in its keys directory is named for, as a build lays them out,
/// and the one the image says it is, `image`, where it says one: never
/// another machine's vault handed to it. Whether the vault keeps the
/// machine's compartment at all is read from its names, in the clear
/// (decision 0012), before anything is asked.
///
/// # Errors
///
/// A vault under another name than its project keeps it by, or with no
/// project's file beside it; no keys directory named, one that is no
/// machine's of the project, or another machine's than the image's; a
/// compartment gone that a build here kept, or none, the configuration's
/// route named; and as [`kept_opened`].
fn kept_for_a_test(
    (vault, written): (&Path, &str),
    (keys, image): (Option<&Path>, Option<&str>),
    asking: &Asking,
    output: &Output,
) -> Result<(String, SecretBox<str>, Vault), Error> {
    let file = vault.with_file_name(atomos_config::project::FILE);
    let named = beside(&file);
    if named != vault {
        return Err(Error::message(format!(
            "{} is a project's vault, which a test opens by the name its project keeps it under, \
         {}, beside the project's file",
            vault.display(),
            named.display()
        )));
    }
    if !file.is_file() {
        return Err(Error::message(format!(
            "{} is a project's vault, which a test opens beside its project's file, {}, and there \
         is none there: name the vault beside the file of the project the image's machine is of",
            vault.display(),
            file.display()
        )));
    }
    let project_keys = crate::material::beside(&file);
    let keys = keys.with_context(|| {
        format!(
            "{} is a project's vault, and which machine's vault it keeps the image's is said by \
             --keys, its keys directory in {}: none is named",
            vault.display(),
            project_keys.display()
        )
    })?;
    let name = machine_of_keys(keys, &project_keys)?;
    if let Some(image) = image.filter(|image| *image != name) {
        return Err(Error::message(format!(
            "--keys names {}, the keys directory of {name}, and the image is {image}, as it says \
             itself (its IMAGE_ID): {image}'s vault is not {name}'s. Name its own keys \
             directory, {}",
            keys.display(),
            project_keys.join(image).display()
        )));
    }
    let project = crate::reading::resolution(&file)?;
    let Some(entry) = project
        .project()
        .machines
        .iter()
        .find(|entry| entry.name.value == name)
    else {
        return Err(Error::message(format!(
            "--keys names {}, the keys directory of {name}, and {} has no machine called so: \
             its machines are {}",
            keys.display(),
            project.display(),
            project
                .project()
                .machines
                .iter()
                .map(|entry| entry.name.value.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    };
    let compartment = Compartment::machine(&name)?;
    let held = project::read(written)
        .with_context(|| format!("reading {}", vault.display()))?
        .compartments()
        .any(|kept| *kept == compartment);
    // Gone where a build here kept it, as a build is refused.
    kept_where_witnessed(project.file(), (&compartment, &name), held)?;
    if !held {
        return Err(Error::message(format!(
            "{} keeps no {compartment}/{MACHINE_PASSPHRASE}: no build of {name} kept its vault there. \
         `atomos test {}` builds {name} from its configuration and tests it, with `--settings \
         <file>` where a settings file binds it",
            vault.display(),
            vault.with_file_name(entry.file()).display()
        )));
    }
    output.note(&opened_for_a_test(&name, &compartment));
    let (passphrase, opened, written) = kept_opened(
        &project,
        (&compartment, &name),
        asking,
        std::convert::identity,
    )?;
    Ok((written, passphrase, opened))
}

/// The vault of the project whose keys directory `keys` is, every link
/// followed: what a test of an image built from it names with `--vault`.
/// None for a directory that is no project's keys directory, by its name
/// beside the project's file, or that is not there.
pub(crate) fn of_the_project_keys(keys: &Path) -> Option<PathBuf> {
    let keys = std::fs::canonicalize(keys).ok()?;
    let project = keys.with_file_name(atomos_config::project::FILE);
    (crate::material::beside(&project) == keys).then(|| beside(&project))
}

/// The machine whose keys directory `keys` is, in the project's keys
/// directory `project_keys`, as a build lays them out: the name of the
/// directory, both read with every link followed, so that `--keys .` from
/// within it names it too.
///
/// # Errors
///
/// A directory that cannot be read, or one that is not in `project_keys`.
fn machine_of_keys(keys: &Path, project_keys: &Path) -> Result<String, Error> {
    let found = |path: &Path| {
        std::fs::canonicalize(path).with_context(|| format!("reading {}", path.display()))
    };
    let machine = found(keys)?;
    let within = found(project_keys)?;
    match (
        machine.parent(),
        machine.file_name().and_then(std::ffi::OsStr::to_str),
    ) {
        (Some(parent), Some(name)) if parent == within => Ok(name.to_owned()),
        _ => {
            return Err(Error::message(format!(
                "--keys names {}, which is no machine's keys directory of the project whose vault \
             --vault names: its machines' are in {}",
                keys.display(),
                project_keys.display()
            )));
        }
    }
}

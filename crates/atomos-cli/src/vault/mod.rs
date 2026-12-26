// SPDX-License-Identifier: Apache-2.0

//! The vault, from the outside: making one, putting a secret in, seeing what
//! is in it.
//!
//! The configuration never holds a secret — it holds `vault:<entry>` — so this
//! is where the secrets themselves are typed, once, into the project's vault,
//! which is encrypted to every administrator's key (decision 0057) and from
//! which each machine's own vault is made: the image carries that, and the
//! machine opens it at boot. The files and the cryptography are
//! [`atomos_vault`]; what is here is the part with a person in front of it.
//!
//! ## What it will not do
//!
//! **Print a secret unasked.** A command that prints secrets is one that ends
//! up in a shell history, a terminal scrollback and somebody's screen
//! recording: what needs a secret is the machine, and the machine gets it
//! from the vault directly. `show` prints one, and only with `--reveal`, which
//! says that is what is wanted (Q-224).
//!
//! **Take a passphrase on the command line.** An argument is visible in the
//! process list to every account on the machine. The passphrase of the
//! administrator's key is typed on the terminal with the echo off, or read
//! from the file `--passphrase-file` names -- standard input, where it names
//! `-` -- and from nowhere else: a run without a terminal, or under `--yes`,
//! names its file before its first step or is refused (CLI-026, CLI-030;
//! `atomos_tui::Secret`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_cryptography::password::Cost;
use atomos_output::{Output, Summary};
use atomos_secret::{Buffer, SecretBox};
use atomos_vault::administrator::{PrivateKey, PublicKey};
use atomos_vault::compartment::{Body, Compartment, Kept as Keeps, Signing};
use atomos_vault::{Vault, project};
use atomos_yaml_edit::Replacement;

use crate::command_line::arguments::{RecoveryKeyReading, Rehearsal, Unlocking};

/// The flag that names the passphrase's file (CLI-030).
pub(crate) const PASSPHRASE_FILE: &str = "--passphrase-file";

/// The flag that names the recovery key's file, read (CLI-025).
pub(crate) const RECOVERY_KEY_FILE: &str = "--recovery-key-file";

/// What a command is about to open, said before its first step
/// ([`Sources::before_opening`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Opening {
    /// The administrator's key, by its passphrase: the project's vault,
    /// and what is signed or made with the key.
    AdministratorKey,
    /// The recovery key, by its words.
    RecoveryKey,
    /// The vault a test opens a copy of, by its passphrase (Q-170).
    CopiedVault,
}

/// Where each secret a command may need comes from: typed on the terminal,
/// or read from the file a flag names -- standard input, where it names `-`
/// -- and never from a line of standard input nobody named (CLI-026,
/// CLI-030). The sources alone: nothing here reads or opens a secret. Each
/// is handed out [`Unread`], to be checked before the first step, so that
/// a rehearsal, which holds these and no [`Asking`] ([`Performance`]),
/// cannot ask, read a secret or open the administrator's key (CLI-060).
#[derive(Debug, Clone)]
pub(crate) struct Sources {
    yes: bool,
    /// The file `--passphrase-file` names, where it is given.
    passphrase_file: Option<PathBuf>,
    /// The file `--recovery-key-file` names, where it is given.
    recovery_key_file: Option<PathBuf>,
    /// The file `--vault-passphrase-file` names, where it is given.
    vault_passphrase_file: Option<PathBuf>,
}

impl Sources {
    /// Under `--yes` or not, the passphrase typed or read from the file
    /// `unlocking` names.
    pub(crate) fn new(yes: bool, unlocking: &Unlocking) -> Self {
        Self {
            yes,
            passphrase_file: unlocking.passphrase_file.clone(),
            recovery_key_file: None,
            vault_passphrase_file: None,
        }
    }

    /// These, the recovery key's words typed or read from the file
    /// `reading` names.
    #[must_use]
    pub(crate) fn reading(mut self, reading: &RecoveryKeyReading) -> Self {
        self.recovery_key_file
            .clone_from(&reading.recovery_key_file);
        self
    }

    /// These, the passphrase of the vault a test opens a copy of typed or
    /// read from `file`.
    #[must_use]
    pub(crate) fn opening_a_vault(mut self, file: Option<&Path>) -> Self {
        self.vault_passphrase_file = file.map(Path::to_owned);
        self
    }

    /// Whether `--yes` says nobody is there to ask.
    pub(crate) fn yes(&self) -> bool {
        self.yes
    }

    /// The passphrase of the administrator's key, asked as `what`.
    pub(crate) fn passphrase(&self, what: &str) -> Unread {
        Unread(atomos_tui::Secret::new(
            what,
            PASSPHRASE_FILE,
            self.passphrase_file.as_deref(),
        ))
    }

    /// The recovery key's words, asked as `what`.
    pub(crate) fn recovery_key(&self, what: &str) -> Unread {
        Unread(atomos_tui::Secret::new(
            what,
            RECOVERY_KEY_FILE,
            self.recovery_key_file.as_deref(),
        ))
    }

    /// The passphrase of the vault a test opens a copy of (Q-170).
    pub(crate) fn vault_passphrase(&self) -> Unread {
        Unread(atomos_tui::Secret::new(
            "the vault's passphrase",
            "--vault-passphrase-file",
            self.vault_passphrase_file.as_deref(),
        ))
    }

    /// Before the first step: whether every secret `needed` can be had
    /// ([`checked`]).
    ///
    /// # Errors
    ///
    /// Every one that cannot be had, at once, each with the flag that
    /// gives it (REQ-CLI-35).
    pub(crate) fn ready(&self, needed: &[&Unread]) -> Result<(), Error> {
        let needed: Vec<&atomos_tui::Secret> = needed.iter().map(|unread| &unread.0).collect();
        checked(self, &needed)
    }

    /// The secret each of `opening` is opened with.
    fn opened_with(&self, opening: &[Opening]) -> Vec<Unread> {
        opening
            .iter()
            .map(|opened| match opened {
                Opening::AdministratorKey => self.passphrase(KEY_PASSPHRASE),
                Opening::RecoveryKey => self.recovery_key(RECOVERY_KEY),
                Opening::CopiedVault => self.vault_passphrase(),
            })
            .collect()
    }

    /// Before the first step of a command that is about to open what
    /// `opening` names -- or, rehearsed, would: whether the secret each is
    /// opened with can be had ([`Sources::ready`]) and its file read
    /// ([`Unread::readable`]), checked without reading it, said then and not
    /// where the command first opens it -- the one way every command says
    /// it, a rehearsal with the exit its run has (REQ-VAULT-241, CLI-060).
    /// Nothing is asked where it opens nothing.
    ///
    /// # Errors
    ///
    /// As [`Sources::ready`], and a file named that cannot be read.
    pub(crate) fn before_opening(&self, opening: &[Opening]) -> Result<(), Error> {
        let secrets = self.opened_with(opening);
        self.ready(&secrets.iter().collect::<Vec<_>>())?;
        secrets.iter().try_for_each(Unread::readable)
    }

    /// [`Sources::before_opening`] for a rehearsal: refused where the run
    /// would lack a secret's source, as the run is, and nothing asked -- and
    /// where the run would ask on this terminal, said so ([`asked_here`]).
    ///
    /// # Errors
    ///
    /// As [`Sources::before_opening`].
    pub(crate) fn rehearsed(&self, opening: &[Opening], output: &Output) -> Result<(), Error> {
        self.before_opening(opening)?;
        let secrets = self.opened_with(opening);
        asked_here(&secrets.iter().collect::<Vec<_>>(), output);
        Ok(())
    }
}

/// Said by a rehearsal, once `secrets` are found to be had: each a run
/// would ask on this terminal, which the rehearsal asks for none of
/// (CLI-060).
pub(crate) fn asked_here(secrets: &[&Unread], output: &Output) {
    for secret in secrets.iter().filter(|secret| secret.typed()) {
        output.note(&format!(
            "a run asks for {} on this terminal; the rehearsal asked for nothing",
            secret.what()
        ));
    }
}

/// A secret by where it comes from, never read: what it is, its source,
/// and whether its file can be read -- nothing that reads or opens it
/// (CLI-060). An [`Asking`] alone has a secret's reader.
pub(crate) struct Unread(atomos_tui::Secret);

impl From<atomos_tui::Secret> for Unread {
    /// `secret`, its reader given up: what a check of its source takes.
    fn from(secret: atomos_tui::Secret) -> Self {
        Self(secret)
    }
}

impl Unread {
    /// What it is.
    pub(crate) fn what(&self) -> &str {
        self.0.what()
    }

    /// Where it is read from.
    pub(crate) fn source(&self) -> &atomos_tui::Source {
        self.0.source()
    }

    /// Whether a person types it.
    pub(crate) fn typed(&self) -> bool {
        self.0.typed()
    }

    /// Whether its file can be read, checked without opening it
    /// ([`atomos_tui::Secret::readable`]).
    ///
    /// # Errors
    ///
    /// A file named that is not there, may not be read, or is a directory.
    pub(crate) fn readable(&self) -> Result<(), Error> {
        self.0.readable().map_err(Error::from)
    }
}

/// Whether every secret `needed` of a command with `sources` can be had --
/// typed where a terminal is there and `--yes` does not say otherwise, or
/// read from the file its flag names -- and standard input named for one
/// secret of the run at the most, needed or not (CLI-026).
///
/// # Errors
///
/// Every one that cannot be had, at once, each with the flag that gives
/// it (REQ-CLI-35).
fn checked(sources: &Sources, needed: &[&atomos_tui::Secret]) -> Result<(), Error> {
    let named = [
        sources.passphrase(KEY_PASSPHRASE),
        sources.recovery_key(RECOVERY_KEY),
        sources.vault_passphrase(),
    ];
    let all: Vec<&atomos_tui::Secret> = named
        .iter()
        .map(|unread| &unread.0)
        .chain(needed.iter().copied())
        .collect();
    atomos_tui::standard_input_once(&all)?;
    atomos_tui::ready(needed, sources.yes)?;
    Ok(())
}

/// How a command has the secrets it needs, and asks for them: from its
/// [`Sources`], read when the command first needs each -- what a performed
/// act holds, and a rehearsed one never ([`Performance`]).
pub(crate) struct Asking {
    sources: Sources,
    /// The passphrase of the administrator's key, once asked: a command that
    /// builds every machine of a project asks it once.
    key: std::sync::Mutex<Option<SecretBox<str>>>,
    /// The administrator's key, once opened: scrypt costs a second or two,
    /// paid once for the command.
    opened: std::sync::Mutex<Option<PrivateKey>>,
}

impl Asking {
    /// Under `--yes` or not, the passphrase typed or read from the file
    /// `unlocking` names.
    pub(crate) fn new(yes: bool, unlocking: &Unlocking) -> Self {
        Self::from_sources(Sources::new(yes, unlocking))
    }

    /// Asking from `sources`.
    pub(crate) fn from_sources(sources: Sources) -> Self {
        Self {
            sources,
            key: std::sync::Mutex::new(None),
            opened: std::sync::Mutex::new(None),
        }
    }

    /// This, the recovery key's words typed or read from the file `reading`
    /// names.
    #[must_use]
    pub(crate) fn reading(mut self, reading: &RecoveryKeyReading) -> Self {
        self.sources = self.sources.reading(reading);
        self
    }

    /// This, the passphrase of the vault a test opens a copy of typed or
    /// read from `file`.
    #[must_use]
    pub(crate) fn opening_a_vault(mut self, file: Option<&Path>) -> Self {
        self.sources = self.sources.opening_a_vault(file);
        self
    }

    /// One holding `key` open already: what a test opens a vault with,
    /// nobody asked -- not even for the key's passphrase, which an open key
    /// needs no more, so that no test reads its standard input. The
    /// passphrase's source is a file that is there and is never read, so
    /// that the check before a command's first step finds it can be had
    /// under `--yes` ([`Sources::before_opening`]).
    #[cfg(test)]
    pub(crate) fn holding(key: PrivateKey) -> Self {
        let asking = Self::new(
            true,
            &Unlocking {
                passphrase_file: Some(PathBuf::from("/dev/null")),
            },
        );
        *asking
            .opened
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(key);
        *asking
            .key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(SecretBox::from(""));
        asking
    }

    /// Whether `--yes` says nobody is there to ask.
    pub(crate) fn yes(&self) -> bool {
        self.sources.yes
    }

    /// Where its secrets come from.
    pub(crate) fn sources(&self) -> &Sources {
        &self.sources
    }

    /// The passphrase of the administrator's key, asked as `what`.
    pub(crate) fn passphrase(&self, what: &str) -> atomos_tui::Secret {
        self.sources.passphrase(what).0
    }

    /// The recovery key's words, asked as `what`.
    pub(crate) fn recovery_key(&self, what: &str) -> atomos_tui::Secret {
        self.sources.recovery_key(what).0
    }

    /// The passphrase of the vault a test opens a copy of (Q-170).
    pub(crate) fn vault_passphrase(&self) -> atomos_tui::Secret {
        self.sources.vault_passphrase().0
    }

    /// Before the first step: whether every secret `needed` can be had
    /// ([`checked`]).
    ///
    /// # Errors
    ///
    /// Every one that cannot be had, at once, each with the flag that
    /// gives it (REQ-CLI-35).
    pub(crate) fn ready(&self, needed: &[&atomos_tui::Secret]) -> Result<(), Error> {
        checked(&self.sources, needed)
    }

    /// [`Sources::before_opening`].
    ///
    /// # Errors
    ///
    /// As [`Sources::before_opening`].
    pub(crate) fn before_opening(&self, opening: &[Opening]) -> Result<(), Error> {
        self.sources.before_opening(opening)
    }

    /// The administrator's key, made by the command and open: what opens
    /// the vault from now on in it, nobody asked again.
    pub(crate) fn holding_key(&self, key: PrivateKey) {
        *self
            .opened
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(key);
    }

    /// The passphrase of the administrator's key, asked the first time and
    /// kept: what a key made anew in the command is written under.
    ///
    /// # Errors
    ///
    /// As [`atomos_tui::Secret::line`]: a passphrase to be typed where
    /// nobody can, or one whose file cannot be read, or nothing typed.
    pub(crate) fn key_passphrase(&self) -> Result<SecretBox<str>, Error> {
        self.kept(KEY_PASSPHRASE)
    }

    /// The passphrase of the administrator's key, read as `what` the first
    /// time and kept: standard input is read once. Held to [`Asking::ready`]
    /// first, so that a command that read it without asking whether it can
    /// be had refuses as one that asked would have.
    pub(crate) fn kept(&self, what: &str) -> Result<SecretBox<str>, Error> {
        let mut kept = self
            .key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(answer) = kept.as_ref() {
            return Ok(SecretBox::new(Box::from(answer.expose_secret())));
        }
        let passphrase = self.passphrase(what);
        self.ready(&[&passphrase])?;
        let line = asked(&passphrase)?;
        *kept = Some(SecretBox::new(Box::from(line.expose_secret())));
        Ok(line)
    }
}

/// Whether a changing command is rehearsed or performed (CLI-060), decided
/// once, from `-n/--dry-run`, where the command is read
/// ([`Performance::of`]). A rehearsal holds the secrets' [`Sources`] and
/// no [`Asking`], so that nothing in it can ask for a passphrase, read a
/// secret, open the administrator's key or sign: what would be signed is
/// said by the key's public half ([`public_key`]).
pub(crate) enum Performance {
    /// `-n/--dry-run`: every check made -- each secret's source among them,
    /// checked without being read -- and what would be done said: nothing
    /// written, nothing signed, nobody asked.
    Rehearsed(Sources),
    /// The act done, asking what it needs by this.
    Performed(Asking),
}

impl Performance {
    /// The performance `rehearsal` says, its secrets from `sources`.
    pub(crate) fn of(rehearsal: Rehearsal, sources: Sources) -> Self {
        if rehearsal.dry_run {
            Self::Rehearsed(sources)
        } else {
            Self::Performed(Asking::from_sources(sources))
        }
    }

    /// Whether it is a rehearsal.
    pub(crate) fn rehearsed(&self) -> bool {
        matches!(self, Self::Rehearsed(_))
    }

    /// Where its secrets come from.
    pub(crate) fn sources(&self) -> &Sources {
        match self {
            Self::Rehearsed(sources) => sources,
            Self::Performed(asking) => asking.sources(),
        }
    }

    /// Before the first step of an act about to open what `opening` names:
    /// the secrets it is opened with to be had, and their files found
    /// readable ([`Sources::before_opening`]) -- in a rehearsal as well,
    /// which asks none of them, so that it refuses where its run would and
    /// says where its run would ask on this terminal ([`Sources::rehearsed`]).
    ///
    /// # Errors
    ///
    /// As [`Sources::before_opening`].
    pub(crate) fn before_opening(&self, opening: &[Opening], output: &Output) -> Result<(), Error> {
        match self {
            Self::Rehearsed(sources) => sources.rehearsed(opening, output),
            Self::Performed(asking) => asking.before_opening(opening),
        }
    }
}

/// The public half of the administrator's key -- beside it, `<key>.pub`,
/// as every key atomos makes keeps it: who would sign in a rehearsal, known
/// without the passphrase.
///
/// # Errors
///
/// No public half where the key is, or one that does not read.
pub(crate) fn public_key() -> Result<PublicKey, Error> {
    let file = crate::admin::public_file(&key_file()?);
    let written = std::fs::read_to_string(&file).with_context(|| {
        format!(
            "reading {}, the public half of your administrator key, which tells a rehearsal who \
             acts without its passphrase",
            file.display()
        )
    })?;
    PublicKey::read(written.trim())
        .with_context(|| format!("{} holds no administrator's public key", file.display()))
}

/// Where the administrator's key is: `ATOMOS_ADMIN_KEY` where it names a
/// file, and `~/.ssh/id_atomos` otherwise, beside the keys OpenSSH keeps --
/// one key for the person, whatever project they administer (Q-349).
///
/// # Errors
///
/// Neither `ATOMOS_ADMIN_KEY` nor `HOME` says where.
pub(crate) fn key_file() -> Result<PathBuf, Error> {
    key_file_from(
        std::env::var_os("ATOMOS_ADMIN_KEY"),
        std::env::var_os("HOME"),
    )
}

/// [`key_file`], from what the two variables say.
fn key_file_from(
    named: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> Result<PathBuf, Error> {
    let given = |value: Option<std::ffi::OsString>| value.filter(|value| !value.is_empty());
    if let Some(named) = given(named) {
        return Ok(PathBuf::from(named));
    }
    let home = given(home).context(
        "neither ATOMOS_ADMIN_KEY nor HOME says where the administrator's key is: set \
         ATOMOS_ADMIN_KEY to its file",
    )?;
    Ok(Path::new(&home).join(".ssh/id_atomos"))
}

/// `secret`'s one line, typed or read from its file -- saying what was
/// asked where it cannot be had.
///
/// # Errors
///
/// As [`atomos_tui::Secret::line`].
pub(crate) fn asked(secret: &atomos_tui::Secret) -> Result<SecretBox<str>, Error> {
    secret
        .line()
        .with_context(|| format!("asking for {}", secret.what()))
}

/// The question the key's passphrase is asked with.
pub(crate) const KEY_PASSPHRASE: &str = "the passphrase of your administrator key";

/// The question the recovery key's words are asked with, where no file
/// holds them.
pub(crate) const RECOVERY_KEY: &str = "the recovery key's 27 words, as they stand on the paper";

/// Everything opening the project's vault asks, asked -- before the first
/// step, where a command asks.
///
/// # Errors
///
/// A passphrase that cannot be had, or nothing given.
pub(crate) fn asked_for_opening(asking: &Asking) -> Result<(), Error> {
    asking.before_opening(&[Opening::AdministratorKey])?;
    asking.kept(KEY_PASSPHRASE)?;
    Ok(())
}

/// The administrator's key, opened with its passphrase -- asked, or kept
/// from before in the command.
///
/// # Errors
///
/// No key where it is looked for, one that is not an administrator's, or a
/// passphrase that does not open it.
pub(crate) fn administrator_key(asking: &Asking) -> Result<PrivateKey, Error> {
    let mut opened = asking
        .opened
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(key) = opened.as_ref() {
        return Ok(key.clone());
    }
    let file = key_file()?;
    // A renewal cut short by a crash, whose journal is beside the key,
    // finished before the key is read.
    crate::reading::finished_beside(&file)?;
    let written = match std::fs::read_to_string(&file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => anyhow::bail!(
            "there is no administrator key at {}: `atomos admin init <your name>` makes one, \
             and an administrator of the project admits it with `atomos admin add`",
            file.display()
        ),
        read => read.with_context(|| format!("reading {}", file.display()))?,
    };
    let passphrase = asking.kept(KEY_PASSPHRASE)?;
    let key = PrivateKey::read(&written, &passphrase)
        .with_context(|| format!("opening {}", file.display()))?;
    *opened = Some(key.clone());
    Ok(key)
}

/// The question opening the project's vault is a step of a route by.
const OPENING: &str = "Open the vault with your administrator key";

/// The project's vault beside a project's file, its lock held: the one way
/// a project's vault is written (REQ-VAULT-287). Every command that writes
/// it -- a secret set, generated, renamed or removed, a machine's pair
/// made, a key derived or rotated, an administrator admitted, appointed,
/// renewed or removed, the recovery key made, replaced or used -- takes the
/// guard first, reads the vault through it, changes it and writes it
/// through it: two commands at once, two machines' builds among them, each
/// keep what the other wrote. Sealing a project's vault is reachable only
/// here ([`Guard::prepared`]; `ci/owners.tsv` refuses
/// `atomos_vault::project::Vault::written` everywhere else but in the
/// format's own tests and the tests that lay a vault down by hand), so a
/// write without the lock cannot be written.
///
/// What the vault held when the lock was taken is what every write through
/// the guard is held to (`atomos_yaml_edit::replaced`): a vault changed
/// by anything that takes no lock -- a checkout, an edit by hand -- is
/// refused, never written over.
pub(crate) struct Guard {
    /// The vault's file.
    path: PathBuf,
    /// The project's file it is beside: what it is held to.
    project: PathBuf,
    /// What the file held when the lock was taken, or as the guard last
    /// wrote it; none where there was no vault.
    read: Option<String>,
    /// What taking the lock made where it was not there -- the keys
    /// directory, the lock's file -- which a take-back takes away again.
    made: Made,
    /// The lock, let go when the guard is dropped, and its record.
    lock: Held,
}

/// What taking a vault's lock made where it was not there.
struct Made {
    /// The project's keys directory.
    directory: bool,
    /// The lock's file in it.
    lock: bool,
}

impl Guard {
    /// The lock of the vault beside `project` taken -- waited for up to
    /// [`LOCK_WAIT`] -- and the vault read. Its record says another command
    /// of atomos holds it, this one, until [`Guard::held_for`] says more.
    ///
    /// # Errors
    ///
    /// As [`locked`], or a vault that is there and cannot be read.
    pub(crate) fn taken(project: &Path) -> Result<Self, Error> {
        let path = beside(project);
        let keys = crate::material::beside(&path);
        let made = Made {
            directory: !keys.exists(),
            lock: !keys.join(LOCK).exists(),
        };
        let lock = locked(&path, LOCK_WAIT)?;
        let read = match std::fs::read_to_string(&path) {
            Ok(read) => Some(read),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("cannot read the vault at {}", path.display()));
            }
        };
        Ok(Self {
            path,
            project: project.to_owned(),
            read,
            made,
            lock,
        })
    }

    /// The vault's file.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The lock's record said to be `holder`'s from now: what a command
    /// refused the lock meanwhile names as what it waited for.
    pub(crate) fn held_for(&self, holder: Holder) {
        self.lock.record(holder);
    }

    /// The project's file the vault is beside.
    pub(crate) fn project(&self) -> &Path {
        &self.project
    }

    /// The vault, as the lock found it, opened with `key` and held to the
    /// project's file, as [`opened_with`] opens it.
    ///
    /// # Errors
    ///
    /// As [`opened_with`].
    pub(crate) fn opened_with(&self, key: &PrivateKey) -> Result<project::Vault, Error> {
        held_to_now(&self.project, self.opened_unanchored(key)?)
    }

    /// The vault, as the lock found it, opened with `key` and held to
    /// nothing: what a renewal cut short finishes from, its file a step
    /// ahead of its vault, and holds to the file itself.
    ///
    /// # Errors
    ///
    /// No vault, or a key that does not open it.
    pub(crate) fn opened_unanchored(&self, key: &PrivateKey) -> Result<project::Vault, Error> {
        let written = self.read.as_deref().with_context(|| {
            format!(
                "cannot read the vault at {}: there is none",
                self.path.display()
            )
        })?;
        unsealed(&self.path, written, key)
    }

    /// `vault` sealed, to be written in the place of the vault the lock
    /// found.
    ///
    /// # Errors
    ///
    /// It cannot be sealed.
    pub(crate) fn prepared(&self, vault: &project::Vault) -> Result<Prepared<'_>, Error> {
        self.preparing(vault, self.read.clone())
    }

    /// `vault`, made anew, sealed to be written where there is no vault:
    /// refused where the lock found one, and a write that finds one there --
    /// made meanwhile by anything that takes no lock -- is refused, never
    /// written over, since a new vault where one is would take every secret
    /// in it.
    ///
    /// # Errors
    ///
    /// A vault there when the lock was taken, or one that cannot be sealed.
    pub(crate) fn prepared_anew(&self, vault: &project::Vault) -> Result<Prepared<'_>, Error> {
        anyhow::ensure!(self.read.is_none(), already_a_vault(&self.path));
        self.preparing(vault, None)
    }

    /// `vault` sealed, to replace the file that holds `before`.
    fn preparing(
        &self,
        vault: &project::Vault,
        before: Option<String>,
    ) -> Result<Prepared<'_>, Error> {
        #[expect(
            clippy::disallowed_methods,
            reason = "the guard seals the project's vault under its lock, the one way it is \
                      written (REQ-VAULT-287)"
        )]
        let text = vault.written().context("sealing the vault")?;
        Ok(Prepared {
            guard: self,
            before,
            text,
        })
    }

    /// `vault` written in the guarded vault's place, alone: whole, by the one
    /// writer of every file atomos replaces, as [`write()`] writes a
    /// machine's -- and from then what the guard holds it to.
    ///
    /// # Errors
    ///
    /// It cannot be sealed, the file changed since the lock was taken, or it
    /// cannot be written.
    pub(crate) fn write(&mut self, vault: &project::Vault) -> Result<(), Error> {
        let replacement = self.prepared(vault)?.replacement();
        self.put_in_place(&replacement)
    }

    /// `vault`, made anew, written where there is no vault, as
    /// [`Guard::prepared_anew`] seals it.
    ///
    /// # Errors
    ///
    /// As [`Guard::write`], and a vault there.
    pub(crate) fn write_anew(&mut self, vault: &project::Vault) -> Result<(), Error> {
        let replacement = self.prepared_anew(vault)?.replacement();
        self.put_in_place(&replacement)
    }

    /// `replacement` of the guarded vault put in place alone, and from then
    /// what the guard holds the vault to.
    fn put_in_place(&mut self, replacement: &Replacement) -> Result<(), Error> {
        atomos_yaml_edit::replaced(std::slice::from_ref(replacement))
            .with_context(|| format!("writing the vault at {}", self.path.display()))?;
        self.wrote(replacement);
        Ok(())
    }

    /// `replacement` of the guarded vault ([`Prepared::replacement`]) put in
    /// place, alone or together with other files: from then what the guard
    /// holds the vault to.
    pub(crate) fn wrote(&mut self, replacement: &Replacement) {
        self.read.clone_from(&replacement.after);
    }

    /// The vault this guard's command made taken back out, where the
    /// command cannot finish -- `atomos init`'s founding: the vault as the
    /// guard last held it taken away, and what taking the lock made with it,
    /// the lock's file and the keys directory, so that the command can be
    /// run again from nothing. A vault changed meanwhile by anything that
    /// takes no lock is refused and kept, and with it the lock's file. A
    /// directory that holds more than the lock's file is kept.
    ///
    /// # Errors
    ///
    /// A vault changed since the guard last held it, or one that cannot be
    /// taken away.
    pub(crate) fn taken_back(self) -> Result<(), Error> {
        let Self {
            path,
            read,
            made,
            lock,
            ..
        } = self;
        let taking = Replacement {
            path: path.clone(),
            before: read,
            after: None,
            mode: PRIVATE,
        };
        atomos_yaml_edit::replaced(&[taking])
            .with_context(|| format!("taking back the vault at {}", path.display()))?;
        // What cannot be taken away is left as a crash leaves a lock's file:
        // the next command takes it again.
        let keys = crate::material::beside(&path);
        if made.lock {
            let _ = std::fs::remove_file(keys.join(LOCK));
        }
        if made.directory {
            let _ = std::fs::remove_dir(&keys);
        }
        // Let go once nothing of it is left.
        drop(lock);
        Ok(())
    }
}

/// A project's vault sealed by its [`Guard`], whose lock it lives within:
/// its text, and the replacement that writes it.
pub(crate) struct Prepared<'guard> {
    /// The guard it was sealed by.
    guard: &'guard Guard,
    /// What the file is to hold still when it is written: what the lock
    /// found, or none for a vault made anew.
    before: Option<String>,
    /// The vault's text.
    text: String,
}

impl Prepared<'_> {
    /// The vault's text: what a write opens again before it is put in place.
    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    /// The vault's file to hold the text, for its owner alone, held to what
    /// it held when the lock was taken -- or to none, made anew: one of the
    /// files a write puts in place together (`atomos_yaml_edit::replaced`).
    pub(crate) fn replacement(&self) -> Replacement {
        Replacement {
            path: self.guard.path.clone(),
            before: self.before.clone(),
            after: Some(self.text.clone()),
            mode: PRIVATE,
        }
    }
}

/// The mode of a file its owner alone reads: a private key, a vault.
pub(crate) const PRIVATE: u32 = 0o600;

/// The project's vault beside `project`, opened with the administrator's
/// key.
///
/// # Errors
///
/// No vault, or a key that does not open it.
pub(crate) fn opened(project: &Path, asking: &Asking) -> Result<project::Vault, Error> {
    opened_with(project, &administrator_key(asking)?)
}

/// The project's vault beside `project`, opened with `key`, and held to
/// the project's file: who the administrators are, the first among them and
/// the recovery key with its generation, as the vault keeps it -- which only
/// a holder of its key writes -- and as the file says it, which anyone who
/// commits writes.
///
/// # Errors
///
/// As [`opened`], a vault that keeps no administrators, and a file that
/// says other administrators than the vault keeps, each difference named.
pub(crate) fn opened_with(project: &Path, key: &PrivateKey) -> Result<project::Vault, Error> {
    let path = beside(project);
    held_to_now(project, unsealed(&path, &read_vault(&path)?, key)?)
}

/// `vault`, beside `project`, held to the project's file as it is now
/// ([`held_to`]).
///
/// # Errors
///
/// As [`held_to`], or a file that does not read.
fn held_to_now(project: &Path, mut vault: project::Vault) -> Result<project::Vault, Error> {
    held_to(project, &mut vault, &anchor_now(project)?)?;
    Ok(vault)
}

/// The project's vault at `path`, which reads `written`, opened with `key`.
///
/// # Errors
///
/// A key that does not open it.
fn unsealed(path: &Path, written: &str, key: &PrivateKey) -> Result<project::Vault, Error> {
    project::Vault::open(written, key).with_context(|| format!("opening {}", path.display()))
}

/// Refused where `vault`, beside `project`, keeps other administrators than
/// `said`, as the project's file says them: each difference named -- or
/// keeps none, as no project's vault atomos writes does. One that keeps an
/// administrator without `full` whom `said` lacks -- one who removed
/// themselves (decision 0096) -- is given `said`, so that the next write
/// keeps that too.
///
/// # Errors
///
/// As said, or an anchor that does not open.
pub(crate) fn held_to(
    project: &Path,
    vault: &mut project::Vault,
    said: &project::Anchor,
) -> Result<(), Error> {
    let path = beside(project);
    let kept = vault
        .anchor()
        .with_context(|| format!("reading what {} keeps", path.display()))?
        .with_context(|| {
            format!(
                "{} keeps no anchor -- who the project's administrators are -- which every \
                 project's vault atomos writes keeps, and no vault of an atomos before is read \
                 (decision 0082): move it away, make the vault anew with `atomos vault init {}` \
                 and set its entries again",
                path.display(),
                project.display()
            )
        })?;
    let differences = kept.differences(said);
    anyhow::ensure!(
        differences.is_empty(),
        "{} says other administrators than its vault, {}, keeps -- {}. Only a holder of the \
         vault's key changes who they are, and writes it there: the file was changed without \
         one -- a recovery block or a list put back, an entry written by hand. Put back what \
         the repository's signed history has",
        project.display(),
        path.display(),
        differences.join("; ")
    );
    if kept != *said {
        vault.anchored(said)?;
    }
    Ok(())
}

/// Who the administrators of the project whose file is `project` are, were
/// its file `source`: what its vault keeps.
///
/// # Errors
///
/// A file that does not read.
pub(crate) fn anchor_for(project: &Path, source: &str) -> Result<project::Anchor, Error> {
    let display = project.display().to_string();
    let (read, _) = crate::reading::project_read(project, &display, source)?;
    Ok(read.with_places(|places| {
        atomos_config::schema::administrators::anchor(
            &display,
            &read.administrators,
            places,
            read.recovery.as_ref(),
        )
    }))
}

/// [`anchor_for`] the project's file as it is.
///
/// # Errors
///
/// A file that cannot be read, or does not read.
pub(crate) fn anchor_now(project: &Path) -> Result<project::Anchor, Error> {
    anchor_for(project, &crate::reading::hand_written(project)?)
}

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

/// The copy of the vault `built_with` a test opens in place of it (Q-170):
/// the vault opened with its passphrase -- typed, or read from the file
/// `--vault-passphrase-file` names -- and sealed under one of the run's own,
/// which is answered with it, and the vault itself, open, for what the test
/// stands in for to read its own secret from: a provider's password. The
/// vault is neither changed nor handed to anything.
///
/// # Errors
///
/// A vault that cannot be read or opened with what was given, or randomness
/// the machine cannot produce.
pub(crate) fn shadow(
    built_with: BuiltWith<'_>,
    opened: Option<&SecretBox<str>>,
    asking: &Asking,
) -> Result<(String, SecretBox<str>, Vault), Error> {
    let written = match built_with {
        BuiltWith::File(path) => std::borrow::Cow::Owned(read_vault(path)?),
        BuiltWith::Written(written) => std::borrow::Cow::Borrowed(written),
    };
    let vault = if let Some(passphrase) = opened {
        Vault::open(&written, passphrase)
    } else {
        let passphrase = asking.vault_passphrase();
        asking.ready(&[&passphrase])?;
        Vault::open(&written, &asked(&passphrase)?)
    }
    .context("opening the vault")?;
    let run = atomos_vault::random_passphrase().context("a passphrase for the test's copy")?;
    let written = vault
        .under(&run)
        .and_then(|copy| copy.written())
        .context("sealing the test's copy of the vault")?;
    Ok((written, run, vault))
}

/// What a vault file is called when nobody says.
///
/// Beside the configuration and named after it: a `vault:` reference means
/// "the vault this configuration's secrets are in", and one file per
/// configuration is what makes that sentence true without anybody choosing a
/// path.
#[must_use]
pub(crate) fn beside(configuration: &Path) -> PathBuf {
    crate::program::beside(configuration, "vault")
}

/// The step that makes the vault of what `place` reads, said as the next
/// step of whoever lacks it: [`made_for`] its project, and `atomos vault
/// init` for a file of its own.
///
/// # Errors
///
/// As [`made_for`].
pub(crate) fn made_by(place: &crate::reading::Place) -> Result<String, Error> {
    match place {
        crate::reading::Place::File(file) => Ok(initialised(file)),
        crate::reading::Place::Machine { project, .. } => made_for(project),
    }
}

/// The step that makes the vault of the project whose file is `project`:
/// `atomos vault init`, where it has an owner to encrypt the vault to; and
/// where it lists none yet -- a project checked out as its files alone, an
/// example among them -- `atomos admin init`, which admits the first and
/// makes the vault, since `atomos vault init` refuses such a project.
///
/// # Errors
///
/// Where the project's administrators cannot be read.
pub(crate) fn made_for(project: &Path) -> Result<String, Error> {
    if crate::admin::owners(project)?.is_empty() {
        Ok(format!(
            "{0} lists no administrator yet: `atomos admin init {0} <your name> --mail \
             <address>` admits you as its first and makes the vault",
            project.display()
        ))
    } else {
        Ok(initialised(project))
    }
}

/// `atomos vault init` of `config`, said as what makes its vault.
fn initialised(config: &Path) -> String {
    format!("`atomos vault init {}` makes one", config.display())
}

/// The vault an image carries, read from beside its configuration: for one
/// whose vault opens at boot by `way` (Q-115).
///
/// # Errors
///
/// If there is none -- an image whose machine opens a vault it does not
/// carry is a machine that stops at boot -- or it is not a vault.
pub(crate) fn carried(configuration: &Path, way: &str) -> Result<String, Error> {
    let path = beside(configuration);
    let written = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "the configuration's vault opens by its {way} at boot, so the image carries it, and \
             there is no vault to carry at {}: put the entries it refers to in with `atomos \
             vault set {} <entry>`",
            path.display(),
            configuration.display()
        )
    })?;
    Vault::names(&written)
        .with_context(|| format!("{} is not a vault an image can carry", path.display()))?;
    Ok(written)
}

/// A machine of a project's own vault (round 15, the project's vaults; Q-489,
/// roadmap M4.58): made at every build from the project's vault and from
/// nothing else -- the entries its configuration gives a reason for, as the
/// project's vault holds them now, and no other -- under the machine's own
/// passphrase: one machine's vault opens nothing of another's. The
/// machine's compartment of the project's vault, `machines/<machine>`, keeps
/// the passphrase and the vault as its images carry it, written together
/// and never one without the other.
///
/// Kept there rather than drawn anew: the key the device vault on its pool
/// is wrapped with and its pools' keys are derived from the unlock key this
/// vault is opened with (D-20261224-0120) -- its passphrase under its
/// header's salt, or the device's own key, under which the device keeps
/// this vault's master key wrapped -- which a new vault, a new salt and a
/// new master key, would change -- a machine that cannot open what it kept
/// -- and sealing draws fresh randomness, so that
/// an image built twice from one project's vault carries the same bytes only
/// because they are kept. So the project's vault alone gives the machine's
/// vault and every key derived from it (keys-review F-04).
pub(crate) struct MachineVault {
    /// The compartment it is kept in.
    pub(crate) compartment: Compartment,
    /// As the image carries it.
    pub(crate) written: String,
    /// What it opens with, which a test of the image opens a copy of it by.
    pub(crate) passphrase: SecretBox<str>,
    /// The entries it holds, each with what refers to it: the field and
    /// its place, as [`Reason::place`] says it.
    pub(crate) holds: Vec<(String, Vec<String>)>,
    /// What this build did with it.
    pub(crate) kept: Kept,
}

/// What a build did with a machine's vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kept {
    /// Kept as it was, the project's vault not written: the image carries
    /// the bytes the last build's carried.
    Unchanged,
    /// Sealed again, as what it holds changed, and kept anew in its
    /// compartment.
    SealedAgain,
    /// Made by this build, and kept in its compartment.
    Made,
}

impl MachineVault {
    /// What a build says of it: what it holds -- each entry for the
    /// configuration's reason -- and where it and its passphrase are kept.
    pub(crate) fn said(&self) -> String {
        format!(
            "the image carries the machine's own vault, which holds {}: the entries its \
             configuration refers to, and no other of the project's. It and its passphrase are \
             kept in the project's vault, compartment {}{}",
            if self.holds.is_empty() {
                "nothing".to_owned()
            } else {
                self.holds
                    .iter()
                    .map(|(entry, reasons)| format!("{entry} (for {})", reasons.join(", ")))
                    .collect::<Vec<_>>()
                    .join(", ")
            },
            self.compartment,
            match self.kept {
                Kept::Unchanged => "",
                Kept::SealedAgain =>
                    ", sealed again by this build as what it holds changed: commit the project's \
                     vault, which an image built again bit for bit is built from",
                Kept::Made =>
                    ", made by this build: commit the project's vault, which an image built \
                     again bit for bit is built from",
            }
        )
    }
}

/// The entry of a machine's compartment its vault's passphrase is kept as.
pub(crate) const MACHINE_PASSPHRASE: &str = "passphrase";

/// The entry of a machine's compartment its vault is kept as, written as
/// its images carry it.
const MACHINE_VAULT: &str = "vault";

/// What a machine's keys directory holds once a build there kept its vault
/// in the project's: the compartment's name and the identity of the vault
/// it kept there ([`atomos_vault::Vault::identity`]), and nothing secret.
/// The witness that the compartment was there, and with which vault -- so
/// that a project's vault put back to one before it, a write lost, or a
/// merge that kept another computer's vault, is said rather than met with
/// a machine's vault the machine could open neither its pools nor its
/// backups with (Q-489; effectrepro's finding). Taken away with the
/// compartment by `atomos vault delete <project> machines/<machine>`.
pub(crate) const MACHINE_VAULT_KEPT: &str = "vault.kept";

/// What [`MACHINE_VAULT_KEPT`] says of `compartment` keeping the vault
/// whose identity is `identity`: one line, the compartment's name and the
/// identity.
fn witnessed_as(compartment: &Compartment, identity: atomos_vault::Identity) -> String {
    format!("{compartment} {identity}\n")
}

/// Where the keys directory of the project whose file is `project` keeps
/// [`MACHINE_VAULT_KEPT`] for the machine `machine`.
fn witness(project: &Path, machine: &str) -> PathBuf {
    crate::material::beside(project)
        .join(machine)
        .join(MACHINE_VAULT_KEPT)
}

/// Whether anything is at `witnessed`, a witness's path: a path that cannot
/// be looked at is said, never taken for no witness -- which would let a
/// vault be made anew where a build kept one.
///
/// # Errors
///
/// The path cannot be looked at for another reason than that nothing is
/// there.
fn is_witnessed(witnessed: &Path) -> Result<bool, Error> {
    match std::fs::symlink_metadata(witnessed) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("looking for {}", witnessed.display())),
    }
}

/// Why a machine's vault holds an entry: where its configuration refers to
/// it, and the floor that field holds the secret to, where it has one
/// ([`atomos_config::schema::secret_floor`]).
pub(crate) struct Reason {
    /// Where the field refers to it: its file, field, line and column, said
    /// `networks.wifi.passphrase:9:19`.
    pub(crate) place: atomos_config::expectations::Origin,
    /// The least the secret must be there.
    pub(crate) floor: Option<&'static atomos_config::schema::secret_floor::Floor>,
}

/// [`MachineVault`], made or brought up to date from the vault of the
/// project whose file is `project`, opened with the administrator's key, for
/// the machine `name` whose configuration refers to `wanted` -- each entry
/// with the fields that refer to it. Each secret is held to the floor of
/// every field that refers to it as it is read: here is where a build reads
/// the vault. Under the vault's lock, read once it is held: another build
/// writing the project's vault meanwhile -- another machine's compartment, a
/// root -- keeps what it wrote.
///
/// # Errors
///
/// A project vault that does not open, an entry the machine refers to that
/// it does not hold, a secret short of a floor, a compartment that keeps
/// the passphrase or the vault without the other, a compartment gone that a
/// build here kept, or a file that cannot be written.
pub(crate) fn of_the_machine(
    project: &Path,
    asking: &Asking,
    name: &str,
    wanted: &BTreeMap<String, Vec<Reason>>,
) -> Result<MachineVault, Error> {
    let vault_path = beside(project);
    let compartment = Compartment::machine(name)?;
    let mut guard = Guard::taken(project)?;
    let mut theirs = guard.opened_with(&administrator_key(asking)?)?;
    let mut body = theirs.compartment(&compartment)?;
    // Made where the compartment holds nothing, kept where it holds it.
    let (own, mut vault, kept) = if body.is_empty() {
        let (own, vault) = made_anew((&compartment, name), project)?;
        (own, vault, None)
    } else {
        let (own, vault, kept) = kept_in(&body, &compartment, &vault_path)?;
        (own, vault, Some(kept))
    };
    // The vault it keeps is the one a build here kept, where one did: read
    // again under the lock, before anything is written.
    let identity = vault.identity().context("the machine's vault's identity")?;
    if kept.is_some() {
        kept_as_witnessed(project, (&compartment, name), identity)?;
    }
    // Sealed again only where what it holds changed: sealing draws new
    // randomness, and an image that carries it would differ from the last
    // one built from the same project's vault.
    let made = kept.is_none();
    let mut changed = made;
    let held = match &kept {
        Some(kept) => Vault::names(kept)?,
        None => Vec::new(),
    };
    changed |= brought_up_to_date(&mut vault, &held, (&theirs, &vault_path), wanted)?;
    let (written, kept) = match kept {
        Some(kept) if !changed => (kept, Kept::Unchanged),
        _ => {
            let written = vault.written().context("sealing the machine's vault")?;
            body.put(MACHINE_PASSPHRASE, own.expose_secret().as_bytes())?;
            body.put(MACHINE_VAULT, written.as_bytes())?;
            theirs.keep(&compartment, &body)?;
            guard.write(&theirs)?;
            (written, if made { Kept::Made } else { Kept::SealedAgain })
        }
    };
    // Its witness, once the compartment is written: a project's vault
    // cloned anew, which keeps it, is given one by its first build.
    let witnessed = witness(project, name);
    if let Some(directory) = witnessed.parent()
        && !is_witnessed(&witnessed)?
    {
        crate::material::keep_file(
            directory,
            MACHINE_VAULT_KEPT,
            &witnessed_as(&compartment, identity),
            0o644,
        )?;
    }
    Ok(MachineVault {
        compartment,
        written,
        passphrase: own,
        holds: wanted
            .iter()
            .map(|(entry, reasons)| {
                (
                    entry.clone(),
                    reasons
                        .iter()
                        .map(|reason| reason.place.to_string())
                        .collect(),
                )
            })
            .collect(),
        kept,
    })
}

/// The machine's vault `body`, its compartment `compartment` of the vault
/// at `vault_path`, keeps, opened by the passphrase it keeps beside it: its
/// passphrase, the vault open, and its text as its images carry it.
///
/// # Errors
///
/// A compartment that keeps the one without the other, or neither; a value
/// that is no text, or a vault that does not open with its passphrase.
fn kept_in(
    body: &Body,
    compartment: &Compartment,
    vault_path: &Path,
) -> Result<(SecretBox<str>, Vault, String), Error> {
    let held = |entry: &str| {
        body.get(entry)
            .ok()
            .map(|value| {
                // Read in place, never copied but into its box: a copy
                // refused as no text would go unwiped.
                std::str::from_utf8(value.expose_secret())
                    .map(SecretBox::<str>::from)
                    .with_context(|| format!("the {entry} of {compartment} is no text"))
            })
            .transpose()
    };
    match (held(MACHINE_PASSPHRASE)?, held(MACHINE_VAULT)?) {
        (Some(own), Some(kept)) => {
            // Sealed, so no secret: the text its images carry.
            let kept = kept.expose_secret().to_owned();
            let vault = Vault::open(&kept, &own)
                .with_context(|| format!("opening the machine's vault {compartment} keeps"))?;
            Ok((own, vault, kept))
        }
        (None, None) => anyhow::bail!(
            "{}'s compartment {compartment} keeps the entries {:?} and neither the machine's \
             passphrase nor its vault, which atomos writes together: the vault was changed by \
             something else. Put back the vault the repository's history has",
            vault_path.display(),
            body.names().collect::<Vec<_>>()
        ),
        (one, _) => {
            let (kept, lacked) = if one.is_some() {
                (MACHINE_PASSPHRASE, MACHINE_VAULT)
            } else {
                (MACHINE_VAULT, MACHINE_PASSPHRASE)
            };
            anyhow::bail!(
                "{}'s compartment {compartment} keeps the machine's {kept} and not its \
                 {lacked}, and atomos writes the two together: the vault was changed by \
                 something else. Put back the vault the repository's history has",
                vault_path.display()
            )
        }
    }
}

/// A machine's vault for the compartment `compartment` of the vault of the
/// project whose file is `project`, which keeps none: made under a
/// passphrase made for it -- where no build here kept one
/// ([`kept_where_witnessed`]).
///
/// # Errors
///
/// A compartment gone that a build here kept, or randomness the machine
/// cannot produce.
fn made_anew(
    (compartment, machine): (&Compartment, &str),
    project: &Path,
) -> Result<(SecretBox<str>, Vault), Error> {
    kept_where_witnessed(project, (compartment, machine), false)?;
    let own = atomos_vault::random_passphrase().context("the machine's passphrase")?;
    let vault = Vault::create(&own, Cost::DEFAULT).context("making the machine's vault")?;
    Ok((own, vault))
}

/// What a build holds of the machine `name`'s compartment of the vault of
/// the project whose file is `project` before it writes anything. First the
/// compartment there wherever a build here kept it ([`kept_where_witnessed`]),
/// read by the vault's names, which are in the clear (decision 0012): asking
/// nobody anything, so that a build without an administrator's key is held
/// to it as well. Then, where it is there and witnessed, the vault it keeps
/// the one a build here kept ([`kept_as_witnessed`]), which the vault opened
/// with the administrator's key `asking` has says. [`of_the_machine`] holds
/// both again under the vault's lock, where a vault would be made or kept.
///
/// # Errors
///
/// A name no compartment can have, a vault that cannot be read or opened, a
/// compartment gone that a build here kept, one that keeps its vault or its
/// passphrase without the other, or one that keeps another vault than the
/// one a build here kept.
pub(crate) fn witnessed_as_kept(project: &Path, name: &str, asking: &Asking) -> Result<(), Error> {
    let stops = |refused: Error| refused.context("the build stops before it writes anything");
    let compartment = Compartment::machine(name)?;
    let vault_path = beside(project);
    let written = read_vault(&vault_path)?;
    let sealed =
        project::read(&written).with_context(|| format!("reading {}", vault_path.display()))?;
    let held = sealed.compartments().any(|kept| *kept == compartment);
    kept_where_witnessed(project, (&compartment, name), held).map_err(stops)?;
    // Held and witnessed: the vault it keeps is the one a build here kept,
    // which only the vault opened says -- the administrator's key asked
    // now, as the build asks it anyway, and the machine's vault opened
    // once more (measurement 0071: 0.17 to 0.20 s).
    if !held || !is_witnessed(&witness(project, name))? {
        return Ok(());
    }
    asked_for_opening(asking)?;
    let body = opened(project, asking)?.compartment(&compartment)?;
    let (_, vault, _) = kept_in(&body, &compartment, &vault_path).map_err(stops)?;
    let identity = vault.identity().context("the machine's vault's identity")?;
    kept_as_witnessed(project, (&compartment, name), identity).map_err(stops)
}

/// Refused where the witness a build here kept of `compartment`
/// ([`MACHINE_VAULT_KEPT`]) names another vault than the one whose identity
/// is `identity`, which the vault of the project whose file is `project`
/// keeps in it now: a merge that kept another computer's first vault of
/// the machine, a vault put back to another, or the machine set up anew
/// elsewhere. No witness: nothing to hold -- a computer where no build kept
/// one.
///
/// # Errors
///
/// The witness unread, or naming another vault, said with the two ways out.
fn kept_as_witnessed(
    project: &Path,
    (compartment, machine): (&Compartment, &str),
    identity: atomos_vault::Identity,
) -> Result<(), Error> {
    let witnessed = witness(project, machine);
    let said = match std::fs::read_to_string(&witnessed) {
        Ok(said) => said,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", witnessed.display()));
        }
    };
    anyhow::ensure!(
        said == witnessed_as(compartment, identity),
        "{} keeps in {compartment} the vault whose identity is {identity}, and {} says a build \
         here kept another: {:?}. The project's vault was merged or put back to keep another \
         computer's vault of {machine}, or {machine} was set up anew elsewhere; a {machine} \
         installed from the vault this computer kept opens neither its pools nor its backups \
         with another. Put back the project's vault that keeps the vault this computer kept -- \
         the repository's history has it -- or, where {machine} was set up anew from the vault \
         the project's vault keeps now, take this computer's witness away, {}, and the next \
         build keeps a witness of that one",
        beside(project).display(),
        witnessed.display(),
        said.trim_end(),
        witnessed.display()
    );
    Ok(())
}

/// Refused where the project whose file is `project` does not keep
/// `compartment` -- `held` says whether it does -- and the machine's keys
/// directory has [`MACHINE_VAULT_KEPT`], which a build here wrote once it
/// kept the machine's vault there: a project's vault put back to one before
/// it, a write lost or a merge, which a vault made anew would meet with one
/// the machine opens neither its pools nor its backups with (Q-489;
/// effectrepro's finding).
///
/// # Errors
///
/// That compartment gone, said with the two ways out.
fn kept_where_witnessed(
    project: &Path,
    (compartment, machine): (&Compartment, &str),
    held: bool,
) -> Result<(), Error> {
    let witnessed = witness(project, machine);
    if !held && is_witnessed(&witnessed)? {
        anyhow::bail!(
            "{} keeps no compartment {compartment}, and {} says a build here kept the machine's \
             vault in it: the vault was put back to one before, or changed by something else. A \
             vault made anew would be one the machine opens neither its pools nor its backups \
             with. Put back the vault that keeps it -- the repository's history has it -- or, to \
             make the machine's vault anew and install the machine anew from it, `atomos vault \
             delete {} {compartment}`",
            beside(project).display(),
            witnessed.display(),
            project.display()
        );
    }
    Ok(())
}

/// `vault`, a machine's, which held `held`, given every entry of `wanted` as
/// `theirs` -- the project's vault, at `vault_path` -- holds it now, each
/// held to the floor of every field that refers to it, and no other:
/// whether that changed it.
///
/// # Errors
///
/// An entry the project's vault does not hold, a secret short of a floor,
/// or one that cannot be put in.
fn brought_up_to_date(
    vault: &mut Vault,
    held: &[String],
    (theirs, vault_path): (&project::Vault, &Path),
    wanted: &BTreeMap<String, Vec<Reason>>,
) -> Result<bool, Error> {
    let mut changed = false;
    for gone in held.iter().filter(|name| !wanted.contains_key(*name)) {
        vault.remove(gone);
        changed = true;
    }
    for (wanted, reasons) in wanted {
        let secret = theirs.get(wanted).with_context(|| {
            format!("{} holds no entry called {wanted:?}", vault_path.display())
        })?;
        for reason in reasons {
            if let Some(why) = reason.floor.and_then(|floor| {
                floor.refused(wanted, &reason.place.to_string(), secret.expose_secret())
            }) {
                anyhow::bail!(why);
            }
        }
        let same = vault.get(wanted).is_ok_and(|held| {
            atomos_cryptography::secret::equal(held.expose_secret(), secret.expose_secret())
        });
        if !same {
            vault.put(wanted, &secret).context("putting it in")?;
            changed = true;
        }
    }
    Ok(changed)
}

/// Make a vault that does not exist yet, beside the project's file
/// `config` -- one [`crate::reading::found`] found there: encrypted to every
/// administrator the project lists, which asks nobody anything --
/// encrypting needs their public keys alone.
///
/// # Errors
///
/// If a vault is already -- a new vault where one exists is every secret in
/// the old one gone -- the project lists no administrator, or the file
/// cannot be written.
pub(crate) fn create(
    config: &Path,
    fingerprints: &[String],
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    let path = &beside(config);
    anyhow::ensure!(!path.exists(), already_a_vault(path));
    anyhow::ensure!(
        !crate::admin::owners(config)?.is_empty(),
        "{} lists no administrator, and the vault is encrypted to its administrators: `atomos \
         admin init <your name>` makes the first, and the vault with it",
        config.display()
    );
    let administrators = crate::admin::recipients(config)?;
    crate::admin::vouched(
        &format!("{} will be encrypted to", path.display()),
        &administrators,
        fingerprints,
        asking,
        output,
    )?;
    let route = output.route(format!("Create vault {}", path.display()));
    let writing = route.add(format!(
        "Encrypt it to {} administrator(s) and write it",
        administrators
            .iter()
            .filter(|each| each.name != crate::admin::RECOVERY)
            .count()
    ));
    route.plan();
    let anchor = anchor_now(config)?;
    route.run(writing, || {
        let mut guard = Guard::taken(config)?;
        let keys: Vec<_> = administrators.iter().map(|each| each.key.clone()).collect();
        let mut vault = project::Vault::create(&keys).context("making the vault")?;
        vault.anchored(&anchor)?;
        guard.write_anew(&vault)
    })?;

    let mut summary = Summary::new("Vault created");
    summary.row(["Vault", &path.display().to_string()]);
    summary.row([
        "Encrypted to",
        &administrators
            .iter()
            .map(|each| each.name.as_str())
            .collect::<Vec<_>>()
            .join(", "),
    ]);
    summary.row(["Entries", "none yet"]);
    output.summary(&summary);
    Ok(())
}

/// What a new vault where the vault at `path` is says.
fn already_a_vault(path: &Path) -> String {
    format!(
        "{} is already a vault. Making a new one here would take every secret in it with no \
         way back",
        path.display()
    )
}

/// Where the secret `atomos vault set` puts in comes from (CLI-026): one
/// somebody chose, or one drawn from the machine's randomness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Given<'a> {
    /// Chosen by somebody: typed on the terminal, or read from the file
    /// `--file` names -- standard input, for `-` -- as [`atomos_tui::Secret`]
    /// reads every secret.
    Chosen(Option<&'a Path>),
    /// Letters and digits drawn from the machine's randomness, this many.
    Generated(usize),
}

/// The most a secret put in from a file is: a key, a certificate, a token
/// -- a chain of certificates is some tens of kilobytes.
const ENTRY_LONGEST: usize = 1024 * 1024;

/// What [`set`] has of its secret before the vault is opened.
enum Had {
    /// Read already, from a file or standard input: before the passphrase,
    /// so that a file that is not there costs nobody one.
    Read(atomos_secret::Bytes),
    /// To be typed, after the passphrase.
    Typed(atomos_tui::Secret),
    /// To be drawn, this many letters and digits.
    Drawn(usize),
}

/// Put a secret in, or replace the one that is there: as `given` says.
///
/// A file, or standard input, is read before the passphrase is asked, so
/// that a file that is not there costs nobody a passphrase; a typed secret
/// after it. A secret is typed only where a terminal is there and `--yes` is
/// not given: a run without one names its source before its first step,
/// and standard input is named for one secret of the run at the most
/// (CLI-026).
///
/// # Errors
///
/// If the vault cannot be opened, the name is not usable, the length of a
/// secret drawn is out of bounds, a secret that cannot be had, nothing was
/// given, or the file cannot be written.
pub(crate) fn set(
    config: &Path,
    entry: &str,
    given: Given<'_>,
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    let path = &existing(config)?;
    ours(entry)?;
    let passphrase = asking.passphrase(KEY_PASSPHRASE);
    let read = |chosen: &atomos_tui::Secret| {
        chosen
            .bytes(ENTRY_LONGEST)
            .with_context(|| format!("asking for the secret for {entry:?}"))
    };
    let had = match given {
        Given::Chosen(file) => {
            let chosen =
                atomos_tui::Secret::new(format!("the secret for {entry:?}"), "--file", file);
            asking.ready(&[&passphrase, &chosen])?;
            if chosen.typed() {
                Had::Typed(chosen)
            } else {
                Had::Read(read(&chosen)?)
            }
        }
        Given::Generated(length) => {
            anyhow::ensure!(
                atomos_vault::SECRET_LENGTHS.contains(&length),
                "a secret of {length} characters: --length is between {} and {}",
                atomos_vault::SECRET_LENGTHS.start(),
                atomos_vault::SECRET_LENGTHS.end()
            );
            asking.ready(&[&passphrase])?;
            Had::Drawn(length)
        }
    };
    asked_for_opening(asking)?;
    let secret: Buffer = match had {
        Had::Read(bytes) => Buffer::from(bytes.expose_secret()),
        Had::Typed(chosen) => Buffer::from(read(&chosen)?.expose_secret()),
        Had::Drawn(length) => {
            let made = atomos_vault::random_secret(length).context("making the secret")?;
            Buffer::from(made.expose_secret().as_bytes())
        }
    };
    // Nothing given, or standard input that ended: an empty entry would be
    // delivered to a machine as its secret, and fail there instead of here.
    if secret.expose_secret().is_empty() {
        anyhow::bail!(
            "nothing was given for {entry:?} -- an empty line, an empty file, or standard input \
             that ended -- and an empty secret is not one. Nothing in the vault was changed"
        );
    }

    let route = output.route(format!("Store {entry} in {}", path.display()));
    let opening = route.add(OPENING);
    let storing = route.add(match given {
        Given::Generated(length) => format!("Store {length} letters and digits as entry {entry}"),
        Given::Chosen(_) => format!("Store entry {entry}"),
    });
    let writing = route.add("Seal and write the vault");
    route.plan();
    let (mut guard, mut vault) = route.run(opening, || guarded(config, asking))?;
    route.run(storing, || {
        vault.put(entry, &secret).context("putting it in")
    })?;
    route.run(writing, || guard.write(&vault))?;

    let mut summary = Summary::new("Entry stored");
    summary.row(["Vault", &path.display().to_string()]);
    summary.row(["Entry", entry]);
    if let Given::Generated(length) = given {
        summary.row([
            "Length",
            &format!("{length} letters and digits, never shown"),
        ]);
    }
    summary.row(["Entries", &names(path)?.len().to_string()]);
    output.summary(&summary);
    Ok(())
}

/// An entry a person may name: a name as every name of the configuration is
/// written (docs/schema/rules.md#names), which a `vault:` reference can then
/// name -- and so none of atomos's own, whose underscores (`ca_root`,
/// `wireguard_<network>`) no such name has: a root set by hand would be one
/// nothing checked. Asked before anything is typed: a name refused after the
/// passphrase, the key derived from it and the secret is a person asked for
/// all three for nothing.
fn ours(entry: &str) -> Result<(), Error> {
    use atomos_config::schema::units;
    if atomos_dns::name::is_name(entry, atomos_brake::kept::NAME) {
        return Ok(());
    }
    anyhow::bail!(
        "{entry:?} is not a name an entry can have: {}. An underscore is in the names atomos \
         keeps itself -- the CA's issuing intermediates and the WireGuard keys, which the \
         build makes and `atomos key rotate` makes anew",
        units::name_expected(atomos_brake::kept::NAME)
    )
}

/// Give the entry `from` the name `to`. What references `from` has to say
/// `to` afterwards: said where the configuration does.
///
/// # Errors
///
/// If the vault cannot be opened, holds no `from` or a `to` already, a name is
/// not usable, or the file cannot be written.
pub(crate) fn rename(
    config: &Path,
    (from, to): (&str, &str),
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    let path = &existing(config)?;
    ours(from)?;
    ours(to)?;
    let held = names(path)?;
    renamable(config, (from, to), |name| {
        held.iter().any(|each| each == name)
    })?;
    asked_for_opening(asking)?;

    let route = output.route(format!("Rename {from} to {to} in {}", path.display()));
    let opening = route.add(OPENING);
    let renaming = route.add(format!("Rename entry {from} to {to}"));
    let writing = route.add("Seal and write the vault");
    route.plan();
    let (mut guard, mut vault) = route.run(opening, || guarded(config, asking))?;
    route.run(renaming, || {
        // Again as the guard read it: another command may have written the
        // vault before the lock was taken.
        renamable(config, (from, to), |name| vault.holds(name))?;
        let secret = vault.get(from).context("taking it out")?;
        vault.put(to, &secret).context("putting it in")?;
        vault.remove(from);
        Ok::<_, anyhow::Error>(())
    })?;
    route.run(writing, || guard.write(&vault))?;

    let mut summary = Summary::new("Entry renamed");
    summary.row(["Vault", &path.display().to_string()]);
    summary.row(["Entry", &format!("{from} is {to} now")]);
    for change in to_change(config, (from, to)) {
        summary.row(["To change", &change]);
    }
    output.summary(&summary);
    Ok(())
}

/// Where `vault:<from>` is still referred to once the entry is called `to`:
/// in the project's file `config` and in every one of its machines', each
/// file said once, with the lines it names the entry on.
fn to_change(config: &Path, (from, to): (&str, &str)) -> Vec<String> {
    let mut files = vec![config.to_owned()];
    for place in crate::reading::places(Some(config)).unwrap_or_default() {
        if let crate::reading::Place::Machine { file, .. } = place
            && !files.contains(&file)
        {
            files.push(file);
        }
    }
    let mut said = Vec::new();
    for file in files {
        let referenced = std::fs::read_to_string(&file)
            .unwrap_or_default()
            .lines()
            .enumerate()
            .filter(|(_, line)| {
                line.split(|character: char| {
                    !(character.is_ascii_alphanumeric() || "_:-".contains(character))
                })
                .any(|word| word == format!("vault:{from}"))
            })
            .map(|(index, _)| (index + 1).to_string())
            .collect::<Vec<_>>();
        if !referenced.is_empty() {
            said.push(format!(
                "vault:{from} on line(s) {} of {}, which has to say vault:{to}",
                referenced.join(", "),
                file.display()
            ));
        }
    }
    said
}

/// Refused where the vault of `config`, which `holds` an entry by its name,
/// holds no `from`, or a `to` already.
///
/// # Errors
///
/// As said.
fn renamable(
    config: &Path,
    (from, to): (&str, &str),
    holds: impl Fn(&str) -> bool,
) -> Result<(), Error> {
    if !holds(from) {
        anyhow::bail!(
            "the vault holds no entry called {from:?}; `atomos vault list {}` says what it holds",
            config.display()
        );
    }
    if holds(to) {
        anyhow::bail!(
            "the vault holds an entry called {to:?} already: renaming {from:?} to it would take \
             that secret with no way back. Remove it first, if that is what is meant"
        );
    }
    Ok(())
}

/// Open the vault, every entry and every compartment in it: whether the
/// administrator's key opens it, each entry is what was sealed, and each
/// machine's compartment keeps its passphrase and its vault together, the
/// vault opening with the passphrase -- said entry by entry.
///
/// # Errors
///
/// If the vault cannot be opened, or an entry or a compartment does not
/// open.
pub(crate) fn verify(config: &Path, asking: &Asking, output: &Output) -> Result<(), Error> {
    let path = &existing(config)?;
    asked_for_opening(asking)?;
    let held = names(path)?;
    let compartments: Vec<Compartment> = project::read(&read_vault(path)?)
        .context(format!("reading {}", path.display()))?
        .compartments()
        .cloned()
        .collect();

    let route = output.route(format!("Check {}", path.display()));
    let opening = route.add(OPENING);
    let opening_each = route.add(format!("Open each of its {} entries", held.len()));
    let opening_compartments = route.add(format!(
        "Open each of its {} compartments, and what each keeps",
        compartments.len()
    ));
    route.plan();
    let vault = route.run(opening, || opened(config, asking))?;
    route.run(opening_each, || {
        for name in &held {
            vault
                .get(name)
                .with_context(|| format!("the entry {name:?} does not open"))?;
        }
        Ok::<_, anyhow::Error>(())
    })?;
    route.run(opening_compartments, || {
        for compartment in &compartments {
            match compartment.kept() {
                // A machine's vault, opened by its passphrase.
                Keeps::Machine(_) => {
                    kept_in(&vault.compartment(compartment)?, compartment, path)?;
                }
                // The root, read as one (Q-485).
                Keeps::Signing(Signing::CaRoot) => {
                    crate::derived::root_of(&vault)
                        .with_context(|| format!("{compartment} keeps no CA root that reads"))?;
                }
            }
        }
        Ok::<_, anyhow::Error>(())
    })?;

    let mut summary = Summary::new("Vault checked");
    summary.row(["Vault", &path.display().to_string()]);
    summary.row(["Entries", &format!("{}, each opened", held.len())]);
    summary.row([
        "Compartments",
        &format!("{}, each opened", compartments.len()),
    ]);
    summary.row([
        "Encrypted to",
        &format!("{} administrator key(s)", vault.recipients().count()),
    ]);
    output.summary(&summary);
    Ok(())
}

/// Print the secret `entry` on standard output -- only with `reveal`, which
/// says that is what is wanted (Q-224). As it was put in, where it is text;
/// in base64, said on the side, where it is not.
///
/// # Errors
///
/// Without `reveal`; if the vault cannot be opened or holds no such entry.
pub(crate) fn show(
    config: &Path,
    entry: &str,
    reveal: bool,
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    existing(config)?;
    if !reveal {
        anyhow::bail!(
            "show prints {entry:?} on this terminal, where its scrollback, a shell's history of \
             it and a screen recording keep it: say --reveal to mean that"
        );
    }
    // An entry of a compartment by its compartment's name before it, a
    // machine's own passphrase as `machines/<machine>/passphrase` (Q-489):
    // the compartment named before anything is asked.
    let compartment = entry
        .rsplit_once('/')
        .map(|(compartment, name)| {
            Compartment::named(compartment)
                .map(|compartment| (compartment, name))
                .with_context(|| format!("{entry:?} names no entry of a compartment"))
        })
        .transpose()?;
    asked_for_opening(asking)?;
    let vault = opened(config, asking)?;
    let secret = secret_of(&vault, entry, compartment).with_context(|| {
        format!(
            "the vault holds no entry called {entry:?}; `atomos vault list {}` says what it holds",
            config.display()
        )
    })?;
    let bytes = secret.expose_secret();
    if let Ok(text) = std::str::from_utf8(bytes) {
        atomos_output::answer(text);
    } else {
        output.note(&format!(
            "{entry} is no text, and is printed in base64 -- `base64 -d` gives its bytes back"
        ));
        atomos_output::answer(&atomos_cryptography::base64::encode(bytes));
    }
    Ok(())
}

/// The secret `entry` of `vault`: an entry of its own, or, where `in_one`
/// names it, the entry of a compartment -- what `show` prints, and what a
/// machine's backups are opened again from (keys-review F-04).
///
/// # Errors
///
/// No such entry or compartment, or one that does not open.
fn secret_of(
    vault: &project::Vault,
    entry: &str,
    in_one: Option<(Compartment, &str)>,
) -> Result<Buffer, Error> {
    match in_one {
        Some((compartment, name)) => {
            let body = vault.compartment(&compartment)?;
            let value = body.get(name)?;
            Ok(Buffer::from(value.expose_secret()))
        }
        None => Ok(vault.get(entry)?),
    }
}

/// Whether `passphrase` is one to encrypt an administrator's key under:
/// held to the password policy's standard (decision 0270) -- fifteen
/// characters at least, not on the list of compromised passwords, no word
/// of atomos's made into one -- whatever a project writes for its persons:
/// the key is the person's for every project they administer, and whoever
/// comes by its file -- a backup, a laptop left behind -- can try
/// passphrases against it offline for as long as they like. And typed in
/// its normal form already: OpenSSH, which reads the key too, takes the
/// bytes typed and normalises nothing, so a passphrase that changes under
/// normalisation would open the key in one and not the other.
pub(crate) fn strong(passphrase: &SecretBox<str>) -> Result<(), Error> {
    let typed = passphrase.expose_secret();
    anyhow::ensure!(
        !typed.is_empty(),
        "an empty passphrase -- an empty line, or standard input that ended -- encrypts the key \
         under nothing; no key was made"
    );
    let list = atomos_password_policy::blocklist::Blocklist::extensive_standard()
        .context("reading the list of compromised passwords this release ships")?;
    let normal = atomos_password_policy::policy::Policy::default()
        .judge(
            typed,
            &atomos_password_policy::policy::Context::default(),
            &list,
        )
        .map_err(|refusal| {
            anyhow::anyhow!(
                "that passphrase is too weak for an administrator's key, which whoever comes by \
                 its file can try passphrases against: {}; no key was made",
                atomos_error::said(&refusal)
            )
        })?;
    anyhow::ensure!(
        atomos_cryptography::secret::equal(normal.expose_secret().as_bytes(), typed.as_bytes()),
        "that passphrase holds characters of another form than their normal one -- full-width \
         letters, a ligature, an accent typed apart -- and OpenSSH, which reads the key too, \
         takes the bytes as typed: type it in plain characters; no key was made"
    );
    Ok(())
}

/// Destroy an entry and the secret it holds -- or, named
/// `machines/<machine>`, a machine's compartment (`compartment_deleted`),
/// confirmed by the machine's name: `named` is the name `--yes` was given.
///
/// # Errors
///
/// If the vault cannot be opened or written, a name with a `/` is no
/// compartment's, there is no such entry or compartment, a compartment's
/// deletion is not confirmed, or a name is given for an entry, which no name
/// confirms.
pub(crate) fn delete(
    config: &Path,
    entry: &str,
    named: Option<&str>,
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    let path = &existing(config)?;
    // No entry's name has a `/`: a compartment's is named before anything
    // is asked.
    if entry.contains('/') {
        let compartment =
            Compartment::named(entry).with_context(|| format!("{entry:?} names no compartment"))?;
        return compartment_deleted(config, &compartment, named, asking, output);
    }
    if let Some(name) = named {
        anyhow::bail!(
            "--yes={name} confirms the deletion of a machine's vault by the machine's name, and \
             {entry} is an entry of the vault, which no name confirms: --yes alone says nobody is \
             there"
        );
    }
    asked_for_opening(asking)?;

    let route = output.route(format!("Delete {entry} from {}", path.display()));
    let opening = route.add(OPENING);
    let removing = route.add(format!("Delete entry {entry}"));
    let writing = route.add("Seal and write the vault");
    route.plan();
    let (mut guard, mut vault) = route.run(opening, || guarded(config, asking))?;
    route.run(removing, || {
        anyhow::ensure!(
            vault.remove(entry),
            "the vault holds no entry called {entry:?}; `atomos vault list {}` says what it holds",
            config.display()
        );
        Ok(())
    })?;
    route.run(writing, || guard.write(&vault))?;

    let mut summary = Summary::new("Entry deleted");
    summary.row(["Vault", &path.display().to_string()]);
    summary.row(["Entry", entry]);
    summary.row(["Entries", &names(path)?.len().to_string()]);
    output.summary(&summary);
    Ok(())
}

/// Take the machine's compartment `compartment` out of the vault of the
/// project whose file is `config`, and its witness out of the machine's
/// keys directory ([`MACHINE_VAULT_KEPT`]): the machine's own vault, which
/// the next build makes anew under a passphrase and a master key of its
/// own, for the machine to be installed anew from (Q-489). Either alone is
/// taken too: a witness whose compartment is gone is what a build refuses.
/// Said and confirmed by the machine's name before anything is asked
/// ([`confirmed_by_name`]), `named` the name `--yes` was given.
///
/// # Errors
///
/// If neither is there, the deletion is not confirmed, the vault cannot be
/// opened or written, or the witness cannot be taken away.
fn compartment_deleted(
    config: &Path,
    compartment: &Compartment,
    named: Option<&str>,
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    let path = &beside(config);
    let machine = match compartment.kept() {
        Keeps::Machine(machine) => machine,
        Keeps::Signing(key) => anyhow::bail!(
            "{compartment} keeps the project's {}; no build makes it where it is missing: it is \
             made anew by `atomos key rotate {}`, never taken out -- nothing was changed",
            signing_said(key),
            crate::key::word(signing_rotated(key))
        ),
    };
    let witnessed = witness(config, machine);
    // By the vault's names, in the clear: nobody is asked to confirm the
    // deletion of what is not there.
    let sealed =
        project::read(&read_vault(path)?).with_context(|| format!("reading {}", path.display()))?;
    anyhow::ensure!(
        sealed.compartments().any(|kept| kept == compartment) || is_witnessed(&witnessed)?,
        "the vault holds no compartment called {:?}; `atomos vault list {}` says what it holds",
        compartment.name(),
        config.display()
    );
    confirmed_by_name((compartment, machine), named, asking, output)?;
    asked_for_opening(asking)?;

    let route = output.route(format!("Delete {compartment} from {}", path.display()));
    let opening = route.add(OPENING);
    let removing = route.add(format!("Delete compartment {compartment}"));
    let writing = route.add(format!(
        "Seal and write the vault, then take {} away",
        witnessed.display()
    ));
    route.plan();
    let (mut guard, mut vault) = route.run(opening, || guarded(config, asking))?;
    route.run(removing, || {
        vault
            .keep(compartment, &Body::default())
            .context("taking it out")
    })?;
    route.run(writing, || {
        guard.write(&vault)?;
        // The witness after the vault: a crash between leaves it, and the
        // next build refuses until this is done again.
        match std::fs::remove_file(&witnessed) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                Err(error).with_context(|| format!("taking {} away", witnessed.display()))
            }
            _ => Ok(()),
        }
    })?;

    let mut summary = Summary::new("Compartment deleted");
    summary.row(["Vault", &path.display().to_string()]);
    summary.row(["Compartment", &compartment.name()]);
    summary.row([
        "Next build",
        &format!(
            "makes {machine}'s own vault anew, under a new passphrase and master key: install \
             {machine} anew from that image -- its pools and the backups made before open with \
             the old vault alone"
        ),
    ]);
    output.summary(&summary);
    Ok(())
}

/// What a key the project signs with is, as a person reads it.
pub(crate) fn signing_said(key: Signing) -> &'static str {
    match key {
        Signing::CaRoot => "CA root, which signs every machine's issuing intermediate",
    }
}

/// The kind `atomos key rotate` makes a key the project signs with anew
/// by.
pub(crate) const fn signing_rotated(key: Signing) -> crate::command_line::arguments::Rotated {
    match key {
        Signing::CaRoot => crate::command_line::arguments::Rotated::CaRoot,
    }
}

/// The deletion of `compartment`, a machine's own vault, confirmed by the
/// machine's name, as writing over a disk is by the disk's (`atomos
/// installer write`): typed in full by the person at the terminal, or,
/// where nobody is asked, given as `--yes=<machine>` -- `named`. A vault
/// made anew is a machine installed anew, whose pools and backups made
/// before open with the old vault alone; nothing assumes it.
///
/// # Errors
///
/// Another machine's name given, none given under `--yes`, nobody on a
/// terminal to ask, or another word typed: nothing is changed.
fn confirmed_by_name(
    (compartment, machine): (&Compartment, &str),
    named: Option<&str>,
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    if asking.yes() {
        return match named {
            Some(given) if given == machine => Ok(()),
            Some(given) => anyhow::bail!(
                "--yes={given} names another machine than {machine}, whose own vault \
                 {compartment} keeps: nothing was changed"
            ),
            None => anyhow::bail!(
                "deleting {compartment}, the machine {machine}'s own vault, is confirmed by the \
                 machine's name, under --yes as well: --yes={machine} -- nothing was changed"
            ),
        };
    }
    let question = format!(
        "{compartment}, the machine {machine}'s own vault and its passphrase, will be deleted: \
         the next build makes them anew, and {machine}'s pools and the backups made before open \
         with the old vault alone."
    );
    let asked = output.suspended(|| atomos_tui::confirm(&question, machine));
    crate::admin::confirmation(
        asked,
        format!(
            "deleting {compartment} is confirmed by typing {machine} on a terminal, or with \
             --yes={machine}"
        ),
    )
}

/// Every name in a vault, without opening it.
///
/// No passphrase: the names are stored in the clear on purpose, so that this
/// and the check step can both answer "is that entry there" without anybody
/// typing anything.
///
/// # Errors
///
/// If the file cannot be read or is not a vault.
pub(crate) fn list(config: &Path, output: &Output) -> Result<(), Error> {
    let path = &existing(config)?;
    let route = output.route(format!("List {}", path.display()));
    let reading = route.add("Read the entry and compartment names, which are in the clear");
    route.plan();
    let (names, compartments) = route.run(reading, || {
        let written = read_vault(path)?;
        let sealed = project::read(&written).context(format!("reading {}", path.display()))?;
        Ok::<_, Error>((
            sealed.names().map(str::to_owned).collect::<Vec<_>>(),
            sealed
                .compartments()
                .map(Compartment::name)
                .collect::<Vec<_>>(),
        ))
    })?;

    let mut summary = Summary::new(format!("Vault {}", path.display()));
    summary.row(["Entries", &names.len().to_string()]);
    if !names.is_empty() {
        summary.section("Names");
        for name in names {
            summary.row([name]);
        }
    }
    // What atomos keeps of its own (Q-489): each compartment by its name,
    // which is in the clear, and nothing of what it holds.
    if !compartments.is_empty() {
        summary.section("Compartments");
        for compartment in compartments {
            summary.row([compartment]);
        }
    }
    output.summary(&summary);
    Ok(())
}

/// Every name in a vault, for a caller that wants them rather than a report.
///
/// # Errors
///
/// If the file cannot be read or is not a vault.
pub(crate) fn names(path: &Path) -> Result<Vec<String>, Error> {
    let written = read_vault(path)?;
    let sealed = project::read(&written).context(format!("reading {}", path.display()))?;
    Ok(sealed.names().map(str::to_owned).collect())
}

/// Every name in the vault at `path` and every compartment it keeps,
/// without opening it: both are in the clear.
///
/// # Errors
///
/// As [`names`].
pub(crate) fn names_and_compartments(
    path: &Path,
) -> Result<(Vec<String>, Vec<Compartment>), Error> {
    let written = read_vault(path)?;
    let sealed = project::read(&written).context(format!("reading {}", path.display()))?;
    Ok((
        sealed.names().map(str::to_owned).collect(),
        sealed.compartments().cloned().collect(),
    ))
}

/// The text of the vault at `path`.
fn read_vault(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).context(format!("cannot read the vault at {}", path.display()))
}

/// The vault beside a configuration, when there is one.
///
/// Asked before anything else — before a passphrase is typed for a vault that
/// is not there — and answered with what makes one.
pub(crate) fn existing(config: &Path) -> Result<PathBuf, Error> {
    let path = beside(config);
    if !path.exists() {
        anyhow::bail!(
            "there is no vault at {}; {}, encrypted to the project's administrators",
            path.display(),
            made_for(config)?
        );
    }
    Ok(path)
}

/// The project's vault beside `config`, its guard taken and the vault read
/// through it, opened with the administrator's key -- the key opened first,
/// so that the lock is held for the vault's own read, change and write
/// alone, never for the key's derivation.
///
/// # Errors
///
/// As [`administrator_key`], [`Guard::taken`] and [`Guard::opened_with`].
fn guarded(config: &Path, asking: &Asking) -> Result<(Guard, project::Vault), Error> {
    let key = administrator_key(asking)?;
    let guard = Guard::taken(config)?;
    let vault = guard.opened_with(&key)?;
    Ok((guard, vault))
}

/// How long a build waits for another to be done writing the project's
/// vault: what it writes -- a root, a key, a machine's passphrase -- takes
/// the vault's key derivation and a few files, seconds; a lock held past
/// this is a build stuck, or a recovery ceremony whose person is still
/// writing its words down, which is said, naming its holder
/// ([`Holder`]), rather than waited on for ever.
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// The vault's lock's file, in the project's keys directory.
const LOCK: &str = "vault.lock";

/// The lock of the vault at `path`, taken -- `vault.lock` in the keys
/// directory beside it, which is the operator's and kept out of the
/// repository already: held
/// while what is in the vault is read again, changed and written, so that
/// two builds at once -- two machines of one project -- never write over
/// what the other kept, and a second root is never made beside a first one
/// every machine already trusts ([`crate::material::locked`]). Let go the
/// moment it is dropped. Waited for, polled, for `wait` at most. Held, it
/// says in its file what holds it and since when -- another command of
/// atomos, until its holder says it is more ([`Held::record`]).
///
/// # Errors
///
/// The lock file cannot be opened or locked, or another holds it past
/// `wait`, naming it -- and what holds it and since when, where its
/// record says so and the process it names is still there.
fn locked(path: &Path, wait: std::time::Duration) -> Result<Held, Error> {
    let keys = crate::material::beside(path);
    crate::material::make(&keys)?;
    let lock = keys.join(LOCK);
    match crate::material::locked(
        &lock,
        &format!("writing {} of this project", path.display()),
        wait,
    ) {
        Ok(lock) => {
            let held = Held { lock };
            held.record(Holder::Command);
            Ok(held)
        }
        // Held past the wait is the one refusal with no error of the
        // system's under it: an opening or a lock the kernel refused carries
        // one, and says it alone.
        Err(refused) if refused.downcast_ref::<std::io::Error>().is_none() => {
            match std::fs::read_to_string(&lock)
                .ok()
                .as_deref()
                .and_then(Record::read)
                .filter(Record::is_live)
            {
                Some(record) => Err(refused.context(record.said())),
                None => Err(refused),
            }
        }
        Err(refused) => Err(refused),
    }
}

/// What holds a project's vault's lock, as its record says it to a command
/// the lock is refused to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Holder {
    /// The recovery key's ceremony, made or replaced: its words shown,
    /// written down and typed back, the lock held throughout, so that what
    /// the vault holds when the key is written in is what was checked
    /// before its words were shown.
    RecoveryCeremony,
    /// Any other command of atomos that writes the vault: seconds.
    Command,
}

impl Holder {
    /// Its word in the record.
    fn word(self) -> &'static str {
        match self {
            Self::RecoveryCeremony => "recovery-ceremony",
            Self::Command => "command",
        }
    }

    /// The holder whose word is `word`.
    fn of(word: &str) -> Option<Self> {
        [Self::RecoveryCeremony, Self::Command]
            .into_iter()
            .find(|holder| holder.word() == word)
    }
}

/// The first line of a lock's record: what tells it from anything else a
/// lock's file might hold.
const RECORD: &str = "atomos vault lock";

/// A project's vault's lock, held, its record of what holds it and since
/// when written in its file: read by a command the lock is refused to, so
/// that it says what it waits for. The record is advice beside the lock,
/// never the lock: `flock(2)` on the open file decides alone, whatever the
/// file holds, and a record missing, cut short or left by a process that is
/// gone is said as no record at all. Taken out of the file, through the
/// descriptor that holds the lock, the moment before the lock is let go.
#[derive(Debug)]
struct Held {
    /// The lock.
    lock: atomos_syscall_process::locked::Locked,
}

impl Held {
    /// `holder`, from now, by this process, written as the lock's record in
    /// the place of what it held: by the descriptor that holds the lock, at
    /// its start, so that no other process writes it meanwhile. A record
    /// that cannot be written is left out -- the lock holds all the same,
    /// and a command refused it says no holder.
    fn record(&self, holder: Holder) {
        use std::os::unix::fs::FileExt as _;

        let since = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let text = format!(
            "{RECORD}\nholder: {}\nsince: {since}\ncommand: {}\nprocess: {}\n",
            holder.word(),
            command_line(),
            std::process::id()
        );
        let file = self.lock.file();
        let _ = file
            .set_len(0)
            .and_then(|()| file.write_all_at(text.as_bytes(), 0));
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        // The record taken out while the lock is still held -- the lock is
        // let go after, as its field is dropped -- so that nothing of it is
        // left once it is.
        let _ = self.lock.file().set_len(0);
    }
}

/// A lock's record, read.
#[derive(Debug, PartialEq, Eq)]
struct Record {
    /// What holds the lock.
    holder: Holder,
    /// Since when, in seconds since the epoch.
    since: u64,
    /// The command that holds it: the program and its subcommands.
    command: String,
    /// The process that holds it.
    process: u32,
}

impl Record {
    /// The record `text` holds: none where it is not one whole.
    fn read(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        if lines.next()? != RECORD {
            return None;
        }
        let mut field = |name: &str| {
            lines
                .next()?
                .strip_prefix(name)?
                .strip_prefix(": ")
                .map(str::to_owned)
        };
        let holder = Holder::of(&field("holder")?)?;
        let since = field("since")?.parse().ok()?;
        let command = field("command")?;
        let process = field("process")?.parse().ok()?;
        (lines.next().is_none() && !command.is_empty()).then_some(Self {
            holder,
            since,
            command,
            process,
        })
    }

    /// Whether the process it names is there still: one that is gone left
    /// it as it ended, and holds nothing.
    fn is_live(&self) -> bool {
        self.process != 0 && Path::new("/proc").join(self.process.to_string()).exists()
    }

    /// What holds the lock and since when, as a refused command says it.
    fn said(&self) -> String {
        let since = since_said(self.since);
        let by = format!("{}, process {}", self.command, self.process);
        match self.holder {
            Holder::RecoveryCeremony => format!(
                "the recovery ceremony is open since {since} ({by}): its person is writing the \
                 recovery key's words down and typing them back, and the vault's lock is held \
                 until the key is written in -- let it finish, or end it, and run this again"
            ),
            Holder::Command => {
                format!("another atomos command holds the vault's lock since {since} ({by})")
            }
        }
    }
}

/// `seconds` since the epoch as a person reads the moment: its day and its
/// time of day, at UTC, as every machine of the project tells it alike.
fn since_said(seconds: u64) -> String {
    let day = std::time::SystemTime::UNIX_EPOCH
        .checked_add(std::time::Duration::from_secs(seconds))
        .map_or_else(String::new, |at| {
            atomos_vault::administrator::Day::of(at).to_string()
        });
    let of_the_day = seconds % 86_400;
    format!(
        "{day} {:02}:{:02}:{:02} UTC",
        of_the_day / 3_600,
        of_the_day % 3_600 / 60,
        of_the_day % 60
    )
}

/// The command this process runs, as a lock's record names it
/// ([`command_line_of`] its arguments).
fn command_line() -> String {
    command_line_of(std::env::args_os())
}

/// The command `arguments` run, as a lock's record names it: the program's
/// name and up to two subcommands -- `atomos key create` -- and no argument
/// after them, which may name a file or an entry; `atomos` where the
/// program's name is none a person reads -- none at all, as a process
/// started with no arguments has, or no name of text.
fn command_line_of(mut arguments: impl Iterator<Item = std::ffi::OsString>) -> String {
    let program = arguments
        .next()
        .and_then(|program| {
            Path::new(&program)
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "atomos".to_owned());
    let subcommands = arguments
        .map_while(|argument| argument.into_string().ok())
        .take_while(|argument| {
            argument.starts_with(|first: char| first.is_ascii_lowercase())
                && argument
                    .chars()
                    .all(|each| each.is_ascii_lowercase() || each == '-')
        })
        .take(2);
    std::iter::once(program)
        .chain(subcommands)
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests;

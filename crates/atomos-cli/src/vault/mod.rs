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
//! administrator's key is typed on the terminal
//! with the echo off, or -- when nobody is there to type it, under `--yes` or
//! without a terminal -- read from standard input, one line per answer, which
//! is what a script should be using anyway.

use std::collections::BTreeMap;
use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_cryptography::password::Cost;
use atomos_gettext::Message;
use atomos_output::{Output, Summary};
use atomos_secret::{Buffer, SecretBox};
use atomos_vault::administrator::{PrivateKey, PublicKey};
use atomos_vault::compartment::{Body, Compartment, Kept as Keeps, Signing};
use atomos_vault::{Vault, project};
use atomos_yaml_edit::Replacement;

use crate::command_line::arguments::Rehearsal;

/// The refusal of `--yes` where standard input is the terminal: the
/// answers it would read from it.
const UNASKED: Message = Message::counted(
    "--yes says nobody is there to ask, so %s comes from standard input, on a line -- and \
     standard input is this terminal. Pipe it in",
    "--yes says nobody is there to ask, so %s come from standard input, a line each, in that \
     order -- and standard input is this terminal. Pipe them in",
);

/// The refusal of `--yes` at the terminal, for the `answers` it would read.
fn unasked(answers: &[&str]) -> String {
    atomos_gettext::filled(
        UNASKED.english(Some(answers.len() as u64)),
        &[answers.join(", then ")],
    )
}

/// A count of the administrators a vault is encrypted to.
const ADMINISTRATORS: Message = Message::counted("%s administrator", "%s administrators");

/// A count of the administrators' keys a vault is encrypted to.
const KEYS: Message = Message::counted("%s administrator key", "%s administrator keys");

/// The lines of a file that name a vault's entry renamed, which has to
/// name the new one.
const REFERENCED: Message = Message::counted(
    "vault:%s on line %s of %s, which has to say vault:%s",
    "vault:%s on lines %s of %s, which has to say vault:%s",
);
/// How a vault command has the answers it needs: asked on the terminal, or
/// read from standard input when nobody is there.
pub(crate) struct Asking {
    yes: bool,
    /// The passphrase of the administrator's key, once asked: a command that
    /// builds every machine of a project asks it once.
    key: std::sync::Mutex<Option<SecretBox<str>>>,
    /// The administrator's key, once opened: scrypt costs a second or two,
    /// paid once for the command.
    opened: std::sync::Mutex<Option<PrivateKey>>,
    /// What a question [`Asking::asked`] asks is answered by: the person,
    /// [`Asking::secret`], wherever a command asks.
    answered: fn(&str) -> Result<SecretBox<str>, Error>,
}

impl Asking {
    /// Under `--yes` or not.
    pub(crate) fn new(yes: bool) -> Self {
        Self {
            yes,
            key: std::sync::Mutex::new(None),
            opened: std::sync::Mutex::new(None),
            answered: Self::secret,
        }
    }

    /// It, its questions [`Asking::asked`] asks answered by `answered` in
    /// the person's place: what a test reads a question's words from, as
    /// they are asked, and answers -- so that no test reads its standard
    /// input.
    #[cfg(test)]
    pub(crate) fn answered_by(self, answered: fn(&str) -> Result<SecretBox<str>, Error>) -> Self {
        Self { answered, ..self }
    }

    /// The answer to `what`, nobody watching it being typed: every answer
    /// had first ([`Asking::ready`]), then asked as [`Asking::secret`]
    /// asks it. The one way a command asks a person one secret.
    ///
    /// # Errors
    ///
    /// As [`Asking::ready`] and [`Asking::secret`].
    pub(crate) fn asked(&self, what: &str) -> Result<SecretBox<str>, Error> {
        self.ready(&[what])?;
        (self.answered)(what)
    }

    /// One holding `key` open already: what a test opens a vault with,
    /// nobody asked -- not even for the key's passphrase, which an open key
    /// needs no more, so that no test reads its standard input.
    #[cfg(test)]
    pub(crate) fn holding(key: PrivateKey) -> Self {
        let asking = Self::new(true);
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

    /// It, without `--yes`: a person there, as a test's restore asks one
    /// to type a word at a terminal.
    #[cfg(test)]
    pub(crate) fn attended(self) -> Self {
        Self { yes: false, ..self }
    }

    /// Whether `--yes` says nobody is there to ask.
    pub(crate) fn yes(&self) -> bool {
        self.yes
    }

    /// Whether the administrator's key can be had without waiting on
    /// nobody: what a command that opens the vault only to hold what it reads
    /// to the vault's trust asks before it asks anything, and where not,
    /// does what it can without it -- `atomos journal verify` (the
    /// coordinator's ruling of 2026-12-29 on decision 0349).
    pub(crate) fn can_open(&self) -> bool {
        let there = key_file().is_ok_and(|file| file.try_exists().unwrap_or(true));
        self.can_open_with(there, std::io::stdin().is_terminal())
    }

    /// [`Asking::can_open`], where the administrator's key file is `there`
    /// or not and standard input is a `terminal` or not: the key open
    /// already; or its file there, and its passphrase kept, a person at the
    /// terminal to type it, or `--yes`, which says standard input carries
    /// it. Without a terminal and without `--yes` nothing is read from
    /// standard input, which may be a pipe nobody writes to.
    pub(crate) fn can_open_with(&self, there: bool, terminal: bool) -> bool {
        fn held<T>(slot: &std::sync::Mutex<Option<T>>) -> bool {
            slot.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_some()
        }
        held(&self.opened) || (there && (self.yes || terminal || held(&self.key)))
    }

    /// Before the first step: whether every answer the command needs can be
    /// had ([`answerable`]).
    pub(crate) fn ready(&self, answers: &[&str]) -> Result<(), Error> {
        self.ready_on(std::io::stdin().is_terminal(), answers)
    }

    /// [`Self::ready`], standard input a terminal or not as `terminal` says.
    fn ready_on(&self, terminal: bool, answers: &[&str]) -> Result<(), Error> {
        answerable(self.yes, terminal, answers)
    }

    /// One answer, nobody watching it being typed.
    pub(crate) fn secret(what: &str) -> Result<SecretBox<str>, Error> {
        atomos_tui::secret(what).with_context(|| format!("asking for {what}"))
    }

    /// A new passphrase, atomos's proposal of eleven words offered where a
    /// person is there to take it (`atomos_tui::secret_or_proposal`).
    pub(crate) fn new_passphrase(what: &str) -> Result<SecretBox<str>, Error> {
        let proposal = atomos_recovery::proposal(atomos_recovery::Language::English)
            .context("making a passphrase to propose")?;
        atomos_tui::secret_or_proposal(
            what,
            "A passphrase atomos proposes, eleven words of 2,048 -- write it down where only you \
             find it:",
            &proposal,
        )
        .with_context(|| format!("asking for {what}"))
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
    /// Nobody there to ask and nothing on standard input, or nothing typed.
    pub(crate) fn key_passphrase(&self) -> Result<SecretBox<str>, Error> {
        Self::kept(&self.key, KEY_PASSPHRASE)
    }

    /// `slot`'s answer, asked as `what` the first time and kept.
    fn kept(
        slot: &std::sync::Mutex<Option<SecretBox<str>>>,
        what: &str,
    ) -> Result<SecretBox<str>, Error> {
        let mut kept = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(answer) = kept.as_ref() {
            return Ok(SecretBox::new(Box::from(answer.expose_secret())));
        }
        let asked = Self::secret(what)?;
        *kept = Some(SecretBox::new(Box::from(asked.expose_secret())));
        Ok(asked)
    }
}

/// Whether every answer a command needs, `answers`, can be had, before its
/// first step: under `--yes`, `yes`, nobody is asked, so they come from
/// standard input -- which, when it is the terminal, `terminal`, is a
/// person after all.
///
/// # Errors
///
/// `--yes` with standard input a terminal.
fn answerable(yes: bool, terminal: bool, answers: &[&str]) -> Result<(), Error> {
    if yes && terminal {
        anyhow::bail!("{}", unasked(answers));
    }
    Ok(())
}

/// Whether a changing command is rehearsed or performed (CLI-060), and how
/// a performed one asks: decided once, from `-n/--dry-run`, where the
/// command is read ([`Performance::of`]). A rehearsal holds no [`Asking`],
/// so that nothing in it can ask for a passphrase, open the administrator's
/// key or sign: what would be signed is said by the key's public half
/// ([`public_key`]).
pub(crate) enum Performance {
    /// `-n/--dry-run`: every check made and what would be done said --
    /// nothing written, nothing signed, nobody asked -- under `--yes` or
    /// not, `yes`, which decides whether the run could be answered.
    Rehearsed {
        /// Whether `--yes` says nobody is there to ask.
        yes: bool,
    },
    /// The act done, asking what it needs by this.
    Performed(Asking),
}

impl Performance {
    /// The performance `rehearsal` says, under `--yes` or not.
    pub(crate) fn of(rehearsal: Rehearsal, yes: bool) -> Self {
        if rehearsal.dry_run {
            Self::Rehearsed { yes }
        } else {
            Self::Performed(Asking::new(yes))
        }
    }

    /// Whether it is a rehearsal.
    pub(crate) fn rehearsed(&self) -> bool {
        matches!(self, Self::Rehearsed { .. })
    }

    /// Before the first step: whether every answer the act needs when it
    /// runs, `answers`, can be had ([`answerable`]) -- in a rehearsal as
    /// well, which asks none of them, so that it refuses where its run
    /// would.
    ///
    /// # Errors
    ///
    /// `--yes` with standard input a terminal.
    pub(crate) fn ready(&self, answers: &[&str]) -> Result<(), Error> {
        match self {
            Self::Rehearsed { yes } => answerable(*yes, std::io::stdin().is_terminal(), answers),
            Self::Performed(asking) => asking.ready(answers),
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
        "neither ATOMOS_ADMIN_KEY nor HOME says where the administrator's key is: set          ATOMOS_ADMIN_KEY to its file",
    )?;
    Ok(Path::new(&home).join(".ssh/id_atomos"))
}

/// The question the key's passphrase is asked with.
const KEY_PASSPHRASE: &str = "the passphrase of your administrator key";

/// Where the administrator's seed file is (decision 0452): beside their
/// key, `<key file>.seed` -- `~/.ssh/id_atomos.seed` unless
/// `ATOMOS_ADMIN_KEY` names the key elsewhere -- sealed under the same
/// passphrase.
///
/// # Errors
///
/// As [`key_file`].
pub(crate) fn seed_file() -> Result<PathBuf, Error> {
    let mut name = key_file()?.into_os_string();
    name.push(".seed");
    Ok(PathBuf::from(name))
}

/// The administrator's seed, opened with the passphrase of their key --
/// asked once for the command.
///
/// # Errors
///
/// No seed file, one that is not a seed file or is longer than one, or a
/// passphrase that does not open it.
pub(crate) fn administrator_seed(
    asking: &Asking,
) -> Result<atomos_vault::administrator::seed::Seed, Error> {
    use std::io::Read as _;

    use atomos_vault::administrator::seed::{LONGEST, Sealed};

    let file = seed_file()?;
    let mut text = String::new();
    match std::fs::File::open(&file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => anyhow::bail!(
            "there is no seed file at {}: `atomos admin init <your name>` makes it beside your \
             administrator key",
            file.display()
        ),
        opened => opened
            .and_then(|opened| {
                opened
                    .take(u64::try_from(LONGEST + 1).unwrap_or(u64::MAX))
                    .read_to_string(&mut text)
            })
            .with_context(|| format!("reading {}", file.display()))?,
    };
    let sealed = Sealed::read(&text).with_context(|| format!("reading {}", file.display()))?;
    let passphrase = Asking::kept(&asking.key, KEY_PASSPHRASE)?;
    sealed
        .open(&passphrase)
        .with_context(|| format!("opening {}", file.display()))
}

/// What opening the project's vault beside `project` asks: the passphrase of
/// the administrator's key.
pub(crate) fn opening_asks(_project: &Path) -> Vec<&'static str> {
    vec![KEY_PASSPHRASE]
}

/// Everything opening the project's vault beside `project` asks, asked --
/// before the first step, where a command asks.
///
/// # Errors
///
/// Nobody there to ask and nothing on standard input, or nothing typed.
pub(crate) fn asked_for_opening(project: &Path, asking: &Asking) -> Result<(), Error> {
    asking.ready(&opening_asks(project))?;
    Asking::kept(&asking.key, KEY_PASSPHRASE)?;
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
    let passphrase = Asking::kept(&asking.key, KEY_PASSPHRASE)?;
    let key = PrivateKey::read(&written, &passphrase)
        .with_context(|| format!("opening {}", file.display()))?;
    *opened = Some(key.clone());
    Ok(key)
}

/// The question opening the project's vault is a step of a route by.
const OPENING: &str = "Open the vault with your administrator key";

/// The project's vault beside a project's file, its lock held: the one way
/// a project's vault is written (REQ-VAULT-287). Every command that writes
/// it -- a secret set, generated, renamed or deleted, a machine's vault
/// kept in its compartment, a key derived or rotated, an administrator admitted, appointed,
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
    /// The last vaults this computer wrote of the project, as the lock
    /// found them or as the guard last wrote them ([`written`]).
    written: written::Written,
    /// The copies as the lock found them, which a take-back puts back.
    found: written::Written,
    /// The fingerprint of the key the vault was first opened with through
    /// the guard: whose write it is, which the record of the keys a write
    /// takes out keeps ([`written::Taking`]).
    acting: std::sync::OnceLock<String>,
    /// The lock, let go when the guard is dropped.
    _lock: atomos_syscall_process::locked::Locked,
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
    /// [`LOCK_WAIT`] -- and the vault read.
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
        let written = written::Written::read(&path)?;
        Ok(Self {
            path,
            project: project.to_owned(),
            read,
            made,
            found: written.clone(),
            written,
            acting: std::sync::OnceLock::new(),
            _lock: lock,
        })
    }

    /// `key` the one the guard's writes are made with, where the vault was
    /// opened with no other before: whose write it is.
    ///
    /// # Errors
    ///
    /// A key whose public half cannot be had.
    pub(crate) fn acting(&self, key: &PrivateKey) -> Result<(), Error> {
        let fingerprint = key.public()?.fingerprint();
        // The first stays: a command's writes are made with the key it
        // opened the vault with first.
        let _ = self.acting.set(fingerprint);
        Ok(())
    }

    /// The vault's file.
    pub(crate) fn path(&self) -> &Path {
        &self.path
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
    /// `project` as the command read it, as [`opened_as_read`] holds it: the
    /// guard's project's, read once by the command.
    ///
    /// # Errors
    ///
    /// A `project` other than the one whose vault the guard holds, and as
    /// [`Guard::opened_unanchored`] and [`opened_as_read`].
    pub(crate) fn opened_as_read(
        &self,
        project: &crate::reading::Resolution,
        key: &PrivateKey,
    ) -> Result<project::Vault, Error> {
        anyhow::ensure!(
            beside(project.file()) == self.path,
            "{} is not the project whose vault {} this command holds, and a vault is held to \
             its own project's file alone: nothing was written",
            project.display(),
            self.path.display()
        );
        held_as_read(project, self.opened_unanchored(key)?)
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
        let opened = unsealed(&self.path, written, key)?;
        self.acting(key)?;
        Ok(opened)
    }

    /// `vault` sealed, to be written in the place of the vault the lock
    /// found.
    ///
    /// # Errors
    ///
    /// It cannot be sealed.
    pub(crate) fn prepared(&self, vault: &project::Vault) -> Result<Prepared<'_>, Error> {
        self.preparing(vault, self.read.clone(), true)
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
        self.preparing(vault, None, true)
    }

    /// Refused where the vault the lock found is not in step with the last
    /// one this computer wrote, or is sealed to a key a write here took out
    /// of it ([`written::Standing::held`]): before anything is written, as
    /// every write but a restore's is held.
    ///
    /// # Errors
    ///
    /// As said, or a copy that cannot be read.
    pub(crate) fn held_to_written(&self) -> Result<(), Error> {
        self.written
            .standing(&self.project, self.read.as_deref())?
            .held(&self.project)
            .context("nothing is written")
    }

    /// `vault` sealed, to replace the file that holds `before`, and kept as
    /// the newest of the vaults this computer wrote ([`written`]) -- `held`
    /// where the vault the lock found is to be in step with the newest of
    /// them first, as every write but a restore's holds it.
    fn preparing(
        &self,
        vault: &project::Vault,
        before: Option<String>,
        held: bool,
    ) -> Result<Prepared<'_>, Error> {
        if held {
            self.held_to_written()?;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "the guard seals the project's vault under its lock, the one way it is \
                      written (REQ-VAULT-287)"
        )]
        let text = vault.written().context("sealing the vault")?;
        let copies = self.keeping(&text)?;
        Ok(Prepared {
            guard: self,
            before,
            text,
            copies,
        })
    }

    /// `vault` written in the guarded vault's place, alone: whole, by the one
    /// writer of every file atomos replaces -- and from then what the guard
    /// holds it to.
    ///
    /// # Errors
    ///
    /// It cannot be sealed, the file changed since the lock was taken, or it
    /// cannot be written.
    pub(crate) fn write(&mut self, vault: &project::Vault) -> Result<(), Error> {
        let replacements = self.prepared(vault)?.replacements();
        self.put_in_place(&replacements)
    }

    /// `vault`, put back by `atomos vault restore` into a vault that is not
    /// in step with the last one this computer wrote, written as
    /// [`Guard::write`] writes, without holding it to that one first.
    ///
    /// # Errors
    ///
    /// As [`Guard::write`].
    fn write_back(&mut self, vault: &project::Vault) -> Result<(), Error> {
        let replacements = self
            .preparing(vault, self.read.clone(), false)?
            .replacements();
        self.put_in_place(&replacements)
    }

    /// `text`, the newest vault this computer wrote, put back in the
    /// guarded vault's place as it was sealed, byte for byte.
    ///
    /// # Errors
    ///
    /// A text that is no project's vault, the file changed since the lock
    /// was taken, or one that cannot be written.
    fn put_back(&mut self, text: &str) -> Result<(), Error> {
        let mut replacements = vec![Replacement {
            path: self.path.clone(),
            before: self.read.clone(),
            after: Some(text.to_owned()),
            mode: PRIVATE,
        }];
        replacements.extend(self.keeping(text)?);
        self.put_in_place(&replacements)
    }

    /// The files that keep `text`, the vault about to be written in the
    /// place of the one the lock found, as the newest vault this computer
    /// wrote, and the keys it takes out of the vault, each with its holder
    /// as the project's file names them before the write, today, and by
    /// whom: the administrator the file names for the key the guard's
    /// writes are made with ([`Guard::acting`]) -- nobody where the vault
    /// was opened with none ([`written::Written::keeping`]).
    ///
    /// # Errors
    ///
    /// As [`written::Written::keeping`], or a project's file that does not
    /// read where a key is taken out.
    fn keeping(&self, text: &str) -> Result<Vec<Replacement>, Error> {
        self.written.keeping(text, self.read.as_deref(), || {
            let holders = holders(&self.project)?;
            let by = self
                .acting
                .get()
                .and_then(|acting| holders.get(acting))
                .cloned()
                .unwrap_or_default();
            Ok(written::Taking {
                holders,
                by,
                on: atomos_vault::administrator::Day::today(),
            })
        })
    }

    /// `vault`, made anew, written where there is no vault, as
    /// [`Guard::prepared_anew`] seals it.
    ///
    /// # Errors
    ///
    /// As [`Guard::write`], and a vault there.
    pub(crate) fn write_anew(&mut self, vault: &project::Vault) -> Result<(), Error> {
        let replacements = self.prepared_anew(vault)?.replacements();
        self.put_in_place(&replacements)
    }

    /// `replacements` of the guarded vault and its copies put in place, and
    /// from then what the guard holds the vault to. A record of the keys
    /// taken out that holds no UTF-8 text, written anew, is taken away
    /// first ([`written::Written::unreadable_taken_away`]).
    fn put_in_place(&mut self, replacements: &[Replacement]) -> Result<(), Error> {
        self.written.unreadable_taken_away(replacements)?;
        crate::writing::replaced(replacements)
            .with_context(|| format!("writing the vault at {}", self.path.display()))?;
        self.wrote(replacements);
        Ok(())
    }

    /// `replacements` put in place, the guarded vault's and its copies'
    /// ([`Prepared::replacements`]) among them, alone or together with other
    /// files: from then what the guard holds the vault and its copies to.
    pub(crate) fn wrote(&mut self, replacements: &[Replacement]) {
        if let Some(vault) = replacements
            .iter()
            .find(|replacement| replacement.path == self.path)
        {
            self.read.clone_from(&vault.after);
        }
        self.written.wrote(replacements);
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
            written,
            found,
            _lock: lock,
            ..
        } = self;
        let mut taking = vec![Replacement {
            path: path.clone(),
            before: read,
            after: None,
            mode: PRIVATE,
        }];
        taking.extend(written.back_to(&found));
        crate::writing::replaced(&taking)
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
/// its text, and the replacements that write it and keep it as the newest
/// vault this computer wrote.
pub(crate) struct Prepared<'guard> {
    /// The guard it was sealed by.
    guard: &'guard Guard,
    /// What the file is to hold still when it is written: what the lock
    /// found, or none for a vault made anew.
    before: Option<String>,
    /// The vault's text.
    text: String,
    /// The copies that keep it, and the keys it takes out of the vault
    /// ([`written::Written::keeping`]).
    copies: Vec<Replacement>,
}

impl Prepared<'_> {
    /// The vault's text: what a write opens again before it is put in place.
    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    /// The vault's file to hold the text, for its owner alone, held to what
    /// it held when the lock was taken -- or to none, made anew -- and the
    /// copies that keep it as the newest vault this computer wrote: the
    /// files a write puts in place together with any other
    /// (`atomos_yaml_edit::replaced`), the vault's first, so that a write cut
    /// short is finished by the next command that reads the project.
    pub(crate) fn replacements(&self) -> Vec<Replacement> {
        let mut replacements = vec![Replacement {
            path: self.guard.path.clone(),
            before: self.before.clone(),
            after: Some(self.text.clone()),
            mode: PRIVATE,
        }];
        replacements.extend(self.copies.iter().cloned());
        replacements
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

/// The vault of `project`, opened with the administrator's key and held to
/// the project as the command read it ([`crate::reading::Resolution`]): what a
/// command that only reads its project's file opens -- the file read once
/// for it, its variables filled once (§14b), however often it opens the
/// vault. The file is held to be what the command read: another command
/// that changed it meanwhile -- an administrator appointed, written to the
/// file and the vault's anchor at once, under the vault's lock -- changed
/// what the vault is held to, and this one stops before it writes anything
/// rather than hold the vault to what it read before.
///
/// # Errors
///
/// As [`opened_with`], and a file changed since the command read it.
pub(crate) fn opened_as_read(
    project: &crate::reading::Resolution,
    asking: &Asking,
) -> Result<project::Vault, Error> {
    let path = beside(project.file());
    let key = administrator_key(asking)?;
    held_as_read(project, unsealed(&path, &read_vault(&path)?, &key)?)
}

/// `vault`, of `project`, held to the project as the command read it, as
/// [`opened_as_read`] holds it.
///
/// # Errors
///
/// A file changed since the command read it, or as [`held_to`].
fn held_as_read(
    project: &crate::reading::Resolution,
    mut vault: project::Vault,
) -> Result<project::Vault, Error> {
    anyhow::ensure!(
        crate::reading::hand_written(project.file())? == project.source(),
        "{} was changed after this command read it -- by another command of the project's, \
         as an administrator was admitted or appointed -- and its vault is held to the file \
         as it is now, which this command did not read. Nothing was written: run the command \
         again",
        project.display()
    );
    held_to(
        project.file(),
        &mut vault,
        &anchor_of(project.display(), project.project()),
    )?;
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
    Ok(anchor_of(&display, &read))
}

/// Who the administrators of the project `read`, whose file is `display`,
/// are: what its vault keeps.
fn anchor_of(display: &str, read: &atomos_config::project::Project) -> project::Anchor {
    read.with_places(|places| {
        atomos_config::schema::administrators::anchor(
            display,
            &read.administrators,
            places,
            read.recovery.as_ref(),
        )
    })
}

/// Who holds each key the project whose file is `project` names, by the
/// key's fingerprint: each administrator's, and the keys they renewed from,
/// by their name, and the recovery key's, as [`crate::admin::RECOVERY`] --
/// read before a write that takes one of them out of the vault, whose
/// project's file still names it. A key that does not read is nobody's
/// here: the file's reading says it.
///
/// # Errors
///
/// A file that cannot be read, or does not read.
fn holders(project: &Path) -> Result<BTreeMap<String, String>, Error> {
    use atomos_config::schema::administrators;

    let display = project.display().to_string();
    let (read, _) =
        crate::reading::project_read(project, &display, &crate::reading::hand_written(project)?)?;
    let mut holders = BTreeMap::new();
    for entry in &read.administrators {
        let keys = administrators::read(&display, entry).into_iter().chain(
            administrators::renewed(&display, entry)
                .into_iter()
                .flatten(),
        );
        for record in keys {
            holders.insert(record.key.fingerprint(), entry.name.value.clone());
        }
    }
    if let Some(recovery) = &read.recovery
        && let Ok(key) = PublicKey::read(&recovery.key.value)
    {
        holders.insert(key.fingerprint(), crate::admin::RECOVERY.to_owned());
    }
    Ok(holders)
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
/// What is asked is read from standard input under `--yes`. The vault is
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
            (written, format!("the vault at {}", path.display()))
        }
        BuiltWith::Written(written) => (written.to_owned(), "the machine's own vault".to_owned()),
    };
    let passphrase = if let Some(passphrase) = opened {
        SecretBox::new(Box::from(passphrase.expose_secret()))
    } else {
        asking.asked(&passphrase_asked(&what))?
    };
    let vault = Vault::open(&written, &passphrase).with_context(|| format!("opening {what}"))?;
    Ok((written, passphrase, vault))
}

/// The question the passphrase of the vault `what` -- a machine's, the
/// vault at a file or the machine's own as its build wrote it -- is asked
/// with: by the vault it opens, never "the vault's passphrase", where the
/// project's vault, which the administrator's key opens, is in play too
/// (realuse-r17-4).
fn passphrase_asked(what: &str) -> String {
    format!("the passphrase of {what}")
}

/// What is said where a test opens a machine's passphrase from the
/// project's vault, `name` the machine and `compartment` its compartment:
/// which secret the administrator's key opens, by the name the project's
/// vault keeps it under, before the key's own passphrase is asked.
fn opened_for_a_test(name: &str, compartment: &Compartment) -> String {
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
    anyhow::ensure!(
        named == vault,
        "{} is a project's vault, which a test opens by the name its project keeps it under, \
         {}, beside the project's file",
        vault.display(),
        named.display()
    );
    anyhow::ensure!(
        file.is_file(),
        "{} is a project's vault, which a test opens beside its project's file, {}, and there \
         is none there: name the vault beside the file of the project the image's machine is of",
        vault.display(),
        file.display()
    );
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
        anyhow::bail!(
            "--keys names {}, the keys directory of {name}, and the image is {image}, as it says \
             itself (its IMAGE_ID): {image}'s vault is not {name}'s. Name its own keys \
             directory, {}",
            keys.display(),
            project_keys.join(image).display()
        );
    }
    let project = crate::reading::resolution(&file)?;
    let Some(entry) = project
        .project()
        .machines
        .iter()
        .find(|entry| entry.name.value == name)
    else {
        anyhow::bail!(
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
        );
    };
    let compartment = Compartment::machine(&name)?;
    let held = project::read(written)
        .with_context(|| format!("reading {}", vault.display()))?
        .compartments()
        .any(|kept| *kept == compartment);
    // Gone where a build here kept it, as a build is refused.
    kept_where_witnessed(project.file(), (&compartment, &name), held)?;
    anyhow::ensure!(
        held,
        "{} keeps no {compartment}/{MACHINE_PASSPHRASE}: no build of {name} kept its vault there. \
         `atomos test {}` builds {name} from its configuration and tests it, with `--settings \
         <file>` where a settings file binds it",
        vault.display(),
        vault.with_file_name(entry.file()).display()
    );
    output.note(&opened_for_a_test(&name, &compartment));
    let (passphrase, opened, written) = kept_opened(
        &project,
        (&compartment, &name),
        asking,
        std::convert::identity,
    )?;
    Ok((written, passphrase, opened))
}

/// The machine `machine`'s vault the compartment `compartment` of the
/// vault of `project` keeps, opened as a build opens it: the
/// administrator's key asked for where the command has not asked it yet,
/// the project's vault opened with it and held to the project as the
/// command read it ([`opened_as_read`]), the machine's vault opened by the
/// passphrase kept beside it ([`kept_in`]) and held to the witness a build
/// here kept of it ([`kept_as_witnessed`]) -- what those two refuse passed
/// through `refused`: its passphrase, the vault open and its text. The one
/// opening of a kept machine's vault outside the build's own write: a
/// build's check before it writes ([`witnessed_as_kept`]), a test of an image
/// ([`kept_for_a_test`]) and a test of a machine at the version it runs in
/// the field ([`machine_own`]).
///
/// # Errors
///
/// As [`opened_as_read`], [`kept_in`] and [`kept_as_witnessed`].
fn kept_opened(
    project: &crate::reading::Resolution,
    (compartment, machine): (&Compartment, &str),
    asking: &Asking,
    refused: impl Fn(Error) -> Error,
) -> Result<(SecretBox<str>, Vault, String), Error> {
    let file = project.file();
    asked_for_opening(file, asking)?;
    let body = opened_as_read(project, asking)?.compartment(compartment)?;
    let (own, vault, kept) = kept_in(&body, compartment, &beside(file)).map_err(&refused)?;
    let identity = vault.identity().context("the machine's vault's identity")?;
    kept_as_witnessed(file, (compartment, machine), identity).map_err(refused)?;
    Ok((own, vault, kept))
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
        _ => anyhow::bail!(
            "--keys names {}, which is no machine's keys directory of the project whose vault \
             --vault names: its machines' are in {}",
            keys.display(),
            project_keys.display()
        ),
    }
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

/// The step that makes the vault beside `home`, said as the next step of
/// whoever lacks it: for a project's file, read as `project`, [`made_for`]
/// it; for a file of its own, which has no project (`None`), `atomos vault
/// init`.
///
/// What it says is of the project as the command read it: a command that
/// has read it asks the reading it has, and never reads the file again for
/// this -- `validate` asks it of every machine (roadmap M15.144).
#[must_use]
pub(crate) fn made_by(home: &Path, project: Option<&atomos_config::project::Project>) -> String {
    project.map_or_else(|| initialised(home), |read| made_for(home, read))
}

/// The step that makes the vault of the project whose file is `project`,
/// read as `read`: `atomos vault init`, where it has an owner to encrypt the
/// vault to; and where it lists none yet -- a project checked out as its
/// files alone, an example among them -- `atomos admin init`, which admits
/// the first and makes the vault, since `atomos vault init` refuses such a
/// project.
#[must_use]
fn made_for(project: &Path, read: &atomos_config::project::Project) -> String {
    let display = project.display().to_string();
    if atomos_config::schema::administrators::owners(&display, &read.administrators).is_empty() {
        format!(
            "{display} lists no administrator yet: `atomos admin init {display} <your name> \
             --mail <address>` admits you as its first and makes the vault"
        )
    } else {
        initialised(project)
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
/// new master key, would change: a machine that cannot open what it kept.
/// And sealing draws fresh randomness, so that an image built twice from
/// one project's vault carries the same bytes only because they are kept.
/// So the project's vault alone gives the machine's vault and every key
/// derived from it (keys-review F-04).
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

/// Refuses `wanted`, the entries the machine `name`'s vault is to hold,
/// where one is an entry that never goes onto a machine
/// ([`atomos_vault::NEVER_ON_A_MACHINE`]), whatever refers to it.
///
/// # Errors
///
/// The first such entry, and why it stays in the project's vault.
fn kept_off_the_machine<'a>(
    name: &str,
    wanted: impl IntoIterator<Item = &'a String>,
) -> Result<(), Error> {
    if let Some(entry) = wanted
        .into_iter()
        .find(|entry| atomos_vault::NEVER_ON_A_MACHINE.contains(&entry.as_str()))
    {
        anyhow::bail!(
            "{name}'s vault would hold {entry}, which never goes onto a machine: the project's \
             backup key opens every key the machines deposited (Q-397), the SSH host authority \
             certifies a host every machine takes (decision 0268) -- refer to a secret of the \
             machine's own instead"
        );
    }
    Ok(())
}

/// [`MachineVault`], made or brought up to date from the vault of
/// `project`, opened with the administrator's key ([`opened_as_read`]), for
/// the machine `name` whose configuration refers to `wanted` -- each entry
/// with the fields that refer to it. Each secret is held to the floor of
/// every field that refers to it as it is read: here is where a build reads
/// the vault. Under the vault's lock, read once it is held: another build
/// writing the project's vault meanwhile -- another machine's compartment, a
/// root -- keeps what it wrote.
///
/// # Errors
///
/// A project vault not in step with the last one written here
/// ([`Guard::held_to_written`]) or that does not open, an entry the machine
/// refers to that it does not hold, a secret short of a floor, a
/// compartment that keeps the passphrase or the vault without the other, a
/// compartment gone that a build here kept, or a file that cannot be
/// written.
pub(crate) fn of_the_machine(
    project: &crate::reading::Resolution,
    asking: &Asking,
    name: &str,
    wanted: &BTreeMap<String, Vec<Reason>>,
) -> Result<MachineVault, Error> {
    kept_off_the_machine(name, wanted.keys())?;
    let vault_path = beside(project.file());
    let compartment = Compartment::machine(name)?;
    let key = administrator_key(asking)?;
    let mut guard = Guard::taken(project.file())?;
    // In step with the last vault written here before the compartment is
    // read: one put back is said as such, never as a compartment lost.
    guard.held_to_written()?;
    let mut theirs = guard.opened_as_read(project, &key)?;
    let mut body = theirs.compartment(&compartment)?;
    // Made where the compartment holds nothing, kept where it holds it.
    let (own, mut vault, kept) = if body.is_empty() {
        let (own, vault) = made_anew((&compartment, name), project.file())?;
        (own, vault, None)
    } else {
        let (own, vault, kept) = kept_in(&body, &compartment, &vault_path)?;
        (own, vault, Some(kept))
    };
    // The vault it keeps is the one a build here kept, where one did: read
    // again under the lock, before anything is written.
    let identity = vault.identity().context("the machine's vault's identity")?;
    if kept.is_some() {
        kept_as_witnessed(project.file(), (&compartment, name), identity)?;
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
    let witnessed = witness(project.file(), name);
    if let Some(directory) = witnessed.parent()
        && !is_witnessed(&witnessed)?
    {
        crate::material::keep_file(
            directory,
            MACHINE_VAULT_KEPT,
            witnessed_as(&compartment, identity),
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

/// The machine `name`'s own vault as its compartment of the vault of
/// `project` keeps it -- written as its images carry it -- and the
/// passphrase it opens with, opened as a build opens it ([`kept_opened`]):
/// what a test of an image built already that carries the machine's vault
/// -- a version it runs in the field -- opens a copy of it by, as a build
/// hands its test the vault and the passphrase it had. Whether the vault
/// keeps the machine's compartment at all is read from its names, in the
/// clear (decision 0012), before anything is asked.
///
/// # Errors
///
/// A project vault that cannot be read, a compartment that keeps no vault,
/// and as [`kept_opened`]: one that keeps its vault or its passphrase
/// without the other, or another vault than the one a build here kept.
pub(crate) fn machine_own(
    project: &crate::reading::Resolution,
    asking: &Asking,
    name: &str,
) -> Result<(String, SecretBox<str>), Error> {
    let vault_path = beside(project.file());
    let compartment = Compartment::machine(name)?;
    let held = project::read(&read_vault(&vault_path)?)
        .with_context(|| format!("reading {}", vault_path.display()))?
        .compartments()
        .any(|kept| *kept == compartment);
    anyhow::ensure!(
        held,
        "{} keeps no vault of {name}'s, in {compartment}, though the version it runs carries \
         one: the project's vault is not the one its build kept it in",
        vault_path.display()
    );
    let (own, _, written) = kept_opened(
        project,
        (&compartment, name),
        asking,
        std::convert::identity,
    )?;
    Ok((written, own))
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
/// the project `project`, as the command read it, before it writes
/// anything. First the compartment there wherever a build here kept it
/// ([`kept_where_witnessed`]), read by the vault's names, which are in the
/// clear (decision 0012): asking nobody anything, so that a build without
/// an administrator's key is held to it as well. Then, where it is there and
/// witnessed, the vault it keeps the one a build here kept
/// ([`kept_as_witnessed`]), which the vault opened with the administrator's
/// key `asking` has says. [`of_the_machine`] holds both again under the
/// vault's lock, where a vault would be made or kept.
///
/// # Errors
///
/// A name no compartment can have, a vault that cannot be read or opened, a
/// compartment gone that a build here kept, one that keeps its vault or its
/// passphrase without the other, or one that keeps another vault than the
/// one a build here kept.
pub(crate) fn witnessed_as_kept(
    project: &crate::reading::Resolution,
    name: &str,
    asking: &Asking,
) -> Result<(), Error> {
    let stops = |refused: Error| refused.context("the build stops before it writes anything");
    let compartment = Compartment::machine(name)?;
    let file = project.file();
    let vault_path = beside(file);
    let written = read_vault(&vault_path)?;
    let sealed =
        project::read(&written).with_context(|| format!("reading {}", vault_path.display()))?;
    let held = sealed.compartments().any(|kept| *kept == compartment);
    kept_where_witnessed(file, (&compartment, name), held).map_err(stops)?;
    // Held and witnessed: the vault it keeps is the one a build here kept,
    // which only the vault opened says -- the administrator's key asked
    // now, as the build asks it anyway, and the machine's vault opened
    // once more (measurement 0071: 0.17 to 0.20 s).
    if !held || !is_witnessed(&witness(file, name))? {
        return Ok(());
    }
    kept_opened(project, (&compartment, name), asking, stops).map(|_| ())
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
        let same = vault
            .get(wanted)
            .is_ok_and(|held| atomos_cryptography::secret::equal_held(&held, &secret));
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
    // Read once for the command (§14b): whom the vault is encrypted to, and
    // who its administrators are, from one reading.
    let read = crate::admin::read(config)?;
    let display = config.display().to_string();
    anyhow::ensure!(
        !atomos_config::schema::administrators::owners(&display, &read.administrators).is_empty(),
        "{} lists no administrator, and the vault is encrypted to its administrators: `atomos \
         admin init <your name>` makes the first, and the vault with it",
        config.display()
    );
    let administrators = crate::admin::recipients(config, &read)?;
    crate::admin::vouching::vouched(
        &format!("{} will be encrypted to", path.display()),
        &administrators,
        fingerprints,
        asking,
        output,
    )?;
    let route = output.route(format!("Create vault {}", path.display()));
    let encrypted_to = administrators
        .iter()
        .filter(|each| each.name != crate::admin::RECOVERY)
        .count();
    let writing = route.add(format!(
        "Encrypt it to {} and write it",
        ADMINISTRATORS.english_counted(encrypted_to as u64)
    ));
    route.plan();
    let anchor = anchor_of(&display, &read);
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

/// Where the secret `atomos vault set` puts in comes from (CLI-026): typed
/// on the terminal, a file, standard input, or drawn from the machine's
/// randomness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Given<'a> {
    /// Typed, where standard input is a terminal.
    Typed,
    /// The content of a file, as it is.
    File(&'a Path),
    /// Standard input to its end, `--file -`, after the answers asked
    /// before it.
    Input,
    /// Letters and digits drawn from the machine's randomness, this many.
    Generated(usize),
}

impl<'a> From<Option<&'a Path>> for Given<'a> {
    /// `--file`'s value: `-` standard input, any other a file, and none
    /// typed.
    fn from(file: Option<&'a Path>) -> Self {
        match file {
            Some(file) if file == Path::new("-") => Self::Input,
            Some(file) => Self::File(file),
            None => Self::Typed,
        }
    }
}

/// Put a secret in, or replace the one that is there: as `given` says.
///
/// A file is read before anything is asked, so that a file that is not
/// there costs nobody a passphrase; standard input after the answers asked
/// before it, to its end. A secret is typed only where standard input is a
/// terminal: a run without one names its source (CLI-026).
///
/// # Errors
///
/// If the vault cannot be opened, the name is not usable -- one the
/// register keeps ([`crate::register::untouched`]) among them -- the length
/// of a secret drawn is out of bounds, nothing was given, or the file cannot
/// be written.
pub(crate) fn set(
    config: &Path,
    entry: &str,
    given: Given<'_>,
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    let path = &existing(config)?;
    crate::register::untouched(entry)?;
    ours(entry)?;
    unmade(path, entry)?;
    // Typed: only where a person is at the terminal to type it.
    anyhow::ensure!(
        !matches!(given, Given::Typed) || (std::io::stdin().is_terminal() && !asking.yes()),
        "nobody is there to type the secret for {entry:?}: name where it comes from -- \
         --file <FILE>, --file - for standard input, or --generate"
    );
    // Read from standard input: never from a terminal, which shows what is
    // typed on it and keeps it in its scrollback.
    anyhow::ensure!(
        !matches!(given, Given::Input) || !std::io::stdin().is_terminal(),
        "--file - reads the secret for {entry:?} from standard input, which is a terminal here \
         and would show it as it is typed: leave out --file to type it unseen, or name a file \
         -- --file <FILE>"
    );
    let read = match given {
        Given::File(file) => Some(
            std::fs::File::open(file)
                .and_then(|mut opened| read_secret(&mut opened))
                .with_context(|| {
                    format!("reading the secret for {entry:?} from {}", file.display())
                })?,
        ),
        Given::Generated(length) => {
            anyhow::ensure!(
                atomos_vault::SECRET_LENGTHS.contains(&length),
                "a secret of {length} characters: --length is between {} and {}",
                atomos_vault::SECRET_LENGTHS.start(),
                atomos_vault::SECRET_LENGTHS.end()
            );
            None
        }
        Given::Typed | Given::Input => None,
    };
    asking.ready(&opening_asks(config))?;
    asked_for_opening(config, asking)?;
    let secret: Buffer = match (given, read) {
        (_, Some(buffer)) => buffer,
        (Given::Input, None) => {
            // Its descriptor read itself, with no buffer in ordinary memory.
            atomos_secret::standard_input()
                .and_then(|mut input| read_secret(&mut input))
                .context("reading the secret from standard input")?
        }
        (Given::Generated(length), None) => {
            let made = atomos_vault::random_secret(length).context("making the secret")?;
            Buffer::from(made.expose_secret().as_bytes())
        }
        (_, None) => {
            let typed = asking.asked(&format!("the secret for {entry:?}"))?;
            Buffer::from(typed.expose_secret().as_bytes())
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
        _ => format!("Store entry {entry}"),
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

/// Everything `reader` gives to its end, read straight into secret memory
/// by the one reader of a secret ([`atomos_secret::whole`]): `reader` is
/// handed nothing but the buffer's own room, so that the secret lies in no
/// ordinary memory on its way -- no vector, no text. Unbounded as a file
/// or a pipe is: the memory-lock limit secret memory counts against ends
/// a secret too long to keep, saying so.
///
/// # Errors
///
/// What `reader` failed with.
fn read_secret(reader: &mut impl std::io::Read) -> Result<Buffer, std::io::Error> {
    atomos_secret::whole(reader, usize::MAX).map(Buffer::from)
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

/// An entry of the vault at `path` that atomos did not make for a
/// workload: one it made for a workload's `generated` (roadmap M5.37) --
/// atomos's, whose generation keeps the instant it was made, as no value
/// `--generate` drew does -- is never a person's to set, to rename or to
/// remove: removed, the build would make it again at generation 1, and a
/// number its workload's copies had seen would come back (Q-383). Read in
/// the clear, before anything is asked.
///
/// # Errors
///
/// An entry atomos made for a workload, said with what changes it; a vault
/// that does not read.
fn unmade(path: &Path, entry: &str) -> Result<(), Error> {
    let written = read_vault(path)?;
    let sealed = project::read(&written).context(format!("reading {}", path.display()))?;
    let for_a_workload = sealed.is_generated(entry)
        && sealed
            .generations(entry)
            .is_some_and(|generations| generations.active().since.is_some());
    anyhow::ensure!(
        !for_a_workload,
        "atomos made {entry:?}, and nobody sets, renames or removes it by hand: a value nobody \
         chose is one nobody typed, and its generations only rise -- removed, it would be made \
         again at generation 1. `atomos key rotate workload-secret --of {entry}` makes its next \
         generation, and a workload that is to read another entry names it in its `generated`"
    );
    Ok(())
}

/// Give the entry `from` the name `to`. What references `from` has to say
/// `to` afterwards: said where the configuration does.
///
/// # Errors
///
/// If the vault cannot be opened, holds no `from` or a `to` already, a name is
/// not usable -- one the register keeps ([`crate::register::untouched`])
/// among them -- or the file cannot be written.
pub(crate) fn rename(
    config: &Path,
    (from, to): (&str, &str),
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    let path = &existing(config)?;
    crate::register::untouched(from)?;
    crate::register::untouched(to)?;
    ours(from)?;
    ours(to)?;
    unmade(path, from)?;
    let held = names(path)?;
    renamable(config, (from, to), |name| {
        held.iter().any(|each| each == name)
    })?;
    // Read once for the command (§14b): what the vault is held to, and the
    // machines' files that may name the entry.
    let project = crate::reading::resolution(config)?;
    asked_for_opening(config, asking)?;

    let route = output.route(format!("Rename {from} to {to} in {}", path.display()));
    let opening = route.add(OPENING);
    let renaming = route.add(format!("Rename entry {from} to {to}"));
    let writing = route.add("Seal and write the vault");
    route.plan();
    let (mut guard, mut vault) = route.run(opening, || guarded_as_read(&project, asking))?;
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
    // Where it is still referred to: the project's file and every one of its
    // machines', each of which may name the entry.
    let mut files = vec![config.to_owned()];
    for place in project.places() {
        if let crate::reading::Place::Machine { file, .. } = place
            && !files.contains(&file)
        {
            files.push(file);
        }
    }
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
            summary.row([
                "To change",
                &atomos_gettext::filled(
                    REFERENCED.english(Some(referenced.len() as u64)),
                    &[
                        from.to_string(),
                        referenced.join(", "),
                        file.display().to_string(),
                        to.to_string(),
                    ],
                ),
            ]);
        }
    }
    output.summary(&summary);
    Ok(())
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
    asked_for_opening(config, asking)?;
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
        &KEYS.english_counted(vault.recipients().count() as u64),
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
    asked_for_opening(config, asking)?;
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
/// held to the password policy's standard (decision 0270) -- the
/// cryptography standard's minimum, fifteen characters
/// (`atomos_cryptography::policy::PASSPHRASES`), not on the list of
/// compromised passwords, no word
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
    let normal = atomos_password_policy::policy::Policy::of(
        atomos_cryptography::policy::PASSPHRASES.minimum,
    )
    .context("the standard's minimum of a passphrase")?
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
        atomos_cryptography::secret::equal_held(&normal, passphrase),
        "that passphrase holds characters of another form than their normal one -- full-width \
         letters, a ligature, an accent typed apart -- and OpenSSH, which reads the key too, \
         takes the bytes as typed: type it in plain characters; no key was made"
    );
    Ok(())
}

/// Destroy an entry and the secret it holds -- or, named
/// `machines/<machine>`, a machine's compartment (`compartment_deleted`),
/// confirmed by the machine's name: `named` is the name `--yes` was given.
/// Never an entry atomos made for a workload ([`unmade`]).
///
/// # Errors
///
/// If the vault cannot be opened or written, a name with a `/` is no
/// compartment's, there is no such entry or compartment, a compartment's
/// deletion is not confirmed, a name is given for an entry, which no name
/// confirms, the entry is one the register keeps
/// ([`crate::register::untouched`]), or atomos made it for a workload.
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
    unmade(path, entry)?;
    if let Some(name) = named {
        anyhow::bail!(
            "--yes={name} confirms the deletion of a machine's vault by the machine's name, and \
             {entry} is an entry of the vault, which no name confirms: --yes alone says nobody is \
             there"
        );
    }
    crate::register::untouched(entry)?;
    asked_for_opening(config, asking)?;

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
    asked_for_opening(config, asking)?;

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
            summary.line(name);
        }
    }
    // What atomos keeps of its own (Q-489): each compartment by its name,
    // which is in the clear, and nothing of what it holds.
    if !compartments.is_empty() {
        summary.section("Compartments");
        for compartment in compartments {
            summary.line(compartment);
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

/// The generations of each entry of the project's vault at `path`,
/// read in the clear as its names are (decision 0060 as amended
/// 2026-12-30): none where there is no vault.
///
/// # Errors
///
/// If the file is there and cannot be read or is not a project's vault.
pub(crate) fn generations(
    path: &Path,
) -> Result<atomos_config::workload::projection::Generations, Error> {
    if !path.exists() {
        return Ok(atomos_config::workload::projection::Generations::new());
    }
    let written = read_vault(path)?;
    let sealed = project::read(&written).context(format!("reading {}", path.display()))?;
    Ok(sealed
        .names()
        .filter_map(|name| sealed.generations(name).map(|kept| (name.to_owned(), kept)))
        .collect())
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
            made_for(config, &crate::admin::read(config)?)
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

/// [`guarded`], the vault held to `project` as the command read it
/// ([`Guard::opened_as_read`]).
///
/// # Errors
///
/// As [`administrator_key`], [`Guard::taken`] and [`Guard::opened_as_read`].
fn guarded_as_read(
    project: &crate::reading::Resolution,
    asking: &Asking,
) -> Result<(Guard, project::Vault), Error> {
    let key = administrator_key(asking)?;
    let guard = Guard::taken(project.file())?;
    let vault = guard.opened_as_read(project, &key)?;
    Ok((guard, vault))
}

/// How long a build waits for another to be done writing the project's
/// vault: what it writes -- a root, a key, a machine's passphrase -- takes
/// the vault's key derivation and a few files, seconds; a lock held past
/// this is a build stuck, which is said rather than waited on for ever.
pub(crate) const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// The vault's lock's file, in the project's keys directory.
const LOCK: &str = "vault.lock";

/// The lock of the vault at `path`, taken -- `vault.lock` in the keys
/// directory beside it, which is the operator's and kept out of the
/// repository already: held
/// while what is in the vault is read again, changed and written, so that
/// two builds at once -- two machines of one project -- never write over
/// what the other kept, and a second root is never made beside a first one
/// every machine already trusts ([`crate::material::locked`]). Let go the
/// moment it is dropped. Waited for, by the kernel's own wait in a thread
/// of its own, for `wait` at most.
///
/// # Errors
///
/// The lock file cannot be opened or locked, or another holds it past
/// `wait`, naming it.
fn locked(
    path: &Path,
    wait: std::time::Duration,
) -> Result<atomos_syscall_process::locked::Locked, Error> {
    let keys = crate::material::beside(path);
    crate::material::make(&keys)?;
    crate::material::locked(
        &keys.join(LOCK),
        &format!("writing {} of this project", path.display()),
        wait,
    )
}

pub(crate) mod written;

#[cfg(test)]
pub(crate) mod tests;

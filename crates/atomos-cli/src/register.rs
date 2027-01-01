// SPDX-License-Identifier: Apache-2.0

//! The admission register of a project without a plane, on the command line
//! ([decision 0379](../../../docs/decisions/0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
//! item 15): an owner's computer writes it and reads it before every push.
//!
//! - **`atomos device admit`** admits a machine by its public identity --
//!   its TPM's endorsement key's public area, or a foreign device's
//!   `WireGuard` key -- with its name, site and role;
//! - **`atomos device lock|unlock|revoke|lift|wipe`** decide a machine's
//!   standing -- `wipe` by an order the register logs; locking an
//!   infrastructure machine first says what stands at its site and is
//!   confirmed by the machine's name;
//! - **`atomos publish`** reads it before every push and pushes nothing to
//!   a machine it holds as locked, to be wiped or revoked ([`pushable`]);
//! - **`atomos key rotate administrator`** logs the renewal where the
//!   project keeps a register -- one act, the new key granted to the same
//!   person with the same rights in place of the old, signed by the old
//!   ([`renewed`]) -- and finishes a renewal the register lags behind
//!   ([`lags`]);
//! - **`atomos admin set|remove`** log the list's scope and removal, and
//!   **`atomos key create|rotate recovery`** -- the recovery key made, or
//!   replaced, also by `atomos admin remove --rotate-recovery` -- an act
//!   naming the recovery key ([`listing`], [`recovering`], [`listed`]):
//!   each judged by the register's rule, a renewal's expiry and the
//!   velocity brake before the project's file is written, so that a change
//!   it refuses changes nothing, and kept in the register's directory as
//!   [`PENDING`] until the file says it. The next command that writes the
//!   register finishes an act a run cut short left there: logged where the
//!   file says it, discarded and said where it does not ([`finished`]);
//! - **`atomos admin add`**, by an owner or by the recovery key, logs the
//!   grant of the person's key with its rights where the project keeps a
//!   register ([`Change::Grant`]): a further administrator is in force once
//!   one who may has signed (D-20261228-0305-4), and without a plane several
//!   are as possible as with one (D-20261227-1526-31). Who may sign the
//!   grant is the register's rule's ([`atomos_register::standing`]). Each
//!   entry of the project's file is one person with one key, so that an
//!   administrator's own new key is a renewal, of the same person. Owners
//!   the file admitted before the register was founded are nobody to it:
//!   what they change of the list logs no act of it.
//!
//! Each act is signed by the administrator's key, judged by the register's
//! rule and its velocity brake, and appended to the register's log
//! ([`atomos_register::kept`]), which is kept beside the project's file as
//! `atomos.project.register` -- the project's store, until the store of
//! roadmap M9.38 holds it. The register's first acts, logged by its first
//! write, are the grant of the writing owner's own key, `full`, until the
//! day the project's file says it expires, and
//! -- where the file names one -- the act naming the project's recovery key
//! ([`founding`]), so that the register's history replays from its log
//! alone. Every act is rehearsed by `-n/--dry-run`: made, and judged by the
//! register's rule as the administrator's key would sign it -- known by its
//! public half -- and nothing asked, signed or written (CLI-060).
//!
//! The log's checkpoint is signed by a composite key made from a seed the
//! project's vault keeps, [`SEED`], made on the register's first write and
//! never printed -- written into the vault, as every write of it is, through
//! the vault's guard (REQ-VAULT-287): the command's own, which each function
//! that may make the seed is given. Its public half, the verifier, is kept
//! in the register's directory, so that a push reads the register without
//! the vault.
//!
//! The seed is the record that a register was begun (D-20261225-0413-3):
//! where the vault keeps it -- its entry's name, which a vault keeps in the
//! clear, so that a push reads it without the vault's key -- a directory,
//! verifier or log not there is a register lost ([`Lost`]), never one the
//! project does not keep. Every push and every act is refused until it is
//! put back, and nothing begins a register in its place: a machine it
//! holds as locked, to be wiped or revoked stays so. A register is begun only where the
//! vault keeps no seed, in an order a run cut short finishes ([`opened`]).
//! Whoever can write the project's directory can still replace the
//! register and its verifier together -- a copy older than the register,
//! put back, undoes the acts logged after it, and the seed does not tell
//! it apart -- and whoever can write the vault's file as well can take both
//! away, an entry's name with them: said, not hidden.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Error};
use atomos_cryptography::identity::Public as SeedKeys;
use atomos_ledger::key::{self, Composite, Verifier};
use atomos_output::{Output, Summary};
use atomos_register::act::{Act, ActId, Admission, Body, Kind, Person, Rights, Role, Signed};
use atomos_register::brake::{Alarm, Over};
use atomos_register::checkpoint::origin;
use atomos_register::identity::{Id, Subject};
use atomos_register::kept::{self, Kept};
use atomos_register::standing::{Administrator, Attested, Held, Register, Standing};
use atomos_secret::{Buffer, KEY};
use atomos_syscall_process::locked::{Locked, Untaken};
use atomos_vault::administrator::rights::Grants;
use atomos_vault::administrator::{Day, PrivateKey, PublicKey};

use crate::vault::{self, Performance};

/// The entry of the project's vault that keeps the seed of the register's
/// checkpoint key: one of the names atomos keeps itself, with an
/// underscore. Where the vault keeps it, a register was begun, and a
/// directory, verifier or log not there is a register lost ([`Lost`]),
/// never one the project does not keep (D-20261225-0413-3).
pub(crate) const SEED: &str = "register_checkpoint";

/// The entry of the project's vault that keeps the seed of a register
/// being begun: put before the register's directory is made, and named
/// [`SEED`] once its first head is signed and its verifier kept -- before
/// any act is logged. A register begun under it holds no act, so that a
/// first write cut short is finished from it, never taken for a loss.
pub(crate) const BEGUN: &str = "register_checkpoint_begun";

/// Every entry of the project's vault the register keeps for itself -- the
/// seed of its checkpoint key and the seed of one being begun -- and the
/// project ledger beside it: the seed of the ledger's checkpoint key, its
/// log's origin and the highest checkpoint of it kept (the coordinator's
/// ruling of 2026-12-29 on decision 0349). The one list of them, which the
/// vault's commands refuse to delete, rename or overwrite by
/// ([`untouched`]): a vault without them reads the register or the ledger
/// as never begun (D-20261225-0413-3). The register of the entries atomos
/// itself keeps takes it over (block keykinds).
pub(crate) const ENTRIES: &[&str] = &[
    SEED,
    BEGUN,
    crate::ledger::SEED,
    crate::ledger::ORIGIN,
    crate::ledger::HELD,
];

/// Refused where `entry` is one the register or the ledger keeps in the
/// project's vault ([`ENTRIES`]), before anything is asked: what the
/// vault's commands that delete, rename or overwrite an entry hold each
/// name they change to.
///
/// # Errors
///
/// An entry of [`ENTRIES`].
pub(crate) fn untouched(entry: &str) -> Result<(), Error> {
    anyhow::ensure!(
        !ENTRIES.contains(&entry) || entry == SEED || entry == BEGUN,
        "{entry:?}: atomos keeps this entry for the project ledger; deleting it would make the \
         ledger read as never begun, and renaming or overwriting it would take from the ledger \
         the trust its replica is held to (the coordinator's ruling of 2026-12-29 on decision \
         0349). No command ends or resets a ledger: a ledger begun again, or held to another \
         key, would let a replica rewritten or put back pass. Nothing was written"
    );
    anyhow::ensure!(
        !ENTRIES.contains(&entry),
        "{entry:?}: atomos keeps this entry for the project's register; deleting it would make \
         the register read as never begun, and renaming or overwriting it would take it from \
         the register alike (D-20261225-0413-3). No command ends or resets a register: it is \
         the project's one record of every machine's admission and standing (decision 0379), \
         and a register begun again would undo every lock, wipe and revocation it logged. \
         Nothing was written"
    );
    Ok(())
}

/// What a push says of a project that keeps no register yet -- its vault
/// keeps no seed, and the register's directory is not there: nothing in it
/// holds the machine back, and the register begins with the project's
/// first `atomos device admit`.
pub(crate) const NO_REGISTER_YET: &str = "this project keeps no register yet; the first entry is written by its first `atomos device \
     admit`";

/// The file of the register's directory that keeps its verifier key.
pub(crate) const VERIFIER: &str = "verifier";

/// The file of the register's directory that keeps an act judged and not
/// logged yet: the project's file is written between the two.
pub(crate) const PENDING: &str = "pending";

/// The machines a name names in the register.
const MACHINES: [Subject; 3] = [Subject::Device, Subject::Guest, Subject::Foreign];

/// The directory the register of the project whose file is `project` is
/// kept in: `atomos.project.register`, beside it.
pub(crate) fn directory(project: &Path) -> PathBuf {
    crate::program::beside(project, "register")
}

/// Milliseconds since the epoch, now: when the register's writer logs.
fn now() -> Result<u64, Error> {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("the clock stands before 1970")?;
    u64::try_from(since.as_millis()).context("the clock stands past what a register counts")
}

/// `act`, signed with `key`: the form's refusal said with what was being
/// signed, the act's kind, as the form leaves its subject to its caller.
///
/// # Errors
///
/// The key did not sign the act, or the act is no statement of the one
/// form (`atomos_statement::Unsigned`), each said with the act's kind.
fn signed_by(act: Act, key: &PrivateKey) -> Result<Signed, Error> {
    let kind = act.kind.to_string();
    act.signed(key)
        .with_context(|| format!("signing the register's act `{kind}`"))
}

/// An act of the register of `project`: `kind` of the subject `about`, a
/// `subject`, carrying `body`, with an id of its own.
///
/// # Errors
///
/// Randomness the machine cannot produce.
fn act(
    project: &str,
    kind: Kind,
    (subject, about): (Subject, Id),
    body: Body,
) -> Result<Act, Error> {
    Ok(Act {
        project: project.to_owned(),
        kind,
        id: ActId::new().context("making the act's id")?,
        subject,
        about,
        body,
    })
}

/// The project a register is written for: its name, its recovery key, its
/// file as read.
struct Project {
    /// Its name.
    name: String,
    /// Its recovery key as its file names it, where it names one (Q-384):
    /// what the register's founding names, and a pending act is held to.
    recovery: Option<PublicKey>,
    /// Its file, read.
    read: atomos_config::project::Project,
}

impl Project {
    /// The project whose file is `project`, read.
    ///
    /// # Errors
    ///
    /// A file that does not read.
    fn read(project: &Path) -> Result<Self, Error> {
        let read = crate::admin::read(project)?;
        // Checked as the project was read (`Project::check` validates the
        // recovery key): what does not read was refused there.
        let recovery = read.recovery.as_ref().and_then(|recovery| {
            atomos_config::schema::recovery::read(&project.display().to_string(), recovery)
                .ok()
                .map(|recovery| recovery.key)
        });
        Ok(Self {
            name: read.name.value.clone(),
            recovery,
            read,
        })
    }

    /// The project whose file is `project`, read, where its register is
    /// written here: one without a plane.
    ///
    /// # Errors
    ///
    /// As [`Project::read`], and a project with a plane, whose register is
    /// the plane's.
    fn without_plane(project: &Path) -> Result<Self, Error> {
        let read = Self::read(project)?;
        if let Some(plane) = &read.read.plane {
            anyhow::bail!(
                "{} runs its plane on {}, and the register of a project with a plane is the \
                 plane's, written by the majority of its sites (decision 0379 item 4): `atomos \
                 device` writes the register of a project without one (item 15)",
                read.name,
                plane.value
            );
        }
        Ok(read)
    }

    /// The site of the machine `machine`, as the project's file places it
    /// ([`atomos_config::project::Project::site_of`]): its entry's, or the
    /// project's one site where it has one -- none for a machine the file
    /// does not name. The file was checked as it was read: a site it does
    /// not have, or none in a project of several, was refused there.
    fn site_of(&self, machine: &str) -> Option<String> {
        let entry = self
            .read
            .machines
            .iter()
            .find(|entry| entry.name.value == machine)?;
        let site = self.read.site_of(&self.name, entry).ok().flatten()?;
        Some(site.name.value.clone())
    }

    /// The machines of the project's file placed at `site`, but `machine`.
    fn at_site(&self, site: &str, machine: &str) -> Vec<String> {
        self.read
            .machines
            .iter()
            .map(|entry| entry.name.value.to_string())
            .filter(|name| name != machine && self.site_of(name).as_deref() == Some(site))
            .collect()
    }
}

/// What the project's vault says of the project's register: whether one
/// was begun.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seeded {
    /// It keeps no seed: no register was begun, unless with another vault.
    Unbegun,
    /// It keeps the seed of one being begun, [`BEGUN`]: nothing logged yet.
    Begun,
    /// It keeps the seed, [`SEED`]: a register was begun.
    Kept,
}

/// What the vault beside the project's file `project` says of its
/// register, read from the names of its entries, which a vault keeps in
/// the clear -- so that a push, which opens no vault, reads it too.
/// [`SEED`] wins over [`BEGUN`]: once a register was begun, it was.
///
/// # Errors
///
/// A vault whose presence cannot be told, or that is there and does not
/// read: never taken for one that keeps no seed.
fn seeded(project: &Path) -> Result<Seeded, Error> {
    let path = vault::beside(project);
    if !path
        .try_exists()
        .with_context(|| format!("looking for {}, the project's vault", path.display()))?
    {
        return Ok(Seeded::Unbegun);
    }
    let names = vault::names(&path)?;
    let holds = |name: &str| names.iter().any(|held| held == name);
    Ok(if holds(SEED) {
        Seeded::Kept
    } else if holds(BEGUN) {
        Seeded::Begun
    } else {
        Seeded::Unbegun
    })
}

/// That the register's directory of the project whose file is `project`,
/// whose vault keeps no seed, is not there: one that is was begun with
/// another vault, and is written by nobody until that vault is back.
///
/// # Errors
///
/// A directory there, and one whose presence cannot be told.
fn unseeded(project: &Path) -> Result<(), Error> {
    let root = directory(project);
    anyhow::ensure!(
        !there(&root)?,
        "{} holds a register the project's vault {} keeps no {SEED} for: it was begun with \
         another vault, and no act is logged in it until the vault that keeps its {SEED} is put \
         back. Nothing was written",
        root.display(),
        vault::beside(project).display()
    );
    Ok(())
}

/// The register of the project whose file is `project`, read as its
/// writer will open it -- before anything is asked or made for an act --
/// as [`read`] reads it: refused besides where its directory is there and
/// the vault keeps no seed for it ([`unseeded`]), which no act is logged
/// in.
///
/// # Errors
///
/// As [`read`] and [`unseeded`].
fn to_write(project: &Path, read: &Project, output: &Output) -> Result<Option<kept::Read>, Error> {
    if seeded(project)? == Seeded::Unbegun {
        unseeded(project)?;
    }
    self::read(project, read, output)
}

/// That the register of the project whose file is `project` takes an act
/// now, as far as it can be told before anything is asked: it is not lost
/// ([`Lost`]), and no directory is there that the vault keeps no seed for
/// ([`unseeded`]) -- what every command that may log in it holds to before
/// it asks for a passphrase or shows a word: `atomos key rotate
/// administrator`, `atomos key create|rotate recovery` and `atomos admin
/// set|remove`.
///
/// # Errors
///
/// A project's file that does not read, and as [`to_write`].
pub(crate) fn writable(project: &Path, output: &Output) -> Result<(), Error> {
    let read = Project::read(project)?;
    to_write(project, &read, output).map(|_| ())
}

/// What of a register the project's vault proves begun is not there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Missing {
    /// Its directory.
    Directory,
    /// Its verifier, [`VERIFIER`].
    Verifier,
    /// Its log: no head in its directory.
    Log,
}

/// A register the project's vault proves was begun -- it keeps [`SEED`] --
/// whose directory, verifier or log is not there: never read as none and
/// never begun again (D-20261225-0413-3, the coordinator's ruling of
/// 2026-12-27 13:35). Every push and every act of the register is refused
/// until it is put back, so that a machine it holds as locked, to be
/// wiped or revoked stays so.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the admission register of {project} is lost: {what}, and the project's vault {kept_in} \
     keeps {seed}, so a register was begun (D-20261225-0413-3). Until it is put back, nothing is \
     pushed to any machine and no act of the register is logged, and a machine it holds as \
     locked, to be wiped or revoked stays so. Put {at} back whole, its {verifier} and its log, from the newest copy \
     the project keeps -- its version control, or another copy of its directory: an older copy \
     undoes the acts logged after it, and nothing tells it apart. A push reads it by its \
     {verifier}; the next act holds it to the key the vault's {seed} makes. No command begins a \
     new register in its place",
    what = .missing.said(.directory),
    kept_in = .vault.display(),
    at = .directory.display(),
    seed = SEED,
    verifier = VERIFIER
)]
pub(crate) struct Lost {
    /// The project's name.
    pub(crate) project: String,
    /// The register's directory.
    pub(crate) directory: PathBuf,
    /// The project's vault, which keeps [`SEED`].
    pub(crate) vault: PathBuf,
    /// What is not there.
    pub(crate) missing: Missing,
}

impl Lost {
    /// The register of `project`, whose file is `file`, lost by `missing`.
    fn of(file: &Path, project: &str, missing: Missing) -> Self {
        Self {
            project: project.to_owned(),
            directory: directory(file),
            vault: vault::beside(file),
            missing,
        }
    }
}

impl Missing {
    /// What is not there of the register in `directory`, said.
    fn said(self, directory: &Path) -> String {
        let directory = directory.display();
        match self {
            Self::Directory => format!("{directory} is not there"),
            Self::Verifier => format!("{directory} holds no {VERIFIER}"),
            Self::Log => format!("{directory} holds no log"),
        }
    }
}

/// The seed the project's vault `opened`, at `path`, keeps as `name`: of
/// the register's checkpoint key, or of the ledger's.
///
/// # Errors
///
/// An entry that does not open, or is no seed.
pub(crate) fn seed_of(
    opened: &atomos_vault::project::Vault,
    name: &str,
    path: &Path,
) -> Result<atomos_secret::Key, Error> {
    let held = opened.get(name)?;
    anyhow::ensure!(
        held.expose_secret().len() == KEY,
        "{name} in {} is no seed of {KEY} bytes, and a checkpoint key is made from one",
        path.display()
    );
    Ok(atomos_secret::Key::init_with_mut(|seed| {
        seed.copy_from_slice(held.expose_secret());
    }))
}

/// The register's checkpoint key of the project `name`, made from `seed`,
/// and its verifier, written.
///
/// # Errors
///
/// None a person's input causes: a project's name names a log, and a seed
/// of its length makes a key.
fn signer(name: &str, seed: &atomos_secret::Key) -> Result<(Composite, String), Error> {
    let signer =
        Composite::new(&origin(name), seed).context("making the register's checkpoint key")?;
    let verifier = Verifier::of(&signer)
        .context("the register's checkpoint key's verifier")?
        .write();
    Ok((signer, verifier))
}

/// The register of the project whose file is `project`, named `name`, kept
/// in `root` and begun with the checkpoint key `seed` makes, opened by its
/// writer: never begun ([`Kept::reopen`]), its verifier there and that
/// key's.
///
/// # Errors
///
/// [`Lost`] where its directory, verifier or log is not there, a verifier
/// that is not the key's, and [`kept::Error`].
fn reopened(
    project: &Path,
    name: &str,
    seed: &atomos_secret::Key,
) -> Result<Kept<Composite>, Error> {
    let root = directory(project);
    let lost = |missing| Err(Error::from(Lost::of(project, name, missing)));
    let (signer, verifier) = signer(name, seed)?;
    // In the order the reader looks: the directory, its verifier, its log.
    if !there(&root)? {
        return lost(Missing::Directory);
    }
    if !verifier_kept(&root, &verifier, SEED)? {
        return lost(Missing::Verifier);
    }
    match Kept::reopen(&root, signer, name) {
        Err(kept::Error::Absent { .. }) => lost(Missing::Log),
        opened => opened.with_context(|| format!("opening the register in {}", root.display())),
    }
}

/// Whether the register's directory `root` is there.
///
/// # Errors
///
/// Where that cannot be told: never taken for its absence.
fn there(root: &Path) -> Result<bool, Error> {
    root.try_exists()
        .with_context(|| format!("looking for {}, the register's directory", root.display()))
}

/// Whether the register's directory `root` keeps its verifier, held to
/// `verifier`, that of the checkpoint key the vault's entry `entry` makes.
///
/// # Errors
///
/// A verifier that cannot be read, or is another key's.
fn verifier_kept(root: &Path, verifier: &str, entry: &str) -> Result<bool, Error> {
    let file = root.join(VERIFIER);
    let written = match std::fs::read_to_string(&file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        written => written
            .with_context(|| format!("reading {}, the register's verifier", file.display()))?,
    };
    anyhow::ensure!(
        written.trim_end() == verifier,
        "{} is not the verifier of the checkpoint key the vault's {entry} makes: the register is \
         read with the key it was written with",
        file.display()
    );
    Ok(true)
}

/// Whether `seed`, the seed a vault keeps as [`SEED`], is that of the
/// register the project whose file is `project` keeps beside it: the
/// verifier of the checkpoint key it makes the one the register's
/// directory keeps. None where the directory keeps no verifier. What a
/// vault put back from a copy is held to, a project's own identity
/// (the coordinator's ruling of 2026-12-31 on vaultputback's review).
///
/// # Errors
///
/// A project's file that does not read, or a verifier that cannot be read.
pub(crate) fn keeps_the_register_of(
    project: &Path,
    seed: &atomos_secret::Key,
) -> Result<Option<bool>, Error> {
    let read = Project::read(project)?;
    let (_, verifier) = signer(&read.name, seed)?;
    let file = directory(project).join(VERIFIER);
    match std::fs::read_to_string(&file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        written => {
            let written = written
                .with_context(|| format!("reading {}, the register's verifier", file.display()))?;
            Ok(Some(written.trim_end() == verifier))
        }
    }
}

/// The register of the project whose vault `guard` holds, opened by its
/// writer with the key `key` opens the vault with, and the seed of its
/// checkpoint key.
///
/// Where the vault keeps [`SEED`], the register was begun, and is opened
/// as it is ([`reopened`]): never begun again, a register lost refused
/// ([`Lost`]). Elsewhere it is begun, in one order a run cut short at any
/// step finishes: the seed put in the vault as [`BEGUN`] and the vault
/// written; the register's directory and its first head, signed by the
/// seed's key, made, and its verifier kept; the seed named [`SEED`] and the
/// vault written again -- and only then is any act logged. A directory the
/// vault keeps no seed for is begun by no one: it was begun with another
/// vault, which is put back.
///
/// # Errors
///
/// The vault's, randomness the machine cannot produce, [`Lost`], a
/// directory begun with another vault, a verifier kept that is not the
/// checkpoint key's, and [`kept::Error`].
fn opened(
    guard: &mut vault::Guard,
    read: &Project,
    key: &PrivateKey,
    output: &Output,
) -> Result<(Kept<Composite>, atomos_secret::Key), Error> {
    let project = &guard.project().to_owned();
    let root = directory(project);
    let path = guard.path().to_owned();
    // A register is begun under the vault's lock, which the command's guard
    // holds over the vault (REQ-VAULT-287), its two writes of the vault and
    // the directory's making between them, so that no other writer of the
    // vault -- a build, an administrator's change -- writes the seed away
    // meanwhile. A directory the vault keeps neither seed for is refused,
    // as no register is begun beside it.
    let mut opened = guard.opened_with(key)?;
    if opened.holds(SEED) {
        let seed = seed_of(&opened, SEED, &path)?;
        return Ok((reopened(project, &read.name, &seed)?, seed));
    }
    if opened.holds(BEGUN) {
        output.note(&format!(
            "the register of {} a run cut short began is begun now, with the seed {} keeps as \
             {BEGUN}",
            read.name,
            path.display()
        ));
    } else {
        unseeded(project)?;
        let mut made = Buffer::with_capacity(KEY);
        made.resize(KEY);
        atomos_cryptography::random::private(made.expose_secret_mut())
            .context("making the register's checkpoint key")?;
        opened
            .put_generated(BEGUN, &made)
            .context("putting the register's checkpoint key in")?;
        kept_in(guard, &opened, BEGUN)?;
    }
    let seed = seed_of(&opened, BEGUN, &path)?;
    let (signer, verifier) = signer(&read.name, &seed)?;
    let kept = Kept::open(&root, signer, &read.name)
        .with_context(|| format!("beginning the register in {}", root.display()))?;
    if !verifier_kept(&root, &verifier, BEGUN)? {
        crate::material::replace_file(&root, VERIFIER, &format!("{verifier}\n"), 0o644)?;
    }
    let held = opened.get(BEGUN)?;
    opened
        .put_generated(SEED, &held)
        .context("putting the register's checkpoint key in")?;
    opened.remove(BEGUN);
    kept_in(guard, &opened, SEED)?;
    Ok((kept, seed))
}

/// `opened`, the project's vault, written through `guard`, keeping the seed
/// as `entry`: each step of a register's begin that writes the vault.
///
/// # Errors
///
/// A vault that cannot be sealed or written, saying which entry it was to
/// keep.
fn kept_in(
    guard: &mut vault::Guard,
    opened: &atomos_vault::project::Vault,
    entry: &str,
) -> Result<(), Error> {
    let path = guard.path().display().to_string();
    guard
        .write(opened)
        .with_context(|| format!("keeping {entry} in {path}"))
}

/// The register of the project whose vault `guard` holds, opened by its
/// writer, as every command that logs opens it ([`opened`]): an act a run
/// cut short left pending finished first ([`finished`]).
///
/// # Errors
///
/// As [`opened`] and [`finished`].
fn writer(
    guard: &mut vault::Guard,
    read: &Project,
    key: &PrivateKey,
    output: &Output,
) -> Result<(Kept<Composite>, atomos_secret::Key), Error> {
    let (mut kept, seed) = opened(guard, read, key, output)?;
    said_unknown(kept.read(), output);
    finished(guard.project(), read, (&mut kept, false), output)?;
    Ok((kept, seed))
}

/// The register of the project whose file is `project` read, as a push
/// reads it, by the verifier beside its log and without the vault's key:
/// none where the project keeps none -- its vault keeps no seed and its
/// directory is not there -- or where its first write was cut short
/// before any act was logged ([`BEGUN`]).
///
/// What the project holds tells a first use from a loss, never the
/// directory's absence alone: where the vault keeps [`SEED`], a directory,
/// verifier or log not there is [`Lost`].
///
/// # Errors
///
/// [`Lost`], a vault that does not read, a verifier that does not read, a
/// log whose head the verifier did not sign, or an entry the register's
/// rule refuses: a register that does not read is never taken for one that
/// restricts nothing. A right one of its grants names that this version
/// does not know refuses nothing: it is said on `output`
/// ([`said_unknown`]).
fn read(project: &Path, read: &Project, output: &Output) -> Result<Option<kept::Read>, Error> {
    Ok(read_with(project, read, output, false)?.map(|(known, _)| known))
}

/// As [`read`]; `each` the log read entry by entry
/// ([`kept::read_each`]): every entry that does not read or that the
/// register's rule refuses passed over, granting nothing, and returned.
///
/// # Errors
///
/// As [`read`], but for such an entry where `each`.
fn read_with(
    project: &Path,
    read: &Project,
    output: &Output,
    each: bool,
) -> Result<Option<(kept::Read, Vec<kept::Refused>)>, Error> {
    let root = directory(project);
    let seeded = seeded(project)?;
    let lost = |missing| Lost::of(project, &read.name, missing);
    // Each state that holds no register read: none where nothing was
    // begun or nothing logged yet, lost where the vault proves one begun,
    // and the directory's own refusal where it is there without a seed.
    let absent = |missing: Missing| match seeded {
        Seeded::Kept => Err(Error::from(lost(missing))),
        Seeded::Begun | Seeded::Unbegun => Ok(None),
    };
    if !there(&root)? {
        return absent(Missing::Directory);
    }
    let file = root.join(VERIFIER);
    let written = match std::fs::read_to_string(&file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && seeded != Seeded::Unbegun => {
            return absent(Missing::Verifier);
        }
        written => written
            .with_context(|| format!("reading {}, the register's verifier", file.display()))?,
    };
    let verifier = key::read(written.trim_end())
        .with_context(|| format!("{} is no verifier key", file.display()))?;
    let known = if each {
        kept::read_each(&root, &read.name, &[verifier])
    } else {
        kept::read(&root, &read.name, &[verifier]).map(|known| (known, Vec::new()))
    };
    match known {
        Err(kept::Error::Absent { .. }) if seeded != Seeded::Unbegun => absent(Missing::Log),
        known => {
            let (known, refused) =
                known.with_context(|| format!("reading the register in {}", root.display()))?;
            said_unknown(&known, output);
            Ok(Some((known, refused)))
        }
    }
}

/// Each right the grants of the register `known` name that this version
/// does not know, said once a run, whichever command reads the register
/// and however often: held nowhere here, the rest of the register read,
/// and never a refusal (decision 0379 item 3 as the coordinator ruled on
/// finding unknownright-1, 2026-12-29).
fn said_unknown(known: &kept::Read, output: &Output) {
    for unknown in &known.unknown {
        output.finding_once(
            &atomos_config::warnings::REGISTER_RIGHT_UNKNOWN,
            &format!(
                "this version does not know the right `{}` granted to {} at entry {}; it gives \
                 nothing here",
                unknown.right,
                unknown.key.fingerprint(),
                unknown.index
            ),
        );
    }
}

/// The founding acts of `register` where it holds no administrator yet,
/// each for the key `public` alone to sign: its grant of `public`, `full`,
/// until the day the project's file `read` -- whose file is `project` --
/// says the key expires -- an owner, whose key the file has to admit with
/// `full` -- and, where the file names a recovery key, the act naming it,
/// which the lone administrator gives four eyes for.
///
/// # Errors
///
/// A key the project's file admits as no owner, and randomness the machine
/// cannot produce.
fn founding(
    project: &Path,
    read: &Project,
    register: &Register,
    public: &PublicKey,
) -> Result<Vec<Act>, Error> {
    if register.administrators().next().is_some() {
        return Ok(Vec::new());
    }
    let owners = crate::admin::owners(project)?;
    let owner = owners
        .iter()
        .find(|owner| owner.key == *public)
        .with_context(|| {
            format!(
                "the register of {} is founded by one of the project's owners, and {} is no \
                 owner's key the project's file admits with \
                 `full`",
                project.display(),
                public.fingerprint()
            )
        })?;
    let person =
        Person(atomos_cryptography::random::public_array().context("making a person's id")?);
    let about = (Subject::Administrator, register.key_id(public));
    let body = Body::Grant {
        person,
        seeded: seeded_of(project, read, public)?,
        key: public.clone(),
        expires: owner.expires,
        rights: Grants::full().into(),
    };
    let mut founding = vec![act(&read.name, Kind::Grant, about, body)?];
    if let Some(recovery) = &read.recovery {
        let about = (Subject::Administrator, register.key_id(recovery));
        let body = Body::Recovery(recovery.clone());
        founding.push(act(&read.name, Kind::Recovery, about, body)?);
    }
    Ok(founding)
}

/// The keys the seed of `key`'s holder makes (decision 0452), as the
/// project's file `read`, at `project`, lists them in the entry of `key`:
/// what the register's grant binds to the person (R2-2).
///
/// # Errors
///
/// A file that lists no entry of `key`, or one without the keys its seed
/// makes -- an entry listed by its key alone -- or with keys that do not
/// read.
fn seeded_of(project: &Path, read: &Project, key: &PublicKey) -> Result<SeedKeys, Error> {
    let display = project.display().to_string();
    let entry = read
        .read
        .administrators
        .iter()
        .find(|entry| {
            atomos_config::schema::administrators::read(&display, entry)
                .is_ok_and(|record| record.key == *key)
        })
        .with_context(|| {
            format!(
                "{display} lists no entry of the key {} with the keys its seed makes, which the \
                 register's grant binds to the person (decision 0452): a person admitted where \
                 the project keeps a register lists themselves with `atomos admin init` on their \
                 copy of the project, not by `--key`",
                key.fingerprint()
            )
        })?;
    atomos_config::schema::administrators::seeded(&display, entry)?.with_context(|| {
        format!(
            "{display} lists {} without the keys their seed makes (decision 0452), which the \
             register's grant binds to them: they run `atomos admin init {}` on their copy of \
             the project, which lists them with those keys, in place of an entry listed by its \
             key alone",
            entry.name.value, entry.name.value
        )
    })
}

/// What the founding acts `founding`, `key`'s -- whose fingerprint is
/// `fingerprint` -- say of the register of `name`, which `is` or would be
/// founded.
fn founded(name: &str, fingerprint: &str, founding: &[impl Attested], is: bool) -> String {
    let recovery = match founding.get(1).map(|founding| &founding.act().body) {
        Some(Body::Recovery(recovery)) => format!(
            ", and its second names the project's recovery key {}",
            recovery.fingerprint()
        ),
        _ => String::new(),
    };
    format!(
        "the register of {name} {} founded: its first act grants your key {fingerprint} `full`, \
         as the owner who founds it{recovery}",
        if is { "is" } else { "would be" }
    )
}

/// The register of `project` as it would stand once `attested`, the act
/// of `machine` the key `public` signs or would sign, were offered to it --
/// founded first by that key's acts, each attested by `attest`, where it
/// holds no administrator yet -- and those founding acts: judged by the
/// register's rule, and nothing written. Every act is judged so before
/// anything is made for it: a refused one leaves the vault, the register's
/// directory and its log as they were.
///
/// `known` is the register as read ([`read`]), before anything was asked
/// for the act.
///
/// # Errors
///
/// A founding by a key that is no owner's, a founding act `attest` does
/// not attest, and what the register's rule refuses.
fn judged<A: Attested>(
    project: &Path,
    (read, known): (&Project, Option<kept::Read>),
    (public, attest): (&PublicKey, impl Fn(Act) -> Result<A, Error>),
    (attested, machine): (&A, &str),
) -> Result<(Register, Vec<A>), Error> {
    let mut register = known.map_or_else(|| Register::new(&read.name), |known| known.register);
    let mut founding = Vec::new();
    for act in self::founding(project, read, &register, public)? {
        let act = attest(act)?;
        register.apply(&act).context("the register's founding")?;
        founding.push(act);
    }
    register
        .apply(attested)
        .with_context(|| format!("{} {machine}", attested.act().kind))?;
    Ok((register, founding))
}

/// `act` of `machine` rehearsed: proposed by the administrator's key --
/// known by its public half, nothing asked and nothing signed -- judged by
/// the register's rule as [`written`] judges it signed, founded first where
/// it holds no administrator yet, and what it would say said.
///
/// The velocity brake weighs an act as the writer logs it, over the
/// entries and the time then; a rehearsal judges it by the register's rule
/// alone.
///
/// # Errors
///
/// No public half of the key, and what its rule refuses.
fn rehearsed(
    project: &Path,
    (read, known): (&Project, Option<kept::Read>),
    (act, machine): (Act, &str),
    output: &Output,
) -> Result<(), Error> {
    let public = vault::public_key()?;
    let proposed = act.proposed(public.clone());
    let attest = |act: Act| Ok(act.proposed(public.clone()));
    let (register, founding) = judged(
        project,
        (read, known),
        (&public, attest),
        (&proposed, machine),
    )?;
    let fingerprint = public.fingerprint();
    if !founding.is_empty() {
        output.note(&founded(&read.name, &fingerprint, &founding, false));
    }
    let standing = register
        .subject(&proposed.act().about)
        .map_or("not on the register", |held| held.standing.word());
    let mut summary = Summary::new("Act would be logged in the admission register");
    summary.row(["Act", proposed.act().kind.word()]);
    summary.row(["Machine", machine]);
    summary.row(["Standing", standing]);
    summary.row(["Register", &directory(project).display().to_string()]);
    let signer = crate::admin::admitted_as(project, &public)?;
    summary.row(["Would be signed by", &crate::admin::signer(&signer)]);
    summary.row([
        "Asked when it runs",
        "the passphrase of your administrator key, which signs the act",
    ]);
    output.summary(&summary);
    output.note("the velocity brake weighs the act when it is logged");
    Ok(())
}

/// `act` of `machine` performed: the administrator's key opened, asked for
/// by `asking`, the act signed with it and offered to the register
/// ([`written`]).
///
/// # Errors
///
/// A key that does not open or cannot sign, and as [`written`].
fn performed(
    project: &Path,
    (read, known): (&Project, Option<kept::Read>),
    (act, machine): (Act, &str),
    asking: &vault::Asking,
    output: &Output,
) -> Result<(), Error> {
    vault::asked_for_opening(project, asking)?;
    let key = vault::administrator_key(asking)?;
    let signed = signed_by(act, &key)?;
    written(project, (read, known), (&key, signed), machine, output)
}

/// `act` of `machine` enacted as `performance` says: rehearsed or
/// performed, once the answers its run asks are found to be had
/// ([`Performance::ready`]).
///
/// # Errors
///
/// `--yes` with standard input a terminal, and as [`rehearsed`] and
/// [`performed`].
fn enacted(
    project: &Path,
    (read, known): (&Project, Option<kept::Read>),
    (act, machine): (Act, &str),
    performance: &Performance,
    output: &Output,
) -> Result<(), Error> {
    performance.ready(&vault::opening_asks(project))?;
    match performance {
        Performance::Rehearsed { .. } => rehearsed(project, (read, known), (act, machine), output),
        Performance::Performed(asking) => {
            performed(project, (read, known), (act, machine), asking, output)
        }
    }
}

/// What `atomos device admit` is told of the machine beside its name.
pub(crate) struct Admitting<'a> {
    /// The file of its public identity: a TPM's endorsement key's public
    /// area, or a foreign device's `WireGuard` key.
    pub(crate) identity: &'a Path,
    /// What it is: a device, a guest or a foreign device.
    pub(crate) subject: Subject,
    /// What it serves.
    pub(crate) role: Role,
    /// Its site, where the project's file does not place it.
    pub(crate) site: Option<&'a str>,
    /// The SHA-256 of each key bound to it, in hexadecimal.
    pub(crate) keys: &'a [String],
}

/// The public identity in `file`, as a `subject` is known by: a foreign
/// device's `WireGuard` key, written in base64, as its 32 bytes; any other
/// machine's endorsement key's public area, as the TPM writes it.
///
/// # Errors
///
/// A file that cannot be read, or a key that is no `WireGuard` key.
fn identity(file: &Path, subject: Subject) -> Result<Vec<u8>, Error> {
    if subject == Subject::Foreign {
        let written =
            std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
        let written = written.trim();
        return atomos_cryptography::base64::decode(written)
            .ok()
            .filter(|key| key.len() == 32)
            .with_context(|| {
                format!(
                    "{} holds no WireGuard key: 32 bytes in base64, as `wg pubkey` writes it",
                    file.display()
                )
            });
    }
    let read = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    anyhow::ensure!(
        !read.is_empty() && read.len() <= atomos_register::act::IDENTITY,
        "{} is {} bytes, and an endorsement key's public area is 1 to {}",
        file.display(),
        read.len(),
        atomos_register::act::IDENTITY
    );
    Ok(read)
}

/// The admission `admitting` says of `machine`, of `project`.
///
/// # Errors
///
/// A name or site that is none the register writes, a key bound that is no
/// SHA-256, or an identity that does not read.
fn admission(
    machine: &str,
    project: &Project,
    admitting: &Admitting<'_>,
) -> Result<Admission, Error> {
    let name = |what: &str, written: &str| {
        anyhow::ensure!(
            atomos_dns::name::is_name(written, atomos_brake::kept::NAME),
            "{what} {written:?} is no name the register writes: lowercase letters, digits and \
             hyphens, a letter first, no hyphen last, at most {} bytes",
            atomos_brake::kept::NAME
        );
        Ok(written.to_owned())
    };
    let site = admitting
        .site
        .map(str::to_owned)
        .or_else(|| project.site_of(machine))
        .map(|site| name("the site", &site))
        .transpose()?;
    let mut keys: Vec<[u8; 32]> = Vec::new();
    for written in admitting.keys {
        let key: [u8; 32] = atomos_hexadecimal::decode(written).map_err(|_| {
            anyhow::anyhow!(
                "--key-sha256 {written:?} is no key's SHA-256: 64 lowercase hexadecimal digits"
            )
        })?;
        anyhow::ensure!(
            !keys.contains(&key),
            "--key-sha256 {written} is given twice"
        );
        keys.push(key);
    }
    Ok(Admission {
        identity: identity(admitting.identity, admitting.subject)?,
        name: Some(name("the machine", machine)?),
        site,
        // The project's file declares no classes of machines yet, and
        // without a plane only the administrator's key signs: no class and
        // no owner are admitted until there is one to name.
        class: None,
        owner: None,
        role: admitting.role,
        checkpoint: None,
        device: None,
        keys,
    })
}

/// `atomos device admit`: `machine` admitted to the register of the
/// project whose file is `project`, as `admitting` says it -- or, where
/// `performance` is a rehearsal, the act made and judged as the
/// administrator's key would sign it, and nothing asked, signed or written.
///
/// # Errors
///
/// A project with a plane, an admission that does not read, a key that
/// does not open, and what the register refuses.
pub(crate) fn admit(
    project: &Path,
    (machine, admitting): (&str, &Admitting<'_>),
    performance: &Performance,
    output: &Output,
) -> Result<(), Error> {
    let read = Project::without_plane(project)?;
    let admission = admission(machine, &read, admitting)?;
    let about = Id::of(&read.name, admitting.subject, &admission.identity);
    // Read before anything is asked: a register lost refuses the act there.
    let known = to_write(project, &read, output)?;
    let act = Act {
        project: read.name.clone(),
        kind: Kind::Admit,
        id: ActId::new().context("making the act's id")?,
        subject: admitting.subject,
        about,
        body: Body::Admission(admission),
    };
    enacted(project, (&read, known), (act, machine), performance, output)
}

/// `atomos device lock|unlock|revoke|lift|wipe`: `kind` decided of
/// `machine` in the register of the project whose file is `project` -- or,
/// where `performance` is a rehearsal, the act made and judged as the
/// administrator's key would sign it, and nothing asked, signed or written.
/// An infrastructure machine's lock is confirmed by its name -- given as
/// `--yes`'s value where `yes` says nobody is there to ask, `named` -- once
/// what stands at its site is said, in a rehearsal too, which checks a
/// name given and asks for none.
///
/// # Errors
///
/// A project with a plane, a machine the register does not admit, a lock
/// not confirmed, a key that does not open, and what the register refuses.
pub(crate) fn decide(
    project: &Path,
    (machine, kind): (&str, Kind),
    (yes, named): (bool, Option<&str>),
    performance: &Performance,
    output: &Output,
) -> Result<(), Error> {
    let read = Project::without_plane(project)?;
    let register = to_write(project, &read, output)?;
    let (known, about, held) = register
        .as_ref()
        .and_then(|known| {
            known
                .register
                .named(machine, &MACHINES)
                .map(|(about, held)| (known, *about, held.clone()))
        })
        .with_context(|| {
            format!(
                "the register of {} admits no machine named {machine}: `atomos device admit` \
                 admits it",
                read.name
            )
        })?;
    if kind == Kind::Lock && held.admission.role == Role::Infrastructure {
        confirmed(
            &read,
            known,
            (machine, &held),
            ((yes, named), performance),
            output,
        )?;
    } else if let Some(given) = named {
        // A name nothing reads is a confirmation nobody checked.
        anyhow::bail!(
            "--yes={given} confirms the lock of an infrastructure machine by its name, and \
             {machine} serves no others, whose lock reads none: --yes alone says nobody is \
             there. Nothing was locked"
        );
    }
    let act = Act {
        project: read.name.clone(),
        kind,
        id: ActId::new().context("making the act's id")?,
        subject: held.kind,
        about,
        body: Body::Bare,
    };
    enacted(
        project,
        (&read, register),
        (act, machine),
        performance,
        output,
    )
}

/// The lock of the infrastructure machine `machine`, `held`, confirmed --
/// once what stands at its site is said: every other machine the register
/// places there, and every machine of the project's file placed there.
/// Rehearsed (`performance`), a name given under `--yes` is checked as the
/// run checks it, and none is asked for: what a run asks is said, and
/// refused where nobody is there to ask, as the run is.
///
/// # Errors
///
/// Under `--yes`, no name or another; at a terminal, another typed, or
/// nobody there to type it.
fn confirmed(
    project: &Project,
    known: &kept::Read,
    (machine, held): (&str, &Held),
    ((yes, named), performance): ((bool, Option<&str>), &Performance),
    output: &Output,
) -> Result<(), Error> {
    let site = held.admission.site.as_deref();
    let mut standing: Vec<String> =
        site.map_or_else(Vec::new, |site| project.at_site(site, machine));
    if let Some(site) = site {
        for (_, other) in known.register.subjects() {
            if let Some(name) = &other.admission.name
                && name != machine
                && other.admission.site.as_deref() == Some(site)
                && other.standing != Standing::Superseded
                && !standing.contains(name)
            {
                standing.push(name.clone());
            }
        }
    }
    standing.sort();
    let at = site.map_or_else(|| "no site".to_owned(), |site| format!("the site {site}"));
    let said = if standing.is_empty() {
        format!(
            "{machine} serves others, and nothing else the register or the project's file knows \
             stands at {at}."
        )
    } else {
        format!(
            "{machine} serves others: at {at} stand {}, whose way through it the lock may cut.",
            standing.join(", ")
        )
    };
    if yes {
        return match named {
            Some(given) if given == machine => Ok(()),
            Some(given) => anyhow::bail!(
                "--yes={given} names another machine than {machine}: {said} Nothing was locked"
            ),
            None => anyhow::bail!(
                "locking {machine} is confirmed by its name, under --yes as well: \
                 --yes={machine}. {said} Nothing was locked"
            ),
        };
    }
    let unattended = format!(
        "locking {machine} is confirmed by its name, typed on a terminal or given as \
         --yes={machine} where nobody is asked: {said} Nothing was locked"
    );
    if performance.rehearsed() {
        anyhow::ensure!(atomos_tui::attended(), unattended);
        output.note(&format!(
            "{said} A run is confirmed by its name, typed on this terminal or given as \
             --yes={machine}"
        ));
        return Ok(());
    }
    let asked = output.suspended(|| atomos_tui::confirm(&said, machine));
    crate::admin::confirmation(asked, unattended)
}

/// `signed`, made with `key`, offered to the register of `project` --
/// founded first by `key`'s grant where it holds no administrator -- and
/// said: the act, the machine's standing now, and every alert and alarm
/// the velocity brake logged it with. Both are judged by the register's
/// rule first ([`judged`]): the vault's seed, the register's directory and
/// its verifier are made for an act the rule logs alone -- the seed written
/// through the vault's guard, taken here, as nothing before holds it.
///
/// # Errors
///
/// The vault's, and what the register refuses.
fn written(
    project: &Path,
    (read, known): (&Project, Option<kept::Read>),
    (key, signed): (&PrivateKey, Signed),
    machine: &str,
    output: &Output,
) -> Result<(), Error> {
    let public = key.public()?;
    let attest = |act: Act| signed_by(act, key);
    let (_, founding) = judged(
        project,
        (read, known),
        (&public, attest),
        (&signed, machine),
    )?;
    let limits = crate::brake::project_limits(project)?;
    let at = now()?;
    let mut guard = vault::Guard::taken(project)?;
    let (mut kept, _) = writer(&mut guard, read, key, output)?;
    if !founding.is_empty() {
        let said = founded(&read.name, &public.fingerprint(), &founding, true);
        for act in founding {
            let logged = kept
                .offer(act, at, &limits)
                .context("the register's founding")?;
            said_alarms(&logged.alarms, output);
        }
        output.note(&said);
    }
    let kind = signed.act().kind.clone();
    let id = signed.act().id;
    let about = signed.act().about;
    let logged = kept
        .offer(signed, at, &limits)
        .with_context(|| format!("{kind} {machine}"))?;
    said_alarms(&logged.alarms, output);
    let standing = kept
        .register()
        .subject(&about)
        .map_or("not on the register", |held| held.standing.word());
    let mut summary = Summary::new("Act logged in the admission register");
    summary.row(["Act", kind.word()]);
    summary.row(["Machine", machine]);
    summary.row(["Standing", standing]);
    summary.row(["Act id", &id.to_string()]);
    summary.row(["Entry", &logged.index.to_string()]);
    summary.row(["Register", &directory(project).display().to_string()]);
    output.summary(&summary);
    Ok(())
}

/// The velocity brake's alerts and alarms an act was logged with, said:
/// an alarm -- past a limit -- as an alert of the command, an alert -- at
/// half one -- as a note.
fn said_alarms(alarms: &[Alarm], output: &Output) {
    for alarm in alarms {
        let what = match alarm.over {
            Over::Class(class, scope, window) => format!(
                "the {} acts of {} over the last {}",
                class.word(),
                match scope {
                    atomos_brake::limits::Scope::Actor => "yours",
                    atomos_brake::limits::Scope::Project => "the project's",
                },
                window.word()
            ),
            Over::InfrastructureLocks => {
                "the infrastructure machines you locked over the last day".to_owned()
            }
        };
        if alarm.past() {
            output.alert(&format!(
                "the velocity brake (decision 0097): {what} are {}, past the limit of {} -- \
                 logged, as a full administrator is never held by a limit, and every \
                 administrator is told",
                alarm.with, alarm.limit
            ));
        } else {
            output.note(&format!(
                "the velocity brake (decision 0097): {what} are {}, half the limit of {} or more",
                alarm.with, alarm.limit
            ));
        }
    }
}

/// The register of the project whose file is `project`, read whole as a
/// push reads it -- the empty register where it keeps none, which names
/// nobody who may sign: what the project ledger's entries are judged
/// against (decision 0349 as amended on 2026-12-27). A register lost is
/// none of these.
///
/// # Errors
///
/// A project's file that does not read, a register that does not read,
/// and [`Lost`].
pub(crate) fn held(project: &Path, output: &Output) -> Result<kept::Read, Error> {
    let project_read = Project::read(project)?;
    let known = read(project, &project_read, output)?;
    Ok(known.unwrap_or_else(|| kept::Read::empty(&project_read.name)))
}

/// That the register of the project whose file is `project`, named
/// `name`, lets a version be pushed to `machine`: it keeps no register, or
/// its register does not name the machine, or names it admitted. A project
/// that keeps no register yet -- its vault keeps no seed, and the
/// register's directory is not there -- is said so on `output`
/// ([`NO_REGISTER_YET`]).
///
/// # Errors
///
/// A register that does not read, [`Lost`] -- to every machine, as what
/// it said of any is not known -- or one that holds the machine as locked,
/// to be wiped or revoked.
pub(crate) fn pushable(project: &Path, machine: &str, output: &Output) -> Result<(), Error> {
    let read = Project::read(project)?;
    let Some(known) = self::read(project, &read, output)? else {
        if seeded(project)? == Seeded::Unbegun && !there(&directory(project))? {
            output.note(NO_REGISTER_YET);
        }
        return Ok(());
    };
    let Some((_, held)) = known.register.named(machine, &MACHINES) else {
        return Ok(());
    };
    let ended = match held.standing {
        Standing::Locked => format!("`atomos device unlock {machine}` ends that"),
        // A wipe order ends in no unlock: the machine is admitted again by
        // a revocation lifted.
        Standing::WipeOrdered => format!(
            "a machine to be wiped is never unlocked: `atomos device revoke {machine}`, and \
             then `atomos device lift {machine}`, admit it again"
        ),
        Standing::Revoked => format!("`atomos device lift {machine}` ends that"),
        Standing::Admitted | Standing::Suspended | Standing::Superseded | Standing::Removed => {
            return Ok(());
        }
    };
    anyhow::bail!(
        "the admission register of {} says {machine} is {}, and nothing is pushed to it: {ended} \
         (decision 0379)",
        read.name,
        held.standing
    )
}

/// The table of standing of the project whose file is `project`, as an
/// image of its machines carries it (decision 0379 item 15, as amended on
/// 2026-12-31): compiled from every entry its register logged -- each one
/// connected, as a project without a plane has no register to be cut off
/// from -- in the form `atomos-revocation-project` writes. The table, never
/// the register's log, whose grants name the administrators' keys
/// (D-20261230-0023). None where the project has a plane, keeps no
/// register, or its register stands no key and locks none -- a table is
/// never shortened to nothing, and the machine keeps the one it has.
///
/// Compiled entry by entry (the coordinator's ruling 1 on
/// 47-registeranswer's review, 2026-12-31): an entry that does not read or
/// that the register's rule refuses grants nothing and locks its subject's
/// keys, and is said on `output` as an alert by its place in the log,
/// counted from one, and why -- one entry never refuses every build. Beside each device's keys,
/// the key its update receiver is taken by, where the build made one
/// (simpler-r53's finding 7): a row where the register stands the device,
/// locked where it withdrew it.
///
/// # Errors
///
/// A register whose log does not read, or [`Lost`]: a build is refused, as
/// a push is.
pub(crate) fn standing(project: &Path, output: &Output) -> Result<Option<Vec<u8>>, Error> {
    let read = Project::read(project)?;
    if read.read.plane.is_some() {
        return Ok(None);
    }
    let Some((known, refused)) = read_with(project, &read, output, true)? else {
        return Ok(None);
    };
    for one in &refused {
        // Counted from one, as a person counts the log's entries.
        let why = refused_cause(&one.why);
        output.alert(&format!(
            "entry {} of the admission register of {}, counted from one, counts for nothing, \
             and the table of standing its images carry locks the keys of its subject: {why}",
            one.index.saturating_add(1),
            read.name,
        ));
    }
    let receivers = receivers(project, &known.register)?;
    Ok(atomos_register::answer::compile_beside(
        &known,
        atomos_register::answer::Beside {
            refused: &refused,
            receivers: &receivers,
        },
        u64::MAX,
    )
    .ok()
    .map(|compiled| compiled.table.write()))
}

/// The cause an entry of the register's log counts for nothing by, of
/// `why`: the entry's reader's words, or the register's rule's -- never the
/// register's error, which names the entry's place from nought.
fn refused_cause(why: &kept::Error) -> String {
    match why {
        kept::Error::Entry { why, .. } => atomos_error::said(why),
        kept::Error::Unruled { why, .. } => atomos_error::said(why),
        other => atomos_error::said(other),
    }
}

/// The key each device `register` names is taken by as its update
/// receiver, by its name: the SHA-256 of the public half's DER
/// `SubjectPublicKeyInfo` its build wrote beside the project's file
/// (decision 0098), where it wrote one.
///
/// # Errors
///
/// A receiver's public key that is there and does not read.
fn receivers(project: &Path, register: &Register) -> Result<Vec<(String, [u8; 32])>, Error> {
    let beside = crate::material::beside(project);
    let mut keys = Vec::new();
    for (_, held) in register.subjects() {
        let Some(name) = &held.admission.name else {
            continue;
        };
        let file = beside.join(atomos_config::schema::vault::receiver_public_file(name));
        let written = match std::fs::read_to_string(&file) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            written => written.with_context(|| format!("reading {}", file.display()))?,
        };
        let pin = atomos_cryptography::tls::Pin::read(&written).with_context(|| {
            format!(
                "{} is not the one public key the build writes: `atomos key rotate receiver \
                 --of {name}` makes the key anew",
                file.display()
            )
        })?;
        keys.push((name.clone(), pin.digest()));
    }
    Ok(keys)
}

/// The administrator whose key is `key` in `register`, where it lists the
/// key and has not removed it.
fn unremoved<'a>(register: &'a Register, key: &PublicKey) -> Option<&'a Administrator> {
    register
        .administrator(key)
        .filter(|administrator| administrator.standing != Standing::Removed)
}

/// Whether the register of the project whose file is `project` -- where it
/// keeps one -- still lists the key `old` and has not removed it: a renewal
/// from `old` that the project's file holds and the register has yet to,
/// which [`renewed`] finishes.
///
/// # Errors
///
/// A register that does not read.
pub(crate) fn lags(project: &Path, old: &PublicKey, output: &Output) -> Result<bool, Error> {
    let read = Project::read(project)?;
    let known = self::read(project, &read, output)?;
    Ok(known.is_some_and(|known| unremoved(&known.register, old).is_some()))
}

/// That the register of the project whose file is `project` -- where it
/// keeps one -- takes the renewal of each of `keys` it lists: none holds a
/// right this version does not know, which the renewal, of the same
/// rights, would write ([`kept::Error::Unknown`]). What `atomos key rotate
/// administrator` asks before it writes anything, so that a renewal the
/// register refuses leaves the project's file, the key and the vault as
/// they were.
///
/// # Errors
///
/// A register that does not read, and a key it lists holding a right this
/// version does not know.
pub(crate) fn renewable(project: &Path, keys: &[PublicKey], output: &Output) -> Result<(), Error> {
    let read = Project::read(project)?;
    let Some(known) = self::read(project, &read, output)? else {
        return Ok(());
    };
    for key in keys {
        let unknown = unremoved(&known.register, key)
            .and_then(|administrator| administrator.rights.unknown().next());
        if let Some(right) = unknown {
            return Err(Error::from(kept::Error::Unknown {
                right: right.clone(),
            })
            .context(format!(
                "the renewal of {} in the register of {}, and nothing was written",
                key.fingerprint(),
                read.name
            )));
        }
    }
    Ok(())
}

/// The renewal of the administrator's key `old` to `new` logged in the
/// register of the project whose vault `guard` holds -- the renewal's own
/// guard, told of every vault it wrote -- where it keeps one and lists
/// `old` unremoved: one act (Q-389), `new` granted to the person
/// `old` is, with the rights `old` holds, until the day the project's file
/// says `new` expires, in place of `old`, which it removes -- signed by
/// `old` alone, the vault opened with `new`, to which the renewal encrypted
/// it. A key past the days it renews itself on is refused here as in the
/// project's file ([`kept::Error::Expired`]).
///
/// What a run logged before is not logged again: a renewal is written in
/// the project's file first, then here, and a run cut short between the two
/// is finished by the next `atomos key rotate administrator`, which finds
/// the register lagging ([`lags`]). A register that does not list `old` -- founded with
/// a later key, or by another owner -- logs nothing of it.
///
/// # Errors
///
/// The vault's, a project's file that does not name `new`, and what the
/// register refuses.
pub(crate) fn renewed(
    guard: &mut vault::Guard,
    (old, new): (&PrivateKey, &PrivateKey),
    output: &Output,
) -> Result<(), Error> {
    let project = &guard.project().to_owned();
    let (old_public, new_public) = (old.public()?, new.public()?);
    if !lags(project, &old_public, output)? {
        return Ok(());
    }
    let read = Project::read(project)?;
    let display = project.display().to_string();
    let admitted =
        atomos_config::schema::administrators::admitted(&display, &read.read.administrators);
    let expires = admitted
        .iter()
        .find(|entry| entry.key == new_public)
        .map(|entry| entry.expires)
        .context("the project's file does not name the renewed key")?;
    let limits = crate::brake::project_limits(project)?;
    let at = now()?;
    let (mut kept, _) = writer(guard, &read, new, output)?;
    let register = kept.register();
    let administrator = unremoved(register, &old_public)
        .cloned()
        .context("the register removed the key before meanwhile")?;
    let about = (Subject::Administrator, register.key_id(&new_public));
    let body = Body::Renewal {
        replaces: register.key_id(&old_public),
        person: administrator.person,
        key: new_public.clone(),
        // The seed is the person's, and a renewal of the key keeps it.
        seeded: administrator.seeded,
        expires,
        rights: administrator.rights,
    };
    let renewal = signed_by(act(&read.name, Kind::Renewal, about, body)?, old)?;
    let logged = kept
        .offer(renewal, at, &limits)
        .context("the renewal in the register")?;
    said_alarms(&logged.alarms, output);
    output.note(&format!(
        "the register of {} holds the renewed key {} in place of {}",
        read.name,
        new_public.fingerprint(),
        old_public.fingerprint()
    ));
    Ok(())
}

/// A change of the administrator list that the register logs as an act of
/// its own (decision 0379 item 1).
pub(crate) enum Change<'a> {
    /// A person admitted to the list with their key, its rights and the day
    /// it expires: `atomos admin add`, by an owner or by the recovery key.
    Grant(&'a PublicKey, &'a Grants, Day),
    /// A key's rights appointed anew: `atomos admin set`.
    Scope(&'a PublicKey, &'a Grants),
    /// A key taken out of the list: `atomos admin remove`.
    Removal(&'a PublicKey),
}

/// An act of the register judged before the project's file is written,
/// kept in the register's directory as [`PENDING`] once nothing but the
/// file's write is left ([`pended`]), and logged once the file says it
/// ([`listed`]).
pub(crate) struct Pending {
    /// The register's directory.
    root: PathBuf,
    /// The seed of its checkpoint key: kept, as the vault may no longer
    /// open with the key that signed once the file is written -- a removal
    /// of one's own key, which held it.
    seed: atomos_secret::Key,
    /// The project's name.
    name: String,
    /// The act, signed.
    signed: Signed,
    /// [`PENDING`], once [`pended`] kept the act there: locked by this
    /// command until it is logged ([`listed`]), so that another command's
    /// [`finished`] leaves an act in flight to its own command.
    held: std::cell::OnceCell<Locked>,
}

/// `pending`, where there is one, kept in the register's directory as
/// [`PENDING`]: what the command does right before it writes the project's
/// file, so that the next one finishes the act where this one stops after
/// the file is written ([`finished`]). Kept only where no act is pending
/// there -- another command's, in flight, is never written over -- and
/// locked from before it is named until it is logged.
///
/// # Errors
///
/// Another command's act pending there, and a register's directory that
/// cannot be written: nothing was written.
pub(crate) fn pended(pending: Option<&Pending>) -> Result<(), Error> {
    let Some(pending) = pending else {
        return Ok(());
    };
    let path = pending.root.join(PENDING);
    let writing = format!("keeping the register's act in {}", path.display());
    let staged = atomos_syscall_process::replacement::Replacement::beside(
        &path,
        atomos_syscall_process::replacement::Attributes::mode(0o644),
        atomos_syscall_process::replacement::Existing::Refused,
    )
    .context(writing.clone())?;
    let mut file = staged.file();
    file.write_all(pending.signed.text().as_bytes())
        .context(writing.clone())?;
    let lock =
        Locked::exclusive(file.try_clone().context(writing.clone())?).context(writing.clone())?;
    match staged.commit() {
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => anyhow::bail!(
            "another command's act of the register waits in {} to be logged once that command \
             has written the project's file, and nothing was written: run this again once it \
             ends",
            path.display()
        ),
        committed => committed.context(writing.clone())?,
    }
    // Set once: a pending act is kept once, right before the file's write.
    pending.held.get_or_init(|| lock);
    Ok(())
}

/// The act of the register of the project whose vault `guard` holds that
/// `made` makes -- its kind and body, about the key `public` -- signed by
/// `key`: judged as it is logged, by the register's rule, a renewal's
/// expiry and the velocity brake ([`Kept::weigh`]), once an act a run cut
/// short left pending is finished. None where the project keeps no
/// register, or `made` makes no act.
///
/// # Errors
///
/// A register that does not read, what the register refuses, randomness the machine cannot produce, and a vault that `key`
/// does not open.
fn pending(
    guard: &mut vault::Guard,
    (key, public): (&PrivateKey, &PublicKey),
    made: impl FnOnce(&Register, &Project) -> Result<Option<(Kind, Body)>, Error>,
    output: &Output,
) -> Result<Option<Pending>, Error> {
    let project = &guard.project().to_owned();
    let read = Project::read(project)?;
    if self::read(project, &read, output)?.is_none() {
        return Ok(None);
    }
    let limits = crate::brake::project_limits(project)?;
    let (kept, seed) = writer(guard, &read, key, output)?;
    let register = kept.register();
    let Some((kind, body)) = made(register, &read)? else {
        return Ok(None);
    };
    let about = (Subject::Administrator, register.key_id(public));
    let signed = signed_by(act(&read.name, kind, about, body)?, key)?;
    kept.weigh(&signed, now()?, &limits).with_context(|| {
        format!(
            "the register of {} refuses the {} of the key {}, and nothing was changed",
            read.name,
            signed.act().kind,
            public.fingerprint()
        )
    })?;
    Ok(Some(Pending {
        root: directory(project),
        seed,
        name: read.name,
        signed,
        held: std::cell::OnceCell::new(),
    }))
}

/// The act of the register of the project whose vault `guard` holds that
/// `change`, signed by `key`, is -- judged before the project's file is
/// written, so that a change the register refuses changes nothing
/// ([`pending`]): a grant judged by the register's rule as any act is, a
/// further administrator admitted by one who may (D-20261228-0305-4). None
/// where the project keeps no register, or the change is a scope or a
/// removal of a key the register does not list, or a scope that leaves its
/// rights as they are.
///
/// # Errors
///
/// As [`pending`], and randomness the machine cannot produce for a person
/// admitted.
pub(crate) fn listing(
    guard: &mut vault::Guard,
    key: &PrivateKey,
    change: &Change<'_>,
    output: &Output,
) -> Result<Option<Pending>, Error> {
    let public = match *change {
        Change::Grant(public, ..) | Change::Scope(public, _) | Change::Removal(public) => public,
    };
    // A person admitted is one the register has not met: each entry of the
    // project's file is one person with one key, whom the register knows by
    // an id of its own.
    let person = match change {
        Change::Grant(..) => Some(Person(
            atomos_cryptography::random::public_array().context("making a person's id")?,
        )),
        Change::Scope(..) | Change::Removal(_) => None,
    };
    let project = guard.project().to_owned();
    let made = |register: &Register, read: &Project| {
        Ok(match *change {
            Change::Grant(public, rights, expires) => match person {
                Some(person) => Some((
                    Kind::Grant,
                    Body::Grant {
                        person,
                        key: public.clone(),
                        seeded: seeded_of(&project, read, public)?,
                        expires,
                        rights: rights.clone().into(),
                    },
                )),
                None => None,
            },
            // The rights compared as written: a right this version does not
            // know, which the file cannot say, is one the scope takes away.
            Change::Scope(public, rights) => unremoved(register, public)
                .filter(|administrator| administrator.rights != Rights::from(rights.clone()))
                .map(|_| (Kind::Scope, Body::Scope(rights.clone().into()))),
            Change::Removal(public) => {
                unremoved(register, public).map(|_| (Kind::Removal, Body::Bare))
            }
        })
    };
    pending(guard, (key, public), made, output)
}

/// The act of the register of the project whose vault `guard` holds naming
/// `recovery` its recovery key -- at the key's making and at every
/// replacement, counted as an administrator added (decision 0097) --
/// signed by `key`, judged before the project's file is written
/// ([`pending`]). None where the project keeps no register.
///
/// # Errors
///
/// As [`pending`].
pub(crate) fn recovering(
    guard: &mut vault::Guard,
    key: &PrivateKey,
    recovery: &PublicKey,
    output: &Output,
) -> Result<Option<Pending>, Error> {
    let made =
        |_: &Register, _: &Project| Ok(Some((Kind::Recovery, Body::Recovery(recovery.clone()))));
    pending(guard, (key, recovery), made, output)
}

/// `pending`, the act [`listing`] or [`recovering`] judged and [`pended`]
/// kept, logged in the register now that the project's file says it, and
/// said ([`finished`]).
///
/// # Errors
///
/// A project's file that does not read, and as [`finished`].
pub(crate) fn listed(
    project: &Path,
    pending: Option<Pending>,
    output: &Output,
) -> Result<(), Error> {
    let Some(Pending {
        seed, name, held, ..
    }) = pending
    else {
        return Ok(());
    };
    let read = Project::read(project)?;
    let mut kept = reopened(project, &name, &seed)?;
    finished(project, &read, (&mut kept, true), output)?;
    drop(held);
    Ok(())
}

/// Whether the project's file, `read`, whose path is `project`, says the
/// act `act` of its register, `register`: a grant or a scope, where it
/// admits the key with those rights; a removal, where it no longer lists
/// the key; the recovery key named, where it names that key. Nothing else
/// is kept pending.
fn says(project: &Path, read: &Project, register: &Register, act: &Act) -> bool {
    let display = project.display().to_string();
    let entries = &read.read.administrators;
    let names = |entry: &atomos_config::schema::administrators::Administrator| {
        atomos_config::schema::administrators::read(&display, entry)
            .is_ok_and(|record| register.key_id(&record.key) == act.about)
    };
    match (&act.kind, &act.body) {
        (Kind::Grant, Body::Grant { rights, .. }) | (Kind::Scope, Body::Scope(rights)) => {
            entries.iter().any(|entry| {
                entry.admitted.is_some()
                    && names(entry)
                    && read
                        .read
                        .appointment(&display, entry)
                        .is_ok_and(|appointment| Rights::from(appointment.rights) == *rights)
            })
        }
        (Kind::Removal, Body::Bare) => !entries.iter().any(names),
        (Kind::Recovery, Body::Recovery(key)) => read.recovery.as_ref() == Some(key),
        _ => false,
    }
}

/// The act left pending in the register of the project whose file is
/// `project` -- judged, kept, and the file written or not after -- finished
/// by `kept`, the register's writer: logged where the file, `read`, says it
/// now and the register has not logged it; discarded, and said, where the
/// file does not, as a run cut short before the file was written leaves
/// it. Taken away either way. Where `own`, by the command that pended it
/// and holds it ([`listed`]); otherwise only where no command holds it
/// still: another's in flight is its own command's to log.
///
/// # Errors
///
/// A pending act that does not read, what the register refuses of one the
/// file says, and a file that cannot be taken away.
fn finished(
    project: &Path,
    read: &Project,
    (kept, own): (&mut Kept<Composite>, bool),
    output: &Output,
) -> Result<(), Error> {
    let file = directory(project).join(PENDING);
    let opened = match std::fs::File::open(&file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        opened => opened.with_context(|| format!("reading {}", file.display()))?,
    };
    let lock = if own {
        None
    } else {
        let locking = format!("locking {}", file.display());
        match Locked::try_exclusive(opened.try_clone().context(locking.clone())?) {
            Err(Untaken::Held(_)) => return Ok(()),
            taken => Some(taken.context(locking)?),
        }
    };
    // Read through what was opened and locked: the name may hold another
    // command's act by now, once this one was taken away meanwhile.
    let mut text = Vec::new();
    let reading = format!("reading {}", file.display());
    (&opened).read_to_end(&mut text).context(reading)?;
    let signed = atomos_register::act::read(&text)
        .with_context(|| format!("{} holds no act of the register's", file.display()))?;
    let (kind, id) = (signed.act().kind.clone(), signed.act().id);
    if !kept.register().holds(&id) {
        if says(project, read, kept.register(), signed.act()) {
            let limits = crate::brake::project_limits(project)?;
            let logged = kept
                .offer(signed, now()?, &limits)
                .with_context(|| format!("the {kind} pending in {}", file.display()))?;
            said_alarms(&logged.alarms, output);
            output.note(&format!(
                "the register of {} logs the {kind}, entry {}",
                read.name, logged.index
            ));
        } else {
            output.alert(&format!(
                "the {kind} {id} pending in {} is discarded: the project's file does not say it, \
                 as a run cut short before the file was written leaves it, and the register logs \
                 nothing of it",
                file.display()
            ));
        }
    }
    taken_away_if_still(&file, &opened)?;
    drop(lock);
    Ok(())
}

/// `file` taken away where its name still holds `opened`: an act another
/// command kept there after `opened` was taken away is that command's.
/// Nothing takes `opened` away meanwhile -- whoever does holds its lock, or
/// is its own command, done with it.
///
/// # Errors
///
/// A name that cannot be looked at, or taken away.
fn taken_away_if_still(file: &Path, opened: &std::fs::File) -> Result<(), Error> {
    use std::os::unix::fs::MetadataExt as _;
    let looking = format!("looking at {}", file.display());
    let held = opened.metadata().context(looking.clone())?;
    let named = match std::fs::metadata(file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        named => named.context(looking)?,
    };
    if (named.dev(), named.ino()) == (held.dev(), held.ino()) {
        crate::admin::taken_away(file)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_output::Output;
    use atomos_register::kept::Kept;
    use atomos_secret::Buffer;
    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::project;

    use super::{
        BEGUN, Lost, Missing, Project, SEED, VERIFIER, directory, opened, reopened, seed_of,
        signed_by, signer,
    };
    use crate::vault;

    /// Technique: error guessing. Oracle: the form leaves an unsigned
    /// statement's subject to its caller (decision 0349 as amended
    /// 2026-12-31): what the register's commands could not sign is said
    /// with the act it is, its kind -- here one the form refuses, an unknown
    /// kind under a known kind's word.
    #[test]
    fn an_act_the_form_does_not_sign_is_said_with_the_act_it_is() {
        use atomos_register::act::{Body, Kind};
        use atomos_register::identity::{Id, Subject};

        let key = PrivateKey::generate().expect("a key");
        let act = super::act(
            "office",
            Kind::Unknown("lock".to_owned()),
            (Subject::Device, Id([7; 32])),
            Body::Fields(Vec::new()),
        )
        .expect("an act");
        let said = format!("{:#}", signed_by(act, &key).expect_err("refused"));
        assert!(
            said.starts_with(
                "signing the register's act `lock`: it is no statement of the one form: \
                 \"atomos-register/lock\" is no namespace"
            ),
            "{said}"
        );
    }

    /// A vault whose entry is no seed of the key's length makes no key, and
    /// says so: the vault laid down through its one writer, the guard, as no
    /// command of atomos lays it.
    #[test]
    fn a_vault_whose_entry_is_no_seed_of_the_key_s_length_makes_no_key() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-register-seed-")
            .tempdir()
            .expect("a directory of the test's own");
        let project = directory.path().join("atomos.project.yaml");
        std::fs::write(
            &project,
            "name: office\nsites:\n  - name: office\n    timezone: Europe/Berlin\nmachines:\n  - \
             name: gw\n    instances: one\n",
        )
        .expect("a project");
        let key = PrivateKey::generate().expect("a key");
        let mut made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
        made.anchored(&vault::anchor_now(&project).expect("an anchor"))
            .expect("anchored");
        made.put_generated(SEED, &Buffer::from(&[1; 5][..]))
            .expect("put");
        let mut guard = vault::Guard::taken(&project).expect("taken");
        guard.write_anew(&made).expect("written");
        let opened = guard.opened_with(&key).expect("opened");
        let refused = seed_of(&opened, SEED, guard.path())
            .map(|_| ())
            .expect_err("a seed of five bytes");
        let said = atomos_error::said(refused.as_ref());
        assert!(said.contains("is no seed of 32 bytes"), "{said}");
    }

    /// A vault whose seed of a register being begun -- which nothing was
    /// logged under -- is no seed of the key's length makes no key either,
    /// and begins nothing: the vault laid down through the guard, as no
    /// command of atomos lays it.
    #[test]
    fn a_vault_whose_begun_seed_is_no_seed_of_the_key_s_length_begins_nothing() {
        let at = tempfile::Builder::new()
            .prefix("atomos-register-begun-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = project(at.path());
        let key = PrivateKey::generate().expect("a key");
        let mut made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
        made.anchored(&vault::anchor_now(&file).expect("an anchor"))
            .expect("anchored");
        made.put_generated(BEGUN, &Buffer::from(&[1; 5][..]))
            .expect("put");
        let mut guard = vault::Guard::taken(&file).expect("taken");
        guard.write_anew(&made).expect("written");
        let read = Project::read(&file).expect("the project");
        let refused = opened(&mut guard, &read, &key, &Output::new(false))
            .map(|_| ())
            .expect_err("a seed of five bytes");
        let said = atomos_error::said(refused.as_ref());
        assert!(said.contains("is no seed of 32 bytes"), "{said}");
        assert!(!directory(&file).exists());
    }

    /// Verifies: D-20261225-0413-3. Technique: partition. Oracle:
    /// specification (the coordinator's ruling of 2026-12-29 on a project
    /// with no register).
    ///
    /// A project that keeps no register yet -- no vault, or a vault without
    /// the seed, and no register's directory -- is pushed to, and the push
    /// says so plainly, making nothing; the seed of a register being begun,
    /// nothing logged under it, is pushed to without it.
    #[test]
    fn a_push_says_plainly_that_a_project_keeps_no_register_yet() {
        let at = tempfile::Builder::new()
            .prefix("atomos-register-none-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = project(at.path());
        let pushed = || {
            let (output, kept) = Output::kept(false);
            super::pushable(&file, "gw", &output).expect("no register: pushed");
            kept.status()
        };
        let said = pushed();
        assert!(
            said.contains(
                "note: this project keeps no register yet; the first entry is written by its \
                 first `atomos device admit`"
            ),
            "{said}"
        );
        let key = PrivateKey::generate().expect("a key");
        let mut made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
        made.anchored(&vault::anchor_now(&file).expect("an anchor"))
            .expect("anchored");
        let mut guard = vault::Guard::taken(&file).expect("taken");
        guard.write_anew(&made).expect("written");
        drop(guard);
        assert!(pushed().contains(super::NO_REGISTER_YET));
        assert!(!directory(&file).exists());
        let mut guard = vault::Guard::taken(&file).expect("taken");
        let mut begun = guard.opened_with(&key).expect("opened");
        begun
            .put_generated(BEGUN, &Buffer::from(&[7; 32][..]))
            .expect("put");
        guard.write(&begun).expect("written");
        drop(guard);
        assert!(!pushed().contains(super::NO_REGISTER_YET));
    }

    /// Verifies: D-20261225-0413-3. Technique: partition. Oracle:
    /// specification.
    ///
    /// The seed beside the seed of one being begun -- a vault no command
    /// writes, laid down here through the guard: a register begun all the
    /// same, so the register's directory not there is the register lost, to
    /// a push and to the ledger, never one the project does not keep.
    #[test]
    fn the_seed_beside_a_begun_one_is_a_register_begun() {
        let at = tempfile::Builder::new()
            .prefix("atomos-register-both-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = project(at.path());
        let key = PrivateKey::generate().expect("a key");
        let mut made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
        made.anchored(&vault::anchor_now(&file).expect("an anchor"))
            .expect("anchored");
        let seeded = Buffer::from(&[7; 32][..]);
        made.put_generated(SEED, &seeded).expect("put");
        made.put_generated(BEGUN, &seeded).expect("put");
        let mut guard = vault::Guard::taken(&file).expect("taken");
        guard.write_anew(&made).expect("written");
        drop(guard);
        for refused in [
            super::pushable(&file, "gw", &Output::new(false)).expect_err("lost"),
            super::held(&file, &Output::kept(false).0).expect_err("lost"),
        ] {
            let lost = refused.downcast_ref::<Lost>().expect("lost");
            assert_eq!(lost.missing, Missing::Directory);
        }
    }

    /// The seed of the tests' checkpoint key.
    fn seed(byte: u8) -> atomos_secret::Key {
        atomos_secret::Key::new(Box::new([byte; 32]))
    }

    /// Verifies: D-20261225-0413-3. Technique: partition. Oracle:
    /// specification.
    ///
    /// The writer of a register its vault proves begun -- what every
    /// command that logs opens once the register was read -- begins none
    /// where its directory, verifier or log went in the meantime, each
    /// looked for in the reader's order: the register lost, and nothing
    /// made; a verifier of another key is refused; the register as it was,
    /// opened.
    #[test]
    fn the_writer_of_a_begun_register_begins_none_where_a_part_is_gone() {
        let at = tempfile::tempdir().expect("a directory");
        let project = at.path().join("atomos.project.yaml");
        let root = directory(&project);
        let lost = |missing| {
            let refused = reopened(&project, "office", &seed(7)).expect_err("lost");
            let lost = refused.downcast_ref::<Lost>().expect("lost");
            assert_eq!(lost.missing, missing);
            assert_eq!(lost.directory, root);
        };
        lost(Missing::Directory);
        assert!(!root.exists());
        std::fs::create_dir(&root).expect("made");
        lost(Missing::Verifier);
        let (key, verifier) = signer("office", &seed(7)).expect("the key");
        std::fs::write(root.join(VERIFIER), format!("{verifier}\n")).expect("written");
        lost(Missing::Log);
        // Nothing made in the register lost: its verifier alone, as it was.
        let held: Vec<_> = std::fs::read_dir(&root)
            .expect("listed")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        assert_eq!(held, [VERIFIER]);

        drop(Kept::open(&root, key, "office").expect("begun"));
        let (_, others) = signer("office", &seed(9)).expect("another key");
        std::fs::write(root.join(VERIFIER), format!("{others}\n")).expect("written");
        let said = atomos_error::said(
            reopened(&project, "office", &seed(7))
                .expect_err("another's")
                .as_ref(),
        );
        assert!(
            said.ends_with(
                "is not the verifier of the checkpoint key the vault's register_checkpoint \
                 makes: the register is read with the key it was written with"
            ),
            "{said}"
        );
        std::fs::write(root.join(VERIFIER), format!("{verifier}\n")).expect("written");
        let kept = reopened(&project, "office", &seed(7)).expect("opened");
        assert_eq!(kept.read().checkpoint.size, 0);
        drop(kept);

        // A verifier that cannot be read is no verifier that is not there.
        std::fs::remove_file(root.join(VERIFIER)).expect("taken away");
        std::fs::create_dir(root.join(VERIFIER)).expect("in the way");
        let refused = reopened(&project, "office", &seed(7)).expect_err("unread");
        assert!(refused.downcast_ref::<Lost>().is_none());
        assert!(
            atomos_error::said(refused.as_ref()).starts_with(&format!(
                "reading {}, the register's verifier",
                root.join(VERIFIER).display()
            )),
            "{refused:?}"
        );
    }

    /// A project of two machines at one site, without a plane, in `at`.
    fn project(at: &std::path::Path) -> std::path::PathBuf {
        let file = at.join("atomos.project.yaml");
        std::fs::write(
            &file,
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  \
             - name: gw\n    instances: one\n  - name: laptop\n    instances: one\n",
        )
        .expect("a project");
        for machine in ["gw", "laptop"] {
            std::fs::write(
                at.join(format!("{machine}.atomos.yaml")),
                format!("# {machine}, with nothing to build\n"),
            )
            .expect("a machine");
        }
        atomos_config::recommended::write(at).expect("its choices written");
        file
    }

    /// Verifies: D-20261225-0413-3. Technique: partition. Oracle:
    /// specification.
    ///
    /// Where whether the vault or the register's directory is there cannot
    /// be told -- a link to itself in its place -- the register is refused
    /// to a push and to the ledger, saying which, never read as none.
    #[test]
    fn a_vault_or_register_whose_presence_cannot_be_told_is_refused() {
        let at = tempfile::tempdir().expect("a directory");
        let file = project(at.path());
        for (place, said) in [
            (crate::vault::beside(&file), "the project's vault"),
            (directory(&file), "the register's directory"),
        ] {
            std::os::unix::fs::symlink(&place, &place).expect("a loop");
            for refused in [
                super::pushable(&file, "gw", &Output::new(false)).expect_err("refused"),
                super::held(&file, &Output::kept(false).0).expect_err("refused"),
            ] {
                let text = atomos_error::said(refused.as_ref());
                assert!(
                    text.starts_with(&format!("looking for {}, {said}", place.display())),
                    "{text}"
                );
            }
            std::fs::remove_file(&place).expect("taken away");
        }
        super::pushable(&file, "gw", &Output::new(false)).expect("no register: pushed");
    }

    /// Verifies: D-20261225-0413-3. Technique: partition. Oracle: the
    /// coordinator's ruling of 2026-12-29 on decision 0349 -- the ledger's
    /// entries go into the same protected list as the register's.
    ///
    /// The vault's commands refuse to change the ledger's seed and its
    /// highest checkpoint held as they refuse the register's seeds, each
    /// said as its own; any other entry is anyone's.
    #[test]
    fn the_ledger_s_entries_in_the_vault_are_kept_as_the_register_s() {
        for (entry, said) in [
            (crate::ledger::SEED, "for the project ledger"),
            (crate::ledger::ORIGIN, "for the project ledger"),
            (crate::ledger::HELD, "for the project ledger"),
            (SEED, "for the project's register"),
            (BEGUN, "for the project's register"),
        ] {
            assert!(super::ENTRIES.contains(&entry), "{entry}");
            let refused = super::untouched(entry).expect_err("kept");
            let text = atomos_error::said(refused.as_ref());
            assert!(
                text.starts_with(&format!("{entry:?}: atomos keeps this entry {said}")),
                "{text}"
            );
            assert!(text.ends_with("Nothing was written"), "{text}");
        }
        super::untouched("wlan-office").expect("anyone's");
    }

    /// Verifies: REQ-REVOCATION-34. Technique: partition. Oracle:
    /// specification (0379 item 15 as amended on 2026-12-31: a project
    /// without a plane carries the table of standing its command line
    /// compiles, never the register's log or a list of administrators; a
    /// project with a plane carries none).
    ///
    /// A project that keeps no register carries no table, nor one whose
    /// register stands no key and locks none; one whose register locked a
    /// key carries the table that locks it, of the moment it was logged,
    /// and no administrator's key in it; an entry of its log that does not
    /// read refuses no build and is said by its place (the coordinator's
    /// ruling 1 on the block's review: compiled per entry); the same
    /// project with a plane carries none.
    #[test]
    fn the_image_carries_the_table_of_standing_of_a_project_without_a_plane() {
        let at = tempfile::tempdir().expect("a directory");
        let file = project(at.path());
        let output = Output::new(false);
        assert_eq!(super::standing(&file, &output).expect("read"), None);
        let root = directory(&file);
        std::fs::create_dir(&root).expect("made");
        let (key, verifier) = signer("office", &seed(7)).expect("the key");
        std::fs::write(root.join(VERIFIER), format!("{verifier}\n")).expect("written");
        let mut kept = Kept::open(&root, key, "office").expect("begun");
        let anna = PrivateKey::generate().expect("a key");
        let public = anna.public().expect("public");
        let act = |kind, subject, about, body| atomos_register::act::Act {
            project: "office".to_owned(),
            kind,
            id: atomos_register::act::ActId::new().expect("an id"),
            subject,
            about,
            body,
        };
        let founding = act(
            atomos_register::act::Kind::Grant,
            atomos_register::identity::Subject::Administrator,
            kept.register().key_id(&public),
            atomos_register::act::Body::Grant {
                person: atomos_register::act::Person([1; 16]),
                key: public.clone(),
                seeded: atomos_vault::administrator::seed::Seed::generate()
                    .expect("a seed")
                    .identity()
                    .and_then(|identity| identity.public())
                    .expect("its keys"),
                expires: "2027-12-25".parse().expect("a day"),
                rights: atomos_vault::administrator::rights::Grants::full().into(),
            },
        );
        let limits = atomos_brake::limits::Limits::default();
        kept.offer(founding.signed(&anna).expect("signed"), 1_000, &limits)
            .expect("logged");
        drop(kept);
        assert_eq!(
            super::standing(&file, &output).expect("read"),
            None,
            "nothing stands"
        );
        let mut kept = reopened(&file, "office", &seed(7)).expect("opened");
        let digest = [0x70; 32];
        let key_subject = atomos_register::identity::Subject::Key;
        let lock = act(
            atomos_register::act::Kind::Lock,
            key_subject,
            atomos_register::identity::Id::of("office", key_subject, &digest),
            atomos_register::act::Body::Digest(digest),
        );
        kept.offer(lock.signed(&anna).expect("signed"), 2_000, &limits)
            .expect("logged");
        let table = atomos_register::answer::compile(kept.read(), u64::MAX)
            .expect("a table")
            .table;
        drop(kept);
        let carried = super::standing(&file, &output)
            .expect("read")
            .expect("a table");
        assert_eq!(carried, table.write());
        assert_eq!(table.moment().0, 2_000);
        assert_eq!(table.rows(), []);
        let locked: Vec<[u8; 32]> = table.locked().iter().map(|locked| locked.digest).collect();
        assert_eq!(locked, [digest]);
        // An entry that does not read, appended past the writer's rule.
        let (key, _) = signer("office", &seed(7)).expect("the key");
        let mut log = atomos_ledger::log::Log::open(
            atomos_ledger::store::Directory::open(&root).expect("the store"),
            key,
            &super::origin("office"),
        )
        .expect("the log");
        log.append(&[b"atomos-register-entry\nlogged now\n".as_slice()], None)
            .expect("appended");
        drop(log);
        let (said, kept) = Output::kept(false);
        assert_eq!(
            super::standing(&file, &said).expect("read"),
            Some(table.write())
        );
        let said = kept.status();
        assert!(
            said.contains(
                "entry 3 of the admission register of office, counted from one, counts for \
                 nothing"
            ) && !said.contains("entry 2"),
            "{said}"
        );
        let planed = std::fs::read_to_string(&file).expect("read") + "plane: gw\n";
        std::fs::write(&file, planed).expect("written");
        assert_eq!(super::standing(&file, &output).expect("read"), None);
    }

    /// Verifies: REQ-REVOCATION-34. Technique: equivalence. Oracle:
    /// specification (the review's finding 4 of 2026-12-31: an entry is
    /// said by its place counted from one, and the register's error, which
    /// counts from nought, is never said beside it).
    ///
    /// An entry the register's rule refuses is said by the rule's words
    /// alone; any other error by its own. A cause said by the register's
    /// error whole would name the entry's place a second time, from nought.
    #[test]
    fn a_refused_entry_is_said_by_its_cause_alone() {
        use atomos_register::kept;
        let refusal = atomos_register::standing::Refusal::Inapplicable {
            kind: "revoke".to_owned(),
            subject: atomos_register::identity::Subject::Key,
        };
        let rule = atomos_error::said(&refusal);
        let unruled = kept::Error::Unruled {
            index: 2,
            why: refusal,
        };
        assert_eq!(super::refused_cause(&unruled), rule);
        assert!(!rule.contains("entry 2"), "{rule}");
        let absent = kept::Error::Absent {
            path: "/nowhere".to_owned(),
        };
        assert_eq!(super::refused_cause(&absent), atomos_error::said(&absent));
    }

    /// Verifies: REQ-REVOCATION-34. Technique: partition. Oracle:
    /// specification (0415 item 6 as amended 2026-12-29: the pinned key of
    /// each machine's update receiver is a row of the table; simpler-r53-7:
    /// for each machine without a plane whose receiver stands).
    ///
    /// A named device whose build wrote its receiver's public key beside the
    /// project is taken by the digest of that key; a device whose build
    /// wrote none, and a subject without a name, by none; a file there that
    /// is no public key refuses the build, naming how the key is made anew.
    /// A reading that skipped a key it could not read would compile a table
    /// without the receiver's row, and every push to it would be refused.
    #[test]
    fn each_device_s_receiver_is_taken_by_the_key_its_build_wrote() {
        use atomos_register::act::{Act, ActId, Admission, Body, Kind, Person, Role};
        use atomos_register::identity::{Id, Subject};
        let at = tempfile::tempdir().expect("a directory");
        let file = project(at.path());
        let root = directory(&file);
        std::fs::create_dir(&root).expect("made");
        let (key, _) = signer("office", &seed(7)).expect("the key");
        let mut kept = Kept::open(&root, key, "office").expect("begun");
        let anna = PrivateKey::generate().expect("a key");
        let public = anna.public().expect("public");
        let act = |kind, subject, about, body| Act {
            project: "office".to_owned(),
            kind,
            id: ActId::new().expect("an id"),
            subject,
            about,
            body,
        };
        let limits = atomos_brake::limits::Limits::default();
        let founding = act(
            Kind::Grant,
            Subject::Administrator,
            kept.register().key_id(&public),
            Body::Grant {
                person: Person([1; 16]),
                key: public.clone(),
                seeded: atomos_vault::administrator::seed::Seed::generate()
                    .expect("a seed")
                    .identity()
                    .and_then(|identity| identity.public())
                    .expect("its keys"),
                expires: "2027-12-25".parse().expect("a day"),
                rights: atomos_vault::administrator::rights::Grants::full().into(),
            },
        );
        kept.offer(founding.signed(&anna).expect("signed"), 1_000, &limits)
            .expect("logged");
        for (logged, name) in [(2_000, Some("gw")), (3_000, Some("laptop")), (4_000, None)] {
            let identity = format!("identity of {name:?}").into_bytes();
            let admission = Admission {
                identity: identity.clone(),
                name: name.map(str::to_owned),
                site: None,
                class: None,
                owner: None,
                role: Role::Endpoint,
                checkpoint: None,
                device: None,
                keys: Vec::new(),
            };
            let admit = act(
                Kind::Admit,
                Subject::Device,
                Id::of("office", Subject::Device, &identity),
                Body::Admission(admission),
            );
            kept.offer(admit.signed(&anna).expect("signed"), logged, &limits)
                .expect("logged");
        }
        let keys = crate::material::beside(&file);
        std::fs::create_dir_all(&keys).expect("the project's keys");
        let written = keys.join(atomos_config::schema::vault::receiver_public_file("gw"));
        let (_, made) = atomos_cryptography::tls::Identity::generated().expect("a key");
        std::fs::write(&written, &made).expect("written");
        let pin = atomos_cryptography::tls::Pin::read(&made).expect("a pin");
        assert_eq!(
            super::receivers(&file, kept.register()).expect("read"),
            [("gw".to_owned(), pin.digest())]
        );
        std::fs::write(&written, "ssh-ed25519 AAAAkey gw\n").expect("written");
        let refused = super::receivers(&file, kept.register()).expect_err("no public key");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.starts_with(&format!(
                "{} is not the one public key the build writes: `atomos key rotate receiver --of \
                 gw` makes the key anew",
                written.display()
            )),
            "{said}"
        );
    }

    mod pending {
        //! What becomes of an act pending in the register's directory.

        use super::super::taken_away_if_still;

        #[test]
        fn an_act_kept_anew_after_the_one_read_was_taken_away_is_left_to_its_command() {
            let directory = tempfile::tempdir().expect("a directory");
            let file = directory.path().join("pending");
            std::fs::write(&file, "one command's act").expect("kept");
            let opened = std::fs::File::open(&file).expect("opened");
            // Taken away by its own command, and another command's act kept
            // under the name meanwhile: left to it.
            std::fs::remove_file(&file).expect("taken away");
            std::fs::write(&file, "another command's act").expect("kept");
            taken_away_if_still(&file, &opened).expect("looked at");
            assert_eq!(
                std::fs::read_to_string(&file).expect("still there"),
                "another command's act"
            );
            // The name holding what was opened: taken away.
            let opened = std::fs::File::open(&file).expect("opened");
            taken_away_if_still(&file, &opened).expect("taken away");
            assert!(!file.exists());
            // Nothing there: nothing to take away.
            taken_away_if_still(&file, &opened).expect("nothing to take away");
        }
    }

    /// Verifies: decision 0379. Technique: partition. Oracle: specification.
    ///
    /// Each right a register's grants name that this version does not know
    /// is said once a run, by its words, the key and the entry, at the
    /// warning level, however often the register is read: none where it
    /// names none.
    #[test]
    fn each_right_this_version_does_not_know_is_said_once_a_run() {
        use atomos_register::act::{Act, ActId, Body, Kind, Person};
        use atomos_register::identity::{Id, Subject};
        use atomos_register::kept::{Read, UnknownGrant};
        use atomos_vault::administrator::rights::Grants;

        let key = PrivateKey::generate().expect("a key");
        let public = key.public().expect("public");
        let act = Act {
            project: "office".to_owned(),
            kind: Kind::Grant,
            id: ActId([3; 32]),
            subject: Subject::Administrator,
            about: Id([4; 32]),
            body: Body::Grant {
                person: Person([5; 16]),
                key: public.clone(),
                seeded: atomos_vault::administrator::seed::Seed::generate()
                    .expect("a seed")
                    .identity()
                    .and_then(|identity| identity.public())
                    .expect("its keys"),
                expires: atomos_vault::administrator::Day::at(4_102_444_800),
                rights: Grants::full().into(),
            },
        };
        let text = act.signed(&key).expect("signed").text().replacen(
            "right full\n",
            "right audit\nright administer images laptops\n",
            1,
        );
        let read = atomos_register::act::read(text.as_bytes()).expect("it reads");
        let rights = read.act().body.rights().expect("rights");
        let (output, kept) = Output::kept(false);
        let mut register = Read::empty("office");
        super::said_unknown(&register, &output);
        assert_eq!(kept.status(), "");
        register.unknown = rights
            .unknown()
            .map(|right| UnknownGrant {
                index: 7,
                act: read.act().id,
                key: public.clone(),
                right: right.clone(),
            })
            .collect();
        super::said_unknown(&register, &output);
        super::said_unknown(&register, &output);
        let fingerprint = public.fingerprint();
        assert_eq!(
            kept.status(),
            format!(
                "warning[register-right-unknown]: this version does not know the right `audit` \
                 granted to {fingerprint} at entry 7; it gives nothing here\n\
                 warning[register-right-unknown]: this version does not know the right \
                 `administer images laptops` granted to {fingerprint} at entry 7; it gives \
                 nothing here\n"
            )
        );
    }
}

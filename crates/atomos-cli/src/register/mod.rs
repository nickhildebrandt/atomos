// SPDX-License-Identifier: Apache-2.0

//! The admission register of a project without a plane, on the command line
//! ([decision 0379](../../../../docs/decisions/0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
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
//! - **`atomos admin add`** logs the grant of the person's key with its
//!   rights where the project keeps a register ([`Change::Grant`]): a
//!   further administrator is in force once one who may has signed
//!   (D-20261228-0305-4). Without a plane a project has one administrator
//!   (D-20261225-0852, D-20261229-2152-16), so an owner's grant of a second
//!   person is refused before the register is asked
//!   ([`atomos_config::project::administration::beyond_the_one`]); the
//!   recovery key's grant of a successor, where the administrator is gone
//!   (D-20261229-2152-17), is judged by the register's rule
//!   ([`atomos_register::standing`]) and logged, and `atomos validate`
//!   refuses the project until it names one administrator, or sets up a
//!   plane; the rule refuses the successor's removal of the one gone,
//!   which the key it removes or four eyes holding `full` sign. Each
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
//! in the register's directory as well, where a reader without the vault's
//! key finds it; the register is held to the key the seed makes wherever
//! the vault is opened.
//!
//! The seed is the record that a register was begun (D-20261225-0413-3),
//! and the vault opened, its seal checked, is what says whether it keeps
//! one ([`crate::vault::begun`]; the coordinator's cut of 2026-12-29): an
//! entry's name taken out of the vault's file by hand breaks its seal, and
//! a command that signs refuses the vault, never reading the project as one
//! that keeps no register. Where the vault keeps the seed, a directory,
//! verifier or log not there is a register lost ([`Lost`]), never one the
//! project does not keep: every push and every act is refused until it is
//! put back, and nothing begins a register in its place, so that a machine
//! it holds as locked, to be wiped or revoked stays so. A register is begun
//! only where the opened vault keeps no seed, in an order a run cut short
//! finishes ([`opened`]). A register's directory there that the vault keeps no seed
//! for is trusted by nothing, and refused ([`unseeded`]).
//!
//! **Who reads it with the vault, and who without** (the coordinator's
//! rule, binding): a command that signs asks the passphrase of the
//! administrator's key once, and reads the register from the vault it
//! opens -- `atomos publish` before every push ([`pushable`]), `atomos
//! device`, `atomos admin add|set|remove`, `atomos key create|rotate
//! recovery`, `atomos key rotate administrator` -- and a command that only
//! reads never asks for it: the project ledger's `atomos ledger list`
//! ([`held`]). Without the key, the seed's name in the clear still says a
//! register was begun; names that keep none cannot be told from a name
//! taken out, which is said, naming the command that tells, and never
//! passes as a project that keeps no register. What a command that signs
//! reads before it asks -- that the register is lost, or begun with another
//! vault ([`writable`]) -- it reads again from the vault once opened.
//!
//! **Held to the vault's trust:** where the vault is opened, the register is
//! read by the key its seed makes, and held to the highest checkpoint of it
//! the vault keeps beside the seed, [`HELD`], which the register's writer
//! keeps there as it begins it and after every act it logs: a register put
//! back from before its newest acts, or another register of the same key,
//! is refused ([`atomos_register::kept::Read::extends`]). Whoever can write
//! the vault's file as well as the register's directory can still put back
//! an older vault and an older register together, which the checkpoint held
//! then does not tell apart, or take both away: said, not hidden.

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
use atomos_vault::project::Vault;

use crate::vault::begun::{Begun, Seeds, Sight, begun};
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

/// The entry of the project's vault that keeps the highest checkpoint of
/// the register its writer kept, as its signed note: put beside [`SEED`] as
/// the register is begun, and kept anew after every act it logs. Wherever
/// the vault is opened, the register is held to extend it -- one put back
/// from before its newest acts, or another, is refused -- and a vault that
/// keeps the seed without it is refused as incomplete ([`Incomplete`]).
pub(crate) const HELD: &str = "register_checkpoint_held";

/// The entries of the project's vault that say whether a register was
/// begun, as its one reader reads them ([`crate::vault::begun`]).
pub(crate) const SEEDS: Seeds = Seeds {
    what: "an admission register",
    seed: SEED,
    beginning: Some(BEGUN),
};

/// Every entry of the project's vault the register keeps for itself.
const OWN: [&str; 3] = [SEED, BEGUN, HELD];

/// Every entry of the project's vault the register keeps for itself -- the
/// seed of its checkpoint key, the seed of one being begun and the highest
/// checkpoint of it held -- and the project ledger beside it: the seed of
/// the ledger's checkpoint key, its log's origin and the highest checkpoint
/// of it kept (the coordinator's ruling of 2026-12-29 on decision 0349).
/// The one list of the entries atomos keeps in the project's vault for
/// itself, which the vault's commands refuse to delete, rename or
/// overwrite by ([`untouched`]), and `atomos validate` never calls an
/// entry no machine refers to: a vault without them reads the register or
/// the ledger as never begun, or put back (D-20261225-0413-3). The
/// register of the entries atomos itself keeps takes it over (block
/// keykinds).
pub(crate) const ENTRIES: &[&str] = &[
    SEED,
    BEGUN,
    HELD,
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
        !ENTRIES.contains(&entry) || OWN.contains(&entry),
        "{entry:?}: atomos keeps this entry for the project ledger; deleting it would make the \
         ledger read as never begun, and renaming or overwriting it would take from the ledger \
         the trust its replica is held to (the coordinator's ruling of 2026-12-29 on decision \
         0349). No command ends or resets a ledger: a ledger begun again, or held to another \
         key, would let a replica rewritten or put back pass. Nothing was written"
    );
    anyhow::ensure!(
        !ENTRIES.contains(&entry),
        "{entry:?}: atomos keeps this entry for the project's register; deleting it would make \
         the register read as never begun, or refused, and renaming or overwriting it would \
         take it from the register alike (D-20261225-0413-3). No command ends or resets a \
         register: it is the project's one record of every machine's admission and standing \
         (decision 0379), and a register begun again would undo every lock, wipe and revocation \
         it logged. Nothing was written"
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

/// A register's directory there that the project's vault, as `begun` says
/// it, keeps no seed for -- its seed's name, or the vault itself, not there
/// -- of the project whose file is `project`: trusted by nothing, neither
/// read nor written, until the vault that keeps its seed is put back.
fn unseeded(project: &Path, begun: Begun) -> Error {
    let root = directory(project).display().to_string();
    let path = vault::beside(project).display().to_string();
    let why = match begun {
        Begun::NoVault => format!(
            "{root} holds a register, and there is no project's vault {path} to keep its {SEED}: \
             it was begun with a vault since taken away"
        ),
        Begun::Untold => format!(
            "{root} holds a register, and the names the project's vault {path} keeps in the clear \
             keep no {SEED} for it: it was begun with another vault, or the name was taken out \
             of this one, which breaks its seal -- `atomos vault verify`, which opens the vault, \
             tells which"
        ),
        Begun::Never | Begun::Beginning | Begun::Kept | Begun::Halfway => format!(
            "{root} holds a register the project's vault {path} keeps no {SEED} for: it was begun \
             with another vault"
        ),
    };
    anyhow::anyhow!(
        "{why}, and nothing of it is read, nor an act logged in it, until the vault that keeps \
         its {SEED} is put back: a register is held to the key its seed makes alone, never to \
         its own directory's. Nothing was written"
    )
}

/// The register of the project whose file is `project`, read as far as it
/// can be told before the key is asked for -- from the names its vault
/// keeps in the clear ([`Sight::Unopened`]) -- with what they told: refused
/// where it is lost ([`Lost`]), or where its directory is there and there is
/// no vault ([`unseeded`]); none where nothing can be told yet. Names that
/// keep no seed ([`Begun::Untold`]) tell nothing here, its directory there
/// or not -- begun with another vault, or the name taken out, is the opened
/// vault's to say -- nor do names that keep a first write cut short or the
/// seed taken out ([`Begun::Halfway`]), which [`read`] leaves to the vault
/// opened: the command that signs reads it again from the vault its key
/// opens, refusing it saying which ([`with_key`], [`writable_with`],
/// [`pending`]). A command that never asks for the key reads by
/// [`writable_unasked`] instead.
///
/// # Errors
///
/// As [`read`].
fn told_early(
    project: &Path,
    read: &Project,
    output: &Output,
) -> Result<(Begun, Option<kept::Read>), Error> {
    let told = begun(project, Sight::Unopened, SEEDS)?;
    if told == Begun::Untold {
        return Ok((told, None));
    }
    Ok((
        told,
        self::read(project, read, (Sight::Unopened, told), output)?,
    ))
}

/// [`told_early`]'s register alone.
///
/// # Errors
///
/// As [`told_early`].
fn to_write(project: &Path, read: &Project, output: &Output) -> Result<Option<kept::Read>, Error> {
    told_early(project, read, output).map(|(_, known)| known)
}

/// The register of the project whose file is `project`, `read`, read from
/// its vault opened with `key`, its seal checked
/// ([`crate::vault::begun::opened`]): what a command that signs reads once
/// it has the administrator's key, whether it was begun told by the vault,
/// never by its names alone.
///
/// # Errors
///
/// A vault that does not open -- its seal broken among them -- and as
/// [`read`].
fn with_key(
    project: &Path,
    read: &Project,
    key: &PrivateKey,
    output: &Output,
) -> Result<Option<kept::Read>, Error> {
    let opened = if opens(project, read, key)? {
        vault::begun::opened(project, key)?
    } else {
        None
    };
    let sight = Sight::of(opened.as_ref());
    self::read(
        project,
        read,
        (sight, begun(project, sight, SEEDS)?),
        output,
    )
}

/// Whether the project's file, `read`, whose path is `project`, makes `key`
/// one the project's vault is encrypted to: an owner's -- an
/// administrator it admits with `full` (decision 0096) -- or its recovery
/// key. Another's never opens the vault, and reads the register as one
/// without the key does: what it may log there, its writer refuses, as it
/// cannot open the seed.
///
/// # Errors
///
/// A key whose public half cannot be had.
fn opens(project: &Path, read: &Project, key: &PrivateKey) -> Result<bool, Error> {
    let public = key.public()?;
    let display = project.display().to_string();
    Ok(read.recovery.as_ref() == Some(&public)
        || atomos_config::schema::administrators::owners(&display, &read.read.administrators)
            .iter()
            .any(|owner| owner.key == public))
}

/// That the register of the project whose file is `project` takes an act
/// now, as far as it can be told before the key is asked for
/// ([`told_early`]): it is not lost ([`Lost`]), and no directory is there
/// beside no vault ([`unseeded`]) -- what every command that may log in it
/// holds to before it asks for a passphrase or shows a word: `atomos key
/// rotate administrator`, `atomos key create|rotate recovery` and `atomos
/// admin set|remove`. A directory beside names that keep no seed
/// ([`Begun::Untold`]) passes here: each of these reads the register again
/// from the vault its key opens before it writes or shows anything
/// ([`writable_with`], [`pending`]), and refuses it there. A command that
/// never asks for the key holds to [`writable_unasked`] instead.
///
/// # Errors
///
/// A project's file that does not read, and as [`to_write`].
pub(crate) fn writable(project: &Path, output: &Output) -> Result<(), Error> {
    let read = Project::read(project)?;
    to_write(project, &read, output).map(|_| ())
}

/// That the register of the project whose file is `project` takes an act
/// now, as far as a command that never asks for the key can tell -- a
/// rehearsal: `atomos admin set --dry-run` and `atomos key create recovery
/// --dry-run` -- from the names the project's vault keeps in the clear:
/// [`writable`]'s refusals, and a register directory beside names that keep
/// no seed ([`Begun::Untold`]) refused too, saying the names cannot tell
/// whether it was begun with another vault or the vault's seal is broken,
/// and naming `atomos vault verify`, which can ([`unseeded`]). No read from
/// the opened vault follows a rehearsal to refuse it there. Where it passes
/// and the names cannot tell whether a register was begun
/// ([`Begun::untold`]) -- none begun, or its seed's name and directory
/// taken away, which the act refuses as lost once its key opens the vault
/// -- it says so on `output` and names `atomos vault verify`
/// ([`unasked`]): a rehearsal never passes as if no register were kept.
///
/// # Errors
///
/// A project's file that does not read, and as [`read`].
pub(crate) fn writable_unasked(project: &Path, output: &Output) -> Result<(), Error> {
    let read = Project::read(project)?;
    let told = begun(project, Sight::Unopened, SEEDS)?;
    self::read(project, &read, (Sight::Unopened, told), output)?;
    if told.untold() {
        output.note(&unasked(project));
    }
    Ok(())
}

/// What a rehearsal of the project whose file is `project`, or a build of
/// it without the administrator's key, says where the names its vault keeps
/// in the clear cannot tell whether a register was begun
/// ([`crate::vault::begun::untold`]): the command that tells.
pub(crate) fn unasked(project: &Path) -> String {
    format!(
        "{}. `atomos vault verify` tells which, as the act does once the key opens the vault",
        crate::vault::begun::untold(project, SEEDS)
    )
}

/// That the register of the project whose file is `project` takes an act
/// now, read from the vault `key` -- the administrator's, asked for once --
/// opens, its seal checked, where it is encrypted to it ([`with_key`]): what
/// a command that signs holds to before it writes anything or shows a word,
/// once it has the key -- `atomos key rotate administrator` and `atomos key
/// create|rotate recovery` -- so that a register directory the vault keeps
/// no seed for is refused saying whether it was begun with another vault or
/// the vault's seal is broken, never only that the names cannot tell.
///
/// # Errors
///
/// A project's file that does not read, and as [`with_key`].
pub(crate) fn writable_with(
    project: &Path,
    key: &PrivateKey,
    output: &Output,
) -> Result<(), Error> {
    let read = Project::read(project)?;
    with_key(project, &read, key, output).map(|_| ())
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
/// and its verifier.
///
/// # Errors
///
/// None a person's input causes: a project's name names a log, and a seed
/// of its length makes a key.
fn signer(name: &str, seed: &atomos_secret::Key) -> Result<(Composite, Verifier), Error> {
    let signer =
        Composite::new(&origin(name), seed).context("making the register's checkpoint key")?;
    let verifier = Verifier::of(&signer).context("the register's checkpoint key's verifier")?;
    Ok((signer, verifier))
}

/// A vault that keeps [`SEED`] and not [`HELD`] beside it: what the
/// register is held to is incomplete, and no register is read without it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{vault} keeps {seed} and no {held}, the highest checkpoint of the register its writer kept, \
     which every reading of the register is held to: without it a register put back from before \
     its newest acts would pass, and none is read. A vault written before atomos kept it is not \
     read (decision 0082)",
    vault = .vault.display(),
    seed = SEED,
    held = HELD
)]
pub(crate) struct Incomplete {
    /// The project's vault.
    pub(crate) vault: PathBuf,
}

/// That `known`, the register of the project `name` read by `verifier`,
/// extends the highest checkpoint of it the project's vault `opened`, at
/// `path`, keeps ([`HELD`]), held to the same key: refused where it is
/// shorter or another ([`kept::Read::extends`]).
///
/// # Errors
///
/// [`Incomplete`], a checkpoint held that is none of the register's key,
/// and a register that does not extend it.
fn held_to(
    (opened, path): (&Vault, &Path),
    (name, verifier): (&str, &Verifier),
    known: &kept::Read,
) -> Result<(), Error> {
    if !opened.holds(HELD) {
        return Err(Error::from(Incomplete {
            vault: path.to_owned(),
        }));
    }
    let note = opened.get(HELD)?;
    let held = std::str::from_utf8(note.expose_secret())
        .ok()
        .and_then(|note| {
            atomos_ledger::checkpoint::verified(note, &origin(name), std::slice::from_ref(verifier))
                .ok()
        })
        .with_context(|| {
            format!(
                "{HELD} in {} is no checkpoint signed by the key its {SEED} makes, and the \
                 register is held to nothing else",
                path.display()
            )
        })?;
    known.extends(&held).with_context(|| {
        format!(
            "the register of {name} is refused as it is held to the highest checkpoint of it \
             the project's vault {} keeps: put back its newest copy",
            path.display()
        )
    })
}

/// The register of the project whose file is `project`, named `name`, kept
/// in `root` and begun with the checkpoint key `seed` makes, opened by its
/// writer: never begun ([`Kept::reopen`]), its verifier there and that
/// key's, and held to the highest checkpoint of it the project's vault
/// `opened` keeps ([`held_to`]).
///
/// # Errors
///
/// [`Lost`] where its directory, verifier or log is not there, a verifier
/// that is not the key's, [`kept::Error`], and as [`held_to`].
fn reopened(
    project: &Path,
    (name, seed): (&str, &atomos_secret::Key),
    opened: &Vault,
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
    let kept = match Kept::reopen(&root, signer, name) {
        Err(kept::Error::Absent { .. }) => return lost(Missing::Log),
        opened => opened.with_context(|| format!("opening the register in {}", root.display()))?,
    };
    held_to(
        (opened, &vault::beside(project)),
        (name, &verifier),
        kept.read(),
    )?;
    Ok(kept)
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
fn verifier_kept(root: &Path, verifier: &Verifier, entry: &str) -> Result<bool, Error> {
    let file = root.join(VERIFIER);
    let written = match std::fs::read_to_string(&file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        written => written
            .with_context(|| format!("reading {}, the register's verifier", file.display()))?,
    };
    anyhow::ensure!(
        written.trim_end() == verifier.write(),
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
            Ok(Some(written.trim_end() == verifier.write()))
        }
    }
}

/// The register's writer, as a command that logs opens it ([`opened`]):
/// its log, the seed of its checkpoint key, and the project's vault that
/// keeps them, as the command's guard last wrote it -- in which the head it
/// signs is kept after every act ([`Writer::held`]).
struct Writer {
    /// The register's log.
    kept: Kept<Composite>,
    /// The seed of its checkpoint key.
    seed: atomos_secret::Key,
    /// The project's vault, opened.
    vault: Vault,
}

impl Writer {
    /// The register's head kept in the project's vault as the highest
    /// checkpoint of it held ([`HELD`]), written through `guard`, where the
    /// vault keeps another: what follows every act the writer logs.
    ///
    /// # Errors
    ///
    /// As [`kept_held`].
    fn held(&mut self, guard: &mut vault::Guard) -> Result<(), Error> {
        kept_held(guard, &mut self.vault, &self.kept)
    }
}

/// The head of `kept`, the register's log, kept in `opened`, the project's
/// vault as `guard` holds it, as [`HELD`] -- and the vault written through
/// the guard -- where it keeps another head.
///
/// # Errors
///
/// A vault whose entry does not open, or that cannot be sealed or written.
fn kept_held(
    guard: &mut vault::Guard,
    opened: &mut Vault,
    kept: &Kept<Composite>,
) -> Result<(), Error> {
    let note = kept.note();
    if opened.holds(HELD)
        && atomos_cryptography::secret::equal(opened.get(HELD)?.expose_secret(), note.as_bytes())
    {
        return Ok(());
    }
    opened
        .put_generated(HELD, &Buffer::from(note.as_bytes()))
        .context("putting the register's checkpoint in")?;
    kept_in(guard, opened, HELD)
}

/// The register of the project whose vault `guard` holds, opened by its
/// writer with the key `key` opens the vault with.
///
/// Where the vault keeps [`SEED`], the register was begun, and is opened
/// as it is ([`reopened`]): never begun again, a register lost refused
/// ([`Lost`]), and one put back refused. Elsewhere it is begun, in one
/// order a run cut short at any step finishes: the seed put in the vault as
/// [`BEGUN`] and the vault written; the register's directory and its first
/// head, signed by the seed's key, made, and its verifier kept; the seed
/// named [`SEED`], that head kept beside it as [`HELD`], and the vault
/// written again -- and only then is any act logged. A directory the vault
/// keeps no seed for is begun by no one: it was begun with another vault,
/// which is put back. Whether the vault keeps the seed is read from it
/// opened, its seal checked ([`crate::vault::begun`]): a seed's name taken
/// out of its file refuses it, and begins nothing.
///
/// # Errors
///
/// The vault's -- its seal broken among them --, randomness the machine
/// cannot produce, [`Lost`], a directory begun with another vault, a
/// verifier kept that is not the checkpoint key's, [`kept::Error`], and
/// as [`held_to`].
fn opened(
    guard: &mut vault::Guard,
    read: &Project,
    key: &PrivateKey,
    output: &Output,
) -> Result<Writer, Error> {
    let project = &guard.project().to_owned();
    let root = directory(project);
    let path = guard.path().to_owned();
    // A register is begun under the vault's lock, which the command's guard
    // holds over the vault (REQ-VAULT-287), its two writes of the vault and
    // the directory's making between them, so that no other writer of the
    // vault -- a build, an administrator's change -- writes the seed away
    // meanwhile. A directory the vault keeps neither seed for is refused,
    // as no register is begun beside it.
    let mut opened = guard.opened_with(key).map_err(vault::begun::unsealed)?;
    match begun(project, Sight::Opened(&opened), SEEDS)? {
        Begun::Kept => {
            let seed = seed_of(&opened, SEED, &path)?;
            let kept = reopened(project, (&read.name, &seed), &opened)?;
            return Ok(Writer {
                kept,
                seed,
                vault: opened,
            });
        }
        Begun::Beginning => output.note(&format!(
            "the register of {} a run cut short began is begun now, with the seed {} keeps as \
             {BEGUN}",
            read.name,
            path.display()
        )),
        told @ (Begun::Never | Begun::NoVault | Begun::Untold | Begun::Halfway) => {
            if there(&root)? {
                return Err(unseeded(project, told));
            }
            let mut made = Buffer::with_capacity(KEY);
            made.resize(KEY);
            atomos_cryptography::random::private(made.expose_secret_mut())
                .context("making the register's checkpoint key")?;
            opened
                .put_generated(BEGUN, &made)
                .context("putting the register's checkpoint key in")?;
            kept_in(guard, &opened, BEGUN)?;
        }
    }
    let seed = seed_of(&opened, BEGUN, &path)?;
    let (signer, verifier) = signer(&read.name, &seed)?;
    let kept = Kept::open(&root, signer, &read.name)
        .with_context(|| format!("beginning the register in {}", root.display()))?;
    if !verifier_kept(&root, &verifier, BEGUN)? {
        crate::material::replace_file(&root, VERIFIER, &format!("{}\n", verifier.write()), 0o644)?;
    }
    let held = opened.get(BEGUN)?;
    opened
        .put_generated(SEED, &held)
        .context("putting the register's checkpoint key in")?;
    opened.remove(BEGUN);
    opened
        .put_generated(HELD, &Buffer::from(kept.note().as_bytes()))
        .context("putting the register's checkpoint in")?;
    kept_in(guard, &opened, SEED)?;
    Ok(Writer {
        kept,
        seed,
        vault: opened,
    })
}

/// `opened`, the project's vault, written through `guard`, keeping `entry`:
/// each step of a register's begin, and each head of it kept, that writes
/// the vault.
///
/// # Errors
///
/// A vault that cannot be sealed or written, saying which entry it was to
/// keep.
fn kept_in(guard: &mut vault::Guard, opened: &Vault, entry: &str) -> Result<(), Error> {
    let path = guard.path().display().to_string();
    guard
        .write(opened)
        .with_context(|| format!("keeping {entry} in {path}"))
}

/// The register of the project whose vault `guard` holds, opened by its
/// writer, as every command that logs opens it ([`opened`]): an act a run
/// cut short left pending finished first ([`finished`]), and its head kept
/// in the vault where it logged it -- only then, so that an act judged and
/// refused after the opening changes nothing.
///
/// # Errors
///
/// As [`opened`], [`finished`] and [`Writer::held`].
fn writer(
    guard: &mut vault::Guard,
    read: &Project,
    key: &PrivateKey,
    output: &Output,
) -> Result<Writer, Error> {
    let mut writer = opened(guard, read, key, output)?;
    said_unknown(writer.kept.read(), output);
    if finished(guard.project(), read, (&mut writer.kept, false), output)? {
        writer.held(guard)?;
    }
    Ok(writer)
}

/// The register of the project whose file is `project`, `read`, read by
/// its one reader as the project's vault, seen as `sight`, says it was
/// begun, `told` ([`crate::vault::begun`]): none where the vault keeps no
/// seed -- or none can be told without its key -- and its directory is not
/// there, or where its first write was cut short before any act was logged
/// ([`BEGUN`]).
///
/// What the vault keeps tells a first use from a loss, never the
/// directory's absence alone: where it keeps [`SEED`], a directory,
/// verifier or log not there is [`Lost`]; where it keeps no seed for a
/// directory there, that is trusted by nothing ([`unseeded`]). Opened, the
/// register is read by the key the vault's seed makes and held to the
/// highest checkpoint of it the vault keeps ([`held_to`]); unopened, by the
/// verifier beside its log, held to nothing.
///
/// # Errors
///
/// [`Lost`], [`unseeded`], a vault whose seed does not open, a verifier that
/// does not read or is not the seed's key's, a log whose head the verifier
/// did not sign, an entry the register's rule refuses, and as [`held_to`]:
/// a register that does not read is never taken for one that restricts
/// nothing. A right one of its grants names that this version does not
/// know refuses nothing: it is said on `output` ([`said_unknown`]).
fn read(
    project: &Path,
    read: &Project,
    (sight, told): (Sight<'_>, Begun),
    output: &Output,
) -> Result<Option<kept::Read>, Error> {
    Ok(read_with(project, read, (sight, told), output, false)?.map(|(known, _)| known))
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
    (sight, told): (Sight<'_>, Begun),
    output: &Output,
    each: bool,
) -> Result<Option<(kept::Read, Vec<kept::Refused>)>, Error> {
    let root = directory(project);
    let entry = match told {
        Begun::Kept => SEED,
        Begun::Beginning => BEGUN,
        Begun::Never | Begun::NoVault | Begun::Untold => {
            if there(&root)? {
                return Err(unseeded(project, told));
            }
            return Ok(None);
        }
        // A first write cut short, or the seed's name taken out: the vault
        // opened tells, and its writer finishes the one, refusing the other.
        Begun::Halfway => return Ok(None),
    };
    // Each part of a register not there: lost where the vault proves one
    // begun, none where nothing was logged yet.
    let absent = |missing| match told {
        Begun::Kept => Err(Error::from(Lost::of(project, &read.name, missing))),
        _ => Ok(None),
    };
    if !there(&root)? {
        return absent(Missing::Directory);
    }
    let path = vault::beside(project);
    let verifier = match sight {
        Sight::Opened(opened) => {
            let (_, verifier) = signer(&read.name, &seed_of(opened, entry, &path)?)?;
            if !verifier_kept(&root, &verifier, entry)? {
                return absent(Missing::Verifier);
            }
            verifier
        }
        Sight::Unopened => {
            let file = root.join(VERIFIER);
            let written = match std::fs::read_to_string(&file) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return absent(Missing::Verifier);
                }
                written => written.with_context(|| {
                    format!("reading {}, the register's verifier", file.display())
                })?,
            };
            key::read(written.trim_end())
                .with_context(|| format!("{} is no verifier key", file.display()))?
        }
    };
    let known = if each {
        kept::read_each(&root, &read.name, std::slice::from_ref(&verifier))
    } else {
        kept::read(&root, &read.name, std::slice::from_ref(&verifier))
            .map(|known| (known, Vec::new()))
    };
    let (known, refused) = match known {
        Err(kept::Error::Absent { .. }) => return absent(Missing::Log),
        known => known.with_context(|| format!("reading the register in {}", root.display()))?,
    };
    if let (Sight::Opened(opened), Begun::Kept) = (sight, told) {
        held_to((opened, &path), (&read.name, &verifier), &known)?;
    }
    said_unknown(&known, output);
    Ok(Some((known, refused)))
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
/// by `asking`, the register of the project `read` read again from the
/// vault it opens -- whether a register was begun is the vault's to say
/// ([`with_key`]) -- and the act signed with it and offered to the register
/// ([`written`]).
///
/// # Errors
///
/// A key that does not open or cannot sign, and as [`with_key`] and
/// [`written`].
fn performed(
    project: &Path,
    read: &Project,
    (act, machine): (Act, &str),
    asking: &vault::Asking,
    output: &Output,
) -> Result<(), Error> {
    vault::asked_for_opening(asking)?;
    let key = vault::administrator_key(asking)?;
    let known = with_key(project, read, &key, output)?;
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
    performance.before_opening(&[vault::Opening::AdministratorKey])?;
    match performance {
        Performance::Rehearsed { .. } => rehearsed(project, (read, known), (act, machine), output),
        Performance::Performed(asking) => performed(project, read, (act, machine), asking, output),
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
    // A rehearsal, which asks for no key, holds to what the names the
    // vault keeps in the clear tell, as every rehearsal does.
    let (told, known) = told_early(project, &read, output)?;
    if told.untold() && matches!(performance, Performance::Rehearsed { .. }) {
        writable_unasked(project, output)?;
    }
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
    // Read before anything is asked -- a register lost refuses the act
    // there -- and what stands at the machine's site said from it. Where
    // the names the vault keeps in the clear cannot tell whether a register
    // was begun, the vault opened below tells.
    let (told, early) = told_early(project, &read, output)?;
    if !told.untold() {
        held_to_the_lock(
            &read,
            early.as_ref(),
            (machine, &kind),
            ((yes, named), performance),
            output,
        )?;
    }
    let bare = |about: Id, held: &Held| -> Result<Act, Error> {
        Ok(Act {
            project: read.name.clone(),
            kind: kind.clone(),
            id: ActId::new().context("making the act's id")?,
            subject: held.kind,
            about,
            body: Body::Bare,
        })
    };
    performance.before_opening(&[vault::Opening::AdministratorKey])?;
    let asking = match performance {
        // A rehearsal asks for no key: it is held to the register the names
        // the vault keeps in the clear tell of, and where they cannot tell
        // whether one was begun, it is refused, naming what tells -- a
        // register's directory there as one the names keep no seed for.
        Performance::Rehearsed { .. } => {
            if told.untold() {
                self::read(project, &read, (Sight::Unopened, told), output)?;
                anyhow::bail!("{}", unasked(project));
            }
            let (_, about, held) = admitted(&read, early.as_ref(), machine)?;
            let act = bare(about, &held)?;
            return rehearsed(project, (&read, early), (act, machine), output);
        }
        Performance::Performed(asking) => asking,
    };
    vault::asked_for_opening(asking)?;
    let key = vault::administrator_key(asking)?;
    // Read again from the vault the key opens, and the machine in it.
    let register = with_key(project, &read, &key, output)?;
    let (about, held) = after_the_key(
        &read,
        (told, register.as_ref()),
        (machine, &kind),
        ((yes, named), performance),
        output,
    )?;
    let signed = signed_by(bare(about, &held)?, &key)?;
    written(project, (&read, register), (&key, signed), machine, output)
}

/// What a decision `kind` of the machine `machine` holds to of `known`,
/// the register of the project `read`: the machine admitted in it; the
/// lock of an infrastructure machine confirmed once what stands at its
/// site is said ([`confirmed`]); and a name given to `--yes` that no
/// confirmation reads refused, as a confirmation nobody checked.
///
/// # Errors
///
/// No register, or none that names the machine; an unconfirmed lock; a
/// name nothing reads.
fn held_to_the_lock(
    read: &Project,
    known: Option<&kept::Read>,
    (machine, kind): (&str, &Kind),
    ((yes, named), performance): ((bool, Option<&str>), &Performance),
    output: &Output,
) -> Result<(), Error> {
    let (known, _, held) = admitted(read, known, machine)?;
    if *kind == Kind::Lock && held.admission.role == Role::Infrastructure {
        confirmed(
            read,
            known,
            (machine, &held),
            ((yes, named), performance),
            output,
        )?;
    } else if let Some(given) = named {
        anyhow::bail!(
            "--yes={given} confirms the lock of an infrastructure machine by its name, and \
             {machine} serves no others, whose lock reads none: --yes alone says nobody is \
             there. Nothing was locked"
        );
    }
    Ok(())
}

/// The machine `machine` in `register`, the register of the project `read`
/// as the vault the administrator's key opened says it: its id and what
/// the register holds of it. Where the names the vault keeps in the clear
/// could not tell before the key was asked whether a register was begun --
/// `told` untold, so that nothing was confirmed then -- the decision is
/// held to the lock's rules here ([`held_to_the_lock`]): a register begun
/// meanwhile may name the machine an infrastructure one.
///
/// # Errors
///
/// As [`held_to_the_lock`] and [`admitted`].
fn after_the_key(
    read: &Project,
    (told, register): (Begun, Option<&kept::Read>),
    (machine, kind): (&str, &Kind),
    lock: ((bool, Option<&str>), &Performance),
    output: &Output,
) -> Result<(Id, Held), Error> {
    if told.untold() {
        held_to_the_lock(read, register, (machine, kind), lock, output)?;
    }
    let (_, about, held) = admitted(read, register, machine)?;
    Ok((about, held))
}

/// The machine named `machine` in `register`, of the project `read`: the
/// register, its id and what the register holds of it.
///
/// # Errors
///
/// No register, or none that names it.
fn admitted<'a>(
    read: &Project,
    register: Option<&'a kept::Read>,
    machine: &str,
) -> Result<(&'a kept::Read, Id, Held), Error> {
    register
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
        })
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
    let mut writer = writer(&mut guard, read, key, output)?;
    if !founding.is_empty() {
        let said = founded(&read.name, &public.fingerprint(), &founding, true);
        for act in founding {
            let logged = writer
                .kept
                .offer(act, at, &limits)
                .context("the register's founding")?;
            said_alarms(&logged.alarms, output);
        }
        writer.held(&mut guard)?;
        output.note(&said);
    }
    let kind = signed.act().kind.clone();
    let id = signed.act().id;
    let about = signed.act().about;
    let logged = writer
        .kept
        .offer(signed, at, &limits)
        .with_context(|| format!("{kind} {machine}"))?;
    writer.held(&mut guard)?;
    said_alarms(&logged.alarms, output);
    let standing = writer
        .kept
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

/// The register a project's ledger is judged against ([`held`]), and what
/// the project's vault told of it.
#[derive(Debug)]
pub(crate) struct Judging {
    /// The register, read whole: the empty register where the project keeps
    /// none, or where whether it keeps one cannot be told.
    pub(crate) read: kept::Read,
    /// What the vault, as it was seen, told of it: [`Begun::Untold`] where
    /// it could not be told, which its reader says.
    pub(crate) told: Begun,
}

/// The register of the project whose file is `project`, read whole as its
/// vault, seen as `sight`, says it was begun -- the empty register where it
/// keeps none, or where that cannot be told unopened, which names nobody
/// who may sign: what the project ledger's entries are judged against
/// (decision 0349 as amended on 2026-12-27). `atomos journal verify` sees
/// the vault opened, and the register is held to its trust; `atomos ledger
/// list` never opens it. A register lost is none of these.
///
/// # Errors
///
/// A project's file that does not read, a vault that does not read, and as
/// [`read`]: [`Lost`] among them.
pub(crate) fn held(project: &Path, sight: Sight<'_>, output: &Output) -> Result<Judging, Error> {
    let project_read = Project::read(project)?;
    let told = begun(project, sight, SEEDS)?;
    let read = read(project, &project_read, (sight, told), output)?
        .unwrap_or_else(|| kept::Read::empty(&project_read.name));
    Ok(Judging { read, told })
}

/// That the register of the project whose file is `project`, named
/// `name`, lets a version be pushed to `machine`, as the project's vault
/// opened with `key` -- the publishing owner's, who signs the version --
/// says it was begun ([`with_key`]): it keeps no register, or its register
/// does not name the machine, or names it admitted. A project that keeps
/// no register yet -- its vault keeps no seed, and the register's directory
/// is not there -- is said so on `output` ([`NO_REGISTER_YET`]).
///
/// # Errors
///
/// A vault that does not open -- its seal broken by a name taken out among
/// them --, a register that does not read, [`Lost`] -- to every machine, as
/// what it said of any is not known -- or one that holds the machine as
/// locked, to be wiped or revoked.
pub(crate) fn pushable(
    project: &Path,
    (machine, key): (&str, &PrivateKey),
    output: &Output,
) -> Result<(), Error> {
    let read = Project::read(project)?;
    let opened = vault::begun::opened(project, key)?;
    let sight = Sight::of(opened.as_ref());
    let told = begun(project, sight, SEEDS)?;
    let Some(known) = self::read(project, &read, (sight, told), output)? else {
        if told != Begun::Beginning {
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
/// Whether the register was begun is what the project's vault, seen as
/// `sight`, says ([`begun`]), never its directory's presence: read from the
/// names the vault keeps in the clear by a command that never asks for the
/// key, and again from the vault the administrator's key opens by `atomos
/// build` where those names cannot tell ([`untold`]), so that no image is
/// built without the table of a register the vault proves begun
/// (simpler-r82-1).
///
/// # Errors
///
/// A register whose log does not read, or [`Lost`]: a build is refused, as
/// a push is. As [`read`] of the vault seen as `sight`.
pub(crate) fn standing(
    project: &Path,
    sight: Sight<'_>,
    output: &Output,
) -> Result<Option<Vec<u8>>, Error> {
    let read = Project::read(project)?;
    if read.read.plane.is_some() {
        return Ok(None);
    }
    let told = begun(project, sight, SEEDS)?;
    let Some((known, refused)) = read_with(project, &read, (sight, told), output, true)? else {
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

/// The table of standing of the project whose file is `project`, compiled
/// into `config` of one of its machines, whose images carry it (decision
/// 0379 item 15, as amended on 2026-12-31): compiled as every command that
/// reads the configuration reads it, so that what is checked and planned is
/// what is built -- entry by entry, each entry the register refused said.
/// Whether the register was begun as the names the project's vault keeps in
/// the clear tell it: `atomos build` asks the opened vault again where they
/// cannot tell ([`untold`]).
///
/// # Errors
///
/// As [`standing`].
pub(crate) fn standing_into(
    config: &mut atomos_config::schema::Config,
    project: &Path,
    output: &Output,
) -> Result<(), Error> {
    if let Some(published) = config.published.as_mut() {
        published.standing = standing(project, Sight::Unopened, output)?;
    }
    Ok(())
}

/// Whether the names the vault beside the project whose file is `project`
/// keeps in the clear cannot tell whether its register was begun
/// ([`Begun::untold`]): where they cannot, a build reads the table of
/// standing again from the vault the administrator's key opens
/// ([`standing`]).
///
/// # Errors
///
/// As [`begun`] unopened.
pub(crate) fn untold(project: &Path) -> Result<bool, Error> {
    Ok(begun(project, Sight::Unopened, SEEDS)?.untold())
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

/// Whether the register of the project whose file is `project` -- where
/// it keeps one -- still lists the key `old` and has not removed it, as the
/// vault, seen with `key`, tells ([`listing_of`]): a renewal from `old`
/// that the project's file holds and the register has yet to, which
/// [`renewed`] finishes. Where that cannot be told with `key`, it is not.
///
/// # Errors
///
/// A project's file that does not read, and as [`listing_of`].
pub(crate) fn lags(
    project: &Path,
    (key, old): (&PrivateKey, &PublicKey),
    output: &Output,
) -> Result<bool, Error> {
    let read = Project::read(project)?;
    Ok(listing_of(project, &read, (key, old), output)? == Some(true))
}

/// That the register of the project whose file is `project` -- where it
/// keeps one -- takes the renewal of each of `keys` it lists: none holds a
/// right this version does not know, which the renewal, of the same
/// rights, would write ([`kept::Error::Unknown`]). What `atomos key rotate
/// administrator` asks before it writes anything, so that a renewal the
/// register refuses leaves the project's file, the key and the vault as
/// they were. Read from the vault `key`, the administrator's, opens, as
/// [`writable_with`] reads it, and refused as it refuses.
///
/// # Errors
///
/// A project's file that does not read, as [`with_key`], and a key it
/// lists holding a right this version does not know.
pub(crate) fn renewable(
    project: &Path,
    (key, keys): (&PrivateKey, &[PublicKey]),
    output: &Output,
) -> Result<(), Error> {
    let read = Project::read(project)?;
    let Some(known) = with_key(project, &read, key, output)? else {
        return Ok(());
    };
    for listed in keys {
        let unknown = unremoved(&known.register, listed)
            .and_then(|administrator| administrator.rights.unknown().next());
        if let Some(right) = unknown {
            return Err(Error::from(kept::Error::Unknown {
                right: right.clone(),
            })
            .context(format!(
                "the renewal of {} in the register of {}, and nothing was written",
                listed.fingerprint(),
                read.name
            )));
        }
    }
    Ok(())
}

/// Whether the register of the project `read`, whose file is `project`,
/// lists the key `old` unremoved, as the vault tells: opened with `key`,
/// its seal checked, where the project's file makes `key` one the vault is
/// encrypted to ([`opens`]), and by the names it keeps in the clear where
/// not, which never opens it. None where that cannot be told
/// ([`Begun::untold`]).
///
/// # Errors
///
/// A vault that does not open, and as [`read`].
fn listing_of(
    project: &Path,
    read: &Project,
    (key, old): (&PrivateKey, &PublicKey),
    output: &Output,
) -> Result<Option<bool>, Error> {
    let opened = if opens(project, read, key)? {
        vault::begun::opened(project, key)?
    } else {
        None
    };
    let sight = Sight::of(opened.as_ref());
    let told = begun(project, sight, SEEDS)?;
    if told.untold() {
        return Ok(None);
    }
    Ok(Some(
        self::read(project, read, (sight, told), output)?
            .is_some_and(|known| unremoved(&known.register, old).is_some()),
    ))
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
    let read = Project::read(project)?;
    match listing_of(project, &read, (new, &old_public), output)? {
        Some(true) => {}
        // No register listing `old`; or a key the vault is not encrypted
        // to, where whether a register was begun cannot be told without it:
        // said before the renewal wrote anything ([`unlogged`]). Nothing to
        // log here either way.
        Some(false) | None => return Ok(()),
    }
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
    let mut writer = writer(guard, &read, new, output)?;
    let register = writer.kept.register();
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
    let logged = writer
        .kept
        .offer(renewal, at, &limits)
        .context("the renewal in the register")?;
    writer.held(guard)?;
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
    // Whether a register was begun read from the vault `key` opens -- an
    // owner's, or the recovery key's, each of whom the vault is encrypted
    // to, and who alone change the list or the recovery key -- never from
    // its names alone.
    let opened = vault::begun::guarded(guard, key)?;
    let sight = Sight::of(opened.as_ref());
    if self::read(
        project,
        &read,
        (sight, begun(project, sight, SEEDS)?),
        output,
    )?
    .is_none()
    {
        return Ok(None);
    }
    let limits = crate::brake::project_limits(project)?;
    let Writer { kept, seed, .. } = writer(guard, &read, key, output)?;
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

/// An act a key the project's vault is not encrypted to -- one without
/// `full`, which never held the vault (decision 0096) -- would have the
/// register log: the register's acts are logged with the seed the vault
/// keeps, which that key never opens, so it is refused where the register
/// lists the key ([`unlogged`]; the coordinator's ruling of 2026-12-31 on
/// the review of registerbegunsealed, option (a)). An owner logging such an
/// act is roadmap row M18.65.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unlogged {
    /// `atomos admin remove` of one's own entry.
    Removal,
    /// `atomos key rotate administrator`: the key renewed.
    Renewal,
}

impl Unlogged {
    /// What the act is, said to the person whose act it is.
    const fn said(self) -> &'static str {
        match self {
            Self::Removal => "your removal",
            Self::Renewal => "the renewal of your key",
        }
    }
}

/// What `act`, signed by `key` -- the key of the person at the keyboard
/// the act removes or renews, without `full` -- holds to of the register
/// of the project whose file is `project`, read from the names its vault
/// keeps in the clear, as a key that does not open the vault reads it. A
/// register lost, or one begun with another vault, is refused; one that
/// lists the key unremoved is refused too, before anything is written, as
/// the act could not be logged in it -- a key its holder put away would
/// otherwise stay listed and go on counting --, the refusal naming the key,
/// saying that nothing was changed; no command logs such an act yet, and
/// no way today is named (roadmap M18.65 builds one). Where whether a
/// register was begun cannot be told, that is said, naming the command
/// that tells.
///
/// # Errors
///
/// A project's file that does not read, as [`read`], and a register that
/// lists the key.
pub(crate) fn unlogged(
    project: &Path,
    (act, key): (Unlogged, &PublicKey),
    output: &Output,
) -> Result<(), Error> {
    let read = Project::read(project)?;
    let told = begun(project, Sight::Unopened, SEEDS)?;
    let known = self::read(project, &read, (Sight::Unopened, told), output)?;
    if told.untold() {
        output.note(&format!(
            "{}: a register's acts are logged with a key that opens the vault, and {} logged \
             nothing in one -- an owner's `atomos vault verify`, which opens it, tells whether \
             its seal holds",
            vault::begun::untold(project, SEEDS),
            act.said()
        ));
    }
    anyhow::ensure!(
        known.is_none_or(|known| unremoved(&known.register, key).is_none()),
        "the register of {} lists your key {}, and its acts are logged with the seed its vault \
         keeps, which your key -- not `full`'s -- does not open: {} could not be logged, so it is \
         refused, and nothing was changed -- the key, the project's file, its vault and the \
         register are as they were",
        read.name,
        key.fingerprint(),
        act.said()
    );
    Ok(())
}

/// `pending`, the act [`listing`] or [`recovering`] judged and [`pended`]
/// kept, logged in the register now that the project's file says it, and
/// said ([`finished`]) -- its head kept, as the highest checkpoint of the
/// register held ([`HELD`]), in `written`, the project's vault as the
/// command wrote it with the file, through `guard`, which holds it.
///
/// # Errors
///
/// A project's file that does not read, and as [`reopened`], [`finished`]
/// and [`kept_held`].
pub(crate) fn listed(
    (guard, written): (&mut vault::Guard, &mut Vault),
    pending: Option<Pending>,
    output: &Output,
) -> Result<(), Error> {
    let Some(Pending {
        seed, name, held, ..
    }) = pending
    else {
        return Ok(());
    };
    let project = &guard.project().to_owned();
    let read = Project::read(project)?;
    let mut kept = reopened(project, (&name, &seed), written)?;
    finished(project, &read, (&mut kept, true), output)?;
    kept_held(guard, written, &kept)?;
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
/// still: another's in flight is its own command's to log. Whether it
/// logged one.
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
) -> Result<bool, Error> {
    let file = directory(project).join(PENDING);
    let opened = match std::fs::File::open(&file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        opened => opened.with_context(|| format!("reading {}", file.display()))?,
    };
    let lock = if own {
        None
    } else {
        let locking = format!("locking {}", file.display());
        match Locked::try_exclusive(opened.try_clone().context(locking.clone())?) {
            Err(Untaken::Held(_)) => return Ok(false),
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
    let mut logs = false;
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
            logs = true;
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
    Ok(logs)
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
mod tests;

// SPDX-License-Identifier: Apache-2.0

//! The admission register of a project without a plane, on the command line
//! ([decision 0379](../../../docs/decisions/0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
//! item 15): the one administrator's computer writes it and reads it before
//! every push.
//!
//! - **`atomos device admit`** admits a machine by its public identity --
//!   its TPM's endorsement key's public area, or a foreign device's
//!   `WireGuard` key -- with its name, site and role;
//! - **`atomos device lock|unlock|revoke|lift|wipe`** decide a machine's
//!   standing; locking an infrastructure machine first says what stands at
//!   its site and is confirmed by the machine's name;
//! - **`atomos publish`** reads it before every push and pushes nothing to
//!   a machine it locked, wiped or revoked ([`pushable`]);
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
//! - **`atomos admin add`**, by the recovery key too, admits nobody where
//!   the project keeps a register: without a plane the register has exactly
//!   one administrator (D-20261225-0852), and refuses a grant to any other
//!   person before anything is written. Each entry of the project's file is
//!   one person with one key, so that the one administrator's own new key is
//!   a renewal, of the same person. Owners the file lists beside the one
//!   administrator are nobody to the register: what they change of the list
//!   logs no act of it.
//!
//! Each act is signed by the administrator's key, judged by the register's
//! rule and its velocity brake, and appended to the register's log
//! ([`atomos_register::kept`]), which is kept beside the project's file as
//! `atomos.project.register` -- the project's store, until the store of
//! roadmap M9.38 holds it. Without a plane a project has exactly one
//! administrator (D-20261225-0852), who acts alone: the register's first
//! acts, logged by the first write, are that administrator's grant of their
//! own key, `full`, until the day the project's file says it expires, and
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
//! the vault. Whoever can write the project's directory can replace the
//! register and its verifier together, as they can take it away: said, not
//! hidden.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Error};
use atomos_ledger::key::{self, Composite, Verifier};
use atomos_output::{Output, Summary};
use atomos_register::act::{Act, ActId, Admission, Body, Kind, Person, Role, Signed};
use atomos_register::brake::{Alarm, Over};
use atomos_register::checkpoint::origin;
use atomos_register::identity::{Id, Subject};
use atomos_register::kept::{self, Kept};
use atomos_register::standing::{Administrator, Attested, Held, Register, Standing};
use atomos_secret::{Buffer, KEY};
use atomos_vault::administrator::rights::Grants;
use atomos_vault::administrator::{PrivateKey, PublicKey};

use crate::vault::{self, Performance};

/// The entry of the project's vault that keeps the seed of the register's
/// checkpoint key: one of the names atomos keeps itself, with an
/// underscore.
pub(crate) const SEED: &str = "register_checkpoint";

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

/// The seed of the register's checkpoint key, from the project's vault,
/// which `guard` holds -- made there, and the vault written through the
/// guard, where it keeps none: the command's own guard, which every caller
/// holds over the vault (REQ-VAULT-287), since a lock taken again here
/// would wait on the command itself.
///
/// # Errors
///
/// A vault that does not open or cannot be written, randomness the machine
/// cannot produce, or an entry that is no seed.
fn seed(guard: &mut vault::Guard, key: &PrivateKey) -> Result<atomos_secret::Key, Error> {
    let path = guard.path().to_owned();
    let mut opened = guard.opened_with(key)?;
    if !opened.holds(SEED) {
        let mut made = Buffer::with_capacity(KEY);
        made.resize(KEY);
        atomos_cryptography::random::private(made.expose_secret_mut())
            .context("making the register's checkpoint key")?;
        opened
            .put_generated(SEED, &made)
            .context("putting the register's checkpoint key in")?;
        guard
            .write(&opened)
            .with_context(|| format!("keeping {SEED} in {}", path.display()))?;
    }
    let held = opened.get(SEED)?;
    anyhow::ensure!(
        held.expose_secret().len() == KEY,
        "{SEED} in {} is no seed of {KEY} bytes, and the register's checkpoint key is made from \
         one",
        path.display()
    );
    Ok(atomos_secret::Key::init_with_mut(|seed| {
        seed.copy_from_slice(held.expose_secret());
    }))
}

/// The register in `root` of the project `name`, opened by its writer with
/// the checkpoint key `seed` makes, and that key's verifier, written.
///
/// # Errors
///
/// [`kept::Error`].
fn kept_with(
    root: &Path,
    name: &str,
    seed: &atomos_secret::Key,
) -> Result<(Kept<Composite>, String), Error> {
    // A project's name names a log, and a seed of its length makes a key:
    // what fails here is no input a person gave.
    let signer =
        Composite::new(&origin(name), seed).context("making the register's checkpoint key")?;
    let verifier = Verifier::of(&signer)
        .context("the register's checkpoint key's verifier")?
        .write();
    let kept = Kept::open(root, signer, name)
        .with_context(|| format!("opening the register in {}", root.display()))?;
    Ok((kept, verifier))
}

/// The register of the project whose vault `guard` holds, opened by its
/// writer with the key `key` opens the vault with: its checkpoint key made
/// from the vault's seed ([`seed`]), its verifier kept beside its log --
/// written where it is not, and held to the key where it is -- and the
/// seed.
///
/// # Errors
///
/// The vault's, a verifier kept that is not the checkpoint key's, and
/// [`kept::Error`].
fn opened(
    guard: &mut vault::Guard,
    read: &Project,
    key: &PrivateKey,
) -> Result<(Kept<Composite>, atomos_secret::Key), Error> {
    let root = directory(guard.project());
    let seed = seed(guard, key)?;
    let (kept, verifier) = kept_with(&root, &read.name, &seed)?;
    let file = root.join(VERIFIER);
    // Every caller read the register first ([`read`]), by this verifier
    // where its directory was there, and refused it where it did not read:
    // a verifier kept is held to the key, and one is written where the
    // register is begun.
    match std::fs::read_to_string(&file).ok() {
        Some(written) => anyhow::ensure!(
            written.trim_end() == verifier,
            "{} is not the verifier of the checkpoint key the vault's {SEED} makes: the register \
             is read with the key it was written with",
            file.display()
        ),
        None => crate::material::replace_file(&root, VERIFIER, &format!("{verifier}\n"), 0o644)?,
    }
    Ok((kept, seed))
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
    let (mut kept, seed) = opened(guard, read, key)?;
    finished(guard.project(), read, &mut kept, output)?;
    Ok((kept, seed))
}

/// The register of the project whose file is `project` read, as a push
/// reads it: none where it keeps none.
///
/// # Errors
///
/// A verifier that does not read, a log whose head the verifier did not
/// sign, or an entry the register's rule refuses: a register that does not
/// read is never taken for one that restricts nothing.
fn read(project: &Path, read: &Project) -> Result<Option<kept::Read>, Error> {
    let root = directory(project);
    if !root.exists() {
        return Ok(None);
    }
    let file = root.join(VERIFIER);
    let written = std::fs::read_to_string(&file)
        .with_context(|| format!("reading {}, the register's verifier", file.display()))?;
    let verifier = key::read(written.trim_end())
        .with_context(|| format!("{} is no verifier key", file.display()))?;
    kept::read(&root, &read.name, &[verifier])
        .map(Some)
        .with_context(|| format!("reading the register in {}", root.display()))
}

/// The founding acts of `register` where it holds no administrator yet,
/// each for the key `public` alone to sign: its grant of `public`, `full`,
/// until the day the project's file `read` -- whose file is `project` --
/// says the key expires -- the one administrator of a project without a
/// plane (D-20261225-0852), whose key the file has to admit with `full` --
/// and, where the file names a recovery key, the act naming it, which the
/// lone administrator gives four eyes for.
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
                "the register of {} is founded by the project's owner, its one administrator \
                 (D-20261225-0852), and {} is no owner's key the project's file admits with \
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
        key: public.clone(),
        expires: owner.expires,
        rights: Grants::full(),
    };
    let mut founding = vec![act(&read.name, Kind::Grant, about, body)?];
    if let Some(recovery) = &read.recovery {
        let about = (Subject::Administrator, register.key_id(recovery));
        let body = Body::Recovery(recovery.clone());
        founding.push(act(&read.name, Kind::Recovery, about, body)?);
    }
    Ok(founding)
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
         as the one administrator of a project without a plane{recovery}",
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
/// # Errors
///
/// A register that does not read, a founding by a key that is no owner's,
/// a founding act `attest` does not attest, and what the register's rule
/// refuses.
fn judged<A: Attested>(
    project: &Path,
    read: &Project,
    (public, attest): (&PublicKey, impl Fn(Act) -> Result<A, Error>),
    (attested, machine): (&A, &str),
) -> Result<(Register, Vec<A>), Error> {
    let mut register = self::read(project, read)?
        .map_or_else(|| Register::new(&read.name), |known| known.register);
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
/// No public half of the key, a register that does not read, and what its
/// rule refuses.
fn rehearsed(
    project: &Path,
    read: &Project,
    (act, machine): (Act, &str),
    output: &Output,
) -> Result<(), Error> {
    let public = vault::public_key()?;
    let proposed = act.proposed(public.clone());
    let attest = |act: Act| Ok(act.proposed(public.clone()));
    let (register, founding) = judged(project, read, (&public, attest), (&proposed, machine))?;
    let fingerprint = public.fingerprint();
    if !founding.is_empty() {
        output.note(&founded(&read.name, &fingerprint, &founding, false));
    }
    let standing = register
        .subject(&proposed.act.about)
        .map_or("not on the register", |held| held.standing.word());
    let mut summary = Summary::new("Act would be logged in the admission register");
    summary.row(["Act", proposed.act.kind.word()]);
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
    read: &Project,
    (act, machine): (Act, &str),
    asking: &vault::Asking,
    output: &Output,
) -> Result<(), Error> {
    vault::asked_for_opening(asking)?;
    let key = vault::administrator_key(asking)?;
    let signed = act.signed(&key)?;
    written(project, read, (&key, signed), machine, output)
}

/// `act` of `machine` enacted as `performance` says: rehearsed or
/// performed, once the secret its run opens the administrator's key with
/// is found to be had ([`Performance::before_opening`]).
///
/// # Errors
///
/// A secret its run could not have, and as [`rehearsed`] and
/// [`performed`].
fn enacted(
    project: &Path,
    read: &Project,
    (act, machine): (Act, &str),
    performance: &Performance,
    output: &Output,
) -> Result<(), Error> {
    performance.before_opening(&[vault::Opening::AdministratorKey], output)?;
    match performance {
        Performance::Rehearsed(_) => rehearsed(project, read, (act, machine), output),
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
            .filter(|key| key.len() == 32 && atomos_cryptography::base64::encode(key) == written)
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
            atomos_register::act::is_name(written),
            "{what} {written:?} is no name the register writes: lowercase letters, digits and \
             dashes, at most {} bytes",
            atomos_register::act::NAME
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
        let mut key = [0; 32];
        anyhow::ensure!(
            written.len() == 64
                && written
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                && hex::decode_to_slice(written, &mut key).is_ok(),
            "--key-sha256 {written:?} is no key's SHA-256: 64 lowercase hexadecimal digits"
        );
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
    let act = Act {
        project: read.name.clone(),
        kind: Kind::Admit,
        id: ActId::new().context("making the act's id")?,
        subject: admitting.subject,
        about,
        body: Body::Admission(admission),
    };
    enacted(project, &read, (act, machine), performance, output)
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
    let known = self::read(project, &read)?;
    let (known, about, held) = known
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
    enacted(project, &read, (act, machine), performance, output)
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
/// its verifier are made for an act the rule logs alone -- the seed under
/// the vault's guard, taken here, as nothing before holds it.
///
/// # Errors
///
/// The vault's, and what the register refuses.
fn written(
    project: &Path,
    read: &Project,
    (key, signed): (&PrivateKey, Signed),
    machine: &str,
    output: &Output,
) -> Result<(), Error> {
    let public = key.public()?;
    let attest = |act: Act| Ok(act.signed(key)?);
    let (_, founding) = judged(project, read, (&public, attest), (&signed, machine))?;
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
    let kind = signed.act.kind.clone();
    let id = signed.act.id;
    let about = signed.act.about;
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

/// That the register of the project whose file is `project`, named
/// `name`, lets a version be pushed to `machine`: it keeps no register, or
/// its register does not name the machine, or names it admitted.
///
/// # Errors
///
/// A register that does not read, or one that locked, wiped or revoked the
/// machine.
pub(crate) fn pushable(project: &Path, machine: &str) -> Result<(), Error> {
    let read = Project::read(project)?;
    let Some(known) = self::read(project, &read)? else {
        return Ok(());
    };
    let Some((_, held)) = known.register.named(machine, &MACHINES) else {
        return Ok(());
    };
    let ended = match held.standing {
        Standing::Locked => format!("`atomos device unlock {machine}` ends that"),
        // A wipe ends in no unlock: the machine destroyed what it held, and
        // is admitted again by a revocation lifted.
        Standing::Wiped => format!(
            "a wiped machine is never unlocked: `atomos device revoke {machine}`, and then \
             `atomos device lift {machine}`, admit it again"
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
pub(crate) fn lags(project: &Path, old: &PublicKey) -> Result<bool, Error> {
    let read = Project::read(project)?;
    Ok(self::read(project, &read)?.is_some_and(|known| unremoved(&known.register, old).is_some()))
}

/// The renewal of the administrator's key `old` to `new` logged in the
/// register of the project whose vault `guard` holds -- the renewal's own
/// guard, told of every vault it wrote -- where it keeps one and lists
/// `old` unremoved: one act (Q-389), `new` granted to the person `old` is,
/// with the rights `old` holds, until the day the project's file says `new`
/// expires, in place of `old`, which it removes -- signed by `old` alone,
/// the vault opened with `new`, to which the renewal encrypted it. A key
/// past the days it renews itself on is refused here as in the project's
/// file ([`kept::Error::Expired`]).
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
    if !lags(project, &old_public)? {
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
        expires,
        rights: administrator.rights,
    };
    let renewal = act(&read.name, Kind::Renewal, about, body)?.signed(old)?;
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
}

/// `pending`, where there is one, kept in the register's directory as
/// [`PENDING`]: what the command does right before it writes the project's
/// file, so that the next one finishes the act where this one stops after
/// the file is written ([`finished`]).
///
/// # Errors
///
/// A register's directory that cannot be written.
pub(crate) fn pended(pending: Option<&Pending>) -> Result<(), Error> {
    match pending {
        Some(pending) => {
            crate::material::replace_file(&pending.root, PENDING, &pending.signed.text(), 0o644)
        }
        None => Ok(()),
    }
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
/// A register that does not read, what the register refuses, randomness
/// the machine cannot produce, and a vault that `key` does not open.
fn pending(
    guard: &mut vault::Guard,
    (key, public): (&PrivateKey, &PublicKey),
    made: impl FnOnce(&Register) -> Option<(Kind, Body)>,
    output: &Output,
) -> Result<Option<Pending>, Error> {
    let project = &guard.project().to_owned();
    let read = Project::read(project)?;
    if self::read(project, &read)?.is_none() {
        return Ok(None);
    }
    let limits = crate::brake::project_limits(project)?;
    let (kept, seed) = writer(guard, &read, key, output)?;
    let register = kept.register();
    let Some((kind, body)) = made(register) else {
        return Ok(None);
    };
    let about = (Subject::Administrator, register.key_id(public));
    let signed = act(&read.name, kind, about, body)?.signed(key)?;
    kept.weigh(&signed, now()?, &limits).with_context(|| {
        format!(
            "the register of {} refuses the {} of the key {}, and nothing was changed",
            read.name,
            signed.act.kind,
            public.fingerprint()
        )
    })?;
    Ok(Some(Pending {
        root: directory(project),
        seed,
        name: read.name,
        signed,
    }))
}

/// The act of the register of the project whose vault `guard` holds that
/// `change`, signed by `key`, is -- judged before the project's file is
/// written, so that a change the register refuses changes nothing
/// ([`pending`]). None where the project keeps no register, or the change
/// is a scope or a removal of a key the register does not list, or a scope
/// that leaves its rights as they are.
///
/// # Errors
///
/// As [`pending`].
pub(crate) fn listing(
    guard: &mut vault::Guard,
    key: &PrivateKey,
    change: &Change<'_>,
    output: &Output,
) -> Result<Option<Pending>, Error> {
    let public = match *change {
        Change::Scope(public, _) | Change::Removal(public) => public,
    };
    let made = |register: &Register| match *change {
        Change::Scope(public, rights) => unremoved(register, public)
            .filter(|administrator| administrator.rights != *rights)
            .map(|_| (Kind::Scope, Body::Scope(rights.clone()))),
        Change::Removal(public) => unremoved(register, public).map(|_| (Kind::Removal, Body::Bare)),
    };
    pending(guard, (key, public), made, output)
}

/// Refused where the project whose file is `project` keeps a register: an
/// administrator's key `key` admitted to the list, by an owner or by the
/// recovery key, is a grant to another person, as each entry of the
/// project's file is one person with one key -- and without a plane the
/// register has exactly one administrator (D-20261225-0852). Judged before
/// anything is written: what it refuses admits nobody.
///
/// # Errors
///
/// A register that does not read, and one the project keeps.
pub(crate) fn admissible(project: &Path, key: &PublicKey) -> Result<(), Error> {
    let read = Project::read(project)?;
    anyhow::ensure!(
        self::read(project, &read)?.is_none(),
        "the register of {} refuses the grant of the key {} to another person: without a plane a \
         project has exactly one administrator (D-20261225-0852), and the register refuses every \
         grant to anyone else, by the recovery key too. Each entry of the project's file is one \
         person with one key: the one administrator's own new key is a renewal, `atomos admin \
         renew`. Nothing was changed",
        read.name,
        key.fingerprint()
    );
    Ok(())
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
    let made = |_: &Register| Some((Kind::Recovery, Body::Recovery(recovery.clone())));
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
        root, seed, name, ..
    }) = pending
    else {
        return Ok(());
    };
    let read = Project::read(project)?;
    let (mut kept, _) = kept_with(&root, &name, &seed)?;
    finished(project, &read, &mut kept, output)
}

/// Whether the project's file, `read`, whose path is `project`, says the
/// act `act` of its register, `register`: a scope, where it gives the key
/// those rights; a removal, where it no longer lists the key; the recovery
/// key named, where it names that key. Nothing else is kept pending.
fn says(project: &Path, read: &Project, register: &Register, act: &Act) -> bool {
    let display = project.display().to_string();
    let entries = &read.read.administrators;
    let names = |entry: &atomos_config::schema::administrators::Administrator| {
        atomos_config::schema::administrators::read(&display, entry)
            .is_ok_and(|record| register.key_id(&record.key) == act.about)
    };
    match (&act.kind, &act.body) {
        (Kind::Scope, Body::Scope(rights)) => entries.iter().any(|entry| {
            entry.admitted.is_some()
                && names(entry)
                && read
                    .read
                    .appointment(&display, entry)
                    .is_ok_and(|appointment| appointment.rights == *rights)
        }),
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
/// it. Taken away either way.
///
/// # Errors
///
/// A pending act that does not read, what the register refuses of one the
/// file says, and a file that cannot be taken away.
fn finished(
    project: &Path,
    read: &Project,
    kept: &mut Kept<Composite>,
    output: &Output,
) -> Result<(), Error> {
    let file = directory(project).join(PENDING);
    let text = match std::fs::read(&file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        text => text.with_context(|| format!("reading {}", file.display()))?,
    };
    let signed = atomos_register::act::read(&text)
        .with_context(|| format!("{} holds no act of the register's", file.display()))?;
    let (kind, id) = (signed.act.kind.clone(), signed.act.id);
    if !kept.register().holds(&id) {
        if says(project, read, kept.register(), &signed.act) {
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
    crate::admin::taken_away(&file)
}

#[cfg(test)]
mod tests {
    use atomos_secret::Buffer;
    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::project;

    use super::{SEED, seed};
    use crate::vault;

    /// A vault whose entry of the checkpoint key's seed is no seed of the
    /// key's length makes no key, and says so: the vault laid down through
    /// its one writer, the guard, as no command of atomos lays it.
    #[test]
    fn a_checkpoint_entry_of_another_length_makes_no_key() {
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
        guard.write(&made).expect("written");
        let refused = seed(&mut guard, &key)
            .map(|_| ())
            .expect_err("a seed of five bytes");
        let why = atomos_error::said(refused.as_ref());
        assert!(why.contains("is no seed of 32 bytes"), "{why}");
    }
}

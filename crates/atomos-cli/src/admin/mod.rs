// SPDX-License-Identifier: Apache-2.0

//! `atomos admin`: the project's administrators (decision 0057, decision
//! 0060) -- each a person with a key of their own, listed in the project's
//! file, to whose keys the project's vault is encrypted.
//!
//! `init` makes a person's key, once for every project they administer, and
//! lists them in a project with their mail: the first administrator of a
//! project admits themselves to `full` and has its vault encrypted to their
//! key; anyone after asks. `add` is an owner -- an administrator who holds
//! `full` -- admitting one who asked to the rights of atomos's fixed
//! catalogue (decision 0096), in a project with a Management Plane: one
//! without has one administrator (D-20261229-2152-16), and `add --recovery`
//! admits a successor where that one is gone (D-20261229-2152-17). The
//! admission is the owner's or the recovery key's signature over the entry
//! and its rights, and the vault is encrypted to the new key as well where
//! they are granted `full`. `set` appoints an administrator anew ([`appointment`]),
//! and `confirm` signs a use of the recovery key ([`recovery`]).
//! `remove` takes one out -- an owner removing another, or anyone
//! themselves: the vault encrypted anew to those who stay where they held
//! it, and every secret they could read said, to be changed.
//!
//! `atomos key rotate administrator` makes an administrator's key anew,
//! signed by the one before ([`renew`]); `list` shows who is one, and when
//! each key expires.
//!
//! The project's file is changed by the configuration editor
//! (`atomos_yaml_edit`, decision 0101), so that what is written around
//! the list -- comments, order, the rest of the file -- stays as it was;
//! each change is held to its intended reading, the file is read as a
//! project before it is written, and every file a command changes is put in
//! place together or not at all.

pub(crate) mod appointment;
pub(crate) mod recovery;
pub(crate) mod renew;
pub(crate) mod sheet;

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_config::schema::administrators::change::{self, Admission, Change};
use atomos_gettext::Message;
use atomos_output::{Output, Summary, Verbatim};
use atomos_secret::SecretBox;
use atomos_vault::administrator::rights::{Grants, Right};
use atomos_vault::administrator::seed::Seed;
use atomos_vault::administrator::{
    self, Administrator, Admitted, Appointment, Day, PrivateKey, PublicKey,
};
use atomos_vault::project;
use atomos_yaml_edit::{self as edit, Replacement};

use crate::derived::{Rotation, Rotations};
use crate::vault::{self, Asking};

/// How often a recovery key was used.
const USED: Message = Message::counted("used %s time", "used %s times");

/// The project's file whose path is `project`, as atomos reads it: its
/// administrators' list among the rest.
///
/// # Errors
///
/// A file that does not read, or a project that is not one.
pub(crate) fn read(project: &Path) -> Result<atomos_config::project::Project, Error> {
    let display = project.display().to_string();
    let source = crate::reading::hand_written(project)?;
    Ok(crate::reading::project_read(project, &display, &source)?.0)
}

/// The owners of the project whose file is `project` -- the administrators
/// it admitted who hold `full` (decision 0096): what its vault is encrypted
/// to, and whose signature authors a version of it. For the admission
/// register's acts, which are handed the project's file alone.
///
/// # Errors
///
/// As [`read`].
pub(crate) fn owners(project: &Path) -> Result<Vec<Administrator>, Error> {
    let read = read(project)?;
    Ok(atomos_config::schema::administrators::owners(
        &project.display().to_string(),
        &read.administrators,
    ))
}

/// The owners of `project`, read from the file `display` names, by every
/// key its file names for them
/// (`atomos_config::schema::administrators::signers`): whose signature a
/// publication the project keeps is held to before a line of it is read
/// (REQ-SIGN-219). The project as the command read it, once.
pub(crate) fn signers(
    display: &str,
    project: &atomos_config::project::Project,
) -> Vec<Administrator> {
    atomos_config::schema::administrators::signers(display, &project.administrators)
}

/// The administrator key `asking` opens, held to the project's `admitted`
/// administrators by [`authorised`]: the key, and the administrator holding
/// it.
///
/// # Errors
///
/// A key that does not open, or one [`authorised`] refuses.
pub(crate) fn signing<'a>(
    asking: &Asking,
    admitted: &'a [Admitted],
    (right, day): (Right, Day),
    act: impl FnOnce() -> String,
) -> Result<(PrivateKey, &'a Administrator), Error> {
    let key = vault::administrator_key(asking)?;
    let public = key
        .public()
        .context("the public half of the administrator's key")?;
    let administrator = authorised(&public, admitted, (right, day), act)?;
    Ok((key, administrator))
}

/// The administrator among `admitted` whose key `public` is, held to the
/// vault's one authorisation of a signer (decision 0096): admitted, granted
/// `right` on the whole project, and their key signing on `day` -- refused
/// with `act`, what the key was to sign and who may, before why not.
///
/// # Errors
///
/// The authorisation's [`administrator::Refusal`], under `act`.
pub(crate) fn authorised<'a>(
    public: &PublicKey,
    admitted: &'a [Admitted],
    (right, day): (Right, Day),
    act: impl FnOnce() -> String,
) -> Result<&'a Administrator, Error> {
    administrator::signing_administrator(public, admitted, right, day)
        .map_err(|refusal| anyhow::Error::new(refusal).context(act()))
}

/// The administrators the project whose file is `project` admits, with the
/// rights their admissions grant: what [`authorised`] holds a signer to.
///
/// # Errors
///
/// As [`read`].
pub(crate) fn admitted(project: &Path) -> Result<Vec<Admitted>, Error> {
    Ok(read(project)?.admitted(&project.display().to_string()))
}

/// One the project's vault is encrypted to: an administrator, or the
/// recovery key (Q-384) -- by the name a person is told it with, and its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Recipient {
    /// An administrator's name, or "the recovery key".
    pub(crate) name: String,
    /// The key the vault is encrypted to.
    pub(crate) key: PublicKey,
}

impl From<&Administrator> for Recipient {
    fn from(administrator: &Administrator) -> Self {
        Self {
            name: administrator.name.clone(),
            key: administrator.key.clone(),
        }
    }
}

/// What the recovery key is called where it is said beside the
/// administrators.
pub(crate) const RECOVERY: &str = "the recovery key";

/// Whom the vault of `read`, the project whose file is `project`, is
/// encrypted to: every owner it admits, and its recovery key where it has
/// one.
///
/// # Errors
///
/// A recovery key that does not read.
pub(crate) fn recipients(
    project: &Path,
    read: &atomos_config::project::Project,
) -> Result<Vec<Recipient>, Error> {
    let display = project.display().to_string();
    let mut recipients: Vec<Recipient> =
        atomos_config::schema::administrators::owners(&display, &read.administrators)
            .iter()
            .map(Recipient::from)
            .collect();
    if let Some(recovery) = &read.recovery {
        recipients.push(Recipient {
            name: RECOVERY.to_owned(),
            key: atomos_config::schema::recovery::read(&display, recovery)?.key,
        });
    }
    Ok(recipients)
}

/// The administrator's key and seed (decision 0452), made where there are
/// none yet -- under one passphrase asked twice, atomos's proposal of
/// eleven words offered -- and opened where there are: one key and one seed
/// for the person, whatever project they administer. A key made before the
/// seed file is given its seed under the passphrase that opens it, where
/// that passphrase is one a new key is made under. Answers whether the key
/// was made.
///
/// # Errors
///
/// Beside a key made before: a passphrase a new key would not be made
/// under, which seals no seed -- the key is made anew (decision 0082).
/// With no key: a seed file there already, a seed of a key taken away.
fn own_key(asking: &Asking) -> Result<(PrivateKey, Seed, PathBuf, bool), Error> {
    let file = vault::key_file()?;
    let seed_file = vault::seed_file()?;
    if file.exists() {
        let key = vault::administrator_key(asking)?;
        let seed = if seed_file.exists() {
            vault::administrator_seed(asking)?
        } else {
            let passphrase = asking.key_passphrase()?;
            vault::strong(&passphrase).with_context(|| {
                format!(
                    "{} was made under a passphrase a seed is not sealed under, and atomos \
                     carries no key of before on (decision 0082): make a key anew -- move it \
                     and {} away, run this again, and be admitted again; no seed was made",
                    file.display(),
                    public_file(&file).display()
                )
            })?;
            made_seed(&seed_file, &passphrase)?
        };
        return Ok((key, seed, file, false));
    }
    // A seed with no key beside it is one of a key taken away: no key is
    // made over it, nor a passphrase asked for one.
    anyhow::ensure!(
        !seed_file.exists(),
        "{} is there, and no key beside it: it is the seed of a key taken away -- move it away \
         and run this again; no key was made",
        seed_file.display()
    );
    let passphrase = vault::Asking::new_passphrase("a passphrase for your new administrator key")?;
    vault::strong(&passphrase)?;
    let again = Asking::secret("the same passphrase again")?;
    anyhow::ensure!(
        atomos_cryptography::secret::equal(
            passphrase.expose_secret().as_bytes(),
            again.expose_secret().as_bytes()
        ),
        "the two passphrases are not the same; no key was made"
    );
    let key = PrivateKey::generate().context("making the key")?;
    let written = key.written(&passphrase).context("encrypting the key")?;
    let kept = keep_key(&file, written.expose_secret(), &key.public()?)?;
    let meanwhile = format!("{} was made meanwhile; run this again", file.display());
    anyhow::ensure!(kept, meanwhile);
    asking.holding_key(key.clone());
    // The key first: a seed that could not be kept is made beside it by
    // the next run, under the passphrase that opens it.
    let seed = made_seed(&seed_file, &passphrase)?;
    Ok((key, seed, file, true))
}

/// The fingerprints of the keys of a seed, `seeded`, each a row of
/// `summary`: what its holder reads out, and the one who admits them
/// compares (decision 0452).
fn seeded_rows(summary: &mut Summary, seeded: &atomos_cryptography::identity::Public) {
    let [signing, recipient, login] = seeded.fingerprints();
    summary.row(["Signing key", &signing]);
    summary.row(["Recipient key", &recipient]);
    summary.row(["Login key", &login]);
}

/// A new seed, its file kept at `file` under `passphrase` for its owner
/// alone: written whole and durable, never over another.
///
/// # Errors
///
/// A seed file there already -- made meanwhile, or left by a key taken
/// away -- or one that cannot be made or written.
fn made_seed(file: &Path, passphrase: &SecretBox<str>) -> Result<Seed, Error> {
    let seed = Seed::generate().context("making the seed")?;
    let written = seed
        .written(passphrase, atomos_cryptography::password::Cost::DEFAULT)
        .context("sealing the seed")?;
    let kept = keep_private(file, &written)?;
    anyhow::ensure!(
        kept,
        "{} is there already, and no key beside it opens with this passphrase: it was made \
         meanwhile, or is a seed of a key taken away -- move it away and run this again",
        file.display()
    );
    Ok(seed)
}

/// `written`, the private key, kept at `file` for its owner alone, and the
/// public key beside it as `<file>.pub` -- the private one written whole
/// and durable, never over another ([`atomos_syscall_process::replacement::replace`],
/// [`atomos_syscall_process::replacement::Existing::Refused`]): answers whether it was kept, which it is not
/// where a key is there already, made meanwhile by another command. The
/// public one is put in place whole, and only once the private one is
/// there: whoever finds `<file>.pub` finds the pair, never half of one, and
/// never the public half of a key that lost the race to another's.
fn keep_key(file: &Path, written: &str, public: &PublicKey) -> Result<bool, Error> {
    if !keep_private(file, written)? {
        return Ok(false);
    }
    let public_file = public_file(file);
    let writing = || format!("writing {}", public_file.display());
    let replacement = Replacement::of(&public_file, Some(format!("{public}\n")), READABLE)
        .with_context(writing)?;
    crate::writing::replaced(&[replacement]).with_context(writing)?;
    Ok(true)
}

/// `written` kept at `file` for its owner alone -- its directory made for
/// them alone where there is none -- whole and durable, never over another
/// ([`atomos_syscall_process::replacement::Existing::Refused`]): answers
/// whether it was kept, which it is not where a file is there already.
fn keep_private(file: &Path, written: &str) -> Result<bool, Error> {
    use std::io::Write as _;
    use std::os::unix::fs::DirBuilderExt as _;

    use atomos_syscall_process::replacement::{Attributes, Existing};

    let directory = file.parent().unwrap_or_else(|| Path::new("."));
    if !directory.as_os_str().is_empty() && !directory.is_dir() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)
            .with_context(|| format!("making {}", directory.display()))?;
    }
    let kept = atomos_syscall_process::replacement::replace(
        file,
        Attributes::mode(0o600),
        Existing::Refused,
        |mut new| new.write_all(written.as_bytes()),
    );
    match kept {
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        kept => kept
            .map(|()| true)
            .with_context(|| format!("writing {}", file.display())),
    }
}

/// Where the public half of the key at `file` is: `<file>.pub`, as OpenSSH
/// keeps it.
pub(crate) fn public_file(file: &Path) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(".pub");
    PathBuf::from(name)
}

/// What `atomos admin init` asks, in order, of a person whose key is at
/// `key` -- made where it is not there.
fn init_asks(key: &Path) -> Vec<&'static str> {
    if key.exists() {
        vec!["the passphrase of your administrator key"]
    } else {
        vec!["a new passphrase", "the same passphrase again"]
    }
}

/// The mail address `--mail` gives an administrator's entry.
///
/// # Errors
///
/// None given, or one that is no mail address of the plain form.
pub(crate) fn mail_of(mail: Option<&str>) -> Result<&str, Error> {
    let mail = mail.context(
        "an administrator is listed with their mail address: --mail <address>, as \
         `nick@example.org` (decision 0096)",
    )?;
    anyhow::ensure!(
        atomos_config::schema::units::is_mail(mail),
        "--mail {mail:?} is no mail address: the address alone, as `nick@example.org`, with no \
         name around it"
    );
    Ok(mail)
}

/// `atomos admin init <name>`: the person's key, made where they have none,
/// and their entry in the project's file, with their `mail` -- admitted by
/// themselves to `full` where the project has no administrator yet, which
/// makes its vault theirs, and otherwise asking to be admitted. The vault
/// is made under the guard `held` where the caller holds one -- `atomos
/// init`, which takes it back where its founding cannot finish -- and under
/// one taken here otherwise.
///
/// # Errors
///
/// A name that is listed already or no name, a mail that is no address, a
/// key that does not open, a passphrase too weak, or a file that cannot be
/// written.
pub(crate) fn init(
    project: &Path,
    (name, mail): (&str, Option<&str>),
    held: Option<&mut vault::Guard>,
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    let display = project.display().to_string();
    let before = read(project)?;
    anyhow::ensure!(
        !before
            .administrators
            .iter()
            .any(|entry| entry.name.value == name),
        "{display} lists an administrator called {name:?} already"
    );
    let mail = mail_of(mail)?;
    let founding =
        atomos_config::schema::administrators::admitted(&display, &before.administrators)
            .is_empty();
    let vault_path = vault::beside(project);
    if founding && vault_path.exists() {
        anyhow::bail!(
            "{} is there and {display} admits no administrator to open it: put back the list \
             the vault was encrypted with, as the repository's history has it -- or, where it is \
             no vault this atomos wrote, which is not read (decision 0082), move it away and run \
             this again",
            vault_path.display()
        );
    }
    asking.ready(&init_asks(&vault::key_file()?))?;
    let (key, seed, file, made) = own_key(asking)?;
    let identity = seed
        .identity()
        .and_then(|identity| identity.public())
        .context("making the keys of your seed")?;
    let created = Day::today();
    let entry = Administrator {
        name: name.to_owned(),
        key: key.public()?,
        created,
        expires: created.years_later(administrator::YEARS),
    };
    let source = crate::reading::hand_written(project)?;
    let owner = Appointment::owner(mail);
    let signature = if founding {
        Some(entry.admitted_by(&key, &owner)?.to_string())
    } else {
        None
    };
    // The key vouches for the keys of the seed beside it: whoever writes
    // the file later puts no others in their place (decision 0452).
    let proof = entry.seeded_by(&key, &identity)?.to_string();
    let changed = change::changed(
        &source,
        &[Change::Listed {
            entry: &entry,
            mail,
            seeded: Some((&identity, &proof)),
            admission: signature.as_deref().map(|signature| Admission {
                by: name,
                signature,
                appointment: Some(&owner),
            }),
        }],
    )?;
    let founder = founding.then_some((&entry.key, &key));
    listing_written(project, (source, changed), founder, held)?;

    let mut summary = Summary::new(if founding {
        "Administrator"
    } else {
        "Administrator asked for"
    });
    summary.row(["Name", name]);
    summary.row(["Mail", mail]);
    if founding {
        summary.row(["Rights", "full: the project's owner"]);
    }
    summary.row([
        "Key",
        &format!("{}{}", file.display(), if made { ", made now" } else { "" }),
    ]);
    summary.row(["Public key", &entry.key.to_string()]);
    summary.row(["Fingerprint", &entry.key.fingerprint()]);
    seeded_rows(&mut summary, &identity);
    summary.row([
        "Good",
        &format!("from {} to the day before {}", entry.created, entry.expires),
    ]);
    if founding {
        summary.row([
            "Vault",
            &format!("{}, encrypted to your key", vault_path.display()),
        ]);
    } else {
        summary.section("Next");
        summary.line("An administrator runs this on the entry, once it is committed:");
        summary.block(&Verbatim::new(&format!(
            "atomos admin add {name} --right <right>"
        )));
    }
    output.summary(&summary);
    Ok(())
}

/// `atomos admin list`: every administrator the project whose file is
/// `project` lists -- their mail and rights, who admitted them, how often
/// their key was renewed, its fingerprint and when it expires -- the person
/// at the keyboard marked as themselves; and its recovery key, with how
/// often it was used and how many uses nobody confirmed. Asks nothing:
/// the list is in the clear.
///
/// # Errors
///
/// A project that does not read.
pub(crate) fn list(project: &Path, output: &Output) -> Result<(), Error> {
    let display = project.display().to_string();
    let read = read(project)?;
    let today = Day::today();
    let own = crate::reading::own_public_key();
    let mut summary = Summary::new(format!("Administrators of {display}"));
    if read.administrators.is_empty() {
        summary.row([
            "Nobody",
            "`atomos admin init <your name>` lists the project's first administrator",
        ]);
    }
    for entry in &read.administrators {
        let record = atomos_config::schema::administrators::read(&display, entry)?;
        let admitted = match &entry.admitted {
            Some(admission) if admission.by.value == atomos_config::schema::recovery::BY => {
                format!("admitted by {RECOVERY}")
            }
            Some(admission) if admission.by.value == record.name => {
                "the first, admitted by themselves".to_owned()
            }
            Some(admission) => format!("admitted by {}", admission.by.value),
            None => "asks to be admitted".to_owned(),
        };
        let renewed = match entry.renewed.len() {
            0 => String::new(),
            1 => ", renewed once".to_owned(),
            times => format!(", renewed {times} times"),
        };
        let you = if own.as_ref() == Some(&record.key) {
            " (you)"
        } else {
            ""
        };
        let rights = if entry.admitted.is_some() {
            appointment::said(&read.appointment(&display, entry)?)
        } else {
            "no right before an admission".to_owned()
        };
        summary.row([format!("{}{you}", record.name), expiry(&record, today)]);
        summary.row([String::new(), entry.mail.value.clone()]);
        summary.row([String::new(), rights]);
        summary.row([String::new(), record.key.fingerprint()]);
        summary.row([String::new(), format!("{admitted}{renewed}")]);
    }
    if let Some(recovery) = &read.recovery {
        let record = atomos_config::schema::recovery::read(&display, recovery)?;
        let unconfirmed = recovery
            .used
            .iter()
            .filter(|used| used.confirmed.is_none())
            .count();
        summary.row([
            RECOVERY.to_owned(),
            format!(
                "made {}, vouched for by {}",
                record.created, recovery.made.by.value
            ),
        ]);
        summary.row([String::new(), record.key.fingerprint()]);
        summary.row([
            String::new(),
            format!(
                "{}, {unconfirmed} not confirmed",
                USED.english_counted(recovery.used.len() as u64)
            ),
        ]);
    }
    output.summary(&summary);
    Ok(())
}

/// When `record`'s key expires, as of `today`: in how many days, or since
/// when it has, and whether it renews itself still.
fn expiry(record: &Administrator, today: Day) -> String {
    let left = record.expires.number() - today.number();
    let until = record.expires.days_later(administrator::GRACE);
    match left {
        2.. => format!("expires {}, in {left} days", record.expires),
        1 => format!("expires {}, tomorrow", record.expires),
        _ if today < until => format!(
            "expired {}; renews itself until the day before {until}",
            record.expires
        ),
        _ => format!("expired {}, and renews itself no more", record.expires),
    }
}

/// The project's file at `project`, which said `source`, changed to
/// `changed`, which lists a person -- and, where they are its `founder`,
/// whose public and private keys are given, the vault made theirs, put in
/// place with it: the vault first, as every change of whom it is encrypted
/// to writes it.
///
/// # Errors
///
/// A file that would not read, a vault that cannot be made, or as
/// [`applied`].
fn listing_written(
    project: &Path,
    (source, changed): (String, String),
    founder: Option<(&PublicKey, &PrivateKey)>,
    held: Option<&mut vault::Guard>,
) -> Result<(), Error> {
    readable(project, &changed)?;
    let mut files = Vec::new();
    // The guard held until the files are written, the vault made under it:
    // the one `held` -- `atomos init`'s, held through its founding -- or one
    // taken here.
    let mut taken = None;
    let mut founding = match (founder, held) {
        (Some(founder), Some(held)) => Some((held, founder)),
        (Some(founder), None) => Some((taken.insert(vault::Guard::taken(project)?), founder)),
        (None, _) => None,
    };
    if let Some((guard, founder)) = &founding {
        files.extend(founded_vault(guard, &changed, *founder)?);
    }
    files.push(Replacement {
        path: project.to_owned(),
        before: Some(source),
        after: Some(changed),
        mode: READABLE,
    });
    applied(&files, LISTING)?;
    if let Some((guard, _)) = &mut founding {
        guard.wrote(&files);
    }
    Ok(())
}

/// The vault of a project's first administrator, whose public key is
/// `public` and private `key`, to be written under `guard` where there is
/// none, beside the project's file as it is `changed` to list them: made,
/// anchored to the file as it will be, and opened with the key before it is
/// written.
///
/// # Errors
///
/// One that cannot be made, or one the key does not open.
fn founded_vault(
    guard: &vault::Guard,
    changed: &str,
    (public, key): (&PublicKey, &PrivateKey),
) -> Result<Vec<Replacement>, Error> {
    let anchor = vault::anchor_for(guard.project(), changed)?;
    let mut made =
        project::Vault::create(std::slice::from_ref(public)).context("making the vault")?;
    made.anchored(&anchor)?;
    let sealed = guard.prepared_anew(&made)?;
    project::Vault::open(sealed.text(), key).context("opening the vault just made")?;
    Ok(sealed.replacements())
}

/// What `atomos admin add` and `atomos admin add --recovery` grant: the
/// rights `--right` names, the mail `--mail` gives for a person listed now,
/// and whether they are external.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Granting<'a> {
    /// Each `--right`.
    pub(crate) rights: &'a [String],
    /// `--mail`, for one whose key `--key` gives.
    pub(crate) mail: Option<&'a str>,
    /// `--external`.
    pub(crate) external: bool,
}

impl<'a> From<&'a crate::command_line::arguments::AppointingArguments> for Granting<'a> {
    fn from(appointing: &'a crate::command_line::arguments::AppointingArguments) -> Self {
        Self {
            rights: &appointing.right,
            mail: appointing.mail.as_deref(),
            external: appointing.standing.external.unwrap_or(false),
        }
    }
}

impl Granting<'_> {
    /// The grants it names, read before anybody is asked anything.
    ///
    /// # Errors
    ///
    /// None named, or grants the catalogue refuses.
    pub(crate) fn grants(&self) -> Result<Grants, Error> {
        appointment::grants(self.rights)
    }

    /// The appointment of one whose entry gives `mail`, to `rights`, read
    /// by [`Self::grants`].
    pub(crate) fn appointment(&self, mail: &str, rights: Grants) -> Appointment {
        Appointment {
            mail: mail.to_owned(),
            external: self.external,
            rights,
        }
    }
}

/// `atomos admin add <name>`: the person `name`, who asked with `atomos
/// admin init` -- or whose public key `key` is given, which lists them now --
/// admitted by the owner at the keyboard to the rights `granting` names,
/// whose key signs their entry. The owner's key opens the vault, which keeps
/// the admission in its anchor -- and, where they are granted `full`, is
/// encrypted to the new key as well.
///
/// # Errors
///
/// A second person in a project without a plane, which has one
/// administrator (D-20261229-2152-16), an administrator who is none, holds
/// no `full` or whose key has expired, nobody of that name or one admitted
/// already, a key that is not one, grants the catalogue refuses, or a file
/// that cannot be written.
pub(crate) fn add(
    project: &Path,
    name: &str,
    (key, fingerprints): (Option<&str>, &[String]),
    granting: Granting<'_>,
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    let rights = granting.grants()?;
    let before = read(project)?;
    // One administrator without a plane, counted before anybody is asked
    // anything and anything written, the register's act included.
    if let Some(second) =
        atomos_config::project::administration::beyond_the_one(&before, Some(name))
    {
        anyhow::bail!(
            "{second}; nothing was changed -- name one administrator, or set up a plane: the \
             project's `plane`"
        );
    }
    let original = crate::reading::hand_written(project)?;
    let (entry, mail, source) = admittee(
        project,
        (&before, &original),
        name,
        (key, fingerprints, granting.mail),
        asking,
        output,
    )?;
    let appointment = granting.appointment(&mail, rights);
    let owner = appointment.rights.is_full();
    asking.ready(&vault::opening_asks(project))?;
    vault::asked_for_opening(project, asking)?;
    let own = vault::administrator_key(asking)?;
    let admitter = acting(project, &own)?;
    // The vault's lock taken first: the register's checkpoint seed, where it
    // is made, is written through it too.
    let mut guard = vault::Guard::taken(project)?;
    // The register's grant judged, and kept pending, before anything is
    // written: one its rule refuses admits nobody.
    let logging = crate::register::listing(
        &mut guard,
        &own,
        &crate::register::Change::Grant(&entry.key, &appointment.rights, entry.expires),
        output,
    )?;
    let signature = entry.admitted_by(&own, &appointment)?.to_string();
    let changed = change::changed(
        &source,
        &[Change::Admitted {
            name,
            admission: Admission {
                by: &admitter.name,
                signature: &signature,
                appointment: Some(&appointment),
            },
        }],
    )?;
    let path = guard.path();
    let mut summary = Summary::new("Administrator admitted");
    summary.row(["Name", name]);
    summary.row(["Fingerprint", &entry.key.fingerprint()]);
    if let Some(seeded) = before
        .administrators
        .iter()
        .find(|listed| listed.name.value == name)
        .map(|listed| {
            atomos_config::schema::administrators::seeded(&project.display().to_string(), listed)
        })
        .transpose()?
        .flatten()
    {
        seeded_rows(&mut summary, &seeded);
    }
    summary.row(["Rights", &appointment::said(&appointment)]);
    summary.row(["Admitted by", &admitter.name]);
    let mut opened = guard.opened_with(&own)?;
    same_recipients(project, &opened, &recipients(project, &before)?)?;
    let anchor = vault::anchor_for(project, &changed)?;
    if owner {
        opened.admit(&entry.key)?;
        summary.row([
            "Vault",
            &format!("{}, encrypted to their key as well", path.display()),
        ]);
    } else {
        summary.row([
            "Vault",
            &format!(
                "{}, not theirs: it is encrypted to the owners alone, and no right but `full` \
                 reads a secret (decision 0096); it keeps their admission",
                path.display()
            ),
        ]);
    }
    opened.anchored(&anchor)?;
    crate::register::pended(logging.as_ref())?;
    together(project, (&original, changed), (&guard, &opened), ADMITTING)?;
    crate::register::listed(project, logging, output)?;
    output.summary(&summary);
    Ok(())
}

/// The person `name` an admission is for, of the project whose file is
/// `project` -- which reads as `before` and says `original` -- their mail,
/// and the file with them listed: one who asked, their key vouched for
/// first, or one whose public key `key` and `mail` are given, listed now.
///
/// # Errors
///
/// Nobody of that name and no key, one admitted already, a key given for
/// one listed (`--mail` comes only with `--key`), none for one who is not, a key that is not one, or
/// a fingerprint not vouched for.
pub(crate) fn admittee(
    project: &Path,
    (before, original): (&atomos_config::project::Project, &str),
    name: &str,
    (key, fingerprints, mail): (Option<&str>, &[String], Option<&str>),
    asking: &Asking,
    output: &Output,
) -> Result<(Administrator, String, String), Error> {
    let display = project.display().to_string();
    let listed_entry = before
        .administrators
        .iter()
        .find(|entry| entry.name.value == name);
    match (listed_entry, key) {
        (Some(_), Some(_)) => anyhow::bail!(
            "{display} lists {name:?} already, with their key: leave --key out to admit them"
        ),
        (Some(listed), None) => {
            anyhow::ensure!(
                listed.admitted.is_none(),
                "{display} admits {name:?} already"
            );
            // The key the file says is anyone's who can write to it: said,
            // and vouched for, before it is signed and the vault encrypted
            // to it -- with the keys of their seed, which it vouched for,
            // where the entry names them (decision 0452).
            let entry = atomos_config::schema::administrators::read(&display, listed)?;
            let seeded = atomos_config::schema::administrators::seeded(&display, listed)?
                .map_or_else(String::new, |seeded| {
                    let [signing, recipient, login] = seeded.fingerprints();
                    format!(
                        ", whose seed makes the signing key {signing}, the recipient key \
                         {recipient} and the login key {login},"
                    )
                });
            vouched(
                &format!("{name}{seeded} will be admitted with"),
                &[Recipient::from(&entry)],
                fingerprints,
                asking,
                output,
            )?;
            Ok((entry, listed.mail.value.clone(), original.to_owned()))
        }
        (None, Some(line)) => {
            let mail = mail.with_context(|| {
                format!("{name} is listed now, with --key: give their mail with --mail as well")
            })?;
            let created = Day::today();
            let entry = Administrator {
                name: name.to_owned(),
                key: PublicKey::read(line).context("the key given with --key")?,
                created,
                expires: created.years_later(administrator::YEARS),
            };
            let changed = change::changed(
                original,
                &[Change::Listed {
                    entry: &entry,
                    mail,
                    seeded: None,
                    admission: None,
                }],
            )?;
            Ok((entry, mail.to_owned(), changed))
        }
        (None, None) => anyhow::bail!(
            "{display} lists nobody called {name:?}: they run `atomos admin init {name}` on \
             their copy of the project, or their public key is given here with --key"
        ),
    }
}

/// The administrators `listed` vouched for by the person at the keyboard
/// before `act`: each said by name and fingerprint, and every fingerprint
/// given with `--fingerprint` -- which a run nobody watches, or one under
/// `--yes`, has to give, each of them and no other -- or, where none is
/// given, `yes` typed on the terminal. A list the project's file says is
/// anyone's who can write to the repository: this is where a key swapped in
/// is found.
///
/// # Errors
///
/// A fingerprint missing, one given that is nobody's of the list, none
/// given where nobody is asked, or no confirmation.
pub(crate) fn vouched(
    act: &str,
    listed: &[Recipient],
    fingerprints: &[String],
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    let said: Vec<String> = listed
        .iter()
        .map(|each| format!("{} ({})", each.name, each.key.fingerprint()))
        .collect();
    let said = said.join(", ");
    if fingerprints.is_empty() {
        let unattended = format!(
            "{act} {said}: give each fingerprint with --fingerprint, as its holder read it to \
             you from `atomos admin init`, where nobody is asked on a terminal"
        );
        anyhow::ensure!(!asking.yes(), unattended.clone());
        let question = format!("{act} {said}. Is each fingerprint the one its holder has?");
        let asked = output.suspended(|| atomos_tui::confirm(&question, "yes"));
        return confirmation(asked, unattended);
    }
    for each in listed {
        let fingerprint = each.key.fingerprint();
        let missing = format!(
            "{act} {}, whose fingerprint {fingerprint} is none of those given: nothing was \
             changed -- a key that is not the one its holder has may have been put in the file",
            each.name
        );
        anyhow::ensure!(fingerprints.contains(&fingerprint), missing);
    }
    for given in fingerprints {
        let stray = format!(
            "{given} was given, and is nobody's of {said}: nothing was changed -- a key that is \
             not the one its holder has may have been put in the file"
        );
        anyhow::ensure!(
            listed.iter().any(|each| each.key.fingerprint() == *given),
            stray
        );
    }
    Ok(())
}

/// What a person `asked` answered, as a vouching or a signature: `yes`
/// typed goes on; anything else, or nobody there to ask -- said as
/// `unattended` says it -- changes nothing.
pub(crate) fn confirmation(
    asked: Result<bool, atomos_tui::Error>,
    unattended: String,
) -> Result<(), Error> {
    let confirmed = asked.context(unattended)?;
    anyhow::ensure!(confirmed, "not confirmed, and nothing was changed");
    Ok(())
}

/// Refused where whom `vault`, the project's at `project`, is encrypted to
/// differs from the administrators the project's file admits and its
/// recovery key, `listed`: the
/// vault's recipients are changed by a holder of its key alone, the file by
/// anyone who can write to the repository -- a difference is a file changed
/// behind the vault's back, or a vault behind the file's, and each is said.
/// But where the file as it is now lists whom the vault is encrypted to,
/// `listed` was read before another command's change of both -- an
/// administrator added, removed or appointed anew, or a recovery key made,
/// while this one ran -- and that is said: nothing written, run it again.
fn same_recipients(
    project: &Path,
    vault: &project::Vault,
    listed: &[Recipient],
) -> Result<(), Error> {
    let (unencrypted, unlisted) = unmatched(vault, listed);
    if unencrypted.is_empty() && unlisted.is_empty() {
        return Ok(());
    }
    let now = read(project).and_then(|now| recipients(project, &now));
    let changed = now.is_ok_and(|now| unmatched(vault, &now) == (Vec::new(), Vec::new()));
    anyhow::ensure!(
        !changed,
        "{} was changed by another command while this one ran -- an administrator added, \
         removed or appointed anew, or a recovery key made -- so that the administrators this \
         command read are not those the vault is encrypted to now. Nothing was written: run \
         the command again",
        project.display()
    );
    anyhow::bail!(
        "{} and the administrators {} admits differ -- the file lists, and the vault is not \
         encrypted to: {}; the vault is encrypted to, and the file does not list: {}. Whom the \
         vault is encrypted to changes with `atomos admin add` and `remove` alone: put back the \
         list as the repository's history has it, and look at who changed it",
        vault::beside(project).display(),
        project.display(),
        if unencrypted.is_empty() {
            "nobody".to_owned()
        } else {
            unencrypted.join(", ")
        },
        if unlisted.is_empty() {
            "nobody".to_owned()
        } else {
            unlisted.join(", ")
        },
    )
}

/// Who of `listed` the vault is not encrypted to, by name and fingerprint,
/// and the fingerprints it is encrypted to that `listed` does not hold.
fn unmatched(vault: &project::Vault, listed: &[Recipient]) -> (Vec<String>, Vec<String>) {
    let recipients: Vec<&str> = vault.recipients().collect();
    let unencrypted: Vec<String> = listed
        .iter()
        .filter(|each| !recipients.contains(&each.key.fingerprint().as_str()))
        .map(|each| format!("{} ({})", each.name, each.key.fingerprint()))
        .collect();
    let unlisted: Vec<String> = recipients
        .iter()
        .filter(|fingerprint| {
            !listed
                .iter()
                .any(|each| each.key.fingerprint() == **fingerprint)
        })
        .map(|fingerprint| (*fingerprint).to_owned())
        .collect();
    (unencrypted, unlisted)
}

/// The owner whose key `own` is, of the project whose file is `project`:
/// admitted, holding `full` -- what managing the administrators and the
/// vault takes (decision 0096) -- and their key good today.
///
/// # Errors
///
/// A project that does not read, or a key [`authorised`] refuses.
pub(crate) fn acting(project: &Path, own: &PrivateKey) -> Result<Administrator, Error> {
    acting_as(project, &own.public()?)
}

/// [`acting`] for a rehearsal, which asks no passphrase: the owner whose
/// key's public half is beside the administrator's key
/// ([`vault::public_key`]).
///
/// # Errors
///
/// No public half where the key is, one that does not read, and as
/// [`acting`].
pub(crate) fn acting_rehearsed(project: &Path) -> Result<Administrator, Error> {
    acting_as(project, &vault::public_key()?)
}

/// Who `administrator` is as a rehearsal says who would sign: their name,
/// and their key's fingerprint -- one form for every rehearsal.
pub(crate) fn signer(administrator: &Administrator) -> String {
    format!(
        "{}, key {}",
        administrator.name,
        administrator.key.fingerprint()
    )
}

/// The administrator whose key is `public`, of the project whose file is
/// `project`: admitted, whatever they hold -- who signs as that key.
///
/// # Errors
///
/// A file that does not read, or a key it admits for nobody.
pub(crate) fn admitted_as(project: &Path, public: &PublicKey) -> Result<Administrator, Error> {
    let display = project.display().to_string();
    let read = read(project)?;
    atomos_config::schema::administrators::admitted(&display, &read.administrators)
        .into_iter()
        .find(|each| each.key == *public)
        .with_context(|| {
            format!(
                "your key, {}, is no administrator's of {display}: an owner admits it with \
                 `atomos admin add`",
                public.fingerprint()
            )
        })
}

/// The owner whose key is `public`, of the project whose file is `project`,
/// as [`acting`] finds them.
fn acting_as(project: &Path, public: &PublicKey) -> Result<Administrator, Error> {
    let admitted = admitted(project)?;
    let acting = authorised(public, &admitted, (Right::Full, Day::today()), || {
        format!(
            "managing the administrators and the vault of {} is an owner's, one the \
                 project admits with `full` (decision 0096)",
            project.display()
        )
    })?;
    Ok(acting.clone())
}

/// An administrator as `atomos admin remove` reads the list: their name,
/// their key's record, who admitted them, and -- where they are admitted --
/// what their admission appoints them to.
type Listing = (String, Administrator, Option<String>, Option<Appointment>);

/// Every administrator the project `read`, whose file is `display`, lists,
/// as `atomos admin remove` reads them.
fn listings(display: &str, read: &atomos_config::project::Project) -> Vec<Listing> {
    read.administrators
        .iter()
        .filter_map(|entry| {
            // Each reads: the project was read, and its list checked, then.
            let record = atomos_config::schema::administrators::read(display, entry).ok()?;
            let by = entry.admitted.as_ref().map(|by| by.by.value.clone());
            let appointment = read.appointment(display, entry).ok();
            Some((entry.name.value.clone(), record, by, appointment))
        })
        .collect()
}

/// `original`, the project's file, without the administrator `name`, and
/// those they admitted -- and the remover too, where `name` was the first,
/// `founder` -- admitted again by `remover` with `own`, over their entries
/// in `entries`.
///
/// # Errors
///
/// A key that cannot sign, or a change the file does not take.
fn readmitted(
    original: &str,
    (name, founder): (&str, bool),
    entries: &[Listing],
    (remover, own): (&str, &PrivateKey),
) -> Result<String, Error> {
    let mut signed: Vec<(&str, String)> = Vec::new();
    for (each, entry, by, appointment) in entries {
        let again = (founder && each == remover)
            || (by.as_deref() == Some(name) && each != name && each != remover);
        let (true, Some(appointment)) = (again, appointment) else {
            continue;
        };
        signed.push((each, entry.admitted_by(own, appointment)?.to_string()));
    }
    let mut changes = vec![Change::Removed { name }];
    changes.extend(signed.iter().map(|(each, signature)| Change::Admitted {
        name: each,
        admission: Admission {
            by: remover,
            signature,
            appointment: None,
        },
    }));
    Ok(change::changed(original, &changes)?)
}

/// `atomos admin remove <name>`: the administrator `name` taken out of the
/// list by an owner, who admits again those they admitted -- or by
/// themselves, where they admitted nobody: revoking one's own key is never
/// held up (decision 0096). Where they held `full`, the vault is encrypted
/// anew, to a new key, to those who stay, and every secret they could read
/// is said, to be changed -- what atomos made with the command that makes it
/// anew.
///
/// # Errors
///
/// An administrator who is none or whose key has expired, one removing
/// another without `full`, nobody of that name, oneself where one admitted
/// others, one whose own admission was the removed one's, or a file that
/// cannot be written.
pub(crate) fn remove(
    project: &Path,
    name: &str,
    (rotate_recovery, writing): (bool, recovery::Writing<'_>),
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    let display = project.display().to_string();
    let read_before = read(project)?;
    let entries = listings(&display, &read_before);
    let Some((_, leaving, leaving_admitter, _)) = entries.iter().find(|(each, ..)| each == name)
    else {
        anyhow::bail!("{display} lists nobody called {name:?}");
    };
    before_leaving(project, (name, &read_before), (rotate_recovery, writing))?;
    let held_the_vault = read_before
        .administrators
        .iter()
        .any(|entry| entry.name.value == name && entry_held_the_vault(entry));
    // A register that takes no act now refuses the removal before anything
    // is asked (D-20261225-0413-3).
    crate::register::writable(project)?;
    asking.ready(&vault::opening_asks(project))?;
    vault::asked_for_opening(project, asking)?;
    let own = vault::administrator_key(asking)?;
    // The register's removal judged before anything is written: one it
    // refuses removes nobody. The vault's lock is held while it is judged,
    // as the register's checkpoint seed may be written into the vault, and
    // let go at once: the recovery key's ceremony and the removal's own
    // write each take it again.
    let removal = crate::register::Change::Removal(&leaving.key);
    let mut logging =
        crate::register::listing(&mut vault::Guard::taken(project)?, &own, &removal, output)?;
    if own.public()? == leaving.key {
        themselves_alone(&entries, name, read_before.recovery.as_ref())?;
        let rotations = once_removed(project, (name, false), (&entries, &read_before), None)?;
        removed_by_themselves(
            project,
            (name, leaving),
            (held_the_vault, &own),
            (&rotations, logging.as_ref()),
            output,
        )?;
        return crate::register::listed(project, logging, output);
    }
    let remover = acting(project, &own)?;
    // Those `name` admitted, admitted again by the remover; the first
    // administrator removed makes the remover the first, admitted by
    // themselves.
    let founder = leaving_admitter.as_deref() == Some(name);
    let admitter_of_remover = entries
        .iter()
        .find(|(each, ..)| *each == remover.name)
        .and_then(|(_, _, by, _)| by.as_deref());
    anyhow::ensure!(
        founder || admitter_of_remover != Some(name),
        "{name} admitted you, and an administrator admitted otherwise removes them: your \
         admission would be nobody's"
    );
    let rotations = once_removed(
        project,
        (name, founder),
        (&entries, &read_before),
        Some((remover.name.as_str(), &own)),
    )?;
    if rotate_recovery {
        recovery::rotated_with(project, (&own, &rotations), writing, (asking, output))?;
        // The recovery key named anew is an act of the register's: the
        // removal judged again, after it.
        logging =
            crate::register::listing(&mut vault::Guard::taken(project)?, &own, &removal, output)?;
    }
    let before = read(project)?;
    let original = crate::reading::hand_written(project)?;
    let source = readmitted(&original, (name, founder), &entries, (&remover.name, &own))?;
    // What the one leaving signed of the recovery key, signed again by the
    // remover; their confirmations withdrawn with them.
    let source = recovery::vouched_again(source, (project, &before), name, (&remover.name, &own))?;
    let guard = vault::Guard::taken(project)?;
    let path = guard.path();
    let mut opened = guard.opened_with(&own)?;
    let listed = recipients(project, &before)?;
    same_recipients(project, &opened, &listed)?;
    if !held_the_vault {
        // Encrypted to the same owners still; its anchor without them, so
        // that their admission put back differs from it.
        opened.anchored(&vault::anchor_for(project, &source)?)?;
        crate::register::pended(logging.as_ref())?;
        together(project, (&original, source), (&guard, &opened), REMOVING)?;
        crate::register::listed(project, logging, output)?;
        removal_said(
            (name, leaving),
            (None, &rotations),
            (false, rotate_recovery),
            output,
        );
        return Ok(());
    }
    // Those who stay are whom the vault is encrypted to, the one leaving
    // aside -- the recovery key among them: the vault says it, which only a
    // holder of its key changes.
    let staying: Vec<PublicKey> = listed
        .into_iter()
        .filter(|each| each.key != leaving.key)
        .map(|each| each.key)
        .collect();
    let mut rekeyed = opened.rekeyed(&staying)?;
    rekeyed.anchored(&vault::anchor_for(project, &source)?)?;
    crate::register::pended(logging.as_ref())?;
    together(project, (&original, source), (&guard, &rekeyed), REMOVING)?;
    crate::register::listed(project, logging, output)?;
    removal_said(
        (name, leaving),
        (Some((path, &rekeyed, staying.len())), &rotations),
        (before.recovery.is_some(), rotate_recovery),
        output,
    );
    Ok(())
}

/// How each key the project `project` derives is made anew, for what `name`
/// could read: read of its file as their removal leaves it -- the entries
/// they admitted, `founder` or not, admitted again and what they signed of
/// the recovery key signed again by `by`, the remover, or nothing of it
/// where they leave by themselves. The file before may admit two persons
/// without a plane, a successor beside the one gone, which no machine reads
/// (D-20261229-2152-16, -17); the file after has one.
///
/// # Errors
///
/// As [`readmitted`]'s and [`recovery::vouched_again`]'s, or a file that
/// does not read.
fn once_removed(
    project: &Path,
    (name, founder): (&str, bool),
    (entries, read_before): (&[Listing], &atomos_config::project::Project),
    by: Option<(&str, &PrivateKey)>,
) -> Result<Rotations, Error> {
    let original = crate::reading::hand_written(project)?;
    let after = if let Some(by) = by {
        let source = readmitted(&original, (name, founder), entries, by)?;
        recovery::vouched_again(source, (project, read_before), name, by)?
    } else {
        change::changed(&original, &[Change::Removed { name }])?
    };
    Ok(crate::derived::rotations_after(project, after))
}

/// What `atomos admin remove` of `name` from the project `project`, read
/// as `read_before`, checks of the recovery key before anything is asked:
/// where its words and its sheet go said only of one `rotate_recovery`
/// makes anew, and that one refused where it cannot be made; and who
/// vouched for it, who may hold its paper, leaving only with it replaced.
///
/// # Errors
///
/// A file named for a key not made anew, one that vouched for the key and
/// leaves with it kept, or a key that cannot be made anew.
fn before_leaving(
    project: &Path,
    (name, read_before): (&str, &atomos_config::project::Project),
    (rotate_recovery, writing): (bool, recovery::Writing<'_>),
) -> Result<(), Error> {
    let given = [
        ("--recovery-key-file", writing.0),
        ("--blank-sheet-output", writing.1),
    ];
    if let Some((flag, _)) = given.iter().find(|(_, path)| path.is_some()) {
        anyhow::ensure!(
            rotate_recovery,
            "{flag} writes the new recovery key `--rotate-recovery` makes, and is given only with \
             it"
        );
    }
    let vouched = read_before
        .recovery
        .as_ref()
        .is_some_and(|recovery| recovery.made.by.value == name);
    anyhow::ensure!(
        rotate_recovery || !vouched,
        "{name} vouched for the recovery key, and may hold its paper: `--rotate-recovery` \
         replaces it as they leave"
    );
    if rotate_recovery {
        recovery::replaceable(project, writing)?;
    }
    Ok(())
}

/// Whether `name` signed anything of the recovery key `recovery`: vouched
/// for it, replaced one, or confirmed a use.
fn signed_of_the_recovery_key(
    recovery: Option<&atomos_config::schema::recovery::Recovery>,
    name: &str,
) -> bool {
    recovery.is_some_and(|recovery| {
        recovery.made.by.value == name
            || recovery
                .rotated
                .iter()
                .any(|rotated| rotated.by.value == name)
            || recovery.used.iter().any(|used| {
                used.confirmed
                    .as_ref()
                    .is_some_and(|confirmed| confirmed.by.value == name)
            })
    })
}

/// Whether `name` may remove themselves from the list `entries` and the
/// recovery key
/// `recovery`: where they admitted nobody, themselves neither, and signed
/// nothing of the recovery key, which nobody would have signed then.
///
/// # Errors
///
/// Where they did.
fn themselves_alone(
    entries: &[Listing],
    name: &str,
    recovery: Option<&atomos_config::schema::recovery::Recovery>,
) -> Result<(), Error> {
    let admitted = entries
        .iter()
        .any(|(_, _, by, _)| by.as_deref() == Some(name));
    anyhow::ensure!(
        !admitted && !signed_of_the_recovery_key(recovery, name),
        "you admitted others or signed of the recovery key, and one who removes themselves \
         would leave that signed by nobody: another owner removes you, and signs it again"
    );
    Ok(())
}

/// Whether the entry `entry` held the vault: admitted, and granted `full`.
fn entry_held_the_vault(entry: &atomos_config::schema::administrators::Administrator) -> bool {
    atomos_config::schema::administrators::is_owner(entry)
}

/// `atomos admin remove` of one's own entry, `leaving`, by its key -- one
/// who admitted nobody: what takes effect at once, whatever else the
/// project has (decision 0096). Where they held the vault, it is encrypted
/// anew without them; their key, `own`, opens it for that, once more. Where
/// they did not, its anchor keeps them until an owner next writes it, which
/// a list without them is no difference from. The register's removal,
/// `logging`, is kept pending right before the file is written.
fn removed_by_themselves(
    project: &Path,
    (name, leaving): (&str, &Administrator),
    (held_the_vault, own): (bool, &PrivateKey),
    (rotations, logging): (&Rotations, Option<&crate::register::Pending>),
    output: &Output,
) -> Result<(), Error> {
    let before = read(project)?;
    let original = crate::reading::hand_written(project)?;
    let source = change::changed(&original, &[Change::Removed { name }])?;
    if !held_the_vault {
        crate::register::pended(logging)?;
        checked_write(project, &original, &source)?;
        removal_said((name, leaving), (None, rotations), (false, false), output);
        return Ok(());
    }
    let guard = vault::Guard::taken(project)?;
    let path = guard.path();
    let opened = guard.opened_with(own)?;
    let listed = recipients(project, &before)?;
    same_recipients(project, &opened, &listed)?;
    let staying: Vec<PublicKey> = listed
        .into_iter()
        .filter(|each| each.key != leaving.key)
        .map(|each| each.key)
        .collect();
    let mut rekeyed = opened.rekeyed(&staying)?;
    rekeyed.anchored(&vault::anchor_for(project, &source)?)?;
    crate::register::pended(logging)?;
    together(project, (&original, source), (&guard, &rekeyed), REMOVING)?;
    removal_said(
        (name, leaving),
        (Some((path, &rekeyed, staying.len())), rotations),
        (before.recovery.is_some(), false),
        output,
    );
    Ok(())
}

/// What `atomos admin remove` says of `name`, whose key was `leaving`: where
/// they held it, the vault at `path`, `rekeyed` to the `staying`, and every
/// entry to rotate, as `rotations` says the project derives it -- the
/// recovery key among them, where there is one and it was not `replaced` as
/// they left.
fn removal_said(
    (name, leaving): (&str, &Administrator),
    (vaulted, rotations): (
        Option<(&Path, &atomos_vault::project::Vault, usize)>,
        &Rotations,
    ),
    (recovered, replaced): (bool, bool),
    output: &Output,
) {
    let mut summary = Summary::new("Administrator removed");
    summary.row(["Name", name]);
    summary.row(["Fingerprint", &leaving.key.fingerprint()]);
    let Some((path, rekeyed, staying)) = vaulted else {
        summary.row([
            "Vault",
            "not encrypted anew: they held no `full`, and the vault was never theirs",
        ]);
        output.summary(&summary);
        return;
    };
    summary.row([
        "Vault",
        &format!(
            "{}, encrypted anew to the {} who stay{}",
            path.display(),
            staying - usize::from(recovered),
            if recovered {
                ", and to the recovery key"
            } else {
                ""
            }
        ),
    ]);
    let recovery = (recovered && !replaced).then(|| {
        format!("where {name} ever saw its paper: `atomos key rotate recovery` replaces it")
    });
    to_rotate(&mut summary, (name, path, rekeyed), (recovery, rotations));
    output.summary(&summary);
}

/// What `summary` says of every secret `name` could read in the vault at
/// `path`, now `rekeyed` without them: each entry, and how it is made anew,
/// as `rotations` says the project derives it -- and the recovery key, where
/// `recovery` says it is to be replaced.
fn to_rotate(
    summary: &mut Summary,
    (name, path, rekeyed): (&str, &Path, &atomos_vault::project::Vault),
    (recovery, rotations): (Option<String>, &Rotations),
) {
    summary.section("To rotate");
    summary.row([
        "Why",
        &format!(
            "{name} could read every entry of {}, and a copy of the vault they kept opens with \
             their key still",
            path.display()
        ),
    ]);
    if let Some(recovery) = recovery {
        summary.row(["Recovery key".to_owned(), recovery]);
    }
    each_to_rotate(summary, rekeyed, rotations);
}

/// A row of `summary` for each secret `vault` keeps -- each entry, as
/// `rotations` says the project derives it, and each compartment (Q-489) --
/// saying how it is made anew; one saying so where it keeps none.
pub(super) fn each_to_rotate(
    summary: &mut Summary,
    vault: &atomos_vault::project::Vault,
    rotations: &Rotations,
) {
    for row in rotated(vault, rotations) {
        summary.row(row);
    }
}

/// [`each_to_rotate`]'s rows.
fn rotated(vault: &atomos_vault::project::Vault, rotations: &Rotations) -> Vec<[String; 2]> {
    let entries = vault
        .names()
        .map(|entry| [entry.to_owned(), rotation(entry, rotations)]);
    let compartments = vault
        .compartments()
        .map(|compartment| [compartment.name(), kept_anew(compartment)]);
    let rows: Vec<[String; 2]> = entries.chain(compartments).collect();
    if rows.is_empty() {
        return vec![[
            String::new(),
            "nothing: the vault holds no entry".to_owned(),
        ]];
    }
    rows
}

/// How what the compartment `compartment` keeps is made anew where somebody
/// who could read it may hold a copy (Q-489): a machine's own vault and its
/// passphrase, by taking the compartment out, the next build, and the
/// machine installed anew from it; a key the project signs with, by its
/// rotation.
fn kept_anew(compartment: &atomos_vault::compartment::Compartment) -> String {
    let machine = match compartment.kept() {
        atomos_vault::compartment::Kept::Machine(machine) => machine,
        atomos_vault::compartment::Kept::Signing(key) => {
            return format!(
                "the project's {}: made anew by `atomos key rotate {}`, then `atomos build` of \
                 every machine, whose images carry what it issued",
                crate::vault::signing_said(key),
                crate::key::word(crate::vault::signing_rotated(key))
            );
        }
    };
    format!(
        "{machine}'s own vault and the passphrase it opens with, from which its device \
         vault's and its pools' keys are derived: made anew by `atomos vault delete <project> \
         {compartment}` and the next build, with {machine} installed anew from it -- its \
         backups made before open with the old one alone"
    )
}

/// How the entry `entry` of a project's vault is made anew where somebody
/// who could read it may hold a copy: the SSH host authority at once -- the
/// transition a routine rotation keeps (decision 0268) would leave the key
/// they could read trusted by every machine and client until it ends -- what
/// a person put in -- by hand or drawn by `atomos vault set --generate` -- by
/// them; and what the project derives as `rotations` says it: by `atomos
/// key rotate`, a cluster's authorities never, and a key atomos kept that no
/// machine derives now not at all -- or, where the machines do not read,
/// why that cannot be said. A machine's own vault and passphrase are a
/// compartment's ([`kept_anew`]). The entries the admission register and the
/// project ledger keep ([`crate::register::ENTRIES`]) are none of these: the
/// seeds of their checkpoint keys cannot be rotated yet, and what else they
/// keep is no secret.
fn rotation(entry: &str, rotations: &Rotations) -> String {
    if entry == crate::register::SEED
        || entry == crate::register::BEGUN
        || entry == crate::ledger::SEED
    {
        return "the seed of the checkpoint key of the project's admission register or of its \
                ledger, kept by atomos: it cannot be rotated yet -- whoever holds a copy signs \
                checkpoints every replica takes, until its rotation is built (decision 0349, \
                amended 2026-12-29; block keykinds) -- and the vault's commands refuse to delete \
                or change it"
            .to_owned();
    }
    if crate::register::ENTRIES.contains(&entry) {
        return "kept by atomos for the project ledger -- what its replica is held to -- and no \
                secret: nothing to rotate, and the vault's commands refuse to delete or change it"
            .to_owned();
    }
    if entry == atomos_vault::ssh::ENTRY {
        return "made by atomos, at once -- whoever holds it certifies a host every machine and \
                administrator of the project takes: `atomos key rotate ssh-host-authority \
                --at-once`, then `atomos build` of every machine, then `atomos ssh trust` on each \
                remaining administrator's computer"
            .to_owned();
    }
    if atomos_brake::kept::is_name(entry, atomos_brake::kept::NAME) {
        return format!(
            "put in by a person: change it where it is used, then `atomos vault set {entry}`"
        );
    }
    match rotations {
        Rotations::Read(derived) => match derived.get(entry) {
            Some((_, Rotation::By(rotation))) => format!("made by atomos: `{rotation}`"),
            Some((what, Rotation::Cluster)) => {
                format!("{what}: kept for the cluster's life, never rotated (roadmap M18.13)")
            }
            Some((what, Rotation::Leaving)) => leaving(what),
            // The backup key no machine is backed up with now still opens
            // what the machines deposited to it, a lost one's among them.
            None if entry == atomos_vault::deposit::ENTRY => leaving(BACKUP_KEY),
            None => format!(
                "kept by atomos for what no machine of the project derives now: nothing reads \
                 it, and `atomos vault delete {entry}` takes it out"
            ),
        },
        Rotations::Unread(_) if entry == atomos_vault::deposit::ENTRY => leaving(BACKUP_KEY),
        Rotations::Unread(why) => format!(
            "kept by atomos, and made anew by `atomos key rotate` of its kind, which reads the \
             project's machines -- they do not read now: {why}"
        ),
    }
}

/// What the project's backup key is, where no machine of the project says
/// it.
const BACKUP_KEY: &str = "the project's backup key";

/// How the project's backup key pair, `what`, is rotated as a holder of
/// `full` leaves -- not yet -- and why it is kept whatever the machines say
/// now: it alone opens what was deposited to it (Q-397).
fn leaving(what: &str) -> String {
    format!(
        "{what}: not made anew yet as a holder of `full` leaves (roadmap M18.23), so every key \
         a machine deposited to it stays readable to them -- and a new pair keeps only what is \
         deposited after it from them, never a pool they could open before (roadmap M10.16); \
         kept, never deleted, while a backup of the project's is: it alone opens the keys \
         deposited to it, a machine's that is lost or no longer the project's among them"
    )
}

/// The directory the file `path` is in: the working directory for a bare
/// name.
fn directory_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// A path's last part, as text.
fn file_name(path: &Path) -> String {
    path.file_name()
        .map_or_default(|name| name.to_string_lossy().into_owned())
}

/// The mode of a file anyone may read: the project's file, a public key.
const READABLE: u32 = 0o644;

/// What a run whose files could not all be written says: what it did not
/// do, where every file was put back, and how to go on, where not all were.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Undoing {
    /// What was not done, every file put back: "nothing was renewed".
    pub(crate) nothing: &'static str,
    /// What to do where a file could not be put back.
    pub(crate) again: &'static str,
}

/// What a listing by `atomos admin init` that fails says.
const LISTING: Undoing = Undoing {
    nothing: "nobody was listed",
    again: "put the project's file and its vault back from the repository, and run it again",
};

/// What a change every file of was put in place, and not synced, says.
const UNSYNCED: &str = "the change was made, and is not yet certain to survive a power loss";

/// What an admission that fails says.
pub(crate) const ADMITTING: Undoing = Undoing {
    nothing: "nobody was admitted",
    again: "put the project's file and its vault back from the repository, and run it again",
};

/// What a removal that fails says.
const REMOVING: Undoing = Undoing {
    nothing: "nobody was removed",
    again: "put the project's file and its vault back from the repository, and run it again",
};

/// Every one of `replacements` put in place together (`edit::replaced`),
/// said as `undoing` says a failure.
///
/// # Errors
///
/// A file changed since it was read, or one that could not be written --
/// each with every file as it was, or said where one could not be put back.
pub(crate) fn applied(replacements: &[Replacement], undoing: Undoing) -> Result<(), Error> {
    crate::writing::replaced(replacements).map_err(|error| undone(error, undoing))
}

/// `error`, of files that could not all be written, said as `undoing` says
/// it: how to go on where not every file was put back, what was not done
/// otherwise.
fn undone(error: edit::Error, undoing: Undoing) -> anyhow::Error {
    let said = match &error {
        edit::Error::Unrestored { .. } => undoing.again,
        edit::Error::Undurable { .. } => UNSYNCED,
        _ => undoing.nothing,
    };
    anyhow::Error::new(error).context(said)
}

/// The project's file at `project` changed from `original` to `changed`,
/// and its vault, which `guard` holds, sealed as `vault` is, together: the
/// vault first, so that whom it is encrypted to changes before the list
/// that says it -- and only where `changed` reads as a project.
///
/// # Errors
///
/// A file that would not read, one the vault cannot be sealed to, or as
/// [`applied`].
pub(crate) fn together(
    project: &Path,
    (original, changed): (&str, String),
    (guard, vault): (&vault::Guard, &project::Vault),
    undoing: Undoing,
) -> Result<(), Error> {
    readable(project, &changed)?;
    let mut files = guard.prepared(vault)?.replacements();
    files.push(Replacement {
        path: project.to_owned(),
        before: Some(original.to_owned()),
        after: Some(changed),
        mode: READABLE,
    });
    applied(&files, undoing)
}

/// The file at `path` taken away; nothing where it is not there.
///
/// # Errors
///
/// One that is there and cannot be taken away.
pub(crate) fn taken_away(path: &Path) -> Result<(), Error> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(error).with_context(|| format!("taking {} away", path.display()))
        }
        _ => Ok(()),
    }
}

/// `changed` written over the project's file at `project`, which said
/// `source` -- only where it reads as a project, so that a change that would
/// make the file one atomos refuses is never written, and only where the
/// file says `source` still.
fn checked_write(project: &Path, source: &str, changed: &str) -> Result<(), Error> {
    readable(project, changed)?;
    crate::writing::replaced(&[Replacement {
        path: project.to_owned(),
        before: Some(source.to_owned()),
        after: Some(changed.to_owned()),
        mode: READABLE,
    }])?;
    Ok(())
}

/// Refused where `changed`, the project's file at `project` as it would be,
/// does not read as a project.
fn readable(project: &Path, changed: &str) -> Result<(), Error> {
    let display = project.display().to_string();
    let would_be = format!("the administrators' list as it would be; {display} was left as it was");
    crate::reading::project_read(project, &display, changed).context(would_be)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::{Administrator, PrivateKey};
    use atomos_yaml_edit::Replacement;

    use super::{
        ADMITTING, Rotation, applied, confirmation, directory_of, expiry, keep_key, public_file,
        rotation, same_recipients, taken_away, undone,
    };

    fn entry(name: &str) -> Administrator {
        Administrator {
            name: name.to_owned(),
            key: PrivateKey::generate()
                .and_then(|key| key.public())
                .expect("a key"),
            created: "2026-12-12".parse().expect("a day"),
            expires: "2027-12-12".parse().expect("a day"),
        }
    }

    /// Technique: an event -- another command's change of the
    /// administrators while this one ran, against one nobody made. Oracle:
    /// the vault's recipients held to the file as it is now: where it lists
    /// them, the command read it before that change, and says so; where it
    /// does not, the file was changed behind the vault's back.
    #[test]
    fn recipients_that_differ_from_a_file_another_command_changed_meanwhile_are_said_so() {
        use atomos_config::schema::administrators::change::{self, Admission, Change};
        use atomos_vault::administrator::{Appointment, Day};

        let at = tempfile::Builder::new()
            .prefix("atomos-recipients-")
            .tempdir()
            .expect("a directory of the test's own");
        let project = at.path().join("atomos.project.yaml");
        let read = "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n\
                    machines:\n  - name: gw\n    instances: one\n";
        std::fs::write(&project, read).expect("a project");
        // The vault is ada's; the file this command read lists nobody.
        let key = PrivateKey::generate().expect("a key");
        let ada = Administrator {
            name: "ada".to_owned(),
            key: key.public().expect("public"),
            created: Day::today(),
            expires: Day::today().years_later(1),
        };
        let vault =
            atomos_vault::project::Vault::create(std::slice::from_ref(&ada.key)).expect("made");
        let said = format!(
            "{:#}",
            same_recipients(&project, &vault, &[]).expect_err("refused")
        );
        assert!(
            said.contains("admits differ") && said.contains("look at who changed it"),
            "{said}"
        );
        // Another command listed ada, and encrypted the vault to her, while
        // this one ran: said so, and nothing written.
        let owner = Appointment::owner("ada@example.org");
        let signature = ada.admitted_by(&key, &owner).expect("signed").to_string();
        let listed = change::changed(
            read,
            &[Change::Listed {
                entry: &ada,
                mail: "ada@example.org",
                seeded: None,
                admission: Some(Admission {
                    by: "ada",
                    signature: &signature,
                    appointment: Some(&owner),
                }),
            }],
        )
        .expect("listed");
        std::fs::write(&project, listed).expect("changed meanwhile");
        let said = format!(
            "{:#}",
            same_recipients(&project, &vault, &[]).expect_err("refused")
        );
        assert!(
            said.contains("was changed by another command while this one ran")
                && said.contains("Nothing was written: run the command again")
                && !said.contains("admits differ"),
            "{said}"
        );
    }

    /// Verifies: decision 0096. Technique: partition -- admitted and signing
    /// that day, past its days, not admitted. Oracle: the authorisation's
    /// refusals, each under what the key was to sign.
    #[test]
    fn a_key_is_signed_with_only_where_the_project_admits_it_and_it_signs_that_day() {
        use atomos_vault::administrator::rights::Right;
        use atomos_vault::administrator::{Admitted, Refusal};

        let key = PrivateKey::generate().expect("a key");
        let nick = Administrator {
            name: "nick".to_owned(),
            key: key.public().expect("public"),
            created: "2026-12-01".parse().expect("a day"),
            expires: "2027-12-01".parse().expect("a day"),
        };
        let admitted = [Admitted::owner(nick)];
        let asking = crate::vault::Asking::holding(key);
        let unadmitted = || "not admitted".to_owned();
        let on = |day: &str| (Right::Full, day.parse().expect("a day"));
        let (_, signer) = super::signing(&asking, &admitted, on("2026-12-14"), unadmitted)
            .expect("admitted, and signing that day");
        assert_eq!(signer.name, "nick");
        let past = super::signing(&asking, &admitted, on("2027-12-01"), unadmitted)
            .expect_err("past its days");
        assert!(
            matches!(
                past.downcast_ref::<Refusal>(),
                Some(Refusal::Expired { name, .. }) if name == "nick"
            ),
            "{past:?}"
        );
        let other = crate::vault::Asking::holding(PrivateKey::generate().expect("a key"));
        let refused = super::signing(&other, &admitted, on("2026-12-14"), unadmitted)
            .expect_err("not admitted");
        assert!(
            matches!(
                refused.downcast_ref::<Refusal>(),
                Some(Refusal::NotAdmitted { .. })
            ),
            "{refused:?}"
        );
        assert!(
            atomos_error::said(refused.as_ref()).starts_with("not admitted"),
            "{refused:?}"
        );
    }

    #[test]
    fn a_key_is_kept_once_and_never_over_another() {
        let at = tempfile::Builder::new()
            .prefix("atomos-admin-key-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = at.path().join("ssh/id_atomos");
        let public = entry("ada").key;
        assert!(keep_key(&file, "the first", &public).expect("kept"));
        // The second, made meanwhile with a key of its own: neither of its
        // halves replaces the first's.
        let other = entry("bert").key;
        assert!(!keep_key(&file, "the second", &other).expect("not kept"));
        assert_eq!(std::fs::read_to_string(&file).expect("read"), "the first");
        assert_eq!(
            std::fs::read_to_string(public_file(&file)).expect("read"),
            format!("{public}\n")
        );
        // Nothing written on the way is left beside them.
        let mut left: Vec<String> = std::fs::read_dir(at.path().join("ssh"))
            .expect("the directory")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        left.sort();
        assert_eq!(left, ["id_atomos", "id_atomos.pub"]);
        let refused = keep_key(&at.path().join("ssh/id_atomos.pub/x"), "x", &public);
        assert!(refused.is_err());
        // A public half that cannot be put in place -- a directory where it
        // goes -- is said, naming it.
        let blocked = at.path().join("blocked/id_atomos");
        std::fs::create_dir_all(public_file(&blocked).join("in")).expect("a directory");
        let refused = keep_key(&blocked, "x", &public).expect_err("no place for it");
        let said = atomos_error::said(refused.as_ref());
        assert!(said.contains("id_atomos.pub"), "{said}");
        let mut left: Vec<String> = std::fs::read_dir(at.path().join("blocked"))
            .expect("the directory")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        left.sort();
        assert_eq!(left, ["id_atomos", "id_atomos.pub"]);
        // A public key's place planted with a link is not written through,
        // and the refusal names the file.
        let linked = at.path().join("ssh/id_linked");
        let elsewhere = at.path().join("elsewhere");
        std::os::unix::fs::symlink(&elsewhere, public_file(&linked)).expect("linked");
        let said = format!(
            "{:#}",
            keep_key(&linked, "the key", &public).expect_err("refused")
        );
        assert!(
            said.starts_with(&format!(
                "writing {}: {} is a symbolic link",
                public_file(&linked).display(),
                public_file(&linked).display()
            )),
            "{said}"
        );
        assert!(!elsewhere.exists());
    }

    #[test]
    fn a_vouching_goes_on_only_with_yes_typed_by_a_person() {
        confirmation(Ok(true), "unattended".to_owned()).expect("vouched for");
        let said = confirmation(Ok(false), "unattended".to_owned()).expect_err("no");
        assert_eq!(said.to_string(), "not confirmed, and nothing was changed");
        let nobody = atomos_tui::Error::Unattended("the question".to_owned());
        let said = format!(
            "{:#}",
            confirmation(Err(nobody), "unattended".to_owned()).expect_err("nobody")
        );
        assert!(said.starts_with("unattended"), "{said}");
    }

    #[test]
    fn every_kind_of_entry_is_said_with_how_it_is_made_anew() {
        use atomos_vault::compartment::Compartment;

        // As the project's machines derive them, whatever their entries are
        // called.
        let derived = |command: &str| ("a key".to_owned(), Rotation::By(command.to_owned()));
        let rotations = crate::derived::Rotations::Read(
            [
                ("ca_issuing_gw", derived("atomos key rotate ca-root")),
                (
                    "wireguard_vpn",
                    derived("atomos key rotate wireguard --of vpn"),
                ),
                (
                    "tunnel_ber",
                    derived("atomos key rotate wireguard --of ber"),
                ),
                (
                    "ssh_host_authority",
                    derived("atomos key rotate ssh-host-authority"),
                ),
                (
                    "k3s_berlin",
                    (
                        "the authorities of berlin's cluster".to_owned(),
                        Rotation::Cluster,
                    ),
                ),
            ]
            .into_iter()
            .map(|(entry, how)| (entry.to_owned(), how))
            .collect(),
        );
        // A machine's own vault and passphrase, kept in its compartment.
        assert!(
            super::kept_anew(&Compartment::machine("gw").expect("a machine's"))
                .contains("gw's own vault and the passphrase it opens with")
        );
        assert!(
            super::kept_anew(&Compartment::machine("gw").expect("a machine's"))
                .contains("`atomos vault delete <project> machines/gw`")
        );
        assert_eq!(
            super::kept_anew(&Compartment::signing(
                atomos_vault::compartment::Signing::CaRoot
            )),
            "the project's CA root, which signs every machine's issuing intermediate: made anew \
             by `atomos key rotate ca-root`, then `atomos build` of every machine, whose \
             images carry what it issued"
        );
        // Each entry, then each compartment; and a vault of neither said.
        let key = atomos_vault::administrator::PrivateKey::generate().expect("a key");
        let mut vault = atomos_vault::project::Vault::create(&[key.public().expect("public")])
            .expect("a vault");
        assert_eq!(
            super::rotated(&vault, &rotations),
            [[
                String::new(),
                "nothing: the vault holds no entry".to_owned()
            ]]
        );
        let mut body = atomos_vault::compartment::Body::default();
        body.put("passphrase", b"p").expect("put");
        vault
            .keep(&Compartment::machine("gw").expect("a machine's"), &body)
            .expect("kept");
        vault
            .put("isp", &atomos_secret::Buffer::from(&b"line"[..]))
            .expect("put");
        let rows = super::rotated(&vault, &rotations);
        assert_eq!(
            rows.iter()
                .map(|[what, _]| what.as_str())
                .collect::<Vec<_>>(),
            ["isp", "machines/gw"]
        );
        let rotation = |entry| rotation(entry, &rotations);
        // A machine's issuing intermediate, made anew with the root it is
        // issued by.
        assert!(rotation("ca_issuing_gw").contains("`atomos key rotate ca-root`"));
        assert!(rotation("wireguard_vpn").contains("`atomos key rotate wireguard --of vpn`"));
        // A form whose entry no prefix names is told by what derives it.
        assert!(rotation("tunnel_ber").contains("`atomos key rotate wireguard --of ber`"));
        assert!(rotation("isp").contains("atomos vault set isp"));
        // One atomos kept, which no machine derives now: no rotation finds
        // it, and `vault set` refuses its name.
        let stale = rotation("wireguard_old");
        assert!(
            stale.contains("no machine of the project derives now")
                && stale.contains("`atomos vault delete wireguard_old`"),
            "{stale}"
        );
        // A holder removed: the SSH host authority at once, never through the
        // transition a routine rotation keeps.
        let authority = rotation("ssh_host_authority");
        for step in [
            "`atomos key rotate ssh-host-authority --at-once`",
            "`atomos build` of every machine",
            "`atomos ssh trust` on each remaining administrator's computer",
        ] {
            assert!(authority.contains(step), "{authority}");
        }
        assert!(rotation("k3s_berlin").contains("berlin's cluster: kept"));
        // Where the project's machines do not read, why -- and nothing to
        // run that would not.
        let unread = crate::derived::Rotations::Unread("gw.atomos.yaml: unreadable".to_owned());
        let said = super::rotation("wireguard_vpn", &unread);
        assert!(
            said.contains("they do not read now: gw.atomos.yaml: unreadable"),
            "{said}"
        );
        assert!(super::rotation("isp", &unread).contains("atomos vault set isp"));
    }

    #[test]
    fn a_key_s_public_half_is_the_file_beside_it_with_pub_added() {
        assert_eq!(
            public_file(std::path::Path::new("/home/a/.ssh/id_atomos")),
            std::path::Path::new("/home/a/.ssh/id_atomos.pub")
        );
    }

    #[test]
    fn the_backup_key_is_said_kept_with_what_one_who_leaves_still_opens() {
        // The backup key pair, as the project's machines derive it: what the
        // one leaving can still open, said.
        let derived = crate::derived::Rotations::Read(
            [(
                "backup_key".to_owned(),
                ("the project's backup key".to_owned(), Rotation::Leaving),
            )]
            .into_iter()
            .collect(),
        );
        let backup = rotation("backup_key", &derived);
        assert!(
            backup.starts_with("the project's backup key: not made anew yet")
                && backup.contains("stays readable to them"),
            "{backup}"
        );
        // The backup key no machine derives now, or where the machines do
        // not read: kept, and never offered to be deleted.
        let empty = crate::derived::Rotations::Read(std::collections::BTreeMap::new());
        let unread = crate::derived::Rotations::Unread("gw.atomos.yaml: unreadable".to_owned());
        for rotations in [&empty, &unread] {
            let kept = rotation("backup_key", rotations);
            assert!(
                kept.contains("kept, never deleted") && !kept.contains("vault delete"),
                "{kept}"
            );
        }
    }

    #[test]
    fn the_register_s_and_the_ledger_s_entries_are_said_as_not_rotated_yet() {
        // Breaker of F3 of the review of 05c12a81901: the seeds of the
        // register's and the ledger's checkpoint keys were said as kept for
        // nothing, which `atomos vault delete` takes out -- and the vault's
        // commands refuse that. Technique: partition of the entries
        // `crate::register::ENTRIES` names; oracle: the coordinator's
        // ruling of 2026-12-29 -- named as entries that cannot be rotated
        // yet.
        let rotations = crate::derived::Rotations::Read(std::collections::BTreeMap::new());
        for seed in [
            "register_checkpoint",
            "register_checkpoint_begun",
            "ledger_checkpoint",
        ] {
            let said = rotation(seed, &rotations);
            assert!(said.contains("it cannot be rotated yet"), "{said}");
            assert!(!said.contains("`atomos vault delete"), "{said}");
        }
        for kept in ["ledger_checkpoint_held", "ledger_checkpoint_origin"] {
            let said = rotation(kept, &rotations);
            assert!(said.contains("no secret: nothing to rotate"), "{said}");
        }
        for entry in crate::register::ENTRIES {
            assert!(
                !rotation(entry, &rotations).contains("nothing reads it"),
                "{entry}"
            );
        }
    }

    #[test]
    fn files_are_written_together_and_a_failure_said_as_the_command_says_it() {
        let at = tempfile::Builder::new()
            .prefix("atomos-admin-applied-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = at.path().join("atomos.project.yaml");
        std::fs::write(&file, "name: office\n").expect("written");
        let replacement = |before: &str| Replacement {
            path: file.clone(),
            before: Some(before.to_owned()),
            after: Some("name: changed\n".to_owned()),
            mode: 0o644,
        };
        let refused = applied(&[replacement("name: other\n")], ADMITTING).expect_err("changed");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.starts_with("nobody was admitted") && said.contains("changed since it was read"),
            "{said}"
        );
        applied(&[replacement("name: office\n")], ADMITTING).expect("written");
        assert_eq!(
            std::fs::read_to_string(&file).expect("read"),
            "name: changed\n"
        );
        let unrestored = atomos_yaml_edit::Error::Unrestored {
            path: "a".to_owned(),
            why: "b: gone".to_owned(),
            source: std::io::Error::other("full"),
        };
        let said = atomos_error::said(undone(unrestored, ADMITTING).as_ref());
        assert!(said.starts_with("put the project's file"), "{said}");
        // Put in place and not synced: done, said as done.
        let undurable = atomos_yaml_edit::Error::Undurable {
            path: "a".to_owned(),
            source: std::io::Error::other("full"),
        };
        let said = atomos_error::said(undone(undurable, ADMITTING).as_ref());
        assert!(
            said.starts_with("the change was made") && !said.contains("nobody"),
            "{said}"
        );
        taken_away(&file).expect("taken away");
        taken_away(&file).expect("not there, and so done");
        assert!(taken_away(at.path()).is_err());
    }

    /// Verifies: decision 0060. Technique: partition. Oracle: specification.
    /// The directory a file named alone is in is the working directory.
    /// Oracle: a relative path's parent, `.` where it has none.
    #[test]
    fn a_file_named_alone_is_in_the_working_directory() {
        assert_eq!(
            directory_of(std::path::Path::new("atomos.project.yaml")),
            std::path::Path::new(".")
        );
        assert_eq!(
            directory_of(std::path::Path::new("office/atomos.project.yaml")),
            std::path::Path::new("office")
        );
    }

    #[test]
    fn a_key_s_expiry_is_said_in_days_and_past_it_with_its_grace() {
        let nick = entry("nick");
        let on = |day: &str| expiry(&nick, day.parse().expect("a day"));
        assert_eq!(on("2027-11-12"), "expires 2027-12-12, in 30 days");
        assert_eq!(on("2027-12-11"), "expires 2027-12-12, tomorrow");
        assert_eq!(
            on("2027-12-12"),
            "expired 2027-12-12; renews itself until the day before 2028-01-11"
        );
        assert_eq!(
            on("2028-01-11"),
            "expired 2027-12-12, and renews itself no more"
        );
    }
}

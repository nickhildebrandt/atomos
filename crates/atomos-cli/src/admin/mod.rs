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
//! catalogue (decision 0096): their signature over the entry and its
//! rights, and the vault encrypted to the new key as well where they are
//! granted `full`. `set` appoints an administrator anew ([`appointment`]),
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
//! (`atomos_config::edit`, decision 0101), so that what is written around
//! the list -- comments, order, the rest of the file -- stays as it was;
//! each change is held to its intended reading, the file is read as a
//! project before it is written, and every file a command changes is put in
//! place together or not at all.

pub(crate) mod appointment;
pub(crate) mod recovery;
pub(crate) mod renew;

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_config::edit::{
    self, Document, Operation, Path as At, Placement, Replacement, Scalar, Value,
};
use atomos_config::schema::registry::File;
use atomos_output::{Output, Summary};
use atomos_vault::administrator::rights::Grants;
use atomos_vault::administrator::{self, Administrator, Appointment, Day, PrivateKey, PublicKey};
use atomos_vault::project;

use crate::derived::Rotations;
use crate::vault::{self, Asking};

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
/// to, and whose signature authors a version of it.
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

/// The administrator key `asking` opens, held to `administrators`: the key,
/// and the administrator holding it, whose key signs on `today`.
///
/// # Errors
///
/// A key that does not open; one none of `administrators` holds, said as
/// `unadmitted` says it; and one that does not sign on `today`.
pub(crate) fn signing<'a>(
    asking: &Asking,
    administrators: &'a [Administrator],
    today: Day,
    unadmitted: impl FnOnce() -> String,
) -> Result<(PrivateKey, &'a Administrator), Error> {
    let key = vault::administrator_key(asking)?;
    let public = key
        .public()
        .context("the public half of the administrator's key")?;
    let administrator = administrators
        .iter()
        .find(|administrator| administrator.key == public)
        .with_context(unadmitted)?;
    administrator
        .signs_on(today)
        .with_context(|| format!("{}'s key", administrator.name))?;
    Ok((key, administrator))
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
fn recipients_of(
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

/// Whom the vault of the project whose file is `project` is encrypted to:
/// every owner it admits, and its recovery key where it has one.
///
/// # Errors
///
/// As [`read`].
pub(crate) fn recipients(project: &Path) -> Result<Vec<Recipient>, Error> {
    recipients_of(project, &read(project)?)
}

/// Today, as the administrators' days are counted.
fn today() -> Day {
    Day::of(std::time::SystemTime::now())
}

/// The administrator's key, made where there is none yet -- under a
/// passphrase asked twice -- and opened where there is one: one key for the
/// person, whatever project they administer. Answers whether it was made.
fn own_key(asking: &Asking) -> Result<(PrivateKey, PathBuf, bool), Error> {
    let file = vault::key_file()?;
    if file.exists() {
        return Ok((vault::administrator_key(asking)?, file, false));
    }
    let passphrase = Asking::secret("a passphrase for your new administrator key")?;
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
    Ok((key, file, true))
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
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
        kept => kept.with_context(|| format!("writing {}", file.display()))?,
    }
    let public_file = public_file(file);
    let writing = || format!("writing {}", public_file.display());
    let replacement = Replacement::of(&public_file, Some(format!("{public}\n")), READABLE)
        .with_context(writing)?;
    edit::replaced(&[replacement]).with_context(writing)?;
    Ok(true)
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
/// makes its vault theirs, and otherwise asking to be admitted. With `sign_commits`, the
/// project's Git repository is told to sign every commit with the key. The
/// vault is made under the guard `held` where the caller holds one --
/// `atomos init`, which takes it back where its founding cannot finish --
/// and under one taken here otherwise.
///
/// # Errors
///
/// A name that is listed already or no name, a mail that is no address, a
/// key that does not open, a passphrase too weak, or a file that cannot be
/// written.
pub(crate) fn init(
    project: &Path,
    (name, mail): (&str, Option<&str>),
    sign_commits: bool,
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
    // The repository found and its configuration read before anything is
    // made: one that is not there, or that could not be told, is said with
    // nothing changed.
    let repository = if sign_commits {
        let config = crate::git_signing::config_of_project(project)?;
        crate::git_signing::ready(&config, &vault::key_file()?)?;
        Some(config)
    } else {
        None
    };
    asking.ready(&init_asks(&vault::key_file()?))?;
    let (key, file, made) = own_key(asking)?;
    // Told before the project lists anybody: a write Git's lock refuses
    // leaves the project as it was, and `init` runs again as it did.
    if let Some(config) = &repository {
        crate::git_signing::configure(config, &file)?;
    }
    let created = today();
    let entry = Administrator {
        name: name.to_owned(),
        key: key.public()?,
        created,
        expires: created.years_later(administrator::YEARS),
    };
    let source = crate::reading::hand_written(project)?;
    let owner = Appointment::owner(mail);
    let admission = if founding {
        Some((name, entry.admitted_by(&key, &owner)?.to_string(), &owner))
    } else {
        None
    };
    let changed = listed(&source, (&entry, mail), admission)?;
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
        summary.row([
            "An administrator".to_owned(),
            format!("runs `atomos admin add {name} --right …` on this entry, once it is committed"),
        ]);
    }
    if let Some(config) = repository {
        summary.row(["Git signs with it", &config.display().to_string()]);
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
    let today = today();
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
                "used {} time(s), {unconfirmed} not confirmed",
                recovery.used.len()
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
        files.push(founded_vault(guard, &changed, *founder)?);
    }
    files.push(Replacement {
        path: project.to_owned(),
        before: Some(source),
        after: Some(changed),
        mode: READABLE,
    });
    applied(&files, LISTING)?;
    if let Some((guard, _)) = &mut founding {
        guard.wrote(&files[0]);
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
) -> Result<Replacement, Error> {
    let anchor = vault::anchor_for(guard.project(), changed)?;
    let mut made =
        project::Vault::create(std::slice::from_ref(public)).context("making the vault")?;
    made.anchored(&anchor)?;
    let sealed = guard.prepared_anew(&made)?;
    project::Vault::open(sealed.text(), key).context("opening the vault just made")?;
    Ok(sealed.replacement())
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
/// An administrator who is none, holds no `full` or whose key has expired,
/// nobody of that name or one admitted already, a key that is not one,
/// grants the catalogue refuses, or a file that cannot be written.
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
    // Judged before anything is written: the register of a project without
    // a plane refuses a grant to another person, and admits nobody.
    crate::register::admissible(project, &entry.key)?;
    let signature = entry.admitted_by(&own, &appointment)?.to_string();
    let changed = admitted_in(
        &source,
        name,
        (&admitter.name, &signature),
        Some(&appointment),
    )?;
    let guard = vault::Guard::taken(project)?;
    let path = guard.path();
    let mut summary = Summary::new("Administrator admitted");
    summary.row(["Name", name]);
    summary.row(["Fingerprint", &entry.key.fingerprint()]);
    summary.row(["Rights", &appointment::said(&appointment)]);
    summary.row(["Admitted by", &admitter.name]);
    let mut opened = guard.opened_with(&own)?;
    same_recipients(project, &opened, &recipients(project)?)?;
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
    together(project, (&original, changed), (&guard, &opened), ADMITTING)?;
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
            // to it.
            let entry = atomos_config::schema::administrators::read(&display, listed)?;
            vouched(
                &format!("{name} will be admitted with"),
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
            let created = today();
            let entry = Administrator {
                name: name.to_owned(),
                key: PublicKey::read(line).context("the key given with --key")?,
                created,
                expires: created.years_later(administrator::YEARS),
            };
            let changed = listed(original, (&entry, mail), None)?;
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
fn same_recipients(
    project: &Path,
    vault: &project::Vault,
    listed: &[Recipient],
) -> Result<(), Error> {
    let recipients: Vec<&str> = vault.recipients().collect();
    let unencrypted: Vec<String> = listed
        .iter()
        .filter(|each| !recipients.contains(&each.key.fingerprint().as_str()))
        .map(|each| format!("{} ({})", each.name, each.key.fingerprint()))
        .collect();
    let unlisted: Vec<&str> = recipients
        .iter()
        .copied()
        .filter(|fingerprint| {
            !listed
                .iter()
                .any(|each| each.key.fingerprint() == *fingerprint)
        })
        .collect();
    let differ = format!(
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
    );
    anyhow::ensure!(unencrypted.is_empty() && unlisted.is_empty(), differ);
    Ok(())
}

/// The owner whose key `own` is, of the project whose file is `project`:
/// admitted, holding `full` -- what managing the administrators and the
/// vault takes (decision 0096) -- and their key good today.
pub(crate) fn acting(project: &Path, own: &PrivateKey) -> Result<Administrator, Error> {
    acting_as(project, &own.public()?)
}

/// [`acting`] for a rehearsal, which asks no passphrase: the owner whose
/// key's public half is beside the administrator's key, `<key>.pub`, as
/// every key atomos makes keeps it.
///
/// # Errors
///
/// No public half where the key is, one that does not read, and as
/// [`acting`].
pub(crate) fn acting_rehearsed(project: &Path) -> Result<Administrator, Error> {
    let file = public_file(&vault::key_file()?);
    let written = std::fs::read_to_string(&file).with_context(|| {
        format!(
            "reading {}, the public half of your administrator key, which tells a rehearsal who \
             acts without its passphrase",
            file.display()
        )
    })?;
    let public = PublicKey::read(written.trim())
        .with_context(|| format!("{} holds no administrator's public key", file.display()))?;
    acting_as(project, &public)
}

/// The owner whose key is `public`, of the project whose file is `project`,
/// as [`acting`] finds them.
fn acting_as(project: &Path, public: &PublicKey) -> Result<Administrator, Error> {
    let display = project.display().to_string();
    let read = read(project)?;
    let owners = atomos_config::schema::administrators::owners(&display, &read.administrators);
    let Some(acting) = owners.into_iter().find(|each| each.key == *public) else {
        let admitted =
            atomos_config::schema::administrators::admitted(&display, &read.administrators);
        if let Some(scoped) = admitted.iter().find(|each| each.key == *public) {
            anyhow::bail!(
                "{} holds no `full` in {display}, and this is an owner's to do: managing the \
                administrators, the vault and a new version of the project are `full`'s alone \
                (decision 0096)",
                scoped.name
            );
        }
        anyhow::bail!(
            "your key, {}, is no administrator's of {display}: an owner admits it with `atomos \
            admin add`",
            public.fingerprint()
        );
    };
    acting.signs_on(today())?;
    Ok(acting)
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
    let rotations = before_leaving(project, (name, &read_before), (rotate_recovery, writing))?;
    let held_the_vault = read_before
        .administrators
        .iter()
        .any(|entry| entry.name.value == name && entry_held_the_vault(entry));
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
    if rotate_recovery {
        recovery::rotated_with(project, (&own, &rotations), writing, (asking, output))?;
        // The recovery key named anew is an act of the register's: the
        // removal judged again, after it.
        logging =
            crate::register::listing(&mut vault::Guard::taken(project)?, &own, &removal, output)?;
    }
    let before = read(project)?;
    let original = crate::reading::hand_written(project)?;
    let mut source = removed_from(&original, name)?;
    for (each, entry, by, appointment) in &entries {
        let again = (founder && *each == remover.name)
            || (by.as_deref() == Some(name) && each != name && *each != remover.name);
        let (true, Some(appointment)) = (again, appointment) else {
            continue;
        };
        let signature = entry.admitted_by(&own, appointment)?.to_string();
        source = admitted_in(&source, each, (&remover.name, &signature), None)?;
    }
    // What the one leaving signed of the recovery key, signed again by the
    // remover; their confirmations withdrawn with them.
    source = recovery::vouched_again(source, (project, &before), name, (&remover.name, &own))?;
    let guard = vault::Guard::taken(project)?;
    let path = guard.path();
    let mut opened = guard.opened_with(&own)?;
    let listed = recipients_of(project, &before)?;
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

/// What `atomos admin remove` of `name` from the project `project`, read
/// as `read_before`, checks of the recovery key before anything is asked:
/// where its words and its sheet go said only of one `rotate_recovery`
/// makes anew, and that one refused where it cannot be made; and who
/// vouched for it, who may hold its paper, leaving only with it replaced.
/// How each key the project derives is made anew, read for what they could
/// read.
///
/// # Errors
///
/// A file named for a key not made anew, one that vouched for the key and
/// leaves with it kept, or a key that cannot be made anew.
fn before_leaving(
    project: &Path,
    (name, read_before): (&str, &atomos_config::project::Project),
    (rotate_recovery, writing): (bool, recovery::Writing<'_>),
) -> Result<Rotations, Error> {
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
    Ok(crate::derived::rotations(project))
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
    entry.admitted.is_some() && atomos_config::schema::administrators::holds_full(entry)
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
    let source = removed_from(&original, name)?;
    if !held_the_vault {
        crate::register::pended(logging)?;
        checked_write(project, &original, &source)?;
        removal_said((name, leaving), (None, rotations), (false, false), output);
        return Ok(());
    }
    let guard = vault::Guard::taken(project)?;
    let path = guard.path();
    let opened = guard.opened_with(own)?;
    let listed = recipients_of(project, &before)?;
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
/// compartment's ([`kept_anew`]).
fn rotation(entry: &str, rotations: &Rotations) -> String {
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
            Some((_, Some(rotation))) => format!("made by atomos: `{rotation}`"),
            Some((what, None)) => {
                format!("{what}: kept for the cluster's life, never rotated (roadmap M18.13)")
            }
            None => format!(
                "kept by atomos for what no machine of the project derives now: nothing reads \
                 it, and `atomos vault delete {entry}` takes it out"
            ),
        },
        Rotations::Unread(why) => format!(
            "kept by atomos, and made anew by `atomos key rotate` of its kind, which reads the \
             project's machines -- they do not read now: {why}"
        ),
    }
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
    edit::replaced(replacements).map_err(|error| undone(error, undoing))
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
    applied(
        &[
            guard.prepared(vault)?.replacement(),
            Replacement {
                path: project.to_owned(),
                before: Some(original.to_owned()),
                after: Some(changed),
                mode: READABLE,
            },
        ],
        undoing,
    )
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
    edit::replaced(&[Replacement {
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

/// Where the entry `key` goes in the mapping at `at` of the project's file,
/// and `value` arranged as the canonical form writes it: the schema's order
/// (decision 0282, S-FORM-1).
pub(crate) fn canonical(at: &At, key: &str, value: Value) -> (Placement, Value) {
    atomos_config::canonical::placed(File::Project, &at.clone().key(key), value)
}

/// The project's file `source`, read to be changed.
///
/// # Errors
///
/// A file the editor does not edit.
pub(crate) fn document(source: &str) -> Result<Document, Error> {
    edit::read(source).context("reading the project's file to change it")
}

/// The entry of the administrator `name` in `document`.
///
/// # Errors
///
/// Nobody of that name listed.
fn entry_in(document: &Document, name: &str) -> Result<At, Error> {
    let entry = At::root().key("administrators").item("name", name);
    anyhow::ensure!(
        document.contains(&entry),
        "the project's file lists nobody called {name:?}"
    );
    Ok(entry)
}

/// The block `key: value` of the mapping at `at` in `document`, in place of
/// the one there, at its canonical place.
///
/// # Errors
///
/// A change the editor refuses.
pub(crate) fn put(
    document: &mut Document,
    at: &At,
    (key, value): (&str, Value),
) -> Result<(), Error> {
    let there = at.clone().key(key);
    if document.contains(&there) {
        document.apply(&Operation::Remove { path: there })?;
    }
    let (placement, value) = canonical(at, key, value);
    document.apply(&Operation::Insert {
        path: at.clone(),
        key: key.to_owned(),
        value,
        placement,
    })?;
    Ok(())
}

/// `value` at the end of the list `key` of the mapping at `at` in
/// `document` -- the list begun, at its canonical place, where there is
/// none.
///
/// # Errors
///
/// A change the editor refuses.
pub(crate) fn appended(
    document: &mut Document,
    at: &At,
    (key, value): (&str, Value),
) -> Result<(), Error> {
    let list = at.clone().key(key);
    let (placement, value) = canonical(at, key, Value::Sequence(vec![value]));
    match value {
        Value::Sequence(mut items) if document.contains(&list) => {
            let value = items.remove(0);
            document.apply(&Operation::Append { path: list, value })?;
        }
        value => {
            document.apply(&Operation::Insert {
                path: at.clone(),
                key: key.to_owned(),
                value,
                placement,
            })?;
        }
    }
    Ok(())
}

/// The single value `key` of the mapping at `at` in `document` set to
/// `value`, where it has one -- `whose` it is, said where it has none.
///
/// # Errors
///
/// No such value, or a change the editor refuses.
pub(crate) fn set(
    document: &mut Document,
    (at, whose): (&At, &str),
    key: &str,
    value: Scalar,
) -> Result<(), Error> {
    let path = at.clone().key(key);
    anyhow::ensure!(document.contains(&path), "{whose} has no {key}");
    match document.apply(&Operation::Set {
        path,
        value,
        substitution: edit::Substitution::Kept,
    }) {
        Err(edit::Error::Substituted { path, expression }) => anyhow::bail!(
            "{whose}: its {key}, {path}, is filled by `{expression}`, and atomos never writes a \
            value over what a variable fills -- write the value there by hand, or change what \
            the variable says, and run this again"
        ),
        done => Ok(done.map(drop)?),
    }
}

/// An admission's block: who admitted, and the signature.
fn admission(by: &str, signature: &str) -> Value {
    Value::mapping(vec![
        ("by", Value::text(by)),
        ("signature", armoured(signature)),
    ])
}

/// An armoured signature, as `ssh-keygen` writes one -- its last line ended
/// by a line break -- and so a literal block, `|`, as the reference shows
/// it: the signature's reader passes over the white space around its lines.
pub(crate) fn armoured(signature: &str) -> Value {
    Value::Scalar(armoured_text(signature))
}

/// [`armoured`], as a single value.
pub(crate) fn armoured_text(signature: &str) -> Scalar {
    if signature.ends_with('\n') {
        Scalar::Text(signature.to_owned())
    } else {
        Scalar::Text(format!("{signature}\n"))
    }
}

/// `source` with `entry` and its `mail` at the end of its administrators'
/// list -- the list begun where there is none -- and `admission`, who
/// admitted them, the signature and the appointment, under it where there
/// is one.
///
/// # Errors
///
/// A file the editor does not edit.
fn listed(
    source: &str,
    (entry, mail): (&Administrator, &str),
    admitted: Option<(&str, String, &Appointment)>,
) -> Result<String, Error> {
    let mut fields = vec![
        ("name", Value::text(&entry.name)),
        ("mail", Value::text(mail)),
        ("key", Value::text(&entry.key.to_string())),
        ("created", Value::plain(&entry.created.to_string())),
        ("expires", Value::plain(&entry.expires.to_string())),
    ];
    if let Some((by, signature, appointed)) = admitted {
        fields.extend(appointment::fields(appointed));
        fields.push(("admitted", admission(by, &signature)));
    }
    let mut document = document(source)?;
    appended(
        &mut document,
        &At::root(),
        ("administrators", Value::mapping(fields)),
    )?;
    Ok(document.into_text())
}

/// `source` with the entry `name` admitted by `by` with `signature`, in
/// place of any admission it had -- and, where `appointment` is given, its
/// `external` and `rights` written anew as it says.
///
/// # Errors
///
/// Nobody of that name listed, or a change the editor refuses.
pub(crate) fn admitted_in(
    source: &str,
    name: &str,
    (by, signature): (&str, &str),
    appointment: Option<&Appointment>,
) -> Result<String, Error> {
    let mut document = document(source)?;
    let entry = entry_in(&document, name)?;
    if let Some(appointment) = appointment {
        // Staff are written without `external`: one there goes.
        let external = entry.clone().key("external");
        if !appointment.external && document.contains(&external) {
            document.apply(&Operation::Remove { path: external })?;
        }
        for field in appointment::fields(appointment) {
            put(&mut document, &entry, field)?;
        }
    }
    put(
        &mut document,
        &entry,
        ("admitted", admission(by, signature)),
    )?;
    Ok(document.into_text())
}

/// `source` without the entry `name`.
fn removed_from(source: &str, name: &str) -> Result<String, Error> {
    let mut document = document(source)?;
    let entry = entry_in(&document, name)?;
    document.apply(&Operation::Remove { path: entry })?;
    Ok(document.into_text())
}

/// `source` with the entry `name` naming `next`'s key and days, and the key
/// before -- `previous` -- added to its `renewed`, with `signature`, the
/// key before's over `next`.
fn renewed_in(
    source: &str,
    name: &str,
    previous: &Administrator,
    signature: &str,
    next: &Administrator,
) -> Result<String, Error> {
    let mut document = document(source)?;
    let entry = entry_in(&document, name)?;
    let whose = (&entry, format!("the entry of {name:?}"));
    let whose = (whose.0, whose.1.as_str());
    set(
        &mut document,
        whose,
        "key",
        Scalar::Text(next.key.to_string()),
    )?;
    set(
        &mut document,
        whose,
        "created",
        Scalar::Plain(next.created.to_string()),
    )?;
    set(
        &mut document,
        whose,
        "expires",
        Scalar::Plain(next.expires.to_string()),
    )?;
    let renewal = Value::mapping(vec![
        ("key", Value::text(&previous.key.to_string())),
        ("created", Value::plain(&previous.created.to_string())),
        ("expires", Value::plain(&previous.expires.to_string())),
        ("signature", armoured(signature)),
    ]);
    appended(&mut document, &entry, ("renewed", renewal))?;
    Ok(document.into_text())
}

/// `source` without the `renewed` of the entry `name`: what an admission of
/// the entry as it is now makes of the chain before it.
fn without_renewals(source: &str, name: &str) -> Result<String, Error> {
    let mut document = document(source)?;
    let renewed = entry_in(&document, name)?.key("renewed");
    if document.contains(&renewed) {
        document.apply(&Operation::Remove { path: renewed })?;
    }
    Ok(document.into_text())
}

#[cfg(test)]
mod tests {
    use atomos_config::edit::Replacement;
    use atomos_vault::administrator::{Administrator, Appointment, PrivateKey};

    use super::{
        ADMITTING, admitted_in, applied, confirmation, expiry, keep_key, listed, public_file,
        removed_from, renewed_in, rotation, taken_away, undone, without_renewals,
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

    const PROJECT: &str = "name: office\n# the machines\nmachines:\n  - name: gw\n";

    #[test]
    fn a_key_is_signed_with_only_where_the_project_admits_it_and_it_signs_that_day() {
        let key = PrivateKey::generate().expect("a key");
        let nick = Administrator {
            name: "nick".to_owned(),
            key: key.public().expect("public"),
            created: "2026-12-01".parse().expect("a day"),
            expires: "2027-12-01".parse().expect("a day"),
        };
        let admitted = [nick];
        let asking = crate::vault::Asking::holding(key);
        let unadmitted = || "not admitted".to_owned();
        let (_, signer) = super::signing(
            &asking,
            &admitted,
            "2026-12-14".parse().expect("a day"),
            unadmitted,
        )
        .expect("admitted, and signing that day");
        assert_eq!(signer.name, "nick");
        let past = super::signing(
            &asking,
            &admitted,
            "2027-12-01".parse().expect("a day"),
            unadmitted,
        )
        .expect_err("past its days");
        assert!(
            atomos_error::said(past.as_ref()).starts_with("nick's key: "),
            "{}",
            atomos_error::said(past.as_ref())
        );
        let other = crate::vault::Asking::holding(PrivateKey::generate().expect("a key"));
        let refused = super::signing(
            &other,
            &admitted,
            "2026-12-14".parse().expect("a day"),
            unadmitted,
        )
        .expect_err("not admitted");
        assert_eq!(atomos_error::said(refused.as_ref()), "not admitted");
    }

    /// An owner's appointment.
    fn owner() -> Appointment {
        Appointment::owner("nick@example.org")
    }

    #[test]
    fn a_list_is_begun_at_the_end_and_continued_in_its_own_indent() {
        let nick = entry("nick");
        let first = listed(PROJECT, (&nick, "nick@example.org"), None).expect("listed");
        assert!(
            first.starts_with(PROJECT) && first.contains("\n\nadministrators:\n  - name: nick\n"),
            "{first}"
        );
        let other = "administrators:\n- name: anna\n  key: k\n\n# after\nmachines: []\n";
        let second = listed(
            other,
            (&nick, "nick@example.org"),
            Some(("nick", "SIGNED\n".to_owned(), &owner())),
        )
        .expect("listed");
        // Its rights listed in the file's own style: the dashes at the
        // key's indent, as its administrators' list writes them.
        assert_eq!(
            second,
            format!(
                "administrators:\n- name: anna\n  key: k\n- name: nick\n  mail: \
                nick@example.org\n  key: {}\n  created: 2026-12-12\n  expires: 2027-12-12\n  \
                rights:\n  - right: full\n  admitted:\n    by: nick\n    signature: \
                |\n      SIGNED\n\n# after\nmachines: []\n",
                nick.key
            )
        );
        // An empty list written `[]` becomes a block: an entry does not fit
        // on its line.
        let empty =
            listed("administrators: []\n", (&nick, "nick@example.org"), None).expect("listed");
        assert!(
            empty.starts_with("administrators:\n  - name: nick\n"),
            "{empty}"
        );
        // A file the editor does not edit is said.
        assert!(listed("a: &x 1\n", (&nick, "nick@example.org"), None).is_err());
    }

    #[test]
    fn an_admission_replaces_the_one_before_and_an_entry_is_removed_whole() {
        let nick = entry("nick");
        let anna = entry("anna");
        let source = listed(
            &listed(
                PROJECT,
                (&nick, "nick@example.org"),
                Some(("nick", "ONE\nTWO\n".to_owned(), &owner())),
            )
            .expect("listed"),
            (&anna, "anna@example.org"),
            None,
        )
        .expect("listed");
        let admitted = admitted_in(&source, "anna", ("nick", "THREE\n"), None).expect("admitted");
        assert!(
            admitted.ends_with("    expires: 2027-12-12\n    admitted:\n      by: nick\n      signature: |\n        THREE\n"),
            "{admitted}"
        );
        // Appointed anew: the rights and staff said again, each at its place
        // in the schema's order -- `external` after `mail` -- the admission
        // after them.
        let external = Appointment {
            external: true,
            ..owner()
        };
        let appointed = admitted_in(&admitted, "anna", ("nick", "SEVEN\n"), Some(&external))
            .expect("appointed");
        assert!(
            appointed.contains("    mail: anna@example.org\n    external: true\n    key: ")
                && appointed.ends_with(
                    "    expires: 2027-12-12\n    rights:\n      - right: full\n    admitted:\n      \
                     by: nick\n      signature: |\n        SEVEN\n"
                ),
            "{appointed}"
        );
        let staff = admitted_in(&appointed, "anna", ("nick", "EIGHT\n"), Some(&owner()))
            .expect("appointed");
        assert!(
            !staff.contains("external") && staff.matches("rights:").count() == 2,
            "{staff}"
        );
        let again = admitted_in(&admitted, "nick", ("anna", "FOUR\n"), None).expect("admitted");
        assert!(
            !again.contains("ONE") && again.contains("by: anna"),
            "{again}"
        );
        let removed = removed_from(&again, "nick").expect("removed");
        assert!(
            !removed.contains("name: nick") && removed.contains("name: anna"),
            "{removed}"
        );
        assert!(removed.starts_with(PROJECT), "{removed}");
        assert!(admitted_in(PROJECT, "anna", ("nick", "X"), None).is_err());
        assert!(admitted_in(&source, "nobody", ("nick", "X"), None).is_err());
        // A blank line after an admission stays where it was, before the
        // next entry.
        let spaced = source.replace("TWO\n", "TWO\n\n");
        let again = admitted_in(&spaced, "nick", ("nick", "FIVE\n"), None).expect("admitted");
        assert!(again.contains("FIVE\n\n  - name: anna"), "{again}");
        // An admission lands in its place among the entry's keys: before
        // `renewed`, after `key` where the days are not written.
        let gap = "administrators:\n  - name: anna\n    key: k\n\n  - name: bert\n";
        assert_eq!(
            admitted_in(gap, "anna", ("nick", "SIX\n"), None).expect("admitted"),
            "administrators:\n  - name: anna\n    key: k\n    admitted:\n      by: nick\n      \
            signature: |\n        SIX\n\n  - name: bert\n"
        );
        let renewed = "administrators:\n  - name: anna\n    renewed: []\n";
        assert!(
            admitted_in(renewed, "anna", ("nick", "SEVEN\n"), None)
                .expect("admitted")
                .contains("        SEVEN\n    renewed: []\n")
        );
        // A file ending in a blank line is begun a list after it.
        let after_blank =
            listed("name: office\n\n", (&anna, "anna@example.org"), None).expect("listed");
        assert!(
            after_blank.starts_with("name: office\n\nadministrators:\n"),
            "{after_blank}"
        );
        assert_eq!(
            super::directory_of(std::path::Path::new("atomos.project.yaml")),
            std::path::Path::new(".")
        );
        assert!(removed_from(&removed, "nick").is_err());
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
        let derived = |command: Option<&str>| ("a key".to_owned(), command.map(str::to_owned));
        let rotations = crate::derived::Rotations::Read(
            [
                ("ca_issuing_gw", derived(Some("atomos key rotate ca-root"))),
                (
                    "wireguard_vpn",
                    derived(Some("atomos key rotate wireguard --of vpn")),
                ),
                (
                    "tunnel_ber",
                    derived(Some("atomos key rotate wireguard --of ber")),
                ),
                (
                    "ssh_host_authority",
                    derived(Some("atomos key rotate ssh-host-authority")),
                ),
                (
                    "k3s_berlin",
                    ("the authorities of berlin's cluster".to_owned(), None),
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
            .put(
                "isp",
                &atomos_secret::SecretBox::new(Box::new(b"line".to_vec())),
            )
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
    fn a_renewal_names_the_new_key_and_keeps_the_old_under_renewed() {
        let nick = entry("nick");
        let anna = entry("anna");
        let source = listed(
            &listed(
                PROJECT,
                (&nick, "nick@example.org"),
                Some(("nick", "ONE\n".to_owned(), &owner())),
            )
            .expect("listed"),
            (&anna, "anna@example.org"),
            Some(("nick", "TWO\n".to_owned(), &owner())),
        )
        .expect("listed");
        let next = Administrator {
            created: "2027-12-01".parse().expect("a day"),
            expires: "2028-12-01".parse().expect("a day"),
            ..entry("nick")
        };
        let renewed = renewed_in(&source, "nick", &nick, "THREE\n", &next).expect("renewed");
        assert!(
            renewed.contains(&format!(
                "  - name: nick\n    mail: nick@example.org\n    key: {}\n    created: \
                2027-12-01\n    expires: 2028-12-01\n    rights:\n      - right: full\n    \
                admitted:\n      by: nick\n      signature: |\n        ONE\n    renewed:\n      - key: {}\n        created: 2026-12-12\n        expires: \
                2027-12-12\n        signature: |\n          THREE\n  - name: anna\n",
                next.key, nick.key
            )),
            "{renewed}"
        );
        // Renewed again: the key before goes at the end of the same list,
        // before what follows the entry.
        let third = Administrator {
            created: "2028-11-20".parse().expect("a day"),
            ..entry("nick")
        };
        let again = renewed_in(&renewed, "nick", &next, "FOUR\n", &third).expect("again");
        assert!(
            again.contains(&format!(
                "          THREE\n      - key: {}\n        created: 2027-12-01\n        \
                expires: 2028-12-01\n        signature: |\n          FOUR\n  - name: anna\n",
                next.key
            )),
            "{again}"
        );
        // A blank line after an entry renewed the first time stays after it.
        let gap = source.replace("  - name: anna", "\n  - name: anna");
        let first = renewed_in(&gap, "nick", &nick, "THREE\n", &next).expect("renewed");
        assert!(first.contains("THREE\n\n  - name: anna"), "{first}");
        // A blank line after the list stays after it.
        let spaced = renewed.replace("  - name: anna", "\n  - name: anna");
        let again = renewed_in(&spaced, "nick", &next, "FOUR\n", &third).expect("again");
        assert!(again.contains("FOUR\n\n  - name: anna"), "{again}");
        // An entry the list does not have, or one missing a field.
        assert!(renewed_in(&source, "nobody", &nick, "X", &next).is_err());
        assert!(renewed_in(PROJECT, "nick", &nick, "X", &next).is_err());
        let keyless = source.replace(&format!("    key: {}\n", nick.key), "");
        let said = renewed_in(&keyless, "nick", &nick, "X", &next)
            .expect_err("no key")
            .to_string();
        assert!(said.contains("has no key"), "{said}");

        // Admitted again as it is now, the chain goes; one without it stays.
        let flat = without_renewals(&renewed, "nick").expect("flattened");
        assert!(
            !flat.contains("renewed:") && flat.contains("  - name: anna"),
            "{flat}"
        );
        assert_eq!(without_renewals(&flat, "nick").expect("as it was"), flat);
        assert!(without_renewals(&flat, "nobody").is_err());
        assert!(without_renewals(PROJECT, "nick").is_err());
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
        let unrestored = atomos_config::edit::Error::Unrestored {
            path: "a".to_owned(),
            why: "b: gone".to_owned(),
            source: std::io::Error::other("full"),
        };
        let said = atomos_error::said(undone(unrestored, ADMITTING).as_ref());
        assert!(said.starts_with("put the project's file"), "{said}");
        // Put in place and not synced: done, said as done.
        let undurable = atomos_config::edit::Error::Undurable {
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

    #[test]
    fn a_value_a_variable_fills_is_never_written_over() {
        // A value `${name}` fills is the variable's (decision 0282 T2);
        // technique: error guessing (a key set over it); oracle: the refusal
        // naming the expression, and the text as it was.
        let source = "administrators:\n  - name: nick\n    key: \"${nick-key}\"\n";
        let mut document = super::document(source).expect("read");
        let entry = super::entry_in(&document, "nick").expect("listed");
        let refused = super::set(
            &mut document,
            (&entry, "the entry of \"nick\""),
            "key",
            atomos_config::edit::Scalar::Text("ssh-ed25519 AAAA".to_owned()),
        )
        .expect_err("filled by a variable");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.starts_with(
                "the entry of \"nick\": its key, administrators[name=nick].key, is \
                filled by `${nick-key}`"
            ),
            "{said}"
        );
        assert_eq!(document.text(), source);
        // Any other refusal is the editor's own.
        let refused = super::set(
            &mut document,
            (&entry, "the entry of \"nick\""),
            "name",
            atomos_config::edit::Scalar::Plain("a: b".to_owned()),
        )
        .expect_err("not plain");
        assert!(
            atomos_error::said(refused.as_ref()).contains("would not read as written"),
            "{}",
            atomos_error::said(refused.as_ref())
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

// SPDX-License-Identifier: Apache-2.0

//! `atomos admin`: the project's administrators (decision 0057, decision
//! 0060) -- each a person with a key of their own, listed in the project's
//! file, to whose keys the project's vault is encrypted.
//!
//! `init` makes a person's key, once for every project they administer, and
//! lists them in a project: the first administrator of a project admits
//! themselves and has its vault encrypted to their key; anyone after asks.
//! `add` is an administrator admitting one who asked -- their signature over
//! the entry, and the vault encrypted to the new key as well. `remove` takes
//! one out: the vault encrypted anew to those who stay, and every secret
//! they could read said, to be changed.
//!
//! `renew` makes an administrator's key anew, signed by the one before
//! ([`renew`]); `list` shows who is one, and when each key expires.
//!
//! The project's file is changed as text, line by line, so that what is
//! written around the list -- comments, order, the rest of the file -- stays
//! as it was; the file is read again before it is written, and nothing is
//! written that does not read.

pub(crate) mod recovery;
pub(crate) mod renew;

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use atomos_output::{Output, Summary};
use atomos_vault::administrator::{self, Administrator, Day, PrivateKey, PublicKey};
use atomos_vault::project;
use secrecy::ExposeSecret as _;

use crate::vault::{self, Asking};

/// The project's file whose path is `project`, as atomos reads it: its
/// administrators' list among the rest.
///
/// # Errors
///
/// A file that does not read, or a project that is not one.
pub(crate) fn read(project: &Path) -> Result<atomos_config::project::Project> {
    let display = project.display().to_string();
    let source = crate::reading::hand_written(project)?;
    let (_, rendered) = crate::reading::resolved(project, &display, &source)?;
    Ok(atomos_config::project::read(&display, &rendered)?)
}

/// The administrators the project whose file is `project` admitted: what
/// its vault is encrypted to.
///
/// # Errors
///
/// As [`read`].
pub(crate) fn admitted(project: &Path) -> Result<Vec<Administrator>> {
    let read = read(project)?;
    Ok(atomos_config::schema::administrators::admitted(
        &project.display().to_string(),
        &read.administrators,
    ))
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
/// encrypted to: every administrator it admits, and its recovery key where
/// it has one.
///
/// # Errors
///
/// A recovery key that does not read.
fn recipients_of(project: &Path, read: &atomos_config::project::Project) -> Result<Vec<Recipient>> {
    let display = project.display().to_string();
    let mut recipients: Vec<Recipient> =
        atomos_config::schema::administrators::admitted(&display, &read.administrators)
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
/// every administrator it admits, and its recovery key where it has one.
///
/// # Errors
///
/// As [`read`].
pub(crate) fn recipients(project: &Path) -> Result<Vec<Recipient>> {
    recipients_of(project, &read(project)?)
}

/// Today, as the administrators' days are counted.
fn today() -> Day {
    Day::of(std::time::SystemTime::now())
}

/// The administrator's key, made where there is none yet -- under a
/// passphrase asked twice -- and opened where there is one: one key for the
/// person, whatever project they administer. Answers whether it was made.
fn own_key(asking: &Asking) -> Result<(PrivateKey, PathBuf, bool)> {
    let file = vault::key_file()?;
    if file.exists() {
        return Ok((vault::administrator_key(asking)?, file, false));
    }
    let passphrase = Asking::secret("a passphrase for your new administrator key")?;
    vault::strong(&passphrase)?;
    let again = Asking::secret("the same passphrase again")?;
    anyhow::ensure!(
        vault::same(&passphrase, &again),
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
/// beside it first and linked into place, never over another: answers
/// whether it was kept, which it is not where a key is there already, made
/// meanwhile by another command.
fn keep_key(file: &Path, written: &str, public: &PublicKey) -> Result<bool> {
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};

    let directory = file.parent().unwrap_or_else(|| Path::new("."));
    if !directory.as_os_str().is_empty() && !directory.is_dir() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)
            .with_context(|| format!("making {}", directory.display()))?;
    }
    let mut partial = file.as_os_str().to_owned();
    partial.push(format!(".{}.partial", std::process::id()));
    let partial = PathBuf::from(partial);
    let _ = std::fs::remove_file(&partial);
    let mut new = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&partial)
        .context(format!("writing {}", partial.display()))?;
    new.write_all(written.as_bytes())
        .and_then(|()| new.sync_all())
        .context(format!("writing {}", partial.display()))?;
    let linked = std::fs::hard_link(&partial, file);
    let _ = std::fs::remove_file(&partial);
    match linked {
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
        linked => linked.with_context(|| format!("writing {}", file.display()))?,
    }
    let public_file = public_file(file);
    std::fs::write(&public_file, format!("{public}\n"))
        .context(format!("writing {}", public_file.display()))?;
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
/// `key` -- made where it is not there -- for the project whose vault is at
/// `vault`.
fn init_asks(key: &Path, founding: bool, vault_path: &Path) -> Vec<&'static str> {
    let mut asks = if key.exists() {
        vec!["the passphrase of your administrator key"]
    } else {
        vec!["a new passphrase", "the same passphrase again"]
    };
    if founding && vault::is_before(vault_path) {
        asks.push("the vault's passphrase, from before it was encrypted to its administrators");
    }
    asks
}

/// `atomos admin init <name>`: the person's key, made where they have none,
/// and their entry in the project's file -- admitted by themselves where the
/// project has no administrator yet, which makes its vault theirs (or moves
/// one sealed under a passphrase to their key), and otherwise asking to be
/// admitted. With `sign_commits`, the project's Git repository is told to
/// sign every commit with the key.
///
/// # Errors
///
/// A name that is listed already or no name, a key that does not open, a
/// passphrase too weak, or a file that cannot be written.
pub(crate) fn init(
    project: &Path,
    name: &str,
    sign_commits: bool,
    asking: &Asking,
    output: &Output,
) -> Result<()> {
    let display = project.display().to_string();
    let before = read(project)?;
    anyhow::ensure!(
        !before
            .administrators
            .iter()
            .any(|entry| entry.name.value == name),
        "{display} lists an administrator called {name:?} already"
    );
    let founding =
        atomos_config::schema::administrators::admitted(&display, &before.administrators)
            .is_empty();
    let vault_path = vault::beside(project);
    if founding && vault_path.exists() && !vault::is_before(&vault_path) {
        anyhow::bail!(
            "{} is encrypted to administrators' keys and {display} admits none: put back the \
             list the vault was encrypted with, as the repository's history has it",
            vault_path.display()
        );
    }
    // The repository found before anything is made: one that is not there
    // is said with nothing changed.
    let repository = if sign_commits {
        Some(crate::git_signing::config_of_project(project)?)
    } else {
        None
    };
    asking.ready(&init_asks(&vault::key_file()?, founding, &vault_path))?;
    let (key, file, made) = own_key(asking)?;
    let created = today();
    let entry = Administrator {
        name: name.to_owned(),
        key: key.public()?,
        created,
        expires: created.years_later(administrator::YEARS),
    };
    let source = crate::reading::hand_written(project)?;
    let admission = if founding {
        Some((name, entry.admitted_by(&key)?.to_string()))
    } else {
        None
    };
    let changed = listed(&source, &entry, admission);
    checked_write(project, &source, &changed)?;
    if founding && let Err(error) = founded_vault(project, &entry.key, &key, asking) {
        let (directory, name) = (directory_of(project), file_name(project));
        crate::material::replace_file(directory, &name, &source, 0o644)?;
        return Err(error);
    }
    if let Some(config) = &repository {
        crate::git_signing::configure(config, &file)?;
    }

    let mut summary = Summary::new(if founding {
        "Administrator"
    } else {
        "Administrator asked for"
    });
    summary.row(["Name", name]);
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
            format!("runs `atomos admin add {name}` on this entry, once it is committed"),
        ]);
    }
    if let Some(config) = repository {
        summary.row(["Git signs with it", &config.display().to_string()]);
    }
    output.summary(&summary);
    Ok(())
}

/// `atomos admin list`: every administrator the project whose file is
/// `project` lists -- who admitted them, how often their key was renewed,
/// its fingerprint and when it expires -- the person at the keyboard marked
/// as themselves; and its recovery key, with how often it was used and how
/// many uses nobody acknowledged. Asks nothing: the list is in the clear.
///
/// # Errors
///
/// A project that does not read.
pub(crate) fn list(project: &Path, output: &Output) -> Result<()> {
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
        summary.row([format!("{}{you}", record.name), expiry(&record, today)]);
        summary.row([String::new(), record.key.fingerprint()]);
        summary.row([String::new(), format!("{admitted}{renewed}")]);
    }
    if let Some(recovery) = &read.recovery {
        let record = atomos_config::schema::recovery::read(&display, recovery)?;
        let unacknowledged = recovery
            .used
            .iter()
            .filter(|used| used.acknowledged.is_none())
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
                "used {} time(s), {unacknowledged} not acknowledged",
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

/// The vault of a project's first administrator, whose public key is
/// `public`: made, where there is none, or moved to their key, where it is
/// sealed under a passphrase.
fn founded_vault(
    project: &Path,
    public: &PublicKey,
    key: &PrivateKey,
    asking: &Asking,
) -> Result<()> {
    let path = vault::beside(project);
    if path.exists() {
        // Moved to the founder's own key, the one just opened -- never to a
        // list read from the project's file.
        let _lock = vault::locked(&path, vault::LOCK_WAIT)?;
        vault::moved_to(project, std::slice::from_ref(public), key, asking)?;
        return Ok(());
    }
    let mut made =
        project::Vault::create(std::slice::from_ref(public)).context("making the vault")?;
    made.anchored(&vault::anchor_now(project)?)?;
    project::Vault::open(&made.written()?, key).context("opening the vault just made")?;
    vault::write_project(&path, &made)
}

/// `atomos admin add <name>`: the person `name`, who asked with `atomos
/// admin init` -- or whose public key `key` is given, which lists them now --
/// admitted by the administrator at the keyboard, whose key signs their
/// entry and opens the vault, which is encrypted to the new key as well.
///
/// # Errors
///
/// An administrator who is none or whose key has expired, nobody of that
/// name or one admitted already, a key that is not one, or a file that
/// cannot be written.
pub(crate) fn add(
    project: &Path,
    name: &str,
    (key, fingerprints): (Option<&str>, &[String]),
    asking: &Asking,
    output: &Output,
) -> Result<()> {
    let before = read(project)?;
    let original = crate::reading::hand_written(project)?;
    let (entry, source) = admittee(
        project,
        (&before, &original),
        name,
        (key, fingerprints),
        asking,
        output,
    )?;
    asking.ready(&vault::opening_asks(project))?;
    vault::asked_for_opening(project, asking)?;
    let own = vault::administrator_key(asking)?;
    let admitter = acting(project, &own)?;
    let signature = entry.admitted_by(&own)?.to_string();
    let changed = admitted_in(&source, name, &admitter.name, &signature)?;
    let path = vault::beside(project);
    let _lock = vault::locked(&path, vault::LOCK_WAIT)?;
    let mut opened = vault::opened(project, asking)?;
    same_recipients(project, &opened, &recipients(project)?)?;
    let anchor = vault::anchor_for(project, &changed)?;
    checked_write(project, &original, &changed)?;
    opened.admit(&entry.key)?;
    opened.anchored(&anchor)?;
    vault::write_project(&path, &opened)?;

    let mut summary = Summary::new("Administrator admitted");
    summary.row(["Name", name]);
    summary.row(["Fingerprint", &entry.key.fingerprint()]);
    summary.row(["Admitted by", &admitter.name]);
    summary.row([
        "Vault",
        &format!("{}, encrypted to their key as well", path.display()),
    ]);
    output.summary(&summary);
    Ok(())
}

/// The person `name` an admission is for, of the project whose file is
/// `project` -- which reads as `before` and says `original` -- and the file
/// with them listed: one who asked, their key vouched for first, or one
/// whose public key `key` is given, listed now.
///
/// # Errors
///
/// Nobody of that name and no key, one admitted already, a key given for
/// one listed, a key that is not one, or a fingerprint not vouched for.
fn admittee(
    project: &Path,
    (before, original): (&atomos_config::project::Project, &str),
    name: &str,
    (key, fingerprints): (Option<&str>, &[String]),
    asking: &Asking,
    output: &Output,
) -> Result<(Administrator, String)> {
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
            Ok((entry, original.to_owned()))
        }
        (None, Some(line)) => {
            let created = today();
            let entry = Administrator {
                name: name.to_owned(),
                key: PublicKey::read(line).context("the key given with --key")?,
                created,
                expires: created.years_later(administrator::YEARS),
            };
            let changed = listed(original, &entry, None);
            Ok((entry, changed))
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
) -> Result<()> {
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

/// What a person `asked` answered, as a vouching: `yes` typed goes on;
/// anything else, or nobody there to ask -- said as `unattended` says it --
/// changes nothing.
fn confirmation(asked: Result<bool, atomos_tui::Error>, unattended: String) -> Result<()> {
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
fn same_recipients(project: &Path, vault: &project::Vault, listed: &[Recipient]) -> Result<()> {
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

/// The administrator whose key `own` is, of the project whose file is
/// `project`: admitted, and their key good today.
fn acting(project: &Path, own: &PrivateKey) -> Result<Administrator> {
    let public = own.public()?;
    let admitted = admitted(project)?;
    let Some(acting) = admitted.into_iter().find(|each| each.key == public) else {
        anyhow::bail!(
            "your key, {}, is no administrator's of {}: an administrator admits it with `atomos \
             admin add`",
            public.fingerprint(),
            project.display()
        );
    };
    acting.signs_on(today())?;
    Ok(acting)
}

/// `atomos admin remove <name>`: the administrator `name` taken out of the
/// list by another, who admits again those they admitted; the vault
/// encrypted anew, to a new key, to those who stay; and every secret they
/// could read said, to be changed -- what atomos made with the command that
/// makes it anew.
///
/// # Errors
///
/// An administrator who is none or whose key has expired, nobody of that
/// name, the last administrator or oneself, one whose own admission was the
/// removed one's, or a file that cannot be written.
pub(crate) fn remove(
    project: &Path,
    name: &str,
    (rotate_recovery, recovery_key_file): (bool, Option<&Path>),
    asking: &Asking,
    output: &Output,
) -> Result<()> {
    let display = project.display().to_string();
    let read_before = read(project)?;
    let entries: Vec<(String, Administrator, Option<String>)> = read_before
        .administrators
        .iter()
        .filter_map(|entry| {
            // Each reads: the project was read, and its list checked, above.
            let record = atomos_config::schema::administrators::read(&display, entry).ok()?;
            let by = entry.admitted.as_ref().map(|by| by.by.value.clone());
            Some((entry.name.value.clone(), record, by))
        })
        .collect();
    let Some((_, leaving, leaving_admitter)) = entries.iter().find(|(each, ..)| each == name)
    else {
        anyhow::bail!("{display} lists nobody called {name:?}");
    };
    // Who vouched for the recovery key may hold its paper: it is replaced
    // as they leave, or they stay.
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
        recovery::replaceable(project, recovery_key_file)?;
    }
    asking.ready(&vault::opening_asks(project))?;
    vault::asked_for_opening(project, asking)?;
    let own = vault::administrator_key(asking)?;
    let remover = acting(project, &own)?;
    anyhow::ensure!(
        remover.name != name,
        "an administrator is removed by another: one who removes themselves leaves those they \
         admitted admitted by nobody"
    );
    // Those `name` admitted, admitted again by the remover; the first
    // administrator removed makes the remover the first, admitted by
    // themselves.
    let founder = leaving_admitter.as_deref() == Some(name);
    let admitter_of_remover = entries
        .iter()
        .find(|(each, ..)| *each == remover.name)
        .and_then(|(_, _, by)| by.as_deref());
    anyhow::ensure!(
        founder || admitter_of_remover != Some(name),
        "{name} admitted you, and an administrator admitted otherwise removes them: your \
         admission would be nobody's"
    );
    if rotate_recovery {
        recovery::rotated_with(project, &own, recovery_key_file, output)?;
    }
    let before = read(project)?;
    let original = crate::reading::hand_written(project)?;
    let mut source = removed_from(&original, name)?;
    if founder {
        let signature = remover.admitted_by(&own)?.to_string();
        source = admitted_in(&source, &remover.name, &remover.name, &signature)?;
    }
    for (each, entry, by) in &entries {
        if by.as_deref() == Some(name) && each != name && *each != remover.name {
            let signature = entry.admitted_by(&own)?.to_string();
            source = admitted_in(&source, each, &remover.name, &signature)?;
        }
    }
    // What the one leaving signed of the recovery key, signed again by the
    // remover; their acknowledgements withdrawn with them.
    source = recovery::vouched_again(source, (project, &before), name, (&remover.name, &own))?;
    let path = vault::beside(project);
    let _lock = vault::locked(&path, vault::LOCK_WAIT)?;
    let opened = vault::opened(project, asking)?;
    let listed = recipients_of(project, &before)?;
    same_recipients(project, &opened, &listed)?;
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
    checked_write(project, &original, &source)?;
    vault::write_project(&path, &rekeyed)?;
    removal_said(
        (name, leaving),
        (&path, &rekeyed, staying.len()),
        (before.recovery.is_some(), rotate_recovery),
        output,
    );
    Ok(())
}

/// What `atomos admin remove` says of `name`, whose key was `leaving`: the
/// vault at `path`, `rekeyed` to the `staying`, and every entry to rotate --
/// the recovery key among them, where there is one and it was not
/// `replaced` as they left.
fn removal_said(
    (name, leaving): (&str, &Administrator),
    (path, rekeyed, staying): (&Path, &atomos_vault::project::Vault, usize),
    (recovered, replaced): (bool, bool),
    output: &Output,
) {
    let mut summary = Summary::new("Administrator removed");
    summary.row(["Name", name]);
    summary.row(["Fingerprint", &leaving.key.fingerprint()]);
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
    summary.section("To rotate");
    summary.row([
        "Why",
        &format!(
            "{name} could read every entry, and a copy of the vault they kept opens with their \
             key still"
        ),
    ]);
    if recovered && !replaced {
        summary.row([
            "Recovery key".to_owned(),
            format!(
                "where {name} ever saw its paper: `atomos admin recovery-key --rotate` replaces \
                 it"
            ),
        ]);
    }
    let held: Vec<(String, bool)> = rekeyed
        .names()
        .map(|entry| (entry.to_owned(), rekeyed.is_generated(entry)))
        .collect();
    if held.is_empty() {
        summary.row(["", "nothing: the vault holds no entry"]);
    }
    for (entry, generated) in held {
        summary.row([entry.clone(), rotation(&entry, generated)]);
    }
    output.summary(&summary);
}

/// How the entry `entry` of a project's vault is made anew: what atomos
/// derives by `atomos vault rotate`, a machine's own passphrase with the
/// machine installed anew, and what a person put in by them.
fn rotation(entry: &str, generated: bool) -> String {
    if let Some(machine) = entry.strip_prefix("passphrase_") {
        return format!(
            "{machine}'s own passphrase, which the machine opens its vault with: kept, and made \
             anew when {machine} is installed anew"
        );
    }
    if entry.starts_with("backup_repository_") {
        return "made by atomos, and never anew: every backup in the repository is encrypted \
                with it -- restic changes it, with the old one at hand"
            .to_owned();
    }
    if generated
        || entry == "ca_root"
        || entry.starts_with("wireguard_")
        || entry.starts_with("backup_login_")
    {
        return format!("made by atomos: `atomos vault rotate {entry}`");
    }
    format!("put in by a person: change it where it is used, then `atomos vault set {entry}`")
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

/// `changed` written over the project's file at `project`, which said
/// `source` -- only where it reads as a project, so that a change that would
/// make the file one atomos refuses is never written.
fn checked_write(project: &Path, source: &str, changed: &str) -> Result<()> {
    readable(project, changed)?;
    unchanged(project, source)?;
    crate::material::replace_file(directory_of(project), &file_name(project), changed, 0o644)
}

/// Refused where `changed`, the project's file at `project` as it would be,
/// does not read as a project.
fn readable(project: &Path, changed: &str) -> Result<()> {
    let display = project.display().to_string();
    let (_, rendered) = crate::reading::resolved(project, &display, changed)?;
    let would_be = format!("the administrators' list as it would be; {display} was left as it was");
    atomos_config::project::read(&display, &rendered).context(would_be)?;
    Ok(())
}

/// Refused where the project's file at `project` says other than `source`,
/// as it did when it was read: changed while this ran.
fn unchanged(project: &Path, source: &str) -> Result<()> {
    let now = crate::reading::hand_written(project)?;
    let meanwhile = format!("{} changed while this ran; run it again", project.display());
    anyhow::ensure!(now == source, meanwhile);
    Ok(())
}

/// The lines of the `administrators:` block of `source`: the index of its
/// key's line and of the line after its last, and the indent of its list.
fn block(lines: &[&str]) -> Option<(usize, usize, usize)> {
    let start = lines.iter().position(|line| {
        line.trim_end() == "administrators:" || line.trim_end() == "administrators: []"
    })?;
    let end = lines[start + 1..]
        .iter()
        .position(|line| !line.trim().is_empty() && !line.starts_with([' ', '#', '-']))
        .map_or(lines.len(), |after| start + 1 + after);
    // Blank lines and comments after the list are the next block's.
    let mut end = end;
    while end > start + 1 && {
        let line = lines[end - 1].trim();
        line.is_empty() || line.starts_with('#')
    } {
        end -= 1;
    }
    let indent = lines[start + 1..end]
        .iter()
        .find_map(|line| {
            let trimmed = line.trim_start();
            trimmed
                .starts_with("- ")
                .then(|| line.len() - trimmed.len())
        })
        .unwrap_or(2);
    Some((start, end, indent))
}

/// `source` with `entry` at the end of its administrators' list -- the list
/// begun where there is none -- and `admission`, who admitted them and the
/// signature, under it where there is one.
fn listed(source: &str, entry: &Administrator, admission: Option<(&str, String)>) -> String {
    let mut lines: Vec<&str> = source.lines().collect();
    let (at, indent) = if let Some((start, end, indent)) = block(&lines) {
        if lines[start].trim_end() == "administrators: []" {
            lines[start] = "administrators:";
        }
        (end, indent)
    } else {
        if lines.last().is_some_and(|line| !line.trim().is_empty()) {
            lines.push("");
        }
        lines.push("administrators:");
        (lines.len(), 2)
    };
    let dash = " ".repeat(indent);
    let field = " ".repeat(indent + 2);
    let mut written = vec![
        format!("{dash}- name: {}", entry.name),
        format!("{field}key: {}", entry.key),
        format!("{field}created: {}", entry.created),
        format!("{field}expires: {}", entry.expires),
    ];
    if let Some((by, signature)) = admission {
        written.extend(admission_lines(&field, by, &signature));
    }
    let mut out: Vec<String> = lines[..at].iter().map(|line| (*line).to_owned()).collect();
    out.extend(written);
    out.extend(lines[at..].iter().map(|line| (*line).to_owned()));
    out.join("\n") + "\n"
}

/// The lines of an admission, under an entry whose fields are indented by
/// `field`.
fn admission_lines(field: &str, by: &str, signature: &str) -> Vec<String> {
    let mut lines = vec![
        format!("{field}admitted:"),
        format!("{field}  by: {by}"),
        format!("{field}  signature: |"),
    ];
    lines.extend(signature.lines().map(|line| format!("{field}    {line}")));
    lines
}

/// The lines of the entry `name` in the list `lines`, whose block `block`
/// gives: the index of its first and of the line after its last.
fn entry_of(
    lines: &[&str],
    (start, end, indent): (usize, usize, usize),
    name: &str,
) -> Option<(usize, usize)> {
    let dash = format!("{}- ", " ".repeat(indent));
    let starts: Vec<usize> = (start + 1..end)
        .filter(|index| lines[*index].starts_with(&dash))
        .collect();
    starts.iter().enumerate().find_map(|(number, first)| {
        let last = starts.get(number + 1).copied().unwrap_or(end);
        lines[*first..last]
            .iter()
            .any(|line| {
                let field = line.trim_start().trim_start_matches("- ");
                field
                    .strip_prefix("name:")
                    .is_some_and(|value| value.trim().trim_matches(['"', '\'']) == name)
            })
            .then_some((*first, last))
    })
}

/// `source` with the entry `name` admitted by `by` with `signature`, in
/// place of any admission it had.
fn admitted_in(source: &str, name: &str, by: &str, signature: &str) -> Result<String> {
    let lines: Vec<&str> = source.lines().collect();
    let found = block(&lines).context("the project's file has no administrators' list")?;
    let (first, last) = entry_of(&lines, found, name)
        .with_context(|| format!("the project's file lists nobody called {name:?}"))?;
    let field = " ".repeat(found.2 + 2);
    let admitted = format!("{field}admitted:");
    let mut kept: Vec<String> = Vec::new();
    let mut skipping = false;
    for line in &lines[first..last] {
        if line.trim_end() == admitted {
            skipping = true;
            continue;
        }
        if skipping && (line.starts_with(&format!("{field} ")) || line.trim().is_empty()) {
            continue;
        }
        skipping = false;
        kept.push((*line).to_owned());
    }
    while kept.last().is_some_and(|line| line.trim().is_empty()) {
        kept.pop();
    }
    kept.extend(admission_lines(&field, by, signature));
    let mut out: Vec<String> = lines[..first]
        .iter()
        .map(|line| (*line).to_owned())
        .collect();
    out.extend(kept);
    out.extend(lines[last..].iter().map(|line| (*line).to_owned()));
    Ok(out.join("\n") + "\n")
}

/// `source` without the entry `name`.
fn removed_from(source: &str, name: &str) -> Result<String> {
    let lines: Vec<&str> = source.lines().collect();
    let found = block(&lines).context("the project's file has no administrators' list")?;
    let (first, last) = entry_of(&lines, found, name)
        .with_context(|| format!("the project's file lists nobody called {name:?}"))?;
    let mut out: Vec<&str> = lines[..first].to_vec();
    out.extend(&lines[last..]);
    Ok(out.join("\n") + "\n")
}

/// How deep a line's content stands: its spaces, and a list's dash with the
/// space after it, as YAML counts the indentation of what follows a dash.
fn depth(line: &str) -> usize {
    let trimmed = line.trim_start_matches(' ');
    let spaces = line.len() - trimmed.len();
    if trimmed.starts_with("- ") {
        spaces + 2
    } else {
        spaces
    }
}

/// The range of the field `key` of the entry `lines[first..last]`, whose
/// fields stand `field` deep: its line, and every line below it deeper.
fn field_of(
    lines: &[&str],
    (first, last): (usize, usize),
    field: usize,
    key: &str,
) -> Option<(usize, usize)> {
    let at = (first..last).find(|index| {
        let line = lines[*index];
        depth(line) == field
            && line
                .trim_start_matches([' ', '-'])
                .strip_prefix(key)
                .is_some_and(|rest| rest.starts_with(':'))
    })?;
    let end = (at + 1..last)
        .find(|index| !lines[*index].trim().is_empty() && depth(lines[*index]) <= field)
        .unwrap_or(last);
    Some((at, end))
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
) -> Result<String> {
    let lines: Vec<&str> = source.lines().collect();
    let found = block(&lines).context("the project's file has no administrators' list")?;
    let (first, last) = entry_of(&lines, found, name)
        .with_context(|| format!("the project's file lists nobody called {name:?}"))?;
    let depth_of_fields = found.2 + 2;
    let field = " ".repeat(depth_of_fields);
    let mut entry: Vec<String> = lines[first..last]
        .iter()
        .map(|line| (*line).to_owned())
        .collect();
    for (key, value) in [
        ("key", next.key.to_string()),
        ("created", next.created.to_string()),
        ("expires", next.expires.to_string()),
    ] {
        let (at, _) = field_of(&lines, (first, last), depth_of_fields, key)
            .with_context(|| format!("the entry of {name:?} has no {key}"))?;
        let line = &lines[at];
        let prefix = &line[..line.len() - line.trim_start_matches([' ', '-']).len()];
        entry[at - first] = format!("{prefix}{key}: {value}");
    }
    let mut item = vec![
        format!("{field}  - key: {}", previous.key),
        format!("{field}    created: {}", previous.created),
        format!("{field}    expires: {}", previous.expires),
        format!("{field}    signature: |"),
    ];
    item.extend(signature.lines().map(|line| format!("{field}      {line}")));
    if let Some((_, end)) = field_of(&lines, (first, last), depth_of_fields, "renewed") {
        let mut at = end - first;
        while at > 0 && entry[at - 1].trim().is_empty() {
            at -= 1;
        }
        entry.splice(at..at, item);
    } else {
        // Before the blank lines that end the entry, which stay after it.
        let mut at = entry.len();
        while at > 0 && entry[at - 1].trim().is_empty() {
            at -= 1;
        }
        let mut block_lines = vec![format!("{field}renewed:")];
        block_lines.extend(item);
        entry.splice(at..at, block_lines);
    }
    let mut out: Vec<String> = lines[..first]
        .iter()
        .map(|line| (*line).to_owned())
        .collect();
    out.extend(entry);
    out.extend(lines[last..].iter().map(|line| (*line).to_owned()));
    Ok(out.join("\n") + "\n")
}

/// `source` without the `renewed` of the entry `name`: what an admission of
/// the entry as it is now makes of the chain before it.
fn without_renewals(source: &str, name: &str) -> Result<String> {
    let lines: Vec<&str> = source.lines().collect();
    let found = block(&lines).context("the project's file has no administrators' list")?;
    let entry = entry_of(&lines, found, name)
        .with_context(|| format!("the project's file lists nobody called {name:?}"))?;
    let Some((at, end)) = field_of(&lines, entry, found.2 + 2, "renewed") else {
        return Ok(source.to_owned());
    };
    let mut out: Vec<&str> = lines[..at].to_vec();
    out.extend(&lines[end..]);
    Ok(out.join("\n") + "\n")
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::{Administrator, PrivateKey};

    use super::{
        admitted_in, block, confirmation, depth, expiry, keep_key, listed, public_file,
        removed_from, renewed_in, rotation, without_renewals,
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
    fn a_list_is_begun_at_the_end_and_continued_in_its_own_indent() {
        let nick = entry("nick");
        let first = listed(PROJECT, &nick, None);
        assert!(
            first.starts_with(PROJECT) && first.contains("\nadministrators:\n  - name: nick\n"),
            "{first}"
        );
        let other = "administrators:\n- name: anna\n  key: k\n\n# after\nmachines: []\n";
        let second = listed(other, &nick, Some(("nick", "SIGNED\n".to_owned())));
        assert_eq!(
            second,
            format!(
                "administrators:\n- name: anna\n  key: k\n- name: nick\n  key: {}\n  created: \
                 2026-12-12\n  expires: 2027-12-12\n  admitted:\n    by: nick\n    signature: \
                 |\n      SIGNED\n\n# after\nmachines: []\n",
                nick.key
            )
        );
        let empty = listed("administrators: []\n", &nick, None);
        assert!(
            empty.starts_with("administrators:\n  - name: nick\n"),
            "{empty}"
        );
    }

    #[test]
    fn an_admission_replaces_the_one_before_and_an_entry_is_removed_whole() {
        let nick = entry("nick");
        let anna = entry("anna");
        let source = listed(
            &listed(PROJECT, &nick, Some(("nick", "ONE\nTWO\n".to_owned()))),
            &anna,
            None,
        );
        let admitted = admitted_in(&source, "anna", "nick", "THREE\n").expect("admitted");
        assert!(
            admitted.ends_with("    expires: 2027-12-12\n    admitted:\n      by: nick\n      signature: |\n        THREE\n"),
            "{admitted}"
        );
        let again = admitted_in(&admitted, "nick", "anna", "FOUR\n").expect("admitted");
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
        assert!(admitted_in(PROJECT, "anna", "nick", "X").is_err());
        assert!(admitted_in(&source, "nobody", "nick", "X").is_err());
        // Blank lines after an admission are its own, and go with it.
        let spaced = source.replace("TWO\n", "TWO\n\n");
        let again = admitted_in(&spaced, "nick", "nick", "FIVE\n").expect("admitted");
        assert!(again.contains("FIVE\n  - name: anna"), "{again}");
        // An entry followed by a blank line keeps it after its admission.
        let gap = "administrators:\n  - name: anna\n    key: k\n\n  - name: bert\n";
        assert_eq!(
            admitted_in(gap, "anna", "nick", "SIX\n").expect("admitted"),
            "administrators:\n  - name: anna\n    key: k\n    admitted:\n      by: nick\n      \
             signature: |\n        SIX\n  - name: bert\n"
        );
        // A file ending in a blank line is begun a list after it.
        let after_blank = listed("name: office\n\n", &anna, None);
        assert!(
            after_blank.starts_with("name: office\n\nadministrators:\n"),
            "{after_blank}"
        );
        assert_eq!(
            super::directory_of(std::path::Path::new("atomos.project.yaml")),
            std::path::Path::new(".")
        );
        assert!(removed_from(&removed, "nick").is_err());
        assert_eq!(block(&["administrators:", "", "# end"]), Some((0, 1, 2)));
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
        assert!(!keep_key(&file, "the second", &public).expect("not kept"));
        assert_eq!(std::fs::read_to_string(&file).expect("read"), "the first");
        assert_eq!(
            std::fs::read_to_string(public_file(&file)).expect("read"),
            format!("{public}\n")
        );
        let refused = keep_key(&at.path().join("ssh/id_atomos.pub/x"), "x", &public);
        assert!(refused.is_err());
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
        assert!(rotation("passphrase_gw", true).contains("gw's own passphrase"));
        assert!(rotation("ca_root", true).contains("atomos vault rotate ca_root"));
        assert!(rotation("wireguard_vpn", false).contains("atomos vault rotate"));
        assert!(rotation("backup_login_gw", false).contains("atomos vault rotate"));
        assert!(rotation("backup_repository_gw", false).contains("never anew"));
        assert!(rotation("isp", false).contains("atomos vault set isp"));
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
            &listed(PROJECT, &nick, Some(("nick", "ONE\n".to_owned()))),
            &anna,
            Some(("nick", "TWO\n".to_owned())),
        );
        let next = Administrator {
            created: "2027-12-01".parse().expect("a day"),
            expires: "2028-12-01".parse().expect("a day"),
            ..entry("nick")
        };
        let renewed = renewed_in(&source, "nick", &nick, "THREE\n", &next).expect("renewed");
        assert!(
            renewed.contains(&format!(
                "  - name: nick\n    key: {}\n    created: 2027-12-01\n    expires: \
                 2028-12-01\n    admitted:\n      by: nick\n      signature: |\n        ONE\n    \
                 renewed:\n      - key: {}\n        created: 2026-12-12\n        expires: \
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
    fn a_line_s_depth_counts_a_list_s_dash() {
        assert_eq!(depth("    key: x"), 4);
        assert_eq!(depth("  - name: x"), 4);
        assert_eq!(depth("- name: x"), 2);
        assert_eq!(depth("name: x"), 0);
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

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
use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use atomos_cryptography::password::Cost;
use atomos_output::{Output, Summary};
use atomos_vault::administrator::PrivateKey;
use atomos_vault::{Vault, project};
use secrecy::{ExposeSecret as _, SecretBox};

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
    /// The passphrase the project's vault was sealed under before it was
    /// encrypted to its administrators, once asked: what moving it opens it
    /// with.
    before: std::sync::Mutex<Option<SecretBox<str>>>,
}

impl Asking {
    /// Under `--yes` or not.
    pub(crate) fn new(yes: bool) -> Self {
        Self {
            yes,
            key: std::sync::Mutex::new(None),
            opened: std::sync::Mutex::new(None),
            before: std::sync::Mutex::new(None),
        }
    }

    /// One holding `key` open already, and `before` as the passphrase of a
    /// vault to move: what a test opens a vault with, nobody asked.
    #[cfg(test)]
    pub(crate) fn holding(key: PrivateKey, before: Option<&str>) -> Self {
        let asking = Self::new(true);
        *asking
            .opened
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(key);
        *asking
            .before
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            before.map(|before| SecretBox::new(Box::from(before)));
        asking
    }

    /// Whether `--yes` says nobody is there to ask.
    pub(crate) fn yes(&self) -> bool {
        self.yes
    }

    /// Before the first step: whether every answer the command needs can be
    /// had. Under `--yes` nobody is asked, so they come from standard input --
    /// which, when it is the terminal, is a person after all.
    pub(crate) fn ready(&self, answers: &[&str]) -> Result<()> {
        if self.yes && std::io::stdin().is_terminal() {
            anyhow::bail!(
                "--yes says nobody is there to ask, so {} come(s) from standard input, a line \
                 each, in that order -- and standard input is this terminal. Pipe them in",
                answers.join(", then ")
            );
        }
        Ok(())
    }

    /// One answer, nobody watching it being typed.
    pub(crate) fn secret(what: &str) -> Result<SecretBox<str>> {
        atomos_tui::secret(what).with_context(|| format!("asking for {what}"))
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
    pub(crate) fn key_passphrase(&self) -> Result<SecretBox<str>> {
        Self::kept(&self.key, KEY_PASSPHRASE)
    }

    /// `slot`'s answer, asked as `what` the first time and kept.
    fn kept(slot: &std::sync::Mutex<Option<SecretBox<str>>>, what: &str) -> Result<SecretBox<str>> {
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

/// Where the administrator's key is: `ATOMOS_ADMIN_KEY` where it names a
/// file, and `~/.ssh/id_atomos` otherwise, beside the keys OpenSSH keeps --
/// one key for the person, whatever project they administer (Q-349).
///
/// # Errors
///
/// Neither `ATOMOS_ADMIN_KEY` nor `HOME` says where.
pub(crate) fn key_file() -> Result<PathBuf> {
    key_file_from(
        std::env::var_os("ATOMOS_ADMIN_KEY"),
        std::env::var_os("HOME"),
    )
}

/// [`key_file`], from what the two variables say.
fn key_file_from(
    named: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> Result<PathBuf> {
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

/// The question the vault's passphrase of before decision 0057 is asked
/// with.
const BEFORE_PASSPHRASE: &str =
    "the vault's passphrase, from before it was encrypted to its administrators";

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
/// A vault still sealed under a passphrase, which `atomos vault move` moves
/// first; nobody there to ask and nothing on standard input, or nothing
/// typed.
pub(crate) fn asked_for_opening(project: &Path, asking: &Asking) -> Result<()> {
    not_before(project)?;
    asking.ready(&opening_asks(project))?;
    Asking::kept(&asking.key, KEY_PASSPHRASE)?;
    Ok(())
}

/// Refused where the vault beside `project` is still sealed under a
/// passphrase: whom it is encrypted to from now on is said, and vouched for,
/// by `atomos vault move`, never taken from the project's file unseen.
fn not_before(project: &Path) -> Result<()> {
    let path = beside(project);
    let said = format!(
        "{} is sealed under a passphrase, as a project's vault was before it was encrypted to \
         its administrators: `atomos vault move {}` encrypts it to them, each said by name and \
         fingerprint for you to vouch for first",
        path.display(),
        project.display()
    );
    anyhow::ensure!(!is_before(&path), said);
    Ok(())
}

/// The administrator's key, opened with its passphrase -- asked, or kept
/// from before in the command.
///
/// # Errors
///
/// No key where it is looked for, one that is not an administrator's, or a
/// passphrase that does not open it.
pub(crate) fn administrator_key(asking: &Asking) -> Result<PrivateKey> {
    let mut opened = asking
        .opened
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(key) = opened.as_ref() {
        return Ok(key.clone());
    }
    let file = key_file()?;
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

/// Write the project's vault out, as [`write()`] does a machine's.
///
/// # Errors
///
/// It cannot be sealed, or the file cannot be written.
pub(crate) fn write_project(path: &Path, vault: &project::Vault) -> Result<()> {
    write_text(path, &vault.written().context("sealing the vault")?)
}

/// Whether the vault at `path` is one sealed under a passphrase, as a
/// project's vault was before decision 0057: what opening it moves to the
/// administrators' keys.
pub(crate) fn is_before(path: &Path) -> bool {
    std::fs::read_to_string(path).is_ok_and(|written| written.starts_with("atomos vault\n"))
}

/// The project's vault beside `project`, opened with the administrator's
/// key.
///
/// # Errors
///
/// No vault, one still sealed under a passphrase, or a key that does not
/// open it.
pub(crate) fn opened(project: &Path, asking: &Asking) -> Result<project::Vault> {
    opened_with(project, &administrator_key(asking)?)
}

/// The project's vault beside `project`, opened with `key`, and held to
/// the project's file: who the administrators are, the first among them and
/// the recovery key with its generation, as the vault keeps it -- which only
/// a holder of its key writes -- and as the file says it, which anyone who
/// commits writes. A vault that keeps none yet is given what the file says,
/// kept from its next write on.
///
/// # Errors
///
/// As [`opened`], and a file that says other administrators than the vault
/// keeps, each difference named.
pub(crate) fn opened_with(project: &Path, key: &PrivateKey) -> Result<project::Vault> {
    let mut vault = opened_unanchored(project, key)?;
    held_to(project, &mut vault, &anchor_now(project)?)?;
    Ok(vault)
}

/// The project's vault beside `project`, opened with `key`, held to
/// nothing: what a renewal cut short finishes from, its file a step ahead
/// of its vault, and holds to the file itself.
///
/// # Errors
///
/// As [`opened`].
pub(crate) fn opened_unanchored(project: &Path, key: &PrivateKey) -> Result<project::Vault> {
    not_before(project)?;
    let path = beside(project);
    let written = read_vault(&path)?;
    project::Vault::open(&written, key).with_context(|| format!("opening {}", path.display()))
}

/// Refused where `vault`, beside `project`, keeps other administrators than
/// `said`, as the project's file says them: each difference named. A vault
/// that keeps none is given `said`.
///
/// # Errors
///
/// As said, or an anchor that does not open.
pub(crate) fn held_to(
    project: &Path,
    vault: &mut project::Vault,
    said: &project::Anchor,
) -> Result<()> {
    let path = beside(project);
    let Some(kept) = vault
        .anchor()
        .with_context(|| format!("reading what {} keeps", path.display()))?
    else {
        vault.anchored(said)?;
        return Ok(());
    };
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
    Ok(())
}

/// Who the administrators of the project whose file is `project` are, were
/// its file `source`: what its vault keeps.
///
/// # Errors
///
/// A file that does not read.
pub(crate) fn anchor_for(project: &Path, source: &str) -> Result<project::Anchor> {
    let display = project.display().to_string();
    let (_, rendered) = crate::reading::resolved(project, &display, source)?;
    let read = atomos_config::project::read(&display, &rendered)?;
    Ok(atomos_config::schema::administrators::anchor(
        &display,
        &read.administrators,
        read.recovery.as_ref(),
    ))
}

/// What every command that reads the project whose file is `project` says
/// of its vault where it keeps no anchor yet -- written before vaults did:
/// that a list or a recovery block put back in the file is not found until
/// the next command that writes the vault, which writes one. Nothing for a
/// project with no vault, or one still under a passphrase.
pub(crate) fn unanchored(project: &Path) -> Option<atomos_config::warnings::Warning> {
    let path = beside(project);
    let written = std::fs::read_to_string(&path).ok()?;
    let sealed = project::read(&written).ok()?;
    (!sealed.is_anchored()).then(|| {
        atomos_config::warnings::Warning::new(
            &atomos_config::warnings::VAULT_UNANCHORED,
            format!(
                "{} does not keep who the project's administrators are yet, as only a holder \
                 of its key writes it: until it does, a list or a recovery block put back in \
                 the project's file is not found. The next command that writes the vault -- \
                 `atomos vault set`, `atomos admin add`, a build that keeps a machine's \
                 passphrase -- writes it",
                path.display()
            ),
        )
    })
}

/// [`anchor_for`] the project's file as it is.
///
/// # Errors
///
/// A file that cannot be read, or does not read.
pub(crate) fn anchor_now(project: &Path) -> Result<project::Anchor> {
    anchor_for(project, &crate::reading::hand_written(project)?)
}

/// The vault beside `project`, sealed under a passphrase -- asked, or kept
/// from before in the command -- moved to `administrators`' keys, opened
/// again with `key`: every entry put into a vault for them, that vault
/// opened again and every entry held to the old one's, and only then
/// written in the old one's place, in one step, so that a run cut short
/// leaves the old one as it was.
///
/// # Errors
///
/// A passphrase that does not open it, a key that does not open the moved
/// one, an entry that differs, or a file that cannot be written.
pub(crate) fn moved_to(
    project: &Path,
    administrators: &[atomos_vault::administrator::PublicKey],
    key: &PrivateKey,
    asking: &Asking,
) -> Result<project::Vault> {
    let path = beside(project);
    let written = read_vault(&path)?;
    let passphrase = Asking::kept(&asking.before, BEFORE_PASSPHRASE)?;
    moved(
        (&path, &anchor_now(project)?),
        &written,
        &passphrase,
        administrators,
        key,
    )
}

/// `atomos vault move`: the vault beside `config`, sealed under a passphrase
/// as a project's vault was before decision 0057, encrypted to every
/// administrator the project admits -- each said by name and fingerprint and
/// vouched for first, by `fingerprints` or on the terminal: the project's
/// file is anyone's who can write to the repository, and the vault's
/// secrets are not.
///
/// # Errors
///
/// No such vault, a project that admits nobody, a list not vouched for, a
/// passphrase or key that does not open, or a file that cannot be written.
pub(crate) fn move_to_administrators(
    config: &Path,
    fingerprints: &[String],
    asking: &Asking,
    output: &Output,
) -> Result<()> {
    let path = existing(config)?;
    let not_sealed = format!(
        "{} is encrypted to its administrators already: nothing to move",
        path.display()
    );
    anyhow::ensure!(is_before(&path), not_sealed);
    let administrators = crate::admin::recipients(config)?;
    let nobody = format!(
        "{} admits no administrator to encrypt {} to: `atomos admin init <your name>` makes \
         the first, and moves the vault to their key",
        config.display(),
        path.display()
    );
    anyhow::ensure!(!crate::admin::admitted(config)?.is_empty(), nobody);
    crate::admin::vouched(
        &format!("{} will be encrypted to", path.display()),
        &administrators,
        fingerprints,
        asking,
        output,
    )?;
    asking.ready(&[KEY_PASSPHRASE, BEFORE_PASSPHRASE])?;
    let key = administrator_key(asking)?;
    let keys: Vec<_> = administrators.iter().map(|each| each.key.clone()).collect();
    let _lock = locked(&path, LOCK_WAIT)?;
    let vault = moved_to(config, &keys, &key, asking)?;

    let mut summary = Summary::new("Vault moved");
    summary.row(["Vault", &path.display().to_string()]);
    summary.row([
        "Encrypted to",
        &administrators
            .iter()
            .map(|each| format!("{} ({})", each.name, each.key.fingerprint()))
            .collect::<Vec<_>>()
            .join(", "),
    ]);
    summary.row(["Entries", &vault.names().count().to_string()]);
    output.summary(&summary);
    Ok(())
}

/// The vault `written` at `path`, sealed under `passphrase`, moved to
/// `administrators`' keys, keeping `anchor`, and checked with `key` before
/// it is written.
fn moved(
    (path, anchor): (&Path, &project::Anchor),
    written: &str,
    passphrase: &SecretBox<str>,
    administrators: &[atomos_vault::administrator::PublicKey],
    key: &PrivateKey,
) -> Result<project::Vault> {
    let mut migrated = project::Vault::migrated(written, passphrase, administrators)
        .with_context(|| format!("moving {} to its administrators' keys", path.display()))?;
    migrated.anchored(anchor)?;
    let new = migrated.written().context("sealing the moved vault")?;
    let left = format!("{} was left as it was", path.display());
    let reopened = project::Vault::open(&new, key).context(format!(
        "the moved vault does not open with your key, and {left}"
    ))?;
    let old = Vault::open(written, passphrase)
        .or_else(|_| Vault::converted(written, passphrase))
        .context("opening the vault as it was")?;
    held_alike(&old, &reopened, &Vault::names(written)?).context(left)?;
    write_text(path, &new)?;
    Ok(reopened)
}

/// Whether `moved` holds each of `names` as `old` does.
fn held_alike(old: &Vault, moved: &project::Vault, names: &[String]) -> Result<()> {
    for name in names {
        let before = old.get(name)?;
        let after = moved.get(name)?;
        let alike = before.expose_secret() == after.expose_secret();
        anyhow::ensure!(alike, "the entry {name:?} is not what it was once moved");
    }
    Ok(())
}

/// The copy of the vault at `path` a test opens in place of it (Q-170): the
/// vault opened with its passphrase -- asked for, or read from standard input
/// under `--yes` -- and sealed under one of the run's own, which is answered
/// with it, and the vault itself, open, for what the test stands in for to
/// read its own secret from: a provider's password. The vault is neither
/// changed nor handed to anything.
///
/// # Errors
///
/// A vault that cannot be read or opened with what was given, or randomness
/// the machine cannot produce.
pub(crate) fn shadow(
    path: &Path,
    opened: Option<&SecretBox<str>>,
    asking: &Asking,
) -> Result<(String, SecretBox<str>, Vault)> {
    let vault = if let Some(passphrase) = opened {
        open(path, passphrase)?
    } else {
        asking.ready(&["the vault's passphrase"])?;
        open(path, &Asking::secret("the vault's passphrase")?)?
    };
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
    crate::beside(configuration, "vault")
}

/// The vault an image carries, read from beside its configuration: for one
/// whose vault opens at boot by `way` (Q-115).
///
/// # Errors
///
/// If there is none -- an image whose machine opens a vault it does not
/// carry is a machine that stops at boot -- or it is not a vault.
pub(crate) fn carried(configuration: &Path, way: &str) -> Result<String> {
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

/// A machine of a project's own vault (round 15, the project's vaults): kept
/// in its key directory as `vault`, and brought up to date at every build --
/// the entries its configuration gives a reason for, as the project's vault
/// holds them now, and no other. Sealed under the machine's own passphrase,
/// which the project's vault keeps as `passphrase_<machine>`, made the first
/// time: one machine's vault opens nothing of another's.
///
/// Kept rather than made again: the key the machine's runtime vault on its
/// pool is wrapped with is derived from this vault's master key, and a new
/// master key at every build would be a machine that cannot open what it
/// kept.
pub(crate) struct MachineVault {
    /// Where it is kept.
    pub(crate) path: PathBuf,
    /// As the image carries it.
    pub(crate) written: String,
    /// What it opens with, which a test of the image opens a copy of it by.
    pub(crate) passphrase: SecretBox<str>,
    /// The entries it holds, each with what refers to it: the field, and
    /// its line.
    pub(crate) holds: Vec<(String, Vec<String>)>,
    /// Whether its passphrase was made by this build.
    pub(crate) made: bool,
    /// The key its master key gives the GUIDs of the machine's pools'
    /// members (Q-370).
    pub(crate) members: SecretBox<[u8; atomos_vault::POOL_KEY]>,
}

impl MachineVault {
    /// What a build says of it: where it is, what it holds -- each entry for
    /// the configuration's reason -- and where its passphrase is.
    pub(crate) fn said(&self) -> String {
        format!(
            "the image carries the machine's own vault, {}, which holds {}: the entries its \
             configuration refers to, and no other of the project's. Its passphrase is in the \
             project's vault{}",
            self.path.display(),
            if self.holds.is_empty() {
                "nothing".to_owned()
            } else {
                self.holds
                    .iter()
                    .map(|(entry, reasons)| format!("{entry} (for {})", reasons.join(", ")))
                    .collect::<Vec<_>>()
                    .join(", ")
            },
            if self.made {
                ", made by this build"
            } else {
                ""
            }
        )
    }
}

/// The name of a machine's passphrase in its project's vault.
pub(crate) fn passphrase_of(machine: &str) -> String {
    format!("passphrase_{machine}")
}

/// What a machine's vault is called in its key directory.
pub(crate) const MACHINE_VAULT: &str = "vault";

/// Why a machine's vault holds an entry: where its configuration refers to
/// it, and the floor that field holds the secret to, where it has one
/// ([`atomos_config::schema::secret_floor`]).
pub(crate) struct Reason {
    /// The field, and its line: `networks.wifi.passphrase, line 9`.
    pub(crate) place: String,
    /// The least the secret must be there.
    pub(crate) floor: Option<&'static atomos_config::schema::secret_floor::Floor>,
}

/// [`MachineVault`], made or brought up to date from the vault of the
/// project whose file is `project`, opened with the administrator's key, for
/// the machine `name` whose configuration refers to `wanted` -- each entry
/// with the fields that refer to it -- kept in `keys`. Each secret is held
/// to the floor of every field that refers to it as it is read: here is
/// where a build reads the vault.
///
/// # Errors
///
/// A project vault that does not open, an entry the machine refers to that
/// it does not hold, a secret short of a floor, or a file that cannot be
/// written.
pub(crate) fn of_the_machine(
    project: &Path,
    asking: &Asking,
    name: &str,
    wanted: &BTreeMap<String, Vec<Reason>>,
    keys: &Path,
) -> Result<MachineVault> {
    let vault_path = beside(project);
    let mut theirs = opened(project, asking)?;
    let entry = passphrase_of(name);
    let made = !theirs.holds(&entry);
    let path = keys.join(MACHINE_VAULT);
    let kept = match std::fs::read_to_string(&path) {
        Ok(kept) => Some(kept),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    // A vault kept under a passphrase the project's vault no longer holds is
    // a machine's vault nothing opens: said, not made again -- another one
    // would be another runtime key, and the machine's kept state lost.
    anyhow::ensure!(
        !(made && kept.is_some()),
        "{} is the machine's vault, sealed under {entry}, which {} no longer holds: put it back \
         -- a new vault would be a machine that cannot open what it keeps on its pool",
        path.display(),
        vault_path.display()
    );
    if made {
        // Read again under the lock, and kept as it is then: another build
        // writing the project's vault meanwhile -- another machine's
        // passphrase, a root -- keeps what it wrote.
        let _lock = locked(&vault_path, LOCK_WAIT)?;
        theirs = opened(project, asking)?;
        if !theirs.holds(&entry) {
            let new = atomos_vault::random_passphrase().context("the machine's passphrase")?;
            theirs
                .put_generated(
                    &entry,
                    &SecretBox::new(Box::new(new.expose_secret().as_bytes().to_vec())),
                )
                .context("keeping the machine's passphrase")?;
            write_project(&vault_path, &theirs)?;
        }
    }
    let own = theirs.get(&entry).context("the machine's passphrase")?;
    let own: SecretBox<str> = SecretBox::new(
        String::from_utf8(own.expose_secret().clone())
            .context("the machine's passphrase is text")?
            .into_boxed_str(),
    );
    crate::material::make(keys)?;
    let (mut vault, held) = match &kept {
        Some(kept) => (
            Vault::open(kept, &own).with_context(|| format!("opening {}", path.display()))?,
            Vault::names(kept).with_context(|| format!("reading {}", path.display()))?,
        ),
        None => (
            Vault::create(&own, Cost::DEFAULT).context("making the machine's vault")?,
            Vec::new(),
        ),
    };
    // Sealed again only where what it holds changed: sealing draws new
    // randomness, and an image that carries it would differ from the last
    // one built from the same configuration.
    let mut changed = kept.is_none();
    for gone in held.iter().filter(|name| !wanted.contains_key(*name)) {
        vault.remove(gone);
        changed = true;
    }
    for (wanted, reasons) in wanted {
        let secret = theirs.get(wanted).with_context(|| {
            format!("{} holds no entry called {wanted:?}", vault_path.display())
        })?;
        for reason in reasons {
            if let Some(why) = reason
                .floor
                .and_then(|floor| floor.refused(wanted, &reason.place, secret.expose_secret()))
            {
                anyhow::bail!(why);
            }
        }
        let same = vault
            .get(wanted)
            .is_ok_and(|held| held.expose_secret() == secret.expose_secret());
        if !same {
            vault.put(wanted, &secret).context("putting it in")?;
            changed = true;
        }
    }
    let written = match kept {
        Some(kept) if !changed => kept,
        _ => {
            write(&path, &vault)?;
            std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?
        }
    };
    let members = vault
        .members_key()
        .context("the key of the pools' members")?;
    Ok(MachineVault {
        members,
        written,
        path,
        passphrase: own,
        holds: wanted
            .iter()
            .map(|(entry, reasons)| {
                (
                    entry.clone(),
                    reasons.iter().map(|reason| reason.place.clone()).collect(),
                )
            })
            .collect(),
        made,
    })
}

/// Make a vault that does not exist yet, beside the project's file:
/// encrypted to every administrator the project lists, which asks nobody
/// anything -- encrypting needs their public keys alone.
///
/// # Errors
///
/// If the project is not there, a vault is already -- a new vault where one
/// exists is every secret in the old one gone -- the project lists no
/// administrator, or the file cannot be written.
pub(crate) fn create(
    config: &Path,
    fingerprints: &[String],
    asking: &Asking,
    output: &Output,
) -> Result<()> {
    if !config.is_file() {
        anyhow::bail!(
            "there is no configuration at {}. A vault goes beside the configuration whose \
             secrets it holds, and is found there by name",
            config.display()
        );
    }
    let path = &beside(config);
    if path.exists() {
        anyhow::bail!(
            "{} is already a vault. Making a new one here would take every secret in it with \
             no way back",
            path.display()
        );
    }
    anyhow::ensure!(
        !crate::admin::admitted(config)?.is_empty(),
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
        let keys: Vec<_> = administrators.iter().map(|each| each.key.clone()).collect();
        let mut vault = project::Vault::create(&keys).context("making the vault")?;
        vault.anchored(&anchor)?;
        write_project(path, &vault)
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

/// Put a secret in, or replace the one that is there.
///
/// # Errors
///
/// If the vault cannot be opened, the name is not usable, or the file cannot
/// be written.
pub(crate) fn set(
    config: &Path,
    entry: &str,
    file: Option<&Path>,
    asking: &Asking,
    output: &Output,
) -> Result<()> {
    let path = &existing(config)?;
    ours(entry)?;
    // From a file, as it is -- read before anything is asked, so that a file
    // that is not there costs nobody a passphrase.
    let read = file
        .map(|file| {
            std::fs::read(file).with_context(|| {
                format!("reading the secret for {entry:?} from {}", file.display())
            })
        })
        .transpose()?;
    let mut answers: Vec<String> = opening_asks(config)
        .into_iter()
        .map(str::to_owned)
        .collect();
    if read.is_none() {
        answers.push(format!("the secret for {entry:?}"));
    }
    asking.ready(&answers.iter().map(String::as_str).collect::<Vec<_>>())?;
    asked_for_opening(config, asking)?;
    let secret: SecretBox<Vec<u8>> = if let Some(bytes) = read {
        SecretBox::new(Box::new(bytes))
    } else {
        let typed = Asking::secret(&format!("the secret for {entry:?}"))?;
        SecretBox::new(Box::new(
            secrecy::ExposeSecret::expose_secret(&typed)
                .as_bytes()
                .to_vec(),
        ))
    };
    // Nothing given, or standard input that ended: an empty entry would be
    // delivered to a machine as its secret, and fail there instead of here.
    if secrecy::ExposeSecret::expose_secret(&secret).is_empty() {
        anyhow::bail!(
            "nothing was given for {entry:?} -- an empty line, an empty file, or standard input \
             that ended -- and an empty secret is not one. Nothing in the vault was changed"
        );
    }

    let route = output.route(format!("Store {entry} in {}", path.display()));
    let opening = route.add(OPENING);
    let storing = route.add(format!("Store entry {entry}"));
    let writing = route.add("Seal and write the vault");
    route.plan();
    let mut vault = route.run(opening, || opened(config, asking))?;
    route.run(storing, || {
        vault.put(entry, &secret).context("putting it in")
    })?;
    route.run(writing, || write_project(path, &vault))?;

    let mut summary = Summary::new("Entry stored");
    summary.row(["Vault", &path.display().to_string()]);
    summary.row(["Entry", entry]);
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
fn ours(entry: &str) -> Result<()> {
    use atomos_config::schema::units;
    if units::is_name(entry, units::NAME) {
        return Ok(());
    }
    anyhow::bail!(
        "{entry:?} is not a name an entry can have: {}. An underscore is in the names atomos \
         keeps itself -- the internal CA's root and the WireGuard keys, which the build makes \
         and `atomos vault rotate` makes anew",
        units::name_expected(units::NAME)
    )
}

/// Put a secret nobody chose in (Q-224): `length` letters and digits, which
/// nobody sees -- what needs it takes it from the vault.
///
/// # Errors
///
/// If the vault cannot be opened, the name is not usable, the length is out
/// of range, or the file cannot be written.
pub(crate) fn generate(
    config: &Path,
    entry: &str,
    length: usize,
    asking: &Asking,
    output: &Output,
) -> Result<()> {
    let path = &existing(config)?;
    ours(entry)?;
    if !atomos_vault::SECRET_LENGTHS.contains(&length) {
        anyhow::bail!(
            "a secret of {length} characters: --length is between {} and {}",
            atomos_vault::SECRET_LENGTHS.start(),
            atomos_vault::SECRET_LENGTHS.end()
        );
    }
    asked_for_opening(config, asking)?;

    let route = output.route(format!("Generate {entry} in {}", path.display()));
    let opening = route.add(OPENING);
    let making = route.add(format!("Make {length} letters and digits for {entry}"));
    let writing = route.add("Seal and write the vault");
    route.plan();
    let mut vault = route.run(opening, || opened(config, asking))?;
    route.run(making, || {
        let made = atomos_vault::random_secret(length).context("making the secret")?;
        let bytes = SecretBox::new(Box::new(
            secrecy::ExposeSecret::expose_secret(&made)
                .as_bytes()
                .to_vec(),
        ));
        vault.put(entry, &bytes).context("putting it in")
    })?;
    route.run(writing, || write_project(path, &vault))?;

    let mut summary = Summary::new("Entry generated");
    summary.row(["Vault", &path.display().to_string()]);
    summary.row(["Entry", entry]);
    summary.row(["Length", &format!("{length} letters and digits")]);
    summary.row(["Entries", &names(path)?.len().to_string()]);
    output.summary(&summary);
    Ok(())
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
) -> Result<()> {
    let path = &existing(config)?;
    ours(from)?;
    ours(to)?;
    let held = names(path)?;
    if !held.iter().any(|name| name == from) {
        anyhow::bail!(
            "the vault holds no entry called {from:?}; `atomos vault list {}` says what it holds",
            config.display()
        );
    }
    if held.iter().any(|name| name == to) {
        anyhow::bail!(
            "the vault holds an entry called {to:?} already: renaming {from:?} to it would take \
             that secret with no way back. Remove it first, if that is what is meant"
        );
    }
    asked_for_opening(config, asking)?;

    let route = output.route(format!("Rename {from} to {to} in {}", path.display()));
    let opening = route.add(OPENING);
    let renaming = route.add(format!("Rename entry {from} to {to}"));
    let writing = route.add("Seal and write the vault");
    route.plan();
    let mut vault = route.run(opening, || opened(config, asking))?;
    route.run(renaming, || {
        let secret = vault.get(from).context("taking it out")?;
        vault.put(to, &secret).context("putting it in")?;
        vault.remove(from);
        Ok::<_, anyhow::Error>(())
    })?;
    route.run(writing, || write_project(path, &vault))?;

    let mut summary = Summary::new("Entry renamed");
    summary.row(["Vault", &path.display().to_string()]);
    summary.row(["Entry", &format!("{from} is {to} now")]);
    // Where it is still referred to: the project's file and every one of its
    // machines', each of which may name the entry.
    let mut files = vec![config.to_owned()];
    for place in crate::reading::places(Some(config)).unwrap_or_default() {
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
                &format!(
                    "vault:{from} on line(s) {} of {}, which has to say vault:{to}",
                    referenced.join(", "),
                    file.display()
                ),
            ]);
        }
    }
    output.summary(&summary);
    Ok(())
}

/// Open the vault and every entry in it: whether the administrator's key
/// opens it and each entry is what was sealed, said entry by entry.
///
/// # Errors
///
/// If the vault cannot be opened, or an entry does not open.
pub(crate) fn check(config: &Path, asking: &Asking, output: &Output) -> Result<()> {
    let path = &existing(config)?;
    asked_for_opening(config, asking)?;
    let held = names(path)?;

    let route = output.route(format!("Check {}", path.display()));
    let opening = route.add(OPENING);
    let opening_each = route.add(format!("Open each of its {} entries", held.len()));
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

    let mut summary = Summary::new("Vault checked");
    summary.row(["Vault", &path.display().to_string()]);
    summary.row(["Entries", &format!("{}, each opened", held.len())]);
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
) -> Result<()> {
    existing(config)?;
    if !reveal {
        anyhow::bail!(
            "show prints {entry:?} on this terminal, where its scrollback, a shell's history of \
             it and a screen recording keep it: say --reveal to mean that"
        );
    }
    asked_for_opening(config, asking)?;
    let vault = opened(config, asking)?;
    let secret = vault.get(entry).with_context(|| {
        format!(
            "the vault holds no entry called {entry:?}; `atomos vault list {}` says what it holds",
            config.display()
        )
    })?;
    let bytes = secrecy::ExposeSecret::expose_secret(&secret);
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

/// What the passphrase of an administrator's key has to be at least (Q-223):
/// whoever comes by the key's file -- a backup, a laptop left behind -- can
/// try passphrases against it for as long as they like.
const SHORTEST: usize = 12;

/// Whether `passphrase` is one to encrypt an administrator's key under:
/// twelve characters at least, and more than one of them.
pub(crate) fn strong(passphrase: &SecretBox<str>) -> Result<()> {
    let typed = secrecy::ExposeSecret::expose_secret(passphrase);
    anyhow::ensure!(
        !typed.is_empty(),
        "an empty passphrase -- an empty line, or standard input that ended -- encrypts the key \
         under nothing; no key was made"
    );
    let characters = typed.chars().count();
    let distinct = typed
        .chars()
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    if characters < SHORTEST || distinct < 4 {
        anyhow::bail!(
            "that passphrase is too weak for an administrator's key, which whoever comes by its \
             file can try passphrases against: {SHORTEST} characters at least, and not one or \
             two repeated -- a few words do"
        );
    }
    Ok(())
}

/// Make anew what the project derives (round 16, M3.5): the internal CA's
/// root, `ca_root`, or a `WireGuard` key -- named by its entry, or by the
/// network its access is to, or by the link it is an end of, which is both
/// ends' keys -- in place of the one the vault holds, its public part with
/// it; and say which machines are to be built again: each trusts or carries
/// the old one until it is. An entry a person put in is replaced with `set`.
///
/// # Errors
///
/// If there is no vault, a machine of the project does not read, the project
/// derives nothing of that name, or the vault or a file cannot be written.
pub(crate) fn rotate(project: &Path, named: &str, asking: &Asking, output: &Output) -> Result<()> {
    let path = &existing(project)?;
    // Each key the project derives, with the machines that need it.
    let mut derived: BTreeMap<crate::derived::Key, Vec<String>> = BTreeMap::new();
    for (machine, config) in crate::reading::every_machine(project)? {
        for key in crate::derived::needed(&config) {
            derived.entry(key).or_default().push(machine.clone());
        }
    }
    let known: Vec<String> = derived.keys().map(|key| key.entry.clone()).collect();
    let (keys, machines): (Vec<_>, Vec<_>) = derived
        .into_iter()
        .filter(|(key, _)| key.entry == named || key.by == named)
        .unzip();
    anyhow::ensure!(
        !keys.is_empty(),
        "{named:?} is none of what {} derives -- {} -- and what the project does not derive, \
         a person put in: replace it with `atomos vault set {} {named}`",
        project.display(),
        if known.is_empty() {
            "it derives nothing".to_owned()
        } else {
            known.join(", ")
        },
        project.display()
    );
    if let Some(keeping) = keys.iter().find(|key| key.keeps_data()) {
        anyhow::bail!(
            "{} is {}: every backup in the repository is encrypted with it, and one made anew \
             opens none of them. restic changes a repository's key itself, with the old one at \
             hand (`restic key add`, then `restic key remove`)",
            keeping.entry,
            keeping.what
        );
    }
    let mut machines: Vec<String> = machines.into_iter().flatten().collect();
    machines.sort();
    machines.dedup();
    asked_for_opening(project, asking)?;

    let entries = keys
        .iter()
        .map(|key| key.entry.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let route = output.route(format!("Rotate {named}"));
    let making = route.add(format!("Make {entries} anew in {}", path.display()));
    route.plan();
    let files = route.run(making, || {
        let _lock = locked(path, LOCK_WAIT)?;
        crate::derived::renewed(project, &keys, asking)
    })?;

    let mut summary = Summary::new("Rotated");
    summary.row(["Vault", &path.display().to_string()]);
    for (key, file) in keys.iter().zip(&files) {
        summary.section(&key.what);
        summary.row(["Entry", &key.entry]);
        if let Some(file) = file {
            summary.row(["File", &file.display().to_string()]);
        }
    }
    summary.section("Build again");
    summary.row(["Machines", &machines.join(", ")]);
    summary.row([
        "Until then",
        "each trusts or carries the old one; a device or a peer given the public part by hand \
         is given the new one",
    ]);
    output.summary(&summary);
    Ok(())
}

/// The files a client of a machine's PostgreSQL is handed (Q-264), as libpq
/// looks for them in `~/.postgresql/`: its certificate, its key, and the
/// root it checks the server's certificate against.
pub(crate) const POSTGRES_FILES: [&str; 3] = ["postgresql.crt", "postgresql.key", "root.crt"];

const POSTGRES_MOST_DAYS: i64 = 3650;

/// Issue the client `client` of the PostgreSQL of the machines `places` --
/// the machines of one project, every one or the one named -- its
/// certificate (Q-264): by the PostgreSQL clients' authority, whose key is
/// derived from the internal CA's root in the project's vault (Q-285), for
/// `days`, and written into `into` -- `<client>` in the working directory
/// where nothing says -- with its key and the instance's root, under the
/// names libpq looks for.
///
/// Nothing is kept: the vault is read, not written, and a certificate
/// issued again is another, as good as the first.
///
/// # Errors
///
/// If no machine declares the client, the days are none or past the root's
/// end, the vault holds no internal CA, a file is there already, or a file
/// cannot be written.
pub(crate) fn postgres(
    places: &[crate::reading::Place],
    client: &str,
    days: i64,
    into: Option<&Path>,
    asking: &Asking,
    output: &Output,
) -> Result<()> {
    use atomos_vault::authority::{ENTRY, Root, written};

    let Some(home) = places.first().map(crate::reading::Place::home) else {
        anyhow::bail!("there is no machine to issue a client of");
    };
    let path = &existing(home)?;
    let declaring = declaring(places, home, client)?;
    anyhow::ensure!(
        (1..=POSTGRES_MOST_DAYS).contains(&days),
        "a client's certificate is good for 1 to {POSTGRES_MOST_DAYS} days, not {days}"
    );
    let into = into.map_or_else(|| PathBuf::from(client), Path::to_owned);
    if let Some(there) = POSTGRES_FILES
        .iter()
        .map(|file| into.join(file))
        .find(|file| file.exists())
    {
        anyhow::bail!(
            "{} is there already, and a client's files are never written over another's: \
             name another directory with `--into`, or take it away first",
            there.display()
        );
    }
    asked_for_opening(home, asking)?;

    let route = output.route(format!(
        "Issue the PostgreSQL client {client} its certificate"
    ));
    let opening = route.add(OPENING);
    let issuing = route.add(format!("Issue it for {days} days"));
    let writing = route.add(format!("Write it to {}", into.display()));
    route.plan();
    let vault = route.run(opening, || opened(home, asking))?;
    let now = std::time::SystemTime::now();
    let (root, issued) = route.run(issuing, || {
        let entry = vault.get(ENTRY).map_err(|_| {
            anyhow::anyhow!(
                "{} holds no internal CA -- no {ENTRY} -- to issue from: the build of a machine \
                 that serves PostgreSQL to its clients makes one",
                path.display()
            )
        })?;
        let root = Root::read(entry.expose_secret())?;
        let issued = root.postgres_clients(now)?.client(client, days, now)?;
        anyhow::ensure!(
            issued.ends() <= root.ends()?,
            "{days} days is past the internal CA's root, which ends {}: a client's certificate \
             it no longer vouches for is none",
            written(root.ends()?)
        );
        Ok((root, issued))
    })?;
    route.run(writing, || {
        for (file, contents, mode) in [
            (POSTGRES_FILES[0], issued.certificate().to_owned(), 0o644),
            (
                POSTGRES_FILES[1],
                issued.key().expose_secret().to_owned(),
                0o600,
            ),
            (POSTGRES_FILES[2], root.certificate()?, 0o644),
        ] {
            anyhow::ensure!(
                crate::material::keep_file(&into, file, &contents, mode)?,
                "{} appeared while the certificate was being issued; nothing of it was written \
                 over",
                into.join(file).display()
            );
        }
        Ok(())
    })?;

    output.summary(&issued_summary(client, issued.ends(), &declaring, &into));
    Ok(())
}

/// A machine that declares a PostgreSQL client: its name, the databases
/// the client uses there, and the names its server is reached by.
type Declaring = (String, Vec<String>, Vec<String>);

/// Each machine of `places` -- a project's, beside `home` -- that declares
/// the PostgreSQL client `client`: its name, the databases the client uses
/// there, and the names its server is reached by.
///
/// # Errors
///
/// A machine that does not read, or none that declares it.
fn declaring(
    places: &[crate::reading::Place],
    home: &Path,
    client: &str,
) -> Result<Vec<Declaring>> {
    let mut declaring: Vec<Declaring> = Vec::new();
    let mut declared: Vec<String> = Vec::new();
    for place in places {
        let crate::reading::Place::Machine { project, name, .. } = place else {
            continue;
        };
        let (config, _) = crate::reading::assembled(project, name)?;
        let Some(postgres) = &config.postgres else {
            continue;
        };
        for each in &postgres.value.clients {
            if each.name.value != client {
                declared.push(format!("{} on {name}", each.name.value));
                continue;
            }
            declaring.push((
                name.clone(),
                each.databases
                    .iter()
                    .map(|used| used.database.value.clone())
                    .collect(),
                atomos_config::schema::postgres::served_names(&config).unwrap_or_default(),
            ));
        }
    }
    if declaring.is_empty() {
        anyhow::bail!(
            "no machine of {} declares a PostgreSQL client called {client:?}, and a certificate \
             is issued for a client one declares: {}",
            home.display(),
            if declared.is_empty() {
                "none declares any; name one under `postgres.clients`".to_owned()
            } else {
                format!("the clients are {}", declared.join(", "))
            }
        );
    }
    Ok(declaring)
}

/// What `atomos vault postgres` says it issued: `client`'s certificate,
/// good until `ends`, for each machine `declaring` it, written `into`.
fn issued_summary(client: &str, ends: i64, declaring: &[Declaring], into: &Path) -> Summary {
    let mut summary = Summary::new("PostgreSQL client issued");
    summary.row(["Client", client]);
    summary.row(["Good until", &atomos_vault::authority::written(ends)]);
    for (machine, databases, names) in declaring {
        summary.section(machine);
        summary.row(["Databases", &databases.join(", ")]);
        if let Some(name) = names.first() {
            summary.row([
                "Connect with",
                &format!("host={name} user={client} sslmode=verify-full sslnegotiation=direct"),
            ]);
        }
    }
    summary.section("Files");
    for file in POSTGRES_FILES {
        summary.row(["", &into.join(file).display().to_string()]);
    }
    summary.row([
        "",
        "copied to the client's ~/.postgresql/, libpq finds them there",
    ]);
    summary
}

/// Take an entry out.
///
/// # Errors
///
/// If the vault cannot be opened or written, or there is no such entry.
pub(crate) fn remove(config: &Path, entry: &str, asking: &Asking, output: &Output) -> Result<()> {
    let path = &existing(config)?;
    asked_for_opening(config, asking)?;

    let route = output.route(format!("Remove {entry} from {}", path.display()));
    let opening = route.add(OPENING);
    let removing = route.add(format!("Remove entry {entry}"));
    let writing = route.add("Seal and write the vault");
    route.plan();
    let mut vault = route.run(opening, || opened(config, asking))?;
    route.run(removing, || {
        if vault.remove(entry) {
            Ok(())
        } else {
            Err(anyhow::anyhow!(
                "the vault holds no entry called {entry:?}; `atomos vault list {}` says what it \
                 holds",
                config.display()
            ))
        }
    })?;
    route.run(writing, || write_project(path, &vault))?;

    let mut summary = Summary::new("Entry removed");
    summary.row(["Vault", &path.display().to_string()]);
    summary.row(["Entry", entry]);
    summary.row(["Entries", &names(path)?.len().to_string()]);
    output.summary(&summary);
    Ok(())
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
pub(crate) fn list(config: &Path, output: &Output) -> Result<()> {
    let path = &existing(config)?;
    let route = output.route(format!("List {}", path.display()));
    let reading = route.add("Read the entry names, which are in the clear");
    route.plan();
    let names = route.run(reading, || names(path))?;

    let mut summary = Summary::new(format!("Vault {}", path.display()));
    summary.row(["Entries", &names.len().to_string()]);
    if !names.is_empty() {
        summary.section("Names");
        for name in names {
            summary.row([name]);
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
pub(crate) fn names(path: &Path) -> Result<Vec<String>> {
    let written = read_vault(path)?;
    if written.starts_with(project::MAGIC) {
        let sealed = project::read(&written).context(format!("reading {}", path.display()))?;
        return Ok(sealed.names().map(str::to_owned).collect());
    }
    Vault::names(&written).with_context(|| format!("reading {}", path.display()))
}

/// The text of the vault at `path`.
fn read_vault(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).context(format!("cannot read the vault at {}", path.display()))
}

/// The vault beside a configuration, when there is one.
///
/// Asked before anything else — before a passphrase is typed for a vault that
/// is not there — and answered with what makes one.
fn existing(config: &Path) -> Result<PathBuf> {
    let path = beside(config);
    if !path.exists() {
        anyhow::bail!(
            "there is no vault at {}; `atomos vault init {}` makes one, encrypted to the \
             project's administrators",
            path.display(),
            config.display()
        );
    }
    Ok(path)
}

/// How long a build waits for another to be done writing the project's
/// vault: what it writes -- a root, a key, a machine's passphrase -- takes
/// the vault's key derivation and a few files, seconds; a lock held past
/// this is a build stuck, which is said rather than waited on for ever.
pub(crate) const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// The lock of the vault at `path`, taken -- `vault.lock` in the keys
/// directory beside it, which is the operator's and kept out of the
/// repository already: held
/// while what is in the vault is read again, changed and written, so that
/// two builds at once -- two machines of one project -- never write over
/// what the other kept, and a second root is never made beside a first one
/// every machine already trusts. Released when the file is dropped. Waited
/// for, polled, for `wait` at most.
///
/// # Errors
///
/// The lock file cannot be opened or locked, or another holds it past
/// `wait`, naming it.
pub(crate) fn locked(path: &Path, wait: std::time::Duration) -> Result<std::fs::File> {
    let keys = crate::material::beside(path);
    crate::material::make(&keys)?;
    let lock = keys.join("vault.lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock)
        .with_context(|| format!("opening {}", lock.display()))?;
    let began = std::time::Instant::now();
    loop {
        match file.try_lock() {
            Err(std::fs::TryLockError::WouldBlock) => {
                anyhow::ensure!(
                    began.elapsed() < wait,
                    "{} is held by another command writing {}, and was not let go within {} \
                     seconds: a lock is let go when its command ends, so one is still running \
                     on this project -- let it finish, or stop it, and run this again",
                    lock.display(),
                    path.display(),
                    wait.as_secs()
                );
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            taken => {
                return taken
                    .map(|()| file)
                    .map_err(std::io::Error::from)
                    .with_context(|| format!("locking {}", lock.display()));
            }
        }
    }
}

/// Open a vault, with the passphrase already asked for.
pub(crate) fn open(path: &Path, passphrase: &SecretBox<str>) -> Result<Vault> {
    let written = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read the vault at {}", path.display()))?;
    Vault::open(&written, passphrase).with_context(|| format!("opening {}", path.display()))
}

/// Write a vault out, with the mode a file full of secrets has.
pub(crate) fn write(path: &Path, vault: &Vault) -> Result<()> {
    write_text(path, &vault.written().context("sealing the vault")?)
}

/// Write a vault's text out, with the mode a file full of secrets has.
pub(crate) fn write_text(path: &Path, written: &str) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;

    // Written to a new file and moved into place, so that a vault is never
    // half-written: a crash between two writes would otherwise leave a file
    // that opens and is missing entries.
    let beside = path.with_extension("vault.new");
    // Made new, never reused: a file already there -- left by a crash, or put
    // there -- keeps the mode and the owner it has when it is opened, and a
    // link there is followed, so the secrets would land where it points. What
    // is there goes first, and the new file is created exclusively, which
    // does not follow a link.
    match std::fs::remove_file(&beside) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(error)
                .with_context(|| format!("cannot clear {} to write the vault", beside.display()));
        }
        _ => {}
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&beside)
        .with_context(|| format!("cannot write {}", beside.display()))?;
    file.write_all(written.as_bytes())
        .and_then(|()| file.sync_all())
        .with_context(|| format!("cannot write {}", beside.display()))?;
    std::fs::rename(&beside, path)
        .with_context(|| format!("cannot move {} into place", beside.display()))
}

/// Whether two secrets are the same, without saying how they differ.
pub(crate) fn same(one: &SecretBox<str>, other: &SecretBox<str>) -> bool {
    use secrecy::ExposeSecret as _;
    one.expose_secret() == other.expose_secret()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use atomos_cryptography::password::Cost;
    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::{Runtime, Vault, project};
    use secrecy::{ExposeSecret as _, SecretBox};

    use super::{
        Asking, MACHINE_VAULT, Reason, beside, held_alike, held_to, is_before, key_file_from,
        locked, moved, moved_to, names, of_the_machine, opened, passphrase_of, shadow, write,
        write_project,
    };

    fn secret(text: &str) -> SecretBox<Vec<u8>> {
        SecretBox::new(Box::new(text.as_bytes().to_vec()))
    }

    fn wanted(names: &[&str]) -> BTreeMap<String, Vec<Reason>> {
        names
            .iter()
            .map(|name| {
                (
                    (*name).to_owned(),
                    vec![Reason {
                        place: format!("{name}'s field, line 1"),
                        floor: None,
                    }],
                )
            })
            .collect()
    }

    /// A directory of its own, and in it a project's vault holding three
    /// machines' worth of secrets, encrypted to an administrator's key: the
    /// project's file, the asker holding the key open, and the key.
    /// A project's file of one machine, at `project`: what its vault is held
    /// to.
    fn a_project_s_file(project: &Path) {
        std::fs::write(
            project,
            "name: office\nsites:\n  - name: office\n    timezone: Europe/Berlin\nmachines:\n  - \
             name: gw\n    instances: one\n",
        )
        .expect("a project");
    }

    fn a_project_s_vault() -> (tempfile::TempDir, PathBuf, Asking, PrivateKey) {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-machine-vault-")
            .tempdir()
            .expect("a directory of the test's own");
        let project = temporary.path().join("atomos.project.yaml");
        a_project_s_file(&project);
        let key = PrivateKey::generate().expect("a key");
        let mut made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
        for (name, value) in [("pppoe-isp", "line"), ("tsig", "zone"), ("ca_root", "root")] {
            made.put(name, &secret(value)).expect("put");
        }
        write_project(&beside(&project), &made).expect("written");
        let asking = Asking::holding(key.clone(), None);
        (temporary, project, asking, key)
    }

    /// The project's vault beside `project`, opened with `key`.
    fn the_project_s(project: &Path, key: &PrivateKey) -> project::Vault {
        let written = std::fs::read_to_string(beside(project)).expect("the vault");
        project::Vault::open(&written, key).expect("it opens")
    }

    #[test]
    fn a_vault_whose_anchor_does_not_read_is_said_with_its_path() {
        // Only a holder of the key writes one: a word with a space in it is
        // a line no anchor reads back.
        let (_at, project, _, key) = a_project_s_vault();
        let mut vault = the_project_s(&project, &key);
        vault
            .anchored(&project::Anchor {
                founder: Some("two words".to_owned()),
                ..project::Anchor::default()
            })
            .expect("anchored");
        let said = format!(
            "{:#}",
            held_to(&project, &mut vault, &project::Anchor::default()).expect_err("unread")
        );
        assert!(
            said.contains("reading what") && said.contains("atomos.project.vault keeps"),
            "{said}"
        );
    }

    #[test]
    fn a_vault_s_lock_held_by_another_is_said_by_its_file_when_the_wait_is_over() {
        let (at, project, ..) = a_project_s_vault();
        let project = beside(&project);
        let held = locked(&project, std::time::Duration::ZERO).expect("taken");
        let said = format!(
            "{:#}",
            locked(&project, std::time::Duration::ZERO).expect_err("held")
        );
        assert!(
            said.contains(&format!(
                "{} is held by another command",
                at.path().join("atomos.project.keys/vault.lock").display()
            )),
            "{said}"
        );
        drop(held);
        locked(&project, std::time::Duration::ZERO).expect("let go, and taken again");
    }

    #[test]
    fn a_vault_s_lock_held_by_another_is_waited_for_and_taken_once_it_is_let_go() {
        let (_at, project, ..) = a_project_s_vault();
        let project = beside(&project);
        let held = locked(&project, std::time::Duration::ZERO).expect("taken");
        let other = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            drop(held);
        });
        locked(&project, super::LOCK_WAIT).expect("waited for, and taken once let go");
        other.join().expect("the other let it go");
    }

    #[test]
    fn a_machine_s_vault_holds_what_it_refers_to_under_a_passphrase_of_its_own() {
        let (at, project, theirs, key) = a_project_s_vault();
        let keys = at.path().join("atomos.project.keys/gw");

        // Made: what it refers to and nothing else, under a passphrase of its
        // own, which the project's vault keeps.
        let first = of_the_machine(
            &project,
            &theirs,
            "gw",
            &wanted(&["pppoe-isp", "ca_root"]),
            &keys,
        )
        .expect("made");
        assert!(first.made);
        assert_eq!(
            first
                .holds
                .iter()
                .map(|(entry, _)| entry.as_str())
                .collect::<Vec<_>>(),
            ["ca_root", "pppoe-isp"]
        );
        assert_eq!(first.path, keys.join(MACHINE_VAULT));
        let project_s = the_project_s(&project, &key);
        let kept = project_s.get(&passphrase_of("gw")).expect("its passphrase");
        assert_eq!(
            kept.expose_secret().as_slice(),
            first.passphrase.expose_secret().as_bytes()
        );
        let own = Vault::open(&first.written, &first.passphrase).expect("opens by its own");
        assert_eq!(
            own.get("pppoe-isp")
                .expect("held")
                .expose_secret()
                .as_slice(),
            b"line"
        );
        assert!(!own.holds("tsig"), "another machine's secret is not in it");
        assert!(
            !first.written.starts_with(project::MAGIC),
            "a machine's vault is sealed under its passphrase, not encrypted to a key"
        );
        assert!(
            first
                .said()
                .contains("ca_root (for ca_root's field, line 1), pppoe-isp (for")
                && first.said().contains("made"),
            "{}",
            first.said()
        );

        // Nothing changed: the same bytes, so that the image is the same.
        let again = of_the_machine(
            &project,
            &theirs,
            "gw",
            &wanted(&["pppoe-isp", "ca_root"]),
            &keys,
        )
        .expect("again");
        assert!(!again.made);
        assert_eq!(again.written, first.written);

        // An entry it no longer refers to goes; one changed in the project's
        // is changed in it; and its master key -- its runtime vault's key --
        // stays.
        let mut project_s = the_project_s(&project, &key);
        project_s.put("ca_root", &secret("renewed")).expect("put");
        write_project(&beside(&project), &project_s).expect("written");
        let changed =
            of_the_machine(&project, &theirs, "gw", &wanted(&["ca_root"]), &keys).expect("changed");
        assert_ne!(changed.written, first.written);
        let own_now = Vault::open(&changed.written, &changed.passphrase).expect("opens");
        assert!(!own_now.holds("pppoe-isp"));
        assert_eq!(
            own_now
                .get("ca_root")
                .expect("held")
                .expose_secret()
                .as_slice(),
            b"renewed"
        );
        // A rebuilt machine opens what it kept on its pool.
        let mut runtime = Runtime::create(own.runtime_key().expect("a key")).expect("made");
        runtime.put("ssh_host", &secret("host key")).expect("put");
        let kept_on_the_pool = runtime.written().expect("written");
        let reopened = Runtime::open(&kept_on_the_pool, own_now.runtime_key().expect("a key"))
            .expect("the runtime vault opens after the change");
        assert!(reopened.holds("ssh_host"));

        // A kept vault whose passphrase the project's vault lost is said,
        // and nothing is made in its place.
        let mut project_s = the_project_s(&project, &key);
        project_s.remove(&passphrase_of("gw"));
        write_project(&beside(&project), &project_s).expect("written");
        let error = of_the_machine(&project, &theirs, "gw", &wanted(&["ca_root"]), &keys)
            .map(|_| ())
            .expect_err("refused");
        assert!(
            atomos_journal::said(error.as_ref()).contains("no longer holds"),
            "{}",
            atomos_journal::said(error.as_ref())
        );
        assert!(
            !the_project_s(&project, &key).holds(&passphrase_of("gw")),
            "no new passphrase was kept for it"
        );
    }

    #[test]
    fn a_secret_short_of_its_field_s_floor_is_refused_as_the_build_reads_it() {
        // The SAE floor (the cryptography standard of 2026-12-13): eleven
        // characters refused, naming the entry and the field and never the
        // secret, nothing kept; twelve taken. The same entry under a field
        // without a floor is taken as it is.
        use atomos_config::schema::secret_floor::{Floor, WIFI_PASSPHRASE};
        let (at, project, theirs, key) = a_project_s_vault();
        let keys = at.path().join("atomos.project.keys/gw");
        let as_a_passphrase = |floor| {
            BTreeMap::from([(
                "home-wifi".to_owned(),
                vec![Reason {
                    place: "networks.wifi.passphrase, line 9".to_owned(),
                    floor,
                }],
            )])
        };
        let floor = Floor::of(WIFI_PASSPHRASE);
        assert!(floor.is_some(), "the SAE floor");
        let mut project_s = the_project_s(&project, &key);
        project_s
            .put("home-wifi", &secret("eleven char"))
            .expect("put");
        write_project(&beside(&project), &project_s).expect("written");
        let said = of_the_machine(&project, &theirs, "gw", &as_a_passphrase(floor), &keys)
            .map(|_| ())
            .expect_err("refused");
        let said = format!("{said:#}");
        assert!(
            said.contains("\"home-wifi\", which networks.wifi.passphrase, line 9 refers to")
                && said.contains("shorter than the 12 characters"),
            "{said}"
        );
        assert!(
            !said.contains("eleven char"),
            "the secret is never said: {said}"
        );
        assert!(!keys.join(MACHINE_VAULT).exists(), "nothing kept");
        of_the_machine(&project, &theirs, "gw", &as_a_passphrase(None), &keys)
            .expect("no floor where the field has none");

        let mut project_s = the_project_s(&project, &key);
        project_s
            .put("home-wifi", &secret("twelve chars"))
            .expect("put");
        write_project(&beside(&project), &project_s).expect("written");
        of_the_machine(&project, &theirs, "gw", &as_a_passphrase(floor), &keys)
            .expect("twelve characters reach it");
    }

    #[test]
    fn the_administrator_s_key_is_where_the_variable_or_home_says() {
        assert_eq!(
            key_file_from(Some("/keys/mine".into()), Some("/home/ada".into())).expect("named"),
            PathBuf::from("/keys/mine")
        );
        assert_eq!(
            key_file_from(Some("".into()), Some("/home/ada".into())).expect("home"),
            PathBuf::from("/home/ada/.ssh/id_atomos")
        );
        let said = format!("{:#}", key_file_from(None, None).expect_err("nowhere"));
        assert!(said.contains("ATOMOS_ADMIN_KEY"), "{said}");
    }

    #[test]
    fn a_vault_sealed_under_a_passphrase_opens_only_once_moved_to_the_keys_given() {
        let at = tempfile::Builder::new()
            .prefix("atomos-vault-moved-")
            .tempdir()
            .expect("a directory of the test's own");
        let project = at.path().join("atomos.project.yaml");
        a_project_s_file(&project);
        let key = PrivateKey::generate().expect("a key");
        let passphrase = SecretBox::new(Box::from("the passphrase of before"));
        let mut old = Vault::create(&passphrase, Cost::DEFAULT).expect("a vault");
        old.put("isp", &secret("the line")).expect("put");
        let path = beside(&project);
        write(&path, &old).expect("written");
        assert!(is_before(&path));

        // No verb opens it as it is: `vault move` says whom it goes to.
        let asking = Asking::holding(key.clone(), Some("the passphrase of before"));
        let error = opened(&project, &asking)
            .map(|_| ())
            .expect_err("not moved");
        assert!(
            atomos_journal::said(error.as_ref()).contains("`atomos vault move"),
            "{}",
            atomos_journal::said(error.as_ref())
        );

        // A passphrase that does not open it: the vault left as it was.
        let public = [key.public().expect("public")];
        let wrong = Asking::holding(key.clone(), Some("not the passphrase"));
        assert!(moved_to(&project, &public, &key, &wrong).is_err());
        assert!(is_before(&path));

        let moved = moved_to(&project, &public, &key, &asking).expect("moved");
        assert!(!is_before(&path));
        assert_eq!(
            moved.get("isp").expect("held").expose_secret().as_slice(),
            b"the line"
        );
        assert_eq!(
            opened(&project, &asking)
                .expect("opens")
                .names()
                .collect::<Vec<_>>(),
            ["isp"]
        );
    }

    #[test]
    fn a_machine_s_vault_says_what_it_holds_and_what_it_lacks() {
        let (at, project, theirs, _) = a_project_s_vault();
        let keys = at.path().join("atomos.project.keys/fw");
        let empty = of_the_machine(&project, &theirs, "fw", &wanted(&[]), &keys).expect("made");
        assert!(empty.said().contains("holds nothing"), "{}", empty.said());
        let again = of_the_machine(&project, &theirs, "fw", &wanted(&[]), &keys).expect("kept");
        assert!(
            !again.said().contains("made by this build"),
            "{}",
            again.said()
        );
        let error = of_the_machine(&project, &theirs, "fw", &wanted(&["absent"]), &keys)
            .map(|_| ())
            .expect_err("not held");
        assert!(
            atomos_journal::said(error.as_ref()).contains("holds no entry called \"absent\""),
            "{}",
            atomos_journal::said(error.as_ref())
        );
    }

    #[test]
    fn a_test_s_copy_of_a_machine_s_vault_opens_under_its_own_passphrase_only() {
        let at = tempfile::Builder::new()
            .prefix("atomos-vault-shadow-")
            .tempdir()
            .expect("a directory of the test's own");
        let path = at.path().join("vault");
        let own = SecretBox::new(Box::from("the machine's own passphrase"));
        let mut made = Vault::create(&own, Cost::DEFAULT).expect("a vault");
        made.put("isp", &secret("the line")).expect("put");
        write(&path, &made).expect("written");
        let (copy, run, opened) = shadow(&path, Some(&own), &Asking::new(true)).expect("copied");
        assert!(opened.holds("isp"));
        let reopened = Vault::open(&copy, &run).expect("the copy opens with the run's");
        assert!(reopened.holds("isp"));
        assert!(
            Vault::open(&copy, &own).is_err(),
            "and not with the machine's"
        );
    }

    #[test]
    fn a_vault_not_there_or_damaged_is_said_by_its_file() {
        let at = tempfile::Builder::new()
            .prefix("atomos-vault-unread-")
            .tempdir()
            .expect("a directory of the test's own");
        let project = at.path().join("atomos.project.yaml");
        let asking = Asking::holding(PrivateKey::generate().expect("a key"), None);
        let said = format!(
            "{:#}",
            opened(&project, &asking).map(|_| ()).expect_err("none")
        );
        assert!(said.contains("cannot read the vault at"), "{said}");
        assert!(names(&beside(&project)).is_err());
        std::fs::write(beside(&project), "atomos project vault\nnot a line\n").expect("written");
        let said = format!("{:#}", names(&beside(&project)).expect_err("damaged"));
        assert!(said.contains("reading"), "{said}");
    }

    #[test]
    fn a_move_that_the_key_does_not_open_or_that_changed_an_entry_is_not_written() {
        let at = tempfile::Builder::new()
            .prefix("atomos-vault-unmoved-")
            .tempdir()
            .expect("a directory of the test's own");
        let path = at.path().join("atomos.project.vault");
        let passphrase = SecretBox::new(Box::from("the passphrase of before"));
        let mut old = Vault::create(&passphrase, Cost::DEFAULT).expect("a vault");
        old.put("isp", &secret("the line")).expect("put");
        write(&path, &old).expect("written");
        let written = std::fs::read_to_string(&path).expect("read");
        let key = PrivateKey::generate().expect("a key");
        let other = PrivateKey::generate().expect("another");
        let said = format!(
            "{:#}",
            moved(
                (&path, &project::Anchor::default()),
                &written,
                &passphrase,
                &[other.public().expect("public")],
                &key
            )
            .map(|_| ())
            .expect_err("not ours")
        );
        assert!(said.contains("does not open with your key"), "{said}");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), written);

        let mut different =
            project::Vault::create(&[key.public().expect("public")]).expect("a vault");
        different.put("isp", &secret("another line")).expect("put");
        let said = format!(
            "{:#}",
            held_alike(&old, &different, &["isp".to_owned()]).expect_err("differs")
        );
        assert!(said.contains("not what it was once moved"), "{said}");
    }

    #[test]
    fn a_vault_that_cannot_be_read_is_named_before_any_passphrase_is_tried() {
        let at = tempfile::tempdir().expect("a directory");
        let missing = at.path().join("atomos.project.vault");
        let refused = super::open(&missing, &secrecy::SecretBox::new(Box::from("unused")))
            .expect_err("nothing to open");
        assert!(
            refused
                .to_string()
                .starts_with(&format!("cannot read the vault at {}", missing.display())),
            "{}",
            atomos_journal::said(refused.as_ref())
        );
    }
}

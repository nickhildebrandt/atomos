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
use atomos_output::{Output, Summary};
use atomos_secret::{Buffer, SecretBox};
use atomos_vault::administrator::PrivateKey;
use atomos_vault::{Vault, project};
use atomos_yaml_edit::Replacement;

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
}

impl Asking {
    /// Under `--yes` or not.
    pub(crate) fn new(yes: bool) -> Self {
        Self {
            yes,
            key: std::sync::Mutex::new(None),
            opened: std::sync::Mutex::new(None),
        }
    }

    /// One holding `key` open already: what a test opens a vault with,
    /// nobody asked.
    #[cfg(test)]
    pub(crate) fn holding(key: PrivateKey) -> Self {
        let asking = Self::new(true);
        *asking
            .opened
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(key);
        asking
    }

    /// Whether `--yes` says nobody is there to ask.
    pub(crate) fn yes(&self) -> bool {
        self.yes
    }

    /// Before the first step: whether every answer the command needs can be
    /// had. Under `--yes` nobody is asked, so they come from standard input --
    /// which, when it is the terminal, is a person after all.
    pub(crate) fn ready(&self, answers: &[&str]) -> Result<(), Error> {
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
    pub(crate) fn secret(what: &str) -> Result<SecretBox<str>, Error> {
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

/// Write the project's vault out, as [`write()`] does a machine's.
///
/// # Errors
///
/// It cannot be sealed, or the file cannot be written.
pub(crate) fn write_project(path: &Path, vault: &project::Vault) -> Result<(), Error> {
    write_text(path, &vault.written().context("sealing the vault")?)
}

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
    let mut vault = opened_unanchored(project, key)?;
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
    let mut vault = opened_unanchored(project.file(), &administrator_key(asking)?)?;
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

/// The project's vault beside `project`, opened with `key`, held to
/// nothing: what a renewal cut short finishes from, its file a step ahead
/// of its vault, and holds to the file itself.
///
/// # Errors
///
/// As [`opened`].
pub(crate) fn opened_unanchored(project: &Path, key: &PrivateKey) -> Result<project::Vault, Error> {
    let path = beside(project);
    let written = read_vault(&path)?;
    project::Vault::open(&written, key).with_context(|| format!("opening {}", path.display()))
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

/// [`anchor_for`] the project's file as it is.
///
/// # Errors
///
/// A file that cannot be read, or does not read.
pub(crate) fn anchor_now(project: &Path) -> Result<project::Anchor, Error> {
    anchor_for(project, &crate::reading::hand_written(project)?)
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
) -> Result<(String, SecretBox<str>, Vault), Error> {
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

/// The vault at `path` as it is written, the passphrase it opens with --
/// `opened`, or asked for, or read from standard input under `--yes` -- and
/// the vault, opened from that very text: what a test hands an image fitted
/// for a test already, which carries the vault it was built with itself,
/// and what the test stands in for reads its own secret from. The vault is
/// neither changed nor handed to anything.
///
/// # Errors
///
/// A vault that cannot be read or opened with what was given.
pub(crate) fn as_written(
    path: &Path,
    opened: Option<&SecretBox<str>>,
    asking: &Asking,
) -> Result<(String, SecretBox<str>, Vault), Error> {
    let passphrase = if let Some(passphrase) = opened {
        SecretBox::new(Box::from(passphrase.expose_secret()))
    } else {
        asking.ready(&["the vault's passphrase"])?;
        Asking::secret("the vault's passphrase")?
    };
    let written = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read the vault at {}", path.display()))?;
    let vault = Vault::open(&written, &passphrase)
        .with_context(|| format!("opening {}", path.display()))?;
    Ok((written, passphrase, vault))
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

/// A machine of a project's own vault (round 15, the project's vaults): kept
/// in its keys directory as `vault`, and brought up to date at every build --
/// the entries its configuration gives a reason for, as the project's vault
/// holds them now, and no other. Sealed under the machine's own passphrase,
/// which the project's vault keeps as `passphrase_<machine>`, made the first
/// time: one machine's vault opens nothing of another's.
///
/// Kept rather than made again: the key the device vault on its pool is
/// wrapped with is derived from the unlock key this vault is opened with
/// (D-20261224-0120) -- its passphrase under its header's salt, or the
/// device's own key, under which the device keeps this vault's master key
/// wrapped -- and a new vault at every build, a new salt and a new master
/// key, would be a machine that cannot open what it kept.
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
    /// Whether it was made by this build, and its passphrase with it.
    pub(crate) made: bool,
}

impl MachineVault {
    /// What a build says the moment it made the pair, whatever becomes of
    /// the build after it: where the vault is, and that every later build
    /// of the machine needs it. `None` for a pair that was there.
    pub(crate) fn pair_made(&self, project: &Path) -> Option<String> {
        self.made.then(|| {
            format!(
                "the machine's vault, {}, and its passphrase in {} were made by this build: every \
                 later build of the machine, on this computer or another, needs this vault -- \
                 keep its keys directory, {}",
                self.path.display(),
                beside(project).display(),
                self.path.parent().unwrap_or(&self.path).display()
            )
        })
    }

    /// What a build says of it: where it is, what it holds -- each entry for
    /// the configuration's reason -- and where its passphrase is.
    pub(crate) fn said(&self) -> String {
        format!(
            "the image carries the machine's own vault, {}, which holds {}: the entries its \
             configuration refers to, and no other of the project's. Its passphrase is in the \
             project's vault",
            self.path.display(),
            if self.holds.is_empty() {
                "nothing".to_owned()
            } else {
                self.holds
                    .iter()
                    .map(|(entry, reasons)| format!("{entry} (for {})", reasons.join(", ")))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        )
    }
}

/// The name of a machine's passphrase in its project's vault.
pub(crate) fn passphrase_of(machine: &str) -> String {
    format!("passphrase_{machine}")
}

/// What a machine's vault is called in its keys directory.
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

/// [`MachineVault`], made or brought up to date from the vault of
/// `project`, opened with the administrator's key ([`opened_as_read`]), for
/// the machine `name` whose configuration refers to `wanted` -- each entry
/// with the fields that refer to it -- kept in `keys`. Each secret is held
/// to the floor of every field that refers to it as it is read: here is
/// where a build reads the vault.
///
/// The machine's vault and its passphrase in the project's vault are one
/// pair ([`paired`]): both made by the machine's first build, under the
/// project vault's lock, and afterwards both there -- one without the other
/// is refused before anything is written.
///
/// # Errors
///
/// A project vault that does not open, one of the pair without the other,
/// an entry the machine refers to that the project's vault does not hold, a
/// secret short of a floor, or a file that cannot be written.
pub(crate) fn of_the_machine(
    project: &crate::reading::Resolution,
    asking: &Asking,
    name: &str,
    wanted: &BTreeMap<String, Vec<Reason>>,
    keys: &Path,
) -> Result<MachineVault, Error> {
    let vault_path = beside(project.file());
    let entry = passphrase_of(name);
    let path = keys.join(MACHINE_VAULT);
    let mut theirs = opened_as_read(project, asking)?;
    let mut kept = kept_at(&path)?;
    // A pair to be made is made under the vault's lock, both read again once
    // it is held: another build writing the project's vault meanwhile --
    // another machine's passphrase, a root -- keeps what it wrote, and a
    // second build of this machine at once finds the first one's pair.
    let _lock = if theirs.holds(&entry) {
        None
    } else {
        let lock = locked(&vault_path, LOCK_WAIT, &atomos_monotonic::Monotonic)?;
        theirs = opened_as_read(project, asking)?;
        kept = kept_at(&path)?;
        Some(lock)
    };
    let made = !theirs.holds(&entry);
    paired(made, kept.is_some(), (project.file(), name), keys)?;
    let secrets = within_their_floors(&theirs, &vault_path, wanted)?;
    let own: SecretBox<str> = if made {
        atomos_vault::random_passphrase().context("the machine's passphrase")?
    } else {
        let own = theirs.get(&entry).context("the machine's passphrase")?;
        // Read in place, never copied but into its box: a copy refused as
        // no text would go unwiped.
        std::str::from_utf8(own.expose_secret())
            .map(SecretBox::from)
            .context("the machine's passphrase is text")?
    };
    crate::material::make(keys)?;
    let (mut vault, held) = match &kept {
        Some(kept) => (
            Vault::open(kept, &own).with_context(|| {
                format!(
                    "{} does not open by {entry} of {}: the two are no pair, or the vault is \
                     damaged. A vault of an earlier pair, from before {name} was set up anew \
                     elsewhere, is replaced by the keys directory of the computer whose build \
                     made the passphrase the project's vault holds now",
                    path.display(),
                    vault_path.display()
                )
            })?,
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
    for (wanted, secret) in &secrets {
        let same = vault.get(wanted).is_ok_and(|held| {
            atomos_cryptography::secret::equal(held.expose_secret(), secret.expose_secret())
        });
        if !same {
            vault.put(wanted, secret).context("putting it in")?;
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
    if made {
        // The vault first, its passphrase second: a build stopped between
        // the two leaves a vault on this computer that nothing opens and no
        // image carries, refused by its path at the next build -- never a
        // passphrase in the project's vault, which every computer shares,
        // for a vault that was never written.
        theirs
            .put_generated(&entry, &Buffer::from(own.expose_secret().as_bytes()))
            .context("keeping the machine's passphrase")?;
        write_project(&vault_path, &theirs)?;
    }
    Ok(MachineVault {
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

/// A secret a machine refers to: its entry's name, and the secret as the
/// project's vault holds it.
type Referred<'w> = (&'w String, Buffer);

/// Every secret the machine refers to, as `theirs` -- the project's vault at
/// `vault_path` -- holds it, each held to the floor of every field that
/// refers to it: read before anything is written.
///
/// # Errors
///
/// An entry the project's vault does not hold, or a secret short of a floor.
fn within_their_floors<'w>(
    theirs: &project::Vault,
    vault_path: &Path,
    wanted: &'w BTreeMap<String, Vec<Reason>>,
) -> Result<Vec<Referred<'w>>, Error> {
    let mut secrets = Vec::with_capacity(wanted.len());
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
        secrets.push((wanted, secret));
    }
    Ok(secrets)
}

/// [`paired`] as the project's vault beside `project` and the keys directory
/// `keys` keep the pair of the machine `name` now: what a build holds before
/// it writes anything, so that a build on another computer stops before it
/// issues, derives or makes a thing. By the project vault's names, which are
/// in the clear (decision 0012): nobody is asked anything for it, and a build
/// without an administrator's key is held to it as well. [`of_the_machine`]
/// holds it again under the lock, with the vault opened, where the pair is
/// made.
///
/// # Errors
///
/// As [`paired`], or a vault that cannot be read.
pub(crate) fn paired_as_kept(project: &Path, name: &str, keys: &Path) -> Result<(), Error> {
    let made = !names(&beside(project))?.contains(&passphrase_of(name));
    let kept = kept_at(&keys.join(MACHINE_VAULT))?.is_some();
    paired(made, kept, (project, name), keys)
}

/// The machine's vault kept at `path`, or `None` where there is none.
fn kept_at(path: &Path) -> Result<Option<String>, Error> {
    match std::fs::read_to_string(path) {
        Ok(kept) => Ok(Some(kept)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

/// The machine `name`'s vault in `keys` and its passphrase in the vault of
/// the project whose file is `project` as one pair: both to be made, where
/// the passphrase is `made` now, or both there. Either one alone is refused,
/// nothing written: another vault, or another passphrase, is a machine that
/// cannot open what it keeps on its pool, whose key is derived from the
/// unlock key the vault is opened with.
///
/// # Errors
///
/// A vault kept without its passphrase, or a passphrase without its vault,
/// each said with the way out.
fn paired(
    made: bool,
    kept: bool,
    (project, name): (&Path, &str),
    keys: &Path,
) -> Result<(), Error> {
    let entry = passphrase_of(name);
    let vault_path = beside(project);
    let path = keys.join(MACHINE_VAULT);
    anyhow::ensure!(
        !(made && kept),
        "{} is the vault of the machine {name}, sealed under {entry}, which {} does not hold. \
         Nothing has been written. Put the entry back: the project's vault as it was in its \
         repository's history holds it, and a new vault would be a machine that cannot open \
         what it keeps on its pool. Where no build of {name} ever finished -- one stopped \
         while it made the vault -- no image carries this one and nothing opens it: remove it, \
         and the next build makes both",
        path.display(),
        vault_path.display()
    );
    anyhow::ensure!(
        made || kept,
        "{} holds {entry}, so the machine {name} was built before, and its vault is not at {}. \
         Nothing has been written. Bring the machine's keys directory from the computer that \
         built {name}, whole, to {}: its vault is the one the machine opens what it keeps on its \
         pool by. \
         Only for a machine set up anew: `atomos vault delete {} {entry}`, and the next build \
         makes a new vault and passphrase -- what an installed {name} keeps on its pool is \
         then opened by no image built after it",
        vault_path.display(),
        path.display(),
        keys.display(),
        project.display()
    );
    Ok(())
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
    if path.exists() {
        anyhow::bail!(
            "{} is already a vault. Making a new one here would take every secret in it with \
             no way back",
            path.display()
        );
    }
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
    let anchor = anchor_of(&display, &read);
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
/// If the vault cannot be opened, the name is not usable, the length of a
/// secret drawn is out of bounds, nothing was given, or the file cannot be
/// written.
pub(crate) fn set(
    config: &Path,
    entry: &str,
    given: Given<'_>,
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    let path = &existing(config)?;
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
            let typed = Asking::secret(&format!("the secret for {entry:?}"))?;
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
    let mut vault = route.run(opening, || opened(config, asking))?;
    route.run(storing, || {
        vault.put(entry, &secret).context("putting it in")
    })?;
    route.run(writing, || write_project(path, &vault))?;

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
    if atomos_brake::kept::is_name(entry, atomos_brake::kept::NAME) {
        return Ok(());
    }
    anyhow::bail!(
        "{entry:?} is not a name an entry can have: {}. An underscore is in the names atomos \
         keeps itself -- the internal CA's root and the WireGuard keys, which the build makes \
         and `atomos key rotate` makes anew",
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
    unmade(path, from)?;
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
    // Read once for the command (§14b): what the vault is held to, and the
    // machines' files that may name the entry.
    let project = crate::reading::resolution(config)?;
    asked_for_opening(config, asking)?;

    let route = output.route(format!("Rename {from} to {to} in {}", path.display()));
    let opening = route.add(OPENING);
    let renaming = route.add(format!("Rename entry {from} to {to}"));
    let writing = route.add("Seal and write the vault");
    route.plan();
    let mut vault = route.run(opening, || opened_as_read(&project, asking))?;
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
pub(crate) fn verify(config: &Path, asking: &Asking, output: &Output) -> Result<(), Error> {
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
) -> Result<(), Error> {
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

/// Destroy an entry and the secret it holds: never one atomos made for a
/// workload ([`unmade`]).
///
/// # Errors
///
/// If the vault cannot be opened or written, there is no such entry, or
/// atomos made it for a workload.
pub(crate) fn delete(
    config: &Path,
    entry: &str,
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    let path = &existing(config)?;
    unmade(path, entry)?;
    asked_for_opening(config, asking)?;

    let route = output.route(format!("Delete {entry} from {}", path.display()));
    let opening = route.add(OPENING);
    let removing = route.add(format!("Delete entry {entry}"));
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

    let mut summary = Summary::new("Entry deleted");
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
pub(crate) fn list(config: &Path, output: &Output) -> Result<(), Error> {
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
            summary.line(name);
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
/// every machine already trusts ([`crate::material::locked`]). Let go the
/// moment it is dropped. Waited for, polled on `clock`, for `wait` at
/// most.
///
/// # Errors
///
/// The lock file cannot be opened or locked, or another holds it past
/// `wait`, naming it.
pub(crate) fn locked(
    path: &Path,
    wait: std::time::Duration,
    clock: &dyn atomos_monotonic::Clock,
) -> Result<atomos_syscall_process::locked::Locked, Error> {
    let keys = crate::material::beside(path);
    crate::material::make(&keys)?;
    crate::material::locked(
        &keys.join("vault.lock"),
        &format!("writing {} of this project", path.display()),
        wait,
        clock,
    )
}

/// Open a vault, with the passphrase already asked for.
pub(crate) fn open(path: &Path, passphrase: &SecretBox<str>) -> Result<Vault, Error> {
    let written = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read the vault at {}", path.display()))?;
    Vault::open(&written, passphrase).with_context(|| format!("opening {}", path.display()))
}

/// Write a vault out, with the mode a file full of secrets has.
pub(crate) fn write(path: &Path, vault: &Vault) -> Result<(), Error> {
    write_text(path, &vault.written().context("sealing the vault")?)
}

/// Write a vault's text out, for its owner alone: whole, by the one writer
/// of every file atomos replaces (`atomos_yaml_edit::replaced`) --
/// written beside it under a name of its own, synced and renamed over it,
/// so that a vault is never half-written and a crash leaves the old one.
/// A file a crash left beside it is taken away, never reused; a link in
/// the vault's place is refused, never followed.
///
/// # Errors
///
/// The vault cannot be read or written, or is a link.
pub(crate) fn write_text(path: &Path, written: &str) -> Result<(), Error> {
    let writing = || format!("writing the vault at {}", path.display());
    let replacement =
        Replacement::of(path, Some(written.to_owned()), 0o600).with_context(writing)?;
    atomos_yaml_edit::replaced(&[replacement]).with_context(writing)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use atomos_cryptography::password::Cost;
    use atomos_monotonic::Moved;
    use atomos_secret::{Buffer, SecretBox};
    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::{DeviceVault, Vault, project};

    use super::{
        Asking, Given, MACHINE_VAULT, Reason, anchor_now, beside, delete, existing, generations,
        held_to, key_file_from, locked, made_by, names, of_the_machine, opened, opened_as_read,
        paired_as_kept, passphrase_of, read_secret, rename, set, shadow, strong, write,
        write_project,
    };
    use crate::material::tests::LettingGo;

    /// What `strong` says of `passphrase`: `None` where it is taken.
    fn judged(passphrase: &str) -> Option<String> {
        strong(&SecretBox::from(passphrase.to_owned().into_boxed_str()))
            .err()
            .map(|error| atomos_error::said(&*error))
    }

    #[test]
    fn an_administrator_s_passphrase_is_held_to_the_policy_s_standard() {
        assert_eq!(judged("tulips under a violet harbour"), None);
        let said = judged("abc123abc123").expect("refused");
        assert!(
            said.starts_with("that passphrase is too weak for an administrator's key")
                && said.contains("needs at least 15")
                && said.ends_with("; no key was made"),
            "{said}"
        );
        // On the list, and a word of atomos's.
        assert!(
            judged("qwertyuiopasdfghjkl").is_some_and(|said| said.contains("breaches")),
            "a listed password is taken"
        );
        assert!(
            judged("atomos-atomos-2026").is_some_and(|said| said.contains("\"atomos\"")),
            "atomos's own name is taken"
        );
        // Empty, and typed in another form than its normal one.
        assert!(judged("").is_some_and(|said| said.starts_with("an empty passphrase")));
        assert!(
            judged("tulips under a violet \u{FB01}eld")
                .is_some_and(|said| said.contains("OpenSSH")),
            "a passphrase OpenSSH would read otherwise is taken"
        );
    }

    fn secret(text: &str) -> Buffer {
        Buffer::from(text.as_bytes())
    }

    /// Requirement: `vault set` keeps what a file or standard input gives,
    /// every byte to its end, and says a read's failure (CLI-026). The
    /// bytes are read into secret memory alone: atomos-secret's
    /// `a_whole_is_read_into_secret_memory_alone_and_kept_where_it_lies`.
    /// Technique: a secret past the first room, with a line's end and a
    /// zero byte, and a failing reader. Oracle: the bytes given; the
    /// reader's error kind.
    #[test]
    fn a_secret_given_is_read_whole_and_a_failure_is_said() {
        /// A reader whose every read fails.
        struct Failing;
        impl std::io::Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        let given: Vec<u8> = (0..=u8::MAX).cycle().take(3000).collect();
        let read = read_secret(&mut given.as_slice()).expect("read");
        assert_eq!(read.expose_secret(), given.as_slice());
        let failed = read_secret(&mut Failing).expect_err("failed");
        assert_eq!(failed.kind(), std::io::ErrorKind::BrokenPipe);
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
        made.anchored(&anchor_now(&project).expect("an anchor"))
            .expect("anchored");
        for (name, value) in [("pppoe-isp", "line"), ("tsig", "zone"), ("ca_root", "root")] {
            made.put(name, &secret(value)).expect("put");
        }
        write_project(&beside(&project), &made).expect("written");
        let asking = Asking::holding(key.clone());
        (temporary, project, asking, key)
    }

    /// The project's vault beside `project`, opened with `key`.
    fn the_project_s(project: &Path, key: &PrivateKey) -> project::Vault {
        let written = std::fs::read_to_string(beside(project)).expect("the vault");
        project::Vault::open(&written, key).expect("it opens")
    }

    /// The project whose file is `file`, as a command reads it.
    fn as_read(file: &Path) -> std::sync::Arc<crate::reading::Resolution> {
        crate::reading::resolution(file).expect("the project")
    }

    /// Verifies: REQ-CLUSTER-141. Technique: partition of an entry's maker
    /// (a person, `--generate`, the build for a workload). Oracle: Do 4's "never by a person" -- an
    /// entry made for a workload is neither set nor renamed by hand, and
    /// says what changes it; the others are a person's to change, and
    /// each entry's active generation is read in the clear.
    #[test]
    fn an_entry_made_for_a_workload_is_never_set_renamed_or_removed_by_hand() {
        let (_at, project, asking, key) = a_project_s_vault();
        let mut vault = the_project_s(&project, &key);
        vault
            .put_generated("drawn", &secret("random"))
            .expect("put");
        vault
            .put_made("shop-key", &secret("made"), 60)
            .expect("made");
        write_project(&beside(&project), &vault).expect("written");
        let output = atomos_output::Output::new(false);
        let given = || Given::File(Path::new("/nonexistent/secret"));
        for refused in [
            set(&project, "shop-key", given(), &asking, &output).expect_err("made for a workload"),
            rename(&project, ("shop-key", "other"), &asking, &output)
                .expect_err("made for a workload"),
            delete(&project, "shop-key", &asking, &output).expect_err("made for a workload"),
        ] {
            let said = atomos_error::said(refused.as_ref());
            assert!(
                said.contains(
                    "atomos made \"shop-key\", and nobody sets, renames or removes it by hand"
                ) && said.contains("`atomos key rotate workload-secret --of shop-key`"),
                "{said}"
            );
        }
        // A person's and a drawn value pass the check, to fail on the file
        // named, which is no file.
        for entry in ["pppoe-isp", "drawn"] {
            let refused =
                set(&project, entry, given(), &asking, &output).expect_err("no such file");
            let said = atomos_error::said(refused.as_ref());
            assert!(said.contains("/nonexistent/secret"), "{said}");
        }
        // Nothing was removed: the entry is there, at its generation.
        let held = generations(&beside(&project)).expect("read");
        assert_eq!(
            held.get("shop-key").map(|kept| kept.active().generation),
            Some(atomos_vault::generation::Generation::FIRST)
        );
        assert_eq!(held.len(), 5);
        assert!(
            generations(Path::new("/nonexistent/atomos.project.vault"))
                .expect("none")
                .is_empty()
        );
    }

    /// Verifies: REQ-BUILD-696. Technique: state transition -- the project
    /// read, its vault opened; its file changed by another command; read
    /// anew. Oracle: archreview's finding on the reading held to (the
    /// fix round's finding 1): the vault opens held to the file the command
    /// read; once the file changed, the machine's vault is refused before
    /// anything is written -- the project's vault as it was, no machine's
    /// vault made -- and a command that reads the file anew makes it.
    #[test]
    fn a_vault_is_opened_only_for_the_project_file_the_command_read() {
        let (at, project, asking, _) = a_project_s_vault();
        let keys = at.path().join("atomos.project.keys/gw");
        let read = as_read(&project);
        assert!(opened_as_read(&read, &asking).expect("opens").holds("tsig"));
        let mut changed = std::fs::read_to_string(&project).expect("the file");
        changed.push_str("# an administrator appointed meanwhile\n");
        std::fs::write(&project, changed).expect("changed");
        let before = std::fs::read(beside(&project)).expect("the vault");
        let refused = of_the_machine(&read, &asking, "gw", &wanted(&["tsig"]), &keys)
            .map(|_| ())
            .expect_err("the file changed");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.contains("was changed after this command read it")
                && said.contains("Nothing was written"),
            "{said}"
        );
        assert_eq!(std::fs::read(beside(&project)).expect("the vault"), before);
        assert!(!keys.join(MACHINE_VAULT).exists());
        of_the_machine(&as_read(&project), &asking, "gw", &wanted(&["tsig"]), &keys)
            .expect("made, read anew");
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
    fn a_vault_held_to_a_list_one_removed_themselves_from_keeps_that_list() {
        // An administrator without `full` who removed themselves holds no
        // key to the vault: the list without them is no difference, and the
        // vault keeps it from then -- so that their admission put back is.
        let (_at, project, _, key) = a_project_s_vault();
        let mut vault = the_project_s(&project, &key);
        let with = project::Anchor {
            appointed: [("SHA256:dora".to_owned(), "right: lock".to_owned())]
                .into_iter()
                .collect(),
            ..project::Anchor::default()
        };
        vault.anchored(&with).expect("anchored");
        let without = project::Anchor::default();
        held_to(&project, &mut vault, &without).expect("narrower only");
        assert_eq!(vault.anchor().expect("reads"), Some(without.clone()));
        let said = format!(
            "{:#}",
            held_to(&project, &mut vault, &with).expect_err("put back")
        );
        assert!(
            said.contains("SHA256:dora, appointed as \"right: lock\" by the project's file"),
            "{said}"
        );
    }

    #[test]
    fn a_vault_s_lock_held_by_another_is_said_by_its_file_when_the_wait_is_over() {
        let (at, project, ..) = a_project_s_vault();
        let project = beside(&project);
        let held = locked(&project, std::time::Duration::ZERO, &Moved::new()).expect("taken");
        let said = format!(
            "{:#}",
            locked(&project, std::time::Duration::ZERO, &Moved::new()).expect_err("held")
        );
        assert!(
            said.contains(&format!(
                "{} is held by another command",
                at.path().join("atomos.project.keys/vault.lock").display()
            )),
            "{said}"
        );
        drop(held);
        locked(&project, std::time::Duration::ZERO, &Moved::new())
            .expect("let go, and taken again");
    }

    #[test]
    fn a_vault_s_lock_held_by_another_is_waited_for_and_taken_once_it_is_let_go() {
        let (_at, project, ..) = a_project_s_vault();
        let project = beside(&project);
        let held = locked(&project, std::time::Duration::ZERO, &Moved::new()).expect("taken");
        // Let go the moment the second, having found it held, pauses: the
        // wait seen by its own event, and taken on the next try.
        let letting_go = LettingGo::of(held);
        locked(&project, super::LOCK_WAIT, &letting_go).expect("waited for, and taken once let go");
        assert_eq!(letting_go.waited(), (1, crate::material::LOCK_POLL));
    }

    #[test]
    fn a_machine_s_vault_holds_what_it_refers_to_under_a_passphrase_of_its_own() {
        let (at, project, theirs, key) = a_project_s_vault();
        let keys = at.path().join("atomos.project.keys/gw");

        // Made: what it refers to and nothing else, under a passphrase of its
        // own, which the project's vault keeps.
        let first = of_the_machine(
            &as_read(&project),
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
            kept.expose_secret(),
            first.passphrase.expose_secret().as_bytes()
        );
        let own = Vault::open(&first.written, &first.passphrase).expect("opens by its own");
        assert_eq!(own.get("pppoe-isp").expect("held").expose_secret(), b"line");
        assert!(!own.holds("tsig"), "another machine's secret is not in it");
        assert!(
            !first.written.starts_with(project::MAGIC),
            "a machine's vault is sealed under its passphrase, not encrypted to a key"
        );
        assert!(
            first
                .said()
                .contains("ca_root (for ca_root's field, line 1), pppoe-isp (for")
                && first
                    .pair_made(&project)
                    .is_some_and(|said| said.contains(&format!(
                        "the machine's vault, {}, and its passphrase in {} were made by this build",
                        keys.join(MACHINE_VAULT).display(),
                        beside(&project).display()
                    ))),
            "{}",
            first.said()
        );

        // Nothing changed: the same bytes, so that the image is the same.
        let again = of_the_machine(
            &as_read(&project),
            &theirs,
            "gw",
            &wanted(&["pppoe-isp", "ca_root"]),
            &keys,
        )
        .expect("again");
        assert!(!again.made);
        assert_eq!(again.written, first.written);

        // An entry it no longer refers to goes; one changed in the project's
        // is changed in it; and its unlock key -- from which its device
        // vault's key is derived (D-20261224-0120) -- stays.
        let mut project_s = the_project_s(&project, &key);
        project_s.put("ca_root", &secret("renewed")).expect("put");
        write_project(&beside(&project), &project_s).expect("written");
        let changed = of_the_machine(
            &as_read(&project),
            &theirs,
            "gw",
            &wanted(&["ca_root"]),
            &keys,
        )
        .expect("changed");
        assert_ne!(changed.written, first.written);
        let own_now = Vault::open(&changed.written, &changed.passphrase).expect("opens");
        assert!(!own_now.holds("pppoe-isp"));
        assert_eq!(
            own_now.get("ca_root").expect("held").expose_secret(),
            b"renewed"
        );
        // A rebuilt machine opens what it kept on its pool.
        let device_vault = DeviceVault::create(own.device_vault_key().expect("a key"))
            .expect("made")
            .with_entries([("ssh_host", &secret("host key"))])
            .expect("put");
        let kept_on_the_pool = device_vault.written().expect("written");
        let reopened = DeviceVault::open(
            &kept_on_the_pool,
            own_now.device_vault_key().expect("a key"),
        )
        .expect("the device vault opens after the change");
        assert!(reopened.holds("ssh_host"));
    }

    #[test]
    fn a_machine_s_vault_without_its_passphrase_is_refused_with_its_ways_out() {
        let (at, project, theirs, key) = a_project_s_vault();
        let keys = at.path().join("atomos.project.keys/gw");
        of_the_machine(
            &as_read(&project),
            &theirs,
            "gw",
            &wanted(&["ca_root"]),
            &keys,
        )
        .expect("made");

        // A kept vault whose passphrase the project's vault lost is said,
        // and nothing is made in its place.
        let mut project_s = the_project_s(&project, &key);
        project_s.remove(&passphrase_of("gw"));
        write_project(&beside(&project), &project_s).expect("written");
        let before = std::fs::read(beside(&project)).expect("the project's vault");
        let kept_before = std::fs::read(keys.join(MACHINE_VAULT)).expect("the machine's");
        let error = of_the_machine(
            &as_read(&project),
            &theirs,
            "gw",
            &wanted(&["ca_root"]),
            &keys,
        )
        .map(|_| ())
        .expect_err("refused");
        let said = atomos_error::said(error.as_ref());
        assert!(
            said.contains(&format!(
                "{} is the vault of the machine gw, sealed under passphrase_gw, which {} does \
                 not hold. Nothing has been written. Put the entry back",
                keys.join(MACHINE_VAULT).display(),
                beside(&project).display()
            )) && said.contains("no image carries this one and nothing opens it: remove it"),
            "{said}"
        );
        assert_eq!(
            std::fs::read(beside(&project)).expect("the project's vault"),
            before,
            "no new passphrase was kept for it"
        );
        assert_eq!(
            std::fs::read(keys.join(MACHINE_VAULT)).expect("the machine's"),
            kept_before,
            "the machine's vault is as it was"
        );
        // Its way out for a build that stopped while it made the pair: the
        // vault removed, the next build makes both.
        std::fs::remove_file(keys.join(MACHINE_VAULT)).expect("removed");
        let anew = of_the_machine(
            &as_read(&project),
            &theirs,
            "gw",
            &wanted(&["ca_root"]),
            &keys,
        )
        .expect("made anew");
        assert!(anew.made);
        assert!(the_project_s(&project, &key).holds(&passphrase_of("gw")));
        Vault::open(&anew.written, &anew.passphrase).expect("the pair opens");
    }

    #[test]
    fn a_machine_s_vault_missing_beside_its_passphrase_is_refused_with_nothing_written() {
        // Built on one computer, its keys directory `here`; built on
        // another, `elsewhere`, without it: refused, the keys directory named
        // as the way out before the way that loses what the machine keeps,
        // and nothing written -- neither a vault nor its directory, and the
        // project's vault as it was.
        let (at, project, theirs, _) = a_project_s_vault();
        let here = at.path().join("here/gw");
        let elsewhere = at.path().join("elsewhere/gw");
        of_the_machine(
            &as_read(&project),
            &theirs,
            "gw",
            &wanted(&["pppoe-isp"]),
            &here,
        )
        .expect("made");
        let before = std::fs::read(beside(&project)).expect("the project's vault");
        let error = of_the_machine(
            &as_read(&project),
            &theirs,
            "gw",
            &wanted(&["pppoe-isp"]),
            &elsewhere,
        )
        .map(|_| ())
        .expect_err("refused");
        let said = atomos_error::said(error.as_ref());
        let bring = format!(
            "{} holds passphrase_gw, so the machine gw was built before, and its vault is not at \
             {}. Nothing has been written. Bring the machine's keys directory from the computer \
             that built gw, whole, to {}",
            beside(&project).display(),
            elsewhere.join(MACHINE_VAULT).display(),
            elsewhere.display()
        );
        let anew = format!(
            "Only for a machine set up anew: `atomos vault delete {} passphrase_gw`",
            project.display()
        );
        let lost =
            "what an installed gw keeps on its pool is then opened by no image built after it";
        assert!(
            said.find(&bring)
                .zip(said.find(&anew))
                .is_some_and(|(bring, anew)| bring < anew)
                && said.contains(lost),
            "{said}"
        );
        assert!(!elsewhere.exists(), "no keys directory made");
        assert_eq!(
            std::fs::read(beside(&project)).expect("the project's vault"),
            before,
            "the project's vault as it was"
        );
        // Said the same where a build holds it before it writes anything.
        let early = paired_as_kept(&project, "gw", &elsewhere).expect_err("refused");
        assert_eq!(atomos_error::said(early.as_ref()), said);

        // The keys directory brought: the same vault, kept as it is.
        crate::material::make(&elsewhere).expect("its directory");
        std::fs::copy(here.join(MACHINE_VAULT), elsewhere.join(MACHINE_VAULT)).expect("brought");
        paired_as_kept(&project, "gw", &elsewhere).expect("one pair");
        let brought = of_the_machine(
            &as_read(&project),
            &theirs,
            "gw",
            &wanted(&["pppoe-isp"]),
            &elsewhere,
        )
        .expect("brought along");
        assert!(!brought.made);
        assert_eq!(
            brought.written,
            std::fs::read_to_string(here.join(MACHINE_VAULT)).expect("the first"),
            "the vault it was built with"
        );
    }

    #[test]
    fn a_vault_of_an_earlier_pair_is_said_as_no_pair() {
        // Set up anew on another computer -- its passphrase removed, a build
        // there -- while this one keeps the vault of the pair before: the
        // vault does not open by the passphrase there is now, said so.
        let (at, project, theirs, key) = a_project_s_vault();
        let here = at.path().join("here/gw");
        of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"]), &here).expect("made");
        let mut project_s = the_project_s(&project, &key);
        project_s.remove(&passphrase_of("gw"));
        write_project(&beside(&project), &project_s).expect("written");
        let elsewhere = at.path().join("elsewhere/gw");
        of_the_machine(
            &as_read(&project),
            &theirs,
            "gw",
            &wanted(&["tsig"]),
            &elsewhere,
        )
        .expect("made anew there");
        let said = format!(
            "{:#}",
            of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"]), &here)
                .map(|_| ())
                .expect_err("no pair")
        );
        assert!(
            said.contains(&format!(
                "{} does not open by passphrase_gw of {}: the two are no pair, or the vault is \
                 damaged",
                here.join(MACHINE_VAULT).display(),
                beside(&project).display()
            )),
            "{said}"
        );
    }

    #[test]
    fn a_first_build_writes_the_vault_before_its_passphrase() {
        // The project's vault cannot be written: the machine's vault was,
        // and nothing else -- the half a build stopped between the two
        // leaves, refused at the next build as a vault without its
        // passphrase.
        use std::os::unix::fs::PermissionsExt as _;
        let (at, project, theirs, key) = a_project_s_vault();
        let keys = at.path().join("atomos.project.keys/gw");
        locked(&beside(&project), std::time::Duration::ZERO, &Moved::new())
            .expect("the lock's file made");
        let directory = std::fs::Permissions::from_mode;
        std::fs::set_permissions(at.path(), directory(0o500)).expect("read-only");
        let stopped = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"]), &keys)
            .map(|_| ())
            .expect_err("the project's vault is not written");
        std::fs::set_permissions(at.path(), directory(0o700)).expect("writable again");
        let stopped = atomos_error::said(stopped.as_ref());
        assert!(stopped.contains("writing the vault at"), "{stopped}");
        assert!(keys.join(MACHINE_VAULT).is_file(), "the vault first");
        assert!(
            !the_project_s(&project, &key).holds(&passphrase_of("gw")),
            "its passphrase second"
        );
        let said = format!(
            "{:#}",
            of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"]), &keys)
                .map(|_| ())
                .expect_err("refused")
        );
        assert!(
            said.contains("Where no build of gw ever finished"),
            "{said}"
        );
    }

    #[test]
    fn a_keys_directory_that_cannot_be_read_is_said_by_its_vault_s_path() {
        let (at, project, theirs, _) = a_project_s_vault();
        let keys = at.path().join("a-file");
        std::fs::write(&keys, "not a directory").expect("a file");
        let said = format!(
            "{:#}",
            of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[]), &keys)
                .map(|_| ())
                .expect_err("unread")
        );
        assert!(
            said.contains(&format!("reading {}", keys.join(MACHINE_VAULT).display())),
            "{said}"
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
        let said = of_the_machine(
            &as_read(&project),
            &theirs,
            "gw",
            &as_a_passphrase(floor),
            &keys,
        )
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
        assert!(!keys.exists(), "nothing kept, not even its directory");
        assert!(
            !the_project_s(&project, &key).holds(&passphrase_of("gw")),
            "no passphrase kept for a vault that was not made"
        );
        of_the_machine(
            &as_read(&project),
            &theirs,
            "gw",
            &as_a_passphrase(None),
            &keys,
        )
        .expect("no floor where the field has none");

        let mut project_s = the_project_s(&project, &key);
        project_s
            .put("home-wifi", &secret("twelve chars"))
            .expect("put");
        write_project(&beside(&project), &project_s).expect("written");
        of_the_machine(
            &as_read(&project),
            &theirs,
            "gw",
            &as_a_passphrase(floor),
            &keys,
        )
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
    fn a_machine_s_vault_says_what_it_holds_and_what_it_lacks() {
        let (at, project, theirs, _) = a_project_s_vault();
        let keys = at.path().join("atomos.project.keys/fw");
        let empty =
            of_the_machine(&as_read(&project), &theirs, "fw", &wanted(&[]), &keys).expect("made");
        assert!(empty.said().contains("holds nothing"), "{}", empty.said());
        let again =
            of_the_machine(&as_read(&project), &theirs, "fw", &wanted(&[]), &keys).expect("kept");
        assert_eq!(again.pair_made(&project), None, "{}", again.said());
        let error = of_the_machine(
            &as_read(&project),
            &theirs,
            "fw",
            &wanted(&["absent"]),
            &keys,
        )
        .map(|_| ())
        .expect_err("not held");
        assert!(
            atomos_error::said(error.as_ref()).contains("holds no entry called \"absent\""),
            "{}",
            atomos_error::said(error.as_ref())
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
        let asking = Asking::holding(PrivateKey::generate().expect("a key"));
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
    fn a_vault_that_cannot_be_read_is_named_before_any_passphrase_is_tried() {
        let at = tempfile::tempdir().expect("a directory");
        let missing = at.path().join("atomos.project.vault");
        let refused = super::open(&missing, &SecretBox::new(Box::from("unused")))
            .expect_err("nothing to open");
        assert!(
            refused
                .to_string()
                .starts_with(&format!("cannot read the vault at {}", missing.display())),
            "{}",
            atomos_error::said(refused.as_ref())
        );
    }

    #[test]
    fn the_step_that_makes_a_vault_is_named_by_whom_the_project_admits() {
        // Technique: partition -- a file of its own, a machine of a project
        // that lists no administrator, and a project that cannot be read.
        // Oracle: CONTRIBUTING §6, an error names the next step exactly:
        // `atomos vault init` refuses a project without an owner, whose
        // first `atomos admin init` admits and makes the vault; a file of
        // its own has no administrators to admit.
        let at = tempfile::tempdir().expect("a directory");
        let file = at.path().join("gw.atomos.yaml");
        assert_eq!(
            made_by(&file, None),
            format!("`atomos vault init {}` makes one", file.display())
        );
        let project = at.path().join("atomos.project.yaml");
        a_project_s_file(&project);
        let read = crate::admin::read(&project).expect("a project");
        assert_eq!(
            made_by(&project, Some(&read)),
            format!(
                "{0} lists no administrator yet: `atomos admin init {0} <your name> --mail \
                 <address>` admits you as its first and makes the vault",
                project.display()
            )
        );
        let nowhere = at.path().join("nowhere.yaml");
        let refused = format!("{:#}", existing(&nowhere).expect_err("no project"));
        assert!(
            refused.contains(&format!("cannot read {}", nowhere.display())),
            "{refused}"
        );
    }
}

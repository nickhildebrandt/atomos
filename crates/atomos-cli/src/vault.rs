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
use atomos_vault::compartment::{Body, Compartment, Kept as Keeps, Signing};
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

/// Write the project's vault out, for its owner alone ([`write_text`]).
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

impl BuiltWith<'_> {
    /// Its opening, as an error says it: the file's, where it is one.
    fn opening(self) -> String {
        match self {
            Self::File(path) => format!("opening {}", path.display()),
            Self::Written(_) => "opening the vault its build made".to_owned(),
        }
    }
}

/// The copy of the vault `built_with` a test opens in place of it (Q-170):
/// the vault opened with its passphrase -- asked for, or read from standard input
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
        asking.ready(&["the vault's passphrase"])?;
        Vault::open(&written, &Asking::secret("the vault's passphrase")?)
    }
    .with_context(|| built_with.opening())?;
    let run = atomos_vault::random_passphrase().context("a passphrase for the test's copy")?;
    let written = vault
        .under(&run)
        .and_then(|copy| copy.written())
        .context("sealing the test's copy of the vault")?;
    Ok((written, run, vault))
}

/// The vault `built_with` as it is written, the passphrase it opens with --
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
    built_with: BuiltWith<'_>,
    opened: Option<&SecretBox<str>>,
    asking: &Asking,
) -> Result<(String, SecretBox<str>, Vault), Error> {
    let passphrase = if let Some(passphrase) = opened {
        SecretBox::new(Box::from(passphrase.expose_secret()))
    } else {
        asking.ready(&["the vault's passphrase"])?;
        Asking::secret("the vault's passphrase")?
    };
    let written = match built_with {
        BuiltWith::File(path) => read_vault(path)?,
        BuiltWith::Written(written) => written.to_owned(),
    };
    let vault = Vault::open(&written, &passphrase).with_context(|| built_with.opening())?;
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
/// is wrapped with is derived from the unlock key this vault is opened with
/// (D-20261224-0120) -- its passphrase under its header's salt, or the
/// device's own key, under which the device keeps this vault's master key
/// wrapped -- which a new vault would change: a machine that cannot open
/// what it kept. And sealing draws fresh randomness, so that an image built
/// twice from one project's vault carries the same bytes only because they
/// are kept. So the project's vault alone gives the machine's vault and
/// every key derived from it (keys-review F-04).
pub(crate) struct MachineVault {
    /// The compartment it is kept in.
    pub(crate) compartment: Compartment,
    /// As the image carries it.
    pub(crate) written: String,
    /// What it opens with, which a test of the image opens a copy of it by.
    pub(crate) passphrase: SecretBox<str>,
    /// The entries it holds, each with what refers to it: the field, and
    /// its line.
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
    /// The field, and its line: `networks.wifi.passphrase, line 9`.
    pub(crate) place: String,
    /// The least the secret must be there.
    pub(crate) floor: Option<&'static atomos_config::schema::secret_floor::Floor>,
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
/// A project vault that does not open, an entry the machine refers to that
/// it does not hold, a secret short of a floor, a compartment that keeps
/// the passphrase or the vault without the other, a compartment gone that a
/// build here kept, or a file that cannot be written.
pub(crate) fn of_the_machine(
    project: &crate::reading::Resolution,
    asking: &Asking,
    name: &str,
    wanted: &BTreeMap<String, Vec<Reason>>,
) -> Result<MachineVault, Error> {
    let vault_path = beside(project.file());
    let compartment = Compartment::machine(name)?;
    let _lock = locked(&vault_path, LOCK_WAIT, &atomos_monotonic::Monotonic)?;
    let mut theirs = opened_as_read(project, asking)?;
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
            write_project(&vault_path, &theirs)?;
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
                    reasons.iter().map(|reason| reason.place.clone()).collect(),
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
    asked_for_opening(project, asking)?;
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
            if let Some(why) = reason
                .floor
                .and_then(|floor| floor.refused(wanted, &reason.place, secret.expose_secret()))
            {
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
    let _lock = locked(path, LOCK_WAIT, &atomos_monotonic::Monotonic)?;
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
    let _lock = locked(path, LOCK_WAIT, &atomos_monotonic::Monotonic)?;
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
/// `machines/<machine>`, a machine's compartment (`compartment_removed`),
/// confirmed by the machine's name: `named` is the name `--yes` was given.
///
/// # Errors
///
/// If the vault cannot be opened or written, a name with a `/` is no
/// compartment's, there is no such entry or compartment, a compartment's
/// removal is not confirmed, or a name is given for an entry, which no name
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
        return compartment_removed(config, &compartment, named, asking, output);
    }
    if let Some(name) = named {
        anyhow::bail!(
            "--yes={name} confirms the deletion of a machine's vault by the machine's name, and \
             {entry} is an entry of the vault, which no name confirms: --yes alone says nobody is \
             there"
        );
    }
    asked_for_opening(config, asking)?;

    let route = output.route(format!("Delete {entry} from {}", path.display()));
    let opening = route.add(OPENING);
    let removing = route.add(format!("Delete entry {entry}"));
    let writing = route.add("Seal and write the vault");
    route.plan();
    let _lock = locked(path, LOCK_WAIT, &atomos_monotonic::Monotonic)?;
    let mut vault = route.run(opening, || opened(config, asking))?;
    route.run(removing, || {
        anyhow::ensure!(
            vault.remove(entry),
            "the vault holds no entry called {entry:?}; `atomos vault list {}` says what it holds",
            config.display()
        );
        Ok(())
    })?;
    route.run(writing, || write_project(path, &vault))?;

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
/// If neither is there, the removal is not confirmed, the vault cannot be
/// opened or written, or the witness cannot be taken away.
fn compartment_removed(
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
    // removal of what is not there.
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

    let route = output.route(format!("Remove {compartment} from {}", path.display()));
    let opening = route.add(OPENING);
    let removing = route.add(format!("Delete compartment {compartment}"));
    let writing = route.add(format!(
        "Seal and write the vault, then take {} away",
        witnessed.display()
    ));
    route.plan();
    let _lock = locked(path, LOCK_WAIT, &atomos_monotonic::Monotonic)?;
    let mut vault = route.run(opening, || opened(config, asking))?;
    route.run(removing, || {
        vault
            .keep(compartment, &Body::default())
            .context("taking it out")
    })?;
    route.run(writing, || {
        write_project(path, &vault)?;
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

/// The removal of `compartment`, a machine's own vault, confirmed by the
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
    use atomos_vault::compartment::{Body, Compartment, Signing};
    use atomos_vault::{DeviceVault, Vault, project};

    use super::{
        Asking, BuiltWith, Kept, MACHINE_PASSPHRASE, MACHINE_VAULT, MACHINE_VAULT_KEPT, Reason,
        anchor_now, beside, delete, existing, held_to, key_file_from, locked, made_by, names,
        of_the_machine, opened, opened_as_read, read_secret, secret_of, shadow, strong, verify,
        witness, witnessed_as_kept, write_project,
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
        for (name, value) in [
            ("pppoe-isp", "line"),
            ("tsig", "zone"),
            ("dyndns", "secret"),
        ] {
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

    /// Verifies: REQ-BUILD-696. Technique: state transition -- the project
    /// read, its vault opened; its file changed by another command; read
    /// anew. Oracle: archreview's finding on the reading held to (the
    /// fix round's finding 1): the vault opens held to the file the command
    /// read; once the file changed, the machine's vault is refused before
    /// anything is written -- the project's vault as it was, no machine's
    /// vault made -- and a command that reads the file anew makes it.
    #[test]
    fn a_vault_is_opened_only_for_the_project_file_the_command_read() {
        let (_at, project, asking, _) = a_project_s_vault();
        let read = as_read(&project);
        assert!(opened_as_read(&read, &asking).expect("opens").holds("tsig"));
        let mut changed = std::fs::read_to_string(&project).expect("the file");
        changed.push_str("# an administrator appointed meanwhile\n");
        std::fs::write(&project, changed).expect("changed");
        let before = std::fs::read(beside(&project)).expect("the vault");
        let refused = of_the_machine(&read, &asking, "gw", &wanted(&["tsig"]))
            .map(|_| ())
            .expect_err("the file changed");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.contains("was changed after this command read it")
                && said.contains("Nothing was written"),
            "{said}"
        );
        assert_eq!(std::fs::read(beside(&project)).expect("the vault"), before);
        assert!(!witness(&project, "gw").exists());
        of_the_machine(&as_read(&project), &asking, "gw", &wanted(&["tsig"]))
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

    /// The machine `machine`'s compartment of the project's vault beside
    /// `project`.
    fn compartment_of(project: &Path, key: &PrivateKey, machine: &str) -> Body {
        the_project_s(project, key)
            .compartment(&Compartment::machine(machine).expect("a machine's"))
            .expect("it opens")
    }

    #[test]
    fn a_machine_s_vault_holds_what_it_refers_to_under_a_passphrase_of_its_own() {
        // State transition over the machine's compartment: none, made,
        // unchanged, changed. The oracle: Q-489 (the project's vault the
        // only source) and Q-128 (the runtime vault's key from the machine
        // vault's master key, which a rebuild keeps).
        let (_at, project, theirs, key) = a_project_s_vault();

        // Made: what it refers to and nothing else, under a passphrase of its
        // own, both kept in the machine's compartment of the project's vault.
        let first = of_the_machine(
            &as_read(&project),
            &theirs,
            "gw",
            &wanted(&["pppoe-isp", "dyndns"]),
        )
        .expect("made");
        assert_eq!(first.kept, Kept::Made);
        assert_eq!(first.compartment.name(), "machines/gw");
        assert_eq!(
            first
                .holds
                .iter()
                .map(|(entry, _)| entry.as_str())
                .collect::<Vec<_>>(),
            ["dyndns", "pppoe-isp"]
        );
        let kept = compartment_of(&project, &key, "gw");
        assert_eq!(
            kept.names().collect::<Vec<_>>(),
            [MACHINE_PASSPHRASE, MACHINE_VAULT]
        );
        assert_eq!(
            kept.get(MACHINE_PASSPHRASE)
                .expect("its passphrase")
                .expose_secret(),
            first.passphrase.expose_secret().as_bytes()
        );
        assert_eq!(
            kept.get(MACHINE_VAULT).expect("its vault").expose_secret(),
            first.written.as_bytes()
        );
        let own = Vault::open(&first.written, &first.passphrase).expect("opens by its own");
        assert_eq!(own.get("pppoe-isp").expect("held").expose_secret(), b"line");
        assert!(!own.holds("tsig"), "another machine's secret is not in it");
        assert!(
            !first.written.starts_with(project::MAGIC),
            "a machine's vault is sealed under its passphrase, not encrypted to a key"
        );
        let said = first.said();
        assert!(
            said.contains("dyndns (for dyndns's field, line 1), pppoe-isp (for")
                && said.contains("compartment machines/gw, made by this build"),
            "{said}"
        );

        // Nothing changed: the same bytes, so that the image is the same, and
        // the project's vault not written.
        let before = std::fs::read(beside(&project)).expect("the vault");
        let again = of_the_machine(
            &as_read(&project),
            &theirs,
            "gw",
            &wanted(&["pppoe-isp", "dyndns"]),
        )
        .expect("again");
        assert_eq!(again.kept, Kept::Unchanged);
        assert_eq!(again.written, first.written);
        assert!(
            !again.said().contains("made by this build"),
            "{}",
            again.said()
        );
        assert_eq!(std::fs::read(beside(&project)).expect("the vault"), before);

        // An entry it no longer refers to goes; one changed in the project's
        // is changed in it; and its master key -- its runtime vault's key,
        // its pools' -- stays.
        let mut project_s = the_project_s(&project, &key);
        project_s.put("dyndns", &secret("renewed")).expect("put");
        write_project(&beside(&project), &project_s).expect("written");
        let changed = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["dyndns"]))
            .expect("changed");
        assert_eq!(changed.kept, Kept::SealedAgain);
        assert!(changed.said().contains("sealed again by this build"));
        assert_ne!(changed.written, first.written);
        assert_eq!(
            changed.passphrase.expose_secret(),
            first.passphrase.expose_secret()
        );
        let own_now = Vault::open(&changed.written, &changed.passphrase).expect("opens");
        assert!(!own_now.holds("pppoe-isp"));
        assert_eq!(
            own_now.get("dyndns").expect("held").expose_secret(),
            b"renewed"
        );
        assert_eq!(
            compartment_of(&project, &key, "gw")
                .get(MACHINE_VAULT)
                .expect("kept")
                .expose_secret(),
            changed.written.as_bytes()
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
    fn a_machine_s_backups_open_from_the_project_s_vault_alone() {
        // The restore claim of keys-review F-04 (roadmap M4.58): the machine
        // dead and every file beside the project lost but its vault -- the
        // keys directory gone -- the pool keys its backups are sealed with
        // are had again, from the project's vault and an administrator's
        // key alone, read as `atomos vault show <project>
        // machines/<machine>/...` reads them, and they are the keys the
        // machine's own vault derived.
        let (at, project, theirs, key) = a_project_s_vault();
        let built = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["pppoe-isp"]))
            .expect("made");
        let on_the_machine = Vault::open(&built.written, &built.passphrase).expect("opens");
        let pool_key = on_the_machine.pool_key("tank").expect("its pool's key");
        let keys = at.path().join("atomos.project.keys");
        assert!(keys.join("gw").join(MACHINE_VAULT_KEPT).is_file());
        std::fs::remove_dir_all(&keys).expect("the keys directory gone");
        let project_s = the_project_s(&project, &key);
        let shown = |name: &str| {
            secret_of(
                &project_s,
                &format!("machines/gw/{name}"),
                Some((Compartment::machine("gw").expect("a machine's"), name)),
            )
            .expect("shown")
        };
        let passphrase = std::str::from_utf8(shown(MACHINE_PASSPHRASE).expose_secret())
            .map(SecretBox::<str>::from)
            .expect("text");
        let written =
            String::from_utf8(shown(MACHINE_VAULT).expose_secret().to_vec()).expect("text");
        let restored = Vault::open(&written, &passphrase).expect("restored");
        assert_eq!(
            restored
                .pool_key("tank")
                .expect("its pool's key")
                .expose_secret(),
            pool_key.expose_secret()
        );
        // And another machine's compartment gives other keys.
        let other = of_the_machine(&as_read(&project), &theirs, "fw", &wanted(&[])).expect("made");
        let other = Vault::open(&other.written, &other.passphrase).expect("opens");
        assert_ne!(
            other.pool_key("tank").expect("a key").expose_secret(),
            pool_key.expose_secret()
        );
    }

    #[test]
    fn a_compartment_lost_where_a_build_kept_it_is_refused_until_it_is_removed() {
        // State transition: kept, lost -- the project's vault put back to
        // one before it -- refused, removed, made anew. The oracle:
        // effectrepro's finding (no second vault made in place of one whose
        // pools the machine opens) and Q-489.
        let (at, project, theirs, key) = a_project_s_vault();
        let first = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[])).expect("made");
        let witnessed = at
            .path()
            .join("atomos.project.keys/gw")
            .join(MACHINE_VAULT_KEPT);
        assert_eq!(
            std::fs::read_to_string(&witnessed).expect("its witness"),
            format!("machines/gw {}\n", identity_of(&first)),
            "the compartment and the identity of the vault kept in it"
        );
        let compartment = Compartment::machine("gw").expect("a machine's");
        let mut project_s = the_project_s(&project, &key);
        project_s
            .keep(&compartment, &Body::default())
            .expect("taken out");
        write_project(&beside(&project), &project_s).expect("written");
        let refused = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[]))
            .map(|_| ())
            .expect_err("refused");
        let refused = atomos_error::said(refused.as_ref());
        assert!(
            refused.contains("keeps no compartment machines/gw")
                && refused.contains(&format!(
                    "`atomos vault delete {} machines/gw`",
                    project.display()
                )),
            "{refused}"
        );
        assert!(
            compartment_of(&project, &key, "gw").is_empty(),
            "nothing made in its place"
        );
        // Removed -- its witness alone is left -- and made anew: another
        // master key, so other pool keys.
        let output = atomos_output::Output::new(false);
        delete(&project, "machines/gw", Some("gw"), &theirs, &output).expect("its witness removed");
        assert!(std::fs::symlink_metadata(&witnessed).is_err());
        let anew =
            of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[])).expect("made anew");
        assert_eq!(anew.kept, Kept::Made);
        let (before, after) = (
            Vault::open(&first.written, &first.passphrase).expect("opens"),
            Vault::open(&anew.written, &anew.passphrase).expect("opens"),
        );
        assert_ne!(
            before.pool_key("tank").expect("a key").expose_secret(),
            after.pool_key("tank").expect("a key").expose_secret()
        );
        // Removed with both there: the compartment and its witness gone.
        delete(&project, "machines/gw", Some("gw"), &theirs, &output).expect("removed");
        assert!(compartment_of(&project, &key, "gw").is_empty());
        assert!(std::fs::symlink_metadata(&witnessed).is_err());
        // Neither there, and a name no compartment has: said.
        let said = format!(
            "{:#}",
            delete(&project, "machines/gw", Some("gw"), &theirs, &output).expect_err("none")
        );
        assert!(
            said.contains("holds no compartment called \"machines/gw\""),
            "{said}"
        );
        let said = format!(
            "{:#}",
            delete(&project, "signing/db", None, &Asking::new(true), &output).expect_err("no name")
        );
        assert!(
            said.contains("\"signing/db\" names no compartment"),
            "{said}"
        );
    }

    /// The identity of the machine's vault `made` carries.
    fn identity_of(made: &super::MachineVault) -> atomos_vault::Identity {
        Vault::open(&made.written, &made.passphrase)
            .and_then(|vault| vault.identity())
            .expect("an identity")
    }

    /// Another computer's copy of the project beside `project`: its file and
    /// its vault as they are now, and no keys directory -- nothing a build
    /// here kept.
    fn another_computer(project: &Path) -> (tempfile::TempDir, PathBuf) {
        let elsewhere = tempfile::Builder::new()
            .prefix("atomos-another-computer-")
            .tempdir()
            .expect("a directory of the test's own");
        let there = elsewhere.path().join("atomos.project.yaml");
        std::fs::copy(project, &there).expect("its file");
        std::fs::copy(beside(project), beside(&there)).expect("its vault");
        (elsewhere, there)
    }

    /// What the build in `project` is refused with, before it writes anything
    /// and under the lock, where the witness here names another vault than
    /// the one the project's vault keeps: both said, the project's vault and
    /// the witness as they were.
    fn refused_as_another(project: &Path, theirs: &Asking) -> String {
        let witnessed = witness(project, "gw");
        let (vault, witness_before) = (
            std::fs::read(beside(project)).expect("the vault"),
            std::fs::read(&witnessed).expect("its witness"),
        );
        let early = witnessed_as_kept(project, "gw", theirs).expect_err("held");
        let late = of_the_machine(&as_read(project), theirs, "gw", &wanted(&["tsig"]))
            .map(|_| ())
            .expect_err("refused");
        let late = atomos_error::said(late.as_ref());
        assert_eq!(
            atomos_error::said(early.as_ref()),
            format!("the build stops before it writes anything: {late}")
        );
        assert_eq!(std::fs::read(beside(project)).expect("the vault"), vault);
        assert_eq!(
            std::fs::read(&witnessed).expect("its witness"),
            witness_before
        );
        late
    }

    /// Verifies: REQ-VAULT-235. Technique: state transition. Oracle: the
    /// review's scenario (secondvault2, finding 2) -- computers A and B each
    /// make gw's first vault before either commits, and the merge keeps B's.
    #[test]
    fn a_merge_that_kept_another_computer_s_first_vault_is_refused_here() {
        let (_here, project, theirs, _) = a_project_s_vault();
        let (_b, there) = another_computer(&project);
        let ours =
            of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("A's");
        let ours_kept = std::fs::read(beside(&project)).expect("A's vault");
        let b_s = of_the_machine(&as_read(&there), &theirs, "gw", &wanted(&["tsig"])).expect("B's");
        assert_ne!(identity_of(&ours), identity_of(&b_s), "two first vaults");
        // The merge keeps B's side.
        std::fs::copy(beside(&there), beside(&project)).expect("merged");
        let refused = refused_as_another(&project, &theirs);
        assert!(
            refused.contains(&format!(
                "keeps in machines/gw the vault whose identity is {}",
                identity_of(&b_s)
            )) && refused.contains(&format!("\"machines/gw {}\"", identity_of(&ours)))
                && refused.contains(
                    "Put back the project's vault that keeps the vault this computer kept"
                )
                && refused.contains(&format!(
                    "take this computer's witness away, {}",
                    witness(&project, "gw").display()
                )),
            "{refused}"
        );
        // The first way out: the vault A kept, put back.
        std::fs::write(beside(&project), &ours_kept).expect("put back");
        let kept = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"]))
            .expect("A's again");
        assert_eq!(kept.kept, Kept::Unchanged);
        assert_eq!(kept.written, ours.written, "the vault A's machine opens");
    }

    /// Verifies: REQ-VAULT-235. Technique: state transition. Oracle: the
    /// way out the refusal names for a machine set up anew elsewhere: this
    /// computer's witness taken away, the vault the project keeps now kept.
    #[test]
    fn a_machine_set_up_anew_elsewhere_is_taken_here_once_the_witness_goes() {
        let (_here, project, theirs, _) = a_project_s_vault();
        of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("A's");
        // On B: the compartment removed, a new vault made -- the machine is
        // installed anew from it -- and the project's vault brought here.
        let (_b, there) = another_computer(&project);
        let output = atomos_output::Output::new(false);
        delete(&there, "machines/gw", Some("gw"), &theirs, &output).expect("removed there");
        let anew =
            of_the_machine(&as_read(&there), &theirs, "gw", &wanted(&["tsig"])).expect("B's");
        std::fs::copy(beside(&there), beside(&project)).expect("pulled");
        refused_as_another(&project, &theirs);
        let witnessed = witness(&project, "gw");
        std::fs::remove_file(&witnessed).expect("this computer's witness taken away");
        witnessed_as_kept(&project, "gw", &theirs).expect("nothing witnessed here");
        let kept = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"]))
            .expect("B's here");
        assert_eq!(kept.kept, Kept::Unchanged);
        assert_eq!(
            kept.written, anew.written,
            "the vault the machine was installed from"
        );
        assert_eq!(
            std::fs::read_to_string(&witnessed).expect("a witness of it"),
            format!("machines/gw {}\n", identity_of(&anew))
        );
    }

    /// Technique: fault injection. Oracle: effectrepro's finding -- a
    /// witness that cannot be read is said, never taken for one that
    /// matches, before a build writes anything and under the lock.
    #[test]
    fn a_witness_that_cannot_be_read_is_said_and_nothing_is_kept() {
        let (_at, project, theirs, _) = a_project_s_vault();
        of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("made");
        let witnessed = witness(&project, "gw");
        std::fs::remove_file(&witnessed).expect("its witness");
        std::fs::create_dir(&witnessed).expect("a directory in its place");
        let vault = std::fs::read(beside(&project)).expect("the vault");
        let reading = format!("reading {}", witnessed.display());
        let early = witnessed_as_kept(&project, "gw", &theirs).expect_err("unread");
        let late = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"]))
            .map(|_| ())
            .expect_err("unread");
        for why in [early, late] {
            let why = atomos_error::said(why.as_ref());
            assert!(why.contains(&reading), "{why}");
        }
        assert_eq!(std::fs::read(beside(&project)).expect("the vault"), vault);
    }

    /// Technique: partition, the witness's form. Oracle: decision 0082 --
    /// a witness written before it named the vault's identity is no witness
    /// of this vault, refused as one of another, never read as a match.
    #[test]
    fn a_witness_that_names_no_identity_is_one_of_another_vault() {
        let (_at, project, theirs, _) = a_project_s_vault();
        let made =
            of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("made");
        let witnessed = witness(&project, "gw");
        std::fs::write(&witnessed, "machines/gw\n").expect("a witness of before");
        let refused = refused_as_another(&project, &theirs);
        assert!(
            refused.contains(&format!(
                "the vault whose identity is {}",
                identity_of(&made)
            )) && refused.contains("says a build here kept another: \"machines/gw\""),
            "{refused}"
        );
    }

    /// Verifies: REQ-VAULT-235. Technique: state transition. Oracle: the
    /// refusal under the lock (`of_the_machine`), the same words said before
    /// a build writes anything; effectrepro's finding.
    #[test]
    fn a_compartment_lost_is_held_by_the_vault_s_names_before_anything_is_written() {
        // Read by the vault's names alone, which need no key.
        let (_at, project, theirs, key) = a_project_s_vault();
        // Nothing kept yet, no witness: nothing to hold.
        witnessed_as_kept(&project, "gw", &theirs).expect("no witness");
        of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[])).expect("made");
        witnessed_as_kept(&project, "gw", &theirs).expect("kept, and witnessed");
        let mut project_s = the_project_s(&project, &key);
        project_s
            .keep(
                &Compartment::machine("gw").expect("a machine's"),
                &Body::default(),
            )
            .expect("taken out");
        write_project(&beside(&project), &project_s).expect("written");
        let before = std::fs::read(beside(&project)).expect("the vault");
        let early = witnessed_as_kept(&project, "gw", &theirs).expect_err("held");
        let late = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[]))
            .map(|_| ())
            .expect_err("refused");
        assert_eq!(
            atomos_error::said(early.as_ref()),
            format!(
                "the build stops before it writes anything: {}",
                atomos_error::said(late.as_ref())
            )
        );
        assert_eq!(std::fs::read(beside(&project)).expect("the vault"), before);
        // Another machine of the project, which no build here kept: nothing
        // to hold.
        witnessed_as_kept(&project, "fw", &theirs).expect("not witnessed");
        // A name no compartment can have, and a vault that does not read.
        let said = format!(
            "{:#}",
            witnessed_as_kept(&project, "GW", &theirs).expect_err("no name")
        );
        assert!(said.contains("GW"), "{said}");
        std::fs::write(beside(&project), "not a vault\n").expect("damaged");
        let said = format!(
            "{:#}",
            witnessed_as_kept(&project, "gw", &theirs).expect_err("unread")
        );
        assert!(
            said.contains(&format!("reading {}", beside(&project).display())),
            "{said}"
        );
        std::fs::remove_file(beside(&project)).expect("gone");
        let said = format!(
            "{:#}",
            witnessed_as_kept(&project, "gw", &theirs).expect_err("absent")
        );
        assert!(
            said.contains(&format!(
                "cannot read the vault at {}",
                beside(&project).display()
            )),
            "{said}"
        );
    }

    #[test]
    fn a_machine_s_vault_is_removed_only_by_its_machine_s_name() {
        // Technique: decision table over `--yes` and the name it is given.
        // Oracle: `atomos installer write`'s confirmation by the disk's name
        // -- a vault made anew is a machine installed anew. Nothing changes
        // but for the machine's own name.
        let (at, project, theirs, key) = a_project_s_vault();
        of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[])).expect("made");
        let witnessed = at
            .path()
            .join("atomos.project.keys/gw")
            .join(MACHINE_VAULT_KEPT);
        let output = atomos_output::Output::new(false);
        let before = std::fs::read(beside(&project)).expect("the vault");
        for (named, said) in [
            (
                None,
                "deleting machines/gw, the machine gw's own vault, is confirmed by the machine's \
                 name, under --yes as well: --yes=gw -- nothing was changed",
            ),
            (
                Some("fw"),
                "--yes=fw names another machine than gw, whose own vault machines/gw keeps: \
                 nothing was changed",
            ),
        ] {
            let refused = delete(&project, "machines/gw", named, &theirs, &output)
                .expect_err("not confirmed");
            assert_eq!(atomos_error::said(refused.as_ref()), said);
            assert_eq!(std::fs::read(beside(&project)).expect("the vault"), before);
            assert!(witnessed.is_file());
        }
        // A name for an entry, which no name confirms.
        let refused = delete(&project, "tsig", Some("gw"), &theirs, &output).expect_err("an entry");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            "--yes=gw confirms the deletion of a machine's vault by the machine's name, and tsig \
             is an entry of the vault, which no name confirms: --yes alone says nobody is there"
        );
        assert!(the_project_s(&project, &key).holds("tsig"));
        // The CA root's compartment, which no name confirms and no build
        // makes anew where it is missing: made anew by a rotation only.
        for named in [None, Some("gw")] {
            let refused =
                delete(&project, "signing/ca_root", named, &theirs, &output).expect_err("refused");
            assert_eq!(
                atomos_error::said(refused.as_ref()),
                "signing/ca_root keeps the project's CA root, which signs every machine's issuing \
                 intermediate; no build makes it where it is missing: it is made anew by `atomos \
                 key rotate ca-root`, never taken out -- nothing was changed"
            );
            assert_eq!(std::fs::read(beside(&project)).expect("the vault"), before);
        }
        // Its own name: removed.
        delete(&project, "machines/gw", Some("gw"), &theirs, &output).expect("confirmed");
        assert!(compartment_of(&project, &key, "gw").is_empty());
        assert!(!witnessed.exists());
    }

    #[test]
    fn a_witness_that_cannot_be_taken_away_is_said_and_the_build_still_refuses() {
        // The compartment is written out first: a witness left behind --
        // here one that is a directory, which no file removal takes --
        // keeps the build refusing until the removal is done again.
        let (at, project, theirs, key) = a_project_s_vault();
        of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[])).expect("made");
        let witnessed = at
            .path()
            .join("atomos.project.keys/gw")
            .join(MACHINE_VAULT_KEPT);
        std::fs::remove_file(&witnessed).expect("its witness");
        std::fs::create_dir(&witnessed).expect("a directory in its place");
        let output = atomos_output::Output::new(false);
        let said = format!(
            "{:#}",
            delete(&project, "machines/gw", Some("gw"), &theirs, &output)
                .expect_err("not taken away")
        );
        assert!(
            said.contains(&format!("taking {} away", witnessed.display())),
            "{said}"
        );
        assert!(compartment_of(&project, &key, "gw").is_empty());
        let refused = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[]))
            .map(|_| ())
            .expect_err("refused");
        assert!(
            atomos_error::said(refused.as_ref()).contains("keeps no compartment machines/gw"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
    }

    #[test]
    fn two_builds_at_once_keep_each_other_s_compartment() {
        // Concurrency: two machines of one project built at once, each
        // writing the project's vault under its lock -- both compartments
        // kept, neither write lost.
        let (_at, project, _, key) = a_project_s_vault();
        let builds: Vec<_> = ["gw", "fw"]
            .into_iter()
            .map(|machine| {
                let (project, key) = (project.clone(), key.clone());
                std::thread::spawn(move || {
                    of_the_machine(
                        &as_read(&project),
                        &Asking::holding(key),
                        machine,
                        &wanted(&[]),
                    )
                    .map(|_| ())
                    .map_err(|error| atomos_error::said(error.as_ref()))
                })
            })
            .collect();
        for build in builds {
            build.join().expect("the build ran").expect("built");
        }
        assert_eq!(
            the_project_s(&project, &key)
                .compartments()
                .map(Compartment::name)
                .collect::<Vec<_>>(),
            ["machines/fw", "machines/gw"]
        );
    }

    #[test]
    fn verifying_reads_the_ca_root_its_compartment_keeps() {
        let (_at, project, theirs, key) = a_project_s_vault();
        let output = atomos_output::Output::new(false);
        // The CA root's compartment, which keeps a root and no machine's
        // vault (Q-485): checked by reading the root, and refused where it
        // reads as none.
        let root = Compartment::signing(Signing::CaRoot);
        for (kept, refused) in [
            (
                atomos_pki::authority::Root::made(
                    "office",
                    "office.example.com",
                    std::time::SystemTime::now(),
                )
                .expect("a root")
                .entry()
                .expect("written")
                .expose_secret()
                .to_vec(),
                false,
            ),
            (b"no root".to_vec(), true),
        ] {
            let mut body = Body::default();
            body.put(Signing::ENTRY, &kept).expect("put");
            let mut project_s = the_project_s(&project, &key);
            project_s.keep(&root, &body).expect("kept");
            write_project(&beside(&project), &project_s).expect("written");
            let checked = verify(&project, &theirs, &output);
            if refused {
                let said = format!("{:#}", checked.expect_err("refused"));
                assert!(
                    said.contains("signing/ca_root keeps no CA root that reads"),
                    "{said}"
                );
            } else {
                checked.expect("the root reads");
            }
        }
    }

    #[test]
    fn a_check_opens_every_compartment_and_the_vault_it_keeps() {
        let (_at, project, theirs, key) = a_project_s_vault();
        let output = atomos_output::Output::new(false);
        verify(&project, &theirs, &output).expect("no compartment yet");
        of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("made");
        verify(&project, &theirs, &output).expect("its compartment opens");
        // A compartment whose passphrase is no text, or whose vault is gone.
        let compartment = Compartment::machine("gw").expect("a machine's");
        let whole = compartment_of(&project, &key, "gw");
        for (changed, said) in [
            (
                [(MACHINE_PASSPHRASE, &b"\xff"[..])],
                "the passphrase of machines/gw is no text",
            ),
            (
                [(MACHINE_VAULT, &b"no vault"[..])],
                "opening the machine's vault machines/gw keeps",
            ),
        ] {
            let mut body = compartment_of(&project, &key, "gw");
            for (name, value) in changed {
                body.put(name, value).expect("put");
            }
            let mut project_s = the_project_s(&project, &key);
            project_s.keep(&compartment, &body).expect("kept");
            write_project(&beside(&project), &project_s).expect("written");
            let refused = format!(
                "{:#}",
                verify(&project, &theirs, &output).expect_err("refused")
            );
            assert!(refused.contains(said), "{refused}");
            let refused = format!(
                "{:#}",
                of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"]))
                    .map(|_| ())
                    .expect_err("and the build")
            );
            assert!(refused.contains(said), "{refused}");
            let mut project_s = the_project_s(&project, &key);
            project_s.keep(&compartment, &whole).expect("put back");
            write_project(&beside(&project), &project_s).expect("written");
        }
        // Other entries alone.
        let mut body = Body::default();
        body.put("other", b"x").expect("put");
        let mut project_s = the_project_s(&project, &key);
        project_s.keep(&compartment, &body).expect("kept");
        write_project(&beside(&project), &project_s).expect("written");
        let refused = format!(
            "{:#}",
            verify(&project, &theirs, &output).expect_err("refused")
        );
        assert!(
            refused.contains(
                "keeps the entries [\"other\"] and neither the machine's passphrase nor its vault"
            ),
            "{refused}"
        );
        let mut project_s = the_project_s(&project, &key);
        project_s.keep(&compartment, &whole).expect("put back");
        write_project(&beside(&project), &project_s).expect("written");
        verify(&project, &theirs, &output).expect("whole again");
    }

    #[test]
    fn a_compartment_that_keeps_the_passphrase_or_the_vault_alone_is_refused() {
        // Atomos writes the two together; one without the other is a vault
        // changed by something else, and no second vault is made in place of
        // the one whose key is lost (effectrepro's finding).
        let (_at, project, theirs, key) = a_project_s_vault();
        of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[])).expect("made");
        let compartment = Compartment::machine("gw").expect("a machine's");
        for (taken, said) in [
            (
                MACHINE_VAULT,
                "keeps the machine's passphrase and not its vault",
            ),
            (
                MACHINE_PASSPHRASE,
                "keeps the machine's vault and not its passphrase",
            ),
        ] {
            let mut project_s = the_project_s(&project, &key);
            let mut body = compartment_of(&project, &key, "gw");
            let whole = compartment_of(&project, &key, "gw");
            assert!(body.remove(taken));
            project_s.keep(&compartment, &body).expect("kept");
            write_project(&beside(&project), &project_s).expect("written");
            let refused = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[]))
                .map(|_| ())
                .expect_err("refused");
            let refused = atomos_error::said(refused.as_ref());
            assert!(refused.contains(said), "{refused}");
            assert_eq!(
                compartment_of(&project, &key, "gw").names().count(),
                1,
                "nothing made in its place"
            );
            project_s.keep(&compartment, &whole).expect("put back");
            write_project(&beside(&project), &project_s).expect("written");
        }
    }

    /// Verifies: REQ-VAULT-235. Technique: state transition. Oracle:
    /// effectrepro's finding -- a compartment whose passphrase is not the one
    /// its vault was sealed under (changed by something else than atomos) is
    /// refused, never sealed anew under the passphrase there now.
    #[test]
    fn a_compartment_whose_vault_does_not_open_by_its_passphrase_is_refused() {
        let (_at, project, theirs, key) = a_project_s_vault();
        of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("made");
        let compartment = Compartment::machine("gw").expect("a machine's");
        let mut body = compartment_of(&project, &key, "gw");
        body.put(MACHINE_PASSPHRASE, b"the passphrase of another pair")
            .expect("put");
        let mut project_s = the_project_s(&project, &key);
        project_s.keep(&compartment, &body).expect("kept");
        write_project(&beside(&project), &project_s).expect("written");
        let before = std::fs::read(beside(&project)).expect("the vault");
        let refused = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"]))
            .map(|_| ())
            .expect_err("no pair");
        let refused = atomos_error::said(refused.as_ref());
        assert!(
            refused.contains("opening the machine's vault machines/gw keeps"),
            "{refused}"
        );
        assert_eq!(
            std::fs::read(beside(&project)).expect("the vault"),
            before,
            "nothing sealed anew in its place"
        );
    }

    /// Technique: fault injection. Oracle: effectrepro's finding -- a
    /// witness that cannot be looked at is never taken for none, before a
    /// build writes anything or under the lock.
    #[test]
    fn a_witness_that_cannot_be_looked_at_is_said_and_nothing_is_made() {
        use std::os::unix::fs::PermissionsExt as _;
        let (at, project, theirs, key) = a_project_s_vault();
        // The machine's directory shut, the project's keys directory -- where
        // the vault's lock is -- open.
        let keys = at.path().join("atomos.project.keys");
        std::fs::create_dir_all(keys.join("gw")).expect("its directory");
        let mode = std::fs::Permissions::from_mode;
        std::fs::set_permissions(keys.join("gw"), mode(0o000)).expect("shut");
        let early = witnessed_as_kept(&project, "gw", &theirs)
            .map_err(|error| atomos_error::said(error.as_ref()));
        let late = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[]))
            .map(|_| ())
            .map_err(|error| atomos_error::said(error.as_ref()));
        std::fs::set_permissions(keys.join("gw"), mode(0o700)).expect("open again");
        let looking = format!("looking for {}", keys.join("gw/vault.kept").display());
        for why in [early, late] {
            let why = why.expect_err("not looked at");
            assert!(why.contains(&looking), "{why}");
        }
        assert!(
            compartment_of(&project, &key, "gw").is_empty(),
            "no vault made anew"
        );
    }

    /// Technique: fault injection. Oracle: the compartment and the vault are
    /// one write, the witness after it -- a build stopped there leaves
    /// nothing a later build refuses.
    #[test]
    fn a_first_build_whose_vault_cannot_be_written_keeps_nothing_and_no_witness() {
        use std::os::unix::fs::PermissionsExt as _;
        let (at, project, theirs, key) = a_project_s_vault();
        locked(
            &beside(&project),
            std::time::Duration::ZERO,
            &atomos_monotonic::Monotonic,
        )
        .expect("the lock's file made");
        let directory = std::fs::Permissions::from_mode;
        std::fs::set_permissions(at.path(), directory(0o500)).expect("read-only");
        let stopped = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"]))
            .map(|_| ())
            .expect_err("the project's vault is not written");
        std::fs::set_permissions(at.path(), directory(0o700)).expect("writable again");
        let stopped = atomos_error::said(stopped.as_ref());
        assert!(stopped.contains("writing the vault at"), "{stopped}");
        assert!(compartment_of(&project, &key, "gw").is_empty(), "{stopped}");
        assert!(
            !at.path().join("atomos.project.keys/gw").exists(),
            "no witness: {stopped}"
        );
        let made = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"]))
            .expect("made by the next build");
        assert_eq!(made.kept, Kept::Made);
    }

    #[test]
    fn a_secret_short_of_its_field_s_floor_is_refused_as_the_build_reads_it() {
        // The SAE floor (the cryptography standard of 2026-12-13): eleven
        // characters refused, naming the entry and the field and never the
        // secret, nothing kept; twelve taken. The same entry under a field
        // without a floor is taken as it is.
        use atomos_config::schema::secret_floor::{Floor, WIFI_PASSPHRASE};
        let (at, project, theirs, key) = a_project_s_vault();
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
        let said = of_the_machine(&as_read(&project), &theirs, "gw", &as_a_passphrase(floor))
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
        assert!(
            compartment_of(&project, &key, "gw").is_empty(),
            "nothing kept"
        );
        assert!(
            !at.path().join("atomos.project.keys/gw").exists(),
            "no witness, nor its directory"
        );
        of_the_machine(&as_read(&project), &theirs, "gw", &as_a_passphrase(None))
            .expect("no floor where the field has none");

        let mut project_s = the_project_s(&project, &key);
        project_s
            .put("home-wifi", &secret("twelve chars"))
            .expect("put");
        write_project(&beside(&project), &project_s).expect("written");
        of_the_machine(&as_read(&project), &theirs, "gw", &as_a_passphrase(floor))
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
        let (_at, project, theirs, _) = a_project_s_vault();
        let empty = of_the_machine(&as_read(&project), &theirs, "fw", &wanted(&[])).expect("made");
        assert!(empty.said().contains("holds nothing"), "{}", empty.said());
        let again = of_the_machine(&as_read(&project), &theirs, "fw", &wanted(&[])).expect("kept");
        assert!(
            !again.said().contains("made by this build"),
            "{}",
            again.said()
        );
        let error = of_the_machine(&as_read(&project), &theirs, "fw", &wanted(&["absent"]))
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
        let own = SecretBox::new(Box::from("the machine's own passphrase"));
        let mut made = Vault::create(&own, Cost::DEFAULT).expect("a vault");
        made.put("isp", &secret("the line")).expect("put");
        let written = made.written().expect("written");
        // Partition: the build's text, and the same vault as a file.
        let at = tempfile::tempdir().expect("a directory");
        let file = at.path().join("gw.vault");
        std::fs::write(&file, &written).expect("written");
        for built_with in [BuiltWith::Written(&written), BuiltWith::File(&file)] {
            let (copy, run, opened) =
                shadow(built_with, Some(&own), &Asking::new(true)).expect("copied");
            assert!(opened.holds("isp"));
            let reopened = Vault::open(&copy, &run).expect("the copy opens with the run's");
            assert!(reopened.holds("isp"));
            assert!(
                Vault::open(&copy, &own).is_err(),
                "and not with the machine's"
            );
        }
        let missing = at.path().join("none.vault");
        let refused = shadow(BuiltWith::File(&missing), Some(&own), &Asking::new(true))
            .map(|_| ())
            .expect_err("nothing to copy");
        assert!(
            atomos_error::said(refused.as_ref()).contains("cannot read the vault at"),
            "{}",
            atomos_error::said(refused.as_ref())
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
        let refused = super::read_vault(&missing).expect_err("nothing to open");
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

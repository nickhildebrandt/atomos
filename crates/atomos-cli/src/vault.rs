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
use atomos_config::edit::Replacement;
use atomos_cryptography::password::Cost;
use atomos_output::{Output, Summary};
use atomos_secret::SecretBox;
use atomos_vault::administrator::PrivateKey;
use atomos_vault::{Vault, project};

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
        self.ready_on(std::io::stdin().is_terminal(), answers)
    }

    /// [`Self::ready`], standard input a terminal or not as `terminal` says.
    fn ready_on(&self, terminal: bool, answers: &[&str]) -> Result<(), Error> {
        if self.yes && terminal {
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
        "neither ATOMOS_ADMIN_KEY nor HOME says where the administrator's key is: set \
         ATOMOS_ADMIN_KEY to its file",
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
    let (_, rendered) = crate::reading::resolved(project, &display, source)?;
    let read = atomos_config::project::read(&display, &rendered)?;
    Ok(read.with_places(|places| {
        atomos_config::schema::administrators::anchor(
            &display,
            &read.administrators,
            places,
            read.recovery.as_ref(),
        )
    }))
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

/// [`MachineVault`], made or brought up to date from the vault of the
/// project whose file is `project`, opened with the administrator's key, for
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
    project: &Path,
    asking: &Asking,
    name: &str,
    wanted: &BTreeMap<String, Vec<Reason>>,
    keys: &Path,
) -> Result<MachineVault, Error> {
    let vault_path = beside(project);
    let entry = passphrase_of(name);
    let path = keys.join(MACHINE_VAULT);
    let mut theirs = opened(project, asking)?;
    let mut kept = kept_at(&path)?;
    // A pair to be made is made under the vault's lock, both read again once
    // it is held: another build writing the project's vault meanwhile --
    // another machine's passphrase, a root -- keeps what it wrote, and a
    // second build of this machine at once finds the first one's pair.
    let _lock = if theirs.holds(&entry) {
        None
    } else {
        let lock = locked(&vault_path, LOCK_WAIT)?;
        theirs = opened(project, asking)?;
        kept = kept_at(&path)?;
        Some(lock)
    };
    let made = !theirs.holds(&entry);
    paired(made, kept.is_some(), (project, name), keys)?;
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
            .put_generated(
                &entry,
                &SecretBox::new(Box::new(own.expose_secret().as_bytes().to_vec())),
            )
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
type Referred<'w> = (&'w String, SecretBox<Vec<u8>>);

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
/// vault's master key.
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
         Only for a machine set up anew: `atomos vault remove {} {entry}`, and the next build \
         makes a new vault and passphrase -- what an installed {name} keeps on its pool is \
         then opened by no image built after it",
        vault_path.display(),
        path.display(),
        keys.display(),
        project.display()
    );
    Ok(())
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
) -> Result<(), Error> {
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
        !crate::admin::owners(config)?.is_empty(),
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
) -> Result<(), Error> {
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
        SecretBox::new(Box::new(typed.expose_secret().as_bytes().to_vec()))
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
fn ours(entry: &str) -> Result<(), Error> {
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
) -> Result<(), Error> {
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
        let bytes = SecretBox::new(Box::new(made.expose_secret().as_bytes().to_vec()));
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
    for change in to_change(config, (from, to)) {
        summary.row(["To change", &change]);
    }
    output.summary(&summary);
    Ok(())
}

/// Where `vault:<from>` is still referred to once the entry is called `to`:
/// in the project's file `config` and in every one of its machines', each
/// file said once, with the lines it names the entry on.
fn to_change(config: &Path, (from, to): (&str, &str)) -> Vec<String> {
    let mut files = vec![config.to_owned()];
    for place in crate::reading::places(Some(config)).unwrap_or_default() {
        if let crate::reading::Place::Machine { file, .. } = place
            && !files.contains(&file)
        {
            files.push(file);
        }
    }
    let mut said = Vec::new();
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
            said.push(format!(
                "vault:{from} on line(s) {} of {}, which has to say vault:{to}",
                referenced.join(", "),
                file.display()
            ));
        }
    }
    said
}

/// Open the vault and every entry in it: whether the administrator's key
/// opens it and each entry is what was sealed, said entry by entry.
///
/// # Errors
///
/// If the vault cannot be opened, or an entry does not open.
pub(crate) fn check(config: &Path, asking: &Asking, output: &Output) -> Result<(), Error> {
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
    let list = atomos_password_policy::blocklist::Blocklist::shipped()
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
pub(crate) fn rotate(
    project: &Path,
    (named, at_once): (&str, bool),
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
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
    let authority = keys.iter().any(|key| key.entry == atomos_vault::ssh::ENTRY);
    let files = route.run(making, || {
        let _lock = locked(path, LOCK_WAIT)?;
        if authority {
            crate::ssh_hosts::replacing(project, at_once)?;
        }
        crate::derived::renewed(project, &keys, asking)
    })?;

    let mut summary = Summary::new("Rotated");
    summary.row(["Vault", &path.display().to_string()]);
    for (key, file) in keys.iter().zip(&files) {
        summary.section(&key.what);
        summary.row(["Entry", &key.entry]);
        summary.row(["File", &file.display().to_string()]);
    }
    summary.section("Build again");
    summary.row(["Machines", &machines.join(", ")]);
    summary.row([
        "Until then",
        "each trusts or carries the old one; a device or a peer given the public part by hand \
         is given the new one",
    ]);
    if authority {
        summary.section("The SSH host authority");
        summary.row([
            "atomos ssh trust",
            "on every administrator's computer: its client trusts the new authority",
        ]);
        summary.row(if at_once {
            [
                "Trusted no longer",
                "the one it replaced, by the next build of each machine and by `atomos ssh \
                 trust`: a machine not built again since is refused",
            ]
        } else {
            [
                "atomos ssh retire",
                "once every machine is built again: until then the one it replaced is trusted \
                 beside it",
            ]
        });
    }
    output.summary(&summary);
    Ok(())
}

/// Take an entry out.
///
/// # Errors
///
/// If the vault cannot be opened or written, or there is no such entry.
pub(crate) fn remove(
    config: &Path,
    entry: &str,
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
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
pub(crate) fn names(path: &Path) -> Result<Vec<String>, Error> {
    let written = read_vault(path)?;
    let sealed = project::read(&written).context(format!("reading {}", path.display()))?;
    Ok(sealed.names().map(str::to_owned).collect())
}

/// The text of the vault at `path`.
fn read_vault(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).context(format!("cannot read the vault at {}", path.display()))
}

/// The vault beside a configuration, when there is one.
///
/// Asked before anything else — before a passphrase is typed for a vault that
/// is not there — and answered with what makes one.
fn existing(config: &Path) -> Result<PathBuf, Error> {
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
/// every machine already trusts ([`crate::material::locked`]). Let go the
/// moment it is dropped. Waited for, polled, for `wait` at most.
///
/// # Errors
///
/// The lock file cannot be opened or locked, or another holds it past
/// `wait`, naming it.
pub(crate) fn locked(
    path: &Path,
    wait: std::time::Duration,
) -> Result<atomos_syscall_process::locked::Locked, Error> {
    let keys = crate::material::beside(path);
    crate::material::make(&keys)?;
    crate::material::locked(
        &keys.join("vault.lock"),
        &format!("writing {} of this project", path.display()),
        wait,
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
/// of every file atomos replaces (`atomos_config::edit::replaced`) --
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
    atomos_config::edit::replaced(&[replacement]).with_context(writing)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use atomos_cryptography::password::Cost;
    use atomos_secret::SecretBox;
    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::{Runtime, Vault, project};

    use super::{
        Asking, MACHINE_VAULT, Reason, anchor_now, beside, carried, create, held_to, key_file_from,
        locked, names, of_the_machine, opened, paired_as_kept, passphrase_of, shadow, strong,
        to_change, write, write_project,
    };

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
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the second command waiting on the vault's lock; \
                          the event would be its refused try, which the lock's poll says to no one \
                          (a blocking flock(2) would be listed in /proc/locks)"
            )]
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
    }

    #[test]
    fn a_machine_s_vault_without_its_passphrase_is_refused_with_its_ways_out() {
        let (at, project, theirs, key) = a_project_s_vault();
        let keys = at.path().join("atomos.project.keys/gw");
        of_the_machine(&project, &theirs, "gw", &wanted(&["ca_root"]), &keys).expect("made");

        // A kept vault whose passphrase the project's vault lost is said,
        // and nothing is made in its place.
        let mut project_s = the_project_s(&project, &key);
        project_s.remove(&passphrase_of("gw"));
        write_project(&beside(&project), &project_s).expect("written");
        let before = std::fs::read(beside(&project)).expect("the project's vault");
        let kept_before = std::fs::read(keys.join(MACHINE_VAULT)).expect("the machine's");
        let error = of_the_machine(&project, &theirs, "gw", &wanted(&["ca_root"]), &keys)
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
        let anew = of_the_machine(&project, &theirs, "gw", &wanted(&["ca_root"]), &keys)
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
        of_the_machine(&project, &theirs, "gw", &wanted(&["pppoe-isp"]), &here).expect("made");
        let before = std::fs::read(beside(&project)).expect("the project's vault");
        let error = of_the_machine(&project, &theirs, "gw", &wanted(&["pppoe-isp"]), &elsewhere)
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
            "Only for a machine set up anew: `atomos vault remove {} passphrase_gw`",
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
        let brought = of_the_machine(&project, &theirs, "gw", &wanted(&["pppoe-isp"]), &elsewhere)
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
        of_the_machine(&project, &theirs, "gw", &wanted(&["tsig"]), &here).expect("made");
        let mut project_s = the_project_s(&project, &key);
        project_s.remove(&passphrase_of("gw"));
        write_project(&beside(&project), &project_s).expect("written");
        let elsewhere = at.path().join("elsewhere/gw");
        of_the_machine(&project, &theirs, "gw", &wanted(&["tsig"]), &elsewhere)
            .expect("made anew there");
        let said = format!(
            "{:#}",
            of_the_machine(&project, &theirs, "gw", &wanted(&["tsig"]), &here)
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
        locked(&beside(&project), std::time::Duration::ZERO).expect("the lock's file made");
        let directory = std::fs::Permissions::from_mode;
        std::fs::set_permissions(at.path(), directory(0o500)).expect("read-only");
        let stopped = of_the_machine(&project, &theirs, "gw", &wanted(&["tsig"]), &keys)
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
            of_the_machine(&project, &theirs, "gw", &wanted(&["tsig"]), &keys)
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
            of_the_machine(&project, &theirs, "gw", &wanted(&[]), &keys)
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
        assert!(!keys.exists(), "nothing kept, not even its directory");
        assert!(
            !the_project_s(&project, &key).holds(&passphrase_of("gw")),
            "no passphrase kept for a vault that was not made"
        );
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
        assert_eq!(
            said,
            "neither ATOMOS_ADMIN_KEY nor HOME says where the administrator's key is: set \
             ATOMOS_ADMIN_KEY to its file"
        );
    }

    #[test]
    fn a_machine_s_vault_says_what_it_holds_and_what_it_lacks() {
        let (at, project, theirs, _) = a_project_s_vault();
        let keys = at.path().join("atomos.project.keys/fw");
        let empty = of_the_machine(&project, &theirs, "fw", &wanted(&[]), &keys).expect("made");
        assert!(empty.said().contains("holds nothing"), "{}", empty.said());
        let again = of_the_machine(&project, &theirs, "fw", &wanted(&[]), &keys).expect("kept");
        assert_eq!(again.pair_made(&project), None, "{}", again.said());
        let error = of_the_machine(&project, &theirs, "fw", &wanted(&["absent"]), &keys)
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
    fn under_yes_a_terminal_on_standard_input_is_refused_naming_every_answer() {
        // State transition over (--yes, standard input a terminal): only
        // both together are refused -- nobody is to be asked, and what would
        // be read is a person typing. Oracle: the module's rule that a
        // passphrase comes from the terminal or, under --yes, from standard
        // input, one line per answer, in order.
        let said = format!(
            "{:#}",
            Asking::new(true)
                .ready_on(
                    true,
                    &["the passphrase of your key", "the secret for \"isp\""]
                )
                .expect_err("a terminal under --yes")
        );
        assert!(
            said.contains(
                "so the passphrase of your key, then the secret for \"isp\" come(s) from \
                 standard input"
            ) && said.ends_with("Pipe them in"),
            "{said}"
        );
        Asking::new(true)
            .ready_on(false, &["the passphrase of your key"])
            .expect("piped in under --yes");
        Asking::new(false)
            .ready_on(true, &["the passphrase of your key"])
            .expect("typed on the terminal");
    }

    #[test]
    fn a_vault_an_image_carries_is_refused_where_there_is_none_or_it_is_no_vault() {
        // Partition of what is beside the configuration: nothing, a file
        // that is no vault, a machine's vault. Oracle: Q-115 -- a machine
        // that opens a vault at boot it does not carry stops there, so the
        // build says it, naming the file and what puts the entries in.
        let at = tempfile::Builder::new()
            .prefix("atomos-vault-carried-")
            .tempdir()
            .expect("a directory of the test's own");
        let configuration = at.path().join("atomos.project.yaml");
        let path = beside(&configuration);
        let said = format!(
            "{:#}",
            carried(&configuration, "passphrase").expect_err("none there")
        );
        assert!(
            said.contains(&format!(
                "opens by its passphrase at boot, so the image carries it, and there is no vault \
                 to carry at {}: put the entries it refers to in with `atomos vault set {} \
                 <entry>`",
                path.display(),
                configuration.display()
            )),
            "{said}"
        );
        std::fs::write(&path, "a vault in name only\n").expect("written");
        let said = format!(
            "{:#}",
            carried(&configuration, "passphrase").expect_err("no vault")
        );
        assert!(
            said.starts_with(&format!(
                "{} is not a vault an image can carry",
                path.display()
            )),
            "{said}"
        );
        let own = SecretBox::new(Box::from("the machine's own passphrase"));
        let mut made = Vault::create(&own, Cost::DEFAULT).expect("a vault");
        made.put("isp", &secret("the line")).expect("put");
        write(&path, &made).expect("written");
        assert_eq!(
            carried(&configuration, "passphrase").expect("carried"),
            std::fs::read_to_string(&path).expect("read")
        );
    }

    #[test]
    fn a_vault_is_made_only_beside_a_configuration_that_is_there() {
        // Boundary: the configuration absent. Oracle: the vault goes beside
        // the configuration whose secrets it holds and is found there by
        // name, so with none there is nothing to put it beside -- and
        // nothing is written.
        let at = tempfile::Builder::new()
            .prefix("atomos-vault-create-")
            .tempdir()
            .expect("a directory of the test's own");
        let configuration = at.path().join("atomos.project.yaml");
        let said = format!(
            "{:#}",
            create(
                &configuration,
                &[],
                &Asking::new(true),
                &atomos_output::Output::new(false)
            )
            .expect_err("no configuration")
        );
        assert!(
            said.starts_with(&format!(
                "there is no configuration at {}. A vault goes beside the configuration",
                configuration.display()
            )),
            "{said}"
        );
        assert!(!beside(&configuration).exists(), "no vault written");
    }

    #[test]
    fn a_machine_s_vault_that_cannot_be_read_is_said_and_never_made_anew() {
        // Partition of the kept vault: there, absent, unreadable -- the last
        // here, a directory in its place. Oracle: a new vault would be a new
        // runtime key and the machine's kept state lost (round 15), so what
        // cannot be read is said by its path, and no passphrase is made for
        // a vault in its place.
        let (at, project, theirs, key) = a_project_s_vault();
        let keys = at.path().join("atomos.project.keys/gw");
        std::fs::create_dir_all(keys.join(MACHINE_VAULT)).expect("a directory in its place");
        let said = format!(
            "{:#}",
            of_the_machine(&project, &theirs, "gw", &wanted(&["tsig"]), &keys)
                .map(|_| ())
                .expect_err("unreadable")
        );
        assert!(
            said.starts_with(&format!("reading {}", keys.join(MACHINE_VAULT).display())),
            "{said}"
        );
        assert!(
            !the_project_s(&project, &key).holds(&passphrase_of("gw")),
            "no passphrase was made for it"
        );
    }

    #[test]
    fn a_renamed_entry_s_references_are_said_once_for_each_file() {
        // Partition of the files that may name the entry: the project's,
        // one machine's own, one two machines are described in. Oracle: the
        // summary names each file whose lines still say vault:<old> once,
        // with every such line -- a file listed twice would be read as two.
        let at = tempfile::Builder::new()
            .prefix("atomos-vault-rename-")
            .tempdir()
            .expect("a directory of the test's own");
        let project = at.path().join("atomos.project.yaml");
        std::fs::write(
            &project,
            "name: office\nsites:\n  - name: office\n    timezone: Europe/Berlin\nmachines:\n  - \
             name: gw\n    instances: one\n  - name: fw\n    instances: one\n    file: \
             edge.atomos.yaml\n  - name: lb\n    instances: one\n    file: edge.atomos.yaml\n",
        )
        .expect("a project");
        std::fs::write(
            at.path().join("edge.atomos.yaml"),
            "networks:\n  - password: vault:isp\n  - other: vault:isp-two\n  - again: \
             vault:isp\n",
        )
        .expect("the shared file");
        std::fs::write(at.path().join("gw.atomos.yaml"), "name: gw\n").expect("gw's file");
        assert_eq!(
            to_change(&project, ("isp", "line")),
            [format!(
                "vault:isp on line(s) 2, 4 of {}, which has to say vault:line",
                at.path().join("edge.atomos.yaml").display()
            )]
        );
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
}

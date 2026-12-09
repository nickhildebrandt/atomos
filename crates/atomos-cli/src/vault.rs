// SPDX-License-Identifier: Apache-2.0

//! The vault, from the outside: making one, putting a secret in, seeing what
//! is in it.
//!
//! The configuration never holds a secret — it holds `vault:<entry>` — so this
//! is where the secrets themselves are typed, once, into a file the machine
//! takes them from: the image carries it, and the machine opens it at boot.
//! The file and the cryptography are [`atomos_vault`]; what is here is the
//! part with a person in front of it.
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
//! process list to every account on the machine. It is typed on the terminal
//! with the echo off, or -- when nobody is there to type it, under `--yes` or
//! without a terminal -- read from standard input, one line per answer, which
//! is what a script should be using anyway.

use std::collections::BTreeMap;
use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use atomos_output::{Output, Summary};
use atomos_vault::{Cost, Vault};
use secrecy::{ExposeSecret as _, SecretBox};

/// How a vault command has the answers it needs: asked on the terminal, or
/// read from standard input when nobody is there.
pub(crate) struct Asking {
    yes: bool,
    /// The project's vault's passphrase, once asked: a command that builds
    /// every machine of a project asks it once.
    project: std::sync::Mutex<Option<SecretBox<str>>>,
}

impl Asking {
    /// Under `--yes` or not.
    pub(crate) fn new(yes: bool) -> Self {
        Self {
            yes,
            project: std::sync::Mutex::new(None),
        }
    }

    /// Before the first step: whether every answer the command needs can be
    /// had. Under `--yes` nobody is asked, so they come from standard input --
    /// which, when it is the terminal, is a person after all.
    fn ready(&self, answers: &[&str]) -> Result<()> {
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
    fn secret(what: &str) -> Result<SecretBox<str>> {
        atomos_tui::secret(what).with_context(|| format!("asking for {what}"))
    }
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

/// [`MachineVault`], made or brought up to date from the project's vault at
/// `project` with `passphrase`, for the machine `name` whose configuration
/// refers to `wanted` -- each entry with the fields that refer to it -- kept
/// in `keys`.
///
/// # Errors
///
/// A project vault that does not open, an entry the machine refers to that
/// it does not hold, or a file that cannot be written.
pub(crate) fn of_the_machine(
    project: &Path,
    passphrase: &SecretBox<str>,
    name: &str,
    wanted: &BTreeMap<String, Vec<String>>,
    keys: &Path,
) -> Result<MachineVault> {
    let mut theirs = open(project, passphrase)?;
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
        project.display()
    );
    if made {
        let new = atomos_vault::random_passphrase().context("the machine's passphrase")?;
        theirs
            .put(
                &entry,
                &SecretBox::new(Box::new(new.expose_secret().as_bytes().to_vec())),
            )
            .context("keeping the machine's passphrase")?;
        write(project, &theirs)?;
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
    for wanted in wanted.keys() {
        let secret = theirs
            .get(wanted)
            .with_context(|| format!("{} holds no entry called {wanted:?}", project.display()))?;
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
    Ok(MachineVault {
        written,
        path,
        passphrase: own,
        holds: wanted
            .iter()
            .map(|(entry, reasons)| (entry.clone(), reasons.clone()))
            .collect(),
        made,
    })
}

/// The project's vault's passphrase, asked before the first step of a
/// command that makes a machine's vault from it.
///
/// # Errors
///
/// Nobody there to ask and nothing on standard input, or nothing typed.
pub(crate) fn project_s_passphrase(asking: &Asking) -> Result<SecretBox<str>> {
    let mut kept = asking
        .project
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(passphrase) = kept.as_ref() {
        return Ok(SecretBox::new(Box::from(passphrase.expose_secret())));
    }
    asking.ready(&["the project's vault's passphrase"])?;
    let asked = Asking::secret("the project's vault's passphrase")?;
    *kept = Some(SecretBox::new(Box::from(asked.expose_secret())));
    Ok(asked)
}

/// Make a vault that does not exist yet, beside a configuration.
///
/// # Errors
///
/// If the configuration is not there — a vault beside a name somebody
/// mistyped is a vault nothing reads — if one is already there — a new vault
/// where one exists is every secret in the old one gone — if the passphrase is
/// empty, or if it cannot be written.
pub(crate) fn create(config: &Path, asking: &Asking, output: &Output) -> Result<()> {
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

    asking.ready(&["the passphrase", "the passphrase again"])?;
    let passphrase = Asking::secret("a passphrase for the new vault")?;
    if secrecy::ExposeSecret::expose_secret(&passphrase).is_empty() {
        anyhow::bail!(
            "an empty passphrase locks nothing. Type one -- or, from a script, put it on \
             standard input twice, a line each, as it is asked for twice"
        );
    }
    strong(&passphrase)?;
    let again = Asking::secret("the same passphrase again")?;
    if !same(&passphrase, &again) {
        anyhow::bail!("the two passphrases are not the same");
    }

    let route = output.route(format!("Create vault {}", path.display()));
    let deriving = route.add("Derive the vault key from the passphrase (Argon2id)");
    let writing = route.add("Seal and write the vault");
    route.plan();
    let vault = route.run(deriving, || {
        Vault::create(&passphrase, Cost::DEFAULT).context("making the vault")
    })?;
    route.run(writing, || write(path, &vault))?;

    let mut summary = Summary::new("Vault created");
    summary.row(["Vault", &path.display().to_string()]);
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
    let mut answers = vec!["the passphrase".to_owned()];
    if read.is_none() {
        answers.push(format!("the secret for {entry:?}"));
    }
    asking.ready(&answers.iter().map(String::as_str).collect::<Vec<_>>())?;
    let passphrase = Asking::secret("the vault's passphrase")?;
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
    let opening = route.add("Open the vault (Argon2id)");
    let storing = route.add(format!("Store entry {entry}"));
    let writing = route.add("Seal and write the vault");
    route.plan();
    let mut vault = route.run(opening, || open(path, &passphrase))?;
    route.run(storing, || {
        vault.put(entry, &secret).context("putting it in")
    })?;
    route.run(writing, || write(path, &vault))?;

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
         keeps itself -- the internal CA's, which `atomos vault ca` makes, and the WireGuard \
         servers', which `atomos vault wireguard` makes",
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
    asking.ready(&["the passphrase"])?;
    let passphrase = Asking::secret("the vault's passphrase")?;

    let route = output.route(format!("Generate {entry} in {}", path.display()));
    let opening = route.add("Open the vault (Argon2id)");
    let making = route.add(format!("Make {length} letters and digits for {entry}"));
    let writing = route.add("Seal and write the vault");
    route.plan();
    let mut vault = route.run(opening, || open(path, &passphrase))?;
    route.run(making, || {
        let made = atomos_vault::random_secret(length).context("making the secret")?;
        let bytes = SecretBox::new(Box::new(
            secrecy::ExposeSecret::expose_secret(&made)
                .as_bytes()
                .to_vec(),
        ));
        vault.put(entry, &bytes).context("putting it in")
    })?;
    route.run(writing, || write(path, &vault))?;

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
    asking.ready(&["the passphrase"])?;
    let passphrase = Asking::secret("the vault's passphrase")?;

    let route = output.route(format!("Rename {from} to {to} in {}", path.display()));
    let opening = route.add("Open the vault (Argon2id)");
    let renaming = route.add(format!("Rename entry {from} to {to}"));
    let writing = route.add("Seal and write the vault");
    route.plan();
    let mut vault = route.run(opening, || open(path, &passphrase))?;
    route.run(renaming, || {
        let secret = vault.get(from).context("taking it out")?;
        vault.put(to, &secret).context("putting it in")?;
        vault.remove(from);
        Ok::<_, anyhow::Error>(())
    })?;
    route.run(writing, || write(path, &vault))?;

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

/// Change the vault's passphrase: every entry sealed again under the new one,
/// its master key and so its entries and the machine's runtime vault's key
/// as they were -- a machine built with the vault opens it with the new
/// passphrase once it is built again with it.
///
/// # Errors
///
/// If the vault cannot be opened, the two new passphrases differ or the new
/// one is too weak, or the file cannot be written.
pub(crate) fn passphrase(config: &Path, asking: &Asking, output: &Output) -> Result<()> {
    let path = &existing(config)?;
    asking.ready(&[
        "the passphrase",
        "the new passphrase",
        "the new passphrase again",
    ])?;
    let old = Asking::secret("the vault's passphrase")?;
    let new = Asking::secret("a new passphrase for the vault")?;
    strong(&new)?;
    let again = Asking::secret("the same new passphrase again")?;
    if !same(&new, &again) {
        anyhow::bail!("the two new passphrases are not the same; nothing was changed");
    }

    let route = output.route(format!("Change the passphrase of {}", path.display()));
    let opening = route.add("Open the vault (Argon2id)");
    let sealing = route.add("Derive the new key and seal the vault under it (Argon2id)");
    let writing = route.add("Write the vault");
    route.plan();
    let vault = route.run(opening, || open(path, &old))?;
    let resealed = route.run(sealing, || vault.under(&new).context("sealing it again"))?;
    route.run(writing, || write(path, &resealed))?;

    let mut summary = Summary::new("Passphrase changed");
    summary.row(["Vault", &path.display().to_string()]);
    summary.row(["Entries", &names(path)?.len().to_string()]);
    output.summary(&summary);
    Ok(())
}

/// Open the vault and every entry in it: whether the passphrase opens it and
/// each entry is what was sealed, said entry by entry.
///
/// # Errors
///
/// If the vault cannot be opened, or an entry does not open.
pub(crate) fn check(config: &Path, asking: &Asking, output: &Output) -> Result<()> {
    let path = &existing(config)?;
    asking.ready(&["the passphrase"])?;
    let passphrase = Asking::secret("the vault's passphrase")?;
    let held = names(path)?;

    let route = output.route(format!("Check {}", path.display()));
    let opening = route.add("Open the vault (Argon2id)");
    let opening_each = route.add(format!("Open each of its {} entries", held.len()));
    route.plan();
    // A vault in the form before Q-236 opened as it was sealed and sealed
    // again with today's cipher -- every entry, the key and the header as
    // they were -- and written back: the one place the old cipher is read.
    let mut converted = false;
    let vault = route.run(opening, || {
        let written = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read the vault at {}", path.display()))?;
        match Vault::open(&written, &passphrase) {
            Err(atomos_vault::Error::Before) => {
                converted = true;
                let vault = Vault::converted(&written, &passphrase)
                    .with_context(|| format!("converting {}", path.display()))?;
                write(path, &vault)?;
                Ok(vault)
            }
            opened => opened.with_context(|| format!("opening {}", path.display())),
        }
    })?;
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
    if converted {
        summary.row([
            "Converted",
            "sealed again with AES-256-GCM-SIV, as it was sealed with XChaCha20-Poly1305 before \
             2026-10-28 (Q-236)",
        ]);
    }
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
    let path = &existing(config)?;
    if !reveal {
        anyhow::bail!(
            "show prints {entry:?} on this terminal, where its scrollback, a shell's history of \
             it and a screen recording keep it: say --reveal to mean that"
        );
    }
    asking.ready(&["the passphrase"])?;
    let passphrase = Asking::secret("the vault's passphrase")?;
    let vault = open(path, &passphrase)?;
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
        atomos_output::answer(&atomos_vault::base64(bytes));
    }
    Ok(())
}

/// What a passphrase a vault is sealed under has to be at least (Q-223): the
/// vault is committed beside the configuration, where whoever has the
/// repository can try passphrases against it for as long as they like.
const SHORTEST: usize = 12;

/// Whether `passphrase` is one to seal a vault under: twelve characters at
/// least, and more than one of them.
fn strong(passphrase: &SecretBox<str>) -> Result<()> {
    let typed = secrecy::ExposeSecret::expose_secret(passphrase);
    let characters = typed.chars().count();
    let distinct = typed
        .chars()
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    if characters < SHORTEST || distinct < 4 {
        anyhow::bail!(
            "that passphrase is too weak to seal a vault that is committed beside its \
             configuration, where anybody with the repository can try passphrases against it: \
             {SHORTEST} characters at least, and not one or two repeated -- a few words do"
        );
    }
    Ok(())
}

/// Make the server key of the `WireGuard` access to `network` (Q-132 3a):
/// a pair, its private half into the vault as `wireguard_<network>`, its
/// public half into the keys directory as `wireguard-<network>.pub`, where the
/// build reads it and where whoever configures a peer by hand finds it. Or,
/// where `network` is a link of the project's (Q-274), a pair for each end:
/// `wireguard_<link>_<end>` and `wireguard-<link>-<end>.pub`, each end's own,
/// whose public half the other end's build reads.
///
/// Once: every peer trusts the key, so a second one for the same network would
/// be every peer's configuration broken. To make a new one is to take the
/// entry and the file away first, said in so many words.
///
/// # Errors
///
/// If there is no vault, the network is no name an entry can have, there is a
/// key already, or the vault or the file cannot be written.
pub(crate) fn wireguard(
    config: &Path,
    network: &str,
    asking: &Asking,
    output: &Output,
) -> Result<()> {
    let path = &existing(config)?;
    let keys = crate::material::beside(config);
    // Each key: its entry, the name of the file its public half is kept in,
    // and whose it is, as the operator reads it.
    let made: Vec<(String, String, String)> = match link_ends(config, network)? {
        Some(ends) => ends
            .iter()
            .map(|end| {
                let file = atomos_config::project::LinkEnd::public_file(network, end);
                (
                    atomos_config::project::LinkEnd::entry_of(network, end),
                    file.trim_end_matches(".pub").to_owned(),
                    format!("{end}'s end of the link {network}"),
                )
            })
            .collect(),
        None => vec![(
            format!("wireguard_{network}"),
            format!("wireguard-{network}"),
            format!("the access to {network}"),
        )],
    };
    let there = names(path)?;
    for (entry, name, whose) in &made {
        atomos_vault::usable_name(entry).context("naming the entry")?;
        let public = keys.join(format!("{name}.pub"));
        if there.contains(entry) || public.exists() {
            anyhow::bail!(
                "{whose} has a key already -- {} -- and its peers trust it: a new one \
                 would break every peer's configuration. To make one anyway, take the old \
                 one away first: `atomos vault remove {} {entry}` and delete {}",
                if public.exists() {
                    public.display().to_string()
                } else {
                    format!("{entry} in {}", path.display())
                },
                config.display(),
                public.display()
            );
        }
    }
    asking.ready(&["the passphrase"])?;
    let passphrase = Asking::secret("the vault's passphrase")?;
    let pairs = made
        .iter()
        .map(|_| atomos_engine::material::WireGuardPair::made().context("making the key"))
        .collect::<Result<Vec<_>>>()?;

    let route = output.route(format!("Make the WireGuard key for {network}"));
    let opening = route.add("Open the vault (Argon2id)");
    let storing: Vec<_> = made
        .iter()
        .map(|(entry, ..)| route.add(format!("Store the private half as {entry}")))
        .collect();
    let writing = route.add("Seal and write the vault");
    let showing: Vec<_> = made
        .iter()
        .map(|(_, name, _)| {
            route.add(format!(
                "Write the public half to {}",
                keys.join(format!("{name}.pub")).display()
            ))
        })
        .collect();
    route.plan();
    let mut vault = route.run(opening, || open(path, &passphrase))?;
    for ((step, (entry, ..)), pair) in storing.into_iter().zip(&made).zip(&pairs) {
        route.run(step, || {
            let bytes = SecretBox::new(Box::new(pair.private().as_bytes().to_vec()));
            vault.put(entry, &bytes).context("putting it in")
        })?;
    }
    route.run(writing, || write(path, &vault))?;
    for ((step, (entry, name, _)), pair) in showing.into_iter().zip(&made).zip(&pairs) {
        route.run(step, || {
            crate::material::keep_public(&keys, name, pair.public()).and_then(|written| {
                if written {
                    Ok(())
                } else {
                    Err(anyhow::anyhow!(
                        "{} appeared while the key was being made; the vault holds the new \
                         key as {entry}, and its public half is: {}",
                        keys.join(format!("{name}.pub")).display(),
                        pair.public()
                    ))
                }
            })
        })?;
    }

    let mut summary = Summary::new("WireGuard key made");
    summary.row(["Vault", &path.display().to_string()]);
    for ((entry, name, whose), pair) in made.iter().zip(&pairs) {
        summary.section(whose);
        summary.row(["Entry", entry]);
        summary.row(["Public key", pair.public()]);
        summary.row([
            "File",
            &keys.join(format!("{name}.pub")).display().to_string(),
        ]);
    }
    output.summary(&summary);
    Ok(())
}

/// The two ends of the link `name`, where `config` is a project's file and
/// the project has a link of that name.
fn link_ends(config: &Path, name: &str) -> Result<Option<[String; 2]>> {
    if config.file_name() != Some(atomos_config::project::FILE.as_ref()) {
        return Ok(None);
    }
    let display = config.display().to_string();
    let source = crate::reading::hand_written(config)?;
    let (_, rendered) = crate::reading::resolved(config, &display, &source)?;
    let project = atomos_config::project::read(&display, &rendered)?;
    Ok(project
        .links
        .iter()
        .find(|link| link.name.value == name)
        .and_then(|link| match &link.between.value[..] {
            [first, second] => Some([first.value.clone(), second.value.clone()]),
            _ => None,
        }))
}

/// Where the root's certificate goes beside the configuration's other keys:
/// what a device is given to trust.
pub(crate) const CA_ROOT_FILE: &str = "ca-root.crt";

/// Make the internal CA's root (Q-134, as Q-201 changed it): its certificate
/// and key into the vault as one entry, from which the keyring issues the
/// intermediates at every boot, and its certificate beside the
/// configuration's other keys -- or, with `renew`, a new one in place of the
/// one the vault holds.
///
/// # Errors
///
/// If the configuration has no domain, if there is a root already and
/// `renew` was not asked -- every device that trusts it would refuse a new
/// one -- or if the vault or the file cannot be written.
pub(crate) fn ca(config: &Path, renew: bool, asking: &Asking, output: &Output) -> Result<()> {
    use atomos_vault::authority::{ENTRY, INTERMEDIATE_DAYS, ROOT_DAYS, Root};

    let path = &existing(config)?;
    let display = config.display().to_string();
    let source = crate::reading::hand_written(config)?;
    let (_, rendered) = crate::reading::resolved(config, &display, &source)?;
    // A project's CA is the whole instance's: one domain, one root every
    // machine's devices trust.
    let (name, domain) = if config.file_name() == Some(atomos_config::project::FILE.as_ref()) {
        let project = atomos_config::project::read(&display, &rendered)?;
        (
            project.name.value,
            project.domain.map(|domain| domain.value),
        )
    } else {
        let parsed = atomos_config::parse(&display, &rendered)?;
        (parsed.name.value, parsed.domain.map(|domain| domain.value))
    };
    let Some(domain) = domain else {
        anyhow::bail!(
            "{display} has no domain, and the internal CA vouches for names under the \
             instance's domain and no others: write `domain:` first"
        );
    };
    let keys = crate::material::beside(config);
    let there = names(path)?.into_iter().any(|entry| entry == ENTRY);
    match (there, renew) {
        (true, false) => anyhow::bail!(
            "{display} has an internal CA already -- {ENTRY} in {} -- and every device that \
             trusts its root would refuse a new one: `--renew` makes one in its place, before \
             the old one ends, and every device has to trust the new one then",
            path.display()
        ),
        (false, true) => anyhow::bail!(
            "{display} has no internal CA to renew -- there is no {ENTRY} in {}: `atomos vault \
             ca {display}` makes one",
            path.display()
        ),
        _ => {}
    }
    asking.ready(&["the passphrase"])?;
    let passphrase = Asking::secret("the vault's passphrase")?;
    let root = Root::made(&name, &domain, std::time::SystemTime::now())?;

    let route = output.route(if renew {
        format!("Renew the internal CA for {domain}")
    } else {
        format!("Make the internal CA for {domain}")
    });
    let opening = route.add("Open the vault (Argon2id)");
    let storing = route.add(format!("Store the root as {ENTRY}"));
    let writing = route.add("Seal and write the vault");
    let keeping = route.add(format!("Write its certificate to {}", keys.display()));
    route.plan();
    let mut vault = route.run(opening, || open(path, &passphrase))?;
    route.run(storing, || {
        vault.put(ENTRY, &root.entry()?).context("putting it in")
    })?;
    route.run(writing, || write(path, &vault))?;
    route.run(keeping, || {
        let certificate = root.certificate()?;
        if renew {
            crate::material::replace_file(&keys, CA_ROOT_FILE, &certificate, 0o644)
        } else if crate::material::keep_file(&keys, CA_ROOT_FILE, &certificate, 0o644)? {
            Ok(())
        } else {
            anyhow::bail!(
                "{} is there already, and the vault holds a new root as {ENTRY}, which it is \
                 not the certificate of: take it away and run this again with `--renew`",
                keys.join(CA_ROOT_FILE).display()
            )
        }
    })?;

    let mut summary = Summary::new(if renew {
        "Internal CA renewed"
    } else {
        "Internal CA made"
    });
    summary.row(["Vault", &path.display().to_string()]);
    summary.row(["Entry", ENTRY]);
    summary.row(["Names", &format!("{domain} and below")]);
    summary.row(["Root", &keys.join(CA_ROOT_FILE).display().to_string()]);
    summary.row([
        "Good for",
        &format!(
            "{ROOT_DAYS} days; each machine issues its intermediates at every boot, for \
             {INTERMEDIATE_DAYS} days at most"
        ),
    ]);
    output.summary(&summary);
    Ok(())
}

/// The files a client of a machine's PostgreSQL is handed (Q-264), as libpq
/// looks for them in `~/.postgresql/`: its certificate, its key, and the
/// root it checks the server's certificate against.
pub(crate) const POSTGRES_FILES: [&str; 3] = ["postgresql.crt", "postgresql.key", "root.crt"];

/// How long a client's certificate is good for where nobody says, and at
/// most, in days.
pub(crate) const POSTGRES_DAYS: i64 = 365;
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
    asking.ready(&["the passphrase"])?;
    let passphrase = Asking::secret("the vault's passphrase")?;

    let route = output.route(format!(
        "Issue the PostgreSQL client {client} its certificate"
    ));
    let opening = route.add("Open the vault (Argon2id)");
    let issuing = route.add(format!("Issue it for {days} days"));
    let writing = route.add(format!("Write it to {}", into.display()));
    route.plan();
    let vault = route.run(opening, || open(path, &passphrase))?;
    let now = std::time::SystemTime::now();
    let (root, issued) = route.run(issuing, || {
        let entry = vault.get(ENTRY).map_err(|_| {
            anyhow::anyhow!(
                "{} holds no internal CA -- no {ENTRY} -- to issue from: `atomos vault ca` makes \
                 one",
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
    asking.ready(&["the passphrase"])?;
    let passphrase = Asking::secret("the vault's passphrase")?;

    let route = output.route(format!("Remove {entry} from {}", path.display()));
    let opening = route.add("Open the vault (Argon2id)");
    let removing = route.add(format!("Remove entry {entry}"));
    let writing = route.add("Seal and write the vault");
    route.plan();
    let mut vault = route.run(opening, || open(path, &passphrase))?;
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
    route.run(writing, || write(path, &vault))?;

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
    let written = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read the vault at {}", path.display()))?;
    Vault::names(&written).with_context(|| format!("reading {}", path.display()))
}

/// The vault beside a configuration, when there is one.
///
/// Asked before anything else — before a passphrase is typed for a vault that
/// is not there — and answered with what makes one.
fn existing(config: &Path) -> Result<PathBuf> {
    let path = beside(config);
    if !path.exists() {
        anyhow::bail!(
            "there is no vault at {}; `atomos vault init {}` makes one",
            path.display(),
            config.display()
        );
    }
    Ok(path)
}

/// Open a vault, with the passphrase already asked for.
fn open(path: &Path, passphrase: &SecretBox<str>) -> Result<Vault> {
    let written = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read the vault at {}", path.display()))?;
    Vault::open(&written, passphrase).with_context(|| format!("opening {}", path.display()))
}

/// Write a vault out, with the mode a file full of secrets has.
fn write(path: &Path, vault: &Vault) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let written = vault.written().context("sealing the vault")?;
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
fn same(one: &SecretBox<str>, other: &SecretBox<str>) -> bool {
    use secrecy::ExposeSecret as _;
    one.expose_secret() == other.expose_secret()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_vault::{Cost, Runtime, Vault};
    use secrecy::{ExposeSecret as _, SecretBox};

    use super::{MACHINE_VAULT, of_the_machine, open, passphrase_of, write};

    fn secret(text: &str) -> SecretBox<Vec<u8>> {
        SecretBox::new(Box::new(text.as_bytes().to_vec()))
    }

    fn wanted(names: &[&str]) -> BTreeMap<String, Vec<String>> {
        names
            .iter()
            .map(|name| ((*name).to_owned(), vec![format!("{name}'s field, line 1")]))
            .collect()
    }

    /// A directory of its own, and in it a project's vault holding three
    /// machines' worth of secrets, with its passphrase.
    fn a_project_s_vault() -> (std::path::PathBuf, std::path::PathBuf, SecretBox<str>) {
        let at = std::env::temp_dir().join(format!("atomos-machine-vault-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&at);
        std::fs::create_dir_all(&at).expect("a directory");
        let project = at.join("atomos.project.vault");
        let theirs = SecretBox::new(Box::from("the project's passphrase"));
        let mut made = Vault::create(&theirs, Cost::DEFAULT).expect("a vault");
        for (name, value) in [("pppoe-isp", "line"), ("tsig", "zone"), ("ca_root", "root")] {
            made.put(name, &secret(value)).expect("put");
        }
        write(&project, &made).expect("written");
        (at, project, theirs)
    }

    #[test]
    fn a_machine_s_vault_holds_what_it_refers_to_under_a_passphrase_of_its_own() {
        let (at, project, theirs) = a_project_s_vault();
        let keys = at.join("atomos.project.keys/gw");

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
        let project_s = open(&project, &theirs).expect("the project's");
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
            Vault::open(&first.written, &theirs).is_err(),
            "the project's passphrase opens nothing of it"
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
        let mut project_s = open(&project, &theirs).expect("the project's");
        project_s.put("ca_root", &secret("renewed")).expect("put");
        write(&project, &project_s).expect("written");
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
        let mut project_s = open(&project, &theirs).expect("the project's");
        project_s.remove(&passphrase_of("gw"));
        write(&project, &project_s).expect("written");
        let said = of_the_machine(&project, &theirs, "gw", &wanted(&["ca_root"]), &keys)
            .map(|_| ())
            .expect_err("refused");
        assert!(format!("{said:#}").contains("no longer holds"), "{said:#}");
        assert!(
            !open(&project, &theirs)
                .expect("the project's")
                .holds(&passphrase_of("gw")),
            "no new passphrase was kept for it"
        );
        let _ = std::fs::remove_dir_all(&at);
    }
}

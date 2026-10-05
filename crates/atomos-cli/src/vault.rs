// SPDX-License-Identifier: Apache-2.0

//! The vault, from the outside: making one, putting a secret in, seeing what
//! is in it.
//!
//! The configuration never holds a secret — it holds `vault:<entry>` — so this
//! is where the secrets themselves are typed, once, into a file the machine
//! takes them from: through the vault's runtime half, which is not built yet. The file and the cryptography are
//! [`atomos_vault`]; what is here is the part with a person in front of it.
//!
//! ## What it will not do
//!
//! **Print a secret.** There is no `get`, and that is a decision rather than
//! an omission: a command that prints secrets is one that ends up in a shell
//! history, a terminal scrollback and somebody's screen recording. What needs
//! a secret is the machine, and the machine gets it from the vault directly.
//!
//! **Take a passphrase on the command line.** An argument is visible in the
//! process list to every account on the machine. It is read from the terminal
//! with the echo off, or — when there is no terminal — from standard input,
//! which is what a script should be using anyway.

use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use atomos_vault::{Cost, Vault};
use secrecy::SecretBox;
use zeroize::Zeroizing;

/// What a vault file is called when nobody says.
///
/// Beside the configuration and named after it: a `vault:` reference means
/// "the vault this configuration's secrets are in", and one file per
/// configuration is what makes that sentence true without anybody choosing a
/// path.
#[must_use]
pub(crate) fn beside(configuration: &Path) -> PathBuf {
    let mut path = configuration.to_path_buf();
    // office-gateway.atomos.yaml -> office-gateway.atomos.vault
    path.set_extension("vault");
    path
}

/// Make a vault that does not exist yet, beside a configuration.
///
/// # Errors
///
/// If the configuration is not there — a vault beside a name somebody
/// mistyped is a vault nothing reads — if one is already there — a new vault
/// where one exists is every secret in the old one gone — if the passphrase is
/// empty, or if it cannot be written.
pub(crate) fn create(config: &Path) -> Result<()> {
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

    let passphrase = asked_for("a passphrase for the new vault")?;
    if secrecy::ExposeSecret::expose_secret(&passphrase).is_empty() {
        anyhow::bail!(
            "an empty passphrase locks nothing. Type one -- or, from a script, put it on \
             standard input twice, a line each, as it is asked for twice"
        );
    }
    let again = asked_for("the same passphrase again")?;
    if !same(&passphrase, &again) {
        anyhow::bail!("the two passphrases are not the same");
    }

    let vault = Vault::create(&passphrase, Cost::DEFAULT).context("making the vault")?;
    write(path, &vault)?;
    println!("{}: a vault with nothing in it", path.display());
    Ok(())
}

/// Put a secret in, or replace the one that is there.
///
/// # Errors
///
/// If the vault cannot be opened, the name is not usable, or the file cannot
/// be written.
pub(crate) fn set(config: &Path, entry: &str) -> Result<()> {
    let path = &existing(config)?;
    // Before anything is typed: a name the vault cannot hold, found after the
    // passphrase, the key derived from it and the secret, is a person asked
    // for all three for nothing.
    atomos_vault::usable_name(entry).context("naming the entry")?;
    let passphrase = asked_for("the vault's passphrase")?;
    let mut vault = open(path, &passphrase)?;

    let secret = asked_for(&format!("the secret for {entry:?}"))?;
    // Nothing typed, or standard input that ended: an empty entry would be
    // delivered to a machine as its secret, and fail there instead of here.
    if secrecy::ExposeSecret::expose_secret(&secret).is_empty() {
        anyhow::bail!(
            "nothing was given for {entry:?} -- an empty line, or standard input that ended -- \
             and an empty secret is not one. Nothing in the vault was changed"
        );
    }
    let bytes = SecretBox::new(Box::new(
        secrecy::ExposeSecret::expose_secret(&secret)
            .as_bytes()
            .to_vec(),
    ));
    vault.put(entry, &bytes).context("putting it in")?;

    write(path, &vault)?;
    println!("{}: {entry} is in the vault", path.display());
    Ok(())
}

/// Take an entry out.
///
/// # Errors
///
/// If the vault cannot be opened or written, or there is no such entry.
pub(crate) fn remove(config: &Path, entry: &str) -> Result<()> {
    let path = &existing(config)?;
    let passphrase = asked_for("the vault's passphrase")?;
    let mut vault = open(path, &passphrase)?;

    if !vault.remove(entry) {
        anyhow::bail!(
            "the vault holds no entry called {entry:?}; `atomos vault list {}` says what it \
             holds",
            config.display()
        );
    }
    write(path, &vault)?;
    println!("{}: {entry} is gone", path.display());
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
pub(crate) fn list(config: &Path) -> Result<()> {
    let path = &existing(config)?;
    let names = names(path)?;
    if names.is_empty() {
        println!("{}: a vault with nothing in it", path.display());
        return Ok(());
    }
    println!("{}: {} entr(ies)", path.display(), names.len());
    for name in names {
        println!("  {name}");
    }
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

/// Ask for something nobody should see being typed.
///
/// From the terminal with the echo off where there is one, and from standard
/// input where there is not — which is what a script should be using, and what
/// makes this usable without a person.
fn asked_for(what: &str) -> Result<SecretBox<str>> {
    let input = std::io::stdin();
    // Wiped when it goes, like what is made of it: the line is copied into
    // the box, and the buffer it was read into would otherwise be freed with
    // the secret still in it. Room for a long one from the start, because a
    // buffer that grows leaves its smaller self behind unwiped.
    let mut line = Zeroizing::new(String::with_capacity(1024));
    if input.is_terminal() {
        print!("{what}: ");
        std::io::stdout().flush().context("writing the prompt")?;
        let quiet = silence(&input)?;
        let read = input.read_line(&mut line);
        restore(&input, &quiet);
        println!();
        read.context("reading the passphrase")?;
    } else {
        input
            .read_line(&mut line)
            .context("reading from standard input")?;
    }
    Ok(SecretBox::new(Box::from(one_line(&line))))
}

/// A line as it was meant, without what ended it: a newline, or the carriage
/// return and newline a script written elsewhere ends one with.
fn one_line(line: &str) -> &str {
    let line = line.strip_suffix('\n').unwrap_or(line);
    line.strip_suffix('\r').unwrap_or(line)
}

/// Turn the terminal's echo off, and answer what it was.
fn silence(terminal: &std::io::Stdin) -> Result<rustix::termios::Termios> {
    let was = rustix::termios::tcgetattr(terminal).context("asking the terminal how it is set")?;
    let mut quiet = was.clone();
    quiet.local_modes -= rustix::termios::LocalModes::ECHO;
    rustix::termios::tcsetattr(terminal, rustix::termios::OptionalActions::Flush, &quiet)
        .context("turning the echo off")?;
    Ok(was)
}

/// Put the terminal back, whatever happened.
fn restore(terminal: &std::io::Stdin, was: &rustix::termios::Termios) {
    let _ = rustix::termios::tcsetattr(terminal, rustix::termios::OptionalActions::Flush, was);
}

/// Whether two secrets are the same, without saying how they differ.
fn same(one: &SecretBox<str>, other: &SecretBox<str>) -> bool {
    use secrecy::ExposeSecret as _;
    one.expose_secret() == other.expose_secret()
}

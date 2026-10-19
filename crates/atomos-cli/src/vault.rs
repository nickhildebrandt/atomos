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
//! **Print a secret.** There is no `get`, and that is a decision rather than
//! an omission: a command that prints secrets is one that ends up in a shell
//! history, a terminal scrollback and somebody's screen recording. What needs
//! a secret is the machine, and the machine gets it from the vault directly.
//!
//! **Take a passphrase on the command line.** An argument is visible in the
//! process list to every account on the machine. It is typed on the terminal
//! with the echo off, or -- when nobody is there to type it, under `--yes` or
//! without a terminal -- read from standard input, one line per answer, which
//! is what a script should be using anyway.

use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use atomos_output::{Output, Summary};
use atomos_vault::{Cost, Vault};
use secrecy::SecretBox;

/// How a vault command has the answers it needs: asked on the terminal, or
/// read from standard input when nobody is there.
pub(crate) struct Asking {
    yes: bool,
}

impl Asking {
    /// Under `--yes` or not.
    pub(crate) fn new(yes: bool) -> Self {
        Self { yes }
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
pub(crate) fn shadow(path: &Path, asking: &Asking) -> Result<(String, SecretBox<str>, Vault)> {
    asking.ready(&["the vault's passphrase"])?;
    let passphrase = Asking::secret("the vault's passphrase")?;
    let vault = open(path, &passphrase)?;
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
pub(crate) fn set(config: &Path, entry: &str, asking: &Asking, output: &Output) -> Result<()> {
    let path = &existing(config)?;
    // Before anything is typed: a name the vault cannot hold, found after the
    // passphrase, the key derived from it and the secret, is a person asked
    // for all three for nothing.
    atomos_vault::usable_name(entry).context("naming the entry")?;
    asking.ready(&["the passphrase", &format!("the secret for {entry:?}")])?;
    let passphrase = Asking::secret("the vault's passphrase")?;
    let secret = Asking::secret(&format!("the secret for {entry:?}"))?;
    // Nothing typed, or standard input that ended: an empty entry would be
    // delivered to a machine as its secret, and fail there instead of here.
    if secrecy::ExposeSecret::expose_secret(&secret).is_empty() {
        anyhow::bail!(
            "nothing was given for {entry:?} -- an empty line, or standard input that ended -- \
             and an empty secret is not one. Nothing in the vault was changed"
        );
    }

    let route = output.route(format!("Store {entry} in {}", path.display()));
    let opening = route.add("Open the vault (Argon2id)");
    let storing = route.add(format!("Store entry {entry}"));
    let writing = route.add("Seal and write the vault");
    route.plan();
    let mut vault = route.run(opening, || open(path, &passphrase))?;
    route.run(storing, || {
        let bytes = SecretBox::new(Box::new(
            secrecy::ExposeSecret::expose_secret(&secret)
                .as_bytes()
                .to_vec(),
        ));
        vault.put(entry, &bytes).context("putting it in")
    })?;
    route.run(writing, || write(path, &vault))?;

    let mut summary = Summary::new("Entry stored");
    summary.row(["Vault", &path.display().to_string()]);
    summary.row(["Entry", entry]);
    summary.row(["Entries", &names(path)?.len().to_string()]);
    output.summary(&summary);
    Ok(())
}

/// Make the server key of the `WireGuard` access to `network` (Q-132 3a):
/// a pair, its private half into the vault as `wireguard_<network>`, its
/// public half into the keys directory as `wireguard-<network>.pub`, where the
/// build reads it and where whoever configures a peer by hand finds it.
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
    let entry = format!("wireguard_{network}");
    let name = format!("wireguard-{network}");
    atomos_vault::usable_name(&entry).context("naming the entry")?;
    let keys = crate::material::beside(config);
    let public = keys.join(format!("{name}.pub"));
    if names(path)?.contains(&entry) || public.exists() {
        anyhow::bail!(
            "the access to {network:?} has a server key already -- {} -- and every peer \
             trusts it: a new one would break every peer's configuration. To make one \
             anyway, take the old one away first: `atomos vault remove {} {entry}` and \
             delete {}",
            if public.exists() {
                public.display().to_string()
            } else {
                format!("{entry} in {}", path.display())
            },
            config.display(),
            public.display()
        );
    }
    asking.ready(&["the passphrase"])?;
    let passphrase = Asking::secret("the vault's passphrase")?;
    let pair = atomos_engine::material::WireGuardPair::made().context("making the key")?;

    let route = output.route(format!("Make the WireGuard server key for {network}"));
    let opening = route.add("Open the vault (Argon2id)");
    let storing = route.add(format!("Store the private half as {entry}"));
    let writing = route.add("Seal and write the vault");
    let showing = route.add(format!("Write the public half to {}", public.display()));
    route.plan();
    let mut vault = route.run(opening, || open(path, &passphrase))?;
    route.run(storing, || {
        let bytes = SecretBox::new(Box::new(pair.private().as_bytes().to_vec()));
        vault.put(&entry, &bytes).context("putting it in")
    })?;
    route.run(writing, || write(path, &vault))?;
    route.run(showing, || {
        crate::material::keep_public(&keys, &name, pair.public()).and_then(|written| {
            if written {
                Ok(())
            } else {
                Err(anyhow::anyhow!(
                    "{} appeared while the key was being made; the vault holds the new key \
                     as {entry}, and its public half is: {}",
                    public.display(),
                    pair.public()
                ))
            }
        })
    })?;

    let mut summary = Summary::new("WireGuard server key made");
    summary.row(["Vault", &path.display().to_string()]);
    summary.row(["Entry", &entry]);
    summary.row(["Public key", pair.public()]);
    summary.row(["File", &public.display().to_string()]);
    output.summary(&summary);
    Ok(())
}

/// The vault entry the servers' intermediate's key is (Q-134).
pub(crate) const CA_SERVERS: &str = "ca_servers";

/// The internal CA's files in the keys directory: each certificate, and the
/// two private keys that never leave it -- the root's, and the clients'
/// intermediate's, which signs each person's certificate at build time.
const CA_FILES: [&str; 5] = [
    "ca-root.crt",
    "ca-root.key",
    "ca-servers.crt",
    "ca-clients.crt",
    "ca-clients.key",
];

/// Make the internal CA (Q-134): a root and two intermediates, the servers'
/// intermediate's key into the vault, everything else beside the
/// configuration's other keys.
///
/// # Errors
///
/// If the configuration has no domain, if there is a CA already -- every
/// client that trusts its root would stop trusting a new one -- or if the
/// vault or the files cannot be written.
pub(crate) fn ca(config: &Path, asking: &Asking, output: &Output) -> Result<()> {
    let path = &existing(config)?;
    let display = config.display().to_string();
    let source = crate::reading::hand_written(config)?;
    let (_, rendered) = crate::reading::resolved(config, &display, &source)?;
    let parsed = atomos_config::parse(&display, &rendered)?;
    let Some(domain) = parsed.domain.as_ref().map(|domain| domain.value.clone()) else {
        anyhow::bail!(
            "{display} has no domain, and the internal CA vouches for names under the \
             instance's domain and no others: write `domain:` first"
        );
    };
    let keys = crate::material::beside(config);
    let there: Vec<String> = CA_FILES
        .iter()
        .map(|file| keys.join(file))
        .filter(|file| file.exists())
        .map(|file| file.display().to_string())
        .chain(
            names(path)?
                .into_iter()
                .filter(|entry| entry == CA_SERVERS)
                .map(|entry| format!("{entry} in {}", path.display())),
        )
        .collect();
    if !there.is_empty() {
        anyhow::bail!(
            "{display} has an internal CA already -- {} -- and every client that trusts its \
             root would refuse a new one",
            there.join(", ")
        );
    }
    asking.ready(&["the passphrase"])?;
    let passphrase = Asking::secret("the vault's passphrase")?;
    let authority = atomos_engine::authority::Authority::made(
        &parsed.name.value,
        &domain,
        std::time::SystemTime::now(),
    )?;

    let route = output.route(format!("Make the internal CA for {domain}"));
    let opening = route.add("Open the vault (Argon2id)");
    let storing = route.add(format!("Store the servers' key as {CA_SERVERS}"));
    let writing = route.add("Seal and write the vault");
    let keeping = route.add(format!("Write the rest to {}", keys.display()));
    route.plan();
    let mut vault = route.run(opening, || open(path, &passphrase))?;
    route.run(storing, || {
        let bytes = SecretBox::new(Box::new(authority.servers.key().as_bytes().to_vec()));
        vault.put(CA_SERVERS, &bytes).context("putting it in")
    })?;
    route.run(writing, || write(path, &vault))?;
    route.run(keeping, || {
        for (file, contents, mode) in [
            ("ca-root.crt", authority.root.certificate(), 0o644),
            ("ca-root.key", authority.root.key(), 0o600),
            ("ca-servers.crt", authority.servers.certificate(), 0o644),
            ("ca-clients.crt", authority.clients.certificate(), 0o644),
            ("ca-clients.key", authority.clients.key(), 0o600),
        ] {
            if !crate::material::keep_file(&keys, file, contents, mode)? {
                anyhow::bail!(
                    "{} appeared while the CA was being made; the vault holds the new \
                     servers' key as {CA_SERVERS}, which nothing else of this CA is kept \
                     beside: take it out with `atomos vault remove {display} {CA_SERVERS}` \
                     and make the CA again",
                    keys.join(file).display()
                );
            }
        }
        Ok(())
    })?;

    let mut summary = Summary::new("Internal CA made");
    summary.row(["Vault", &path.display().to_string()]);
    summary.row(["Entry", CA_SERVERS]);
    summary.row(["Names", &format!("{domain} and below")]);
    summary.row(["Root", &keys.join("ca-root.crt").display().to_string()]);
    summary.row([
        "Good for",
        &format!(
            "{} days, each intermediate {}",
            atomos_engine::authority::ROOT_DAYS,
            atomos_engine::authority::INTERMEDIATE_DAYS
        ),
    ]);
    output.summary(&summary);
    Ok(())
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

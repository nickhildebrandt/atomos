// SPDX-License-Identifier: Apache-2.0

//! The keyring: the one process on a running machine that holds its vault open
//! (Q-115).
//!
//! It starts early, before anything that needs a secret, opens the vault the
//! image carries the way the configuration says -- the passphrase its TPM
//! keeps, which it opens itself, before `sysinit.target`, from the seal on
//! the ESP (decision 0258 as amended 2026-12-23), a passphrase asked through
//! systemd's password agents, or the credential a virtual machine's
//! hypervisor passes (Q-123) -- and tells
//! systemd it is ready only then, so
//! that whatever waits for it waits for an open vault. A vault that does not
//! open is never worked around: a wrong passphrase is asked again, and
//! anything else stops the machine with the reason on its console (§6a).
//!
//! Once it is open, it opens the device vault on the first pool --
//! or makes it, on a first boot -- and answers: NetworkManager for the
//! secrets its profiles leave to an agent (decision 0032), systemd for the
//! credentials of the units it starts, and the units that hand it something
//! to keep (decision 0033) -- the library beside this program, each as the
//! tables the build wrote say.
//!
//! Where a unit is given the internal CA's intermediate, it issues it, and
//! watches it and the root it is issued from for as long as it runs: the
//! root's end said loudly from sixty days before, the intermediate issued
//! again before it ends.
//!
//! `atomos-keyring keep <entry> <file>` is the other end of the last: what a
//! unit runs to hand a file over, which is taken from where it was once the
//! keyring has kept it.
//!
//! `atomos-keyring early <way> <file>` runs before all of it, as a unit of
//! its own, on a machine whose first pool is encrypted (Q-399): it opens the
//! early key the pool keeps sealed in `<file>` with the vault's passphrase,
//! taken the way the vault's is, and gives the key to the unit that loads it
//! into the device vault's and the journal's datasets -- and the passphrase
//! a person typed to the keyring, so that they type it once
//! ([`atomos_keyring::early`]).
//!
//! This is the thirteenth crate, and it exists because the responsibility is
//! genuinely new. Folding it into `atomos-vault` would have put a process that
//! answers other processes behind a name nobody would think to audit for it
//! -- see `Q-015`.

#![forbid(unsafe_code)]

mod ask;
mod hypervisor;

use std::convert::Infallible;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, RwLock};

use atomos_cryptography::password::Cost;
use atomos_journal::message::keyring::{
    KEYRING_DEVICE_VAULT_IN_MEMORY, KEYRING_EARLY_KEY_FAILED,
    KEYRING_EARLY_PASSPHRASE_OPENS_NO_VAULT, KEYRING_HANDED_OVER, KEYRING_HANDED_OVER_LEFT_BEHIND,
    KEYRING_NOT_HANDED_OVER, KEYRING_PASSPHRASE_REFUSED, KEYRING_SEAL_LACKING, KEYRING_STOPPED,
    KEYRING_VAULT_OPENED_BY_TPM,
};
use atomos_journal::notify::{Supervisor, Systemd};
use atomos_journal::{Journal, Priority};
use atomos_keyring::configuration::{self, Configuration};
use atomos_keyring::credentials;
use atomos_keyring::device_vault::{self, Kept, MARKS, Place};
use atomos_keyring::periods::Periods;
use atomos_keyring::secrets::{self, TABLE};
use atomos_keyring::{PROCESSES, VAULT, early, give, issue, keep, networkmanager, sealed, watch};
use atomos_secret::SecretBox;
use atomos_vault::CREDENTIAL_TABLES as TABLES;
use atomos_vault::Vault;

/// What opens the vault's passphrase from its seal through the TPM: the
/// machine's TPM at the image's places, or a test's.
type FromTheTpm<'a> = &'a dyn Fn() -> Result<sealed::Opened, sealed::Unopened>;

/// What a person is asked, for the vault and for the early key alike: the
/// one passphrase that opens both.
const ASKED: &str = "atomos: the passphrase of this machine's vault";

/// The filesystem a pool is, as the kernel calls it -- ZFS's, `ZFS_SUPER_MAGIC`
/// (decision 0054): a device vault's directory on anything else is not on
/// the pool.
const ZFS: i128 = 0x2FC1_2FC1;

/// Why the vault did not open.
#[derive(Debug, thiserror::Error)]
enum Failure {
    /// The keyring's configuration cannot be read, or is not its.
    #[error(transparent)]
    Configuration(#[from] configuration::Error),
    /// The unit names no way, or one this keyring does not know.
    #[error(
        "the unit says to open the vault by {0:?}; the ways are `tpm`, `passphrase` and \
         `hypervisor`"
    )]
    Way(String),
    /// The image carries no vault, or one that cannot be read.
    #[error("the vault at {VAULT} cannot be read")]
    Unreadable(#[source] std::io::Error),
    /// The hypervisor's credential gave no passphrase.
    #[error(transparent)]
    Credential(#[from] hypervisor::Missing),
    /// The password agents could not be asked.
    #[error("the passphrase could not be asked for")]
    Asking(#[source] std::io::Error),
    /// The TPM opened no passphrase: nothing else opens a vault the TPM
    /// opens (Q-484).
    #[error(
        "the TPM opened no passphrase of the vault at this start, and a vault the TPM opens is \
         never asked for on the machine (Q-484): recover it through atomos Setup (M8.24)"
    )]
    Unsealed(#[source] sealed::Unopened),
    /// Asking was given up: nobody will type it.
    #[error("asking for the passphrase was given up, and nothing opens the vault without it")]
    Withdrawn,
    /// The vault refused.
    #[error("the vault does not open")]
    Vault(#[from] atomos_vault::Error),
    /// The table of NetworkManager's secrets cannot be read.
    #[error("the table at {TABLE} cannot be read")]
    Table(#[source] std::io::Error),
    /// Nor read as one.
    #[error(transparent)]
    Malformed(#[from] secrets::Malformed),
    /// It names an entry the vault does not hold, which the build checked.
    #[error("the table at {TABLE} names {0}, which the vault does not hold")]
    NotHeld(String),
    /// The device vault did not open, or could not be made.
    #[error(transparent)]
    DeviceVault(#[from] device_vault::Failure),
    /// A table of credentials cannot be read.
    #[error("the tables at {TABLES} cannot be read")]
    Tables(#[source] std::io::Error),
    /// Nor read as one.
    #[error("a table at {TABLES}")]
    Credentials(#[from] credentials::Malformed),
    /// A socket could not be made.
    #[error("the socket at {0} cannot be made")]
    Socket(&'static str, #[source] std::io::Error),
    /// The early key the pool keeps cannot be read.
    #[error("the early key at {0} cannot be read")]
    Sealed(String, #[source] std::io::Error),
    /// Nor opened.
    #[error(transparent)]
    Early(#[from] early::Unopened),
    /// Nor held while it is given.
    #[error("the early key could not be given")]
    Giving(#[source] std::io::Error),
}

fn main() -> ExitCode {
    let journal: &mut dyn Journal = &mut atomos_journal::Process;
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    if let [command, entry, file] = arguments.as_slice()
        && command == "keep"
    {
        return hand_over(Path::new(keep::SOCKET), entry, Path::new(file), journal);
    }
    // systemd as the unit names it: told through this one value alone.
    let mut systemd = Systemd::of_the_process();
    if let [command, way, sealed] = arguments.as_slice()
        && command == "early"
    {
        return early_at_boot(way, Path::new(sealed), &mut systemd, journal);
    }
    let kept_in = arguments.get(1).map(PathBuf::from);
    let held = configured(Path::new(configuration::FILE), journal)
        .and_then(|periods| {
            let (vault, entries) =
                open(arguments.first().map(String::as_str), &mut systemd, journal)?;
            answer(
                vault,
                entries,
                periods,
                kept_in.as_deref(),
                &mut systemd,
                journal,
            )
        })
        .and_then(|(vault, status)| hold(&vault, &status, &mut systemd, journal));
    let Err(failure) = held;
    // To the console as well as the journal, as the unit sets it up: this is
    // the reason the machine stops, and the journal has it as critical.
    journal.say(
        Priority::Critical,
        &KEYRING_STOPPED,
        atomos_error::said(&failure),
    );
    ExitCode::FAILURE
}

/// Hands `file` to the keyring at `socket` to keep as `entry`, and takes it
/// -- and its public half beside it, where there is one -- from where it was
/// once it is kept: what a unit that makes something the vault keeps runs.
/// What became of it is said in `journal`.
fn hand_over(socket: &Path, entry: &str, file: &Path, journal: &mut dyn Journal) -> ExitCode {
    let secret = match std::fs::read(file) {
        Ok(secret) => atomos_secret::Bytes::from(secret),
        Err(error) => {
            journal.say(
                Priority::Error,
                &KEYRING_NOT_HANDED_OVER,
                format_args!(
                    "{} cannot be read: {}",
                    file.display(),
                    atomos_error::said(&error)
                ),
            );
            return ExitCode::FAILURE;
        }
    };
    match keep::hand_over(socket, entry, secret.expose_secret()) {
        Ok(Ok(())) => {
            let public = PathBuf::from(format!("{}.pub", file.display()));
            for taken in [file, public.as_path()] {
                if let Err(error) = std::fs::remove_file(taken)
                    && error.kind() != std::io::ErrorKind::NotFound
                {
                    journal.say(
                        Priority::Error,
                        &KEYRING_HANDED_OVER_LEFT_BEHIND,
                        format_args!(
                            "{entry} was kept, and {} could not be taken away: {}",
                            taken.display(),
                            atomos_error::said(&error)
                        ),
                    );
                    return ExitCode::FAILURE;
                }
            }
            journal.say(
                Priority::Info,
                &KEYRING_HANDED_OVER,
                format_args!("{entry} is kept, and taken from {}", file.display()),
            );
            ExitCode::SUCCESS
        }
        Ok(Err(error)) => {
            journal.say(
                Priority::Error,
                &KEYRING_NOT_HANDED_OVER,
                format_args!("{entry} was not kept: {}", atomos_error::said(&error)),
            );
            ExitCode::FAILURE
        }
        Err(error) => {
            journal.say(
                Priority::Error,
                &KEYRING_NOT_HANDED_OVER,
                format_args!(
                    "the keyring at {} did not answer: {}",
                    socket.display(),
                    atomos_error::said(&error)
                ),
            );
            ExitCode::FAILURE
        }
    }
}

/// The periods the keyring's configuration at `file` says it keeps (Q-266),
/// said in the journal: read once, before the vault opens, and handed to
/// what issues and to the watch.
fn configured(file: &Path, journal: &mut dyn Journal) -> Result<Periods, Failure> {
    let periods = Configuration::at(file)?.periods;
    periods.said(|entry| journal.record(entry));
    Ok(periods)
}

/// Opens the vault the way `way` names: the vault, and how many entries it
/// holds.
fn open(
    way: Option<&str>,
    systemd: &mut dyn Supervisor,
    journal: &mut dyn Journal,
) -> Result<(Vault, usize), Failure> {
    let systemd = std::cell::RefCell::new(systemd);
    let status = |status: &str| systemd.borrow_mut().tell(&format!("STATUS={status}"));
    let written = std::fs::read_to_string(VAULT).map_err(Failure::Unreadable)?;
    let credentials = atomos_secret::credential::directory();
    let vault = opened_by(
        way,
        &written,
        &Ways {
            credentials: credentials.as_deref(),
            early: Path::new(early::SOCKET),
            tpm: &sealed::on_this_machine,
        },
        || asked(Path::new(ask::QUESTIONS)),
        &status,
        journal,
    )?;
    let entries = Vault::names(&written).map_or_default(|names| names.len());
    Ok((vault, entries))
}

/// Where the keyring finds what opens the vault, each way: the hypervisor's
/// credential, the early unit's socket and the TPM's places.
struct Ways<'a> {
    /// The unit's credentials, where systemd gave it any.
    credentials: Option<&'a Path>,
    /// The early unit's socket, which holds the passphrase a person typed for
    /// the early key (Q-399).
    early: &'a Path,
    /// What opens the passphrase the TPM keeps sealed.
    tpm: FromTheTpm<'a>,
}

/// The vault `written`, opened `way`, by what `ways` finds -- and, asked,
/// by what `next` asks a person for.
fn opened_by(
    way: Option<&str>,
    written: &str,
    ways: &Ways<'_>,
    next: impl FnMut() -> Result<Option<SecretBox<str>>, std::io::Error>,
    status: &dyn Fn(&str),
    journal: &mut dyn Journal,
) -> Result<Vault, Failure> {
    Ok(match way {
        Some("hypervisor") => {
            status("Opening the vault with the hypervisor's credential");
            let passphrase = hypervisor::passphrase(ways.credentials)?;
            Vault::open(written, &passphrase)?
        }
        Some("passphrase") => {
            status("Asking for the vault's passphrase");
            by_passphrase(written, early::fetch(ways.early), next, status, journal)?
        }
        Some("tpm") => {
            status("Opening the vault with the passphrase its TPM keeps");
            by_the_tpm(written, ways.tpm, journal)?
        }
        other => return Err(Failure::Way(other.unwrap_or_default().to_owned())),
    })
}

/// The passphrase `tpm` opens from the vault's seal, each place of the
/// boot set that keeps no seal said at the warning level in `journal` --
/// nothing else opens a vault the TPM opens (Q-484).
fn from_the_tpm(tpm: FromTheTpm<'_>, journal: &mut dyn Journal) -> Result<SecretBox<str>, Failure> {
    let opened = tpm().map_err(Failure::Unsealed)?;
    for (place, lack) in &opened.lacking {
        journal.say(
            Priority::Warning,
            &KEYRING_SEAL_LACKING,
            format_args!(
                "{} lacks the vault's seal, which the boot set keeps on each of its ESPs: {lack}",
                place.display()
            ),
        );
    }
    journal.say(
        Priority::Info,
        &KEYRING_VAULT_OPENED_BY_TPM,
        format_args!(
            "the vault's passphrase is opened by the TPM from {}",
            opened.from.display()
        ),
    );
    Ok(opened.passphrase)
}

/// Asks the password agents watching `questions` for the passphrase, its
/// answer coming to a socket beside the question: none where asking was
/// given up.
fn asked(questions: &Path) -> Result<Option<SecretBox<str>>, std::io::Error> {
    Ok(match ask::ask(questions, ASKED)? {
        ask::Answer::Given(passphrase) => Some(passphrase),
        ask::Answer::Withdrawn => None,
    })
}

/// The vault `written`, opened where the TPM opens it (decision 0258):
/// with the passphrase `tpm` opens from its seal, by this process, in the
/// moment. Nothing else opens it: the vault's passphrase is never asked for
/// on the machine (Q-484), and a vault the TPM no longer opens is recovered
/// through atomos Setup (M8.24).
fn by_the_tpm(
    written: &str,
    tpm: FromTheTpm<'_>,
    journal: &mut dyn Journal,
) -> Result<Vault, Failure> {
    let passphrase = from_the_tpm(tpm, journal)?;
    Ok(Vault::open(written, &passphrase)?)
}

/// The vault `written`, opened with the passphrase the early unit `handed`
/// over where it did (Q-399) -- the one a person typed for the early key --
/// and otherwise with what `next` asks for, until one opens it: a wrong one
/// is asked again, the derivation being the delay (decision 0031).
fn by_passphrase(
    written: &str,
    handed: Option<SecretBox<str>>,
    mut next: impl FnMut() -> Result<Option<SecretBox<str>>, std::io::Error>,
    status: &dyn Fn(&str),
    journal: &mut dyn Journal,
) -> Result<Vault, Failure> {
    if let Some(passphrase) = handed {
        status("Opening the vault with the passphrase the early key opened with");
        match Vault::open(written, &passphrase) {
            Ok(vault) => return Ok(vault),
            Err(atomos_vault::Error::Passphrase) => journal.say(
                Priority::Warning,
                &KEYRING_EARLY_PASSPHRASE_OPENS_NO_VAULT,
                "the passphrase the early key opened with does not open the vault; asked again",
            ),
            Err(other) => return Err(Failure::Vault(other)),
        }
    }
    loop {
        let passphrase = next().map_err(Failure::Asking)?.ok_or(Failure::Withdrawn)?;
        status("Opening the vault");
        match Vault::open(written, &passphrase) {
            Ok(vault) => return Ok(vault),
            Err(atomos_vault::Error::Passphrase) => journal.say(
                Priority::Warning,
                &KEYRING_PASSPHRASE_REFUSED,
                "that passphrase does not open the vault; asked again",
            ),
            Err(other) => return Err(Failure::Vault(other)),
        }
    }
}

/// The early unit as systemd starts it: the hypervisor's credential where
/// systemd put it, the socket the units it gives to connect to, and
/// [`early::PATIENCE`] from now.
fn early_at_boot(
    way: &str,
    sealed: &Path,
    systemd: &mut dyn Supervisor,
    journal: &mut dyn Journal,
) -> ExitCode {
    let credentials = atomos_secret::credential::directory();
    let until = std::time::Instant::now() + early::PATIENCE;
    early_unlocked(
        (way, sealed, Path::new(VAULT), &sealed::on_this_machine),
        systemd,
        credentials.as_deref(),
        (Path::new(early::SOCKET), until),
        journal,
    )
}

/// The early unit (Q-399): opens the early key sealed at `sealed` the way
/// `way` names -- the hypervisor's credential in `credentials`, or a person
/// asked -- or, where the pool keeps none yet, makes it beside the vault
/// carried at `carried` (Q-370); gives it, sealed, and the passphrase each
/// once at `socket`, and ends, by `until` at the latest; or says why not,
/// and fails, which stops the machine as a vault that does not open does.
/// What it does is said in `journal`.
fn early_unlocked(
    (way, sealed, carried, tpm): (&str, &Path, &Path, FromTheTpm<'_>),
    systemd: &mut dyn Supervisor,
    credentials: Option<&Path>,
    (socket, until): (&Path, std::time::Instant),
    journal: &mut dyn Journal,
) -> ExitCode {
    let given = early_giving(
        (way, sealed, carried),
        (credentials, tpm),
        || asked(Path::new(ask::QUESTIONS)),
        journal,
    )
    .and_then(|giving| early_given(giving, socket, systemd, until, journal));
    match given {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            journal.say(
                Priority::Critical,
                &KEYRING_EARLY_KEY_FAILED,
                atomos_error::said(&failure),
            );
            ExitCode::FAILURE
        }
    }
}

/// What the early unit gives: the early key sealed at `sealed`, opened with
/// the hypervisor's credential in `credentials` or the passphrase `tpm`
/// opens from the vault's seal itself (decision 0258) -- each of which the
/// keyring takes itself -- or with the passphrase `next`
/// asks a person for, which it is given; and the key sealed. Where the pool
/// keeps none yet -- its first start (Q-370) -- a new one, sealed with the
/// passphrase once it opens the vault carried at `carried`.
fn early_giving(
    (way, sealed, carried): (&str, &Path, &Path),
    (credentials, tpm): (Option<&Path>, FromTheTpm<'_>),
    next: impl FnMut() -> Result<Option<SecretBox<str>>, std::io::Error>,
    journal: &mut dyn Journal,
) -> Result<early::Giving, Failure> {
    let read = std::fs::read_to_string(sealed)
        .map_err(|error| Failure::Sealed(sealed.display().to_string(), error))?;
    let kept = early::kept(&read);
    let written = || std::fs::read_to_string(carried).map_err(Failure::Unreadable);
    let (key, passphrase, sealed) = match (way, kept) {
        // Opened by the TPM here, by this unit itself, as the keyring opens
        // it: nothing is handed on between them.
        ("tpm", Some(kept)) => {
            let passphrase = from_the_tpm(tpm, journal)?;
            let key =
                atomos_vault::EarlyKey::open(kept, &passphrase).map_err(early::Unopened::Sealed)?;
            (key, None, kept.to_owned())
        }
        ("tpm", None) => {
            let passphrase = from_the_tpm(tpm, journal)?;
            let (key, sealed) = early::made(&written()?, &passphrase, Cost::DEFAULT)?;
            (key, None, sealed)
        }
        // Handed over once, and never asked again: a credential that does
        // not open it stops the machine.
        ("hypervisor", Some(kept)) => {
            let passphrase = hypervisor::passphrase(credentials)?;
            let key =
                atomos_vault::EarlyKey::open(kept, &passphrase).map_err(early::Unopened::Sealed)?;
            (key, None, kept.to_owned())
        }
        ("hypervisor", None) => {
            let passphrase = hypervisor::passphrase(credentials)?;
            let (key, sealed) = early::made(&written()?, &passphrase, Cost::DEFAULT)?;
            (key, None, sealed)
        }
        ("passphrase", Some(kept)) => {
            let (key, passphrase) = early::opened(kept, next, journal)?;
            (key, Some(passphrase), kept.to_owned())
        }
        ("passphrase", None) => {
            let (key, passphrase, sealed) =
                early::first(&written()?, next, Cost::DEFAULT, journal)?;
            (key, Some(passphrase), sealed)
        }
        (other, _) => return Err(Failure::Way(other.to_owned())),
    };
    Ok(early::Giving {
        key: Some(key),
        sealed: Some(sealed),
        passphrase,
        user: give::ROOT,
        processes: PathBuf::from(PROCESSES),
    })
}

/// Gives what `giving` holds on a socket at `socket`, said ready once it
/// is there, until each is given or `until`.
fn early_given(
    giving: early::Giving,
    socket: &Path,
    systemd: &mut dyn Supervisor,
    until: std::time::Instant,
    journal: &mut dyn Journal,
) -> Result<(), Failure> {
    let listener =
        UnixListener::bind(socket).map_err(|error| Failure::Socket(early::SOCKET, error))?;
    systemd.tell("READY=1\nSTATUS=The early key is open, and given to the unit that loads it");
    early::serve(&listener, giving, until, journal).map_err(Failure::Giving)
}

/// Opens the device vault in `kept_in` -- or in memory, where
/// there is none -- and makes the sockets that give and keep its entries,
/// then says it is ready: the vault, and what the keyring's status says now.
/// What it issues lasts, and is watched, as `periods` say.
/// What it says is said in `journal`; what the sockets' threads say, in
/// the process's.
fn answer(
    vault: Vault,
    entries: usize,
    periods: Periods,
    kept_in: Option<&Path>,
    systemd: &mut dyn Supervisor,
    journal: &mut dyn Journal,
) -> Result<(Arc<Vault>, String), Failure> {
    let place = place(kept_in, on_a_pool, journal);
    let (mut kept, opened) = Kept::open(
        place,
        vault.device_vault_key()?,
        &vault,
        Some(PathBuf::from(MARKS)),
    )?;
    let table = tables(Path::new(TABLES))?;
    let open = match kept.place() {
        Place::File(_) => format!(
            "The vault is open, {entries} entries, and {} kept on this machine",
            kept.len()
        ),
        Place::Memory => format!("The vault is open, {entries} entries"),
    };
    // The internal CA's intermediate, issued afresh at every start where a
    // unit is to be given it (Q-201), and each router pair member's
    // certificate, kept as it is issued and given from what was kept where
    // it is not (decision 0128). What does not issue is given to nobody,
    // and the rest is answered as ever. For as long as the periods the
    // configuration says -- short only in the long run (Q-266).
    let now = std::time::SystemTime::now();
    let (issued, said) = issue::issued_or_kept(&table, &vault, &mut kept, now, periods);
    // What opening the device vault had to say -- that it was made --
    // first, then what was issued.
    for (priority, message, line) in opened.into_iter().chain(said) {
        journal.say(priority, message, line);
    }
    let watching = issued.watched();
    let vault = Arc::new(vault);
    let kept = Arc::new(Mutex::new(kept));
    let giving =
        UnixListener::bind(give::SOCKET).map_err(|error| Failure::Socket(give::SOCKET, error))?;
    let keeping =
        UnixListener::bind(keep::SOCKET).map_err(|error| Failure::Socket(keep::SOCKET, error))?;
    let issued = Arc::new(RwLock::new(issued));
    let giver = give::Giver {
        table: table.clone(),
        vault: Arc::clone(&vault),
        kept: Arc::clone(&kept),
        issued: Arc::clone(&issued),
        user: give::ROOT,
        processes: PathBuf::from(PROCESSES),
    };
    // It looks at once, so that a root about to end is said at every boot.
    if watching {
        let watch = watch::Watch::new(table.clone(), Arc::clone(&vault), issued, periods, None)
            .kept_in(Arc::clone(&kept));
        std::thread::spawn(move || watch::keep(watch));
    }
    let keeper = keep::Keeper {
        table,
        vault: Arc::clone(&vault),
        kept,
        processes: PathBuf::from(PROCESSES),
    };
    std::thread::spawn(move || give::serve(&giving, &giver, &mut atomos_journal::Process));
    std::thread::spawn(move || keep::serve(&keeping, &keeper, &mut atomos_journal::Process));
    systemd.tell(&format!("READY=1\nSTATUS={open}"));
    Ok((vault, open))
}

/// Where the device vault is kept: in `kept_in`, where that is on a pool
/// as `pooled` finds, else in memory -- which is said in `journal`.
fn place(
    kept_in: Option<&Path>,
    pooled: impl Fn(&Path) -> bool,
    journal: &mut dyn Journal,
) -> Place {
    match kept_in {
        // A machine with no pool keeps nothing, as it is meant to (Q-114).
        None => Place::Memory,
        Some(directory) if pooled(directory) => Place::File(directory.join(device_vault::FILE)),
        Some(directory) => {
            journal.say(
                Priority::Warning,
                &KEYRING_DEVICE_VAULT_IN_MEMORY,
                format_args!(
                    "the device vault's pool is not mounted at {}: what this machine keeps -- \
                     its SSH host key -- is kept in memory, and is gone when it stops",
                    directory.display()
                ),
            );
            Place::Memory
        }
    }
}

/// Whether `directory` is on a pool -- a ZFS dataset, which the image's own
/// file system is not -- rather than the empty directory its mount would
/// cover.
fn on_a_pool(directory: &Path) -> bool {
    atomos_syscall::fs::statfs(directory).is_ok_and(|found| i128::from(found.f_type) == ZFS)
}

/// The tables of credentials, every file in `directory` -- [`TABLES`] -- in
/// the order of its name; none where there are none.
fn tables(directory: &Path) -> Result<credentials::Table, Failure> {
    let mut table = credentials::Table::default();
    let mut files: Vec<PathBuf> = match std::fs::read_dir(directory) {
        Ok(files) => files
            .map(|file| file.map(|file| file.path()))
            .collect::<Result<_, _>>()
            .map_err(Failure::Tables)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(Failure::Tables(error)),
    };
    files.sort();
    for file in files {
        let text = std::fs::read_to_string(&file).map_err(Failure::Tables)?;
        table.read(&file.display().to_string(), &text)?;
    }
    Ok(table)
}

/// Holds the open vault until systemd stops the keyring, answering
/// NetworkManager for the secrets the table beside its profiles names for as
/// long as the system bus is there -- or, where there is no table, nobody.
/// An agent that ended is warned of once, with what answers NetworkManager
/// again: the machine started anew, whose keyring opens the vault as at
/// every boot. What gives and keeps answers on.
fn hold(
    vault: &Arc<Vault>,
    open: &str,
    systemd: &mut dyn Supervisor,
    journal: &mut dyn Journal,
) -> Result<Infallible, Failure> {
    let table = match std::fs::read_to_string(TABLE) {
        Ok(text) => secrets::read(&text)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => secrets::Table::new(),
        Err(error) => return Err(Failure::Table(error)),
    };
    if let Some(missing) = table
        .values()
        .find(|secret| vault.get(&secret.entry).is_err())
    {
        return Err(Failure::NotHeld(missing.entry.clone()));
    }
    if !table.is_empty() {
        networkmanager::agent(None, Arc::clone(vault), table, open, systemd, journal);
    }
    loop {
        std::thread::park();
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::sync::Mutex;

    use atomos_journal::message::keyring::{
        KEYRING_DEVICE_VAULT_IN_MEMORY, KEYRING_EARLY_GIVEN, KEYRING_EARLY_KEY_FAILED,
        KEYRING_EARLY_NOT_ASKED_FOR, KEYRING_EARLY_PASSPHRASE_OPENS_NO_VAULT,
        KEYRING_EARLY_PASSPHRASE_REFUSED, KEYRING_EARLY_REFUSED, KEYRING_HANDED_OVER,
        KEYRING_HANDED_OVER_LEFT_BEHIND, KEYRING_NOT_HANDED_OVER, KEYRING_PASSPHRASE_REFUSED,
        KEYRING_PERIODS, KEYRING_SEAL_LACKING, KEYRING_VAULT_OPENED_BY_TPM,
    };
    use atomos_journal::{Priority, Recording};
    use atomos_keyring::device_vault::{self, Place};
    use atomos_keyring::early;
    use atomos_secret::{SecretBox, SecretString};
    use atomos_testkit::timeout::Timeout;
    use atomos_vault::{EarlyKey, Vault};

    use super::{
        ASKED, Configuration, Cost, Failure, Periods, Systemd, Ways, asked, by_passphrase,
        configured, early_at_boot, early_given, early_giving, early_unlocked, hand_over, opened_by,
        place, tables,
    };

    /// A directory of the test's own, shallow (§5d rule 31): the program's
    /// sockets are reached by their paths in it.
    fn directory() -> tempfile::TempDir {
        atomos_testkit::shallow::directory("keyring-main").expect("a directory of the test's own")
    }

    /// A keyring at `socket` that answers one hand-over with `answer`, and
    /// gives back what it was handed.
    fn keyring(socket: &Path, answer: &'static str) -> std::thread::JoinHandle<Vec<u8>> {
        let listener = UnixListener::bind(socket).expect("a socket");
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a hand-over");
            let mut handed = Vec::new();
            stream.read_to_end(&mut handed).expect("read");
            stream.write_all(answer.as_bytes()).expect("answered");
            handed
        })
    }

    /// A key and its public half, written where a unit made them.
    fn made(at: &Path) -> (PathBuf, PathBuf) {
        let (file, public) = (at.join("host_key"), at.join("host_key.pub"));
        std::fs::write(&file, b"private").expect("written");
        std::fs::write(&public, b"public").expect("written");
        (file, public)
    }

    #[test]
    fn a_kept_file_and_its_public_half_are_taken_from_where_they_were() {
        let mut heard = Recording::default();
        let at = directory();
        let socket = at.path().join("keep");
        let answered = keyring(&socket, "kept\n");
        let (file, public) = made(at.path());
        assert_eq!(
            hand_over(&socket, "ssh_host_key", &file, &mut heard),
            ExitCode::SUCCESS
        );
        assert_eq!(answered.join().expect("answered"), b"ssh_host_key\nprivate");
        assert!(!file.exists() && !public.exists());
        assert_eq!(heard.said(), [KEYRING_HANDED_OVER.name]);
        assert_eq!(heard.entries[0].priority, Priority::Info);
    }

    #[test]
    fn a_kept_file_that_cannot_be_taken_away_fails_the_hand_over() {
        use std::os::unix::fs::PermissionsExt as _;
        let mut heard = Recording::default();
        let at = directory();
        let socket = at.path().join("keep");
        let answered = keyring(&socket, "kept\n");
        let made_in = at.path().join("made");
        std::fs::create_dir(&made_in).expect("its directory");
        let (file, public) = made(&made_in);
        std::fs::set_permissions(&made_in, std::fs::Permissions::from_mode(0o500))
            .expect("read-only");
        assert_eq!(
            hand_over(&socket, "ssh_host_key", &file, &mut heard),
            ExitCode::FAILURE
        );
        assert_eq!(answered.join().expect("answered"), b"ssh_host_key\nprivate");
        assert!(file.exists() && public.exists(), "nothing was taken away");
        // Kept, and said at error that the file is still there, naming it.
        assert_eq!(heard.said(), [KEYRING_HANDED_OVER_LEFT_BEHIND.name]);
        assert_eq!(heard.entries[0].priority, Priority::Error);
        assert!(heard.entries[0].text.contains(&file.display().to_string()));
        std::fs::set_permissions(&made_in, std::fs::Permissions::from_mode(0o700))
            .expect("its own again, to be removed");
    }

    #[test]
    fn a_refused_file_stays_and_the_hand_over_fails() {
        let mut heard = Recording::default();
        let at = directory();
        let socket = at.path().join("keep");
        let answered = keyring(&socket, "refused: no unit keeps it\n");
        let (file, public) = made(at.path());
        assert_eq!(
            hand_over(&socket, "ssh_host_key", &file, &mut heard),
            ExitCode::FAILURE
        );
        answered.join().expect("answered");
        assert!(file.exists() && public.exists());
        // Said at error, with the keyring's refusal.
        assert_eq!(heard.said(), [KEYRING_NOT_HANDED_OVER.name]);
        assert_eq!(heard.entries[0].priority, Priority::Error);
        assert!(heard.entries[0].text.contains("no unit keeps it"));
    }

    #[test]
    fn nothing_is_handed_over_from_a_file_that_is_not_there_or_to_a_keyring_that_is_not() {
        let mut heard = Recording::default();
        let at = directory();
        let socket = at.path().join("keep");
        let absent = at.path().join("absent");
        assert_eq!(
            hand_over(&socket, "ssh_host_key", &absent, &mut heard),
            ExitCode::FAILURE
        );
        let (file, _) = made(at.path());
        assert_eq!(
            hand_over(&socket, "ssh_host_key", &file, &mut heard),
            ExitCode::FAILURE
        );
        assert!(file.exists());
        // Each said at error: the file unread, the keyring unanswering.
        assert_eq!(
            heard.said(),
            [KEYRING_NOT_HANDED_OVER.name, KEYRING_NOT_HANDED_OVER.name]
        );
        assert!(
            heard
                .entries
                .iter()
                .all(|entry| entry.priority == Priority::Error)
        );
    }

    #[test]
    fn the_device_vault_is_kept_on_its_pool_and_in_memory_without_one() {
        let mut heard = Recording::default();
        let at = Path::new("/var/lib/atomos-keyring/vault");
        assert_eq!(place(None, |_| true, &mut heard), Place::Memory);
        assert_eq!(
            place(Some(at), |_| true, &mut heard),
            Place::File(at.join(device_vault::FILE))
        );
        assert_eq!(place(Some(at), |_| false, &mut heard), Place::Memory);
        // Only a pool not mounted is said, as a warning naming its place.
        assert_eq!(heard.said(), [KEYRING_DEVICE_VAULT_IN_MEMORY.name]);
        assert_eq!(heard.entries[0].priority, Priority::Warning);
        assert!(
            heard.entries[0]
                .text
                .contains("/var/lib/atomos-keyring/vault")
        );
    }

    #[test]
    fn the_credential_tables_are_read_in_the_order_of_their_names_and_none_is_no_table() {
        let at = directory();
        assert!(tables(&at.path().join("absent")).expect("none").is_empty());
        std::fs::write(at.path().join("10-comments"), "# nothing\n").expect("written");
        assert!(tables(at.path()).expect("a table").is_empty());
        std::fs::write(
            at.path().join("20-wifi"),
            "keep\tNetworkManager.service\twifi_home\n",
        )
        .expect("written");
        let table = tables(at.path()).expect("a table");
        assert!(table.keeps("NetworkManager.service", "wifi_home"));
        std::fs::write(at.path().join("30-broken"), "nonsense\n").expect("written");
        assert!(matches!(tables(at.path()), Err(Failure::Credentials(_))));
        std::fs::create_dir(at.path().join("40-directory")).expect("made");
        std::fs::remove_file(at.path().join("30-broken")).expect("removed");
        assert!(matches!(tables(at.path()), Err(Failure::Tables(_))));
    }

    #[test]
    fn the_periods_are_those_the_configuration_says_and_a_configuration_not_its_stops_the_start() {
        // Q-266: the periods are the configuration's to say, read once
        // before the vault opens. Technique: state of the file -- none,
        // short, refused. Oracle: the configuration's format.
        let at = directory();
        let file = at.path().join("keyring.yaml");
        let mut heard = Recording::default();
        assert_eq!(
            configured(&file, &mut heard).expect("none"),
            Periods::Shipped
        );
        let short = Configuration {
            periods: Periods::Short,
        };
        std::fs::write(&file, short.written()).expect("written");
        assert_eq!(
            configured(&file, &mut heard).expect("short"),
            Periods::Short
        );
        std::fs::write(&file, "periods: shorter\n").expect("written");
        assert!(matches!(
            configured(&file, &mut heard),
            Err(Failure::Configuration(
                atomos_keyring::configuration::Error::Unread(..)
            ))
        ));
        // Each periods read is said once, as the catalogue's message; a
        // configuration not the keyring's says none.
        assert_eq!(heard.said(), [KEYRING_PERIODS.name, KEYRING_PERIODS.name]);
    }

    fn phrase(text: &str) -> SecretBox<str> {
        SecretBox::new(text.into())
    }

    /// Passphrases given one after another, the first first; none after.
    fn answers(
        given: &[&str],
    ) -> impl FnMut() -> Result<Option<SecretBox<str>>, std::io::Error> + use<> {
        let mut left: Vec<String> = given.iter().rev().map(|one| (*one).to_owned()).collect();
        move || Ok(left.pop().map(|one| phrase(&one)))
    }

    #[test]
    fn the_vault_opens_with_the_passphrase_the_early_key_opened_with_or_asks() {
        let mut heard = Recording::default();
        let written = Vault::create(&phrase("right"), Cost::FLOOR)
            .and_then(|vault| vault.written())
            .expect("a vault");
        let statuses = Mutex::new(Vec::new());
        let status = |said: &str| statuses.lock().expect("held").push(said.to_owned());
        // Handed over: opened with it, and nobody asked.
        by_passphrase(
            &written,
            Some(phrase("right")),
            || panic!("asked"),
            &status,
            &mut heard,
        )
        .expect("opened");
        // Handed over and not the vault's: asked, until one opens it.
        by_passphrase(
            &written,
            Some(phrase("old")),
            answers(&["wrong", "right"]),
            &status,
            &mut heard,
        )
        .expect("opened");
        assert!(
            statuses
                .lock()
                .expect("held")
                .iter()
                .any(|said| said.contains("the early key opened with"))
        );
        // The handed passphrase that is not the vault's said, then the wrong
        // one typed, each as a warning.
        assert_eq!(
            heard.said(),
            [
                KEYRING_EARLY_PASSPHRASE_OPENS_NO_VAULT.name,
                KEYRING_PASSPHRASE_REFUSED.name
            ]
        );
        assert!(
            heard
                .entries
                .iter()
                .all(|entry| entry.priority == Priority::Warning)
        );
        // Asking given up, or failing; and a file that is no vault.
        assert!(matches!(
            by_passphrase(&written, None, answers(&[]), &status, &mut heard),
            Err(Failure::Withdrawn)
        ));
        assert!(matches!(
            by_passphrase(
                &written,
                None,
                || Err(std::io::Error::other("no agent")),
                &status,
                &mut heard
            ),
            Err(Failure::Asking(_))
        ));
        for handed in [Some(phrase("right")), None] {
            assert!(matches!(
                by_passphrase(
                    "not a vault",
                    handed,
                    answers(&["right"]),
                    &status,
                    &mut heard
                ),
                Err(Failure::Vault(atomos_vault::Error::Damaged { .. }))
            ));
        }
    }

    /// The TPM's opener of a test: `passphrase` opened from `/esp/vault.tpm`,
    /// `/other/vault.tpm` lacking -- or, for none, no seal anywhere.
    fn tpm_opening(
        passphrase: Option<&'static str>,
    ) -> impl Fn() -> Result<atomos_keyring::sealed::Opened, atomos_keyring::sealed::Unopened> {
        use atomos_tpm::vault::Lack;
        move || {
            let lacking = vec![(PathBuf::from("/other/vault.tpm"), Lack::Absent)];
            passphrase
                .map(|passphrase| atomos_keyring::sealed::Opened {
                    passphrase: SecretString::from(passphrase),
                    from: PathBuf::from("/esp/vault.tpm"),
                    lacking: lacking.clone(),
                })
                .ok_or(atomos_keyring::sealed::Unopened::NoSeal(lacking))
        }
    }

    /// Verifies: REQ-TPM-18. Technique: partition. Oracle: specification.
    #[test]
    fn the_passphrase_the_tpm_opens_opens_the_vault_and_nothing_else_is_asked() {
        let mut heard = Recording::default();
        // Decision 0258 as amended 2026-12-23: the keyring opens the seal
        // itself; nothing else opens it, and nobody is asked (Q-484).
        let at = directory();
        let written = Vault::create(&phrase("right"), Cost::FLOOR)
            .and_then(|vault| vault.written())
            .expect("a vault");
        let status = |_: &str| {};
        let early = at.path().join("no-early-unit");
        let ways = |tpm| Ways {
            credentials: None,
            early: &early,
            tpm,
        };
        let right = tpm_opening(Some("right"));
        opened_by(
            Some("tpm"),
            &written,
            &ways(&right),
            || panic!("asked"),
            &status,
            &mut heard,
        )
        .expect("opened");
        let none = tpm_opening(None);
        let refused = opened_by(
            Some("tpm"),
            &written,
            &ways(&none),
            || panic!("asked"),
            &status,
            &mut heard,
        )
        .expect_err("none");
        assert!(matches!(
            refused,
            Failure::Unsealed(atomos_keyring::sealed::Unopened::NoSeal(_))
        ));
        let said = atomos_error::said(&refused);
        assert!(
            said.contains("never asked for on the machine (Q-484)")
                && said.contains("/other/vault.tpm it keeps no seal"),
            "{said}"
        );
        let old = tpm_opening(Some("old"));
        assert!(matches!(
            opened_by(
                Some("tpm"),
                &written,
                &ways(&old),
                || panic!("asked"),
                &status,
                &mut heard
            ),
            Err(Failure::Vault(atomos_vault::Error::Passphrase))
        ));
        // Said, in turn: the place that lacks a seal and the passphrase
        // opened, for the right one and the old one; nothing where none
        // opened.
        assert_eq!(
            heard.said(),
            [
                KEYRING_SEAL_LACKING.name,
                KEYRING_VAULT_OPENED_BY_TPM.name,
                KEYRING_SEAL_LACKING.name,
                KEYRING_VAULT_OPENED_BY_TPM.name
            ],
            "{heard:?}"
        );
        assert_eq!(
            heard
                .entries
                .iter()
                .map(|entry| entry.priority)
                .collect::<Vec<_>>(),
            [
                Priority::Warning,
                Priority::Info,
                Priority::Warning,
                Priority::Info
            ]
        );
    }

    #[test]
    fn the_vault_opens_by_the_one_way_its_unit_names() {
        let mut heard = Recording::default();
        let at = directory();
        let written = Vault::create(&phrase("right"), Cost::FLOOR)
            .and_then(|vault| vault.written())
            .expect("a vault");
        let credentials = at.path().join("credentials");
        std::fs::create_dir(&credentials).expect("made");
        std::fs::write(credentials.join("atomos.vault"), "right\n").expect("written");
        let nowhere = at.path().join("nowhere");
        let unsealed = tpm_opening(None);
        let ways = Ways {
            credentials: Some(&credentials),
            early: &nowhere,
            tpm: &unsealed,
        };
        let status = |_: &str| {};
        opened_by(
            Some("hypervisor"),
            &written,
            &ways,
            answers(&[]),
            &status,
            &mut heard,
        )
        .expect("opened");
        opened_by(
            Some("passphrase"),
            &written,
            &ways,
            answers(&["right"]),
            &status,
            &mut heard,
        )
        .expect("opened");
        for way in [Some("pin"), None] {
            assert!(matches!(
                opened_by(way, &written, &ways, answers(&[]), &status, &mut heard),
                Err(Failure::Way(_))
            ));
        }
        assert!(matches!(
            opened_by(
                Some("hypervisor"),
                "not a vault",
                &ways,
                answers(&[]),
                &status,
                &mut heard
            ),
            Err(Failure::Vault(_))
        ));
    }

    #[test]
    fn the_early_unit_opens_the_sealed_key_the_way_the_vault_opens() {
        let mut heard = Recording::default();
        let at = directory();
        // Never read: the pool keeps its key.
        let vault = at.path().join("vault");
        let key = EarlyKey::create().expect("a key");
        let sealed = at.path().join("sealed");
        std::fs::write(
            &sealed,
            format!(
                "{}\n",
                key.sealed(&phrase("right"), Cost::FLOOR).expect("sealed")
            ),
        )
        .expect("written");
        let credentials = at.path().join("credentials");
        std::fs::create_dir(&credentials).expect("made");
        std::fs::write(credentials.join("atomos.vault"), "right\n").expect("written");
        // The TPM opening the passphrase, and opening none.
        let (opened, none) = (tpm_opening(Some("right")), tpm_opening(None));
        // The way, the credentials and the TPM's opening, and what a
        // person types when asked.
        let mut give = |way: &str, ways: (Option<&Path>, FromTheTpm<'_>), typed: &[&str]| {
            early_giving((way, &sealed, &vault), ways, answers(typed), &mut heard)
        };

        // The hypervisor's: opened, and the keyring takes it itself.
        let giving = give("hypervisor", (Some(&credentials), &none), &[]).expect("opened");
        assert_eq!(
            giving.key.as_ref().map(EarlyKey::expose_secret),
            Some(key.expose_secret())
        );
        assert!(giving.passphrase.is_none());
        assert_eq!(giving.user, 0);
        // Given sealed as the pool keeps it, which the unit that loads it
        // leaves as it is.
        let kept = std::fs::read_to_string(&sealed).expect("read");
        assert_eq!(giving.sealed.as_deref(), Some(kept.trim_end()));
        // A person's: asked until it opens, and handed to the keyring.
        let giving = give("passphrase", (None, &none), &["wrong", "right"]).expect("opened");
        assert_eq!(
            giving.passphrase.as_ref().map(SecretString::expose_secret),
            Some("right")
        );
        // A credential that does not open it is never asked again.
        std::fs::write(credentials.join("atomos.vault"), "wrong").expect("written");
        assert!(matches!(
            give("hypervisor", (Some(&credentials), &none), &["right"]),
            Err(Failure::Early(early::Unopened::Sealed(
                atomos_vault::Error::Passphrase
            )))
        ));
        assert!(matches!(
            give("hypervisor", (None, &none), &[]),
            Err(Failure::Credential(_))
        ));
        assert!(matches!(
            give("passphrase", (None, &none), &[]),
            Err(Failure::Early(early::Unopened::Withdrawn))
        ));
        // The TPM's: opened by this unit itself, as the keyring opens it;
        // where it opens nothing, nobody asked (decision 0258, Q-484).
        let giving = give("tpm", (None, &opened), &[]).expect("opened");
        assert_eq!(
            giving.key.as_ref().map(EarlyKey::expose_secret),
            Some(key.expose_secret())
        );
        assert!(giving.passphrase.is_none());
        assert!(matches!(
            early_giving(
                ("tpm", &sealed, &vault),
                (None, &none),
                || panic!("asked"),
                &mut Recording::default()
            ),
            Err(Failure::Unsealed(_))
        ));
        let wrong = tpm_opening(Some("wrong"));
        assert!(matches!(
            give("tpm", (None, &wrong), &[]),
            Err(Failure::Early(early::Unopened::Sealed(
                atomos_vault::Error::Passphrase
            )))
        ));
        // A way it does not know, and a key the pool does not keep.
        assert!(matches!(
            give("pin", (None, &none), &[]),
            Err(Failure::Way(way)) if way == "pin"
        ));
        assert!(matches!(
            early_giving(
                ("passphrase", &at.path().join("absent"), &vault),
                (None, &none),
                answers(&[]),
                &mut Recording::default()
            ),
            Err(Failure::Sealed(..))
        ));
        // Said: the wrong passphrase a person typed, and what the TPM left
        // that was no text.
        assert_eq!(
            heard.said(),
            [
                KEYRING_EARLY_PASSPHRASE_REFUSED.name,
                KEYRING_TPM_PASSPHRASE_UNREAD.name
            ],
            "{heard:?}"
        );
    }

    #[test]
    fn the_password_agents_answer_or_withdraw_the_question_asked() {
        let at = directory();
        let questions = at.path().join("questions");
        std::fs::create_dir(&questions).expect("made");
        let playing = crate::ask::tests::agent(questions.clone(), vec![b"+right\0".to_vec()]);
        let answer = asked(&questions).expect("asked");
        assert_eq!(
            answer.as_ref().map(SecretString::expose_secret),
            Some("right")
        );
        let question = playing.join().expect("the agent");
        assert!(
            question.contains(&format!("\nMessage={ASKED}\n")),
            "{question}"
        );
        let playing = crate::ask::tests::agent(questions.clone(), vec![b"-".to_vec()]);
        assert!(asked(&questions).expect("asked").is_none());
        playing.join().expect("the agent");
    }

    #[test]
    fn the_early_unit_ends_once_its_time_is_up_and_fails_where_the_key_does_not_open() {
        let mut heard = Recording::default();
        let at = directory();
        let vault = at.path().join("vault");
        let key = EarlyKey::create().expect("a key");
        let sealed = at.path().join("sealed");
        std::fs::write(
            &sealed,
            key.sealed(&phrase("right"), Cost::FLOOR).expect("sealed"),
        )
        .expect("written");
        let credentials = at.path().join("credentials");
        std::fs::create_dir(&credentials).expect("made");
        std::fs::write(credentials.join("atomos.vault"), "right").expect("written");
        // Opened and offered; nobody asks before its time is up, which is
        // said, and the unit that loads it fails without it.
        let socket = at.path().join("give");
        let now = std::time::Instant::now();
        let (opened, none) = (tpm_opening(Some("right")), tpm_opening(None));
        assert_eq!(
            early_unlocked(
                ("hypervisor", &sealed, &vault, &none),
                &mut Systemd::default(),
                Some(&credentials),
                (&socket, now),
                &mut heard
            ),
            ExitCode::SUCCESS
        );
        // The TPM's, opened by the unit itself; and none opened, said,
        // and failed.
        let socket = at.path().join("give-tpm");
        assert_eq!(
            early_unlocked(
                ("tpm", &sealed, &vault, &opened),
                &mut Systemd::default(),
                None,
                (&socket, now),
                &mut heard
            ),
            ExitCode::SUCCESS
        );
        assert_eq!(
            early_unlocked(
                ("tpm", &sealed, &vault, &none),
                &mut Systemd::default(),
                None,
                (&at.path().join("give-unread"), now),
                &mut heard
            ),
            ExitCode::FAILURE
        );
        // A way it does not know is said, and fails.
        assert_eq!(
            early_unlocked(
                ("pin", &sealed, &vault, &opened),
                &mut Systemd::default(),
                Some(&credentials),
                (&at.path().join("give-pin"), now),
                &mut heard
            ),
            ExitCode::FAILURE
        );
        // As systemd starts it: a way it does not know fails before any
        // socket is made.
        assert_eq!(
            early_at_boot("pin", &sealed, &mut Systemd::default(), &mut heard),
            ExitCode::FAILURE
        );
        // Said, in turn: each key given to nobody once its time was up, the
        // TPM's passphrase unread, and each failure critical.
        assert_eq!(
            heard.said(),
            [
                KEYRING_EARLY_NOT_ASKED_FOR.name,
                KEYRING_EARLY_NOT_ASKED_FOR.name,
                KEYRING_TPM_PASSPHRASE_UNREAD.name,
                KEYRING_EARLY_KEY_FAILED.name,
                KEYRING_EARLY_KEY_FAILED.name,
                KEYRING_EARLY_KEY_FAILED.name
            ],
            "{heard:?}"
        );
        assert!(
            heard
                .of(&KEYRING_EARLY_KEY_FAILED)
                .iter()
                .all(|entry| entry.priority == Priority::Critical)
        );
    }

    #[test]
    fn at_the_first_start_the_early_unit_makes_the_key_beside_the_vault_it_opens() {
        let mut heard = Recording::default();
        // Q-370: the pool is new and keeps no key -- `zfs get` says `-`. A
        // new one, sealed with the passphrase once it opens the vault the
        // image carries, given with the key sealed for the pool to keep.
        let at = directory();
        let sealed = at.path().join("sealed");
        std::fs::write(&sealed, "-\n").expect("written");
        let vault = at.path().join("vault");
        let written = Vault::create(&phrase("right"), Cost::FLOOR)
            .expect("a vault")
            .written()
            .expect("written");
        std::fs::write(&vault, written).expect("written");
        let credentials = at.path().join("credentials");
        std::fs::create_dir(&credentials).expect("made");
        std::fs::write(credentials.join("atomos.vault"), "right\n").expect("written");
        // What the TPM opens, which the TPM's way alone asks; and none.
        let (opened, none) = (tpm_opening(Some("right")), tpm_opening(None));

        for (way, answered, handed) in [
            ("hypervisor", answers(&[]), false),
            ("passphrase", answers(&["wrong", "right"]), true),
            ("tpm", answers(&[]), false),
        ] {
            let giving = early_giving(
                (way, &sealed, &vault),
                (Some(&credentials), &opened),
                answered,
                &mut heard,
            )
            .expect("made");
            let key = giving.key.as_ref().expect("a key");
            let kept = giving.sealed.as_deref().expect("sealed");
            let reopened = EarlyKey::open(kept, &phrase("right")).expect("opens");
            assert_eq!(reopened.expose_secret(), key.expose_secret(), "{way}");
            assert_eq!(giving.passphrase.is_some(), handed, "{way}");
        }
        // A credential that does not open the vault seals nothing.
        std::fs::write(credentials.join("atomos.vault"), "wrong").expect("written");
        assert!(matches!(
            early_giving(
                ("hypervisor", &sealed, &vault),
                (Some(&credentials), &none),
                answers(&[]),
                &mut heard
            ),
            Err(Failure::Early(early::Unopened::Vault(
                atomos_vault::Error::Passphrase
            )))
        ));
        // Nor where no vault is carried.
        assert!(matches!(
            early_giving(
                ("passphrase", &sealed, &at.path().join("absent")),
                (None, &none),
                answers(&["right"]),
                &mut heard
            ),
            Err(Failure::Unreadable(_))
        ));
    }

    /// What the early unit's socket at `socket` gives systemd's end for
    /// the unit that loads the key, the credential `name`: its end named
    /// as systemd names it.
    fn credential_from(socket: &Path, name: &str) -> Vec<u8> {
        let end = atomos_syscall::net::socket(
            atomos_syscall::net::AddressFamily::UNIX,
            atomos_syscall::net::SocketType::STREAM,
            None,
        )
        .expect("a socket");
        atomos_syscall::net::bind(
            &end,
            &atomos_syscall::net::SocketAddrUnix::new_abstract_name(
                format!(
                    "{:016x}/unit/{}/{name}",
                    std::process::id(),
                    early::KEY_UNIT
                )
                .as_bytes(),
            )
            .expect("a name"),
        )
        .expect("bound");
        atomos_syscall::net::connect(
            &end,
            &atomos_syscall::net::SocketAddrUnix::new(socket).expect("a path"),
        )
        .expect("connected");
        let mut given = Vec::new();
        std::os::unix::net::UnixStream::from(end)
            .read_to_end(&mut given)
            .expect("read");
        given
    }

    #[test]
    fn the_early_unit_gives_the_key_and_the_passphrase_once_each_and_ends() {
        let mut heard = Recording::default();
        let at = directory();
        let socket = at.path().join("give");
        let key = EarlyKey::create().expect("a key");
        let expected = key.expose_secret().to_vec();
        // The processes as the kernel shows them: this one, the asker, in
        // the unit each step stands it in.
        let processes = at.path().join("proc");
        let asking_as = |unit: &str| {
            atomos_testkit::peers::placed(
                &processes,
                std::process::id(),
                &format!("/system.slice/{unit}"),
            );
        };
        let giving = early::Giving {
            key: Some(key),
            sealed: Some("$sealed$".to_owned()),
            passphrase: Some(phrase("right")),
            user: atomos_syscall::process::getuid().as_raw(),
            processes: processes.clone(),
        };
        let until = std::time::Instant::now() + Timeout::Answer.duration();
        // Asked once the unit says it is ready, as systemd waits for it: its
        // socket's file is there from bind(2), and a connection before
        // listen(2) is refused (the flakes3 block, 2026-12-21).
        let notify = at.path().join("notify");
        let told = std::os::unix::net::UnixDatagram::bind(&notify).expect("a notify socket");
        let served = {
            let socket = socket.clone();
            let notify = notify.to_str().expect("a path of text").to_owned();
            std::thread::spawn(move || {
                let mut systemd = Systemd {
                    socket: Some(notify),
                    watchdog: None,
                };
                let mut heard = Recording::default();
                let given = early_given(giving, &socket, &mut systemd, until, &mut heard);
                (given, heard)
            })
        };
        let mut said = [0_u8; 256];
        let read = atomos_cryptography::tls::Uninterrupted::new(&told, Timeout::Answer.duration())
            .received(|socket| socket.recv(&mut said))
            .expect("told it is ready");
        assert!(
            said[..read].starts_with(b"READY=1\n"),
            "{}",
            String::from_utf8_lossy(&said[..read])
        );
        // systemd, for the unit that loads it, its end named as it names it:
        // the key, and the key sealed.
        asking_as(early::KEY_UNIT);
        let credential = |name: &str| credential_from(&socket, name);
        assert_eq!(credential(early::KEY), expected);
        assert_eq!(credential(early::SEALED), b"$sealed$");
        // Once each, and nothing of another name.
        assert_eq!(credential(early::SEALED), Vec::<u8>::new());
        assert_eq!(credential("passphrase"), Vec::<u8>::new());
        // The keyring, which names no end.
        asking_as(early::KEYRING_UNIT);
        let handed = early::fetch(&socket).expect("the passphrase");
        assert_eq!(handed.expose_secret(), "right");
        // Both given, it ends: each given said as an audit record, each
        // asker given nothing as a warning.
        let (given, said) = served.join().expect("served");
        given.expect("given");
        assert!(early::fetch(&socket).is_none());
        assert_eq!(
            said.said(),
            [
                KEYRING_EARLY_GIVEN.name,
                KEYRING_EARLY_GIVEN.name,
                KEYRING_EARLY_REFUSED.name,
                KEYRING_EARLY_REFUSED.name,
                KEYRING_EARLY_GIVEN.name
            ],
            "{said:?}"
        );
        for given in said.of(&KEYRING_EARLY_GIVEN) {
            assert!(given.audit && given.priority == Priority::Info, "{given:?}");
        }
        for refused in said.of(&KEYRING_EARLY_REFUSED) {
            assert!(!refused.audit && refused.priority == Priority::Warning);
        }
        // And where its socket cannot be made, it says so.
        let giving = early::Giving {
            key: None,
            sealed: None,
            passphrase: None,
            user: 0,
            processes: PathBuf::from("/nonexistent"),
        };
        assert!(matches!(
            early_given(
                giving,
                &at.path().join("absent/give"),
                &mut Systemd::default(),
                until,
                &mut heard
            ),
            Err(Failure::Socket(..))
        ));
    }
}

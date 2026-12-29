// SPDX-License-Identifier: Apache-2.0

//! The keyring: the one process on a running machine that holds its vault open
//! (Q-115).
//!
//! It starts early, before anything that needs a secret, opens the vault the
//! image carries the way the configuration says -- the unlock key its TPM
//! keeps, which it opens itself, before `sysinit.target`, from the seal on
//! the ESP (decision 0258 as amended 2026-12-23), a passphrase asked through
//! systemd's password agents, or the credential a virtual machine's
//! hypervisor passes (Q-123) -- and tells
//! systemd it is ready only then, so
//! that whatever waits for it waits for an open vault. A vault that does not
//! open is never worked around -- a wrong passphrase is asked again -- and
//! never takes the machine down (Q-499, roadmap M7.34): the keyring says the
//! cause and the way back on the console at every start, stays up, and
//! answers every question with a typed "not opened"; what cannot start
//! without a secret waits on `atomos-vault-opened.service` and is
//! conditioned on the socket that gives secrets, and everything else runs
//! ([`atomos_keyring::state`]).
//!
//! Once it is open, it opens the device vault on the first pool -- or,
//! where its file is not there, waits to be told what its pool's record
//! says of it: made where the record holds it planned, lost where it holds
//! it made, and never made anew (D-20261225-0413-3) -- and answers:
//! NetworkManager for the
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
//! `atomos-keyring early <way>` runs before all of it, as a unit of its own,
//! on a machine whose first pool is encrypted (Q-399): it opens the vault
//! the way the vault opens, derives the early key from the unlock key that
//! opened it, and gives the key to the unit that loads it into the device
//! vault's and the journal's datasets -- and the unlock key a person's
//! passphrase gave to the keyring, so that they type it once and the start
//! derives it once ([`atomos_keyring::early`]). A key that does not open is
//! said as the vault's is, and the unit ends without giving it, which stops
//! nothing but the datasets it opens: with the status declared its success
//! where the machine's measured state changed, failed otherwise.
//!
//! `atomos-keyring opened` is what `atomos-vault-opened.service` runs: it
//! ends well where the keyring holds the vault open -- its socket that
//! gives secrets is there --, with the declared status where the machine's
//! measured state keeps it shut, and fails otherwise.
//!
//! `atomos-keyring kept` is what the device vault's gate runs: it asks
//! whether the device vault is kept at this start, and ends with the status
//! declared its success where it is refused -- lost, not made, not open, or
//! not known -- holding what takes from it ([`atomos_keyring::decided`]).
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
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use atomos_dbus::address::SYSTEM_BUS;
use atomos_journal::message::keyring::{
    KEYRING_DEVICE_KEY, KEYRING_DEVICE_KEY_FROM_WRAPS, KEYRING_DEVICE_KEY_WRAP_LACKING,
    KEYRING_DEVICE_VAULT_GATE_OPEN, KEYRING_DEVICE_VAULT_GATE_SHUT,
    KEYRING_DEVICE_VAULT_GATE_UNANSWERED, KEYRING_DEVICE_VAULT_IN_MEMORY, KEYRING_EARLY_KEY_FAILED,
    KEYRING_EARLY_KEY_NOT_OPENED, KEYRING_GATE_OPEN, KEYRING_GATE_SHUT,
    KEYRING_GATE_SHUT_BY_THE_MACHINE, KEYRING_HANDED_KEY_OPENS_NO_VAULT, KEYRING_HANDED_OVER,
    KEYRING_HANDED_OVER_LEFT_BEHIND, KEYRING_MACHINE_UNNAMED, KEYRING_NOT_HANDED_OVER,
    KEYRING_PASSPHRASE_REFUSED, KEYRING_SEAL_LACKING, KEYRING_STOPPED, KEYRING_VAULT_NOT_OPENED,
    KEYRING_VAULT_OPENED_BY_TPM,
};
use atomos_journal::notify::{Supervisor, Systemd};
use atomos_journal::{Journal, Priority};
use atomos_keyring::configuration::{self, Configuration};
use atomos_keyring::credentials;
use atomos_keyring::device_vault::{self, Kept, MARKS, Place, Refusal};
use atomos_keyring::networkmanager::Secrets;
use atomos_keyring::periods::Periods;
use atomos_keyring::secrets::{self, TABLE};
use atomos_keyring::state::{self, Cause, Gate, Held};
use atomos_keyring::{
    PROCESSES, VAULT, decided, early, give, issue, keep, networkmanager, sealed, watch, wrapped,
};
use atomos_secret::SecretBox;
use atomos_vault::CREDENTIAL_TABLES as TABLES;
use atomos_vault::{UnlockKey, Vault};

/// What opens the vault's unlock key from its seal through the TPM: the
/// machine's TPM at the image's places, or a test's.
type FromTheTpm<'a> = &'a dyn Fn() -> Result<sealed::Opened, sealed::Unopened>;

/// What reads the wraps of the device's key a passphrase reaches, on each
/// ESP of the boot set: the machine's at the image's places, or a test's.
type Wrapped<'a> = &'a dyn Fn() -> wrapped::Kept;

/// Why no person can be asked: the unit named no layout the passphrase is
/// typed in, which the question names.
const NO_KEYBOARD: &str = "the unit names no keyboard layout the passphrase is typed in \
                           (`--keyboard <layout>` before the way)";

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
    /// The TPM opened no unlock key: nothing else opens a vault the TPM
    /// opens (Q-484).
    #[error(
        "the TPM opened no unlock key of the vault at this start, and a vault the TPM opens is \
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
    #[error("the socket at {} cannot be made", .0.display())]
    Socket(PathBuf, #[source] std::io::Error),
    /// The mark of the machine's measured state could not be left.
    #[error("the mark at {} cannot be left", .0.display())]
    Mark(PathBuf, #[source] std::io::Error),
    /// The early key was not derived.
    #[error(transparent)]
    Early(#[from] early::Unopened),
    /// Nor held while it is given.
    #[error("the early key could not be given")]
    Giving(#[source] std::io::Error),
}

impl Failure {
    /// Why the vault -- or the early key -- did not open, where that is what
    /// this says: the machine then runs without it (Q-499). None for what
    /// failed once it was open, or in an image built wrong, which ends the
    /// keyring.
    fn cause(&self) -> Option<Cause> {
        use atomos_vault::Error::{
            AnotherMaster, DeviceKey, DeviceMaster, KeyWrapsUnopened, Passphrase, Unlock,
        };
        Some(match self {
            Self::Unsealed(unopened) if unopened.is_measured_state_changed() => {
                Cause::MeasuredStateChanged(atomos_error::said(unopened))
            }
            Self::Unsealed(unopened) => Cause::Unsealed(atomos_error::said(unopened)),
            // An unlock key opened from a seal that does not open the vault
            // carried: a seal of another vault.
            Self::Vault(Unlock | DeviceMaster)
            | Self::Early(early::Unopened::Vault(Unlock | DeviceMaster)) => {
                Cause::Unsealed(atomos_error::said(self))
            }
            // The image's passphrase, and no key wrap of the device's that
            // opens with it: the device's installation is not whole.
            Self::Vault(DeviceKey) | Self::Early(early::Unopened::Vault(DeviceKey)) => {
                Cause::Unwrapped(atomos_error::said(self))
            }
            // A version whose vault was made anew: the version before
            // opens it (D-20261224-0120).
            Self::Vault(AnotherMaster) | Self::Early(early::Unopened::Vault(AnotherMaster)) => {
                Cause::AnotherMaster
            }
            // The image's passphrase, and none of the device's key wraps
            // opens with it: a vault made anew, or key wraps changed -- both
            // said, for the version before is no way back from the second.
            Self::Vault(KeyWrapsUnopened)
            | Self::Early(early::Unopened::Vault(KeyWrapsUnopened)) => Cause::KeyWrapsUnopened,
            Self::Credential(hypervisor::Missing::NoDirectory | hypervisor::Missing::NotPassed) => {
                Cause::NoCredential
            }
            Self::Asking(_)
            | Self::Withdrawn
            | Self::Early(early::Unopened::Asking(_) | early::Unopened::Withdrawn) => {
                Cause::NotAsked
            }
            Self::Vault(Passphrase) | Self::Early(early::Unopened::Vault(Passphrase)) => {
                Cause::PassphraseRefused
            }
            Self::Unreadable(_)
            | Self::Credential(hypervisor::Missing::Unreadable(_))
            | Self::Vault(_)
            | Self::Early(early::Unopened::Vault(_)) => Cause::Unreadable(atomos_error::said(self)),
            Self::Way(_)
            | Self::Configuration(_)
            | Self::Table(_)
            | Self::Malformed(_)
            | Self::NotHeld(_)
            | Self::DeviceVault(_)
            | Self::Tables(_)
            | Self::Credentials(_)
            | Self::Socket(..)
            | Self::Mark(..)
            | Self::Giving(_) => return None,
        })
    }
}

/// What came of opening the vault at this start.
enum Opening {
    /// It opened: the vault, and how many entries it holds.
    Opened(Vault, usize),
    /// It did not, for this cause: the machine runs without it.
    Degraded(Cause),
}

fn main() -> ExitCode {
    let journal: &mut dyn Journal = &mut atomos_journal::Process;
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    // What a person is asked, by the early unit or the keyring -- the one
    // passphrase the vault's unlock key, and so the early key, come from:
    // where the unit names the layout it is typed in.
    let (keyboard, arguments) = told(&arguments);
    let question = keyboard.map(|keyboard| {
        ask::question(
            keyboard,
            &machine(atomos_syscall::system::nodename(), &mut *journal),
        )
    });
    if let [command, entry, file] = arguments
        && command == "keep"
    {
        return hand_over(Path::new(keep::SOCKET), entry, Path::new(file), journal);
    }
    if let [command] = arguments
        && command == "opened"
    {
        return opened(Path::new(give::SOCKET), Path::new(state::MEASURED), journal);
    }
    if let [command] = arguments
        && command == decided::KEPT
    {
        return kept_said(Path::new(decided::SOCKET), journal);
    }
    // systemd as the unit names it: told through this one value alone.
    let mut systemd = Systemd::of_the_process();
    if let [command, way] = arguments
        && command == "early"
    {
        return early_at_boot(way, question.as_deref(), &mut systemd, journal);
    }
    let kept_in = arguments.get(1).map(PathBuf::from);
    let credentials = atomos_secret::credential::directory();
    let ways = Ways {
        credentials: credentials.as_deref(),
        early: Path::new(early::SOCKET),
        tpm: &sealed::on_this_machine,
        wrapped: &wrapped::on_this_machine,
    };
    // The table beside the profiles, and the bus NetworkManager asks on.
    let answering = (Path::new(TABLE), SYSTEM_BUS);
    let held = configured(Path::new(configuration::FILE), journal).and_then(|periods| {
        open(
            arguments.first().map(String::as_str),
            (Path::new(VAULT), &ways),
            (Path::new(ask::QUESTIONS), question.as_deref()),
            &mut systemd,
            journal,
        )
        .and_then(|opening| match opening {
            Opening::Opened(vault, entries) => answer(
                vault,
                (entries, periods),
                kept_in.as_deref(),
                &systemd,
                journal,
            )
            .and_then(|(vault, status)| {
                hold(
                    &Secrets::Open(vault),
                    &status,
                    answering,
                    &mut systemd,
                    journal,
                )
            }),
            Opening::Degraded(cause) => degraded(
                &cause,
                (Path::new(keep::SOCKET), Path::new(state::MEASURED)),
                journal,
            )
            .and_then(|status| {
                hold(
                    &Secrets::Shut(cause),
                    &Mutex::new(status),
                    answering,
                    &mut systemd,
                    journal,
                )
            }),
        })
    });
    let Err(failure) = held;
    // To the console as well as the journal, as the unit sets it up: the
    // journal has it as critical; and what needs the vault does not start.
    journal.say(
        Priority::Critical,
        &KEYRING_STOPPED,
        atomos_error::said(&failure),
    );
    ExitCode::FAILURE
}

/// What `atomos-vault-opened.service` runs: what the vault's gate finds at
/// `give`, the keyring's socket that gives secrets, and `measured`, its mark
/// of the machine's measured state ([`state::gate`]) -- success where the
/// vault is open, the status declared the unit's success where the
/// machine's measured state keeps it shut, and failure otherwise; what
/// needs a secret starts in the first case alone. What it finds is said in
/// `journal`.
fn opened(give: &Path, measured: &Path, journal: &mut dyn Journal) -> ExitCode {
    match state::gate(give, measured) {
        Gate::Open => {
            journal.say(
                Priority::Info,
                &KEYRING_GATE_OPEN,
                "the vault is open: what needs a secret of it starts",
            );
            ExitCode::SUCCESS
        }
        Gate::MeasuredStateChanged => {
            journal.say(
                Priority::Notice,
                &KEYRING_GATE_SHUT_BY_THE_MACHINE,
                "the vault is shut at this start because this machine's Secure Boot state is not \
                 the one it was sealed in -- the keyring says how it changed --, so nothing that \
                 needs a secret of it starts; and nothing failed",
            );
            ExitCode::from(state::MEASURED_STATE_CHANGED)
        }
        Gate::Shut => {
            journal.say(
                Priority::Notice,
                &KEYRING_GATE_SHUT,
                format_args!(
                    "the vault is not open at this start -- the keyring gives no secret at {} -- \
                     so nothing that needs a secret of it starts: the keyring says why",
                    give.display()
                ),
            );
            ExitCode::FAILURE
        }
    }
}

/// What the device vault's gate, `atomos-device-vault-kept.service`, runs:
/// whether the keyring at `socket` keeps the device vault at this start
/// ([`decided`]) -- success where it does, [`decided::REFUSED`], said,
/// where it refused it -- the unit declares it its success, and what needs
/// the device vault then is not started, by its condition -- and failure
/// where the keyring did not answer. What it finds is said in `journal`.
fn kept_said(socket: &Path, journal: &mut dyn Journal) -> ExitCode {
    match decided::ask(socket, decided::KEPT) {
        Ok(Ok(_)) => {
            journal.say(
                Priority::Info,
                &KEYRING_DEVICE_VAULT_GATE_OPEN,
                "the device vault is kept: what takes from it starts",
            );
            ExitCode::SUCCESS
        }
        Ok(Err(refused)) => {
            journal.say(
                Priority::Notice,
                &KEYRING_DEVICE_VAULT_GATE_SHUT,
                format_args!(
                    "the device vault is refused at this start -- the keyring says why -- so \
                     nothing that takes from it or keeps in it starts, and nothing failed: {}",
                    atomos_error::said(&refused)
                ),
            );
            // The machine's state, never the version's: declared the unit's
            // success, what needs the device vault skipped by its condition.
            ExitCode::from(decided::REFUSED)
        }
        Err(error) => {
            journal.say(
                Priority::Error,
                &KEYRING_DEVICE_VAULT_GATE_UNANSWERED,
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

/// What `arguments` tell before the command: the layout a person types the
/// passphrase in, where the keyring asks one ([`ask::KEYBOARD_OPTION`]), and
/// the arguments after it.
fn told(arguments: &[String]) -> (Option<&str>, &[String]) {
    match arguments {
        [option, keyboard, rest @ ..] if option == ask::KEYBOARD_OPTION => {
            (Some(keyboard.as_str()), rest)
        }
        _ => (None, arguments),
    }
}

/// The machine's name, as the kernel has it -- `named`, `uname(2)`'s node
/// name: what the question names the vault by. "this machine" where it
/// cannot be read, which is said in `journal`.
fn machine(
    named: Result<Vec<u8>, atomos_syscall_process::Errno>,
    journal: &mut dyn Journal,
) -> String {
    match named {
        Ok(name) => String::from_utf8_lossy(&name).into_owned(),
        Err(error) => {
            journal.say(
                Priority::Warning,
                &KEYRING_MACHINE_UNNAMED,
                format_args!("{}", atomos_error::said(&error)),
            );
            "this machine".to_owned()
        }
    }
}

/// Opens the vault written at `vault` the way `way` names, by what `ways`
/// finds -- and, asked, by what a person answers through the password
/// agents' `questions` to `question`: the vault, and how many entries it
/// holds -- or why it did not open. What it says is said in `journal`.
fn open(
    way: Option<&str>,
    (vault, ways): (&Path, &Ways<'_>),
    (questions, question): (&Path, Option<&str>),
    systemd: &mut dyn Supervisor,
    journal: &mut dyn Journal,
) -> Result<Opening, Failure> {
    let systemd = std::cell::RefCell::new(systemd);
    let status = |status: &str| systemd.borrow_mut().tell(&format!("STATUS={status}"));
    let opened = std::fs::read_to_string(vault)
        .map_err(Failure::Unreadable)
        .and_then(|written| {
            let vault = opened_by(
                way,
                &written,
                ways,
                || asked(questions, question),
                &status,
                journal,
            )?;
            Ok((
                vault,
                Vault::names(&written).map_or_default(|names| names.len()),
            ))
        });
    outcome(opened)
}

/// What came of `opened`: the open vault, a cause it did not open for, or a
/// failure that is neither.
fn outcome(opened: Result<(Vault, usize), Failure>) -> Result<Opening, Failure> {
    match opened {
        Ok((vault, entries)) => Ok(Opening::Opened(vault, entries)),
        Err(failure) => match failure.cause() {
            Some(cause) => Ok(Opening::Degraded(cause)),
            None => Err(failure),
        },
    }
}

/// The keyring where the vault did not open, for `cause` (Q-499, roadmap
/// M7.34): the alarm said, at the critical priority on the console and in
/// the journal; the mark at `measured` left where the cause is the
/// machine's measured state, for the vault's gate; then up -- and, once
/// [`hold`] says so, ready --, answering whoever hands it something to
/// keep at `keeping` with a typed "not opened" -- NetworkManager is
/// answered so as it is held -- and
/// giving nothing: no socket gives a credential, so that a unit that starts
/// without one is given its default, and one that needs it is not started.
/// What its status says now, which [`hold`] says ready with; what it
/// says, in `journal`.
fn degraded(
    cause: &Cause,
    (keeping, measured): (&Path, &Path),
    journal: &mut dyn Journal,
) -> Result<String, Failure> {
    journal.say(
        Priority::Critical,
        &KEYRING_VAULT_NOT_OPENED,
        state::alarm(Held::Vault, cause),
    );
    if cause.is_measured_state_changed() {
        std::fs::write(measured, b"").map_err(|error| Failure::Mark(measured.to_owned(), error))?;
    }
    let keeping =
        UnixListener::bind(keeping).map_err(|error| Failure::Socket(keeping.to_owned(), error))?;
    let status = format!(
        "The vault did not open at this start: {cause}; the machine runs without its secrets"
    );
    let why = cause.to_string();
    std::thread::spawn(move || keep::refuse(keeping, why, &mut atomos_journal::Process));
    Ok(status)
}

/// Where the keyring finds what opens the vault, each way: the hypervisor's
/// credential, the early unit's socket and the TPM's places.
struct Ways<'a> {
    /// The unit's credentials, where systemd gave it any.
    credentials: Option<&'a Path>,
    /// The early unit's socket, which holds the unlock key a passphrase --
    /// typed, or the hypervisor's -- gave it (Q-399).
    early: &'a Path,
    /// What opens the unlock key the TPM keeps sealed.
    tpm: FromTheTpm<'a>,
    /// What reads the wraps of the device's key a passphrase reaches.
    wrapped: Wrapped<'a>,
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
            let kept = from_the_wraps(ways.wrapped, journal);
            // Where the early unit reached the device's key with the
            // credential already, the start derives it once.
            let instead = "opened with the hypervisor's credential instead";
            if let Some(vault) = by_the_handed(
                written,
                early::fetch(ways.early),
                &kept,
                status,
                instead,
                journal,
            )? {
                vault
            } else {
                status("Opening the vault with the hypervisor's credential");
                let passphrase = hypervisor::passphrase(ways.credentials)?;
                on_this_device_by_passphrase(written, &passphrase, &kept, journal)?
            }
        }
        Some("passphrase") => {
            status("Asking for the vault's passphrase");
            let kept = from_the_wraps(ways.wrapped, journal);
            by_passphrase(
                written,
                (early::fetch(ways.early), &kept),
                next,
                status,
                journal,
            )?
        }
        Some("tpm") => {
            status("Opening the vault with the unlock key its TPM keeps");
            by_the_tpm(written, ways.tpm, journal)?
        }
        other => return Err(Failure::Way(other.unwrap_or_default().to_owned())),
    })
}

/// The wraps of the device's key `wrapped` reads on the boot set, each
/// place that keeps none whole said at the warning level in `journal`.
fn from_the_wraps(wrapped: Wrapped<'_>, journal: &mut dyn Journal) -> wrapped::Kept {
    let kept = wrapped();
    for (place, lack) in &kept.lacking {
        journal.say(
            Priority::Warning,
            &KEYRING_DEVICE_KEY_WRAP_LACKING,
            format_args!(
                "{} lacks the device's key wrap or master wrap, which the boot set keeps on \
                 each of its ESPs: {lack}",
                place.display()
            ),
        );
    }
    kept
}

/// The vault `written`, opened on this device with the device's own key
/// that `passphrase` reaches in what the boot set `kept`
/// (D-20261224-0120) -- the key's fingerprint said in `journal`, as the
/// TPM's way says it.
fn on_this_device_by_passphrase(
    written: &str,
    passphrase: &SecretBox<str>,
    kept: &wrapped::Kept,
    journal: &mut dyn Journal,
) -> Result<Vault, atomos_vault::Error> {
    let (vault, at) = Vault::open_on_device_by_passphrase(written, passphrase, &kept.wraps)?;
    said_opened(&vault, kept.places.get(at), journal)?;
    Ok(vault)
}

/// `vault`, opened with the device's own key from the wraps at `place`,
/// said with the key's fingerprint in `journal`.
fn said_opened(
    vault: &Vault,
    place: Option<&PathBuf>,
    journal: &mut dyn Journal,
) -> Result<(), atomos_vault::Error> {
    let fingerprint = vault.unlock_key().fingerprint()?;
    if let Some(place) = place {
        journal.say(
            Priority::Info,
            &KEYRING_DEVICE_KEY_FROM_WRAPS,
            format_args!(
                "the device's key is opened from its wraps at {}",
                place.display()
            ),
        );
    }
    journal.say(
        Priority::Info,
        &KEYRING_DEVICE_KEY,
        format_args!("{}{fingerprint}", sealed::DEVICE_KEY),
    );
    Ok(())
}

/// The unlock key `tpm` opens from the vault's seal, each place of the
/// boot set that keeps no seal said at the warning level in `journal` --
/// nothing else opens a vault the TPM opens (Q-484).
fn from_the_tpm(tpm: FromTheTpm<'_>, journal: &mut dyn Journal) -> Result<sealed::Opened, Failure> {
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
            "the vault's unlock key is opened by the TPM from {}",
            opened.from.display()
        ),
    );
    Ok(opened)
}

/// The vault `written`, opened on this device with what `tpm` opened: the
/// device's own unlock key, and the vault's master key wrapped under it
/// beside the seal (D-20261224-0120) -- the key's fingerprint said, which
/// names this installation and nothing of the key, in `journal`.
fn on_this_device(
    written: &str,
    tpm: FromTheTpm<'_>,
    journal: &mut dyn Journal,
) -> Result<Vault, Failure> {
    let opened = from_the_tpm(tpm, journal)?;
    let fingerprint = opened.unlock.fingerprint()?;
    let vault = Vault::open_on_device(written, &opened.master, opened.unlock)?;
    journal.say(
        Priority::Info,
        &KEYRING_DEVICE_KEY,
        format_args!("{}{fingerprint}", sealed::DEVICE_KEY),
    );
    Ok(vault)
}

/// Asks the password agents watching `questions` for the passphrase by
/// `question`, its answer coming to a socket beside the question: none
/// where asking was given up. Without a question -- the unit named no
/// layout -- nobody is asked, and why is the error.
fn asked(
    questions: &Path,
    question: Option<&str>,
) -> Result<Option<SecretBox<str>>, std::io::Error> {
    let question = question.ok_or_else(|| std::io::Error::other(NO_KEYBOARD))?;
    Ok(match ask::ask(questions, question)? {
        ask::Answer::Given(passphrase) => Some(passphrase),
        ask::Answer::Withdrawn => None,
    })
}

/// The vault `written`, opened where the TPM opens it (decision 0258):
/// with the unlock key `tpm` opens from its seal, by this process, in the
/// moment, as it is -- nothing derived from a passphrase, no cost read.
/// Nothing else opens it: the vault's passphrase is never asked for on the
/// machine (Q-484), and a vault the TPM no longer opens is recovered through
/// atomos Setup (M8.24).
fn by_the_tpm(
    written: &str,
    tpm: FromTheTpm<'_>,
    journal: &mut dyn Journal,
) -> Result<Vault, Failure> {
    on_this_device(written, tpm, journal)
}

/// The vault `written`, opened on this device with the device's key the
/// early unit `handed` over where it did (Q-399) -- the one a person's
/// passphrase reached -- and otherwise with what `next` asks for, until one
/// reaches the device's key in what the boot set `kept`: a wrong one is
/// asked again, the derivation being the delay (decision 0031).
fn by_passphrase(
    written: &str,
    (handed, kept): (Option<UnlockKey>, &wrapped::Kept),
    mut next: impl FnMut() -> Result<Option<SecretBox<str>>, std::io::Error>,
    status: &dyn Fn(&str),
    journal: &mut dyn Journal,
) -> Result<Vault, Failure> {
    if let Some(vault) = by_the_handed(written, handed, kept, status, "asked again", journal)? {
        return Ok(vault);
    }
    loop {
        let passphrase = next().map_err(Failure::Asking)?.ok_or(Failure::Withdrawn)?;
        status("Opening the vault");
        match on_this_device_by_passphrase(written, &passphrase, kept, journal) {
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

/// The vault `written`, opened on this device with the device's key the
/// early unit `handed` the keyring and the master wrap beside it in what
/// the boot set `kept`: none where it handed none, or where no master wrap
/// opens with that key -- said, with what the way does `instead` -- so
/// that the way's own means opens it, the hypervisor's credential or a
/// person asked, said in `journal`. A vault that cannot be read is no
/// reason to try another key.
fn by_the_handed(
    written: &str,
    handed: Option<UnlockKey>,
    kept: &wrapped::Kept,
    status: &dyn Fn(&str),
    instead: &str,
    journal: &mut dyn Journal,
) -> Result<Option<Vault>, Failure> {
    let Some(unlock) = handed else {
        return Ok(None);
    };
    status("Opening the vault with the device's key the early unit reached");
    let Some((master, place)) = kept.master_for(&unlock) else {
        journal.say(
            Priority::Warning,
            &KEYRING_HANDED_KEY_OPENS_NO_VAULT,
            format_args!(
                "the device's key the early unit reached opens no master wrap of the boot \
                 set; {instead}"
            ),
        );
        return Ok(None);
    };
    let vault = Vault::open_on_device(written, master, unlock)?;
    said_opened(&vault, Some(place), journal)?;
    Ok(Some(vault))
}

/// The early unit as systemd starts it: the hypervisor's credential where
/// systemd put it, the socket the units it gives to connect to, and
/// [`early::PATIENCE`] from now -- a person asked `question`, where the way
/// asks one. What it does is said in `journal`.
fn early_at_boot(
    way: &str,
    question: Option<&str>,
    systemd: &mut dyn Supervisor,
    journal: &mut dyn Journal,
) -> ExitCode {
    let credentials = atomos_secret::credential::directory();
    let until = std::time::Instant::now() + early::PATIENCE;
    early_unlocked(
        (way, Path::new(VAULT)),
        (&sealed::on_this_machine, &wrapped::on_this_machine),
        systemd,
        (credentials.as_deref(), question),
        (Path::new(early::SOCKET), until),
        journal,
    )
}

/// The early unit (Q-399): opens the vault carried at `carried` the way
/// `way` names -- the device's key `tpm` opens, or the one the
/// hypervisor's credential in `credentials` or a person asked reaches in
/// the wraps `wrapped` reads, the person asked `question` -- derives the
/// early key from the device's key that opened it, gives it, and that key
/// where a passphrase reached it, each once at `socket`, and ends, by
/// `until` at the latest; or says why not -- the alarm where the key did
/// not open (Q-499) -- and ends without giving it: what waits for it does
/// not start, and nothing else stops. With the status declared its success
/// where the machine's measured state changed, and failed for every other
/// cause. What it does is said in `journal`.
fn early_unlocked(
    (way, carried): (&str, &Path),
    (tpm, wrapped): (FromTheTpm<'_>, Wrapped<'_>),
    systemd: &mut dyn Supervisor,
    (credentials, question): (Option<&Path>, Option<&str>),
    (socket, until): (&Path, std::time::Instant),
    journal: &mut dyn Journal,
) -> ExitCode {
    let given = match early_giving(
        (way, carried),
        (credentials, tpm, wrapped),
        || asked(Path::new(ask::QUESTIONS), question),
        journal,
    ) {
        Ok(giving) => early_given(giving, socket, systemd, until, journal),
        Err(failure) => match failure.cause() {
            Some(cause) => {
                journal.say(
                    Priority::Critical,
                    &KEYRING_EARLY_KEY_NOT_OPENED,
                    state::alarm(Held::EarlyKey, &cause),
                );
                return if cause.is_measured_state_changed() {
                    ExitCode::from(state::MEASURED_STATE_CHANGED)
                } else {
                    ExitCode::FAILURE
                };
            }
            None => Err(failure),
        },
    };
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

/// What the early unit gives: the early key derived from the device's own
/// key that opened the vault carried at `carried` (D-20261224-0120) -- the
/// one `tpm` opens from the vault's seal, by this unit itself as the
/// keyring opens it (decision 0258), nothing handed on between them; or the
/// one a passphrase reaches in the wraps `wrapped` reads, the hypervisor's
/// credential in `credentials` or what `next` asks a person for, which the
/// keyring is given, so that the start derives it once. The same early key
/// at every start, and at the first, where the pool is new (Q-370):
/// nothing of it is kept.
fn early_giving(
    (way, carried): (&str, &Path),
    (credentials, tpm, wrapped): (Option<&Path>, FromTheTpm<'_>, Wrapped<'_>),
    next: impl FnMut() -> Result<Option<SecretBox<str>>, std::io::Error>,
    journal: &mut dyn Journal,
) -> Result<early::Giving, Failure> {
    let written = || std::fs::read_to_string(carried).map_err(Failure::Unreadable);
    let vault = match way {
        // Opened by the TPM here, by this unit itself, as the keyring opens
        // it.
        "tpm" => {
            let opened = from_the_tpm(tpm, journal)?;
            Vault::open_on_device(&written()?, &opened.master, opened.unlock)
                .map_err(early::Unopened::Vault)?
        }
        // Handed over once, and never asked again: a credential that does
        // not open it leaves the key shut (Q-499).
        "hypervisor" => {
            let passphrase = hypervisor::passphrase(credentials)?;
            let kept = from_the_wraps(wrapped, journal);
            on_this_device_by_passphrase(&written()?, &passphrase, &kept, journal)
                .map_err(early::Unopened::Vault)?
        }
        "passphrase" => {
            let kept = from_the_wraps(wrapped, journal);
            let (vault, at) = early::opened(&written()?, &kept, next, journal)?;
            said_opened(&vault, kept.places.get(at), journal).map_err(early::Unopened::Vault)?;
            vault
        }
        other => return Err(Failure::Way(other.to_owned())),
    };
    let key = vault.early_key().map_err(early::Unopened::Vault)?;
    // Held for the keyring on the ways the keyring's unit is shown this
    // unit's socket on: the one answer both read.
    let handed = atomos_vault::hands_on_the_unlock_key(way);
    Ok(early::Giving {
        key: Some(key),
        unlock: handed.then(|| vault.into_unlock_key()),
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
        UnixListener::bind(socket).map_err(|error| Failure::Socket(socket.to_owned(), error))?;
    systemd.tell("READY=1\nSTATUS=The early key is open, and given to the unit that loads it");
    early::serve(&listener, giving, until, journal).map_err(Failure::Giving)
}

/// Opens the device vault in `kept_in` -- or in memory, where there is
/// no pool at all -- or refuses it, where `kept_in` is not on its pool, and
/// makes the sockets that give and keep its entries, and, where a pool
/// keeps it, the one the start's two units ask at whether a device vault
/// not there is made or lost ([`decided`]): the vault, and what the
/// keyring's status says now, which [`hold`] says ready with and the start's
/// word on the device vault may change (told `systemd`). What it issues
/// lasts, and is watched, as `periods` say. What it says is said in
/// `journal`; what the sockets' threads say, in the process's.
fn answer(
    vault: Vault,
    (entries, periods): (usize, Periods),
    kept_in: Option<&Path>,
    systemd: &Systemd,
    journal: &mut dyn Journal,
) -> Result<(Arc<Vault>, Arc<Mutex<String>>), Failure> {
    let marks = Some(PathBuf::from(MARKS));
    let mut kept = match place(kept_in, on_a_pool, journal) {
        Ok(place) => Kept::open(place, vault.device_vault_key()?, &vault, marks)?,
        Err(refusal) => Kept::refused(refusal, marks),
    };
    let table = tables(Path::new(TABLES))?;
    // The internal CA's intermediate, issued afresh at every start where a
    // unit is to be given it (Q-201), and each router pair member's
    // certificate, kept as it is issued and given from what was kept where
    // it is not (decision 0128). What does not issue is given to nobody,
    // and the rest is answered as ever. For as long as the periods the
    // configuration says -- short only in the long run (Q-266).
    let now = std::time::SystemTime::now();
    let (issued, said) = issue::issued_or_kept(&table, &vault, &mut kept, now, periods);
    for (priority, message, line) in said {
        journal.say(priority, message, line);
    }
    let watching = issued.watched();
    let vault = Arc::new(vault);
    let open = Arc::new(Mutex::new(kept.status(entries)));
    let kept = Arc::new(Mutex::new(kept));
    let giving = UnixListener::bind(give::SOCKET)
        .map_err(|error| Failure::Socket(PathBuf::from(give::SOCKET), error))?;
    let keeping = UnixListener::bind(keep::SOCKET)
        .map_err(|error| Failure::Socket(PathBuf::from(keep::SOCKET), error))?;
    let deciding = kept_in
        .map(|_| {
            UnixListener::bind(decided::SOCKET)
                .map_err(|error| Failure::Socket(PathBuf::from(decided::SOCKET), error))
        })
        .transpose()?;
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
    if let Some(deciding) = deciding {
        let decider = decided::Decider {
            kept: Arc::clone(&kept),
            processes: PathBuf::from(PROCESSES),
            status: Arc::clone(&open),
            entries,
            systemd: systemd.clone(),
        };
        std::thread::spawn(move || {
            decided::serve(&deciding, &decider, &mut atomos_journal::Process);
        });
    }
    let keeper = keep::Keeper {
        table,
        vault: Arc::clone(&vault),
        kept,
        processes: PathBuf::from(PROCESSES),
    };
    std::thread::spawn(move || give::serve(&giving, &giver, &mut atomos_journal::Process));
    std::thread::spawn(move || keep::serve(&keeping, &keeper, &mut atomos_journal::Process));
    Ok((vault, open))
}

/// Where the device vault is kept: in `kept_in`, where that is on a pool
/// as `pooled` finds, and in memory on a machine with no pool at all, said
/// in `journal` (Q-114) -- or why it is refused: `kept_in` not on its pool
/// at this start, not open, where it is never kept in memory in its place
/// (D-20261225-0413-3; the coordinator's ruling of 2026-12-29).
fn place(
    kept_in: Option<&Path>,
    pooled: impl Fn(&Path) -> bool,
    journal: &mut dyn Journal,
) -> Result<Place, Refusal> {
    match kept_in {
        // A machine with no pool keeps nothing, as it is meant to (Q-114).
        None => {
            journal.say(
                Priority::Info,
                &KEYRING_DEVICE_VAULT_IN_MEMORY,
                "this machine has no pool: what it keeps -- its SSH host key -- is kept in \
                 memory, and is gone when it stops (Q-114)",
            );
            Ok(Place::Memory)
        }
        Some(directory) if pooled(directory) => Ok(Place::File(directory.join(device_vault::FILE))),
        Some(directory) => Err(Refusal::NotOpen {
            directory: directory.to_owned(),
        }),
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

/// Holds the secrets -- the open vault, or the cause it did not open --
/// until systemd stops the keyring: says it is ready, its status `open`,
/// then answers NetworkManager for the secrets the table at `table` names
/// beside its profiles for as long as the bus at `bus` is there -- or,
/// where there is no table, nobody. The readiness comes first and waits
/// for nothing of the agent's: where the TPM opens the vault the keyring
/// is ready before `sysinit.target`, and the system bus comes after it
/// (decision 0032 as amended 2026-12-28). An agent that ended is warned of
/// once, with what answers NetworkManager again: the machine started anew,
/// whose keyring opens the vault as at every boot. What gives and keeps
/// answers on. `open` is the keyring's status as it stands: the start's
/// word on its device vault changes it ([`decided`]).
fn hold(
    secrets: &Secrets,
    open: &Mutex<String>,
    (table, bus): (&Path, &str),
    systemd: &mut dyn Supervisor,
    journal: &mut dyn Journal,
) -> Result<Infallible, Failure> {
    let said = open.lock().unwrap_or_else(PoisonError::into_inner).clone();
    systemd.tell(&format!("READY=1\nSTATUS={said}"));
    let table = match std::fs::read_to_string(table) {
        Ok(text) => secrets::read(&text)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => secrets::Table::new(),
        Err(error) => return Err(Failure::Table(error)),
    };
    if let Secrets::Open(vault) = secrets
        && let Some(missing) = table
            .values()
            .find(|secret| vault.get(&secret.entry).is_err())
    {
        return Err(Failure::NotHeld(missing.entry.clone()));
    }
    if !table.is_empty() {
        networkmanager::agent(Some(bus), secrets.clone(), table, open, systemd, journal);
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

    use atomos_cryptography::password::Cost;
    use atomos_journal::message::keyring::{
        KEYRING_DEVICE_KEY, KEYRING_DEVICE_KEY_FROM_WRAPS, KEYRING_DEVICE_KEY_WRAP_LACKING,
        KEYRING_DEVICE_VAULT_IN_MEMORY, KEYRING_EARLY_GIVEN, KEYRING_EARLY_KEY_FAILED,
        KEYRING_EARLY_KEY_NOT_OPENED, KEYRING_EARLY_NOT_ASKED_FOR, KEYRING_EARLY_REFUSED,
        KEYRING_HANDED_KEY_OPENS_NO_VAULT, KEYRING_HANDED_OVER, KEYRING_HANDED_OVER_LEFT_BEHIND,
        KEYRING_MACHINE_UNNAMED, KEYRING_NOT_HANDED_OVER, KEYRING_PASSPHRASE_REFUSED,
        KEYRING_PERIODS, KEYRING_SEAL_LACKING, KEYRING_VAULT_NOT_OPENED,
        KEYRING_VAULT_OPENED_BY_TPM,
    };
    use atomos_journal::{Priority, Recording};
    use atomos_keyring::device_vault::{self, Place, Refusal};
    use atomos_keyring::early;
    use atomos_keyring::state::Cause;
    use atomos_secret::{SecretBox, SecretString};
    use atomos_testkit::timeout::Timeout;
    use atomos_vault::{EarlyKey, UnlockKey, Vault};

    use super::{
        Configuration, Failure, NO_KEYBOARD, Opening, Periods, Systemd, Ways, asked, by_passphrase,
        by_the_handed, configured, degraded, early_at_boot, early_given, early_giving,
        early_unlocked, hand_over, hold, kept_said, machine, open, opened, opened_by, outcome,
        place, tables, told,
    };

    /// A directory of the test's own, shallow (§5d rule 31): the program's
    /// sockets are reached by their paths in it.
    fn directory() -> tempfile::TempDir {
        atomos_testkit::shallow::directory("keyring-main").expect("a directory of the test's own")
    }

    /// A keyring at `socket` that answers one hand-over with `answer`, and
    /// gives back what it was handed.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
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

    /// Verifies: D-20261225-0413-3, REQ-VAULT-344. Technique: decision
    /// table over the directory configured (none, on its pool, not on it).
    /// Oracle: the owner's rule -- no device vault in memory where the
    /// machine has a pool -- the coordinator's ruling of 2026-12-29 (a pool
    /// not open is refused as not open, never as lost), and Q-114: a machine
    /// with no pool at all keeps it in memory, and says so.
    #[test]
    fn the_device_vault_is_kept_on_its_pool_in_memory_without_one_and_refused_off_it() {
        let mut heard = Recording::default();
        let at = Path::new("/var/lib/atomos-keyring/vault");
        assert_eq!(
            place(Some(at), |_| true, &mut heard),
            Ok(Place::File(at.join(device_vault::FILE)))
        );
        assert_eq!(
            place(Some(at), |_| false, &mut heard),
            Err(Refusal::NotOpen {
                directory: at.to_owned()
            })
        );
        // Neither kept in memory, nor said here: the refusal is the gate's
        // to say, once.
        assert!(heard.entries.is_empty(), "{heard:?}");
        assert_eq!(place(None, |_| true, &mut heard), Ok(Place::Memory));
        assert_eq!(heard.said(), [KEYRING_DEVICE_VAULT_IN_MEMORY.name]);
        assert_eq!(heard.entries[0].priority, Priority::Info);
    }

    /// Verifies: D-20261225-0413-3. Technique: decision table over what the
    /// keyring answers the device vault's gate: kept, refused, and nothing
    /// -- no keyring at its socket, or one that says nothing. Oracle: the
    /// coordinator's rulings of 2026-12-27 and 2026-12-29 -- a refusal ends
    /// with the status the gate declares its success, 69, the machine's
    /// state and never the version's; a keyring that does not answer fails
    /// it.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_refusal_ends_declared_and_a_keyring_that_does_not_answer_fails() {
        let at = directory();
        let answering = |name: &str, answer: &'static str| {
            let socket = at.path().join(name);
            let listener = UnixListener::bind(&socket).expect("bound");
            std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("asked");
                let mut question = String::new();
                stream.read_to_string(&mut question).expect("read");
                assert_eq!(question, "kept\n");
                stream.write_all(answer.as_bytes()).expect("answered");
            });
            socket
        };
        let mut heard = Recording::default();
        assert_eq!(
            kept_said(&answering("kept", "kept\n"), &mut heard),
            ExitCode::SUCCESS
        );
        assert_eq!(
            kept_said(
                &answering("refused", "refused: the device vault is lost\n"),
                &mut heard
            ),
            ExitCode::from(atomos_keyring::decided::REFUSED)
        );
        assert_eq!(
            kept_said(&at.path().join("nobody"), &mut heard),
            ExitCode::FAILURE
        );
        // A keyring that reads the question and says nothing did not answer:
        // never taken for a refusal.
        assert_eq!(
            kept_said(&answering("silent", ""), &mut heard),
            ExitCode::FAILURE
        );
        assert_eq!(
            heard.said(),
            [
                "keyring-device-vault-gate-open",
                "keyring-device-vault-gate-shut",
                "keyring-device-vault-gate-unanswered",
                "keyring-device-vault-gate-unanswered",
            ]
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

    /// The vault a passphrase opens, as it is written, and the unlock key
    /// that passphrase gives for it.
    fn written_with(passphrase: &str) -> (String, UnlockKey) {
        let vault = Vault::create(&phrase(passphrase), Cost::FLOOR).expect("a vault");
        let written = vault.written().expect("written");
        (written, vault.into_unlock_key())
    }

    /// The vault the passphrase `right` opens, written in `at` as `vault`,
    /// with its unlock key, and the credentials directory beside it whose
    /// `atomos.vault` holds `credential`.
    fn vault_and_credential(at: &Path, credential: &str) -> (String, UnlockKey, PathBuf, PathBuf) {
        let (written, unlock) = written_with("right");
        let vault = at.join("vault");
        std::fs::write(&vault, &written).expect("written");
        let credentials = at.join("credentials");
        std::fs::create_dir(&credentials).expect("made");
        std::fs::write(credentials.join("atomos.vault"), credential).expect("written");
        (written, unlock, vault, credentials)
    }

    /// `unlock`'s bytes, as the TPM keeps it.
    fn bytes(unlock: &UnlockKey) -> Vec<u8> {
        unlock.expose_secret().to_vec()
    }

    /// The vault `written`, which `unlock` opens, installed on a device as
    /// its installation does it (D-20261224-0120): the device's own key --
    /// of two sources of the test's -- and the vault's master key wrapped
    /// under it.
    fn installed(written: &str, unlock: &UnlockKey) -> (Vec<u8>, atomos_vault::MasterWrap) {
        let device = UnlockKey::combined(
            &SecretBox::new(Box::new([5; atomos_vault::SOURCE])),
            &[6; atomos_vault::SOURCE],
        )
        .expect("derived");
        let vault = Vault::open_with(
            written,
            UnlockKey::unsealed(&bytes(unlock)).expect("32 bytes"),
        )
        .expect("it opens");
        (bytes(&device), vault.wrapped_for(&device).expect("wrapped"))
    }

    /// The boot set of a device of the image `written`, which `image` opens,
    /// installed where a passphrase opens it (D-20261224-0120): the
    /// device's own key -- of two sources of the test's, `seed` and the
    /// next -- and, at `/esp/vault.tpm`, the key wrapped under the image's
    /// key and the vault's master key wrapped under the device's;
    /// `/other/vault.tpm` lacking.
    fn by_passphrase_installed(
        written: &str,
        image: &UnlockKey,
        seed: u8,
    ) -> (UnlockKey, atomos_keyring::wrapped::Kept) {
        let device = || {
            UnlockKey::combined(
                &SecretBox::new(Box::new([seed; atomos_vault::SOURCE])),
                &[seed.wrapping_add(1); atomos_vault::SOURCE],
            )
            .expect("derived")
        };
        let vault = Vault::open_with(
            written,
            UnlockKey::unsealed(&bytes(image)).expect("32 bytes"),
        )
        .expect("it opens");
        let kept = atomos_keyring::wrapped::Kept {
            wraps: vec![(
                vault.key_wrapped_for(&device()).expect("wrapped"),
                vault.wrapped_for(&device()).expect("wrapped"),
            )],
            places: vec![PathBuf::from("/esp/vault.tpm")],
            lacking: vec![(
                PathBuf::from("/other/vault.tpm"),
                atomos_keyring::sealed::Unwrapped::NotText,
            )],
        };
        (device(), kept)
    }

    /// The TPM's opener of a test: the device's key `kept` opened from
    /// `/esp/vault.tpm`, with the master wrap beside it, `/other/vault.tpm`
    /// lacking -- or, for none, no seal anywhere.
    fn tpm_opening(
        kept: Option<(Vec<u8>, atomos_vault::MasterWrap)>,
    ) -> impl Fn() -> Result<atomos_keyring::sealed::Opened, atomos_keyring::sealed::Unopened> {
        use atomos_tpm::vault::Lack;
        move || {
            let lacking = vec![(PathBuf::from("/other/vault.tpm"), Lack::Absent)];
            kept.as_ref()
                .map(|(kept, master)| atomos_keyring::sealed::Opened {
                    unlock: UnlockKey::unsealed(kept).expect("32 bytes"),
                    master: master.clone(),
                    from: PathBuf::from("/esp/vault.tpm"),
                    lacking: lacking.clone(),
                })
                .ok_or(atomos_keyring::sealed::Unopened::NoSeal(lacking))
        }
    }

    /// The TPM's opener of a test whose every seal was made under another
    /// PCR 7: the machine's measured state changed.
    fn tpm_measured_elsewhere()
    -> impl Fn() -> Result<atomos_keyring::sealed::Opened, atomos_keyring::sealed::Unopened> {
        || {
            Err(atomos_keyring::sealed::Unopened::Refused(vec![(
                PathBuf::from("/esp/vault.tpm"),
                atomos_tpm::Error::AnotherSecureBootState {
                    sealed: "07".repeat(32),
                    now: "09".repeat(32),
                },
            )]))
        }
    }

    /// Verifies: REQ-VAULT-346. Technique: partition -- a place named and
    /// none. Oracle: specification: the vault opened with the device's own
    /// key is said by the key's fingerprint, with the place its wraps were
    /// read at where there is one.
    #[test]
    fn a_vault_opened_on_the_device_is_said_by_its_key_s_fingerprint() {
        let mut heard = Recording::default();
        let vault = Vault::create(&phrase("right"), Cost::FLOOR).expect("a vault");
        let place = PathBuf::from("/efi/loader/credentials/vault.tpm");
        super::said_opened(&vault, Some(&place), &mut heard).expect("said");
        super::said_opened(&vault, None, &mut heard).expect("said");
        assert_eq!(
            heard.said(),
            [
                KEYRING_DEVICE_KEY_FROM_WRAPS.name,
                KEYRING_DEVICE_KEY.name,
                KEYRING_DEVICE_KEY.name
            ]
        );
        assert!(
            heard.entries[0]
                .text
                .ends_with(&place.display().to_string())
        );
        assert!(
            heard.entries[1]
                .text
                .starts_with(atomos_keyring::sealed::DEVICE_KEY)
        );
    }

    /// Verifies: REQ-VAULT-346. Technique: state transition. Oracle:
    /// D-20261224-0120. The device's key the early unit reached opens the
    /// vault with nothing asked; another key is passed over for the
    /// passphrase, asked until it is the image's; the image's passphrase
    /// beside no wrap of the device is not asked again.
    #[test]
    fn the_vault_opens_with_the_device_s_key_the_early_unit_reached_or_asks() {
        let mut heard = Recording::default();
        let (written, unlock) = written_with("right");
        let (device, kept) = by_passphrase_installed(&written, &unlock, 5);
        let again = || UnlockKey::unsealed(&bytes(&device)).expect("32 bytes");
        let statuses = Mutex::new(Vec::new());
        let status = |said: &str| statuses.lock().expect("held").push(said.to_owned());
        // Handed over: opened with it, nothing derived, and nobody asked.
        let opened = by_passphrase(
            &written,
            (Some(again()), &kept),
            || panic!("asked"),
            &status,
            &mut heard,
        )
        .expect("opened");
        assert_eq!(bytes(opened.unlock_key()), bytes(&device));
        // Handed over and not the device's -- the image's own among them:
        // asked, until one is the image's, and opened with the device's key.
        for other in [
            UnlockKey::unsealed(&[1; atomos_vault::UNLOCK_KEY]).expect("32 bytes"),
            UnlockKey::unsealed(&bytes(&unlock)).expect("32 bytes"),
        ] {
            let opened = by_passphrase(
                &written,
                (Some(other), &kept),
                answers(&["wrong", "right"]),
                &status,
                &mut heard,
            )
            .expect("opened");
            assert_eq!(bytes(opened.unlock_key()), bytes(&device));
        }
        assert!(
            statuses
                .lock()
                .expect("held")
                .iter()
                .any(|said| said.contains("the early unit reached"))
        );
        // Each handed key that is not the device's said, then the wrong
        // passphrase typed, each as a warning.
        assert_eq!(
            heard
                .entries
                .iter()
                .filter(|entry| entry.priority == Priority::Warning)
                .map(|entry| entry.message.map(|message| message.name))
                .collect::<Vec<_>>(),
            [
                Some(KEYRING_HANDED_KEY_OPENS_NO_VAULT.name),
                Some(KEYRING_PASSPHRASE_REFUSED.name)
            ]
            .repeat(2)
        );
        // The image's passphrase, and no wrap of this device's: not whole,
        // and not asked again.
        let none = atomos_keyring::wrapped::Kept::default();
        assert!(matches!(
            by_passphrase(
                &written,
                (None, &none),
                answers(&["right", "never"]),
                &status,
                &mut heard
            ),
            Err(Failure::Vault(atomos_vault::Error::DeviceKey))
        ));
        // Asking given up, or failing; and a file that is no vault.
        assert!(matches!(
            by_passphrase(&written, (None, &kept), answers(&[]), &status, &mut heard),
            Err(Failure::Withdrawn)
        ));
        assert!(matches!(
            by_passphrase(
                &written,
                (None, &kept),
                || Err(std::io::Error::other("no agent")),
                &status,
                &mut heard
            ),
            Err(Failure::Asking(_))
        ));
        for handed in [Some(again()), None] {
            assert!(matches!(
                by_passphrase(
                    "not a vault",
                    (handed, &kept),
                    answers(&["right"]),
                    &status,
                    &mut heard
                ),
                Err(Failure::Vault(atomos_vault::Error::Damaged { .. }))
            ));
        }
    }

    /// Verifies: REQ-TPM-18. Technique: partition. Oracle: specification.
    #[test]
    fn the_unlock_key_the_tpm_opens_opens_the_vault_and_nothing_else_is_asked() {
        // Decision 0258 as amended 2026-12-23: the keyring opens the seal
        // itself, and the unlock key in it opens the vault as it is;
        // nothing else opens it, and nobody is asked (Q-484).
        let mut heard = Recording::default();
        let at = directory();
        let (written, unlock) = written_with("right");
        let status = |_: &str| {};
        let early = at.path().join("no-early-unit");
        let nothing = atomos_keyring::wrapped::Kept::default;
        let ways = |tpm| Ways {
            credentials: None,
            early: &early,
            tpm,
            wrapped: &nothing,
        };
        let right = tpm_opening(Some(installed(&written, &unlock)));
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
        // Another device's key: the master wrap beside the seal refuses
        // it, and nobody is asked.
        let other = tpm_opening(Some((
            vec![1; atomos_vault::UNLOCK_KEY],
            installed(&written, &unlock).1,
        )));
        assert!(matches!(
            opened_by(
                Some("tpm"),
                &written,
                &ways(&other),
                || panic!("asked"),
                &status,
                &mut heard
            ),
            Err(Failure::Vault(atomos_vault::Error::DeviceMaster))
        ));
        // A vault made anew since the device was installed: said as one.
        let (anew, _) = written_with("right");
        assert!(matches!(
            opened_by(
                Some("tpm"),
                &anew,
                &ways(&right),
                || panic!("asked"),
                &status,
                &mut heard
            ),
            Err(Failure::Vault(atomos_vault::Error::AnotherMaster))
        ));
        // Said, in turn: the place that lacks a seal and the unlock key
        // opened, for the right one with the device's key that opened the
        // vault, for another device's key and for the vault made anew;
        // nothing where none opened.
        assert_eq!(
            heard.said(),
            [
                KEYRING_SEAL_LACKING.name,
                KEYRING_VAULT_OPENED_BY_TPM.name,
                KEYRING_DEVICE_KEY.name,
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
                Priority::Info,
                Priority::Warning,
                Priority::Info,
                Priority::Warning,
                Priority::Info
            ]
        );
    }

    #[test]
    fn a_handed_unlock_key_opens_its_vault_or_is_passed_over_and_no_vault_is_refused() {
        // Partition of what the early unit handed the keyring: nothing, the
        // device's key, which opens the master wrap beside its key wrap,
        // another key -- the image's among them, passed over for the way's
        // own means -- and the device's key beside a file that is no
        // vault, which no other key would open either.
        let mut heard = Recording::default();
        let (written, unlock) = written_with("right");
        let (device, kept) = by_passphrase_installed(&written, &unlock, 5);
        let again = || UnlockKey::unsealed(&bytes(&device)).expect("32 bytes");
        let status = |_: &str| {};
        let instead = "tried another way";
        assert!(
            by_the_handed(&written, None, &kept, &status, instead, &mut heard)
                .expect("nothing handed")
                .is_none()
        );
        let opened = by_the_handed(&written, Some(again()), &kept, &status, instead, &mut heard)
            .expect("opened")
            .expect("a vault");
        assert_eq!(bytes(opened.unlock_key()), bytes(&device));
        let (_, another) = written_with("another");
        for other in [another, unlock] {
            assert!(
                by_the_handed(&written, Some(other), &kept, &status, instead, &mut heard)
                    .expect("passed over")
                    .is_none()
            );
        }
        assert!(matches!(
            by_the_handed(
                "not a vault",
                Some(again()),
                &kept,
                &status,
                instead,
                &mut heard
            ),
            Err(Failure::Vault(_))
        ));
        // The device's key said by its fingerprint where it opened, and each
        // other key passed over as a warning.
        assert_eq!(
            heard.said(),
            [
                KEYRING_DEVICE_KEY_FROM_WRAPS.name,
                KEYRING_DEVICE_KEY.name,
                KEYRING_HANDED_KEY_OPENS_NO_VAULT.name,
                KEYRING_HANDED_KEY_OPENS_NO_VAULT.name
            ]
        );
        assert_eq!(heard.entries[2].priority, Priority::Warning);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn the_vault_opens_by_the_one_way_its_unit_names() {
        let mut heard = Recording::default();
        let at = directory();
        let (written, unlock) = written_with("right");
        let (device, _) = by_passphrase_installed(&written, &unlock, 5);
        let wrapped = || by_passphrase_installed(&written, &unlock, 5).1;
        let credentials = at.path().join("credentials");
        std::fs::create_dir(&credentials).expect("made");
        std::fs::write(credentials.join("atomos.vault"), "right\n").expect("written");
        let nowhere = at.path().join("nowhere");
        let unsealed = tpm_opening(None);
        let ways = Ways {
            credentials: Some(&credentials),
            early: &nowhere,
            tpm: &unsealed,
            wrapped: &wrapped,
        };
        let status = |_: &str| {};
        // Each way a passphrase opens: the device's own key, never the
        // image's (D-20261224-0120).
        for (way, answered) in [
            ("hypervisor", answers(&[])),
            ("passphrase", answers(&["right"])),
        ] {
            let opened = opened_by(Some(way), &written, &ways, answered, &status, &mut heard)
                .expect("opened");
            assert_eq!(bytes(opened.unlock_key()), bytes(&device), "{way}");
        }
        // The hypervisor's, where the early unit reached the device's key
        // with the credential already: opened with it, and no credential
        // read -- there is none here.
        let early = at.path().join("early");
        let listener = UnixListener::bind(&early).expect("a socket");
        let given = bytes(&device);
        let served = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("asked");
            stream.write_all(&given).expect("given");
        });
        let handed = Ways {
            credentials: None,
            early: &early,
            tpm: &unsealed,
            wrapped: &wrapped,
        };
        opened_by(
            Some("hypervisor"),
            &written,
            &handed,
            answers(&[]),
            &status,
            &mut heard,
        )
        .expect("opened");
        served.join().expect("served");
        assert!(matches!(
            opened_by(
                Some("hypervisor"),
                &written,
                &handed,
                answers(&[]),
                &status,
                &mut heard
            ),
            Err(Failure::Credential(_))
        ));
        // A handed key that opens no master wrap -- the image's -- is
        // passed over for the credential, as the passphrase's way asks
        // again: the two ways that hand one on alike.
        std::fs::remove_file(&early).expect("removed");
        let listener = UnixListener::bind(&early).expect("a socket");
        let given = bytes(&unlock);
        let served = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("asked");
            stream.write_all(&given).expect("given");
        });
        let both = Ways {
            credentials: Some(&credentials),
            ..handed
        };
        opened_by(
            Some("hypervisor"),
            &written,
            &both,
            answers(&[]),
            &status,
            &mut heard,
        )
        .expect("opened by the credential");
        served.join().expect("served");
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
        said_by_the_ways(&heard);
    }

    /// What [`opened_by`] said over the ways the test above opened by: the
    /// place that lacks the device key's wraps each time they were read,
    /// where the device's key was opened from and its fingerprint each time
    /// it opened the vault, and the image's key handed on passed over, as a
    /// warning, before the credential opened it.
    fn said_by_the_ways(heard: &Recording) {
        let (lacking, from, device) = (
            KEYRING_DEVICE_KEY_WRAP_LACKING.name,
            KEYRING_DEVICE_KEY_FROM_WRAPS.name,
            KEYRING_DEVICE_KEY.name,
        );
        assert_eq!(
            heard.said(),
            [
                lacking,
                from,
                device,
                lacking,
                from,
                device,
                lacking,
                from,
                device,
                lacking,
                lacking,
                KEYRING_HANDED_KEY_OPENS_NO_VAULT.name,
                from,
                device,
                lacking
            ],
            "{heard:?}"
        );
    }

    /// Requirement: Q-499 -- the keyring opens the vault written at its
    /// path the way its unit names; a vault it cannot read, or one its way
    /// does not open, is a cause the machine runs on without it, and a way
    /// no unit names is a failure that ends the keyring. Technique: state
    /// transition from the vault's file to the opening, one case of each
    /// outcome. Oracle: the opening against the vault written, its entries
    /// counted by `Vault::names`.
    #[test]
    fn the_vault_written_at_its_path_opens_or_is_a_cause_and_an_unnamed_way_a_failure() {
        let at = directory();
        let (written, unlock) = written_with("right");
        let wrapped = || by_passphrase_installed(&written, &unlock, 5).1;
        let vault = at.path().join("vault");
        std::fs::write(&vault, &written).expect("written");
        let credentials = at.path().join("credentials");
        std::fs::create_dir(&credentials).expect("made");
        std::fs::write(credentials.join("atomos.vault"), "right\n").expect("written");
        let nowhere = at.path().join("nowhere");
        let unsealed = tpm_opening(None);
        let ways = Ways {
            credentials: Some(&credentials),
            early: &nowhere,
            tpm: &unsealed,
            wrapped: &wrapped,
        };
        let opened = open(
            Some("hypervisor"),
            (&vault, &ways),
            (&nowhere, None),
            &mut Systemd::default(),
            &mut Recording::default(),
        );
        assert!(
            matches!(opened, Ok(Opening::Opened(_, 0))),
            "{:?}",
            opened.err().map(|failure| atomos_error::said(&failure))
        );
        assert!(matches!(
            open(
                Some("tpm"),
                (&vault, &ways),
                (&nowhere, None),
                &mut Systemd::default(),
                &mut Recording::default()
            ),
            Ok(Opening::Degraded(Cause::Unsealed(_)))
        ));
        assert!(matches!(
            open(
                Some("hypervisor"),
                (&nowhere, &ways),
                (&nowhere, None),
                &mut Systemd::default(),
                &mut Recording::default()
            ),
            Ok(Opening::Degraded(Cause::Unreadable(_)))
        ));
        // The image's passphrase, and the boot set keeps no wrap of the
        // device's: a device not whole, the machine running without it.
        let nothing = atomos_keyring::wrapped::Kept::default;
        let unwrapped = Ways {
            wrapped: &nothing,
            ..ways
        };
        assert!(matches!(
            open(
                Some("hypervisor"),
                (&vault, &unwrapped),
                (&nowhere, None),
                &mut Systemd::default(),
                &mut Recording::default()
            ),
            Ok(Opening::Degraded(Cause::Unwrapped(_)))
        ));
        assert!(matches!(
            open(
                Some("pin"),
                (&vault, &ways),
                (&nowhere, None),
                &mut Systemd::default(),
                &mut Recording::default()
            ),
            Err(Failure::Way(_))
        ));
    }

    /// Verifies: REQ-VAULT-346, REQ-VAULT-283. Technique: partition over
    /// the ways. Oracle: D-20261224-0120. The early key is the device's own
    /// whichever way the vault opens -- never the image's -- and the key
    /// handed to the keyring is the device's.
    #[test]
    fn the_early_unit_derives_one_early_key_whichever_way_the_vault_opens() {
        // Q-399 as amended 2026-12-23: the early key is HKDF of the unlock
        // key that opened the vault the image carries, kept nowhere -- the
        // device's own, which the TPM opens or the hypervisor's credential
        // and a person's passphrase reach -- at every start and at the
        // first alike (Q-370).
        let mut heard = Recording::default();
        let at = directory();
        let (written, unlock) = written_with("right");
        let vault = at.path().join("vault");
        std::fs::write(&vault, &written).expect("written");
        let image = Vault::open(&written, &phrase("right"))
            .and_then(|opened| opened.early_key())
            .expect("derived");
        let credentials = at.path().join("credentials");
        std::fs::create_dir(&credentials).expect("made");
        std::fs::write(credentials.join("atomos.vault"), "right\n").expect("written");
        // The TPM opening the unlock key.
        let opened = tpm_opening(Some(installed(&written, &unlock)));
        // The device installed for the passphrase's ways.
        let (by_passphrase_device, _) = by_passphrase_installed(&written, &unlock, 7);
        let wrapped = || by_passphrase_installed(&written, &unlock, 7).1;
        // The device's own early key: its own key's, never the image's.
        let early_of = |device: &[u8], master: &atomos_vault::MasterWrap| {
            Vault::open_on_device(
                &written,
                master,
                UnlockKey::unsealed(device).expect("32 bytes"),
            )
            .and_then(|opened| opened.early_key())
            .expect("derived")
        };
        let (device, master) = installed(&written, &unlock);
        let own = early_of(&device, &master);
        let by_passphrase_own = early_of(&bytes(&by_passphrase_device), &wrapped().wraps[0].1);
        assert_ne!(own.expose_secret(), image.expose_secret());
        assert_ne!(by_passphrase_own.expose_secret(), image.expose_secret());
        for (way, answered, handed) in [
            ("hypervisor", answers(&[]), true),
            ("passphrase", answers(&["wrong", "right"]), true),
            ("tpm", answers(&[]), false),
        ] {
            let giving = early_giving(
                (way, &vault),
                (Some(&credentials), &opened, &wrapped),
                answered,
                &mut heard,
            )
            .expect("derived");
            assert_eq!(
                giving.key.as_ref().map(EarlyKey::expose_secret),
                Some(
                    if way == "tpm" {
                        &own
                    } else {
                        &by_passphrase_own
                    }
                    .expose_secret()
                ),
                "{way}"
            );
            // A passphrase is derived once: the device's key it reached is
            // handed to the keyring. The TPM's the keyring takes itself.
            // The ways are the ones the keyring's unit is shown this unit's
            // socket on, by the one answer both read.
            assert_eq!(handed, atomos_vault::hands_on_the_unlock_key(way), "{way}");
            assert_eq!(
                giving.unlock.as_ref().map(bytes),
                handed.then(|| bytes(&by_passphrase_device)),
                "{way}"
            );
            assert_eq!(giving.user, 0);
        }
        // Said, in turn: for each way a passphrase reaches the device's key,
        // the place that lacks its wraps, the wrong passphrase a person
        // typed, and where it was opened from and its fingerprint; for the
        // TPM's, the place that lacks a seal and where it was opened from.
        assert_eq!(
            heard.said(),
            [
                KEYRING_DEVICE_KEY_WRAP_LACKING.name,
                KEYRING_DEVICE_KEY_FROM_WRAPS.name,
                KEYRING_DEVICE_KEY.name,
                KEYRING_DEVICE_KEY_WRAP_LACKING.name,
                KEYRING_PASSPHRASE_REFUSED.name,
                KEYRING_DEVICE_KEY_FROM_WRAPS.name,
                KEYRING_DEVICE_KEY.name,
                KEYRING_SEAL_LACKING.name,
                KEYRING_VAULT_OPENED_BY_TPM.name
            ],
            "{heard:?}"
        );
    }

    /// Verifies: REQ-VAULT-346. Technique: partition over what fails.
    /// Oracle: specification. Where the vault does not open, the early unit
    /// derives nothing: the image's passphrase beside no wrap of the
    /// device's, a credential that does not open it or none, nobody asked,
    /// the TPM opening nothing or another key, a way it does not know and
    /// no vault carried -- each said as itself, nobody asked again.
    #[test]
    fn the_early_unit_derives_nothing_where_the_vault_does_not_open() {
        let mut heard = Recording::default();
        let at = directory();
        let (written, unlock, vault, credentials) = vault_and_credential(at.path(), "right\n");
        let none = tpm_opening(None);
        let wrapped = || by_passphrase_installed(&written, &unlock, 7).1;
        let nothing = atomos_keyring::wrapped::Kept::default;
        // The image's passphrase, and no wrap of the device's: nothing is
        // derived, and nobody is asked again.
        for (way, answered) in [
            ("hypervisor", answers(&[])),
            ("passphrase", answers(&["right", "never"])),
        ] {
            assert!(matches!(
                early_giving(
                    (way, &vault),
                    (Some(&credentials), &none, &nothing),
                    answered,
                    &mut heard
                ),
                Err(Failure::Early(early::Unopened::Vault(
                    atomos_vault::Error::DeviceKey
                )))
            ));
        }
        // A credential that does not open the vault derives nothing, and is
        // never asked again; none at all is the credential's own failure.
        std::fs::write(credentials.join("atomos.vault"), "wrong").expect("written");
        assert!(matches!(
            early_giving(
                ("hypervisor", &vault),
                (Some(&credentials), &none, &wrapped),
                answers(&["right"]),
                &mut heard
            ),
            Err(Failure::Early(early::Unopened::Vault(
                atomos_vault::Error::Passphrase
            )))
        ));
        assert!(matches!(
            early_giving(
                ("hypervisor", &vault),
                (None, &none, &wrapped),
                answers(&[]),
                &mut heard
            ),
            Err(Failure::Credential(_))
        ));
        assert!(matches!(
            early_giving(
                ("passphrase", &vault),
                (None, &none, &wrapped),
                answers(&[]),
                &mut heard
            ),
            Err(Failure::Early(early::Unopened::Withdrawn))
        ));
        // The TPM's: opened by this unit itself, as the keyring opens it;
        // where it opens nothing, nobody is asked (decision 0258, Q-484);
        // another key derives nothing.
        assert!(matches!(
            early_giving(
                ("tpm", &vault),
                (None, &none, &wrapped),
                || panic!("asked"),
                &mut heard
            ),
            Err(Failure::Unsealed(_))
        ));
        let other = tpm_opening(Some((
            vec![1; atomos_vault::UNLOCK_KEY],
            installed(&written, &unlock).1,
        )));
        assert!(matches!(
            early_giving(
                ("tpm", &vault),
                (None, &other, &wrapped),
                answers(&[]),
                &mut heard
            ),
            Err(Failure::Early(early::Unopened::Vault(
                atomos_vault::Error::DeviceMaster
            )))
        ));
        // A way it does not know, and no vault carried.
        assert!(matches!(
            early_giving(("pin", &vault), (None, &none, &wrapped), answers(&[]), &mut heard),
            Err(Failure::Way(way)) if way == "pin"
        ));
        assert!(matches!(
            early_giving(
                ("passphrase", &at.path().join("absent")),
                (None, &none, &wrapped),
                answers(&["right"]),
                &mut heard
            ),
            Err(Failure::Unreadable(_))
        ));
        // Said: the place that lacks the device key's wraps wherever they
        // were read, and for the other unlock key the TPM opened the place
        // that lacks a seal and where it was opened from.
        assert_eq!(
            heard.said(),
            [
                KEYRING_DEVICE_KEY_WRAP_LACKING.name,
                KEYRING_DEVICE_KEY_WRAP_LACKING.name,
                KEYRING_SEAL_LACKING.name,
                KEYRING_VAULT_OPENED_BY_TPM.name,
                KEYRING_DEVICE_KEY_WRAP_LACKING.name
            ],
            "{heard:?}"
        );
    }

    #[test]
    fn the_password_agents_answer_or_withdraw_the_question_asked() {
        let at = directory();
        let questions = at.path().join("questions");
        std::fs::create_dir(&questions).expect("made");
        let asking = crate::ask::question("de", "intranet");
        let playing = crate::ask::tests::agent(questions.clone(), vec![b"+right\0".to_vec()]);
        let answer = asked(&questions, Some(&asking)).expect("asked");
        assert_eq!(
            answer.as_ref().map(SecretString::expose_secret),
            Some("right")
        );
        let question = playing.join().expect("the agent");
        assert!(
            question.contains(&format!("\nMessage={asking}\n")),
            "{question}"
        );
        let playing = crate::ask::tests::agent(questions.clone(), vec![b"-".to_vec()]);
        assert!(asked(&questions, Some(&asking)).expect("asked").is_none());
        playing.join().expect("the agent");
        // A unit that named no layout: nobody is asked, and why is said --
        // no question is left for an agent.
        let unasked = asked(&questions, None).expect_err("no layout");
        assert_eq!(unasked.to_string(), NO_KEYBOARD);
        assert_eq!(std::fs::read_dir(&questions).expect("listed").count(), 0);
    }

    /// Verifies: REQ-VAULT-353. Technique: partition. Oracle: specification.
    /// The vault is named by the machine's name, and by "this machine" where
    /// the kernel gives none -- which it never does for a buffer of its own
    /// --, said in the journal.
    #[test]
    fn the_question_names_the_machine_by_its_name() {
        let mut heard = Recording::default();
        assert_eq!(machine(Ok(b"intranet".to_vec()), &mut heard), "intranet");
        assert!(heard.said().is_empty(), "{heard:?}");
        assert_eq!(
            machine(Err(atomos_syscall_process::Errno::INVAL), &mut heard),
            "this machine"
        );
        assert_eq!(heard.said(), [KEYRING_MACHINE_UNNAMED.name], "{heard:?}");
    }

    /// Verifies: REQ-VAULT-353. Technique: partition. Oracle: specification.
    /// S9 of the clarity review's fifth round -- the unit tells
    /// the keyring the layout before its other arguments, which are read as
    /// they were without it. Technique: equivalence partitioning over the
    /// keyring's commands, with and without the option, and the option
    /// without its value. Oracle: the units the unit builder writes
    /// (`atomos-keyring --keyboard de passphrase`, `... early passphrase`).
    #[test]
    fn the_layout_is_told_before_the_command_and_the_command_read_as_ever() {
        let words = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();
        for (line, keyboard, rest) in [
            ("--keyboard de passphrase", Some("de"), "passphrase"),
            (
                "--keyboard ch passphrase /var/lib/atomos-keyring/vault",
                Some("ch"),
                "passphrase /var/lib/atomos-keyring/vault",
            ),
            (
                "--keyboard de early passphrase",
                Some("de"),
                "early passphrase",
            ),
            ("tpm", None, "tpm"),
            ("keep ssh /etc/ssh/key", None, "keep ssh /etc/ssh/key"),
            ("--keyboard", None, "--keyboard"),
        ] {
            let arguments = words(line);
            let (told_keyboard, after) = told(&arguments);
            assert_eq!(told_keyboard, keyboard, "{line}");
            assert_eq!(after, words(rest).as_slice(), "{line}");
        }
    }

    #[test]
    fn the_early_unit_ends_once_its_time_is_up_and_fails_where_the_key_does_not_open() {
        let mut heard = Recording::default();
        let at = directory();
        let (written, unlock, vault, credentials) = vault_and_credential(at.path(), "right");
        let (opened, none) = (
            tpm_opening(Some(installed(&written, &unlock))),
            tpm_opening(None),
        );
        let wrapped = || by_passphrase_installed(&written, &unlock, 7).1;
        // Derived and offered; nobody asks before its time is up, which is
        // said, and the unit that loads it fails without it.
        let socket = at.path().join("give");
        let now = std::time::Instant::now();
        assert_eq!(
            early_unlocked(
                ("hypervisor", &vault),
                (&none, &wrapped),
                &mut Systemd::default(),
                (Some(&credentials), None),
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
                ("tpm", &vault),
                (&opened, &wrapped),
                &mut Systemd::default(),
                (None, None),
                (&socket, now),
                &mut heard
            ),
            ExitCode::SUCCESS
        );
        assert_eq!(
            early_unlocked(
                ("tpm", &vault),
                (&none, &wrapped),
                &mut Systemd::default(),
                (None, None),
                (&at.path().join("give-unread"), now),
                &mut heard
            ),
            ExitCode::FAILURE
        );
        // Shut by the machine's measured state alone: the status declared
        // the unit's success (Q-499), and nothing is given.
        let measured = tpm_measured_elsewhere();
        let socket = at.path().join("give-measured");
        assert_eq!(
            early_unlocked(
                ("tpm", &vault),
                (&measured, &wrapped),
                &mut Systemd::default(),
                (None, None),
                (&socket, now),
                &mut heard
            ),
            ExitCode::from(atomos_keyring::state::MEASURED_STATE_CHANGED)
        );
        assert!(!socket.exists());
        // A way it does not know is said, and fails.
        assert_eq!(
            early_unlocked(
                ("pin", &vault),
                (&opened, &wrapped),
                &mut Systemd::default(),
                (Some(&credentials), None),
                (&at.path().join("give-pin"), now),
                &mut heard
            ),
            ExitCode::FAILURE
        );
        // As systemd starts it: a way it does not know fails before any
        // socket is made.
        assert_eq!(
            early_at_boot("pin", None, &mut Systemd::default(), &mut heard),
            ExitCode::FAILURE
        );
        // Said, in turn: what was given to nobody once its time was up, the
        // TPM's opening of the unlock key, and each failure critical.
        assert_eq!(
            heard.said(),
            [
                KEYRING_DEVICE_KEY_WRAP_LACKING.name,
                KEYRING_DEVICE_KEY_FROM_WRAPS.name,
                KEYRING_DEVICE_KEY.name,
                KEYRING_EARLY_NOT_ASKED_FOR.name,
                KEYRING_SEAL_LACKING.name,
                KEYRING_VAULT_OPENED_BY_TPM.name,
                KEYRING_EARLY_NOT_ASKED_FOR.name,
                KEYRING_EARLY_KEY_NOT_OPENED.name,
                KEYRING_EARLY_KEY_NOT_OPENED.name,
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
    fn the_early_unit_gives_the_key_and_the_unlock_key_once_each_and_ends() {
        let at = directory();
        let socket = at.path().join("give");
        let (written, unlock) = written_with("right");
        let key = Vault::open_with(&written, UnlockKey::unsealed(&bytes(&unlock)).expect("32"))
            .and_then(|vault| vault.early_key())
            .expect("derived");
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
            unlock: Some(UnlockKey::unsealed(&bytes(&unlock)).expect("32 bytes")),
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
        // the key.
        asking_as(early::KEY_UNIT);
        let credential = |name: &str| credential_from(&socket, name);
        assert_eq!(credential(early::KEY), expected);
        // Once, and nothing of another name.
        assert_eq!(credential(early::KEY), Vec::<u8>::new());
        assert_eq!(credential("unlock"), Vec::<u8>::new());
        // The keyring, which names no end: the unlock key, which opens the
        // vault with nothing derived.
        asking_as(early::KEYRING_UNIT);
        let handed = early::fetch(&socket).expect("the unlock key");
        assert_eq!(bytes(&handed), bytes(&unlock));
        assert!(Vault::open_with(&written, handed).is_ok());
        // Both given, it ends: each given said as an audit record, each
        // asker given nothing as a warning.
        let (given, said) = served.join().expect("served");
        given.expect("given");
        assert!(early::fetch(&socket).is_none());
        assert_eq!(
            said.said(),
            [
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
            unlock: None,
            user: 0,
            processes: PathBuf::from("/nonexistent"),
        };
        assert!(matches!(
            early_given(
                giving,
                &at.path().join("absent/give"),
                &mut Systemd::default(),
                until,
                &mut Recording::default()
            ),
            Err(Failure::Socket(..))
        ));
    }

    /// Requirement: Q-499, M7.34 and the coordinator's ruling of
    /// 2026-12-24 -- `atomos-vault-opened.service` succeeds exactly where
    /// the keyring holds the vault open, ends with the status declared its
    /// success where the machine's measured state keeps it shut, and fails
    /// otherwise. Technique: decision table over the keyring's socket that
    /// gives secrets and its mark of the measured state. Oracle: the unit's
    /// exit status as systemd reads it under `SuccessExitStatus=69`.
    #[test]
    fn the_gate_opens_where_the_keyring_gives_secrets_and_fails_where_the_version_may_be_at_fault()
    {
        let at = directory();
        let (give, measured) = (at.path().join("give"), at.path().join("measured"));
        assert_eq!(
            opened(&give, &measured, &mut Recording::default()),
            ExitCode::FAILURE
        );
        std::fs::write(&measured, b"").expect("the mark");
        assert_eq!(
            opened(&give, &measured, &mut Recording::default()),
            ExitCode::from(atomos_keyring::state::MEASURED_STATE_CHANGED)
        );
        let _giving = UnixListener::bind(&give).expect("bound");
        assert_eq!(
            opened(&give, &measured, &mut Recording::default()),
            ExitCode::SUCCESS
        );
    }

    /// Every way opening the vault fails, each with the cause it is -- none
    /// for what is no cause -- a cause said with what was found left empty,
    /// filled in by who reads it.
    fn every_failure() -> Vec<(Failure, Option<Cause>)> {
        use atomos_keyring::sealed::Unopened;
        let io = || std::io::Error::other("refused");
        let measured = || {
            Unopened::Refused(vec![(
                PathBuf::from("/esp/vault.tpm"),
                atomos_tpm::Error::AnotherSecureBootState {
                    sealed: "07".repeat(32),
                    now: "09".repeat(32),
                },
            )])
        };
        let planted = || {
            Unopened::Refused(vec![(
                PathBuf::from("/esp/vault.tpm"),
                atomos_tpm::Error::NotTheSeal("its policy is".to_owned()),
            )])
        };
        // Said with what was found, filled in below.
        let unread = || Some(Cause::Unreadable(String::new()));
        let unsealed = || Some(Cause::Unsealed(String::new()));
        let mut every = vec![
            (
                Failure::Unsealed(measured()),
                Some(Cause::MeasuredStateChanged(String::new())),
            ),
            (Failure::Unsealed(planted()), unsealed()),
            (Failure::Unsealed(Unopened::NoSeal(Vec::new())), unsealed()),
            (Failure::Unsealed(Unopened::NotAKey(20)), unsealed()),
            (
                Failure::Unsealed(Unopened::Tpm(atomos_tpm::Error::Configured(
                    "01".to_owned(),
                ))),
                unsealed(),
            ),
            (
                Failure::Credential(super::hypervisor::Missing::NotPassed),
                Some(Cause::NoCredential),
            ),
            (
                Failure::Credential(super::hypervisor::Missing::NoDirectory),
                Some(Cause::NoCredential),
            ),
            // A credential there that cannot be read is no credential
            // missing: what it is kept as cannot be read.
            (
                Failure::Credential(super::hypervisor::Missing::Unreadable(
                    atomos_secret::credential::Error::Unread {
                        name: "atomos.vault".to_owned(),
                        source: io(),
                    },
                )),
                unread(),
            ),
            (Failure::Asking(io()), Some(Cause::NotAsked)),
            (Failure::Withdrawn, Some(Cause::NotAsked)),
            (
                Failure::Early(early::Unopened::Withdrawn),
                Some(Cause::NotAsked),
            ),
            (
                Failure::Early(early::Unopened::Asking(io())),
                Some(Cause::NotAsked),
            ),
            (Failure::Unreadable(io()), unread()),
            (Failure::Way("pin".to_owned()), None),
            (Failure::Table(io()), None),
            (Failure::NotHeld("isp".to_owned()), None),
            (Failure::Tables(io()), None),
            (Failure::Socket(PathBuf::from("/run/give"), io()), None),
            (Failure::Mark(PathBuf::from("/run/measured"), io()), None),
            (Failure::Giving(io()), None),
        ];
        every.extend(every_vault_failure());
        every
    }

    /// Every way the vault itself refuses to open, each as the keyring's
    /// late unit meets it and as the early one does, with the cause it is.
    fn every_vault_failure() -> Vec<(Failure, Option<Cause>)> {
        use atomos_vault::Error::{
            AnotherMaster, Damaged, DeviceKey, DeviceMaster, KeyWrapsUnopened, Passphrase, Unlock,
        };
        // Each made anew for either unit, as the vault's error is no clone.
        type Made = fn() -> atomos_vault::Error;
        let damaged = || Damaged {
            what: "broken".to_owned(),
        };
        let unsealed = Some(Cause::Unsealed(String::new()));
        let each: [(Made, Option<Cause>); 7] = [
            (|| Unlock, unsealed.clone()),
            (|| DeviceMaster, unsealed),
            (|| AnotherMaster, Some(Cause::AnotherMaster)),
            // The image's passphrase, no key wrap opens: both causes said.
            (|| KeyWrapsUnopened, Some(Cause::KeyWrapsUnopened)),
            (|| DeviceKey, Some(Cause::Unwrapped(String::new()))),
            (|| Passphrase, Some(Cause::PassphraseRefused)),
            (damaged, Some(Cause::Unreadable(String::new()))),
        ];
        each.into_iter()
            .flat_map(|(error, cause)| {
                [
                    (Failure::Vault(error()), cause.clone()),
                    (Failure::Early(early::Unopened::Vault(error())), cause),
                ]
            })
            .collect()
    }

    /// Requirement: Q-499 and the coordinator's ruling of 2026-12-24 -- a
    /// vault that does not open is a cause the machine runs on without it,
    /// the machine's measured state one cause among them and the only one
    /// told apart; what failed once it was open, or in an image built
    /// wrong, ends the keyring. Technique: equivalence partitioning over
    /// every way opening fails, and the open vault. Oracle: Q-499's list
    /// and the ruling's, against the failures that are not about opening.
    #[test]
    fn what_keeps_the_vault_shut_is_a_cause_and_anything_else_a_failure() {
        let causes = every_failure();
        for (failure, cause) in causes {
            // What each says is said with what was found: the vault's
            // failure, or the TPM's as it stands.
            let said = atomos_error::said(&failure);
            let found = match &failure {
                Failure::Unsealed(unopened) => atomos_error::said(unopened),
                _ => said.clone(),
            };
            let cause = cause.map(|cause| match cause {
                Cause::Unreadable(_) => Cause::Unreadable(found.clone()),
                Cause::Unsealed(_) => Cause::Unsealed(found.clone()),
                Cause::Unwrapped(_) => Cause::Unwrapped(found.clone()),
                Cause::MeasuredStateChanged(_) => Cause::MeasuredStateChanged(found.clone()),
                other => other,
            });
            assert_eq!(failure.cause(), cause, "{said}");
        }
        // The cause is the open vault's, or it is the failure's.
        let (written, unlock) = written_with("right");
        let vault = Vault::open_with(&written, unlock).expect("opened");
        assert!(matches!(outcome(Ok((vault, 3))), Ok(Opening::Opened(_, 3))));
        assert!(matches!(
            outcome(Err(Failure::Unsealed(
                tpm_measured_elsewhere()().expect_err("shut")
            ))),
            Ok(Opening::Degraded(Cause::MeasuredStateChanged(_)))
        ));
        assert!(matches!(
            outcome(Err(Failure::Way("pin".to_owned()))),
            Err(Failure::Way(_))
        ));
    }

    /// Requirement: Q-499, M7.34 and the coordinator's ruling of
    /// 2026-12-24 -- where the vault did not open, the keyring stays up and
    /// answers whoever hands it something to keep with a typed "not opened"
    /// and the cause; it leaves its mark for the gate where the machine's
    /// measured state is the cause, and for no other. Technique: state
    /// transition into the degraded keyring, then its socket asked; a cause
    /// of each kind; and a socket or a mark it cannot make. Oracle: the
    /// keep protocol's `refused:`, the mark's presence, and the failure
    /// that ends the keyring.
    #[test]
    fn a_shut_vault_s_keyring_refuses_what_it_is_handed_and_marks_the_machine_s_cause_alone() {
        use atomos_keyring::keep;
        let at = directory();
        let (keeping, measured) = (at.path().join("keep"), at.path().join("measured"));
        let mut said = Recording::default();
        let status = degraded(&Cause::NoCredential, (&keeping, &measured), &mut said).expect("up");
        assert_eq!(said.said(), [KEYRING_VAULT_NOT_OPENED.name], "{said:?}");
        assert_eq!(said.entries[0].priority, Priority::Critical);
        assert!(
            status.contains(&Cause::NoCredential.to_string()),
            "{status}"
        );
        assert!(!measured.exists(), "no mark for a credential missing");
        let refused = keep::hand_over(&keeping, "ssh_host_key", b"made")
            .expect("answered")
            .expect_err("refused");
        assert!(
            refused.why.contains("not open at this start"),
            "{}",
            refused.why
        );
        let changed = Cause::MeasuredStateChanged("PCR 7".to_owned());
        let again = at.path().join("keep-again");
        degraded(&changed, (&again, &measured), &mut Recording::default()).expect("up");
        assert!(measured.is_file(), "the mark of the measured state");
        assert!(matches!(
            degraded(
                &Cause::NoCredential,
                (&at.path().join("absent/keep"), &measured),
                &mut Recording::default(),
            ),
            Err(Failure::Socket(..))
        ));
        assert!(matches!(
            degraded(
                &changed,
                (
                    &at.path().join("keep-third"),
                    &at.path().join("absent/measured")
                ),
                &mut Recording::default(),
            ),
            Err(Failure::Mark(..))
        ));
    }

    /// Verifies: REQ-VAULT-351. Technique: scenario -- the keyring held
    /// before the system bus is there, as where the TPM opens the vault
    /// before `sysinit.target`, the bus and NetworkManager coming after it.
    /// Oracle: `sd_notify(3)` -- `READY=1` on the unit's notify socket with
    /// no bus anywhere, then the status NetworkManager's taking of the
    /// keyring sets.
    #[test]
    fn the_keyring_is_ready_before_the_bus_its_agent_waits_for_is_there() {
        use atomos_keyring::networkmanager::Secrets;
        use atomos_namespace::{ReverseDomainName, Standard};
        use atomos_testkit::bus::{Bus, Service, answer};
        let at = directory();
        let table = at.path().join("secrets");
        std::fs::write(
            &table,
            "0f4e3c2a-1b2c-8d3e-9f40-aabbccddeeff\toffice\t802-11-wireless-security\tpsk\toffice-wlan\n",
        )
        .expect("the table beside the profiles");
        let socket = at.path().join("run/dbus/bus");
        let address = atomos_dbus::address::Address::of_socket(&socket).to_string();
        let notify = at.path().join("notify");
        let told = std::os::unix::net::UnixDatagram::bind(&notify).expect("a notify socket");
        let heard = || {
            let mut said = [0_u8; 512];
            let read =
                atomos_cryptography::tls::Uninterrupted::new(&told, Timeout::Answer.duration())
                    .received(|socket| socket.recv(&mut said))
                    .expect("told");
            String::from_utf8_lossy(&said[..read]).into_owned()
        };
        {
            let notify = notify.to_str().expect("a path of text").to_owned();
            std::thread::spawn(move || {
                let mut systemd = Systemd {
                    socket: Some(notify),
                    watchdog: None,
                };
                hold(
                    &Secrets::Shut(Cause::NoCredential),
                    &Mutex::new("The vault did not open".to_owned()),
                    (&table, &address),
                    &mut systemd,
                    &mut Recording::default(),
                )
            });
        }
        // Ready, with no bus there and its directory not made yet.
        assert_eq!(heard(), "READY=1\nSTATUS=The vault did not open");
        assert!(!socket.parent().expect("its directory").exists());
        // The bus comes after it, and NetworkManager on it: the agent,
        // waiting, connects and is taken.
        std::fs::create_dir_all(socket.parent().expect("its directory")).expect("made");
        let network_manager = "org.freedesktop.NetworkManager";
        let bus = Bus::at(
            &socket,
            atomos_testkit::bus::Configuration::system().owning(network_manager),
        );
        let _network_manager = Service::start(
            &bus,
            &[ReverseDomainName::standard(
                Standard::FreeDesktop,
                network_manager,
            )],
            |call| vec![answer(call, Vec::new())],
        );
        assert_eq!(
            heard(),
            "STATUS=The vault did not open; NetworkManager asks it for its networks' secrets"
        );
    }
}

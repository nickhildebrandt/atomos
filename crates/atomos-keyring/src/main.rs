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

use atomos_dbus::address::SYSTEM_BUS;
use atomos_journal::Priority;
use atomos_journal::notify::{Supervisor, Systemd};
use atomos_keyring::configuration::{self, Configuration};
use atomos_keyring::credentials::{self, TABLES};
use atomos_keyring::device_vault::{self, Kept, MARKS, Place};
use atomos_keyring::networkmanager::Secrets;
use atomos_keyring::periods::Periods;
use atomos_keyring::secrets::{self, TABLE};
use atomos_keyring::serving::Serving;
use atomos_keyring::state::{self, Cause, Gate, Held};
use atomos_keyring::{
    PROCESSES, VAULT, early, give, issue, keep, networkmanager, say, sealed, watch, wrapped,
};
use atomos_secret::SecretBox;
use atomos_vault::{UnlockKey, Vault};

/// What opens the vault's unlock key from its seal through the TPM: the
/// machine's TPM at the image's places, or a test's.
type FromTheTpm<'a> = &'a dyn Fn() -> Result<sealed::Opened, sealed::Unopened>;

/// What reads the wraps of the device's key a passphrase reaches, on each
/// ESP of the boot set: the machine's at the image's places, or a test's.
type Wrapped<'a> = &'a dyn Fn() -> wrapped::Kept;

/// What a person is asked, by the early unit or the keyring: the one
/// passphrase the vault's unlock key, and so the early key, come from.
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
    #[error("the vault at {} cannot be read", .0.display())]
    Unreadable(PathBuf, #[source] std::io::Error),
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
    /// The kernel made no timer for the watch over what the keyring
    /// issued.
    #[error("the watch over the certificates the keyring issues has no timer")]
    Watch(#[source] std::io::Error),
    /// The table of NetworkManager's secrets cannot be read.
    #[error("the table at {} cannot be read", .0.display())]
    Table(PathBuf, #[source] std::io::Error),
    /// Nor read as one.
    #[error(transparent)]
    Malformed(#[from] secrets::Malformed),
    /// It names an entry the vault does not hold, which the build checked.
    #[error(
        "the table at {table} names {entry}, which the vault does not hold",
        table = .0.display(),
        entry = .1
    )]
    NotHeld(PathBuf, String),
    /// The device vault did not open, or could not be made.
    #[error(transparent)]
    DeviceVault(#[from] device_vault::Failure),
    /// A table of credentials, or their directory, cannot be read.
    #[error("the tables at {} cannot be read", .0.display())]
    Tables(PathBuf, #[source] std::io::Error),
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
            Self::Unreadable(..)
            | Self::Credential(hypervisor::Missing::Unreadable(_))
            | Self::Vault(_)
            | Self::Early(early::Unopened::Vault(_)) => Cause::Unreadable(atomos_error::said(self)),
            Self::Way(_)
            | Self::Configuration(_)
            | Self::Watch(_)
            | Self::Table(..)
            | Self::Malformed(_)
            | Self::NotHeld(..)
            | Self::DeviceVault(_)
            | Self::Tables(..)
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

#[expect(
    clippy::disallowed_methods,
    reason = "its unit hands its standard error to the console as well, which only the stream reaches: a vault that does not open says why there (decision 0256 §1)"
)]
fn main() -> ExitCode {
    // Its unit hands its standard error to the console as well, which only
    // the stream reaches (decision 0256).
    let _ = atomos_journal::keep_the_stream();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    if let [command, entry, file] = arguments.as_slice()
        && command == "keep"
    {
        return hand_over(Path::new(keep::SOCKET), entry, Path::new(file));
    }
    if let [command] = arguments.as_slice()
        && command == "opened"
    {
        return opened(Path::new(give::SOCKET), Path::new(state::MEASURED));
    }
    // systemd as the unit names it: told through this one value alone.
    let mut systemd = Systemd::of_the_process();
    if let [command, way] = arguments.as_slice()
        && command == "early"
    {
        return early_at_boot(way, &mut systemd);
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
    let held = configured(Path::new(configuration::FILE)).and_then(|periods| {
        open(
            arguments.first().map(String::as_str),
            (Path::new(VAULT), &ways),
            Path::new(ask::QUESTIONS),
            &mut systemd,
        )
        .and_then(|opening| match opening {
            Opening::Opened(vault, entries) => {
                // Where it stops, its sockets stop first, as it is let go.
                answer(vault, entries, periods, kept_in.as_deref()).and_then(|serving| {
                    hold(
                        &Secrets::Open(Arc::clone(&serving.vault)),
                        &serving.open,
                        answering,
                        &mut systemd,
                    )
                })
            }
            Opening::Degraded(cause) => degraded(
                &cause,
                (Path::new(keep::SOCKET), Path::new(state::MEASURED)),
            )
            .and_then(|status| hold(&Secrets::Shut(cause), &status, answering, &mut systemd)),
        })
    });
    let Err(failure) = held;
    // To the console as well as the journal, as the unit sets it up: the
    // journal has it as critical; and what needs the vault does not start.
    say!(Priority::Critical, "{}", atomos_error::said(&failure));
    ExitCode::FAILURE
}

/// What `atomos-vault-opened.service` runs: what the vault's gate finds at
/// `give`, the keyring's socket that gives secrets, and `measured`, its mark
/// of the machine's measured state ([`state::gate`]) -- success where the
/// vault is open, the status declared the unit's success where the
/// machine's measured state keeps it shut, and failure otherwise; what
/// needs a secret starts in the first case alone.
fn opened(give: &Path, measured: &Path) -> ExitCode {
    match state::gate(give, measured) {
        Gate::Open => {
            say!(
                Priority::Info,
                "the vault is open: what needs a secret of it starts"
            );
            ExitCode::SUCCESS
        }
        Gate::MeasuredStateChanged => {
            say!(
                Priority::Notice,
                "the vault is shut at this start because this machine's Secure Boot state is not \
                 the one it was sealed in -- the keyring says how it changed --, so nothing that \
                 needs a secret of it starts; and nothing failed"
            );
            ExitCode::from(state::MEASURED_STATE_CHANGED)
        }
        Gate::Shut => {
            say!(
                Priority::Notice,
                "the vault is not open at this start -- the keyring gives no secret at {} -- so \
                 nothing that needs a secret of it starts: the keyring says why",
                give.display()
            );
            ExitCode::FAILURE
        }
    }
}

/// Hands `file` to the keyring at `socket` to keep as `entry`, and takes it
/// -- and its public half beside it, where there is one -- from where it was
/// once it is kept: what a unit that makes something the vault keeps runs.
fn hand_over(socket: &Path, entry: &str, file: &Path) -> ExitCode {
    let secret = match std::fs::read(file) {
        Ok(secret) => atomos_secret::Bytes::from(secret),
        Err(error) => {
            say!(
                Priority::Error,
                "{} cannot be read: {}",
                file.display(),
                atomos_error::said(&error)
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
                    say!(
                        Priority::Error,
                        "{entry} was kept, and {} could not be taken away: {}",
                        taken.display(),
                        atomos_error::said(&error)
                    );
                    return ExitCode::FAILURE;
                }
            }
            say!(
                Priority::Info,
                "{entry} is kept, and taken from {}",
                file.display()
            );
            ExitCode::SUCCESS
        }
        Ok(Err(error)) => {
            say!(
                Priority::Error,
                "{entry} was not kept: {}",
                atomos_error::said(&error)
            );
            ExitCode::FAILURE
        }
        Err(error) => {
            say!(
                Priority::Error,
                "the keyring at {} did not answer: {}",
                socket.display(),
                atomos_error::said(&error)
            );
            ExitCode::FAILURE
        }
    }
}

/// The periods the keyring's configuration at `file` says it keeps (Q-266),
/// said in the journal: read once, before the vault opens, and handed to
/// what issues and to the watch.
fn configured(file: &Path) -> Result<Periods, Failure> {
    let periods = Configuration::at(file)?.periods;
    atomos_keyring::say_periods(periods);
    Ok(periods)
}

/// Opens the vault written at `vault` the way `way` names, by what `ways`
/// finds -- and, asked, by what a person answers through the password
/// agents' `questions`: the vault, and how many entries it holds -- or why
/// it did not open.
fn open(
    way: Option<&str>,
    (vault, ways): (&Path, &Ways<'_>),
    questions: &Path,
    systemd: &mut dyn Supervisor,
) -> Result<Opening, Failure> {
    let systemd = std::cell::RefCell::new(systemd);
    let status = |status: &str| systemd.borrow_mut().tell(&format!("STATUS={status}"));
    let opened = std::fs::read_to_string(vault)
        .map_err(|error| Failure::Unreadable(vault.to_owned(), error))
        .and_then(|written| {
            let vault = opened_by(way, &written, ways, || asked(questions), &status)?;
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
/// What its status says now, which [`hold`] says ready with.
fn degraded(cause: &Cause, (keeping, measured): (&Path, &Path)) -> Result<String, Failure> {
    say!(Priority::Critical, "{}", state::alarm(Held::Vault, cause));
    if cause.is_measured_state_changed() {
        std::fs::write(measured, b"").map_err(|error| Failure::Mark(measured.to_owned(), error))?;
    }
    let keeping =
        UnixListener::bind(keeping).map_err(|error| Failure::Socket(keeping.to_owned(), error))?;
    let status = format!(
        "The vault did not open at this start: {cause}; the machine runs without its secrets"
    );
    let why = cause.to_string();
    std::thread::spawn(move || keep::refuse(keeping, why));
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
) -> Result<Vault, Failure> {
    Ok(match way {
        Some("hypervisor") => {
            let kept = from_the_wraps(ways.wrapped);
            // Where the early unit reached the device's key with the
            // credential already, the start derives it once.
            let instead = "opened with the hypervisor's credential instead";
            if let Some(vault) =
                by_the_handed(written, early::fetch(ways.early), &kept, status, instead)?
            {
                vault
            } else {
                status("Opening the vault with the hypervisor's credential");
                let passphrase = hypervisor::passphrase(ways.credentials)?;
                on_this_device_by_passphrase(written, &passphrase, &kept)?
            }
        }
        Some("passphrase") => {
            status("Asking for the vault's passphrase");
            let kept = from_the_wraps(ways.wrapped);
            by_passphrase(written, (early::fetch(ways.early), &kept), next, status)?
        }
        Some("tpm") => {
            status("Opening the vault with the unlock key its TPM keeps");
            by_the_tpm(written, ways.tpm)?
        }
        other => return Err(Failure::Way(other.unwrap_or_default().to_owned())),
    })
}

/// The wraps of the device's key `wrapped` reads on the boot set, each
/// place that keeps none whole said at the warning level.
fn from_the_wraps(wrapped: Wrapped<'_>) -> wrapped::Kept {
    let kept = wrapped();
    for (place, lack) in &kept.lacking {
        say!(
            Priority::Warning,
            "{} lacks the device's key wrap or master wrap, which the boot set keeps on each of \
             its ESPs: {lack}",
            place.display()
        );
    }
    kept
}

/// The vault `written`, opened on this device with the device's own key
/// that `passphrase` reaches in what the boot set `kept`
/// (D-20261224-0120) -- the key's fingerprint said, as the TPM's way says
/// it.
fn on_this_device_by_passphrase(
    written: &str,
    passphrase: &SecretBox<str>,
    kept: &wrapped::Kept,
) -> Result<Vault, atomos_vault::Error> {
    let (vault, at) = Vault::open_on_device_by_passphrase(written, passphrase, &kept.wraps)?;
    said_opened(&vault, kept.places.get(at))?;
    Ok(vault)
}

/// `vault`, opened with the device's own key from the wraps at `place`,
/// said with the key's fingerprint.
fn said_opened(vault: &Vault, place: Option<&PathBuf>) -> Result<(), atomos_vault::Error> {
    let fingerprint = vault.unlock_key().fingerprint()?;
    if let Some(place) = place {
        say!(
            Priority::Info,
            "the device's key is opened from its wraps at {}",
            place.display()
        );
    }
    say!(Priority::Info, "{}{fingerprint}", sealed::DEVICE_KEY);
    Ok(())
}

/// The unlock key `tpm` opens from the vault's seal, each place of the
/// boot set that keeps no seal said at the warning level -- nothing else
/// opens a vault the TPM opens (Q-484).
fn from_the_tpm(tpm: FromTheTpm<'_>) -> Result<sealed::Opened, Failure> {
    let opened = tpm().map_err(Failure::Unsealed)?;
    for (place, lack) in &opened.lacking {
        say!(
            Priority::Warning,
            "{} lacks the vault's seal, which the boot set keeps on each of its ESPs: {lack}",
            place.display()
        );
    }
    say!(
        Priority::Info,
        "the vault's unlock key is opened by the TPM from {}",
        opened.from.display()
    );
    Ok(opened)
}

/// The vault `written`, opened on this device with what `tpm` opened: the
/// device's own unlock key, and the vault's master key wrapped under it
/// beside the seal (D-20261224-0120) -- the key's fingerprint said, which
/// names this installation and nothing of the key.
fn on_this_device(written: &str, tpm: FromTheTpm<'_>) -> Result<Vault, Failure> {
    let opened = from_the_tpm(tpm)?;
    let fingerprint = opened.unlock.fingerprint()?;
    let vault = Vault::open_on_device(written, &opened.master, opened.unlock)?;
    say!(Priority::Info, "{}{fingerprint}", sealed::DEVICE_KEY);
    Ok(vault)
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
/// with the unlock key `tpm` opens from its seal, by this process, in the
/// moment, as it is -- nothing derived from a passphrase, no cost read.
/// Nothing else opens it: the vault's passphrase is never asked for on the
/// machine (Q-484), and a vault the TPM no longer opens is recovered through
/// atomos Setup (M8.24).
fn by_the_tpm(written: &str, tpm: FromTheTpm<'_>) -> Result<Vault, Failure> {
    on_this_device(written, tpm)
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
) -> Result<Vault, Failure> {
    if let Some(vault) = by_the_handed(written, handed, kept, status, "asked again")? {
        return Ok(vault);
    }
    loop {
        let passphrase = next().map_err(Failure::Asking)?.ok_or(Failure::Withdrawn)?;
        status("Opening the vault");
        match on_this_device_by_passphrase(written, &passphrase, kept) {
            Ok(vault) => return Ok(vault),
            Err(atomos_vault::Error::Passphrase) => say!(
                Priority::Warning,
                "that passphrase does not open the vault; asked again"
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
/// person asked. A vault that cannot be read is no reason to try another
/// key.
fn by_the_handed(
    written: &str,
    handed: Option<UnlockKey>,
    kept: &wrapped::Kept,
    status: &dyn Fn(&str),
    instead: &str,
) -> Result<Option<Vault>, Failure> {
    let Some(unlock) = handed else {
        return Ok(None);
    };
    status("Opening the vault with the device's key the early unit reached");
    let Some((master, place)) = kept.master_for(&unlock) else {
        say!(
            Priority::Warning,
            "the device's key the early unit reached opens no master wrap of the boot set; \
             {instead}"
        );
        return Ok(None);
    };
    let vault = Vault::open_on_device(written, master, unlock)?;
    said_opened(&vault, Some(place))?;
    Ok(Some(vault))
}

/// The early unit as systemd starts it: the hypervisor's credential where
/// systemd put it, the socket the units it gives to connect to, and
/// [`early::PATIENCE`] from now.
fn early_at_boot(way: &str, systemd: &mut dyn Supervisor) -> ExitCode {
    let credentials = atomos_secret::credential::directory();
    let until = std::time::Instant::now() + early::PATIENCE;
    early_unlocked(
        (way, Path::new(VAULT)),
        (&sealed::on_this_machine, &wrapped::on_this_machine),
        systemd,
        credentials.as_deref(),
        (Path::new(early::SOCKET), until),
    )
}

/// The early unit (Q-399): opens the vault carried at `carried` the way
/// `way` names -- the device's key `tpm` opens, or the one the
/// hypervisor's credential in `credentials` or a person asked reaches in
/// the wraps `wrapped` reads -- derives the early key from the device's key
/// that opened it, gives it, and that key where a passphrase reached it,
/// each once at `socket`, and ends, by `until`
/// at the latest; or says why not -- the alarm where the key did not open
/// (Q-499) -- and ends without giving it: what waits for it does not start,
/// and nothing else stops. With the status declared its success where the
/// machine's measured state changed, and failed for every other cause.
fn early_unlocked(
    (way, carried): (&str, &Path),
    (tpm, wrapped): (FromTheTpm<'_>, Wrapped<'_>),
    systemd: &mut dyn Supervisor,
    credentials: Option<&Path>,
    (socket, until): (&Path, std::time::Instant),
) -> ExitCode {
    let given = match early_giving((way, carried), (credentials, tpm, wrapped), || {
        asked(Path::new(ask::QUESTIONS))
    }) {
        Ok(giving) => early_given(giving, socket, systemd, until),
        Err(failure) => match failure.cause() {
            Some(cause) => {
                say!(
                    Priority::Critical,
                    "{}",
                    state::alarm(Held::EarlyKey, &cause)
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
            say!(Priority::Critical, "{}", atomos_error::said(&failure));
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
) -> Result<early::Giving, Failure> {
    let written = || {
        std::fs::read_to_string(carried)
            .map_err(|error| Failure::Unreadable(carried.to_owned(), error))
    };
    let vault = match way {
        // Opened by the TPM here, by this unit itself, as the keyring opens
        // it.
        "tpm" => {
            let opened = from_the_tpm(tpm)?;
            Vault::open_on_device(&written()?, &opened.master, opened.unlock)
                .map_err(early::Unopened::Vault)?
        }
        // Handed over once, and never asked again: a credential that does
        // not open it leaves the key shut (Q-499).
        "hypervisor" => {
            let passphrase = hypervisor::passphrase(credentials)?;
            on_this_device_by_passphrase(&written()?, &passphrase, &from_the_wraps(wrapped))
                .map_err(early::Unopened::Vault)?
        }
        "passphrase" => {
            let kept = from_the_wraps(wrapped);
            let (vault, at) = early::opened(&written()?, &kept, next)?;
            said_opened(&vault, kept.places.get(at)).map_err(early::Unopened::Vault)?;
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
) -> Result<(), Failure> {
    let listener =
        UnixListener::bind(socket).map_err(|error| Failure::Socket(socket.to_owned(), error))?;
    systemd.tell("READY=1\nSTATUS=The early key is open, and given to the unit that loads it");
    early::serve(&listener, giving, until).map_err(Failure::Giving)
}

/// The keyring answering for its vault: its sockets that give and keep,
/// each stopped, and waited for, when this is let go.
struct Answering {
    /// The vault it answers for.
    vault: Arc<Vault>,
    /// What the keyring's status says.
    open: String,
    /// The socket that gives.
    _giving: Serving,
    /// The socket that keeps.
    _keeping: Serving,
}

/// Opens the device vault in `kept_in` -- or in memory, where
/// there is none -- and makes the sockets that give and keep its entries:
/// what answers, the vault and what the keyring's status says now among
/// it, which [`hold`] says ready with. What it issues lasts, and is
/// watched, as `periods` say.
fn answer(
    vault: Vault,
    entries: usize,
    periods: Periods,
    kept_in: Option<&Path>,
) -> Result<Answering, Failure> {
    let place = place(kept_in, on_a_pool);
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
    for (priority, line) in opened.into_iter().chain(said) {
        say!(priority, "{line}");
    }
    let watching = issued.watched();
    let vault = Arc::new(vault);
    let kept = Arc::new(Mutex::new(kept));
    let giving = UnixListener::bind(give::SOCKET)
        .map_err(|error| Failure::Socket(PathBuf::from(give::SOCKET), error))?;
    let keeping = UnixListener::bind(keep::SOCKET)
        .map_err(|error| Failure::Socket(PathBuf::from(keep::SOCKET), error))?;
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
    // Its timers made before it serves, as everything it starts on: a
    // keyring that could not keep watch does not start.
    if watching {
        let watch = watch::Watch::new(table.clone(), Arc::clone(&vault), issued, periods, None)
            .kept_in(Arc::clone(&kept));
        watch::begun(watch).map_err(|errno| Failure::Watch(errno.into()))?;
    }
    let keeper = keep::Keeper {
        table,
        vault: Arc::clone(&vault),
        kept,
        processes: PathBuf::from(PROCESSES),
    };
    Ok(Answering {
        vault,
        _giving: Serving::on(giving, move |listener, stop| {
            give::serve(listener, &giver, stop);
        }),
        _keeping: Serving::on(keeping, move |listener, stop| {
            keep::serve(listener, &keeper, stop);
        }),
        open,
    })
}

/// Where the device vault is kept: in `kept_in`, where that is on a pool
/// as `pooled` finds, else in memory.
fn place(kept_in: Option<&Path>, pooled: impl Fn(&Path) -> bool) -> Place {
    match kept_in {
        // A machine with no pool keeps nothing, as it is meant to (Q-114).
        None => Place::Memory,
        Some(directory) if pooled(directory) => Place::File(directory.join(device_vault::FILE)),
        Some(directory) => {
            say!(
                Priority::Warning,
                "the device vault's pool is not mounted at {}: what this machine keeps -- its SSH \
                 host key -- is kept in memory, and is gone when it stops",
                directory.display()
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
    let unread = |error| Failure::Tables(directory.to_owned(), error);
    let mut files: Vec<PathBuf> = match std::fs::read_dir(directory) {
        Ok(files) => files
            .map(|file| file.map(|file| file.path()))
            .collect::<Result<_, _>>()
            .map_err(unread)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(unread(error)),
    };
    files.sort();
    for file in files {
        let text =
            std::fs::read_to_string(&file).map_err(|error| Failure::Tables(file.clone(), error))?;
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
/// answers on.
fn hold(
    secrets: &Secrets,
    open: &str,
    (table, bus): (&Path, &str),
    systemd: &mut dyn Supervisor,
) -> Result<Infallible, Failure> {
    systemd.tell(&format!("READY=1\nSTATUS={open}"));
    let table = match secrets {
        Secrets::Open(vault) => secrets_held(table, vault)?,
        Secrets::Shut(_) => secrets_table(table)?,
    };
    if !table.is_empty() {
        networkmanager::agent(
            Some(bus),
            secrets.clone(),
            table,
            open,
            systemd,
            &mut |priority, line: &str| atomos_keyring::say(priority, line),
        );
    }
    loop {
        std::thread::park();
    }
}

/// The table of NetworkManager's secrets at `path`: an empty one where
/// there is no table.
fn secrets_table(path: &Path) -> Result<secrets::Table, Failure> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(secrets::read(&text)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(secrets::Table::new()),
        Err(error) => Err(Failure::Table(path.to_owned(), error)),
    }
}

/// The table of NetworkManager's secrets at `path`, every entry it names one
/// `vault` holds: an empty one where there is no table.
fn secrets_held(path: &Path, vault: &Vault) -> Result<secrets::Table, Failure> {
    let table = secrets_table(path)?;
    if let Some(missing) = table
        .values()
        .find(|secret| vault.get(&secret.entry).is_err())
    {
        return Err(Failure::NotHeld(path.to_owned(), missing.entry.clone()));
    }
    Ok(table)
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::sync::Mutex;

    use atomos_cryptography::password::Cost;
    use atomos_keyring::device_vault::{self, Place};
    use atomos_keyring::early;
    use atomos_keyring::state::Cause;
    use atomos_secret::{SecretBox, SecretString};
    use atomos_testkit::timeout::Timeout;
    use atomos_vault::{EarlyKey, UnlockKey, Vault};

    use super::{
        ASKED, Configuration, Failure, Opening, Periods, Systemd, Ways, asked, by_passphrase,
        by_the_handed, configured, degraded, early_at_boot, early_given, early_giving,
        early_unlocked, hand_over, hold, on_a_pool, open, opened, opened_by, outcome, place,
        tables,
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

    /// Verifies: REQ-VAULT-253. Technique: partition. Oracle: specification.
    #[test]
    fn a_kept_file_and_its_public_half_are_taken_from_where_they_were() {
        let at = directory();
        let socket = at.path().join("keep");
        let answered = keyring(&socket, "kept\n");
        let (file, public) = made(at.path());
        assert_eq!(hand_over(&socket, "ssh_host_key", &file), ExitCode::SUCCESS);
        assert_eq!(answered.join().expect("answered"), b"ssh_host_key\nprivate");
        assert!(!file.exists() && !public.exists());
    }

    /// Verifies: REQ-VAULT-253. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_kept_file_that_cannot_be_taken_away_fails_the_hand_over() {
        let at = directory();
        let socket = at.path().join("keep");
        let answered = keyring(&socket, "kept\n");
        let made_in = at.path().join("made");
        std::fs::create_dir(&made_in).expect("its directory");
        let (file, public) = made(&made_in);
        atomos_testkit::mode::set(&made_in, 0o500).expect("read-only");
        assert_eq!(hand_over(&socket, "ssh_host_key", &file), ExitCode::FAILURE);
        assert_eq!(answered.join().expect("answered"), b"ssh_host_key\nprivate");
        assert!(file.exists() && public.exists(), "nothing was taken away");
        atomos_testkit::mode::set(&made_in, 0o700).expect("its own again, to be removed");
    }

    #[test]
    fn a_refused_file_stays_and_the_hand_over_fails() {
        let at = directory();
        let socket = at.path().join("keep");
        let answered = keyring(&socket, "refused: no unit keeps it\n");
        let (file, public) = made(at.path());
        assert_eq!(hand_over(&socket, "ssh_host_key", &file), ExitCode::FAILURE);
        answered.join().expect("answered");
        assert!(file.exists() && public.exists());
    }

    #[test]
    fn nothing_is_handed_over_from_a_file_that_is_not_there_or_to_a_keyring_that_is_not() {
        let at = directory();
        let socket = at.path().join("keep");
        let absent = at.path().join("absent");
        assert_eq!(
            hand_over(&socket, "ssh_host_key", &absent),
            ExitCode::FAILURE
        );
        let (file, _) = made(at.path());
        assert_eq!(hand_over(&socket, "ssh_host_key", &file), ExitCode::FAILURE);
        assert!(file.exists());
    }

    /// Verifies: REQ-VAULT-58. Technique: decision-table. Oracle: specification.
    #[test]
    fn the_device_vault_is_kept_on_its_pool_and_in_memory_without_one() {
        let at = Path::new("/var/lib/atomos-keyring/vault");
        assert_eq!(place(None, |_| true), Place::Memory);
        assert_eq!(
            place(Some(at), |_| true),
            Place::File(at.join(device_vault::FILE))
        );
        assert_eq!(place(Some(at), |_| false), Place::Memory);
    }

    /// Verifies: REQ-VAULT-67, REQ-VAULT-74. Technique: partition, fault-injection.
    /// Oracle: specification.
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
        let directory_in = at.path().join("40-directory");
        assert!(matches!(
            tables(at.path()),
            Err(Failure::Tables(unread, _)) if unread == directory_in
        ));
        // Where the tables' place is no directory, but a table: refused,
        // naming it.
        let file = at.path().join("20-wifi");
        assert!(matches!(
            tables(&file),
            Err(Failure::Tables(unread, _)) if unread == file
        ));
    }

    #[test]
    fn a_directory_is_on_a_pool_only_where_it_is_a_zfs_dataset() {
        // Decision 0054, partition by the file system statfs(2) says: the
        // kernel's processes are on procfs, never ZFS; a directory that is
        // not there is on nothing.
        assert!(!on_a_pool(Path::new("/proc")));
        assert!(!on_a_pool(&directory().path().join("absent")));
    }

    #[test]
    fn the_periods_are_those_the_configuration_says_and_a_configuration_not_its_stops_the_start() {
        // Q-266: the periods are the configuration's to say, read once
        // before the vault opens. Technique: state of the file -- none,
        // short, refused. Oracle: the configuration's format.
        let at = directory();
        let file = at.path().join("keyring.yaml");
        assert_eq!(configured(&file).expect("none"), Periods::Shipped);
        let short = Configuration {
            periods: Periods::Short,
        };
        std::fs::write(&file, short.written()).expect("written");
        assert_eq!(configured(&file).expect("short"), Periods::Short);
        std::fs::write(&file, "periods: shorter\n").expect("written");
        assert!(matches!(
            configured(&file),
            Err(Failure::Configuration(
                atomos_keyring::configuration::Error::Unread(..)
            ))
        ));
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
        let vault = Vault::create(&phrase("right"), Cost::FLOOR).expect("a vault");
        let place = PathBuf::from("/efi/loader/credentials/vault.tpm");
        super::said_opened(&vault, Some(&place)).expect("said");
        super::said_opened(&vault, None).expect("said");
    }

    /// Verifies: REQ-VAULT-346. Technique: state transition. Oracle:
    /// D-20261224-0120. The device's key the early unit reached opens the
    /// vault with nothing asked; another key is passed over for the
    /// passphrase, asked until it is the image's; the image's passphrase
    /// beside no wrap of the device is not asked again.
    #[test]
    fn the_vault_opens_with_the_device_s_key_the_early_unit_reached_or_asks() {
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
        // The image's passphrase, and no wrap of this device's: not whole,
        // and not asked again.
        let none = atomos_keyring::wrapped::Kept::default();
        assert!(matches!(
            by_passphrase(
                &written,
                (None, &none),
                answers(&["right", "never"]),
                &status
            ),
            Err(Failure::Vault(atomos_vault::Error::DeviceKey))
        ));
        // Asking given up, or failing; and a file that is no vault.
        assert!(matches!(
            by_passphrase(&written, (None, &kept), answers(&[]), &status),
            Err(Failure::Withdrawn)
        ));
        assert!(matches!(
            by_passphrase(
                &written,
                (None, &kept),
                || Err(std::io::Error::other("no agent")),
                &status
            ),
            Err(Failure::Asking(_))
        ));
        for handed in [Some(again()), None] {
            assert!(matches!(
                by_passphrase("not a vault", (handed, &kept), answers(&["right"]), &status),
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
        )
        .expect("opened");
        let none = tpm_opening(None);
        let refused = opened_by(
            Some("tpm"),
            &written,
            &ways(&none),
            || panic!("asked"),
            &status,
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
                &status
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
                &status
            ),
            Err(Failure::Vault(atomos_vault::Error::AnotherMaster))
        ));
    }

    #[test]
    fn a_handed_unlock_key_opens_its_vault_or_is_passed_over_and_no_vault_is_refused() {
        // Partition of what the early unit handed the keyring: nothing, the
        // device's key, which opens the master wrap beside its key wrap,
        // another key -- the image's among them, passed over for the way's
        // own means -- and the device's key beside a file that is no
        // vault, which no other key would open either.
        let (written, unlock) = written_with("right");
        let (device, kept) = by_passphrase_installed(&written, &unlock, 5);
        let again = || UnlockKey::unsealed(&bytes(&device)).expect("32 bytes");
        let status = |_: &str| {};
        let instead = "tried another way";
        assert!(
            by_the_handed(&written, None, &kept, &status, instead)
                .expect("nothing handed")
                .is_none()
        );
        let opened = by_the_handed(&written, Some(again()), &kept, &status, instead)
            .expect("opened")
            .expect("a vault");
        assert_eq!(bytes(opened.unlock_key()), bytes(&device));
        let (_, another) = written_with("another");
        for other in [another, unlock] {
            assert!(
                by_the_handed(&written, Some(other), &kept, &status, instead)
                    .expect("passed over")
                    .is_none()
            );
        }
        assert!(matches!(
            by_the_handed("not a vault", Some(again()), &kept, &status, instead),
            Err(Failure::Vault(_))
        ));
    }

    /// Verifies: REQ-VAULT-81. Technique: partition. Oracle: specification.
    #[test]
    fn the_vault_opens_by_the_one_way_its_unit_names() {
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
            let opened = opened_by(Some(way), &written, &ways, answered, &status).expect("opened");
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
        opened_by(Some("hypervisor"), &written, &handed, answers(&[]), &status).expect("opened");
        served.join().expect("served");
        assert!(matches!(
            opened_by(Some("hypervisor"), &written, &handed, answers(&[]), &status),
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
        opened_by(Some("hypervisor"), &written, &both, answers(&[]), &status)
            .expect("opened by the credential");
        served.join().expect("served");
        for way in [Some("pin"), None] {
            assert!(matches!(
                opened_by(way, &written, &ways, answers(&[]), &status),
                Err(Failure::Way(_))
            ));
        }
        assert!(matches!(
            opened_by(
                Some("hypervisor"),
                "not a vault",
                &ways,
                answers(&[]),
                &status
            ),
            Err(Failure::Vault(_))
        ));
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
            &nowhere,
            &mut Systemd::default(),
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
                &nowhere,
                &mut Systemd::default()
            ),
            Ok(Opening::Degraded(Cause::Unsealed(_)))
        ));
        assert!(matches!(
            open(
                Some("hypervisor"),
                (&nowhere, &ways),
                &nowhere,
                &mut Systemd::default()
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
                &nowhere,
                &mut Systemd::default()
            ),
            Ok(Opening::Degraded(Cause::Unwrapped(_)))
        ));
        assert!(matches!(
            open(
                Some("pin"),
                (&vault, &ways),
                &nowhere,
                &mut Systemd::default()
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
    }

    /// Verifies: REQ-VAULT-346. Technique: partition over what fails.
    /// Oracle: specification. Where the vault does not open, the early unit
    /// derives nothing: the image's passphrase beside no wrap of the
    /// device's, a credential that does not open it or none, nobody asked,
    /// the TPM opening nothing or another key, a way it does not know and
    /// no vault carried -- each said as itself, nobody asked again.
    #[test]
    fn the_early_unit_derives_nothing_where_the_vault_does_not_open() {
        let at = directory();
        let (written, unlock) = written_with("right");
        let vault = at.path().join("vault");
        std::fs::write(&vault, &written).expect("written");
        let credentials = at.path().join("credentials");
        std::fs::create_dir(&credentials).expect("made");
        std::fs::write(credentials.join("atomos.vault"), "right\n").expect("written");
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
                    answered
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
                answers(&["right"])
            ),
            Err(Failure::Early(early::Unopened::Vault(
                atomos_vault::Error::Passphrase
            )))
        ));
        assert!(matches!(
            early_giving(
                ("hypervisor", &vault),
                (None, &none, &wrapped),
                answers(&[])
            ),
            Err(Failure::Credential(_))
        ));
        assert!(matches!(
            early_giving(
                ("passphrase", &vault),
                (None, &none, &wrapped),
                answers(&[])
            ),
            Err(Failure::Early(early::Unopened::Withdrawn))
        ));
        // The TPM's: opened by this unit itself, as the keyring opens it;
        // where it opens nothing, nobody is asked (decision 0258, Q-484);
        // another key derives nothing.
        assert!(matches!(
            early_giving(("tpm", &vault), (None, &none, &wrapped), || panic!("asked")),
            Err(Failure::Unsealed(_))
        ));
        let other = tpm_opening(Some((
            vec![1; atomos_vault::UNLOCK_KEY],
            installed(&written, &unlock).1,
        )));
        assert!(matches!(
            early_giving(("tpm", &vault), (None, &other, &wrapped), answers(&[])),
            Err(Failure::Early(early::Unopened::Vault(
                atomos_vault::Error::DeviceMaster
            )))
        ));
        // A way it does not know, and no vault carried.
        assert!(matches!(
            early_giving(("pin", &vault), (None, &none, &wrapped), answers(&[])),
            Err(Failure::Way(way)) if way == "pin"
        ));
        assert!(matches!(
            early_giving(
                ("passphrase", &at.path().join("absent")),
                (None, &none, &wrapped),
                answers(&["right"])
            ),
            Err(Failure::Unreadable(..))
        ));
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

    /// Verifies: REQ-VAULT-109, REQ-VAULT-104. Technique: partition, fault-injection.
    /// Oracle: specification.
    #[test]
    fn the_early_unit_ends_once_its_time_is_up_and_fails_where_the_key_does_not_open() {
        let at = directory();
        let (written, unlock) = written_with("right");
        let vault = at.path().join("vault");
        std::fs::write(&vault, &written).expect("written");
        let credentials = at.path().join("credentials");
        std::fs::create_dir(&credentials).expect("made");
        std::fs::write(credentials.join("atomos.vault"), "right").expect("written");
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
                Some(&credentials),
                (&socket, now)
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
                None,
                (&socket, now)
            ),
            ExitCode::SUCCESS
        );
        assert_eq!(
            early_unlocked(
                ("tpm", &vault),
                (&none, &wrapped),
                &mut Systemd::default(),
                None,
                (&at.path().join("give-unread"), now)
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
                None,
                (&socket, now)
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
                Some(&credentials),
                (&at.path().join("give-pin"), now)
            ),
            ExitCode::FAILURE
        );
        // As systemd starts it: a way it does not know fails before any
        // socket is made.
        assert_eq!(
            early_at_boot("pin", &mut Systemd::default()),
            ExitCode::FAILURE
        );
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
        // listen(2) is refused (measurement 0170,
        // docs/measurements/0170-the-third-flake-round.md).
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
                early_given(giving, &socket, &mut systemd, until)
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
        let credential = |name: &str| {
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
                &atomos_syscall::net::SocketAddrUnix::new(&*socket).expect("a path"),
            )
            .expect("connected");
            let mut given = Vec::new();
            std::os::unix::net::UnixStream::from(end)
                .read_to_end(&mut given)
                .expect("read");
            given
        };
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
        // Both given, it ends.
        served.join().expect("served").expect("given");
        assert!(early::fetch(&socket).is_none());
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
                until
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
        assert_eq!(opened(&give, &measured), ExitCode::FAILURE);
        std::fs::write(&measured, b"").expect("the mark");
        assert_eq!(
            opened(&give, &measured),
            ExitCode::from(atomos_keyring::state::MEASURED_STATE_CHANGED)
        );
        let _giving = UnixListener::bind(&give).expect("bound");
        assert_eq!(opened(&give, &measured), ExitCode::SUCCESS);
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
            (Failure::Unreadable(PathBuf::from("/vault"), io()), unread()),
            (Failure::Way("pin".to_owned()), None),
            (Failure::Watch(io()), None),
            (Failure::Table(PathBuf::from("/table"), io()), None),
            (
                Failure::NotHeld(PathBuf::from("/table"), "isp".to_owned()),
                None,
            ),
            (Failure::Tables(PathBuf::from("/tables"), io()), None),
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
        let status = degraded(&Cause::NoCredential, (&keeping, &measured)).expect("up");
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
        degraded(&changed, (&again, &measured)).expect("up");
        assert!(measured.is_file(), "the mark of the measured state");
        assert!(matches!(
            degraded(
                &Cause::NoCredential,
                (&at.path().join("absent/keep"), &measured)
            ),
            Err(Failure::Socket(..))
        ));
        assert!(matches!(
            degraded(
                &changed,
                (
                    &at.path().join("keep-third"),
                    &at.path().join("absent/measured")
                )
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
                    "The vault did not open",
                    (&table, &address),
                    &mut systemd,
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

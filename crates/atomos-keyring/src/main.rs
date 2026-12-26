// SPDX-License-Identifier: Apache-2.0

//! The keyring: the one process on a running machine that holds its vault open
//! (Q-115).
//!
//! It starts early, before anything that needs a secret, opens the vault the
//! image carries the way the configuration says -- the passphrase its TPM
//! keeps, which a unit of its own opened before `sysinit.target` (decision
//! 0258), a passphrase asked through systemd's password agents, or the
//! credential a virtual machine's hypervisor passes (Q-123) -- and tells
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
//! Where a unit is given a server's certificate of the internal CA, it
//! issues it from the machine's issuing intermediate, and watches both for
//! as long as it runs: the intermediate's end said loudly from a month
//! before (Q-485), the certificate issued again before it ends.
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
use atomos_journal::Priority;
use atomos_journal::notify::{Supervisor, Systemd};
use atomos_keyring::configuration::{self, Configuration};
use atomos_keyring::credentials::{self, TABLES};
use atomos_keyring::device_vault::{self, Kept, MARKS, Place};
use atomos_keyring::periods::Periods;
use atomos_keyring::secrets::{self, TABLE};
use atomos_keyring::serving::Serving;
use atomos_keyring::{
    PROCESSES, VAULT, early, give, issue, keep, networkmanager, say, sealed, watch,
};
use atomos_secret::SecretBox;
use atomos_vault::Vault;

/// Where the answer to a question for the passphrase comes to: the keyring's
/// runtime directory, which only root may enter -- and its sockets.
const PRIVATE: &str = "/run/atomos-keyring";

/// Where the early unit answers a question for the passphrase: its runtime
/// directory, which only root may enter.
const EARLY_PRIVATE: &str = "/run/atomos-early";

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
    #[error("the vault at {} cannot be read", .0.display())]
    Unreadable(PathBuf, #[source] std::io::Error),
    /// The hypervisor's credential gave no passphrase.
    #[error(transparent)]
    Credential(#[from] hypervisor::Missing),
    /// The password agents could not be asked.
    #[error("the passphrase could not be asked for")]
    Asking(#[source] std::io::Error),
    /// The TPM opened no passphrase: nothing else opens a vault the TPM
    /// opens (Q-484).
    #[error(
        "the TPM opened no passphrase of the vault at this start -- /run/atomos-init/vault-none \
         or vault-refused, atomos-init's line and atomos-vault-open.service say why: nothing \
         sealed, a seal refused, another TPM or another Secure Boot state -- and a vault the TPM \
         opens is never asked for on the machine (Q-484): recover it through atomos Setup (M8.24)"
    )]
    Unsealed,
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
    // systemd as the unit names it: told through this one value alone.
    let mut systemd = Systemd::of_the_process();
    if let [command, way, sealed] = arguments.as_slice()
        && command == "early"
    {
        return early_at_boot(way, Path::new(sealed), &mut systemd);
    }
    let credentials = atomos_secret::credential::directory();
    let kept_in = arguments.get(1).map(PathBuf::from);
    let Err(failure) = keyring(
        arguments.first().map(String::as_str),
        kept_in.as_deref(),
        &Machine::running(credentials.as_deref()),
        &mut systemd,
    );
    // To the console as well as the journal, as the unit sets it up: this is
    // the reason the machine stops, and the journal has it as critical.
    say!(Priority::Critical, "{}", atomos_error::said(&failure));
    ExitCode::FAILURE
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

/// The machine the keyring runs on, as the keyring reaches it: where its
/// configuration is read, where the vault is and what opens it, where a
/// person is asked, how a pool is told, where its tables are read, its marks
/// kept and its sockets made, where the processes are read and the user
/// systemd asks as.
struct Machine<'a> {
    /// The keyring's configuration: [`configuration::FILE`].
    configuration: &'a Path,
    /// The vault the image carries: [`VAULT`].
    vault: &'a Path,
    /// What opens it, each way.
    ways: Ways<'a>,
    /// Where the password agents look for questions: [`ask::QUESTIONS`].
    questions: &'a Path,
    /// Where their answer comes to: [`PRIVATE`].
    private: &'a Path,
    /// Whether a directory is on a pool: [`on_a_pool`].
    pooled: fn(&Path) -> bool,
    /// Where each entry the device vault holds is marked: [`MARKS`].
    marks: &'a Path,
    /// The tables of credentials: [`TABLES`].
    tables: &'a Path,
    /// Where systemd asks for a unit's credential: [`give::SOCKET`].
    give: &'a Path,
    /// Where a unit hands something over to keep: [`keep::SOCKET`].
    keep: &'a Path,
    /// Where the kernel shows the processes: [`PROCESSES`].
    processes: &'a Path,
    /// The user systemd asks for a unit's credential as: [`give::ROOT`].
    user: u32,
    /// The table of NetworkManager's secrets: [`TABLE`].
    table: &'a Path,
}

impl<'a> Machine<'a> {
    /// As the image's units have it, the hypervisor's credential in
    /// `credentials` where systemd gave the unit any.
    fn running(credentials: Option<&'a Path>) -> Self {
        Self {
            configuration: Path::new(configuration::FILE),
            vault: Path::new(VAULT),
            ways: Ways {
                credentials,
                early: Path::new(early::SOCKET),
                tpm: Tpm::running(),
            },
            questions: Path::new(ask::QUESTIONS),
            private: Path::new(PRIVATE),
            pooled: on_a_pool,
            marks: Path::new(MARKS),
            tables: Path::new(TABLES),
            give: Path::new(give::SOCKET),
            keep: Path::new(keep::SOCKET),
            processes: Path::new(PROCESSES),
            user: give::ROOT,
            table: Path::new(TABLE),
        }
    }
}

/// The keyring on `machine`: the periods its configuration says, its vault
/// opened the way `way` names, the device vault kept in `kept_in` where
/// that is on a pool, their entries answered for, and the vault held until
/// systemd stops the keyring -- or why not.
fn keyring(
    way: Option<&str>,
    kept_in: Option<&Path>,
    machine: &Machine<'_>,
    systemd: &mut dyn Supervisor,
) -> Result<Infallible, Failure> {
    let periods = configured(machine.configuration)?;
    let (vault, entries) = open(way, machine, systemd)?;
    let place = place(kept_in, machine.pooled);
    let answering = answer(vault, entries, periods, place, machine, systemd)?;
    // Where it stops, its sockets stop first, as it is let go.
    hold(&answering.vault, &answering.open, machine.table, systemd)
}

/// The periods the keyring's configuration at `file` says it keeps (Q-266),
/// said in the journal: read once, before the vault opens, and handed to
/// what issues and to the watch.
fn configured(file: &Path) -> Result<Periods, Failure> {
    let periods = Configuration::at(file)?.periods;
    atomos_keyring::say_periods(periods);
    Ok(periods)
}

/// Opens the vault on `machine` the way `way` names: the vault, and how many
/// entries it holds.
fn open(
    way: Option<&str>,
    machine: &Machine<'_>,
    systemd: &mut dyn Supervisor,
) -> Result<(Vault, usize), Failure> {
    let systemd = std::cell::RefCell::new(systemd);
    let status = |status: &str| systemd.borrow_mut().tell(&format!("STATUS={status}"));
    let written = std::fs::read_to_string(machine.vault)
        .map_err(|error| Failure::Unreadable(machine.vault.to_owned(), error))?;
    let vault = opened_by(
        way,
        &written,
        &machine.ways,
        || asked(machine.questions, machine.private),
        &status,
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
    /// Where the TPM's way leaves and takes what it does.
    tpm: Tpm<'a>,
}

/// The places of the TPM's way (decision 0258).
struct Tpm<'a> {
    /// What the unit that opens the passphrase left.
    opened: &'a Path,
    /// What `atomos-init` says where the seal is the one Setup staged.
    staged: &'a Path,
    /// Where the passphrase is left to be sealed again in full.
    to_seal: &'a Path,
}

impl Tpm<'static> {
    /// As the image's units name them.
    fn running() -> Self {
        Self {
            opened: Path::new(sealed::OPENED),
            staged: Path::new(sealed::STAGED),
            to_seal: Path::new(sealed::TO_SEAL),
        }
    }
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
            status("Opening the vault with the hypervisor's credential");
            let passphrase = hypervisor::passphrase(ways.credentials)?;
            Vault::open(written, &passphrase)?
        }
        Some("passphrase") => {
            status("Asking for the vault's passphrase");
            by_passphrase(written, early::fetch(ways.early), next, status)?
        }
        Some("tpm") => {
            status("Opening the vault with the passphrase its TPM keeps");
            let kept = from_the_tpm(ways.tpm.opened, sealed::opened);
            let (vault, to_seal) = by_the_tpm(written, (kept, ways.tpm.staged.exists()))?;
            if let Some(passphrase) = to_seal {
                match sealed::left_to_seal(ways.tpm.to_seal, &passphrase) {
                    Ok(()) => say!(
                        Priority::Notice,
                        "the vault's passphrase is left to be sealed to the TPM in full"
                    ),
                    Err(error) => say!(
                        Priority::Error,
                        "the vault's passphrase could not be left at {} to be sealed to the TPM in \
                         full, so the next start opens it by what Setup staged again: {}",
                        ways.tpm.to_seal.display(),
                        atomos_error::said(&error)
                    ),
                }
            }
            vault
        }
        other => return Err(Failure::Way(other.unwrap_or_default().to_owned())),
    })
}

/// The passphrase the unit that opens it left at `path`, as `read` reads
/// it: none where it left none or what it left cannot be read, which is
/// said -- nothing else opens a vault the TPM opens (Q-484).
fn from_the_tpm(
    path: &Path,
    read: fn(&Path) -> Result<Option<SecretBox<str>>, std::io::Error>,
) -> Option<SecretBox<str>> {
    read(path).unwrap_or_else(|error| {
        say!(
            Priority::Error,
            "the passphrase the TPM opened at {} could not be read: {}",
            path.display(),
            atomos_error::said(&error)
        );
        None
    })
}

/// Asks the password agents watching `questions` for the passphrase, its
/// answer coming to a socket in `private`: none where asking was given up.
fn asked(questions: &Path, private: &Path) -> Result<Option<SecretBox<str>>, std::io::Error> {
    Ok(match ask::ask(questions, private, ASKED)? {
        ask::Answer::Given(passphrase) => Some(passphrase),
        ask::Answer::Withdrawn => None,
    })
}

/// The vault `written`, opened where the TPM opens it (decision 0258):
/// with the passphrase the TPM `kept`, opened before the keyring started --
/// and, where that is the credential atomos Setup `staged`, that passphrase
/// given back to be sealed again in full. Nothing else opens it: the vault's
/// passphrase is never asked for on the machine (Q-484), and a vault the TPM
/// no longer opens is recovered through atomos Setup (M8.24).
fn by_the_tpm(
    written: &str,
    (kept, staged): (Option<SecretBox<str>>, bool),
) -> Result<(Vault, Option<SecretBox<str>>), Failure> {
    let passphrase = kept.ok_or(Failure::Unsealed)?;
    let vault = Vault::open(written, &passphrase)?;
    if staged {
        say!(
            Priority::Notice,
            "the vault is opened by the passphrase atomos Setup sealed to the TPM, and is sealed \
             again in full now"
        );
        return Ok((vault, Some(passphrase)));
    }
    say!(
        Priority::Info,
        "the vault is opened by the passphrase its TPM keeps"
    );
    Ok((vault, None))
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
) -> Result<Vault, Failure> {
    if let Some(passphrase) = handed {
        status("Opening the vault with the passphrase the early key opened with");
        match Vault::open(written, &passphrase) {
            Ok(vault) => return Ok(vault),
            Err(atomos_vault::Error::Passphrase) => say!(
                Priority::Warning,
                "the passphrase the early key opened with does not open the vault; asked again"
            ),
            Err(other) => return Err(Failure::Vault(other)),
        }
    }
    loop {
        let passphrase = next().map_err(Failure::Asking)?.ok_or(Failure::Withdrawn)?;
        status("Opening the vault");
        match Vault::open(written, &passphrase) {
            Ok(vault) => return Ok(vault),
            Err(atomos_vault::Error::Passphrase) => say!(
                Priority::Warning,
                "that passphrase does not open the vault; asked again"
            ),
            Err(other) => return Err(Failure::Vault(other)),
        }
    }
}

/// The early unit as systemd starts it: the hypervisor's credential where
/// systemd put it, the socket the units it gives to connect to, and
/// [`early::PATIENCE`] from now.
fn early_at_boot(way: &str, sealed: &Path, systemd: &mut dyn Supervisor) -> ExitCode {
    let credentials = atomos_secret::credential::directory();
    let until = std::time::Instant::now() + early::PATIENCE;
    early_unlocked(
        (way, sealed, Path::new(VAULT), Path::new(sealed::OPENED)),
        systemd,
        credentials.as_deref(),
        (Path::new(ask::QUESTIONS), Path::new(EARLY_PRIVATE)),
        (Path::new(early::SOCKET), until),
    )
}

/// The early unit (Q-399): opens the early key sealed at `sealed` the way
/// `way` names -- the hypervisor's credential in `credentials`, or a person
/// asked through the password agents watching `questions`, the answer
/// coming to a socket in `private` -- or, where the pool keeps none yet,
/// makes it beside the vault
/// carried at `carried` (Q-370); gives it, sealed, and the passphrase each
/// once at `socket`, and ends, by `until` at the latest; or says why not,
/// and fails, which stops the machine as a vault that does not open does.
fn early_unlocked(
    (way, sealed, carried, opened): (&str, &Path, &Path, &Path),
    systemd: &mut dyn Supervisor,
    credentials: Option<&Path>,
    (questions, private): (&Path, &Path),
    (socket, until): (&Path, std::time::Instant),
) -> ExitCode {
    let given = early_giving((way, sealed, carried), (credentials, opened), || {
        asked(questions, private)
    })
    .and_then(|giving| early_given(giving, socket, systemd, until));
    match given {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            say!(Priority::Critical, "{}", atomos_error::said(&failure));
            ExitCode::FAILURE
        }
    }
}

/// What the early unit gives: the early key sealed at `sealed`, opened with
/// the hypervisor's credential in `credentials` or the passphrase the TPM
/// kept, which the unit that opens it left at `opened` (decision 0258) --
/// each of which the keyring takes itself -- or with the passphrase `next`
/// asks a person for, which it is given; and the key sealed. Where the pool
/// keeps none yet -- its first start (Q-370) -- a new one, sealed with the
/// passphrase once it opens the vault carried at `carried`.
fn early_giving(
    (way, sealed, carried): (&str, &Path, &Path),
    (credentials, opened): (Option<&Path>, &Path),
    next: impl FnMut() -> Result<Option<SecretBox<str>>, std::io::Error>,
) -> Result<early::Giving, Failure> {
    let read = std::fs::read_to_string(sealed)
        .map_err(|error| Failure::Sealed(sealed.display().to_string(), error))?;
    let kept = early::kept(&read);
    // Read and left there: the keyring reads it again, and takes it away.
    let from_the_tpm = if way == "tpm" {
        from_the_tpm(opened, sealed::kept)
    } else {
        None
    };
    let written = || {
        std::fs::read_to_string(carried)
            .map_err(|error| Failure::Unreadable(carried.to_owned(), error))
    };
    let (key, passphrase, sealed) = match (way, from_the_tpm, kept) {
        // Opened by the TPM: the keyring reads it there itself.
        ("tpm", Some(passphrase), Some(kept)) => {
            let key =
                atomos_vault::EarlyKey::open(kept, &passphrase).map_err(early::Unopened::Sealed)?;
            (key, None, kept.to_owned())
        }
        ("tpm", Some(passphrase), None) => {
            let (key, sealed) = early::made(&written()?, &passphrase, Cost::DEFAULT)?;
            (key, None, sealed)
        }
        // Handed over once, and never asked again: a credential that does
        // not open it stops the machine.
        ("hypervisor", _, Some(kept)) => {
            let passphrase = hypervisor::passphrase(credentials)?;
            let key =
                atomos_vault::EarlyKey::open(kept, &passphrase).map_err(early::Unopened::Sealed)?;
            (key, None, kept.to_owned())
        }
        ("hypervisor", _, None) => {
            let passphrase = hypervisor::passphrase(credentials)?;
            let (key, sealed) = early::made(&written()?, &passphrase, Cost::DEFAULT)?;
            (key, None, sealed)
        }
        ("tpm", None, _) => return Err(Failure::Unsealed),
        ("passphrase", _, Some(kept)) => {
            let (key, passphrase) = early::opened(kept, next)?;
            (key, Some(passphrase), kept.to_owned())
        }
        ("passphrase", _, None) => {
            let (key, passphrase, sealed) = early::first(&written()?, next, Cost::DEFAULT)?;
            (key, Some(passphrase), sealed)
        }
        (other, _, _) => return Err(Failure::Way(other.to_owned())),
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

/// Opens the device vault at `place` and makes the sockets on `machine`
/// that give and keep its entries, then says it is ready: what answers,
/// the vault and what the keyring's status says now among it.
/// What it issues lasts, and is watched, as `periods` say.
fn answer(
    vault: Vault,
    entries: usize,
    periods: Periods,
    place: Place,
    machine: &Machine<'_>,
    systemd: &mut dyn Supervisor,
) -> Result<Answering, Failure> {
    let mut kept = Kept::open(
        place,
        vault.device_vault_key()?,
        &vault,
        Some(machine.marks.to_owned()),
    )?;
    let table = tables(machine.tables)?;
    let open = match kept.place() {
        Place::File(_) => format!(
            "The vault is open, {entries} entries, and {} kept on this machine",
            kept.len()
        ),
        Place::Memory => format!("The vault is open, {entries} entries"),
    };
    // The servers' certificates, issued afresh at every start from the
    // machine's issuing intermediate where a unit is to be given one
    // (Q-485), and each router pair member's certificate, kept as it is
    // issued and given from what was kept where it is not (decision 0128).
    // What does not issue is given to nobody, and the rest is answered as
    // ever. For as long as the periods the configuration says -- short only
    // in the long run (Q-266).
    let now = std::time::SystemTime::now();
    let (issued, said) = issue::issued_or_kept(&table, &vault, &mut kept, now, periods);
    for (priority, line) in said {
        say!(priority, "{line}");
    }
    let watching = issued.watched();
    let vault = Arc::new(vault);
    let kept = Arc::new(Mutex::new(kept));
    let giving = UnixListener::bind(machine.give)
        .map_err(|error| Failure::Socket(machine.give.to_owned(), error))?;
    let keeping = UnixListener::bind(machine.keep)
        .map_err(|error| Failure::Socket(machine.keep.to_owned(), error))?;
    let issued = Arc::new(RwLock::new(issued));
    let giver = give::Giver {
        table: table.clone(),
        vault: Arc::clone(&vault),
        kept: Arc::clone(&kept),
        issued: Arc::clone(&issued),
        user: machine.user,
        processes: machine.processes.to_owned(),
    };
    // It looks at once, so that an authority about to end is said at every
    // boot.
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
        processes: machine.processes.to_owned(),
    };
    let answering = Answering {
        vault,
        _giving: Serving::on(giving, move |listener, stop| {
            give::serve(listener, &giver, stop);
        }),
        _keeping: Serving::on(keeping, move |listener, stop| {
            keep::serve(listener, &keeper, stop);
        }),
        open,
    };
    systemd.tell(&format!("READY=1\nSTATUS={}", answering.open));
    Ok(answering)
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

/// Holds the open vault until systemd stops the keyring, answering
/// NetworkManager for the secrets the table at `table` beside its profiles
/// names for as long as the system bus is there -- or, where there is no
/// table, nobody. An agent that ended is warned of once, with what answers
/// NetworkManager again: the machine started anew, whose keyring opens the
/// vault as at every boot. What gives and keeps answers on.
fn hold(
    vault: &Arc<Vault>,
    open: &str,
    table: &Path,
    systemd: &mut dyn Supervisor,
) -> Result<Infallible, Failure> {
    let table = secrets_held(table, vault)?;
    if !table.is_empty() {
        networkmanager::agent(
            None,
            Arc::clone(vault),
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

/// The table of NetworkManager's secrets at `path`, every entry it names one
/// `vault` holds: an empty one where there is no table.
fn secrets_held(path: &Path, vault: &Vault) -> Result<secrets::Table, Failure> {
    let table = match std::fs::read_to_string(path) {
        Ok(text) => secrets::read(&text)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => secrets::Table::new(),
        Err(error) => return Err(Failure::Table(path.to_owned(), error)),
    };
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

    use atomos_keyring::device_vault::{self, Place};
    use atomos_keyring::early;
    use atomos_secret::{SecretBox, SecretString};
    use atomos_testkit::timeout::Timeout;
    use atomos_vault::{EarlyKey, Vault};

    use super::{
        ASKED, Configuration, Cost, Failure, Machine, Periods, Systemd, Tpm, Ways, answer, asked,
        by_passphrase, configured, early_at_boot, early_given, early_giving, early_unlocked,
        hand_over, on_a_pool, opened_by, place, secrets_held, tables,
    };

    /// A directory of the test's own, shallow (§5d rule 31): the program's
    /// sockets are reached by their paths in it.
    fn directory() -> tempfile::TempDir {
        atomos_testkit::shallow::directory("keyring-main").expect("a directory of the test's own")
    }

    /// A keyring at `socket` that answers one hand-over with `answer`, and
    /// gives back what it was handed.
    fn keyring_answering(socket: &Path, answer: &'static str) -> std::thread::JoinHandle<Vec<u8>> {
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
        let answered = keyring_answering(&socket, "kept\n");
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
        let answered = keyring_answering(&socket, "kept\n");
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
        let answered = keyring_answering(&socket, "refused: no unit keeps it\n");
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
    fn answers(given: &[&str]) -> impl FnMut() -> std::io::Result<Option<SecretBox<str>>> + use<> {
        let mut left: Vec<String> = given.iter().rev().map(|one| (*one).to_owned()).collect();
        move || Ok(left.pop().map(|one| phrase(&one)))
    }

    #[test]
    fn the_vault_opens_with_the_passphrase_the_early_key_opened_with_or_asks() {
        let written = Vault::create(&phrase("right"), Cost::FLOOR)
            .and_then(|vault| vault.written())
            .expect("a vault");
        let statuses = Mutex::new(Vec::new());
        let status = |said: &str| statuses.lock().expect("held").push(said.to_owned());
        // Handed over: opened with it, and nobody asked.
        by_passphrase(&written, Some(phrase("right")), || panic!("asked"), &status)
            .expect("opened");
        // Handed over and not the vault's: asked, until one opens it.
        by_passphrase(
            &written,
            Some(phrase("old")),
            answers(&["wrong", "right"]),
            &status,
        )
        .expect("opened");
        assert!(
            statuses
                .lock()
                .expect("held")
                .iter()
                .any(|said| said.contains("the early key opened with"))
        );
        // Asking given up, or failing; and a file that is no vault.
        assert!(matches!(
            by_passphrase(&written, None, answers(&[]), &status),
            Err(Failure::Withdrawn)
        ));
        assert!(matches!(
            by_passphrase(
                &written,
                None,
                || Err(std::io::Error::other("no agent")),
                &status
            ),
            Err(Failure::Asking(_))
        ));
        for handed in [Some(phrase("right")), None] {
            assert!(matches!(
                by_passphrase("not a vault", handed, answers(&["right"]), &status),
                Err(Failure::Vault(atomos_vault::Error::Damaged { .. }))
            ));
        }
    }

    #[test]
    fn the_tpm_s_way_runs_at_the_places_the_image_s_units_name() {
        // Decision 0258: what the unit that opens it leaves, what
        // atomos-init marks, and what the unit that seals it again reads.
        let running = Tpm::running();
        assert_eq!(
            (running.opened, running.staged, running.to_seal),
            (
                Path::new(atomos_config::schema::vault::OPENED),
                Path::new(atomos_config::schema::vault::STAGED),
                Path::new(atomos_config::schema::vault::TO_SEAL)
            )
        );
    }

    /// Verifies: REQ-VAULT-81, REQ-VAULT-125. Technique: partition, fault-injection.
    /// Oracle: specification.
    #[test]
    fn the_tpm_s_passphrase_opens_the_vault_and_a_staged_one_is_sealed_again() {
        // Decision 0258: the full seal opens it and nothing is left to seal;
        // the credential Setup staged opens it and is left to be sealed again
        // in full; nothing else opens it, and nobody is asked (Q-484).
        let at = directory();
        let written = Vault::create(&phrase("right"), Cost::FLOOR)
            .and_then(|vault| vault.written())
            .expect("a vault");
        let (opened, staged, to_seal) = (
            at.path().join("opened"),
            at.path().join("staged"),
            at.path().join("seal").join("passphrase"),
        );
        let ways = Ways {
            credentials: None,
            early: &at.path().join("no-early-unit"),
            tpm: Tpm {
                opened: &opened,
                staged: &staged,
                to_seal: &to_seal,
            },
        };
        let status = |_: &str| {};
        // The full seal.
        std::fs::write(&opened, "right").expect("written");
        opened_by(Some("tpm"), &written, &ways, || panic!("asked"), &status).expect("opened");
        assert!(!opened.exists(), "taken away once read");
        assert!(!to_seal.exists());
        // Staged by Setup.
        std::fs::write(&opened, "right").expect("written");
        std::fs::write(&staged, "staged\n").expect("written");
        opened_by(Some("tpm"), &written, &ways, || panic!("asked"), &status).expect("opened");
        assert_eq!(std::fs::read_to_string(&to_seal).expect("left"), "right");
        // None opened, a wrong one, and one unreadable: refused, nobody asked.
        let refused =
            opened_by(Some("tpm"), &written, &ways, || panic!("asked"), &status).expect_err("none");
        assert!(matches!(refused, Failure::Unsealed));
        let said = atomos_error::said(&refused);
        assert!(
            said.contains("never asked for on the machine (Q-484)"),
            "{said}"
        );
        std::fs::write(&opened, "old").expect("written");
        assert!(matches!(
            opened_by(Some("tpm"), &written, &ways, || panic!("asked"), &status),
            Err(Failure::Vault(atomos_vault::Error::Passphrase))
        ));
        std::fs::write(&opened, [0xff]).expect("written");
        assert!(matches!(
            opened_by(Some("tpm"), &written, &ways, || panic!("asked"), &status),
            Err(Failure::Unsealed)
        ));
        // Where the passphrase cannot be left: said, and the vault open.
        let blocked = at.path().join("blocked");
        std::fs::write(&blocked, "a file").expect("written");
        std::fs::write(&opened, "right").expect("written");
        let ways = Ways {
            tpm: Tpm {
                to_seal: &blocked.join("passphrase"),
                ..ways.tpm
            },
            ..ways
        };
        opened_by(Some("tpm"), &written, &ways, || panic!("asked"), &status).expect("opened");
    }

    /// Verifies: REQ-VAULT-81. Technique: partition. Oracle: specification.
    #[test]
    fn the_vault_opens_by_the_one_way_its_unit_names() {
        let at = directory();
        let written = Vault::create(&phrase("right"), Cost::FLOOR)
            .and_then(|vault| vault.written())
            .expect("a vault");
        let credentials = at.path().join("credentials");
        std::fs::create_dir(&credentials).expect("made");
        std::fs::write(credentials.join("atomos.vault"), "right\n").expect("written");
        let nowhere = at.path().join("nowhere");
        let ways = Ways {
            credentials: Some(&credentials),
            early: &nowhere,
            tpm: Tpm {
                opened: &nowhere,
                staged: &nowhere,
                to_seal: &nowhere,
            },
        };
        let status = |_: &str| {};
        opened_by(Some("hypervisor"), &written, &ways, answers(&[]), &status).expect("opened");
        opened_by(
            Some("passphrase"),
            &written,
            &ways,
            answers(&["right"]),
            &status,
        )
        .expect("opened");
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

    /// Verifies: REQ-VAULT-104, REQ-VAULT-81. Technique: partition, fault-injection.
    /// Oracle: specification.
    #[test]
    fn the_early_unit_opens_the_sealed_key_the_way_the_vault_opens() {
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
        // Where the TPM's passphrase is left, and where none is.
        let (opened, none) = (at.path().join("opened"), at.path().join("none"));

        // The hypervisor's: opened, and the keyring takes it itself.
        let giving = early_giving(
            ("hypervisor", &sealed, &vault),
            (Some(&credentials), &none),
            answers(&[]),
        )
        .expect("opened");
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
        let giving = early_giving(
            ("passphrase", &sealed, &vault),
            (None, &none),
            answers(&["wrong", "right"]),
        )
        .expect("opened");
        assert_eq!(
            giving.passphrase.as_ref().map(SecretString::expose_secret),
            Some("right")
        );
        // A credential that does not open it is never asked again.
        std::fs::write(credentials.join("atomos.vault"), "wrong").expect("written");
        assert!(matches!(
            early_giving(
                ("hypervisor", &sealed, &vault),
                (Some(&credentials), &none),
                answers(&["right"])
            ),
            Err(Failure::Early(early::Unopened::Sealed(
                atomos_vault::Error::Passphrase
            )))
        ));
        assert!(matches!(
            early_giving(("hypervisor", &sealed, &vault), (None, &none), answers(&[])),
            Err(Failure::Credential(_))
        ));
        assert!(matches!(
            early_giving(("passphrase", &sealed, &vault), (None, &none), answers(&[])),
            Err(Failure::Early(early::Unopened::Withdrawn))
        ));
        // The TPM's: opened with what it kept, which the keyring takes
        // itself; where it kept nothing, nobody asked (decision 0258,
        // Q-484).
        std::fs::write(&opened, "right").expect("written");
        let giving =
            early_giving(("tpm", &sealed, &vault), (None, &opened), answers(&[])).expect("opened");
        assert_eq!(
            giving.key.as_ref().map(EarlyKey::expose_secret),
            Some(key.expose_secret())
        );
        assert!(giving.passphrase.is_none());
        assert!(opened.exists(), "left for the keyring");
        assert!(matches!(
            early_giving(("tpm", &sealed, &vault), (None, &none), || panic!("asked")),
            Err(Failure::Unsealed)
        ));
        // What it left no text: said, and as if none.
        std::fs::write(&opened, [0xff]).expect("written");
        assert!(matches!(
            early_giving(("tpm", &sealed, &vault), (None, &opened), answers(&[])),
            Err(Failure::Unsealed)
        ));
        std::fs::write(&opened, "wrong").expect("written");
        assert!(matches!(
            early_giving(("tpm", &sealed, &vault), (None, &opened), answers(&[])),
            Err(Failure::Early(early::Unopened::Sealed(
                atomos_vault::Error::Passphrase
            )))
        ));
        // A way it does not know, and a key the pool does not keep.
        assert!(matches!(
            early_giving(("pin", &sealed, &vault), (None, &none), answers(&[])),
            Err(Failure::Way(way)) if way == "pin"
        ));
        assert!(matches!(
            early_giving(
                ("passphrase", &at.path().join("absent"), &vault),
                (None, &none),
                answers(&[])
            ),
            Err(Failure::Sealed(..))
        ));
    }

    #[test]
    fn the_password_agents_answer_or_withdraw_the_question_asked() {
        let at = directory();
        let (questions, private) = (at.path().join("questions"), at.path().join("private"));
        for made in [&questions, &private] {
            std::fs::create_dir(made).expect("made");
        }
        let playing = crate::ask::tests::agent(questions.clone(), vec![b"+right\0".to_vec()]);
        let answer = asked(&questions, &private).expect("asked");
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
        assert!(asked(&questions, &private).expect("asked").is_none());
        playing.join().expect("the agent");
    }

    /// Verifies: REQ-VAULT-109, REQ-VAULT-104. Technique: partition, fault-injection.
    /// Oracle: specification.
    #[test]
    fn the_early_unit_ends_once_its_time_is_up_and_fails_where_the_key_does_not_open() {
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
        // Where a person is asked, as the password agents ask.
        let (questions, private) = (at.path().join("questions"), at.path().join("private"));
        for made in [&questions, &private] {
            std::fs::create_dir(made).expect("made");
        }
        // Opened and offered; nobody asks before its time is up, which is
        // said, and the unit that loads it fails without it.
        let socket = at.path().join("give");
        let now = std::time::Instant::now();
        assert_eq!(
            early_unlocked(
                ("hypervisor", &sealed, &vault, &at.path().join("opened")),
                &mut Systemd::default(),
                Some(&credentials),
                (&questions, &private),
                (&socket, now)
            ),
            ExitCode::SUCCESS
        );
        // The TPM's, with what the unit that opens it left, read and left
        // for the keyring; and what it left unreadable, said, and failed.
        let opened = at.path().join("opened");
        std::fs::write(&opened, "right").expect("written");
        let socket = at.path().join("give-tpm");
        assert_eq!(
            early_unlocked(
                ("tpm", &sealed, &vault, &opened),
                &mut Systemd::default(),
                None,
                (&questions, &private),
                (&socket, now)
            ),
            ExitCode::SUCCESS
        );
        assert!(opened.exists());
        std::fs::write(&opened, [0xff]).expect("written");
        assert_eq!(
            early_unlocked(
                ("tpm", &sealed, &vault, &opened),
                &mut Systemd::default(),
                None,
                (&questions, &private),
                (&at.path().join("give-unread"), now)
            ),
            ExitCode::FAILURE
        );
        // A person's, asked through the password agents: opened with what
        // was typed, and offered.
        let playing = crate::ask::tests::agent(questions.clone(), vec![b"+right\0".to_vec()]);
        assert_eq!(
            early_unlocked(
                ("passphrase", &sealed, &vault, &opened),
                &mut Systemd::default(),
                None,
                (&questions, &private),
                (&at.path().join("give-asked"), now)
            ),
            ExitCode::SUCCESS
        );
        let question = playing.join().expect("the agent");
        assert!(
            question.contains(&format!("\nMessage={ASKED}\n")),
            "{question}"
        );
        // A way it does not know is said, and fails.
        assert_eq!(
            early_unlocked(
                ("pin", &sealed, &vault, &opened),
                &mut Systemd::default(),
                Some(&credentials),
                (&questions, &private),
                (&at.path().join("give-pin"), now)
            ),
            ExitCode::FAILURE
        );
        // As systemd starts it: a way it does not know fails before any
        // socket is made.
        assert_eq!(
            early_at_boot("pin", &sealed, &mut Systemd::default()),
            ExitCode::FAILURE
        );
    }

    /// Verifies: REQ-VAULT-103, REQ-VAULT-104. Technique: partition, fault-injection.
    /// Oracle: relation (the key sealed opens again with the passphrase that opened the vault).
    #[test]
    fn at_the_first_start_the_early_unit_makes_the_key_beside_the_vault_it_opens() {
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
        // What the TPM kept, which the TPM's way alone reads; and none.
        let (opened, none) = (at.path().join("opened"), at.path().join("none"));
        std::fs::write(&opened, "right").expect("written");

        for (way, answered, handed) in [
            ("hypervisor", answers(&[]), false),
            ("passphrase", answers(&["wrong", "right"]), true),
            ("tpm", answers(&[]), false),
        ] {
            let giving = early_giving(
                (way, &sealed, &vault),
                (Some(&credentials), &opened),
                answered,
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
                answers(&[])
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
                answers(&["right"])
            ),
            Err(Failure::Unreadable(..))
        ));
    }

    /// Verifies: REQ-VAULT-109. Technique: scenario. Oracle: specification.
    #[test]
    fn the_early_unit_gives_the_key_and_the_passphrase_once_each_and_ends() {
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
        // the key, and the key sealed.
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
        assert_eq!(credential(early::SEALED), b"$sealed$");
        // Once each, and nothing of another name.
        assert_eq!(credential(early::SEALED), Vec::<u8>::new());
        assert_eq!(credential("passphrase"), Vec::<u8>::new());
        // The keyring, which names no end.
        asking_as(early::KEYRING_UNIT);
        let handed = early::fetch(&socket).expect("the passphrase");
        assert_eq!(handed.expose_secret(), "right");
        // Both given, it ends.
        served.join().expect("served").expect("given");
        assert!(early::fetch(&socket).is_none());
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
                until
            ),
            Err(Failure::Socket(..))
        ));
    }

    /// A machine of the test's own in a directory: each place named for
    /// what it is, the test the user systemd asks as, standing in the unit
    /// [`SIGNER`] of the system's manager, and every directory on a pool.
    struct Places {
        vault: PathBuf,
        questions: PathBuf,
        private: PathBuf,
        marks: PathBuf,
        tables: PathBuf,
        give: PathBuf,
        keep: PathBuf,
        processes: PathBuf,
        table: PathBuf,
        /// Where nothing is: the keyring's configuration, which keeps the
        /// shipped periods so, the early unit's socket, the TPM's places.
        nowhere: PathBuf,
    }

    /// The unit the test stands in.
    const SIGNER: &str = "signer.service";

    impl Places {
        /// In `at`, its directories made.
        fn in_directory(at: &Path) -> Self {
            let places = Self {
                vault: at.join("vault"),
                questions: at.join("questions"),
                private: at.join("private"),
                marks: at.join("kept"),
                tables: at.join("credentials.d"),
                give: at.join("give"),
                keep: at.join("keep"),
                processes: at.join("proc"),
                table: at.join("secrets"),
                nowhere: at.join("nowhere"),
            };
            for made in [&places.questions, &places.private, &places.tables] {
                std::fs::create_dir(made).expect("made");
            }
            atomos_testkit::peers::placed(
                &places.processes,
                std::process::id(),
                &format!("/system.slice/{SIGNER}"),
            );
            places
        }

        fn machine(&self) -> Machine<'_> {
            Machine {
                configuration: &self.nowhere,
                vault: &self.vault,
                ways: Ways {
                    credentials: None,
                    early: &self.nowhere,
                    tpm: Tpm {
                        opened: &self.nowhere,
                        staged: &self.nowhere,
                        to_seal: &self.nowhere,
                    },
                },
                questions: &self.questions,
                private: &self.private,
                pooled: |_| true,
                marks: &self.marks,
                tables: &self.tables,
                give: &self.give,
                keep: &self.keep,
                processes: &self.processes,
                user: atomos_syscall::process::getuid().as_raw(),
                table: &self.table,
            }
        }
    }

    /// The vault the image carries: a token, and the machine's issuing
    /// intermediate the project's root issued it (Q-485), opened by `right`.
    fn carried() -> Vault {
        let mut vault = Vault::create(&phrase("right"), Cost::FLOOR).expect("a vault");
        vault
            .put(
                "api_token",
                &SecretBox::new(Box::new(b"the token".to_vec())),
            )
            .expect("put");
        let now = std::time::SystemTime::now();
        let issuing = atomos_pki::authority::Root::made("office", "office.example.com", now)
            .expect("a root")
            .issuing(now)
            .expect("issued");
        vault
            .put(
                &atomos_pki::authority::issuing_entry("gw"),
                &issuing.entry(),
            )
            .expect("put");
        vault
    }

    /// The table that lets the signer ask for a token and a server's
    /// certificate the machine's issuing intermediate issues, and hand over
    /// an SSH host key, written in `tables`.
    fn signer_s_table(tables: &Path) {
        std::fs::write(
            tables.join("50-signer"),
            format!(
                "give\t{SIGNER}\ttoken\tapi_token\n\
                 issue\t{SIGNER}\tservers.pem\tservers.key\tca_issuing_gw\tgw.office.example.com\n\
                 keep\t{SIGNER}\tssh_host_key\n"
            ),
        )
        .expect("written");
    }

    /// Whether `socket` answers no more: a connection to it refused, as the
    /// kernel refuses one to a socket nobody holds (`ECONNREFUSED`, unix(7)).
    fn answers_no_more(socket: &Path) -> bool {
        std::os::unix::net::UnixStream::connect(socket)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::ConnectionRefused)
    }

    /// What the keyring at `socket` gives a connection whose end is named
    /// as systemd names it, for `unit` and `credential`: the random part
    /// this process's number and a count, unique in the network namespace
    /// the abstract name is in.
    fn asked_as_systemd(socket: &Path, unit: &str, credential: &str) -> Vec<u8> {
        static COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        // Ordering: Relaxed -- a sequence that only makes the sockets' abstract names unique;
        // nothing else is published through it.
        let count = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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
                    "{:08x}{count:08x}/unit/{unit}/{credential}",
                    std::process::id()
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
    fn the_keyring_opens_its_vault_answers_says_it_is_ready_and_stops_where_a_table_names_more() {
        // Q-115 and decision 0033, a state transition through the keyring's
        // start on a machine of the test's own: the vault opened by the
        // passphrase a person types, the device vault made on its pool,
        // the sockets that give and keep made, ready said once they are,
        // with the status -- then NetworkManager's table naming an entry
        // the vault does not hold, which stops it, its sockets first.
        // Oracles: what the vault was made with, systemd's notify
        // protocol (sd_notify(3)), and the kernel's refusal of a connection
        // to a socket nobody holds. What the sockets answer, the next test
        // but one asks.
        let at = directory();
        let places = Places::in_directory(at.path());
        std::fs::write(&places.vault, carried().written().expect("written")).expect("written");
        signer_s_table(&places.tables);
        std::fs::write(
            &places.table,
            "0d5c2b8e-6a43-4f7e-9d1a-3b2c4e5f6a7b\thome\t802-11-wireless-security\tpsk\twifi_home\n",
        )
        .expect("written");
        let pool = at.path().join("device-vault");
        std::fs::create_dir(&pool).expect("made");
        let notify = at.path().join("notify");
        let told = std::os::unix::net::UnixDatagram::bind(&notify).expect("a notify socket");
        let playing =
            crate::ask::tests::agent(places.questions.clone(), vec![b"+right\0".to_vec()]);

        let Err(failure) = super::keyring(
            Some("passphrase"),
            Some(&pool),
            &places.machine(),
            &mut Systemd {
                socket: Some(notify.to_str().expect("a path of text").to_owned()),
                watchdog: None,
            },
        );
        playing.join().expect("the agent");
        assert!(
            matches!(
                &failure,
                Failure::NotHeld(table, entry) if *table == places.table && entry == "wifi_home"
            ),
            "{failure:?}"
        );
        let mut said = [0_u8; 512];
        let mut next = || {
            let read =
                atomos_cryptography::tls::Uninterrupted::new(&told, Timeout::Answer.duration())
                    .received(|socket| socket.recv(&mut said))
                    .expect("told");
            String::from_utf8_lossy(&said[..read]).into_owned()
        };
        assert_eq!(
            [next(), next(), next()],
            [
                "STATUS=Asking for the vault's passphrase",
                "STATUS=Opening the vault",
                "READY=1\nSTATUS=The vault is open, 2 entries, and 0 kept on this machine",
            ]
        );
        // Stopped, it stopped its sockets first.
        assert!(answers_no_more(&places.give) && answers_no_more(&places.keep));
    }

    #[test]
    fn the_keyring_stops_where_its_vault_or_its_device_vault_does_not_open() {
        // Q-115 and Q-128, a partition of the start by where it stops: a
        // way the unit names that the keyring does not know, before
        // anything is asked; and the device vault's file that cannot be
        // read -- here a directory -- once the vault is open.
        let at = directory();
        let places = Places::in_directory(at.path());
        std::fs::write(&places.vault, carried().written().expect("written")).expect("written");
        let Err(failure) = super::keyring(
            Some("pin"),
            None,
            &places.machine(),
            &mut Systemd::default(),
        );
        assert!(
            matches!(&failure, Failure::Way(way) if way == "pin"),
            "{failure:?}"
        );
        let pool = at.path().join("device-vault");
        std::fs::create_dir_all(pool.join(device_vault::FILE)).expect("made");
        let playing =
            crate::ask::tests::agent(places.questions.clone(), vec![b"+right\0".to_vec()]);
        let Err(failure) = super::keyring(
            Some("passphrase"),
            Some(&pool),
            &places.machine(),
            &mut Systemd::default(),
        );
        playing.join().expect("the agent");
        let unread = pool.join(device_vault::FILE);
        assert!(
            matches!(
                &failure,
                Failure::DeviceVault(device_vault::Failure::File { path, .. }) if *path == unread
            ),
            "{failure:?}"
        );
    }

    #[test]
    fn the_keyring_answers_once_both_its_sockets_are_made_and_stops_where_one_is_not() {
        // Decision 0033, a partition by socket: the giving one, then the
        // keeping one, each where its directory is not, refused naming it;
        // both made, answered until the keyring lets them go, which stops
        // both. The device vault in memory, the
        // status says nothing kept; on its pool, how much.
        let at = directory();
        let places = Places::in_directory(at.path());
        let absent = at.path().join("absent").join("socket");
        let refused = |machine: &Machine<'_>| {
            let vault = Vault::create(&phrase("right"), Cost::FLOOR).expect("a vault");
            match answer(
                vault,
                0,
                Periods::Shipped,
                Place::Memory,
                machine,
                &mut Systemd::default(),
            ) {
                Err(Failure::Socket(socket, _)) => socket,
                other => panic!("{:?}", other.map(|answering| answering.open)),
            }
        };
        let giving = Machine {
            give: &absent,
            ..places.machine()
        };
        assert_eq!(refused(&giving), absent);
        // The giving one is made first, here at a place of its own that
        // the answering one below does not share.
        let given_first = at.path().join("give-first");
        let keeping = Machine {
            give: &given_first,
            keep: &absent,
            ..places.machine()
        };
        assert_eq!(refused(&keeping), absent);
        let in_memory = (at.path().join("give-memory"), at.path().join("keep-memory"));
        let vault = Vault::create(&phrase("right"), Cost::FLOOR).expect("a vault");
        let answering = answer(
            vault,
            0,
            Periods::Shipped,
            Place::Memory,
            &Machine {
                give: &in_memory.0,
                keep: &in_memory.1,
                ..places.machine()
            },
            &mut Systemd::default(),
        )
        .expect("answered");
        assert_eq!(answering.open, "The vault is open, 0 entries");
        drop(answering);
        assert!(answers_no_more(&in_memory.0) && answers_no_more(&in_memory.1));
        // On its pool: the unit given a token and a server's certificate,
        // issued at the start, and what it hands over kept in the device
        // vault on the pool, and marked.
        signer_s_table(&places.tables);
        let pool = at.path().join("device-vault");
        std::fs::create_dir(&pool).expect("made");
        let answering = answer(
            carried(),
            2,
            Periods::Shipped,
            Place::File(pool.join(device_vault::FILE)),
            &places.machine(),
            &mut Systemd::default(),
        )
        .expect("answered");
        assert_eq!(
            answering.open,
            "The vault is open, 2 entries, and 0 kept on this machine"
        );
        assert_eq!(
            asked_as_systemd(&places.give, SIGNER, "token"),
            b"the token"
        );
        let servers = asked_as_systemd(&places.give, SIGNER, "servers.pem");
        assert!(
            servers.starts_with(b"-----BEGIN CERTIFICATE-----\n"),
            "{}",
            String::from_utf8_lossy(&servers)
        );
        let (file, _) = made(at.path());
        assert_eq!(
            hand_over(&places.keep, "ssh_host_key", &file),
            ExitCode::SUCCESS
        );
        assert!(places.marks.join("ssh_host_key").exists());
        assert!(pool.join(device_vault::FILE).exists());
        drop(answering);
        assert!(answers_no_more(&places.give) && answers_no_more(&places.keep));
    }

    #[test]
    fn network_manager_s_table_is_answered_from_only_where_the_vault_holds_every_entry_it_names() {
        // Decision 0032, a partition of the table's file: none, one that
        // cannot be read, one that is no table, one naming an entry the
        // vault does not hold, and one naming only what it holds.
        let at = directory();
        let vault = carried();
        let table = at.path().join("secrets");
        assert!(secrets_held(&table, &vault).expect("none").is_empty());
        std::fs::create_dir(&table).expect("made");
        assert!(matches!(
            secrets_held(&table, &vault),
            Err(Failure::Table(unread, _)) if unread == table
        ));
        std::fs::remove_dir(&table).expect("removed");
        std::fs::write(&table, "nonsense\n").expect("written");
        assert!(matches!(
            secrets_held(&table, &vault),
            Err(Failure::Malformed(_))
        ));
        let naming = |entry: &str| {
            format!(
                "0d5c2b8e-6a43-4f7e-9d1a-3b2c4e5f6a7b\thome\t802-11-wireless-security\tpsk\t{entry}\n"
            )
        };
        std::fs::write(&table, naming("wifi_home")).expect("written");
        assert!(matches!(
            secrets_held(&table, &vault),
            Err(Failure::NotHeld(named, entry)) if named == table && entry == "wifi_home"
        ));
        std::fs::write(&table, naming("api_token")).expect("written");
        let held = secrets_held(&table, &vault).expect("a table");
        assert_eq!(
            held.values()
                .map(|secret| secret.entry.as_str())
                .collect::<Vec<_>>(),
            ["api_token"]
        );
    }
}

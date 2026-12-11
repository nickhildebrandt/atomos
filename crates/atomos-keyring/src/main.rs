// SPDX-License-Identifier: Apache-2.0

//! The keyring: the one process on a running machine that holds its vault open
//! (Q-115).
//!
//! It starts early, before anything that needs a secret, opens the vault the
//! image carries the way the configuration says -- a passphrase asked through
//! systemd's password agents, or the credential a virtual machine's
//! hypervisor passes (Q-123) -- and tells systemd it is ready only then, so
//! that whatever waits for it waits for an open vault. A vault that does not
//! open is never worked around: a wrong passphrase is asked again, and
//! anything else stops the machine with the reason on its console (§6a).
//!
//! Once it is open, it opens the machine's runtime vault on the first pool --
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
//! This is the thirteenth crate, and it exists because the responsibility is
//! genuinely new. Folding it into `atomos-vault` would have put a process that
//! answers other processes behind a name nobody would think to audit for it
//! -- see `Q-015`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod ask;
mod hypervisor;
mod notify;

use std::convert::Infallible;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, RwLock};

use atomos_journal::Priority;
use atomos_keyring::credentials::{self, TABLES};
use atomos_keyring::periods::Periods;
use atomos_keyring::runtime::{self, Kept, MARKS, Place};
use atomos_keyring::secrets::{self, TABLE};
use atomos_keyring::{VAULT, give, issue, keep, networkmanager, peer, say, watch};
use atomos_vault::Vault;

/// Where the answer to a question for the passphrase comes to: the keyring's
/// runtime directory, which only root may enter -- and its sockets.
const PRIVATE: &str = "/run/atomos-keyring";

/// The filesystem a pool is, as the kernel calls it: a runtime vault's
/// directory on anything else is not on the pool.
const BTRFS: i128 = 0x9123_683E;

/// Why the vault did not open.
#[derive(Debug, thiserror::Error)]
enum Failure {
    /// The unit names no way, or one this keyring does not know.
    #[error("the unit says to open the vault by {0:?}; the ways are `passphrase` and `hypervisor`")]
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
    /// The runtime vault did not open, or could not be made.
    #[error(transparent)]
    Runtime(#[from] runtime::Failure),
    /// A table of credentials cannot be read.
    #[error("the tables at {TABLES} cannot be read")]
    Tables(#[source] std::io::Error),
    /// Nor read as one.
    #[error("a table at {TABLES}")]
    Credentials(#[from] credentials::Malformed),
    /// A socket could not be made.
    #[error("the socket at {0} cannot be made")]
    Socket(&'static str, #[source] std::io::Error),
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let [command, entry, file] = arguments.as_slice()
        && command == "keep"
    {
        return hand_over(Path::new(keep::SOCKET), entry, Path::new(file));
    }
    let notify_socket = std::env::var("NOTIFY_SOCKET").ok();
    let runtime = arguments.get(1).map(PathBuf::from);
    let held = open(
        arguments.first().map(String::as_str),
        notify_socket.as_deref(),
    )
    .and_then(|(vault, entries)| {
        answer(vault, entries, runtime.as_deref(), notify_socket.as_deref())
    })
    .and_then(|(vault, status)| hold(&vault, &status, notify_socket.as_deref()));
    let Err(failure) = held;
    // To the console as well as the journal, as the unit sets it up: this is
    // the reason the machine stops, and the journal has it as critical.
    say!(Priority::Critical, "{}", atomos_journal::said(&failure));
    ExitCode::FAILURE
}

/// Hands `file` to the keyring at `socket` to keep as `entry`, and takes it
/// -- and its public half beside it, where there is one -- from where it was
/// once it is kept: what a unit that makes something the vault keeps runs.
fn hand_over(socket: &Path, entry: &str, file: &Path) -> ExitCode {
    let secret = match std::fs::read(file) {
        Ok(secret) => zeroize::Zeroizing::new(secret),
        Err(error) => {
            say!(
                Priority::Error,
                "{} cannot be read: {error}",
                file.display()
            );
            return ExitCode::FAILURE;
        }
    };
    match keep::hand_over(socket, entry, &secret) {
        Ok(Ok(())) => {
            let public = PathBuf::from(format!("{}.pub", file.display()));
            for taken in [file, public.as_path()] {
                if let Err(error) = std::fs::remove_file(taken)
                    && error.kind() != std::io::ErrorKind::NotFound
                {
                    say!(
                        Priority::Error,
                        "{entry} was kept, and {} could not be taken away: {error}",
                        taken.display()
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
            say!(Priority::Error, "{entry} was not kept: {error}");
            ExitCode::FAILURE
        }
        Err(error) => {
            say!(
                Priority::Error,
                "the keyring at {} did not answer: {error}",
                socket.display()
            );
            ExitCode::FAILURE
        }
    }
}

/// Opens the vault the way `way` names: the vault, and how many entries it
/// holds.
fn open(way: Option<&str>, notify_socket: Option<&str>) -> Result<(Vault, usize), Failure> {
    let status = |status: &str| {
        // A status nobody reads is no reason to stop.
        let _ = notify::notify(notify_socket, &format!("STATUS={status}"));
    };
    let written = std::fs::read_to_string(VAULT).map_err(Failure::Unreadable)?;
    let vault = match way {
        Some("hypervisor") => {
            status("Opening the vault with the hypervisor's credential");
            let directory = std::env::var_os("CREDENTIALS_DIRECTORY");
            let passphrase = hypervisor::passphrase(directory.as_deref().map(Path::new))?;
            Vault::open(&written, &passphrase)?
        }
        Some("passphrase") => loop {
            status("Asking for the vault's passphrase");
            let answer = ask::ask(
                Path::new(ask::QUESTIONS),
                Path::new(PRIVATE),
                "atomos: the passphrase of this machine's vault",
            )
            .map_err(Failure::Asking)?;
            let ask::Answer::Given(passphrase) = answer else {
                return Err(Failure::Withdrawn);
            };
            status("Opening the vault");
            match Vault::open(&written, &passphrase) {
                Ok(vault) => break vault,
                Err(atomos_vault::Error::Passphrase) => {
                    say!(
                        Priority::Warning,
                        "that passphrase does not open the vault; asked again"
                    );
                }
                Err(other) => return Err(Failure::Vault(other)),
            }
        },
        other => return Err(Failure::Way(other.unwrap_or_default().to_owned())),
    };
    let entries = Vault::names(&written).map_or_default(|names| names.len());
    Ok((vault, entries))
}

/// Opens the machine's runtime vault in `runtime` -- or in memory, where
/// there is none -- and makes the sockets that give and keep its entries,
/// then says it is ready: the vault, and what the keyring's status says now.
fn answer(
    vault: Vault,
    entries: usize,
    runtime: Option<&Path>,
    notify_socket: Option<&str>,
) -> Result<(Arc<Vault>, String), Failure> {
    let place = place(runtime, on_a_pool);
    let kept = Kept::open(
        place,
        vault.runtime_key()?,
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
    let vault = Arc::new(vault);
    let kept = Arc::new(Mutex::new(kept));
    let giving =
        UnixListener::bind(give::SOCKET).map_err(|error| Failure::Socket(give::SOCKET, error))?;
    let keeping =
        UnixListener::bind(keep::SOCKET).map_err(|error| Failure::Socket(keep::SOCKET, error))?;
    // The internal CA's intermediate, issued afresh at every start where a
    // unit is to be given it (Q-201). Without it that unit is given nothing,
    // and the rest is answered as ever. For as long as the periods the
    // environment says -- short only in the long run (Q-266).
    let periods = Periods::running();
    let issued =
        match issue::issued_lasting(&table, &vault, std::time::SystemTime::now(), periods.lasts) {
            Ok(issued) => {
                if !issued.is_empty() {
                    say!(
                        Priority::Info,
                        "issued the internal CA's servers' intermediate for this boot"
                    );
                }
                issued
            }
            Err(error) => {
                say!(Priority::Error, "{error}");
                issue::Issued::default()
            }
        };
    let watching = !issued.is_empty();
    let issued = Arc::new(RwLock::new(issued));
    let giver = give::Giver {
        table: table.clone(),
        vault: Arc::clone(&vault),
        kept: Arc::clone(&kept),
        issued: Arc::clone(&issued),
        user: give::ROOT,
        unit_of: peer::unit_of,
    };
    // It looks at once, so that a root about to end is said at every boot.
    if watching {
        let watch =
            watch::Watch::new(table.clone(), Arc::clone(&vault), issued, None).keeping(periods);
        std::thread::spawn(move || watch::keep(watch));
    }
    let keeper = keep::Keeper {
        table,
        vault: Arc::clone(&vault),
        kept,
        unit_of: peer::unit_of,
    };
    std::thread::spawn(move || give::serve(&giving, &giver));
    std::thread::spawn(move || keep::serve(&keeping, &keeper));
    let _ = notify::notify(notify_socket, &format!("READY=1\nSTATUS={open}"));
    Ok((vault, open))
}

/// Where the runtime vault is kept: in `runtime`, where that is on a pool
/// as `pooled` finds, else in memory.
fn place(runtime: Option<&Path>, pooled: impl Fn(&Path) -> bool) -> Place {
    match runtime {
        // A machine with no pool keeps nothing, as it is meant to (Q-114).
        None => Place::Memory,
        Some(directory) if pooled(directory) => Place::File(directory.join(runtime::FILE)),
        Some(directory) => {
            say!(
                Priority::Warning,
                "the runtime vault's pool is not mounted at {}: what this machine keeps -- its SSH \
                 host key -- is kept in memory, and is gone when it stops",
                directory.display()
            );
            Place::Memory
        }
    }
}

/// Whether `directory` is on a pool -- a btrfs filesystem, which the image's
/// own is not -- rather than the empty directory its mount would cover.
fn on_a_pool(directory: &Path) -> bool {
    rustix::fs::statfs(directory).is_ok_and(|found| i128::from(found.f_type) == BTRFS)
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
/// NetworkManager for the secrets the table beside its profiles names -- or,
/// where there is no table, nobody.
fn hold(
    vault: &Arc<Vault>,
    open: &str,
    notify_socket: Option<&str>,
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
    if table.is_empty() {
        loop {
            std::thread::park();
        }
    }
    let known = || {
        let _ = notify::notify(
            notify_socket,
            &format!("STATUS={open}; NetworkManager asks it for its networks' secrets"),
        );
    };
    loop {
        // The system bus is there from early on and stays; if it goes, it
        // is asked for again, and NetworkManager with it.
        let Err(error) = networkmanager::answer(None, Arc::clone(vault), table.clone(), &known);
        say!(
            Priority::Warning,
            "the system bus: {error}; asked again in a second"
        );
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use atomos_keyring::runtime::{self, Place};

    use super::{Failure, hand_over, place, tables};

    fn directory() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-keyring-main-")
            .tempdir()
            .expect("a directory of the test's own")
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
        let at = directory();
        let socket = at.path().join("keep");
        let answered = keyring(&socket, "kept\n");
        let (file, public) = made(at.path());
        assert_eq!(hand_over(&socket, "ssh_host_key", &file), ExitCode::SUCCESS);
        assert_eq!(answered.join().expect("answered"), b"ssh_host_key\nprivate");
        assert!(!file.exists() && !public.exists());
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

    #[test]
    fn the_runtime_vault_is_kept_on_its_pool_and_in_memory_without_one() {
        let at = Path::new("/var/lib/atomos/runtime");
        assert_eq!(place(None, |_| true), Place::Memory);
        assert_eq!(
            place(Some(at), |_| true),
            Place::File(at.join(runtime::FILE))
        );
        assert_eq!(place(Some(at), |_| false), Place::Memory);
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
}

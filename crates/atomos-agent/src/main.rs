// SPDX-License-Identifier: Apache-2.0

//! The agent: the one process on a running machine that holds its vault open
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
//! Once it is open, it answers NetworkManager for the secrets its profiles
//! leave to an agent (decision 0032) -- the library beside this program. A
//! service's own entry through its socket comes later
//! ([the vault at boot](../../../docs/planning/the-vault-at-boot.md)).
//!
//! This is the thirteenth crate, and it exists because the responsibility is
//! genuinely new. Folding it into `atomos-vault` would have put a process that
//! answers other processes behind a name nobody would think to audit for it
//! -- see `Q-015`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod ask;
mod credential;
mod notify;

use std::convert::Infallible;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use atomos_agent::networkmanager;
use atomos_agent::secrets::{self, TABLE};
use atomos_vault::Vault;

/// Where the image carries the vault: the file beside the configuration, as
/// it was written, every entry sealed.
const VAULT: &str = "/usr/lib/atomos/vault";

/// Where the answer to a question for the passphrase comes to: the agent's
/// runtime directory, which only root may enter.
const PRIVATE: &str = "/run/atomos-agent";

/// Why the vault did not open.
#[derive(Debug, thiserror::Error)]
enum Failure {
    /// The unit names no way, or one this agent does not know.
    #[error("the unit says to open the vault by {0:?}; the ways are `passphrase` and `hypervisor`")]
    Way(String),
    /// The image carries no vault, or one that cannot be read.
    #[error("the vault at {VAULT} cannot be read: {0}")]
    Unreadable(#[source] std::io::Error),
    /// The hypervisor's credential gave no passphrase.
    #[error(transparent)]
    Credential(#[from] credential::Missing),
    /// The password agents could not be asked.
    #[error("the passphrase could not be asked for: {0}")]
    Asking(#[source] std::io::Error),
    /// Asking was given up: nobody will type it.
    #[error("asking for the passphrase was given up, and nothing opens the vault without it")]
    Withdrawn,
    /// The vault refused.
    #[error("the vault does not open: {0}")]
    Vault(#[from] atomos_vault::Error),
    /// The table of NetworkManager's secrets cannot be read.
    #[error("the table at {TABLE} cannot be read: {0}")]
    Table(#[source] std::io::Error),
    /// Nor read as one.
    #[error(transparent)]
    Malformed(#[from] secrets::Malformed),
    /// It names an entry the vault does not hold, which the build checked.
    #[error("the table at {TABLE} names {0}, which the vault does not hold")]
    NotHeld(String),
}

fn main() -> ExitCode {
    let notify_socket = std::env::var("NOTIFY_SOCKET").ok();
    let held = open(std::env::args().nth(1).as_deref(), notify_socket.as_deref())
        .and_then(|(vault, status)| hold(vault, &status, notify_socket.as_deref()));
    let Err(failure) = held;
    // To the console as well as the journal, as the unit sets it up: this is
    // the reason the machine stops.
    eprintln!("atomos-agent: {failure}");
    ExitCode::FAILURE
}

/// Opens the vault the way `way` names, and says so: the vault, and what the
/// agent's status says now.
fn open(way: Option<&str>, notify_socket: Option<&str>) -> Result<(Vault, String), Failure> {
    let status = |status: &str| {
        // A status nobody reads is no reason to stop.
        let _ = notify::notify(notify_socket, &format!("STATUS={status}"));
    };
    let written = std::fs::read_to_string(VAULT).map_err(Failure::Unreadable)?;
    let vault = match way {
        Some("hypervisor") => {
            status("Opening the vault with the hypervisor's credential");
            let directory = std::env::var_os("CREDENTIALS_DIRECTORY");
            let passphrase = credential::passphrase(directory.as_deref().map(Path::new))?;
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
                    eprintln!("atomos-agent: that passphrase does not open the vault; asked again");
                }
                Err(other) => return Err(Failure::Vault(other)),
            }
        },
        other => return Err(Failure::Way(other.unwrap_or_default().to_owned())),
    };
    let entries = Vault::names(&written)
        .map(|names| names.len())
        .unwrap_or_default();
    let open = format!("The vault is open, {entries} entries");
    let _ = notify::notify(notify_socket, &format!("READY=1\nSTATUS={open}"));
    Ok((vault, open))
}

/// Holds the open vault until systemd stops the agent, answering
/// NetworkManager for the secrets the table beside its profiles names -- or,
/// where there is no table, nobody.
fn hold(vault: Vault, open: &str, notify_socket: Option<&str>) -> Result<Infallible, Failure> {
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
    let vault = Arc::new(vault);
    let known = || {
        let _ = notify::notify(
            notify_socket,
            &format!("STATUS={open}; NetworkManager asks it for its networks' secrets"),
        );
    };
    loop {
        // The system bus is there from early on and stays; if it goes, it
        // is asked for again, and NetworkManager with it.
        let Err(error) = networkmanager::answer(None, Arc::clone(&vault), table.clone(), &known);
        eprintln!("atomos-agent: the system bus: {error}; asked again in a second");
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

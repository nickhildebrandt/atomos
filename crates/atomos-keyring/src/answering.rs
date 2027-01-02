// SPDX-License-Identifier: Apache-2.0

//! The keyring proper's answering, once its vault is open: the device
//! vault held as the start finds it -- in memory at once on a machine with
//! no pool, not placed yet where a pool keeps it, and placed at the
//! question of the start's two units (the coordinator's K3 of 2026-12-30;
//! roadmap M5.284) -- the credential tables read, what the keyring issues
//! at its start, and the sockets that give, keep and decide served. The
//! early unit is not here: it is earlywindow's (coretech-r80's bound of
//! `main.rs`, cut by meaning).

use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use atomos_journal::message::keyring::KEYRING_DEVICE_VAULT_IN_MEMORY;
use atomos_journal::notify::Systemd;
use atomos_journal::{Journal, Priority};
use atomos_keyring::credentials;
use atomos_keyring::device_vault::{self, Kept, MARKS, Place, Status};
use atomos_keyring::periods::Periods;
use atomos_keyring::{PROCESSES, decided, give, issue, keep, watch};
use atomos_vault::CREDENTIAL_TABLES as TABLES;
use atomos_vault::Vault;

use crate::Failure;

/// Holds the device vault -- in memory at once where there is no pool at
/// all; where a pool keeps it in `kept_in`, not placed yet, opened once the
/// start's two units ask, each after the job of its mount (the
/// coordinator's K3 of 2026-12-30) -- and makes the sockets that give and
/// keep its entries, and, where a pool keeps it, the one the start's two
/// units ask at, which places it and says whether a device vault not there
/// is made or lost ([`decided`]): the vault, and what the keyring's status
/// says now, which `hold` says ready with and the start's word on the
/// device vault may change (told `systemd`). What it issues lasts, and is
/// watched, as `periods` say. What it says is said in `journal`; what the
/// sockets' threads say, in the process's.
pub(crate) fn answer(
    vault: Vault,
    (entries, periods): (usize, Periods),
    kept_in: Option<&Path>,
    systemd: &Systemd,
    journal: &mut dyn Journal,
) -> Result<(Arc<Vault>, Arc<Mutex<Status>>), Failure> {
    let mut kept = kept_at_start(kept_in, &vault, Some(PathBuf::from(MARKS)), journal)?;
    let table = tables(Path::new(TABLES))?;
    // The servers' certificates, issued afresh at every start from the
    // machine's issuing intermediate where a unit is to be given one
    // (Q-485), and each router pair member's certificate, kept as it is
    // issued and given from what was kept where it is not (decision 0128)
    // -- once the device vault is placed, in memory at once. What does not
    // issue is given to nobody, and the rest is answered as ever. For as
    // long as the periods the configuration says -- short only in the long
    // run (Q-266).
    let now = std::time::SystemTime::now();
    let (mut issued, mut said, unissued) = issue::issued_at_start(&table, &vault, now, periods);
    if kept.place().is_some() {
        said.extend(issue::kept_as_placed(
            &table,
            &mut issued,
            &unissued,
            &mut kept,
        ));
    }
    for (priority, message, line) in said {
        journal.say(priority, message, line);
    }
    let watching = issue::watched_from_the_start(&issued, kept.is_unplaced(), &unissued);
    let vault = Arc::new(vault);
    let open = Arc::new(Mutex::new(Status::new(kept.status(entries))));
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
    // It looks at once, so that an authority about to end is said at every
    // boot.
    if watching {
        let watch = watch::Watch::new(
            table.clone(),
            Arc::clone(&vault),
            Arc::clone(&issued),
            periods,
            None,
        )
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
            placing: decided::Placing {
                vault: Arc::clone(&vault),
                table: table.clone(),
                issued: Arc::clone(&issued),
                unissued,
                pooled: device_vault::on_a_pool,
            },
        };
        std::thread::spawn(move || {
            decided::serve(&deciding, &decider, &mut atomos_journal::Process);
        });
    }
    let keeper = keep::Keeper {
        patience: keep::PATIENCE,
        table,
        vault: Arc::clone(&vault),
        kept,
        processes: PathBuf::from(PROCESSES),
    };
    std::thread::spawn(move || give::serve(&giving, &giver, &mut atomos_journal::Process));
    std::thread::spawn(move || keep::serve(&keeping, &keeper, &mut atomos_journal::Process));
    Ok((vault, open))
}

/// The device vault as the keyring starts: on a machine with no pool at
/// all -- `kept_in` none -- made in memory at once, which is said in
/// `journal` (Q-114); where a pool keeps it in `kept_in`, not placed yet:
/// opened once its mount has ended, at the question of the start's two
/// units ([`decided`]), and never in memory in its place
/// (D-20261225-0413-3, D-20261230-0055; the coordinator's K3 of
/// 2026-12-30); marking what it holds in `marks`, where given. Fails where
/// its key is not derived, or it is not made in memory.
fn kept_at_start(
    kept_in: Option<&Path>,
    vault: &Vault,
    marks: Option<PathBuf>,
    journal: &mut dyn Journal,
) -> Result<Kept, Failure> {
    let key = vault.device_vault_key()?;
    // Its anchor in the TPM, which a file is held to as it is placed;
    // never asked in memory.
    let anchor = Box::new(atomos_tpm::anchor::OnDevice {
        device: atomos_cryptography::tpm::Device::Kernel,
        anchor: atomos_tpm::anchor::Anchor::DEVICE_VAULT,
    });
    Ok(match kept_in {
        // A machine with no pool keeps nothing, as it is meant to (Q-114).
        None => {
            journal.say(
                Priority::Info,
                &KEYRING_DEVICE_VAULT_IN_MEMORY,
                "this machine has no pool: what it keeps -- its SSH host key -- is kept in \
                 memory, and is gone when it stops (Q-114)",
            );
            Kept::open(Place::Memory, key, vault, marks, anchor)?
        }
        Some(directory) => Kept::unplaced(directory.to_owned(), key, marks, anchor),
    })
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

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_cryptography::password::Cost;
    use atomos_journal::message::keyring::KEYRING_DEVICE_VAULT_IN_MEMORY;
    use atomos_journal::{Priority, Recording};
    use atomos_keyring::device_vault::Place;
    use atomos_secret::SecretBox;
    use atomos_vault::Vault;

    use super::{Failure, kept_at_start, tables};

    /// A directory of the test's own, shallow (§5d rule 31).
    fn directory() -> atomos_testkit::shallow::Directory {
        atomos_testkit::shallow::directory("keyring-answering")
            .expect("a directory of the test's own")
    }

    /// A passphrase of `text`.
    fn phrase(text: &str) -> SecretBox<str> {
        SecretBox::new(Box::from(text))
    }

    /// Verifies: D-20261225-0413-3, REQ-VAULT-344. Technique: decision
    /// table over the directory configured (none, a pool's). Oracle: Q-114
    /// -- a machine with no pool at all keeps the device vault in memory,
    /// and says so -- and the coordinator's K3 of 2026-12-30 with
    /// D-20261230-0055: where a pool keeps it, the keyring opens nothing of
    /// it as it starts, in memory least of all, and says nothing; it is
    /// placed at the start's units' question (`Kept::placed`).
    #[test]
    fn the_device_vault_is_in_memory_without_a_pool_and_waits_for_its_pool_with_one() {
        let mut heard = Recording::default();
        let vault = Vault::create(&phrase("right"), Cost::FLOOR).expect("a vault");
        let at = Path::new("/var/lib/atomos-keyring/vault");
        let kept = kept_at_start(Some(at), &vault, None, &mut heard).expect("held");
        assert!(kept.is_unplaced() && kept.place().is_none(), "{kept:?}");
        assert!(heard.entries.is_empty(), "{heard:?}");
        let kept = kept_at_start(None, &vault, None, &mut heard).expect("made in memory");
        assert_eq!(kept.place(), Some(&Place::Memory));
        assert_eq!(heard.said(), [KEYRING_DEVICE_VAULT_IN_MEMORY.id]);
        assert_eq!(heard.entries[0].priority, Priority::Info);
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

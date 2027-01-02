// SPDX-License-Identifier: Apache-2.0

//! What the keyring gives the units systemd starts (Q-128): an entry of the
//! vault, as a credential.
//!
//! A unit says `LoadCredential=<credential>:/run/atomos-keyring/give`, and when
//! it starts, systemd connects here and reads the credential into that unit's
//! own credential directory -- in memory, never on a disk, and the unit's
//! alone. Which unit is asking, systemd says in the name it gives its end of
//! the connection: `<random>/unit/<unit>/<credential>`. It connects from the
//! process it starts the unit with, before that becomes the unit's program:
//! as root, and already in the unit's control group. A name is believed only
//! where the kernel says the same of the process on the other end -- root,
//! and in the unit of the system's manager it names, read by the process's
//! pidfd and the process still there after (`atomos-peer`, decision 0216)
//! -- because anybody could give their end any name. A credential the table
//! says the unit's own program takes itself (`take`) is given to a process
//! of that unit whatever its user: the SSH host key agent's host key, taken
//! once a boot by the agent's program, so that no restart of the agent asks
//! a keyring that has ended (the coordinator's ruling on speed-r15 D-1 (a),
//! 2026-12-31).
//! The table says which entry each unit's credential is; anything else is
//! given nothing. A pool's key is no entry: it is derived from the vault for
//! the pool the table names, each time it is asked for (Q-131).

use std::cell::RefCell;
use std::io::Write as _;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, RwLock, TryLockError};
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;
use atomos_journal::entry::Entry;
use atomos_journal::message::keyring::{KEYRING_CREDENTIAL_GIVEN, KEYRING_CREDENTIAL_NOT_GIVEN};
use atomos_journal::{Journal, Priority};
use atomos_secret::Buffer;
use atomos_vault::Vault;

use crate::credentials::Table;
use crate::device_vault::Kept;

/// Where systemd asks.
pub const SOCKET: &str = "/run/atomos-keyring/give";

/// The socket at `path`, bound, made one that a unit's own program may
/// connect to whatever its user -- a user of the moment's, which takes a
/// credential itself (`take`, [`Table::taken`]): read and written by
/// anyone (`0666`). Its directory, the keyring's runtime directory, stays
/// root's alone (`0700`), so that it is reached only by a unit shown it in
/// a `/run` of its own; and whoever asks is told apart by the unit its
/// process runs in and the table, never by its user alone ([`Giver`]).
///
/// # Errors
///
/// Where its mode cannot be set.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the socket the keyring has just bound, reached by a unit's own program whatever its user"
)]
pub fn reachable(path: &std::path::Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))
}

/// How long a credential may take to be read before the connection is let
/// go: systemd reads at once.
const PATIENCE: Duration = Duration::from_secs(10);

/// What is given, and to whom.
#[derive(Debug)]
pub struct Giver {
    /// Which unit's credential is which entry.
    pub table: Table,
    /// The vault the image carries.
    pub vault: Arc<Vault>,
    /// The device vault.
    pub kept: Arc<Mutex<Kept>>,
    /// What the keyring issued: the internal CA's intermediate, where the
    /// table gives it -- when it started, and again where the watch issued
    /// another.
    pub issued: Arc<RwLock<crate::issue::Issued>>,
    /// The user systemd sets a unit's credentials up as: [`ROOT`] -- or,
    /// where a test is the one asking, the test's.
    pub user: u32,
    /// Where the kernel's processes are read, the unit a process is in
    /// among them: [`crate::PROCESSES`] -- or, where a test is the one
    /// asking, a directory of the test's own that says the unit it stands
    /// for.
    pub processes: PathBuf,
}

/// Root's user id: what systemd's process for a unit runs as until it is the
/// unit's program, whatever user the unit then is.
pub const ROOT: u32 = 0;

/// Answers whoever connects to `listener` for as long as it is there, each
/// in turn: the credential, or nothing -- each write waiting no longer than
/// `PATIENCE`, which no signal ends sooner.
///
/// What it gives is said in `journal` as an audit record, and what it
/// refuses as a warning; a connection that could not be accepted is waited
/// out and said as [`atomos_serving::accepting`] has it.
pub fn serve(listener: &UnixListener, giver: &Giver, journal: &mut dyn Journal) {
    let journal = RefCell::new(journal);
    #[expect(
        clippy::disallowed_methods,
        reason = "a failed accept's backoff (atomos_serving::accepting): the descriptor or the \
                  memory it wanted comes back when something is closed, which no event says"
    )]
    crate::serving::serve(
        listener
            .incoming()
            .map(|stream| stream.map(|stream| Uninterrupted::new(stream, PATIENCE))),
        SOCKET,
        |mut stream| match give(&mut stream, giver) {
            Ok(said) => journal
                .borrow_mut()
                .record(&Entry::new(Priority::Info, &KEYRING_CREDENTIAL_GIVEN, &said).audited()),
            // Closed with nothing written: the unit's credential is empty,
            // never somebody else's.
            Err(why) => journal.borrow_mut().say(
                Priority::Warning,
                &KEYRING_CREDENTIAL_NOT_GIVEN,
                format_args!("a credential was not given: {}", atomos_error::said(&why)),
            ),
        },
        std::thread::sleep,
        &journal,
    );
}

/// The unit and the credential it asks for, in the name systemd gives its end
/// of the connection: `<random>/unit/<unit>/<credential>`.
#[must_use]
pub fn asked(name: &[u8]) -> Option<(&str, &str)> {
    let name = std::str::from_utf8(name).ok()?;
    let (_, rest) = name.split_once("/unit/")?;
    let (unit, credential) = rest.split_once('/')?;
    (!unit.is_empty() && !credential.is_empty() && !credential.contains('/'))
        .then_some((unit, credential))
}

atomos_error::error! {
    /// Why a unit was not given its credential.
    #[derive(Debug)]
    enum Error {
        /// Who asked was refused before anything else was asked of it: not
        /// named, or gone, or its group not read.
        #[error(transparent)]
        Untold(#[from] atomos_peer::Refusal),
        /// Asked as another user than systemd's.
        #[error(
            "process {pid} of user {user} asked, and systemd sets a unit's credentials up as user \
             {expected}"
        )]
        Stranger {
            /// The process, as numbered while it was judged.
            pid: u32,
            /// Its user.
            user: u32,
            /// systemd's.
            expected: u32,
        },
        /// Where systemd asked from could not be told.
        #[error("where systemd asked from could not be told: {why}")]
        Unaddressed {
            /// What the system said.
            why: std::io::Error,
        },
        /// systemd's end of the connection names nothing.
        #[error("systemd's end of the connection names no unit and credential")]
        Unnamed,
        /// Asked for another unit's credential than its own.
        #[error(
            "process {pid} asked for {unit}'s credential {credential}, and is in {}",
            within.as_deref().unwrap_or("no unit of the system's manager")
        )]
        Elsewhere {
            /// The process, as numbered while it was judged.
            pid: u32,
            /// The unit it named.
            unit: String,
            /// The credential.
            credential: String,
            /// The unit it is in.
            within: Option<String>,
        },
        /// A credential no entry is for.
        #[error("{unit} asked for its credential {credential}, which no entry is for")]
        Ungiven {
            /// The unit.
            unit: String,
            /// The credential.
            credential: String,
        },
        /// The internal CA's, which was not issued.
        #[error(
            "{unit}'s credential {credential} is the internal CA's {entry}, which was not issued: the \
             journal said why when the keyring started"
        )]
        Unissued {
            /// The unit.
            unit: String,
            /// The credential.
            credential: String,
            /// The CA's entry.
            entry: String,
        },
        /// Its entry is the device vault's, which is not open at this start.
        #[error("{unit}'s credential {credential}: {}", atomos_error::said(why))]
        Shut {
            /// The unit.
            unit: String,
            /// The credential.
            credential: String,
            /// Why the device vault is not open.
            why: crate::device_vault::Failure,
        },
        /// The entry could not be had.
        #[error("{unit}'s credential {credential}: {why}")]
        Unopened {
            /// The unit.
            unit: String,
            /// The credential.
            credential: String,
            /// What the vault said.
            why: atomos_vault::Error,
        },
        /// The unit did not take it.
        #[error("{unit}'s credential {credential} was not taken: {why}")]
        Untaken {
            /// The unit.
            unit: String,
            /// The credential.
            credential: String,
            /// What the system said.
            why: std::io::Error,
        },
    }
}

/// Gives the unit on the other end of `stream` its credential, and says so:
/// the process that asked judged first -- the system unit it runs in, by
/// its pidfd ([`atomos_peer::Caller::system_unit`]) --, then answered.
fn give(stream: &mut Uninterrupted<UnixStream>, giver: &Giver) -> Result<String, Error> {
    let judged = atomos_peer::Caller::of(stream.get_ref())?.system_unit(&giver.processes)?;
    handed(stream, giver, &judged)
}

/// [`give`] to a caller `judged`: systemd's user, in the unit its end of
/// the connection names.
fn handed(
    stream: &mut Uninterrupted<UnixStream>,
    giver: &Giver,
    judged: &atomos_peer::Judged<Option<atomos_peer::unit::Placement>>,
) -> Result<String, Error> {
    let address = stream
        .get_ref()
        .peer_addr()
        .map_err(|why| Error::Unaddressed { why })?;
    let (unit, credential) = address
        .as_abstract_name()
        .and_then(asked)
        .ok_or(Error::Unnamed)?;
    // systemd's user, as it sets a unit's credentials up -- or, for a
    // credential the unit's own program takes itself (`take`), the user
    // its unit runs as: the unit it is in is held below either way.
    let user = judged.user().uid();
    if user != giver.user && !giver.table.taken(unit, credential) {
        return Err(Error::Stranger {
            pid: judged.pid(),
            user,
            expected: giver.user,
        });
    }
    // The name is the asker's to choose; the unit it is in is not.
    let within = judged
        .verdict()
        .as_ref()
        .map(|placement| placement.unit.clone());
    if within.as_deref() != Some(unit) {
        return Err(Error::Elsewhere {
            pid: judged.pid(),
            unit: unit.to_owned(),
            credential: credential.to_owned(),
            within,
        });
    }
    let entry = giver
        .table
        .given(unit, credential)
        .ok_or_else(|| Error::Ungiven {
            unit: unit.to_owned(),
            credential: credential.to_owned(),
        })?;
    let issued = giver
        .issued
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .get(entry)
        .map(|issued| Buffer::from(issued.expose_secret()));
    // Why the device vault is not open, asked once and let go at once.
    let shut = giver
        .kept
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .shut();
    let secret = if let Some(issued) = issued {
        issued
    } else if let Some(why) = shut.filter(|_| crate::issue::of_a_member(&giver.table, entry)) {
        // A pair member's certificate not issued at this start, where the
        // device vault that keeps the one issued before is not open -- not
        // placed yet, or refused: refused as the device vault is, never
        // taken for one the keyring cannot issue (decision 0128, F11).
        return Err(Error::Shut {
            unit: unit.to_owned(),
            credential: credential.to_owned(),
            why,
        });
    } else if crate::issue::issues(entry) {
        return Err(Error::Unissued {
            unit: unit.to_owned(),
            credential: credential.to_owned(),
            entry: entry.to_owned(),
        });
    } else {
        let kept = giver.kept.lock().unwrap_or_else(PoisonError::into_inner);
        held(&giver.table, &giver.vault, &kept, entry).map_err(|unheld| match unheld {
            Unheld::Shut(why) => Error::Shut {
                unit: unit.to_owned(),
                credential: credential.to_owned(),
                why,
            },
            Unheld::Unopened(why) => Error::Unopened {
                unit: unit.to_owned(),
                credential: credential.to_owned(),
                why,
            },
        })?
    };
    stream
        .write_all(secret.expose_secret())
        .map_err(|why| Error::Untaken {
            unit: unit.to_owned(),
            credential: credential.to_owned(),
            why,
        })?;
    Ok(format!("{unit} was given its credential {credential}"))
}

atomos_error::error! {
    /// Why an entry is not to be had.
    #[derive(Debug)]
    pub enum Unheld {
        /// It is the device vault's, which is not open at this start.
        #[error(transparent)]
        Shut(crate::device_vault::Failure),
        /// The vault that holds it could not give it.
        #[error(transparent)]
        Unopened(atomos_vault::Error),
    }
}

/// The secret of `entry`, from the one vault that holds it -- the one rule
/// every answer of the keyring's takes an entry by, the credentials it
/// gives systemd and the network secrets it answers the atomos Network
/// Manager ([`crate::networks`]): a pool's key derived for the pool the
/// entry names, as it is asked for; an entry the device vault holds from
/// it; any other from the vault the image carries, `vault`. An entry
/// `table` names as a unit's to keep, where the device vault `kept` is not
/// open, is refused as the device vault is (D-20261225-0413-3), never
/// looked for in the vault the image carries.
pub(crate) fn held(
    table: &Table,
    vault: &Vault,
    kept: &Kept,
    entry: &str,
) -> Result<Buffer, Unheld> {
    if let Some(why) = kept.shut()
        && table.kept_entry(entry)
        && !vault.holds(entry)
    {
        return Err(Unheld::Shut(why));
    }
    if let Some(pool) = entry.strip_prefix(crate::credentials::POOL_KEY) {
        vault
            .pool_key(pool)
            .map(|key| Buffer::from(&key.expose_secret()[..]))
    } else if kept.holds(entry) {
        kept.get(entry)
    } else {
        vault.get(entry)
    }
    .map_err(Unheld::Unopened)
}

atomos_error::error! {
    /// Why `held_beside` gave no secret.
    #[derive(Debug)]
    pub enum Beside {
        /// `held`'s refusal: [`Unheld`].
        #[error(transparent)]
        Unheld(#[from] Unheld),
        /// The device vault is held by another of the keyring's threads -- a
        /// credential given, an entry decided or kept, a member's issue, or a
        /// write to its pool, which may hang as long as the pool does: which
        /// one is not known, and it is not waited for, so that the one thread
        /// that answers goes on answering.
        #[error(
            "the device vault is held by another of the keyring's threads (a credential given, a \
         keep, or a write to its pool, which may hang)"
        )]
        Busy,
    }
}

/// [`held`] by the same rule, with the device vault `kept` looked at only
/// where the entry may be the device vault's, and never waited for: an
/// entry the vault the image carries holds -- which the device vault never
/// holds too (its two halves never share a name) -- is taken from that
/// vault at once, and one that may be the device vault's is refused
/// [`Beside::Busy`] while another holds its lock. A pool that hangs while
/// the device vault writes to it, holding its lock, so holds back no
/// secret of the project's and no ask after it (D-20261225-0413-3: those
/// are answered whatever the pool does); the asker asks the device vault's
/// again after its wait.
pub(crate) fn held_beside(
    table: &Table,
    vault: &Vault,
    kept: &Mutex<Kept>,
    entry: &str,
) -> Result<Buffer, Beside> {
    if !entry.starts_with(crate::credentials::POOL_KEY) && vault.holds(entry) {
        return Ok(vault.get(entry).map_err(Unheld::Unopened)?);
    }
    let kept = match kept.try_lock() {
        Ok(kept) => kept,
        Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(TryLockError::WouldBlock) => return Err(Beside::Busy),
    };
    Ok(held(table, vault, &kept, entry)?)
}

#[cfg(test)]
mod tests {
    use super::asked;

    /// Verifies: the socket that gives secrets is one a unit's own program
    /// may connect to whatever its user, which the unit taking a credential
    /// itself needs (the coordinator's ruling on speed-r15 D-1 (a),
    /// 2026-12-31). Technique: scenario. Oracle: unix(7) -- connecting to a
    /// socket needs write permission on it.
    #[test]
    fn the_socket_that_gives_is_reachable_by_any_user() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = atomos_testkit::shallow::directory("give").expect("a directory");
        let path = directory.path().join("give");
        let _listener = std::os::unix::net::UnixListener::bind(&path).expect("bound");
        super::reachable(&path).expect("its mode set");
        let mode = std::fs::metadata(&path)
            .expect("there")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o666);
        assert!(super::reachable(&directory.path().join("absent")).is_err());
    }

    #[test]
    fn the_unit_and_credential_are_read_from_systemd_s_name() {
        assert_eq!(
            asked(b"a3f1c2d4e5f60718/unit/ssh.service/ssh_host_ed25519_key"),
            Some(("ssh.service", "ssh_host_ed25519_key"))
        );
        for name in [
            &b"a3f1/unit/ssh.service"[..],
            b"a3f1/unit//key",
            b"a3f1/unit/ssh.service/",
            b"a3f1/unit/ssh.service/a/b",
            b"a3f1/service/ssh.service/key",
            b"\xff/unit/ssh.service/key",
        ] {
            assert_eq!(asked(name), None, "{name:?}");
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// The name is the asker's to choose: whatever it is, it is read as a
        /// unit and a credential or not at all, and what is read is in it.
        #[test]
        fn any_name_is_read_or_refused(name in proptest::collection::vec(proptest::num::u8::ANY, 0..120)) {
            if let Some((unit, credential)) = asked(&name) {
                proptest::prop_assert!(!unit.is_empty() && !credential.is_empty());
                proptest::prop_assert!(!credential.contains('/'));
            }
        }

        /// A name systemd makes is read back as the unit and credential in it.
        #[test]
        fn systemd_s_name_is_read_back(
            random in "[0-9a-f]{16}",
            unit in "[a-zA-Z0-9@._-]{1,40}",
            credential in "[a-zA-Z0-9._-]{1,40}",
        ) {
            let name = format!("{random}/unit/{unit}/{credential}");
            proptest::prop_assert_eq!(asked(name.as_bytes()), Some((unit.as_str(), credential.as_str())));
        }
    }
}

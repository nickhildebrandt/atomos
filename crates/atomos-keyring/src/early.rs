// SPDX-License-Identifier: Apache-2.0

//! The early key (Q-399): what opens the datasets of the first pool that
//! are needed before the vault is -- the device vault's and the journal's
//! -- on a machine whose pool is encrypted.
//!
//! `atomos-keyring early <way> <file>` is a unit of its own,
//! `atomos-early-unlock.service`, and runs before the local filesystems are
//! mounted: it takes the passphrase the way the vault is opened -- asked of
//! a person, or the credential the hypervisor hands over -- opens with it
//! the early key the pool keeps sealed ([`atomos_vault::EarlyKey`]), and
//! then answers on a socket of its own for a while:
//!
//! - **systemd**, for the unit that loads the key into the two datasets,
//!   `atomos-early-key.service`, which says
//!   `LoadCredential=key:/run/atomos-early/give`: the early key, as a
//!   credential, in that unit's memory alone -- and
//!   `LoadCredential=sealed:/run/atomos-early/give`, the key sealed, which
//!   that unit keeps on the pool where it keeps none yet;
//! - **the keyring**, once it starts to open the vault: the passphrase a
//!   person typed, so that they type it once ([`fetch`]). Where the
//!   hypervisor hands it over, the keyring takes it from there itself.
//!
//! At the machine's first start the pool is new, made by then (Q-370), and
//! keeps no early key: `zfs get` says [`NONE_KEPT`]. The early unit then
//! makes one ([`made`]) -- once the passphrase opens the vault the image
//! carries, so that a key is never sealed with one that does not -- and
//! gives it as it gives a key it opened, the key sealed beside it.
//!
//! Each is given once, to the unit the kernel says is on the other end --
//! the process named by its pidfd, in a unit of the system's manager, still
//! there after (`atomos-peer`, decision 0216), never what it says it is --
//! and the process ends when both have been, or once [`PATIENCE`] has
//! passed: a passphrase held for nobody is held for no longer than that.

use std::io::Write as _;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_journal::entry::Entry;
use atomos_journal::message::keyring::{
    KEYRING_EARLY_GIVEN, KEYRING_EARLY_NOT_ASKED_FOR, KEYRING_EARLY_PASSPHRASE_REFUSED,
    KEYRING_EARLY_REFUSED, KEYRING_PASSPHRASE_REFUSED,
};
use atomos_journal::notify::{Heartbeat, Supervisor};
use atomos_journal::{Journal, Priority};
use atomos_secret::SecretBox;
use atomos_vault::EarlyKey;

/// Where the early key and the passphrase are given: the early unit's
/// runtime directory, which only root may enter.
pub const SOCKET: &str = "/run/atomos-early/give";

/// The unit that loads the early key into the datasets.
pub const KEY_UNIT: &str = "atomos-early-key.service";

/// The credential it is given the key as.
pub const KEY: &str = "key";

/// The credential it is given the key as the pool keeps it, sealed with the
/// passphrase (Q-370): what it keeps on the pool, where the pool keeps none
/// yet.
pub const SEALED: &str = "sealed";

/// What `zfs get` says of the early key of a pool that keeps none: a pool
/// made at this start (Q-370).
pub const NONE_KEPT: &str = "-";

/// The early key sealed as `read` says it -- what `zfs get` wrote, its line
/// ended -- or none where the pool keeps none yet.
#[must_use]
pub fn kept(read: &str) -> Option<&str> {
    Some(read.trim_end_matches('\n')).filter(|sealed| *sealed != NONE_KEPT)
}

/// The unit that opens the vault, which is given the passphrase.
pub const KEYRING_UNIT: &str = "atomos-keyring.service";

/// How long the passphrase is held for the keyring once the early key is
/// open: the keyring starts once the machine's basic services have, which is
/// seconds; five minutes leave a slow machine its room, and a keyring that
/// comes later asks the person again.
pub const PATIENCE: Duration = Duration::from_mins(5);

/// How long a read of one connection may wait, which no signal ends sooner:
/// whoever asks reads at once.
const READ_AT_ONCE: Duration = Duration::from_secs(10);

/// The longest passphrase the early unit hands the keyring, in bytes: far
/// past the vault's own -- a person's, or one drawn at random -- so that only
/// a peer that is no early unit gives more.
const LONGEST_PASSPHRASE: usize = 64 * 1024;

/// The early key sealed in `sealed`, opened with the passphrases `next`
/// gives, one after another, until one opens it: the key, and the
/// passphrase that did.
///
/// A passphrase that does not open it is said in `journal` and the next one
/// asked for, as the vault's is (decision 0031); `next` giving none is the
/// end of asking.
///
/// # Errors
///
/// [`Unopened::Withdrawn`] where `next` gave up, [`Unopened::Asking`] where
/// it failed, and [`Unopened::Sealed`] for a sealed key that no passphrase
/// could open: one that is damaged, or asks for a derivation nobody should
/// accept.
pub fn opened<F>(
    sealed: &str,
    mut next: F,
    journal: &mut dyn Journal,
) -> Result<(EarlyKey, SecretBox<str>), Unopened>
where
    F: FnMut() -> Result<Option<SecretBox<str>>, std::io::Error>,
{
    loop {
        let passphrase = next()
            .map_err(Unopened::Asking)?
            .ok_or(Unopened::Withdrawn)?;
        match EarlyKey::open(sealed.trim_end_matches('\n'), &passphrase) {
            Ok(key) => return Ok((key, passphrase)),
            Err(atomos_vault::Error::Passphrase) => journal.say(
                Priority::Warning,
                &KEYRING_EARLY_PASSPHRASE_REFUSED,
                "that passphrase does not open this machine's early key; asked again",
            ),
            Err(other) => return Err(Unopened::Sealed(other)),
        }
    }
}

/// A new early key, for a pool that keeps none (Q-370), sealed with the
/// passphrase that opens the vault `written` -- the first of those `next`
/// gives that does, asked as [`opened`] asks -- at `cost`: the key, the
/// passphrase, and the key sealed.
///
/// # Errors
///
/// As [`opened`], with [`Unopened::Vault`] for a vault no passphrase could
/// open and [`Unopened::Made`] for a key that could not be made or sealed.
pub fn first<F>(
    written: &str,
    mut next: F,
    cost: atomos_cryptography::password::Cost,
    journal: &mut dyn Journal,
) -> Result<(EarlyKey, SecretBox<str>, String), Unopened>
where
    F: FnMut() -> Result<Option<SecretBox<str>>, std::io::Error>,
{
    loop {
        let passphrase = next()
            .map_err(Unopened::Asking)?
            .ok_or(Unopened::Withdrawn)?;
        match made(written, &passphrase, cost) {
            Ok((key, sealed)) => return Ok((key, passphrase, sealed)),
            Err(Unopened::Vault(atomos_vault::Error::Passphrase)) => journal.say(
                Priority::Warning,
                &KEYRING_PASSPHRASE_REFUSED,
                "that passphrase does not open this machine's vault; asked again",
            ),
            Err(other) => return Err(other),
        }
    }
}

/// A new early key, sealed with `passphrase` at `cost` -- once it opens the
/// vault `written`: the key, and the key sealed.
///
/// # Errors
///
/// [`Unopened::Vault`] where it does not open it, [`Unopened::Made`] where
/// the key could not be made or sealed.
pub fn made(
    written: &str,
    passphrase: &SecretBox<str>,
    cost: atomos_cryptography::password::Cost,
) -> Result<(EarlyKey, String), Unopened> {
    atomos_vault::Vault::open(written, passphrase).map_err(Unopened::Vault)?;
    let key = EarlyKey::create().map_err(Unopened::Made)?;
    let sealed = key.sealed(passphrase, cost).map_err(Unopened::Made)?;
    Ok((key, sealed))
}

/// Why the early key did not open.
#[derive(Debug, thiserror::Error)]
pub enum Unopened {
    /// Asking for the passphrase failed.
    #[error("the passphrase could not be asked for")]
    Asking(#[source] std::io::Error),
    /// Asking was given up: nobody will type it.
    #[error("asking for the passphrase was given up, and nothing opens the early key without it")]
    Withdrawn,
    /// What the pool keeps is no early key that opens.
    #[error("the early key the pool keeps cannot be opened")]
    Sealed(#[source] atomos_vault::Error),
    /// The pool keeps none, and the vault a new one is sealed beside does
    /// not open.
    #[error(
        "the pool keeps no early key yet, and the vault a new one would open beside does not open"
    )]
    Vault(#[source] atomos_vault::Error),
    /// Nor could a new one be made.
    #[error("the pool keeps no early key yet, and a new one could not be made")]
    Made(#[source] atomos_vault::Error),
}

/// What the early unit holds, and gives each once.
#[derive(Debug)]
pub struct Giving {
    /// The early key, for [`KEY_UNIT`].
    pub key: Option<EarlyKey>,
    /// The early key sealed, for [`KEY_UNIT`] as well.
    pub sealed: Option<String>,
    /// The passphrase, for [`KEYRING_UNIT`] -- none where the keyring takes
    /// it from the hypervisor itself.
    pub passphrase: Option<SecretBox<str>>,
    /// The user systemd and the keyring ask as: root -- or, where a test is
    /// the one asking, the test's.
    pub user: u32,
    /// Where the kernel's processes are read, the unit a process is in
    /// among them: [`crate::PROCESSES`] -- or, where a test is the one
    /// asking, a directory of the test's own that says the unit it stands
    /// for.
    pub processes: PathBuf,
}

impl Giving {
    /// Whether everything it held has been given.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.key.is_none() && self.sealed.is_none() && self.passphrase.is_none()
    }

    /// What it still holds, the first of what it gives, as it is said: the
    /// early key, then the early key sealed, then the passphrase.
    fn first_held(&self) -> &'static str {
        if self.key.is_some() {
            "the early key"
        } else if self.sealed.is_some() {
            "the early key sealed"
        } else {
            "the passphrase"
        }
    }
}

/// Answers whoever connects to `listener` until everything `giving` holds
/// has been given, or until `until` -- whichever comes first: what was not
/// given by then is said, and wiped with `giving`. What it gives is said in
/// `journal` as an audit record, and a connection given nothing as a
/// warning; a connection that could not be accepted is waited out, until
/// `until` at the latest, and said as [`atomos_journal::accepting`] has it.
/// `supervisor` is told the unit is alive at every beat of its watchdog
/// ([`Heartbeat`]), by the loop that waits for the connections -- which
/// waits no longer (D-20261224-1434-20).
///
/// # Errors
///
/// What the listener said where it could not be waited on.
#[expect(
    clippy::disallowed_methods,
    reason = "a listener, its accept bounded by atomos-syscall's receive timeout: the loop takes an interrupted accept as a wait gone by and waits again for what is left (CONTRIBUTING.md §5d rule 38); and a failed accept's backoff (atomos_journal::accepting): the descriptor or the memory it wanted comes back when something is closed, which no event says"
)]
pub fn serve(
    listener: &UnixListener,
    giving: Giving,
    until: Instant,
    journal: &mut dyn Journal,
    supervisor: &mut dyn Supervisor,
) -> Result<(), std::io::Error> {
    serve_from(
        |left| {
            // The wait for the next connection ends at the deadline: the
            // kernel's receive timeout bounds accept(2) as it bounds a read.
            atomos_syscall::net::sockopt::set_socket_timeout(
                listener,
                atomos_syscall::net::sockopt::Timeout::Recv,
                Some(left),
            )?;
            listener.accept().map(|(stream, _)| stream)
        },
        (giving, until),
        std::thread::sleep,
        journal,
        supervisor,
    )
}

/// [`serve`], each connection from `accept`, given how long it may wait,
/// and a failure to accept waited out by `pause`; what it says, in `journal`.
fn serve_from(
    mut accept: impl FnMut(Duration) -> Result<UnixStream, std::io::Error>,
    (mut giving, until): (Giving, Instant),
    mut pause: impl FnMut(Duration),
    journal: &mut dyn Journal,
    supervisor: &mut dyn Supervisor,
) -> Result<(), std::io::Error> {
    let mut backoff = atomos_journal::accepting::Backoff::default();
    let mut heartbeat = Heartbeat::of(supervisor, Instant::now());
    while !giving.is_done() {
        let Some(left) = until
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
        else {
            journal.say(
                Priority::Warning,
                &KEYRING_EARLY_NOT_ASKED_FOR,
                format_args!(
                    "{} was not asked for within {} seconds, and is given to nobody now",
                    giving.first_held(),
                    PATIENCE.as_secs()
                ),
            );
            return Ok(());
        };
        heartbeat.beat(supervisor, Instant::now());
        match accept(heartbeat.within(left, Instant::now())) {
            Ok(mut stream) => {
                if let Some((priority, message, line)) = backoff.accepted(SOCKET) {
                    journal.say(priority, message, line);
                }
                match give(&mut stream, &mut giving) {
                    Ok(said) => journal
                        .record(&Entry::new(Priority::Info, &KEYRING_EARLY_GIVEN, &said).audited()),
                    // Closed with nothing written: nothing given, never
                    // somebody else's.
                    Err(why) => journal.say(
                        Priority::Warning,
                        &KEYRING_EARLY_REFUSED,
                        format_args!("nothing was given: {}", atomos_error::said(&why)),
                    ),
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            // The listener's own refusal to be waited on: nothing to wait out.
            Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => return Err(error),
            Err(error) => {
                let (waited, said) = backoff.failed(SOCKET, &error);
                if let Some((priority, message, line)) = said {
                    journal.say(priority, message, line);
                }
                pause(waited.min(left));
            }
        }
    }
    Ok(())
}

/// Why something was not given.
#[derive(Debug, thiserror::Error)]
enum Refused {
    /// Who asked was refused before anything else was asked of it: not
    /// named, or gone, or its group not read.
    #[error(transparent)]
    Untold(#[from] atomos_peer::Refusal),
    /// Asked as another user.
    #[error("process {pid} of user {user} asked, and only user {expected} is given anything")]
    Stranger {
        /// The process, as numbered while it was judged.
        pid: u32,
        /// Its user.
        user: u32,
        /// Who is.
        expected: u32,
    },
    /// The name its end has names another unit, or what is not held.
    #[error("process {pid} in {within} asked for {asked:?}, which is not that unit's to have")]
    Elsewhere {
        /// The process, as numbered while it was judged.
        pid: u32,
        /// The unit it is in.
        within: String,
        /// What its end's name asked for.
        asked: String,
    },
    /// Asked by a process in no unit this gives anything.
    #[error(
        "process {pid} in {} asked, and only {KEY_UNIT} and {KEYRING_UNIT} are given anything",
        within.as_deref().unwrap_or("no unit of the system's manager")
    )]
    Nobody {
        /// The process, as numbered while it was judged.
        pid: u32,
        /// The unit it is in.
        within: Option<String>,
    },
    /// Its share was given already, or was never held.
    #[error("{unit} asked again, and what is its was given once already, or is not held")]
    Given {
        /// The unit.
        unit: String,
    },
    /// It did not take it.
    #[error("{unit} did not take what it asked for: {why}")]
    Untaken {
        /// The unit.
        unit: String,
        /// What the system said.
        why: std::io::Error,
    },
}

/// Gives the unit on the other end of `stream` its share, and says so.
///
/// systemd names its end for the unit and the credential it asks for
/// ([`crate::give::asked`]), and the name must be what the kernel says; the
/// keyring names none, and is known by the kernel's word alone.
fn give(stream: &mut UnixStream, giving: &mut Giving) -> Result<String, Refused> {
    let judged = atomos_peer::Caller::of(&*stream)?.system_unit(&giving.processes)?;
    shared(stream, giving, &judged)
}

/// [`give`] to a caller `judged`: the one user, in one of the two units,
/// asking for its own share.
fn shared(
    stream: &mut UnixStream,
    giving: &mut Giving,
    judged: &atomos_peer::Judged<Option<atomos_peer::unit::Placement>>,
) -> Result<String, Refused> {
    let pid = judged.pid();
    let user = judged.user().uid();
    if user != giving.user {
        return Err(Refused::Stranger {
            pid,
            user,
            expected: giving.user,
        });
    }
    let within = judged
        .verdict()
        .as_ref()
        .map(|placement| placement.unit.clone());
    let named = stream.peer_addr().ok().and_then(|address| {
        address
            .as_abstract_name()
            .map(|name| String::from_utf8_lossy(name).into_owned())
    });
    let share = match (within.as_deref(), named.as_deref()) {
        (Some(KEY_UNIT), Some(name)) => match crate::give::asked(name.as_bytes()) {
            Some((KEY_UNIT, KEY)) => Share::Key,
            Some((KEY_UNIT, SEALED)) => Share::Sealed,
            _ => {
                return Err(Refused::Elsewhere {
                    pid,
                    within: KEY_UNIT.to_owned(),
                    asked: name.to_owned(),
                });
            }
        },
        (Some(KEYRING_UNIT), None) => Share::Passphrase,
        (Some(unit @ (KEY_UNIT | KEYRING_UNIT)), asked) => {
            return Err(Refused::Elsewhere {
                pid,
                within: unit.to_owned(),
                asked: asked.unwrap_or("its share without naming it").to_owned(),
            });
        }
        (within, _) => {
            return Err(Refused::Nobody {
                pid,
                within: within.map(str::to_owned),
            });
        }
    };
    let unit = share.unit();
    // Taken only once it is: a unit gone before it was written costs it
    // nothing, and is given it when systemd asks again.
    let held: Option<&[u8]> = match share {
        Share::Key => giving
            .key
            .as_ref()
            .map(|key| key.expose_secret().as_slice()),
        Share::Sealed => giving.sealed.as_ref().map(String::as_bytes),
        Share::Passphrase => giving
            .passphrase
            .as_ref()
            .map(|passphrase| passphrase.expose_secret().as_bytes()),
    };
    let held = held.ok_or_else(|| Refused::Given {
        unit: unit.to_owned(),
    })?;
    stream.write_all(held).map_err(|why| Refused::Untaken {
        unit: unit.to_owned(),
        why,
    })?;
    Ok(match share {
        Share::Key => {
            giving.key = None;
            format!("{unit} was given the early key")
        }
        Share::Sealed => {
            giving.sealed = None;
            format!("{unit} was given the early key sealed")
        }
        Share::Passphrase => {
            giving.passphrase = None;
            format!("{unit} was given the passphrase the early key was opened with")
        }
    })
}

/// What one unit is given.
#[derive(Debug, Clone, Copy)]
enum Share {
    /// The early key, to [`KEY_UNIT`].
    Key,
    /// The early key sealed, to [`KEY_UNIT`].
    Sealed,
    /// The passphrase, to [`KEYRING_UNIT`].
    Passphrase,
}

impl Share {
    /// The unit it is given to.
    fn unit(self) -> &'static str {
        match self {
            Self::Key | Self::Sealed => KEY_UNIT,
            Self::Passphrase => KEYRING_UNIT,
        }
    }
}

/// The passphrase the early unit at `socket` holds for the keyring, where
/// there is one: none where nothing answers there -- no early key on this
/// machine, or its patience ran out -- or where it gives nothing.
#[must_use]
pub fn fetch(socket: &Path) -> Option<SecretBox<str>> {
    let mut stream = Uninterrupted::new(UnixStream::connect(socket).ok()?, READ_AT_ONCE);
    // Read into a buffer made once, which never grows and is wiped when it
    // goes; a passphrase longer than any is none.
    let read = atomos_secret::whole(&mut stream, LONGEST_PASSPHRASE).ok()?;
    let text = std::str::from_utf8(read.expose_secret()).ok()?;
    (!text.is_empty()).then(|| SecretBox::from(text))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use atomos_journal::message::journal::{ACCEPTING_AGAIN, CONNECTION_NOT_ACCEPTED};
    use atomos_journal::message::keyring::{
        KEYRING_EARLY_NOT_ASKED_FOR, KEYRING_EARLY_PASSPHRASE_REFUSED, KEYRING_EARLY_REFUSED,
        KEYRING_PASSPHRASE_REFUSED,
    };
    use atomos_journal::{Priority, Recording};
    use atomos_secret::SecretBox;

    use super::{Giving, NONE_KEPT, Unopened, first, kept, made, opened, serve_from};

    fn phrase(text: &str) -> SecretBox<str> {
        SecretBox::new(text.into())
    }

    fn sealed(passphrase: &str) -> (atomos_vault::EarlyKey, String) {
        let key = atomos_vault::EarlyKey::create().expect("a key");
        let sealed = key
            .sealed(
                &phrase(passphrase),
                atomos_cryptography::password::Cost::FLOOR,
            )
            .expect("sealed");
        (key, sealed)
    }

    #[test]
    fn a_connection_not_accepted_is_waited_out_longer_each_time_until_one_is() {
        use atomos_testkit::timeout::Timeout;
        // Out of descriptors three times, then a connection -- refused, from
        // another user than the one given anything -- none within the time
        // left, which is no failure, and out of descriptors again:
        // each failure waited out, twice as long as the one before, and the
        // connection accepted ends the run. A listener that cannot be waited
        // on at all ends the unit with what it said.
        let script = RefCell::new(
            vec![
                Err(std::io::Error::from_raw_os_error(24)),
                Err(std::io::Error::from_raw_os_error(24)),
                Err(std::io::Error::from_raw_os_error(24)),
                Ok(std::os::unix::net::UnixStream::pair().expect("a pair").0),
                // Nobody connected within the time left: asked again at once.
                Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
                Err(std::io::Error::from_raw_os_error(24)),
                Err(std::io::Error::from(std::io::ErrorKind::InvalidInput)),
            ]
            .into_iter(),
        );
        let paused = RefCell::new(Vec::new());
        let giving = Giving {
            key: Some(atomos_vault::EarlyKey::create().expect("a key")),
            sealed: None,
            passphrase: None,
            user: u32::MAX,
            processes: std::path::PathBuf::from("/nonexistent"),
        };
        let mut said = Recording::default();
        let ended = serve_from(
            |_| {
                script
                    .borrow_mut()
                    .next()
                    .expect("asked no more than it was told")
            },
            (
                giving,
                std::time::Instant::now() + Timeout::Answer.duration(),
            ),
            |pause| paused.borrow_mut().push(pause.as_millis()),
            &mut said,
            &mut atomos_journal::notify::Systemd::default(),
        );
        assert_eq!(
            ended.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::InvalidInput)
        );
        assert_eq!(*paused.borrow(), [10, 20, 40, 10]);
        // The run's first and second failures said, its end, the connection
        // given nothing, and the next run's first: each by its message.
        assert_eq!(
            said.said(),
            [
                CONNECTION_NOT_ACCEPTED.name,
                CONNECTION_NOT_ACCEPTED.name,
                ACCEPTING_AGAIN.name,
                KEYRING_EARLY_REFUSED.name,
                CONNECTION_NOT_ACCEPTED.name
            ]
        );
        assert_eq!(
            said.of(&KEYRING_EARLY_REFUSED)[0].priority,
            Priority::Warning
        );
        assert_eq!(
            script.borrow_mut().next().map(|_| ()),
            None,
            "every one asked"
        );
    }

    /// Requirement: D-20261224-1434-20 item 1, the coordinator's ruling 3
    /// on servicehangs' review -- the early key's unit, watched as every
    /// service of atomos's own, tells systemd it is alive while it waits for
    /// the units it gives to, its wait for a connection cut at each beat.
    /// Technique: a watchdog of two shortest beats and nobody connecting
    /// for a hundred, on a listener of the kernel's. Oracle:
    /// `sd_watchdog_enabled(3)` -- told every half of the watchdog's time;
    /// a wait not cut would wait the hundred out at once, and tell nothing.
    #[test]
    fn the_unit_is_alive_at_every_beat_while_nobody_asks() {
        use atomos_journal::notify::SHORTEST_BEAT;
        let at = tempfile::tempdir().expect("a directory");
        let listener =
            std::os::unix::net::UnixListener::bind(at.path().join("give")).expect("bound");
        let mut told = Told {
            watchdog: Some(SHORTEST_BEAT * 2),
            said: Vec::new(),
        };
        let giving = Giving {
            key: Some(atomos_vault::EarlyKey::create().expect("a key")),
            sealed: None,
            passphrase: None,
            user: u32::MAX,
            processes: std::path::PathBuf::from("/nonexistent"),
        };
        let until = std::time::Instant::now() + SHORTEST_BEAT * 100;
        let mut said = atomos_journal::Recording::default();
        super::serve(&listener, giving, until, &mut said, &mut told).expect("waited");
        // The key given to nobody once the wait is over, said as such.
        assert_eq!(
            said.said(),
            [atomos_journal::message::keyring::KEYRING_EARLY_NOT_ASKED_FOR.name]
        );
        assert_ne!(told.said, Vec::<String>::new());
        assert!(
            told.said.iter().all(|said| said == "WATCHDOG=1"),
            "{:?}",
            told.said
        );
    }

    /// systemd as the test hears it, watching for `watchdog`.
    struct Told {
        watchdog: Option<std::time::Duration>,
        said: Vec<String>,
    }

    impl atomos_journal::notify::Supervisor for Told {
        fn tell(&mut self, state: &str) {
            self.said.push(state.to_owned());
        }

        fn watchdog(&self) -> Option<std::time::Duration> {
            self.watchdog
        }
    }

    #[test]
    fn what_is_given_to_nobody_once_the_patience_is_spent_is_named_first_held_first() {
        // Each of what it gives alone, then all at once: the one said is
        // the first held, and the time past ends the unit without asking
        // for a connection or waiting.
        let giving = |key: bool, sealed: bool, passphrase: bool| Giving {
            key: key.then(|| atomos_vault::EarlyKey::create().expect("a key")),
            sealed: sealed.then(|| "$sealed$".to_owned()),
            passphrase: passphrase.then(|| SecretBox::new("right".into())),
            user: u32::MAX,
            processes: std::path::PathBuf::from("/nonexistent"),
        };
        for (held, named) in [
            ((true, false, false), "the early key"),
            ((false, true, false), "the early key sealed"),
            ((false, false, true), "the passphrase"),
            ((true, true, true), "the early key"),
            ((false, true, true), "the early key sealed"),
        ] {
            let giving = giving(held.0, held.1, held.2);
            assert_eq!(giving.first_held(), named);
            let mut journal = Recording::default();
            let ended = serve_from(
                |_| panic!("no connection is asked for once the time is past"),
                (giving, std::time::Instant::now()),
                |_| panic!("nothing is waited out once the time is past"),
                &mut journal,
                &mut atomos_journal::notify::Systemd::default(),
            );
            assert!(ended.is_ok(), "{named}");
            assert_eq!(
                journal.said(),
                [KEYRING_EARLY_NOT_ASKED_FOR.name],
                "{named}"
            );
            assert!(
                journal.entries[0].text.starts_with(named),
                "{named}: {journal:?}"
            );
        }
    }

    #[test]
    fn the_early_key_opens_with_the_first_passphrase_that_opens_it() {
        let (key, sealed) = sealed("right");
        let asked = RefCell::new(vec!["right", "wrong", "also wrong"]);
        let mut said = Recording::default();
        let (opened, passphrase) = opened(
            &format!("{sealed}\n"),
            || Ok(asked.borrow_mut().pop().map(phrase)),
            &mut said,
        )
        .expect("opened");
        assert_eq!(opened.expose_secret(), key.expose_secret());
        assert_eq!(passphrase.expose_secret(), "right");
        assert!(asked.borrow().is_empty(), "asked until it opened");
        // Each passphrase that did not open it said, as a warning.
        assert_eq!(
            said.said(),
            [
                KEYRING_EARLY_PASSPHRASE_REFUSED.name,
                KEYRING_EARLY_PASSPHRASE_REFUSED.name
            ]
        );
        assert!(
            said.entries
                .iter()
                .all(|entry| entry.priority == Priority::Warning)
        );
    }

    #[test]
    fn asking_given_up_or_failed_and_a_damaged_key_open_nothing() {
        let (_, sealed) = sealed("right");
        assert!(matches!(
            opened(&sealed, || Ok(None), &mut Recording::default()),
            Err(Unopened::Withdrawn)
        ));
        assert!(matches!(
            opened(
                &sealed,
                || Err(std::io::Error::other("no agent")),
                &mut Recording::default()
            ),
            Err(Unopened::Asking(_))
        ));
        assert!(matches!(
            opened("-", || Ok(Some(phrase("right"))), &mut Recording::default()),
            Err(Unopened::Sealed(atomos_vault::Error::Damaged { .. }))
        ));
        // Said as what each is.
        assert!(
            Unopened::Sealed(atomos_vault::Error::Passphrase)
                .to_string()
                .contains("cannot be opened")
        );
    }

    /// A vault that opens with `passphrase`, as it is written.
    fn vault(passphrase: &str) -> String {
        atomos_vault::Vault::create(
            &phrase(passphrase),
            atomos_cryptography::password::Cost::FLOOR,
        )
        .expect("a vault")
        .written()
        .expect("written")
    }

    #[test]
    fn a_pool_that_keeps_no_early_key_is_told_from_one_that_does() {
        // What `zfs get` writes of a user property never set, and of one set.
        assert_eq!(kept(&format!("{NONE_KEPT}\n")), None);
        assert_eq!(kept("$sealed$\n"), Some("$sealed$"));
    }

    #[test]
    fn a_new_early_key_is_sealed_with_the_first_passphrase_that_opens_the_vault() {
        // Q-370: never with one that does not, which would seal the key
        // nobody opens again.
        let written = vault("right");
        let asked = RefCell::new(vec!["right", "wrong"]);
        let mut said = Recording::default();
        let (key, passphrase, sealed) = first(
            &written,
            || Ok(asked.borrow_mut().pop().map(phrase)),
            atomos_cryptography::password::Cost::FLOOR,
            &mut said,
        )
        .expect("made");
        assert_eq!(passphrase.expose_secret(), "right");
        // The passphrase that did not open the vault said, as a warning.
        assert_eq!(said.said(), [KEYRING_PASSPHRASE_REFUSED.name]);
        assert_eq!(said.entries[0].priority, Priority::Warning);
        let reopened = atomos_vault::EarlyKey::open(&sealed, &phrase("right")).expect("opens");
        assert_eq!(reopened.expose_secret(), key.expose_secret());
        assert!(matches!(
            first(
                &written,
                || Ok(None),
                atomos_cryptography::password::Cost::FLOOR,
                &mut Recording::default()
            ),
            Err(Unopened::Withdrawn)
        ));
        assert!(matches!(
            first(
                &written,
                || Err(std::io::Error::other("no agent")),
                atomos_cryptography::password::Cost::FLOOR,
                &mut Recording::default()
            ),
            Err(Unopened::Asking(_))
        ));
        // A vault that is no vault is never asked about again.
        assert!(matches!(
            first(
                "not a vault",
                || Ok(Some(phrase("right"))),
                atomos_cryptography::password::Cost::FLOOR,
                &mut Recording::default()
            ),
            Err(Unopened::Vault(atomos_vault::Error::Damaged { .. }))
        ));
        assert!(matches!(
            made(
                &written,
                &phrase("wrong"),
                atomos_cryptography::password::Cost::FLOOR
            ),
            Err(Unopened::Vault(atomos_vault::Error::Passphrase))
        ));
        // A cost below the floor seals nothing.
        let floor = atomos_cryptography::password::Cost::FLOOR;
        let below = atomos_cryptography::password::Cost::new(1, floor.passes(), floor.lanes());
        let refused = made(&written, &phrase("right"), below).expect_err("below the floor");
        assert!(matches!(refused, Unopened::Made(_)), "{refused:?}");
        assert!(refused.to_string().contains("could not be made"));
    }
}

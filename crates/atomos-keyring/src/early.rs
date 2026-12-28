// SPDX-License-Identifier: Apache-2.0

//! The early key (Q-399): what opens the datasets of the first pool that
//! are needed before the vault is -- the device vault's and the journal's
//! -- on a machine whose pool is encrypted.
//!
//! `atomos-keyring early <way>` is a unit of its own,
//! `atomos-early-unlock.service`, and runs before the local filesystems are
//! mounted: it opens the vault the image carries the way the vault opens --
//! with the unlock key it opens from the TPM's seal itself (decision 0258
//! as amended 2026-12-23), or with the passphrase asked of a
//! person or handed over by the hypervisor -- derives the early key from
//! the unlock key that opened it ([`atomos_vault::Vault::early_key`]), and
//! then answers on a socket of its own for a while:
//!
//! - **systemd**, for the unit that loads the key into the two datasets,
//!   `atomos-early-key.service`, which says
//!   `LoadCredential=key:/run/atomos-early/give`: the early key, as a
//!   credential, in that unit's memory alone -- the same key at every start,
//!   which it makes the datasets with where they are not there yet (Q-370);
//! - **the keyring**, once it starts to open the vault: the device's key a
//!   passphrase reached -- a person's, who types it once, or the one the
//!   hypervisor handed over -- so that the start derives it once
//!   ([`fetch`]). Where the TPM opens the vault, the keyring opens its
//!   seal itself, in its own unit, as this unit does: nothing is handed on.
//!
//! Nothing of the early key is kept anywhere: the pool holds no line of it,
//! and what anyone holding the disk writes reaches no derivation.
//!
//! Each is given once, to the unit the kernel says is on the other end --
//! the process named by its pidfd, in a unit of the system's manager, still
//! there after (`atomos-peer`, decision 0216), never what it says it is --
//! and the process ends when both have been, or once [`PATIENCE`] has
//! passed: an unlock key held for nobody is held for no longer than that.

use std::io::Write as _;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_journal::entry::Entry;
use atomos_journal::message::keyring::{
    KEYRING_EARLY_GIVEN, KEYRING_EARLY_NOT_ASKED_FOR, KEYRING_EARLY_REFUSED,
    KEYRING_PASSPHRASE_REFUSED,
};
use atomos_journal::notify::{Heartbeat, Supervisor};
use atomos_journal::{Journal, Priority};
use atomos_secret::SecretBox;
use atomos_vault::{EarlyKey, UnlockKey, Vault};

/// Where the early key and the unlock key are given: the early unit's
/// runtime directory, which only root may enter.
pub const SOCKET: &str = "/run/atomos-early/give";

/// The unit that loads the early key into the datasets.
pub const KEY_UNIT: &str = "atomos-early-key.service";

/// The credential it is given the key as.
pub const KEY: &str = "key";

/// The unit that opens the vault, which is given the unlock key.
pub const KEYRING_UNIT: &str = "atomos-keyring.service";

/// How long the early unit gives what it holds once it is open: the early
/// key to the unit that loads it, which starts as soon as the pool is
/// imported, and the unlock key to the keyring; five minutes leave a slow
/// machine its room, and a keyring that comes later asks the person again
/// -- or, on the hypervisor's way, opens the vault from its own credential.
pub const PATIENCE: Duration = Duration::from_mins(5);

/// How long the unlock key is held for the keyring once the early key is
/// given, at most: the keyring starts once the machine's basic services and
/// its vault's mount have, 2.3 s after the early unit was ready on a QEMU
/// machine of the tests (the encrypted pool's console, 2026-12-26), so a
/// minute leaves a slow machine twenty-five times that. The key is held for
/// as short as the keyring needs: a keyring that fails or is stopped ends
/// the early unit at once, bound to it (`BindsTo=`), and this bound is the
/// last line for the ways systemd says nothing of -- a keyring whose start
/// never comes, a dependency of its failed, or one that runs and does not
/// ask; a slower one opens the vault the way it opens without the key.
pub const HELD_FOR_THE_KEYRING: Duration = Duration::from_mins(1);

/// How long a read of one connection may wait, which no signal ends sooner:
/// whoever asks reads at once.
const READ_AT_ONCE: Duration = Duration::from_secs(10);

/// The vault `written`, opened on this device with the passphrases `next`
/// gives, one after another, until one reaches the device's own key in
/// what the boot set `kept` (D-20261224-0120): the vault, opened with that
/// key, which its early key is derived from, and which of `kept`'s wraps
/// opened it.
///
/// A passphrase that is not the image's is said in `journal` and the next
/// one asked for, as the vault's is (decision 0031); `next` giving none is
/// the end of asking.
///
/// # Errors
///
/// [`Unopened::Withdrawn`] where `next` gave up, [`Unopened::Asking`] where
/// it failed, and [`Unopened::Vault`] for a vault that no passphrase could
/// open: one that is damaged, a device whose wraps are not whole, or a
/// derivation nobody should accept.
pub fn opened<F>(
    written: &str,
    kept: &crate::wrapped::Kept,
    mut next: F,
    journal: &mut dyn Journal,
) -> Result<(Vault, usize), Unopened>
where
    F: FnMut() -> Result<Option<SecretBox<str>>, std::io::Error>,
{
    loop {
        let passphrase = next()
            .map_err(Unopened::Asking)?
            .ok_or(Unopened::Withdrawn)?;
        match Vault::open_on_device_by_passphrase(written, &passphrase, &kept.wraps) {
            Ok(opened) => return Ok(opened),
            Err(atomos_vault::Error::Passphrase) => journal.say(
                Priority::Warning,
                &KEYRING_PASSPHRASE_REFUSED,
                "that passphrase does not open this machine's vault; asked again",
            ),
            Err(other) => return Err(Unopened::Vault(other)),
        }
    }
}

/// Why the early key was not derived.
#[derive(Debug, thiserror::Error)]
pub enum Unopened {
    /// Asking for the passphrase failed.
    #[error("the passphrase could not be asked for")]
    Asking(#[source] std::io::Error),
    /// Asking was given up: nobody will type it.
    #[error("asking for the passphrase was given up, and nothing derives the early key without it")]
    Withdrawn,
    /// The vault the early key is derived beside does not open.
    #[error("the vault the early key is derived beside does not open")]
    Vault(#[source] atomos_vault::Error),
}

/// What the early unit holds, and gives each once.
#[derive(Debug)]
pub struct Giving {
    /// The early key, for [`KEY_UNIT`].
    pub key: Option<EarlyKey>,
    /// The device's key a passphrase reached, for [`KEYRING_UNIT`] -- none where
    /// the keyring takes it from the TPM's unit itself.
    pub unlock: Option<UnlockKey>,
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
        self.key.is_none() && self.unlock.is_none()
    }

    /// What it still holds, the first of what it gives, as it is said: the
    /// early key, then the unlock key.
    fn first_held(&self) -> &'static str {
        if self.key.is_some() {
            "the early key"
        } else {
            "the unlock key"
        }
    }
}

/// Answers whoever connects to `listener` until everything `giving` holds
/// has been given, or until `until` -- whichever comes first: what was not
/// given by then is said, and wiped with `giving`. What it gives is said in
/// `journal` as an audit record, and a connection given nothing as a
/// warning; a connection that could not be accepted is waited out, until
/// `until` at the latest, and said as [`atomos_serving::accepting`] has it.
/// `supervisor` is told the unit is alive at every beat of its watchdog
/// ([`Heartbeat`]), by the loop that waits for the connections -- which
/// waits no longer (D-20261224-1434-20).
///
/// # Errors
///
/// What the listener said where it could not be waited on.
#[expect(
    clippy::disallowed_methods,
    reason = "a listener, its accept bounded by atomos-syscall's receive timeout: the loop takes an interrupted accept as a wait gone by and waits again for what is left (CONTRIBUTING.md §5d rule 38); and a failed accept's backoff (atomos_serving::accepting): the descriptor or the memory it wanted comes back when something is closed, which no event says"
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

/// Until when what is left of `giving` is held, from `until`, at `now`: the
/// unlock key alone, the early key given, [`HELD_FOR_THE_KEYRING`] at most.
fn held_until(until: Instant, giving: &Giving, now: Instant) -> Instant {
    if giving.key.is_none() && giving.unlock.is_some() {
        until.min(now + HELD_FOR_THE_KEYRING)
    } else {
        until
    }
}

/// [`serve`], each connection from `accept`, given how long it may wait,
/// and a failure to accept waited out by `pause`; what it says, in `journal`.
fn serve_from(
    mut accept: impl FnMut(Duration) -> Result<UnixStream, std::io::Error>,
    (mut giving, mut until): (Giving, Instant),
    mut pause: impl FnMut(Duration),
    journal: &mut dyn Journal,
    supervisor: &mut dyn Supervisor,
) -> Result<(), std::io::Error> {
    let mut backoff = atomos_serving::accepting::Failures::default();
    let mut heartbeat = Heartbeat::of(supervisor, Instant::now());
    while !giving.is_done() {
        let Some(left) = until
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
        else {
            let what = giving.first_held();
            let within = if giving.key.is_some() {
                PATIENCE
            } else {
                HELD_FOR_THE_KEYRING
            };
            journal.say(
                Priority::Warning,
                &KEYRING_EARLY_NOT_ASKED_FOR,
                format_args!(
                    "{what} was not asked for within {} seconds, and is given to nobody now",
                    within.as_secs()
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
                    Ok(said) => {
                        journal.record(
                            &Entry::new(Priority::Info, &KEYRING_EARLY_GIVEN, &said).audited(),
                        );
                        until = held_until(until, &giving, Instant::now());
                    }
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
            _ => {
                return Err(Refused::Elsewhere {
                    pid,
                    within: KEY_UNIT.to_owned(),
                    asked: name.to_owned(),
                });
            }
        },
        (Some(KEYRING_UNIT), None) => Share::Unlock,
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
        Share::Unlock => giving
            .unlock
            .as_ref()
            .map(|unlock| unlock.expose_secret().as_slice()),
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
        Share::Unlock => {
            giving.unlock = None;
            format!("{unit} was given the unlock key the vault was opened with")
        }
    })
}

/// What one unit is given.
#[derive(Debug, Clone, Copy)]
enum Share {
    /// The early key, to [`KEY_UNIT`].
    Key,
    /// The unlock key, to [`KEYRING_UNIT`].
    Unlock,
}

impl Share {
    /// The unit it is given to.
    fn unit(self) -> &'static str {
        match self {
            Self::Key => KEY_UNIT,
            Self::Unlock => KEYRING_UNIT,
        }
    }
}

/// The unlock key the early unit at `socket` holds for the keyring, where
/// there is one: none where nothing answers there -- no early key on this
/// machine, or its patience ran out -- or where what it gives is no unlock
/// key.
#[must_use]
pub fn fetch(socket: &Path) -> Option<UnlockKey> {
    let mut stream = Uninterrupted::new(UnixStream::connect(socket).ok()?, READ_AT_ONCE);
    // Read into a buffer made once, which never grows and is wiped when it
    // goes; an answer longer or shorter than a key is none.
    let read = atomos_secret::whole(&mut stream, atomos_vault::UNLOCK_KEY).ok()?;
    UnlockKey::unsealed(read.expose_secret()).ok()
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use atomos_journal::message::journal::{ACCEPTING_AGAIN, CONNECTION_NOT_ACCEPTED};
    use atomos_journal::message::keyring::{
        KEYRING_EARLY_NOT_ASKED_FOR, KEYRING_EARLY_REFUSED, KEYRING_PASSPHRASE_REFUSED,
    };
    use atomos_journal::{Priority, Recording};
    use atomos_secret::SecretBox;

    use super::{Giving, HELD_FOR_THE_KEYRING, Unopened, held_until, opened, serve_from};
    use crate::wrapped::Kept;

    fn phrase(text: &str) -> SecretBox<str> {
        SecretBox::new(text.into())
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
        let early = atomos_vault::Vault::open(&vault("p"), &phrase("p"))
            .and_then(|vault| vault.early_key())
            .expect("a key");
        let giving = Giving {
            key: Some(early),
            unlock: None,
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
        use atomos_journal::notify::{SHORTEST_BEAT, Told};
        let at = tempfile::tempdir().expect("a directory");
        let listener =
            std::os::unix::net::UnixListener::bind(at.path().join("give")).expect("bound");
        let mut told = Told::watched(SHORTEST_BEAT * 2);
        let giving = Giving {
            key: Some(
                atomos_vault::Vault::open(&vault("p"), &phrase("p"))
                    .and_then(|vault| vault.early_key())
                    .expect("a key"),
            ),
            unlock: None,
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
        assert_ne!(told.states(), Vec::<String>::new());
        assert!(
            told.states().iter().all(|said| said == "WATCHDOG=1"),
            "{:?}",
            told.states()
        );
    }

    #[test]
    fn what_is_given_to_nobody_once_the_patience_is_spent_is_named_first_held_first() {
        // Each of what it gives alone, then both: the one said is the first
        // held, and the time past ends the unit without asking for a
        // connection or waiting.
        let written = vault("right");
        let giving = |key: bool, unlock: bool| Giving {
            key: key.then(|| {
                atomos_vault::Vault::open(&written, &phrase("right"))
                    .and_then(|vault| vault.early_key())
                    .expect("a key")
            }),
            unlock: unlock.then(|| {
                atomos_vault::UnlockKey::derived(&written, &phrase("right")).expect("a key")
            }),
            user: u32::MAX,
            processes: std::path::PathBuf::from("/nonexistent"),
        };
        for (held, named) in [
            ((true, false), "the early key"),
            ((false, true), "the unlock key"),
            ((true, true), "the early key"),
        ] {
            let giving = giving(held.0, held.1);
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
    fn the_unlock_key_alone_is_held_a_minute_at_most_once_the_early_key_is_given() {
        // Decision 0258 as amended 2026-12-23: what the early unit holds for
        // the keyring is held no longer than the keyring needs to take it --
        // while the early key is still to give, the unit's own deadline; the
        // early key given, a minute from then at most, never later than the
        // deadline; nothing left, nothing held.
        let opened = atomos_vault::Vault::open(&vault("p"), &phrase("p")).expect("a vault");
        let unlock = || atomos_vault::UnlockKey::unsealed(&[7; 32]).expect("32 bytes");
        let giving = |key: bool, held: bool| Giving {
            key: key.then(|| opened.early_key().expect("a key")),
            unlock: held.then(unlock),
            user: u32::MAX,
            processes: std::path::PathBuf::from("/nonexistent"),
        };
        let now = std::time::Instant::now();
        let late = now + 5 * HELD_FOR_THE_KEYRING;
        let soon = now + HELD_FOR_THE_KEYRING / 2;
        assert_eq!(held_until(late, &giving(true, true), now), late);
        assert_eq!(
            held_until(late, &giving(false, true), now),
            now + HELD_FOR_THE_KEYRING
        );
        assert_eq!(held_until(soon, &giving(false, true), now), soon);
        assert_eq!(held_until(late, &giving(false, false), now), late);
        assert_eq!(HELD_FOR_THE_KEYRING.as_secs(), 60);
    }

    /// The boot set of a device of the image `written` -- whose passphrase
    /// is `passphrase` -- installed with the device's key `device`: its two
    /// wraps at one place.
    fn installed(written: &str, passphrase: &str, device: &atomos_vault::UnlockKey) -> Kept {
        let image = atomos_vault::Vault::open(written, &phrase(passphrase)).expect("it opens");
        Kept {
            wraps: vec![(
                image.key_wrapped_for(device).expect("wrapped"),
                image.wrapped_for(device).expect("wrapped"),
            )],
            places: vec![std::path::PathBuf::from("/efi/EFI/atomos/vault/vault.tpm")],
            lacking: Vec::new(),
        }
    }

    /// Verifies: REQ-VAULT-346. Technique: state transition. Oracle:
    /// D-20261224-0120. The first passphrase that is the image's opens the
    /// vault with the device's own key, and the early key given is that
    /// key's -- never the image's.
    #[test]
    fn the_vault_opens_with_the_first_passphrase_that_opens_it_and_gives_its_early_key() {
        // Q-370's rule kept by construction: an early key is derived from
        // no unlock key but one that opened the vault the image carries.
        let written = vault("right");
        let device = atomos_vault::UnlockKey::unsealed(&[5; 32]).expect("32 bytes");
        let kept = installed(&written, "right", &device);
        let asked = RefCell::new(vec!["right", "wrong", "also wrong"]);
        let mut said = Recording::default();
        let (opened, at) = opened(
            &written,
            &kept,
            || Ok(asked.borrow_mut().pop().map(phrase)),
            &mut said,
        )
        .expect("opened");
        assert!(asked.borrow().is_empty(), "asked until it opened");
        // Each passphrase that did not open it said, as a warning.
        assert_eq!(
            said.said(),
            [
                KEYRING_PASSPHRASE_REFUSED.name,
                KEYRING_PASSPHRASE_REFUSED.name
            ]
        );
        assert!(
            said.entries
                .iter()
                .all(|entry| entry.priority == Priority::Warning)
        );
        assert_eq!(at, 0);
        assert_eq!(opened.unlock_key().expose_secret(), device.expose_secret());
        let ours = atomos_vault::Vault::open_on_device(
            &written,
            &kept.wraps[0].1,
            atomos_vault::UnlockKey::unsealed(device.expose_secret()).expect("32 bytes"),
        )
        .and_then(|vault| vault.early_key())
        .expect("derived");
        assert_eq!(
            opened.early_key().expect("derived").expose_secret(),
            ours.expose_secret()
        );
        let image = atomos_vault::Vault::open(&written, &phrase("right"))
            .and_then(|vault| vault.early_key())
            .expect("derived");
        assert_ne!(
            opened.early_key().expect("derived").expose_secret(),
            image.expose_secret()
        );
    }

    /// Verifies: REQ-VAULT-346. Technique: state transition. Oracle:
    /// specification. The image's passphrase beside no wrap of this device
    /// is never asked again: the device is not whole, which no passphrase
    /// mends.
    #[test]
    fn the_image_s_passphrase_beside_no_wrap_of_the_device_is_not_asked_again() {
        let written = vault("right");
        let asked = RefCell::new(vec!["wrong", "right"]);
        assert!(matches!(
            opened(
                &written,
                &Kept::default(),
                || Ok(asked.borrow_mut().pop().map(phrase)),
                &mut Recording::default()
            ),
            Err(Unopened::Vault(atomos_vault::Error::DeviceKey))
        ));
        assert_eq!(*asked.borrow(), vec!["wrong"], "asked once");
    }

    #[test]
    fn asking_given_up_or_failed_and_a_damaged_vault_open_nothing() {
        let written = vault("right");
        let kept = Kept::default();
        assert!(matches!(
            opened(&written, &kept, || Ok(None), &mut Recording::default()),
            Err(Unopened::Withdrawn)
        ));
        assert!(matches!(
            opened(
                &written,
                &kept,
                || Err(std::io::Error::other("no agent")),
                &mut Recording::default()
            ),
            Err(Unopened::Asking(_))
        ));
        // A vault that is no vault is never asked about again.
        assert!(matches!(
            opened(
                "not a vault",
                &kept,
                || Ok(Some(phrase("right"))),
                &mut Recording::default()
            ),
            Err(Unopened::Vault(atomos_vault::Error::Damaged { .. }))
        ));
        // Said as what each is.
        assert!(
            Unopened::Vault(atomos_vault::Error::Passphrase)
                .to_string()
                .contains("does not open")
        );
        assert!(Unopened::Withdrawn.to_string().contains("given up"));
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The early key (Q-399): what opens the datasets of the first pool that
//! are needed before the vault is -- the device vault's and the journal's
//! -- on a machine whose pool is encrypted.
//!
//! `atomos-keyring early <way>` is a unit of its own,
//! `atomos-early-unlock.service`, and runs before the local filesystems are
//! mounted -- where the TPM opens the vault, before any pool is read: it
//! opens the vault the image carries the way the vault opens --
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
//! - **the keyring**, once it starts to open the vault: the device's key
//!   that opened it ([`fetch`]) -- the one a passphrase reached, a person's,
//!   who types it once, or the one the hypervisor handed over, so that the
//!   start derives it once; or the one this unit opened from the TPM's
//!   seal before any pool was read, so that the keyring, which starts once
//!   the pool is imported, never needs the seal after the moment it opens
//!   in is over (roadmap M4.60).
//!
//! Where the TPM opens the vault of a machine whose pool is not encrypted,
//! the unit gives the keyring alone: it is there to open the seal before
//! any pool is read, and derives no early key
//! (`atomos-keyring early tpm without-early-key`).
//!
//! Nothing of the early key is kept anywhere: the pool holds no line of it,
//! and what anyone holding the disk writes reaches no derivation.
//!
//! Each is given once, to the unit the kernel says is on the other end --
//! the process named by its pidfd, in a unit of the system's manager, still
//! there after (`atomos-peer`, decision 0216), never what it says it is --
//! and the process ends when the keyring has taken the unlock key, or when
//! systemd stops it: no clock ends it (the coordinator's ruling of
//! 2026-12-30 on block earlywindow). The unit is bound to the keyring's
//! (`BindsTo=`): a keyring that runs and then fails or is stopped, or whose
//! own start fails, stops this unit, the unlock key with it, at once --
//! systemd stops what is bound to a unit as that unit becomes inactive or
//! failed -- and an unlock key opened once a start is never given up by a
//! timer while the keyring may still come for it, however slowly a first
//! start creates and imports its pools. A keyring whose start ends without
//! its own state changing -- cut short by a unit it needs, its job
//! cancelled, or skipped by a condition -- stops nothing by `BindsTo=`
//! then: systemd looks at `BindsTo=` again only as this unit's own state
//! changes or as its units are reloaded, which no start need do. The
//! target reached once the keyring runs (`atomos-early-handed.target`)
//! fails then instead, and its failure starts the one that conflicts with
//! this unit (`atomos-early-ended.target`), which stops it. The emergency
//! target conflicts with it too: a start whose local filesystems failed
//! reaches it with the default target's jobs cancelled, the hand-over's
//! among them, and a cancelled job starts nothing on its failure.
//! Stopped, it ends by `SIGTERM`'s default action, its keys in secret
//! memory with it, which no descriptor outside it holds: the kernel zeroes
//! every page it frees (`init_on_free=1`). The keyring starts after this
//! unit, on every way that writes it, so it never runs beside an unlock
//! key this unit still holds for it; and after
//! `systemd-tmpfiles-setup.service`, so after the local filesystems, and
//! the device vault's mount among them waits for the early key: an early
//! key still held when the keyring takes the unlock key is asked for by
//! nobody, and given to nobody then.
//!
//! Where the TPM opens the vault of a machine with a pool, the unit runs
//! once a start: systemd skips it where the barrier before the pools has
//! made its directory (`ConditionPathExists=!/run/atomos-pools-phase`),
//! which it makes as it starts, after this unit, and keeps until the
//! machine stops. A later start -- the keyring restarted, which restarts
//! the target that wants this unit (`atomos-early-handed.target`), or the
//! early key's unit started again, which requires it -- would
//! ask the TPM after the moment the seal opens in, be refused, and stop
//! the machine (`FailureAction=halt`); skipped, it asks nothing, and the
//! keyring started again is handed nothing and opens no seal itself. A
//! first start that fails still stops the machine.

use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_event_loop::{EventLoop, TimeoutAction, Timer};
use atomos_journal::entry::Entry;
use atomos_journal::message::keyring::{
    KEYRING_EARLY_GIVEN, KEYRING_EARLY_NOT_ASKED_FOR, KEYRING_EARLY_REFUSED,
};
use atomos_journal::notify::{ALIVE, Supervisor, Watch};
use atomos_journal::{Journal, Priority, Said};
use atomos_secret::SecretBox;
use atomos_serving::accepting::{Accepted, Accepting};
use atomos_vault::{EarlyKey, UnlockKey, Vault};

use crate::journal::passphrase_refused;

/// Where the early key and the unlock key are given: the early unit's
/// runtime directory, which only root may enter.
pub const SOCKET: &str = "/run/atomos-early/give";

/// The unit that loads the early key into the datasets.
pub const KEY_UNIT: &str = "atomos-early-key.service";

/// The credential it is given the key as.
pub const KEY: &str = "key";

/// The unit that opens the vault, which is given the unlock key.
pub const KEYRING_UNIT: &str = "atomos-keyring.service";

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
            Err(atomos_vault::Error::Passphrase) => passphrase_refused(
                journal,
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
    /// The device's key that opened the vault, for [`KEYRING_UNIT`] -- none
    /// once the keyring has taken it.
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

    /// Whether the early key is held for nobody once a give took what it
    /// held before as `unlock_held`: the keyring took the unlock key just
    /// now, and it starts after the local filesystems, the device vault's
    /// mount among them, which waits for the early key -- so nobody asks
    /// for it after.
    fn early_key_outlived(&self, unlock_held: bool) -> bool {
        unlock_held && self.unlock.is_none() && self.key.is_some()
    }
}

/// Answers whoever connects to `listener` until everything `giving` holds
/// has been given, or until the keyring has taken the unlock key -- an
/// early key left then is said, and wiped with `giving`. No clock ends it:
/// systemd stops it where the keyring's unit ends without taking the key
/// (`BindsTo=`). What it gives is said in `journal` as an audit record, and
/// a connection given nothing as a warning.
///
/// The socket is waited on by a loop of the calling thread's own, whose one
/// source is its accepting ([`Accepting`]): a connection that could not be
/// accepted is waited out by the loop's timer, and said, as
/// [`atomos_serving::accepting`] has it. What the source says is said in
/// `journal` between the loop's turns.
///
/// `supervisor` is told the unit is alive at every half of its watchdog's
/// time ([`Watch::beat`]), by the loop that waits for the connections --
/// which waits no longer: a timer of the same loop marks each beat due, and
/// it is told between the loop's turns (D-20261224-1434-20). It never
/// rests: it holds a key nobody has taken.
///
/// # Errors
///
/// [`std::io::ErrorKind::InvalidInput`] where the socket is no Unix stream
/// socket that listens ([`atomos_serving::handed`]);
/// what the listener said where it could not be taken for the loop, and
/// the loop's failure.
pub fn serve(
    listener: &UnixListener,
    giving: Giving,
    journal: &mut dyn Journal,
    supervisor: &mut dyn Supervisor,
) -> Result<(), std::io::Error> {
    // Taken by atomos-serving's one check of a socket systemd hands: a
    // socket that does not listen is refused at every accept(2), each a
    // failure the loop would wait out for ever: said at once.
    let accepting = atomos_serving::handed(OwnedFd::from(listener.try_clone()?))
        .map_err(|handed| std::io::Error::new(std::io::ErrorKind::InvalidInput, handed))?;
    accepting.set_nonblocking(true)?;
    let mut held = Held {
        giving,
        saying: Vec::new(),
        alive: false,
    };
    let mut event_loop = EventLoop::<Held>::new().map_err(std::io::Error::other)?;
    let handle = event_loop.handle();
    // The watchdog's beat, a timer of the same loop that marks it due; told
    // between the loop's turns, so that a loop that hangs tells it no more.
    // A half of no time is none: its timer would turn the loop without a
    // wait.
    if let Some(every) = Watch::of(&*supervisor, Instant::now())
        .beat()
        .filter(|beat| !beat.is_zero())
    {
        handle
            .insert_source(Timer::from_duration(every), move |_, held: &mut Held| {
                held.alive = true;
                TimeoutAction::ToDuration(every)
            })
            .map_err(std::io::Error::other)?;
    }
    handle
        .insert_source(
            Accepting::new(accepting, SOCKET),
            |accepted, held: &mut Held| match accepted {
                Accepted::Connection(stream) => held.answered(stream),
                Accepted::Resumed(said)
                | Accepted::Shut(said)
                | Accepted::Refused {
                    said: Some(said), ..
                } => held.saying.push(Saying::Said(said)),
                // A failure of a run's that is not said.
                Accepted::Refused { said: None, .. } => {}
            },
        )
        .map_err(std::io::Error::other)?;
    let stopping = event_loop.stop();
    let ran = event_loop.run(&mut held, |held| {
        if std::mem::take(&mut held.alive) {
            supervisor.tell(ALIVE);
        }
        held.said_in(journal);
        // Everything given, or wiped: the loop ends before it waits again.
        if held.giving.is_done() {
            stopping.stop();
        }
        None
    });
    held.said_in(journal);
    ran.map_err(std::io::Error::other)
}

/// What the early unit's loop holds: what is still to give, and what its
/// source said since the journal last heard it.
struct Held {
    giving: Giving,
    saying: Vec<Saying>,
    alive: bool,
}

/// A line the early unit's loop says.
enum Saying {
    /// What was given, an audit record.
    Given(String),
    /// Any other line.
    Said(Said),
}

impl Held {
    /// The connection `stream` answered: given its share, or nothing. Where
    /// the keyring took the unlock key and the early key is left, nobody
    /// asks for that after: it is said, and wiped, which ends the loop.
    fn answered(&mut self, stream: UnixStream) {
        let unlock_held = self.giving.unlock.is_some();
        match answered(stream, &mut self.giving) {
            Ok(said) => {
                self.saying.push(Saying::Given(said));
                if self.giving.early_key_outlived(unlock_held) {
                    self.giving.key = None;
                    self.saying.push(Saying::Said((
                        Priority::Warning,
                        &KEYRING_EARLY_NOT_ASKED_FOR,
                        "the early key was not asked for before the keyring took the unlock key, \
                         and is given to nobody now"
                            .to_owned(),
                    )));
                }
            }
            // Closed with nothing written: nothing given, never somebody
            // else's.
            Err(why) => self.saying.push(Saying::Said((
                Priority::Warning,
                &KEYRING_EARLY_REFUSED,
                format!("nothing was given: {}", atomos_error::said(&why)),
            ))),
        }
    }

    /// What the source said, said in `journal`, in its order.
    fn said_in(&mut self, journal: &mut dyn Journal) {
        for saying in self.saying.drain(..) {
            match saying {
                Saying::Given(said) => journal
                    .record(&Entry::new(Priority::Info, &KEYRING_EARLY_GIVEN, &said).audited()),
                Saying::Said((priority, message, line)) => journal.say(priority, message, line),
            }
        }
    }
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

/// [`give`] on `stream`, which then ends for the asker at once, whatever
/// else holds the connection: a close alone ends it only once no other
/// descriptor of it is open -- one a child forked before the close holds
/// until its exec -- and the asker reads on until then; a shutdown is the
/// socket's, every descriptor's. shutdown(2) of a Unix stream socket
/// refuses only a way that is none of its three.
fn answered(mut stream: UnixStream, giving: &mut Giving) -> Result<String, Refused> {
    let given = give(&mut stream, giving);
    let _ = stream.shutdown(std::net::Shutdown::Both);
    given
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
/// there is one: none where nothing answers there -- no early unit on this
/// machine, or one that did not open the vault -- or where what it gives is
/// no unlock key.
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
    use std::fs::File;
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;
    use std::time::Duration;

    use atomos_journal::message::journal::ACCEPTING_AGAIN;
    use atomos_journal::message::keyring::{
        KEYRING_EARLY_GIVEN, KEYRING_EARLY_NOT_ASKED_FOR, KEYRING_EARLY_REFUSED,
        KEYRING_PASSPHRASE_REFUSED,
    };
    use atomos_journal::notify::{ALIVE, Systemd, Told};
    use atomos_journal::{Priority, Recorded, Recording, Sending};
    use atomos_secret::SecretBox;
    use atomos_testkit::descriptors::Full;
    use atomos_testkit::timeout::Timeout;
    use atomos_vault::UnlockKey;

    use super::{Giving, KEYRING_UNIT, SOCKET, Unopened, answered, fetch, opened, serve};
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

    /// The test that runs alone in a child, its table of descriptors held
    /// full.
    const CHILD: &str = "ATOMOS_KEYRING_EARLY_CHILD";

    /// Whether the test `name` of this module ran again alone in a child
    /// of its own, and passed there: where it did not -- this is the child
    /// --, the test does its part.
    fn ran_in_a_child(name: &str) -> bool {
        if std::env::var_os(CHILD).is_some() {
            return false;
        }
        let exact = format!("early::tests::{name}");
        let output =
            atomos_testkit::run::Run::new(std::env::current_exe().expect("the test binary"))
                .args(["--exact", exact.as_str(), "--test-threads=1"])
                .env(CHILD, "1")
                .timeout(Timeout::Answer)
                .stderr_to_stdout()
                .output()
                .expect("the test again");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        true
    }

    /// A journal for the unit's loop, and the test's ear on it: every
    /// entry said in it.
    fn heard() -> (Sending, mpsc::Receiver<Recorded>) {
        let (sender, heard) = mpsc::channel();
        (Sending(sender), heard)
    }

    /// A line of a run of failures to accept on the early unit's socket:
    /// how many failures it says, and the pause it says the socket is asked
    /// again after, in milliseconds; `None` for any other line.
    fn failures(text: &str) -> Option<(u64, u64)> {
        let rest = text
            .strip_prefix(SOCKET)?
            .strip_prefix(": a connection could not be accepted, ")?;
        let (count, rest) = rest.split_once(" time(s) in a row: ")?;
        let (error, pause) = rest.rsplit_once("; asked again in ")?;
        assert!(error.ends_with("(os error 24)"), "{text}");
        Some((
            count.parse().expect("a count"),
            pause
                .strip_suffix(" ms")
                .and_then(|pause| pause.parse().ok())
                .expect("a pause"),
        ))
    }

    /// Requirement: a connection the early unit has no descriptor for is
    /// refused and asked for again after a pause of the unit's loop, and
    /// said at the error level at each doubling of that pause, never at
    /// each failure; once a descriptor is free, it is accepted and given
    /// its share, the run's end is said, and the unit ends with everything
    /// given (REQ-SERVING-2). Technique: fault-injection, the process's
    /// table of descriptors held full in a child of its own. Oracle:
    /// accept(2)'s `EMFILE`, and atomos-serving's pauses and lines.
    #[test]
    fn a_connection_the_unit_has_no_descriptor_for_is_waited_out_said_and_given_its_share() {
        if ran_in_a_child(
            "a_connection_the_unit_has_no_descriptor_for_is_waited_out_said_and_given_its_share",
        ) {
            return;
        }
        let (mut journal, heard) = heard();
        let directory = atomos_testkit::shallow::directory("early").expect("a directory");
        let socket = directory.path().join("give");
        let processes = directory.path().join("proc");
        let pid = std::process::id();
        atomos_testkit::peers::placed(&processes, pid, "/system.slice");
        let listener = UnixListener::bind(&socket).expect("bound");
        let giving = Giving {
            key: None,
            unlock: Some(UnlockKey::unsealed(&[7; 32]).expect("32 bytes")),
            user: atomos_syscall::process::getuid().as_raw(),
            processes: processes.clone(),
        };
        let served = std::thread::spawn(move || {
            serve(&listener, giving, &mut journal, &mut Systemd::default())
        });
        // A process in no unit is given nothing: the unit's loop runs.
        assert!(fetch(&socket).is_none());
        atomos_testkit::peers::placed(&processes, pid, &format!("/system.slice/{KEYRING_UNIT}"));
        // The keyring's one descriptor kept free while every other is held.
        let room = File::open("/dev/null").expect("/dev/null");
        let full = Full::held();
        drop(room);
        let asked = socket.clone();
        let fetching = std::thread::spawn(move || fetch(&asked));
        let first = loop {
            let entry = heard
                .recv_timeout(Timeout::Answer.duration())
                .expect("the refusal said");
            if failures(&entry.text).is_some() {
                break entry;
            }
        };
        // Descriptors free again: the keyring is taken, and given its share.
        drop(full);
        let given = fetching
            .join()
            .expect("fetched")
            .expect("the unlock key given");
        assert_eq!(given.expose_secret().as_slice(), &[7; 32][..]);
        served
            .join()
            .expect("served")
            .expect("ended, everything given");
        let said: Vec<Recorded> = std::iter::once(first).chain(heard.try_iter()).collect();
        let refusals: Vec<(Priority, (u64, u64))> = said
            .iter()
            .filter_map(|entry| failures(&entry.text).map(|run| (entry.priority, run)))
            .collect();
        // A line at the first, second, fourth, eighth failure and on, each
        // saying the pause of its own failure: 10 ms doubled for each before
        // it, a second at the most.
        for (index, (priority, (count, pause))) in refusals.iter().enumerate() {
            assert_eq!(*priority, Priority::Error, "{said:?}");
            assert_eq!(*count, 1 << index, "{said:?}");
            assert_eq!(*pause, (10 << (count - 1).min(7)).min(1000), "{said:?}");
        }
        let resumed: Vec<&Recorded> = said
            .iter()
            .filter(|entry| entry.message == Some(&ACCEPTING_AGAIN))
            .collect();
        let [resumed] = resumed.as_slice() else {
            panic!("the run's end said once: {said:?}");
        };
        assert_eq!(resumed.priority, Priority::Info);
        let failed: u64 = resumed
            .text
            .rsplit_once(", after ")
            .and_then(|(_, rest)| rest.strip_suffix(" failure(s) in a row"))
            .and_then(|count| count.parse().ok())
            .expect("how many failed");
        // Every doubling the run reached was said, and no failure past it.
        let last = refusals.last().map_or(0, |(_, (count, _))| *count);
        assert!(last <= failed && failed < 2 * last, "{said:?}");
        assert!(
            said.iter()
                .any(|entry| entry.message == Some(&KEYRING_EARLY_GIVEN)
                    && entry.text
                        == format!(
                            "{KEYRING_UNIT} was given the unlock key the vault was opened with"
                        )),
            "{said:?}"
        );
    }

    /// Requirement: what the early unit gives ends at once for the unit
    /// that asked (the module's comment: each is given once). Technique:
    /// breaker -- the early unit's end of the connection held open by a
    /// second descriptor of it, as a child another thread forked holds
    /// every descriptor of the process until it executes its program.
    /// Oracle: the asker's read of what it is given to its end, within an
    /// answer's time.
    #[test]
    fn what_is_given_ends_for_its_asker_though_another_descriptor_holds_the_connection() {
        use std::io::Read as _;
        let processes = tempfile::tempdir().expect("a directory");
        atomos_testkit::peers::placed(
            processes.path(),
            std::process::id(),
            &format!("/system.slice/{KEYRING_UNIT}"),
        );
        let (unit, asker) = std::os::unix::net::UnixStream::pair().expect("a pair");
        let held = unit.try_clone().expect("a second descriptor");
        let mut giving = Giving {
            key: None,
            unlock: Some(UnlockKey::unsealed(&[7; 32]).expect("32 bytes")),
            user: atomos_syscall::process::getuid().as_raw(),
            processes: processes.path().to_owned(),
        };
        answered(unit, &mut giving)
            .unwrap_or_else(|why| panic!("nothing given: {}", atomos_error::said(&why)));
        let mut given = Vec::new();
        super::Uninterrupted::new(asker, Timeout::Answer.duration())
            .read_to_end(&mut given)
            .expect("its end, the other descriptor still open");
        assert_eq!(given, [7; 32]);
        drop(held);
    }

    /// Verifies: REQ-SERVING-15. Technique: error guessing, a socket that
    /// does not listen. Oracle: specification (atomos-serving's one check
    /// of a handed socket).
    /// The early unit's socket that does not listen is refused at once, as
    /// atomos-serving's check says it, before anything is served.
    #[test]
    fn a_socket_that_does_not_listen_is_refused_at_once() {
        let (stream, _peer) = std::os::unix::net::UnixStream::pair().expect("a pair");
        let listener = UnixListener::from(std::os::fd::OwnedFd::from(stream));
        let giving = Giving {
            key: None,
            unlock: None,
            user: u32::MAX,
            processes: std::path::PathBuf::from("/nonexistent"),
        };
        let refused = serve(
            &listener,
            giving,
            &mut Recording::default(),
            &mut Systemd::default(),
        )
        .expect_err("refused");
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            refused.to_string(),
            "it is no Unix stream socket that listens"
        );
    }

    /// Requirement: the coordinator's ruling of 2026-12-30 on block
    /// earlywindow -- the unlock key is held until the keyring takes it, by
    /// no clock: whoever else asks is given nothing and the unit holds on;
    /// once the keyring has taken it, an early key nobody asked for is said
    /// given to nobody, wiped, and the unit ends. Technique: state
    /// transition over the askers, on the unit's own socket. Oracle: the
    /// module's words, and the unit's end with nothing left to give.
    /// Requirement: D-20261224-1434-20 item 1, the coordinator's ruling 3
    /// on servicehangs' review -- the early unit, watched as every service
    /// of atomos's own, tells systemd it is alive while it holds the unlock
    /// key for the keyring, its loop turned at each half of the watchdog's
    /// time. Technique: a watchdog of 40 ms and nobody asking until two
    /// beats were told; then the keyring, whose taking ends the unit.
    /// Oracle: `sd_watchdog_enabled(3)` -- told every half of the
    /// watchdog's time, and nothing else.
    #[test]
    fn the_unit_is_alive_at_every_beat_while_nobody_asks() {
        let directory = atomos_testkit::shallow::directory("early").expect("a directory");
        let socket = directory.path().join("give");
        let processes = directory.path().join("proc");
        let pid = std::process::id();
        atomos_testkit::peers::placed(&processes, pid, "/system.slice");
        let listener = UnixListener::bind(&socket).expect("bound");
        let told = Told::watched(Duration::from_millis(40));
        let mut systemd = told.clone();
        let giving = Giving {
            key: None,
            unlock: Some(UnlockKey::unsealed(&[7; 32]).expect("32 bytes")),
            user: atomos_syscall::process::getuid().as_raw(),
            processes: processes.clone(),
        };
        let served = std::thread::spawn(move || {
            serve(&listener, giving, &mut Recording::default(), &mut systemd)
        });
        told.awaited_where("two beats", Timeout::Answer.duration(), |states| {
            states.len() >= 2
        })
        .expect("two beats");
        atomos_testkit::peers::placed(&processes, pid, &format!("/system.slice/{KEYRING_UNIT}"));
        assert!(fetch(&socket).is_some(), "the unlock key given");
        served.join().expect("served").expect("ended");
        let said = told.states();
        assert!(said.iter().all(|said| said == ALIVE), "{said:?}");
    }

    #[test]
    fn the_unlock_key_is_held_until_the_keyring_takes_it_and_an_early_key_left_is_given_to_nobody()
    {
        let (mut journal, heard) = heard();
        let written = vault("right");
        let directory = atomos_testkit::shallow::directory("early").expect("a directory");
        let socket = directory.path().join("give");
        let processes = directory.path().join("proc");
        let pid = std::process::id();
        atomos_testkit::peers::placed(&processes, pid, "/system.slice");
        let listener = UnixListener::bind(&socket).expect("bound");
        let giving = Giving {
            key: Some(
                atomos_vault::Vault::open(&written, &phrase("right"))
                    .and_then(|vault| vault.early_key())
                    .expect("a key"),
            ),
            unlock: Some(UnlockKey::unsealed(&[7; 32]).expect("32 bytes")),
            user: atomos_syscall::process::getuid().as_raw(),
            processes: processes.clone(),
        };
        let served = std::thread::spawn(move || {
            serve(&listener, giving, &mut journal, &mut Systemd::default())
        });
        // A process in no unit, three times: given nothing, and the unit
        // holds on.
        for _ in 0..3 {
            assert!(fetch(&socket).is_none());
        }
        // The keyring: given the unlock key, which ends the unit.
        atomos_testkit::peers::placed(&processes, pid, &format!("/system.slice/{KEYRING_UNIT}"));
        let given = fetch(&socket).expect("the unlock key given");
        assert_eq!(given.expose_secret().as_slice(), &[7; 32][..]);
        served.join().expect("served").expect("ended");
        let said: Vec<(Priority, Option<&str>)> = heard
            .try_iter()
            .map(|entry| (entry.priority, entry.message.map(|message| message.id)))
            .collect();
        assert_eq!(
            said,
            [
                (Priority::Warning, Some(KEYRING_EARLY_REFUSED.id)),
                (Priority::Warning, Some(KEYRING_EARLY_REFUSED.id)),
                (Priority::Warning, Some(KEYRING_EARLY_REFUSED.id)),
                (Priority::Info, Some(KEYRING_EARLY_GIVEN.id)),
                (Priority::Warning, Some(KEYRING_EARLY_NOT_ASKED_FOR.id)),
            ]
        );
        // Nobody answers there any more.
        assert!(fetch(&socket).is_none());
    }

    /// Requirement: the keyring starts after the local filesystems, the
    /// device vault's mount among them, which waits for the early key, so
    /// an early key still held at the moment the
    /// keyring takes the unlock key is asked for by nobody, and given to
    /// nobody then. Technique: decision table over what was held before a
    /// give and what is held after. Oracle: outlived exactly where the give
    /// took the unlock key and the early key is left.
    #[test]
    fn an_early_key_is_outlived_only_where_the_keyring_just_took_the_unlock_key() {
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
        for (held_before, (key, unlock), outlived) in [
            // The keyring took the unlock key, the early key left: outlived.
            (true, (true, false), true),
            // The early key was taken, or nothing: not.
            (true, (false, true), false),
            (true, (true, true), false),
            (true, (false, false), false),
            // No unlock key held for the keyring before: no take of it.
            (false, (true, false), false),
            (false, (false, false), false),
        ] {
            assert_eq!(
                giving(key, unlock).early_key_outlived(held_before),
                outlived,
                "{held_before} {key} {unlock}"
            );
        }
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
            places: vec![std::path::PathBuf::from("/efi/EFI/ATOMOS/vault/vault.tpm")],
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
            [KEYRING_PASSPHRASE_REFUSED.id, KEYRING_PASSPHRASE_REFUSED.id]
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

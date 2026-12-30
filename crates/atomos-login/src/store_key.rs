// SPDX-License-Identifier: Apache-2.0

//! The person's store key S at their login (decision 0316 point 4; roadmap
//! M6.36): opened in the daemon's PAM transaction once PAM has said the
//! password is right -- the one place the password reaches (decision 0270)
//! -- or made at the person's first login, and handed to the person's
//! store, `atomos-credentials-store@<uid>`, the one key holder of their
//! secrets: at the session's start, and again at each unlock of a lock
//! screen, as the store drops it at suspend.
//!
//! **Kept** ([`Keys`]): one file per person and machine, the person's
//! store key sealed under their password and this machine's TPM
//! (`atomos_tpm::person`), in a directory of the daemon's own that no
//! person reads, by the one replacement (§5d rule 52). Never escrowed,
//! never in the project's escrow or a backup of it, and never derived from
//! the person's key K (C1, D-20261224-0120-4): nobody but the person opens
//! it, an administrator neither.
//!
//! **A password changed** where the file was not sealed anew -- in
//! Identity, on another machine, or by `passwd` -- is found when the
//! password PAM took opens nothing: the TPM counts that one try, and the
//! daemon asks the person once for the password before, opens S with it
//! and seals S anew under the current one ([`Keys::resealed`]). A password
//! that opens nothing then -- reset by an administrator, or forgotten --
//! leaves the file set aside, never deleted, and a new S is made: the
//! store's own files stay as they are, kept for its recovery code (22's
//! "locked" text).
//!
//! **Handed** ([`handed`]): the key goes to the store in a file of secret
//! memory of its own, atomos-secret's one hand-over
//! (`atomos_secret::handover`, coretech-r21): connected to the store's
//! socket, the process at the other end is judged by its pidfd (decision
//! 0216) to be the person's store unit itself before the file's descriptor
//! is sent; the store answers that it took it. S is in secret memory in
//! this daemon and in the store, never in ordinary memory between them.

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_cryptography::password::Cost;
use atomos_cryptography::tls::Uninterrupted;
use atomos_secret::{Key, SecretString};
use atomos_syscall::fs::{self, OFlags};
use atomos_syscall::net::{self, AddressFamily, SendFlags, SocketAddrUnix, SocketType};
use atomos_syscall_process::Errno;
use atomos_syscall_process::replacement::{self, Attributes, Existing};
use atomos_systemd_client::manager::{self, JobRemoved, Mode};
use atomos_tpm::person::{self, Kept, Purpose};

/// The store's unit, of which the person's is an instance by their user id
/// (decision 0316 point 1).
pub const STORE: &str = "atomos-credentials-store.service";

/// Where the daemon keeps every person's store key: its own state
/// directory, which no person reads.
pub const DIRECTORY: &str = "/var/lib/atomos-login/store-keys";

/// The name of a person's store key's file, in their directory.
const FILE: &str = "store-key";

/// What a file set aside is named, before the second it was set aside at.
const SET_ASIDE: &str = "locked-";

/// What the store answers once it has taken the key.
pub const TAKEN: u8 = b'T';

/// What the daemon sends beside the key's file.
pub const HANDING: u8 = b'S';

/// How the TPM is asked to seal and open a person's store key, in the
/// text of its file: the machine's own on `/dev/tpmrm0` ([`Machine`]), or
/// a test's.
pub trait Sealer: Send + Sync {
    /// `store` sealed under `password` (`atomos_tpm::person::seal`), as its
    /// file's text.
    ///
    /// # Errors
    ///
    /// What the TPM, or a derivation, refused.
    fn seal(&self, store: &Key, password: &SecretString) -> Result<String, atomos_tpm::Error>;

    /// The store key the file's text `kept` holds, opened with `password`
    /// (`atomos_tpm::person::open`).
    ///
    /// # Errors
    ///
    /// What the TPM, or a derivation, refused: a wrong password among it,
    /// as `atomos_cryptography::tpm::Error::Unauthorised`; a text that is
    /// no store key's.
    fn open(&self, kept: &str, password: &SecretString) -> Result<Key, atomos_tpm::Error>;
}

/// A TPM -- the machine's, on the kernel's resource manager
/// (`Device::Kernel`), or a test's software TPM -- opened for each seal and
/// each opening, so that the daemon holds no session with it between, at
/// `cost`: the policy's for a key made today ([`Cost::DEFAULT`]) on a
/// machine.
#[derive(Debug)]
pub struct Machine {
    /// The TPM.
    pub device: atomos_cryptography::tpm::Device,
    /// What a password's derivation costs.
    pub cost: Cost,
}

impl Machine {
    /// The TPM opened and its storage parent taken.
    fn tpm(
        &self,
    ) -> Result<
        (
            atomos_cryptography::tpm::Tpm,
            atomos_tpm::parent::StorageParent,
        ),
        atomos_tpm::Error,
    > {
        let mut tpm = atomos_cryptography::tpm::Tpm::open(self.device)?;
        let parent = atomos_tpm::parent::take(&mut tpm)?;
        Ok((tpm, parent))
    }
}

impl Sealer for Machine {
    fn seal(&self, store: &Key, password: &SecretString) -> Result<String, atomos_tpm::Error> {
        let (mut tpm, parent) = self.tpm()?;
        person::seal(
            &mut tpm,
            &parent,
            Purpose::Store,
            store,
            password,
            self.cost,
        )
        .map(|kept| kept.written())
    }

    fn open(&self, kept: &str, password: &SecretString) -> Result<Key, atomos_tpm::Error> {
        let kept = Kept::read(kept, Purpose::Store)?;
        let (mut tpm, parent) = self.tpm()?;
        person::open(&mut tpm, &parent, &kept, password)
    }
}

/// Why a person's store key was not opened, made or handed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The TPM, or a derivation, refused -- in dictionary-attack lockout
    /// among it.
    #[error(transparent)]
    Tpm(#[from] atomos_tpm::Error),
    /// The person's file or directory could not be read, written or moved.
    #[error("{} could not be {what}", place.display())]
    Kept {
        /// The file or directory.
        place: PathBuf,
        /// What was not done to it.
        what: &'static str,
        /// What the file system said.
        #[source]
        source: std::io::Error,
    },
}

/// What a password did to a person's store key.
#[derive(Debug)]
pub enum Opened {
    /// It opened it, or the person's first login made it.
    Key(Key),
    /// It opens nothing: it was changed where the store key was not sealed
    /// anew. The TPM counted the try; the password before is asked for.
    Changed,
    /// The file is not this TPM's -- the TPM itself said so: it was
    /// cleared, or the machine's mainboard replaced. The file is set aside
    /// where it says, never deleted, and a new store key is sealed under the
    /// password.
    Replaced(Key, PathBuf),
}

/// What the password before did.
#[derive(Debug)]
pub enum Resealed {
    /// It opened the store key, which is sealed anew under the current
    /// password.
    Kept(Key),
    /// It opened nothing -- a typo, or not the password before: nothing
    /// changed, and the person may try again, counted by the throttle.
    Wrong,
    /// The file is not this TPM's, as [`Opened::Replaced`].
    Replaced(Key, PathBuf),
}

/// Every person's store key on this machine: their files in a directory,
/// sealed and opened by a [`Sealer`], each person's under a lock of their
/// own -- so that two logins of one person at once never make two keys,
/// the later file replacing the earlier one's key, while another person's
/// login waits for nobody's derivation or TPM but their own.
///
/// A person whose password opened nothing is remembered while the daemon
/// runs: the TPM is asked with the password PAM took once, and after that
/// the password before is asked for at once, counted by the one throttle
/// before the TPM sees it. A password that opens nothing is a failure the
/// TPM counts against every key it holds under dictionary-attack
/// protection, and PAM's success, which ends the account's run, would
/// otherwise let each login spend one.
pub struct Keys {
    /// Where the files are: [`DIRECTORY`] on a machine.
    directory: PathBuf,
    /// The TPM.
    sealer: Box<dyn Sealer>,
    /// Each person's lock, by user id, made at their first login of the
    /// daemon's run: held while their key is opened, made, sealed anew or
    /// set aside.
    persons: Mutex<BTreeMap<u32, Arc<Mutex<Person>>>>,
}

/// What the daemon remembers of a person while it runs.
#[derive(Debug, Default)]
struct Person {
    /// Their password opened nothing of their store key: the TPM is not
    /// asked with it again.
    unopened: bool,
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Keys")
            .field("directory", &self.directory)
            .finish_non_exhaustive()
    }
}

impl Keys {
    /// Every person's store key, their files in `directory` -- [`DIRECTORY`]
    /// on a machine -- sealed and opened by `sealer`.
    #[must_use]
    pub fn new(directory: PathBuf, sealer: Box<dyn Sealer>) -> Self {
        Self {
            directory,
            sealer,
            persons: Mutex::new(BTreeMap::new()),
        }
    }

    /// The lock of the person `uid`, made where they have none yet. The
    /// lock of every person is held only while it is looked up.
    fn person(&self, uid: u32) -> Arc<Mutex<Person>> {
        let mut persons = self.persons.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(persons.entry(uid).or_default())
    }

    /// The store key of the person `uid`, opened with `password` -- the
    /// one PAM has just said is right --, or made and sealed under it at
    /// their first login; set aside and made anew, at `now`, where the TPM
    /// says the file is not its own.
    ///
    /// # Errors
    ///
    /// [`Error::Tpm`] where the TPM refused but for a wrong password or a
    /// file of another TPM's -- dictionary-attack lockout, a file that is no
    /// store key's, no TPM --, and [`Error::Kept`] where the file could not
    /// be read, written or set aside.
    pub fn opened(&self, uid: u32, password: &SecretString, now: u64) -> Result<Opened, Error> {
        let held = self.person(uid);
        let mut person = held.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(kept) = self.kept(uid)? else {
            return self.made(uid, password).map(Opened::Key);
        };
        if person.unopened {
            return Ok(Opened::Changed);
        }
        match self.sealer.open(&kept, password) {
            Ok(key) => Ok(Opened::Key(key)),
            Err(error) if wrong(&error) => {
                person.unopened = true;
                Ok(Opened::Changed)
            }
            Err(error) if foreign(&error) => {
                let (key, aside) = self.replaced(uid, password, now)?;
                Ok(Opened::Replaced(key, aside))
            }
            Err(error) => Err(error.into()),
        }
    }

    /// The store key of `uid` opened with `previous`, the password before,
    /// and sealed anew under `current`; nothing changed where `previous`
    /// opens nothing; or the file set aside at `now` and a new key made
    /// under `current`, where the TPM says it is not its own.
    ///
    /// # Errors
    ///
    /// As [`Keys::opened`].
    pub fn resealed(
        &self,
        uid: u32,
        previous: &SecretString,
        current: &SecretString,
        now: u64,
    ) -> Result<Resealed, Error> {
        let held = self.person(uid);
        let mut person = held.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(kept) = self.kept(uid)? else {
            person.unopened = false;
            return self.made(uid, current).map(Resealed::Kept);
        };
        let resealed = match self.sealer.open(&kept, previous) {
            Ok(key) => {
                self.write(uid, &self.sealer.seal(&key, current)?)?;
                Resealed::Kept(key)
            }
            Err(error) if wrong(&error) => return Ok(Resealed::Wrong),
            Err(error) if foreign(&error) => {
                let (key, aside) = self.replaced(uid, current, now)?;
                Resealed::Replaced(key, aside)
            }
            Err(error) => return Err(error.into()),
        };
        person.unopened = false;
        Ok(resealed)
    }

    /// The person `uid` does not know the password before: their file set
    /// aside at `now` -- never deleted, so that the password before, found
    /// again, still opens it -- and a new store key sealed under `current`.
    /// The person opens their store's files with its recovery code.
    ///
    /// # Errors
    ///
    /// As [`Keys::opened`].
    pub fn forgotten(
        &self,
        uid: u32,
        current: &SecretString,
        now: u64,
    ) -> Result<(Key, Option<PathBuf>), Error> {
        let held = self.person(uid);
        let mut person = held.lock().unwrap_or_else(PoisonError::into_inner);
        let made = match self.kept(uid)? {
            Some(_) => self
                .replaced(uid, current, now)
                .map(|(key, aside)| (key, Some(aside)))?,
            None => (self.made(uid, current)?, None),
        };
        person.unopened = false;
        Ok(made)
    }

    /// `uid`'s file set aside at `now` and a new store key sealed under
    /// `password`.
    fn replaced(
        &self,
        uid: u32,
        password: &SecretString,
        now: u64,
    ) -> Result<(Key, PathBuf), Error> {
        let aside = self.set_aside(uid, now)?;
        let key = self.made(uid, password)?;
        Ok((key, aside))
    }

    /// The person's directory.
    fn directory_of(&self, uid: u32) -> PathBuf {
        self.directory.join(uid.to_string())
    }

    /// The text of the person's file, where there is one.
    fn kept(&self, uid: u32) -> Result<Option<String>, Error> {
        let place = self.directory_of(uid).join(FILE);
        let text = match read_bounded(&place) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(Error::Kept {
                    place,
                    what: "read",
                    source,
                });
            }
        };
        Ok(Some(text))
    }

    /// A new store key for `uid`, sealed under `password` and written.
    fn made(&self, uid: u32, password: &SecretString) -> Result<Key, Error> {
        let key = person::new_key()?;
        self.write(uid, &self.sealer.seal(&key, password)?)?;
        Ok(key)
    }

    /// `kept` written as `uid`'s file, whole or not at all.
    fn write(&self, uid: u32, kept: &str) -> Result<(), Error> {
        let directory = self.directory_of(uid);
        made_directory(&directory)?;
        let place = directory.join(FILE);
        replacement::replace(
            &place,
            Attributes::masked(0o600),
            Existing::Replaced,
            |mut file| file.write_all(kept.as_bytes()),
        )
        .map_err(|source| Error::Kept {
            place,
            what: "written",
            source,
        })
    }

    /// `uid`'s file moved aside, under `now`, the second it is set aside
    /// at: linked under that name -- which fails where the name is taken,
    /// so that nothing set aside before is overwritten -- and then its own
    /// name taken away.
    fn set_aside(&self, uid: u32, now: u64) -> Result<PathBuf, Error> {
        let directory = self.directory_of(uid);
        let place = directory.join(FILE);
        let aside = directory.join(format!("{SET_ASIDE}{now}"));
        let refused = |what, source| Error::Kept {
            place: place.clone(),
            what,
            source,
        };
        std::fs::hard_link(&place, &aside).map_err(|source| refused("set aside", source))?;
        let unlinked = std::fs::remove_file(&place);
        unlinked.map_err(|source| refused("taken away once set aside", source))?;
        Ok(aside)
    }
}

/// Whether `error` is the TPM's answer to a wrong password.
fn wrong(error: &atomos_tpm::Error) -> bool {
    matches!(
        error,
        atomos_tpm::Error::Tpm(atomos_cryptography::tpm::Error::Unauthorised(_))
    )
}

/// Whether `error` is the TPM's own answer that the file's object is not
/// its own (`TPM_RC_INTEGRITY` at `TPM2_Load`): never a busy TPM, one in
/// lockout, or none.
fn foreign(error: &atomos_tpm::Error) -> bool {
    matches!(
        error,
        atomos_tpm::Error::Tpm(atomos_cryptography::tpm::Error::Foreign(_))
    )
}

/// `directory` made where it is not, open to the daemon's account alone.
fn made_directory(directory: &Path) -> Result<(), Error> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .map_err(|source| Error::Kept {
            place: directory.to_path_buf(),
            what: "made",
            source,
        })
}

/// The text of the file at `place`, read no further than a store key is
/// long.
fn read_bounded(place: &Path) -> Result<String, std::io::Error> {
    let mut text = String::new();
    std::fs::File::open(place)?
        .take(u64::try_from(Kept::LARGEST).unwrap_or(u64::MAX) + 1)
        .read_to_string(&mut text)?;
    Ok(text)
}

/// Where the person `uid`'s store listens for their key: a socket in a
/// directory of the store's own unit, beside its others.
#[must_use]
pub fn place(uid: u32) -> PathBuf {
    Path::new(SOCKETS).join(uid.to_string()).join(SOCKET)
}

/// The directory under which every person's store keeps its sockets.
pub const SOCKETS: &str = "/run/atomos-credentials-store";

/// The name of the socket a person's store takes its key on.
const SOCKET: &str = "key";

/// How a person's store key reaches their store: each person's store on
/// this machine ([`Stores`]), or a test's.
pub trait Hand: Send + Sync {
    /// `key`, the person `uid`'s store key, handed to their store.
    ///
    /// # Errors
    ///
    /// [`Unhanded`]: why the store holds no key from this hand-over.
    fn hand(&self, uid: u32, key: &Key) -> Result<(), Unhanded>;
}

/// Every person's store on this machine: started by systemd on the bus at
/// `address` -- the system bus -- and waited for until it is ready
/// ([`started`]), then handed the key at its [`place`], judged by its
/// unit's own group under `roots` -- the machine's
/// ([`atomos_peer::Roots::machine`]); each wait at most `within`.
#[derive(Debug, Clone)]
pub struct Stores {
    /// The bus systemd is asked on.
    pub address: String,
    /// Where the control groups are read.
    pub roots: atomos_peer::Roots,
    /// How long the store's start, and its answer, are each waited for.
    pub within: Duration,
}

impl Hand for Stores {
    fn hand(&self, uid: u32, key: &Key) -> Result<(), Unhanded> {
        started(&self.address, uid, self.within)?;
        handed(&place(uid), &self.roots, uid, key, self.within)
    }
}

/// The person `uid`'s store started by systemd on the bus at `address`
/// (`StartUnit` of their instance of [`STORE`], mode `replace`) and waited
/// for until systemd says its start job ended `done`, within `within`. The
/// wait is on systemd's word of the job's end (`JobRemoved`), an event,
/// never a look again; a job ends once the unit is ready -- for a service
/// of `Type=notify`, once it said `READY=1` --, and a store that runs
/// already ends its job at once.
///
/// # Errors
///
/// [`Unhanded::Unstarted`]: the bus or systemd could not be asked, the job
/// ended otherwise, or did not end in time.
pub fn started(address: &str, uid: u32, within: Duration) -> Result<(), Unhanded> {
    // The store's name is a constant's: an instance of it is always one.
    let unit = atomos_peer::unit::person_instance(STORE, uid).unwrap_or_default();
    let why = match start_ended(address, &unit, within) {
        Ok(Some(ended)) if ended.done() => return Ok(()),
        Ok(Some(ended)) => format!("its start job ended {}", ended.result),
        Ok(None) => format!("its start job did not end within {} s", within.as_secs()),
        Err(error) => atomos_error::said(&error),
    };
    Err(Unhanded::Unstarted { unit, why })
}

/// The end of the start job of `unit`, as systemd on the bus at `address`
/// says it, once it has started it: `None` where the job did not end
/// within `within`.
fn start_ended(
    address: &str,
    unit: &str,
    within: Duration,
) -> Result<Option<JobRemoved>, atomos_systemd_client::Error> {
    let deadline = Instant::now() + within;
    let left = || deadline.saturating_duration_since(Instant::now());
    let mut connection = atomos_dbus::connection::Connection::open(address, left())?;
    connection.add_match(&manager::jobs_removed()?, left())?;
    // The manager's own unique name is what its signals are told by: the
    // sender of the answer that subscribes this connection to them, which
    // a bus always names.
    let (message, answer) = manager::subscribe()?.into_parts();
    let reply = connection.call(&message, left())?;
    answer.read(&reply)?;
    let manager = reply.sender().map(ToString::to_string).ok_or(
        atomos_systemd_client::Error::Unexpected {
            method: "Subscribe",
        },
    )?;
    let job = manager::start_unit(unit, Mode::Replace)?.on(&mut connection, left())?;
    // A job's end that came before the start's answer was read is kept
    // for the connection's caller.
    let mut ended = None;
    while let Some(message) = connection.kept() {
        ended = ended.or_else(|| JobRemoved::read(&message, &manager).filter(|end| end.job == job));
    }
    match ended {
        Some(ended) => Ok(Some(ended)),
        None => manager::ended(
            &mut connection,
            &job,
            &manager,
            left(),
            &mut VecDeque::new(),
        ),
    }
}

/// Why a store key was not handed to the store.
#[derive(Debug, thiserror::Error)]
pub enum Unhanded {
    /// systemd did not start the store, or was not asked.
    #[error("{unit} was not started: {why}")]
    Unstarted {
        /// The store's unit.
        unit: String,
        /// Why.
        why: String,
    },
    /// The store's socket could not be reached, written or read.
    #[error("the store's socket {} could not be {what}", place.display())]
    Unreached {
        /// The socket.
        place: PathBuf,
        /// What was not done.
        what: &'static str,
        /// What the kernel said.
        #[source]
        source: std::io::Error,
    },
    /// The process at the other end is not judged to be the person's
    /// store, or could not be judged: nothing is handed to it.
    #[error("the process at the store's socket is not judged the person's store")]
    NotTheStore(#[source] atomos_peer::Refusal),
    /// The store did not say it took the key.
    #[error("the store did not say it took the key")]
    Untaken,
}

/// `key`, the person `uid`'s store key, handed to their store at its
/// socket `place`: connected, the process at the other end judged by its
/// pidfd to be of `uid`'s instance of [`STORE`] itself, as that unit's own
/// group under `roots` lists its processes (decision 0216; the store runs
/// under an account of its own, whose `/proc` this daemon does not see),
/// then the key's file of secret
/// memory sent beside one byte, [`HANDING`], and the store's answer,
/// [`TAKEN`], waited for at most `within`.
///
/// # Errors
///
/// [`Unhanded`]: why the store holds no key from this hand-over.
pub fn handed(
    place: &Path,
    roots: &atomos_peer::Roots,
    uid: u32,
    key: &Key,
    within: Duration,
) -> Result<(), Unhanded> {
    let unreached = |what| {
        move |source| Unhanded::Unreached {
            place: place.to_path_buf(),
            what,
            source,
        }
    };
    let reached = reached(place).map_err(|errno| unreached("connected to")(errno.into()))?;
    let stream = UnixStream::from(reached);
    // The store's name is a constant's: an instance of it is always one.
    // Were it none, the empty name is refused before anything is read.
    let store = atomos_peer::unit::person_instance(STORE, uid).unwrap_or_default();
    atomos_peer::Caller::of(&stream)
        .and_then(|caller| caller.admitted(roots, &[atomos_peer::Rule::SystemUnit(&store)]))
        .map_err(Unhanded::NotTheStore)?;
    let handing = atomos_secret::handover::Handing::of(key);
    // Each wait within its bound, a signal never ending it (§5d rule 38).
    let mut bounded = Uninterrupted::new(&stream, within);
    let handed = [handing.descriptor()];
    bounded
        .sent(|stream| {
            Ok(net::sendmsg(
                stream,
                &[HANDING],
                &handed,
                SendFlags::NOSIGNAL,
            )?)
        })
        .map_err(unreached("written"))?;
    let mut answer = [0_u8; 1];
    bounded.read_exact(&mut answer).map_err(unreached("read"))?;
    if answer == [TAKEN] {
        Ok(())
    } else {
        Err(Unhanded::Untaken)
    }
}

/// A connection to the store's socket at `place`, made without waiting: a
/// Unix socket connects at once or not at all, and a store whose queue of
/// connections is full answers `EAGAIN` (unix(7)) rather than holding the
/// person's login. Its calls wait again once it is made, each within its
/// bound.
fn reached(place: &Path) -> Result<OwnedFd, Errno> {
    let socket = net::socket(AddressFamily::UNIX, SocketType::STREAM, None)?;
    fs::fcntl_setfl(&socket, OFlags::NONBLOCK)?;
    net::connect(&socket, &SocketAddrUnix::new(place)?)?;
    fs::fcntl_setfl(&socket, OFlags::empty())?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, mpsc};

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_dbus::message::Message;
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::value::Value;
    use atomos_namespace::{ReverseDomainName, Standard};
    use atomos_peer::Roots;
    use atomos_secret::{KEY, Key, SecretBox, SecretString};
    use atomos_syscall::net;
    use atomos_testkit::bus::{self, Bus, Configuration, Service};
    use atomos_testkit::timeout::Timeout;

    use super::{
        FILE, HANDING, Hand as _, Keys, Opened, Resealed, Sealer, Stores, TAKEN, Unhanded, handed,
        place, started,
    };

    /// The TPM as these tests stand it in: what was sealed, with the
    /// password that opens it, by the number its text names. A text that
    /// begins `another TPM's` is a file another TPM made.
    #[derive(Default)]
    struct StandIn(Mutex<Vec<(String, [u8; KEY])>>);

    impl Sealer for StandIn {
        fn seal(&self, store: &Key, password: &SecretString) -> Result<String, atomos_tpm::Error> {
            let mut sealed = self.0.lock().expect("not poisoned");
            sealed.push((password.expose_secret().to_owned(), *store.expose_secret()));
            Ok(format!("stand-in {}\n", sealed.len() - 1))
        }

        fn open(&self, kept: &str, password: &SecretString) -> Result<Key, atomos_tpm::Error> {
            if kept.starts_with(ANOTHER_TPM_S) {
                return Err(atomos_cryptography::tpm::Error::Foreign("TPM2_Load").into());
            }
            let number: usize = kept
                .strip_prefix("stand-in ")
                .and_then(|number| number.trim_end().parse().ok())
                .ok_or_else(|| atomos_tpm::Error::NotAPersonsKey(kept.to_owned()))?;
            let (right, key) = self.0.lock().expect("not poisoned")[number].clone();
            if password.expose_secret() == right {
                Ok(SecretBox::new(Box::new(key)))
            } else {
                Err(atomos_cryptography::tpm::Error::Unauthorised("TPM2_Unseal").into())
            }
        }
    }

    /// How a file another TPM made begins, for [`StandIn`].
    const ANOTHER_TPM_S: &str = "another TPM's";

    /// The second the tests set a file aside at.
    const NOW: u64 = 7;

    fn password(text: &str) -> SecretString {
        SecretString::from(text)
    }

    fn keys(directory: &Path) -> Keys {
        Keys::new(directory.to_path_buf(), Box::new(StandIn::default()))
    }

    /// The key `opened` holds: none where the password opened nothing.
    fn key(opened: Opened) -> Option<[u8; KEY]> {
        match opened {
            Opened::Key(key) => Some(*key.expose_secret()),
            Opened::Changed => None,
            Opened::Replaced(..) => panic!("set aside, where it was to open"),
        }
    }

    /// The key person 1000's `text` opens.
    fn opened(keys: &Keys, text: &str) -> [u8; KEY] {
        key(keys.opened(1000, &password(text), NOW).expect("opened")).expect("a key")
    }

    /// What the password before did: the key kept, none where it was
    /// wrong, or the new key and where the file was set aside.
    #[derive(Debug, PartialEq, Eq)]
    enum Done {
        Kept([u8; KEY]),
        Wrong,
        Replaced([u8; KEY], PathBuf),
    }

    /// [`Done`] of what `resealed` says.
    fn resealed(resealed: Resealed) -> Done {
        match resealed {
            Resealed::Kept(key) => Done::Kept(*key.expose_secret()),
            Resealed::Wrong => Done::Wrong,
            Resealed::Replaced(key, aside) => Done::Replaced(*key.expose_secret(), aside),
        }
    }

    /// The permissions of the file or directory at `place`.
    fn permissions(place: &Path) -> u32 {
        std::fs::metadata(place)
            .expect("there")
            .permissions()
            .mode()
            & 0o777
    }

    /// Verifies: REQ-SECRETS-79. Technique: scenario. Oracle: specification.
    #[test]
    fn a_first_login_makes_the_key_which_later_logins_open_in_a_file_nobody_else_reads() {
        let directory = tempfile::tempdir().expect("a directory");
        let keys = keys(directory.path());
        let first = opened(&keys, "right");
        assert_ne!(first, [0; KEY]);
        assert_eq!(opened(&keys, "right"), first);
        let person = directory.path().join("1000");
        assert_eq!(permissions(&person), 0o700);
        assert_eq!(permissions(&person.join(FILE)), 0o600);
        // Another person's first login makes a key of their own.
        let other = key(keys.opened(1001, &password("right"), NOW).expect("opened"));
        assert!(other.is_some_and(|other| other != first));
        // Shown, the keys say where they are, nothing of the TPM.
        let shown = format!("{keys:?}");
        assert!(shown.starts_with("Keys { directory: \""), "{shown}");
        assert!(shown.ends_with(", .. }"), "{shown}");
    }

    /// Verifies: REQ-SECRETS-80. Technique: state-transition. Oracle: specification.
    ///
    /// A password changed elsewhere opens nothing, once asked of the TPM;
    /// a wrong password before changes nothing, as often as it is tried;
    /// the right one opens the key and seals it anew under the current
    /// password.
    #[test]
    fn a_changed_password_is_found_and_the_one_before_seals_the_key_anew() {
        let directory = tempfile::tempdir().expect("a directory");
        let keys = keys(directory.path());
        let first = opened(&keys, "before");
        assert_eq!(
            key(keys.opened(1000, &password("after"), NOW).expect("asked")),
            None
        );
        let file = directory.path().join("1000").join(FILE);
        let written = std::fs::read(&file).expect("the file");
        for typo in ["befor", "beforee"] {
            assert_eq!(
                resealed(
                    keys.resealed(1000, &password(typo), &password("after"), NOW)
                        .expect("tried")
                ),
                Done::Wrong
            );
            assert_eq!(std::fs::read(&file).expect("the file"), written);
            // Still asked for at the next login, the TPM not asked again.
            assert_eq!(
                key(keys.opened(1000, &password("after"), NOW).expect("asked")),
                None
            );
        }
        assert_eq!(
            resealed(
                keys.resealed(1000, &password("before"), &password("after"), NOW)
                    .expect("resealed")
            ),
            Done::Kept(first)
        );
        // Sealed anew: the current password opens it, the one before no
        // more.
        assert_eq!(opened(&keys, "after"), first);
        assert_eq!(
            key(keys.opened(1000, &password("before"), NOW).expect("asked")),
            None
        );
        // A person with no file yet: the password before is not needed,
        // the key is made under the current one.
        let Done::Kept(made) = resealed(
            keys.resealed(1001, &password("before"), &password("now"), NOW)
                .expect("made"),
        ) else {
            panic!("made");
        };
        assert_eq!(
            key(keys.opened(1001, &password("now"), NOW).expect("opened")),
            Some(made)
        );
    }

    /// Verifies: REQ-SECRETS-80. Technique: scenario. Oracle: specification.
    ///
    /// A person who says they do not know the password before: their file
    /// set aside, never deleted -- the password before, found again,
    /// still opens it -- and a new key made under the current one; set
    /// aside again in the same second, refused, nothing overwritten.
    #[test]
    fn a_password_before_not_known_sets_the_file_aside_and_never_deletes_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let sealer = std::sync::Arc::new(StandIn::default());
        let keys = Keys::new(
            directory.path().to_path_buf(),
            Box::new(Shared(std::sync::Arc::clone(&sealer))),
        );
        let first = opened(&keys, "before");
        let person = directory.path().join("1000");
        let written = std::fs::read(person.join(FILE)).expect("the file");
        let (new, aside) = keys
            .forgotten(1000, &password("reset"), NOW)
            .expect("set aside");
        let aside = aside.expect("a file set aside");
        assert_eq!(aside, person.join("locked-7"));
        assert_eq!(std::fs::read(&aside).expect("kept aside"), written);
        assert_ne!(*new.expose_secret(), first);
        assert_eq!(opened(&keys, "reset"), *new.expose_secret());
        // The password before, found again, opens the file set aside.
        let text = std::fs::read_to_string(&aside).expect("kept aside");
        assert_eq!(
            *sealer
                .open(&text, &password("before"))
                .expect("it opens")
                .expose_secret(),
            first
        );
        let refused = keys
            .forgotten(1000, &password("reset again"), NOW)
            .expect_err("the name is taken");
        assert!(
            matches!(
                refused,
                super::Error::Kept {
                    what: "set aside",
                    ..
                }
            ),
            "{refused:?}"
        );
        assert_eq!(std::fs::read(&aside).expect("still kept"), written);
        assert_eq!(opened(&keys, "reset"), *new.expose_secret());
        // A person with no file: nothing to set aside, a key made.
        let (_, nothing) = keys.forgotten(1001, &password("now"), NOW).expect("made");
        assert_eq!(nothing, None);
    }

    /// A [`StandIn`] the test keeps a hold of too.
    struct Shared(std::sync::Arc<StandIn>);

    impl Sealer for Shared {
        fn seal(&self, store: &Key, password: &SecretString) -> Result<String, atomos_tpm::Error> {
            self.0.seal(store, password)
        }

        fn open(&self, kept: &str, password: &SecretString) -> Result<Key, atomos_tpm::Error> {
            self.0.open(kept, password)
        }
    }

    /// What a person does where their password opened nothing: leave,
    /// type the password before wrong and then right, type it right, or
    /// say they do not know it.
    #[derive(Debug, Clone, Copy)]
    enum Then {
        Cancel,
        Typo,
        Right,
        Forget,
    }

    /// A step of a person's life with their password: changed elsewhere
    /// to one of three, or a login with it.
    #[derive(Debug, Clone, Copy)]
    enum Step {
        Changed(u8),
        Login(Then),
    }

    fn step() -> impl proptest::strategy::Strategy<Value = Step> {
        use proptest::strategy::{Just, Strategy as _};
        proptest::prop_oneof![
            (0u8..3).prop_map(Step::Changed),
            proptest::prop_oneof![
                Just(Then::Cancel),
                Just(Then::Typo),
                Just(Then::Right),
                Just(Then::Forget),
            ]
            .prop_map(Step::Login),
        ]
    }

    /// The person as the model holds them: the password PAM takes, the one
    /// the file is sealed under, the key it holds, whether the TPM was
    /// asked with the current one in vain, and each file set aside with
    /// the password and key it holds.
    struct Model {
        current: String,
        sealed: Option<(String, [u8; KEY])>,
        unopened: bool,
        aside: Vec<(PathBuf, String, [u8; KEY])>,
    }

    impl Model {
        /// A login at `now`, and what the person does after, held to the
        /// model.
        fn logged_in(&mut self, keys: &Keys, then: Then, now: u64) {
            let current = password(&self.current);
            let opened = keys.opened(1000, &current, now).expect("opened");
            let Some((under, held)) = self.sealed.clone() else {
                let Opened::Key(made) = opened else {
                    panic!("a first login makes the key: {opened:?}");
                };
                self.sealed = Some((self.current.clone(), *made.expose_secret()));
                return;
            };
            match opened {
                Opened::Key(key) => {
                    assert!(!self.unopened && under == self.current, "opened");
                    assert_eq!(*key.expose_secret(), held);
                    return;
                }
                Opened::Changed => assert!(self.unopened || under != self.current),
                Opened::Replaced(..) => panic!("set aside: {opened:?}"),
            }
            self.unopened = true;
            match then {
                Then::Cancel => {}
                Then::Typo | Then::Right => {
                    if matches!(then, Then::Typo) {
                        let typo = keys.resealed(1000, &password("a typo"), &current, now);
                        assert_eq!(resealed(typo.expect("tried")), Done::Wrong);
                    }
                    let right = keys.resealed(1000, &password(&under), &current, now);
                    assert_eq!(resealed(right.expect("tried")), Done::Kept(held));
                    self.sealed = Some((self.current.clone(), held));
                    self.unopened = false;
                }
                Then::Forget => {
                    let (made, aside) = keys.forgotten(1000, &current, now).expect("made");
                    assert_ne!(*made.expose_secret(), held);
                    self.aside.push((aside.expect("set aside"), under, held));
                    self.sealed = Some((self.current.clone(), *made.expose_secret()));
                    self.unopened = false;
                }
            }
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-SECRETS-80. Technique: property, state-transition. Oracle: reference.
        ///
        /// Over any sequence of passwords changed elsewhere and logins --
        /// left at the question, a typo before the password before, it
        /// right, or not known --, the key opens with the password it is
        /// sealed under as the model holds it, the TPM is asked with a
        /// password that opened nothing once, a typo changes nothing, and
        /// every file set aside still opens with the password before to the
        /// key it held.
        #[test]
        fn any_life_of_changed_passwords_keeps_the_person_s_key(
            steps in proptest::collection::vec(step(), 1..24)
        ) {
            let directory = tempfile::tempdir().expect("a directory");
            let sealer = std::sync::Arc::new(StandIn::default());
            let keys = Keys::new(
                directory.path().to_path_buf(),
                Box::new(Shared(std::sync::Arc::clone(&sealer))),
            );
            let mut model = Model {
                current: String::from("password 0"),
                sealed: None,
                unopened: false,
                aside: Vec::new(),
            };
            for (now, step) in (1u64..).zip(steps) {
                match step {
                    Step::Changed(to) => model.current = format!("password {to}"),
                    Step::Login(then) => model.logged_in(&keys, then, now),
                }
            }
            for (aside, under, held) in &model.aside {
                let text = std::fs::read_to_string(aside).expect("kept aside");
                let key = sealer.open(&text, &password(under)).expect("it opens");
                proptest::prop_assert_eq!(key.expose_secret(), held);
            }
        }
    }

    /// Verifies: REQ-SECRETS-82. Technique: partition. Oracle: specification.
    ///
    /// A file the TPM says is not its own -- at a login, or under the
    /// password before -- is set aside, never deleted, and a new key made
    /// under the current password; the person's later logins open it.
    #[test]
    fn a_file_another_tpm_made_is_set_aside_and_a_new_key_made() {
        let directory = tempfile::tempdir().expect("a directory");
        let keys = keys(directory.path());
        for (uid, previous) in [(1000, false), (1001, true)] {
            let person = directory.path().join(uid.to_string());
            std::fs::create_dir_all(&person).expect("a directory");
            std::fs::write(person.join(FILE), format!("{ANOTHER_TPM_S} {uid}\n")).expect("written");
            let done = if previous {
                resealed(
                    keys.resealed(uid, &password("before"), &password("now"), NOW)
                        .expect("replaced"),
                )
            } else {
                match keys.opened(uid, &password("now"), NOW).expect("replaced") {
                    Opened::Replaced(new, aside) => Done::Replaced(*new.expose_secret(), aside),
                    Opened::Key(_) | Opened::Changed => Done::Wrong,
                }
            };
            let Done::Replaced(new, aside) = done else {
                panic!("set aside, as {done:?}");
            };
            assert_eq!(aside, person.join("locked-7"));
            assert_eq!(
                std::fs::read_to_string(&aside).expect("kept aside"),
                format!("{ANOTHER_TPM_S} {uid}\n")
            );
            assert_eq!(
                key(keys.opened(uid, &password("now"), NOW).expect("opened")),
                Some(new)
            );
        }
    }

    /// Verifies: REQ-SECRETS-79. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_that_cannot_be_read_or_written_is_said_and_opens_nothing() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = |uid: &str| directory.path().join(uid);
        let refused = |result: Result<(), super::Error>| match result {
            Err(super::Error::Kept { what, .. }) => what,
            Err(super::Error::Tpm(_)) => "the TPM",
            Ok(()) => "nothing",
        };
        // A directory where the person's file is: not read.
        std::fs::create_dir_all(at("1000").join(FILE)).expect("in the way");
        let keys = keys(directory.path());
        assert_eq!(
            refused(keys.opened(1000, &password("right"), NOW).map(drop)),
            "read"
        );
        // A person's directory the daemon may not write in: their key
        // opened, and not sealed anew.
        keys.opened(1003, &password("before"), NOW).expect("made");
        keys.opened(1003, &password("after"), NOW).expect("asked");
        std::fs::set_permissions(at("1003"), std::fs::Permissions::from_mode(0o500))
            .expect("closed");
        let unwritten = keys.resealed(1003, &password("before"), &password("after"), NOW);
        std::fs::set_permissions(at("1003"), std::fs::Permissions::from_mode(0o700))
            .expect("opened");
        assert_eq!(refused(unwritten.map(drop)), "written");
        assert_eq!(
            refused(
                keys.resealed(1003, &password("before"), &password("after"), NOW)
                    .map(drop)
            ),
            "nothing"
        );
        // A link to nowhere where the person's directory is: no file
        // there to read, and no directory made.
        std::os::unix::fs::symlink(at("nowhere"), at("1001")).expect("in the way");
        assert_eq!(
            refused(keys.opened(1001, &password("right"), NOW).map(drop)),
            "made"
        );
        // A file that is no store key's: the TPM's refusal said, the
        // password before tried or not, and nothing set aside.
        std::fs::create_dir(at("1002")).expect("a directory");
        std::fs::write(at("1002").join(FILE), "other\n").expect("written");
        assert_eq!(
            refused(keys.opened(1002, &password("right"), NOW).map(drop)),
            "the TPM"
        );
        let before = keys.resealed(1002, &password("before"), &password("right"), NOW);
        assert_eq!(refused(before.map(drop)), "the TPM");
        assert!(!at("1002").join("locked-7").exists());
    }

    /// A TPM that holds every seal under the password `slow` until the
    /// test lets it go, telling the test when it began.
    struct Slow {
        began: Mutex<mpsc::Sender<()>>,
        go: Mutex<mpsc::Receiver<()>>,
        sealer: StandIn,
    }

    impl Sealer for Slow {
        fn seal(&self, store: &Key, password: &SecretString) -> Result<String, atomos_tpm::Error> {
            if password.expose_secret() == "slow" {
                self.began
                    .lock()
                    .expect("not poisoned")
                    .send(())
                    .expect("told");
                self.go
                    .lock()
                    .expect("not poisoned")
                    .recv_timeout(Timeout::Answer.duration())
                    .expect("let go");
            }
            self.sealer.seal(store, password)
        }

        fn open(&self, kept: &str, password: &SecretString) -> Result<Key, atomos_tpm::Error> {
            self.sealer.open(kept, password)
        }
    }

    /// Verifies: REQ-SECRETS-79. Technique: scenario. Oracle: observation.
    ///
    /// Each person's key under a lock of their own: while one person's
    /// derivation and TPM run, another person's login is answered at
    /// once.
    #[test]
    fn one_person_s_slow_tpm_never_holds_another_s_login() {
        let directory = tempfile::tempdir().expect("a directory");
        let (began, beginning) = mpsc::channel();
        let (go, going) = mpsc::channel();
        let keys = std::sync::Arc::new(Keys::new(
            directory.path().to_path_buf(),
            Box::new(Slow {
                began: Mutex::new(began),
                go: Mutex::new(going),
                sealer: StandIn::default(),
            }),
        ));
        let slow = std::thread::spawn({
            let keys = std::sync::Arc::clone(&keys);
            move || key(keys.opened(1000, &password("slow"), NOW).expect("made"))
        });
        beginning
            .recv_timeout(Timeout::Answer.duration())
            .expect("the slow seal began");
        let (done, answered) = mpsc::channel();
        let quick = std::thread::spawn({
            let keys = std::sync::Arc::clone(&keys);
            move || {
                let made = key(keys.opened(1001, &password("quick"), NOW).expect("made"));
                done.send(made).expect("told");
            }
        });
        let made = answered.recv_timeout(Timeout::Answer.duration());
        go.send(()).expect("let go");
        let made = made.expect("answered while the other person's seal ran");
        assert!(made.is_some(), "made");
        quick.join().expect("the quick login");
        let slowly = slow.join().expect("the slow login");
        assert!(slowly.is_some());
        // Each opens their own key after.
        assert_eq!(
            key(keys.opened(1000, &password("slow"), NOW).expect("opened")),
            slowly
        );
        assert_eq!(
            key(keys.opened(1001, &password("quick"), NOW).expect("opened")),
            made
        );
    }

    /// The user id the tests hand a key for.
    const UID: u32 = 1000;

    /// The person's store's unit.
    const STORE: &str = "atomos-credentials-store@1000.service";

    /// Control groups under `directory`, where the test's own process
    /// is listed by `unit`'s own group, where one is named.
    fn roots(directory: &Path, unit: Option<&str>) -> Roots {
        let roots = Roots {
            groups: directory.join("cgroup"),
            users: directory.join("users"),
            sessions: directory.join("sessions"),
        };
        if let Some(unit) = unit {
            let group = roots
                .groups
                .join(atomos_peer::unit::system_group(unit).trim_start_matches('/'));
            std::fs::create_dir_all(&group).expect("a group");
            std::fs::write(
                group.join("cgroup.procs"),
                format!("{}\n", std::process::id()),
            )
            .expect("its processes");
        }
        roots
    }

    /// A store at `socket` that takes one key and answers `answer`:
    /// what it was handed, or nothing where the daemon sent nothing.
    fn store(socket: &Path, answer: u8) -> std::thread::JoinHandle<Option<[u8; KEY]>> {
        let listener = UnixListener::bind(socket).expect("bound");
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("connected");
            let mut bounded = Uninterrupted::new(&stream, Timeout::Answer.duration());
            let mut byte = [0_u8; 1];
            let received = bounded
                .received(|stream| {
                    net::recvmsg(stream, &mut byte, net::RecvFlags::empty())
                        .map_err(std::io::Error::from)
                })
                .expect("received");
            let file = received.descriptors.into_iter().next()?;
            assert_eq!((received.length, byte), (1, [HANDING]));
            // Taken only from a file of secret memory of its length.
            let key = atomos_secret::handover::taken::<KEY>(file).expect("taken");
            net::sendmsg(&stream, &[answer], &[], net::SendFlags::NOSIGNAL).expect("answered");
            Some(*key.expose_secret())
        })
    }

    /// Verifies: REQ-SECRETS-78. Technique: scenario. Oracle: observation.
    #[test]
    fn the_persons_store_takes_the_key_from_secret_memory() {
        let directory = tempfile::tempdir().expect("a directory");
        let socket = directory.path().join("key");
        let roots = roots(directory.path(), Some(STORE));
        let taking = store(&socket, TAKEN);
        let key = SecretBox::new(Box::new([0x5a; KEY]));
        handed(&socket, &roots, UID, &key, Timeout::Answer.duration()).expect("handed");
        assert_eq!(taking.join().expect("the store"), Some([0x5a; KEY]));
    }

    /// Verifies: REQ-SECRETS-78. Technique: partition. Oracle: specification.
    #[test]
    fn another_persons_store_or_another_unit_is_handed_nothing() {
        for unit in [
            Some("atomos-credentials-store@1001.service"),
            Some("atomos-wake.service"),
            None,
        ] {
            let directory = tempfile::tempdir().expect("a directory");
            let socket = directory.path().join("key");
            let roots = roots(directory.path(), unit);
            let taking = store(&socket, TAKEN);
            let key = SecretBox::new(Box::new([0x5a; KEY]));
            let refused = handed(&socket, &roots, UID, &key, Timeout::Answer.duration())
                .expect_err("not the store");
            let said = atomos_error::said(&refused);
            assert!(
                matches!(
                    refused,
                    Unhanded::NotTheStore(atomos_peer::Refusal::Unadmitted { .. })
                ),
                "{unit:?}: {said}"
            );
            assert!(
                said.ends_with(&format!("not in the system's {STORE}")),
                "{said}"
            );
            assert_eq!(taking.join().expect("the store"), None, "{unit:?}");
        }
    }

    /// Verifies: REQ-SECRETS-78. Technique: partition. Oracle: specification.
    #[test]
    fn a_store_not_there_or_not_taking_it_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let socket = directory.path().join("key");
        let roots = roots(directory.path(), Some(STORE));
        let key = SecretBox::new(Box::new([0x5a; KEY]));
        assert!(matches!(
            handed(&socket, &roots, UID, &key, Timeout::Answer.duration()),
            Err(Unhanded::Unreached {
                what: "connected to",
                ..
            })
        ));
        let taking = store(&socket, b'N');
        assert!(matches!(
            handed(&socket, &roots, UID, &key, Timeout::Answer.duration()),
            Err(Unhanded::Untaken)
        ));
        assert_eq!(taking.join().expect("the store"), Some([0x5a; KEY]));
    }

    /// Verifies: REQ-SECRETS-78. Technique: boundary. Oracle: observation.
    ///
    /// A store whose queue of connections is full is not waited for: the
    /// kernel answers at once (unix(7)), and the person's login goes on.
    #[test]
    fn a_store_whose_queue_is_full_is_not_waited_for() {
        let directory = tempfile::tempdir().expect("a directory");
        let socket = directory.path().join("key");
        let roots = roots(directory.path(), Some(STORE));
        let listening =
            net::socket(net::AddressFamily::UNIX, net::SocketType::STREAM, None).expect("a socket");
        net::bind(
            &listening,
            &net::SocketAddrUnix::new(&socket).expect("a name"),
        )
        .expect("bound");
        net::listen(&listening, 0).expect("listening");
        let _queued = UnixStream::connect(&socket).expect("the one place in the queue");
        let key = SecretBox::new(Box::new([0x5a; KEY]));
        let refused = handed(&socket, &roots, UID, &key, Timeout::Answer.duration());
        assert!(
            matches!(
                &refused,
                Err(Unhanded::Unreached { what: "connected to", source, .. })
                    if source.kind() == std::io::ErrorKind::WouldBlock
            ),
            "{refused:?}"
        );
    }

    /// The job the stand-in manager names.
    const JOB: &str = "/org/freedesktop/systemd1/job/42";

    /// What the test's systemd does with a start.
    #[derive(Debug, Clone, Copy)]
    enum Played {
        /// Answers it with [`JOB`], then says the job ended so.
        Ended(&'static str),
        /// Says the job ended so before it answers the start.
        EndedFirst(&'static str),
        /// Answers it, and never says the job ended.
        Unended,
        /// Refuses every call, `Subscribe` among them, as access denied.
        Refusing,
    }

    /// systemd's manager, played on a system bus of the test's own as an
    /// image's bus runs it: `Subscribe` answered, and each `StartUnit` as
    /// `played` says.
    fn manager(played: Played) -> (Bus, Service) {
        let bus = Bus::configured("store-manager", Configuration::system().owning(SYSTEMD));
        let service = Service::start(
            &bus,
            &[ReverseDomainName::standard(Standard::FreeDesktop, SYSTEMD)],
            move |call: &Message| {
                let member = call.member().map_or_else(String::new, ToString::to_string);
                match (played, member.as_str()) {
                    (Played::Ended(_) | Played::EndedFirst(_) | Played::Unended, "Subscribe") => {
                        vec![bus::answer(call, Vec::new())]
                    }
                    (Played::Ended(_) | Played::EndedFirst(_) | Played::Unended, "StartUnit") => {
                        let job = Value::ObjectPath(ObjectPath::read(JOB).expect("a job"));
                        let unit = call
                            .body()
                            .ok()
                            .and_then(|body| {
                                body.first().and_then(Value::string).map(str::to_owned)
                            })
                            .unwrap_or_default();
                        let ended = match played {
                            Played::Ended(result) | Played::EndedFirst(result) => Some(result),
                            Played::Unended | Played::Refusing => None,
                        };
                        let answered = bus::answer(call, vec![job.clone()]);
                        let mut said: Vec<Message> = ended
                            .map(|result| {
                                Message::signal(
                                    "/org/freedesktop/systemd1",
                                    ReverseDomainName::standard(
                                        Standard::FreeDesktop,
                                        "org.freedesktop.systemd1.Manager",
                                    ),
                                    "JobRemoved",
                                )
                                .and_then(|signal| {
                                    signal.with_body(vec![
                                        42_u32.into(),
                                        job,
                                        unit.as_str().into(),
                                        result.into(),
                                    ])
                                })
                                .expect("a signal")
                            })
                            .into_iter()
                            .collect();
                        if matches!(played, Played::EndedFirst(_)) {
                            said.push(answered);
                        } else {
                            said.insert(0, answered);
                        }
                        said
                    }
                    // Refusing, or a call not played.
                    _ => vec![bus::refusal(
                        call,
                        ReverseDomainName::standard(
                            Standard::FreeDesktop,
                            "org.freedesktop.DBus.Error.AccessDenied",
                        ),
                        "refused",
                    )],
                }
            },
        );
        (bus, service)
    }

    /// systemd's name on the bus.
    const SYSTEMD: &str = "org.freedesktop.systemd1";

    /// Verifies: REQ-SECRETS-78. Technique: scenario. Oracle: specification.
    ///
    /// The person's store is started -- their instance, in mode `replace`
    /// -- and waited for until systemd says its start job ended `done`.
    #[test]
    fn the_store_is_started_and_waited_for_until_its_job_ended() {
        // Its end said after the start's answer, or before it.
        for played in [Played::Ended("done"), Played::EndedFirst("done")] {
            let (bus, service) = manager(played);
            started(bus.address(), UID, Timeout::Answer.duration()).expect("started");
            assert_eq!(
                service.bodies("StartUnit"),
                [vec![Value::from(STORE), Value::from("replace")]],
                "{played:?}"
            );
        }
    }

    /// Verifies: REQ-SECRETS-78. Technique: partition. Oracle: specification.
    ///
    /// A store whose start job ended otherwise, did not end within its
    /// bound, or whose systemd is not there, is said, and nothing handed.
    #[test]
    fn a_store_not_started_is_said() {
        let (bus, _service) = manager(Played::Ended("failed"));
        let failed = started(bus.address(), UID, Timeout::Answer.duration());
        assert!(
            matches!(&failed, Err(Unhanded::Unstarted { unit, why })
                if unit == STORE && why == "its start job ended failed"),
            "{failed:?}"
        );
        let (bus, _service) = manager(Played::Unended);
        let within = Timeout::Answer.duration() / 10;
        let unended = started(bus.address(), UID, within);
        assert!(
            matches!(&unended, Err(Unhanded::Unstarted { why, .. })
                if why == &format!("its start job did not end within {} s", within.as_secs())),
            "{unended:?}"
        );
        let (bus, _service) = manager(Played::Refusing);
        let refused = started(bus.address(), UID, Timeout::Answer.duration());
        assert!(
            matches!(&refused, Err(Unhanded::Unstarted { why, .. })
                if why.starts_with("the call was denied to its caller")),
            "{refused:?}"
        );
        let nowhere = format!(
            "unix:path={}",
            tempfile::tempdir()
                .expect("a directory")
                .path()
                .join("bus")
                .display()
        );
        let unasked = started(&nowhere, UID, Timeout::Answer.duration());
        assert!(
            matches!(&unasked, Err(Unhanded::Unstarted { why, .. })
                if why.starts_with("systemd's manager could not be asked")),
            "{unasked:?}"
        );
        assert!(
            atomos_error::said(&unasked.expect_err("unstarted"))
                .starts_with(&format!("{STORE} was not started: "))
        );
    }

    /// Verifies: REQ-SECRETS-78. Technique: partition. Oracle: specification.
    ///
    /// The machine's stores, once started, are reached at each person's
    /// own place: a test's machine runs none there.
    #[test]
    fn the_machines_stores_are_asked_at_each_persons_place() {
        let (bus, _service) = manager(Played::Ended("done"));
        let stores = Stores {
            address: bus.address().to_owned(),
            roots: Roots::machine(),
            within: Timeout::Answer.duration(),
        };
        let key = SecretBox::new(Box::new([0x5a; KEY]));
        assert!(matches!(
            stores.hand(UID, &key),
            Err(Unhanded::Unreached { place, .. }) if place == super::place(UID)
        ));
    }

    /// Verifies: REQ-SECRETS-78. Technique: partition. Oracle: specification.
    #[test]
    fn a_persons_store_listens_in_its_own_directory() {
        assert_eq!(
            place(1000),
            Path::new("/run/atomos-credentials-store/1000/key")
        );
    }
}

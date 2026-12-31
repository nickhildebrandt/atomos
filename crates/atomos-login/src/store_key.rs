// SPDX-License-Identifier: Apache-2.0

//! The person's store key S at their login (decision 0316 point 4 as
//! amended by D-20261230-0108-4; roadmap M6.36): derived from the person's
//! one record R, opened in the daemon's PAM transaction once PAM has said
//! the password is right -- the one place the password reaches (decision
//! 0270) -- or made at the person's first login, and handed to the
//! person's store, `atomos-credentials-store@<uid>`, the one key holder of
//! their secrets: at the session's start, and again at each unlock of a
//! lock screen, as the store drops it at a sleep and when the person's last
//! session on the machine ends.
//!
//! **Kept** ([`Keys`]): one record per person and machine, R sealed under
//! their password and this machine's TPM (`atomos_tpm::person`), from
//! which S derives -- and K, the key of their files, under a label of its
//! own --, R wiped once they are. The records lie side by side in
//! [`DIRECTORY`], the machine's place for them -- the state pool's dataset
//! `atomos-persons`, or the same path on the machine's own disk where it
//! has no pool --, each named by a MAC of the person's user id under the
//! machine's naming key ([`NAMES`]), so that the names tell nobody without
//! this TPM whose they are. Written by the one replacement (§5d rule 52),
//! never two for one person. Never escrowed: nobody but the person opens
//! R, an administrator neither (C1, D-20261224-0120-4).
//!
//! **The naming key** is made with the first record and sealed by this
//! TPM; where its file is gone or does not open while records lie beside
//! it, the daemon says so and touches nothing -- it never makes a new key
//! beside existing records, whose names would then be found by nobody.
//! Where the TPM answers that it is not its own -- cleared, or the
//! mainboard replaced --, no record beside it opens on this TPM either,
//! and whose each is nobody can say any more: the naming key and every
//! record are set aside, never deleted, a new naming key is made, and the
//! login that found it is told as at a record of another TPM's; each
//! person's next login makes a new record.
//!
//! **A password changed** where the record was not sealed anew -- in
//! Identity, on another machine, or by `passwd` -- is found when the
//! password PAM took opens nothing: the TPM counts that one try, and the
//! daemon asks the person once for the password before, opens R with it
//! and seals it anew under the current one ([`Keys::resealed`]). A
//! password that opens nothing then -- reset by an administrator, or
//! forgotten -- leaves the record set aside, never deleted, and a new R is
//! made: the store's own files stay as they are, kept for its recovery
//! code (22's "locked" text).
//!
//! **The machine's offline tries** (D-20261230-0240-6, as
//! D-20261230-0939 rules it: one count, the TPM's own): a password before is a guess
//! nothing online vetted, and goes to the TPM only while the TPM's count
//! of failures, `TPM_PT_LOCKOUT_COUNTER`, stands below four
//! ([`OFFLINE_TRIES`]) -- one less than the TPM's own lockout, where that
//! comes sooner --, the count read and the guess tried under one lock, so
//! that two logins at once never both try at three. The TPM forgives one
//! failure for each recovery time it runs without one, and nothing while
//! it is off: no restart, power cut or copied disk gives a try back. A
//! password PAM took is never held up.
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
use atomos_cryptography::tpm::Lockout;
use atomos_secret::{Key, SecretString};
use atomos_syscall::fs::{self, OFlags};
use atomos_syscall::net::{self, AddressFamily, SendFlags, SocketAddrUnix, SocketType};
use atomos_syscall_process::Errno;
use atomos_syscall_process::file::{At, READ_UNFOLLOWED, openat};
use atomos_syscall_process::replacement::{self, Attributes, Existing};
use atomos_systemd_client::manager::{self, Instance, JobRemoved, Mode};
use atomos_tpm::person::{self, Kept, Names};

/// The store's unit, of which the person's is an instance by their user id
/// (decision 0316 point 1).
pub const STORE: &str = "atomos-credentials-store.service";

/// Where every person's record on this machine is kept: the state pool's
/// dataset `atomos-persons` mounted here (D-20261230-0108-4; the
/// coordinator, 2026-12-30), or, where the machine has no pool, wherever
/// the state model puts the persons' place (`atomos_config::state::PERSONS`)
/// -- in the writable layer, in memory, with the homes on a desktop that
/// keeps its homes in memory (D-20261231-0841-2), so that every sign-in
/// after a start is a person's first there and a person of Identity's
/// needs Identity in reach (D-20261231-0841-3). No person reads it.
pub const DIRECTORY: &str = "/var/lib/atomos-persons";

/// The failures the TPM may have counted for an offline guess to go to it
/// (D-20261230-0240-6; D-20261230-0939): four, so that four guesses may
/// come at once and one more after each of the TPM's recovery times,
/// and its own lockout -- REQ-VAULT-98's 32 -- stays far.
pub const OFFLINE_TRIES: u32 = 4;

/// How long until an offline guess may go to the TPM, at the latest, as its
/// protection stands in `lockout`: none where one may now. A TPM whose own
/// lockout comes before [`OFFLINE_TRIES`] -- another system's figures --
/// is held one failure short of it. "At the latest": the TPM starts its
/// recovery time again at each failure and tells nobody how much of it has
/// run.
#[must_use]
pub fn offline_wait(lockout: &Lockout) -> Option<Duration> {
    let limit = OFFLINE_TRIES.min(lockout.max_tries.saturating_sub(1));
    (lockout.counter >= limit).then(|| {
        lockout
            .interval
            .saturating_mul((lockout.counter - limit).saturating_add(1))
    })
}

/// The name of the naming key's file, beside the records.
pub const NAMES: &str = "names";

/// What a file set aside is named after, before the second it was set
/// aside at: its own name, then this.
const SET_ASIDE: &str = ".locked-";

/// What the store answers once it has taken the key.
pub const TAKEN: u8 = b'T';

/// What the daemon sends beside the key's file.
pub const HANDING: u8 = b'S';

/// How the TPM is asked to seal and open a person's R, and the machine's
/// naming key, in the text of their files: the machine's own on
/// `/dev/tpmrm0` ([`Machine`]), or a test's.
pub trait Sealer: Send + Sync {
    /// `secret`, a person's R, sealed under `password`
    /// (`atomos_tpm::person::seal`), as its record's text.
    ///
    /// # Errors
    ///
    /// What the TPM, or a derivation, refused.
    fn seal(&self, secret: &Key, password: &SecretString) -> Result<String, atomos_tpm::Error>;

    /// R, which the record's text `kept` holds, opened with `password`
    /// (`atomos_tpm::person::open`).
    ///
    /// # Errors
    ///
    /// What the TPM, or a derivation, refused: a wrong password among it,
    /// as `atomos_cryptography::tpm::Error::Unauthorised`; a text that is
    /// no record's.
    fn open(&self, kept: &str, password: &SecretString) -> Result<Key, atomos_tpm::Error>;

    /// `naming`, the machine's naming key, sealed
    /// (`atomos_tpm::person::names`), as its file's text.
    ///
    /// # Errors
    ///
    /// What the TPM refused.
    fn names(&self, naming: &Key) -> Result<String, atomos_tpm::Error>;

    /// The naming key the file's text `names` holds
    /// (`atomos_tpm::person::naming`).
    ///
    /// # Errors
    ///
    /// What the TPM refused: `Foreign` where it is not this TPM's; a text
    /// that is no naming key's.
    fn naming(&self, names: &str) -> Result<Key, atomos_tpm::Error>;

    /// The TPM's dictionary-attack protection as it stands now
    /// (`atomos_cryptography::tpm::Tpm::lockout`).
    ///
    /// # Errors
    ///
    /// What the TPM refused, or answered short.
    fn lockout(&self) -> Result<Lockout, atomos_tpm::Error>;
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
    fn seal(&self, secret: &Key, password: &SecretString) -> Result<String, atomos_tpm::Error> {
        let (mut tpm, parent) = self.tpm()?;
        person::seal(&mut tpm, &parent, secret, password, self.cost).map(|kept| kept.written())
    }

    fn open(&self, kept: &str, password: &SecretString) -> Result<Key, atomos_tpm::Error> {
        let kept = Kept::read(kept)?;
        let (mut tpm, parent) = self.tpm()?;
        person::open(&mut tpm, &parent, &kept, password)
    }

    fn names(&self, naming: &Key) -> Result<String, atomos_tpm::Error> {
        let (mut tpm, parent) = self.tpm()?;
        person::names(&mut tpm, &parent, naming).map(|names| names.written())
    }

    fn naming(&self, names: &str) -> Result<Key, atomos_tpm::Error> {
        let names = Names::read(names)?;
        let (mut tpm, parent) = self.tpm()?;
        person::naming(&mut tpm, &parent, &names)
    }

    fn lockout(&self) -> Result<Lockout, atomos_tpm::Error> {
        Ok(atomos_cryptography::tpm::Tpm::open(self.device)?.lockout()?)
    }
}

/// Why a person's store key was not opened, made or handed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The TPM, or a derivation, refused -- in dictionary-attack lockout
    /// among it.
    #[error(transparent)]
    Tpm(#[from] atomos_tpm::Error),
    /// A record, the naming key's file or the directory could not be read,
    /// written or moved.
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
    /// The naming key's file is gone, or does not open, while records lie
    /// beside it: nothing is touched, and no new key made.
    #[error(
        "the machine's naming key {} {why}, while persons' records lie beside it: no record \
         is touched and no new naming key made, as one would name none of them",
        place.display()
    )]
    Unnamed {
        /// The naming key's file.
        place: PathBuf,
        /// What is wrong with it.
        why: String,
    },
}

/// What a password did to a person's store key.
#[derive(Debug)]
pub enum Opened {
    /// It opened R, or the person's first login made it: S.
    Key(Key),
    /// It opens nothing: it was changed where the record was not sealed
    /// anew. The TPM counted the try; the password before is asked for.
    Changed,
    /// The record is not this TPM's -- the TPM itself said so: it was
    /// cleared, or the machine's mainboard replaced. It is set aside where
    /// it says, never deleted, and a new R is sealed under the password: S.
    Replaced(Key, PathBuf),
}

/// What the password before did.
#[derive(Debug)]
pub enum Resealed {
    /// It opened R, which is sealed anew under the current password: S.
    Kept(Key),
    /// It opened nothing -- a typo, or not the password before: nothing
    /// changed, and the person may try again, counted by the throttle and
    /// by the TPM.
    Wrong,
    /// The record is not this TPM's, as [`Opened::Replaced`].
    Replaced(Key, PathBuf),
    /// The machine's offline tries are used up: the TPM's count stands as
    /// it says, and the TPM was not asked; [`offline_wait`] says when the
    /// next may come.
    Held(Lockout),
}

/// Every person's record on this machine: their files in a directory,
/// sealed and opened by a [`Sealer`], each person's under a lock of their
/// own -- so that two logins of one person at once never make two records,
/// while another person's login waits for nobody's derivation or TPM but
/// their own.
///
/// A person whose password opened nothing is remembered while the daemon
/// runs: the TPM is asked with the password PAM took once, and after that
/// the password before is asked for at once, counted by the one throttle
/// and weighed by the TPM's count before the TPM sees it. A password
/// that opens nothing is a failure the TPM counts against every key it
/// holds under dictionary-attack protection, and PAM's success, which ends
/// the account's run, would otherwise let each login spend one.
pub struct Keys {
    /// Where the records are: [`DIRECTORY`] on a machine.
    directory: PathBuf,
    /// The TPM.
    sealer: Box<dyn Sealer>,
    /// The one lock of the machine's offline tries: held while the TPM's
    /// count is read and a guess tried, so that two at once never both go
    /// at the last.
    offline: Mutex<()>,
    /// The naming key, once opened or made in the daemon's run; held while
    /// it is.
    naming: Mutex<Option<Key>>,
    /// Each person's lock, by user id, made at their first login of the
    /// daemon's run: held while their record is opened, made, sealed anew
    /// or set aside.
    persons: Mutex<BTreeMap<u32, Arc<Mutex<Person>>>>,
}

/// What the daemon remembers of a person while it runs.
#[derive(Debug, Default)]
struct Person {
    /// Their password opened nothing of their record: the TPM is not asked
    /// with it again.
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
    /// Every person's record, their files in `directory` -- [`DIRECTORY`]
    /// on a machine -- sealed and opened by `sealer`.
    #[must_use]
    pub fn new(directory: PathBuf, sealer: Box<dyn Sealer>) -> Self {
        Self {
            directory,
            sealer,
            offline: Mutex::new(()),
            naming: Mutex::new(None),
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
    /// says the record is not its own.
    ///
    /// # Errors
    ///
    /// [`Error::Tpm`] where the TPM refused but for a wrong password or a
    /// record of another TPM's -- dictionary-attack lockout, a record that
    /// is no person's, no TPM --, [`Error::Kept`] where the record could
    /// not be read, written or set aside, and [`Error::Unnamed`] where the
    /// naming key is lost beside records.
    pub fn opened(&self, uid: u32, password: &SecretString, now: u64) -> Result<Opened, Error> {
        let held = self.person(uid);
        let mut person = held.lock().unwrap_or_else(PoisonError::into_inner);
        let (name, renamed) = self.record(uid, now)?;
        if let Some(aside) = renamed {
            person.unopened = false;
            return Ok(Opened::Replaced(self.made(&name, password)?, aside));
        }
        let Some(kept) = self.kept(&name)? else {
            return self.made(&name, password).map(Opened::Key);
        };
        if person.unopened {
            return Ok(Opened::Changed);
        }
        // A password PAM took is never held up.
        match self.sealer.open(&kept, password) {
            Ok(secret) => Ok(Opened::Key(store_key(&secret)?)),
            Err(error) if wrong(&error) => {
                person.unopened = true;
                Ok(Opened::Changed)
            }
            Err(error) if foreign(&error) => {
                let (key, aside) = self.replaced(&name, password, now)?;
                Ok(Opened::Replaced(key, aside))
            }
            Err(error) => Err(error.into()),
        }
    }

    /// The TPM's figures where they hold an offline guess now -- the
    /// machine's offline tries used up, by anyone's --, read under the one
    /// lock of the offline tries; `None` where a guess would go to the
    /// TPM. Asked before the password before is asked for, so that a
    /// person is asked it only where it can be tried.
    ///
    /// # Errors
    ///
    /// [`Error::Tpm`] where the TPM's figures cannot be read.
    pub fn held(&self) -> Result<Option<Lockout>, Error> {
        let _offline = self.offline.lock().unwrap_or_else(PoisonError::into_inner);
        let lockout = self.sealer.lockout()?;
        Ok(offline_wait(&lockout).is_some().then_some(lockout))
    }

    /// The store key of `uid` opened with `previous`, the password before,
    /// where the TPM's count lets an offline guess go to it, and R sealed
    /// anew under `current`; nothing changed where `previous` opens nothing,
    /// the TPM counting it; nothing asked where the count holds it; or the
    /// record set aside at `now` and a new R made under `current`, where
    /// the TPM says it is not its own.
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
        let (name, renamed) = self.record(uid, now)?;
        if let Some(aside) = renamed {
            person.unopened = false;
            return Ok(Resealed::Replaced(self.made(&name, current)?, aside));
        }
        let Some(kept) = self.kept(&name)? else {
            person.unopened = false;
            return self.made(&name, current).map(Resealed::Kept);
        };
        let opened = {
            // The count read and the guess tried under the one lock.
            let _offline = self.offline.lock().unwrap_or_else(PoisonError::into_inner);
            let lockout = self.sealer.lockout()?;
            if offline_wait(&lockout).is_some() {
                return Ok(Resealed::Held(lockout));
            }
            self.sealer.open(&kept, previous)
        };
        let resealed = match opened {
            Ok(secret) => {
                self.write(
                    &name,
                    &self.sealer.seal(&secret, current)?,
                    Existing::Replaced,
                )?;
                Resealed::Kept(store_key(&secret)?)
            }
            Err(error) if wrong(&error) => return Ok(Resealed::Wrong),
            Err(error) if foreign(&error) => {
                let (key, aside) = self.replaced(&name, current, now)?;
                Resealed::Replaced(key, aside)
            }
            Err(error) => return Err(error.into()),
        };
        person.unopened = false;
        Ok(resealed)
    }

    /// The person `uid` does not know the password before: their record
    /// set aside at `now` -- never deleted, so that the password before,
    /// found again, still opens it -- and a new R sealed under `current`.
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
        let (name, renamed) = self.record(uid, now)?;
        let made = match (renamed, self.kept(&name)?) {
            (Some(aside), _) => (self.made(&name, current)?, Some(aside)),
            (None, Some(_)) => self
                .replaced(&name, current, now)
                .map(|(key, aside)| (key, Some(aside)))?,
            (None, None) => (self.made(&name, current)?, None),
        };
        person.unopened = false;
        Ok(made)
    }

    /// The record `name` set aside at `now` and a new R sealed under
    /// `password`: its S.
    fn replaced(
        &self,
        name: &str,
        password: &SecretString,
        now: u64,
    ) -> Result<(Key, PathBuf), Error> {
        let aside = self.set_aside(name, now)?;
        let key = self.made(name, password)?;
        Ok((key, aside))
    }

    /// The name of the record of `uid`, under the machine's naming key --
    /// opened, or made with the first record --; and where the naming key
    /// was another TPM's, where it was set aside at `now` with every
    /// record, and a new one made.
    fn record(&self, uid: u32, now: u64) -> Result<(String, Option<PathBuf>), Error> {
        let mut naming = self.naming.lock().unwrap_or_else(PoisonError::into_inner);
        let (key, renamed) = match naming.take() {
            Some(key) => (key, None),
            None => self.naming_key(now)?,
        };
        let name = person::record_name(&key, uid);
        *naming = Some(key);
        Ok((name?, renamed))
    }

    /// The machine's naming key: its file opened; made where there is none
    /// and no record either; where the TPM says it is another's, set aside
    /// at `now` with every record -- whose each is, nobody can say any
    /// more -- and made anew, with where it was set aside.
    fn naming_key(&self, now: u64) -> Result<(Key, Option<PathBuf>), Error> {
        made_directory(&self.directory)?;
        let Some(names) = self.kept(NAMES)? else {
            if self.holds_records()? {
                return Err(self.unnamed("is gone"));
            }
            return Ok((self.new_naming()?, None));
        };
        match self.sealer.naming(&names) {
            Ok(key) => Ok((key, None)),
            Err(error) if foreign(&error) => {
                for record in self.records()? {
                    self.set_aside(&record, now)?;
                }
                let aside = self.set_aside(NAMES, now)?;
                Ok((self.new_naming()?, Some(aside)))
            }
            Err(error) => {
                Err(self.unnamed(&format!("does not open: {}", atomos_error::said(&error))))
            }
        }
    }

    /// The records in the directory not set aside: every file but the
    /// naming key's, those set aside and the hidden ones a replacement
    /// leaves.
    fn records(&self) -> Result<Vec<String>, Error> {
        let unread = |source| Error::Kept {
            place: self.directory.clone(),
            what: "read",
            source,
        };
        let mut records = Vec::new();
        for entry in std::fs::read_dir(&self.directory).map_err(unread)? {
            let name = entry.map_err(unread)?.file_name();
            let name = name.to_string_lossy();
            if !name.starts_with('.') && !name.starts_with(NAMES) && !name.contains(SET_ASIDE) {
                records.push(name.into_owned());
            }
        }
        Ok(records)
    }

    /// A new naming key, sealed and written where no file is.
    fn new_naming(&self) -> Result<Key, Error> {
        let naming = person::new_key()?;
        self.write(NAMES, &self.sealer.names(&naming)?, Existing::Refused)?;
        Ok(naming)
    }

    /// Whether the directory holds a record, set aside or not: any file but
    /// the naming key's own, those set aside among them, and the hidden
    /// ones a replacement leaves.
    fn holds_records(&self) -> Result<bool, Error> {
        let entries = std::fs::read_dir(&self.directory).map_err(|source| Error::Kept {
            place: self.directory.clone(),
            what: "read",
            source,
        })?;
        // An entry that cannot be read is taken for a record: no naming key
        // is made beside what might be one.
        Ok(entries.into_iter().any(|entry| {
            entry.map_or(true, |entry| {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                !name.starts_with('.') && !name.starts_with(NAMES)
            })
        }))
    }

    /// That the naming key is `why`.
    fn unnamed(&self, why: &str) -> Error {
        Error::Unnamed {
            place: self.directory.join(NAMES),
            why: why.to_owned(),
        }
    }

    /// The text of the file `name`, where there is one.
    fn kept(&self, name: &str) -> Result<Option<String>, Error> {
        let place = self.directory.join(name);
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

    /// A new R, sealed under `password` and written as the record `name`,
    /// where there is none: its S. A second record for a person is
    /// refused, never written over the first.
    fn made(&self, name: &str, password: &SecretString) -> Result<Key, Error> {
        let secret = person::new_key()?;
        self.write(
            name,
            &self.sealer.seal(&secret, password)?,
            Existing::Refused,
        )?;
        store_key(&secret)
    }

    /// `text` written as the file `name`, whole or not at all: where one is
    /// there, replaced or refused as `existing` says.
    fn write(&self, name: &str, text: &str, existing: Existing) -> Result<(), Error> {
        made_directory(&self.directory)?;
        let place = self.directory.join(name);
        replacement::replace(&place, Attributes::masked(0o600), existing, |mut file| {
            file.write_all(text.as_bytes())
        })
        .map_err(|source| Error::Kept {
            place,
            what: "written",
            source,
        })
    }

    /// The file `name` moved aside, under `now`, the second it is set aside
    /// at: renamed in one step by the one replacement, never over a name
    /// that is taken (`RENAME_NOREPLACE`), so that nothing set aside before
    /// is overwritten and the record is never under both names or none.
    fn set_aside(&self, name: &str, now: u64) -> Result<PathBuf, Error> {
        let place = self.directory.join(name);
        let aside = self.directory.join(format!("{name}{SET_ASIDE}{now}"));
        replacement::moved(
            replacement::Name::path(&place),
            replacement::Name::path(&aside),
            Existing::Refused,
        )
        .map_err(|source| Error::Kept {
            place: place.clone(),
            what: "set aside",
            source,
        })?;
        Ok(aside)
    }
}

/// S, derived from `secret`, a person's R, which the caller drops at once.
fn store_key(secret: &Key) -> Result<Key, Error> {
    let person::Keys { store, home } = person::keys(secret)?;
    // K is the person's files' (39-personkeys), derived where it is taken.
    drop(home);
    Ok(store)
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

/// The text of the file at `place`, read no further than a record is
/// long: opened through no link at its name and without waiting
/// (`READ_UNFOLLOWED`), and read only where its descriptor says it is a
/// file -- a link or a named pipe planted there is refused, never followed
/// or waited on, so that it hangs no login (attack-r21).
fn read_bounded(place: &Path) -> Result<String, std::io::Error> {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(place.as_os_str().as_bytes())?;
    let file = std::fs::File::from(
        openat(At::WorkingDirectory, &path, READ_UNFOLLOWED, 0).map_err(std::io::Error::from)?,
    );
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "something other than a file lies at its name",
        ));
    }
    let mut text = String::new();
    file.take(u64::try_from(Kept::LARGEST).unwrap_or(u64::MAX) + 1)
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
    connection.add_match(&manager::jobs_removed(Instance::System)?, left())?;
    // The manager's own unique name is what its signals are told by: the
    // sender of the answer that subscribes this connection to them, which
    // a bus always names.
    let (message, answer) = manager::subscribe(Instance::System)?.into_parts();
    let reply = connection.call(&message, left())?;
    answer.read(&reply)?;
    let manager = reply.sender().map(ToString::to_string).ok_or(
        atomos_systemd_client::Error::Unexpected {
            method: "Subscribe",
        },
    )?;
    let job =
        manager::start_unit(Instance::System, unit, Mode::Replace)?.on(&mut connection, left())?;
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
    handed_over(&UnixStream::from(reached), place, roots, (uid, key), within)
}

/// `key`, the person `uid`'s store key, handed over `stream`, connected to
/// their store's socket at `place`, as [`handed`] says: the process at the
/// other end judged first.
fn handed_over(
    stream: &UnixStream,
    place: &Path,
    roots: &atomos_peer::Roots,
    (uid, key): (u32, &Key),
    within: Duration,
) -> Result<(), Unhanded> {
    let unreached = |what| {
        move |source| Unhanded::Unreached {
            place: place.to_path_buf(),
            what,
            source,
        }
    };
    // The store's name is a constant's: an instance of it is always one.
    // Were it none, the empty name is refused before anything is read.
    let store = atomos_peer::unit::person_instance(STORE, uid).unwrap_or_default();
    atomos_peer::Caller::of(stream)
        .and_then(|caller| {
            caller.admitted(
                roots,
                &[atomos_peer::Rule::SystemUnit(
                    atomos_peer::SystemUnit::System(&store, atomos_peer::Account::Any),
                )],
            )
        })
        .map_err(Unhanded::NotTheStore)?;
    let handing = atomos_secret::handover::Handing::of(key);
    // Each wait within its bound, a signal never ending it (§5d rule 38).
    let mut bounded = Uninterrupted::new(stream, within);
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
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::Duration;

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_dbus::message::Message;
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::value::Value;
    use atomos_namespace::{ReverseDomainName, Standard};
    use atomos_peer::Roots;
    use atomos_secret::{KEY, Key, SecretBox, SecretString};
    use atomos_syscall::fs::{CWD, FileType, Mode, mknodat};
    use atomos_syscall::net;
    use atomos_testkit::bus::{self, Bus, Configuration, Service};
    use atomos_testkit::timeout::Timeout;

    use super::{
        HANDING, Hand as _, Keys, Lockout, NAMES, OFFLINE_TRIES, Opened, Resealed, Sealer, Stores,
        TAKEN, Unhanded, handed, handed_over, offline_wait, place, started,
    };

    /// The TPM as these tests stand it in, the machine's alike for every
    /// daemon started on it: what is sealed, and the password that opens
    /// it, written in its text as its bytes' numbers; the naming key the
    /// same. A text that begins `another TPM's` is a file another TPM
    /// made. Every opening counted; where it counts failures as a TPM
    /// does, every opening a wrong password made, none healed until the
    /// test says.
    #[derive(Default)]
    struct StandIn {
        opened: AtomicUsize,
        counting: bool,
        failures: AtomicU32,
    }

    impl StandIn {
        /// A stand-in that counts failures as a TPM does.
        fn counting() -> Self {
            Self {
                counting: true,
                ..Self::default()
            }
        }
    }

    /// The stand-in TPM's dictionary-attack figures: the machine's own.
    fn figures(counter: u32) -> Lockout {
        Lockout {
            counter,
            max_tries: 32,
            interval: Duration::from_mins(15),
        }
    }

    /// How a stand-in record's text begins.
    const SEALED: &str = "stand-in ";

    /// How a stand-in naming key's text begins.
    const NAMING: &str = "stand-in names ";

    /// `bytes` written as their numbers, a dot between two.
    fn numbers(bytes: &[u8]) -> String {
        bytes
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(".")
    }

    /// The bytes `text` writes as their numbers; none where it does not.
    fn unnumbered(text: &str) -> Option<Vec<u8>> {
        text.split('.')
            .filter(|number| !number.is_empty())
            .map(|number| number.parse().ok())
            .collect()
    }

    /// The key `text` writes as its bytes' numbers; none where it does
    /// not.
    fn key_in(text: &str) -> Option<Key> {
        let key: [u8; KEY] = unnumbered(text)?.try_into().ok()?;
        Some(SecretBox::new(Box::new(key)))
    }

    impl Sealer for StandIn {
        fn seal(&self, secret: &Key, password: &SecretString) -> Result<String, atomos_tpm::Error> {
            Ok(format!(
                "{SEALED}{} {}\n",
                numbers(password.expose_secret().as_bytes()),
                numbers(secret.expose_secret())
            ))
        }

        fn open(&self, kept: &str, password: &SecretString) -> Result<Key, atomos_tpm::Error> {
            self.opened.fetch_add(1, Ordering::SeqCst);
            if kept.starts_with(ANOTHER_TPM_S) {
                return Err(atomos_cryptography::tpm::Error::Foreign("TPM2_Load").into());
            }
            let (right, key) = kept
                .strip_prefix(SEALED)
                .and_then(|text| text.trim_end().split_once(' '))
                .and_then(|(right, key)| Some((unnumbered(right)?, key_in(key)?)))
                .ok_or_else(|| atomos_tpm::Error::NotAPersonsKey(kept.to_owned()))?;
            if password.expose_secret().as_bytes() == right {
                Ok(key)
            } else {
                if self.counting {
                    self.failures.fetch_add(1, Ordering::SeqCst);
                }
                Err(atomos_cryptography::tpm::Error::Unauthorised("TPM2_Unseal").into())
            }
        }

        fn names(&self, naming: &Key) -> Result<String, atomos_tpm::Error> {
            Ok(format!("{NAMING}{}\n", numbers(naming.expose_secret())))
        }

        fn lockout(&self) -> Result<Lockout, atomos_tpm::Error> {
            Ok(figures(self.failures.load(Ordering::SeqCst)))
        }

        fn naming(&self, names: &str) -> Result<Key, atomos_tpm::Error> {
            if names.starts_with(ANOTHER_TPM_S) {
                return Err(atomos_cryptography::tpm::Error::Foreign("TPM2_Load").into());
            }
            names
                .strip_prefix(NAMING)
                .and_then(|text| key_in(text.trim_end()))
                .ok_or_else(|| atomos_tpm::Error::NotAPersonsKey(names.to_owned()))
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

    /// The record of `uid` in `directory`: named by the MAC of its user id
    /// under the naming key the stand-in wrote.
    fn record(directory: &Path, uid: u32) -> PathBuf {
        let names = std::fs::read_to_string(directory.join(NAMES)).expect("the naming key");
        let naming = StandIn::default().naming(&names).expect("a naming key");
        directory.join(atomos_tpm::person::record_name(&naming, uid).expect("named"))
    }

    /// S as `secret`, R, derives it.
    fn store_key_of(secret: [u8; KEY]) -> [u8; KEY] {
        *super::store_key(&SecretBox::new(Box::new(secret)))
            .expect("derived")
            .expose_secret()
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
    /// wrong, the new key and where the file was set aside, or the wait.
    #[derive(Debug, PartialEq, Eq)]
    enum Done {
        Kept([u8; KEY]),
        Wrong,
        Replaced([u8; KEY], PathBuf),
        Held(Lockout),
    }

    /// [`Done`] of what `resealed` says.
    fn resealed(resealed: Resealed) -> Done {
        match resealed {
            Resealed::Kept(key) => Done::Kept(*key.expose_secret()),
            Resealed::Wrong => Done::Wrong,
            Resealed::Replaced(key, aside) => Done::Replaced(*key.expose_secret(), aside),
            Resealed::Held(lockout) => Done::Held(lockout),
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
    ///
    /// A first login makes R, from which S derives, which later logins
    /// open: one record a person, side by side with the naming key in one
    /// directory, each the daemon's alone, its name telling nothing of
    /// whose it is.
    #[test]
    fn a_first_login_makes_the_record_which_later_logins_open_in_a_file_nobody_else_reads() {
        let directory = tempfile::tempdir().expect("a directory");
        let place = directory.path().join("persons");
        let keys = Keys::new(place.clone(), Box::new(StandIn::default()));
        let first = opened(&keys, "right");
        assert_ne!(first, [0; KEY]);
        assert_eq!(opened(&keys, "right"), first);
        assert_eq!(permissions(&place), 0o700);
        let record = record(&place, 1000);
        assert_eq!(permissions(&record), 0o600);
        assert_eq!(permissions(&place.join(NAMES)), 0o600);
        let name = record.file_name().expect("named").to_string_lossy();
        assert_eq!(name.len(), 64, "{name}");
        assert!(!name.contains("1000"), "{name}");
        // The record holds R, from which S derives: S is no R.
        let text = std::fs::read_to_string(&record).expect("the record");
        assert!(text.starts_with("stand-in "), "{text}");
        // Another person's first login makes a record of their own.
        let other = key(keys.opened(1001, &password("right"), NOW).expect("opened"));
        assert!(other.is_some_and(|other| other != first));
        let mut names: Vec<String> = std::fs::read_dir(&place)
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| !name.starts_with('.'))
            .collect();
        names.sort();
        assert_eq!(names.len(), 3, "{names:?}");
        // Shown, the keys say where they are, nothing of the TPM.
        let shown = format!("{keys:?}");
        assert!(shown.starts_with("Keys { directory: \""), "{shown}");
        assert!(shown.ends_with(", .. }"), "{shown}");
    }

    /// Verifies: REQ-SECRETS-79. Technique: fault-injection. Oracle: specification.
    ///
    /// A second record for a person is refused: two logins of one person
    /// on two daemons at once -- the one lock a person has held by each --
    /// never write one over the other; the second's is refused, and the
    /// first's R stays. A record written over, the breaker, is red here.
    #[test]
    fn a_second_record_for_one_person_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let place = directory.path().to_path_buf();
        // The naming key made first, by one login of another person.
        let first = keys(&place);
        first.opened(1001, &password("any"), NOW).expect("made");
        let (began, beginning) = mpsc::channel();
        let (go, going) = mpsc::channel();
        let second = Keys::new(
            place.clone(),
            Box::new(Slow {
                began: Mutex::new(began),
                go: Mutex::new(going),
                sealer: StandIn::default(),
            }),
        );
        let racing = std::thread::spawn(move || {
            second
                .opened(1000, &password("slow"), NOW)
                .map(|_| ())
                .expect_err("refused")
        });
        beginning
            .recv_timeout(Timeout::Answer.duration())
            .expect("the slow seal began");
        let made = opened(&first, "quick");
        let file = record(&place, 1000);
        let written = std::fs::read(&file).expect("the record");
        go.send(()).expect("let go");
        let refused = racing.join().expect("the slow login");
        assert!(
            matches!(&refused, super::Error::Kept { what: "written", source, .. }
                if source.kind() == std::io::ErrorKind::AlreadyExists),
            "{refused:?}"
        );
        assert_eq!(std::fs::read(&file).expect("the record"), written);
        assert_eq!(opened(&first, "quick"), made);
    }

    /// Verifies: REQ-SECRETS-80. Technique: state-transition. Oracle: specification.
    ///
    /// A password changed elsewhere opens nothing, once asked of the TPM;
    /// a wrong password before changes nothing, as often as it is tried;
    /// the right one opens R and seals it anew under the current password.
    #[test]
    fn a_changed_password_is_found_and_the_one_before_seals_the_record_anew() {
        let directory = tempfile::tempdir().expect("a directory");
        let keys = keys(directory.path());
        let first = opened(&keys, "before");
        assert_eq!(
            key(keys.opened(1000, &password("after"), NOW).expect("asked")),
            None
        );
        let file = record(directory.path(), 1000);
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
        // A person with no record yet: the password before is not needed,
        // R is made under the current one.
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

    /// Verifies: REQ-VAULT-356. Technique: partition, boundary. Oracle: specification.
    ///
    /// An offline guess goes to the TPM while its count stands below four,
    /// or below the TPM's own lockout where that is lower; past it, it
    /// waits one interval for each failure past the limit, at the latest.
    #[test]
    fn an_offline_guess_waits_while_the_tpm_s_count_stands_at_its_limit() {
        assert_eq!(offline_wait(&figures(0)), None);
        assert_eq!(offline_wait(&figures(OFFLINE_TRIES - 1)), None);
        let quarter = Duration::from_mins(15);
        assert_eq!(offline_wait(&figures(OFFLINE_TRIES)), Some(quarter));
        assert_eq!(offline_wait(&figures(OFFLINE_TRIES + 1)), Some(quarter * 2));
        assert_eq!(offline_wait(&figures(31)), Some(quarter * 28));
        // Another system's TPM, locking out at three: the limit is two.
        let strict = |counter| Lockout {
            counter,
            max_tries: 3,
            interval: Duration::from_mins(1),
        };
        assert_eq!(offline_wait(&strict(1)), None);
        assert_eq!(offline_wait(&strict(2)), Some(Duration::from_mins(1)));
        // A TPM that never locks out, or counts nothing: held at once,
        // where it heals at once, no wait.
        let never = Lockout {
            counter: 0,
            max_tries: 0,
            interval: Duration::ZERO,
        };
        assert_eq!(offline_wait(&never), Some(Duration::ZERO));
        // The longest wait a TPM can say is said, never wrapped.
        let longest = Lockout {
            counter: u32::MAX,
            max_tries: u32::MAX,
            interval: Duration::from_secs(u64::from(u32::MAX)),
        };
        assert!(offline_wait(&longest).is_some_and(|wait| wait >= longest.interval));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-VAULT-356. Technique: property. Oracle: specification.
        ///
        /// Whatever figures a TPM says, a guess goes to it only while its
        /// count stands below four and one below its lockout -- so that no
        /// guess the gate lets through is the one that locks it out --,
        /// and a guess held waits at least the TPM's interval, one more for
        /// each failure past the limit.
        #[test]
        fn no_guess_the_gate_lets_through_locks_the_tpm_out(
            counter in 0u32..64,
            max_tries in 0u32..64,
            interval in 0u64..100_000,
        ) {
            let interval = Duration::from_secs(interval);
            let lockout = Lockout { counter, max_tries, interval };
            match offline_wait(&lockout) {
                None => {
                    proptest::prop_assert!(counter < OFFLINE_TRIES);
                    proptest::prop_assert!(counter + 1 < max_tries);
                }
                Some(wait) => {
                    let limit = OFFLINE_TRIES.min(max_tries.saturating_sub(1));
                    proptest::prop_assert!(counter >= limit);
                    proptest::prop_assert_eq!(wait, interval * (counter + 1 - limit));
                }
            }
        }
    }

    /// Verifies: REQ-VAULT-356, REQ-SECRETS-81. Technique: state-transition, boundary. Oracle: specification.
    ///
    /// Guesses at the password before go to the TPM while its count of
    /// failures stands below four: the fifth wrong one is held without the
    /// TPM asked, and the wait said; a daemon started again still holds
    /// it, as the count is the TPM's. A password PAM took is never held,
    /// though the TPM counts it. Once the TPM has healed one failure, a
    /// guess goes to it again.
    #[test]
    fn the_tpm_s_count_holds_the_fifth_offline_guess_before_the_tpm() {
        let directory = tempfile::tempdir().expect("a directory");
        let sealer = Arc::new(StandIn::counting());
        let start = || {
            Keys::new(
                directory.path().to_path_buf(),
                Box::new(Shared(Arc::clone(&sealer))),
            )
        };
        let keys = start();
        let first = opened(&keys, "before");
        assert_eq!(
            key(keys.opened(1000, &password("after"), NOW).expect("asked")),
            None
        );
        // The vetted password the TPM refused is counted: three in hand.
        assert_eq!(sealer.failures.load(Ordering::SeqCst), 1);
        let asked = sealer.opened.load(Ordering::SeqCst);
        for typo in ["one", "two", "three"] {
            let done = keys.resealed(1000, &password(typo), &password("after"), NOW);
            assert_eq!(resealed(done.expect("tried")), Done::Wrong, "{typo}");
        }
        assert_eq!(sealer.opened.load(Ordering::SeqCst), asked + 3);
        let held = keys.resealed(1000, &password("four"), &password("after"), NOW);
        assert_eq!(resealed(held.expect("held")), Done::Held(figures(4)));
        assert_eq!(sealer.opened.load(Ordering::SeqCst), asked + 3, "not asked");
        assert_eq!(offline_wait(&figures(4)), Some(Duration::from_mins(15)));
        // A login whose password PAM took is never held.
        assert_eq!(
            key(keys.opened(1001, &password("any"), NOW).expect("made")),
            key(keys.opened(1001, &password("any"), NOW).expect("opened"))
        );
        drop(keys);
        // Started again: still held.
        let keys = start();
        let held = keys.resealed(1000, &password("before"), &password("after"), NOW);
        assert_eq!(resealed(held.expect("held")), Done::Held(figures(4)));
        // The TPM healed one: the right one goes to it.
        sealer.failures.store(3, Ordering::SeqCst);
        let right = keys.resealed(1000, &password("before"), &password("after"), NOW);
        assert_eq!(resealed(right.expect("resealed")), Done::Kept(first));
        // A right one heals nothing: one guess, then held again.
        let typo = keys.resealed(1001, &password("typo"), &password("any"), NOW);
        assert_eq!(resealed(typo.expect("tried")), Done::Wrong);
        let held = keys.resealed(1001, &password("typo"), &password("any"), NOW);
        assert_eq!(resealed(held.expect("held")), Done::Held(figures(4)));
    }

    /// A TPM that holds every opening under the password `slow` until the
    /// test lets it go, telling the test when it began.
    struct Opening {
        began: Mutex<mpsc::Sender<()>>,
        go: Mutex<mpsc::Receiver<()>>,
        sealer: StandIn,
    }

    impl Sealer for Opening {
        fn seal(&self, secret: &Key, password: &SecretString) -> Result<String, atomos_tpm::Error> {
            self.sealer.seal(secret, password)
        }

        fn open(&self, kept: &str, password: &SecretString) -> Result<Key, atomos_tpm::Error> {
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
            self.sealer.open(kept, password)
        }

        fn names(&self, naming: &Key) -> Result<String, atomos_tpm::Error> {
            self.sealer.names(naming)
        }

        fn naming(&self, names: &str) -> Result<Key, atomos_tpm::Error> {
            self.sealer.naming(names)
        }

        fn lockout(&self) -> Result<Lockout, atomos_tpm::Error> {
            self.sealer.lockout()
        }
    }

    /// Verifies: REQ-VAULT-356. Technique: scenario. Oracle: observation.
    ///
    /// The count read and the guess tried under one lock: while one
    /// person's offline guess is at the TPM, the lock is held, so that a
    /// second guess reads the count the first left; at three failures, of
    /// two guesses at once one goes to the TPM and the other is held.
    #[test]
    fn two_offline_guesses_at_once_read_the_count_one_after_the_other() {
        let directory = tempfile::tempdir().expect("a directory");
        let (began, beginning) = mpsc::channel();
        let (go, going) = mpsc::channel();
        let keys = Arc::new(Keys::new(
            directory.path().to_path_buf(),
            Box::new(Opening {
                began: Mutex::new(began),
                go: Mutex::new(going),
                sealer: StandIn::counting(),
            }),
        ));
        for uid in [1000, 1001] {
            keys.opened(uid, &password("before"), NOW).expect("made");
            keys.opened(uid, &password("after"), NOW).expect("asked");
        }
        let typo = keys.resealed(1000, &password("typo"), &password("after"), NOW);
        assert_eq!(resealed(typo.expect("tried")), Done::Wrong);
        let first = std::thread::spawn({
            let keys = Arc::clone(&keys);
            move || {
                resealed(
                    keys.resealed(1000, &password("slow"), &password("after"), NOW)
                        .expect("tried"),
                )
            }
        });
        beginning
            .recv_timeout(Timeout::Answer.duration())
            .expect("the first guess is at the TPM");
        assert!(
            keys.offline.try_lock().is_err(),
            "the count and the guess under one lock"
        );
        let second = std::thread::spawn({
            let keys = Arc::clone(&keys);
            move || {
                resealed(
                    keys.resealed(1001, &password("typo"), &password("after"), NOW)
                        .expect("held"),
                )
            }
        });
        go.send(()).expect("let go");
        assert_eq!(first.join().expect("the first guess"), Done::Wrong);
        assert_eq!(
            second.join().expect("the second guess"),
            Done::Held(figures(4))
        );
    }

    /// Verifies: REQ-SECRETS-79. Technique: fault-injection. Oracle: specification.
    ///
    /// A FIFO or a link planted at a person's record, or at the naming
    /// key, is never opened to be waited on or followed: refused and said
    /// at once, and every other person's sign-in goes on.
    #[test]
    fn a_fifo_or_a_link_at_a_record_is_refused_at_once_and_sign_in_goes_on() {
        let directory = tempfile::tempdir().expect("a directory");
        let place = directory.path().join("persons");
        let keys = keys(&place);
        let mine = opened(&keys, "right");
        let refused = |result: Result<Opened, super::Error>| match result {
            Err(super::Error::Kept { what, .. }) => what,
            Err(other) => panic!("{other:?}"),
            Ok(_) => "opened",
        };
        let fifo = record(&place, 1001);
        mknodat(CWD, &fifo, FileType::Fifo, Mode::from_raw_mode(0o600), 0).expect("a FIFO planted");
        assert_eq!(refused(keys.opened(1001, &password("any"), NOW)), "read");
        let mine_at = record(&place, 1000);
        let elsewhere = directory.path().join("elsewhere");
        std::fs::copy(&mine_at, &elsewhere).expect("copied");
        std::os::unix::fs::symlink(&elsewhere, record(&place, 1002)).expect("a link planted");
        assert_eq!(refused(keys.opened(1002, &password("right"), NOW)), "read");
        assert_eq!(opened(&keys, "right"), mine);
        // At the naming key, read by a daemon started again: refused, and
        // the records beside it left as they are.
        let names = place.join(NAMES);
        let moved = directory.path().join("names");
        super::replacement::moved(
            super::replacement::Name::path(&names),
            super::replacement::Name::path(&moved),
            super::Existing::Refused,
        )
        .expect("moved");
        std::os::unix::fs::symlink(&moved, &names).expect("a link planted");
        let again = super::Keys::new(place.clone(), Box::new(StandIn::default()));
        assert_eq!(refused(again.opened(1000, &password("right"), NOW)), "read");
        assert!(mine_at.is_file(), "left as it is");
    }

    /// Verifies: REQ-SECRETS-80. Technique: scenario. Oracle: specification.
    ///
    /// A person who says they do not know the password before: their
    /// record set aside, never deleted -- the password before, found again,
    /// still opens it -- and a new R made under the current one; set aside
    /// again in the same second, refused, nothing overwritten.
    #[test]
    fn a_password_before_not_known_sets_the_record_aside_and_never_deletes_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let sealer = Arc::new(StandIn::default());
        let keys = Keys::new(
            directory.path().to_path_buf(),
            Box::new(Shared(Arc::clone(&sealer))),
        );
        let first = opened(&keys, "before");
        let file = record(directory.path(), 1000);
        let written = std::fs::read(&file).expect("the file");
        let (new, aside) = keys
            .forgotten(1000, &password("reset"), NOW)
            .expect("set aside");
        let aside = aside.expect("a file set aside");
        let mut expected = file.clone().into_os_string();
        expected.push(".locked-7");
        assert_eq!(aside, PathBuf::from(expected));
        assert_eq!(std::fs::read(&aside).expect("kept aside"), written);
        assert_ne!(*new.expose_secret(), first);
        assert_eq!(opened(&keys, "reset"), *new.expose_secret());
        // The password before, found again, opens the record set aside.
        let text = std::fs::read_to_string(&aside).expect("kept aside");
        let secret = sealer.open(&text, &password("before")).expect("it opens");
        assert_eq!(store_key_of(*secret.expose_secret()), first);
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
        // A person with no record: nothing to set aside, R made.
        let (_, nothing) = keys.forgotten(1001, &password("now"), NOW).expect("made");
        assert_eq!(nothing, None);
    }

    /// A [`StandIn`] the test keeps a hold of too.
    struct Shared(Arc<StandIn>);

    impl Sealer for Shared {
        fn seal(&self, secret: &Key, password: &SecretString) -> Result<String, atomos_tpm::Error> {
            self.0.seal(secret, password)
        }

        fn open(&self, kept: &str, password: &SecretString) -> Result<Key, atomos_tpm::Error> {
            self.0.open(kept, password)
        }

        fn names(&self, naming: &Key) -> Result<String, atomos_tpm::Error> {
            self.0.names(naming)
        }

        fn naming(&self, names: &str) -> Result<Key, atomos_tpm::Error> {
            self.0.naming(names)
        }

        fn lockout(&self) -> Result<Lockout, atomos_tpm::Error> {
            self.0.lockout()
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
    /// the record is sealed under, the S it gives, whether the TPM was
    /// asked with the current one in vain, and each record set aside with
    /// the password and S it holds.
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
                    panic!("a first login makes the record: {opened:?}");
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
        /// right, or not known --, R opens with the password it is sealed
        /// under as the model holds it, to the same S, the TPM is asked with
        /// a password that opened nothing once, a typo changes nothing, and
        /// every record set aside still opens with the password before to
        /// the R it held.
        #[test]
        fn any_life_of_changed_passwords_keeps_the_person_s_key(
            steps in proptest::collection::vec(step(), 1..24)
        ) {
            let directory = tempfile::tempdir().expect("a directory");
            let sealer = Arc::new(StandIn::default());
            let keys = Keys::new(
                directory.path().to_path_buf(),
                Box::new(Shared(Arc::clone(&sealer))),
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
                let secret = sealer.open(&text, &password(under)).expect("it opens");
                proptest::prop_assert_eq!(&store_key_of(*secret.expose_secret()), held);
            }
        }
    }

    /// Verifies: REQ-SECRETS-82. Technique: partition. Oracle: specification.
    ///
    /// A record the TPM says is not its own -- at a login, or under the
    /// password before -- is set aside, never deleted, and a new R made
    /// under the current password; the person's later logins open it.
    #[test]
    fn a_record_another_tpm_made_is_set_aside_and_a_new_one_made() {
        let directory = tempfile::tempdir().expect("a directory");
        let keys = keys(directory.path());
        // The naming key made by another person's first login.
        keys.opened(999, &password("any"), NOW).expect("made");
        for (uid, previous) in [(1000, false), (1001, true)] {
            let file = record(directory.path(), uid);
            std::fs::write(&file, format!("{ANOTHER_TPM_S} {uid}\n")).expect("written");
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
            let mut expected = file.clone().into_os_string();
            expected.push(".locked-7");
            assert_eq!(aside, PathBuf::from(expected));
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

    /// Verifies: REQ-SECRETS-82. Technique: fault-injection. Oracle: specification.
    ///
    /// The naming key: gone while records lie beside it, or not opening,
    /// it is said and nothing is touched -- no new naming key made, which
    /// would name none of them; another TPM's, it is set aside, never
    /// deleted, and a new one made.
    #[test]
    fn a_naming_key_lost_beside_records_touches_nothing_and_another_tpm_s_is_set_aside() {
        let directory = tempfile::tempdir().expect("a directory");
        let place = directory.path();
        keys(place)
            .opened(1000, &password("right"), NOW)
            .expect("made");
        let names = place.join(NAMES);
        let old = record(place, 1000);
        let unnamed = |keys: Keys| match keys.opened(1000, &password("right"), NOW) {
            Err(super::Error::Unnamed { why, place }) => {
                assert_eq!(place, names);
                why
            }
            other => panic!("{other:?}"),
        };
        // Damaged: said, nothing touched.
        let written = std::fs::read(&names).expect("the naming key");
        std::fs::write(&names, "damaged\n").expect("written");
        assert!(unnamed(keys(place)).starts_with("does not open: "));
        assert_eq!(std::fs::read(&names).expect("kept"), b"damaged\n");
        // Gone: said, no new naming key made.
        std::fs::remove_file(&names).expect("taken away");
        assert_eq!(unnamed(keys(place)), "is gone");
        assert!(!names.exists());
        let said = atomos_error::said(
            &keys(place)
                .opened(1000, &password("right"), NOW)
                .expect_err("unnamed"),
        );
        assert!(
            said.contains("no record is touched and no new naming key made"),
            "{said}"
        );
        // Back as it was, the record opens again.
        std::fs::write(&names, &written).expect("written");
        assert!(
            key(keys(place)
                .opened(1000, &password("right"), NOW)
                .expect("opened"))
            .is_some()
        );
        // Another TPM's: no record beside it opens either, and whose each
        // is nobody can say: it is set aside with every record, a new one
        // made, and the login that found it told; the next login of
        // another person makes a record of their own.
        std::fs::write(&names, format!("{ANOTHER_TPM_S} names\n")).expect("written");
        let daemon = keys(place);
        let Opened::Replaced(made, aside) = daemon
            .opened(1000, &password("right"), NOW)
            .expect("replaced")
        else {
            panic!("told");
        };
        assert_eq!(aside, place.join("names.locked-7"));
        assert_eq!(
            std::fs::read_to_string(&aside).expect("set aside"),
            format!("{ANOTHER_TPM_S} names\n")
        );
        assert!(!old.exists(), "the old record set aside");
        let mut old_aside = old.clone().into_os_string();
        old_aside.push(".locked-7");
        assert!(PathBuf::from(old_aside).is_file(), "and kept");
        assert_ne!(record(place, 1000), old);
        assert_eq!(opened(&daemon, "right"), *made.expose_secret());
        assert!(key(daemon.opened(1001, &password("any"), NOW).expect("made")).is_some());
        // Under the password before, or not known, alike.
        for forgot in [false, true] {
            std::fs::write(&names, format!("{ANOTHER_TPM_S} names\n")).expect("written");
            std::fs::remove_file(&aside).expect("the one set aside taken away");
            let daemon = keys(place);
            let aside_now = if forgot {
                daemon
                    .forgotten(1000, &password("now"), NOW)
                    .expect("made")
                    .1
                    .expect("set aside")
            } else {
                let done = daemon.resealed(1000, &password("before"), &password("now"), NOW);
                let Done::Replaced(_, aside) = resealed(done.expect("replaced")) else {
                    panic!("told");
                };
                aside
            };
            assert_eq!(aside_now, aside);
            // Every record before is set aside: the one left is the new.
            let left: Vec<PathBuf> = std::fs::read_dir(place)
                .expect("listed")
                .map(|entry| entry.expect("an entry").path())
                .filter(|path| {
                    let name = path
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned());
                    name.is_some_and(|name| {
                        !name.starts_with('.') && name != NAMES && !name.contains(".locked-")
                    })
                })
                .collect();
            assert_eq!(left, [record(place, 1000)]);
        }
    }

    /// Verifies: REQ-SECRETS-79. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_that_cannot_be_read_or_written_is_said_and_opens_nothing() {
        let directory = tempfile::tempdir().expect("a directory");
        let place = directory.path().join("persons");
        let refused = |result: Result<(), super::Error>| match result {
            Err(super::Error::Kept { what, .. }) => what,
            Err(super::Error::Tpm(_)) => "the TPM",
            Err(super::Error::Unnamed { .. }) => "else",
            Ok(()) => "nothing",
        };
        let at = |place: &Path| Keys::new(place.to_path_buf(), Box::new(StandIn::default()));
        let keys = at(&place);
        keys.opened(999, &password("any"), NOW).expect("made");
        // A directory where the person's record is: not read.
        std::fs::create_dir_all(record(&place, 1000)).expect("in the way");
        assert_eq!(
            refused(keys.opened(1000, &password("right"), NOW).map(drop)),
            "read"
        );
        // A directory the daemon may not write in: the key opened, and not
        // sealed anew.
        keys.opened(1003, &password("before"), NOW).expect("made");
        keys.opened(1003, &password("after"), NOW).expect("asked");
        std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o500)).expect("closed");
        let unwritten = keys.resealed(1003, &password("before"), &password("after"), NOW);
        std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o700)).expect("opened");
        assert_eq!(refused(unwritten.map(drop)), "written");
        assert_eq!(
            refused(
                keys.resealed(1003, &password("before"), &password("after"), NOW)
                    .map(drop)
            ),
            "nothing"
        );
        // A link to nowhere where the directory is: none made.
        let nowhere = directory.path().join("link");
        std::os::unix::fs::symlink(directory.path().join("nowhere"), &nowhere).expect("in the way");
        assert_eq!(
            refused(at(&nowhere).opened(1001, &password("right"), NOW).map(drop)),
            "made"
        );
        // A directory that cannot be listed, and no naming key: whether it
        // holds records is not known, and nothing is made.
        let unlisted = directory.path().join("unlisted");
        std::fs::create_dir(&unlisted).expect("made");
        std::fs::set_permissions(&unlisted, std::fs::Permissions::from_mode(0o300))
            .expect("closed");
        let listed = at(&unlisted)
            .opened(1001, &password("right"), NOW)
            .map(drop);
        std::fs::set_permissions(&unlisted, std::fs::Permissions::from_mode(0o700))
            .expect("opened");
        assert_eq!(refused(listed), "read");
        assert!(!unlisted.join(NAMES).exists());
        // Another TPM's naming key there: which records lie beside it is
        // not known, and nothing is set aside.
        let foreign = format!("{ANOTHER_TPM_S} names\n");
        std::fs::write(unlisted.join(NAMES), &foreign).expect("written");
        std::fs::set_permissions(&unlisted, std::fs::Permissions::from_mode(0o300))
            .expect("closed");
        let listed = at(&unlisted)
            .opened(1001, &password("right"), NOW)
            .map(drop);
        std::fs::set_permissions(&unlisted, std::fs::Permissions::from_mode(0o700))
            .expect("opened");
        assert_eq!(refused(listed), "read");
        assert_eq!(
            std::fs::read_to_string(unlisted.join(NAMES)).expect("kept"),
            foreign
        );
        // A record that is no person's: the TPM's refusal said, the
        // password before tried or not, and nothing set aside.
        std::fs::write(record(&place, 1002), "other\n").expect("written");
        assert_eq!(
            refused(keys.opened(1002, &password("right"), NOW).map(drop)),
            "the TPM"
        );
        let before = keys.resealed(1002, &password("before"), &password("right"), NOW);
        assert_eq!(refused(before.map(drop)), "the TPM");
        let mut aside = record(&place, 1002).into_os_string();
        aside.push(".locked-7");
        assert!(!PathBuf::from(aside).exists());
    }

    /// A TPM that holds every seal under the password `slow` until the
    /// test lets it go, telling the test when it began.
    struct Slow {
        began: Mutex<mpsc::Sender<()>>,
        go: Mutex<mpsc::Receiver<()>>,
        sealer: StandIn,
    }

    impl Sealer for Slow {
        fn seal(&self, secret: &Key, password: &SecretString) -> Result<String, atomos_tpm::Error> {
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
            self.sealer.seal(secret, password)
        }

        fn open(&self, kept: &str, password: &SecretString) -> Result<Key, atomos_tpm::Error> {
            self.sealer.open(kept, password)
        }

        fn names(&self, naming: &Key) -> Result<String, atomos_tpm::Error> {
            self.sealer.names(naming)
        }

        fn naming(&self, names: &str) -> Result<Key, atomos_tpm::Error> {
            self.sealer.naming(names)
        }

        fn lockout(&self) -> Result<Lockout, atomos_tpm::Error> {
            self.sealer.lockout()
        }
    }

    /// Verifies: REQ-SECRETS-79. Technique: scenario. Oracle: observation.
    ///
    /// Each person's record under a lock of their own: while one person's
    /// derivation and TPM run, another person's login is answered at
    /// once.
    #[test]
    fn one_person_s_slow_tpm_never_holds_another_s_login() {
        let directory = tempfile::tempdir().expect("a directory");
        let (began, beginning) = mpsc::channel();
        let (go, going) = mpsc::channel();
        let keys = Arc::new(Keys::new(
            directory.path().to_path_buf(),
            Box::new(Slow {
                began: Mutex::new(began),
                go: Mutex::new(going),
                sealer: StandIn::default(),
            }),
        ));
        let slow = std::thread::spawn({
            let keys = Arc::clone(&keys);
            move || key(keys.opened(1000, &password("slow"), NOW).expect("made"))
        });
        beginning
            .recv_timeout(Timeout::Answer.duration())
            .expect("the slow seal began");
        let (done, answered) = mpsc::channel();
        let quick = std::thread::spawn({
            let keys = Arc::clone(&keys);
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

    /// A store that takes one key and answers `answer`, at the other end
    /// of the connection handed back: what it was handed, or nothing where
    /// the daemon sent nothing. A connected pair, as the store's socket
    /// gives its client one, so that no test listens.
    fn store(answer: u8) -> (UnixStream, std::thread::JoinHandle<Option<[u8; KEY]>>) {
        let (ours, stream) = UnixStream::pair().expect("a connected pair");
        let taking = std::thread::spawn(move || {
            let mut bounded = Uninterrupted::new(&stream, Timeout::Answer.duration());
            let mut byte = [0_u8; 1];
            let received = bounded
                .received(|stream| {
                    net::recvmsg(stream, &mut byte, net::RecvFlags::empty())
                        .map_err(std::io::Error::from)
                })
                .ok()?;
            let file = received.descriptors.into_iter().next()?;
            assert_eq!((received.length, byte), (1, [HANDING]));
            // Taken only from a file of secret memory of its length.
            let key = atomos_secret::handover::taken::<KEY>(file).expect("taken");
            net::sendmsg(&stream, &[answer], &[], net::SendFlags::NOSIGNAL).expect("answered");
            Some(*key.expose_secret())
        });
        (ours, taking)
    }

    /// Verifies: REQ-SECRETS-78. Technique: scenario. Oracle: observation.
    #[test]
    fn the_persons_store_takes_the_key_from_secret_memory() {
        let directory = tempfile::tempdir().expect("a directory");
        let socket = directory.path().join("key");
        let roots = roots(directory.path(), Some(STORE));
        let (stream, taking) = store(TAKEN);
        let key = SecretBox::new(Box::new([0x5a; KEY]));
        handed_over(
            &stream,
            &socket,
            &roots,
            (UID, &key),
            Timeout::Answer.duration(),
        )
        .expect("handed");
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
            let (stream, taking) = store(TAKEN);
            let key = SecretBox::new(Box::new([0x5a; KEY]));
            let refused = handed_over(
                &stream,
                &socket,
                &roots,
                (UID, &key),
                Timeout::Answer.duration(),
            )
            .expect_err("not the store");
            drop(stream);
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
        let directory = atomos_testkit::shallow::directory("login-store").expect("a directory");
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
        let (stream, taking) = store(b'N');
        assert!(matches!(
            handed_over(
                &stream,
                &socket,
                &roots,
                (UID, &key),
                Timeout::Answer.duration()
            ),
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
        let directory = atomos_testkit::shallow::directory("login-store").expect("a directory");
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

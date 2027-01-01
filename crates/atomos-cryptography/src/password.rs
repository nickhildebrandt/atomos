// SPDX-License-Identifier: Apache-2.0

//! A key from a passphrase: Argon2id, the one password derivation atomos
//! has (RFC 9106, [decision 0001](../../../docs/decisions/0001-argon2-parameters.md)),
//! with the floor it refuses to go below, the cost a key is made with
//! today, and the ceiling a cost read from a file may ask for.
//!
//! Moved here from the vault (decision 0074), byte for byte: a passphrase
//! gives the key it gave.
//!
//! **The one passphrase-sealed key record** ([`SealedKey`]): a key of
//! [`KEY`] bytes sealed under a key a passphrase gives, after the
//! [`Header`] that says how the passphrase is derived -- Argon2id's name,
//! version, cost and salt as a PHC string writes them -- and bound to that
//! header, so that a header edited to ask for a cheaper derivation gives a
//! key that opens nothing:
//!
//! ```text
//! $argon2id$v=19$m=131072,t=3,p=4$<salt>     <- the header
//! <nonce, sealed key and tag>                  <- the key, sealed under it
//! ```
//!
//! What it is sealed under is its holder's to derive from the key the
//! header gives -- by HKDF under a label of its own ([`crate::derive`]),
//! with what else the holder binds in (a TPM's secret, the person's store
//! key's) -- so that two holders' records never open with each other's
//! keys. The vault's file carries one as its second and third lines (its
//! master key, decision 0012), and the login daemon keeps one per person
//! and machine (the person's store key S, decision 0316 point 4): one
//! writer and one bounded, fuzzed reader of it (`read_passphrase_sealed_key`).

use std::sync::OnceLock;

use atomos_openssl::thread;
use atomos_secret::{KEY, Key, SecretBox};

use crate::{base64, policy, random, seal};

/// The derivation's name, as a PHC string writes it.
pub const PHC_NAME: &str = "argon2id";

/// The one version of Argon2 OpenSSL has, `0x13`, as a PHC string writes
/// it: the policy's ([`policy::PASSWORD`]).
pub const VERSION: u32 = policy::PASSWORD.version;

/// How long a salt is at the least, in bytes: the policy's, RFC 9106's
/// recommended 128 bits.
pub const SALT: usize = policy::PASSWORD.salt;

/// What a key derivation costs.
///
/// Read from where it was recorded, never assumed: that is what lets the
/// cost be raised later without invalidating what was made before the change
/// ([decision 0001](../../../docs/decisions/0001-argon2-parameters.md)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cost {
    /// Memory, in kibibytes.
    memory: u32,
    /// Passes.
    passes: u32,
    /// Lanes.
    lanes: u32,
}

impl Cost {
    /// RFC 9106's second recommended option, and the floor this project
    /// refuses to go below -- including for values read from a header: the
    /// policy's.
    pub const FLOOR: Self = policy::PASSWORD.floor;

    /// What a key made today is made with: the policy's, 128 MiB (Q-245).
    /// A vault keeps the cost it was made with.
    pub const DEFAULT: Self = policy::PASSWORD.default;

    /// The most a derivation may ask for: the policy's. A header is read
    /// before anything it guards can be checked.
    pub const CEILING: Self = policy::PASSWORD.ceiling;

    /// A cost of `memory` kibibytes, `passes` passes and `lanes` lanes, as
    /// asked: [`derive()`] holds it to the floor and the ceiling.
    #[must_use]
    pub const fn new(memory: u32, passes: u32, lanes: u32) -> Self {
        Self {
            memory,
            passes,
            lanes,
        }
    }

    /// Its memory, in kibibytes.
    #[must_use]
    pub const fn memory(self) -> u32 {
        self.memory
    }

    /// Its passes.
    #[must_use]
    pub const fn passes(self) -> u32 {
        self.passes
    }

    /// Its lanes.
    #[must_use]
    pub const fn lanes(self) -> u32 {
        self.lanes
    }

    /// Whether this is at or above [`Self::FLOOR`] in every parameter.
    #[must_use]
    pub fn is_sound(self) -> bool {
        self.memory >= Self::FLOOR.memory
            && self.passes >= Self::FLOOR.passes
            && self.lanes >= Self::FLOOR.lanes
    }

    /// Whether this is at or below [`Self::CEILING`] in every parameter.
    #[must_use]
    pub fn is_bounded(self) -> bool {
        self.memory <= Self::CEILING.memory
            && self.passes <= Self::CEILING.passes
            && self.lanes <= Self::CEILING.lanes
    }
}

impl std::fmt::Display for Cost {
    /// As the standard says a cost: `m=128 MiB, t=3, p=4`, a memory that is
    /// no whole number of mebibytes in kibibytes.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.memory.is_multiple_of(1024) {
            write!(formatter, "m={} MiB", self.memory / 1024)?;
        } else {
            write!(formatter, "m={} KiB", self.memory)?;
        }
        write!(formatter, ", t={}, p={}", self.passes, self.lanes)
    }
}

/// A salt of [`SALT`] bytes at the least: the one form [`derive()`] takes one
/// in, so that a salt too short to be one cannot reach it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Salt<'a>(&'a [u8]);

impl<'a> Salt<'a> {
    /// `bytes` as a salt, where they are [`SALT`] at the least.
    ///
    /// # Errors
    ///
    /// [`Error::Unsalted`], where they are fewer.
    pub fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() < SALT {
            return Err(Error::Unsalted {
                length: bytes.len(),
            });
        }
        Ok(Self(bytes))
    }
}

atomos_error::error! {
    /// Why no key was derived.
    #[derive(Debug)]
    pub enum Error {
        /// A salt shorter than [`SALT`].
        #[error("a salt of {length} bytes, where a salt is {SALT} at the least")]
        Unsalted {
            /// How long it was.
            length: usize,
        },
        /// A cost below [`Cost::FLOOR`].
        #[error("a cost below the floor")]
        Weak {
            /// What was asked for.
            asked: Cost,
        },
        /// A cost above [`Cost::CEILING`].
        #[error("a cost above the ceiling")]
        Excessive {
            /// What was asked for.
            asked: Cost,
        },
        /// The derivation refused.
        #[error("the key could not be derived: {why}")]
        Underived {
            /// What OpenSSL said.
            why: crate::Refused,
        },
        /// The OpenSSL linked has no thread pool to compute the lanes on.
        #[error("the key could not be derived: the OpenSSL linked has no thread pool for its lanes")]
        Unthreaded,
    }
}

/// What OpenSSL's thread pool is allowed: every thread a derivation of this
/// process may ask for, the limit lifted once, at its first derivation, and
/// lowered by nothing after (atomos-openssl offers the lifted limit alone).
/// Under any lower limit a derivation that runs beside another would be
/// refused or stopped: OpenSSL refuses one that finds fewer threads of the
/// pool free than its lanes when it starts, and reserves none, so two that
/// pass that count together can each wait without end for a thread the
/// other holds (`atomos_openssl::kdf::argon2id`).
/// What bounds the threads is each derivation's lanes, which
/// [`Cost::CEILING`] holds to 64, and how many derivations run at once,
/// which their memory does; a thread is started only for a lane and ends
/// within its derivation.
static POOL: OnceLock<Result<(), thread::Unthreaded>> = OnceLock::new();

/// What the pool's limit, set once, says to a derivation: go on, or
/// [`Error::Unthreaded`] where the library has no pool.
fn pooled(pool: Result<(), thread::Unthreaded>) -> Result<(), Error> {
    pool.map_err(|thread::Unthreaded| Error::Unthreaded)
}

/// The key `passphrase` gives under `salt` at `cost`, once `cost` is held to
/// the floor and then to the ceiling: one refusal each, before any work.
///
/// The lanes are computed at once, one thread each, OpenSSL's own: the
/// same key as one after another (RFC 9106 section 3.2), sooner where
/// there are processors for them -- 2.6 to 2.8 times for four lanes on four
/// free processors, nothing lost on one (measurement 0462).
///
/// # Errors
///
/// [`Error::Weak`] below the floor, [`Error::Excessive`] above the ceiling,
/// [`Error::Unthreaded`] where the OpenSSL linked has no thread pool,
/// [`Error::Underived`] where OpenSSL refused.
pub fn derive(passphrase: &SecretBox<str>, cost: Cost, salt: Salt<'_>) -> Result<Key, Error> {
    argon2id(passphrase, cost, salt.0)
}

/// [`derive()`], under any salt: what OpenSSL says to one it will not take.
fn argon2id(passphrase: &SecretBox<str>, cost: Cost, salt: &[u8]) -> Result<Key, Error> {
    if !cost.is_sound() {
        return Err(Error::Weak { asked: cost });
    }
    if !cost.is_bounded() {
        return Err(Error::Excessive { asked: cost });
    }
    pooled(*POOL.get_or_init(thread::lift_limit))?;
    // Derived straight into the box: a key made on the stack and moved in
    // leaves a copy behind wherever the move went through. Argon2id version
    // 0x13, OpenSSL's only one; OpenSSL wipes its memory and its copy of the
    // passphrase when it is done. The lanes are computed at once, a thread
    // of OpenSSL's pool each (measurement 0462), and the threads are joined
    // before the key is written.
    let mut derived = Ok(());
    let key = SecretBox::init_with_mut(|key: &mut [u8; KEY]| {
        derived = atomos_openssl::kdf::argon2id(
            passphrase.expose_secret().as_bytes(),
            salt,
            None,
            None,
            cost.passes,
            cost.lanes,
            atomos_openssl::kdf::Threads::PerLane,
            cost.memory,
            key,
        );
    });
    derived.map_err(|why| Error::Underived { why: why.into() })?;
    Ok(key)
}

/// The most bytes of salt a header is read with: four times the policy's,
/// which every header this crate writes has.
pub const LONGEST_SALT: usize = 4 * SALT;

/// How many characters `bytes` bytes are in base64 without its padding.
const fn unpadded(bytes: usize) -> usize {
    (bytes * 4).div_ceil(3)
}

atomos_error::error! {
    /// A record that could not be read: what about it, in the words a person
    /// holding the file is shown.
    #[error("{what}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unread {
        /// What about it.
        pub what: String,
    }
}

/// `what` as the reason a record could not be read.
fn unread(what: impl Into<String>) -> Unread {
    Unread { what: what.into() }
}

/// What a key a passphrase gives is derived under: Argon2id's name and
/// version, the [`Cost`] and the salt, written as a PHC string writes them
/// (`$argon2id$v=19$m=131072,t=3,p=4$<salt>`, the salt in base64 without
/// its padding). Read from where it was written, never assumed, so that a
/// cost raised later leaves every key made before it opening (decision
/// 0001); and the one text a key sealed under it is bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// What the derivation costs.
    cost: Cost,
    /// The salt, [`SALT`] to [`LONGEST_SALT`] bytes.
    salt: Vec<u8>,
}

impl Header {
    /// The longest text read as a header: its name, version and three
    /// parameters at their widest, and the longest salt.
    pub const LARGEST: usize =
        "$argon2id$v=19$m=4294967295,t=4294967295,p=4294967295$".len() + unpadded(LONGEST_SALT);

    /// A header for `cost` under a fresh salt of [`SALT`] bytes: public
    /// randomness, as a salt is no secret.
    ///
    /// # Errors
    ///
    /// [`random::Unavailable`] where the machine gives no randomness.
    pub fn fresh(cost: Cost) -> Result<Self, random::Unavailable> {
        Ok(Self {
            cost,
            salt: random::public_array::<SALT>()?.to_vec(),
        })
    }

    /// A header for `cost` under `salt`, which is [`SALT`] to
    /// [`LONGEST_SALT`] bytes: what a test or a measurement fixes.
    ///
    /// # Errors
    ///
    /// [`Unread`] for a salt of another length.
    pub fn salted(cost: Cost, salt: &[u8]) -> Result<Self, Unread> {
        if salt.len() < SALT {
            return Err(unread("the salt is shorter than a salt"));
        }
        if salt.len() > LONGEST_SALT {
            return Err(unread(format!(
                "the salt is longer than {LONGEST_SALT} bytes"
            )));
        }
        Ok(Self {
            cost,
            salt: salt.to_vec(),
        })
    }

    /// What a key derived under it costs.
    #[must_use]
    pub fn cost(&self) -> Cost {
        self.cost
    }

    /// The header `text` writes: exactly the text [`Header`]'s `Display`
    /// writes of it, and nothing else -- three parameters in the order `m`,
    /// `t`, `p`, each a number without a sign or a leading nought, and a
    /// salt of [`SALT`] to [`LONGEST_SALT`] bytes in base64 without its
    /// padding --, at most [`Header::LARGEST`] bytes. Read by hand rather
    /// than through a PHC parser: a reader that took more shapes than its
    /// writer makes would take shapes nothing here writes, and the key
    /// sealed under a header is bound to the text itself.
    ///
    /// # Errors
    ///
    /// [`Unread`], saying what is wrong with it.
    pub fn read(text: &str) -> Result<Self, Unread> {
        if text.len() > Self::LARGEST {
            return Err(unread(format!(
                "the header is longer than {} bytes",
                Self::LARGEST
            )));
        }
        let mut parts = text.split('$');
        // A PHC string starts with an empty field, because it starts with `$`.
        if parts.next() != Some("") || parts.next() != Some(PHC_NAME) {
            return Err(unread("the header does not say argon2id"));
        }
        if parts.next() != Some(format!("v={VERSION}").as_str()) {
            return Err(unread("the header is not Argon2 version 19"));
        }
        let written = parts
            .next()
            .ok_or_else(|| unread("the header has no parameters"))?;
        let salt = parts
            .next()
            .ok_or_else(|| unread("the header has no salt"))?;
        if parts.next().is_some() {
            return Err(unread("the header has a part after its salt"));
        }
        let mut numbers = [0; 3];
        let mut given = written.split(',');
        for (name, number) in ["m", "t", "p"].into_iter().zip(&mut numbers) {
            let parameter = given
                .next()
                .ok_or_else(|| unread("the header leaves out one of m, t and p"))?;
            let (named, value) = parameter
                .split_once('=')
                .ok_or_else(|| unread("a parameter with no value"))?;
            if named != name {
                return Err(unread(format!(
                    "a parameter this version does not know, or out of its place: {named:?} \
                     where {name:?} is"
                )));
            }
            *number = value
                .parse()
                .map_err(|_| unread("a parameter that is not a number"))?;
        }
        if given.next().is_some() {
            return Err(unread("a parameter after m, t and p"));
        }
        let [memory, passes, lanes] = numbers;
        let salt = base64::decode_unpadded(salt).map_err(|_| unread("the salt is not base64"))?;
        let header = Self::salted(Cost::new(memory, passes, lanes), &salt)?;
        // The numbers as written: a sign or a leading nought reads as the
        // same number, and is another text.
        if header.to_string() != text {
            return Err(unread(
                "the header is not written as a header is: a number with a sign or a leading \
                 nought",
            ));
        }
        Ok(header)
    }

    /// The key `passphrase` gives under this header: [`derive()`] at its
    /// cost and under its salt -- the floor and the ceiling held before any
    /// work.
    ///
    /// # Errors
    ///
    /// As [`derive()`].
    pub fn derive(&self, passphrase: &SecretBox<str>) -> Result<Key, Error> {
        derive(passphrase, self.cost, Salt::new(&self.salt)?)
    }
}

impl std::fmt::Display for Header {
    /// As a PHC string writes it.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "${PHC_NAME}$v={VERSION}$m={},t={},p={}${}",
            self.cost.memory,
            self.cost.passes,
            self.cost.lanes,
            base64::encode_unpadded(&self.salt)
        )
    }
}

/// A key of [`KEY`] bytes sealed under a key a passphrase gives, after the
/// [`Header`] that says how: the one passphrase-sealed key record (this
/// module's opening). The key is sealed by [`seal`] -- the policy's seal,
/// AES-256-GCM-SIV -- with the header's text as its associated data, so
/// that the record opens only with the header it was sealed after. No
/// `Debug` of its bytes: its length alone.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedKey {
    /// What the key it is sealed under is derived from a passphrase under.
    header: Header,
    /// The nonce, the sealed key and the tag.
    sealed: Vec<u8>,
}

impl std::fmt::Debug for SealedKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "SealedKey({}, {} bytes)",
            self.header,
            self.sealed.len()
        )
    }
}

impl SealedKey {
    /// How many bytes a sealed key is: the seal's nonce, the key and the
    /// tag.
    pub const SEALED: usize = seal::NONCE + KEY + seal::TAG;

    /// The longest text read as a record: its header at its longest, the
    /// sealed key in base64 without its padding, and their two line ends.
    pub const LARGEST: usize = Header::LARGEST + unpadded(Self::SEALED) + 2;

    /// `key` sealed under `wrapping` after `header`, bound to its text.
    ///
    /// # Errors
    ///
    /// [`seal::Error`] where nothing was sealed: no nonce, or OpenSSL
    /// refused.
    pub fn seal(header: Header, wrapping: &Key, key: &Key) -> Result<Self, seal::Error> {
        let sealed = seal::seal(
            wrapping,
            key.expose_secret().as_slice(),
            header.to_string().as_bytes(),
        )?;
        Ok(Self { header, sealed })
    }

    /// The key it holds, opened with `wrapping`: copied straight from what
    /// the seal opened to into a box of its own, never through an array on
    /// the stack.
    ///
    /// # Errors
    ///
    /// [`seal::Shut`] where `wrapping` does not open it under its header:
    /// another key, another header, or bytes changed.
    pub fn open(&self, wrapping: &Key) -> Result<Key, seal::Shut> {
        let opened = seal::unseal(wrapping, &self.sealed, self.header.to_string().as_bytes())?;
        // A record of the right size opens to a key of the right size: held
        // as it is read.
        Ok(SecretBox::init_with_mut(|into: &mut [u8; KEY]| {
            into.copy_from_slice(&opened.expose_secret()[..KEY]);
        }))
    }

    /// What the key it holds is sealed under is derived from a passphrase
    /// under.
    #[must_use]
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The record as it is written: its header's line, then the sealed key
    /// in base64 without its padding, each ended by a line end.
    #[must_use]
    pub fn written(&self) -> String {
        format!(
            "{}\n{}\n",
            self.header,
            base64::encode_unpadded(&self.sealed)
        )
    }

    /// The record `text` holds, read for its shape alone -- what opens it
    /// is a key's to say: its header's line, the sealed key's, and nothing
    /// after them; at most [`SealedKey::LARGEST`] bytes.
    ///
    /// # Errors
    ///
    /// [`Unread`], saying what is wrong with it.
    pub fn read(text: &str) -> Result<Self, Unread> {
        if text.len() > Self::LARGEST {
            return Err(unread(format!(
                "the record is longer than {} bytes",
                Self::LARGEST
            )));
        }
        let mut lines = text.split('\n');
        let header = lines.next().unwrap_or_default();
        let sealed = lines
            .next()
            .filter(|line| !line.is_empty())
            .ok_or_else(|| unread("there is no line of a sealed key after the header"))?;
        if lines.next() != Some("") || lines.next().is_some() {
            return Err(unread("the record does not end after its two lines"));
        }
        Self::read_lines(header, sealed)
    }

    /// The record of `header`, a header's line, and `sealed`, a sealed
    /// key's line, as a file that holds it among its own lines reads them
    /// (the vault's second and third).
    ///
    /// # Errors
    ///
    /// [`Unread`], saying what is wrong with either.
    pub fn read_lines(header: &str, sealed: &str) -> Result<Self, Unread> {
        let header = Header::read(header)?;
        let sealed =
            base64::decode_unpadded(sealed).map_err(|_| unread("the sealed key is not base64"))?;
        // Told as it is read, before any key is derived or tried: a key
        // sealed otherwise -- by an atomos before, which is not read
        // (decision 0082) -- costs no derivation and is never taken for a
        // wrong passphrase.
        if sealed.len() != Self::SEALED {
            return Err(unread(format!(
                "the key is sealed in {} bytes, where one is sealed in {}: a key sealed \
                 otherwise, by an atomos before, is not read (decision 0082)",
                sealed.len(),
                Self::SEALED
            )));
        }
        Ok(Self { header, sealed })
    }
}

#[cfg(test)]
mod tests {
    use atomos_openssl::thread;
    use atomos_secret::{KEY, SecretBox};
    use atomos_syscall::time::{ClockId, Timespec, clock_gettime};
    use atomos_syscall_process::process::Pid;
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{Cost, Error, SALT, Salt, argon2id, derive, pooled};

    fn phrase(text: &str) -> SecretBox<str> {
        SecretBox::new(Box::from(text))
    }

    /// The key RFC 9106 gives for `passphrase`, `salt` and `cost`, its
    /// lanes computed one after another on the calling thread: the oracle
    /// the derivation on threads is held to, and nowhere else a way to
    /// derive.
    fn one_after_another(passphrase: &str, salt: &[u8], cost: Cost) -> [u8; KEY] {
        let mut key = [0; KEY];
        atomos_openssl::kdf::argon2id(
            passphrase.as_bytes(),
            salt,
            None,
            None,
            cost.passes(),
            cost.lanes(),
            atomos_openssl::kdf::Threads::One,
            cost.memory(),
            &mut key,
        )
        .expect("derived on the calling thread");
        key
    }

    /// Verifies: REQ-CRYPTO-265. Technique: partition. Oracle: specification.
    ///
    /// A library with a thread pool is gone on with; one without is said,
    /// before any work.
    #[test]
    fn a_library_without_a_thread_pool_is_said() {
        assert!(pooled(Ok(())).is_ok());
        let said = pooled(Err(thread::Unthreaded)).expect_err("no pool");
        assert!(matches!(said, Error::Unthreaded));
        assert_eq!(
            said.to_string(),
            "the key could not be derived: the OpenSSL linked has no thread pool for its lanes"
        );
    }

    proptest! {
        // Each case derives twice at the floor's cost, 64 MiB and a tenth of
        // a second of four processors: fewer cases than the tier's, as the
        // key's sameness depends on no input -- RFC 9106 fills each lane
        // alone -- and the binding's own property draws the lanes widely.
        #![proptest_config(atomos_testkit::properties::with_cases(16))]

        /// Verifies: REQ-CRYPTO-265. Technique: property, metamorphic. Oracle: relation.
        ///
        /// Any passphrase and salt at the floor's cost: the key derived on
        /// threads is the one its lanes give one after another.
        #[test]
        fn the_key_is_the_one_its_lanes_give_one_after_another(
            passphrase in "\\PC{0,40}",
            salt in proptest::collection::vec(any::<u8>(), SALT..=64),
        ) {
            let key = derive(&phrase(&passphrase), Cost::FLOOR, Salt::new(&salt).expect("a salt"))
                .expect("a key");
            prop_assert_eq!(
                key.expose_secret(),
                &one_after_another(&passphrase, &salt, Cost::FLOOR)
            );
        }
    }

    /// The variable under which
    /// [`the_lanes_are_computed_on_threads_other_than_the_caller_s`] starts
    /// the test program again: a process in which [`derive`] has not run.
    const FIRST_DERIVATION: &str = "ATOMOS_CRYPTOGRAPHY_TEST_FIRST_DERIVATION";

    /// A clock's reading, in nanoseconds.
    fn read(clock: ClockId) -> i128 {
        nanoseconds(clock_gettime(clock).expect("a clock of this process's"))
    }

    /// A clock's reading `time`, in nanoseconds.
    fn nanoseconds(time: Timespec) -> i128 {
        i128::from(time.tv_sec) * 1_000_000_000 + i128::from(time.tv_nsec)
    }

    /// The processor time the threads of this process that have ended ran,
    /// as the kernel keeps it: the process's clock less the clocks of the
    /// threads `/proc/self/task` lists. A thread listed whose clock is gone
    /// has ended between the two readings, and counts as ended. `low`
    /// reads the process's clock before the threads', so that a thread
    /// running meanwhile makes the reading lower than the truth, never
    /// higher; otherwise after them, never lower.
    fn ended(low: bool) -> i128 {
        let process =
            ClockId::ProcessCpuTime(atomos_syscall::process::getpid().expect("this process"));
        let before = if low { read(process) } else { 0 };
        let mut living = 0;
        for entry in std::fs::read_dir("/proc/self/task").expect("this process's threads") {
            let name = entry.expect("a thread of this process's").file_name();
            let thread = name
                .to_str()
                .and_then(|id| id.parse().ok())
                .and_then(Pid::from_raw);
            let thread = thread.expect("a thread's ID");
            living += clock_gettime(ClockId::ThreadCpuTime(thread)).map_or(0, nanoseconds);
        }
        let process = if low { before } else { read(process) };
        process - living
    }

    /// Verifies: REQ-CRYPTO-265. Technique: scenario. Oracle: observation.
    ///
    /// In a process of its own, where [`derive`] has not run before: its
    /// first call sets OpenSSL's pool up itself -- OpenSSL would refuse its
    /// four threads otherwise -- and the next computes its lanes on threads
    /// other than the caller's that end within it: the threads of the
    /// process that ended ran for processor time during the derivation, as
    /// the kernel counts it, where one after another on the caller none
    /// would have, the process's other threads idle. Read so that what the
    /// readings say is at the most what the ended threads ran, never more
    /// ([`ended`]): a share of the time, which load and instrumentation
    /// move, is not what is held (2026-12-28, 50.2 % of it on the caller
    /// under coverage). Each gives the key the lanes give one after
    /// another.
    #[test]
    fn the_lanes_are_computed_on_threads_other_than_the_caller_s() {
        if std::env::var_os(FIRST_DERIVATION).is_some() {
            let salt = [7; SALT];
            let expected = one_after_another("password", &salt, Cost::FLOOR);
            let first = derive(
                &phrase("password"),
                Cost::FLOOR,
                Salt::new(&salt).expect("a salt"),
            )
            .expect("the first key");
            assert_eq!(first.expose_secret(), &expected);
            let before = ended(false);
            let key = derive(
                &phrase("password"),
                Cost::FLOOR,
                Salt::new(&salt).expect("a salt"),
            )
            .expect("a key");
            let ran = ended(true) - before;
            assert!(
                ran > 0,
                "the threads that ended within the derivation ran {ran} ns"
            );
            assert_eq!(key.expose_secret(), &expected);
            return;
        }
        let program = std::env::current_exe().expect("the test program");
        let run = atomos_testkit::run::command(&program)
            .args([
                "--exact",
                "password::tests::the_lanes_are_computed_on_threads_other_than_the_caller_s",
                "--test-threads=1",
                "--nocapture",
            ])
            .env(FIRST_DERIVATION, "1")
            .output()
            .expect("the test program started again");
        let said = String::from_utf8_lossy(&run.stdout);
        assert!(
            run.status.success() && said.contains("1 passed"),
            "{}\n{said}\n{}",
            run.status,
            String::from_utf8_lossy(&run.stderr)
        );
    }

    #[test]
    fn the_floor_the_default_and_the_ceiling_are_in_order_and_hold_themselves() {
        for cost in [Cost::FLOOR, Cost::DEFAULT, Cost::CEILING] {
            assert!(cost.is_sound() && cost.is_bounded(), "{cost:?}");
        }
        let floor = Cost::FLOOR;
        let below = Cost::new(floor.memory(), floor.passes() - 1, floor.lanes());
        assert!(!below.is_sound());
        let ceiling = Cost::CEILING;
        let above = Cost::new(ceiling.memory(), ceiling.passes(), ceiling.lanes() + 1);
        assert!(!above.is_bounded());
        // As the standard says a cost.
        assert_eq!(Cost::DEFAULT.to_string(), "m=128 MiB, t=3, p=4");
        assert_eq!(Cost::new(1000, 1, 2).to_string(), "m=1000 KiB, t=1, p=2");
    }

    #[test]
    fn the_floor_is_rfc_9106_s_second_recommended_option() {
        // Decision 0001's floor, m = 64 MiB, t = 3, p = 4, written as the RFC
        // writes it rather than read from the policy: a floor lowered there
        // fails here. No key is derived below it, in a test or in a build
        // (the test below), so this is the floor of every cost there is.
        assert_eq!(Cost::FLOOR, Cost::new(64 * 1024, 3, 4));
        assert_eq!(Cost::FLOOR.to_string(), "m=64 MiB, t=3, p=4");
    }

    #[test]
    fn a_cost_outside_the_bounds_is_refused_before_any_work() {
        let salt = Salt::new(&[0; SALT]).expect("a salt");
        let below = Cost::new(1024, Cost::FLOOR.passes(), Cost::FLOOR.lanes());
        assert!(matches!(
            derive(&phrase("p"), below, salt),
            Err(Error::Weak { asked }) if asked == below
        ));
        // Each parameter alone one below the floor, the others at it.
        let floor = Cost::FLOOR;
        for below in [
            Cost::new(floor.memory() - 1, floor.passes(), floor.lanes()),
            Cost::new(floor.memory(), floor.passes() - 1, floor.lanes()),
            Cost::new(floor.memory(), floor.passes(), floor.lanes() - 1),
        ] {
            assert!(matches!(
                derive(&phrase("p"), below, salt),
                Err(Error::Weak { asked }) if asked == below
            ));
        }
        let above = Cost::new(Cost::CEILING.memory(), 31, Cost::CEILING.lanes());
        assert!(matches!(
            derive(&phrase("p"), above, salt),
            Err(Error::Excessive { asked }) if asked == above
        ));
    }

    #[test]
    fn the_key_is_the_one_openssl_s_own_command_derives() {
        // RFC 9106 section 5.3's vector sets a secret and associated data,
        // which this derivation never does; the answer below is what
        // `openssl kdf -keylen 32 -kdfopt pass:password -kdfopt
        // salt:somesaltsomesalt -kdfopt iter:3 -kdfopt lanes:4 -kdfopt
        // memcost:65536 ARGON2ID` says -- the library's command line, not this
        // binding -- so that a change of the arguments' order or of their
        // meaning shows up as another key.
        let salt = Salt::new(b"somesaltsomesalt").expect("a salt");
        let key = derive(&phrase("password"), Cost::FLOOR, salt).expect("a key");
        assert_eq!(
            atomos_hexadecimal::encode(key.expose_secret()),
            "81db97a7e67a891784a2599bc879f957cb3512d273984bd97d8a18fc59ff01e2"
        );
        let other = derive(&phrase("passwore"), Cost::FLOOR, salt).expect("a key");
        assert_ne!(key.expose_secret(), other.expose_secret());
    }

    #[test]
    fn a_salt_too_short_cannot_be_one_and_openssl_s_refusal_is_said() {
        // Shorter than the policy's salt: no salt at all, and said so.
        let refused = Salt::new(&[0; SALT - 1]).expect_err("refused");
        assert!(matches!(refused, Error::Unsalted { length } if length == SALT - 1));
        assert_eq!(
            refused.to_string(),
            "a salt of 15 bytes, where a salt is 16 at the least"
        );
        // OpenSSL's own refusal -- Argon2 takes a salt of eight bytes at the
        // least -- said as it said it, should the derivation underneath meet
        // one.
        let said = argon2id(&phrase("p"), Cost::FLOOR, b"short")
            .map(|_| ())
            .expect_err("refused")
            .to_string();
        assert!(said.starts_with("the key could not be derived: "), "{said}");
    }

    /// The median and the quartiles of `times`, in milliseconds.
    fn quartiles(times: &mut [std::time::Duration]) -> [f64; 3] {
        times.sort_unstable();
        let at = |share: usize| times[(times.len() - 1) * share / 4].as_secs_f64() * 1000.0;
        [at(2), at(1), at(3)]
    }

    /// Verifies: REQ-CRYPTO-265. Technique: scenario. Oracle: observation.
    ///
    /// What computing the lanes at once wins on this machine, for
    /// measurement 0462: at the default cost and at the floor's, rounds of
    /// the lanes one after another on the calling thread and of the
    /// derivation, interleaved and each first in every other round, the
    /// same key each time; the median and the quartiles of each, on the
    /// wall clock a person waits on.
    #[test]
    #[ignore = "a measurement: run it with --ignored when the derivation's threads or its cost are in question"]
    fn what_the_lanes_at_once_win() {
        const ROUNDS: u8 = 41;
        for cost in [Cost::DEFAULT, Cost::FLOOR] {
            let (mut serial, mut threaded) = (Vec::new(), Vec::new());
            for round in 0..ROUNDS {
                let salt = [round; SALT];
                let mut one_after_another_once = || {
                    let started = std::time::Instant::now();
                    let key = one_after_another("a long passphrase", &salt, cost);
                    serial.push(started.elapsed());
                    key
                };
                let mut at_once = || {
                    let started = std::time::Instant::now();
                    let key = derive(
                        &phrase("a long passphrase"),
                        cost,
                        Salt::new(&salt).expect("a salt"),
                    )
                    .expect("a key");
                    threaded.push(started.elapsed());
                    key
                };
                let (first, second) = if round % 2 == 0 {
                    let first = one_after_another_once();
                    (first, *at_once().expose_secret())
                } else {
                    let second = *at_once().expose_secret();
                    (one_after_another_once(), second)
                };
                assert_eq!(first, second, "round {round}");
            }
            let [serial_median, serial_low, serial_high] = quartiles(&mut serial);
            let [median, low, high] = quartiles(&mut threaded);
            println!(
                "{cost}, {ROUNDS} rounds: one after another {serial_median:.1} ms \
                 [{serial_low:.1}-{serial_high:.1}], at once {median:.1} ms [{low:.1}-{high:.1}], \
                 x{:.2}",
                serial_median / median
            );
        }
    }

    mod record {
        //! The one passphrase-sealed key record: its header and its sealed
        //! key, written and read.

        use atomos_secret::{KEY, Key, SecretBox};
        use proptest::prelude::*;

        use super::super::{Cost, Header, LONGEST_SALT, SALT, SealedKey, Unread};
        use crate::{derive, seal};

        fn phrase(text: &str) -> SecretBox<str> {
            SecretBox::new(Box::from(text))
        }

        fn key(byte: u8) -> Key {
            SecretBox::new(Box::new([byte; KEY]))
        }

        /// The second and third lines of the vault's known-answer file
        /// (`crates/atomos-vault/tests/fixtures/known/operator.vault`,
        /// written by a tree before the record was moved here), and the
        /// passphrase it was sealed under.
        const KNOWN: &str = "$argon2id$v=19$m=65536,t=3,p=4$W7KJRCJu4x8hJsF2OvssYA\n\
                             MSQ344+0Txg8Usl7j281mjZZ7l3jBOufPJ7i2duk9js/3UR65ytBPIjBh5ctWITcMZYVBQUNdn66ucYZ\n";

        /// Verifies: REQ-CRYPTO-280. Technique: partition. Oracle: approved.
        ///
        /// A record an earlier tree wrote -- the vault's master key, sealed
        /// before the record moved here -- is read, written back byte for
        /// byte and opened with the key its passphrase gives through the
        /// vault's label, and with no other.
        #[test]
        fn a_record_written_before_the_move_reads_writes_and_opens_as_it_did() {
            let record = SealedKey::read(KNOWN).expect("it reads");
            assert_eq!(record.written(), KNOWN);
            assert_eq!(record.header().cost(), Cost::FLOOR);
            let unlock = record
                .header()
                .derive(&phrase("the passphrase of a vault written before the move"))
                .expect("derived");
            let mut derived = Ok(());
            let wrapping = SecretBox::init_with_mut(|into: &mut [u8; KEY]| {
                derived = derive::subkey(unlock.expose_secret(), b"atomos vault wrapping", into);
            });
            derived.expect("the wrapping key");
            record.open(&wrapping).expect("it opens");
            assert_eq!(record.open(&unlock).map(|_| ()), Err(seal::Shut));
        }

        /// Verifies: REQ-CRYPTO-280. Technique: partition. Oracle: specification.
        ///
        /// A header is the PHC string of its cost and salt, and reads back
        /// to them.
        #[test]
        fn a_header_is_the_phc_string_of_its_cost_and_salt() {
            let header = Header::salted(Cost::FLOOR, &[7; SALT]).expect("a salt");
            assert_eq!(
                header.to_string(),
                "$argon2id$v=19$m=65536,t=3,p=4$BwcHBwcHBwcHBwcHBwcHBw"
            );
            assert_eq!(Header::read(&header.to_string()), Ok(header));
            let fresh = Header::fresh(Cost::DEFAULT).expect("randomness");
            assert_eq!(fresh.cost(), Cost::DEFAULT);
            assert_ne!(
                fresh,
                Header::fresh(Cost::DEFAULT).expect("randomness"),
                "a salt of its own"
            );
        }

        /// Verifies: REQ-CRYPTO-280. Technique: partition, syntax. Oracle: specification.
        ///
        /// Every text that is no header as one is written is refused,
        /// saying what is wrong with it: each part of the grammar left out,
        /// mistaken or doubled, and each number written in another way.
        #[test]
        fn a_text_that_is_no_header_as_one_is_written_is_refused_saying_why() {
            let salt = "AAAAAAAAAAAAAAAAAAAAAA";
            for (text, said) in [
                (format!("$argon2i$v=19$m=65536,t=3,p=4${salt}"), "argon2id"),
                (String::new(), "argon2id"),
                (format!("argon2id$v=19$m=65536,t=3,p=4${salt}"), "argon2id"),
                (
                    format!("$argon2id$v=16$m=65536,t=3,p=4${salt}"),
                    "version 19",
                ),
                ("$argon2id$v=19".to_owned(), "no parameters"),
                ("$argon2id$v=19$m=65536,t=3,p=4".to_owned(), "no salt"),
                (
                    format!("$argon2id$v=19$m=65536,t=3,p=4${salt}$AAAA"),
                    "after its salt",
                ),
                (
                    format!("$argon2id$v=19$m=65536,t=3,q=4${salt}"),
                    "does not know",
                ),
                (
                    format!("$argon2id$v=19$t=3,m=65536,p=4${salt}"),
                    "out of its place",
                ),
                (
                    format!("$argon2id$v=19$m=65536,t=3${salt}"),
                    "leaves out one",
                ),
                (
                    format!("$argon2id$v=19$m=65536,t=3,p=4,p=4${salt}"),
                    "after m, t and p",
                ),
                (format!("$argon2id$v=19$m,t=3,p=4${salt}"), "no value"),
                (
                    format!("$argon2id$v=19$m=lots,t=3,p=4${salt}"),
                    "not a number",
                ),
                (
                    format!("$argon2id$v=19$m=-1,t=3,p=4${salt}"),
                    "not a number",
                ),
                (
                    format!("$argon2id$v=19$m=065536,t=3,p=4${salt}"),
                    "leading nought",
                ),
                (format!("$argon2id$v=19$m=+65536,t=3,p=4${salt}"), "a sign"),
                (
                    "$argon2id$v=19$m=65536,t=3,p=4$not base64!".to_owned(),
                    "not base64",
                ),
                (
                    format!("$argon2id$v=19$m=65536,t=3,p=4${salt}=="),
                    "not base64",
                ),
                (
                    "$argon2id$v=19$m=65536,t=3,p=4$AAAA".to_owned(),
                    "shorter than a salt",
                ),
            ] {
                let refused = Header::read(&text).expect_err("no header");
                assert!(refused.what.contains(said), "{text:?}: {}", refused.what);
            }
        }

        /// Verifies: REQ-CRYPTO-280. Technique: exhaustive. Oracle: reference
        /// -- the one base64 writer's own text.
        ///
        /// The length the bounds are reckoned with is the length unpadded
        /// base64 writes, for every length up to the longest salt's and
        /// the sealed key's.
        #[test]
        fn the_bounds_reckon_the_length_base64_writes() {
            for bytes in 0..=LONGEST_SALT.max(SealedKey::SEALED) {
                assert_eq!(
                    super::super::unpadded(bytes),
                    crate::base64::encode_unpadded(&vec![0; bytes]).len(),
                    "{bytes}"
                );
            }
        }

        /// Verifies: REQ-CRYPTO-280. Technique: boundary. Oracle: specification.
        ///
        /// A salt of [`SALT`] to [`LONGEST_SALT`] bytes is a header's, one
        /// byte shorter or longer none; the longest header reads, and a byte
        /// past [`Header::LARGEST`] is refused before it is parsed.
        #[test]
        fn a_salt_and_a_header_are_held_to_their_bounds() {
            for length in [SALT, LONGEST_SALT] {
                let header = Header::salted(Cost::FLOOR, &vec![1; length]).expect("a salt");
                assert_eq!(Header::read(&header.to_string()), Ok(header));
            }
            for (length, said) in [
                (SALT - 1, "the salt is shorter than a salt"),
                (LONGEST_SALT + 1, "the salt is longer than 64 bytes"),
            ] {
                assert_eq!(
                    Header::salted(Cost::FLOOR, &vec![1; length]),
                    Err(Unread {
                        what: said.to_owned()
                    })
                );
            }
            let widest =
                Header::salted(Cost::new(u32::MAX, u32::MAX, u32::MAX), &[1; LONGEST_SALT])
                    .expect("a salt");
            assert_eq!(widest.to_string().len(), Header::LARGEST);
            assert_eq!(Header::read(&widest.to_string()), Ok(widest.clone()));
            // Read as any cost it states, and derived under none outside the
            // policy's bounds: refused before Argon2id takes its memory.
            assert!(
                matches!(
                    widest.derive(&phrase("password")),
                    Err(super::super::Error::Excessive { .. })
                ),
                "a record's cost above the ceiling is derived under"
            );
            let past = format!("{widest}A");
            assert_eq!(
                Header::read(&past).expect_err("too long").what,
                format!("the header is longer than {} bytes", Header::LARGEST)
            );
        }

        /// Verifies: REQ-CRYPTO-280. Technique: partition. Oracle: relation.
        ///
        /// A sealed key opens with the key it was sealed under, after the
        /// header it was sealed after, to the key sealed; under another key,
        /// or after another header -- a cheaper cost written in its place --
        /// it opens to nothing.
        #[test]
        fn a_sealed_key_opens_with_its_key_after_its_header_alone() {
            let header = Header::salted(Cost::DEFAULT, &[7; SALT]).expect("a salt");
            let record = SealedKey::seal(header, &key(1), &key(2)).expect("sealed");
            assert_eq!(
                record.open(&key(1)).expect("it opens").expose_secret(),
                &[2; KEY]
            );
            assert_eq!(record.open(&key(3)).map(|_| ()), Err(seal::Shut));
            let cheaper = record.written().replacen("m=131072", "m=65536", 1);
            let rewritten = SealedKey::read(&cheaper).expect("it reads");
            assert_eq!(rewritten.open(&key(1)).map(|_| ()), Err(seal::Shut));
            // Printed, its header and its length, never its bytes.
            assert_eq!(
                format!("{record:?}"),
                "SealedKey($argon2id$v=19$m=131072,t=3,p=4$BwcHBwcHBwcHBwcHBwcHBw, 60 bytes)"
            );
        }

        /// Verifies: REQ-CRYPTO-280. Technique: partition, boundary. Oracle: specification.
        ///
        /// A record that is not two lines -- a header's and a sealed key's
        /// of [`SealedKey::SEALED`] bytes -- and nothing after them is
        /// refused, saying what is wrong, before any key is derived.
        #[test]
        fn a_record_that_is_not_its_two_lines_is_refused_saying_why() {
            let header = "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA";
            let sealed = |length: usize| unpadded(&vec![0; length]);
            let whole = sealed(SealedKey::SEALED);
            for (text, said) in [
                (format!("{header}\n"), "no line of a sealed key"),
                (header.to_owned(), "no line of a sealed key"),
                (
                    format!("{header}\n{whole}"),
                    "does not end after its two lines",
                ),
                (
                    format!("{header}\n{whole}\n\n"),
                    "does not end after its two lines",
                ),
                (
                    format!("{header}\n{whole}\nmore\n"),
                    "does not end after its two lines",
                ),
                (format!("{header}\nnot base64!\n"), "not base64"),
                (
                    format!("{header}\n{}\n", sealed(SealedKey::SEALED - 1)),
                    "sealed in 59 bytes, where one is sealed in 60",
                ),
                (
                    format!("{header}\n{}\n", sealed(SealedKey::SEALED + 1)),
                    "sealed in 61 bytes, where one is sealed in 60",
                ),
                (format!("nothing\n{whole}\n"), "argon2id"),
                (
                    "A".repeat(SealedKey::LARGEST + 1),
                    "the record is longer than",
                ),
            ] {
                let refused = SealedKey::read(&text).expect_err("no record");
                assert!(refused.what.contains(said), "{text:?}: {}", refused.what);
            }
            assert!(SealedKey::read(&format!("{header}\n{whole}\n")).is_ok());
        }

        /// `bytes` in base64 without its padding, as the record writes them.
        fn unpadded(bytes: &[u8]) -> String {
            crate::base64::encode_unpadded(bytes)
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Verifies: REQ-CRYPTO-280. Technique: property. Oracle: relation.
            ///
            /// Any cost, salt and key: the record written reads back as
            /// itself, at most [`SealedKey::LARGEST`] bytes long.
            #[test]
            fn what_is_written_is_what_is_read(
                memory in any::<u32>(),
                passes in any::<u32>(),
                lanes in any::<u32>(),
                salt in proptest::collection::vec(any::<u8>(), SALT..=LONGEST_SALT),
                sealed in any::<u8>(),
            ) {
                let header = Header::salted(Cost::new(memory, passes, lanes), &salt)
                    .expect("a salt");
                let record = SealedKey::seal(header, &key(sealed), &key(sealed ^ 1))
                    .expect("sealed");
                let written = record.written();
                prop_assert!(written.len() <= SealedKey::LARGEST);
                prop_assert_eq!(SealedKey::read(&written), Ok(record));
            }

            /// Verifies: REQ-CRYPTO-280. Technique: property. Oracle: invariant.
            ///
            /// Any text near a record's shape is read or refused, and a text
            /// read is the one way of writing what it says.
            #[test]
            fn any_text_is_read_as_it_is_written_or_refused(
                header in "\\$argon2id\\$v=19\\$m=[0-9+]{1,7},t=[0-9]{1,2},p=[0-9]{1,2}\\$[A-Za-z0-9+/=]{0,30}",
                sealed in "[A-Za-z0-9+/=]{0,90}",
                end in prop_oneof![Just(String::new()), Just("\n".to_owned()), ".{0,4}"],
            ) {
                let text = format!("{header}\n{sealed}{end}");
                if let Ok(record) = SealedKey::read(&text) {
                    prop_assert_eq!(record.written(), text);
                }
            }
        }
    }
}

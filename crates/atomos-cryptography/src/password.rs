// SPDX-License-Identifier: Apache-2.0

//! A key from a passphrase: Argon2id, the one password derivation atomos
//! has (RFC 9106, [decision 0001](../../../docs/decisions/0001-argon2-parameters.md)),
//! with the floor it refuses to go below, the cost a key is made with
//! today, and the ceiling a cost read from a file may ask for.
//!
//! Moved here from the vault (decision 0074), byte for byte: a passphrase
//! gives the key it gave.

use std::sync::OnceLock;

use atomos_openssl::thread;
use atomos_secret::{KEY, Key, SecretBox};

use crate::policy;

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

/// Why no key was derived.
#[derive(Debug, thiserror::Error)]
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
        #![proptest_config(atomos_testkit::properties::with_cases(
            16,
            "each case derives twice at the floor's cost, 64 MiB and a tenth of a second of \
             four processors: fewer cases than the tier's, as the key's sameness depends on no \
             input -- RFC 9106 fills each lane alone -- and the binding's own property draws \
             the lanes widely"
        ))]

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
            hex::encode(key.expose_secret()),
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
}

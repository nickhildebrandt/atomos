// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A server's cookies (RFC 8915 section 6, its recommended format) and the
//! master keys they are sealed under.
//!
//! A cookie is the key exchange's session, kept by the client for the
//! server: the algorithm agreed and the two keys, sealed so that only the
//! server opens it again --
//!
//! ```text
//! key id (u32, big-endian) || nonce (16 bytes)
//!     || AES-SIV-CMAC-512(master key[key id], nonce,
//!            associated data = key id,
//!            plaintext = algorithm id (u16) || 0 (u16) || C2S key || S2C key)
//! ```
//!
//! The two bytes of nought after the algorithm make every cookie a whole
//! number of four-byte words -- 104 bytes of AES-SIV-CMAC-256's session,
//! 168 of -512's -- as an extension field carries it (RFC 7822 pads each
//! field to four bytes), so that the cookie a client hands back, padding
//! and all, is the cookie it was handed.
//!
//! The master keys ([`KeySet`]) are 64 bytes of the private randomness each,
//! in memory alone: a restart costs every client one key exchange, which
//! RFC 8915 allows, and no key ever lies on a disk. A new one is made every
//! [`ROTATED_EVERY`] on a server, and the [`KEPT`] newest are kept -- a
//! cookie opens for a week after the key it was sealed under was replaced;
//! one older is
//! answered with NTS's negative acknowledgement, and its client agrees keys
//! again. Key ids count up from a random start, so that the ids of a
//! restarted server, or of the other member of a router pair, which keeps a
//! set of its own, are not the ids of this one's.
//!
//! The rotation is timed on the monotonic clock the caller hands in: a step
//! of the wall clock neither forgets a key early nor keeps one late.
//!
//! Behind the feature `harness`, which the crate's manifest names
//! `fuzzing-only` and no build of the main workspace turns on (C-CRYPTO-3,
//! the `deps` stage's), the fuzz targets' alone: a set whose master key,
//! key id and every cookie's nonce are fixed (`KeySet::seeded`), so that
//! a target past the cookie seals the same bytes in every process, and a
//! crash it saves replays by hand from its input alone (archreview-r124
//! R124-6). A server's set is never it: its key would be in every copy of
//! the program.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use atomos_cryptography::nts::{self, Algorithm, Key};
use atomos_cryptography::random;

use crate::key_exchange::Direction;

/// How often a new master key is made: a day.
pub const ROTATED_EVERY: Duration = Duration::from_hours(24);

/// How many master keys are kept: the newest, and the seven before it -- a
/// cookie opens for a week after its key was replaced.
pub const KEPT: usize = 8;

/// The algorithm the master keys seal under: AES-SIV-CMAC-512, RFC 8915
/// section 6's.
const MASTER: Algorithm = Algorithm::SivCmac512;

/// How long a cookie's key id is, in bytes.
const KEY_ID: usize = 4;

/// How long a cookie's nonce is: RFC 8915 section 6's 16 bytes.
const NONCE: usize = 16;

/// How long the algorithm's identifier is in a cookie's plaintext, with
/// the two bytes of nought after it.
const ALGORITHM: usize = 4;

/// The master key of the fuzz targets' set ([`KeySet::seeded`]): bytes
/// every copy of the fuzz targets holds, and so no server's.
#[cfg(feature = "harness")]
const SEEDED: [u8; MASTER.key_length()] = [0x5e; MASTER.key_length()];

/// The key id of the fuzz targets' set's master key.
#[cfg(feature = "harness")]
const SEEDED_ID: u32 = 0x5eed_0001;

/// The nonce of every cookie the fuzz targets' set seals.
#[cfg(feature = "harness")]
const SEEDED_NONCE: [u8; NONCE] = [0x5e; NONCE];

/// How long every cookie of a session of `algorithm` is, as
/// [`KeySet::seal`] seals it: the key id, the nonce, the tag, and the
/// algorithm's identifier and the two keys sealed -- so that a server knows
/// how many its answer has room for before it seals one.
#[must_use]
pub const fn length(algorithm: Algorithm) -> usize {
    KEY_ID + NONCE + nts::TAG + ALGORITHM + 2 * algorithm.key_length()
}

atomos_error::error! {
    /// Why no master key or no cookie was made.
    #[derive(Debug)]
    pub enum Error {
        /// The cipher refused, or the machine produced no randomness for a
        /// master key.
        #[error("no master key of the cookies could be made, or no cookie sealed")]
        Sealed(#[source] nts::Error),
        /// The machine produced no randomness for a nonce or a key id.
        #[error("the machine produced no randomness for a cookie")]
        Unrandom(#[source] random::Unavailable),
    }
}

atomos_error::error! {
    /// Why a cookie did not open: each answered with NTS's negative
    /// acknowledgement, and said apart only for the journal.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unopened {
        /// Too short to be a cookie of this server's.
        #[error("a cookie too short to be one of this server's")]
        Short,
        /// Sealed under a key this server does not hold: forgotten after a
        /// week, made before the server last started, or never its own.
        #[error("a cookie under the key {key}, which this server does not hold")]
        Forgotten {
            /// The key id the cookie names.
            key: u32,
        },
        /// Its seal did not open under the key it names: changed on the way, or
        /// made up.
        #[error("a cookie whose seal did not open")]
        Tampered,
        /// It opened, and holds no session: no algorithm of NTS's, or keys of
        /// another length -- which no cookie this server sealed holds.
        #[error("a cookie that holds no session")]
        Sessionless,
    }
}

/// The session a cookie holds: the algorithm the key exchange agreed, and
/// its two keys (RFC 8915 section 5.1), kept in a box that wipes them.
pub struct SessionKeys {
    /// The algorithm.
    algorithm: Algorithm,
    /// The client-to-server key, then the server-to-client key, each of
    /// the algorithm's length.
    keys: atomos_secret::Bytes,
}

impl std::fmt::Debug for SessionKeys {
    /// Its algorithm, and nothing of the keys.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SessionKeys")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

impl SessionKeys {
    /// The session of `algorithm` whose keys `draw` writes, each into the
    /// place kept for it -- C2S, then S2C -- as the key exchange's TLS
    /// exports them (RFC 8915 section 5.1): each the algorithm's length by
    /// construction, and never copied out of the box that wipes it.
    ///
    /// # Errors
    ///
    /// The first error of `draw`.
    pub fn drawn<E>(
        algorithm: Algorithm,
        mut draw: impl FnMut(Direction, &mut [u8]) -> Result<(), E>,
    ) -> Result<Self, E> {
        let length = algorithm.key_length();
        let mut keys = atomos_secret::Bytes::from(vec![0_u8; 2 * length].into_boxed_slice());
        let (client_to_server, server_to_client) = keys.expose_secret_mut().split_at_mut(length);
        draw(Direction::ClientToServer, client_to_server)?;
        draw(Direction::ServerToClient, server_to_client)?;
        Ok(Self { algorithm, keys })
    }

    /// The algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The key the client seals its requests with, C2S.
    ///
    /// # Errors
    ///
    /// None in practice: the key is the algorithm's length by construction.
    pub fn client_to_server(&self) -> Result<Key, nts::Error> {
        self.key(0)
    }

    /// The key the server seals its answers with, S2C.
    ///
    /// # Errors
    ///
    /// As [`SessionKeys::client_to_server`].
    pub fn server_to_client(&self) -> Result<Key, nts::Error> {
        self.key(1)
    }

    /// The `place`th key.
    fn key(&self, place: usize) -> Result<Key, nts::Error> {
        let length = self.algorithm.key_length();
        Key::new(
            self.algorithm,
            atomos_secret::bytes(&self.keys.expose_secret()[place * length..(place + 1) * length]),
        )
    }

    /// The session as a cookie's plaintext holds it: the algorithm's
    /// identifier, then the keys.
    fn plaintext(&self) -> atomos_secret::Bytes {
        let keys = self.keys.expose_secret();
        let mut plaintext =
            atomos_secret::Bytes::from(vec![0_u8; ALGORITHM + keys.len()].into_boxed_slice());
        let written = plaintext.expose_secret_mut();
        written[..2].copy_from_slice(&self.algorithm.identifier().to_be_bytes());
        written[ALGORITHM..].copy_from_slice(keys);
        plaintext
    }

    /// The session a cookie's `plaintext` holds.
    fn of(plaintext: &[u8]) -> Result<Self, Unopened> {
        let ([high, low, 0, 0], keys) = plaintext
            .split_first_chunk::<ALGORITHM>()
            .ok_or(Unopened::Sessionless)?
        else {
            return Err(Unopened::Sessionless);
        };
        let algorithm =
            Algorithm::of(u16::from_be_bytes([*high, *low])).ok_or(Unopened::Sessionless)?;
        if keys.len() != 2 * algorithm.key_length() {
            return Err(Unopened::Sessionless);
        }
        Ok(Self {
            algorithm,
            keys: atomos_secret::bytes(keys),
        })
    }
}

/// The master keys, each with its id, and when the newest was made.
pub struct KeySet {
    /// The key cookies are sealed under.
    newest: (u32, Key),
    /// The keys before it, the newest first: one fewer than [`KEPT`] at
    /// most.
    older: VecDeque<(u32, Key)>,
    /// When the newest was made.
    made: Instant,
    /// How long after the newest was made the next is: [`ROTATED_EVERY`]
    /// on a server.
    every: Duration,
    /// The nonce every cookie is sealed with, in the fuzz targets' set
    /// alone ([`KeySet::seeded`]); none, each drawn at random, in every
    /// other.
    #[cfg(feature = "harness")]
    nonce: Option<[u8; NONCE]>,
}

impl std::fmt::Debug for KeySet {
    /// The ids of its keys, and nothing of the keys.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("KeySet")
            .field("newest", &self.newest.0)
            .field(
                "older",
                &self.older.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

/// What a rotation did: the key made, and the key forgotten, where one was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rotated {
    /// The id of the key cookies are sealed under from now on.
    pub made: u32,
    /// The id of the key forgotten, whose cookies no longer open.
    pub forgotten: Option<u32>,
}

impl KeySet {
    /// A set of one master key, made `now`, its id drawn at random, a new
    /// one made `every` so long -- [`ROTATED_EVERY`] on a server, less in a
    /// test that watches the keys turn over.
    ///
    /// # Errors
    ///
    /// [`Error::Unrandom`] or [`Error::Sealed`] where the machine produced
    /// no randomness.
    pub fn new(now: Instant, every: Duration) -> Result<Self, Error> {
        let first = random::public_array::<KEY_ID>().map_err(Error::Unrandom)?;
        let key = Key::generated(MASTER).map_err(Error::Sealed)?;
        Ok(Self {
            newest: (u32::from_be_bytes(first), key),
            older: VecDeque::new(),
            made: now,
            every,
            #[cfg(feature = "harness")]
            nonce: None,
        })
    }

    /// The fuzz targets' set: one master key of fixed bytes, its id fixed,
    /// made `now`, a new one made `every` so long, and every cookie sealed
    /// with one fixed nonce -- the same cookie of a session in every
    /// process, so that a crash replays from its input alone. The keys a
    /// rotation makes after it are drawn as a server's are: a fuzz target
    /// rotates none. Behind the feature `harness`, which no build of the
    /// main workspace turns on (C-CRYPTO-3).
    ///
    /// # Errors
    ///
    /// [`Error::Sealed`] where the cipher refused the key: none in
    /// practice, the key being the algorithm's length.
    #[cfg(feature = "harness")]
    pub fn seeded(now: Instant, every: Duration) -> Result<Self, Error> {
        let key = Key::new(MASTER, atomos_secret::bytes(&SEEDED)).map_err(Error::Sealed)?;
        Ok(Self {
            newest: (SEEDED_ID, key),
            older: VecDeque::new(),
            made: now,
            every,
            nonce: Some(SEEDED_NONCE),
        })
    }

    /// The id of the key cookies are sealed under now.
    #[must_use]
    pub const fn newest(&self) -> u32 {
        self.newest.0
    }

    /// When the next key is due, after the newest was made.
    #[must_use]
    pub fn due(&self) -> Instant {
        self.made + self.every
    }

    /// A new master key where one is due at `now` -- its period after the
    /// newest was made --, the oldest forgotten where [`KEPT`] are held;
    /// none where none is due.
    ///
    /// # Errors
    ///
    /// As [`KeySet::new`]: the set is left as it was, and asked again.
    pub fn rotated(&mut self, now: Instant) -> Result<Option<Rotated>, Error> {
        if now < self.due() {
            return Ok(None);
        }
        self.rotate(now).map(Some)
    }

    /// A new master key, made `now`, its id the next after the newest's.
    fn rotate(&mut self, now: Instant) -> Result<Rotated, Error> {
        let key = Key::generated(MASTER).map_err(Error::Sealed)?;
        let made = self.newest.0.wrapping_add(1);
        let replaced = std::mem::replace(&mut self.newest, (made, key));
        self.older.push_front(replaced);
        let forgotten = (self.older.len() >= KEPT)
            .then(|| self.older.pop_back())
            .flatten()
            .map(|(id, _)| id);
        self.made = now;
        Ok(Rotated { made, forgotten })
    }

    /// The cookie of `session`, sealed under the newest key.
    ///
    /// # Errors
    ///
    /// [`Error::Unrandom`] where the machine produced no randomness for the
    /// nonce, [`Error::Sealed`] where the cipher refused.
    pub fn seal(&self, session: &SessionKeys) -> Result<Vec<u8>, Error> {
        #[cfg(feature = "harness")]
        if let Some(nonce) = self.nonce {
            return self.sealed(session, nonce);
        }
        let nonce = random::public_array::<NONCE>().map_err(Error::Unrandom)?;
        self.sealed(session, nonce)
    }

    /// The cookie of `session`, sealed under the newest key with `nonce`.
    ///
    /// # Errors
    ///
    /// [`Error::Sealed`] where the cipher refused.
    fn sealed(&self, session: &SessionKeys, nonce: [u8; NONCE]) -> Result<Vec<u8>, Error> {
        let (id, key) = &self.newest;
        let id = id.to_be_bytes();
        let sealed = key
            .seal(&nonce, &id, session.plaintext().expose_secret())
            .map_err(Error::Sealed)?;
        let mut cookie = Vec::with_capacity(KEY_ID + NONCE + sealed.len());
        cookie.extend_from_slice(&id);
        cookie.extend_from_slice(&nonce);
        cookie.extend_from_slice(&sealed);
        Ok(cookie)
    }

    /// The session `cookie` holds.
    ///
    /// # Errors
    ///
    /// [`Unopened`]: why not.
    pub fn open(&self, cookie: &[u8]) -> Result<SessionKeys, Unopened> {
        let (id, rest) = cookie
            .split_first_chunk::<KEY_ID>()
            .ok_or(Unopened::Short)?;
        let (nonce, sealed) = rest.split_first_chunk::<NONCE>().ok_or(Unopened::Short)?;
        let wanted = u32::from_be_bytes(*id);
        let (_, key) = std::iter::once(&self.newest)
            .chain(&self.older)
            .find(|(held, _)| *held == wanted)
            .ok_or(Unopened::Forgotten { key: wanted })?;
        let plaintext = key
            .open(nonce, id, sealed)
            .map_err(|_| Unopened::Tampered)?;
        let plaintext = atomos_secret::Bytes::from(plaintext.into_boxed_slice());
        SessionKeys::of(plaintext.expose_secret())
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::time::{Duration, Instant};

    use atomos_cryptography::nts::{Algorithm, Key};
    use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

    use super::{KEPT, KeySet, ROTATED_EVERY, Rotated, SessionKeys, Unopened};
    use crate::key_exchange::Direction;

    /// A session of `algorithm` whose keys are all `client` and all
    /// `server`.
    fn session(algorithm: Algorithm, client: u8, server: u8) -> SessionKeys {
        let Ok(session) = SessionKeys::drawn(algorithm, |direction, key| {
            key.fill(match direction {
                Direction::ClientToServer => client,
                Direction::ServerToClient => server,
            });
            Ok::<(), Infallible>(())
        });
        session
    }

    /// Whether `one` and `other` are the same key: what one seals the other
    /// opens.
    fn same(one: &Key, other: &Key) -> bool {
        let sealed = one.seal(&[1; 16], b"", b"a test").expect("sealed");
        other.open(&[1; 16], b"", &sealed).is_ok()
    }

    /// Verifies: REQ-TIME-60, REQ-TIME-155, REQ-TIME-212. Technique: partition. Oracle: specification.
    #[test]
    fn a_cookie_opens_to_the_session_it_was_sealed_from() {
        let set = KeySet::new(Instant::now(), ROTATED_EVERY).expect("a set");
        for algorithm in [Algorithm::SivCmac256, Algorithm::SivCmac512] {
            let session = session(algorithm, 3, 4);
            let cookie = set.seal(&session).expect("sealed");
            // The key id, the nonce, the tag and the plaintext: RFC 8915
            // section 6's format.
            assert_eq!(cookie.len(), 4 + 16 + 16 + 4 + 2 * algorithm.key_length());
            assert_eq!(super::length(algorithm), cookie.len());
            assert!(cookie.len().is_multiple_of(4));
            assert_eq!(cookie[..4], set.newest().to_be_bytes());
            let opened = set.open(&cookie).expect("opened");
            assert_eq!(opened.algorithm(), algorithm);
            let ours = (
                session.client_to_server().expect("a key"),
                session.server_to_client().expect("a key"),
            );
            let theirs = (
                opened.client_to_server().expect("a key"),
                opened.server_to_client().expect("a key"),
            );
            assert!(same(&ours.0, &theirs.0) && same(&ours.1, &theirs.1));
            assert!(!same(&ours.0, &theirs.1));
            // Two cookies of one session differ: each has its own nonce,
            // so that a client's requests cannot be linked by them (RFC
            // 8915 section 6).
            assert_ne!(set.seal(&session).expect("sealed"), cookie);
        }
        assert_eq!(
            format!("{:?}", session(Algorithm::SivCmac256, 1, 2)),
            "SessionKeys { algorithm: SivCmac256, .. }"
        );
    }

    /// Verifies: REQ-TIME-150. Technique: partition. Oracle: specification.
    #[test]
    fn a_session_is_drawn_c2s_first_each_key_its_algorithm_s_length() {
        for algorithm in [Algorithm::SivCmac256, Algorithm::SivCmac512] {
            let mut asked = Vec::new();
            let drawn = SessionKeys::drawn(algorithm, |direction, key| {
                asked.push((direction, key.len()));
                Ok::<(), Infallible>(())
            });
            assert!(drawn.is_ok());
            let length = algorithm.key_length();
            assert_eq!(
                asked,
                [
                    (Direction::ClientToServer, length),
                    (Direction::ServerToClient, length)
                ]
            );
        }
    }

    /// Verifies: REQ-TIME-156. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_session_is_none_where_either_key_could_not_be_drawn() {
        for failing in [Direction::ClientToServer, Direction::ServerToClient] {
            let drawn = SessionKeys::drawn(Algorithm::SivCmac256, |direction, _| {
                if direction == failing {
                    Err(direction)
                } else {
                    Ok(())
                }
            });
            assert_eq!(drawn.map(drop), Err(failing));
        }
    }

    /// Verifies: REQ-TIME-60, REQ-TIME-154, REQ-TIME-153. Technique: state-transition, boundary. Oracle: specification.
    #[test]
    fn a_cookie_opens_for_seven_rotations_and_not_the_eighth() {
        let start = Instant::now();
        let mut set = KeySet::new(start, ROTATED_EVERY).expect("a set");
        let first = set.newest();
        let cookie = set
            .seal(&session(Algorithm::SivCmac256, 1, 2))
            .expect("sealed");
        // Not due before a day has passed.
        assert_eq!(set.rotated(start + ROTATED_EVERY / 2).expect("asked"), None);
        let mut now = start;
        for rotation in 1..KEPT {
            now += ROTATED_EVERY;
            assert_eq!(set.due(), now);
            let rotated = set.rotated(now).expect("rotated").expect("due");
            let made = first.wrapping_add(u32::try_from(rotation).expect("small"));
            assert_eq!(
                rotated,
                Rotated {
                    made,
                    forgotten: None
                }
            );
            assert_eq!(set.newest(), made);
            assert!(set.open(&cookie).is_ok(), "rotation {rotation}");
        }
        now += ROTATED_EVERY + Duration::from_secs(1);
        let rotated = set.rotated(now).expect("rotated").expect("due");
        assert_eq!(rotated.forgotten, Some(first));
        assert_eq!(
            set.open(&cookie).map(|_| ()),
            Err(Unopened::Forgotten { key: first })
        );
        // A cookie sealed now opens.
        let fresh = set
            .seal(&session(Algorithm::SivCmac512, 5, 6))
            .expect("sealed");
        assert!(set.open(&fresh).is_ok());
        assert_eq!(set.older.len(), KEPT - 1);
        assert!(format!("{set:?}").starts_with("KeySet { newest: "));
    }

    /// Verifies: REQ-TIME-61, REQ-TIME-108. Technique: partition. Oracle: specification.
    #[test]
    fn a_tampered_cookie_another_server_s_and_a_short_one_are_refused() {
        let set = KeySet::new(Instant::now(), ROTATED_EVERY).expect("a set");
        let cookie = set
            .seal(&session(Algorithm::SivCmac256, 1, 2))
            .expect("sealed");
        for at in [4, 4 + 16, cookie.len() - 1] {
            let mut changed = cookie.clone();
            changed[at] ^= 1;
            assert_eq!(
                set.open(&changed).map(|_| ()),
                Err(Unopened::Tampered),
                "{at}"
            );
        }
        // Another server's set, with the same id by construction, opens
        // nothing of this one's.
        let mut other = KeySet::new(Instant::now(), ROTATED_EVERY).expect("a set");
        other.newest.0 = set.newest();
        assert_eq!(other.open(&cookie).map(|_| ()), Err(Unopened::Tampered));
        for short in [&cookie[..3], &cookie[..19]] {
            assert_eq!(set.open(short).map(|_| ()), Err(Unopened::Short));
        }
        for refusal in [
            Unopened::Short,
            Unopened::Forgotten { key: 7 },
            Unopened::Tampered,
            Unopened::Sessionless,
        ] {
            assert!(refusal.to_string().starts_with("a cookie"), "{refusal}");
        }
    }

    /// Verifies: REQ-TIME-61. Technique: syntax. Oracle: specification.
    #[test]
    fn a_seal_that_holds_no_session_opens_to_none() {
        // Sealed as a cookie is, under the set's own key, around plaintext
        // no cookie of the server's holds.
        let set = KeySet::new(Instant::now(), ROTATED_EVERY).expect("a set");
        let (id, key) = &set.newest;
        for plaintext in [
            &[0_u8][..],
            &[0, 99, 0, 0, 1, 2][..],
            &[0, 15, 0, 0, 1, 2][..],
            &[0, 15, 0, 1][..],
        ] {
            let nonce = [7_u8; 16];
            let mut cookie = id.to_be_bytes().to_vec();
            cookie.extend_from_slice(&nonce);
            cookie.extend(
                key.seal(&nonce, &id.to_be_bytes(), plaintext)
                    .expect("sealed"),
            );
            assert_eq!(set.open(&cookie).map(|_| ()), Err(Unopened::Sessionless));
        }
    }

    /// Verifies: REQ-TIME-263. Technique: scenario. Oracle: specification
    /// (archreview-r124 R124-6: a crash past the cookie replays by hand from
    /// its input alone).
    #[cfg(feature = "harness")]
    #[test]
    fn the_fuzz_targets_set_seals_one_cookie_of_a_session_of_its_fixed_values() {
        let made = Instant::now();
        let one = KeySet::seeded(made, ROTATED_EVERY).expect("a set");
        // A second set, made apart: of the same values, none drawn.
        let other = KeySet::seeded(made, ROTATED_EVERY).expect("a set");
        assert_eq!(one.newest(), super::SEEDED_ID);
        assert_eq!(other.newest(), super::SEEDED_ID);
        assert_eq!(one.due(), made + ROTATED_EVERY);
        let session = session(Algorithm::SivCmac256, 1, 2);
        let cookie = one.seal(&session).expect("sealed");
        assert_eq!(cookie.len(), super::length(Algorithm::SivCmac256));
        // The key id, the fixed nonce, and a seal the fixed master key
        // opens: values every process holds, none drawn in this one.
        assert_eq!(cookie[..4], super::SEEDED_ID.to_be_bytes());
        assert_eq!(cookie[4..20], super::SEEDED_NONCE);
        let master =
            Key::new(super::MASTER, atomos_secret::bytes(&super::SEEDED)).expect("the key");
        assert!(
            master
                .open(&cookie[4..20], &cookie[..4], &cookie[20..])
                .is_ok()
        );
        assert_eq!(one.seal(&session).expect("sealed"), cookie);
        assert_eq!(other.seal(&session).expect("sealed"), cookie);
        let opened = other.open(&cookie).expect("opened");
        assert_eq!(opened.keys.expose_secret(), session.keys.expose_secret());
        // A server's set, under the same id, opens none of its cookies,
        // and seals with nonces of its own still.
        let mut server = KeySet::new(made, ROTATED_EVERY).expect("a set");
        server.newest.0 = one.newest();
        assert_eq!(server.open(&cookie).map(|_| ()), Err(Unopened::Tampered));
        assert_ne!(
            server.seal(&session).expect("sealed"),
            server.seal(&session).expect("sealed")
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TIME-61. Technique: property. Oracle: invariant.
        #[test]
        fn any_bytes_open_to_nothing_but_a_session_of_the_server_s(
            bytes in proptest::collection::vec(any::<u8>(), 0..200),
        ) {
            let set = KeySet::new(Instant::now(), ROTATED_EVERY).expect("a set");
            prop_assert!(set.open(&bytes).is_err());
        }

        /// Verifies: REQ-TIME-60. Technique: property. Oracle: relation.
        #[test]
        fn every_session_reads_back_from_its_cookie(client: [u8; 32], server: [u8; 32]) {
            let set = KeySet::new(Instant::now(), ROTATED_EVERY).expect("a set");
            let Ok(session) = SessionKeys::drawn(Algorithm::SivCmac256, |direction, key| {
                key.copy_from_slice(match direction {
                    Direction::ClientToServer => &client,
                    Direction::ServerToClient => &server,
                });
                Ok::<(), Infallible>(())
            });
            let opened = set.open(&set.seal(&session).expect("sealed")).expect("opened");
            prop_assert_eq!(opened.keys.expose_secret(), session.keys.expose_secret());
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The service's state, without a socket or a clock of its own: the
//! sessions applications watch through the portal, who watches the uses,
//! the lookups made and their answers -- and, at each [`Service::step`],
//! what is to be sent and asked. The program runs it; the tests drive it
//! through every rule. Its moments are the boot clock's, which counts the
//! time a machine sleeps: an hour's hold is an hour of the world's.
//!
//! **What is refused.** Where the settings name no lookup service,
//! nothing can ever measure where the machine is -- where the project says
//! it stands is no measurement (decision 0201's amendment) -- and a session
//! is refused as it is asked for ([`Unwatched::NoSource`]), never held to
//! wait for a position that cannot come.
//!
//! **What each session is given.** [`crate::ranking::next`] chooses the
//! source; a level of a city or a country is coarsened
//! ([`crate::coarsening`]) by the machine's one offset; a fix is sent where
//! none was, or where the position given moved by the session's distance
//! at least and its interval passed. The same position is never sent
//! twice, and a session the interval holds back is stepped again once it
//! has passed ([`Service::wake`]).
//!
//! **What is asked.** One lookup at a time, made where a session's
//! ranking asks for it and none is under way. Its outcome ([`Outcome`]) is
//! kept with the moment it came and the access points around when it was
//! asked ([`Service::answered`]), and decides while it holds
//! ([`crate::ranking::Looked::holds`]): a position, or the service's word
//! that it knows none, for [`crate::ranking::HELD`]; a failure for
//! [`RETRY`], twice as long after each failure in a row, an hour at most --
//! a machine whose network is not up yet is not left without a position
//! for an hour. Nothing is asked while no session runs: a lookup is only
//! ever the consequence of a session's step.
//!
//! **What a fix says.** Its position, and for a position given as exactly
//! as its source says it, that source and its age. A coarsened position
//! says neither.
//!
//! **Each person apart.** A session and a watcher of the uses are a
//! person's, the user the kernel names at the connection's other end
//! ([`atomos_peer`]): each person's watchers are told that person's uses
//! alone, and each person holds at most [`SESSIONS`] sessions and
//! [`WATCHERS`] watchers -- one more is refused ([`Full`]) -- so that no
//! person learns which applications another uses, nor takes another's
//! room. The machine's position, its lookups and its offset are the
//! machine's, the same for everyone.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::access_point::{self, AccessPoint};
use crate::accuracy::{Accuracy, Grant};
use crate::coarsening::{self, Offset};
use crate::interface::Watch;
use crate::lookup::{self, Query};
use crate::position::Position;
use crate::ranking::{self, Ask, HELD, Known, Looked, Source, Step};
use crate::settings::Settings;

/// The most sessions one person holds at once.
pub const SESSIONS: usize = 64;

/// The most watchers of the uses one person holds at once.
pub const WATCHERS: usize = 8;

/// How long the first failure of a lookup holds; each failure in a row
/// after it twice as long, [`HELD`] at most.
pub const RETRY: Duration = Duration::from_secs(60);

/// One more session or watcher than a person holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a person holds {0} at most")]
pub struct Full(pub usize);

/// A session refused as it is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unwatched {
    /// Nothing can ever measure where the machine is: the project chose no
    /// service to look positions up with, and a site's position or a
    /// timezone's is no measurement (decision 0201's amendment). Said at
    /// once, so that the portal tells the application its position is not
    /// available rather than leaving it to wait for one that never comes.
    #[error("nothing measures where the machine is: the project chose no lookup service")]
    NoSource,
    /// One more session than the person holds.
    #[error(transparent)]
    Full(#[from] Full),
}

/// An application using the position, and what it is given.
pub type Use = (String, Grant, Accuracy);

/// What a lookup came to.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Outcome {
    /// The service found this position.
    Found(Position),
    /// The service answered that it knows none.
    Unknown,
    /// No answer: the network, the service or its answer failed.
    Failed,
}

/// What a step asks of the program.
#[derive(Debug, Clone, PartialEq)]
pub enum Out {
    /// Send this session a fix.
    Fix {
        /// The session, by its connection.
        session: u64,
        /// The position it may know.
        position: Position,
        /// Where it came from, and how long ago it was found in whole
        /// seconds: for a position not coarsened alone.
        origin: Option<(Source, u64)>,
    },
    /// Make this lookup, with this request's body.
    Ask(Ask, Vec<u8>),
    /// Tell the watchers of the uses of this person these.
    Uses {
        /// The person, by the user the kernel names.
        person: u32,
        /// What its applications use.
        uses: Vec<Use>,
    },
}

/// A lookup's outcome, when it came, how long it holds, and the access
/// points around when it was asked.
#[derive(Debug, Clone, PartialEq)]
struct Answered {
    found: Option<Position>,
    at: Duration,
    hold: Duration,
    around: Vec<[u8; 6]>,
}

impl Answered {
    /// As the ranking takes it, at `now`, the access points `around` it.
    fn looked(&self, now: Duration, around: &[[u8; 6]]) -> Looked {
        Looked {
            found: self.found,
            age: now.saturating_sub(self.at),
            hold: self.hold,
            apart: access_point::apart(&self.around, around),
        }
    }
}

/// The lookups of one kind: the last outcome, and how many failed in a row
/// up to it.
#[derive(Debug, Clone, PartialEq, Default)]
struct Lookups {
    last: Option<Answered>,
    failed: u32,
}

impl Lookups {
    /// `outcome` taken at `now`, asked among `around`.
    fn take(&mut self, outcome: Outcome, now: Duration, around: Vec<[u8; 6]>) {
        let (found, hold) = match outcome {
            Outcome::Found(position) => (Some(position), HELD),
            Outcome::Unknown => (None, HELD),
            Outcome::Failed => {
                self.failed = self.failed.saturating_add(1);
                let doublings = self.failed - 1;
                let hold = RETRY
                    .checked_mul(1 << doublings.min(16))
                    .map_or(HELD, |hold| hold.min(HELD));
                (None, hold)
            }
        };
        if !matches!(outcome, Outcome::Failed) {
            self.failed = 0;
        }
        self.last = Some(Answered {
            found,
            at: now,
            hold,
            around,
        });
    }
}

/// One session.
#[derive(Debug, Clone, PartialEq)]
struct Session {
    person: u32,
    watch: Watch,
    /// What it was given last, and when.
    given: Option<(Position, Duration)>,
    /// Whether a fix it is owed waits for its interval.
    held: bool,
}

/// The service's state.
#[derive(Debug)]
pub struct Service {
    settings: Settings,
    offset: Offset,
    seen: Vec<AccessPoint>,
    wireless: Lookups,
    address: Lookups,
    /// The lookup under way, and the access points around when it was
    /// asked.
    asking: Option<(Ask, Vec<[u8; 6]>)>,
    sessions: BTreeMap<u64, Session>,
    /// Each watcher of the uses, and its person.
    watchers: BTreeMap<u64, u32>,
    /// What each person's watchers were told last.
    told: BTreeMap<u32, Vec<Use>>,
}

impl Service {
    /// A service told `settings`, with the machine's `offset`.
    #[must_use]
    pub fn new(settings: Settings, offset: Offset) -> Self {
        Self {
            settings,
            offset,
            seen: Vec::new(),
            wireless: Lookups::default(),
            address: Lookups::default(),
            asking: None,
            sessions: BTreeMap::new(),
            watchers: BTreeMap::new(),
            told: BTreeMap::new(),
        }
    }

    /// The machine's offset.
    #[must_use]
    pub fn offset(&self) -> &Offset {
        &self.offset
    }

    /// The offset moved on, as the program moves it each hour.
    pub fn moved(&mut self, offset: Offset) {
        self.offset = offset;
    }

    /// A session of `person` opened on connection `session`.
    ///
    /// # Errors
    ///
    /// [`Unwatched::NoSource`] where the settings name no lookup service,
    /// and [`Unwatched::Full`] where `person` holds [`SESSIONS`].
    pub fn watch(&mut self, session: u64, person: u32, watch: Watch) -> Result<(), Unwatched> {
        if self.settings.lookup.is_none() {
            return Err(Unwatched::NoSource);
        }
        let held = self
            .sessions
            .values()
            .filter(|session| session.person == person)
            .count();
        if held >= SESSIONS {
            return Err(Full(SESSIONS).into());
        }
        self.sessions.insert(
            session,
            Session {
                person,
                watch,
                given: None,
                held: false,
            },
        );
        Ok(())
    }

    /// A watcher of `person`'s uses on connection `watcher`, and the uses
    /// it is told first.
    ///
    /// # Errors
    ///
    /// [`Full`] where `person` holds [`WATCHERS`].
    pub fn listen(&mut self, watcher: u64, person: u32) -> Result<Vec<Use>, Full> {
        let held = self
            .watchers
            .values()
            .filter(|watching| **watching == person)
            .count();
        if held >= WATCHERS {
            return Err(Full(WATCHERS));
        }
        self.watchers.insert(watcher, person);
        Ok(self.uses(person))
    }

    /// Connection `connection` ended: its session, or its watching.
    pub fn ended(&mut self, connection: u64) {
        self.sessions.remove(&connection);
        self.watchers.remove(&connection);
    }

    /// The access points the last scan saw.
    pub fn seen(&mut self, points: Vec<AccessPoint>) {
        self.seen = points;
    }

    /// The lookup `ask` came to `outcome` at `now`, kept with the access
    /// points around when it was asked -- or now, where none was.
    pub fn answered(&mut self, ask: Ask, outcome: Outcome, now: Duration) {
        let around = match self.asking.take() {
            Some((asked, around)) if asked == ask => around,
            _ => self.around(),
        };
        match ask {
            Ask::Wireless => self.wireless.take(outcome, now, around),
            Ask::Address => self.address.take(outcome, now, around),
        }
    }

    /// The addresses of the access points around now, every one a move is
    /// told by ([`access_point::eligible`]).
    fn around(&self) -> Vec<[u8; 6]> {
        access_point::eligible(&self.seen)
            .iter()
            .map(|point| point.bssid)
            .collect()
    }

    /// Who uses the position, of `person`'s applications: each once, at the
    /// most it is given, in the order of their names.
    #[must_use]
    pub fn uses(&self, person: u32) -> Vec<Use> {
        let mut uses: BTreeMap<&str, (Grant, Accuracy)> = BTreeMap::new();
        for session in self
            .sessions
            .values()
            .filter(|session| session.person == person)
        {
            let watch = &session.watch;
            let given = (watch.grant, watch.grant.allows(watch.accuracy));
            // The most of each, apart: an application given a city by one
            // session and granted precise for a country by another is
            // given a city, and holds a precise grant.
            uses.entry(&watch.application)
                .and_modify(|(grant, accuracy)| {
                    *grant = (*grant).max(given.0);
                    *accuracy = (*accuracy).max(given.1);
                })
                .or_insert(given);
        }
        uses.into_iter()
            .map(|(application, (grant, accuracy))| (application.to_owned(), grant, accuracy))
            .collect()
    }

    /// What is to be sent and asked at `now`.
    pub fn step(&mut self, now: Duration) -> Vec<Out> {
        let mut out = self.told_uses();
        let around = self.around();
        let known = Known {
            seen: &self.seen,
            wireless: self
                .wireless
                .last
                .as_ref()
                .map(|answered| answered.looked(now, &around)),
            address: self
                .address
                .last
                .as_ref()
                .map(|answered| answered.looked(now, &around)),
        };
        let mut asked = None;
        for (id, session) in &mut self.sessions {
            // Held only where this step finds its interval in the way.
            session.held = false;
            let watch = &session.watch;
            match ranking::next(watch.grant, watch.accuracy, &known) {
                Step::Give(position, source, age) => {
                    let grid = coarsening::grid(watch.grant.allows(watch.accuracy));
                    let shown = grid.map_or(position, |grid| {
                        coarsening::coarsened(position, grid, &self.offset)
                    });
                    if owed(session, shown, now) {
                        session.given = Some((shown, now));
                        session.held = false;
                        out.push(Out::Fix {
                            session: *id,
                            position: shown,
                            origin: grid.is_none().then_some((source, age.as_secs())),
                        });
                    }
                }
                Step::Ask(ask) => {
                    if self.asking.is_none() && asked.is_none() {
                        asked = Some(ask);
                    }
                }
                Step::Nothing => {}
            }
        }
        if let Some(ask) = asked {
            let body = match ask {
                Ask::Wireless => {
                    lookup::request(Query::Wireless(&access_point::selected(&self.seen)))
                }
                Ask::Address => lookup::request(Query::Address),
            };
            self.asking = Some((ask, around));
            out.push(Out::Ask(ask, body));
        }
        out
    }

    /// Each person's uses that changed since they were told: kept, and to
    /// be told where the person has a watcher.
    fn told_uses(&mut self) -> Vec<Out> {
        let mut persons: Vec<u32> = self
            .sessions
            .values()
            .map(|session| session.person)
            .chain(self.told.keys().copied())
            .collect();
        persons.sort_unstable();
        persons.dedup();
        let mut out = Vec::new();
        for person in persons {
            let uses = self.uses(person);
            if self.told.get(&person).map_or(&[][..], Vec::as_slice) == uses.as_slice() {
                continue;
            }
            if uses.is_empty() {
                self.told.remove(&person);
            } else {
                self.told.insert(person, uses.clone());
            }
            if self.watchers.values().any(|watching| *watching == person) {
                out.push(Out::Uses { person, uses });
            }
        }
        out
    }

    /// How long from `now` until the service is to be stepped again by
    /// itself: a session's interval that holds a fix back, or a lookup's
    /// outcome that stops holding by its age while a session runs; none
    /// where nothing waits -- the service then wakes for nothing. A move of
    /// the access points needs no wake: the scan that says it steps the
    /// service.
    #[must_use]
    pub fn wake(&self, now: Duration) -> Option<Duration> {
        if self.sessions.is_empty() {
            return None;
        }
        let held = self
            .sessions
            .values()
            .filter(|session| session.held)
            .filter_map(|session| {
                let (_, at) = session.given?;
                Some(at + Duration::from_secs(session.watch.interval))
            });
        // A lookup's outcome that ages out yet: what it gave is taken back
        // then. One aged out already wakes nothing more.
        let ageing = [&self.wireless, &self.address]
            .into_iter()
            .filter_map(|lookups| lookups.last.as_ref())
            .map(|answered| answered.at + answered.hold)
            .filter(|at| *at > now);
        held.chain(ageing)
            .map(|at| at.saturating_sub(now))
            .min()
            .map(|left| left.max(Duration::from_millis(1)))
    }
}

/// Whether `session` is owed `shown` at `now`: nothing given yet, or a
/// position moved by its distance at least, once its interval passed --
/// marked held where only the interval stands in the way.
fn owed(session: &mut Session, shown: Position, now: Duration) -> bool {
    let Some((given, at)) = session.given else {
        return true;
    };
    #[expect(
        clippy::cast_precision_loss,
        reason = "a distance bounded by the Earth's half circumference is exact in a double"
    )]
    let distance = session.watch.distance as f64;
    if given == shown || given.distance(&shown) < distance {
        return false;
    }
    let passed = now.saturating_sub(at) >= Duration::from_secs(session.watch.interval);
    session.held = !passed;
    passed
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Full, Out, Outcome, RETRY, SESSIONS, Service, Unwatched, WATCHERS};
    use crate::access_point::AccessPoint;
    use crate::accuracy::{Accuracy, Grant};
    use crate::coarsening::{self, Offset};
    use crate::interface::Watch;
    use crate::position::Position;
    use crate::ranking::{Ask, HELD, Source};
    use crate::settings::{Lookup, Service as Looked, Settings};

    /// The person every test's sessions are of, but where it says.
    const ADA: u32 = 1000;

    fn at(latitude: f64) -> Position {
        Position::new(latitude, 13.0, 50.0).expect("a place")
    }

    /// The settings of a machine whose project chose a lookup service, or
    /// none, as the build will write them (M12.65).
    fn settings(lookup: bool) -> Settings {
        Settings {
            lookup: lookup.then(|| Lookup {
                service: Looked::BeaconDb,
                url: "https://geolocation.example.net/v1/geolocate".to_owned(),
            }),
            callers: Vec::new(),
        }
    }

    fn watch(application: &str, grant: Grant, accuracy: Accuracy, interval: u64) -> Watch {
        Watch {
            application: application.to_owned(),
            grant,
            accuracy,
            distance: 0,
            interval,
        }
    }

    /// Three access points, the last octets of their addresses `lasts`.
    fn points(lasts: [u8; 3]) -> Vec<AccessPoint> {
        lasts
            .into_iter()
            .map(|last| AccessPoint {
                bssid: [0x00, 0x1a, 0x2b, 0x3c, 0x4d, last],
                ssid: b"office".to_vec(),
                signal: -60,
                age: Duration::ZERO,
                hotspot: false,
            })
            .collect()
    }

    #[test]
    fn a_precise_session_is_given_a_position_once() {
        let mut service = Service::new(settings(true), Offset::drawn(0, [1; 16]));
        let now = Duration::from_secs(10);
        service.answered(Ask::Address, Outcome::Found(at(52.0)), now);
        service
            .watch(1, ADA, watch("maps", Grant::Precise, Accuracy::Exact, 0))
            .expect("a session");
        assert_eq!(
            service.step(now),
            [Out::Fix {
                session: 1,
                position: at(52.0),
                origin: Some((Source::Address, 0)),
            }]
        );
        // The same position is not sent again.
        assert_eq!(service.step(now + Duration::from_secs(5)), []);
        assert_eq!(service.wake(now), Some(HELD));
    }

    #[test]
    fn a_machine_whose_project_chose_no_lookup_refuses_every_session_at_once() {
        // The settings the build will write (M12.65) for a machine whose
        // project writes its site's position and rooms and chose
        // `location.lookup: none`: no service, and nothing of the site,
        // which the settings have no line for (decision 0201's amendment). Access points
        // are seen; nothing can measure where the machine is, so every
        // session is refused as it is asked for -- held, it would wait for
        // ever -- and is no use of the position.
        let mut service = Service::new(settings(false), Offset::drawn(0, [1; 16]));
        service.seen(points([1, 2, 3]));
        assert_eq!(service.listen(9, ADA), Ok(Vec::new()));
        let mut id = 0;
        for grant in [Grant::Approximate, Grant::Precise] {
            for asked in Accuracy::ALL {
                id += 1;
                assert_eq!(
                    service.watch(id, ADA, watch("maps", grant, asked, 0)),
                    Err(Unwatched::NoSource)
                );
            }
        }
        assert_eq!(service.uses(ADA), Vec::new());
        for now in [Duration::ZERO, HELD, HELD * 24] {
            assert_eq!(service.step(now), []);
            assert_eq!(service.wake(now), None);
        }
        assert_eq!(
            Unwatched::NoSource.to_string(),
            "nothing measures where the machine is: the project chose no lookup service"
        );
        assert_eq!(
            Unwatched::from(Full(SESSIONS)).to_string(),
            "a person holds 64 at most"
        );
    }

    #[test]
    fn an_answer_holds_for_an_hour_and_a_move_of_the_access_points_ends_it() {
        let mut service = Service::new(settings(true), Offset::drawn(0, [1; 16]));
        let now = Duration::from_secs(10);
        service.seen(points([1, 2, 3]));
        // A city's worth, held back by its interval once it moves.
        service
            .watch(
                1,
                ADA,
                watch("weather", Grant::Approximate, Accuracy::City, 30),
            )
            .expect("a session");
        assert!(matches!(service.step(now)[..], [Out::Ask(Ask::Address, _)]));
        service.answered(Ask::Address, Outcome::Found(at(48.0)), now);
        assert!(matches!(
            service.step(now)[..],
            [Out::Fix { origin: None, .. }]
        ));
        // It holds for the hour: woken then, and nothing asked before.
        assert_eq!(service.wake(now), Some(HELD));
        assert_eq!(service.step(now + Duration::from_secs(600)), []);
        // The access points move ten minutes on: the address no longer
        // holds and is asked again -- the access points are not, for nobody
        // precise watches, and an approximate grant never takes their fix.
        let moved = now + Duration::from_secs(600);
        service.seen(points([7, 8, 9]));
        assert!(matches!(
            service.step(moved)[..],
            [Out::Ask(Ask::Address, _)]
        ));
        // Its answer elsewhere is given at once, its interval long passed,
        // and holds for the hour from then.
        service.answered(Ask::Address, Outcome::Found(at(40.0)), moved);
        assert!(matches!(
            service.step(moved)[..],
            [Out::Fix { origin: None, .. }]
        ));
        assert_eq!(service.wake(moved), Some(HELD));
        // Past every hour: nothing to wake for, rather than a wake every
        // millisecond.
        service.answered(Ask::Address, Outcome::Found(at(48.0)), now);
        assert_eq!(service.wake(now + HELD + HELD), None);
    }

    /// Thirty access points of a street, the `strongest` twelve of them at
    /// -50 dBm and the rest at -80.
    fn street(strongest: std::ops::Range<u8>) -> Vec<AccessPoint> {
        (0..30)
            .map(|last| AccessPoint {
                bssid: [0x00, 0x1a, 0x2b, 0x3c, 0x4e, last],
                ssid: b"street".to_vec(),
                signal: if strongest.contains(&last) { -50 } else { -80 },
                age: Duration::ZERO,
                hotspot: false,
            })
            .collect()
    }

    #[test]
    fn a_street_s_strongest_twelve_changing_is_no_move() {
        // A lookup is asked of the strongest twelve; the next scan's are
        // twelve others of the same thirty: the same place, not asked again.
        let mut service = Service::new(settings(true), Offset::drawn(0, [1; 16]));
        let now = Duration::from_secs(10);
        service.seen(street(0..12));
        service
            .watch(1, ADA, watch("maps", Grant::Precise, Accuracy::Exact, 0))
            .expect("a session");
        assert!(matches!(
            service.step(now)[..],
            [Out::Ask(Ask::Wireless, _)]
        ));
        service.answered(Ask::Wireless, Outcome::Found(at(52.3)), now);
        assert_eq!(service.step(now).len(), 1);
        service.seen(street(12..24));
        assert_eq!(service.step(now + Duration::from_secs(600)), []);
    }

    #[test]
    fn a_precise_session_asks_the_access_points_again_only_once_they_moved() {
        let mut service = Service::new(settings(true), Offset::drawn(0, [1; 16]));
        let now = Duration::from_secs(10);
        service.seen(points([1, 2, 3]));
        service
            .watch(1, ADA, watch("maps", Grant::Precise, Accuracy::Exact, 0))
            .expect("a session");
        assert!(matches!(
            service.step(now)[..],
            [Out::Ask(Ask::Wireless, _)]
        ));
        service.answered(Ask::Wireless, Outcome::Found(at(52.3)), now);
        assert_eq!(service.step(now).len(), 1);
        // Two of the three seen again beside another: the same place.
        service.seen(points([1, 2, 4]));
        assert_eq!(service.step(now + Duration::from_secs(600)), []);
        // Others: asked again, of them.
        service.seen(points([7, 8, 9]));
        let out = service.step(now + Duration::from_secs(600));
        let [Out::Ask(Ask::Wireless, body)] = &out[..] else {
            panic!("a wireless lookup: {out:?}");
        };
        assert!(String::from_utf8_lossy(body).contains("00:1a:2b:3c:4d:07"));
        // Its answer is kept with the access points it was asked of: no
        // move since, so they are not asked again -- the address is, the
        // last resort.
        service.answered(
            Ask::Wireless,
            Outcome::Unknown,
            now + Duration::from_secs(600),
        );
        let out = service.step(now + Duration::from_secs(600));
        assert!(
            matches!(&out[..], [Out::Ask(Ask::Address, body)] if body == br#"{"considerIp":true}"#),
            "{out:?}"
        );
    }

    #[test]
    fn an_approximate_session_is_given_the_coarsened_position_and_no_origin() {
        let offset = Offset::drawn(0, [2; 16]);
        let mut service = Service::new(settings(true), offset);
        service.answered(Ask::Address, Outcome::Found(at(52.0)), Duration::ZERO);
        service
            .watch(
                4,
                ADA,
                watch("weather", Grant::Approximate, Accuracy::Exact, 0),
            )
            .expect("a session");
        let coarse = coarsening::coarsened(at(52.0), coarsening::CITY_GRID, &offset);
        assert_eq!(
            service.step(Duration::ZERO),
            [Out::Fix {
                session: 4,
                position: coarse,
                origin: None,
            }]
        );
        assert_eq!(service.offset(), &offset);
    }

    #[test]
    fn a_lookup_is_asked_once_and_its_answer_given_with_its_age() {
        let mut service = Service::new(settings(true), Offset::drawn(0, [1; 16]));
        let now = Duration::from_secs(10);
        service.seen(points([1, 2, 3]));
        service
            .watch(1, ADA, watch("maps", Grant::Precise, Accuracy::Exact, 0))
            .expect("a session");
        service
            .watch(2, ADA, watch("browser", Grant::Precise, Accuracy::Exact, 0))
            .expect("a session");
        let out = service.step(now);
        assert_eq!(out.len(), 1, "{out:?}");
        let Out::Ask(Ask::Wireless, body) = &out[0] else {
            panic!("a wireless lookup: {out:?}");
        };
        assert!(String::from_utf8_lossy(body).contains("00:1a:2b:3c:4d:01"));
        // Under way: not asked again.
        assert_eq!(service.step(now), []);
        service.answered(Ask::Wireless, Outcome::Found(at(52.3)), now);
        let later = now + Duration::from_secs(7);
        let out = service.step(later);
        assert_eq!(out.len(), 2);
        assert!(out.contains(&Out::Fix {
            session: 1,
            position: at(52.3),
            origin: Some((Source::Wireless, 7)),
        }));
        // It stops holding within the hour.
        assert_eq!(
            service
                .wake(later)
                .map(|left| left + Duration::from_secs(7)),
            Some(HELD)
        );
    }

    #[test]
    fn an_address_that_found_nothing_is_not_asked_again_while_it_holds() {
        let mut service = Service::new(settings(true), Offset::drawn(0, [1; 16]));
        let now = Duration::from_secs(10);
        service
            .watch(1, ADA, watch("maps", Grant::Precise, Accuracy::Exact, 0))
            .expect("a session");
        let out = service.step(now);
        assert!(
            matches!(&out[..], [Out::Ask(Ask::Address, body)] if body == br#"{"considerIp":true}"#)
        );
        service.answered(Ask::Address, Outcome::Unknown, now);
        assert_eq!(service.step(now), []);
        assert_eq!(service.wake(now), Some(HELD));
        service.answered(Ask::Address, Outcome::Found(at(52.4)), now);
        assert_eq!(
            service.step(now),
            [Out::Fix {
                session: 1,
                position: at(52.4),
                origin: Some((Source::Address, 0)),
            }]
        );
    }

    #[test]
    fn a_moved_position_waits_for_the_session_s_interval() {
        let mut service = Service::new(settings(true), Offset::drawn(0, [1; 16]));
        let now = Duration::from_secs(10);
        service
            .watch(1, ADA, watch("maps", Grant::Precise, Accuracy::Exact, 30))
            .expect("a session");
        service.answered(Ask::Address, Outcome::Found(at(52.0)), now);
        assert_eq!(service.step(now).len(), 1);
        service.answered(
            Ask::Address,
            Outcome::Found(at(52.1)),
            now + Duration::from_secs(10),
        );
        assert_eq!(service.step(now + Duration::from_secs(10)), []);
        assert_eq!(
            service.wake(now + Duration::from_secs(10)),
            Some(Duration::from_secs(20))
        );
        let out = service.step(now + Duration::from_secs(30));
        assert!(
            matches!(&out[..], [Out::Fix { position, .. }] if *position == at(52.1)),
            "{out:?}"
        );
    }

    #[test]
    fn a_session_told_of_large_moves_alone_is_not_told_of_small_ones() {
        let mut service = Service::new(settings(true), Offset::drawn(0, [1; 16]));
        let now = Duration::from_secs(10);
        let mut far = watch("maps", Grant::Precise, Accuracy::Exact, 0);
        far.distance = 50_000;
        service.watch(1, ADA, far).expect("a session");
        service.answered(Ask::Address, Outcome::Found(at(52.0)), now);
        assert_eq!(service.step(now).len(), 1);
        service.answered(Ask::Address, Outcome::Found(at(52.1)), now);
        assert_eq!(service.step(now), []);
        service.answered(Ask::Address, Outcome::Found(at(53.0)), now);
        assert_eq!(service.step(now).len(), 1);
    }

    #[test]
    fn the_uses_are_told_to_their_watchers_as_they_change() {
        let mut service = Service::new(settings(true), Offset::drawn(0, [1; 16]));
        let now = Duration::from_secs(10);
        assert_eq!(service.listen(9, ADA), Ok(Vec::new()));
        assert_eq!(service.step(now), []);
        service
            .watch(
                1,
                ADA,
                watch("maps", Grant::Approximate, Accuracy::Exact, 0),
            )
            .expect("a session");
        service
            .watch(2, ADA, watch("maps", Grant::Precise, Accuracy::Street, 0))
            .expect("a session");
        let out = service.step(now);
        assert!(out.contains(&Out::Uses {
            person: ADA,
            uses: vec![("maps".to_owned(), Grant::Precise, Accuracy::Street)]
        }));
        // The most of a grant and of what is given, apart: precise for a
        // country beside approximate, which gives a city.
        service.ended(2);
        service
            .watch(5, ADA, watch("maps", Grant::Precise, Accuracy::Country, 0))
            .expect("a session");
        assert!(service.step(now).contains(&Out::Uses {
            person: ADA,
            uses: vec![("maps".to_owned(), Grant::Precise, Accuracy::City)]
        }));
        service.ended(1);
        service.ended(5);
        assert_eq!(
            service.step(now),
            [Out::Uses {
                person: ADA,
                uses: Vec::new()
            }]
        );
        service.ended(9);
        // Without a watcher, a change is kept and told to nobody.
        service
            .watch(3, ADA, watch("maps", Grant::Precise, Accuracy::None, 0))
            .expect("a session");
        assert_eq!(service.step(now), []);
    }

    #[test]
    fn the_service_holds_its_bounds() {
        let mut service = Service::new(settings(true), Offset::drawn(0, [1; 16]));
        for session in 0..SESSIONS as u64 {
            service
                .watch(session, ADA, watch("x", Grant::Precise, Accuracy::Exact, 0))
                .expect("within bounds");
        }
        assert_eq!(
            service.watch(1_000, ADA, watch("x", Grant::Precise, Accuracy::Exact, 0)),
            Err(Unwatched::Full(Full(SESSIONS)))
        );
        for watcher in 0..WATCHERS as u64 {
            service.listen(2_000 + watcher, ADA).expect("within bounds");
        }
        assert_eq!(service.listen(3_000, ADA), Err(Full(WATCHERS)));
        assert_eq!(Full(8).to_string(), "a person holds 8 at most");
        // Another person's room is its own.
        service
            .watch(
                1_001,
                ADA + 1,
                watch("x", Grant::Precise, Accuracy::Exact, 0),
            )
            .expect("another person's");
        service.listen(3_001, ADA + 1).expect("another person's");
        // Nothing known yet: nothing given, and the address asked once.
        let out = service.step(Duration::ZERO);
        assert!(
            out.iter()
                .all(|out| matches!(out, Out::Uses { .. } | Out::Ask(Ask::Address, _))),
            "{out:?}"
        );
        assert_eq!(
            out.iter().filter(|out| matches!(out, Out::Ask(..))).count(),
            1
        );
        let offset = Offset::drawn(5, [3; 16]);
        service.moved(offset);
        assert_eq!(service.offset(), &offset);
    }

    #[test]
    fn each_person_is_told_its_own_applications_alone() {
        let mut service = Service::new(settings(true), Offset::drawn(0, [1; 16]));
        let now = Duration::ZERO;
        let bob = ADA + 1;
        assert_eq!(service.listen(10, ADA), Ok(Vec::new()));
        assert_eq!(service.listen(20, bob), Ok(Vec::new()));
        service
            .watch(1, ADA, watch("maps", Grant::Precise, Accuracy::Exact, 0))
            .expect("Ada's");
        let out = service.step(now);
        // Ada's watchers are told of Ada's maps; Bob's of nothing.
        assert!(out.contains(&Out::Uses {
            person: ADA,
            uses: vec![("maps".to_owned(), Grant::Precise, Accuracy::Exact)]
        }));
        assert!(
            !out.iter()
                .any(|out| matches!(out, Out::Uses { person, .. } if *person == bob))
        );
        assert_eq!(service.uses(bob), Vec::new());
        service
            .watch(
                2,
                bob,
                watch("weather", Grant::Approximate, Accuracy::City, 0),
            )
            .expect("Bob's");
        let out = service.step(now);
        assert_eq!(
            out.iter()
                .filter(|out| matches!(out, Out::Uses { .. }))
                .collect::<Vec<_>>(),
            [&Out::Uses {
                person: bob,
                uses: vec![("weather".to_owned(), Grant::Approximate, Accuracy::City)]
            }]
        );
        // A person without a watcher: kept, and told to nobody.
        service.ended(20);
        service.ended(2);
        assert!(
            service
                .step(now)
                .iter()
                .all(|out| !matches!(out, Out::Uses { .. }))
        );
    }

    #[test]
    fn a_failed_lookup_is_asked_again_after_a_minute_and_twice_as_long_after_each_failure() {
        let mut service = Service::new(settings(true), Offset::drawn(0, [1; 16]));
        let now = Duration::ZERO;
        service
            .watch(1, ADA, watch("maps", Grant::Precise, Accuracy::Exact, 0))
            .expect("a session");
        let mut at_time = now;
        for hold in [RETRY, RETRY * 2, RETRY * 4] {
            assert!(matches!(
                service.step(at_time)[..],
                [Out::Ask(Ask::Address, _)]
            ));
            service.answered(Ask::Address, Outcome::Failed, at_time);
            assert_eq!(service.wake(at_time), Some(hold));
            at_time += hold;
        }
        // Failures in a row never hold longer than an hour.
        let mut hold = Duration::ZERO;
        for _ in 0..8 {
            assert!(matches!(
                service.step(at_time)[..],
                [Out::Ask(Ask::Address, _)]
            ));
            service.answered(Ask::Address, Outcome::Failed, at_time);
            hold = service.wake(at_time).expect("a wake");
            at_time += hold;
        }
        assert_eq!(hold, HELD);
        // An answer ends the run: the next failure holds a minute again.
        service.step(at_time);
        service.answered(Ask::Address, Outcome::Found(at(52.4)), at_time);
        at_time += HELD;
        assert!(matches!(
            service.step(at_time)[..],
            [Out::Ask(Ask::Address, _)]
        ));
        service.answered(Ask::Address, Outcome::Failed, at_time);
        assert_eq!(service.wake(at_time), Some(RETRY));
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The controller closed around a clock (roadmap M5.239): a clock that
//! drifts, servers whose answers travel as their paths say, and the
//! system's every word carried out on that clock as the time service
//! carries it out -- a step, a frequency, the clock marked set -- hours of
//! the clock's time in a test's seconds. What the steering makes of a
//! drift, a path's jitter and its asymmetry is a property here, judged
//! against the true time, which no client can read and the simulation
//! holds.

mod common;

use std::time::Duration;

use atomos_cryptography::nts::Key;
use atomos_ntp::algorithm::ClockAction;
use atomos_ntp::algorithm::kalman::AlgorithmConfiguration;
use atomos_ntp::configuration::{SourceId, Synchronisation};
use atomos_ntp::packet::LeapIndicator;
use atomos_ntp::source::{Source, SourceAction};
use atomos_ntp::system::{System, SystemAction};
use atomos_ntp::time::{MonotonicInstant, SignedDuration, Timestamp};
use atomos_syscall_process::random::Seeded;
use atomos_testkit::floats;
use proptest::prelude::{prop_assert, proptest};

use common::exchange;

/// The true time the simulation starts at, in NTP's seconds: 2026-09-10,
/// 03:33:20 UTC.
const EPOCH: u32 = 3_998_000_000;

/// A moment `seconds` after [`EPOCH`].
fn at(seconds: f64) -> Timestamp {
    Timestamp::from_seconds_nanoseconds(EPOCH, 0) + SignedDuration::from_seconds(seconds)
}

/// How a request and its answer travel between a client and a server, in
/// seconds: each way its least, and up to `jitter` more, drawn evenly and
/// apart for each way; and at a share `held` of the exchanges, the answer
/// held up on its way back by up to `hold` more, drawn evenly -- after the
/// server read its clock, as the world's servers on QEMU's virtual clock
/// answer (measurement 0414).
#[derive(Debug, Clone, Copy)]
struct Path {
    there: f64,
    back: f64,
    jitter: f64,
    held: f64,
    hold: f64,
}

/// A server of the world: its operator, how far its clock is ahead of the
/// true time -- nought for an honest one -- and its path.
#[derive(Debug, Clone, Copy)]
struct Server {
    operator: u32,
    ahead: f64,
    path: Path,
}

/// The clock steered: how far it is ahead of the true time, its own
/// rate's error and the frequency the system set, as fractions.
#[derive(Debug, Clone, Copy)]
struct Clock {
    error: f64,
    drift: f64,
    frequency: f64,
}

impl Clock {
    /// The clock after `seconds` of the true time.
    fn advanced(&mut self, seconds: f64) {
        self.error += (self.drift + self.frequency) * seconds;
    }
}

/// An association, as RFC 5905 names one: a source of the system, its
/// server's keys, the server, the poll interval it last asked for and the
/// true time it is polled next, in seconds.
struct Association {
    id: SourceId,
    source: Source,
    keys: (Key, Key),
    server: Server,
    interval: f64,
    due: f64,
}

/// The world and the clock the system steers, at the true time `now`.
struct World {
    system: System,
    asked: Vec<Association>,
    clock: Clock,
    now: f64,
    timer: Option<f64>,
    set: bool,
    draws: Seeded,
    start: MonotonicInstant,
}

impl World {
    /// The system steering `clock` as it stands at the start, asking
    /// `servers`, its algorithm configured as `algorithm`, its paths'
    /// jitter and its polls' spread drawn from `seed`: one seed is one
    /// world, and a kept case runs again as it ran.
    fn new(algorithm: AlgorithmConfiguration, servers: &[Server], clock: Clock, seed: u64) -> Self {
        let mut system = System::new(Synchronisation::default(), algorithm, clock.frequency);
        let asked = servers
            .iter()
            .enumerate()
            .map(|(index, server)| {
                let id = SourceId(u32::try_from(index + 1).expect("few"));
                let (source, keys, _) = exchange::mobilised(&mut system, id, server.operator);
                Association {
                    id,
                    source,
                    keys,
                    server: *server,
                    interval: 0.0,
                    // Asked one after another, as the key exchanges end.
                    due: 0.25 * f64::from(id.0),
                }
            })
            .collect();
        Self {
            system,
            asked,
            clock,
            now: 0.0,
            timer: None,
            set: false,
            draws: Seeded::new(seed),
            start: MonotonicInstant::now(),
        }
    }

    /// The clock's reading at the true time `now`, as it stands.
    fn reading(&self, now: f64) -> Timestamp {
        at(now + self.clock.error + (self.clock.drift + self.clock.frequency) * (now - self.now))
    }

    /// The world run to the true time `end`, `looked` told the true time
    /// and the clock's error after every event.
    fn run(&mut self, end: f64, looked: &mut impl FnMut(f64, f64)) {
        loop {
            let polled = self
                .asked
                .iter()
                .enumerate()
                .min_by(|one, other| one.1.due.total_cmp(&other.1.due))
                .map(|(index, asked)| (index, asked.due));
            let next = match (polled, self.timer) {
                (Some((_, due)), Some(timer)) if timer <= due => Err(timer),
                (Some((index, due)), _) => Ok((index, due)),
                (None, Some(timer)) => Err(timer),
                (None, None) => return,
            };
            let moment = next.map_or_else(|timer| timer, |(_, due)| due);
            if moment > end {
                self.clock.advanced(end - self.now);
                self.now = end;
                return;
            }
            self.clock.advanced(moment - self.now);
            self.now = moment;
            if let Ok((index, _)) = next {
                self.poll(index);
            } else {
                self.timer = None;
                let actions = self.system.handle_timer(self.reading(self.now));
                self.carried(actions);
            }
            looked(self.now, self.clock.error);
        }
    }

    /// Source `index` polled now and answered by its server over its path.
    fn poll(&mut self, index: usize) {
        let server = self.asked[index].server;
        let mut drawn = |least: f64| least + server.path.jitter * self.draws.unit();
        let (there, mut back) = (drawn(server.path.there), drawn(server.path.back));
        if self.draws.unit() < server.path.held {
            back += server.path.hold * self.draws.unit();
        }
        self.exchanged(index, (there, back), server.ahead);
    }

    /// Source `index` polled now, its request `there` seconds on the way
    /// and the answer `back`, by a server whose clock is `ahead` of the
    /// true time.
    fn exchanged(&mut self, index: usize, (there, back): (f64, f64), ahead: f64) {
        let sent = self.reading(self.now);
        let received = self.reading(self.now + there + back);
        let stamped = at(self.now + there + ahead);
        let monotonic = self.start + Duration::from_secs_f64(self.now);
        let asked = &mut self.asked[index];
        let (polled, incoming) = exchange::answered(
            &mut asked.source,
            &asked.keys,
            monotonic,
            (sent, received),
            &exchange::said(stamped, stamped),
        );
        for action in polled.into_iter().chain(incoming) {
            match action {
                SourceAction::Send(_) => {}
                SourceAction::SetTimer(after) => {
                    // The source spreads its polls by 1 to 5 % drawn from
                    // the system's randomness; the world draws that spread
                    // anew from its seed, so that a seed is a world. The
                    // interval is the power of two the spread lies above.
                    let interval = after.as_secs_f64().log2().floor().exp2();
                    let spread = 1.01 + 0.04 * self.draws.unit();
                    let asked = &mut self.asked[index];
                    asked.interval = interval;
                    asked.due = self.now + interval * spread;
                }
                SourceAction::UpdateSystem(update) => {
                    let id = self.asked[index].id;
                    let actions = self.system.handle_source_update(id, update, received);
                    self.carried(actions);
                }
                other => panic!("a source of an honest world asked for {other:?}"),
            }
        }
    }

    /// The system's timer run wherever it ran out by the true time `until`.
    fn timed_until(&mut self, until: f64) {
        while let Some(timer) = self.timer.filter(|timer| *timer <= until) {
            self.clock.advanced(timer - self.now);
            self.now = timer;
            self.timer = None;
            let actions = self.system.handle_timer(self.reading(self.now));
            self.carried(actions);
        }
        self.clock.advanced(until - self.now);
        self.now = until;
    }

    /// A recorded run replayed: each of `samples` handed to its server's
    /// source at its moment, the clock's error against the world at each
    /// of `looks` -- as the replayed steering would have left it -- and
    /// the servers it selected then.
    fn replayed(&mut self, samples: &[Sample], looks: &[Look]) -> Replayed {
        let mut replayed = Replayed {
            errors: Vec::with_capacity(looks.len()),
            selected: vec![0; self.asked.len()],
        };
        let mut looks = looks.iter().peekable();
        for sample in samples {
            while let Some(look) = looks.next_if(|look| look.at <= sample.at) {
                self.looked(look, &mut replayed);
            }
            self.timed_until(sample.at);
            let half = sample.delay / 2.0;
            self.exchanged(sample.server, (half, half), sample.offset);
        }
        for look in looks {
            self.looked(look, &mut replayed);
        }
        replayed
    }

    /// The world run to `look`, the clock's error against the world then
    /// and the sources selected written down in `replayed`.
    fn looked(&mut self, look: &Look, replayed: &mut Replayed) {
        self.timed_until(look.at);
        replayed.errors.push(look.unsteered + self.clock.error);
        for id in self.system.used_sources() {
            replayed.selected[usize::try_from(id.0 - 1).expect("few")] += 1;
        }
    }

    /// The system's `actions` carried out as the time service carries them
    /// out: a step and a frequency on the clock, the clock counted as set
    /// at a step or once marked synchronised, the sources told, the timer
    /// set.
    fn carried(&mut self, actions: Vec<SystemAction>) {
        for action in actions {
            match action {
                SystemAction::Clock(ClockAction::Step(step)) => {
                    self.clock.error += step.to_seconds();
                    self.clock_set();
                }
                SystemAction::Clock(ClockAction::Frequency(frequency)) => {
                    self.clock.frequency = frequency;
                }
                SystemAction::Clock(ClockAction::Leap(
                    LeapIndicator::NoWarning | LeapIndicator::Leap59 | LeapIndicator::Leap61,
                )) => self.clock_set(),
                SystemAction::Clock(_) => {}
                SystemAction::UpdateSources(message) => {
                    for asked in &mut self.asked {
                        asked.source.handle_system_update(&message);
                    }
                }
                SystemAction::SetTimer(after) => {
                    self.timer = Some(self.now + after.as_secs_f64());
                }
            }
        }
    }

    /// The clock set since the start: from now on the controller slews.
    fn clock_set(&mut self) {
        if !self.set {
            self.set = true;
            self.system.handle_clock_set();
        }
    }
}

/// A recorded measurement, in the frame of the clock left unsteered since
/// the record's start: its server's index, its moment on that clock in
/// seconds, the offset that server's answer would have measured of it --
/// the recorded offset with every correction the recorded steering made
/// since added back -- and its round trip, in seconds.
#[derive(Debug, Clone, Copy)]
struct Sample {
    server: usize,
    at: f64,
    offset: f64,
    delay: f64,
}

/// A look at the recorded clock against the world: its moment on the
/// unsteered clock, and how far that clock was ahead of the world's, in
/// seconds -- the clock's error less every correction the recorded
/// steering made.
#[derive(Debug, Clone, Copy)]
struct Look {
    at: f64,
    unsteered: f64,
}

/// Three operators of two servers each, honest, every path `path`.
fn honest(path: Path) -> Vec<Server> {
    (1..=3)
        .flat_map(|operator| {
            [Server {
                operator,
                ahead: 0.0,
                path,
            }; 2]
        })
        .collect()
}

/// The largest error of the clock, in seconds, between the true times
/// `from` and `end` of a world run from the start.
fn largest_error(world: &mut World, from: f64, end: f64) -> f64 {
    let mut largest: f64 = 0.0;
    world.run(end, &mut |now, error| {
        if now >= from {
            largest = largest.max(error.abs());
        }
    });
    largest
}

/// An hour, in seconds.
const HOUR: f64 = 3_600.0;

/// A world run for three hours and looked at every minute of the last two:
/// the largest error of its clock then, in seconds, and at how many of the
/// 120 minutes each of its six servers was selected, in their order.
fn watched_from_the_second_hour(world: &mut World) -> (f64, [u32; 6]) {
    world.run(HOUR, &mut |_, _| {});
    let mut largest: f64 = 0.0;
    let mut selected = [0_u32; 6];
    for minute in 1..=120 {
        world.run(HOUR + 60.0 * f64::from(minute), &mut |_, error| {
            largest = largest.max(error.abs());
        });
        for id in world.system.used_sources() {
            selected[usize::try_from(id.0 - 1).expect("six servers")] += 1;
        }
    }
    (largest, selected)
}

/// Verifies: M5.239. Technique: metamorphic. Oracle: relation.
///
/// A world drawn twice from one seed -- answers held up at half the
/// exchanges, so that the filter's estimates, the selection and the poll
/// intervals all turn on what was drawn -- runs alike to the last bit of
/// the clock's error at every event of three hours: the seed is the whole
/// world, and a property's kept case replays (CONTRIBUTING section 5d,
/// rule 51).
#[test]
fn a_world_drawn_twice_from_one_seed_runs_alike() {
    let course = || {
        let path = Path {
            there: 0.001,
            back: 0.001,
            jitter: 0.001,
            held: 0.5,
            hold: 0.100,
        };
        let mut world = World::new(
            AlgorithmConfiguration::default(),
            &honest(path),
            Clock {
                error: 0.5,
                drift: 30e-6,
                frequency: 0.0,
            },
            7,
        );
        let mut course = Vec::new();
        world.run(3.0 * HOUR, &mut |now, error| {
            course.push((now.to_bits(), error.to_bits()));
        });
        course
    };
    let (first, second) = (course(), course());
    assert!(first.len() > 500, "{} events", first.len());
    assert!(
        first == second,
        "the two worlds part at event {:?}",
        first
            .iter()
            .zip(&second)
            .position(|(one, other)| one != other)
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: M5.239. Technique: property. Oracle: invariant.
    ///
    /// A clock up to 100 ppm off, three honest operators over paths of
    /// 1 to 40 ms each way, even on average, each way's jitter up to
    /// 10 ms: from the second hour on, the clock is within a millisecond
    /// and half the jitter of the true time.
    #[test]
    fn a_drifting_clock_is_held_within_its_paths_jitter_of_the_true_time(
        drift in floats::within(-100e-6..100e-6_f64),
        least in floats::within(0.001..0.040_f64),
        jitter in floats::within(0.0..0.010_f64),
        seed in proptest::prelude::any::<u64>(),
    ) {
        let path = Path { there: least, back: least, jitter, held: 0.0, hold: 0.0 };
        let mut world = World::new(
            AlgorithmConfiguration::default(),
            &honest(path),
            Clock { error: 0.5, drift, frequency: 0.0 },
            seed,
        );
        let largest = largest_error(&mut world, HOUR, 3.0 * HOUR);
        prop_assert!(
            largest <= 0.001 + jitter / 2.0,
            "{:.3} ms off at the most, drift {:.1} ppm, path {:.1} ms, jitter {:.1} ms",
            largest * 1e3,
            drift * 1e6,
            least * 1e3,
            jitter * 1e3
        );
    }

    /// Verifies: M5.239. Technique: property. Oracle: invariant.
    ///
    /// Three honest operators whose answers are held up on their way back,
    /// after the server read its clock, by up to 100 ms at a share of 20 to
    /// 60 % of the exchanges, each server its own share -- as the virtual
    /// clock holds them, at fewer exchanges (measurement 0414: 72 to 77 %)
    /// -- their paths' least 0.5 to 2.5 ms each way and up to 1 ms more:
    /// from the second hour on, the clock is within 2 ms of the true time,
    /// as its shortest round trips allow; every server is selected at
    /// three in four of the minutes looked at -- not at all of them: where
    /// a server's eight latest answers were all held up, the shortest it
    /// holds is long, its estimate leans and its operator may be outvoted
    /// a while, 13 minutes at the most in some 1,100 worlds drawn, once
    /// (roadmap M5.239) -- and each source polls its server every 512 s at
    /// the most: the held-up answers weigh little, and the poll interval
    /// may grow by a doubling over the 128 to 256 s a world of clean paths
    /// settles at, never further.
    #[test]
    fn answers_held_up_on_their_way_back_pull_the_clock_no_further_than_its_shortest_round_trips(
        drift in floats::within(-100e-6..100e-6_f64),
        least in floats::within(0.000_5..0.002_5_f64),
        shares in proptest::array::uniform6(floats::within(0.2..0.6_f64)),
        seed in proptest::prelude::any::<u64>(),
    ) {
        let servers: Vec<Server> = honest(Path { there: least, back: least, jitter: 0.001, held: 0.0, hold: 0.0 })
            .into_iter()
            .zip(shares)
            .map(|(server, held)| Server { path: Path { held, hold: 0.100, ..server.path }, ..server })
            .collect();
        let mut world = World::new(
            AlgorithmConfiguration::default(),
            &servers,
            Clock { error: 0.5, drift, frequency: 0.0 },
            seed,
        );
        let (largest, selected) = watched_from_the_second_hour(&mut world);
        let intervals: Vec<f64> = world.asked.iter().map(|asked| asked.interval).collect();
        prop_assert!(
            intervals.iter().all(|&interval| interval <= 512.0),
            "polled every {intervals:?} s, held {shares:.2?}"
        );
        prop_assert!(
            largest <= 0.002,
            "{:.3} ms off at the most, drift {:.1} ppm, least {:.2} ms, held {shares:.2?}",
            largest * 1e3,
            drift * 1e6,
            least * 1e3
        );
        prop_assert!(
            selected.iter().all(|&minutes| minutes >= 90),
            "selected at {selected:?} of 120 minutes, held {shares:.2?}"
        );
    }
}

/// What a replay of a recorded run left: the clock's error against the
/// world at each look, in seconds, and at how many looks each server was
/// selected, in the servers' order.
struct Replayed {
    errors: Vec<f64>,
    selected: Vec<u32>,
}

/// A recorded run, as `tests/fixtures/steering/` holds one: the frequency
/// its steering started from, its servers' operators, its measurements and
/// its looks against the world, in the frame of the clock left unsteered
/// ([`Sample`], [`Look`]).
struct Recorded {
    frequency: f64,
    operators: Vec<u32>,
    samples: Vec<Sample>,
    looks: Vec<Look>,
}

/// The run recorded in `text`: a line each, its words apart by tabs --
/// `frequency <fraction>`, `server <operator>` in the servers' order,
/// `sample <server> <at> <offset> <round trip>` and `look <at> <unsteered>`,
/// in seconds -- and `#` before a comment.
fn recorded(text: &str) -> Recorded {
    let mut run = Recorded {
        frequency: 0.0,
        operators: Vec::new(),
        samples: Vec::new(),
        looks: Vec::new(),
    };
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let words: Vec<&str> = line.split('\t').collect();
        let number = |at: usize| -> f64 {
            words[at]
                .parse()
                .unwrap_or_else(|_| panic!("no number at {at} in {line:?}"))
        };
        match words[0] {
            "frequency" => run.frequency = number(1),
            "server" => run.operators.push(words[1].parse().expect("an operator")),
            "sample" => run.samples.push(Sample {
                server: words[1].parse().expect("a server"),
                at: number(2),
                offset: number(3),
                delay: number(4),
            }),
            "look" => run.looks.push(Look {
                at: number(1),
                unsteered: number(2),
            }),
            _ => panic!("no line of a recorded run: {line:?}"),
        }
    }
    run
}

/// `run` replayed through a system configured as `algorithm`, which
/// finds the clock set, as the time service started again finds it: the
/// clock's error against the world at each of its looks, in seconds.
fn replay(run: &Recorded, algorithm: AlgorithmConfiguration) -> Replayed {
    let servers: Vec<Server> = run
        .operators
        .iter()
        .map(|&operator| Server {
            operator,
            ahead: 0.0,
            path: Path {
                there: 0.0,
                back: 0.0,
                jitter: 0.0,
                held: 0.0,
                hold: 0.0,
            },
        })
        .collect();
    let mut world = World::new(
        algorithm,
        &servers,
        Clock {
            error: 0.0,
            drift: 0.0,
            frequency: run.frequency,
        },
        0,
    );
    world.clock_set();
    world.replayed(&run.samples, &run.looks)
}

/// The |error| at the share `share` of `errors`, sorted, in seconds: the
/// sample at that nearest rank.
fn percentile(errors: &[f64], share: f64) -> f64 {
    let mut sorted: Vec<f64> = errors.iter().map(|error| error.abs()).collect();
    sorted.sort_by(f64::total_cmp);
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        reason = "a rank of a few hundred looks"
    )]
    let rank = ((share * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len());
    sorted[rank - 1]
}

/// Verifies: M5.239. Technique: scenario. Oracle: observation.
///
/// The router of measurement 0414's first run, on QEMU's virtual clock:
/// 515 answers of its six servers over 76 minutes, the world's time at 280
/// looks against the kernel's own clock. As it ran, upstream's filter let
/// the clock fall 12 ms behind the world, as the answers held up on their
/// way back pulled it; replayed through the filter as it is, every answer
/// weighed by its round trip's excess, the clock stays within a
/// millisecond of the world at the median and 2.1 at the 95th percentile,
/// no ten minutes of it lean further than two on the mean, and every
/// server is selected at every look.
#[test]
fn a_recorded_run_on_the_virtual_clock_replays_within_two_milliseconds_of_the_world() {
    let run = recorded(include_str!("fixtures/steering/virtual-clock.tsv"));
    assert_eq!((run.samples.len(), run.looks.len()), (515, 280));
    let replayed = replay(&run, AlgorithmConfiguration::default());
    let errors = &replayed.errors;
    let (median, ninety_fifth) = (percentile(errors, 0.5), percentile(errors, 0.95));
    assert!(
        median <= 0.001 && ninety_fifth <= 0.002_1,
        "{:.2} ms at the median, {:.2} ms at the 95th percentile",
        median * 1e3,
        ninety_fifth * 1e3
    );
    for stretch in errors.chunks(40) {
        #[expect(clippy::cast_precision_loss, reason = "forty looks")]
        let mean = stretch.iter().sum::<f64>() / stretch.len() as f64;
        assert!(mean.abs() <= 0.002, "{:.2} ms on the mean", mean * 1e3);
    }
    assert!(
        replayed.selected.iter().all(|&looks| looks == 280),
        "selected at {:?} of 280 looks",
        replayed.selected
    );
}

/// Verifies: M5.239. Technique: scenario, fault-injection. Oracle:
/// observation.
///
/// The same recorded run, the third operator's two servers made to say a
/// time 50 ms ahead of what they said: neither is selected at any look,
/// and the two honest operators keep the clock as close to the world as
/// all three did -- within a millisecond at the median and two at the 95th
/// percentile.
#[test]
fn a_lying_operator_in_a_recorded_run_is_outvoted_and_the_clock_kept_by_the_honest_two() {
    let mut run = recorded(include_str!("fixtures/steering/virtual-clock.tsv"));
    let lying: Vec<usize> = (0..run.operators.len())
        .filter(|&server| run.operators[server] == 3)
        .collect();
    assert_eq!(lying, [4, 5]);
    for sample in &mut run.samples {
        if lying.contains(&sample.server) {
            sample.offset += 0.050;
        }
    }
    let replayed = replay(&run, AlgorithmConfiguration::default());
    let errors = &replayed.errors;
    let (median, ninety_fifth) = (percentile(errors, 0.5), percentile(errors, 0.95));
    assert!(
        median <= 0.001 && ninety_fifth <= 0.002,
        "{:.2} ms at the median, {:.2} ms at the 95th percentile",
        median * 1e3,
        ninety_fifth * 1e3
    );
    assert!(
        replayed.selected[4..] == [0, 0],
        "selected at {:?} of 280 looks",
        replayed.selected
    );
}

/// Verifies: M5.239. Technique: fault-injection. Oracle: invariant.
///
/// Beside two honest operators over paths like the virtual clock's, answers held
/// up on their way back at half the exchanges, a third that says a time 50
/// ms ahead over a clean path of a millisecond -- the most certain of the
/// three: at every minute of the second and third hours it is outvoted,
/// the honest two are selected at three in four of them at least (the
/// property above says why not at all), and the clock is kept within 2 ms
/// of the true time by them alone.
#[test]
fn a_liar_over_a_clean_path_is_still_outvoted_by_honest_operators_whose_answers_are_held_up() {
    let held = Path {
        there: 0.001,
        back: 0.001,
        jitter: 0.001,
        held: 0.5,
        hold: 0.100,
    };
    let clean = Path {
        there: 0.000_5,
        back: 0.000_5,
        jitter: 0.0,
        held: 0.0,
        hold: 0.0,
    };
    let servers = [
        Server {
            operator: 1,
            ahead: 0.0,
            path: held,
        },
        Server {
            operator: 1,
            ahead: 0.0,
            path: held,
        },
        Server {
            operator: 2,
            ahead: 0.0,
            path: held,
        },
        Server {
            operator: 2,
            ahead: 0.0,
            path: held,
        },
        Server {
            operator: 3,
            ahead: 0.050,
            path: clean,
        },
        Server {
            operator: 3,
            ahead: 0.050,
            path: clean,
        },
    ];
    for seed in 0..8 {
        let mut world = World::new(
            AlgorithmConfiguration::default(),
            &servers,
            Clock {
                error: 0.5,
                drift: 30e-6,
                frequency: 0.0,
            },
            seed,
        );
        let (largest, selected) = watched_from_the_second_hour(&mut world);
        assert!(largest <= 0.002, "seed {seed}: {:.3} ms", largest * 1e3);
        assert!(
            selected[..4].iter().all(|&minutes| minutes >= 90) && selected[4..] == [0, 0],
            "seed {seed}: selected at {selected:?} of 120 minutes"
        );
    }
}

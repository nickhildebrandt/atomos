// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TIME-9, REQ-TIME-10, REQ-TIME-14, REQ-TIME-15, REQ-TIME-16, REQ-TIME-34. Technique: fuzz, metamorphic. Oracle: invariant, relation.
//!
//! `atomos-ntp`'s system as the time service drives it (decision 0153):
//! three servers, each of one of three operators and keeping its clock a
//! fixed distance from the true time, answer over NTS for up to sixteen
//! rounds sixteen seconds apart; the system's steps and leaps are carried
//! out as the synchronising process carries them out (`system_actions`) --
//! its quorum two operators where the servers are of two or more, one where
//! they are of one, a source asked anew under its server's own id -- against
//! a steerer that makes one step a boot at most, and every frequency told is
//! taken as made. Each round's answers are told by the input: lost,
//! a kiss (`RATE`, `DENY`, `RSTR`), NTS's negative acknowledgement, or an
//! answer of a round trip, its share on the way there, a moment within the
//! round, a stratum and a leap indicator, handed over in an order the input
//! names; and the steerer's answer to a step: made, refused, or never told,
//! the step taken or not.
//!
//! What holds whatever the input: nothing panics; the clock's variance and
//! every frequency told the clock or the sources is a finite number, the
//! variance never below nought; no step once the clock is set; a step only
//! where the system's selection holds sources of as many operators as the
//! quorum, and only by an amount that answers of as many operators,
//! measured by their sources since the clock last moved, bear out -- within
//! the selection's widest interval of each, given its round trip. And as a
//! relation: the round in which the first answers come, handed over in each
//! of the six orders three answers can come in, sets the clock in every
//! order or in none, and moves it by amounts within that interval of each
//! other -- a step, or none where the answers first agreed found it right --
//! wherever the three servers are of three operators and the steerer makes
//! the step that round: the clock set at the first answers, in any order.
//! Where two servers are of one operator the relation is not asked: the
//! answer handed over first is measured before the others come, so the
//! operators the selection sees at that moment differ by the order.
//!
//! The rounds begin on 2026-12-31, a month's last day, so that a leap
//! second voted reaches the clock. Its seeds are three operators agreeing,
//! two agreeing beside a liar, two servers of one operator beside a third
//! operator, a step refused and asked again, a step whose answer never
//! came, taken or not, each kiss, and a leap second announced.
//!
//! What it leaves to the crates' tests: the sources' own timers (every
//! source is asked each round), a frequency refused or in doubt, a slew
//! moving the simulated clock, servers of no known operator and
//! certificates judged while the clock is not set.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use atomos_cryptography::nts::{Algorithm, Key};
use atomos_cryptography::tls::Validity;
use atomos_ntp::algorithm::ClockAction;
use atomos_ntp::algorithm::kalman::{AlgorithmConfiguration, KalmanControllerMessage};
use atomos_ntp::configuration::{Operator, SourceConfiguration, SourceId, Synchronisation};
use atomos_ntp::identifiers::ReferenceId;
use atomos_ntp::key_exchange::NTP_PORT;
use atomos_ntp::packet::{Answer, NtpLeapIndicator, read};
use atomos_ntp::source::{NtpSource, NtpSourceAction, NtsSession};
use atomos_ntp::system::{System, SystemAction};
use atomos_ntp::time::{NtpDuration, NtpInstant, NtpTimestamp};

/// How many servers answer.
const SERVERS: usize = 3;

/// How many rounds an input tells at most.
const ROUNDS: usize = 16;

/// The seconds between two rounds: the shortest poll interval.
const INTERVAL: u32 = 16;

/// How many bytes tell the servers: an operator and an offset each.
const HEADER: usize = SERVERS * 5;

/// How many bytes tell a round: the order, each server's answer, the
/// steerer's answer.
const ROUND: usize = 1 + SERVERS * 6 + 1;

/// How far a step may lie from an answer an agreeing operator gave, beyond
/// that answer's round trip, in seconds: a source's interval is its offset
/// give or take at most the selection's `maximum_source_uncertainty`, and
/// two agreeing sources' intervals meet, so twice that.
fn latitude() -> f64 {
    2.0 * AlgorithmConfiguration::default().maximum_source_uncertainty
}

/// Every order three answers can be handed over in.
const ORDERS: [[usize; SERVERS]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];

/// A server: its operator, and how far its clock is ahead of the true time,
/// in seconds.
#[derive(Debug, Clone, Copy)]
struct Server {
    /// Its operator.
    operator: u32,
    /// How far ahead its clock is.
    ahead: f64,
}

/// What becomes of a request in a round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// An answer of the server's time.
    Answer,
    /// None.
    Lost,
    /// The kiss `RATE`, sealed.
    Rate,
    /// The kiss `DENY` or `RSTR`, sealed: this code.
    Refusal([u8; 4]),
    /// NTS's negative acknowledgement, unsealed.
    Negative,
}

/// One server's answer in a round.
#[derive(Debug, Clone, Copy)]
struct Said {
    /// What becomes of the request.
    fate: Fate,
    /// The round trip, in seconds.
    round_trip: f64,
    /// The share of it on the way to the server.
    there: f64,
    /// When in the round the answer is read, in seconds from its start.
    moment: f64,
    /// The stratum the answer says.
    stratum: u8,
    /// The leap indicator it says.
    leap: NtpLeapIndicator,
}

/// What the steerer answers to a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Steerer {
    /// Made, unless one was made this boot already.
    Takes,
    /// Refused.
    Refuses,
    /// Never answered; the step taken or not.
    Silent {
        /// Whether it was taken.
        taken: bool,
    },
}

/// One round.
#[derive(Debug, Clone, Copy)]
struct Round {
    /// The order the answers are handed over in.
    order: [usize; SERVERS],
    /// Each server's answer.
    said: [Said; SERVERS],
    /// The steerer's answer to a step in this round.
    steerer: Steerer,
}

/// The input read: the servers and the rounds.
#[derive(Debug, Clone)]
struct Input {
    /// The servers.
    servers: [Server; SERVERS],
    /// The rounds.
    rounds: Vec<Round>,
}

impl Input {
    /// `data` read: five bytes a server -- its operator, one of three, and
    /// its clock's offset, a signed count of milliseconds -- then twenty a
    /// round, a round cut short not told.
    fn read(data: &[u8]) -> Option<Self> {
        let (header, rest) = data.split_first_chunk::<HEADER>()?;
        let server = |at: usize| Server {
            operator: 1 + u32::from(header[at] % 3),
            ahead: f64::from(i32::from_be_bytes([
                header[at + 1],
                header[at + 2],
                header[at + 3],
                header[at + 4],
            ])) / 1000.0,
        };
        let servers = [server(0), server(5), server(10)];
        let rounds = rest
            .as_chunks::<ROUND>()
            .0
            .iter()
            .take(ROUNDS)
            .map(|bytes| Round {
                order: ORDERS[usize::from(bytes[0]) % ORDERS.len()],
                said: [
                    Said::read(&bytes[1..7]),
                    Said::read(&bytes[7..13]),
                    Said::read(&bytes[13..19]),
                ],
                steerer: match bytes[19] % 4 {
                    0 => Steerer::Takes,
                    1 => Steerer::Refuses,
                    2 => Steerer::Silent { taken: true },
                    _ => Steerer::Silent { taken: false },
                },
            })
            .collect();
        Some(Self { servers, rounds })
    }

    /// The first round in which a server answers with its time.
    fn first_answered(&self) -> Option<usize> {
        self.rounds
            .iter()
            .position(|round| round.said.iter().any(|said| said.fate == Fate::Answer))
    }

    /// Whether every server is of an operator of its own.
    fn operators_apart(&self) -> bool {
        let [one, two, three] = self.servers.map(|server| server.operator);
        one != two && two != three && one != three
    }
}

impl Said {
    /// Six bytes: the fate, the round trip in units of 10 microseconds
    /// (two bytes), the share there in 255ths, the moment in milliseconds
    /// (signed), and the stratum in the low five bits and the leap
    /// indicator in the high two.
    fn read(bytes: &[u8]) -> Self {
        let fate = match bytes[0] % 8 {
            0..=3 => Fate::Answer,
            4 => Fate::Lost,
            5 => Fate::Rate,
            6 if bytes[0] & 0x08 == 0 => Fate::Refusal(*b"DENY"),
            6 => Fate::Refusal(*b"RSTR"),
            _ => Fate::Negative,
        };
        Self {
            fate,
            round_trip: f64::from(u16::from_be_bytes([bytes[1], bytes[2]])) * 1e-5,
            there: f64::from(bytes[3]) / 255.0,
            moment: f64::from(i8::from_be_bytes([bytes[4]])) / 1000.0,
            stratum: bytes[5] & 0x1F,
            leap: match bytes[5] >> 6 {
                0 => NtpLeapIndicator::NoWarning,
                1 => NtpLeapIndicator::Leap61,
                2 => NtpLeapIndicator::Leap59,
                _ => NtpLeapIndicator::Unsynchronised,
            },
        }
    }
}

/// The key the client seals its requests under, and the server's.
fn keys() -> Option<(Key, Key)> {
    Some((
        Key::new(Algorithm::SivCmac256, atomos_secret::bytes(&[0x5A; 32])).ok()?,
        Key::new(Algorithm::SivCmac256, atomos_secret::bytes(&[0xA5; 32])).ok()?,
    ))
}

/// A server's source.
#[derive(Debug)]
struct Asked {
    /// Its id with the system.
    id: SourceId,
    /// The source.
    source: NtpSource,
    /// The request out, sent this round.
    request: Option<Vec<u8>>,
}

/// An answer taken since the clock last moved: its operator, the offset
/// it measured and its round trip, in seconds.
#[derive(Debug, Clone, Copy)]
struct Taken {
    /// The server's operator.
    operator: u32,
    /// The offset an exchange measures (RFC 5905 section 8).
    offset: f64,
    /// Its round trip.
    round_trip: f64,
}

/// Why the rest of a word to the clock is not carried out.
#[derive(Debug, Clone, Copy)]
enum Halt {
    /// The step was not taken.
    Refused(NtpDuration),
    /// Whether the step was taken is not known.
    InDoubt,
}

/// The world a run drives: the system, the servers' sources, the clock and
/// the steerer.
struct World {
    /// The servers.
    servers: [Server; SERVERS],
    /// How many known operators must agree before the clock is set.
    quorum: usize,
    /// The system.
    system: System,
    /// Each server's source, while it is asked.
    asked: [Option<Asked>; SERVERS],
    /// How far this machine's clock is ahead of the true time.
    error: f64,
    /// Whether the clock is set since the boot, as the synchronising
    /// process knows it.
    set: bool,
    /// Whether the steerer made its step this boot.
    stepped: bool,
    /// When the system's timer runs out, in seconds from the start.
    timer: Option<f64>,
    /// The answers taken since the clock last moved.
    taken: Vec<Taken>,
    /// The steps made or asked for: the round and the step.
    steps: Vec<(usize, f64)>,
    /// The moment of the first round on the monotonic clock.
    start: NtpInstant,
    /// The client's key and the server's.
    keys: (Key, Key),
}

/// The seconds from the first round's start to round `number`'s.
fn elapsed(number: usize) -> u32 {
    u32::try_from(number)
        .unwrap_or(u32::MAX)
        .saturating_mul(INTERVAL)
}

/// The moment every run's first round begins on this machine's clock:
/// 2026-12-31 at 00:00:00 UTC, in NTP's first era -- a month's last day.
fn base() -> NtpTimestamp {
    NtpTimestamp::from_seconds_nanoseconds(4_007_664_000, 0)
}

/// The quorum of known operators the synchronising process asks of
/// `servers`: two where they are of two operators or more, one where they
/// are of one (decision 0207).
fn quorum(servers: &[Server; SERVERS]) -> usize {
    let mut operators: Vec<u32> = servers.iter().map(|server| server.operator).collect();
    operators.sort_unstable();
    operators.dedup();
    operators.len().min(2)
}

impl World {
    /// A world of `servers`, none asked yet.
    fn new(servers: [Server; SERVERS], keys: (Key, Key)) -> Self {
        let mut world = Self {
            servers,
            quorum: quorum(&servers),
            system: System::new(
                Synchronisation {
                    agreeing_operators: quorum(&servers),
                    agreeing_unattributed: 0,
                },
                AlgorithmConfiguration::default(),
                0.0,
            ),
            asked: [None, None, None],
            error: 0.0,
            set: false,
            stepped: false,
            timer: None,
            taken: Vec::new(),
            steps: Vec::new(),
            start: NtpInstant::now(),
            keys,
        };
        for index in 0..SERVERS {
            world.ask_anew(index);
        }
        world
    }

    /// Server `index` asked from a new session, as after a key exchange:
    /// eight cookies, its source new to the system under the server's own
    /// id, as the synchronising process names it.
    fn ask_anew(&mut self, index: usize) {
        if let Some(asked) = self.asked[index].take() {
            self.system.handle_source_remove(asked.id);
        }
        let Some((client_to_server, server_to_client)) = keys() else {
            return;
        };
        let id = SourceId(u32::try_from(index).unwrap_or(u32::MAX));
        let (source, _) = self.system.create_ntp_source(
            id,
            (
                Some(Operator(self.servers[index].operator)),
                Validity::Current,
            ),
            SourceConfiguration::default(),
            (
                IpAddr::from([192, 0, 2, 100]),
                SocketAddr::from(([192, 0, 2, 1 + u8::try_from(index).unwrap_or(0)], NTP_PORT)),
            ),
            NtsSession::new(
                client_to_server,
                server_to_client,
                (0..8_u8).map(|cookie| vec![cookie; 64]).collect(),
            ),
        );
        self.asked[index] = Some(Asked {
            id,
            source,
            request: None,
        });
    }

    /// The operator of the source `id`, while it is asked.
    fn operator_of(&self, id: SourceId) -> Option<u32> {
        self.asked
            .iter()
            .zip(self.servers)
            .find_map(|(asked, server)| {
                asked
                    .as_ref()
                    .filter(|asked| asked.id == id)
                    .map(|_| server.operator)
            })
    }

    /// This machine's clock at `seconds` of true time after the start.
    fn local(&self, seconds: f64) -> NtpTimestamp {
        base() + NtpDuration::from_seconds(seconds + self.error)
    }

    /// Round `number` played: the system's timer where it ran out, every
    /// server asked, and the answers handed over in the round's order.
    fn play(&mut self, number: usize, round: &Round) {
        let elapsed = elapsed(number);
        let seconds = f64::from(elapsed);
        let now = self.start + Duration::from_secs(u64::from(elapsed));
        if self.timer.is_some_and(|due| due <= seconds) {
            self.timer = None;
            let actions = self.system.handle_timer(self.local(seconds));
            self.carry_out(actions, number, round.steerer);
        }
        for index in 0..SERVERS {
            let Some(asked) = self.asked[index].as_mut() else {
                continue;
            };
            let actions = asked
                .source
                .handle_timer(now)
                .unwrap_or_else(|_| vec![NtpSourceAction::Reset]);
            self.source_actions(index, actions, (number, seconds), round.steerer);
        }
        for index in round.order {
            self.answer(
                index,
                round.said[index],
                (number, seconds),
                now,
                round.steerer,
            );
        }
        self.observe();
    }

    /// Server `index`'s answer to the request out, as `said` tells it,
    /// handed to its source.
    fn answer(
        &mut self,
        index: usize,
        said: Said,
        (number, seconds): (usize, f64),
        now: NtpInstant,
        steerer: Steerer,
    ) {
        let server = self.servers[index];
        let read_at = seconds + said.moment;
        let half = said.round_trip / 2.0;
        let there = said.round_trip * said.there;
        let back = said.round_trip - there;
        let sent = self.local(read_at - half);
        let received = self.local(read_at + half);
        // The server's clock as the request arrives there.
        let arrival = sent + NtpDuration::from_seconds(server.ahead - self.error + there);
        let Some(asked) = self.asked[index].as_mut() else {
            return;
        };
        let Some(request) = asked.request.take() else {
            return;
        };
        let Ok(request) = read(&request, &self.keys.0) else {
            panic!("a request the source sealed is one the server reads");
        };
        let answer = |stratum: u8, leap: NtpLeapIndicator, reference_id: ReferenceId| Answer {
            leap,
            stratum,
            precision: -20,
            root_delay: NtpDuration::from_seconds(0.001),
            root_dispersion: NtpDuration::from_seconds(0.001),
            reference_id,
            reference_timestamp: arrival,
            receive: arrival,
            transmit: arrival,
        };
        let cookie = [vec![0xC0; 64]];
        let bytes = match said.fate {
            Fate::Lost => return,
            Fate::Answer => request.answer(
                &answer(said.stratum, said.leap, ReferenceId::from_bytes(*b"PTB\0")),
                &cookie,
                &self.keys.1,
            ),
            Fate::Rate => request.answer(
                &answer(
                    0,
                    NtpLeapIndicator::Unsynchronised,
                    ReferenceId::from_bytes(*b"RATE"),
                ),
                &cookie,
                &self.keys.1,
            ),
            Fate::Refusal(code) => request.answer(
                &answer(
                    0,
                    NtpLeapIndicator::Unsynchronised,
                    ReferenceId::from_bytes(code),
                ),
                &cookie,
                &self.keys.1,
            ),
            Fate::Negative => request.negative_acknowledgement(),
        };
        let Ok(bytes) = bytes else {
            panic!("a server answers a request it read");
        };
        let actions = asked.source.handle_incoming(&bytes, now, sent, received);
        // Taken where its source measured it, and before the system hears of
        // it: an answer the source passes over bears out no step.
        if actions.iter().any(|action| {
            matches!(action, NtpSourceAction::UpdateSystem(update) if update.message.is_some())
        }) {
            self.taken.push(Taken {
                operator: server.operator,
                offset: server.ahead - self.error + (there - back) / 2.0,
                round_trip: said.round_trip,
            });
        }
        self.source_actions(index, actions, (number, read_at), steerer);
    }

    /// What server `index`'s source asked for, done, at `seconds` of true
    /// time.
    fn source_actions(
        &mut self,
        index: usize,
        actions: Vec<NtpSourceAction>,
        (number, seconds): (usize, f64),
        steerer: Steerer,
    ) {
        for action in actions {
            match action {
                NtpSourceAction::Send(bytes) => {
                    if let Some(asked) = self.asked[index].as_mut() {
                        asked.request = Some(bytes);
                    }
                }
                NtpSourceAction::UpdateSystem(update) => {
                    let Some(id) = self.asked[index].as_ref().map(|asked| asked.id) else {
                        continue;
                    };
                    let moment = self.local(seconds);
                    let actions = self.system.handle_source_update(id, update, moment);
                    self.carry_out(actions, number, steerer);
                }
                NtpSourceAction::SetTimer(_) => {}
                NtpSourceAction::Reset => self.ask_anew(index),
                NtpSourceAction::Demobilise => {
                    if let Some(asked) = self.asked[index].take() {
                        self.system.handle_source_remove(asked.id);
                    }
                }
            }
        }
    }

    /// The system's word carried out, as the synchronising process carries
    /// it out: a step not made takes the rest of the word with it; a step
    /// refused is put back, one in doubt measured afresh.
    fn carry_out(&mut self, actions: Vec<SystemAction>, number: usize, steerer: Steerer) {
        let mut halted = None;
        for action in actions {
            match action {
                SystemAction::Clock(_)
                | SystemAction::UpdateSources(KalmanControllerMessage::Step { .. })
                    if halted.is_some() => {}
                SystemAction::Clock(ClockAction::Step(step)) => {
                    self.judge_step(step.to_seconds(), number);
                    halted = self.steer(step, steerer);
                }
                SystemAction::Clock(ClockAction::Frequency(frequency)) => {
                    assert!(frequency.is_finite(), "a frequency of {frequency}");
                }
                SystemAction::Clock(ClockAction::ErrorEstimates { .. }) => {}
                SystemAction::Clock(ClockAction::Leap(leap)) => {
                    if matches!(
                        leap,
                        NtpLeapIndicator::NoWarning
                            | NtpLeapIndicator::Leap61
                            | NtpLeapIndicator::Leap59
                    ) {
                        self.clock_set();
                    }
                }
                SystemAction::UpdateSources(message) => {
                    if let KalmanControllerMessage::Step { steer }
                    | KalmanControllerMessage::FrequencyChange { steer, .. } = message
                    {
                        assert!(steer.is_finite(), "a word to the sources of {steer}");
                    }
                    for asked in self.asked.iter_mut().flatten() {
                        asked.source.handle_system_update(&message);
                    }
                }
                SystemAction::SetTimer(after) => {
                    self.timer = Some(f64::from(elapsed(number)) + after.as_secs_f64());
                }
            }
        }
        match halted {
            None => {}
            Some(Halt::Refused(step)) => self.system.handle_step_refused(step),
            Some(Halt::InDoubt) => {
                let restart = self.system.handle_step_unknown();
                self.carry_out(restart, number, steerer);
            }
        }
    }

    /// A step the system asks for, held to what the clock and the answers
    /// allow.
    fn judge_step(&mut self, step: f64, number: usize) {
        assert!(!self.set, "a step of {step} s asked of a clock that is set");
        let mut used: Vec<u32> = self
            .system
            .used_sources()
            .iter()
            .filter_map(|id| self.operator_of(*id))
            .collect();
        used.sort_unstable();
        used.dedup();
        assert!(
            used.len() >= self.quorum,
            "a step of {step} s with the sources of {used:?} selected"
        );
        let mut bearing: Vec<u32> = self
            .taken
            .iter()
            .filter(|taken| (step - taken.offset).abs() <= latitude() + taken.round_trip)
            .map(|taken| taken.operator)
            .collect();
        bearing.sort_unstable();
        bearing.dedup();
        assert!(
            bearing.len() >= self.quorum,
            "a step of {step} s that the answers of {bearing:?} bear out, of {:?}",
            self.taken
        );
        self.steps.push((number, step));
    }

    /// The steerer's answer to `step`, and what is halted by it.
    fn steer(&mut self, step: NtpDuration, steerer: Steerer) -> Option<Halt> {
        if self.stepped {
            // One step a boot: refused as the clock is set already, which
            // tells the synchronising process so.
            self.clock_set();
            return Some(Halt::Refused(step));
        }
        match steerer {
            Steerer::Takes => {
                self.moved(step);
                self.clock_set();
                None
            }
            Steerer::Refuses => Some(Halt::Refused(step)),
            Steerer::Silent { taken } => {
                if taken {
                    self.moved(step);
                }
                Some(Halt::InDoubt)
            }
        }
    }

    /// The clock stepped by `step`: the steerer's one step, and every
    /// answer taken before it of a clock that is gone.
    fn moved(&mut self, step: NtpDuration) {
        self.stepped = true;
        self.error += step.to_seconds();
        self.taken.clear();
    }

    /// The clock set since the boot, as the synchronising process learns
    /// it.
    fn clock_set(&mut self) {
        if !self.set {
            self.set = true;
            self.system.handle_clock_set();
        }
    }

    /// What the system knows of the clock, held to its bounds: its
    /// variance a finite number, never below nought.
    fn observe(&self) {
        let variance = self
            .system
            .system_snapshot()
            .time_snapshot
            .root_variance_base;
        assert!(
            variance.is_finite() && variance >= 0.0,
            "the clock's variance is {variance}"
        );
    }
}

/// What a run did: the steps asked for, each with its round, and the
/// round the clock was first set in.
#[derive(Debug, Default)]
struct Ran {
    /// The steps asked for.
    steps: Vec<(usize, f64)>,
    /// The round the clock was first set in.
    set_in: Option<usize>,
}

/// `input` played through, the answers of the round `reordered` names
/// handed over in the order it names.
fn run(input: &Input, reordered: Option<(usize, [usize; SERVERS])>) -> Ran {
    let Some(keys) = keys() else {
        return Ran::default();
    };
    let mut world = World::new(input.servers, keys);
    let mut set_in = None;
    for (number, round) in input.rounds.iter().enumerate() {
        let mut round = *round;
        if let Some((_, order)) = reordered.filter(|(at, _)| *at == number) {
            round.order = order;
        }
        world.play(number, &round);
        if world.set && set_in.is_none() {
            set_in = Some(number);
        }
    }
    Ran {
        steps: world.steps,
        set_in,
    }
}

/// One run: the bytes as the input.
fn exercise(data: &[u8]) {
    let Some(input) = Input::read(data) else {
        return;
    };
    let ran = run(&input, None);
    // The relation: the first answers set the clock alike in any order,
    // where each server is of an operator of its own and the steerer makes
    // the step: where the steerer refuses or is silent, whether a step was
    // needed at all decides whether the clock is set, and that may follow
    // the order.
    let Some(first) = input.first_answered() else {
        return;
    };
    if !input.operators_apart() || input.rounds[first].steerer != Steerer::Takes {
        return;
    }
    // Whether the round set the clock, and by how much it moved it: a step,
    // or none.
    let outcome = |ran: &Ran| {
        let moved = ran
            .steps
            .first()
            .filter(|(number, _)| *number == first)
            .map_or(0.0, |(_, step)| *step);
        (ran.set_in == Some(first), moved)
    };
    let named = outcome(&ran);
    let given = input.rounds[first].order;
    for order in ORDERS {
        let other = outcome(&run(&input, Some((first, order))));
        assert!(
            named.0 == other.0 && (named.1 - other.1).abs() <= latitude(),
            "the first answers, set and moved, {named:?} in the order {given:?} and {other:?} in {order:?}"
        );
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("drive_ntp_system: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

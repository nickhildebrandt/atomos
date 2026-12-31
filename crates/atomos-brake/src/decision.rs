// SPDX-License-Identifier: Apache-2.0

//! An act judged: counted against its class's limits over the acts before
//! it, and passed, alerted, exceeded or blocked (decision 0097, as amended
//! by decision 0418 and D-20261224-1452).
//!
//! **One function of its inputs alone** ([`verdict`]): the limits in force,
//! the acts before it, each at its own time ([`Prior`]), the act and its own
//! time. It reads no clock and no state beside them, so that every executor
//! that holds the same log reaches the same verdict over it, whoever calls
//! and whatever the wall clock reads -- the machine over its ledger, each
//! entry at its readings ([`judged`]); the register's writer and every
//! acceptor are to call it over the register's entries, each at the time
//! it was logged (decision 0379 items 4 and 11, as amended 2026-12-31;
//! the block 02-onepermlimits), and keep no second count.
//!
//! The count is the weight of the class's acts that were done -- executed,
//! responded, exceeded, planned or released; a blocked one was not -- in
//! the window ending at the act, the hour's and the day's, each sliding,
//! each as long before it as its time says ([`Moment`]); one count of the
//! actor's own acts, and one of every actor's together, the project's.
//! With the act's own weight added:
//!
//! | The count | An administrator who holds `full` | Anyone else |
//! | --- | --- | --- |
//! | below half the limit in every window and scope | passed | passed |
//! | half a limit or more in one, and every limit kept | passed, and alerted | passed, and alerted |
//! | past a limit in one, or unknown | **exceeded**: done, counted, recorded and said at the highest priority, open until a holder of `full` confirms it | blocked |
//!
//! **No count blocks an administrator who holds `full`** (the owner,
//! 2026-12-24 14:52, D-20261224-1452; decision 0418 item 3): many
//! security-critical acts in a row may be a real and urgent emergency, and
//! braking the one who answers it helps only the intruder. Where the act
//! takes effect, the actor's `full` is what the executor's own judgement of
//! the credential the act presents says ([`Authority`]) -- on a machine,
//! the signer of a version, whom the update's verifier judged; nothing here
//! looks it up. **Everyone else** is blocked at the limit, and **stays
//! blocked** for that class of act ([`Prior::Refused`]) until a holder of
//! `full` lifts the block ([`Prior::Lifted`]): waiting releases nothing
//! (Q-481; the coordinator's ruling of 2026-12-27 20:45), and a window that
//! slides on lifts no block.
//!
//! An act may need more than its count ([`Consent`]): four eyes, or the
//! recovery key's signature -- an administrator added, another removed, a
//! limit raised. Such an act is blocked until an approval gives it, whatever
//! its count. A **response** -- a key revoked by its own holder, a
//! containment -- is counted and never blocked: braking
//! the defenders helps only the intruder.
//!
//! There is no stage that slows: a slowed act is a waiting time, and atomos
//! has none (the owner, 2026-12-16). While an epoch begun a day ago or less
//! ([`Prior::Epoch`]) leaves the count unknown, every counted act is taken
//! as past its limit: exceeded for a holder of `full`, blocked for anyone
//! else.

use std::fmt;

use crate::class::Class;
use crate::clock::{Reading, elapsed};
use crate::ledger::{Acted, Block, Cause, Ledger, Outcome, Record};
use crate::limits::{Limits, Scope, Window};

/// What the actor holds where the act takes effect: whether a count can
/// stop them (D-20261224-1452). The executor's own judgement of the
/// credential the act presents says it; the brake takes that answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Authority {
    /// The right `full` (decision 0096): no count blocks them -- past a
    /// limit, their act is exceeded.
    Full,
    /// Anyone else: an administrator of narrower rights, a service, a
    /// device -- blocked at the limit.
    Scoped,
}

/// Acts of one class by one actor, to be judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Act {
    /// Their class.
    pub class: Class,
    /// Who makes them: an administrator, by name.
    pub actor: String,
    /// What the actor holds where they take effect.
    pub authority: Authority,
    /// How many objects they affect: one at least.
    pub weight: u64,
    /// The objects, by name, where the executor names them: the
    /// administrators added or removed, the version published, the limits
    /// raised.
    pub objects: Vec<String>,
    /// What they need beyond their count.
    pub consent: Consent,
}

/// What an act needs beyond its count, the least first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Consent {
    /// Nothing, and never blocked: a response to an intrusion, counted.
    Response,
    /// Nothing: blocked only past a limit, and only where its actor holds
    /// no `full`.
    Counted,
    /// Four eyes where there are several administrators -- the actor and a
    /// co-signer, or two others -- or the recovery key; the one where there
    /// is one ([`crate::approval::Approvers::consent`]).
    FourEyes,
    /// The recovery key's signature: going from one administrator to two,
    /// where four eyes begin, or replacing the key with one administrator.
    Recovery,
}

impl Consent {
    /// What it is, said for a person.
    #[must_use]
    pub fn said(self) -> &'static str {
        match self {
            Self::Response => "a response, never blocked",
            Self::Counted => "counted",
            Self::FourEyes => "four eyes",
            Self::Recovery => "the recovery key",
        }
    }
}

/// What an act is judged to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    /// Below half its limits.
    Passed,
    /// At half a limit or more, and within it: done, and every
    /// administrator told.
    Alerted,
    /// Past a limit, or counted against an epoch begun a day ago or less,
    /// by an administrator who holds `full`: done, counted, recorded and
    /// said at the highest priority, open until a holder of `full`
    /// confirms it (decision 0418 item 4).
    Exceeded,
    /// Past a limit, held since an earlier act past one, or counted against
    /// an epoch begun a day ago or less, by anyone else; or wanting a
    /// consent: not done.
    Blocked,
}

impl Stage {
    /// The word the metrics say it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Alerted => "alerted",
            Self::Exceeded => "exceeded",
            Self::Blocked => "blocked",
        }
    }
}

/// An act's count over one window, in one scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Count {
    /// Whose acts.
    pub scope: Scope,
    /// The window.
    pub window: Window,
    /// What the acts done of the class weigh in it, before this one.
    pub before: u64,
    /// With this one.
    pub with: u64,
    /// The limit.
    pub limit: u64,
}

impl Count {
    /// Whether it is past its limit.
    #[must_use]
    pub fn past(&self) -> bool {
        self.with > self.limit
    }

    /// Whether it is at half its limit or more.
    #[must_use]
    pub fn alerting(&self) -> bool {
        self.with >= self.limit.div_ceil(2)
    }
}

/// The rule an act meets past its limits: what blocked it, or what it
/// exceeded -- the one a refusal names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// The consent its kind wants.
    Consent(Consent),
    /// Its actor stays blocked for its class since an earlier act past a
    /// limit, until a holder of `full` lifts the block.
    Held,
    /// An epoch begun a day ago or less leaves the count unknown.
    Epoch(Cause),
    /// A limit, the narrowest it is past.
    Limit(Count),
}

impl fmt::Display for Rule {
    /// The rule, as a refusal and the journal say it: `the actor's limit of
    /// 4 in the last hour, at 5`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Consent(consent) => write!(formatter, "wanting {}", consent.said()),
            Self::Held => formatter.write_str(
                "its actor blocked for the class since an earlier act past a limit, until a \
                 holder of `full` lifts the block",
            ),
            Self::Epoch(cause) => write!(
                formatter,
                "every limit, as no count is known: {} a day ago or less",
                cause.said()
            ),
            Self::Limit(count) => write!(
                formatter,
                "the {}'s limit of {} in the last {}, at {}",
                count.scope.word(),
                count.limit,
                count.window.word(),
                count.with
            ),
        }
    }
}

/// An act, judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judgement {
    /// The act.
    pub act: Act,
    /// Its counts: the actor's hour and day, then the project's.
    pub counts: [Count; 4],
    /// The epoch begun a day ago or less, where one was: no count is known.
    pub unsound: Option<Cause>,
    /// Whether its actor stands blocked for its class since an earlier act
    /// past a limit that no holder of `full` lifted: only where the actor
    /// holds no `full`, whom no block holds.
    pub held: bool,
    /// What it is.
    pub stage: Stage,
}

impl Judgement {
    /// Whether a count is past its limit.
    #[must_use]
    pub fn past(&self) -> bool {
        self.counts.iter().any(Count::past)
    }

    /// The rule it meets, where it is blocked or exceeded: its consent
    /// first, then a block standing, then an epoch, then the narrowest
    /// limit it is past; none where it is passed or alerted.
    #[must_use]
    pub fn rule(&self) -> Option<Rule> {
        if !matches!(self.stage, Stage::Blocked | Stage::Exceeded) {
            return None;
        }
        if matches!(self.act.consent, Consent::FourEyes | Consent::Recovery) {
            return Some(Rule::Consent(self.act.consent));
        }
        if self.held {
            return Some(Rule::Held);
        }
        if let Some(cause) = self.unsound {
            return Some(Rule::Epoch(cause));
        }
        self.counts
            .iter()
            .copied()
            .find(Count::past)
            .map(Rule::Limit)
    }

    /// What an approval has to give it: its own consent, and four eyes at
    /// least where it is blocked by its count, a block standing or an epoch
    /// -- never for a holder of `full`, whom no count blocks.
    #[must_use]
    pub fn wants(&self) -> Consent {
        let counted = if self.act.authority == Authority::Scoped
            && (self.past() || self.unsound.is_some() || self.held)
        {
            Consent::FourEyes
        } else {
            Consent::Counted
        };
        match self.act.consent {
            Consent::Response => Consent::Response,
            consent => consent.max(counted),
        }
    }

    /// Why it is blocked, where it is: by the actor's own count -- past
    /// the actor's limit in either window, or held since an earlier act
    /// past one, where the actor holds no `full` -- or for a consent: its
    /// kind's, the project's count, an epoch, or another act of its
    /// statement.
    #[must_use]
    pub fn block(&self) -> Block {
        let own = self.act.authority == Authority::Scoped
            && (self.held
                || self
                    .counts
                    .iter()
                    .any(|count| count.scope == Scope::Actor && count.past()));
        if own { Block::Count } else { Block::Consent }
    }
}

/// What an approval has to give a statement whose acts were judged as
/// `judgements`, once something blocks it: the most any act wants, and four
/// eyes at least -- an approval is asked only of what is blocked, so that a
/// statement blocked at an earlier pass, whose counts have since fallen, is
/// never released on less (the security review, finding 2). Four eyes are
/// the one administrator where there is one ([`crate::approval::required`]).
/// The one rule the executor and the actor's own command line apply.
#[must_use]
pub fn wanted(judgements: &[Judgement]) -> Consent {
    judgements
        .iter()
        .map(Judgement::wants)
        .fold(Consent::FourEyes, Consent::max)
}

/// How a statement was decided, for its acts' record ([`record`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decided {
    /// Done: each act executed, a response responded, an act judged
    /// exceeded recorded so ([`Outcome::Exceeded`]).
    Done,
    /// Done under an approval signed before any block, by these.
    Planned(Vec<String>),
    /// Done under an approval signed after its block, by these.
    Released(Vec<String>),
    /// Not done: each act blocked, by its actor's count or for a consent
    /// ([`Judgement::block`]).
    Blocked,
}

/// The acts of the statement `statement`, judged as `judgements`, appended
/// to `ledger` as `decided`, made `at`: a response, never blocked, as
/// responded wherever it was done. The one way the executor and the
/// project's record write a decision.
///
/// # Errors
///
/// As [`Ledger::append`]: an act it cannot write as it reads -- an
/// approval with nobody who signed it among them. The acts before it stay
/// appended; the ledger is not kept then.
pub fn record(
    ledger: &mut Ledger,
    (statement, judgements): ([u8; 32], &[Judgement]),
    decided: &Decided,
    at: Reading,
) -> Result<(), crate::ledger::Error> {
    for judgement in judgements {
        let act = &judgement.act;
        let outcome = match decided {
            Decided::Blocked => Outcome::Blocked(judgement.block()),
            _ if act.consent == Consent::Response => Outcome::Responded,
            Decided::Done if judgement.stage == Stage::Exceeded => Outcome::Exceeded,
            Decided::Done => Outcome::Executed,
            Decided::Planned(by) => Outcome::Planned { by: by.clone() },
            Decided::Released(by) => Outcome::Released { by: by.clone() },
        };
        ledger.append(
            at,
            Record::Act(Acted {
                class: act.class,
                actor: act.actor.clone(),
                weight: act.weight,
                objects: act.objects.clone(),
                statement,
                outcome,
            }),
        )?;
    }
    Ok(())
}

/// A time an act or an entry was made at, as its executor's log holds it:
/// how long before another it was is all the brake asks of it.
pub trait Moment {
    /// How long before `now` it was, in milliseconds: nought where `now` is
    /// not after it.
    fn until(&self, now: &Self) -> u64;
}

/// Milliseconds since the epoch, as a log that keeps one time an entry
/// writes them: the register's `logged`.
impl Moment for u64 {
    fn until(&self, now: &Self) -> u64 {
        now.saturating_sub(*self)
    }
}

/// A machine's three clocks: the least of them, so that no clock set
/// forward shortens a window ([`elapsed`]).
impl Moment for Reading {
    fn until(&self, now: &Self) -> u64 {
        elapsed(self, now)
    }
}

/// What came before an act, as the brake counts it: an entry of the
/// executor's log, at its own time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prior<'a> {
    /// Acts done -- executed, responded, exceeded, planned or released --
    /// which count.
    Done {
        /// Their class.
        class: Class,
        /// Who made them.
        actor: &'a str,
        /// What they weigh.
        weight: u64,
    },
    /// Acts refused past a limit or under a block: counted in no window,
    /// and from then on a block on their actor for their class, where the
    /// actor holds no `full`, until one is lifted.
    Refused {
        /// Their class.
        class: Class,
        /// Who made them.
        actor: &'a str,
    },
    /// A block lifted by a holder of `full`, with a signed reason: the
    /// actor's next act of the class is judged anew.
    Lifted {
        /// The class.
        class: Class,
        /// Whose block.
        actor: &'a str,
    },
    /// An epoch begun: no count before it is known, and every entry before
    /// it counts as made no later than it.
    Epoch(Cause),
}

/// How long before `at` each of `made` was, in their order, each a time
/// and whether it begins an epoch: what its time says ([`Moment`]), and no
/// less than the last epoch begun after it -- an entry before an epoch is
/// measured by no clock that was sound, and counts as made then. The one
/// rule every count and every keeper of the brake ages its entries by.
pub(crate) fn ages<'a, M: Moment + 'a>(
    made: impl DoubleEndedIterator<Item = (&'a M, bool)> + ExactSizeIterator,
    at: &M,
) -> Vec<u64> {
    let mut ages = vec![0; made.len()];
    let mut epoch: u64 = 0;
    for (place, (time, begins)) in made.enumerate().rev() {
        let age = time.until(at).max(epoch);
        if begins {
            epoch = epoch.max(age);
        }
        ages[place] = age;
    }
    ages
}

/// The one verdict of the brake: `act`, made at `at`, judged under
/// `limits` against `prior`, the acts and blocks before it, each at its
/// own time -- of nothing else, so that whoever calls it over the same log
/// reaches the same verdict, whatever the wall clock reads.
///
/// Its counts are the weight of the class's acts done in the hour and the
/// day before `at`, the actor's and the project's, with the act's own
/// weight; an act whose class is a response is one, whatever it was asked.
/// The stage follows the table of this module: a holder of `full` past a
/// limit, or under an epoch, is exceeded; anyone else blocked, and blocked
/// while a block on them for the class stands.
#[must_use]
pub fn verdict<M: Moment>(
    limits: &Limits,
    prior: &[(M, Prior<'_>)],
    mut act: Act,
    at: &M,
) -> Judgement {
    if act.class.is_response() {
        act.consent = Consent::Response;
    }
    let ages = aged(prior, at);
    let mut counts = Vec::with_capacity(4);
    for scope in Scope::ALL {
        let limit = limits.of(act.class, scope);
        let actor = match scope {
            Scope::Actor => Some(act.actor.as_str()),
            Scope::Project => None,
        };
        for window in Window::ALL {
            let before = weighed(prior, &ages, act.class, actor, window);
            counts.push(Count {
                scope,
                window,
                before,
                with: before.saturating_add(act.weight),
                limit: limit.over(window),
            });
        }
    }
    let counts: [Count; 4] = [counts[0], counts[1], counts[2], counts[3]];
    let unsound = epoch(prior, &ages);
    let held = act.authority == Authority::Scoped && standing(prior, act.class, &act.actor);
    let over = counts.iter().any(Count::past) || unsound.is_some();
    let alerting = counts.iter().any(Count::alerting);
    let stage = match act.consent {
        Consent::FourEyes | Consent::Recovery => Stage::Blocked,
        Consent::Counted if held => Stage::Blocked,
        Consent::Counted if over => match act.authority {
            Authority::Full => Stage::Exceeded,
            Authority::Scoped => Stage::Blocked,
        },
        // A response is never blocked: past a limit, it alerts.
        Consent::Response | Consent::Counted if over || alerting => Stage::Alerted,
        Consent::Response | Consent::Counted => Stage::Passed,
    };
    Judgement {
        act,
        counts,
        unsound,
        held,
        stage,
    }
}

/// Whether a block on `actor` for `class` stands after `prior`: an act of
/// theirs of the class refused, and no lift since.
fn standing(prior: &[(impl Moment, Prior<'_>)], class: Class, actor: &str) -> bool {
    prior.iter().fold(false, |held, (_, what)| match what {
        Prior::Refused {
            class: of,
            actor: by,
        } if *of == class && *by == actor => true,
        Prior::Lifted {
            class: of,
            actor: by,
        } if *of == class && *by == actor => false,
        _ => held,
    })
}

/// The entries of `ledger` as the brake counts them, each at its readings:
/// an act done counts; one blocked by its actor's count is a refusal -- a
/// decision carried forward too, which counts no more; an epoch is one.
/// An act blocked for a consent counts nothing and blocks nobody: its
/// statement stays blocked by its own decision ([`Ledger::decided`]).
#[must_use]
pub fn prior(ledger: &Ledger) -> Vec<(Reading, Prior<'_>)> {
    ledger
        .entries()
        .iter()
        .filter_map(|entry| {
            let what = match &entry.record {
                Record::Act(acted) if acted.outcome.done() => Prior::Done {
                    class: acted.class,
                    actor: &acted.actor,
                    weight: acted.weight,
                },
                Record::Act(acted) | Record::Carried(acted)
                    if acted.outcome == Outcome::Blocked(Block::Count) =>
                {
                    Prior::Refused {
                        class: acted.class,
                        actor: &acted.actor,
                    }
                }
                Record::Broken(cause) => Prior::Epoch(*cause),
                Record::Act(_) | Record::Carried(_) | Record::Confirmed(_) => return None,
            };
            Some((entry.at, what))
        })
        .collect()
}

/// `act`, judged against `ledger` and `limits` as of `now`: the one verdict
/// ([`verdict`]) over the ledger's entries at their readings.
#[must_use]
pub fn judged(ledger: &Ledger, limits: &Limits, now: &Reading, act: Act) -> Judgement {
    verdict(limits, &prior(ledger), act, now)
}

/// What the acts of `class` that were done weigh in `window` as of `now`:
/// `actor`'s alone, or every actor's where none is named.
#[must_use]
pub fn counted(
    ledger: &Ledger,
    class: Class,
    actor: Option<&str>,
    window: Window,
    now: &Reading,
) -> u64 {
    let prior = prior(ledger);
    let ages = aged(&prior, now);
    weighed(&prior, &ages, class, actor, window)
}

/// The epoch begun a day ago or less among `prior`, aged `ages`: while one
/// was, no count can be known.
pub(crate) fn epoch<M>(prior: &[(M, Prior<'_>)], ages: &[u64]) -> Option<Cause> {
    prior
        .iter()
        .zip(ages)
        .rev()
        .find_map(|((_, what), age)| match what {
            Prior::Epoch(cause) if *age < Window::Day.milliseconds() => Some(*cause),
            _ => None,
        })
}

/// How long before `at` each of `prior` was ([`ages`]).
pub(crate) fn aged<M: Moment>(prior: &[(M, Prior<'_>)], at: &M) -> Vec<u64> {
    ages(
        prior
            .iter()
            .map(|(time, what)| (time, matches!(what, Prior::Epoch(_)))),
        at,
    )
}

/// What the acts of `class` done in `window` weigh among `prior`, aged
/// `ages`: `actor`'s alone, or every actor's where none is named. The one
/// count of the brake.
fn weighed<M>(
    prior: &[(M, Prior<'_>)],
    ages: &[u64],
    class: Class,
    actor: Option<&str>,
    window: Window,
) -> u64 {
    prior
        .iter()
        .zip(ages)
        .filter_map(|((_, what), age)| match what {
            Prior::Done {
                class: of,
                actor: by,
                weight,
            } if *of == class
                && actor.is_none_or(|actor| *by == actor)
                && *age < window.milliseconds() =>
            {
                Some(*weight)
            }
            _ => None,
        })
        .fold(0, u64::saturating_add)
}

/// Every act `ledger` -- the project's record of a machine -- holds as done
/// past a limit that no confirmation in it names, a sentence each: open
/// until one administrator who holds `full` confirms it
/// ([`crate::ledger::Confirmed`]: the reminder ends, the record stays). The
/// record's confirmations are held to the owners before it is read so.
#[must_use]
pub fn unconfirmed(ledger: &Ledger) -> Vec<String> {
    let confirmed: Vec<[u8; 32]> = ledger
        .entries()
        .iter()
        .filter_map(|entry| match &entry.record {
            Record::Confirmed(confirmed) => Some(confirmed.statement),
            _ => None,
        })
        .collect();
    ledger
        .entries()
        .iter()
        .filter_map(|entry| match &entry.record {
            Record::Act(acted)
                if acted.outcome == Outcome::Exceeded && !confirmed.contains(&acted.statement) =>
            {
                Some(format!(
                    "{} {} by {} done past a limit of the velocity brake, in {}, open until one \
                     administrator who holds `full` confirms it -- `atomos admin confirm \
                     --statement {} --because <why>`",
                    acted.weight,
                    acted.class,
                    acted.actor,
                    atomos_hexadecimal::encode(acted.statement),
                    atomos_hexadecimal::encode(acted.statement)
                ))
            }
            _ => None,
        })
        .collect()
}

/// Every act `ledger` -- the project's record of a machine -- holds as done
/// past a limit that a confirmation in it closed, a sentence each naming who
/// closed it and why: what every other administrator is told of the act,
/// closed or not, so that nobody closes the alarm about their own act
/// unseen (decision 0418 item 4). It names no time: when the closing was
/// written is the closer's to choose, and so tells nothing of who has been
/// told -- the command line says each once on every computer, at its next
/// run. The record's confirmations are held to the owners before it is
/// read so.
#[must_use]
pub fn confirmed(ledger: &Ledger) -> Vec<String> {
    let entries = ledger.entries();
    entries
        .iter()
        .filter_map(|entry| match &entry.record {
            Record::Confirmed(confirmed) => Some(confirmed),
            _ => None,
        })
        .flat_map(|confirmed| {
            entries.iter().filter_map(move |entry| match &entry.record {
                Record::Act(acted)
                    if acted.outcome == Outcome::Exceeded
                        && acted.statement == confirmed.statement =>
                {
                    Some(format!(
                        "{} {} by {} done past a limit of the velocity brake, in {}, confirmed \
                         by {}: {}",
                        acted.weight,
                        acted.class,
                        acted.actor,
                        atomos_hexadecimal::encode(acted.statement),
                        confirmed.by,
                        confirmed.because
                    ))
                }
                _ => None,
            })
        })
        .collect()
}

/// What `ledger` alerts of as of `now` against `limits`, a sentence each:
/// an epoch begun a day ago or less, every statement whose last decision
/// left it blocked, and each count at half its limit or more -- the
/// project's, and each actor's -- in the catalogue's order. An act done
/// past a limit is history here; what reminds of it until it is confirmed
/// is [`unconfirmed`], over the project's record, where a confirmation is
/// written.
#[must_use]
pub fn alerts(ledger: &Ledger, limits: &Limits, now: &Reading) -> Vec<String> {
    let mut said = Vec::new();
    if let Some(cause) = ledger.unsound(now) {
        said.push(format!(
            "{} a day ago or less: no count is known, and every act counted is taken as past \
             its limit -- a holder of `full`'s done and said, anyone else's held",
            cause.said()
        ));
    }
    let mut decided: Vec<([u8; 32], Class)> = Vec::new();
    for entry in ledger.entries().iter().rev() {
        let Some(acted) = entry.acted() else { continue };
        if decided.contains(&(acted.statement, acted.class)) {
            continue;
        }
        decided.push((acted.statement, acted.class));
        if acted.outcome.blocked() {
            said.push(format!(
                "{} by {} blocked until approved -- `atomos approve {}`",
                acted.class.counted(acted.weight),
                acted.actor,
                atomos_hexadecimal::encode(acted.statement)
            ));
        }
    }
    let prior = prior(ledger);
    let ages = aged(&prior, now);
    let mut actors: Vec<&str> = ledger
        .entries()
        .iter()
        .filter_map(|entry| entry.acted().map(|acted| acted.actor.as_str()))
        .collect();
    actors.sort_unstable();
    actors.dedup();
    for class in Class::ALL {
        for window in Window::ALL {
            let whose = std::iter::once((Scope::Project, None))
                .chain(actors.iter().map(|actor| (Scope::Actor, Some(*actor))));
            for (scope, actor) in whose {
                let limit = limits.of(class, scope);
                let count = weighed(&prior, &ages, class, actor, window);
                if count >= limit.alerting(window) && count > 0 {
                    said.push(format!(
                        "{} by {} in the last {}, of a limit of {}",
                        class.counted(count),
                        actor.unwrap_or("every administrator"),
                        window.word(),
                        limit.over(window)
                    ));
                }
            }
        }
    }
    said
}

impl fmt::Display for Judgement {
    /// The act and its counts, as the journal says them:
    /// `12 administrator grants by nick (needs four eyes): 15 in the last
    /// hour of a limit of 3, ...`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} by {}",
            self.act.class.counted(self.act.weight),
            self.act.actor
        )?;
        if !self.act.objects.is_empty() {
            write!(formatter, " ({})", self.act.objects.join(", "))?;
        }
        match self.act.consent {
            Consent::FourEyes | Consent::Recovery => {
                write!(formatter, ", needing {}", self.act.consent.said())?;
            }
            Consent::Response => write!(formatter, ", a response")?,
            Consent::Counted => {}
        }
        if self.held {
            write!(formatter, ", {}", Rule::Held)?;
        }
        if let Some(cause) = self.unsound {
            return write!(
                formatter,
                ": {} a day ago or less, and no count is known",
                cause.said()
            );
        }
        let [actor_hour, actor_day, project_hour, project_day] = self.counts;
        write!(
            formatter,
            ": the actor's {} in the last hour of a limit of {} and {} in the last day of {}, \
             the project's {} of {} and {} of {}",
            actor_hour.with,
            actor_hour.limit,
            actor_day.with,
            actor_day.limit,
            project_hour.with,
            project_hour.limit,
            project_day.with,
            project_day.limit
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Act, Authority, Consent, Decided, Prior, Rule, Stage, alerts, confirmed, counted, judged,
        prior, record as recorded, unconfirmed, verdict, wanted,
    };
    use crate::class::Class;
    use crate::clock::{Boot, Reading};
    use crate::ledger::{Acted, Block, Cause, Ledger, Outcome, Record};
    use crate::limits::{Limit, Limits, Scope, Window};

    const HOUR: u64 = 3_600_000;

    fn at(since: u64) -> Reading {
        Reading {
            wall: 1_734_300_000_000 + i64::try_from(since).expect("small"),
            synchronised: true,
            boot: Some(Boot { id: [7; 16], since }),
            tpm: Some(since),
        }
    }

    /// `weight` grants by `actor`, who holds no `full`: blocked at the
    /// limit.
    fn act(actor: &str, weight: u64) -> Act {
        Act {
            class: Class::AdministratorGrants,
            actor: actor.to_owned(),
            authority: Authority::Scoped,
            weight,
            objects: Vec::new(),
            consent: Consent::Counted,
        }
    }

    fn record(ledger: &mut Ledger, since: u64, actor: &str, weight: u64, outcome: Outcome) {
        ledger
            .append(
                at(since),
                Record::Act(Acted {
                    class: Class::AdministratorGrants,
                    actor: actor.to_owned(),
                    weight,
                    objects: Vec::new(),
                    statement: [1; 32],
                    outcome,
                }),
            )
            .expect("appended");
    }

    fn limits() -> Limits {
        Limits::default()
            .with(
                Class::AdministratorGrants,
                Scope::Actor,
                Limit { hour: 4, day: 10 },
            )
            .with(
                Class::AdministratorGrants,
                Scope::Project,
                Limit { hour: 8, day: 20 },
            )
    }

    #[test]
    fn a_single_act_never_brakes_and_many_alert_then_block() {
        let ledger = Ledger::default();
        let now = at(0);
        let stage = |weight| judged(&ledger, &limits(), &now, act("nick", weight)).stage;
        assert_eq!(stage(1), Stage::Passed);
        // Half the hour's limit: alerted.
        assert_eq!(stage(2), Stage::Alerted);
        // The limit itself: still done.
        assert_eq!(stage(4), Stage::Alerted);
        // Past it: blocked, by its weight alone -- a publish of five grants.
        let blocked = judged(&ledger, &limits(), &now, act("nick", 5));
        assert_eq!(blocked.stage, Stage::Blocked);
        assert!(blocked.past());
        assert_eq!(blocked.wants(), Consent::FourEyes);
        assert_eq!(
            blocked.to_string(),
            "5 administrator grants by nick: the actor's 5 in the last hour of a limit of 4 and \
             5 in the last day of 10, the project's 5 of 8 and 5 of 20"
        );
        assert_eq!(
            [
                Stage::Passed,
                Stage::Alerted,
                Stage::Exceeded,
                Stage::Blocked
            ]
            .map(Stage::word),
            ["passed", "alerted", "exceeded", "blocked"]
        );
    }

    #[test]
    fn the_counts_are_the_actor_s_acts_done_and_every_actor_s_together() {
        let mut ledger = Ledger::default();
        record(&mut ledger, 0, "nick", 3, Outcome::Executed);
        record(&mut ledger, 0, "anna", 3, Outcome::Executed);
        // Another actor's refusal: blocked acts are not counted, and its
        // block holds dora alone.
        record(&mut ledger, 0, "dora", 9, Outcome::Blocked(Block::Count));
        record(
            &mut ledger,
            0,
            "ben",
            1,
            Outcome::Released {
                by: vec!["anna".to_owned(), "nick".to_owned()],
            },
        );
        let now = at(HOUR - 1);
        let grants = |actor, window, now: &Reading| {
            counted(&ledger, Class::AdministratorGrants, actor, window, now)
        };
        // Blocked acts are not done; released ones are.
        assert_eq!(grants(Some("nick"), Window::Hour, &now), 3);
        assert_eq!(grants(Some("ben"), Window::Hour, &now), 1);
        assert_eq!(grants(None, Window::Hour, &now), 7);
        assert_eq!(
            counted(
                &ledger,
                Class::AdministratorRemovals,
                None,
                Window::Hour,
                &now
            ),
            0
        );
        let judgement = judged(&ledger, &limits(), &now, act("nick", 2));
        assert_eq!(judgement.stage, Stage::Blocked);
        assert_eq!(
            (judgement.counts[0].before, judgement.counts[0].with),
            (3, 5)
        );
        assert_eq!(
            (judgement.counts[2].before, judgement.counts[2].with),
            (7, 9)
        );
        // A second actor alone is within their own limit, and past the
        // project's: many hands are counted together.
        let cleo = judged(&ledger, &limits(), &now, act("cleo", 2));
        assert_eq!(cleo.stage, Stage::Blocked);
        assert!(!cleo.counts[0].past() && cleo.counts[2].past());
        assert_eq!(
            judged(&ledger, &limits(), &now, act("cleo", 1)).stage,
            Stage::Alerted
        );
        // An hour on, by every clock: out of the hour, still in the day.
        let later = at(HOUR);
        assert_eq!(grants(Some("nick"), Window::Hour, &later), 0);
        assert_eq!(grants(Some("nick"), Window::Day, &later), 3);
        let judgement = judged(&ledger, &limits(), &later, act("nick", 2));
        assert_eq!(judgement.stage, Stage::Alerted);
        assert_eq!(judgement.counts[1].with, 5);
        // The day's limit holds the slow and steady.
        let tight = limits().with(
            Class::AdministratorGrants,
            Scope::Actor,
            Limit { hour: 4, day: 6 },
        );
        let slow = judged(&ledger, &tight, &later, act("nick", 4));
        assert_eq!(slow.stage, Stage::Blocked);
        assert_eq!(slow.counts[0].with, slow.counts[0].limit);
        assert_eq!(slow.counts[1].with, 7);
    }

    #[test]
    fn a_consent_blocks_whatever_the_count_and_a_response_never_is() {
        let ledger = Ledger::default();
        let now = at(0);
        let with = |consent, weight| Act {
            consent,
            objects: vec!["ben".to_owned()],
            ..act("nick", weight)
        };
        let four = judged(&ledger, &limits(), &now, with(Consent::FourEyes, 1));
        assert_eq!(four.stage, Stage::Blocked);
        assert_eq!(four.wants(), Consent::FourEyes);
        assert!(
            four.to_string()
                .starts_with("1 administrator grant by nick (ben), needing four eyes: "),
            "{four}"
        );
        let recovery = judged(&ledger, &limits(), &now, with(Consent::Recovery, 9));
        assert_eq!(recovery.wants(), Consent::Recovery);
        assert!(
            recovery
                .to_string()
                .contains(", needing the recovery key: ")
        );
        // A response past every limit: alerted, never blocked.
        let response = judged(&ledger, &limits(), &now, with(Consent::Response, 50));
        assert_eq!(response.stage, Stage::Alerted);
        assert_eq!(response.wants(), Consent::Response);
        assert!(
            response.to_string().contains(", a response: "),
            "{response}"
        );
        assert_eq!(
            judged(&ledger, &limits(), &now, with(Consent::Response, 1)).stage,
            Stage::Passed
        );
        // Containment is a response by its class, whatever it was asked.
        let contained = Act {
            class: Class::Containment,
            ..with(Consent::FourEyes, 50)
        };
        let contained = judged(&ledger, &limits(), &now, contained);
        assert_eq!(
            (contained.stage, contained.wants()),
            (Stage::Alerted, Consent::Response)
        );
        let unsound = Ledger::anew(b"x", at(0));
        assert_eq!(
            judged(&unsound, &limits(), &now, with(Consent::Response, 1)).stage,
            Stage::Alerted
        );
        assert_eq!(
            [
                Consent::Response,
                Consent::Counted,
                Consent::FourEyes,
                Consent::Recovery
            ]
            .map(Consent::said),
            [
                "a response, never blocked",
                "counted",
                "four eyes",
                "the recovery key"
            ]
        );
    }

    #[test]
    fn a_wall_clock_set_forward_shortens_no_window() {
        let mut ledger = Ledger::default();
        record(&mut ledger, 0, "nick", 4, Outcome::Executed);
        let mut now = at(60_000);
        now.wall += 2 * 86_400_000;
        assert_eq!(
            judged(&ledger, &limits(), &now, act("nick", 1)).stage,
            Stage::Blocked
        );
        // After a restart, with the TPM's clock not moved on.
        let restarted = Reading {
            boot: Some(Boot {
                id: [8; 16],
                since: 5,
            }),
            tpm: Some(60_000),
            ..now
        };
        assert_eq!(
            judged(&ledger, &limits(), &restarted, act("nick", 1)).stage,
            Stage::Blocked
        );
    }

    #[test]
    fn every_act_is_blocked_while_an_epoch_leaves_the_count_unknown() {
        let ledger = Ledger::anew(b"what did not read", at(0));
        let judgement = judged(&ledger, &limits(), &at(1), act("nick", 1));
        assert_eq!(judgement.stage, Stage::Blocked);
        assert!(matches!(judgement.unsound, Some(Cause::Unread { .. })));
        assert_eq!(judgement.wants(), Consent::FourEyes);
        assert_eq!(
            judgement.to_string(),
            "1 administrator grant by nick: the ledger did not read, and was put aside a day \
             ago or less, and no count is known"
        );
        assert_eq!(
            judged(&ledger, &limits(), &at(86_400_000), act("nick", 1)).stage,
            Stage::Passed
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn more_acts_counted_never_judge_an_act_more_leniently(
            weights in proptest::collection::vec(1u64..20, 0..12),
            extra in 1u64..20,
            weight in 1u64..20,
            since in 0u64..(2 * 86_400_000),
            other in proptest::bool::ANY,
            full in proptest::bool::ANY,
        ) {
            let authority = if full { Authority::Full } else { Authority::Scoped };
            let mut ledger = Ledger::default();
            for (step, each) in weights.iter().enumerate() {
                record(&mut ledger, step as u64, "nick", *each, Outcome::Executed);
            }
            let now = at(since);
            let act = Act { authority, ..act("nick", weight) };
            let before = judged(&ledger, &limits(), &now, act.clone()).stage;
            let actor = if other { "anna" } else { "nick" };
            record(&mut ledger, since, actor, extra, Outcome::Executed);
            let after = judged(&ledger, &limits(), &now, act).stage;
            proptest::prop_assert!(after >= before);
            // A holder of `full` is never blocked by a count.
            proptest::prop_assert!(!(full && after == Stage::Blocked));
        }
    }

    #[test]
    fn a_block_released_since_is_no_longer_said() {
        let mut ledger = Ledger::default();
        record(&mut ledger, 0, "ada", 9, Outcome::Blocked(Block::Count));
        assert!(alerts(&ledger, &limits(), &at(1))[0].contains("blocked until approved"));
        // Its last decision is what counts: released, it is said no more.
        record(
            &mut ledger,
            2,
            "ada",
            9,
            Outcome::Released {
                by: vec!["bert".to_owned(), "carl".to_owned()],
            },
        );
        let said = alerts(&ledger, &limits(), &at(3));
        assert!(
            said.iter().all(|alert| !alert.contains("blocked")),
            "{said:?}"
        );
    }

    #[test]
    fn a_judgement_said_to_a_writer_that_takes_nothing_fails_with_it() {
        struct Refusing;
        impl std::fmt::Write for Refusing {
            fn write_str(&mut self, _: &str) -> std::fmt::Result {
                Err(std::fmt::Error)
            }
        }
        let judgement = judged(&Ledger::default(), &limits(), &at(0), act("ada", 1));
        assert_eq!(
            std::fmt::write(&mut Refusing, format_args!("{judgement}")),
            Err(std::fmt::Error)
        );
    }

    #[test]
    fn what_alerts_is_every_count_at_half_its_limit_every_block_and_a_fresh_epoch() {
        let mut ledger = Ledger::default();
        assert_eq!(alerts(&ledger, &limits(), &at(0)), Vec::<String>::new());
        // One grant by ada: a quarter of her hour's limit, nothing said.
        record(&mut ledger, 0, "ada", 1, Outcome::Executed);
        assert_eq!(alerts(&ledger, &limits(), &at(1)), Vec::<String>::new());
        // Two more by her: half her hour's, said; the project's eight not.
        ledger
            .append(
                at(2),
                Record::Act(Acted {
                    class: Class::AdministratorGrants,
                    actor: "ada".to_owned(),
                    weight: 2,
                    objects: vec!["bert".to_owned(), "carl".to_owned()],
                    statement: [2; 32],
                    outcome: Outcome::Executed,
                }),
            )
            .expect("appended");
        assert_eq!(
            alerts(&ledger, &limits(), &at(3)),
            ["3 administrator grants by ada in the last hour, of a limit of 4"]
        );
        // A statement blocked, said with its digest; past the hour, the
        // hour's count is not.
        ledger
            .append(
                at(4),
                Record::Act(Acted {
                    class: Class::AdministratorGrants,
                    actor: "ada".to_owned(),
                    weight: 9,
                    objects: Vec::new(),
                    statement: [3; 32],
                    outcome: Outcome::Blocked(Block::Consent),
                }),
            )
            .expect("appended");
        let said = alerts(&ledger, &limits(), &at(2 * HOUR));
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains(&format!("`atomos approve {}`", "03".repeat(32))));
        // An epoch begun now comes first.
        ledger
            .append(at(2 * HOUR + 1), Record::Broken(Cause::Anchor))
            .expect("appended");
        let said = alerts(&ledger, &limits(), &at(2 * HOUR + 2));
        assert!(
            said[0].contains("every act counted is taken as past its limit"),
            "{said:?}"
        );
    }

    #[test]
    fn a_block_is_by_the_actor_s_own_count_or_for_a_consent() {
        let mut ledger = Ledger::default();
        let now = at(0);
        // Past the actor's own hour: by count.
        let own = judged(&ledger, &limits(), &now, act("nick", 5));
        assert_eq!(own.block(), Block::Count);
        // Wanting four eyes, below every limit: for a consent.
        let consenting = judged(
            &ledger,
            &limits(),
            &now,
            Act {
                consent: Consent::FourEyes,
                ..act("nick", 1)
            },
        );
        assert_eq!(consenting.stage, Stage::Blocked);
        assert_eq!(consenting.block(), Block::Consent);
        // Past the project's hour that others filled, nick's own kept: for
        // a consent -- nick did nothing another can remove him for.
        record(&mut ledger, 0, "anna", 4, Outcome::Executed);
        record(&mut ledger, 0, "ben", 4, Outcome::Executed);
        let crowded = judged(&ledger, &limits(), &now, act("nick", 1));
        assert_eq!(crowded.stage, Stage::Blocked);
        assert_eq!(crowded.block(), Block::Consent);
    }

    #[test]
    fn a_blocked_statement_wants_four_eyes_at_least_whatever_its_counts_now() {
        // The security review, finding 2: a statement blocked before whose
        // counts have fallen since wants four eyes, never what its count
        // alone would ask -- nothing, which an approval nobody signed gave.
        let ledger = Ledger::default();
        let now = at(0);
        let judge = |consent| {
            judged(
                &ledger,
                &limits(),
                &now,
                Act {
                    consent,
                    ..act("nick", 1)
                },
            )
        };
        assert_eq!(wanted(&[]), Consent::FourEyes);
        assert_eq!(wanted(&[judge(Consent::Counted)]), Consent::FourEyes);
        assert_eq!(wanted(&[judge(Consent::Response)]), Consent::FourEyes);
        assert_eq!(
            wanted(&[judge(Consent::Counted), judge(Consent::Recovery)]),
            Consent::Recovery
        );
    }

    #[test]
    fn a_decision_is_recorded_act_by_act_a_response_as_responded() {
        let now = at(0);
        let ledger = Ledger::default();
        let judgements = [
            judged(&ledger, &limits(), &now, act("nick", 5)),
            judged(
                &ledger,
                &limits(),
                &now,
                Act {
                    consent: Consent::Response,
                    ..act("nick", 1)
                },
            ),
            judged(
                &ledger,
                &limits(),
                &now,
                Act {
                    consent: Consent::FourEyes,
                    ..act("nick", 1)
                },
            ),
        ];
        let outcomes = |decided: &Decided| {
            let mut ledger = Ledger::default();
            recorded(&mut ledger, ([4; 32], &judgements), decided, now).map(|()| {
                ledger
                    .entries()
                    .iter()
                    .filter_map(|entry| entry.acted().map(|acted| acted.outcome.clone()))
                    .collect::<Vec<_>>()
            })
        };
        assert_eq!(
            outcomes(&Decided::Blocked).expect("recorded"),
            [
                Outcome::Blocked(Block::Count),
                Outcome::Blocked(Block::Consent),
                Outcome::Blocked(Block::Consent)
            ]
        );
        assert_eq!(
            outcomes(&Decided::Done).expect("recorded"),
            [Outcome::Executed, Outcome::Responded, Outcome::Executed]
        );
        let by = vec!["anna".to_owned()];
        let released = Outcome::Released { by: by.clone() };
        assert_eq!(
            outcomes(&Decided::Released(by.clone())).expect("recorded"),
            [released.clone(), Outcome::Responded, released]
        );
        let planned = Outcome::Planned { by: by.clone() };
        assert_eq!(
            outcomes(&Decided::Planned(by)).expect("recorded"),
            [planned.clone(), Outcome::Responded, planned]
        );
        // Approved by nobody: refused, as the ledger cannot say it.
        assert!(outcomes(&Decided::Released(Vec::new())).is_err());
    }

    /// Requirement: D-20261224-1452 and decision 0418 item 3 -- no count
    /// blocks a holder of `full`: past every limit, their act is exceeded
    /// (done, counted, recorded); anyone else is blocked at the limit; a
    /// response is never blocked; a consent blocks both. Technique: a
    /// decision table over authority, count (below half, half, at, past,
    /// far past) and consent, for every class. Oracle: decision 0097 as
    /// amended by 0418.
    #[test]
    fn no_count_blocks_a_holder_of_full_and_everyone_else_is_blocked_at_the_limit() {
        let ledger = Ledger::default();
        let now = at(0);
        for class in Class::ALL {
            let limits = Limits::default()
                .with(class, Scope::Actor, Limit { hour: 4, day: 10 })
                .with(class, Scope::Project, Limit { hour: 8, day: 20 });
            let judge = |authority, weight, consent| {
                judged(
                    &ledger,
                    &limits,
                    &now,
                    Act {
                        class,
                        authority,
                        consent,
                        ..act("nick", weight)
                    },
                )
            };
            let response = class.is_response();
            for (weight, consent, full, scoped) in [
                (1, Consent::Counted, Stage::Passed, Stage::Passed),
                (2, Consent::Counted, Stage::Alerted, Stage::Alerted),
                (4, Consent::Counted, Stage::Alerted, Stage::Alerted),
                (5, Consent::Counted, Stage::Exceeded, Stage::Blocked),
                (500, Consent::Counted, Stage::Exceeded, Stage::Blocked),
                (1, Consent::FourEyes, Stage::Blocked, Stage::Blocked),
                (1, Consent::Recovery, Stage::Blocked, Stage::Blocked),
                (500, Consent::Response, Stage::Alerted, Stage::Alerted),
                (1, Consent::Response, Stage::Passed, Stage::Passed),
            ] {
                // A class that is a response is one, whatever it was asked.
                let expected = |stage| match (response, weight) {
                    (true, 1) => Stage::Passed,
                    (true, _) => Stage::Alerted,
                    (false, _) => stage,
                };
                assert_eq!(
                    [Authority::Full, Authority::Scoped]
                        .map(|authority| judge(authority, weight, consent).stage),
                    [expected(full), expected(scoped)],
                    "{class} {weight} {consent:?}"
                );
            }
            if response {
                continue;
            }
            // Past the limit, the holder of `full` wants nothing more than
            // its count; anyone else four eyes. Both meet the same rule.
            let exceeded = judge(Authority::Full, 5, Consent::Counted);
            let blocked = judge(Authority::Scoped, 5, Consent::Counted);
            assert_eq!(exceeded.wants(), Consent::Counted);
            assert_eq!(blocked.wants(), Consent::FourEyes);
            assert_eq!(exceeded.rule(), blocked.rule());
            assert_eq!(
                exceeded.rule().map(|rule| rule.to_string()).as_deref(),
                Some("the actor's limit of 4 in the last hour, at 5")
            );
            assert_eq!(
                (exceeded.block(), blocked.block()),
                (Block::Consent, Block::Count)
            );
        }
    }

    /// Requirement: decision 0418 item 3 -- an act of a holder of `full`
    /// past a limit is done and recorded as exceeded, counted as any act
    /// done, and said; an epoch begun leaves no count known, and a holder
    /// of `full`'s act is exceeded then too. Technique: state transition
    /// over a ledger. Oracle: decision 0097 as amended by 0418.
    #[test]
    fn an_exceeded_act_is_recorded_so_counted_and_said() {
        let mut ledger = Ledger::default();
        let full = |weight| Act {
            authority: Authority::Full,
            ..act("nick", weight)
        };
        let judgement = judged(&ledger, &limits(), &at(0), full(5));
        assert_eq!(judgement.stage, Stage::Exceeded);
        recorded(&mut ledger, ([9; 32], &[judgement]), &Decided::Done, at(0)).expect("recorded");
        assert_eq!(
            ledger.entries()[0].acted().map(|acted| &acted.outcome),
            Some(&Outcome::Exceeded)
        );
        assert_eq!(
            counted(
                &ledger,
                Class::AdministratorGrants,
                Some("nick"),
                Window::Hour,
                &at(1)
            ),
            5
        );
        // The machine's alerts keep it as history, and no reminder a
        // machine cannot close: a confirmation is written to the project's
        // record alone.
        assert!(
            alerts(&ledger, &limits(), &at(1))
                .iter()
                .all(|alert| !alert.contains("done past a limit")),
            "{ledger:?}"
        );
        let said = unconfirmed(&ledger);
        let statement = "09".repeat(32);
        assert!(
            said.contains(&format!(
                "5 administrator grants by nick done past a limit of the velocity brake, in \
                 {statement}, open until one administrator who holds `full` confirms it -- \
                 `atomos admin confirm --statement {statement} --because <why>`"
            )),
            "{said:?}"
        );
        // Confirmed by a holder of `full`, the actor too: no longer said,
        // and recorded still.
        let mut closed = ledger.clone();
        closed
            .append(
                at(1),
                Record::Confirmed(crate::ledger::Confirmed {
                    statement: [9; 32],
                    by: "nick".to_owned(),
                    signature: "AAAA".to_owned(),
                    because: "the second site's twelve keys".to_owned(),
                }),
            )
            .expect("appended");
        assert_eq!(unconfirmed(&closed), Vec::<String>::new());
        assert_eq!(
            counted(
                &closed,
                Class::AdministratorGrants,
                Some("nick"),
                Window::Hour,
                &at(2)
            ),
            5
        );
        // An epoch begun: no count known, every limit met.
        ledger
            .append(at(2), Record::Broken(Cause::Anchor))
            .expect("appended");
        let unknown = judged(&ledger, &limits(), &at(3), full(1));
        assert_eq!(unknown.stage, Stage::Exceeded);
        assert_eq!(unknown.rule(), Some(Rule::Epoch(Cause::Anchor)));
        assert_eq!(
            judged(&ledger, &limits(), &at(3), act("nick", 1)).stage,
            Stage::Blocked
        );
        // Passed or alerted, nothing is met.
        assert_eq!(
            judged(&Ledger::default(), &limits(), &at(0), full(1)).rule(),
            None
        );
    }

    /// Verifies: REQ-UPDATE-283. Technique: partition -- an act closed, one
    /// open, and a confirmation of a statement no act past a limit holds.
    /// Oracle: decision 0418 item 4 -- every other administrator is told of
    /// the act, closed or not, with who closed it and why: a closed act is
    /// told whenever it was closed, and no reminder is said of it.
    #[test]
    fn a_confirmed_act_is_told_with_who_closed_it_and_why() {
        let mut ledger = Ledger::default();
        let full = Act {
            authority: Authority::Full,
            ..act("nick", 5)
        };
        let judgement = judged(&ledger, &limits(), &at(0), full);
        assert_eq!(judgement.stage, Stage::Exceeded);
        recorded(&mut ledger, ([9; 32], &[judgement]), &Decided::Done, at(0)).expect("recorded");
        assert_eq!(confirmed(&ledger), Vec::<String>::new());
        for statement in [[8; 32], [9; 32]] {
            ledger
                .append(
                    at(HOUR),
                    Record::Confirmed(crate::ledger::Confirmed {
                        statement,
                        by: "nick".to_owned(),
                        signature: "AAAA".to_owned(),
                        because: "the second site's twelve keys".to_owned(),
                    }),
                )
                .expect("appended");
        }
        let told = format!(
            "5 administrator grants by nick done past a limit of the velocity brake, in {}, \
             confirmed by nick: the second site's twelve keys",
            "09".repeat(32)
        );
        assert_eq!(confirmed(&ledger), [told]);
        assert_eq!(unconfirmed(&ledger), Vec::<String>::new());
    }

    /// Requirement: the coordinator's ruling of 2026-12-27 20:45 and Q-481
    /// -- an actor without `full` who passes a limit stays blocked for that
    /// class until one holder of `full` lifts the block: the window that
    /// slides on lifts nothing; a holder of `full` is never held; a
    /// response is never blocked. Technique: state transition through the
    /// one function (counted, alerting, blocked, held, lifted). Oracle: the
    /// ruling.
    #[test]
    fn a_block_stays_when_the_window_slides_and_goes_when_a_holder_of_full_lifts_it() {
        const DAY: u64 = 86_400_000;
        let limits = limits();
        let grant = |actor: &str, weight, authority| Act {
            authority,
            ..act(actor, weight)
        };
        let mut log: Vec<(u64, Prior<'_>)> = vec![(
            0,
            Prior::Done {
                class: Class::AdministratorGrants,
                actor: "ben",
                weight: 4,
            },
        )];
        let refused = verdict(&limits, &log, grant("ben", 1, Authority::Scoped), &1);
        assert_eq!(refused.stage, Stage::Blocked);
        assert!(!refused.held);
        log.push((
            1,
            Prior::Refused {
                class: Class::AdministratorGrants,
                actor: "ben",
            },
        ));
        // Two days on, out of every window: still held, by the rule named.
        let later = verdict(
            &limits,
            &log,
            grant("ben", 1, Authority::Scoped),
            &(2 * DAY),
        );
        assert_eq!(later.counts[1].before, 0);
        assert_eq!((later.stage, later.held), (Stage::Blocked, true));
        assert_eq!(later.rule(), Some(Rule::Held));
        assert_eq!(later.wants(), Consent::FourEyes);
        assert_eq!(later.block(), Block::Count);
        assert!(
            later
                .to_string()
                .contains(", its actor blocked for the class since"),
            "{later}"
        );
        // Another class, and another actor, are not held.
        let other = Act {
            class: Class::Weakenings,
            ..grant("ben", 1, Authority::Scoped)
        };
        assert_eq!(
            verdict(&limits, &log, other, &(2 * DAY)).stage,
            Stage::Passed
        );
        assert_eq!(
            verdict(
                &limits,
                &log,
                grant("cleo", 1, Authority::Scoped),
                &(2 * DAY)
            )
            .stage,
            Stage::Passed
        );
        // Nobody holds a holder of `full`, nor a response.
        let full = verdict(&limits, &log, grant("ben", 1, Authority::Full), &(2 * DAY));
        assert_eq!((full.stage, full.held), (Stage::Passed, false));
        let response = Act {
            consent: Consent::Response,
            ..grant("ben", 1, Authority::Scoped)
        };
        assert_eq!(
            verdict(&limits, &log, response, &(2 * DAY)).stage,
            Stage::Passed
        );
        // Lifted: judged anew.
        log.push((
            2 * DAY,
            Prior::Lifted {
                class: Class::AdministratorGrants,
                actor: "ben",
            },
        ));
        let lifted = verdict(
            &limits,
            &log,
            grant("ben", 1, Authority::Scoped),
            &(2 * DAY + 1),
        );
        assert_eq!((lifted.stage, lifted.held), (Stage::Passed, false));
        // Refused again, held again.
        log.push((
            2 * DAY + 2,
            Prior::Refused {
                class: Class::AdministratorGrants,
                actor: "ben",
            },
        ));
        assert!(
            verdict(
                &limits,
                &log,
                grant("ben", 1, Authority::Scoped),
                &(3 * DAY)
            )
            .held
        );
    }

    /// Requirement: decision 0097 -- the sliding windows: an act an hour
    /// before, to the millisecond, is out of the hour and in the day; a
    /// millisecond less, in both; a day before, out of both. Technique:
    /// boundary value analysis at each window's edge. Oracle: 0097's
    /// windows, as long as their names say.
    #[test]
    fn an_act_at_a_window_s_edge_is_counted_on_one_side_alone() {
        const DAY: u64 = 86_400_000;
        let at_edge = |age: u64| {
            let log = [(
                0_u64,
                Prior::Done {
                    class: Class::AdministratorGrants,
                    actor: "nick",
                    weight: 3,
                },
            )];
            verdict(&limits(), &log, act("nick", 1), &age)
                .counts
                .map(|count| count.before)
        };
        assert_eq!(at_edge(HOUR - 1), [3, 3, 3, 3]);
        assert_eq!(at_edge(HOUR), [0, 3, 0, 3]);
        assert_eq!(at_edge(DAY - 1), [0, 3, 0, 3]);
        assert_eq!(at_edge(DAY), [0, 0, 0, 0]);
    }

    /// The ledger's entries as the one function reads them: an act done
    /// counts, one blocked by its count is a refusal -- carried forward
    /// too -- an epoch is one, and an act blocked for a consent is
    /// nothing.
    #[test]
    fn a_ledger_is_read_as_acts_done_refusals_and_epochs() {
        let mut ledger = Ledger::default();
        record(&mut ledger, 0, "nick", 2, Outcome::Exceeded);
        record(&mut ledger, 1, "anna", 9, Outcome::Blocked(Block::Count));
        record(&mut ledger, 2, "ben", 9, Outcome::Blocked(Block::Consent));
        ledger
            .append(
                at(3),
                Record::Carried(Acted {
                    class: Class::Weakenings,
                    actor: "cleo".to_owned(),
                    weight: 1,
                    objects: Vec::new(),
                    statement: [5; 32],
                    outcome: Outcome::Blocked(Block::Count),
                }),
            )
            .expect("appended");
        ledger
            .append(at(4), Record::Broken(Cause::Clock))
            .expect("appended");
        let read: Vec<Prior<'_>> = prior(&ledger).into_iter().map(|(_, what)| what).collect();
        assert_eq!(
            read,
            [
                Prior::Done {
                    class: Class::AdministratorGrants,
                    actor: "nick",
                    weight: 2
                },
                Prior::Refused {
                    class: Class::AdministratorGrants,
                    actor: "anna"
                },
                Prior::Refused {
                    class: Class::Weakenings,
                    actor: "cleo"
                },
                Prior::Epoch(Cause::Clock),
            ]
        );
        // Each rule a refusal names, said.
        assert_eq!(
            Rule::Consent(Consent::FourEyes).to_string(),
            "wanting four eyes"
        );
        assert_eq!(
            Rule::Epoch(Cause::Clock).to_string(),
            "every limit, as no count is known: the TPM's clock went back a day ago or less"
        );
    }

    /// An act of a holder of `full` that wants a consent meets the consent
    /// first.
    #[test]
    fn a_consent_is_the_rule_a_blocked_act_meets_first() {
        let judgement = judged(
            &Ledger::default(),
            &limits(),
            &at(0),
            Act {
                authority: Authority::Full,
                consent: Consent::Recovery,
                ..act("nick", 9)
            },
        );
        assert_eq!(judgement.stage, Stage::Blocked);
        assert_eq!(judgement.rule(), Some(Rule::Consent(Consent::Recovery)));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Requirement: the coordinator's ruling D1 (a) of 2026-12-29 19:13
        /// -- the verdict is a function of its inputs alone: the same log
        /// gives the same verdict whoever calls and whatever the wall clock
        /// reads. Technique: metamorphic -- every time moved by one offset,
        /// and the log read by a machine's readings in place of a
        /// register's times, give the same verdict, an epoch among the
        /// acts or not; acts older than a day change nothing. Oracle: the
        /// relation.
        #[test]
        fn the_verdict_is_a_function_of_the_log_alone(
            acts in proptest::collection::vec((0u64..(2 * 86_400_000), 1u64..6, 0usize..3), 0..12),
            weight in 1u64..6,
            offset in 0u64..(1u64 << 40),
            full in proptest::bool::ANY,
            refused in proptest::option::of(0usize..3),
            begun in proptest::option::of(0u64..(2 * 86_400_000)),
        ) {
            const NAMES: [&str; 3] = ["nick", "anna", "ben"];
            let now = 2 * 86_400_000;
            let mut log: Vec<(u64, Prior<'_>)> = acts
                .iter()
                .map(|(made, weight, who)| {
                    (*made, Prior::Done { class: Class::AdministratorGrants, actor: NAMES[*who], weight: *weight })
                })
                .collect();
            if let Some(who) = refused {
                log.push((0, Prior::Refused { class: Class::AdministratorGrants, actor: NAMES[who] }));
            }
            if let Some(made) = begun {
                log.push((made, Prior::Epoch(crate::ledger::Cause::Unread { ledger: [7; 32] })));
            }
            log.sort_by_key(|(made, _)| *made);
            let authority = if full { Authority::Full } else { Authority::Scoped };
            let act = Act { authority, ..act("nick", weight) };
            let judged_at = |log: &[(u64, Prior<'_>)], now: u64| verdict(&limits(), log, act.clone(), &now);
            let verdict_here = judged_at(&log, now);
            // Moved by one offset: the same.
            let moved: Vec<(u64, Prior<'_>)> = log.iter().map(|(made, what)| (made + offset, *what)).collect();
            proptest::prop_assert_eq!(&judged_at(&moved, now + offset), &verdict_here);
            // Read at a machine's readings in one boot: the same.
            let read: Vec<(Reading, Prior<'_>)> = log.iter().map(|(made, what)| (at(*made), *what)).collect();
            proptest::prop_assert_eq!(&verdict(&limits(), &read, act.clone(), &at(now)), &verdict_here);
            // Acts older than the day, done: nothing changes.
            let mut older = vec![(0, Prior::Done { class: Class::AdministratorGrants, actor: "nick", weight: 50 })];
            older.extend(log.iter().map(|(made, what)| (made + 86_400_000, *what)));
            proptest::prop_assert_eq!(
                &judged_at(&older, now + 86_400_000),
                &verdict_here
            );
        }
    }
}

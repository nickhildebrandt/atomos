// SPDX-License-Identifier: Apache-2.0

//! An act judged: counted against its class's limits from the executor's
//! ledger, as of now, and passed, alerted or blocked (decision 0097).
//!
//! The count is the weight of the class's acts that were done -- executed,
//! responded, planned or released; a blocked one was not -- in the window
//! ending now, the hour's and the day's, each sliding, each as long ago as
//! the least of the clocks says ([`crate::ledger::Ledger::ages`]); one count
//! of the actor's own acts, and one of every actor's together, the
//! project's. With the act's own weight added:
//!
//! | The count | An administrator of full rights | Anyone else |
//! | --- | --- | --- |
//! | below half the limit in every window and scope | passed | passed |
//! | half a limit or more in one, and every limit kept | passed, and alerted | passed, and alerted |
//! | past a limit in one, or unknown | **exceeded**: passed, said, alerted until a second administrator acknowledges it | blocked, until approved |
//!
//! **No count ever blocks an administrator of full rights** (the owner,
//! 2026-12-24 14:52, translated from the German: "never hard blocks for
//! administrators"): many
//! security-critical acts in a row may be a real and urgent emergency, and
//! braking the one who answers it helps only the intruder. Past a limit
//! their act passes, is said at the act -- what, how many, since when --
//! recorded as exceeded, and stays an alert to every other administrator
//! until a second acknowledges it ([`crate::ledger::Record::Acknowledged`]).
//! **Everyone else** -- scoped rights, services, devices ([`Authority`]) --
//! is blocked at the limit, as before.
//!
//! An act may need more than its count ([`Consent`]): four eyes where
//! several administrators are trusted, or the recovery key's signature --
//! the closed list of what is especially critical, whatever its number
//! ([`crate::critical`]). Such an act is blocked until an approval gives it,
//! whatever its count and whoever makes it. A **response** -- a key revoked
//! by its own holder, a containment -- is counted and never blocked:
//! braking the defenders helps only the intruder.
//!
//! There is no stage that slows: a slowed act is a waiting time, and atomos
//! has none (the owner, 2026-12-16). Nor does a blocked act pass by itself
//! once its window has moved on: what was blocked stays blocked until
//! administrators approve it, as waiting is no release. While an epoch
//! begun a day ago or less ([`Ledger::unsound`]) leaves the count unknown,
//! every counted act is taken as past its limit: blocked for anyone else,
//! exceeded for an administrator of full rights.

use std::fmt;

use crate::class::Class;
use crate::clock::Reading;
use crate::ledger::{Acted, Block, Cause, Ledger, Outcome, Record};
use crate::limits::{Limits, Scope, Window};

/// What the actor holds where the act takes effect: whether a count can
/// stop them (the owner, 2026-12-24 14:52).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Authority {
    /// The right `full` (decision 0096): an owner of the project, whom no
    /// count blocks -- past a limit, warned, recorded and alerted until a
    /// second administrator acknowledges it.
    Full,
    /// Anyone else: an administrator of scoped rights (`rollout`, `enrol`,
    /// `diagnostics`, `lock`), a service, a device -- blocked at the limit.
    Scoped,
}

/// Acts of one class by one actor, to be judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Act {
    /// Their class.
    pub class: Class,
    /// Who makes them: an administrator, a service or a device, by name.
    pub actor: String,
    /// What the actor holds where the acts take effect.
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
    /// Nothing: blocked only past a limit.
    Counted,
    /// Four eyes -- the actor and a co-signer, or two others -- or the
    /// recovery key; the one where there is one
    /// ([`crate::approval::Approvers::consent`]). An executor asks it only
    /// where several administrators are trusted ([`crate::critical`]); a
    /// statement blocked by its count asks it of whoever releases it.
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
    /// by an administrator of full rights: done, said at the act, and an
    /// alert to every other administrator until a second acknowledges it.
    Exceeded,
    /// Past a limit, or counted against an epoch begun a day ago or less,
    /// by anyone else, or wanting a consent: not done until approved.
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

/// An act, judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judgement {
    /// The act.
    pub act: Act,
    /// Its counts: the actor's hour and day, then the project's.
    pub counts: [Count; 4],
    /// The epoch begun a day ago or less, where one was: no count is known.
    pub unsound: Option<Cause>,
    /// How long ago, in milliseconds by the least of the clocks, the
    /// actor's first act of the class counted in the last day was made:
    /// since when they act so; none where this is their first.
    pub since: Option<u64>,
    /// What it is.
    pub stage: Stage,
}

impl Judgement {
    /// Whether a count is past its limit.
    #[must_use]
    pub fn past(&self) -> bool {
        self.counts.iter().any(Count::past)
    }

    /// Which of its limits it is past, as the one who signs for it is
    /// told: `the actor's limit of 4 in the last hour, at 5`, the narrower
    /// first, joined by `; `; where an epoch begun a day ago or less leaves
    /// no count known, that instead.
    #[must_use]
    pub fn passed(&self) -> String {
        if let Some(cause) = self.unsound {
            return format!(
                "every limit, as no count is known: {} a day ago or less",
                cause.said()
            );
        }
        self.counts
            .iter()
            .filter(|count| count.past())
            .map(|count| {
                format!(
                    "the {}'s limit of {} in the last {}, at {}",
                    count.scope.word(),
                    count.limit,
                    count.window.word(),
                    count.with
                )
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// What an approval has to give it: its own consent, and four eyes at
    /// least where it is blocked by its count or an epoch -- never for an
    /// administrator of full rights, whom no count blocks.
    #[must_use]
    pub fn wants(&self) -> Consent {
        let counted =
            if self.act.authority == Authority::Scoped && (self.past() || self.unsound.is_some()) {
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
    /// the actor's limit in either window, where the actor is not of full
    /// rights, whom no count blocks -- or for a consent: its kind's, the
    /// project's count, an epoch, or another act of its statement (the
    /// security review, finding 8).
    #[must_use]
    pub fn block(&self) -> Block {
        let own = self.act.authority == Authority::Scoped
            && self
                .counts
                .iter()
                .any(|count| count.scope == Scope::Actor && count.past());
        if own { Block::Count } else { Block::Consent }
    }
}

/// What an approval has to give a statement whose acts were judged as
/// `judgements`, once something blocks it: the most any act wants, and
/// four eyes at least -- an
/// approval is asked only of what is blocked or open, so that a statement
/// blocked at an earlier pass, whose counts have since fallen, is never
/// released on less (the security review, finding 2). Four eyes are the
/// one administrator where there is one ([`crate::approval::required`]).
/// The one rule the executor and the actor's own command line apply.
#[must_use]
pub fn wanted(judgements: &[Judgement]) -> Consent {
    judgements
        .iter()
        .map(Judgement::wants)
        .fold(Consent::FourEyes, Consent::max)
}

/// Each act `ledger` holds of the statement `statement` executed past a
/// limit, judged again as it was when it was made -- against the entries
/// before it, at its moment, under `limits` -- and said as of `now`: how
/// many, past which limit, and since when, the actor's first act of its
/// class in the day before it measured from `now`. What a second person is
/// shown before their signature acknowledges it (the review of
/// brakeadmins, finding 3).
#[must_use]
pub fn rejudged(
    ledger: &Ledger,
    limits: &Limits,
    statement: &[u8; 32],
    now: &Reading,
) -> Vec<Judgement> {
    let ages = ledger.ages(now);
    ledger
        .entries()
        .iter()
        .enumerate()
        .filter_map(|(place, entry)| {
            let acted = entry.acted()?;
            (acted.statement == *statement && acted.outcome == Outcome::Exceeded).then(|| {
                let act = Act {
                    class: acted.class,
                    actor: acted.actor.clone(),
                    authority: Authority::Full,
                    weight: acted.weight,
                    objects: acted.objects.clone(),
                    consent: Consent::Counted,
                };
                let then = judged(&ledger.before(place), limits, &entry.at, act);
                Judgement {
                    since: Some(then.since.unwrap_or_default() + ages[place]),
                    stage: Stage::Exceeded,
                    ..then
                }
            })
        })
        .collect()
}

/// The acts `ledger` holds of the statement `statement`, each class as it
/// was decided last, oldest first: what an approval acknowledging it names,
/// as the executor and the project's record both read it. Each is an
/// owner's -- only an owner's act is executed past a limit -- and counted.
#[must_use]
pub fn stated(ledger: &Ledger, statement: &[u8; 32]) -> Vec<Act> {
    let mut acts: Vec<Act> = Vec::new();
    for acted in ledger
        .entries()
        .iter()
        .rev()
        .filter_map(crate::ledger::Entry::acted)
        .filter(|acted| acted.statement == *statement)
    {
        if !acts.iter().any(|act| act.class == acted.class) {
            acts.push(Act {
                class: acted.class,
                actor: acted.actor.clone(),
                authority: Authority::Full,
                weight: acted.weight,
                objects: acted.objects.clone(),
                consent: Consent::Counted,
            });
        }
    }
    acts.reverse();
    acts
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

/// `act`, judged against `ledger` and `limits` as of `now`.
#[must_use]
pub fn judged(ledger: &Ledger, limits: &Limits, now: &Reading, mut act: Act) -> Judgement {
    if act.class.is_response() {
        act.consent = Consent::Response;
    }
    let ages = ledger.ages(now);
    let mut counts = Vec::with_capacity(4);
    for scope in Scope::ALL {
        let limit = limits.of(act.class, scope);
        let actor = match scope {
            Scope::Actor => Some(act.actor.as_str()),
            Scope::Project => None,
        };
        for window in Window::ALL {
            let before = weighed(ledger, &ages, act.class, actor, window);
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
    let unsound = ledger.unsound(now);
    let past = counts.iter().any(Count::past);
    let alerting = counts.iter().any(Count::alerting);
    let over = past || unsound.is_some();
    let stage = match act.consent {
        Consent::Response if over || alerting => Stage::Alerted,
        Consent::FourEyes | Consent::Recovery => Stage::Blocked,
        Consent::Counted if over => match act.authority {
            Authority::Full => Stage::Exceeded,
            Authority::Scoped => Stage::Blocked,
        },
        Consent::Counted if alerting => Stage::Alerted,
        Consent::Response | Consent::Counted => Stage::Passed,
    };
    let since = first(ledger, &ages, act.class, &act.actor);
    Judgement {
        act,
        counts,
        unsound,
        since,
        stage,
    }
}

/// How long ago `actor`'s first act of `class` counted in the last day was
/// made, the entries' ages known: none where there is none.
fn first(ledger: &Ledger, ages: &[u64], class: Class, actor: &str) -> Option<u64> {
    ledger
        .entries()
        .iter()
        .zip(ages)
        .filter_map(|(entry, age)| match &entry.record {
            Record::Act(acted)
                if acted.class == class
                    && acted.actor == actor
                    && acted.outcome.done()
                    && *age < Window::Day.milliseconds() =>
            {
                Some(*age)
            }
            _ => None,
        })
        .max()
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
    weighed(ledger, &ledger.ages(now), class, actor, window)
}

/// What `ledger` alerts of as of `now` against `limits`, a sentence each:
/// an epoch begun a day ago or less, every statement whose last decision
/// left it blocked, every act executed past a limit that no second
/// administrator acknowledged, and each count at half its limit or more --
/// the project's, and each actor's -- in the catalogue's order.
#[must_use]
pub fn alerts(ledger: &Ledger, limits: &Limits, now: &Reading) -> Vec<String> {
    let mut said = Vec::new();
    if let Some(cause) = ledger.unsound(now) {
        said.push(format!(
            "{} a day ago or less: no count is known, and every act counted is taken as past \
             its limit -- an owner's executed and alerted, anyone else's held for an approval",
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
                hex::encode(acted.statement)
            ));
        }
    }
    for acted in ledger.unacknowledged() {
        said.push(format!(
            "{} by {} executed past its limit, open until a second administrator \
             acknowledges it -- `atomos approve {}`",
            acted.class.counted(acted.weight),
            acted.actor,
            hex::encode(acted.statement)
        ));
    }
    let ages = ledger.ages(now);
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
                let count = weighed(ledger, &ages, class, actor, window);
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

/// What [`counted`] says, the entries' ages known.
fn weighed(
    ledger: &Ledger,
    ages: &[u64],
    class: Class,
    actor: Option<&str>,
    window: Window,
) -> u64 {
    ledger
        .entries()
        .iter()
        .zip(ages)
        .filter_map(|(entry, age)| match &entry.record {
            Record::Act(acted)
                if acted.class == class
                    && actor.is_none_or(|actor| acted.actor == actor)
                    && acted.outcome.done()
                    && *age < window.milliseconds() =>
            {
                Some(acted.weight)
            }
            _ => None,
        })
        .fold(0, u64::saturating_add)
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
        let since = match (self.stage, self.since) {
            (Stage::Exceeded, Some(ago)) if ago < 60_000 => {
                ", the first of them in the last day under a minute ago".to_owned()
            }
            (Stage::Exceeded, Some(ago)) => format!(
                ", the first of them in the last day {} minute(s) ago",
                ago / 60_000
            ),
            _ => String::new(),
        };
        if let Some(cause) = self.unsound {
            return write!(
                formatter,
                ": {} a day ago or less, and no count is known{since}",
                cause.said()
            );
        }
        let [actor_hour, actor_day, project_hour, project_day] = self.counts;
        write!(
            formatter,
            ": the actor's {} in the last hour of a limit of {} and {} in the last day of {}, \
             the project's {} of {} and {} of {}{since}",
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
        Act, Authority, Consent, Decided, Judgement, Stage, alerts, counted, judged,
        record as recorded, rejudged, stated, wanted,
    };
    use crate::class::Class;
    use crate::clock::{Boot, Reading};
    use crate::ledger::{Acted, Block, Cause, Ledger, Outcome, Record};
    use crate::limits::{Limit, Limits, Scope, Window};

    const HOUR: u64 = 3_600_000;
    const MINUTE: u64 = 60_000;

    fn at(since: u64) -> Reading {
        Reading {
            wall: 1_734_300_000_000 + i64::try_from(since).expect("small"),
            synchronised: true,
            boot: Some(Boot { id: [7; 16], since }),
            tpm: Some(since),
        }
    }

    /// `weight` grants by `actor`, of scoped rights: blocked at the limit.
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

    /// Verifies: REQ-UPDATE-94, REQ-UPDATE-95. Technique: boundary. Oracle: specification.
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

    /// Verifies: REQ-UPDATE-94. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn the_counts_are_the_actor_s_acts_done_and_every_actor_s_together() {
        let mut ledger = Ledger::default();
        record(&mut ledger, 0, "nick", 3, Outcome::Executed);
        record(&mut ledger, 0, "anna", 3, Outcome::Executed);
        record(&mut ledger, 0, "nick", 9, Outcome::Blocked(Block::Count));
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

    /// Verifies: REQ-UPDATE-95. Technique: decision-table. Oracle: specification.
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
        /// Verifies: REQ-UPDATE-94. Technique: property, metamorphic. Oracle: relation (more acts
        /// counted never judge an act more leniently).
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
            // An administrator of full rights is never blocked by a count.
            proptest::prop_assert!(!(full && after == Stage::Blocked));
        }
    }

    /// Requirement: the owner, 2026-12-24 14:52 -- no count and no day's
    /// limit ever blocks an administrator of full rights; crossing a limit
    /// warns at the act (what, how many, since when) and is recorded; anyone
    /// else is blocked as before; a consent blocks both. Technique: a
    /// decision table over authority, count (below half, half, at, past,
    /// unknown) and consent. Oracle: the owner's rule.
    #[test]
    fn no_count_blocks_an_administrator_of_full_rights_and_everyone_else_is_blocked() {
        let mut ledger = Ledger::default();
        let now = at(0);
        let full = |weight, consent| Act {
            authority: Authority::Full,
            consent,
            ..act("nick", weight)
        };
        let scoped = |weight, consent| Act {
            consent,
            ..act("nick", weight)
        };
        let stages = |ledger: &Ledger, now: &Reading, weight, consent| {
            [full(weight, consent), scoped(weight, consent)]
                .map(|act| judged(ledger, &limits(), now, act).stage)
        };
        for (weight, consent, expected) in [
            (1, Consent::Counted, [Stage::Passed, Stage::Passed]),
            (2, Consent::Counted, [Stage::Alerted, Stage::Alerted]),
            (4, Consent::Counted, [Stage::Alerted, Stage::Alerted]),
            (5, Consent::Counted, [Stage::Exceeded, Stage::Blocked]),
            (500, Consent::Counted, [Stage::Exceeded, Stage::Blocked]),
            (1, Consent::FourEyes, [Stage::Blocked, Stage::Blocked]),
            (1, Consent::Recovery, [Stage::Blocked, Stage::Blocked]),
            (500, Consent::Response, [Stage::Alerted, Stage::Alerted]),
        ] {
            assert_eq!(
                stages(&ledger, &now, weight, consent),
                expected,
                "{weight} {consent:?}"
            );
        }
        // Past the limit, the full administrator's act wants nothing more
        // than its own consent; anyone else's wants four eyes.
        let exceeded = judged(&ledger, &limits(), &now, full(5, Consent::Counted));
        assert_eq!(exceeded.wants(), Consent::Counted);
        assert_eq!(
            judged(&ledger, &limits(), &now, scoped(5, Consent::Counted)).wants(),
            Consent::FourEyes
        );
        // Said with since when: nothing before it, no "first".
        assert_eq!(exceeded.since, None);
        assert!(
            !exceeded.to_string().contains("first of them"),
            "{exceeded}"
        );
        // Four grants half a minute ago: the next past the hour's limit,
        // since under a minute.
        let mut recent = Ledger::default();
        record(&mut recent, 0, "nick", 4, Outcome::Executed);
        let soon = judged(&recent, &limits(), &at(30_000), full(1, Consent::Counted));
        assert_eq!((soon.stage, soon.since), (Stage::Exceeded, Some(30_000)));
        assert!(
            soon.to_string()
                .ends_with(", the first of them in the last day under a minute ago"),
            "{soon}"
        );
        // Three grants 90 minutes ago, five more 10 minutes ago, executed
        // past the hour's limit: three more pass the hour's and the day's
        // limits, said since the first of the day, 90 minutes ago.
        record(&mut ledger, 0, "nick", 3, Outcome::Executed);
        record(&mut ledger, 80 * 60_000, "nick", 5, Outcome::Exceeded);
        let later = at(90 * 60_000);
        let judgement = judged(&ledger, &limits(), &later, full(3, Consent::Counted));
        assert_eq!(judgement.stage, Stage::Exceeded);
        assert_eq!(judgement.since, Some(90 * 60_000));
        assert_eq!(
            judgement.to_string(),
            "3 administrator grants by nick: the actor's 8 in the last hour of a limit of 4 and \
             11 in the last day of 10, the project's 8 of 8 and 11 of 20, the first of them in \
             the last day 90 minute(s) ago"
        );
        // The acts executed past a limit count, as any act done.
        assert_eq!(
            counted(
                &ledger,
                Class::AdministratorGrants,
                Some("nick"),
                Window::Day,
                &later
            ),
            8
        );
        // An epoch leaves the count unknown: exceeded for the full
        // administrator, blocked for anyone else, said with since when.
        let mut unsound = ledger.clone();
        unsound
            .append(later, Record::Broken(Cause::Anchor))
            .expect("appended");
        assert_eq!(
            stages(&unsound, &later, 1, Consent::Counted),
            [Stage::Exceeded, Stage::Blocked]
        );
        let unknown = judged(&unsound, &limits(), &later, full(1, Consent::Counted));
        assert!(
            unknown.to_string().ends_with(
                "and no count is known, the first of them in the last day 90 minute(s) ago"
            ),
            "{unknown}"
        );
        assert_eq!(unknown.wants(), Consent::Counted);
    }

    /// Requirement: REQ-UPDATE-114 -- the person who acknowledges an act
    /// past a limit is shown how many, past which limit, and since when, as
    /// it was judged when it was made and said as of now (the review of
    /// brakeadmins, finding 3). Technique: equivalence partitioning over a
    /// statement's acts. Oracle: the counts at the act, by hand.
    #[test]
    fn an_act_past_a_limit_is_judged_again_as_it_was_made_and_said_as_of_now() {
        let mut ledger = Ledger::default();
        record(&mut ledger, 0, "nick", 3, Outcome::Executed);
        record(&mut ledger, 10 * MINUTE, "nick", 2, Outcome::Exceeded);
        // Later acts count nothing against it.
        record(&mut ledger, 20 * MINUTE, "nick", 9, Outcome::Executed);
        let again = rejudged(&ledger, &limits(), &[1; 32], &at(40 * MINUTE));
        assert_eq!(again.len(), 1, "the act past its limit alone");
        let judgement = &again[0];
        assert_eq!(judgement.stage, Stage::Exceeded);
        assert_eq!(
            (judgement.counts[0].before, judgement.counts[0].with),
            (3, 5)
        );
        assert_eq!(judgement.since, Some(40 * MINUTE));
        let said = judgement.to_string();
        assert!(
            said.starts_with(
                "2 administrator grants by nick: the actor's 5 in the last hour of a limit of 4"
            ) && said.ends_with("the first of them in the last day 40 minute(s) ago"),
            "{said}"
        );
        // Past which limit: the one passed alone, and every one passed.
        assert_eq!(
            judgement.passed(),
            "the actor's limit of 4 in the last hour, at 5"
        );
        let mut many = Ledger::default();
        record(&mut many, 0, "nick", 9, Outcome::Executed);
        record(&mut many, MINUTE, "nick", 2, Outcome::Exceeded);
        assert_eq!(
            rejudged(&many, &limits(), &[1; 32], &at(2 * MINUTE))[0].passed(),
            "the actor's limit of 4 in the last hour, at 11; \
             the actor's limit of 10 in the last day, at 11; \
             the project's limit of 8 in the last hour, at 11"
        );
        let unknown = Judgement {
            unsound: Some(Cause::Anchor),
            ..judgement.clone()
        };
        assert_eq!(
            unknown.passed(),
            format!(
                "every limit, as no count is known: {} a day ago or less",
                Cause::Anchor.said()
            )
        );
        // Its actor's first act of the day: since the act itself.
        let mut first = Ledger::default();
        record(&mut first, 0, "nick", 5, Outcome::Exceeded);
        assert_eq!(
            rejudged(&first, &limits(), &[1; 32], &at(5 * MINUTE))[0].since,
            Some(5 * MINUTE)
        );
        assert_eq!(rejudged(&ledger, &limits(), &[2; 32], &at(0)), Vec::new());
    }

    /// Requirement: REQ-UPDATE-192 -- an acknowledgement names the acts a
    /// record holds of its statement, each class as decided last, oldest
    /// first, and nothing of another statement. Technique: equivalence
    /// partitioning over the record's entries. Oracle: the record itself.
    #[test]
    fn a_statement_s_acts_are_read_back_as_the_record_holds_them() {
        let mut ledger = Ledger::default();
        record(&mut ledger, 0, "nick", 2, Outcome::Blocked(Block::Consent));
        record(&mut ledger, 1, "nick", 3, Outcome::Exceeded);
        ledger
            .append(
                at(2),
                Record::Act(Acted {
                    class: Class::Publications,
                    actor: "nick".to_owned(),
                    weight: 1,
                    objects: vec!["v2".to_owned()],
                    statement: [1; 32],
                    outcome: Outcome::Exceeded,
                }),
            )
            .expect("appended");
        let acts = stated(&ledger, &[1; 32]);
        assert_eq!(
            acts.iter()
                .map(|act| (act.class, act.weight, act.authority, act.consent))
                .collect::<Vec<_>>(),
            [
                (
                    Class::AdministratorGrants,
                    3,
                    Authority::Full,
                    Consent::Counted
                ),
                (Class::Publications, 1, Authority::Full, Consent::Counted),
            ]
        );
        assert_eq!(acts[1].objects, ["v2"]);
        assert_eq!(stated(&ledger, &[0; 32]), Vec::<Act>::new());
    }

    /// Requirement: the owner, 2026-12-24 14:52 -- an exceeded act is
    /// recorded so, said as an alert until acknowledged, and an
    /// acknowledgement closes it. Technique: state transition. Oracle: the
    /// owner's rule.
    #[test]
    fn an_exceeded_act_is_recorded_and_alerted_until_acknowledged() {
        let now = at(0);
        let ledger = Ledger::default();
        let judgements = [judged(
            &ledger,
            &limits(),
            &now,
            Act {
                authority: Authority::Full,
                ..act("nick", 6)
            },
        )];
        let mut kept = Ledger::default();
        recorded(&mut kept, ([4; 32], &judgements), &Decided::Done, now).expect("recorded");
        assert_eq!(
            kept.entries()[0].acted().map(|acted| &acted.outcome),
            Some(&Outcome::Exceeded)
        );
        let said = alerts(&kept, &limits(), &at(1));
        assert!(
            said.contains(&format!(
                "6 administrator grants by nick executed past its limit, open until a second \
                 administrator acknowledges it -- `atomos approve {}`",
                "04".repeat(32)
            )),
            "{said:?}"
        );
        kept.append(
            at(2),
            Record::Acknowledged {
                statement: [4; 32],
                by: vec!["anna".to_owned()],
            },
        )
        .expect("appended");
        let said = alerts(&kept, &limits(), &at(3));
        assert!(
            said.iter().all(|alert| !alert.contains("acknowledges")),
            "{said:?}"
        );
        // Approved under a release, the same act is released, not exceeded:
        // a second person signed it already.
        let mut released = Ledger::default();
        recorded(
            &mut released,
            ([4; 32], &judgements),
            &Decided::Released(vec!["anna".to_owned()]),
            now,
        )
        .expect("recorded");
        assert_eq!(released.unacknowledged(), Vec::<&Acted>::new());
    }

    /// Verifies: REQ-UPDATE-95. Technique: state-transition. Oracle: specification.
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

    /// Verifies: REQ-UPDATE-95. Technique: boundary, partition. Oracle: specification.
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

    /// Verifies: REQ-UPDATE-95. Technique: decision-table. Oracle: specification.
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
        // An owner past the own hour, blocked by the act's consent alone:
        // for that consent, never by a count (the security review, finding
        // 8).
        let owner = judged(
            &Ledger::default(),
            &limits(),
            &now,
            Act {
                authority: Authority::Full,
                consent: Consent::FourEyes,
                ..act("nick", 5)
            },
        );
        assert_eq!(owner.stage, Stage::Blocked);
        assert_eq!(owner.block(), Block::Consent);
    }

    /// Verifies: REQ-UPDATE-98. Technique: decision-table. Oracle: specification.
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

    /// Verifies: REQ-UPDATE-95, REQ-UPDATE-98. Technique: decision-table. Oracle: specification.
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
}

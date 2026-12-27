// SPDX-License-Identifier: Apache-2.0

//! What the two daemons said, made one answer per claim.
//!
//! The image's own daemon answers what can be asked from inside it and says
//! the rest is asked elsewhere; the prober asks that rest from the networks.
//! Each claim the image carries gets exactly one answer here: the prober's
//! where it asked, the image's where it answered, and otherwise that nobody
//! asked it -- which is never a pass.
//!
//! The lines are the test daemon's specification (`docs/boot/testd.md`),
//! found anywhere on a line of a serial log: a console interleaves what the
//! kernel and the journal say, and the journal says a line again when it
//! forwards it. A claim answered twice is answered by its last line.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use atomos_config::expectations::OPERATORS_TEST;
use atomos_output::Outcome;
use atomos_test_record::Said;
use atomos_test_world::answer::{
    ATTACK, Answer as Line, Speaker, THE_ATTACK_ROUND, THE_CLUSTER_AWAY, Taken, Verdict,
};
use atomos_test_world::unescape;

/// The run's own console, in its directory: the lines `atomos test` says of
/// the claims it answers itself (`TESTD run ...`, [`told_by_the_run`]),
/// kept with the machines' consoles as every `*.serial.log` of the run is.
pub(crate) const RUN_CONSOLE: &str = "atomos-test.serial.log";

/// The same lines as the run's transcript beside it
/// (`atomos_test_world::transcript`, docs/boot/testd.md "Its transcript"),
/// which a test's record reads its claims from as it reads every daemon's:
/// a record a line, numbered from 1.
pub(crate) const RUN_TRANSCRIPT: &str = "atomos-test.transcript";

/// How a claim came out: its verdict, in the one vocabulary of every
/// runner's record (`atomos_test_record::Verdict`), and why -- empty where
/// it held. The claim's id is its [`Claim`]'s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Answer {
    pub(crate) verdict: atomos_test_record::Verdict,
    pub(crate) reason: String,
}

impl Answer {
    /// It holds.
    pub(crate) const fn held() -> Self {
        Self::new(atomos_test_record::Verdict::Held, String::new())
    }

    /// It does not, and why.
    pub(crate) const fn failed(why: String) -> Self {
        Self::new(atomos_test_record::Verdict::Failed, why)
    }

    /// Nobody asked it, and why not.
    pub(crate) const fn not_asked(why: String) -> Self {
        Self::new(atomos_test_record::Verdict::NotAsked, why)
    }

    /// It is about what is not built, and what.
    pub(crate) const fn not_built(why: String) -> Self {
        Self::new(atomos_test_record::Verdict::NotBuilt, why)
    }

    /// Of `verdict`, for `reason`.
    pub(crate) const fn new(verdict: atomos_test_record::Verdict, reason: String) -> Self {
        Self { verdict, reason }
    }

    /// It was not judged, and why: an attack after one whose units outlived
    /// their kill, not made (decision 0152). Never a pass (REQ-BOOT-211).
    pub(crate) const fn unjudged(why: String) -> Self {
        Self::new(atomos_test_record::Verdict::Unjudged, why)
    }
}

impl Answer {
    /// How a person reads it ([`Outcome`]'s one vocabulary), and why: its
    /// verdict as the record's one map says it.
    pub(crate) fn told(&self) -> (Outcome, &str) {
        (self.verdict.told(), &self.reason)
    }
}

/// One claim the image carries, and its answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Claim {
    pub(crate) id: String,
    /// The declaration it came from: a field and a line, or `-` for none.
    pub(crate) origin: String,
    pub(crate) answer: Answer,
    /// The kind of check the claims file says it is -- of the claim inside
    /// one about what is not built -- where the claims file was read.
    pub(crate) kind: Option<String>,
    /// The daemon's line it was answered by -- the values it carries, who
    /// said it and how long asking took -- where a daemon answered it.
    pub(crate) said: Option<Box<Line>>,
}

impl Claim {
    /// The claim `id` from `origin`, answered so, by no line read.
    pub(crate) fn new(id: &str, origin: &str, answer: Answer) -> Self {
        Self {
            id: id.to_owned(),
            origin: origin.to_owned(),
            answer,
            kind: None,
            said: None,
        }
    }
}

/// Every claim in `claims` -- the image's claims file -- with its answer from
/// what the image said and what the prober said.
///
/// The claim that the build wrote the UKI is answered by the UKI the image
/// started: the file `atomos test` was handed, or the one a disk carries,
/// which is there (decision 0141). A claim in `left` the run left out
/// (Q-187), by the `--leave-out` given: neither machine asked it. One in
/// `here` the run answered itself, as it is there.
pub(crate) fn answers(
    claims: &str,
    (image, prober): (&str, &str),
    (left, here): (
        &std::collections::BTreeMap<String, String>,
        &std::collections::BTreeMap<String, Answer>,
    ),
) -> Vec<Claim> {
    let from_the_image = heard(image, Speaker::Machine);
    let from_the_prober = heard(prober, Speaker::Prober);
    let image_said: Vec<Line> = image
        .lines()
        .filter_map(|line| one(line, Speaker::Machine))
        .collect();
    claims
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            let (id, origin) = (*fields.first()?, *fields.get(2)?);
            let kind = fields
                .get(3..)
                .and_then(super::record::inner_kind)
                .map(str::to_owned);
            let artefact = kind.as_deref() == Some("artefact");
            let claim = |answer, said: Option<&Line>| Claim {
                kind: kind.clone(),
                said: said.cloned().map(Box::new),
                ..Claim::new(id, origin, answer)
            };
            if let Some(why) = left.get(id) {
                return Some(vec![claim(Answer::not_asked(why.clone()), None)]);
            }
            if let Some(answer) = here.get(id) {
                return Some(vec![claim(answer.clone(), None)]);
            }
            // The prober's answer where it asked, and otherwise the image's.
            let said = match from_the_prober.get(id) {
                Some(asked) if matches!(asked.verdict, Verdict::Ok | Verdict::Failed) => {
                    Some(asked)
                }
                _ => from_the_image.get(id),
            };
            // The daemons' words by their one map onto the record's
            // (`Verdict::recorded`) -- a suite not asked, as its daemon says
            // why, the report holding no case, among them -- and `elsewhere`,
            // which is none, answered by whoever asks it.
            let answer = match (said.and_then(|said| said.verdict.recorded()), artefact) {
                (None, true) | (Some(atomos_test_record::Verdict::Held), _) => Answer::held(),
                (Some(recorded), _) => Answer::new(recorded, reason(said)),
                (None, false) if said.is_some() => {
                    Answer::not_asked(format!("{}, and the prober did not ask it", reason(said)))
                }
                (None, false) => Answer::not_asked("neither daemon answered it".to_owned()),
            };
            // The line an answer of the machines' came from, and none for
            // what nobody asked.
            let said = said.filter(|said| said.verdict != Verdict::Elsewhere);
            let answered = claim(answer, said);
            // A person's suite: each case its report held, after it.
            let cases = if kind.as_deref() == Some(SUITE) && said.is_some() {
                cases(&image_said, &answered)
            } else {
                Vec::new()
            };
            Some(std::iter::once(answered).chain(cases).collect::<Vec<_>>())
        })
        .flatten()
        .collect()
}

/// The kind of a claim that runs a person's suite and reads its report
/// (`docs/boot/testd.md`, `command-reports`).
pub(crate) const SUITE: &str = "command-reports";

/// The claim whose suite the case `id` is of, where it is a case of one --
/// `tests:<name>/<case>` (decision 0277 §5): a test's name holds no `/`.
pub(crate) fn suite_of(id: &str) -> Option<&str> {
    let rest = id.strip_prefix(OPERATORS_TEST)?;
    let (name, _) = rest.split_once('/')?;
    Some(&id[..OPERATORS_TEST.len() + name.len()])
}

/// Each case of the suite `suite` ran, as the image said it after the
/// suite's own last line -- the round its answer is of, not an earlier one
/// a disturbance asked it again after -- in the order said, of the suite's
/// origin and kind.
fn cases(said: &[Line], suite: &Claim) -> Vec<Claim> {
    let after = said
        .iter()
        .rposition(|line| line.id == suite.id)
        .map_or(0, |at| at + 1);
    said[after..]
        .iter()
        .filter(|line| suite_of(&line.id) == Some(suite.id.as_str()))
        .filter_map(|line| {
            Some(Claim {
                kind: suite.kind.clone(),
                said: Some(Box::new(line.clone())),
                ..Claim::new(&line.id, &suite.origin, of_a_case(line)?)
            })
        })
        .collect()
}

/// What a case's line says of it: held, failed, or skipped by the suite --
/// not asked, and what the suite said. None for a line no case is said by.
fn of_a_case(line: &Line) -> Option<Answer> {
    use atomos_test_record::Verdict as Recorded;
    Some(match line.verdict.recorded()? {
        Recorded::Held => Answer::held(),
        Recorded::Failed => Answer::failed(line.reason.clone()),
        Recorded::NotAsked => Answer::not_asked(skipped(&line.reason)),
        Recorded::NotBuilt
        | Recorded::Unjudged
        | Recorded::Unmet
        | Recorded::HeldWhileBroken
        | Recorded::NotBreakable
        | Recorded::Invalid
        | Recorded::Recorded
        | Recorded::Undecided => return None,
    })
}

/// Why a case the suite skipped was not asked: the suite's words, where it
/// said any.
pub(crate) fn skipped(said: &str) -> String {
    if said.is_empty() {
        "the suite skipped it".to_owned()
    } else {
        format!("the suite skipped it: {said}")
    }
}

/// Why the claim a `skipped` line is of was not asked: a case's, by the
/// suite's words ([`skipped`]); a suite's own, by its daemon's -- its report
/// held no case.
pub(crate) fn unasked(said: &Line) -> String {
    if suite_of(&said.id).is_some() {
        skipped(&said.reason)
    } else {
        said.reason.clone()
    }
}

/// The claims among `claims` the run answered itself -- held or failed by
/// no daemon's line: the image it was handed, what crossed the wires --
/// each given its line of the run's (`TESTD run <verdict> ...`, roadmap
/// M0.268): the claim's kind, what was asked -- its fields as the claims
/// file `claims_file` holds them, said as the daemons say them, by the one
/// function of both ([`atomos_test_world::answer::asked`]): a page claim's request content by
/// its digest alone --, the raw answer one that held was held by, `raw` of
/// it, and `at`, when, in milliseconds since the Unix epoch.
/// Gives those lines, a line each, as the run's console ([`RUN_CONSOLE`])
/// keeps them, so that a machine test's record and its `claims` hold them
/// as they hold the daemons' answers.
pub(crate) fn told_by_the_run(
    claims: &mut [Claim],
    claims_file: &str,
    raw: impl Fn(&Claim) -> Said,
    at: u64,
) -> String {
    let mut told = String::new();
    for claim in claims.iter_mut().filter(|claim| claim.said.is_none()) {
        // What nobody asked, or is about what is not built, the run says
        // no line of; nor of a verdict no claim of a machine's is given.
        let (verdict, raw) = match claim.answer.verdict {
            atomos_test_record::Verdict::Held => (Verdict::Ok, Some(raw(claim))),
            atomos_test_record::Verdict::Failed => (Verdict::Failed, None),
            atomos_test_record::Verdict::Unjudged => (Verdict::Unjudged, None),
            atomos_test_record::Verdict::NotAsked
            | atomos_test_record::Verdict::NotBuilt
            | atomos_test_record::Verdict::Unmet
            | atomos_test_record::Verdict::HeldWhileBroken
            | atomos_test_record::Verdict::NotBreakable
            | atomos_test_record::Verdict::Invalid
            | atomos_test_record::Verdict::Recorded
            | atomos_test_record::Verdict::Undecided => continue,
        };
        let reason = claim.answer.reason.clone();
        let (kind, fields) = fields_of(claims_file, &claim.id);
        let line = Line {
            reason,
            kind: claim.kind.clone(),
            asked: Some(atomos_test_world::answer::asked(
                &kind,
                &fields,
                atomos_cryptography::digest::content,
            )),
            raw,
            at: Some(at),
            ..Line::new(Speaker::Run, verdict, &claim.id, &claim.origin)
        };
        told.push_str(&line.written());
        told.push('\n');
        claim.said = Some(Box::new(line));
    }
    told
}

/// The kind of the claim `id` in the claims file `claims_file` and its
/// fields after it -- after its id, its liveness and its origin -- each
/// unescaped, as the daemons read them; none where the file holds no such
/// claim.
fn fields_of(claims_file: &str, id: &str) -> (String, Vec<String>) {
    claims_file
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .find(|fields| fields.first() == Some(&id))
        .map_or_else(Default::default, |fields| {
            (
                fields.get(3).copied().map_or_default(unescape),
                fields
                    .get(4..)
                    .unwrap_or_default()
                    .iter()
                    .copied()
                    .map(unescape)
                    .collect(),
            )
        })
}

/// A value an answer is given by -- what was asked, a raw answer -- said
/// whole where it is short text, and by its length and SHA-256 otherwise,
/// as the daemons say theirs.
pub(crate) fn said_value(text: &str) -> Said {
    Said::value(text.as_bytes(), atomos_cryptography::digest::content)
}

/// Content an answer is given by -- a file's -- said by its length and
/// SHA-256 alone, as it may hold a secret, as the daemons say theirs.
pub(crate) fn said_content(bytes: &[u8]) -> Said {
    Said::content(bytes, atomos_cryptography::digest::content)
}

/// The time now, in milliseconds since the Unix epoch, which a verdict of
/// the run's is dated by; a clock before the epoch is said as the epoch.
pub(crate) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Why a line says what it says: its reason.
fn reason(said: Option<&Line>) -> String {
    said.map_or_else(String::new, |said| said.reason.clone())
}

/// Whether a daemon has said its last line -- the image's summary, or the
/// prober's -- and ended it. A log is read while it is written, and a line
/// reaches it in more than one write: `TESTD summary 72` is a summary not yet
/// said.
pub(crate) fn summed_up(said: &str, prefix: &str) -> bool {
    let whole = &said[..said.rfind('\n').map_or(0, |end| end + 1)];
    whole.lines().any(|line| {
        line.find(prefix)
            .is_some_and(|at| line[at + prefix.len()..].starts_with("summary "))
    })
}

/// Why a daemon could ask nothing at all, where it said so: `TESTD nothing`
/// for a claims file it could not open, `TESTD probed nothing` for wires the
/// prober could not stand on. A last line as much as a summary is.
pub(crate) fn could_not(said: &str, prefix: &str) -> Option<String> {
    let whole = &said[..said.rfind('\n').map_or(0, |end| end + 1)];
    whole.lines().find_map(|line| {
        let at = line.find(prefix)?;
        // A space after the word for the daemon's own claims, a tab for the
        // prober's: what follows is the reason either way.
        line[at + prefix.len()..]
            .strip_prefix("nothing")
            .filter(|why| why.starts_with([' ', '\t']))
            .map(|why| why.trim().to_owned())
    })
}

/// What `speaker` said of each claim, by its id, each by its last line:
/// every answer line of its (`docs/boot/testd.md`, "What it says").
fn heard(said: &str, speaker: Speaker) -> BTreeMap<String, Line> {
    said.lines()
        .filter_map(|line| one(line, speaker))
        .map(|line| (line.id.clone(), line))
        .collect()
}

/// The answer one line of `speaker`'s says, where it is one.
fn one(line: &str, speaker: Speaker) -> Option<Line> {
    Line::read(line).filter(|said| said.speaker == speaker)
}

/// The parts of a line of the breaking run's about one claim
/// ([`parts`]).
type Parts<'l> = (
    &'l str,
    &'l str,
    &'l str,
    String,
    (Option<Taken>, Option<u64>),
);

/// A line of the breaking run's about one claim, anywhere on a line of a
/// console: the word after `TESTD broken `, the claim's id, its origin,
/// why, escaped there as a field is and so every line of it on the one
/// -- without the `took=` after it, how long the claim took -- what the
/// machine's host took meanwhile, where the line says it after `took=`
/// (`steal=` and `unaccounted=`, roadmap M0.649), and when it was said --
/// `at=`, milliseconds since the Unix epoch, last after a tab where the
/// line says it.
fn parts(line: &str) -> Option<Parts<'_>> {
    const BROKEN: &str = "TESTD broken ";
    let rest = &line[line.find(BROKEN)? + BROKEN.len()..];
    let (word, rest) = rest.split_once(' ')?;
    let (claim, why) = rest.split_once('\t').unwrap_or((rest, ""));
    let (id, origin) = claim.split_once(" [")?;
    let why = why.trim_end();
    let (why, at) = match why.rsplit_once("at=") {
        Some((before, at))
            if (before.is_empty() || before.ends_with('\t'))
                && !at.is_empty()
                && at.bytes().all(|digit| digit.is_ascii_digit()) =>
        {
            (before.strip_suffix('\t').unwrap_or(before), at.parse().ok())
        }
        _ => (why, None),
    };
    let (why, taken) = Taken::ending(why).map_or((why, None), |(why, taken)| (why, Some(taken)));
    let why = why
        .rsplit_once("\ttook=")
        .filter(|(_, took)| took.parse::<u64>().is_ok())
        .map_or(why, |(why, _)| why);
    Some((
        word,
        id,
        origin.trim_end().trim_end_matches(']'),
        atomos_test_world::unescape(why),
        (taken, at),
    ))
}

/// How a claim came out of being broken (Q-230): broken, asked, mended and
/// asked again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Broken {
    /// It failed while broken, for this reason -- none where the line said
    /// none -- and held again once mended: as it should.
    Failed(String),
    /// It held while broken, which proves nothing, and that is why.
    Held(String),
    /// It failed while broken, but not as the fault its breaker planted
    /// makes it fail: what was seen, and why -- it shows nothing of its
    /// breaker, and the claim stays unproven (M3.226).
    Unproven(String),
    /// It did not hold again once mended, or could not be broken: the
    /// breaker is wrong, and why.
    Unmended(String),
    /// Nothing broke it, and why.
    None(String),
    /// It did not hold as the breaking boot answered it, before anything
    /// was broken, and what it said: a red of its own, which the reds of
    /// the claims broken after it may follow from.
    Unheld(String),
    /// It was not judged as the breaking boot answered it, before anything
    /// was broken -- what came before it left the machine unfit to judge
    /// it -- and why: no pass, a red of its own as [`Broken::Unheld`] is.
    Unjudged(String),
}

impl Broken {
    /// How a person reads it ([`Outcome`]'s one vocabulary), and why: the
    /// one map of the breaking run's answers onto it. A claim that failed
    /// while broken and held again once mended did what it claims.
    pub(crate) fn told(&self) -> (Outcome, &str) {
        match self {
            Self::Failed(why) => (Outcome::Held, why),
            Self::Held(why) => (Outcome::HeldWhileBroken, why),
            Self::Unproven(why) | Self::Unheld(why) => (Outcome::Failed, why),
            Self::Unmended(why) => (Outcome::NotMended, why),
            Self::None(why) => (Outcome::NotBreakable, why),
            Self::Unjudged(why) => (Outcome::NotJudged, why),
        }
    }
}

impl Broken {
    /// Whether the claim was not shown able to fail: it held while broken,
    /// failed only for another reason, or was not mended -- what fails a
    /// breaking run.
    pub(crate) const fn wrong(&self) -> bool {
        matches!(self, Self::Held(_) | Self::Unproven(_) | Self::Unmended(_))
    }
}

/// One claim, and how it came out of being broken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BrokenClaim {
    pub(crate) id: String,
    pub(crate) origin: String,
    pub(crate) broken: Broken,
    /// What the machine's host took while it was broken, asked, mended and
    /// asked again, where its line says so: one that came out as it should
    /// not, on a virtual machine.
    pub(crate) taken: Option<Taken>,
    /// When the breaking run said it, in milliseconds since the Unix epoch,
    /// where its line says so.
    pub(crate) at: Option<u64>,
}

/// How one line of the breaking run says a claim came out, where it is
/// one: `TESTD broken <word> <id> [<origin>]`, after a tab why, after
/// another how long it took, `took=`, and after a third when, `at=`.
pub(crate) fn broken(line: &str) -> Option<BrokenClaim> {
    let (word, id, origin, why, (taken, at)) = parts(line)?;
    let broken = match word {
        "failed" => Broken::Failed(why),
        "held" => Broken::Held(why),
        "unproven" => Broken::Unproven(why),
        "unmended" => Broken::Unmended(why),
        "none" => Broken::None(why),
        "unheld" => Broken::Unheld(why),
        "unjudged" => Broken::Unjudged(why),
        _ => return None,
    };
    Some(BrokenClaim {
        id: id.to_owned(),
        origin: origin.to_owned(),
        broken,
        taken,
        at,
    })
}

/// Whether the claim `id` is one of the operator's own tests.
pub(crate) fn operators(id: &str) -> bool {
    id.starts_with(OPERATORS_TEST)
}

/// Whether a claims file holds any of the operator's own tests.
pub(crate) fn tests_in(claims: &str) -> bool {
    claims.lines().any(|line| line.starts_with(OPERATORS_TEST))
}

/// The operator's own tests the image's daemon left to the prober: each it
/// said is asked elsewhere, once, in the order it said them.
pub(crate) fn left_to_the_prober(said: &str) -> Vec<String> {
    let mut left: Vec<String> = Vec::new();
    for line in said.lines().filter_map(|line| one(line, Speaker::Machine)) {
        if line.id.starts_with(OPERATORS_TEST)
            && line.verdict == Verdict::Elsewhere
            && !left.contains(&line.id)
        {
            left.push(line.id);
        }
    }
    left
}

/// The claims of the claims file `claims` of the kind [`ATTACK`], by their
/// ids: what only a start's attack round asks (decision 0152).
pub(crate) fn attacks(claims: &str) -> BTreeSet<String> {
    claims
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('\t');
            let id = fields.next()?;
            // After the id: its level, its origin, and its kind.
            (fields.nth(2)? == ATTACK).then(|| id.to_owned())
        })
        .collect()
}

/// The claims the image's daemon said in `said` it does not ask, for being
/// the attack round's ([`THE_ATTACK_ROUND`]), by their ids.
pub(crate) fn left_to_the_attack_round(said: &str) -> BTreeSet<String> {
    said.lines()
        .filter_map(|line| one(line, Speaker::Machine))
        .filter(|line| line.verdict == Verdict::Elsewhere && line.reason == THE_ATTACK_ROUND)
        .map(|line| line.id)
        .collect()
}

/// The claims the image's daemon said in `said` it does not ask, for being
/// its cluster's at a start whose cluster's other members are all gone
/// ([`THE_CLUSTER_AWAY`]), by their ids.
pub(crate) fn left_to_the_cluster(said: &str) -> BTreeSet<String> {
    said.lines()
        .filter_map(|line| one(line, Speaker::Machine))
        .filter(|line| line.verdict == Verdict::Elsewhere && line.reason == THE_CLUSTER_AWAY)
        .map(|line| line.id)
        .collect()
}

/// Whether the image's daemon said in `said` that its start was one whose
/// cluster's other members are all gone: `TESTD alone`, and after a tab
/// why it asks none of its cluster's claims.
pub(crate) fn started_alone(said: &str) -> bool {
    said.lines().any(|line| {
        line.split_once("TESTD alone\t")
            .is_some_and(|(_, why)| why.trim_end_matches('\r') == THE_CLUSTER_AWAY)
    })
}

/// The state of `unit` one line of the image's daemon says, where it is its
/// answer to `state <unit>`: `TESTD state <unit>`, and after a tab the
/// unit's state -- or `unread:` and why, which is no state.
pub(crate) fn state_of<'l>(line: &'l str, unit: &str) -> Option<Result<&'l str, &'l str>> {
    let prefix = format!("TESTD state {unit}\t");
    let state = line[line.find(&prefix)? + prefix.len()..].trim_end_matches('\r');
    Some(state.strip_prefix("unread: ").map_or(Ok(state), Err))
}

/// The claims `speaker` said held: each once, by its id, with its origin --
/// each by its last answer, as the run's answers read it ([`answers`]): a
/// claim said to hold and then to fail, asked once more after its round,
/// does not hold.
pub(crate) fn held(said: &str, speaker: Speaker) -> BTreeMap<String, String> {
    heard(said, speaker)
        .into_values()
        .filter(|line| line.verdict == Verdict::Ok)
        .map(|line| (line.id, line.origin))
        .collect()
}

/// A claim, how it came out of being broken, how long that `took` and what
/// the machine's host took from the ask that made it come out so, where its
/// answer said it, as the breaking run says it: the line [`broken`] reads.
pub(crate) fn broken_line(
    id: &str,
    origin: &str,
    came: &Broken,
    (took, taken): (Duration, Option<Taken>),
) -> String {
    let (word, why) = match came {
        Broken::Failed(why) => ("failed", why.as_str()),
        Broken::Held(why) => ("held", why.as_str()),
        Broken::Unproven(why) => ("unproven", why.as_str()),
        Broken::Unmended(why) => ("unmended", why.as_str()),
        Broken::None(why) => ("none", why.as_str()),
        Broken::Unheld(why) => ("unheld", why.as_str()),
        Broken::Unjudged(why) => ("unjudged", why.as_str()),
    };
    let taken = taken.map_or_else(String::new, |taken| format!("\t{}", taken.written()));
    format!(
        "TESTD broken {word} {id} [{origin}]\t{}\ttook={}{taken}",
        atomos_test_world::escape(why),
        took.as_millis()
    )
}

/// What the daemon said it did to a claim it was told to break (M3.226).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Broke {
    /// Broken, its fault making this outcome of the claim, and whether the
    /// next `break` of it plants another.
    To {
        outcome: atomos_test_world::answer::Outcome,
        another: bool,
    },
    /// Broken, and no outcome its fault makes said -- a breaker said wrong,
    /// the claim broken all the same: why.
    Unsaid(String),
    /// Not broken: why.
    Not(String),
}

/// What the daemon's line says it did to the claim `id` told to break it,
/// where it is its answer to that: `TESTD broke <id> <outcome>` -- broken,
/// the outcome its fault makes of the claim, ` another` after it where the
/// claim has another fault -- or why it was not, after a
/// tab. A line that says it broke the claim without an outcome, or with a
/// word that names none, is a breaker said wrong: nothing tells what its
/// fault makes of the claim. Read as the test kit's machines read it
/// ([`atomos_test_world::answer::broken`]).
pub(crate) fn broke(line: &str, id: &str) -> Option<Broke> {
    use atomos_test_world::answer::Broken;
    Some(match atomos_test_world::answer::broken(line, id)? {
        Broken::To { outcome, another } => Broke::To { outcome, another },
        Broken::Unsaid(word) => Broke::Unsaid(format!(
            "the daemon said it broke it, and no outcome its fault makes: {word:?}"
        )),
        Broken::Not(why) => Broke::Not(why.to_owned()),
    })
}

/// What the daemon's line says it did to the claim `id`, where it is its
/// answer to that: `TESTD <word> <id>` -- done -- or why it was not, after a
/// tab.
pub(crate) fn done(line: &str, word: &str, id: &str) -> Option<Result<(), String>> {
    let prefix = format!("TESTD {word} ");
    let rest = line[line.find(&prefix)? + prefix.len()..].trim_end_matches('\r');
    if rest == id {
        return Some(Ok(()));
    }
    rest.strip_prefix(id)?
        .strip_prefix('\t')
        .map(|why| Err(why.to_owned()))
}

/// Every claim the breaking run said how it came out, each by its last line.
pub(crate) fn every_broken(said: &str) -> Vec<BrokenClaim> {
    let mut by_id = BTreeMap::new();
    for claim in said.lines().filter_map(broken) {
        by_id.insert(claim.id.clone(), claim);
    }
    by_id.into_values().collect()
}

/// A claim as one line of a daemon's answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Answered {
    pub(crate) id: String,
    /// The declaration it came from: a field and a line, or `-` for none.
    pub(crate) origin: String,
    /// What the line gives it: never that nobody asked it, which no
    /// answer says.
    pub(crate) answer: Answer,
    /// The line it was answered by.
    pub(crate) said: Line,
}

/// The answer one line of `speaker`'s gives a claim, as it arrives: none for
/// a line that is no answer, or says the claim is asked elsewhere -- the
/// prober answers that one -- or that it was not asked, `skipped`: a case
/// of a person's suite the suite skipped, or a suite whose report held no
/// case (decision 0277 §5), which the run's [`answers`] and the record say
/// not asked.
pub(crate) fn answered(line: &str, speaker: Speaker) -> Option<Answered> {
    let said = one(line, speaker)?;
    // The daemons' words by their one map onto the record's
    // (`Verdict::recorded`); `elsewhere` is none.
    let answer = match said.verdict.recorded()? {
        atomos_test_record::Verdict::Held => Answer::held(),
        // Not asked -- a case its suite skipped, a suite whose report held
        // no case -- which no answer gives: the run's answers and the record
        // say it ([`answers`], [`unasked`]).
        atomos_test_record::Verdict::NotAsked => return None,
        recorded => Answer::new(recorded, said.reason.clone()),
    };
    Some(Answered {
        id: said.id.clone(),
        origin: said.origin.clone(),
        answer,
        said,
    })
}

/// Whether the claim one line of `speaker`'s answers holds, and why not:
/// the why it says, or that the line is no answer.
pub(crate) fn holds(line: &str, speaker: Speaker) -> Result<(), String> {
    match answered(line, speaker).map(|claim| claim.answer) {
        Some(answer) if answer.verdict == atomos_test_record::Verdict::Held => Ok(()),
        Some(answer) => Err(answer.reason),
        None => Err(format!("{line:?} is no answer")),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use atomos_test_world::answer::{Outcome, Speaker, Taken};

    use super::{
        Answer, Broke, Broken, BrokenClaim, Claim, answered, answers, broke, broken, broken_line,
        could_not, done, every_broken, held, holds, left_to_the_cluster, left_to_the_prober,
        said_content, said_value, started_alone, state_of, summed_up, tests_in, told_by_the_run,
        unasked,
    };

    /// Requirement: each answer a run, a daemon and the breaking run give
    /// a claim is said in the one vocabulary of outcomes, with its why
    /// (brief outcomewords, Do 1; docs/cli/standard.md, "Outcomes"): a
    /// claim that failed while broken and held again once mended held, and
    /// one not judged before anything was broken is not judged, never
    /// failed. Technique: decision table, a row per variant of each map.
    /// Oracle: the standard's table of outcomes.
    #[test]
    fn each_answer_is_told_in_the_one_vocabulary_with_its_why() {
        use atomos_output::Outcome;
        let why = || "why".to_owned();
        assert_eq!(
            [
                Answer::held(),
                Answer::failed(why()),
                Answer::not_asked(why()),
                Answer::not_built(why()),
                Answer::unjudged(why()),
            ]
            .iter()
            .map(Answer::told)
            .collect::<Vec<_>>(),
            [
                (Outcome::Held, ""),
                (Outcome::Failed, "why"),
                (Outcome::NotAsked, "why"),
                (Outcome::NotBuilt, "why"),
                (Outcome::NotJudged, "why"),
            ]
        );
        // A daemon's answer lines, each as it arrives.
        let given: Vec<Answer> = [
            "TESTD ok system:hostname/live [hostname:4]",
            "TESTD failed system:hostname/live [hostname:4]\twhy",
            "TESTD unbuilt system:hostname/live [hostname:4]\twhy",
            "TESTD unjudged system:hostname/live [hostname:4]\twhy",
        ]
        .iter()
        .filter_map(|line| answered(line, Speaker::Machine))
        .map(|claim| claim.answer)
        .collect();
        assert_eq!(
            given.iter().map(Answer::told).collect::<Vec<_>>(),
            [
                (Outcome::Held, ""),
                (Outcome::Failed, "why"),
                (Outcome::NotBuilt, "why"),
                (Outcome::NotJudged, "why"),
            ]
        );
        assert_eq!(
            [
                Broken::Failed(why()),
                Broken::Held(why()),
                Broken::Unproven(why()),
                Broken::Unmended(why()),
                Broken::None(why()),
                Broken::Unheld(why()),
                Broken::Unjudged(why()),
            ]
            .iter()
            .map(Broken::told)
            .collect::<Vec<_>>(),
            [
                (Outcome::Held, "why"),
                (Outcome::HeldWhileBroken, "why"),
                (Outcome::Failed, "why"),
                (Outcome::NotMended, "why"),
                (Outcome::NotBreakable, "why"),
                (Outcome::Failed, "why"),
                (Outcome::NotJudged, "why"),
            ]
        );
    }

    #[test]
    fn a_claim_holds_where_its_answer_says_so_and_otherwise_says_why() {
        // Requirement: a claim asked once more is judged by its answer --
        // held, failed, not built or not judged with why, and a line that
        // is no answer said as such. Technique: partition of the daemons'
        // verdicts, of either speaker. Oracle: docs/boot/testd.md, the
        // answer lines.
        assert_eq!(
            holds("TESTD ok links:carries/a [x:1]", Speaker::Machine),
            Ok(())
        );
        assert_eq!(
            holds(
                "TESTD unbuilt links:carries/a [x:1]\tno tunnel",
                Speaker::Machine
            ),
            Err("no tunnel".to_owned())
        );
        assert_eq!(
            holds(
                "TESTD unjudged links:carries/a [x:1]\tnot made",
                Speaker::Machine
            ),
            Err("not made".to_owned())
        );
        assert_eq!(
            holds(
                "TESTD probed failed ssh:closed/lan [ssh:2]\topen",
                Speaker::Prober
            ),
            Err("open".to_owned())
        );
        assert_eq!(
            holds("TESTD way 9.9.9.9 lte", Speaker::Machine),
            Err("\"TESTD way 9.9.9.9 lte\" is no answer".to_owned())
        );
    }

    const CLAIMS: &str = "system:hostname/live\t4\thostname:4\tcommand-contains\tgw\thostname\n\
        dns:reaches/9.9.9.9\t4\tdns.upstream:12\tdns-resolves\ta.root-servers.net\n\
        ssh:reachable/private\t4\tssh.reachable_from:20\tport-open\tprivate\ttcp/22\tprivate\n\
        ssh:reachable/uplink\t4\tssh.reachable_from:20\tport-closed\tuplink\ttcp/22\tuplink\n\
        vault:sealed\t4\tvault.unlock:-\tunbuilt\twhy\tunit-active\tx\n\
        services:ntp/dmz\t4\tnetworks.role:31\tport-open\tdmz\tudp/123\tdmz\n\
        output:built/uki\t1\ttarget:2\tartefact\tuki\n";

    /// What the image said, as the document shows it, with what a console
    /// puts around it: the kernel's time, the journal's line again.
    const IMAGE: &str = "[    3.1] Welcome to gw!\n\
        TESTD ok system:hostname/live [hostname:4]\n\
        [   12.0] atomos-testd[431]: TESTD failed dns:reaches/9.9.9.9 [dns.upstream:12]\tnothing matched\n\
        TESTD elsewhere ssh:reachable/private [ssh.reachable_from:20]\ta port is answered from a network, not from here\n\
        TESTD elsewhere ssh:reachable/uplink [ssh.reachable_from:20]\ta port is answered from a network, not from here\n\
        TESTD elsewhere services:ntp/dmz [networks.role:31]\ta port is answered from a network, not from here\n\
        TESTD unbuilt vault:sealed [vault.unlock:-]\tthe TPM's seal waits for the installer\n\
        TESTD elsewhere output:built/uki [target:2]\twhat the build produced is beside the build\n\
        TESTD summary 1 answered, 1 failed, 3 elsewhere, 1 unbuilt\n";

    /// The prober's report, with its own machine's claims before it, which
    /// are about the prober and not counted.
    const PROBER: &str = "TESTD ok system:hostname/live [hostname:2]\n\
        TESTD failed dns:reaches/9.9.9.9 [dns.upstream:1]\tthe prober's own\n\
        TESTD summary 1 answered, 1 failed\n\
        TESTD probing: on every wire, waiting for the machine\n\
        TESTD probed ok ssh:reachable/private [ssh.reachable_from:20]\n\
        TESTD probed failed services:ntp/dmz [networks.role:31]\tudp/123 at 172.16.20.1 does not answer from dmz\n\
        TESTD probed summary 2 answered, 1 failed\n";

    fn answer<'a>(claims: &'a [super::Claim], id: &str) -> &'a Answer {
        &claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("{id} has an answer"))
            .answer
    }

    /// Verifies: REQ-BOOT-211. Technique: partition. Oracle: specification.
    #[test]
    fn a_claim_said_not_judged_is_not_judged_with_why() {
        // One partition of the verdicts, `unjudged`, read as the line
        // arrives and from the whole round, as the daemon's line says it.
        let line = "TESTD unjudged exhaustion:log_flood [exhaustion:-]\tnot made: an attack's \
                    units outlived their kill";
        let why = "not made: an attack's units outlived their kill".to_owned();
        assert_eq!(
            super::answered(line, Speaker::Machine).map(|claim| claim.answer),
            Some(Answer::unjudged(why.clone()))
        );
        let claims = "exhaustion:log_flood\t3\texhaustion:-\tattack\ttrue\n";
        let said = format!("{line}\n");
        let answered = super::answers(claims, (&said, ""), (&BTreeMap::new(), &BTreeMap::new()));
        assert_eq!(
            answer(&answered, "exhaustion:log_flood"),
            &Answer::unjudged(why)
        );
    }

    #[test]
    fn the_operator_s_tests_left_to_the_prober_are_each_named_once_in_order() {
        // Each said elsewhere by the image's daemon -- the journal says a
        // line again -- and the configuration's own claims, and the tests it
        // answered itself, not among them.
        let said = "TESTD ok tests:hostname-written [tests.file:40]\n\
            TESTD elsewhere tests:telnet-closed [tests.port:42]\ta port is answered from a network\n\
            TESTD elsewhere ssh:reachable/private [ssh.reachable_from:20]\ta port is answered\n\
            TESTD elsewhere tests:out [tests.route:46]\twhether traffic crosses\n\
            [   12.0] atomos-testd[431]: TESTD elsewhere tests:telnet-closed [tests.port:42]\ta port\n\
            TESTD summary 1 answered, 0 failed, 3 elsewhere\n";
        assert_eq!(
            left_to_the_prober(said),
            ["tests:telnet-closed", "tests:out"]
        );
        assert!(tests_in(
            "tests:out\t3\ttests.route:46\troutes\tprivate\tuplink\n"
        ));
        assert!(!tests_in(CLAIMS));
    }

    #[test]
    fn a_claim_left_out_is_not_asked_whatever_was_said_and_says_by_what() {
        // Q-187: neither machine asks it, and a line about it -- there is
        // none, but were there one -- does not make it held or failed.
        let left = BTreeMap::from([(
            "dns:reaches/9.9.9.9".to_owned(),
            "left out: --leave-out dns:reaches/".to_owned(),
        )]);
        let claims = answers(CLAIMS, (IMAGE, PROBER), (&left, &BTreeMap::new()));
        assert_eq!(
            answer(&claims, "dns:reaches/9.9.9.9"),
            &Answer::not_asked("left out: --leave-out dns:reaches/".to_owned())
        );
        assert_eq!(answer(&claims, "system:hostname/live"), &Answer::held());
    }

    #[test]
    fn every_claim_has_one_answer_the_prober_s_where_it_asked() {
        let claims = answers(
            CLAIMS,
            (IMAGE, PROBER),
            (&BTreeMap::new(), &BTreeMap::new()),
        );
        assert_eq!(claims.len(), 7, "one per claim the image carries");
        assert_eq!(
            answer(&claims, "output:built/uki"),
            &Answer::held(),
            "the UKI the image started is there"
        );
        assert_eq!(answer(&claims, "system:hostname/live"), &Answer::held());
        assert_eq!(
            answer(&claims, "dns:reaches/9.9.9.9"),
            &Answer::failed("nothing matched".to_owned()),
            "the image's own answer, not the prober's about itself"
        );
        assert_eq!(answer(&claims, "ssh:reachable/private"), &Answer::held());
        assert_eq!(
            answer(&claims, "services:ntp/dmz"),
            &Answer::failed("udp/123 at 172.16.20.1 does not answer from dmz".to_owned())
        );
        assert_eq!(
            answer(&claims, "vault:sealed"),
            &Answer::not_built("the TPM's seal waits for the installer".to_owned())
        );
        assert_eq!(
            answer(&claims, "ssh:reachable/uplink"),
            &Answer::not_asked(
                "a port is answered from a network, not from here, and the prober did not ask it"
                    .to_owned()
            ),
            "elsewhere, and nobody there: never a pass"
        );
        assert_eq!(
            claims
                .iter()
                .find(|claim| claim.id == "dns:reaches/9.9.9.9")
                .map(|claim| claim.origin.as_str()),
            Some("dns.upstream:12")
        );
    }

    #[test]
    fn each_answer_keeps_its_kind_and_the_values_its_line_carried() {
        // Technique: partition -- a value-carrying answer of each speaker,
        // one about what is not built, and one nobody answered. Oracle: the
        // specification's answer line (docs/boot/testd.md, "What it says"):
        // the values after the reason, the kind the claims file's.
        let claims = "tests:forwarding\t3\ttests.sysctl:14:7\tkernel-setting\tnet.ipv4.ip_forward\t0\n\
            tests:page\t4\ttests.http:20:5\thttp\tlan\tlan\thttp://gw/\t200\t10\n\
            vault:sealed\t4\tvault.unlock:-\tunbuilt\twhy\tunit-active\tx\n\
            tests:quiet\t3\ttests.command:30:5\tcommand-succeeds\ttrue\n";
        let image = "TESTD failed tests:forwarding [tests.sysctl:14:7]\tit holds \"1\"\ttook=3\texpected=0\tfound=1\n\
            TESTD elsewhere tests:page [tests.http:20:5]\tasked from a network\n\
            TESTD unbuilt vault:sealed [vault.unlock:-]\tthe TPM's seal waits\n";
        let prober = "TESTD probed failed tests:page [tests.http:20:5]\tanswered with 404\tfrom=lan\ttook=41\texpected=200\tfound=404, \"\"\n";
        let answered = answers(
            claims,
            (image, prober),
            (&BTreeMap::new(), &BTreeMap::new()),
        );
        let of = |id: &str| {
            answered
                .iter()
                .find(|claim| claim.id == id)
                .unwrap_or_else(|| panic!("{id}"))
        };
        let forwarding = of("tests:forwarding");
        assert_eq!(forwarding.kind.as_deref(), Some("kernel-setting"));
        let said = forwarding.said.as_deref().expect("its line");
        assert_eq!(
            (
                said.speaker,
                said.took,
                said.expected.as_deref(),
                said.found.as_deref()
            ),
            (Speaker::Machine, Some(3), Some("0"), Some("1"))
        );
        let page = of("tests:page");
        let said = page.said.as_deref().expect("the prober's line");
        assert_eq!(
            (said.speaker, said.from.as_deref(), page.answer.clone()),
            (
                Speaker::Prober,
                Some("lan"),
                Answer::failed("answered with 404".to_owned())
            )
        );
        assert_eq!(
            of("vault:sealed").kind.as_deref(),
            Some("unit-active"),
            "the claim inside"
        );
        let quiet = of("tests:quiet");
        assert_eq!(
            (quiet.said.as_ref(), quiet.kind.as_deref()),
            (None, Some("command-succeeds"))
        );
    }

    #[test]
    fn each_case_of_a_suite_s_last_round_is_a_claim_after_its_suite_in_its_order() {
        // Requirement: decision 0277 §5 -- each case of a suite's report a
        // sub-result `tests:<name>/<case>` with its own outcome, message and
        // duration. Technique: partition over a case's verdicts (ok, failed,
        // skipped), an earlier round a disturbance asked the suite again
        // after (none of its cases), a case of another suite, and a suite
        // left out. Oracle: the
        // specification's case lines (docs/boot/testd.md, "A suite's
        // cases").
        let claims = "tests:suite\t3\ttests.command:9:7\tcommand-reports\t/var/tmp/r.tap\ttimeout\t10\tpytest\n\
            tests:other\t3\ttests.command:20:7\tcommand-reports\t/var/tmp/o.tap\ttimeout\t10\tgo\n\
            tests:left\t3\ttests.command:30:7\tcommand-reports\t/var/tmp/l.tap\ttimeout\t10\tk6\n";
        let image = "TESTD failed tests:suite [tests.command:9:7]\tan earlier round\n\
            TESTD failed tests:suite/gone [tests.command:9:7]\tof the earlier round\n\
            TESTD failed tests:suite [tests.command:9:7]\t1 of 3 cases failed\ttook=900\n\
            TESTD ok tests:suite/login%20page [tests.command:9:7]\t\ttook=12\n\
            TESTD failed tests:suite/health [tests.command:9:7]\texpected 200\ttook=93\n\
            TESTD skipped tests:suite/slow [tests.command:9:7]\tnightly only\n\
            TESTD ok tests:other [tests.command:20:7]\n\
            TESTD ok tests:other/a [tests.command:20:7]\n\
            TESTD ok tests:left/a [tests.command:30:7]\n";
        let left = BTreeMap::from([("tests:left".to_owned(), "left out".to_owned())]);
        let answered = answers(claims, (image, ""), (&left, &BTreeMap::new()));
        let said: Vec<(&str, &Answer, Option<&str>)> = answered
            .iter()
            .map(|claim| (claim.id.as_str(), &claim.answer, claim.kind.as_deref()))
            .collect();
        let suite = Some("command-reports");
        assert_eq!(
            said,
            [
                (
                    "tests:suite",
                    &Answer::failed("1 of 3 cases failed".to_owned()),
                    suite
                ),
                ("tests:suite/login%20page", &Answer::held(), suite),
                (
                    "tests:suite/health",
                    &Answer::failed("expected 200".to_owned()),
                    suite
                ),
                (
                    "tests:suite/slow",
                    &Answer::not_asked("the suite skipped it: nightly only".to_owned()),
                    suite
                ),
                ("tests:other", &Answer::held(), suite),
                ("tests:other/a", &Answer::held(), suite),
                (
                    "tests:left",
                    &Answer::not_asked("left out".to_owned()),
                    suite
                ),
            ]
        );
        // Each case of its suite's place, its time its own line's.
        let health = &answered[2];
        assert_eq!(health.origin, "tests.command:9:7");
        assert_eq!(health.said.as_deref().and_then(|line| line.took), Some(93));
        assert_eq!(super::suite_of("tests:suite/a/b"), Some("tests:suite"));
        assert_eq!(super::suite_of("dns:reaches/9.9.9.9"), None);
        assert_eq!(super::suite_of("tests:suite"), None);
    }

    #[test]
    fn a_suite_s_line_no_case_is_said_by_is_no_case() {
        // Requirement: decision 0277 §5 -- a case is held, failed or
        // skipped. Technique: the partition of the verdicts no case says
        // (`unbuilt`, `elsewhere`, `unjudged`), and a suite the daemon
        // skipped. Oracle:
        // docs/boot/testd.md, "A suite's cases".
        let claims = "tests:suite\t3\ttests.report:9:7\tcommand-reports\t/var/tmp/r.tap\tpytest\n";
        let image = "TESTD skipped tests:suite [tests.report:9:7]\tthe report holds no case\n\
            TESTD unbuilt tests:suite/a [tests.report:9:7]\tlater\n\
            TESTD elsewhere tests:suite/b [tests.report:9:7]\tfrom a network\n\
            TESTD unjudged tests:suite/c [tests.report:9:7]\tafter an attack\n";
        let answered = answers(claims, (image, ""), (&BTreeMap::new(), &BTreeMap::new()));
        let said: Vec<(&str, &Answer)> = answered
            .iter()
            .map(|claim| (claim.id.as_str(), &claim.answer))
            .collect();
        assert_eq!(
            said,
            [(
                "tests:suite",
                &Answer::not_asked("the report holds no case".to_owned())
            )]
        );
    }

    #[test]
    fn a_skipped_line_is_not_asked_by_the_suite_s_words_or_its_daemon_s() {
        // Requirement: a skipped case neither passes nor fails (decision
        // 0277 §6's `not_asked`), and no answer as it arrives gives it.
        // Technique: the skipped partition -- a case with and without the
        // suite's words, a suite whose report held no case. Oracle:
        // docs/boot/testd.md's `skipped`.
        let line = |text: &str| atomos_test_world::answer::Answer::read(text).expect("a line");
        let case = "TESTD skipped tests:suite/slow [tests.command:9:7]";
        assert!(answered(&format!("{case}\tnightly only"), Speaker::Machine).is_none());
        assert_eq!(
            unasked(&line(&format!("{case}\tnightly only"))),
            "the suite skipped it: nightly only"
        );
        assert_eq!(unasked(&line(case)), "the suite skipped it");
        // A suite not asked is said by its daemon's words alone.
        assert_eq!(
            unasked(&line(
                "TESTD skipped tests:suite [tests.report:9:7]\tthe report holds no case"
            )),
            "the report holds no case"
        );
    }

    #[test]
    fn a_claim_answered_twice_is_answered_by_its_last_line() {
        let said = "TESTD failed system:hostname/live [hostname:4]\tnot yet\n\
                    TESTD ok system:hostname/live [hostname:4]\n";
        assert_eq!(
            answer(
                &answers(CLAIMS, (said, ""), (&BTreeMap::new(), &BTreeMap::new())),
                "system:hostname/live"
            ),
            &Answer::held()
        );
    }

    #[test]
    fn a_daemon_that_can_ask_nothing_says_why_and_that_is_its_last_line() {
        let said = "TESTD probing: on every wire\n\
                    TESTD probed nothing\tprivate: no card has the address 52:54:00:a1:00:01\n";
        assert_eq!(
            could_not(said, "TESTD probed "),
            Some("private: no card has the address 52:54:00:a1:00:01".to_owned())
        );
        assert_eq!(
            could_not(
                "TESTD nothing /usr/lib/atomos/expectations could not be read\n",
                "TESTD "
            ),
            Some("/usr/lib/atomos/expectations could not be read".to_owned())
        );
        assert_eq!(could_not(IMAGE, "TESTD "), None);
        assert_eq!(could_not(PROBER, "TESTD probed "), None);
        assert_eq!(
            could_not("TESTD probed nothing\tprivate", "TESTD probed "),
            None,
            "a line not yet ended"
        );
    }

    #[test]
    fn a_daemon_has_summed_up_once_its_summary_line_is_there() {
        assert!(summed_up(IMAGE, "TESTD "));
        assert!(!summed_up(IMAGE, "TESTD probed "));
        assert!(summed_up(PROBER, "TESTD probed "));
        assert!(summed_up(PROBER, "TESTD "), "the prober's own summary");
        assert!(!summed_up("TESTD ok a [b]\n", "TESTD "));
        assert!(
            !summed_up("TESTD ok a [b]\nTESTD summary 72", "TESTD "),
            "a line not yet ended"
        );
    }

    #[test]
    fn each_line_is_an_answer_as_it_arrives_but_one_asked_elsewhere() {
        let said = |line: &str| answered(line, Speaker::Machine);
        let claim = said(
            "[ 12.0] atomos-testd[431]: TESTD failed dns:reaches/9.9.9.9 [dns.upstream:12]\tnothing matched",
        )
        .expect("an answer");
        assert_eq!(
            (claim.id.as_str(), claim.origin.as_str(), &claim.answer),
            (
                "dns:reaches/9.9.9.9",
                "dns.upstream:12",
                &Answer::failed("nothing matched".to_owned())
            )
        );
        assert_eq!(
            claim.said.speaker,
            Speaker::Machine,
            "the line it came from, kept"
        );
        assert_eq!(
            said("TESTD ok system:hostname/live [hostname:4]").map(|claim| claim.answer),
            Some(Answer::held())
        );
        assert_eq!(
            said("TESTD unbuilt vault:sealed [vault.unlock:-]\tno TPM").map(|claim| claim.answer),
            Some(Answer::not_built("no TPM".to_owned()))
        );
        assert_eq!(
            said("TESTD elsewhere ssh:reachable/private [ssh.reachable_from:20]\tfrom a network"),
            None,
            "the prober answers it"
        );
        assert_eq!(said("TESTD summary 1 answered, 1 failed"), None);
        assert_eq!(said("Welcome to gw!"), None);
        assert_eq!(
            answered(
                "TESTD probed ok ssh:reachable/private [ssh.reachable_from:20]",
                Speaker::Prober
            )
            .map(|claim| claim.answer),
            Some(Answer::held())
        );
    }

    #[test]
    fn the_breaking_run_is_read_as_the_specification_shows_it() {
        // The lines of docs/boot/testd.md's run, a console's prefix before
        // each and the journal saying one again.
        let specification: Vec<&str> = include_str!("../../../../docs/boot/testd.md")
            .lines()
            .collect();
        let shown: Vec<&str> = specification
            .iter()
            .copied()
            .skip_while(|line| !line.starts_with("TESTD broken "))
            .take_while(|line| line.starts_with("TESTD broken "))
            .collect();
        assert_eq!(shown.len(), 6, "{shown:?}");
        let said = format!(
            "{}\n[   40.1] atomos-testd[612]: {}\n",
            shown
                .iter()
                .map(|line| format!("[   39.0] {line}"))
                .collect::<Vec<_>>()
                .join("\n"),
            shown[1]
        );
        let claim = |id: &str, origin: &str, broken, at| BrokenClaim {
            id: id.to_owned(),
            origin: origin.to_owned(),
            broken,
            taken: None,
            at: Some(at),
        };
        assert_eq!(
            every_broken(&said),
            vec![
                claim(
                    "dns:forwards",
                    "dns.upstream:12:14",
                    Broken::None(
                        "no breaker for a command-succeeds claim: its module says how to break \
                         it, or why it cannot"
                            .to_owned()
                    ),
                    1_798_134_601_380
                ),
                claim(
                    "hardening:running/atomos-time-serve.service",
                    "hardening:-",
                    Broken::Held("it held while it was broken".to_owned()),
                    1_798_134_601_240
                ),
                claim(
                    "system:hostname/live",
                    "hostname:4:11",
                    Broken::Failed(
                        "nothing in the output of hostname matched \"gw01\": broken-by-a-test"
                            .to_owned()
                    ),
                    1_798_134_601_123
                ),
                claim(
                    "system:journal/live",
                    "journal.storage:3",
                    Broken::Unproven(
                        "failed, but not for this fault: no answer where its fault makes \
                         another answer: journalctl --header did not answer within 60 seconds"
                            .to_owned()
                    ),
                    1_798_134_601_301
                ),
                claim(
                    "system:root/no_password",
                    "(always):-",
                    Broken::Unmended(
                        "it does not hold again: root's password field holds a hash, which a \
                         password opens"
                            .to_owned()
                    ),
                    1_798_134_601_377
                ),
            ]
        );
        assert!(summed_up(&said, "TESTD broken "));
        assert!(!summed_up(&said, "TESTD "), "not the answers' summary");
        // A word the specification does not show is no claim's line.
        assert_eq!(
            broken("TESTD broken mended dns:forwards [dns.upstream:12]\tagain"),
            None
        );
        // And its line of a claim that held while its units were held, with
        // what the manager said since: held, said whole.
        let held_line: Vec<&str> = specification
            .iter()
            .copied()
            .filter(|line| line.starts_with("TESTD broken held tests:web-runs "))
            .collect();
        assert_eq!(held_line.len(), 1, "{held_line:?}");
        let why = held_line[0].split('\t').nth(1).expect("why, after a tab");
        assert!(why.contains("since web.service was held, the manager said: "));
        assert_eq!(
            every_broken(held_line[0]),
            vec![claim(
                "tests:web-runs",
                "tests.name:14:11",
                Broken::Held(why.to_owned()),
                1_798_134_652_180
            )]
        );
    }

    #[test]
    fn a_claim_whose_line_ends_at_its_origin_has_no_kind_and_is_answered_as_any() {
        // Technique: boundary value over the claims file's fields; oracle:
        // docs/boot/testd.md's claim line -- the kind is the fourth field,
        // and a line of three carries none, still answered by the image.
        let claims = answers(
            "system:hostname/live\t4\thostname:4\n",
            (IMAGE, PROBER),
            (&BTreeMap::new(), &BTreeMap::new()),
        );
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].kind, None);
        assert_eq!(claims[0].origin, "hostname:4");
        assert_eq!(claims[0].answer, Answer::held());
    }

    /// Requirement: M3.226 -- a claim not shown able to fail fails the
    /// breaking run: held, failed for another reason, or not mended.
    /// Technique: every variant. Oracle: docs/cli.md's breaking run.
    #[test]
    fn only_a_claim_shown_able_to_fail_or_without_a_breaker_passes_the_breaking_run() {
        for (came, wrong) in [
            (Broken::Failed(String::new()), false),
            (Broken::None(String::new()), false),
            (Broken::Held(String::new()), true),
            (Broken::Unproven(String::new()), true),
            (Broken::Unmended(String::new()), true),
        ] {
            assert_eq!(came.wrong(), wrong, "{came:?}");
        }
    }

    #[test]
    fn what_the_daemon_broke_is_read_with_the_outcome_its_fault_makes() {
        // Requirement: M3.226. Technique: partition -- each of the four
        // outcomes; why not, after a tab; an outcome said wrong or not at
        // all, a breaker said wrong; and nothing about another claim, or
        // another word. Oracle: docs/boot/testd.md's `TESTD broke` line.
        for outcome in Outcome::ALL {
            for (after, another) in [("", false), (" another", true)] {
                assert_eq!(
                    broke(
                        &format!("[ 3.0] TESTD broke a:b {}{after}\r", outcome.word()),
                        "a:b"
                    ),
                    Some(Broke::To { outcome, another })
                );
            }
        }
        assert_eq!(
            broke("TESTD broke a:b\tit could not be broken: no", "a:b"),
            Some(Broke::Not("it could not be broken: no".to_owned()))
        );
        for (line, word) in [("TESTD broke a:b", ""), ("TESTD broke a:b quiet", "quiet")] {
            assert_eq!(
                broke(line, "a:b"),
                Some(Broke::Unsaid(format!(
                    "the daemon said it broke it, and no outcome its fault makes: {word:?}"
                )))
            );
        }
        assert_eq!(broke("TESTD broke a:bc silent", "a:b"), None);
        assert_eq!(broke("TESTD mended a:b", "a:b"), None);
    }

    #[test]
    fn what_the_prober_held_is_broken_one_claim_at_a_time_and_said_as_the_breaking_run_says_it() {
        // What held, once each and only that -- each by its last answer: a
        // claim asked once more after its round, and failed then, does not.
        let said = "TESTD probed ok ssh:reachable/private [ssh.reachable_from:20]\n\
                    TESTD probed failed ssh:closed/uplink [ssh:-]\twhy\n\
                    [ 9.1] TESTD probed ok ssh:reachable/private [ssh.reachable_from:20]\n\
                    TESTD probed ok networks:lease_names_reloaded/lan [networks.dhcp:14]\n\
                    TESTD probed failed networks:lease_names_reloaded/lan [networks.dhcp:14]\t\
                    lost with the reload\n\
                    TESTD elsewhere ssh:reachable/private [ssh.reachable_from:20]\tfrom a \
                    network\n";
        assert_eq!(
            held(said, Speaker::Prober).into_iter().collect::<Vec<_>>(),
            [(
                "ssh:reachable/private".to_owned(),
                "ssh.reachable_from:20".to_owned()
            )]
        );
        assert_eq!(held(said, Speaker::Machine), BTreeMap::new());
        // The image's daemon read the same way: a claim it answered, and
        // then said is asked elsewhere, is not its to hold.
        let image = "TESTD ok system:hostname/live [hostname:4]\n\
                     TESTD ok ssh:reachable/private [ssh.reachable_from:20]\n\
                     TESTD elsewhere ssh:reachable/private [ssh.reachable_from:20]\tfrom a \
                     network\n";
        assert_eq!(
            held(image, Speaker::Machine)
                .into_iter()
                .collect::<Vec<_>>(),
            [("system:hostname/live".to_owned(), "hostname:4".to_owned())]
        );
        // What the image's daemon says it did: done, or not and why -- and
        // nothing about another claim whose id begins the same.
        assert_eq!(done("TESTD mended a:b", "mended", "a:b"), Some(Ok(())));
        assert_eq!(
            done(
                "[ 3.0] TESTD mended a:b\tit is not broken\r",
                "mended",
                "a:b"
            ),
            Some(Err("it is not broken".to_owned()))
        );
        assert_eq!(done("TESTD mended a:bc", "mended", "a:b"), None);
        assert_eq!(done("TESTD mended a:b", "broke", "a:b"), None);
        // Said as the breaking run says it, and read back as it is read.
        for came in [
            Broken::Failed(String::new()),
            Broken::Failed("nothing in /etc/hostname matched \"gw\"".to_owned()),
            // A command's why, every line of it on the one: the script, a
            // tab, what it said, a backslash and a carriage return.
            Broken::Failed("timeout 180 sh -c node=$0\nroot=$1\texited 1: a\\b\r".to_owned()),
            Broken::Held("it held while it was broken".to_owned()),
            Broken::Unproven("failed, but not for this fault: no answer".to_owned()),
            Broken::Unmended("it does not hold again: why".to_owned()),
            Broken::None("why not".to_owned()),
            Broken::Unheld("the workload could not be frozen".to_owned()),
            Broken::Unjudged("an attack before it outlived its kill".to_owned()),
        ] {
            let line = broken_line(
                "ssh:reachable/private",
                "ssh.reachable_from:20",
                &came,
                (Duration::from_millis(4021), None),
            );
            assert!(!line.contains(['\n', '\r']), "{line}");
            assert_eq!(
                broken(&line),
                Some(BrokenClaim {
                    id: "ssh:reachable/private".to_owned(),
                    origin: "ssh.reachable_from:20".to_owned(),
                    broken: came,
                    taken: None,
                    at: None,
                })
            );
        }
        // Why it failed while broken, after a tab as the daemon says it --
        // or nothing there -- and how long it took after another.
        let took = Duration::from_millis(12);
        assert_eq!(
            broken_line(
                "a:b",
                "a:1",
                &Broken::Failed("a:b found x".to_owned()),
                (took, None)
            ),
            "TESTD broken failed a:b [a:1]\ta:b found x\ttook=12"
        );
        assert_eq!(
            broken_line("a:b", "a:1", &Broken::Failed(String::new()), (took, None)),
            "TESTD broken failed a:b [a:1]\t\ttook=12"
        );
        // Read without the time it took, a line of a daemon that says none
        // as it is, and a why that ends in what is no time kept whole.
        for (line, why) in [
            ("TESTD broken failed a:b [a:1]\t\ttook=12", ""),
            ("TESTD broken failed a:b [a:1]\tfound x", "found x"),
            ("TESTD broken failed a:b [a:1]", ""),
            (
                "TESTD broken failed a:b [a:1]\tfound x\ttook=soon",
                "found x\ttook=soon",
            ),
        ] {
            assert_eq!(
                broken(line).map(|claim| claim.broken),
                Some(Broken::Failed(why.to_owned())),
                "{line}"
            );
        }
    }

    #[test]
    fn a_breaking_line_says_when_its_claim_came_out_after_its_reason() {
        // Technique: partition of the breaking line's tail -- a reason and a
        // time, a time and no reason, a reason that holds `at=` of its own,
        // and no time; a reason, how long it took and a time. Oracle: the
        // daemon's form (testd's breaking module): why after a tab,
        // `took=` and digits after another, `at=` and digits after a third.
        let read = |line: &str| broken(line).map(|claim| (claim.broken, claim.at));
        assert_eq!(
            read("TESTD broken failed a:b [a:1]\tnothing matched\tat=1798134594123"),
            Some((
                Broken::Failed("nothing matched".to_owned()),
                Some(1_798_134_594_123)
            ))
        );
        assert_eq!(
            read("TESTD broken failed a:b [a:1]\tnothing matched\ttook=212\tat=1798134594123"),
            Some((
                Broken::Failed("nothing matched".to_owned()),
                Some(1_798_134_594_123)
            ))
        );
        assert_eq!(
            read("TESTD broken failed a:b [a:1]\t\ttook=212\tat=7"),
            Some((Broken::Failed(String::new()), Some(7)))
        );
        assert_eq!(
            read("[ 3.0] TESTD broken failed a:b [a:1]\t\tat=7\r"),
            Some((Broken::Failed(String::new()), Some(7)))
        );
        assert_eq!(
            read("TESTD broken held a:b [a:1]\tthe page said at=7"),
            Some((Broken::Held("the page said at=7".to_owned()), None))
        );
        assert_eq!(
            read("TESTD broken none a:b [a:1]\tno breaker\tat=soon"),
            Some((Broken::None("no breaker\tat=soon".to_owned()), None))
        );
        assert_eq!(
            read("TESTD broken failed a:b [a:1]"),
            Some((Broken::Failed(String::new()), None))
        );
    }

    /// Requirement: REQ-TEST-894 -- what the machine's host took while a
    /// claim was broken, asked, mended and asked again is read as the one
    /// typed value the daemon wrote, never from the text before it.
    /// Technique: partition of the line's tail -- the two values after
    /// `took=` and before `at=`, after the why alone, and a why whose text
    /// says them.
    /// Oracle: the daemon's form (testd's breaking module).
    #[test]
    fn what_the_host_took_of_a_breaking_line_is_read_as_its_values() {
        let taken = Taken {
            steal: 4,
            unaccounted: 61_000,
        };
        let why = taken.before("not mended: did not answer within 60 seconds");
        let read = |line: &str| broken(line).map(|claim| (claim.broken, claim.taken, claim.at));
        assert_eq!(
            read(&format!(
                "TESTD broken unmended a:b [a:1]\t{why}\ttook=70000\t{}\tat=7",
                taken.written()
            )),
            Some((Broken::Unmended(why.clone()), Some(taken), Some(7)))
        );
        assert_eq!(
            read(&format!(
                "TESTD broken held a:b [a:1]\tit held\t{}",
                taken.written()
            )),
            Some((Broken::Held("it held".to_owned()), Some(taken), None))
        );
        // The words alone are no value.
        assert_eq!(
            read(&format!("TESTD broken unmended a:b [a:1]\t{why}\ttook=1")),
            Some((Broken::Unmended(why), None, None))
        );
    }

    #[test]
    fn what_the_run_answered_itself_is_said_as_its_own_line_with_its_evidence() {
        // Technique: partition of the claims the run hands on -- one it
        // held, one it failed, one a daemon answered, one nobody asked.
        // Oracle: roadmap M0.268 -- every claim judged leaves one record:
        // the run's line (`TESTD run`), which the answer line's one
        // definition reads back, with the claim's kind, its fields as the
        // claims file holds them, the raw answer of one that held and when.
        use atomos_test_record::Said;
        use atomos_test_world::answer::{Answer as Line, Verdict};

        let claims_file = "output:built/uki\t4\ttarget:2\tartefact\tuki\n\
            wires:crossed/lan\t4\tnetworks.lan:9\tencrypted\tlan\n";
        let daemon = Line::read("TESTD ok system:hostname/live [hostname:4]").expect("a line");
        let mut claims = vec![
            Claim {
                kind: Some("artefact".to_owned()),
                ..Claim::new("output:built/uki", "target:2", Answer::held())
            },
            Claim {
                kind: Some("encrypted".to_owned()),
                ..Claim::new(
                    "wires:crossed/lan",
                    "networks.lan:9",
                    Answer::failed("dns in the clear".to_owned()),
                )
            },
            Claim {
                said: Some(Box::new(daemon.clone())),
                ..Claim::new("system:hostname/live", "hostname:4", Answer::held())
            },
            Claim::new("tests:left", "-", Answer::not_asked("left out".to_owned())),
        ];
        let told = told_by_the_run(
            &mut claims,
            claims_file,
            |claim| said_content(claim.id.as_bytes()),
            1_798_134_594_000,
        );
        let uki = said_content(b"output:built/uki");
        assert_eq!(
            told,
            format!(
                "TESTD run ok output:built/uki [target:2]\t\tkind=artefact\tasked=uki\t\
                 raw-digest={}\tat=1798134594000\n\
                 TESTD run failed wires:crossed/lan [networks.lan:9]\tdns in the clear\t\
                 kind=encrypted\tasked=lan\tat=1798134594000\n",
                uki.written()
            )
        );
        let lines: Vec<Line> = told.lines().filter_map(Line::read).collect();
        assert_eq!(lines.len(), 2);
        assert!(lines.iter().all(|line| line.speaker == Speaker::Run));
        assert_eq!(lines[0].raw, Some(uki));
        assert_eq!(lines[1].verdict, Verdict::Failed);
        // Each claim the run answered keeps its line; a daemon's and an
        // unasked one are as they were.
        assert_eq!(claims[0].said.as_deref(), Some(&lines[0]));
        assert_eq!(claims[1].said.as_deref(), Some(&lines[1]));
        assert_eq!(claims[2].said.as_deref(), Some(&daemon));
        assert_eq!(claims[3].said, None);
        // A short value whole, content by its digest alone.
        assert_eq!(said_value("uki"), Said::Whole("uki".to_owned()));
        assert!(matches!(
            said_content(b"uki"),
            Said::Digest { length: 3, .. }
        ));
    }

    /// Requirement roadmap M0.268 -- every claim judged leaves one record --
    /// with the daemons' verdict for a claim not judged, which is no pass: a
    /// claim the run answered itself and could not judge (a test of steps
    /// whose check its daemon could not judge) leaves the run's own line,
    /// `unjudged`, with why and no raw answer; one not built leaves none,
    /// as one nobody asked. Technique: partition of the run's own answers
    /// beside the held and failed ones above. Oracle: the answer line's one
    /// definition (`atomos_test_world::answer`), which reads it back.
    #[test]
    fn what_the_run_could_not_judge_itself_is_said_unjudged_and_what_was_not_built_not_at_all() {
        use atomos_test_world::answer::{Answer as Line, Verdict};

        let claims_file = "tests:t\t4\ttests.steps:1\tsteps\n";
        let mut claims = vec![
            Claim::new(
                "tests:t",
                "tests.steps:1",
                Answer::unjudged("step 2, tests:t/2: not made".to_owned()),
            ),
            Claim::new(
                "tests:u",
                "tests.steps:9",
                Answer::not_built("roadmap M3.158".to_owned()),
            ),
        ];
        let told = told_by_the_run(
            &mut claims,
            claims_file,
            |claim| said_content(claim.id.as_bytes()),
            1_798_134_594_000,
        );
        let lines: Vec<Line> = told.lines().filter_map(Line::read).collect();
        assert_eq!(lines.len(), 1, "{told}");
        assert_eq!(lines[0].speaker, Speaker::Run);
        assert_eq!(lines[0].verdict, Verdict::Unjudged);
        assert_eq!(lines[0].id, "tests:t");
        assert_eq!(lines[0].reason, "step 2, tests:t/2: not made");
        assert_eq!(lines[0].raw, None);
        assert_eq!(lines[0].at, Some(1_798_134_594_000));
        assert_eq!(claims[0].said.as_deref(), Some(&lines[0]));
        assert_eq!(claims[1].said, None);
    }

    #[test]
    fn a_page_claim_the_run_answered_says_its_request_content_by_its_digest_alone() {
        // Technique: breaker -- a login's body with a password planted in
        // it, short enough that a line would say it whole, in a page claim
        // the run answers itself, plain and unbuilt. Oracle: the
        // specification's rule that content is said by its length and
        // SHA-256 alone (docs/boot/testd.md, "What it says"), and the test
        // daemon's line of the same claim (`atomos_test_world::answer::asked`, the one function
        // of both): neither the content nor the password is on the run's
        // line, the content's digest is, and every other field stands.
        use atomos_test_record::Said;
        use atomos_test_world::answer::Answer as Line;

        let password = "dummy-planted-2";
        let content = format!("{{\"user\":\"admin\",\"password\":\"{password}\"}}");
        let fields = [
            "lan",
            "lan",
            "https://gw/login",
            "200",
            "5",
            "POST",
            "application/json",
            "login.json",
            content.as_str(),
        ];
        let claims_file = format!(
            "web:login\t4\tpages:3\thttp\t{}\n\
             web:later\t4\tpages:9\tunbuilt\tthe pages module\thttp\t{}\n",
            fields.join("\t"),
            fields.join("\t")
        );
        let mut claims = vec![
            Claim {
                kind: Some("http".to_owned()),
                ..Claim::new("web:login", "pages:3", Answer::held())
            },
            Claim {
                kind: Some("http".to_owned()),
                ..Claim::new(
                    "web:later",
                    "pages:9",
                    Answer::failed("not built".to_owned()),
                )
            },
        ];
        let told = told_by_the_run(&mut claims, &claims_file, |_| said_value("200"), 1);
        assert!(
            !told.contains(&content) && !told.contains(password),
            "{told}"
        );
        let digest = Said::content(content.as_bytes(), atomos_cryptography::digest::content);
        let mut asked = fields.map(str::to_owned).to_vec();
        if let Some(last) = asked.last_mut() {
            *last = digest.written();
        }
        let lines: Vec<Line> = told.lines().filter_map(Line::read).collect();
        assert_eq!(
            lines[0].asked,
            Some(Said::Whole(asked.join("\t"))),
            "the content by its digest, every other field as written"
        );
        let mut unbuilt = vec!["the pages module".to_owned(), "http".to_owned()];
        unbuilt.extend(asked);
        assert_eq!(lines[1].asked, Some(Said::Whole(unbuilt.join("\t"))));
        // What the test daemon says of the same claim, by the same function.
        let daemon = atomos_test_world::answer::asked(
            "http",
            &fields.map(str::to_owned),
            atomos_cryptography::digest::content,
        );
        assert_eq!(lines[0].asked, Some(daemon));
    }

    #[test]
    fn a_start_alone_is_read_as_the_daemon_says_it_with_the_cluster_s_claims_left() {
        // Requirement: decision 0148, amended 2026-12-27 -- a start whose
        // cluster's other members are gone says so, and leaves its cluster's
        // claims, each said, and the harness reads k3s's state on the line.
        // Technique: partition of the lines -- the start's word, a claim
        // left for the cluster, one left for the attack round, an answer, a
        // state, a state unread, another unit's state. Oracle:
        // docs/boot/testd.md's lines.
        let away = atomos_test_world::answer::THE_CLUSTER_AWAY;
        let said = format!(
            "[ 4.2] atomos-testd[1]: TESTD alone\t{away}\r\n\
             TESTD elsewhere k3s:ready [sites.cluster:3]\t{away}\n\
             TESTD elsewhere layers:lower [layers:1]\t{}\n\
             TESTD ok system:hostname/live [hostname:4]\n",
            atomos_test_world::answer::THE_ATTACK_ROUND
        );
        assert!(started_alone(&said));
        assert!(!started_alone("TESTD alone unread\tzfs: no pool\n"));
        assert!(!started_alone(IMAGE));
        assert_eq!(
            left_to_the_cluster(&said).into_iter().collect::<Vec<_>>(),
            ["k3s:ready"]
        );
        assert!(left_to_the_cluster(IMAGE).is_empty());
        assert_eq!(
            state_of(
                "[ 9.1] TESTD state k3s.service\tactivating\r",
                "k3s.service"
            ),
            Some(Ok("activating"))
        );
        assert_eq!(
            state_of("TESTD state k3s.service\tunread: no bus", "k3s.service"),
            Some(Err("no bus"))
        );
        assert_eq!(
            state_of("TESTD state multi-user.target\tactive", "k3s.service"),
            None
        );
    }
}

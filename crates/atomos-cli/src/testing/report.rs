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
//! each whole as the daemon said it on its own line ("Said on its line"):
//! a line begins with `TESTD `, and one that does not is none of its. A
//! claim answered twice is answered by its last line.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use atomos_config::expectations::OPERATORS_TEST;
use atomos_test_record::Said;
use atomos_test_world::answer::{
    ATTACK, Answer as Line, Speaker, THE_ATTACK_ROUND, Verdict, suite_of,
};
use atomos_test_world::broken::Came;
use atomos_test_world::unescape;

/// The run's own console, in its directory: the lines `atomos test` says of
/// the claims it answers itself (`TESTD run ...`, [`told_by_the_run`]),
/// kept with the machines' consoles as every `*.serial.log` of the run is.
pub(crate) const RUN_CONSOLE: &str = "atomos-test.serial.log";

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
            let kind = match fields.get(3..) {
                Some(["unbuilt", _, inner, ..]) => Some((*inner).to_owned()),
                Some([kind, ..]) => Some((*kind).to_owned()),
                _ => None,
            };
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
            let answer = match (said.map(|said| said.verdict), artefact) {
                (Some(Verdict::Elsewhere) | None, true) | (Some(Verdict::Ok), _) => Answer::held(),
                (Some(Verdict::Failed), _) => Answer::failed(reason(said)),
                (Some(Verdict::Unbuilt), _) => Answer::not_built(reason(said)),
                // A suite not asked, as its daemon says why: the report held
                // no case.
                (Some(Verdict::Skipped), _) => Answer::not_asked(reason(said)),
                (Some(Verdict::Unjudged), _) => Answer::unjudged(reason(said)),
                (Some(Verdict::Elsewhere), false) => {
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

/// The kind of a claim that runs a person's suite and reads its report
/// (`docs/boot/testd.md`, `command-reports`).
pub(crate) const SUITE: &str = "command-reports";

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
    Some(match line.verdict {
        Verdict::Ok => Answer::held(),
        Verdict::Failed => Answer::failed(line.reason.clone()),
        Verdict::Skipped => Answer::not_asked(skipped(&line.reason)),
        Verdict::Unbuilt | Verdict::Unjudged | Verdict::Elsewhere => return None,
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

/// Why a line says what it says: its reason.
fn reason(said: Option<&Line>) -> String {
    said.map_or_else(String::new, |said| said.reason.clone())
}

/// Whether a daemon has said its last line -- the image's summary, or the
/// prober's: a line of `said` that begins with `prefix` and `summary `.
pub(crate) fn summed_up(said: &str, prefix: &str) -> bool {
    said.lines().any(|line| {
        line.strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with("summary "))
    })
}

/// Why a daemon could ask nothing at all, where it said so: `TESTD nothing`
/// for a claims file it could not open, `TESTD probed nothing` for wires the
/// prober could not stand on. A last line as much as a summary is.
pub(crate) fn could_not(said: &str, prefix: &str) -> Option<String> {
    said.lines().find_map(|line| {
        // A space after the word for the daemon's own claims, a tab for the
        // prober's: what follows is the reason either way.
        line.strip_prefix(prefix)?
            .strip_prefix("nothing")
            .and_then(|why| why.strip_prefix([' ', '\t']))
            .map(str::to_owned)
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

/// A line of the breaking run's without when it was said, and when: the
/// `at=` last after a tab, milliseconds since the Unix epoch, where the line
/// says it (roadmap M0.268).
fn stamped(line: &str) -> (&str, Option<u64>) {
    match line.rsplit_once("\tat=") {
        Some((before, at)) if !at.is_empty() && at.bytes().all(|digit| digit.is_ascii_digit()) => {
            (before, at.parse().ok())
        }
        _ => (line, None),
    }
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
    /// It did not hold again once mended, or could not be broken: the
    /// breaker is wrong, and why.
    Unmended(String),
    /// Nothing broke it, and why.
    None(String),
    /// It did not hold as the breaking boot answered it, before anything
    /// was broken, and what it said: a red of its own, which the reds of
    /// the claims broken after it may follow from.
    Unheld(String),
}

/// One claim, and how it came out of being broken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BrokenClaim {
    pub(crate) id: String,
    pub(crate) origin: String,
    pub(crate) broken: Broken,
    /// The answer's line it was given while broken, where it was asked.
    pub(crate) asked: Option<String>,
    /// The answer's line it was given once mended, where it was asked.
    pub(crate) mended: Option<String>,
    /// How long breaking it, asking it, mending it and asking it again took,
    /// where the line says it.
    pub(crate) took: Option<Duration>,
    /// When the breaking run said it, in milliseconds since the Unix epoch,
    /// where its line says so.
    pub(crate) at: Option<u64>,
}

/// How one line of the breaking run says a claim came out, where it is
/// one ([`atomos_test_world::broken`]): `TESTD broken <word> <id>
/// [<origin>]`, and after a tab why, its answers and how long it took, and
/// after another when, `at=` ([`stamped`]).
pub(crate) fn broken(line: &str) -> Option<BrokenClaim> {
    let (line, at) = stamped(line);
    let said = atomos_test_world::broken::Broken::read(line)?;
    let broken = match said.came {
        Came::Failed => Broken::Failed(said.why),
        Came::Held => Broken::Held(said.why),
        Came::Unmended => Broken::Unmended(said.why),
        Came::None => Broken::None(said.why),
        Came::Unheld => Broken::Unheld(said.why),
    };
    Some(BrokenClaim {
        id: said.id,
        origin: said.origin,
        broken,
        asked: said.asked,
        mended: said.mended,
        took: said.took.map(Duration::from_millis),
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

/// A claim, how it came out of being broken and how long that took, as the
/// breaking run says it: the line [`broken`] reads, why and each answer
/// carried as far as their bound, and the time last, in whole milliseconds
/// ([`atomos_test_world::broken::Broken::written`]), and when it was said
/// after it, `at=`, where it says so ([`stamped`]).
pub(crate) fn broken_line(claim: &BrokenClaim) -> String {
    let (came, why) = match &claim.broken {
        Broken::Failed(why) => (Came::Failed, why),
        Broken::Held(why) => (Came::Held, why),
        Broken::Unmended(why) => (Came::Unmended, why),
        Broken::None(why) => (Came::None, why),
        Broken::Unheld(why) => (Came::Unheld, why),
    };
    let line = atomos_test_world::broken::Broken {
        came,
        id: claim.id.clone(),
        origin: claim.origin.clone(),
        why: why.clone(),
        asked: claim.asked.clone(),
        mended: claim.mended.clone(),
        took: claim
            .took
            .map(|took| u64::try_from(took.as_millis()).unwrap_or(u64::MAX)),
    }
    .written();
    match claim.at {
        Some(at) => format!("{line}\tat={at}"),
        None => line,
    }
}

/// What the daemon's line says it did to the claim `id`, where it is its
/// answer to that: `TESTD <word> <id>` -- done -- or why it was not, after a
/// tab.
pub(crate) fn done(line: &str, word: &str, id: &str) -> Option<Result<(), String>> {
    let rest = line.strip_prefix(&format!("TESTD {word} "))?;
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
/// a line that is no answer, says the claim is asked elsewhere -- the
/// prober answers that one -- or says it was left out, which is no answer.
pub(crate) fn answered(line: &str, speaker: Speaker) -> Option<Answered> {
    let said = one(line, speaker)?;
    let answer = match said.verdict {
        Verdict::Ok => Answer::held(),
        Verdict::Failed => Answer::failed(said.reason.clone()),
        Verdict::Unbuilt => Answer::not_built(said.reason.clone()),
        Verdict::Unjudged => Answer::unjudged(said.reason.clone()),
        Verdict::Elsewhere | Verdict::Skipped => return None,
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
    let Some(answer) = answered(line, speaker).map(|claim| claim.answer) else {
        return Err(format!("{line:?} is no answer"));
    };
    match answer.verdict {
        atomos_test_record::Verdict::Held => Ok(()),
        atomos_test_record::Verdict::Failed
        | atomos_test_record::Verdict::NotBuilt
        | atomos_test_record::Verdict::Unjudged
        | atomos_test_record::Verdict::Unmet
        | atomos_test_record::Verdict::NotAsked
        | atomos_test_record::Verdict::HeldWhileBroken
        | atomos_test_record::Verdict::NotBreakable
        | atomos_test_record::Verdict::Invalid
        | atomos_test_record::Verdict::Undecided
        | atomos_test_record::Verdict::Recorded => Err(answer.reason),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use atomos_test_world::answer::Speaker;

    use super::{
        Answer, Broken, BrokenClaim, Claim, answered, answers, broken, broken_line, could_not,
        done, every_broken, held, holds, left_to_the_prober, said_content, said_value, summed_up,
        tests_in, told_by_the_run,
    };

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

    /// What the image said, as the document shows it.
    const IMAGE: &str = "TESTD ok system:hostname/live [hostname:4]\n\
        TESTD failed dns:reaches/9.9.9.9 [dns.upstream:12]\tnothing matched\n\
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
        // Each said elsewhere by the image's daemon -- once each, though it
        // said one again -- and the configuration's own claims, and the tests
        // it answered itself, not among them.
        let said = "TESTD ok tests:hostname-written [tests.file:40]\n\
            TESTD elsewhere tests:telnet-closed [tests.port:42]\ta port is answered from a network\n\
            TESTD elsewhere ssh:reachable/private [ssh.reachable_from:20]\ta port is answered\n\
            TESTD elsewhere tests:out [tests.route:46]\twhether traffic crosses\n\
            TESTD elsewhere tests:telnet-closed [tests.port:42]\ta port\n\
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
    }

    #[test]
    fn a_suite_s_line_no_case_is_said_by_is_no_case() {
        // Requirement: decision 0277 §5 -- a case is held, failed or
        // skipped. Technique: the partition of the verdicts no case says
        // (`unbuilt`, `elsewhere`), and a suite the daemon skipped. Oracle:
        // docs/boot/testd.md, "A suite's cases".
        let claims = "tests:suite\t3\ttests.report:9:7\tcommand-reports\t/var/tmp/r.tap\tpytest\n";
        let image = "TESTD skipped tests:suite [tests.report:9:7]\tthe report holds no case\n\
            TESTD unbuilt tests:suite/a [tests.report:9:7]\tlater\n\
            TESTD elsewhere tests:suite/b [tests.report:9:7]\tfrom a network\n";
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
    fn a_case_the_suite_skipped_is_not_asked_as_it_arrives() {
        // Requirement: a skipped case neither passes nor fails (decision
        // 0277 §6's `not_asked`): as it arrives its line is no answer, and
        // why it was not asked is said in the suite's words where it has
        // them. Technique: the skipped partition, with and without the
        // suite's words. Oracle: docs/boot/testd.md's `skipped`.
        let line =
            |reason: &str| format!("TESTD skipped tests:suite/slow [tests.command:9:7]{reason}");
        let unasked =
            |line: &str| super::one(line, Speaker::Machine).map(|said| super::unasked(&said));
        for reason in ["\tnightly only", ""] {
            assert_eq!(
                answered(&line(reason), Speaker::Machine),
                None,
                "{reason:?}"
            );
        }
        assert_eq!(
            unasked(&line("\tnightly only")).as_deref(),
            Some("the suite skipped it: nightly only")
        );
        assert_eq!(unasked(&line("")).as_deref(), Some("the suite skipped it"));
        // A suite not asked is said by its daemon's words alone.
        let suite = "TESTD skipped tests:suite [tests.report:9:7]\tthe report holds no case";
        assert_eq!(answered(suite, Speaker::Machine), None);
        assert_eq!(unasked(suite).as_deref(), Some("the report holds no case"));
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
        // Nothing but the word, or a line that only holds the words: no
        // daemon's line that it could ask nothing.
        assert_eq!(could_not("TESTD probed nothing\n", "TESTD probed "), None);
        assert_eq!(
            could_not("[ 1.0] TESTD nothing at all\n", "TESTD "),
            None,
            "a console's line is none of the daemon's"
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
            !summed_up("[ 9.0] TESTD summary 72 answered\n", "TESTD "),
            "a console's line is none of the daemon's"
        );
    }

    /// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (the boot's line, docs/boot/testd.md: no answer, no summary, no refusal).
    #[test]
    fn the_line_a_daemon_starts_with_is_no_answer_summary_or_refusal() {
        // Partition of the daemon's own lines: the one it says first each
        // time it starts, naming its boot, by the image's daemon and the
        // prober's, alone and before a round. Oracle: the readers of a
        // round -- answers, what held, a summary, why nothing was asked.
        let booted = "TESTD booted 0b3c1f5e2a8d4c6e9f7a1b2c3d4e5f60\n";
        for speaker in [Speaker::Machine, Speaker::Prober] {
            assert!(answered(booted.trim_end(), speaker).is_none());
            assert!(held(booted, speaker).is_empty());
        }
        for prefix in ["TESTD ", "TESTD probed "] {
            assert!(!summed_up(booted, prefix), "{prefix}");
            assert_eq!(could_not(booted, prefix), None, "{prefix}");
        }
        let round = format!("{booted}{IMAGE}");
        assert_eq!(
            held(&round, Speaker::Machine),
            held(IMAGE, Speaker::Machine)
        );
        assert_eq!(left_to_the_prober(booted), Vec::<String>::new());
    }

    #[test]
    fn each_line_is_an_answer_as_it_arrives_but_one_asked_elsewhere() {
        let said = |line: &str| answered(line, Speaker::Machine);
        let claim = said("TESTD failed dns:reaches/9.9.9.9 [dns.upstream:12]\tnothing matched")
            .expect("an answer");
        assert_eq!(
            said("[ 12.0] atomos-testd[431]: TESTD ok system:hostname/live [hostname:4]"),
            None,
            "a console's line is none of the daemon's"
        );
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
        // The lines of docs/boot/testd.md's run, one said again.
        let specification: Vec<&str> = include_str!("../../../../docs/boot/testd.md")
            .lines()
            .collect();
        let shown: Vec<&str> = specification
            .iter()
            .copied()
            .skip_while(|line| !line.starts_with("TESTD broken "))
            .take_while(|line| line.starts_with("TESTD broken "))
            .collect();
        assert_eq!(shown.len(), 5, "{shown:?}");
        let said = format!("{}\n{}\n", shown.join("\n"), shown[1]);
        let claim = |id: &str, origin: &str, took: u64, broken, at| BrokenClaim {
            id: id.to_owned(),
            origin: origin.to_owned(),
            broken,
            asked: None,
            mended: None,
            took: Some(Duration::from_millis(took)),
            at: Some(at),
        };
        assert_eq!(
            every_broken(&said),
            vec![
                claim(
                    "dns:forwards",
                    "dns.upstream:12:14",
                    0,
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
                    5_310,
                    Broken::Held("it held while it was broken".to_owned()),
                    1_798_134_601_240
                ),
                BrokenClaim {
                    asked: Some(
                        "TESTD failed system:hostname/live [hostname:4:11]\tnothing in the output \
                         of hostname matched \"gw01\": broken-by-a-test\ttook=3"
                            .to_owned()
                    ),
                    mended: Some(
                        "TESTD ok system:hostname/live [hostname:4:11]\t\ttook=2".to_owned()
                    ),
                    ..claim(
                        "system:hostname/live",
                        "hostname:4:11",
                        212,
                        Broken::Failed(
                            "nothing in the output of hostname matched \"gw01\": broken-by-a-test"
                                .to_owned()
                        ),
                        1_798_134_601_123
                    )
                },
                claim(
                    "system:root/no_password",
                    "(always):-",
                    30_412,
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
        assert!(
            !summed_up(&said, "TESTD "),
            "the breaking run's summary is not the answers'"
        );
        // A word the specification does not show is no claim's line.
        assert_eq!(
            broken("TESTD broken mended dns:forwards [dns.upstream:12]\tagain"),
            None
        );
    }

    #[test]
    fn the_specification_s_line_of_a_claim_held_while_its_units_were_is_read_whole() {
        let specification: Vec<&str> = include_str!("../../../../docs/boot/testd.md")
            .lines()
            .collect();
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
        let [read] = &every_broken(held_line[0])[..] else {
            panic!("one claim read of {held_line:?}");
        };
        assert_eq!(
            (read.id.as_str(), read.origin.as_str(), &read.broken),
            (
                "tests:web-runs",
                "tests.name:14",
                &Broken::Held(why.to_owned())
            )
        );
        assert_eq!(read.at, Some(1_798_134_652_180));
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

    #[test]
    fn what_the_prober_held_is_broken_one_claim_at_a_time_and_said_as_the_breaking_run_says_it() {
        // What held, once each and only that -- each by its last answer: a
        // claim asked once more after its round, and failed then, does not.
        let said = "TESTD probed ok ssh:reachable/private [ssh.reachable_from:20]\n\
                    TESTD probed failed ssh:closed/uplink [ssh:-]\twhy\n\
                    TESTD probed ok ssh:reachable/private [ssh.reachable_from:20]\n\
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
        assert_eq!(done("TESTD broke a:b", "broke", "a:b"), Some(Ok(())));
        assert_eq!(
            done("TESTD mended a:b\tit is not broken", "mended", "a:b"),
            Some(Err("it is not broken".to_owned()))
        );
        assert_eq!(
            done("[ 3.0] TESTD broke a:b", "broke", "a:b"),
            None,
            "a console's line is none of the daemon's"
        );
        assert_eq!(done("TESTD broke a:bc", "broke", "a:b"), None);
        // A line of the breaking run is whole, its origin closed.
        assert_eq!(broken("TESTD broken failed a:b [a:1"), None);
        assert_eq!(broken("[ 1.0] TESTD broken failed a:b [a:1]"), None);
        assert_eq!(done("TESTD mended a:b", "broke", "a:b"), None);
        // Said as the breaking run says it, and read back as it is read.
        for came in [
            Broken::Failed(String::new()),
            Broken::Failed("nothing in /etc/hostname matched \"gw\"".to_owned()),
            // A command's why, every line of it on the one: the script, a
            // tab, what it said, a backslash and a carriage return.
            Broken::Failed("timeout 180 sh -c node=$0\nroot=$1\texited 1: a\\b\r".to_owned()),
            Broken::Held("it held while it was broken".to_owned()),
            Broken::Unmended("it does not hold again: why".to_owned()),
            Broken::None("why not".to_owned()),
            Broken::Unheld("the workload could not be frozen".to_owned()),
        ] {
            let claim = BrokenClaim {
                id: "ssh:reachable/private".to_owned(),
                origin: "ssh.reachable_from:20".to_owned(),
                broken: came,
                asked: Some("TESTD probed failed ssh:reachable/private [x:1]\tclosed".to_owned()),
                mended: Some("TESTD probed ok ssh:reachable/private [x:1]".to_owned()),
                took: Some(Duration::from_millis(4021)),
                at: Some(1_798_134_601_123),
            };
            let line = broken_line(&claim);
            assert!(!line.contains(['\n', '\r']), "{line}");
            assert_eq!(broken(&line), Some(claim));
        }
    }

    #[test]
    fn a_broken_line_says_why_and_how_long_it_took_after_tabs() {
        // Why it failed while broken, after a tab as the daemon says it --
        // or nothing there -- and how long it took after another.
        let unasked = |broken| BrokenClaim {
            id: "a:b".to_owned(),
            origin: "a:1".to_owned(),
            broken,
            asked: None,
            mended: None,
            took: Some(Duration::from_millis(12)),
            at: None,
        };
        assert_eq!(
            broken_line(&unasked(Broken::Failed("a:b found x".to_owned()))),
            "TESTD broken failed a:b [a:1]\ta:b found x\ttook=12"
        );
        assert_eq!(
            broken_line(&unasked(Broken::Failed(String::new()))),
            "TESTD broken failed a:b [a:1]\t\ttook=12"
        );
        // And none where it says no time, the line ending at the origin.
        assert_eq!(
            broken_line(&BrokenClaim {
                took: None,
                ..unasked(Broken::Failed(String::new()))
            }),
            "TESTD broken failed a:b [a:1]"
        );
        // An answer past its bound is carried cut, its beginning and its end
        // kept and how much is left out said between them.
        let long = BrokenClaim {
            mended: Some("x".repeat(atomos_test_world::broken::ANSWER + 3)),
            ..unasked(Broken::Failed(String::new()))
        };
        assert!(
            broken(&broken_line(&long))
                .and_then(|claim| claim.mended)
                .is_some_and(|mended| {
                    mended.len() <= atomos_test_world::broken::ANSWER
                        && mended.starts_with('x')
                        && mended.ends_with('x')
                        && mended.contains("x [27 octets left out] x")
                }),
            "{}",
            broken_line(&long)
        );
        // Why read apart from the time it took, a line of a daemon that says none
        // as it is; and a time that is no number of milliseconds makes the
        // line none of the breaking run's, as its one grammar says
        // (`atomos_test_world::broken`).
        for (line, why) in [
            ("TESTD broken failed a:b [a:1]\t\ttook=12", ""),
            ("TESTD broken failed a:b [a:1]\tfound x", "found x"),
            ("TESTD broken failed a:b [a:1]", ""),
        ] {
            assert_eq!(
                broken(line).map(|claim| claim.broken),
                Some(Broken::Failed(why.to_owned())),
                "{line}"
            );
        }
        assert_eq!(
            broken("TESTD broken failed a:b [a:1]\tfound x\ttook=soon"),
            None
        );
    }

    #[test]
    fn a_breaking_line_says_when_its_claim_came_out_after_its_reason() {
        // Technique: partition of the breaking line's tail -- a reason and a
        // time, a time and no reason, a reason that holds `at=` of its own,
        // and no time; a reason, how long it took and a time; a console's
        // line. Oracle: the daemon's form (testd's breaking module): why
        // after a tab, `took=` and digits after another, `at=` and digits
        // after a third.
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
        // A console's line is none of the daemon's ("Said on its line").
        assert_eq!(read("[ 3.0] TESTD broken failed a:b [a:1]\t\tat=7\r"), None);
        assert_eq!(
            read("TESTD broken held a:b [a:1]\tthe page said at=7"),
            Some((Broken::Held("the page said at=7".to_owned()), None))
        );
        // A field the line has not, a time that is no number: no line of
        // the daemon's form, as a `took=` that is none is not.
        assert_eq!(
            read("TESTD broken none a:b [a:1]\tno breaker\tat=soon"),
            None
        );
        assert_eq!(
            read("TESTD broken failed a:b [a:1]"),
            Some((Broken::Failed(String::new()), None))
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
}

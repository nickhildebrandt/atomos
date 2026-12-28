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
use atomos_test_world::answer::{
    ATTACK, Answer as Line, Outcome, Speaker, THE_ATTACK_ROUND, Verdict,
};

/// How a claim came out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Answer {
    /// It holds.
    Held,
    /// It does not, and why.
    Failed(String),
    /// Nobody asked it, and why not.
    Unasked(String),
    /// It is about what is not built, and what.
    Unbuilt(String),
    /// It was not judged, and why: an attack after one whose units outlived
    /// their kill, not made (decision 0152). Never a pass: a run with one
    /// did not pass.
    Unjudged(String),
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
                return Some(claim(Answer::Unasked(why.clone()), None));
            }
            if let Some(answer) = here.get(id) {
                return Some(claim(answer.clone(), None));
            }
            // The prober's answer where it asked, and otherwise the image's.
            let said = match from_the_prober.get(id) {
                Some(asked) if matches!(asked.verdict, Verdict::Ok | Verdict::Failed) => {
                    Some(asked)
                }
                _ => from_the_image.get(id),
            };
            let answer = match (said.map(|said| said.verdict), artefact) {
                (Some(Verdict::Elsewhere) | None, true) | (Some(Verdict::Ok), _) => Answer::Held,
                (Some(Verdict::Failed), _) => Answer::Failed(reason(said)),
                (Some(Verdict::Unbuilt), _) => Answer::Unbuilt(reason(said)),
                (Some(Verdict::Unjudged), _) => Answer::Unjudged(reason(said)),
                (Some(Verdict::Elsewhere), false) => {
                    Answer::Unasked(format!("{}, and the prober did not ask it", reason(said)))
                }
                (None, false) => Answer::Unasked("neither daemon answered it".to_owned()),
            };
            // The line an answer of the machines' came from, and none for
            // what nobody asked.
            let said = said.filter(|said| said.verdict != Verdict::Elsewhere);
            Some(claim(answer, said))
        })
        .collect()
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

/// A line of the breaking run's about one claim, anywhere on a line of a
/// console: the word after `TESTD broken `, the claim's id, its origin and
/// why, escaped there as a field is and so every line of it on the one --
/// without the `took=` that ends it, how long the claim took.
fn parts(line: &str) -> Option<(&str, &str, &str, String)> {
    const BROKEN: &str = "TESTD broken ";
    let rest = &line[line.find(BROKEN)? + BROKEN.len()..];
    let (word, rest) = rest.split_once(' ')?;
    let (claim, why) = rest.split_once('\t').unwrap_or((rest, ""));
    let (id, origin) = claim.split_once(" [")?;
    let why = why.trim_end();
    let why = why
        .rsplit_once("\ttook=")
        .filter(|(_, took)| took.parse::<u64>().is_ok())
        .map_or(why, |(why, _)| why);
    Some((
        word,
        id,
        origin.trim_end().trim_end_matches(']'),
        atomos_test_world::unescape(why),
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
}

/// How one line of the breaking run says a claim came out, where it is
/// one: `TESTD broken <word> <id> [<origin>]`, and after a tab why.
pub(crate) fn broken(line: &str) -> Option<BrokenClaim> {
    let (word, id, origin, why) = parts(line)?;
    let broken = match word {
        "failed" => Broken::Failed(why),
        "held" => Broken::Held(why),
        "unproven" => Broken::Unproven(why),
        "unmended" => Broken::Unmended(why),
        "none" => Broken::None(why),
        _ => return None,
    };
    Some(BrokenClaim {
        id: id.to_owned(),
        origin: origin.to_owned(),
        broken,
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

/// The claims `speaker` said held: each once, by its id, with its origin.
pub(crate) fn held(said: &str, speaker: Speaker) -> BTreeMap<String, String> {
    said.lines()
        .filter_map(|line| answered(line, speaker))
        .filter(|claim| claim.given == Given::Held)
        .map(|claim| (claim.id, claim.origin))
        .collect()
}

/// A claim, how it came out of being broken and how long that `took`, as
/// the breaking run says it: the line [`broken`] reads.
pub(crate) fn broken_line(id: &str, origin: &str, came: &Broken, took: Duration) -> String {
    let (word, why) = match came {
        Broken::Failed(why) => ("failed", why.as_str()),
        Broken::Held(why) => ("held", why.as_str()),
        Broken::Unproven(why) => ("unproven", why.as_str()),
        Broken::Unmended(why) => ("unmended", why.as_str()),
        Broken::None(why) => ("none", why.as_str()),
    };
    format!(
        "TESTD broken {word} {id} [{origin}]\t{}\ttook={}",
        atomos_test_world::escape(why),
        took.as_millis()
    )
}

/// What the daemon said it did to a claim it was told to break (M3.226).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Broke {
    /// Broken, its fault making this outcome of the claim.
    To(Outcome),
    /// Broken, and no outcome its fault makes said -- a breaker said wrong,
    /// the claim broken all the same: why.
    Unsaid(String),
    /// Not broken: why.
    Not(String),
}

/// What the daemon's line says it did to the claim `id` told to break it,
/// where it is its answer to that: `TESTD broke <id> <outcome>` -- broken,
/// the outcome its fault makes of the claim -- or why it was not, after a
/// tab. A line that says it broke the claim without an outcome, or with a
/// word that names none, is a breaker said wrong: nothing tells what its
/// fault makes of the claim.
pub(crate) fn broke(line: &str, id: &str) -> Option<Broke> {
    let prefix = "TESTD broke ";
    let rest = line[line.find(prefix)? + prefix.len()..].trim_end_matches('\r');
    let rest = rest.strip_prefix(id)?;
    if let Some(why) = rest.strip_prefix('\t') {
        return Some(Broke::Not(why.to_owned()));
    }
    let word = match rest.strip_prefix(' ') {
        Some(word) => word,
        None if rest.is_empty() => "",
        None => return None,
    };
    Some(Outcome::read(word).map_or_else(
        || {
            Broke::Unsaid(format!(
                "the daemon said it broke it, and no outcome its fault makes: {word:?}"
            ))
        },
        Broke::To,
    ))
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

/// What a daemon's answer gives a claim it asked: never that nobody asked
/// it, which no answer says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Given {
    /// It holds.
    Held,
    /// It does not, and why.
    Failed(String),
    /// It is about what is not built, and what.
    Unbuilt(String),
    /// It was not judged, and why: no pass -- an attack's units outlived
    /// their kill, and what was asked after it says nothing.
    Unjudged(String),
}

/// A claim as one line of a daemon's answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Answered {
    pub(crate) id: String,
    /// The declaration it came from: a field and a line, or `-` for none.
    pub(crate) origin: String,
    pub(crate) given: Given,
    /// The line it was answered by.
    pub(crate) said: Line,
}

/// The answer one line of `speaker`'s gives a claim, as it arrives: none for
/// a line that is no answer, or says the claim is asked elsewhere -- the
/// prober answers that one.
pub(crate) fn answered(line: &str, speaker: Speaker) -> Option<Answered> {
    let said = one(line, speaker)?;
    let given = match said.verdict {
        Verdict::Ok => Given::Held,
        Verdict::Failed => Given::Failed(said.reason.clone()),
        Verdict::Unbuilt => Given::Unbuilt(said.reason.clone()),
        Verdict::Unjudged => Given::Unjudged(said.reason.clone()),
        Verdict::Elsewhere => return None,
    };
    Some(Answered {
        id: said.id.clone(),
        origin: said.origin.clone(),
        given,
        said,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use atomos_test_world::answer::{Outcome, Speaker};

    use super::{
        Answer, Broke, Broken, BrokenClaim, Given, answered, answers, broke, broken, broken_line,
        could_not, done, every_broken, held, left_to_the_prober, summed_up, tests_in,
    };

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
            super::answered(line, Speaker::Machine).map(|claim| claim.given),
            Some(Given::Unjudged(why.clone()))
        );
        let claims = "exhaustion:log_flood\t3\texhaustion:-\tattack\ttrue\n";
        let said = format!("{line}\n");
        let answered = super::answers(claims, (&said, ""), (&BTreeMap::new(), &BTreeMap::new()));
        assert_eq!(
            answer(&answered, "exhaustion:log_flood"),
            &Answer::Unjudged(why)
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
            &Answer::Unasked("left out: --leave-out dns:reaches/".to_owned())
        );
        assert_eq!(answer(&claims, "system:hostname/live"), &Answer::Held);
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
            &Answer::Held,
            "the UKI the image started is there"
        );
        assert_eq!(answer(&claims, "system:hostname/live"), &Answer::Held);
        assert_eq!(
            answer(&claims, "dns:reaches/9.9.9.9"),
            &Answer::Failed("nothing matched".to_owned()),
            "the image's own answer, not the prober's about itself"
        );
        assert_eq!(answer(&claims, "ssh:reachable/private"), &Answer::Held);
        assert_eq!(
            answer(&claims, "services:ntp/dmz"),
            &Answer::Failed("udp/123 at 172.16.20.1 does not answer from dmz".to_owned())
        );
        assert_eq!(
            answer(&claims, "vault:sealed"),
            &Answer::Unbuilt("the TPM's seal waits for the installer".to_owned())
        );
        assert_eq!(
            answer(&claims, "ssh:reachable/uplink"),
            &Answer::Unasked(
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
        let claims = "tests:forwarding\t3\ttests.sysctl:14:7\tfile-equals\t/proc/sys/net/ipv4/ip_forward\t0\n\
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
        assert_eq!(forwarding.kind.as_deref(), Some("file-equals"));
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
                Answer::Failed("answered with 404".to_owned())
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
    fn a_claim_answered_twice_is_answered_by_its_last_line() {
        let said = "TESTD failed system:hostname/live [hostname:4]\tnot yet\n\
                    TESTD ok system:hostname/live [hostname:4]\n";
        assert_eq!(
            answer(
                &answers(CLAIMS, (said, ""), (&BTreeMap::new(), &BTreeMap::new())),
                "system:hostname/live"
            ),
            &Answer::Held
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
            (claim.id.as_str(), claim.origin.as_str(), &claim.given),
            (
                "dns:reaches/9.9.9.9",
                "dns.upstream:12",
                &Given::Failed("nothing matched".to_owned())
            )
        );
        assert_eq!(
            claim.said.speaker,
            Speaker::Machine,
            "the line it came from, kept"
        );
        assert_eq!(
            said("TESTD ok system:hostname/live [hostname:4]").map(|claim| claim.given),
            Some(Given::Held)
        );
        assert_eq!(
            said("TESTD unbuilt vault:sealed [vault.unlock:-]\tno TPM").map(|claim| claim.given),
            Some(Given::Unbuilt("no TPM".to_owned()))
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
            .map(|claim| claim.given),
            Some(Given::Held)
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
        let claim = |id: &str, origin: &str, broken| BrokenClaim {
            id: id.to_owned(),
            origin: origin.to_owned(),
            broken,
        };
        assert_eq!(
            every_broken(&said),
            vec![
                claim(
                    "dns:forwards",
                    "dns.upstream:12",
                    Broken::None(
                        "no breaker for a command-succeeds claim: its module says how to break \
                         it, or why it cannot"
                            .to_owned()
                    )
                ),
                claim(
                    "hardening:running/atomos-time-serve.service",
                    "hardening:-",
                    Broken::Held("it held while it was broken".to_owned())
                ),
                claim(
                    "system:hostname/live",
                    "hostname:4",
                    Broken::Failed(
                        "nothing in the output of hostname matched \"gw01\": broken-by-a-test"
                            .to_owned()
                    )
                ),
                claim(
                    "system:journal/live",
                    "journal.storage:3",
                    Broken::Unproven(
                        "failed, but not for this fault: no answer where its fault makes \
                         another answer: journalctl --header did not answer within 60 seconds"
                            .to_owned()
                    )
                ),
                claim(
                    "system:root/no_password",
                    "(always):-",
                    Broken::Unmended(
                        "it does not hold again: root's password field holds a hash, which a \
                         password opens"
                            .to_owned()
                    )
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
        // And its line of a claim that held while its units were held, with
        // what the manager said since: held, said whole.
        let held_line: Vec<&str> = specification
            .iter()
            .copied()
            .filter(|line| line.starts_with("TESTD broken held tests:web-runs "))
            .collect();
        assert_eq!(held_line.len(), 1, "{held_line:?}");
        let (_, why) = held_line[0].split_once('\t').expect("why, after a tab");
        assert!(why.contains("since web.service was held, the manager said: "));
        assert_eq!(
            every_broken(held_line[0]),
            vec![claim(
                "tests:web-runs",
                "tests.name:14",
                Broken::Held(why.to_owned())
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
        assert_eq!(claims[0].answer, Answer::Held);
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
    fn what_the_prober_held_is_broken_one_claim_at_a_time_and_said_as_the_breaking_run_says_it() {
        // What held, once each and only that.
        let said = "TESTD probed ok ssh:reachable/private [ssh.reachable_from:20]\n\
                    TESTD probed failed ssh:closed/uplink [ssh:-]\twhy\n\
                    [ 9.1] TESTD probed ok ssh:reachable/private [ssh.reachable_from:20]\n";
        assert_eq!(
            held(said, Speaker::Prober).into_iter().collect::<Vec<_>>(),
            [(
                "ssh:reachable/private".to_owned(),
                "ssh.reachable_from:20".to_owned()
            )]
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
        // Broken, with the outcome its fault makes of the claim
        // (M3.226): each of the four; why not, after a tab; an
        // outcome said wrong or not at all, a breaker said wrong; and
        // nothing about another claim, or another word.
        for outcome in Outcome::ALL {
            assert_eq!(
                broke(
                    &format!("[ 3.0] TESTD broke a:b {}\r", outcome.word()),
                    "a:b"
                ),
                Some(Broke::To(outcome))
            );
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
        ] {
            let line = broken_line(
                "ssh:reachable/private",
                "ssh.reachable_from:20",
                &came,
                Duration::from_millis(4021),
            );
            assert!(!line.contains(['\n', '\r']), "{line}");
            assert_eq!(
                broken(&line),
                Some(BrokenClaim {
                    id: "ssh:reachable/private".to_owned(),
                    origin: "ssh.reachable_from:20".to_owned(),
                    broken: came,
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
                took
            ),
            "TESTD broken failed a:b [a:1]\ta:b found x\ttook=12"
        );
        assert_eq!(
            broken_line("a:b", "a:1", &Broken::Failed(String::new()), took),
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
}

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

use std::collections::BTreeMap;
use std::fmt::Write as _;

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
}

/// One claim the image carries, and its answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Claim {
    pub(crate) id: String,
    /// The declaration it came from: a field and a line, or `-` for none.
    pub(crate) origin: String,
    pub(crate) answer: Answer,
}

/// What one daemon said of one claim.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Said {
    Ok,
    Failed(String),
    Elsewhere(String),
    Unbuilt(String),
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
    let from_the_image = heard(image, "TESTD ");
    let from_the_prober = heard(prober, "TESTD probed ");
    claims
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('\t');
            let id = fields.next()?.to_owned();
            let origin = fields.nth(1)?.to_owned();
            let artefact = fields.next() == Some("artefact");
            // The prober's answer where it asked, and otherwise the image's.
            let said = match from_the_prober.get(&id) {
                Some(asked @ (Said::Ok | Said::Failed(_))) => Some(asked),
                _ => from_the_image.get(&id),
            };
            if let Some(why) = left.get(&id) {
                let answer = Answer::Unasked(why.clone());
                return Some(Claim { id, origin, answer });
            }
            if let Some(answer) = here.get(&id) {
                let answer = answer.clone();
                return Some(Claim { id, origin, answer });
            }
            let answer = match (said, artefact) {
                (Some(Said::Elsewhere(_)) | None, true) | (Some(Said::Ok), _) => Answer::Held,
                (Some(Said::Failed(why)), _) => Answer::Failed(why.clone()),
                (Some(Said::Unbuilt(why)), _) => Answer::Unbuilt(why.clone()),
                (Some(Said::Elsewhere(why)), false) => {
                    Answer::Unasked(format!("{why}, and the prober did not ask it"))
                }
                (None, false) => Answer::Unasked("neither daemon answered it".to_owned()),
            };
            Some(Claim { id, origin, answer })
        })
        .collect()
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

/// What a daemon said of each claim, by its id: every line that begins with
/// `prefix` -- the image's `TESTD `, the prober's `TESTD probed ` -- and then
/// what it found and the claim, `<id> [<origin>]`, and after a tab why.
fn heard(said: &str, prefix: &str) -> BTreeMap<String, Said> {
    said.lines()
        .filter_map(|line| one(line, prefix))
        .map(|(id, _, said)| (id, said))
        .collect()
}

/// A line about one claim that begins with `prefix`, anywhere on it: the
/// word after the prefix, the claim's id, its origin and why.
fn parts<'a>(line: &'a str, prefix: &str) -> Option<(&'a str, &'a str, &'a str, String)> {
    let rest = &line[line.find(prefix)? + prefix.len()..];
    let (word, rest) = rest.split_once(' ')?;
    let (claim, why) = rest.split_once('\t').unwrap_or((rest, ""));
    let (id, origin) = claim.split_once(" [")?;
    Some((
        word,
        id,
        origin.trim_end().trim_end_matches(']'),
        why.trim_end().to_owned(),
    ))
}

/// The claim one line answers, where it is a daemon's answer: its id, its
/// origin and what was found.
fn one(line: &str, prefix: &str) -> Option<(String, String, Said)> {
    let (found, id, origin, why) = parts(line, prefix)?;
    let said = match found {
        "ok" => Said::Ok,
        "failed" => Said::Failed(why),
        "elsewhere" => Said::Elsewhere(why),
        "unbuilt" => Said::Unbuilt(why),
        _ => return None,
    };
    Some((id.to_owned(), origin.to_owned(), said))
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
    let (word, id, origin, why) = parts(line, "TESTD broken ")?;
    let broken = match word {
        "failed" => Broken::Failed(why),
        "held" => Broken::Held(why),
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

/// How the id of each of the operator's own tests begins (Q-186).
const OPERATORS: &str = "tests:";

/// Whether the claim `id` is one of the operator's own tests.
pub(crate) fn operators(id: &str) -> bool {
    id.starts_with(OPERATORS)
}

/// Whether a claims file holds any of the operator's own tests.
pub(crate) fn tests_in(claims: &str) -> bool {
    claims.lines().any(|line| line.starts_with(OPERATORS))
}

/// The operator's own tests the image's daemon left to the prober: each it
/// said is asked elsewhere, once, in the order it said them.
pub(crate) fn left_to_the_prober(said: &str) -> Vec<String> {
    let mut left: Vec<String> = Vec::new();
    for (id, _, said) in said.lines().filter_map(|line| one(line, "TESTD ")) {
        if id.starts_with(OPERATORS) && matches!(said, Said::Elsewhere(_)) && !left.contains(&id) {
            left.push(id);
        }
    }
    left
}

/// The claims a daemon said held, where its lines begin with `prefix`: each
/// once, by its id, with its origin.
pub(crate) fn held(said: &str, prefix: &str) -> BTreeMap<String, String> {
    said.lines()
        .filter_map(|line| answered(line, prefix))
        .filter(|claim| claim.answer == Answer::Held)
        .map(|claim| (claim.id, claim.origin))
        .collect()
}

/// A claim, and how it came out of being broken, as the breaking run says
/// it: the line [`broken`] reads.
pub(crate) fn broken_line(id: &str, origin: &str, came: &Broken) -> String {
    let (word, why) = match came {
        Broken::Failed(why) => ("failed", why.as_str()),
        Broken::Held(why) => ("held", why.as_str()),
        Broken::Unmended(why) => ("unmended", why.as_str()),
        Broken::None(why) => ("none", why.as_str()),
    };
    let separator = if why.is_empty() { "" } else { "\t" };
    format!("TESTD broken {word} {id} [{origin}]{separator}{why}")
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

/// The answer one line of a daemon's gives a claim, as it arrives: none for
/// a line that is no answer, or says the claim is asked elsewhere -- the
/// prober answers that one.
pub(crate) fn answered(line: &str, prefix: &str) -> Option<Claim> {
    let (id, origin, said) = one(line, prefix)?;
    let answer = match said {
        Said::Ok => Answer::Held,
        Said::Failed(why) => Answer::Failed(why),
        Said::Unbuilt(why) => Answer::Unbuilt(why),
        Said::Elsewhere(_) => return None,
    };
    Some(Claim { id, origin, answer })
}

/// The claims and their answers as a JUnit report, which a CI reads (round
/// 14's proposals for the user's side): one test case per claim, by its id,
/// in a class of its kind -- the part of its id before the colon. One that
/// does not hold is a failure with why and where it was declared; one not
/// asked or about what is not built is skipped, saying which.
///
/// A case's name is the claim's id alone, which stays the same from one run to
/// the next while the line it was declared on moves: a CI keeps a test's
/// history by its name.
pub(crate) fn junit(image: &str, claims: &[Claim], took: std::time::Duration) -> String {
    let count = |kind: fn(&Answer) -> bool| claims.iter().filter(|c| kind(&c.answer)).count();
    let failures = count(|answer| matches!(answer, Answer::Failed(_)));
    let skipped = count(|answer| matches!(answer, Answer::Unasked(_) | Answer::Unbuilt(_)));
    let attributes = format!(
        "tests=\"{}\" failures=\"{failures}\" errors=\"0\" skipped=\"{skipped}\" time=\"{:.3}\"",
        claims.len(),
        took.as_secs_f64()
    );
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuites name=\"atomos test\" \
         {attributes}>\n  <testsuite name=\"{}\" {attributes}>\n",
        escaped(image)
    );
    for claim in claims {
        let kind = claim
            .id
            .split_once(':')
            .map_or(claim.id.as_str(), |(kind, _)| kind);
        let case = format!(
            "    <testcase classname=\"{}\" name=\"{}\"",
            escaped(kind),
            escaped(&claim.id)
        );
        let declared = format!("declared at {}", claim.origin);
        let inside = match &claim.answer {
            Answer::Held => None,
            Answer::Failed(why) => Some(format!(
                "<failure message=\"{}\">{}</failure>",
                escaped(why),
                escaped(&declared)
            )),
            Answer::Unasked(why) => Some(format!(
                "<skipped message=\"{}\"/>",
                escaped(&format!("not asked: {why}"))
            )),
            Answer::Unbuilt(why) => Some(format!(
                "<skipped message=\"{}\"/>",
                escaped(&format!("not built: {why}"))
            )),
        };
        // Into a string, which cannot fail to be written to.
        let _ = match inside {
            None => writeln!(out, "{case}/>"),
            Some(inside) => writeln!(out, "{case}>\n      {inside}\n    </testcase>"),
        };
    }
    out.push_str("  </testsuite>\n</testsuites>\n");
    out
}

/// Text as XML holds it in an attribute or between tags: the five that mean
/// something escaped, and what XML 1.0 cannot hold at all -- a control
/// character but the tab and the line breaks -- as the replacement character.
fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => {
                let _ = write!(out, "&#{};", u32::from(character));
            }
            // What XML 1.0 has no character for.
            control if control.is_control() || matches!(control, '\u{fffe}' | '\u{ffff}') => {
                out.push('\u{fffd}');
            }
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        Answer, Broken, BrokenClaim, Claim, answered, answers, broken, broken_line, could_not,
        done, every_broken, held, junit, left_to_the_prober, summed_up, tests_in,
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
        let said = |line: &str| answered(line, "TESTD ");
        assert_eq!(
            said(
                "[ 12.0] atomos-testd[431]: TESTD failed dns:reaches/9.9.9.9 [dns.upstream:12]\tnothing matched"
            ),
            Some(Claim {
                id: "dns:reaches/9.9.9.9".to_owned(),
                origin: "dns.upstream:12".to_owned(),
                answer: Answer::Failed("nothing matched".to_owned()),
            })
        );
        assert_eq!(
            said("TESTD ok system:hostname/live [hostname:4]").map(|claim| claim.answer),
            Some(Answer::Held)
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
                "TESTD probed "
            )
            .map(|claim| claim.answer),
            Some(Answer::Held)
        );
    }

    /// The claims of [`CLAIMS`] as the image and the prober answered them.
    fn answered_claims() -> Vec<Claim> {
        answers(
            CLAIMS,
            (IMAGE, PROBER),
            (&BTreeMap::new(), &BTreeMap::new()),
        )
    }

    #[test]
    fn a_junit_report_has_a_case_per_claim_and_says_what_did_not_hold() {
        let report = junit(
            "gw <1>.qcow2",
            &answered_claims(),
            std::time::Duration::from_millis(61_250),
        );
        assert!(report.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"));
        assert!(
            report.contains(
                "<testsuite name=\"gw &lt;1&gt;.qcow2\" tests=\"7\" failures=\"2\" errors=\"0\" \
                 skipped=\"2\" time=\"61.250\">"
            ),
            "{report}"
        );
        assert!(report.contains(
            "<testcase classname=\"dns\" name=\"dns:reaches/9.9.9.9\">\n      <failure \
             message=\"nothing matched\">declared at dns.upstream:12</failure>"
        ));
        assert!(report.contains("<testcase classname=\"system\" name=\"system:hostname/live\"/>"));
        assert!(report.contains("<skipped message=\"not built: the TPM&apos;s seal waits"));
        assert!(report.contains("<testcase classname=\"output\" name=\"output:built/uki\"/>"));
    }

    #[test]
    fn what_xml_cannot_hold_is_replaced_and_what_it_can_is_escaped() {
        let claims = [Claim {
            id: "a:b".to_owned(),
            origin: "x:1".to_owned(),
            answer: Answer::Failed("<&\"'>\t\u{1}\u{ffff}".to_owned()),
        }];
        let report = junit("gw", &claims, std::time::Duration::ZERO);
        assert!(
            report.contains("message=\"&lt;&amp;&quot;&apos;&gt;&#9;\u{fffd}\u{fffd}\""),
            "{report}"
        );
    }

    #[test]
    #[ignore = "an oracle: needs xmllint, and the mechanism stage runs it"]
    fn xmllint_reads_the_junit_report_as_it_was_meant() {
        // What a CI's reader finds in it: libxml2, the reference parser,
        // holds it to be well-formed XML, and its XPath asks for the counts,
        // every case's outcome and a message given back as it was written.
        let mut claims = answered_claims();
        claims.push(Claim {
            id: "odd:text".to_owned(),
            origin: "x:1".to_owned(),
            answer: Answer::Failed("<&\"'>\t\u{1}\u{ffff} caf\u{e9}".to_owned()),
        });
        let report = junit("gw.qcow2", &claims, std::time::Duration::from_secs(3));
        let file = tempfile::Builder::new()
            .prefix("atomos-junit-")
            .suffix(".xml")
            .tempfile()
            .expect("a file of the test's own");
        std::fs::write(file.path(), &report).expect("written");
        let well_formed = |path: &std::path::Path| {
            atomos_testkit::run::command("xmllint")
                .arg("--noout")
                .arg(path)
                .output()
                .expect("xmllint runs")
        };
        let read = well_formed(file.path());
        assert!(
            read.status.success() && read.stderr.is_empty(),
            "{}\n{report}",
            String::from_utf8_lossy(&read.stderr)
        );
        // The breaker: the same report with one ampersand left unescaped is
        // refused, so a reader that took anything would not pass for this one.
        assert!(report.contains("&amp;"), "{report}");
        let broken = tempfile::Builder::new()
            .prefix("atomos-junit-broken-")
            .suffix(".xml")
            .tempfile()
            .expect("a file of the test's own");
        std::fs::write(broken.path(), report.replacen("&amp;", "&", 1)).expect("written");
        let refused = well_formed(broken.path());
        assert!(
            !refused.status.success() && !refused.stderr.is_empty(),
            "{refused:?}"
        );
        let asked = |expression: &str| {
            let out = atomos_testkit::run::command("xmllint")
                .arg("--xpath")
                .arg(expression)
                .arg(file.path())
                .output()
                .expect("xmllint runs");
            assert!(
                out.status.success(),
                "{expression}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout)
                .expect("UTF-8, as the report declares")
                .trim_end_matches('\n')
                .to_owned()
        };
        let suite = "/testsuites/testsuite";
        assert_eq!(
            asked(&format!(
                "concat({suite}/@tests, ' ', {suite}/@failures, ' ', {suite}/@skipped)"
            )),
            "8 3 2"
        );
        assert_eq!(asked(&format!("count({suite}/testcase)")), "8");
        assert_eq!(asked(&format!("count({suite}/testcase[failure])")), "3");
        assert_eq!(asked(&format!("count({suite}/testcase[skipped])")), "2");
        let outcome = |classname: &str, name: &str, kind: &str| {
            asked(&format!(
                "count({suite}/testcase[@classname='{classname}' and @name='{name}']/{kind})"
            ))
        };
        assert_eq!(outcome("dns", "dns:reaches/9.9.9.9", "failure"), "1");
        assert_eq!(outcome("vault", "vault:sealed", "skipped"), "1");
        assert_eq!(
            asked(&format!(
                "count({suite}/testcase[@classname='system' and \
                 @name='system:hostname/live'][not(*)])"
            )),
            "1"
        );
        assert_eq!(
            asked(&format!(
                "string({suite}/testcase[last()]/failure/@message)"
            )),
            "<&\"'>\t\u{fffd}\u{fffd} caf\u{e9}"
        );
    }

    #[test]
    fn the_breaking_run_is_read_as_the_specification_shows_it() {
        // The lines of docs/boot/testd.md, a console's prefix before each and
        // the journal saying one again.
        let shown: Vec<&str> = include_str!("../../../../docs/boot/testd.md")
            .lines()
            .filter(|line| line.starts_with("TESTD broken "))
            .collect();
        assert_eq!(shown.len(), 5, "{shown:?}");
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
                    "hardening:running/chrony.service",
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
                    "system:root/no_password",
                    "(always):-",
                    Broken::Unmended(
                        "it does not hold again: nothing in the output matched \"root L \""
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
    }

    #[test]
    fn what_the_prober_held_is_broken_one_claim_at_a_time_and_said_as_the_breaking_run_says_it() {
        // What held, once each and only that.
        let said = "TESTD probed ok ssh:reachable/private [ssh.reachable_from:20]\n\
                    TESTD probed failed ssh:closed/uplink [ssh:-]\twhy\n\
                    [ 9.1] TESTD probed ok ssh:reachable/private [ssh.reachable_from:20]\n";
        assert_eq!(
            held(said, "TESTD probed ").into_iter().collect::<Vec<_>>(),
            [(
                "ssh:reachable/private".to_owned(),
                "ssh.reachable_from:20".to_owned()
            )]
        );
        // What the image's daemon says it did: done, or not and why -- and
        // nothing about another claim whose id begins the same.
        assert_eq!(done("TESTD broke a:b", "broke", "a:b"), Some(Ok(())));
        assert_eq!(
            done(
                "[ 3.0] TESTD mended a:b\tit is not broken\r",
                "mended",
                "a:b"
            ),
            Some(Err("it is not broken".to_owned()))
        );
        assert_eq!(done("TESTD broke a:bc", "broke", "a:b"), None);
        assert_eq!(done("TESTD mended a:b", "broke", "a:b"), None);
        // Said as the breaking run says it, and read back as it is read.
        for came in [
            Broken::Failed(String::new()),
            Broken::Failed("nothing in /etc/hostname matched \"gw\"".to_owned()),
            Broken::Held("it held while it was broken".to_owned()),
            Broken::Unmended("it does not hold again: why".to_owned()),
            Broken::None("why not".to_owned()),
        ] {
            let line = broken_line("ssh:reachable/private", "ssh.reachable_from:20", &came);
            assert_eq!(
                broken(&line),
                Some(BrokenClaim {
                    id: "ssh:reachable/private".to_owned(),
                    origin: "ssh.reachable_from:20".to_owned(),
                    broken: came,
                })
            );
        }
        // Why it failed while broken, after a tab as the daemon says it; and
        // none, the line ending at the origin.
        assert_eq!(
            broken_line("a:b", "a:1", &Broken::Failed("a:b found x".to_owned())),
            "TESTD broken failed a:b [a:1]\ta:b found x"
        );
        assert_eq!(
            broken_line("a:b", "a:1", &Broken::Failed(String::new())),
            "TESTD broken failed a:b [a:1]"
        );
    }
}

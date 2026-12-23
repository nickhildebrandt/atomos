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

use atomos_test_world::answer::{self, Broken, Speaker, Told, heard};
use atomos_test_world::claim::Check;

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

/// Every claim in `claims` -- the image's claims file, read -- with its
/// answer from what the image said and what the prober said.
///
/// The claim that the build wrote the UKI is answered by the UKI the image
/// started: the file `atomos test` was handed, or the one a disk carries,
/// which is there (decision 0141). A claim in `left` the run left out
/// (Q-187), by the `--leave-out` given: neither machine asked it. One in
/// `here` the run answered itself, as it is there.
pub(crate) fn answers(
    claims: &[atomos_test_world::claim::Claim],
    (image, prober): (&str, &str),
    (left, here): (
        &std::collections::BTreeMap<String, String>,
        &std::collections::BTreeMap<String, Answer>,
    ),
) -> Vec<Claim> {
    let from_the_image = last_answers(image, Speaker::Machine);
    let from_the_prober = last_answers(prober, Speaker::Prober);
    claims
        .iter()
        .map(|carried| {
            let id = carried.id.clone();
            let origin = carried.origin.clone();
            let artefact = matches!(carried.check, Check::ArtefactExists { .. });
            // The prober's answer where it asked, and otherwise the image's.
            let said = match from_the_prober.get(&id) {
                Some(
                    asked @ (answer::Answer::Ok
                    | answer::Answer::Measured(_)
                    | answer::Answer::Failed(_)),
                ) => Some(asked),
                _ => from_the_image.get(&id),
            };
            if let Some(why) = left.get(&id) {
                let answer = Answer::Unasked(why.clone());
                return Claim { id, origin, answer };
            }
            if let Some(answer) = here.get(&id) {
                let answer = answer.clone();
                return Claim { id, origin, answer };
            }
            let answer = match (said, artefact) {
                (Some(answer::Answer::Elsewhere(_)) | None, true)
                | (Some(answer::Answer::Ok | answer::Answer::Measured(_)), _) => Answer::Held,
                (Some(answer::Answer::Failed(why)), _) => Answer::Failed(why.clone()),
                (Some(answer::Answer::Unbuilt(why)), _) => Answer::Unbuilt(why.clone()),
                (Some(answer::Answer::Elsewhere(why)), false) => {
                    Answer::Unasked(format!("{why}, and the prober did not ask it"))
                }
                (None, false) => Answer::Unasked("neither daemon answered it".to_owned()),
            };
            Claim { id, origin, answer }
        })
        .collect()
}

/// Whether a daemon has said its last line -- the image's summary, or the
/// prober's -- and ended it. A log is read while it is written, and a line
/// reaches it in more than one write: `TESTD summary 72` is a summary not yet
/// said.
pub(crate) fn summed_up(said: &str, speaker: Speaker) -> bool {
    let prefix = speaker.prefix();
    let whole = &said[..said.rfind('\n').map_or(0, |end| end + 1)];
    whole.lines().any(|line| {
        line.find(prefix)
            .is_some_and(|at| line[at + prefix.len()..].starts_with("summary "))
    })
}

/// Why a daemon could ask nothing at all, where it said so: `TESTD nothing`
/// for a claims file it could not open, `TESTD probed nothing` for wires the
/// prober could not stand on. A last line as much as a summary is.
pub(crate) fn could_not(said: &str, speaker: Speaker) -> Option<String> {
    let prefix = speaker.prefix();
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

/// What `speaker` said of each claim, by its id, each by its last line.
fn last_answers(said: &str, speaker: Speaker) -> BTreeMap<String, answer::Answer> {
    said.lines()
        .filter_map(|line| heard::<answer::Answer>(line, speaker))
        .map(|told| (told.id, told.verdict))
        .collect()
}

/// The operator's tests the image's daemon left to the prober: each it
/// said is asked elsewhere, once, in the order it said them.
pub(crate) fn left_to_the_prober(said: &str) -> Vec<String> {
    let mut left: Vec<String> = Vec::new();
    for told in said
        .lines()
        .filter_map(|line| heard::<answer::Answer>(line, Speaker::Machine))
    {
        if atomos_test_world::claim::operators(&told.id)
            && matches!(told.verdict, answer::Answer::Elsewhere(_))
            && !left.contains(&told.id)
        {
            left.push(told.id);
        }
    }
    left
}

/// The claims `speaker` said held: each once, by its id, with its origin.
pub(crate) fn held(said: &str, speaker: Speaker) -> BTreeMap<String, String> {
    said.lines()
        .filter_map(|line| answered(line, speaker))
        .filter(|claim| claim.answer == Answer::Held)
        .map(|claim| (claim.id, claim.origin))
        .collect()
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
pub(crate) fn every_broken(said: &str) -> Vec<Told<Broken>> {
    let mut by_id = BTreeMap::new();
    for told in said
        .lines()
        .filter_map(|line| heard::<Broken>(line, Speaker::Breaker))
    {
        by_id.insert(told.id.clone(), told);
    }
    by_id.into_values().collect()
}

/// The answer one line of `speaker`'s gives a claim, as it arrives: none for
/// a line that is no answer, or says the claim is asked elsewhere -- the
/// prober answers that one.
pub(crate) fn answered(line: &str, speaker: Speaker) -> Option<Claim> {
    let told = heard::<answer::Answer>(line, speaker)?;
    let answer = match told.verdict {
        answer::Answer::Ok | answer::Answer::Measured(_) => Answer::Held,
        answer::Answer::Failed(why) => Answer::Failed(why),
        answer::Answer::Unbuilt(why) => Answer::Unbuilt(why),
        answer::Answer::Elsewhere(_) => return None,
    };
    Some(Claim {
        id: told.id,
        origin: told.origin,
        answer,
    })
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

    use atomos_port::Port;
    use atomos_test_world::answer::{Broken, Speaker, Told, told};
    use atomos_test_world::claim::{Argv, Check};

    use super::super::tests::claimed;
    use super::{
        Answer, Claim, answered, answers, could_not, done, every_broken, held, junit,
        left_to_the_prober, summed_up,
    };

    /// The claims the image carries, as its claims file is read.
    fn carried() -> Vec<atomos_test_world::claim::Claim> {
        let command = |argv: Argv, needle: &str| Check::CommandOutputContains {
            argv,
            needle: needle.to_owned(),
        };
        let open = |network: &str, port| Check::PortReachableFrom {
            network: network.to_owned(),
            on: network.to_owned(),
            port,
        };
        vec![
            claimed(
                "system:hostname/live",
                "hostname:4",
                command(Argv::from(["hostname"]), "gw"),
            ),
            claimed(
                "dns:reaches/9.9.9.9",
                "dns.upstream:12",
                command(Argv::from(["dig", "a.root-servers.net"]), "198.41.0.4"),
            ),
            claimed(
                "ssh:reachable/private",
                "ssh.reachable_from:20",
                open("private", Port::tcp(22)),
            ),
            claimed(
                "ssh:reachable/uplink",
                "ssh.reachable_from:20",
                Check::PortNotReachableFrom {
                    network: "uplink".to_owned(),
                    on: "uplink".to_owned(),
                    port: Port::tcp(22),
                },
            ),
            claimed(
                "vault:sealed",
                "vault.unlock:-",
                Check::unbuilt(
                    "why".to_owned(),
                    Check::CommandSucceeds {
                        argv: Argv::new("systemctl".to_owned(), vec!["is-active".to_owned()]),
                    },
                ),
            ),
            claimed(
                "services:ntp/dmz",
                "networks.role:31",
                open("dmz", Port::udp(123)),
            ),
            claimed(
                "output:built/uki",
                "target:2",
                Check::ArtefactExists {
                    kind: "uki".to_owned(),
                },
            ),
        ]
    }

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
    }

    #[test]
    fn a_claim_left_out_is_not_asked_whatever_was_said_and_says_by_what() {
        // Q-187: neither machine asks it, and a line about it -- there is
        // none, but were there one -- does not make it held or failed.
        let left = BTreeMap::from([(
            "dns:reaches/9.9.9.9".to_owned(),
            "left out: --leave-out dns:reaches/".to_owned(),
        )]);
        let claims = answers(&carried(), (IMAGE, PROBER), (&left, &BTreeMap::new()));
        assert_eq!(
            answer(&claims, "dns:reaches/9.9.9.9"),
            &Answer::Unasked("left out: --leave-out dns:reaches/".to_owned())
        );
        assert_eq!(answer(&claims, "system:hostname/live"), &Answer::Held);
    }

    #[test]
    fn every_claim_has_one_answer_the_prober_s_where_it_asked() {
        let claims = answers(
            &carried(),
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
                &answers(&carried(), (said, ""), (&BTreeMap::new(), &BTreeMap::new())),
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
            could_not(said, Speaker::Prober),
            Some("private: no card has the address 52:54:00:a1:00:01".to_owned())
        );
        assert_eq!(
            could_not(
                "TESTD nothing /usr/lib/atomos/expectations could not be read\n",
                Speaker::Machine
            ),
            Some("/usr/lib/atomos/expectations could not be read".to_owned())
        );
        assert_eq!(could_not(IMAGE, Speaker::Machine), None);
        assert_eq!(could_not(PROBER, Speaker::Prober), None);
        assert_eq!(
            could_not("TESTD probed nothing\tprivate", Speaker::Prober),
            None,
            "a line not yet ended"
        );
    }

    #[test]
    fn a_daemon_has_summed_up_once_its_summary_line_is_there() {
        assert!(summed_up(IMAGE, Speaker::Machine));
        assert!(!summed_up(IMAGE, Speaker::Prober));
        assert!(summed_up(PROBER, Speaker::Prober));
        assert!(
            summed_up(PROBER, Speaker::Machine),
            "the prober's own summary"
        );
        assert!(!summed_up("TESTD ok a [b]\n", Speaker::Machine));
        assert!(
            !summed_up("TESTD ok a [b]\nTESTD summary 72", Speaker::Machine),
            "a line not yet ended"
        );
    }

    #[test]
    fn each_line_is_an_answer_as_it_arrives_but_one_asked_elsewhere() {
        let said = |line: &str| answered(line, Speaker::Machine);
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
        let probed = "TESTD probed ok ssh:reachable/private [ssh.reachable_from:20]";
        assert_eq!(
            answered(probed, Speaker::Prober).map(|claim| claim.answer),
            Some(Answer::Held)
        );
        assert_eq!(said(probed), None, "the prober's line is not the machine's");
        // What was measured while it held is said beside `ok`, and it held;
        // an id and a reason are heard back as they were before the line
        // escaped them.
        assert_eq!(
            said("TESTD ok tests:quick [tests.latency:3]\t3.1 ms").map(|claim| claim.answer),
            Some(Answer::Held)
        );
        let line = told(
            Speaker::Machine,
            "tests:a\tb",
            "tests.file:4",
            &atomos_test_world::answer::Answer::Failed("first\nsecond".to_owned()),
        );
        assert_eq!(
            said(&line),
            Some(Claim {
                id: "tests:a\tb".to_owned(),
                origin: "tests.file:4".to_owned(),
                answer: Answer::Failed("first\nsecond".to_owned()),
            })
        );
    }

    /// The claims of [`carried`] as the image and the prober answered them.
    fn answered_claims() -> Vec<Claim> {
        answers(
            &carried(),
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
            std::process::Command::new("xmllint")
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
            let out = std::process::Command::new("xmllint")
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
            .filter(|line| line.starts_with(Speaker::Breaker.prefix()))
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
        let claim = |id: &str, origin: &str, verdict| Told {
            id: id.to_owned(),
            origin: origin.to_owned(),
            verdict,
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
                claim("system:hostname/live", "hostname:4", Broken::Failed),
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
        assert!(summed_up(&said, Speaker::Breaker));
        assert!(
            !summed_up(&said, Speaker::Machine),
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
            held(said, Speaker::Prober).into_iter().collect::<Vec<_>>(),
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
        // A claim broken from a network and then by the image is said
        // twice, and came out as its last line says.
        let twice = [
            Broken::Held("it held while it was broken".to_owned()),
            Broken::Failed,
        ]
        .map(|came| told(Speaker::Breaker, "ssh:reachable/private", "ssh:-", &came))
        .join("\n");
        let broken = every_broken(&twice);
        assert_eq!(
            broken.iter().map(|came| &came.verdict).collect::<Vec<_>>(),
            [&Broken::Failed]
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! What `atomos test` found, said at its end: how many claims came out how,
//! and each that did not hold, was not asked, is about what is not built,
//! or was not judged, with the declaration it came from.

use atomos_output::Summary;
use atomos_test_record::Verdict;

use super::report::Claim;

/// What the test found: how many claims came out how, and each that did not
/// hold, was not asked, or is about what is not built, with the declaration
/// it came from. The test passed where every claim lets a run pass
/// ([`Verdict::passes`]): one not judged does not (REQ-BOOT-211).
pub(super) fn summary(display: &str, networks: usize, claims: &[Claim]) -> Summary {
    let count = |verdict: Verdict| {
        claims
            .iter()
            .filter(|claim| claim.answer.verdict == verdict)
            .count()
    };
    let failed = count(Verdict::Failed);
    let unjudged = count(Verdict::Unjudged);
    let passed = claims.iter().all(|claim| claim.answer.verdict.passes());
    let mut summary = Summary::new(if passed { "Test passed" } else { "Test FAILED" });
    summary.row(["Image", display]);
    summary.row([
        "Asked",
        &match networks {
            0 => "from inside, by its daemon".to_owned(),
            wires => format!("from inside, by its daemon, and from its {wires} networks"),
        },
    ]);
    summary.row(["Claims", &claims.len().to_string()]);
    summary.row(["Held", &count(Verdict::Held).to_string()]);
    summary.row(["Failed", &failed.to_string()]);
    let unasked = count(Verdict::NotAsked);
    let unbuilt = count(Verdict::NotBuilt);
    summary.row(["Not asked", &unasked.to_string()]);
    summary.row(["Not built", &unbuilt.to_string()]);
    // Every claim a run makes it judges: a row for what it did not judge
    // only where there is one, an attack not made after one whose units
    // outlived their kill (decision 0152).
    if unjudged > 0 {
        summary.row(["Not judged", &unjudged.to_string()]);
    }
    for (verdict, number, section) in [
        (Verdict::Failed, failed, "Failed"),
        (Verdict::NotAsked, unasked, "Not asked"),
        (Verdict::NotBuilt, unbuilt, "Not built"),
        (Verdict::Unjudged, unjudged, "Not judged"),
    ] {
        if number == 0 {
            continue;
        }
        summary.section(section);
        for claim in claims
            .iter()
            .filter(|claim| claim.answer.verdict == verdict)
        {
            summary.row([
                claim.id.as_str(),
                claim.origin.as_str(),
                claim.answer.reason.as_str(),
            ]);
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use atomos_output::Summary;

    use super::summary;
    use crate::testing::report::{Answer, Claim};

    fn claim(id: &str, answer: Answer) -> Claim {
        Claim::new(id, "ssh.reachable_from:20", answer)
    }

    #[test]
    fn what_did_not_hold_comes_first() {
        let claims = [
            claim("a:held", Answer::held()),
            claim(
                "b:failed",
                Answer::failed("tcp/23 does not answer".to_owned()),
            ),
            claim("e:unasked", Answer::not_asked("about the raw".to_owned())),
            claim("f:unbuilt", Answer::not_built("Q-130".to_owned())),
        ];
        let mut expected = Summary::new("Test FAILED");
        expected
            .row(["Image", "gw.efi"])
            .row([
                "Asked",
                "from inside, by its daemon, and from its 3 networks",
            ])
            .row(["Claims", "4"])
            .row(["Held", "1"])
            .row(["Failed", "1"])
            .row(["Not asked", "1"])
            .row(["Not built", "1"])
            .section("Failed")
            .row([
                "b:failed",
                "ssh.reachable_from:20",
                "tcp/23 does not answer",
            ])
            .section("Not asked")
            .row(["e:unasked", "ssh.reachable_from:20", "about the raw"])
            .section("Not built")
            .row(["f:unbuilt", "ssh.reachable_from:20", "Q-130"]);
        assert_eq!(summary("gw.efi", 3, &claims), expected);
    }

    /// Verifies: REQ-BOOT-211. Technique: boundary. Oracle: specification.
    #[test]
    fn a_claim_not_judged_is_no_pass_and_is_listed_with_why() {
        // Every other claim held and one not judged: the summary's title
        // says the test failed, and its own section says why.
        let why = "not made: exhaustion:fork_bomb came before it, and its attack's units \
                   outlived their kill, each still holding a process: atomos-attack-3.service";
        let claims = [
            claim("a:held", Answer::held()),
            claim("exhaustion:log_flood", Answer::unjudged(why.to_owned())),
        ];
        let mut expected = Summary::new("Test FAILED");
        expected
            .row(["Image", "gw.efi"])
            .row(["Asked", "from inside, by its daemon"])
            .row(["Claims", "2"])
            .row(["Held", "1"])
            .row(["Failed", "0"])
            .row(["Not asked", "0"])
            .row(["Not built", "0"])
            .row(["Not judged", "1"])
            .section("Not judged")
            .row(["exhaustion:log_flood", "ssh.reachable_from:20", why]);
        assert_eq!(summary("gw.efi", 0, &claims), expected);
    }

    #[test]
    fn a_test_where_everything_held_says_so_and_lists_nothing() {
        let mut expected = Summary::new("Test passed");
        expected
            .row(["Image", "gw.qcow2"])
            .row(["Asked", "from inside, by its daemon"])
            .row(["Claims", "1"])
            .row(["Held", "1"])
            .row(["Failed", "0"])
            .row(["Not asked", "0"])
            .row(["Not built", "0"]);
        assert_eq!(
            summary("gw.qcow2", 0, &[claim("a:held", Answer::held())]),
            expected
        );
    }
}

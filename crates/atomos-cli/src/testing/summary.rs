// SPDX-License-Identifier: Apache-2.0

//! What `atomos test` found, said at its end: how many claims came out how,
//! and each that did not hold, was not asked, is about what is not built,
//! or was not judged, with the declaration it came from.

use atomos_output::{Concluded, Outcome, Summary};

use super::report::{Answer, Claim};

/// What the test found: how many claims came out how, and each that did not
/// hold, was not asked, or is about what is not built, with the declaration
/// it came from.
pub(super) fn summary(display: &str, networks: usize, claims: &[Claim]) -> Summary {
    let count = |kind: fn(&Answer) -> bool| claims.iter().filter(|c| kind(&c.answer)).count();
    let failed = count(|answer| matches!(answer, Answer::Failed(_)));
    let unjudged = count(|answer| matches!(answer, Answer::Unjudged(_)));
    let mut summary = Summary::new(Concluded::of(failed + unjudged > 0).title("Test"));
    summary.row(["Image", display]);
    summary.row([
        "Asked",
        &match networks {
            0 => "from inside, by its daemon".to_owned(),
            wires => format!("from inside, by its daemon, and from its {wires} networks"),
        },
    ]);
    summary.row(["Claims", &claims.len().to_string()]);
    summary.row([
        Outcome::Held.heading(),
        count(|answer| matches!(answer, Answer::Held)).to_string(),
    ]);
    summary.row([Outcome::Failed.heading(), failed.to_string()]);
    let unasked = count(|answer| matches!(answer, Answer::Unasked(_)));
    let unbuilt = count(|answer| matches!(answer, Answer::Unbuilt(_)));
    summary.row([Outcome::NotAsked.heading(), unasked.to_string()]);
    summary.row([Outcome::NotBuilt.heading(), unbuilt.to_string()]);
    // Every claim a run makes it judges: a row for what it did not judge
    // only where there is one, an attack not made after one whose units
    // outlived their kill (decision 0152).
    if unjudged > 0 {
        summary.row([Outcome::NotJudged.heading(), unjudged.to_string()]);
    }
    let listed = |summary: &mut Summary, which: fn(&Answer) -> Option<&str>| {
        let mut table = summary.table(["Claim", "Derived from", "Why"]);
        for claim in claims {
            if let Some(why) = which(&claim.answer) {
                table.row([claim.id.as_str(), claim.origin.as_str(), why]);
            }
        }
    };
    if failed > 0 {
        summary.section(Outcome::Failed.heading());
        listed(&mut summary, |answer| match answer {
            Answer::Failed(why) => Some(why),
            _ => None,
        });
    }
    if unasked > 0 {
        summary.section(Outcome::NotAsked.heading());
        listed(&mut summary, |answer| match answer {
            Answer::Unasked(why) => Some(why),
            _ => None,
        });
    }
    if unbuilt > 0 {
        summary.section(Outcome::NotBuilt.heading());
        listed(&mut summary, |answer| match answer {
            Answer::Unbuilt(why) => Some(why),
            _ => None,
        });
    }
    if unjudged > 0 {
        summary.section(Outcome::NotJudged.heading());
        listed(&mut summary, |answer| match answer {
            Answer::Unjudged(why) => Some(why),
            _ => None,
        });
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
            claim("a:held", Answer::Held),
            claim(
                "b:failed",
                Answer::Failed("tcp/23 does not answer".to_owned()),
            ),
            claim("e:unasked", Answer::Unasked("about the raw".to_owned())),
            claim("f:unbuilt", Answer::Unbuilt("Q-130".to_owned())),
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
            .section("Failed");
        expected.table(["Claim", "Derived from", "Why"]).row([
            "b:failed",
            "ssh.reachable_from:20",
            "tcp/23 does not answer",
        ]);
        expected.section("Not asked");
        expected.table(["Claim", "Derived from", "Why"]).row([
            "e:unasked",
            "ssh.reachable_from:20",
            "about the raw",
        ]);
        expected.section("Not built");
        expected.table(["Claim", "Derived from", "Why"]).row([
            "f:unbuilt",
            "ssh.reachable_from:20",
            "Q-130",
        ]);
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
            claim("a:held", Answer::Held),
            claim("exhaustion:log_flood", Answer::Unjudged(why.to_owned())),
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
            .section("Not judged");
        expected.table(["Claim", "Derived from", "Why"]).row([
            "exhaustion:log_flood",
            "ssh.reachable_from:20",
            why,
        ]);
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
            summary("gw.qcow2", 0, &[claim("a:held", Answer::Held)]),
            expected
        );
    }
}

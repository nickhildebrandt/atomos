// SPDX-License-Identifier: Apache-2.0

//! The breaking run (Q-239): each claim that held broken by the image, asked
//! from the networks while it is broken, and mended.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use atomos_output::{Output, Summary};
use atomos_test_world::answer::Speaker;

use super::record::Listening;
use super::report::{Answer, Broken, BrokenClaim};
use super::telling::{Counting, Telling, asked_once, broken_told, last_said, operators_step};
use super::{ANSWERING, BREAKING, Carried, PROBING, STANDING, qemu, report};

/// Wait for the image booted to break what it claims (Q-239), and break it:
/// both machines answering as at the first boot; then each claim the prober
/// answered as holding broken by the image and asked by the prober, mended
/// and asked again; then, told to on its line, the image breaking every claim
/// it answered as holding, asking it, mending it and asking it again. The
/// prober's first, while the machine is as it started: a session the inside
/// run dials again is a new one with a new address, which the prober does
/// not know. A line each as it comes; all of them, as the image's daemon
/// says them.
pub(super) fn broken_by(
    output: &Output,
    (display, first): (&str, &str),
    (carried, unbroken): (&Carried, &BTreeMap<String, String>),
    run: &Path,
    (image, prober): (&qemu::Machine<'_>, Option<&qemu::Machine<'_>>),
    listening: Option<Listening<'_>>,
) -> Result<String> {
    let route = output.route(format!("Break what {display} claims"));
    let standing = prober.map(|_| {
        route.add(format!(
            "Start the prober on {} wire{}",
            carried.wires.len(),
            if carried.wires.len() == 1 { "" } else { "s" }
        ))
    });
    let starting = route.add(format!("Start {display} again"));
    let answering = route.add("Wait for its answers");
    let probing = prober.map(|_| route.add("Wait for the prober's answers"));
    let testing = operators_step(&route, carried, prober);
    let from_the_networks =
        prober.map(|_| route.add("Break each the prober asks while it asks, and mend it"));
    let breaking = route.add("Break each claim that held, ask it, mend it and ask it again");
    route.plan();

    let mut prober_running = match (standing, prober) {
        (Some(step), Some(prober)) => Some(route.run(step, || standing_on_its_wires(prober, run))?),
        _ => None,
    };
    let mut running = route.run(starting, || image.start(run, run))?;
    let image_said = route.run(answering, || {
        last_said(
            &mut running,
            display,
            "the summary of its answers",
            ANSWERING,
            "TESTD ",
            |said| report::summed_up(said, "TESTD "),
        )
    })?;
    let prober_said = match (probing, prober_running.as_mut()) {
        (Some(step), Some(prober)) => route.run(step, || {
            last_said(
                prober,
                "the prober",
                "the summary of what it asked",
                PROBING,
                "TESTD probed ",
                |said| report::summed_up(said, "TESTD probed "),
            )
        })?,
        _ => String::new(),
    };
    // The operator's tests the prober asks are broken with the rest of what
    // it asks, once they were asked as at the first boot.
    let prober_said = match (testing, prober_running.as_mut()) {
        (Some(step), Some(prober)) => {
            let asked = route.run(step, || {
                asked_once(output, prober, &image_said, (None, None))
            })?;
            prober_said + &asked
        }
        _ => prober_said,
    };
    let (asked, counting) = to_break(
        output,
        from_the_networks.is_some(),
        (first, &prober_said, &image_said),
    );
    let mut asked_from_the_networks = String::new();
    if let (Some(step), Some(prober)) = (from_the_networks, prober_running.as_mut()) {
        asked_from_the_networks = route.run(step, || {
            each_from_a_network(
                (output, &counting),
                (&asked, unbroken),
                &mut running,
                prober,
            )
        })?;
    }
    let said = route.run(breaking, || {
        let from = running.said().len();
        running.tell("break")?;
        let mut telling = Telling::new(output, broken_told)
            .counted(&counting)
            .listened(listening);
        let said = last_said(
            &mut running,
            display,
            "the summary of what it broke",
            BREAKING,
            "TESTD broken ",
            |said| {
                let since = said.get(from..).unwrap_or_default();
                telling.heard(since);
                report::summed_up(since, "TESTD broken ")
            },
        )?;
        Ok::<_, anyhow::Error>(said.get(from..).unwrap_or_default().to_owned())
    })?;
    Ok(said + &asked_from_the_networks)
}

/// Each of `asked` broken from the networks while the prober asks it, and
/// mended -- where `unbroken` does not leave it so -- told, counted, as it
/// comes: a line each, as the daemon would say it.
fn each_from_a_network(
    (output, counting): (&Output, &Counting),
    (asked, unbroken): (&BTreeMap<String, String>, &BTreeMap<String, String>),
    image: &mut qemu::Running,
    prober: &mut qemu::Running,
) -> Result<String> {
    let mut lines = String::new();
    for (id, origin) in asked {
        let came = unless_unbroken(unbroken, id, || broken_from_a_network(image, prober, id))?;
        let line = report::broken_line(id, origin, &came);
        if let Some(told) = broken_told(&line) {
            output.outcome(told.outcome, &counting.next(&told.what), &told.why);
        }
        lines.push_str(&line);
        lines.push('\n');
    }
    Ok(lines)
}

/// The prober started from `run` for the breaking boot, and standing on
/// every wire once it says so.
fn standing_on_its_wires(prober: &qemu::Machine<'_>, run: &Path) -> Result<qemu::Running> {
    let mut running = prober.start(run, run)?;
    last_said(
        &mut running,
        "the prober",
        "standing on its wires",
        STANDING,
        "TESTD probed ",
        |said| said.contains("TESTD probing"),
    )?;
    Ok(running)
}

/// What the prober breaks from the networks, where it does: what held as
/// the first boot's prober asked it -- the round it does not ask again --
/// and the operator's tests as this boot's asked them, the later answer of
/// a claim being its own. And how many are broken in all, with what held as
/// the image answered it this boot: each counted as it is (round 15's 3.2).
fn to_break(
    output: &Output,
    from_the_networks: bool,
    (first, prober_said, image_said): (&str, &str, &str),
) -> (BTreeMap<String, String>, Counting) {
    let asked = if from_the_networks {
        report::held(&format!("{first}{prober_said}"), Speaker::Prober)
    } else {
        BTreeMap::new()
    };
    let of = asked.len() + report::held(image_said, Speaker::Machine).len();
    (asked, Counting::saying(output, of, "broken"))
}

/// How long one claim's breaker or mender has: a service that takes half a
/// minute to come back, and the daemon's own patience with it.
const ONE: Duration = Duration::from_mins(2);

/// How long the prober has to ask one claim once: a port scan's patience.
const ONCE: Duration = Duration::from_mins(1);

/// How long the prober has to ask one of the operator's tests: the longest
/// a test may take, ten minutes, and a minute to ask it in.
pub(super) const A_TEST: Duration = Duration::from_mins(11);

/// How long a claim the prober asks is asked again while it holds after it
/// was broken, and while it fails after it was mended.
const WHILE_BROKEN: Duration = Duration::from_secs(10);
const ONCE_MENDED: Duration = Duration::from_secs(45);

/// The claim `id`, which the prober asks, broken by the image, asked by the
/// prober -- it must fail -- mended, and asked again -- it must hold.
fn broken_from_a_network(
    image: &mut qemu::Running,
    prober: &mut qemu::Running,
    id: &str,
) -> Result<Broken> {
    let broke = image.told(&format!("break {id}"), ONE, |line| {
        report::done(line, "broke", id).is_some()
    })?;
    if let Some(Err(why)) = report::done(&broke, "broke", id) {
        // A breaker that would not run is wrong; a claim with none says why.
        return Ok(match why.strip_prefix(NOT_BROKEN) {
            Some(_) => Broken::Unmended(why),
            None => Broken::None(why),
        });
    }
    let broken = asked_until(prober, id, WHILE_BROKEN, false)?;
    let mended = image.told(&format!("mend {id}"), ONE, |line| {
        report::done(line, "mended", id).is_some()
    })?;
    if let Some(Err(why)) = report::done(&mended, "mended", id) {
        return Ok(Broken::Unmended(format!("it could not be mended: {why}")));
    }
    let again = asked_until(prober, id, ONCE_MENDED, true)?;
    Ok(match (broken, again) {
        (_, Some(why)) => Broken::Unmended(format!("it does not hold again: {why}")),
        (None, None) => Broken::Held("it held while it was broken".to_owned()),
        (Some(why), None) => Broken::Failed(why),
    })
}

/// What `broken` makes of claim `id`, unless the run leaves it unbroken:
/// answered, and not broken again, where `unbroken` says so.
fn unless_unbroken(
    unbroken: &BTreeMap<String, String>,
    id: &str,
    broken: impl FnOnce() -> Result<Broken>,
) -> Result<Broken> {
    match unbroken.get(id) {
        Some(selector) => Ok(Broken::None(format!(
            "answered, and not broken in this run: --unbroken {selector}"
        ))),
        None => broken(),
    }
}

/// How the image's daemon begins why a breaker would not run.
const NOT_BROKEN: &str = "it could not be broken: ";

/// Ask the prober the claim `id` until it holds -- `holding` -- or fails, or
/// `patience` is over: why it failed the last time it was asked, or nothing
/// where it held.
fn asked_until(
    prober: &mut qemu::Running,
    id: &str,
    patience: Duration,
    holding: bool,
) -> Result<Option<String>> {
    let started = std::time::Instant::now();
    // One of the operator's tests is given as long as one may take: a scan
    // of every port, an audit.
    let once = if report::operators(id) { A_TEST } else { ONCE };
    loop {
        let line = prober.told(&format!("ask {id}"), once, |line| {
            report::answered(line, Speaker::Prober).is_some_and(|claim| claim.id == id)
        })?;
        let why = match report::answered(&line, Speaker::Prober).map(|claim| claim.answer) {
            Some(Answer::Held) => None,
            Some(Answer::Failed(why) | Answer::Unasked(why) | Answer::Unbuilt(why)) => Some(why),
            None => Some(format!("the prober said {line:?}")),
        };
        if why.is_none() == holding || started.elapsed() >= patience {
            return Ok(why);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The breaking run in a few rows (Q-239): how many claims failed while
/// broken and held again once mended, as they should, and each that did not
/// or that nothing broke, with why.
pub(super) fn broken_summary(display: &str, claims: &[BrokenClaim]) -> Summary {
    let count = |kind: fn(&Broken) -> bool| claims.iter().filter(|c| kind(&c.broken)).count();
    let held = count(|broken| matches!(broken, Broken::Held(_)));
    let unmended = count(|broken| matches!(broken, Broken::Unmended(_)));
    let none = count(|broken| matches!(broken, Broken::None(_)));
    let mut summary = Summary::new(if held + unmended == 0 {
        "Breaking passed"
    } else {
        "Breaking FAILED"
    });
    summary.row(["Image", display]);
    summary.row(["Broken", &(claims.len() - none).to_string()]);
    summary.row([
        "Failed and mended",
        &count(|broken| matches!(broken, Broken::Failed(_))).to_string(),
    ]);
    summary.row(["Held while broken", &held.to_string()]);
    summary.row(["Not mended", &unmended.to_string()]);
    summary.row(["Not broken", &none.to_string()]);
    for (heading, which) in [
        (
            "Held while broken, or not mended",
            (|broken: &Broken| match broken {
                Broken::Held(why) | Broken::Unmended(why) => Some(why.as_str()),
                Broken::Failed(_) | Broken::None(_) => None,
            }) as fn(&Broken) -> Option<&str>,
        ),
        ("Not broken", |broken: &Broken| match broken {
            Broken::None(why) => Some(why.as_str()),
            _ => None,
        }),
    ] {
        let rows: Vec<&BrokenClaim> = claims
            .iter()
            .filter(|claim| which(&claim.broken).is_some())
            .collect();
        if rows.is_empty() {
            continue;
        }
        summary.section(heading);
        for claim in rows {
            summary.row([
                claim.id.as_str(),
                claim.origin.as_str(),
                which(&claim.broken).unwrap_or_default(),
            ]);
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_output::{Output, Summary};

    use super::{broken_summary, to_break, unless_unbroken};
    use crate::testing::report::{Broken, BrokenClaim};

    fn claim(id: &str, broken: Broken) -> BrokenClaim {
        BrokenClaim {
            id: id.to_owned(),
            origin: format!("{id}:1"),
            broken,
        }
    }

    #[test]
    fn the_breaking_summary_counts_each_outcome_and_lists_what_did_not_fail() {
        // Technique: partition of the four ways a claim comes out (Q-230,
        // Q-239). Oracle: the summary's rows as `docs/cli.md` shows them.
        let claims = [
            claim("a:failed", Broken::Failed("it found nothing".to_owned())),
            claim("b:held", Broken::Held("it held".to_owned())),
            claim("c:unmended", Broken::Unmended("it stayed off".to_owned())),
            claim("d:none", Broken::None("no breaker".to_owned())),
        ];
        let mut expected = Summary::new("Breaking FAILED");
        expected
            .row(["Image", "gw.efi"])
            .row(["Broken", "3"])
            .row(["Failed and mended", "1"])
            .row(["Held while broken", "1"])
            .row(["Not mended", "1"])
            .row(["Not broken", "1"])
            .section("Held while broken, or not mended")
            .row(["b:held", "b:held:1", "it held"])
            .row(["c:unmended", "c:unmended:1", "it stayed off"])
            .section("Not broken")
            .row(["d:none", "d:none:1", "no breaker"]);
        assert_eq!(broken_summary("gw.efi", &claims), expected);
        // Every claim failing as it should: passed, and nothing listed.
        let mut passed = Summary::new("Breaking passed");
        passed
            .row(["Image", "gw.efi"])
            .row(["Broken", "1"])
            .row(["Failed and mended", "1"])
            .row(["Held while broken", "0"])
            .row(["Not mended", "0"])
            .row(["Not broken", "0"]);
        assert_eq!(broken_summary("gw.efi", &claims[..1]), passed);
    }

    #[test]
    fn a_claim_the_run_leaves_unbroken_is_answered_and_not_broken() {
        // Technique: partition -- left unbroken or not. Oracle: measurement
        // 0073's `--unbroken`, said with the selector that chose it.
        let unbroken = BTreeMap::from([("a:one".to_owned(), "a:*".to_owned())]);
        let left = unless_unbroken(&unbroken, "a:one", || panic!("not broken"));
        assert_eq!(
            left.ok(),
            Some(Broken::None(
                "answered, and not broken in this run: --unbroken a:*".to_owned()
            ))
        );
        let failed = Broken::Failed("it found nothing".to_owned());
        let broken = unless_unbroken(&unbroken, "a:two", || Ok(failed.clone()));
        assert_eq!(broken.ok(), Some(failed));
    }

    #[test]
    fn what_is_broken_from_the_networks_is_what_the_prober_saw_hold() {
        // Technique: partition -- broken from the networks or not. Oracle:
        // Q-239's count, each claim that held once.
        let output = Output::new(false);
        let first = "TESTD probed ok a:one [a:1]\nTESTD probed failed a:two [a:2]\tno\n";
        let prober = "TESTD probed ok tests:three [tests.three:3:5]\n";
        let image = "TESTD ok b:one [b:1]\nTESTD failed b:two [b:2]\tno\n";
        let (asked, counting) = to_break(&output, true, (first, prober, image));
        assert_eq!(
            asked.keys().map(String::as_str).collect::<Vec<_>>(),
            ["a:one", "tests:three"]
        );
        assert_eq!(counting.next("x"), "x 1 of 3");
        let (asked, counting) = to_break(&output, false, (first, prober, image));
        assert!(asked.is_empty());
        assert_eq!(counting.next("x"), "x 1 of 1");
    }
}

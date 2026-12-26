// SPDX-License-Identifier: Apache-2.0

//! The breaking run (Q-239): each claim that held broken by the image, asked
//! from the networks while it is broken, and mended.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use anyhow::Error;
use atomos_output::{Output, Summary};
use atomos_test_world::answer::Speaker;
use atomos_test_world::refusal;

use super::booting::{Again, Started, refusals};
use super::qemu::{self, Asked};
use super::record::Listening;
use super::report::{Answer, Broken, BrokenClaim};
use super::telling::{
    Asking, Counting, Telling, asked_once, broken_told, last_said, operators_step,
};
use super::{BREAKING, BROKEN, Carried, report};

/// The step the prober breaks what it asks in.
const FROM_THE_NETWORKS: &str = "Break each the prober asks while it asks, and mend it";

/// The step the image breaks what it claims in.
const EACH_CLAIM: &str = "Break each claim that held, ask it, mend it and ask it again";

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
) -> Result<String, Error> {
    let route = output.route(format!("Break what {display} claims"));
    let again = Again::planned(&route, (display, carried.wires.len()), prober.is_some());
    let testing = operators_step(&route, carried, prober);
    let from_the_networks = prober.map(|_| route.add_timed(FROM_THE_NETWORKS, BROKEN));
    let breaking = route.add_timed(EACH_CLAIM, BROKEN);
    route.plan();

    let Started {
        mut running,
        prober: mut prober_running,
        image_said,
        prober_said,
    } = again.ran(&route, (display, carried.answering()), (image, prober), run)?;
    // The operator's tests the prober asks are broken with the rest of what
    // it asks, once they were asked as at the first boot.
    let prober_said = match (testing, prober_running.as_mut()) {
        (Some(step), Some(prober)) => {
            let asked = route.run(step, || {
                asked_once(output, prober, &image_said, Asking::again())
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
        let horizons = horizons(&carried.claims);
        asked_from_the_networks = route.run(step, || {
            each_from_a_network(
                (output, &counting),
                (&asked, unbroken, &horizons),
                &mut running,
                prober,
            )
        })?;
    }
    let said = route.run(breaking, || {
        let from = running.said()?.len();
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
    // What AppArmor refused while every claim was broken and mended, asked
    // at the end of the breaking run.
    none_refused(&refusals(&mut running, carried)?, display)?;
    Ok(told_while_broken(output, display, said) + &asked_from_the_networks)
}

/// `said`, the breaking run's console, once [`while_broken`]'s lines are
/// said for each claim of it that held while broken or was not mended: what
/// `display` did while it was broken -- who started or stopped what, and
/// when -- relayed as the console said it.
fn told_while_broken(output: &Output, display: &str, said: String) -> String {
    for (id, lines) in while_broken(&said) {
        output.note(&format!(
            "what {display}'s console said while {id} was broken, its last {} lines:",
            lines.len()
        ));
        output.relayed(lines.join("\n"));
    }
    said
}

/// How many of the console's lines a claim that held while broken, or was
/// not mended, is said with at most: the last, nearest its outcome.
const CONSOLE_WHILE_BROKEN: usize = 40;

/// For each claim of the breaking run's console `said` that held while
/// broken or was not mended, the console's lines between the daemon's line
/// before its outcome and its outcome, the daemon's own lines left out: the
/// journal's lines -- the console carries them -- of the unit it broke and
/// of every unit beside it, the last [`CONSOLE_WHILE_BROKEN`] of them. A breaker
/// that went wrong is said with what started, stopped or asked for what
/// while it ran, so that what went wrong is read rather than guessed.
fn while_broken(said: &str) -> Vec<(String, Vec<&str>)> {
    let mut found = Vec::new();
    let mut since: Vec<&str> = Vec::new();
    for line in said.lines() {
        if !line.contains("TESTD ") {
            since.push(line);
            continue;
        }
        if let Some(claim) = report::broken(line) {
            if matches!(claim.broken, Broken::Held(_) | Broken::Unmended(_)) {
                let from = since.len().saturating_sub(CONSOLE_WHILE_BROKEN);
                found.push((claim.id, since.split_off(from)));
            }
            since.clear();
        }
    }
    found
}

/// Whether the image was refused nothing by `AppArmor` while its claims were
/// broken and mended, by `denied`, its daemon's last answer to
/// `hardening:apparmor/nothing_denied`: a breaker that a profile refuses
/// fails the run as a claim would (STD-SEC-38) -- but for the refusal a
/// breaker declares it provokes, which the daemon excused while that
/// breaker was broken and held the breaker wrong without (roadmap M4.97),
/// and which its answer counts for nothing.
///
/// # Errors
///
/// The answer says the claim failed: why, in the daemon's words -- a
/// refusal, or a record that could have been lost unseen.
fn none_refused(denied: &str, display: &str) -> Result<(), Error> {
    if denied.contains("TESTD failed ") {
        anyhow::bail!(
            "AppArmor's refusals on {display} did not hold to none once its claims were broken \
             and mended: {}",
            denied.trim_end()
        );
    }
    Ok(())
}

/// Each of `asked` broken from the networks while the prober asks it, and
/// mended -- where `unbroken` does not leave it so -- told, counted, as it
/// comes: a line each, as the daemon would say it, with how long it took.
fn each_from_a_network(
    (output, counting): (&Output, &Counting),
    (asked, unbroken, horizons): (
        &BTreeMap<String, String>,
        &BTreeMap<String, String>,
        &BTreeSet<String>,
    ),
    image: &mut qemu::Running,
    prober: &mut qemu::Running,
) -> Result<String, Error> {
    let mut lines = String::new();
    for (id, origin) in asked {
        let (came, took) = unless_unbroken(unbroken, id, || {
            broken_from_a_network(image, prober, (id, horizons.contains(id)))
        })?;
        let line = report::broken_line(id, origin, &came, took);
        if let Some(told) = broken_told(&line) {
            output.outcome(told.outcome, &counting.next(&told.what), &told.why);
        }
        lines.push_str(&line);
        lines.push('\n');
    }
    Ok(lines)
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

/// How long one claim's breaker has: as long as its mender, and as long as
/// the daemon waits for the other voters of a cluster to keep the quorum
/// without this server's, for a breaker that takes it (decision 0148,
/// amended 2026-12-26).
const BREAK: Duration = ONE.saturating_add(atomos_test_world::answer::VOTER_WAITED);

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
/// prober -- it must fail -- mended, and asked again -- it must hold. A
/// certificate held to a `horizon` is asked beyond it first, one second past
/// the last instant it lasts, where its horizon must fail ([`beyond`]).
fn broken_from_a_network(
    image: &mut qemu::Running,
    prober: &mut qemu::Running,
    (id, horizon): (&str, bool),
) -> Result<Broken, Error> {
    if horizon && let Some(came) = beyond(&asked_once_more(prober, Speaker::Prober, "beyond", id)?)
    {
        return Ok(came);
    }
    broken_and_mended(image, Some(prober as &mut dyn Asked), id)
}

/// The claim `id` broken by the image, asked -- by the prober where it asks
/// it, else by the image -- and it must fail; mended, and asked again, and
/// it must hold: a claim the prober asks while a breaking run breaks it,
/// and a test's last check, in the test's own world (decision 0277 §3).
///
/// # Errors
///
/// Where a machine does not answer in time.
pub(super) fn broken_and_mended(
    image: &mut dyn Asked,
    mut prober: Option<&mut dyn Asked>,
    id: &str,
) -> Result<Broken, Error> {
    let broke = image.told(&format!("break {id}"), BREAK, &|line| {
        report::done(line, "broke", id).is_some()
    })?;
    if let Some(Err(why)) = report::done(&broke, "broke", id) {
        // A breaker that would not run is wrong; a claim with none says why.
        return Ok(match why.strip_prefix(NOT_BROKEN) {
            Some(_) => Broken::Unmended(why),
            None => Broken::None(why),
        });
    }
    let broken = asked_by(
        image,
        prober
            .as_mut()
            .map(|prober| &mut **prober as &mut dyn Asked),
        id,
        (WHILE_BROKEN, false),
    )?;
    let mended = image.told(&format!("mend {id}"), ONE, &|line| {
        report::done(line, "mended", id).is_some()
    })?;
    if let Some(Err(why)) = report::done(&mended, "mended", id) {
        return Ok(of_a_mend(why));
    }
    let again = asked_by(image, prober, id, (ONCE_MENDED, true))?;
    Ok(match (broken, again) {
        (_, Some(why)) => Broken::Unmended(format!("it does not hold again: {why}")),
        (None, None) => Broken::Held("it held while it was broken".to_owned()),
        (Some(why), None) => Broken::Failed(why),
    })
}

/// What `broken` makes of claim `id`, unless the run leaves it unbroken:
/// answered, and not broken again, where `unbroken` says so -- with how
/// long breaking it took, no time where it was not broken.
fn unless_unbroken(
    unbroken: &BTreeMap<String, String>,
    id: &str,
    broken: impl FnOnce() -> Result<Broken, Error>,
) -> Result<(Broken, Duration), Error> {
    if let Some(selector) = unbroken.get(id) {
        Ok((
            Broken::None(format!(
                "answered, and not broken in this run: --unbroken {selector}"
            )),
            Duration::ZERO,
        ))
    } else {
        let began = std::time::Instant::now();
        broken().map(|came| (came, began.elapsed()))
    }
}

/// How the image's daemon begins why a breaker would not run.
const NOT_BROKEN: &str = "it could not be broken: ";

/// What the image's daemon's `mended <id>\t<why>` makes of the breaker, as
/// its own breaking run makes it (docs/boot/testd.md, roadmap M4.97): the
/// refusal the breaker declares never came while it was broken -- it did
/// not break as it says, and is wrong, `held`; the refusals of its window
/// could not be read -- `unmended`, with why, no verdict on the breaker;
/// anything else, the mend itself failed.
fn of_a_mend(why: String) -> Broken {
    if why.starts_with(refusal::NEVER_PROVOKED) {
        Broken::Held(why)
    } else if why.starts_with(refusal::REFUSALS_UNREAD) {
        Broken::Unmended(why)
    } else {
        Broken::Unmended(format!("it could not be mended: {why}"))
    }
}

/// [`asked_until`] of the prober, where there is one to ask, and else of
/// the image.
fn asked_by(
    image: &mut dyn Asked,
    prober: Option<&mut dyn Asked>,
    id: &str,
    until: (Duration, bool),
) -> Result<Option<String>, Error> {
    match prober {
        Some(prober) => asked_until((prober, Speaker::Prober), id, until),
        None => asked_until((image, Speaker::Machine), id, until),
    }
}

/// Ask `asker`, which answers as `speaker`, the claim `id` until it holds
/// -- `holding` -- or fails, or `patience` is over: why it failed the last
/// time it was asked, or nothing where it held.
fn asked_until(
    (asker, speaker): (&mut dyn Asked, Speaker),
    id: &str,
    (patience, holding): (Duration, bool),
) -> Result<Option<String>, Error> {
    let started = std::time::Instant::now();
    loop {
        let line = asked_once_more(asker, speaker, "ask", id)?;
        let why = match report::answered(&line, speaker).map(|claim| claim.answer) {
            Some(Answer::Held) => None,
            Some(
                Answer::Failed(why)
                | Answer::Unasked(why)
                | Answer::Unbuilt(why)
                | Answer::Unjudged(why),
            ) => Some(why),
            None => Some(format!("it said {line:?}")),
        };
        if why.is_none() == holding || started.elapsed() >= patience {
            return Ok(why);
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "the second between two questions to the prober: a claim's state in the guest \
                      changes with no event the host hears, so it is asked again"
        )]
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// `asker`, which answers as `speaker`, told `word` of the claim `id` --
/// `ask`, or `beyond` -- and what it said of it. One of the operator's tests
/// is given as long as one may take: a scan of every port, an audit.
fn asked_once_more(
    asker: &mut dyn Asked,
    speaker: Speaker,
    word: &str,
    id: &str,
) -> Result<String, Error> {
    let once = if report::operators(id) { A_TEST } else { ONCE };
    asker.told(&format!("{word} {id}"), once, &|line| {
        report::answered(line, speaker).is_some_and(|claim| claim.id == id)
    })
}

/// The claims of `claims` whose certificate is held to a horizon: a `tls`
/// line with its fifth field (docs/boot/testd.md), which the breaking run
/// asks beyond its horizon first.
fn horizons(claims: &str) -> BTreeSet<String> {
    claims
        .lines()
        .filter_map(|line| match line.split('\t').collect::<Vec<_>>()[..] {
            [id, _, _, "tls", _, _, _, _, horizon] if !horizon.is_empty() => Some(id.to_owned()),
            _ => None,
        })
        .collect()
}

/// What the prober's `said` of a horizon asked beyond it makes of the
/// claim: nothing yet where its horizon failed, as it must -- the verb's
/// own judgment, `within its horizon` -- and otherwise a breaker that is
/// wrong: one that held, or failed for another reason, which shows nothing
/// of the horizon.
fn beyond(said: &str) -> Option<Broken> {
    match report::answered(said, Speaker::Prober).map(|claim| claim.answer) {
        Some(Answer::Failed(why)) if why.contains("within its horizon of") => None,
        Some(Answer::Held) => Some(Broken::Held(
            "its horizon held one second past the last instant its certificate lasts".to_owned(),
        )),
        Some(
            Answer::Failed(why)
            | Answer::Unasked(why)
            | Answer::Unbuilt(why)
            | Answer::Unjudged(why),
        ) => Some(Broken::Unmended(format!(
            "its horizon could not be asked beyond it: {why}"
        ))),
        None => Some(Broken::Unmended(format!("the prober said {said:?}"))),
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
    use std::time::Duration;

    use atomos_output::{Output, Summary};

    use super::{
        CONSOLE_WHILE_BROKEN, beyond, broken_summary, horizons, none_refused, of_a_mend, to_break,
        told_while_broken, unless_unbroken, while_broken,
    };
    use crate::testing::report::{Broken, BrokenClaim};

    fn claim(id: &str, broken: Broken) -> BrokenClaim {
        BrokenClaim {
            id: id.to_owned(),
            origin: format!("{id}:1"),
            broken,
            at: None,
        }
    }

    /// Verifies: M4.97 (one fact, one verdict: a breaker from the networks
    /// is judged as the daemon's own run judges it). Technique: partition
    /// over the daemon's `mended` reasons (the declared refusal never came;
    /// its window unread; the mend failed). Oracle: the daemon's run --
    /// `held`, `unmended` with why, `unmended` (docs/boot/testd.md).
    #[test]
    fn a_mend_s_answer_is_the_verdict_the_daemon_s_own_run_gives() {
        let never = format!(
            "{}p refusing open /x: it did not break as it says",
            atomos_test_world::refusal::NEVER_PROVOKED
        );
        assert_eq!(of_a_mend(never.clone()), Broken::Held(never));
        let unread = format!(
            "{}journalctl exited with 1",
            atomos_test_world::refusal::REFUSALS_UNREAD
        );
        assert_eq!(of_a_mend(unread.clone()), Broken::Unmended(unread));
        assert_eq!(
            of_a_mend("its script failed".to_owned()),
            Broken::Unmended("it could not be mended: its script failed".to_owned())
        );
    }

    #[test]
    fn a_breaker_is_waited_for_as_long_as_the_daemon_waits_for_the_quorum() {
        // Oracle: the daemon's longest wait before it takes a voter, past
        // the mender's own patience.
        assert_eq!(
            super::BREAK,
            super::ONE + atomos_test_world::answer::VOTER_WAITED
        );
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
    fn a_claim_broken_one_by_one_fails_while_broken_and_holds_once_mended_asked_by_who_asks_it() {
        // Q-230, and a test's last check in its own world (decision 0277
        // §3) -- requirement: the image breaks the claim, whoever asks it
        // asks it, the image mends it and it is asked again. Technique:
        // state transition over each outcome, asked by the image itself and
        // by the prober. Oracle: the daemons' lines.
        use crate::testing::disturbing::tests::Scripted;
        let id = "tests:t/2";
        let broke = "TESTD broke tests:t/2\n";
        let mended = "TESTD mended tests:t/2\n";
        let failed = "TESTD failed tests:t/2 [o]\tgone\n";
        let held = "TESTD ok tests:t/2 [o]\n";
        // Asked by the image: it failed while broken, and held again.
        let mut image = Scripted::saying(&[broke, failed, mended, held]);
        assert_eq!(
            super::broken_and_mended(&mut image, None, id).expect("broken"),
            Broken::Failed("gone".to_owned())
        );
        assert_eq!(
            image.told,
            [
                "break tests:t/2",
                "ask tests:t/2",
                "mend tests:t/2",
                "ask tests:t/2"
            ]
        );
        // Asked by the prober, where it asks it: the image breaks and mends.
        let mut image = Scripted::saying(&[broke, mended]);
        let mut prober = Scripted::saying(&[
            "TESTD probed failed tests:t/2 [o]\tclosed\n",
            "TESTD probed ok tests:t/2 [o]\n",
        ]);
        assert_eq!(
            super::broken_and_mended(&mut image, Some(&mut prober), id).expect("broken"),
            Broken::Failed("closed".to_owned())
        );
        assert_eq!(image.told, ["break tests:t/2", "mend tests:t/2"]);
        assert_eq!(prober.told, ["ask tests:t/2", "ask tests:t/2"]);
        // No breaker, a breaker that would not run, and a mend refused.
        let mut image = Scripted::saying(&["TESTD broke tests:t/2\tno breaker\n"]);
        assert_eq!(
            super::broken_and_mended(&mut image, None, id).expect("said"),
            Broken::None("no breaker".to_owned())
        );
        let mut image =
            Scripted::saying(&["TESTD broke tests:t/2\tit could not be broken: refused\n"]);
        assert!(matches!(
            super::broken_and_mended(&mut image, None, id),
            Ok(Broken::Unmended(_))
        ));
        let mut image = Scripted::saying(&[broke, failed, "TESTD mended tests:t/2\tstuck\n"]);
        assert_eq!(
            super::broken_and_mended(&mut image, None, id).expect("said"),
            Broken::Unmended("it could not be mended: stuck".to_owned())
        );
    }

    #[test]
    fn a_breaker_that_went_wrong_is_said_with_the_console_while_it_ran() {
        // Technique: partition of the four ways a claim comes out, and the
        // bound at its edge. Oracle: the console as the red of 2026-12-24
        // said it, the supplicant's stop cancelled by NetworkManager's
        // activation -- each line between the outcome before and its own,
        // the daemon's left out.
        let said = "\
[ 1.0] atomos-testd[9]: TESTD broken failed a:one [a:1]\tbroken
[ 1.1] systemd[1]: Stopping wpa_supplicant.service - WPA supplicant...
[ 1.2] atomos-testd[9]: TESTD ok a:one [a:1]
[ 1.3] dbus-daemon[4]: [system] Activating via systemd: service name='fi.w1.wpa_supplicant1'
[ 1.4] atomos-testd[9]: TESTD broken unmended b:two [b:2]\tit could not be broken
[ 1.5] systemd[1]: Started atomos-broken.service.
[ 1.6] atomos-testd[9]: TESTD broken held c:three [c:3]\tit held
[ 1.7] atomos-testd[9]: TESTD broken none d:four [d:4]\tno breaker
";
        assert_eq!(
            while_broken(said),
            [
                (
                    "b:two".to_owned(),
                    vec![
                        "[ 1.1] systemd[1]: Stopping wpa_supplicant.service - WPA supplicant...",
                        "[ 1.3] dbus-daemon[4]: [system] Activating via systemd: service \
                         name='fi.w1.wpa_supplicant1'",
                    ]
                ),
                (
                    "c:three".to_owned(),
                    vec!["[ 1.5] systemd[1]: Started atomos-broken.service."]
                ),
            ]
        );
        // The last lines alone, where there are more.
        let long: String = (0..=CONSOLE_WHILE_BROKEN)
            .map(|n| format!("line {n}\n"))
            .chain(["TESTD broken unmended e:five [e:5]\twrong\n".to_owned()])
            .collect();
        let [(id, lines)] = &while_broken(&long)[..] else {
            panic!("one claim");
        };
        assert_eq!(id, "e:five");
        assert_eq!(lines.len(), CONSOLE_WHILE_BROKEN);
        assert_eq!(lines.first(), Some(&"line 1"));
        // A run where every breaker did as it should says nothing more.
        assert_eq!(
            while_broken("[ 1.0] TESTD broken failed a:one [a:1]\tbroken\n"),
            []
        );
        // Said, and the console handed on whole.
        assert_eq!(
            told_while_broken(&Output::new(false), "gw.efi", said.to_owned()),
            said
        );
    }

    #[test]
    fn a_claim_the_run_leaves_unbroken_is_answered_and_not_broken() {
        // Technique: partition -- left unbroken or not. Oracle: measurement
        // 0073's `--unbroken`, said with the selector that chose it.
        let unbroken = BTreeMap::from([("a:one".to_owned(), "a:*".to_owned())]);
        let left = unless_unbroken(&unbroken, "a:one", || panic!("not broken"));
        assert_eq!(
            left.ok(),
            Some((
                Broken::None("answered, and not broken in this run: --unbroken a:*".to_owned()),
                Duration::ZERO
            ))
        );
        let failed = Broken::Failed("it found nothing".to_owned());
        let broken = unless_unbroken(&unbroken, "a:two", || Ok(failed.clone()));
        assert_eq!(broken.ok().map(|(came, _)| came), Some(failed));
        let refused = unless_unbroken(&unbroken, "a:three", || {
            Err(anyhow::anyhow!("the prober is gone"))
        });
        assert!(refused.is_err());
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

    /// Requirement M3.150 (a horizon shown able to fail, Q-230), by
    /// equivalence partition of a claim's line, the oracle the `tls` line
    /// of docs/boot/testd.md: a certificate held to a horizon, its fifth
    /// field, is asked beyond it; one without, another kind and a line of
    /// other fields are not.
    #[test]
    fn a_certificate_held_to_a_horizon_is_asked_beyond_it() {
        let claims = "tests:a-day\t4\ttests.tls:9\ttls\tlan\tlan\tclock.example.org\t4460\t86400\n\
                      tests:trusted\t4\ttests.tls:12\ttls\tlan\tlan\tclock.example.org\t4460\n\
                      tests:page\t4\ttests.http:15\thttp\tlan\tlan\thttp://x/\t200\t10\tGET\t-\t-\t-\n\
                      tests:blank\t4\ttests.tls:18\ttls\tlan\tlan\tclock.example.org\t4460\t\n";
        assert_eq!(
            horizons(claims).into_iter().collect::<Vec<_>>(),
            ["tests:a-day"]
        );
    }

    /// Equivalence partition of what the prober says of a horizon asked
    /// beyond it, the oracle the `horizon` verb's own words: failed within
    /// its horizon, as it must, goes on to the port's breaker; held is a
    /// breaker that held; failed otherwise, or no answer, shows nothing of
    /// the horizon -- a breaker that is wrong.
    #[test]
    fn a_horizon_asked_beyond_it_must_fail_by_the_verb_s_own_judgment() {
        let said = |answer: &str| format!("TESTD probed {answer} tests:a-day [tests.tls:9]");
        assert_eq!(
            beyond(&format!(
                "{}\tclock.example.org on 10.0.0.1:4460 from lan: horizon: the certificate ends \
                 in 23h 59min 59s, within its horizon of 1d",
                said("failed")
            )),
            None
        );
        assert!(matches!(beyond(&said("ok")), Some(Broken::Held(_))));
        assert!(matches!(
            beyond(&format!("{}\tnot asked: no wire is on lan", said("failed"))),
            Some(Broken::Unmended(why)) if why.ends_with("not asked: no wire is on lan")
        ));
        assert!(matches!(
            beyond("TESTD probing"),
            Some(Broken::Unmended(why)) if why == "the prober said \"TESTD probing\""
        ));
    }

    /// Verifies: STD-SEC-38 (a VM test with any refusal of `AppArmor` fails,
    /// the breaking run's included). Technique: partition -- the daemon's
    /// last answer held, failed, or not asked. Oracle: testd's answer lines
    /// (docs/boot/testd.md).
    #[test]
    fn a_refusal_while_the_claims_were_broken_fails_the_breaking_run() {
        let refused = "TESTD failed hardening:apparmor/nothing_denied [hardening:-]\tAppArmor \
                       refused, in this boot:\n";
        let said = atomos_error::said(none_refused(refused, "gw").expect_err("refused").as_ref());
        assert!(
            said.starts_with(
                "AppArmor's refusals on gw did not hold to none once its claims were broken"
            ) && said.ends_with("refused, in this boot:"),
            "{said}"
        );
        for held in [
            "TESTD ok hardening:apparmor/nothing_denied [hardening:-]\n",
            "",
        ] {
            assert!(none_refused(held, "gw").is_ok(), "{held}");
        }
    }
}

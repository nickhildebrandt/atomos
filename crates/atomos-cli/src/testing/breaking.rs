// SPDX-License-Identifier: Apache-2.0

//! The breaking run (Q-239): each claim that held broken by the image, asked
//! from the networks while it is broken, and mended.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use anyhow::Error;
use atomos_output::{Output, Summary};
use atomos_test_world::answer::Speaker;

use super::booting::{Launched, refusals, standing_prober, starting_the_prober};
use super::record::Listening;
use super::report::{Broken, BrokenClaim, Given};
use super::telling::{
    Asking, Counting, Telling, asked_once, broken_told, last_said, operators_step,
};
use super::{
    ASKED_INSIDE, ASKED_OUTSIDE, BREAKING, BROKEN, Carried, MACHINE_STARTED, PROBER_STARTED,
    PROBING, qemu, report,
};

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
    (launcher, image, prober): Launched<'_>,
    listening: Option<Listening<'_>>,
) -> Result<String, Error> {
    let route = output.route(format!("Break what {display} claims"));
    let standing =
        prober.map(|_| route.add_timed(starting_the_prober(carried.wires.len()), PROBER_STARTED));
    let starting = route.add_timed(format!("Start {display} again"), MACHINE_STARTED);
    let answering = route.add_timed("Wait for its answers", ASKED_INSIDE);
    let probing = prober.map(|_| route.add_timed("Wait for the prober's answers", ASKED_OUTSIDE));
    let testing = operators_step(&route, carried, prober);
    let from_the_networks = prober.map(|_| route.add_timed(FROM_THE_NETWORKS, BROKEN));
    let breaking = route.add_timed(EACH_CLAIM, BROKEN);
    route.plan();

    let mut prober_running = match (standing, prober) {
        (Some(step), Some(prober)) => {
            Some(route.run(step, || standing_prober(launcher, prober, run))?)
        }
        _ => None,
    };
    let mut running = route.run(starting, || launcher.started(image, run, run))?;
    let image_said = route.run(answering, || {
        last_said(
            &mut running,
            display,
            "the summary of its answers",
            carried.answering(),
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
/// fails the run as a claim would (STD-SEC-38).
///
/// # Errors
///
/// The answer says the claim failed.
fn none_refused(denied: &str, display: &str) -> Result<(), Error> {
    if denied.contains("TESTD failed ") {
        anyhow::bail!(
            "AppArmor refused something on {display} while its claims were broken and mended: {}",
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
    if horizon && let Some(came) = beyond(asked_once_more(prober, "beyond", id)?) {
        return Ok(came);
    }
    let broke = image.told(&format!("break {id}"), BREAK, |line| {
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

/// Ask the prober the claim `id` until it holds -- `holding` -- or fails, or
/// `patience` is over: why it failed the last time it was asked, or nothing
/// where it held.
fn asked_until(
    prober: &mut qemu::Running,
    id: &str,
    patience: Duration,
    holding: bool,
) -> Result<Option<String>, Error> {
    let started = std::time::Instant::now();
    loop {
        let why = match asked_once_more(prober, "ask", id)? {
            Given::Held => None,
            Given::Failed(why) | Given::Unbuilt(why) | Given::Unjudged(why) => Some(why),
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

/// The prober told `word` of the claim `id` -- `ask`, or `beyond` -- and
/// its answer to it. One of the operator's tests is given as long as one
/// may take: a scan of every port, an audit.
fn asked_once_more(prober: &mut qemu::Running, word: &str, id: &str) -> Result<Given, Error> {
    let once = if report::operators(id) { A_TEST } else { ONCE };
    prober.told_as(&format!("{word} {id}"), once, |line| {
        report::answered(line, Speaker::Prober)
            .filter(|claim| claim.id == id)
            .map(|claim| claim.given)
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

/// What the prober's answer of a horizon asked beyond it, `given`, makes
/// of the claim: nothing yet where its horizon failed, as it must -- the verb's
/// own judgment, `within its horizon` -- and otherwise a breaker that is
/// wrong: one that held, or failed for another reason, which shows nothing
/// of the horizon.
fn beyond(given: Given) -> Option<Broken> {
    match given {
        Given::Failed(why) if why.contains("within its horizon of") => None,
        Given::Held => Some(Broken::Held(
            "its horizon held one second past the last instant its certificate lasts".to_owned(),
        )),
        Given::Failed(why) | Given::Unbuilt(why) | Given::Unjudged(why) => Some(Broken::Unmended(
            format!("its horizon could not be asked beyond it: {why}"),
        )),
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
        CONSOLE_WHILE_BROKEN, asked_until, beyond, broken_summary, horizons, none_refused,
        to_break, told_while_broken, unless_unbroken, while_broken,
    };
    use crate::testing::qemu::tests::answering_as;
    use crate::testing::report::{Broken, BrokenClaim, Given};

    fn claim(id: &str, broken: Broken) -> BrokenClaim {
        BrokenClaim {
            id: id.to_owned(),
            origin: format!("{id}:1"),
            broken,
        }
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

    /// The claims the image's stand-in broke and has not mended, which the
    /// prober's stand-in finds failing.
    type BrokenNow = std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>;

    /// The image's daemon as the breaking scenario has it answer: `c:none`
    /// has no breaker, `d:wrong` a breaker that would not run, `e:unmended`
    /// a mender that fails, and every other claim is broken and mended.
    fn image_s_daemon(broken: BrokenNow) -> impl FnMut(&str) -> String + Send + 'static {
        move |line| {
            let (word, id) = line.split_once(' ').expect("a word and a claim");
            let mut broken = broken.lock().expect("unpoisoned");
            match (word, id) {
                ("break", "c:none") => format!("TESTD broke {id}\tthe claim has no breaker"),
                ("break", "d:wrong") => {
                    format!("TESTD broke {id}\tit could not be broken: no such unit")
                }
                ("break", _) => {
                    broken.insert(id.to_owned());
                    format!("TESTD broke {id}")
                }
                ("mend", "e:unmended") => format!("TESTD mended {id}\tthe unit would not start"),
                _ => {
                    broken.remove(id);
                    format!("TESTD mended {id}")
                }
            }
        }
    }

    /// The prober's daemon as the breaking scenario has it answer: a claim
    /// fails while the image has it broken and holds otherwise -- but
    /// `f:late`, whose breaking shows only from the second time it is
    /// asked; asked beyond its horizon, `tests:h1` fails as a horizon must
    /// and any other holds.
    fn prober_s_daemon(broken: BrokenNow) -> impl FnMut(&str) -> String + Send + 'static {
        let mut late = 0;
        move |line| {
            let (word, id) = line.split_once(' ').expect("a word and a claim");
            if id == "f:late" {
                late += 1;
            }
            match (word, id) {
                ("ask", "f:late") if late == 1 => format!("TESTD probed ok {id} [{id}:1]"),
                ("beyond", "tests:h1") => format!(
                    "TESTD probed failed {id} [tests.tls:9]\tnot within its horizon of 86400 s"
                ),
                ("beyond", _) => format!("TESTD probed ok {id} [tests.tls:9]"),
                _ if broken.lock().expect("unpoisoned").contains(id) => {
                    format!("TESTD probed failed {id} [{id}:1]\tit is broken")
                }
                _ => format!("TESTD probed ok {id} [{id}:1]"),
            }
        }
    }

    /// How each claim of the breaking scenario comes out, as Q-239 says.
    fn as_q239_says() -> Vec<(String, Broken)> {
        let said = |id: &str, broken| (id.to_owned(), broken);
        [
            said("a:fails", Broken::Failed("it is broken".to_owned())),
            said(
                "b:unbroken",
                Broken::None("answered, and not broken in this run: --unbroken b:".to_owned()),
            ),
            said(
                "c:none",
                Broken::None("the claim has no breaker".to_owned()),
            ),
            said(
                "d:wrong",
                Broken::Unmended("it could not be broken: no such unit".to_owned()),
            ),
            said(
                "e:unmended",
                Broken::Unmended("it could not be mended: the unit would not start".to_owned()),
            ),
            said("f:late", Broken::Failed("it is broken".to_owned())),
            said("tests:h1", Broken::Failed("it is broken".to_owned())),
            said(
                "tests:h2",
                Broken::Held(
                    "its horizon held one second past the last instant its certificate \
                         lasts"
                        .to_owned(),
                ),
            ),
        ]
        .into()
    }

    /// Requirement: Q-230 and Q-239 -- each claim the prober saw hold is
    /// broken by the image, asked by the prober (it must fail), mended and
    /// asked again (it must hold); a claim the run leaves unbroken is not
    /// broken, a breaker that would not run is wrong where the daemon says
    /// it could not break the claim and none where the claim has no
    /// breaker, a mender that fails leaves the claim unmended, a claim that
    /// holds while broken is asked again within its patience, and a
    /// certificate held to a horizon is asked beyond it first (M3.150).
    /// Technique: scenario over a decision table of the daemon's answers,
    /// an image and a prober standing in on their lines, the prober's
    /// answer following what the image broke. Oracle: Q-239's outcomes and
    /// the order docs/boot/testd.md gives the words `break`, `ask`, `mend`
    /// and `beyond`.
    #[test]
    fn each_claim_is_broken_asked_mended_and_asked_again_as_the_daemons_answer() {
        use std::collections::BTreeSet;
        use std::sync::{Arc, Mutex};

        use crate::testing::qemu::tests::answering_as;

        let (image_at, prober_at) = (
            tempfile::tempdir().expect("the image's directory"),
            tempfile::tempdir().expect("the prober's directory"),
        );
        let broken = Arc::new(Mutex::new(BTreeSet::new()));
        let (mut image, image_heard) = {
            let mut daemon = image_s_daemon(Arc::clone(&broken));
            answering_as(image_at.path(), ("gw", &[]), move |line| vec![daemon(line)])
        };
        let (mut prober, prober_heard) = {
            let mut daemon = prober_s_daemon(broken);
            answering_as(prober_at.path(), ("gw", &[]), move |line| {
                vec![daemon(line)]
            })
        };
        let asked: BTreeMap<String, String> = [
            "a:fails",
            "b:unbroken",
            "c:none",
            "d:wrong",
            "e:unmended",
            "f:late",
            "tests:h1",
            "tests:h2",
        ]
        .into_iter()
        .map(|id| (id.to_owned(), format!("{id}:1")))
        .collect();
        let unbroken = BTreeMap::from([("b:unbroken".to_owned(), "b:".to_owned())]);
        let horizons = BTreeSet::from(["tests:h1".to_owned(), "tests:h2".to_owned()]);
        let output = Output::new(false);
        let counting = super::Counting::saying(&output, asked.len(), "broken");
        let lines = super::each_from_a_network(
            (&output, &counting),
            (&asked, &unbroken, &horizons),
            &mut image,
            &mut prober,
        )
        .expect("each broken");
        let came: Vec<(String, Broken)> = crate::testing::report::every_broken(&lines)
            .into_iter()
            .map(|claim| (claim.id, claim.broken))
            .collect();
        assert_eq!(came, as_q239_says());
        assert_eq!(lines.lines().count(), asked.len(), "a line each");
        drop((image, prober));
        assert_eq!(
            image_heard.join().expect("the image's daemon"),
            [
                "break a:fails",
                "mend a:fails",
                "break c:none",
                "break d:wrong",
                "break e:unmended",
                "mend e:unmended",
                "break f:late",
                "mend f:late",
                "break tests:h1",
                "mend tests:h1",
            ]
        );
        assert_eq!(
            prober_heard.join().expect("the prober's daemon"),
            [
                "ask a:fails",
                "ask a:fails",
                "ask e:unmended",
                "ask f:late",
                "ask f:late",
                "ask f:late",
                "beyond tests:h1",
                "ask tests:h1",
                "ask tests:h1",
                "beyond tests:h2",
            ]
        );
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

    /// Equivalence partition of what the prober answers of a horizon asked
    /// beyond it, the oracle the `horizon` verb's own words: failed within
    /// its horizon, as it must, goes on to the port's breaker; held is a
    /// breaker that held; failed otherwise shows nothing of the horizon --
    /// a breaker that is wrong.
    #[test]
    fn a_horizon_asked_beyond_it_must_fail_by_the_verb_s_own_judgment() {
        assert_eq!(
            beyond(Given::Failed(
                "clock.example.org on 10.0.0.1:4460 from lan: horizon: the certificate ends in \
                 23h 59min 59s, within its horizon of 1d"
                    .to_owned()
            )),
            None
        );
        assert!(matches!(beyond(Given::Held), Some(Broken::Held(_))));
        assert!(matches!(
            beyond(Given::Failed("not asked: no wire is on lan".to_owned())),
            Some(Broken::Unmended(why)) if why.ends_with("not asked: no wire is on lan")
        ));
    }

    /// Verifies: REQ-TEST-871. Technique: boundary. Oracle: specification.
    /// Q-239's patience: a claim is asked until it comes to the state asked
    /// for or its patience is over, why it failed the last time said --
    /// here no patience at all, so the prober's first answer to it is the
    /// answer, and it is asked once.
    #[test]
    fn a_claim_is_asked_no_longer_than_its_patience() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let (mut prober, heard) = answering_as(at.path(), ("prober", &[]), |line| {
            let id = line.trim_start_matches("ask ");
            vec![
                format!("TESTD probed failed {id} [{id}:1]\tno wire is on lan"),
                format!("TESTD probed ok {id} [{id}:1]"),
            ]
        });
        let why = asked_until(&mut prober, "a:one", Duration::ZERO, true).expect("asked once");
        assert_eq!(
            why.as_deref(),
            Some("no wire is on lan"),
            "its first answer"
        );
        drop(prober);
        assert_eq!(heard.join().expect("the prober's daemon"), ["ask a:one"]);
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
            said.starts_with("AppArmor refused something on gw while its claims were broken")
                && said.ends_with("refused, in this boot:"),
            "{said}"
        );
        for held in [
            "TESTD ok hardening:apparmor/nothing_denied [hardening:-]\n",
            "",
        ] {
            assert!(none_refused(held, "gw").is_ok(), "{held}");
        }
    }

    /// The image and the prober of the breaking boot's scenario below: the
    /// image breaks and mends each claim it is told to and, told to break
    /// every claim, says its breaking run; the prober holds the operator's
    /// test when it is asked as at the first boot, and each claim fails
    /// while broken and holds once mended.
    fn breaking_stand_ins() -> crate::testing::qemu::tests::StandIns {
        use crate::testing::qemu::tests::StandIns;
        let mut asked = BTreeMap::<String, usize>::new();
        StandIns::new()
            .with(
                "gw",
                &[
                    "TESTD elsewhere a:one [a:1]\ta port is answered from a network",
                    "TESTD ok b:one [b:1]",
                    "TESTD elsewhere tests:page [tests.page:15]\tthe prober asks it",
                    "TESTD summary 1 answered, 2 elsewhere",
                ],
                |line| match line.split_once(' ') {
                    Some(("break", id)) => vec![format!("TESTD broke {id}")],
                    Some(("mend", id)) => vec![format!("TESTD mended {id}")],
                    _ => vec![
                        "TESTD broken failed b:one [b:1]\tnothing matched".to_owned(),
                        "TESTD broken summary 1 broken".to_owned(),
                    ],
                },
            )
            .with(
                "prober",
                &[
                    "TESTD probing: on every wire",
                    "TESTD probed ok a:one [a:1]",
                    "TESTD probed summary 1 answered",
                ],
                move |line| {
                    let id = line.trim_start_matches("ask ");
                    let origin = if id == "a:one" {
                        "a:1"
                    } else {
                        "tests.page:15"
                    };
                    let count = asked.entry(id.to_owned()).or_default();
                    *count += 1;
                    // The operator's test asked once as at the first boot
                    // before it is broken; each claim failing while broken.
                    let while_broken = if id == "a:one" { 1 } else { 2 };
                    vec![if *count == while_broken {
                        format!("TESTD probed failed {id} [{origin}]\tno answer")
                    } else {
                        format!("TESTD probed ok {id} [{origin}]")
                    }]
                },
            )
    }

    /// Verifies: REQ-TEST-871. Technique: scenario. Oracle: specification.
    /// Q-239 -- the breaking boot starts the prober first, on
    /// its wires, then the image; waits for both rounds; asks the operator's
    /// tests as the first boot did; breaks from the networks each claim the
    /// prober saw hold at the first boot, and each of those tests; then
    /// tells the image to break every claim it answered. Technique:
    /// scenario, both machines standing in on their lines. Oracle: the
    /// daemon's protocol (docs/boot/testd.md, "Asked on its line"): what
    /// each machine was told, in order, and the run's lines -- the image's
    /// breaking run's, then the prober's outcomes, as Q-239 says them.
    #[test]
    fn the_breaking_boot_starts_the_prober_first_breaks_from_the_networks_then_inside() {
        use crate::testing::qemu::tests::gateway;
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let claims = "a:one\t4\ta:1\tport-open\tlan\ttcp/22\tlan\n\
                      b:one\t4\tb:1\tcommand-contains\tgw\thostname\n\
                      tests:page\t4\ttests.page:15\thttp\tlan\tlan\thttp://x/\t200\t10\tGET\t-\t-\t-\n";
        let carried = crate::testing::tests::wired(
            "",
            claims,
            vec![crate::testing::tests::wire("52:54:00:00:00:02", "lan")],
        );
        let machines = breaking_stand_ins();
        let firmware = crate::testing::qemu::Firmware::enforcing_unread(Vec::new());
        let image = gateway(&firmware);
        let prober = crate::testing::qemu::Machine {
            name: "prober",
            ..gateway(&firmware)
        };
        let said = super::broken_by(
            &Output::new(false),
            ("gw.efi", "TESTD probed ok a:one [a:1]\n"),
            (&carried, &BTreeMap::new()),
            temporary.path(),
            (&machines, &image, Some(&prober)),
            None,
        )
        .expect("broken");
        assert!(
            said.starts_with(
                "TESTD broken failed b:one [b:1]\tnothing matched\nTESTD broken summary 1 broken\n"
            ),
            "{said}"
        );
        let came: Vec<(String, Broken)> = crate::testing::report::every_broken(&said)
            .into_iter()
            .map(|claim| (claim.id, claim.broken))
            .collect();
        assert_eq!(
            came,
            // Each by its id, as the record lists them.
            [
                ("a:one".to_owned(), Broken::Failed("no answer".to_owned())),
                (
                    "b:one".to_owned(),
                    Broken::Failed("nothing matched".to_owned())
                ),
                (
                    "tests:page".to_owned(),
                    Broken::Failed("no answer".to_owned())
                ),
            ]
        );
        assert_eq!(machines.starts(), ["prober", "gw"], "the prober first");
        assert_eq!(
            machines.heard("gw"),
            [
                "break a:one",
                "mend a:one",
                "break tests:page",
                "mend tests:page",
                "break"
            ]
        );
        assert_eq!(
            machines.heard("prober"),
            [
                "ask tests:page",
                "ask a:one",
                "ask a:one",
                "ask tests:page",
                "ask tests:page"
            ]
        );
    }
}

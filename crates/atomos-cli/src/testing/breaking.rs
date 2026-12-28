// SPDX-License-Identifier: Apache-2.0

//! The breaking run (Q-239): each claim that held broken by the image, asked
//! from the networks while it is broken, and mended.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use anyhow::Error;
use atomos_output::{Concluded, Outcome, Output, Summary};
use atomos_test_world::answer::{
    Answer, Judged, Outcome as Planted, Speaker, Taken, Verdict, astray,
};
use atomos_test_world::refusal;
use atomos_test_world::said::{Act, Said};

use super::booting::{Again, Started, refusals};
use super::qemu::{self, Asked};
use super::record::Listening;
use super::report::{Broke, Broken, BrokenClaim, Given};
use super::telling::{
    Asking, Counting, Telling, asked_once, broken_told, last_said, operators_step,
};
use super::{BREAKING, BROKEN, Carried, report};

// How long the prober has to ask one of the operator's tests, as long as
// the run waits for a test's step: one bound the daemon's answer to a step
// keeps too.
pub(super) use atomos_test_world::patience::A_TEST;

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
/// says them. Last, what any enforcer refused ([`refusals`]), unless `left`,
/// the ids the run leaves out, a line each, names that claim.
pub(super) fn broken_by(
    output: &Output,
    (display, first, left): (&str, &str, &str),
    (carried, unbroken): (&Carried, &BTreeMap<String, String>),
    run: &Path,
    (image, prober): (&qemu::Machine<'_>, Option<&qemu::Machine<'_>>),
    listening: Option<Listening<'_>>,
) -> Result<String, Error> {
    let route = output.route(format!("Break what {display} claims"));
    let again = Again::planned(
        &route,
        (display, carried.wires.len()),
        (prober.is_some(), false),
    );
    let testing = operators_step(&route, carried, prober);
    let serving = super::pulling::serving_step(&route, image.lines.asked.as_ref());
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
    // The prober's asking over and the rounds its pulls serve said, its
    // line the run's again, for good, before anything is broken.
    super::pulling::served(&route, serving, &running)?;
    let (asked, counting, unheld) = to_break(
        output,
        from_the_networks.is_some(),
        (first, &prober_said, &image_said),
    );
    let mut asked_from_the_networks = String::new();
    if let (Some(step), Some(prober)) = (from_the_networks, prober_running.as_mut()) {
        let horizons = horizons(&carried.claims);
        let reloads = super::reloading::names_reloaded(&carried.claims)?;
        asked_from_the_networks = route.run(step, || {
            each_from_a_network(
                (output, &counting),
                (&asked, unbroken, &horizons),
                &reloads,
                (&mut running, prober),
            )
        })?;
    }
    let (said, console) = route.run(breaking, || {
        let from = running.said()?.len();
        // Where its console stood: the journal's lines it carries while
        // each claim is broken are said beside one that went wrong.
        let console_from = running.console()?.len();
        running.tell("break")?;
        let mut telling = Telling::new(output, broken_told)
            .counted(&counting)
            .listened(listening);
        let said = last_said(
            &mut running,
            display,
            "the summary of what it broke",
            BREAKING,
            Speaker::Machine,
            |said| {
                let since = said.get(from..).unwrap_or_default();
                telling.heard(since);
                report::broken_summed_up(since)
            },
        )?;
        let console = running.console()?;
        Ok::<_, anyhow::Error>((
            said.get(from..).unwrap_or_default().to_owned(),
            console.get(console_from..).unwrap_or_default().to_owned(),
        ))
    })?;
    // What any enforcer refused while every claim was broken and mended, asked
    // at the end of the breaking run.
    none_refused(&refusals(&mut running, (carried, left))?, display)?;
    // The lines of what did not hold come last, so that a claim of them
    // broken from the networks all the same is said by them -- each on a
    // line of its own, whatever the console's last line was.
    Ok(told_while_broken(output, display, said, &console)
        + "\n"
        + &asked_from_the_networks
        + &unheld)
}

/// Each claim the breaking boot's daemons -- the image's, `image_said`, and
/// the prober's, `prober_said` -- did not answer as holding, before anything
/// was broken: failed, or not judged, as its last answer says. A line each,
/// as the breaking run says a claim came out ([`Broken::Unheld`],
/// [`Broken::Unjudged`]), with the
/// daemon's own words: a red of its own, never left out of the breaking run
/// because only what held is broken (QA's effect of a474931de2 on
/// 2026-12-27, whose `layers:lower_layers_serve` failed there unsaid, and
/// left the workload frozen under every claim broken after it).
fn unheld(image_said: &str, prober_said: &str) -> String {
    let mut last = BTreeMap::new();
    for (said, speaker) in [
        (image_said, Speaker::Machine),
        (prober_said, Speaker::Prober),
    ] {
        for claim in said
            .lines()
            .filter_map(|line| report::answered(line, speaker))
        {
            last.insert(claim.id.clone(), claim);
        }
    }
    last.into_values()
        .filter_map(|claim| match claim.given {
            Given::Failed(why) => Some(report::broken_line(
                &claim.id,
                &claim.origin,
                &Broken::Unheld(why),
                (Duration::ZERO, claim.said.taken),
            )),
            Given::Unjudged(why) => Some(report::broken_line(
                &claim.id,
                &claim.origin,
                &Broken::Unjudged(why),
                (Duration::ZERO, claim.said.taken),
            )),
            Given::Held | Given::Unbuilt(_) => None,
        })
        .fold(String::new(), |mut lines, line| {
            lines.push_str(&line);
            lines.push('\n');
            lines
        })
}

/// The breaking run's verdict on `display`, from how each of its claims
/// came out, `broken`: a failure naming first what did not hold before
/// anything was broken -- the reds after it may follow from it -- and then
/// how many of the claims that held were not shown able to fail, both
/// machines' words kept in `run`.
///
/// # Errors
///
/// Where any claim did not hold before it was broken, held while broken or
/// did not hold again.
pub(super) fn verdict(display: &str, broken: &[BrokenClaim], run: &Path) -> Result<(), Error> {
    let unheld: Vec<&str> = broken
        .iter()
        .filter(|claim| matches!(claim.broken, Broken::Unheld(_) | Broken::Unjudged(_)))
        .map(|claim| claim.id.as_str())
        .collect();
    let wrong = broken.iter().filter(|claim| claim.broken.wrong()).count();
    let mut said = Vec::new();
    if !unheld.is_empty() {
        said.push(format!(
            "{} of the claims about {display} did not hold or were not judged as its breaking \
             boot answered them, before anything was broken: {}",
            unheld.len(),
            unheld.join(", ")
        ));
    }
    if wrong > 0 {
        said.push(format!(
            "{wrong} of the claims about {display} that held were not shown able to fail"
        ));
    }
    if said.is_empty() {
        return Ok(());
    }
    anyhow::bail!(
        "{}; what both machines said is kept in {}",
        said.join("; "),
        run.display()
    )
}

/// `said`, what the daemon said in the breaking run as its transcript holds
/// it, once [`while_broken`]'s lines of the run's `console` are said for
/// each claim that held while broken or was not mended: what `display` did
/// while it was broken -- who started or stopped what, and when -- relayed
/// as the console said it. The console is evidence for people alone: the
/// run is judged by `said`.
fn told_while_broken(output: &Output, display: &str, said: String, console: &str) -> String {
    for (id, lines) in while_broken(console) {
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
        if Said::read(line).is_none() {
            since.push(line);
            continue;
        }
        if let Some(claim) = report::broken(line) {
            if claim.broken.wrong() {
                let from = since.len().saturating_sub(CONSOLE_WHILE_BROKEN);
                found.push((claim.id, since.split_off(from)));
            }
            since.clear();
        }
    }
    found
}

/// Whether the image was refused nothing by any enforcer while its claims were
/// broken and mended, by `denied`, its daemon's last answer to
/// `hardening:nothing_refused`: a breaker that a wall refuses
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
    let failed = denied
        .lines()
        .filter_map(Answer::read)
        .any(|answer| answer.verdict == Verdict::Failed);
    if failed {
        anyhow::bail!(
            "the refusals on {display} did not hold to none once its claims were broken \
             and mended: {}",
            denied.trim_end()
        );
    }
    Ok(())
}

/// Each of `asked` broken from the networks while the prober asks it, and
/// mended -- where `unbroken` does not leave it so -- told, counted, as it
/// comes: a line each, as the daemon would say it, with how long it took. A
/// claim of `reloads` asked of the machine too each time the prober holds
/// it, by its name.
fn each_from_a_network(
    (output, counting): (&Output, &Counting),
    (asked, unbroken, horizons): (
        &BTreeMap<String, String>,
        &BTreeMap<String, String>,
        &BTreeSet<String>,
    ),
    reloads: &BTreeMap<String, String>,
    (image, prober): (&mut dyn Asked, &mut dyn Asked),
) -> Result<String, Error> {
    let mut telling = Telling::new(output, broken_told).counted(counting);
    let mut lines = String::new();
    for (id, origin) in asked {
        let ((came, taken), took) = unless_unbroken(unbroken, id, || {
            broken_from_a_network(
                image,
                prober,
                (
                    id,
                    horizons.contains(id),
                    reloads.get(id).map(String::as_str),
                ),
            )
        })?;
        lines.push_str(&report::broken_line(id, origin, &came, (took, taken)));
        lines.push('\n');
        telling.heard(&lines);
    }
    Ok(lines)
}

/// What the prober breaks from the networks, where it does: what held as
/// the first boot's prober asked it -- the round it does not ask again --
/// and the operator's tests as this boot's asked them, each boot's round
/// read by the last answer of each claim in it. A claim that held at either
/// is broken, one failing again at this boot found out by its mender. And
/// how many are broken in all, with what held as the image answered it this
/// boot: each counted as it is (round 15's 3.2). And what did not hold as
/// this boot answered it ([`unheld`]), told as it is found -- a red of its
/// own: nothing broke it, and the claims broken after it may fail for it.
fn to_break(
    output: &Output,
    from_the_networks: bool,
    (first, prober_said, image_said): (&str, &str, &str),
) -> (BTreeMap<String, String>, Counting, String) {
    let unheld = unheld(image_said, prober_said);
    for told in unheld.lines().filter_map(broken_told) {
        output.outcome(told.outcome, &told.what, &told.why);
    }
    let asked = if from_the_networks {
        let mut held = report::held(first, Speaker::Prober);
        held.extend(report::held(prober_said, Speaker::Prober));
        held
    } else {
        BTreeMap::new()
    };
    let of = asked.len() + report::held(image_said, Speaker::Machine).len();
    (asked, Counting::saying(output, of, "broken"), unheld)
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

/// How long a claim the prober asks is asked again while it holds after it
/// was broken, and while it fails after it was mended.
const WHILE_BROKEN: Duration = Duration::from_secs(10);
const ONCE_MENDED: Duration = Duration::from_secs(45);

/// The claim `id`, which the prober asks, broken by the image, asked by the
/// prober -- it must fail as the fault the image planted makes it fail, the
/// outcome the image says it broke it to (M3.226) -- mended, and asked
/// again -- it must hold. A failure of another kind while it is broken shows
/// nothing of the breaker: it is asked again within its window, and where it
/// still fails so, the claim is unproven. A certificate held to a `horizon`
/// is asked beyond it first, one second past the last instant it lasts,
/// where its horizon must fail ([`beyond`]). A name `reloaded` is asked of
/// the image too each time the prober holds it ([`super::reloading::asked`]).
fn broken_from_a_network(
    image: &mut dyn Asked,
    prober: &mut dyn Asked,
    (id, horizon, reloaded): (&str, bool, Option<&str>),
) -> Result<Came, Error> {
    if horizon && let Some(came) = beyond(&asked_once_more(prober, Speaker::Prober, "beyond", id)?)
    {
        return Ok((came, None));
    }
    broken_and_mended(image, Some((prober as &mut dyn Asked, reloaded)), id)
}

/// How a claim came out of being broken, and what the machine's host took
/// from the ask that made it come out wrong, where its answer said so
/// (roadmap M0.649): an ask after the mend that failed again.
pub(super) type Came = (Broken, Option<Taken>);

/// `said` before `why`, the answer's reason -- after what the machine's
/// host took, where `taken` is said and `why` begins with it, so that the
/// host's take stays first, as testd says it.
pub(super) fn host_first(taken: Option<Taken>, said: &str, why: &str) -> String {
    let rest = taken.and_then(|taken| {
        why.strip_prefix(&taken.said()).and_then(|rest| {
            if rest.is_empty() {
                Some((taken, rest))
            } else {
                rest.strip_prefix("; ").map(|rest| (taken, rest))
            }
        })
    });
    match rest {
        Some((taken, rest)) => taken.before(&format!("{said}{rest}")),
        None => format!("{said}{why}"),
    }
}

/// The claim `id` broken by the image, asked -- by the prober where it asks
/// it, else by the image -- and it must fail; mended, and asked again, and
/// it must hold: a claim the prober asks while a breaking run breaks it,
/// and a test's last check, in the test's own world (decision 0277 §3). A
/// name the prober is handed with it is asked of the image too each time
/// the prober holds the claim ([`super::reloading::asked`]). Where it does
/// not hold again, what the machine's host took from that ask, as its
/// answer said it. A claim the image says has another fault is broken by
/// that too once it was shown to fail by the first, and is shown able to
/// fail only where it fails by both.
///
/// # Errors
///
/// Where a machine does not answer in time.
pub(super) fn broken_and_mended(
    image: &mut dyn Asked,
    mut prober: Option<(&mut dyn Asked, Option<&str>)>,
    id: &str,
) -> Result<Came, Error> {
    let first = broken_once(
        image,
        prober
            .as_mut()
            .map(|(prober, reloaded)| (&mut **prober as &mut dyn Asked, *reloaded)),
        id,
    )?;
    let ((Broken::Failed(why), _), true) = first else {
        return Ok(first.0);
    };
    let ((came, taken), _) = broken_once(image, prober, id)?;
    let other = |why: String| format!("by its other fault: {why}");
    let came = match came {
        Broken::Failed(again) => Broken::Failed(format!("{why}; and {}", other(again))),
        Broken::Held(why) => Broken::Held(other(why)),
        Broken::Unproven(why) => Broken::Unproven(other(why)),
        Broken::Unmended(why) | Broken::None(why) => Broken::Unmended(other(why)),
        Broken::Unheld(why) => Broken::Unheld(other(why)),
        Broken::Unjudged(why) => Broken::Unjudged(other(why)),
    };
    Ok((came, taken))
}

/// [`broken_and_mended`] by the fault the image plants next, and whether it
/// said the claim has another.
fn broken_once(
    image: &mut dyn Asked,
    mut prober: Option<(&mut dyn Asked, Option<&str>)>,
    id: &str,
) -> Result<(Came, bool), Error> {
    let broke = image.told(&format!("break {id}"), BREAK, &|line| {
        report::broke(line, id).is_some()
    })?;
    let said = report::broke(&broke, id);
    let another = matches!(said, Some(Broke::To { another: true, .. }));
    let planted = match planted(said, &broke) {
        Ok(planted) => planted,
        Err(came) => return Ok(((came, None), false)),
    };
    let broken = asked_by(
        image,
        prober
            .as_mut()
            .map(|(prober, reloaded)| (&mut **prober as &mut dyn Asked, *reloaded)),
        id,
        (WHILE_BROKEN, &|seen| as_planted(&planted, seen)),
    )?;
    let mended = image.told(&format!("mend {id}"), ONE, &|line| {
        report::done(line, Act::Mended, id).is_some()
    })?;
    if let Some(Err(why)) = report::done(&mended, Act::Mended, id) {
        return Ok(((of_a_mend(why), None), false));
    }
    let again = asked_by(image, prober, id, (ONCE_MENDED, &|seen| seen.is_none()))?;
    Ok((came(planted, broken, again), another))
}

/// What the image's answer to `break`, `said` of its line `broke`, plants
/// in the claim: the outcome its fault makes, or why none was said -- the
/// claim broken all the same, and mended as every claim broken is, a
/// breaker said wrong. Where it was not broken, what that comes to: a
/// breaker that would not run is wrong, and a claim with none says why.
fn planted(said: Option<Broke>, broke: &str) -> Result<Result<Planted, String>, Broken> {
    match said {
        Some(Broke::To { outcome, .. }) => Ok(Ok(outcome)),
        Some(Broke::Unsaid(why)) => Ok(Err(why)),
        None => Ok(Err(format!("the image said {broke:?}"))),
        Some(Broke::Not(why)) => Err(match why.strip_prefix(NOT_BROKEN) {
            Some(_) => Broken::Unmended(why),
            None => Broken::None(why),
        }),
    }
}

/// Whether the prober saw the claim fail as `planted` says its fault makes
/// it fail: never where no outcome was planted.
fn as_planted(planted: &Result<Planted, String>, seen: Option<&Seen>) -> bool {
    seen.is_some_and(|seen| {
        planted
            .as_ref()
            .is_ok_and(|planted| seen.outcome == Some(*planted))
    })
}

/// What came of a claim broken to `planted`: how it was seen while broken
/// (`broken`) and once mended (`again`) -- none where it held.
fn came(planted: Result<Planted, String>, broken: Option<Seen>, again: Option<Seen>) -> Came {
    match (again, planted) {
        (Some(seen), _) => (
            Broken::Unmended(host_first(
                seen.taken,
                "it does not hold again: ",
                &seen.why,
            )),
            seen.taken,
        ),
        (None, Err(why)) => (Broken::Unmended(why), None),
        (None, Ok(planted)) => (judged(planted, broken), None),
    }
}

/// How a claim the prober asks failed, as its line says it: the outcome the
/// line names -- none for a claim it did not ask, or a line that is no
/// answer -- and why.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    outcome: Option<Planted>,
    why: String,
    /// What the machine's host took from the ask, where its answer said it
    /// (roadmap M0.649).
    taken: Option<Taken>,
}

/// What the prober's last answer while a claim was broken, `seen` -- none
/// where it held -- shows of a breaker whose fault makes `planted` of it
/// (M3.226): failed as the fault makes it fail, as it should; held,
/// which proves nothing; failed otherwise, or not asked, which shows nothing
/// of the breaker -- unproven, with what was seen.
fn judged(planted: Planted, seen: Option<Seen>) -> Broken {
    let (outcome, why) = match seen {
        None => (None, String::new()),
        Some(Seen {
            outcome: Some(outcome),
            why,
            ..
        }) => (Some(outcome), why),
        Some(Seen {
            outcome: None, why, ..
        }) => {
            return Broken::Unproven(format!(
                "it was not answered as asked while it was broken: {why}"
            ));
        }
    };
    match Judged::of(planted, outcome) {
        Judged::Held => Broken::Held("it held while it was broken".to_owned()),
        Judged::Shown => Broken::Failed(why),
        Judged::Astray(seen) => Broken::Unproven(astray(planted, seen, &why)),
    }
}

/// What `broken` makes of claim `id`, unless the run leaves it unbroken:
/// answered, and not broken again, where `unbroken` says so -- with how
/// long breaking it took, no time where it was not broken.
fn unless_unbroken(
    unbroken: &BTreeMap<String, String>,
    id: &str,
    broken: impl FnOnce() -> Result<Came, Error>,
) -> Result<(Came, Duration), Error> {
    if let Some(selector) = unbroken.get(id) {
        Ok((
            (
                Broken::None(format!(
                    "answered, and not broken in this run: --unbroken {selector}"
                )),
                None,
            ),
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

/// [`asked_until`] of the prober, where there is one to ask -- with the
/// name it holds asked of the image after it, where there is one -- and
/// else of the image.
fn asked_by(
    image: &mut dyn Asked,
    prober: Option<(&mut dyn Asked, Option<&str>)>,
    id: &str,
    until: (Duration, Enough<'_>),
) -> Result<Option<Seen>, Error> {
    match prober {
        Some((prober, reloaded)) => asked_until(
            (prober, Speaker::Prober),
            (id, reloaded.map(|name| (image, name))),
            until,
        ),
        None => asked_until((image, Speaker::Machine), (id, None), until),
    }
}

/// Whether what a claim's ask said -- how it failed, none where it held --
/// is enough to stop asking it.
type Enough<'a> = &'a dyn Fn(Option<&Seen>) -> bool;

/// Ask `asker`, which answers as `speaker`, the claim `id` until what it
/// says is `enough` -- held, where none -- or `patience` is over: how it
/// failed the last time it was asked, with what the machine's host took
/// from that ask where its answer said it, or nothing where it held. Where
/// a name is asked again once the image reloaded its resolver --
/// `reloaded`, the image and the name -- the image is asked it each time
/// `asker` holds the claim, and the claim holds where both do: where the
/// image does not, it answered the name otherwise.
fn asked_until(
    (asker, speaker): (&mut dyn Asked, Speaker),
    (id, mut reloaded): (&str, Option<(&mut dyn Asked, &str)>),
    (patience, enough): (Duration, Enough<'_>),
) -> Result<Option<Seen>, Error> {
    let started = asker.clock().now();
    loop {
        let mut seen = seen(&asked_once_more(asker, speaker, "ask", id)?, speaker);
        if seen.is_none()
            && let Some((image, name)) = reloaded.as_mut()
        {
            seen = super::reloading::asked(&mut **image, Some(name))?.map(|why| Seen {
                outcome: Some(Planted::Otherwise),
                why,
                taken: None,
            });
        }
        if enough(seen.as_ref()) || asker.clock().now() - started >= patience {
            return Ok(seen);
        }
        // A claim's state in the guest changes with no event the host
        // hears, so it is asked again a second on.
        asker.clock().pause(ASKED_AGAIN);
    }
}

/// How long the asker is left between two questions of one claim.
const ASKED_AGAIN: Duration = Duration::from_secs(1);

/// How `speaker`'s `line` says a claim it asked failed: none where it
/// held; the outcome its line names where it failed, with why and what the
/// machine's host took from the ask where it said so; and where it did not
/// ask it, or said no answer, why, with no outcome.
fn seen(line: &str, speaker: Speaker) -> Option<Seen> {
    let Some(claim) = report::answered(line, speaker) else {
        return Some(Seen {
            outcome: None,
            why: format!("it said {line:?}"),
            taken: None,
        });
    };
    match claim.given {
        Given::Held => None,
        Given::Failed(why) => Some(Seen {
            outcome: claim.said.outcome,
            why,
            taken: claim.said.taken,
        }),
        Given::Unbuilt(why) | Given::Unjudged(why) => Some(Seen {
            outcome: None,
            why,
            taken: claim.said.taken,
        }),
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
    match report::answered(said, Speaker::Prober).map(|claim| claim.given) {
        Some(Given::Failed(why)) if why.contains("within its horizon of") => None,
        Some(Given::Held) => Some(Broken::Held(
            "its horizon held one second past the last instant its certificate lasts".to_owned(),
        )),
        Some(Given::Failed(why) | Given::Unbuilt(why) | Given::Unjudged(why)) => Some(
            Broken::Unmended(format!("its horizon could not be asked beyond it: {why}")),
        ),
        None => Some(Broken::Unmended(format!("the prober said {said:?}"))),
    }
}

/// The summary's row of the claims that did not hold, or were not judged,
/// before anything was broken: failed, or not judged, never one word for
/// both (docs/cli/standard.md, CLI-046).
const UNHELD_ROW: &str = "Did not hold or not judged before";

/// The summary's section of those claims, each with why.
const UNHELD_SECTION: &str = "Did not hold or was not judged before anything was broken";

/// The summary's row of the claims that failed while broken, but not as
/// the fault their breaker planted makes them fail (M3.226).
const UNPROVEN_ROW: &str = "Failed for another reason";

/// The breaking run in a few rows (Q-239): how many claims failed while
/// broken as their fault makes them fail and held again once mended, as they
/// should, and each that did not -- held, failed for another reason
/// (M3.226), or was not mended -- or that nothing broke, with why -- first
/// each that did not hold before anything was broken.
pub(super) fn broken_summary(display: &str, claims: &[BrokenClaim]) -> Summary {
    let count = |kind: fn(&Broken) -> bool| claims.iter().filter(|c| kind(&c.broken)).count();
    let held = count(|broken| matches!(broken, Broken::Held(_)));
    let unproven = count(|broken| matches!(broken, Broken::Unproven(_)));
    let unmended = count(|broken| matches!(broken, Broken::Unmended(_)));
    let none = count(|broken| matches!(broken, Broken::None(_)));
    let unheld = count(|broken| matches!(broken, Broken::Unheld(_) | Broken::Unjudged(_)));
    let mut summary =
        Summary::new(Concluded::of(held + unproven + unmended + unheld > 0).title("Breaking"));
    summary.row(["Image", display]);
    summary.row([UNHELD_ROW, &unheld.to_string()]);
    summary.row(["Broken", &(claims.len() - none - unheld).to_string()]);
    // A claim that failed while broken and held again once mended held,
    // as `Broken::told` says it: its row is named by that outcome.
    summary.row([
        Outcome::Held.heading(),
        count(|broken| matches!(broken, Broken::Failed(_))).to_string(),
    ]);
    summary.row([Outcome::HeldWhileBroken.heading(), held.to_string()]);
    summary.row([UNPROVEN_ROW.to_owned(), unproven.to_string()]);
    summary.row([Outcome::NotMended.heading(), unmended.to_string()]);
    summary.row([Outcome::NotBreakable.heading(), none.to_string()]);
    // What did not hold before anything was broken first: the reds after
    // it may follow from it.
    for (heading, which) in [
        (
            UNHELD_SECTION.to_owned(),
            (|broken: &Broken| match broken {
                Broken::Unheld(why) | Broken::Unjudged(why) => Some(why.as_str()),
                _ => None,
            }) as fn(&Broken) -> Option<&str>,
        ),
        (
            format!(
                "{}, {}, or {}",
                Outcome::HeldWhileBroken.heading(),
                UNPROVEN_ROW.to_lowercase(),
                Outcome::NotMended
            ),
            |broken: &Broken| match broken {
                Broken::Held(why) | Broken::Unproven(why) | Broken::Unmended(why) => {
                    Some(why.as_str())
                }
                Broken::Failed(_) | Broken::None(_) | Broken::Unheld(_) | Broken::Unjudged(_) => {
                    None
                }
            },
        ),
        (
            Outcome::NotBreakable.heading(),
            |broken: &Broken| match broken {
                Broken::None(why) => Some(why.as_str()),
                _ => None,
            },
        ),
    ] {
        let rows: Vec<&BrokenClaim> = claims
            .iter()
            .filter(|claim| which(&claim.broken).is_some())
            .collect();
        if rows.is_empty() {
            continue;
        }
        summary.section(heading);
        let mut table = summary.table(["Claim", "Derived from", "Why"]);
        for claim in rows {
            table.row([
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
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::Duration;

    use atomos_output::{Output, Summary};
    use atomos_test_world::answer::{Outcome, Speaker};
    use atomos_test_world::said::{Act, Reply};

    use super::{
        A_TEST, BREAK, CONSOLE_WHILE_BROKEN, NOT_BROKEN, ONCE, ONCE_MENDED, ONE, Seen,
        WHILE_BROKEN, as_planted, beyond, broken_from_a_network, broken_summary, came,
        each_from_a_network, horizons, judged, none_refused, of_a_mend, planted, seen, to_break,
        told_while_broken, unless_unbroken, while_broken,
    };
    use crate::testing::reloading::RELOADING;
    use crate::testing::report::{self, Broke, Broken, BrokenClaim};
    use crate::testing::telling::Counting;
    use crate::testing::tests::scripted::Scripted;

    /// The breaking run's image, answering `answers` in turn: each breaker
    /// and mender waited for as long as one may take, a reload as long as
    /// it may.
    fn image(answers: &[&str]) -> Scripted {
        Scripted::saying(answers).within(|line| {
            if line.starts_with("reloaded ") {
                RELOADING
            } else if line.starts_with("break ") {
                BREAK
            } else {
                ONE
            }
        })
    }

    /// The prober, answering `answers` in turn: each claim asked within a
    /// port scan's patience, an operator's test within its own.
    fn prober(answers: &[&str]) -> Scripted {
        Scripted::saying(answers).within(|line| {
            if report::operators(line.split(' ').nth(1).unwrap_or_default()) {
                A_TEST
            } else {
                ONCE
            }
        })
    }

    const NAME: &str = "atomos-reloaded.lan.example.org";

    #[test]
    fn each_claim_the_prober_asks_is_broken_asked_mended_and_asked_again_a_line_each() {
        // Requirement: Q-239's breaking run from the networks, and
        // networks:lease_names_reloaded (decision 0076) -- each claim that
        // held broken by the image, asked by the prober until it fails,
        // mended and asked until it holds again; a lease's name the prober
        // holds asked of the image after its reload each time, the claim
        // holding only where both do; one the run leaves unbroken answered
        // as such; a line each, counted as it comes. Technique: scenario
        // with a scripted image and prober, the order of what each was
        // told. Oracle: docs/boot/testd.md, `break`, `mend`, `ask` and
        // `reloaded`; the breaking run's lines (report::broken_line).
        let output = Output::new(false);
        let counting = Counting::saying(&output, 3, "broken");
        let asked = BTreeMap::from([
            (
                "networks:lease_names_reloaded/lan".to_owned(),
                "networks.dhcp:14".to_owned(),
            ),
            ("ssh:closed/lan".to_owned(), "networks.role:9".to_owned()),
            ("tests:page".to_owned(), "tests.http:7".to_owned()),
        ]);
        let unbroken = BTreeMap::from([("tests:page".to_owned(), "tests:*".to_owned())]);
        let reloads = BTreeMap::from([(
            "networks:lease_names_reloaded/lan".to_owned(),
            NAME.to_owned(),
        )]);
        let mut image = image(&[
            "TESTD broke networks:lease_names_reloaded/lan otherwise",
            &format!("TESTD reloaded {NAME}\tanswered with nothing"),
            "TESTD mended networks:lease_names_reloaded/lan",
            &format!("[ 9.1] atomos-testd[1]: TESTD reloaded {NAME}\r"),
            "TESTD broke ssh:closed/lan otherwise",
            "TESTD mended ssh:closed/lan",
        ]);
        let mut prober = prober(&[
            "TESTD probed ok networks:lease_names_reloaded/lan [networks.dhcp:14]",
            "TESTD probed ok networks:lease_names_reloaded/lan [networks.dhcp:14]",
            "TESTD probed failed ssh:closed/lan [networks.role:9]\tport 22 open\toutcome=otherwise",
            "TESTD probed ok ssh:closed/lan [networks.role:9]",
        ]);
        let lines = each_from_a_network(
            (&output, &counting),
            (&asked, &unbroken, &BTreeSet::new()),
            &reloads,
            (&mut image, &mut prober),
        )
        .expect("broken from the networks");
        // Each line ends with how long breaking it took: none where it was
        // not broken.
        let (lines, took): (Vec<&str>, Vec<&str>) = lines
            .lines()
            .map(|line| line.rsplit_once("\ttook=").expect("how long it took"))
            .unzip();
        assert_eq!(
            lines,
            [
                "TESTD broken failed networks:lease_names_reloaded/lan [networks.dhcp:14]\tthe \
                 name is not answered as before once the machine reloaded its resolver: answered \
                 with nothing",
                "TESTD broken failed ssh:closed/lan [networks.role:9]\tport 22 open",
                "TESTD broken none tests:page [tests.http:7]\tanswered, and not broken in this \
                 run: --unbroken tests:*",
            ]
        );
        assert!(
            took.iter().all(|took| took.parse::<u64>().is_ok()) && took[2] == "0",
            "{took:?}"
        );
        assert_eq!(
            image.done,
            [
                "break networks:lease_names_reloaded/lan".to_owned(),
                format!("reloaded {NAME}"),
                "mend networks:lease_names_reloaded/lan".to_owned(),
                format!("reloaded {NAME}"),
                "break ssh:closed/lan".to_owned(),
                "mend ssh:closed/lan".to_owned(),
            ]
        );
        assert_eq!(
            prober.done,
            [
                "ask networks:lease_names_reloaded/lan",
                "ask networks:lease_names_reloaded/lan",
                "ask ssh:closed/lan",
                "ask ssh:closed/lan"
            ]
        );
        // Each of the three told as it came, counted.
        assert_eq!(counting.next("x"), "x 4 of 3");
    }

    #[test]
    fn a_claim_broken_from_the_networks_comes_out_as_its_breaker_mender_and_prober_say() {
        // Requirement: Q-239, Q-230 -- a breaker that held, one that would
        // not run and one the claim has none of, a mender that would not,
        // a claim that held while broken or did not hold again, and a
        // horizon asked beyond it first (M3.150), each said as what it is.
        // Technique: partition of the ways a claim comes out, each with a
        // scripted image and prober. Oracle: the breaking run's words
        // (docs/boot/testd.md, `break`, `mend`, `beyond`).
        let came = |(horizon, reloaded): (bool, Option<&str>),
                    image_says: &[&str],
                    prober_says: &[&str]| {
            let (mut image, mut prober) = (image(image_says), prober(prober_says));
            let came =
                broken_from_a_network(&mut image, &mut prober, ("tests:clock", horizon, reloaded))
                    .expect("asked")
                    .0;
            (came, prober.clock.passed())
        };
        let held = "TESTD probed ok tests:clock [tests.tls:9]";
        let failed = "TESTD probed failed tests:clock [tests.tls:9]\tno answer\toutcome=otherwise";
        let within = "TESTD probed failed tests:clock [tests.tls:9]\thorizon: the certificate \
                      ends in 23h, within its horizon of 1d";
        let (broke, mended) = (
            "TESTD broke tests:clock otherwise",
            "TESTD mended tests:clock",
        );
        // Its horizon held beyond it: no breaker asked.
        assert_eq!(
            came((true, None), &[], &[held]).0,
            Broken::Held(
                "its horizon held one second past the last instant its certificate lasts"
                    .to_owned()
            )
        );
        // Failed beyond it as it must, then broken, failed, mended, held.
        assert_eq!(
            came((true, None), &[broke, mended], &[within, failed, held]).0,
            Broken::Failed("no answer".to_owned())
        );
        // A breaker that would not run is wrong; a claim without one says
        // why.
        assert_eq!(
            came(
                (false, None),
                &["TESTD broke tests:clock\tit could not be broken: no such unit"],
                &[]
            )
            .0,
            Broken::Unmended("it could not be broken: no such unit".to_owned())
        );
        assert_eq!(
            came(
                (false, None),
                &["TESTD broke tests:clock\tno breaker of its kind"],
                &[]
            )
            .0,
            Broken::None("no breaker of its kind".to_owned())
        );
        // A mender that would not.
        assert_eq!(
            came(
                (false, None),
                &[broke, "TESTD mended tests:clock\tstill stopped"],
                &[failed]
            )
            .0,
            Broken::Unmended("it could not be mended: still stopped".to_owned())
        );
        // Held all the while it was broken -- asked once a second of the
        // prober's, ten seconds long -- and at once once mended.
        let (holding, passed) = came((false, None), &[broke, mended], &[held; 12]);
        assert_eq!(
            holding,
            Broken::Held("it held while it was broken".to_owned())
        );
        assert_eq!(passed, WHILE_BROKEN);
        // Failed once broken, and never held again within its 45 seconds.
        let (unmended, passed) = came((false, None), &[broke, mended], &[failed; 47]);
        assert_eq!(
            unmended,
            Broken::Unmended("it does not hold again: no answer".to_owned())
        );
        assert_eq!(passed, ONCE_MENDED);
        // A name the machine keeps through its reload holds only where the
        // machine answers it too.
        let reloaded = format!("TESTD reloaded {NAME}");
        let (kept, _) = came(
            (false, Some(NAME)),
            &[
                broke,
                &format!("{reloaded}\tanswered with nothing"),
                mended,
                &reloaded,
            ],
            &[held, held],
        );
        assert_eq!(
            kept,
            Broken::Failed(
                "the name is not answered as before once the machine reloaded its resolver: \
                 answered with nothing"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_prober_or_an_image_that_does_not_answer_ends_the_breaking_from_the_networks() {
        // Requirement: a daemon that says nothing in time is an error of
        // the run, never a claim's outcome. Technique: error guessing --
        // a silent image, a silent prober. Oracle: the waits' own words.
        let output = Output::new(false);
        let counting = Counting::saying(&output, 1, "broken");
        let asked = BTreeMap::from([("ssh:closed/lan".to_owned(), "networks.role:9".to_owned())]);
        for (image_says, prober_says, why) in [
            (
                &[][..],
                &[][..],
                "nothing answered \"break ssh:closed/lan\"",
            ),
            (
                &["TESTD broke ssh:closed/lan otherwise"][..],
                &[][..],
                "nothing answered \"ask ssh:closed/lan\"",
            ),
        ] {
            let failed = each_from_a_network(
                (&output, &counting),
                (&asked, &BTreeMap::new(), &BTreeSet::new()),
                &BTreeMap::new(),
                (&mut image(image_says), &mut prober(prober_says)),
            )
            .expect_err("not answered");
            assert_eq!(failed.to_string(), why);
        }
    }

    fn claim(id: &str, broken: Broken) -> BrokenClaim {
        BrokenClaim {
            id: id.to_owned(),
            origin: format!("{id}:1"),
            broken,
            taken: None,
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
        // Technique: partition of the five ways a claim comes out (Q-230,
        // Q-239, M3.226). Oracle: the summary's rows as the manual's "How a
        // machine is tested", "Breaking what it claims", says them.
        let claims = [
            claim("a:failed", Broken::Failed("it found nothing".to_owned())),
            claim("b:held", Broken::Held("it held".to_owned())),
            claim("c:unmended", Broken::Unmended("it stayed off".to_owned())),
            claim("d:none", Broken::None("no breaker".to_owned())),
            claim("e:unproven", Broken::Unproven("no answer".to_owned())),
        ];
        let mut expected = Summary::new("Breaking FAILED");
        expected
            .row(["Image", "gw.efi"])
            .row(["Did not hold or not judged before", "0"])
            .row(["Broken", "4"])
            .row(["Held", "1"])
            .row(["Held while broken", "1"])
            .row(["Failed for another reason", "1"])
            .row(["Not mended", "1"])
            .row(["Not breakable", "1"])
            .section("Held while broken, failed for another reason, or not mended");
        expected
            .table(["Claim", "Derived from", "Why"])
            .row(["b:held", "b:held:1", "it held"])
            .row(["c:unmended", "c:unmended:1", "it stayed off"])
            .row(["e:unproven", "e:unproven:1", "no answer"]);
        expected.section("Not breakable");
        expected
            .table(["Claim", "Derived from", "Why"])
            .row(["d:none", "d:none:1", "no breaker"]);
        assert_eq!(broken_summary("gw.efi", &claims), expected);
        // Every claim failing as it should: passed, and nothing listed.
        let mut passed = Summary::new("Breaking passed");
        passed
            .row(["Image", "gw.efi"])
            .row(["Did not hold or not judged before", "0"])
            .row(["Broken", "1"])
            .row(["Held", "1"])
            .row(["Held while broken", "0"])
            .row(["Failed for another reason", "0"])
            .row(["Not mended", "0"])
            .row(["Not breakable", "0"]);
        assert_eq!(broken_summary("gw.efi", &claims[..1]), passed);
        // A claim that failed for another reason alone fails the run.
        let mut unproven = Summary::new("Breaking FAILED");
        unproven
            .row(["Image", "gw.efi"])
            .row(["Did not hold or not judged before", "0"])
            .row(["Broken", "1"])
            .row(["Held", "0"])
            .row(["Held while broken", "0"])
            .row(["Failed for another reason", "1"])
            .row(["Not mended", "0"])
            .row(["Not breakable", "0"])
            .section("Held while broken, failed for another reason, or not mended");
        unproven.table(["Claim", "Derived from", "Why"]).row([
            "e:unproven",
            "e:unproven:1",
            "no answer",
        ]);
        assert_eq!(broken_summary("gw.efi", &claims[4..]), unproven);
    }

    /// Verifies: REQ-TEST-863.
    #[test]
    fn a_claim_that_does_not_hold_in_the_breaking_boot_is_a_red_of_its_own_and_first() {
        // QA's effect of a474931de2 on 2026-12-27: a cluster member's
        // `layers:lower_layers_serve` failed as the breaking boot answered
        // it, was left out of the breaking run unsaid -- 340 of 341 claims
        // broken -- and the workload it left frozen failed nineteen claims
        // broken after it, which were all the run said. Requirement (the
        // coordinator's ruling of 08:15 that day): a claim that does not
        // hold in the breaking boot is a red with its own name and its own
        // words, first in the report and in the verdict. Technique:
        // partition of the breaking boot's answers -- held, failed, not
        // judged, not asked, not built, failed and then held, the prober's
        // failed -- and of the run's outcomes beside it. Oracle: the
        // daemon's answer lines (docs/boot/testd.md) and the summary's rows.
        let image = "\
[ 9.0] atomos-testd[7]: TESTD ok a:held [a:1]
[ 9.1] atomos-testd[7]: TESTD failed layers:lower_layers_serve [layers:-]\tthe workload could not be frozen: workload.slice was not frozen in 10 tries: FreezerState running, cgroup.freeze 1
[ 9.2] atomos-testd[7]: TESTD unjudged exhaustion:fork_bomb [exhaustion:-]\tnot judged: an attack before it outlived its kill
[ 9.3] atomos-testd[7]: TESTD failed a:again [a:2]\tnot yet
[ 9.4] atomos-testd[7]: TESTD ok a:again [a:2]
[ 9.5] atomos-testd[7]: TESTD unbuilt a:unbuilt [a:3]\tno pool
";
        let prober = "TESTD probed failed ssh:closed/lab [ssh:-]\ttcp/22 answers\n";
        let lines = super::unheld(image, prober);
        let said: Vec<_> = crate::testing::report::every_broken(&lines)
            .into_iter()
            .map(|claim| (claim.id, claim.broken))
            .collect();
        assert_eq!(
            said,
            [
                (
                    "exhaustion:fork_bomb".to_owned(),
                    Broken::Unjudged(
                        "not judged: an attack before it outlived its kill".to_owned()
                    )
                ),
                (
                    "layers:lower_layers_serve".to_owned(),
                    Broken::Unheld(
                        "the workload could not be frozen: workload.slice was not frozen in 10 \
                         tries: FreezerState running, cgroup.freeze 1"
                            .to_owned()
                    )
                ),
                (
                    "ssh:closed/lab".to_owned(),
                    Broken::Unheld("tcp/22 answers".to_owned())
                ),
            ]
        );
        // Said last, so that a claim broken from the networks all the same
        // comes out as it did not hold.
        let run = format!(
            "{}\n{lines}",
            crate::testing::report::broken_line(
                "ssh:closed/lab",
                "ssh:-",
                &Broken::Failed("held".to_owned()),
                (Duration::ZERO, None)
            )
        );
        let broken = crate::testing::report::every_broken(&format!(
            "{run}TESTD broken unmended k3s:running [k3s:1]\tit could not be broken: frozen\ttook=5\n"
        ));
        assert!(
            broken
                .iter()
                .any(|claim| claim.id == "ssh:closed/lab"
                    && matches!(claim.broken, Broken::Unheld(_)))
        );
        // First in the summary, and first in the verdict.
        let summary = format!("{:?}", broken_summary("node2.efi", &broken));
        let first = summary
            .find("Did not hold or was not judged before anything was broken")
            .expect("its section");
        assert!(
            summary
                .find("Held while broken, failed for another reason, or not mended")
                .is_some_and(|after| first < after)
                && summary.contains("Breaking FAILED")
                && summary.contains("cgroup.freeze 1"),
            "{summary}"
        );
        let why =
            super::verdict("node2.efi", &broken, std::path::Path::new("/kept")).expect_err("a red");
        assert_eq!(
            why.to_string(),
            "3 of the claims about node2.efi did not hold or were not judged as its breaking boot \
             answered them, before anything was broken: exhaustion:fork_bomb, layers:lower_layers_serve, \
             ssh:closed/lab; 1 of the claims about node2.efi that held were not shown able to \
             fail; what both machines said is kept in /kept"
        );
        // Alone, it is the run's red all the same; and nothing of it, none.
        let alone = crate::testing::report::every_broken(&lines);
        assert!(super::verdict("node2.efi", &alone, std::path::Path::new("/kept")).is_err());
        assert_eq!(super::unheld("TESTD ok a:held [a:1]\n", ""), "");
        assert!(
            super::verdict(
                "node2.efi",
                &[claim(
                    "a:failed",
                    Broken::Failed("it found nothing".to_owned())
                )],
                std::path::Path::new("/kept")
            )
            .is_ok()
        );
    }

    #[test]
    fn a_claim_broken_one_by_one_fails_while_broken_and_holds_once_mended_asked_by_who_asks_it() {
        // Q-230, and a test's last check in its own world (decision 0277
        // §3) -- requirement: the image breaks the claim, whoever asks it
        // asks it, the image mends it and it is asked again. Technique:
        // state transition over each outcome, asked by the image itself and
        // by the prober. Oracle: the daemons' lines.
        use crate::testing::tests::scripted::Scripted;
        let id = "tests:t/2";
        let broke = "TESTD broke tests:t/2 otherwise\n";
        let mended = "TESTD mended tests:t/2\n";
        let failed = "TESTD failed tests:t/2 [o]\tgone\toutcome=otherwise\n";
        let held = "TESTD ok tests:t/2 [o]\n";
        // Asked by the image: it failed while broken, and held again.
        let mut image = Scripted::saying(&[broke, failed, mended, held]);
        assert_eq!(
            super::broken_and_mended(&mut image, None, id)
                .expect("broken")
                .0,
            Broken::Failed("gone".to_owned())
        );
        assert_eq!(
            image.done,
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
            "TESTD probed failed tests:t/2 [o]\tclosed\toutcome=otherwise\n",
            "TESTD probed ok tests:t/2 [o]\n",
        ]);
        assert_eq!(
            super::broken_and_mended(&mut image, Some((&mut prober, None)), id)
                .expect("broken")
                .0,
            Broken::Failed("closed".to_owned())
        );
        assert_eq!(image.done, ["break tests:t/2", "mend tests:t/2"]);
        assert_eq!(prober.done, ["ask tests:t/2", "ask tests:t/2"]);
        // No breaker, a breaker that would not run, and a mend refused.
        let mut image = Scripted::saying(&["TESTD broke tests:t/2\tno breaker\n"]);
        assert_eq!(
            super::broken_and_mended(&mut image, None, id)
                .expect("said")
                .0,
            Broken::None("no breaker".to_owned())
        );
        let mut image =
            Scripted::saying(&["TESTD broke tests:t/2\tit could not be broken: refused\n"]);
        assert!(matches!(
            super::broken_and_mended(&mut image, None, id),
            Ok((Broken::Unmended(_), None))
        ));
        let mut image = Scripted::saying(&[broke, failed, "TESTD mended tests:t/2\tstuck\n"]);
        assert_eq!(
            super::broken_and_mended(&mut image, None, id)
                .expect("said")
                .0,
            Broken::Unmended("it could not be mended: stuck".to_owned())
        );
    }

    /// Verifies: M3.226. Technique: partition of a claim of two faults --
    /// failing by both, holding by the other, and holding by the first,
    /// where the other is not planted. Oracle: specification
    /// (docs/boot/testd.md, `break <id>` and `another`).
    #[test]
    fn a_claim_of_two_faults_is_shown_able_to_fail_only_by_both() {
        let id = "tests:clock";
        let first = "TESTD broke tests:clock refused another\n";
        let second = "TESTD broke tests:clock otherwise\n";
        let mended = "TESTD mended tests:clock\n";
        let held = "TESTD probed ok tests:clock [o]\n";
        let closed = "TESTD probed failed tests:clock [o]\tclosed\toutcome=refused\n";
        let clear = "TESTD probed failed tests:clock [o]\tin the clear\toutcome=otherwise\n";
        // Asked again for ten seconds where it holds while broken.
        let holds = [held; 32];
        for (asked, came, breaks) in [
            (
                vec![closed, held, clear, held],
                Broken::Failed("closed; and by its other fault: in the clear".to_owned()),
                2,
            ),
            (
                [&[closed, held][..], &holds].concat(),
                Broken::Held("by its other fault: it held while it was broken".to_owned()),
                2,
            ),
            (
                holds.to_vec(),
                Broken::Held("it held while it was broken".to_owned()),
                1,
            ),
        ] {
            let mut image = Scripted::saying(&[first, mended, second, mended]);
            let mut prober = Scripted::saying(&asked);
            assert_eq!(
                super::broken_and_mended(&mut image, Some((&mut prober, None)), id)
                    .expect("broken")
                    .0,
                came
            );
            assert_eq!(
                image.done,
                ["break tests:clock", "mend tests:clock"].repeat(breaks)
            );
        }
    }

    /// Requirement: REQ-TEST-894 -- an ask of a broken or mended claim
    /// keeps what the machine's host took from it: the typed value its
    /// answer said, and its sentence stays first in why the run gives.
    /// Technique: partition of the answer -- failed with the host's take,
    /// held -- asked within no patience, so that the first answer is the
    /// last; and of the text `host_first` is handed -- the sentence and a
    /// reason, the sentence alone, a reason alone, no take. Oracle:
    /// testd's one form (`atomos_test_world::answer::Taken`).
    #[test]
    fn an_ask_keeps_what_the_host_took_and_says_it_first() {
        use atomos_test_world::answer::Taken;

        let id = "tests:t/2";
        let taken = Taken {
            steal: 7,
            unaccounted: 12_000,
        };
        let failed = format!(
            "TESTD probed failed tests:t/2 [o]\t{}\ttook=12000\t{}\n",
            taken.before("closed"),
            taken.written()
        );
        let mut prober = Scripted::saying(&[&failed, "TESTD probed ok tests:t/2 [o]\n"]);
        let asked = |prober: &mut Scripted| {
            super::asked_until(
                (prober, Speaker::Prober),
                (id, None),
                (Duration::ZERO, &|seen: Option<&Seen>| seen.is_none()),
            )
            .expect("answered")
        };
        assert_eq!(
            asked(&mut prober),
            Some(Seen {
                outcome: None,
                why: taken.before("closed"),
                taken: Some(taken),
            })
        );
        assert_eq!(asked(&mut prober), None);

        assert_eq!(
            super::host_first(
                Some(taken),
                "it does not hold again: ",
                &taken.before("closed")
            ),
            taken.before("it does not hold again: closed")
        );
        assert_eq!(
            super::host_first(Some(taken), "said: ", &taken.said()),
            taken.before("said: ")
        );
        assert_eq!(
            super::host_first(Some(taken), "said: ", "closed"),
            "said: closed"
        );
        assert_eq!(super::host_first(None, "said: ", "closed"), "said: closed");
    }

    #[test]
    fn a_breaker_that_went_wrong_is_said_with_the_console_while_it_ran() {
        // Technique: partition of the four ways a claim comes out, and the
        // bound at its edge. Oracle: the console as the red of 2026-12-24
        // said it, the supplicant's stop cancelled by NetworkManager's
        // activation -- each line between the outcome before and its own,
        // the daemon's left out.
        let said = "\
[ 1.0] atomos-testd[9]: TESTD broken failed a:one [a:1]\tbroken\ttook=1
[ 1.1] systemd[1]: Stopping wpa_supplicant.service - WPA supplicant...
[ 1.2] atomos-testd[9]: TESTD ok a:one [a:1]
[ 1.3] dbus-daemon[4]: [system] Activating via systemd: service name='fi.w1.wpa_supplicant1'
[ 1.4] atomos-testd[9]: TESTD broken unmended b:two [b:2]\tit could not be broken\ttook=2
[ 1.5] systemd[1]: Started atomos-broken.service.
[ 1.5] atomos-testd[9]: TESTD network tracked 3 131072
[ 1.5] atomos-testd[9]: TESTD measured units 0
[ 1.6] atomos-testd[9]: TESTD broken held c:three [c:3]\tit held\ttook=3
[ 1.7] atomos-testd[9]: TESTD broken none d:four [d:4]\tno breaker\ttook=0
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
            .chain(["TESTD broken unmended e:five [e:5]\twrong\ttook=5\n".to_owned()])
            .collect();
        let [(id, lines)] = &while_broken(&long)[..] else {
            panic!("one claim");
        };
        assert_eq!(id, "e:five");
        assert_eq!(lines.len(), CONSOLE_WHILE_BROKEN);
        assert_eq!(lines.first(), Some(&"line 1"));
        // A run where every breaker did as it should says nothing more.
        assert_eq!(
            while_broken("[ 1.0] TESTD broken failed a:one [a:1]\tbroken\ttook=1\n"),
            []
        );
        // Said, and the daemon's transcript handed on whole.
        assert_eq!(
            told_while_broken(
                &Output::new(false),
                "gw.efi",
                "TESTD broken summary 0 failed as they should, 1 did not\n".to_owned(),
                said
            ),
            "TESTD broken summary 0 failed as they should, 1 did not\n"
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
                (
                    Broken::None("answered, and not broken in this run: --unbroken a:*".to_owned()),
                    None
                ),
                Duration::ZERO
            ))
        );
        let failed = Broken::Failed("it found nothing".to_owned());
        let broken = unless_unbroken(&unbroken, "a:two", || Ok((failed.clone(), None)));
        assert_eq!(broken.ok().map(|((came, _), _)| came), Some(failed));
        let refused = unless_unbroken(&unbroken, "a:three", || {
            Err(anyhow::anyhow!("the prober is gone"))
        });
        assert!(refused.is_err());
    }

    /// The claims the image's stand-in broke and has not mended, which the
    /// prober's stand-in finds failing.
    type BrokenNow = std::rc::Rc<std::cell::RefCell<BTreeSet<String>>>;

    /// The image's daemon as the breaking scenario has it answer: `c:none`
    /// has no breaker, `d:wrong` a breaker that would not run, `e:unmended`
    /// a mender that fails, and every other claim is broken and mended.
    fn image_s_daemon(broken: BrokenNow) -> impl FnMut(&str) -> String + 'static {
        move |line| {
            let (word, id) = line.split_once(' ').expect("a word and a claim");
            let mut broken = broken.borrow_mut();
            let not = |why: &str| Err(why.to_owned());
            let (act, came) = match (word, id) {
                ("break", "c:none") => (Act::Broke, not("the claim has no breaker")),
                ("break", "d:wrong") => (Act::Broke, not("it could not be broken: no such unit")),
                ("break", _) => {
                    broken.insert(id.to_owned());
                    (Act::Broke, Ok(()))
                }
                ("mend", "e:unmended") => (Act::Mended, not("the unit would not start")),
                _ => {
                    broken.remove(id);
                    (Act::Mended, Ok(()))
                }
            };
            // A claim broken is said with the outcome its fault makes of it.
            let subject = if act == Act::Broke && came.is_ok() {
                format!("{id} otherwise")
            } else {
                id.to_owned()
            };
            Reply::new(act, &subject, came).written()
        }
    }

    /// The prober's daemon as the breaking scenario has it answer: a claim
    /// fails while the image has it broken and holds otherwise -- but
    /// `f:late`, whose breaking shows only from the second time it is
    /// asked; asked beyond its horizon, `tests:h1` fails as a horizon must
    /// and any other holds.
    fn prober_s_daemon(broken: BrokenNow) -> impl FnMut(&str) -> String + 'static {
        let mut late = 0;
        move |line| {
            let (word, id) = line.split_once(' ').expect("a word and a claim");
            if id == "f:late" {
                late += 1;
            }
            match (word, id) {
                ("ask", "f:late") if late == 1 => format!("TESTD probed ok {id} [{id}:1]"),
                ("beyond", "tests:h1") => format!(
                    "TESTD probed failed {id} [tests.tls:9]\tnot within its horizon of 86400 \
                     s\toutcome=otherwise"
                ),
                ("beyond", _) => format!("TESTD probed ok {id} [tests.tls:9]"),
                _ if broken.borrow().contains(id) => {
                    format!("TESTD probed failed {id} [{id}:1]\tit is broken\toutcome=otherwise")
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
    /// a scripted image and prober whose daemons answer each line they are
    /// told, the prober's answer following what the image broke. Oracle:
    /// Q-239's outcomes and the order docs/boot/testd.md gives the words
    /// `break`, `ask`, `mend` and `beyond`.
    #[test]
    fn each_claim_is_broken_asked_mended_and_asked_again_as_the_daemons_answer() {
        use std::rc::Rc;

        let broken = BrokenNow::default();
        let mut image = Scripted::answering(image_s_daemon(Rc::clone(&broken)));
        let mut prober = Scripted::answering(prober_s_daemon(broken));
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
            &BTreeMap::new(),
            (&mut image, &mut prober),
        )
        .expect("each broken");
        let came: Vec<(String, Broken)> = crate::testing::report::every_broken(&lines)
            .into_iter()
            .map(|claim| (claim.id, claim.broken))
            .collect();
        assert_eq!(came, as_q239_says());
        assert_eq!(lines.lines().count(), asked.len(), "a line each");
        assert_eq!(
            image.done,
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
            prober.done,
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
        // a:one held at the first boot and fails at this one: held once.
        let prober = "TESTD probed ok tests:three [tests.three:3:5]\n\
                      TESTD probed failed a:one [a:1]\tno\n";
        let image = "TESTD ok b:one [b:1]\nTESTD failed b:two [b:2]\tno\n";
        let (asked, counting, unheld) = to_break(&output, true, (first, prober, image));
        assert_eq!(
            asked.keys().map(String::as_str).collect::<Vec<_>>(),
            ["a:one", "tests:three"]
        );
        assert_eq!(counting.next("x"), "x 1 of 3");
        // What failed as this boot answered it is told, and its line kept.
        assert_eq!(unheld, super::unheld(image, prober));
        assert!(unheld.contains("b:two"), "{unheld}");
        let (asked, counting, _) = to_break(&output, false, (first, prober, image));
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

    /// The prober's line of a claim asked while it is broken, `answer` its
    /// verdict and reason, and `outcome` the word it says it failed by.
    fn probed(answer: &str, outcome: Option<&str>) -> String {
        let outcome = outcome.map_or_else(String::new, |word| format!("\toutcome={word}"));
        format!("TESTD probed {answer} networks:answers/lan/desk [networks.names:7]{outcome}")
    }

    /// Requirement: M3.226 -- a claim counts as shown able to fail
    /// only where it failed as the fault its breaker planted makes it
    /// fail. Technique: decision table over the planted outcome and the
    /// one seen, every pair of the four, and held. Oracle: the brief's
    /// rule -- the planted outcome alone is shown; any other failure is
    /// "failed, but not for this fault" with what was seen; holding proves
    /// nothing.
    #[test]
    fn a_claim_broken_counts_only_where_it_failed_as_its_fault_makes_it_fail() {
        for planted in Outcome::ALL {
            for outcome in Outcome::ALL {
                let came = judged(
                    planted,
                    Some(Seen {
                        outcome: Some(outcome),
                        why: "why".to_owned(),
                        taken: None,
                    }),
                );
                if outcome == planted {
                    assert_eq!(came, Broken::Failed("why".to_owned()));
                } else {
                    assert_eq!(
                        came,
                        Broken::Unproven(format!(
                            "failed, but not for this fault: {} where its fault makes {}: why",
                            outcome.said(),
                            planted.said()
                        ))
                    );
                }
            }
            assert_eq!(
                judged(planted, None),
                Broken::Held("it held while it was broken".to_owned())
            );
            // Failed with no outcome said, or not asked: nothing shows
            // the fault.
            assert_eq!(
                judged(
                    planted,
                    Some(Seen {
                        outcome: None,
                        why: "no wire is on lan".to_owned(),
                        taken: None,
                    })
                ),
                Broken::Unproven(
                    "it was not answered as asked while it was broken: no wire is on lan"
                        .to_owned()
                )
            );
        }
    }

    /// Requirement: M3.226 -- what the image said it broke a claim to is
    /// what it is held to; a claim broken with no outcome said is mended
    /// and its breaker wrong; one not broken is wrong or without a breaker.
    /// Technique: partition of the daemon's answers to `break`, and of what
    /// was seen while broken and once mended. Oracle: docs/boot/testd.md,
    /// "Asked on its line".
    #[test]
    fn a_claim_broken_from_a_network_is_held_to_the_outcome_the_image_planted() {
        let line = "TESTD broke a:b otherwise";
        assert_eq!(
            planted(
                Some(Broke::To {
                    outcome: Outcome::Refused,
                    another: false
                }),
                line
            ),
            Ok(Ok(Outcome::Refused))
        );
        assert_eq!(
            planted(Some(Broke::Unsaid("no outcome".to_owned())), line),
            Ok(Err("no outcome".to_owned()))
        );
        assert_eq!(
            planted(None, line),
            Ok(Err(format!("the image said {line:?}")))
        );
        let unrun = format!("{NOT_BROKEN}it failed");
        assert_eq!(
            planted(Some(Broke::Not(unrun.clone())), line),
            Err(Broken::Unmended(unrun))
        );
        assert_eq!(
            planted(Some(Broke::Not("no breaker".to_owned())), line),
            Err(Broken::None("no breaker".to_owned()))
        );
        let failed = |outcome| Seen {
            outcome,
            why: "why".to_owned(),
            taken: None,
        };
        let planted = Ok(Outcome::Silent);
        assert!(as_planted(&planted, Some(&failed(Some(Outcome::Silent)))));
        assert!(!as_planted(
            &planted,
            Some(&failed(Some(Outcome::Otherwise)))
        ));
        assert!(!as_planted(&planted, Some(&failed(None))));
        assert!(!as_planted(&planted, None));
        assert!(!as_planted(
            &Err("no outcome".to_owned()),
            Some(&failed(Some(Outcome::Silent)))
        ));
        assert_eq!(
            came(planted.clone(), Some(failed(Some(Outcome::Silent))), None).0,
            Broken::Failed("why".to_owned())
        );
        assert_eq!(
            came(planted, None, Some(failed(Some(Outcome::Otherwise)))).0,
            Broken::Unmended("it does not hold again: why".to_owned())
        );
        assert_eq!(
            came(Err("no outcome".to_owned()), None, None).0,
            Broken::Unmended("no outcome".to_owned())
        );
    }

    /// Regression: the bound flagship run of 2026-12-23 (flagshipfinish's
    /// report, "The short name"): the name's breaker plants another answer,
    /// and the prober's first question after the DHCP flood claim got no
    /// answer at all -- `;; communications error ... timed out` -- which
    /// passed as the breaker working. Technique: the run's own lines.
    /// Oracle: the silence is a failure for another reason; NXDOMAIN, the
    /// planted answer, is the one that shows the breaker.
    #[test]
    fn the_short_name_that_went_unanswered_is_no_proof_of_its_breaker() {
        let planted = report::broke(
            "TESTD broke networks:answers/lan/desk otherwise",
            "networks:answers/lan/desk",
        );
        assert_eq!(
            planted,
            Some(Broke::To {
                outcome: Outcome::Otherwise,
                another: false
            })
        );
        let silence = probed("failed", Some("silent")).replace(
            "[networks.names:7]",
            "[networks.names:7]\tthe resolver at 192.168.30.1 did not answer from lan: ;; \
             communications error to 192.168.30.1#53: timed out",
        );
        let Broken::Unproven(why) = judged(Outcome::Otherwise, seen(&silence, Speaker::Prober))
        else {
            panic!("the silence is no proof: {silence}");
        };
        assert!(
            why.starts_with("failed, but not for this fault: no answer where its fault makes another answer: the resolver at 192.168.30.1 did not answer"),
            "{why}"
        );
        let answered_otherwise = probed("failed", Some("otherwise")).replace(
            "[networks.names:7]",
            "[networks.names:7]\tdesk is answered with NXDOMAIN and no address at 192.168.30.1 \
             from lan, not 192.168.30.5",
        );
        assert!(matches!(
            judged(Outcome::Otherwise, seen(&answered_otherwise, Speaker::Prober)),
            Broken::Failed(why) if why.starts_with("desk is answered with NXDOMAIN")
        ));
    }

    /// Technique: partition of the prober's lines -- held, failed with each
    /// outcome, failed with none said, not asked, and a line that is no
    /// answer. Oracle: docs/boot/testd.md's answer line, its `outcome=`.
    #[test]
    fn what_the_prober_saw_is_read_from_its_line() {
        assert_eq!(seen(&probed("ok", None), Speaker::Prober), None);
        for outcome in Outcome::ALL {
            let line = probed("failed", Some(outcome.word()))
                .replace("[networks.names:7]", "[networks.names:7]\twhy");
            assert_eq!(
                seen(&line, Speaker::Prober),
                Some(Seen {
                    outcome: Some(outcome),
                    why: "why".to_owned(),
                    taken: None,
                })
            );
        }
        assert_eq!(
            seen(&probed("failed", None), Speaker::Prober),
            Some(Seen {
                outcome: None,
                why: String::new(),
                taken: None,
            })
        );
        assert_eq!(
            seen("TESTD probed unbuilt a:b [a:1]\tnot yet", Speaker::Prober),
            Some(Seen {
                outcome: None,
                why: "not yet".to_owned(),
                taken: None,
            })
        );
        assert_eq!(
            seen("TESTD probing", Speaker::Prober),
            Some(Seen {
                outcome: None,
                why: "it said \"TESTD probing\"".to_owned(),
                taken: None,
            })
        );
    }

    /// Verifies: STD-SEC-38 (a VM test with any refusal of any enforcer fails,
    /// the breaking run's included). Technique: partition -- the daemon's
    /// last answer held, failed, or not asked. Oracle: testd's answer lines
    /// (docs/boot/testd.md).
    #[test]
    fn a_refusal_while_the_claims_were_broken_fails_the_breaking_run() {
        let refused = "TESTD failed hardening:nothing_refused [hardening:-]\trefused \
                       1 time(s) in this boot:\n";
        let said = atomos_error::said(none_refused(refused, "gw").expect_err("refused").as_ref());
        assert!(
            said.starts_with("the refusals on gw did not hold to none once its claims were broken")
                && said.ends_with("refused 1 time(s) in this boot:"),
            "{said}"
        );
        for held in ["TESTD ok hardening:nothing_refused [hardening:-]\n", ""] {
            assert!(none_refused(held, "gw").is_ok(), "{held}");
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A version on trial offline (the brief trialoffline; decision 0078 as
//! amended 2026-12-26, REQ-UPDATE-230): marked good without waiting for
//! the clock, kept through three short starts, and on a desktop, whose
//! person's search feed serves or ends well whichever of its session and
//! the boot's check comes first. The machine is [`super`]'s saved one,
//! built on trial and started as [`super::started_offline`] starts it.

use std::time::Instant;

use atomos_testkit::qemu::{plain, workspace};
use atomos_testkit::timeout::Timeout;

use super::{
    A_DESKTOP, A_SHORT_START, MARKED_GOOD, NOT_COMPLETE, SAVED_CONFIGURATION, assessed,
    built_on_trial, kept_and_raised, marked_good_without_waiting_for_the_clock, started_offline,
};
use crate::acceptance::booted::tail;
use crate::acceptance::pooled::as_root;
use crate::acceptance::vm::changed_in_its_project;

#[test]
fn a_version_on_trial_offline_is_marked_good_without_waiting_for_the_clock_and_raises_its_minimum_later()
 {
    // Requirement: the brief trialoffline, and decision 0078 as amended
    // 2026-12-26 (REQ-UPDATE-230) -- a version on trial proves itself
    // without a clock: the check of the minimum, which needs the clock for
    // a version of an earlier day than the minimum alone, gives its verdict
    // at once for one of the minimum's day or later, calling no wait for
    // the clock, and the version is marked good while nothing has set the
    // clock; the minimum is not raised without the clock, and is raised to
    // the version's day at the next start, whose clock is set. Before the
    // amendment the check waited up to two minutes for the clock at every
    // start. Technique: state transition over two starts of one machine that
    // takes updates, its version laid on trial as the writer leaves one it
    // wrote, the version before beside it: the first a bench, the
    // hypervisor's clock hidden, the cable of its card to its time servers
    // pulled -- offline -- the second a virtual machine whose clock the
    // hypervisor's sets. Oracles: the console (no wait for the clock said
    // while the check ran), `systemd-bless-boot`'s status, the kernel's word
    // on the clock (`atomos-time wait 0`), the TPM's counter as the
    // minimum's units last read it, the entry systemd-boot started
    // (`LoaderEntrySelected`) and the UKIs' names on the ESP. How long the
    // boot took is printed, never judged (CONTRIBUTING.md §5d rule 45); the
    // measurement of three short starts is the ignored test below.
    let workspace = workspace();
    let at = workspace.directory("machine");
    let configuration = changed_in_its_project(&at, SAVED_CONFIGURATION, |fixture| fixture);
    let version = built_on_trial(&at, &configuration, (false, true));
    let before = crate::acceptance::slots::days_before(&version, 2);
    let root = at.join("keys/ssh-root");
    let (mut machine, port) = started_offline(&at, 0, (true, false));
    let said = plain(&machine.waiting_for(
        &format!("{MARKED_GOOD}, or {NOT_COMPLETE}"),
        Timeout::Boot,
        assessed,
    ));
    marked_good_without_waiting_for_the_clock(
        &said,
        (&machine, port, &root),
        ("the start offline", &before),
    );
    machine
        .power_off(Timeout::Boot)
        .unwrap_or_else(|unstopped| panic!("{unstopped:?}\n{}", tail(&said)));
    kept_and_raised(&at, (&version, &before), 1, "a start offline");
}

#[test]
#[ignore = "a measurement: run it with --ignored when a version's trial offline is in question (decision 0078, amended 2026-12-26)"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_version_on_trial_offline_is_kept_through_three_short_starts() {
    // Requirement: the brief trialoffline -- a person whose laptop starts
    // offline three times, and stops it a minute after switching it on each
    // time, keeps the version on trial: the fourth start is the version's,
    // not the version before's. A measurement, run by hand on a quiet
    // machine (CONTRIBUTING.md §5d rules 33 and 45): whether a version is
    // marked good within a minute is how fast the machine boots, which a
    // shared machine's load decides; recorded in decision 0078's amendment
    // of 2026-12-26, before and after. Technique: state transition over
    // four starts of one machine that takes updates, its version laid on
    // trial as the writer leaves one it wrote, the version before beside
    // it: the first three a bench, the hypervisor's clock hidden, its cable
    // pulled -- offline -- each stopped by its power button a minute after
    // it was switched on, or once the version is marked good, after which
    // the rest of the minute counts nothing (a start whose entry is no
    // longer counted marks nothing, and runs its minute); nobody logs in
    // until the fourth, a virtual machine whose clock the hypervisor's sets.
    // Oracles: whether each start said the version marked good within its
    // minute (printed), the entry systemd-boot started at the fourth
    // (`LoaderEntrySelected`), and the UKIs' names on the ESP.
    let workspace = workspace();
    let at = workspace.directory("machine");
    let configuration = changed_in_its_project(&at, SAVED_CONFIGURATION, |fixture| fixture);
    let version = built_on_trial(&at, &configuration, (false, true));
    let before = crate::acceptance::slots::days_before(&version, 2);
    for start in 0..3 {
        let (mut machine, _) = started_offline(&at, start, (true, false));
        let switched_on = Instant::now();
        let marked = machine
            .try_waiting_for(A_SHORT_START, |said| plain(said).contains(MARKED_GOOD))
            .is_ok();
        eprintln!(
            "start {} offline, stopped {:?} after it was switched on: marked good at this start \
             {marked}",
            start + 1,
            switched_on.elapsed()
        );
        machine
            .power_off(Timeout::Boot)
            .expect("the machine shut down");
    }
    kept_and_raised(
        &at,
        (&version, &before),
        3,
        "three starts of a minute offline",
    );
}

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_desktop_on_trial_offline_is_marked_good_without_waiting_for_the_clock() {
    // Requirement: the brief trialoffline, item 3, and decision 0078 as
    // amended 2026-12-26 (REQ-UPDATE-230) -- on a desktop, whose default
    // target is `graphical.target`, which `systemd-boot-check-no-failures`
    // waits for as for `multi-user.target`, the check of the minimum calls
    // no wait for a clock the version's trial does not need, and offline
    // the version is marked good while nothing has set the clock.
    // Technique: a scenario, the machine of the test above made a desktop
    // for a person, with the desktop's memory, processors, screen and sound
    // card, started once as a bench with its cable pulled. Oracles: the
    // console -- `graphical.target` reached, the check of the minimum ended
    // with no wait for the clock said while it ran, the boot assessed --
    // `systemd-bless-boot`'s status, the kernel's word on the clock, and
    // the TPM's counter as the minimum's units read it; how long the boot
    // took printed, never judged (CONTRIBUTING.md §5d rule 45).
    let workspace = workspace();
    let at = workspace.directory("machine");
    let configuration = changed_in_its_project(&at, SAVED_CONFIGURATION, |fixture| {
        format!("{fixture}\n{A_DESKTOP}")
    });
    let version = built_on_trial(&at, &configuration, (true, false));
    let installed = crate::acceptance::slots::days_before(&version, 2);
    let root = at.join("keys/ssh-root");
    let (machine, port) = started_offline(&at, 0, (true, true));
    let said = plain(&machine.waiting_for(
        &format!("{MARKED_GOOD}, or {NOT_COMPLETE}"),
        Timeout::Boot,
        assessed,
    ));
    assert!(
        said.contains("Reached target graphical.target"),
        "the desktop's boot never reached graphical.target:\n{}",
        tail(&said)
    );
    // The person's session, what it asked the search feed, and the check
    // of the boot, in the console's order: a session begun before the
    // check holds the check to every instance its connections started
    // (CONTRIBUTING §6, a peer's fault never fails the instance of its
    // connection).
    let order: Vec<&str> = said
        .lines()
        .filter(|line| {
            [
                "user@",
                "session-",
                "atomos-search-feed",
                "systemd-boot-check-no-failures",
                "boot-complete.target",
            ]
            .iter()
            .any(|word| line.contains(word))
        })
        .collect();
    eprintln!(
        "the desktop's start offline, its person's session and the check of its boot, as the \
         console said them:\n{}",
        order.join("\n")
    );
    // Whichever came first, the session or the check: no instance of the
    // feed failed, and each the console says was started -- once the
    // version is marked good, the person's session's first among them --
    // serves its connection still or ended successfully, as the machine
    // says ([`fed`]).
    let failed: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("atomos-search-feed@") && line.contains("Failed with result"))
        .collect();
    assert!(
        failed.is_empty(),
        "an instance of the search feed failed, which a peer's fault never does: {failed:?}\n{}",
        order.join("\n")
    );
    marked_good_without_waiting_for_the_clock(
        &said,
        (&machine, port, &root),
        ("the desktop's start offline", &installed),
    );
    // The person's search service, started with her graphical session,
    // asks the feed for the changes of her home: its instance may start
    // after the marking, and is waited for, so that every start judges one.
    let since = plain(&machine.waiting_for(
        "an instance of the search feed started for the person's session",
        Timeout::Answer,
        |said| !the_feed_s_instances(&plain(said)).is_empty(),
    ));
    let instances = the_feed_s_instances(&since);
    let asked = as_root(port, &root, &the_feed_asked(&instances));
    let judged: Vec<Result<Fed, String>> = asked.lines().map(fed).collect();
    let unended: Vec<&String> = judged.iter().filter_map(|fed| fed.as_ref().err()).collect();
    let serving = judged
        .iter()
        .filter(|fed| matches!(fed, Ok(Fed::Serving)))
        .count();
    let ended = judged
        .iter()
        .filter(|fed| matches!(fed, Ok(Fed::Ended)))
        .count();
    eprintln!(
        "the feed's instances the console said started by the person's session's first: {}, \
         after the marking {serving} serving and {ended} ended successfully:\n{asked}",
        instances.len()
    );
    assert_eq!(
        judged.len(),
        instances.len(),
        "the machine said of {} of the feed's {} instances:\n{asked}",
        judged.len(),
        instances.len()
    );
    assert!(
        unended.is_empty(),
        "an instance of the search feed neither serves nor ended successfully, which a peer's \
         fault never leaves it: {unended:?}\n{}",
        order.join("\n")
    );
}

/// What systemd says as it starts a unit, on the console.
const STARTED: &str = "systemd[1]: Started ";

/// The instances of the search feed the console in `said` says systemd
/// started, each once.
fn the_feed_s_instances(said: &str) -> Vec<&str> {
    let mut instances: Vec<&str> = said
        .lines()
        .filter_map(|line| {
            let at = line.find(&format!("{STARTED}atomos-search-feed@"))?;
            let rest = &line[at + STARTED.len()..];
            let end = rest.find(".service")?;
            Some(&rest[..end + ".service".len()])
        })
        .collect();
    instances.sort_unstable();
    instances.dedup();
    instances
}

/// What an instance of the search feed is, as the machine says it once the
/// version is marked good ([`fed`]).
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Fed {
    /// Still serving its connection, which the person's search service
    /// holds for the whole session -- or in its end, past what this test
    /// reads.
    Serving,
    /// Ended successfully.
    Ended,
}

/// The one ask, as root, of what each of `instances` is: a line each of
/// its name, systemd's `LoadState`, `ActiveState` and `Result`, and how
/// many times the boot's journal says it was deactivated successfully --
/// which alone tells of one already collected.
fn the_feed_asked(instances: &[&str]) -> String {
    format!(
        "for unit in {}; do echo \"$unit $(systemctl show -P LoadState $unit) \
         $(systemctl show -P ActiveState $unit) $(systemctl show -P Result $unit) \
         $(journalctl -b -q -o cat -u $unit | grep -c 'Deactivated successfully')\"; done",
        instances.join(" ")
    )
}

/// Judges one line of [`the_feed_asked`]: serving, or ended successfully
/// -- by its unit's result while loaded, by its journal once collected --,
/// or the line itself when it is neither, a failed instance's among them.
pub(super) fn fed(line: &str) -> Result<Fed, String> {
    let words: Vec<&str> = line.split_whitespace().collect();
    match words.as_slice() {
        [_, "loaded", "active" | "deactivating", "success", _] => Ok(Fed::Serving),
        [_, "loaded", "inactive", "success", _] => Ok(Fed::Ended),
        [_, "not-found", "inactive", _, deactivated]
            if deactivated.parse::<u32>().is_ok_and(|times| times > 0) =>
        {
            Ok(Fed::Ended)
        }
        _ => Err(line.to_owned()),
    }
}

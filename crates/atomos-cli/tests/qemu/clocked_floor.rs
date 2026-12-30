// SPDX-License-Identifier: Apache-2.0

//! The floor the machine vouches for (decision 0207, amended 2026-12-29
//! and 2026-12-30; roadmap M5.179), stage 3, with the TPM the machine
//! keeps across its starts (swtpm): the attack the floor is for refused
//! after a restart, and its breaker; and a synchronising process taken
//! over, which steps the clock years ahead and asks at once that the time
//! be kept, refused by the steerer's own hold.
//!
//! The attack: a machine whose clock the world's time servers set, its
//! real-time clock dead at the next start, meets servers whose keys were
//! retired -- their certificates ended after the image's date but before
//! the last time the machine itself saw. While the clock is not set, a
//! certificate that ended after the image's date counts as lapsed where a
//! second operator agrees (the owner's rule of 2026-12-22), so the holder
//! of two operators' retired keys sets the clock back to the time of their
//! choosing -- unless the clock's floor is the latest time the machine
//! vouches for, which the steerer keeps in the TPM's record
//! (`NvIndex::Vouched`) once the clock has stayed set, the quorum held,
//! an hour -- an hour the steerer holds itself, of the boot's time since
//! its last step with the kernel's mark seen at every request, a day after
//! a step more than a day ahead.
//!
//! Technique: fault injection of the world's time -- the machine of
//! [`super::SAVED_CONFIGURATION`] started once in a world [`AHEAD`] of
//! the host's, its clock set by its servers and the time vouched for kept;
//! started again with its real-time clock dead ([`super::DEAD`]) in a
//! world at the host's own time, the prober started anew, whose
//! certificates `atomos_engine::world` makes for thirty days from then:
//! ended [`AHEAD`] less thirty days before the time the machine vouched
//! for, and after the image's date. The breaker forgets the record by
//! the way decision 0207 gives root, `atomos-time vouched forget`, between
//! the two starts. Oracles: the record as root reads it, the steerer's and
//! the synchronising process's entries in the journal found by their
//! identity, the clock read against the host's, and the claims.

use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use atomos_journal::message::time::{CLOCK_FLOOR_HELD, CLOCK_STEPPED, NTS_KEYS_NOT_AGREED};
use atomos_qemu::machine::{self, Moment};
use atomos_testkit::qemu::{
    self, Machine, Said, Workspace, booted_from, card, described, enclosing, workspace,
};
use atomos_testkit::timeout::Timeout;

use super::journal::{JournalEntry, entries_read_by_root};
use super::said::{each_held, the_time_service_s};
use super::{
    DEAD, SAVED_CONFIGURATION, THE_PROBER_S_CARD, UNITS, a_second_s_pause, as_the_clock_starts,
    beside_the_world, handed_to_its_prober, paused_through, reads_the_time, saved_machine,
    saved_started, started_as_the_world, stepped_once, the_world_s,
};
use crate::acceptance::booted::{reported, tail};
use crate::acceptance::building::{
    built_answering, enrolled_firmware, signing_keys, started_from, wire,
};
use crate::acceptance::pooled::as_root;
use crate::acceptance::vaulted::{PASSPHRASE, admitted};
use crate::acceptance::vm::{changed_in_its_project, root_logs_in};

/// How far the world of the first start is ahead of the host's: past the
/// end of the certificates the second start's world makes for thirty days
/// from the host's time, by fifteen days -- so that the time the machine
/// vouched for lies after their end, and their end after the image's date.
const AHEAD: Duration = Duration::from_hours(45 * 24);

/// The machine's servers, of two operators: each one's retired key.
const SERVERS: [&str; 2] = ["ptbtime1.ptb.de", "sth1.nts.netnod.se"];

/// The steerer's program, as root runs its roles.
const THE_TIME_SERVICE: &str = "/usr/lib/atomos/atomos-time";

/// How long the clock stays synchronised without a break before the
/// synchronising process asks the steerer to keep the time, and the
/// steerer's own hold since its last step (decision 0207:
/// `atomos_time::vouched::HELD`): the first start waits through it once
/// its clock is set.
const HELD: Duration = Duration::from_hours(1);

/// How long the first start is given for the steerer to keep the time
/// once the hour [`HELD`] passed: the synchronising process asks at the
/// end of its next round, and the steerer writes the TPM's record within
/// [`atomos_time::steered`]'s ten seconds -- as a machine that booted
/// answers: a boot's.
const VOUCHED_WITHIN: Timeout = Timeout::Boot;

/// The first start's wait through the hour [`HELD`], less the
/// [`VOUCHED_WITHIN`] it is polled for at its end: the clock was found
/// synchronised before it began, so that the hour ends within it.
fn through_the_hour_held() {
    paused_through(HELD.saturating_sub(VOUCHED_WITHIN.duration()));
}

/// The latest time the machine vouches for, as root reads the TPM's record
/// on the machine behind `port`: its seconds since 1970, or `None` where
/// it holds none.
fn the_time_vouched_for(port: u16, root: &Path) -> Option<u64> {
    let read = as_root(port, root, &format!("{THE_TIME_SERVICE} vouched"));
    match read.trim() {
        "none" => None,
        count => Some(
            count
                .parse()
                .unwrap_or_else(|_| panic!("no time vouched for in {read:?}")),
        ),
    }
}

/// The machine built in `at`, started once on the prober's wire in
/// `prober_at` with its clock at the world's time, [`AHEAD`] of the host's,
/// until its servers set the clock and the steerer kept the time in the
/// TPM; then, where `forgotten`, the record forgotten by root; the time
/// service stopped and the machine powered off: the time vouched for, in
/// seconds since 1970, as root read it back.
fn vouched_and_left(at: &Path, prober_at: &Path, forgotten: bool) -> u64 {
    let first = the_world_s(AHEAD);
    let (mut machine, port, root, said) = saved_started(
        (at, prober_at, at),
        &as_the_clock_starts(SystemTime::now() + AHEAD),
    );
    each_held(&said, &["time:kept", "time:synchronised"]);
    // Kept by the steerer once the clock stayed synchronised an hour: a
    // time between the first start and now, in the world's time.
    through_the_hour_held();
    let kept_by = Instant::now() + 2 * VOUCHED_WITHIN.duration();
    let vouched = loop {
        let read = the_time_vouched_for(port, &root);
        let now = the_world_s(AHEAD);
        if let Some(vouched) = read.filter(|&vouched| {
            let at = i128::from(vouched) * 1_000_000_000;
            (first - 1_000_000_000..=now).contains(&at)
        }) {
            break vouched;
        }
        assert!(
            Instant::now() < kept_by,
            "the steerer kept no time of this start within {:?} of the clock set: {read:?}\n{}",
            HELD + VOUCHED_WITHIN.duration(),
            as_root(
                port,
                &root,
                &format!("journalctl --boot --no-pager --output=short-monotonic {UNITS}")
            )
        );
        // No event reaches the host when the steerer writes the TPM's
        // record inside the machine: it is read over ssh every second
        // until it holds a time of this start, within twice VOUCHED_WITHIN
        // of the wait's end.
        a_second_s_pause();
    };
    // Stopped first, its socket with it so that no ask starts it again, so
    // that nothing asks the steerer to keep a time once the record is read
    // back.
    as_root(
        port,
        &root,
        "systemctl stop atomos-time.socket atomos-time.service",
    );
    if forgotten {
        as_root(port, &root, &format!("{THE_TIME_SERVICE} vouched forget"));
        assert_eq!(
            the_time_vouched_for(port, &root),
            Some(0),
            "the record, forgotten"
        );
    } else {
        assert_eq!(
            the_time_vouched_for(port, &root),
            Some(vouched),
            "the record, kept"
        );
    }
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    vouched
}

/// The prober built in `prober_at` started anew in `again` as the world of
/// the machine of `configuration` at the host's own time -- its
/// certificates made for thirty days from now -- its disk, its firmware's
/// keys and its TPM those of its first start, standing on a wire of its
/// own in `again`.
fn the_world_again(prober_at: &Path, again: &Path, configuration: &Path) -> Machine {
    let prober = Machine::start(
        &enrolled_firmware(&prober_at.join("keys"), prober_at),
        again,
        &machine::Machine {
            memory: crate::acceptance::prober::MEMORY,
            disks: vec![booted_from(&started_from(prober_at))],
            cards: vec![card(THE_PROBER_S_CARD, None, wire(again, 0, true))],
            handed: handed_to_its_prober(again, configuration, Duration::ZERO),
            tpm: described(prober_at).tpm,
            directory: enclosing(&[prober_at, again]),
            ..described(again)
        },
    );
    // The wait is the proof that the prober stands on its wires again: it
    // ends on the daemon's word in its transcript, or fails the test, and
    // the console alone may say the word later.
    let _ = prober.until(&["TESTD probing"], Timeout::Boot.duration());
    prober
}

/// The attack, end to end: the machine vouches for a time in a world
/// [`AHEAD`] of the host's, the record forgotten between its starts where
/// `forgotten` -- the breaker -- and is started again with its real-time
/// clock dead among servers whose certificates ended before that time.
/// What the second start said -- its console in its words, beside its
/// daemon's transcript -- the port forwarded to its SSH, root's key,
/// the time vouched for in seconds, and the machine and its world and
/// then the workspace root's key is in, held until the test ends.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn attacked(
    forgotten: bool,
) -> (
    Said,
    u16,
    std::path::PathBuf,
    u64,
    ([Machine; 2], Workspace),
) {
    let workspace = workspace();
    let at = workspace.directory("machine");
    let configuration = changed_in_its_project(&at, SAVED_CONFIGURATION, |fixture| fixture);
    admitted(at.as_os_str());
    signing_keys(&at.join("keys"));
    built_answering(
        &at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let prober_at = workspace.directory("prober");
    let prober = started_as_the_world(&prober_at, &configuration, AHEAD);
    let vouched = vouched_and_left(&at, &prober_at, forgotten);
    drop(prober);

    let world_again = workspace.directory("prober-again");
    let prober = the_world_again(&prober_at, &world_again, &configuration);
    let again = at.join("again");
    std::fs::create_dir_all(&again).expect("a directory for the second start");
    let dead: Moment = DEAD.parse().expect("a moment a clock starts at");
    // Its claims answered whether or not the clock is set: the claim that
    // it is synchronised waits for it, a scenario's time.
    let (machine, port) = saved_machine((&at, &world_again, &again), &dead);
    let said = machine
        .until(&["TESTD summary"], Timeout::Scenario.duration())
        .plain();
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    eprintln!(
        "the time service's lines on the console:\n{}",
        the_time_service_s(&said)
    );
    eprintln!(
        "the second start's time service:\n{}",
        as_root(
            port,
            &root,
            &format!(
                "journalctl --boot --no-pager --output=short-monotonic {UNITS}; \
                 {THE_TIME_SERVICE} status"
            )
        )
    );
    (said, port, root, vouched, ([machine, prober], workspace))
}

/// How far the synchronising process taken over steps the clock ahead, in
/// seconds: three years of 365 days -- far past a day, so that the
/// steerer holds the time a day, and within the steerer's bounds, the
/// image's five years (`atomos_time::steering::IMAGE_LIFETIME`) less the
/// time between the image's date and the first start's world, with close
/// to two years to spare for an image built from an older suite. Ten years
/// land past them and are refused before any hold is asked about.
const USURPED_AHEAD: u64 = 3 * 365 * 24 * 3600;

/// The steerer's one entry of the floor it holds this start, read as root
/// by `root` on the machine behind `port`: its words.
fn the_floor_said(port: u16, root: &Path) -> String {
    let held = entries_read_by_root(port, root, "--boot", &CLOCK_FLOOR_HELD);
    let [held] = &held[..] else {
        panic!("the floor said {} times, not once", held.len());
    };
    held.said().to_owned()
}

/// Verifies: REQ-TIME-269, REQ-TIME-267. Technique: fault injection.
/// Oracle: specification.
#[test]
fn a_clock_whose_battery_died_refuses_keys_retired_before_the_time_it_vouched_for() {
    // The brief clockfloor: the machine vouched for a time 45 days ahead of
    // the host's; started again with its real-time clock dead among servers
    // of two operators whose certificates ended 15 days before that time,
    // after the image's date. The steerer takes the record as its floor and
    // says so; each server's certificate is refused -- it ended before the
    // floor -- so no step is made, the clock stays raised at the floor or
    // later, and the claim that it is synchronised fails.
    let _machines = qemu::declared(beside_the_world());
    let (said, port, root, vouched, held) = attacked(false);
    let floor = the_floor_said(port, &root);
    let vouched_at = atomos_engine::moment::recorded(UNIX_EPOCH + Duration::from_secs(vouched));
    assert!(
        floor.contains(&format!(
            "lands before {vouched_at}, the latest time the machine vouches for"
        )),
        "the floor held is not the time vouched for, {vouched_at}: {floor}"
    );
    let steps = entries_read_by_root(port, &root, "--boot", &CLOCK_STEPPED);
    assert!(
        steps.is_empty(),
        "the clock was stepped by servers whose keys were retired before the time vouched for: \
         {:?}",
        steps.iter().map(JournalEntry::said).collect::<Vec<_>>()
    );
    let refused = entries_read_by_root(port, &root, "--boot", &NTS_KEYS_NOT_AGREED);
    for server in SERVERS {
        assert!(
            refused.iter().any(|entry| entry
                .said()
                .contains(&format!("no keys agreed with {server}"))),
            "{server}'s retired key was not refused: {:?}",
            refused.iter().map(JournalEntry::said).collect::<Vec<_>>()
        );
    }
    // And the clock never fell back below it -- which the time saved at
    // the first start's end would hold on its own; the floor's entry and
    // the keys refused above are what tell this run from the breaker's.
    let read = as_root(port, &root, "date +%s");
    let now: u64 = read
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("no time in {read:?}"));
    assert!(
        now >= vouched,
        "the clock reads {now}, before the time vouched for, {vouched}"
    );
    assert!(
        reported(&said)
            .iter()
            .any(|line| line.starts_with("TESTD failed time:synchronised ")),
        "the clock was taken as synchronised:\n{}",
        tail(&said)
    );
    drop(held);
}

/// Verifies: REQ-TIME-268. Technique: fault injection, the breaker of
/// the test above. Oracle: specification.
#[test]
fn a_clock_whose_vouched_time_root_forgot_is_set_back_by_keys_retired_after_the_image() {
    // The same attack, the record forgotten by root between the two starts
    // -- the way decision 0207 gives to lower a time ahead by an operator's
    // fault. The floor is the image's date again: each retired key counts
    // as lapsed beside the other operator's, and the clock is stepped back
    // once, to the host's time, 45 days before the time once vouched for.
    // So the test above fails without the record, and root can lower it.
    let _machines = qemu::declared(beside_the_world());
    let (said, port, root, vouched, held) = attacked(true);
    let floor = the_floor_said(port, &root);
    assert!(
        floor.ends_with(", the image's date"),
        "the floor held is not the image's date: {floor}"
    );
    let journal = as_root(
        port,
        &root,
        &format!("journalctl --boot --no-pager --output=short-monotonic {UNITS}"),
    );
    let (step, _) = stepped_once(
        &entries_read_by_root(port, &root, "--boot", &CLOCK_STEPPED),
        &journal,
    );
    let back = -i128::try_from(
        AHEAD
            .checked_sub(Duration::from_hours(24))
            .expect("more than a day ahead")
            .as_nanos(),
    )
    .expect("it fits");
    assert!(
        step < back,
        "a step of {step} ns, not back past the time vouched for, {vouched}:\n{journal}"
    );
    reads_the_time(port, &root, Duration::ZERO);
    each_held(&said, &["time:kept", "time:synchronised"]);
    drop(held);
}

/// Verifies: REQ-TIME-271. Technique: fault injection -- the synchronising
/// process taken over. Oracle: specification.
#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_synchroniser_taken_over_that_steps_years_ahead_and_asks_at_once_is_refused() {
    // The hole of the security review of 2026-12-30: the hour held was
    // the synchronising process's word, and that process speaks with the
    // network. Here its own process is stopped on the second start -- the
    // clock unset, its servers' keys refused below the floor -- and its
    // account asks the steerer as it would: the clock stepped three years
    // ahead, marked synchronised, and the time kept at once. The steerer
    // makes the step and the mark -- the bounds allow them -- and refuses
    // the keeping: its own hold began anew at the step, a day of it after
    // a step so far ahead. The record stays the time vouched for, and the
    // floor of the next start is the old one.
    let _machines = qemu::declared(beside_the_world());
    let (_, port, root, vouched, ([mut machine, prober], workspace)) = attacked(false);
    as_root(
        port,
        &root,
        "systemctl stop atomos-time.socket atomos-time.service",
    );
    let asked = as_root(
        port,
        &root,
        &format!(
            "timeout 60 runuser -u {} -- {} steer-ahead {USURPED_AHEAD} 2>&1; echo \"exit $?\"",
            atomos_config::schema::time::ACCOUNT,
            atomos_programs::TESTD.path,
        ),
    );
    eprintln!("the steerer asked as the synchronising process:\n{asked}");
    let lines: Vec<&str> = asked.lines().collect();
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("a step ahead: made, ")),
        "the step ahead was not made, so the hold is not what refuses: {asked}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("synchronised: made, ")),
        "the clock was not marked synchronised: {asked}"
    );
    assert!(
        lines.contains(&"the time kept: refused, code 16, error number 0"),
        "the time was not refused as unheld: {asked}"
    );
    assert_eq!(
        the_time_vouched_for(port, &root),
        Some(vouched),
        "the record, after the asking"
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    drop(machine);

    // Started again, its real-time clock dead: the floor is the time
    // vouched for at the first start, not the one three years ahead.
    let at = workspace.join("machine");
    let third = at.join("third");
    std::fs::create_dir_all(&third).expect("a directory for the third start");
    let dead: Moment = DEAD.parse().expect("a moment a clock starts at");
    let (machine, port) = saved_machine((&at, &workspace.join("prober-again"), &third), &dead);
    let said = machine
        .until(&["TESTD summary"], Timeout::Scenario.duration())
        .plain();
    eprintln!(
        "the third start's time service on the console:\n{}",
        the_time_service_s(&said)
    );
    root_logs_in(&machine, port, &root);
    assert_eq!(
        the_time_vouched_for(port, &root),
        Some(vouched),
        "the record, after a restart"
    );
    let floor = the_floor_said(port, &root);
    let vouched_at = atomos_engine::moment::recorded(UNIX_EPOCH + Duration::from_secs(vouched));
    assert!(
        floor.contains(&format!(
            "lands before {vouched_at}, the latest time the machine vouches for"
        )),
        "the floor after a restart is not the time vouched for, {vouched_at}: {floor}"
    );
    drop((machine, prober, workspace));
}

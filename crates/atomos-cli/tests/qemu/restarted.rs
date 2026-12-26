// SPDX-License-Identifier: Apache-2.0

//! A desktop's restart into a version pushed to it, stage 3 (M9.63, the
//! owner's fleet question 5): a machine with a desktop session, its person
//! logged in and a block inhibitor on shutdown held, warned of the restart
//! and restarted into the version written at the version's deadline, over
//! the inhibitor, and not before -- which a restart at once breaks, as the
//! reboot's unit did before it waited, and one whose program fails. The run
//! as built is killed once it warned: the kill restarts nothing, and the
//! unit started again by systemd warns again and restarts the machine all
//! the same (the coordinator's ruling of 2026-12-26). A program of the
//! test's holding a delay inhibitor on shutdown says whether logind's
//! `PrepareForShutdown` reached it. A fourth run's wall clock is set an
//! hour forward once it warned, past the deadline: the warning's quarter
//! of an hour is the machine's time awake, and stays. A fifth holds no
//! inhibitor: its person logged in is restarted a quarter of an hour after
//! the warning. Each boots a machine of `acceptance::slots` with a desktop
//! for `ada`, built once, its disk and its project copied for each of five
//! runs side by side.

use std::path::Path;
use std::time::Duration;

use atomos_testkit::qemu::{Machine, plain, workspace};
use atomos_testkit::timeout::Timeout;
use jiff::Timestamp;

use crate::acceptance::booted::tail;
use crate::acceptance::desktop_updated::a_desktop_updated;
use crate::acceptance::login::{HeldLogin, logged_in_as};
use crate::acceptance::slots::{
    Started, Updated, after_the_last, held_with_the_updater, starting, until_said,
};

/// How a run's machine restarts into the version written.
#[derive(Debug, Clone, Copy)]
enum Restart {
    /// As it was built: `atomos-update restart`, killed once it warned.
    AsBuilt,
    /// A breaker: at once, past every inhibitor -- a command that succeeds
    /// at once, as the reboot's unit was before it waited (M4.145).
    AtOnce,
    /// A breaker: a program that fails, as a restart's run that ends in an
    /// error does.
    Failing,
    /// As it was built, the machine's wall clock set an hour forward, past
    /// the deadline, once it warned.
    Stepped,
    /// As it was built, its person logged in and no block inhibitor held:
    /// a quarter of an hour after the warning.
    Unheld,
}

/// The restart's unit.
const UNIT: &str = "atomos-update-reboot.service";

/// The drop-in a breaker puts the restart's unit's command in place by.
const BROKEN: &str = "/run/systemd/system/atomos-update-reboot.service.d/atomos-broken.conf";

impl Restart {
    /// The command a breaker's restart runs in place of the program's.
    fn command(self) -> Option<&'static str> {
        match self {
            Self::AsBuilt | Self::Stepped | Self::Unheld => None,
            Self::AtOnce => Some("/usr/bin/true"),
            Self::Failing => Some("/usr/bin/false"),
        }
    }
}

/// The unit of the test's own that holds a block inhibitor on shutdown for
/// `ada`, as her work would take it, and says [`HELD`] on the console once
/// it holds it: polkit grants a block inhibitor on shutdown to a person's
/// local session alone, and hers is a remote one; the restart honours a
/// block inhibitor whoever holds it.
const HOLDING: &str = "systemd-run --quiet --unit=atomos-held-for-ada \
                       --description='her work, held' \
                       --property=StandardOutput=journal+console /usr/bin/systemd-inhibit \
                       --what=shutdown --mode=block --who=ada --why='her work' /usr/bin/sh -c \
                       'echo the test holds a block inhibitor; exec /usr/bin/sleep infinity'";

/// What [`HOLDING`] says once its inhibitor is held: `systemd-inhibit` runs
/// its command once logind gave it the inhibitor. Its unit is described
/// otherwise, so that systemd's line of its start, on the console as well,
/// says nothing of it.
const HELD: &str = "the test holds a block inhibitor";

/// The unit of the test's own that holds a delay inhibitor on shutdown,
/// says [`TOLD_HOLDS`] once it does, and says on the console each signal
/// logind sends before a shutdown: what a program that asks to be told of
/// one hears.
const TOLD: &str = "systemd-run --quiet --unit=atomos-told-of-shutdown \
                    --description='told of a shutdown' \
                    --property=StandardOutput=journal+console /usr/bin/systemd-inhibit \
                    --what=shutdown --mode=delay --who=ada --why='told of a shutdown' \
                    /usr/bin/sh -c \"echo the test holds a delay inhibitor; exec /usr/bin/busctl \
                    monitor --match=\\\"type='signal',member='PrepareForShutdown'\\\"\"";

/// What [`TOLD`] says once its inhibitor is held.
const TOLD_HOLDS: &str = "the test holds a delay inhibitor";

/// What the told unit says where logind told it of the shutdown.
const PREPARING: &str = "Member=PrepareForShutdown";

/// The claims' grain: the warning and the restart are seen by the host as
/// the serial line says them, so a quarter of an hour seen is held to
/// within five seconds either way.
const GRAIN: jiff::SignedDuration = jiff::SignedDuration::from_secs(5);

/// What a run of a push saw.
struct Pushed {
    /// What the machine said, until the version after started and
    /// reported, or until it was waited for no longer.
    said: String,
    /// The deadline of the version written, as the manifest `atomos
    /// publish` signed says it.
    deadline: Timestamp,
    /// When the machine said, by the host's clock, that it restarts after
    /// the version was written: none where it did not.
    restarted: Option<Timestamp>,
    /// The restart's unit's journal, read before the deadline was waited
    /// for no longer, where the machine did not restart; where it did, as
    /// it was read once the kill was made.
    journal: String,
    /// Whether the publication ended well, and what it said: of the run as
    /// built alone.
    publication: Option<(bool, String)>,
    /// When the host saw the machine warn, where the run waited for it.
    warned: Option<Timestamp>,
}

/// What a machine says once the version pushed to it is written.
fn written_into(version: &str) -> String {
    format!("{version}, pushed and signed by tester, is written into")
}

/// What Linux says as the machine restarts.
const RESTARTING: &str = "reboot: Restarting system";

/// The deadline of the manifest `atomos publish` signed and pushed for the
/// machine whose project is `update`'s.
fn deadline_published(update: &Updated) -> Timestamp {
    let signed = atomos_update::manifest::read(
        &std::fs::read(update.second.join("keys/published/manifest")).expect("the manifest pushed"),
    )
    .expect("it reads");
    match signed.manifest.purpose {
        atomos_update::manifest::Purpose::Update(deadline) => deadline.at,
        atomos_update::manifest::Purpose::Proof => panic!("a proof pushed as an update"),
    }
}

/// What `script` says, run by `user` through `ssh` with `key`; the test
/// fails where it fails.
fn said_as(user: &str, (ssh, key): (u16, &Path), script: &str) -> String {
    let (ran, said) = logged_in_as(user, ssh, key, script);
    assert!(ran, "{user}: {script}:\n{said}");
    said
}

/// `machine`, reached over SSH on `ssh`, readied for a push restarting as
/// `restart` says: `ada` logged in with `key` -- a person's session, of the
/// class `user` -- held open, which the login answers; a block inhibitor on
/// shutdown held for her ([`HOLDING`]) but where none is to be; the
/// program told of shutdowns ([`TOLD`]) holding its delay inhibitor; and a
/// breaker's command put in place, as root with `root`.
fn readied(
    machine: &Machine,
    (ssh, key, root): (u16, &Path, &Path),
    restart: Restart,
) -> HeldLogin {
    // SSH serving and logins let in, as systemd says them on the console:
    // her login then is let in at once.
    let _ = machine.until(
        &[
            "Started ssh.service",
            "Finished systemd-user-sessions.service",
        ],
        Timeout::Boot.duration(),
    );
    let person = HeldLogin::opened("ada", ssh, key);
    // Her session is logind's once her login said its scope: pam_systemd
    // made it before the login's command ran.
    let state = said_as(
        "root",
        (ssh, root),
        "loginctl show-user ada -p State --value",
    );
    assert!(
        matches!(state.trim(), "online" | "active"),
        "ada is {state:?}"
    );
    if !matches!(restart, Restart::Unheld) {
        said_as("root", (ssh, root), HOLDING);
        until_said(machine, HELD, Timeout::Answer.duration());
    }
    said_as("root", (ssh, root), TOLD);
    until_said(machine, TOLD_HOLDS, Timeout::Answer.duration());
    if let Some(command) = restart.command() {
        let directory = BROKEN
            .rsplit_once('/')
            .map_or(BROKEN, |(directory, _)| directory);
        said_as(
            "root",
            (ssh, root),
            &format!(
                "mkdir -p {directory} && printf '[Service]\\nExecStart=\\nExecStart={command}\\n' \
                 > {BROKEN} && systemctl daemon-reload"
            ),
        );
    }
    person
}

/// What the machine says as it warns of a restart into a version whose
/// deadline is `deadline`.
fn warning(deadline: Timestamp) -> String {
    format!("unless an inhibitor postpones it, until its deadline {deadline}")
}

/// When the host saw `machine` warn of the restart into the version whose
/// write it said, `wrote`, and whose deadline is `deadline`: a quarter of
/// an hour before the deadline, as an inhibitor held it until then -- or,
/// held by none, as the version is written.
fn warned_of(machine: &Machine, wrote: &str, deadline: Timestamp) -> Timestamp {
    let warning = warning(deadline);
    let patience = Duration::try_from(deadline.duration_since(Timestamp::now()))
        .unwrap_or(Duration::ZERO)
        + Timeout::Answer.duration();
    let _ = machine.waiting_for(&format!("{warning:?} after {wrote:?}"), patience, |said| {
        let said = plain(said);
        said.find(wrote)
            .is_some_and(|at| said[at..].contains(&warning))
    });
    Timestamp::now()
}

/// The push of `update`'s version, in a run of its own named `name` in
/// `at`, to its machine restarting as `restart` says: started on the
/// host's clock, `ada` logged in over SSH -- a person's session, of the
/// class `user` -- and a block inhibitor on shutdown held for her before
/// the version is published, the publication's deadline read from what it
/// signed. Waited for until the machine restarts, or until the later of the
/// deadline and the warning's quarter of an hour after the write, and a
/// boot's time more; then until the version after reports.
fn pushed_while_held(at: &Path, update: &Updated, (name, restart): (&str, Restart)) -> Pushed {
    let run = at.join(name);
    let update = update.for_a_run_in(&run);
    let (Started { machine, port }, ssh) = update.started_reachable(at, &run);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let (key, root) = (at.join("key"), at.join("first/keys/ssh-root"));
    let person = readied(&machine, (ssh, &key, &root), restart);
    let publishing = update.publishing(port);
    let wrote = written_into(&update.after);
    until_said(&machine, &wrote, Timeout::Scenario.duration());
    let deadline = deadline_published(&update);
    let mut killed = String::new();
    let warned = matches!(
        restart,
        Restart::AsBuilt | Restart::Stepped | Restart::Unheld
    )
    .then(|| warned_of(&machine, &wrote, deadline));
    if matches!(restart, Restart::Stepped) {
        // Its wall clock set an hour forward, past the deadline, as an
        // administrator may set it: the warning's quarter of an hour is the
        // machine's time awake, and stays.
        let set = Timestamp::now() + jiff::SignedDuration::from_hours(1);
        said_as(
            "root",
            (ssh, &root),
            &format!("date --utc --set=@{}", set.as_second()),
        );
    }
    if matches!(restart, Restart::AsBuilt) {
        // Killed once it warned: a kill is no success, and restarts
        // nothing; systemd starts the unit again a minute later, which
        // warns anew -- its second warning after the write.
        said_as(
            "root",
            (ssh, &root),
            &format!("systemctl kill --signal=SIGKILL {UNIT}"),
        );
        let again = warning(deadline);
        let _ = machine.waiting_for(
            &format!("{again:?} a second time after {wrote:?}"),
            Timeout::Start.duration() + Timeout::Answer.duration(),
            |said| {
                let said = plain(said);
                said.find(&wrote)
                    .is_some_and(|at| said[at..].matches(&again).count() > 1)
            },
        );
        killed = said_as(
            "root",
            (ssh, &root),
            &format!("journalctl -b -q --no-pager -u {UNIT}"),
        );
    }
    let wrote_at = Timestamp::now();
    // The latest the restart is due -- a quarter of an hour after a warning
    // given now, the kill's restart a minute later -- and a boot's time
    // more for the machine to stop.
    let latest = deadline
        .max(wrote_at + atomos_update::restart::WARNING + jiff::SignedDuration::from_mins(1));
    let patience = Duration::try_from(latest.duration_since(Timestamp::now()))
        .unwrap_or(Duration::ZERO)
        + Timeout::Boot.duration();
    let restarts = |said: &str| {
        said.find(&wrote)
            .is_some_and(|at| said[at..].contains(RESTARTING))
    };
    // Whatever was said by then where no restart comes, which the runs
    // that must not restart assert.
    let said = plain(
        &machine
            .try_waiting_for(patience, |said| restarts(&plain(said)))
            .unwrap_or_else(|unheard| unheard.said),
    );
    let restarted = restarts(&said).then(Timestamp::now);
    let (said, journal) = if restarted.is_some() {
        let ended = starting(&update.after);
        let said = plain(&machine.waiting_for(
            &format!("TESTD summary after the last {ended:?}"),
            Timeout::Boot.duration() * 2,
            |said| after_the_last(&plain(said), &ended).contains("TESTD summary"),
        ));
        (said, killed)
    } else {
        let journal = said_as(
            "root",
            (ssh, &root),
            &format!("journalctl -b -q --no-pager -u {UNIT}"),
        );
        (said, journal)
    };
    drop(person);
    // The publication's end, of the run as built that restarted: one that
    // did not waits for its patience, an hour.
    let publication = (matches!(restart, Restart::AsBuilt) && restarted.is_some())
        .then(|| publishing.ended(Timeout::Scenario));
    Pushed {
        said,
        deadline,
        restarted,
        journal,
        publication,
        warned,
    }
}

/// The claim, read in what a machine `said` and when it was seen to
/// restart, `restarted`: it restarted into `after` at its `deadline` and
/// not before -- seen to restart then by the host's clock, warned of it
/// first, saying the deadline had come by its own clock and every
/// inhibitor overridden, and starting `after` then. The moment it says it
/// restarted at, or why not.
fn restarted_at_its_deadline(
    said: &str,
    after: &str,
    deadline: Timestamp,
    restarted: Option<Timestamp>,
) -> Result<Timestamp, String> {
    let Some(restarted) = restarted else {
        return Err(format!(
            "it did not restart into {after}, written, by its deadline {deadline}"
        ));
    };
    if restarted < deadline {
        return Err(format!(
            "it restarted at {restarted}, before its deadline {deadline}"
        ));
    }
    let overridden = format!(
        ", the deadline {deadline} of the version written has come: this machine restarts into \
         it, every inhibitor overridden"
    );
    let line = said
        .find(&overridden)
        .ok_or_else(|| format!("it never said its deadline came: {overridden:?}"))?;
    let at = said[..line]
        .rsplit_once("at ")
        .map(|(_, moment)| moment)
        .ok_or_else(|| "its restart says no moment".to_owned())?;
    let at: Timestamp = at
        .parse()
        .map_err(|_| format!("its restart's moment {at:?} does not read"))?;
    if at < deadline {
        return Err(format!(
            "it said it restarts at {at}, before its deadline {deadline}"
        ));
    }
    let warned = format!("unless an inhibitor postpones it, until its deadline {deadline}");
    if !said[..line].contains(&warned) {
        return Err(format!("it was never warned of: {warned:?}"));
    }
    if !said[line..].contains(&starting(after)) {
        return Err(format!("{after} never started after it restarted"));
    }
    Ok(at)
}

/// The run whose clock was set an hour forward once it warned
/// ([`Restart::Stepped`]): restarted a quarter of an hour later by the
/// host's clock all the same, past the deadline by its own, over every
/// inhibitor.
fn kept_its_quarter_awake(stepped: &Pushed) {
    let (warned, restarted) = (
        stepped.warned.expect("it warned"),
        stepped.restarted.unwrap_or_else(|| {
            panic!(
                "the stepped machine never restarted:\n{}\n{}",
                stepped.journal,
                tail(&stepped.said)
            )
        }),
    );
    assert!(
        restarted.duration_since(warned) >= atomos_update::restart::WARNING - GRAIN,
        "warned at {warned}, restarted at {restarted}:\n{}",
        tail(&stepped.said)
    );
    let overridden = format!(
        ", the deadline {} of the version written has come: this machine restarts into it, \
         every inhibitor overridden",
        stepped.deadline
    );
    assert!(
        stepped.said.contains(&overridden),
        "{overridden:?}:\n{}",
        tail(&stepped.said)
    );
}

/// The run whose person is logged in and holds no inhibitor
/// ([`Restart::Unheld`]): restarted a quarter of an hour after the warning,
/// to the claims' grain -- nothing holds it to the deadline.
fn restarted_a_quarter_after_its_warning(logged_in: &Pushed) {
    let (warned, restarted) = (
        logged_in.warned.expect("it warned"),
        logged_in.restarted.unwrap_or_else(|| {
            panic!(
                "the machine of a person logged in never restarted:\n{}\n{}",
                logged_in.journal,
                tail(&logged_in.said)
            )
        }),
    );
    let quarter = warned + atomos_update::restart::WARNING;
    assert!(
        restarted >= quarter - GRAIN && restarted <= quarter + GRAIN,
        "warned at {warned}, restarted at {restarted}, the deadline {}:\n{}",
        logged_in.deadline,
        tail(&logged_in.said)
    );
}

#[test]
fn a_desktop_s_person_holding_an_inhibitor_is_restarted_at_the_deadline_and_not_before() {
    // M9.63, the owner's fleet question 5: a machine with a desktop whose
    // person holds a block inhibitor on shutdown is warned, and restarted
    // into the version written at the version's deadline -- its
    // publication's moment and the project's `restart_within`, 20 minutes
    // -- over the inhibitor, and not before. Technique: state transition on
    // the host's clock -- written, held, warned, restarted at the deadline
    // -- with two breakers, each a drop-in that puts a command in place of
    // the restart's program: one that succeeds at once, as the reboot's
    // unit did before it waited, and one that fails. The run as built is
    // killed once it warned, and restarts no sooner. Oracle: the deadline
    // the manifest `atomos publish` signed says, against the moment the
    // host sees the machine restart, the machine's own lines, and
    // systemd.unit(5) (`SuccessAction=` on a success alone; a oneshot
    // killed by a signal is no success).
    let at = workspace();
    let update = a_desktop_updated(&at);
    let runs = [
        ("held", Restart::AsBuilt),
        ("at-once", Restart::AtOnce),
        ("failing", Restart::Failing),
        ("stepped", Restart::Stepped),
        ("logged-in", Restart::Unheld),
    ];
    let (at, update) = (&at, &update);
    let [held, at_once, failing, stepped, logged_in] = std::thread::scope(|scope| {
        runs.map(|run| scope.spawn(move || pushed_while_held(at, update, run)))
            .map(|run| {
                run.join()
                    .unwrap_or_else(|panicked| std::panic::resume_unwind(panicked))
            })
    });
    // Each breaker first, so that a run whose claim fails says what the
    // breakers did all the same.
    let why = restarted_at_its_deadline(
        &at_once.said,
        &update.after,
        at_once.deadline,
        at_once.restarted,
    )
    .expect_err("a restart past every inhibitor at once breaks the claim");
    assert!(
        why.contains("before its deadline"),
        "{why}:\n{}\n{}",
        at_once.journal,
        tail(&at_once.said)
    );
    let why = restarted_at_its_deadline(
        &failing.said,
        &update.after,
        failing.deadline,
        failing.restarted,
    )
    .expect_err("a restart whose program fails breaks the claim");
    // Failed, and started again by systemd, which restarts nothing.
    assert!(
        why.contains("did not restart") && failing.journal.contains("Scheduled restart job"),
        "{why}:\n{}\n{}",
        failing.journal,
        tail(&failing.said)
    );
    // The kill: the unit failed by its signal, and started again.
    assert!(
        held.journal.contains("status=9/KILL") && held.journal.contains("Scheduled restart job"),
        "{}",
        held.journal
    );
    restarted_at_its_deadline(&held.said, &update.after, held.deadline, held.restarted)
        .unwrap_or_else(|why| panic!("{why}:\n{}\n{}", held.journal, tail(&held.said)));
    kept_its_quarter_awake(&stepped);
    restarted_a_quarter_after_its_warning(&logged_in);
    // What a program that asked to be told of a shutdown heard, its
    // monitor started in each run: nothing, as the manual says (logind
    // sends `PrepareForShutdown` for the shutdowns it starts; systemd's
    // `SuccessAction=` is none of them; the coordinator's ruling of
    // 2026-12-26: block inhibitors are the one way to hold an update's
    // restart).
    for (name, run) in [
        ("held", &held),
        ("at-once", &at_once),
        ("failing", &failing),
        ("stepped", &stepped),
        ("logged-in", &logged_in),
    ] {
        assert!(
            run.said.contains(TOLD_HOLDS) && !run.said.contains(PREPARING),
            "{name}: a delay inhibitor's holder, its monitor started, is told nothing of the \
             restart:\n{}",
            tail(&run.said)
        );
    }
    let (published, publication) = held.publication.expect("the publication as built");
    assert!(published, "{publication}");
    assert!(
        publication.contains(&format!(
            "flipped runs {}, proven and marked good",
            update.after
        )),
        "{publication}"
    );
    let booted = after_the_last(&held.said, &starting(&update.after));
    held_with_the_updater(
        booted,
        &["updates:slot", "updates:blessed", "updates:restart"],
    );
}

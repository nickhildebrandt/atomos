// SPDX-License-Identifier: Apache-2.0

//! A desktop's restart into a version pushed to it, stage 3 (M9.63, the
//! owner's fleet question 5, D-20261229-2152-4): a machine with a desktop
//! session, its person in front of it and a block inhibitor on shutdown
//! held, neither warned nor restarted while the inhibitor holds the
//! version written -- which no deadline overrides, as no version is marked
//! security-critical yet -- and, once it is let go, warned and restarted a
//! quarter of an hour later: which a restart at once breaks, as the
//! reboot's unit did before the restart's wait, and one whose program
//! fails. The run as built is killed once it warned: the kill restarts
//! nothing, and the unit started again by systemd warns again and restarts
//! the machine all the same (the coordinator's ruling of 2026-12-26). A
//! program of the test's holding a delay inhibitor on shutdown says
//! whether logind's `PrepareForShutdown` reached it. A fourth run holds no
//! inhibitor, and its wall clock is set an hour forward once it warned:
//! the warning's quarter of an hour is the machine's time awake, and
//! stays. A fifth holds none either: its person in front of it is
//! restarted a quarter of an hour after the warning. Each boots a machine
//! of `acceptance::slots` with a desktop for `ada`, built once, its disk
//! and its project copied for each of five runs side by side.
//!
//! And where nothing waits (the coordinator's choice A of 2027-01-01):
//! two more runs, side by side, of a machine whose wait does not run for
//! the version written -- its profile's name broken by a drop-in, so that
//! systemd refuses every start of it for want of the profile
//! (`status=231/APPARMOR`), and the wait killed as it waits -- in each of
//! which the machine's report says the version written and that nothing
//! waits for its restart, with the wait's last words, never that it waits
//! (`atomos_update::report::Waited`); and, killed, that it waits again
//! once systemd started it again.
//!
//! The wait runs under its own `AppArmor` profile, enforced (roadmap M4.9,
//! the coordinator's ruling of 2027-01-01): the run as built reads the
//! kernel's label of its process before the kill, the start of the
//! version after claims its unit attached to the profile without `-`
//! and pulling the one loader in, and the profile loaded and enforcing,
//! and a refusal the profile makes on any run fails the test as the
//! serial line says it. A breaker's command, which no profile names,
//! runs under none.

use std::path::Path;
use std::time::Duration;

use atomos_config::schema::update::RESTARTER;
use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machine, Machines, Said, plain, workspace};
use atomos_testkit::timeout::Timeout;
use jiff::Timestamp;

use crate::acceptance::atomos_test::image_at_most;
use crate::acceptance::booted::tail;
use crate::acceptance::desktop;
use crate::acceptance::desktop_updated::a_desktop_updated;
use crate::acceptance::login::logged_in_as;
use crate::acceptance::slots::{
    Started, Updated, held_with_the_updater, of_the_start, starting, until_said,
};

/// What `machine` said once it restarted into `version`, waited for until
/// its daemon's summary after `from`, the length of its transcript before
/// the push: its console, and what it said on that start
/// ([`of_the_start`]).
fn restarted_into(machine: &Machine, version: &str, from: usize) -> (String, Said) {
    let ended = starting(version);
    let said = machine
        .waiting_for(
            &format!("TESTD summary after {ended:?}"),
            Timeout::Boot.duration() * 2,
            |said| said.transcript()[from..].contains("TESTD summary"),
        )
        .plain();
    let booted = of_the_start(&said, &ended, from);
    (said.console().to_owned(), booted)
}

/// How a run's machine restarts into the version written.
#[derive(Debug, Clone, Copy)]
enum Restart {
    /// As it was built: `atomos-update restart`, killed once it warned.
    AsBuilt,
    /// A breaker: at once, past every inhibitor -- a command that succeeds
    /// at once in place of the restart's wait, as the reboot's unit
    /// restarted before it (M4.145).
    AtOnce,
    /// A breaker: a program that fails, as a restart's run that ends in an
    /// error does.
    Failing,
    /// As it was built, its person in front of it and no block inhibitor
    /// held, the machine's wall clock set an hour forward once it warned.
    Stepped,
    /// As it was built, its person in front of it and no block inhibitor
    /// held: a quarter of an hour after the warning.
    Unheld,
}

/// The restart's unit: the wait, whose success starts the reboot's.
const UNIT: &str = RESTARTER;

/// The directory of the drop-in a breaker puts the restart's unit's
/// command in place by, and its file's name there.
const BROKEN: (&str, &str) = ("/run/systemd/system", "atomos-broken.conf");

impl Restart {
    /// The command a breaker's restart runs in place of the program's.
    fn command(self) -> Option<&'static str> {
        match self {
            Self::AsBuilt | Self::Stepped | Self::Unheld => None,
            Self::AtOnce => Some("/usr/bin/true"),
            Self::Failing => Some("/usr/bin/false"),
        }
    }

    /// Whether its person holds a block inhibitor until the test lets it go.
    fn held(self) -> bool {
        matches!(self, Self::AsBuilt | Self::AtOnce | Self::Failing)
    }
}

/// The unit of the test's own that holds a block inhibitor on shutdown for
/// `ada`, as her work would take it, and says [`HELD`] on the console once
/// it holds it: root takes it, as the restart honours a block inhibitor
/// whoever holds it. Stopped, it lets it go ([`LETTING_GO`]).
const HOLDING: &str = "systemd-run --quiet --unit=atomos-held-for-ada \
                       --description='her work, held' \
                       --property=StandardOutput=journal+console /usr/bin/systemd-inhibit \
                       --what=shutdown --mode=block --who=ada --why='her work' /usr/bin/sh -c \
                       'echo the test holds a block inhibitor; exec /usr/bin/sleep infinity'";

/// `ada` in front of the machine: a session of hers that logind registers
/// as `login` does on the machine's sixth virtual console -- of the class
/// `user`, on `seat0` and not remote, as a person at the screen is (M9.63:
/// a login over SSH is nobody in front of it). `Type=exec`, so that
/// `systemd-run` returns once the command runs, and `pam_systemd` made the
/// session before.
const AT_THE_SCREEN: &str = "systemd-run --quiet --unit=atomos-ada-at-the-screen \
                             --description='ada at the screen' --property=Type=exec \
                             --property=PAMName=login --property=User=ada \
                             --property=TTYPath=/dev/tty6 --property=StandardInput=tty-force \
                             --property=StandardOutput=journal /usr/bin/sleep infinity";

/// What lets [`HOLDING`]'s inhibitor go, as her work done would.
const LETTING_GO: &str = "systemctl stop atomos-held-for-ada";

/// How long the inhibitor is held after the version is written: a third
/// of the warning's quarter of an hour, five minutes -- long enough for a
/// restart that does not honour it to come, as one at once does.
const HELD_FOR: jiff::SignedDuration =
    jiff::SignedDuration::from_secs(atomos_update::restart::WARNING.as_secs() / 3);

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
struct PushSeen {
    /// What the machine said, until the version after started and
    /// reported, or until it was waited for no longer.
    said: String,
    /// What the machine said on the start of the version after, its console
    /// and its daemon's transcript ([`of_the_start`]): none where it did not
    /// restart.
    booted: Option<Said>,
    /// When the test let the inhibitor go, by the host's clock, where one
    /// was held; and what the machine had said by then where it warned or
    /// restarted while it was held.
    released: Option<(Timestamp, Option<String>)>,
    /// When the machine said, by the host's clock, that it restarts after
    /// the version was written: none where it did not.
    restarted: Option<Timestamp>,
    /// The restart's unit's journal, read once the restart was waited for
    /// no longer, where the machine did not restart; where it did, as it
    /// was read once the kill was made.
    journal: String,
    /// Whether the publication ended well, and what it said: of the run as
    /// built alone.
    publication: Option<(bool, String)>,
    /// When the host saw the machine warn, where the run waited for it.
    warned: Option<Timestamp>,
    /// The kernel's label of the restart's wait's process as it waited,
    /// read before the kill: of the run as built alone.
    label: Option<String>,
}

/// What a machine says once the version pushed to it is written.
fn written_into(version: &str) -> String {
    format!("{version}, pushed and signed by tester, is written into")
}

/// What Linux says as the machine restarts.
const RESTARTING: &str = "reboot: Restarting system";

/// What the machine says as it warns of a restart, of a version of a
/// deadline or none.
const WARNS: &str = ", unless an inhibitor postpones it";

/// What the machine says as it restarts with no inhibitor held.
const UNHELD: &str = ", this machine restarts into the version written, as no inhibitor holds it";

/// What `script` says, run by `user` through `ssh` with `key`; the test
/// fails where it fails.
fn said_over_ssh(user: &str, (ssh, key): (u16, &Path), script: &str) -> String {
    let (ran, said) = logged_in_as(user, ssh, key, script);
    assert!(ran, "{user}: {script}:\n{said}");
    said
}

/// `machine`, reached over SSH on `ssh`, readied for a push restarting as
/// `restart` says: `ada` in front of it ([`AT_THE_SCREEN`]); a block
/// inhibitor on shutdown held for her ([`HOLDING`]) where one is to be; the
/// program told of shutdowns ([`TOLD`]) holding its delay inhibitor; and a
/// breaker's command put in place, as root with `root`.
fn readied(machine: &Machine, (ssh, root): (u16, &Path), restart: Restart) {
    // SSH serving and logins let in, as systemd says them on the console:
    // her login then is let in at once.
    let _ = machine.until(
        &[
            "Started ssh.service",
            "Finished systemd-user-sessions.service",
        ],
        Timeout::Boot.duration(),
    );
    said_over_ssh("root", (ssh, root), AT_THE_SCREEN);
    // Her session is logind's, at the seat and not remote, once the
    // command ran: pam_systemd made it before.
    let sessions = said_over_ssh("root", (ssh, root), "loginctl list-sessions --no-legend");
    assert!(
        sessions
            .lines()
            .any(|session| session.contains(" ada ") && session.contains(" seat0 ")),
        "ada is not at the screen: {sessions}"
    );
    if restart.held() {
        said_over_ssh("root", (ssh, root), HOLDING);
        until_said(machine, HELD, Timeout::Answer.duration());
    }
    said_over_ssh("root", (ssh, root), TOLD);
    until_said(machine, TOLD_HOLDS, Timeout::Answer.duration());
    if let Some(command) = restart.command() {
        let directory = format!("{}/{UNIT}.d", BROKEN.0);
        let file = BROKEN.1;
        // Under no profile: the wait's own, enforced, names no command but
        // the program's, and would refuse the breaker's (roadmap M4.9).
        said_over_ssh(
            "root",
            (ssh, root),
            &format!(
                "mkdir -p {directory} && printf '[Service]\\nAppArmorProfile=\\nExecStart=\\n\
                 ExecStart={command}\\n' > {directory}/{file} && systemctl daemon-reload"
            ),
        );
    }
}

/// The kernel's label of the restart's wait's process, read over SSH as
/// root with `root`: `atomos-update-restart (enforce)` for a process its
/// profile confines, enforced.
fn label_of((ssh, root): (u16, &Path)) -> String {
    said_over_ssh(
        "root",
        (ssh, root),
        &format!(
            "cat /proc/$(systemctl show --property=MainPID --value {UNIT})/attr/apparmor/current"
        ),
    )
}

/// When the host saw `machine` warn of the restart into the version whose
/// write it said, `wrote`: as the version is written where nothing holds
/// it, or once its inhibitor is let go.
fn warned_of(machine: &Machine, wrote: &str) -> Timestamp {
    let _ = machine.waiting_for(
        &format!("{WARNS:?} after {wrote:?}"),
        Timeout::Answer.duration(),
        |said| {
            let said = plain(said);
            said.find(wrote)
                .is_some_and(|at| said[at..].contains(WARNS))
        },
    );
    Timestamp::now()
}

/// Whether `said` says, after `wrote`, a warning or a restart.
fn warned_or_restarted(said: &str, wrote: &str) -> bool {
    said.find(wrote)
        .is_some_and(|at| said[at..].contains(WARNS) || said[at..].contains(RESTARTING))
}

/// The push of `update`'s version, in a run of its own named `name` in
/// `at`, to its machine restarting as `restart` says: started on the
/// host's clock, `ada` in front of it ([`AT_THE_SCREEN`]) and a block
/// inhibitor on shutdown held for her before the version is published
/// where one is to be, and let go [`HELD_FOR`] after the write. Waited for
/// until the machine restarts, or until the warning's quarter of an hour
/// after the write or the inhibitor's release, a minute and a boot's time
/// more; then until the version after reports.
fn pushed_while_held(at: &Path, update: &Updated, (name, restart): (&str, Restart)) -> PushSeen {
    let run = at.join(name);
    let update = update.for_a_run_in(&run);
    let (Started { machine, port }, ssh) = update.started_reachable(at, &run);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    // Taken before the version is pushed: what its daemon says from here on
    // is the restart's start's.
    let from = machine.transcript().len();
    let root = at.join("first/keys/ssh-root");
    readied(&machine, (ssh, &root), restart);
    let publishing = update.publishing(port);
    let wrote = written_into(&update.after);
    until_said(&machine, &wrote, Timeout::Scenario.duration());
    let released = restart.held().then(|| {
        // Held: nothing is said of the restart, nor is it made, until the
        // inhibitor is let go.
        let early = machine
            .try_waiting_for(Duration::try_from(HELD_FOR).expect("a span"), |said| {
                warned_or_restarted(&plain(said), &wrote)
            })
            .ok()
            .map(|said| plain(&said));
        // Let go where nothing came while held: a machine restarted at
        // once is reached over SSH no more.
        if early.is_none() {
            said_over_ssh("root", (ssh, &root), LETTING_GO);
        }
        (Timestamp::now(), early)
    });
    let mut killed = String::new();
    let mut label = None;
    let warned = matches!(
        restart,
        Restart::AsBuilt | Restart::Stepped | Restart::Unheld
    )
    .then(|| warned_of(&machine, &wrote));
    if matches!(restart, Restart::Stepped) {
        // Its wall clock set an hour forward, as an administrator may set
        // it: the warning's quarter of an hour is the machine's time awake,
        // and stays.
        let set = Timestamp::now() + jiff::SignedDuration::from_hours(1);
        said_over_ssh(
            "root",
            (ssh, &root),
            &format!("date --utc --set=@{}", set.as_second()),
        );
    }
    if matches!(restart, Restart::AsBuilt) {
        // Its profile, enforced, confines the wait as it waits (roadmap
        // M4.9): the kernel's label of its process, read before the kill.
        label = Some(label_of((ssh, &root)));
        // Killed once it warned: a kill is no success, and restarts
        // nothing; systemd starts the unit again a minute later, which
        // warns anew -- its second warning after the write.
        said_over_ssh(
            "root",
            (ssh, &root),
            &format!("systemctl kill --signal=SIGKILL {UNIT}"),
        );
        let _ = machine.waiting_for(
            &format!("{WARNS:?} a second time after {wrote:?}"),
            Timeout::Start.duration() + Timeout::Answer.duration(),
            |said| {
                let said = plain(said);
                said.find(&wrote)
                    .is_some_and(|at| said[at..].matches(WARNS).count() > 1)
            },
        );
        killed = said_over_ssh(
            "root",
            (ssh, &root),
            &format!("journalctl -b -q --no-pager -u {UNIT}"),
        );
    }
    // The latest the restart is due -- a quarter of an hour after a warning
    // given now, the kill's restart a minute later -- and a boot's time
    // more for the machine to stop.
    let patience =
        Duration::try_from(atomos_update::restart::WARNING + jiff::SignedDuration::from_mins(1))
            .expect("a span")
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
    let (said, booted, journal) = if restarted.is_some() {
        let (said, booted) = restarted_into(&machine, &update.after, from);
        (said, Some(booted), killed)
    } else {
        let journal = said_over_ssh(
            "root",
            (ssh, &root),
            &format!("journalctl -b -q --no-pager -u {UNIT}"),
        );
        (said, None, journal)
    };
    // The publication's end, of the run as built that restarted: one that
    // did not waits for its patience, an hour.
    let publication = (matches!(restart, Restart::AsBuilt) && restarted.is_some())
        .then(|| publishing.ended(Timeout::Scenario));
    PushSeen {
        said,
        booted,
        released,
        restarted,
        journal,
        publication,
        warned,
        label,
    }
}

/// The claim, read in what a run of a held machine saw: it restarted into
/// `after` only once its inhibitor was let go, and a quarter of an hour
/// after that at the earliest -- neither warned nor restarted while it was
/// held, seen to restart then by the host's clock, warned of it first,
/// saying no inhibitor held it, and starting `after` then. The moment it
/// says it restarted at, or why not.
fn restarted_once_let_go(pushed: &PushSeen, after: &str) -> Result<Timestamp, String> {
    let (released, early) = pushed
        .released
        .as_ref()
        .ok_or_else(|| "no inhibitor was held".to_owned())?;
    if let Some(early) = early {
        let what = if early.contains(RESTARTING) {
            "restarted"
        } else {
            "warned"
        };
        return Err(format!("it {what} while an inhibitor held it"));
    }
    let Some(restarted) = pushed.restarted else {
        return Err(format!(
            "it did not restart into {after}, written, once its inhibitor was let go at \
             {released}"
        ));
    };
    if restarted < *released + atomos_update::restart::WARNING - GRAIN {
        return Err(format!(
            "it restarted at {restarted}, sooner than a quarter of an hour after its inhibitor \
             was let go at {released}"
        ));
    }
    let said = &pushed.said;
    let line = said
        .find(UNHELD)
        .ok_or_else(|| format!("it never said it restarts unheld: {UNHELD:?}"))?;
    let at = said[..line]
        .rsplit_once("at ")
        .map(|(_, moment)| moment)
        .ok_or_else(|| "its restart says no moment".to_owned())?;
    let at: Timestamp = at
        .parse()
        .map_err(|_| format!("its restart's moment {at:?} does not read"))?;
    if !said[..line].contains(WARNS) {
        return Err(format!("it was never warned of: {WARNS:?}"));
    }
    if !said[line..].contains(&starting(after)) {
        return Err(format!("{after} never started after it restarted"));
    }
    Ok(at)
}

/// The run whose clock was set an hour forward once it warned
/// ([`Restart::Stepped`]): restarted a quarter of an hour later by the
/// host's clock all the same, no inhibitor held.
fn kept_its_quarter_awake(stepped: &PushSeen) {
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
    assert!(
        stepped.said.contains(UNHELD),
        "{UNHELD:?}:\n{}",
        tail(&stepped.said)
    );
}

/// The run whose person is logged in and holds no inhibitor
/// ([`Restart::Unheld`]): restarted a quarter of an hour after the warning,
/// to the claims' grain.
fn restarted_a_quarter_after_its_warning(logged_in: &PushSeen) {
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
        "warned at {warned}, restarted at {restarted}:\n{}",
        tail(&logged_in.said)
    );
}

/// The name a drop-in gives the wait's profile in the run whose wait
/// never starts ([`unwaited`]): one no loader loads, as a profile the
/// parser refused leaves it.
const UNLOADED: &str = "atomos-update-restart-unloaded";

/// What a run of [`unwaited`] saw.
struct Unwaited {
    /// The wait's `Result` and `ExecMainStatus` after a start of it, and
    /// its journal, as root reads them, after the report that follows.
    journal: String,
    /// The report's pending line as the wait ran -- killed: before the
    /// kill; refused: none, as it never ran.
    before: Option<atomos_update::report::Pending>,
    /// The report's pending line once the wait did not run.
    after: Option<atomos_update::report::Pending>,
    /// The report's pending line once systemd started the killed wait
    /// again, a minute later: none for the refused wait.
    again: Option<atomos_update::report::Pending>,
}

/// The pending line of `update`'s report, read from the machine on `port`.
fn pending_of(update: &Updated, port: u16) -> Option<atomos_update::report::Pending> {
    update.report(port).pending
}

/// The push of `update`'s version, in a run of its own in `at` named
/// `name`, to a machine whose person is in front of it, holding no
/// inhibitor, so that the wait warns her and waits a quarter of an hour
/// -- and then does not wait: `refused`, its
/// profile's name broken by a drop-in before the push, so that systemd
/// refuses every start of it (`231/APPARMOR`); otherwise killed as it
/// waits, and started again by systemd a minute later. The report read as
/// it waits, once it does not, and once it was started again.
fn unwaited(at: &Path, update: &Updated, (name, refused): (&str, bool)) -> Unwaited {
    let run = at.join(name);
    let update = update.for_a_run_in(&run);
    let (Started { mut machine, port }, ssh) = update.started_reachable(at, &run);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let root = at.join("first/keys/ssh-root");
    readied(&machine, (ssh, &root), Restart::Unheld);
    if refused {
        // The kernel records a refused start's change to a profile it does
        // not hold at every start systemd spawns: declared with the program
        // that asks, systemd's child in the unit's process-ID namespace of
        // its own, and wanted (the judge fails a declared refusal that never
        // came).
        machine.excusing(
            atomos_test_world::refusal::Borne::of(
                "(sd-pidns-child",
                "apparmor",
                "unconfined",
                &format!("change_onexec {UNLOADED}"),
            )
            .expect("an enforcer's refusal"),
        );
        let directory = format!("{}/{UNIT}.d", BROKEN.0);
        said_over_ssh(
            "root",
            (ssh, &root),
            &format!(
                "mkdir -p {directory} && printf '[Service]\\nAppArmorProfile={UNLOADED}\\n' \
                 > {directory}/{} && systemctl daemon-reload",
                BROKEN.1
            ),
        );
    }
    let publishing = update.publishing(port);
    let wrote = written_into(&update.after);
    until_said(&machine, &wrote, Timeout::Scenario.duration());
    let before = if refused {
        // Started once more, refused as every start of it is; bounded,
        // should it start after all and wait for its moment.
        said_over_ssh(
            "root",
            (ssh, &root),
            &format!("timeout 60 systemctl start {UNIT}; true"),
        );
        None
    } else {
        // Waiting: warned, and waiting its quarter of an hour.
        let _ = warned_of(&machine, &wrote);
        let before = pending_of(&update, port);
        // Killed as it waits, and its end said by systemd before the
        // report is asked.
        said_over_ssh(
            "root",
            (ssh, &root),
            &format!(
                "systemctl kill --signal=SIGKILL {UNIT}; for _ in $(seq 1 40); do journalctl -b \
                 -q --no-pager -u {UNIT} | grep -q status=9/KILL && break; sleep 0.5; done"
            ),
        );
        before
    };
    let after = pending_of(&update, port);
    let again = (!refused).then(|| {
        // systemd starts the killed wait again a minute later, which marks
        // anew that it waits, and warns anew -- a quarter of an hour
        // before it would restart the machine.
        let _ = machine.waiting_for(
            &format!("{WARNS:?} a second time after {wrote:?}"),
            Timeout::Start.duration() + Timeout::Answer.duration(),
            |said| {
                let said = plain(said);
                said.find(&wrote)
                    .is_some_and(|at| said[at..].matches(WARNS).count() > 1)
            },
        );
        pending_of(&update, port)
    });
    let journal = said_over_ssh(
        "root",
        (ssh, &root),
        &format!(
            "systemctl show --property=Result --property=ExecMainStatus {UNIT}; journalctl -b \
             -q --no-pager -u {UNIT}"
        ),
    );
    drop(publishing);
    Unwaited {
        journal,
        before,
        after,
        again: again.flatten(),
    }
}

#[test]
fn a_version_written_whose_wait_does_not_run_is_said_so_with_its_last_words() {
    // The coordinator's choice A of 2027-01-01: a version written whose
    // restart nothing waits for is never reported as waiting for it. Its
    // wait's start refused for want of its profile (`231/APPARMOR`), and
    // the wait killed as it waits, are each said so in the machine's
    // report, with the wait's last words on the machine -- systemd's of
    // its end -- and the killed wait, started again by systemd, is said to
    // wait again. Technique: state transitions of the wait -- waiting,
    // killed, started again; never started -- read in the report. Oracle:
    // systemd.exec(5) (`231/APPARMOR` for a profile not loaded,
    // `RuntimeDirectory=` removed as the unit stops) and the journal's own
    // lines, which the words are read from.
    use atomos_update::report::Waited;
    // Its two runs at once, each a desktop's machine, raised to what its
    // image needs (`on_what_it_needs`).
    let _machines = qemu::declared(Machines::of(
        2,
        desktop::MEMORY.max(image_at_most()),
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let update = a_desktop_updated(&at);
    let (at, update) = (&at, &update);
    let [refused, killed] = std::thread::scope(|scope| {
        [("unloaded", true), ("killed", false)]
            .map(|run| scope.spawn(move || unwaited(at, update, run)))
            .map(|run| {
                run.join()
                    .unwrap_or_else(|panicked| std::panic::resume_unwind(panicked))
            })
    });
    let words = |pending: &Option<atomos_update::report::Pending>| match pending {
        Some(pending) if pending.version == update.after => pending.unwaited().map(str::to_owned),
        other => panic!("no version written said: {other:?}"),
    };
    // Refused: every start of it, said by systemd, and the report says
    // nothing waits, with those words.
    assert!(
        refused.journal.contains("ExecMainStatus=231")
            && refused.journal.contains("status=231/APPARMOR"),
        "the wait's start was not refused for its profile:\n{}",
        refused.journal
    );
    let said =
        words(&refused.after).unwrap_or_else(|| panic!("said waited for:\n{}", refused.journal));
    assert!(said.contains("231/APPARMOR"), "{said}\n{}", refused.journal);
    // Killed: waited for before, not after, with systemd's word of the
    // kill, and waited for again once started again.
    assert_eq!(
        killed.before.as_ref().map(|pending| &pending.waited),
        Some(&Waited::For),
        "{}",
        killed.journal
    );
    let said = words(&killed.after)
        .unwrap_or_else(|| panic!("said waited for once killed:\n{}", killed.journal));
    assert!(said.contains("status=9/KILL"), "{said}\n{}", killed.journal);
    assert_eq!(
        killed.again.as_ref().map(|pending| &pending.waited),
        Some(&Waited::For),
        "{}",
        killed.journal
    );
}

#[test]
fn a_desktop_s_person_holding_an_inhibitor_is_restarted_only_once_it_is_let_go() {
    // M9.63, the owner's fleet question 5 and D-20261229-2152-4: a machine
    // with a desktop whose person in front of it holds a block inhibitor
    // on shutdown is neither warned nor restarted while it holds it -- the
    // version written is not marked security-critical, as none is until
    // 05-updateclass computes the class, so no deadline overrides it --
    // and once it is let go is warned, and restarted a quarter of an hour
    // later. Technique: state transition on the host's clock -- written,
    // held, let go, warned, restarted -- with two breakers, each a drop-in
    // that puts a command in place of the restart's program: one that
    // succeeds at once, as the reboot's unit restarted before the wait,
    // and one that fails. The run as built is killed once it warned, and
    // restarts no sooner. Oracle: the moment the test lets the inhibitor
    // go and the moment the host sees the machine restart, the machine's
    // own lines, and systemd.unit(5) (`OnSuccess=`, which starts the
    // reboot's unit, on a success alone; a oneshot killed by a signal is no
    // success). The wait runs under its own profile, enforced (roadmap
    // M4.9, the coordinator's ruling of 2027-01-01): the run as built is
    // seen confined by it as it waits, the start after claims it loaded
    // and enforcing, and a refusal of it on any run fails the test.
    // Its five runs at once, each a desktop's machine, raised to what its
    // image needs (`on_what_it_needs`).
    let _machines = qemu::declared(Machines::of(
        5,
        desktop::MEMORY.max(image_at_most()),
        Display::OF_A_MACHINE,
    ));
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
    let why = restarted_once_let_go(&at_once, &update.after)
        .expect_err("a restart past every inhibitor at once breaks the claim");
    assert!(
        why.contains("restarted while an inhibitor held it"),
        "{why}:\n{}\n{}",
        at_once.journal,
        tail(&at_once.said)
    );
    let why = restarted_once_let_go(&failing, &update.after)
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
    // The wait ran under its own profile, enforced.
    let label = held.label.as_deref().unwrap_or_default();
    assert!(
        label.contains("atomos-update-restart (enforce)"),
        "{label}:\n{}",
        held.journal
    );
    restarted_once_let_go(&held, &update.after)
        .unwrap_or_else(|why| panic!("{why}:\n{}\n{}", held.journal, tail(&held.said)));
    kept_its_quarter_awake(&stepped);
    restarted_a_quarter_after_its_warning(&logged_in);
    // What a program that asked to be told of a shutdown heard, its
    // monitor started in each run: nothing, as the manual says (logind
    // sends `PrepareForShutdown` for the shutdowns it starts; the reboot
    // unit's `SuccessAction=` is none of them; the coordinator's ruling of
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
        publication.contains(&format!("flipped runs {}, marked good", update.after)),
        "{publication}"
    );
    let booted = held
        .booted
        .as_ref()
        .expect("restarted into the version after");
    // And on the start of the version after, the wait's unit naming its
    // profile without `-`, pulling its loader in and started after it,
    // and the profile loaded and enforcing once the claim started the
    // loader (roadmap M4.9).
    held_with_the_updater(
        booted,
        &[
            "updates:slot",
            "updates:blessed",
            "updates:restart",
            "hardening:apparmor/attached/atomos-update-restart.service",
            "hardening:apparmor/loaded_before/atomos-update-restart.service",
            "hardening:apparmor/enforced/atomos-update-restart",
        ],
    );
}

// SPDX-License-Identifier: Apache-2.0

//! A desktop's restart into a version pushed to it, stage 3 (M9.63, the
//! owner's fleet question 5): a machine with a desktop session, its person
//! logged in and a block inhibitor on shutdown held, warned of the restart
//! and restarted into the version written at the version's deadline, over
//! the inhibitor, and not before -- which a restart that overrides the
//! inhibitor at once breaks, and one that obeys it past the deadline. Each
//! boots a machine of `acceptance::slots` with a desktop for `ada`, built
//! once, its disk and its project copied for each of three runs side by
//! side.

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_testkit::qemu::{plain, workspace};
use atomos_testkit::timeout::Timeout;
use jiff::Timestamp;

use crate::acceptance::booted::tail;
use crate::acceptance::login::{HeldLogin, logged_in_as};
use crate::acceptance::slots::{
    Started, Updated, a_desktop_updated, after_the_last, held_with_the_updater, starting,
    until_said,
};

/// How a run's machine restarts into the version written.
#[derive(Debug, Clone, Copy)]
enum Restart {
    /// As it was built: `atomos-update restart`.
    AsBuilt,
    /// A breaker: at once, past every inhibitor -- systemd's manager asked
    /// for `reboot.target` itself, as root may ask it on the system bus.
    AtOnce,
    /// A breaker: at once, obeying every inhibitor -- past the deadline
    /// too: logind asked with no flag.
    Obeying,
}

/// The drop-in a breaker puts the restart's unit's command in place by.
const BROKEN: &str = "/run/systemd/system/atomos-update-reboot@.service.d/atomos-broken.conf";

/// logind's restart, as the restart asks it, obeying every inhibitor:
/// `RebootWithFlags` with no flag.
const OBEYING: &str = "/usr/bin/busctl call org.freedesktop.login1 /org/freedesktop/login1 \
                       org.freedesktop.login1.Manager RebootWithFlags t 0";

/// The restart systemd's manager starts past logind and its inhibitors.
const AT_ONCE: &str = "/usr/bin/busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 \
                       org.freedesktop.systemd1.Manager StartUnit ss reboot.target \
                       replace-irreversibly";

impl Restart {
    /// The command a breaker's restart runs in place of the program's.
    fn command(self) -> Option<String> {
        match self {
            Self::AsBuilt => None,
            Self::AtOnce => Some(AT_ONCE.to_owned()),
            Self::Obeying => Some(OBEYING.to_owned()),
        }
    }
}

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
    /// for no longer, where the machine did not restart.
    journal: String,
    /// Whether the publication ended well, and what it said: of the run as
    /// built alone.
    publication: Option<(bool, String)>,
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

/// Waits until `script`, run by root, says what `holds`, within `patience`.
fn until_root_says(
    (ssh, key): (u16, &Path),
    script: &str,
    holds: impl Fn(&str) -> bool,
    patience: Duration,
) {
    let until = Instant::now() + patience;
    loop {
        let said = said_as("root", (ssh, key), script);
        if holds(said.trim()) {
            return;
        }
        assert!(Instant::now() < until, "{script}: {said}");
        std::thread::sleep(Duration::from_secs(1));
    }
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
    let until = Instant::now() + Timeout::Boot.duration();
    while !logged_in_as("ada", ssh, &key, "true").0 {
        assert!(
            Instant::now() < until,
            "nobody could log in:\n{}",
            tail(&plain(&machine.said()))
        );
        std::thread::sleep(Duration::from_secs(3));
    }
    let person = HeldLogin::opened("ada", ssh, &key);
    until_root_says(
        (ssh, &root),
        "loginctl show-user ada -p State --value || true",
        |state| matches!(state, "online" | "active"),
        Timeout::Answer.duration(),
    );
    // The inhibitor her work would take, held by root for her: polkit
    // grants a block inhibitor on shutdown to a person's local session
    // alone, and hers is a remote one; the restart honours a block
    // inhibitor whoever holds it.
    said_as(
        "root",
        (ssh, &root),
        "systemd-run --quiet --unit=atomos-held-for-ada /usr/bin/systemd-inhibit \
         --what=shutdown --mode=block --who=ada --why='her work' /usr/bin/sleep infinity",
    );
    until_root_says(
        (ssh, &root),
        "busctl get-property org.freedesktop.login1 /org/freedesktop/login1 \
         org.freedesktop.login1.Manager BlockInhibited",
        |held| held.contains("shutdown"),
        Timeout::Answer.duration(),
    );
    if let Some(command) = restart.command() {
        let directory = BROKEN
            .rsplit_once('/')
            .map_or(BROKEN, |(directory, _)| directory);
        said_as(
            "root",
            (ssh, &root),
            &format!(
                "mkdir -p {directory} && printf '[Service]\\nExecStart=\\nExecStart={command}\\n' \
                 > {BROKEN} && systemctl daemon-reload"
            ),
        );
    }
    let publishing = update.publishing(port);
    let wrote = written_into(&update.after);
    until_said(&machine, &wrote, Timeout::Scenario.duration());
    let wrote_at = Timestamp::now();
    let deadline = deadline_published(&update);
    // The latest the restart is due, and a boot's time more for the
    // machine to stop.
    let latest = deadline.max(wrote_at + atomos_update::restart::WARNING);
    let patience = Duration::try_from(latest.duration_since(Timestamp::now()))
        .unwrap_or(Duration::ZERO)
        + Timeout::Boot.duration();
    let restarts = |said: &str| {
        said.find(&wrote)
            .is_some_and(|at| said[at..].contains(RESTARTING))
    };
    let said = plain(&machine.waiting_for(patience, |said| restarts(&plain(said))));
    let restarted = restarts(&said).then(Timestamp::now);
    let (said, journal) = if restarted.is_some() {
        let ended = starting(&update.after);
        let said = plain(&machine.waiting_for(Timeout::Boot.duration() * 2, |said| {
            after_the_last(&plain(said), &ended).contains("TESTD summary")
        }));
        (said, String::new())
    } else {
        let journal = said_as(
            "root",
            (ssh, &root),
            "journalctl -b -q --no-pager -u 'atomos-update-reboot@*'",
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

#[test]
fn a_desktop_s_person_holding_an_inhibitor_is_restarted_at_the_deadline_and_not_before() {
    // M9.63, the owner's fleet question 5: a machine with a desktop whose
    // person holds a block inhibitor on shutdown is warned, and restarted
    // into the version written at the version's deadline -- its
    // publication's moment and the project's `restart_within`, 20 minutes
    // -- over the inhibitor, and not before. Technique: state transition on
    // the host's clock -- written, held, warned, restarted at the deadline
    // -- with two breakers, each a drop-in that puts a restart in place of
    // the restart's program: one at once past every inhibitor, by systemd's
    // manager, and one by logind that obeys every inhibitor, past the
    // deadline too.
    // Oracle: the deadline the manifest `atomos publish` signed says,
    // against the moment the host sees the machine restart, and the
    // machine's own lines.
    let at = workspace();
    let update = a_desktop_updated(&at);
    let runs = [
        ("held", Restart::AsBuilt),
        ("at-once", Restart::AtOnce),
        ("obeying", Restart::Obeying),
    ];
    let (at, update) = (&at, &update);
    let [held, at_once, obeying] = std::thread::scope(|scope| {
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
        &obeying.said,
        &update.after,
        obeying.deadline,
        obeying.restarted,
    )
    .expect_err("a restart that obeys every inhibitor breaks the claim");
    // Refused by logind, as the restart's unit says it.
    assert!(
        why.contains("did not restart") && obeying.journal.contains("Call failed: "),
        "{why}:\n{}\n{}",
        obeying.journal,
        tail(&obeying.said)
    );
    restarted_at_its_deadline(&held.said, &update.after, held.deadline, held.restarted)
        .unwrap_or_else(|why| panic!("{why}:\n{}\n{}", held.journal, tail(&held.said)));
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

// SPDX-License-Identifier: Apache-2.0

//! A machine of [`super`]'s started into the version before, chosen at the
//! boot loader's menu for one start ([`super::Updated::started_choosing`]),
//! and then pushed the same version again; a machine pinned at the menu or
//! on its ESP, which says so at every start; and one whose version before
//! was chosen at the menu once a newer one was marked good, pushed a third
//! (decision 0067 as amended 2026-12-30, roadmap M9.107).

use std::path::Path;

use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use super::{
    AFTER_THAT, Fitted, Publishing, Started, Update, Updated, after_the_last, entries, has_entry,
    held_with_the_updater, of_the_start, on_the_esp, one_project, plain, publishable, tail,
    until_said, updated, version_built, versions, writes_said,
};

/// What systemd-boot's menu shows last among its entries, on the
/// machine's console: the menu is up.
const MENU: &str = "Reboot Into Firmware Interface";

/// How many times the daemon of `machine` summed a start up so far.
fn starts_summed(machine: &Machine) -> usize {
    machine
        .transcript()
        .as_str()
        .matches("TESTD summary")
        .count()
}

/// `machine` started again by its reset button, space pressed as it starts
/// -- as a person holds it -- until the boot loader's menu is on its
/// console, and then `keys` pressed at the menu, in order: what a person at
/// the machine at power-on does. Each key but the last is pressed once the
/// menu answered the one before: what the menu redraws for it, given with
/// it, on its console after the press -- keys pressed while the menu still
/// redraws over the serial line were lost (measured 2026-12-30: Down taken,
/// `d` and Enter after it not). The last key's answer is the start it
/// makes, which the caller waits for.
fn at_the_menu(machine: &Machine, keys: &[(&str, &str)]) {
    let shown = || plain(&machine.said()).matches(MENU).count();
    let before = shown();
    machine
        .reset()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let deadline = std::time::Instant::now() + Timeout::Boot.duration();
    while shown() == before {
        assert!(
            std::time::Instant::now() < deadline,
            "the boot loader's menu never showed:\n{}",
            tail(&plain(&machine.said()))
        );
        machine
            .press(&["spc"])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    for (key, answer) in keys {
        let from = machine.said().len();
        machine
            .press(&[key])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // The menu redraws in place, on no line of its own: its answer is
        // looked for in all that was said, the line it is in the middle of
        // included, never in the whole lines a wait hands over.
        if !answer.is_empty() {
            let _answered = machine.waiting_for(
                &format!("the menu's answer to {key}, {answer:?}"),
                Timeout::Answer.duration(),
                |_| {
                    machine
                        .said()
                        .get(from..)
                        .is_some_and(|after| after.contains(answer))
                },
            );
        }
    }
}

/// What `atomos-init` says first on every start of a version
/// ([`super::verified`]).
const STARTED: &str = "through dm-verity, root hash";

/// What systemd says once the unit that says what holds the machine back
/// ran on a start.
const HELD_BACK_SAID: &str = "Finished atomos-update-held-back.service";

/// What `machine`'s console said on the start after its daemon's
/// `summed`-th summary, once that start is summed up and has said what
/// holds the machine back: its console from what `atomos-init` says first
/// on it on.
fn the_next_start(machine: &Machine, summed: usize) -> String {
    let said = machine.waiting_for(
        "the next start summed up, and what holds it back said",
        Timeout::Scenario.duration(),
        |said| {
            said.transcript().as_str().matches("TESTD summary").count() > summed
                && after_the_last(&plain(said), STARTED).contains(HELD_BACK_SAID)
        },
    );
    after_the_last(&plain(&said), STARTED).to_owned()
}

/// A machine of `at` pushed the version after its own, started into it and
/// marked good, its daemon told that [`super::HELD`] may fail: its machine and the
/// port its receiver is forwarded to.
fn written_and_marked_good(update: &Updated, at: &Path) -> Started {
    let started = update.started_failing(at, super::HELD);
    until_said(&started.machine, "TESTD summary", Timeout::Boot.duration());
    let (published, publication) = update.publishing(started.port).ended(Timeout::Scenario);
    assert!(published, "{publication}");
    assert!(
        publication.contains(&format!("runs {}, marked good", update.after)),
        "{publication}"
    );
    started
}

/// Decision 0067 as amended 2026-12-30 (roadmap M9.107), stage 3: a
/// machine of `at` pushed the version after its own, marked good. At the
/// boot loader's menu a person selects the version before and presses `d`,
/// which makes it the default, then starts it: it starts, and on the next
/// start, with nothing pressed, it starts again -- systemd-boot wrote
/// `LoaderEntryDefault` -- and the machine says it is pinned by that
/// variable, naming the entry, and that it runs older than the version
/// marked good. Off, the variable is gone with the firmware's store of that
/// run (each start of a test's machine is handed its store anew); a
/// `loader.conf` laid on the ESP by mtools, its `default` the version
/// before, pins it again: it starts, said as pinned by `loader.conf`. The
/// breaker: the line taken away, the version marked good starts, and
/// nothing holds the machine back.
pub(crate) fn a_pin_made_at_the_menu_or_on_the_esp_is_said_at_every_start(at: &Path) {
    let update = updated(at, Update::AsBuilt);
    let (before, after) = (update.verified_before(), update.verified_after());
    let Started { machine, .. } = written_and_marked_good(&update, at);
    let entry = format!("atomos_{}.conf", update.before).to_ascii_lowercase();
    // The menu lists the newest first: Down selects the version before.
    let summed = starts_summed(&machine);
    // `d`'s answer is systemd-boot's own status line: what it said is what
    // the measurement asks, that the menu took the key.
    at_the_menu(
        &machine,
        &[
            ("down", update.before.as_str()),
            ("d", "Default boot entry selected"),
            ("ret", ""),
        ],
    );
    let chosen = the_next_start(&machine, summed);
    assert!(
        chosen.contains(&before) && !chosen.contains(&after),
        "{}",
        tail(&chosen)
    );
    // Started again, nothing pressed: the default holds.
    let summed = starts_summed(&machine);
    machine
        .reset()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let pinned = the_next_start(&machine, summed);
    assert!(
        pinned.contains(&before) && !pinned.contains(&after),
        "{}",
        tail(&pinned)
    );
    assert!(
        has_entry(
            &pinned,
            "update-held-back-pinned",
            &["LoaderEntryDefault", &entry]
        ),
        "{}",
        tail(&pinned)
    );
    // Pinned, its next start is the pin's: the pin alone says so, never
    // that the version marked good starts next.
    assert!(
        !pinned.contains("[update-held-back-chosen-older]"),
        "{}",
        tail(&pinned)
    );
    drop(machine);
    // `loader.conf`, as whoever holds the disk writes it.
    let conf = at.join("loader.conf");
    std::fs::write(&conf, format!("default {entry}\n")).expect("written");
    on_the_esp(
        &update.disk,
        &[(
            "/usr/bin/mcopy",
            vec![
                "-o".to_owned(),
                conf.display().to_string(),
                "::/loader/loader.conf".to_owned(),
            ],
        )],
    );
    let Started { machine, .. } = update.started_failing(at, super::HELD);
    let conf_pinned = the_next_start(&machine, 0);
    assert!(
        conf_pinned.contains(&before) && !conf_pinned.contains(&after),
        "{}",
        tail(&conf_pinned)
    );
    assert!(
        has_entry(
            &conf_pinned,
            "update-held-back-pinned",
            &["loader.conf", &entry]
        ),
        "{}",
        tail(&conf_pinned)
    );
    drop(machine);
    // The breaker: the pin taken away.
    on_the_esp(
        &update.disk,
        &[("/usr/bin/mdel", vec!["::/loader/loader.conf".to_owned()])],
    );
    let Started { machine, .. } = update.started(at);
    let unpinned = the_next_start(&machine, 0);
    assert!(
        unpinned.contains(&after) && !unpinned.contains(&before),
        "{}",
        tail(&unpinned)
    );
    assert_eq!(
        unpinned
            .lines()
            .filter(|line| line.contains("[update-held-back-"))
            .collect::<Vec<_>>(),
        Vec::<&str>::new()
    );
}

/// realuse-r10's upd1 (realuse-r10-1), stage 3, as the coordinator's ruling
/// of 2026-12-30 has it: a machine of `at` pushed the version after its
/// own, marked good; at the menu a person starts the version before; a
/// third version pushed then is not written over the version marked good,
/// in the free slot: the machine says why it waits, and does not start
/// again by itself. The test's own restart -- standing for the machine's
/// next start of any cause -- starts the version marked good, and the
/// third, pushed again, is written and marked good. The breaker of the
/// state left out of the judgement is `atomos-update`'s own (`pushed.rs`).
pub(crate) fn a_version_offered_while_an_older_one_chosen_at_the_menu_runs_waits(at: &Path) {
    let update = updated(at, Update::AsBuilt);
    let (before, after) = (update.verified_before(), update.verified_after());
    // The third version, built after the second, of the same project.
    let third = at.join("third");
    one_project(&at.join("first"), &third);
    let [_, _, last] = versions();
    assert!(last > update.after, "{last} after {}", update.after);
    let quiet = Fitted {
        pushed: true,
        breaking: false,
        sealed: false,
        laid_over: &[],
    };
    let (tested, last) = version_built(&third, AFTER_THAT, quiet, &last);
    let image = publishable(&third, &tested, false);
    let last_started = super::verified(&tested);
    let Started { machine, port } = written_and_marked_good(&update, at);
    // At the menu, the version before.
    let summed = starts_summed(&machine);
    at_the_menu(&machine, &[("down", update.before.as_str()), ("ret", "")]);
    let chosen = the_next_start(&machine, summed);
    assert!(
        chosen.contains(&before) && !chosen.contains(&after),
        "{}",
        tail(&chosen)
    );
    assert!(
        has_entry(
            &chosen,
            "update-held-back-chosen-older",
            &[&update.before, &update.after]
        ),
        "{}",
        tail(&chosen)
    );
    // The third pushed: refused, waiting, and no start by itself.
    let from = plain(&machine.said()).len();
    let publication = Publishing::of(&third.join(update.slotted.file_name()), &image, port);
    let (published, said) = publication.ended(Timeout::Scenario);
    assert!(!published, "{said}");
    assert!(
        said.contains(&format!(
            "{last} is not written now: {} runs, chosen at the boot loader's menu, and {}, \
             newer and marked good, is in the free slot",
            update.before, update.after
        )),
        "{said}"
    );
    // The writer's refusal ends it in success, which starts the reboot:
    // left no reason, it is skipped by its condition, and the machine
    // stays up -- a restart asked at once would start it again instead.
    // Its claims answered before `from`, the reboot skipped since is the
    // refusal's.
    let pass = plain(&machine.waiting_for(
        &format!("{:?} after the refusal", super::REBOOT_SKIPPED),
        Timeout::Answer.duration(),
        |now| plain(now)[from..].contains(super::REBOOT_SKIPPED),
    ))[from..]
        .to_owned();
    assert!(
        !pass.contains("reboot: Restarting system") && !pass.contains(STARTED),
        "{}",
        tail(&pass)
    );
    assert_eq!(writes_said(&pass), 0, "{}", tail(&pass));
    assert!(
        entries(&pass, "update-held-back-chosen-older").count() >= 1,
        "{}",
        tail(&pass)
    );
    // The machine's next start: the version marked good.
    let summed = starts_summed(&machine);
    machine
        .reset()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let good = the_next_start(&machine, summed);
    assert!(
        good.contains(&after) && !good.contains(&before),
        "{}",
        tail(&good)
    );
    assert!(
        !good.contains("[update-held-back-chosen-older]"),
        "{}",
        tail(&good)
    );
    // Pushed again: written, started and marked good.
    let summed = starts_summed(&machine);
    let publication = Publishing::of(&third.join(update.slotted.file_name()), &image, port);
    let written = the_next_start(&machine, summed);
    assert!(written.contains(&last_started), "{}", tail(&written));
    let (published, said) = publication.ended(Timeout::Scenario);
    assert!(published, "{said}");
    assert!(
        said.contains(&format!("runs {last}, marked good")),
        "{said}"
    );
}

/// Decision 0067, stage 3, as amended 2026-12-27 (roadmap M9.84): a machine
/// of `at` pushed the version after its own, which is written -- the
/// machine's start after the write ends QEMU, rather than start it -- and
/// started again with the version before chosen at the boot loader's menu
/// for that start ([`Updated::started_choosing`]): the new version in place
/// and never started, the version before running and counting no boots.
/// Pushed the same version again, the writer writes nothing and starts the
/// machine again into it, as after a write: on trial, marked good, and the
/// publication ends on it.
pub(crate) fn started_into_once_the_version_before_was_chosen(at: &Path) {
    let update = updated(at, Update::AsBuilt);
    let (before, after) = (update.verified_before(), update.verified_after());
    let Started { mut machine, port } = update.started(at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    // The guest's start again after the write ends QEMU.
    machine
        .monitor()
        .and_then(|mut monitor| {
            monitor.execute(r#"{"execute":"set-action","arguments":{"reboot":"shutdown"}}"#)
        })
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let publishing = update.publishing(port);
    let written = plain(&machine.finished(Timeout::Scenario.duration()));
    let _cut = publishing.cut_off();
    assert_eq!(writes_said(&written), 1, "{}", tail(&written));
    assert!(!written.contains(&after), "{}", tail(&written));
    drop(machine);
    // The version before chosen at the menu once: started, counting no
    // boots, the new version beside it never started. Chosen by its system
    // entry's ID: the `.conf`'s name, no count in it.
    let chosen =
        format!("atomos_{}{}", update.before, atomos_image::entries::ENDING).to_ascii_lowercase();
    let Started { machine, port } = update.started_choosing(at, &chosen);
    let again = until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    assert!(
        again.contains(&before) && !again.contains(&after),
        "{}",
        tail(&again)
    );
    // The pass: nothing written, the machine started again into the new
    // version, on trial, and marked good. Taken before the pass that
    // restarts it: what its daemon says from here on is the new version's
    // start's.
    let from = machine.transcript().len();
    let publishing = update.publishing(port);
    let said = machine
        .waiting_for(
            &format!("{after:?}, and TESTD summary after it"),
            Timeout::Scenario.duration(),
            |said| {
                plain(said).contains(&after) && said.transcript()[from..].contains("TESTD summary")
            },
        )
        .plain();
    let pass = &said[..said.find(&after).unwrap_or(said.len())];
    assert_eq!(writes_said(pass), 1, "{}", tail(pass));
    assert!(pass.contains("reboot: Restarting system"), "{}", tail(pass));
    let booted = of_the_start(&said, &after, from);
    held_with_the_updater(&booted, &["updates:slot", "updates:blessed"]);
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    assert!(
        publication.contains(&format!("flipped runs {}, marked good", update.after)),
        "{publication}"
    );
}

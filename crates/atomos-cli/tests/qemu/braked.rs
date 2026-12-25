// SPDX-License-Identifier: Apache-2.0

//! The velocity brake on a machine, stage 3 (decision 0097): a burst of
//! administrators granted, pushed by `atomos publish` to a machine of two
//! administrators, held back by the publication and, put in place past it,
//! blocked by the machine's own brake until four eyes release it; a plan
//! approved by four eyes before letting the same burst pass; and a restart
//! with the wall clock two days ahead neither resetting nor shortening the
//! count. Each boots a machine of `acceptance::slots`.

use atomos_testkit::qemu::{Machine, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::tail;
use crate::acceptance::slots::{
    Braking, CO_SIGNER, Started, Updated, after_the_last, co_signer_key, has_entry,
    held_with_the_updater, until_said, updated_braked, writes_said,
};
use crate::acceptance::vaulted::ADMINISTRATOR_KEY;

/// What `machine` said until the newest version started, where it is
/// `update.after`, and once its boot after was reported.
fn started_into_the_update(machine: &Machine, update: &Updated) -> String {
    let started = format!("atomos-init: the version is {}", update.after);
    let said = machine.waiting_for(
        &format!("TESTD summary after the last {started:?}"),
        Timeout::Scenario.duration(),
        |said| after_the_last(&plain(said), &started).contains("TESTD summary"),
    );
    let said = plain(&said);
    assert!(said.contains(&started), "{}", tail(&said));
    said
}

/// `update` pushed to `machine` behind `port` and blocked by its velocity
/// brake (decision 0097): the publication says the machine refused it, and
/// the machine that the brake holds its acts and why -- nothing written.
/// What the machine said.
fn pushed_and_blocked(update: &Updated, (machine, port): (&Machine, u16), version: &str) -> String {
    let (published, publication) = update
        .publishing_of(&update.image, port)
        .ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(
        publication.contains(&format!("flipped refused {version}: "))
            && publication.contains("the velocity brake holds it"),
        "{publication}"
    );
    let blocked = plain(&machine.until_any(&BLOCKED, Timeout::Answer.duration()));
    assert!(
        blocked_said(&blocked, &[version, "tester"]),
        "{}",
        tail(&blocked)
    );
    assert_eq!(writes_said(&blocked), 0, "written while blocked");
    blocked
}

/// How the console says the velocity brake blocks a version: an entry of
/// the message of a first block, or of one at an earlier pass (decision
/// 0256).
const BLOCKED: [&str; 2] = ["[brake-blocked] ", "[brake-still-blocked] "];

/// Whether `said` holds an entry of either message of a block that names
/// each of `data`.
fn blocked_said(said: &str, data: &[&str]) -> bool {
    has_entry(said, "brake-blocked", data) || has_entry(said, "brake-still-blocked", data)
}

#[test]
fn a_burst_of_administrators_is_blocked_until_four_eyes_release_it() {
    // Decision 0097, stage 3, on a machine of two administrators -- the
    // acceptance tests' own and a co-signer, both in the version
    // installed: a version that adds six administrators at once wants four
    // eyes, as every publication does there. `atomos publish` holds it back
    // by itself; put in place past it and pushed, it is blocked by the
    // machine -- none of its files asked for, the version that runs kept --
    // and at every later push, a restart between. Approved by its signer
    // alone it stays blocked; co-signed by the second administrator, the
    // next push writes it, recorded as approved by both.
    let at = workspace();
    let braking = Braking {
        granted: 6,
        co_signer: Some(&at),
        brake: "",
    };
    let update = updated_braked(&at, &braking);
    let Started { machine, port } = update.started(&at);
    let said = until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    held_with_the_updater(&said, &["updates:slot"]);
    let (published, publication) = update.publishing(port).ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(
        publication.contains("is held back, as it wants four eyes")
            && publication.contains("is held back until an approval names its acts"),
        "{publication}"
    );
    update.put_in_place_past_the_command_line();
    let blocked = pushed_and_blocked(&update, (&machine, port), &update.after);
    assert!(
        blocked.contains("6 administrator grants by tester (granted-0, "),
        "{}",
        tail(&blocked)
    );
    assert!(blocked.contains("needing four eyes"), "{}", tail(&blocked));
    assert!(
        blocked.contains(&format!("1 publications by tester ({})", update.after)),
        "{}",
        tail(&blocked)
    );
    let mut machine = machine;
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|unstopped| panic!("{unstopped:?}"));
    // The signer's approval alone: shown its acts, and short of four eyes.
    let first = update.approved(&at, ADMINISTRATOR_KEY.as_ref());
    assert!(first.contains("awaiting another signature"), "{first}");
    // Blocked still after a restart, its signer's approval handed over with
    // it: four eyes are a second administrator's, and waiting is no
    // release.
    let Started { machine, port } = update.started(&at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let again = pushed_and_blocked(&update, (&machine, port), &update.after);
    assert!(
        has_entry(&again, "brake-still-blocked", &[&update.after]),
        "{}",
        tail(&again)
    );
    let unreleased =
        plain(&machine.until(&["[approval-not-releasing] "], Timeout::Answer.duration()));
    assert!(
        has_entry(&unreleased, "approval-not-releasing", &[&update.after]),
        "{}",
        tail(&unreleased)
    );
    let second = update.approved(&at, &co_signer_key(&at));
    assert!(second.contains("Approved"), "{second}");
    let publishing = update.publishing(port);
    let said = started_into_the_update(&machine, &update);
    assert!(
        has_entry(
            &said,
            "brake-passed-approved",
            &[&update.after, "tester", CO_SIGNER]
        ),
        "{}",
        tail(&said)
    );
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
}

#[test]
fn a_plan_approved_by_four_eyes_before_lets_a_burst_pass() {
    // Decision 0097, stage 3: the same six grants, published with
    // `--planned` -- held back before any machine counts it -- and approved
    // by both administrators with `atomos approve`: the next publication
    // pushes the manifest approved and hands the machine's writer the
    // approval as it asks, the version written at its first push and
    // started, every claim holding.
    let at = workspace();
    let braking = Braking {
        granted: 6,
        co_signer: Some(&at),
        brake: "",
    };
    let update = updated_braked(&at, &braking);
    let Started { machine, port } = update.started(&at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let (published, publication) = update.publishing_planned(port).ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(
        publication.contains("the publication is held back: "),
        "{publication}"
    );
    let said = update.approved(&at, ADMINISTRATOR_KEY.as_ref());
    assert!(said.contains("awaiting another signature"), "{said}");
    let said = update.approved(&at, &co_signer_key(&at));
    // Read as words: the summary's table wraps a row at its width, wherever
    // the statement's digest and the machine's name leave the break.
    let words: Vec<&str> = said
        .split_whitespace()
        .filter(|word| *word != "\u{2502}")
        .collect();
    assert!(
        words.join(" ").contains("held back and now published"),
        "{said}"
    );
    let publishing = update.publishing(port);
    let said = started_into_the_update(&machine, &update);
    assert!(
        has_entry(
            &said,
            "brake-passed-approved",
            &[&update.after, "tester", CO_SIGNER]
        ),
        "{}",
        tail(&said)
    );
    assert!(!blocked_said(&said, &[]), "{}", tail(&said));
    held_with_the_updater(
        after_the_last(
            &said,
            &format!("atomos-init: the version is {}", update.after),
        ),
        &["updates:slot", "updates:blessed"],
    );
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
}

#[test]
fn a_restart_with_the_wall_clock_set_forward_neither_resets_nor_shortens_the_count() {
    // Decision 0097, stage 3: a project that allows one publication an
    // hour. The first passes -- half its limit, said -- and is written and
    // started. The machine is started again with its wall clock two days
    // ahead, as root or a firmware would set it, and a second version is
    // pushed: two of one within the hour by the TPM's clock and the ledger
    // on the ESP, which the restart kept -- blocked, none of its files
    // asked for. The wall clock ends no window.
    let at = workspace();
    let braking = Braking {
        granted: 0,
        co_signer: None,
        brake: "brake:\n  publications: [1/h]\n",
    };
    let update = updated_braked(&at, &braking);
    let Started { machine, port } = update.started(&at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let publishing = update.publishing(port);
    let said = started_into_the_update(&machine, &update);
    assert!(
        has_entry(&said, "brake-half-limit", &[&update.after]),
        "{}",
        tail(&said)
    );
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    let mut machine = machine;
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|unstopped| panic!("{unstopped:?}"));
    let (newest, image) = update.published_again();
    let ahead = std::time::SystemTime::now() + std::time::Duration::from_hours(48);
    let base = atomos_engine::moment::versioned(ahead);
    // 20261218T0900Z as a machine's clock is set to it: 2026-12-18T09:00:00.
    let base = format!(
        "{}-{}-{}T{}:{}:00",
        &base[0..4],
        &base[4..6],
        &base[6..8],
        &base[9..11],
        &base[11..13]
    )
    .parse::<atomos_qemu::machine::Moment>()
    .expect("a moment of the clock's");
    let Started { machine, port } = update.started_clocked(&at, &base);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let (published, publication) = update.publishing_of(&image, port).ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(
        publication.contains(&format!("flipped refused {newest}: ")),
        "{publication}"
    );
    let blocked = plain(&machine.until_any(&BLOCKED, Timeout::Answer.duration()));
    // The block names the version, its signer and the counts that block it.
    assert!(
        blocked_said(
            &blocked,
            &[
                &newest,
                "tester",
                &format!(
                    "1 publications by tester ({newest}): the actor's 2 in the last hour of a \
                     limit of 1"
                )
            ]
        ),
        "{}",
        tail(&blocked)
    );
    assert_eq!(writes_said(&blocked), 0, "written while blocked");
}

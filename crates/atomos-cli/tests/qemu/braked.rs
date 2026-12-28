// SPDX-License-Identifier: Apache-2.0

//! The velocity brake on a machine, stage 3 (decision 0097): a burst of
//! administrators granted, pushed by `atomos publish` to a machine of two
//! administrators, held back by the publication and, put in place past it,
//! blocked by the machine's own brake until four eyes release it; a plan
//! approved by four eyes before letting the same burst pass; and a restart
//! with the wall clock two days ahead neither resetting nor shortening the
//! count, the owner's publication past it written and alerted until a
//! second person -- the recovery key, in a project of one -- acknowledges
//! it and the next push closes the alert, as no count blocks an owner (the
//! owner, 2026-12-24 14:52). And on the one member of a site's cluster
//! (decision 0097 as amended 2026-12-25, the machine an executor of
//! `deletions`): a version that takes out eleven of the entries the running
//! version keeps its workloads' data in written past the limit, each
//! deletion named and every administrator alerted, as its signer is an
//! owner whom no count blocks; one that takes out ten written, counted and
//! started. And the brake's keeper, its own unit started, closing the open
//! tile and taking away what is past the period. Each boots a machine of
//! `acceptance::slots`.

use atomos_testkit::qemu::{Machine, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{reported_at, tail};
use crate::acceptance::braked::{
    Braking, CO_SIGNER, SystemBuilt, co_signer_key, updated_braked, updated_braked_with,
};
use crate::acceptance::slots::{
    Laying, Started, Updated, held_with_the_updater, on_the_esp, writes_said,
};
use crate::acceptance::slotted::{FLIPPED, MEMBER};
use crate::acceptance::vaulted::ADMINISTRATOR_KEY;
use crate::common::fixtures::member_s_bucket;

/// What `machine` said on its serial line until the newest version started,
/// where it is `update.after`, and once its start was reported; and what
/// its daemon answered of that start ([`started_into`]).
fn started_into_the_update(
    machine: &Machine,
    update: &Updated,
) -> (String, atomos_testkit::qemu::Answered) {
    started_into(machine, &update.after)
}

/// What `machine` said on its serial line until `version` started, and once
/// its start was reported; and what its daemon answered of that start --
/// its second, the first the one the machine was started as
/// ([`first_reported`]), nothing started between.
fn started_into(machine: &Machine, version: &str) -> (String, atomos_testkit::qemu::Answered) {
    let started = format!("atomos-init: the version is {version}");
    let answered = reported_at(machine, 1, Timeout::Scenario);
    let said = plain(&machine.said());
    assert!(said.contains(&started), "{}", tail(&said));
    (said, answered)
}

/// What the daemon of `machine` answered of its first start, once it was
/// reported.
fn first_reported(machine: &Machine) -> atomos_testkit::qemu::Answered {
    reported_at(machine, 0, Timeout::Boot)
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
        publication.contains(&format!("{} refused {version}: ", update.slotted.machine()))
            && publication.contains("the velocity brake holds it"),
        "{publication}"
    );
    let blocked = plain(&machine.until(&["the velocity brake holds its acts"], Timeout::Answer));
    assert!(
        blocked.contains(&format!("{version}, signed by tester, is not written")),
        "{}",
        tail(&blocked)
    );
    assert_eq!(writes_said(&blocked), 0, "written while blocked");
    blocked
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
        recovery: None,
        taken_out: 0,
    };
    let update = updated_braked(&at, (&FLIPPED, Laying::ByTheTest), &braking);
    let Started { machine, port } = update.started(&at);
    held_with_the_updater(&first_reported(&machine), &["updates:slot"]);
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
        .power_off(Timeout::Boot)
        .unwrap_or_else(|unstopped| panic!("{unstopped:?}"));
    // The signer's approval alone: shown its acts, and short of four eyes.
    let first = update.approved(&at, ADMINISTRATOR_KEY.as_ref());
    assert!(first.contains("awaiting another signature"), "{first}");
    // Blocked still after a restart, its signer's approval handed over with
    // it: four eyes are a second administrator's, and waiting is no
    // release.
    let Started { machine, port } = update.started(&at);
    first_reported(&machine);
    let again = pushed_and_blocked(&update, (&machine, port), &update.after);
    assert!(
        again.contains("stays blocked until approved"),
        "{}",
        tail(&again)
    );
    let unreleased = plain(&machine.until(&["does not release it"], Timeout::Answer));
    assert!(
        unreleased.contains(&format!(
            "the approval offered for {} does not release it",
            update.after
        )),
        "{}",
        tail(&unreleased)
    );
    let second = update.approved(&at, &co_signer_key(&at));
    assert!(second.contains("Approved"), "{second}");
    let publishing = update.publishing(port);
    let (said, _) = started_into_the_update(&machine, &update);
    assert!(
        said.contains(&format!(
            "{} passes the velocity brake approved by tester and {CO_SIGNER}",
            update.after
        )),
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
        recovery: None,
        taken_out: 0,
    };
    let update = updated_braked(&at, (&FLIPPED, Laying::ByTheTest), &braking);
    let Started { machine, port } = update.started(&at);
    first_reported(&machine);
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
    let (said, answered) = started_into_the_update(&machine, &update);
    assert!(
        said.contains(&format!(
            "{} passes the velocity brake approved by tester and {CO_SIGNER}",
            update.after
        )),
        "{}",
        tail(&said)
    );
    assert!(
        !said.contains("the velocity brake holds its acts"),
        "{}",
        tail(&said)
    );
    held_with_the_updater(&answered, &["updates:slot", "updates:blessed"]);
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
}

#[test]
fn a_restart_with_the_wall_clock_set_forward_keeps_the_count_and_an_owner_past_it_is_alerted() {
    // Decision 0097 amended 2026-12-24, stage 3: a project that allows one
    // publication an hour. The first passes -- half its limit, said -- and
    // is written and started. The machine is started again with its wall
    // clock two days ahead, as root or a firmware would set it, and a
    // second version is pushed: two of one within the hour by the TPM's
    // clock and the ledger on the ESP, which the restart kept -- the wall
    // clock ends no window -- the first build's system built again as a
    // newer version, so that the machine running the second's writes it.
    // Its signer is an owner, whom no count blocks: written and started,
    // said past its limit at the highest priority, and open until a second
    // person acknowledges it -- never its signer alone. The
    // project's recovery key, its second person, acknowledges it; the next
    // push hands the approval over, and the machine closes the alert (the
    // review of brakeadmins, finding 6).
    let at = workspace();
    let recovery = at.join("recovery-key");
    let braking = Braking {
        granted: 0,
        co_signer: None,
        brake: "brake:\n  publications: [1/h]\n",
        recovery: Some(&recovery),
        taken_out: 0,
    };
    let update = updated_braked(&at, (&FLIPPED, Laying::ByTheTest), &braking);
    let Started { machine, port } = update.started(&at);
    first_reported(&machine);
    let publishing = update.publishing(port);
    let (said, _) = started_into_the_update(&machine, &update);
    assert!(
        said.contains(&format!(
            "{} reaches half a limit of the velocity brake",
            update.after
        )),
        "{}",
        tail(&said)
    );
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    let mut machine = machine;
    machine
        .power_off(Timeout::Boot)
        .unwrap_or_else(|unstopped| panic!("{unstopped:?}"));
    // Two later versions, built side by side: the first build's system of
    // this minute, pushed now, and the second's of the minute after, which
    // the next push hands the approval over with.
    let now = std::time::SystemTime::now();
    let [(newest, image), (_, later)] = update.published_again(
        &braking,
        [
            (now, SystemBuilt::First),
            (now + std::time::Duration::from_mins(1), SystemBuilt::Second),
        ],
    );
    // Two days ahead: past every window the brake counts in, an hour's -- a
    // lower bound on the step, which no load shortens (CONTRIBUTING rule 45);
    // nothing waits on the clock for it.
    let ahead = std::time::SystemTime::now() + std::time::Duration::from_hours(48);
    let base = atomos_engine::moment::versioned(ahead);
    // 20261218t0900z as a machine's clock is set to it: 2026-12-18T09:00:00.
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
    first_reported(&machine);
    let publishing = update.publishing_of(&image, port);
    let past = plain(&machine.until(&["passes the velocity brake past a limit"], Timeout::Answer));
    assert!(
        past.contains(&format!(
            "{newest} passes the velocity brake past a limit -- 1 publications by tester \
           ({newest}): the actor's 2 in the last hour of a limit of 1"
        )),
        "{}",
        tail(&past)
    );
    assert!(
        past.contains("every administrator is alerted until a second acknowledges it"),
        "{}",
        tail(&past)
    );
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    assert!(
        publication.contains("past a limit") && publication.contains("no count blocks an owner"),
        "{publication}"
    );
    started_into(&machine, &newest);
    acknowledged_by_a_second_person((&update, &later), (&at, &recovery), (&machine, port));
}

/// `text` as words, the box drawing between them left out: a summary's
/// rows, whatever their width.
fn summary_words(text: &str) -> String {
    text.split_whitespace()
        .filter(|word| *word != "\u{2502}")
        .collect::<Vec<_>>()
        .join(" ")
}

/// The publication past a limit that `update` pushed to `machine` behind
/// `port`, acknowledged: not by its signer, the one administrator, but by
/// the project's recovery key from `recovery` in `at` -- and closed on the
/// machine by the next push, of the finished build `later`, which hands the
/// approval over (the review of brakeadmins, finding 6).
fn acknowledged_by_a_second_person(
    (update, later): (&Updated, &std::path::Path),
    (at, recovery): (&std::path::Path, &std::path::Path),
    (machine, port): (&Machine, u16),
) {
    // The statement: the SHA-256 of the manifest pushed, kept in place.
    let past_it = hex::encode(atomos_cryptography::digest::content(
        &std::fs::read(update.kept().join("manifest")).expect("the manifest pushed"),
    ));
    // Its signer, the one administrator, cannot acknowledge it: the
    // approval waits for a second person's signature -- the recovery key's
    // in a project of one -- and the alert stays open.
    let refused = summary_words(&update.approved(at, ADMINISTRATOR_KEY.as_ref()));
    assert!(
        refused.contains("Approval awaiting another signature")
            && refused.contains("a second person's signature"),
        "{refused}"
    );
    // The recovery key co-signs it: complete, and the project's record
    // closes the alert.
    let acknowledged = summary_words(&update.approved_by_the_recovery_key(at, recovery));
    assert!(
        acknowledged.contains("past a limit and now acknowledged"),
        "{acknowledged}"
    );
    // The next push, a version later still, hands the approval over: the
    // machine records the acknowledgement -- said only once it is appended
    // to the ledger -- and the alert is closed.
    let publishing = update.publishing_of(later, port);
    let closed = plain(&machine.until(&["its alert is closed"], Timeout::Answer));
    assert!(
        closed.contains(&format!(
            "acknowledged {past_it}, which passed the velocity brake past a limit: its alert \
           is closed"
        )),
        "{}",
        tail(&closed)
    );
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
}

/// The member of [`MEMBER`] on a disk the installer wrote, with the
/// partition of its pool, and a version of it to push that takes out the
/// first `taken_out` of the twelve buckets the version installed keeps.
fn a_member_taking_out(at: &std::path::Path, taken_out: usize) -> Updated {
    let braking = Braking {
        taken_out,
        ..Braking::default()
    };
    updated_braked(at, (&MEMBER, Laying::ByTheInstaller), &braking)
}

/// The claims of a member that hold besides the updater's, as its daemon
/// `answered` of a start -- the version it runs in its slot, and its
/// cluster's: k3s running and its node ready, etcd's voters its one
/// member, k3s's data its own -- and each of `claims` besides.
fn held_as_a_member(answered: &atomos_testkit::qemu::Answered, claims: &[&str]) {
    let member = [
        "updates:slot",
        "k3s:running",
        "k3s:ready",
        "k3s:voters",
        "storage:owned/var/lib/rancher/k3s",
    ];
    held_with_the_updater(answered, &[&member[..], claims].concat());
}

/// How a member's velocity brake says the deletions of a publish of
/// tester's that takes out the first `counted` of the member's buckets,
/// nothing deleted before: each bucket named in the order a version keeps
/// them, its count against decision 0097's limits of deletions -- ten an
/// hour and twenty a day of one administrator, twice each of the project.
/// Written out from the decision, never from the brake.
fn deletions_said(counted: usize) -> String {
    let buckets: Vec<String> = (1..=counted)
        .map(|number| format!("bucket:{}", member_s_bucket(number)))
        .collect();
    format!(
        "{counted} deletions by tester ({}): the actor's {counted} in the last hour of a limit of \
         10 and {counted} in the last day of 20, the project's {counted} of 20 and {counted} of 40",
        buckets.join(", ")
    )
}

/// Verifies: REQ-UPDATE-237, REQ-UPDATE-191. Technique: boundary-value.
/// Oracle: specification.
#[test]
fn a_member_s_version_that_takes_out_eleven_entries_is_written_past_the_limit_and_alerted() {
    // Decision 0097 as amended 2026-12-25, stage 3: the one member of a
    // site's cluster, etcd's data on its pool, runs a version that keeps
    // twelve buckets. A version that takes out eleven of them -- one past
    // the hour's limit of ten deletions of one administrator -- is pushed.
    // Its signer, the project's one administrator, is an owner, whom no
    // count blocks (decision 0097 as amended 2026-12-24, the owner's rule
    // of 14:52): the machine counts the eleven deletions, each named, says
    // them past the limit at the highest priority, alerted until a second
    // person acknowledges them, and writes and starts the version.
    let at = workspace();
    let update = a_member_taking_out(&at, 11);
    let Started { machine, port } = update.started(&at);
    held_as_a_member(&first_reported(&machine), &[]);
    let publishing = update.publishing(port);
    let (said, answered) = started_into_the_update(&machine, &update);
    assert!(
        said.contains(&format!(
            "{} passes the velocity brake past a limit -- {}: it is written, as no count \
             blocks an owner",
            update.after,
            deletions_said(11)
        )),
        "{}:\n{}",
        deletions_said(11),
        tail(&said)
    );
    assert!(
        said.contains("every administrator is alerted until a second acknowledges it"),
        "{}",
        tail(&said)
    );
    held_as_a_member(&answered, &["updates:blessed"]);
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
}

/// Verifies: REQ-UPDATE-237, REQ-UPDATE-95. Technique: boundary-value.
/// Oracle: specification.
#[test]
fn a_member_s_version_that_takes_out_ten_entries_is_written_counted_and_started() {
    // Decision 0097 as amended 2026-12-25, stage 3: the same member, a
    // version that takes out ten of its twelve buckets -- the hour's limit
    // itself. It passes, said as half a limit reached with each deletion
    // named, is written into the other slot, started and marked good, k3s
    // ready again, and the publication waits for it. That etcd's data
    // outlives the flip is the claim of its own this fixture is made for.
    let at = workspace();
    let update = a_member_taking_out(&at, 10);
    let Started { machine, port } = update.started(&at);
    held_as_a_member(&first_reported(&machine), &[]);
    let publishing = update.publishing(port);
    let (said, answered) = started_into_the_update(&machine, &update);
    assert!(
        said.contains(&format!(
            "{} reaches half a limit of the velocity brake -- {}: it is written",
            update.after,
            deletions_said(10)
        )),
        "{}:\n{}",
        deletions_said(10),
        tail(&said)
    );
    // The breaker of the eleven's claim, on a machine's own words: these
    // are what a brake that counts ten says -- the words of one that
    // counts one entry too few of the eleven, the eleventh bucket left
    // out, and writes it as within the limit -- and the eleven's claim
    // holds a machine to the eleven, every bucket named and past the
    // limit, which they never say.
    assert!(!said.contains(&deletions_said(11)), "{}", tail(&said));
    assert!(
        !said.contains("passes the velocity brake past a limit"),
        "{}",
        tail(&said)
    );
    held_as_a_member(&answered, &["updates:blessed"]);
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
}

/// The operator's own tests the keeper's machine asks once its claims hold
/// (Q-186): the keeper's unit started as its timer starts it, and ended 0;
/// then its log's head, which says the minimum it signed.
const KEEPER_TESTS: &str = "tests:\n  - name: brake-kept\n    command: [/usr/bin/systemctl, \
                            start, atomos-update-brake-keep.service]\n    timeout: 120s\n  - \
                            name: brake-pruned\n    file: /efi/EFI/atomos/brake/checkpoint\n    \
                            contains: pruned 256\n";

/// The ESP of `update`'s disk holding a velocity brake's ledger whose
/// entries a wall clock NTS set made `days` days ago -- three publishes of the
/// version installed -- written in `at` as the machine's writer writes one,
/// under a key of its own, and copied in with mtools.
fn ledger_aged(update: &Updated, at: &std::path::Path, days: u64) {
    use atomos_brake::ledger::{Acted, Outcome, Record};
    let esp = at.join("aged");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_millis();
    let old = u128::from(days * atomos_brake::limits::Window::Day.milliseconds());
    let then = atomos_brake::clock::Reading {
        wall: i64::try_from(now.checked_sub(old).expect("after 1970")).expect("a wall clock"),
        synchronised: true,
        boot: None,
        tpm: None,
    };
    let (mut ledger, unread, mut held) =
        atomos_update::ledger::written(&esp, then).expect("a ledger");
    assert!(unread.is_none(), "{unread:?}");
    for statement in 0..3u8 {
        ledger
            .append(
                then,
                Record::Act(Acted {
                    class: atomos_brake::class::Class::Publications,
                    actor: "tester".to_owned(),
                    weight: 1,
                    objects: vec![update.before.clone()],
                    statement: [statement; 32],
                    outcome: Outcome::Executed,
                }),
            )
            .expect("appended");
    }
    held.keep(&ledger, None).expect("kept");
    drop(held);
    let local = |file: &str| esp.join(file).display().to_string();
    on_the_esp(
        &update.disk,
        &[
            (
                "/usr/bin/mmd",
                vec!["-D".to_owned(), "s".to_owned(), "::EFI/atomos".to_owned()],
            ),
            (
                "/usr/bin/mcopy",
                vec![
                    "-s".to_owned(),
                    local(atomos_update::ledger::LOG),
                    "::EFI/atomos/".to_owned(),
                ],
            ),
            (
                "/usr/bin/mcopy",
                vec![
                    local(atomos_update::ledger::SEED),
                    local(atomos_update::ledger::VERIFIER),
                    "::EFI/atomos/".to_owned(),
                ],
            ),
        ],
    );
}

/// Verifies: REQ-UPDATE-103. Technique: scenario on a booted machine.
/// Oracle: decision 0160 and the coordinator's ruling of 2026-12-23 --
/// the project's 90 days of security evidence, by authenticated time.
///
/// A ledger whose entries a wall clock NTS set made a hundred days ago,
/// on a virtual machine whose hypervisor's clock sets its own: the
/// keeper's own unit, started as its timer starts it -- reading no
/// minimum, which it is shown none of -- ends 0, its open tile closed
/// with padding and taken away under the minimum it signed first,
/// `pruned 256`, nothing carried above it, as no block waits.
#[test]
fn the_keeper_s_unit_closes_the_open_tile_and_takes_away_what_is_past_the_period() {
    let at = workspace();
    let update = updated_braked_with(
        &at,
        (&FLIPPED, Laying::ByTheTest),
        &Braking::default(),
        KEEPER_TESTS,
    );
    ledger_aged(&update, &at, 100);
    let Started { machine, .. } = update.started(&at);
    let said = first_reported(&machine);
    for test in ["brake-kept", "brake-pruned"] {
        assert!(
            said.contains(&format!("TESTD ok tests:{test} [")),
            "tests:{test} did not hold:\n{}",
            tail(&said)
        );
    }
}

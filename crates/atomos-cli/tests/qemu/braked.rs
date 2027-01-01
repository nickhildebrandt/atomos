// SPDX-License-Identifier: Apache-2.0

//! The velocity brake on a machine, stage 3 (decision 0097): a burst of
//! administrators granted, pushed by `atomos publish` to a machine of two
//! administrators, held back by the publication and, put in place past it,
//! blocked by the machine's own brake until four eyes release it; a plan
//! approved by four eyes before letting the same burst pass -- the
//! consents, which stay until the second signature's removal (decision
//! 0418; the block onepermbrake3); and a restart with the wall clock two
//! days ahead neither resetting nor shortening the count, the second
//! publication past its limit written and recorded as exceeded, as its
//! signer holds `full`. And on the one member of a site's cluster
//! (decision 0097 as amended 2026-12-25, the machine an executor of
//! `deletions`): a burst of deletions by an owner -- a version that takes
//! out eleven of the entries the running version keeps its workloads' data
//! in -- written, recorded in the machine's ledger as exceeded and said at
//! the highest priority; one that takes out ten written, counted and
//! started, unalarmed. And the brake's keeper, its own unit started,
//! closing the open tile and taking away what is past the period. Each
//! boots a machine of `acceptance::slots`.

use atomos_brake::class::Class;
use atomos_brake::ledger::{Ledger, Outcome, Record};
use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machine, Machines, Said, Transcript, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::tail;
use crate::acceptance::slots::{
    Braking, CO_SIGNER, Laying, Started, Updated, co_signer_key, has_entry, held_with_the_updater,
    of_the_start, on_the_esp, on_the_esp_making, until_said, updated_braked, updated_braked_with,
    writes_said,
};
use crate::acceptance::slotted::{FLIPPED, MEMBER};
use crate::acceptance::vaulted::administrator_key_file;
use crate::common::fixtures::member_s_bucket;

/// The memory a machine of two administrators -- the acceptance tests' own
/// and the co-signer -- is given: its project is managed and runs its plane
/// on it, whose floor its version carries (Q-513) and
/// [`Updated::started`] raises it to.
const OF_THE_PLANE: std::num::NonZeroU64 = crate::acceptance::atomos_test::PLANE;

/// What `machine` said until `version` started, and once its boot after
/// was reported: all of it, its console in its words and its daemon's
/// transcript, and what that start said ([`of_the_start`]).
fn started_into(machine: &Machine, version: &str) -> (Said, Said) {
    let started = format!("atomos-init: the version is {version}");
    let patience = Timeout::Scenario.duration();
    let waited = std::time::Instant::now();
    // Read as `atomos-init` begins the start, long before its daemon does:
    // every line of the start before it is in the transcript by then, as
    // the machine restarted after it.
    let from = machine
        .waiting_for(&format!("{started:?}"), patience, |said| {
            plain(said).contains(&started)
        })
        .transcript()
        .len();
    let said = machine
        .waiting_for(
            &format!("TESTD summary after {started:?}"),
            patience.saturating_sub(waited.elapsed()),
            |said| said.transcript()[from..].contains("TESTD summary"),
        )
        .plain();
    assert!(said.contains(&started), "{}", tail(&said));
    let booted = of_the_start(&said, &started, from);
    (said, booted)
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

/// The acts an approval of a version of `braking` shows, as the brake
/// counts them: its administrators granted and its one publication.
fn acts_approved(braking: &Braking) -> [String; 2] {
    [
        format!("{} administrator grants", braking.granted),
        "1 publication".to_owned(),
    ]
}

#[test]
fn a_burst_of_administrators_is_blocked_until_four_eyes_release_it() {
    // The machine, and again after its restart: the first, powered off, is
    // held until the test ends.
    let _machines = qemu::declared(Machines::of(2, OF_THE_PLANE, Display::OF_A_MACHINE));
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
        taken_out: 0,
        laid: &[],
        suspended: false,
    };
    let update = updated_braked(&at, (&FLIPPED, Laying::ByTheTest), &braking);
    let acts = acts_approved(&braking);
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
        blocked.contains(&format!("1 publication by tester ({})", update.after)),
        "{}",
        tail(&blocked)
    );
    let mut machine = machine;
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|unstopped| panic!("{unstopped:?}"));
    // The signer's approval alone: shown its acts, and short of four eyes.
    let first = update.approved(&at, administrator_key_file().as_ref(), &acts);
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
    let second = update.approved(&at, &co_signer_key(&at), &acts);
    assert!(second.contains("Approved"), "{second}");
    let publishing = update.publishing(port);
    let (said, _) = started_into(&machine, &update.after);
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
    let _machines = qemu::declared(Machines::of(1, OF_THE_PLANE, Display::OF_A_MACHINE));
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
        taken_out: 0,
        laid: &[],
        suspended: false,
    };
    let update = updated_braked(&at, (&FLIPPED, Laying::ByTheTest), &braking);
    let acts = acts_approved(&braking);
    let Started { machine, port } = update.started(&at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let (published, publication) = update.publishing_planned(port).ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(
        publication.contains("the publication is held back: "),
        "{publication}"
    );
    let said = update.approved(&at, administrator_key_file().as_ref(), &acts);
    assert!(said.contains("awaiting another signature"), "{said}");
    let said = update.approved(&at, &co_signer_key(&at), &acts);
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
    let (said, booted) = started_into(&machine, &update.after);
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
    held_with_the_updater(&booted, &["updates:slot", "updates:blessed"]);
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
}

#[test]
fn a_restart_with_the_wall_clock_set_forward_neither_resets_nor_shortens_the_count() {
    // The machine, and again with its clock ahead: the first, powered off, is
    // held until the test ends.
    let _machines = qemu::declared(Machines::of(2, qemu::MEMORY, Display::OF_A_MACHINE));
    // Decision 0097, stage 3: a project that allows one publication an
    // hour. The first passes -- half its limit, said -- and is written and
    // started. The machine is started again with its wall clock two days
    // ahead, as root or a firmware would set it, and a second version is
    // pushed: two of one within the hour by the TPM's clock and the ledger
    // on the ESP, which the restart kept -- past the limit. Its signer, an
    // owner, holds `full`, whom no count blocks (decision 0418): it is not
    // blocked, and the machine's ledger, read back, records it as exceeded
    // after the first, executed. The wall clock ends no window: a count it
    // reset or shortened records the second as executed. (This version's
    // files are no system's, so the writer refuses them once the brake has
    // judged; a version written past a limit is the deletions' test.)
    let at = workspace();
    let braking = Braking {
        granted: 0,
        co_signer: None,
        brake: "brake:\n  publications: [1/h]\n",
        taken_out: 0,
        laid: &[],
        suspended: false,
    };
    let update = updated_braked(&at, (&FLIPPED, Laying::ByTheTest), &braking);
    let Started { machine, port } = update.started(&at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let publishing = update.publishing(port);
    let (said, _) = started_into(&machine, &update.after);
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
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    // Past the brake, the writer asks its files: this version's root hash
    // is no system's (`published_again`), so the write is refused there --
    // after the brake judged it, never by it.
    let (published, publication) = update.publishing_of(&image, port).ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    let refused = plain(&machine.until(&["[update-not-written] "], Timeout::Answer.duration()));
    assert!(
        has_entry(&refused, "update-not-written", &["root hash"]),
        "{}",
        tail(&refused)
    );
    assert!(!blocked_said(&refused, &[]), "{}", tail(&refused));
    let mut machine = machine;
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|unstopped| panic!("{unstopped:?}"));
    // The machine's own ledger, read back: the first counted and done, the
    // second recorded as exceeded.
    let outcomes = published_outcomes(&ledger_read_back(&update, &at));
    assert_eq!(
        outcomes[outcomes.len() - 2..],
        [
            (update.after.clone(), Outcome::Executed),
            (newest, Outcome::Exceeded)
        ],
        "{outcomes:?}"
    );
}

/// The velocity brake's ledger on the ESP of `update`'s disk, its machine
/// powered off: copied out with mtools into `at` and read as a reader
/// that changes nothing reads it, held to its verifier key.
fn ledger_read_back(update: &Updated, at: &std::path::Path) -> Ledger {
    let esp = at.join("read-back");
    let efi = esp.join("EFI/ATOMOS");
    std::fs::create_dir_all(&efi).expect("made");
    let local = format!("{}/", efi.display());
    on_the_esp(
        &update.disk,
        &[
            (
                "/usr/bin/mcopy",
                vec![
                    "-s".to_owned(),
                    format!("::{}", atomos_update::ledger::LOG),
                    local.clone(),
                ],
            ),
            (
                "/usr/bin/mcopy",
                vec![format!("::{}", atomos_update::ledger::VERIFIER), local],
            ),
        ],
    );
    atomos_update::ledger::read(&esp)
        .expect("it reads")
        .unwrap_or_else(|unread| panic!("the machine's ledger does not read: {unread:?}"))
}

/// Each act of `class` in `ledger`, in order: what it names -- a version,
/// a bucket -- and what was decided of it.
fn outcomes_of(ledger: &Ledger, class: Class) -> Vec<(String, Outcome)> {
    ledger
        .entries()
        .iter()
        .filter_map(|entry| match &entry.record {
            Record::Act(acted) if acted.class == class => {
                Some((acted.objects.join(", "), acted.outcome.clone()))
            }
            _ => None,
        })
        .collect()
}

/// [`outcomes_of`] the publications.
fn published_outcomes(ledger: &Ledger) -> Vec<(String, Outcome)> {
    outcomes_of(ledger, Class::Publications)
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
/// reports them in what it `said` of a boot, as its transcript holds it --
/// the version it runs in its slot, and its
/// cluster's: k3s running and its node ready, etcd's voters its one
/// member, k3s's data its own -- and each of `claims` besides.
fn held_as_a_member(said: &impl AsRef<Transcript>, claims: &[&str]) {
    let member = [
        "updates:slot",
        "k3s:running",
        "k3s:ready",
        "k3s:voters",
        "storage:owned/var/lib/rancher/k3s",
    ];
    held_with_the_updater(said, &[&member[..], claims].concat());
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

/// Verifies: REQ-UPDATE-237, REQ-UPDATE-95. Technique: boundary-value.
/// Oracle: specification.
#[test]
fn a_burst_of_deletions_by_an_owner_passes_recorded_and_alerted_on_the_machine() {
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE));
    // Decision 0097 as amended 2026-12-25 and by 0418, stage 3: the one
    // member of a site's cluster, etcd's data on its pool, runs a version
    // that keeps twelve buckets. A version that takes out eleven of them
    // -- one past the hour's limit of ten deletions of one administrator --
    // is pushed by its signer, an owner, who holds `full`: no count blocks
    // them. It is written, started and marked good, said at the highest
    // priority with each deletion named and the count that put it past,
    // and recorded in the machine's own ledger as exceeded, which is read
    // back. The ten's test below is this one's breaker.
    let at = workspace();
    let update = a_member_taking_out(&at, 11);
    let Started { machine, port } = update.started(&at);
    let said = until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    held_as_a_member(&said, &[]);
    let publishing = update.publishing(port);
    let (said, booted) = started_into(&machine, &update.after);
    assert!(
        has_entry(
            &said,
            "brake-exceeded",
            &[&update.after, &deletions_said(11)]
        ),
        "{}:\n{}",
        deletions_said(11),
        tail(&said)
    );
    assert!(!blocked_said(&said, &[]), "{}", tail(&said));
    held_as_a_member(&booted, &["updates:blessed"]);
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    let mut machine = machine;
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|unstopped| panic!("{unstopped:?}"));
    let ledger = ledger_read_back(&update, &at);
    let deleted = outcomes_of(&ledger, Class::Deletions);
    let buckets: Vec<String> = (1..=11)
        .map(|number| format!("bucket:{}", member_s_bucket(number)))
        .collect();
    assert_eq!(
        deleted,
        [(buckets.join(", "), Outcome::Exceeded)],
        "{deleted:?}"
    );
}

/// Verifies: REQ-UPDATE-237, REQ-UPDATE-95. Technique: boundary-value.
/// Oracle: specification.
#[test]
fn a_member_s_version_that_takes_out_ten_entries_is_written_counted_and_started() {
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE));
    // Decision 0097 as amended 2026-12-25, stage 3: the same member, a
    // version that takes out ten of its twelve buckets -- the hour's limit
    // itself. It passes, said as half a limit reached with each deletion
    // named, is written into the other slot, started and marked good, k3s
    // ready again, and the publication waits for it. That etcd's data
    // outlives the flip is the claim of its own this fixture is made for.
    let at = workspace();
    let update = a_member_taking_out(&at, 10);
    let Started { machine, port } = update.started(&at);
    let said = until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    held_as_a_member(&said, &[]);
    let publishing = update.publishing(port);
    let (said, booted) = started_into(&machine, &update.after);
    assert!(
        has_entry(
            &said,
            "brake-half-limit",
            &[&update.after, &deletions_said(10)]
        ),
        "{}:\n{}",
        deletions_said(10),
        tail(&said)
    );
    // The breaker of the eleven's claim, on a machine's own words: these
    // are what a brake that counts ten says -- the words of one that
    // counts one entry too few of the eleven, the eleventh bucket left
    // out, and writes it -- and the eleven's claim holds a machine to the
    // eleven, every bucket named, which they never say.
    assert!(!said.contains(&deletions_said(11)), "{}", tail(&said));
    assert!(!blocked_said(&said, &[]), "{}", tail(&said));
    assert!(!said.contains("[brake-exceeded] "), "{}", tail(&said));
    held_as_a_member(&booted, &["updates:blessed"]);
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
}

/// The operator's own tests the keeper's machine asks once its claims hold
/// (Q-186): the keeper's unit started as its timer starts it, and ended 0;
/// then its log's head, which says the minimum it signed; then the
/// brake's clock, the oneshot every instance of the writer requires,
/// started ten times in a row and each start ended 0 -- twice systemd's
/// default burst of five in ten seconds, which refused the sixth
/// (`start-limit-hit`) and with it the writer that required it.
const KEEPER_TESTS: &str = "tests:\n  - name: brake-kept\n    command: [/usr/bin/systemctl, \
                            start, atomos-update-brake-keep.service]\n    timeout: 120s\n  - \
                            name: brake-pruned\n    file: /efi/EFI/ATOMOS/brake/checkpoint\n    \
                            contains: pruned 256\n  - name: brake-clock-ten\n    command: \
                            [/bin/sh, -c, \"for start in 1 2 3 4 5 6 7 8 9 10; do systemctl \
                            start atomos-update-brake-clock.service || exit 1; done\"]\n    \
                            timeout: 120s\n";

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
    on_the_esp_making(
        &update.disk,
        &["::EFI/ATOMOS"],
        &[
            (
                "/usr/bin/mcopy",
                vec![
                    "-s".to_owned(),
                    local(atomos_update::ledger::LOG),
                    "::EFI/ATOMOS/".to_owned(),
                ],
            ),
            (
                "/usr/bin/mcopy",
                vec![
                    local(atomos_update::ledger::SEED),
                    local(atomos_update::ledger::VERIFIER),
                    "::EFI/ATOMOS/".to_owned(),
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
/// `pruned 256`, nothing carried above it, as no block waits. And the
/// brake's clock started ten times in a row, each start taken (boundary:
/// past systemd's default start burst).
#[test]
fn the_keeper_s_unit_closes_the_open_tile_and_takes_away_what_is_past_the_period() {
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE));
    let at = workspace();
    let update = updated_braked_with(
        &at,
        (&FLIPPED, Laying::ByTheTest),
        &Braking::default(),
        KEEPER_TESTS,
    );
    ledger_aged(&update, &at, 100);
    let Started { machine, .. } = update.started(&at);
    let said = until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    for test in ["brake-kept", "brake-pruned", "brake-clock-ten"] {
        let held = format!("TESTD ok tests:{test} [");
        assert!(
            said.transcript()
                .lines()
                .any(|line| line.starts_with(&held)),
            "tests:{test} did not hold:\n{}",
            tail(said.transcript())
        );
    }
}

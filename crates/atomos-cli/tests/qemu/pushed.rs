// SPDX-License-Identifier: Apache-2.0

//! `atomos publish` pushing to a machine, stage 3 (decision 0098): a
//! machine a generation behind pushed each barrier in turn, each hop
//! started and marked good before the next; a publication cut off while it
//! pushes and run again, going on where the machine is; a push whose
//! line is cut in the middle of its system, taken up where it was cut by
//! the next, which carries the rest alone, and one whose rest the
//! publication hands over changed under the same name, refused and never
//! stitched, the system written whole by the push after it -- each hop a
//! reboot the administrator's client meets with the one key the project
//! made for the machine's receiver, its identity, which no reboot changes;
//! two publications begun from one read, the first taken and the second
//! refused by the machine's writer naming it, the machine keeping the
//! first;
//! a publication for another machine of the project refused by the client
//! on the key the machine answers with, and, the client's pin taken away,
//! by the machine's own receiver, nothing written; and clients without an
//! administrator's certificate -- one that speaks no TLS, one whose
//! certificate a key the machine does not admit issued -- refused at the
//! handshake, before the receiver reads a byte of theirs; and a version
//! whose UKI another project's key signed, refused before anything is
//! written (roadmap M8.51). Each boots a
//! machine of `acceptance::slots`, the image it ends on breaking each of
//! its claims once it asked them all (Q-230).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::path::{Path, PathBuf};

use atomos_config::requirements::{PUSHES, SLOT_WRITTEN, STRANGER, UPDATER};
use atomos_config::schema::update::{FALLBACK, REBOOT, RECEIVER};
use atomos_cryptography::tls::admission::Asked;
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_cryptography::tls::{Pin, Pinned, Uninterrupted};
use atomos_peer::peak::Peak;
use atomos_qemu::machine::Display;
use atomos_testkit::line::Line;
use atomos_testkit::qemu::{self, Machine, Machines, Said, plain, workspace};
use atomos_testkit::timeout::Timeout;
use atomos_update::push::Verdict;

use crate::acceptance::atomos_test::{broke_as_it_should, image_at_most};
use crate::acceptance::booted::{every_claim_it_makes_about_itself, tail};
use crate::acceptance::building::after_sealing;
use crate::acceptance::shares::{every_part_within_its_share, held_as_its_units_stopped};
use crate::acceptance::slots::{
    Started, Update, Updated, a_generation_behind, entries, has_entry, held_with_the_updater,
    of_the_start, starting, until_said, updated, updated_breaking, writes_said,
};

/// Whether `unit` is one the pushed run requires to say what it held at
/// most as it ends (measurement 0240, amended 2026-12-26): every unit of
/// the parts it judges by their own lines -- the updater, a push, a slot
/// written -- but the reboot, which runs no process, and the fallback,
/// which no push starts; of a template, each instance a socket started for
/// one connection, which it names by its number of connections, `<n>-...`
/// (`systemd.socket(5)`, `Accept=yes`), never one a claim of testd's
/// starts by a name of its own.
fn says_held(unit: &str) -> bool {
    [UPDATER, PUSHES, SLOT_WRITTEN]
        .iter()
        .flat_map(|part| part.units)
        .filter(|named| ![REBOOT, FALLBACK].contains(named))
        .any(|named| {
            if named.ends_with('@') {
                unit.strip_prefix(named)
                    .is_some_and(|instance| instance.starts_with(|c: char| c.is_ascii_digit()))
            } else {
                unit == *named
            }
        })
}

/// The units on the console `said` systemd started that are to say what
/// they held at most ([`says_held`]), and every unit that said it, each
/// with the most it said ([`Peak::said_in`]). A unit systemd stopped is
/// none of them: it did not end, it was ended -- a receiver `atomos
/// publish` asked the machine's report through as its restart came, which
/// the restart's shutdown stops (M9.63: the restart is a unit of its own
/// now, and the reboot after it a moment later) -- and says nothing.
fn started_and_held(said: &str) -> (BTreeSet<&str>, BTreeMap<String, u64>) {
    let named = |line: &str, by: &str| {
        line.split_once(by)
            .and_then(|(_, unit)| unit.split(' ').next())
            .map(|unit| unit.trim_end_matches('.').to_owned())
    };
    let stopped: BTreeSet<String> = said
        .lines()
        .filter_map(|line| named(line, "systemd[1]: Stopped "))
        .collect();
    let started = said
        .lines()
        .filter_map(|line| {
            line.split_once("systemd[1]: Started ")
                .or_else(|| line.split_once("systemd[1]: Starting "))
                .map(|(_, unit)| unit)
        })
        .filter_map(|unit| unit.split(' ').next())
        .map(|unit| unit.trim_end_matches('.'))
        .filter(|unit| says_held(unit) && !stopped.contains(*unit))
        .collect();
    let mut held = BTreeMap::new();
    for peak in said.lines().filter_map(Peak::said_in) {
        let most: &mut u64 = held.entry(peak.unit).or_default();
        *most = (*most).max(peak.bytes);
    }
    (started, held)
}

/// What `machine` said once every unit it started that is to say what it
/// held at most as it ended said it, each by its own unit's name, whatever
/// systemd says (measurement 0240, amended 2026-12-26): its console, and
/// how many receivers it started for a connection.
///
/// # Panics
///
/// Where a unit had not said it once the answer's patience ran out, naming
/// each.
fn each_instance_said_what_it_held(machine: &Machine) -> (String, usize) {
    let said = plain(
        &machine
            .try_waiting_for(Timeout::Answer.duration(), |said| {
                let said = plain(said);
                let (started, held) = started_and_held(&said);
                started.iter().all(|unit| held.contains_key(*unit))
            })
            .unwrap_or_else(|unheard| unheard.said),
    );
    let (started, held) = started_and_held(&said);
    let unsaid: Vec<&&str> = started
        .iter()
        .filter(|unit| !held.contains_key(**unit))
        .collect();
    assert!(
        unsaid.is_empty(),
        "units that never said what they held: {unsaid:?}\n{}",
        tail(&said)
    );
    let template = RECEIVER.trim_end_matches(".service");
    let receivers = started
        .iter()
        .filter(|unit| unit.starts_with(template))
        .count();
    (said, receivers)
}

/// What `machine` said once its start that says `ended` -- `atomos-init`'s
/// line of the version it starts, which no other start says -- had its
/// daemon say `summary`, within `patience`: its console in its words and
/// its daemon's transcript; and the length the transcript had as that
/// start began, from which on its daemon's lines are that start's.
///
/// # Panics
///
/// Where the start never began, or its daemon never said `summary`, within
/// `patience` ([`atomos_testkit::qemu::Unheard`]).
fn reported_once_started(
    machine: &Machine,
    (ended, summary): (&str, &str),
    patience: std::time::Duration,
) -> (Said, usize) {
    let waited = std::time::Instant::now();
    // Read as `atomos-init` begins the start, long before its daemon does:
    // every line of the starts before it is in the transcript by then, as
    // the machine restarted after them.
    let from = machine
        .waiting_for(&format!("{ended:?}"), patience, |said| {
            plain(said).contains(ended)
        })
        .transcript()
        .len();
    let said = machine
        .waiting_for(
            &format!("{summary} after {ended:?}"),
            patience.saturating_sub(waited.elapsed()),
            |said| said.transcript()[from..].contains(summary),
        )
        .plain();
    (said, from)
}

/// What a machine pushed to the version asked for holds besides the
/// updater's own claims: its slot and its mark of good, and that no process
/// of its update units holds a capability while it waits for the clock --
/// the raise's wait asked with the clock unset (decision 0078, block
/// `clockwait`).
const UPDATED: [&str; 3] = [
    "updates:slot",
    "updates:blessed",
    "updates:clock_wait_unprivileged",
];

/// The machine pushed to, one at a time, as `acceptance::slots` starts it:
/// on the harness's memory, which its build's record raises
/// (`on_what_it_needs`) -- declared at no less than `atomos test` gives an
/// image.
fn pushed_to() -> Machines {
    Machines::of(1, qemu::MEMORY.max(image_at_most()), Display::OF_A_MACHINE)
}

#[test]
fn a_machine_a_generation_behind_is_pushed_each_barrier_and_each_marked_good_first() {
    // Decision 0098, research/update-compatibility.md section 5: the
    // version on the disk, the first of the next generation kept as a
    // publication to another machine left it, and a version of the
    // generation after published -- the barrier pushed first, started and
    // marked good, and only then the version asked for.
    let _machines = qemu::declared(pushed_to());
    let at = workspace();
    let (update, barrier) = a_generation_behind(&at);
    let Started { machine, port } = update.started(&at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let publishing = update.publishing(port);
    let ended = starting(&update.after);
    let (said, from) = reported_once_started(
        &machine,
        (&ended, "TESTD broken summary"),
        Timeout::Scenario.duration() * 2,
    );
    let at_each = [&update.before, &barrier, &update.after].map(|version| {
        said.find(&starting(version))
            .unwrap_or_else(|| panic!("{version} never started:\n{}", tail(&said)))
    });
    assert!(
        at_each.is_sorted(),
        "not started in their order:\n{}",
        tail(&said)
    );
    // What each unit held at most as it ended, the writer of each push
    // among them, which the reboot after it ends: within what the
    // requirements count each part by (measurement 0240). Every part of the
    // updater -- each push's receiver, its report, its writer, the floor and
    // its raise -- says it itself as it ends, whatever systemd says. Every
    // instance for one connection by its own name, judged on the console
    // that waited for the last of them. Not the keyring: it opens this
    // machine's vault from its TPM's seal and derives no key, so it ends
    // below every threshold at which systemd says a stopped unit's line
    // (`shares::consumed`), and is judged where a readout finds it holding
    // the vault open (vault_opened, the pooled machine, the gateway).
    let (judged, receivers) = each_instance_said_what_it_held(&machine);
    assert!(receivers >= 2, "{receivers} receivers for two pushes");
    let _shares = every_part_within_its_share(
        &held_as_its_units_stopped(&judged, "pushed"),
        "pushed",
        &[UPDATER, PUSHES, SLOT_WRITTEN],
        // The UKI the writer stages, whole: the test's, which it pushes.
        std::fs::metadata(&update.image)
            .expect("the UKI pushed")
            .len(),
    );
    assert_eq!(writes_said(&said), 2, "{}", tail(&said));
    let booted = of_the_start(&said, &ended, from);
    held_with_the_updater(&booted, &UPDATED);
    broke_as_it_should(&booted, &machine, &[]);
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    let (first, then) = (
        publication.find(&format!("Push {barrier} to flipped")),
        publication.find(&format!("Push {} to flipped", update.after)),
    );
    assert!(first.is_some() && first < then, "{publication}");
}

/// Verifies: REQ-UPDATE-229, REQ-UPDATE-228. Technique: scenario. Oracle:
/// observation.
///
/// Two publications to one machine at once, each from a store of its own
/// (decision 0098, amended 2026-12-26): one is taken and ends on the
/// version asked for, written twice -- the barrier, then the version --;
/// the other is refused at once, told who began the one under way and that
/// they may ask again; every unit that ran said what it held, and a push,
/// the updater and a slot written held within their shares.
#[test]
fn two_publications_at_once_one_is_taken_and_the_other_refused_with_who_began_it() {
    let _machines = qemu::declared(pushed_to());
    let at = workspace();
    let (update, _) = a_generation_behind(&at);
    let Started { machine, port } = update.started(&at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let publications = [update.publishing(port), update.publishing_beside(port)];
    let ended = starting(&update.after);
    let (said, _) = reported_once_started(
        &machine,
        (&ended, "TESTD broken summary"),
        Timeout::Scenario.duration() * 2,
    );
    let [first, second] = publications.map(|publishing| publishing.ended(Timeout::Scenario));
    let (taken, refused) = if first.0 {
        (first, second)
    } else {
        (second, first)
    };
    assert!(taken.0, "{}\n---\n{}", taken.1, refused.1);
    assert!(
        taken
            .1
            .contains(&format!("flipped runs {}, marked good", update.after)),
        "{}",
        taken.1
    );
    let refusal = atomos_update::receive::under_way("flipped", Some("tester"));
    assert!(!refused.0, "{}", refused.1);
    assert!(refused.1.contains(&refusal), "{}", refused.1);
    assert!(
        has_entry(&said, "push-refused-under-way", &["tester"]),
        "{}",
        tail(&said)
    );
    assert_eq!(writes_said(&said), 2, "{}", tail(&said));
    let (judged, receivers) = each_instance_said_what_it_held(&machine);
    assert!(
        receivers >= 3,
        "{receivers} receivers for a publication of two hops and one refused"
    );
    let _shares = every_part_within_its_share(
        &held_as_its_units_stopped(&judged, "pushed"),
        "pushed",
        &[UPDATER, PUSHES, SLOT_WRITTEN],
        std::fs::metadata(&update.image)
            .expect("the UKI pushed")
            .len(),
    );
}

/// Verifies: REQ-UPDATE-280. Technique: scenario on a booted machine, and
/// its contrast: the same manifest following the publication taken gets
/// past the check. Oracle: the coordinator's R10-1.
#[test]
fn of_two_publications_from_one_read_the_machine_keeps_the_first_and_refuses_the_second() {
    // The coordinator's R10-1, where the machine takes a publication in:
    // both administrators read a machine that took none; the first,
    // `atomos publish`, is taken, started and marked good; the second,
    // a newer version signed following that same read, handed straight
    // to the machine's writer past any command's own read, is refused
    // there, naming the first -- none of its files asked, nothing counted
    // -- and the machine keeps the first. Its contrast: the same version
    // signed following the publication the machine names once read again
    // goes past the check, and the writer asks for its files.
    let _machines = qemu::declared(pushed_to());
    let at = workspace();
    let update = updated(&at, Update::AsBuilt);
    let Started { machine, port } = update.started(&at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    // The one read both begin from.
    assert_eq!(update.report(port).published, None);
    let (published, publication) = update.publishing(port).ended(Timeout::Scenario);
    assert!(published, "{publication}");
    let first = update.report(port);
    let taken = first.published.clone().expect("the publication taken");
    assert_eq!(
        (
            first.version.as_str(),
            taken.by.as_str(),
            taken.version.as_str()
        ),
        (update.after.as_str(), "tester", update.after.as_str())
    );
    assert_eq!(taken.statement, update.pushed_statement());
    let (version, read_before) = update.signed_newer(None);
    let (verdict, asked) = update.pushed_by_hand(port, (&version, &read_before));
    let naming = format!(
        "{version} was signed following no publication, and tester published {} at ",
        update.after
    );
    assert!(
        matches!(&verdict, Ok(Verdict::Refused { said }) if said.starts_with(&naming)),
        "{verdict:?}"
    );
    assert_eq!(asked, [], "files asked of a publication refused");
    let refused = plain(&machine.waiting_for(
        "an entry of update-superseded",
        Timeout::Answer.duration(),
        |said| has_entry(&plain(said), "update-superseded", &[&version, "tester"]),
    ));
    assert_eq!(writes_said(&refused), 1, "{}", tail(&refused));
    let kept = update.report(port);
    assert_eq!(
        (kept.version, kept.published),
        (first.version, Some(taken.clone()))
    );
    // The contrast: read again, past the check -- its files asked, of
    // which none is handed over by hand.
    let (version, read_again) = update.signed_newer(Some(taken.statement));
    let (verdict, asked) = update.pushed_by_hand(port, (&version, &read_again));
    assert!(!asked.is_empty(), "{verdict:?}");
    assert!(
        matches!(&verdict, Err(why) if why.contains("no file is handed over by hand")),
        "{verdict:?}"
    );
}

#[test]
fn a_publication_cut_off_while_it_pushes_and_run_again_goes_on_where_the_machine_is() {
    // Decision 0098: the run ended as an administrator's interrupt ends it
    // once it began pushing the barrier -- what the machine was sent of its
    // system kept and taken up (0067 as amended 2026-12-25), or written
    // whole where it had all of it -- and run again:
    // it waits for what the machine runs, pushes only the hops it still
    // needs, and ends on the version asked for.
    let _machines = qemu::declared(pushed_to());
    let at = workspace();
    let (update, barrier) = a_generation_behind(&at);
    let Started { machine, port } = update.started(&at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let publishing = update.publishing(port);
    let pushing = format!("Push {barrier} to flipped");
    // The publication writes what it says to a file beside the project's:
    // looked at again each time the kernel says a file there was written.
    assert!(
        atomos_testkit::watched::until(&update.second, Timeout::Scenario.duration(), || {
            publishing.said().contains(&pushing)
        }),
        "never began pushing:\n{}",
        publishing.said()
    );
    let cut = publishing.cut_off();
    assert!(!cut.contains("marked good\n"), "{cut}");
    let again = update.publishing(port);
    let ended = starting(&update.after);
    let (said, from) = reported_once_started(
        &machine,
        (&ended, "TESTD broken summary"),
        Timeout::Scenario.duration() * 2,
    );
    // The barrier written once -- by the run cut off, where it had all of
    // it, or by the run again -- and the version after it once.
    assert_eq!(writes_said(&said), 2, "{}", tail(&said));
    // The receiver of the push cut off said what it held as it ended, as
    // each of the run again did (measurement 0240, amended 2026-12-26).
    let (_, receivers) = each_instance_said_what_it_held(&machine);
    assert!(
        receivers >= 2,
        "{receivers} receivers for a push cut off and one again"
    );
    assert!(said.contains(&starting(&barrier)), "{}", tail(&said));
    let booted = of_the_start(&said, &ended, from);
    held_with_the_updater(&booted, &UPDATED);
    broke_as_it_should(&booted, &machine, &[]);
    let (published, publication) = again.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    assert!(
        publication.contains(&format!("flipped runs {}, marked good", update.after)),
        "{publication}"
    );
}

/// The files of `update`'s version the publication keeps once it laid it,
/// beside the machine's keys, and where the build put them: its system,
/// its verity partition and its UKI.
fn kept_parts_of(update: &Updated) -> ([PathBuf; 3], [u64; 3]) {
    let kept = update.second.join("keys/published").join(&update.after);
    let files = ["root.raw", "root-verity.raw", "efi"]
        .map(|extension| kept.join(format!("{}.{extension}", update.after)));
    let sizes = ["root.raw", "root-verity.raw", "efi"].map(|extension| {
        std::fs::metadata(update.image.with_extension(extension))
            .expect("a part of the build")
            .len()
    });
    (files, sizes)
}

/// `update` pushed to the machine behind `port` through a line cut once
/// it carried half the system: the publication ended, unpublished, and the
/// machine's writer said it kept what it wrote. What the machine said.
fn cut_in_its_system(update: &Updated, machine: &Machine, port: u16) -> String {
    let (_, [system, ..]) = kept_parts_of(update);
    let line = Line::start(port, Some(system / 2));
    let (published, publication) = update.publishing(line.port()).ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(
        line.carried().contains(&(system / 2)),
        "{:?}",
        line.carried()
    );
    let kept = format!("asking for the {}.root.raw, cut after ", update.after);
    let said = plain(&machine.waiting_for(
        &format!("{kept:?}"),
        Timeout::Answer.duration(),
        |said| plain(said).contains(&kept),
    ));
    assert!(said.contains(&kept), "{}", tail(&said));
    said
}

/// What `update`'s publication said it handed over of its system past the
/// beginning the machine holds: the bytes held, and those left.
fn taken_up_at(publication: &str, update: &Updated, system: u64) -> (u64, u64) {
    let file = format!("{}.root.raw", update.after);
    let said = publication
        .lines()
        .find_map(|line| {
            line.split_once("flipped holds the first ")
                .map(|(_, said)| said.to_owned())
        })
        .unwrap_or_else(|| panic!("nothing taken up:\n{publication}"));
    let held = format!(" of the {system} bytes of {file}: the ");
    let (first, rest) = said.split_once(&held).unwrap_or_else(|| panic!("{said:?}"));
    let left = rest
        .strip_suffix(" left alone are handed over")
        .unwrap_or_else(|| panic!("{said:?}"));
    (
        first.parse().expect("a byte"),
        left.parse().expect("a count"),
    )
}

/// Verifies: REQ-UPDATE-218, REQ-UPDATE-219, REQ-UPDATE-220, REQ-UPDATE-222, REQ-UPDATE-228. Technique: fault-injection, scenario. Oracle: observation.
#[test]
fn a_push_whose_line_is_cut_in_its_system_is_taken_up_and_the_rest_alone_carried() {
    // Decisions 0067 and 0098 as amended 2026-12-25 (D-20261224-0545-5):
    // the line between the publication and the machine cut once it carried
    // half the system -- the writer keeps what it wrote, synced and noted
    // on the ESP, and nothing starts the slot -- and the publication run
    // again: the machine asks for the system from where it holds it, the
    // publication says so, and the line carries the rest, the verity
    // partition, the UKI and the conversation around them alone, counted
    // at the line. The version is written once, starts and is marked good,
    // every claim holding.
    let _machines = qemu::declared(pushed_to());
    let at = workspace();
    let update = updated(&at, Update::AsBuilt);
    let Started { machine, port } = update.started(&at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let said = cut_in_its_system(&update, &machine, port);
    assert_eq!(writes_said(&said), 0, "{}", tail(&said));
    let (_, [system, verity, uki]) = kept_parts_of(&update);
    let line = Line::start(port, None);
    let publishing = update.publishing(line.port());
    let ended = starting(&update.after);
    let (said, from) = reported_once_started(
        &machine,
        (&ended, "TESTD summary"),
        Timeout::Scenario.duration() * 2,
    );
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    let (held, left) = taken_up_at(&publication, &update, system);
    assert!(held > 0 && held <= system / 2, "{held} of {system}");
    assert_eq!(held + left, system);
    assert!(
        said.contains(&format!(
            "the system of {} was taken up at byte {held}",
            update.after
        )),
        "{}",
        tail(&said)
    );
    // Counted at the line: the push's connection carried the rest and the
    // two other parts, framed in pieces and in TLS's records -- 24 bytes
    // a record of 16 KiB at most, 4 a piece of a mebibyte -- and the
    // conversation around them, never the system's beginning again.
    let carried = line.carried().into_iter().max().expect("a connection");
    let files = left + verity + uki;
    assert!(
        carried >= files && carried <= files + files / 256 + (1 << 20),
        "{carried} carried for {files} bytes of files"
    );
    assert_eq!(writes_said(&said), 1, "{}", tail(&said));
    // Both writers -- the one cut in the system, and the one that read its
    // beginning back and wrote the rest -- wrote and read the slot past the
    // page cache (measurement 0371): each held at most what the
    // requirements count a slot written by beside its UKI, as every other
    // part of the updater held its own (measurement 0240).
    let (judged, _) = each_instance_said_what_it_held(&machine);
    let _shares = every_part_within_its_share(
        &held_as_its_units_stopped(&judged, "pushed"),
        "pushed",
        &[UPDATER, PUSHES, SLOT_WRITTEN],
        std::fs::metadata(&update.image)
            .expect("the UKI pushed")
            .len(),
    );
    let booted = of_the_start(&said, &ended, from);
    held_with_the_updater(&booted, &UPDATED);
    every_claim_it_makes_about_itself(&booted, &[], 20);
    marked_good(&publication, &update);
}

/// That `publication` says the machine runs `update`'s version, marked
/// good.
fn marked_good(publication: &str, update: &Updated) {
    assert!(
        publication.contains(&format!("flipped runs {}, marked good", update.after)),
        "{publication}"
    );
}

/// The byte at `at` of the file at `path` changed, or changed back.
fn flipped_at(path: &Path, at: u64) {
    use std::os::unix::fs::FileExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("the publication's copy");
    let mut byte = [0u8];
    file.read_exact_at(&mut byte, at).expect("read");
    byte[0] ^= 0xff;
    file.write_all_at(&byte, at).expect("written");
    file.sync_all().expect("synced");
}

/// The SHA-256 of the file at `path`, read whole, as the writer hashes
/// what came of a part.
fn hashed(path: &Path) -> String {
    let mut hashing = atomos_cryptography::digest::Hashing::content();
    let mut file = std::fs::File::open(path).expect("the publication's copy");
    hashing.update_from(&mut file).expect("read");
    atomos_hexadecimal::encode(hashing.finish())
}

/// The writer's refusal of a system taken up at byte `from` whose whole
/// hashed to `came` where the manifest says `said`, as the publication
/// shows the machine's words for `update`: the writer's own error, said
/// as the writer says it, quoted as every text of another is (§6b).
fn refused_for_its_bytes(update: &Updated, from: u64, came: &str, said: &str) -> String {
    let refusal = atomos_update::written::Error::Resumed {
        part: "system",
        from,
        source: Box::new(atomos_update::written::Error::Unheld(
            atomos_update::esp::Unheld::Hash {
                part: "system",
                came: came.to_owned(),
                said: said.to_owned(),
            },
        )),
    };
    format!(
        "flipped could not write {}: {}",
        update.after,
        atomos_terminal_text::Foreign::new(atomos_error::said(&refusal).as_bytes()).quoted()
    )
}

/// Verifies: REQ-UPDATE-221, REQ-UPDATE-222, REQ-UPDATE-228. Technique: fault-injection, scenario. Oracle: observation.
#[test]
fn a_rest_changed_under_the_same_name_is_refused_never_stitched_and_written_whole_after() {
    // Decision 0067 as amended 2026-12-25: the line cut in the system, and
    // the publication's own copy of the system changed past the cut before
    // it runs again, under the same name and manifest -- the machine takes
    // its beginning up, the whole is not the manifest's, and it is refused:
    // the slot cleared, nothing written, nothing started, and the version
    // not noted as one not to be taken again. The copy mended, the
    // publication run a third time: the system asked from its start,
    // written whole, started and marked good.
    let _machines = qemu::declared(pushed_to());
    let at = workspace();
    let update = updated(&at, Update::AsBuilt);
    let Started { machine, port } = update.started(&at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let ran = update.report(port);
    assert_eq!(ran.version, update.before);
    cut_in_its_system(&update, &machine, port);
    let ([kept, ..], [system, ..]) = kept_parts_of(&update);
    let signed = hashed(&kept);
    flipped_at(&kept, system - 1);
    let changed = hashed(&kept);
    let (published, publication) = update.publishing(port).ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    // Refused for its cause alone: the whole the rest made hashes to the
    // changed copy's SHA-256, where the manifest says the copy's as it was
    // signed -- words no other refusal says, the bytes on both sides
    // computed here.
    let (from, _) = taken_up_at(&publication, &update, system);
    assert!(
        publication.contains(&refused_for_its_bytes(&update, from, &changed, &signed)),
        "{publication}"
    );
    // The machine's own record of it, and the machine as it was: the
    // version it ran, by its root hash, nothing written and nothing
    // waiting to start. The publication itself is the one it took last,
    // recorded as a push of it passed the brake, before a byte was written
    // (`atomos_update::published`), which the push after it continues.
    let unwritten = plain(&machine.waiting_for(
        "an entry of update-not-written",
        Timeout::Answer.duration(),
        |said| has_entry(&plain(said), "update-not-written", &[&changed, &signed]),
    ));
    assert_eq!(writes_said(&unwritten), 0, "{}", tail(&unwritten));
    let kept_running = update.report(port);
    assert_eq!(
        (
            kept_running.version,
            kept_running.root_hash,
            kept_running.pending,
            kept_running
                .published
                .map(|taken| (taken.statement, taken.by, taken.version))
        ),
        (
            ran.version,
            ran.root_hash,
            None,
            Some((
                update.pushed_statement(),
                "tester".to_owned(),
                update.after.clone()
            ))
        )
    );
    flipped_at(&kept, system - 1);
    assert_eq!(hashed(&kept), signed);
    let publishing = update.publishing(port);
    let ended = starting(&update.after);
    let (said, from) = reported_once_started(
        &machine,
        (&ended, "TESTD summary"),
        Timeout::Scenario.duration() * 2,
    );
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    assert!(
        !publication.contains("flipped holds the first "),
        "{publication}"
    );
    assert_eq!(writes_said(&said), 1, "{}", tail(&said));
    assert_eq!(said.matches(&ended).count(), 1, "{}", tail(&said));
    // Each of the three pushes -- half the system, its rest refused, the
    // whole -- and every other part of the updater said what it held at
    // most as it ended, within what the requirements count it by
    // (measurement 0240), the writer of half a system among them: each
    // writer wrote and read the slot past the page cache (measurement
    // 0371), the one whose rest was refused its beginning too.
    let (judged, _) = each_instance_said_what_it_held(&machine);
    let _shares = every_part_within_its_share(
        &held_as_its_units_stopped(&judged, "pushed"),
        "pushed",
        &[UPDATER, PUSHES, SLOT_WRITTEN],
        std::fs::metadata(&update.image)
            .expect("the UKI pushed")
            .len(),
    );
    let booted = of_the_start(&said, &ended, from);
    held_with_the_updater(&booted, &UPDATED);
    every_claim_it_makes_about_itself(&booted, &[], 20);
    marked_good(&publication, &update);
}

#[test]
fn a_publication_for_another_machine_is_refused_by_its_key_and_by_the_machine_s_receiver() {
    // Decision 0098, the machine's identity: a publication of another
    // machine of the project, sent to this one's address, meets a receiver
    // whose key is not the one the project made for the machine it is for
    // -- an impostor, to the client -- and goes no further than the
    // handshake, shown nothing and said nothing. And with the client made
    // to accept this machine's key for the other's, the receiver refuses
    // it all the same: the certificate names the machine it is for, and a
    // machine's receiver admits the administrators for its own name alone. Neither reads a
    // report, nothing is written; the machine runs on, every claim
    // holding, each breaker broke it.
    let _machines = qemu::declared(pushed_to());
    let at = workspace();
    let update = updated_breaking(&at, Update::AsBuilt, [true, false]);
    let Started { machine, port } = update.started(&at);
    let said = until_said(
        &machine,
        "TESTD broken summary",
        Timeout::Scenario.duration(),
    );
    let (published, publication) = update.publishing_elsewhere(port).ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(
        publication.contains("where the project made"),
        "{publication}"
    );
    assert!(
        !publication.contains("took no certificate of yours"),
        "{publication}"
    );
    assert!(!publication.contains("Push "), "{publication}");
    let (published, publication) = update
        .publishing_elsewhere_unpinned(port)
        .ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(
        // Named as the client knows the machine it addressed: the one the
        // publication is for.
        publication.contains("elsewhere took no certificate of yours for report:elsewhere"),
        "{publication}"
    );
    assert!(!publication.contains("Push "), "{publication}");
    // A while for anything the refusal might have started: an answer's
    // patience waited out, whatever was said by then, or less when a
    // write or a second start is said, which fails at once below. A second
    // start after atomos Setup's, which its stand-in ended by starting the
    // machine again ([`after_sealing`]).
    let again = starting(&update.before);
    let later = plain(
        &machine
            .try_waiting_for(Timeout::Answer.duration(), |said| {
                let said = plain(said);
                writes_said(&said) > 0 || after_sealing(&said).matches(&again).count() > 1
            })
            .unwrap_or_else(|unheard| unheard.said),
    );
    assert_eq!(writes_said(&later), 0, "{}", tail(&later));
    assert_eq!(after_sealing(&later).matches(&again).count(), 1);
    // Each receiver that refused a publication -- a push of nothing -- said
    // what it held as it ended (measurement 0240, amended 2026-12-26).
    let (_, receivers) = each_instance_said_what_it_held(&machine);
    assert!(receivers >= 2, "{receivers} receivers for two publications");
    held_with_the_updater(&said, &["updates:slot"]);
    broke_as_it_should(&said, &machine, &[]);
}

#[test]
fn a_uki_another_project_signed_is_refused_before_anything_is_written() {
    let _machines = qemu::declared(pushed_to());
    // Roadmap M8.51, decision 0078 as amended 2026-12-27: the version
    // pushed is the project's in every way the push checks -- its manifest
    // signed by the administrator, its UKI the one the record holds -- but
    // its UKI is signed by another project's db key. The writer admits the
    // UKI by the db certificates the image it runs names, before the first
    // byte of the slot: refused, saying what it found, nothing written,
    // nothing started again. Technique: breaker. Oracle: what the
    // publication says the machine answered, the console's count of
    // versions written, and the machine running on.
    let at = workspace();
    let update = updated(&at, Update::Foreign);
    let Started { machine, port } = update.started(&at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let (published, publication) = update.publishing(port).ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(
        publication.contains(&format!("flipped refused {}", update.after))
            && publication.contains("signed by another project's key"),
        "{publication}"
    );
    // A second start after atomos Setup's, which its stand-in ended by
    // starting the machine again ([`after_sealing`]).
    let again = starting(&update.before);
    let later = plain(
        &machine
            .try_waiting_for(Timeout::Answer.duration(), |said| {
                let said = plain(said);
                writes_said(&said) > 0 || after_sealing(&said).matches(&again).count() > 1
            })
            .unwrap_or_else(|unheard| unheard.said),
    );
    assert_eq!(writes_said(&later), 0, "{}", tail(&later));
    assert_eq!(
        after_sealing(&later).matches(&again).count(),
        1,
        "{}",
        tail(&later)
    );
}

/// Seconds since 1970, now.
fn now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs(),
    )
    .expect("in range")
}

/// A connection to the receiver behind `port` of the loopback, each read
/// and write waiting an answer's patience at most.
fn connected(port: u16) -> Uninterrupted<TcpStream> {
    Uninterrupted::new(
        TcpStream::connect(("127.0.0.1", port)).expect("connected"),
        Timeout::Answer.duration(),
    )
}

/// What the receiver at the other end of `stream` answers a client that
/// sends `sent` before any handshake: everything it says until it ends.
fn answered_plainly(mut stream: Uninterrupted<TcpStream>, sent: &[u8]) -> Vec<u8> {
    stream.write_all(sent).expect("sent");
    let mut answer = Vec::new();
    // A reset is an end as good as any.
    let _ = stream.read_to_end(&mut answer);
    answer
}

#[test]
fn a_client_without_an_administrator_s_certificate_is_refused_before_any_byte_is_read() {
    // Decision 0098, the receiver: mutual TLS is made before anything of a
    // connection's is read, and a client shows a certificate an admitted
    // administrator's key issued or is shown nothing. A client that speaks
    // the writer's protocol with no TLS at all, and one whose certificate
    // a key the machine does not admit issued under the administrator's
    // own name for the machine's own principal: each refused at the
    // handshake, the refusal in the machine's journal, no writer started,
    // nothing written; the machine runs on, every claim holding, each
    // breaker broke it. The two at once, each its receiver's instance, and
    // each says what it held as it ends.
    let _machines = qemu::declared(pushed_to());
    let at = workspace();
    let update = updated_breaking(&at, Update::AsBuilt, [true, false]);
    let Started { machine, port } = update.started(&at);
    let said = until_said(
        &machine,
        "TESTD broken summary",
        Timeout::Scenario.duration(),
    );
    // The client with no TLS connects first, and says nothing until the
    // stranger was refused: its receiver waits for its first byte the
    // while.
    let plainly = connected(port);
    // A stranger's certificate, held to the machine's own key: the
    // handshake ends on the client's side, and its first read meets the
    // receiver's refusal.
    let pin = Pin::read(
        &std::fs::read_to_string(
            update
                .second
                .join("atomos.project.keys/receiver-flipped.pem"),
        )
        .expect("the receiver's key, as the project made it"),
    )
    .expect("a pin");
    let stranger = atomos_vault::administrator::PrivateKey::generate().expect("a key");
    let credential = atomos_vault::administrator::admission::issued(
        &stranger,
        &Asked {
            administrator: "tester",
            principal: "update:flipped",
            from: now() - 300,
            until: now() + 600,
        },
    )
    .expect("issued");
    let read = Pinned::new(&pin, &credential, Checked::Not(Unchecked::TestAuthority))
        .expect("a client")
        .connect("flipped", connected(port))
        .map(|mut tls| tls.read_to_end(&mut Vec::new()));
    assert!(matches!(read, Err(_) | Ok(Err(_))), "{read:?}");
    // No handshake: at most a TLS alert record (content type 21), never a
    // line of the writer's.
    let answer = answered_plainly(plainly, b"manifest\n");
    assert!(
        answer.first().is_none_or(|kind| *kind == 21),
        "{:?}",
        String::from_utf8_lossy(&answer)
    );
    // Both refusals in the journal, and nothing after them: the receiver's
    // entries found by their message (decision 0256).
    let refusals = |said: &str| entries(said, "receiver-refused-connection").count();
    let later = plain(&machine.waiting_for(
        "two entries of receiver-refused-connection",
        Timeout::Answer.duration(),
        |said| refusals(&plain(said)) >= 2,
    ));
    assert_eq!(refusals(&later), 2, "{}", tail(&later));
    assert!(
        entries(&later, "push-received").next().is_none(),
        "{}",
        tail(&later)
    );
    assert_eq!(writes_said(&later), 0, "{}", tail(&later));
    // The two at once: both receivers started before either refused.
    let started = format!(
        "systemd[1]: Started {}",
        RECEIVER.trim_end_matches(".service")
    );
    let second_started = later.match_indices(&started).nth(1).map(|(at, _)| at);
    let first_refused = later.find("[receiver-refused-connection] ");
    assert!(
        matches!((second_started, first_refused), (Some(both), Some(refused)) if both < refused),
        "the two clients' receivers did not run at once:\n{}",
        tail(&later)
    );
    // Each of the two said what it held as it ended, by its own name, and
    // held no more than a push's share counts each of the socket's
    // connections that never authenticates by (measurement 0240, amended
    // 2026-12-26).
    let (judged, receivers) = each_instance_said_what_it_held(&machine);
    assert_eq!(receivers, 2, "two receivers for two clients");
    let receiver = RECEIVER.trim_end_matches(".service");
    let held = held_as_its_units_stopped(&judged, "strangers");
    let strangers: Vec<(&str, u64)> = held
        .of("unit")
        .filter(|(unit, _)| unit.starts_with(receiver))
        .collect();
    assert_eq!(strangers.len(), 2, "{strangers:?}");
    for (unit, bytes) in strangers {
        assert!(
            bytes <= STRANGER + STRANGER.div_ceil(4),
            "{unit} held {bytes}, more than a stranger's {STRANGER} and a quarter"
        );
    }
    held_with_the_updater(&said, &["updates:slot"]);
    broke_as_it_should(&said, &machine, &[]);
}

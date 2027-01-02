// SPDX-License-Identifier: Apache-2.0

//! A machine's journal shipped, stage 3 (roadmap M7.5, decision 0122): a
//! booted machine sends what journald writes to a receiver of the test's
//! own over mutual TLS -- refused by one that admits another project's
//! clients alone, refusing one another authority certified though its
//! store trusts that authority, taken from its first entry by the project's
//! own receiver, and taken whole after the receiver went away and came
//! back, where it was staying on it -- the WLAN it joined, which the test
//! stands for, its access point, the lease and the router there, and its
//! lease on its wire (roadmap M7.140, REQ-OBSERVE-394) -- and its metrics
//! (roadmap M7.2): the brake's families, read from its provider by
//! `io.systemd.Metrics`, taken by the same receiver, and a provider whose
//! replies are no reading said as a finding, nothing of it shipped.

use std::num::NonZeroU64;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_config::schema::telemetry::{BRAKE, SECURITY_UNIT};
use atomos_node::otlp::metrics::{self, Data, Number, Request};
use atomos_node::otlp::{Record, Value};
use atomos_node::records::UID;
use atomos_node::settings::{FILE, SECURITY_FILE};
use atomos_node::sources::{NODE, SERVICE};
use atomos_qemu::machine;
use atomos_testkit::qemu::{self, Machine, Machines, Said, plain, workspace};
use atomos_testkit::received::Received;
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    every_claim_it_makes_about_itself, it_handed_over, nothing_failed_to_start, reported, tail,
};
use crate::acceptance::login::logged_in_as;
use crate::acceptance::pooled::as_root;
use crate::acceptance::shipped::{
    RESUMED, WAITED, another_project_s_root, as_the_journal_holds, attribute, away_and_back,
    certified_by_the_world, each_runs_confined, every_record_is_an_event_of,
    every_request_names_the_machine, integer_attribute, refused_within, securing_built,
    shipper_said, shipping_built_on_a_wlan, shipping_started, shipping_started_on_a_wlan,
    taken_until, where_it_was_stays_on_it,
};

/// The memory the shipping machine is given, in mebibytes.
const MEMORY: NonZeroU64 = machine::mebibytes(2048);

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_machine_ships_its_journal_and_metrics_and_loses_no_line_while_its_receiver_is_away() {
    // Roadmap M7.5, decision 0122, on a booted machine: the build issues the
    // machine a certificate of its project's internal CA, which the keyring
    // gives atomos-node as it starts; the shipper reads journald's files
    // where they lie and sends their entries over mutual TLS to the
    // receiver the project names by its name -- the test's own, on the
    // host, which the test image names it at for the shipper's unit --
    // certified by the project's CA, the one authority the shipper takes it by
    // (decision 0122, item 7, as amended on 2026-12-23). A receiver that
    // admits another project's clients alone refuses it, and nothing is
    // taken; one the test world's authority certified -- which the test
    // image's shipper's store is told, beside the machine's own -- is
    // refused by the shipper, and nothing reaches it; the project's own,
    // admitting the project's clients, takes the journal from its first
    // entry. Away, and the machine writes on meanwhile, and back on the
    // same port: every entry arrives, journald's numbers one run from the
    // first to the last in every sequence.
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    let at = workspace();
    let (world, world_key) = certified_by_the_world();
    let elsewhere = another_project_s_root();
    let mut received =
        Received::start(world.as_bytes(), world_key.as_bytes(), elsewhere.as_bytes());
    let built = shipping_built_on_a_wlan(&at, received.address().port());
    let (certificate, key) = &built.receiver;
    received.asking(certificate.as_bytes(), key.as_bytes(), elsewhere.as_bytes());

    let booting = std::time::Instant::now();
    let (machine, port) = shipping_started_on_a_wlan(&at, &built);

    // Refused: the machine shows a certificate no root of the receiver's
    // issued, and the receiver takes nothing -- until it asks for one of
    // the project's, on the port the machine was built with.
    let refused_after = refused_within(&received, &machine, (0, Timeout::Boot.duration()));
    assert_eq!(
        received.bodies(atomos_node::settings::LOGS),
        Vec::<(u16, Vec<u8>)>::new(),
        "a receiver that admits another project's clients took a request"
    );
    // Refusing: the receiver shows the test world's certificate for its
    // name, which the shipper's store would take, and admits the
    // project's clients -- and the shipper ends the handshake, as it takes
    // the receiver by the project's root alone: twice, as one connection
    // may have begun its handshake before the receiver changed.
    let refusals = received.refused() + 1;
    received.asking(
        world.as_bytes(),
        world_key.as_bytes(),
        built.roots.as_bytes(),
    );
    let refusing_after = refused_within(&received, &machine, (refusals, Timeout::Boot.duration()));
    assert_eq!(
        received.bodies(atomos_node::settings::LOGS),
        Vec::<(u16, Vec<u8>)>::new(),
        "the shipper sent its journal to a receiver another authority certified"
    );
    let refusals = received.refused();
    received.asking(
        certificate.as_bytes(),
        key.as_bytes(),
        built.roots.as_bytes(),
    );

    let said = machine
        .until(
            &["TESTD summary", "Reached target multi-user.target"],
            Timeout::Boot.duration(),
        )
        .plain();
    let booted_after = booting.elapsed();
    it_handed_over(&said);
    nothing_failed_to_start(&said, &machine);
    the_shipper_s_confinement_answered(&said);
    every_claim_it_makes_about_itself(&said, &[], 20);

    // Taken: the journal from its first entry, and the shipper's notice
    // that the receiver takes it again -- after the warning it wrote while
    // it was refused.
    let (before, taken_after) = taken_until(
        &received,
        &machine,
        Timeout::Boot.duration(),
        ("the receiver takes the journal again", |records: &[_]| {
            !shipper_said(records, RESUMED).is_empty()
        }),
    );
    it_said_it_waited_before_it_was_taken(&before);
    every_request_names_the_machine(&received);

    let root_key = at.join("keys/ssh-root");
    let (away, caught_up) = away_and_back(&mut received, &machine, before.len(), (port, &root_key));
    // Every entry the journal holds that the shipper's own selection lets
    // leave the machine, taken exactly once -- read as root, by the key the
    // build made it (Q-178).
    let (taken, kept) = as_the_journal_holds(&received, &machine, port, &root_key);
    // Where it was stays on it: the WLAN it joined, its access point, the
    // lease and the router there, and its lease on its wire -- each said
    // by lines of its journal that today's selection would send, and named
    // by no record taken (decision 0160, REQ-OBSERVE-394).
    let learnt = where_it_was_stays_on_it(&received, &machine);

    metered_and_broken(&received, &machine, port, &root_key);
    every_request_coded(&received);
    eprintln!(
        "shipped: refused {refusals} times, the first {refused_after:?} after the start, \
         refusing the world's receiver {refusing_after:?} after it stood; booted after \
         {booted_after:?}; taken {taken_after:?} after its summary; away \
         {away:?}, caught up {caught_up:?} after it was back; {taken} entries taken, \
         {kept} kept on the machine; {learnt} lines naming where it was"
    );
}

/// The shipper warned that the receiver did not take the journal before its
/// notice that the receiver takes it again, among the records `before` the
/// receiver took. By the journal's own order, not by two clocks: the
/// receiver took nothing until it admitted the project's clients, and
/// refused the shipper before that, so the shipper waited from its first
/// failure to the notice, one stretch its warning opens -- whatever failure
/// began it, as the network not yet up at the boot may, the warning naming
/// the first one's cause.
fn it_said_it_waited_before_it_was_taken(before: &[Record]) {
    let resumed = before
        .iter()
        .position(|record| !shipper_said(std::slice::from_ref(record), RESUMED).is_empty())
        .expect("the notice the wait ended on");
    assert!(
        !shipper_said(before.get(..resumed).unwrap_or_default(), WAITED).is_empty(),
        "the shipper said nothing of the receiver that refused it before it took the journal \
         again: {:?}",
        shipper_said(before, WAITED)
    );
}

/// That the booted machine, which said `said`, answered both claims of
/// the journal shipper's confinement.
fn the_shipper_s_confinement_answered(said: &Said) {
    for claim in [
        "hardening:confined/atomos-node-journal.service",
        "hardening:running/atomos-node-journal.service",
    ] {
        assert!(
            reported(said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(said)
        );
    }
}

/// Every request the booted machine sent to `received` -- its journal's and
/// its readings' -- came coded as its shipper codes them, Zstandard to the
/// project's own receiver (roadmap M7.72), and was taken decoded.
fn every_request_coded(received: &Received) {
    for path in [atomos_node::settings::LOGS, atomos_node::settings::METRICS] {
        let codings = received.codings(path);
        assert!(
            !codings.is_empty()
                && codings
                    .iter()
                    .all(|coding| coding.is_some_and(|coding| coding.word() == "zstd")),
            "{path}: {codings:?}"
        );
    }
}

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_machine_sends_its_security_receiver_a_logon_classed_by_ocsf_and_nothing_else() {
    // Roadmap M7.55, decision 0356, on a booted machine: the project names
    // a security receiver beside its journal's -- the test's own SIEM, on
    // the host too, certified by the project's CA as the journal's is --
    // and acknowledges the finding that it keeps the machine's security
    // evidence beyond the project's retention. Each receiver is sent by a
    // shipper unit of its own. Root logs in over ssh, and logind says the
    // session's start: the SIEM takes it as an OCSF Authentication logon
    // of root's, and nothing that is no security event -- not one of the
    // shippers' own lines -- while the journal's receiver goes on taking
    // the whole journal, the logon too.
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    let at = workspace();
    let (world, world_key) = certified_by_the_world();
    let elsewhere = another_project_s_root();
    let received = Received::start(world.as_bytes(), world_key.as_bytes(), elsewhere.as_bytes());
    let siem = Received::start(world.as_bytes(), world_key.as_bytes(), elsewhere.as_bytes());
    let built = securing_built(&at, received.address().port(), siem.address().port());
    let (certificate, key) = &built.receiver;
    received.asking(
        certificate.as_bytes(),
        key.as_bytes(),
        built.roots.as_bytes(),
    );
    let (certificate, key) = built
        .siem
        .as_ref()
        .expect("the security receiver's certificate");
    siem.asking(
        certificate.as_bytes(),
        key.as_bytes(),
        built.roots.as_bytes(),
    );

    let (machine, port) = shipping_started(&at, &built, &[]);
    let said = machine
        .until(
            &["TESTD summary", "Reached target multi-user.target"],
            Timeout::Boot.duration(),
        )
        .plain();
    it_handed_over(&said);
    nothing_failed_to_start(&said, &machine);
    each_runs_confined(
        &said,
        &[
            "atomos-node-journal.service",
            "atomos-node-security.service",
        ],
    );
    every_claim_it_makes_about_itself(&said, &[], 20);
    let (_, journal_after) = taken_until(
        &received,
        &machine,
        Timeout::Boot.duration(),
        (
            "the journal's receiver takes the journal",
            |records: &[_]| !records.is_empty(),
        ),
    );

    // Root logs in: what the journal's receiver took is the journal, and
    // the SIEM takes the logon logind says of it.
    let (taken, kept) = as_the_journal_holds(&received, &machine, port, &at.join("keys/ssh-root"));
    let logon = |record: &atomos_node::otlp::Record| {
        integer_attribute(record, "ocsf.class_uid") == Some(3002)
            && integer_attribute(record, "ocsf.activity_id") == Some(1)
            && attribute(record, "ocsf.user.name") == Some("root")
    };
    let (events, siem_after) = taken_until(
        &siem,
        &machine,
        Timeout::Boot.duration(),
        ("the SIEM takes root's logon", |records: &[_]| {
            records.iter().any(logon)
        }),
    );
    every_request_names_the_machine(&siem);
    // Nothing that is no security event; and each the journal's receiver
    // takes too, by the entry's name.
    every_record_is_an_event_of(&events, 3002);
    let (_, both_after) = taken_until(
        &received,
        &machine,
        Timeout::Boot.duration(),
        (
            "the journal's receiver takes the SIEM's events",
            |records: &[_]| {
                events.iter().all(|event| {
                    records
                        .iter()
                        .any(|record| attribute(record, UID) == attribute(event, UID))
                })
            },
        ),
    );
    eprintln!(
        "secured: the journal's receiver took its first record {journal_after:?} after the \
         summary, {taken} entries, {kept} kept on the machine; the SIEM took root's logon \
         {siem_after:?} after the login, {} events, the journal's receiver each {both_after:?} \
         after",
        events.len()
    );
}

/// Why the machine whose shipper's profile the test makes refuse is judged
/// by its journal: the kernel's records of those refusals come while the
/// console prints the lines of the commands that provoke them, where one
/// half written takes a record into it, never a line the judge can take for
/// the kernel's -- and the journal keeps each on a line of its own.
const PROVOKED_BY_THE_JOURNAL: &str = "a shipper refused by its own profile, whose kernel records \
                                       the console shows inside the lines of what provoked them";

#[test]
fn the_security_shipper_s_enforced_profile_refuses_it_a_file_outside_its_own() {
    // Roadmap M4.9 and M7.55, the breaker of the security shipper's
    // enforced profile (D-20261230-0038-3), by its effect on the booted
    // machine of the test above: a process put under the shipper's profile
    // as systemd puts the shipper (`AppArmorProfile=`) reads the shipper's
    // own settings, which the profile grants it, and is refused the
    // journal shipper's beside them -- a file outside its own, which root
    // could read and the profile alone refuses --, and the kernel records
    // that refusal by the profile's name and the file's.
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    let at = workspace();
    let (world, world_key) = certified_by_the_world();
    let elsewhere = another_project_s_root();
    let received = Received::start(world.as_bytes(), world_key.as_bytes(), elsewhere.as_bytes());
    let siem = Received::start(world.as_bytes(), world_key.as_bytes(), elsewhere.as_bytes());
    let built = securing_built(&at, received.address().port(), siem.address().port());
    let (mut machine, port) = shipping_started(&at, &built, &[]);
    // The refusals the test provokes, its profile's alone: excused at the
    // machine's end, and none at all failing the test.
    let profile = SECURITY_UNIT.trim_end_matches(".service");
    machine.provoking(profile);
    machine.judged_by_its_journal(PROVOKED_BY_THE_JOURNAL);
    let said = machine
        .until(
            &["TESTD summary", "Reached target multi-user.target"],
            Timeout::Boot.duration(),
        )
        .plain();
    each_runs_confined(&said, &[SECURITY_UNIT]);
    let root = at.join("keys/ssh-root");
    let under_its_profile = |file: &str| {
        logged_in_as(
            "root",
            port,
            &root,
            &format!(
                "systemd-run --wait --pipe --quiet --collect \
                 --property=AppArmorProfile={profile} /usr/bin/cat {file}"
            ),
        )
    };
    let (read, own) = under_its_profile(SECURITY_FILE);
    assert!(
        read,
        "the shipper's profile refused it its own settings, {SECURITY_FILE}:\n{own}"
    );
    let (read, other) = under_its_profile(FILE);
    assert!(
        !read && other.contains("Permission denied"),
        "the shipper's profile let it read {FILE}, the journal shipper's:\n{other}"
    );
    let denied = as_root(
        port,
        &root,
        "journalctl --boot --no-pager --output=cat | grep -F 'apparmor=\"DENIED\"' || true",
    );
    assert!(
        denied.lines().any(|line| {
            line.contains(&format!("profile=\"{profile}\""))
                && line.contains(&format!("name=\"{FILE}\""))
        }),
        "the kernel recorded no refusal of {FILE} by {profile}'s profile:\n{denied}"
    );
    // Shut down, so that the journal judged at its end holds the refusals
    // whole.
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// Metered (roadmap M7.2), on the machine `machine` that ships to
/// `received`, through `port` as root with `key`: what it says of it.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn metered_and_broken(received: &Received, machine: &Machine, port: u16, key: &Path) {
    // Metered (roadmap M7.2): the brake's families, read by the metrics
    // shipper from the brake's provider -- an instance of its unit, in its
    // sandbox, for each connection its socket accepts -- taken by the same
    // receiver, each reading saying the brake answered. Then how long one
    // reading of the provider takes on the booted machine, sandbox and all,
    // beside a call of a service that is running already.
    let metered_after = metered_until(received, machine, "the brake's families", |request| {
        source_answered(request, BRAKE.interface) == Some(true)
            && brake_s(request).is_some_and(|names| {
                ["LedgerEntries", "ClockAnchored", "Enforced"]
                    .iter()
                    .all(|member| names.contains(&format!("{}.{member}", BRAKE.interface)))
            })
    });
    let (provided, resident) = read_per_connection(port, key);
    // The breaker: the socket at the brake's name made one of PID1's own,
    // which speaks Varlink to anyone but no io.systemd.Metrics -- its
    // replies are no reading. The shipper says so once, at error, ships
    // nothing of it, and each reading says the brake did not answer.
    let socket = atomos_metrics::socket(BRAKE.interface);
    let (broken, why) = logged_in_as(
        "root",
        port,
        key,
        &format!(
            "systemctl stop {}.socket && ln -sf {FOREIGN} {}",
            BRAKE.unit,
            socket.display()
        ),
    );
    assert!(broken, "the brake's socket was not replaced: {why}");
    let (_, found_after) = taken_until(
        received,
        machine,
        Timeout::Boot.duration(),
        (
            "the shipper's finding of the brake's replies",
            |records: &[_]| {
                !said_by_anyone(records, &format!("{}{REFUSED}", BRAKE.interface)).is_empty()
            },
        ),
    );
    let unread_after = metered_until(
        received,
        machine,
        "a reading without the brake",
        |request| source_answered(request, BRAKE.interface) == Some(false),
    );
    // Nothing of the brake in any reading that says it did not answer.
    for request in metered(&received.bodies(atomos_node::settings::METRICS)) {
        if source_answered(&request, BRAKE.interface) == Some(false) {
            assert_eq!(
                brake_s(&request),
                None,
                "a reading the brake did not answer carried it"
            );
        }
    }
    eprintln!(
        "metered: the brake's families taken {metered_after:?} after the journal was held; a \
         reading of its provider {provided:?} on average, a resident service's {resident:?}; \
         the breaker found {found_after:?} after it was made, a reading without it \
         {unread_after:?} after"
    );
}

/// A socket PID1 listens on itself, open to every account, that speaks
/// Varlink but no `io.systemd.Metrics`: the breaker's.
const FOREIGN: &str = "/run/systemd/userdb/io.systemd.DynamicUser";

/// What the shipper says, at error, of a provider whose replies are no
/// reading, after its interface.
const REFUSED: &str = "'s replies are no reading atomos reads, and none of them is shipped";

/// How many readings of a provider [`read_per_connection`] times.
const READINGS: u32 = 20;

/// The records of `records` whose text holds `text`, whoever said them:
/// the metrics shipper's own lines are shipped with the journal.
fn said_by_anyone<'a>(
    records: &'a [atomos_node::otlp::Record],
    text: &str,
) -> Vec<&'a atomos_node::otlp::Record> {
    records
        .iter()
        .filter(|record| match &record.body {
            Value::String(said) => said.contains(text),
            Value::Bytes(said) => String::from_utf8_lossy(said).contains(text),
            // A number is no text: none holds `text`.
            Value::Int(_) => false,
        })
        .collect()
}

/// Every reading of `bodies` -- what a receiver took at
/// `atomos_node::settings::METRICS` -- that it took with 200, in order.
fn metered(bodies: &[(u16, Vec<u8>)]) -> Vec<Request> {
    bodies
        .iter()
        .filter(|(status, _)| *status == 200)
        .map(|(_, body)| metrics::read(body).expect("a reading the shipper wrote"))
        .collect()
}

/// The names of the brake's metrics in `request`, where it carries the
/// brake's resource.
fn brake_s(request: &Request) -> Option<Vec<String>> {
    request
        .resources
        .iter()
        .find(|resource| {
            resource.attributes.iter().any(|(name, value)| {
                name == SERVICE && *value == Value::String(BRAKE.interface.to_owned())
            })
        })
        .map(|resource| {
            resource
                .metrics
                .iter()
                .map(|metric| metric.name.clone())
                .collect()
        })
}

/// Whether `request` says the provider of `interface` answered: the node's
/// own family's point for it.
fn source_answered(request: &Request, interface: &str) -> Option<bool> {
    let source = Value::String(interface.to_owned());
    request
        .resources
        .iter()
        .flat_map(|resource| &resource.metrics)
        .filter(|metric| metric.name == format!("{NODE}.SourceAnswered"))
        .find_map(|metric| match &metric.data {
            Data::Gauge(points) => points
                .iter()
                .find(|point| {
                    point
                        .attributes
                        .iter()
                        .any(|(name, value)| name == "source" && *value == source)
                })
                .map(|point| match point.value {
                    Number::Int(whole) => whole == 1,
                    Number::Double(real) => real >= 1.0,
                }),
            Data::Sum { .. } | Data::Histogram(_) => None,
        })
}

/// Waits until a reading `received` took is `enough` -- each waited for as
/// the receiver keeps it -- or the boot's time is over, and fails with what
/// `machine` said then: how long the wait was.
fn metered_until(
    received: &Received,
    machine: &Machine,
    what: &str,
    enough: impl Fn(&Request) -> bool,
) -> Duration {
    let started = Instant::now();
    let patience = Timeout::Boot.duration();
    let bodies = received.bodies_within(atomos_node::settings::METRICS, patience, |bodies| {
        metered(bodies).iter().any(&enough)
    });
    let readings = metered(&bodies);
    assert!(
        readings.iter().any(&enough),
        "{what} within {patience:?}: {} readings taken, the last {:?}\n{}",
        readings.len(),
        readings.last(),
        tail(&plain(&machine.said()))
    );
    started.elapsed()
}

/// How long one reading of the brake's provider takes on the machine, as
/// root through `port` with `key`, [`READINGS`] of them one after another
/// -- each a connection its socket accepts, an instance of its unit in its
/// sandbox -- and, beside it, one call of journald's, which runs already:
/// each on average, `varlinkctl`'s own start in both.
fn read_per_connection(port: u16, key: &Path) -> (Duration, Duration) {
    let socket = atomos_metrics::socket(BRAKE.interface);
    let (timed, said) = logged_in_as(
        "root",
        port,
        key,
        &format!(
            "set -e; a=$(date +%s%N); for i in $(seq {READINGS}); do varlinkctl call --more \
             {} io.systemd.Metrics.List '{{}}' >/dev/null; done; b=$(date +%s%N); for i in \
             $(seq {READINGS}); do varlinkctl info /run/systemd/journal/io.systemd.journal \
             >/dev/null; done; c=$(date +%s%N); echo timed $((b - a)) $((c - b))",
            socket.display()
        ),
    );
    assert!(timed, "the brake's provider was not read: {said}");
    let line = said
        .lines()
        .find_map(|line| line.strip_prefix("timed "))
        .unwrap_or_else(|| panic!("no timing in: {said}"));
    let mut each = line
        .split_whitespace()
        .map(|nanoseconds| nanoseconds.parse::<u64>().expect("nanoseconds"))
        .map(|total| Duration::from_nanos(total) / READINGS);
    let (Some(provided), Some(resident)) = (each.next(), each.next()) else {
        panic!("two timings in: {said}");
    };
    (provided, resident)
}

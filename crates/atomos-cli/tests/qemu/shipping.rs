// SPDX-License-Identifier: Apache-2.0

//! A machine's journal shipped, stage 3 (roadmap M7.5, decision 0122): a
//! booted machine sends what journald writes to a receiver of the test's
//! own over mutual TLS -- refused by one that admits another project's
//! clients alone, refusing one another authority certified though its
//! store trusts that authority, taken from its first entry by the project's
//! own receiver, and taken whole after the receiver went away and came
//! back.

use atomos_node::records::UID;
use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, asked, booted_from, credential, described, plain, workspace};
use atomos_testkit::received::Received;
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    every_claim_it_makes_about_itself, it_handed_over, nothing_failed_to_start, reported,
    reported_at, tail,
};
use crate::acceptance::building::{enrolled_firmware, started_from};
use crate::acceptance::kept::with_ssh_forwarded;
use crate::acceptance::shipped::{
    RESUMED, WAITED, another_project_s_root, as_the_journal_holds, attribute, away_and_back,
    certified_by_the_world, each_runs_confined, every_record_is_an_event_of,
    every_request_names_the_machine, nanoseconds, number, refused_within, securing_built,
    shipped_card, shipper_said, shipping_built, taken_until,
};

#[test]
fn a_machine_ships_its_journal_and_loses_no_line_while_its_receiver_is_away() {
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
    let at = workspace();
    let (world, world_key) = certified_by_the_world();
    let elsewhere = another_project_s_root();
    let mut received =
        Received::start(world.as_bytes(), world_key.as_bytes(), elsewhere.as_bytes());
    let built = shipping_built(&at, received.address().port());
    let (certificate, key) = &built.receiver;
    received.asking(certificate.as_bytes(), key.as_bytes(), elsewhere.as_bytes());

    let booting = std::time::Instant::now();
    let (machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), &at),
            &at,
            &machine::Machine {
                memory: atomos_qemu::machine::mebibytes(2048),
                disks: vec![booted_from(&started_from(&at))],
                cards: vec![shipped_card(network)],
                credentials: vec![credential("atomos.vault", &built.own)],
                // Its daemon's line, which its answers come back on.
                ports: vec![asked(&at)],
                ..described(&at)
            },
        )
    });

    // Refused: the machine shows a certificate no root of the receiver's
    // issued, and the receiver takes nothing -- until it asks for one of
    // the project's, on the port the machine was built with.
    let refused_after = refused_within(&received, &machine, (0, Timeout::Boot.duration()));
    assert_eq!(
        received.bodies(),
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
        received.bodies(),
        Vec::<(u16, Vec<u8>)>::new(),
        "the shipper sent its journal to a receiver another authority certified"
    );
    let refusals = received.refused();
    received.asking(
        certificate.as_bytes(),
        key.as_bytes(),
        built.roots.as_bytes(),
    );
    let admitted_at = std::time::SystemTime::now();

    let answered = reported_at(&machine, 0, Timeout::Boot.duration());
    let said = plain(&machine.until(
        &["Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));
    let booted_after = booting.elapsed();
    it_handed_over(&said);
    nothing_failed_to_start(&said);
    for claim in [
        "hardening:confined/atomos-node-journal.service",
        "hardening:running/atomos-node-journal.service",
    ] {
        assert!(
            reported(&answered)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&answered)
        );
    }
    every_claim_it_makes_about_itself(&answered, &[], 20);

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
    let refused_said = shipper_said(&before, WAITED);
    assert!(
        refused_said
            .iter()
            .any(|record| record.observed_time_unix_nano < nanoseconds(admitted_at)),
        "the shipper said nothing of the receiver that refused it: {refused_said:?}"
    );
    every_request_names_the_machine(&received);

    let (away, caught_up) = away_and_back(&mut received, &machine, before.len());
    // Every entry the journal holds that the shipper's own selection lets
    // leave the machine, taken exactly once -- read as root, by the key the
    // build made it (Q-178).
    let (taken, kept) = as_the_journal_holds(&received, &machine, port, &at.join("keys/ssh-root"));
    eprintln!(
        "shipped: refused {refusals} times, the first {refused_after:?} after the start, \
         refusing the world's receiver {refusing_after:?} after it stood; booted after \
         {booted_after:?}; taken {taken_after:?} after its summary; away \
         {away:?}, caught up {caught_up:?} after it was back; {taken} entries taken, \
         {kept} kept on the machine"
    );
}

#[test]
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

    let (machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), &at),
            &at,
            &machine::Machine {
                memory: atomos_qemu::machine::mebibytes(2048),
                disks: vec![booted_from(&started_from(&at))],
                cards: vec![shipped_card(network)],
                credentials: vec![credential("atomos.vault", &built.own)],
                // Its daemon's line, which its answers come back on.
                ports: vec![asked(&at)],
                ..described(&at)
            },
        )
    });
    // Its daemon's answers from its own line, never the console.
    let answered = reported_at(&machine, 0, Timeout::Boot.duration());
    let said = plain(&machine.until(
        &["Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));
    it_handed_over(&said);
    nothing_failed_to_start(&said);
    each_runs_confined(
        &answered,
        &[
            "atomos-node-journal.service",
            "atomos-node-security.service",
        ],
    );
    every_claim_it_makes_about_itself(&answered, &[], 20);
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
        number(record, "ocsf.class_uid") == Some(3002)
            && number(record, "ocsf.activity_id") == Some(1)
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

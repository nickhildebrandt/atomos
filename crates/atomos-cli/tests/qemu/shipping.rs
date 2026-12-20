// SPDX-License-Identifier: Apache-2.0

//! A machine's journal shipped, stage 3 (roadmap M7.5, decision 0122): a
//! booted machine sends what journald writes to a receiver of the test's
//! own over mutual TLS -- refused by one that admits another project's
//! clients alone, taken from its first entry by one that admits the
//! project's, and taken whole after the receiver went away and came back.

use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, booted_from, credential, described, plain, workspace};
use atomos_testkit::received::Received;
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    every_claim_it_makes_about_itself, it_handed_over, nothing_failed_to_start, reported, tail,
};
use crate::acceptance::building::{enrolled_firmware, started_from};
use crate::acceptance::kept::with_ssh_forwarded;
use crate::acceptance::shipped::{
    RESUMED, WAITED, another_project_s_root, as_the_journal_holds, away_and_back,
    every_request_names_the_machine, nanoseconds, presented, refused_within, shipped_card,
    shipper_said, shipping_built, taken_until,
};

#[test]
fn a_machine_ships_its_journal_and_loses_no_line_while_its_receiver_is_away() {
    // Roadmap M7.5, decision 0122, on a booted machine: the build issues the
    // machine a certificate of its project's internal CA, which the keyring
    // gives atomos-node as it starts; the shipper reads journald's files
    // where they lie and sends their entries over mutual TLS to the
    // receiver the project names -- the test's own, on the host, certified
    // by the test world's authority, which the test image's shipper is told
    // beside the machine's own. A receiver that admits another project's
    // clients alone refuses it, and nothing is taken; one that admits the
    // project's takes the journal from its first entry. Away, and the
    // machine writes on meanwhile, and back on the same port: every entry
    // arrives, journald's numbers one run from the first to the last in
    // every sequence.
    let at = workspace("built-shipped");
    let (certificate, key) = presented();
    let mut received = Received::start(
        certificate.as_bytes(),
        key.as_bytes(),
        another_project_s_root().as_bytes(),
    );
    let built = shipping_built(&at, &received.for_a_guest());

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
                ..described(&at)
            },
        )
    });

    // Refused: the machine shows a certificate no root of the receiver's
    // issued, and the receiver takes nothing -- until it asks for one of
    // the project's, on the port the machine was built with.
    let refused_after = refused_within(&received, &machine, Timeout::Boot.duration());
    assert_eq!(
        received.bodies(),
        Vec::<(u16, Vec<u8>)>::new(),
        "a receiver that admits another project's clients took a request"
    );
    let refusals = received.refused();
    received.asking(
        certificate.as_bytes(),
        key.as_bytes(),
        built.roots.as_bytes(),
    );
    let admitted_at = std::time::SystemTime::now();

    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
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
            reported(&said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&said)
        );
    }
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
        "shipped: refused {refusals} times, the first {refused_after:?} after the start; \
         booted after {booted_after:?}; taken {taken_after:?} after its summary; away \
         {away:?}, caught up {caught_up:?} after it was back; {taken} entries taken, \
         {kept} kept on the machine"
    );
}

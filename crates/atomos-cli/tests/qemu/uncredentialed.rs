// SPDX-License-Identifier: Apache-2.0

//! What the units that ask a cluster's etcd for the updater (roadmap
//! M5.244) are handed on the one member of its site's cluster, as its
//! systemd hands it: k3s's client of etcd, each credential loaded from
//! k3s's file by its path, read in a copy of the renewal's unit by the
//! claim `updates:quorum_uncredentialed` -- and one whose file does not
//! exist handed its default, the program run and naming it, never the unit
//! refused (`243/CREDENTIALS`) -- on a machine handed a credential of the
//! same name at its start, which stands in for none of them; and the real
//! rejoin back in its cluster with what it was handed. Boots a machine of
//! `acceptance::slots`.

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines};
use atomos_testkit::timeout::Timeout;
use atomos_update::report::Rejoin;

use crate::acceptance::booted::tail;
use crate::acceptance::slots::{
    Braking, Laying, Started, held_with_the_updater, until_said, updated_braked,
};
use crate::acceptance::slotted::MEMBER;

/// The claim (`atomos_config::expectations`, the updates module's).
const CLAIM: &str = "updates:quorum_uncredentialed";

/// What the machine is handed at its start under the name of the client's
/// key (decision 0337's way in from outside, a hypervisor's): no key, so a
/// unit that took it in place of k3s's file would make no client of etcd.
const OUTSIDE: (&str, &str) = (
    "atomos.etcd-client.key",
    "not k3s's key, handed from outside",
);

/// Verifies: REQ-UPDATE-231, REQ-UPDATE-239. Technique: scenario. Oracle:
/// observation.
///
/// Roadmap M5.244, decision 0337: the admission, the renewal and the
/// rejoin of a server of a cluster are handed every credential they
/// declare from k3s's files, a credential of the same name the machine was
/// handed at its start standing in for none, and one whose file does not
/// exist handed its default rather than failing their unit. On the shipped
/// systemd, a machine handed the client's key's name from outside
/// ([`OUTSIDE`]): the claim asked at boot, broken by one credential loaded
/// from a path that does not exist, asked, mended and asked again.
/// Observed: what the copy's program said of each credential, as the claim
/// reads it -- the one defaulted named, and the program run, which a unit
/// refused before it would not be; and the rejoin of the boot, whose
/// standing the machine's report reads: back in the cluster, which it is
/// only with a client of its etcd made of k3s's own files.
#[test]
fn a_member_s_etcd_units_read_k3s_s_files_whatever_it_was_handed_and_a_default_is_named() {
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE));
    let at = atomos_testkit::qemu::workspace();
    let update = updated_braked(&at, (&MEMBER, Laying::ByTheInstaller), &Braking::default());
    let Started { mut machine, port } = update.started_on_its_line(&at, &[OUTSIDE]);
    let said = until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    // Held at the boot: every credential read from its file -- k3s running
    // and ready beside it, its files made.
    held_with_the_updater(&said, &[CLAIM, "k3s:running", "k3s:ready", "k3s:voters"]);
    // What systemd said it received at the start, where its line reached
    // the console: for the record, beside the claim that held all the same.
    let console = atomos_testkit::qemu::plain(&machine.said());
    println!(
        "handed at the start: {}",
        console
            .lines()
            .find(|line| line.contains("Received") && line.contains(OUTSIDE.0))
            .unwrap_or("no line of systemd's on the console names it")
    );
    let patience = Timeout::Scenario.duration();
    // One credential's path one that does not exist: systemd starts the
    // copy with its default in its place, and its program names it -- the
    // daemon's line cut short after that, past its command.
    let broke = machine.broke(CLAIM, patience);
    // Its breaker plans another answer (expectations/updates/
    // uncredentialed.rs, `breaker`).
    assert_eq!(
        broke.trim_end(),
        format!(
            "TESTD broke {CLAIM} {}",
            atomos_test_world::answer::Outcome::Otherwise.word()
        )
    );
    let asked = machine.asked_once(CLAIM, patience);
    // Said whether or not it holds: the breaker's red, for the record.
    println!("broken: {asked}");
    assert!(
        asked.starts_with(&format!("TESTD failed {CLAIM} ["))
            && asked.contains(
                "its start ended 1, its program said: read atomos.etcd-client.crt \
                 atomos.etcd-client.key was handed its default, not its file"
            ),
        "{asked}\n{}",
        tail(&atomos_testkit::qemu::plain(&machine.said()))
    );
    let mended = machine.mended(CLAIM, patience);
    assert_eq!(mended.trim_end(), format!("TESTD mended {CLAIM}"));
    let asked = machine.asked_once(CLAIM, patience);
    println!("mended: {asked}");
    assert!(
        asked.starts_with(&format!("TESTD ok {CLAIM} [")),
        "{asked}\n{}",
        tail(&atomos_testkit::qemu::plain(&machine.said()))
    );
    // The real rejoin of the boot, with what it was handed: back in its
    // cluster, its quorum whole, as the report reads its standing -- which
    // it is not with the key handed from outside.
    let report = update.report(port);
    println!("the rejoin of the boot: {}", report.rejoin.value());
    assert_eq!(
        report.rejoin,
        Rejoin::Whole,
        "{}",
        tail(&atomos_testkit::qemu::plain(&machine.said()))
    );
}

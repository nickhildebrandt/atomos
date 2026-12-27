// SPDX-License-Identifier: Apache-2.0

//! The units that ask a cluster's etcd for the updater (roadmap M5.244) on
//! the one member of its site's cluster, as its systemd starts them: k3s's
//! client of etcd handed by name, through the image's links in
//! `/usr/lib/credstore`, and a link that leads nowhere a credential
//! systemd leaves out -- the program refusing, never the unit refused
//! (`243/CREDENTIALS`) -- and the form the units had before, each
//! credential by its path with an empty default beside it, refused. Boots a
//! machine of `acceptance::slots`.

use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::tail;
use crate::acceptance::slots::{
    Braking, Laying, Started, held_with_the_updater, until_said, updated_braked,
};
use crate::acceptance::slotted::MEMBER;

/// The claim (`atomos_config::expectations`, the updates module's).
const CLAIM: &str = "updates:quorum_uncredentialed";

/// Verifies: REQ-UPDATE-231, REQ-UPDATE-239. Technique: scenario. Oracle:
/// observation.
///
/// Roadmap M5.244: the admission, the renewal and the rejoin of a server
/// of a cluster start where k3s's client of etcd is not there, and their
/// program says why it asks no etcd; they are handed it once it is there.
/// On the shipped systemd: the claim asked at boot, broken by the units'
/// form before, asked, mended and asked again. Observed: systemd's own
/// word on each unit (`ExecMainStatus`, `ConditionResult`) and the
/// program's own sentence, as the claim reads them; and the claim asked
/// again after its broken ask holds only where k3s's files came back,
/// which its check and its mend each put back.
#[test]
fn a_member_s_etcd_units_start_without_k3s_s_files_and_are_handed_them_back() {
    let at = atomos_testkit::qemu::workspace();
    let update = updated_braked(&at, (&MEMBER, Laying::ByTheInstaller), &Braking::default());
    let Started { mut machine, .. } = update.started_on_its_line(&at);
    let said = until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    // Held at the boot: each unit refused by its program without the
    // files, and handed them back -- k3s running and ready beside it.
    held_with_the_updater(&said, &[CLAIM, "k3s:running", "k3s:ready", "k3s:voters"]);
    let patience = Timeout::Scenario.duration();
    // The form before: the renewal, the first started, refused by systemd
    // before its program runs, its program saying nothing.
    let broke = machine.broke(CLAIM, patience);
    assert_eq!(broke.trim_end(), format!("TESTD broke {CLAIM}"));
    let asked = machine.asked_once(CLAIM, patience);
    assert!(
        asked.starts_with(&format!("TESTD failed {CLAIM} ["))
            && asked.contains(
                "atomos-update-renewal.service without k3s's client of etcd: status 243 (its \
                 program refuses with 0)"
            ),
        "{asked}\n{}",
        tail(&atomos_testkit::qemu::plain(&machine.said()))
    );
    let mended = machine.mended(CLAIM, patience);
    assert_eq!(mended.trim_end(), format!("TESTD mended {CLAIM}"));
    // Asked again: it holds -- which it does only where k3s's files are
    // where k3s keeps them, so the broken ask put them back.
    let asked = machine.asked_once(CLAIM, patience);
    assert!(
        asked.starts_with(&format!("TESTD ok {CLAIM} [")),
        "{asked}\n{}",
        tail(&atomos_testkit::qemu::plain(&machine.said()))
    );
}

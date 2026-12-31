// SPDX-License-Identifier: Apache-2.0

//! A machine ID lost on the ESP of a machine that ran is never made again
//! (roadmap M19.73, the owner's D-20261225-0413-3): its ESP's record of the
//! pool it created tells it from a first start; the loss is said with the
//! ways back, its pool is not imported, and the ID put back makes the
//! machine itself again.

use std::path::Path;

use atomos_testkit::timeout::Timeout;

use super::booted::{claim_held, every_claim_it_makes_about_itself, tail};
use super::building::started_from;
use super::kept::vault_secret;
use super::pooled::{as_root, booted_on_its_pool, host_id, pooled_started_as};
use super::slots::on_the_esp;
use super::vm::{every_pool_claim_holds, root_logs_in};

/// The line `atomos-init` says, at the error level, of a machine ID lost on
/// the ESP of a machine that ran (the owner's D-20261225-0413-3).
const ID_LOST: &str = "atomos-init: the machine ID is lost: ";

/// Roadmap M19.73, the owner's D-20261225-0413-3 (madeonce, item 4): the
/// pooled machine built in `at`, which ran -- its ESP's record names the
/// pool it created --, its machine ID taken off its ESP while it was off.
/// The start makes no ID in its place: `atomos-init` says the ID lost with
/// the ways back, the pool is not imported -- never by force -- and the
/// start after says it lost again, as nothing wrote one; the ID put back on
/// the ESP, as the loss's ways back name it -- from another disk of the
/// boot set or the machine's records --, the machine starts with its own
/// host ID again, every claim held and its pool imported. The breaker, the old
/// making -- a new ID at every start that finds none -- says the host ID
/// of a new ID, never the loss, and fails this.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn never_makes_anew_an_id_it_lost(at: &Path) {
    let (mut machine, port, root, said) = booted_on_its_pool(at);
    let ours = host_id(&said);
    as_root(port, &root, "sync");
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("the machine did not power off: {why}"));
    drop(machine);
    // The ID copied off the ESP -- what another disk of the boot set or
    // the machine's records keep of it -- and taken away.
    let kept = at.join("machine.id");
    let on_its_esp = format!("::/{}", atomos_boot_disk::esp::ID_FILE);
    on_the_esp(
        &started_from(at),
        &[
            (
                "/usr/bin/mcopy",
                vec![on_its_esp.clone(), kept.display().to_string()],
            ),
            ("/usr/bin/mdel", vec![on_its_esp.clone()]),
        ],
    );
    let own = vault_secret(at, "machines/pooled/passphrase");
    for start in ["lost", "lost-again"] {
        let workspace = at.join(start);
        std::fs::create_dir_all(&workspace).expect("a directory for the start");
        let (mut machine, _) = pooled_started_as(at, &workspace, &own, (None, &[]));
        let said = machine
            .until(&["TESTD summary"], Timeout::Boot.duration())
            .plain();
        assert!(
            said.contains(ID_LOST)
                && said.contains("no new one is written in its place")
                && said.contains(&format!(
                    "Put the machine's ID back as {}",
                    atomos_boot_disk::esp::ID_FILE
                )),
            "the {start} start did not say the ID lost:\n{}",
            tail(&said)
        );
        assert!(
            !said.contains("atomos-init: the host ID is ")
                && !said.contains(", made now and kept on "),
            "the {start} start made an ID in place of the lost one:\n{}",
            tail(&said)
        );
        assert!(
            !claim_held(&said, "storage:imported/data"),
            "the {start} start imported the pool under an ID not its own"
        );
        machine
            .power_off(Timeout::Boot.duration())
            .unwrap_or_else(|why| panic!("the machine did not power off: {why}"));
        drop(machine);
    }
    // The way back the loss names: the ID put back on the ESP.
    on_the_esp(
        &started_from(at),
        &[(
            "/usr/bin/mcopy",
            vec![kept.display().to_string(), on_its_esp],
        )],
    );
    let back = at.join("put-back");
    std::fs::create_dir_all(&back).expect("a directory for the start");
    let (machine, port) = pooled_started_as(at, &back, &own, (None, &[]));
    let said = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    assert!(!said.contains(ID_LOST), "{}", tail(&said));
    assert_eq!(host_id(&said), ours, "the machine's own host ID again");
    every_claim_it_makes_about_itself(&said, &[], 20);
    every_pool_claim_holds(said.transcript());
    root_logs_in(&machine, port, &root);
}

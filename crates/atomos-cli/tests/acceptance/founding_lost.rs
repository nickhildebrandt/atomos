// SPDX-License-Identifier: Apache-2.0

//! A cluster's founding made once (roadmap M19.73, the owner's
//! D-20261225-0413-3; madeonce, item 1): the one member of its site's
//! cluster, etcd's data on its pool, which founded the cluster and keeps an
//! object in it, its etcd's data then lost. Its start founds nothing anew on
//! empty data: k3s is held and says the loss with the ways back, and the rest
//! of the machine runs; the data put back, k3s starts from them and the
//! object is there.

use std::path::Path;

use atomos_testkit::qemu::{Machine, Said};
use atomos_testkit::timeout::Timeout;

use super::booted::{claim_held, tail};
use super::building::{PinnedDownload, built_answering, pinned_in_its_project};
use super::kept::vault_secret;
use super::pooled::{as_root, machine_started_as};
use super::slotted::MEMBER;
use super::vaulted::{PASSPHRASE, admitted};
use super::vm::{changed_in_its_project, root_logs_in};
use crate::common::administrator::{Acknowledged, acknowledging};
use crate::common::fixtures::edited;

/// The object the test keeps in the cluster: a config map of the default
/// namespace, its one entry [`KEPT`].
const OBJECT: &str = "madeonce";

/// What [`OBJECT`] holds, as the cluster founded keeps it.
const KEPT: &str = "before-the-loss";

/// The member's file as the test builds it: the one member of its site's
/// cluster ([`MEMBER`]), root reaching it over SSH on its network by a key
/// its build makes -- what the test reads and changes it by.
fn member_reached(fixture: &str) -> String {
    edited(
        fixture,
        "updates:\n  reachable_from: [lan]\n",
        "updates:\n  reachable_from: [lan]\nssh:\n  reachable_from: [lan]\n  users:\n    - user: \
         root\n      keys: [generate]\n",
    )
}

/// What [`member_reached`] raises, and why its test builds it anyway.
const ROOT_READS_THE_MEMBER: &[Acknowledged] = &[Acknowledged {
    warning: "root-over-ssh",
    because: "the test reads and changes what the member keeps as root, with the key its build made",
}];

/// The member built in `at` ([`member_reached`]), k3s's binary pinned in its
/// project's lock list as its module pins the release (decision 0148), from
/// the store every test shares: the passphrase of its own vault, which gives
/// the unlock key the test's stand-in for atomos Setup seals to its TPM.
fn founder_built(at: &Path) -> String {
    let configuration = changed_in_its_project(at, MEMBER.file, |fixture| member_reached(&fixture));
    admitted(at.as_os_str());
    acknowledging(at, "member.atomos.yaml", ROOT_READS_THE_MEMBER);
    pinned_in_its_project(
        (at, &at.join("cache")),
        &[MEMBER.machine()],
        &[PinnedDownload {
            name: atomos_modules::k3s::BINARY_NAME,
            pin: atomos_modulekit::download::Pin {
                url: atomos_modules::k3s::BINARY_URL.to_owned(),
                sha256: atomos_modules::k3s::SHA256.to_owned(),
                size: atomos_modules::k3s::SIZE,
            },
            bytes: None,
        }],
    );
    built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    vault_secret(at, &format!("machines/{}/passphrase", MEMBER.machine()))
}

/// The member built in `at` started from its disk, with what QEMU keeps of
/// the start in `at/<start>`: the machine, the port its SSH is reached at,
/// once it said any of `awaited` and root logs in, and what it said.
fn founder_started(
    at: &Path,
    own: &str,
    (start, awaited): (&str, &[&str]),
) -> (Machine, u16, Said) {
    let workspace = at.join(start);
    std::fs::create_dir_all(&workspace).expect("a directory for the start");
    let (machine, port) = machine_started_as(at, &workspace, MEMBER.machine(), own);
    let said = machine.until_any(awaited, Timeout::Boot.duration()).plain();
    root_logs_in(&machine, port, &at.join("keys/ssh-root"));
    (machine, port, said)
}

/// Roadmap M19.73, the owner's D-20261225-0413-3 (madeonce, item 1), the
/// brief's QEMU test (1). Technique: state transition -- founded, its etcd's
/// data lost, put back -- on a real k3s, etcd and ZFS. Oracle: the owner's
/// rule ("never created empty") and the coordinator's note of 2026-12-27
/// 13:35. Verifies: D-20261225-0413-3.
///
/// The one member of its site's cluster, built in `at`, founds the cluster
/// at its first start, which keeps a config map. k3s stopped, etcd's member
/// directory is moved aside on the same dataset -- what a loss leaves --
/// and the machine started again: k3s is not active, nothing told it to
/// start etcd (no `cluster-init` in the drop-in `atomos-node` writes),
/// etcd's member directory is not made anew, its unit's journal says the
/// loss with the ways back ([`atomos_node::cluster::Error::Lost`]), and the
/// rest of the machine runs -- its target reached, its pool imported, root
/// logged in. The directory put back, k3s starts from it and the config map
/// is there. The breaker, the old founding -- a founder whose record holds
/// etcd's data made founds anew -- starts k3s on empty data, and fails this.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn founds_nothing_on_empty_data_after_its_data_are_lost(at: &Path) {
    let own = founder_built(at);
    let root = at.join("keys/ssh-root");
    let unit = format!("{}.service", atomos_modules::k3s::UNIT);
    let kubectl = format!("{} kubectl", atomos_modules::k3s::PATH);
    let member = format!(
        "{}/{}",
        atomos_node::cluster::DATA,
        atomos_node::cluster::ETCD_MEMBER
    );
    let aside = format!("{member}.aside");
    let read_back = format!(
        "{kubectl} get configmap {OBJECT} -o jsonpath='{{.data.kept}}' 2>/dev/null || true"
    );

    // Founded, and an object kept in it.
    let (mut machine, port, said) = founder_started(at, &own, ("founded", &["TESTD summary"]));
    for claim in ["k3s:running", "k3s:ready"] {
        assert!(claim_held(&said, claim), "{claim}:\n{}", tail(&said));
    }
    as_root(
        port,
        &root,
        &format!("{kubectl} create configmap {OBJECT} --from-literal=kept={KEPT}"),
    );
    assert_eq!(as_root(port, &root, &read_back).trim(), KEPT);

    // Its etcd's data lost: k3s stopped, the member directory moved aside.
    as_root(
        port,
        &root,
        &format!("systemctl stop {unit} && mv {member} {aside} && sync"),
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("the member did not power off: {why}"));
    drop(machine);

    // The start after: nothing founded, the loss said, the rest running.
    // Its daemon's summary waits on k3s's claims, which a held k3s never
    // settles: the start is awaited by the loss its console says, or by
    // the summary of a k3s started -- which the assertions below refuse.
    let lost = atomos_node::cluster::Error::Lost.to_string();
    let console = lost.split(" -- ").next().unwrap_or(&lost);
    let (mut machine, port, said) =
        founder_started(at, &own, ("lost", &[console, "TESTD summary"]));
    let seen = as_root(
        port,
        &root,
        &format!(
            "for _ in $(seq 30); do journalctl -b -q --no-pager -o cat -u {unit} | grep -qF \
             {lost:?} && break; sleep 1; done; echo \"k3s=$(systemctl show -P ActiveState \
             {unit})\"; if [ -e {member} ]; then echo member=there; else echo member=absent; fi; \
             echo \"drop-in=$(cat {} 2>/dev/null | tr '\\n' ' ')\"; echo \"target=$(systemctl \
             is-active multi-user.target)\"; echo \"pool=$(zpool list -H -o name data)\"; \
             journalctl -b -q --no-pager -o cat -u {unit}",
            atomos_node::cluster::JOINED
        ),
    );
    let value = |name: &str| {
        seen.lines()
            .find_map(|line| line.strip_prefix(&format!("{name}=")))
            .unwrap_or_else(|| panic!("no {name} said:\n{seen}"))
            .to_owned()
    };
    assert_ne!(value("k3s"), "active", "k3s started on empty data:\n{seen}");
    assert_eq!(
        value("member"),
        "absent",
        "etcd's data were made anew:\n{seen}"
    );
    assert!(
        !value("drop-in").contains("cluster-init"),
        "k3s was told to start etcd:\n{seen}"
    );
    assert!(
        seen.contains(&lost),
        "k3s's unit did not say the loss:\n{seen}\n{}",
        tail(&said)
    );
    assert_eq!(value("target"), "active", "{seen}");
    assert_eq!(value("pool"), "data", "{seen}");

    // The way back the loss names: a member that has its data -- this one,
    // its directory put back. k3s starts from it, and the object is there.
    let back = as_root(
        port,
        &root,
        &format!(
            "systemctl stop {unit}; mv {aside} {member} && systemctl reset-failed {unit} && \
             systemctl start {unit} && for _ in $(seq 120); do kept=$({read_back}); [ -n \
             \"$kept\" ] && break; sleep 2; done; echo \"k3s=$(systemctl show -P ActiveState \
             {unit})\"; echo \"kept=$kept\""
        ),
    );
    assert!(back.lines().any(|line| line == "k3s=active"), "{back}");
    assert!(
        back.lines().any(|line| line == format!("kept={KEPT}")),
        "the object kept before the loss is not there:\n{back}"
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("the member did not power off: {why}"));
}

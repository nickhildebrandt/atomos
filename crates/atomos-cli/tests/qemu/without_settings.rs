// SPDX-License-Identifier: Apache-2.0

//! The gateway built without its settings: what it shows alone, the
//! claims it cannot hold and why, which its daemon never asks, and those it
//! holds untrue, as `starts_holding_every_claim_it_can_unbound` judges them.

use atomos_testkit::qemu::Transcript;

use crate::acceptance::booted::{every_claim_it_makes_about_itself, reported, tail};

/// What the gateway built without its settings shows alone, judged by
/// name besides every claim it holds: its pool, its journal on it, and its
/// vault opened by its TPM.
pub(crate) const BUILT_WITHOUT_ITS_SETTINGS: &[&str] = &[
    "storage:imported/system",
    "storage:disks/system",
    "storage:integrity/system",
    "storage:reserved/system",
    "storage:mounted/srv",
    "storage:owned/srv",
    "storage:owned/var/log/journal",
    "journal:dataset",
    "journal:boot_kept",
    "vault:opened_by/tpm",
    "vault:held_open/tpm",
    "vault:sealed/tpm",
];

/// Why a network's own claim cannot hold on the gateway built without its
/// settings: the network is bound to no socket, its installer's to bind
/// (Q-052, Q-119), and the image carries no profile of it.
pub(crate) const NO_PROFILE: &str =
    "bound to no socket, the installer's to bind (Q-052, Q-119): no profile";

/// Why what is served on a network, or reached through it, cannot: no
/// profile brings the network up, so there is no device of it.
pub(crate) const NO_DEVICE: &str =
    "no profile brings the network up: no device to attach to, serve or ask on";

/// Why what asks the world past the way out cannot: only `external` reaches
/// it, which is bound to nothing.
pub(crate) const NO_WORLD: &str =
    "the world past the way out, which only the unbound `external` reaches";

/// Why the clock's claims, and those of what waits for it, cannot: only a
/// server past the way out sets it, and the updater's writer waits for it at
/// every start -- `updates:units` two minutes -- its raise holding its
/// privilege meanwhile. The minimum and its record hold without it: the
/// stand-in for atomos Setup lays both at the day of the version it
/// installs, the one that runs (decision 0094 as amended 2026-12-26).
pub(crate) const NO_CLOCK: &str = "no server sets the clock, which the updater's units wait for";

/// The claims of the gateway built without its settings that it cannot
/// hold, each with why, left out of what its daemon asks: every other claim
/// it makes is judged -- the three that say its clock is unset asked and
/// held untrue ([`UNSET_WITHOUT_ITS_NETWORKS`]). Measured 2026-12-23: each
/// failed at every second start, and the daemon waited 195 s for them -- the
/// settling window, and `updates:units` two minutes for the clock. Where its
/// networks are bound and its world stands around it, `atomos test` judges
/// them
/// (`the_flagship_bound_by_atomos_test_holds_every_claim`).
pub(crate) const UNBOUND: &[(&str, &str)] = &[
    ("networks:configured/private", NO_PROFILE),
    ("networks:configured/admin", NO_PROFILE),
    ("networks:configured/external", NO_PROFILE),
    ("networks:address/private", NO_PROFILE),
    ("networks:address/admin", NO_PROFILE),
    ("networks:address/external", NO_PROFILE),
    ("networks:vlan/private", NO_PROFILE),
    ("networks:vlan/admin", NO_PROFILE),
    ("networks:pppoe_authentication/external", NO_PROFILE),
    ("networks:pppoe_keepalive/external", NO_PROFILE),
    ("networks:pppoe_secret_not_in_image/external", NO_PROFILE),
    ("networks:pppoe_user/external", NO_PROFILE),
    ("networks:pppoe_weak_methods_refused/external", NO_PROFILE),
    ("networks:secret_from_vault/external", NO_PROFILE),
    (
        "networks:pppoe_dials_with_its_password/external",
        NO_PROFILE,
    ),
    ("vault:known_to_networkmanager", NO_PROFILE),
    ("networks:up/private", NO_DEVICE),
    ("networks:up/admin", NO_DEVICE),
    ("networks:pppoe_session/external", NO_DEVICE),
    ("networks:way_out/external", NO_DEVICE),
    ("ingress:attached/private", NO_DEVICE),
    ("ingress:attached/admin", NO_DEVICE),
    ("ingress:judged/private", NO_DEVICE),
    ("ingress:judged/admin", NO_DEVICE),
    ("ingress:dhcp_held_back/private", NO_DEVICE),
    ("ingress:late_port/private", NO_DEVICE),
    ("ingress:vlan_remade/private", NO_DEVICE),
    ("hardening:running/atomos-kea@private.service", NO_DEVICE),
    ("time:answers/private", NO_DEVICE),
    ("time:answers/admin", NO_DEVICE),
    ("dns:answered_over_tls/private", NO_DEVICE),
    ("dns:answered_over_tls/admin", NO_DEVICE),
    ("dns:reaches/", NO_WORLD),
    ("dns:refuses_rebinding", NO_WORLD),
    ("dns:answers_for_the_world", NO_WORLD),
    ("dns:validates", NO_WORLD),
    ("dns:refuses_forgeries", NO_WORLD),
    ("dns:explains_refusals", NO_WORLD),
    ("dns:threats/feodo", NO_WORLD),
    ("dns:threats/feodo/version", NO_WORLD),
    ("firewall:blocked/drop", NO_WORLD),
    ("firewall:blocked/feodo", NO_WORLD),
    ("updates:writer_unreached", NO_CLOCK),
    ("updates:writer_alone", NO_CLOCK),
    ("updates:writer_dev_read_only", NO_CLOCK),
    ("ingress:privilege_unheld", NO_CLOCK),
];

/// That the gateway built without its settings answered, in what its
/// daemon `said` at the start after the sealing, as such a machine does, `asked` claims asked of it:
/// each of [`BUILT_WITHOUT_ITS_SETTINGS`] `ok`, none of [`UNBOUND`] asked,
/// and each of [`UNSET_WITHOUT_ITS_NETWORKS`] failed.
pub(crate) fn answered_as_built_without_its_settings(said: &Transcript, asked: usize) {
    for claim in BUILT_WITHOUT_ITS_SETTINGS {
        assert!(
            reported(said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(said)
        );
    }
    // Every claim asked holds but the three told failing -- more than half
    // of them answered `ok`, the rest those only the prober or the
    // installer answers -- and none left out was asked: the credential
    // reached the daemon, which otherwise waits 195 s for what cannot hold.
    every_claim_it_makes_about_itself(said, &UNSET_WITHOUT_ITS_NETWORKS, asked / 2);
    let unasked: Vec<String> = said
        .lines()
        .filter_map(atomos_test_world::answer::Answer::read)
        .filter(|answer| {
            UNBOUND
                .iter()
                .any(|(name, _)| atomos_test_world::selection::names(name, &answer.id))
        })
        .map(|answer| answer.id)
        .collect();
    assert!(
        unasked.is_empty(),
        "claims left out were asked: {unasked:?}"
    );
    // Nothing failed to start at either start: the one the stand-in sealed
    // in, whose reboot may come while the pool is created, and the one
    // after -- but the instances its untrue claims were asked in, which
    // fail as their report.
    for (claim, why) in UNSET_WITHOUT_ITS_NETWORKS {
        assert!(
            reported(said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD failed {claim} "))),
            "{claim} is not untrue, where {why}:\n{}",
            tail(said)
        );
    }
}

/// What the gateway built without its settings claims untrue: no network
/// of it bound, it reaches no time server, so its clock is never set --
/// the service says so, the updater's units wait for it in vain, and its
/// writer hears so of the time service; and no mark of the clock synchronised
/// reaches the target that would start the raise of the minimum; and the
/// journal's retention, judging no file by a clock not set, gives no verdict.
pub(crate) const UNSET_WITHOUT_ITS_NETWORKS: [(&str, &str); 5] = [
    (
        "time:synchronised",
        "no network of it is bound, and it reaches no time server",
    ),
    (
        "time:synchronised_target",
        "no server sets the clock, so no mark of it reaches the target",
    ),
    (
        "updates:units",
        "the updater's units wait for a clock no server it reaches sets",
    ),
    (
        "updates:writer_clock",
        "its writer hears that the clock is not set",
    ),
    (
        "journal:keep",
        "nothing sets the clock, so the retention judges no file and gives no verdict",
    ),
];

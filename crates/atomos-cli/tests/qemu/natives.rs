// SPDX-License-Identifier: Apache-2.0

//! A project's own services on a booted machine (M3.22): the devices their
//! words open and no other, by both locks, as the running kernel holds
//! them (Q-193); nothing written but their own places; and what they keep,
//! a dataset of their own on the pool, through an update the atomos way
//! (decisions 0094, 0098). And a tunnel its project brings itself, with
//! its grants and nothing more (the owner's F2).

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};

use crate::acceptance::natives::{
    keeps_what_it_wrote_through_an_update, opens_its_devices_alone_and_writes_its_own_places_alone,
    tunnels_alone_with_its_grants,
};
use crate::acceptance::pooled::ORDINARY;

#[test]
fn a_service_opens_the_devices_its_words_grant_and_writes_its_own_places_alone() {
    // Q-193 on a running kernel: `gpio` past both locks, `serial` refused
    // by the group and by the device policy, `microphone` listening and
    // `audio` playing but not listening; and a service's sandbox writable
    // in its runtime directory and its dataset alone.
    // The pooled machine runs its project's plane here: its shape raised to
    // the plane's floor its image carries (`on_what_it_needs`).
    let _machines = qemu::declared(Machines::of(
        1,
        ORDINARY.memory.max(crate::acceptance::atomos_test::PLANE),
        Display::OF_A_MACHINE,
    ));
    opens_its_devices_alone_and_writes_its_own_places_alone(&workspace());
}

#[test]
fn a_service_keeps_what_it_wrote_on_its_dataset_through_an_update() {
    // Decisions 0094 and 0098: the version after, pushed and started,
    // finds what the service made in the version before.
    // The version before runs its project's plane: its pooled version's memory raised to the
    // plane's floor its image carries (`on_what_it_needs`).
    let _machines = qemu::declared(Machines::of(
        1,
        ORDINARY.memory.max(crate::acceptance::atomos_test::PLANE),
        Display::OF_A_MACHINE,
    ));
    keeps_what_it_wrote_through_an_update(&workspace());
}

#[test]
fn a_tunnel_its_project_brings_holds_its_grants_alone_and_reads_its_key() {
    // The owner's F2 with D-26 and D-30: its own program from /opt,
    // CAP_NET_ADMIN alone, the tunnel's device opened, its key handed from
    // the vault, and its node key made below /etc and kept.
    tunnels_alone_with_its_grants(&workspace());
}

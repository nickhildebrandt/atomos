// SPDX-License-Identifier: Apache-2.0

//! What the rollout's tests share: a machine described in a line, the
//! version they carry out, and fleets generated for the property tests.

#![allow(
    dead_code,
    reason = "each test target uses its own part of what the targets share"
)]

use std::collections::BTreeSet;

use atomos_rollout::fleet::{Change, Fleet, Member, Model, Presence, Version};
use proptest::prelude::*;

/// The version every machine runs before.
pub(crate) const BEFORE: &str = "20261201T0000Z";

/// The version carried out.
pub(crate) const TARGET: &str = "20261225T0600Z";

/// A version newer than the one carried out.
pub(crate) const NEWER: &str = "20261226T0000Z";

/// A model, by its product.
#[must_use]
pub(crate) fn model(product: &str) -> Model {
    Model {
        vendor: "LENOVO".to_owned(),
        product: product.to_owned(),
    }
}

/// A machine of `image` on `product` at `site`, in use, running
/// [`BEFORE`], with no cluster and no role.
#[must_use]
pub(crate) fn machine(name: &str, image: &str, product: &str, site: &str) -> Member {
    Member {
        machine: name.to_owned(),
        runs: BEFORE.to_owned(),
        image: image.to_owned(),
        model: model(product),
        site: site.to_owned(),
        cluster: None,
        roles: BTreeSet::new(),
        presence: Presence::InUse,
        plane: false,
    }
}

/// `member` with `presence`.
#[must_use]
pub(crate) fn present(member: Member, presence: Presence) -> Member {
    Member { presence, ..member }
}

/// `member` in `cluster`.
#[must_use]
pub(crate) fn clustered(member: Member, cluster: &str) -> Member {
    Member {
        cluster: Some(cluster.to_owned()),
        ..member
    }
}

/// `member` with `roles`.
#[must_use]
pub(crate) fn with_roles(member: Member, roles: &[&str]) -> Member {
    Member {
        roles: roles.iter().map(|role| (*role).to_owned()).collect(),
        ..member
    }
}

/// [`TARGET`], a patch version that brings no firmware.
#[must_use]
pub(crate) fn patch() -> Version {
    Version {
        name: TARGET.to_owned(),
        change: Change::Patch,
        firmware: BTreeSet::new(),
    }
}

/// A fleet of `members` at the sites `sites`, in that order.
#[must_use]
pub(crate) fn fleet(sites: &[&str], members: Vec<Member>) -> Fleet {
    Fleet {
        sites: sites.iter().map(|site| (*site).to_owned()).collect(),
        members,
    }
}

/// The sites a generated fleet is at, in the project's order: not the
/// order of their names.
pub(crate) const SITES: [&str; 3] = ["hamburg", "berlin", "munich"];

/// A generated machine, numbered `number`.
fn generated(number: usize) -> impl Strategy<Value = Member> {
    (
        0..3usize,
        0..3usize,
        0..SITES.len(),
        prop_oneof![Just(None), (0..3usize).prop_map(Some)],
        proptest::collection::btree_set(
            prop_oneof![Just("router"), Just("files"), Just("desktop")],
            0..3,
        ),
        prop_oneof![
            6 => Just(Presence::InUse),
            2 => Just(Presence::Idle),
            1 => Just(Presence::Absent),
        ],
        proptest::bool::weighted(0.08),
        prop_oneof![16 => Just(BEFORE), 2 => Just(TARGET), 1 => Just(NEWER)],
    )
        .prop_map(
            move |(image, product, site, cluster, roles, presence, plane, runs)| Member {
                machine: format!("m-{number:03}"),
                runs: runs.to_owned(),
                image: ["desks", "routers", "servers"][image].to_owned(),
                model: model(["21HM0042GE", "20XW0001GE", "HP-800-G9"][product]),
                site: SITES[site].to_owned(),
                cluster: cluster.map(|cluster| format!("quorum-{cluster}")),
                roles: roles.into_iter().map(str::to_owned).collect(),
                presence,
                plane,
            },
        )
}

/// A generated fleet of up to `most` machines at [`SITES`].
pub(crate) fn fleets(most: usize) -> impl Strategy<Value = Fleet> {
    (1..=most)
        .prop_flat_map(|count| (0..count).map(generated).collect::<Vec<_>>())
        .prop_map(|members| Fleet {
            sites: SITES.iter().map(|site| (*site).to_owned()).collect(),
            members,
        })
}

/// A generated version: a patch or a release, bringing firmware for none,
/// some or all of the models.
pub(crate) fn versions() -> impl Strategy<Value = Version> {
    (
        prop_oneof![Just(Change::Patch), Just(Change::Release)],
        proptest::collection::btree_set(
            prop_oneof![Just("21HM0042GE"), Just("20XW0001GE"), Just("HP-800-G9")],
            0..3,
        ),
    )
        .prop_map(|(change, firmware)| Version {
            name: TARGET.to_owned(),
            change,
            firmware: firmware.into_iter().map(model).collect(),
        })
}

// SPDX-License-Identifier: Apache-2.0

//! The rule of a boot that waits for the network (REQ-UPDATE-246): no
//! target the boot's assessment waits for waits for
//! `network-online.target`, through any chain of the image's units.

use atomos_engine::audit;
use atomos_modulekit::rootfs::Entry;

use super::{SHIPPED, WRITTEN, unit_files};

/// The chain the audit names where the boot waits for the network in a tree
/// of `files` and of `links` (each a link and what it points at); none
/// where it waits for none.
fn waits_for_the_network(files: &[(&str, &str)], links: &[(&str, &str)]) -> Option<String> {
    let mut tree = unit_files(files);
    for (path, target) in links {
        // A link in systemd's directories is the unit builder's to place.
        tree.place_unit(path, Entry::symlink(*target), super::granted())
            .expect("linked as the unit builder links");
    }
    match audit::no_boot_target_waits_for_the_network(&tree) {
        Ok(()) => None,
        Err(audit::Carries::WaitsForTheNetwork { chain }) => Some(chain),
        Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
    }
}

/// The targets every tree of [`chained`] holds, as Debian ships them, and
/// `network-online.target`.
const BOOT_S: [(&str, &str); 3] = [
    (
        "/usr/lib/systemd/system/multi-user.target",
        "[Unit]\nDescription=Multi-User System\n",
    ),
    (
        "/usr/lib/systemd/system/graphical.target",
        "[Unit]\nDescription=Graphical Interface\n",
    ),
    (
        "/usr/lib/systemd/system/network-online.target",
        "[Unit]\nDescription=Network is Online\n",
    ),
];

/// The chain the audit names in a tree of [`BOOT_S`], of `units` -- each
/// a unit's file below `/etc/systemd/system` by its name, or a path, and
/// its text -- and of the links of `wanted` into
/// `multi-user.target.wants`, each a name and the file it points at, and
/// of `links`; none where the boot waits for no network.
fn chained(
    units: &[(&str, &str)],
    wanted: &[(&str, &str)],
    links: &[(&str, &str)],
) -> Option<String> {
    let files: Vec<(String, String)> = BOOT_S
        .iter()
        .map(|(path, text)| ((*path).to_owned(), (*text).to_owned()))
        .chain(units.iter().map(|(name, text)| {
            let path = if name.starts_with('/') {
                (*name).to_owned()
            } else {
                format!("{WRITTEN}/{name}")
            };
            (path, (*text).to_owned())
        }))
        .collect();
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let links: Vec<(String, String)> = wanted
        .iter()
        .map(|(name, target)| {
            let target = if target.starts_with('/') {
                (*target).to_owned()
            } else {
                format!("{WRITTEN}/{target}")
            };
            (format!("{WRITTEN}/multi-user.target.wants/{name}"), target)
        })
        .chain(
            links
                .iter()
                .map(|(path, target)| ((*path).to_owned(), (*target).to_owned())),
        )
        .collect();
    let links: Vec<(&str, &str)> = links
        .iter()
        .map(|(path, target)| (path.as_str(), target.as_str()))
        .collect();
    waits_for_the_network(&files, &links)
}

/// Verifies: REQ-UPDATE-246. Technique: partition. Oracle: specification.
///
/// systemd.target(5) and systemd.unit(5) as the oracle: a target waits for
/// what it pulls in where both keep their default dependencies, and a unit
/// for what it is ordered after and what is ordered before it. Partitions
/// of the chain refused: direct; through a second unit; by a unit's own
/// `Before=`; through a template's instance; through a drop-in over a
/// package's unit; from the default target by its alias.
#[test]
fn a_boot_that_waits_for_the_network_through_any_chain_is_refused() {
    let late = "[Unit]\nAfter=network-online.target\n[Service]\nExecStart=/a\n";
    assert_eq!(
        chained(&[("a.service", late)], &[("a.service", "a.service")], &[]).as_deref(),
        Some("multi-user.target -> a.service -> network-online.target")
    );
    assert_eq!(
        chained(
            &[
                (
                    "a.service",
                    "[Unit]\nWants=b.service\nAfter=b.service\n[Service]\nExecStart=/a\n",
                ),
                (
                    "b.service",
                    "[Unit]\nDefaultDependencies=no\nAfter=network-online.target\n\
                     [Service]\nExecStart=/b\n",
                ),
            ],
            &[("a.service", "a.service")],
            &[],
        )
        .as_deref(),
        Some("multi-user.target -> a.service -> b.service -> network-online.target")
    );
    assert_eq!(
        chained(
            &[(
                "b.service",
                "[Unit]\nDefaultDependencies=no\nBefore=multi-user.target\n\
                 After=network-online.target\n[Service]\nExecStart=/b\n",
            )],
            &[("b.service", "b.service")],
            &[],
        )
        .as_deref(),
        Some("multi-user.target -> b.service -> network-online.target")
    );
    assert_eq!(
        chained(
            &[(
                "c@.service",
                "[Unit]\nAfter=network-online.target\n[Service]\nExecStart=/c %i\n",
            )],
            &[("c@lan.service", "c@.service")],
            &[],
        )
        .as_deref(),
        Some("multi-user.target -> c@lan.service -> network-online.target")
    );
    let packaged = format!("{SHIPPED}/d.service");
    let drop_in = format!("{WRITTEN}/d.service.d/10-late.conf");
    assert_eq!(
        chained(
            &[
                (
                    &packaged,
                    "[Unit]\nAfter=network.target\n[Service]\nExecStart=/d\n",
                ),
                (&drop_in, "[Unit]\nAfter=network-online.target\n"),
            ],
            &[("d.service", &packaged)],
            &[],
        )
        .as_deref(),
        Some("multi-user.target -> d.service -> network-online.target")
    );
    let alias = format!("{WRITTEN}/default.target");
    let on_the_desktop = format!("{WRITTEN}/default.target.wants/e.service");
    let the_desktop_s = format!("{WRITTEN}/e.service");
    assert_eq!(
        chained(
            &[("e.service", late)],
            &[],
            &[
                (&alias, "/usr/lib/systemd/system/graphical.target"),
                (&on_the_desktop, &the_desktop_s),
            ],
        )
        .as_deref(),
        Some("graphical.target -> e.service -> network-online.target")
    );
}

/// Verifies: REQ-UPDATE-246. Technique: partition. Oracle: specification.
///
/// The order the boot's assessment once excused: the cluster's renewal
/// after k3s, k3s after `network-online.target`, and both waited for by
/// the boot. No unit is excused any longer; the order the k3s and updates
/// modules write is let through
/// (`a_boot_that_waits_for_no_network_is_let_through`).
#[test]
fn the_cluster_s_renewal_after_k3s_both_waited_for_by_the_boot_is_refused() {
    let renewal = atomos_config::schema::update::RENEWAL;
    let k3s = atomos_config::project::K3S_UNIT;
    let renewing = format!("[Unit]\nAfter={k3s}\n[Service]\nExecStart=/renew\n");
    assert_eq!(
        chained(
            &[
                (renewal, &renewing),
                (
                    k3s,
                    "[Unit]\nDefaultDependencies=no\nAfter=network-online.target\n\
                     [Service]\nExecStart=/k3s\n",
                ),
            ],
            &[(renewal, renewal), (k3s, k3s)],
            &[],
        ),
        Some(format!(
            "multi-user.target -> {renewal} -> {k3s} -> network-online.target"
        ))
    );
}

/// Verifies: REQ-UPDATE-246. Technique: partition. Oracle: specification.
///
/// The partitions no chain holds the boot through: an ordering against a
/// unit nothing starts, which orders nothing (systemd.unit(5), `After=`);
/// a unit waited for by no target, no default dependencies, after the
/// network; the cluster's renewal after k3s, each waited for by no target,
/// in the order the k3s and updates modules write them (what they write
/// is held to this audit by the modules' own test,
/// `a_server_of_a_site_s_cluster_starts_without_waiting_for_its_network`);
/// and a tree with no unit at all.
#[test]
fn a_boot_that_waits_for_no_network_is_let_through() {
    let unstarted_b = "[Unit]\nDefaultDependencies=no\nAfter=network-online.target\n\
                       [Service]\nExecStart=/b\n";
    assert_eq!(
        chained(
            &[
                (
                    "a.service",
                    "[Unit]\nAfter=b.service\n[Service]\nExecStart=/a\n",
                ),
                ("b.service", unstarted_b),
            ],
            &[("a.service", "a.service")],
            &[],
        ),
        None
    );
    assert_eq!(
        chained(
            &[(
                "a.service",
                "[Unit]\nDefaultDependencies=no\nAfter=basic.target network-online.target\n\
                 [Service]\nExecStart=/a\n",
            )],
            &[("a.service", "a.service")],
            &[],
        ),
        None
    );
    let renewal = atomos_config::schema::update::RENEWAL;
    let k3s = atomos_config::project::K3S_UNIT;
    let renewing = format!(
        "[Unit]\nDefaultDependencies=no\nAfter=basic.target {k3s}\n\
         [Service]\nExecStart=/renew\n"
    );
    assert_eq!(
        chained(
            &[
                (renewal, &renewing),
                (
                    k3s,
                    "[Unit]\nDefaultDependencies=no\nRequires=basic.target\n\
                     Wants=network-online.target\n\
                     After=basic.target network-online.target\n\
                     [Service]\nExecStart=/k3s\n",
                ),
            ],
            &[(renewal, renewal), (k3s, k3s)],
            &[],
        ),
        None
    );
    assert_eq!(waits_for_the_network(&[], &[]), None);
}

// SPDX-License-Identifier: Apache-2.0

//! The projects under `data/machines/` booted whole, a machine beside
//! another.

use std::path::{Path, PathBuf};

use super::vaulted::admitted;

/// A project of two machines on one network, a router and a desk (round 15,
/// docs/planning/the-project-test-world.md).
pub(crate) const NEIGHBOURS: &str = "data/machines/neighbours";

/// A router whose network's clients it keeps apart, the standard, and a
/// file server on it at an address of its own that opens SSH to the network
/// (Q-492; the coordinator's decision of 2026-12-22).
pub(crate) const APART: &str = "data/machines/apart";

/// A desk behind a router that goes out by an uplink (round 15,
/// docs/planning/the-project-test-world.md).
pub(crate) const BEHIND: &str = "data/machines/behind";

/// A sensor's application on a router, asked as its people ask it, and a
/// desk beside it (roadmap M3.150): a JSON document and a PUT of Debian's
/// nginx, its journal, and the clock's certificate held to a horizon.
pub(crate) const APPLIED: &str = "data/machines/applied";

/// The report a project's test's command writes, read case by case: a
/// machine of the test world alone asks the sensor's service on a router
/// by a program of the test's own, which writes TAP 14, one case failing on
/// purpose (roadmap M3.153, decision 0277 §5). A person's own suite comes
/// as its own finished image, run as a workload of the test world (Q-709,
/// roadmap M3.302), its report read by the same readers.
pub(crate) const SUITED: &str = "data/machines/suited";

/// Three sites' routers, Berlin's the hub of a link to each other (round
/// 15, Q-274; roadmap M5.281).
pub(crate) const LINKED: &str = "data/machines/linked";
/// Two sites linked, the end that dials going out by two ways (Q-274,
/// Q-272).
pub(crate) const LINKED_UPLINKS: &str = "data/machines/linked-uplinks";

/// A site's backup hub and a machine it pulls (Q-454): tested as the
/// machine alone, the prober standing for the hub.
pub(crate) const BACKED_UP: &str = "data/machines/backup";

/// A site's backup hub and the router it stands behind, which it pulls: the
/// router's encrypted pool holds the early key's datasets alone, and no
/// unit loads a key of the pool's own (assurance-r14-1).
pub(crate) const BACKED_UP_ROUTER: &str = "data/machines/backup-router";

/// A machine whose own test imports the files it places on a pool's dataset
/// (roadmap M3.151, decision 0277 section 4), each read from the project.
pub(crate) const PLACED: &str = "data/machines/placed";
/// A site's cluster of three servers, each a member of its embedded etcd
/// (decision 0148): tested as the first, the other two booted beside it.
pub(crate) const CLUSTER: &str = "data/machines/cluster";

/// A router that goes out by two ways, fibre before LTE (Q-272, multi-WAN).
pub(crate) const UPLINKS: &str = "data/machines/uplinks";

/// A router whose links the atomos Network Manager owns, the preview only
/// `atomos test --network-manager-preview` builds (decision 0338): a fixed
/// way out on a card known by its slot, a LAN it serves on one known by
/// its address.
pub(crate) const PREVIEWED: &str = "data/machines/previewed";

/// What [`UPLINKS`]' router is asked beside every other claim: its ways out
/// in their order, each in its own table and kept while its link is down,
/// and SSH from afar answered by LTE while the fibre is up -- and, SSH
/// answering on both, a flood of forged SYNs absorbed by the SYN proxy on
/// each while a real client connects, leaving no more in the table than its
/// thresholds allow, the listener's own window scale the proxy's, a source
/// of a bogon refused on the fibre, one forged as the fibre's on `lan` and
/// one forged as `lan`'s on the fibre dropped as they arrive; the table, its
/// thresholds, and how long it keeps a routed and a translated connection
/// (measurement 0097).
pub(crate) const UPLINKS_CLAIMS: &[&str] = &[
    "networks:way_out/fibre",
    "networks:priority/fibre",
    "networks:priority/lte",
    "networks:linkdown_ignored/fibre",
    "networks:linkdown_ignored/lte",
    "networks:way_back/fibre",
    "networks:way_back/lte",
    "firewall:synproxy/fibre/22",
    "firewall:synproxy/lte/22",
    "firewall:window_scale/fibre/22",
    "firewall:bogons/fibre",
    "firewall:unspoofed/lan",
    "firewall:unspoofed/fibre",
    "firewall:unspoofed/lte",
    "firewall:connection_table",
    "firewall:handshake_thresholds",
    "firewall:tracking/routed",
    "firewall:tracking/translated",
];

/// A server behind somebody else's router, at a fixed address, that asks
/// the resolvers its `dns` block names through its own (roadmap M3.188).
pub(crate) const RESOLVING: &str = "data/machines/resolving";

/// A cluster of one behind somebody else's router, its member asking the
/// resolvers its `dns` block names through its own, which its pods ask
/// too (roadmap M5.245).
pub(crate) const RESOLVING_MEMBER: &str = "data/machines/resolving-member";

/// The machine `atomos install` writes onto its disk (V4).
pub(crate) const INSTALLED: &str = "data/machines/installed";

/// A class of desks on a router's network (round 15,
/// docs/planning/the-project-test-world.md).
pub(crate) const SAMPLED: &str = "data/machines/sampled";

/// The project `fixture`, its `files` copied into `at`, with its vault made
/// -- under [`PASSPHRASE`] -- and nothing in it: a project one of whose
/// machines serves a network, whose clock is served over NTS with a
/// certificate of the internal CA (Q-263, Q-278), whose root the first build
/// makes into the vault (M3.5). The project's directory.
pub(crate) fn with_its_vault(fixture: &str, files: &[&str], at: &Path) -> PathBuf {
    copied_with_its_vault(fixture, files, at, None)
}

/// [`with_its_vault`], the fixture's machine `from` named `to` before its
/// vault is made: in the project's list of its machines, and in its file's
/// name, which is the machine's.
pub(crate) fn with_its_vault_one_named_again(
    fixture: &str,
    files: &[&str],
    at: &Path,
    named_again: (&str, &str),
) -> PathBuf {
    copied_with_its_vault(fixture, files, at, Some(named_again))
}

/// The project at `project` with `test`, an entry of its `tests:` list,
/// written first among them: its vault's admission writes what it
/// acknowledges after them.
pub(crate) fn with_a_test_of_its_own(project: &Path, test: &str) {
    let file = project.join(atomos_config::project::FILE);
    let written = std::fs::read_to_string(&file).expect("the project");
    let tested = written.replacen("\ntests:\n", &format!("\ntests:\n{test}"), 1);
    assert_ne!(tested, written, "the project has tests of its own");
    std::fs::write(&file, tested).expect("the project, with its test");
}

/// The project `fixture`, its `files` copied into `at` -- a machine named
/// again where `named_again` says which and how -- and its vault made.
fn copied_with_its_vault(
    fixture: &str,
    files: &[&str],
    at: &Path,
    named_again: Option<(&str, &str)>,
) -> PathBuf {
    std::fs::create_dir_all(at).expect("a directory for the project");
    for file in files {
        let from = Path::new(fixture).join(file);
        match named_again {
            Some((machine, to)) if *file == atomos_config::project::FILE => {
                let text = std::fs::read_to_string(&from).expect("the project");
                let listed = text.replace(
                    &format!("  - name: {machine}\n"),
                    &format!("  - name: {to}\n"),
                );
                assert_ne!(listed, text, "{machine} is a machine {fixture} lists");
                std::fs::write(at.join(file), listed).expect("the project, copied");
            }
            Some((machine, to)) if *file == format!("{machine}.atomos.yaml") => {
                std::fs::copy(&from, at.join(format!("{to}.atomos.yaml"))).expect("the fixture");
            }
            _ => {
                std::fs::copy(&from, at.join(file)).expect("the fixture");
            }
        }
    }
    admitted(at.as_os_str());
    at.to_owned()
}

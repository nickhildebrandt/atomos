// SPDX-License-Identifier: Apache-2.0

//! The projects under `data/machines/` booted whole, a machine beside
//! another.

use std::path::{Path, PathBuf};

use super::vaulted::{PASSPHRASE, atomos_typed};

/// A project of two machines on one network, a router and a desk (round 15,
/// docs/planning/the-project-test-world.md).
pub(crate) const NEIGHBOURS: &str = "data/machines/neighbours";

/// A desk behind a router that goes out by an uplink (round 15,
/// docs/planning/the-project-test-world.md).
pub(crate) const BEHIND: &str = "data/machines/behind";

/// Two sites' routers joined by a link between them (round 15, Q-274).
pub(crate) const LINKED: &str = "data/machines/linked";
/// Two sites linked, the end that dials going out by two ways (Q-274,
/// Q-272).
pub(crate) const LINKED_UPLINKS: &str = "data/machines/linked-uplinks";

/// A router that goes out by two ways, fibre before LTE (Q-272, multi-WAN).
pub(crate) const UPLINKS: &str = "data/machines/uplinks";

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
    std::fs::create_dir_all(at).expect("a directory for the project");
    for file in files {
        std::fs::copy(Path::new(fixture).join(file), at.join(file)).expect("the fixture");
    }
    let vault = at.as_os_str();
    atomos_typed(
        &["admin".as_ref(), "init".as_ref(), vault, "tester".as_ref()],
        &[PASSPHRASE, PASSPHRASE],
    );
    at.to_owned()
}

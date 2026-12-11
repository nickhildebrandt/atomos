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

/// The machine `atomos install` writes onto its disk (V4).
pub(crate) const INSTALLED: &str = "data/machines/installed";

/// A class of desks on a router's network (round 15,
/// docs/planning/the-project-test-world.md).
pub(crate) const SAMPLED: &str = "data/machines/sampled";

/// The project `fixture`, its `files` copied into `at`, with its vault made
/// -- under [`PASSPHRASE`] -- and the internal CA's root in it: a project
/// one of whose machines serves a network, whose clock is served over NTS
/// with a certificate of that root (Q-263, Q-278), as an operator makes it
/// before the first build. The project's directory.
pub(crate) fn with_its_root(fixture: &str, files: &[&str], at: &Path) -> PathBuf {
    std::fs::create_dir_all(at).expect("a directory for the project");
    for file in files {
        std::fs::copy(Path::new(fixture).join(file), at.join(file)).expect("the fixture");
    }
    let vault = at.as_os_str();
    atomos_typed(
        &["vault".as_ref(), "init".as_ref(), vault],
        &[PASSPHRASE, PASSPHRASE],
    );
    atomos_typed(&["vault".as_ref(), "ca".as_ref(), vault], &[PASSPHRASE]);
    at.to_owned()
}

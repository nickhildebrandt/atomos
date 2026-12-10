// SPDX-License-Identifier: Apache-2.0

//! The projects under `tests/fixtures/` booted whole, a machine beside
//! another.

/// A project of two machines on one network, a router and a desk (round 15,
/// docs/planning/the-project-test-world.md).
pub(crate) const NEIGHBOURS: &str = "tests/fixtures/neighbours";

/// A desk behind a router that goes out by an uplink (round 15,
/// docs/planning/the-project-test-world.md).
pub(crate) const BEHIND: &str = "tests/fixtures/behind";

/// Two sites' routers joined by a link between them (round 15, Q-274).
pub(crate) const LINKED: &str = "tests/fixtures/linked";

/// The machine `atomos install` writes onto its disk (V4).
pub(crate) const INSTALLED: &str = "tests/fixtures/installed";

/// A class of desks on a router's network (round 15,
/// docs/planning/the-project-test-world.md)./// A class of desks on a router's network (round 15,
/// docs/planning/the-project-test-world.md).
pub(crate) const SAMPLED: &str = "tests/fixtures/sampled";

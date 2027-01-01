// SPDX-License-Identifier: Apache-2.0

//! What the toolchain's releases ask of the environment they are built in,
//! held to the environment's packages at each update of its state (brief
//! gnupart, item 4; roadmap M24.5): glibc's `INSTALL` and GCC's
//! installation manual each name the least version of a tool they are
//! built with (`make`, `python`, `bison`, ...), and the toolchain's file
//! keeps each with where the release says it
//! ([`atomos_recipe::toolchain::Requirement`]). A Debian stable environment
//! moves only by its point releases; a release of the line moves by its
//! pins -- either can leave a tool below what a release asks, and configure
//! does not always say so before the build fails late, or builds something
//! else.
//!
//! A requirement is met where the environment lays its package at a version
//! whose upstream part -- the Debian version without its epoch and its
//! revision, as the release counts versions -- is at least the one asked,
//! compared as dpkg compares versions ([`atomos_debian::version::compare`]).

use std::cmp::Ordering;

use atomos_debian::version;
use atomos_recipe::toolchain::{Requirement, Toolchain};

atomos_error::error! {
    /// A requirement the environment does not meet: what is asked, and the
    /// package's version as laid, none where the package is not laid.
    #[error(
        "{} asks for {} {} at least ({}), and the environment's {} is {}",
        requirement.recipe,
        requirement.tool,
        requirement.at_least,
        cited(requirement),
        requirement.package,
        laid.as_deref().unwrap_or("not laid")
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unmet {
        /// What the release asks.
        pub requirement: Requirement,
        /// The package's version as laid.
        pub laid: Option<String>,
    }
}

/// Where the release says it, as its citations are written.
fn cited(requirement: &Requirement) -> String {
    requirement
        .verified_in
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Each of the toolchain's requirements the environment's packages, `laid`
/// as each package's name and Debian version, do not meet, in the
/// toolchain's order: none where every one is met.
#[must_use]
pub fn unmet(toolchain: &Toolchain, laid: &[(&str, &str)]) -> Vec<Unmet> {
    toolchain
        .environment
        .requires
        .iter()
        .filter_map(|requirement| {
            let version = laid
                .iter()
                .find(|(package, _)| *package == requirement.package.as_str())
                .map(|(_, version)| *version);
            let met = version.is_some_and(|version| {
                version::compare(upstream(version), requirement.at_least.as_str()) != Ordering::Less
            });
            (!met).then(|| Unmet {
                requirement: requirement.clone(),
                laid: version.map(str::to_owned),
            })
        })
        .collect()
}

/// A Debian version's upstream part: without its epoch (`1:`) and its
/// revision (`-2`), the version its project released.
fn upstream(debian: &str) -> &str {
    let without_epoch = debian.split_once(':').map_or(debian, |(_, rest)| rest);
    without_epoch
        .rsplit_once('-')
        .map_or(without_epoch, |(upstream, _)| upstream)
}

#[cfg(test)]
mod tests {
    use super::upstream;

    /// Requirement: a Debian version is compared by what its project
    /// released, so that an epoch never meets a requirement by itself.
    /// Technique: equivalence partitioning of the version's form. Oracle:
    /// Debian Policy 5.6.12, "Version".
    #[test]
    fn a_debian_version_s_upstream_part_is_its_project_s() {
        assert_eq!(upstream("1:5.2.1-2"), "5.2.1");
        assert_eq!(upstream("4.4.1-2"), "4.4.1");
        assert_eq!(upstream("3.13.5"), "3.13.5");
        assert_eq!(upstream("2:1.0-rc1-3"), "1.0-rc1");
    }
}

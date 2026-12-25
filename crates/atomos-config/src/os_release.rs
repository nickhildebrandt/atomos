// SPDX-License-Identifier: Apache-2.0

//! What atomos says of itself in a system's `os-release(5)` (M24.56, the
//! owner's 2026-12-23 04:09: the system identifies itself as atomos with
//! atomos's version): its name, its release, where it is described and
//! where a defect of it is reported (Q-420). The
//! `identity` module writes them, and the identity claims hold a running
//! machine to them, from this one place.
//!
//! The release is the workspace's version, the one every program of atomos
//! says (decision 0068), read here as Cargo states it to this crate rather
//! than through `atomos-version`: that crate's build script runs again on
//! every commit it is told of, and a library below every program that
//! linked it would be compiled anew with each.

/// The name the system goes by, in the form `os-release(5)` asks of `NAME=`
/// and `ID=` alike: lower case, no space.
pub const NAME: &str = "atomos";

/// The release of atomos, the workspace's version: what `VERSION_ID=` says.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Where atomos is described for its users: the workspace's `homepage`,
/// which the host package names too (decision 0069). `HOME_URL=`.
pub const HOMEPAGE: &str = env!("CARGO_PKG_HOMEPAGE");

/// Where a defect of atomos is reported, `BUG_REPORT_URL=`: the project's
/// one contact address (Q-420, `atomos_namespace::ADDRESS`), as a `mailto:`
/// URI, which os-release(5) allows beside `https:`. The address alone, of
/// os-release's addresses of the project: `SUPPORT_URL=` is for a vendor's
/// support, which atomos does not offer, and Q-420 has no mailbox per
/// purpose.
#[must_use]
pub fn bug_report_url() -> String {
    format!("mailto:{}", atomos_namespace::ADDRESS)
}

/// The system's name for a person, `PRETTY_NAME=`: [`NAME`] and the
/// release, `version` (`atomos 0.1.0`). What `hostnamectl`, a boot menu and
/// a console's login show.
#[must_use]
pub fn pretty_name(version: &str) -> String {
    format!("{NAME} {version}")
}

#[cfg(test)]
mod tests {
    use super::{HOMEPAGE, NAME, VERSION, bug_report_url, pretty_name};

    /// Whether `text` is of os-release(5)'s `ID`/`VERSION_ID` characters.
    fn of_an_id(text: &str) -> bool {
        !text.is_empty()
            && text
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
    }

    /// Requirement: os-release(5) on `NAME=` and `ID=` (M24.56). Technique:
    /// specification check. Oracle: os-release(5)'s `ID` characters.
    #[test]
    fn the_name_is_one_an_id_may_be() {
        assert!(of_an_id(NAME), "{NAME}");
    }

    /// Requirement: os-release(5) on `VERSION_ID` (M24.56), which the
    /// identity module writes this version into, and a name with it.
    /// Technique: specification check. Oracle: os-release(5)'s `VERSION_ID`
    /// characters, and the pretty name the two said apart by one space.
    #[test]
    fn the_version_is_one_os_release_may_carry_and_the_name_says_it() {
        assert!(of_an_id(VERSION), "{VERSION}");
        assert_eq!(pretty_name(VERSION), format!("atomos {VERSION}"));
    }

    /// Verifies: REQ-NAMESPACE-14. Technique: partition. Oracle: specification.
    ///
    /// os-release's `BUG_REPORT_URL=` is the project's one contact address
    /// (Q-420), in the `mailto:` form (RFC 6068) os-release(5) allows.
    #[test]
    fn a_defect_is_reported_to_the_project_s_one_address() {
        assert_eq!(bug_report_url(), "mailto:info@ts13.de");
    }

    /// Requirement: os-release(5) on `HOME_URL=`, an address a person opens
    /// (M24.56). Technique: specification check. Oracle: an `https` address
    /// with a host after the scheme.
    #[test]
    fn the_homepage_is_an_https_address() {
        assert!(
            HOMEPAGE
                .strip_prefix("https://")
                .is_some_and(|rest| !rest.is_empty()),
            "{HOMEPAGE}"
        );
    }
}

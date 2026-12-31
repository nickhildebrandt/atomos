// SPDX-License-Identifier: Apache-2.0

//! What atomos says of itself in a system's `os-release(5)` (M24.56, the
//! owner's 2026-12-23 04:09: the system identifies itself as atomos with
//! atomos's version): its name, its release, where it is described and
//! where a defect of it is reported (Q-420) -- and the greeting of a login,
//! which says the system as `os-release` does (roadmap M18.55). The
//! `identity` module writes them, and the identity claims hold a running
//! machine to them, from this one place.
//!
//! The release is the workspace's version, the one every program of atomos
//! says (decision 0068), read here as Cargo states it to this crate rather
//! than through `atomos-version`: that crate's build script runs again on
//! every commit it is told of, and a library below every program that
//! linked it would be compiled anew with each.

/// The name the system goes by, in the form `os-release(5)` asks of `NAME=`
/// and `ID=` alike: lower case, no space. The tree's one name file, read as
/// the program is compiled (`atomos_namespace::system`, decision 0429):
/// `atomos` in atomos's own tree, its maker's in an own atomos.
pub const NAME: &str = atomos_namespace::system::NAME;

/// The project an own atomos is made from, whose name its pretty name
/// keeps beside its own (decision 0429; the owner's ob-3 of 2026-12-30:
/// the name atomos only beside an own name).
pub const PROJECT: &str = "atomos";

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

/// The fields of `os-release` that say where the project that made the
/// system is reached, each with its value: `HOME_URL=` ([`HOMEPAGE`]) and
/// `BUG_REPORT_URL=` ([`bug_report_url`]) where the system is atomos's
/// own; none for an own atomos, which the project does not support and
/// whose defects are its maker's (decision 0429; the owner's
/// D-20261230-0055-2).
#[must_use]
pub fn addresses() -> Vec<(&'static str, String)> {
    addresses_of(NAME)
}

/// The address fields the system named `name` says: atomos's for
/// [`PROJECT`], none for any other name. [`addresses`] is this of
/// [`NAME`]; a writer of `os-release` takes the name so that a test holds
/// both forms.
#[must_use]
pub fn addresses_of(name: &str) -> Vec<(&'static str, String)> {
    if name == PROJECT {
        vec![
            ("HOME_URL", HOMEPAGE.to_owned()),
            ("BUG_REPORT_URL", bug_report_url()),
        ]
    } else {
        Vec::new()
    }
}

/// The system's name for a person, `PRETTY_NAME=`: [`NAME`] and the
/// release, `version` (`atomos 0.1.0`); for an own atomos, [`PROJECT`]'s
/// name first and the own name in brackets after it (`atomos (kestrel)
/// 0.1.0`; decision 0429, the owner's ob-3 as recommended). What
/// `hostnamectl` and a boot menu show.
#[must_use]
pub fn pretty_name(version: &str) -> String {
    pretty_name_of(NAME, version)
}

/// The pretty name of the system named `name` at the release `version`, as
/// [`pretty_name`] says it of [`NAME`].
#[must_use]
pub fn pretty_name_of(name: &str, version: &str) -> String {
    if name == PROJECT {
        format!("{name} {version}")
    } else {
        format!("{PROJECT} ({name}) {version}")
    }
}

/// The label of the greeting's line that says the system ([`system_line`]).
pub const SYSTEM: &str = "System";

/// What an SSH login is greeted with, `/etc/motd` (`motd(5)`; roadmap
/// M18.55), as far as the machine's own facts say it: the machine's name,
/// `machine`, and its `description` where it has one -- the machine's name
/// for a person -- a line each. Each line is labelled, the labels aligned
/// on their colon as `hostnamectl` aligns its fields, so that a description
/// reads as one whatever it says -- and aligned with the system's line,
/// which the build adds below them ([`system_line`]). The `identity` module
/// writes them, and the claim `identity:greeting` holds a login to them.
#[must_use]
pub fn greeting(machine: &str, description: Option<&str>) -> String {
    use std::fmt::Write as _;

    let lines: Vec<(&str, &str)> = [("Machine", Some(machine)), ("Description", description)]
        .into_iter()
        .filter_map(|(label, value)| value.map(|value| (label, value)))
        .collect();
    let width = lines
        .iter()
        .map(|(label, _)| label.len())
        .chain([SYSTEM.len()])
        .max()
        .unwrap_or_default();
    lines
        .iter()
        .fold(String::new(), |mut said, (label, value)| {
            let _ = writeln!(said, "{label:>width$}: {value}");
            said
        })
}

/// The last line of the greeting `greeting` ([`greeting`]): the system,
/// [`NAME`] and the image's version, `image_version`, as [`pretty_name`]
/// says a system and its release (`atomos (kestrel) <version>` for an own
/// atomos, decision 0429) -- `IMAGE_VERSION` of
/// `os-release`, the version the management names an image by (decision
/// 0078), and not the release, which stays the same under the rolling
/// release -- its label aligned on the colon of the lines above it. The
/// build writes it once it has stamped the version into `os-release`, so
/// that one writer says the version and the greeting cannot name another
/// than the file; the claim `identity:greeting_version` holds the two to
/// each other on a running machine.
#[must_use]
pub fn system_line(greeting: &str, image_version: &str) -> String {
    let width = greeting
        .lines()
        .next()
        .and_then(|line| line.find(':'))
        .unwrap_or_default()
        .max(SYSTEM.len());
    format!(
        "{SYSTEM:>width$}: {}\n",
        pretty_name_of(NAME, image_version)
    )
}

#[cfg(test)]
mod tests {
    use super::{
        HOMEPAGE, NAME, PROJECT, VERSION, addresses, addresses_of, bug_report_url, greeting,
        pretty_name, pretty_name_of, system_line,
    };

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
        let said = pretty_name(VERSION);
        assert_eq!(said, pretty_name_of(NAME, VERSION));
        assert!(said.ends_with(&format!(" {VERSION}")), "{said}");
    }

    /// Verifies: REQ-RELEASE-120. Technique: partition. Oracle:
    /// specification.
    ///
    /// The project's name and an own one: decision 0429's sentence, "the
    /// pretty name is `atomos (<name>) <version>`" for an own name, and
    /// `atomos <version>` for atomos's (the owner's ob-3 as recommended,
    /// whose example puts atomos first).
    #[test]
    fn an_own_atomos_says_atomos_beside_its_own_name() {
        assert_eq!(PROJECT, "atomos");
        assert_eq!(pretty_name_of("atomos", "0.1.0"), "atomos 0.1.0");
        assert_eq!(pretty_name_of("kestrel", "0.1.0"), "atomos (kestrel) 0.1.0");
        assert_eq!(
            pretty_name_of("atomos-lab", "0.2.0-nightly.20261230"),
            "atomos (atomos-lab) 0.2.0-nightly.20261230"
        );
    }

    /// Verifies: REQ-RELEASE-121, REQ-NAMESPACE-14. Technique: partition.
    /// Oracle: specification.
    ///
    /// atomos's own system names the project's addresses, and an own
    /// atomos none (decision 0429: no support).
    #[test]
    fn only_atomos_s_own_system_names_the_project_s_addresses() {
        assert_eq!(addresses(), addresses_of(NAME));
        assert_eq!(
            addresses_of("atomos"),
            [
                ("HOME_URL", HOMEPAGE.to_owned()),
                ("BUG_REPORT_URL", "mailto:info@ts13.de".to_owned()),
            ]
        );
        assert_eq!(addresses_of("kestrel"), Vec::<(&str, String)>::new());
    }

    /// Verifies: REQ-NAMESPACE-14. Technique: partition. Oracle: specification.
    ///
    /// os-release's `BUG_REPORT_URL=` is the project's one contact address
    /// (Q-420), in the `mailto:` form (RFC 6068) os-release(5) allows.
    #[test]
    fn a_defect_is_reported_to_the_project_s_one_address() {
        assert_eq!(bug_report_url(), "mailto:info@ts13.de");
    }

    /// Requirement: roadmap M18.55, a login is greeted by the machine's
    /// name, its description where it has one, and the system's name and
    /// the image's version (the coordinator's ruling of 2026-12-29 19:08,
    /// item 6). Technique: equivalence partitioning, with a description and
    /// without. Oracle: the text by hand, the labels right-aligned on their
    /// colon to the longest present, as `hostnamectl` aligns its own.
    #[test]
    fn a_login_is_greeted_by_the_machine_s_name_its_description_and_the_system() {
        let described = greeting("gw01", Some("Gateway for the Berlin office"));
        assert_eq!(
            format!("{described}{}", system_line(&described, "20261230t1200z")),
            "    Machine: gw01\n\
             Description: Gateway for the Berlin office\n     System: atomos 20261230t1200z\n"
        );
        let undescribed = greeting("files", None);
        assert_eq!(
            format!(
                "{undescribed}{}",
                system_line(&undescribed, "20270101t0000z")
            ),
            "Machine: files\n System: atomos 20270101t0000z\n"
        );
    }

    /// Requirement: roadmap M18.55, the system's line aligned with the
    /// lines above it whatever they are. Technique: boundary value analysis
    /// -- no line above, and a first line whose label is no longer than
    /// the system's. Oracle: the label at its own width, by hand.
    #[test]
    fn the_system_s_line_stands_alone_at_its_own_width() {
        assert_eq!(system_line("", "1"), "System: atomos 1\n");
        assert_eq!(system_line("Name: x\n", "1"), "System: atomos 1\n");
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

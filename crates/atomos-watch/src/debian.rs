// SPDX-License-Identifier: Apache-2.0

//! Debian's suites read for the host packages `ci/tools.tsv` pins: the
//! drawer of every machine's 3D screen, whose version moves a reference
//! picture, installed from snapshot.debian.org of one fixed date
//! (`ci/host-setup.sh`), so that a pin never grows old in silence (the
//! coordinator's ruling of 2026-12-30 on block virgltests' review,
//! finding 3).
//!
//! Each pinned row is looked up in the index of each of Debian 13's
//! suites a build machine reads -- `trixie`, `trixie-updates` and
//! `trixie-security` ([`SUITES`]) -- and a newer version there, as dpkg
//! orders versions, is a work item of `ci/tools.tsv` due the day it is
//! found: [`Urgency::Prompt`], three days, where the security suite has it
//! and the package is built from QEMU's or Mesa's source ([`PROMPT`]);
//! [`Urgency::Routine`], fourteen, otherwise. Moving the pin is one commit:
//! the snapshot's date, the rows, and the references blessed again.

use std::cmp::Ordering;

use atomos_ci::tools::Tool;
use atomos_conformance::tools::Kind;
use atomos_debian::packages::{self, Package};
use atomos_debian::source::Source;
use atomos_debian::{paragraph, version};
use jiff::civil::Date;

use super::items::{Found, Key, Urgency};

/// One of Debian's suites, as its archive serves it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Suite {
    /// The archive's root.
    pub archive: &'static str,
    /// The suite.
    pub name: &'static str,
    /// Whether it is the security suite.
    pub security: bool,
}

impl Suite {
    /// The suite's index of the packages of `main` for amd64, compressed
    /// with xz, as the archive serves it.
    #[must_use]
    pub fn index(&self) -> String {
        format!(
            "{}/dists/{}/main/binary-amd64/Packages.xz",
            self.archive, self.name
        )
    }

    /// The suite as the watch names its source.
    #[must_use]
    pub fn source(&self) -> String {
        format!("Debian {}", self.name)
    }
}

/// Debian 13's suites a build machine reads (its sources, read on the
/// build VMs 2026-12-30), read for the pinned rows.
pub const SUITES: [Suite; 3] = [
    Suite {
        archive: "https://deb.debian.org/debian",
        name: "trixie",
        security: false,
    },
    Suite {
        archive: "https://deb.debian.org/debian",
        name: "trixie-updates",
        security: false,
    },
    Suite {
        archive: "https://security.debian.org/debian-security",
        name: "trixie-security",
        security: true,
    },
];

/// The source packages whose security update a pinned row holds back for
/// [`Urgency::Prompt`]'s three days: QEMU and Mesa.
pub const PROMPT: [&str; 2] = ["qemu", "mesa"];

/// A row of `ci/tools.tsv` that pins a Debian package: its name and its
/// version, as dpkg writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pinned {
    /// The package.
    pub name: String,
    /// The version pinned.
    pub version: String,
}

/// The rows of `tools` that pin a Debian package.
#[must_use]
pub fn pinned(tools: &[Tool]) -> Vec<Pinned> {
    tools
        .iter()
        .filter(|tool| tool.kind == Kind::Package)
        .filter_map(|tool| {
            tool.version.as_ref().map(|version| Pinned {
                name: tool.name.clone(),
                version: version.clone(),
            })
        })
        .collect()
}

/// What `suite`'s `index` asks of the rows `pinned` on `today`: an item of
/// each row the suite has at a newer version, due that day.
///
/// # Errors
///
/// [`packages::Error`]: a paragraph of the index, or the package of a
/// pinned name, that does not read.
pub fn behind(
    pinned: &[Pinned],
    suite: &Suite,
    index: &str,
    today: Date,
) -> Result<Vec<Found>, packages::Error> {
    let mut found: Vec<Found> = Vec::new();
    for read in paragraph::paragraphs(index) {
        let paragraph = read.map_err(packages::Error::Paragraph)?;
        let Some(row) = paragraph
            .get("Package")
            .and_then(|value| value.simple())
            .and_then(|name| pinned.iter().find(|row| row.name == name))
        else {
            continue;
        };
        let package = Package::of(paragraph)?;
        if version::compare(package.version, &row.version) != Ordering::Greater {
            continue;
        }
        let (source, _) = Source::or_own(package.source, package.name, package.version);
        let urgency = if suite.security && PROMPT.contains(&source) {
            Urgency::Prompt
        } else {
            Urgency::Routine
        };
        let key = Key::new(atomos_conformance::tools::LIST, &row.name, package.version);
        // An index names a package once; a second paragraph of the same
        // version is the same item.
        if found.iter().any(|one| one.key == key) {
            continue;
        }
        // A source's newer version (`docs/upkeep`: the CI's host tools are
        // sources), due the day it is found.
        found.push(Found::version(
            key,
            urgency,
            today,
            format!(
                "{} pins {} at {}, and Debian's {} has {}{}: move the snapshot's date in \
                 ci/host-setup.sh and the rows of its source, and bless the references \
                 again, in one commit",
                atomos_conformance::tools::LIST,
                row.name,
                row.version,
                suite.name,
                package.version,
                if urgency == Urgency::Prompt {
                    format!(", a security update of {source}")
                } else {
                    String::new()
                }
            ),
        ));
    }
    Ok(found)
}

/// Whether the row of `name` in `pinned` has reached `release`: pins it,
/// or a later version.
#[must_use]
pub fn reached(pinned: &[Pinned], name: &str, release: &str) -> bool {
    pinned
        .iter()
        .find(|row| row.name == name)
        .is_some_and(|row| version::compare(&row.version, release) != Ordering::Less)
}

#[cfg(test)]
mod tests {
    //! The rows held to an index of the test's own: the oracle is the
    //! coordinator's ruling of 2026-12-30 (block virgltests' review,
    //! finding 3) and dpkg's ordering of versions.

    use jiff::civil::{Date, date};

    use super::{Pinned, SUITES, Suite, behind, pinned, reached};
    use crate::items::Urgency;

    const TODAY: Date = date(2099, 1, 10);

    /// QEMU's emulator's package, as atomos-qemu alone names it.
    const QEMU: &str = atomos_qemu::machine::QEMU_PACKAGE;

    /// A paragraph of an index: `name` at `version`, built from `source`
    /// where one is named.
    fn paragraph(name: &str, version: &str, source: Option<&str>) -> String {
        format!(
            "Package: {name}\n{}Version: {version}\nArchitecture: amd64\n\
             Filename: pool/main/x/{name}_{version}_amd64.deb\nSHA256: {}\n\n",
            source.map_or_else(String::new, |source| format!("Source: {source}\n")),
            "0".repeat(64)
        )
    }

    fn rows() -> Vec<Pinned> {
        [
            (QEMU, "1:10.0.13+ds-0+deb13u1"),
            ("libgbm1", "25.0.7-2+deb13u1"),
            ("libepoxy0", "1.5.10-2"),
        ]
        .map(|(name, version)| Pinned {
            name: name.to_owned(),
            version: version.to_owned(),
        })
        .into()
    }

    /// Verifies: REQ-DEP-295.
    /// Technique: partition -- in the main suite a newer QEMU (by its
    /// revision, named twice), an older Mesa and the same libepoxy, a
    /// package no row pins: one routine item; in the security suite a newer QEMU and Mesa
    /// (by their sources) and libepoxy (its own): prompt, prompt and
    /// routine. Oracle: the ruling's terms and dpkg's ordering.
    #[test]
    fn a_newer_version_in_a_suite_is_an_item_of_the_list_by_its_term() {
        let index = [
            paragraph(QEMU, "1:10.0.13+ds-0+deb13u2", Some("qemu")),
            paragraph(QEMU, "1:10.0.13+ds-0+deb13u2", Some("qemu")),
            paragraph("libgbm1", "25.0.7-2", Some("mesa")),
            paragraph("libepoxy0", "1.5.10-2", None),
            paragraph("zlib1g", "1:9.9-1", None),
        ]
        .concat();
        let main = behind(&rows(), &SUITES[0], &index, TODAY).expect("read");
        assert_eq!(main.len(), 1);
        assert_eq!(
            (
                main[0].key.directory.as_str(),
                main[0].key.upstream.as_str(),
                main[0].key.release.as_str(),
                main[0].urgency,
                main[0].due
            ),
            (
                "ci/tools.tsv",
                QEMU,
                "1:10.0.13+ds-0+deb13u2",
                Urgency::Routine,
                TODAY
            )
        );
        assert!(
            main[0].what.starts_with(&format!(
                "ci/tools.tsv pins {QEMU} at 1:10.0.13+ds-0+deb13u1, and Debian's trixie has \
                 1:10.0.13+ds-0+deb13u2: move the snapshot's date"
            )),
            "{}",
            main[0].what
        );
        let security = [
            paragraph(QEMU, "1:10.0.14+ds-0+deb13u1", Some("qemu")),
            paragraph(
                "libgbm1",
                "25.0.7-2+deb13u2",
                Some("mesa (25.0.7-2+deb13u2)"),
            ),
            paragraph("libepoxy0", "1.5.10-2+deb13u1", None),
        ]
        .concat();
        let urgencies: Vec<(String, Urgency)> = behind(&rows(), &SUITES[2], &security, TODAY)
            .expect("read")
            .into_iter()
            .map(|found| (found.key.upstream, found.urgency))
            .collect();
        assert_eq!(
            urgencies,
            [
                (QEMU.to_owned(), Urgency::Prompt),
                ("libgbm1".to_owned(), Urgency::Prompt),
                ("libepoxy0".to_owned(), Urgency::Routine),
            ]
        );
    }

    /// Verifies: REQ-DEP-295.
    /// Technique: partition -- an index that does not read, and a pinned
    /// package's paragraph that lacks a fact, refused; an index that does
    /// not name a row, nothing.
    #[test]
    fn an_index_that_does_not_read_is_refused() {
        assert!(behind(&rows(), &SUITES[0], "Package: libgbm1\nbroken\n", TODAY).is_err());
        assert!(
            behind(
                &rows(),
                &SUITES[0],
                "Package: libgbm1\nVersion: 26\n\n",
                TODAY
            )
            .is_err()
        );
        assert_eq!(
            behind(&rows(), &SUITES[0], &paragraph("other", "1", None), TODAY).expect("read"),
            Vec::new()
        );
    }

    /// Verifies: REQ-DEP-295.
    /// Technique: boundary -- a row at the release, past it, before it,
    /// and no row. Oracle: dpkg's ordering of versions.
    #[test]
    fn a_row_has_reached_a_release_it_pins_or_passed() {
        let rows = rows();
        assert!(reached(&rows, "libepoxy0", "1.5.10-2"));
        assert!(reached(&rows, "libepoxy0", "1.5.10-1"));
        assert!(!reached(&rows, "libepoxy0", "1.5.10-2+deb13u1"));
        assert!(!reached(&rows, "nothing", "1"));
    }

    /// Verifies: REQ-DEP-295.
    /// Technique: partition -- the list's rows: a pinned package and an
    /// unpinned one. Oracle: `ci/tools.tsv`'s header.
    #[test]
    fn the_pinned_rows_are_the_list_s_packages_with_a_version() {
        let tools = atomos_ci::tools::read(
            "package\tlibepoxy0\t1.5.10-2\teffect\tci/host-setup.sh\tthe drawer\n\
             package\tgit\t-\teffect\tci/host-setup.sh\tthe tree\n",
        )
        .expect("read");
        assert_eq!(
            pinned(&tools),
            [Pinned {
                name: "libepoxy0".to_owned(),
                version: "1.5.10-2".to_owned()
            }]
        );
    }

    /// Verifies: REQ-DEP-295.
    /// Technique: specification -- the suites read and where their
    /// indexes are. Oracle: Debian's archive layout and a build VM's
    /// sources (read 2026-12-30).
    #[test]
    fn the_suites_are_debian_13_s_with_their_indexes() {
        let named: Vec<(String, bool)> = SUITES
            .iter()
            .map(|suite: &Suite| (suite.source(), suite.security))
            .collect();
        assert_eq!(
            named,
            [
                ("Debian trixie".to_owned(), false),
                ("Debian trixie-updates".to_owned(), false),
                ("Debian trixie-security".to_owned(), true),
            ]
        );
        assert_eq!(
            SUITES[2].index(),
            "https://security.debian.org/debian-security/dists/trixie-security/main/binary-amd64/Packages.xz"
        );
    }
}

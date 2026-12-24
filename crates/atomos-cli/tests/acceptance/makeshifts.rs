// SPDX-License-Identifier: Apache-2.0

//! The members of the closed list of makeshifts (`atomos_config::makeshift`)
//! that a package brings, held to the images the harness builds. Only a built
//! image holds what its packages lay. The members atomos writes itself are
//! held to the repository's configurations instead, by atomos-modules'
//! `makeshifts` test.
//!
//! Each such member has a witness: an image the harness builds that holds it.
//! Every build of a witness checks that its record's makeshifts, the audit's
//! own reading of the finished image, still name the member. A member that no
//! image holds any more therefore fails the build of its witness, and comes
//! off the list rather than staying until its day. A member with no witness
//! fails at once.
//!
//! Verifies: noshellrule's brief, "the list equals what the reference images
//! hold, and a member without a use fails" (the owner's hard rule of
//! 2026-12-23, CONTRIBUTING §3; review finding 4).
//! Technique: exhaustive over the list's members a package brings. Oracle:
//! the build's record (`makeshifts`), written from the audit of the image.

use std::collections::BTreeSet;
use std::path::Path;

use atomos_config::makeshift::Makeshift;

/// An image the harness builds: its configuration's file name without
/// `.atomos.yaml`, and whether it is built with the atomos Desktop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Image {
    /// The configuration's name.
    pub(crate) name: &'static str,
    /// Whether the atomos Desktop is handed to its build.
    pub(crate) desktop: bool,
}

/// Every member a package brings, by its witness. The witnesses are built
/// from their fixtures as they are: the vaulted machine, the pool's machine,
/// the radio, the prober and the flagship's gateway by every test that builds
/// them, the bounded machine whenever it is built with the Desktop, and the
/// laptop desktop example, which the release tier's warmed test builds as
/// its project. A witness is chosen among the images that hold the member
/// as the builds' records show them.
pub(crate) const WITNESSES: &[(Image, &[Makeshift])] = &[
    (
        Image {
            name: "vaulted",
            desktop: false,
        },
        &[
            Makeshift::SysvScripts,
            Makeshift::SysvInstall,
            Makeshift::ConsoleSetup,
            Makeshift::ManDb,
            Makeshift::KernelHooks,
            Makeshift::Chrony,
            Makeshift::Ppp,
            Makeshift::Unbound,
            Makeshift::PamNamespace,
            Makeshift::Smartmontools,
            Makeshift::Motd,
            Makeshift::DebugShell,
            Makeshift::Networkd,
            Makeshift::WireguardQuick,
            Makeshift::UdevShells,
            Makeshift::DocumentationExamples,
            Makeshift::Python,
            Makeshift::OpenSslMisc,
            Makeshift::PackageHelpers,
            Makeshift::UnrecipedExamples,
            Makeshift::RootStoreExamples,
        ],
    ),
    (
        Image {
            name: "pooled",
            desktop: false,
        },
        &[
            Makeshift::OpenZfs,
            Makeshift::ZfsTestSuite,
            Makeshift::Runit,
            Makeshift::OpenSsh,
        ],
    ),
    (
        Image {
            name: "bounded",
            desktop: true,
        },
        &[
            Makeshift::X11,
            Makeshift::ChromiumLauncher,
            Makeshift::LibgcryptHelper,
        ],
    ),
    (
        Image {
            name: "radio",
            desktop: false,
        },
        &[Makeshift::WpaHooks, Makeshift::AlsaRestore],
    ),
    (
        Image {
            name: "prober",
            desktop: false,
        },
        &[Makeshift::MaintainerScripts],
    ),
    (
        Image {
            name: "gw01",
            desktop: false,
        },
        &[Makeshift::VimMacros],
    ),
    (
        Image {
            name: "kq7zvx",
            desktop: true,
        },
        &[Makeshift::ReportbugHooks],
    ),
];

/// The image `configuration` names, built with the Desktop or not.
fn image_of(configuration: &str, desktop: bool) -> Option<Image> {
    let file = Path::new(configuration).file_name()?.to_str()?;
    let name = file.strip_suffix(".atomos.yaml")?;
    WITNESSES
        .iter()
        .map(|(image, _)| *image)
        .find(|image| image.name == name && image.desktop == desktop)
}

/// The members `record`, a build's record, says the image holds.
fn held_by(record: &str) -> BTreeSet<String> {
    let record: serde_json::Value = serde_json::from_str(record).expect("the record is JSON");
    record["makeshifts"]
        .as_array()
        .expect("the record names the makeshifts its image holds")
        .iter()
        .map(|member| member.as_str().expect("a member's name").to_owned())
        .collect()
}

/// The members of the image `configuration` that it witnesses but `record`
/// does not name: none where it witnesses nothing.
fn unheld(record: &str, configuration: &str, desktop: bool) -> Vec<Makeshift> {
    let Some(image) = image_of(configuration, desktop) else {
        return Vec::new();
    };
    let held = held_by(record);
    WITNESSES
        .iter()
        .filter(|(witness, _)| *witness == image)
        .flat_map(|(_, members)| members.iter().copied())
        .filter(|member| !held.contains(&format!("{member:?}")))
        .collect()
}

/// Holds the record of a build of `configuration` to the members its image
/// witnesses ([`WITNESSES`]).
pub(crate) fn the_record_holds_what_its_image_witnesses(
    record: &str,
    configuration: &str,
    desktop: bool,
) {
    let unheld = unheld(record, configuration, desktop);
    assert!(
        unheld.is_empty(),
        "{configuration} no longer holds {unheld:?}, which the list keeps with it as their \
         witness: take each off the list (atomos_config::makeshift) in this commit, or name the \
         image that holds it now in acceptance::makeshifts::WITNESSES"
    );
}

#[test]
fn every_member_a_package_brings_has_one_witness_and_no_own_member_has_one() {
    let mut witnessed = Vec::new();
    for (_, members) in WITNESSES {
        witnessed.extend(members.iter().copied());
    }
    for member in Makeshift::ALL {
        let times = witnessed.iter().filter(|other| *other == member).count();
        if member.record().atomos_s_own() {
            assert_eq!(
                times, 0,
                "{member:?} is atomos's own, held without packages"
            );
        } else {
            assert_eq!(times, 1, "{member:?} needs exactly one witness");
        }
    }
}

/// A witness's build whose record lacks one of its members is refused, and
/// so is none other (technique: equivalence partitioning -- every member
/// named, one left out, an image witnessing nothing, the same name built
/// with the Desktop; oracle: [`WITNESSES`]).
#[test]
fn a_witness_whose_record_lacks_its_member_is_refused() {
    let record = |members: &[&str]| serde_json::json!({ "makeshifts": members }).to_string();
    let radio = "/var/tmp/workspace/radio/radio.atomos.yaml";
    assert_eq!(
        unheld(
            &record(&["WpaHooks", "AlsaRestore", "Chrony"]),
            radio,
            false
        ),
        Vec::<Makeshift>::new()
    );
    assert_eq!(
        unheld(&record(&["WpaHooks"]), radio, false),
        vec![Makeshift::AlsaRestore]
    );
    assert_eq!(unheld(&record(&[]), radio, true), Vec::<Makeshift>::new());
    assert_eq!(
        unheld(&record(&[]), "data/machines/kept/kept.atomos.yaml", false),
        Vec::<Makeshift>::new()
    );
    assert_eq!(
        unheld(
            &record(&["X11", "ChromiumLauncher"]),
            "/var/tmp/at/bounded.atomos.yaml",
            true
        ),
        vec![Makeshift::LibgcryptHelper]
    );
    assert_eq!(
        unheld(&record(&[]), "/var/tmp/at/bounded.atomos.yaml", false),
        Vec::<Makeshift>::new()
    );
    let refused = std::panic::catch_unwind(|| {
        the_record_holds_what_its_image_witnesses(&record(&[]), radio, false);
    });
    assert!(refused.is_err());
}

// SPDX-License-Identifier: Apache-2.0

//! How a unit comes to run (STD-PERF-13): asked for only, at every boot,
//! or with another unit -- each of the last two with the reason it starts,
//! written in its `[Install]` section and linked where systemd looks.

mod common;

use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modules::systemd::{self, Activation, Stage};

use common::units::{BUILDER, plain_service, unit_of};

/// Verifies: STD-PERF-13. Technique: equivalence partitioning over the
/// three ways a service comes to run. Oracle: `systemd.unit(5)`'s
/// `[Install]` -- a unit without one is started only when asked -- and the
/// definition of [`Activation`]: one started at every boot says why.
#[test]
fn a_unit_says_how_it_starts_and_one_started_at_every_boot_says_why() {
    // Right for a service a timer or a socket activates: an [Install] section
    // would make it start on its own as well.
    let on_demand = unit_of(&plain_service());
    assert_eq!(plain_service().activation, Activation::default());
    assert!(!on_demand.contains("[Install]"), "{on_demand}");
    let at_boot = unit_of(&plain_service().at_boot(Stage::MultiUser, "a test's reason"));
    assert!(
        at_boot.ends_with(
            "\n[Install]\nWantedBy=multi-user.target\nX-AtomosStartedBecause=a test's reason\n"
        ),
        "{at_boot}"
    );
    let with = unit_of(&plain_service().with("other.service", "a part of it"));
    assert!(
        with.ends_with(
            "\n[Install]\nWantedBy=other.service\nX-AtomosStartedBecause=a part of it\n"
        ),
        "{with}"
    );
    // At the boot and again as a target of atomos's own is reached: both
    // want it, and each links it.
    let both = plain_service()
        .at_boot(Stage::MultiUser, "a test's reason")
        .with("atomos-clock.target", "the clock's");
    assert!(
        unit_of(&both).ends_with(
            "\n[Install]\nWantedBy=multi-user.target atomos-clock.target\n\
             X-AtomosStartedBecause=a test's reason\nX-AtomosStartedBecause=the clock's\n"
        ),
        "{}",
        unit_of(&both)
    );
    let mut rootfs = Rootfs::new();
    systemd::install(&mut rootfs, BUILDER, &both).expect("written");
    for target in ["multi-user.target", "atomos-clock.target"] {
        let link = rootfs
            .entry(&format!("/etc/systemd/system/{target}.wants/thing.service"))
            .unwrap_or_else(|| panic!("{target} wants it"));
        assert_eq!(
            link.content,
            Content::Symlink("../thing.service".to_owned())
        );
    }
}

/// Verifies: STD-PERF-13. Technique: error guessing at what a unit file
/// would read otherwise: a reason that is no line, and a target named where
/// a service is. Oracle: the definition of [`Activation`].
#[test]
fn a_service_started_at_every_boot_without_a_reason_is_refused_with_nothing_written() {
    for (service, said) in [
        (
            plain_service().at_boot(Stage::MultiUser, ""),
            "which is no reason one line of a unit says",
        ),
        (
            plain_service().with("multi-user.target", "a reason"),
            "which is neither a service's unit name nor a target of atomos's own",
        ),
    ] {
        let mut rootfs = Rootfs::new();
        let why = atomos_error::said(
            &systemd::install(&mut rootfs, BUILDER, &service).expect_err("refused"),
        );
        assert!(why.contains(said), "{why}");
        assert!(rootfs.read("/etc/systemd/system/thing.service").is_none());
    }
}

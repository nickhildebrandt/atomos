// SPDX-License-Identifier: Apache-2.0

//! Rendering the units the time service asks for (decision 0207): a
//! service started once a boot, a wait whose time ran out counted as no
//! failure, and the clock granted -- set by one unit, read by another,
//! closed to every other.

mod common;

use atomos_modules::systemd::Service;
use atomos_program_manifest::{Capability, ClockAccess, ProgramManifest, Restart};

use common::units::{plain, unit_of};

#[test]
fn a_service_started_once_a_boot_is_never_started_again_by_anything() {
    // The time service's steerer (decision 0207): its socket's next
    // connection would start a new one as surely as a restart, and the
    // start limit is what stops both.
    let unit = unit_of(&Service::declared(ProgramManifest {
        restart: Restart::OnceABoot,
        ..plain()
    }));
    for line in [
        "\nStartLimitIntervalSec=infinity\nStartLimitBurst=1\n",
        "\nRestart=no\n",
    ] {
        assert!(unit.contains(line), "{line:?} in {unit}");
    }
    assert!(!unit.contains("RestartSec"), "{unit}");
    // No other policy limits its starts so.
    for restart in [Restart::Never, Restart::Always, Restart::OnFailure] {
        let unit = unit_of(&Service::declared(ProgramManifest { restart, ..plain() }));
        assert!(!unit.contains("StartLimitBurst"), "{restart:?}: {unit}");
    }
}

#[test]
fn a_unit_granted_the_clock_keeps_its_calls_and_no_other_unit_does() {
    // CAP_SYS_TIME is what the time service's steerer is for (decision
    // 0207): systemd's ProtectClock= would take it away again and refuse
    // the calls that use it, and @system-service holds none of them.
    let setting = unit_of(&Service::declared(ProgramManifest {
        capabilities: vec![Capability::SetClock],
        ..plain()
    }));
    for line in [
        "CapabilityBoundingSet=CAP_SYS_TIME\nAmbientCapabilities=CAP_SYS_TIME\n",
        "# ProtectClock= left out: setting the clock is what this unit is for; the real-time \
         clock's device stays closed to it.\n",
        "SystemCallFilter=@system-service memfd_secret\nSystemCallFilter=@clock\n",
        "\nDevicePolicy=closed\n",
    ] {
        assert!(setting.contains(line), "{line:?} in {setting}");
    }
    assert!(!setting.contains("ProtectClock=yes"), "{setting}");
    // A unit that reads the kernel's discipline of the clock is given the
    // calls and no capability: the kernel refuses it every change.
    let reading = unit_of(&Service::declared(ProgramManifest {
        clock: ClockAccess::Read,
        ..plain()
    }));
    for line in [
        "\nCapabilityBoundingSet=\n",
        "# ProtectClock= left out: it reads the kernel's discipline of the clock, which \
         ProtectClock= refuses; without CAP_SYS_TIME the kernel refuses every change.\n",
        "SystemCallFilter=@system-service memfd_secret\nSystemCallFilter=@clock\n",
    ] {
        assert!(reading.contains(line), "{line:?} in {reading}");
    }
    assert!(!reading.contains("AmbientCapabilities"), "{reading}");
    assert!(!reading.contains("ProtectClock=yes"), "{reading}");
    // Every other unit keeps both closed.
    let plain = unit_of(&Service::declared(plain()));
    assert!(plain.contains("\nProtectClock=yes\n"), "{plain}");
    assert!(!plain.contains("@clock"), "{plain}");
}

#[test]
fn an_early_unit_names_the_machine_s_stop_it_is_stopped_at() {
    // A unit with none of systemd's default dependencies -- the time
    // service's waiter, as systemd-time-wait-sync -- is stopped at
    // shutdown.target all the same: the builder says Conflicts= and Before=
    // it for every early unit, after what the unit is ordered before.
    let waiting = unit_of(&Service {
        ordering: atomos_modules::systemd::Ordering::Unwaited,
        before: vec!["time-sync.target".to_owned()],
        ..Service::declared(plain())
    });
    for line in [
        "\nDefaultDependencies=no\n",
        "\nConflicts=shutdown.target\n",
        "\nBefore=time-sync.target shutdown.target\n",
    ] {
        assert!(waiting.contains(line), "{line:?} in {waiting}");
    }
    // A unit of the default dependencies conflicts with nothing itself.
    assert!(!unit_of(&Service::declared(plain())).contains("Conflicts="));
}

/// Requirement: the routerfirst block (speed-r4-1; decision 0152 §1,
/// Q-499) -- a unit started early and still waited for drops systemd's
/// default dependencies, is ordered after what it names alone, and before
/// each target that wants it -- once, where it names one itself -- and
/// never before a unit that wants it that is no target, beside the stop it
/// is stopped at; a unit that drops them for another reason is before no
/// target that wants it. Technique: equivalence partitioning over the
/// orderings that drop the defaults, and over what wants the unit.
/// Oracle: systemd.target(5) -- a target orders itself after what it
/// wants unless that drops its default dependencies -- and
/// systemd.service(5), "Default Dependencies".
#[test]
fn a_unit_started_early_and_waited_for_is_before_the_targets_that_want_it() {
    use atomos_modules::systemd::{Ordering, Stage};
    let early = |ordering: Ordering, before: &[&str]| {
        unit_of(
            &Service {
                ordering,
                after: vec!["systemd-sysctl.service".to_owned()],
                before: before.iter().map(|unit| (*unit).to_owned()).collect(),
                ..Service::declared(plain())
            }
            .at_boot(Stage::MultiUser, "it serves its networks from the start")
            .with(
                "atomos-time-synchronised.target",
                "a target of atomos's own",
            )
            .with("atomos-ingress.service", "a unit that is no target"),
        )
    };
    let waited = early(Ordering::EarlyWaited, &[]);
    for line in [
        "\nDefaultDependencies=no\n",
        "\nConflicts=shutdown.target\n",
        "\nAfter=systemd-sysctl.service\n",
        "\nBefore=multi-user.target atomos-time-synchronised.target shutdown.target\n",
        "\nWantedBy=multi-user.target atomos-time-synchronised.target atomos-ingress.service\n",
    ] {
        assert!(waited.contains(line), "{line:?} in {waited}");
    }
    let named = early(Ordering::EarlyWaited, &["multi-user.target"]);
    assert!(
        named.contains(
            "\nBefore=multi-user.target atomos-time-synchronised.target shutdown.target\n"
        ),
        "{named}"
    );
    for ordering in [Ordering::Early, Ordering::Unwaited] {
        let unwaited = early(ordering, &[]);
        assert!(
            unwaited.contains("\nBefore=shutdown.target\n"),
            "{ordering:?}: {unwaited}"
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A unit whose failure stops the machine (`FailureAction=halt`): it says
//! so where systemd reads it and on the console, and says where the machine
//! says why -- on a desktop, the consoles put back on the screen as it fails
//! (decision 0269 point 3, as amended 2026-12-28) --; the unit that puts them
//! there, which the shutdown waits for; and decision 0065's barrier, the
//! same for a package's unit by atomos's drop-in.

mod common;

use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modules::systemd::{self, AtShutdown, Halted, Ordering, Service};
use atomos_program_manifest::ProgramManifest;

use common::units::{BUILDER, plain, plain_service, unit_of};

#[test]
fn a_unit_that_halts_the_machine_says_so_where_systemd_reads_it_and_on_the_console() {
    // The early key's (Q-399): a key that does not load is never worked
    // around, as a vault that does not open is not.
    let mut rootfs = Rootfs::new();
    let halting = Service {
        halted: Some(Halted::OnItsConsoles),
        ..Service::declared(ProgramManifest {
            kind: atomos_program_manifest::Kind::Oneshot,
            failing: atomos_program_manifest::Failing::Halts,
            ..ProgramManifest::new("atomos-early-key", "Load the early key")
                .running(&["/usr/bin/true"])
        })
    };
    systemd::install(&mut rootfs, BUILDER, &halting)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let unit = String::from_utf8(
        rootfs
            .read("/etc/systemd/system/atomos-early-key.service")
            .expect("the unit")
            .to_vec(),
    )
    .expect("text");
    let (unit_section, service_section) = unit.split_once("[Service]").expect("two sections");
    assert!(unit_section.contains("FailureAction=halt\n"), "{unit}");
    assert!(
        service_section.contains("StandardError=journal+console\n"),
        "{unit}"
    );
    // And one that does not, neither.
    let mut plain = Rootfs::new();
    let quiet = Service::declared(
        ProgramManifest::new("atomos-quiet", "Do nothing").running(&["/usr/bin/true"]),
    );
    systemd::install(&mut plain, BUILDER, &quiet)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let unit = String::from_utf8(
        plain
            .read("/etc/systemd/system/atomos-quiet.service")
            .expect("the unit")
            .to_vec(),
    )
    .expect("text");
    assert!(!unit.contains("FailureAction"), "{unit}");
    assert!(!unit.contains("journal+console"), "{unit}");
}

#[test]
fn a_unit_that_halts_a_machine_whose_desktop_keeps_the_consoles_off_the_screen_puts_them_back() {
    // Decision 0269 point 3, as amended 2026-12-28: where a desktop's
    // session keeps the consoles off the screen, a unit whose failure halts
    // the machine starts the unit that puts them back as it fails, beside
    // what it starts of its own; elsewhere it starts nothing more.
    let halting = |halted: Option<Halted>, failing| Service {
        halted,
        on_failure: vec!["atomos-own.service".to_owned()],
        ..Service::declared(ProgramManifest {
            kind: atomos_program_manifest::Kind::Oneshot,
            failing,
            ..ProgramManifest::new("atomos-early-key", "Load the early key")
                .running(&["/usr/bin/true"])
        })
    };
    let halts = atomos_program_manifest::Failing::Halts;
    let put_back = unit_of(&halting(Some(Halted::ConsolesPutBack), halts));
    assert!(put_back.contains("\nFailureAction=halt\n"), "{put_back}");
    assert!(
        put_back.contains("\nOnFailure=atomos-own.service atomos-consoles-halted.service\n"),
        "{put_back}"
    );
    let on_its_consoles = unit_of(&halting(Some(Halted::OnItsConsoles), halts));
    assert!(
        on_its_consoles.contains("\nOnFailure=atomos-own.service\n"),
        "{on_its_consoles}"
    );
    // The breakers: a unit that halts the machine without saying where it
    // says why, and one that says it of a failure that halts nothing --
    // each refused before a line is written.
    for (service, said) in [
        (
            halting(None, halts),
            "does not say where the machine says why",
        ),
        (
            halting(
                Some(Halted::ConsolesPutBack),
                atomos_program_manifest::Failing::Said,
            ),
            "its failure halts nothing",
        ),
    ] {
        let mut rootfs = Rootfs::new();
        let refused = systemd::install(&mut rootfs, BUILDER, &service).expect_err("refused");
        let refused = atomos_error::said(&refused);
        assert!(refused.contains(said), "{said:?}: {refused}");
        assert!(rootfs.entries().is_empty(), "{:?}", rootfs.entries());
    }
}

#[test]
fn a_shutdown_waits_for_an_early_unit_it_does_not_end() {
    // The consoles' unit, which a unit whose failure halts the machine
    // starts as it fails: systemd queues that start before the halt, and a
    // shutdown that ended it -- `Conflicts=shutdown.target` -- would cancel
    // it, as would the stop of its layer's slice, which conflicts with the
    // shutdown and which the unit requires. Ordered before the shutdown
    // alone, in the slice no shutdown stops, it runs to its end first.
    let early = |at_shutdown| Service {
        ordering: Ordering::Early,
        at_shutdown,
        ..Service::declared(ProgramManifest {
            name: atomos_config::schema::desktop::CONSOLES_HALTED_UNIT
                .trim_end_matches(".service")
                .to_owned(),
            ..plain()
        })
    };
    let ended = unit_of(&early(AtShutdown::Ended));
    for line in [
        "\nConflicts=shutdown.target\n",
        "\nBefore=shutdown.target\n",
        "\nSlice=workload.slice\n",
    ] {
        assert!(ended.contains(line), "{line:?}: {ended}");
    }
    let awaited = unit_of(&early(AtShutdown::Awaited));
    for line in ["\nBefore=shutdown.target\n", "\nSlice=system.slice\n"] {
        assert!(awaited.contains(line), "{line:?}: {awaited}");
    }
    assert!(!awaited.contains("Conflicts="), "{awaited}");
    assert!(!awaited.contains("workload.slice"), "{awaited}");
    // The breakers: one with systemd's default dependencies, which end it
    // at a shutdown whatever it says, and any but the consoles' unit and
    // the one loader of the enforced profiles, are refused (the
    // coordinator's rulings of 2026-12-28 and 2026-12-30 14:45) -- a
    // loader of one profile by the name the loaders had before the one,
    // the ARC's, among them: a rule that let a loader through by a name
    // like the one loader's would let it leave its layer.
    let other_loader = "atomos-profile@atomos-zfs-arc.service";
    for (service, said) in [
        (
            Service {
                ordering: Ordering::Early,
                at_shutdown: AtShutdown::Awaited,
                ..Service::declared(
                    ProgramManifest::new(
                        other_loader.trim_end_matches(".service"),
                        "Load the ARC's profile",
                    )
                    .running(&["/usr/bin/true"]),
                )
            },
            "only atomos-consoles-halted.service is waited for",
        ),
        (
            Service {
                at_shutdown: AtShutdown::Awaited,
                ..plain_service()
            },
            "only a service that drops them",
        ),
        (
            Service {
                ordering: Ordering::Early,
                at_shutdown: AtShutdown::Awaited,
                ..plain_service()
            },
            "only atomos-consoles-halted.service is waited for",
        ),
    ] {
        let mut rootfs = Rootfs::new();
        let refused = systemd::install(&mut rootfs, BUILDER, &service).expect_err("refused");
        let refused = atomos_error::said(&refused);
        assert!(refused.contains(said), "{said:?}: {refused}");
        assert!(rootfs.entries().is_empty(), "{:?}", rootfs.entries());
    }
}

/// Verifies: REQ-IMAGE-349. Technique: partition. Oracle: specification.
#[test]
fn the_pcr_barrier_is_laid_only_for_a_step_that_uses_the_tpm_stack() {
    // Decision 0065's barrier measures only where systemd reaches the TPM:
    // a step whose units open a sealed secret takes the stack and the
    // barrier as one, and the barrier is refused a step that does not use
    // the stack -- one need short is as good as none (no need, one of the
    // two, both) -- and, while Debian's packages lay the image, a step
    // that needs the whole stack but does not install what meets it, which
    // no need resolves to (the review's first finding): a package short is
    // as good as none.
    use atomos_modulekit::step::Step;
    use atomos_modules::systemd::{
        Halted, TPM_GROUP, TPM_STACK, hold_the_pcr_barrier, tpm_stack, using_the_tpm,
    };
    let step = || {
        Step::new(
            atomos_modules::ssh::ID,
            "install a unit that opens a sealed secret",
            atomos_modulekit::limit::Limit::minutes(1),
        )
    };
    let drop_in = "/etc/systemd/system/systemd-pcrphase-sysinit.service.d/10-atomos.conf";
    let [feature, device] = tpm_stack();
    let all_but_the_last = TPM_STACK[..TPM_STACK.len() - 1].iter().copied();
    for (short, missing) in [
        (step(), feature.text()),
        (step().using([feature.clone()]), device.text()),
        (step().using([device.clone()]), feature.text()),
        (
            step().using(tpm_stack()),
            format!("Debian's package {}", TPM_STACK[0]),
        ),
        (
            step().using(tpm_stack()).installs(all_but_the_last),
            format!("Debian's package {}", TPM_STACK[TPM_STACK.len() - 1]),
        ),
    ] {
        let mut rootfs = common::image();
        let refused = hold_the_pcr_barrier(&mut rootfs, &short).expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(said.contains(&missing), "{said}");
        assert!(!rootfs.exists(drop_in));
    }
    // A step with the stack that does not say where the halt says why is
    // refused as well (decision 0269 point 3).
    let mut rootfs = common::image();
    let refused = hold_the_pcr_barrier(&mut rootfs, &using_the_tpm(step())).expect_err("refused");
    let said = atomos_error::said(&refused);
    assert!(said.contains("where the halt says why"), "{said}");
    assert!(!rootfs.exists(drop_in));
    let laid = |halted: Halted| {
        let mut rootfs = common::image();
        hold_the_pcr_barrier(&mut rootfs, &halted.carry(using_the_tpm(step()))).expect("laid");
        let Some(Content::File(laid)) = rootfs.entry(drop_in).map(|entry| entry.content.clone())
        else {
            panic!("the drop-in");
        };
        String::from_utf8(laid).expect("text")
    };
    for halted in [Halted::OnItsConsoles, Halted::ConsolesPutBack] {
        let laid = laid(halted);
        for line in ["\nFailureAction=halt\n", "\nBefore=network-pre.target\n"] {
            assert!(laid.contains(line), "{line:?}: {laid}");
        }
        // Where a desktop keeps the consoles off the screen, they are put
        // back on it as the barrier fails; elsewhere nothing is started.
        assert_eq!(
            laid.contains("\nOnFailure=atomos-consoles-halted.service\n"),
            halted == Halted::ConsolesPutBack,
            "{laid}"
        );
        assert_eq!(
            laid.contains("OnFailure="),
            halted == Halted::ConsolesPutBack,
            "{laid}"
        );
    }
    assert_eq!(TPM_GROUP, "tss");
}

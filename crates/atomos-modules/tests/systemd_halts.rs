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
use atomos_program_manifest::{Limits, ProgramManifest};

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
        ProgramManifest::new("atomos-quiet", "Do nothing")
            .running(&["/usr/bin/true"])
            .bounded(Limits::throttled(1 << 20, 4)),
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

/// Verifies: decision 0269 point 3 (as amended 2026-12-28). Requirement:
/// on a machine whose desktop keeps the consoles off the screen, every unit
/// whose failure halts or powers it off puts them back on the screen before
/// it stops; elsewhere such a unit starts nothing for it. Technique:
/// exhaustive, every example's every machine, each unit atomos writes or
/// lays a drop-in over read as systemd reads it -- decision 0065's barrier,
/// a package's unit, among them; and a breaker, the desktop's every unit
/// that puts them back laid again without that line, judged the same way.
/// Oracle: `atomos_init::slot::stops_the_machine`, the trial generator's
/// reading of what stops a machine; systemd.unit(5)'s `OnFailure=`, a list
/// an empty assignment empties; and whether the machine has a desktop as
/// the build decides its kernel line's screen words
/// (`atomos_engine::deliver::Booted::screen`, `config.desktop` given).
#[test]
fn every_unit_that_halts_an_example_s_desktop_puts_the_consoles_back_on_its_screen() {
    use atomos_config::schema::desktop::CONSOLES_HALTED_UNIT;

    let machines = common::every_example_machine();
    assert!(machines.len() >= 9, "{machines:?}");
    let (mut on_a_screen, mut unseen, mut desktop) = (0, Vec::new(), None);
    for machine in &machines {
        let (config, image) = common::example_in(machine, common::with_the_packages_groups());
        // A halt the reader below cannot give to a unit is none it judges:
        // it fails, rather than pass unseen.
        let unread = unattributed_halts(image.entries().iter().filter_map(|(path, entry)| {
            match &entry.content {
                Content::File(bytes) => Some((path.as_str(), bytes.as_slice())),
                _ => None,
            }
        }));
        assert!(unread.is_empty(), "{machine}: {unread:?}");
        let units = units_written(&image);
        let screen = config.desktop.is_some();
        assert_eq!(
            units.contains_key(CONSOLES_HALTED_UNIT),
            screen,
            "{machine}: the consoles' unit is a desktop's"
        );
        on_a_screen += usize::from(screen) * halting(&units).len();
        unseen.extend(not_putting_the_consoles_back(machine, screen, &units));
        if screen {
            desktop = Some((machine.clone(), units));
        }
    }
    assert!(unseen.is_empty(), "{}", unseen.join("\n"));
    assert!(
        on_a_screen > 0,
        "no example's desktop has a unit whose failure halts it: the test reaches nothing"
    );
    // The breaker: the desktop's units, each line that starts the consoles'
    // unit taken out, are each a unit that halts it with the logo standing.
    let (machine, mut units) = desktop.expect("an example with a desktop");
    let laid = format!("OnFailure={CONSOLES_HALTED_UNIT}");
    for text in units.values_mut() {
        *text = text
            .lines()
            .map(|line| line.replace(&format!(" {CONSOLES_HALTED_UNIT}"), ""))
            .filter(|line| *line != laid)
            .map(|line| line + "\n")
            .collect();
    }
    let broken = not_putting_the_consoles_back(&machine, true, &units);
    assert_eq!(broken.len(), halting(&units).len(), "{machine}: {broken:?}");
    assert!(!broken.is_empty(), "{machine}");
    // And a halt laid where the reader gives it to no unit -- a drop-in for
    // every service, one nested a directory down, a unit of the vendor's
    // directory -- is named, each; one it reads is not.
    let laid = [
        "etc/systemd/system/atomos-test.service",
        "etc/systemd/system/atomos-test.service.d/96-atomos-test.conf",
        "etc/systemd/system/atomos-test.service.d/nested/96-atomos-test.conf",
        "etc/systemd/system/service.d/96-atomos-test.conf",
        "usr/lib/systemd/system/atomos-test.service",
    ];
    let halt = b"[Unit]\nFailureAction=halt\n".as_slice();
    assert_eq!(
        unattributed_halts(laid.iter().map(|path| (*path, halt))),
        laid[2..]
    );
}

/// Each of `files`, by its path in the image and its bytes, that is text
/// and says `FailureAction=` where [`attributed`] gives it to no unit of
/// systemd's directory of the machine's own units: a halt [`halting`] does
/// not read.
fn unattributed_halts<'a>(files: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> Vec<&'a str> {
    files
        .into_iter()
        .filter_map(|(path, bytes)| {
            let text = std::str::from_utf8(bytes).ok()?;
            let halts = text
                .lines()
                .any(|line| line.trim_start().starts_with("FailureAction="));
            let read = path
                .strip_prefix("etc/systemd/system/")
                .and_then(attributed)
                .is_some();
            (halts && !read).then_some(path)
        })
        .collect()
}

/// The unit a file of systemd's directory of the machine's own units,
/// `named` by its path there, is read for (systemd.unit(5)): its own file,
/// a name of one of systemd's types, or one of its drop-ins,
/// `<unit>.d/<name>.conf`; none for any other.
fn attributed(named: &str) -> Option<&str> {
    let (unit, drop_in) = named
        .split_once(".d/")
        .map_or((named, None), |(unit, drop_in)| (unit, Some(drop_in)));
    let kind = std::path::Path::new(unit).extension()?;
    let a_unit = UNIT_TYPES.iter().any(|one| kind == *one) && !unit.contains('/');
    let read = drop_in.is_none_or(|drop_in| {
        !drop_in.contains('/')
            && std::path::Path::new(drop_in)
                .extension()
                .is_some_and(|suffix| suffix == "conf")
    });
    (a_unit && read).then_some(unit)
}

/// Each unit of `units` ([`units_written`]) whose failure stops `machine`
/// and which does not start the consoles' unit as it fails where the
/// machine has a desktop (`screen`), or does where it has none: said.
fn not_putting_the_consoles_back(
    machine: &str,
    screen: bool,
    units: &std::collections::BTreeMap<String, String>,
) -> Vec<String> {
    use atomos_config::schema::desktop::CONSOLES_HALTED_UNIT;

    halting(units)
        .into_iter()
        .filter(|(_, started)| started.iter().any(|one| one == CONSOLES_HALTED_UNIT) != screen)
        .map(|(unit, started)| {
            format!("{machine}: {unit} halts the machine and starts {started:?} as it fails")
        })
        .collect()
}

/// The suffixes of systemd's unit types (systemd.unit(5)): each may say
/// `FailureAction=`.
const UNIT_TYPES: [&str; 11] = [
    "service",
    "socket",
    "device",
    "mount",
    "automount",
    "swap",
    "target",
    "path",
    "timer",
    "slice",
    "scope",
];

/// Every file of `image` under systemd's directory of the machine's own
/// units, by its path there -- `<unit>` or `<unit>.d/<drop-in>` -- as text:
/// a link, a unit enabled or masked, is none atomos wrote.
fn units_written(image: &Rootfs) -> std::collections::BTreeMap<String, String> {
    image
        .entries()
        .iter()
        .filter_map(|(path, entry)| {
            let named = path.strip_prefix("etc/systemd/system/")?;
            let Content::File(bytes) = &entry.content else {
                return None;
            };
            Some((
                named.to_owned(),
                String::from_utf8_lossy(bytes).into_owned(),
            ))
        })
        .collect()
}

/// Each unit of `units` ([`units_written`]), of any of systemd's types,
/// whose failure stops the machine, as systemd reads it -- its file, where atomos wrote one, then
/// its drop-ins in the order of their names -- with the units it starts as
/// it fails (`OnFailure=`, each assignment adding to the list, an empty one
/// emptying it).
fn halting(units: &std::collections::BTreeMap<String, String>) -> Vec<(String, Vec<String>)> {
    let services: std::collections::BTreeSet<&str> =
        units.keys().filter_map(|named| attributed(named)).collect();
    let mut halting = Vec::new();
    for unit in services {
        let read: String = units
            .get(unit)
            .into_iter()
            .chain(
                units
                    .iter()
                    .filter(|(named, _)| {
                        // systemd reads a drop-in by its suffix, in its
                        // unit's directory, as written.
                        named.as_str() != unit && attributed(named) == Some(unit)
                    })
                    .map(|(_, text)| text),
            )
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("\n");
        if !atomos_init::slot::stops_the_machine(&read) {
            continue;
        }
        let mut started: Vec<String> = Vec::new();
        for value in read
            .lines()
            .filter_map(|line| line.trim().strip_prefix("OnFailure="))
        {
            if value.trim().is_empty() {
                started.clear();
            } else {
                started.extend(value.split_whitespace().map(str::to_owned));
            }
        }
        halting.push((unit.to_owned(), started));
    }
    halting
}

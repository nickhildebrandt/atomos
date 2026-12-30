// SPDX-License-Identifier: Apache-2.0

//! Mounts (Q-061): a mount's unit named as systemd names its path,
//! systemd's own verifier over every mount, and the units whose result a
//! person at the machine reads -- a part of the unit
//! rendering's tests (`systemd.rs`), apart by its seam.

use atomos_config::schema::storage::mount_point::mount_unit;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modules::systemd::{self, Service};
use atomos_program_manifest::{Input, Output, ProgramManifest};

use crate::common;
use crate::common::units::BUILDER;

/// Paths whose unit names are not their paths with the slashes changed.
const AWKWARD_PATHS: &[&str] = &[
    "/srv",
    "/var/lib/private/metrics",
    "/srv/my-data",
    "/srv/.hidden/x",
    "/srv/a b",
    "/srv/caf\u{e9}",
    "/srv/x:y_z.1",
];

/// A mount unit at `path` in `rootfs`, of memory: the one way here to write
/// one at any path.
fn in_memory(rootfs: &mut Rootfs, path: &str) {
    systemd::in_memory(rootfs, BUILDER, path, 10, "A place in memory")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

#[test]
fn a_mount_is_named_as_systemd_names_its_path_and_where_matches_it() {
    for (path, name, normal) in [
        ("/srv", "srv", "/srv"),
        ("/srv/my-data", "srv-my\\x2ddata", "/srv/my-data"),
        ("/.hidden", "\\x2ehidden", "/.hidden"),
        ("/srv/.hidden/x", "srv-.hidden-x", "/srv/.hidden/x"),
        ("/srv//data/./", "srv-data", "/srv/data"),
        ("/srv/caf\u{e9}", "srv-caf\\xc3\\xa9", "/srv/caf\u{e9}"),
    ] {
        assert_eq!(mount_unit(path), Some(format!("{name}.mount")), "{path}");
        let mut rootfs = Rootfs::new();
        in_memory(&mut rootfs, path);
        let unit = String::from_utf8(
            rootfs
                .read(&format!("/etc/systemd/system/{name}.mount"))
                .unwrap_or_else(|| panic!("{path} is written as {name}.mount"))
                .to_vec(),
        )
        .expect("text");
        assert!(unit.contains(&format!("\nWhere={normal}\n")), "{unit}");
    }
    assert_eq!(mount_unit("/").as_deref(), Some("-.mount"));
}

#[test]
#[ignore = "an oracle: needs the pinned systemd-escape and systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_every_mount_under_the_name_it_insists_on() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-mounts-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    for path in AWKWARD_PATHS {
        let escaped = atomos_testkit::run::pinned("systemd-escape")
            .args(["--path", "--suffix=mount", "--", path])
            .output()
            .expect("unshare runs");
        let name = String::from_utf8(escaped.stdout)
            .expect("text")
            .trim()
            .to_owned();
        assert_eq!(mount_unit(path).as_ref(), Some(&name), "{path}");

        // `systemd-analyze verify` cannot process a file whose name holds a
        // colon at all, which a unit's name may; the name is held to
        // systemd-escape's above either way.
        if name.contains(':') {
            continue;
        }
        let mut rootfs = Rootfs::new();
        in_memory(&mut rootfs, path);
        let file = at.join(&name);
        std::fs::write(
            &file,
            rootfs
                .read(&format!("/etc/systemd/system/{name}"))
                .expect("the unit"),
        )
        .expect("written");
        let argv = atomos_testkit::systemd::verify(&[&file]);
        let verified = atomos_testkit::run::command(&argv[0])
            .args(&argv[1..])
            .output()
            .expect("unshare runs");
        assert!(
            verified.status.success(),
            "{path}: {}",
            String::from_utf8_lossy(&verified.stderr)
        );
    }
}

#[test]
fn a_unit_whose_result_a_person_at_the_machine_reads_says_it_on_the_console() {
    // atomos Setup's summary (setupinstall review, finding 2): the journal
    // Setup keeps is in memory, and the result has to leave the machine as
    // it is said. Oracle: systemd.exec(5)'s `StandardOutput=journal+console`.
    let mut rootfs = Rootfs::new();
    let said = Service::declared(ProgramManifest {
        standard_output: Output::JournalAndConsole,
        ..ProgramManifest::new("atomos-result", "Say a result").running(&["/usr/bin/true"])
    });
    systemd::install(&mut rootfs, BUILDER, &said)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let unit = String::from_utf8(
        rootfs
            .read("/etc/systemd/system/atomos-result.service")
            .expect("the unit")
            .to_vec(),
    )
    .expect("text");
    assert_eq!(unit.matches("StandardOutput=").count(), 1, "{unit}");
    assert!(
        unit.contains("\nStandardOutput=journal+console\n"),
        "{unit}"
    );
}

/// The unit of a program declared with `input` as its standard input:
/// `atomos-asking.service`, as the builder installs it.
fn asking_unit(input: Input) -> String {
    let mut rootfs = Rootfs::new();
    let asking = Service::declared(ProgramManifest {
        standard_input: input,
        ..ProgramManifest::new("atomos-asking", "Ask a person").running(&["/usr/bin/true"])
    });
    systemd::install(&mut rootfs, BUILDER, &asking)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    String::from_utf8(
        rootfs
            .read("/etc/systemd/system/atomos-asking.service")
            .expect("the unit")
            .to_vec(),
    )
    .expect("text")
}

#[test]
fn a_unit_a_person_answers_at_the_console_reads_the_console_it_is_granted() {
    // atomos Setup's confirmation of an erasure (realuse-r4-1): the
    // machine's name is typed at the console, which the program reads as
    // its standard input, and its unit's closed device policy grants that
    // one device. Technique: partition -- the console, and nothing, the
    // default. Oracle: systemd.exec(5)'s `StandardInput=tty` and `TTYPath=`,
    // systemd.resource-control(5)'s `DeviceAllow=`; systemd's own reading
    // of the unit is the oracle test's below.
    let console = asking_unit(Input::Console);
    for line in [
        "\nTTYPath=/dev/console\nStandardInput=tty\n",
        "\nDeviceAllow=/dev/console rw\n",
        "\nDevicePolicy=closed\n",
    ] {
        assert!(console.contains(line), "{line:?} not in:\n{console}");
    }
    assert_eq!(console.matches("StandardInput=").count(), 1, "{console}");
    // Nothing, systemd's default: no terminal, and no console granted.
    let nothing = asking_unit(Input::Nothing);
    assert_eq!(
        (
            nothing.matches("StandardInput=").count(),
            nothing.matches("TTYPath=").count(),
            nothing.matches("/dev/console").count()
        ),
        (0, 0, 0),
        "{nothing}"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_a_unit_a_person_answers_at_the_console() {
    // The unit above as systemd reads it: `TTYPath=`, `StandardInput=tty`
    // and the console's `DeviceAllow=` taken without a word of complaint.
    // Technique: oracle. Oracle: `systemd-analyze verify`, Debian's, pinned.
    let directory = tempfile::tempdir().expect("a directory");
    let file = directory.path().join("atomos-asking.service");
    std::fs::write(&file, asking_unit(Input::Console)).expect("written");
    let argv = atomos_testkit::systemd::verify(&[&file]);
    let verified = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .output()
        .expect("unshare runs");
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
}

#[test]
fn a_unit_that_halts_the_machine_says_so_where_systemd_reads_it_and_on_the_console() {
    // The early key's (Q-399): a key that does not load is never worked
    // around, as a vault that does not open is not.
    let mut rootfs = Rootfs::new();
    let halting = Service::declared(ProgramManifest {
        kind: atomos_program_manifest::Kind::Oneshot,
        failing: atomos_program_manifest::Failing::Halts,
        ..ProgramManifest::new("atomos-early-key", "Load the early key").running(&["/usr/bin/true"])
    });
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
fn the_pcr_barrier_is_laid_only_for_a_step_that_installs_the_tpm_stack() {
    // Decision 0065's barrier measures only where systemd reaches the TPM:
    // a step whose units open a sealed secret takes the stack and the
    // barrier as one, and the barrier is refused a step that installs no
    // stack -- one library short is as good as none.
    use atomos_modulekit::step::Step;
    use atomos_modules::systemd::{TPM_GROUP, TPM_STACK, hold_the_pcr_barrier};
    let step = || {
        Step::new(
            atomos_modules::ssh::ID,
            "install a unit that opens a sealed secret",
            atomos_modulekit::limit::Limit::minutes(1),
        )
    };
    let drop_in = "/etc/systemd/system/systemd-pcrphase-sysinit.service.d/10-atomos.conf";
    for short in [step(), step().installs(TPM_STACK.iter().skip(1).copied())] {
        let mut rootfs = common::image();
        let refused = hold_the_pcr_barrier(&mut rootfs, &short).expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(said.contains("libtss2-esys-3.0.2-0t64"), "{said}");
        assert!(!rootfs.exists(drop_in));
    }
    let mut rootfs = common::image();
    hold_the_pcr_barrier(&mut rootfs, &step().installs(TPM_STACK.iter().copied())).expect("laid");
    let Some(Content::File(laid)) = rootfs.entry(drop_in).map(|entry| entry.content.clone()) else {
        panic!("the drop-in");
    };
    let laid = String::from_utf8(laid).expect("text");
    for line in ["\nFailureAction=halt\n", "\nBefore=network-pre.target\n"] {
        assert!(laid.contains(line), "{line:?}: {laid}");
    }
    assert_eq!(TPM_GROUP, "tss");
}

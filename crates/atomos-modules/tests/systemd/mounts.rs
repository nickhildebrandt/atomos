// SPDX-License-Identifier: Apache-2.0

//! Mounts (Q-061): a mount's unit named as systemd names its path, what
//! cannot be said refused, systemd's own verifier over every mount, and the
//! units whose result a person at the machine reads -- a part of the unit
//! rendering's tests (`systemd.rs`), apart by its seam.

use atomos_config::schema::mounts::escaped_path;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modules::systemd::{self, Mount, Service};
use atomos_program_manifest::{Input, Output, ProgramManifest};

use crate::common;
use crate::common::units::BUILDER;
use crate::mount_at;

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
        assert_eq!(escaped_path(path), name, "{path}");
        let mut rootfs = Rootfs::new();
        systemd::mount(&mut rootfs, BUILDER, &mount_at(path))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let unit = String::from_utf8(
            rootfs
                .read(&format!("/etc/systemd/system/{name}.mount"))
                .unwrap_or_else(|| panic!("{path} is written as {name}.mount"))
                .to_vec(),
        )
        .expect("text");
        assert!(unit.contains(&format!("\nWhere={normal}\n")), "{unit}");
    }
    assert_eq!(escaped_path("/"), "-");
}

#[test]
fn a_filesystem_of_no_named_type_is_left_to_the_kernel_to_find_out() {
    let mut rootfs = Rootfs::new();
    systemd::mount(
        &mut rootfs,
        BUILDER,
        &Mount {
            what: "/dev/disk/by-uuid/0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b".to_owned(),
            path: "/srv/cache".to_owned(),
            kind: String::new(),
            options: Vec::new(),
            because: "The filesystem by its UUID".to_owned(),
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let unit = String::from_utf8(
        rootfs
            .read("/etc/systemd/system/srv-cache.mount")
            .expect("written")
            .to_vec(),
    )
    .expect("text");
    assert!(!unit.contains("Type="), "{unit}");
    assert!(
        unit.contains("Where=/srv/cache\nOptions=nodev,nosuid\n"),
        "{unit}"
    );
}

#[test]
fn a_mount_that_cannot_be_said_is_refused_and_nothing_is_written() {
    let with_options = |options: &[&str]| Mount {
        options: options.iter().map(|&option| option.to_owned()).collect(),
        ..mount_at("/srv")
    };
    for (mount, why) in [
        (mount_at("srv"), "not an absolute path"),
        (
            Mount {
                what: "tmpfs".to_owned(),
                ..mount_at("/srv")
            },
            "is not a device",
        ),
        (mount_at("/srv/../etc"), "not an absolute path"),
        (mount_at("/srv/100%"), "cannot be one line of a unit"),
        (mount_at("/srv/a\nb"), "cannot be one line of a unit"),
        // Trimmed, the first would name another path than its unit's; the
        // second would take the next line into `Where=`.
        (mount_at("/srv/data "), "cannot be one line of a unit"),
        (mount_at("/srv/data\\"), "cannot be one line of a unit"),
        (with_options(&["subvol=/a,ro"]), "is not one mount option"),
        (with_options(&["subvol=/a b"]), "is not one mount option"),
        (with_options(&[""]), "is not one mount option"),
    ] {
        let mut rootfs = Rootfs::new();
        let said = systemd::mount(&mut rootfs, BUILDER, &mount)
            .expect_err(why)
            .to_string();
        assert!(said.contains(why), "{said}");
        assert!(rootfs.is_empty(), "nothing written for {:?}", mount.path);
    }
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
        let escaped = atomos_testkit_oracles::oracle::pinned("systemd-escape")
            .args(["--path", "--suffix=mount", "--", path])
            .output()
            .expect("unshare runs");
        let name = String::from_utf8(escaped.stdout)
            .expect("text")
            .trim()
            .to_owned();
        assert_eq!(format!("{}.mount", escaped_path(path)), name, "{path}");

        // `systemd-analyze verify` cannot process a file whose name holds a
        // colon at all, which a unit's name may; the name is held to
        // systemd-escape's above either way.
        if name.contains(':') {
            continue;
        }
        let mut rootfs = Rootfs::new();
        systemd::mount(&mut rootfs, BUILDER, &mount_at(path))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let file = at.join(&name);
        std::fs::write(
            &file,
            rootfs
                .read(&format!("/etc/systemd/system/{name}"))
                .expect("the unit"),
        )
        .expect("written");
        let argv = atomos_testkit_oracles::systemd::verify(&[&file]);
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
    // And one found by its UUID, of no named type.
    let mut rootfs = Rootfs::new();
    let mut found = mount_at("/srv/cache");
    found.what = "/dev/disk/by-uuid/0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b".to_owned();
    found.kind = String::new();
    found.options = Vec::new();
    systemd::mount(&mut rootfs, BUILDER, &found)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let file = at.join("srv-cache.mount");
    std::fs::write(
        &file,
        rootfs
            .read("/etc/systemd/system/srv-cache.mount")
            .expect("the unit"),
    )
    .expect("written");
    let argv = atomos_testkit_oracles::systemd::verify(&[&file]);
    let verified = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .output()
        .expect("unshare runs");
    assert!(
        verified.status.success(),
        "by UUID: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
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
    let argv = atomos_testkit_oracles::systemd::verify(&[&file]);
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
        TPM_GROUP, TPM_STACK, hold_the_pcr_barrier, tpm_stack, using_the_tpm,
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
    let mut rootfs = common::image();
    hold_the_pcr_barrier(&mut rootfs, &using_the_tpm(step())).expect("laid");
    let Some(Content::File(laid)) = rootfs.entry(drop_in).map(|entry| entry.content.clone()) else {
        panic!("the drop-in");
    };
    let laid = String::from_utf8(laid).expect("text");
    for line in ["\nFailureAction=halt\n", "\nBefore=network-pre.target\n"] {
        assert!(laid.contains(line), "{line:?}: {laid}");
    }
    assert_eq!(TPM_GROUP, "tss");
}

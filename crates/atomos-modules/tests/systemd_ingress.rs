// SPDX-License-Identifier: Apache-2.0

//! What the unit writer writes for the XDP ingress program (decision 0086)
//! apart from the services it renders: the program's own BPF file system,
//! and a device's unit upholding a network's.

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd;

/// The unit `bpf` writes for the ingress program's pins.
fn pinned_at() -> String {
    let mut rootfs = Rootfs::new();
    systemd::bpf(
        &mut rootfs,
        atomos_modules::systemd::ID,
        "/run/atomos-ingress/bpf",
        (64_123, 64_124),
        "What the ingress program pins",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        rootfs.exists("/etc/systemd/system/local-fs.target.wants/run-atomos\\x2dingress-bpf.mount"),
        "enabled for the local file systems"
    );
    String::from_utf8(
        rootfs
            .read("/etc/systemd/system/run-atomos\\x2dingress-bpf.mount")
            .expect("the unit is written")
            .to_vec(),
    )
    .expect("a unit is text")
}

/// Verifies: REQ-FIREWALL-139. Technique: partition. Oracle: specification (`nosuid,nodev,noexec`,
/// mode 0750, the owner's uid and gid).
#[test]
fn a_bpf_file_system_of_its_own_is_its_owner_s_and_runs_nothing() {
    // Decision 0086: what is pinned there is reached by its path under its
    // file's mode; the file system is its account's, its group's to pass.
    let written = pinned_at();
    for line in [
        "What=bpf\n",
        "Where=/run/atomos-ingress/bpf\n",
        "Type=bpf\n",
        "Options=nodev,nosuid,noexec,mode=0750,uid=64123,gid=64124\n",
        "WantedBy=local-fs.target\n",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
    for (path, because, named) in [
        ("run/pins", "Pins", "not an absolute path"),
        ("/run/pins", "Pins, 100%", "cannot be one line of a unit"),
    ] {
        let mut rootfs = Rootfs::new();
        let said = systemd::bpf(
            &mut rootfs,
            atomos_modules::systemd::ID,
            path,
            (1, 1),
            because,
        )
        .expect_err(named)
        .to_string();
        assert!(said.contains(named), "{named}: {said}");
        assert!(rootfs.entries().is_empty(), "nothing is written: {said}");
    }
}

/// Verifies: REQ-FIREWALL-139. Technique: partition. Oracle: reference (systemd in test mode).
#[test]
#[ignore = "an oracle: needs systemd, and the mechanism stage runs it"]
fn systemd_reads_a_bpf_file_system_as_its_owner_s() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-bpf-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    std::fs::write(
        directory.join("run-atomos\\x2dingress-bpf.mount"),
        pinned_at(),
    )
    .expect("the unit");
    std::fs::write(
        directory.join("atomos-test.target"),
        "[Unit]\nWants=run-atomos\\x2dingress-bpf.mount\n",
    )
    .expect("the target");
    let out = atomos_testkit::run::command("/usr/lib/systemd/systemd")
        .args([
            "--test",
            "--system",
            "--unit=atomos-test.target",
            "--no-pager",
        ])
        .env("SYSTEMD_UNIT_PATH", directory)
        .output()
        .expect("systemd runs in test mode");
    let complaints: Vec<String> = String::from_utf8_lossy(&out.stderr)
        .lines()
        .filter(|line| line.contains("atomos"))
        .map(str::to_owned)
        .collect();
    assert!(complaints.is_empty(), "{complaints:?}");
    let printed = String::from_utf8_lossy(&out.stdout);
    let unit = printed
        .split("→ Unit ")
        .find(|section| section.starts_with("run-atomos\\x2dingress-bpf.mount:"))
        .unwrap_or_else(|| panic!("systemd did not load the mount:\n{printed}"));
    let lines: Vec<&str> = unit.lines().map(str::trim).collect();
    for line in [
        "Where: /run/atomos-ingress/bpf",
        "What: bpf",
        "File System Type: bpf",
        "Options: nodev,nosuid,noexec,mode=0750,uid=64123,gid=64124",
    ] {
        assert!(lines.contains(&line), "{line} in:\n{unit}");
    }
}

#[test]
fn a_device_upholds_a_unit_in_a_drop_in_of_its_own_and_nothing_else() {
    let mut rootfs = Rootfs::new();
    systemd::upheld(
        &mut rootfs,
        "sys-subsystem-net-devices-lan.device",
        "atomos-ingress@lan.service",
        "it protects lan",
    )
    .expect("upheld");
    let path = "/etc/systemd/system/sys-subsystem-net-devices-lan.device.d/10-atomos-upholds.conf";
    let bytes = rootfs.read(path).unwrap_or_else(|| panic!("{path}"));
    assert!(
        String::from_utf8_lossy(bytes).ends_with("\n[Unit]\nUpholds=atomos-ingress@lan.service\n"),
        "{}",
        String::from_utf8_lossy(bytes)
    );
    // A name no unit has, or a reason of two lines: refused, nothing laid.
    for (by, unit, because) in [
        ("../lan.device", "atomos-ingress@lan.service", "why"),
        ("sys-subsystem-net-devices-lan.device", "lan", "why"),
        (
            "sys-subsystem-net-devices-lan.device",
            "atomos-ingress@lan.service",
            "why\n[Unit]",
        ),
    ] {
        let mut rootfs = Rootfs::new();
        let said = systemd::upheld(&mut rootfs, by, unit, because)
            .expect_err("refused")
            .to_string();
        assert!(said.contains("the upholding of"), "{said}");
        assert!(!rootfs.exists("/etc/systemd/system"), "{by} {unit}");
    }
}

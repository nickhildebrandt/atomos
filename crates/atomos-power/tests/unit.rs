// SPDX-License-Identifier: Apache-2.0

//! The service's systemd unit (roadmap M12.50, M22.73), read as its
//! specification says: started as the program it names, ready once it says
//! so, watched by systemd's watchdog, its socket and its kept profile in
//! the directories systemd makes, of /sys only the knobs the profiles write
//! writable, the address families it speaks over and no capability, under
//! the baseline of every atomos unit -- and systemd's own verifier finding it valid, with the
//! program built as the one it starts (§7).

use std::path::Path;

use atomos_power::machine::{BOOST, NO_TURBO, PLATFORM_PROFILE, POLICIES, PROCESSORS};
use atomos_power::program::{REMEMBERED, SOCKET, UNIT};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The values of `key` in the unit, in order.
fn settings_of(key: &str) -> Vec<&'static str> {
    UNIT.lines()
        .filter_map(|line| line.strip_prefix(key)?.strip_prefix('='))
        .collect()
}

/// The one value of `key`.
fn setting(key: &str) -> &'static str {
    let found = settings_of(key);
    assert_eq!(found.len(), 1, "{key}: {found:?}");
    found[0]
}

#[test]
fn the_unit_starts_the_program_and_waits_for_its_word() {
    assert_eq!(setting("ExecStart"), "/usr/lib/atomos/atomos-power");
    assert_eq!(setting("Type"), "notify");
    assert_eq!(setting("Restart"), "on-failure");
    // Watched, as settingsd is (R22.39): the loop that reads the battery
    // says it is alive at least each half of it.
    assert_eq!(setting("WatchdogSec"), "120s");
    // Before the session that reads it, on every machine.
    assert_eq!(setting("Before"), "display-manager.service");
    assert_eq!(setting("WantedBy"), "multi-user.target");
}

#[test]
fn the_socket_and_the_kept_profile_are_in_the_directories_systemd_makes() {
    let runtime = Path::new("/run").join(setting("RuntimeDirectory"));
    assert_eq!(Path::new(SOCKET).parent(), Some(runtime.as_path()));
    let state = Path::new("/var/lib").join(setting("StateDirectory"));
    assert_eq!(Path::new(REMEMBERED).parent(), Some(state.as_path()));
    assert_eq!(setting("StateDirectoryMode"), "0700");
}

#[test]
fn of_sys_only_the_knobs_the_profiles_write_are_writable() {
    assert_eq!(setting("ProtectKernelTunables"), "yes");
    let writable: Vec<&str> = setting("ReadWritePaths")
        .split(' ')
        .map(|place| place.trim_start_matches('-'))
        .collect();
    // Every place a row writes lies under one of them (row.rs): the
    // policies' files, each processor's bias, the boost's switches and the
    // platform profile.
    for knob in [
        POLICIES,
        &format!("{PROCESSORS}/cpu0/power/energy_perf_bias"),
        NO_TURBO,
        BOOST,
        PLATFORM_PROFILE,
    ] {
        let place = Path::new("/sys").join(knob);
        assert!(
            writable.iter().any(|root| place.starts_with(root)),
            "{}",
            place.display()
        );
    }
    assert_eq!(
        writable,
        [
            "/sys/devices/system/cpu",
            "/sys/firmware/acpi/platform_profile"
        ]
    );
    // A machine without a platform profile starts the service all the same.
    assert!(setting("ReadWritePaths").contains(" -/sys/firmware/acpi/platform_profile"));
}

#[test]
fn it_holds_no_capability_and_speaks_over_unix_and_netlink_sockets_alone() {
    assert_eq!(setting("CapabilityBoundingSet"), "");
    assert_eq!(setting("RestrictAddressFamilies"), "AF_UNIX AF_NETLINK");
    for (key, wanted) in [
        ("NoNewPrivileges", "yes"),
        ("ProtectSystem", "strict"),
        ("ProtectHome", "yes"),
        ("PrivateTmp", "yes"),
        ("PrivateDevices", "yes"),
        ("DevicePolicy", "closed"),
        ("ProtectProc", "invisible"),
        ("ProcSubset", "pid"),
        ("ProtectKernelModules", "yes"),
        ("ProtectKernelLogs", "yes"),
        ("ProtectControlGroups", "yes"),
        ("ProtectClock", "yes"),
        ("ProtectHostname", "yes"),
        ("RestrictSUIDSGID", "yes"),
        ("RemoveIPC", "yes"),
        ("RestrictRealtime", "yes"),
        ("RestrictNamespaces", "yes"),
        ("LockPersonality", "yes"),
        ("MemoryDenyWriteExecute", "yes"),
        ("SystemCallArchitectures", "native"),
        ("SystemCallFilter", "@system-service memfd_secret"),
        ("SystemCallErrorNumber", "EPERM"),
        ("UMask", "0077"),
    ] {
        assert_eq!(setting(key), wanted, "{key}");
    }
}

#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_the_unit() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-power-unit-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let service = directory.path().join("atomos-power.service");
    // The program the unit starts is the one built: verify asks that it is
    // there.
    std::fs::write(
        &service,
        UNIT.replace(
            "ExecStart=/usr/lib/atomos/atomos-power",
            &format!("ExecStart={}", env!("CARGO_BIN_EXE_atomos-power")),
        ),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let argv = atomos_testkit::systemd::verify(&[&service]);
    let out = Run::new(&argv[0])
        .args(&argv[1..])
        .timeout(Timeout::Answer)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success() && said.trim().is_empty(), "{said}");
}

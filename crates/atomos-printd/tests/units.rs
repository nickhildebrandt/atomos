// SPDX-License-Identifier: Apache-2.0

//! The service's systemd units: the socket every person's programs may
//! reach at the path the program serves, and the service under a user of
//! the moment with its state directory, the baseline of every atomos unit,
//! and a network of the local network's addresses alone -- and systemd's
//! own verifier finding both valid, with the program built as the one they
//! start (§7).

use atomos_ip_address::{Family, LOCAL_NETWORK, blocks};
use atomos_printd::serving::{CONNECTIONS, SOCKET, SOCKET_UNIT};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The service unit the socket starts, as the crate ships it.
const SERVICE_UNIT: &str = include_str!("../data/atomos-printd.service");

/// The value of `directive` in `unit`, its one line.
fn value<'a>(unit: &'a str, directive: &str) -> &'a str {
    let prefix = format!("{directive}=");
    let mut values = unit
        .lines()
        .filter_map(|line| line.strip_prefix(prefix.as_str()));
    let value = values.next().unwrap_or_else(|| panic!("no {directive}"));
    assert_eq!(values.next(), None, "{directive} set twice");
    value
}

/// Verifies: M12.72 (one local socket, every person's programs' to reach;
/// the service judges each caller). Technique: specification based.
/// Oracle: systemd.socket(5)'s directives, the program's own path.
#[test]
fn the_socket_listens_where_the_program_serves_for_every_person_s_programs() {
    assert_eq!(value(SOCKET_UNIT, "ListenStream"), SOCKET);
    assert_eq!(value(SOCKET_UNIT, "SocketMode"), "0666");
    assert_eq!(value(SOCKET_UNIT, "WantedBy"), "sockets.target");
}

/// Verifies: CONTRIBUTING §12 and §12b (a service under an account of its
/// own, hardened by the baseline, reaching the local network's addresses
/// alone -- those `atomos_mdns::admission` admits, M12.75 -- and multicast
/// DNS). Technique: specification based. Oracle: the baseline's lines,
/// and the local network of the one scope table (decision 0364), whose
/// rows a test of its own holds to IANA's registries.
#[test]
fn the_service_runs_as_a_user_of_the_moment_under_the_baseline_on_the_local_network() {
    for (directive, wanted) in [
        ("ExecStart", "/usr/lib/atomos/atomos-printd"),
        ("Type", "notify"),
        ("StandardInput", "socket"),
        ("DynamicUser", "yes"),
        ("StateDirectory", "atomos-printd"),
        ("StateDirectoryMode", "0700"),
        (
            "ReadOnlyPaths",
            "-/var/lib/atomos-printd/printers -/var/lib/atomos-printd/rights",
        ),
        (
            "RestrictAddressFamilies",
            "AF_UNIX AF_INET AF_INET6 AF_NETLINK",
        ),
        ("IPAddressDeny", "any"),
        ("CapabilityBoundingSet", ""),
        ("PrivateDevices", "yes"),
        ("NoNewPrivileges", "yes"),
        ("ProtectSystem", "strict"),
        ("ProtectHome", "yes"),
        ("PrivateTmp", "disconnected"),
        ("TemporaryFileSystem", "/dev/shm:mode=1777,noexec"),
        ("ProtectProc", "invisible"),
        ("ProcSubset", "pid"),
        ("ProtectKernelTunables", "yes"),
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
        ("SystemCallArchitectures", "native"),
        ("SystemCallErrorNumber", "EPERM"),
        ("MemoryDenyWriteExecute", "yes"),
        ("ExecPaths", "/usr"),
        ("UMask", "0077"),
        ("DevicePolicy", "closed"),
    ] {
        assert_eq!(value(SERVICE_UNIT, directive), wanted, "{directive}");
    }
    // What holds `MemoryDenyWriteExecute=yes` (archreview-r163 R163-3), each
    // a list said twice: System V's shared memory refused after the calls
    // allowed, and nothing it may write executable -- below `/dev`, where
    // its shared memory is a file system of its own, mounted `noexec` as
    // well, the temporary directories, its state.
    for (directive, wanted) in [
        (
            "SystemCallFilter",
            ["@system-service memfd_secret", "~shmat shmget"],
        ),
        ("NoExecPaths", ["/ /dev /tmp /var/tmp", "%S/atomos-printd"]),
    ] {
        let prefix = format!("{directive}=");
        let values: Vec<&str> = SERVICE_UNIT
            .lines()
            .filter_map(|line| line.strip_prefix(prefix.as_str()))
            .collect();
        assert_eq!(values, wanted, "{directive}");
    }
    // The local network's blocks, as the one scope table draws them
    // (decision 0364), and multicast DNS's groups.
    let local: Vec<String> = [Family::Ipv4, Family::Ipv6]
        .into_iter()
        .flat_map(|family| blocks(family, |scope, _| LOCAL_NETWORK.contains(&scope)))
        .map(|network| network.to_string())
        .collect();
    assert_eq!(
        value(SERVICE_UNIT, "IPAddressAllow"),
        format!("{} 224.0.0.251 ff02::fb", local.join(" "))
    );
    // An address of each range the unit lets the service reach a printer
    // at is one the service's admission takes.
    for address in [
        "10.1.2.3",
        "172.16.0.9",
        "192.168.1.20",
        "100.64.0.1",
        "169.254.7.7",
        "fd00::7",
        "fe80::7",
    ] {
        let address = address.parse().expect("an address");
        assert!(atomos_mdns::admission::is_local(address), "{address}");
    }
}

/// Verifies: the task bound holds the service's threads: the one that
/// accepts, one for each connection and one for each printer with a job,
/// each of those with a lookup of its own as the HTTPS client makes one.
/// Technique: boundary value analysis. Oracle: the service's bounds.
#[test]
fn the_service_may_start_a_thread_for_each_connection_and_each_printer() {
    let tasks: usize = value(SERVICE_UNIT, "TasksMax").parse().expect("a number");
    assert_eq!(
        tasks,
        1 + 2 * (CONNECTIONS + atomos_printd::directory::MOST_PRINTERS)
    );
}

/// Verifies: §7 (generated configuration validated by the tool that reads
/// it). Technique: oracle test. Oracle: `systemd-analyze verify`.
#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_the_socket_and_the_service() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-printd-units-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let socket = directory.path().join("atomos-printd.socket");
    let service = directory.path().join("atomos-printd.service");
    std::fs::write(&socket, SOCKET_UNIT).expect("the socket unit");
    // The program the unit starts is the one built: verify asks that it is
    // there.
    std::fs::write(
        &service,
        SERVICE_UNIT.replace(
            "ExecStart=/usr/lib/atomos/atomos-printd",
            &format!("ExecStart={}", env!("CARGO_BIN_EXE_atomos-printd")),
        ),
    )
    .expect("the service unit");
    let argv = atomos_testkit::systemd::verify(&[&socket, &service]);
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

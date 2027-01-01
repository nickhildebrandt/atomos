// SPDX-License-Identifier: Apache-2.0

//! The service's systemd units, which the desktop module installs: the
//! socket at the interface's path that every person's apps may reach, and
//! the service under a user of the moment with its cache directory and the
//! baseline of every atomos unit, and the timer that starts it hourly to
//! take away the forecasts each person last asked for a day ago -- and
//! systemd's own verifier
//! finding all three valid, with the program built as the one they start
//! (§7).

use atomos_forecasts::cache::HELD_FOR;
use atomos_forecasts::program::SOCKET_UNIT;
use atomos_forecasts_interface::SOCKET;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The service unit the socket starts: a user of the moment, its cache
/// directory, the hardening baseline of every atomos unit and the network.
const SERVICE_UNIT: &str = include_str!("../data/atomos-forecasts.service");

/// The timer unit that starts it hourly, so that a forecast a person last
/// asked for a day ago is taken away within the hour after.
const TIMER_UNIT: &str = include_str!("../data/atomos-forecasts.timer");

/// Whether `unit` has the line `line`.
fn has(unit: &str, line: &str) -> bool {
    unit.lines().any(|written| written == line)
}

/// Verifies: REQ-NAMESPACE-6. Technique: partition, the socket unit's
/// address. Oracle: specification, the unit file as shipped.
#[test]
fn the_socket_listens_where_the_interface_says_for_every_person_s_apps() {
    assert!(has(SOCKET_UNIT, &format!("ListenStream={SOCKET}")));
    assert!(has(SOCKET_UNIT, "SocketMode=0666"));
    assert!(has(SOCKET_UNIT, "WantedBy=sockets.target"));
}

#[test]
fn the_service_runs_as_a_user_of_the_moment_under_the_whole_baseline() {
    for line in [
        "ExecStart=/usr/lib/atomos/atomos-forecasts",
        "DynamicUser=yes",
        "CacheDirectory=atomos-forecasts",
        "RestrictAddressFamilies=AF_UNIX AF_INET",
        "CapabilityBoundingSet=",
        "PrivateDevices=yes",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=disconnected",
        "ProtectProc=invisible",
        "ProcSubset=pid",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectKernelLogs=yes",
        "ProtectControlGroups=yes",
        "ProtectClock=yes",
        "ProtectHostname=yes",
        "RestrictSUIDSGID=yes",
        "RemoveIPC=yes",
        "RestrictRealtime=yes",
        "RestrictNamespaces=yes",
        "LockPersonality=yes",
        "SystemCallArchitectures=native",
        "SystemCallFilter=@system-service memfd_secret",
        "SystemCallErrorNumber=EPERM",
        "MemoryDenyWriteExecute=yes",
        // What holds the directive (archreview-r163 R163-3): System V's
        // shared memory refused after the calls allowed, and nothing it
        // may write executable -- the shared memory, the temporary
        // directories, its cache.
        "TemporaryFileSystem=/dev/shm:mode=1777,noexec",
        "SystemCallFilter=~shmat shmget",
        "NoExecPaths=/ /dev /tmp /var/tmp",
        "ExecPaths=/usr",
        "NoExecPaths=%C/atomos-forecasts",
        "UMask=0077",
        "DevicePolicy=closed",
    ] {
        assert!(has(SERVICE_UNIT, line), "{line}");
    }
    let filters: Vec<&str> = SERVICE_UNIT
        .lines()
        .filter(|line| line.starts_with("SystemCallFilter="))
        .collect();
    assert_eq!(
        filters.last(),
        Some(&"SystemCallFilter=~shmat shmget"),
        "after every call allowed"
    );
    assert!(
        SERVICE_UNIT
            .lines()
            .any(|line| line.starts_with("MemoryMax="))
    );
    assert!(!SERVICE_UNIT.contains("AmbientCapabilities"));
    assert!(!SERVICE_UNIT.contains("AF_INET6"));
}

#[test]
fn the_service_may_start_a_thread_and_a_lookup_for_each_connection_and_more() {
    let tasks: usize = SERVICE_UNIT
        .lines()
        .find_map(|line| line.strip_prefix("TasksMax="))
        .expect("TasksMax")
        .parse()
        .expect("a number");
    // The thread that accepts, one for each connection and one for each of
    // their lookups -- and no more than as many again, for lookups given up
    // on, so that the bound still bounds.
    let connections = atomos_forecasts::program::CONNECTIONS;
    assert!(tasks > 2 * connections, "{tasks}");
    assert!(tasks <= 4 * connections, "{tasks}");
}

#[test]
fn the_timer_starts_the_service_each_hour_within_a_person_s_day() {
    // The timer is the service's own name, so that it starts the service
    // whose start sweeps.
    assert!(has(TIMER_UNIT, "OnCalendar=hourly"));
    assert!(has(TIMER_UNIT, "WantedBy=timers.target"));
    assert!(!TIMER_UNIT.contains("Unit="));
    assert!(has(TIMER_UNIT, "Persistent=true"));
    // An hour is well within the day a person's forecasts are kept.
    const { assert!(3_600 < HELD_FOR) };
    // The socket's description says what is kept, never that nothing is.
    assert!(!SOCKET_UNIT.contains("holds nothing"));
    for kept in [
        "each person's forecasts apart",
        "for a day after the person last asked",
        "never read for another",
        "for an hour",
        "names no cell and no user",
    ] {
        assert!(SOCKET_UNIT.contains(kept), "{kept}");
    }
}

#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_the_socket_the_service_and_the_timer() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-forecasts-units-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let socket = directory.path().join("atomos-forecasts.socket");
    let service = directory.path().join("atomos-forecasts.service");
    let timer = directory.path().join("atomos-forecasts.timer");
    std::fs::write(&socket, SOCKET_UNIT).expect("the socket unit");
    std::fs::write(&timer, TIMER_UNIT).expect("the timer unit");
    // The program the unit starts is the one built: verify asks that it is
    // there.
    std::fs::write(
        &service,
        SERVICE_UNIT.replace(
            "ExecStart=/usr/lib/atomos/atomos-forecasts",
            &format!("ExecStart={}", env!("CARGO_BIN_EXE_atomos-forecasts")),
        ),
    )
    .expect("the service unit");
    let argv = atomos_testkit::systemd::verify(&[&socket, &service, &timer]);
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

// SPDX-License-Identifier: Apache-2.0

//! The service's systemd units: the socket at the interface's path that
//! every person's apps may reach, giving each connection an answerer of
//! its own within systemd's bounds; the answerer without network; the
//! fetcher with the network and no caller; the timer that starts it each
//! hour -- and systemd's own verifier finding all four valid, with
//! the program built as the one they start (§7).

use atomos_exchange_rates::interface::SOCKET;
use atomos_exchange_rates::program::SOCKET_UNIT;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The answerer's unit, a template whose instance is a connection: a user
/// of the moment, the cache directory read, no network.
const ANSWER_UNIT: &str = include_str!("../data/atomos-exchange-rates@.service");

/// The fetcher's unit: the same user of the moment, the cache directory
/// written, the network, no caller.
const FETCH_UNIT: &str = include_str!("../data/atomos-exchange-rates-fetch.service");

/// The timer that starts the fetcher on working days and at boot.
const TIMER_UNIT: &str = include_str!("../data/atomos-exchange-rates-fetch.timer");

/// Whether `unit` has the line `line`.
fn has(unit: &str, line: &str) -> bool {
    unit.lines().any(|written| written == line)
}

/// The baseline every atomos unit has (§12), with what holds its
/// `MemoryDenyWriteExecute=yes` (archreview-r163 R163-3): System V's shared
/// memory refused after the calls allowed, and nothing it may write
/// executable -- the shared memory, the temporary directories, the cache
/// both units share; and a device of its own of none.
const BASELINE: [&str; 32] = [
    "CapabilityBoundingSet=",
    "PrivateDevices=yes",
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    "ProtectHome=yes",
    "PrivateTmp=disconnected",
    "TemporaryFileSystem=/dev/shm:mode=1777,noexec",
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
    "SystemCallFilter=~shmat shmget",
    "NoExecPaths=/ /dev /tmp /var/tmp",
    "ExecPaths=/usr",
    "NoExecPaths=%C/atomos-exchange-rates",
    "UMask=0077",
    "DevicePolicy=closed",
    "DynamicUser=yes",
    "User=atomos-exchange-rates",
];

/// Verifies: REQ-NAMESPACE-6, REQ-RATES-10. Technique: scenario, the
/// socket unit as shipped. Oracle: specification, decision 0369: the
/// interface's path, every person's apps, a process for each connection,
/// 16 at once and 4 of one user.
#[test]
fn the_socket_gives_each_connection_an_answerer_within_its_bounds() {
    for line in [
        &format!("ListenStream={SOCKET}"),
        "SocketMode=0666",
        "Accept=yes",
        "MaxConnections=16",
        "MaxConnectionsPerSource=4",
        "WantedBy=sockets.target",
    ] {
        assert!(has(SOCKET_UNIT, line), "{line}");
    }
}

/// Verifies: REQ-RATES-11, REQ-RATES-13, REQ-RATES-14. Technique:
/// scenario, the answerer's unit as shipped. Oracle: specification,
/// decision 0369: no network, the connection its standard input, the
/// cache directory shared and read-only to it, the baseline, an end
/// within its patience, nothing of an instance -- whose name holds its
/// caller -- in the journal below Notice, every instance collected.
#[test]
fn the_answerer_has_no_network_and_the_whole_baseline() {
    for line in BASELINE.iter().copied().chain([
        "ExecStart=/usr/lib/atomos/atomos-exchange-rates answer",
        "StandardInput=socket",
        "StandardOutput=journal",
        "CacheDirectory=atomos-exchange-rates",
        "PrivateNetwork=yes",
        "IPAddressDeny=any",
        "RestrictAddressFamilies=AF_UNIX",
        "RuntimeMaxSec=15s",
        "LogLevelMax=notice",
        "CollectMode=inactive-or-failed",
        "ReadOnlyPaths=/var/cache/atomos-exchange-rates",
    ]) {
        assert!(has(ANSWER_UNIT, line), "{line}");
    }
    let patience = atomos_exchange_rates::answering::PATIENCE.as_secs();
    assert!(patience < 15, "{patience}");
}

/// Verifies: REQ-RATES-11, REQ-RATES-12. Technique: scenario, the
/// fetcher's unit and its timer as shipped. Oracle: specification,
/// decision 0369: the network over IPv4, no socket, the timer its one
/// start, hourly every day and at boot.
#[test]
fn the_fetcher_has_the_network_and_no_caller_and_its_timer_alone_starts_it() {
    for line in BASELINE.iter().copied().chain([
        "Type=oneshot",
        "ExecStart=/usr/lib/atomos/atomos-exchange-rates fetch",
        "CacheDirectory=atomos-exchange-rates",
        "RestrictAddressFamilies=AF_UNIX AF_INET",
    ]) {
        assert!(has(FETCH_UNIT, line), "{line}");
    }
    for line in [
        "OnCalendar=*-*-* *:20:00 UTC",
        "OnBootSec=2min",
        "Persistent=true",
        "WantedBy=timers.target",
    ] {
        assert!(has(TIMER_UNIT, line), "{line}");
    }
}

/// Verifies: REQ-RATES-11. Technique: syntax, systemd's own verifier.
/// Oracle: reference, `systemd-analyze verify` over the four units.
#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_the_socket_the_answerer_the_fetcher_and_the_timer() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-exchange-rates-units-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let program = env!("CARGO_BIN_EXE_atomos-exchange-rates");
    let units = [
        ("atomos-exchange-rates.socket", SOCKET_UNIT.to_owned()),
        (
            "atomos-exchange-rates@.service",
            ANSWER_UNIT.replace("/usr/lib/atomos/atomos-exchange-rates", program),
        ),
        (
            "atomos-exchange-rates-fetch.service",
            FETCH_UNIT.replace("/usr/lib/atomos/atomos-exchange-rates", program),
        ),
        ("atomos-exchange-rates-fetch.timer", TIMER_UNIT.to_owned()),
    ];
    let mut paths = Vec::new();
    for (name, text) in units {
        let path = directory.path().join(name);
        std::fs::write(&path, text).expect("the unit");
        paths.push(path);
    }
    let argv = atomos_testkit::systemd::verify(&paths);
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

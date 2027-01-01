// SPDX-License-Identifier: Apache-2.0

//! The listener's systemd units, which the module of a `KubeVirt` node will
//! install (roadmap M11.1): the socket systemd binds at the channel's port
//! on every context ID of the host, and the service under a user of the
//! moment with no device, no privilege, no socket it makes but a Unix one
//! and none of the cluster's credentials in its view, under the
//! baseline of every atomos unit -- and systemd's own verifier finding
//! both valid, with the program built as the one they start (§7).

use atomos_instance_channel::PORT;
use atomos_instance_channel::issuer;
use atomos_instance_listener::program::SOCKET_UNIT;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The service unit, as an image installs it.
const SERVICE_UNIT: &str = include_str!("../data/atomos-instance-listener.service");

/// Whether `unit` has the line `line`.
fn has(unit: &str, line: &str) -> bool {
    unit.lines().any(|written| written == line)
}

/// The value of `key` in `unit`, where it has one line of it.
fn value<'u>(unit: &'u str, key: &str) -> Vec<&'u str> {
    unit.lines()
        .filter_map(|line| line.strip_prefix(key)?.strip_prefix('='))
        .collect()
}

/// Verifies: REQ-IDENTITY-311. Technique: partition. Oracle: specification.
#[test]
fn systemd_binds_the_channel_s_port_below_1024_on_every_context_id_of_the_host() {
    assert_eq!(
        value(SOCKET_UNIT, "ListenStream"),
        [format!("vsock::{PORT}")]
    );
    const { assert!(PORT < 1024) };
    assert!(has(SOCKET_UNIT, "WantedBy=sockets.target"));
    // One listener for every connection, never a process for each.
    assert_eq!(value(SOCKET_UNIT, "Accept"), ["no"]);
    assert!(SERVICE_UNIT.contains(issuer::SOCKET));
}

/// Verifies: REQ-IDENTITY-311. Technique: partition. Oracle: specification.
/// A security invariant (class S): the listener holds no device -- the
/// node's TPM least -- no privilege, no socket it makes but a Unix one (the
/// vsock socket is handed to it), and none of the cluster's credentials in
/// its view (the owner's rule of
/// one job and least privilege for each program, Q-497; research
/// stateless-ha section 4.2).
#[test]
fn the_service_holds_no_device_no_privilege_and_no_credential_of_the_cluster() {
    for line in [
        "ExecStart=/usr/lib/atomos/atomos-instance-listener",
        "DynamicUser=yes",
        "RestrictAddressFamilies=AF_UNIX",
        "PrivateNetwork=yes",
        "CapabilityBoundingSet=",
        "PrivateDevices=yes",
        "DevicePolicy=closed",
        "InaccessiblePaths=-/etc/rancher -/var/lib/rancher -/var/lib/kubelet -/run/k3s -/run/containerd",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=disconnected",
        "TemporaryFileSystem=/dev/shm:mode=1777",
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
        // may write executable.
        "TemporaryFileSystem=/dev/shm:mode=1777,noexec",
        "SystemCallFilter=~shmat shmget",
        "NoExecPaths=/ /dev /tmp /var/tmp",
        "ExecPaths=/usr",
        "UMask=0077",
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
    // The absences that are the invariant, each the one directive that
    // would grant what it names: a device past DevicePolicy=closed and
    // PrivateDevices=yes -- the TPM --, a capability past the empty
    // bounding set, and a credential handed in.
    assert_eq!(value(SERVICE_UNIT, "DeviceAllow"), Vec::<&str>::new());
    assert_eq!(
        value(SERVICE_UNIT, "AmbientCapabilities"),
        Vec::<&str>::new()
    );
    assert_eq!(value(SERVICE_UNIT, "LoadCredential"), Vec::<&str>::new());
}

/// Verifies: REQ-IDENTITY-311. Technique: boundary. Oracle: specification.
/// One task, its one thread: every connection is answered on its loop, so
/// the unit lets it make no other.
#[test]
fn the_service_runs_its_one_thread_and_no_other_task() {
    assert_eq!(value(SERVICE_UNIT, "TasksMax"), ["1"]);
}

/// Verifies: REQ-IDENTITY-311. Technique: syntax. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_the_socket_and_the_service() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-instance-listener-units-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let socket = directory.path().join("atomos-instance-listener.socket");
    let service = directory.path().join("atomos-instance-listener.service");
    std::fs::write(&socket, SOCKET_UNIT).expect("the socket unit");
    // The program the unit starts is the one built: verify asks that it is
    // there.
    std::fs::write(
        &service,
        SERVICE_UNIT.replace(
            "ExecStart=/usr/lib/atomos/atomos-instance-listener",
            &format!(
                "ExecStart={}",
                env!("CARGO_BIN_EXE_atomos-instance-listener")
            ),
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

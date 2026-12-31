// SPDX-License-Identifier: Apache-2.0

//! The daemon's socket unit, which the login daemon's wiring lays beside
//! its service (roadmap M22.16): systemd listening at the interface's
//! socket, open to every account, and handing the one socket to the
//! daemon -- and systemd's own verifier finding it valid beside a service
//! that runs the program built (§7).

use atomos_login::protocol::{SOCKET, SOCKET_UNIT};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// Whether `unit` has the line `line`.
fn has(unit: &str, line: &str) -> bool {
    unit.lines().any(|written| written == line)
}

/// Requirement: systemd owns the daemon's socket -- its place, its mode
/// and its life -- and hands the daemon the one socket (D-20261226-1701,
/// study stopgaps A-10). Technique: partition, each directive of the
/// socket's place, mode, life and hand-over. Oracle: systemd.socket(5),
/// and the interface's socket of decision 0319.
#[test]
fn the_socket_listens_where_the_interface_says_open_to_every_account_and_is_handed_whole() {
    assert!(has(SOCKET_UNIT, &format!("ListenStream={SOCKET}")));
    // Whom the daemon answers it decides per connection, by the kernel's
    // word on the process at the other end.
    assert!(has(SOCKET_UNIT, "SocketMode=0666"));
    assert!(has(SOCKET_UNIT, "DirectoryMode=0755"));
    // Taken away when the socket unit stops, and never by the daemon.
    assert!(has(SOCKET_UNIT, "RemoveOnStop=yes"));
    // One daemon for every connection, handed the listening socket.
    assert!(has(SOCKET_UNIT, "Accept=no"));
    assert!(has(SOCKET_UNIT, "WantedBy=sockets.target"));
}

/// Technique: oracle test. Oracle: the pinned `systemd-analyze verify`,
/// which reads the socket unit as systemd does, beside a service of its
/// name that runs the program built.
#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_the_login_daemon_s_socket() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-login-units-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let socket = directory.path().join("atomos-login.socket");
    let service = directory.path().join("atomos-login.service");
    std::fs::write(&socket, SOCKET_UNIT).expect("the socket unit");
    // The service the socket starts, which the login daemon's wiring lays:
    // here a stand-in that runs the program built, as verify asks that it
    // is there.
    std::fs::write(
        &service,
        format!(
            "[Unit]\nDescription=The login daemon\n\n[Service]\nExecStart={} serve --attempts \
             /var/lib/atomos-login/attempts --offline /var/lib/atomos-login/offline\n",
            env!("CARGO_BIN_EXE_atomos-login")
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

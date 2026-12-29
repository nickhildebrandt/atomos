// SPDX-License-Identifier: Apache-2.0

//! The model's socket unit, which the module that lays the reconciler's
//! service lays beside it (roadmap M21.3's units): systemd binds the socket
//! at the path the program names, in the clients' group, and hands it to
//! the service by the name the service takes it by -- and systemd's own
//! verifier finds the unit valid beside a service that starts the program
//! built (§7).

use atomos_network_manager::program::{SOCKET, SOCKET_NAME, SOCKET_UNIT};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// Whether the socket unit has the line `line`.
fn has(line: &str) -> bool {
    SOCKET_UNIT.lines().any(|written| written == line)
}

/// Verifies: REQ-NET-285. Technique: partition, each directive that makes
/// the socket systemd's. Oracle: systemd.socket(5) and
/// `sd_listen_fds_with_names(3)`.
#[test]
fn systemd_binds_the_model_s_socket_and_hands_it_by_the_name_the_service_takes() {
    for line in [
        format!("ListenStream={SOCKET}"),
        format!("FileDescriptorName={SOCKET_NAME}"),
        "SocketMode=0660".to_owned(),
        "SocketGroup=atomos-network-manager-clients".to_owned(),
        "DirectoryMode=0755".to_owned(),
        "RemoveOnStop=yes".to_owned(),
        "Accept=no".to_owned(),
        "WantedBy=sockets.target".to_owned(),
    ] {
        assert!(has(&line), "{line}");
    }
}

#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_the_model_s_socket_unit() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-network-manager-units-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let socket = directory.path().join("atomos-network-manager.socket");
    let service = directory.path().join("atomos-network-manager.service");
    std::fs::write(&socket, SOCKET_UNIT).expect("the socket unit");
    // The service the socket starts, stood in for as its module will lay
    // it: the program built, which verify asks is there.
    std::fs::write(
        &service,
        format!(
            "[Unit]\nDescription=The atomos Network Manager, as the test stands it in\n\
             Requires=atomos-network-manager.socket\nAfter=atomos-network-manager.socket\n\n\
             [Service]\nType=notify\nExecStart={}\n",
            env!("CARGO_BIN_EXE_atomos-network-manager")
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

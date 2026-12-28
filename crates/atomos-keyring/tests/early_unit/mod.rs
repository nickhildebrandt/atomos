// SPDX-License-Identifier: Apache-2.0

//! The early unit's socket (Q-399) where nothing is given: a connection
//! whose process ended though its number is the unit's, a socket that
//! takes no connection.

use super::*;

// Requirement: the early key goes to the unit that loads it alone, named by
// the kernel (Q-399, R22.35). Technique: breaker -- the process that asked
// as systemd for that unit hands its connection over and ends, its number
// placed in the unit; oracle: the connection is given nothing, and the key
// is given once all the same to the unit's process asking after it (the
// control), which a share given away could not be.
#[test]
fn the_early_key_goes_to_no_connection_whose_process_ended_though_its_number_is_the_unit_s() {
    let at = short();
    let socket = at.path().join("give");
    let listener = UnixListener::bind(&socket).expect("bound");
    let name = format!("{}/unit/{}/{}", random_part(), early::KEY_UNIT, early::KEY);
    let (mut connection, run) = atomos_testkit::peers::handed_over(
        (HANDING_TEST, HANDING),
        &socket,
        Some(&name),
        at.path(),
    );
    let processes = at.path().join("proc");
    asking_as(&processes, Some(early::KEY_UNIT));
    atomos_testkit::peers::placed(
        &processes,
        run,
        &format!("/system.slice/{}", early::KEY_UNIT),
    );
    let key = an_early_key();
    let expected = key.expose_secret().to_vec();
    let giving = Giving {
        key: Some(key),
        unlock: None,
        user: atomos_syscall::process::getuid().as_raw(),
        processes,
    };
    let served = std::thread::spawn(move || {
        early::serve(
            &listener,
            giving,
            &mut Recording::default(),
            &mut Systemd::default(),
        )
    });
    let mut given = Vec::new();
    std::io::Read::read_to_end(&mut connection, &mut given).expect("read");
    assert_eq!(given, b"");
    // The control: the unit's process, asking itself.
    assert_eq!(
        asked_as_systemd(&socket, early::KEY_UNIT, early::KEY),
        expected
    );
    served.join().expect("served").expect("all given");
}

#[test]
fn a_socket_that_takes_no_connection_ends_the_early_unit_with_what_it_said() {
    // Bound and never listening: accept(2) refuses at once, and the early
    // unit says so rather than waiting for a connection that cannot come.
    let temporary = directory("early-refused");
    let open = std::fs::File::open(temporary.path()).expect("the directory opened");
    let end = atomos_syscall::net::socket(
        atomos_syscall::net::AddressFamily::UNIX,
        atomos_syscall::net::SocketType::STREAM,
        None,
    )
    .expect("a socket");
    atomos_syscall::net::bind(
        &end,
        &atomos_syscall::net::SocketAddrUnix::new(socket_in(&open, "deaf")).expect("a path"),
    )
    .expect("bound");
    let giving = Giving {
        key: Some(an_early_key()),
        unlock: None,
        user: 0,
        processes: PathBuf::from("/nonexistent"),
    };
    assert!(
        early::serve(
            &UnixListener::from(end),
            giving,
            &mut Recording::default(),
            &mut Systemd::default()
        )
        .is_err()
    );
}

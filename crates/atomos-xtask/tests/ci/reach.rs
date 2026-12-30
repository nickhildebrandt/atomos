// SPDX-License-Identifier: Apache-2.0

//! What a job of the driver's reaches of the machine it runs on and of the
//! person who runs it: no bus of either, and no journal's stream
//! (decision 0256).

use std::os::unix::net::{UnixListener, UnixStream};

use crate::{Fixture, TOOLS};

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_job_reaches_no_bus_and_no_journal_of_the_machine_or_the_person() {
    let fixture = Fixture::new(TOOLS);
    // The machine's system bus and the person's session bus, each stood in
    // for by a socket that listens, and named to the driver as a desktop's
    // shell names the real ones.
    let machine = atomos_testkit::shallow::directory("buses").expect("a directory");
    let listening = |name: &str| {
        let socket = machine.path().join(name);
        let listening = UnixListener::bind(&socket).expect("bound");
        listening.set_nonblocking(true).expect("set");
        (listening, format!("unix:path={}", socket.display()))
    };
    let (system, system_address) = listening("system");
    let (session, session_address) = listening("session");
    fixture.told(&[("BUS", "clippy")]);
    let said = fixture.xtask(
        &["ci", "clippy"],
        &[
            ("DBUS_SYSTEM_BUS_ADDRESS", &system_address),
            ("DBUS_SESSION_BUS_ADDRESS", &session_address),
            // A stream the shell's standard error would be, were it the
            // journal's.
            ("JOURNAL_STREAM", "8:1234"),
        ],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    let all = said.all();
    // Each bus the job is told is the one that is none: a socket's path
    // beneath a file, which a connection is refused at as libdbus would be.
    for bus in ["system", "session"] {
        assert!(
            all.contains(&format!("{bus} bus: [{}]", atomos_ci::task::NO_BUS)),
            "{all}"
        );
    }
    let none = atomos_ci::task::NO_BUS
        .strip_prefix("unix:path=")
        .expect("a socket's path");
    assert_eq!(
        UnixStream::connect(none)
            .map(|_| ())
            .map_err(|error| error.kind()),
        Err(std::io::ErrorKind::NotADirectory)
    );
    // Nothing came to either bus.
    for (bus, listening) in [("system", system), ("session", session)] {
        assert_eq!(
            UnixListener::accept(&listening)
                .map(|_| ())
                .map_err(|error| error.kind()),
            Err(std::io::ErrorKind::WouldBlock),
            "{bus}"
        );
    }
    // No stream is the journal's for what the job runs (decision 0256).
    assert!(
        all.contains(&format!(
            "journal stream: [{}]",
            atomos_ci::task::NO_JOURNAL_STREAM
        )),
        "{all}"
    );
}

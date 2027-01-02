// SPDX-License-Identifier: Apache-2.0

//! The world's clock kept to the machine's (decision 0132, measurement
//! 0120): on the virtual clock the world the prober stands for keeps the
//! machine's time, as [`atomos_qemu::timekeeping`] reads and answers it --
//! the host's wall clock less how far the machine's clock is behind the
//! host's as QEMU accounts for it, and the host's until the machine starts.
//! What is `atomos test`'s own here is how the port is connected to, and
//! where why it stopped is written.
//!
//! The prober reads it on a port of its own, `de.ts13.atomos.clock`
//! ([`atomos_qemu::machine::CLOCK_PORT`]), in the line `atomos_test_world::clock`
//! says: a numbered question, and a line answered under its number, the
//! nanoseconds since the Unix epoch -- or `!` and why there is no time to
//! answer. Each answer is read when it is asked, as the machine's clock is a
//! moment later something else.

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_error::{Context as _, Error};
use atomos_qemu::directory::Directory;
use atomos_qemu::timekeeping::{WorldClock, answer};

/// How long the prober's QEMU is given to listen on the port's socket once
/// it was started.
const LISTENING: Duration = Duration::from_secs(30);

/// The world's clock answered on `port`, the socket of the prober's port in
/// `directory`, the run's, from a thread of its own until the prober's QEMU
/// ends: the time of the machine whose hypervisor's socket is `machine` --
/// the host's while nothing answers there, before the machine started. Why
/// it stopped answering otherwise is written beside the socket, in a log of
/// its name (`prober.clock.log`), which a run's kept logs hold.
///
/// # Errors
///
/// The run's directory cannot be opened.
pub(super) fn answering(directory: &Path, port: PathBuf, machine: PathBuf) -> Result<(), Error> {
    let opening =
        || Directory::open(directory).with_context(|| format!("opening {}", directory.display()));
    let opened = opening()?;
    let clock = WorldClock::of(opening()?, machine);
    std::thread::spawn(move || {
        let ended = listened(&opened, &port, Instant::now() + LISTENING)
            .and_then(|stream| answer(stream, clock));
        if let Err(error) = ended {
            let _ = std::fs::write(
                port.with_extension("log"),
                format!("the world's clock is not answered: {}\n", said(&error)),
            );
        }
    });
    Ok(())
}

/// The prober's port at `socket` in `directory`, connected to once its QEMU
/// listens -- tried until `until`.
fn listened(
    directory: &Directory,
    socket: &Path,
    until: Instant,
) -> Result<UnixStream, std::io::Error> {
    let address = directory.address(socket).map_err(std::io::Error::from)?;
    loop {
        match UnixStream::connect(&address) {
            Ok(stream) => return Ok(stream),
            Err(error) if Instant::now() >= until => return Err(error),
            Err(_) => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/polls.tsv): a poll of the port until the prober's QEMU listens on it; the event \
                              would be QEMU's own word that it is up, its parent's exit under \
                              -daemonize once its character devices listen"
                )]
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use atomos_test_world::clock;

    use super::listened;

    #[test]
    fn the_port_is_connected_to_once_its_qemu_listens() {
        let directory =
            atomos_testkit::shallow::directory("cli-clock").expect("a directory of the test's own");
        let socket = directory.path().join("prober.clock.sock");
        let listener = UnixListener::bind(&socket).expect("bound");
        let opened = atomos_qemu::directory::Directory::open(directory.path()).expect("opened");
        assert!(listened(&opened, &socket, Instant::now()).is_ok());
        // A port listened on only a moment after it is first tried: tried
        // again until it is.
        let later = directory.path().join("later.clock.sock");
        let listening = {
            let later = later.clone();
            std::thread::spawn(move || {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/pauses.tsv): a first refused try of `listened` before the \
                              port listens; the event would be that refused try, which `listened` \
                              reports to no one"
                )]
                std::thread::sleep(Duration::from_millis(250));
                UnixListener::bind(&later).expect("bound")
            })
        };
        let until = Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration();
        assert!(listened(&opened, &later, until).is_ok());
        drop(listening.join().expect("the listener"));
        // A port nobody listens on is given up on when its time is up.
        drop(listener);
        std::fs::remove_file(&socket).expect("removed");
        assert!(listened(&opened, &socket, Instant::now()).is_err());
        assert!(
            listened(
                &opened,
                std::path::Path::new("/elsewhere/clock.sock"),
                Instant::now()
            )
            .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn the_prober_s_port_is_answered_once_it_listens_and_a_run_without_its_directory_is_refused() {
        // Requirement: `answering` connects to the prober's port and answers
        // it by `atomos_qemu::timekeeping::answer`, whose answers are that
        // module's own test (decision 0132); a run's directory it cannot
        // open is refused before anything is answered. Technique: a port
        // listened on, one question. Oracle: an answer under its number.
        let directory =
            atomos_testkit::shallow::directory("cli-clock").expect("a directory of the test's own");
        let port = directory.path().join("prober.clock.sock");
        let listener = UnixListener::bind(&port).expect("bound");
        let monitor = directory.path().join("image.qmp.sock");
        super::answering(directory.path(), port, monitor).expect("answering on the port");
        let (stream, _) = listener.accept().expect("connected");
        (&stream)
            .write_all(clock::question(1).as_bytes())
            .expect("asked");
        let mut line = String::new();
        BufReader::new(stream)
            .read_line(&mut line)
            .expect("answered");
        let answer = clock::read(&line).expect("an answer");
        assert_eq!(answer.number, 1);
        assert!(answer.time.is_ok(), "{line}");
        assert!(
            super::answering(
                Path::new("/nonexistent/run"),
                PathBuf::new(),
                PathBuf::new()
            )
            .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_port_that_says_what_is_no_text_is_given_up_on_and_why_written_beside_it() {
        let directory =
            atomos_testkit::shallow::directory("cli-clock").expect("a directory of the test's own");
        let port = directory.path().join("prober.clock.sock");
        let listener = UnixListener::bind(&port).expect("bound");
        super::answering(directory.path(), port, "/elsewhere/image.qmp.sock".into())
            .expect("answering on the port");
        let (stream, _) = listener.accept().expect("connected");
        (&stream).write_all(b"\xff\xfe\n").expect("said");
        // Looked at again each time a file of the directory is closed,
        // written: the log is the one written there.
        let log = directory.path().join("prober.clock.log");
        let said = |log: &std::path::Path| {
            std::fs::read_to_string(log)
                .is_ok_and(|written| written.starts_with("the world's clock is not answered: "))
        };
        let _ = atomos_testkit::watched::until(
            directory.path(),
            atomos_testkit::timeout::Timeout::Answer.duration(),
            || said(&log),
        );
        let written = std::fs::read_to_string(&log).expect("written");
        assert!(
            written.starts_with("the world's clock is not answered: "),
            "{written}"
        );
    }
}

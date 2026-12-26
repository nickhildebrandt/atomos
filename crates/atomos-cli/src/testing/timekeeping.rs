// SPDX-License-Identifier: Apache-2.0

//! The world's clock kept to the machine's (decision 0132, measurement
//! 0120). On the virtual clock a machine's time leaps to its next timer
//! whenever it idles and runs at its instructions' pace while it works: no
//! clock outside it keeps pace, and a claim judged against one is judged by
//! the moment it is asked (measurement 0108). So the world the prober stands
//! for keeps the machine's time: the host's wall clock, less how far the
//! machine's clock is behind the host's as QEMU accounts for it
//! ([`monitor::behind`]) -- the host's time when the machine started, and
//! the machine's own since. Until it starts, the host's.
//!
//! The prober reads it on a port of its own, `de.ts13.atomos.clock`
//! ([`atomos_qemu::machine::CLOCK_PORT`]), in the line `atomos_test_world::clock`
//! says: a numbered question, and a line answered under its number, the
//! nanoseconds since the Unix epoch -- or `!` and why there is no time to
//! answer. Each answer is read when it is asked, as the machine's clock is a
//! moment later something else.

use std::io::BufReader;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, Error};
use atomos_error::said;
use atomos_qemu::directory::Directory;
use atomos_qemu::monitor;
use atomos_test_world::clock::serve;

/// How long a machine's QEMU is given to listen on a port's socket once it
/// was started.
pub(super) const LISTENING: Duration = Duration::from_secs(30);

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
    let opened =
        Directory::open(directory).with_context(|| format!("opening {}", directory.display()))?;
    std::thread::spawn(move || {
        // Whether the machine's hypervisor ever answered: until it has, the
        // machine has not started, and the world's time is the host's.
        let started = std::cell::Cell::new(false);
        let now = || {
            let address = opened.address(&machine).map_err(|error| said(&error))?;
            let behind = match UnixStream::connect(&address) {
                Ok(stream) => {
                    started.set(true);
                    monitor::behind(stream).map_err(|error| said(&error))?
                }
                Err(_) if !started.get() => Some(0),
                Err(error) => {
                    return Err(format!(
                        "the machine's hypervisor at {} no longer answers: {}",
                        machine.display(),
                        said(&error)
                    ));
                }
            };
            world(SystemTime::now(), behind)
        };
        let ended = listened(&opened, &port, Instant::now() + LISTENING, &mut || false)
            .and_then(|stream| serve(BufReader::new(stream.try_clone()?), stream, now));
        if let Err(error) = ended {
            let _ = std::fs::write(
                port.with_extension("log"),
                format!("the world's clock is not answered: {}\n", said(&error)),
            );
        }
    });
    Ok(())
}

/// The world's time at `host`, the host's wall clock, for a machine whose
/// clock is `behind` milliseconds behind the host's, in nanoseconds since
/// the Unix epoch -- or why there is none: QEMU keeps no account of the
/// machine's clock, or a time before the epoch.
fn world(host: SystemTime, behind: Option<i64>) -> Result<u128, String> {
    let behind = behind.ok_or(
        "QEMU keeps no account of how far the machine's clock is behind the host's: its \
         processors are not emulated on the virtual clock",
    )?;
    let host = host
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| "the host's clock is before 1970".to_owned())?
        .as_nanos();
    let behind = i128::from(behind) * 1_000_000;
    i128::try_from(host)
        .ok()
        .and_then(|host| u128::try_from(host - behind).ok())
        .ok_or_else(|| {
            format!("the machine's clock, {behind} ns behind the host's, is before 1970")
        })
}

/// A machine's port at `socket` in `directory` -- the prober's clock port,
/// a machine's answers port -- connected to once its QEMU listens, tried
/// until `until`, or until `ended` says its QEMU ended, which listens no
/// more.
pub(super) fn listened(
    directory: &Directory,
    socket: &Path,
    until: Instant,
    ended: &mut dyn FnMut() -> bool,
) -> Result<UnixStream, std::io::Error> {
    let address = directory.address(socket).map_err(std::io::Error::from)?;
    loop {
        match UnixStream::connect(&address) {
            Ok(stream) => return Ok(stream),
            Err(error) if Instant::now() >= until => return Err(error),
            Err(error) if ended() => {
                return Err(std::io::Error::other(format!(
                    "its QEMU ended before it listened: {}",
                    said(&error)
                )));
            }
            Err(_) => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/polls.tsv): a poll of the port until its machine's QEMU listens on it; the event \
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
    use std::time::{Duration, Instant, SystemTime};

    use atomos_syscall::fs::inotify::WatchFlags;
    use atomos_test_world::clock;

    use super::{listened, world};

    #[test]
    fn the_world_s_time_is_the_host_s_less_how_far_the_machine_is_behind() {
        let host = SystemTime::UNIX_EPOCH + Duration::from_hours(500_000);
        // Ahead of the host's by 841 s, as a machine that idled is.
        assert_eq!(world(host, Some(-841_385)), Ok(1_800_000_841_385_000_000));
        assert_eq!(world(host, Some(1_000)), Ok(1_799_999_999_000_000_000));
        assert_eq!(world(host, Some(0)), Ok(1_800_000_000_000_000_000));
        assert!(
            world(host, None).is_err_and(|why| why.starts_with("QEMU keeps no account of how far")),
            "a machine on the host's clock has no account to read"
        );
        assert_eq!(
            world(SystemTime::UNIX_EPOCH - Duration::from_secs(1), Some(0)),
            Err("the host's clock is before 1970".to_owned())
        );
        assert_eq!(
            world(SystemTime::UNIX_EPOCH, Some(1)),
            Err("the machine's clock, 1000000 ns behind the host's, is before 1970".to_owned())
        );
    }

    #[test]
    fn the_port_is_connected_to_once_its_qemu_listens() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let socket = directory.path().join("prober.clock.sock");
        let listener = UnixListener::bind(&socket).expect("bound");
        let opened = atomos_qemu::directory::Directory::open(directory.path()).expect("opened");
        assert!(listened(&opened, &socket, Instant::now(), &mut || false).is_ok());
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
        assert!(listened(&opened, &later, until, &mut || false).is_ok());
        drop(listening.join().expect("the listener"));
        // A port nobody listens on is given up on when its time is up.
        drop(listener);
        std::fs::remove_file(&socket).expect("removed");
        assert!(listened(&opened, &socket, Instant::now(), &mut || false).is_err());
        assert!(
            listened(
                &opened,
                std::path::Path::new("/elsewhere/clock.sock"),
                Instant::now(),
                &mut || false
            )
            .is_err()
        );
        // And at once where its QEMU ended, whatever time is left.
        let ended = listened(&opened, &socket, until, &mut || true).expect_err("ended");
        let ended = atomos_error::said(&ended);
        assert!(
            ended.starts_with("its QEMU ended before it listened: "),
            "{ended}"
        );
    }

    #[test]
    fn the_world_keeps_the_host_s_time_until_the_machine_runs_and_its_own_after() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let port = directory.path().join("prober.clock.sock");
        let listener = UnixListener::bind(&port).expect("bound");
        let monitor = directory.path().join("image.qmp.sock");
        super::answering(directory.path(), port, monitor.clone()).expect("answering on the port");
        let (stream, _) = listener.accept().expect("connected");
        let mut writer = stream.try_clone().expect("cloned");
        let mut reader = BufReader::new(stream);
        let mut number = 0;
        let mut ask = || {
            number += 1;
            writer
                .write_all(clock::question(number).as_bytes())
                .expect("asked");
            let mut line = String::new();
            reader.read_line(&mut line).expect("answered");
            let answer = clock::read(&line).expect("an answer");
            assert_eq!(answer.number, number);
            answer.time.map_err(|why| why.0)
        };
        let host = || {
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .expect("after 1970")
                .as_nanos()
        };
        // Nothing answers at the machine's hypervisor: the host's time.
        let before = host();
        let unstarted = ask().expect("a time");
        assert!(before <= unstarted && unstarted <= host(), "{unstarted}");
        // Its hypervisor, played: 5 s ahead of the host's clock, then
        // refusing, as QEMU on KVM does. Each answer is a connection of its
        // own, and the only one.
        let hypervisor = UnixListener::bind(&monitor).expect("bound");
        let qemu = std::thread::spawn(move || {
            for answer in [
                r#"{"return": {"human-readable-text": "Host - Guest clock  -5000 ms\n"}}"#,
                r#"{"error": {"class": "GenericError"}}"#,
            ] {
                let (stream, _) = hypervisor.accept().expect("connected");
                let mut writer = stream.try_clone().expect("cloned");
                let mut reader = BufReader::new(stream);
                writer
                    .write_all(b"{\"QMP\": {\"version\": {}}}\n")
                    .expect("greeted");
                for said in ["{\"return\": {}}", answer] {
                    let mut line = String::new();
                    reader.read_line(&mut line).expect("heard");
                    writer
                        .write_all(format!("{said}\n").as_bytes())
                        .expect("said");
                }
            }
        });
        let before = host();
        let ahead = ask().expect("a time");
        let five = 5_000_000_000;
        assert!(
            before + five <= ahead && ahead <= host() + five,
            "{ahead} is not five seconds ahead of {before}"
        );
        let why = ask().expect_err("refused");
        assert!(
            why.starts_with("QMP refused {\"execute\":\"x-query-jit\"}"),
            "{why}"
        );
        qemu.join().expect("the hypervisor's side");
        // Its hypervisor gone, as the machine ended: why, answered, and never
        // the host's time again.
        std::fs::remove_file(&monitor).expect("gone");
        let why = ask().expect_err("ended");
        assert!(
            why.starts_with(&format!(
                "the machine's hypervisor at {} no longer answers: ",
                monitor.display()
            )),
            "{why}"
        );
        // A hypervisor's socket outside the run's directory: why, answered.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let port = directory.path().join("prober.clock.sock");
        let listener = UnixListener::bind(&port).expect("bound");
        super::answering(directory.path(), port, "/elsewhere/image.qmp.sock".into())
            .expect("answering on the port");
        let (stream, _) = listener.accept().expect("connected");
        (&stream)
            .write_all(clock::question(1).as_bytes())
            .expect("asked");
        let mut answer = String::new();
        BufReader::new(stream)
            .read_line(&mut answer)
            .expect("answered");
        assert!(
            answer.starts_with("1 !the socket /elsewhere/image.qmp.sock"),
            "{answer}"
        );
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
    fn a_port_that_says_what_is_no_text_is_given_up_on_and_why_written_beside_it() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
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
            WatchFlags::CLOSE_WRITE,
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

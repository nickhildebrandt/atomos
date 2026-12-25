// SPDX-License-Identifier: Apache-2.0

//! A candidate port free for its server while other threads of the test
//! process start programs (`atomos_testkit::listening::candidate`), in a
//! user and network namespace of the test's own: there no other program
//! binds a port, so a server's bind that fails there failed for a socket of
//! this process's -- the defect -- and never for one a program of the
//! machine or another test holds, which a candidate may meet on a shared
//! host and is no finding.
//!
//! The flake of QA's stage 2 on atomos-build (2026-12-18), made to happen:
//! a candidate found free by a socket bound to port 0 and closed was still
//! bound where another thread started a program in between -- the fork's
//! copy of the socket, until the program executed (CONTRIBUTING.md §5d rule
//! 36) -- and the server's bind failed, five candidates in a row. Drawn that
//! way, a hundred of the two thousand candidates here fail; drawn as they
//! are, none.
//!
//! Each server binds with `SO_REUSEADDR` and does not listen: the threads
//! here copy its socket too, and a copy of a listener, or of a datagram
//! socket without the option, would keep its port from a later candidate
//! that drew the same number -- a socket of this process's again, but the
//! test's, not the candidate's. Two such sockets the kernel lets share a
//! port; a candidate's listener found free, or its datagram socket, it did
//! not.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use atomos_syscall::net::{AddressFamily, SocketType, sockopt};
use atomos_testkit::listening::candidate;
use atomos_testkit::timeout::Timeout;

/// Set where the test runs inside its namespace.
const INSIDE: &str = "ATOMOS_TESTKIT_CANDIDATES_INSIDE";

/// The test's name, which it runs itself by inside the namespace.
const NAME: &str = "a_candidate_is_free_for_its_server_while_other_threads_start_programs";

/// How many candidates are drawn.
const ROUNDS: usize = 2000;

#[test]
fn a_candidate_is_free_for_its_server_while_other_threads_start_programs() {
    if std::env::var_os(INSIDE).is_some() {
        inside();
        return;
    }
    let out = atomos_testkit::run::command("timeout")
        .arg(Timeout::Start.duration().as_secs().to_string())
        .args(["unshare", "--map-root-user", "--net"])
        .arg(std::env::current_exe().expect("the test's own binary"))
        .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
        .env(INSIDE, "1")
        .output()
        .expect("timeout and unshare are installed");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{said}");
    assert!(said.contains("1 passed"), "{said}");
}

/// What runs inside the namespace: the loopback up, four threads starting
/// programs, and candidates drawn beside them -- each bound at once by a
/// server of either transport -- until the rounds are done and the threads
/// have started programs throughout.
fn inside() {
    let up = atomos_testkit::run::command("ip")
        .args(["link", "set", "lo", "up"])
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .output()
        .expect("ip is installed");
    assert!(
        up.status.success(),
        "{}",
        String::from_utf8_lossy(&up.stderr)
    );
    let stop = Arc::new(AtomicBool::new(false));
    let started = Arc::new(AtomicU64::new(0));
    let starters: Vec<_> = (0..4)
        .map(|_| {
            let (stop, started) = (Arc::clone(&stop), Arc::clone(&started));
            std::thread::spawn(move || {
                // Ordering: Relaxed -- a stop flag that is only polled; on seeing it the
                // thread ends and reads nothing the test wrote before setting it.
                while !stop.load(Ordering::Relaxed) {
                    let _ = atomos_testkit::run::command("true").status();
                    // Ordering: Relaxed -- a statistic whose own value is all that is
                    // read; no other data is published through it.
                    started.fetch_add(1, Ordering::Relaxed);
                }
            })
        })
        .collect();
    let until = std::time::Instant::now() + Timeout::Answer.duration();
    // Ordering: Relaxed -- a statistic whose own value is all that is read; no other
    // data is published through it.
    while started.load(Ordering::Relaxed) == 0 {
        assert!(std::time::Instant::now() < until, "no program started");
        std::thread::yield_now();
    }
    // Ordering: Relaxed -- a statistic whose own value is all that is read; no other
    // data is published through it.
    let before = started.load(Ordering::Relaxed);
    let mut failed = Vec::new();
    let mut rounds = 0;
    // Ordering: Relaxed -- a statistic whose own value is all that is read; no other
    // data is published through it.
    while rounds < ROUNDS || started.load(Ordering::Relaxed) < before + 16 {
        // Ordering: Relaxed -- the statistic's own value, said; nothing else is read.
        assert!(
            std::time::Instant::now() < until,
            "{rounds} rounds, {} programs started",
            started.load(Ordering::Relaxed) - before
        );
        let port = candidate();
        for (transport, kind) in [("Tcp", SocketType::STREAM), ("Udp", SocketType::DGRAM)] {
            if let Err(error) = served(kind, port) {
                failed.push(format!(
                    "{transport} {port}: {}",
                    atomos_error::said(&error)
                ));
            }
        }
        rounds += 1;
    }
    // Ordering: Relaxed -- the stop flag publishes no data; the joins below synchronise.
    stop.store(true, Ordering::Relaxed);
    for starter in starters {
        starter.join().expect("a starting thread");
    }
    assert!(
        failed.is_empty(),
        "{} of {rounds} candidates' servers could not bind, where nothing but this process \
         binds: {failed:?}",
        failed.len()
    );
}

/// A server's socket of `kind` bound to `port` of the loopback with
/// `SO_REUSEADDR`, and closed (the module's words).
fn served(kind: SocketType, port: u16) -> std::io::Result<()> {
    let server = atomos_syscall::net::socket(AddressFamily::INET, kind, None)?;
    sockopt::set_socket_reuseaddr(&server, true)?;
    atomos_syscall::net::bind(&server, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))?;
    Ok(())
}

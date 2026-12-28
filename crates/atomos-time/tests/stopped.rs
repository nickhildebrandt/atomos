// SPDX-License-Identifier: Apache-2.0

//! `atomos-time synchronise` stops on systemd's word, `SIGTERM`, sent to
//! the process while a round waits: read from the signalfd the round waits
//! on, it ends the wait at once, whenever it comes -- not after the round's
//! timeout, past systemd's `TimeoutStopSec=`, where the time would not be
//! saved as the process stops (decision 0207).
//!
//! Its `main` blocks the signal before any thread is started, as the
//! program does: a signal sent to the process reaches no thread that does
//! not block it, and so ends no test by its default action.

use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_cryptography::tls::{NtsClient, Server};
use atomos_journal::notify::Systemd;
use atomos_syscall_process::process::{Signal, kill_process};
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::timeout::Timeout;
use atomos_time::configuration::Configuration;
use atomos_time::hypervisor::Device;
use atomos_time::program::Context;
use atomos_time::synchronise::{routes, stop_signal, synchronise};

fn main() -> ExitCode {
    // Before the harness starts a thread: every one it starts blocks it.
    stop_signal().expect("SIGTERM blocked, and its signalfd made");
    let tests = vec![Trial::test(
        "a_sigterm_ends_the_round_s_long_wait_at_once",
        a_sigterm_ends_the_round_s_long_wait_at_once,
    )];
    atomos_test_harness::main(Threads::Asked, |_| tests)
}

/// Verifies: REQ-TIME-197, REQ-TIME-42. Technique: scenario. Oracle: observation.
fn a_sigterm_ends_the_round_s_long_wait_at_once() -> Result<(), Failed> {
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR"))?;
    let place = |name: &str| directory.path().join(name);
    let context = Context {
        configuration: place("time.yaml"),
        status: place("status"),
        socket: place("steer"),
        resolvers: place("resolv.conf"),
        suffixes: std::path::PathBuf::from(atomos_publicsuffix::DEBIAN),
        key_exchange: 1,
        saved: place("clock"),
    };
    // No server to ask and no hypervisor to read: each round waits the
    // longest there is, 1024 s.
    let configuration = Configuration {
        servers: Vec::new(),
        hypervisor: None,
        epoch: 0,
        names_over_tls: None,
    };
    std::fs::write(&context.configuration, configuration.written())?;
    let server = Server::self_certified("localhost")?;
    let client = NtsClient::trusting_only(
        server.certificate().as_bytes(),
        atomos_cryptography::tls::revocation::Authority::Project,
        Checked::Not(Unchecked::TestAuthority),
    )?;
    let started = Instant::now();
    let sender = std::thread::spawn(|| {
        #[expect(
            clippy::disallowed_methods,
            reason = "the subject is a while: the stop said half a second into the run, while the program waits for its sources"
        )]
        std::thread::sleep(Duration::from_millis(500));
        atomos_syscall::process::getpid().and_then(|pid| kill_process(pid, Signal::TERM))
    });
    let mut journal = atomos_journal::Recording::default();
    let code = synchronise(
        &context,
        (Ok(client), None, stop_signal(), routes::announcements()),
        &mut Device::at(
            Path::new("/nonexistent/ptp_kvm"),
            Path::new("/nonexistent/ptp"),
        ),
        (&mut journal, &mut Systemd::default()),
    );
    let waited = started.elapsed();
    sender.join().map_err(|_| "the sender panicked")??;
    let said = format!("{journal:?}");
    if code != ExitCode::SUCCESS {
        return Err(format!("it ended with {code:?}: {said}").into());
    }
    // Sent after half a second, and the round ended by it: well within
    // the bound an answer is waited for, where the round's own wait is
    // seventeen minutes.
    if waited < Duration::from_millis(500) || waited >= Timeout::Answer.duration() {
        return Err(format!("it stopped after {waited:?}: {said}").into());
    }
    // The round ran and wrote its record before it stopped.
    if !context.status.exists() {
        return Err(format!("no record written: {said}").into());
    }
    Ok(())
}

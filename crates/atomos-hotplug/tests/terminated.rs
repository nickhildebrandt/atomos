// SPDX-License-Identifier: Apache-2.0

//! `SIGTERM` read from a descriptor (decision 0310, "The unit"; CONTRIBUTING
//! §12b): the stop systemd sends the service, which as the first process of
//! a PID namespace of its own it is given only because it reads it.
//!
//! A test program of its own (`harness = false`, decision 0104): a signal
//! sent to the process reaches a thread that does not block it, and the
//! harness's threads would be ended by it. Here the first thread blocks it
//! before any other is made, and every thread inherits the mask.

use atomos_hotplug::program::{self, Stop, Terminated};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_test_harness::{Failed, Threads, Trial};

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit"). Technique: state-transition -- what a
/// run waits on made as its unit makes it, nothing asked, `SIGTERM` sent to the process, read
/// once. Oracle: signalfd(2): a blocked signal is pending until read, and read once; netlink(7):
/// the kernel's announcements are listened to beside it.
fn a_stop_is_read_once_it_is_sent_and_only_then() -> Result<(), String> {
    let stop =
        program::stopped().map_err(|error| format!("stopped: {}", atomos_error::said(&error)))?;
    let announcements = program::announced()
        .map_err(|error| format!("announced: {}", atomos_error::said(&error)))?;
    announcements
        .drained()
        .map_err(|error| format!("drained: {}", atomos_error::said(&error)))?;
    if stop.asked() {
        return Err("a stop was read before one was sent".to_owned());
    }
    let own = Pid::from_raw(i32::try_from(std::process::id()).map_err(|_| "an ID")?)
        .ok_or("the process's ID")?;
    kill_process(own, Signal::TERM)
        .map_err(|error| format!("sent: {}", atomos_error::said(&error)))?;
    let mut watched = [PollFd::new(&stop, PollFlags::IN)];
    let patience = Timespec {
        tv_sec: 10,
        tv_nsec: 0,
    };
    let ready = poll(&mut watched, Some(&patience))
        .map_err(|error| format!("waited: {}", atomos_error::said(&error)))?;
    if ready != 1 {
        return Err("the stop was not readable".to_owned());
    }
    if !stop.asked() {
        return Err("the stop sent was not read".to_owned());
    }
    if stop.asked() {
        return Err("one stop was read twice".to_owned());
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    // Blocked before libtest's threads are made, so that each inherits it
    // and the signal waits for the descriptor the test reads.
    let _blocked = Terminated::blocked().expect("SIGTERM blocked");
    atomos_test_harness::main(Threads::Asked, |_| {
        vec![Trial::test(
            "a_stop_is_read_once_it_is_sent_and_only_then",
            || a_stop_is_read_once_it_is_sent_and_only_then().map_err(Failed::from),
        )]
    })
}

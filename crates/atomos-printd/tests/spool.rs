// SPDX-License-Identifier: Apache-2.0

//! The print service where a document cannot be written to its spool
//! (CONTRIBUTING §6, roadmap M12.72): the job refused as the service's
//! failure, nothing kept, and the failure said. Alone in its program: the
//! limit of a file's size it sets is the whole process's.
//!
//! Each test names the requirement it verifies, its technique and its
//! oracle.

mod common;

use atomos_ipp_simulator::{self as simulator, Device, Faults};
use atomos_journal::Priority;
use atomos_journal::message::printd::PRINT_REQUEST_FAILED;
use atomos_syscall::signal::{Masking, SignalSet};
use atomos_syscall_process::limit::{Resource, Rlimit};
use atomos_syscall_process::process::Signal;

use common::{PAGE, QUICK, Served, alice, print_job, status_message};

/// Verifies: §6 and M12.72 (a document the spool cannot take -- a write
/// past what a file may hold -- is refused as the service's failure, kept
/// nowhere, and said with what the kernel said). Technique: fault
/// injection -- `RLIMIT_FSIZE` below the document's length, `SIGXFSZ`
/// blocked so that the write fails with `EFBIG`. Oracle: RFC 8011's
/// server-error-internal-error, the spool, and the line said.
#[test]
fn a_document_the_spool_cannot_take_is_refused_and_said() {
    // Blocked here, and so in every thread started from here: the
    // service's connection thread among them.
    atomos_syscall::signal::pthread_sigmask(
        Masking::Block,
        SignalSet::empty().with(Signal::XFSZ).expect("a set"),
    )
    .expect("blocked");
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost")
        .expect("a printer");
    let served = Served::office(&simulated, QUICK);
    let inherited = atomos_syscall_process::limit::getrlimit(Resource::FileSize).expect("ours");
    // PDF's header fits; the rest of the page does not.
    atomos_syscall_process::limit::setrlimit(
        Resource::FileSize,
        Rlimit {
            current: Some(8),
            maximum: inherited.maximum,
        },
    )
    .expect("limited");
    let answer = served.ask(&alice(), &print_job("office", PAGE));
    atomos_syscall_process::limit::setrlimit(Resource::FileSize, inherited).expect("restored");
    assert_eq!(
        (answer.code, status_message(&answer)),
        (0x0500, "a document could not be kept for job 1".to_owned())
    );
    assert_eq!(served.service.jobs(), []);
    assert_eq!(
        std::fs::read_dir(served.directory.path().join("jobs"))
            .expect("the spool")
            .count(),
        0
    );
    // Said as an error: what the caller was told, and what the kernel said.
    let said = served.said();
    assert_eq!(said.said(), ["print-request-failed"], "{said:?}");
    let failed = &said.of(&PRINT_REQUEST_FAILED)[0];
    assert_eq!(failed.priority, Priority::Error);
    assert_eq!(
        failed.text,
        format!(
            "{}: {}",
            status_message(&answer),
            std::io::Error::from_raw_os_error(27)
        )
    );
}

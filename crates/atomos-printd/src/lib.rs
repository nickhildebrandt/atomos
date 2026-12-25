// SPDX-License-Identifier: Apache-2.0

//! The atomos print service (decision 0249): an IPP printer to the
//! programs of the machine on one local socket, and an IPP client over
//! IPPS alone to the printers of the device directory. The program is
//! `src/main.rs`; this library holds what its tests and the fuzz target
//! `read_print_request` must link.
//!
//! - [`http`]: HTTP/1.1 as IPP rides it on the socket, a request's head
//!   and body read within bounds, an answer written.
//! - [`directory`]: the printers the device directory hands the machine,
//!   each by its UUID and the key confirmed for it, and the print rights.
//! - [`printers`]: how each printer stands now -- found by DNS-SD on the
//!   local network, asked over IPPS what it is and takes.
//! - [`jobs`]: a job and the one state machine it moves through.
//! - [`service`]: each IPP operation answered for the caller the kernel
//!   named, each job judged before it is queued.
//! - [`sending`]: a printer's worker, which sends its jobs, waits out a
//!   busy or stopped printer, and follows each job until it is over.
//! - [`outcome`]: the line the journal records a job's outcome with.
//! - [`serving`]: systemd's socket, a thread for each connection, and the
//!   process's end once nobody asks and no job is left.
//!
//! What the service does not do yet, by the roadmap's rows: render pages
//! for a printer that takes no PDF (M12.74), reach a printer of TLS 1.2
//! (M12.73), and serve other machines over IPPS as the organisation's
//! print service (M12.72's server role).

#![forbid(unsafe_code)]

pub mod directory;
pub mod http;
pub mod jobs;
pub mod outcome;
pub mod printers;
pub mod sending;
pub mod service;
pub mod serving;

/// A journal a unit test hands the service and reads afterwards: one
/// [`atomos_journal::Recording`], shared with the service's threads.
#[cfg(test)]
#[derive(Debug, Clone, Default)]
pub(crate) struct Shared(std::sync::Arc<std::sync::Mutex<atomos_journal::Recording>>);

#[cfg(test)]
impl Shared {
    /// What was said until now.
    pub(crate) fn recording(&self) -> atomos_journal::Recording {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[cfg(test)]
impl atomos_journal::Journal for Shared {
    fn record(&mut self, entry: &atomos_journal::entry::Entry<'_>) {
        let mut recording = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        atomos_journal::Journal::record(&mut *recording, entry);
    }
}

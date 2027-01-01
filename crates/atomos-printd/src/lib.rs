// SPDX-License-Identifier: Apache-2.0

//! The atomos print service (decision 0249): an IPP printer to the
//! programs of the machine on one local socket, and an IPP client over
//! IPPS alone to the printers the configuration names. The program is
//! `src/main.rs`; this library holds what its tests and the fuzz target
//! `read_print_request` must link.
//!
//! - [`http`]: HTTP/1.1 as IPP rides it on the socket, a request's head
//!   and body read within bounds, an answer written.
//! - [`directory`]: the printers handed to the machine,
//!   each by its name, how it is reached -- its `ipps` URI -- and the key
//!   confirmed for it, and the print rights. Printers are not searched
//!   for: a printer is fixed infrastructure the configuration names.
//! - [`printers`]: how each printer stands now -- reached at an address of
//!   the local networks its URI names or its name resolves to, never this
//!   machine's own, and asked over IPPS what it is and takes.
//! - [`jobs`]: a job and the one state machine it moves through.
//! - [`doubt`]: what a printer's word of a job whose answer was lost says
//!   of whether it printed: followed, sent again, or held for its owner.
//! - [`service`]: each IPP operation answered for the caller the kernel
//!   named, each job judged before it is queued.
//! - [`sending`]: a printer's worker, which sends its jobs, waits out a
//!   busy or stopped printer, and follows each job until it is over.
//! - [`outcome`]: the line the journal records a job's outcome with.
//! - [`journal`]: the messages more than one place of the service says,
//!   each by one function.
//! - [`serving`]: systemd's socket, a thread for each connection, and the
//!   process's end once nobody asks and no job is left.
//! - [`command_line`]: its command line's tree, by which `main` reads its
//!   words.
//!
//! What the service does not do yet, by the roadmap's rows: render pages
//! for a printer that takes no PDF (M12.74), reach a printer of TLS 1.2
//! (M12.73), and serve other machines over IPPS as the organisation's
//! print service (M12.72's server role).

#![forbid(unsafe_code)]

pub mod command_line;
pub mod directory;
pub mod doubt;
pub mod http;
pub mod jobs;
pub mod journal;
pub mod outcome;
pub mod printers;
pub mod sending;
pub mod service;
pub mod serving;

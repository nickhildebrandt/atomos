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

use atomos_journal::Priority;

/// `text` said on `journal` at `priority`, as one line: a control
/// character of it -- a line break a printer's name carried among them --
/// said as a space (§5d rule 27), from the line that calls it (decision
/// 0256).
#[track_caller]
pub fn say(
    journal: &mut dyn atomos_journal::Journal,
    priority: Priority,
    text: impl std::fmt::Display,
) {
    let text: String = text
        .to_string()
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    journal.record(&atomos_journal::entry::Entry::new(
        priority,
        &format!("atomos-printd: {text}"),
    ));
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;

    use super::say;

    /// Verifies: §5d rule 27 (a line said stays one line, whatever a
    /// printer or a caller put into it). Technique: error guessing -- a
    /// line break, a tab and an escape. Oracle: the one line.
    #[test]
    fn a_line_said_stays_one_line_whatever_was_put_into_it() {
        let mut journal = Vec::new();
        say(
            &mut journal,
            Priority::Warning,
            "a printer named \"evil\nline\" with a\ttab and \u{1b}[2J",
        );
        assert_eq!(
            String::from_utf8(journal).expect("text"),
            "<4>atomos-printd: a printer named \"evil line\" with a tab and  [2J\n"
        );
    }
}

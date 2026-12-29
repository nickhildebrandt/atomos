// SPDX-License-Identifier: Apache-2.0

//! A machine's port that QEMU appends to a file of its workspace, and the
//! machine's own part of that file: the one way the harness gives a machine
//! such a port and reads what the machine wrote there. Two streams travel
//! so, each on a port of its own and each read by its own reader: the
//! journal ([`JOURNAL_PORT`], into [`JOURNAL`]), which `crate::stops`
//! judges a stop by, and the daemon's transcript ([`TRANSCRIPT_PORT`],
//! into [`TRANSCRIPT`]), which every judge of the daemon's lines reads
//! (docs/boot/testd.md, "Its journal, as it is written" and "Its
//! transcript"). Neither is a console: the machine alone writes each, and
//! the kernel never prints into either.
//!
//! Every machine of a workspace appends to the same file, one after the
//! other and every start of each: a machine reads its own part from where
//! the file ended as it started.

use std::path::PathBuf;

use atomos_qemu::machine::{self, End, JOURNAL_PORT, TRANSCRIPT_PORT};

use super::{JOURNAL, TRANSCRIPT};

/// Every port the harness gives a machine, beside its console, that QEMU
/// appends to a file of its workspace ([`super::journalled`]): each port's
/// name and its file's.
pub(super) const APPENDED: [(&str, &str); 2] =
    [(JOURNAL_PORT, JOURNAL), (TRANSCRIPT_PORT, TRANSCRIPT)];

/// What QEMU appends of one port of a machine's: the file its end is, and
/// the file's length as the machine started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Appended {
    /// The file, where the port's end is one: none where a test named the
    /// port to a socket of its own, or the machine has no such port.
    pub(super) file: Option<PathBuf>,
    /// Its length as the machine started, in bytes: where its own part
    /// begins.
    pub(super) from: u64,
}

impl Appended {
    /// The port `name` of `described`, read from where its file ends now:
    /// what a machine that starts now appends.
    pub(super) fn port(described: &machine::Machine, name: &str) -> Self {
        Self::from_now(described.port(name).and_then(|port| match &port.end {
            End::File(file) => Some(file.clone()),
            End::Socket(_) => None,
        }))
    }

    /// The file `file`, read from where it ends now.
    pub(super) fn from_now(file: Option<PathBuf>) -> Self {
        let from = file
            .as_ref()
            .and_then(|file| std::fs::metadata(file).ok())
            .map_or(0, |held| held.len());
        Self { file, from }
    }

    /// Everything the file holds up to now: every machine's of its
    /// workspace, every start of each. Empty where there is no file, or
    /// nothing was written yet.
    #[must_use]
    pub(super) fn whole(&self) -> Vec<u8> {
        self.file
            .as_ref()
            .and_then(|file| std::fs::read(file).ok())
            .unwrap_or_default()
    }

    /// The machine's own part of it up to now: what was appended since it
    /// started, every start of its own.
    #[must_use]
    pub(super) fn own(&self) -> Vec<u8> {
        let mut own = self.whole();
        let from = usize::try_from(self.from).map_or(own.len(), |from| from.min(own.len()));
        own.drain(..from);
        own
    }

    /// Where it is read from, in a judge's words: its file, or that it has
    /// none.
    #[must_use]
    pub(super) fn named(&self) -> String {
        self.file
            .as_deref()
            .map_or_else(|| "no file".to_owned(), |file| file.display().to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_qemu::machine::{self, End, JOURNAL_PORT, Port, TRANSCRIPT_PORT};

    use super::Appended;
    use crate::qemu::{asked, described, journalled};

    #[test]
    fn each_appended_port_ends_in_its_own_file_unless_a_test_named_it() {
        // Technique: equivalence classes of the port's end: none described
        // (a file of the workspace's), a socket a test named (kept, and no
        // file read), no such port at all (none read). Oracle: the ports
        // the machine is described with.
        let at = Path::new("/run/test");
        let named = machine::Machine {
            ports: vec![
                asked(at),
                Port {
                    name: JOURNAL_PORT.to_owned(),
                    end: End::Socket(at.join("journal.sock")),
                },
            ],
            ..described(at)
        };
        let ported = journalled(&named, at);
        assert_eq!(
            ported.port(TRANSCRIPT_PORT).map(|port| &port.end),
            Some(&End::File(at.join("transcript")))
        );
        assert_eq!(
            ported.port(JOURNAL_PORT).map(|port| &port.end),
            Some(&End::Socket(at.join("journal.sock")))
        );
        assert_eq!(
            Appended::port(&ported, TRANSCRIPT_PORT).file,
            Some(at.join("transcript"))
        );
        assert_eq!(Appended::port(&ported, JOURNAL_PORT).file, None);
        assert_eq!(Appended::port(&named, TRANSCRIPT_PORT).file, None);
    }

    #[test]
    fn a_machine_s_own_part_begins_where_the_workspace_s_file_ended_as_it_started() {
        // Requirement: a machine's own part of a file of its workspace is
        // what QEMU appended after the machines before it, nothing where
        // nothing was appended yet, and the whole file holds both.
        // Technique: state transition (no file, an earlier machine's
        // bytes alone, then this one's after them). Oracle: the file's
        // bytes past the length it had as the machine started.
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        let file = workspace.path().join("journal.export");
        let none = Appended::from_now(Some(file.clone()));
        assert_eq!(
            (none.from, none.whole(), none.own()),
            (0, Vec::new(), Vec::new())
        );
        let before = b"_BOOT_ID=b1\n\n";
        std::fs::write(&file, before).expect("an earlier machine's");
        let appended = Appended::from_now(Some(file.clone()));
        assert_eq!(appended.own(), b"");
        std::fs::write(&file, b"_BOOT_ID=b1\n\n_BOOT_ID=b2\n\n").expect("its own appended");
        assert_eq!(appended.own(), b"_BOOT_ID=b2\n\n");
        assert_eq!(appended.whole().len(), 2 * before.len());
        assert_eq!(appended.named(), file.display().to_string());
        let nowhere = Appended::from_now(None);
        assert_eq!((nowhere.whole(), nowhere.own()), (Vec::new(), Vec::new()));
        assert_eq!(nowhere.named(), "no file");
        // A file cut shorter than where the machine began: nothing of its.
        std::fs::write(&file, b"_B").expect("cut");
        assert_eq!(appended.own(), b"");
    }
}

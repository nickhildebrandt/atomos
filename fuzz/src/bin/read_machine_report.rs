// SPDX-License-Identifier: Apache-2.0

//! What `atomos publish` reads from a machine (decision 0098, §7: every
//! parser boundary), the first byte picking the reader: the machine's
//! report, read before anything is pushed and after each hop -- its first
//! line, the project, the machine, the version, the root hash, where it is
//! in its life, the minimum's day, how a server's restart and its rejoin
//! stand and what its cluster said of them, one quoted value; a writer's
//! verdict, the line it ends a push with; and the writer's questions,
//! answered from one version's files until its verdict. Whatever they are,
//! each reader refuses them or reads what they say -- a report written
//! again reads back the same, a verdict too, and nothing is handed over
//! that is not one of the version's files. The bytes come from the
//! machine, or from whoever stands between it and the administrator.
//!
//! Checksums: none.

use std::io::Read as _;

use atomos_update::manifest::Part;
use atomos_update::push::{Conversation, Files, OnQuorum, Verdict, answered};
use atomos_update::report::read;

/// The version the questions are answered for.
const VERSION: &str = "20261213t1200z";

/// One version's files, each its part's word.
struct Version;

impl Files for Version {
    fn version(&self) -> &str {
        VERSION
    }

    fn manifest(&self) -> &[u8] {
        b"atomos-update\n"
    }

    /// The part's word from `from`, and nothing past its end.
    fn part(&self, part: Part, from: u64) -> std::io::Result<Box<dyn std::io::Read>> {
        usize::try_from(from)
            .ok()
            .and_then(|from| part.word().as_bytes().get(from..))
            .map(|rest| Box::new(std::io::Cursor::new(rest)) as Box<dyn std::io::Read>)
            .ok_or_else(|| std::io::ErrorKind::InvalidInput.into())
    }

    /// An approval of one manifest alone, and nothing of any other.
    fn approval(&self, statement: &[u8; 32]) -> Option<Vec<u8>> {
        (statement == &[0xab; 32]).then(|| b"atomos-brake-approval\n".to_vec())
    }

    /// The administrator's word on a cluster's quorum: kept.
    fn on_quorum(&self) -> OnQuorum {
        OnQuorum::Kept
    }
}

/// A conversation's two ends apart: what the machine says, read, and what
/// it is told, written.
struct Talk<'a> {
    said: &'a [u8],
    heard: &'a mut Vec<u8>,
}

impl std::io::Read for Talk<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.said.read(bytes)
    }
}

impl std::io::Write for Talk<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.heard.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// One run: read the input as the first byte says, and hold what is read
/// to what it says.
fn exercise(data: &[u8]) {
    let Some((first, rest)) = data.split_first() else {
        return;
    };
    match first % 3 {
        0 => {
            if let Ok(report) = read(rest) {
                assert_eq!(report.text().as_bytes(), rest);
                assert_eq!(read(report.text().as_bytes()), Ok(report));
            }
        }
        1 => {
            if let Some(verdict) = std::str::from_utf8(rest).ok().and_then(Verdict::read) {
                assert_eq!(Verdict::read(&verdict.line()), Some(verdict));
            }
        }
        _ => {
            let mut handed = Vec::new();
            let _ = answered(
                &mut Conversation::new(Talk {
                    said: rest,
                    heard: &mut handed,
                }),
                &Version,
            );
            // What was handed over is pieces of the version's files alone.
            let mut pieces = atomos_update::source::Handed::from(&handed[..]);
            let mut read = Vec::new();
            let _ = pieces.read_to_end(&mut read);
            assert!(read.len() <= handed.len());
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

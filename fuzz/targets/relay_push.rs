// SPDX-License-Identifier: Apache-2.0

//! What the receiver carries between the free slot's writer and an
//! administrator's connection it admitted (decision 0098, §7: every parser
//! boundary): the writer's lines, each a question or its verdict, read to
//! their bound and handed on as they came; and the files the administrator
//! hands over, piece by piece, handed on to the writer as they come. The
//! input's first two bytes say how much of the rest the writer says; the
//! administrator says the rest. Whatever they say, the administrator is
//! told nothing the writer did not say, in its order, ending on the verdict
//! where there is one; and the writer is handed no more than the
//! administrator handed over.
//!
//! Checksums: none.

use std::io::Read as _;

use atomos_update::push::relayed;
use atomos_update::source::Handed;

/// One end of the relay: what it says, read, and what it is told,
/// written.
struct End<'a> {
    said: &'a [u8],
    heard: Vec<u8>,
}

impl std::io::Read for End<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.said.read(bytes)
    }
}

impl std::io::Write for End<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.heard.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// One run: relay what the two ends say, and hold what each was told to
/// what the other said.
fn exercise(data: &[u8]) {
    let Some((length, rest)) = data.split_first_chunk::<2>() else {
        return;
    };
    let (writer_says, administrator_says) =
        rest.split_at(usize::from(u16::from_be_bytes(*length)).min(rest.len()));
    let mut writer = End {
        said: writer_says,
        heard: Vec::new(),
    };
    let mut administrator = End {
        said: administrator_says,
        heard: Vec::new(),
    };
    let verdict = relayed(&mut writer, &mut administrator);
    // The administrator is told what the writer said, as it said it.
    let told = &administrator.heard;
    assert!(writer_says.starts_with(told));
    if let Ok(verdict) = verdict {
        assert!(told.ends_with(verdict.line().as_bytes()));
    }
    // The writer is handed pieces of what the administrator handed over,
    // and no more of it.
    let mut handed = Vec::new();
    let _ = Handed::from(&writer.heard[..]).read_to_end(&mut handed);
    assert!(handed.len() <= administrator_says.len());
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("relay_push: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

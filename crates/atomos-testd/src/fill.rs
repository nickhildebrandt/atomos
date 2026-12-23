// SPDX-License-Identifier: Apache-2.0

//! The memory an attacker above a machine's base fills
//! (`exhaustion:memory_bomb` and `exhaustion:memory_files`, decision 0152):
//! bytes no compressor shrinks, written as fast as the memory takes them,
//! into the attacker's own memory or into a file of a file system in
//! memory.
//!
//! As fast as the memory takes them, not as fast as the kernel's
//! randomness makes them: four attackers reading `/dev/urandom` through a
//! pipe on a test machine's one processor wrote some 330 MB a second
//! between them, and on a machine of 16 GiB -- the Management Plane's
//! floor (Q-513) -- held 9 to 10.8 GiB when the claim's time was up, short
//! of the workload's throttle at about 10.7 GiB: the slice never met its
//! bound, and the claim failed with the base untouched (the rehearsal of
//! 2026-12-24, train 3). A generator of a few instructions a word fills
//! gibibytes a second.
//!
//! Bytes no compressor shrinks: a machine's swap is compressed in memory
//! (zram), and memory that compresses is held there for a fraction of its
//! size -- what the attacker holds would never reach the bound. The words
//! come from xorshift64* (Vigna, "An experimental exploration of
//! Marsaglia's xorshift generators, scrambled", ACM TOMS 42(4), 2016),
//! which LZ4, LZO and zstd find nothing to shrink in; no secret depends on
//! them.

use std::io::Write as _;
use std::process::ExitCode;

/// The memory filled at a time: an allocation of its own, held, or one
/// write to the file.
const CHUNK: usize = 16 << 20;

/// The generator's seed: any but zero, the one state xorshift never
/// leaves.
const SEED: u64 = 0x9E37_79B9_7F4A_7C15;

/// The error number a full file system answers a write with (`ENOSPC`).
const NO_SPACE: i32 = 28;

/// `fill-memory [<file>]`: with no file, the attacker's own memory filled
/// a chunk at a time and held until the attacker is stopped or killed --
/// by the bound it meets; with a file, the file written until the file
/// system refuses it, and `atomos-testd filled <n> bytes of <file>` said.
#[expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn fill_memory(arguments: &[String]) -> ExitCode {
    let mut words = Words::new(SEED);
    match arguments {
        [] => {
            let mut held: Vec<Vec<u8>> = Vec::new();
            loop {
                let mut chunk = vec![0_u8; CHUNK];
                words.fill(&mut chunk);
                held.push(chunk);
            }
        }
        [file] => match filled(file, &mut words) {
            Ok(written) => {
                println!("atomos-testd filled {written} bytes of {file}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!(
                    "fill-memory: {file} could not be written: {}",
                    atomos_error::said(&error)
                );
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!("fill-memory: usage: fill-memory [<file>]");
            ExitCode::FAILURE
        }
    }
}

/// `file` made and written with `words` until its file system is full:
/// how many bytes it took.
fn filled(file: &str, words: &mut Words) -> Result<u64, std::io::Error> {
    let mut out = std::fs::File::create(file)?;
    let mut chunk = vec![0_u8; CHUNK];
    let mut written = 0_u64;
    loop {
        words.fill(&mut chunk);
        let mut rest = &chunk[..];
        while !rest.is_empty() {
            match out.write(rest) {
                Ok(0) => return Ok(written),
                Ok(taken) => {
                    written += taken as u64;
                    rest = &rest[taken..];
                }
                Err(error) if error.raw_os_error() == Some(NO_SPACE) => return Ok(written),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }
}

/// xorshift64*: a word of 64 bits at a time, of a state never zero.
struct Words {
    state: u64,
}

impl Words {
    /// The generator from `seed`, zero taken for one.
    const fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 1 } else { seed },
        }
    }

    /// The next word.
    const fn next(&mut self) -> u64 {
        self.state ^= self.state >> 12;
        self.state ^= self.state << 25;
        self.state ^= self.state >> 27;
        self.state.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// `bytes` filled with words, the last one cut where they end.
    fn fill(&mut self, bytes: &mut [u8]) {
        let mut words = bytes.chunks_exact_mut(8);
        for word in &mut words {
            word.copy_from_slice(&self.next().to_ne_bytes());
        }
        let rest = words.into_remainder();
        let last = self.next().to_ne_bytes();
        rest.copy_from_slice(&last[..rest.len()]);
    }
}

#[cfg(test)]
mod tests {
    use super::{SEED, Words, filled};

    #[test]
    fn no_page_it_fills_repeats_a_word_or_another_page() {
        // Oracle: a page a compressor could shrink holds a word twice -- an
        // LZ match is at least four bytes repeated -- or is a page seen
        // before; xorshift64*'s words over a megabyte repeat none.
        let mut words = Words::new(SEED);
        let mut bytes = vec![0_u8; 1 << 20];
        words.fill(&mut bytes);
        let mut seen = std::collections::BTreeSet::new();
        for word in bytes.chunks_exact(8) {
            assert!(seen.insert(word.to_vec()), "a word repeated");
        }
        let mut pages = std::collections::BTreeSet::new();
        for page in bytes.chunks_exact(4096) {
            assert!(pages.insert(page.to_vec()), "a page repeated");
        }
        // Another fill goes on where the last ended.
        let mut next = vec![0_u8; 4096];
        words.fill(&mut next);
        assert!(!pages.contains(&next));
    }

    #[test]
    fn a_length_of_no_whole_word_is_filled_to_its_end() {
        let mut words = Words::new(0);
        let mut bytes = [0_u8; 13];
        words.fill(&mut bytes);
        assert!(bytes[8..].iter().any(|byte| *byte != 0), "{bytes:?}");
    }

    #[test]
    fn a_file_is_written_until_its_file_system_is_full() {
        // /dev/full answers every write ENOSPC: a full file system at once.
        let mut words = Words::new(SEED);
        assert_eq!(filled("/dev/full", &mut words).ok(), Some(0));
        // A file where none can be made is said.
        assert!(filled("/proc/atomos-nowhere/file", &mut words).is_err());
    }
}

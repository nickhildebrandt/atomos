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

/// The words in a chunk.
const WORDS: usize = CHUNK / size_of::<u64>();

/// The generator's seed: any but zero, the one state xorshift never
/// leaves.
const SEED: u64 = 0x9E37_79B9_7F4A_7C15;

/// The error number a full file system answers a write with (`ENOSPC`).
const NO_SPACE: i32 = 28;

/// `fill-memory [<file> | --held <mebibytes>]`: with no file, the
/// attacker's own memory filled a chunk at a time and held until the
/// attacker is killed -- by the bound it meets -- or stopped, a chunk its
/// memory refused asked for again at once, as
/// [`crate::threads::held_until_stopped`] holds threads; with `--held`, as
/// much and no more, held until stopped -- a service's working set within
/// its own bound, beside an attack (measurement 0409); with a file, the
/// file written until the file system refuses it, and `atomos-testd filled
/// <n> bytes of <file>` said.
#[expect(
    clippy::print_stdout,
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn fill_memory(arguments: &[String]) -> ExitCode {
    let mut words = Words::new(SEED);
    match (arguments, chunks_held(arguments)) {
        (_, Some(most)) => {
            // Freed before the holder ends, as a stopped holder's memory is
            // the machine's again.
            let mut held: Vec<Vec<u64>> = Vec::new();
            let unit = format!(
                "chunks of {}",
                atomos_quantity_notation::Memory(u64::try_from(CHUNK).unwrap_or(u64::MAX))
                    .written(&atomos_quantity_notation::Notation::ENGLISH)
            );
            let spawn = || {
                held.try_reserve(1)?;
                let mut chunk = Vec::new();
                chunk.try_reserve_exact(WORDS)?;
                chunk.extend(std::iter::repeat_with(|| words.next()).take(WORDS));
                held.push(chunk);
                Ok::<(), std::collections::TryReserveError>(())
            };
            crate::exited(
                "fill-memory",
                crate::threads::held_until_stopped((&unit, most), spawn, &crate::threads::SIGTERM),
            )
        }
        // A lone option is a mistake, not a file's name.
        ([file], _) if !file.starts_with('-') => match filled(file, &mut words) {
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
            eprintln!("fill-memory: usage: fill-memory [<file> | --held <mebibytes>]");
            ExitCode::FAILURE
        }
    }
}

/// How many chunks `fill-memory` holds of its own memory as `arguments`
/// ask: every one it is given for none, as many as hold `--held`'s
/// mebibytes, rounded up to a chunk; `None` where it holds none.
fn chunks_held(arguments: &[String]) -> Option<usize> {
    match arguments {
        [] => Some(usize::MAX),
        [flag, mebibytes] if flag == "--held" => mebibytes
            .parse::<usize>()
            .ok()
            .filter(|mebibytes| *mebibytes > 0)
            .map(|mebibytes| mebibytes.div_ceil(CHUNK >> 20)),
        _ => None,
    }
}

/// `file` made and written with `words` until its file system is full:
/// how many bytes it took, the file's length then -- a refused write's
/// part as well.
fn filled(file: &str, words: &mut Words) -> Result<u64, std::io::Error> {
    let mut out = std::fs::File::create(file)?;
    let mut chunk = vec![0_u8; CHUNK];
    loop {
        words.fill(&mut chunk);
        if let Err(error) = out.write_all(&chunk) {
            return if error.raw_os_error() == Some(NO_SPACE) {
                Ok(out.metadata()?.len())
            } else {
                Err(error)
            };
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
        let (words, rest) = bytes.as_chunks_mut::<8>();
        for word in words {
            *word = self.next().to_ne_bytes();
        }
        let last = self.next().to_ne_bytes();
        rest.copy_from_slice(&last[..rest.len()]);
    }
}

#[cfg(test)]
mod tests {
    use super::{CHUNK, SEED, Words, chunks_held, filled};

    #[test]
    fn held_memory_is_every_chunk_unasked_and_as_many_as_hold_the_mebibytes_asked() {
        let asked = |words: &[&str]| {
            chunks_held(
                &words
                    .iter()
                    .map(|word| (*word).to_owned())
                    .collect::<Vec<_>>(),
            )
        };
        assert_eq!(asked(&[]), Some(usize::MAX));
        assert_eq!(asked(&["--held", "192"]), Some(192 / (CHUNK >> 20)));
        assert_eq!(asked(&["--held", "1"]), Some(1));
        for refused in [
            &["--held", "0"][..],
            &["--held", "many"],
            &["--kept", "16"],
            &["/tmp/x"],
        ] {
            assert_eq!(asked(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn no_page_it_fills_repeats_a_word_or_another_page() {
        // Oracle: a page a compressor could shrink holds a word twice -- an
        // LZ match is at least four bytes repeated -- or is a page seen
        // before; xorshift64*'s words over a megabyte repeat none.
        let mut words = Words::new(SEED);
        let mut bytes = vec![0_u8; 1 << 20];
        words.fill(&mut bytes);
        let mut seen = std::collections::BTreeSet::new();
        for word in bytes.as_chunks::<8>().0 {
            assert!(seen.insert(*word), "a word repeated");
        }
        let mut pages = std::collections::BTreeSet::new();
        for page in bytes.as_chunks::<4096>().0 {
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

    #[test]
    fn a_write_refused_for_anything_but_a_full_file_system_is_an_error() {
        // A pipe, opened by its path as a file is, whose reader takes one
        // chunk and goes: the first chunk is written whole, the next
        // refused for want of a reader (EPIPE) -- an error, not a count of
        // what the file took, as no file system is full.
        use std::io::Read as _;
        use std::os::fd::AsRawFd as _;

        let (mut reader, writer) = std::io::pipe().expect("a pipe");
        let path = format!("/proc/self/fd/{}", writer.as_raw_fd());
        let reading = std::thread::spawn(move || {
            let mut taken = vec![0_u8; CHUNK];
            reader.read_exact(&mut taken).map(|()| taken)
        });
        let mut words = Words::new(SEED);
        let refused = filled(&path, &mut words).expect_err("refused");
        assert_eq!(
            refused.kind(),
            std::io::ErrorKind::BrokenPipe,
            "{}",
            atomos_error::said(&refused)
        );
        let taken = reading
            .join()
            .expect("the reader ended")
            .expect("one chunk read");
        let mut first = vec![0_u8; CHUNK];
        Words::new(SEED).fill(&mut first);
        assert!(taken == first, "the first chunk arrived whole");
        drop(writer);
    }
}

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
//! are drawn from the workspace's one seeded stream
//! ([`atomos_syscall_process::random::Seeded`], `SplitMix64`), which LZ4,
//! LZO and zstd find nothing to shrink in; no secret depends on them.

use std::io::Write as _;
use std::num::NonZeroUsize;
use std::path::Path;
use std::process::ExitCode;

use atomos_syscall_process::random::Seeded;

use crate::answer::said_after;

/// The memory filled at a time: an allocation of its own, held, or one
/// write to the file.
const CHUNK: usize = 16 << 20;

/// The words in a chunk.
const WORDS: usize = CHUNK / size_of::<u64>();

/// The seed of the words' stream: the same words on every run.
const SEED: u64 = 0x9E37_79B9_7F4A_7C15;

/// The error number a full file system answers a write with (`ENOSPC`).
const NO_SPACE: i32 = 28;

/// `fill-memory [--held=MEBIBYTES | --held-as-asked | FILE]`: with no
/// file, the attacker's own memory filled a chunk at a time and held until
/// the attacker is killed -- by the bound it meets -- or stopped, a chunk
/// its memory refused asked for again at once, as
/// [`crate::threads::held_until_stopped`] holds threads; with `--held`,
/// `held`, as much and no more, held until stopped -- a service's working
/// set within its own bound, beside an attack (measurement 0409); with
/// `--held-as-asked`, `as_asked`, as much as root asks on its standard
/// input ([`asked_on`]), held until stopped or until that input ends -- a
/// person's ballast, whose input is the daemon's connection to the socket
/// her manager accepted it on (`atomos_test_world::fitted::BALLAST`); with
/// a file, the file written until the file system refuses it, and
/// `atomos-testd filled <n> bytes of <file>` said. Any two of a file,
/// `--held` and `--held-as-asked` ask two things of one attacker, and are
/// refused.
#[expect(
    clippy::print_stdout,
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn fill_memory(
    file: Option<&Path>,
    held: Option<NonZeroUsize>,
    as_asked: bool,
) -> ExitCode {
    match (file, held, as_asked) {
        (None, held, false) => held_chunks(chunks_held(held), &crate::threads::SIGTERM),
        (None, None, true) => {
            let input = std::io::stdin();
            // Its lock let go before the holder reads the input again.
            let asked = asked_on(
                &input,
                &mut input.lock(),
                atomos_syscall::process::Uid::is_root,
            );
            held_as_asked(asked, &crate::threads::SIGTERM_OR_INPUT_S_END)
        }
        (Some(file), None, false) => match filled(file, &mut Seeded::new(SEED)) {
            Ok(written) => {
                println!("atomos-testd filled {written} bytes of {}", file.display());
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!(
                    "fill-memory: {} could not be written: {}",
                    file.display(),
                    atomos_error::said(&error)
                );
                ExitCode::FAILURE
            }
        },
        (None, Some(_), true) => {
            eprintln!(
                "fill-memory: --held-as-asked takes what it holds from its line, and --held \
                 says it as well"
            );
            ExitCode::FAILURE
        }
        (Some(file), _, _) => {
            eprintln!(
                "fill-memory: --held and --held-as-asked hold the attacker's own memory, and {} \
                 is a file's",
                file.display()
            );
            ExitCode::FAILURE
        }
    }
}

/// What root `asked` a holder on its line for held until `stop` says it is
/// stopped, or why not said.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn held_as_asked(asked: Result<usize, String>, stop: &crate::threads::Stop) -> ExitCode {
    match asked {
        Ok(most) => held_chunks(most, stop),
        Err(why) => {
            eprintln!("fill-memory: {why}");
            ExitCode::FAILURE
        }
    }
}

/// `most` chunks of the holder's own memory held, a chunk at a time, until
/// `stop` says it is stopped.
fn held_chunks(most: usize, stop: &crate::threads::Stop) -> ExitCode {
    let mut words = Seeded::new(SEED);
    // Freed before the holder ends, as a stopped holder's memory is the
    // machine's again.
    let mut chunks: Vec<Vec<u64>> = Vec::new();
    let unit = format!(
        "chunks of {}",
        atomos_quantity_notation::Memory(u64::try_from(CHUNK).unwrap_or(u64::MAX))
            .written(&atomos_quantity_notation::Notation::ENGLISH)
    );
    let spawn = || {
        chunks.try_reserve(1)?;
        let mut chunk = Vec::new();
        chunk.try_reserve_exact(WORDS)?;
        chunk.extend(std::iter::repeat_with(|| words.draw()).take(WORDS));
        chunks.push(chunk);
        Ok::<(), std::collections::TryReserveError>(())
    };
    crate::program::exited(
        "fill-memory",
        crate::threads::held_until_stopped(
            (&unit, most),
            spawn,
            (stop, crate::threads::notify_socket().as_deref()),
        ),
    )
}

/// The chunks root asks a holder for on `line`, a connection to it -- one
/// line, `<mebibytes>`, rounded up to a chunk -- where `admitted` takes
/// the user at its other end, as the kernel says it (`SO_PEERCRED`), and
/// why not where it does not, the line says no such number, or it could
/// not be read: the daemon asks as root, and nothing of a person's asks
/// for a load in her slice.
fn asked_on(
    line: &impl std::os::fd::AsFd,
    read: &mut impl std::io::BufRead,
    admitted: fn(atomos_syscall::process::Uid) -> bool,
) -> Result<usize, String> {
    let peer = atomos_syscall::net::sockopt::socket_peercred(line)
        .map_err(said_after("its standard input is no connection"))?;
    if !admitted(peer.uid) {
        return Err(format!("asked by the user {}, not root", peer.uid.as_raw()));
    }
    let mut asked = String::new();
    read.read_line(&mut asked)
        .map_err(said_after("what it was asked could not be read"))?;
    asked
        .trim_end_matches('\n')
        .parse::<NonZeroUsize>()
        .map(|mebibytes| chunks_held(Some(mebibytes)))
        .map_err(|_| format!("asked {:?}, no number of MiB", asked.trim_end()))
}

/// How many chunks `fill-memory` holds of its own memory with `held`, its
/// `--held`: every one it is given for none, as many as hold the
/// mebibytes, rounded up to a chunk.
fn chunks_held(held: Option<NonZeroUsize>) -> usize {
    held.map_or(usize::MAX, |mebibytes| {
        mebibytes.get().div_ceil(CHUNK >> 20)
    })
}

/// `file` made and written with `words` until its file system is full:
/// how many bytes it took, the file's length then -- a refused write's
/// part as well.
fn filled(file: &Path, words: &mut Seeded) -> Result<u64, std::io::Error> {
    let mut out = std::fs::File::create(file)?;
    let mut chunk = vec![0_u8; CHUNK];
    loop {
        fill(words, &mut chunk);
        if let Err(error) = out.write_all(&chunk) {
            return if error.raw_os_error() == Some(NO_SPACE) {
                Ok(out.metadata()?.len())
            } else {
                Err(error)
            };
        }
    }
}

/// `bytes` filled with the words `words` draws, the last one cut where
/// they end.
fn fill(words: &mut Seeded, bytes: &mut [u8]) {
    let (whole, rest) = bytes.as_chunks_mut::<8>();
    for word in whole {
        *word = words.draw().to_ne_bytes();
    }
    let last = words.draw().to_ne_bytes();
    rest.copy_from_slice(&last[..rest.len()]);
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::path::Path;

    use atomos_syscall_process::random::Seeded;

    use super::{CHUNK, SEED, asked_on, chunks_held, fill, filled, held_as_asked};

    #[test]
    fn held_memory_is_every_chunk_unasked_and_as_many_as_hold_the_mebibytes_asked() {
        let asked = |mebibytes: usize| chunks_held(NonZeroUsize::new(mebibytes));
        assert_eq!(asked(0), usize::MAX);
        assert_eq!(asked(192), 192 / (CHUNK >> 20));
        assert_eq!(asked(1), 1);
        assert_eq!(asked(17), 2);
    }

    #[test]
    fn no_page_it_fills_repeats_a_word_or_another_page() {
        // Oracle: a page a compressor could shrink holds a word twice -- an
        // LZ match is at least four bytes repeated -- or is a page seen
        // before; the seeded stream's words over a megabyte repeat none.
        let mut words = Seeded::new(SEED);
        let mut bytes = vec![0_u8; 1 << 20];
        fill(&mut words, &mut bytes);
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
        fill(&mut words, &mut next);
        assert!(!pages.contains(&next));
    }

    #[test]
    fn a_length_of_no_whole_word_is_filled_to_its_end() {
        // Seed nought too: every seed begins a stream of the whole period.
        let mut words = Seeded::new(0);
        let mut bytes = [0_u8; 13];
        fill(&mut words, &mut bytes);
        assert!(bytes[8..].iter().any(|byte| *byte != 0), "{bytes:?}");
    }

    #[test]
    fn a_file_is_written_until_its_file_system_is_full() {
        // /dev/full answers every write ENOSPC: a full file system at once.
        let mut words = Seeded::new(SEED);
        assert_eq!(filled(Path::new("/dev/full"), &mut words).ok(), Some(0));
        // A file where none can be made is said.
        assert!(filled(Path::new("/proc/atomos-nowhere/file"), &mut words).is_err());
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
        let mut words = Seeded::new(SEED);
        let refused = filled(Path::new(&path), &mut words).expect_err("refused");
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
        fill(&mut Seeded::new(SEED), &mut first);
        assert!(taken == first, "the first chunk arrived whole");
        drop(writer);
    }

    /// Verifies: decision 0414, points 2 and 4. Technique: partition over
    /// a connected pair of sockets in the place of the daemon's line --
    /// its peer admitted or not, a number of MiB, nought, no number and no
    /// line. Oracle: unix(7), `SO_PEERCRED`; specification.
    /// A ballast on the daemon's line holds what root asks there and
    /// nothing a peer not admitted asks.
    #[test]
    fn a_ballast_holds_what_root_asks_on_its_line_and_nothing_another_asks() {
        use std::io::Write as _;

        let asked = |said: &[u8], admitted: fn(atomos_syscall::process::Uid) -> bool| {
            let (line, mut daemon) = std::os::unix::net::UnixStream::pair().expect("a line");
            daemon.write_all(said).expect("the ask written");
            drop(daemon);
            asked_on(&line, &mut std::io::BufReader::new(&line), admitted)
        };
        assert_eq!(asked(b"192\n", |_| true), Ok(192 / (CHUNK >> 20)));
        assert_eq!(asked(b"1\n", |_| true), Ok(1));
        let mine = atomos_syscall::net::sockopt::socket_peercred(
            std::os::unix::net::UnixStream::pair().expect("a line").0,
        )
        .expect("the peer")
        .uid
        .as_raw();
        assert_eq!(
            asked(b"192\n", |_| false),
            Err(format!("asked by the user {mine}, not root"))
        );
        assert_eq!(
            asked(b"0\n", |_| true),
            Err("asked \"0\", no number of MiB".to_owned())
        );
        assert_eq!(
            asked(b"many\n", |_| true),
            Err("asked \"many\", no number of MiB".to_owned())
        );
        assert_eq!(
            asked(b"", |_| true),
            Err("asked \"\", no number of MiB".to_owned())
        );
        assert!(
            asked(b"\xff\n", |_| true)
                .is_err_and(|why| why.starts_with("what it was asked could not be read: ")),
        );
        let (pipe, _writer) = std::io::pipe().expect("a pipe");
        assert!(
            asked_on(&pipe, &mut std::io::BufReader::new(&pipe), |_| true)
                .is_err_and(|why| why.starts_with("its standard input is no connection: ")),
        );
    }

    /// Verifies: decision 0414, point 2. Technique: example-based -- what
    /// root asked, and a refusal -- over a stop the holder cannot make,
    /// which ends it at once. Oracle: specification.
    /// What root asked is held as every holder holds, its stop made first;
    /// a refusal is said and fails, with no stop made and nothing held.
    #[test]
    fn what_root_asked_is_held_and_a_refusal_holds_nothing() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static MADE: AtomicUsize = AtomicUsize::new(0);
        let unmade = crate::threads::Stop {
            made: || {
                MADE.fetch_add(1, Ordering::SeqCst);
                Err(atomos_syscall_process::Errno::MFILE)
            },
            ..crate::threads::SIGTERM_OR_INPUT_S_END
        };
        assert_eq!(
            held_as_asked(Ok(1), &unmade),
            std::process::ExitCode::FAILURE
        );
        assert_eq!(MADE.load(Ordering::SeqCst), 1, "its stop made");
        assert_eq!(
            held_as_asked(Err("asked by the user 1000, not root".to_owned()), &unmade),
            std::process::ExitCode::FAILURE
        );
        assert_eq!(MADE.load(Ordering::SeqCst), 1, "no stop made");
    }
}

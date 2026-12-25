// SPDX-License-Identifier: Apache-2.0

//! The secret types' tests: what each keeps, where it keeps it, how it is
//! printed, and what a program that can have no secret memory says.

use std::io::Write as _;

use atomos_syscall_process::Errno;
use atomos_syscall_process::memory;
use proptest::prelude::*;

use super::{Bounded, Buffer, Bytes, CHUNK, KEY, Key, SecretBox, SecretString, bytes};

/// The variable that makes this test program the child of
/// [`a_program_that_can_have_no_secret_memory_ends_saying_why`] or of
/// [`a_program_that_holds_no_secret_makes_no_secret_memory`].
const ROLE: &str = "ATOMOS_SECRET_TEST_ROLE";

/// The line of `/proc/self/maps` of the mapping that holds `address`.
fn mapping_of(address: usize) -> String {
    let maps = std::fs::read_to_string("/proc/self/maps").expect("the map");
    maps.lines()
        .find(|line| {
            let range = line.split(' ').next().expect("a range");
            let (start, end) = range.split_once('-').expect("two ends");
            let start = usize::from_str_radix(start, 16).expect("hexadecimal");
            let end = usize::from_str_radix(end, 16).expect("hexadecimal");
            (start..end).contains(&address)
        })
        .unwrap_or_else(|| panic!("{address:x} is mapped nowhere"))
        .to_owned()
}

/// Decision 0156's amendment of 2026-12-27: every form of a secret is kept
/// in secret memory. The oracle is the kernel's own name of the mapping
/// each secret's bytes lie in, `secretmem`.
#[test]
fn every_form_of_a_secret_is_kept_in_secret_memory() {
    let key = Key::init_with_mut(|key| key[0] = 1);
    let text = SecretString::from("a passphrase");
    let any = bytes(b"shared secret");
    let mut grown = Buffer::new();
    grown.extend_from_slice(b"a frame");
    for address in [
        key.expose_secret().as_ptr().addr(),
        text.expose_secret().as_ptr().addr(),
        any.expose_secret().as_ptr().addr(),
        grown.expose_secret().as_ptr().addr(),
    ] {
        let line = mapping_of(address);
        assert!(line.contains("secretmem"), "{line}");
    }
}

/// Verifies: REQ-VAULT-42. Technique: partition. Oracle: specification.
///
/// Decision 0074: a secret is never printed. No debugging form of its
/// box may contain the secret.
#[test]
fn a_secret_says_nothing_of_itself_when_it_is_printed() {
    let key: Key = SecretBox::new(Box::new([7; KEY]));
    assert_eq!(key.expose_secret(), &[7; KEY]);
    let printed = format!("{key:?}");
    assert_eq!(printed, "SecretBox<[u8; 32]>(withheld)");
    let copied = bytes(b"shared secret");
    assert_eq!(copied.expose_secret(), b"shared secret");
    let printed = format!("{copied:?}");
    assert!(!printed.contains("shared"), "{printed}");
    let text = SecretString::from("a passphrase");
    assert_eq!(format!("{text:?}"), "SecretBox<str>(withheld)");
    let mut grown = Buffer::default();
    grown.extend_from_slice(b"shared");
    assert_eq!(format!("{grown:?}"), "Buffer(withheld)");
}

#[test]
fn a_secret_is_made_and_changed_inside_its_memory() {
    let mut key = Key::init_with_mut(|key| key[0] = 1);
    assert_eq!(key.expose_secret()[..2], [1, 0]);
    key.expose_secret_mut()[1] = 2;
    assert_eq!(key.expose_secret()[..2], [1, 2]);
    assert_eq!(Key::default().expose_secret(), &[0; KEY]);
    // An array longer than the standard library gives a default for.
    assert_eq!(SecretBox::<[u8; 64]>::default().expose_secret(), &[0; 64]);
    let boxed: Bytes = SecretBox::from(Box::<[u8]>::from(&b"abc"[..]));
    assert_eq!(boxed.expose_secret(), b"abc");
    let mut text = SecretString::from("typed");
    text.expose_secret_mut().make_ascii_uppercase();
    assert_eq!(text.expose_secret(), "TYPED");
}

/// Verifies: REQ-VAULT-46, REQ-VAULT-42. Technique: partition. Oracle: specification.
#[test]
fn a_text_is_kept_whichever_way_it_comes_and_a_copy_is_its_own() {
    let owned = SecretString::from("typed".to_owned());
    let borrowed = SecretString::from("typed");
    assert_eq!(owned.expose_secret(), borrowed.expose_secret());
    let mut roomy = String::with_capacity(64);
    roomy.push_str("typed");
    let copied = SecretString::from(roomy);
    assert_eq!(copied.expose_secret(), "typed");
    let copy = owned.clone();
    assert_ne!(
        copy.expose_secret().as_ptr(),
        owned.expose_secret().as_ptr(),
        "a copy in memory of its own"
    );
    drop(owned);
    assert_eq!(copy.expose_secret(), "typed");
    assert_eq!(SecretString::from("").expose_secret(), "");
}

/// Verifies: REQ-VAULT-46. Technique: partition. Oracle: specification.
#[test]
fn bytes_are_kept_whichever_way_they_come() {
    let owned = Bytes::from(b"typed".to_vec());
    assert_eq!(owned.expose_secret(), b"typed");
    let text = Bytes::from(SecretString::from("a password"));
    assert_eq!(text.expose_secret(), b"a password");
    assert_eq!(bytes(b"").expose_secret(), b"");
}

/// A buffer grows as it is written, keeps what was written across each
/// growth, and wipes what it cuts off (boundary values of its room: none,
/// exactly full, one byte past).
#[test]
fn a_buffer_keeps_what_is_written_as_it_grows_and_wipes_what_it_cuts() {
    let mut grown = Buffer::new();
    assert!(grown.is_empty());
    assert_eq!(grown.capacity(), 0);
    grown.push(1);
    grown.extend_from_slice(&[2, 3]);
    assert_eq!(grown.expose_secret(), [1, 2, 3]);
    let mut sized = Buffer::with_capacity(4);
    sized.extend_from_slice(&[9; 4]);
    assert_eq!(sized.capacity(), 4, "exactly full: not grown");
    sized.push(9);
    assert_eq!(sized.capacity(), 8, "one past: twice the room");
    sized.extend_from_slice(&[7; 20]);
    assert_eq!(sized.capacity(), 25, "more than twice: what it needs");
    assert_eq!(sized.len(), 25);
    sized.expose_secret_mut()[0] = 1;
    assert_eq!(sized.expose_secret()[..2], [1, 9]);
    sized.truncate(2);
    assert_eq!(sized.expose_secret(), [1, 9]);
    sized.truncate(5);
    assert_eq!(sized.len(), 2, "no longer than it was");
    sized.clear();
    assert!(sized.is_empty());
    assert_eq!(sized.capacity(), 25, "the room kept");
    write!(grown, "{}", 4).expect("written");
    grown.flush().expect("flushed");
    assert_eq!(grown.expose_secret(), [1, 2, 3, b'4']);
}

/// A reader that writes `wrote` into the whole room it is lent and says it
/// gave `said` -- fewer -- or fails after writing.
struct Overwriting {
    /// What it writes into every byte of the room.
    wrote: u8,
    /// The count it gives, or none for a failure.
    said: Option<usize>,
}

impl std::io::Read for Overwriting {
    fn read(&mut self, room: &mut [u8]) -> std::io::Result<usize> {
        room.fill(self.wrote);
        self.said
            .ok_or_else(|| std::io::Error::other("failed after writing"))
    }
}

/// Grown by `resize`, a buffer's new bytes are zero even where bytes were
/// written and cut there before; cut by it, they are gone. A reader's bytes
/// past the count it gave, or written before it failed, are no part of the
/// buffer and never come back (boundary values: the count read nought, one,
/// the whole room). Made of a slice or a vector, it holds their bytes.
#[test]
fn a_buffer_grown_holds_zeros_and_a_reader_s_extra_bytes_never_count() {
    let mut buffer = Buffer::from(&[5_u8; 8][..]);
    buffer.truncate(2);
    buffer.resize(8);
    assert_eq!(buffer.expose_secret(), [5, 5, 0, 0, 0, 0, 0, 0]);
    buffer.resize(1);
    assert_eq!(buffer.expose_secret(), [5]);
    for (said, kept) in [(Some(0), 1), (Some(1), 2), (Some(4), 5)] {
        let mut reading = Buffer::from(vec![5_u8]);
        let read = reading
            .fill_from(&mut Overwriting { wrote: 9, said }, 4)
            .expect("read");
        assert_eq!(read, kept - 1);
        assert_eq!(reading.len(), kept);
        reading.resize(5);
        assert_eq!(reading.expose_secret()[kept..], vec![0; 5 - kept][..]);
    }
    let mut failing = Buffer::from(vec![5_u8]);
    assert!(
        failing
            .fill_from(
                &mut Overwriting {
                    wrote: 9,
                    said: None
                },
                4
            )
            .is_err()
    );
    failing.resize(5);
    assert_eq!(failing.expose_secret(), [5, 0, 0, 0, 0]);
}

/// `kept`'s word, said whole: an error and each cause beneath it.
#[test]
fn a_failure_to_keep_a_secret_is_said_with_its_cause() {
    assert_eq!(
        super::said(&memory::Error::Unoffered(Errno::NOSYS)),
        format!(
            "{}: {}",
            memory::Error::Unoffered(Errno::NOSYS),
            Errno::NOSYS
        )
    );
}

/// A program that can have no secret memory -- here, as where a unit's
/// memory-lock limit is spent, under a limit of nought -- ends at its
/// first secret, saying why, rather than keeping the secret in ordinary
/// memory: the oracle is the child's own end and its words.
#[test]
fn a_program_that_can_have_no_secret_memory_ends_saying_why() {
    if std::env::var_os(ROLE).is_some() {
        let _ = bytes(b"a secret");
        return;
    }
    let ran = atomos_testkit::run::command("prlimit")
        .arg("--memlock=0:0")
        .arg(std::env::current_exe().expect("this program"))
        .args([
            "--exact",
            "tests::a_program_that_can_have_no_secret_memory_ends_saying_why",
            "--nocapture",
        ])
        .env(ROLE, "child")
        .output()
        .expect("started");
    assert!(!ran.status.success(), "{ran:?}");
    let said = String::from_utf8_lossy(&ran.stderr);
    assert!(
        said.contains(
            "a secret could not be kept: the memory-lock limit (RLIMIT_MEMLOCK) of the program or its user leaves no room for 4096 more bytes of secret memory"
        ),
        "{said}"
    );
}

/// Requirement: an array of a plain integer wider than a byte -- a
/// recovery code's word indices -- is kept in secret memory and lent as
/// its own type, so that no copy of it is made to count in it (the review
/// of 2026-12-27, finding 1). Technique: the boundary values of a 16-bit
/// index. Oracle: what was written, and the kernel's name of the mapping.
#[test]
fn an_array_of_wider_integers_is_kept_and_lent_as_itself() {
    let mut words = SecretBox::<[u16; 27]>::default();
    assert_eq!(words.expose_secret(), &[0; 27]);
    words.expose_secret_mut()[0] = 0x7ff;
    words.expose_secret_mut()[26] = u16::MAX;
    assert_eq!(words.expose_secret()[0], 0x7ff);
    assert_eq!(words.expose_secret()[26], u16::MAX);
    let copied = SecretBox::copied(words.expose_secret());
    assert_eq!(copied.expose_secret(), words.expose_secret());
    assert!(
        mapping_of(words.expose_secret().as_ptr().addr()).contains("secretmem"),
        "a wider array in secret memory"
    );
    let made = SecretBox::<[u16; 2]>::init_with_mut(|made| made[1] = 9);
    assert_eq!(made.expose_secret(), &[0, 9]);
}

/// Requirement: a program that holds no secret makes no secret memory, so
/// that the call every unit's baseline allows is made by the programs that
/// hold one alone (decision 0156's amendment of 2026-12-27, item 6).
/// Technique: a child of this test program, which links the secret types,
/// at its start. Oracle: the kernel's own name of secret memory,
/// `secretmem`, in none of the child's mappings and none of its
/// descriptors.
#[test]
fn a_program_that_holds_no_secret_makes_no_secret_memory() {
    if std::env::var_os(ROLE).is_some() {
        // The name the kernel gives a file of secret memory, where a
        // mapping's or a descriptor's path stands -- never a word inside
        // another path, such as this tree's own.
        let secret = |path: &str| path.trim_start_matches('/').starts_with("secretmem");
        let maps = std::fs::read_to_string("/proc/self/maps").expect("the map");
        for line in maps.lines() {
            let path = line.split_whitespace().nth(5).unwrap_or("");
            assert!(!secret(path), "{maps}");
        }
        let descriptors = std::fs::read_dir("/proc/self/fd").expect("the descriptors");
        for entry in descriptors {
            let named = std::fs::read_link(entry.expect("a descriptor").path()).expect("its file");
            assert!(!secret(&named.to_string_lossy()), "{}", named.display());
        }
        return;
    }
    let ran = atomos_testkit::run::command(std::env::current_exe().expect("this program"))
        .args([
            "--exact",
            "tests::a_program_that_holds_no_secret_makes_no_secret_memory",
            "--nocapture",
        ])
        .env(ROLE, "child")
        .output()
        .expect("started");
    assert!(ran.status.success(), "{ran:?}");
}

/// A reader that gives its parts one read each, a signal's
/// interruption before each, and then fails with what it is given:
/// the stand-in for a file of every reader of this crate's.
pub(crate) struct Parts<'a> {
    waiting: std::collections::VecDeque<&'a [u8]>,
    interrupted: bool,
    failure: Option<std::io::ErrorKind>,
}

impl std::io::Read for Parts<'_> {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        self.interrupted = !self.interrupted;
        if self.interrupted {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        match self.waiting.pop_front() {
            Some(part) => {
                let count = part.len().min(into.len());
                into[..count].copy_from_slice(&part[..count]);
                Ok(count)
            }
            None => self.failure.map_or(Ok(0), |kind| Err(kind.into())),
        }
    }
}

/// A reader of `parts`, failing with `failure` after them.
pub(crate) fn parts<'a>(parts: &[&'a [u8]], failure: Option<std::io::ErrorKind>) -> Parts<'a> {
    Parts {
        waiting: parts.iter().copied().collect(),
        interrupted: false,
        failure,
    }
}

/// Verifies: REQ-VAULT-46. Technique: boundary, fault-injection. Oracle: specification.
///
/// The bound: as many bytes as the bound is read, one
/// more is refused; an interrupted read is made again, any other
/// failure is the reader's.
#[test]
fn a_whole_is_read_to_its_bound_and_refused_past_it() {
    let read = super::whole(&mut parts(&[b"pass", b"word"], None), 8).expect("read");
    assert_eq!(read.expose_secret(), b"password");
    let none = super::whole(&mut parts(&[], None), 0).expect("read");
    assert_eq!(none.expose_secret(), b"");
    let past = super::whole(&mut parts(&[b"pass", b"words"], None), 8).expect_err("refused");
    assert_eq!(past.kind(), std::io::ErrorKind::FileTooLarge);
    assert_eq!(past.to_string(), "more than 8 bytes");
    let failed = super::whole(
        &mut parts(&[b"pass"], Some(std::io::ErrorKind::ConnectionReset)),
        8,
    )
    .expect_err("failed");
    assert_eq!(failed.kind(), std::io::ErrorKind::ConnectionReset);
}

/// A reader is handed the buffer a chunk at a time, however large the
/// bound, and the buffer grows by what is read, not by the bound: what is
/// given across several chunks is read whole, and the reader never sees
/// more than a chunk (boundary values around `CHUNK`; the oracle is the
/// bytes given and the largest slice seen).
/// Verifies: REQ-VAULT-46. Technique: boundary. Oracle: specification.
///
/// reader never sees more than a chunk, its largest slice `CHUNK`.
#[test]
fn a_whole_is_handed_out_a_chunk_at_a_time() {
    /// A reader of `left` bytes of 7 that notes the largest slice it was
    /// handed.
    struct Sevens {
        left: usize,
        widest: usize,
    }
    impl std::io::Read for Sevens {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            self.widest = self.widest.max(into.len());
            let count = self.left.min(into.len());
            into[..count].fill(7);
            self.left -= count;
            Ok(count)
        }
    }
    let given = 2 * super::CHUNK + 5;
    let mut reader = Sevens {
        left: given,
        widest: 0,
    };
    // A bound far beyond the memory-lock limit: only what is read is held.
    let read = super::whole(&mut reader, 1 << 30).expect("read");
    assert_eq!(read.expose_secret().len(), given);
    assert!(read.expose_secret().iter().all(|byte| *byte == 7));
    assert_eq!(reader.widest, super::CHUNK);
}

/// Requirement: what [`super::whole`] reads lands in secret memory alone,
/// and a buffer taken of it is where it was read (the coordinator's ruling
/// of 2026-12-28 on `atomos vault set`, which reads its secret so).
/// Technique: a reader that checks every slice it is handed, across the
/// buffer's doublings and several chunks, under the CLI's bound, none.
/// Oracle: the kernel's own name of the mapping each slice's first and
/// last byte lie in, `secretmem` -- a reader writes nowhere but the slice
/// it is handed, so no byte it gives reaches ordinary memory --, and the
/// address of the bytes before and after they are taken as a buffer.
#[test]
fn a_whole_is_read_into_secret_memory_alone_and_kept_where_it_lies() {
    /// A reader of `left` bytes of 9 that checks where it is to write.
    struct Checked {
        left: usize,
    }
    impl std::io::Read for Checked {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            assert!(!into.is_empty(), "a reader is handed room");
            let first = into.as_ptr().addr();
            let line = mapping_of(first);
            assert!(line.contains("secretmem"), "{line}");
            assert_eq!(mapping_of(first + into.len() - 1), line);
            let count = self.left.min(into.len());
            into[..count].fill(9);
            self.left -= count;
            Ok(count)
        }
    }
    let given = 2 * CHUNK + 17;
    let mut reader = Checked { left: given };
    let read = super::whole(&mut reader, usize::MAX).expect("read");
    assert_eq!(reader.left, 0);
    let at = read.expose_secret().as_ptr().addr();
    let buffer = Buffer::from(read);
    assert_eq!(buffer.expose_secret().as_ptr().addr(), at, "nothing copied");
    assert_eq!(buffer.len(), given);
    assert!(buffer.expose_secret().iter().all(|byte| *byte == 9));
}

/// Requirement: a secret given on standard input is read through its own
/// descriptor, with no buffer in ordinary memory: [`super::standard_input`]
/// reads no byte before it is asked for it, as a buffered reader reads
/// ahead into its buffer (the coordinator's ruling of 2026-12-28 on
/// `atomos vault set` and the login helper's `verify`). Technique: a child
/// of this test program given 100 bytes through a pipe reads 5 of them so,
/// under a bound of 5, and then the rest through the standard library's
/// own standard input. Oracle: the 5 bytes read, and the 95 left in the
/// pipe for the second reader, both held by the child, which passes.
#[test]
fn standard_input_is_read_through_its_descriptor_and_never_ahead() {
    const NAME: &str = "tests::standard_input_is_read_through_its_descriptor_and_never_ahead";
    let given: Vec<u8> = (0..100).collect();
    if std::env::var_os(ROLE).is_some() {
        let input = super::standard_input().expect("standard input");
        let read = super::whole(&mut std::io::Read::take(input, 5), 5).expect("read");
        assert_eq!(read.expose_secret(), &given[..5]);
        let mut rest = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin().lock(), &mut rest).expect("the rest");
        assert_eq!(rest, given[5..]);
        return;
    }
    let mut child = atomos_testkit::run::command(std::env::current_exe().expect("this program"))
        .args(["--exact", NAME, "--nocapture"])
        .env(ROLE, "child")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("started");
    child
        .stdin
        .take()
        .expect("its input")
        .write_all(&given)
        .expect("given");
    let ran = child.wait_with_output().expect("ended");
    assert!(ran.status.success(), "{ran:?}");
    // The child ran its own part: a filter that names no test runs none
    // and ends well too.
    let said = String::from_utf8_lossy(&ran.stdout);
    assert!(said.contains("1 passed"), "{said}");
}

/// Requirement: a whole input costs secret memory of its own length rounded
/// up to a power of two from the shared region's longest cut, never the
/// bound's (the review of 2026-12-27, finding 2). Technique: boundary --
/// an input that fits the first room, one byte more, and one past a
/// doubling. Oracle: the doublings of `FIRST`, read from the buffer the
/// bytes lie in.
#[test]
fn a_whole_input_holds_room_by_its_length_not_by_its_bound() {
    let bound = 64 * 1024;
    for (given, room) in [
        (300, super::FIRST),
        (super::FIRST - 1, super::FIRST),
        (super::FIRST, 2 * super::FIRST),
        (5000, 8 * super::FIRST),
    ] {
        let input = vec![3_u8; given];
        let read = super::whole(&mut input.as_slice(), bound).expect("read");
        assert_eq!(read.expose_secret(), input.as_slice(), "{given}");
        assert_eq!(read.kept.capacity(), room, "{given}");
    }
}

/// 256 network profiles of 300 bytes each, read as the Network Manager
/// reads one (`whole` under its bound, 64 KiB): with every profile held,
/// or each let go before the next is read. Said: how many were read before
/// the first refusal, if one came, the refusal, and the time they took.
fn profiles_read(held: bool) -> String {
    let profile = vec![b'p'; 300];
    let started = std::time::Instant::now();
    let mut kept = Vec::new();
    let mut refused = None;
    let mut read = 0;
    while read < 256 && refused.is_none() {
        match super::whole(&mut profile.as_slice(), 64 * 1024) {
            Ok(whole) if held => kept.push(whole),
            Ok(_) => {}
            Err(error) => refused = Some(error),
        }
        read += usize::from(refused.is_none());
    }
    let took = started.elapsed().as_micros();
    format!("{read} of 256 read in {took} us, refused: {refused:?}")
}

/// Measurement 0446, its review round: what reading 256 profiles costs with
/// every one held -- the time, and the regions of secret memory laid,
/// counted by `strace -f -c -e trace=memfd_secret` around this test alone.
#[test]
#[ignore = "a measurement: run it with --ignored when what reading a profile costs is in question (measurement 0446)"]
fn profiles_held_measured() {
    println!("profiles read and held: {}", profiles_read(true));
}

/// Measurement 0446, its review round: as [`profiles_held_measured`], each
/// profile let go before the next is read, as a long-lived program's
/// short-lived secrets are.
#[test]
#[ignore = "a measurement: run it with --ignored when what reading a profile costs is in question (measurement 0446)"]
fn profiles_let_go_measured() {
    println!("profiles read, each let go: {}", profiles_read(false));
}

/// A bounded buffer is handed out a chunk at a time and keeps what was
/// read in place, says it is past its bound once one byte more was
/// read, takes no count beyond its room, and prints nothing of itself
/// (boundary values around the bound and `CHUNK`; the oracle is the
/// bytes written into it).
#[test]
fn a_bounded_buffer_is_read_in_place_up_to_its_bound() {
    let mut buffer = Bounded::new(4);
    let room = buffer.room();
    assert_eq!(room.len(), 5);
    room[..4].copy_from_slice(b"pass");
    let kept = buffer.expose_secret().as_ptr();
    buffer.filled(4);
    assert_eq!(buffer.expose_secret(), b"pass");
    assert_eq!(buffer.expose_secret().as_ptr(), kept, "read in place");
    assert!(!buffer.is_past());
    assert_eq!(format!("{buffer:?}"), "Bounded(4 bytes, withheld)");
    buffer.room()[0] = b'!';
    buffer.filled(9);
    assert_eq!(buffer.expose_secret(), b"pass!");
    assert!(buffer.is_past());
    assert_eq!(buffer.room(), &mut [0_u8; 0]);
    // Grown as it is read into, what was read moved over whole.
    let mut large = Bounded::new(3 * CHUNK);
    assert_eq!(large.buffer.len(), 0, "nothing taken before a read");
    large.room().fill(7);
    large.filled(CHUNK);
    assert_eq!(large.buffer.len(), CHUNK);
    assert_eq!(large.room().len(), CHUNK);
    assert_eq!(large.buffer.len(), 2 * CHUNK);
    large.filled(1);
    assert_eq!(large.expose_secret().len(), CHUNK + 1);
    assert!(large.expose_secret()[..CHUNK].iter().all(|byte| *byte == 7));
    // Doubled no further than the bound.
    large.filled(CHUNK - 1);
    let _ = large.room();
    assert_eq!(large.buffer.len(), 3 * CHUNK + 1);
}

/// A bounded buffer is wiped as far as it was handed to a reader when it
/// goes (the oracle is the buffer itself, read once wiped).
#[test]
fn a_bounded_buffer_is_wiped_as_far_as_it_was_handed() {
    let mut buffer = Bounded::new(2 * CHUNK);
    buffer.room().fill(7);
    buffer.filled(3);
    buffer.wipe();
    assert!(buffer.buffer[..CHUNK].iter().all(|byte| *byte == 0));
    assert_eq!(buffer.handed, CHUNK);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Any text, of any length and capacity, is kept as it was given
    /// and printed as nothing of it.
    /// Verifies: REQ-VAULT-42, REQ-VAULT-46. Technique: property. Oracle: invariant.
    ///
    #[test]
    fn any_text_is_kept_whole_and_printed_as_nothing_of_it(
        text in "\\PC{1,64}",
        spare in 0usize..64,
    ) {
        let mut given = String::with_capacity(text.len() + spare);
        given.push_str(&text);
        let kept = SecretString::from(given);
        prop_assert_eq!(kept.expose_secret(), text.as_str());
        prop_assert_eq!(format!("{kept:?}"), "SecretBox<str>(withheld)");
    }

    /// Any bytes written to a buffer in any pieces come back whole, in
    /// order (the oracle is the pieces joined).
    #[test]
    fn any_pieces_written_to_a_buffer_come_back_joined(
        pieces in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..300), 0..12),
        room in 0usize..600,
    ) {
        let mut buffer = Buffer::with_capacity(room);
        for piece in &pieces {
            buffer.extend_from_slice(piece);
        }
        let joined = pieces.concat();
        prop_assert_eq!(buffer.expose_secret(), joined.as_slice());
    }
}

// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The secret memory's tests: what a secret holds, where it lies, what the
//! kernel says of its pages, and what is said where none can be had.

use std::io::{Read as _, Seek as _, SeekFrom};

use proptest::prelude::*;

use super::{
    ALIGNMENT, Error, Handed, LONGEST_HANDED, REGION, Secret, SecretArray, SecretText, Unhanded,
    read_kept, take_handed,
};
use crate::Errno;
use crate::raw::memory::{Region, Remainder, Whole};

/// The lines of `/proc/self/smaps` that describe the mapping that holds
/// the address `within`: its line of `/proc/self/maps` and its fields,
/// `VmFlags` last. By what it holds, not where it starts: the kernel joins
/// a mapping to a neighbour of the same kind -- two guard pages side by
/// side -- which another thread may lay at any time.
fn mapping(within: usize) -> Option<Vec<String>> {
    let smaps = std::fs::read_to_string("/proc/self/smaps").expect("the map");
    let holds = |line: &str| {
        let range = line.split_whitespace().next().unwrap_or("");
        let Some((start, end)) = range.split_once('-') else {
            return false;
        };
        match (
            usize::from_str_radix(start, 16),
            usize::from_str_radix(end, 16),
        ) {
            (Ok(start), Ok(end)) => (start..end).contains(&within),
            _ => false,
        }
    };
    let mut lines = smaps.lines().skip_while(|line| !holds(line));
    let first = lines.next()?.to_owned();
    let mut found = vec![first];
    for line in lines {
        found.push(line.to_owned());
        if line.starts_with("VmFlags:") {
            break;
        }
    }
    Some(found)
}

/// The page size is the one the C library's own tool says (moved here
/// with `page_size` from atomos-syscall).
#[test]
fn the_page_size_is_the_one_getconf_says() {
    let said = atomos_testkit::run::command("getconf")
        .arg("PAGESIZE")
        .output()
        .expect("getconf ran");
    assert!(said.status.success(), "{said:?}");
    let said: usize = String::from_utf8(said.stdout)
        .expect("text")
        .trim()
        .parse()
        .expect("a number");
    let size = super::page_size().expect("a size");
    assert_eq!(size, said);
    assert!(size.is_power_of_two());
}

/// Verifies: SC-18. Technique: boundary (a part of the array's bytes, one
/// byte short, one byte more). Oracle: specification -- SC-18 as worded: a
/// part is lent as a secret array only where it holds that array's bytes
/// exactly, never more or fewer.
#[test]
fn a_part_is_an_array_only_of_the_array_s_length() {
    let part = |length| super::cut(length).expect("secret memory");
    assert!(Whole::<u16, 8>::of(part(16)).is_some());
    assert!(Whole::<u16, 8>::of(part(15)).is_none());
    assert!(Whole::<u16, 8>::of(part(17)).is_none());
}

/// A region of `length` bytes, laid as the shared ones are.
fn laid(length: usize) -> Region {
    super::region(length).expect("secret memory")
}

/// A secret is all zero when made, holds what is written to it, and is as
/// long as it was asked to be: the boundary values of the lengths -- none,
/// one byte, the alignment, a quarter of a region (the longest cut of a
/// shared one), one byte more (a region of its own), and a region and one
/// byte (two pages more than a region).
#[test]
fn a_secret_is_all_zero_when_made_and_holds_what_is_written() {
    for length in [0, 1, ALIGNMENT, REGION / 4, REGION / 4 + 1, REGION + 1] {
        let mut secret = Secret::new(length).expect("secret memory");
        assert_eq!(secret.len(), length);
        assert_eq!(secret.is_empty(), length == 0);
        assert!(secret.bytes().iter().all(|byte| *byte == 0), "{length}");
        secret.bytes_mut().fill(0xa5);
        assert!(secret.bytes().iter().all(|byte| *byte == 0xa5), "{length}");
    }
    let mut array = SecretArray::<u8, 32>::new().expect("secret memory");
    assert_eq!(array.array(), &[0; 32]);
    array.array_mut()[31] = 7;
    assert_eq!(array.array()[31], 7);
    let mut text = SecretText::copied("a passphrase").expect("secret memory");
    assert_eq!(text.text(), "a passphrase");
    text.text_mut().make_ascii_uppercase();
    assert_eq!(text.text(), "A PASSPHRASE");
    assert_eq!(SecretText::copied("").expect("secret memory").text(), "");
}

/// The parts of a region are cut one after another, each at the next
/// multiple of the alignment, none sharing a byte with another, until the
/// region is too full for the next; the oracle is the region's own start
/// and the addresses of the parts.
///
/// Verifies: SC-18
#[test]
fn the_parts_of_a_region_share_no_byte_and_end_within_it() {
    let mut remainder = Remainder::new(laid(1));
    let start = remainder.region().address();
    let length = remainder.region().length();
    let mut first = remainder.take(3, ALIGNMENT).expect("room");
    let mut second = remainder.take(5, ALIGNMENT).expect("room");
    assert_eq!(first.bytes().as_ptr().addr(), start);
    assert_eq!(second.bytes().as_ptr().addr(), start + ALIGNMENT);
    first.bytes_mut().fill(1);
    second.bytes_mut().fill(2);
    assert_eq!(first.bytes(), [1, 1, 1]);
    assert_eq!(second.bytes(), [2; 5]);
    // The last byte fits; one more does not, and taking nothing past the
    // end changes nothing.
    let rest = length - 2 * ALIGNMENT;
    assert!(remainder.take(rest + 1, ALIGNMENT).is_none());
    let last = remainder.take(rest, ALIGNMENT).expect("room");
    assert_eq!(last.bytes().as_ptr().addr() + rest, start + length);
    assert!(remainder.take(1, 1).is_none());
    assert!(remainder.take(0, 1).is_some());
    // An alignment whose next multiple overflows is no room either.
    assert!(remainder.take(0, 1 << (usize::BITS - 1)).is_none());
    assert!(remainder.take(usize::MAX, 1).is_none());
}

/// Short secrets of a process lie in one region, side by side, while a
/// long one lies in a region of its own: the oracle is the mapping each
/// lies in. Of four short ones made one after another, the shared region
/// may be full at most once between two of them -- a region holds many --
/// so at least two that follow each other share one.
#[test]
fn short_secrets_share_a_region_and_a_long_one_has_its_own() {
    let short: Vec<Secret> = (0..4)
        .map(|_| Secret::new(ALIGNMENT).expect("secret memory"))
        .collect();
    let start = |secret: &Secret| secret.bytes().as_ptr().addr();
    let lying = |secret: &Secret| {
        mapping(start(secret)).expect("its mapping")[0]
            .split_whitespace()
            .next()
            .expect("its range")
            .to_owned()
    };
    for secret in &short {
        assert_eq!(start(secret) % ALIGNMENT, 0);
    }
    assert!(
        short.windows(2).any(|pair| {
            let (a, b) = (start(&pair[0]), start(&pair[1]));
            // Another thread's secret may lie between them, never in them.
            lying(&pair[0]) == lying(&pair[1]) && a.abs_diff(b) >= ALIGNMENT
        }),
        "no two short secrets share a region"
    );
    let long = Secret::new(REGION / 4 + 1).expect("secret memory");
    let own = mapping(start(&long)).expect("its own mapping");
    assert!(own[0].contains("secretmem"), "{own:?}");
    assert!(
        short.iter().all(|secret| lying(secret) != lying(&long)),
        "the long secret lies in a shared region"
    );
}

/// Requirement: a shared region no living secret holds a part of is cut
/// again from its start rather than another laid (the review of
/// 2026-12-27, finding 3). Technique: state transition -- full with a part
/// living, then with none. Oracle: the parts' places and the bytes, all
/// zero.
#[test]
fn a_region_no_part_of_which_lives_is_cut_again_from_its_start() {
    let mut remainder = Remainder::new(laid(REGION));
    let mut whole = remainder.take(REGION, ALIGNMENT).expect("the whole region");
    whole.bytes_mut().fill(0x5a);
    let start = whole.address();
    assert!(
        remainder.take(1, ALIGNMENT).is_none(),
        "full, a part living"
    );
    drop(whole);
    let again = remainder.take(ALIGNMENT, ALIGNMENT).expect("cut again");
    assert_eq!(again.address(), start);
    assert!(again.bytes().iter().all(|byte| *byte == 0));
    let next = remainder.take(1, ALIGNMENT).expect("after it");
    assert_eq!(next.address(), start + ALIGNMENT);
}

/// A secret longer than any memory there is is refused as one the kernel
/// could not make, before the kernel is asked: its length rounded to whole
/// pages overflows.
#[test]
fn a_secret_too_long_for_any_memory_is_unmade() {
    assert!(matches!(
        Secret::new(usize::MAX),
        Err(Error::Unmade {
            length: usize::MAX,
            ..
        })
    ));
    // Whole pages, but past the longest file: the file is refused its
    // length, which no errno says.
    let page = super::page_size().expect("the page size");
    let pages = usize::MAX / page * page;
    assert!(matches!(
        Secret::new(pages),
        Err(Error::Unmade {
            source: Errno::IO,
            ..
        })
    ));
}

/// The two mappings of a region refused, each said by the kernel's errno,
/// the reservation given back: a reservation larger than the address space
/// (`ENOMEM`), and the shared, writable mapping over it refused by a file
/// opened only to be read (`EACCES`). The second file is no secret memory,
/// which `Region::map` asks of its callers: the kernel refuses it before a
/// page is mapped, so nothing is read or written through it.
#[test]
fn a_region_s_mappings_refused_are_said_by_the_kernel_s_answer() {
    let page = super::page_size().expect("the page size");
    let secret = crate::raw::memory::memfd_secret().expect("secret memory");
    let vast = std::num::NonZeroUsize::new(usize::MAX / 2 / page * page).expect("pages");
    assert_eq!(
        Region::map(std::os::fd::AsFd::as_fd(&secret), vast, page).err(),
        Some(Errno::NOMEM)
    );
    let read_only =
        std::fs::File::open(std::env::current_exe().expect("this program")).expect("opened");
    let one = std::num::NonZeroUsize::new(page).expect("a page");
    assert_eq!(
        Region::map(std::os::fd::AsFd::as_fd(&read_only), one, page).err(),
        Some(Errno::ACCESS)
    );
}

/// What the kernel says of a region's pages: the secret memory file
/// (`secretmem`), shared, readable and writable, its every page made
/// (`Rss` the region's length), left out of a core dump (`dd`) and of a
/// forked child (`dc`); a page that nothing may touch on either side
/// (`---p`); and the secret memory gone from the process's map once the
/// region goes.
///
/// Verifies: SC-17
#[test]
fn a_region_is_secret_memory_between_two_untouchable_pages_and_goes_whole() {
    let region = laid(1);
    let (reserved, span) = region.reserved();
    let page = super::page_size().expect("a page size");
    assert_eq!(span, region.length() + 2 * page);
    assert_eq!(region.address(), reserved + page);
    let secret = mapping(region.address()).expect("the secret memory's mapping");
    assert!(
        secret[0].contains(" rw-s ") && secret[0].contains("secretmem"),
        "{secret:?}"
    );
    let flags = secret.last().expect("its flags");
    for flag in [" dd", " dc"] {
        assert!(flags.contains(flag), "{flag} not in {flags}");
    }
    let resident = format!("Rss: {} kB", region.length() / 1024);
    assert!(
        secret
            .iter()
            .any(|line| line.split_whitespace().collect::<Vec<_>>().join(" ") == resident),
        "{resident} not in {secret:?}"
    );
    for guard in [reserved, region.address() + region.length()] {
        let lines = mapping(guard).expect("a guard page");
        assert!(lines[0].contains(" ---p "), "{lines:?}");
        assert!(
            lines.last().expect("its flags").contains(" dc"),
            "{lines:?}"
        );
    }
    // The secret memory file, by its inode: no other mapping is of it, and
    // its number is never given to another while this test runs. Its
    // reservation's addresses are no oracle once it goes -- another
    // thread's mapping may be laid there at once.
    let inode = secret[0]
        .split_whitespace()
        .nth(4)
        .expect("an inode")
        .to_owned();
    let of_the_file = || {
        std::fs::read_to_string("/proc/self/maps")
            .expect("the map")
            .lines()
            .filter(|line| {
                line.contains("secretmem") && line.split_whitespace().nth(4) == Some(&inode)
            })
            .count()
    };
    assert_eq!(of_the_file(), 1);
    drop(region);
    // One `munmap` of the whole reservation, its guard pages with it: the
    // secret memory, mapped over its middle, is gone with them.
    assert_eq!(of_the_file(), 0, "the secret memory is still mapped");
}

/// Root's way into a process's memory, `/proc/<pid>/mem`, reads none of a
/// secret, while the same bytes in ordinary memory are read back whole: the
/// kernel refuses (EIO) what is not in its map. The oracle is the control
/// copy on the heap.
#[test]
fn a_secret_is_not_read_through_the_process_s_memory_file() {
    let mut secret = Secret::new(32).expect("secret memory");
    secret.bytes_mut().copy_from_slice(&[0x5a; 32]);
    let control = [0x5a_u8; 32];
    let read_at = |address: usize| {
        let mut memory = std::fs::File::open("/proc/self/mem").expect("the memory file");
        memory
            .seek(SeekFrom::Start(u64::try_from(address).expect("an offset")))
            .expect("sought");
        let mut read = [0_u8; 32];
        memory.read_exact(&mut read).map(|()| read)
    };
    assert_eq!(read_at(control.as_ptr().addr()).expect("read"), [0x5a; 32]);
    let refused = read_at(secret.bytes().as_ptr().addr()).expect_err("refused");
    assert_eq!(refused.raw_os_error(), Some(Errno::IO.raw_os_error()));
}

/// What the kernel answered is said by what it means: the call missing or
/// filtered out, the memory-lock limit, and any other answer as it was
/// given (equivalence classes of the answers of `memfd_secret`, `ftruncate`
/// and `mmap`).
#[test]
fn every_answer_of_the_kernel_is_said_by_what_it_means() {
    assert_eq!(
        Error::Unoffered(Errno::NOSYS).to_string(),
        "the kernel offers this program no secret memory (memfd_secret(2): Linux 5.14 or newer, secretmem.enable=1, and the call allowed by the program's system call filter)"
    );
    assert_eq!(
        Error::Unlocked { length: REGION }.to_string(),
        "the memory-lock limit (RLIMIT_MEMLOCK) of the program or its user leaves no room for 4096 more bytes of secret memory"
    );
    let unmade = Error::Unmade {
        length: 3,
        source: Errno::NOMEM,
    };
    assert_eq!(
        unmade.to_string(),
        "the kernel could not make 3 bytes of secret memory"
    );
    assert_eq!(
        std::error::Error::source(&unmade).map(ToString::to_string),
        Some(Errno::NOMEM.to_string())
    );
    for (errno, said) in [
        (Errno::NOSYS, Error::Unoffered(Errno::NOSYS)),
        (Errno::PERM, Error::Unoffered(Errno::PERM)),
        (
            Errno::MFILE,
            Error::Unmade {
                length: 3,
                source: Errno::MFILE,
            },
        ),
    ] {
        assert_eq!(super::unoffered(errno, 3), said);
    }
    for (errno, said) in [
        (Errno::AGAIN, Error::Unlocked { length: 4096 }),
        (Errno::FAULT, Error::Unlocked { length: 4096 }),
        (
            Errno::NOMEM,
            Error::Unmade {
                length: 3,
                source: Errno::NOMEM,
            },
        ),
    ] {
        assert_eq!(super::unlocked(errno, 3, 4096), said);
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Any secrets, of any lengths, made one after another, hold what was
    /// written to each and nothing of another's: the oracle is the pattern
    /// each was filled with.
    #[test]
    fn any_secrets_hold_their_own_bytes_alone(
        lengths in proptest::collection::vec(0usize..2 * REGION, 1..24),
    ) {
        let mut secrets: Vec<Secret> = Vec::new();
        for (index, length) in lengths.iter().enumerate() {
            let mut secret = Secret::new(*length).expect("secret memory");
            prop_assert!(secret.bytes().iter().all(|byte| *byte == 0));
            secret.bytes_mut().fill(u8::try_from(index).expect("small"));
            secrets.push(secret);
        }
        for (index, secret) in secrets.iter().enumerate() {
            let byte = u8::try_from(index).expect("small");
            prop_assert!(secret.bytes().iter().all(|kept| *kept == byte));
        }
    }
}

/// The kernel's map of all memory in pages of each size, as
/// `/proc/meminfo` says it (`DirectMap4k`, `DirectMap2M`, `DirectMap1G`),
/// in kibibytes.
fn direct_map() -> [u64; 3] {
    let said = std::fs::read_to_string("/proc/meminfo").expect("the memory's record");
    ["DirectMap4k:", "DirectMap2M:", "DirectMap1G:"].map(|field| {
        said.lines()
            .find_map(|line| line.strip_prefix(field))
            .and_then(|rest| rest.split_whitespace().next())
            .map_or(0, |kib| kib.parse().expect("a count"))
    })
}

/// Measurement 0446: what a region of secret memory costs to lay and give
/// back -- `memfd_secret`, its length, the guarded mapping, its page made
/// and taken out of the kernel's direct map, and all of it unmapped -- by
/// the clock, in rounds of a hundred, one after another; and what holding
/// regions does to the direct map, read before, while 512 are held and
/// after they went.
#[test]
#[ignore = "a measurement: run it with --ignored when what secret memory costs a program is in question (measurement 0446)"]
fn what_a_region_costs_measured() {
    const ROUNDS: usize = 20;
    const EACH: u32 = 100;
    // One region first, so that the first round pays nothing once.
    drop(laid(REGION));
    let mut rounds: Vec<u128> = (0..ROUNDS)
        .map(|_| {
            let started = std::time::Instant::now();
            for _ in 0..EACH {
                drop(laid(REGION));
            }
            started.elapsed().as_nanos() / u128::from(EACH)
        })
        .collect();
    rounds.sort_unstable();
    println!(
        "a region laid and given back, ns: least {}, median {}, most {} ({ROUNDS} rounds of {EACH})",
        rounds.first().expect("rounds"),
        rounds.get(ROUNDS / 2).expect("rounds"),
        rounds.last().expect("rounds")
    );
    let before = direct_map();
    let held: Vec<Region> = (0..512).map(|_| laid(REGION)).collect();
    let holding = direct_map();
    drop(held);
    let after = direct_map();
    println!(
        "direct map, KiB in 4k, 2M and 1G pages: before {before:?}, holding 512 regions \
         {holding:?}, after {after:?}"
    );
}

/// The inode a line of `/proc/self/maps` names.
fn inode(line: &str) -> String {
    line.split_whitespace().nth(4).expect("an inode").to_owned()
}

/// Verifies: REQ-SECRETS-78. Technique: scenario, boundary. Oracle: observation.
///
/// A secret to be handed lies in a file of secret memory of its own --
/// shared, readable and writable, of an inode no shared region's is --,
/// and the side that takes it reads it whole; a secret of
/// [`LONGEST_HANDED`] bytes is handed, one byte more is refused, and is
/// never taken.
#[test]
fn a_handed_secret_lies_in_a_file_of_its_own_and_is_taken_whole() {
    let mut handed = Handed::new(32).expect("secret memory");
    handed.bytes_mut().copy_from_slice(&[0x5a; 32]);
    let lines = mapping(handed.bytes_mut().as_ptr().addr()).expect("its mapping");
    assert!(
        lines[0].contains(" rw-s ") && lines[0].contains("secretmem"),
        "{lines:?}"
    );
    let shared = Secret::new(8).expect("secret memory");
    let other = mapping(shared.bytes().as_ptr().addr()).expect("the shared region");
    assert_ne!(inode(&lines[0]), inode(&other[0]), "a file of its own");
    let mut into = [0_u8; 32];
    take_handed(
        handed
            .descriptor()
            .try_clone_to_owned()
            .expect("its descriptor"),
        &mut into,
    )
    .expect("taken");
    assert_eq!(into, [0x5a; 32]);
    let mut longest = Handed::new(LONGEST_HANDED).expect("the longest");
    longest.bytes_mut().fill(3);
    let mut whole = vec![0_u8; LONGEST_HANDED];
    take_handed(
        longest
            .descriptor()
            .try_clone_to_owned()
            .expect("its descriptor"),
        &mut whole,
    )
    .expect("taken");
    assert!(whole.iter().all(|byte| *byte == 3));
    assert!(matches!(
        Handed::new(LONGEST_HANDED + 1),
        Err(Error::Unmade {
            length,
            source: Errno::INVAL
        }) if length == LONGEST_HANDED + 1
    ));
    let mut past = vec![0_u8; LONGEST_HANDED + 1];
    let refused = take_handed(
        longest
            .descriptor()
            .try_clone_to_owned()
            .expect("its descriptor"),
        &mut past,
    )
    .expect_err("past the longest");
    assert_eq!(
        refused,
        Unhanded::Length {
            found: u64::try_from(REGION).expect("a length"),
            expected: 0,
            length: LONGEST_HANDED + 1
        }
    );
    assert!(past.iter().all(|byte| *byte == 0), "nothing read");
}

/// Verifies: REQ-SECRETS-78. Technique: scenario. Oracle: observation.
///
/// A record kept in a service's file descriptor store is read at each start
/// its unit is handed it, and left whole by every read -- held to secret
/// memory and to its length as a take is -- until it is taken; an ordinary
/// file is refused before a byte is read (the SSH host key agent's record,
/// the coordinator's ruling on speed-r15 D-1 (a), 2026-12-31).
#[test]
fn a_kept_record_is_read_at_every_start_and_left_whole() {
    let mut handed = Handed::new(48).expect("secret memory");
    handed.bytes_mut().copy_from_slice(&[0x3c; 48]);
    for _ in 0..3 {
        let mut into = [0_u8; 48];
        let descriptor = handed.descriptor().try_clone_to_owned().expect("again");
        read_kept(descriptor, &mut into).expect("read");
        assert_eq!(into, [0x3c; 48]);
    }
    let mut other = [0_u8; 32];
    let descriptor = handed.descriptor().try_clone_to_owned().expect("again");
    assert_eq!(
        read_kept(descriptor, &mut other),
        Err(Unhanded::Said {
            said: 48,
            length: 32
        })
    );
    assert_eq!(other, [0; 32], "nothing read");
    let mut taken = [0_u8; 48];
    let descriptor = handed.descriptor().try_clone_to_owned().expect("again");
    take_handed(descriptor, &mut taken).expect("taken at last");
    assert_eq!(taken, [0x3c; 48]);
    let ordinary = std::fs::File::open("/proc/self/maps").expect("an ordinary file");
    let mut into = [0_u8; 48];
    assert_eq!(
        read_kept(ordinary.into(), &mut into),
        Err(Unhanded::Ordinary(0x9fa0))
    );
}

/// Verifies: REQ-SECRETS-78. Technique: partition. Oracle: observation.
///
/// A handed file is taken once, for the length it says alone and only
/// where it is secret memory of the length a secret of that length is
/// handed in; a refused take reads and wipes nothing, and the side that
/// hands it never wipes it.
#[test]
fn a_handed_secret_is_taken_once_for_its_own_length_alone() {
    let mut handed = Handed::new(32).expect("secret memory");
    handed.bytes_mut().copy_from_slice(&[0x5a; 32]);
    let mut into = [0_u8; 32];
    let descriptor = handed
        .descriptor()
        .try_clone_to_owned()
        .expect("its descriptor");
    take_handed(descriptor, &mut into).expect("taken");
    assert_eq!(into, [0x5a; 32]);
    // Taken once: the taker wiped it, its length among it.
    let mut again = [0_u8; 32];
    let descriptor = handed.descriptor().try_clone_to_owned().expect("again");
    assert_eq!(
        take_handed(descriptor, &mut again),
        Err(Unhanded::Said {
            said: 0,
            length: 32
        })
    );
    // A secret taken for another length than the file says, within the same
    // page, is refused and nothing read or wiped; and the side that hands
    // it never wipes it: dropped, the file still holds it for its taker.
    let mut other = Handed::new(32).expect("secret memory");
    other.bytes_mut().fill(1);
    let descriptor = other.descriptor().try_clone_to_owned().expect("kept");
    let mut longer = [0_u8; 64];
    let refused = take_handed(
        descriptor.try_clone().expect("a second descriptor"),
        &mut longer,
    );
    assert_eq!(
        refused,
        Err(Unhanded::Said {
            said: 32,
            length: 64
        })
    );
    assert_eq!(longer, [0; 64], "nothing read");
    // A file of secret memory longer than one a secret of its length is
    // handed in -- two pages, which no hand-over makes -- refused by its
    // length before it is mapped.
    let (longer_file, _region) = super::laid(2 * REGION).expect("secret memory");
    let mut short = [0_u8; 32];
    assert_eq!(
        take_handed(longer_file.into(), &mut short),
        Err(Unhanded::Length {
            found: u64::try_from(2 * REGION).expect("a length"),
            expected: u64::try_from(REGION).expect("a length"),
            length: 32
        })
    );
    drop(other);
    let mut kept = [0_u8; 32];
    take_handed(descriptor, &mut kept).expect("taken after its sender let go");
    assert_eq!(kept, [1; 32]);
    // A file of another file system: refused before anything is mapped.
    let ordinary = std::fs::File::open("/proc/self/maps").expect("an ordinary file");
    assert_eq!(
        take_handed(ordinary.into(), &mut kept),
        Err(Unhanded::Ordinary(0x9fa0))
    );
}

/// Verifies: REQ-SECRETS-78. Technique: partition. Oracle: specification.
///
/// Every refusal of a file handed over says what it was: on another file
/// system, of another length, unread, or no room for it.
#[test]
fn every_refusal_of_a_file_handed_over_says_what_it_was() {
    assert_eq!(
        Unhanded::Ordinary(0x0102_1994).to_string(),
        "the file handed over is no secret memory: it is on a file system of the magic number 0x1021994, where memfd_secret(2)'s is 0x5345434d"
    );
    assert_eq!(
        Unhanded::Length {
            found: 8192,
            expected: 4096,
            length: 32
        }
        .to_string(),
        "the file handed over is 8192 bytes long, where one that holds a secret of 32 bytes is 4096"
    );
    assert_eq!(
        Unhanded::Said {
            said: 0,
            length: 32
        }
        .to_string(),
        "the file handed over says it holds a secret of 0 bytes, where one of 32 is taken: none is a file taken before"
    );
    assert_eq!(
        Unhanded::Unread(Errno::IO).to_string(),
        "the file handed over could not be read"
    );
    assert_eq!(
        Unhanded::from(Error::Unlocked { length: 4096 }).to_string(),
        Error::Unlocked { length: 4096 }.to_string()
    );
}

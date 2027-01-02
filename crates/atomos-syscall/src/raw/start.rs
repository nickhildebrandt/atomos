// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! What the process was handed at its start, recorded before `main`
//! (SC-21): each descriptor a variable of the environment names by its
//! number, systemd's (`sd_listen_fds(3)`) and those [`COUNTED`] counts,
//! that is open and not close-on-exec when the C library runs the
//! program's first initialiser -- with the file it is open on --, so that
//! `io::take_inherited` and `io::take_counted` take only those.

use core::ffi::{CStr, c_char, c_int};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};

use super::zeroed;

/// How many descriptors the record holds; a start that hands more is
/// recorded as overflowed, and nothing beyond is taken.
pub(crate) const CAPACITY: usize = 64;

/// The lowest number a process is handed beyond its standard streams.
const START: c_int = 3;

/// The variable a program's parent counts the descriptors it hands from
/// [`START`] on by (`io::COUNTED`).
pub(crate) const COUNTED: &str = "ATOMOS_HANDED";

/// The file a descriptor is open on: its device and inode, as `fstat(2)`
/// says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Identity {
    /// `st_dev`.
    device: u64,
    /// `st_ino`.
    inode: u64,
}

/// The numbers recorded, each with its file, in fixed room: written on the
/// one thread before `main`, read after.
struct Record {
    numbers: [AtomicI32; CAPACITY],
    devices: [AtomicU64; CAPACITY],
    inodes: [AtomicU64; CAPACITY],
    count: AtomicUsize,
    overflowed: AtomicBool,
}

impl Record {
    /// A record of nothing.
    const fn new() -> Self {
        Self {
            numbers: [const { AtomicI32::new(-1) }; CAPACITY],
            devices: [const { AtomicU64::new(0) }; CAPACITY],
            inodes: [const { AtomicU64::new(0) }; CAPACITY],
            count: AtomicUsize::new(0),
            overflowed: AtomicBool::new(false),
        }
    }

    /// The entries written.
    fn entries(&self) -> impl Iterator<Item = (c_int, Identity)> + '_ {
        // Ordering: Acquire -- pairs with the count's Release store in `note`: each entry
        // below the count read was written before it.
        let count = self.count.load(Ordering::Acquire);
        self.numbers
            .iter()
            .zip(&self.devices)
            .zip(&self.inodes)
            .take(count)
            .map(|((number, device), inode)| {
                // Ordering: Relaxed -- an entry below the count, which the count's Acquire
                // load above orders after its writes; it publishes nothing of its own.
                (
                    number.load(Ordering::Relaxed),
                    Identity {
                        device: device.load(Ordering::Relaxed),
                        inode: inode.load(Ordering::Relaxed),
                    },
                )
            })
    }

    /// `number`, open on `identity`, written once; one beyond the room
    /// marks the record overflowed.
    fn note(&self, number: c_int, identity: Identity) {
        if self.entries().any(|(noted, _)| noted == number) {
            return;
        }
        // Ordering: Acquire -- pairs with the count's Release store below, made by the note
        // before; the entries below `at` were written then.
        let at = self.count.load(Ordering::Acquire);
        let room = self
            .numbers
            .get(at)
            .zip(self.devices.get(at))
            .zip(self.inodes.get(at));
        let Some(((noted, device), inode)) = room else {
            // Ordering: Release -- pairs with the flag's Acquire load in `recorded_in`: the
            // full record is written before the flag says it overflowed.
            self.overflowed.store(true, Ordering::Release);
            return;
        };
        // Ordering: Relaxed -- the entry's parts, which the count's Release store below
        // publishes; they publish nothing of their own.
        noted.store(number, Ordering::Relaxed);
        device.store(identity.device, Ordering::Relaxed);
        inode.store(identity.inode, Ordering::Relaxed);
        // Ordering: Release -- pairs with the count's Acquire loads in `entries` and here:
        // the entry stored above is written before the count that takes it in.
        self.count.store(at.saturating_add(1), Ordering::Release);
    }

    /// Whether the record holds `number`, open on `identity`.
    fn holds(&self, number: c_int, identity: Identity) -> bool {
        self.entries().any(|entry| entry == (number, identity))
    }
}

/// What the record says of a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Recorded {
    /// Handed at the start: open then, on the file it is open on now.
    Handed,
    /// Not open at the start, close-on-exec then, or open on another file
    /// now.
    Not,
    /// Not recorded, and the start handed more than the record holds.
    Overflowed,
}

/// The process's record, which the C library's call of [`RECORD_AT_START`]
/// writes.
static RECORD: Record = Record::new();

/// The program's first initialiser: an executable's `.preinit_array`,
/// which glibc calls before any shared library's constructor and before
/// any of the program's `.init_array` -- the standard library's among them
/// --, with the arguments `main` is given (`argc`, `argv`, `envp`).
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[used]
// SAFETY: SC-21 -- the section of an executable's first initialisers, which
// holds pointers to functions of the C calling convention that take what
// `main` takes and return nothing: this one's, and nothing else.
#[unsafe(link_section = ".preinit_array")]
static RECORD_AT_START: extern "C" fn(c_int, *const *const c_char, *const *const c_char) =
    record_at_start;

/// [`RECORD`] written from the environment glibc hands the program's
/// initialisers. System calls and reads of the C library's arrays alone:
/// no allocation, nothing of the standard library's, no panic. Nothing of
/// Rust calls it: [`RECORD_AT_START`] names it for the C library alone.
extern "C" fn record_at_start(
    _count: c_int,
    _arguments: *const *const c_char,
    environment: *const *const c_char,
) {
    // SAFETY: SC-21 -- the C library alone calls this, once, with the
    // `envp` it hands `main`, before any other code of the program runs.
    let variables = unsafe { Variables::new(environment) };
    note_start(&RECORD, variables, super::process::getpid(), probed);
}

/// The variables of an environment vector, each `NAME=value` as bytes.
struct Variables {
    next: *const *const c_char,
}

impl Variables {
    /// The variables `environment` holds.
    ///
    /// # Safety
    ///
    /// `environment` is null, or a vector of pointers to NUL-ended strings
    /// ended by a null pointer, which lives and is not changed for as long
    /// as the value and what it yields are used.
    // SAFETY: SC-21 -- the walk reads what `environment` points to, which
    // its callers hold as the section above says.
    unsafe fn new(environment: *const *const c_char) -> Self {
        Self { next: environment }
    }
}

impl Iterator for Variables {
    type Item = &'static [u8];

    fn next(&mut self) -> Option<Self::Item> {
        if self.next.is_null() {
            return None;
        }
        // SAFETY: SC-21 -- `next` points into the vector `new` was given,
        // at or before its null pointer, which ends the walk.
        let variable = unsafe { *self.next };
        if variable.is_null() {
            self.next = core::ptr::null();
            return None;
        }
        // SAFETY: SC-21 -- an element before the null pointer, so one
        // more is within the vector.
        self.next = unsafe { self.next.add(1) };
        // SAFETY: SC-21 -- a NUL-ended string of the environment, which
        // nothing changes before `main`.
        Some(unsafe { CStr::from_ptr(variable) }.to_bytes())
    }
}

/// `number`'s file, where it is open and not close-on-exec.
fn probed(number: c_int) -> Option<Identity> {
    // SAFETY: SC-16 -- an integer, which the kernel looks up in the
    // process's table and answers `EBADF` for where nothing is open; the
    // command changes nothing.
    let flags = unsafe { libc::fcntl(number, libc::F_GETFD) };
    if flags < 0 || flags & libc::FD_CLOEXEC != 0 {
        return None;
    }
    let mut status: libc::stat = zeroed();
    // SAFETY: SC-16 for the number; SC-4 -- a `struct stat` the call
    // writes, read only once it succeeded.
    if unsafe { libc::fstat(number, &raw mut status) } != 0 {
        return None;
    }
    Some(Identity {
        device: status.st_dev,
        inode: status.st_ino,
    })
}

/// A variable's value as a decimal number, where it is one an `i32` holds:
/// ASCII digits alone, no sign and no space. The one reading of a number a
/// parent hands over in the environment, by the record of the start and by
/// the take (`io::take_inherited`, `io::take_counted`) alike, and of a
/// kernel's release (`seccomp::release_of`).
pub(crate) fn decimal(value: &[u8]) -> Option<c_int> {
    if value.is_empty() {
        return None;
    }
    value.iter().try_fold(0_i32, |number, &digit| {
        let digit = c_int::from(digit.checked_sub(b'0').filter(|&digit| digit <= 9)?);
        number.checked_mul(10)?.checked_add(digit)
    })
}

/// `record` written from `variables`: each number a variable names, from
/// 3 on, [`COUNTED`]'s count of them from 3 on, and -- where `LISTEN_PID`
/// is `ours` -- `LISTEN_FDS` of them from 3 on, where `probe` finds it open
/// and not close-on-exec. A count beyond the record's room marks it
/// overflowed.
fn note_start<'a>(
    record: &Record,
    variables: impl Iterator<Item = &'a [u8]>,
    ours: c_int,
    probe: impl Fn(c_int) -> Option<Identity>,
) {
    let note = |number: c_int| {
        if let Some(identity) = probe(number) {
            record.note(number, identity);
        }
    };
    let (mut listening_pid, mut listening_count, mut counted) = (None, None, None);
    for variable in variables {
        let Some(equals) = variable.iter().position(|&byte| byte == b'=') else {
            continue;
        };
        let (name, value) = variable.split_at(equals);
        let Some(number) = value.get(1..).and_then(decimal) else {
            continue;
        };
        match name {
            b"LISTEN_PID" => listening_pid = Some(number),
            b"LISTEN_FDS" => listening_count = Some(number),
            _ if name == COUNTED.as_bytes() => counted = Some(number),
            _ if number >= START => note(number),
            _ => {}
        }
    }
    let systemd = listening_count.filter(|_| listening_pid == Some(ours));
    for count in [counted, systemd].into_iter().flatten() {
        if usize::try_from(count).is_ok_and(|count| count <= CAPACITY) {
            (START..START.saturating_add(count)).for_each(note);
        } else {
            // Ordering: Release -- pairs with the flag's Acquire load in `recorded_in`: what
            // was noted before is written before the flag says the record overflowed.
            record.overflowed.store(true, Ordering::Release);
        }
    }
}

/// What a record of a start holds of `variables` for the process `ours`,
/// where `open` says which numbers are open and not close-on-exec, each on
/// a file of its own: the numbers noted, in order, and whether the start
/// handed more than it holds. [`note_start`] on a record of its own, no
/// descriptor looked at, for `io::handed_at_start`.
pub(crate) fn noted<'a>(
    variables: impl Iterator<Item = &'a [u8]>,
    ours: c_int,
    open: impl Fn(c_int) -> bool,
) -> (Vec<c_int>, bool) {
    let record = Record::new();
    note_start(&record, variables, ours, |number| {
        open(number).then(|| Identity {
            device: 0,
            inode: u64::from(number.unsigned_abs()),
        })
    });
    let numbers = record.entries().map(|(number, _)| number).collect();
    // Ordering: Acquire -- pairs with the flag's Release stores, which `note_start` makes.
    (numbers, record.overflowed.load(Ordering::Acquire))
}

/// What the record of the process's start says of `number` now.
pub(crate) fn recorded(number: c_int) -> Recorded {
    // The initialiser named, so that the object that holds it is linked
    // into every program that takes what it was handed.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    core::hint::black_box(&RECORD_AT_START);
    recorded_in(&RECORD, number, probed(number))
}

/// What `record` says of `number`, open on `now`.
fn recorded_in(record: &Record, number: c_int, now: Option<Identity>) -> Recorded {
    match now {
        Some(identity) if record.holds(number, identity) => Recorded::Handed,
        // Ordering: Acquire -- pairs with the flag's Release stores in `Record::note` and
        // `note_start`.
        _ if record.overflowed.load(Ordering::Acquire) => Recorded::Overflowed,
        _ => Recorded::Not,
    }
}

#[cfg(test)]
mod tests {
    use core::ffi::{c_char, c_int};
    use core::sync::atomic::Ordering;

    use super::{Identity, Record, Recorded, Variables, decimal, note_start, recorded_in};

    /// A file of `inode` on device 1.
    const fn file(inode: u64) -> Identity {
        Identity { device: 1, inode }
    }

    /// The record `variables` leave, with `open` the numbers open and not
    /// close-on-exec, each on the file of its number, and this process 7.
    fn started(variables: &[&str], open: &[c_int]) -> Record {
        let record = Record::new();
        let probe = |number: c_int| {
            open.contains(&number)
                .then(|| file(u64::try_from(number).expect("a number from 3 on")))
        };
        note_start(
            &record,
            variables.iter().map(|variable| variable.as_bytes()),
            7,
            probe,
        );
        record
    }

    /// The numbers `record` holds, in their order.
    fn numbers(record: &Record) -> Vec<c_int> {
        record.entries().map(|(number, _)| number).collect()
    }

    /// Technique: partition (a variable naming an open number, one naming
    /// a closed one, one naming a standard stream, one no number, one with
    /// no `=`, a number beyond an `i32`); oracle: SC-21 as worded -- every
    /// number from 3 on that a variable names and that is open and not
    /// close-on-exec is recorded with its file, and nothing else.
    ///
    /// Verifies: SC-21
    #[test]
    fn a_number_a_variable_names_is_recorded_where_it_is_open_at_the_start() {
        let record = started(
            &[
                "WAYLAND_SOCKET=5",
                "ATOMOS_LOGIN_SOCKET=6",
                "SHLVL=2",
                "COLUMNS=80",
                "HOME=/home/someone",
                "EMPTY=",
                "NOEQUALS",
                "HUGE=99999999999",
                "SIGNED=-4",
                "TWICE=5",
            ],
            &[2, 5, 9],
        );
        assert_eq!(numbers(&record), [5]);
        assert!(record.holds(5, file(5)));
        // Ordering: Acquire -- pairs with the flag's Release stores, which `note_start` makes.
        assert!(!record.overflowed.load(Ordering::Acquire));
    }

    /// Technique: partition (`LISTEN_PID` this process's or another's, or
    /// none; `LISTEN_FDS` nought, three with one closed, beyond the record,
    /// no number); oracle: `sd_listen_fds(3)` -- the count is the process's
    /// only where `LISTEN_PID` names it -- and the record's room.
    ///
    /// Verifies: SC-21
    #[test]
    fn systemd_s_count_is_recorded_for_this_process_alone_and_within_the_room() {
        let ours = started(&["LISTEN_FDS=3", "LISTEN_PID=7"], &[3, 5]);
        assert_eq!(numbers(&ours), [3, 5]);
        let another = started(&["LISTEN_PID=8", "LISTEN_FDS=3"], &[3, 4, 5]);
        assert_eq!(numbers(&another), Vec::<c_int>::new());
        let unnamed = started(&["LISTEN_FDS=3"], &[3, 4, 5]);
        assert_eq!(numbers(&unnamed), Vec::<c_int>::new());
        let none = started(&["LISTEN_PID=7", "LISTEN_FDS=0"], &[3]);
        assert_eq!(numbers(&none), Vec::<c_int>::new());
        let malformed = started(&["LISTEN_PID=7", "LISTEN_FDS=two"], &[3]);
        assert_eq!(numbers(&malformed), Vec::<c_int>::new());
        let beyond = started(&["LISTEN_PID=7", "LISTEN_FDS=65"], &[3]);
        assert_eq!(numbers(&beyond), Vec::<c_int>::new());
        // Ordering: Acquire -- pairs with the flag's Release stores, which `note_start` makes.
        assert!(beyond.overflowed.load(Ordering::Acquire));
        let full: Vec<c_int> = (3..67).collect();
        let whole = started(&["LISTEN_PID=7", "LISTEN_FDS=64"], &full);
        assert_eq!(numbers(&whole), full);
        // Ordering: Acquire -- pairs with the flag's Release stores, which `note_start` makes.
        assert!(!whole.overflowed.load(Ordering::Acquire));
    }

    /// Technique: partition ([`COUNTED`] alone, beside systemd's count for
    /// another process, nought, beyond the record, no number); oracle: SC-21
    /// as worded -- the count is the program's whatever process it names,
    /// for it names none -- and the record's room.
    ///
    /// Verifies: SC-21
    #[test]
    fn a_parent_s_count_is_recorded_within_the_room() {
        let counted = started(&["ATOMOS_HANDED=3"], &[3, 5, 6]);
        assert_eq!(numbers(&counted), [3, 5]);
        let beside = started(
            &["LISTEN_PID=8", "LISTEN_FDS=4", "ATOMOS_HANDED=1"],
            &[3, 4],
        );
        assert_eq!(numbers(&beside), [3]);
        let none = started(&["ATOMOS_HANDED=0"], &[3]);
        assert_eq!(numbers(&none), Vec::<c_int>::new());
        let malformed = started(&["ATOMOS_HANDED=all"], &[3]);
        assert_eq!(numbers(&malformed), Vec::<c_int>::new());
        let beyond = started(&["ATOMOS_HANDED=65"], &[3]);
        assert_eq!(numbers(&beyond), Vec::<c_int>::new());
        // Ordering: Acquire -- pairs with the flag's Release stores, which `note_start` makes.
        assert!(beyond.overflowed.load(Ordering::Acquire));
    }

    /// Technique: boundary (the record full, then one more; a number noted
    /// twice); oracle: the record's room -- 64 entries, one per number --
    /// and the overflow it says.
    ///
    /// Verifies: SC-21
    #[test]
    fn a_full_record_says_it_overflowed_and_a_number_is_noted_once() {
        let record = Record::new();
        for number in 3..67 {
            record.note(number, file(1));
        }
        record.note(3, file(2));
        // Ordering: Acquire -- pairs with the flag's Release store in `Record::note`.
        assert!(!record.overflowed.load(Ordering::Acquire));
        assert!(record.holds(3, file(1)));
        record.note(67, file(1));
        // Ordering: Acquire -- pairs with the flag's Release store in `Record::note`.
        assert!(record.overflowed.load(Ordering::Acquire));
        assert_eq!(
            recorded_in(&record, 67, Some(file(1))),
            Recorded::Overflowed
        );
        assert_eq!(recorded_in(&record, 66, Some(file(1))), Recorded::Handed);
    }

    /// Technique: partition (a number recorded on its file, on another
    /// file now, not recorded, closed now); oracle: SC-21 -- a number is
    /// handed only where it is open now on the file it was open on at the
    /// start.
    ///
    /// Verifies: SC-11, SC-21
    #[test]
    fn a_number_is_handed_only_where_it_is_open_on_the_file_of_the_start() {
        let record = started(&["WAYLAND_SOCKET=4"], &[4]);
        assert_eq!(recorded_in(&record, 4, Some(file(4))), Recorded::Handed);
        assert_eq!(recorded_in(&record, 4, Some(file(9))), Recorded::Not);
        assert_eq!(
            recorded_in(
                &record,
                4,
                Some(Identity {
                    device: 2,
                    inode: 4
                })
            ),
            Recorded::Not
        );
        assert_eq!(recorded_in(&record, 5, Some(file(5))), Recorded::Not);
        assert_eq!(recorded_in(&record, 4, None), Recorded::Not);
    }

    /// Technique: partition (digits alone, a sign, an empty value, a
    /// letter, the largest `i32` and one beyond it); oracle: the decimal
    /// numbers an `i32` holds, as `str::parse` reads them without a sign.
    ///
    /// Verifies: SC-21
    #[test]
    fn a_value_is_a_number_where_it_is_decimal_digits_an_i32_holds() {
        assert_eq!(decimal(b"0"), Some(0));
        assert_eq!(decimal(b"0042"), Some(42));
        assert_eq!(decimal(b"2147483647"), Some(i32::MAX));
        assert_eq!(decimal(b"2147483648"), None);
        assert_eq!(decimal(b""), None);
        assert_eq!(decimal(b"+3"), None);
        assert_eq!(decimal(b"-3"), None);
        assert_eq!(decimal(b"3a"), None);
        assert_eq!(decimal(b" 3"), None);
    }

    /// Technique: oracle comparison (the environment vector walked against
    /// the strings it was built of, a null vector); oracle: `environ(7)` --
    /// pointers to NUL-ended strings, ended by a null pointer.
    ///
    /// Verifies: SC-21
    #[test]
    fn an_environment_vector_is_walked_to_its_null_pointer() {
        let strings = [c"A=1", c"WAYLAND_SOCKET=3", c"B="];
        let vector: Vec<*const c_char> = strings
            .iter()
            .map(|string| string.as_ptr())
            .chain([core::ptr::null()])
            .collect();
        // SAFETY: SC-21 -- the vector of the strings above, ended by a null
        // pointer, both living to the end of the test.
        let walked: Vec<&[u8]> = unsafe { Variables::new(vector.as_ptr()) }.collect();
        assert_eq!(walked, [&b"A=1"[..], b"WAYLAND_SOCKET=3", b"B="]);
        // SAFETY: SC-21 -- a null vector, which holds nothing.
        assert_eq!(unsafe { Variables::new(core::ptr::null()) }.count(), 0);
    }
}

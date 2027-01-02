// SPDX-License-Identifier: Apache-2.0

//! The users a process runs as, as its `/proc/<pid>/status` says them: the
//! `Uid:` line (`proc_pid_status(5)`), its real, effective, saved and file
//! system user IDs (credentials(7)), each after a tab, as the kernel's
//! `task_state` writes them. The one reader of that line: the System
//! Monitor names a process's owner by the real one, whom the kernel lets
//! signal it (kill(2)); the Console tells a program that runs with the
//! rights of the user 0 by the effective one.
//!
//! A process's name, the `Name:` line, is whoever runs it's to choose, but
//! the kernel escapes a newline in it, so no line of the file but its own
//! begins `Uid:`: the first is the kernel's.
//!
//! And the memory that is the process's own, [`private`]: its anonymous
//! pages and its shared memory resident, the `RssAnon:` and `RssShmem:`
//! lines, which the System Monitor shows a process by. Reading them takes
//! no lock of the process, as `smaps_rollup`'s proportional share takes its
//! memory map's -- a process stuck in a page fault would hold the reader
//! up -- and the file is every user's to read, where another user's
//! `smaps_rollup` is not.

/// The four user IDs of a process, in the order the `Uid:` line gives
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Uids {
    /// Whose process it is: whom the kernel lets signal it.
    pub real: u32,
    /// Whose rights its calls are checked against.
    pub effective: u32,
    /// The saved set-user-ID, which an unprivileged process may take as
    /// its effective one again.
    pub saved: u32,
    /// Whose rights its access to files is checked against.
    pub filesystem: u32,
}

/// Why a status names no users.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No line begins `Uid:`.
    #[error("the process's status has no Uid line")]
    Missing,
    /// The `Uid:` line is not four user IDs, each after a tab.
    #[error("the process's Uid line is not four user IDs, each a number after a tab")]
    Malformed,
    /// An `RssAnon:` or `RssShmem:` line is not a size in kibibytes, or one
    /// is there without the other.
    #[error("the process's RssAnon and RssShmem lines are not two sizes in kB")]
    Memory,
}

/// The users the status `input` says its process runs as.
///
/// ```
/// let uids = atomos_peer::status::read(b"Name:\tsudo\nUid:\t1000\t0\t0\t0\n")?;
/// assert_eq!((uids.real, uids.effective), (1000, 0));
/// # Ok::<(), atomos_peer::status::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::Missing`] where no line begins `Uid:`, [`Error::Malformed`]
/// where the first that does is not four user IDs, each a number of
/// decimal digits after a tab, as the kernel writes one.
pub fn read(input: &[u8]) -> Result<Uids, Error> {
    let line = input
        .split(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(b"Uid:"))
        .ok_or(Error::Missing)?;
    let fields: Vec<&[u8]> = line.split(|byte| *byte == b'\t').collect();
    // The line's own tab comes first, so the field before it is empty.
    let [before, real, effective, saved, filesystem] = fields[..] else {
        return Err(Error::Malformed);
    };
    if !before.is_empty() {
        return Err(Error::Malformed);
    }
    Ok(Uids {
        real: id(real)?,
        effective: id(effective)?,
        saved: id(saved)?,
        filesystem: id(filesystem)?,
    })
}

/// The memory the status `input` says is its process's own, in bytes: its
/// resident anonymous pages and shared memory (`RssAnon:` and `RssShmem:`,
/// each `<spaces><kibibytes> kB`, as the kernel's `task_mem` writes them);
/// none for a process without an address space, a kernel's thread, whose
/// status has neither line.
///
/// ```
/// let status = b"Name:\tbash\nRssAnon:\t    2048 kB\nRssFile:\t    4096 kB\nRssShmem:\t      16 kB\n";
/// assert_eq!(atomos_peer::status::private(status), Ok(Some((2048 + 16) << 10)));
/// # Ok::<(), atomos_peer::status::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::Memory`] where a line is not a size in kibibytes, or one of
/// them is there without the other.
pub fn private(input: &[u8]) -> Result<Option<u64>, Error> {
    let size = |key: &[u8]| {
        input
            .split(|byte| *byte == b'\n')
            .find_map(|line| line.strip_prefix(key))
            .map(|value| {
                let digits = value
                    .trim_ascii_start()
                    .strip_suffix(b" kB")
                    .ok_or(Error::Memory)?;
                if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
                    return Err(Error::Memory);
                }
                std::str::from_utf8(digits)
                    .ok()
                    .and_then(|digits| digits.parse::<u64>().ok())
                    .and_then(|kibibytes| kibibytes.checked_mul(1024))
                    .ok_or(Error::Memory)
            })
            .transpose()
    };
    match (size(b"RssAnon:")?, size(b"RssShmem:")?) {
        (Some(anonymous), Some(shared)) => {
            anonymous.checked_add(shared).map(Some).ok_or(Error::Memory)
        }
        (None, None) => Ok(None),
        _ => Err(Error::Memory),
    }
}

/// A user ID as the line writes it: decimal digits within 32 bits, no
/// zero before another digit, as the kernel's `seq_put_decimal_ull`
/// writes a number.
fn id(field: &[u8]) -> Result<u32, Error> {
    if field.is_empty()
        || !field.iter().all(u8::is_ascii_digit)
        || (field.len() > 1 && field[0] == b'0')
    {
        return Err(Error::Malformed);
    }
    std::str::from_utf8(field)
        .ok()
        .and_then(|digits| digits.parse().ok())
        .ok_or(Error::Malformed)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, Uids, private, read};

    /// A status as Linux 6.12 writes it, its `Uid:` line `uid`.
    fn status(uid: &str) -> Vec<u8> {
        format!(
            "Name:\tsudo\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t4242\nPid:\t4242\n\
             PPid:\t1\nUid:{uid}\nGid:\t1000\t1000\t1000\t1000\nGroups:\t27 1000 \n"
        )
        .into_bytes()
    }

    /// Verifies: M22.24, M22.29. Technique: partition. Oracle: specification
    /// -- `proc_pid_status(5)`: "Uid, Gid: Real, effective, saved set, and
    /// filesystem UIDs (GIDs)", the kernel's `task_state` writing each after
    /// a tab.
    #[test]
    fn the_four_users_are_read_in_the_order_the_line_gives_them() {
        assert_eq!(
            read(&status("\t1000\t0\t2\t3")),
            Ok(Uids {
                real: 1000,
                effective: 0,
                saved: 2,
                filesystem: 3,
            })
        );
        // The largest ID 32 bits hold, and the first `Uid:` line alone,
        // which is the kernel's.
        assert_eq!(
            read(b"Uid:\t4294967295\t0\t0\t0\nUid:\t1\t1\t1\t1\n").map(|uids| uids.real),
            Ok(u32::MAX)
        );
    }

    /// Verifies: M22.24, M22.29. Technique: partition, boundary. Oracle:
    /// specification -- `proc_pid_status(5)`'s line, four decimal IDs each
    /// after a tab, and nothing else.
    #[test]
    fn a_status_without_a_uid_line_of_four_ids_is_refused() {
        assert_eq!(
            read(b"Name:\tbash\nGid:\t0\t0\t0\t0\n"),
            Err(Error::Missing)
        );
        assert_eq!(read(b""), Err(Error::Missing));
        assert_eq!(
            read(b"Name:\tbash\n Uid:\t0\t0\t0\t0\n"),
            Err(Error::Missing)
        );
        for wrong in [
            "\t1000\t1000",
            "\t1000\t1000\t1000",
            "\t1000\t1000\t1000\t1000\t1000",
            "\t1000\t1000\t1000\t1000\t",
            "1000\t1000\t1000\t1000",
            "x\t1000\t1000\t1000\t1000",
            " 1000 1000 1000 1000",
            "\t1000\t\t1000\t1000",
            "\tx\t0\t0\t0",
            "\t0\t0\t0\t-1",
            "\t0\t0\t+1\t0",
            "\t0\t0\t0\t4294967296",
            "\t0\t0\t0\t01",
            "\t0\t0\t0\t0\r",
        ] {
            assert_eq!(read(&status(wrong)), Err(Error::Malformed), "{wrong:?}");
        }
    }

    /// Verifies: M22.828. Technique: partition, boundary. Oracle:
    /// specification -- `proc_pid_status(5)`: "`RssAnon`: Size of resident
    /// anonymous memory", "`RssShmem`: Size of resident shared memory
    /// (includes System V shared memory, mappings from tmpfs(5), and shared
    /// anonymous mappings)", in kB.
    #[test]
    fn a_process_s_own_memory_is_its_anonymous_and_shared_memory() {
        let with = |anonymous: &str, shared: &str| {
            format!(
                "Name:\tbash\nVmRSS:\t    6160 kB\nRssAnon:{anonymous}\n\
                 RssFile:\t    4096 kB\nRssShmem:{shared}\nUid:\t0\t0\t0\t0\n"
            )
            .into_bytes()
        };
        assert_eq!(
            private(&with("\t    2048 kB", "\t      16 kB")),
            Ok(Some((2048 + 16) << 10))
        );
        assert_eq!(private(&with("\t0 kB", "\t0 kB")), Ok(Some(0)));
        // A kernel's thread: neither line.
        assert_eq!(private(&status("\t0\t0\t0\t0")), Ok(None));
        for (anonymous, shared) in [
            ("\t2048", "\t16 kB"),
            ("\t-1 kB", "\t16 kB"),
            ("\t kB", "\t16 kB"),
            ("\t2048 kB", "\t18014398509481984 kB"),
            ("\t9007199254740992 kB", "\t9007199254740992 kB"),
        ] {
            assert_eq!(
                private(&with(anonymous, shared)),
                Err(Error::Memory),
                "{anonymous:?} {shared:?}"
            );
        }
        assert_eq!(private(b"RssAnon:\t1 kB\n"), Err(Error::Memory));
        assert_eq!(
            Error::Memory.to_string(),
            "the process's RssAnon and RssShmem lines are not two sizes in kB"
        );
        // This process has an address space.
        let own = private(&std::fs::read("/proc/self/status").expect("this process's status"))
            .expect("the kernel's own lines");
        assert!(own.is_some_and(|bytes| bytes > 0), "{own:?}");
    }

    /// Verifies: M22.24, M22.29. Technique: partition. Oracle: specification
    /// -- each refusal's words, as a service reports them.
    #[test]
    fn a_refusal_says_what_the_line_lacks() {
        assert_eq!(
            Error::Missing.to_string(),
            "the process's status has no Uid line"
        );
        assert_eq!(
            Error::Malformed.to_string(),
            "the process's Uid line is not four user IDs, each a number after a tab"
        );
    }

    /// Verifies: M22.24, M22.29. Technique: differential. Oracle: observation
    /// -- the kernel's `getuid(2)` and `geteuid(2)` of the process whose own
    /// status is read.
    #[test]
    fn this_process_s_own_status_says_the_users_the_kernel_answers() {
        let uids = read(&std::fs::read("/proc/self/status").expect("this process's status"))
            .expect("the kernel's own line");
        assert_eq!(uids.real, atomos_syscall::process::getuid().as_raw());
        assert_eq!(uids.effective, atomos_syscall::process::geteuid().as_raw());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: M22.24, M22.29. Technique: property. Oracle: relation
        /// -- four IDs written as the kernel's `task_state` writes them,
        /// after a name of any printable characters, read back as
        /// themselves.
        #[test]
        fn any_four_ids_written_as_the_kernel_writes_them_read_back(
            name in "[ -~]{0,16}",
            real in any::<u32>(),
            effective in any::<u32>(),
            saved in any::<u32>(),
            filesystem in any::<u32>(),
        ) {
            let written = format!(
                "Name:\t{name}\nUid:\t{real}\t{effective}\t{saved}\t{filesystem}\nGid:\t0\t0\t0\t0\n"
            );
            prop_assert_eq!(
                read(written.as_bytes()),
                Ok(Uids { real, effective, saved, filesystem })
            );
        }
    }
}

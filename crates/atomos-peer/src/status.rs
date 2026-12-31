// SPDX-License-Identifier: Apache-2.0

//! The users and groups a process runs as, as its `/proc/<pid>/status`
//! says them: the `Uid:` and `Gid:` lines (`proc_pid_status(5)`), each its
//! real, effective, saved and file system IDs (credentials(7)), each after
//! a tab, as the kernel's `task_state` writes them. The one reader of those
//! lines: the System Monitor names a process's owner by the real user, whom
//! the kernel lets signal it (kill(2)); the Console tells a program that
//! runs with the rights of the user 0 by the effective one; the idmap
//! service maps a person's namespace only for a process whose every user
//! and group is the caller's.
//!
//! A process's name, the `Name:` line, is whoever runs it's to choose, but
//! the kernel escapes a newline in it, so no line of the file but its own
//! begins `Uid:` or `Gid:`: the first of each is the kernel's.

/// The four IDs of one kind of a process, users or groups, in the order
/// its line gives them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ids {
    /// Whose process it is: whom the kernel lets signal it.
    pub real: u32,
    /// Whose rights its calls are checked against.
    pub effective: u32,
    /// The saved set-ID, which an unprivileged process may take as its
    /// effective one again.
    pub saved: u32,
    /// Whose rights its access to files is checked against.
    pub filesystem: u32,
}

impl Ids {
    /// Whether all four are `id`.
    #[must_use]
    pub fn all(self, id: u32) -> bool {
        [self.real, self.effective, self.saved, self.filesystem]
            .iter()
            .all(|each| *each == id)
    }
}

/// A line of the status that names a kind of IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Line {
    /// `Uid:`, the users.
    Uid,
    /// `Gid:`, the groups.
    Gid,
}

impl Line {
    /// The word the line begins with, without its colon.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Uid => "Uid",
            Self::Gid => "Gid",
        }
    }

    /// What its IDs are, in a sentence.
    const fn ids(self) -> &'static str {
        match self {
            Self::Uid => "user IDs",
            Self::Gid => "group IDs",
        }
    }
}

/// Why a status names no users or no groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No line begins with the line's word.
    #[error("the process's status has no {} line", .0.word())]
    Missing(Line),
    /// The line is not four IDs, each after a tab.
    #[error("the process's {} line is not four {}, each a number after a tab", .0.word(), .0.ids())]
    Malformed(Line),
}

/// The users the status `input` says its process runs as: its `Uid:`
/// line ([`read_line`]).
///
/// ```
/// let users = atomos_peer::status::read(b"Name:\tsudo\nUid:\t1000\t0\t0\t0\n")?;
/// assert_eq!((users.real, users.effective), (1000, 0));
/// # Ok::<(), atomos_peer::status::Error>(())
/// ```
///
/// # Errors
///
/// As [`read_line`]'s, of the `Uid:` line.
pub fn read(input: &[u8]) -> Result<Ids, Error> {
    read_line(input, Line::Uid)
}

/// The four IDs of the status `input`'s first line that begins `which`:
/// a process's users or its groups.
///
/// ```
/// use atomos_peer::status::{Line, read_line};
///
/// let groups = read_line(b"Uid:\t1000\t1000\t1000\t1000\nGid:\t100\t100\t100\t100\n", Line::Gid)?;
/// assert!(groups.all(100));
/// # Ok::<(), atomos_peer::status::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::Missing`] where no line begins with its word and a colon,
/// [`Error::Malformed`] where the first that does is not four IDs, each a
/// number of decimal digits after a tab, as the kernel writes one.
pub fn read_line(input: &[u8], which: Line) -> Result<Ids, Error> {
    let prefix = format!("{}:", which.word());
    let line = input
        .split(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(prefix.as_bytes()))
        .ok_or(Error::Missing(which))?;
    let fields: Vec<&[u8]> = line.split(|byte| *byte == b'\t').collect();
    // The line's own tab comes first, so the field before it is empty.
    let [before, real, effective, saved, filesystem] = fields[..] else {
        return Err(Error::Malformed(which));
    };
    if !before.is_empty() {
        return Err(Error::Malformed(which));
    }
    let id = |field| id(field).ok_or(Error::Malformed(which));
    Ok(Ids {
        real: id(real)?,
        effective: id(effective)?,
        saved: id(saved)?,
        filesystem: id(filesystem)?,
    })
}

/// An ID as the line writes it: decimal digits within 32 bits, no zero
/// before another digit, as the kernel's `seq_put_decimal_ull` writes a
/// number.
fn id(field: &[u8]) -> Option<u32> {
    if field.is_empty()
        || !field.iter().all(u8::is_ascii_digit)
        || (field.len() > 1 && field[0] == b'0')
    {
        return None;
    }
    std::str::from_utf8(field)
        .ok()
        .and_then(|digits| digits.parse().ok())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, Ids, Line, read, read_line};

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
        let written = status("\t1000\t0\t2\t3");
        assert_eq!(
            read(&written).expect("read"),
            Ids {
                real: 1000,
                effective: 0,
                saved: 2,
                filesystem: 3,
            }
        );
        let groups = read_line(&written, Line::Gid).expect("read");
        assert!(groups.all(1000));
        assert!(!read(&written).expect("read").all(1000));
        // The largest ID 32 bits hold, and the first line of each alone,
        // which is the kernel's.
        assert_eq!(
            read(b"Uid:\t4294967295\t0\t0\t0\nUid:\t1\t1\t1\t1\n").map(|users| users.real),
            Ok(u32::MAX)
        );
        assert_eq!(
            read_line(b"Gid:\t7\t7\t7\t7\nGid:\t1\t1\t1\t1\n", Line::Gid).map(|groups| groups.real),
            Ok(7)
        );
    }

    /// Verifies: M22.24, M22.29. Technique: partition, boundary. Oracle:
    /// specification -- `proc_pid_status(5)`'s line, four decimal IDs each
    /// after a tab, and nothing else.
    #[test]
    fn a_status_without_a_uid_line_of_four_ids_is_refused() {
        assert_eq!(
            read(b"Name:\tbash\nGid:\t0\t0\t0\t0\n"),
            Err(Error::Missing(Line::Uid))
        );
        assert_eq!(
            read_line(b"Name:\tbash\nUid:\t0\t0\t0\t0\n", Line::Gid),
            Err(Error::Missing(Line::Gid))
        );
        assert_eq!(read(b""), Err(Error::Missing(Line::Uid)));
        assert_eq!(
            read(b"Name:\tbash\n Uid:\t0\t0\t0\t0\n"),
            Err(Error::Missing(Line::Uid))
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
            assert_eq!(
                read(&status(wrong)),
                Err(Error::Malformed(Line::Uid)),
                "{wrong:?}"
            );
            let groups = format!("Uid:\t0\t0\t0\t0\nGid:{wrong}\n");
            assert_eq!(
                read_line(groups.as_bytes(), Line::Gid),
                Err(Error::Malformed(Line::Gid)),
                "{wrong:?}"
            );
        }
    }

    /// Verifies: M22.24, M22.29. Technique: partition. Oracle: specification
    /// -- each refusal's words, as a service reports them.
    #[test]
    fn a_refusal_says_what_the_line_lacks() {
        assert_eq!(
            Error::Missing(Line::Uid).to_string(),
            "the process's status has no Uid line"
        );
        assert_eq!(
            Error::Malformed(Line::Uid).to_string(),
            "the process's Uid line is not four user IDs, each a number after a tab"
        );
        assert_eq!(
            Error::Missing(Line::Gid).to_string(),
            "the process's status has no Gid line"
        );
        assert_eq!(
            Error::Malformed(Line::Gid).to_string(),
            "the process's Gid line is not four group IDs, each a number after a tab"
        );
    }

    /// Verifies: M22.24, M22.29. Technique: differential. Oracle: observation
    /// -- the kernel's `getuid(2)` and `geteuid(2)` of the process whose own
    /// status is read.
    #[test]
    fn this_process_s_own_status_says_the_users_the_kernel_answers() {
        let status = std::fs::read("/proc/self/status").expect("this process's status");
        let users = read(&status).expect("the kernel's own line");
        let groups = read_line(&status, Line::Gid).expect("the kernel's own line");
        assert_eq!(users.real, atomos_syscall::process::getuid().as_raw());
        assert_eq!(users.effective, atomos_syscall::process::geteuid().as_raw());
        assert_eq!(groups.real, atomos_syscall::process::getgid().as_raw());
        assert_eq!(
            groups.effective,
            atomos_syscall::process::getegid().as_raw()
        );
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
                Ok(Ids { real, effective, saved, filesystem })
            );
        }
    }
}

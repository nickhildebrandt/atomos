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
//! Beside it, the one reader of the `Gid:` line, the four group IDs in the
//! same form ([`gids`]), and of the `Groups:` line, the supplementary
//! groups, each after a space but the first, which follows the line's tab,
//! and a space after the last, as `task_state` writes them ([`groups`]):
//! atomos's authority decides a check by the users and groups of the
//! process it is of.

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

/// The four group IDs of a process, in the order the `Gid:` line gives
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gids {
    /// The group the process was started in.
    pub real: u32,
    /// The group its calls are checked against.
    pub effective: u32,
    /// The saved set-group-ID.
    pub saved: u32,
    /// The group its access to files is checked against.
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
    /// No line begins `Gid:`.
    #[error("the process's status has no Gid line")]
    GidMissing,
    /// The `Gid:` line is not four group IDs, each after a tab.
    #[error("the process's Gid line is not four group IDs, each a number after a tab")]
    GidMalformed,
    /// No line begins `Groups:`.
    #[error("the process's status has no Groups line")]
    GroupsMissing,
    /// The `Groups:` line is not group IDs as the kernel writes them.
    #[error(
        "the process's Groups line is not group IDs after a tab, apart by single spaces, \
         with a space after the last"
    )]
    GroupsMalformed,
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
    let [real, effective, saved, filesystem] =
        four(input, b"Uid:", (Error::Missing, Error::Malformed))?;
    Ok(Uids {
        real,
        effective,
        saved,
        filesystem,
    })
}

/// The groups the status `input` says its process runs in: its `Gid:`
/// line, read as [`read`] reads the `Uid:` line.
///
/// ```
/// let gids = atomos_peer::status::gids(b"Uid:\t0\t0\t0\t0\nGid:\t1000\t0\t0\t0\n")?;
/// assert_eq!((gids.real, gids.effective), (1000, 0));
/// # Ok::<(), atomos_peer::status::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::GidMissing`] where no line begins `Gid:`,
/// [`Error::GidMalformed`] where the first that does is not four group
/// IDs, each a number of decimal digits after a tab.
pub fn gids(input: &[u8]) -> Result<Gids, Error> {
    let [real, effective, saved, filesystem] =
        four(input, b"Gid:", (Error::GidMissing, Error::GidMalformed))?;
    Ok(Gids {
        real,
        effective,
        saved,
        filesystem,
    })
}

/// The supplementary groups the status `input` says its process is in, in
/// the order its `Groups:` line gives them: after the line's tab, each but
/// the first after a space, and a space after the last -- the line of a
/// process in none a tab and a space alone.
///
/// ```
/// let groups = atomos_peer::status::groups(b"Groups:\t27 1000 \n")?;
/// assert_eq!(groups, [27, 1000]);
/// # Ok::<(), atomos_peer::status::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::GroupsMissing`] where no line begins `Groups:`,
/// [`Error::GroupsMalformed`] where the first that does is not so.
pub fn groups(input: &[u8]) -> Result<Vec<u32>, Error> {
    let line = first(input, b"Groups:").ok_or(Error::GroupsMissing)?;
    let listed = line
        .strip_prefix(b"\t")
        .and_then(|line| line.strip_suffix(b" "))
        .ok_or(Error::GroupsMalformed)?;
    if listed.is_empty() {
        return Ok(Vec::new());
    }
    listed
        .split(|byte| *byte == b' ')
        .map(|field| id(field).map_err(|_| Error::GroupsMalformed))
        .collect()
}

/// The rest of the first line of `input` that begins `name`.
fn first<'a>(input: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    input
        .split(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(name))
}

/// The four IDs of the first line of `input` that begins `name`, each after
/// a tab; `missing` where there is none, `malformed` where it is not so.
fn four(
    input: &[u8],
    name: &[u8],
    (missing, malformed): (Error, Error),
) -> Result<[u32; 4], Error> {
    let line = first(input, name).ok_or(missing)?;
    let fields: Vec<&[u8]> = line.split(|byte| *byte == b'\t').collect();
    // The line's own tab comes first, so the field before it is empty.
    let [before, ids @ ..] = &fields[..] else {
        return Err(malformed);
    };
    if !before.is_empty() || ids.len() != 4 {
        return Err(malformed);
    }
    let mut four = [0; 4];
    for (slot, field) in four.iter_mut().zip(ids.iter().copied()) {
        *slot = id(field).map_err(|_| malformed)?;
    }
    Ok(four)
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

    use super::{Error, Gids, Uids, gids, groups, read};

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

    /// Verifies: REQ-SEC-240. Technique: partition. Oracle: specification
    /// -- `proc_pid_status(5)`'s `Gid:` line, as the `Uid:` line, and the
    /// kernel's `task_state`, which writes `Groups:` as a tab, each group
    /// but the first after a space, and a space after the last.
    #[test]
    fn the_groups_are_read_as_the_kernel_writes_them() {
        assert_eq!(
            gids(&status("\t1000\t0\t2\t3")),
            Ok(Gids {
                real: 1000,
                effective: 1000,
                saved: 1000,
                filesystem: 1000,
            })
        );
        assert_eq!(groups(&status("\t0\t0\t0\t0")), Ok(vec![27, 1000]));
        assert_eq!(groups(b"Groups:\t \n"), Ok(Vec::new()));
        assert_eq!(groups(b"Groups:\t4294967295 \n"), Ok(vec![u32::MAX]));
        // The first line alone, which is the kernel's.
        assert_eq!(groups(b"Groups:\t5 \nGroups:\t6 \n"), Ok(vec![5]));
    }

    /// Verifies: REQ-SEC-240. Technique: partition, boundary. Oracle:
    /// specification -- the two lines as the kernel writes them, and
    /// nothing else; each refusal's words.
    #[test]
    fn a_status_without_its_group_lines_as_written_is_refused() {
        assert_eq!(gids(b"Uid:\t0\t0\t0\t0\n"), Err(Error::GidMissing));
        for wrong in ["\t1\t1\t1", "1\t1\t1\t1", "\t1\t1\t1\tx", "\t1\t1\t1\t01"] {
            assert_eq!(
                gids(format!("Gid:{wrong}\n").as_bytes()),
                Err(Error::GidMalformed),
                "{wrong:?}"
            );
        }
        assert_eq!(groups(b"Uid:\t0\t0\t0\t0\n"), Err(Error::GroupsMissing));
        for wrong in [
            "\t",
            "",
            " 27 ",
            "\t27",
            "\t27  1000 ",
            "\t 27 ",
            "\tten ",
            "\t27\t1000 ",
            "\t-1 ",
            "\t4294967296 ",
            "\t027 ",
        ] {
            assert_eq!(
                groups(format!("Groups:{wrong}\n").as_bytes()),
                Err(Error::GroupsMalformed),
                "{wrong:?}"
            );
        }
        assert_eq!(
            Error::GidMissing.to_string(),
            "the process's status has no Gid line"
        );
        assert_eq!(
            Error::GroupsMalformed.to_string(),
            "the process's Groups line is not group IDs after a tab, apart by single spaces, \
             with a space after the last"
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
        /// Verifies: REQ-SEC-240. Technique: property. Oracle: relation --
        /// any groups written as the kernel's `task_state` writes them read
        /// back as themselves, in their order.
        #[test]
        fn any_groups_written_as_the_kernel_writes_them_read_back(
            listed in proptest::collection::vec(any::<u32>(), 0..32),
        ) {
            let said: Vec<String> = listed.iter().map(u32::to_string).collect();
            let written = format!("Name:\tx\nGroups:\t{} \n", said.join(" "));
            prop_assert_eq!(groups(written.as_bytes()), Ok(listed));
        }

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

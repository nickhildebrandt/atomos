// SPDX-License-Identifier: GPL-3.0-or-later

//! `/proc/<pid>/status` (`proc_pid_status(5)`): of its many lines, the one
//! this needs -- whose process it is, its real user ID, which is whom the
//! kernel lets signal it (kill(2)) and whose processes "My Processes"
//! lists, as upstream's `GLIBTOP_KERN_PROC_UID` does.

use super::{Error, fields, lines, number};

/// What the file says of whose a process is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// Its real user ID: the first of the `Uid:` line's four.
    pub real_uid: u32,
}

/// Reads the file's `Uid:` line.
///
/// # Errors
///
/// [`Error::Malformed`] where it has no `Uid:` line of four IDs.
pub fn read(written: &[u8]) -> Result<Status, Error> {
    let malformed = |why| Error::Malformed {
        file: "/proc/<pid>/status",
        why,
    };
    let line = lines(written)
        .find_map(|line| line.strip_prefix(b"Uid:"))
        .ok_or_else(|| malformed("it has no Uid line"))?;
    let ids = fields(line)
        .map(number::<u32>)
        .collect::<Option<Vec<u32>>>()
        .filter(|ids| ids.len() == 4)
        .ok_or_else(|| malformed("its Uid line is not four user IDs"))?;
    Ok(Status { real_uid: ids[0] })
}

#[cfg(test)]
mod tests {
    use super::{Error, Status, read};

    #[test]
    fn the_real_user_id_is_the_first_of_four() {
        let written = b"Name:\tbash\nUmask:\t0022\nState:\tS (sleeping)\nUid:\t1000\t0\t0\t0\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(read(written).expect("a file"), Status { real_uid: 1000 });
    }

    #[test]
    fn a_file_without_a_uid_line_of_four_ids_is_refused() {
        for (written, why) in [
            (&b"Name:\tbash\n"[..], "it has no Uid line"),
            (b"Uid:\t1000\t1000\n", "its Uid line is not four user IDs"),
            (b"Uid:\tx\t0\t0\t0\n", "its Uid line is not four user IDs"),
        ] {
            assert_eq!(
                read(written),
                Err(Error::Malformed {
                    file: "/proc/<pid>/status",
                    why
                })
            );
        }
    }
}

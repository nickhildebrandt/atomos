// SPDX-License-Identifier: Apache-2.0

//! Which process a pidfd names, as `/proc/self/fdinfo/<fd>` says it: its
//! `Pid:` line (proc(5)), the process's ID in the reader's PID namespace,
//! `0` where it has none there, `-1` once the process has ended.

atomos_error::error! {
    /// Why the information names no process to read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// No `Pid:` line: the descriptor is no pidfd.
        #[error("the descriptor's information has no Pid line: it is no pidfd")]
        Missing,
        /// A `Pid:` line that is no number.
        #[error("the descriptor's Pid line, {value:?}, is no number")]
        Malformed {
            /// What it said, its first characters.
            value: String,
        },
        /// The process has ended.
        #[error("the process has ended")]
        Ended,
        /// The process has no ID in this PID namespace.
        #[error("the process is in a PID namespace this one cannot see into")]
        Elsewhere,
    }
}

/// The characters of a value an error repeats at most.
const QUOTED: usize = 32;

/// The ID of the process a pidfd's information names.
///
/// # Errors
///
/// [`Error`] where it names none: no `Pid:` line, one that is no number,
/// a process that ended or one of another namespace.
pub fn read(text: &str) -> Result<u32, Error> {
    let value = text
        .lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .ok_or(Error::Missing)?
        .trim();
    match value.parse::<i32>() {
        Ok(-1) => Err(Error::Ended),
        Ok(0) => Err(Error::Elsewhere),
        Ok(pid) => u32::try_from(pid).map_err(|_| malformed(value)),
        Err(_) => Err(malformed(value)),
    }
}

/// The error of a value that is no process's ID.
fn malformed(value: &str) -> Error {
    Error::Malformed {
        value: value.chars().take(QUOTED).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, read};

    #[test]
    fn the_pid_line_names_the_process() {
        assert_eq!(
            read(
                "pos:\t0\nflags:\t02000002\nmnt_id:\t4\nino:\t1\nPid:\t2637158\nNSpid:\t2637158\n"
            ),
            Ok(2_637_158)
        );
    }

    #[test]
    fn an_ended_or_unseen_process_or_no_pid_line_names_none() {
        assert_eq!(read("Pid:\t-1\n"), Err(Error::Ended));
        assert_eq!(read("Pid:\t0\n"), Err(Error::Elsewhere));
        assert_eq!(read("pos:\t0\n"), Err(Error::Missing));
        assert_eq!(
            read("Pid:\tseven\n"),
            Err(Error::Malformed {
                value: "seven".to_owned()
            })
        );
        assert_eq!(
            read("Pid:\t-2\n"),
            Err(Error::Malformed {
                value: "-2".to_owned()
            })
        );
        assert_eq!(
            Error::Malformed {
                value: "x".to_owned()
            }
            .to_string(),
            "the descriptor's Pid line, \"x\", is no number"
        );
    }
}

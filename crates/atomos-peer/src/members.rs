// SPDX-License-Identifier: Apache-2.0

//! The processes of a control group, as its `cgroup.procs` lists them: one
//! decimal process ID a line, in the reader's PID namespace (cgroups(7)).
//! The kernel writes the file. Under a person's own service manager it says
//! less than it seems: `user@.service` is delegated (`Delegate=yes`), the
//! person owns every `cgroup.procs` beneath it, and any process of theirs
//! may write its own ID into the group of any unit of theirs while that
//! unit runs. The list tells the person's unit from another person's, never
//! from another process of the same person. The file is everyone's to
//! read, so a service learns a process's unit without seeing another
//! user's `/proc` (`ProtectProc=invisible` kept).

atomos_error::error! {
    /// Why a list of processes does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A line that is no process ID.
        #[error("the line {line:?} of the group's processes is no process ID")]
        Malformed {
            /// The line, its first characters.
            line: String,
        },
    }
}

/// The characters of a line an error repeats at most.
const QUOTED: usize = 32;

/// The process IDs of a `cgroup.procs` text, in its order.
///
/// # Errors
///
/// [`Error::Malformed`] for a line that is not a positive decimal number
/// as the kernel writes it: digits alone, the first no nought.
pub fn read(text: &str) -> Result<Vec<u32>, Error> {
    text.lines().map(process).collect()
}

/// The process ID a line says: digits alone, the first no nought -- which
/// leaves out nought itself.
fn process(line: &str) -> Result<u32, Error> {
    let written = !line.starts_with('0') && line.bytes().all(|byte| byte.is_ascii_digit());
    match line.parse::<u32>() {
        Ok(pid) if written => Ok(pid),
        Ok(_) | Err(_) => Err(Error::Malformed {
            line: line.chars().take(QUOTED).collect(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, read};

    #[test]
    fn every_line_is_one_process_of_the_group() {
        assert_eq!(
            read("6018\n6249\n2311048\n"),
            Ok(vec![6018, 6249, 2_311_048])
        );
        // An empty group: a unit that does not run, or whose processes
        // ended.
        assert_eq!(read(""), Ok(Vec::new()));
    }

    #[test]
    fn a_line_that_is_no_process_is_refused_and_said() {
        for line in ["0", "018", "-1", "+5", " 5", "5 ", "x", "", "4294967296"] {
            assert_eq!(
                read(&format!("12\n{line}\n")),
                Err(Error::Malformed {
                    line: line.to_owned()
                }),
                "{line:?}"
            );
        }
        let long = "9".repeat(100);
        assert_eq!(
            read(&long).map_err(|error| error.to_string()),
            Err(format!(
                "the line {:?} of the group's processes is no process ID",
                "9".repeat(32)
            ))
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_list_the_kernel_writes_reads_back_whole(pids in prop::collection::vec(1_u32.., 0..64)) {
            let text = pids.iter().map(u32::to_string).collect::<Vec<_>>().join("\n");
            prop_assert_eq!(read(&text), Ok(pids));
        }
    }
}

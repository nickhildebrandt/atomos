// SPDX-License-Identifier: Apache-2.0

//! Memory a confined program could run, asked of the kernel (REQ-PERM-293;
//! decision 0139 as amended 2026-12-30): the mapping a program taken over
//! by what it reads would make to run code it was handed, and the one its
//! allocator makes, which every filter lets run. Made here once, for the
//! breakers of every program this crate confines and for `atomos-testd
//! confinement`, which asks an image's kernel the same; nothing reads,
//! writes or runs what is mapped (`atomos_syscall_process::mapping`'s asked
//! kind). Memory made runnable after it was mapped -- `mprotect(2)`,
//! `pkey_mprotect(2)` -- is refused by every filter too, but asked of no
//! kernel here: no program of atomos's calls `mprotect(2)` until the owner
//! grants its place (mpr-1).

use std::os::fd::BorrowedFd;

use atomos_syscall_process::Errno;
use atomos_syscall_process::mapping::{Kind, map};

/// A mapping asked of the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asked {
    /// New memory mapped to be read and written, as an allocator maps it:
    /// what every filter lets run.
    Written,
    /// A file the program holds mapped to be read and run as it is -- or,
    /// where it holds none, new memory mapped to be read and run. Never
    /// written as well: a mapping both written and run is refused by
    /// `PR_SET_MDWE` too, where this one is refused by the filter alone.
    Executable,
}

impl Asked {
    /// Every mapping, by the word a probe is asked it with.
    pub const ALL: [(&'static str, Self); 2] =
        [("written", Self::Written), ("executable", Self::Executable)];

    /// The mapping `word` names.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .find(|&&(name, _)| name == word)
            .map(|&(_, asked)| asked)
    }

    /// The mapping made and given back -- `file`, where there is one, the
    /// one [`Asked::Executable`] maps --: `mapped`, where the kernel made
    /// it.
    ///
    /// # Errors
    ///
    /// What the kernel answered, where no filter ended the process first.
    pub fn made(self, file: Option<BorrowedFd<'_>>) -> Result<&'static str, Errno> {
        let page = 1;
        let kind = match self {
            Self::Written => Kind::Asked {
                file: None,
                runnable: false,
            },
            Self::Executable => Kind::Asked {
                file,
                runnable: true,
            },
        };
        map(page, kind).map(|_| "mapped")
    }

    /// [`Asked::made`], said as a probe says it: what the kernel made, or
    /// `refused` and the error's number.
    #[must_use]
    pub fn said(self, file: Option<BorrowedFd<'_>>) -> String {
        self.made(file).map_or_else(
            |error| format!("refused {}", error.raw_os_error()),
            str::to_owned,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd as _;

    use super::Asked;

    /// Verifies: roadmap M12.123. Technique: example. Oracle: mmap(2) --
    /// what the kernel lets a process under no filter map.
    ///
    /// Each mapping is named by its word and made, unconfined, as the
    /// kernel lets it: new memory, the test's own program mapped to be run,
    /// new memory mapped runnable; a file not open for reading is refused
    /// by the kernel, said with its number; a word that names none is none
    /// -- `runnable`, memory made runnable after, among them.
    #[test]
    fn each_mapping_is_named_and_made_as_the_kernel_lets_it() {
        let program = std::fs::File::open(std::env::current_exe().expect("the test's program"))
            .expect("its file");
        for (word, file, said) in [
            ("written", None, "mapped"),
            ("executable", Some(program.as_fd()), "mapped"),
            ("executable", None, "mapped"),
        ] {
            let asked = Asked::named(word).expect("a mapping");
            assert_eq!(asked.said(file), said, "{word}");
        }
        assert_eq!(Asked::named("memory"), None);
        assert_eq!(Asked::named("runnable"), None);
        let directory = tempfile::tempdir().expect("a directory");
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(directory.path().join("written"))
            .expect("a file open for writing alone");
        written.set_len(4096).expect("a page long");
        assert_eq!(
            Asked::Executable.said(Some(written.as_fd())),
            format!(
                "refused {}",
                atomos_syscall_process::Errno::ACCESS.raw_os_error()
            )
        );
    }
}

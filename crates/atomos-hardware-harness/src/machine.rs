// SPDX-License-Identifier: Apache-2.0

//! The machine a claim asks: its kernel's files -- `/sys`, `/proc`, `/dev`,
//! `/run` -- read and written under one root, `/` on the machine and a
//! test's directory in a test, which lays the files out as the kernel shows
//! them.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_session_driver::input::Uinput;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

/// The harness's own directory on the machine, where `cargo xtask
/// hardware` copies its program: a memory file system the next boot
/// empties, which only root reads. What a claim or a capture keeps is
/// written there.
pub const DIRECTORY: &str = "/run/atomos-hardware-harness";

atomos_error::error! {
    /// Why a file of the machine was not read or written.
    #[derive(Debug)]
    pub enum Error {
        /// The file could not be read or written.
        #[error("{path} could not be {action}")]
        Reached {
            /// The file, as the machine names it.
            path: String,
            /// `read` or `written`.
            action: &'static str,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The file was read and holds no number of the kind asked for.
        #[error("{path} holds no integer: {text:?}")]
        NoInteger {
            /// The file, as the machine names it.
            path: String,
            /// What it holds, trimmed.
            text: String,
        },
    }
}

/// The machine's files, under a root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    root: PathBuf,
}

impl Machine {
    /// The machine the program runs on.
    #[must_use]
    pub fn this() -> Self {
        Self::under("/")
    }

    /// A machine whose files are under `root`, as a test lays them out.
    #[must_use]
    pub fn under(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Where the machine's `absolute` path is: `absolute` under the root.
    #[must_use]
    pub fn path(&self, absolute: &str) -> PathBuf {
        self.root.join(absolute.trim_start_matches('/'))
    }

    /// The machine's `/dev/uinput`, which the injector makes its devices
    /// by.
    #[must_use]
    pub fn uinput(&self) -> Uinput {
        Uinput::at(self.path("/dev/uinput"))
    }

    /// The text of the machine's file `absolute`.
    ///
    /// # Errors
    ///
    /// [`Error::Reached`] where it cannot be read.
    pub fn text(&self, absolute: &str) -> Result<String, Error> {
        std::fs::read_to_string(self.path(absolute)).map_err(|source| Error::Reached {
            path: absolute.to_owned(),
            action: "read",
            source,
        })
    }

    /// The text of the machine's file `absolute`, any bytes in it that are
    /// not UTF-8 each read as U+FFFD: for what the kernel takes as bytes
    /// from anyone -- a process's name (`PR_SET_NAME`), the name of a
    /// control group its owner made -- which no reader may pass over for
    /// what it holds.
    ///
    /// # Errors
    ///
    /// [`Error::Reached`] where it cannot be read.
    pub fn lossy_text(&self, absolute: &str) -> Result<String, Error> {
        std::fs::read(self.path(absolute))
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .map_err(|source| Error::Reached {
                path: absolute.to_owned(),
                action: "read",
                source,
            })
    }

    /// The integer the machine's file `absolute` holds, as sysfs writes one:
    /// a decimal on a line of its own.
    ///
    /// # Errors
    ///
    /// [`Error::Reached`] where it cannot be read, [`Error::NoInteger`]
    /// where it holds no integer.
    pub fn integer(&self, absolute: &str) -> Result<i64, Error> {
        let text = self.text(absolute)?;
        let trimmed = text.trim();
        trimmed.parse().map_err(|_| Error::NoInteger {
            path: absolute.to_owned(),
            text: trimmed.to_owned(),
        })
    }

    /// `contents` written to the machine's file `absolute`, as one write:
    /// what the kernel's attributes take.
    ///
    /// # Errors
    ///
    /// [`Error::Reached`] where it cannot be written, or the kernel refused
    /// the value.
    pub fn write(&self, absolute: &str, contents: &str) -> Result<(), Error> {
        std::fs::write(self.path(absolute), contents).map_err(|source| Error::Reached {
            path: absolute.to_owned(),
            action: "written",
            source,
        })
    }

    /// `contents` appended to the machine's file `absolute`, as one write:
    /// what a kernel's list takes to add a line to what it holds, as
    /// tracefs's `set_event` does, where a write that truncates would first
    /// empty it.
    ///
    /// # Errors
    ///
    /// [`Error::Reached`] where it cannot be written, or the kernel refused
    /// the value.
    #[expect(
        clippy::disallowed_methods,
        reason = "a value the hardware harness adds to a kernel file of the machine under test, as the kernel takes it: no file of atomos's (§5d rule 52)"
    )]
    pub fn append(&self, absolute: &str, contents: &str) -> Result<(), Error> {
        let reached = |source| Error::Reached {
            path: absolute.to_owned(),
            action: "written",
            source,
        };
        std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(self.path(absolute))
            .map_err(reached)?
            .write_all(contents.as_bytes())
            .map_err(reached)
    }

    /// `bytes` kept in the machine's file `absolute`, mode 0600, whole
    /// before it has its name: its content replaced the one way
    /// ([`atomos_syscall_process::replacement::replace`]).
    ///
    /// # Errors
    ///
    /// [`Error::Reached`] where it cannot be written.
    pub fn kept(&self, absolute: &str, bytes: &[u8]) -> Result<(), Error> {
        replace(
            &self.path(absolute),
            Attributes::mode(0o600),
            Existing::Replaced,
            |mut file| file.write_all(bytes),
        )
        .map_err(|source| Error::Reached {
            path: absolute.to_owned(),
            action: "written",
            source,
        })
    }

    /// The names in the machine's directory `absolute`, sorted, so that
    /// what is decided from them is the same in every order the kernel
    /// lists them in (§5d rule 41); none where it does not exist.
    #[must_use]
    pub fn names(&self, absolute: &str) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.path(absolute)).map_or_else(
            |_| Vec::new(),
            |entries| {
                entries
                    .filter_map(Result::ok)
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .collect()
            },
        );
        names.sort();
        names
    }

    /// The root the machine's files are under.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Machine};

    #[test]
    fn a_machine_s_path_is_its_absolute_path_under_the_root() {
        let machine = Machine::under("/tmp/laid-out");
        assert_eq!(
            machine.path("/sys/power/state"),
            std::path::Path::new("/tmp/laid-out/sys/power/state")
        );
        assert_eq!(
            Machine::this().path("/proc/uptime"),
            std::path::Path::new("/proc/uptime")
        );
        assert_eq!(machine.root(), std::path::Path::new("/tmp/laid-out"));
    }

    #[test]
    fn an_integer_is_read_as_sysfs_writes_it_and_anything_else_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/sys/power")).expect("laid out");
        machine.write("/sys/power/count", "42\n").expect("written");
        assert_eq!(machine.integer("/sys/power/count").expect("read"), 42);
        machine
            .write("/sys/power/count", "freeze mem\n")
            .expect("written");
        let refused = machine.integer("/sys/power/count").expect_err("no integer");
        assert!(matches!(refused, Error::NoInteger { ref text, .. } if text == "freeze mem"));
        assert_eq!(
            refused.to_string(),
            "/sys/power/count holds no integer: \"freeze mem\""
        );
    }

    #[test]
    fn a_file_that_is_not_there_is_said_by_the_machine_s_name_for_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let missing = machine.text("/sys/power/state").expect_err("missing");
        assert_eq!(missing.to_string(), "/sys/power/state could not be read");
        let unwritten = machine
            .write("/sys/power/state", "freeze")
            .expect_err("no directory");
        assert_eq!(
            unwritten.to_string(),
            "/sys/power/state could not be written"
        );
    }

    #[test]
    fn bytes_that_are_not_utf_8_read_as_the_replacement_character_where_asked_so() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/proc/7")).expect("laid out");
        std::fs::write(machine.path("/proc/7/comm"), b"hid\xffden\n").expect("laid out");
        assert!(machine.text("/proc/7/comm").is_err(), "no UTF-8");
        assert_eq!(
            machine.lossy_text("/proc/7/comm").expect("read"),
            "hid\u{fffd}den\n"
        );
        assert_eq!(
            machine
                .lossy_text("/proc/8/comm")
                .expect_err("missing")
                .to_string(),
            "/proc/8/comm could not be read"
        );
    }

    #[test]
    fn an_appended_line_adds_to_what_the_file_holds() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/sys/kernel/tracing")).expect("laid out");
        for event in ["power:suspend_resume\n", "drm:drm_vblank_event\n"] {
            machine
                .append("/sys/kernel/tracing/set_event", event)
                .expect("appended");
        }
        assert_eq!(
            machine.text("/sys/kernel/tracing/set_event").expect("read"),
            "power:suspend_resume\ndrm:drm_vblank_event\n"
        );
        let refused = machine
            .append("/sys/none/set_event", "x")
            .expect_err("no directory");
        assert_eq!(
            refused.to_string(),
            "/sys/none/set_event could not be written"
        );
        // A directory opens and refuses the write.
        let refused = machine
            .append("/sys/kernel/tracing", "x")
            .expect_err("a directory");
        assert_eq!(
            refused.to_string(),
            "/sys/kernel/tracing could not be written"
        );
    }

    #[test]
    fn a_directory_s_names_come_sorted_and_a_missing_one_has_none() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        for name in ["thermal_zone2", "thermal_zone10", "thermal_zone1"] {
            std::fs::create_dir_all(machine.path(&format!("/sys/class/thermal/{name}")))
                .expect("laid out");
        }
        assert_eq!(
            machine.names("/sys/class/thermal"),
            ["thermal_zone1", "thermal_zone10", "thermal_zone2"]
        );
        assert_eq!(machine.names("/sys/class/none"), Vec::<String>::new());
    }
}

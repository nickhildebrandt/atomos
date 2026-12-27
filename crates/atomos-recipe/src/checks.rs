// SPDX-License-Identifier: Apache-2.0

//! The run-checks of a configuration, read back from its log and held:
//! what `configure` and `meson setup` learnt by building a program and
//! running it -- autoconf's `AC_RUN_IFELSE`, meson's `compiler.run()` --
//! each had its program run.
//!
//! A run-check whose program never ran answers no as quietly as one whose
//! program ran and said no, and the configuration ends 0. It never runs
//! where the dynamic loader refuses a library the program loads: from a
//! mount laid `noexec`, as an input a recipe only links against is laid
//! for its build, the loader cannot map the library ("failed to map
//! segment from shared object", status 127). The build would then hold
//! what the project decides where the check fails -- a departure from the
//! project's intent no switch shows. So the plan reads the configuration's
//! log after it ([`Log`]) and refuses a run-check whose program did not run
//! ([`ran`]), naming the check, its status and what the loader said: what
//! it loads is an input the recipe runs, not only links against, and is
//! declared so. A program that ran and ended otherwise than 0 is the
//! check's answer, and kept.
//!
//! | Kind | The log | A run-check |
//! |---|---|---|
//! | `autotools` | `config.log`, the tests `configure` ran | `configure:<n>: ./conftest`, then `configure:<n>: $? = <status>`, under the `checking` it serves |
//! | `meson` | `meson-logs/meson-log.txt` | `Checking if "<name>" ... runs: YES` or `NO (<status>)`; a run without a name by its program's error alone |
//!
//! Every other kind runs none the plan can read: the kernel's Kconfig,
//! OpenSSL's `Configure` and cargo's resolver build no program to run;
//! `CMake`'s `try_run` is logged in `CMakeFiles/CMakeConfigureLog.yaml`,
//! which the first `CMake` recipe that runs one reads.

use std::fmt;

use super::system::Build;

/// A build system's log of the checks its configuration ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Log {
    /// Autoconf's `config.log`: each test `configure` ran, a run-check's
    /// program and its exit status among them.
    Autoconf,
    /// Meson's `meson-logs/meson-log.txt`: each check `meson setup` ran, a
    /// run-check with its answer.
    Meson,
}

impl Log {
    /// The log a build of `build`'s kind writes of its run-checks; none for
    /// a kind that runs none.
    #[must_use]
    pub fn of(build: &Build) -> Option<Self> {
        match build {
            Build::Autotools(_) if build.read() => Some(Self::Autoconf),
            Build::Meson(_) => Some(Self::Meson),
            Build::Autotools(_)
            | Build::Kernel(_)
            | Build::Make(_)
            | Build::Makefile(_)
            | Build::Cmake(_)
            | Build::Cargo(_)
            | Build::Headers(_) => None,
        }
    }
}

impl fmt::Display for Log {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Autoconf => "autoconf's config.log",
            Self::Meson => "meson's meson-log.txt",
        })
    }
}

/// One run-check: what it checks, how its program ended, and what the
/// dynamic loader said where it refused the program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// What it checks, as the log names it: autoconf's `checking ...`,
    /// meson's name; `a run without a name` for meson's unnamed run.
    pub check: String,
    /// Its program's exit status, where the log says it.
    pub status: Option<i32>,
    /// What the dynamic loader said, where it refused the program: the
    /// library and why, `libprobe.so: failed to map segment from shared
    /// object`.
    pub loader: Option<String>,
}

/// What the dynamic loader says where it refuses a program
/// (`elf/dl-load.c`'s `_dl_signal_error`): the program, this, then the
/// library and why.
const REFUSED: &str = "error while loading shared libraries: ";

/// The status a shell gives a program it found and could not execute.
const NOT_EXECUTED: i32 = 126;

/// The status of a program not found, and of one the loader refused.
const NOT_LOADED: i32 = 127;

impl Run {
    /// Whether its program ran: no loader refused it, and its status is
    /// none of a program not executed or not loaded.
    #[must_use]
    pub fn ran(&self) -> bool {
        self.loader.is_none() && !matches!(self.status, Some(NOT_EXECUTED | NOT_LOADED))
    }
}

impl fmt::Display for Run {
    /// `whether the probe library runs: status 127, the loader: libprobe.so:
    /// failed to map segment from shared object`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.check)?;
        let mut separator = ": ";
        if let Some(status) = self.status {
            write!(formatter, "{separator}status {status}")?;
            separator = ", ";
        }
        if let Some(loader) = &self.loader {
            write!(formatter, "{separator}the loader: {loader}")?;
        }
        Ok(())
    }
}

/// Why a log is not one: its line, counting from one, and what is wrong
/// there.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{log}, line {line}: {what}")]
pub struct Unlogged {
    /// The log's kind.
    pub log: Log,
    /// The line.
    pub line: usize,
    /// What is wrong there.
    pub what: String,
}

impl Log {
    /// `text`, a log of this kind, read: every run-check in it, in order.
    ///
    /// # Errors
    ///
    /// [`Unlogged`], at a run-check's line that is not one of the log's.
    pub fn read(self, text: &str) -> Result<Vec<Run>, Unlogged> {
        let refused = |line: usize, what: &str| Unlogged {
            log: self,
            line,
            what: what.to_owned(),
        };
        match self {
            Self::Autoconf => autoconf(text, refused),
            Self::Meson => Ok(meson(text)),
        }
    }
}

/// What the loader said in `line`, where it refused a program.
fn loader(line: &str) -> Option<String> {
    line.split_once(REFUSED)
        .map(|(_, said)| {
            // Meson's log names the library by its path: the name is what
            // the input is known by.
            let (library, why) = said.split_once(": ").unwrap_or((said, ""));
            let name = library.rsplit('/').next().unwrap_or(library);
            if why.is_empty() {
                name.to_owned()
            } else {
                format!("{name}: {why}")
            }
        })
        .filter(|said| !said.is_empty())
}

/// Autoconf's `config.log`: `configure:<n>: checking <what>` begins a
/// test; `configure:<n>: ./conftest` runs its program, and the first
/// `configure:<n>: $? = <status>` after it is how the program ended -- a
/// loader's refusal between the two is the program's own error output,
/// which autoconf logs (`_AC_RUN_LOG`). A test may run more than one
/// program, each a run-check of its own.
fn autoconf(text: &str, refused: impl Fn(usize, &str) -> Unlogged) -> Result<Vec<Run>, Unlogged> {
    let mut runs = Vec::new();
    let mut checking = "a test before any checking".to_owned();
    let mut running: Option<Option<String>> = None;
    for (at, line) in text.lines().enumerate() {
        let Some((_, said)) = line
            .strip_prefix("configure:")
            .and_then(|rest| rest.split_once(": "))
            .filter(|(number, _)| {
                !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
            })
        else {
            if let Some(refusal @ None) = running.as_mut() {
                *refusal = loader(line);
            }
            continue;
        };
        if let Some(what) = said.strip_prefix("checking ") {
            what.clone_into(&mut checking);
        } else if said == "./conftest" || said.starts_with("./conftest ") {
            running = Some(None);
        } else if let Some(status) = said.strip_prefix("$? = ")
            && let Some(refusal) = running.take()
        {
            let status: i32 = status
                .parse()
                .map_err(|_| refused(at + 1, "a program's status is $? = <number>"))?;
            runs.push(Run {
                check: checking.clone(),
                status: Some(status),
                loader: refusal,
            });
        }
    }
    Ok(runs)
}

/// Meson's `meson-log.txt`: a run-check with a name ends in
/// `Checking if "<name>" ... runs: YES` (status 0) or `NO (<status>)`; its
/// program's error output comes before, after `Program stderr:`, where a
/// loader's refusal is. A refusal that no named check follows before the
/// next compile is an unnamed run's, which meson logs no answer for. A
/// check whose program did not compile ran nothing.
fn meson(text: &str) -> Vec<Run> {
    let mut runs = Vec::new();
    let mut refusal: Option<String> = None;
    let unnamed = |refusal: String| Run {
        check: "a run without a name".to_owned(),
        status: None,
        loader: Some(refusal),
    };
    for line in text.lines() {
        if line == "Running compile:" {
            if let Some(said) = refusal.take() {
                runs.push(unnamed(said));
            }
            continue;
        }
        if let Some(said) = loader(line) {
            refusal = Some(said);
            continue;
        }
        let Some(rest) = line.strip_prefix("Checking if \"") else {
            continue;
        };
        let Some((name, answer)) = rest.split_once('"').and_then(|(name, rest)| {
            rest.rsplit_once(" runs: ")
                .map(|(_, answer)| (name, answer))
        }) else {
            continue;
        };
        let status = match answer {
            "YES" => Some(0),
            _ => answer
                .strip_prefix("NO (")
                .and_then(|rest| rest.strip_suffix(')'))
                .and_then(|status| status.parse().ok()),
        };
        if status.is_none() && refusal.is_none() {
            // DID NOT COMPILE, or an answer without its status: no program ran.
            continue;
        }
        runs.push(Run {
            check: name.to_owned(),
            status,
            loader: refusal.take(),
        });
    }
    if let Some(said) = refusal {
        runs.push(unnamed(said));
    }
    runs
}

/// Why a configuration's run-checks are refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// The log is not one of its kind.
    #[error("the configuration's log of its checks cannot be read")]
    Unlogged(#[from] Unlogged),
    /// A run-check whose program did not run.
    #[error(
        "a run-check's program did not run -- {}: what it loads is an input the build runs, \
         not only links against, and is declared so",
        .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ")
    )]
    NotRun(Vec<Run>),
}

/// The log `text` of a configuration's checks, of kind `log`, read and
/// held: every run-check, where each had its program run.
///
/// # Errors
///
/// [`Refused`]: a log that is not one, or each run-check whose program
/// did not run, with its status and what the loader said.
pub fn ran(log: Log, text: &str) -> Result<Vec<Run>, Refused> {
    let runs = log.read(text)?;
    let not_run: Vec<Run> = runs.iter().filter(|run| !run.ran()).cloned().collect();
    if not_run.is_empty() {
        Ok(runs)
    } else {
        Err(Refused::NotRun(not_run))
    }
}

#[cfg(test)]
mod tests {
    use super::{Log, Refused, Run, ran};
    use crate::system::Build;

    fn build(text: &str) -> Build {
        atomos_yaml::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Requirement: an autotools run-check is read with the check it
    /// serves and its status, and one whose program the loader refused is
    /// refused naming both (basebuildplan section 3.2: a run-check against
    /// an input laid `noexec` answers no silently). Technique: equivalence
    /// partitioning -- a program that ran and said yes, one that ran and
    /// said no, one the loader refused, one not executed, two under one
    /// check. Oracle: autoconf's `_AC_RUN_LOG` and the shell's 126 and 127.
    #[test]
    fn an_autotools_run_check_is_held_to_its_program_having_run() {
        let log = "configure:1: checking whether a runs\nconfigure:2: cc -o conftest conftest.c\n\
                   configure:2: $? = 0\nconfigure:2: ./conftest\nconfigure:2: $? = 0\n\
                   configure:3: result: yes\nconfigure:4: checking whether b runs\n\
                   configure:5: ./conftest\nconfigure:5: $? = 1\nconfigure:6: checking tls\n\
                   configure:7: ./conftest\nconfigure:7: $? = 0\nconfigure:8: ./conftest\n\
                   ./conftest: error while loading shared libraries: libc2.so: failed to map \
                   segment from shared object\nconfigure:8: $? = 127\nconfigure: program exited \
                   with status 127\nconfigure:9: ./conftest\nconfigure:9: $? = 126\n";
        let runs = Log::Autoconf.read(log).expect("a log");
        let said: Vec<String> = runs.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "whether a runs: status 0",
                "whether b runs: status 1",
                "tls: status 0",
                "tls: status 127, the loader: libc2.so: failed to map segment from shared object",
                "tls: status 126",
            ]
        );
        assert_eq!(
            runs.iter().map(Run::ran).collect::<Vec<_>>(),
            [true, true, true, false, false]
        );
        let Err(refused) = ran(Log::Autoconf, log) else {
            panic!("two runs did not run");
        };
        assert_eq!(
            atomos_error::said(&refused),
            "a run-check's program did not run -- tls: status 127, the loader: libc2.so: failed \
             to map segment from shared object; tls: status 126: what it loads is an input the \
             build runs, not only links against, and is declared so"
        );
        let refused = Log::Autoconf
            .read("configure:1: ./conftest\nconfigure:1: $? = x\n")
            .expect_err("no status");
        assert_eq!(
            refused.to_string(),
            "autoconf's config.log, line 2: a program's status is $? = <number>"
        );
        assert!(matches!(
            ran(
                Log::Autoconf,
                "configure:1: ./conftest\nconfigure:1: $? = x\n"
            ),
            Err(Refused::Unlogged(_))
        ));
        assert_eq!(
            ran(Log::Autoconf, "configure:1: $? = 0\nno log line\n").expect("no run"),
            []
        );
    }

    /// Requirement: as above, for meson's log: a named run-check by its
    /// answer, a run without a name by its loader's refusal alone, a check
    /// that did not compile none, a check that only compiles none.
    /// Technique: equivalence partitioning. Oracle: meson's
    /// `Checking if "<name>" runs: YES|NO (<status>)`, its
    /// `Checking if "<name>" compiles: YES` and its `Program stderr:` section.
    #[test]
    fn a_meson_run_check_is_held_to_its_program_having_run() {
        let log = "Running compile:\nChecking if \"a\" runs: YES\nRunning compile:\n\
                   Checking if \"e\" compiles: YES\nRunning compile:\n\
                   Checking if \"b\" with dependency -lb runs: NO (1)\nRunning compile:\n\
                   Checking if \"c\" runs: DID NOT COMPILE\nRunning compile:\nProgram stderr:\n\n\
                   /x/output.exe: error while loading shared libraries: /p/lib/libd.so: failed to \
                   map segment from shared object\n\nChecking if \"d\" runs: NO (127)\n\
                   Running compile:\n/x/output.exe: error while loading shared libraries: libe.so: \
                   cannot open shared object file: No such file or directory\nRunning compile:\n\
                   /x/output.exe: error while loading shared libraries: libf.so\n";
        let runs = Log::Meson.read(log).expect("a log");
        let said: Vec<String> = runs.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "a: status 0",
                "b: status 1",
                "d: status 127, the loader: libd.so: failed to map segment from shared object",
                "a run without a name: the loader: libe.so: cannot open shared object file: No \
                 such file or directory",
                "a run without a name: the loader: libf.so",
            ]
        );
        assert_eq!(
            ran(Log::Meson, "Checking if \"a\" runs: YES\n")
                .expect("ran")
                .len(),
            1
        );
        assert!(matches!(ran(Log::Meson, log), Err(Refused::NotRun(not)) if not.len() == 3));
    }

    /// Requirement: the kinds whose configuration runs a program the plan
    /// reads have their log, the others none. Technique: specification
    /// table. Oracle: the module's table.
    #[test]
    fn autotools_and_meson_have_a_log_of_their_run_checks() {
        assert_eq!(
            Log::of(&build("autotools:\n  switches: []\n")),
            Some(Log::Autoconf)
        );
        assert_eq!(
            Log::of(&build("meson:\n  switches: []\n")),
            Some(Log::Meson)
        );
        assert_eq!(Log::of(&build("cmake:\n  switches: []\n")), None);
        assert_eq!(
            Log::of(&build(&format!(
                "kernel:\n  configuration:\n    file: a.config\n    sha256: {}\n    from: \
                 a\n  switches: []\n",
                "0".repeat(64)
            ))),
            None
        );
        assert_eq!(
            Log::of(&build("cargo:\n  directory: x\n  switches: []\n")),
            None
        );
        assert_eq!(
            Log::of(&build(
                "make:\n  configure: Configure\n  platform:\n    name: linux-x86_64\n    \
                 verified_in: [a:1]\n  install:\n    targets: [install_sw]\n    verified_in: \
                 [a:2]\n  switches: []\n"
            )),
            None
        );
        assert_eq!(
            [Log::Autoconf.to_string(), Log::Meson.to_string()],
            ["autoconf's config.log", "meson's meson-log.txt"]
        );
    }
}

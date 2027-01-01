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
            | Build::Headers(_)
            | Build::Go(_)
            | Build::Gn(_)
            | Build::Configure(_) => None,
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
    /// meson's name; `a run without a name` where the log names it by
    /// nothing but blanks, or not at all. Never empty.
    pub check: String,
    /// Its program's exit status, where the log says it.
    pub status: Option<i32>,
    /// What the dynamic loader said, where it refused the program: the
    /// library and why, `libprobe.so: failed to map segment from shared
    /// object`.
    pub loader: Option<String>,
}

/// What a run-check is called that its log names by nothing: meson's run
/// without a name, which it logs no answer for, and autoconf's test whose
/// `AC_MSG_CHECKING` was given nothing to say, or only blanks.
const UNNAMED: &str = "a run without a name";

/// A run-check's name as its log gives it, or [`UNNAMED`] where that is
/// nothing but blanks: a refusal names every check by something.
fn named(name: &str) -> String {
    if name.trim().is_empty() {
        UNNAMED.to_owned()
    } else {
        name.to_owned()
    }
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

atomos_error::error! {
    /// Why a log is not one: its line, counting from one, and what is wrong
    /// there.
    #[error("{log}, line {line}: {what}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unlogged {
        /// The log's kind.
        pub log: Log,
        /// The line.
        pub line: usize,
        /// What is wrong there.
        pub what: String,
    }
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
            Self::Meson => meson(text, refused),
        }
    }
}

/// What the loader said in `line`, where it refused a program.
fn loader(line: &str) -> Option<String> {
    let (_, said) = line.split_once(REFUSED)?;
    // Meson's log names the library by its path: the name is what the
    // input is known by, and the path where it ends in no name. Where the
    // loader named no library, its whole line says what it said.
    let (library, why) = said.split_once(": ").unwrap_or((said, ""));
    if library.is_empty() {
        return Some(line.trim().to_owned());
    }
    let name = library
        .rsplit('/')
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or(library);
    Some(if why.is_empty() {
        name.to_owned()
    } else {
        format!("{name}: {why}")
    })
}

/// Autoconf's `config.log`: `configure:<n>: checking <what>` begins a
/// test; `configure:<n>: ./conftest` runs its program, and the first
/// `configure:<n>: $? = <status>` after it is how the program ended -- a
/// loader's refusal between the two is the program's own error output,
/// which autoconf logs (`_AC_RUN_LOG`). A test may run more than one
/// program, each a run-check of its own. `_AC_RUN_LOG` logs the status of
/// every command it runs, so a program run whose status never comes --
/// another run first, or the log's end -- is out of the log's form, and
/// refused at its line: a refusal before it would otherwise be lost.
fn autoconf(text: &str, refused: impl Fn(usize, &str) -> Unlogged) -> Result<Vec<Run>, Unlogged> {
    const UNENDED: &str = "a program's run is followed by its status, $? = <number>";
    let mut runs = Vec::new();
    let mut checking = "a test before any checking".to_owned();
    // The line of the program running, and what the loader said of it.
    let mut running: Option<(usize, Option<String>)> = None;
    for (at, line) in text.lines().enumerate() {
        let Some((_, said)) = line
            .strip_prefix("configure:")
            .and_then(|rest| rest.split_once(": "))
            .filter(|(number, _)| {
                !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
            })
        else {
            if let Some((_, refusal @ None)) = running.as_mut() {
                *refusal = loader(line);
            }
            continue;
        };
        if let Some(what) = said.strip_prefix("checking ") {
            checking = named(what);
        } else if said == "./conftest" || said.starts_with("./conftest ") {
            if let Some((started, _)) = running.replace((at + 1, None)) {
                return Err(refused(started, UNENDED));
            }
        } else if let Some(status) = said.strip_prefix("$? = ")
            && let Some((_, refusal)) = running.take()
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
    if let Some((started, _)) = running {
        return Err(refused(started, UNENDED));
    }
    Ok(runs)
}

/// What follows a run-check's name in meson's log, its dependencies aside.
const RUNS: &str = " runs: ";

/// The kinds of check meson logs with a name, by what follows the name.
const KINDS: [&str; 3] = [RUNS, " compiles: ", " links: "];

/// What meson answers a run-check with a name.
#[derive(Debug, Clone, Copy)]
enum Answer {
    /// `YES`, status 0, or `NO (<status>)`, any other: its program ran
    /// and ended so.
    Ended(i32),
    /// `DID NOT COMPILE`: there was no program to run.
    NotCompiled,
    /// `skipped: feature <name> disabled`: the check was not made.
    Skipped,
}

impl Answer {
    /// `text`, what follows `runs: `, read; none where it is no answer of
    /// meson's.
    fn read(text: &str) -> Option<Self> {
        match text {
            "YES" => Some(Self::Ended(0)),
            "DID NOT COMPILE" => Some(Self::NotCompiled),
            _ => match text.strip_prefix("NO (") {
                Some(rest) => Self::failed(rest.strip_suffix(')')?).map(Self::Ended),
                // Meson writes it of its words `skipped: feature`, the
                // feature's name and `disabled`.
                None => match text.split_once(": ") {
                    Some(("skipped", reason)) => reason
                        .strip_prefix("feature ")
                        .and_then(|rest| rest.strip_suffix(" disabled"))
                        .map(|_| Self::Skipped),
                    _ => None,
                },
            },
        }
    }

    /// The status of `NO (<status>)`, as meson writes a return code other
    /// than 0 (`f'NO ({result.returncode})'`): a minus for a signal, then
    /// digits without a leading zero; none for any other form, 0, a plus
    /// or a leading zero among them.
    fn failed(status: &str) -> Option<i32> {
        let digits = status.strip_prefix('-').unwrap_or(status);
        let as_meson_writes = digits.bytes().next().is_some_and(|first| first != b'0')
            && digits.bytes().all(|byte| byte.is_ascii_digit());
        as_meson_writes.then(|| status.parse().ok()).flatten()
    }
}

/// Meson's `meson-log.txt`, as `run_method` in meson's
/// `mesonbuild/interpreter/compiler.py` writes it (read at meson 1.7).
/// Every check of a compiler meson logs with a name is a line
/// `Checking if "<name>"[ with dependency <names>] <kind>: <answer>`
/// (with dependencies, where there are several), the name quoted as it
/// is, quotes and all, and none for an empty name; its kind is `runs`,
/// `compiles` or `links`, and a run-check's answer `YES` (status 0),
/// `NO (<status>)`, `DID NOT COMPILE` or `skipped: feature <name>
/// disabled`. No quote follows the name, so the name ends at the line's
/// last quote, and what follows that quote is one of the three kinds or
/// the line is out of meson's form, as a name holding a line break leaves
/// it. A run-check's program's error output comes before its line, after
/// `Program stderr:`, where a loader's refusal is. A refusal that no named
/// check follows before the next compile is an unnamed run's, which meson
/// logs no answer for. A check that did not compile ran no program: it
/// takes a refusal before it, which is its compiler's, and is otherwise
/// no run. A check skipped for its feature ran nothing and takes none:
/// the next run's answer, or the unnamed run's, carries it.
fn meson(text: &str, refused: impl Fn(usize, &str) -> Unlogged) -> Result<Vec<Run>, Unlogged> {
    let mut runs = Vec::new();
    let mut refusal: Option<String> = None;
    let unnamed = |refusal: String| Run {
        check: UNNAMED.to_owned(),
        status: None,
        loader: Some(refusal),
    };
    for (at, line) in text.lines().enumerate() {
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
        let Some((name, after)) = rest.rsplit_once('"') else {
            return Err(refused(
                at + 1,
                "a check's name is quoted on its line: Checking if \"<name>\"",
            ));
        };
        let Some((kind, answer)) = KINDS
            .iter()
            .filter_map(|kind| {
                after
                    .split_once(kind)
                    .map(|(dependencies, answer)| (dependencies, *kind, answer))
            })
            .min_by_key(|(dependencies, _, _)| dependencies.len())
            .filter(|(dependencies, _, _)| {
                dependencies.is_empty()
                    || dependencies.starts_with(" with dependency ")
                    || dependencies.starts_with(" with dependencies ")
            })
            .map(|(_, kind, answer)| (kind, answer))
        else {
            return Err(refused(
                at + 1,
                "a check's name is followed by runs:, compiles: or links:, with dependency \
                 <names> before it where it has any",
            ));
        };
        if kind != RUNS {
            continue;
        }
        let Some(answer) = Answer::read(answer) else {
            return Err(refused(
                at + 1,
                "a run-check's answer is YES, NO (<status>), DID NOT COMPILE or skipped: feature \
                 <name> disabled",
            ));
        };
        let status = match answer {
            Answer::Ended(status) => Some(status),
            Answer::NotCompiled if refusal.is_some() => None,
            Answer::NotCompiled | Answer::Skipped => continue,
        };
        runs.push(Run {
            check: named(name),
            status,
            loader: refusal.take(),
        });
    }
    if let Some(said) = refusal {
        runs.push(unnamed(said));
    }
    Ok(runs)
}

atomos_error::error! {
    /// Why a configuration's run-checks are refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// The log is not one of its kind.
        #[error("the configuration's log of its checks cannot be read")]
        Unlogged(#[from] Unlogged),
        /// A run-check whose program did not run.
        #[error(
            "a run-check's program did not run -- {}: what it loads is an input the build runs, \
             not only links against, and is declared so", .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ")
        )]
        NotRun(Vec<Run>),
    }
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

    /// Verifies: REQ-BUILD-719. Technique: partition. Oracle: specification.
    /// Every run-check a log is read to is named as its build system
    /// names it, so that a refusal says which check did not run: meson's
    /// name whole, to the line's last quote, since meson quotes a name as
    /// it is, quotes and all; a name of nothing but blanks, meson's or
    /// autoconf's, `a run without a name`. The classes: a name with quotes
    /// in it, a name of a quote, an empty and a blank name, a name holding
    /// ` runs: `, a dependency named after the name, a negative status (a
    /// signal), a compiler the loader refused, a refusal that names no
    /// library or nothing at all, and the lines that are no run's answer
    /// -- a run skipped for its feature, a compile check, cached, whose
    /// name ends like a run's answer, a link check with its dependencies --
    /// which take no refusal from before them. The specification: meson
    /// 1.7's `run_method`, `compiles_method`, `links_method` and
    /// `AnsiDecorator` (quoted, never escaped; no line for an empty name),
    /// autoconf's `AC_MSG_CHECKING` (`checking $1`, whatever `$1` is), and
    /// ld.so's refusal naming the library by the path it was given.
    #[test]
    fn every_run_check_is_named_as_its_build_system_names_it() {
        let refused = "/b/output.exe: error while loading shared libraries: libprobe.so: failed \
                       to map segment from shared object\n";
        let said = |log: Log, text: &str| -> Vec<String> {
            log.read(text)
                .expect("a log")
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        let log = format!(
            "Running compile:\n{refused}Checking if \"say \"hi\" twice\" with dependency -lb \
             runs: NO (127)\nRunning compile:\nChecking if \"\"\" runs: YES\nRunning compile:\n\
             Checking if \"\" runs: NO (1)\nRunning compile:\nChecking if \"  \" runs: NO (126)\n\
             Running compile:\nChecking if \"x runs: YES\" with dependencies -la, -lb runs: NO \
             (-11)\nRunning compile:\n{refused}Checking if \"off\" runs: skipped: feature probe \
             disabled\nChecking if \"x runs: NO (1\" compiles: YES (cached)\nRunning compile:\n\
             {refused}Checking if \"h\" runs: DID NOT COMPILE\n"
        );
        assert_eq!(
            said(Log::Meson, &log),
            [
                "say \"hi\" twice: status 127, the loader: libprobe.so: failed to map segment \
                 from shared object",
                "\": status 0",
                "a run without a name: status 1",
                "a run without a name: status 126",
                "x runs: YES: status -11",
                "a run without a name: the loader: libprobe.so: failed to map segment from shared \
                 object",
                "h: the loader: libprobe.so: failed to map segment from shared object",
            ]
        );
        assert_eq!(
            said(
                Log::Autoconf,
                "configure:1: checking \nconfigure:2: ./conftest\nconfigure:2: $? = 127\n\
                 configure:3: checking  \t\nconfigure:4: ./conftest\nconfigure:4: $? = 0\n"
            ),
            [
                "a run without a name: status 127",
                "a run without a name: status 0"
            ]
        );
        assert_eq!(
            said(
                Log::Meson,
                "/b/output.exe: error while loading shared libraries: /p/lib/: cannot open\n"
            ),
            ["a run without a name: the loader: /p/lib/: cannot open"]
        );
        // Where the loader named no library, its whole line names the
        // refusal.
        assert_eq!(
            said(
                Log::Meson,
                "/b/output.exe: error while loading shared libraries: : cannot open\n\
                 Running compile:\n/b/output.exe: error while loading shared libraries: \n"
            ),
            [
                "a run without a name: the loader: /b/output.exe: error while loading shared \
                 libraries: : cannot open",
                "a run without a name: the loader: /b/output.exe: error while loading shared \
                 libraries:",
            ]
        );
        // A link check, with its dependencies, takes no refusal before it.
        assert_eq!(
            said(
                Log::Meson,
                &format!(
                    "{refused}Checking if \"l\" with dependency -ll links: NO\n\
                     Checking if \"k\" runs: YES\n"
                )
            ),
            ["k: status 0, the loader: libprobe.so: failed to map segment from shared object"]
        );
    }

    /// Verifies: REQ-BUILD-719. Technique: partition. Oracle: specification.
    /// An autotools program run whose status never comes is refused at
    /// the line that ran it, never dropped with the loader's refusal that
    /// may follow it. The invalid classes: another program run before the
    /// status, and the log's end. The specification: autoconf's
    /// `_AC_RUN_LOG` logs `$? = <status>` after every command it runs.
    #[test]
    fn an_autotools_program_run_without_its_status_is_refused_at_its_line() {
        let unended = |text: &str| -> String {
            atomos_error::said(&ran(Log::Autoconf, text).expect_err("no status"))
        };
        assert_eq!(
            unended(
                "configure:1: ./conftest\n./conftest: error while loading shared libraries: \
                 libx.so: failed to map segment from shared object\nconfigure:3: checking b\n\
                 configure:4: ./conftest\nconfigure:4: $? = 0\n"
            ),
            "the configuration's log of its checks cannot be read: autoconf's config.log, line \
             1: a program's run is followed by its status, $? = <number>"
        );
        assert_eq!(
            unended("configure:1: checking a\nconfigure:2: ./conftest\n"),
            "the configuration's log of its checks cannot be read: autoconf's config.log, line \
             2: a program's run is followed by its status, $? = <number>"
        );
    }

    /// Verifies: REQ-BUILD-719. Technique: partition. Oracle: specification.
    /// A meson check's line out of meson's form is refused at its line,
    /// never read by a guess. The invalid classes: a run-check's answer
    /// that is none of meson's four -- the fuzz campaign's three crashes
    /// of 2026-12-25, minimised (a name of quotes after a loader's refusal,
    /// `NO (` without its status's end), once read as a check named by
    /// nothing; a skipped one's without its end; one of no word of
    /// meson's; a status that is no number, 0, signed with a plus, with a
    /// leading zero or past a status's range; a name without its closing
    /// quote on its line, and one whose line break leaves a quote on its
    /// first line; a kind that is none of meson's three; and what stands
    /// between the name and its kind that is no list of dependencies, as a
    /// dependency's name with a quote in it leaves it. The specification:
    /// meson 1.7's `run_method`, `compiles_method` and `links_method`,
    /// which quote every check's name and write `YES` for 0 and
    /// `NO ({returncode})` for any other.
    #[test]
    fn a_meson_check_out_of_meson_s_form_is_refused_at_its_line() {
        let answer = "a run-check's answer is YES, NO (<status>), DID NOT COMPILE or skipped: \
                      feature <name> disabled";
        let quoted = "a check's name is quoted on its line: Checking if \"<name>\"";
        let kind = "a check's name is followed by runs:, compiles: or links:, with dependency \
                    <names> before it where it has any";
        let cases: [(&str, usize, &str); 14] = [
            (
                "/b/output.exe: error while loading shared libraries: libprobe.so: failed to map \
                 segment from shared object\nChecking if \"\"\"the probe library runs\" with \
                 dependency -lprobe runs: NO (196$\n",
                2,
                answer,
            ),
            (
                "Running compile:\nChecking if \"a\" runs: NO (x)\n",
                2,
                answer,
            ),
            ("Checking if \"a\" runs: NO (0)\n", 1, answer),
            ("Checking if \"a\" runs: NO (+5)\n", 1, answer),
            ("Checking if \"a\" runs: NO (007)\n", 1, answer),
            ("Checking if \"a\" runs: NO (99999999999)\n", 1, answer),
            ("Checking if \"a\" runs: NO ()\n", 1, answer),
            (
                "Checking if \"a\" runs: YES\nChecking if \"b\" runs: skipped: feature b on\n",
                2,
                answer,
            ),
            ("Checking if \"a\" runs: MAYBE\n", 1, answer),
            ("Checking if \"a\nb\" runs: NO (127)\n", 1, quoted),
            ("Checking if \"say \"hi\nthere\" runs: NO (127)\n", 1, kind),
            ("Checking if \"a\" exists: YES\n", 1, kind),
            (
                "Checking if \"a\" with dependency -l\"b runs: YES\n",
                1,
                kind,
            ),
            ("Checking if \"a\" says runs: YES\n", 1, kind),
        ];
        for (text, line, what) in cases {
            let refused = ran(Log::Meson, text).expect_err(text);
            assert_eq!(
                atomos_error::said(&refused),
                format!(
                    "the configuration's log of its checks cannot be read: meson's \
                     meson-log.txt, line {line}: {what}"
                ),
                "{text}"
            );
        }
    }
}

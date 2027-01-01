// SPDX-License-Identifier: Apache-2.0

//! A service's code coverage, asked on the daemon's line in a coverage run
//! of `atomos test` (`coverage <unit>`; docs/boot/testd.md, "A service's
//! coverage"; decision 0277 §9, roadmap M3.155).
//!
//! The runtimes write what of a program's code ran into the directory a
//! coverage run's drop-in names for the service
//! ([`atomos_test_world::coverage::directory`]) -- and write it as their
//! process exits, never while it runs. So the daemon:
//!
//! 1. says the runtime from what the kernel runs as the service's main
//!    process, `/proc/<MainPID>/exe`: for a script it started by its `#!`
//!    line, the interpreter the kernel chose -- the machine's own word on
//!    what runs, where no build has read it yet (roadmap M15.62);
//! 2. for a runtime that is measured, stops the service by `systemctl
//!    stop`, which returns once the stop is done, and reads how its main
//!    process ended: exited, or killed by the signal the stop sent;
//! 3. converts what the runtime wrote of the scripts at the places the ask
//!    names -- the project's files, which the machine's `files:` entries
//!    copy; a package's scripts are left where they are -- V8's coverage,
//!    by [`atomos_code_coverage::v8`], over the sources in the machine, where
//!    they are -- and answers it as an LCOV tracefile, or why none was
//!    recorded. A service with no main process left ended by itself, and
//!    what its runtime wrote as it ended is converted all the same.
//!
//! The directory is the service's own, and so is what it names: the daemon,
//! root, reads only regular files there and in the scripts' places, and no
//! more than [`LARGEST`] of each.
//!
//! Node.js is measured: `NODE_V8_COVERAGE` is the variable the drop-in
//! sets, and V8's coverage needs nothing of the build. Node.js writes it only
//! where the process exits, which a process ended by `SIGTERM` without a
//! handler of its own does not: no line of atomos's is handed to the
//! interpreter to add one (CONTRIBUTING §3, "Nothing makeshift ships";
//! the coordinator's ruling of 2026-12-25), so such a service is said as one
//! that does not exit on `SIGTERM`. Python waits for the owner's word on
//! coverage.py's own runner, and the JVM for `JaCoCo`'s command line as a tool
//! of the test layer: each is said as not measured yet. Any other program is
//! said as not measured: compiled software atomos does not build carries no
//! counters, and never can be.

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_code_coverage::{Coverage, lcov, v8};
use atomos_syscall::fs::{Mode, OFlags};
use atomos_syscall_process::bounded;
use atomos_test_world::coverage::Ask;

/// How long a stop is given: longer than systemd's own default of 90
/// seconds before it kills what does not end.
const STOPPING: Duration = Duration::from_mins(2);

/// How long systemd is given to say what it knows of a unit: it answers at
/// once.
const SHOWING: Duration = Duration::from_secs(10);

/// The most of a file the daemon reads -- a runtime's coverage, a script's
/// source -- what the service it measures could have put there: far more
/// than any of V8's files or a script's source holds, far less than the
/// machine's memory.
const LARGEST: u64 = 64 << 20;

/// What runs as a service's main process, as far as a coverage run tells
/// runtimes apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Runtime {
    /// Node.js: measured.
    Node,
    /// `CPython`: not measured yet.
    Python,
    /// A Java virtual machine: not measured yet.
    Jvm,
    /// Any other program, at its path.
    Other(PathBuf),
}

impl Runtime {
    /// The runtime of the program at `exe`, by its file's name as the
    /// runtimes' packages name their commands.
    pub(crate) fn of(exe: &Path) -> Self {
        let name = exe
            .file_name()
            .map_or_default(|name| name.to_string_lossy().into_owned());
        match name.as_str() {
            "node" | "nodejs" => Self::Node,
            "java" => Self::Jvm,
            name if name == "python3"
                || name.strip_prefix("python3.").is_some_and(|minor| {
                    !minor.is_empty() && minor.bytes().all(|b| b.is_ascii_digit())
                }) =>
            {
                Self::Python
            }
            _ => Self::Other(exe.to_owned()),
        }
    }
}

/// `systemctl` with these arguments, within this patience: what it
/// printed, or why it did not answer.
pub(crate) type Systemctl<'a> = &'a dyn Fn(&[&str], Duration) -> Result<String, String>;

/// What the daemon asks of the machine to measure a service: systemd's
/// manager, by `systemctl` -- what it printed, or why it did not answer
/// -- and where the kernel's processes and the services' state lie.
pub(crate) struct Machine<'a> {
    /// `systemctl`.
    pub(crate) systemctl: Systemctl<'a>,
    /// The kernel's process directory, `/proc`.
    pub(crate) processes: PathBuf,
    /// Where services keep their state, `/var/lib`.
    pub(crate) state: PathBuf,
}

/// `systemctl` as the daemon runs every command.
fn systemctl(arguments: &[&str], patience: Duration) -> Result<String, String> {
    let argv: Vec<&str> = std::iter::once("systemctl")
        .chain(arguments.iter().copied())
        .collect();
    let ran = crate::answer::output_within(&argv, patience)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(format!("{}: {}", ran.status(), ran.complained().trim()))
    }
}

/// The machine the daemon runs on.
pub(crate) fn this_machine() -> Machine<'static> {
    Machine {
        systemctl: &systemctl,
        processes: PathBuf::from("/proc"),
        state: PathBuf::from("/var/lib"),
    }
}

/// The answer to `ask` on this machine, its lines joined.
pub(crate) fn answer(ask: &Ask) -> String {
    said(ask, &this_machine()).join("\n")
}

/// The lines that answer `ask` on `machine`
/// ([`atomos_test_world::coverage`]).
pub(crate) fn said(ask: &Ask, machine: &Machine<'_>) -> Vec<String> {
    match measured(ask, machine) {
        Ok(tracefile) => atomos_test_world::coverage::recorded(&ask.unit, &tracefile),
        Err(why) => vec![atomos_test_world::coverage::unrecorded(&ask.unit, &why)],
    }
}

/// The coverage of the service `ask` names, of its scripts at the places
/// it names, as an LCOV tracefile, or why none was recorded.
fn measured(ask: &Ask, machine: &Machine<'_>) -> Result<String, String> {
    let unit = ask.unit.as_str();
    let service = service_of(unit).ok_or_else(|| format!("{unit} is no service's unit"))?;
    let directory = machine
        .state
        .join(atomos_test_world::coverage::STATE)
        .join(service);
    let main = shown(machine, unit, "MainPID")?;
    let main: u32 = main
        .parse()
        .map_err(|_| format!("systemd says {main:?} of its main process, which is no process"))?;
    // No main process: a service that ended by itself -- exited, or
    // started too often after its crashes -- whose runtime wrote as it
    // ended. Only Node.js reads the variable the drop-in sets, so whatever
    // its directory holds is V8's.
    if main == 0 {
        if written(&directory)?.is_empty() {
            return Err("the service was not running when the run ended".to_owned());
        }
        return converted(&directory, ask);
    }
    let exe = machine.processes.join(main.to_string()).join("exe");
    let exe = std::fs::read_link(&exe)
        .map_err(|error| format!("{}: {}", exe.display(), atomos_error::said(&error)))?;
    match Runtime::of(&exe) {
        Runtime::Node => {}
        Runtime::Python => return Err("Python is not measured yet".to_owned()),
        Runtime::Jvm => return Err("the JVM is not measured yet".to_owned()),
        Runtime::Other(program) => {
            return Err(format!(
                "it runs {}, which is not measured: only Node.js is, and compiled software \
                 atomos does not build carries no counters",
                program.display()
            ));
        }
    }
    (machine.systemctl)(&["stop", unit], STOPPING)
        .map_err(|why| format!("the service could not be stopped: {why}"))?;
    ended(
        &shown(machine, unit, "ExecMainCode")?,
        &shown(machine, unit, "ExecMainStatus")?,
    )?;
    converted(&directory, ask)
}

/// The service's name of `unit`, `<name>.service`, where it is one: a name
/// of the characters a unit's name has, that no option begins.
fn service_of(unit: &str) -> Option<&str> {
    let name = unit.strip_suffix(".service")?;
    (!name.is_empty()
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b":_.\\@-".contains(&byte)))
    .then_some(name)
}

/// What systemd says of `unit`'s `property`.
fn shown(machine: &Machine<'_>, unit: &str, property: &str) -> Result<String, String> {
    let printed = (machine.systemctl)(
        &["show", "--value", &format!("--property={property}"), unit],
        SHOWING,
    )
    .map_err(|why| format!("systemd could not say its {property}: {why}"))?;
    Ok(printed.trim().to_owned())
}

/// Whether the main process, as systemd's `ExecMainCode` -- `1` exited,
/// `2` killed, `3` dumped core (`waitid(2)`'s `si_code`) -- and
/// `ExecMainStatus` say it ended, ended so that Node.js wrote its coverage:
/// by exiting. Why not, where it did not.
fn ended(code: &str, status: &str) -> Result<(), String> {
    match (code, status) {
        ("1", _) => Ok(()),
        ("2", "15") => Err("the service does not exit on SIGTERM".to_owned()),
        ("2" | "3", signal) => Err(format!(
            "the service was ended by signal {signal}, not by its own exit"
        )),
        (code, status) => Err(format!(
            "systemd says its main process ended as {code:?}, status {status:?}, which is no end \
             it knows"
        )),
    }
}

/// Each file V8 wrote into `directory`, `coverage-*.json`, one for each
/// process, in their names' order: none where it holds none, or is not
/// there.
fn written(directory: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = match std::fs::read_dir(directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        read => read
            .map_err(|error| format!("{}: {}", directory.display(), atomos_error::said(&error)))?,
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.starts_with("coverage-")
                        && Path::new(name).extension().is_some_and(|end| end == "json")
                })
        })
        .collect();
    files.sort();
    Ok(files)
}

/// What V8 wrote into `directory` ([`written`]) of the scripts at the places
/// `ask` names, laid over each script's source in the machine, the
/// processes joined: an LCOV tracefile, or why none was recorded.
fn converted(directory: &Path, ask: &Ask) -> Result<String, String> {
    let mut coverage = Coverage::default();
    for file in written(directory)? {
        let profile = v8::read(&contents(&file)?)
            .map_err(|error| format!("{}: {}", file.display(), atomos_error::said(&error)))?;
        for script in &profile.scripts {
            // Node.js's own scripts, code compiled from a string, and every
            // script that is none of the project's files -- a package's --
            // are left where they are.
            let Some(path) = v8::path(&script.url).filter(|path| ask.holds(path)) else {
                continue;
            };
            let source = String::from_utf8(contents(Path::new(&path))?)
                .map_err(|_| format!("{path}: no UTF-8 text, as a script's source is"))?;
            let counted = v8::file(script, &source).map_err(|error| atomos_error::said(&error))?;
            let mut one = Coverage::default();
            one.files.insert(path, counted);
            coverage = coverage.join(&one);
        }
    }
    if coverage.files.is_empty() {
        return Err(format!(
            "Node.js wrote no coverage of the project's files on the machine into {}",
            directory.display()
        ));
    }
    lcov::tracefile(&coverage).map_err(|error| atomos_error::said(&error))
}

/// The bytes of the regular file at `path`, no more than [`LARGEST`] of
/// them: a link, a pipe or a device in its place -- whatever the service it
/// measures put there -- is refused, never followed or read for ever.
fn contents(path: &Path) -> Result<Vec<u8>, String> {
    let file = atomos_syscall::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map(std::fs::File::from)
    .map_err(|errno| format!("{}: {}", path.display(), atomos_error::said(&errno)))?;
    taken(path, file.metadata(), &file)
}

/// The bytes `reader` gives of the file at `path`, which `found` says the
/// kernel's status of, read through the one bounded read
/// (`atomos_syscall_process::bounded`): refused where it is no regular file
/// or larger than [`LARGEST`] -- by its status, or by what it gives where it
/// grew since -- and either failing said by the file's path.
fn taken(
    path: &Path,
    found: Result<std::fs::Metadata, std::io::Error>,
    reader: impl std::io::Read,
) -> Result<Vec<u8>, String> {
    let at = |why: String| format!("{}: {why}", path.display());
    let found = found.map_err(|error| at(atomos_error::said(&error)))?;
    if !found.is_file() {
        return Err(at("no regular file".to_owned()));
    }
    if found.len() > LARGEST {
        return Err(at(format!(
            "larger than the {} read of a file",
            atomos_quantity_notation::Memory(LARGEST)
                .written(&atomos_quantity_notation::Notation::ENGLISH)
        )));
    }
    bounded::read(reader, LARGEST).map_err(|error| match error {
        bounded::Error::Unread { source, .. } => at(atomos_error::said(&source)),
        error @ bounded::Error::Longer { .. } => atomos_error::said(&error.at(path)),
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use atomos_test_world::coverage::{Answered, Ask};

    use super::{
        LARGEST, Machine, Runtime, SHOWING, STOPPING, contents, ended, said, service_of, systemctl,
        taken,
    };

    #[test]
    fn the_runtime_is_said_by_the_program_the_kernel_runs() {
        // Technique: equivalence partitions of the main process's program:
        // each runtime's commands as Debian names them, a program of none.
        // Oracle: the packages' paths (nodejs 20.19, python3.13,
        // openjdk-21's java).
        for node in ["/usr/bin/node", "/usr/bin/nodejs"] {
            assert_eq!(Runtime::of(Path::new(node)), Runtime::Node, "{node}");
        }
        for python in ["/usr/bin/python3.13", "/usr/bin/python3"] {
            assert_eq!(Runtime::of(Path::new(python)), Runtime::Python, "{python}");
        }
        assert_eq!(
            Runtime::of(Path::new("/usr/lib/jvm/java-21-openjdk-amd64/bin/java")),
            Runtime::Jvm
        );
        for other in [
            "/usr/bin/socat",
            "/usr/bin/python3.x",
            "/usr/bin/python3.",
            "/",
        ] {
            assert_eq!(
                Runtime::of(Path::new(other)),
                Runtime::Other(PathBuf::from(other)),
                "{other}"
            );
        }
    }

    #[test]
    fn a_unit_is_a_service_s_by_its_name_and_no_option() {
        // Technique: equivalence partitions and boundaries of a unit's
        // name. Oracle: systemd.unit(5)'s characters of a unit's name.
        assert_eq!(service_of("greeter.service"), Some("greeter"));
        assert_eq!(
            service_of("a-b_c:d.e@f\\x2d.service"),
            Some("a-b_c:d.e@f\\x2d")
        );
        for refused in [
            ".service",
            "-f.service",
            "greeter.socket",
            "a b.service",
            "a/b.service",
        ] {
            assert_eq!(service_of(refused), None, "{refused}");
        }
    }

    #[test]
    fn only_an_exit_leaves_node_s_coverage_and_every_other_end_is_said() {
        // Technique: equivalence partitions of waitid(2)'s si_code and
        // status. Oracle: decision 0277 §9's sentence for SIGTERM, and
        // what the others say.
        assert_eq!(ended("1", "0"), Ok(()));
        assert_eq!(ended("1", "143"), Ok(()));
        assert_eq!(
            ended("2", "15"),
            Err("the service does not exit on SIGTERM".to_owned())
        );
        assert_eq!(
            ended("2", "9"),
            Err("the service was ended by signal 9, not by its own exit".to_owned())
        );
        assert_eq!(
            ended("3", "6"),
            Err("the service was ended by signal 6, not by its own exit".to_owned())
        );
        assert_eq!(
            ended("0", "0"),
            Err(
                "systemd says its main process ended as \"0\", status \"0\", which is no end it \
                 knows"
                    .to_owned()
            )
        );
    }

    /// A machine whose systemd answers from `answers` -- each a property's
    /// value or what a stop prints -- and keeps what it was asked, with
    /// its main process running `exe` as `pid` under `at`.
    struct Scripted {
        at: tempfile::TempDir,
        asked: RefCell<Vec<String>>,
        answers: Vec<(&'static str, Result<&'static str, &'static str>)>,
    }

    impl Scripted {
        fn new(
            pid: u32,
            exe: &str,
            answers: Vec<(&'static str, Result<&'static str, &'static str>)>,
        ) -> Self {
            let at = tempfile::tempdir().expect("a directory of the test's own");
            let process = at.path().join("proc").join(pid.to_string());
            std::fs::create_dir_all(&process).expect("its process");
            std::os::unix::fs::symlink(exe, process.join("exe")).expect("its program");
            std::fs::create_dir_all(at.path().join("state")).expect("its state");
            Self {
                at,
                asked: RefCell::new(Vec::new()),
                answers,
            }
        }

        fn answer(&self, arguments: &[&str], patience: Duration) -> Result<String, String> {
            let asked = arguments.join(" ");
            if arguments[0] == "stop" {
                assert_eq!(patience, STOPPING);
            }
            self.asked.borrow_mut().push(asked.clone());
            self.answers
                .iter()
                .find(|(question, _)| asked.contains(question))
                .map_or_else(
                    || panic!("nothing scripted answers {asked:?}"),
                    |(_, answer)| answer.map(str::to_owned).map_err(str::to_owned),
                )
        }

        /// The lines that answer the ask of `unit`, whose project's files
        /// lie below `srv` ([`Self::source`]).
        fn lines(&self, unit: &str) -> Vec<String> {
            let systemctl = |arguments: &[&str], patience| self.answer(arguments, patience);
            said(
                &Ask {
                    unit: unit.to_owned(),
                    places: vec![self.at.path().join("srv").display().to_string()],
                },
                &Machine {
                    systemctl: &systemctl,
                    processes: self.at.path().join("proc"),
                    state: self.at.path().join("state"),
                },
            )
        }

        /// Where the project's file `name` lies on the machine, below the
        /// place the ask names.
        fn source(&self, name: &str) -> PathBuf {
            let place = self.at.path().join("srv");
            std::fs::create_dir_all(&place).expect("the project's place");
            place.join(name)
        }

        /// Where the service `service`'s coverage is written, made.
        fn coverage(&self, service: &str) -> PathBuf {
            let directory = self.at.path().join("state/atomos-coverage").join(service);
            std::fs::create_dir_all(&directory).expect("its coverage directory");
            directory
        }
    }

    /// The answer of one unit that says no coverage, and why.
    fn unrecorded(unit: &str, why: &str) -> Vec<String> {
        vec![atomos_test_world::coverage::unrecorded(unit, why)]
    }

    #[test]
    fn a_node_service_that_exits_on_sigterm_is_answered_with_its_coverage_over_its_source() {
        // Technique: a service's request path known by construction: a
        // source of three lines, of which the function's body never ran,
        // its coverage as V8 writes it for one process, and Node.js's own
        // script and a package's beside it. Oracle: the tracefile the lines
        // say, which lists exactly the lines and the function the
        // construction ran of the project's file alone, and the order of
        // what systemd was asked.
        let machine = Scripted::new(
            41,
            "/usr/bin/node",
            vec![
                ("MainPID", Ok("41\n")),
                ("stop greeter.service", Ok("")),
                ("ExecMainCode", Ok("1\n")),
                ("ExecMainStatus", Ok("0\n")),
            ],
        );
        let source = machine.source("server.js");
        std::fs::write(&source, "function never() {\n  return 1;\n}\n").expect("the source");
        let url = format!("file://{}", source.display());
        let package = machine.at.path().join("package.js");
        std::fs::write(&package, "1;\n").expect("a package's script");
        let package = format!("file://{}", package.display());
        std::fs::write(
            machine.coverage("greeter").join("coverage-41-1-0.json"),
            format!(
                r#"{{"result":[
                {{"scriptId":"1","url":"node:internal/main","functions":[
                  {{"functionName":"","ranges":[{{"startOffset":0,"endOffset":5,"count":1}}],"isBlockCoverage":false}}]}},
                {{"scriptId":"3","url":"{package}","functions":[
                  {{"functionName":"","ranges":[{{"startOffset":0,"endOffset":3,"count":1}}],"isBlockCoverage":false}}]}},
                {{"scriptId":"2","url":"{url}","functions":[
                  {{"functionName":"","ranges":[{{"startOffset":0,"endOffset":33,"count":1}}],"isBlockCoverage":true}},
                  {{"functionName":"never","ranges":[{{"startOffset":0,"endOffset":32,"count":0}}],"isBlockCoverage":true}}]}}
                ]}}"#
            ),
        )
        .expect("its coverage");
        // Another file in the directory is none of V8's.
        std::fs::write(machine.coverage("greeter").join("notes.txt"), "x").expect("a file");
        let lines = machine.lines("greeter.service");
        let console = lines.join("\n");
        let Some(Answered::Recorded(tracefile)) =
            atomos_test_world::coverage::read(&console, "greeter.service")
        else {
            panic!("no coverage recorded: {lines:?}");
        };
        assert_eq!(
            tracefile,
            format!(
                "SF:{}\nFNL:0,1,3\nFNA:0,0,never\nFNF:1\nFNH:0\nDA:1,0\nDA:2,0\nDA:3,0\nLF:3\nLH:0\n\
                 end_of_record\n",
                source.display()
            )
        );
        assert_eq!(
            *machine.asked.borrow(),
            [
                "show --value --property=MainPID greeter.service",
                "stop greeter.service",
                "show --value --property=ExecMainCode greeter.service",
                "show --value --property=ExecMainStatus greeter.service",
            ]
        );
    }

    #[test]
    fn a_node_service_that_does_not_exit_on_sigterm_is_said_so_never_as_nothing_ran() {
        // Technique: equivalence partition, a process the stop's SIGTERM
        // killed. Oracle: decision 0277 §9's sentence.
        let machine = Scripted::new(
            41,
            "/usr/bin/node",
            vec![
                ("MainPID", Ok("41")),
                ("stop", Ok("")),
                ("ExecMainCode", Ok("2")),
                ("ExecMainStatus", Ok("15")),
            ],
        );
        assert_eq!(
            machine.lines("stubborn.service"),
            unrecorded("stubborn.service", "the service does not exit on SIGTERM")
        );
    }

    #[test]
    fn the_runtimes_not_measured_and_a_service_not_running_are_said_and_never_stopped() {
        // Technique: equivalence partitions of the main process: Python,
        // a JVM, a program atomos does not build, none. Oracle: the
        // brief's held parts, said as not measured yet, and no stop asked.
        for (exe, why) in [
            (
                "/usr/bin/python3.13",
                "Python is not measured yet".to_owned(),
            ),
            (
                "/usr/lib/jvm/java-21-openjdk-amd64/bin/java",
                "the JVM is not measured yet".to_owned(),
            ),
            (
                "/usr/bin/socat",
                "it runs /usr/bin/socat, which is not measured: only Node.js is, and compiled \
                 software atomos does not build carries no counters"
                    .to_owned(),
            ),
        ] {
            let machine = Scripted::new(7, exe, vec![("MainPID", Ok("7"))]);
            assert_eq!(
                machine.lines("a.service"),
                unrecorded("a.service", &why),
                "{exe}"
            );
            assert_eq!(
                machine.asked.borrow().len(),
                1,
                "{exe}: only asked its process"
            );
        }
        let gone = Scripted::new(7, "/usr/bin/node", vec![("MainPID", Ok("0"))]);
        assert_eq!(
            gone.lines("a.service"),
            unrecorded(
                "a.service",
                "the service was not running when the run ended"
            )
        );
        gone.coverage("a");
        assert_eq!(
            gone.lines("a.service"),
            unrecorded(
                "a.service",
                "the service was not running when the run ended"
            ),
            "its directory, empty"
        );
    }

    #[test]
    fn a_node_service_that_ended_by_itself_is_answered_with_what_it_wrote_as_it_ended() {
        // Technique: state transition -- a service with no main process left
        // (exited, or past its start limit after crashes) whose runtime
        // wrote its coverage as it ended. Oracle: the coverage it wrote,
        // answered as for a service stopped, and nothing stopped.
        let machine = Scripted::new(7, "/usr/bin/node", vec![("MainPID", Ok("0\n"))]);
        let source = machine.source("once.js");
        std::fs::write(&source, "1;\n").expect("the source");
        std::fs::write(
            machine.coverage("a").join("coverage-9-0-0.json"),
            format!(
                r#"{{"result":[{{"scriptId":"1","url":"file://{}","functions":[{{"functionName":"","ranges":[{{"startOffset":0,"endOffset":3,"count":1}}],"isBlockCoverage":false}}]}}]}}"#,
                source.display()
            ),
        )
        .expect("its coverage");
        let console = machine.lines("a.service").join("\n");
        assert_eq!(
            atomos_test_world::coverage::read(&console, "a.service"),
            Some(Answered::Recorded(format!(
                "SF:{}\nDA:1,1\nLF:1\nLH:1\nend_of_record\n",
                source.display()
            )))
        );
        assert_eq!(
            *machine.asked.borrow(),
            ["show --value --property=MainPID a.service"]
        );
    }

    #[test]
    fn what_could_not_be_asked_read_or_converted_is_said_with_why() {
        // Technique: error guessing over each step: a unit of no service, a
        // manager that does not answer or says no process, a stop refused,
        // nothing written, a file that is no V8 coverage, nothing of the
        // project's files, a source that is not there or not the one that
        // ran. Oracle: each sentence names its step and what failed.
        let node = |answers| Scripted::new(41, "/usr/bin/node", answers);
        let exited = || {
            vec![
                ("MainPID", Ok("41")),
                ("stop", Ok("")),
                ("ExecMainCode", Ok("1")),
                ("ExecMainStatus", Ok("0")),
            ]
        };
        let why = |machine: &Scripted, unit: &str| match atomos_test_world::coverage::read(
            &machine.lines(unit).join("\n"),
            unit,
        ) {
            Some(Answered::Unrecorded(why)) => why,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            why(&node(vec![]), "a.socket"),
            "a.socket is no service's unit"
        );
        let silent = node(vec![("MainPID", Err("exit status: 1: Failed to connect"))]);
        assert_eq!(
            why(&silent, "a.service"),
            "systemd could not say its MainPID: exit status: 1: Failed to connect"
        );
        let nonsense = node(vec![("MainPID", Ok("many"))]);
        assert_eq!(
            why(&nonsense, "a.service"),
            "systemd says \"many\" of its main process, which is no process"
        );
        let unknown = node(vec![("MainPID", Ok("42"))]);
        assert!(why(&unknown, "a.service").contains("proc/42/exe"));
        let refused = node(vec![("MainPID", Ok("41")), ("stop", Err("exit status: 5"))]);
        assert_eq!(
            why(&refused, "a.service"),
            "the service could not be stopped: exit status: 5"
        );
        let unwritten = node(exited());
        assert!(
            why(&unwritten, "a.service").contains("atomos-coverage/a"),
            "no directory"
        );
        let empty = node(exited());
        let directory = empty.coverage("a");
        assert_eq!(
            why(&empty, "a.service"),
            format!(
                "Node.js wrote no coverage of the project's files on the machine into {}",
                directory.display()
            )
        );
        let filed = node(exited());
        let directory = filed.coverage("a");
        std::fs::remove_dir(&directory).expect("removed");
        std::fs::write(&directory, "").expect("a file where the directory is");
        assert!(
            why(&filed, "a.service").starts_with(&format!("{}: ", directory.display())),
            "a file is no directory V8 writes into"
        );
        let garbled = node(exited());
        std::fs::write(garbled.coverage("a").join("coverage-1.json"), "{").expect("written");
        assert!(why(&garbled, "a.service").contains("not V8's coverage"));
        let unread = node(exited());
        let directory = unread.coverage("a").join("coverage-1.json");
        std::fs::create_dir(&directory).expect("a directory where a file is");
        assert!(
            why(&unread, "a.service").starts_with(&format!("{}: ", directory.display())),
            "a directory is no file of V8's"
        );
    }

    #[test]
    fn a_source_that_is_none_of_the_project_s_cannot_be_read_or_is_not_the_one_that_ran_is_said() {
        // Technique: error guessing over the scripts V8 names: one outside
        // the places asked, one of the project's not there, a directory, no
        // UTF-8 text, another source than ran. Oracle: each sentence names
        // the file and what failed; a script outside the places is none of
        // the project's.
        let node = || {
            Scripted::new(
                41,
                "/usr/bin/node",
                vec![
                    ("MainPID", Ok("41")),
                    ("stop", Ok("")),
                    ("ExecMainCode", Ok("1")),
                    ("ExecMainStatus", Ok("0")),
                ],
            )
        };
        let why = |machine: &Scripted| match atomos_test_world::coverage::read(
            &machine.lines("a.service").join("\n"),
            "a.service",
        ) {
            Some(Answered::Unrecorded(why)) => why,
            other => panic!("{other:?}"),
        };
        let script = |url: &str, end: u32| {
            format!(
                r#"{{"result":[{{"scriptId":"1","url":"{url}","functions":[{{"functionName":"","ranges":[{{"startOffset":0,"endOffset":{end},"count":1}}],"isBlockCoverage":false}}]}}]}}"#
            )
        };
        // A script outside the places is left where it is: here the only
        // one.
        let elsewhere = node();
        let directory = elsewhere.coverage("a");
        std::fs::write(
            directory.join("coverage-1.json"),
            script("file:///nonexistent/server.js", 3),
        )
        .expect("written");
        assert_eq!(
            why(&elsewhere),
            format!(
                "Node.js wrote no coverage of the project's files on the machine into {}",
                directory.display()
            )
        );
        let sourceless = node();
        let gone = sourceless.source("gone.js");
        std::fs::write(
            sourceless.coverage("a").join("coverage-1.json"),
            script(&format!("file://{}", gone.display()), 3),
        )
        .expect("written");
        assert!(
            why(&sourceless).starts_with(&format!("{}: ", gone.display())),
            "a project's file not there"
        );
        let unreadable = node();
        let place = unreadable.source("tree");
        std::fs::create_dir(&place).expect("a directory where a script is");
        std::fs::write(
            unreadable.coverage("a").join("coverage-1.json"),
            script(&format!("file://{}", place.display()), 3),
        )
        .expect("written");
        assert_eq!(
            why(&unreadable),
            format!("{}: no regular file", place.display()),
            "a directory is no source"
        );
        let binary = node();
        let source = binary.source("binary.js");
        std::fs::write(&source, [0xff, 0xfe]).expect("the source");
        std::fs::write(
            binary.coverage("a").join("coverage-1.json"),
            script(&format!("file://{}", source.display()), 2),
        )
        .expect("written");
        assert_eq!(
            why(&binary),
            format!(
                "{}: no UTF-8 text, as a script's source is",
                source.display()
            )
        );
        let other = node();
        let source = other.source("short.js");
        std::fs::write(&source, "1;\n").expect("the source");
        std::fs::write(
            other.coverage("a").join("coverage-1.json"),
            script(&format!("file://{}", source.display()), 99),
        )
        .expect("written");
        assert!(why(&other).contains("the source is not the one that ran"));
    }

    #[test]
    fn each_process_s_coverage_of_one_script_is_joined() {
        // Technique: two processes' files (a service started again) of one
        // script, each running another line. Oracle: the join's law -- a
        // line ran where it ran in either.
        let machine = Scripted::new(
            41,
            "/usr/bin/nodejs",
            vec![
                ("MainPID", Ok("41")),
                ("stop", Ok("")),
                ("ExecMainCode", Ok("1")),
                ("ExecMainStatus", Ok("0")),
            ],
        );
        let source = machine.source("two.js");
        std::fs::write(&source, "a;\nb;\n").expect("the source");
        let url = format!("file://{}", source.display());
        for (process, (first, second)) in [(1, (1, 0)), (2, (0, 1))] {
            std::fs::write(
                machine
                    .coverage("a")
                    .join(format!("coverage-{process}-0-0.json")),
                format!(
                    r#"{{"result":[{{"scriptId":"1","url":"{url}","functions":[{{"functionName":"","ranges":[{{"startOffset":0,"endOffset":6,"count":1}},{{"startOffset":0,"endOffset":3,"count":{first}}},{{"startOffset":3,"endOffset":6,"count":{second}}}],"isBlockCoverage":true}}]}}]}}"#
                ),
            )
            .expect("written");
        }
        let console = machine.lines("a.service").join("\n");
        let Some(Answered::Recorded(tracefile)) =
            atomos_test_world::coverage::read(&console, "a.service")
        else {
            panic!("{console}");
        };
        assert!(
            tracefile.contains("DA:1,1\nDA:2,1\nLF:2\nLH:2\n"),
            "{tracefile}"
        );
    }

    #[test]
    fn systemctl_is_asked_as_the_daemon_runs_every_command() {
        // Technique: the machine's own systemctl, which answers its version
        // without a manager to ask and refuses an option it has not.
        // Oracle: systemctl(1) -- what it printed, or its status and what
        // it complained.
        let version = systemctl(&["--version"], SHOWING).expect("its version");
        assert!(version.starts_with("systemd "), "{version}");
        let why = systemctl(&["--no-such-option"], SHOWING).expect_err("refused");
        assert!(why.contains("no-such-option"), "{why}");
        // Asked of no service's unit, this machine's daemon answers before
        // it asks anything of it.
        assert_eq!(
            super::answer(&Ask {
                unit: "a.socket".to_owned(),
                places: Vec::new(),
            }),
            atomos_test_world::coverage::unrecorded("a.socket", "a.socket is no service's unit")
        );
        let this = super::this_machine();
        assert_eq!(
            (this.processes.as_path(), this.state.as_path()),
            (Path::new("/proc"), Path::new("/var/lib"))
        );
    }

    #[test]
    fn what_the_measured_service_puts_in_a_file_s_place_is_refused_never_followed_or_read_whole() {
        // Technique: error guessing, what a service owns and the daemon,
        // root, reads: its coverage a link to an endless device, or larger
        // than the daemon reads, and a script's source a named pipe.
        // Oracle: each refused by the file's path, at once -- never
        // followed, waited on or read whole.
        let node = || {
            Scripted::new(
                41,
                "/usr/bin/node",
                vec![
                    ("MainPID", Ok("41")),
                    ("stop", Ok("")),
                    ("ExecMainCode", Ok("1")),
                    ("ExecMainStatus", Ok("0")),
                ],
            )
        };
        let why = |machine: &Scripted| match atomos_test_world::coverage::read(
            &machine.lines("a.service").join("\n"),
            "a.service",
        ) {
            Some(Answered::Unrecorded(why)) => why,
            other => panic!("{other:?}"),
        };
        let linked = node();
        let file = linked.coverage("a").join("coverage-1.json");
        std::os::unix::fs::symlink("/dev/zero", &file).expect("a link");
        assert!(
            why(&linked).starts_with(&format!("{}: ", file.display())),
            "a link is not followed"
        );
        let large = node();
        let file = large.coverage("a").join("coverage-1.json");
        std::fs::File::create(&file)
            .and_then(|made| made.set_len(LARGEST + 1))
            .expect("a file larger than the daemon reads");
        assert_eq!(
            why(&large),
            format!(
                "{}: larger than the 64\u{a0}MiB read of a file",
                file.display()
            )
        );
        let piped = node();
        let pipe = piped.source("pipe.js");
        atomos_syscall::fs::mknodat(
            atomos_syscall::fs::CWD,
            pipe.as_path(),
            atomos_syscall::fs::FileType::Fifo,
            atomos_syscall::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .expect("a named pipe");
        std::fs::write(
            piped.coverage("a").join("coverage-1.json"),
            format!(
                r#"{{"result":[{{"scriptId":"1","url":"file://{}","functions":[]}}]}}"#,
                pipe.display()
            ),
        )
        .expect("written");
        assert_eq!(
            why(&piped),
            format!("{}: no regular file", pipe.display()),
            "a pipe is not waited on"
        );
    }

    #[test]
    fn a_file_whose_status_or_bytes_the_kernel_cannot_give_is_said_by_its_path() {
        // Technique: error guessing with the kernel's failure injected, as
        // no test can make fstat(2) or read(2) of an open regular file fail:
        // EIO for its status, then for its bytes. Oracle: the sentence the
        // file's path and the kernel's error make, nothing read.
        struct Failing;
        impl std::io::Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> Result<usize, std::io::Error> {
                Err(std::io::Error::from_raw_os_error(5))
            }
        }
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("coverage-1.json");
        std::fs::write(&path, "{}").expect("written");
        let failed = std::io::Error::from_raw_os_error(5);
        let expected = format!("{}: {}", path.display(), atomos_error::said(&failed));
        assert_eq!(
            taken(&path, Err(std::io::Error::from_raw_os_error(5)), Failing),
            Err(expected.clone()),
            "its status"
        );
        let found = std::fs::metadata(&path);
        assert_eq!(taken(&path, found, Failing), Err(expected), "its bytes");
        let found = std::fs::metadata(&path);
        assert_eq!(
            taken(&path, found, &b"{}"[..]),
            Ok(b"{}".to_vec()),
            "a regular file's bytes, as a control"
        );
    }

    /// Verifies: the bound of [`LARGEST`] holds for a file that grew past
    /// it after its status was asked. Technique: boundary, a reader without
    /// end behind the status of a small file. Oracle: the sentence the
    /// file's path and the bound make; never the bound's bytes cut and
    /// taken for the file.
    #[test]
    fn a_file_grown_past_the_bound_since_its_status_is_refused() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("coverage-1.json");
        std::fs::write(&path, "{}").expect("written");
        let found = std::fs::metadata(&path);
        assert_eq!(
            taken(&path, found, std::io::repeat(b' ')),
            Err(format!(
                "{} holds more than the {LARGEST} bytes it is read to",
                path.display()
            ))
        );
    }

    #[test]
    fn a_coverage_file_is_read_by_its_path_and_a_link_in_its_place_refused() {
        // Requirement: roadmap M3.403 -- a coverage file is read through
        // the one bounded read, never through a link. Technique: a regular
        // file, and a link to it in its place. Oracle: the file's bytes;
        // the link refused naming its path.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("coverage-1.json");
        std::fs::write(&path, "{}").expect("written");
        assert_eq!(contents(&path), Ok(b"{}".to_vec()));
        let link = directory.path().join("coverage-2.json");
        std::os::unix::fs::symlink(&path, &link).expect("linked");
        let why = contents(&link).expect_err("a link");
        assert!(why.starts_with(&format!("{}: ", link.display())), "{why}");
    }
}

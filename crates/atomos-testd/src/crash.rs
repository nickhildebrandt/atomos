// SPDX-License-Identifier: Apache-2.0

//! A crash and what the journal says of it (`crash-said`, crashsecrets):
//! the daemon starts a program of its own -- itself, `crash-probe` -- that
//! holds a mark in its environment, in its argument, in the name of the
//! file it holds open and in its working directory, as a person's program
//! holds a token and a document; ends it by `SIGABRT`, as a program ends
//! itself (`abort(3)`); and reads the journal from just before: the crash
//! said once, by the probe's program, the signal and the program's build,
//! and the mark in no field of any entry since.
//!
//! The probe tells it is ready -- its file opened -- on its standard
//! output, and waits on its standard input, which the daemon never writes:
//! it ends by the signal alone, and with the daemon's end where the daemon
//! ends first.
//!
//! And the claim broken as its kind is (`docs/boot/testd.md`, "How each
//! claim is broken"): the kernel's crashes handed to the daemon itself,
//! `crash-disclosed`, which says of a crash what systemd-coredump 257
//! says -- the process's environment, its command line, its open files and
//! its working directory (`COREDUMP_ENVIRON`, `COREDUMP_CMDLINE`,
//! `COREDUMP_OPEN_FDS`, `COREDUMP_CWD`) under systemd's identifier of a
//! crash -- and the kernel's pattern put back after.

use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_error::said;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::{Journal, Priority};
use atomos_syscall_process::process::{Pid, Signal, kill_process};

use crate::answer::{Answer, PATIENCE, talk_to};
use crate::journal::{self, Line};

/// The program the journal is read with.
const JOURNALCTL: &str = "journalctl";

/// How long the crash's entry is waited for, and the probe's end: the
/// handler's few milliseconds, and journald's, many times over.
const BOUNDS: Bounds = Bounds {
    said: Duration::from_secs(30),
    ended: PATIENCE,
};

/// Where the probe's folder is made: the machine's runtime directory,
/// gone with the machine's run, where a folder left by a daemon ended
/// mid-claim would be.
const MARKS_AT: &str = "/run";

/// What the probe says once its file is open.
const READY: &str = "ready";

/// systemd's identifier of a crash it handled (`sd-messages.h`,
/// `SD_MESSAGE_COREDUMP`): the breaker's entry is said as systemd says one.
const SYSTEMD_CRASH: &str = "fc2e22bc6ee647b6b90729ab34a250b1";

/// The catalogue's message of a crash atomos's handler said, by its
/// identifier (`atomos_journal::message::PROCESS_CRASHED`, which the handler
/// alone raises): the claim reads that entry by it.
const CRASHED: &str = "e8f49f592c9c4cb4be4ecc0560ac0900";

/// How long the claim waits for each thing.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Bounds {
    /// The crash's entry in the journal.
    pub(crate) said: Duration,
    /// The probe's end, once signalled.
    pub(crate) ended: Duration,
}

/// The claims of a crash: `crash-said`.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    let ("crash-said", []) = (kind, fields) else {
        return None;
    };
    let program = std::env::current_exe().map_err(failed("the daemon's own program"));
    let unit = own_unit();
    let asked = program.and_then(|program| {
        asked(
            JOURNALCTL,
            &program,
            Signal::ABRT,
            &unit,
            Path::new(MARKS_AT),
            BOUNDS,
        )
    });
    Some(asked.map_or_else(Answer::Failed, |()| Answer::Ok))
}

/// The daemon's own unit, as its control group places it: the unit the
/// probe it starts runs in, which the crash's entry names; empty where the
/// group cannot be read, which no entry names.
fn own_unit() -> String {
    std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|text| atomos_peer::unit::group(&text).ok()?.holder())
        .map_or_default(|placement| placement.unit)
}

/// An error of `what`, said whole.
pub(crate) fn failed<E: std::error::Error>(what: &'static str) -> impl Fn(E) -> String {
    move |error| format!("{what}: {}", said(&error))
}

/// The marks a crash is made with, all of one random word: in the
/// environment, the argument and the open file's name, the working
/// directory.
struct Marks {
    word: String,
    folder: PathBuf,
    document: PathBuf,
}

impl Marks {
    /// A word of the kernel's randomness, and a folder named by it under
    /// `under`, holding a document named by it.
    fn made(under: &Path) -> Result<Self, String> {
        let mut drawn = [0_u8; 8];
        atomos_syscall_process::random::fill(&mut drawn).map_err(failed("randomness"))?;
        let word = format!("atomos-crash-mark-{}", hex::encode(drawn));
        let folder = under.join(format!("{word}-folder"));
        let document = folder.join(format!("{word}-document.txt"));
        std::fs::create_dir(&folder).map_err(failed("the probe's folder"))?;
        std::fs::write(&document, "a person's document\n").map_err(failed("the document"))?;
        Ok(Self {
            word,
            folder,
            document,
        })
    }
}

impl Drop for Marks {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

/// The claim asked: `program` started as the probe with the marks, made
/// under `under`, ended by `signal` in `unit`, and the journal read with
/// `journalctl` from just before, within `bounds`.
pub(crate) fn asked(
    journalctl: &str,
    program: &Path,
    signal: Signal,
    unit: &str,
    under: &Path,
    bounds: Bounds,
) -> Result<(), String> {
    let marks = Marks::made(under)?;
    let cursor = journal::cursor(journalctl, PATIENCE)?;
    let pid = crashed(program, &marks, signal, bounds.ended)?;
    let after = format!("--after-cursor={cursor}");
    let of_it = format!("COREDUMP_PID={pid}");
    let line = Line::Holding(vec![format!("Process {pid} ")]);
    let arguments = [after.as_str(), "--output=cat", of_it.as_str()];
    journal::says(journalctl, &arguments, &line, bounds.said, PATIENCE)?;
    let every = [journalctl, &after, "--output=export"];
    let everything = journal::read_whole(&every, PATIENCE, journal::PAUSE)?;
    if let Some(field) = carrying(&everything.printed, &marks.word) {
        return Err(format!(
            "the journal holds what the crashed program held -- its environment, its argument, \
             its open file or its folder -- in {field}"
        ));
    }
    if !everything.whole {
        return Err(format!(
            "journalctl left a journal file out in each of its {} reads, so the mark it did not \
             print says nothing",
            journal::READS
        ));
    }
    let identifier = format!("MESSAGE_ID={CRASHED}");
    let its = [journalctl, &after, "--output=export", &identifier, &of_it];
    let entry = journal::read_whole(&its, PATIENCE, journal::PAUSE)?;
    let name = program.file_name().unwrap_or_default().to_string_lossy();
    held(&entry.printed, &name, signal, unit)
}

/// The probe `program` started with `marks` -- by `env`, which gives it its
/// working directory and its variable and becomes it -- and ended by
/// `signal` once it is ready, its readiness and its end waited for
/// `patience` at most: its process's ID.
fn crashed(
    program: &Path,
    marks: &Marks,
    signal: Signal,
    patience: Duration,
) -> Result<u32, String> {
    let (folder, document) = (
        marks.folder.display().to_string(),
        marks.document.display().to_string(),
    );
    let variable = format!("ATOMOS_CRASH_MARK={}-environment", marks.word);
    let program = program.display().to_string();
    let argv = [
        "env",
        "--chdir",
        &folder,
        &variable,
        &program,
        "crash-probe",
        &document,
    ];
    let mut probe = talk_to(&argv)?;
    let said = probe
        .output()
        .map_or_else(String::new, |out| first_said(out, patience));
    if said.trim_end() != READY {
        return Err(format!("the probe said {said:?}, not that it was ready"));
    }
    let pid = probe.id();
    let id = Pid::from_child(pid).ok_or("the probe has no ID")?;
    kill_process(id, signal).map_err(failed("the signal"))?;
    match probe.waited(patience).map(|status| status.signal()) {
        Some(Some(by)) if by == signal.as_raw() => Ok(pid),
        Some(other) => Err(format!("the probe was not ended by {signal}: {other:?}")),
        None => Err(format!(
            "the probe did not end within {} s of its signal",
            patience.as_secs()
        )),
    }
}

/// What `out` says first, `patience` at most waited for: one read, by a
/// thread of its own, which ends as the probe does where nothing comes --
/// the probe says it is ready in one write.
fn first_said(mut out: impl std::io::Read + Send + 'static, patience: Duration) -> String {
    let (told, heard) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut said = [0_u8; 64];
        let length = out.read(&mut said).unwrap_or(0);
        let _ = told.send(String::from_utf8_lossy(&said[..length]).into_owned());
    });
    #[expect(
        clippy::disallowed_methods,
        reason = "the probe's first word is waited for within the claim's own patience, `patience`, which its caller set"
    )]
    let first = heard.recv_timeout(patience);
    first.unwrap_or_default()
}

/// The field of `exported` -- entries as `journalctl --output=export`
/// writes them -- that holds `mark`, where one does: its name, or `a field
/// of bytes` for one written as its length and bytes.
fn carrying(exported: &str, mark: &str) -> Option<String> {
    let line = exported.lines().find(|line| line.contains(mark))?;
    let name = line.split_once('=').map(|(name, _)| name);
    Some(name.unwrap_or("a field of bytes").to_owned())
}

/// Whether `exported`, the crash's entries, is one entry that names the
/// program `program`, `signal`, a build identifier, `unit`, and the crash
/// site -- a module, its build identifier and an address -- sent by the
/// handler as its own account's, not root's (journald's `_UID`).
fn held(exported: &str, program: &str, signal: Signal, unit: &str) -> Result<(), String> {
    let lines = || exported.lines();
    let entries = lines().filter(|line| line.starts_with("__CURSOR=")).count();
    if entries != 1 {
        return Err(format!(
            "the crash is said in {entries} entries of the crash handler's message, not one"
        ));
    }
    let value = |name: &str| {
        let prefix = format!("{name}=");
        lines()
            .find_map(|line| line.strip_prefix(prefix.as_str()))
            .unwrap_or_default()
    };
    let (named, by, build) = (
        value("ATOMOS_PROGRAM"),
        value("COREDUMP_SIGNAL_NAME"),
        value("ATOMOS_BUILD_ID"),
    );
    let wanted = signal.to_string();
    let hexadecimal =
        |word: &str| !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_hexdigit());
    if !(named == program && by == wanted && hexadecimal(build)) {
        return Err(format!(
            "the crash's entry names the program {named:?}, the signal {by:?} and the build \
             {build:?}, not {program:?}, {wanted:?} and a build identifier"
        ));
    }
    let (within, module, module_build, address, sender) = (
        value("COREDUMP_UNIT"),
        value("ATOMOS_CRASH_MODULE"),
        value("ATOMOS_CRASH_MODULE_BUILD_ID"),
        value("ATOMOS_CRASH_ADDRESS"),
        value("_UID"),
    );
    let site = !module.is_empty() && hexadecimal(module_build) && address.starts_with("0x");
    if within == unit && site && !sender.is_empty() && sender != "0" {
        return Ok(());
    }
    Err(format!(
        "the crash's entry names the unit {within:?}, the module {module:?} of build \
         {module_build:?} at {address:?}, sent by user {sender:?}: not {unit:?}, a module with \
         a build identifier and an address, sent by the handler's own account"
    ))
}

/// `crash-probe <document>`: the document opened and held, `ready` said on
/// `output`, and `input` waited on to its end -- which nothing writes: the
/// probe ends by a signal, or with whoever started it.
pub(crate) fn probe_verb(
    rest: &[String],
    input: &mut impl std::io::Read,
    output: &mut impl std::io::Write,
) -> ExitCode {
    let [document] = rest else {
        return refused("crash-probe <document>");
    };
    probe(Path::new(document), input, output)
        .map_or_else(|why| refused(&why), |()| ExitCode::SUCCESS)
}

/// The probe's run on `document`, its standard streams `input` and
/// `output`.
fn probe(
    document: &Path,
    input: &mut impl std::io::Read,
    output: &mut impl std::io::Write,
) -> Result<(), String> {
    let held = std::fs::File::open(document).map_err(failed("the document"))?;
    writeln!(output, "{READY}").map_err(failed("ready"))?;
    output.flush().map_err(failed("ready"))?;
    let _ = input.read_to_end(&mut Vec::new());
    drop(held);
    Ok(())
}

/// `crash-disclosed <pid>`: what the kernel starts for a crash while the
/// claim is broken -- the crash said as systemd-coredump says it, the
/// process's environment, command line, open files and working directory
/// read from `/proc` and said to journald.
pub(crate) fn disclosed_verb(rest: &[String]) -> ExitCode {
    disclosed_to(rest, Path::new(atomos_journal::SOCKET), Path::new("/proc"))
}

/// `crash-disclosed` on `rest`, its entry sent to journald's socket at
/// `socket`, the process's files read under `processes`.
pub(crate) fn disclosed_to(rest: &[String], socket: &Path, processes: &Path) -> ExitCode {
    let [pid] = rest else {
        return refused("crash-disclosed <pid>");
    };
    let Ok(pid) = pid.parse::<u32>() else {
        return refused("crash-disclosed <pid>: a process's ID");
    };
    let journal = atomos_journal::System::to(socket, "systemd-coredump");
    let mut journal = match journal.map_err(failed("journald's socket")) {
        Ok(journal) => journal,
        Err(why) => return refused(&why),
    };
    disclosed(pid, processes, &mut journal);
    ExitCode::SUCCESS
}

/// The crash of process `pid`, its files under `processes`, said to
/// `journal` as systemd-coredump 257 says one: what of it can be read.
pub(crate) fn disclosed(pid: u32, processes: &Path, journal: &mut dyn Journal) {
    let at = processes.join(pid.to_string());
    let text = |name: &str| {
        let bytes = std::fs::read(at.join(name)).unwrap_or_default();
        String::from_utf8_lossy(&bytes).replace('\0', "\n")
    };
    let link = |path: PathBuf| {
        let target = std::fs::read_link(path).unwrap_or_default();
        target.display().to_string()
    };
    let entries = std::fs::read_dir(at.join("fd"))
        .into_iter()
        .flatten()
        .flatten();
    let open: Vec<String> = entries
        .map(|entry| {
            format!(
                "{}:{}",
                entry.file_name().to_string_lossy(),
                link(entry.path())
            )
        })
        .collect();
    let (environment, command, files, cwd, number) = (
        text("environ"),
        text("cmdline"),
        open.join("\n"),
        link(at.join("cwd")),
        pid.to_string(),
    );
    let message = format!("Process {pid} terminated abnormally without generating a coredump.");
    let fields = [
        (FieldName::new("COREDUMP_PID"), number.as_str()),
        (FieldName::new("COREDUMP_ENVIRON"), environment.as_str()),
        (FieldName::new("COREDUMP_CMDLINE"), command.as_str()),
        (FieldName::new("COREDUMP_OPEN_FDS"), files.as_str()),
        (FieldName::new("COREDUMP_CWD"), cwd.as_str()),
        (FieldName::new("MESSAGE_ID"), SYSTEMD_CRASH),
    ];
    journal.record(&Entry::new(Priority::Critical, &message).with(&fields));
}

/// A verb's refusal, said on standard error.
#[expect(
    clippy::print_stderr,
    reason = "a verb of the daemon answers whoever ran it on its standard error (CONTRIBUTING.md §6b)"
)]
fn refused(why: &str) -> ExitCode {
    eprintln!("atomos-testd: {why}");
    ExitCode::FAILURE
}

/// The pattern the breaker gives the kernel: the daemon's own program at
/// `program`, as `crash-disclosed`.
pub(crate) fn disclosing(program: &Path) -> String {
    format!("|{} crash-disclosed %P", program.display())
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;
    use std::path::Path;
    use std::time::Duration;

    use atomos_journal::Journal;
    use atomos_journal::entry::Entry;
    use atomos_syscall_process::process::Signal;

    use super::{
        Bounds, CRASHED, about, asked, carrying, disclosed, disclosed_to, disclosing, held, probe,
    };
    use crate::answer::Answer;

    /// The claim reads the handler's entry by the catalogue's identifier of
    /// it.
    #[test]
    fn the_crash_entry_is_read_by_the_catalogue_s_identifier() {
        assert_eq!(CRASHED, atomos_journal::message::PROCESS_CRASHED.id());
    }

    /// Short bounds, for what a test's stand-ins do at once.
    const SHORT: Bounds = Bounds {
        said: Duration::from_secs(1),
        ended: Duration::from_secs(5),
    };

    /// A stand-in of the probe in `directory`: it keeps its mark of the
    /// environment, its argument and its folder beside it, then does
    /// `then`.
    fn probe_of(directory: &Path, then: &str) -> std::path::PathBuf {
        let program = directory.join("probe");
        atomos_testkit::executable::write(
            &program,
            format!(
                "#!/bin/sh\nprintf '%s' \"$ATOMOS_CRASH_MARK\" > {kept}\nexec 7<\"$2\"\n{then}\n",
                kept = directory.join("mark").display()
            ),
            0o755,
        );
        program
    }

    /// A stand-in of journalctl in `directory`: a cursor, the line of a
    /// crash of the process named, and as its entries `entry` -- in which
    /// `MARK` is the mark the probe kept, and `PID` the process -- with a
    /// complaint of a file it left out where `directory` holds `complain`.
    fn journalctl_of(directory: &Path, line: bool, entry: &str) -> String {
        let program = directory.join("journalctl");
        atomos_testkit::executable::write(
            &program,
            format!(
                "#!/bin/sh\nmark=$(cat {kept})\nfor word; do case $word in\n\
                 --show-cursor) echo '-- cursor: s=1'; exit 0;;\n\
                 COREDUMP_PID=*) pid=${{word#COREDUMP_PID=}};;\n\
                 --output=export) export=yes;;\n\
                 esac; done\n\
                 if [ -n \"$export\" ]; then printf '%s\\n' \"{entry}\" | sed \"s/MARK/$mark/; \
                 s/PID/$pid/\"; [ ! -e {complain} ] || echo 'Journal file x.journal is \
                 truncated, ignoring file.' >&2; elif {line}; then echo \"Process $pid (x) of \
                 user 0\"; fi\n",
                kept = directory.join("mark").display(),
                complain = directory.join("complain").display(),
            ),
            0o755,
        );
        program.display().to_string()
    }

    /// The entry atomos's handler says of the stand-in probe.
    const SAID: &str = "__CURSOR=s=2\n_UID=990\nMESSAGE_ID=e8f49f592c9c4cb4be4ecc0560ac0900\n\
                        COREDUMP_PID=PID\nCOREDUMP_SIGNAL_NAME=SIGKILL\n\
                        COREDUMP_UNIT=atomos-testd.service\nATOMOS_PROGRAM=probe\n\
                        ATOMOS_BUILD_ID=ab01\nATOMOS_CRASH_MODULE=libc.so.6\n\
                        ATOMOS_CRASH_MODULE_BUILD_ID=cd02\nATOMOS_CRASH_ADDRESS=0x10\n\
                        MESSAGE=Process PID (probe) of user 0";

    /// The unit the stand-in probe runs in, as the daemon's own.
    const UNIT: &str = "atomos-testd.service";

    #[test]
    fn a_crash_said_by_its_program_signal_and_build_and_no_mark_holds() {
        // Requirement (crashsecrets): the claim holds where the crash is
        // said once, by the program, the signal and a build identifier,
        // and the mark the probe held is in no entry. Technique: the
        // probe and journalctl stood in for, ended by SIGKILL, which no
        // handler is handed. Oracle: the claim's answer.
        let directory = tempfile::tempdir().expect("a directory");
        let program = probe_of(directory.path(), "echo ready; cat");
        let journalctl = journalctl_of(directory.path(), true, SAID);
        assert_eq!(
            asked(
                &journalctl,
                &program,
                Signal::KILL,
                UNIT,
                directory.path(),
                SHORT
            ),
            Ok(())
        );
        // The marks taken away after.
        let left: Vec<_> = std::fs::read_dir(directory.path())
            .expect("read")
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().ends_with("-folder"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }

    #[test]
    fn a_journal_read_that_leaves_a_file_out_fails_the_claim() {
        let directory = tempfile::tempdir().expect("a directory");
        let program = probe_of(directory.path(), "echo ready; cat");
        let journalctl = journalctl_of(directory.path(), true, SAID);
        std::fs::write(directory.path().join("complain"), "").expect("the complaint");
        let why = asked(
            &journalctl,
            &program,
            Signal::KILL,
            UNIT,
            directory.path(),
            SHORT,
        )
        .expect_err("a journal read in part");
        assert!(
            why.contains("left a journal file out in each of its 3 reads"),
            "{why}"
        );
    }

    #[test]
    fn a_mark_in_any_field_of_any_entry_since_fails_the_claim_by_its_field() {
        let directory = tempfile::tempdir().expect("a directory");
        let program = probe_of(directory.path(), "echo ready; cat");
        let leaked = format!("{SAID}\n\n__CURSOR=s=3\nCOREDUMP_ENVIRON=ATOMOS_CRASH_MARK=MARK");
        let journalctl = journalctl_of(directory.path(), true, &leaked);
        let why = asked(
            &journalctl,
            &program,
            Signal::KILL,
            UNIT,
            directory.path(),
            SHORT,
        )
        .expect_err("a mark in the journal");
        assert!(why.ends_with("in COREDUMP_ENVIRON"), "{why}");
        assert_eq!(
            carrying("A\nB\nbytes mark\n", "mark"),
            Some("a field of bytes".to_owned())
        );
    }

    #[test]
    fn a_crash_not_said_or_said_otherwise_fails_the_claim_and_says_how() {
        let directory = tempfile::tempdir().expect("a directory");
        let program = probe_of(directory.path(), "echo ready; cat");
        let silent = journalctl_of(directory.path(), false, "");
        let why = asked(
            &silent,
            &program,
            Signal::KILL,
            UNIT,
            directory.path(),
            SHORT,
        )
        .expect_err("nothing said");
        assert!(why.contains("printed no line"), "{why}");
        let twice = journalctl_of(directory.path(), true, &format!("{SAID}\n\n{SAID}"));
        let why = asked(
            &twice,
            &program,
            Signal::KILL,
            UNIT,
            directory.path(),
            SHORT,
        )
        .expect_err("said twice");
        assert!(why.contains("in 2 entries"), "{why}");
        for (entry, part) in [
            (
                SAID.replace("ATOMOS_PROGRAM=probe", "ATOMOS_PROGRAM=other"),
                "\"other\"",
            ),
            (SAID.replace("SIGKILL", "SIGSEGV"), "\"SIGSEGV\""),
            (
                SAID.replace("ATOMOS_BUILD_ID=ab01", "ATOMOS_BUILD_ID="),
                "build \"\"",
            ),
            (SAID.replace("ab01", "xyz"), "build \"xyz\""),
            (
                SAID.replace("atomos-testd.service", "other.service"),
                "the unit \"other.service\"",
            ),
            (
                SAID.replace("ATOMOS_CRASH_MODULE=libc.so.6\n", ""),
                "the module \"\"",
            ),
            (SAID.replace("cd02", ""), "of build \"\""),
            (
                SAID.replace("ATOMOS_CRASH_ADDRESS=0x10", "ATOMOS_CRASH_ADDRESS=16"),
                "at \"16\"",
            ),
            (SAID.replace("_UID=990", "_UID=0"), "sent by user \"0\""),
            (SAID.replace("_UID=990\n", ""), "sent by user \"\""),
        ] {
            let journalctl = journalctl_of(directory.path(), true, &entry);
            let why = asked(
                &journalctl,
                &program,
                Signal::KILL,
                UNIT,
                directory.path(),
                SHORT,
            )
            .expect_err("said otherwise");
            assert!(why.contains(part), "{why}");
        }
        assert!(held(SAID, "probe", Signal::KILL, UNIT).is_ok());
    }

    #[test]
    fn a_probe_that_is_not_ready_or_not_ended_by_the_signal_fails_the_claim() {
        let directory = tempfile::tempdir().expect("a directory");
        let journalctl = journalctl_of(directory.path(), true, SAID);
        let ask = |then: &str, signal: Signal| {
            let program = probe_of(directory.path(), then);
            asked(&journalctl, &program, signal, UNIT, directory.path(), SHORT).expect_err("failed")
        };
        assert!(ask("echo no", Signal::KILL).contains("not that it was ready"));
        // A probe deaf to the signal: one that ends by itself, and one that
        // does not end -- an ignored signal stays ignored across `exec`.
        let ended = ask("trap '' USR1; echo ready; exit 0", Signal::USR1);
        assert!(ended.contains("was not ended by SIGUSR1"), "{ended}");
        let deaf = ask("trap '' USR1; echo ready; exec sleep 30", Signal::USR1);
        assert!(deaf.contains("did not end within 5 s"), "{deaf}");
        // No probe to start, and no folder to make.
        let why = asked(
            &journalctl,
            &directory.path().join("none"),
            Signal::KILL,
            UNIT,
            directory.path(),
            SHORT,
        )
        .expect_err("no probe");
        assert!(why.contains("not that it was ready"), "{why}");
        let why = asked(
            &journalctl,
            &directory.path().join("none"),
            Signal::KILL,
            UNIT,
            &directory.path().join("nowhere"),
            SHORT,
        )
        .expect_err("no folder");
        assert!(why.starts_with("the probe's folder: "), "{why}");
    }

    #[test]
    fn the_claim_is_of_its_kind_alone_and_fails_where_the_daemon_may_not_lay_its_marks() {
        assert_eq!(about("crash-said", &["a"]), None);
        assert_eq!(about("file-exists", &[]), None);
        // Asked by a test's process, which is not root and may make no
        // folder under /run, where the daemon lays its marks.
        let Some(Answer::Failed(why)) = about("crash-said", &[]) else {
            panic!("the claim did not fail");
        };
        assert!(why.starts_with("the probe's folder: "), "{why}");
    }

    #[test]
    fn the_probe_holds_its_document_until_its_input_ends() {
        let directory = tempfile::tempdir().expect("a directory");
        let document = directory.path().join("a letter.txt");
        std::fs::write(&document, "text").expect("written");
        let mut said = Vec::new();
        assert_eq!(probe(&document, &mut std::io::empty(), &mut said), Ok(()));
        assert_eq!(said, b"ready\n");
        let why = probe(
            &directory.path().join("none"),
            &mut std::io::empty(),
            &mut said,
        )
        .expect_err("no document");
        assert!(why.starts_with("the document: "), "{why}");
        let refuses = super::probe_verb(
            &["/nonexistent/document".to_owned()],
            &mut std::io::empty(),
            &mut Vec::new(),
        );
        assert_eq!(
            format!("{refuses:?}"),
            format!("{:?}", std::process::ExitCode::FAILURE)
        );
        let mut full = [0_u8; 0];
        let why = probe(&document, &mut std::io::empty(), &mut full.as_mut_slice())
            .expect_err("nowhere to say it");
        assert!(why.starts_with("ready: "), "{why}");
    }

    /// The entries said, each as its native datagram.
    #[derive(Default)]
    struct Kept(Vec<String>);

    impl Journal for Kept {
        fn record(&mut self, entry: &Entry<'_>) {
            let datagram = entry.native("systemd-coredump");
            self.0.push(String::from_utf8_lossy(&datagram).into_owned());
        }
    }

    #[test]
    fn the_breaker_s_handler_says_what_systemd_coredump_says() {
        // Requirement: the breaker puts back the state a crash leaves under
        // systemd-coredump 257: the process's environment, command line,
        // open files and folder in the journal. Technique: a process's
        // files laid in a directory. Oracle: the datagram said.
        let directory = tempfile::tempdir().expect("a directory");
        let process = directory.path().join("42");
        std::fs::create_dir_all(process.join("fd")).expect("made");
        std::fs::write(process.join("environ"), b"TOKEN=t1\0HOME=/\0").expect("written");
        std::fs::write(process.join("cmdline"), b"editor\0/home/ada/a letter.txt\0")
            .expect("written");
        std::os::unix::fs::symlink("/home/ada/a letter.txt", process.join("fd/7")).expect("linked");
        std::os::unix::fs::symlink("/home/ada", process.join("cwd")).expect("linked");
        let mut kept = Kept::default();
        disclosed(42, directory.path(), &mut kept);
        let said = &kept.0[0];
        for part in [
            "TOKEN=t1\nHOME=/\n",
            "editor\n/home/ada/a letter.txt\n",
            "7:/home/ada/a letter.txt",
            "COREDUMP_CWD=/home/ada\n",
            "MESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1\n",
            "MESSAGE=Process 42 terminated abnormally",
        ] {
            assert!(said.contains(part), "{part:?} is not in {said:?}");
        }
        // A process whose files are gone is said with what is left.
        let mut kept = Kept::default();
        disclosed(43, directory.path(), &mut kept);
        assert!(kept.0[0].contains("COREDUMP_PID=43\n"));
        assert_eq!(
            disclosing(Path::new("/usr/lib/atomos/atomos-testd")),
            "|/usr/lib/atomos/atomos-testd crash-disclosed %P"
        );
    }

    #[test]
    fn the_breaker_s_handler_takes_a_process_s_id_and_journald_s_socket() {
        let directory = tempfile::tempdir().expect("a directory");
        let socket = directory.path().join("journal");
        let journal = UnixDatagram::bind(&socket).expect("bound");
        let exit = |code: std::process::ExitCode| format!("{code:?}");
        let words = |words: &[&str]| -> Vec<String> {
            words.iter().map(|word| (*word).to_owned()).collect()
        };
        let failure = exit(std::process::ExitCode::FAILURE);
        assert_eq!(
            exit(disclosed_to(&words(&["x"]), &socket, directory.path())),
            failure
        );
        let unbound = directory.path().join("none");
        assert_eq!(
            exit(disclosed_to(&words(&["42"]), &unbound, directory.path())),
            failure
        );
        assert_eq!(
            exit(disclosed_to(&words(&["42"]), &socket, directory.path())),
            exit(std::process::ExitCode::SUCCESS)
        );
        let mut datagram = vec![0_u8; 4096];
        let length = journal.recv(&mut datagram).expect("said");
        assert!(String::from_utf8_lossy(&datagram[..length]).contains("COREDUMP_PID=42\n"));
    }
}

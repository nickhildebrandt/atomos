// SPDX-License-Identifier: Apache-2.0

//! What `atomos-resident` does run as a program: answers its command line
//! as its tree says -- its help, its version (decision 0068), and a command
//! line it does not take refused in the journal; holds the files of a list
//! it is named, tells systemd so on its socket, and ends of its own on
//! `SIGTERM`; ends failed, saying why, on a list it cannot read. The list's own reading is the library's (`list`); the
//! program on an image's list is the QEMU test's
//! (`the_way_to_sleep_and_back_reads_no_disk`).

use std::io::{BufRead as _, BufReader};
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::process::Stdio;
use std::sync::mpsc;

use atomos_journal::message::journal::COMMAND_LINE_REFUSED;
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::run::{self, Run};
use atomos_testkit::timeout::Timeout;

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-resident");

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help` and
/// a word it does not know. Oracle: specification (its tree,
/// `atomos_resident::command_line::COMMAND_LINE`: the help, the version
/// line of decision 0068, GNU's refusal said in the journal at error with
/// the usage status).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit::command_line::unanswered_at(
            Path::new(PROGRAM),
            &atomos_resident::command_line::COMMAND_LINE,
            Some(atomos_journal::Priority::Error)
        ),
        Vec::<String>::new()
    );
}

#[test]
fn the_files_of_its_list_are_held_until_its_stop_ends_it() {
    for missing in [false, true] {
        held(missing);
    }
}

/// The program a test started, killed and reaped when the test lets go of
/// it -- at once where the test reaped it already.
struct Stopped(std::process::Child);

impl Drop for Stopped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A path of a test's directory, as the list writes it.
fn written(path: &Path) -> String {
    path.to_str().expect("a path of UTF-8").to_owned()
}

/// The program started on a list of two files of a test's directory, the
/// second of them there or `missing`; read until it holds, stopped as
/// systemd stops it, and what it told systemd read.
fn held(missing: bool) {
    let directory = tempfile::Builder::new()
        .prefix("atomos-resident-")
        .tempdir()
        .expect("a directory");
    let first = directory.path().join("a");
    let second = directory.path().join("b");
    let (one, two) = ("held\n", "held too\n");
    std::fs::write(&first, one).expect("written");
    if !missing {
        std::fs::write(&second, two).expect("written");
    }
    let list = directory.path().join("list");
    std::fs::write(
        &list,
        atomos_resident_interface::list::written(
            &["a test's"],
            &[written(&first), written(&second)],
        ),
    )
    .expect("written");
    // systemd's side of the readiness protocol, the test's: its socket in
    // the kit's directory (§5d rule 31), whose path is short wherever it
    // lies.
    let systemd = atomos_testkit::shallow::directory("resident-notify").expect("a directory");
    let notify = systemd.path().join("notify");
    let notified = UnixDatagram::bind(&notify).expect("bound");
    // Its standard output none of the harness's, and the program ended
    // with the test however the test ends: a program that holds until it is
    // stopped outlives a test that fails before it stops it.
    let mut child = Stopped(
        run::command(PROGRAM)
            .arg(&list)
            .env("NOTIFY_SOCKET", &notify)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("started"),
    );
    let stderr = child.0.stderr.take().expect("its standard error");
    let (lines, said) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let _ = lines.send(line.expect("a line"));
        }
    });
    let next = || {
        said.recv_timeout(Timeout::Start.duration())
            .expect("a line")
    };
    if missing {
        let why = next();
        assert!(
            why.starts_with(&format!(
                "<3>[resident-file-unheld] {} was not opened: ",
                second.display()
            )),
            "{why}"
        );
    }
    // The memory held: the bytes of the files held, written as every
    // memory is written for a person.
    let (priority, files, bytes) = if missing {
        (4, 1, one.len())
    } else {
        (6, 2, one.len() + two.len())
    };
    let bytes = u64::try_from(bytes).expect("a size");
    let status = format!(
        "holds {files} of the 2 files the way to sleep and back reads, {}, in memory",
        atomos_quantity_notation::Memory(bytes)
            .written(&atomos_quantity_notation::Notation::ENGLISH)
    );
    assert_eq!(next(), format!("<{priority}>[resident-held] {status}"));
    // Its stop, once it holds: the signal is blocked by then, and read.
    kill_process(Pid::from_child(child.0.id()).expect("its id"), Signal::TERM).expect("signalled");
    assert!(
        run::ended(&child.0, Timeout::Answer).expect("waited for"),
        "it did not end"
    );
    // Ended, so its wait answers at once.
    let ended = child.0.wait().expect("reaped");
    assert!(ended.success(), "{ended:?}");
    assert_eq!(
        next(),
        "<6>[resident-let-go] let go of what it held: ended by SIGTERM"
    );
    // Told before it ended, so waiting in the socket now.
    notified.set_nonblocking(true).expect("not waiting");
    let mut told = [0; 256];
    let count = notified.recv(&mut told).expect("told");
    assert_eq!(
        String::from_utf8_lossy(&told[..count]),
        format!("READY=1\nSTATUS={status}")
    );
}

#[test]
fn a_list_it_cannot_read_ends_it_failed_and_is_said() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-resident-")
        .tempdir()
        .expect("a directory");
    let list = directory.path().join("list");
    // None there, and then one the build never writes: a relative path.
    for written in [None, Some("usr/lib/x86_64-linux-gnu/libc.so.6\n")] {
        if let Some(text) = written {
            std::fs::write(&list, text).expect("written");
        }
        let out = Run::new(PROGRAM)
            .args([&list])
            .output()
            .expect("the program runs");
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(
            said.starts_with(&format!(
                "<3>[resident-not-started] {} was not read: ",
                list.display()
            )) && said.ends_with('\n')
                && said.lines().count() == 1,
            "{said}"
        );
    }
}

/// Verifies: REQ-ARG-15. Technique: partition -- two lists, an option it
/// does not know. Oracle: specification (its tree's refusal, in GNU's two
/// lines, each an entry of the words refused at the error level, and the
/// usage status, 2; nothing held).
#[test]
fn words_it_does_not_take_are_refused_with_its_usage() {
    for words in [&["/a", "/b"][..], &["--list=/a"][..]] {
        let out = Run::new(PROGRAM)
            .args(words)
            .env_remove("JOURNAL_STREAM")
            .output()
            .expect("the program runs");
        assert_eq!(out.status.code(), Some(2), "{words:?}");
        // Its standard error no journal's stream: each entry as text, its
        // priority and its message's name before it, a line each.
        let said = String::from_utf8_lossy(&out.stderr);
        let entry = format!("<3>[{}] ", COMMAND_LINE_REFUSED.name);
        assert!(said.lines().all(|line| line.starts_with(&entry)), "{said}");
        assert_eq!(said.lines().count(), 2, "{said}");
    }
}
